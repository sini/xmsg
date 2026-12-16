//! In-process reads for the Sessions provider contract.
//!
//! A transport must authorize the reader and selection before calling this service.
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension};

pub mod wire {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/proto/generated/rust/xmsg/sessions/v1/xmsg.sessions.v1.rs"
    ));
}

use wire::{
    execution_result::Result as Output, ExecutionRef, ExecutionResult, ExecutionState,
    ExecutionStatus, ReadFailure, SessionRef,
};

#[derive(Debug, thiserror::Error)]
pub enum Unavailable {
    #[error("session state busy")]
    Busy,
    #[error("session state unreadable")]
    Storage(#[from] rusqlite::Error),
}

struct Observation {
    generation: u64,
    state: ExecutionState,
}

type Observed = Result<Option<Result<Observation, ReadFailure>>, Unavailable>;

trait Provider {
    fn read(&self, context: &crate::http::AppState, session_id: &str) -> Observed;
}

pub struct Sessions<'a> {
    local: &'a crate::http::AppState,
}

impl<'a> Sessions<'a> {
    pub fn local(state: &'a crate::http::AppState) -> Self {
        Self { local: state }
    }

    pub fn lookup(&self, session: &SessionRef) -> Result<ExecutionResult, Unavailable> {
        self.read(session, None)
    }

    pub fn get_execution(&self, exact: &ExecutionRef) -> Result<ExecutionResult, Unavailable> {
        let Some(session) = exact.session.as_ref() else {
            return Ok(failure(ReadFailure::Denied));
        };
        if exact.generation == 0 || exact.turn_id.as_ref().is_some_and(String::is_empty) {
            return Ok(failure(ReadFailure::Denied));
        }
        self.read(session, Some(exact))
    }

    fn read(
        &self,
        session: &SessionRef,
        exact: Option<&ExecutionRef>,
    ) -> Result<ExecutionResult, Unavailable> {
        if session.node != self.local.node_name
            || session.session_id.len() > 128
            || session.session_id.trim().is_empty()
        {
            return Ok(failure(ReadFailure::Denied));
        }

        let codex = Codex.read(self.local, &session.session_id)?;
        let poll = DeclaredPoll.read(self.local, &session.session_id)?;
        let observed = match (codex, poll) {
            (Some(observed), None) | (None, Some(observed)) => observed,
            (None, None) => return Ok(failure(ReadFailure::NotFound)),
            (Some(_), Some(_)) => return Ok(failure(ReadFailure::Denied)),
        };
        let observed = match observed {
            Ok(observed) => observed,
            Err(reason) => return Ok(failure(reason)),
        };
        if let Some(exact) = exact {
            if crate::client::exact_execution::matches(
                exact.generation,
                None,
                observed.generation,
                None,
            )
            .is_err()
            {
                return Ok(failure(ReadFailure::Stale));
            }
            if exact.turn_id.is_some() {
                return Ok(failure(ReadFailure::Unsupported));
            }
        }
        Ok(ExecutionResult {
            result: Some(Output::Status(ExecutionStatus {
                execution: Some(ExecutionRef {
                    session: Some(session.clone()),
                    generation: observed.generation,
                    turn_id: None,
                }),
                state: observed.state.into(),
            })),
        })
    }
}

fn failure(reason: ReadFailure) -> ExecutionResult {
    ExecutionResult {
        result: Some(Output::Failure(reason.into())),
    }
}

fn db(state: &crate::http::AppState) -> Result<MutexGuard<'_, Connection>, Unavailable> {
    state.db.try_lock().map_err(|_| Unavailable::Busy)
}

#[derive(PartialEq, Eq)]
struct CodexRecord {
    generation: i64,
    pid: u32,
    start: String,
    active: bool,
    revoked: bool,
    restart_pending: bool,
}

fn codex_record(
    state: &crate::http::AppState,
    id: &str,
) -> Result<Option<CodexRecord>, Unavailable> {
    Ok(db(state)?
        .query_row(
            "SELECT generation, owner_pid, owner_starttime, active, revoked, restart_pending
             FROM codex_roots WHERE root_id = ?1",
            [id],
            |row| {
                Ok(CodexRecord {
                    generation: row.get(0)?,
                    pid: row.get(1)?,
                    start: row.get(2)?,
                    active: row.get(3)?,
                    revoked: row.get(4)?,
                    restart_pending: row.get(5)?,
                })
            },
        )
        .optional()?)
}

struct Codex;

impl Provider for Codex {
    fn read(&self, local: &crate::http::AppState, id: &str) -> Observed {
        let Some(record) = codex_record(local, id)? else {
            return Ok(None);
        };
        if record.revoked {
            return Ok(Some(Err(ReadFailure::Denied)));
        }
        let Ok(generation) = u64::try_from(record.generation) else {
            return Ok(Some(Err(ReadFailure::Unsupported)));
        };
        if generation == 0 {
            return Ok(Some(Err(ReadFailure::Unsupported)));
        }

        let state = if record.active
            && crate::codex::observe_admitted_root(
                &local.db,
                id,
                record.pid,
                &record.start,
                generation,
                Instant::now() + Duration::from_millis(100),
            ) == Some(true)
        {
            ExecutionState::Running
        } else if !record.active && !record.restart_pending {
            ExecutionState::Exited
        } else {
            ExecutionState::Unknown
        };
        if codex_record(local, id)?.as_ref() != Some(&record) {
            return Ok(Some(Err(ReadFailure::Stale)));
        }

        Ok(Some(Ok(Observation { generation, state })))
    }
}

struct DeclaredPoll;

impl Provider for DeclaredPoll {
    fn read(&self, local: &crate::http::AppState, id: &str) -> Observed {
        let registry = crate::harnesses::for_state(local);
        let (harness, registration, epoch) = {
            let db = db(local)?;
            let Some(harness): Option<String> = db
                .query_row(
                    "SELECT harness FROM instance_seen WHERE id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .optional()?
            else {
                return Ok(None);
            };
            match registry.connect_decision(&harness) {
                crate::harnesses::ConnectDecision::Accepted(pinned) if !pinned.is_builtin() => {}
                crate::harnesses::ConnectDecision::Revoked => {
                    return Ok(Some(Err(ReadFailure::Denied)));
                }
                _ => return Ok(None),
            }
            let registration = db
                .query_row(
                    "SELECT s.reg, s.activity, p.pid, p.starttime
                     FROM plugin_sessions s JOIN plugin_procs p ON p.conn = s.conn
                     WHERE s.address = ?1 AND s.harness = ?2",
                    (id, &harness),
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, u32>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()?;
            let epoch = crate::activity::poll_snapshot_epoch(&local.db)
                .ok()
                .flatten();
            (harness, registration, epoch)
        };
        let state = match registration {
            None => ExecutionState::Exited,
            Some((registration, activity, pid, start)) => {
                use crate::activity::ActivityState::{Idle, Working};
                let report =
                    activity
                        .as_deref()
                        .zip(epoch.as_deref())
                        .and_then(|(report, epoch)| {
                            crate::activity::project_poll_activity(report, epoch, Instant::now())
                        });
                let live = report.is_some_and(|activity| matches!(activity.state, Working | Idle))
                    && crate::process::starttime(&local.agy_config.proc_root, pid)
                        .is_ok_and(|current| current == start);
                let guard = db(local)?;
                if !registry.is_declared(&harness)
                    || crate::plugin::session_reg(&guard, id)?.as_deref() != Some(&registration)
                {
                    return Ok(Some(Err(ReadFailure::Stale)));
                }
                if live {
                    ExecutionState::Running
                } else {
                    ExecutionState::Unknown
                }
            }
        };
        // Declared v1 cannot reclaim an address. Each admission gets its own SessionRef.
        Ok(Some(Ok(Observation {
            generation: 1,
            state,
        })))
    }
}
