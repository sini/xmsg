pub mod hook;
pub mod model;
pub mod reconcile;
pub mod reducer;
pub mod store;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use rusqlite::{params, Connection, OptionalExtension};

pub use model::{
    ActivityDescriptor, ActivityFrame, ActivityHarness, ActivityReason, ActivityState,
    ActivityStatus, BackgroundPresence, BlockKind, OwnerProof, SnapshotActivity, WakePresence,
    ACTIVITY_JOURNAL_MAX_BYTES, ACTIVITY_JOURNAL_MAX_ROWS, ACTIVITY_PUBLISH_QUEUE_CAP,
    ACTIVITY_RATE_LIMIT_PER_SEC,
};
pub use reducer::{
    ActivityEngine, ActivityIngestQueue, ActivityTransition, BindingOutcome, OwnerResolver,
    ProofFlags,
};
pub use store::SCHEMA;

pub struct DbOwnerResolver {
    pub sessions_dirs: Vec<PathBuf>,
}

impl DbOwnerResolver {
    pub fn claude_tail_resolutions(
        &self,
        db: &Arc<Mutex<Connection>>,
        pending: &[store::StoredActivityRow],
    ) -> Vec<(store::StoredActivityRow, Vec<String>)> {
        let Some(config) = crate::harness_transcript::config_for_db(db) else {
            return Vec::new();
        };
        let entries = crate::registry::read_session_entries(&self.sessions_dirs);
        let root = std::path::Path::new(crate::process::LIVE_PROC_ROOT);
        pending
            .iter()
            .filter_map(|row| {
                let owner = row.owner?;
                let mut matching = entries
                    .iter()
                    .filter(|entry| entry.session_id == row.address);
                let entry = matching.next()?;
                if matching.next().is_some()
                    || owner.pid != entry.pid
                    || !crate::process::claude_start_token_matches(
                        root,
                        &owner.started_at.to_string(),
                        &entry.proc_start,
                    )
                    || !crate::registry::is_pid_live_in(root, owner.pid, &entry.proc_start)
                {
                    return None;
                }
                let cwd = crate::process::cwd(root, owner.pid).ok()?;
                if cwd != std::path::Path::new(&entry.cwd) {
                    return None;
                }
                let project = config.claude_project(&cwd)?;
                let found = crate::claude_transcript::permission_results(
                    &project,
                    &row.address,
                    &row.open_correlations,
                    row.changed_at,
                )
                .ok()?;
                (!found.is_empty()
                    && crate::registry::is_pid_live_in(root, owner.pid, &entry.proc_start))
                .then(|| (row.clone(), found))
            })
            .collect()
    }

    fn resolve_codex(
        conn: &Connection,
        frame: &ActivityFrame,
    ) -> rusqlite::Result<Option<BindingOutcome>> {
        let mut stmt = conn.prepare(
            "SELECT root_id, owner_pid, owner_starttime, generation, active, revoked
             FROM codex_roots
             WHERE root_id = ?1",
        )?;
        let row: Option<(String, i64, String, i64, i64, i64)> = stmt
            .query_row(params![frame.session], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .optional()?;
        let Some((root_id, pid, start_str, gen, active, revoked)) = row else {
            return Ok(None);
        };
        if active == 0 || revoked != 0 {
            return Ok(Some(BindingOutcome::StaleOwner));
        }
        let Some(owner) = frame.owner else {
            return Ok(Some(BindingOutcome::Unverified {
                identified_address: Some(root_id),
            }));
        };
        let expected_start = start_str.parse::<u64>().ok();
        if pid as u32 == owner.pid && expected_start == Some(owner.started_at) {
            if !crate::registry::is_pid_live(owner.pid, &start_str) {
                return Ok(Some(BindingOutcome::Unverified {
                    identified_address: Some(root_id),
                }));
            }
            Ok(Some(BindingOutcome::Verified {
                address: root_id,
                incarnation: gen.max(1) as u64,
                owner,
                has_pending_wake: false,
            }))
        } else {
            Ok(Some(BindingOutcome::StaleOwner))
        }
    }

    fn resolve_claude(&self, frame: &ActivityFrame) -> Option<BindingOutcome> {
        let sessions = crate::registry::read_session_entries(&self.sessions_dirs);
        let matching: Vec<_> = sessions
            .into_iter()
            .filter(|s| s.session_id == frame.session)
            .collect();
        if matching.is_empty() {
            return None;
        }
        if matching.len() > 1 {
            return Some(BindingOutcome::AmbiguousOwners {
                address: matching[0].session_id.clone(),
            });
        }
        let entry = &matching[0];
        let Some(owner) = frame.owner else {
            return Some(BindingOutcome::Unverified {
                identified_address: Some(entry.session_id.clone()),
            });
        };
        // `procStart` is the process start token; `startedAt` is wall-clock milliseconds.
        let owner_start = owner.started_at.to_string();
        let live_root = std::path::Path::new(crate::process::LIVE_PROC_ROOT);
        if entry.pid == owner.pid
            && crate::process::claude_start_token_matches(
                live_root,
                &owner_start,
                &entry.proc_start,
            )
        {
            if !crate::registry::is_pid_live(owner.pid, &entry.proc_start) {
                return Some(BindingOutcome::Unverified {
                    identified_address: Some(entry.session_id.clone()),
                });
            }
            Some(BindingOutcome::Verified {
                address: entry.session_id.clone(),
                incarnation: owner.started_at.max(1),
                owner,
                has_pending_wake: false,
            })
        } else {
            Some(BindingOutcome::StaleOwner)
        }
    }
}

impl OwnerResolver for DbOwnerResolver {
    fn resolve(&self, conn: &Connection, frame: &ActivityFrame) -> BindingOutcome {
        match frame.harness {
            ActivityHarness::Codex => match Self::resolve_codex(conn, frame) {
                Ok(Some(outcome)) => outcome,
                Ok(None) => BindingOutcome::Unverified {
                    identified_address: None,
                },
                Err(_) => BindingOutcome::RegistryUnavailable {
                    identified_address: None,
                },
            },
            ActivityHarness::Claude => {
                self.resolve_claude(frame)
                    .unwrap_or(BindingOutcome::Unverified {
                        identified_address: None,
                    })
            }
            _ => {
                // In-process / agy bindings verify owner pid + start time when present.
                let Some(owner) = frame.owner else {
                    return BindingOutcome::Unverified {
                        identified_address: Some(frame.session.clone()),
                    };
                };
                if !crate::registry::is_pid_live(owner.pid, &owner.started_at.to_string()) {
                    return BindingOutcome::Unverified {
                        identified_address: Some(frame.session.clone()),
                    };
                }
                BindingOutcome::Verified {
                    address: frame.session.clone(),
                    incarnation: owner.started_at.max(1),
                    owner,
                    has_pending_wake: false,
                }
            }
        }
    }

    fn is_owner_live(&self, owner: OwnerProof) -> bool {
        crate::registry::is_pid_live(owner.pid, &owner.started_at.to_string())
    }
}

#[derive(Clone)]
pub struct ActivityRuntime {
    pub engine: Arc<Mutex<ActivityEngine>>,
    pub tx: tokio::sync::mpsc::Sender<ActivityFrame>,
}

struct RuntimeEntry {
    db: std::sync::Weak<Mutex<Connection>>,
    runtime: ActivityRuntime,
}

static RUNTIMES: LazyLock<Mutex<HashMap<usize, RuntimeEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn register_runtime(db: &Arc<Mutex<Connection>>, runtime: ActivityRuntime) {
    if let Ok(mut map) = RUNTIMES.lock() {
        map.retain(|_, entry| entry.db.strong_count() > 0);
        map.insert(
            Arc::as_ptr(db) as usize,
            RuntimeEntry {
                db: Arc::downgrade(db),
                runtime,
            },
        );
    }
}

pub fn unregister_runtime(db: &Arc<Mutex<Connection>>) {
    if let Ok(mut map) = RUNTIMES.lock() {
        map.remove(&(Arc::as_ptr(db) as usize));
    }
}

pub fn runtime_for_db(db: &Arc<Mutex<Connection>>) -> Option<ActivityRuntime> {
    RUNTIMES.lock().ok().and_then(|map| {
        map.get(&(Arc::as_ptr(db) as usize))
            .map(|e| e.runtime.clone())
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PollActivity {
    descriptor: ActivityDescriptor,
    reported_ms: i64,
}

fn poll_clock(at: std::time::Instant) -> i64 {
    static ORIGIN: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    at.saturating_duration_since(*ORIGIN).as_millis() as i64
}

fn save_poll_activity(
    conn: &Connection,
    address: &str,
    report: &PollActivity,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE plugin_sessions SET activity = ?1 WHERE address = ?2",
        params![
            serde_json::to_string(report)
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?,
            address
        ],
    )?;
    Ok(())
}

pub(crate) fn record_poll_activity(
    conn: &mut Connection,
    connection: &str,
    session: &str,
    address: &str,
    state: ActivityState,
    now: i64,
) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    let Some(previous) = tx
        .query_row(
            "SELECT activity FROM plugin_sessions WHERE conn = ?1 AND session = ?2 AND address = ?3",
            params![connection, session, address],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    let (epoch, _) = store::ensure_meta(&tx)?;
    let reported_ms = poll_clock(std::time::Instant::now());
    let previous = previous
        .and_then(|value| serde_json::from_str::<PollActivity>(&value).ok())
        .filter(|value| value.descriptor.state_epoch == epoch && value.descriptor.state == state);
    if previous.as_ref().is_some_and(|value| {
        reported_ms.saturating_sub(value.reported_ms)
            < model::ACTIVITY_FRESH_PERSIST_INTERVAL_SECS * 1000
    }) {
        return Ok(true);
    }
    // Reserve the next revision for Working expiry so inventory never writes SQLite.
    let reserves_expiry = state == ActivityState::Working;
    let revision = store::advance_revision(&tx, if reserves_expiry { 2 } else { 1 })?;
    let report = PollActivity {
        descriptor: ActivityDescriptor {
            state,
            block: None,
            reason: None,
            state_epoch: epoch,
            incarnation: 1,
            revision: revision - u64::from(reserves_expiry),
            changed_at: previous.map_or(now, |value| value.descriptor.changed_at),
            fresh_at: now,
        },
        reported_ms,
    };
    save_poll_activity(&tx, address, &report)?;
    tx.commit()?;
    crate::observe::inventory_changed(conn);
    Ok(true)
}

pub(crate) fn poll_snapshot_epoch(db: &Arc<Mutex<Connection>>) -> Result<Option<String>, ()> {
    let Some(runtime) = runtime_for_db(db) else {
        return Ok(None);
    };
    let engine = runtime.engine.try_lock().map_err(|_| ())?;
    Ok(Some(engine.state_epoch.clone()))
}

pub(crate) fn project_poll_activity(
    raw: &str,
    epoch: &str,
    at: std::time::Instant,
) -> Option<ActivityDescriptor> {
    let report: PollActivity = serde_json::from_str(raw).ok()?;
    let mut descriptor = report.descriptor;
    if descriptor.state_epoch != epoch {
        return None;
    }
    let elapsed = std::time::Duration::from_millis(
        poll_clock(at).saturating_sub(report.reported_ms).max(0) as u64,
    );
    if descriptor.state.evidence_expired(elapsed) {
        descriptor.state = ActivityState::Unknown;
        descriptor.reason = Some(ActivityReason::Aged);
        descriptor.changed_at = descriptor
            .fresh_at
            .saturating_add(model::ACTIVITY_STALE_WORKING_SECS as i64);
        descriptor.revision += 1;
    }
    Some(descriptor)
}

pub fn runtime_snapshot_state(
    db: &Arc<Mutex<Connection>>,
    address: &str,
) -> Option<ActivityDescriptor> {
    let rt = runtime_for_db(db)?;
    let guard = rt.engine.lock().ok()?;
    guard.descriptor_for(address)
}

pub(crate) fn runtime_transcript_owner(
    db: &Arc<Mutex<Connection>>,
    address: &str,
) -> Option<(ActivityDescriptor, OwnerProof)> {
    runtime_for_db(db)?
        .engine
        .lock()
        .ok()?
        .transcript_owner(address)
}

pub fn runtime_snapshot_state_with_stop_failure(
    db: &Arc<Mutex<Connection>>,
    address: &str,
) -> Option<(ActivityDescriptor, bool)> {
    let rt = runtime_for_db(db)?;
    let guard = rt.engine.lock().ok()?;
    let desc = guard.descriptor_for(address)?;
    let stop_failed = guard.is_stop_failure(address);
    Some((desc, stop_failed))
}

pub fn runtime_snapshot_activity(db: &Arc<Mutex<Connection>>) -> SnapshotActivity {
    let Some(rt) = runtime_for_db(db) else {
        return SnapshotActivity {
            status: ActivityStatus::Disabled,
            complete: true,
        };
    };
    rt.engine
        .lock()
        .map(|g| g.snapshot_activity())
        .unwrap_or(SnapshotActivity {
            status: ActivityStatus::Disabled,
            complete: false,
        })
}

/// INTERNAL-ONLY: ephemeral hint text recorded for over-cap Claude hooks on an unambiguous live
/// registration. Has no UI or external consumer yet.
pub const INTERNAL_UNVERIFIED_ACTIVITY_HINT_TEXT: &str = "activity received, status unverified";
pub const INTERNAL_UNVERIFIED_ACTIVITY_HINT_TTL: std::time::Duration =
    std::time::Duration::from_secs(30);

#[derive(Default)]
struct UnverifiedHookStatus {
    db: std::sync::Weak<Mutex<Connection>>,
    hints: HashMap<String, std::time::Instant>,
    drops: u64,
}

static UNVERIFIED_HOOK_STATUS: LazyLock<Mutex<HashMap<usize, UnverifiedHookStatus>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// INTERNAL-ONLY: records an ephemeral unverified-activity hint with no UI or external consumer.
pub fn record_internal_unverified_hook_hint(
    db: &Arc<Mutex<Connection>>,
    session_id: &str,
    now: std::time::Instant,
) {
    let key = Arc::as_ptr(db) as usize;
    if let Ok(mut map) = UNVERIFIED_HOOK_STATUS.lock() {
        map.retain(|_, entry| entry.db.strong_count() > 0);
        let entry = map.entry(key).or_insert_with(|| UnverifiedHookStatus {
            db: Arc::downgrade(db),
            ..Default::default()
        });
        entry.hints.retain(|_, exp| *exp > now);
        entry.hints.insert(
            session_id.to_owned(),
            now + INTERNAL_UNVERIFIED_ACTIVITY_HINT_TTL,
        );
    }
}

/// INTERNAL-ONLY: reads the ephemeral unverified-activity hint (test-only consumer).
pub fn internal_unverified_hook_hint(
    db: &Arc<Mutex<Connection>>,
    session_id: &str,
    now: std::time::Instant,
) -> Option<&'static str> {
    let key = Arc::as_ptr(db) as usize;
    let mut map = UNVERIFIED_HOOK_STATUS.lock().ok()?;
    let entry = map.get_mut(&key)?;
    entry.hints.retain(|_, exp| *exp > now);
    entry
        .hints
        .get(session_id)
        .filter(|exp| **exp > now)
        .map(|_| INTERNAL_UNVERIFIED_ACTIVITY_HINT_TEXT)
}

pub fn record_unverified_hook_drop(db: &Arc<Mutex<Connection>>) {
    let key = Arc::as_ptr(db) as usize;
    if let Ok(mut map) = UNVERIFIED_HOOK_STATUS.lock() {
        map.retain(|_, entry| entry.db.strong_count() > 0);
        let entry = map.entry(key).or_insert_with(|| UnverifiedHookStatus {
            db: Arc::downgrade(db),
            ..Default::default()
        });
        entry.drops = entry.drops.saturating_add(1);
    }
}

pub fn unverified_hook_drops(db: &Arc<Mutex<Connection>>) -> u64 {
    let key = Arc::as_ptr(db) as usize;
    UNVERIFIED_HOOK_STATUS
        .lock()
        .ok()
        .and_then(|map| map.get(&key).map(|e| e.drops))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        conn
    }

    #[test]
    fn runtimes_new_database_never_inherits_a_freed_ones_runtime() {
        for _ in 0..64 {
            let freed = Arc::new(Mutex::new(test_db()));
            let engine = Arc::new(Mutex::new(ActivityEngine::disabled()));
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            register_runtime(&freed, ActivityRuntime { engine, tx });
            assert!(runtime_for_db(&freed).is_some());
            drop(freed);

            let fresh = Arc::new(Mutex::new(test_db()));
            assert!(
                runtime_for_db(&fresh).is_none(),
                "fresh database inherited freed database's activity runtime"
            );
        }
    }

    #[test]
    fn unverified_hook_status_new_database_never_inherits_a_freed_ones_entry() {
        let now = std::time::Instant::now();
        for _ in 0..64 {
            let freed = Arc::new(Mutex::new(test_db()));
            record_internal_unverified_hook_hint(&freed, "sess-1", now);
            record_unverified_hook_drop(&freed);
            assert!(internal_unverified_hook_hint(&freed, "sess-1", now).is_some());
            assert_eq!(unverified_hook_drops(&freed), 1);
            drop(freed);

            let fresh = Arc::new(Mutex::new(test_db()));
            assert!(
                internal_unverified_hook_hint(&fresh, "sess-1", now).is_none(),
                "fresh database inherited freed database's unverified hook hint"
            );
            assert_eq!(
                unverified_hook_drops(&fresh),
                0,
                "fresh database inherited freed database's unverified hook drops"
            );
        }
    }
}
