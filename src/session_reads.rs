//! In-process reads for the Sessions provider contract.
//!
//! A transport must authorize the reader and selection before calling this service.
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension};

#[cfg(feature = "mc-contracts")]
pub mod requests;

#[allow(clippy::large_enum_variant)] // Generated prost oneofs retain their wire shape.
pub mod wire {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/proto/generated/rust/xmsg/sessions/v1/xmsg.sessions.v1.rs"
    ));
}

/// Server traits only. The collector read listener never mounts Controls.
#[cfg(feature = "mc-contracts")]
pub mod rpc {
    tonic::include_proto!("xmsg.sessions.v1");
}

use wire::{
    command_result::Result as ControlOutput, execution_result::Result as Output, Approval, Command,
    CommandFailure, CommandResult, ExecutionRef, ExecutionResult, ExecutionState, ExecutionStatus,
    OperationKey, ReadFailure, SessionRef,
};

#[derive(Debug, thiserror::Error)]
pub enum Unavailable {
    #[error("session state busy")]
    Busy,
    #[error("session state unreadable")]
    Storage(#[from] rusqlite::Error),
}

pub(crate) struct Observation {
    pub(crate) generation: u64,
    pub(crate) state: ExecutionState,
    pub(crate) context: Option<crate::client::session_controls::ContextProgress>,
    pub(crate) occupancy: Option<crate::client::session_controls::ContextOccupancy>,
}

type Observed = Result<Option<Result<Observation, ReadFailure>>, Unavailable>;

#[derive(Clone, Copy)]
struct LocalView<'a> {
    node_name: &'a str,
    db: &'a std::sync::Arc<std::sync::Mutex<Connection>>,
    sessions_dirs: &'a [std::path::PathBuf],
    agy_config: &'a crate::agy::AgyConfig,
    agy_store: &'a crate::agy::AgyStore,
}

trait Provider: Sync {
    fn read(&self, context: LocalView<'_>, session_id: &str) -> Observed;

    fn prepare(&self, _context: LocalView<'_>, _command: &Command) -> CommandResult {
        control_failure(CommandFailure::Unsupported)
    }

    fn commit(&self, _context: LocalView<'_>, _approval: &Approval) -> CommandResult {
        control_failure(CommandFailure::Unsupported)
    }

    fn lookup_control(&self, _context: LocalView<'_>, _key: &OperationKey) -> CommandResult {
        control_failure(CommandFailure::Unsupported)
    }
}

const PROVIDERS: &[&dyn Provider] = &[&Codex, &DeclaredPoll, &Agy, &Claude, &ExecutorLaunch];

pub struct Sessions<'a> {
    local: LocalView<'a>,
}

impl<'a> Sessions<'a> {
    pub fn local(state: &'a crate::http::AppState) -> Self {
        Self {
            local: LocalView {
                node_name: &state.node_name,
                db: &state.db,
                sessions_dirs: &state.sessions_dirs,
                agy_config: &state.agy_config,
                agy_store: &state.agy_store,
            },
        }
    }

    pub fn local_fed(fed: &'a crate::fed::FedState) -> Self {
        Self {
            local: LocalView {
                node_name: &fed.node_name,
                db: &fed.db,
                sessions_dirs: &fed.sessions_dirs,
                agy_config: &fed.agy_config,
                agy_store: &fed.agy_store,
            },
        }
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

    pub fn prepare(&self, command: &Command) -> Result<CommandResult, Unavailable> {
        let target = match command_execution(command) {
            Ok(target) => target,
            Err(reason) => {
                return Ok(
                    unsupported_compaction(command).unwrap_or_else(|| control_failure(reason))
                )
            }
        };
        let Some(session) = target.session.as_ref() else {
            return Ok(control_failure(CommandFailure::Denied));
        };
        if target.generation == 0 || target.turn_id.as_ref().is_some_and(String::is_empty) {
            return Ok(control_failure(CommandFailure::Denied));
        }
        match self.resolve_provider(session)? {
            Ok((provider, _)) => Ok(provider.prepare(self.local, command)),
            Err(ReadFailure::NotFound) => Ok(control_failure(CommandFailure::NotFound)),
            Err(ReadFailure::Stale) => Ok(control_failure(CommandFailure::Stale)),
            Err(ReadFailure::Unsupported) => Ok(control_failure(CommandFailure::Unsupported)),
            Err(ReadFailure::Denied | ReadFailure::Unspecified) => {
                Ok(control_failure(CommandFailure::Denied))
            }
        }
    }

    pub fn commit(&self, approval: &Approval) -> Result<CommandResult, Unavailable> {
        let Some(command) = approval.command.as_ref() else {
            return Ok(control_failure(CommandFailure::Invalid));
        };
        let target = match command_execution(command) {
            Ok(target) => target,
            Err(reason) => {
                return Ok(
                    unsupported_compaction(command).unwrap_or_else(|| control_failure(reason))
                )
            }
        };
        let Some(session) = target.session.as_ref() else {
            return Ok(control_failure(CommandFailure::Denied));
        };
        match self.resolve_provider(session)? {
            Ok((provider, _)) => Ok(provider.commit(self.local, approval)),
            Err(ReadFailure::NotFound) => Ok(control_failure(CommandFailure::NotFound)),
            Err(ReadFailure::Stale) => Ok(control_failure(CommandFailure::Stale)),
            Err(ReadFailure::Unsupported) => Ok(control_failure(CommandFailure::Unsupported)),
            Err(ReadFailure::Denied | ReadFailure::Unspecified) => {
                Ok(control_failure(CommandFailure::Denied))
            }
        }
    }

    pub fn lookup_control(&self, key: &OperationKey) -> Result<CommandResult, Unavailable> {
        for provider in PROVIDERS {
            let res = provider.lookup_control(self.local, key);
            if !matches!(res.result, Some(ControlOutput::Failure(code)) if code == i32::from(CommandFailure::Unsupported))
            {
                return Ok(res);
            }
        }
        Ok(control_failure(CommandFailure::Unsupported))
    }

    fn resolve_provider(
        &self,
        session: &SessionRef,
    ) -> Result<Result<(&'static dyn Provider, Observation), ReadFailure>, Unavailable> {
        if session.node != self.local.node_name
            || session.session_id.len() > 128
            || session.session_id.trim().is_empty()
        {
            return Ok(Err(ReadFailure::Denied));
        }

        let mut matched: Option<(&'static dyn Provider, Result<Observation, ReadFailure>)> = None;
        for &provider in PROVIDERS {
            if let Some(observed) = provider.read(self.local, &session.session_id)? {
                if matched.is_some() {
                    return Ok(Err(ReadFailure::Denied));
                }
                matched = Some((provider, observed));
            }
        }
        let Some((provider, observed)) = matched else {
            return Ok(Err(ReadFailure::NotFound));
        };
        match observed {
            Ok(obs) => Ok(Ok((provider, obs))),
            Err(reason) => Ok(Err(reason)),
        }
    }

    fn read(
        &self,
        session: &SessionRef,
        exact: Option<&ExecutionRef>,
    ) -> Result<ExecutionResult, Unavailable> {
        let observed = match self.resolve_provider(session)? {
            Ok((_, observed)) => observed,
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
        let execution = ExecutionRef {
            session: Some(session.clone()),
            generation: observed.generation,
            turn_id: None,
        };
        let mut context = wire::ContextStatus::unsupported();
        if let Some(progress) = observed.context.as_ref() {
            context.apply_progress(&execution, progress.clone());
        }
        let occ = observed
            .occupancy
            .or_else(|| observed.context.and_then(|c| c.occupancy));
        context.occupancy = occ.map(to_wire_occupancy);
        Ok(ExecutionResult {
            result: Some(Output::Status(ExecutionStatus {
                execution: Some(execution),
                state: observed.state.into(),
                context: Some(context),
            })),
        })
    }
}

pub(crate) fn to_wire_occupancy(
    occ: crate::client::session_controls::ContextOccupancy,
) -> wire::ContextOccupancy {
    use crate::client::session_controls::{OccupancySource, OccupancySupport, WindowBasis};
    wire::ContextOccupancy {
        used_tokens: occ.used_tokens,
        window_tokens: occ.window_tokens,
        used_ratio: occ.used_ratio,
        basis: match occ.basis {
            WindowBasis::Effective => wire::WindowBasis::Effective.into(),
            WindowBasis::Advertised => wire::WindowBasis::Advertised.into(),
            WindowBasis::CodexNativeBaseline => wire::WindowBasis::CodexNativeBaseline.into(),
            WindowBasis::Unknown => wire::WindowBasis::Unknown.into(),
        },
        source: match occ.source {
            OccupancySource::ClaudeStatusline => wire::OccupancySource::ClaudeStatusline.into(),
            OccupancySource::ClaudeSdkContextUsage => {
                wire::OccupancySource::ClaudeSdkContextUsage.into()
            }
            OccupancySource::CodexTokenUsage => wire::OccupancySource::CodexTokenUsage.into(),
            OccupancySource::Adapter => wire::OccupancySource::Adapter.into(),
            OccupancySource::None => wire::OccupancySource::None.into(),
        },
        support: match occ.support {
            OccupancySupport::Supported => wire::OccupancySupport::Supported.into(),
            OccupancySupport::Unsupported => wire::OccupancySupport::Unsupported.into(),
            OccupancySupport::UnavailableYet => wire::OccupancySupport::UnavailableYet.into(),
        },
        unsupported_reason: occ.unsupported_reason,
        observed_at: occ.observed_at,
        received_at: occ.received_at,
        stale: occ.stale,
        context_epoch: occ.context_epoch,
        native_used_ratio: occ.native_used_ratio,
        native_basis: match occ.native_basis {
            WindowBasis::Effective => wire::WindowBasis::Effective.into(),
            WindowBasis::Advertised => wire::WindowBasis::Advertised.into(),
            WindowBasis::CodexNativeBaseline => wire::WindowBasis::CodexNativeBaseline.into(),
            WindowBasis::Unknown => wire::WindowBasis::Unknown.into(),
        },
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn resolve_session_generation(
    db_arc: &std::sync::Arc<std::sync::Mutex<Connection>>,
    sessions_dirs: &[std::path::PathBuf],
    proc_root: &std::path::Path,
    id: &str,
) -> Option<u64> {
    if let Ok(conn) = db_arc.lock() {
        if let Ok(Some(gen_i64)) = conn
            .query_row(
                "SELECT generation FROM codex_roots WHERE root_id = ?1",
                [id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
        {
            if let Ok(g) = u64::try_from(gen_i64) {
                if g > 0 {
                    return Some(g);
                }
            }
        }
    }
    let entries: Vec<_> = crate::registry::read_session_entries(sessions_dirs)
        .into_iter()
        .filter(|entry| entry.session_id == id)
        .collect();
    if entries.len() == 1 {
        let entry = &entries[0];
        let live_start = crate::process::starttime(proc_root, entry.pid).ok();
        let recorded = (!entry.proc_start.trim().is_empty()).then_some(entry.proc_start.as_str());
        if let Some(witness) = live_start.as_deref().or(recorded) {
            return incarnation_generation(entry.pid, witness, "");
        }
    }
    None
}

fn failure(reason: ReadFailure) -> ExecutionResult {
    ExecutionResult {
        result: Some(Output::Failure(reason.into())),
    }
}

impl wire::ContextStatus {
    pub(crate) fn unsupported() -> Self {
        Self {
            compact: Some(wire::CompactCapability {
                support: wire::compact_capability::Support::Unsupported.into(),
                reason: wire::CompactUnsupportedReason::NoAdapter.into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    pub(crate) fn apply_progress(
        &mut self,
        execution: &wire::ExecutionRef,
        progress: crate::client::session_controls::ContextProgress,
    ) {
        use crate::client::session_controls::{CompactReadiness, CompactUnsupportedKind};
        self.context_epoch = Some(progress.epoch.get());
        self.last_marker = progress.marker_id.map(|id| wire::ContextMarkerRef {
            execution: Some(execution.clone()),
            marker_id: id.to_vec(),
        });
        if let Some(c) = progress.compact {
            let reason = match c.unsupported_reason {
                None => wire::CompactUnsupportedReason::Unspecified,
                Some(CompactUnsupportedKind::NoAdapter) => {
                    wire::CompactUnsupportedReason::NoAdapter
                }
                Some(CompactUnsupportedKind::NoControl) => {
                    wire::CompactUnsupportedReason::NoControl
                }
                Some(CompactUnsupportedKind::IncompatibleRevision) => {
                    wire::CompactUnsupportedReason::IncompatibleRevision
                }
                Some(CompactUnsupportedKind::NoExclusiveBinding) => {
                    wire::CompactUnsupportedReason::NoExclusiveBinding
                }
                Some(CompactUnsupportedKind::NoCompletionEvidence) => {
                    wire::CompactUnsupportedReason::NoCompletionEvidence
                }
                Some(CompactUnsupportedKind::DisabledByConfig) => {
                    wire::CompactUnsupportedReason::DisabledByConfig
                }
                Some(CompactUnsupportedKind::NotManaged) => {
                    wire::CompactUnsupportedReason::NotManaged
                }
                Some(CompactUnsupportedKind::MethodNotAdvertised) => {
                    wire::CompactUnsupportedReason::MethodNotAdvertised
                }
                Some(CompactUnsupportedKind::NoCommitPath) => {
                    wire::CompactUnsupportedReason::NoControl
                }
            };
            let readiness = match c.readiness {
                CompactReadiness::Idle => wire::compact_capability::Readiness::Idle,
                CompactReadiness::Busy => wire::compact_capability::Readiness::Busy,
                CompactReadiness::Uncertain => wire::compact_capability::Readiness::Uncertain,
            };
            self.compact = Some(wire::CompactCapability {
                harness: c.harness,
                adapter_revision: c.adapter_revision,
                support: if c.supported {
                    wire::compact_capability::Support::Supported.into()
                } else {
                    wire::compact_capability::Support::Unsupported.into()
                },
                reason: reason.into(),
                readiness: readiness.into(),
                approval_required: c.approval_required,
                capability_revision: c.capability_revision,
            });
        }
    }
}

pub(crate) fn unsupported_compaction(command: &Command) -> Option<CommandResult> {
    let wire::command::Action::Compact(args) = command.action.as_ref()? else {
        return None;
    };
    Some(CommandResult {
        compaction: Some(wire::CompactionDetail {
            key: command.key.clone(),
            execution: args.execution.clone(),
            expected_context_epoch: args.expected_context_epoch,
            receipt_revision: None,
            outcome: Some(wire::compaction_detail::Outcome::Unsupported(
                wire::CompactUnsupported {
                    harness: None,
                    reason: wire::CompactUnsupportedReason::NoAdapter.into(),
                },
            )),
        }),
        ..control_failure(CommandFailure::Unsupported)
    })
}

fn control_failure(reason: CommandFailure) -> CommandResult {
    CommandResult {
        result: Some(ControlOutput::Failure(reason.into())),
        review_detail: None,
        compaction: None,
    }
}

fn command_execution(command: &Command) -> Result<&ExecutionRef, CommandFailure> {
    match command.action.as_ref().ok_or(CommandFailure::Unsupported)? {
        wire::command::Action::Compact(_)
        | wire::command::Action::DeclineHeldIntent(_)
        | wire::command::Action::DecideRequest(_) => Err(CommandFailure::Unsupported),
        wire::command::Action::Stop(exec) | wire::command::Action::Interrupt(exec) => Ok(exec),
        wire::command::Action::DecidePermission(decide) => {
            if !matches!(
                wire::PermissionDecision::try_from(decide.decision),
                Ok(wire::PermissionDecision::AllowOnce | wire::PermissionDecision::Deny)
            ) || decide.approval_ref.is_empty()
                || decide.approval_ref.len() > 512
                || decide.approval_ref.chars().any(char::is_control)
            {
                return Err(CommandFailure::Invalid);
            }
            decide
                .execution
                .as_ref()
                .filter(|exec| exec.turn_id.as_ref().is_some_and(|turn| !turn.is_empty()))
                .ok_or(CommandFailure::Invalid)
        }
    }
}

fn incarnation_generation(pid: u32, start: &str, extra: &str) -> Option<u64> {
    if pid == 0 || start.trim().is_empty() {
        return None;
    }
    let mut h: u64 = 0xcbf29ce484222325;
    for b in pid.to_le_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    for b in start.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    if !extra.is_empty() {
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
        for b in extra.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    Some(h | 1)
}

fn db(state: LocalView<'_>) -> Result<MutexGuard<'_, Connection>, Unavailable> {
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

fn codex_record(state: LocalView<'_>, id: &str) -> Result<Option<CodexRecord>, Unavailable> {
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
    fn read(&self, local: LocalView<'_>, id: &str) -> Observed {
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
                local.db,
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

        let occupancy = db(local)
            .ok()
            .and_then(|conn| {
                crate::usage::load_context_occupancy(&conn, id, generation, now_ms())
                    .ok()
                    .flatten()
            })
            .unwrap_or_else(|| {
                crate::client::session_controls::ContextOccupancy::unavailable_yet(None, None)
            });

        Ok(Some(Ok(Observation {
            generation,
            state,
            context: None,
            occupancy: Some(occupancy),
        })))
    }
}

struct DeclaredPoll;

impl Provider for DeclaredPoll {
    fn read(&self, local: LocalView<'_>, id: &str) -> Observed {
        let registry = crate::harnesses::for_db(local.db);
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
            let epoch = crate::activity::poll_snapshot_epoch(local.db)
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
            context: None,
            generation: 1,
            state,
            occupancy: Some(
                crate::client::session_controls::ContextOccupancy::unsupported(
                    "declared poll does not expose context occupancy",
                ),
            ),
        })))
    }
}

struct Agy;

impl Provider for Agy {
    fn read(&self, local: LocalView<'_>, id: &str) -> Observed {
        let info = {
            let store = local.agy_store.read().unwrap();
            store
                .get(id)
                .or_else(|| store.values().find(|info| info.conversation_id == id))
                .cloned()
        };
        if let Some(info) = info {
            let Some(generation) = incarnation_generation(info.pid, &info.starttime, &info.reg)
            else {
                return Ok(Some(Err(ReadFailure::Unsupported)));
            };
            let state = if crate::agy::is_agy_session_alive(&local.agy_config.proc_root, &info) {
                ExecutionState::Running
            } else {
                ExecutionState::Exited
            };
            return Ok(Some(Ok(Observation {
                generation,
                state,
                context: None,
                occupancy: Some(
                    crate::client::session_controls::ContextOccupancy::unsupported(
                        "agy does not expose context occupancy",
                    ),
                ),
            })));
        }

        let seen: Option<String> = db(local)?
            .query_row(
                "SELECT harness FROM instance_seen WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        if seen.as_deref() == Some("agy") {
            return Ok(Some(Err(ReadFailure::Unsupported)));
        }
        Ok(None)
    }
}

struct Claude;

impl Provider for Claude {
    fn read(&self, local: LocalView<'_>, id: &str) -> Observed {
        let entries: Vec<_> = crate::registry::read_session_entries(&local.sessions_dirs)
            .into_iter()
            .filter(|entry| entry.session_id == id)
            .collect();
        if let Some(entry) = entries.first() {
            if entries.len() > 1 {
                return Ok(Some(Err(ReadFailure::Denied)));
            }
            let live_start = crate::process::starttime(&local.agy_config.proc_root, entry.pid).ok();
            let recorded =
                (!entry.proc_start.trim().is_empty()).then_some(entry.proc_start.as_str());
            let (witness, state) = match (&live_start, recorded) {
                (Some(live), Some(recorded)) if live == recorded => {
                    (live.as_str(), ExecutionState::Running)
                }
                (Some(live), None) => (live.as_str(), ExecutionState::Running),
                (_, Some(recorded)) => (recorded, ExecutionState::Exited),
                (None, None) => return Ok(Some(Err(ReadFailure::Unsupported))),
            };
            let Some(generation) = incarnation_generation(entry.pid, witness, "") else {
                return Ok(Some(Err(ReadFailure::Unsupported)));
            };
            let occupancy = db(local)
                .ok()
                .and_then(|conn| {
                    crate::usage::load_context_occupancy(&conn, id, generation, now_ms())
                        .ok()
                        .flatten()
                })
                .unwrap_or_else(|| {
                    crate::client::session_controls::ContextOccupancy::unavailable_yet(None, None)
                });
            return Ok(Some(Ok(Observation {
                generation,
                state,
                context: None,
                occupancy: Some(occupancy),
            })));
        }

        let seen: Option<String> = db(local)?
            .query_row(
                "SELECT harness FROM instance_seen WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        if seen.as_deref() == Some("claude") {
            return Ok(Some(Err(ReadFailure::Unsupported)));
        }
        Ok(None)
    }
}

struct ExecutorLaunch;

impl Provider for ExecutorLaunch {
    fn read(&self, local: LocalView<'_>, id: &str) -> Observed {
        Ok(crate::session_launches::execution_observation(local.db, id)?.map(Ok))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::sync::broadcast;

    fn expected(execution: &ExecutionRef, state: ExecutionState) -> Option<Output> {
        Some(Output::Status(ExecutionStatus {
            execution: Some(execution.clone()),
            state: state.into(),
            context: Some(wire::ContextStatus::unsupported()),
        }))
    }

    fn assert_provider_conforms(
        reader: &Sessions<'_>,
        node: &str,
        id: &str,
        generation: u64,
        state: ExecutionState,
    ) -> ExecutionRef {
        let session = SessionRef {
            node: node.into(),
            session_id: id.into(),
        };
        let exact = ExecutionRef {
            session: Some(session.clone()),
            generation,
            turn_id: None,
        };
        let strip_occupancy = |mut res: Option<Output>| {
            if let Some(Output::Status(ref mut s)) = res {
                if let Some(ref mut c) = s.context {
                    c.occupancy = None;
                }
            }
            res
        };
        assert_eq!(
            strip_occupancy(reader.lookup(&session).unwrap().result),
            expected(&exact, state)
        );
        assert_eq!(
            strip_occupancy(reader.get_execution(&exact).unwrap().result),
            expected(&exact, state)
        );
        let stale = ExecutionRef {
            generation: generation.wrapping_add(1).max(1),
            ..exact.clone()
        };
        assert_eq!(
            reader.get_execution(&stale).unwrap().result,
            Some(Output::Failure(ReadFailure::Stale.into()))
        );
        let missing = SessionRef {
            session_id: "unregistered-fixture".into(),
            ..session
        };
        assert_eq!(
            reader.lookup(&missing).unwrap().result,
            Some(Output::Failure(ReadFailure::NotFound.into()))
        );
        assert_eq!(
            reader
                .get_execution(&ExecutionRef {
                    session: Some(missing),
                    ..exact.clone()
                })
                .unwrap()
                .result,
            Some(Output::Failure(ReadFailure::NotFound.into()))
        );
        assert_eq!(
            reader
                .get_execution(&ExecutionRef {
                    turn_id: Some("unproved-turn".into()),
                    ..exact.clone()
                })
                .unwrap()
                .result,
            Some(Output::Failure(ReadFailure::Unsupported.into()))
        );
        let Some(Output::Status(status)) = reader.get_execution(&exact).unwrap().result else {
            panic!("expected execution status");
        };
        let context = status.context.unwrap();
        assert!(context.context_epoch.is_none() && context.last_marker.is_none());
        let capability = context.compact.unwrap();
        assert_eq!(
            capability.support(),
            wire::compact_capability::Support::Unsupported
        );
        assert_eq!(
            capability.reason(),
            wire::CompactUnsupportedReason::NoAdapter
        );
        assert!(capability.capability_revision.is_empty());
        let compact = Command {
            key: Some(OperationKey {
                operation_id: "compact-off".into(),
            }),
            action: Some(wire::command::Action::Compact(wire::CompactArgs {
                execution: Some(exact.clone()),
                expected_context_epoch: 1,
                capability_revision: vec![1],
                reason: wire::compact_args::Reason::Operator.into(),
            })),
        };
        for response in [
            reader.prepare(&compact).unwrap(),
            reader
                .commit(&Approval {
                    command: Some(compact.clone()),
                    intent: vec![1; 16],
                    expires_unix_ms: u64::MAX,
                })
                .unwrap(),
        ] {
            assert_eq!(
                response.result,
                Some(ControlOutput::Failure(CommandFailure::Unsupported.into()))
            );
            let detail = response.compaction.unwrap();
            assert_eq!(detail.key, compact.key);
            assert_eq!(detail.execution.as_ref(), Some(&exact));
            assert!(detail.receipt_revision.is_none());
            assert!(matches!(
                detail.outcome,
                Some(wire::compaction_detail::Outcome::Unsupported(_))
            ));
        }
        for action in [
            wire::command::Action::Stop(exact.clone()),
            wire::command::Action::Interrupt(exact.clone()),
            wire::command::Action::DeclineHeldIntent(wire::DeclineHeldIntent {
                authority_id: "sender".into(),
                hold_id: b"r_0123456789abcdef0123456789abcdef".to_vec(),
                hold_revision: vec![7; 32],
            }),
        ] {
            let cmd = Command {
                key: Some(OperationKey {
                    operation_id: "op-conformance".into(),
                }),
                action: Some(action),
            };
            assert_eq!(
                reader.prepare(&cmd).unwrap().result,
                Some(ControlOutput::Failure(CommandFailure::Unsupported.into()))
            );
            assert_eq!(
                reader
                    .commit(&Approval {
                        command: Some(cmd),
                        intent: vec![],
                        expires_unix_ms: 0,
                    })
                    .unwrap()
                    .result,
                Some(ControlOutput::Failure(CommandFailure::Unsupported.into()))
            );
        }
        assert_eq!(
            reader
                .lookup_control(&OperationKey {
                    operation_id: "op-conformance".into(),
                })
                .unwrap()
                .result,
            Some(ControlOutput::Failure(CommandFailure::Unsupported.into()))
        );
        exact
    }

    fn write_proc(proc_root: &std::path::Path, pid: u32, start: &str, name: &str) {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            format!("{pid} ({name}) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start} 0 0 0 0 0 0 0 0 0 0\n"),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn session_reads_and_controls_conform_across_all_providers() {
        let tmp = tempfile::tempdir().unwrap();
        let proc_root = tmp.path().join("proc");
        let sess_dir = tmp.path().join("sessions");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(&sess_dir).unwrap();

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        let db = Arc::new(Mutex::new(conn));
        let agy_config = crate::agy::AgyConfig {
            proc_root: proc_root.clone(),
            ..Default::default()
        };
        let state = Arc::new(crate::http::AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![sess_dir.clone()],
            agy_config,
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: broadcast::channel(16).0,
            node_name: "test-node".into(),
            max_body: 65536,
            request_counter: std::sync::atomic::AtomicU64::new(1),
            db: db.clone(),
            notify_tx: broadcast::channel(16).0,
            reply_ttl: Duration::from_secs(3600),
            idempotency_ttl: Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
            fed_state: None,
        });
        let descriptors = tmp.path().join("harnesses.json");
        std::fs::write(
            &descriptors,
            r#"{"harnesses":{"probe":{"delivery_mode":"poll"}}}"#,
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&descriptors, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        crate::harnesses::init_for_state(
            &state,
            crate::harnesses::HarnessRegistry::load_file(descriptors).unwrap(),
        );
        let reader = Sessions::local(&state);

        // 1. Codex provider: exact match + replacement -> old ref Stale.
        let codex_id = "codex-conformance";
        write_proc(&proc_root, 41001, "100", "codex");
        {
            let conn = db.lock().unwrap();
            conn.execute(
                "INSERT INTO codex_roots (root_id, codex_home, owner_pid, owner_starttime, generation, label, registered_at, active, revoked, restart_pending)
                 VALUES (?1, '/tmp/codex', 41001, '100', 2, 'codex', 1000, 0, 0, 0)",
                [codex_id],
            )
            .unwrap();
        }
        let codex_old =
            assert_provider_conforms(&reader, "test-node", codex_id, 2, ExecutionState::Exited);
        {
            let conn = db.lock().unwrap();
            conn.execute(
                "UPDATE codex_roots SET generation = 3 WHERE root_id = ?1",
                [codex_id],
            )
            .unwrap();
        }
        assert_eq!(
            reader.get_execution(&codex_old).unwrap().result,
            Some(Output::Failure(ReadFailure::Stale.into()))
        );

        // 2. DeclaredPoll provider: exact match + replacement (new reg) -> old ref or replaced unknown.
        let poll_id = "poll-conformance";
        write_proc(&proc_root, 41002, "200", "probe");
        {
            let conn = db.lock().unwrap();
            crate::storage::mark_live(&conn, poll_id, "probe", 1000).unwrap();
            conn.execute(
                "INSERT INTO plugin_procs (conn, pid, starttime) VALUES ('c1', 41002, '200')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO plugin_sessions (address, conn, harness, session, registered_at, pid, reg) VALUES (?1, 'c1', 'probe', 's1', 1000, 41002, 'reg1')",
                [poll_id],
            )
            .unwrap();
        }
        let _poll_ref =
            assert_provider_conforms(&reader, "test-node", poll_id, 1, ExecutionState::Unknown);

        // 3. Agy provider: exact match + replacement (new PID/starttime) -> old ref Stale.
        let agy_id = "agy-conformance";
        write_proc(&proc_root, 41003, "300", "agy");
        let mut agy_info =
            crate::agy::AgySessionInfo::new(agy_id.into(), 41003, "300".into(), None);
        let agy_gen1 = incarnation_generation(41003, "300", &agy_info.reg).unwrap();
        state
            .agy_store
            .write()
            .unwrap()
            .insert(agy_info.session_key.clone(), agy_info.clone());
        let agy_old = assert_provider_conforms(
            &reader,
            "test-node",
            agy_id,
            agy_gen1,
            ExecutionState::Running,
        );
        write_proc(&proc_root, 41004, "301", "agy");
        agy_info.pid = 41004;
        agy_info.starttime = "301".into();
        state
            .agy_store
            .write()
            .unwrap()
            .insert(agy_info.session_key.clone(), agy_info);
        assert_eq!(
            reader.get_execution(&agy_old).unwrap().result,
            Some(Output::Failure(ReadFailure::Stale.into()))
        );

        // 4. Claude provider: exact match + resume in new process -> old ref Stale.
        let claude_id = "11111111-1111-1111-1111-111111111111";
        let claude_sock = tmp.path().join("claude.sock");
        write_proc(&proc_root, 41005, "400", "claude");
        let claude_file = sess_dir.join("41005.json");
        std::fs::write(
            &claude_file,
            serde_json::json!({
                "pid": 41005,
                "sessionId": claude_id,
                "cwd": "/tmp",
                "status": "idle",
                "kind": "interactive",
                "startedAt": 1000,
                "updatedAt": 1000,
                "procStart": "400",
                "messagingSocketPath": claude_sock,
            })
            .to_string(),
        )
        .unwrap();
        let claude_gen1 = incarnation_generation(41005, "400", "").unwrap();
        let claude_old = assert_provider_conforms(
            &reader,
            "test-node",
            claude_id,
            claude_gen1,
            ExecutionState::Running,
        );
        // Resume same sessionId in a new process.
        write_proc(&proc_root, 41006, "401", "claude");
        std::fs::write(
            &claude_file,
            serde_json::json!({
                "pid": 41006,
                "sessionId": claude_id,
                "cwd": "/tmp",
                "status": "idle",
                "kind": "interactive",
                "startedAt": 1001,
                "updatedAt": 1001,
                "procStart": "401",
                "messagingSocketPath": claude_sock,
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            reader.get_execution(&claude_old).unwrap().result,
            Some(Output::Failure(ReadFailure::Stale.into()))
        );

        // 5. Unsupported exact-execution when no incarnation witness exists (exited in instance_seen only).
        {
            let conn = db.lock().unwrap();
            crate::storage::mark_live(&conn, "agy-no-witness", "agy", 1000).unwrap();
            crate::storage::mark_live(&conn, "claude-no-witness", "claude", 1000).unwrap();
        }
        for id in ["agy-no-witness", "claude-no-witness"] {
            assert_eq!(
                reader
                    .get_execution(&ExecutionRef {
                        session: Some(SessionRef {
                            node: "test-node".into(),
                            session_id: id.into(),
                        }),
                        generation: 1,
                        turn_id: None,
                    })
                    .unwrap()
                    .result,
                Some(Output::Failure(ReadFailure::Unsupported.into()))
            );
        }
    }

    #[test]
    fn launch_then_get_execution_by_receipt_id_is_found() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sock = tmp.path().canonicalize().unwrap().join("exec.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let status_state = Arc::new(Mutex::new("running".to_string()));
        let status_state_srv = status_state.clone();
        let srv = std::thread::spawn(move || {
            for stream in listener.incoming().take(3) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let verb = req["request"]["verb"].as_str().unwrap_or("");
                let resp = if verb == "dispatch" {
                    serde_json::json!({
                        "status": "ok",
                        "result": {
                            "receipt": {
                                "authorization": {"state": "admitted"},
                                "admission": {"generation": 1}
                            },
                            "dispatch": {"session_id": "session-1"}
                        }
                    })
                } else {
                    let st = status_state_srv.lock().unwrap().clone();
                    serde_json::json!({
                        "status": "ok",
                        "result": {
                            "receipt": {"admission": {"generation": 1}},
                            "status": {"state": st, "session_id":"session-1",
                            "generation":if st=="running"{1}else{2},
                            "context":{"epoch":2,"marker_id":vec![7;16]}}
                        }
                    })
                };
                writeln!(stream, "{resp}").unwrap();
            }
        });

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        let db = Arc::new(Mutex::new(conn));
        crate::session_launches::init_for_db(
            &db,
            crate::session_launches::LaunchExecutorConfig {
                lifecycle_socket: sock.clone(),
            },
        );
        let state = Arc::new(crate::http::AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![],
            agy_config: crate::agy::AgyConfig::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: broadcast::channel(16).0,
            node_name: "test-node".into(),
            max_body: 65536,
            request_counter: std::sync::atomic::AtomicU64::new(1),
            db: db.clone(),
            notify_tx: broadcast::channel(16).0,
            reply_ttl: Duration::from_secs(3600),
            idempotency_ttl: Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
            fed_state: None,
        });

        let launch_res = crate::session_launches::create_launch(
            &db,
            "test-node",
            "lead-node",
            Some(&sock),
            true,
            &wire::LaunchRequest {
                key: Some(wire::OperationKey {
                    operation_id: "op-launch-status".into(),
                }),
                node: "test-node".into(),
                template_id: "codex-worker".into(),
                brief: Some("run".into()),
                lead_address: None,
            },
        );
        let Some(wire::launch_result::Result::Receipt(receipt)) = launch_res.result else {
            panic!("expected launch receipt, got {:?}", launch_res.result);
        };
        let execution = receipt
            .execution
            .expect("admitted launch must carry execution");

        let reader = Sessions::local(&state);
        let Some(Output::Status(status)) = reader.get_execution(&execution).unwrap().result else {
            panic!()
        };
        assert_eq!(status.execution.as_ref(), Some(&execution));
        assert_eq!(status.state, ExecutionState::Running as i32);
        let context = status.context.unwrap();
        assert_eq!(context.context_epoch, Some(2));
        assert_eq!(
            context.last_marker,
            Some(wire::ContextMarkerRef {
                execution: Some(execution.clone()),
                marker_id: vec![7; 16]
            })
        );
        assert_eq!(context.compact, wire::ContextStatus::unsupported().compact);
        // The second status carries another generation's marker.
        *status_state.lock().unwrap() = "exited".to_string();
        assert_eq!(
            reader.get_execution(&execution).unwrap().result,
            expected(&execution, ExecutionState::Exited)
        );

        srv.join().unwrap();
    }

    #[test]
    fn occupancy_per_provider_and_cli_formatting() {
        use crate::client::session_controls::{
            ContextOccupancy, OccupancySource, OccupancySupport, WindowBasis,
        };
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        let db = Arc::new(Mutex::new(conn));
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let sessions_dir = dir.path().join("sessions");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(&sessions_dir).unwrap();
        let agy_config = crate::agy::AgyConfig {
            proc_root: proc_root.clone(),
            ..crate::agy::AgyConfig::default()
        };
        let agy_store = crate::agy::new_agy_store();
        // 1. Agy -> Unsupported.
        let agy_info = crate::agy::AgySessionInfo::new("agy-occ".into(), 4242, "100".into(), None);
        agy_store
            .write()
            .unwrap()
            .insert(agy_info.session_key.clone(), agy_info);
        // 2. Codex -> UnavailableYet before sample, Supported after record.
        {
            let conn = db.lock().unwrap();
            conn.execute(
                "INSERT INTO codex_roots (root_id, codex_home, owner_pid, owner_starttime, generation, label, registered_at, active, revoked, restart_pending)
                 VALUES ('codex-occ', '/tmp/codex', 4343, '200', 1, 'codex', 1000, 0, 0, 0)",
                [],
            )
            .unwrap();
        }
        let reader = Sessions {
            local: LocalView {
                node_name: "test-node",
                db: &db,
                sessions_dirs: std::slice::from_ref(&sessions_dir),
                agy_config: &agy_config,
                agy_store: &agy_store,
            },
        };
        let read_occ = |id: &str| -> wire::ContextOccupancy {
            let res = reader
                .lookup(&SessionRef {
                    node: "test-node".into(),
                    session_id: id.into(),
                })
                .unwrap()
                .result
                .unwrap();
            let Output::Status(st) = res else {
                panic!("expected status");
            };
            st.context.unwrap().occupancy.unwrap()
        };
        let agy_occ = read_occ("agy-occ");
        assert_eq!(agy_occ.support, wire::OccupancySupport::Unsupported as i32);
        assert_eq!(agy_occ.used_ratio, None);
        assert!(crate::session_cli::format_occupancy(Some(&agy_occ)).contains("unsupported"));

        let codex_before = read_occ("codex-occ");
        assert_eq!(
            codex_before.support,
            wire::OccupancySupport::UnavailableYet as i32
        );
        assert_eq!(codex_before.used_ratio, None);
        assert_eq!(
            crate::session_cli::format_occupancy(Some(&codex_before)),
            "context unknown"
        );

        let now_ms = super::now_ms();
        {
            let conn = db.lock().unwrap();
            crate::usage::record_context_occupancy(
                &conn,
                "codex-occ",
                1,
                &ContextOccupancy {
                    used_tokens: Some(52_000),
                    window_tokens: Some(200_000),
                    used_ratio: Some(0.26),
                    basis: WindowBasis::Advertised,
                    source: OccupancySource::CodexTokenUsage,
                    support: OccupancySupport::Supported,
                    unsupported_reason: None,
                    observed_at: Some(now_ms),
                    received_at: Some(now_ms),
                    stale: false,
                    context_epoch: None,
                    native_used_ratio: Some(40_000.0 / 188_000.0),
                    native_basis: WindowBasis::CodexNativeBaseline,
                },
            )
            .unwrap();
        }
        let codex_after = read_occ("codex-occ");
        assert_eq!(
            codex_after.support,
            wire::OccupancySupport::Supported as i32
        );
        assert!(!codex_after.stale);
        let formatted = crate::session_cli::format_occupancy(Some(&codex_after));
        assert_eq!(
            formatted,
            "context 26% of 200k advertised (native 21% codex-native)"
        );
    }
}
