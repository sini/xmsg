//! Staged typed session controls. The journal is the only admission and receipt owner.
use super::*;
use crate::auth::TrustedPrincipal;
use crate::control::WallClock;
use crate::protocol::{EmptyArgs, CONTROL_VERSION};

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS session_control_approvals(
    principal TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    approval TEXT NOT NULL,
    failure TEXT,
    PRIMARY KEY(principal, operation_id)
);";

const APPROVAL_SECONDS: i64 = 30;

#[allow(unused_imports)]
pub(crate) use xmsg::client::session_controls::{
    Approval, Command, CommandAction, CommandResult, Effect, ExecutionRef, Failure,
    SessionControlFrame, SessionControlOp,
};

pub(crate) trait CommandExt {
    fn request(&self, node: &str, deadline: Option<i64>) -> Result<ControlRequest, ErrorCode>;
}

impl CommandExt for Command {
    fn request(&self, node: &str, deadline: Option<i64>) -> Result<ControlRequest, ErrorCode> {
        let (reference, action, target) = match &self.action {
            CommandAction::Stop(reference) => {
                if reference.turn_id.is_some() {
                    return Err(ErrorCode::MalformedFrame);
                }
                (
                    reference,
                    Action::Stop(EmptyArgs {}),
                    Target::Execution {
                        session_id: reference.session_id.clone(),
                        generation: reference.generation,
                    },
                )
            }
            CommandAction::Interrupt(reference) => {
                let turn_id = reference.turn_id.clone().ok_or(ErrorCode::MalformedFrame)?;
                (
                    reference,
                    Action::Interrupt(EmptyArgs {}),
                    Target::Turn {
                        session_id: reference.session_id.clone(),
                        generation: reference.generation,
                        turn_id,
                    },
                )
            }
            CommandAction::Compact(_) => return Err(ErrorCode::NotSupported),
        };
        crate::protocol::token(&reference.node, "node").map_err(|_| ErrorCode::MalformedFrame)?;
        if reference.node != node {
            return Err(ErrorCode::StaleGeneration);
        }
        let request = ControlRequest {
            version: CONTROL_VERSION,
            request_id: self.operation_id.clone(),
            target: Some(target),
            action,
            deadline,
        };
        request.validate().map_err(|_| ErrorCode::MalformedFrame)?;
        Ok(request)
    }
}

fn mapped(code: ErrorCode) -> Result<CommandResult, ErrorCode> {
    let failure = match code {
        ErrorCode::NotFound | ErrorCode::UnknownTarget => Failure::NotFound,
        ErrorCode::RequestConflict => Failure::Conflict,
        ErrorCode::StaleGeneration | ErrorCode::StaleTurn => Failure::Stale,
        ErrorCode::DeadlineExpired => Failure::Expired,
        ErrorCode::GrantDenied
        | ErrorCode::ProfileDenied
        | ErrorCode::CallerScopeUnproven
        | ErrorCode::CallerArtifactUnproven
        | ErrorCode::AttestationUnavailable
        | ErrorCode::AttestationBinding => Failure::Denied,
        ErrorCode::NotSupported => Failure::Unsupported,
        ErrorCode::MalformedFrame => Failure::Invalid,
        other => return Err(other),
    };
    Ok(CommandResult::Failure(failure))
}

fn approval(
    tx: &Transaction<'_>,
    actor: &str,
    id: &str,
) -> Result<Option<(Approval, Option<Failure>)>, ErrorCode> {
    let row: Option<(String, Option<String>)> = tx.query_row(
        "SELECT approval,failure FROM session_control_approvals WHERE principal=?1 AND operation_id=?2",
        params![actor, id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(metadata_error)?;
    row.map(|(approved, failure)| {
        Ok((
            serde_json::from_str(&approved).map_err(storage)?,
            failure
                .map(|value| serde_json::from_str(&value))
                .transpose()
                .map_err(storage)?,
        ))
    })
    .transpose()
}

fn clock_ms(clock: &dyn WallClock) -> Result<i64, ErrorCode> {
    let now = clock.now_ms();
    (now > 0).then_some(now).ok_or(ErrorCode::DeadlineExpired)
}

fn projection(
    tx: &Transaction<'_>,
    principal: &TrustedPrincipal,
    configuration: &OwnerConfig,
    prepared: &Approval,
    failure: Option<Failure>,
    check_read: bool,
) -> Result<CommandResult, ErrorCode> {
    let request = prepared.command.request(
        &configuration.local_host,
        Some((prepared.expires_unix_ms / 1000) as i64),
    )?;
    let target = request.target.as_ref().ok_or(ErrorCode::MalformedFrame)?;
    if check_read && !has_current_grant(tx, configuration, principal.id(), Verb::Status, target)? {
        return mapped(ErrorCode::GrantDenied);
    }
    let Some((_, reply)) = replay_stored(tx, principal.id(), &request.request_id)? else {
        return Ok(match failure {
            Some(failure) => CommandResult::Failure(failure),
            None => CommandResult::Prepared(prepared.clone()),
        });
    };
    if reply.receipt.target.as_ref() != Some(target) {
        return mapped(ErrorCode::RequestConflict);
    }
    if let Authorization::Denied { code } = reply.receipt.authorization {
        let code = serde_json::from_value(serde_json::Value::String(code)).map_err(storage)?;
        return mapped(code);
    }
    let Admission::Durable { admission_id, .. } = reply.receipt.admission else {
        return Err(ErrorCode::Storage);
    };
    let admission = admission_id
        .strip_prefix("admission-")
        .and_then(|id| id.parse::<i64>().ok())
        .ok_or(ErrorCode::Storage)?;
    let payload: String = tx
        .query_row(
            "SELECT payload FROM admissions WHERE id=?1 AND principal=?2 AND request_id=?3",
            params![admission, principal.id(), request.request_id],
            |row| row.get(0),
        )
        .map_err(metadata_error)?;
    if serde_json::from_str::<ControlRequest>(&payload).map_err(storage)? != request {
        return mapped(ErrorCode::RequestConflict);
    }
    let observed = if matches!(request.action, Action::Stop(_)) {
        let (session, generation) = execution_parts(target)?;
        let (operation, ended): (Option<String>, bool) = tx.query_row(
            "SELECT (SELECT operation FROM execution_effects WHERE admission_id=?1),
                    EXISTS(SELECT 1 FROM execution_effects f JOIN executions e ON e.identity=f.identity
                           WHERE f.admission_id=?1 AND f.operation='stop' AND e.state='stopped'
                             AND e.session_id=?2 AND e.generation=?3)",
            params![admission, session, sql_u64(generation)?],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).map_err(metadata_error)?;
        match (operation.as_deref(), ended) {
            (Some("stop"), true) => ObservedEffect::Ended,
            (Some("stop"), false) => ObservedEffect::Unknown {
                reason: "stop outcome unproved".into(),
            },
            (Some("stop_refused"), _) => {
                return Ok(CommandResult::Receipt {
                    command: prepared.command.clone(),
                    effect: Effect::Refused,
                })
            }
            _ => ObservedEffect::NotObserved,
        }
    } else {
        let native: Option<String> = tx
            .query_row(
                "SELECT state FROM native_operations WHERE admission_id=?1",
                [admission],
                |row| row.get(0),
            )
            .optional()
            .map_err(metadata_error)?;
        match native.as_deref() {
            Some("submitting" | "submitted" | "unknown") => ObservedEffect::Unknown {
                reason: "interrupt quiescence unproved".into(),
            },
            Some("refused" | "not_supported" | "not_written") => {
                return Ok(CommandResult::Receipt {
                    command: prepared.command.clone(),
                    effect: Effect::Refused,
                })
            }
            _ => ObservedEffect::NotObserved,
        }
    };
    let effect = match observed {
        ObservedEffect::Ended => Effect::Confirmed,
        ObservedEffect::Unknown { .. } => Effect::Unknown,
        _ => Effect::Admitted,
    };
    Ok(CommandResult::Receipt {
        command: prepared.command.clone(),
        effect,
    })
}

fn execution_parts(target: &Target) -> Result<(&str, u64), ErrorCode> {
    match target {
        Target::Execution {
            session_id,
            generation,
        }
        | Target::Turn {
            session_id,
            generation,
            ..
        } => Ok((session_id, *generation)),
        _ => Err(ErrorCode::MalformedFrame),
    }
}

fn control_digest(
    request: &ControlRequest,
    remote: Option<&crate::control::RemoteCaller>,
) -> Result<String, ErrorCode> {
    match remote {
        Some(remote) => remote_input_digest(request, remote),
        None => input_digest(request),
    }
}

pub(crate) trait ApprovalExt {
    fn admission_digest(
        &self,
        node: &str,
        remote: Option<&crate::control::RemoteCaller>,
    ) -> Result<String, ErrorCode>;
}

impl ApprovalExt for Approval {
    fn admission_digest(
        &self,
        node: &str,
        remote: Option<&crate::control::RemoteCaller>,
    ) -> Result<String, ErrorCode> {
        control_digest(
            &self
                .command
                .request(node, Some((self.expires_unix_ms / 1000) as i64))?,
            remote,
        )
    }
}

pub(crate) fn frame_digest(frame: &SessionControlFrame) -> Result<String, ErrorCode> {
    match &frame.session_control {
        SessionControlOp::Commit(approval) => {
            if matches!(approval.command.action, CommandAction::Compact(_)) {
                let bytes = serde_json::to_vec(&(
                    "executor-session-control-v1",
                    &frame.session_control,
                    &frame.remote,
                ))
                .map_err(storage)?;
                return Ok(hex::encode(Sha256::digest(bytes)));
            }
            let node = match &approval.command.action {
                CommandAction::Stop(reference) | CommandAction::Interrupt(reference) => {
                    &reference.node
                }
                CommandAction::Compact(c) => &c.execution.node,
            };
            approval.admission_digest(node, frame.remote.as_ref())
        }
        SessionControlOp::Prepare(_) | SessionControlOp::Lookup { .. } => {
            let bytes = serde_json::to_vec(&(
                "executor-session-control-v1",
                &frame.session_control,
                &frame.remote,
            ))
            .map_err(storage)?;
            Ok(hex::encode(Sha256::digest(bytes)))
        }
    }
}

fn compaction_receipt_to_result(
    command: Command,
    actor: &str,
    receipt: compaction::Receipt,
) -> Result<CommandResult, ErrorCode> {
    use xmsg::client::session_controls::CompactionOutcome;
    let (effect, outcome) = match receipt {
        compaction::Receipt::Prepared(review) => {
            return Ok(CommandResult::Prepared(Approval {
                command,
                intent: review.digest()?.into_bytes(),
                expires_unix_ms: u64::try_from(review.expires).unwrap_or(0),
            }));
        }
        compaction::Receipt::Submitting | compaction::Receipt::Unknown => {
            (Effect::Unknown, CompactionOutcome::Unknown)
        }
        compaction::Receipt::Submitted {
            thread_id,
            ack_at_ms,
        } => (
            Effect::Submitted,
            CompactionOutcome::Submitted {
                thread_id,
                ack_at_ms,
            },
        ),
        compaction::Receipt::NotWritten => (Effect::Refused, CompactionOutcome::NotWritten),
        compaction::Receipt::Completed(done) => (
            Effect::Confirmed,
            CompactionOutcome::Completed {
                previous_context_epoch: done.before,
                context_epoch: done.after,
                marker_id: done.marker_id,
                observed_unix_ms: done.at_ms.max(0) as u64,
            },
        ),
    };
    Ok(CommandResult::Compaction(Box::new(
        xmsg::client::session_controls::CompactionReceipt {
            command,
            actor: actor.to_string(),
            effect,
            outcome,
        },
    )))
}

#[cfg(test)]
std::thread_local! {
    static TEST_RUNTIME_ROOT: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestRuntimeRootGuard;

#[cfg(test)]
impl TestRuntimeRootGuard {
    pub(crate) fn set(root: std::path::PathBuf) -> Self {
        TEST_RUNTIME_ROOT.with(|cell| *cell.borrow_mut() = Some(root));
        Self
    }
}

#[cfg(test)]
impl Drop for TestRuntimeRootGuard {
    fn drop(&mut self) {
        TEST_RUNTIME_ROOT.with(|cell| *cell.borrow_mut() = None);
    }
}

fn resolve_runtime_root(
    policy: Option<&std::sync::Arc<crate::runtime_policy::RuntimePolicy>>,
) -> Option<std::path::PathBuf> {
    if let Some(p) = policy {
        return Some(p.configuration.paths.runtime_root.clone());
    }
    #[cfg(test)]
    if let Some(root) = TEST_RUNTIME_ROOT.with(|cell| cell.borrow().clone()) {
        return Some(root);
    }
    None
}

fn session_harness(
    db: &rusqlite::Connection,
    session: &str,
) -> std::result::Result<Option<crate::protocol::Harness>, ErrorCode> {
    let raw: Option<String> = db
        .query_row(
            "SELECT resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"'",
            [session],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    let dispatch = raw
        .map(|s| serde_json::from_str::<crate::capability::ResolvedDispatch>(&s).map_err(storage))
        .transpose()?;
    Ok(dispatch.map(|d| d.harness))
}

fn check_compact_target(
    db: &rusqlite::Connection,
    cfg: &OwnerConfig,
    session: &str,
    generation: u64,
) -> std::result::Result<
    std::result::Result<
        crate::lifecycle::NativeBinding,
        xmsg::client::session_controls::CompactUnsupportedKind,
    >,
    ErrorCode,
> {
    use crate::protocol::Harness;
    use xmsg::client::session_controls::CompactUnsupportedKind;
    match session_harness(db, session)? {
        Some(Harness::Codex) => {
            if !cfg.compact_codex_enabled {
                return Ok(Err(CompactUnsupportedKind::DisabledByConfig));
            }
            let binding = crate::lifecycle::binding(db, session, generation)?;
            if binding.native_session_id.is_empty()
                || !compaction::history::is_codex_commit_path_live(db, session, generation)
            {
                return Ok(Err(CompactUnsupportedKind::NoCommitPath));
            }
            Ok(Ok(binding))
        }
        Some(Harness::Claude) => {
            if !cfg.compact_claude_enabled {
                return Ok(Err(CompactUnsupportedKind::DisabledByConfig));
            }
            let binding = crate::lifecycle::binding(db, session, generation)?;
            if binding.native_session_id.is_empty() {
                return Ok(Err(CompactUnsupportedKind::NoControl));
            }
            if !compaction::claude_compact_advertised(
                db,
                session,
                generation,
                &binding.native_session_id,
            ) {
                return Ok(Err(CompactUnsupportedKind::MethodNotAdvertised));
            }
            Ok(Ok(binding))
        }
        _ => Ok(Err(CompactUnsupportedKind::NotManaged)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubmitOutcome {
    Unknown,
    NotWritten,
    Submitted,
}

struct ManagedCompactManager<'a> {
    db: &'a rusqlite::Connection,
    runtime_root: Option<std::path::PathBuf>,
    identity: crate::execution::ExecutionIdentity,
    thread_id: String,
    now_ms: i64,
    submit_outcome: std::cell::Cell<SubmitOutcome>,
}

impl compaction::Manager for ManagedCompactManager<'_> {
    fn policy(
        &self,
        _: &TrustedPrincipal,
        _: &crate::execution::ExecutionIdentity,
    ) -> std::result::Result<compaction::Policy, ErrorCode> {
        let cfg = config(self.db)?;
        Ok(compaction::Policy {
            gated: cfg.approval.is_some(),
            lease_until_ms: self.now_ms.saturating_add(30_000),
        })
    }

    fn observe(
        &self,
        identity: &crate::execution::ExecutionIdentity,
    ) -> std::result::Result<compaction::Observation, ErrorCode> {
        let running_idle: bool = self
            .db
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM executions e
                    JOIN sessions s ON s.id=e.session_id AND s.generation=e.generation
                    WHERE e.session_id=?1 AND e.generation=?2 AND e.state='running'
                      AND s.active_turn IS NULL
                      AND NOT EXISTS(
                          SELECT 1 FROM interrupts i
                          WHERE i.session_id=e.session_id AND i.generation=e.generation AND i.state='open'
                      )
                )",
                params![identity.session_id, i64::try_from(identity.generation).map_err(storage)?],
                |r| r.get(0),
            )
            .map_err(metadata_error)?;
        let epoch: u64 = self
            .db
            .query_row(
                "SELECT epoch FROM context_epochs WHERE session_id=?1 AND generation=?2 AND continuous=1",
                params![identity.session_id, i64::try_from(identity.generation).map_err(storage)?],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(metadata_error)?
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(1);
        let cfg = config(self.db)?;
        Ok(compaction::Observation {
            revision: compaction::capability_revision(&cfg),
            epoch,
            idle: running_idle,
        })
    }

    fn submit(&self, review: &compaction::Review) {
        let Some(root) = self.runtime_root.as_deref() else {
            return;
        };
        let Ok(digest) = review.digest() else {
            return;
        };
        let sock = crate::supervisor::supervisor_socket(
            root,
            &self.identity.session_id,
            self.identity.generation,
        );
        let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&sock) else {
            return;
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let req = crate::supervisor::SupervisorRequest::Compact {
            identity: self.identity.clone(),
            thread_id: self.thread_id.clone(),
            digest,
        };
        if crate::supervisor::frame_until(&mut stream, &req, deadline).is_err() {
            return;
        }
        if let Ok(hello) = crate::supervisor::read_frame_until::<crate::supervisor::SupervisorHello>(
            &stream, deadline,
        ) {
            self.submit_outcome.set(if hello.compact_not_written {
                SubmitOutcome::NotWritten
            } else {
                SubmitOutcome::Submitted
            });
        }
    }
}

impl Journal {
    pub(crate) fn prepare_session_control(
        &mut self,
        principal: &TrustedPrincipal,
        command: Command,
        clock: &dyn WallClock,
    ) -> Result<CommandResult, ErrorCode> {
        if let CommandAction::Compact(ref args) = command.action {
            let cfg = config(&self.db)?;
            let unsupported = |kind: xmsg::client::session_controls::CompactUnsupportedKind| {
                Ok(CommandResult::Compaction(Box::new(
                    xmsg::client::session_controls::CompactionReceipt {
                        command: command.clone(),
                        actor: principal.id().to_string(),
                        effect: Effect::Refused,
                        outcome: xmsg::client::session_controls::CompactionOutcome::Unsupported(
                            kind,
                        ),
                    },
                )))
            };
            let binding = match check_compact_target(
                &self.db,
                &cfg,
                &args.execution.session_id,
                args.execution.generation,
            )? {
                Ok(b) => b,
                Err(kind) => return unsupported(kind),
            };
            let now_ms = clock_ms(clock)?;
            let compact_cmd = compaction::Command {
                op: command.operation_id.clone(),
                execution: args.execution.clone(),
                epoch: args.expected_context_epoch,
                revision: args.capability_revision.clone(),
                reason: if args.reason == "context_pressure" {
                    compaction::Reason::ContextPressure
                } else {
                    compaction::Reason::Operator
                },
            };
            let runtime_root = resolve_runtime_root(self.runtime_policy.as_ref());
            let receipt = {
                // Observe/policy read through the same SQLite file before compaction::prepare opens immediate tx.
                let ro = rusqlite::Connection::open_with_flags(
                    self.db.path().ok_or(ErrorCode::Storage)?,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .map_err(metadata_error)?;
                let mgr = ManagedCompactManager {
                    db: &ro,
                    runtime_root,
                    identity: binding.identity,
                    thread_id: binding.native_session_id,
                    now_ms,
                    submit_outcome: std::cell::Cell::new(SubmitOutcome::Unknown),
                };
                compaction::prepare(self, principal, compact_cmd, &mgr, clock)?
            };
            return compaction_receipt_to_result(command, principal.id(), receipt);
        }
        let with_runtime = self.runtime_policy.is_some();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        let configuration = config(&tx)?;
        let now = match clock_ms(clock) {
            Ok(now) => now / 1000,
            Err(code) => return mapped(code),
        };
        let expires = now
            .checked_add(APPROVAL_SECONDS)
            .and_then(|at| at.checked_mul(1000))
            .ok_or(ErrorCode::DeadlineExpired)?;
        let request = match command.request(&configuration.local_host, Some(expires / 1000)) {
            Ok(request) => request,
            Err(code) => return mapped(code),
        };
        compaction::require_free_key(&tx, principal.id(), &command.operation_id)?;
        if let Some((existing, failed)) = approval(&tx, principal.id(), &command.operation_id)? {
            if existing.command != command {
                return mapped(ErrorCode::RequestConflict);
            }
            return projection(&tx, principal, &configuration, &existing, failed, true);
        }
        if replay_stored(&tx, principal.id(), &command.operation_id)?.is_some() {
            return mapped(ErrorCode::RequestConflict);
        }
        let (target, _) = match admit_new(
            &tx,
            &configuration,
            principal.id(),
            &request,
            now,
            with_runtime,
            principal.authority_stamp().is_some(),
        ) {
            Ok(allowed) => allowed,
            Err(ErrorCode::UnknownTarget) => return mapped(ErrorCode::StaleGeneration),
            Err(code) => return mapped(code),
        };
        if matches!(request.action, Action::Interrupt(_)) {
            if let Some(runtime) = self.runtime_policy.as_deref() {
                let mut resolved = resolved_for_target(&tx, &target)?;
                if let Err(code) =
                    crate::lifecycle::require_action_capability(&request, &mut resolved).and_then(
                        |()| {
                            runtime.require_at(
                                &resolved,
                                configuration.revision,
                                &|| Ok(now),
                                runtime_disabled(&tx)?,
                            )
                        },
                    )
                {
                    return mapped(code);
                }
            }
        }
        let mut intent = vec![0u8; 16];
        getrandom::fill(&mut intent).map_err(storage)?;
        let prepared = Approval {
            command,
            intent,
            expires_unix_ms: expires as u64,
        };
        tx.execute(
            "INSERT INTO session_control_approvals VALUES (?1,?2,?3,NULL)",
            params![
                principal.id(),
                prepared.command.operation_id,
                serde_json::to_string(&prepared).map_err(storage)?
            ],
        )
        .map_err(metadata_error)?;
        tx.commit().map_err(metadata_error)?;
        Ok(CommandResult::Prepared(prepared))
    }

    pub(crate) fn commit_session_control(
        &mut self,
        principal: &TrustedPrincipal,
        supplied: Approval,
        clock: &dyn WallClock,
    ) -> Result<CommandResult, ErrorCode> {
        if let CommandAction::Compact(ref args) = supplied.command.action {
            let cfg = config(&self.db)?;
            let binding = match check_compact_target(
                &self.db,
                &cfg,
                &args.execution.session_id,
                args.execution.generation,
            )? {
                Ok(b) => b,
                Err(kind) => {
                    return Ok(CommandResult::Compaction(Box::new(
                        xmsg::client::session_controls::CompactionReceipt {
                            command: supplied.command,
                            actor: principal.id().to_string(),
                            effect: Effect::Refused,
                            outcome: xmsg::client::session_controls::CompactionOutcome::Unsupported(
                                kind,
                            ),
                        },
                    )));
                }
            };
            let now_ms = clock_ms(clock)?;
            let op = supplied.command.operation_id.clone();
            let review = match compaction::lookup(self, principal, &op)? {
                compaction::Receipt::Prepared(review) => *review,
                other => {
                    return compaction_receipt_to_result(supplied.command, principal.id(), other)
                }
            };
            let runtime_root = resolve_runtime_root(self.runtime_policy.as_ref());
            let ro = rusqlite::Connection::open_with_flags(
                self.db.path().ok_or(ErrorCode::Storage)?,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(metadata_error)?;
            let mgr = ManagedCompactManager {
                db: &ro,
                runtime_root,
                identity: binding.identity,
                thread_id: binding.native_session_id.clone(),
                now_ms,
                submit_outcome: std::cell::Cell::new(SubmitOutcome::Unknown),
            };
            let receipt = compaction::commit(self, principal, &review, &mgr, clock)?;
            let final_receipt = match mgr.submit_outcome.get() {
                SubmitOutcome::Submitted => {
                    let busy_until = std::time::Instant::now() + std::time::Duration::from_secs(2);
                    loop {
                        match compaction::acknowledge_submitted(
                            self,
                            principal,
                            &op,
                            &binding.native_session_id,
                            now_ms.max(1),
                        ) {
                            Err(ErrorCode::JournalBusy)
                                if std::time::Instant::now() < busy_until =>
                            {
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            other => break other,
                        }
                    }?
                }
                SubmitOutcome::NotWritten => {
                    let busy_until = std::time::Instant::now() + std::time::Duration::from_secs(2);
                    loop {
                        match compaction::mark_not_written(self, principal, &op) {
                            Err(ErrorCode::JournalBusy)
                                if std::time::Instant::now() < busy_until =>
                            {
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            other => break other,
                        }
                    }?
                }
                SubmitOutcome::Unknown => receipt,
            };
            return compaction_receipt_to_result(supplied.command, principal.id(), final_receipt);
        }
        let (prepared, request) = {
            let tx = self.db.transaction().map_err(metadata_error)?;
            let configuration = config(&tx)?;
            let Some((prepared, failed)) =
                approval(&tx, principal.id(), &supplied.command.operation_id)?
            else {
                return mapped(ErrorCode::NotFound);
            };
            if supplied != prepared {
                return mapped(ErrorCode::RequestConflict);
            }
            if failed.is_some()
                || replay_stored(&tx, principal.id(), &prepared.command.operation_id)?.is_some()
            {
                return projection(&tx, principal, &configuration, &prepared, failed, true);
            }
            let request = match prepared.command.request(
                &configuration.local_host,
                Some((prepared.expires_unix_ms / 1000) as i64),
            ) {
                Ok(request) => request,
                Err(code) => return mapped(code),
            };
            (prepared, request)
        };
        let input = control_digest(&request, principal.remote_caller())?;
        if principal.binding().input_digest != input {
            return mapped(ErrorCode::AttestationBinding);
        }
        let caller = self
            .runtime_policy
            .is_some()
            .then(|| self.caller_context(principal));
        let admitted = self.admit_clock(
            principal.id(),
            &input,
            &request,
            &|| {
                let now = clock_ms(clock)?;
                if now as u64 >= prepared.expires_unix_ms {
                    return Err(ErrorCode::DeadlineExpired);
                }
                Ok((now / 1000, now))
            },
            caller,
            Some(principal),
            None,
        );
        match admitted {
            Ok(_) => {
                let tx = self.db.transaction().map_err(metadata_error)?;
                projection(&tx, principal, &config(&tx)?, &prepared, None, false)
            }
            Err(code) => {
                let result = mapped(code)?;
                if let CommandResult::Failure(failure) = result {
                    self.db.execute(
                        "UPDATE session_control_approvals SET failure=?1 WHERE principal=?2 AND operation_id=?3",
                        params![serde_json::to_string(&failure).map_err(storage)?, principal.id(), prepared.command.operation_id],
                    ).map_err(metadata_error)?;
                }
                Ok(result)
            }
        }
    }

    pub(crate) fn lookup_session_control(
        &mut self,
        principal: &TrustedPrincipal,
        operation_id: &str,
    ) -> Result<CommandResult, ErrorCode> {
        if crate::protocol::token(operation_id, "operation_id").is_err() {
            return mapped(ErrorCode::MalformedFrame);
        }
        let tx = self.db.transaction().map_err(metadata_error)?;
        if let Some((prepared, failed)) = approval(&tx, principal.id(), operation_id)? {
            return projection(&tx, principal, &config(&tx)?, &prepared, failed, true);
        }
        drop(tx);
        match compaction::lookup(self, principal, operation_id) {
            Ok(receipt) => {
                let raw: String = self
                    .db
                    .query_row(
                        "SELECT review FROM compactions WHERE actor=? AND op=?",
                        params![principal.id(), operation_id],
                        |r| r.get(0),
                    )
                    .map_err(metadata_error)?;
                let review: compaction::Review = serde_json::from_str(&raw).map_err(storage)?;
                let cmd = Command {
                    operation_id: review.command.op,
                    action: CommandAction::Compact(Box::new(
                        xmsg::client::session_controls::CompactCommandArgs {
                            execution: xmsg::client::session_controls::ExecutionRef {
                                node: review.command.execution.node,
                                session_id: review.command.execution.session_id,
                                generation: review.command.execution.generation,
                                turn_id: review.command.execution.turn_id,
                            },
                            expected_context_epoch: review.command.epoch,
                            capability_revision: review.command.revision,
                            reason: format!("{:?}", review.command.reason),
                        },
                    )),
                };
                compaction_receipt_to_result(cmd, principal.id(), receipt)
            }
            Err(ErrorCode::NotFound) => mapped(ErrorCode::NotFound),
            Err(code) => mapped(code),
        }
    }
}
