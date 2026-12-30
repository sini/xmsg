//! Staged local Session Manager control. No provider implements this boundary.
use super::*;
use crate::approval::{ApproverSelector, DecisionAuthority, DecisionDoor};
use crate::auth::TrustedPrincipal;
use crate::control::WallClock;
use serde::{Deserialize, Serialize};
use session_controls::ExecutionRef;

#[path = "compaction_history.rs"]
pub(crate) mod history;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS compactions(
 actor TEXT NOT NULL, op TEXT NOT NULL, session_id TEXT NOT NULL, generation INTEGER NOT NULL,
 epoch INTEGER NOT NULL, digest TEXT NOT NULL UNIQUE, review TEXT NOT NULL, state TEXT NOT NULL,
 PRIMARY KEY(actor,op));
CREATE UNIQUE INDEX IF NOT EXISTS compact_active ON compactions(session_id,generation)
 WHERE state IN ('submitting','submitted','unknown');
CREATE TABLE IF NOT EXISTS compact_decisions(
 digest TEXT PRIMARY KEY, authority TEXT NOT NULL, allowed INTEGER NOT NULL,
 decided_ms INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS compact_submissions(
 digest TEXT PRIMARY KEY, thread_id TEXT NOT NULL, ack_at_ms INTEGER NOT NULL);";

type Result<T> = std::result::Result<T, ErrorCode>;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum Reason {
    Operator,
    ContextPressure,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Command {
    pub op: String,
    pub execution: ExecutionRef,
    pub epoch: u64,
    pub revision: Vec<u8>,
    pub reason: Reason,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Review {
    pub command: Command,
    actor: String,
    identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<String>,
    pub(crate) policy: u64,
    gated: bool,
    pub(crate) expires: i64,
    nonce: [u8; 16],
}
impl Review {
    pub fn digest(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(
            serde_json::to_vec(self).map_err(storage)?,
        )))
    }
    pub(crate) fn created_ms(&self) -> i64 {
        self.expires - review_window_ms(self.gated)
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Receipt {
    Prepared(Box<Review>),
    Submitting,
    Submitted { thread_id: String, ack_at_ms: i64 },
    Unknown,
    NotWritten,
    Completed(history::Completion),
}
pub(crate) struct Observation {
    pub revision: Vec<u8>,
    pub epoch: u64,

    pub idle: bool,
}
pub(crate) struct Policy {
    pub gated: bool,
    pub lease_until_ms: i64,
}
// Internal manager hooks, never populated by control callers or provider responses.
pub(crate) trait Manager {
    fn policy(
        &self,
        actor: &TrustedPrincipal,
        identity: &crate::execution::ExecutionIdentity,
    ) -> Result<Policy>;
    // The manager supplies a qualified, leased observation for this exact execution.
    fn observe(&self, identity: &crate::execution::ExecutionIdentity) -> Result<Observation>;
    // A single nonblocking enqueue. An acknowledgement is never completion.
    fn submit(&self, review: &Review);
}

pub(super) fn require_free_key(tx: &Transaction, actor: &str, op: &str) -> Result<()> {
    if tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM compactions WHERE actor=? AND op=?)",
            params![actor, op],
            |r| r.get(0),
        )
        .map_err(metadata_error)?
    {
        return Err(ErrorCode::RequestConflict);
    }
    Ok(())
}

pub(super) fn require_available(tx: &Transaction, target: &Target) -> Result<()> {
    let (session_id, generation) = match target {
        Target::Execution {
            session_id,
            generation,
        }
        | Target::Turn {
            session_id,
            generation,
            ..
        } => (session_id, generation),
        _ => return Ok(()),
    };
    let busy:bool=tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM compactions WHERE session_id=? AND generation=? AND state IN ('submitting','submitted','unknown'))",
        params![session_id,sql_u64(*generation)?],|r|r.get(0),
    ).map_err(metadata_error)?;
    if busy {
        return Err(ErrorCode::AlreadyRunning);
    }
    Ok(())
}

fn target(cmd: &Command) -> Target {
    Target::Execution {
        session_id: cmd.execution.session_id.clone(),
        generation: cmd.execution.generation,
    }
}
fn authorize(
    tx: &Transaction,
    actor: &TrustedPrincipal,
    cmd: &Command,
    verb: Verb,
) -> Result<OwnerConfig> {
    let cfg = config(tx)?;
    if actor.remote_caller().is_some()
        || crate::control::forwarded_namespace(actor.id()).is_some()
        || (cfg.local_host != cmd.execution.node && cmd.execution.node != "local")
        || !has_current_grant(tx, &cfg, actor.id(), verb, &target(cmd))?
    {
        return Err(ErrorCode::GrantDenied);
    }
    Ok(cfg)
}

fn inspect(
    tx: &Transaction,
    actor: &TrustedPrincipal,
    cmd: &Command,
    manager: &dyn Manager,
    clock: &dyn WallClock,
) -> Result<(String, u64, bool)> {
    let cfg = authorize(tx, actor, cmd, Verb::Compact)?;
    let e = &cmd.execution;
    let (generation, turn, profile_id) = session(tx, &e.session_id)?;
    profile(&cfg, &profile_id)?;
    if generation != e.generation {
        return Err(ErrorCode::StaleGeneration);
    }
    if runtime_disabled(tx)? {
        return Err(ErrorCode::ProfileDenied);
    }
    const IDLE: &str =
 "SELECT e.identity FROM executions e JOIN sessions s ON s.id=e.session_id AND s.generation=e.generation
 WHERE e.session_id=?1 AND e.generation=?2 AND e.state='running' AND s.state IN ('running','background')
 AND NOT EXISTS(SELECT 1 FROM native_pending WHERE session_id=?1 AND generation=?2 AND state IN ('pending','decision_recorded','response_submitting','unknown'))
 AND NOT EXISTS(SELECT 1 FROM native_choices WHERE session_id=?1 AND generation=?2 AND state IN ('pending','decision_recorded','response_submitting','unknown'))
 AND NOT EXISTS(SELECT 1 FROM native_operations WHERE session_id=?1 AND generation=?2 AND state IN ('queued','reconnecting','submitting','submitted','unknown'))
 AND NOT EXISTS(SELECT 1 FROM native_content WHERE session_id=?1 AND generation=?2 AND state IN ('queued','submitting','submitted','unknown'))
 AND NOT EXISTS(SELECT 1 FROM admissions WHERE target=?3 AND verb IN ('\"stop\"','\"replace\"'))";
    let identity: String = tx
        .query_row(
            IDLE,
            params![
                e.session_id,
                sql_u64(generation)?,
                serde_json::to_string(&target(cmd)).map_err(storage)?
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?
        .ok_or(ErrorCode::AlreadyRunning)?;
    let id: crate::execution::ExecutionIdentity =
        serde_json::from_str(&identity).map_err(storage)?;
    if id.session_id != e.session_id
        || id.generation != generation
        || id.policy_revision != cfg.revision
    {
        return Err(ErrorCode::StaleGeneration);
    }
    if history::progress(tx, &e.session_id, generation)?.is_none_or(|p| p.epoch.get() != cmd.epoch)
    {
        return Err(ErrorCode::RequestConflict);
    }
    let native = crate::lifecycle::binding(tx, &e.session_id, generation)?;
    if native.identity != id || native.expires_at <= clock.now() {
        return Err(ErrorCode::StaleGeneration);
    }
    let policy = manager.policy(actor, &id)?;
    if clock.now_ms() >= policy.lease_until_ms {
        return Err(ErrorCode::DeadlineExpired);
    }
    let observed = manager.observe(&id)?;
    if turn.is_some() || !observed.idle {
        return Err(ErrorCode::AlreadyRunning);
    }
    if observed.epoch != cmd.epoch || observed.revision != cmd.revision {
        return Err(ErrorCode::RequestConflict);
    }
    Ok((identity, cfg.revision, policy.gated))
}

fn read(tx: &Transaction, actor: &TrustedPrincipal, op: &str) -> Result<(Review, Receipt)> {
    crate::protocol::token(op, "operation_id").map_err(|_| ErrorCode::MalformedFrame)?;
    let (raw, state): (String, String) = tx
        .query_row(
            "SELECT review,state FROM compactions WHERE actor=? AND op=?",
            params![actor.id(), op],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?
        .ok_or(ErrorCode::NotFound)?;
    let review: Review = serde_json::from_str(&raw).map_err(storage)?;
    if review.actor != actor.id() || review.command.op != op {
        return Err(ErrorCode::Storage);
    }
    authorize(tx, actor, &review.command, Verb::Status)?;
    let receipt = match state.as_str() {
        "prepared" => Receipt::Prepared(Box::new(review.clone())),
        "submitting" => Receipt::Submitting,
        "submitted" => {
            let (thread_id, ack_at_ms): (String, i64) = tx
                .query_row(
                    "SELECT thread_id, ack_at_ms FROM compact_submissions WHERE digest=?",
                    [review.digest()?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(metadata_error)?;
            Receipt::Submitted {
                thread_id,
                ack_at_ms,
            }
        }
        "unknown" => Receipt::Unknown,
        "not_written" => Receipt::NotWritten,
        "completed" => Receipt::Completed(history::completion(tx, &review)?),
        _ => return Err(ErrorCode::Storage),
    };
    Ok((review, receipt))
}
fn immediate(j: &mut Journal) -> Result<Transaction<'_>> {
    j.db.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)
}
pub(crate) fn lookup(j: &mut Journal, actor: &TrustedPrincipal, op: &str) -> Result<Receipt> {
    let busy_until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match j.db.transaction().map_err(metadata_error) {
            Ok(tx) => return read(&tx, actor, op).map(|(_, r)| r),
            Err(ErrorCode::JournalBusy) if std::time::Instant::now() < busy_until => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}
pub(crate) const GATED_REVIEW_WINDOW_MS: i64 = 300_000;
pub(crate) const UNGATED_REVIEW_WINDOW_MS: i64 = 30_000;

pub(crate) fn review_window_ms(gated: bool) -> i64 {
    if gated {
        GATED_REVIEW_WINDOW_MS
    } else {
        UNGATED_REVIEW_WINDOW_MS
    }
}

pub(crate) fn prepare(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    cmd: Command,
    manager: &dyn Manager,
    clock: &dyn WallClock,
) -> Result<Receipt> {
    if cmd.execution.turn_id.is_some() || cmd.revision.is_empty() {
        return Err(ErrorCode::MalformedFrame);
    }
    let tx = immediate(j)?;
    authorize(&tx, actor, &cmd, Verb::Status)?;
    authorize(&tx, actor, &cmd, Verb::Compact)?;
    match read(&tx, actor, &cmd.op) {
        Ok((old, state)) => {
            return if cmd == old.command {
                Ok(state)
            } else {
                Err(ErrorCode::RequestConflict)
            }
        }
        Err(ErrorCode::NotFound) => {}
        Err(e) => return Err(e),
    }
    let reserved:bool=tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_control_approvals WHERE principal=? AND operation_id=?)",
        params![actor.id(),cmd.op],|r|r.get(0),
    ).map_err(metadata_error)?;
    if reserved || replay_stored(&tx, actor.id(), &cmd.op)?.is_some() {
        return Err(ErrorCode::RequestConflict);
    }
    require_available(&tx, &target(&cmd))?;
    let (identity, policy, gated) = inspect(&tx, actor, &cmd, manager, clock)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(storage)?;
    let now = clock.now_ms();
    if now <= 0 {
        return Err(ErrorCode::DeadlineExpired);
    }
    let expires = now
        .checked_add(review_window_ms(gated))
        .ok_or(ErrorCode::DeadlineExpired)?;
    let review = Review {
        binding: Some(history::binding_key(&tx, &cmd.execution)?),
        command: cmd,
        actor: actor.id().into(),
        identity,
        policy,
        gated,
        expires,
        nonce,
    };
    let c = &review.command;
    tx.execute(
        "INSERT INTO compactions VALUES(?,?,?,?,?,?,?,'prepared')",
        params![
            actor.id(),
            c.op,
            c.execution.session_id,
            sql_u64(c.execution.generation)?,
            sql_u64(c.epoch)?,
            review.digest()?,
            serde_json::to_string(&review).map_err(storage)?
        ],
    )
    .map_err(metadata_error)?;
    tx.commit().map_err(metadata_error)?;
    Ok(Receipt::Prepared(Box::new(review)))
}

pub(crate) fn prepared_review_by_digest(tx: &Transaction, digest: &str) -> Result<Option<Review>> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT review FROM compactions WHERE digest=? AND state='prepared'",
            [digest],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    raw.map(|r| serde_json::from_str(&r).map_err(storage))
        .transpose()
}

pub(crate) fn pending_for_approval(
    tx: &rusqlite::Connection,
    session_id: &str,
    generation: u64,
    digest_filter: Option<&str>,
    now_ms: i64,
) -> Result<Option<crate::approval::NativePending>> {
    let cfg = config(tx)?;
    let row: Option<(String, String)> = match digest_filter {
        Some(digest) => tx
            .query_row(
                "SELECT digest, review FROM compactions
                 WHERE digest=?1 AND session_id=?2 AND generation=?3 AND state='prepared'
                   AND NOT EXISTS(SELECT 1 FROM compact_decisions WHERE digest=compactions.digest)",
                params![digest, session_id, sql_u64(generation)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(metadata_error)?,
        None => tx
            .query_row(
                "SELECT digest, review FROM compactions
                 WHERE session_id=?1 AND generation=?2 AND state='prepared'
                   AND NOT EXISTS(SELECT 1 FROM compact_decisions WHERE digest=compactions.digest)
                 ORDER BY rowid ASC LIMIT 1",
                params![session_id, sql_u64(generation)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(metadata_error)?,
    };
    let Some((digest, raw)) = row else {
        return Ok(None);
    };
    let review: Review = serde_json::from_str(&raw).map_err(storage)?;
    if !review.gated || review.expires <= now_ms || review.policy != cfg.revision {
        return Ok(None);
    }
    let binding = crate::lifecycle::binding(tx, session_id, generation)?;
    Ok(Some(crate::approval::NativePending {
        approval_id: digest.clone(),
        admission_id: 0,
        request_id: crate::framing::RequestId::Text(review.command.op.clone()),
        binding,
        turn_id: "compact".to_owned(),
        tool_call_id: review.command.op.clone(),
        operation_digest: digest,
        policy_revision: review.policy,
        expires_at: review.expires / 1000,
        options: vec![
            crate::acp::PermissionOption {
                option_id: "allow_once".to_owned(),
                name: "Approve compaction".to_owned(),
                kind: crate::acp::PermissionKind::AllowOnce,
            },
            crate::acp::PermissionOption {
                option_id: "reject_once".to_owned(),
                name: "Deny compaction".to_owned(),
                kind: crate::acp::PermissionKind::RejectOnce,
            },
        ],
        raw: serde_json::json!({
            "kind": "context_compaction",
            "session_id": session_id,
            "generation": generation,
            "expected_context_epoch": review.command.epoch,
            "reason": review.command.reason,
            "summary": format!(
                "Compact Codex session {}@{} context in place (epoch {} -> {})",
                session_id,
                generation,
                review.command.epoch,
                review.command.epoch + 1
            ),
        }),
        approval_required_provenance: crate::acp::ApprovalRequiredProvenance::Unproven,
    }))
}

pub(crate) fn decide_in_tx(
    tx: &Transaction,
    digest: &str,
    authority: &DecisionAuthority,
    allow: bool,
    clock: &dyn WallClock,
) -> Result<()> {
    let cfg = config(tx)?;
    let policy = cfg.approval.unwrap_or_default();
    match authority {
        DecisionAuthority::ApprovalChannel {
            door: DecisionDoor::ApprovalChannel,
            ..
        } => {
            if !policy.approvers.contains(&ApproverSelector::Operator {}) {
                return Err(ErrorCode::GrantDenied);
            }
        }
        DecisionAuthority::Role {
            door: DecisionDoor::ApprovalChannel,
            role,
            session,
            epoch,
        } => {
            let listed = policy
                .approvers
                .iter()
                .any(|s| matches!(s, ApproverSelector::Role { name } if name == role));
            if !listed {
                return Err(ErrorCode::GrantDenied);
            }
            let current = crate::journal::role_holder_in_tx(tx, role)?;
            if current != Some((session.clone(), *epoch)) {
                return Err(ErrorCode::GrantDenied);
            }
        }
        _ => return Err(ErrorCode::GrantDenied),
    }
    let review = prepared_review_by_digest(tx, digest)?.ok_or(ErrorCode::PendingMismatch)?;
    if !review.gated || review.policy != cfg.revision {
        return Err(ErrorCode::PendingMismatch);
    }
    let now = valid_time(&review, clock)?;
    if tx
        .execute(
            "INSERT OR IGNORE INTO compact_decisions VALUES(?,?,?,?,0)",
            params![
                digest,
                serde_json::to_string(authority).map_err(storage)?,
                allow,
                now
            ],
        )
        .map_err(metadata_error)?
        != 1
    {
        return Err(ErrorCode::AlreadyConsumed);
    }
    if !allow {
        transition(tx, &review, "prepared", "not_written")?
    }
    Ok(())
}

// Called only by the trusted decision channel. Commit carries no decision field.
pub(crate) fn decide(
    j: &mut Journal,
    digest: &str,
    authority: &DecisionAuthority,
    allow: bool,
    clock: &dyn WallClock,
) -> Result<()> {
    let tx = immediate(j)?;
    decide_in_tx(&tx, digest, authority, allow, clock)?;
    tx.commit().map_err(metadata_error)
}

fn transition(tx: &Transaction, r: &Review, from: &str, to: &str) -> Result<()> {
    if tx
        .execute(
            "UPDATE compactions SET state=? WHERE digest=? AND state=?",
            params![to, r.digest()?, from],
        )
        .map_err(metadata_error)?
        != 1
    {
        return Err(ErrorCode::RequestConflict);
    }
    Ok(())
}

/// Records the `{}` ack from `thread/compact/start` as `SUBMITTED` without advancing `context_epoch`.
pub(crate) fn acknowledge_submitted(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    op: &str,
    thread_id: &str,
    ack_at_ms: i64,
) -> Result<Receipt> {
    if thread_id.is_empty() || ack_at_ms <= 0 {
        return Err(ErrorCode::MalformedFrame);
    }
    let tx = immediate(j)?;
    let (review, state) = read(&tx, actor, op)?;
    if let Receipt::Submitted { .. } | Receipt::Completed(_) = state {
        return Ok(state);
    }
    if state != Receipt::Unknown {
        return Err(ErrorCode::RequestConflict);
    }
    let digest = review.digest()?;
    tx.execute(
        "INSERT OR IGNORE INTO compact_submissions(digest,thread_id,ack_at_ms) VALUES(?,?,?)",
        params![digest, thread_id, ack_at_ms],
    )
    .map_err(metadata_error)?;
    transition(&tx, &review, "unknown", "submitted")?;
    tx.commit().map_err(metadata_error)?;
    Ok(Receipt::Submitted {
        thread_id: thread_id.into(),
        ack_at_ms,
    })
}

pub(crate) fn mark_not_written(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    op: &str,
) -> Result<Receipt> {
    let tx = immediate(j)?;
    let (review, state) = read(&tx, actor, op)?;
    if state == Receipt::NotWritten {
        return Ok(state);
    }
    if state != Receipt::Unknown {
        return Err(ErrorCode::RequestConflict);
    }
    transition(&tx, &review, "unknown", "not_written")?;
    tx.commit().map_err(metadata_error)?;
    Ok(Receipt::NotWritten)
}

/// Shared compaction capability revision derived from the active owner configuration.
pub(crate) fn capability_revision(cfg: &OwnerConfig) -> Vec<u8> {
    cfg.revision.to_le_bytes().to_vec()
}

/// Typed capability discovery for managed Codex sessions (default-OFF via `compact_codex_enabled`).
pub(crate) fn discover_codex_capability(
    cfg: &OwnerConfig,
    is_managed_codex: bool,
    commit_path_live: bool,
    method_advertised: bool,
    idle: bool,
    approval_required: bool,
    revision: Vec<u8>,
) -> xmsg::client::session_controls::CompactDiscovery {
    use xmsg::client::session_controls::{
        CompactDiscovery, CompactReadiness, CompactUnsupportedKind,
    };
    let readiness = if idle {
        CompactReadiness::Idle
    } else {
        CompactReadiness::Busy
    };
    let unsupported = |reason: CompactUnsupportedKind| CompactDiscovery {
        harness: Some("codex".into()),
        adapter_revision: Some(history::CODEX_ADAPTER_REVISION.into()),
        supported: false,
        unsupported_reason: Some(reason),
        readiness,
        approval_required: None,
        capability_revision: Vec::new(),
    };
    if !is_managed_codex {
        return unsupported(CompactUnsupportedKind::NotManaged);
    }
    if !cfg.compact_codex_enabled {
        return unsupported(CompactUnsupportedKind::DisabledByConfig);
    }
    if !commit_path_live {
        return unsupported(CompactUnsupportedKind::NoCommitPath);
    }
    if !method_advertised {
        return unsupported(CompactUnsupportedKind::MethodNotAdvertised);
    }
    CompactDiscovery {
        harness: Some("codex".into()),
        adapter_revision: Some(history::CODEX_ADAPTER_REVISION.into()),
        supported: true,
        unsupported_reason: None,
        readiness,
        approval_required: Some(approval_required),
        capability_revision: revision,
    }
}

/// Returns `true` only when the latest `available_commands_update` in `execution_events` for
/// `(session, generation)` belongs to `native_session_id` and lists `"compact"`.
pub(crate) fn claude_compact_advertised(
    db: &Connection,
    session: &str,
    generation: u64,
    native_session_id: &str,
) -> bool {
    let Ok(gen_i64) = i64::try_from(generation) else {
        return false;
    };
    db.query_row(
        "SELECT json_extract(event,'$.native_event.raw')
         FROM execution_events
         WHERE session_id=?1 AND generation=?2
           AND COALESCE(json_extract(event,'$.native_event.event') IN('unknown_notification','native_child_observed')
           AND json_extract(event,'$.native_event.raw.update.sessionUpdate')='available_commands_update',0)
         ORDER BY cursor DESC LIMIT 1",
        params![session, gen_i64],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
    .is_some_and(|raw| {
        raw.get("sessionId").and_then(serde_json::Value::as_str) == Some(native_session_id)
            && raw
                .pointer("/update/availableCommands")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|cmds| {
                    cmds.iter()
                        .any(|c| c.get("name").and_then(serde_json::Value::as_str) == Some("compact"))
                })
    })
}

/// Typed capability discovery for executor-managed `claude-acp` sessions (default-OFF via `compact_claude_enabled`).
pub(crate) fn discover_claude_capability(
    cfg: &OwnerConfig,
    is_managed_claude: bool,
    acp_owned: bool,
    method_advertised: bool,
    idle: bool,
    approval_required: bool,
    revision: Vec<u8>,
) -> xmsg::client::session_controls::CompactDiscovery {
    use xmsg::client::session_controls::{
        CompactDiscovery, CompactReadiness, CompactUnsupportedKind,
    };
    let readiness = if idle {
        CompactReadiness::Idle
    } else {
        CompactReadiness::Busy
    };
    let unsupported = |reason: CompactUnsupportedKind| CompactDiscovery {
        harness: Some("claude".into()),
        adapter_revision: Some(history::CLAUDE_ADAPTER_REVISION.into()),
        supported: false,
        unsupported_reason: Some(reason),
        readiness,
        approval_required: None,
        capability_revision: Vec::new(),
    };
    if !is_managed_claude {
        return unsupported(CompactUnsupportedKind::NotManaged);
    }
    if !cfg.compact_claude_enabled {
        return unsupported(CompactUnsupportedKind::DisabledByConfig);
    }
    if !acp_owned {
        return unsupported(CompactUnsupportedKind::NoControl);
    }
    if !method_advertised {
        return unsupported(CompactUnsupportedKind::MethodNotAdvertised);
    }
    CompactDiscovery {
        harness: Some("claude".into()),
        adapter_revision: Some(history::CLAUDE_ADAPTER_REVISION.into()),
        supported: true,
        unsupported_reason: None,
        readiness,
        approval_required: Some(approval_required),
        capability_revision: revision,
    }
}
fn valid_time(r: &Review, clock: &dyn WallClock) -> Result<i64> {
    let now = clock.now_ms();
    let window = review_window_ms(r.gated);
    if now <= 0 || now >= r.expires || now < r.expires - window {
        return Err(ErrorCode::DeadlineExpired);
    }
    Ok(now)
}
fn recheck(
    tx: &Transaction,
    actor: &TrustedPrincipal,
    r: &Review,
    manager: &dyn Manager,
    clock: &dyn WallClock,
) -> Result<i64> {
    authorize(tx, actor, &r.command, Verb::Status)?;
    let (identity, policy, gated) = inspect(tx, actor, &r.command, manager, clock)?;
    if r.binding.as_ref() != Some(&history::binding_key(tx, &r.command.execution)?)
        || actor.id() != r.actor
        || identity != r.identity
        || policy != r.policy
        || gated != r.gated
    {
        return Err(ErrorCode::RequestConflict);
    }
    valid_time(r, clock)
}

fn reserve(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    r: &Review,
    manager: &dyn Manager,
    clock: &dyn WallClock,
) -> Result<Option<Receipt>> {
    let tx = immediate(j)?;
    let (existing, state) = read(&tx, actor, &r.command.op)?;
    if existing != *r {
        return Err(ErrorCode::RequestConflict);
    }
    if !matches!(state, Receipt::Prepared(_)) {
        return Ok(Some(state));
    }
    require_available(&tx, &target(&r.command))?;
    let now = recheck(&tx, actor, r, manager, clock)?;
    if r.gated {
        let authority_raw: Option<String> = tx
            .query_row(
                "SELECT authority FROM compact_decisions WHERE digest=? AND allowed=1 AND consumed=0 AND decided_ms<=?",
                params![r.digest()?, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(metadata_error)?;
        let Some(authority_raw) = authority_raw else {
            return Err(ErrorCode::ApprovalChannelRequired);
        };
        let authority: DecisionAuthority =
            serde_json::from_str(&authority_raw).map_err(|_| ErrorCode::Storage)?;
        let cfg = config(&tx)?;
        let policy = cfg.approval.unwrap_or_default();
        match &authority {
            DecisionAuthority::ApprovalChannel {
                door: DecisionDoor::ApprovalChannel,
                ..
            } => {
                if !policy.approvers.contains(&ApproverSelector::Operator {}) {
                    return Err(ErrorCode::GrantDenied);
                }
            }
            DecisionAuthority::Role {
                door: DecisionDoor::ApprovalChannel,
                role,
                session,
                epoch,
            } => {
                let listed = policy
                    .approvers
                    .iter()
                    .any(|s| matches!(s, ApproverSelector::Role { name } if name == role));
                if !listed {
                    return Err(ErrorCode::GrantDenied);
                }
                if crate::journal::role_holder_in_tx(&tx, role)? != Some((session.clone(), *epoch))
                {
                    return Err(ErrorCode::GrantDenied);
                }
            }
            _ => return Err(ErrorCode::GrantDenied),
        }
        let consumed = tx
            .execute(
                "UPDATE compact_decisions SET consumed=1 WHERE digest=? AND allowed=1 AND consumed=0 AND decided_ms<=?",
                params![r.digest()?, now],
            )
            .map_err(metadata_error)?;
        if consumed != 1 {
            return Err(ErrorCode::ApprovalChannelRequired);
        }
    }
    transition(&tx, r, "prepared", "submitting")?;
    tx.commit().map_err(metadata_error)?;
    Ok(None)
}
fn barrier(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    r: &Review,
    manager: &dyn Manager,
    clock: &dyn WallClock,
) -> Result<()> {
    let tx = immediate(j)?;
    if let Err(e) = recheck(&tx, actor, r, manager, clock) {
        transition(&tx, r, "submitting", "not_written")?;
        tx.commit().map_err(metadata_error)?;
        return Err(e);
    }
    transition(&tx, r, "submitting", "unknown")?;
    tx.commit().map_err(metadata_error)
}
pub(crate) fn commit(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    r: &Review,
    manager: &dyn Manager,
    clock: &dyn WallClock,
) -> Result<Receipt> {
    if let Some(existing) = reserve(j, actor, r, manager, clock)? {
        return Ok(existing);
    }
    barrier(j, actor, r, manager, clock)?;
    // For Codex, hold the immediate write lock across submit so the final check serializes with
    // Stop. For Claude, the supervisor updates sessions.active_turn and rechecks live state
    // (executions.state, compactions.state, compact_claude_enabled, grant) before writing /compact.
    let tx = immediate(j)?;
    if let Err(e) = recheck(&tx, actor, r, manager, clock) {
        transition(&tx, r, "unknown", "not_written")?;
        tx.commit().map_err(metadata_error)?;
        return Err(e);
    }
    if read(&tx, actor, &r.command.op)?.1 != Receipt::Unknown {
        return Err(ErrorCode::RequestConflict);
    }
    let is_claude = tx
        .query_row(
            "SELECT COALESCE(json_extract(resolved,'$.harness')='claude',0) FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"' ORDER BY id DESC LIMIT 1",
            [&r.command.execution.session_id],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .map_err(metadata_error)?
        .unwrap_or(false);
    if is_claude {
        tx.commit().map_err(metadata_error)?;
    }
    manager.submit(r);
    Ok(Receipt::Unknown)
}

pub(super) fn recover(db: &Connection) -> Result<()> {
    db.execute(
        "UPDATE compactions SET state='not_written' WHERE state='submitting'",
        [],
    )
    .map_err(metadata_error)?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_seed_prepared(
    db: &rusqlite::Connection,
    session_id: &str,
    generation: u64,
    policy: u64,
    expires_ms: i64,
) -> Result<String> {
    let review = Review {
        command: Command {
            execution: ExecutionRef {
                node: "host-a".into(),
                session_id: session_id.into(),
                generation,
                turn_id: None,
            },
            epoch: 1,
            revision: vec![1],
            reason: Reason::Operator,
            op: "op-1".into(),
        },
        actor: "owner".into(),
        identity: "{\"session_id\":\"sess-c\",\"generation\":1}".into(),
        binding: None,
        policy,
        gated: true,
        expires: expires_ms,
        nonce: [1; 16],
    };
    let digest = review.digest()?;
    db.execute(
        "INSERT OR REPLACE INTO compactions VALUES('owner','op-1',?1,?2,1,?3,?4,'prepared')",
        params![
            session_id,
            generation as i64,
            digest,
            serde_json::to_string(&review).map_err(storage)?
        ],
    )
    .map_err(metadata_error)?;
    Ok(digest)
}

#[cfg(test)]
pub(crate) fn test_reserve(
    j: &mut Journal,
    session_id: &str,
    _generation: u64,
    clock: &dyn WallClock,
) -> Result<()> {
    let tx = immediate(j)?;
    let raw: String = tx
        .query_row(
            "SELECT review FROM compactions WHERE actor='owner' AND op='op-1' AND session_id=?1",
            [session_id],
            |row| row.get(0),
        )
        .map_err(metadata_error)?;
    let r: Review = serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
    let now = valid_time(&r, clock)?;
    let authority_raw: Option<String> = tx
        .query_row(
            "SELECT authority FROM compact_decisions WHERE digest=? AND allowed=1 AND consumed=0 AND decided_ms<=?",
            params![r.digest()?, now],
            |row| row.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some(authority_raw) = authority_raw else {
        return Err(ErrorCode::ApprovalChannelRequired);
    };
    let authority: DecisionAuthority =
        serde_json::from_str(&authority_raw).map_err(|_| ErrorCode::Storage)?;
    let cfg = config(&tx)?;
    let policy = cfg.approval.unwrap_or_default();
    match &authority {
        DecisionAuthority::Role {
            door: DecisionDoor::ApprovalChannel,
            role,
            session,
            epoch,
        } => {
            let listed = policy
                .approvers
                .iter()
                .any(|s| matches!(s, ApproverSelector::Role { name } if name == role));
            if !listed {
                return Err(ErrorCode::GrantDenied);
            }
            if crate::journal::role_holder_in_tx(&tx, role)? != Some((session.clone(), *epoch)) {
                return Err(ErrorCode::GrantDenied);
            }
            Ok(())
        }
        _ => Err(ErrorCode::GrantDenied),
    }
}

#[cfg(test)]
#[path = "compaction_tests.rs"]
pub(crate) mod tests;
