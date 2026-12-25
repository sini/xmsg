//! Staged local Session Manager control. No provider implements this boundary.
use super::*;
use crate::approval::{ApproverSelector, DecisionAuthority, DecisionDoor};
use crate::auth::TrustedPrincipal;
use crate::control::WallClock;
use serde::{Deserialize, Serialize};
use session_controls::ExecutionRef;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS compactions(
 actor TEXT NOT NULL, op TEXT NOT NULL, session_id TEXT NOT NULL, generation INTEGER NOT NULL,
 epoch INTEGER NOT NULL, digest TEXT NOT NULL UNIQUE, review TEXT NOT NULL, state TEXT NOT NULL,
 PRIMARY KEY(actor,op));
CREATE UNIQUE INDEX IF NOT EXISTS compact_active ON compactions(session_id,generation)
 WHERE state IN ('submitting','unknown');
CREATE TABLE IF NOT EXISTS compact_decisions(
 digest TEXT PRIMARY KEY, authority TEXT NOT NULL, allowed INTEGER NOT NULL,
 decided_ms INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);";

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
    policy: u64,
    gated: bool,
    expires: i64,
    nonce: [u8; 16],
}
impl Review {
    pub fn digest(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(
            serde_json::to_vec(self).map_err(storage)?,
        )))
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Receipt {
    Prepared(Box<Review>),
    Submitting,
    Unknown,
    NotWritten,
    Completed,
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
        "SELECT EXISTS(SELECT 1 FROM compactions WHERE session_id=? AND generation=? AND state IN ('submitting','unknown'))",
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
        || cfg.local_host != cmd.execution.node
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
    let spent: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM compactions WHERE session_id=? AND generation=?
         AND state='completed' AND epoch>=?)",
            params![e.session_id, sql_u64(generation)?, sql_u64(cmd.epoch)?],
            |row| row.get(0),
        )
        .map_err(metadata_error)?;
    if spent {
        return Err(ErrorCode::RequestConflict);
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
        "unknown" => Receipt::Unknown,
        "not_written" => Receipt::NotWritten,
        "completed" => Receipt::Completed,
        _ => return Err(ErrorCode::Storage),
    };
    Ok((review, receipt))
}
fn immediate(j: &mut Journal) -> Result<Transaction<'_>> {
    j.db.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)
}
pub(crate) fn lookup(j: &mut Journal, actor: &TrustedPrincipal, op: &str) -> Result<Receipt> {
    read(&j.db.transaction().map_err(metadata_error)?, actor, op).map(|(_, r)| r)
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
    let expires = now.checked_add(30000).ok_or(ErrorCode::DeadlineExpired)?;
    let review = Review {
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

// Called only by the trusted decision channel. Commit carries no decision field.
pub(crate) fn decide(
    j: &mut Journal,
    digest: &str,
    authority: &DecisionAuthority,
    allow: bool,
    clock: &dyn WallClock,
) -> Result<()> {
    let tx = immediate(j)?;
    let cfg = config(&tx)?;
    if !matches!(
        authority,
        DecisionAuthority::ApprovalChannel {
            door: DecisionDoor::ApprovalChannel,
            ..
        }
    ) || !cfg
        .approval
        .unwrap_or_default()
        .approvers
        .contains(&ApproverSelector::Operator {})
    {
        return Err(ErrorCode::GrantDenied);
    }
    let raw: String = tx
        .query_row(
            "SELECT review FROM compactions WHERE digest=? AND state='prepared'",
            [digest],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?
        .ok_or(ErrorCode::PendingMismatch)?;
    let review: Review = serde_json::from_str(&raw).map_err(storage)?;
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
        transition(&tx, &review, "prepared", "not_written")?
    }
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
fn valid_time(r: &Review, clock: &dyn WallClock) -> Result<i64> {
    let now = clock.now_ms();
    if now <= 0 || now >= r.expires || now < r.expires - 30000 {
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
    if actor.id() != r.actor || identity != r.identity || policy != r.policy || gated != r.gated {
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
        let consumed=tx.execute(
            "UPDATE compact_decisions SET consumed=1 WHERE digest=? AND allowed=1 AND consumed=0 AND decided_ms<=?",
            params![r.digest()?,now],
        ).map_err(metadata_error)?;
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
    // Serialize the final fence and enqueue with Stop. Never wait for completion here.
    let tx = immediate(j)?;
    if let Err(e) = recheck(&tx, actor, r, manager, clock) {
        transition(&tx, r, "unknown", "not_written")?;
        tx.commit().map_err(metadata_error)?;
        return Err(e);
    }
    if read(&tx, actor, &r.command.op)?.1 != Receipt::Unknown {
        return Err(ErrorCode::RequestConflict);
    }
    manager.submit(r);
    Ok(Receipt::Unknown)
}

// Only a correlated completion marker can settle an uncertain write.
pub(crate) fn reconcile(
    j: &mut Journal,
    r: &Review,
    completed_identity: &str,
    completed_digest: &str,
) -> Result<()> {
    if r.identity != completed_identity || r.digest()? != completed_digest {
        return Err(ErrorCode::PendingMismatch);
    }
    let tx = immediate(j)?;
    transition(&tx, r, "unknown", "completed")?;
    tx.commit().map_err(metadata_error)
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
#[path = "compaction_tests.rs"]
mod tests;
