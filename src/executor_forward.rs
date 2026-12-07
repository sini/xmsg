//! Remote executor control, node side. `POST /fed/v2/executor/call` takes an authenticated
//! peer's lifecycle call and forwards it to this node's own executor as the remote principal
//! `remote:<peer>/<iss>#<sub>`, never as `owner`. The order is the effect order: audit intent,
//! the peer right, the peers file rechecked immediately before the first byte, then the write.
//! After the write the only answers are the executor's reply or `effect_unknown`.
//!
//! `list`, `status` and `result` require `executor_observe`. `dispatch` and `stop` require
//! `execute` and carry the collector's original Unix-millisecond timestamp. Forwarding is off
//! unless `xmsg serve --executor-forward-socket` names the executor's lifecycle socket.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_REPLY_BYTES: usize = 256 * 1024;
pub const DEFAULT_READ_RETENTION_SECS: u64 = 7 * 86_400;
pub const DEFAULT_EFFECT_RETENTION_SECS: u64 = 365 * 86_400;
const PRUNE_BATCH: i64 = 10_000;
const MAX_FIELD: usize = 512;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS executor_forward_audit (
    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, class TEXT NOT NULL, peer TEXT NOT NULL,
    actor TEXT NOT NULL, verb TEXT NOT NULL, target_digest TEXT NOT NULL,
    request_id TEXT NOT NULL, request_digest TEXT NOT NULL, phase TEXT NOT NULL,
    outcome TEXT, reason TEXT
);
CREATE INDEX IF NOT EXISTS executor_forward_audit_class_at ON executor_forward_audit(class, at);";

#[derive(Clone, Debug)]
pub struct Config {
    pub socket: PathBuf,
    pub read_retention_secs: u64,
    pub effect_retention_secs: u64,
}

type Db = Mutex<Connection>;
type Registry = Mutex<HashMap<usize, (Weak<Db>, Arc<Config>)>>;
static NODES: OnceLock<Registry> = OnceLock::new();

/// Turns forwarding on for the daemon that owns `db`.
pub fn install(db: &Arc<Db>, config: Config) {
    let Ok(mut nodes) = NODES.get_or_init(Mutex::default).lock() else {
        return;
    };
    nodes.retain(|_, (db, _)| db.strong_count() > 0);
    nodes.insert(
        Arc::as_ptr(db) as usize,
        (Arc::downgrade(db), Arc::new(config)),
    );
}

pub(crate) fn configured(db: &Arc<Db>) -> Option<Arc<Config>> {
    let nodes = NODES.get()?.lock().ok()?;
    let (installed, config) = nodes.get(&(Arc::as_ptr(db) as usize))?;
    Weak::ptr_eq(installed, &Arc::downgrade(db)).then(|| config.clone())
}

/// The Mission Control identity a collector asks for.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub iss: String,
    pub sub: String,
    pub class: String,
    pub grant: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    actor: Actor,
    call: Call,
    requested_at: Option<i64>,
}

/// Only the inner request: a `caller_context`, `remote` or any principal field is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    request: Box<RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    dead_code,
    reason = "decoded to refuse unknown fields; forwarded unchanged"
)]
struct Inner {
    version: u16,
    request_id: String,
    target: Option<serde_json::Value>,
    verb: String,
    args: serde_json::Value,
    deadline: Option<i64>,
}

pub(crate) struct Decoded {
    actor: Actor,
    request: Box<RawValue>,
    requested_at: Option<i64>,
    verb: &'static str,
    request_id: String,
    session: Option<String>,
    request_digest: String,
    target_digest: String,
}

fn field(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_FIELD && !value.chars().any(char::is_control)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Decoded, &'static str> {
    let body: Body = serde_json::from_slice(bytes).map_err(|_| "malformed_body")?;
    let inner: Inner =
        serde_json::from_str(body.call.request.get()).map_err(|_| "malformed_call")?;
    let actor = body.actor;
    if !field(&actor.iss)
        || !field(&actor.sub)
        || !field(&actor.class)
        || !field(&actor.grant)
        || actor.iss.contains('#')
        || !field(&inner.request_id)
    {
        return Err("malformed_actor");
    }
    // Every lifecycle verb decodes, so a refused one still reaches the audit.
    let verb = [
        "list",
        "status",
        "result",
        "dispatch",
        "stop",
        "approve",
        "events",
        "send",
        "steer",
        "interrupt",
        "resume",
        "replace",
    ]
    .into_iter()
    .find(|verb| *verb == inner.verb)
    .ok_or("verb_unknown")?;
    let session = inner
        .target
        .as_ref()
        .and_then(|target| target["session_id"].as_str())
        .filter(|id| field(id))
        .map(str::to_owned);
    if verb == "list" && inner.target.is_some() {
        return Err("target_shape");
    }
    let target = serde_json::to_vec(&inner.target).map_err(|_| "malformed_call")?;
    Ok(Decoded {
        request_digest: hex::encode(Sha256::digest(body.call.request.get().as_bytes())),
        target_digest: hex::encode(Sha256::digest(target)),
        actor,
        request: body.call.request,
        requested_at: body.requested_at,
        verb,
        request_id: inner.request_id,
        session,
    })
}

fn right(verb: &str) -> Option<&'static str> {
    match verb {
        "list" | "status" | "result" => Some("executor_observe"),
        "dispatch" | "stop" => Some("execute"),
        _ => None,
    }
}

fn class(verb: &str) -> &'static str {
    if !matches!(verb, "list" | "status" | "result" | "events") {
        "effect"
    } else {
        "read"
    }
}

/// The right and the `targets` scope. A peer limited by `targets` names each session it may
/// access. An untargeted `list` cannot be scoped without rewriting the reply, so it is refused.
pub(crate) fn permitted(
    config: &crate::fed::PeerConfig,
    call: &Decoded,
) -> Result<(), &'static str> {
    let has = |op: &str| config.allow.iter().any(|item| item == op);
    let right = right(call.verb).ok_or("verb_not_forwarded")?;
    if !has("observe") || !has(right) {
        return Err("no_right");
    }
    if let Some(targets) = &config.targets {
        match &call.session {
            Some(session) if targets.iter().any(|t| t == session) => {}
            _ => return Err("outside_targets"),
        }
    }
    Ok(())
}

pub(crate) fn principal(peer: &str, actor: &Actor) -> String {
    format!("remote:{peer}/{}#{}", actor.iss, actor.sub)
}

#[derive(Serialize)]
struct Remote<'a> {
    principal: &'a str,
    peer: &'a str,
    requested_at: i64,
}
#[derive(Serialize)]
struct Envelope<'a> {
    request: &'a RawValue,
    remote: Remote<'a>,
}

/// What the route answers. Before the write: `forwarded:false`; after it: `forwarded:true`.
#[derive(Debug)]
pub(crate) enum Outcome {
    Refused,
    Unreachable,
    Forwarded(Box<RawValue>),
    EffectUnknown,
}

impl Outcome {
    pub(crate) fn body(&self) -> serde_json::Value {
        match self {
            Self::Refused => serde_json::json!({"forwarded":false,"code":"not_found_or_denied"}),
            Self::Unreachable => {
                serde_json::json!({"forwarded":false,"code":"executor_unreachable"})
            }
            Self::Forwarded(reply) => serde_json::json!({"forwarded":true,"reply":reply}),
            Self::EffectUnknown => {
                serde_json::json!({"forwarded":true,"outcome":"effect_unknown"})
            }
        }
    }
}

struct Row<'a> {
    peer: &'a str,
    actor: &'a str,
    call: &'a Decoded,
}

fn write_row(
    db: &Db,
    row: &Row<'_>,
    phase: &str,
    outcome: Option<&str>,
    reason: Option<&str>,
) -> Result<(), ()> {
    let db = db.lock().map_err(|_| ())?;
    db.execute(
        "INSERT INTO executor_forward_audit(at,class,peer,actor,verb,target_digest,request_id,request_digest,phase,outcome,reason)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            crate::storage::now_epoch_secs(),
            class(row.call.verb),
            row.peer,
            row.actor,
            row.call.verb,
            row.call.target_digest,
            row.call.request_id,
            row.call.request_digest,
            phase,
            outcome,
            reason,
        ],
    )
    .map(|_| ())
    .map_err(|_| ())
}

/// Runs one forward on a blocking thread, bounded by `deadline` for its own wait. Nothing
/// cancels it once the write begins, so the outcome row is always attempted.
pub(crate) fn forward(
    db: &Arc<Db>,
    peer: &str,
    config: &crate::fed::PeerConfig,
    call: &Decoded,
    deadline: Instant,
    recheck: impl FnOnce() -> bool,
) -> Outcome {
    let principal = principal(peer, &call.actor);
    let row = Row {
        peer,
        actor: &principal,
        call,
    };
    let refuse = |reason: &str, outcome: Outcome| {
        let _ = write_row(db, &row, "outcome", Some("refused"), Some(reason));
        tracing::info!(peer, verb = call.verb, reason, "executor forward refused");
        outcome
    };
    if write_row(db, &row, "intent", None, None).is_err() {
        tracing::warn!(peer, verb = call.verb, "executor forward audit unavailable");
        return Outcome::Refused;
    }
    if let Err(reason) = permitted(config, call) {
        return refuse(reason, Outcome::Refused);
    }
    let requested_at = match call.requested_at {
        Some(requested_at) => requested_at,
        None if class(call.verb) == "read" => chrono::Utc::now().timestamp_millis(),
        None => return refuse("missing_requested_at", Outcome::Refused),
    };
    let Some(target) = configured(db) else {
        return refuse("forwarding_off", Outcome::Refused);
    };
    let envelope = Envelope {
        request: &call.request,
        remote: Remote {
            principal: &principal,
            peer,
            requested_at,
        },
    };
    let Ok(mut payload) = serde_json::to_vec(&envelope) else {
        return refuse("encode", Outcome::Refused);
    };
    payload.push(b'\n');
    let budget = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::ZERO);
    use crate::mission_control::executor_wire::{exchange_line, ExchangeError};
    let outcome = match exchange_line(
        &target.socket,
        &payload,
        MAX_REPLY_BYTES,
        budget,
        recheck,
        || {},
    ) {
        Err(ExchangeError::Withdrawn) => return refuse("peers_changed", Outcome::Refused),
        Err(ExchangeError::Unreachable | ExchangeError::Unattested) => {
            return refuse("executor_unreachable", Outcome::Unreachable)
        }
        Err(ExchangeError::MalformedRequest) => return refuse("encode", Outcome::Refused),
        Err(ExchangeError::Ambiguous) => Outcome::EffectUnknown,
        Ok(line) => String::from_utf8(line)
            .ok()
            .and_then(|line| RawValue::from_string(line).ok())
            .map_or(Outcome::EffectUnknown, Outcome::Forwarded),
    };
    let label = match outcome {
        Outcome::Forwarded(_) => "forwarded",
        _ => "effect_unknown",
    };
    if write_row(db, &row, "outcome", Some(label), None).is_err() {
        tracing::warn!(
            peer,
            verb = call.verb,
            "executor forward outcome row not written"
        );
    }
    outcome
}

/// Deletes `read` rows older than `read_secs` and `effect` rows older than `effect_secs`,
/// oldest first, at most one batch of each per pass.
pub fn prune(
    conn: &Connection,
    now: i64,
    read_secs: u64,
    effect_secs: u64,
) -> rusqlite::Result<usize> {
    let mut deleted = 0;
    for (class, secs) in [("read", read_secs), ("effect", effect_secs)] {
        let before = now.saturating_sub(i64::try_from(secs).unwrap_or(i64::MAX));
        deleted += conn.execute(
            "DELETE FROM executor_forward_audit WHERE seq IN (
                SELECT seq FROM executor_forward_audit WHERE class=?1 AND at<?2 ORDER BY at, seq LIMIT ?3)",
            params![class, before, PRUNE_BATCH],
        )?;
    }
    Ok(deleted)
}

/// Prunes at startup and hourly while the daemon runs.
pub fn spawn_prune(db: Arc<Db>, config: &Config) -> tokio::task::JoinHandle<()> {
    let (read, effect) = (config.read_retention_secs, config.effect_retention_secs);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let db = db.clone();
            let pruned = tokio::task::spawn_blocking(move || {
                let conn = db.lock().map_err(|_| ())?;
                prune(&conn, crate::storage::now_epoch_secs(), read, effect).map_err(|_| ())
            })
            .await;
            match pruned {
                Ok(Ok(deleted)) if deleted > 0 => {
                    tracing::info!(deleted, "pruned executor forward audit rows")
                }
                Ok(Ok(_)) => {}
                _ => tracing::warn!("executor forward audit prune failed"),
            }
        }
    })
}

#[cfg(test)]
#[path = "executor_forward_tests.rs"]
pub(crate) mod tests;
