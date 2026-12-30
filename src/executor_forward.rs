//! Remote executor control, node side. `POST /fed/v2/executor/call` takes an authenticated
//! peer's lifecycle call and forwards it to this node's own executor as the remote principal
//! `remote:<peer>/<iss>#<sub>`, never as `owner`. The order is the effect order: audit intent,
//! the peer right, the peers file rechecked immediately before the first byte, then the write.
//! After the write the only answers are the executor's reply or `effect_unknown`.
//!
//! `list`, `status` and `result` require `executor_observe`. `dispatch` and `stop` require
//! `execute`; `approve` and `approval_review` require the `approve` right and the node-local approval channel.
//! `pane` requires the pane peer right and an owner actor. It uses a dedicated executor
//! request and rechecks peer authority after capture. Effects carry the collector's
//! original Unix-millisecond timestamp. Forwarding is off
//! unless `xmsg serve --executor-forward-socket` names the executor's lifecycle socket.

use crate::client::remote_caller::{RemoteCaller, REMOTE_PRINCIPAL_PREFIX};
use crate::mission_control::executor_wire::{ApprovalChannelDecisionCarrier, NativePendingView};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_REPLY_BYTES: usize = 256 * 1024;
pub const DEFAULT_READ_RETENTION_SECS: u64 = 7 * 86_400;
pub const DEFAULT_EFFECT_RETENTION_SECS: u64 = 365 * 86_400;
const PRUNE_BATCH: i64 = 10_000;
const MAX_FIELD: usize = 512;
pub(crate) const MAX_PANE_REPLY_BYTES: usize = 32 * 1024;
const PANE_WINDOW: Duration = Duration::from_secs(60);
const PANE_REQUESTS_PER_WINDOW: usize = 60;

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
    pub approval: Option<ApprovalConfig>,
    pub read_retention_secs: u64,
    pub effect_retention_secs: u64,
}

#[derive(Clone, Debug)]
pub struct ApprovalConfig {
    pub socket: PathBuf,
    pub credential_file: PathBuf,
}

type Db = Mutex<Connection>;
struct Target {
    config: Config,
    events: Mutex<VecDeque<Instant>>,
    event_slots: tokio::sync::Semaphore,
    pane_attempts: Mutex<VecDeque<Instant>>,
    pane_slots: tokio::sync::Semaphore,
}
type Registry = Mutex<HashMap<usize, (Weak<Db>, Arc<Target>)>>;
static NODES: OnceLock<Registry> = OnceLock::new();

/// Turns forwarding on for the daemon that owns `db`.
pub fn install(db: &Arc<Db>, config: Config) {
    let Ok(mut nodes) = NODES.get_or_init(Mutex::default).lock() else {
        return;
    };
    nodes.retain(|_, (db, _)| db.strong_count() > 0);
    nodes.insert(
        Arc::as_ptr(db) as usize,
        (
            Arc::downgrade(db),
            Arc::new(Target {
                config,
                events: Mutex::default(),
                event_slots: tokio::sync::Semaphore::new(2),
                pane_attempts: Mutex::default(),
                pane_slots: tokio::sync::Semaphore::new(2),
            }),
        ),
    );
}

fn configured(db: &Arc<Db>) -> Option<Arc<Target>> {
    let nodes = NODES.get()?.lock().ok()?;
    let (installed, config) = nodes.get(&(Arc::as_ptr(db) as usize))?;
    Weak::ptr_eq(installed, &Arc::downgrade(db)).then(|| config.clone())
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn session_control_socket(db: &Arc<Db>) -> Option<PathBuf> {
    configured(db).map(|target| target.config.socket.clone())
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaneBody {
    #[serde(rename = "actor")]
    _actor: Actor,
    call: PaneCall,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaneCall {
    request: PaneRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaneRequest {
    version: u16,
    #[serde(rename = "request_id")]
    _request_id: String,
    #[serde(rename = "verb")]
    _verb: String,
    target: PaneScope,
    #[serde(rename = "args")]
    _args: PaneArgs,
    #[serde(rename = "deadline")]
    _deadline: (),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaneArgs {}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields, rename_all = "snake_case")]
enum PaneScope {
    Execution { session_id: String, generation: u64 },
}

#[derive(Serialize)]
struct PaneView {
    session_id: String,
    generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaneSnapshot {
    text: String,
    #[serde(rename = "truncated")]
    _truncated: bool,
}

pub(crate) struct Decoded {
    actor: Actor,
    request: Box<RawValue>,
    requested_at: Option<i64>,
    pub(crate) verb: &'static str,
    request_id: String,
    session: Option<String>,
    pane: Option<PaneView>,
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
        "approval_review",
        "events",
        "pane",
        "send",
        "steer",
        "interrupt",
        "resume",
        "replace",
        "lookup",
    ]
    .into_iter()
    .find(|verb| *verb == inner.verb)
    .ok_or("verb_unknown")?;
    use crate::mission_control::executor_wire::{LIVE_PAGE_ROWS, LIVE_PAGE_TEXT_BYTES};
    if verb == "events"
        && (!inner.args["max_events"]
            .as_u64()
            .is_some_and(|n| (1..=u64::from(LIVE_PAGE_ROWS)).contains(&n))
            || !inner.args["max_text_bytes"]
                .as_u64()
                .is_some_and(|n| (1..=u64::from(LIVE_PAGE_TEXT_BYTES)).contains(&n)))
    {
        return Err("page_bounds");
    }
    let pane = if verb == "pane" {
        let pane: PaneBody = serde_json::from_slice(bytes).map_err(|_| "pane_shape")?;
        let request = pane.call.request;
        let PaneScope::Execution {
            session_id,
            generation,
        } = request.target;
        if request.version != 1 || generation == 0 || !field(&session_id) {
            return Err("pane_shape");
        }
        Some(PaneView {
            session_id,
            generation,
        })
    } else {
        None
    };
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
        pane,
    })
}

fn right(verb: &str) -> Option<&'static str> {
    match verb {
        "list" | "status" | "result" => Some("executor_observe"),
        "dispatch" | "stop" | "interrupt" | "replace" | "lookup" => Some("execute"),
        "approve" | "approval_review" => Some("approve"),
        "events" => Some("live_view"),
        "pane" => Some("pane"),
        _ => None,
    }
}

fn class(verb: &str) -> &'static str {
    if !matches!(
        verb,
        "list" | "status" | "result" | "events" | "approval_review" | "pane" | "lookup"
    ) {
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
    let right = right(call.verb).ok_or("verb_not_forwarded")?;
    if call.actor.class == "scoped_human"
        && (!matches!(call.verb, "approval_review" | "approve") || call.actor.grant != "approve")
    {
        return Err("no_right");
    }
    if (call.verb == "events" && call.actor.class != "owner")
        || (call.verb == "pane" && (call.actor.class != "owner" || call.actor.grant != "pane"))
    {
        return Err("no_right");
    }
    permitted_scope(config, right, call.session.as_deref())
}

pub(crate) fn permitted_scope(
    config: &crate::fed::PeerConfig,
    right: &str,
    target: Option<&str>,
) -> Result<(), &'static str> {
    let has = |op: &str| config.allow.iter().any(|item| item == op);
    if !has("observe") || !has(right) {
        return Err("no_right");
    }
    if let Some(targets) = &config.targets {
        match target {
            Some(target) if targets.iter().any(|allowed| allowed == target) => {}
            _ => return Err("outside_targets"),
        }
    }
    Ok(())
}

pub(crate) fn principal(peer: &str, actor: &Actor) -> String {
    format!(
        "{REMOTE_PRINCIPAL_PREFIX}{peer}/{}#{}",
        actor.iss, actor.sub
    )
}

#[derive(Serialize)]
struct Envelope<'a> {
    request: &'a RawValue,
    remote: RemoteCaller,
}

/// What the route answers. Before the write: `forwarded:false`; after it: `forwarded:true`.
#[derive(Debug)]
pub(crate) enum Outcome {
    Refused,
    Unreachable,
    RateLimited,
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
            Self::RateLimited => serde_json::json!({"forwarded":false,"code":"rate_limited"}),
            Self::Forwarded(reply) => serde_json::json!({"forwarded":true,"reply":reply}),
            Self::EffectUnknown => {
                serde_json::json!({"forwarded":true,"outcome":"effect_unknown"})
            }
        }
    }
}

pub(crate) fn is_configured(db: &Arc<Db>) -> bool {
    configured(db).is_some()
}

pub(crate) fn validate_outcome_body(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() > MAX_REPLY_BYTES + 1024 {
        return Err("too_large");
    }
    let val: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "malformed")?;
    let obj = val.as_object().ok_or("malformed")?;
    let forwarded = obj
        .get("forwarded")
        .and_then(|v| v.as_bool())
        .ok_or("malformed")?;
    if forwarded {
        if obj.len() != 2 {
            return Err("malformed");
        }
        if obj.contains_key("reply")
            || obj.get("outcome").and_then(|v| v.as_str()) == Some("effect_unknown")
        {
            Ok(())
        } else {
            Err("malformed")
        }
    } else {
        if obj.len() != 2 {
            return Err("malformed");
        }
        let code = obj
            .get("code")
            .and_then(|v| v.as_str())
            .ok_or("malformed")?;
        if matches!(
            code,
            "not_found_or_denied" | "executor_unreachable" | "rate_limited"
        ) {
            Ok(())
        } else {
            Err("malformed")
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
    let written = db.execute(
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
    .map_err(|_| ())?;
    (written == 1).then_some(()).ok_or(())
}

/// Runs one forward on a blocking thread, bounded by `deadline` for its own wait. Nothing
/// cancels it once the write begins, so the outcome row is always attempted.
pub(crate) fn forward(
    db: &Arc<Db>,
    peer: &str,
    config: &crate::fed::PeerConfig,
    call: &Decoded,
    deadline: Instant,
    recheck: impl Fn() -> bool,
) -> Outcome {
    forward_with_reason(db, peer, config, call, deadline, None, recheck)
}

pub(crate) fn forward_with_reason(
    db: &Arc<Db>,
    peer: &str,
    config: &crate::fed::PeerConfig,
    call: &Decoded,
    deadline: Instant,
    intent_reason: Option<&str>,
    recheck: impl Fn() -> bool,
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
    let pane_intent = call
        .pane
        .as_ref()
        .map(|pane| format!("generation={}", pane.generation));
    let reason_str = pane_intent.as_deref().or(intent_reason);
    if write_row(db, &row, "intent", None, reason_str).is_err() {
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
    if let Some(pane) = &call.pane {
        let Ok(_slot) = target.pane_slots.try_acquire() else {
            return refuse("pane_in_flight", Outcome::RateLimited);
        };
        if !reserve_pane_attempt(&target.pane_attempts) {
            return refuse("pane_budget", Outcome::RateLimited);
        }
        let remote = RemoteCaller {
            principal: principal.clone(),
            peer: peer.to_owned(),
            requested_at,
        };
        let (outcome, bytes) = match forward_pane(
            &target.config,
            pane,
            &call.request_id,
            remote,
            deadline,
            recheck,
        ) {
            Ok(reply) => reply,
            Err((reason, outcome)) => return refuse(reason, outcome),
        };
        let metadata = format!("pane_bytes={bytes};generation={}", pane.generation);
        if write_row(db, &row, "outcome", Some("forwarded"), Some(&metadata)).is_err() {
            tracing::warn!(peer, "pane forward outcome row not written");
            return Outcome::EffectUnknown;
        }
        return outcome;
    }
    let _event_slot = if call.verb == "events" {
        let Ok(slot) = target.event_slots.try_acquire() else {
            return refuse("events_in_flight", Outcome::RateLimited);
        };
        let Ok(mut used) = target.events.lock() else {
            return refuse("events_budget", Outcome::RateLimited);
        };
        let now = Instant::now();
        while used
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            used.pop_front();
        }
        if used.len() >= 60 {
            return refuse("events_budget", Outcome::RateLimited);
        }
        used.push_back(now);
        Some(slot)
    } else {
        None
    };
    let result = match call.verb {
        "approval_review" => {
            forward_approval_review(&target.config, call, peer, &principal, deadline, recheck)
        }
        "approve" => forward_approval(
            &target.config,
            call,
            peer,
            &principal,
            requested_at,
            deadline,
            recheck,
        ),
        _ => forward_lifecycle(
            &target.config,
            call,
            peer,
            &principal,
            requested_at,
            deadline,
            recheck,
        ),
    };
    let outcome = match result {
        Ok(outcome) => outcome,
        Err((reason, outcome)) => return refuse(reason, outcome),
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

type ForwardResult = Result<Outcome, (&'static str, Outcome)>;

fn reserve_pane_attempt(attempts: &Mutex<VecDeque<Instant>>) -> bool {
    let Ok(mut attempts) = attempts.lock() else {
        return false;
    };
    let now = Instant::now();
    while attempts
        .front()
        .is_some_and(|at| now.saturating_duration_since(*at) >= PANE_WINDOW)
    {
        attempts.pop_front();
    }
    if attempts.len() >= PANE_REQUESTS_PER_WINDOW {
        return false;
    }
    attempts.push_back(now);
    true
}

fn forward_pane(
    target: &Config,
    pane: &PaneView,
    request_id: &str,
    remote: RemoteCaller,
    deadline: Instant,
    recheck: impl Fn() -> bool,
) -> Result<(Outcome, usize), (&'static str, Outcome)> {
    use crate::mission_control::executor_wire::{exchange_line, ExchangeError, WireReply};

    #[derive(Serialize)]
    struct PaneEnvelope<'a> {
        pane_view: &'a PaneView,
        remote: RemoteCaller,
        request_id: &'a str,
    }

    let mut payload = serde_json::to_vec(&PaneEnvelope {
        pane_view: pane,
        remote,
        request_id,
    })
    .map_err(|_| ("encode", Outcome::Refused))?;
    payload.push(b'\n');
    let line = match exchange_line(
        &target.socket,
        &payload,
        MAX_PANE_REPLY_BYTES - 1,
        deadline.saturating_duration_since(Instant::now()),
        &recheck,
        || {},
    ) {
        Ok(line) => line,
        Err(ExchangeError::Withdrawn) => return Err(("peers_changed", Outcome::Refused)),
        Err(ExchangeError::Unreachable | ExchangeError::Unattested) => {
            return Err(("executor_unreachable", Outcome::Unreachable));
        }
        Err(ExchangeError::MalformedRequest) => return Err(("encode", Outcome::Refused)),
        // NodeRefused is a collector-side reading of a node answer; a local socket never gives it.
        Err(ExchangeError::Ambiguous | ExchangeError::NodeRefused(_)) => {
            return Err(("pane_reply_unavailable", Outcome::EffectUnknown))
        }
    };

    let invalid = || ("pane_reply_invalid", Outcome::EffectUnknown);
    let bytes =
        match serde_json::from_slice::<WireReply<PaneSnapshot>>(&line).map_err(|_| invalid())? {
            WireReply::Ok { result }
                if result.text.lines().count() <= 50
                    && result.text.chars().all(|c| c == '\n' || !c.is_control()) =>
            {
                result.text.len()
            }
            WireReply::Error { .. } => 0,
            _ => return Err(invalid()),
        };
    let raw = String::from_utf8(line)
        .ok()
        .and_then(|line| RawValue::from_string(line).ok())
        .ok_or_else(invalid)?;
    let outcome = Outcome::Forwarded(raw);
    if serde_json::to_vec(&outcome.body())
        .map_err(|_| invalid())?
        .len()
        > MAX_PANE_REPLY_BYTES
    {
        return Err(("pane_reply_oversize", Outcome::EffectUnknown));
    }
    if !recheck() {
        return Err(("peers_changed_after_capture", Outcome::EffectUnknown));
    }
    Ok((outcome, bytes))
}

fn forward_lifecycle(
    target: &Config,
    call: &Decoded,
    peer: &str,
    principal: &str,
    requested_at: i64,
    deadline: Instant,
    recheck: impl Fn() -> bool,
) -> ForwardResult {
    let envelope = Envelope {
        request: &call.request,
        remote: RemoteCaller {
            principal: principal.to_owned(),
            peer: peer.to_owned(),
            requested_at,
        },
    };
    let Ok(mut payload) = serde_json::to_vec(&envelope) else {
        return Err(("encode", Outcome::Refused));
    };
    payload.push(b'\n');
    let budget = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::ZERO);
    use crate::mission_control::executor_wire::{exchange_line, ExchangeError};
    Ok(
        match exchange_line(
            &target.socket,
            &payload,
            MAX_REPLY_BYTES,
            budget,
            &recheck,
            || {},
        ) {
            Err(ExchangeError::Withdrawn) => return Err(("peers_changed", Outcome::Refused)),
            Err(ExchangeError::Unreachable | ExchangeError::Unattested) => {
                return Err(("executor_unreachable", Outcome::Unreachable))
            }
            Err(ExchangeError::MalformedRequest) => return Err(("encode", Outcome::Refused)),
            Err(ExchangeError::Ambiguous | ExchangeError::NodeRefused(_)) => Outcome::EffectUnknown,
            Ok(_) if call.verb == "events" && !recheck() => Outcome::Forwarded(
                RawValue::from_string(r#"{"status":"error","code":"grant_denied"}"#.into())
                    .expect("static reply"),
            ),
            Ok(line) => String::from_utf8(line)
                .ok()
                .and_then(|line| RawValue::from_string(line).ok())
                .map_or(Outcome::EffectUnknown, Outcome::Forwarded),
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewArgs {
    approval_id: String,
    #[serde(default)]
    review_detail: bool,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields, rename_all = "snake_case")]
enum ReviewTarget {
    Execution { session_id: String, generation: u64 },
}

fn remote_approval_carrier(
    call: &Decoded,
    peer: &str,
    principal: &str,
) -> ApprovalChannelDecisionCarrier {
    ApprovalChannelDecisionCarrier::MissionControl {
        issuer: peer.to_owned(),
        subject: format!("{}#{}", call.actor.iss, call.actor.sub),
        actor: principal.to_owned(),
    }
}

fn exact_pending(
    config: &ApprovalConfig,
    session_id: &str,
    generation: u64,
    args: &ReviewArgs,
    carrier: &ApprovalChannelDecisionCarrier,
    deadline: Instant,
    recheck: impl Fn() -> bool,
) -> Result<Option<NativePendingView>, (&'static str, Outcome)> {
    use crate::mission_control::executor_wire::{ExchangeError, WireReply};

    let query = serde_json::json!({
        "operation": "approval_review",
        "session_id": session_id,
        "generation": generation,
        "approval_id": args.approval_id,
        "carrier": carrier,
    });
    let unavailable = || ("approval_pending_unavailable", Outcome::Unreachable);
    let read = |query: &serde_json::Value| {
        let line = exchange_node_approval(config, query, deadline, &recheck).map_err(|err| {
            if matches!(err, ExchangeError::Withdrawn) {
                ("peers_changed", Outcome::Refused)
            } else {
                unavailable()
            }
        })?;
        serde_json::from_slice::<WireReply<Option<NativePendingView>>>(&line)
            .map_err(|_| unavailable())
    };
    let reply = if args.review_detail {
        let mut offered = query.clone();
        offered["review_detail"] = serde_json::Value::Bool(true);
        match read(&offered)? {
            WireReply::Error { code } if code == "malformed_frame" => read(&query)?,
            reply => reply,
        }
    } else {
        read(&query)?
    };
    let result = match reply {
        WireReply::Ok { result } => result,
        WireReply::Error { .. } => return Err(("approval_pending_refused", Outcome::Refused)),
    };
    if result.as_ref().is_some_and(|pending| {
        pending.approval_id != args.approval_id
            || pending.binding.identity.session_id != session_id
            || pending.binding.identity.generation != generation
            || pending.expires_at <= chrono::Utc::now().timestamp()
    }) {
        return Err(("approval_stale", Outcome::Refused));
    }
    Ok(result)
}

fn reject_once_option(pending: &NativePendingView) -> Option<&str> {
    pending
        .options
        .iter()
        .find(|option| option.kind == "reject_once")
        .map(|option| option.option_id.as_str())
}

fn forward_approval_review(
    target: &Config,
    call: &Decoded,
    peer: &str,
    principal: &str,
    deadline: Instant,
    recheck: impl Fn() -> bool,
) -> ForwardResult {
    let config = target
        .approval
        .as_ref()
        .ok_or(("approval_off", Outcome::Refused))?;
    if !matches!(call.actor.class.as_str(), "owner" | "scoped_human")
        || call.actor.grant != "approve"
    {
        return Err(("approval_owner_required", Outcome::Refused));
    }
    let invalid = || ("approval_shape", Outcome::Refused);
    let inner: Inner = serde_json::from_str(call.request.get()).map_err(|_| invalid())?;
    let ReviewTarget::Execution {
        session_id,
        generation,
    } = serde_json::from_value(inner.target.ok_or_else(invalid)?).map_err(|_| invalid())?;
    let args: ReviewArgs = serde_json::from_value(inner.args).map_err(|_| invalid())?;
    if inner.version != 1
        || inner.deadline.is_some()
        || call.requested_at.is_some()
        || !field(&session_id)
        || session_id.len() > 256
        || generation == 0
        || i64::try_from(generation).is_err()
        || !field(&args.approval_id)
    {
        return Err(invalid());
    }
    let carrier = remote_approval_carrier(call, peer, principal);
    let pending = exact_pending(
        config,
        &session_id,
        generation,
        &args,
        &carrier,
        deadline,
        recheck,
    )?;
    let result = pending.as_ref().map(|pending| {
        let allow_once = pending
            .options
            .iter()
            .find(|option| option.kind == "allow_once" && field(&option.option_id))
            .map(|option| &option.option_id);
        let mut review = serde_json::json!({
            "approval_id": args.approval_id,
            "session_id": session_id,
            "generation": generation,
            "turn_id": pending.turn_id,
            "operation_digest": pending.operation_digest,
            "expires_at": pending.expires_at,
            "tool_label": pending.tool_label(),
            "allow_once_option_id": allow_once,
            "reject_once_option_id": reject_once_option(pending)
                .filter(|option_id| field(option_id) && *option_id != "@cancel"),
        });
        if let Some(action) = pending.action() {
            review["action"] = serde_json::json!(action);
        }
        if args.review_detail {
            if let Some(detail) = pending
                .review_detail
                .clone()
                .and_then(|detail| detail.revalidated())
            {
                review["review_detail"] = serde_json::json!(detail);
            }
        }
        review
    });
    serde_json::value::to_raw_value(&serde_json::json!({"status":"ok","result":result}))
        .map(Outcome::Forwarded)
        .map_err(|_| invalid())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalArgs {
    approval_id: String,
    operation_digest: String,
    option_id: String,
    #[serde(default)]
    decision: RemoteDecision,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RemoteDecision {
    #[default]
    AllowOnce,
    Deny,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields, rename_all = "snake_case")]
enum ApprovalTarget {
    Turn {
        session_id: String,
        generation: u64,
        turn_id: String,
    },
}

fn forward_approval(
    target: &Config,
    call: &Decoded,
    peer: &str,
    principal: &str,
    requested_at: i64,
    deadline: Instant,
    recheck: impl FnOnce() -> bool,
) -> ForwardResult {
    use crate::mission_control::executor_wire::{
        approval_decide_call, ApprovalChannelDecideParams, ControlReply, ExchangeError, WireReply,
    };

    let config = target
        .approval
        .as_ref()
        .ok_or(("approval_off", Outcome::Refused))?;
    if !matches!(call.actor.class.as_str(), "owner" | "scoped_human") {
        return Err(("approval_owner_required", Outcome::Refused));
    }
    let invalid = || ("approval_shape", Outcome::Refused);
    let inner: Inner = serde_json::from_str(call.request.get()).map_err(|_| invalid())?;
    let ApprovalTarget::Turn {
        session_id,
        generation,
        turn_id,
    } = serde_json::from_value(inner.target.ok_or_else(invalid)?).map_err(|_| invalid())?;
    let args: ApprovalArgs = serde_json::from_value(inner.args).map_err(|_| invalid())?;
    if inner.version != 1 || inner.deadline.is_some() {
        return Err(invalid());
    }
    let carrier = remote_approval_carrier(call, peer, principal);
    let pending = exact_pending(
        config,
        &session_id,
        generation,
        &ReviewArgs {
            approval_id: args.approval_id.clone(),
            review_detail: false,
        },
        &carrier,
        deadline,
        || true,
    )?
    .ok_or(("approval_stale", Outcome::Refused))?;
    let decision = match args.decision {
        RemoteDecision::AllowOnce
            if pending.options.iter().any(|option| {
                option.option_id == args.option_id && option.kind == "allow_once"
            }) =>
        {
            "allow_once"
        }
        RemoteDecision::Deny => match reject_once_option(&pending) {
            Some(option_id) if option_id != "@cancel" && option_id == args.option_id => "deny",
            None if args.option_id == "@cancel" => "deny",
            _ => return Err(("approval_stale", Outcome::Refused)),
        },
        _ => return Err(("approval_stale", Outcome::Refused)),
    };
    if pending.operation_digest != args.operation_digest || pending.turn_id != turn_id {
        return Err(("approval_stale", Outcome::Refused));
    }
    let decision = approval_decide_call(&ApprovalChannelDecideParams {
        request_id: &call.request_id,
        session_id: &session_id,
        generation,
        turn_id: &turn_id,
        approval_id: &args.approval_id,
        operation_digest: &args.operation_digest,
        policy_revision: &pending.policy_revision.to_string(),
        expires_at: pending.expires_at,
        option_id: &args.option_id,
        decision,
        confirmed_at: requested_at
            .div_euclid(1_000)
            .min(chrono::Utc::now().timestamp()),
        carrier: Some(&carrier),
    })
    .map_err(|_| invalid())?;
    Ok(
        match exchange_node_approval(config, &decision, deadline, recheck) {
            Err(ExchangeError::Withdrawn) => return Err(("peers_changed", Outcome::Refused)),
            Err(ExchangeError::Unreachable | ExchangeError::Unattested) => {
                return Err(("approval_unreachable", Outcome::Unreachable))
            }
            Err(ExchangeError::MalformedRequest) => return Err(invalid()),
            Err(ExchangeError::Ambiguous | ExchangeError::NodeRefused(_)) => Outcome::EffectUnknown,
            Ok(line) => {
                let valid = match serde_json::from_slice::<WireReply<ControlReply>>(&line) {
                    Ok(WireReply::Ok { result }) => result.request_id == call.request_id,
                    Ok(WireReply::Error { .. }) => true,
                    Err(_) => false,
                };
                if valid {
                    String::from_utf8(line)
                        .ok()
                        .and_then(|line| RawValue::from_string(line).ok())
                        .map_or(Outcome::EffectUnknown, Outcome::Forwarded)
                } else {
                    Outcome::EffectUnknown
                }
            }
        },
    )
}

pub(crate) fn session_approval_review(
    db: &Arc<Db>,
    carrier: crate::mission_control::executor_wire::ApprovalChannelDecisionCarrier,
    session_id: &str,
    generation: u64,
    approval_id: &str,
    review_detail: bool,
    deadline: Instant,
) -> Result<serde_json::Value, (axum::http::StatusCode, String)> {
    use axum::http::StatusCode;
    let target = configured(db).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "executor forward approval not configured".to_owned(),
    ))?;
    let config = target.config.approval.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "executor approval channel not configured".to_owned(),
    ))?;
    let pending = exact_pending(
        config,
        session_id,
        generation,
        &ReviewArgs {
            approval_id: approval_id.to_owned(),
            review_detail,
        },
        &carrier,
        deadline,
        || true,
    )
    .map_err(|(code, _)| match code {
        "approval_denied" => (StatusCode::FORBIDDEN, code.to_owned()),
        "approval_unreachable" => (StatusCode::BAD_GATEWAY, code.to_owned()),
        _ => (StatusCode::BAD_REQUEST, code.to_owned()),
    })?;
    let result = pending.as_ref().map(|pending| {
        let allow_once = pending
            .options
            .iter()
            .find(|option| option.kind == "allow_once" && field(&option.option_id))
            .map(|option| &option.option_id);
        let mut review = serde_json::json!({
            "approval_id": approval_id,
            "session_id": session_id,
            "generation": generation,
            "turn_id": pending.turn_id,
            "operation_digest": pending.operation_digest,
            "expires_at": pending.expires_at,
            "tool_label": pending.tool_label(),
            "allow_once_option_id": allow_once,
            "reject_once_option_id": reject_once_option(pending)
                .filter(|option_id| field(option_id) && *option_id != "@cancel"),
        });
        if let Some(action) = pending.action() {
            review["action"] = serde_json::json!(action);
        }
        if review_detail {
            if let Some(detail) = pending
                .review_detail
                .clone()
                .and_then(|detail| detail.revalidated())
            {
                review["review_detail"] = serde_json::json!(detail);
            }
        }
        review
    });
    Ok(serde_json::json!({ "status": "ok", "result": result }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn session_approval_decide(
    db: &Arc<Db>,
    carrier: crate::mission_control::executor_wire::ApprovalChannelDecisionCarrier,
    session_id: &str,
    generation: u64,
    turn_id: &str,
    approval_id: &str,
    operation_digest: &str,
    option_id: &str,
    decision_kind: &str,
    deadline: Instant,
) -> Result<serde_json::Value, (axum::http::StatusCode, String)> {
    use crate::mission_control::executor_wire::{
        approval_decide_call, ApprovalChannelDecideParams, ControlReply, ExchangeError, WireReply,
    };
    use axum::http::StatusCode;
    let target = configured(db).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "executor forward approval not configured".to_owned(),
    ))?;
    let config = target.config.approval.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "executor approval channel not configured".to_owned(),
    ))?;
    let pending = exact_pending(
        config,
        session_id,
        generation,
        &ReviewArgs {
            approval_id: approval_id.to_owned(),
            review_detail: false,
        },
        &carrier,
        deadline,
        || true,
    )
    .map_err(|(code, _)| match code {
        "approval_denied" => (StatusCode::FORBIDDEN, code.to_owned()),
        "approval_unreachable" => (StatusCode::BAD_GATEWAY, code.to_owned()),
        _ => (StatusCode::BAD_REQUEST, code.to_owned()),
    })?
    .ok_or((StatusCode::CONFLICT, "approval_stale".to_owned()))?;
    let decision = match decision_kind {
        "allow_once"
            if pending
                .options
                .iter()
                .any(|o| o.option_id == option_id && o.kind == "allow_once") =>
        {
            "allow_once"
        }
        "deny" => match reject_once_option(&pending) {
            Some(oid) if oid != "@cancel" && oid == option_id => "deny",
            None if option_id == "@cancel" => "deny",
            _ => return Err((StatusCode::CONFLICT, "approval_stale".to_owned())),
        },
        _ => return Err((StatusCode::BAD_REQUEST, "approval_shape".to_owned())),
    };
    if pending.operation_digest != operation_digest || pending.turn_id != turn_id {
        return Err((StatusCode::CONFLICT, "approval_stale".to_owned()));
    }
    let request_id = format!("sess-approve-{}", ulid::Ulid::new());
    let now = chrono::Utc::now().timestamp();
    let call = approval_decide_call(&ApprovalChannelDecideParams {
        request_id: &request_id,
        session_id,
        generation,
        turn_id,
        approval_id,
        operation_digest,
        policy_revision: &pending.policy_revision.to_string(),
        expires_at: pending.expires_at,
        option_id,
        decision,
        confirmed_at: now,
        carrier: Some(&carrier),
    })
    .map_err(|_| (StatusCode::BAD_REQUEST, "approval_shape".to_owned()))?;
    let line = exchange_node_approval(config, &call, deadline, || true).map_err(|e| match e {
        ExchangeError::Unreachable | ExchangeError::Unattested => {
            (StatusCode::BAD_GATEWAY, "approval_unreachable".to_owned())
        }
        ExchangeError::MalformedRequest => (StatusCode::BAD_REQUEST, "approval_shape".to_owned()),
        ExchangeError::Ambiguous | ExchangeError::NodeRefused(_) | ExchangeError::Withdrawn => {
            (StatusCode::GATEWAY_TIMEOUT, "effect_unknown".to_owned())
        }
    })?;
    let reply: WireReply<ControlReply> = serde_json::from_slice(&line)
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "effect_unknown".to_owned()))?;
    match reply {
        WireReply::Ok { result } if result.request_id == request_id => {
            serde_json::from_slice(&line)
                .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "effect_unknown".to_owned()))
        }
        WireReply::Ok { .. } => Err((StatusCode::GATEWAY_TIMEOUT, "effect_unknown".to_owned())),
        WireReply::Error { code } => Err((
            StatusCode::FORBIDDEN,
            serde_json::to_value(code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "grant_denied".to_owned()),
        )),
    }
}

pub(crate) fn session_role_action(
    db: &Arc<Db>,
    carrier: crate::mission_control::executor_wire::ApprovalChannelDecisionCarrier,
    operation: &str,
    role: &str,
    successor: Option<&str>,
    deadline: Instant,
) -> Result<serde_json::Value, (axum::http::StatusCode, String)> {
    use crate::mission_control::executor_wire::{ExchangeError, WireReply};
    use axum::http::StatusCode;
    let target = configured(db).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "executor forward approval not configured".to_owned(),
    ))?;
    let config = target.config.approval.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "executor approval channel not configured".to_owned(),
    ))?;
    let mut call = serde_json::json!({
        "operation": operation,
        "role": role,
        "carrier": carrier,
    });
    if let Some(s) = successor {
        call["successor"] = serde_json::Value::String(s.to_owned());
    }
    let line = exchange_node_approval(config, &call, deadline, || true).map_err(|e| match e {
        ExchangeError::Unreachable | ExchangeError::Unattested => {
            (StatusCode::BAD_GATEWAY, "approval_unreachable".to_owned())
        }
        ExchangeError::MalformedRequest => (StatusCode::BAD_REQUEST, "role_shape".to_owned()),
        ExchangeError::Ambiguous | ExchangeError::NodeRefused(_) | ExchangeError::Withdrawn => {
            (StatusCode::GATEWAY_TIMEOUT, "effect_unknown".to_owned())
        }
    })?;
    let reply: WireReply<serde_json::Value> = serde_json::from_slice(&line)
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "effect_unknown".to_owned()))?;
    match reply {
        WireReply::Ok { result } => Ok(serde_json::json!({ "status": "ok", "result": result })),
        WireReply::Error { code } => Err((StatusCode::FORBIDDEN, code)),
    }
}

fn exchange_node_approval(
    config: &ApprovalConfig,
    body: &impl Serialize,
    deadline: Instant,
    recheck: impl FnOnce() -> bool,
) -> Result<Vec<u8>, crate::mission_control::executor_wire::ExchangeError> {
    use crate::mission_control::executor_wire::{
        exchange_line, read_approval_proof, ExchangeError,
    };

    let mut frame =
        read_approval_proof(&config.credential_file).map_err(|_| ExchangeError::Unreachable)?;
    frame.push(b'\n');
    serde_json::to_writer(&mut frame, body).map_err(|_| ExchangeError::MalformedRequest)?;
    frame.push(b'\n');
    let budget = deadline.saturating_duration_since(Instant::now());
    exchange_line(
        &config.socket,
        &frame,
        MAX_REPLY_BYTES,
        budget,
        recheck,
        || {},
    )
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
