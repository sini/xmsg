//! One transient, scoped read of an executor's live tmux generation.
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

use super::authority::{Class, Grants, Permission, Record, Scope, State};
use super::executor_wire::{ExchangeError, ExecutorConfig, RemoteActorConfig, WireReply};
use super::request::Code;
use super::Issuer;

pub(super) const MAX_FRAME: usize = 32 * 1024;
const REFRESH: Duration = Duration::from_secs(5);
const WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Budget(Mutex<Counts>);

#[derive(Default)]
struct Counts {
    records: HashMap<String, (Instant, bool)>,
    attempts: VecDeque<Instant>,
    live: usize,
}

pub(super) struct Slot {
    issuer: Arc<Issuer>,
    record: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.issuer.pane_budget.0.lock() {
            counts.live -= 1;
            if let Some((_, active)) = counts.records.get_mut(&self.record) {
                *active = false;
            }
        }
    }
}

impl Budget {
    fn reserve(&self, record: &str, now: Instant) -> Result<(), Code> {
        let mut counts = self.0.lock().map_err(|_| Code::Unavailable)?;
        counts
            .records
            .retain(|_, (at, active)| *active || now.duration_since(*at) < REFRESH);
        while counts
            .attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= WINDOW)
        {
            counts.attempts.pop_front();
        }
        if counts.live >= 2 || counts.attempts.len() >= 60 || counts.records.contains_key(record) {
            return Err(Code::RateLimited);
        }
        counts.records.insert(record.into(), (now, true));
        counts.attempts.push_back(now);
        counts.live += 1;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    pub text: String,
    pub truncated: bool,
    #[serde(skip)]
    pub(super) remote: Option<RemoteRead>,
}

#[derive(Clone, Debug)]
pub(super) struct RemoteRead {
    actor: RemoteActorConfig,
    request_id: String,
}

enum PaneSource {
    Local(PathBuf),
    Remote(RemoteRead),
}

pub(super) fn configured<'a>(issuer: &'a Issuer, record: &Record) -> Option<&'a ExecutorConfig> {
    issuer
        .config
        .executor
        .as_ref()
        .filter(|exec| exec.observe && entitled(record, &exec.node))
}

fn entitled(record: &Record, node: &str) -> bool {
    record.class == Class::Browser
        && record.grants == Grants::Owner
        && record.grants.has_permission(Permission::Transcript)
        && record.grants.has_permission(Permission::ObserveFull)
        && record.grants.allows_executor_node(node)
}

pub(super) fn configured_remote_nodes(issuer: &Issuer, record: &Record) -> Vec<String> {
    let Ok(masked) = issuer.authority.masked_nodes() else {
        return Vec::new();
    };
    issuer
        .config
        .remote_executors
        .iter()
        .filter(|config| {
            config.observe
                && config.pane
                && !masked.contains(&config.node)
                && entitled(record, &config.node)
                && record.on_behalf_of.is_none()
        })
        .map(|config| config.node.clone())
        .collect()
}

fn remote_actor(
    issuer: &Issuer,
    state: &State,
    record: &Record,
    node: &str,
) -> Option<RemoteActorConfig> {
    let current = state.command_record(&record.record_id).ok()?;
    if !entitled(&current, node)
        || current.on_behalf_of.is_some()
        || current.policy_generation != record.policy_generation
        || state.node_masked(node)
        || !issuer
            .config
            .remote_executors
            .iter()
            .any(|config| config.node == node && config.observe && config.pane)
    {
        return None;
    }
    let super::executor_wire::ApprovalChannelDecisionCarrier::MissionControl {
        issuer,
        subject,
        ..
    } = state.approval_decision_carrier(&record.record_id).ok()??
    else {
        return None;
    };
    Some(RemoteActorConfig {
        iss: issuer,
        sub: subject,
    })
}

fn audit(
    state: &State,
    record: &Record,
    action: &str,
    target: &Scope,
    outcome: &str,
    request_id: Option<&str>,
) -> Result<(), Code> {
    let Scope::LiveView {
        node, session_id, ..
    } = target
    else {
        return Err(Code::BadMessage);
    };
    let scope = serde_json::to_string(&[target]).map_err(|_| Code::Unavailable)?;
    let inserted = state.conn.execute(
        "INSERT INTO audit (at,action,principal,record_id,node,endpoint,verb,read_scope,outcome,request_id,executor_request_id)
         VALUES (?1,?2,?3,?4,?5,?6,'pane_view',?7,?8,?9,?9)",
        rusqlite::params![crate::storage::now_epoch_secs(), action, record.principal, record.record_id,
            node, session_id, scope, outcome, request_id],
    ).map_err(|_| Code::Unavailable)?;
    (inserted == 1).then_some(()).ok_or(Code::Unavailable)
}

pub(super) fn complete(
    issuer: &Issuer,
    state: &State,
    record: &Record,
    target: &Scope,
    bytes: usize,
    remote: Option<&RemoteRead>,
) -> bool {
    let Scope::LiveView { node, .. } = target else {
        return false;
    };
    state
        .command_record(&record.record_id)
        .is_ok_and(|current| {
            let entitled = match remote {
                Some(remote) => {
                    remote_actor(issuer, state, record, node).as_ref() == Some(&remote.actor)
                }
                None => {
                    configured(issuer, &current).is_some_and(|exec| exec.node == *node)
                        && !state.node_masked(node)
                }
            };
            entitled
                && audit(
                    state,
                    &current,
                    "pane_view_complete",
                    target,
                    &format!("ok:{bytes}"),
                    remote.map(|read| read.request_id.as_str()),
                )
                .is_ok()
        })
}

pub(super) async fn capture(
    issuer: &Arc<Issuer>,
    record: &Record,
    target: &Scope,
) -> Result<Snapshot, Code> {
    let Scope::LiveView {
        node,
        session_id,
        generation,
    } = target
    else {
        return Err(Code::BadMessage);
    };
    let (source, current, slot) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let current = state
            .command_record(&record.record_id)
            .map_err(|_| Code::NotFoundOrDenied)?;
        if state.node_masked(node) {
            return Err(Code::NotFoundOrDenied);
        }
        let source = if let Some(exec) =
            configured(issuer, &current).filter(|exec| exec.node == *node)
        {
            PaneSource::Local(exec.lifecycle_socket.clone())
        } else {
            let actor = remote_actor(issuer, &state, record, node).ok_or(Code::NotFoundOrDenied)?;
            PaneSource::Remote(RemoteRead {
                actor,
                request_id: format!(
                    "pane-{}",
                    ulid::Ulid::new().to_string().to_ascii_lowercase()
                ),
            })
        };
        issuer
            .pane_budget
            .reserve(&record.record_id, Instant::now())?;
        let slot = Slot {
            issuer: issuer.clone(),
            record: record.record_id.clone(),
        };
        let request_id = match &source {
            PaneSource::Local(_) => None,
            PaneSource::Remote(remote) => Some(remote.request_id.as_str()),
        };
        audit(
            &state,
            &current,
            "pane_view_intent",
            target,
            "started",
            request_id,
        )?;
        (source, current, slot)
    };
    let (result, request_id) = match source {
        PaneSource::Local(socket) => {
            let session_id = session_id.clone();
            let generation = *generation;
            let result = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                read(&socket, &session_id, generation)
            })
            .await
            .map_err(|_| Code::Unavailable)?;
            (result, None)
        }
        PaneSource::Remote(remote) => {
            let _slot = slot;
            let result = read_remote(issuer, record, node, session_id, *generation, &remote).await;
            (result, Some(remote.request_id))
        }
    };
    if result.is_err() {
        let audit_record = current.clone();
        let audit_target = target.clone();
        let audit_request_id = request_id.clone();
        issuer
            .run_authority(move |authority| {
                let state = authority.locked()?;
                audit(
                    &state,
                    &audit_record,
                    "pane_view_complete",
                    &audit_target,
                    "unavailable",
                    audit_request_id.as_deref(),
                )
                .map_err(|_| super::authority::AuthorityError::Storage)
            })
            .await
            .map_err(|_| Code::Unavailable)?;
    }
    result
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExistingSnapshot {
    pub text: String,
    pub truncated: bool,
    pub unlocked_by: String,
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExistingPolicy {
    pub enabled: bool,
    pub all_enabled: bool,
    pub session_override: Option<String>,
    pub unlocked_by: Option<String>,
}

fn owner_configured(
    issuer: &Issuer,
    state: &State,
    record: &Record,
    node: &str,
) -> Result<PathBuf, Code> {
    let current = state
        .command_record(&record.record_id)
        .map_err(|_| Code::NotFoundOrDenied)?;
    if current.class != Class::Browser || current.grants != Grants::Owner || state.node_masked(node)
    {
        return Err(Code::NotFoundOrDenied);
    }
    let exec = issuer
        .config
        .executor
        .as_ref()
        .filter(|exec| exec.observe && exec.node == node)
        .ok_or(Code::NotFoundOrDenied)?;
    Ok(exec.lifecycle_socket.clone())
}

#[derive(Clone, Debug)]
pub(super) struct ExistingCaptureError {
    pub(super) code: Code,
    pub(super) reason: &'static str,
}

impl From<Code> for ExistingCaptureError {
    fn from(code: Code) -> Self {
        let reason = match code {
            Code::RateLimited => "rate_limited",
            Code::NotFoundOrDenied => "unsupported",
            _ => "unavailable",
        };
        Self { code, reason }
    }
}

pub(super) fn existing_complete(
    issuer: &Issuer,
    state: &State,
    record: &Record,
    node: &str,
    session_id: &str,
    bytes: usize,
) -> bool {
    let target = Scope::LiveView {
        node: node.to_owned(),
        session_id: session_id.to_owned(),
        generation: 1,
    };
    state
        .command_record(&record.record_id)
        .is_ok_and(|current| {
            configured(issuer, &current).is_some_and(|exec| exec.node == node)
                && !state.node_masked(node)
                && audit(
                    state,
                    &current,
                    "existing_pane_view_complete",
                    &target,
                    &format!("ok:{bytes}"),
                    None,
                )
                .is_ok()
        })
}

pub(super) async fn existing_capture(
    issuer: &Arc<Issuer>,
    record: &Record,
    node: &str,
    session_id: &str,
) -> Result<ExistingSnapshot, ExistingCaptureError> {
    let target = Scope::LiveView {
        node: node.to_owned(),
        session_id: session_id.to_owned(),
        generation: 1,
    };
    let (socket, current, slot) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let current = state
            .command_record(&record.record_id)
            .map_err(|_| Code::NotFoundOrDenied)?;
        let exec = configured(issuer, &current)
            .filter(|exec| exec.node == node)
            .ok_or(Code::NotFoundOrDenied)?;
        if state.node_masked(node) {
            return Err(Code::NotFoundOrDenied.into());
        }
        issuer
            .pane_budget
            .reserve(&record.record_id, Instant::now())?;
        let slot = Slot {
            issuer: issuer.clone(),
            record: record.record_id.clone(),
        };
        audit(
            &state,
            &current,
            "existing_pane_view_intent",
            &target,
            "started",
            None,
        )?;
        (exec.lifecycle_socket.clone(), current, slot)
    };
    let sid = session_id.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let call = json!({"existing_pane_view": {"session_id": sid}});
        let response =
            super::executor_wire::exchange_bounded::<ExistingSnapshot>(&socket, &call, MAX_FRAME)
                .map_err(|_| ExistingCaptureError {
                code: Code::Unavailable,
                reason: "unavailable",
            })?;
        match response {
            WireReply::Error { code } if code == "invalid_configuration" => {
                Err(ExistingCaptureError {
                    code: Code::Unavailable,
                    reason: "list_socket_unconfigured",
                })
            }
            WireReply::Error { code } if code == "grant_denied" => Err(ExistingCaptureError {
                code: Code::NotFoundOrDenied,
                reason: "switched_off",
            }),
            WireReply::Error { code } if code == "unknown_target" => Err(ExistingCaptureError {
                code: Code::NotFoundOrDenied,
                reason: "no_live_process",
            }),
            WireReply::Error { code } if code == "not_supported" => Err(ExistingCaptureError {
                code: Code::NotFoundOrDenied,
                reason: "shared_process",
            }),
            WireReply::Error { code } if code == "not_found" || code == "stale_generation" => {
                Err(ExistingCaptureError {
                    code: Code::NotFoundOrDenied,
                    reason: "not_found",
                })
            }
            WireReply::Error { code } if code == "search_incomplete" => Err(ExistingCaptureError {
                code: Code::Unavailable,
                reason: "search_incomplete",
            }),
            WireReply::Error { code } if code == "deadline_expired" => Err(ExistingCaptureError {
                code: Code::Unavailable,
                reason: "timed_out",
            }),
            WireReply::Error { code } if code == "socket_unavailable" => {
                Err(ExistingCaptureError {
                    code: Code::Unavailable,
                    reason: "daemon_unavailable",
                })
            }
            WireReply::Error { code } if code == "resource_limit" => Err(ExistingCaptureError {
                code: Code::RateLimited,
                reason: "rate_limited",
            }),
            WireReply::Error { .. } => Err(ExistingCaptureError {
                code: Code::Unavailable,
                reason: "unavailable",
            }),
            WireReply::Ok { result }
                if result.text.len() < MAX_FRAME
                    && result.text.lines().count() <= 50
                    && result.text.chars().all(|c| c == '\n' || !c.is_control()) =>
            {
                Ok(result)
            }
            _ => Err(ExistingCaptureError {
                code: Code::Unavailable,
                reason: "unavailable",
            }),
        }
    })
    .await
    .map_err(|_| ExistingCaptureError {
        code: Code::Unavailable,
        reason: "unavailable",
    })?;

    if let Err(err) = &result {
        let outcome = err.reason.to_owned();
        let audit_record = current;
        let audit_target = target;
        let _ = issuer
            .run_authority(move |authority| {
                let state = authority.locked()?;
                audit(
                    &state,
                    &audit_record,
                    "existing_pane_view_complete",
                    &audit_target,
                    &outcome,
                    None,
                )
                .map_err(|_| super::authority::AuthorityError::Storage)
            })
            .await;
    }
    result
}

pub(super) async fn existing_policy_get(
    issuer: &Arc<Issuer>,
    record: &Record,
    node: &str,
    session_id: Option<&str>,
) -> Result<ExistingPolicy, Code> {
    let socket = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        owner_configured(issuer, &state, record, node)?
    };
    let sid = session_id.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let call = json!({"existing_pane_policy": {"session_id": sid}});
        match super::executor_wire::exchange_bounded::<ExistingPolicy>(&socket, &call, MAX_FRAME) {
            Ok(WireReply::Ok { result }) => Ok(result),
            Ok(WireReply::Error { code })
                if matches!(code.as_str(), "peer_uid" | "grant_denied") =>
            {
                Err(Code::NotFoundOrDenied)
            }
            _ => Err(Code::Unavailable),
        }
    })
    .await
    .map_err(|_| Code::Unavailable)?
}

pub(super) async fn existing_policy_set(
    issuer: &Arc<Issuer>,
    record: &Record,
    node: &str,
    all: Option<bool>,
    session_id: Option<&str>,
    mode: Option<&str>,
) -> Result<ExistingPolicy, Code> {
    let (socket, principal) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let socket = owner_configured(issuer, &state, record, node)?;
        (socket, record.principal.clone())
    };
    let sid = session_id.map(str::to_owned);
    let mode = mode.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let call = json!({
            "existing_pane_set": {
                "all": all,
                "session_id": sid,
                "mode": mode,
                "actor": principal,
            }
        });
        match super::executor_wire::exchange_bounded::<ExistingPolicy>(&socket, &call, MAX_FRAME) {
            Ok(WireReply::Ok { result }) => Ok(result),
            Ok(WireReply::Error { code }) if code == "resource_limit" => Err(Code::RateLimited),
            Ok(WireReply::Error { code })
                if matches!(
                    code.as_str(),
                    "peer_uid" | "grant_denied" | "malformed_frame"
                ) =>
            {
                Err(Code::NotFoundOrDenied)
            }
            _ => Err(Code::Unavailable),
        }
    })
    .await
    .map_err(|_| Code::Unavailable)?
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
pub(super) struct ExistingStopChallenge {
    pub(super) session_id: String,
    pub(super) pid: u32,
    pub(super) start_time: String,
    pub(super) expires_at: i64,
    pub(super) token: String,
    pub(super) reason: String,
    pub(super) pane_will_close: bool,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
pub(super) struct ExistingStopReply {
    pub(super) status: String,
    pub(super) request_id: String,
    pub(super) session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) pane_closed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) confirm: Option<ExistingStopChallenge>,
}

pub(super) async fn existing_pane_stop(
    issuer: &Arc<Issuer>,
    record: &Record,
    node: &str,
    session_id: &str,
    request_id: &str,
    confirmation: Option<&super::request::ExistingPaneStopConfirmation>,
) -> Result<ExistingStopReply, Code> {
    let (socket, principal) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let current = state
            .command_record(&record.record_id)
            .map_err(|_| Code::NotFoundOrDenied)?;
        let socket = owner_configured(issuer, &state, &current, node)?;
        let target = Scope::LiveView {
            node: node.to_owned(),
            session_id: session_id.to_owned(),
            generation: 1,
        };
        audit(
            &state,
            &current,
            "existing_pane_stop_intent",
            &target,
            "started",
            Some(request_id),
        )?;
        (socket, current.principal.clone())
    };
    let sid = session_id.to_owned();
    let req_id = request_id.to_owned();
    let conf_json = confirmation.map(|c| {
        json!({
            "pid": c.pid,
            "start_time": c.start_time,
            "expires_at": c.expires_at,
            "token": c.token,
        })
    });
    let result = tokio::task::spawn_blocking(move || {
        let call = json!({
            "existing_pane_stop": {
                "session_id": sid,
                "request_id": req_id,
                "actor": principal,
                "confirmation": conf_json,
            }
        });
        match super::executor_wire::exchange_bounded_timeout::<ExistingStopReply>(
            &socket,
            &call,
            MAX_FRAME,
            Duration::from_secs(15),
        ) {
            Ok(WireReply::Ok { result }) => Ok(result),
            Ok(WireReply::Error { code }) if code == "request_conflict" => Err(Code::BadMessage),
            Ok(WireReply::Error { code })
                if matches!(
                    code.as_str(),
                    "peer_uid" | "grant_denied" | "malformed_frame"
                ) =>
            {
                Err(Code::NotFoundOrDenied)
            }
            _ => Err(Code::Unavailable),
        }
    })
    .await
    .map_err(|_| Code::Unavailable)?;
    if let Ok(state) = issuer.authority.locked() {
        if let Ok(current) = state.command_record(&record.record_id) {
            let outcome = match &result {
                Ok(r) => format!("{}:{}", r.status, r.reason.as_deref().unwrap_or("ok")),
                Err(c) => format!("error:{c:?}"),
            };
            let target = Scope::LiveView {
                node: node.to_owned(),
                session_id: session_id.to_owned(),
                generation: 1,
            };
            let _ = audit(
                &state,
                &current,
                "existing_pane_stop_complete",
                &target,
                &outcome,
                Some(request_id),
            );
        }
    }
    result
}

pub(super) async fn existing_pane_stop_lookup(
    issuer: &Arc<Issuer>,
    record: &Record,
    node: &str,
    request_id: &str,
) -> Result<ExistingStopReply, Code> {
    let (socket, principal) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let current = state
            .command_record(&record.record_id)
            .map_err(|_| Code::NotFoundOrDenied)?;
        let socket = owner_configured(issuer, &state, &current, node)?;
        (socket, current.principal.clone())
    };
    let req_id = request_id.to_owned();
    tokio::task::spawn_blocking(move || {
        let call = json!({
            "existing_pane_stop_lookup": {
                "request_id": req_id,
                "actor": principal,
            }
        });
        match super::executor_wire::exchange_bounded::<ExistingStopReply>(&socket, &call, MAX_FRAME)
        {
            Ok(WireReply::Ok { result }) => Ok(result),
            Ok(WireReply::Error { code })
                if matches!(code.as_str(), "peer_uid" | "grant_denied" | "not_found") =>
            {
                Err(Code::NotFoundOrDenied)
            }
            _ => Err(Code::Unavailable),
        }
    })
    .await
    .map_err(|_| Code::Unavailable)?
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RemoteReply {
    Forwarded(ForwardedPane),
    Refused(RefusedPane),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardedPane {
    forwarded: bool,
    reply: WireReply<Snapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedPane {
    forwarded: bool,
    code: String,
}

async fn read_remote(
    issuer: &Arc<Issuer>,
    record: &Record,
    node: &str,
    session_id: &str,
    generation: u64,
    remote: &RemoteRead,
) -> Result<Snapshot, Code> {
    let client = issuer.commands.remote_client().ok_or(Code::Unavailable)?;
    let call = json!({
        "actor":{"iss":remote.actor.iss,"sub":remote.actor.sub,"class":"owner","grant":"pane"},
        "call":{"request":{
            "version":1,"request_id":remote.request_id,"verb":"pane",
            "target":{"kind":"execution","session_id":session_id,"generation":generation},
            "args":{},"deadline":null
        }}
    });
    let issuer_guard = issuer.clone();
    let record_guard = record.clone();
    let node_guard = node.to_owned();
    let expected = remote.actor.clone();
    let bytes = tokio::time::timeout(
        Duration::from_secs(2),
        client.executor_guarded_read(node, &call, move || {
            issuer_guard.authority.locked().is_ok_and(|state| {
                remote_actor(&issuer_guard, &state, &record_guard, &node_guard).as_ref()
                    == Some(&expected)
            })
        }),
    )
    .await
    .map_err(|_| Code::Unavailable)?
    .map_err(|error| match error {
        ExchangeError::Withdrawn => Code::NotFoundOrDenied,
        _ => Code::Unavailable,
    })?;
    let mut snapshot = decode_remote(&bytes)?;
    snapshot.remote = Some(remote.clone());
    Ok(snapshot)
}

fn decode_remote(bytes: &[u8]) -> Result<Snapshot, Code> {
    if bytes.len() > MAX_FRAME {
        return Err(Code::Unavailable);
    }
    match serde_json::from_slice::<RemoteReply>(bytes) {
        Ok(RemoteReply::Forwarded(answer)) if answer.forwarded => validate_snapshot(answer.reply),
        Ok(RemoteReply::Refused(answer)) if !answer.forwarded => match answer.code.as_str() {
            "not_found_or_denied" => Err(Code::NotFoundOrDenied),
            "rate_limited" => Err(Code::RateLimited),
            _ => Err(Code::Unavailable),
        },
        _ => Err(Code::Unavailable),
    }
}

fn read(socket: &Path, session_id: &str, generation: u64) -> Result<Snapshot, Code> {
    let call = json!({"pane_view":{"session_id":session_id,"generation":generation}});
    let response = super::executor_wire::exchange_bounded::<Snapshot>(socket, &call, MAX_FRAME)
        .map_err(|_| Code::Unavailable)?;
    validate_snapshot(response)
}

fn validate_snapshot(response: WireReply<Snapshot>) -> Result<Snapshot, Code> {
    match response {
        WireReply::Error { code }
            if matches!(code.as_str(), "grant_denied" | "stale_generation") =>
        {
            Err(Code::NotFoundOrDenied)
        }
        WireReply::Ok { result }
            if result.text.len() < MAX_FRAME
                && result.text.lines().count() <= 50
                && result.text.chars().all(|c| c == '\n' || !c.is_control()) =>
        {
            Ok(result)
        }
        _ => Err(Code::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::super::authority::GrantPreset;
    use super::*;
    use crate::enroll_oidc::signed_fixture::Fixture;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    #[test]
    fn pane_rate_limits_record_node_and_concurrency() {
        let budget = Budget::default();
        let now = Instant::now();
        budget.reserve("a", now).unwrap();
        assert_eq!(budget.reserve("a", now), Err(Code::RateLimited));
        budget.reserve("b", now).unwrap();
        assert_eq!(budget.reserve("c", now), Err(Code::RateLimited));
        let release = |record: &str| {
            let mut state = budget.0.lock().unwrap();
            state.live -= 1;
            state.records.get_mut(record).unwrap().1 = false;
        };
        release("a");
        release("b");
        assert_eq!(
            budget.reserve("a", now + REFRESH / 2),
            Err(Code::RateLimited)
        );
        for index in 0..58 {
            let record = format!("test-{index}");
            budget.reserve(&record, now + REFRESH).unwrap();
            release(&record);
        }
        assert_eq!(budget.reserve("new", now + REFRESH), Err(Code::RateLimited));
        budget.reserve("a", now + WINDOW).unwrap();
    }

    #[test]
    fn remote_pane_reply_requires_bounded_inert_forwarded_data() {
        let wrap = |forwarded, text: &str| {
            serde_json::to_vec(&json!({
                "forwarded":forwarded,
                "reply":{"status":"ok","result":{"text":text,"truncated":false}}
            }))
            .unwrap()
        };
        let valid = wrap(true, "fixture");
        assert_eq!(decode_remote(&valid).unwrap().text, "fixture");
        assert_eq!(
            decode_remote(&wrap(false, "fixture")).unwrap_err(),
            Code::Unavailable
        );
        assert_eq!(
            decode_remote(&wrap(true, "fixture\u{1b}[31m")).unwrap_err(),
            Code::Unavailable
        );
        let mut oversized = valid;
        oversized.resize(MAX_FRAME + 1, b' ');
        assert_eq!(decode_remote(&oversized).unwrap_err(), Code::Unavailable);
        assert_eq!(
            decode_remote(br#"{"forwarded":false,"code":"rate_limited"}"#).unwrap_err(),
            Code::RateLimited
        );
    }

    const CANARY: &str = "pane-fixture-only-content-7ba4";
    const LOG_CONTROL: &str = "XMSG_PANE_LOG_SCAN_CONTROL";

    #[test]
    fn pane_payload_has_no_process_log_output() {
        let run = |plant| {
            let mut process = std::process::Command::new(std::env::current_exe().unwrap());
            process.args([
                "--exact",
                "mission_control::pane_view::tests::pane_authority_audit_and_transient_payload",
                "--nocapture",
            ]);
            if plant {
                process.env(LOG_CONTROL, "1");
            } else {
                process.env_remove(LOG_CONTROL);
            }
            let result = process.output().unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(
                String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "inner test did not run"
            );
            [result.stdout, result.stderr].iter().any(|stream| {
                stream
                    .windows(CANARY.len())
                    .any(|part| part == CANARY.as_bytes())
            })
        };
        assert!(run(true), "log scanner missed the planted canary");
        assert!(!run(false), "pane canary reached collector logs");
    }

    #[tokio::test]
    async fn pane_authority_audit_and_transient_payload() {
        if std::env::var_os(LOG_CONTROL).is_some() {
            eprintln!("{CANARY}");
            return;
        }
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("pane.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut cfg = super::super::tests::config(&oidc.issuer());
        cfg.executor = Some(ExecutorConfig {
            lifecycle_socket: socket,
            node: "fixture.node".into(),
            observe: true,
            commands: Vec::new(),
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        });
        let issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, cfg).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let node = "fixture.node";
        let target = Scope::LiveView {
            node: node.into(),
            session_id: "session-42".into(),
            generation: 4,
        };
        for class in [
            Class::Native,
            Class::Machine,
            Class::Delegated,
            Class::Viewer,
        ] {
            let mut record = owner.record.clone();
            record.class = class;
            assert!(!entitled(&record, node), "admitted {class:?}");
        }
        for (preset, permissions, scope) in [
            (
                GrantPreset::Operator,
                vec![Permission::ObserveFull, Permission::Transcript],
                node,
            ),
            (
                GrantPreset::Owner,
                vec![Permission::ObserveFull, Permission::Transcript],
                node,
            ),
            (GrantPreset::Owner, vec![Permission::ObserveFull], node),
            (GrantPreset::Owner, vec![Permission::Transcript], node),
            (
                GrantPreset::Owner,
                vec![Permission::ObserveFull, Permission::Transcript],
                "other.node",
            ),
        ] {
            let mut record = owner.record.clone();
            record.grants = Grants::Granted {
                preset: Some(preset),
                permissions,
                scope: vec![Scope::Node { node: scope.into() }],
                grant_name: "synthetic".into(),
            };
            assert!(!entitled(&record, node), "admitted {preset:?}");
        }
        issuer
            .authority
            .edit_fixture_record(&owner.record.record_id, |record| {
                record.grants = Grants::Granted {
                    preset: Some(GrantPreset::Owner),
                    permissions: GrantPreset::Owner.permissions(),
                    scope: vec![Scope::Node { node: node.into() }],
                    grant_name: "scoped-owner".into(),
                };
            });
        assert_eq!(
            capture(&issuer, &owner.record, &target).await.unwrap_err(),
            Code::NotFoundOrDenied
        );
        issuer
            .authority
            .edit_fixture_record(&owner.record.record_id, |record| {
                record.grants = Grants::Owner;
            });
        assert!(capture(&issuer, &native.record, &target).await.is_err());
        assert!(capture(&issuer, &delegated.record, &target).await.is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let trigger = |action: &str| {
            issuer
                .authority
                .locked()
                .unwrap()
                .conn
                .execute_batch(&format!(
                    "CREATE TEMP TRIGGER fault BEFORE INSERT ON audit WHEN NEW.action='{action}'
                 BEGIN SELECT RAISE(ABORT,'fixture audit unavailable'); END;"
                ))
                .unwrap();
        };
        let clear_trigger = || {
            issuer
                .authority
                .locked()
                .unwrap()
                .conn
                .execute_batch("DROP TRIGGER fault")
                .unwrap()
        };
        trigger("pane_view_intent");
        assert_eq!(
            capture(&issuer, &owner.record, &target).await.unwrap_err(),
            Code::Unavailable
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        clear_trigger();
        *issuer.pane_budget.0.lock().unwrap() = Counts::default();

        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::header, Message};

        let collector =
            crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
        let url = format!(
            "{}/v1/mission-control/session",
            collector.url.replacen("http:", "ws:", 1)
        );
        let mut request = url.into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request
            .headers_mut()
            .insert(header::ORIGIN, "https://collector.example".parse().unwrap());
        request.headers_mut().insert(
            header::COOKIE,
            format!("{}={}", super::super::SESSION_COOKIE, owner.handle)
                .parse()
                .unwrap(),
        );
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(request),
        )
        .await
        .unwrap()
        .unwrap();
        ws.send(Message::Text(
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["pane_view"]})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let hello: serde_json::Value = tokio::time::timeout(Duration::from_secs(5), async {
            serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(hello["capabilities"], json!(["pane_view"]));
        assert_eq!(hello["pane_view_node"], node);

        let fake_issuer = issuer.clone();
        let fake = std::thread::spawn(move || {
            for fault in [
                None,
                Some("ABORT, 'fixture release audit unavailable'"),
                Some("IGNORE"),
            ] {
                let expires = Instant::now() + Duration::from_secs(4);
                let mut peer = loop {
                    match listener.accept() {
                        Ok((peer, _)) => break peer,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < expires =>
                        {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("test capture was not attempted: {error}"),
                    }
                };
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut input = String::new();
                BufReader::new(&peer).read_line(&mut input).unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&input).unwrap(),
                    json!({"pane_view":{"session_id":"session-42","generation":4}})
                );
                if let Some(fault) = fault {
                    fake_issuer.authority.locked().unwrap().conn.execute_batch(&format!(
                        "CREATE TEMP TRIGGER fault BEFORE INSERT ON audit WHEN NEW.action='pane_view_complete'
                         BEGIN SELECT RAISE({fault}); END;"
                    )).unwrap();
                }
                writeln!(
                    peer,
                    "{}",
                    json!({"status":"ok","result":{"text":CANARY,"truncated":false}})
                )
                .unwrap();
            }
        });
        for (id, fault) in [(2, false), (3, true), (4, true)] {
            *issuer.pane_budget.0.lock().unwrap() = Counts::default();
            ws.send(Message::Text(
                json!({"v":1,"type":"pane_view","id":id,"node":node,
                    "session_id":"session-42","generation":4})
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let view: serde_json::Value = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Message::Text(frame) = ws.next().await.unwrap().unwrap() {
                        if fault {
                            assert!(
                                !frame.contains(CANARY),
                                "audit failure released pane content"
                            );
                        }
                        let body: serde_json::Value = serde_json::from_str(&frame).unwrap();
                        if body["re"] == id {
                            break body;
                        }
                    }
                }
            })
            .await
            .unwrap();
            if fault {
                assert_eq!(view["type"], "error");
                assert_eq!(view["code"], "not_found_or_denied");
                clear_trigger();
            } else {
                assert_eq!(
                    view,
                    json!({"v":1,"type":"pane_view","re":id,"node":node,
                    "session_id":"session-42","generation":4,"text":CANARY,"truncated":false})
                );
            }
        }
        fake.join().unwrap();
        let state = issuer.authority.locked().unwrap();
        let database: String = state
            .conn
            .query_row("PRAGMA database_list", [], |row| row.get(2))
            .unwrap();
        assert!(Path::new(&database).is_file());
        let contains = |file: &str| {
            std::fs::read(file).is_ok_and(|bytes| {
                bytes
                    .windows(CANARY.len())
                    .any(|window| window == CANARY.as_bytes())
            })
        };
        let planted = dir.path().join("planted-control");
        std::fs::write(&planted, CANARY).unwrap();
        assert!(
            contains(planted.to_str().unwrap()),
            "canary scan control failed"
        );
        for file in [
            database.clone(),
            format!("{database}-wal"),
            format!("{database}-journal"),
        ] {
            assert!(!contains(&file), "pane canary persisted to collector state");
        }
        fn scan(path: &Path, contains: &impl Fn(&str) -> bool) {
            for entry in std::fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    scan(&entry.path(), contains);
                } else if kind.is_file() {
                    assert!(
                        !contains(entry.path().to_str().unwrap()),
                        "pane canary persisted"
                    );
                }
            }
        }
        scan(collector.files_path(), &contains);
        drop(state);
        let rows = issuer.authority.audit_records().unwrap();
        assert!(
            rows.iter().any(|entry| {
                entry.action == "pane_view_complete"
                    && entry.read_scope.as_deref() == Some(std::slice::from_ref(&target))
                    && entry.outcome.as_deref() == Some(format!("ok:{}", CANARY.len()).as_str())
            }),
            "{rows:?}"
        );
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        assert!(!complete(
            &issuer,
            &issuer.authority.locked().unwrap(),
            &owner.record,
            &target,
            CANARY.len(),
            None,
        ));
    }
}
