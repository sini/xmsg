use axum::{
    body::Bytes,
    extract::{rejection::QueryRejection, DefaultBodyLimit, Path as AxumPath, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;

use crate::error::AppError;
use crate::registry;
use crate::storage::{self, ReplyRecord};
use crate::surface::{self, Sender};

pub struct AppState {
    pub sessions_dirs: Vec<PathBuf>,
    pub agy_config: crate::agy::AgyConfig,
    pub agy_store: crate::agy::AgyStore,
    pub pi_store: crate::pi::PiStore,
    pub pi_notify_tx: broadcast::Sender<String>,
    pub svc_store: crate::svc::SvcStore,
    pub svc_notify_tx: broadcast::Sender<String>,
    pub node_name: String,
    pub max_body: usize,
    pub max_attachment_bytes: usize,
    pub request_counter: AtomicU64,
    pub db: Arc<Mutex<rusqlite::Connection>>,
    pub notify_tx: broadcast::Sender<String>,
    pub reply_ttl: Duration,
    pub idempotency_ttl: Duration,
    pub long_poll_semaphore: Arc<tokio::sync::Semaphore>,
    pub fed_state: Option<Arc<crate::fed::FedState>>,
}

impl AppState {
    pub fn is_leaf(&self) -> bool {
        self.fed_state.as_ref().map(|f| f.is_leaf).unwrap_or(false)
    }

    pub fn multi_principal_leaf(&self) -> bool {
        self.is_leaf()
            && self.fed_state.as_ref().is_some_and(|f| {
                f.leaf_principal
                    .as_ref()
                    .is_some_and(|p| p.single().is_none())
            })
    }

    pub fn leaf_principal(&self) -> Option<&str> {
        self.fed_state
            .as_ref()
            .and_then(|f| f.leaf_principal.as_ref()?.single())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageDetailResponse {
    pub id: String,
    pub created_at: i64,
    pub session_id: String,
    pub from_name: String,
    pub bytes: usize,
    pub outcome: String,
    pub recipient_harness: String,
    #[serde(default)]
    pub return_harness: Option<String>,
    #[serde(default)]
    pub return_session_id: Option<String>,
    #[serde(default)]
    pub thread_id: String,
    pub replies: Vec<ReplyRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LongPollQuery {
    pub after: Option<i64>,
    pub wait: Option<u64>,
}

/// `POST /v1/messages` (A13). `from` is the anonymous caller's own description (A15).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendRequest {
    #[serde(default)]
    pub awaits_reply: bool,
    pub to: String,
    pub text: String,
    #[serde(default)]
    pub attachments: Vec<crate::client::AttachmentRef>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub(crate) author: Option<crate::owner_attested_send::Author>,
}

/// `POST /v1/messages/{id}/replies` (A13).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyRequest {
    #[serde(default)]
    pub completes: bool,
    pub text: String,
    #[serde(default)]
    pub attachments: Vec<crate::client::AttachmentRef>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let health = Router::new().route("/healthz", get(healthz_handler));
    if state.multi_principal_leaf() {
        return health.with_state(state);
    }
    // axum caps a body at 2 MiB on its own; a larger `--max-body` lifts it, so `parse_json` is
    // the limit that answers.
    let body_limit = state.max_body.max(2 << 20);
    health
        .route("/v1/recipients", get(list_recipients_handler))
        .route("/v1/sessions", get(retired_sessions_handler))
        .route("/v1/messages", post(send_handler))
        .route(
            "/v1/messages/idempotency/{key}",
            get(get_message_by_idempotency_handler),
        )
        .route(
            "/v1/attachments",
            post(attach_handler).layer(DefaultBodyLimit::max(state.max_attachment_bytes)),
        )
        .route(
            "/v1/messages/{id}/attachments/{index}",
            get(read_attachment_handler),
        )
        .route("/v1/messages/{id}", get(get_message_handler))
        .route(
            "/v1/messages/{id}/awaited/release",
            post(release_awaited_handler),
        )
        .route(
            "/v1/messages/{id}/replies",
            get(get_replies_handler).post(reply_handler),
        )
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state)
}

#[derive(Clone)]
struct LocalHealth;

pub fn build_unix_router(state: Arc<AppState>) -> Router {
    build_unix_router_with_enrollment(state, crate::ca_health::Config::default())
}

pub fn build_unix_router_with_enrollment(
    state: Arc<AppState>,
    config: crate::ca_health::Config,
) -> Router {
    build_router(state.clone())
        .merge(
            Router::new()
                .route(
                    "/v1/diagnostics/federation",
                    get(federation_diagnostics_handler),
                )
                .route(
                    "/v1/diagnostics/enrollment",
                    get(enrollment_diagnostics_handler),
                )
                .route("/v1/locate", get(locate_handler))
                .route("/v1/observe/events", get(observe_events_handler))
                .route("/v1/enrollment/pending", get(enrollment_pending_handler))
                .route(
                    "/v1/enrollment/{id}/approve",
                    post(enrollment_approve_handler),
                )
                .route("/v1/enrollment/{id}/deny", post(enrollment_deny_handler))
                .route("/v1/harnesses/reload", post(harnesses_reload_handler))
                .route(
                    "/v1/harnesses/{name}/revoke",
                    post(harnesses_revoke_handler),
                )
                .route("/v1/pairing/id", get(pairing_id_handler))
                .route("/v1/pairing/list", get(pairing_list_handler))
                .route("/v1/diagnostics/pairing", get(pairing_diagnostics_handler))
                .route("/v1/pairing/accept", post(pairing_accept_handler))
                .route("/v1/pairing/start", post(pairing_start_handler))
                .route("/v1/pairing/cancel", post(pairing_cancel_handler))
                .route("/v1/pairing/remove", post(pairing_remove_handler))
                .route("/v1/pairing/set-addr", post(pairing_set_addr_handler))
                .route("/v1/pairing/block", post(pairing_block_handler))
                .route("/v1/pairing/unblock", post(pairing_unblock_handler))
                .route("/v1/pairing/reset", post(pairing_reset_handler))
                .route(
                    "/v1/executor/approval/review",
                    post(executor_approval_review_handler),
                )
                .route(
                    "/v1/executor/approval/decide",
                    post(executor_approval_decide_handler),
                )
                .route(
                    "/v1/executor/role/handover",
                    post(executor_role_handover_handler),
                )
                .route(
                    "/v1/executor/role/withdraw",
                    post(executor_role_withdraw_handler),
                )
                .route(
                    "/v1/executor/role/accept",
                    post(executor_role_accept_handler),
                )
                .layer(DefaultBodyLimit::max(4096))
                .with_state(state),
        )
        .layer(Extension(LocalHealth))
        .layer(Extension(config))
}

fn require_local_non_plugin_owner(
    state: &AppState,
    peer: &PeerInfo,
    action: &str,
) -> Result<(), AppError> {
    let Some(cred) = peer.as_ref().and_then(|p| p.0 .0.peer.as_ref()) else {
        return Err(AppError::Denied(format!(
            "{action} requires a local same-UID Unix connection"
        )));
    };
    if cred.uid != crate::agent::current_uid() {
        return Err(AppError::Denied(format!(
            "{action} requires a local same-UID Unix connection"
        )));
    }
    if let Some(pid) = cred.pid {
        if let Ok(starttime) = crate::process::starttime(&state.agy_config.proc_root, pid) {
            let is_plugin = state
                .db
                .lock()
                .ok()
                .and_then(|conn| crate::plugin::is_plugin_process(&conn, pid, &starttime).ok())
                .unwrap_or(false);
            if is_plugin {
                return Err(AppError::Denied(format!(
                    "plugin processes cannot invoke {action}"
                )));
            }
        }
    }
    Ok(())
}

async fn resolve_main_session_carrier(
    state: &AppState,
    peer: &PeerInfo,
) -> Result<crate::mission_control::executor_wire::ApprovalChannelDecisionCarrier, AppError> {
    let Some(cred) = http_peer(peer) else {
        return Err(AppError::Denied(
            "executor role calls require a local Unix socket caller".to_owned(),
        ));
    };
    if cred.uid != crate::agent::current_uid() {
        return Err(AppError::Denied(
            "executor role calls require the node UID".to_owned(),
        ));
    }
    let pid = cred.pid.ok_or_else(|| {
        AppError::Denied("executor role calls require a kernel peer PID".to_owned())
    })?;
    let start_time = crate::process::starttime(&state.agy_config.proc_root, pid)
        .map_err(|_| AppError::Denied("caller process start time unavailable".to_owned()))?;
    let session = surface::trace_caller_peer(state, cred).await?;
    let is_main_harness = matches!(session.harness.as_str(), "claude" | "codex" | "agy" | "pi")
        && session.kind != "subagent"
        && session.kind != "daemon"
        && !session.session_id.contains('/')
        && !session.session_id.is_empty();
    if !is_main_harness {
        return Err(AppError::Denied(
            "executor role calls require a main harness session".to_owned(),
        ));
    }
    Ok(
        crate::mission_control::executor_wire::ApprovalChannelDecisionCarrier::Session {
            address: format!("{}@{}", session.session_id, state.node_name),
            pid,
            start_time,
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionApprovalReviewBody {
    session_id: String,
    generation: u64,
    approval_id: String,
    #[serde(default)]
    review_detail: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionApprovalDecideBody {
    session_id: String,
    generation: u64,
    turn_id: String,
    approval_id: String,
    operation_digest: String,
    option_id: String,
    #[serde(default = "default_allow_once")]
    decision: String,
}

fn default_allow_once() -> String {
    "allow_once".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRoleHandoverBody {
    role: String,
    successor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRoleBody {
    role: String,
}

async fn executor_approval_review_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: SessionApprovalReviewBody = parse_json(&state, &body)?;
    let carrier = resolve_main_session_carrier(&state, &peer).await?;
    let db = state.db.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let reply = tokio::task::spawn_blocking(move || {
        crate::executor_forward::session_approval_review(
            &db,
            carrier,
            &req.session_id,
            req.generation,
            &req.approval_id,
            req.review_detail,
            deadline,
        )
    })
    .await
    .map_err(|_| AppError::Internal("executor review task failed".to_owned()))?
    .map_err(|(status, msg)| (status, Json(serde_json::json!({ "error": msg }))).into_response());
    match reply {
        Ok(val) => Ok(Json(val).into_response()),
        Err(resp) => Ok(resp),
    }
}

async fn executor_approval_decide_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: SessionApprovalDecideBody = parse_json(&state, &body)?;
    let carrier = resolve_main_session_carrier(&state, &peer).await?;
    let db = state.db.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let reply = tokio::task::spawn_blocking(move || {
        crate::executor_forward::session_approval_decide(
            &db,
            carrier,
            &req.session_id,
            req.generation,
            &req.turn_id,
            &req.approval_id,
            &req.operation_digest,
            &req.option_id,
            &req.decision,
            deadline,
        )
    })
    .await
    .map_err(|_| AppError::Internal("executor decide task failed".to_owned()))?
    .map_err(|(status, msg)| (status, Json(serde_json::json!({ "error": msg }))).into_response());
    match reply {
        Ok(val) => Ok(Json(val).into_response()),
        Err(resp) => Ok(resp),
    }
}

async fn executor_role_handover_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: SessionRoleHandoverBody = parse_json(&state, &body)?;
    let carrier = resolve_main_session_carrier(&state, &peer).await?;
    let db = state.db.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let reply = tokio::task::spawn_blocking(move || {
        crate::executor_forward::session_role_action(
            &db,
            carrier,
            "handover",
            &req.role,
            Some(&req.successor),
            deadline,
        )
    })
    .await
    .map_err(|_| AppError::Internal("executor role handover task failed".to_owned()))?
    .map_err(|(status, msg)| (status, Json(serde_json::json!({ "error": msg }))).into_response());
    match reply {
        Ok(val) => Ok(Json(val).into_response()),
        Err(resp) => Ok(resp),
    }
}

async fn executor_role_withdraw_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: SessionRoleBody = parse_json(&state, &body)?;
    let carrier = resolve_main_session_carrier(&state, &peer).await?;
    let db = state.db.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let reply = tokio::task::spawn_blocking(move || {
        crate::executor_forward::session_role_action(
            &db, carrier, "withdraw", &req.role, None, deadline,
        )
    })
    .await
    .map_err(|_| AppError::Internal("executor role withdraw task failed".to_owned()))?
    .map_err(|(status, msg)| (status, Json(serde_json::json!({ "error": msg }))).into_response());
    match reply {
        Ok(val) => Ok(Json(val).into_response()),
        Err(resp) => Ok(resp),
    }
}

async fn executor_role_accept_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: SessionRoleBody = parse_json(&state, &body)?;
    let carrier = resolve_main_session_carrier(&state, &peer).await?;
    let db = state.db.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let reply = tokio::task::spawn_blocking(move || {
        crate::executor_forward::session_role_action(
            &db, carrier, "accept", &req.role, None, deadline,
        )
    })
    .await
    .map_err(|_| AppError::Internal("executor role accept task failed".to_owned()))?
    .map_err(|(status, msg)| (status, Json(serde_json::json!({ "error": msg }))).into_response());
    match reply {
        Ok(val) => Ok(Json(val).into_response()),
        Err(resp) => Ok(resp),
    }
}

fn require_local_positive_non_plugin_owner(
    state: &AppState,
    peer: &PeerInfo,
    action: &str,
) -> Result<(), AppError> {
    let Some(cred) = peer.as_ref().and_then(|p| p.0 .0.peer.as_ref()) else {
        return Err(AppError::Denied(format!(
            "pairing.caller_indeterminate: {action} requires a local same-UID Unix connection"
        )));
    };
    if cred.uid != crate::agent::current_uid() {
        return Err(AppError::Denied(format!(
            "pairing.caller_indeterminate: {action} requires a same-UID Unix connection"
        )));
    }
    let Some(pid) = cred.pid else {
        return Err(AppError::Denied(format!(
            "pairing.caller_indeterminate: caller PID unavailable for {action}"
        )));
    };
    let starttime = crate::process::starttime(&state.agy_config.proc_root, pid).map_err(|_| {
        AppError::Denied(format!(
            "pairing.caller_indeterminate: caller start time unavailable for {action}"
        ))
    })?;
    let conn = state.db.lock().map_err(|_| {
        AppError::Denied(format!(
            "pairing.caller_indeterminate: plugin lookup unavailable for {action}"
        ))
    })?;
    let is_plugin = crate::plugin::is_plugin_process(&conn, pid, &starttime).map_err(|_| {
        AppError::Denied(format!(
            "pairing.caller_indeterminate: plugin lookup failed for {action}"
        ))
    })?;
    if is_plugin {
        return Err(AppError::Denied(format!(
            "pairing.caller_indeterminate: plugin processes cannot invoke {action}"
        )));
    }
    Ok(())
}

fn pairing_fed_and_runtime(
    state: &AppState,
) -> Result<
    (
        Arc<crate::fed::FedState>,
        Arc<crate::pairing::service::PairingRuntime>,
    ),
    AppError,
> {
    let fed = state.fed_state.clone().ok_or_else(|| {
        AppError::ServiceUnavailable("federation is not enabled on this daemon".into())
    })?;
    let rt = crate::pairing::service::pairing_runtime(&fed);
    Ok((fed, rt))
}

fn map_pairing_error(err: crate::pairing::budgets::PairingError) -> AppError {
    use crate::pairing::budgets::PairingError;
    match err {
        PairingError::CallerIndeterminate(_) => AppError::Denied(err.to_string()),
        PairingError::NotFound(_) => AppError::NotFoundDetail(err.to_string()),
        PairingError::InvalidDeviceId(_)
        | PairingError::InvalidAddress(_)
        | PairingError::InvalidAlias(_)
        | PairingError::TargetsRequired(_)
        | PairingError::KeyAlgorithm(_)
        | PairingError::LegacyConfigOwned(_)
        | PairingError::UnblockWouldRestore(_) => AppError::BadRequest(err.to_string()),
        PairingError::ReloadFailed { .. } | PairingError::Internal(_) => {
            AppError::Internal(err.to_string())
        }
        _ => AppError::OpDenied(err.to_string()),
    }
}

fn pairing_error_response(err: crate::pairing::budgets::PairingError) -> axum::response::Response {
    use crate::pairing::budgets::PairingError;
    match &err {
        PairingError::ReloadFailed {
            committed_revision,
            installed_revision,
            error,
        } => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": err.to_string(),
                "code": "pairing.reload_failed",
                "committed": true,
                "committed_revision": committed_revision,
                "installed_revision": installed_revision,
                "detail": error,
            })),
        )
            .into_response(),
        _ => map_pairing_error(err).into_response(),
    }
}

#[derive(serde::Deserialize)]
struct PairingIntentBody {
    peer_id: String,
    #[serde(default = "default_pairing_profile")]
    profile: String,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    principals: Vec<String>,
    grant_not_after: Option<i64>,
    #[serde(default)]
    addresses: Vec<String>,
    name: Option<String>,
    #[serde(default)]
    wait: bool,
}

#[derive(serde::Deserialize)]
struct PairingSetAddrBody {
    peer_id: String,
    address: String,
}

fn default_pairing_profile() -> String {
    "contact".to_string()
}

#[derive(serde::Deserialize)]
struct PairingTargetBody {
    target: String,
}

async fn pairing_id_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
) -> Result<Json<serde_json::Value>, AppError> {
    require_local_non_plugin_owner(&state, &peer, "pairing id")?;
    let (fed, rt) = pairing_fed_and_runtime(&state)?;
    let id_rt = crate::fed_identity::runtime_for(&fed.db);
    let restart_required = id_rt.as_ref().is_some_and(|s| *s.reset_tx.borrow() > 0);
    match rt.service.own_device_id(&fed) {
        Ok(id) => {
            let mut out = json!({ "device_id": id.to_device_id_string() });
            if restart_required {
                out["restart_required"] = json!(true);
            }
            if let Some(err) = id_rt.and_then(|s| s.status_error) {
                out["federation_error"] = json!(err);
            }
            Ok(Json(out))
        }
        Err(e) => {
            if let Some(err) = id_rt.and_then(|s| s.status_error) {
                Ok(Json(json!({
                    "device_id": serde_json::Value::Null,
                    "federation_error": err,
                })))
            } else {
                Err(map_pairing_error(e))
            }
        }
    }
}

async fn pairing_list_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
) -> Result<Json<serde_json::Value>, AppError> {
    require_local_non_plugin_owner(&state, &peer, "pairing list")?;
    let (fed, rt) = pairing_fed_and_runtime(&state)?;
    let body = rt
        .service
        .list_state(&fed)
        .await
        .map_err(map_pairing_error)?;
    Ok(Json(body))
}

async fn pairing_diagnostics_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
) -> Result<Json<serde_json::Value>, AppError> {
    require_local_non_plugin_owner(&state, &peer, "pairing diagnostics")?;
    let (fed, rt) = pairing_fed_and_runtime(&state)?;
    let body = rt
        .service
        .diagnostics(&fed, rt.service.has_fed_listen())
        .await
        .map_err(map_pairing_error)?;
    Ok(Json(body))
}

async fn pairing_accept_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingIntentBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair accept") {
        return e.into_response();
    }
    let (fed, rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let profile = match crate::pairing::codec::PairingProfile::parse(&body.profile) {
        Ok(p) => p,
        Err(e) => return AppError::BadRequest(e.to_string()).into_response(),
    };
    if body.addresses.len() > 1 {
        return pairing_error_response(crate::pairing::budgets::PairingError::InvalidAddress(
            "pair accept accepts at most one --address".into(),
        ));
    }
    let explicit_addr = match body.addresses.first() {
        Some(raw) => match crate::pairing::service::validate_host_port(raw) {
            Ok(v) => Some(v),
            Err(e) => return pairing_error_response(e),
        },
        None => None,
    };
    let peer_dev_id = crate::pairing::codec::SpkiDeviceId::parse_device_id_string(&body.peer_id)
        .ok()
        .map(|d| d.0);
    let alias = match body.name.as_deref() {
        Some(raw) => match crate::pairing::service::validate_alias(raw, &fed, peer_dev_id.as_ref())
        {
            Ok(v) => Some(v),
            Err(e) => return pairing_error_response(e),
        },
        None => None,
    };
    let (intent, _reconfirmed) = match rt
        .service
        .create_intent_with_addr(
            &fed,
            &body.peer_id,
            crate::pairing::service::IntentRole::Responder,
            profile,
            body.targets,
            body.principals,
            body.grant_not_after,
            explicit_addr,
            alias,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return pairing_error_response(e),
    };
    if !body.wait {
        return AppError::OpDenied(
            "pairing.pending: responder intent opened without waiting for activation".into(),
        )
        .into_response();
    }
    match rt.service.wait_for_responder(&intent).await {
        Ok(summary) => Json(serde_json::to_value(summary).unwrap()).into_response(),
        Err(e) => pairing_error_response(e),
    }
}

async fn pairing_start_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingIntentBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair start") {
        return e.into_response();
    }
    let (fed, rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let profile = match crate::pairing::codec::PairingProfile::parse(&body.profile) {
        Ok(p) => p,
        Err(e) => return AppError::BadRequest(e.to_string()).into_response(),
    };
    let mut validated_addrs = Vec::with_capacity(body.addresses.len());
    for raw in &body.addresses {
        match crate::pairing::service::validate_host_port(raw) {
            Ok(v) => validated_addrs.push(v),
            Err(e) => return pairing_error_response(e),
        }
    }
    let explicit_addr = validated_addrs.first().cloned();
    let peer_dev_id = crate::pairing::codec::SpkiDeviceId::parse_device_id_string(&body.peer_id)
        .ok()
        .map(|d| d.0);
    let alias = match body.name.as_deref() {
        Some(raw) => match crate::pairing::service::validate_alias(raw, &fed, peer_dev_id.as_ref())
        {
            Ok(v) => Some(v),
            Err(e) => return pairing_error_response(e),
        },
        None => None,
    };
    let (intent, _reconfirmed) = match rt
        .service
        .create_intent_with_addr(
            &fed,
            &body.peer_id,
            crate::pairing::service::IntentRole::Initiator,
            profile,
            body.targets,
            body.principals,
            body.grant_not_after,
            explicit_addr,
            alias,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return pairing_error_response(e),
    };
    let addrs: Vec<(Option<String>, std::net::SocketAddr)> = if validated_addrs.is_empty() {
        fed.discovery
            .candidates
            .read()
            .unwrap()
            .addresses()
            .into_iter()
            .map(|a| (None, a))
            .collect()
    } else {
        let mut resolved = Vec::new();
        for raw in &validated_addrs {
            match tokio::net::lookup_host(raw.as_str()).await {
                Ok(iter) => {
                    for sa in iter {
                        resolved.push((Some(raw.clone()), sa));
                    }
                }
                Err(e) => {
                    let _ = rt
                        .service
                        .cancel_intent(&fed, &hex::encode(intent.intent_id))
                        .await;
                    return pairing_error_response(
                        crate::pairing::budgets::PairingError::InvalidAddress(format!(
                            "cannot resolve address '{raw}': {e}"
                        )),
                    );
                }
            }
        }
        resolved
    };
    match rt
        .service
        .run_initiator_and_wait_with_hints(&fed, intent, addrs)
        .await
    {
        Ok(summary) => Json(serde_json::to_value(summary).unwrap()).into_response(),
        Err(e) => pairing_error_response(e),
    }
}

async fn pairing_cancel_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingTargetBody>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_local_positive_non_plugin_owner(&state, &peer, "pair cancel")?;
    let (fed, rt) = pairing_fed_and_runtime(&state)?;
    let cancelled = rt
        .service
        .cancel_intent(&fed, &body.target)
        .await
        .map_err(map_pairing_error)?;
    Ok(Json(json!({ "cancelled": cancelled })))
}

async fn pairing_remove_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingTargetBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair remove") {
        return e.into_response();
    }
    let (fed, rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match rt.service.remove_grant(&fed, &body.target).await {
        Ok(out) => Json(out).into_response(),
        Err(e) => pairing_error_response(e),
    }
}

async fn pairing_set_addr_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingSetAddrBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair set-addr") {
        return e.into_response();
    }
    let (fed, rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match rt
        .service
        .set_peer_addr(&fed, &body.peer_id, &body.address)
        .await
    {
        Ok(out) => Json(serde_json::to_value(out).unwrap()).into_response(),
        Err(e) => pairing_error_response(e),
    }
}

async fn pairing_block_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingTargetBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair block") {
        return e.into_response();
    }
    let (fed, rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match rt.service.block_device(&fed, &body.target).await {
        Ok(out) => Json(serde_json::to_value(out).unwrap()).into_response(),
        Err(e) => pairing_error_response(e),
    }
}

async fn pairing_unblock_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingTargetBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair unblock") {
        return e.into_response();
    }
    let (fed, rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match rt.service.unblock_device(&fed, &body.target).await {
        Ok(out) => Json(serde_json::to_value(out).unwrap()).into_response(),
        Err(e) => pairing_error_response(e),
    }
}

#[derive(serde::Deserialize)]
struct PairingResetBody {
    expected_old_device_id: Option<String>,
}

async fn pairing_reset_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Json(body): Json<PairingResetBody>,
) -> axum::response::Response {
    if let Err(e) = require_local_positive_non_plugin_owner(&state, &peer, "pair reset") {
        return e.into_response();
    }
    let (fed, _rt) = match pairing_fed_and_runtime(&state) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let Some(id_rt) = crate::fed_identity::runtime_for(&fed.db) else {
        return AppError::BadRequest("federation identity is not managed by this daemon".into())
            .into_response();
    };
    let expected_old = match body.expected_old_device_id.as_deref() {
        Some(raw) => match crate::pairing::codec::SpkiDeviceId::parse_device_id_string(raw) {
            Ok(id) => Some(id.0),
            Err(e) => {
                return AppError::BadRequest(format!("invalid old device ID: {e}")).into_response()
            }
        },
        None => None,
    };
    if expected_old.is_none() && id_rt.recorded_device_id.is_some() {
        return AppError::BadRequest(
            "expected_old_device_id is required to confirm identity reset".into(),
        )
        .into_response();
    }
    let fed_clone = fed.clone();
    let state_root = id_rt.state_root.clone();
    let management = id_rt.management.clone();
    let node_name = id_rt.node_name.clone();
    let res = match tokio::task::spawn_blocking(move || {
        let db = fed_clone.db.lock().unwrap_or_else(|e| e.into_inner());
        crate::fed_identity::reset_managed_identity(
            &state_root,
            &db,
            &management,
            expected_old.as_ref(),
            &node_name,
            time::OffsetDateTime::now_utc(),
            &Default::default(),
        )
    })
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return AppError::BadRequest(e).into_response(),
        Err(e) => return AppError::Internal(e.to_string()).into_response(),
    };

    let _ = crate::fed_identity::update_runtime_after_reset(
        &fed.db,
        res.new_device_id,
        res.post_commit_error.clone(),
    );
    if let Err(e) = fed.publish_pairing_update(res.committed_revision).await {
        return pairing_error_response(e);
    }

    let new_id_str = crate::pairing::codec::SpkiDeviceId(res.new_device_id).to_device_id_string();
    let old_id_str =
        expected_old.map(|d| crate::pairing::codec::SpkiDeviceId(d).to_device_id_string());
    let mut out = json!({
        "reset": true,
        "committed": true,
        "old_device_id": old_id_str,
        "device_id": new_id_str,
        "committed_revision": res.committed_revision,
        "restart_required": true,
    });
    if let Some(ref err) = res.post_commit_error {
        out["federation_error"] = json!(err);
        out["note"] =
            json!("Reset committed in database; restart `xmsg serve` to finish identity setup.");
    }
    Json(out).into_response()
}

async fn harnesses_reload_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
) -> Result<Json<serde_json::Value>, AppError> {
    require_local_non_plugin_owner(&state, &peer, "harness reload")?;
    let reg = crate::harnesses::for_state(&state);
    if !reg.is_configured() {
        return Err(AppError::BadRequest(
            "no --harnesses-file is configured on this daemon".into(),
        ));
    }
    reg.reload().map_err(AppError::BadRequest)?;
    Ok(Json(json!({ "status": "ok", "reloaded": true })))
}

async fn harnesses_revoke_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_local_non_plugin_owner(&state, &peer, "harness security revocation")?;
    let reg = crate::harnesses::for_state(&state);
    let conn = state
        .db
        .lock()
        .map_err(|e| AppError::Internal(format!("db lock poisoned: {e}")))?;
    reg.security_revoke_in(&conn, &name, crate::storage::now_epoch_secs())?;
    Ok(Json(
        json!({ "status": "ok", "harness": name, "revoked": true }),
    ))
}

async fn locate_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    Query(query): Query<crate::locator::Query>,
) -> Result<Json<crate::locator::Located>, AppError> {
    if !peer
        .as_ref()
        .and_then(|p| p.0 .0.peer.as_ref())
        .is_some_and(|p| p.uid == crate::agent::current_uid())
    {
        return Err(AppError::Denied(
            "locate requires a same-UID Unix connection".into(),
        ));
    }
    Ok(Json(crate::locator::locate(&state, &query).await?))
}

async fn enrollment_diagnostics_handler(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<crate::ca_health::Config>,
    peer: PeerInfo,
) -> Result<Json<crate::ca_health::Report>, AppError> {
    let credential = peer.as_ref().and_then(|value| value.0 .0.peer.as_ref());
    if !credential.is_some_and(|credential| credential.uid == crate::agent::current_uid()) {
        return Err(AppError::Denied(
            "enrollment diagnostics requires a same-UID Unix connection".into(),
        ));
    }
    let service = state
        .fed_state
        .as_ref()
        .and_then(crate::enroll::Service::local_for_fed);
    Ok(Json(crate::ca_health::live(
        &config,
        service.as_ref(),
        crate::ca_health::now(),
    )))
}

async fn federation_diagnostics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(crate::doctor_peers::collect(state.fed_state.clone()).await)
}

async fn observe_events_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    query: Result<Query<crate::observe::Query>, QueryRejection>,
) -> Result<Json<crate::observe::Page>, AppError> {
    let credential = peer.as_ref().and_then(|value| value.0 .0.peer.as_ref());
    if !credential.is_some_and(|credential| credential.uid == crate::agent::current_uid()) {
        return Err(AppError::Denied(
            "observation requires a same-UID Unix connection".into(),
        ));
    }
    let Query(query) =
        query.map_err(|_| AppError::BadRequest("invalid observation cursor".into()))?;
    let observer = crate::observe::for_db(&state.db)
        .ok_or_else(|| AppError::ServiceUnavailable("observer unavailable".into()))?;
    observer.page(query).map(Json).map_err(|error| match error {
        crate::observe::Error::BadQuery => {
            AppError::BadRequest("invalid observation cursor".into())
        }
        crate::observe::Error::Unavailable => {
            AppError::ServiceUnavailable("observer unavailable".into())
        }
    })
}

fn local_enrollment(
    state: &AppState,
    peer: &PeerInfo,
) -> Result<Arc<crate::enroll::Service>, AppError> {
    let credential = peer.as_ref().and_then(|value| value.0 .0.peer.as_ref());
    if !credential.is_some_and(|credential| credential.uid == crate::agent::current_uid()) {
        return Err(AppError::Denied(
            "enrollment approval requires a same-UID Unix connection".into(),
        ));
    }
    state
        .fed_state
        .as_ref()
        .and_then(crate::enroll::Service::local_for_fed)
        .ok_or_else(|| AppError::ServiceUnavailable("enrollment authority unavailable".into()))
}

async fn enrollment_pending_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
) -> Result<Response, AppError> {
    Ok(Json(local_enrollment(&state, &peer)?.pending_device_requests()).into_response())
}

async fn enrollment_approve_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath(id): AxumPath<String>,
    body: Result<Json<crate::enroll::ApprovalRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, AppError> {
    let service = local_enrollment(&state, &peer)?;
    let Json(body) = body.map_err(|_| AppError::BadRequest("invalid approval request".into()))?;
    Ok(match service.approve_device(&id, body) {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    })
}

async fn enrollment_deny_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    Ok(match local_enrollment(&state, &peer)?.deny_device(&id) {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    })
}

async fn retired_sessions_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "status": "error",
            "error": "not_found",
            "detail": format!(
                "GET /v1/sessions was replaced by GET /v1/recipients in schema v{}; stale xmsg mcp client: restart the session to load the current xmsg mcp binary",
                surface::MCP_SCHEMA_VERSION
            ),
        })),
    )
}

async fn healthz_handler(
    State(state): State<Arc<AppState>>,
    local: Option<Extension<LocalHealth>>,
) -> impl IntoResponse {
    let dir_ok = !state.sessions_dirs.is_empty()
        && state.sessions_dirs.iter().any(|d| d.exists() && d.is_dir());
    let status_str = if dir_ok { "ok" } else { "sessions_dir_missing" };
    let mut health = json!({
        "status": "ok",
        "sessions_dir": status_str,
        "version": env!("CARGO_PKG_VERSION"),
    });
    if local.is_some() {
        health["build_revision"] = json!(option_env!("XMSG_BUILD_REVISION").unwrap_or("unknown"));
        health["discovery"] = crate::discovery::health(state.fed_state.as_deref());
        health["pairing"] = crate::pairing::store::health(state.fed_state.as_deref());
        health["claude_hook_unverified_drops"] =
            json!(crate::activity::unverified_hook_drops(&state.db));
        if let Some(fs) = state.fed_state.as_deref() {
            if let Ok(db) = fs.db.lock() {
                if let Ok(pruned) = crate::public_selection::public_read_audit_pruned(&db) {
                    health["public_read_audit_pruned"] = json!(pruned);
                }
                if let Ok(unbounded) = crate::storage::count_unbounded_mail_acceptance(&db) {
                    health["mail_acceptance_unbounded"] = json!(unbounded);
                }
            }
        }
    }
    (StatusCode::OK, Json(health))
}

pub enum ResolvedTarget {
    Claude(registry::Session, PathBuf),
    Agy(registry::Session),
    Codex(crate::codex::CodexRootSnapshot, registry::Session),
    /// Durable identity awaiting fresh writer-lease attestation; never a live carrier.
    ParkedCodex {
        session: registry::Session,
        generation: u64,
    },
    /// A session served from a `register.sock` poll queue: a pi, or a plugin session
    /// (opencode), whose `harness` names which.
    Pi(registry::Session),
    Svc(registry::Session),
    /// A Claude instance observed before and not running now: a send is queued until
    /// `expires_at` (A14).
    Parked {
        session: registry::Session,
        expires_at: i64,
    },
    /// HA9-A §2.4: a subagent currently in a turn (or under a parked Claude parent),
    /// queued into `instance_queue` under `<P>/<agent_id>`.
    SubagentInTurn {
        session: registry::Session,
        expires_at: i64,
    },
    /// HA9-A §2.4 (OQ2 recommended arm, D1, D2): a subagent not in a turn whose parent P
    /// is reachable, falling back to P with `to=<P>/<child> agent_id=<id>`.
    SubagentFallback {
        session: registry::Session,
        parent: Box<ResolvedTarget>,
        subagent_header: String,
        expires_at: i64,
    },
}

impl ResolvedTarget {
    /// Not running now: a parked Claude conversation, or an agy one between turns.
    pub(crate) fn is_parked(&self) -> bool {
        match self {
            ResolvedTarget::Parked { .. } | ResolvedTarget::ParkedCodex { .. } => true,
            ResolvedTarget::SubagentInTurn { session: s, .. } => s.status == "parked",
            ResolvedTarget::SubagentFallback { parent, .. } => parent.is_parked(),
            ResolvedTarget::Agy(s) => s.status == "parked",
            _ => false,
        }
    }

    pub(crate) fn session(&self) -> &registry::Session {
        match self {
            ResolvedTarget::Codex(_, s)
            | ResolvedTarget::Claude(s, _)
            | ResolvedTarget::Agy(s)
            | ResolvedTarget::Pi(s)
            | ResolvedTarget::Svc(s)
            | ResolvedTarget::ParkedCodex { session: s, .. }
            | ResolvedTarget::Parked { session: s, .. }
            | ResolvedTarget::SubagentInTurn { session: s, .. }
            | ResolvedTarget::SubagentFallback { session: s, .. } => s,
        }
    }

    pub(crate) fn recipient_harness(&self) -> &str {
        match self {
            ResolvedTarget::Claude(_, _) | ResolvedTarget::Parked { .. } => "claude",
            ResolvedTarget::SubagentInTurn { session: s, .. } => match s.harness.as_str() {
                "claude" => "claude",
                "agy" => "agy",
                "codex" => "codex",
                "svc" => "svc",
                h => crate::plugin::harness(h).unwrap_or("pi"),
            },
            ResolvedTarget::SubagentFallback { parent, .. } => parent.recipient_harness(),
            ResolvedTarget::Agy(_) => "agy",
            ResolvedTarget::Codex(_, _) | ResolvedTarget::ParkedCodex { .. } => "codex",
            ResolvedTarget::Pi(s) => {
                if s.harness.is_empty() {
                    "unknown"
                } else {
                    s.harness.as_str()
                }
            }
            ResolvedTarget::Svc(_) => "svc",
        }
    }
}

/// Local resolution of a send's target (A11, A7, D-4), one order for every surface. Kind
/// prefixes and pids are not refs: a ref is an instance ID (optionally `~n`) or a name.
///
/// 0. A sub-address `<parent>/<child>` where `<parent>` is an instance reference
///    (`is_instance_ref`, A11, HA9-A §2.1, E3, D1): `<parent>` resolves as a local instance
///    address and `<child>` resolves in that parent's `subagents` table. It never falls
///    through to label lookup.
/// 1. An instance ID, which is UUID-shaped (A11): a Claude `X~n` or bare `X`, then an agy
///    or pi ID. Any other ref is a name and skips this step.
///    A bare X with only `X~n` forks live is `ambiguous` (D-4).
/// 2. A name, among services first (A11): a service carrying it wins, whatever any
///    instance is labelled.
/// 3. The shared mesh resolver supplies an exact address for a selected label.
/// 4. Otherwise (A14, D-1, AM-9, AM-10): an instance this node
///    observed and that is not running now, within its parked lifetime (the reply TTL
///    after it was last live, or as long as its queue), is queued for if it is a Claude
///    or agy conversation and `gone` if it is a pi; past its lifetime it is `not_found`.
///    An `X~n` whose process exited is `gone` (D-4, step 1). An ID never observed is
///    `not_found`.
///    A send arriving from a peer queues the same way (XA6); one marked live-only is
///    refused there instead (`is_parked`, gate v0 C9).
/// 5. An instance this node never observed: `gone` for a fork recorded before and since
///    exited, or `not_found`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_target(
    sessions_dirs: &[PathBuf],
    agy_config: &crate::agy::AgyConfig,
    agy_store: &crate::agy::AgyStore,
    pi_store: &crate::pi::PiStore,
    svc_store: &crate::svc::SvcStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    node_name: &str,
    ref_str: &str,
    reply_ttl: Duration,
) -> Result<ResolvedTarget, AppError> {
    resolve_target_inner(
        sessions_dirs,
        agy_config,
        agy_store,
        pi_store,
        svc_store,
        db,
        node_name,
        ref_str,
        reply_ttl,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_target_inner(
    sessions_dirs: &[PathBuf],
    agy_config: &crate::agy::AgyConfig,
    agy_store: &crate::agy::AgyStore,
    pi_store: &crate::pi::PiStore,
    svc_store: &crate::svc::SvcStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    node_name: &str,
    ref_str: &str,
    reply_ttl: Duration,
    follow_continued: bool,
) -> Result<ResolvedTarget, AppError> {
    let proc_root = &agy_config.proc_root;
    let now = storage::now_epoch_secs();
    let query = registry::SessionsQuery::default();

    // 0. HA9-A §2.1, E3, D1: `<parent>/<child>` when `<parent>` is an instance reference.
    if let Some((parent_ref, child_ref)) = crate::claim::split_subaddress(ref_str) {
        if child_ref.is_empty() || child_ref.contains('/') {
            return Err(AppError::NotFound(format!(
                "{ref_str} (parent '{parent_ref}')"
            )));
        }
        let ttl_secs = reply_ttl.as_secs() as i64;
        let parent_target = match Box::pin(resolve_target_inner(
            sessions_dirs,
            agy_config,
            agy_store,
            pi_store,
            svc_store,
            db,
            node_name,
            parent_ref,
            reply_ttl,
            false,
        ))
        .await
        {
            Ok(t) => t,
            Err(e @ AppError::Ambiguous(_)) => return Err(e),
            Err(_) => {
                return Err(AppError::NotFound(format!(
                    "{ref_str} (parent '{parent_ref}' not found)"
                )))
            }
        };
        let parent_session = parent_target.session().clone();
        let parent_addr = parent_session.session_id.clone();
        if let ResolvedTarget::ParkedCodex {
            ref session,
            generation,
        } = parent_target
        {
            let fb = crate::codex::resolve_parked_codex_subagent_fallback(
                db,
                session,
                child_ref,
                Some(generation),
                now,
                ttl_secs,
            )
            .await
            .map_err(|_| AppError::NotFound(format!("{ref_str} (parent '{parent_addr}')")))?;
            return Ok(ResolvedTarget::SubagentFallback {
                session: fb.session,
                parent: Box::new(parent_target),
                subagent_header: fb.subagent_header,
                expires_at: now + ttl_secs,
            });
        }
        let (binding, codex_in_turn) = if matches!(parent_target, ResolvedTarget::Codex(_, _)) {
            let (_snap, child_state, b) =
                crate::codex::admit_codex_subagent(db, &parent_addr, child_ref, None).map_err(
                    |_| AppError::NotFound(format!("{ref_str} (parent '{parent_addr}')")),
                )?;
            let in_turn = !child_state.active_turns.is_empty()
                && crate::claim::is_subagent_in_turn(proc_root, &b);
            (b, Some(in_turn))
        } else {
            let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
            crate::agy::purge_evicted_agy_subagents(&conn, proc_root, agy_store);
            let b = storage::resolve_subagent_in(&conn, &parent_addr, child_ref)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .ok_or_else(|| AppError::NotFound(format!("{ref_str} (parent '{parent_addr}')")))?;
            (b, None)
        };
        let sub_id = format!("{}/{}", binding.parent, binding.agent_id);
        let sub_session = registry::Session {
            session_id: sub_id,
            name: binding.display_label().map(str::to_string),
            pid: binding.turn_pid.unwrap_or(0),
            cwd: parent_session.cwd,
            status: parent_session.status,
            kind: "subagent".to_string(),
            entrypoint: None,
            version: None,
            started_at: binding.bound_at as u64,
            updated_at: binding.bound_at as u64,
            harness: parent_session.harness,
            registered: parent_session.registered,
        };
        // OQ2 isolation: in-turn (or parked Claude parent) queues into `<P>/<agent_id>`;
        // out-of-turn falls back to P with `to=<P>/<child> agent_id=<id>` (D2).
        let is_in_turn =
            codex_in_turn.unwrap_or_else(|| crate::claim::is_subagent_in_turn(proc_root, &binding));
        if is_in_turn || matches!(parent_target, ResolvedTarget::Parked { .. }) {
            return Ok(ResolvedTarget::SubagentInTurn {
                session: sub_session,
                expires_at: now + ttl_secs,
            });
        }
        let child_part = binding.name.as_deref().unwrap_or(&binding.agent_id);
        let subagent_header = format!(
            "to={}/{} agent_id={}",
            binding.parent, child_part, binding.agent_id
        );
        return Ok(ResolvedTarget::SubagentFallback {
            session: sub_session,
            parent: Box::new(parent_target),
            subagent_header,
            expires_at: now + ttl_secs,
        });
    }

    let is = |id: &str| id == ref_str;
    // A11: only a UUID-shaped reference (optionally `~n`) is an instance ID; any other is a
    // name, even where an instance presents it as its ID.
    let instance = crate::claim::is_instance_ref(ref_str);
    let is_id = |id: &str| instance && is(id);

    // Read transcripts outside the database mutex.
    let continued_chain = if follow_continued && instance {
        crate::claim::continued::collect_continued_chain(sessions_dirs, ref_str, None)
    } else {
        Vec::new()
    };

    // One claim scan answers the Claude half of every step.
    let (continued_id, claude_by_id, claude_absence, seen) = crate::claim::with_claim_snapshot(
        db,
        proc_root,
        sessions_dirs,
        node_name,
        |conn, pairs, entries| {
            let continued = if !continued_chain.is_empty() {
                crate::claim::continued::select_registered_successor(
                    conn,
                    pairs,
                    node_name,
                    &continued_chain,
                    now,
                    reply_ttl.as_secs() as i64,
                )
            } else {
                None
            };
            (
                continued,
                crate::claim::resolve_claude_id_in(conn, pairs, node_name, ref_str),
                crate::claim::claude_absence_in_snapshot(conn, entries, ref_str),
                storage::seen_instance(conn, ref_str, now, reply_ttl.as_secs() as i64),
            )
        },
    )
    .await?;
    let seen = seen.map_err(|e| AppError::Internal(e.to_string()))?;

    if let Some(next_id) = continued_id {
        return Box::pin(resolve_target_inner(
            sessions_dirs,
            agy_config,
            agy_store,
            pi_store,
            svc_store,
            db,
            node_name,
            &next_id,
            reply_ttl,
            false,
        ))
        .await;
    }

    // 1. Instance IDs.
    if let Some(res) = claude_by_id.filter(|_| instance) {
        return res.map(|(session, sock)| ResolvedTarget::Claude(session, sock));
    }
    let agy_sessions = crate::agy::list_agy_sessions(agy_config, agy_store, &query);
    if let Ok(conn) = db.lock() {
        crate::agy::purge_evicted_agy_subagents(&conn, proc_root, agy_store);
    }
    if let Some(session) = agy_sessions.iter().find(|s| is_id(&s.session_id)) {
        return Ok(ResolvedTarget::Agy(session.clone()));
    }
    let mut pi_sessions = crate::pi::list_pi_sessions(proc_root, pi_store, &query);
    pi_sessions.extend(
        crate::plugin::sessions(&*db.lock().map_err(|e| AppError::Internal(e.to_string()))?)
            .map_err(|e| AppError::Internal(e.to_string()))?,
    );
    if let Some(session) = pi_sessions.iter().find(|s| is_id(&s.session_id)) {
        return Ok(ResolvedTarget::Pi(session.clone()));
    }
    let codex_roots = crate::codex::sweep_codex_roots(db);
    if let Some(snap) = codex_roots.iter().find(|r| is_id(&r.root_id)) {
        let session = crate::codex::codex_root_to_session(snap);
        return Ok(ResolvedTarget::Codex(snap.clone(), session));
    }

    // 2. A name: services first (A11). A service's name is unique on its node (A2).
    if let Some(session) = crate::svc::list_svc_sessions(proc_root, svc_store, &query)
        .into_iter()
        .find(|s| is(&s.session_id))
    {
        if let Ok(conn) = db.lock() {
            let _ = storage::clear_no_listener_alerts_for_label(&conn, ref_str);
        }
        return Ok(ResolvedTarget::Svc(session));
    }

    if !instance {
        let db = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
        return Err(
            if storage::has_pinned_label(&db, ref_str)
                .map_err(|e| AppError::Internal(e.to_string()))?
            {
                AppError::NoListener(ref_str.into())
            } else {
                AppError::NotFound(ref_str.into())
            },
        );
    }

    // 4. Nothing live carries it: an instance observed before (A14, D-1, AM-9, AM-10).
    if let Some(seen) = seen {
        let ttl = reply_ttl;
        let parked = seen.queued || now < seen.last_live + ttl.as_secs() as i64;
        let parked_session = |harness: &str| registry::Session {
            session_id: ref_str.to_string(),
            name: Some(ref_str.to_string()),
            pid: 0,
            cwd: "/".to_string(),
            status: "parked".to_string(),
            kind: "interactive".to_string(),
            entrypoint: None,
            version: None,
            started_at: 0,
            updated_at: 0,
            harness: harness.to_string(),
            registered: Some(false),
        };
        return match seen.harness.as_str() {
            _ if !parked => Err(AppError::NotFound(ref_str.to_string())),
            "codex" => {
                let generation = storage::parked_codex_generation(
                    &*db.lock().map_err(|e| AppError::Internal(e.to_string()))?,
                    ref_str,
                    now,
                    ttl.as_secs() as i64,
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
                match generation {
                    Some(generation) => Ok(ResolvedTarget::ParkedCodex {
                        session: parked_session("codex"),
                        generation,
                    }),
                    None => Err(AppError::Gone {
                        session_id: ref_str.to_string(),
                        pid: 0,
                    }),
                }
            }
            // HA8 / HA9-A.codex: a detached or exited pi/plugin session with `reclaim_hash`
            // set is parked and queues into `pi_pending_messages`; an explicitly released or
            // expired one, or a revoked/ended Codex root, answers `gone`.
            h if h == "pi" || crate::plugin::harness(h).is_some() => {
                if seen.reclaimable && now < seen.last_live + ttl.as_secs() as i64 {
                    Ok(ResolvedTarget::Pi(parked_session(h)))
                } else {
                    Err(AppError::Gone {
                        session_id: ref_str.to_string(),
                        pid: 0,
                    })
                }
            }
            // An agy conversation between turns queues where its credentials would.
            "agy" => Ok(ResolvedTarget::Agy(parked_session("agy"))),
            "claude" => Ok(ResolvedTarget::Parked {
                session: parked_session("claude"),
                expires_at: now + ttl.as_secs() as i64,
            }),
            // Declared v1 poll-only harnesses (no reclaim) and unknown harnesses never fall
            // back to Claude's parked queue.
            _ => Err(AppError::Gone {
                session_id: ref_str.to_string(),
                pid: 0,
            }),
        };
    }

    // A recorded instance whose process still runs has moved to another conversation.
    match claude_absence
        .unwrap_or_else(|| crate::claim::claude_absence_from_files(sessions_dirs, ref_str))
    {
        AppError::Gone { pid, .. } if crate::process::starttime(proc_root, pid).is_ok() => {
            Err(AppError::NotFound(ref_str.to_string()))
        }
        other => Err(other),
    }
}

pub(crate) fn resolve_service_target(
    proc_root: &Path,
    svc_store: &crate::svc::SvcStore,
    name: &str,
) -> Result<ResolvedTarget, AppError> {
    crate::svc::resolve_svc_session(proc_root, svc_store, name)?
        .map(ResolvedTarget::Svc)
        .ok_or_else(|| AppError::NotFound(name.to_string()))
}

pub(crate) async fn resolve_target_session(
    state: &AppState,
    ref_str: &str,
) -> Result<ResolvedTarget, AppError> {
    resolve_target(
        &state.sessions_dirs,
        &state.agy_config,
        &state.agy_store,
        &state.pi_store,
        &state.svc_store,
        &state.db,
        &state.node_name,
        ref_str,
        state.reply_ttl,
    )
    .await
}

/// How an HTTP caller reached this server. Only `http.sock` carries peer credentials, so
/// only it yields a peer to trace (A15); a request with no `HttpPeer` (the TCP `--listen`
/// listener) has none (AM-2).
#[derive(Debug, Clone)]
pub struct HttpPeer {
    pub peer: Option<crate::process::PeerCred>,
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, UcredUnixListener>>
    for HttpPeer
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, UcredUnixListener>) -> Self {
        HttpPeer {
            peer: crate::process::peer_cred(stream.io()).ok(),
        }
    }
}

type PeerInfo = Option<axum::Extension<axum::extract::ConnectInfo<HttpPeer>>>;

fn http_peer(peer: &PeerInfo) -> Option<&crate::process::PeerCred> {
    peer.as_ref().and_then(|p| p.0 .0.peer.as_ref())
}

/// An HTTP caller (A15, AM-2). On `http.sock`, the caller's ancestry is walked to a session
/// or service, and a traced caller acts as that sender; an untraced one is anonymous. With
/// no peer credentials (TCP), the caller is the leaf principal in leaf mode and anonymous
/// otherwise.
async fn http_sender(state: &AppState, peer: &PeerInfo, from: Option<&str>) -> Sender {
    let cred = peer.as_ref().and_then(|p| (p.0).0.peer.as_ref());
    if let Some(cred) = cred {
        if let Ok(session) = surface::trace_caller_peer(state, cred).await {
            return Sender::Session(session);
        }
    } else if let Some(p) = state.leaf_principal().filter(|_| state.is_leaf()) {
        return Sender::service(surface::leaf_service_name(p));
    }
    Sender::Anonymous(from.unwrap_or_default().to_string())
}

fn parse_json<T: serde::de::DeserializeOwned>(
    state: &AppState,
    body: &Bytes,
) -> Result<T, AppError> {
    if body.len() > state.max_body {
        return Err(AppError::PayloadTooLarge {
            size: body.len(),
            limit: state.max_body,
        });
    }
    serde_json::from_slice(body).map_err(|e| AppError::BadRequest(e.to_string()))
}

fn parse_query<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, AppError> {
    query
        .map(|Query(q)| q)
        .map_err(|e| AppError::BadRequest(e.body_text()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientListQuery {
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    liveness: bool,
    name: Option<String>,
    node: Option<String>,
    kind: Option<String>,
    status: Option<String>,
    within: Option<u64>,
    host: Option<String>,
    tag: Option<String>,
    limit: Option<usize>,
    #[serde(default)]
    label_details: bool,
}

async fn list_recipients_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    local: Option<Extension<LocalHealth>>,
    query: Result<Query<RecipientListQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    if query.as_ref().is_ok_and(|Query(request)| request.liveness)
        && (local.is_none() || !query.as_ref().is_ok_and(|Query(request)| request.read_only))
    {
        return Err(AppError::BadRequest(
            "process liveness requires a read-only snapshot over the local Unix listener".into(),
        ));
    }
    if query.as_ref().is_ok_and(|Query(request)| request.read_only)
        && !crate::codex::runtime_initialized(&state.db)
    {
        return Err(AppError::Unavailable(
            "read-only recipient snapshot requires initialized daemon runtime; wait for node startup".into(),
        ));
    }
    if let Some(cred) = peer.as_ref().and_then(|p| (p.0).0.peer.as_ref()) {
        if matches!(
            crate::agent::trace_caller_or_codex_owner(&state, cred),
            Ok(crate::agent::CallerTrace::CodexOwner { .. })
        ) {
            return Err(AppError::NotRecipient(
                "codex MCP call is missing runtime _meta (sessionId/threadId); refresh MCP or restart the codex session"
                    .to_string(),
            ));
        }
    }
    let request = parse_query(query)?;
    let query = surface::ListQuery {
        name: request.name,
        node: request.node,
        kind: request.kind,
        status: request.status,
        within: request.within,
        host: request.host,
        tag: request.tag,
        limit: if request.read_only {
            None
        } else {
            request.limit
        },
        label_details: request.label_details,
    };
    let include_context = local.is_some()
        && peer
            .as_ref()
            .and_then(|p| p.0 .0.peer.as_ref())
            .is_some_and(|cred| cred.uid == crate::agent::current_uid());
    if request.read_only {
        let entries =
            crate::recipient_snapshot::collect(&state, &query, request.liveness, include_context)?;
        return Ok((StatusCode::OK, Json(entries)).into_response());
    }
    let mut entries = surface::list(&state, &query).await?;
    if !include_context {
        for entry in &mut entries.recipients {
            entry.context = None;
        }
    }
    Ok((StatusCode::OK, Json(entries)).into_response())
}

async fn send_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    author: Option<Extension<crate::owner_attested_send::Author>>,
    body: Bytes,
) -> Result<Response, AppError> {
    let raw: serde_json::Value = parse_json(&state, &body)?;
    if let Some(obj) = raw.as_object() {
        if obj.contains_key("ref") && !obj.contains_key("to") {
            return Err(AppError::BadRequest(
                "unknown field 'ref'; use 'to' instead".to_string(),
            ));
        }
    }
    let req: SendRequest =
        serde_json::from_value(raw).map_err(|e| AppError::BadRequest(e.to_string()))?;
    if req.awaits_reply && http_peer(&peer).is_none() {
        return Err(AppError::BadRequest(
            "awaits_reply requires a local reply-capable sender".into(),
        ));
    }
    if req.author.is_some()
        && http_peer(&peer).is_none_or(|cred| cred.uid != crate::agent::current_uid())
    {
        return Err(AppError::BadRequest(
            "author requires a same-UID local socket caller".into(),
        ));
    }
    let sender = http_sender(&state, &peer, req.from.as_deref()).await;
    let attested_author = author.map(|Extension(author)| author).or(req.author);
    let res = if let Some(author) =
        attested_author.filter(|_| !req.awaits_reply && req.attachments.is_empty())
    {
        surface::send_owner_attested(
            &state,
            &sender,
            &req.to,
            &req.text,
            req.idempotency_key.as_deref(),
            author,
        )
        .await?
    } else {
        surface::send_with_awaited_reply(
            &state,
            &sender,
            &req.to,
            &req.text,
            req.idempotency_key.as_deref(),
            &req.attachments,
            req.awaits_reply,
        )
        .await?
    };
    Ok((StatusCode::ACCEPTED, Json(res)).into_response())
}

async fn release_awaited_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath(id): AxumPath<String>,
) -> Result<StatusCode, AppError> {
    if http_peer(&peer).is_none() {
        return Err(AppError::NotRecipient(id));
    }
    let Sender::Session(caller) = http_sender(&state, &peer, None).await else {
        return Err(AppError::NotRecipient(id));
    };
    surface::release_awaited(&state, &caller, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reply_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: ReplyRequest = parse_json(&state, &body)?;
    if req.completes && http_peer(&peer).is_none() {
        return Err(AppError::NotRecipient(id));
    }
    let caller = match http_sender(&state, &peer, None).await {
        Sender::Session(s) => s,
        Sender::Anonymous(_) => {
            return Err(AppError::Denied(
                "an anonymous caller has received no message to reply to".to_string(),
            ))
        }
    };
    let reply = surface::reply_with_completion(
        &state,
        &caller,
        &id,
        &req.text,
        req.idempotency_key.as_deref(),
        &req.attachments,
        req.completes,
    )
    .await?;
    Ok((StatusCode::OK, Json(reply)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachQuery {
    name: String,
    media_type: Option<String>,
    from: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentRangeQuery {
    offset: Option<usize>,
    length: Option<usize>,
}

async fn attach_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    query: Result<Query<AttachQuery>, QueryRejection>,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<Response, AppError> {
    let query = parse_query(query)?;
    let body = body.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::PayloadTooLarge {
                size: state.max_attachment_bytes.saturating_add(1),
                limit: state.max_attachment_bytes,
            }
        } else {
            AppError::BadRequest(error.body_text())
        }
    })?;
    if body.len() > state.max_attachment_bytes {
        return Err(AppError::PayloadTooLarge {
            size: body.len(),
            limit: state.max_attachment_bytes,
        });
    }
    let sender = http_sender(&state, &peer, query.from.as_deref()).await;
    let request = crate::client::AttachRequest {
        name: Some(query.name),
        media_type: query.media_type,
        data: Some(base64::engine::general_purpose::STANDARD.encode(&body)),
        ..Default::default()
    };
    let result = surface::attach(&state, &sender, request).await?;
    let attachment = result
        .get("attachment")
        .cloned()
        .ok_or_else(|| AppError::Internal("attach response missing reference".into()))?;
    Ok(Json(attachment).into_response())
}

async fn read_attachment_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath((id, index)): AxumPath<(String, usize)>,
    query: Result<Query<AttachmentRangeQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let query = parse_query(query)?;
    let sender = http_sender(&state, &peer, None).await;
    let caller = match &sender {
        Sender::Session(caller) => Some(caller),
        Sender::Anonymous(_) => None,
    };
    let result = surface::read_attachment(
        &state,
        caller,
        &id,
        index,
        query.offset.unwrap_or(0),
        query.length,
    )
    .await?;
    if result.get("state").and_then(serde_json::Value::as_str) == Some("pending") {
        return Ok((StatusCode::ACCEPTED, Json(result)).into_response());
    }
    let data = result
        .get("data")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AppError::Internal("attachment response missing data".into()))?;
    let bytes = if result.get("encoding").and_then(serde_json::Value::as_str) == Some("base64") {
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| AppError::Internal(e.to_string()))?
    } else {
        data.as_bytes().to_vec()
    };
    let attachment = &result["attachment"];
    let media_type = attachment["media_type"]
        .as_str()
        .unwrap_or("application/octet-stream");
    let hash = attachment["sha256"].as_str().unwrap_or("");
    let size = attachment["size"].as_u64().unwrap_or(0);
    let offset = result["offset"].as_u64().unwrap_or(0);
    let range = if bytes.is_empty() {
        format!("bytes */{size}")
    } else {
        format!("bytes {offset}-{}/{size}", offset + bytes.len() as u64 - 1)
    };
    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, media_type.to_string()),
            (
                axum::http::HeaderName::from_static("x-xmsg-sha256"),
                hash.to_string(),
            ),
            (axum::http::header::CONTENT_RANGE, range),
        ],
        bytes,
    )
        .into_response())
}

async fn get_replies_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    query: Result<Query<LongPollQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let query = parse_query(query)?;
    let replies = surface::replies(
        &state,
        &id,
        query.after.unwrap_or(0),
        query.wait.unwrap_or(0),
    )
    .await?;
    Ok((StatusCode::OK, Json(replies)).into_response())
}

async fn get_message_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let (msg, replies) = {
        let db = state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let msg = surface::history_message(&state, &db, &id, None)?
            .ok_or_else(|| AppError::NotFound(format!("message '{id}'")))?;
        let replies =
            storage::get_all_replies(&db, &id).map_err(|e| AppError::Internal(e.to_string()))?;
        (msg, replies)
    };

    Ok((
        StatusCode::OK,
        Json(MessageDetailResponse {
            id: msg.id,
            created_at: msg.created_at,
            session_id: msg.session_id,
            from_name: msg.from_name,
            bytes: msg.bytes,
            outcome: msg.outcome,
            recipient_harness: msg.recipient_harness,
            return_harness: msg.return_harness,
            return_session_id: msg.return_session_id,
            thread_id: msg.thread_id,
            replies,
        }),
    )
        .into_response())
}

#[derive(Serialize)]
struct IdempotencyLookupResponse {
    message_id: String,
    address: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_id: Option<String>,
}

async fn get_message_by_idempotency_handler(
    State(state): State<Arc<AppState>>,
    peer: PeerInfo,
    AxumPath(key): AxumPath<String>,
) -> Result<Response, AppError> {
    let sender = http_sender(&state, &peer, None).await;
    if matches!(sender, crate::surface::Sender::Anonymous(_)) {
        return Err(AppError::NotFound(format!("idempotency key '{key}'")));
    }
    let res = surface::send_status_by_idempotency_key(&state, &sender, &key)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("idempotency key '{key}'")))?;
    Ok((
        StatusCode::OK,
        Json(IdempotencyLookupResponse {
            message_id: res.message_id,
            address: res.address,
            outcome: res.outcome,
            commit_id: None,
        }),
    )
        .into_response())
}

pub fn default_http_sock_path() -> Result<PathBuf, AppError> {
    crate::install_paths::resolve_client_endpoint("http", None, None, false)
        .map_err(|e| AppError::InsecureSocketDir(e.to_string()))
}

pub type PeerUidChecker = Arc<dyn Fn(&tokio::net::UnixStream) -> io::Result<u32> + Send + Sync>;

pub struct UcredUnixListener {
    pub listener: tokio::net::UnixListener,
    pub expected_uid: u32,
    pub peer_uid_checker: Option<PeerUidChecker>,
}

impl axum::serve::Listener for UcredUnixListener {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.listener.accept().await {
                Ok(res) => res,
                Err(e) => {
                    tracing::warn!("http unix socket accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };

            let peer_uid = if let Some(ref checker) = self.peer_uid_checker {
                match checker(&stream) {
                    Ok(u) => u,
                    Err(e) => {
                        tracing::warn!("http.sock peer cred check failed (seam): {e}");
                        continue;
                    }
                }
            } else {
                match stream.peer_cred() {
                    Ok(c) => c.uid(),
                    Err(e) => {
                        tracing::warn!("failed to get peer creds on http.sock: {e}");
                        continue;
                    }
                }
            };

            if peer_uid != self.expected_uid {
                tracing::warn!(
                    "http.sock rejected connection: UID mismatch {peer_uid} != {}",
                    self.expected_uid
                );
                continue;
            }

            return (stream, addr);
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

pub fn bind_ucred_unix_listener(
    sock_path: &Path,
    expected_uid: u32,
    peer_uid_checker: Option<PeerUidChecker>,
) -> io::Result<UcredUnixListener> {
    if let Some(parent) = sock_path.parent() {
        if let Err(e) = crate::agent::ensure_secure_socket_dir(parent, expected_uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                e.to_string(),
            ));
        }
    }
    if sock_path.exists() {
        if std::os::unix::net::UnixStream::connect(sock_path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another server instance is actively listening on {}",
                    sock_path.display()
                ),
            ));
        }
        let _ = fs::remove_file(sock_path);
    }

    let listener = crate::agent::bind_private_socket(sock_path)?;

    Ok(UcredUnixListener {
        listener,
        expected_uid,
        peer_uid_checker,
    })
}

pub fn adopt_ucred_unix_listener(
    listener: tokio::net::UnixListener,
    expected_uid: u32,
    peer_uid_checker: Option<PeerUidChecker>,
) -> UcredUnixListener {
    UcredUnixListener {
        listener,
        expected_uid,
        peer_uid_checker,
    }
}

pub fn http_request_unix(
    sock_path: &Path,
    method: &str,
    path_and_query: &str,
    body: Option<&str>,
) -> io::Result<(StatusCode, String)> {
    http_request_unix_within(
        sock_path,
        method,
        path_and_query,
        body,
        Duration::from_secs(5),
    )
}

/// As [`http_request_unix`], with `timeout` bounding each socket read and write.
/// An expired bound is `ErrorKind::TimedOut` naming the socket and the bound; the
/// request is never retried (a POST is not idempotent).
pub fn http_request_unix_within(
    sock_path: &Path,
    method: &str,
    path_and_query: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<(StatusCode, String)> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let timed_out = |e: io::Error| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{method} {path_and_query} on {} timed out: no progress within {timeout:?}",
                sock_path.display()
            ),
        ),
        _ => e,
    };

    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let req = if let Some(b) = body {
        format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        )
    } else {
        format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
    };
    stream.write_all(req.as_bytes()).map_err(timed_out)?;

    let mut resp_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let mut expected_len: Option<usize> = None;
    let mut header_len = 0;

    loop {
        let n = stream.read(&mut buf).map_err(timed_out)?;
        if n == 0 {
            break;
        }
        resp_bytes.extend_from_slice(&buf[..n]);

        if expected_len.is_none() {
            if let Some(idx) = resp_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                header_len = idx + 4;
                let header_str = String::from_utf8_lossy(&resp_bytes[..header_len]);
                for line in header_str.lines() {
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("content-length:") {
                        if let Some(val_str) = line.split(':').nth(1) {
                            if let Ok(cl) = val_str.trim().parse::<usize>() {
                                expected_len = Some(cl);
                            }
                        }
                    }
                }
            }
        }

        if let Some(cl) = expected_len {
            if resp_bytes.len() >= header_len + cl {
                break;
            }
        }
    }

    if resp_bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed by server without response",
        ));
    }

    let resp_str = String::from_utf8_lossy(&resp_bytes);
    let status = if let Some(line) = resp_str.lines().next() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let code = parts[1].parse::<u16>().unwrap_or(500);
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };

    let body = if let Some(idx) = resp_str.find("\r\n\r\n") {
        resp_str[idx + 4..].to_string()
    } else if let Some(idx) = resp_str.find("\n\n") {
        resp_str[idx + 2..].to_string()
    } else {
        resp_str.to_string()
    };

    Ok((status, body))
}

pub fn http_get_unix(sock_path: &Path, path_and_query: &str) -> io::Result<(StatusCode, String)> {
    http_request_unix(sock_path, "GET", path_and_query, None)
}

#[cfg(test)]
mod u5b_tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicU64;

    #[tokio::test]
    async fn u5b_local_healthz_exposes_public_read_audit_pruned() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        {
            let db = &conn;
            crate::public_selection::record_public_read(
                db,
                "collector",
                "s-old",
                "g1",
                "ok",
                128,
                100,
            )
            .unwrap();
        }
        let mut conn = conn;
        let now = 100 + (crate::public_selection::DEFAULT_AUDIT_RETENTION_DAYS as i64 + 2) * 86_400;
        let pruned =
            crate::public_selection::prune_public_read_audit(&mut conn, 30, 50_000, now).unwrap();
        assert_eq!(pruned, 1);

        let kp = rcgen::KeyPair::generate().unwrap();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert_der = cert_params.self_signed(&kp).unwrap().der().to_vec();
        let db = Arc::new(Mutex::new(conn));
        let fed = Arc::new(crate::fed::FedState {
            discovery: Default::default(),
            node_name: "node-healthz".into(),
            peers: Arc::new(crate::fed::PeersMap::empty()).into(),
            cert_der,
            cert_chain_der: vec![],
            key_der: vec![],
            rate_limiter: Arc::new(crate::fed::RateLimiter::new(600, 200)),
            db: db.clone(),
            sessions_dirs: vec![],
            agy_config: Default::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            max_body: 65536,
            max_attachment_bytes: 65536,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: std::time::Duration::from_secs(60),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });
        let state = Arc::new(AppState {
            sessions_dirs: vec![],
            agy_config: Default::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "node-healthz".into(),
            max_body: 65536,
            max_attachment_bytes: 65536,
            request_counter: AtomicU64::new(1),
            db,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: std::time::Duration::from_secs(60),
            idempotency_ttl: std::time::Duration::from_secs(60),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: Some(fed),
        });
        let resp = healthz_handler(State(state), Some(Extension(LocalHealth)))
            .await
            .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["public_read_audit_pruned"], 1,
            "D2/M20: local /healthz must expose public_read_audit_pruned"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xmsg_773x_owner_attribution_across_claude_codex_agy_and_socket_leaf() {
        use tokio::io::AsyncReadExt as _;
        let dir = tempfile::tempdir().unwrap();
        let sess_dir = dir.path().join("sessions");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&sess_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let claude_id = "11111111-1111-4111-8111-111111111111";
        let codex_id = "22222222-2222-4222-8222-222222222222";
        let agy_id = "33333333-3333-4333-8333-333333333333";

        // 1. Live Claude session with inbox Unix socket
        let claude_sock = run_dir.join("claude.sock");
        let claude_listener = tokio::net::UnixListener::bind(&claude_sock).unwrap();
        let claude_lines: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let claude_lines_tx = claude_lines.clone();
        let claude_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = claude_listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.ends_with(b"\n") {
                        break;
                    }
                }
                if let Ok(line) = String::from_utf8(buf) {
                    claude_lines_tx.lock().unwrap().push(line);
                }
            }
        });

        let pid = std::process::id();
        let proc_start =
            crate::process::starttime(Path::new(crate::process::LIVE_PROC_ROOT), pid).unwrap();
        std::fs::write(
            sess_dir.join("claude.json"),
            serde_json::json!({
                "pid": pid,
                "sessionId": claude_id,
                "name": "claude-target",
                "cwd": "/w",
                "status": "idle",
                "kind": "interactive",
                "startedAt": 1,
                "updatedAt": 2,
                "procStart": proc_start,
                "messagingSocketPath": claude_sock.display().to_string(),
            })
            .to_string(),
        )
        .unwrap();

        // 2. Database with Codex root (parked so delivery queues cleanly into codex_pending_messages)
        let db_conn = rusqlite::Connection::open(dir.path().join("xmsg.db")).unwrap();
        crate::storage::init_db(&db_conn).unwrap();
        crate::storage::upsert_codex_root(
            &db_conn,
            &crate::codex::CodexRootSnapshot {
                root_id: codex_id.to_string(),
                codex_home: dir.path().to_path_buf(),
                owner_pid: pid,
                owner_starttime: proc_start.clone(),
                owner_boot_id: None,
                owner_uid: Some(crate::agent::current_uid()),
                generation: 1,
                launch_label: Default::default(),
                label: "codex-target".to_string(),
                cwd: Some("/w".to_string()),
                registered_at: crate::storage::now_epoch_secs(),
                rollout_dev: 0,
                rollout_ino: 0,
            },
        )
        .unwrap();
        let db = Arc::new(std::sync::Mutex::new(db_conn));

        // 3. Live agy session (no LS address so deliver_or_queue queues into agy_pending_messages)
        let agy_store = crate::agy::new_agy_store();
        {
            let mut lock = agy_store.write().unwrap();
            let mut info =
                crate::agy::AgySessionInfo::new(agy_id.to_string(), pid, proc_start.clone(), None);
            info.label = Some("agy-target".to_string());
            lock.insert(agy_id.to_string(), info);
        }

        let kp = rcgen::KeyPair::generate().unwrap();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert_der = cert_params.self_signed(&kp).unwrap().der().to_vec();
        let leaf_fed = Arc::new(crate::fed::FedState {
            discovery: Default::default(),
            node_name: "local-node".into(),
            peers: Arc::new(crate::fed::PeersMap::empty()).into(),
            cert_der,
            cert_chain_der: vec![],
            key_der: vec![],
            rate_limiter: Arc::new(crate::fed::RateLimiter::new(600, 200)),
            db: db.clone(),
            sessions_dirs: vec![sess_dir.clone()],
            agy_config: crate::agy::AgyConfig::default(),
            agy_store: agy_store.clone(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            max_body: 65536,
            max_attachment_bytes: 65536,
            is_leaf: true,
            leaf_principal: Some("mission-control".into()),
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: std::time::Duration::from_secs(60),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });

        let state = Arc::new(AppState {
            sessions_dirs: vec![sess_dir.clone()],
            agy_config: crate::agy::AgyConfig::default(),
            agy_store: agy_store.clone(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "local-node".into(),
            max_body: 65536,
            max_attachment_bytes: 65536,
            request_counter: AtomicU64::new(1),
            db: db.clone(),
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: std::time::Duration::from_secs(60),
            idempotency_ttl: std::time::Duration::from_secs(60),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        });
        let leaf_state = Arc::new(AppState {
            sessions_dirs: vec![sess_dir],
            agy_config: crate::agy::AgyConfig::default(),
            agy_store,
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "local-node".into(),
            max_body: 65536,
            max_attachment_bytes: 65536,
            request_counter: AtomicU64::new(1),
            db,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: std::time::Duration::from_secs(60),
            idempotency_ttl: std::time::Duration::from_secs(60),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: Some(leaf_fed),
        });

        let http_sock = run_dir.join("http.sock");
        let ucred_listener =
            bind_ucred_unix_listener(&http_sock, crate::agent::current_uid(), None).unwrap();
        let router_for_sock = build_router(state.clone());
        let http_srv = tokio::spawn(async move {
            let _ = axum::serve(
                ucred_listener,
                router_for_sock.into_make_service_with_connect_info::<HttpPeer>(),
            )
            .await;
        });

        let expected_actor = "sini via Mission Control (MC-attested)";
        let make_author = |endpoint: &str| crate::owner_attested_send::Author {
            actor: crate::owner_attested_send::Actor {
                issuer: "https://issuer.test".to_string(),
                subject: "owner-sub".to_string(),
                display_name: Some("sini".to_string()),
            },
            node: "local-node".to_string(),
            endpoint: endpoint.to_string(),
            state_epoch: "epoch-1".to_string(),
            incarnation: 1,
        };

        // Test both HttpSocket and Leaf paths across Claude, Codex, and agy
        for (target_name, target_id) in
            [("claude", claude_id), ("codex", codex_id), ("agy", agy_id)]
        {
            let sock_key = format!("sock-{target_name}");
            let author = make_author(&format!("{target_id}@local-node"));
            let http_sock_clone = http_sock.clone();
            let target_owned = target_id.to_string();
            let key_clone = sock_key.clone();
            let sock_outcome = tokio::task::spawn_blocking(move || {
                crate::mission_control::send::post(
                    &http_sock_clone,
                    &target_owned,
                    &format!("hello via socket to {target_name}"),
                    &key_clone,
                    Some(&author),
                )
            })
            .await
            .unwrap();
            let sock_msg_id = match sock_outcome {
                crate::mission_control::send::SendOutcome::Admitted { id, .. } => id,
                other => panic!("socket send to {target_name} failed: {other:?}"),
            };

            let leaf_key = format!("leaf-{target_name}");
            let leaf_outcome = crate::mission_control::send::post_leaf(
                build_router(leaf_state.clone()),
                target_id,
                &format!("hello via leaf to {target_name}"),
                &leaf_key,
                Some(make_author(&format!("{target_id}@local-node"))),
            )
            .await;
            let leaf_msg_id = match leaf_outcome {
                crate::mission_control::send::SendOutcome::Admitted { id, .. } => id,
                other => panic!("leaf send to {target_name} failed: {other:?}"),
            };

            for (path_label, msg_id) in [("socket", sock_msg_id), ("leaf", leaf_msg_id)] {
                let db = state.db.lock().unwrap();
                let row = crate::storage::get_message(&db, &msg_id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{target_name}/{path_label} message missing"));
                assert_eq!(
                    row.from_name, expected_actor,
                    "{target_name}/{path_label} message row must carry verified owner actor"
                );
                if target_name == "codex" {
                    let from_name: String = db
                        .query_row(
                            "SELECT from_name FROM pi_pending_messages WHERE id = ?1",
                            rusqlite::params![msg_id],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(from_name, expected_actor, "codex/{path_label} pending row");
                } else if target_name == "agy" {
                    let from_name: String = db
                        .query_row(
                            "SELECT from_name FROM agy_pending_messages WHERE id = ?1",
                            rusqlite::params![msg_id],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(from_name, expected_actor, "agy/{path_label} pending row");
                }
            }
        }

        // Verify Claude's inbox socket received both deliveries with the attested actor
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let received = claude_lines.lock().unwrap().clone();
        assert_eq!(received.len(), 2, "claude inbox lines: {received:?}");
        for line in &received {
            assert!(
                line.contains(expected_actor),
                "claude socket delivery must show '{expected_actor}': {line}"
            );
        }

        // Forged `from` in http.sock JSON cannot override attested `author`
        let forged_body = serde_json::json!({
            "to": claude_id,
            "text": "forged from test",
            "from": "forged-evil",
            "idempotency_key": "forged-from-key",
            "author": make_author(&format!("{claude_id}@local-node")),
        });
        let resp = send_handler(
            State(state.clone()),
            Some(Extension(axum::extract::ConnectInfo(HttpPeer {
                peer: Some(crate::process::PeerCred::unpinned(
                    crate::agent::current_uid(),
                    pid,
                )),
            }))),
            None,
            Bytes::from(forged_body.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let latest = claude_lines.lock().unwrap().last().cloned().unwrap();
        assert!(
            latest.contains(expected_actor) && !latest.contains("forged-evil"),
            "forged from must not alter receiver-visible actor: {latest}"
        );

        // Other-UID caller supplying `author` in JSON must be refused BadRequest
        let other_uid_err = send_handler(
            State(state.clone()),
            Some(Extension(axum::extract::ConnectInfo(HttpPeer {
                peer: Some(crate::process::PeerCred::unpinned(
                    crate::agent::current_uid() ^ 1,
                    pid,
                )),
            }))),
            None,
            Bytes::from(forged_body.to_string()),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(other_uid_err, AppError::BadRequest(_)),
            "other-UID caller with JSON author must be refused BadRequest: {other_uid_err:?}"
        );

        // Non-local (TCP) caller supplying `author` in JSON must be refused BadRequest
        let tcp_err = send_handler(
            State(state.clone()),
            Some(Extension(axum::extract::ConnectInfo(HttpPeer {
                peer: None,
            }))),
            None,
            Bytes::from(forged_body.to_string()),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(tcp_err, AppError::BadRequest(_)),
            "TCP caller with JSON author must be refused BadRequest: {tcp_err:?}"
        );

        http_srv.abort();
        claude_srv.abort();
    }

    #[tokio::test]
    async fn resolve_target_distinguishes_no_listener_not_found_and_gone() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(std::sync::Mutex::new(
            rusqlite::Connection::open_in_memory().unwrap(),
        ));
        {
            let conn = db.lock().unwrap();
            crate::storage::init_db(&conn).unwrap();
            conn.execute(
                "INSERT INTO label_pins (harness,id,label,source,revision) VALUES ('claude','c-pin','genie-support','launch',1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO instance_seen (id, harness, last_live, reclaim_hash) VALUES ('0199cecf-da14-7000-8000-00000000da14', 'pi', ?1, NULL)",
                rusqlite::params![crate::storage::now_epoch_secs()],
            )
            .unwrap();
        }
        let agy_cfg = crate::agy::AgyConfig::default();
        let agy_store = crate::agy::new_agy_store();
        let pi_store = crate::pi::new_pi_store();
        let svc_store = crate::svc::SvcStore::default();
        let sessions_dir = dir.path().join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();

        let no_listener = resolve_target(
            std::slice::from_ref(&sessions_dir),
            &agy_cfg,
            &agy_store,
            &pi_store,
            &svc_store,
            &db,
            "local-node",
            "genie-support",
            std::time::Duration::from_secs(60),
        )
        .await
        .err()
        .expect("pinned label with no live holder must fail");
        assert_eq!(no_listener.code(), (StatusCode::NOT_FOUND, "no_listener"));

        let not_found = resolve_target(
            std::slice::from_ref(&sessions_dir),
            &agy_cfg,
            &agy_store,
            &pi_store,
            &svc_store,
            &db,
            "local-node",
            "unknown-typo",
            std::time::Duration::from_secs(60),
        )
        .await
        .err()
        .expect("never-pinned name must fail");
        assert_eq!(not_found.code(), (StatusCode::NOT_FOUND, "not_found"));

        let gone = resolve_target(
            std::slice::from_ref(&sessions_dir),
            &agy_cfg,
            &agy_store,
            &pi_store,
            &svc_store,
            &db,
            "local-node",
            "0199cecf-da14-7000-8000-00000000da14",
            std::time::Duration::from_secs(60),
        )
        .await
        .err()
        .expect("exited instance must fail");
        assert_eq!(gone.code(), (StatusCode::GONE, "gone"));
    }
}
