use crate::error::AppError;
use crate::fed::{AuthenticatedPeer, FedState, PeerConfig, PeersMap};
use crate::observe_export::{ExportQuery, ReplyQuery, Scope, SnapshotQuery};
use axum::extract::{Query, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const MAX_QUERY: usize = 1024;
pub(crate) const MAX_READS: usize = 8;

pub(crate) struct PublicReadSlots {
    slots: Arc<Semaphore>,
    rate: std::sync::Mutex<std::collections::VecDeque<std::time::Instant>>,
}

impl PublicReadSlots {
    pub(crate) fn new() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(
                crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
            )),
            rate: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn try_acquire_for(
        &self,
        fed: &FedState,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let (max_slots, max_per_min) = fed
            .db
            .lock()
            .ok()
            .and_then(|db| crate::public_selection::stored_config(&db).ok().flatten())
            .map_or(
                (
                    crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
                    crate::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
                ),
                |cfg| (cfg.public_read_slots, cfg.public_reads_per_minute),
            );
        self.try_acquire_with(max_slots, max_per_min)
    }

    pub(crate) fn try_acquire_with(
        &self,
        max_slots: usize,
        max_per_min: usize,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let held = crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS
            .saturating_sub(self.slots.available_permits());
        if held >= max_slots {
            return None;
        }
        let permit = self.slots.clone().try_acquire_owned().ok()?;
        let mut rate = self.rate.lock().ok()?;
        let now = std::time::Instant::now();
        while rate
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= Duration::from_secs(60))
        {
            rate.pop_front();
        }
        if rate.len() >= max_per_min {
            return None;
        }
        rate.push_back(now);
        Some(permit)
    }
}

pub(crate) fn public_read_slots(fed: &Arc<FedState>) -> Arc<PublicReadSlots> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock, Weak};
    type Budgets = HashMap<usize, (Weak<FedState>, Arc<PublicReadSlots>)>;
    static BUDGETS: OnceLock<Mutex<Budgets>> = OnceLock::new();
    let mut budgets = BUDGETS.get_or_init(Mutex::default).lock().unwrap();
    budgets.retain(|_, (fed, _)| fed.strong_count() > 0);
    let key = Arc::as_ptr(fed) as usize;
    if let Some((_, slots)) = budgets.get(&key) {
        return Arc::clone(slots);
    }
    let slots = Arc::new(PublicReadSlots::new());
    budgets.insert(key, (Arc::downgrade(fed), Arc::clone(&slots)));
    slots
}

pub(crate) fn read_slots(fed: &Arc<FedState>) -> Arc<Semaphore> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock, Weak};
    type Budgets = HashMap<usize, (Weak<FedState>, Weak<Semaphore>)>;
    static BUDGETS: OnceLock<Mutex<Budgets>> = OnceLock::new();
    let mut budgets = BUDGETS.get_or_init(Mutex::default).lock().unwrap();
    budgets.retain(|_, (fed, slots)| fed.strong_count() > 0 && slots.strong_count() > 0);
    let key = Arc::as_ptr(fed) as usize;
    if let Some(slots) = budgets.get(&key).and_then(|(_, slots)| slots.upgrade()) {
        return slots;
    }
    let slots = Arc::new(Semaphore::new(MAX_READS));
    budgets.insert(key, (Arc::downgrade(fed), Arc::downgrade(&slots)));
    slots
}
const REQUEST_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct TlsAdmission {
    pub peers: Arc<PeersMap>,
    pub config: PeerConfig,
}

struct ExportState {
    fed: Arc<FedState>,
    slots: Arc<Semaphore>,
    harness_live_slots: Arc<Semaphore>,
    event_stream_slots: Arc<Semaphore>,
    public_slots: Arc<PublicReadSlots>,
    #[cfg(any(test, feature = "test-hooks"))]
    controls: Arc<test_hooks::Controls>,
}

struct Admission {
    peers: Arc<PeersMap>,
    peer: String,
    config: PeerConfig,
    requester: Arc<AuthenticatedPeer>,
}

fn denied() -> AppError {
    AppError::Denied("observation requires an authenticated explicit observe grant".into())
}

fn unavailable() -> AppError {
    AppError::ServiceUnavailable("observation export unavailable".into())
}

fn bad_query() -> AppError {
    AppError::BadRequest("invalid observation export query or body".into())
}

fn admit_peer(state: &ExportState, request: &Request) -> Result<Admission, AppError> {
    let peer = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .ok_or_else(denied)?;
    let tls = request
        .extensions()
        .get::<TlsAdmission>()
        .ok_or_else(denied)?;
    let peers = state.fed.current_peers();
    if !Arc::ptr_eq(&tls.peers, &peers) {
        let config = peers
            .get_authenticated_peer_config(peer)
            .map_err(|_| denied())?;
        verify_projection_peer(state, &peers, peer, &config)?;
        return Err(unavailable());
    }
    let config = tls.config.clone();
    if config.name != peer.name {
        return Err(denied());
    }
    verify_projection_peer(state, &peers, peer, &config)?;
    Ok(Admission {
        peers,
        peer: peer.name.clone(),
        config,
        requester: peer.clone(),
    })
}

fn verify_projection_peer(
    state: &ExportState,
    peers: &PeersMap,
    peer: &AuthenticatedPeer,
    config: &PeerConfig,
) -> Result<(), AppError> {
    state
        .fed
        .authorize_peer_op(
            peers,
            peer,
            crate::pairing::auth::Operation::Observe,
            &crate::pairing::auth::Resource::default(),
        )
        .map_err(|_| denied())?;
    if !config.allow.iter().any(|right| right == "observe") {
        return Err(denied());
    }
    crate::fed::check_peer_source(config, &peer.remote_ip).map_err(|_| denied())
}

pub(crate) enum ReadBudget {
    Projection,
    OwnerText,
    PublicText,
}

pub(crate) fn consume_rate(fed: &FedState, peer: &str, budget: ReadBudget) -> Result<(), AppError> {
    let allowed = match budget {
        ReadBudget::Projection => fed
            .rate_limiter
            .check_and_consume(&format!("observe:{peer}"), None),
        ReadBudget::OwnerText => fed.rate_limiter.check_observe_text(peer),
        ReadBudget::PublicText => fed
            .rate_limiter
            .check_and_consume(&format!("observe-public:{peer}"), None),
    };
    allowed
        .then_some(())
        .ok_or_else(|| AppError::RateLimited("observation export rate limited".into()))
}

impl ReadBudget {
    pub(crate) fn text(public: bool) -> Self {
        if public {
            Self::PublicText
        } else {
            Self::OwnerText
        }
    }
}

fn admit(state: &ExportState, request: &Request) -> Result<Admission, AppError> {
    let admission = admit_peer(state, request)?;
    consume_rate(&state.fed, &admission.peer, ReadBudget::Projection)?;
    Ok(admission)
}

fn query_shape(request: &Request) -> Result<(), AppError> {
    if request.uri().query().unwrap_or_default().len() > MAX_QUERY
        || request.headers().contains_key("transfer-encoding")
        || request
            .headers()
            .get("content-length")
            .is_some_and(|value| value.to_str().ok() != Some("0"))
    {
        return Err(bad_query());
    }
    Ok(())
}

fn current(state: &ExportState, admission: &Admission) -> Result<(), AppError> {
    if !Arc::ptr_eq(&state.fed.current_peers(), &admission.peers) {
        return Err(denied());
    }
    Ok(())
}

// Recheck the exact grant behind a projection before handing it to the transport.
fn current_projection(
    state: &ExportState,
    admission: &Admission,
    scope: &Scope,
    labels: bool,
) -> Result<(), AppError> {
    let peers = state.fed.current_peers();
    let peer = &admission.requester;
    let config = peers
        .get_authenticated_peer_config(peer)
        .map_err(|_| denied())?;
    verify_projection_peer(state, &peers, peer, &config)?;
    let projection = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        config.targets.as_deref(),
        labels && config.observe_labels,
    )
    .map_err(|_| denied())?
    .with_reply_transport_ids(
        scope.reply_transport_ids_requested,
        config.observe_transcript,
    );
    if !projection.covers(scope)
        || ((scope.recipient_receipts || scope.reply_transport_ids) && !config.observe_transcript)
    {
        return Err(denied());
    }
    if projection.fingerprint() != scope.fingerprint() {
        return Err(unavailable());
    }
    if !Arc::ptr_eq(&peers, &admission.peers)
        && peer.leaf_authority.mode == crate::fed::AdmissionMode::Ca
    {
        let old_roots = admission.peers.discovery_roots(&admission.peer);
        if old_roots.is_empty() || old_roots != peers.discovery_roots(&admission.peer) {
            // Only a new TLS handshake can identify the anchor after a trust change.
            return Err(unavailable());
        }
    }
    if !Arc::ptr_eq(&peers, &state.fed.current_peers()) {
        return Err(unavailable());
    }
    Ok(())
}

pub fn router(fed: Arc<FedState>) -> Router {
    let state = Arc::new(ExportState {
        #[cfg(any(test, feature = "test-hooks"))]
        controls: test_hooks::controls(&fed),
        slots: read_slots(&fed),
        harness_live_slots: Arc::new(Semaphore::new(4)),
        event_stream_slots: Arc::new(Semaphore::new(MAX_READS)),
        public_slots: public_read_slots(&fed),
        fed,
    });
    Router::new()
        .route("/fed/v2/observe/events", get(events))
        .route(crate::observe_event_stream::PATH, get(event_stream))
        .route("/fed/v2/observe/history", get(history))
        .route("/fed/v2/observe/snapshot", get(snapshot))
        .route("/fed/v2/observe/reply", get(reply))
        .route("/fed/v2/observe/message", get(message))
        .route("/fed/v2/observe/texts", post(texts))
        .route(crate::observe::harness_live::CODEX_PATH, post(harness_live))
        .route(crate::observe::harness_live::CLAUDE_PATH, post(claude_live))
        .route(
            "/fed/v2/observe/harness-transcript",
            post(harness_transcript),
        )
        .route("/fed/v2/executor/call", post(executor_call))
        .route("/fed/v2/observe/label", post(manage_label))
        .route("/fed/v2/observe/public-override", post(public_override))
        .route(
            "/fed/v2/observe/public-override-status",
            post(public_override_status),
        )
        .with_state(state)
}

/// Forwards a peer's lifecycle call to this node's executor (`executor_forward`). Every answer
/// is a JSON body; refusals before the write are uniform, with the reason in the node audit.
async fn executor_call(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    use crate::executor_forward::Outcome;
    let deadline = std::time::Instant::now() + REQUEST_BUDGET;
    // The budget bounds the steps before the forward; it never wraps the forward itself.
    let prepared =
        match tokio::time::timeout(REQUEST_BUDGET, executor_prepare(&state, request)).await {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(reason)) => {
                tracing::info!(reason, "executor call refused before audit");
                let mut response = Json(Outcome::Refused.body()).into_response();
                if matches!(reason, "limited" | "busy") {
                    response.headers_mut().insert(
                        axum::http::header::RETRY_AFTER,
                        axum::http::HeaderValue::from_static("2"),
                    );
                }
                return response;
            }
            Err(_) => return Json(Outcome::Refused.body()).into_response(),
        };
    let (admission, requester, call, permit) = prepared;
    let worker = state.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let recheck_state = worker.clone();
        crate::executor_forward::forward(
            &worker.fed.db,
            &admission.peer,
            &admission.config,
            &call,
            deadline,
            || {
                #[cfg(any(test, feature = "test-hooks"))]
                recheck_state.controls.before_forward.pause_blocking();
                current(&recheck_state, &admission).is_ok()
                    && recheck_state
                        .fed
                        .authorize_peer_op(
                            &admission.peers,
                            &requester,
                            crate::pairing::auth::Operation::Observe,
                            &crate::pairing::auth::Resource::default(),
                        )
                        .is_ok()
                    && crate::executor_forward::permitted(&admission.config, &call).is_ok()
            },
        )
    })
    .await
    .unwrap_or(Outcome::EffectUnknown);
    Json(outcome.body()).into_response()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicOverrideRequest {
    v: u32,
    session_id: String,
    generation: String,
    action: crate::public_selection::Action,
    #[serde(default = "default_activation")]
    activation: crate::public_selection::Activation,
    principal: String,
}

fn default_activation() -> crate::public_selection::Activation {
    crate::public_selection::Activation::Forward
}

#[derive(serde::Serialize)]
struct PublicOverrideResponse {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<i64>,
}

fn override_refused(code: &'static str) -> Response {
    Json(PublicOverrideResponse {
        status: "refused",
        code: Some(code),
        seq: None,
    })
    .into_response()
}

/// Applies an MC-source per-generation public selection override when the peer has
/// `observe_public_overrides: true` and the target session is within `targets`.
async fn manage_label(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    use crate::labels::{
        directory::{error, wire::LabelError},
        management,
    };
    let Ok(admission) = admit(&state, &request) else {
        return denied().into_response();
    };
    if request.uri().query().is_some() {
        return bad_query().into_response();
    }
    let Ok(body) = axum::body::to_bytes(request.into_body(), 4096).await else {
        return bad_query().into_response();
    };
    let Ok(edit) = serde_json::from_slice::<management::Request>(&body) else {
        return Json(error(LabelError::Invalid)).into_response();
    };
    let result = management::apply(&state.fed, &admission.peers, &admission.requester, edit).await;
    Json(result.unwrap_or_else(error)).into_response()
}

async fn public_override(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    use crate::public_selection as ps;
    let Ok(admission) = admit(&state, &request) else {
        return override_refused("denied");
    };
    if request.uri().query().is_some() {
        return override_refused("invalid");
    }
    let Ok(body) = axum::body::to_bytes(request.into_body(), 4096).await else {
        return override_refused("invalid");
    };
    let Ok(req) = serde_json::from_slice::<PublicOverrideRequest>(&body) else {
        return override_refused("invalid");
    };
    if req.v != 1
        || req.session_id.trim().is_empty()
        || req.generation.trim().is_empty()
        || req.principal.trim().is_empty()
    {
        return override_refused("invalid");
    }
    let key = ps::Key::new(&req.session_id, &req.generation);
    let now = crate::storage::now_epoch_secs();
    let allowed_peer = admission.config.observe_public_overrides;
    let Ok(scope) = crate::observe_export::Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    ) else {
        return override_refused("unavailable");
    };
    let allowed_target = !scope.has_targets() || scope.allows(&req.session_id);

    let Ok(mut db) = state.fed.db.lock() else {
        return override_refused("unavailable");
    };
    if !allowed_peer {
        let _ = ps::record_override_audit(
            &db,
            now,
            &admission.peer,
            &req.principal,
            &key,
            req.action,
            req.activation,
            "denied",
        );
        return override_refused("denied");
    }
    if !allowed_target {
        let _ = ps::record_override_audit(
            &db,
            now,
            &admission.peer,
            &req.principal,
            &key,
            req.action,
            req.activation,
            "denied_target",
        );
        return override_refused("denied");
    }
    let actor = format!("mc:{}:{}", admission.peer, req.principal);
    match ps::write_override_audited(
        &mut db,
        &key,
        ps::Source::Mc,
        req.action,
        req.activation,
        &actor,
        now,
        &admission.peer,
        &req.principal,
        "ok",
    ) {
        Ok(seq) => Json(PublicOverrideResponse {
            status: "ok",
            code: None,
            seq: Some(seq),
        })
        .into_response(),
        Err(ps::Error::Unrecorded(..)) => {
            let _ = ps::record_override_audit(
                &db,
                now,
                &admission.peer,
                &req.principal,
                &key,
                req.action,
                req.activation,
                "unrecorded",
            );
            override_refused("unrecorded")
        }
        Err(_) => {
            let _ = ps::record_override_audit(
                &db,
                now,
                &admission.peer,
                &req.principal,
                &key,
                req.action,
                req.activation,
                "error",
            );
            override_refused("unavailable")
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicOverrideStatusRequest {
    v: u8,
    session_id: String,
    principal: String,
}

async fn public_override_status(
    State(state): State<Arc<ExportState>>,
    request: Request,
) -> Response {
    match tokio::time::timeout(REQUEST_BUDGET, public_override_status_inner(state, request)).await {
        Ok(Ok(status)) => Json(status).into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => unavailable().into_response(),
    }
}

async fn public_override_status_inner(
    state: Arc<ExportState>,
    request: Request,
) -> Result<crate::public_selection::OverrideStatus, AppError> {
    use crate::public_selection as ps;
    let admission = admit(&state, &request)?;
    if !admission.config.observe_public_overrides {
        return Err(denied());
    }
    let requester = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or_else(denied)?;
    if request.uri().query().is_some() {
        return Err(bad_query());
    }
    let body = axum::body::to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| bad_query())?;
    let req: PublicOverrideStatusRequest =
        serde_json::from_slice(&body).map_err(|_| bad_query())?;
    if req.v != 1 || req.principal.trim().is_empty() {
        return Err(bad_query());
    }
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    )
    .map_err(|_| unavailable())?;
    if !scope.allows(&req.session_id) {
        return Err(denied());
    }
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::RateLimited("observation export busy".into()))?;
    let worker = state.clone();
    let peer = admission.peer.clone();
    let status = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let observations = ps::observe(&worker.fed);
        let mut matches = observations
            .iter()
            .filter(|entry| entry.key.session_id == req.session_id);
        let observed = matches.next();
        if matches.next().is_some() {
            return Ok(None);
        }
        let db = worker.fed.db.lock().map_err(|_| unavailable())?;
        let status = ps::override_status(&db, &req.session_id, observed.map(|entry| &entry.key))
            .map_err(|_| unavailable())?;
        if let Some(status) = &status {
            let _ = ps::audit_override_status(&db, &peer, &req.principal, &status.key);
        }
        Ok::<_, AppError>(status)
    })
    .await
    .map_err(|_| unavailable())??;
    current(&state, &admission)?;
    state
        .fed
        .authorize_peer_op(
            &admission.peers,
            &requester,
            crate::pairing::auth::Operation::Observe,
            &crate::pairing::auth::Resource::default(),
        )
        .map_err(|_| denied())?;
    status.ok_or_else(|| AppError::NotFound("no recorded public generation".into()))
}

type Prepared = (
    Admission,
    Arc<AuthenticatedPeer>,
    crate::executor_forward::Decoded,
    tokio::sync::OwnedSemaphorePermit,
);

async fn executor_prepare(
    state: &Arc<ExportState>,
    request: Request,
) -> Result<Prepared, &'static str> {
    let requester = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or("unauthenticated")?;
    let admission = admit(state, &request).map_err(|error| match error {
        AppError::RateLimited(_) => "limited",
        _ => "admission",
    })?;
    if request.uri().query().is_some() {
        return Err("query");
    }
    let body = axum::body::to_bytes(
        request.into_body(),
        crate::executor_forward::MAX_REQUEST_BYTES,
    )
    .await
    .map_err(|_| "body_size")?;
    let call = crate::executor_forward::decode(&body)?;
    let permit = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| "busy")?;
    Ok((admission, requester, call, permit))
}

struct HarnessStream {
    state: Arc<ExportState>,
    admission: Admission,
    requester: Arc<AuthenticatedPeer>,
    query: crate::observe::harness_live::Query,
    harness: crate::observe::harness_live::Harness,
    timestamps: bool,
    deadline: std::time::Instant,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl HarnessStream {
    fn authorized(&self) -> Result<(), AppError> {
        current(&self.state, &self.admission)?;
        self.state.fed.authorize_peer_op(
            &self.admission.peers,
            &self.requester,
            crate::pairing::auth::Operation::Observe,
            &crate::pairing::auth::Resource::default(),
        )
    }

    fn current(&self) -> bool {
        std::time::Instant::now() < self.deadline
            && self.authorized().is_ok()
            && self.query.activity_current(&self.state.fed)
    }

    async fn capture(
        self: Arc<Self>,
        query: crate::observe::harness_live::Query,
    ) -> Result<crate::observe::harness_live::Capture, AppError> {
        tokio::task::spawn_blocking(move || {
            crate::observe::harness_live::capture(&self.state.fed, &query, self.harness, || {
                self.current()
            })
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|error| match error {
            crate::transcript::ReadError::NoTailIdentity => {
                AppError::ServiceUnavailable(error.to_string())
            }
            crate::transcript::ReadError::Busy => {
                AppError::RateLimited("harness stream busy".into())
            }
            _ => unavailable(),
        })
    }
}

async fn harness_live(
    State(state): State<Arc<ExportState>>,
    request: Request,
) -> Result<Response, AppError> {
    harness_live_inner(state, request, crate::observe::harness_live::Harness::Codex).await
}

async fn claude_live(
    State(state): State<Arc<ExportState>>,
    request: Request,
) -> Result<Response, AppError> {
    harness_live_inner(
        state,
        request,
        crate::observe::harness_live::Harness::Claude,
    )
    .await
}

async fn harness_live_inner(
    state: Arc<ExportState>,
    request: Request,
    harness: crate::observe::harness_live::Harness,
) -> Result<Response, AppError> {
    use crate::observe::harness_live::{Capture, Checkpoint, Query};

    let requester = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or_else(denied)?;
    let admission = admit_peer(&state, &request)?;
    if !admission.config.observe_transcript {
        return Err(denied());
    }
    if request.uri().query().is_some() {
        return Err(bad_query());
    }
    let timestamps = request
        .headers()
        .get(crate::observe::harness_live::TIMESTAMPS_HEADER)
        .is_some_and(|value| value == "1");
    let bytes = tokio::time::timeout(
        REQUEST_BUDGET,
        axum::body::to_bytes(
            request.into_body(),
            crate::harness_transcript::REQUEST_BYTES,
        ),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| bad_query())?;
    let query: Query = serde_json::from_slice(&bytes).map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    )
    .map_err(|_| denied())?;
    if !scope.allows(&query.selection.session) {
        return Err(denied());
    }
    use crate::harness_transcript::{audit_live_refusal, LiveOpenRefusal};
    if let Err(error) = consume_rate(&state.fed, &admission.peer, ReadBudget::OwnerText) {
        audit_live_refusal(
            &state.fed,
            &admission.peer,
            &query.selection.session,
            LiveOpenRefusal::Busy,
        );
        return Err(error);
    }
    let permit = state
        .harness_live_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            audit_live_refusal(
                &state.fed,
                &admission.peer,
                &query.selection.session,
                LiveOpenRefusal::Busy,
            );
            AppError::RateLimited("harness stream busy".into())
        })?;
    let stream = Arc::new(HarnessStream {
        state,
        admission,
        requester,
        query,
        harness,
        timestamps,
        deadline: std::time::Instant::now() + Duration::from_secs(300),
        _permit: permit,
    });
    stream.authorized()?;
    let mismatch = if harness == crate::observe::harness_live::Harness::Claude {
        let stream = stream.clone();
        tokio::task::spawn_blocking(move || {
            let actual = crate::activity::runtime_snapshot_state(
                &stream.state.fed.db,
                &stream.query.selection.session,
            )
            .as_ref()
            .and_then(crate::observe::harness_live::ActivityWitness::from_activity);
            match actual {
                None => Some((LiveOpenRefusal::WitnessMissing, "no-witness")),
                Some(actual) if actual.incarnation != stream.query.activity.incarnation => {
                    Some((LiveOpenRefusal::Incarnation, "replacement"))
                }
                Some(actual) if actual.state_epoch != stream.query.activity.state_epoch => {
                    Some((LiveOpenRefusal::Epoch, "stale-witness"))
                }
                Some(_) => None,
            }
        })
        .await
        .map_err(|_| unavailable())?
    } else {
        None
    };
    if let Some((reason, hint)) = mismatch {
        stream.authorized()?;
        audit_live_refusal(
            &stream.state.fed,
            &stream.admission.peer,
            &stream.query.selection.session,
            reason,
        );
        let mut response =
            AppError::Conflict("harness live witness not current".into()).into_response();
        response.headers_mut().insert(
            crate::observe::harness_live::OPEN_REFUSAL_HEADER,
            axum::http::HeaderValue::from_static(hint),
        );
        return Ok(response);
    }
    let first = match stream.clone().capture(stream.query.clone()).await {
        Ok(first) => first,
        Err(error) => {
            stream.authorized()?;
            let reason = if matches!(error, AppError::RateLimited(_)) {
                LiveOpenRefusal::Busy
            } else {
                LiveOpenRefusal::Unavailable
            };
            audit_live_refusal(
                &stream.state.fed,
                &stream.admission.peer,
                &stream.query.selection.session,
                reason,
            );
            return Err(error);
        }
    };
    crate::harness_transcript::audit_live(
        &stream.state.fed,
        &stream.admission.peer,
        &stream.query.selection.session,
        None,
    )
    .map_err(|_| unavailable())?;
    let frames = futures_util::stream::unfold(
        (stream.clone(), stream.query.clone(), Some(first), false),
        |(stream, mut query, first, ended)| async move {
            if ended || !stream.current() {
                return None;
            }
            let snapshot = first.is_some() && query.selection.checkpoint.is_none();
            let Capture { mut page, proof } = if let Some(first) = first {
                first
            } else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                stream.clone().capture(query.clone()).await.ok()?
            };
            if !stream.current() {
                return None;
            }
            if !stream.timestamps {
                for row in &mut page.rows {
                    row.timestamp = None;
                }
            }
            let ended = page.gap;
            let offset = if snapshot {
                page.watermark
            } else {
                page.rows.last().map_or_else(
                    || {
                        query
                            .selection
                            .checkpoint
                            .as_ref()
                            .map_or(page.watermark, |cursor| cursor.offset)
                    },
                    |row| row.offset,
                )
            };
            query.selection.checkpoint = Some(Checkpoint {
                incarnation: page.incarnation.clone(),
                offset,
            });
            let frame = crate::observe::harness_live::Frame {
                v: 1,
                node: stream.state.fed.node_name.clone(),
                session: query.selection.session.clone(),
                snapshot,
                page,
            };
            let mut bytes = serde_json::to_vec(&frame).ok()?;
            bytes.push(b'\n');
            let release = stream.clone();
            let length = bytes.len();
            let audited = tokio::task::spawn_blocking(move || {
                release.current()
                    && proof.current(&release.state.fed, &release.query)
                    && crate::harness_transcript::audit_live(
                        &release.state.fed,
                        &release.admission.peer,
                        &release.query.selection.session,
                        Some(length),
                    )
                    .is_ok()
                    && proof.current(&release.state.fed, &release.query)
            })
            .await
            .ok()?;
            if !audited
                || !stream.current()
                || (stream.harness == crate::observe::harness_live::Harness::Codex
                    && !stream.query.codex_current(&stream.state.fed))
            {
                return None;
            }
            Some((
                Ok::<_, std::convert::Infallible>(bytes),
                (stream, query, None, ended),
            ))
        },
    );
    Ok((
        [
            ("content-type", "application/x-ndjson"),
            ("cache-control", "no-store"),
        ],
        axum::body::Body::from_stream(frames),
    )
        .into_response())
}

async fn harness_transcript(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    match tokio::time::timeout(REQUEST_BUDGET, harness_transcript_inner(state, request)).await {
        Ok(result) => result.unwrap_or_else(IntoResponse::into_response),
        Err(_) => unavailable().into_response(),
    }
}

async fn harness_transcript_inner(
    state: Arc<ExportState>,
    request: Request,
) -> Result<Response, AppError> {
    use crate::harness_transcript;
    use crate::transcript::ReadError;

    let deadline = std::time::Instant::now() + REQUEST_BUDGET;
    let requester = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or_else(denied)?;
    let admission = admit_peer(&state, &request)?;
    if !admission.config.observe_transcript {
        return Err(denied());
    }
    if request.uri().query().is_some() {
        return Err(bad_query());
    }
    let body = axum::body::to_bytes(request.into_body(), harness_transcript::REQUEST_BYTES)
        .await
        .map_err(|_| bad_query())?;
    let query: harness_transcript::Query =
        serde_json::from_slice(&body).map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let public_read = query.audience == crate::observe_export::Audience::Public;
    if public_read && !admission.config.observe_public {
        return Err(AppError::NotFound("not_found_or_denied".into()));
    }
    consume_rate(&state.fed, &admission.peer, ReadBudget::text(public_read))?;
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    )
    .map_err(|_| denied())?;
    if !scope.allows(&query.session) {
        if public_read {
            return Err(AppError::NotFound("not_found_or_denied".into()));
        }
        return Err(denied());
    }
    let reader = state.clone();
    let permit = if public_read {
        state
            .public_slots
            .try_acquire_for(&state.fed)
            .ok_or_else(|| AppError::RateLimited("public observation read busy".into()))?
    } else {
        state
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AppError::RateLimited("observation export busy".into()))?
    };
    let current_admission = admission.peers.clone();
    let body = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        harness_transcript::read_page(&reader.fed, &admission.peer, "direct", &query, || {
            std::time::Instant::now() < deadline
                && current(&reader, &admission).is_ok()
                && reader
                    .fed
                    .authorize_peer_op(
                        &admission.peers,
                        &requester,
                        crate::pairing::auth::Operation::Observe,
                        &crate::pairing::auth::Resource::default(),
                    )
                    .is_ok()
        })
    })
    .await
    .map_err(|_| unavailable())?
    .map_err(|error| {
        if public_read {
            return match error {
                ReadError::Busy => AppError::RateLimited("harness transcript busy".into()),
                ReadError::InvalidCursor
                | ReadError::Changed
                | ReadError::Unavailable
                | ReadError::NoTailIdentity => AppError::NotFound("not_found_or_denied".into()),
            };
        }
        match error {
            ReadError::InvalidCursor | ReadError::Changed => {
                AppError::Conflict("harness transcript cursor must be reset".into())
            }
            ReadError::Busy => AppError::RateLimited("harness transcript busy".into()),
            ReadError::NoTailIdentity => AppError::ServiceUnavailable(error.to_string()),
            ReadError::Unavailable => unavailable(),
        }
    })?;
    if !Arc::ptr_eq(&state.fed.current_peers(), &current_admission) {
        if public_read {
            return Err(AppError::NotFound("not_found_or_denied".into()));
        }
        return Err(denied());
    }
    Ok((
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        body,
    )
        .into_response())
}

struct EventStream {
    state: Arc<ExportState>,
    admission: Admission,
    scope: Scope,
    labels: bool,
    observer: Arc<crate::observe::Observer>,
    deadline: std::time::Instant,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl EventStream {
    fn current(&self) -> Result<(), AppError> {
        current_projection(&self.state, &self.admission, &self.scope, self.labels)
    }

    async fn page(
        self: Arc<Self>,
        query: ExportQuery,
        ceiling: Option<i64>,
    ) -> Result<(crate::observe_export::ExportPage, Option<i64>, bool, u64), AppError> {
        tokio::task::spawn_blocking(move || {
            use crate::observe_export::{ExportGap, Reason};
            let journal = query.journal_query(&self.scope).map_err(|_| bad_query())?;
            let (source, live_head) = self
                .observer
                .page_until(journal, ceiling)
                .map_err(|_| unavailable())?;
            let head = source.head;
            let queue_loss = source.losses.queue;
            let mut page = crate::observe_export::project_page(
                source,
                &query,
                &self.scope,
                crate::storage::now_epoch_secs(),
            )
            .map_err(|_| unavailable())?;
            let boundary = page.gaps.iter().any(|gap| {
                matches!(
                    gap.reason,
                    Reason::CursorAhead
                        | Reason::CursorEvicted
                        | Reason::EpochChanged
                        | Reason::ScopeChanged
                )
            });
            if boundary {
                page.events.clear();
                page.next = live_head;
                page.has_more = false;
                return Ok((page, None, true, queue_loss));
            }
            let next_ceiling = page.has_more.then_some(head);
            if next_ceiling.is_none() && page.next < head {
                if !page
                    .gaps
                    .iter()
                    .any(|gap| gap.reason == Reason::SequenceGap)
                {
                    page.gaps.push(ExportGap {
                        reason: Reason::SequenceGap,
                        unknown_loss: true,
                    });
                }
                page.next = head;
            }
            page.has_more = page.has_more || page.next < live_head;
            Ok((page, next_ceiling, false, queue_loss))
        })
        .await
        .map_err(|_| unavailable())?
    }
}

async fn event_stream(
    State(state): State<Arc<ExportState>>,
    request: Request,
) -> Result<Response, AppError> {
    use crate::observe_event_stream::{Frame, FRAME_BYTES};
    let admission = admit(&state, &request)?;
    query_shape(&request)?;
    let Query(query) =
        Query::<ExportQuery>::try_from_uri(request.uri()).map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        query.labels && admission.config.observe_labels,
    )
    .map_err(|_| denied())?
    .with_reply_transport_ids(
        request
            .headers()
            .get(crate::observe_export::REPLY_ID_HEADER)
            .is_some_and(|value| value == "1"),
        admission.config.observe_transcript,
    );
    let observer = crate::observe::for_db(&state.fed.db).ok_or_else(unavailable)?;
    let commits = observer.subscribe_commits();
    let slot = state
        .event_stream_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::RateLimited("event stream busy".into()))?;
    let stream = Arc::new(EventStream {
        state,
        admission,
        observer,
        scope,
        labels: query.labels,
        deadline: std::time::Instant::now() + Duration::from_secs(300),
        _slot: slot,
    });
    let frames = futures_util::stream::unfold(
        (stream, query, commits, None, true, false, false, 0),
        |(stream, mut query, mut commits, ceiling, first, draining, ended, last_queue_loss)| async move {
            if ended || std::time::Instant::now() >= stream.deadline {
                return None;
            }
            if !first && !draining {
                let _ = tokio::time::timeout(Duration::from_secs(5), commits.changed()).await;
            }
            if let Err(error) = stream.current() {
                if !matches!(error, AppError::Denied(_)) {
                    return None;
                }
                let denied = Ok::<_, std::convert::Infallible>(b"{\"type\":\"denied\"}\n".to_vec());
                return Some((
                    denied,
                    (
                        stream,
                        query,
                        commits,
                        None,
                        false,
                        false,
                        true,
                        last_queue_loss,
                    ),
                ));
            }
            // Hints are coalesced. Keep the ceiling until the page cursor has drained it.
            commits.borrow_and_update();
            let (page, next_ceiling, boundary, queue_loss) =
                stream.clone().page(query.clone(), ceiling).await.ok()?;
            let caught_up = !page.has_more;
            let quiet = !first
                && !boundary
                && caught_up
                && page.next == query.after
                && page.events.is_empty()
                && page.gaps.iter().all(|gap| {
                    gap.reason == crate::observe_export::Reason::QueueLoss
                        && queue_loss == last_queue_loss
                });
            query.epoch = Some(page.epoch.clone());
            query.scope = Some(page.scope.clone());
            query.after = page.next;
            let frame = if quiet {
                Frame::Heartbeat {
                    node: page.node,
                    epoch: page.epoch,
                    scope: page.scope,
                    next: page.next,
                }
            } else {
                Frame::Page {
                    page: serde_json::to_value(page).ok()?,
                    boundary,
                }
            };
            #[cfg(any(test, feature = "test-hooks"))]
            stream.state.controls.before_emit.pause().await;
            let ended = match stream.current() {
                Ok(()) => false,
                Err(AppError::Denied(_)) => true,
                Err(_) => return None,
            };
            let mut bytes = serde_json::to_vec(&if ended { Frame::Denied } else { frame }).ok()?;
            bytes.push(b'\n');
            if bytes.len() > FRAME_BYTES {
                return None;
            }
            Some((
                Ok::<_, std::convert::Infallible>(bytes),
                (
                    stream,
                    query,
                    commits,
                    next_ceiling,
                    false,
                    !caught_up,
                    ended,
                    queue_loss,
                ),
            ))
        },
    );
    Ok((
        [
            ("content-type", "application/x-ndjson"),
            ("cache-control", "no-store"),
        ],
        axum::body::Body::from_stream(frames),
    )
        .into_response())
}

async fn events(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    match tokio::time::timeout(REQUEST_BUDGET, events_inner(state, request)).await {
        Ok(result) => result.unwrap_or_else(IntoResponse::into_response),
        Err(_) => unavailable().into_response(),
    }
}

async fn events_inner(state: Arc<ExportState>, request: Request) -> Result<Response, AppError> {
    let admission = admit(&state, &request)?;
    query_shape(&request)?;
    let Query(query) =
        Query::<ExportQuery>::try_from_uri(request.uri()).map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let mut scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        query.labels && admission.config.observe_labels,
    )
    .map_err(|_| unavailable())?
    .with_reply_transport_ids(
        request
            .headers()
            .get(crate::observe_export::REPLY_ID_HEADER)
            .is_some_and(|value| value == "1"),
        admission.config.observe_transcript,
    );
    scope.recipient_receipts = admission.config.observe_transcript;
    let journal_query = query.journal_query(&scope).map_err(|_| bad_query())?;
    let reservation = state.slots.clone().try_acquire_owned();
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.read_decision(reservation.is_ok());
    let slot = reservation.map_err(|_| AppError::RateLimited("observation export busy".into()))?;
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.before_read.pause().await;
    let observer = crate::observe::for_db(&state.fed.db).ok_or_else(unavailable)?;
    #[cfg(any(test, feature = "test-hooks"))]
    let controls = state.controls.clone();
    let release_scope = scope.clone();
    let labels = query.labels;
    let page = tokio::task::spawn_blocking(move || {
        #[cfg(any(test, feature = "test-hooks"))]
        let _completion = test_hooks::Completion(controls.clone());
        let _slot = slot;
        #[cfg(any(test, feature = "test-hooks"))]
        controls.before_io.pause_blocking();
        let source = observer.page(journal_query).map_err(|_| unavailable())?;
        crate::observe_export::project_page(
            source,
            &query,
            &scope,
            crate::storage::now_epoch_secs(),
        )
        .map_err(|_| unavailable())
    })
    .await
    .map_err(|_| unavailable())??;
    let response = Json(page).into_response();
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.before_emit.pause().await;
    current_projection(&state, &admission, &release_scope, labels)?;
    Ok(response)
}

async fn history(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    let operation = async move {
        let admission = admit(&state, &request)?;
        query_shape(&request)?;
        let Query(query) =
            Query::<crate::observe_export::HistoryQuery>::try_from_uri(request.uri())
                .map_err(|_| bad_query())?;
        query.validate().map_err(|_| bad_query())?;
        let scope = Scope::new(
            &state.fed.node_name,
            &admission.peer,
            admission.config.targets.as_deref(),
            false,
        )
        .map_err(|_| denied())?;
        let slot = state
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AppError::RateLimited("observation export busy".into()))?;
        let observer = crate::observe::for_db(&state.fed.db).ok_or_else(unavailable)?;
        let page = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            crate::observe_export::history_export(
                &observer,
                &query,
                &scope,
                crate::storage::now_epoch_secs(),
            )
            .map_err(|error| match error {
                crate::observe_export::Error::BadQuery => bad_query(),
                _ => unavailable(),
            })
        })
        .await
        .map_err(|_| unavailable())??;
        let response = Json(page).into_response();
        current(&state, &admission)?;
        Ok::<_, AppError>(response)
    };
    match tokio::time::timeout(REQUEST_BUDGET, operation).await {
        Ok(result) => result.unwrap_or_else(IntoResponse::into_response),
        Err(_) => unavailable().into_response(),
    }
}

async fn snapshot(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    match tokio::time::timeout(REQUEST_BUDGET, snapshot_inner(state, request)).await {
        Ok(result) => result.unwrap_or_else(IntoResponse::into_response),
        Err(_) => unavailable().into_response(),
    }
}

async fn reply(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    let mut log_peer: Option<String> = None;
    let mut log_message_id = None;
    match tokio::time::timeout(
        REQUEST_BUDGET,
        reply_inner(state, request, &mut log_peer, &mut log_message_id),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            let outcome = match &err {
                AppError::Denied(_) | AppError::BadRequest(_) | AppError::NotFound(_) => "refused",
                AppError::RateLimited(_) => "limited",
                _ => "unavailable",
            };
            tracing::info!(
                peer = %log_peer.as_deref().unwrap_or("-"),
                message_id = %log_message_id.as_deref().unwrap_or("-"),
                outcome,
                "observe transcript reply failed"
            );
            err.into_response()
        }
        Err(_) => {
            tracing::info!(
                peer = %log_peer.as_deref().unwrap_or("-"),
                message_id = %log_message_id.as_deref().unwrap_or("-"),
                outcome = "unavailable",
                "observe transcript reply timed out"
            );
            unavailable().into_response()
        }
    }
}

async fn reply_inner(
    state: Arc<ExportState>,
    request: Request,
    log_peer: &mut Option<String>,
    log_message_id: &mut Option<String>,
) -> Result<Response, AppError> {
    let admission = admit_peer(&state, &request)?;
    *log_peer = Some(admission.peer.clone());
    if !admission.config.observe_transcript {
        return Err(AppError::Denied(
            "transcript export is not enabled for this peer".into(),
        ));
    }
    query_shape(&request)?;
    let Query(query) = Query::<ReplyQuery>::try_from_uri(request.uri()).map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let public_read = query.audience == crate::observe_export::Audience::Public;
    if public_read && !admission.config.observe_public {
        return Err(AppError::NotFound("not_found_or_denied".into()));
    }
    consume_rate(&state.fed, &admission.peer, ReadBudget::text(public_read))?;
    *log_message_id = Some(query.message_id.clone());
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    )
    .map_err(|_| unavailable())?;
    let slot = if public_read {
        state
            .public_slots
            .try_acquire_for(&state.fed)
            .ok_or_else(|| AppError::RateLimited("public observation read busy".into()))?
    } else {
        state
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AppError::RateLimited("observation export busy".into()))?
    };
    let reader = state.fed.clone();
    let release_reader = state.fed.clone();
    let msg_id = query.message_id.clone();
    let after = query.after;
    let counterparty_mode = query.private_counterparty;
    if public_read {
        let (mut payload, held_items) = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let db = reader.db.lock().map_err(|_| unavailable())?;
            let Some(config) =
                crate::public_selection::stored_config(&db).map_err(|_| unavailable())?
            else {
                return Err(AppError::NotFound("not_found_or_denied".into()));
            };
            let mut records = crate::storage::get_replies_after(&db, &msg_id, after.unwrap_or(0))
                .map_err(|_| unavailable())?;
            if records.is_empty() && after.is_none() {
                if let Some(pushed) = crate::storage::get_reply_by_pushed_id(&db, &msg_id)
                    .map_err(|_| unavailable())?
                {
                    records.push(pushed);
                }
            }
            let lookup_id = if records.len() == 1 && records[0].message_id != msg_id {
                records[0].message_id.as_str()
            } else {
                msg_id.as_str()
            };
            let endpoints =
                crate::storage::get_message_endpoints(&db, lookup_id).map_err(|_| unavailable())?;
            crate::observe_export::project_public_replies(
                &db,
                &config,
                &scope,
                &msg_id,
                endpoints.as_ref(),
                records,
                counterparty_mode,
            )
            .ok_or_else(|| AppError::NotFound("not_found_or_denied".into()))
        })
        .await
        .map_err(|_| unavailable())??;
        let held_count = held_items.len();
        #[cfg(any(test, feature = "test-hooks"))]
        test_hooks::controls(&state.fed).before_emit.pause().await;
        let audit_reader = state.fed.clone();
        let (released, audited_keys) = tokio::task::spawn_blocking(move || {
            let db = release_reader.db.lock().map_err(|_| unavailable())?;
            let Some(config) =
                crate::public_selection::stored_config(&db).map_err(|_| unavailable())?
            else {
                return Ok::<_, AppError>((Vec::new(), Vec::new()));
            };
            let mut out = Vec::with_capacity(held_items.len());
            let mut keys = Vec::new();
            for (item, held) in held_items {
                let item_keys = held.parties().to_vec();
                if held.release(&db, &config).map_err(|_| unavailable())? {
                    out.push(item);
                    for k in item_keys {
                        if !keys.contains(&k) {
                            keys.push(k);
                        }
                    }
                }
            }
            Ok((out, keys))
        })
        .await
        .map_err(|_| unavailable())??;
        if released.is_empty() {
            return Err(AppError::NotFound("not_found_or_denied".into()));
        }
        if released.len() < held_count {
            payload.has_more = false;
        }
        payload.replies = released;
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| unavailable())?;
        let byte_len = body_bytes.len();
        let audit_peer = admission.peer.clone();
        tokio::task::spawn_blocking(move || {
            let db = audit_reader.db.lock().map_err(|_| unavailable())?;
            let now = crate::storage::now_epoch_secs();
            for k in &audited_keys {
                crate::public_selection::record_public_read(
                    &db,
                    &audit_peer,
                    &k.session_id,
                    &k.generation,
                    "ok",
                    byte_len,
                    now,
                )
                .map_err(|_| unavailable())?;
            }
            Ok::<_, AppError>(())
        })
        .await
        .map_err(|_| unavailable())??;
        tracing::info!(
            peer = %admission.peer,
            message_id = %query.message_id,
            audience = "public",
            outcome = "ok",
            count = payload.replies.len(),
            has_more = payload.has_more,
            "observe public reply read"
        );
        return Ok((
            [
                ("content-type", "application/json"),
                ("cache-control", "no-store"),
            ],
            body_bytes,
        )
            .into_response());
    }
    let payload = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let db = reader.db.lock().map_err(|_| unavailable())?;
        let mut records = crate::storage::get_replies_after(&db, &msg_id, after.unwrap_or(0))
            .map_err(|_| unavailable())?;
        if records.is_empty() && after.is_none() {
            if let Some(pushed) =
                crate::storage::get_reply_by_pushed_id(&db, &msg_id).map_err(|_| unavailable())?
            {
                records.push(pushed);
            }
        }
        let lookup_id = if records.len() == 1 && records[0].message_id != msg_id {
            records[0].message_id.as_str()
        } else {
            msg_id.as_str()
        };
        let endpoints =
            crate::storage::get_message_endpoints(&db, lookup_id).map_err(|_| unavailable())?;
        Ok::<_, AppError>(crate::observe_export::project_replies(
            &scope,
            &msg_id,
            endpoints.as_ref(),
            records,
        ))
    })
    .await
    .map_err(|_| unavailable())??;
    tracing::info!(
        peer = %admission.peer,
        message_id = %query.message_id,
        outcome = "ok",
        count = payload.replies.len(),
        has_more = payload.has_more,
        "observe transcript reply read"
    );
    let response = Json(payload).into_response();
    current(&state, &admission)?;
    Ok(response)
}

async fn message(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    let mut log_peer: Option<String> = None;
    let mut log_message_id = None;
    match tokio::time::timeout(
        REQUEST_BUDGET,
        message_inner(state, request, &mut log_peer, &mut log_message_id),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            let outcome = match &err {
                AppError::Denied(_) | AppError::BadRequest(_) | AppError::NotFound(_) => "refused",
                AppError::RateLimited(_) => "limited",
                _ => "unavailable",
            };
            tracing::info!(
                peer = %log_peer.as_deref().unwrap_or("-"),
                message_id = %log_message_id.as_deref().unwrap_or("-"),
                outcome,
                "observe message body read failed"
            );
            err.into_response()
        }
        Err(_) => {
            tracing::info!(
                peer = %log_peer.as_deref().unwrap_or("-"),
                message_id = %log_message_id.as_deref().unwrap_or("-"),
                outcome = "unavailable",
                "observe message body read timed out"
            );
            unavailable().into_response()
        }
    }
}

/// The message body twin of `reply_inner`: the same admission, `observe_transcript` peer
/// opt-in, targets rule and slots, plus the node's own capture opt-in.
async fn message_inner(
    state: Arc<ExportState>,
    request: Request,
    log_peer: &mut Option<String>,
    log_message_id: &mut Option<String>,
) -> Result<Response, AppError> {
    let admission = admit_peer(&state, &request)?;
    *log_peer = Some(admission.peer.clone());
    query_shape(&request)?;
    let Query(query) = Query::<crate::message_body::MessageQuery>::try_from_uri(request.uri())
        .map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let public = !query.audience.is_owner();
    if public && !(admission.config.observe_transcript && admission.config.observe_public) {
        return Err(public_body_denied());
    }
    if !admission.config.observe_transcript {
        return Err(AppError::Denied(
            "transcript export is not enabled for this peer".into(),
        ));
    }
    consume_rate(&state.fed, &admission.peer, ReadBudget::text(public))?;
    *log_message_id = Some(query.message_id.clone());
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    )
    .map_err(|_| unavailable())?;
    if public {
        let slot = Arc::new(
            state
                .public_slots
                .try_acquire_for(&state.fed)
                .ok_or_else(|| AppError::RateLimited("public observation read busy".into()))?,
        );
        let capture_slot = slot.clone();
        let reader = state.fed.clone();
        let capture_scope = scope.clone();
        let msg_id = query.message_id;
        let captured = tokio::task::spawn_blocking(move || {
            let _slot = capture_slot;
            let db = reader.db.lock().map_err(|_| public_body_denied())?;
            crate::message_body::capture_public(&db, &capture_scope, &msg_id)
                .ok()
                .flatten()
                .ok_or_else(public_body_denied)
        })
        .await
        .map_err(|_| public_body_denied())??;
        #[cfg(any(test, feature = "test-hooks"))]
        test_hooks::controls(&state.fed).before_emit.pause().await;
        current(&state, &admission).map_err(|_| public_body_denied())?;
        let reader = state.fed.clone();
        let peer = admission.peer.clone();
        let bytes = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let db = reader.db.lock().map_err(|_| public_body_denied())?;
            captured
                .release(&db, &scope, &peer)
                .ok()
                .flatten()
                .ok_or_else(public_body_denied)
        })
        .await
        .map_err(|_| public_body_denied())??;
        current(&state, &admission).map_err(|_| public_body_denied())?;
        return Ok((
            [
                ("content-type", "application/json"),
                ("cache-control", "no-store"),
            ],
            bytes,
        )
            .into_response());
    }
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::RateLimited("observation export busy".into()))?;
    let reader = state.fed.clone();
    let peer = admission.peer.clone();
    let msg_id = query.message_id.clone();
    let payload = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let db = reader.db.lock().map_err(|_| unavailable())?;
        crate::message_body::export(&db, &scope, &peer, "direct", &msg_id).map_err(|e| match e {
            crate::message_body::ReadError::Disabled => AppError::MessageCaptureDisabled,
            crate::message_body::ReadError::Unavailable => unavailable(),
        })
    })
    .await
    .map_err(|_| unavailable())??;
    tracing::info!(
        peer = %admission.peer,
        message_id = %query.message_id,
        outcome = "ok",
        found = payload.body.is_some(),
        "observe message body read"
    );
    let response = Json(payload).into_response();
    current(&state, &admission)?;
    Ok(response)
}

async fn texts(State(state): State<Arc<ExportState>>, request: Request) -> Response {
    let mut log_peer: Option<String> = None;
    match tokio::time::timeout(REQUEST_BUDGET, texts_inner(state, request, &mut log_peer)).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            let outcome = match &err {
                AppError::Denied(_) | AppError::BadRequest(_) | AppError::NotFound(_) => "refused",
                AppError::RateLimited(_) => "limited",
                _ => "unavailable",
            };
            tracing::info!(
                peer = %log_peer.as_deref().unwrap_or("-"),
                outcome,
                "observe text batch read failed"
            );
            err.into_response()
        }
        Err(_) => {
            tracing::info!(
                peer = %log_peer.as_deref().unwrap_or("-"),
                outcome = "unavailable",
                "observe text batch read timed out"
            );
            unavailable().into_response()
        }
    }
}

/// Many `message` and exact `reply` reads in one request: the same admission, `observe_transcript`
/// opt-in, `targets` rule, capture opt-in and audit per item, one rate token and one read slot.
/// Owner audience only; a public reader keeps the single-id reads.
async fn texts_inner(
    state: Arc<ExportState>,
    request: Request,
    log_peer: &mut Option<String>,
) -> Result<Response, AppError> {
    use crate::observe_texts::{TextStatus, TextsRequest, TextsResponse};

    let deadline = std::time::Instant::now() + REQUEST_BUDGET - Duration::from_millis(500);
    let admission = admit_peer(&state, &request)?;
    *log_peer = Some(admission.peer.clone());
    if !admission.config.observe_transcript {
        return Err(AppError::Denied(
            "transcript export is not enabled for this peer".into(),
        ));
    }
    if request.uri().query().is_some() {
        return Err(bad_query());
    }
    let body = axum::body::to_bytes(request.into_body(), crate::observe_texts::REQUEST_BYTES)
        .await
        .map_err(|_| bad_query())?;
    let query: TextsRequest = serde_json::from_slice(&body).map_err(|_| bad_query())?;
    if !query.valid() {
        return Err(bad_query());
    }
    consume_rate(&state.fed, &admission.peer, ReadBudget::OwnerText)?;
    let scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        false,
    )
    .map_err(|_| unavailable())?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::RateLimited("observation export busy".into()))?;
    let reader = state.fed.clone();
    let peer = admission.peer.clone();
    let items = query.items;
    let payload = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let db = reader.db.lock().map_err(|_| unavailable())?;
        read_texts(
            &db,
            &scope,
            &peer,
            "direct",
            &items,
            deadline,
            crate::observe_texts::RESPONSE_BYTES,
        )
    })
    .await
    .map_err(|_| unavailable())??;
    tracing::info!(
        peer = %admission.peer,
        outcome = "ok",
        count = payload.len(),
        read = payload.iter().filter(|r| r.status == TextStatus::Ok).count(),
        "observe text batch read"
    );
    let response = Json(TextsResponse {
        v: 2,
        node: state.fed.node_name.clone(),
        items: payload,
    })
    .into_response();
    current(&state, &admission)?;
    Ok(response)
}

pub(crate) fn read_texts(
    db: &rusqlite::Connection,
    scope: &Scope,
    peer: &str,
    route: &str,
    items: &[crate::observe_texts::TextQuery],
    deadline: std::time::Instant,
    budget: usize,
) -> Result<Vec<crate::observe_texts::TextResult>, AppError> {
    use crate::observe_texts::{TextResult, TextStatus};
    let mut out: Vec<_> = items
        .iter()
        .map(|item| TextResult::status(item, TextStatus::Deferred))
        .collect();
    let size = |row: &TextResult| {
        serde_json::to_vec(row)
            .map(|bytes| bytes.len() + 1)
            .map_err(|_| unavailable())
    };
    let mut bytes = out
        .iter()
        .try_fold(256usize, |total, row| Ok::<_, AppError>(total + size(row)?))?;
    if bytes > budget {
        return Err(unavailable());
    }
    let audit = db.unchecked_transaction().map_err(|_| unavailable())?;
    let db = &*audit;
    for (item, row) in items.iter().zip(&mut out) {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let result = match (item.seq, item.receipt.as_ref()) {
            (None, Some(receipt)) if route == "direct" => {
                match crate::recipient_body::export(
                    db,
                    std::path::Path::new(crate::process::LIVE_PROC_ROOT),
                    scope,
                    peer,
                    &item.message_id,
                    receipt,
                ) {
                    Ok(Some(body)) => TextResult {
                        body: Some(body),
                        endpoints: Some((receipt.sender.clone(), receipt.recipient.clone())),
                        ..TextResult::status(item, TextStatus::Ok)
                    },
                    Ok(None) => TextResult::status(item, TextStatus::Denied),
                    Err(_) => TextResult::status(item, TextStatus::Unavailable),
                }
            }
            (_, Some(_)) => TextResult::status(item, TextStatus::Denied),
            (None, None) => {
                match crate::message_body::export(db, scope, peer, route, &item.message_id) {
                    Ok(found) => TextResult {
                        body: found.body,
                        endpoints: found.endpoints,
                        ..TextResult::status(item, TextStatus::Ok)
                    },
                    Err(crate::message_body::ReadError::Disabled) => {
                        TextResult::status(item, TextStatus::CaptureDisabled)
                    }
                    Err(crate::message_body::ReadError::Unavailable) => {
                        TextResult::status(item, TextStatus::Unavailable)
                    }
                }
            }
            (Some(seq), None) => match exact_reply(db, scope, &item.message_id, seq) {
                Ok(found) => TextResult {
                    reply: found.replies.into_iter().find(|reply| reply.seq == seq),
                    endpoints: found.endpoints,
                    ..TextResult::status(item, TextStatus::Ok)
                },
                Err(()) => TextResult::status(item, TextStatus::Unavailable),
            },
        };
        let new_bytes = bytes - size(row)? + size(&result)?;
        if new_bytes > budget {
            break;
        }
        bytes = new_bytes;
        *row = result;
    }
    audit.commit().map_err(|_| unavailable())?;
    Ok(out)
}

/// Exactly reply `seq` of `message_id`, through the single-id reply read's lookup and projection.
fn exact_reply(
    db: &rusqlite::Connection,
    scope: &Scope,
    message_id: &str,
    seq: i64,
) -> Result<crate::observe_export::ExportRepliesResponse, ()> {
    let mut records = crate::storage::get_replies_after(db, message_id, seq - 1)
        .map_err(|_| ())?
        .into_iter()
        .filter(|r| r.seq == seq)
        .collect::<Vec<_>>();
    if records.is_empty() {
        records.extend(
            crate::storage::get_reply_by_pushed_id(db, message_id)
                .map_err(|_| ())?
                .filter(|r| r.seq == seq),
        );
    }
    let lookup_id = if records.len() == 1 && records[0].message_id != message_id {
        records[0].message_id.clone()
    } else {
        message_id.to_owned()
    };
    let endpoints = crate::storage::get_message_endpoints(db, &lookup_id).map_err(|_| ())?;
    Ok(crate::observe_export::project_replies(
        scope,
        message_id,
        endpoints.as_ref(),
        records,
    ))
}

fn public_body_denied() -> AppError {
    AppError::NotFound("not_found_or_denied".into())
}

async fn snapshot_inner(state: Arc<ExportState>, request: Request) -> Result<Response, AppError> {
    let admission = admit(&state, &request)?;
    query_shape(&request)?;
    let Query(query) =
        Query::<SnapshotQuery>::try_from_uri(request.uri()).map_err(|_| bad_query())?;
    query.validate().map_err(|_| bad_query())?;
    let mut scope = Scope::new(
        &state.fed.node_name,
        &admission.peer,
        admission.config.targets.as_deref(),
        query.labels && admission.config.observe_labels,
    )
    .map_err(|_| unavailable())?
    .with_reply_transport_ids(
        request
            .headers()
            .get(crate::observe_export::REPLY_ID_HEADER)
            .is_some_and(|value| value == "1"),
        admission.config.observe_transcript,
    );
    if request
        .headers()
        .get(crate::observe_export::TRANSCRIPT_PAGE_HEADER)
        .is_some_and(|value| value == "1")
    {
        scope.transcript_page = Some(crate::harness_transcript::page_providers(&state.fed.db));
    }
    scope.label_details = request
        .headers()
        .get(crate::observe_export::LABEL_HEADER)
        .is_some_and(|v| v == "1");
    scope = scope.with_custom_title(
        request
            .headers()
            .get(crate::observe_export::CUSTOM_TITLE_HEADER)
            .is_some_and(|value| value == "1"),
    );
    if request
        .headers()
        .get(crate::observe_export::SESSION_METADATA_HEADER)
        .is_some_and(|value| value == "1")
    {
        scope.session_metadata = true;
    }
    let reservation = state.slots.clone().try_acquire_owned();
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.read_decision(reservation.is_ok());
    let slot = reservation.map_err(|_| AppError::RateLimited("observation export busy".into()))?;
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.before_read.pause().await;
    let inventory = match crate::observe::for_db(&state.fed.db) {
        Some(observer) => Some(
            observer
                .inventory(&state.fed)
                .read()
                .await
                .ok_or_else(unavailable)?,
        ),
        None => None,
    };
    let reader = state.fed.clone();
    #[cfg(any(test, feature = "test-hooks"))]
    let controls = state.controls.clone();
    let release_scope = scope.clone();
    let labels = query.labels;
    let page = tokio::task::spawn_blocking(move || {
        #[cfg(any(test, feature = "test-hooks"))]
        let _completion = test_hooks::Completion(controls.clone());
        let _slot = slot;
        #[cfg(any(test, feature = "test-hooks"))]
        controls.before_io.pause_blocking();
        if let Some(inventory) = inventory {
            return inventory.project(&scope).map_err(|_| unavailable());
        }
        let (records, partial) = crate::observe_snapshot::collect(&reader);
        crate::observe_export::project_snapshot_with_activity(
            &scope,
            records,
            crate::storage::now_epoch_secs(),
            partial,
            crate::activity::runtime_snapshot_activity(&reader.db),
        )
        .map_err(|_| unavailable())
    })
    .await
    .map_err(|_| unavailable())??;
    let response = (
        [(crate::observe_event_stream::CAPABILITY_HEADER, "1")],
        Json(page),
    )
        .into_response();
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.before_emit.pause().await;
    current_projection(&state, &admission, &release_scope, labels)?;
    Ok(response)
}

#[cfg(any(test, feature = "test-hooks"))]
pub mod test_hooks {
    use crate::fed::FedState;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    use tokio::sync::Notify;

    #[derive(Default)]
    struct GateState {
        remaining: usize,
        arrived: usize,
        released: bool,
    }

    #[derive(Default)]
    pub struct Gate {
        state: Mutex<GateState>,
        changed: Notify,
        wake: std::sync::Condvar,
    }

    impl Gate {
        pub fn arm(&self, count: usize) {
            *self.state.lock().unwrap() = GateState {
                remaining: count,
                arrived: 0,
                released: false,
            };
        }

        pub async fn wait_for(&self, count: usize) {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.state.lock().unwrap().arrived >= count {
                    return;
                }
                changed.await;
            }
        }

        pub fn release(&self) {
            self.state.lock().unwrap().released = true;
            self.changed.notify_waiters();
            self.wake.notify_all();
        }

        pub(crate) fn pause_blocking(&self) {
            let mut state = self.state.lock().unwrap();
            if state.remaining == 0 {
                return;
            }
            state.remaining -= 1;
            state.arrived += 1;
            self.changed.notify_waiters();
            let (state, _) = self
                .wake
                .wait_timeout_while(state, std::time::Duration::from_secs(10), |state| {
                    !state.released
                })
                .unwrap();
            assert!(state.released, "blocking fixture gate was not released");
        }

        pub(crate) async fn pause(&self) {
            {
                let mut state = self.state.lock().unwrap();
                if state.remaining == 0 {
                    return;
                }
                state.remaining -= 1;
                state.arrived += 1;
            }
            self.changed.notify_waiters();
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.state.lock().unwrap().released {
                    return;
                }
                changed.await;
            }
        }
    }

    #[derive(Default)]
    pub struct Signal {
        count: std::sync::atomic::AtomicUsize,
        changed: Notify,
    }

    impl Signal {
        pub(crate) fn record(&self) {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.changed.notify_waiters();
        }

        pub async fn wait_for(&self, count: usize) {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.count.load(std::sync::atomic::Ordering::SeqCst) >= count {
                    return;
                }
                changed.await;
            }
        }

        pub async fn wait_for_timeout(
            &self,
            count: usize,
            timeout: std::time::Duration,
            name: &str,
        ) -> Result<(), String> {
            tokio::time::timeout(timeout, self.wait_for(count))
                .await
                .map_err(|_| {
                    format!(
                        "timed out after {timeout:?} waiting for signal `{name}` >= {count} (observed {})",
                        self.count()
                    )
                })
        }

        pub fn count(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    pub struct Controls {
        pub snapshot_candidates: std::sync::atomic::AtomicUsize,
        pub read_admissions: std::sync::atomic::AtomicUsize,
        pub read_decisions: std::sync::atomic::AtomicUsize,
        pub workers_done: Gate,
        pub before_handshake: Gate,
        pub before_read: Gate,
        pub before_io: Gate,
        pub before_inventory_scan: Gate,
        pub inventory_scans: std::sync::atomic::AtomicUsize,
        pub before_emit: Gate,
        pub before_forward: Gate,
        pub listener_ready: Signal,
        pub tls_handshake_done: Signal,
        pub tls_handshake_refusals: Signal,
    }
    impl Controls {
        pub(crate) fn read_decision(&self, admitted: bool) {
            if admitted {
                self.read_admissions
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            self.read_decisions
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }

    pub(crate) struct Completion(pub(crate) Arc<Controls>);

    impl Drop for Completion {
        fn drop(&mut self) {
            self.0.workers_done.state.lock().unwrap().arrived += 1;
            self.0.workers_done.changed.notify_waiters();
        }
    }

    pub fn controls(fed: &Arc<FedState>) -> Arc<Controls> {
        static CONTROLS: OnceLock<Mutex<HashMap<usize, Weak<Controls>>>> = OnceLock::new();
        let mut controls = CONTROLS.get_or_init(Mutex::default).lock().unwrap();
        controls.retain(|_, value| value.strong_count() > 0);
        let key = Arc::as_ptr(fed) as usize;
        if let Some(value) = controls.get(&key).and_then(Weak::upgrade) {
            return value;
        }
        let value = Arc::new(Controls::default());
        controls.insert(key, Arc::downgrade(&value));
        value
    }
}
