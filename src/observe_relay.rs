use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub hub_enabled: bool,
    #[serde(default)]
    pub leaf_enabled: bool,
    #[serde(default)]
    pub routes: Vec<Route>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub hub: String,
    pub leaf: String,
    pub collector: String,
}

const MAX_TEXT_CONTROL: usize = MAX_CONTROL + 2 * crate::observe_texts::REQUEST_BYTES;
const MAX_PUSH_BODY: usize = MAX_CONTROL + 16 * 1024;
const MAX_TEXT_PUSH_BODY: usize = MAX_TEXT_CONTROL + 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Queue,
    Push,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PushRequest {
    control: Control,
    hub_targets: Option<Vec<String>>,
    collector_spki: Option<String>,
    executor: Option<serde_json::Value>,
}

pub(crate) fn identity_node(value: &str) -> Option<String> {
    if value.len() > 512
        || value.contains('*')
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    if value.starts_with("spiffe://") {
        crate::fed::validate_spiffe_pattern(value).ok()?;
        crate::node::node_name_from_uri(value).ok()
    } else {
        let pin = value.strip_prefix("sha256:")?;
        if pin.len() != 64
            || !pin
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        crate::node::node_name_from_pin(pin).ok()
    }
}

impl Config {
    pub(crate) fn validate(&self) -> Result<(), String> {
        for (index, route) in self.routes.iter().enumerate() {
            if [&route.hub, &route.leaf, &route.collector]
                .iter()
                .any(|v| identity_node(v).is_none())
                || self.routes[..index].contains(route)
                || route.hub == route.leaf
                || route.collector == route.leaf
                || route.collector == route.hub
            {
                return Err("invalid or duplicate reverse observation route".into());
            }
        }
        Ok(())
    }
}

use crate::error::AppError;
use crate::fed::{AuthenticatedPeer, FedInboxItem, FedState, PeerConfig, PeersMap};
use crate::observe_export::{ExportQuery, ExportSnapshot, Scope, SnapshotQuery, MAX_BYTES};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

const MAX_QUERY: usize = 1024;
const MAX_CONTROL: usize = 8192;
const MAX_HEADERS: usize = 1024;
const MAX_WAITERS: usize = 8;
const PER_WAITER_BYTES: usize = 2 * MAX_BYTES;
const AGGREGATE_BYTES: usize = 4 * 1024 * 1024;
// Each retained slot covers the bounded incoming and forwarded DTO buffers.
const _: () = assert!(MAX_WAITERS * PER_WAITER_BYTES <= AGGREGATE_BYTES);
const BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Events,
    History,
    Snapshot,
    Reply,
    HarnessTranscript,
    Texts,
    Message,
    ExecutorList,
}
impl Kind {
    fn parse(value: &str) -> Result<Self, Failure> {
        match value {
            "events" => Ok(Self::Events),
            "history" => Ok(Self::History),
            "snapshot" => Ok(Self::Snapshot),
            "reply" => Ok(Self::Reply),
            "harness-transcript" => Ok(Self::HarnessTranscript),
            "texts" => Ok(Self::Texts),
            "message" => Ok(Self::Message),
            "executor-list" => Ok(Self::ExecutorList),
            _ => Err(Failure::Invalid),
        }
    }
    fn text(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::History => "history",
            Self::Snapshot => "snapshot",
            Self::Reply => "reply",
            Self::HarnessTranscript => "harness-transcript",
            Self::Texts => "texts",
            Self::Message => "message",
            Self::ExecutorList => "executor-list",
        }
    }
    fn requires_transcript(self) -> bool {
        matches!(
            self,
            Self::Reply | Self::HarnessTranscript | Self::Message | Self::Texts
        )
    }
    fn labels(self, query: &str) -> Result<bool, Failure> {
        if self == Self::Texts {
            texts_query(query)?;
            return Ok(false);
        }
        if query.len() > MAX_QUERY {
            return Err(Failure::Invalid);
        }
        if self == Self::HarnessTranscript {
            harness_query(query)?;
            return Ok(false);
        }
        if self == Self::ExecutorList {
            return if query.is_empty() {
                Ok(false)
            } else {
                Err(Failure::Invalid)
            };
        }
        let uri: axum::http::Uri = format!("/observe?{query}")
            .parse()
            .map_err(|_| Failure::Invalid)?;
        match self {
            Self::History => {
                let axum::extract::Query(query) =
                    axum::extract::Query::<crate::observe_export::HistoryQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                query.validate().map_err(|_| Failure::Invalid)?;
                Ok(false)
            }
            Self::Events => {
                let axum::extract::Query(q) =
                    axum::extract::Query::<ExportQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                q.validate().map_err(|_| Failure::Invalid)?;
                Ok(q.labels)
            }
            Self::Snapshot => {
                let axum::extract::Query(q) =
                    axum::extract::Query::<SnapshotQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                q.validate().map_err(|_| Failure::Invalid)?;
                Ok(q.labels)
            }
            Self::Reply => {
                let axum::extract::Query(q) =
                    axum::extract::Query::<crate::observe_export::ReplyQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                q.validate().map_err(|_| Failure::Invalid)?;
                Ok(false)
            }
            Self::Message => {
                let axum::extract::Query(q) =
                    axum::extract::Query::<crate::message_body::MessageQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                q.validate().map_err(|_| Failure::Invalid)?;
                Ok(false)
            }
            Self::HarnessTranscript | Self::ExecutorList | Self::Texts => Err(Failure::Invalid),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub id: String,
    pub hub: String,
    pub leaf: String,
    pub collector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_spki: Option<String>,
    pub read: Kind,
    pub query: String,
    pub remaining_ms: u64,
}
impl Control {
    fn validate(&self) -> Result<(), Failure> {
        if !valid_id(&self.id)
            || identity_node(&self.hub).is_none()
            || identity_node(&self.leaf).is_none()
            || identity_node(&self.collector).is_none()
            || self.collector_spki.as_deref().is_some_and(|spki| {
                spki.len() != 64 || !spki.bytes().all(|b| b.is_ascii_hexdigit())
            })
            || self.remaining_ms == 0
            || self.remaining_ms > 5000
            || serde_json::to_vec(self)
                .map_err(|_| Failure::Invalid)?
                .len()
                > if self.read == Kind::Texts {
                    MAX_TEXT_CONTROL
                } else {
                    MAX_CONTROL
                }
        {
            return Err(Failure::Invalid);
        }
        self.read.labels(&self.query)?;
        Ok(())
    }
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Busy,
    Unsupported,
    Unreachable,
    Denied,
    CaptureDisabled,
    Invalid,
    StaleCursor,
}
impl Failure {
    fn text(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Unsupported => "unsupported",
            Self::Unreachable => "unreachable",
            Self::Denied => "denied",
            Self::CaptureDisabled => "capture_disabled",
            Self::Invalid => "invalid",
            Self::StaleCursor => "stale_cursor",
        }
    }
    fn parse(s: &str) -> Result<Self, Self> {
        match s {
            "busy" => Ok(Self::Busy),
            "unsupported" => Ok(Self::Unsupported),
            "unreachable" => Ok(Self::Unreachable),
            "denied" => Ok(Self::Denied),
            "capture_disabled" => Ok(Self::CaptureDisabled),
            "invalid" => Ok(Self::Invalid),
            "stale_cursor" => Ok(Self::StaleCursor),
            _ => Err(Self::Invalid),
        }
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Busy => StatusCode::TOO_MANY_REQUESTS,
            Self::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Self::Unreachable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Denied | Self::CaptureDisabled => StatusCode::FORBIDDEN,
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::StaleCursor => StatusCode::CONFLICT,
        };
        let mut response =
            (status, axum::Json(serde_json::json!({"error":self.text()}))).into_response();
        if self == Self::CaptureDisabled {
            response.headers_mut().insert(
                crate::message_body::CAPTURE_DISABLED_HEADER,
                axum::http::HeaderValue::from_static("disabled"),
            );
        }
        if self == Self::Busy {
            response
                .headers_mut()
                .insert("retry-after", axum::http::HeaderValue::from_static("2"));
        }
        response
    }
}

fn certificate_identity(cert: &[u8]) -> Result<String, Failure> {
    let uris = crate::fed::extract_uri_sans(cert).map_err(|_| Failure::Denied)?;
    match uris.as_slice() {
        [] => Ok(format!(
            "sha256:{}",
            crate::fed::spki_sha256_from_der(cert).map_err(|_| Failure::Denied)?
        )),
        [uri] if identity_node(uri).is_some() => Ok(uri.clone()),
        _ => Err(Failure::Denied),
    }
}
fn own_identity(fs: &FedState) -> Result<String, Failure> {
    certificate_identity(fs.cert_chain().first().ok_or(Failure::Denied)?.as_ref())
}
fn certificate_matches(cert: &[u8], identity: &str) -> bool {
    if let Some(pin) = identity.strip_prefix("sha256:") {
        crate::fed::spki_sha256_from_der(cert).is_ok_and(|actual| actual == pin)
    } else {
        certificate_identity(cert).is_ok_and(|actual| actual == identity)
    }
}
fn own_matches(fs: &FedState, identity: &str) -> bool {
    fs.cert_chain()
        .first()
        .is_some_and(|cert| certificate_matches(cert.as_ref(), identity))
}
fn unsupported_leaf(fs: &FedState, identity: &str) -> bool {
    identity.starts_with("sha256:")
        && fs.cert_chain().first().is_some_and(|cert| {
            crate::fed::extract_uri_sans(cert.as_ref()).map_or(true, |uris| !uris.is_empty())
        })
}
fn peer_identity(peer: &AuthenticatedPeer) -> String {
    peer.uri
        .clone()
        .unwrap_or_else(|| format!("sha256:{}", crate::fed::normalize_pin(&peer.pin)))
}
fn config_identity(config: &PeerConfig, identity: &str) -> bool {
    match identity.strip_prefix("sha256:") {
        Some(pin) => config
            .pin
            .as_ref()
            .is_some_and(|v| crate::fed::normalize_pin(v) == pin),
        None => config
            .identities
            .as_ref()
            .is_some_and(|ids| ids.as_slice() == [identity]),
    }
}
fn config_for_identity(peers: &PeersMap, identity: &str) -> Option<PeerConfig> {
    let node = identity_node(identity)?;
    let config = peers.get_peer_config(&node)?;
    config_identity(&config, identity).then_some(config)
}
fn grant(config: &PeerConfig, labels: bool, transcript: bool) -> Result<(), Failure> {
    if !config.allow.iter().any(|v| v == "observe")
        || (labels && !config.observe_labels)
        || (transcript && !config.observe_transcript)
    {
        Err(Failure::Denied)
    } else {
        Ok(())
    }
}
fn leaf_route(peers: &PeersMap, route: &Route) -> Result<(), Failure> {
    let config = &peers.reverse_observe;
    if !config.leaf_enabled || !config.routes.contains(route) {
        Err(Failure::Denied)
    } else {
        Ok(())
    }
}

#[derive(Clone)]
struct Binding {
    control: Control,
    collector: Arc<AuthenticatedPeer>,
    peers: Arc<PeersMap>,
    expected_leaf: String,
    deadline: Instant,
}
struct Waiter {
    binding: Binding,
    dispatched: bool,
    answering: bool,
    tx: oneshot::Sender<Result<Vec<u8>, Failure>>,
    reservations: Option<Arc<OwnedSemaphorePermit>>,
}
impl std::ops::Deref for Waiter {
    type Target = Binding;
    fn deref(&self) -> &Binding {
        &self.binding
    }
}
#[derive(Default)]
struct Queue {
    waiting: HashMap<String, Waiter>,
    pairs: HashSet<(String, String)>,
    turn: HashMap<String, usize>,
}
struct RelayState {
    fed: Arc<FedState>,
    queue: Mutex<Queue>,
    slots: Arc<Semaphore>,
    #[cfg(any(test, feature = "test-hooks"))]
    slot_capacity: usize,
    refusals: Arc<Semaphore>,
    posts: Arc<Semaphore>,
    harness_epoch: Mutex<Option<(Arc<PeersMap>, [u8; 16])>>,
    #[cfg(any(test, feature = "test-hooks"))]
    controls: Arc<test_hooks::Controls>,
}
fn shared(fs: &Arc<FedState>) -> Arc<RelayState> {
    static STATES: OnceLock<Mutex<HashMap<usize, Weak<RelayState>>>> = OnceLock::new();
    let mut states = STATES.get_or_init(Mutex::default).lock().unwrap();
    states.retain(|_, v| v.strong_count() > 0);
    let key = Arc::as_ptr(fs) as usize;
    if let Some(state) = states.get(&key).and_then(Weak::upgrade) {
        return state;
    }
    let slots = Arc::new(Semaphore::new(MAX_WAITERS));
    #[cfg(any(test, feature = "test-hooks"))]
    let slot_capacity = slots.available_permits();
    let state = Arc::new(RelayState {
        fed: fs.clone(),
        queue: Mutex::default(),
        slots,
        #[cfg(any(test, feature = "test-hooks"))]
        slot_capacity,
        refusals: Arc::new(Semaphore::new(MAX_WAITERS)),
        posts: Arc::new(Semaphore::new(1)),
        harness_epoch: Mutex::new(None),
        #[cfg(any(test, feature = "test-hooks"))]
        controls: test_hooks::controls(fs),
    });
    states.insert(key, Arc::downgrade(&state));
    state
}
impl RelayState {
    fn now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(any(test, feature = "test-hooks"))]
        let now = now
            + Duration::from_millis(
                self.controls
                    .clock_offset_ms
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
        now
    }
    fn bind_harness_scope(
        &self,
        peers: &Arc<PeersMap>,
        query: &mut crate::harness_transcript::Query,
    ) -> Result<(), Failure> {
        use sha2::{Digest, Sha256};
        let mut epoch = self
            .harness_epoch
            .lock()
            .map_err(|_| Failure::Unreachable)?;
        if !epoch
            .as_ref()
            .is_some_and(|(previous, _)| Arc::ptr_eq(previous, peers))
        {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| Failure::Unreachable)?;
            *epoch = Some((peers.clone(), nonce));
        }
        let (_, nonce) = epoch.as_ref().ok_or(Failure::Unreachable)?;
        let mut hash = Sha256::new();
        hash.update(nonce);
        hash.update(query.scope.as_bytes());
        query.scope = hex::encode(&hash.finalize()[..16]);
        Ok(())
    }

    fn authorize(&self, waiter: &Binding) -> Result<(PeerConfig, Transport), Failure> {
        let peers = self.fed.current_peers();
        if !Arc::ptr_eq(&peers, &waiter.peers) {
            return Err(Failure::Denied);
        }
        let c = &waiter.control;
        if !peers.reverse_observe.hub_enabled {
            return Err(Failure::Denied);
        }
        if !own_matches(&self.fed, &c.hub) || peer_identity(&waiter.collector) != c.collector {
            return Err(Failure::Denied);
        }
        let config = peers
            .get_peer_config(&waiter.collector.name)
            .ok_or(Failure::Denied)?;
        if !config_identity(&config, &c.collector) {
            return Err(Failure::Denied);
        }
        grant(
            &config,
            c.read.labels(&c.query)?,
            c.read.requires_transcript(),
        )?;
        if c.read == Kind::ExecutorList && !config.allow.iter().any(|v| v == "executor_observe") {
            return Err(Failure::Denied);
        }
        if c.read == Kind::HarnessTranscript {
            let scope = Scope::new(
                &identity_node(&c.leaf).ok_or(Failure::Invalid)?,
                &c.collector,
                config.targets.as_deref(),
                false,
            )
            .map_err(|_| Failure::Invalid)?;
            if !scope.allows(&harness_query(&c.query)?.session) {
                return Err(Failure::Denied);
            }
        }
        crate::fed::check_peer_source(&config, &waiter.collector.remote_ip)
            .map_err(|_| Failure::Denied)?;
        let leaf = config_for_identity(&peers, &c.leaf).ok_or(Failure::Denied)?;
        if leaf.name != waiter.expected_leaf {
            return Err(Failure::Denied);
        }
        if c.read == Kind::ExecutorList && leaf.leaf {
            return Err(Failure::Unsupported);
        }
        let transport = if leaf.leaf {
            Transport::Queue
        } else {
            Transport::Push
        };
        Ok((config, transport))
    }
}

pub(crate) fn router(fs: Arc<FedState>) -> Router {
    Router::new()
        .route(
            "/fed/v2/observe/relay/{leaf}/{kind}",
            get(relay).post(relay),
        )
        .route("/fed/v2/observe/texts/relay/{leaf}", post(relay_texts))
        .route("/fed/v2/observe/relay/answer/{id}", post(answer))
        .route("/fed/v2/observe/relay/push", post(push))
        .route("/fed/v2/observe/relay/push-texts", post(push_texts))
        .with_state(shared(&fs))
}
async fn push(State(state): State<Arc<RelayState>>, request: Request) -> Response {
    match push_inner(state, request, false).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn push_texts(State(state): State<Arc<RelayState>>, request: Request) -> Response {
    match push_inner(state, request, true).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn push_inner(
    state: Arc<RelayState>,
    request: Request,
    texts: bool,
) -> Result<Response, Failure> {
    if request.uri().query().is_some() {
        return Err(Failure::Invalid);
    }
    let peer = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or(Failure::Denied)?;
    let tls = request
        .extensions()
        .get::<crate::observe_fed::TlsAdmission>()
        .ok_or(Failure::Denied)?;
    let peers = state.fed.current_peers();
    if !Arc::ptr_eq(&peers, &tls.peers) || tls.config.name != peer.name {
        return Err(Failure::Denied);
    }
    let witness =
        PollWitness::from_authenticated_peer(&peer, &tls.config).map_err(|_| Failure::Denied)?;
    let maximum = if texts {
        MAX_TEXT_PUSH_BODY
    } else {
        MAX_PUSH_BODY
    };
    let body = axum::body::to_bytes(request.into_body(), maximum)
        .await
        .map_err(|_| Failure::Invalid)?;
    let push: PushRequest = serde_json::from_slice(&body).map_err(|_| Failure::Invalid)?;
    let mut control = push.control;
    if texts != (control.read == Kind::Texts) {
        return Err(Failure::Invalid);
    }
    if let Some(spki) = push.collector_spki {
        if let Some(existing) = &control.collector_spki {
            if !existing.eq_ignore_ascii_case(&spki) {
                return Err(Failure::Denied);
            }
        }
        control.collector_spki = Some(spki);
    }
    control.validate()?;
    if (control.read == Kind::ExecutorList) != push.executor.is_some() {
        return Err(Failure::Invalid);
    }
    let admission = leaf_admit(
        &state.fed,
        peers,
        &peer.name,
        witness,
        &control,
        push.hub_targets,
    )?;
    let slot = reserve_leaf_read(
        &state.fed,
        &control,
        &crate::observe_fed::read_slots(&state.fed),
    )?;
    let deadline = Instant::now() + Duration::from_millis(control.remaining_ms.min(5000));
    let result = if let Some(executor) = push.executor {
        leaf_executor_list(
            state.fed.clone(),
            Arc::new(admission),
            &control,
            executor,
            Arc::new(slot),
            deadline,
        )
        .await?
    } else {
        tokio::time::timeout_at(
            deadline,
            leaf_read(
                state.fed.clone(),
                Arc::new(admission),
                &control,
                Arc::new(slot),
            ),
        )
        .await
        .map_err(|_| Failure::Unreachable)??
    };
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(axum::body::Body::from(result))
        .map_err(|_| Failure::Invalid)
}

async fn leaf_executor_list(
    fs: Arc<FedState>,
    admission: Arc<LeafAdmission>,
    control: &Control,
    executor: serde_json::Value,
    slot: Arc<OwnedSemaphorePermit>,
    deadline: Instant,
) -> Result<Vec<u8>, Failure> {
    if !crate::executor_forward::is_configured(&fs.db) {
        return Err(Failure::Unsupported);
    }
    let exec_bytes = serde_json::to_vec(&executor).map_err(|_| Failure::Invalid)?;
    let decoded = crate::executor_forward::decode(&exec_bytes).map_err(|_| Failure::Invalid)?;
    if decoded.verb != "list" {
        return Err(Failure::Invalid);
    }
    let scope = Scope::intersect_targets(
        &fs.node_name,
        &admission.config.name,
        admission.config.targets.as_deref(),
        admission.hub_targets.as_deref(),
        false,
    )
    .map_err(|_| Failure::Invalid)?;
    let mut forward_config = admission.config.clone();
    forward_config.targets = scope.targets_vec();
    let reason = format!("via:{}", control.hub);
    let fs_recheck = fs.clone();
    let admission_recheck = admission.clone();
    let control_recheck = control.clone();
    #[cfg(any(test, feature = "test-hooks"))]
    test_hooks::controls(&fs)
        .before_executor_forward
        .pause()
        .await;
    let outcome = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        crate::executor_forward::forward_with_reason(
            &fs.db,
            &admission.config.name,
            &forward_config,
            &decoded,
            deadline.into_std(),
            Some(&reason),
            || {
                Instant::now() < deadline
                    && leaf_current(&fs_recheck, &admission_recheck, &control_recheck).is_ok()
            },
        )
    })
    .await
    .map_err(|_| Failure::Unreachable)?;
    serde_json::to_vec(&outcome.body()).map_err(|_| Failure::Invalid)
}

async fn push_dispatch(
    state: &Arc<RelayState>,
    binding: &Binding,
    collector_config: &PeerConfig,
    executor: Option<serde_json::Value>,
    deadline: Instant,
) -> Result<Vec<u8>, Failure> {
    use http_body_util::BodyExt;
    let mut control = binding.control.clone();
    let remaining_ms = deadline
        .checked_duration_since(state.now())
        .unwrap_or_default()
        .as_millis()
        .min(5000) as u64;
    if remaining_ms == 0 {
        #[cfg(any(test, feature = "test-hooks"))]
        state.controls.record_deadline_expiry();
        return Err(Failure::Unreachable);
    }
    control.remaining_ms = remaining_ms;
    let push = PushRequest {
        control,
        hub_targets: collector_config.targets.clone(),
        collector_spki: binding.control.collector_spki.clone(),
        executor,
    };
    let req_body = serde_json::to_vec(&push).map_err(|_| Failure::Invalid)?;
    let texts = binding.control.read == Kind::Texts;
    let maximum = if texts {
        MAX_TEXT_PUSH_BODY
    } else {
        MAX_PUSH_BODY
    };
    if req_body.len() > maximum {
        return Err(Failure::Invalid);
    }
    let target_entry = binding
        .peers
        .get(&binding.expected_leaf)
        .ok_or(Failure::Denied)?;
    tokio::time::timeout_at(deadline, async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls,
            authority,
        } = crate::discovery::dial::resolve_dial(&state.fed, target_entry)
            .await
            .and_then(|dial| dial.into_direct())
            .map_err(|_| Failure::Unreachable)?;
        let remote_ip = tls
            .get_ref()
            .0
            .peer_addr()
            .map_err(|_| Failure::Unreachable)?
            .ip();
        let cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(Failure::Denied)?;
        if !certificate_matches(cert.as_ref(), &binding.control.leaf) {
            return Err(Failure::Denied);
        }
        crate::fed::check_peer_source(target_entry, &remote_ip).map_err(|_| Failure::Denied)?;
        let (sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|_| Failure::Unreachable)?;
        let mut sender = authority.sender(sender);
        let connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        struct Abort(tokio::task::JoinHandle<()>);
        impl Drop for Abort {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _connection = Abort(connection);
        let route = if texts {
            "/fed/v2/observe/relay/push-texts"
        } else {
            "/fed/v2/observe/relay/push"
        };
        let request = hyper::Request::post(route)
            .header("host", &target_entry.name)
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(req_body)))
            .map_err(|_| Failure::Invalid)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Failure::Unreachable)?;
        let status = response.status();
        let max_bytes = match binding.control.read {
            Kind::HarnessTranscript => crate::transcript::WIRE_PAGE_BYTES,
            Kind::ExecutorList => crate::executor_forward::MAX_REPLY_BYTES + 1024,
            _ => MAX_BYTES,
        };
        if response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .is_some_and(|n| n > max_bytes)
        {
            return Err(Failure::Invalid);
        }
        let capture_disabled = binding.control.read == Kind::Message
            && response
                .headers()
                .get(crate::message_body::CAPTURE_DISABLED_HEADER)
                .is_some_and(|value| value == "disabled");
        let mut body_stream = response.into_body();
        let mut resp_body = Vec::new();
        while let Some(frame) = body_stream.frame().await {
            let frame = frame.map_err(|_| Failure::Unreachable)?;
            if let Ok(chunk) = frame.into_data() {
                if chunk.len() > max_bytes - resp_body.len() {
                    return Err(Failure::Invalid);
                }
                resp_body.extend_from_slice(&chunk);
            }
        }
        match status {
            StatusCode::OK => Ok(resp_body),
            StatusCode::FORBIDDEN if capture_disabled => Err(Failure::CaptureDisabled),
            StatusCode::FORBIDDEN => Err(Failure::Denied),
            StatusCode::TOO_MANY_REQUESTS => Err(Failure::Busy),
            StatusCode::CONFLICT => Err(Failure::StaleCursor),
            StatusCode::BAD_REQUEST => Err(Failure::Invalid),
            StatusCode::SERVICE_UNAVAILABLE => Err(Failure::Unreachable),
            StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_IMPLEMENTED => Err(Failure::Unsupported),
            _ => Err(Failure::Unreachable),
        }
    })
    .await
    .map_err(|_| {
        #[cfg(any(test, feature = "test-hooks"))]
        state.controls.record_deadline_expiry();
        Failure::Unreachable
    })?
}

struct Forget {
    state: Arc<RelayState>,
    id: String,
    pair: (String, String),
}
impl Drop for Forget {
    fn drop(&mut self) {
        let mut queue = self.state.queue.lock().unwrap();
        queue.waiting.remove(&self.id);
        queue.pairs.remove(&self.pair);
        #[cfg(any(test, feature = "test-hooks"))]
        self.state
            .controls
            .waiter_cleanup_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

async fn relay(
    State(state): State<Arc<RelayState>>,
    Path((leaf, kind)): Path<(String, String)>,
    request: Request,
) -> Response {
    let kind = match Kind::parse(&kind) {
        Ok(Kind::Texts) | Err(_) => return Failure::Invalid.into_response(),
        Ok(kind) => kind,
    };
    match relay_inner(state, leaf, kind, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}
async fn relay_texts(
    State(state): State<Arc<RelayState>>,
    Path(leaf): Path<String>,
    request: Request,
) -> Response {
    match relay_inner(state, leaf, Kind::Texts, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn relay_inner(
    state: Arc<RelayState>,
    leaf: String,
    kind: Kind,
    request: Request,
) -> Result<Response, Failure> {
    let deadline = state.now() + BUDGET;
    let posted = request.method() == axum::http::Method::POST;
    let expects_post = matches!(
        kind,
        Kind::HarnessTranscript | Kind::ExecutorList | Kind::Texts
    );
    if posted != expects_post || (posted && request.uri().query().is_some()) {
        return Err(Failure::Invalid);
    }
    if !posted {
        no_body(&request)?;
    }
    let collector = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or(Failure::Denied)?;
    let tls = request
        .extensions()
        .get::<crate::observe_fed::TlsAdmission>()
        .ok_or(Failure::Denied)?;
    let peers = state.fed.current_peers();
    if !Arc::ptr_eq(&peers, &tls.peers) || tls.config.name != collector.name {
        return Err(Failure::Denied);
    }
    let collector_identity = peer_identity(&collector);
    let route = peers
        .reverse_observe
        .routes
        .iter()
        .find(|r| {
            own_matches(&state.fed, &r.hub)
                && r.collector == collector_identity
                && identity_node(&r.leaf).as_deref() == Some(&leaf)
        })
        .ok_or(Failure::Denied)?
        .clone();
    let leaf_config = config_for_identity(&peers, &route.leaf).ok_or(Failure::Denied)?;
    let (query, executor) = if posted {
        if kind == Kind::ExecutorList {
            grant(&tls.config, false, false)?;
            if !tls.config.allow.iter().any(|v| v == "executor_observe") {
                return Err(Failure::Denied);
            }
            let body = tokio::time::timeout_at(
                deadline,
                axum::body::to_bytes(request.into_body(), 8 * 1024),
            )
            .await
            .map_err(|_| Failure::Unreachable)?
            .map_err(|_| Failure::Invalid)?;
            let decoded = crate::executor_forward::decode(&body).map_err(|_| Failure::Invalid)?;
            if decoded.verb != "list" {
                return Err(Failure::Invalid);
            }
            let val: serde_json::Value =
                serde_json::from_slice(&body).map_err(|_| Failure::Invalid)?;
            (String::new(), Some(val))
        } else if kind == Kind::Texts {
            grant(&tls.config, false, true)?;
            let body = tokio::time::timeout_at(
                deadline,
                axum::body::to_bytes(request.into_body(), crate::observe_texts::REQUEST_BYTES),
            )
            .await
            .map_err(|_| Failure::Unreachable)?
            .map_err(|_| Failure::Invalid)?;
            let raw = std::str::from_utf8(&body).map_err(|_| Failure::Invalid)?;
            let input = texts_query(raw)?;
            (
                serde_json::to_string(&input).map_err(|_| Failure::Invalid)?,
                None,
            )
        } else {
            grant(&tls.config, false, true)?;
            let body = tokio::time::timeout_at(
                deadline,
                axum::body::to_bytes(
                    request.into_body(),
                    crate::harness_transcript::REQUEST_BYTES,
                ),
            )
            .await
            .map_err(|_| Failure::Unreachable)?
            .map_err(|_| Failure::Invalid)?;
            let input = std::str::from_utf8(&body).map_err(|_| Failure::Invalid)?;
            let mut query = harness_query(input)?;
            state.bind_harness_scope(&peers, &mut query)?;
            (
                serde_json::to_string(&query).map_err(|_| Failure::Invalid)?,
                None,
            )
        }
    } else {
        (request.uri().query().unwrap_or_default().to_owned(), None)
    };
    let collector_spki = Some(crate::fed::normalize_pin(&collector.pin))
        .filter(|pin| pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()));
    let control = Control {
        id: ulid::Ulid::new().to_string(),
        hub: route.hub,
        leaf: route.leaf,
        collector: collector_identity,
        collector_spki,
        read: kind,
        query,
        remaining_ms: 5000,
    };
    control.validate()?;
    let (tx, rx) = oneshot::channel();
    let binding = Binding {
        control: control.clone(),
        collector,
        peers,
        expected_leaf: leaf_config.name.clone(),
        deadline,
    };
    let waiter = Waiter {
        binding: binding.clone(),
        dispatched: false,
        answering: false,
        tx,
        reservations: None,
    };
    let (_, _transport) = state.authorize(&waiter)?;
    consume_read_budget(&state.fed, &control, &waiter.collector.name)?;
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.before_admission.pause().await;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure::Busy)?;
    let reservations = Arc::new(slot);
    let mut waiter = waiter;
    waiter.reservations = Some(reservations.clone());
    let (config, rx_or_push) = {
        let mut queue = state.queue.lock().unwrap();
        if queue
            .pairs
            .contains(&(control.leaf.clone(), control.collector.clone()))
        {
            return Err(Failure::Busy);
        }
        let (rechecked_config, rechecked_transport) = state.authorize(&waiter)?;
        queue
            .pairs
            .insert((control.leaf.clone(), control.collector.clone()));
        if rechecked_transport == Transport::Queue {
            queue.waiting.insert(control.id.clone(), waiter);
            (rechecked_config, Some(rx))
        } else {
            (rechecked_config, None)
        }
    };
    let forget = Forget {
        state: state.clone(),
        id: control.id.clone(),
        pair: (control.leaf.clone(), control.collector.clone()),
    };
    let body = if let Some(rx) = rx_or_push {
        let _ = state.fed.notify_tx.send(leaf_config.name);
        tokio::time::timeout_at(deadline, rx)
            .await
            .map_err(|_| Failure::Unreachable)?
            .map_err(|_| Failure::Unreachable)??
    } else {
        push_dispatch(&state, &binding, &config, executor, deadline).await?
    };
    #[cfg(any(test, feature = "test-hooks"))]
    state.controls.before_forward.pause().await;
    {
        if state.now() >= deadline {
            #[cfg(any(test, feature = "test-hooks"))]
            state.controls.record_deadline_expiry();
            return Err(Failure::Unreachable);
        }
        let (config, transport) = state.authorize(&binding)?;
        validate_dto(&body, &control, &config, transport)?;
    }
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(axum::body::Body::new(HeldBody {
            bytes: Some(body.into()),
            _reservations: reservations,
            _forget: forget,
        }))
        .map_err(|_| Failure::Invalid)
}
struct HeldBody {
    bytes: Option<bytes::Bytes>,
    _reservations: Arc<OwnedSemaphorePermit>,
    _forget: Forget,
}
impl hyper::body::Body for HeldBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.bytes.take().map(|b| Ok(hyper::body::Frame::data(b))))
    }
    fn is_end_stream(&self) -> bool {
        self.bytes.is_none()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.bytes.as_ref().map_or(0, |b| b.len()) as u64)
    }
}
fn no_body(request: &Request) -> Result<(), Failure> {
    if request.headers().contains_key("transfer-encoding")
        || request
            .headers()
            .get("content-length")
            .is_some_and(|v| v.to_str().ok() != Some("0"))
    {
        Err(Failure::Invalid)
    } else {
        Ok(())
    }
}

pub(crate) fn control_turn(fs: &Arc<FedState>, peer: &str) -> usize {
    let state = shared(fs);
    let mut queue = state.queue.lock().unwrap();
    let turn = queue.turn.entry(peer.into()).or_default();
    let next = *turn;
    *turn = (*turn + 1) % 3;
    next
}
pub(crate) async fn before_dispatch(fs: &Arc<FedState>) {
    #[cfg(any(test, feature = "test-hooks"))]
    shared(fs).controls.before_dispatch.pause().await;
    #[cfg(not(any(test, feature = "test-hooks")))]
    let _ = fs;
}
pub(crate) fn next_for(
    fs: &Arc<FedState>,
    peer: &AuthenticatedPeer,
    current_poll: bool,
) -> Option<FedInboxItem> {
    let state = shared(fs);
    let mut queue = state.queue.lock().unwrap();
    let mut ids = queue.waiting.keys().cloned().collect::<Vec<_>>();
    ids.sort();
    for id in ids {
        let w = queue.waiting.get_mut(&id)?;
        if w.expected_leaf != peer.name || w.dispatched {
            continue;
        }
        let valid = state
            .authorize(w)
            .and_then(|(_, transport)| {
                if transport == Transport::Queue {
                    Ok(())
                } else {
                    Err(Failure::Denied)
                }
            })
            .and_then(|()| {
                if state.now() < w.deadline {
                    Ok(())
                } else {
                    Err(Failure::Unreachable)
                }
            });
        if let Err(error) = valid {
            let w = queue.waiting.remove(&id)?;
            let _ = w.tx.send(Err(error));
            continue;
        }
        if !current_poll || w.control.leaf != peer_identity(peer) {
            continue;
        }
        if w.control.leaf.starts_with("sha256:") && peer.certificate_has_uri {
            let w = queue.waiting.remove(&id)?;
            let _ = w.tx.send(Err(Failure::Unsupported));
            continue;
        }
        w.dispatched = true;
        let mut control = w.control.clone();
        control.remaining_ms = (w.deadline - state.now()).as_millis().min(5000) as u64;
        return Some(FedInboxItem::Observe { request: control });
    }
    None
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Failure> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or(Failure::Invalid)
}
async fn answer(
    State(state): State<Arc<RelayState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    match answer_inner(state, id, request).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => error.into_response(),
    }
}
async fn answer_inner(state: Arc<RelayState>, id: String, request: Request) -> Result<(), Failure> {
    if !valid_id(&id) || request.uri().query().is_some() {
        return Err(Failure::Invalid);
    }
    let peer = request
        .extensions()
        .get::<Arc<AuthenticatedPeer>>()
        .cloned()
        .ok_or(Failure::Denied)?;
    let tls = request
        .extensions()
        .get::<crate::observe_fed::TlsAdmission>()
        .ok_or(Failure::Denied)?;
    if !Arc::ptr_eq(&tls.peers, &state.fed.current_peers()) || tls.config.name != peer.name {
        return Err(Failure::Denied);
    }
    if request
        .headers()
        .iter()
        .map(|(n, v)| n.as_str().len() + v.len())
        .sum::<usize>()
        > MAX_HEADERS
    {
        return Err(Failure::Invalid);
    }
    let kind = Kind::parse(header(request.headers(), "xmsg-observe-kind")?)?;
    let status = header(request.headers(), "xmsg-observe-status")?;
    let status = if status == "ok" {
        Ok(())
    } else {
        Err(Failure::parse(status)?)
    };
    let max_bytes = if kind == Kind::HarnessTranscript {
        crate::transcript::WIRE_PAGE_BYTES
    } else {
        MAX_BYTES
    };
    let invalid_length = request.headers().get("content-length").is_some_and(|v| {
        v.to_str()
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .is_none_or(|n| n > max_bytes)
    });
    let (deadline, _reservations) = {
        let mut queue = state.queue.lock().unwrap();
        let w = queue.waiting.get_mut(&id).ok_or(Failure::Invalid)?;
        if !w.dispatched
            || w.answering
            || w.expected_leaf != peer.name
            || w.control.leaf != peer_identity(&peer)
            || w.control.read != kind
            || state.now() >= w.deadline
        {
            return Err(Failure::Invalid);
        }
        let (_, transport) = state.authorize(w)?;
        if transport != Transport::Queue {
            return Err(Failure::Denied);
        }
        w.answering = true;
        (w.deadline, w.reservations.clone())
    };
    let body = if invalid_length {
        Err(Failure::Invalid)
    } else {
        tokio::time::timeout_at(
            deadline,
            read_answer_body(request.into_body(), &state, &peer, max_bytes),
        )
        .await
        .map_err(|_| Failure::Unreachable)
        .and_then(|result| result)
    };
    #[cfg(any(test, feature = "test-hooks"))]
    if body.is_err() {
        let delay_ms = state
            .controls
            .before_deadline_release_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }
    let mut queue = state.queue.lock().unwrap();
    let w = queue.waiting.remove(&id).ok_or(Failure::Invalid)?;
    let result = (|| {
        if state.now() >= w.deadline {
            return Err(Failure::Invalid);
        }
        let body = body?;
        let (config, transport) = state.authorize(&w)?;
        if transport != Transport::Queue {
            return Err(Failure::Denied);
        }
        match status {
            Ok(()) => {
                validate_dto(&body, &w.control, &config, transport)?;
                Ok(body)
            }
            Err(e) => {
                if !body.is_empty() {
                    return Err(Failure::Invalid);
                }
                Err(e)
            }
        }
    })();
    let result = state
        .fed
        .current_peers()
        .get_authenticated_peer_config(&peer)
        .map_err(|_| Failure::Denied)
        .and(result);
    let accepted = match &result {
        Ok(_) => Ok(()),
        Err(e) => Err(*e),
    };
    let _ = w.tx.send(result);
    accepted
}
async fn read_answer_body(
    mut body: axum::body::Body,
    state: &RelayState,
    peer: &AuthenticatedPeer,
    max_bytes: usize,
) -> Result<Vec<u8>, Failure> {
    use http_body_util::BodyExt;
    #[cfg(not(any(test, feature = "test-hooks")))]
    let _ = state;
    #[cfg(any(test, feature = "test-hooks"))]
    state
        .controls
        .answer_read_attempts
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut bytes = Vec::with_capacity(max_bytes);
    while let Some(frame) = body.frame().await {
        state
            .fed
            .current_peers()
            .get_authenticated_peer_config(peer)
            .map_err(|_| Failure::Denied)?;
        let chunk = frame
            .map_err(|_| Failure::Invalid)?
            .into_data()
            .map_err(|_| Failure::Invalid)?;
        if chunk.len() > max_bytes - bytes.len() {
            return Err(Failure::Invalid);
        }
        bytes.extend_from_slice(&chunk);
        #[cfg(any(test, feature = "test-hooks"))]
        state
            .controls
            .max_buffered_answer
            .fetch_max(bytes.len(), std::sync::atomic::Ordering::Relaxed);
        #[cfg(any(test, feature = "test-hooks"))]
        state.controls.after_answer_chunk.pause().await;
    }
    Ok(bytes)
}
fn validate_dto(
    body: &[u8],
    control: &Control,
    config: &PeerConfig,
    transport: Transport,
) -> Result<(), Failure> {
    let max_bytes = match control.read {
        Kind::ExecutorList => crate::executor_forward::MAX_REPLY_BYTES + 1024,
        _ => MAX_BYTES,
    };
    if body.len() > max_bytes {
        return Err(Failure::Invalid);
    }
    let node = identity_node(&control.leaf).ok_or(Failure::Invalid)?;
    let scope = Scope::new(
        &node,
        &control.collector,
        config.targets.as_deref(),
        config.observe_labels,
    )
    .map_err(|_| Failure::Invalid)?;
    match control.read {
        Kind::History => {
            let uri: axum::http::Uri = format!("/observe?{}", control.query)
                .parse()
                .map_err(|_| Failure::Invalid)?;
            let axum::extract::Query(query) =
                axum::extract::Query::<crate::observe_export::HistoryQuery>::try_from_uri(&uri)
                    .map_err(|_| Failure::Invalid)?;
            let page: crate::observe_export::HistoryExport =
                serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
            page.validate(&node, &query).map_err(|_| Failure::Invalid)?;
            if scope.has_targets()
                && page.events.iter().any(|event| {
                    !event.from.as_deref().is_some_and(|id| scope.allows(id))
                        || !event.to.as_deref().is_some_and(|id| scope.allows(id))
                })
            {
                return Err(Failure::Denied);
            }
        }
        Kind::Texts => {
            let requested = texts_query(&control.query)?;
            let result: crate::observe_texts::TextsResponse =
                serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
            if result.node != node
                || result.v != requested.v
                || result.items.len() != requested.items.len()
                || !result
                    .items
                    .iter()
                    .zip(&requested.items)
                    .all(|(item, query)| item.answers(query))
            {
                return Err(Failure::Invalid);
            }
            if scope.has_targets()
                && result.items.iter().any(|item| {
                    let invalid_endpoints = match item.endpoints.as_ref() {
                        Some((from, to)) => !scope.allows(from) || !scope.allows(to),
                        None => item.body.is_some() || item.reply.is_some(),
                    };
                    invalid_endpoints
                        || item
                            .reply
                            .as_ref()
                            .is_some_and(|reply| !scope.allows(&reply.replier_session_id))
                })
            {
                return Err(Failure::Denied);
            }
        }
        Kind::Events => {
            let page = crate::observe_collector_decode::decode_page(body)
                .map_err(|_| Failure::Invalid)?
                .page;
            if page.node != node || page.v != 2 {
                return Err(Failure::Invalid);
            }
            for e in &page.events {
                if e.kind == crate::observe_export::EventKind::ActivityChanged {
                    if e.to.is_some() {
                        return Err(Failure::Invalid);
                    }
                    let Some(from) = e.from.as_deref() else {
                        return Err(Failure::Invalid);
                    };
                    let Some(canon) = crate::observe_export::valid_activity_endpoint(from, &node)
                    else {
                        return Err(Failure::Invalid);
                    };
                    if canon != from {
                        return Err(Failure::Invalid);
                    }
                    let Some(ref act) = e.activity else {
                        return Err(Failure::Invalid);
                    };
                    if !act.is_valid() {
                        return Err(Failure::Invalid);
                    }
                    if !scope.allows(&canon) {
                        return Err(Failure::Denied);
                    }
                } else if e.from.as_deref().is_some_and(|id| !scope.allows(id))
                    || e.to.as_deref().is_some_and(|id| !scope.allows(id))
                {
                    return Err(Failure::Denied);
                }
            }
        }
        Kind::Snapshot => {
            let page: ExportSnapshot =
                serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
            if page.node != node || page.v != 2 || page.endpoints.len() > 200 {
                return Err(Failure::Invalid);
            }
            if page.endpoints.iter().any(|endpoint| {
                endpoint
                    .context
                    .as_ref()
                    .is_some_and(|context| !context.is_valid())
                    || endpoint
                        .activity
                        .as_ref()
                        .is_some_and(|act| !act.is_valid())
            }) {
                return Err(Failure::Invalid);
            }
            if page.endpoints.iter().any(|e| {
                !scope.allows(&e.id)
                    || e.label.is_some() && !control.read.labels(&control.query).unwrap_or(false)
            }) {
                return Err(Failure::Denied);
            }
        }
        Kind::HarnessTranscript => {
            if !config.observe_transcript {
                return Err(Failure::Denied);
            }
            let query = harness_query(&control.query)?;
            if query.audience == crate::observe_export::Audience::Public && !config.observe_public {
                return Err(Failure::Denied);
            }
            if !scope.allows(&query.session) {
                return Err(Failure::Denied);
            }
            crate::transcript::decode_wire_page(body).map_err(|_| Failure::Invalid)?;
        }
        Kind::Reply => {
            if !config.observe_transcript {
                return Err(Failure::Denied);
            }
            let uri: axum::http::Uri = format!("/?{}", control.query)
                .parse()
                .map_err(|_| Failure::Invalid)?;
            let axum::extract::Query(query) =
                axum::extract::Query::<crate::observe_export::ReplyQuery>::try_from_uri(&uri)
                    .map_err(|_| Failure::Invalid)?;
            if query.audience == crate::observe_export::Audience::Public {
                let forbid_targets = transport == Transport::Queue && scope.has_targets();
                if !config.observe_public || forbid_targets {
                    return Err(Failure::Denied);
                }
                let resp: crate::observe_export::PublicRepliesResponse =
                    serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
                if resp.node != node
                    || resp.v != 2
                    || resp.replies.len() > crate::observe_export::MAX_REPLIES_PER_RESPONSE
                    || resp
                        .replies
                        .iter()
                        .any(|r| r.text.len() > crate::observe_export::MAX_REPLY_TEXT_BYTES)
                {
                    return Err(Failure::Invalid);
                }
            } else {
                let resp: crate::observe_export::ExportRepliesResponse =
                    serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
                if resp.node != node
                    || resp.v != 2
                    || resp.replies.len() > crate::observe_export::MAX_REPLIES_PER_RESPONSE
                    || resp
                        .replies
                        .iter()
                        .any(|r| r.text.len() > crate::observe_export::MAX_REPLY_TEXT_BYTES)
                {
                    return Err(Failure::Invalid);
                }
                if scope.has_targets()
                    && !resp
                        .endpoints
                        .as_ref()
                        .is_some_and(|(from, to)| scope.allows(from) && scope.allows(to))
                {
                    return Err(Failure::Denied);
                }
                if resp
                    .replies
                    .iter()
                    .any(|r| !scope.allows(&r.replier_session_id))
                {
                    return Err(Failure::Denied);
                }
            }
        }
        Kind::Message => {
            if !config.observe_transcript {
                return Err(Failure::Denied);
            }
            let query = message_query(&control.query)?;
            if !query.audience.is_owner() {
                if !config.observe_public {
                    return Err(Failure::Denied);
                }
                let resp: crate::message_body::PublicMessageBodyResponse =
                    serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
                if !resp.valid_for(&node, &query.message_id) {
                    return Err(Failure::Invalid);
                }
                if scope.has_targets()
                    && (!scope.allows(&resp.endpoints.0) || !scope.allows(&resp.endpoints.1))
                {
                    return Err(Failure::Denied);
                }
                return Ok(());
            }
            let resp: crate::message_body::ExportMessageBodyResponse =
                serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
            if resp.node != node
                || resp.v != 2
                || resp
                    .body
                    .as_ref()
                    .is_some_and(|b| b.text.len() > crate::message_body::MAX_MESSAGE_BODY_BYTES)
            {
                return Err(Failure::Invalid);
            }
            if scope.has_targets()
                && resp.body.is_some()
                && !resp
                    .endpoints
                    .as_ref()
                    .is_some_and(|(from, to)| scope.allows(from) && scope.allows(to))
            {
                return Err(Failure::Denied);
            }
        }
        Kind::ExecutorList => {
            crate::executor_forward::validate_outcome_body(body).map_err(|_| Failure::Invalid)?;
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
pub mod test_hooks {
    use super::*;
    #[derive(Default)]
    pub struct Controls {
        pub before_outbound_send: crate::observe_fed::test_hooks::Gate,
        pub after_outbound_headers: crate::observe_fed::test_hooks::Gate,
        pub list_answer_successes: std::sync::atomic::AtomicUsize,
        pub before_admission: crate::observe_fed::test_hooks::Gate,
        pub before_dispatch: crate::observe_fed::test_hooks::Gate,
        pub before_forward: crate::observe_fed::test_hooks::Gate,
        pub before_executor_forward: crate::observe_fed::test_hooks::Gate,
        pub before_post: crate::observe_fed::test_hooks::Gate,
        pub before_send: crate::observe_fed::test_hooks::Gate,
        pub after_answer_chunk: crate::observe_fed::test_hooks::Gate,
        pub waiter_cleanup_attempts: std::sync::atomic::AtomicUsize,
        pub deadline_expiries: std::sync::atomic::AtomicUsize,
        pub clock_offset_ms: std::sync::atomic::AtomicU64,
        pub before_deadline_release_ms: std::sync::atomic::AtomicU64,
        pub max_buffered_answer: std::sync::atomic::AtomicUsize,
        pub max_buffered_control: std::sync::atomic::AtomicUsize,
        pub answer_read_attempts: std::sync::atomic::AtomicUsize,
        pub control_read_attempts: std::sync::atomic::AtomicUsize,
        pub post_waiters: std::sync::atomic::AtomicUsize,
        pub post_entries: std::sync::atomic::AtomicUsize,
        pub post_active: std::sync::atomic::AtomicUsize,
        pub post_peak: std::sync::atomic::AtomicUsize,
        pub refusal_active: std::sync::atomic::AtomicUsize,
        pub refusal_peak: std::sync::atomic::AtomicUsize,
        pub refusal_spawned: std::sync::atomic::AtomicUsize,
        pub controls_received: std::sync::atomic::AtomicUsize,
        pub received_control: Mutex<Option<Control>>,
        pub listeners: std::sync::atomic::AtomicUsize,
        pub control_polls: std::sync::atomic::AtomicUsize,
        pub custody_polls: std::sync::atomic::AtomicUsize,
        pub acks: std::sync::atomic::AtomicUsize,
        pub delivery_posts: std::sync::atomic::AtomicUsize,
    }
    impl Controls {
        pub(super) fn record_deadline_expiry(&self) {
            self.deadline_expiries
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    type Registry = HashMap<usize, (Weak<FedState>, Weak<Controls>)>;
    static CONTROLS: OnceLock<Mutex<Registry>> = OnceLock::new();
    pub fn controls_for_borrowed(fs: &FedState) -> Option<Arc<Controls>> {
        CONTROLS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap()
            .get(&(fs as *const FedState as usize))
            .and_then(|(_, c)| c.upgrade())
    }
    pub fn controls(fs: &Arc<FedState>) -> Arc<Controls> {
        let mut all = CONTROLS.get_or_init(Mutex::default).lock().unwrap();
        all.retain(|_, (f, c)| f.strong_count() > 0 && c.strong_count() > 0);
        let key = Arc::as_ptr(fs) as usize;
        if let Some(c) = all.get(&key).and_then(|(_, c)| c.upgrade()) {
            return c;
        }
        let c = Arc::new(Controls::default());
        all.insert(key, (Arc::downgrade(fs), Arc::downgrade(&c)));
        c
    }
    pub struct Worker {
        _worker: crate::fed::ControlWorker,
    }
    impl Worker {
        pub async fn stop(self) {
            self._worker.stop_for_test().await;
        }
    }
    pub fn start_worker(fs: Arc<FedState>, peer: String) -> Worker {
        Worker {
            _worker: crate::fed::spawn_control_worker(fs, peer),
        }
    }
    pub fn occupy_reads(fs: &Arc<FedState>, count: usize) -> Vec<OwnedSemaphorePermit> {
        let slots = crate::observe_fed::read_slots(fs);
        (0..count)
            .map(|_| slots.clone().try_acquire_owned().unwrap())
            .collect()
    }
    pub(crate) enum TaskCounter {
        PostWaiting,
        PostActive,
        Refusal,
    }
    pub(crate) struct TaskCount(Arc<Controls>, TaskCounter);
    impl TaskCount {
        pub(crate) fn new(controls: Arc<Controls>, kind: TaskCounter) -> Self {
            use std::sync::atomic::Ordering::Relaxed;
            match kind {
                TaskCounter::PostWaiting => {
                    controls.post_waiters.fetch_add(1, Relaxed);
                    controls.post_entries.fetch_add(1, Relaxed);
                }
                TaskCounter::PostActive => {
                    let n = controls.post_active.fetch_add(1, Relaxed) + 1;
                    controls.post_peak.fetch_max(n, Relaxed);
                }
                TaskCounter::Refusal => {
                    let n = controls.refusal_active.fetch_add(1, Relaxed) + 1;
                    controls.refusal_peak.fetch_max(n, Relaxed);
                    controls.refusal_spawned.fetch_add(1, Relaxed);
                }
            }
            Self(controls, kind)
        }
    }
    impl Drop for TaskCount {
        fn drop(&mut self) {
            use std::sync::atomic::Ordering::Relaxed;
            match self.1 {
                TaskCounter::PostWaiting => {
                    self.0.post_waiters.fetch_sub(1, Relaxed);
                }
                TaskCounter::PostActive => {
                    self.0.post_active.fetch_sub(1, Relaxed);
                }
                TaskCounter::Refusal => {
                    self.0.refusal_active.fetch_sub(1, Relaxed);
                }
            }
        }
    }
    pub async fn poll(
        fs: &Arc<FedState>,
        peer: &str,
        advertise: bool,
    ) -> Result<Option<FedInboxItem>, AppError> {
        crate::fed::get_federated_inbox_witnessed(
            fs,
            &fs.current_peers(),
            peer,
            0,
            Some(true),
            advertise,
        )
        .await
        .map(|(item, _)| item)
    }
    pub fn record_request(fs: &Arc<FedState>, method: &str, route: &str, query: Option<&str>) {
        use std::sync::atomic::Ordering::Relaxed;
        let c = controls(fs);
        if method == "GET" && route == "/fed/v2/inbox" {
            if query.is_some_and(|q| q.split('&').any(|p| p == "control=true")) {
                c.control_polls.fetch_add(1, Relaxed);
            } else {
                c.custody_polls.fetch_add(1, Relaxed);
            }
        }
        if method == "POST" && route.starts_with("/fed/v2/inbox/") && route.ends_with("/ack") {
            c.acks.fetch_add(1, Relaxed);
        }
        if method == "POST" && matches!(route, "/fed/v2/messages" | "/fed/v2/replies") {
            c.delivery_posts.fetch_add(1, Relaxed);
        }
    }
    pub fn pending(fs: &Arc<FedState>) -> usize {
        shared(fs).queue.lock().unwrap().waiting.len()
    }
    pub fn reservations(fs: &Arc<FedState>) -> (usize, usize) {
        let state = shared(fs);
        let held = state.slot_capacity - state.slots.available_permits();
        (held, held * PER_WAITER_BYTES)
    }
    pub fn validate_control(control: &super::Control) -> bool {
        control.validate().is_ok()
    }
    pub fn validate_public_reply_dto_with_targets(
        body: &[u8],
        query: &str,
        observe_public: bool,
        targets: Option<Vec<String>>,
    ) -> Result<(), &'static str> {
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: "spiffe://test/host/hub/user/owner".to_owned(),
            leaf: "spiffe://test/ns/leaves/sa/leaf".to_owned(),
            collector: "spiffe://test/ns/observers/sa/collector".to_owned(),
            collector_spki: None,
            read: super::Kind::Reply,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: "collector".to_owned(),
            address: String::new(),
            pin: Some("pin".to_owned()),
            ca: None,
            identities: None,
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets,
            dial: None,
        };
        super::validate_dto(body, &control, &config, super::Transport::Queue).map_err(|f| f.text())
    }
    pub async fn leaf_read_public_reply(
        fs: Arc<FedState>,
        hub_name: &str,
        hub_uri: &str,
        collector: &str,
        query: &str,
        observe_public: bool,
    ) -> Result<Vec<u8>, &'static str> {
        let peers = fs.current_peers();
        let leaf = super::own_identity(&fs).map_err(|f| f.text())?;
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: hub_uri.to_owned(),
            leaf: leaf.clone(),
            collector: collector.to_owned(),
            collector_spki: None,
            read: super::Kind::Reply,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: collector.to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf.clone()]),
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        };
        let witness = PollWitness::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            Some(&fs.cert_der),
            &config,
        )
        .map_err(|_| "denied")?;
        let admission = Arc::new(LeafAdmission {
            peers,
            config,
            hub: hub_name.to_owned(),
            witness,
            hub_targets: None,
        });
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let slot = Arc::new(sem.acquire_owned().await.unwrap());
        super::leaf_read(fs, admission, &control, slot)
            .await
            .map_err(|f| f.text())
    }

    pub async fn leaf_read_public_harness(
        fs: Arc<FedState>,
        hub_name: &str,
        hub_uri: &str,
        collector: &str,
        query: &str,
        observe_public: bool,
    ) -> Result<Vec<u8>, &'static str> {
        let peers = fs.current_peers();
        let leaf = super::own_identity(&fs).map_err(|f| f.text())?;
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: hub_uri.to_owned(),
            leaf: leaf.clone(),
            collector: collector.to_owned(),
            collector_spki: None,
            read: super::Kind::HarnessTranscript,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: collector.to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf]),
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        };
        let witness = PollWitness::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            Some(&fs.cert_der),
            &config,
        )
        .map_err(|_| "denied")?;
        let admission = Arc::new(LeafAdmission {
            peers,
            config,
            hub: hub_name.to_owned(),
            witness,
            hub_targets: None,
        });
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let slot = Arc::new(sem.acquire_owned().await.unwrap());
        super::leaf_read(fs, admission, &control, slot)
            .await
            .map_err(|f| f.text())
    }
    pub fn validate_public_harness_dto(
        body: &[u8],
        query: &str,
        observe_public: bool,
    ) -> Result<(), &'static str> {
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: "spiffe://test/host/hub/user/owner".to_owned(),
            leaf: "spiffe://test/ns/leaves/sa/leaf".to_owned(),
            collector: "spiffe://test/ns/observers/sa/collector".to_owned(),
            collector_spki: None,
            read: super::Kind::HarnessTranscript,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: "collector".to_owned(),
            address: String::new(),
            pin: Some("pin".to_owned()),
            ca: None,
            identities: None,
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        };
        super::validate_dto(body, &control, &config, super::Transport::Queue).map_err(|f| f.text())
    }

    pub fn validate_public_reply_dto(
        body: &[u8],
        query: &str,
        observe_public: bool,
    ) -> Result<(), &'static str> {
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: "spiffe://test/host/hub/user/owner".to_owned(),
            leaf: "spiffe://test/ns/leaves/sa/leaf".to_owned(),
            collector: "spiffe://test/ns/observers/sa/collector".to_owned(),
            collector_spki: None,
            read: super::Kind::Reply,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: "collector".to_owned(),
            address: String::new(),
            pin: Some("pin".to_owned()),
            ca: None,
            identities: None,
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        };
        super::validate_dto(body, &control, &config, super::Transport::Queue).map_err(|f| f.text())
    }
    pub async fn leaf_read_message(
        fs: Arc<FedState>,
        hub_name: &str,
        hub_uri: &str,
        collector: &str,
        query: &str,
        observe_public: bool,
    ) -> Result<Vec<u8>, &'static str> {
        let peers = fs.current_peers();
        let leaf = super::own_identity(&fs).map_err(|f| f.text())?;
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: hub_uri.to_owned(),
            leaf: leaf.clone(),
            collector: collector.to_owned(),
            collector_spki: None,
            read: super::Kind::Message,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: collector.to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf.clone()]),
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        };
        let witness = PollWitness::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            Some(&fs.cert_der),
            &config,
        )
        .map_err(|_| "denied")?;
        let admission = Arc::new(LeafAdmission {
            peers,
            config,
            hub: hub_name.to_owned(),
            witness,
            hub_targets: None,
        });
        let slot = Arc::new(
            super::reserve_leaf_read(&fs, &control, &crate::observe_fed::read_slots(&fs))
                .map_err(|e| e.text())?,
        );
        super::leaf_read(fs, admission, &control, slot)
            .await
            .map_err(|f| f.text())
    }

    pub fn validate_message_dto(
        body: &[u8],
        query: &str,
        observe_public: bool,
        targets: Option<Vec<String>>,
    ) -> Result<(), &'static str> {
        let control = super::Control {
            id: "ctrl-1".to_owned(),
            hub: "spiffe://test/host/hub/user/owner".to_owned(),
            leaf: "spiffe://test/ns/leaves/sa/leaf".to_owned(),
            collector: "spiffe://test/ns/observers/sa/collector".to_owned(),
            collector_spki: None,
            read: super::Kind::Message,
            query: query.to_owned(),
            remaining_ms: 1000,
        };
        let config = PeerConfig {
            name: "collector".to_owned(),
            address: String::new(),
            pin: Some("pin".to_owned()),
            ca: None,
            identities: None,
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets,
            dial: None,
        };
        super::validate_dto(body, &control, &config, super::Transport::Queue).map_err(|f| f.text())
    }
    pub fn message_body_fixture_node() -> String {
        super::identity_node("spiffe://test/ns/leaves/sa/leaf").unwrap()
    }
    fn control_admission(
        fs: &Arc<FedState>,
        hub: &str,
        cert: &[u8],
        ip: std::net::IpAddr,
        control: &Control,
    ) -> Result<LeafAdmission, Failure> {
        let peers = fs.current_peers();
        let peer = peers.get(hub).ok_or(Failure::Denied)?;
        let witness = PollWitness::new(ip, Some(cert), peer).map_err(|_| Failure::Denied)?;
        leaf_admit(fs, peers, hub, witness, control, None)
    }
    pub fn admit_control(
        fs: &Arc<FedState>,
        hub: &str,
        cert: &[u8],
        ip: std::net::IpAddr,
        control: &Control,
    ) -> u16 {
        match control_admission(fs, hub, cert, ip, control) {
            Ok(_) => 200,
            Err(error) => error.into_response().status().as_u16(),
        }
    }
    pub async fn project_control(
        fs: &Arc<FedState>,
        hub: &str,
        cert: &[u8],
        ip: std::net::IpAddr,
        control: &Control,
    ) -> Result<Vec<u8>, u16> {
        let admission = control_admission(fs, hub, cert, ip, control)
            .map_err(|error| error.into_response().status().as_u16())?;
        let reservation = if control_is_public_read(control) {
            crate::observe_fed::public_read_slots(fs)
                .try_acquire_for(fs)
                .ok_or(())
        } else {
            crate::observe_fed::read_slots(fs)
                .try_acquire_owned()
                .map_err(|_| ())
        };
        crate::observe_fed::test_hooks::controls(fs).read_decision(reservation.is_ok());
        let slot = reservation.map_err(|_| 429_u16)?;
        leaf_read(fs.clone(), Arc::new(admission), control, Arc::new(slot))
            .await
            .map_err(|error| error.into_response().status().as_u16())
    }
    pub async fn deliver_control(
        fs: &Arc<FedState>,
        hub: &str,
        cert: &[u8],
        ip: std::net::IpAddr,
        control: Control,
    ) {
        let peers = fs.current_peers();
        let peer = peers.get(hub).unwrap();
        let witness = PollWitness::new(ip, Some(cert), peer).unwrap();
        spawn_answer(
            fs,
            hub,
            peers,
            witness,
            control,
            &crate::observe_fed::read_slots(fs),
        )
        .await;
    }
}

pub(crate) struct PollWitness {
    ip: std::net::IpAddr,
    identity: String,
    authority: crate::fed::LeafAuthority,
}
impl PollWitness {
    pub(crate) fn from_authenticated_peer(
        peer: &AuthenticatedPeer,
        config: &PeerConfig,
    ) -> Result<Self, AppError> {
        let identity = if let Some(pin) = &config.pin {
            let expected = format!("sha256:{}", crate::fed::normalize_pin(pin));
            let presented = format!("sha256:{}", crate::fed::normalize_pin(&peer.pin));
            if presented != expected {
                return Err(AppError::Denied("observation transport denied".into()));
            }
            presented
        } else {
            peer.uri
                .clone()
                .ok_or_else(|| AppError::Denied("observation transport denied".into()))?
        };
        Ok(Self {
            ip: peer.remote_ip,
            identity,
            authority: peer.leaf_authority.clone(),
        })
    }
    pub(crate) fn new(
        ip: std::net::IpAddr,
        cert: Option<&[u8]>,
        config: &PeerConfig,
    ) -> Result<Self, AppError> {
        let cert = cert.ok_or_else(|| AppError::Denied("observation transport denied".into()))?;
        let identity = if let Some(pin) = &config.pin {
            let identity = format!("sha256:{}", crate::fed::normalize_pin(pin));
            if !certificate_matches(cert, &identity) {
                return Err(AppError::Denied("observation transport denied".into()));
            }
            identity
        } else {
            certificate_identity(cert)
                .map_err(|_| AppError::Denied("observation transport denied".into()))?
        };
        let cert_der = rustls::pki_types::CertificateDer::from(cert.to_vec());
        let mode = if config.ca.is_some() {
            crate::fed::AdmissionMode::Ca
        } else {
            crate::fed::AdmissionMode::Pin
        };
        let authority = crate::fed::LeafAuthority::from_certificate(&cert_der, mode)
            .map_err(|_| AppError::Denied("observation transport denied".into()))?;
        Ok(Self {
            ip,
            identity,
            authority,
        })
    }
}
impl Control {
    pub(crate) fn wire_valid(&self) -> bool {
        self.validate().is_ok()
    }
}
struct LeafAdmission {
    peers: Arc<PeersMap>,
    config: PeerConfig,
    hub: String,
    witness: PollWitness,
    hub_targets: Option<Vec<String>>,
}
fn check_leaf_collector_and_transport(
    fs: &Arc<FedState>,
    peers: &PeersMap,
    control: &Control,
    config: &PeerConfig,
    witness: &PollWitness,
) -> Result<(), Failure> {
    witness
        .authority
        .check(peers)
        .map_err(|_| Failure::Denied)?;
    let normalized_hex = |pin: &str| -> Option<String> {
        let norm = crate::fed::normalize_pin(pin);
        (norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit())).then_some(norm)
    };
    let local_pin = config.pin.as_deref().and_then(normalized_hex);
    let control_pin = control.collector_spki.as_deref().and_then(normalized_hex);
    if let (Some(local), Some(remote)) = (&local_pin, &control_pin) {
        if local != remote {
            return Err(Failure::Denied);
        }
    }
    let effective_pin = local_pin.or(control_pin);
    if peers.deny.rejects(
        effective_pin.as_deref().unwrap_or(""),
        std::slice::from_ref(&control.collector),
    ) {
        return Err(Failure::Denied);
    }
    let mut auth_config = config.clone();
    if auth_config.pin.is_none() {
        auth_config.pin = effective_pin;
    }
    fs.authorize_peer_config_op(
        peers,
        &config.name,
        &auth_config,
        crate::pairing::auth::Operation::Observe,
        &crate::pairing::auth::Resource::default(),
    )
    .map_err(|_| Failure::Denied)?;
    Ok(())
}

fn leaf_admit(
    fs: &Arc<FedState>,
    peers: Arc<PeersMap>,
    hub: &str,
    witness: PollWitness,
    control: &Control,
    hub_targets: Option<Vec<String>>,
) -> Result<LeafAdmission, Failure> {
    control.validate()?;
    if unsupported_leaf(fs, &control.leaf) {
        return Err(Failure::Unsupported);
    }
    if !Arc::ptr_eq(&peers, &fs.current_peers())
        || witness.identity != control.hub
        || own_identity(fs)? != control.leaf
    {
        return Err(Failure::Denied);
    }
    let transport = peers.get_peer_config(hub).ok_or(Failure::Denied)?;
    if !config_identity(&transport, &witness.identity) {
        return Err(Failure::Denied);
    }
    crate::fed::check_peer_source(&transport, &witness.ip).map_err(|_| Failure::Denied)?;
    leaf_route(
        &peers,
        &Route {
            hub: control.hub.clone(),
            leaf: control.leaf.clone(),
            collector: control.collector.clone(),
        },
    )?;
    let config = config_for_identity(&peers, &control.collector).ok_or(Failure::Denied)?;
    grant(&config, false, control.read.requires_transcript())?;
    if config.from.is_some() {
        return Err(Failure::Denied);
    }
    check_leaf_collector_and_transport(fs, &peers, control, &config, &witness)?;
    consume_read_budget(fs, control, &config.name)?;
    Ok(LeafAdmission {
        peers,
        config,
        hub: hub.into(),
        witness,
        hub_targets,
    })
}
fn leaf_current(
    fs: &Arc<FedState>,
    admission: &LeafAdmission,
    control: &Control,
) -> Result<(), Failure> {
    if !Arc::ptr_eq(&admission.peers, &fs.current_peers()) || own_identity(fs)? != control.leaf {
        return Err(Failure::Denied);
    }
    let peers = fs.current_peers();
    leaf_route(
        &peers,
        &Route {
            hub: control.hub.clone(),
            leaf: control.leaf.clone(),
            collector: control.collector.clone(),
        },
    )?;
    let transport = peers
        .get_peer_config(&admission.hub)
        .ok_or(Failure::Denied)?;
    if !config_identity(&transport, &admission.witness.identity) {
        return Err(Failure::Denied);
    }
    crate::fed::check_peer_source(&transport, &admission.witness.ip)
        .map_err(|_| Failure::Denied)?;
    let config = config_for_identity(&peers, &control.collector).ok_or(Failure::Denied)?;
    grant(&config, false, control.read.requires_transcript())?;
    if config.from.is_some() {
        return Err(Failure::Denied);
    }
    check_leaf_collector_and_transport(fs, &peers, control, &config, &admission.witness)?;
    Ok(())
}

fn message_query(query: &str) -> Result<crate::message_body::MessageQuery, Failure> {
    let uri = format!("/?{query}")
        .parse::<axum::http::Uri>()
        .map_err(|_| Failure::Invalid)?;
    let axum::extract::Query(query) =
        axum::extract::Query::<crate::message_body::MessageQuery>::try_from_uri(&uri)
            .map_err(|_| Failure::Invalid)?;
    query.validate().map_err(|_| Failure::Invalid)?;
    Ok(query)
}

fn reserve_leaf_read(
    fs: &Arc<FedState>,
    control: &Control,
    slots: &Arc<Semaphore>,
) -> Result<OwnedSemaphorePermit, Failure> {
    let reservation = if control_is_public_read(control) {
        crate::observe_fed::public_read_slots(fs).try_acquire_for(fs)
    } else {
        slots.clone().try_acquire_owned().ok()
    };
    #[cfg(any(test, feature = "test-hooks"))]
    crate::observe_fed::test_hooks::controls(fs).read_decision(reservation.is_some());
    reservation.ok_or(Failure::Busy)
}

fn consume_read_budget(fs: &FedState, control: &Control, peer: &str) -> Result<(), Failure> {
    use crate::observe_fed::{consume_rate, ReadBudget};
    let budget = if control.read.requires_transcript() {
        ReadBudget::text(control_is_public_read(control))
    } else {
        ReadBudget::Projection
    };
    consume_rate(fs, peer, budget).map_err(|_| Failure::Busy)
}

fn control_is_public_read(control: &Control) -> bool {
    match control.read {
        Kind::Reply => {
            let Ok(uri) = format!("/?{}", control.query).parse::<axum::http::Uri>() else {
                return false;
            };
            axum::extract::Query::<crate::observe_export::ReplyQuery>::try_from_uri(&uri)
                .is_ok_and(|q| q.audience == crate::observe_export::Audience::Public)
        }
        Kind::HarnessTranscript => harness_query(&control.query)
            .is_ok_and(|q| q.audience == crate::observe_export::Audience::Public),
        Kind::Message => message_query(&control.query).is_ok_and(|q| !q.audience.is_owner()),
        _ => false,
    }
}

pub(crate) async fn spawn_answer(
    fs: &Arc<FedState>,
    hub: &str,
    peers: Arc<PeersMap>,
    witness: PollWitness,
    control: Control,
    slots: &Arc<Semaphore>,
) {
    let scheduler = shared(fs);
    #[cfg(any(test, feature = "test-hooks"))]
    {
        *scheduler.controls.received_control.lock().unwrap() = Some(control.clone());
    }
    #[cfg(any(test, feature = "test-hooks"))]
    scheduler
        .controls
        .controls_received
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_millis(control.remaining_ms.min(5000));
    let admission = leaf_admit(fs, peers, hub, witness, &control, None)
        .and_then(|admission| reserve_leaf_read(fs, &control, slots).map(|slot| (admission, slot)));
    let fs = fs.clone();
    let hub = hub.to_owned();
    match admission {
        Ok((admission, slot)) => {
            tokio::spawn(async move {
                let _scheduler = scheduler;
                let admission = Arc::new(admission);
                let slot = Arc::new(slot);
                let result = tokio::time::timeout_at(
                    deadline,
                    leaf_read(fs.clone(), admission.clone(), &control, slot.clone()),
                )
                .await
                .unwrap_or(Err(Failure::Unreachable));
                let _ = tokio::time::timeout_at(
                    deadline,
                    post_answer(&fs, &hub, &control, result, Some(&admission)),
                )
                .await;
                drop(slot);
            });
        }
        Err(error) => {
            let Ok(refusal) = scheduler.refusals.clone().try_acquire_owned() else {
                return;
            };
            #[cfg(any(test, feature = "test-hooks"))]
            let refusal_count = test_hooks::TaskCount::new(
                test_hooks::controls(&fs),
                test_hooks::TaskCounter::Refusal,
            );
            tokio::spawn(async move {
                let _scheduler = scheduler;
                let _refusal = refusal;
                #[cfg(any(test, feature = "test-hooks"))]
                let _refusal_count = refusal_count;
                let _ = tokio::time::timeout_at(
                    deadline,
                    post_answer(&fs, &hub, &control, Err(error), None),
                )
                .await;
            });
        }
    }
}
fn texts_query(raw: &str) -> Result<crate::observe_texts::TextsRequest, Failure> {
    if raw.len() > crate::observe_texts::REQUEST_BYTES {
        return Err(Failure::Invalid);
    }
    let query: crate::observe_texts::TextsRequest =
        serde_json::from_str(raw).map_err(|_| Failure::Invalid)?;
    if !query.valid() {
        return Err(Failure::Invalid);
    }
    Ok(query)
}

fn harness_query(raw: &str) -> Result<crate::harness_transcript::Query, Failure> {
    let query: crate::harness_transcript::Query =
        serde_json::from_str(raw).map_err(|_| Failure::Invalid)?;
    query.validate().map_err(|_| Failure::Invalid)?;
    Ok(query)
}

async fn leaf_read(
    fs: Arc<FedState>,
    admission: Arc<LeafAdmission>,
    control: &Control,
    slot: Arc<OwnedSemaphorePermit>,
) -> Result<Vec<u8>, Failure> {
    if control.read == Kind::ExecutorList {
        return Err(Failure::Unsupported);
    }
    let labels = control.read.labels(&control.query)? && admission.config.observe_labels;
    let scope = Scope::intersect_targets(
        &fs.node_name,
        &admission.config.name,
        admission.config.targets.as_deref(),
        admission.hub_targets.as_deref(),
        labels,
    )
    .map_err(|_| Failure::Invalid)?;
    if control.read == Kind::HarnessTranscript {
        use crate::transcript::ReadError;
        let query = harness_query(&control.query)?;
        if query.audience == crate::observe_export::Audience::Public
            && !admission.config.observe_public
        {
            return Err(Failure::Denied);
        }
        if !scope.allows(&query.session) {
            return Err(Failure::Denied);
        }
        leaf_current(&fs, &admission, control)?;
        let control = control.clone();
        let deadline = std::time::Instant::now() + Duration::from_millis(control.remaining_ms);
        return tokio::task::spawn_blocking(move || {
            let _slot = slot;
            crate::harness_transcript::read_page(
                &fs,
                &admission.config.name,
                &control.hub,
                &query,
                || {
                    std::time::Instant::now() < deadline
                        && leaf_current(&fs, &admission, &control).is_ok()
                },
            )
            .map_err(|error| {
                if query.audience == crate::observe_export::Audience::Public {
                    match error {
                        ReadError::Changed | ReadError::InvalidCursor | ReadError::Unavailable => {
                            Failure::Denied
                        }
                        ReadError::Busy => Failure::Busy,
                    }
                } else {
                    match error {
                        ReadError::Changed | ReadError::InvalidCursor => Failure::StaleCursor,
                        ReadError::Busy => Failure::Busy,
                        ReadError::Unavailable => Failure::Unreachable,
                    }
                }
            })
        })
        .await
        .map_err(|_| Failure::Unreachable)?;
    }
    if control.read == Kind::Texts {
        let query = texts_query(&control.query)?;
        leaf_current(&fs, &admission, control)?;
        let deadline = std::time::Instant::now() + Duration::from_millis(control.remaining_ms);
        let route = format!("relay:{}", control.hub);
        return tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let db = fs.db.lock().map_err(|_| Failure::Unreachable)?;
            let peer = &admission.config.name;
            let items = crate::observe_fed::read_texts(
                &db,
                &scope,
                peer,
                &route,
                &query.items,
                deadline,
                MAX_BYTES,
            )
            .map_err(|_| Failure::Unreachable)?;
            serde_json::to_vec(&crate::observe_texts::TextsResponse {
                v: query.v,
                node: fs.node_name.clone(),
                items,
            })
            .map_err(|_| Failure::Invalid)
        })
        .await
        .map_err(|_| Failure::Unreachable)?;
    }
    let uri: axum::http::Uri = format!("/observe?{}", control.query)
        .parse()
        .map_err(|_| Failure::Invalid)?;
    #[cfg(any(test, feature = "test-hooks"))]
    let controls = crate::observe_fed::test_hooks::controls(&fs);
    #[cfg(any(test, feature = "test-hooks"))]
    controls.before_read.pause().await;
    leaf_current(&fs, &admission, control)?;
    let read = control.read;
    let inventory = if read == Kind::Snapshot {
        match crate::observe::for_db(&fs.db) {
            Some(observer) => Some(
                observer
                    .inventory(&fs)
                    .read()
                    .await
                    .ok_or(Failure::Unreachable)?,
            ),
            None => None,
        }
    } else {
        None
    };
    let hub_identity = control.hub.clone();
    let source = fs.clone();
    let leaf_admission = admission.clone();
    #[cfg(any(test, feature = "test-hooks"))]
    let io_controls = controls.clone();
    let body = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        #[cfg(any(test, feature = "test-hooks"))]
        let _completion = crate::observe_fed::test_hooks::Completion(io_controls.clone());
        #[cfg(any(test, feature = "test-hooks"))]
        io_controls.before_io.pause_blocking();
        match read {
            Kind::History => {
                let axum::extract::Query(query) =
                    axum::extract::Query::<crate::observe_export::HistoryQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                let observer = crate::observe::for_db(&source.db).ok_or(Failure::Unreachable)?;
                let page = crate::observe_export::history_export(
                    &observer,
                    &query,
                    &scope,
                    crate::storage::now_epoch_secs(),
                )
                .map_err(|error| match error {
                    crate::observe_export::Error::BadQuery => Failure::Invalid,
                    _ => Failure::Unreachable,
                })?;
                serde_json::to_vec(&page).map_err(|_| Failure::Invalid)
            }
            Kind::Events => {
                let axum::extract::Query(query) =
                    axum::extract::Query::<ExportQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                let journal_query = query.journal_query(&scope).map_err(|_| Failure::Invalid)?;
                let observer = crate::observe::for_db(&source.db).ok_or(Failure::Unreachable)?;
                let page = observer
                    .page(journal_query)
                    .map_err(|_| Failure::Unreachable)?;
                serde_json::to_vec(
                    &crate::observe_export::project_page(
                        page,
                        &query,
                        &scope,
                        crate::storage::now_epoch_secs(),
                    )
                    .map_err(|_| Failure::Unreachable)?,
                )
                .map_err(|_| Failure::Invalid)
            }
            Kind::Snapshot => {
                if let Some(inventory) = inventory {
                    return serde_json::to_vec(
                        &inventory
                            .project(&scope)
                            .map_err(|_| Failure::Unreachable)?,
                    )
                    .map_err(|_| Failure::Invalid);
                }
                let (records, partial) = crate::observe_snapshot::collect(&source);
                serde_json::to_vec(
                    &crate::observe_export::project_snapshot_with_activity(
                        &scope,
                        records,
                        crate::storage::now_epoch_secs(),
                        partial,
                        crate::activity::runtime_snapshot_activity(&source.db),
                    )
                    .map_err(|_| Failure::Unreachable)?,
                )
                .map_err(|_| Failure::Invalid)
            }
            Kind::HarnessTranscript | Kind::Texts => Err(Failure::Invalid),
            Kind::Reply => {
                if !leaf_admission.config.observe_transcript {
                    return Err(Failure::Denied);
                }
                let axum::extract::Query(query) =
                    axum::extract::Query::<crate::observe_export::ReplyQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                query.validate().map_err(|_| Failure::Invalid)?;
                let public_read = query.audience == crate::observe_export::Audience::Public;
                if public_read && !leaf_admission.config.observe_public {
                    return Err(Failure::Denied);
                }
                let db = source.db.lock().map_err(|_| Failure::Unreachable)?;
                let mut records = crate::storage::get_replies_after(
                    &db,
                    &query.message_id,
                    query.after.unwrap_or(0),
                )
                .map_err(|_| Failure::Unreachable)?;
                if records.is_empty() && query.after.is_none() {
                    if let Some(pushed) =
                        crate::storage::get_reply_by_pushed_id(&db, &query.message_id)
                            .map_err(|_| Failure::Unreachable)?
                    {
                        records.push(pushed);
                    }
                }
                let lookup_id = records
                    .first()
                    .map_or(query.message_id.as_str(), |r| r.message_id.as_str());
                let endpoints = crate::storage::get_message_endpoints(&db, lookup_id)
                    .map_err(|_| Failure::Unreachable)?;
                if public_read {
                    let Some(config) = crate::public_selection::stored_config(&db)
                        .map_err(|_| Failure::Unreachable)?
                    else {
                        return Err(Failure::Denied);
                    };
                    let (mut payload, held_items) = crate::observe_export::project_public_replies(
                        &db,
                        &config,
                        &scope,
                        &query.message_id,
                        endpoints.as_ref(),
                        records,
                        query.private_counterparty,
                    )
                    .ok_or(Failure::Denied)?;
                    drop(db);
                    #[cfg(any(test, feature = "test-hooks"))]
                    io_controls.before_emit.pause_blocking();
                    let db = source.db.lock().map_err(|_| Failure::Unreachable)?;
                    let Some(config) = crate::public_selection::stored_config(&db)
                        .map_err(|_| Failure::Unreachable)?
                    else {
                        return Err(Failure::Denied);
                    };
                    let held_count = held_items.len();
                    let mut released = Vec::with_capacity(held_count);
                    let mut audited_keys = Vec::new();
                    for (item, held) in held_items {
                        let item_keys = held.parties().to_vec();
                        if held
                            .release(&db, &config)
                            .map_err(|_| Failure::Unreachable)?
                        {
                            released.push(item);
                            for k in item_keys {
                                if !audited_keys.contains(&k) {
                                    audited_keys.push(k);
                                }
                            }
                        }
                    }
                    if released.is_empty() {
                        return Err(Failure::Denied);
                    }
                    if released.len() < held_count {
                        payload.has_more = false;
                    }
                    payload.replies = released;
                    let body_bytes = serde_json::to_vec(&payload).map_err(|_| Failure::Invalid)?;
                    let now = crate::storage::now_epoch_secs();
                    for k in &audited_keys {
                        crate::public_selection::record_public_read(
                            &db,
                            &leaf_admission.config.name,
                            &k.session_id,
                            &k.generation,
                            "ok",
                            body_bytes.len(),
                            now,
                        )
                        .map_err(|_| Failure::Unreachable)?;
                    }
                    tracing::info!(
                        peer = %leaf_admission.config.name,
                        message_id = %query.message_id,
                        audience = "public",
                        count = payload.replies.len(),
                        has_more = payload.has_more,
                        "observe public reply read via relay"
                    );
                    return Ok(body_bytes);
                }
                let payload = crate::observe_export::project_replies(
                    &scope,
                    &query.message_id,
                    endpoints.as_ref(),
                    records,
                );
                tracing::info!(
                    peer = %leaf_admission.config.name,
                    message_id = %query.message_id,
                    count = payload.replies.len(),
                    has_more = payload.has_more,
                    "observe transcript reply read via relay"
                );
                serde_json::to_vec(&payload).map_err(|_| Failure::Invalid)
            }
            Kind::Message => {
                if !leaf_admission.config.observe_transcript {
                    return Err(Failure::Denied);
                }
                let axum::extract::Query(query) =
                    axum::extract::Query::<crate::message_body::MessageQuery>::try_from_uri(&uri)
                        .map_err(|_| Failure::Invalid)?;
                query.validate().map_err(|_| Failure::Invalid)?;
                let db = source.db.lock().map_err(|_| Failure::Unreachable)?;
                if !query.audience.is_owner() {
                    if !leaf_admission.config.observe_public {
                        return Err(Failure::Denied);
                    }
                    let held = crate::message_body::capture_public(&db, &scope, &query.message_id)
                        .ok()
                        .flatten()
                        .ok_or(Failure::Denied)?;
                    drop(db);
                    #[cfg(any(test, feature = "test-hooks"))]
                    io_controls.before_emit.pause_blocking();
                    let db = source.db.lock().map_err(|_| Failure::Denied)?;
                    return held
                        .release(&db, &scope, &leaf_admission.config.name)
                        .ok()
                        .flatten()
                        .ok_or(Failure::Denied);
                }
                let route = format!("relay:{hub_identity}");
                let payload = crate::message_body::export(
                    &db,
                    &scope,
                    &leaf_admission.config.name,
                    &route,
                    &query.message_id,
                )
                .map_err(|e| match e {
                    crate::message_body::ReadError::Disabled => Failure::CaptureDisabled,
                    crate::message_body::ReadError::Unavailable => Failure::Unreachable,
                })?;
                tracing::info!(
                    peer = %leaf_admission.config.name,
                    message_id = %query.message_id,
                    found = payload.body.is_some(),
                    "observe message body read via relay"
                );
                serde_json::to_vec(&payload).map_err(|_| Failure::Invalid)
            }
            Kind::ExecutorList => Err(Failure::Unsupported),
        }
    })
    .await
    .map_err(|_| Failure::Unreachable)??;
    let max_bytes = match control.read {
        Kind::ExecutorList => crate::executor_forward::MAX_REPLY_BYTES + 1024,
        _ => MAX_BYTES,
    };
    if body.len() > max_bytes {
        return Err(Failure::Invalid);
    }
    #[cfg(any(test, feature = "test-hooks"))]
    controls.before_emit.pause().await;
    leaf_current(&fs, &admission, control)?;
    Ok(body)
}
#[cfg(test)]
pub(crate) async fn post_discovery_error_answer_for_test(
    fs: &Arc<FedState>,
    hub: &str,
    control: &Control,
) -> bool {
    post_answer(fs, hub, control, Err(Failure::Invalid), None)
        .await
        .is_ok()
}

async fn post_answer(
    fs: &Arc<FedState>,
    hub: &str,
    control: &Control,
    result: Result<Vec<u8>, Failure>,
    admission: Option<&LeafAdmission>,
) -> Result<(), Failure> {
    #[cfg(any(test, feature = "test-hooks"))]
    test_hooks::controls(fs).before_post.pause().await;
    let scheduler = shared(fs);
    #[cfg(any(test, feature = "test-hooks"))]
    let waiting = test_hooks::TaskCount::new(
        test_hooks::controls(fs),
        test_hooks::TaskCounter::PostWaiting,
    );
    let _post = scheduler
        .posts
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Failure::Unreachable)?;
    #[cfg(any(test, feature = "test-hooks"))]
    drop(waiting);
    #[cfg(any(test, feature = "test-hooks"))]
    let _active = test_hooks::TaskCount::new(
        test_hooks::controls(fs),
        test_hooks::TaskCounter::PostActive,
    );
    let peers = fs.current_peers();
    let peer = peers.get(hub).ok_or(Failure::Denied)?;
    if !config_identity(peer, &control.hub) {
        return Err(Failure::Denied);
    }
    let (mut body, mut status) = match result {
        Ok(body) => (body, "ok"),
        Err(e) => (Vec::new(), e.text()),
    };
    let crate::discovery::dial::PreparedDirect {
        stream: tls,
        authority,
    } = crate::discovery::dial::resolve_dial(fs, peer)
        .await
        .and_then(|dial| dial.into_direct())
        .map_err(|_| Failure::Unreachable)?;
    let remote_ip = tls
        .get_ref()
        .0
        .peer_addr()
        .map_err(|_| Failure::Unreachable)?
        .ip();
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or(Failure::Denied)?;
    if !certificate_matches(cert.as_ref(), &control.hub) {
        return Err(Failure::Denied);
    }
    let (sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(|_| Failure::Unreachable)?;
    let mut sender = authority.sender(sender);
    let connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    struct Abort(tokio::task::JoinHandle<()>);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _connection = Abort(connection);
    #[cfg(any(test, feature = "test-hooks"))]
    test_hooks::controls(fs).before_send.pause().await;
    if !Arc::ptr_eq(&peers, &fs.current_peers()) {
        let current = fs.current_peers();
        if !current
            .get(hub)
            .is_some_and(|p| config_identity(p, &control.hub))
        {
            return Err(Failure::Denied);
        }
        body.clear();
        status = "denied";
    }
    if status == "ok" {
        let current = admission
            .ok_or(Failure::Denied)
            .and_then(|a| leaf_current(fs, a, control))
            .and_then(|()| {
                crate::fed::check_peer_source(peer, &remote_ip).map_err(|_| Failure::Denied)
            });
        if current.is_err() {
            body.clear();
            status = "denied";
        } else if control.read == Kind::Message && control_is_public_read(control) {
            let Some(admission) = admission else {
                return Err(Failure::Denied);
            };
            let scope = Scope::intersect_targets(
                &fs.node_name,
                &admission.config.name,
                admission.config.targets.as_deref(),
                admission.hub_targets.as_deref(),
                false,
            )
            .map_err(|_| Failure::Denied)?;
            let query = message_query(&control.query)?;
            let source = fs.clone();
            let response =
                serde_json::from_slice::<crate::message_body::PublicMessageBodyResponse>(&body)
                    .map_err(|_| Failure::Denied)?;
            let releasable = tokio::task::spawn_blocking(move || {
                let Ok(db) = source.db.lock() else {
                    return false;
                };
                crate::message_body::capture_public(&db, &scope, &query.message_id)
                    .ok()
                    .flatten()
                    .is_some_and(|held| held.matches_response(&response))
            })
            .await
            .unwrap_or(false);
            if !releasable || leaf_current(fs, admission, control).is_err() {
                body.clear();
                status = "denied";
            }
        }
    }
    let request = hyper::Request::post(format!("/fed/v2/observe/relay/answer/{}", control.id))
        .header("host", &peer.name)
        .header("content-type", "application/json")
        .header("xmsg-observe-kind", control.read.text())
        .header("xmsg-observe-status", status)
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .map_err(|_| Failure::Invalid)?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| Failure::Unreachable)?;
    if !response.status().is_success() {
        return Err(Failure::Invalid);
    }
    Ok(())
}

pub(crate) fn keep_scheduler(fs: &Arc<FedState>) -> impl Send {
    shared(fs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate431_relay_requires_observe_transcript_on_both_hub_and_leaf() {
        let mut config = PeerConfig {
            allow: vec!["observe".into()],
            ..Default::default()
        };
        assert!(matches!(grant(&config, false, true), Err(Failure::Denied)));
        config.observe_transcript = true;
        assert!(grant(&config, false, true).is_ok());
    }
}
