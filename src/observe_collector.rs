use crate::observe_collector_auth::Verifier;
use crate::observe_collector_net::{self as net, Client, Config};
use crate::observe_collector_store::{NodePolicy, NodeStatus, Store, StoreError, UnavailableKind};
use crate::observe_collector_web::{self as web, CollectorHealth, Filter, NodeFreshness};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

const FRESH: Duration = crate::observe_snapshot::INVENTORY_FRESHNESS;

#[derive(clap::Parser, Debug)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct Args {
    #[arg(long, required = true)]
    pub config: Option<PathBuf>,
    #[arg(long, required = true)]
    pub state_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub action: Option<Action>,
    /// Web listener; non-loopback addresses require configured server TLS
    #[arg(long, default_value = "127.0.0.1:9428")]
    pub listen: SocketAddr,
    /// Optional loopback-only Mission Control gRPC reads. Port zero reports the bound address on stderr.
    #[cfg(feature = "read-grpc")]
    #[arg(long)]
    pub read_grpc_listen: Option<SocketAddr>,
}

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    Admin(crate::mission_control::admin::Args),
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid collector configuration: {0}")]
    Configuration(String),
    #[error("invalid Mission Control viewer policy: {0}")]
    ViewerPolicy(&'static str),
    #[error("invalid Mission Control grant policy: {0}")]
    GrantPolicy(String),
    #[error("collector storage unavailable")]
    Storage,
    #[error("unsupported collector SQLite engine: required {required}, found {found}")]
    UnsupportedEngine {
        required: &'static str,
        found: &'static str,
    },
    #[error("{0}")]
    CeilingExceeded(String),
    #[error("collector listener unavailable")]
    Listener,
    #[error("cannot bind collector listener {address}: {source}")]
    Bind {
        address: SocketAddr,
        source: std::io::Error,
    },
    #[error(transparent)]
    Admin(crate::mission_control::admin::AdminError),
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::UnsupportedEngine { required, found } => {
                Self::UnsupportedEngine { required, found }
            }
            e @ StoreError::CeilingExceeded { .. } => Self::CeilingExceeded(e.to_string()),
            _ => Self::Storage,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct MaintenanceState {
    last_ok: Option<tokio::time::Instant>,
    last_failed: bool,
}

struct PollerGuard(Arc<AtomicUsize>);
impl PollerGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}
impl Drop for PollerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct State {
    verifier: Option<Verifier>,
    issuer: Option<Arc<crate::mission_control::Issuer>>,
    read_hub: Option<Arc<crate::mission_control::upstream::ReadHub>>,
    #[cfg(test)]
    wire_probe: Option<Arc<crate::mission_control::stream::WireProbe>>,

    store: Arc<Store>,
    store_slots: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    nodes: Vec<String>,
    denied: Mutex<BTreeSet<String>>,
    failures: Mutex<BTreeMap<String, UnavailableKind>>,
    scopes: Mutex<BTreeMap<String, String>>,
    scope_hidden: Mutex<BTreeSet<String>>,
    success: Mutex<BTreeMap<String, (tokio::time::Instant, i64)>>,
    pollers_alive: Arc<AtomicUsize>,
    supported_sources: usize,
    maintenance: Mutex<MaintenanceState>,
    store_slot_refusals: Arc<AtomicU64>,
}

async fn store_call_counted<T: Send + 'static>(
    store: Arc<Store>,
    slots: Arc<Semaphore>,
    refusals: Option<Arc<AtomicU64>>,
    call: impl FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    let lease = slots.try_acquire_owned().map_err(|_| {
        if let Some(counter) = refusals {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        StoreError::Busy
    })?;
    tokio::task::spawn_blocking(move || {
        // Keep admission while SQLite finishes even if its caller's deadline expires.
        let _lease = lease;
        call(&store)
    })
    .await
    .map_err(|_| StoreError::Storage)?
}

/// A poller's ingest and view: it waits for the slot rather than being refused. Each poller holds
/// at most one such call, so the queue is bounded by the configured sources. A refusal here was a
/// lost poll (a fleet's pollers wake together), marked as a storage failure of the node. Failure
/// marks, maintenance and web reads keep `store_call_counted`'s refusal and in-memory overlay.
async fn store_call_queued<T: Send + 'static>(
    store: Arc<Store>,
    slots: Arc<Semaphore>,
    call: impl FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    let lease = slots
        .acquire_owned()
        .await
        .map_err(|_| StoreError::Storage)?;
    tokio::task::spawn_blocking(move || {
        let _lease = lease;
        call(&store)
    })
    .await
    .map_err(|_| StoreError::Storage)?
}

#[cfg(test)]
async fn store_call<T: Send + 'static>(
    store: Arc<Store>,
    slots: Arc<Semaphore>,
    call: impl FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    store_call_counted(store, slots, None, call).await
}

fn response(status: StatusCode, body: impl Into<Bytes>, html: bool) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert("cache-control", "no-store".parse().unwrap());
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert(
        "content-security-policy",
        web::content_security_policy().parse().unwrap(),
    );
    headers.insert(
        "content-type",
        if html {
            "text/html; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        }
        .parse()
        .unwrap(),
    );
    response
}

impl State {
    async fn prepare<B>(&self, request: Request<B>) -> Response<Full<Bytes>> {
        let header_bytes = request
            .headers()
            .iter()
            .fold(0usize, |count, (key, value)| {
                count.saturating_add(key.as_str().len() + value.as_bytes().len() + 4)
            });
        if header_bytes > 16 * 1024 {
            return response(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "request headers too large\n",
                false,
            );
        }
        if request.method() == hyper::Method::GET
            && request.uri().path() == "/health"
            && request.uri().query().is_none()
        {
            return response(StatusCode::OK, "available\n", false);
        }
        let Some(verifier) = &self.verifier else {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                "collector unavailable\n",
                false,
            );
        };
        let _owner = match verifier.authorize(request.headers()).await {
            Ok(owner) => owner,
            Err(error) => {
                return response(
                    error.status_code(),
                    "owner authentication required\n",
                    false,
                )
            }
        };
        if request.method() != hyper::Method::GET {
            return response(StatusCode::METHOD_NOT_ALLOWED, "GET required\n", false);
        }
        if request.uri().path() != "/" {
            return response(StatusCode::NOT_FOUND, "not found\n", false);
        }
        let filter = match Filter::parse(request.uri().query(), self.nodes.len()) {
            Ok(filter) => filter,
            Err(_) => return response(StatusCode::BAD_REQUEST, "invalid filter\n", false),
        };
        self.render_page(filter).await
    }

    async fn render_page(&self, filter: Filter) -> Response<Full<Bytes>> {
        let selected = filter.node.map(|index| self.nodes[index].clone());
        let result = store_call_counted(
            self.store.clone(),
            self.store_slots.clone(),
            Some(self.store_slot_refusals.clone()),
            move |store| {
                let mut summaries = store.view(None, 0)?;
                for node in &mut summaries {
                    node.latest_snapshot = None;
                }
                let detail = selected
                    .map(|node| store.view(Some(&node), filter.read_limit()))
                    .transpose()?
                    .and_then(|mut views| views.pop());
                Ok((summaries, detail))
            },
        )
        .await;
        match result {
            Ok((mut summaries, mut detail)) => {
                if let Ok(failures) = self.failures.lock() {
                    for view in summaries.iter_mut().chain(detail.iter_mut()) {
                        if let Some(kind) = failures.get(&view.node) {
                            view.failure = Some(*kind);
                            view.status = match kind {
                                UnavailableKind::Unsupported => NodeStatus::Unsupported,
                                UnavailableKind::StorageFull => NodeStatus::StorageFull,
                                _ if view.history_hidden => NodeStatus::HiddenPendingRevalidation,
                                _ => NodeStatus::Stale,
                            };
                        }
                    }
                } else {
                    return response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    );
                }

                if let Ok(denied) = self.denied.lock() {
                    for view in summaries.iter_mut().chain(detail.iter_mut()) {
                        if denied.contains(&view.node) {
                            view.history_hidden = true;
                            view.status = NodeStatus::Denied;
                            view.failure = None;
                            view.events.clear();
                            view.latest_snapshot = None;
                            view.cursor = None;
                            view.gaps.clear();
                        }
                    }
                } else {
                    return response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    );
                }
                if let Ok(hidden) = self.scope_hidden.lock() {
                    for view in summaries.iter_mut().chain(detail.iter_mut()) {
                        if hidden.contains(&view.node) {
                            view.history_hidden = true;
                            view.status = NodeStatus::HiddenPendingRevalidation;
                            view.events.clear();
                            view.latest_snapshot = None;
                            view.cursor = None;
                            view.gaps.clear();
                        }
                    }
                } else {
                    return response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    );
                }

                let now_mono = tokio::time::Instant::now();
                let mut node_freshness = BTreeMap::new();
                if let Ok(success) = self.success.lock() {
                    for view in summaries.iter_mut().chain(detail.iter_mut()) {
                        if view.history_hidden
                            && !view.has_stored_history
                            && view.failure.is_none()
                            && view.status == NodeStatus::HiddenPendingRevalidation
                            && success.get(&view.node).is_none()
                        {
                            view.status = NodeStatus::Loading;
                            view.history_hidden = false;
                        }
                        let masked = view.history_hidden
                            || matches!(
                                view.status,
                                NodeStatus::Loading
                                    | NodeStatus::Denied
                                    | NodeStatus::HiddenPendingRevalidation
                            );
                        if masked {
                            continue;
                        }
                        let last_success = if view.status == NodeStatus::RemovedRetained {
                            view.last_activity
                        } else {
                            success.get(&view.node).map(|(mono, utc)| {
                                (*utc, now_mono.saturating_duration_since(*mono).as_secs())
                            })
                        };
                        let mut entry = NodeFreshness {
                            stale_for_secs: None,
                            stale_since_start: false,
                            last_success,
                        };
                        if view.failure.is_none() && view.status == NodeStatus::Healthy {
                            match last_success {
                                None => {
                                    view.status = NodeStatus::Stale;
                                    entry.stale_since_start = true;
                                }
                                Some((_, age_secs))
                                    if Duration::from_secs(age_secs) > FRESH
                                        || success.get(&view.node).is_some_and(|(mono, _)| {
                                            now_mono.saturating_duration_since(*mono) > FRESH
                                        }) =>
                                {
                                    view.status = NodeStatus::Stale;
                                    entry.stale_for_secs = Some(age_secs);
                                }
                                Some(_) => {}
                            }
                        }
                        node_freshness.insert(view.node.clone(), entry);
                    }
                } else {
                    return response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    );
                }

                let Ok(maint) = self.maintenance.lock() else {
                    return response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    );
                };
                let health = CollectorHealth {
                    pollers_alive: self.pollers_alive.load(Ordering::SeqCst),
                    supported_sources: self.supported_sources,
                    last_maintenance_ok_secs: maint
                        .last_ok
                        .map(|t| now_mono.saturating_duration_since(t).as_secs()),
                    last_maintenance_failed: maint.last_failed,
                    store_slot_refusals: self.store_slot_refusals.load(Ordering::Relaxed),
                    evicted_inactive: self.store.evicted_inactive(),
                    nodes: node_freshness,
                };
                response(
                    StatusCode::OK,
                    web::render_with_health(&summaries, detail.as_ref(), filter, &health),
                    true,
                )
            }
            Err(_) => response(
                StatusCode::SERVICE_UNAVAILABLE,
                "collector storage unavailable\n",
                false,
            ),
        }
    }
}

fn tls_config(
    config: &Config,
    listen: SocketAddr,
) -> Result<Option<tokio_rustls::TlsAcceptor>, Error> {
    let Some(tls) = &config.web_tls else {
        if !listen.ip().is_loopback() {
            return Err(Error::Configuration(
                "web_tls: required when listen address is not loopback".into(),
            ));
        }
        return Ok(None);
    };
    let (chain, key) = net::credentials(&tls.cert, &tls.key)
        .map_err(|_| Error::Configuration("web_tls: invalid cert or key file".into()))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            chain,
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .map_err(|error| Error::Configuration(format!("web_tls: {error}")))?;
    Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))))
}

fn request_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(8))
}

fn connection_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(64))
}

async fn serve(
    listener: tokio::net::TcpListener,
    state: Arc<State>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<(), Error> {
    let slots = state
        .issuer
        .as_ref()
        .map_or_else(connection_slots, |issuer| {
            let limits = issuer.config();
            let count = limits
                .pending_handshakes_global
                .saturating_mul(2)
                .saturating_add(limits.session_limits.connections_global)
                .min(Semaphore::MAX_PERMITS);
            Arc::new(Semaphore::new(count))
        });
    serve_with_admission(listener, state, tls, slots).await
}

async fn serve_with_admission(
    listener: tokio::net::TcpListener,
    state: Arc<State>,
    tls: Option<tokio_rustls::TlsAcceptor>,
    connections: Arc<Semaphore>,
) -> Result<(), Error> {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (tcp, peer) = accepted.map_err(|_| Error::Listener)?;
                let Ok(lease) = connections.clone().try_acquire_owned() else { drop(tcp); continue };
                let pending = state.issuer.as_ref().map(|issuer| PendingAccept {
                    deadline: tokio::time::Instant::now() + Duration::from_millis(issuer.config().handshake_timeout_ms),
                    permit: state.requests.clone().try_acquire_owned().ok(),
                });
                let state = state.clone();
                let tls = tls.clone();
                tasks.spawn(async move {
                    let _lease = lease;
                    #[cfg(all(test, not(target_os = "macos")))]
                    if state.wire_probe.is_some() {
                        socket2::SockRef::from(&tcp).set_send_buffer_size(4096).unwrap();
                    }
                    let (tcp, abort) = if state.read_hub.is_some() {
                        let Ok(socket) = tcp.into_std() else { return };
                        #[cfg(all(test, target_os = "macos"))]
                        if let Some(probe) = state.wire_probe.as_ref() {
                            if let Ok(inspect) = socket.try_clone() {
                                if let Ok(mut slot) = probe.server_socket.lock() {
                                    *slot = Some(inspect);
                                }
                            }
                        }
                        let Ok(abort) = socket.try_clone() else { return };
                        let Ok(tcp) = tokio::net::TcpStream::from_std(socket) else { return };
                        (tcp, Some(abort))
                    } else {
                        (tcp, None)
                    };
                    if let Some(tls) = tls {
                        let deadline = pending.as_ref().map_or_else(
                            || tokio::time::Instant::now() + WEB_BUDGET, |pending| pending.deadline);
                        if let Ok(Ok(stream)) = tokio::time::timeout_at(deadline, tls.accept(tcp)).await {
                            serve_stream_with_socket(stream, state, Some(peer), abort, pending).await;
                        }
                    } else {
                        serve_stream_with_socket(tcp, state, Some(peer), abort, pending).await;
                    }
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

async fn serve_starting(
    listener: &tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    tasks: &mut tokio::task::JoinSet<()>,
    preview_next: bool,
) -> Result<(), Error> {
    let connections = connection_slots();
    let requests = request_slots();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (tcp, _) = accepted.map_err(|_| Error::Listener)?;
                let Ok(lease) = connections.clone().try_acquire_owned() else { continue };
                let tls = tls.clone();
                let requests = requests.clone();
                tasks.spawn(async move {
                    let _lease = lease;
                    if let Some(tls) = tls {
                        if let Ok(Ok(stream)) = tokio::time::timeout(WEB_BUDGET, tls.accept(tcp)).await {
                            serve_http(stream, requests, WEB_BUDGET, move |request| starting_response(request, preview_next)).await;
                        }
                    } else {
                        serve_http(tcp, requests, WEB_BUDGET, move |request| starting_response(request, preview_next)).await;
                    }
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

fn probe(request: &Request<Incoming>, path: &str) -> bool {
    request.method() == hyper::Method::GET
        && request.uri().path() == path
        && request.uri().query().is_none()
}

const COLLECTOR_STATE: &str = "x-xmsg-collector-state";

fn ready_response() -> Response<Full<Bytes>> {
    let mut reply = response(StatusCode::OK, Bytes::new(), false);
    reply
        .headers_mut()
        .insert(COLLECTOR_STATE, "ready".parse().unwrap());
    reply
}

async fn starting_response(
    request: Request<Incoming>,
    preview_next: bool,
) -> Response<Full<Bytes>> {
    let mut reply = if probe(&request, "/healthz") {
        response(StatusCode::OK, Bytes::new(), false)
    } else {
        let shell = probe(&request, "/")
            || (preview_next && (probe(&request, "/next/") || probe(&request, "/next")));
        let document = shell
            && request
                .headers()
                .get("sec-fetch-mode")
                .is_some_and(|v| v == "navigate")
            && matches!(
                crate::mission_control::sec_fetch_site(request.headers()),
                Some("none" | "same-origin")
            );
        let mut unavailable = if document {
            use base64::Engine;
            use sha2::{Digest, Sha256};
            // Meta refresh can navigate only the fragment without contacting the collector.
            const RETRY: &str = "setTimeout(() => location.reload(), 3000)";
            let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(RETRY));
            let mut page = response(
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Collector starting</title><p>Collector starting. This page will retry in three seconds.</p><script>{RETRY}</script></html>"#
                ),
                true,
            );
            page.headers_mut().insert(hyper::header::CONTENT_SECURITY_POLICY,
                format!("default-src 'none'; script-src 'sha256-{hash}'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'").parse().unwrap());
            page
        } else {
            response(
                StatusCode::SERVICE_UNAVAILABLE,
                "collector starting\n",
                false,
            )
        };
        if matches!(*request.method(), hyper::Method::GET | hyper::Method::HEAD) {
            unavailable
                .headers_mut()
                .insert(hyper::header::RETRY_AFTER, "3".parse().unwrap());
        }
        unavailable
    };
    reply
        .headers_mut()
        .insert(COLLECTOR_STATE, "starting".parse().unwrap());
    reply
}

const WEB_BUDGET: Duration = Duration::from_secs(5);

struct PendingAccept {
    deadline: tokio::time::Instant,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

#[cfg(test)]
async fn serve_stream<I>(stream: I, state: Arc<State>, peer: Option<SocketAddr>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_stream_with_socket(stream, state, peer, None, None).await;
}

async fn serve_stream_with_socket<I>(
    stream: I,
    state: Arc<State>,
    peer: Option<SocketAddr>,
    abort: Option<std::net::TcpStream>,
    pending: Option<PendingAccept>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let budget = state.issuer.as_ref().map_or(WEB_BUDGET, |issuer| {
        Duration::from_millis(issuer.config().handshake_timeout_ms)
    });
    let fence =
        crate::mission_control::stream::Fence::default().track_headers(state.issuer.is_some());
    #[cfg(test)]
    let fence = fence.with_probe(state.wire_probe.clone());
    let fence = Arc::new(fence);
    let connection_fence = fence.clone();
    serve_http_inner(
        connection_fence.wrap(stream),
        state.requests.clone(),
        budget,
        Some(connection_fence),
        pending,
        move |mut request| async move {
            if probe(&request, "/healthz") || probe(&request, "/readyz") {
                return ready_response().map(BodyExt::boxed_unsync);
            }
            if let Some(issuer) = &state.issuer {
                if request.method() != hyper::Method::GET
                    || request.uri().path() != "/health"
                    || request.uri().query().is_some()
                {
                    if let Some(peer) = peer {
                        request.extensions_mut().insert(peer);
                    }
                    let header_bytes =
                        request
                            .headers()
                            .iter()
                            .fold(0usize, |size, (name, value)| {
                                size.saturating_add(
                                    name.as_str().len() + value.as_bytes().len() + 4,
                                )
                            });
                    if header_bytes > issuer.config().max_handshake_header_bytes {
                        return response(
                            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                            "request headers too large\n",
                            false,
                        )
                        .map(BodyExt::boxed_unsync);
                    }
                    if crate::mission_control::command_http::is_command(request.uri().path()) {
                        return crate::mission_control::command_http::response(
                            issuer, request, fence,
                        )
                        .await
                        .map(BodyExt::boxed_unsync);
                    }
                    if let Some(hub) = &state.read_hub {
                        if crate::mission_control::stream::is_stream(request.uri().path()) {
                            return crate::mission_control::stream::response(
                                issuer,
                                hub.clone(),
                                request,
                                abort,
                                fence,
                            )
                            .await;
                        }
                        if crate::mission_control::websocket::is_session(request.uri().path()) {
                            return crate::mission_control::websocket::upgrade(
                                issuer,
                                hub.clone(),
                                request,
                                abort,
                            )
                            .await
                            .map(BodyExt::boxed_unsync);
                        }
                        if crate::mission_control::transport::is_snapshot(request.uri().path()) {
                            return crate::mission_control::transport::snapshot(
                                issuer, hub, request,
                            )
                            .await
                            .map(BodyExt::boxed_unsync);
                        }
                    }
                    return issuer
                        .handle_with_hub(request, state.read_hub.as_deref())
                        .await
                        .map(BodyExt::boxed_unsync);
                }
            }
            state.prepare(request).await.map(BodyExt::boxed_unsync)
        },
    )
    .await;
}

async fn serve_http<I, F, Fut>(stream: I, requests: Arc<Semaphore>, budget: Duration, prepare: F)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(Request<Incoming>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    serve_http_inner(
        stream,
        requests,
        budget,
        None,
        None,
        move |request| async move { prepare(request).await.map(BodyExt::boxed_unsync) },
    )
    .await;
}

async fn serve_http_inner<I, F, Fut>(
    stream: I,
    requests: Arc<Semaphore>,
    budget: Duration,
    fence: Option<Arc<crate::mission_control::stream::Fence>>,
    pending: Option<PendingAccept>,
    prepare: F,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(Request<Incoming>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Response<crate::mission_control::stream::Body>>
        + Send
        + 'static,
{
    let (admission_tx, admission_rx) = tokio::sync::oneshot::channel();
    let preparation = Mutex::new(Some((admission_tx, prepare, pending)));
    let service = hyper::service::service_fn(move |request| {
        let operation = preparation
            .lock()
            .ok()
            .and_then(|mut operation| operation.take());
        let requests = requests.clone();
        async move {
            let Some((admission, prepare, pending)) = operation else {
                return Ok::<_, Infallible>(
                    response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    )
                    .map(BodyExt::boxed_unsync),
                );
            };
            let PendingAccept {
                deadline,
                permit: lease,
            } = pending.unwrap_or_else(|| PendingAccept {
                deadline: tokio::time::Instant::now() + budget,
                permit: requests.try_acquire_owned().ok(),
            });
            let admitted = lease.is_some();
            if admission.send((deadline, lease)).is_err() {
                return Ok::<_, Infallible>(
                    response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "collector unavailable\n",
                        false,
                    )
                    .map(BodyExt::boxed_unsync),
                );
            }
            let mut response = if admitted {
                prepare(request).await
            } else if crate::mission_control::transport::is_snapshot(request.uri().path())
                || crate::mission_control::stream::is_stream(request.uri().path())
                || crate::mission_control::command_http::is_command(request.uri().path())
            {
                crate::mission_control::transport::busy().map(BodyExt::boxed_unsync)
            } else {
                response(StatusCode::SERVICE_UNAVAILABLE, "collector busy\n", false)
                    .map(BodyExt::boxed_unsync)
            };
            if response.status() != StatusCode::SWITCHING_PROTOCOLS {
                response.headers_mut().insert(
                    hyper::header::CONNECTION,
                    hyper::header::HeaderValue::from_static("close"),
                );
            }
            Ok::<_, Infallible>(response)
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .keep_alive(true)
        .max_buf_size(16 * 1024)
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5));
    let connection = builder
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .with_upgrades();
    tokio::pin!(connection);
    let admission = tokio::select! {
        _ = &mut connection => return,
        admission = admission_rx => admission,
    };
    if let Ok((deadline, lease)) = admission {
        if let Some(fence) = fence {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {}
                _ = &mut connection => {}
                _ = fence.started() => {
                    drop(lease);
                    let _ = connection.await;
                }
            }
        } else {
            let _lease = lease;
            let _ = tokio::time::timeout_at(deadline, connection).await;
        }
    }
}

fn remember_failure(state: &State, node: &str, kind: UnavailableKind) {
    if state.nodes.iter().any(|known| known == node) {
        if let Ok(mut failures) = state.failures.lock() {
            failures.insert(node.to_owned(), kind);
        }
    }
}

async fn mark_error(state: &State, node: String, error: net::Error) {
    if error == net::Error::Denied {
        if let Some(issuer) = &state.issuer {
            issuer.set_node_masked(&node, true);
        }
        if let Some(hub) = &state.read_hub {
            let _ = hub.mask_poll(&node, true, state.store.epoch_now());
        }
        if let Ok(mut denied) = state.denied.lock() {
            denied.insert(node.clone());
        }
    }
    let kind = match error {
        net::Error::Unsupported => UnavailableKind::Unsupported,
        net::Error::EndpointNotFound => UnavailableKind::EndpointNotFound,
        net::Error::Timeout => UnavailableKind::Timeout,
        net::Error::Malformed => UnavailableKind::Malformed,
        net::Error::RateLimited(_) => UnavailableKind::RateLimited,
        _ => UnavailableKind::Unreachable,
    };
    if error != net::Error::Denied {
        remember_failure(state, &node, kind);
    }
    if let Err(err) = store_call_counted(
        state.store.clone(),
        state.store_slots.clone(),
        Some(state.store_slot_refusals.clone()),
        move |store| {
            if error == net::Error::Denied {
                return store.deny(&node);
            }
            store.unavailable(&node, kind)
        },
    )
    .await
    {
        // A busy slot keeps the failure in memory (`remember_failure`); only a real error warns.
        if err != StoreError::Busy {
            tracing::warn!(error = ?err, "failed to persist collector node error");
        }
    }
}

async fn mark_storage_error(state: &State, node: String, error: StoreError) {
    let kind = if error == StoreError::Full {
        UnavailableKind::StorageFull
    } else {
        UnavailableKind::Malformed
    };
    remember_failure(state, &node, kind);
    if let Err(err) = store_call_counted(
        state.store.clone(),
        state.store_slots.clone(),
        Some(state.store_slot_refusals.clone()),
        move |store| store.unavailable(&node, kind),
    )
    .await
    {
        if err != StoreError::Busy {
            tracing::warn!(error = ?err, "failed to persist collector storage error");
        }
    }
}

fn observe_scope(state: &State, node: &str, scope: &str) {
    if scope.len() != 64 || !scope.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    if let Ok(scopes) = state.scopes.lock() {
        if scopes.get(node).is_some_and(|old| old != scope) {
            if let Some(issuer) = &state.issuer {
                issuer.set_node_masked(node, true);
            }
            if let Some(hub) = &state.read_hub {
                let _ = hub.mask_poll(node, false, state.store.epoch_now());
            }
            if let Ok(mut hidden) = state.scope_hidden.lock() {
                hidden.insert(node.to_owned());
            }
        }
    }
}

fn on_response_received(_state: &State, _node: &str) {}

fn on_page_ingested(state: &State, node: &str, scope: String, _inserted: usize) {
    accepted_scope(state, node, scope);
}

fn initial_success(_store: &Store) -> BTreeMap<String, (tokio::time::Instant, i64)> {
    BTreeMap::new()
}

fn accepted_scope(state: &State, node: &str, scope: String) {
    if state.read_hub.is_none() {
        if let Some(issuer) = &state.issuer {
            issuer.set_node_masked(node, false);
        }
    }
    if let Ok(mut failures) = state.failures.lock() {
        failures.remove(node);
    }
    if let Ok(mut scopes) = state.scopes.lock() {
        scopes.insert(node.to_owned(), scope);
    }
    if let Ok(mut hidden) = state.scope_hidden.lock() {
        hidden.remove(node);
    }
    if let Ok(mut denied) = state.denied.lock() {
        denied.remove(node);
    }
    if let Ok(mut success) = state.success.lock() {
        success.insert(
            node.to_owned(),
            (tokio::time::Instant::now(), state.store.epoch_now()),
        );
    }
}

async fn publish_poll_view(state: &State, node: &str) {
    publish_poll_view_inner(state, node, true).await;
}

async fn publish_poll_view_inner(state: &State, node: &str, may_unmask: bool) {
    let Some(hub) = &state.read_hub else {
        return;
    };
    let name = node.to_owned();
    let Ok(views) = store_call_queued(
        state.store.clone(),
        state.store_slots.clone(),
        move |store| store.view(Some(&name), 200),
    )
    .await
    else {
        return;
    };
    let observed = state
        .success
        .lock()
        .ok()
        .and_then(|success| success.get(node).copied());
    let stale = observed.is_none_or(|(time, _)| time.elapsed() > FRESH);
    let denied = state.denied.lock().map_or(true, |set| set.contains(node));
    let transitioning = state
        .scope_hidden
        .lock()
        .map_or(true, |set| set.contains(node));
    if denied || transitioning {
        return;
    }
    for view in views {
        let unmask = !view.history_hidden && view.status != NodeStatus::Denied;
        if hub
            .accept_poll(
                view,
                observed.map(|(_, at)| at),
                stale,
                state.store.epoch_now(),
            )
            .is_err()
        {
            tracing::warn!("Mission Control upstream update refused");
            continue;
        }
        if may_unmask && unmask {
            if let Some(issuer) = &state.issuer {
                issuer.set_node_masked(node, false);
                hub.wake();
            }
        }
    }
}

#[derive(Debug)]
enum EventStreamError {
    Network(net::Error),
    Storage(StoreError),
}

impl From<net::Error> for EventStreamError {
    fn from(value: net::Error) -> Self {
        Self::Network(value)
    }
}

impl From<StoreError> for EventStreamError {
    fn from(value: StoreError) -> Self {
        Self::Storage(value)
    }
}

async fn stream_cursor(
    state: &State,
    node: &str,
) -> Result<crate::observe_collector_store::Cursor, StoreError> {
    let node = node.to_owned();
    store_call_counted(
        state.store.clone(),
        state.store_slots.clone(),
        Some(state.store_slot_refusals.clone()),
        move |store| store.cursor(&node),
    )
    .await
}

async fn store_stream_snapshot(
    state: &State,
    node: &str,
    snapshot: crate::observe_export::ExportSnapshot,
) -> Result<(), StoreError> {
    let node = node.to_owned();
    store_call_counted(
        state.store.clone(),
        state.store_slots.clone(),
        Some(state.store_slot_refusals.clone()),
        move |store| store.ingest_snapshot(&node, snapshot),
    )
    .await
    .map(|_| ())
}

fn stream_scope_hidden(state: &State, node: &str) -> bool {
    state
        .denied
        .lock()
        .map_or(true, |denied| denied.contains(node))
        || state
            .scope_hidden
            .lock()
            .map_or(true, |hidden| hidden.contains(node))
}

async fn apply_event_stream(
    client: &Arc<Client>,
    state: &State,
    index: usize,
    mut cursor: crate::observe_collector_store::Cursor,
    backoff: &mut crate::backoff::Backoff,
) -> Result<(), EventStreamError> {
    let node = &client.sources[index].node;
    let mut stream = client.event_stream(index, &cursor).await?;
    let mut caught_up = false;
    let mut inventories = tokio::task::JoinSet::new();
    let cadence = client.snapshot_interval;
    let mut inventory_at = tokio::time::Instant::now() + cadence;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(inventory_at), if inventories.is_empty() && caught_up => {
                let client = client.clone();
                let scope = cursor.scope.clone();
                inventory_at = tokio::time::Instant::now() + cadence;
                inventories.spawn(async move { (scope, client.snapshot(index).await) });
            }
            Some(result) = inventories.join_next(), if !inventories.is_empty() => {
                let (requested_scope, snapshot) = result.map_err(|_| net::Error::Unavailable)?;
                match snapshot {
                    Ok(snapshot) if requested_scope == cursor.scope && !stream_scope_hidden(state, node) => {
                        if cursor.scope.as_deref() != Some(&snapshot.scope) {
                            observe_scope(state, node, &snapshot.scope);
                            return Err(net::Error::StaleCursor.into());
                        }
                        store_stream_snapshot(state, node, snapshot).await?;
                        publish_poll_view(state, node).await;
                    }
                    Err(net::Error::Denied) => return Err(net::Error::Denied.into()),
                    Err(net::Error::RateLimited(seconds)) => {
                        inventory_at = inventory_at.max(tokio::time::Instant::now() + Duration::from_secs(seconds));
                    }
                    _ => {}
                }
            }
            update = stream.next() => {
                match update? {
                    net::StreamUpdate::Heartbeat(through) => {
                        if !caught_up || through != cursor || stream_scope_hidden(state, node) {
                            return Err(net::Error::Malformed.into());
                        }
                        accepted_scope(state, node, through.scope.ok_or(net::Error::Malformed)?);
                        backoff.reset();
                        publish_poll_view(state, node).await;
                    }
                    net::StreamUpdate::Page(page, boundary) => {
                        let scope = page.page.scope.clone();
                        observe_scope(state, node, &scope);
                        if boundary {
                            if let Some(issuer) = &state.issuer {
                                issuer.set_node_masked(node, true);
                            }
                            if let Some(hub) = &state.read_hub {
                                let _ = hub.mask_poll(node, false, state.store.epoch_now());
                            }
                            if let Ok(mut hidden) = state.scope_hidden.lock() {
                                hidden.insert(node.to_owned());
                            }
                        }
                        let snapshot = if boundary || stream_scope_hidden(state, node) {
                            inventories.abort_all();
                            let snapshot = client.revalidate_snapshot(index).await?;
                            if snapshot.scope != scope {
                                return Err(net::Error::StaleCursor.into());
                            }
                            Some(snapshot)
                        } else {
                            None
                        };
                        let applied = crate::observe_collector_store::Cursor {
                            epoch: Some(page.page.epoch.clone()), scope: Some(scope.clone()),
                            next: page.page.next,
                        };
                        caught_up = !page.page.has_more;
                        let previous = cursor;
                        let name = node.clone();
                        store_call_counted(
                            state.store.clone(), state.store_slots.clone(),
                            Some(state.store_slot_refusals.clone()),
                            move |store| store.ingest_decoded_page(&name, &previous, page),
                        ).await?;
                        cursor = applied;
                        backoff.reset();
                        if let Some(snapshot) = snapshot {
                            store_stream_snapshot(state, node, snapshot).await?;
                            inventory_at = tokio::time::Instant::now() + cadence;
                        }
                        if caught_up {
                            accepted_scope(state, node, scope);
                        } else if let Ok(mut success) = state.success.lock() {
                            success.remove(node);
                        }
                        publish_poll_view(state, node).await;
                    }
                }
            }
        }
    }
}

async fn stream_source(client: Arc<Client>, state: Arc<State>, index: usize) {
    let node = &client.sources[index].node;
    let mut backoff = crate::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    loop {
        let failure = match stream_cursor(&state, node).await {
            Ok(cursor) => apply_event_stream(&client, &state, index, cursor, &mut backoff).await,
            Err(error) => Err(error.into()),
        };
        let delay = match failure {
            Err(EventStreamError::Network(net::Error::Unsupported)) => return,
            Err(EventStreamError::Network(error)) => {
                if error != net::Error::Pending {
                    mark_error(&state, node.clone(), error).await;
                    publish_poll_view(&state, node).await;
                }
                if error == net::Error::Denied {
                    return;
                }
                match error {
                    net::Error::RateLimited(seconds) => {
                        backoff.delay().max(Duration::from_secs(seconds))
                    }
                    _ => backoff.delay(),
                }
            }
            Err(EventStreamError::Storage(error)) => {
                mark_storage_error(&state, node.clone(), error).await;
                backoff.delay()
            }
            Ok(()) => backoff.delay(),
        };
        tokio::time::sleep(delay).await;
    }
}

async fn poll_source(client: Arc<Client>, state: Arc<State>, index: usize) {
    poll_source_with_clock(
        client,
        state,
        index,
        tokio::time::Instant::now,
        tokio::time::sleep_until,
    )
    .await;
}

async fn poll_source_with_clock<F: std::future::Future<Output = ()>>(
    client: Arc<Client>,
    state: Arc<State>,
    index: usize,
    now: impl Fn() -> tokio::time::Instant,
    sleep_until: impl Fn(tokio::time::Instant) -> F,
) {
    let source = &client.sources[index];
    if !source.supported {
        return;
    }
    let _poller_guard = PollerGuard::enter(state.pollers_alive.clone());
    let mut snapshot_due = true;
    let mut snapshot_at = now();
    let mut backfill = false;
    let mut probe_not_before = now();
    loop {
        let started = now();
        let mut next_start = started + client.observe_poll_interval;
        let mut failure = None;
        let mut probe_stream = false;
        if snapshot_due || (!backfill && started >= snapshot_at) {
            snapshot_due = false;
            snapshot_at = started + client.snapshot_interval;
            match client.snapshot(index).await {
                Ok(snapshot) => {
                    on_response_received(&state, &source.node);
                    let scope = snapshot.scope.clone();
                    observe_scope(&state, &source.node, &scope);
                    let node = source.node.clone();
                    if let Err(error) = store_call_queued(
                        state.store.clone(),
                        state.store_slots.clone(),
                        move |store| store.ingest_snapshot(&node, snapshot),
                    )
                    .await
                    {
                        // A failed snapshot is retried at the next poll, not the next 30 s refresh:
                        // until one is stored the node shows no endpoints.
                        snapshot_due = true;
                        mark_storage_error(&state, source.node.clone(), error).await;
                    } else {
                        accepted_scope(&state, &source.node, scope);
                        probe_stream = source.relay.is_none()
                            && started >= probe_not_before
                            && source
                                .event_stream_supported
                                .load(std::sync::atomic::Ordering::Acquire);
                    }
                }
                Err(error) => {
                    snapshot_due = true;
                    failure = Some(error);
                }
            }
        } else {
            let node = source.node.clone();
            match store_call_queued(
                state.store.clone(),
                state.store_slots.clone(),
                move |store| store.cursor(&node),
            )
            .await
            {
                Ok(cursor) => match client
                    .events_decoded(
                        index,
                        cursor.epoch.as_deref(),
                        cursor.scope.as_deref(),
                        cursor.next,
                    )
                    .await
                {
                    Ok(page) => {
                        on_response_received(&state, &source.node);
                        let scope = page.page.scope.clone();
                        observe_scope(&state, &source.node, &scope);
                        let has_more = page.page.has_more;
                        let node = source.node.clone();
                        match store_call_queued(
                            state.store.clone(),
                            state.store_slots.clone(),
                            move |store| store.ingest_decoded_page(&node, &cursor, page),
                        )
                        .await
                        {
                            Ok(outcome) => {
                                backfill = has_more;
                                on_page_ingested(&state, &source.node, scope, outcome.inserted);
                            }
                            Err(error) => {
                                mark_storage_error(&state, source.node.clone(), error).await
                            }
                        }
                    }
                    Err(error) => {
                        failure = Some(error);
                    }
                },
                Err(error) => {
                    mark_storage_error(&state, source.node.clone(), error).await;
                }
            }
        }
        if let Some(error) = failure {
            if let net::Error::RateLimited(seconds) = error {
                next_start = next_start.max(now() + Duration::from_secs(seconds));
            }
            if error != net::Error::Pending {
                mark_error(&state, source.node.clone(), error).await;
            }
        }
        publish_poll_view(&state, &source.node).await;
        if probe_stream {
            stream_source(client.clone(), state.clone(), index).await;
            probe_not_before = now() + client.snapshot_interval;
            snapshot_due = true;
            backfill = false;
        }

        sleep_until(next_start).await;
    }
}

async fn maintain_once(state: &State) {
    let outcome = store_call_counted(
        state.store.clone(),
        state.store_slots.clone(),
        Some(state.store_slot_refusals.clone()),
        |store| store.maintain(),
    )
    .await;
    if let Ok(mut maint) = state.maintenance.lock() {
        match outcome {
            Ok(_) => {
                maint.last_ok = Some(tokio::time::Instant::now());
                maint.last_failed = false;
            }
            Err(_) => {
                maint.last_failed = true;
            }
        }
    }
}

async fn maintain(state: Arc<State>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        maintain_once(&state).await;
    }
}

fn background_tasks(client: Arc<Client>, state: Arc<State>) -> tokio::task::JoinSet<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..client.sources.len() {
        tasks.spawn(poll_source(client.clone(), state.clone(), index));
    }
    if let (Some(issuer), Some(hub)) = (&state.issuer, &state.read_hub) {
        if let Some(exec) = issuer.config().executor.as_ref().filter(|e| e.observe) {
            let hub = hub.clone();
            let issuer = issuer.clone();
            let node = exec.node.clone();
            let socket = exec.lifecycle_socket.clone();
            let poll_ms = exec.poll_ms;
            let store = state.store.clone();
            tasks.spawn(async move {
                let mut poller =
                    crate::mission_control::executor_wire::ExecutorPoller::new(node, socket);
                loop {
                    let now_secs = store.epoch_now();
                    let now_ms = now_secs.saturating_mul(1000);
                    let (next_poller, mut view) = tokio::task::spawn_blocking(move || {
                        let view = poller.poll_once(now_ms);
                        (poller, view)
                    })
                    .await
                    .expect("executor poller task");
                    poller = next_poller;
                    issuer.observe_executor(&mut view);
                    let _ = hub.accept_executor(view, now_secs);
                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                }
            });
        }
    }
    if let (Some(issuer), Some(hub)) = (&state.issuer, &state.read_hub) {
        for remote in issuer
            .config()
            .remote_executors
            .iter()
            .filter(|r| r.observe)
        {
            tasks.spawn(poll_remote_executor(
                client.clone(),
                hub.clone(),
                issuer.clone(),
                state.store.clone(),
                remote.clone(),
            ));
        }
    }
    tasks.spawn(maintain(state));
    tasks
}

/// The same `list` poll as the local executor's, sent to the node's executor route.
async fn poll_remote_executor(
    client: Arc<Client>,
    hub: Arc<crate::mission_control::upstream::ReadHub>,
    issuer: Arc<crate::mission_control::Issuer>,
    store: Arc<crate::observe_collector_store::Store>,
    remote: crate::mission_control::executor_wire::RemoteExecutorConfig,
) {
    use crate::mission_control::executor_wire::ExecutorPoller;
    let mut poller = ExecutorPoller::new(remote.node.clone(), std::path::PathBuf::new());
    loop {
        let now_secs = store.epoch_now();
        if let Some(mut view) = client
            .poll_remote_executor(&mut poller, &remote, now_secs.saturating_mul(1000))
            .await
        {
            issuer.observe_executor(&mut view);
            let _ = hub.accept_executor(view, now_secs);
        }
        tokio::time::sleep(Duration::from_millis(remote.poll_ms)).await;
    }
}

/// A started embedded leaf: the router browser send calls in process, and a future that completes
/// when the leaf has exited.
pub struct LeafRunning {
    pub router: axum::Router,
    pub exited: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
}

/// The embedded leaf's start: its router once it is up, or why it could not start.
pub type LeafStart =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<LeafRunning, String>> + Send>>;

/// Starts Mission Control's embedded leaf. The collector closes the receiver to stop it.
pub type LeafStarter = Box<
    dyn Fn(crate::mission_control::LeafSendConfig, tokio::sync::oneshot::Receiver<()>) -> LeafStart
        + Send,
>;

/// How long the collector waits for its embedded leaf to drain on shutdown.
const LEAF_DRAIN: Duration = Duration::from_secs(8);

pub async fn run(args: Args) -> Result<(), Error> {
    run_with(args, None).await
}

/// The collector, with the embedded leaf `mission_control.send.leaf` starts through `leaf`.
/// Without a starter, a configured leaf never comes up and every send settles
/// `executor_unreachable`.
pub async fn run_with(args: Args, leaf: Option<LeafStarter>) -> Result<(), Error> {
    run_with_listener(args, leaf, None).await
}

/// Run with a caller-owned listener when embedding the collector.
pub async fn run_with_listener(
    args: Args,
    leaf: Option<LeafStarter>,
    listener: Option<tokio::net::TcpListener>,
) -> Result<(), Error> {
    run_collector(
        args,
        leaf,
        listener,
        #[cfg(test)]
        None,
    )
    .await
}

async fn run_collector(
    args: Args,
    leaf: Option<LeafStarter>,
    listener: Option<tokio::net::TcpListener>,
    #[cfg(test)] mut startup: Option<tests::Startup>,
) -> Result<(), Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let Some(Action::Admin(action)) = args.action {
        return crate::mission_control::admin::run(action, |file| {
            let config = Config::load(file)
                .map_err(|_| crate::mission_control::admin::AdminError::Configuration)?;
            let issuer = config
                .mission_control
                .ok_or(crate::mission_control::admin::AdminError::Configuration)?;
            issuer
                .validate()
                .map_err(|_| crate::mission_control::admin::AdminError::Configuration)?;
            let nodes = config
                .sources
                .into_iter()
                .map(|source| source.node)
                .collect();
            issuer
                .authority_config(nodes)
                .map_err(|_| crate::mission_control::admin::AdminError::Configuration)
        })
        .await
        .map_err(Error::Admin);
    }
    // The collector owns SIGTERM (an embedded leaf registers none): it stops, and stops the leaf.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| Error::Listener)?;
    let config_file = args
        .config
        .ok_or_else(|| Error::Configuration("--config is required".into()))?;
    let mut config = Config::load(&config_file).map_err(|error| {
        Error::Configuration(format!("config '{}': {error}", config_file.display()))
    })?;
    let listen = match &listener {
        Some(listener) => listener.local_addr().map_err(|_| Error::Listener)?,
        None => args.listen,
    };
    let tls = tls_config(&config, listen)?;
    let clock: crate::observe_collector_store::EpochClock =
        Arc::new(crate::storage::now_epoch_secs);
    let verifier = if config.mission_control.is_none() {
        Some(
            Verifier::new(
                config.auth.clone().ok_or_else(|| {
                    Error::Configuration("auth: required when mission_control is unset".into())
                })?,
                clock.clone(),
            )
            .map_err(|error| Error::Configuration(format!("auth: {error:?}")))?,
        )
    } else {
        None
    };
    let client = Arc::new(
        Client::new(&config)
            .map_err(|error| Error::Configuration(format!("sources: {error:?}")))?,
    );
    let policies = client
        .sources
        .iter()
        .map(|s| NodePolicy {
            node: s.node.clone(),
            labels: s.labels,
            supported: s.supported,
            relay: s.relay.clone(),
        })
        .collect();
    let directory = args
        .state_dir
        .ok_or_else(|| Error::Configuration("--state-dir is required".into()))?;
    {
        let lookup = crate::install_paths::SystemHomeLookup;
        let env = crate::install_paths::ResolveEnv::from_process(&lookup);
        crate::install_paths::check_not_sealed_history_path(&directory, &env)
            .map_err(|e| Error::Configuration(e.to_string()))?;
    }
    let listener = match listener {
        Some(listener) => listener,
        None => tokio::net::TcpListener::bind(args.listen)
            .await
            .map_err(|source| Error::Bind {
                address: args.listen,
                source,
            })?,
    };
    if args.listen.port() == 0 && args.listen.ip().is_loopback() {
        eprintln!("{}", listener.local_addr().map_err(|_| Error::Listener)?);
    }
    use crate::mission_control::{
        admin,
        authority::{Authority, AuthorityError},
        Error as McError, Issuer,
    };
    // Keep accepted startup requests alive through handoff, under their original HTTP budgets.
    let mut startup_tasks = tokio::task::JoinSet::new();
    let preview_next = config
        .mission_control
        .as_ref()
        .is_some_and(|c| c.preview_next);
    let mut starting = Box::pin(serve_starting(
        &listener,
        tls.clone(),
        &mut startup_tasks,
        preview_next,
    ));
    let prepared = if let Some(settings) = config.mission_control.take() {
        let nodes: Vec<_> = config
            .sources
            .iter()
            .map(|source| source.node.clone())
            .collect();
        let authority_config =
            settings
                .authority_config(nodes.clone())
                .map_err(|error| match error {
                    McError::GrantPolicy(reason) => Error::GrantPolicy(reason),
                    McError::Configuration(reason) => Error::Configuration(reason),
                    other => Error::Configuration(other.to_string()),
                })?;
        let prepared = tokio::select! {
            prepared = async {
                #[cfg(test)]
                if let Some(prepared) = startup.as_mut().and_then(|s| s.prepared.take()) {
                    return Ok(prepared);
                }
                Issuer::prepare(settings).await
            } => prepared.map_err(|error| match error {
                McError::Configuration(reason) => Error::Configuration(reason),
                other => Error::Configuration(other.to_string()),
            })?,
            result = &mut starting => return result,
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        };
        Some((prepared, authority_config, nodes))
    } else {
        None
    };
    let init_client = client.clone();
    let mut opening = tokio::task::spawn_blocking(move || {
        let client = init_client;
        let (issuer, admin_server) = if let Some((prepared, authority_config, nodes)) = prepared {
            #[cfg(test)]
            if let Some(gate) = &startup {
                gate.hold("authority");
            }
            let authority =
                Authority::open(&directory, authority_config).map_err(|error| match error {
                    AuthorityError::ViewerPolicy(reason) => Error::ViewerPolicy(reason),
                    AuthorityError::GrantPolicy(reason) => Error::GrantPolicy(reason),
                    _ => Error::Storage,
                })?;
            let listener = admin::bind(&directory, &authority).map_err(Error::Admin)?;
            let issuer = Issuer::start(prepared, authority.clone());
            issuer.set_remote_executor_client(client.clone());
            issuer
                .apply_community_providers()
                .map_err(|_| Error::Storage)?;
            issuer.recover_commands().map_err(|_| Error::Storage)?;
            (Some(issuer), Some((listener, authority, nodes)))
        } else {
            (None, None)
        };
        let retention_secs = config.retention_after_inactive_secs;
        #[cfg(test)]
        if let Some(gate) = startup {
            gate.hold("store");
        }
        let store = Store::open_with_retention(&directory, policies, clock, retention_secs)?;
        #[cfg(feature = "read-grpc")]
        if args.read_grpc_listen.is_some() && issuer.is_some() {
            store.enable_read_checkpoints()?;
        }
        let mut nodes = client
            .sources
            .iter()
            .map(|source| source.node.clone())
            .collect::<Vec<_>>();
        nodes.sort();
        let supported_sources = client.sources.iter().filter(|s| s.supported).count();
        let initial_succ = initial_success(&store);
        let requests = issuer
            .as_ref()
            .map_or_else(request_slots, |issuer| issuer.request_slots());
        let store = Arc::new(store);
        let read_hub = if let Some(issuer) = &issuer {
            let hub =
                crate::mission_control::upstream::ReadHub::new(&issuer.config().session_limits)
                    .map_err(|_| Error::Storage)?;
            hub.set_history_store(store.clone());
            attach_local_leaf(&hub, issuer);
            hub.set_transcript_fetcher(client.clone());
            hub.set_harness_transcript_client(client.clone());
            for view in store.view(None, 200)? {
                hub.accept_poll(view, None, true, store.epoch_now())
                    .map_err(|_| Error::Storage)?;
            }
            if let Some(exec) = issuer.config().executor.as_ref().filter(|e| e.observe) {
                let now = store.epoch_now();
                hub.accept_executor(
                    crate::mission_control::executor_wire::ExecutorView::initial(
                        exec.node.clone(),
                        now.saturating_mul(1000),
                    ),
                    now,
                )
                .map_err(|_| Error::Storage)?;
            }
            let hub = Arc::new(hub);
            issuer.set_send_view(hub.clone());
            Some(hub)
        } else {
            None
        };
        let state = Arc::new(State {
            verifier,
            issuer,
            read_hub,
            #[cfg(test)]
            wire_probe: None,
            store,
            store_slots: Arc::new(Semaphore::new(1)),
            requests,
            nodes,
            denied: Mutex::new(BTreeSet::new()),
            failures: Mutex::new(BTreeMap::new()),
            scopes: Mutex::new(BTreeMap::new()),
            scope_hidden: Mutex::new(BTreeSet::new()),
            success: Mutex::new(initial_succ),
            pollers_alive: Arc::new(AtomicUsize::new(0)),
            supported_sources,
            maintenance: Mutex::new(MaintenanceState::default()),
            store_slot_refusals: Arc::new(AtomicU64::new(0)),
        });
        Ok::<_, Error>((state, admin_server))
    });
    let (state, admin_server) = tokio::select! {
        result = &mut opening => result.map_err(|_| Error::Storage)??,
        stopped = async {
            tokio::select! {
                result = &mut starting => result,
                _ = tokio::signal::ctrl_c() => Ok(()),
                _ = sigterm.recv() => Ok(()),
            }
        } => {
            // A running blocking opener still owns the authority lock and store lease.
            opening.abort();
            let _ = opening.await;
            return stopped;
        }
    };
    drop(starting);
    let mut issuer_tasks = tokio::task::JoinSet::new();
    if let (Some(issuer), Some((listener, authority, nodes))) = (&state.issuer, admin_server) {
        let command_maintenance = issuer.clone();
        issuer_tasks.spawn(async move {
            let refresh = command_maintenance.clone();
            tokio::task::spawn_blocking(move || refresh.resume_admitted_refreshes())
                .await
                .map_err(|_| Error::Storage)?;
            command_maintenance
                .maintain_commands()
                .await
                .map_err(|_| Error::Storage)
        });
        let watchdog = authority.clone();
        issuer_tasks.spawn(async move { watchdog.watchdog().await.map_err(|_| Error::Storage) });
        issuer_tasks.spawn(async move {
            let load_viewer_policy = Arc::new(move || {
                let settings = Config::load(&config_file)
                    .map_err(|_| "fix the collector configuration file".to_owned())?
                    .mission_control
                    .ok_or_else(|| "restore the mission_control section".to_owned())?;
                let grants = settings
                    .grant_policy(&nodes)
                    .map_err(|error| error.to_string())?;
                Ok((settings.viewer_policy(), grants))
            });
            admin::serve(listener, authority, Some(load_viewer_policy))
                .await
                .map_err(Error::Admin)
        });
    }
    if let Some(hub) = &state.read_hub {
        let state = Arc::downgrade(&state);
        let client = client.clone();
        hub.set_harness_refresh(Arc::new(move |node| {
            let state = state.clone();
            let client = client.clone();
            Box::pin(async move {
                let state = state.upgrade().ok_or(net::Error::Unavailable)?;
                let index = client
                    .sources
                    .iter()
                    .position(|source| source.node == node)
                    .ok_or(net::Error::Configuration)?;
                let snapshot = client.revalidate_snapshot(index).await?;
                if stream_scope_hidden(&state, &node) {
                    return Err(net::Error::Denied);
                }
                let source_node = node.clone();
                store_call_counted(
                    state.store.clone(),
                    state.store_slots.clone(),
                    Some(state.store_slot_refusals.clone()),
                    move |store| store.refresh_current_snapshot(&source_node, snapshot),
                )
                .await
                .map_err(|error| match error {
                    StoreError::Cursor => net::Error::Denied,
                    StoreError::Busy => net::Error::Pending,
                    _ => net::Error::Unavailable,
                })?;
                publish_poll_view_inner(&state, &node, false).await;
                Ok(())
            })
        }));
    }
    let leaf = state
        .issuer
        .as_ref()
        .and_then(|issuer| issuer.send_leaf())
        .zip(leaf)
        .map(|((config, slot), starter)| start_leaf(config, slot, starter));
    #[cfg(feature = "read-grpc")]
    if let Some(address) = args.read_grpc_listen {
        if !address.ip().is_loopback() {
            return Err(Error::Configuration("gRPC reads require loopback".into()));
        }
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .map_err(|source| Error::Bind { address, source })?;
        if address.port() == 0 {
            eprintln!(
                "read-grpc {}",
                listener.local_addr().map_err(|_| Error::Listener)?
            );
        }
        let issuer = state
            .issuer
            .clone()
            .ok_or_else(|| Error::Configuration("gRPC reads require Mission Control".into()))?;
        let hub = state.read_hub.clone().ok_or(Error::Listener)?;
        let store = state.store.clone();
        issuer_tasks.spawn(async move {
            crate::mission_control::grpc_read::serve(listener, issuer, hub, store)
                .await
                .map_err(|_| Error::Listener)
        });
    }
    let _tasks = background_tasks(client, state.clone());
    let result = tokio::select! {
        result = serve(listener, state, tls) => result,
        exit = issuer_tasks.join_next(), if !issuer_tasks.is_empty() => {
            exit.and_then(Result::ok).unwrap_or(Err(Error::Listener))
        },
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = sigterm.recv() => Ok(()),
    };
    if let Some((stop, exited)) = leaf {
        drop(stop);
        let _ = tokio::time::timeout(LEAF_DRAIN, exited).await;
    }
    result
}

fn attach_local_leaf(
    hub: &crate::mission_control::upstream::ReadHub,
    issuer: &crate::mission_control::Issuer,
) {
    if let Some((config, _)) = issuer.send_leaf() {
        if let Ok(leaf_node) = leaf_node_name(&config.cert) {
            hub.set_local_leaf(leaf_node, config.state_dir.join("xmsg.db"));
        }
    }
}

fn leaf_node_name(cert_path: &std::path::Path) -> Result<String, Error> {
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(cert_path).map_err(|_| Error::Configuration("leaf cert".into()))?;
    let leaf = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .next()
        .ok_or_else(|| Error::Configuration("empty leaf cert".into()))?
        .map_err(|_| Error::Configuration("invalid leaf cert".into()))?;
    crate::node::node_name_from_cert(&leaf).map_err(Error::Configuration)
}

/// Starts the embedded leaf without holding up the collector. Send is published only while the
/// leaf is up: starting, failed and exited all leave the slot empty, so a send settles
/// `executor_unreachable` and hello omits `send`. A leaf that fails never stops the collector.
fn start_leaf(
    config: crate::mission_control::LeafSendConfig,
    slot: crate::mission_control::LeafRouter,
    starter: LeafStarter,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (done, exited) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut stopped = stopped;
        let mut backoff =
            crate::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        loop {
            tracing::debug!("starting Mission Control's embedded leaf");
            let (stop_leaf, stop_signal) = tokio::sync::oneshot::channel();
            let mut starting = starter(config.clone(), stop_signal);
            let started = tokio::select! {
                biased;
                _ = &mut stopped => {
                    drop(stop_leaf);
                    if let Ok(LeafRunning { exited, .. }) = starting.await {
                        exited.await;
                    }
                    break;
                }
                started = &mut starting => started,
            };
            match started {
                Ok(LeafRunning { router, mut exited }) => {
                    if let Ok(mut current) = slot.write() {
                        *current = Some(router);
                    }
                    let ready_at = tokio::time::Instant::now();
                    let shutting_down = tokio::select! {
                        biased;
                        _ = &mut stopped => true,
                        _ = &mut exited => false,
                    };
                    if let Ok(mut current) = slot.write() {
                        *current = None;
                    }
                    drop(stop_leaf);
                    if shutting_down {
                        exited.await;
                        break;
                    }
                    if ready_at.elapsed() >= FRESH {
                        backoff.reset();
                    }
                    tracing::warn!("Mission Control's embedded leaf exited");
                }
                Err(error) => {
                    tracing::warn!(%error, "Mission Control's embedded leaf did not start")
                }
            }
            tokio::select! {
                _ = &mut stopped => break,
                _ = tokio::time::sleep(backoff.delay()) => {}
            }
        }
        let _ = done.send(());
    });
    (stop, exited)
}

impl crate::mission_control::upstream::TranscriptFetcher for Client {
    fn fetch_texts<'a>(
        &'a self,
        node: &'a str,
        items: &'a [crate::observe_texts::TextQuery],
    ) -> crate::mission_control::upstream::TextsFuture<'a> {
        Box::pin(async move { self.texts(node, items).await.map(|response| response.items) })
    }

    fn fetch_replies<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
        after: Option<i64>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        crate::observe_export::ExportRepliesResponse,
                        crate::observe_collector_net::Error,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(self.reply_text(node, message_id, after))
    }

    fn fetch_public_message_body<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
    ) -> crate::mission_control::upstream::PublicMessageBodyFuture<'a> {
        Box::pin(self.public_message_body(node, message_id))
    }

    fn fetch_public_replies<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
        after: Option<i64>,
        private_counterparty: crate::mission_control::public_projection::PrivateCounterparty,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        crate::observe_export::PublicRepliesResponse,
                        crate::observe_collector_net::Error,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(self.public_reply_text(node, message_id, after, private_counterparty))
    }

    fn fetch_message_body<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
    ) -> crate::mission_control::upstream::MessageBodyFuture<'a> {
        Box::pin(self.message_body(node, message_id))
    }
}

#[cfg(test)]
#[path = "observe_collector_tests.rs"]
pub(crate) mod tests;
