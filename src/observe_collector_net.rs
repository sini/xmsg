use crate::fed::{PeerConfig, PeersMap};
use crate::observe_collector_auth::AuthConfig;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::{self, IoSlice, Read};
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEFAULT_RETENTION_AFTER_INACTIVE_SECS: u64 = 7 * 86_400;
pub const MAX_RETENTION_AFTER_INACTIVE_SECS: u64 = 365 * 86_400;

fn default_observe_poll_ms() -> u64 {
    2000
}

fn default_retention_after_inactive_secs() -> u64 {
    DEFAULT_RETENTION_AFTER_INACTIVE_SECS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub auth: Option<AuthConfig>,
    pub mission_control: Option<crate::mission_control::Config>,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub web_tls: Option<WebTls>,
    #[serde(default = "default_observe_poll_ms")]
    pub observe_poll_ms: u64,
    #[serde(default = "default_retention_after_inactive_secs")]
    pub retention_after_inactive_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebTls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub node: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub ca: Option<PathBuf>,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub labels: bool,
    #[serde(default)]
    pub outbound_only: bool,
    #[serde(default)]
    pub relay: Option<RelayConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub hub: String,
    pub leaf: String,
    pub address: String,
    #[serde(default)]
    pub ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid collector configuration")]
    Configuration,
    #[error("auth must be omitted when mission_control is configured")]
    ConflictingAuth,
    #[error("observe_poll_ms must be at least 1000 and fit the system clock")]
    ObservePollInterval,
    #[error("collector configuration: mission_control.executor.{0} was replaced by {1}")]
    ApprovalSettingRenamed(&'static str, &'static str),
    #[error("observation exporter unavailable")]
    Unavailable,
    #[error("authenticated read connection interrupted")]
    ReadInterrupted,
    #[error("observation endpoint not found/unsupported or misconfigured")]
    EndpointNotFound,
    #[error("harness transcript cursor must be reset")]
    StaleCursor,
    #[error("could not connect to the live transcript source")]
    LiveConnect,
    #[error("the live transcript response could not be read")]
    LiveSourceResponse,
    #[error("the live transcript activity witness is stale")]
    LiveStaleWitness,
    #[error("the session has no current live activity witness")]
    LiveWitnessMissing,
    #[error("the live transcript incarnation was replaced")]
    LiveReplacement,
    #[error("observation exporter does not accept newest-first transcript requests")]
    LegacyHarnessTranscript,
    #[error("observation exporter timed out")]
    Timeout,
    #[error("observation grant denied")]
    Denied,
    #[error("sender node does not keep message text")]
    CaptureDisabled,
    #[error("observation request pending")]
    Pending,
    #[error("outbound-only observation is unsupported")]
    Unsupported,
    #[error("invalid observation response")]
    Malformed,
    #[error("observation exporter rate limited")]
    RateLimited(u64),
}

pub(crate) async fn retry_read_once<T, F>(
    mut read: impl FnMut() -> F,
    before_retry: impl FnOnce() -> Result<(), Error>,
) -> Result<T, Error>
where
    F: std::future::Future<Output = Result<T, Error>>,
{
    match read().await {
        Err(Error::ReadInterrupted) => {
            let mut backoff =
                crate::backoff::Backoff::new(Duration::from_millis(200), Duration::from_secs(1));
            tokio::time::sleep(backoff.delay()).await;
            before_retry()?;
            read().await
        }
        result => result,
    }
}

fn interrupted_read(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.downcast_ref::<hyper::Error>().is_some_and(|error| {
            error.is_closed() || error.is_incomplete_message() || error.is_canceled()
        }) || error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            )
        }) {
            return true;
        }
        match error.source() {
            Some(source) => error = source,
            None => return false,
        }
    }
}

pub fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>, Error> {
    let file = std::fs::File::open(path).map_err(|_| Error::Configuration)?;
    if !file.metadata().map_err(|_| Error::Configuration)?.is_file() {
        return Err(Error::Configuration);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Configuration);
    }
    Ok(bytes)
}

fn relative(base: &Path, path: &mut PathBuf) {
    if path.is_relative() {
        *path = base.join(&*path);
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let bytes = read_file(path, 1024 * 1024)?;
        let raw: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
        let executor = &raw["mission_control"]["executor"];
        for (retired, replacement) in [
            ("human_socket", "approval_socket"),
            ("human_credential_file", "approval_credential_file"),
        ] {
            if executor.get(retired).is_some() {
                return Err(Error::ApprovalSettingRenamed(retired, replacement));
            }
        }
        for (key, retired, replacement) in [
            ("approval_socket", "human.sock", "approval.sock"),
            ("approval_credential_file", "human-proof", "approval-proof"),
        ] {
            if executor[key]
                .as_str()
                .and_then(|path| Path::new(path).file_name())
                == Some(retired.as_ref())
            {
                return Err(Error::ApprovalSettingRenamed(retired, replacement));
            }
        }
        let mut config: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
        if config.auth.is_some() && config.mission_control.is_some() {
            return Err(Error::ConflictingAuth);
        }
        if (config.auth.is_none() && config.mission_control.is_none())
            || config.sources.len() > 64
            || config.retention_after_inactive_secs > MAX_RETENTION_AFTER_INACTIVE_SECS
        {
            return Err(Error::Configuration);
        }
        if config.observe_poll_ms < 1000
            || Instant::now()
                .checked_add(Duration::from_millis(config.observe_poll_ms))
                .is_none()
        {
            return Err(Error::ObservePollInterval);
        }
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        relative(base, &mut config.client_cert);
        relative(base, &mut config.client_key);
        if let Some(auth) = &mut config.auth {
            for file in [&mut auth.lookup_secret_file, &mut auth.provider_ca]
                .into_iter()
                .flatten()
            {
                relative(base, file);
            }
        }
        if let Some(issuer) = &mut config.mission_control {
            issuer.resolve_files(base);
        }
        if let Some(tls) = &mut config.web_tls {
            relative(base, &mut tls.cert);
            relative(base, &mut tls.key);
        }
        let mut names = BTreeSet::new();
        for source in &mut config.sources {
            crate::observe_export::Scope::new(&source.node, "collector", None, false)
                .map_err(|_| Error::Configuration)?;
            if !names.insert(source.node.clone()) {
                return Err(Error::Configuration);
            }
            if let Some(file) = &mut source.ca {
                relative(base, file);
            }
            if let Some(relay) = &mut source.relay {
                crate::observe_relay::identity_node(&relay.hub).ok_or(Error::Configuration)?;
                let leaf =
                    crate::observe_relay::identity_node(&relay.leaf).ok_or(Error::Configuration)?;
                if relay.hub == relay.leaf
                    || leaf != source.node
                    || relay.address.is_empty()
                    || source.address.is_some()
                    || source.pin.is_some()
                    || source.ca.is_some()
                    || source.identity.is_some()
                    || relay.hub.starts_with("spiffe://") != relay.ca.is_some()
                {
                    return Err(Error::Configuration);
                }
                if let Some(file) = &mut relay.ca {
                    relative(base, file);
                }
                continue;
            }
            if source.outbound_only {
                continue;
            }
            if source.address.as_ref().is_none_or(String::is_empty)
                || source.pin.is_some() == source.ca.is_some()
                || (source.pin.is_some() && source.identity.is_some())
            {
                return Err(Error::Configuration);
            }
            if source.ca.is_some() {
                let identity = source.identity.as_ref().ok_or(Error::Configuration)?;
                if identity.contains('*')
                    || crate::node::node_name_from_uri(identity)
                        .map_err(|_| Error::Configuration)?
                        != source.node
                {
                    return Err(Error::Configuration);
                }
            }
        }
        if let Some(issuer) = &config.mission_control {
            let sources = &config.sources;
            issuer
                .validate_remote_executors_sources(|node| {
                    let direct = sources
                        .iter()
                        .any(|s| s.node == node && s.relay.is_none() && !s.outbound_only);
                    let relay = sources.iter().any(|s| s.node == node && s.relay.is_some());
                    (direct, relay)
                })
                .map_err(|message| {
                    tracing::error!("{message}");
                    Error::Configuration
                })?;
        }
        Ok(config)
    }
}

pub fn credentials(
    cert: &Path,
    key: &Path,
) -> Result<(Vec<CertificateDer<'static>>, Vec<u8>), Error> {
    let pem = read_file(cert, 1024 * 1024)?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Configuration)?;
    if chain.is_empty() {
        return Err(Error::Configuration);
    }
    let key_pem = read_file(key, 1024 * 1024)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|_| Error::Configuration)?;
    let PrivateKeyDer::Pkcs8(key) = key else {
        return Err(Error::Configuration);
    };
    Ok((chain, key.secret_pkcs8_der().to_vec()))
}

pub struct Source {
    pub node: String,
    pub labels: bool,
    pub supported: bool,
    pub relay: Option<crate::observe_collector_store::RelayOrigin>,
    server_name: String,
    peer: Option<PeerConfig>,
    connector: Option<tokio_rustls::TlsConnector>,
    ca_anchor_sha256: Option<[u8; 32]>,
    slot: Arc<Semaphore>,
    effect_slot: Arc<Semaphore>,
    harness_live_slot: Arc<Semaphore>,
    event_stream_slot: Arc<Semaphore>,
    pub(crate) event_stream_supported: AtomicBool,
    last_start: Mutex<Option<Instant>>,
    text_unsupported_at: Mutex<Option<Instant>>,
    projection_cooldown: Mutex<Option<Instant>>,
}

pub struct Client {
    #[cfg(feature = "mc-contracts")]
    pub(crate) origin: Option<String>,
    pub sources: Vec<Source>,
    pub observe_poll_interval: Duration,
    pub(crate) snapshot_interval: Duration,
    #[cfg(test)]
    pub(crate) projection_clock: Option<Arc<Mutex<Instant>>>,
    slots: Arc<Semaphore>,
    harness_live_slots: Arc<Semaphore>,
    event_stream_slots: Arc<Semaphore>,
}

struct Leases {
    _global: OwnedSemaphorePermit,
    _node: OwnedSemaphorePermit,
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct GuardedWrite {
    effect_slot: bool,
    phase:
        Option<tokio::sync::watch::Sender<crate::mission_control::executor_wire::TransportPhase>>,
    pre_write: Box<dyn Fn() -> bool + Send + Sync>,
    written: AtomicBool,
    withdrawn: AtomicBool,
}

struct PeerStream {
    tcp: tokio::net::TcpStream,
    effect: Option<Arc<GuardedWrite>>,
}

impl AsyncRead for PeerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl PeerStream {
    fn write(
        &mut self,
        nonempty: bool,
        poll: impl FnOnce(Pin<&mut tokio::net::TcpStream>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let Some(effect) = &self.effect else {
            return poll(Pin::new(&mut self.tcp));
        };
        if nonempty
            && !effect.written.load(Ordering::Relaxed)
            && (effect.withdrawn.load(Ordering::Relaxed) || !(effect.pre_write)())
        {
            effect.withdrawn.store(true, Ordering::Relaxed);
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let result = poll(Pin::new(&mut self.tcp));
        if matches!(result, Poll::Ready(Ok(1..))) && !effect.written.swap(true, Ordering::Relaxed) {
            if let Some(phase) = &effect.phase {
                phase.send_replace(crate::mission_control::executor_wire::TransportPhase::Sent);
            }
        }
        result
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .write(!buf.is_empty(), |tcp| tcp.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .write(bufs.iter().any(|buf| !buf.is_empty()), |tcp| {
                tcp.poll_write_vectored(cx, bufs)
            })
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

async fn resolve_with_leases(
    leases: Leases,
    lookup: impl FnOnce() -> std::io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<(Vec<std::net::SocketAddr>, Leases), Error> {
    let (resolved, leases) = tokio::task::spawn_blocking(move || (lookup(), leases))
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok((resolved.map_err(|_| Error::Unavailable)?, leases))
}

async fn connect_peer(
    source: &Source,
    leases: Leases,
) -> Result<(tokio_rustls::client::TlsStream<PeerStream>, Leases), Error> {
    let peer = source.peer.as_ref().ok_or(Error::Configuration)?;
    let address = peer.address.clone();
    // The leases stay with an uncancellable system resolver until it finishes.
    let (addresses, leases) = resolve_with_leases(leases, move || {
        address
            .to_socket_addrs()
            .map(|addresses| addresses.take(16).collect::<Vec<_>>())
    })
    .await?;
    let mut connected = None;
    for address in addresses {
        if let Ok(tcp) = tokio::net::TcpStream::connect(address).await {
            connected = Some(tcp);
            break;
        }
    }
    let tcp = connected.ok_or(Error::Unavailable)?;
    let name =
        ServerName::try_from(source.server_name.clone()).map_err(|_| Error::Configuration)?;
    let tls = source
        .connector
        .as_ref()
        .ok_or(Error::Configuration)?
        .connect(name, PeerStream { tcp, effect: None })
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok((tls, leases))
}

pub(crate) struct HarnessLiveConnection {
    body: hyper::body::Incoming,
    pending: Vec<u8>,
    node: String,
    session: String,
    checkpoint: Option<crate::observe::harness_live::Checkpoint>,
    _driver: Driver,
    _leases: Leases,
}

impl HarnessLiveConnection {
    pub(crate) async fn next(
        &mut self,
    ) -> Result<Option<crate::observe::harness_live::Frame>, Error> {
        use crate::observe::harness_live::{Checkpoint, Frame};
        tokio::time::timeout(Duration::from_secs(6), async {
            let frame = loop {
                if let Some(newline) = self.pending.iter().position(|&v| v == b'\n') {
                    let raw: Vec<_> = self.pending.drain(..=newline).collect();
                    break serde_json::from_slice::<Frame>(&raw).map_err(|_| Error::Malformed)?;
                }
                let Some(next) = self.body.frame().await else {
                    return if self.pending.is_empty() {
                        Ok(None)
                    } else {
                        Err(Error::Malformed)
                    };
                };
                let next = next.map_err(|_| Error::Unavailable)?;
                if let Some(data) = next.data_ref() {
                    if self.pending.len() + data.len() > 64 * 1024 {
                        return Err(Error::Malformed);
                    }
                    self.pending.extend_from_slice(data);
                }
            };
            if frame.v != 1
                || frame.node != self.node
                || frame.session != self.session
                || !frame.valid_after(self.checkpoint.as_ref())
            {
                return Err(Error::Malformed);
            }
            if !frame.page.gap {
                if let Some(offset) = frame.read_through() {
                    self.checkpoint = Some(Checkpoint {
                        incarnation: frame.page.incarnation.clone(),
                        offset,
                    });
                }
            }
            Ok(Some(frame))
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

pub(crate) enum StreamUpdate {
    Page(crate::observe_collector_decode::DecodedPage, bool),
    Heartbeat(crate::observe_collector_store::Cursor),
}

pub(crate) struct EventConnection {
    incoming: hyper::body::Incoming,
    pending: Vec<u8>,
    node: String,
    _driver: Driver,
    _leases: Leases,
}

impl EventConnection {
    pub(crate) async fn next(&mut self) -> Result<StreamUpdate, Error> {
        use crate::observe_event_stream::{Frame, FRAME_BYTES};
        tokio::time::timeout(Duration::from_secs(10), async {
            let frame = loop {
                if let Some(newline) = self.pending.iter().position(|b| *b == b'\n') {
                    if newline >= FRAME_BYTES {
                        return Err(Error::Malformed);
                    }
                    let line: Vec<_> = self.pending.drain(..=newline).collect();
                    break serde_json::from_slice::<Frame>(&line).map_err(|_| Error::Malformed)?;
                }
                let next = self
                    .incoming
                    .frame()
                    .await
                    .ok_or(Error::Unavailable)?
                    .map_err(|_| Error::Unavailable)?;
                if let Some(data) = next.data_ref() {
                    if self.pending.len() + data.len() > 2 * FRAME_BYTES {
                        return Err(Error::Malformed);
                    }
                    self.pending.extend_from_slice(data);
                }
            };
            match frame {
                Frame::Denied => Err(Error::Denied),
                Frame::Page { page, boundary } => {
                    let bytes = serde_json::to_vec(&page).map_err(|_| Error::Malformed)?;
                    let page = crate::observe_collector_decode::decode_page(&bytes)
                        .map_err(|_| Error::Malformed)?;
                    if page.page.node != self.node
                        || (boundary
                            && (!page.page.events.is_empty()
                                || page.page.gaps.is_empty()
                                || page.page.has_more))
                    {
                        return Err(Error::Malformed);
                    }
                    Ok(StreamUpdate::Page(page, boundary))
                }
                Frame::Heartbeat {
                    node,
                    epoch,
                    scope,
                    next,
                } if node == self.node => Ok(StreamUpdate::Heartbeat(
                    crate::observe_collector_store::Cursor {
                        epoch: Some(epoch),
                        scope: Some(scope),
                        next,
                    },
                )),
                Frame::Heartbeat { .. } => Err(Error::Malformed),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

#[cfg(feature = "mc-contracts")]
impl Source {
    pub(crate) async fn messaging_channel(
        &self,
        addr: std::net::SocketAddr,
    ) -> Option<tonic::transport::Channel> {
        if self.relay.is_some() || !self.supported || self.server_name != self.node {
            return None;
        }
        let mut config = (**self.connector.as_ref()?.config()).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from(self.server_name.clone()).ok()?;
        tonic::transport::Endpoint::from_static("http://messaging.invalid")
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(8))
            .connect_with_connector(tower::service_fn(move |_| {
                let tls = tls.clone();
                let name = name.clone();
                async move {
                    let tcp = tokio::net::TcpStream::connect(addr).await?;
                    tls.connect(name, tcp)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
            .ok()
    }
}
impl Client {
    fn projection_now(&self) -> Instant {
        #[cfg(test)]
        if let Some(clock) = &self.projection_clock {
            return *clock.lock().unwrap();
        }
        Instant::now()
    }

    pub fn new(config: &Config) -> Result<Self, Error> {
        let (chain, key) = credentials(&config.client_cert, &config.client_key)?;
        let mut entries = serde_json::Map::new();
        for source in config
            .sources
            .iter()
            .filter(|s| s.relay.is_none() && !s.outbound_only)
        {
            let mut entry = serde_json::json!({"address":source.address,"allow":[]});
            if let Some(pin) = &source.pin {
                entry["pin"] = serde_json::json!(pin);
            }
            if let Some(ca) = &source.ca {
                entry["ca"] = serde_json::json!(ca);
                entry["identities"] = serde_json::json!([source.identity]);
            }
            entries.insert(source.node.clone(), entry);
        }
        let direct_peers = Arc::new(
            PeersMap::load_from_json(&serde_json::Value::Object(entries).to_string())
                .map_err(|_| Error::Configuration)?,
        );
        let mut sources = Vec::new();
        for config_source in &config.sources {
            let supported = config_source.relay.is_some() || !config_source.outbound_only;
            let mut server_name = config_source.node.clone();
            let (peer, connector, ca_anchor_sha256) = if !supported {
                (None, None, None)
            } else {
                let mut entry = serde_json::json!({"allow":[]});
                if let Some(relay) = &config_source.relay {
                    server_name = crate::observe_relay::identity_node(&relay.hub)
                        .ok_or(Error::Configuration)?;
                    entry["address"] = serde_json::json!(relay.address);
                    if let Some(ca) = &relay.ca {
                        entry["ca"] = serde_json::json!(ca);
                        entry["identities"] = serde_json::json!([relay.hub]);
                    } else {
                        entry["pin"] = serde_json::json!(relay.hub);
                    }
                }
                let peers = if config_source.relay.is_some() {
                    Arc::new(
                        PeersMap::load_from_json(
                            &serde_json::json!({server_name.clone(): entry}).to_string(),
                        )
                        .map_err(|_| Error::Configuration)?,
                    )
                } else {
                    direct_peers.clone()
                };
                let peer = peers
                    .get_peer_config(&server_name)
                    .ok_or(Error::Configuration)?;
                // These digests and anchors came from the same loaded CA bytes. The
                // connector can prove one particular anchor only for a single-anchor source.
                let ca_anchor_sha256 = match (
                    peers.get_ca_anchors(&server_name),
                    peers.discovery_roots(&server_name),
                ) {
                    (Some([_]), [sha256]) if config_source.relay.is_none() => Some(*sha256),
                    _ => None,
                };
                let connector = crate::fed::make_tls_connector_with_credentials(
                    chain.clone(),
                    key.clone(),
                    &peer,
                    peers,
                )
                .map_err(|_| Error::Configuration)?;
                (Some(peer), Some(connector), ca_anchor_sha256)
            };
            sources.push(Source {
                node: config_source.node.clone(),
                labels: config_source.labels,
                supported,
                server_name,
                relay: config_source.relay.as_ref().map(|r| {
                    crate::observe_collector_store::RelayOrigin {
                        hub: r.hub.clone(),
                        leaf: r.leaf.clone(),
                    }
                }),
                peer,
                connector,
                ca_anchor_sha256,
                slot: Arc::new(Semaphore::new(1)),
                effect_slot: Arc::new(Semaphore::new(1)),
                harness_live_slot: Arc::new(Semaphore::new(1)),
                event_stream_slot: Arc::new(Semaphore::new(1)),
                event_stream_supported: AtomicBool::new(false),
                last_start: Mutex::new(None),
                text_unsupported_at: Mutex::new(None),
                projection_cooldown: Mutex::new(None),
            });
        }
        Ok(Self {
            #[cfg(feature = "mc-contracts")]
            origin: crate::node::node_name_from_cert(&chain[0]).ok(),
            sources,
            slots: Arc::new(Semaphore::new(8)),
            harness_live_slots: Arc::new(Semaphore::new(4)),
            event_stream_slots: Arc::new(Semaphore::new(config.sources.len())),
            observe_poll_interval: Duration::from_millis(config.observe_poll_ms),
            snapshot_interval: Duration::from_secs(30),
            #[cfg(test)]
            projection_clock: None,
        })
    }

    pub(crate) async fn event_stream(
        &self,
        index: usize,
        cursor: &crate::observe_collector_store::Cursor,
    ) -> Result<EventConnection, Error> {
        let source = self.sources.get(index).ok_or(Error::Configuration)?;
        if !source.supported || source.relay.is_some() {
            return Err(Error::Unsupported);
        }
        let leases = Leases {
            _global: self
                .event_stream_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Pending)?,
            _node: source
                .event_stream_slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Pending)?,
        };
        let mut url = reqwest::Url::parse(&format!(
            "https://collector.invalid{}",
            crate::observe_event_stream::PATH,
        ))
        .map_err(|_| Error::Configuration)?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("v", "2")
                .append_pair("limit", "200")
                .append_pair("labels", if source.labels { "true" } else { "false" })
                .append_pair("after", &cursor.next.to_string());
            if let Some(epoch) = &cursor.epoch {
                query.append_pair("epoch", epoch);
            }
            if let Some(scope) = &cursor.scope {
                query.append_pair("scope", scope);
            }
        }
        let request = hyper::Request::get(format!(
            "{}?{}",
            url.path(),
            url.query().unwrap_or_default()
        ))
        .header("host", &source.server_name)
        .header(crate::observe_export::REPLY_ID_HEADER, "1")
        .body(Full::new(Bytes::new()))
        .map_err(|_| Error::Configuration)?;
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tls, leases) = connect_peer(source, leases).await?;
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder.max_buf_size(16 * 1024);
            let (mut sender, connection) = builder
                .handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|_| Error::Unavailable)?;
            let driver = Driver(tokio::spawn(async {
                let _ = connection.await;
            }));
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Error::Unavailable)?;
            match response.status() {
                hyper::StatusCode::NOT_FOUND | hyper::StatusCode::NOT_IMPLEMENTED => {
                    return Err(Error::Unsupported);
                }
                hyper::StatusCode::FORBIDDEN | hyper::StatusCode::UNAUTHORIZED => {
                    return Err(Error::Denied);
                }
                hyper::StatusCode::TOO_MANY_REQUESTS => {
                    let seconds = response
                        .headers()
                        .get("retry-after")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(2)
                        .clamp(2, 60);
                    return Err(Error::RateLimited(seconds));
                }
                hyper::StatusCode::OK => {}
                _ => return Err(Error::Unavailable),
            }
            if response
                .headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                != Some("application/x-ndjson")
                || response
                    .headers()
                    .get("content-encoding")
                    .is_some_and(|v| v != "identity")
            {
                return Err(Error::Malformed);
            }
            Ok(EventConnection {
                incoming: response.into_body(),
                pending: Vec::new(),
                node: source.node.clone(),
                _driver: driver,
                _leases: leases,
            })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub async fn snapshot(
        &self,
        index: usize,
    ) -> Result<crate::observe_export::ExportSnapshot, Error> {
        self.snapshot_with_gate(index, true).await
    }

    pub(crate) async fn revalidate_snapshot(
        &self,
        index: usize,
    ) -> Result<crate::observe_export::ExportSnapshot, Error> {
        self.snapshot_with_gate(index, false).await
    }

    async fn snapshot_with_gate(
        &self,
        index: usize,
        paced: bool,
    ) -> Result<crate::observe_export::ExportSnapshot, Error> {
        let source = self.sources.get(index).ok_or(Error::Configuration)?;
        let path = format!("/fed/v2/observe/snapshot?v=2&labels={}", source.labels);
        let bytes = self.get_with_gate(index, path, paced, None).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)
    }

    pub async fn events(
        &self,
        index: usize,
        epoch: Option<&str>,
        scope: Option<&str>,
        after: i64,
    ) -> Result<crate::observe_export::ExportPage, Error> {
        Ok(self.events_decoded(index, epoch, scope, after).await?.page)
    }

    pub(crate) async fn events_decoded(
        &self,
        index: usize,
        epoch: Option<&str>,
        scope: Option<&str>,
        after: i64,
    ) -> Result<crate::observe_collector_decode::DecodedPage, Error> {
        let source = self.sources.get(index).ok_or(Error::Configuration)?;
        let mut url = reqwest::Url::parse("https://collector.invalid/fed/v2/observe/events")
            .map_err(|_| Error::Configuration)?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("v", "2")
                .append_pair("after", &after.to_string())
                .append_pair("limit", "200")
                .append_pair("labels", if source.labels { "true" } else { "false" });
            if let Some(epoch) = epoch {
                query.append_pair("epoch", epoch);
            }
            if let Some(scope) = scope {
                query.append_pair("scope", scope);
            }
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let bytes = self.get(index, path).await?;
        crate::observe_collector_decode::decode_page(&bytes).map_err(|_| Error::Malformed)
    }

    /// Resolve one lane from the authenticated page already read for this source index.
    /// Callers must use a page admitted by the existing observation transport.
    pub fn resolve_history_origin(
        &self,
        index: usize,
        metadata: &crate::observe_export::ExportPage,
        thread: &str,
    ) -> Option<crate::observe::history_membership::SourceIdentity> {
        use crate::observe::history_membership::{AuthenticatedOrigin, SourceIdentity, StreamKind};
        let source = self.sources.get(index)?;
        if !metadata
            .events
            .iter()
            .any(|event| event.thread_id.as_deref() == Some(thread))
        {
            return None;
        }
        let provenance = if source.relay.is_some() {
            AuthenticatedOrigin::Relayed { leaf: &source.node }
        } else {
            AuthenticatedOrigin::Direct(&source.node)
        };
        provenance.bind(SourceIdentity {
            origin: metadata.node.clone(),
            source: thread.to_owned(),
            stream: StreamKind::Xmsg,
            incarnation: metadata.epoch.clone(),
        })
    }

    /// Read one already authorized thread from its authenticated observation origin.
    /// The versioned export is the capability witness; a legacy route may be absent.
    pub async fn history_from_origin(
        &self,
        identity: &crate::observe::history_membership::SourceIdentity,
        query: &crate::observe_export::HistoryQuery,
    ) -> Result<crate::observe_export::HistoryExport, Error> {
        use crate::observe::history_membership::StreamKind;
        query.validate().map_err(|_| Error::Configuration)?;
        if identity.stream != StreamKind::Xmsg || identity.source != query.thread {
            return Err(Error::Configuration);
        }
        let index = self
            .sources
            .iter()
            .position(|source| source.node == identity.origin)
            .ok_or(Error::Unavailable)?;
        let mut url = reqwest::Url::parse("https://collector.invalid/fed/v2/observe/history")
            .map_err(|_| Error::Configuration)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("v", &query.v.to_string())
                .append_pair("thread", &query.thread)
                .append_pair("limit", &query.limit.to_string());
            if let Some(before) = &query.before {
                pairs.append_pair("before", before);
            }
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let bytes = self.get_with_gate(index, path, false, None).await?;
        let page: crate::observe_export::HistoryExport =
            serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        page.validate(&identity.origin, query)
            .map_err(|_| Error::Malformed)?;
        if page.epoch != identity.incarnation {
            return Err(Error::StaleCursor);
        }
        Ok(page)
    }

    pub async fn reply_text(
        &self,
        node: &str,
        message_id: &str,
        after: Option<i64>,
    ) -> Result<crate::observe_export::ExportRepliesResponse, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        let mut url = reqwest::Url::parse("https://collector.invalid/fed/v2/observe/reply")
            .map_err(|_| Error::Configuration)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("v", "2")
                .append_pair("message_id", message_id);
            if let Some(after) = after {
                pairs.append_pair("after", &after.to_string());
            }
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let bytes = self.get_with_gate(index, path, false, None).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)
    }

    pub async fn public_reply_text(
        &self,
        node: &str,
        message_id: &str,
        after: Option<i64>,
        private_counterparty: crate::mission_control::public_projection::PrivateCounterparty,
    ) -> Result<crate::observe_export::PublicRepliesResponse, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        let mut url = reqwest::Url::parse("https://collector.invalid/fed/v2/observe/reply")
            .map_err(|_| Error::Configuration)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("v", "2")
                .append_pair("message_id", message_id)
                .append_pair("audience", "public")
                .append_pair(
                    "private_counterparty",
                    match private_counterparty {
                        crate::mission_control::public_projection::PrivateCounterparty::Label => {
                            "label"
                        }
                        crate::mission_control::public_projection::PrivateCounterparty::Masked => {
                            "masked"
                        }
                    },
                );
            if let Some(after) = after {
                pairs.append_pair("after", &after.to_string());
            }
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let bytes = self.get_with_gate(index, path, false, None).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)
    }

    /// One message's captured body, fetched on demand and never stored here. Like
    /// `reply_text`, it bypasses the poller's start gate.
    pub async fn message_body(
        &self,
        node: &str,
        message_id: &str,
    ) -> Result<crate::message_body::ExportMessageBodyResponse, Error> {
        let bytes = self.message_body_bytes(node, message_id, false).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)
    }

    pub(crate) async fn public_message_body(
        &self,
        node: &str,
        message_id: &str,
    ) -> Result<crate::message_body::PublicMessageBodyResponse, Error> {
        let bytes = self.message_body_bytes(node, message_id, true).await?;
        let response: crate::message_body::PublicMessageBodyResponse =
            serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        response
            .valid_for(node, message_id)
            .then_some(response)
            .ok_or(Error::Malformed)
    }

    async fn message_body_bytes(
        &self,
        node: &str,
        message_id: &str,
        public: bool,
    ) -> Result<Vec<u8>, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        let mut url = reqwest::Url::parse("https://collector.invalid/fed/v2/observe/message")
            .map_err(|_| Error::Configuration)?;
        url.query_pairs_mut()
            .append_pair("v", "2")
            .append_pair("message_id", message_id);
        if public {
            url.query_pairs_mut().append_pair("audience", "public");
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        self.get_with_gate(index, path, false, None).await
    }

    /// One origin's bodies and exact replies in one request (direct or relayed).
    /// Wait for local admission before making a single wire request.
    pub(crate) async fn texts(
        &self,
        node: &str,
        items: &[crate::observe_texts::TextQuery],
    ) -> Result<crate::observe_texts::TextsResponse, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        let unsupported = &self.sources[index].text_unsupported_at;
        if unsupported
            .lock()
            .map_err(|_| Error::Unavailable)?
            .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
        {
            return Err(Error::Unsupported);
        }
        let body = serde_json::to_vec(&crate::observe_texts::TextsRequest {
            v: 2,
            items: items.to_vec(),
        })
        .map_err(|_| Error::Configuration)?;
        let bytes = match self
            .request_bounded(
                index,
                "/fed/v2/observe/texts".into(),
                false,
                Some(body),
                crate::observe_texts::RESPONSE_BYTES + 4096,
                None,
            )
            .await
        {
            Err(error @ (Error::EndpointNotFound | Error::Unsupported)) => {
                *unsupported.lock().map_err(|_| Error::Unavailable)? = Some(Instant::now());
                return Err(error);
            }
            other => other?,
        };
        let response: crate::observe_texts::TextsResponse =
            serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        let matched = response.items.len() == items.len()
            && response
                .items
                .iter()
                .zip(items)
                .all(|(result, query)| result.answers(query));
        if response.v != 2 || response.node != node || !matched {
            return Err(Error::Malformed);
        }
        Ok(response)
    }

    pub(crate) async fn harness_live(
        &self,
        node: &str,
        harness: crate::observe::harness_live::Harness,
        mut query: crate::observe::harness_live::Query,
    ) -> Result<HarnessLiveConnection, Error> {
        let source = self
            .sources
            .iter()
            .find(|s| s.node == node)
            .ok_or(Error::Configuration)?;
        if !source.supported || source.relay.is_some() {
            return Err(Error::Unsupported);
        }
        let leases = Leases {
            _global: self
                .harness_live_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Pending)?,
            _node: source
                .harness_live_slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Pending)?,
        };
        use crate::observe::harness_live::{Harness, CLAUDE_PATH, CODEX_PATH};
        let mut request = hyper::Request::post(match harness {
            Harness::Codex => CODEX_PATH,
            Harness::Claude => CLAUDE_PATH,
        })
        .header("host", &source.server_name)
        .header("content-type", "application/json");
        if std::mem::take(&mut query.selection.timestamps) {
            request = request.header(crate::observe::harness_live::TIMESTAMPS_HEADER, "1");
        }
        let request = request
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&query).map_err(|_| Error::Configuration)?,
            )))
            .map_err(|_| Error::Configuration)?;
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tls, leases) =
                connect_peer(source, leases)
                    .await
                    .map_err(|error| match error {
                        Error::Unavailable => Error::LiveConnect,
                        other => other,
                    })?;
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder.max_buf_size(16 * 1024);
            let (mut sender, connection) = builder
                .handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|_| Error::LiveSourceResponse)?;
            let driver = Driver(tokio::spawn(async {
                let _ = connection.await;
            }));
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Error::LiveSourceResponse)?;
            match response.status() {
                hyper::StatusCode::NOT_FOUND => return Err(Error::Unsupported),
                hyper::StatusCode::FORBIDDEN => return Err(Error::Denied),
                hyper::StatusCode::TOO_MANY_REQUESTS => return Err(Error::RateLimited(2)),
                hyper::StatusCode::CONFLICT => {
                    return Err(
                        match response
                            .headers()
                            .get(crate::observe::harness_live::OPEN_REFUSAL_HEADER)
                            .and_then(|value| value.to_str().ok())
                        {
                            Some("stale-witness") => Error::LiveStaleWitness,
                            Some("no-witness") => Error::LiveWitnessMissing,
                            Some("replacement") => Error::LiveReplacement,
                            _ => Error::LiveSourceResponse,
                        },
                    );
                }
                hyper::StatusCode::OK => {}
                _ => return Err(Error::LiveSourceResponse),
            }
            if response
                .headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                != Some("application/x-ndjson")
                || response
                    .headers()
                    .get("content-encoding")
                    .is_some_and(|v| v != "identity")
            {
                return Err(Error::Malformed);
            }
            Ok(HarnessLiveConnection {
                body: response.into_body(),
                pending: Vec::new(),
                node: node.into(),
                session: query.selection.session,
                checkpoint: query.selection.checkpoint,
                _driver: driver,
                _leases: leases,
            })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub(crate) async fn harness_transcript(
        &self,
        node: &str,
        query: &crate::harness_transcript::Query,
        before_retry: impl FnOnce() -> Result<(), Error>,
    ) -> Result<crate::transcript::Page, Error> {
        retry_read_once(|| self.harness_transcript_once(node, query), before_retry).await
    }

    async fn harness_transcript_once(
        &self,
        node: &str,
        query: &crate::harness_transcript::Query,
    ) -> Result<crate::transcript::Page, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        const PATH: &str = "/fed/v2/observe/harness-transcript";
        let body = serde_json::to_vec(query).map_err(|_| Error::Configuration)?;
        let bytes = match self
            .get_with_gate(index, PATH.into(), false, Some(body))
            .await
        {
            Err(Error::LegacyHarnessTranscript)
                if query.newest_first
                    && query.cursor.is_none()
                    && query.live_before.is_none()
                    && query.expected.is_none() =>
            {
                let mut legacy = query.clone();
                legacy.newest_first = false;
                let body = serde_json::to_vec(&legacy).map_err(|_| Error::Configuration)?;
                self.get_with_gate(index, PATH.into(), false, Some(body))
                    .await?
            }
            result => result?,
        };
        let page = crate::transcript::decode_wire_page(&bytes).map_err(|_| Error::Malformed)?;
        if page.newest_first != query.newest_first
            && (!query.newest_first || query.cursor.is_some() || query.live_before.is_some())
        {
            return Err(Error::Malformed);
        }
        Ok(page)
    }

    /// One remote executor call, `POST /fed/v2/executor/call` on a direct source. The answer
    /// body is returned whole; `Err` means no answer arrived.
    pub(crate) async fn executor_call(
        &self,
        node: &str,
        body: &serde_json::Value,
    ) -> Result<Vec<u8>, Error> {
        self.executor_request(node, body, None).await
    }

    pub(crate) async fn executor_effect(
        &self,
        node: &str,
        body: &serde_json::Value,
        pre_write: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Vec<u8>, crate::mission_control::executor_wire::ExchangeError> {
        self.executor_guarded(node, body, true, None, pre_write)
            .await
    }

    pub(crate) async fn executor_effect_tracked(
        &self,
        node: &str,
        body: &serde_json::Value,
        phase: tokio::sync::watch::Sender<crate::mission_control::executor_wire::TransportPhase>,
        pre_write: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Vec<u8>, crate::mission_control::executor_wire::ExchangeError> {
        self.executor_guarded(node, body, true, Some(phase), pre_write)
            .await
    }

    pub(crate) async fn executor_guarded_read(
        &self,
        node: &str,
        body: &serde_json::Value,
        pre_write: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Vec<u8>, crate::mission_control::executor_wire::ExchangeError> {
        self.executor_guarded(node, body, false, None, pre_write)
            .await
    }

    async fn executor_guarded(
        &self,
        node: &str,
        body: &serde_json::Value,
        effect_slot: bool,
        phase: Option<
            tokio::sync::watch::Sender<crate::mission_control::executor_wire::TransportPhase>,
        >,
        pre_write: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Vec<u8>, crate::mission_control::executor_wire::ExchangeError> {
        use crate::mission_control::executor_wire::ExchangeError;
        let effect = Arc::new(GuardedWrite {
            effect_slot,
            phase,
            pre_write: Box::new(pre_write),
            written: AtomicBool::new(false),
            withdrawn: AtomicBool::new(false),
        });
        self.executor_request(node, body, Some(effect.clone()))
            .await
            .map_err(|_| {
                if effect.written.load(Ordering::Relaxed) {
                    ExchangeError::Ambiguous
                } else if effect.withdrawn.load(Ordering::Relaxed) {
                    ExchangeError::Withdrawn
                } else {
                    ExchangeError::Unreachable
                }
            })
    }

    async fn executor_request(
        &self,
        node: &str,
        body: &serde_json::Value,
        effect: Option<Arc<GuardedWrite>>,
    ) -> Result<Vec<u8>, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        let path = if self.sources[index].relay.is_some() {
            if effect.is_some() || body["call"]["request"]["verb"] != "list" {
                return Err(Error::Configuration);
            }
            "/fed/v2/observe/executor-list".into()
        } else {
            "/fed/v2/executor/call".into()
        };
        let limit = if body["call"]["request"]["verb"] == "pane" {
            crate::executor_forward::MAX_PANE_REPLY_BYTES
        } else {
            crate::executor_forward::MAX_REPLY_BYTES + 1024
        };
        let body = serde_json::to_vec(body).map_err(|_| Error::Configuration)?;
        self.request_bounded(index, path, false, Some(body), limit, effect)
            .await
    }

    pub(crate) async fn public_override_status(
        &self,
        node: &str,
        body: serde_json::Value,
    ) -> Result<crate::public_selection::OverrideStatus, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node && source.relay.is_none())
            .ok_or(Error::Unsupported)?;
        let bytes = serde_json::to_vec(&body).map_err(|_| Error::Configuration)?;
        let response = self
            .request_bounded(
                index,
                "/fed/v2/observe/public-override-status".into(),
                false,
                Some(bytes),
                4096,
                None,
            )
            .await?;
        serde_json::from_slice(&response).map_err(|_| Error::Malformed)
    }

    pub(crate) fn has_label_source(&self, node: Option<&str>) -> bool {
        self.sources
            .iter()
            .any(|s| s.relay.is_none() && s.labels && node.is_none_or(|n| n == s.node))
    }

    pub(crate) async fn set_owner_label(
        &self,
        request: &crate::labels::management::Request,
        pre_write: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<serde_json::Value, &'static str> {
        let index = self
            .sources
            .iter()
            .position(|s| s.node == request.edit.node && s.labels && s.relay.is_none())
            .ok_or("unsupported")?;
        let bytes = serde_json::to_vec(request).map_err(|_| "invalid")?;
        let effect = Arc::new(GuardedWrite {
            effect_slot: true,
            phase: None,
            pre_write: Box::new(pre_write),
            written: AtomicBool::new(false),
            withdrawn: AtomicBool::new(false),
        });
        let response = self
            .request_bounded(
                index,
                "/fed/v2/observe/label".into(),
                false,
                Some(bytes),
                4096,
                Some(effect.clone()),
            )
            .await
            .map_err(|_| {
                if effect.written.load(Ordering::Relaxed) {
                    "unknown"
                } else {
                    "unavailable"
                }
            })?;
        serde_json::from_slice(&response).map_err(|_| "unknown")
    }

    /// Sends one MC-source public selection override to a direct peer (`relay.is_none()`).
    /// Relayed leaves are refused locally; post-write transport errors map to `Ambiguous`.
    pub(crate) async fn public_override(
        &self,
        node: &str,
        body: &serde_json::Value,
    ) -> Result<Vec<u8>, crate::mission_control::executor_wire::ExchangeError> {
        use crate::mission_control::executor_wire::ExchangeError;
        let Some(index) = self
            .sources
            .iter()
            .position(|source| source.node == node && source.relay.is_none())
        else {
            return Err(ExchangeError::Unreachable);
        };
        let Ok(bytes) = serde_json::to_vec(body) else {
            return Err(ExchangeError::Unreachable);
        };
        let effect = Arc::new(GuardedWrite {
            effect_slot: false,
            phase: None,
            pre_write: Box::new(|| true),
            written: AtomicBool::new(false),
            withdrawn: AtomicBool::new(false),
        });
        self.request_bounded(
            index,
            "/fed/v2/observe/public-override".into(),
            false,
            Some(bytes),
            4096,
            Some(effect.clone()),
        )
        .await
        .map_err(|_| {
            if effect.written.load(Ordering::Relaxed) {
                ExchangeError::Ambiguous
            } else {
                ExchangeError::Unreachable
            }
        })
    }

    /// One remote `list` poll. A sustained local admission stall publishes an unavailable view
    /// on the fifth skipped cycle, without refreshing the last observation timestamp.
    pub(crate) async fn poll_remote_executor(
        &self,
        poller: &mut crate::mission_control::executor_wire::ExecutorPoller,
        remote: &crate::mission_control::executor_wire::RemoteExecutorConfig,
        now_ms: i64,
    ) -> Option<crate::mission_control::executor_wire::ExecutorView> {
        use crate::mission_control::executor_wire::{remote_reply, ExecutorPoller};
        let request_id = poller.next_request_id();
        let body = remote.call_body(ExecutorPoller::list_request(&request_id));
        let answer = match self.executor_call(&remote.node, &body).await {
            Err(Error::Pending) => return poller.remote_busy(now_ms),
            answer => answer.map_err(|_| ()),
        };
        Some(poller.view(&request_id, remote_reply(answer), now_ms))
    }

    pub(crate) fn harness_origin(&self, node: &str) -> Option<String> {
        use sha2::{Digest, Sha256};
        let source = self
            .sources
            .iter()
            .find(|source| source.node == node && source.supported)?;
        if source.relay.is_some() {
            return None;
        }
        let peer = source.peer.as_ref()?;
        let route = self.harness_route(node)?;
        let bytes = if let Some(pin) = peer.pin.as_deref() {
            serde_json::to_vec(&(node, route, crate::fed::normalize_pin(pin))).ok()?
        } else {
            let anchor = source.ca_anchor_sha256?;
            let [identity] = peer.identities.as_deref()? else {
                return None;
            };
            if identity.contains('*')
                || crate::node::node_name_from_uri(identity).ok().as_deref() != Some(node)
            {
                return None;
            }
            // The direct connector requires that literal URI SAN on a chain to this anchor.
            serde_json::to_vec(&(
                "xmsg.mc.scoped-harness-origin.ca.v1",
                node,
                route,
                hex::encode(anchor),
                identity,
            ))
            .ok()?
        };
        Some(hex::encode(Sha256::digest(bytes)))
    }

    pub(crate) fn harness_route(&self, node: &str) -> Option<String> {
        let source = self
            .sources
            .iter()
            .find(|source| source.node == node && source.supported)?;
        let peer = source.peer.as_ref()?;
        Some(match &source.relay {
            Some(relay) => format!("relay:{}:{}:{}", relay.hub, relay.leaf, peer.address),
            None => format!("direct:{}:{}", source.server_name, peer.address),
        })
    }

    async fn get(&self, index: usize, path: String) -> Result<Vec<u8>, Error> {
        self.get_with_gate(index, path, true, None).await
    }

    async fn get_with_gate(
        &self,
        index: usize,
        path: String,
        enforce_poll_gate: bool,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let limit = if body.is_some() {
            crate::transcript::WIRE_PAGE_BYTES
        } else {
            256 * 1024
        };
        self.request_bounded(index, path, enforce_poll_gate, body, limit, None)
            .await
    }

    async fn request_bounded(
        &self,
        index: usize,
        path: String,
        enforce_poll_gate: bool,
        body: Option<Vec<u8>>,
        response_limit: usize,
        effect: Option<Arc<GuardedWrite>>,
    ) -> Result<Vec<u8>, Error> {
        let source = self.sources.get(index).ok_or(Error::Configuration)?;
        if !source.supported {
            return Err(Error::Unsupported);
        }
        let body_read = path.starts_with("/fed/v2/observe/message?");
        let reply_transport_ids = source.relay.is_none()
            && (path.starts_with("/fed/v2/observe/events?")
                || path.starts_with("/fed/v2/observe/snapshot?"));
        let direct_snapshot =
            source.relay.is_none() && path.starts_with("/fed/v2/observe/snapshot?");
        let text_batch = path == "/fed/v2/observe/texts";
        let harness = path == "/fed/v2/observe/harness-transcript";
        let resumable_read = harness || text_batch;
        let versioned_harness = harness
            && body.as_ref().is_some_and(|body| {
                serde_json::from_slice::<crate::harness_transcript::Query>(body)
                    .is_ok_and(|query| query.newest_first)
            });
        let projection_poll = enforce_poll_gate
            || direct_snapshot
            || path == "/fed/v2/observe/executor-list"
            || (path == "/fed/v2/executor/call"
                && !effect.as_ref().is_some_and(|write| write.effect_slot));
        let path = if source.relay.is_some() && text_batch {
            format!("/fed/v2/observe/texts/relay/{}", source.node)
        } else if source.relay.is_some() {
            path.replacen(
                "/fed/v2/observe/",
                &format!("/fed/v2/observe/relay/{}/", source.node),
                1,
            )
        } else {
            path
        };
        let source_slot = if effect.as_ref().is_some_and(|write| write.effect_slot) {
            &source.effect_slot
        } else {
            &source.slot
        };
        let leases = if text_batch {
            tokio::time::timeout(Duration::from_secs(5), async {
                let node = source_slot
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let global = self
                    .slots
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::Unavailable)?;
                Ok(Leases {
                    _node: node,
                    _global: global,
                })
            })
            .await
            .map_err(|_| Error::Pending)??
        } else {
            Leases {
                _node: source_slot
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Pending)?,
                _global: self
                    .slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Pending)?,
            }
        };
        if projection_poll
            && source
                .projection_cooldown
                .lock()
                .map_err(|_| Error::Unavailable)?
                .is_some_and(|until| self.projection_now() < until)
        {
            return Err(Error::Pending);
        }
        if enforce_poll_gate {
            let mut last = source.last_start.lock().map_err(|_| Error::Unavailable)?;
            let now = self.projection_now();
            if last.is_some_and(|last| now.duration_since(last) < self.observe_poll_interval) {
                return Err(Error::Pending);
            }
            *last = Some(now);
        }
        tokio::time::timeout(Duration::from_secs(5), async move {
            let (mut tls, _leases) = connect_peer(source, leases).await?;
            // TLS handshakes write to the socket before any request can be sent.
            tls.get_mut().0.effect = effect.clone();
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder.max_buf_size(16 * 1024);
            let (mut sender, connection) = builder
                .handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|_| Error::Unavailable)?;
            let mut request = if body.is_some() {
                hyper::Request::post(path).header("content-type", "application/json")
            } else {
                hyper::Request::get(path)
            }
            .header("host", &source.server_name);
            if reply_transport_ids {
                request = request.header(crate::observe_export::REPLY_ID_HEADER, "1");
            }
            if direct_snapshot {
                request = request
                    .header(crate::observe_export::LABEL_HEADER, "1")
                    .header(crate::observe_export::TRANSCRIPT_PAGE_HEADER, "1")
                    .header(crate::observe_export::SESSION_METADATA_HEADER, "1")
                    .header(crate::observe_export::CUSTOM_TITLE_HEADER, "1");
            }
            let request = request
                .body(Full::new(Bytes::from(body.unwrap_or_default())))
                .map_err(|_| Error::Configuration)?;
            let read_response = async move {
                let response = sender.send_request(request).await.map_err(|error| {
                    if resumable_read && interrupted_read(&error) {
                        Error::ReadInterrupted
                    } else {
                        Error::Unavailable
                    }
                })?;
                if direct_snapshot && response.status() == hyper::StatusCode::OK {
                    let supported = response
                        .headers()
                        .get(crate::observe_event_stream::CAPABILITY_HEADER)
                        .is_some_and(|version| version == "1");
                    source
                        .event_stream_supported
                        .store(supported, Ordering::Release);
                }
                if response.status() == hyper::StatusCode::CONFLICT {
                    return Err(Error::StaleCursor);
                }
                if response.status() == hyper::StatusCode::FORBIDDEN {
                    if body_read
                        && response
                            .headers()
                            .get(crate::message_body::CAPTURE_DISABLED_HEADER)
                            .is_some_and(|value| value == "disabled")
                    {
                        return Err(Error::CaptureDisabled);
                    }
                    return Err(Error::Denied);
                }
                if response.status() == hyper::StatusCode::TOO_MANY_REQUESTS
                    || (projection_poll
                        && response.status() == hyper::StatusCode::OK
                        && response.headers().contains_key("retry-after"))
                {
                    let seconds = response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(2)
                        .clamp(2, 60);
                    if projection_poll {
                        let until = self.projection_now() + Duration::from_secs(seconds);
                        let mut cooldown = source
                            .projection_cooldown
                            .lock()
                            .map_err(|_| Error::Unavailable)?;
                        *cooldown = Some(cooldown.map_or(until, |previous| previous.max(until)));
                    }
                    return Err(Error::RateLimited(seconds));
                }
                if response.status() == hyper::StatusCode::NOT_FOUND
                    && (text_batch || source.relay.is_none())
                {
                    return Err(Error::EndpointNotFound);
                }
                if versioned_harness && response.status() == hyper::StatusCode::BAD_REQUEST {
                    return Err(Error::LegacyHarnessTranscript);
                }
                if source.relay.is_some() {
                    if response.status() == hyper::StatusCode::NOT_IMPLEMENTED {
                        return Err(Error::Unsupported);
                    }
                    if response.status() == hyper::StatusCode::BAD_REQUEST {
                        return Err(Error::Malformed);
                    }
                }
                if response.status() != hyper::StatusCode::OK {
                    return Err(Error::Unavailable);
                }
                if response
                    .headers()
                    .get("content-encoding")
                    .is_some_and(|v| v != "identity")
                {
                    return Err(Error::Malformed);
                }
                Limited::new(response.into_body(), response_limit)
                    .collect()
                    .await
                    .map(|body| body.to_bytes().to_vec())
                    .map_err(|error| {
                        if resumable_read && interrupted_read(error.as_ref()) {
                            Error::ReadInterrupted
                        } else {
                            Error::Malformed
                        }
                    })
            };
            if effect.is_some() {
                // Drop the connection inline and keep TLS shutdown writes out of the witness.
                let drive = async move {
                    let _ = connection.without_shutdown().await;
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    result = read_response => result,
                    () = drive => unreachable!(),
                }
            } else {
                let _driver = Driver(tokio::spawn(async move {
                    let _ = connection.await;
                }));
                read_response.await
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

#[cfg(test)]
#[path = "observe_collector_net_tests.rs"]
pub(crate) mod tests;
