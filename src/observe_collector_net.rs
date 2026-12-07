use crate::fed::{PeerConfig, PeersMap};
use crate::observe_collector_auth::AuthConfig;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::Read;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEFAULT_RETENTION_AFTER_INACTIVE_SECS: u64 = 7 * 86_400;
pub const MAX_RETENTION_AFTER_INACTIVE_SECS: u64 = 365 * 86_400;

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
    #[error("collector configuration: mission_control.executor.{0} was replaced by {1}")]
    ApprovalSettingRenamed(&'static str, &'static str),
    #[error("observation exporter unavailable")]
    Unavailable,
    #[error("observation endpoint not found/unsupported or misconfigured")]
    EndpointNotFound,
    #[error("harness transcript cursor must be reset")]
    StaleCursor,
    #[error("observation exporter timed out")]
    Timeout,
    #[error("observation grant denied")]
    Denied,
    #[error("observation request pending")]
    Pending,
    #[error("outbound-only observation is unsupported")]
    Unsupported,
    #[error("invalid observation response")]
    Malformed,
    #[error("observation exporter rate limited")]
    RateLimited(u64),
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
        if (config.auth.is_none() && config.mission_control.is_none())
            || config.sources.len() > 64
            || config.retention_after_inactive_secs > MAX_RETENTION_AFTER_INACTIVE_SECS
        {
            return Err(Error::Configuration);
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
                .validate_remote_executors(|node| {
                    sources
                        .iter()
                        .any(|s| s.node == node && s.relay.is_none() && !s.outbound_only)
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
    slot: Arc<Semaphore>,
    last_start: Mutex<Option<Instant>>,
}

pub struct Client {
    pub sources: Vec<Source>,
    slots: Arc<Semaphore>,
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

async fn resolve_with_leases(
    leases: Leases,
    lookup: impl FnOnce() -> std::io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<(Vec<std::net::SocketAddr>, Leases), Error> {
    let (resolved, leases) = tokio::task::spawn_blocking(move || (lookup(), leases))
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok((resolved.map_err(|_| Error::Unavailable)?, leases))
}

impl Client {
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
            let (peer, connector) = if !supported {
                (None, None)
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
                let connector = crate::fed::make_tls_connector_with_credentials(
                    chain.clone(),
                    key.clone(),
                    &peer,
                    peers,
                )
                .map_err(|_| Error::Configuration)?;
                (Some(peer), Some(connector))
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
                slot: Arc::new(Semaphore::new(1)),
                last_start: Mutex::new(None),
            });
        }
        Ok(Self {
            sources,
            slots: Arc::new(Semaphore::new(8)),
        })
    }

    pub async fn snapshot(
        &self,
        index: usize,
    ) -> Result<crate::observe_export::ExportSnapshot, Error> {
        let source = self.sources.get(index).ok_or(Error::Configuration)?;
        let path = format!("/fed/v2/observe/snapshot?v=2&labels={}", source.labels);
        let bytes = self.get(index, path).await?;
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

    /// One message's captured body, fetched on demand and never stored here. Like
    /// `reply_text`, it bypasses the poller's start gate.
    pub async fn message_body(
        &self,
        node: &str,
        message_id: &str,
    ) -> Result<crate::message_body::ExportMessageBodyResponse, Error> {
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
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let bytes = self.get_with_gate(index, path, false, None).await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)
    }

    pub(crate) async fn harness_transcript(
        &self,
        node: &str,
        query: &crate::harness_transcript::Query,
    ) -> Result<crate::transcript::Page, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node)
            .ok_or(Error::Configuration)?;
        let body = serde_json::to_vec(query).map_err(|_| Error::Configuration)?;
        let bytes = self
            .get_with_gate(
                index,
                "/fed/v2/observe/harness-transcript".into(),
                false,
                Some(body),
            )
            .await?;
        crate::transcript::decode_wire_page(&bytes).map_err(|_| Error::Malformed)
    }

    /// One remote executor call, `POST /fed/v2/executor/call` on a direct source. The answer
    /// body is returned whole; `Err` means no answer arrived.
    pub(crate) async fn executor_call(
        &self,
        node: &str,
        body: &serde_json::Value,
    ) -> Result<Vec<u8>, Error> {
        let index = self
            .sources
            .iter()
            .position(|source| source.node == node && source.relay.is_none())
            .ok_or(Error::Configuration)?;
        let body = serde_json::to_vec(body).map_err(|_| Error::Configuration)?;
        // The executor's reply bound plus the route's wrapper.
        let limit = crate::executor_forward::MAX_REPLY_BYTES + 1024;
        self.request_bounded(
            index,
            "/fed/v2/executor/call".into(),
            false,
            Some(body),
            limit,
        )
        .await
    }

    /// One remote `list` poll. `None` publishes nothing this cycle: the source's one slot was
    /// busy with an observation request, which says nothing about the node's executor.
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
            Err(Error::Pending) => return None,
            answer => answer.map_err(|_| ()),
        };
        Some(poller.view(&request_id, remote_reply(answer), now_ms))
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
        self.request_bounded(index, path, enforce_poll_gate, body, limit)
            .await
    }

    async fn request_bounded(
        &self,
        index: usize,
        path: String,
        enforce_poll_gate: bool,
        body: Option<Vec<u8>>,
        response_limit: usize,
    ) -> Result<Vec<u8>, Error> {
        let source = self.sources.get(index).ok_or(Error::Configuration)?;
        if !source.supported {
            return Err(Error::Unsupported);
        }
        let path = if source.relay.is_some() {
            path.replacen(
                "/fed/v2/observe/",
                &format!("/fed/v2/observe/relay/{}/", source.node),
                1,
            )
        } else {
            path
        };
        let leases = Leases {
            _node: source
                .slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Pending)?,
            _global: self
                .slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Pending)?,
        };
        if enforce_poll_gate {
            let mut last = source.last_start.lock().map_err(|_| Error::Unavailable)?;
            let now = Instant::now();
            if last.is_some_and(|last| now.duration_since(last) < Duration::from_secs(2)) {
                return Err(Error::Pending);
            }
            *last = Some(now);
        }
        tokio::time::timeout(Duration::from_secs(5), async move {
            let peer = source.peer.as_ref().ok_or(Error::Configuration)?;
            let address = peer.address.clone();
            // The leases stay with an uncancellable system resolver until it finishes.
            let (addresses, _leases) = resolve_with_leases(leases, move || {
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
            let name = ServerName::try_from(source.server_name.clone())
                .map_err(|_| Error::Configuration)?;
            let tls = source
                .connector
                .as_ref()
                .ok_or(Error::Configuration)?
                .connect(name, tcp)
                .await
                .map_err(|_| Error::Unavailable)?;
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder.max_buf_size(16 * 1024);
            let (mut sender, connection) = builder
                .handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|_| Error::Unavailable)?;
            let _driver = Driver(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let request = if body.is_some() {
                hyper::Request::post(path).header("content-type", "application/json")
            } else {
                hyper::Request::get(path)
            }
            .header("host", &source.server_name)
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|_| Error::Configuration)?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Error::Unavailable)?;
            if response.status() == hyper::StatusCode::CONFLICT {
                return Err(Error::StaleCursor);
            }
            if response.status() == hyper::StatusCode::FORBIDDEN {
                return Err(Error::Denied);
            }
            if response.status() == hyper::StatusCode::TOO_MANY_REQUESTS {
                let seconds = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2)
                    .clamp(2, 60);
                return Err(Error::RateLimited(seconds));
            }
            if source.relay.is_some() {
                if response.status() == hyper::StatusCode::NOT_IMPLEMENTED {
                    return Err(Error::Unsupported);
                }
                if response.status() == hyper::StatusCode::BAD_REQUEST {
                    return Err(Error::Malformed);
                }
            } else if response.status() == hyper::StatusCode::NOT_FOUND {
                return Err(Error::EndpointNotFound);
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
                .map_err(|_| Error::Malformed)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

#[cfg(test)]
#[path = "observe_collector_net_tests.rs"]
pub(crate) mod tests;
