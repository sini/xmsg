use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UnixStream;

use super::acceptable_ip;
use crate::fed::IpCidr;

const STATUS_PATH: &str = "/localapi/v0/status";
const LOCAL_HOST: &str = "local-tailscaled.sock";
const DEADLINE: Duration = Duration::from_secs(2);
const BODY_CAP: usize = 4 * 1024 * 1024;
const PEER_CAP: usize = 1024;

const IPV4_NETWORK: u32 = u32::from_be_bytes([100, 64, 0, 0]);
const IPV4_MASK: u32 = !0 << 22;
const IPV6_NETWORK: u128 = 0xfd7a_115c_a1e0_0000_0000_0000_0000_0000;
const IPV6_MASK: u128 = !0 << 80;
const IPV4_PREFIX: IpCidr = IpCidr::V4 {
    net: IPV4_NETWORK,
    mask: IPV4_MASK,
};
const IPV6_PREFIX: IpCidr = IpCidr::V6 {
    net: IPV6_NETWORK,
    mask: IPV6_MASK,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TailnetConfig {
    #[serde(default)]
    pub enabled: bool,
    provider: Provider,
    ports: Vec<u16>,
    tailscale: TailscaleConfig,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Provider {
    Tailscale,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct TailscaleConfig {
    tags: BTreeSet<String>,
    #[serde(default = "default_socket")]
    socket: PathBuf,
    #[serde(default, deserialize_with = "deserialize_prefixes")]
    prefixes: Option<Vec<IpCidr>>,
}

fn default_socket() -> PathBuf {
    let path = if cfg!(target_os = "macos") {
        "/var/run/tailscaled.socket"
    } else {
        "/var/run/tailscale/tailscaled.sock"
    };
    path.into()
}

fn default_poll_interval() -> u64 {
    30
}

fn deserialize_prefixes<'de, D: Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Vec<IpCidr>>, D::Error> {
    let values = Vec::<String>::deserialize(decoder)?;
    values
        .iter()
        .map(|value| {
            if !value.contains('/') {
                return Err(de::Error::custom("tailnet prefixes must be CIDRs"));
            }
            IpCidr::parse(value).map_err(|_| de::Error::custom("invalid tailnet CIDR"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

impl TailnetConfig {
    pub fn validate(&self, ttl_secs: u64) -> Result<(), String> {
        if !(1..=4).contains(&self.ports.len())
            || self.ports.contains(&0)
            || self.ports.iter().collect::<BTreeSet<_>>().len() != self.ports.len()
        {
            return Err("'discovery.tailnet.ports' needs 1 to 4 distinct non-zero ports".into());
        }
        if !(5..=600).contains(&self.poll_interval_secs) || self.poll_interval_secs >= ttl_secs {
            return Err("'discovery.tailnet.poll_interval_secs' needs 5 to 600 seconds and must be less than 'discovery.ttl_secs'".into());
        }
        if self.tailscale.tags.is_empty()
            || self
                .tailscale
                .tags
                .iter()
                .any(|tag| tag.trim().is_empty() || tag.contains('*'))
        {
            return Err(
                "'discovery.tailnet.tailscale.tags' needs nonempty exact tags without wildcards"
                    .into(),
            );
        }
        if self
            .tailscale
            .prefixes
            .as_ref()
            .is_some_and(|prefixes| prefixes.is_empty() || !prefixes.iter().all(provider_subset))
        {
            return Err("'discovery.tailnet.tailscale.prefixes' needs nonempty CIDRs within the Tailscale address ranges".into());
        }
        if self.tailscale.socket.as_os_str().is_empty()
            || self
                .tailscale
                .socket
                .as_os_str()
                .as_encoded_bytes()
                .contains(&0)
        {
            return Err("'discovery.tailnet.tailscale.socket' needs a Unix socket path".into());
        }
        Ok(())
    }

    pub fn same_scope(&self, other: &Self) -> bool {
        self.provider == other.provider && self.tailscale.tags == other.tailscale.tags
    }

    pub fn allows(&self, addr: SocketAddr) -> bool {
        self.ports.contains(&addr.port()) && self.allows_ip(addr.ip())
    }

    fn allows_ip(&self, ip: IpAddr) -> bool {
        let provider = match ip {
            IpAddr::V4(_) => &IPV4_PREFIX,
            IpAddr::V6(_) => &IPV6_PREFIX,
        };
        acceptable_ip(ip)
            && provider.contains(&ip)
            && self
                .tailscale
                .prefixes
                .as_ref()
                .is_none_or(|prefixes| prefixes.iter().any(|prefix| prefix.contains(&ip)))
    }
}

fn provider_subset(prefix: &IpCidr) -> bool {
    match *prefix {
        IpCidr::V4 { net, mask } => {
            mask & IPV4_MASK == IPV4_MASK && net & IPV4_MASK == IPV4_NETWORK
        }
        IpCidr::V6 { net, mask } => {
            mask & IPV6_MASK == IPV6_MASK && net & IPV6_MASK == IPV6_NETWORK
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TailnetPeer {
    pub ips: Vec<IpAddr>,
    pub online: bool,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TailnetSnapshot {
    pub peers: Vec<TailnetPeer>,
    pub listed_raw: usize,
    pub version: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TailnetError {
    Unavailable,
    Denied,
    MalformedOrOversized,
}

pub trait TailnetPeerSource: Send + Sync {
    fn poll_peers(&self) -> impl Future<Output = Result<TailnetSnapshot, TailnetError>> + Send;
}

pub struct TailscaleLocalSource {
    socket: PathBuf,
}

impl TailscaleLocalSource {
    pub fn from_config(config: &TailnetConfig) -> Self {
        Self {
            socket: config.tailscale.socket.clone(),
        }
    }
}

impl TailnetPeerSource for TailscaleLocalSource {
    async fn poll_peers(&self) -> Result<TailnetSnapshot, TailnetError> {
        tokio::time::timeout(DEADLINE, poll_socket(&self.socket))
            .await
            .map_err(|_| TailnetError::Unavailable)?
    }
}

fn socket_error(error: std::io::Error) -> TailnetError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        TailnetError::Denied
    } else {
        TailnetError::Unavailable
    }
}

async fn poll_socket(socket: &Path) -> Result<TailnetSnapshot, TailnetError> {
    let stream = UnixStream::connect(socket).await.map_err(socket_error)?;
    poll_http(stream).await
}

async fn poll_http(
    stream: impl AsyncRead + AsyncWrite + Unpin,
) -> Result<TailnetSnapshot, TailnetError> {
    let malformed = |_| TailnetError::MalformedOrOversized;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(malformed)?;
    let request = Request::builder()
        .method("GET")
        .uri(STATUS_PATH)
        .header(hyper::header::HOST, LOCAL_HOST)
        .header(hyper::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .expect("static tailscaled request");
    let reply = async {
        let response = sender.send_request(request).await.map_err(malformed)?;
        match response.status() {
            StatusCode::FORBIDDEN => return Err(TailnetError::Denied),
            StatusCode::OK => {}
            _ => return Err(TailnetError::Unavailable),
        }
        let body = Limited::new(response.into_body(), BODY_CAP)
            .collect()
            .await
            .map_err(|_| TailnetError::MalformedOrOversized)?
            .to_bytes();
        parse_snapshot(&body)
    };
    tokio::pin!(reply);
    {
        // A complete reply can be ready when the peer closes the one-shot connection.
        let connection = connection.without_shutdown();
        tokio::pin!(connection);
        tokio::select! {
            biased;
            result = &mut reply => return result,
            _ = &mut connection => {}
        }
    }
    // Dropping the driver closes the socket and fails any incomplete response channel.
    reply.await
}

#[derive(Deserialize)]
struct RawStatus {
    #[serde(rename = "Peer", deserialize_with = "deserialize_peers")]
    peers: Vec<TailnetPeer>,
    #[serde(rename = "Version", default, deserialize_with = "deserialize_version")]
    version: Option<String>,
}

#[derive(Deserialize)]
struct RawPeer {
    #[serde(rename = "TailscaleIPs", deserialize_with = "deserialize_ips")]
    ips: Vec<IpAddr>,
    #[serde(rename = "Online")]
    online: bool,
    #[serde(rename = "Tags", default, deserialize_with = "deserialize_tags")]
    tags: Vec<String>,
}

fn deserialize_ips<'de, D: Deserializer<'de>>(decoder: D) -> Result<Vec<IpAddr>, D::Error> {
    Ok(Option::<Vec<IpAddr>>::deserialize(decoder)?.unwrap_or_default())
}

fn deserialize_tags<'de, D: Deserializer<'de>>(decoder: D) -> Result<Vec<String>, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    Ok(value
        .as_array()
        .and_then(|tags| {
            tags.iter()
                .map(|tag| tag.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .unwrap_or_default())
}

fn deserialize_version<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<String>, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    Ok(value
        .as_str()
        .filter(|version| {
            !version.is_empty()
                && version.len() <= 128
                && version.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .map(str::to_owned))
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }

        decoder.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn deserialize_peers<'de, D: Deserializer<'de>>(decoder: D) -> Result<Vec<TailnetPeer>, D::Error> {
    struct PeersVisitor;

    impl<'de> Visitor<'de> for PeersVisitor {
        type Value = Vec<TailnetPeer>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded peer map")
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut peers = Vec::new();
            while map.next_key::<IgnoredAny>()?.is_some() {
                if peers.len() >= PEER_CAP {
                    return Err(de::Error::custom("too many tailnet peers"));
                }
                let Object(peer) = map.next_value::<Object<RawPeer>>()?;
                peers.push(TailnetPeer {
                    ips: peer.ips,
                    online: peer.online,
                    tags: peer.tags,
                });
            }
            Ok(peers)
        }
    }

    decoder.deserialize_any(PeersVisitor)
}

fn parse_snapshot(body: &[u8]) -> Result<TailnetSnapshot, TailnetError> {
    let Object(raw) = serde_json::from_slice::<Object<RawStatus>>(body)
        .map_err(|_| TailnetError::MalformedOrOversized)?;
    Ok(TailnetSnapshot {
        listed_raw: raw.peers.len(),
        peers: raw.peers,
        version: raw.version,
    })
}

pub fn expand_snapshot(
    snapshot: &TailnetSnapshot,
    config: &TailnetConfig,
) -> (Vec<SocketAddr>, usize) {
    let mut addrs = BTreeSet::new();
    let mut out_of_scope = 0;
    for peer in &snapshot.peers {
        if !peer.online
            || !peer
                .tags
                .iter()
                .any(|tag| config.tailscale.tags.contains(tag))
        {
            out_of_scope += 1;
            continue;
        }
        let allowed = || peer.ips.iter().copied().filter(|ip| config.allows_ip(*ip));
        let ipv4 = allowed().filter(IpAddr::is_ipv4).min();
        let ipv6 = allowed().filter(IpAddr::is_ipv6).min();
        if ipv4.is_none() && ipv6.is_none() {
            out_of_scope += 1;
            continue;
        }
        for ip in [ipv4, ipv6].into_iter().flatten() {
            for &port in &config.ports {
                addrs.insert(SocketAddr::new(ip, port));
            }
        }
    }
    (addrs.into_iter().collect(), out_of_scope)
}

#[cfg(test)]
#[path = "tailnet_tests.rs"]
mod tests;
