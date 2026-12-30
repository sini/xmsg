use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tracing::{debug, info};

use crate::attachments;
use crate::client::wire::AttachmentRef;
use crate::error::AppError;
use crate::inbox::{self, DeliveryResponse};
use crate::storage::{self, MessageRecord};

#[derive(Deserialize)]
struct WireErrorResponse {
    #[serde(default)]
    error: String,
    detail: String,
}

#[derive(Deserialize)]
struct WireMessageError {
    #[serde(flatten)]
    legacy: WireErrorResponse,
    resolution_failure: Option<crate::resolution_failure::ResolutionFailure>,
}

fn message_error(
    status: StatusCode,
    bytes: &[u8],
    selector: Option<(&str, &str)>,
) -> Result<WireErrorResponse, AppError> {
    let error: WireMessageError = serde_json::from_slice(bytes)
        .map_err(|_| AppError::ServiceUnavailable(format!("Remote returned status {status}")))?;
    if let Some(page) = error.resolution_failure {
        if page.status() != (status, error.legacy.error.as_str())
            || !selector.is_some_and(|(label, node)| page.matches_selector(label, node))
        {
            return Err(AppError::Unavailable("invalid remote label refusal".into()));
        }
        return Err(AppError::LabelResolution(Box::new(page)));
    }
    Ok(error.legacy)
}

#[cfg(test)]
#[test]
fn remote_label_failures_are_bound_to_the_send_and_authenticated_node() {
    let node = "alice.lab";
    let addresses = (1..3)
        .map(|n| format!("11111111-1111-4111-8111-{n:012}@{node}"))
        .collect();
    let refusal = crate::resolution_failure::ambiguous("review", addresses, "reader", false);
    let mut payload = refusal.frame();
    payload["detail"] = json!("unverified-remote-detail");
    let bytes = serde_json::to_vec(&payload).unwrap();
    let selector = Some(("review", node));
    let received = message_error(StatusCode::CONFLICT, &bytes, selector)
        .err()
        .unwrap();
    assert_eq!(received.resolution_failure(), refusal.resolution_failure());
    assert!(!received.detail().contains("unverified-remote-detail"));
    for (status, target) in [
        (StatusCode::NOT_FOUND, selector),
        (StatusCode::CONFLICT, None),
        (StatusCode::CONFLICT, Some(("other", node))),
        (StatusCode::CONFLICT, Some(("review", "bob.lab"))),
    ] {
        assert!(
            matches!(
                message_error(status, &bytes, target),
                Err(AppError::Unavailable(_))
            ),
            "unbound remote label detail"
        );
    }
    payload["error"] = json!("conflict");
    assert!(matches!(
        message_error(
            StatusCode::CONFLICT,
            &serde_json::to_vec(&payload).unwrap(),
            selector
        ),
        Err(AppError::Unavailable(_))
    ));
    let legacy = message_error(
        StatusCode::CONFLICT,
        br#"{"error":"ambiguous","detail":"two addresses"}"#,
        selector,
    )
    .unwrap();
    assert_eq!(
        decode_federated_send_error(StatusCode::CONFLICT, legacy, 4096).detail(),
        "two addresses"
    );
}

/// The header marking a send routed by a cached location as live-only (gate v0 C9). It
/// belongs to one delivery attempt, not to the message: the same message, re-resolved, is
/// sent again without it.
pub const LIVE_ONLY_HEADER: &str = "xmsg-live-only";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LabelSelection {
    pub id: String,
    pub witness: String,
}

// -----------------------------------------------------------------------------
// Peers Configuration & File Format
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities: Option<Vec<String>>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_labels: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_transcript: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_public: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_public_overrides: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Vec<String>>,
    #[serde(default)]
    pub leaf: bool,
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial: Option<String>,
}

fn parse_observe_flag(
    obj: &serde_json::Map<String, Value>,
    allow: &[String],
    field: &str,
) -> Result<bool, String> {
    let Some(value) = obj.get(field) else {
        return Ok(false);
    };
    let flag = value
        .as_bool()
        .ok_or_else(|| format!("'{field}' must be a boolean"))?;
    if !allow.iter().any(|op| op == "observe") {
        return Err(format!("'{field}' requires observe in 'allow'"));
    }
    Ok(flag)
}

/// Peer rights that forward to this node's executor; each is off unless listed, and each
/// requires `observe` in the same entry.
pub const EXECUTOR_RIGHTS: [&str; 5] = [
    "executor_observe",
    "execute",
    "approve",
    "live_view",
    "pane",
];

/// Every `allow` item this version acts on. The list stays open at load, so a skewed binary
/// still starts; `check-peers` and `doctor` warn for any other item, which grants nothing.
pub const KNOWN_ALLOW: [&str; 12] = [
    "send",
    "reply",
    "list",
    "forward",
    "relayed",
    "relay",
    "observe",
    "executor_observe",
    "execute",
    "approve",
    "live_view",
    "pane",
];

impl PeerConfig {
    pub fn is_outbound(&self) -> bool {
        self.dial.as_deref() == Some("outbound")
    }

    pub(crate) fn polls_inbox(&self, leaf: bool) -> bool {
        !self.is_observe_only() && !self.has_placeholder_address() && (leaf || self.is_outbound())
    }

    pub fn is_observe_only(&self) -> bool {
        self.allow.len() == 1 && self.allow[0] == "observe"
    }

    pub(crate) fn has_placeholder_address(&self) -> bool {
        let Ok(address) = self.address.parse::<axum::http::uri::Authority>() else {
            return false;
        };
        let host = address.host().strip_suffix('.').unwrap_or(address.host());
        !address.as_str().contains('@')
            && (!address.as_str().contains(':') || address.port_u16().is_some())
            && host
                .rsplit('.')
                .next()
                .is_some_and(|label| label.eq_ignore_ascii_case("invalid"))
    }

    pub(crate) fn is_inbound_placeholder(&self) -> bool {
        !self.leaf && self.has_placeholder_address()
    }
}

/// Filter-entry prefixes from before XA2. An entry starting with one of these and `:` is
/// refused at load, naming the form that replaced it. The list is enumerated, not a
/// `<word>:<rest>` shape, so `anon:<from>` stays admitted.
const RETIRED_FILTER_KINDS: [&str; 6] = ["svc", "session", "claude", "agy", "pi", "http"];

fn check_filter_entry(peer: &str, field: &str, entry: &str) -> Result<(), String> {
    if entry.is_empty() {
        return Err(format!("peer '{peer}': empty '{field}' entry"));
    }
    if let Some((kind, rest)) = entry.split_once(':') {
        if RETIRED_FILTER_KINDS.contains(&kind) {
            return Err(format!(
                "peer '{peer}': '{field}' entry '{entry}' uses the retired '{kind}:' form; \
                 filters match a service name or an instance ID itself (e.g. '{rest}'){}",
                if field == "principals" {
                    ", or 'anon:<from>'"
                } else {
                    ""
                }
            ));
        }
    }
    Ok(())
}

/// The service name or instance ID a filter matches for a resolved target. Instance labels
/// are never matched.
fn target_filter_key(target: &crate::http::ResolvedTarget) -> &str {
    match target {
        crate::http::ResolvedTarget::Svc(s) => s
            .name
            .as_deref()
            .unwrap_or_else(|| s.session_id.strip_prefix("svc:").unwrap_or(&s.session_id)),
        crate::http::ResolvedTarget::Codex(_, s) => &s.session_id,
        crate::http::ResolvedTarget::Claude(s, _)
        | crate::http::ResolvedTarget::Agy(s)
        | crate::http::ResolvedTarget::Pi(s)
        | crate::http::ResolvedTarget::ParkedCodex { session: s, .. }
        | crate::http::ResolvedTarget::Parked { session: s, .. }
        | crate::http::ResolvedTarget::SubagentInTurn { session: s, .. }
        | crate::http::ResolvedTarget::SubagentFallback { session: s, .. } => &s.session_id,
    }
}

pub(crate) fn target_matches_allowlist(
    target: &crate::http::ResolvedTarget,
    targets: &[String],
) -> bool {
    let key = target_filter_key(target);
    targets.iter().any(|t| t == key)
}

/// Before resolution: could `target_ref` name an allowed target? The ref is read in the
/// destination's grammar (`http::resolve_target`): an instance ID or a name, with no kind
/// prefix (A3, B4). A `svc:`, `session:` or harness-prefixed ref is not a ref there, so it
/// matches no entry here (an entry carrying such a prefix is refused at load).
pub(crate) fn target_ref_could_match(target_ref: &str, targets: &[String]) -> bool {
    targets.iter().any(|t| t == target_ref)
}

/// The key a sender is filtered and rate-limited by: its service name, its instance ID, or
/// `anon:<from>`.
pub(crate) fn origin_filter_key(origin: &storage::Origin) -> String {
    match origin.key() {
        Some(key) => key.to_string(),
        None => format!("anon:{}", origin.label.as_deref().unwrap_or_default()),
    }
}

/// Does a `principals` filter admit this sender? It matches the service name, the
/// instance ID, or `anon:<from>`.
pub(crate) fn principal_allowed(origin: &storage::Origin, principals: &[String]) -> bool {
    principals.contains(&origin_filter_key(origin))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|e| format!("invalid IP in CIDR '{s}': {e}"))?;
            let prefix: u32 = prefix_str
                .parse()
                .map_err(|e| format!("invalid prefix in CIDR '{s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("prefix /{prefix} out of bounds for IPv4 in '{s}'"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        (!0u32) << (32 - prefix)
                    };
                    let net = u32::from(v4) & mask;
                    Ok(IpCidr::V4 { net, mask })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("prefix /{prefix} out of bounds for IPv6 in '{s}'"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        (!0u128) << (128 - prefix)
                    };
                    let net = u128::from(v6) & mask;
                    Ok(IpCidr::V6 { net, mask })
                }
            }
        } else {
            let ip: IpAddr = s
                .parse()
                .map_err(|e| format!("invalid IP address '{s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(IpCidr::V4 {
                    net: u32::from(v4),
                    mask: !0u32,
                }),
                IpAddr::V6(v6) => Ok(IpCidr::V6 {
                    net: u128::from(v6),
                    mask: !0u128,
                }),
            }
        }
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let canonical_ip = match ip {
            IpAddr::V4(v4) => IpAddr::V4(*v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    IpAddr::V4(v4)
                } else {
                    IpAddr::V6(*v6)
                }
            }
        };
        match (self, canonical_ip) {
            (IpCidr::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == *net,
            (IpCidr::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == *net,
            _ => false,
        }
    }
}

pub fn check_peer_source(peer_cfg: &PeerConfig, remote_ip: &IpAddr) -> Result<(), AppError> {
    if let Some(ref from_list) = peer_cfg.from {
        let mut allowed = false;
        for cidr_str in from_list {
            if let Ok(cidr) = IpCidr::parse(cidr_str) {
                if cidr.contains(remote_ip) {
                    allowed = true;
                    break;
                }
            }
        }
        if !allowed {
            return Err(AppError::PeerRejected(format!(
                "remote IP {remote_ip} not allowed by peer 'from' CIDR rules"
            )));
        }
    }
    Ok(())
}

pub fn uri_matches_identity(uri: &str, pattern: &str) -> bool {
    if let Some(prefix_base) = pattern.strip_suffix("/*") {
        if uri.contains('?') || uri.contains('#') {
            return false;
        }
        let path_part = uri.split_once("://").map(|(_, p)| p).unwrap_or(uri);
        if path_part.contains("//") {
            return false;
        }
        for seg in path_part.split('/') {
            if seg == "." || seg == ".." {
                return false;
            }
        }
        let prefix_with_slash = format!("{prefix_base}/");
        let Some(rem) = uri.strip_prefix(&prefix_with_slash) else {
            return false;
        };
        !(rem.is_empty() || rem.ends_with('/'))
    } else {
        uri == pattern
    }
}

pub fn uri_matches_any_identity(uri: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| uri_matches_identity(uri, p))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubRule {
    pub pattern: String,
    pub allow: Vec<String>,
    pub observe_labels: bool,
    pub observe_transcript: bool,
    pub observe_public: bool,
    pub observe_public_overrides: bool,
    pub targets: Option<Vec<String>>,
    pub leaf: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubConfig {
    pub patterns: Vec<String>,
    pub pattern_cas: HashMap<String, PathBuf>,
    pub rules: Vec<HubRule>,
}

#[derive(Debug, Clone)]
pub struct AdmittedClient {
    pub canonical_name: String,
    pub uri: String,
    pub pin: String,
    pub config: PeerConfig,
    pub not_after: i64,
}

/// Matches a SPIFFE URI against an identity pattern.
/// Pattern matching is on the full SPIFFE URI with '*' matching exactly one path segment (no '/' inside).
/// Names compare exactly.
pub fn spiffe_uri_matches_pattern(uri: &str, pattern: &str) -> bool {
    let (Some(uri_body), Some(pat_body)) = (
        uri.strip_prefix("spiffe://"),
        pattern.strip_prefix("spiffe://"),
    ) else {
        return false;
    };
    if uri.contains('?') || uri.contains('#') {
        return false;
    }
    let u_segs: Vec<&str> = uri_body.split('/').collect();
    let p_segs: Vec<&str> = pat_body.split('/').collect();
    if u_segs.len() != p_segs.len() {
        return false;
    }
    for (u, p) in u_segs.iter().zip(p_segs.iter()) {
        if u.is_empty() || *u == "." || *u == ".." {
            return false;
        }
        if *p == "*" {
            continue;
        }
        if u != p {
            return false;
        }
    }
    true
}

/// Validates a SPIFFE URI pattern at configuration load time.
/// Wildcards are only supported as a single, entire path segment '*'.
pub fn validate_spiffe_pattern(pattern: &str) -> Result<(), String> {
    let Some(body) = pattern.strip_prefix("spiffe://") else {
        return Err(format!(
            "identity pattern '{pattern}' must start with 'spiffe://'"
        ));
    };
    if pattern.contains('?') || pattern.contains('#') {
        return Err(format!(
            "identity pattern '{pattern}' contains forbidden query/fragment"
        ));
    }
    let segs: Vec<&str> = body.split('/').collect();
    if segs.len() < 2 {
        return Err(format!(
            "identity pattern '{pattern}' must contain an authority and a path"
        ));
    }
    for seg in segs {
        if seg.is_empty() {
            return Err(format!(
                "identity pattern '{pattern}' contains an empty path segment"
            ));
        }
        if seg == "." || seg == ".." {
            return Err(format!(
                "identity pattern '{pattern}' contains relative path segments"
            ));
        }
        if seg.contains('*') && seg != "*" {
            return Err(format!("invalid identity pattern '{pattern}': wildcards only supported as a full segment '*'"));
        }
    }
    Ok(())
}

/// Returns true if an admission pattern and a rule pattern could match a common URI.
/// "Orphaned rule": defined as no admission pattern that could match any URI
/// the rule matches (segment-wise, where '*' meets a literal or '*').
pub fn patterns_compatible(admission: &str, rule: &str) -> bool {
    let (Some(adm_body), Some(rule_body)) = (
        admission.strip_prefix("spiffe://"),
        rule.strip_prefix("spiffe://"),
    ) else {
        return false;
    };
    let adm_segs: Vec<&str> = adm_body.split('/').collect();
    let rule_segs: Vec<&str> = rule_body.split('/').collect();
    if adm_segs.len() != rule_segs.len() {
        return false;
    }
    for (a, r) in adm_segs.iter().zip(rule_segs.iter()) {
        if *a != "*" && *r != "*" && a != r {
            return false;
        }
    }
    true
}

fn derivable_node_pairs(pattern: &str) -> Vec<(&str, &str)> {
    let segments: Vec<_> = pattern.split('/').skip(3).collect();
    if segments.len() != 4 {
        return Vec::new();
    }
    let mut result = Vec::new();
    for (first, second) in [("host", "user"), ("ns", "sa")] {
        if (segments[0] == first || segments[0] == "*")
            && (segments[2] == second || segments[2] == "*")
        {
            result.push((segments[3], segments[1]));
        }
    }
    result
}

fn overlapping_node_name(a: &str, b: &str) -> Option<String> {
    for (a_user, a_host) in derivable_node_pairs(a) {
        for (b_user, b_host) in derivable_node_pairs(b) {
            if (a_user == b_user || a_user == "*" || b_user == "*")
                && (a_host == b_host || a_host == "*" || b_host == "*")
            {
                let user = if a_user != "*" {
                    a_user
                } else if b_user != "*" {
                    b_user
                } else {
                    "user"
                };
                let host = if a_host != "*" {
                    a_host
                } else if b_host != "*" {
                    b_host
                } else {
                    "host"
                };
                return Some(format!("{user}.{host}"));
            }
        }
    }
    None
}

fn certificate_not_after(der: &[u8]) -> Result<i64, AppError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| AppError::PeerRejected("invalid certificate".into()))?;
    Ok(cert.validity().not_after.timestamp())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyPolicy {
    #[serde(default)]
    pub uris: Vec<String>,
    #[serde(default)]
    pub spkis: Vec<String>,
}

impl DenyPolicy {
    fn validate(&self) -> Result<(), String> {
        if self.uris.iter().any(|uri| uri.is_empty()) {
            return Err("deny.uris entries must be nonempty exact URI strings".into());
        }
        if self.spkis.iter().any(|pin| {
            pin.len() != 64
                || !pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err("deny.spkis entries must be 64 lowercase hexadecimal characters".into());
        }
        Ok(())
    }

    pub fn rejects(&self, pin: &str, uris: &[String]) -> bool {
        self.spkis
            .iter()
            .any(|denied| denied == &normalize_pin(pin))
            || uris.iter().any(|uri| self.uris.contains(uri))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionMode {
    Pin,
    Ca,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafAuthority {
    pub pin: String,
    pub uris: Vec<String>,
    pub not_after: i64,
    pub mode: AdmissionMode,
}

impl LeafAuthority {
    pub fn from_certificate(
        leaf: &CertificateDer<'_>,
        mode: AdmissionMode,
    ) -> Result<Self, AppError> {
        Ok(Self {
            pin: spki_sha256_from_der(leaf.as_ref()).map_err(AppError::Internal)?,
            uris: extract_uri_sans(leaf.as_ref()).map_err(AppError::Internal)?,
            not_after: certificate_not_after(leaf.as_ref())?,
            mode,
        })
    }

    pub fn check(&self, peers: &PeersMap) -> Result<(), AppError> {
        self.check_at(peers, UnixTime::now().as_secs() as i64)
    }

    pub fn check_at(&self, peers: &PeersMap, now: i64) -> Result<(), AppError> {
        if peers.deny.rejects(&self.pin, &self.uris) {
            return Err(AppError::PeerRejected("peer certificate is denied".into()));
        }
        if self.mode == AdmissionMode::Ca && now >= self.not_after {
            return Err(AppError::PeerRejected(
                "peer CA certificate has expired".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct PeersMap {
    pub deny: DenyPolicy,
    pub peers_by_name: HashMap<String, PeerConfig>,
    name_by_pin: HashMap<String, String>,
    grpc_addresses: HashMap<String, String>,
    ca_bundles_by_name: HashMap<String, Vec<rustls::pki_types::TrustAnchor<'static>>>,
    discovery_roots: HashMap<String, Vec<[u8; 32]>>,
    /// Entry key -> canonical node name, and back (B5's nickname translation).
    canonical_by_name: HashMap<String, String>,
    name_by_canonical: HashMap<String, String>,
    own_name: Option<String>,
    pub hub: Option<HubConfig>,
    hub_bundles: HashMap<PathBuf, Vec<rustls::pki_types::TrustAnchor<'static>>>,
    pub admitted_clients: Arc<std::sync::RwLock<HashMap<String, AdmittedClient>>>,
    pub default_route_peer: Option<String>,
    /// Transparent routing as a member: the designated hub and the policy routed senders
    /// are admitted by (`route` on the hub's entry).
    pub route: Option<Route>,
    /// Transparent routing as a hub: the entries this node relays between (`routed`).
    pub routed: std::collections::HashSet<String>,
    pub reverse_observe: crate::observe_relay::Config,
    pub(crate) owner_attested_send: crate::owner_attested_send::Policy,
    pub discovery: crate::discovery::Config,
    /// The pairing store revision this generation's authority was merged from.
    pub authority_revision: u64,
    /// This node's own SPKI device ID, when known from credentials or pairing grants.
    pub own_device_id: Option<crate::pairing::auth::DeviceId>,
    /// Active, non-removed manual pairing grants merged from the store snapshot.
    pub manual_grants: Vec<crate::pairing::auth::Grant>,
    /// Removed grant ID tombstones merged from the store snapshot.
    pub manual_removed: std::collections::HashSet<crate::pairing::auth::GrantId>,
    /// Blocked device IDs merged from the store snapshot.
    pub manual_blocked: std::collections::HashSet<crate::pairing::auth::DeviceId>,
    /// Persisted dial addresses for manually paired peers (`pairing_peer_addrs`).
    pub manual_addrs: std::collections::HashMap<crate::pairing::auth::DeviceId, String>,
    /// Local operator aliases for manually paired peers (`pairing_aliases`).
    pub manual_aliases: std::collections::HashMap<String, crate::pairing::auth::DeviceId>,
    /// Reverse lookup from device ID to local alias (`pairing_aliases`).
    pub manual_alias_by_id: std::collections::HashMap<crate::pairing::auth::DeviceId, String>,
    /// Shared generation token for §5.4 mark retirement.
    pub generation_token: Arc<crate::pairing::store::GenerationToken>,
}

/// Outcome of resolving a local pairing alias typed by a local user (`--node`, `@name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAliasResolution {
    /// Not a local pairing alias (never paired, or removed/blocked).
    NotLocalAlias,
    /// Active local pairing alias resolved to its canonical `xmsg-spki1:...` device ID.
    DeviceId(String),
    /// Colliding or expired local pairing alias; must be refused locally and never forwarded.
    Refused(String),
}

/// Transparent routing (a member's view): every member node is reached through the hub
/// entry `via`, and a message that hub relays from a member is admitted by this policy for
/// its original sender, never by the hub's own grant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Route {
    /// The designated hub's entry key.
    pub via: String,
    /// The canonical node names routed through the hub.
    pub members: Vec<String>,
    /// `send`, `reply` and/or `list`; empty denies every routed message and listing.
    pub allow: Vec<String>,
    /// Sender filters, as an entry's `principals`; empty admits every sender of a member.
    pub principals: Vec<String>,
    /// Local targets a routed sender may reach, as an entry's `targets`.
    pub targets: Option<Vec<String>>,
}

/// This node's own identity, for the peers loader's namespace checks.
#[derive(Debug, Clone)]
pub struct OwnNode {
    pub name: String,
    pub pin: Option<String>,
}

/// A peer entry's canonical node name: derived from its single CA identity, or from its
/// pin. A map built in code rather than by the loader may hold entries the rules refuse;
/// those keep their key as their name.
fn derive_canonical(peer: &PeerConfig) -> String {
    let derived = match (&peer.pin, &peer.identities) {
        (Some(pin), _) => crate::node::node_name_from_pin(pin).ok(),
        (None, Some(ids)) if ids.len() == 1 => crate::node::node_name_from_uri(&ids[0]).ok(),
        _ => None,
    };
    derived.unwrap_or_else(|| peer.name.clone())
}

/// A hub entry's `route`: `members` (canonical node names), `allow` (`send`, `reply`, `list`),
/// and the optional `principals` and `targets` filters.
fn parse_route(peer: &str, value: &Value) -> Result<Route, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| format!("peer '{peer}': 'route' must be an object"))?;
    let strings = |field: &str| -> Result<Option<Vec<String>>, String> {
        let Some(v) = obj.get(field) else {
            return Ok(None);
        };
        let arr = v
            .as_array()
            .ok_or_else(|| format!("peer '{peer}': 'route.{field}' must be an array"))?;
        arr.iter()
            .map(|v| {
                v.as_str().map(str::to_string).ok_or_else(|| {
                    format!("peer '{peer}': 'route.{field}' elements must be strings")
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    };
    for k in obj.keys() {
        if !matches!(k.as_str(), "members" | "allow" | "principals" | "targets") {
            return Err(format!("peer '{peer}': unknown field 'route.{k}'"));
        }
    }
    let members = strings("members")?.unwrap_or_default();
    if members.is_empty() {
        return Err(format!(
            "peer '{peer}': 'route.members' must name at least one node"
        ));
    }
    for m in &members {
        if m.is_empty() || m.contains(['*', '@']) || m.contains(char::is_whitespace) {
            return Err(format!(
                "peer '{peer}': 'route.members' entry '{m}' is not a node name"
            ));
        }
    }
    let allow = strings("allow")?.unwrap_or_default();
    if let Some(op) = allow
        .iter()
        .find(|op| !matches!(op.as_str(), "send" | "reply" | "list"))
    {
        return Err(format!(
            "peer '{peer}': 'route.allow' entry '{op}' is not 'send', 'reply' or 'list'"
        ));
    }
    let principals = strings("principals")?.unwrap_or_default();
    for p in &principals {
        check_filter_entry(peer, "route.principals", p)?;
    }
    let targets = strings("targets")?;
    for t in targets.iter().flatten() {
        check_filter_entry(peer, "route.targets", t)?;
    }
    Ok(Route {
        via: peer.to_string(),
        members,
        allow,
        principals,
        targets,
    })
}

/// Collects a JSON object's members in order, keeping duplicate keys, which
/// `serde_json::Value` would silently collapse to the last one.
struct Members(Vec<(String, serde_json::Value)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Members, A::Error> {
                let mut v = Vec::new();
                while let Some(kv) = m.next_entry()? {
                    v.push(kv);
                }
                Ok(Members(v))
            }
        }
        d.deserialize_map(V)
    }
}

impl PeersMap {
    pub fn new(peers: HashMap<String, PeerConfig>) -> Self {
        let mut map = Self::default();
        for (_, peer) in peers {
            let _ = map.insert(peer);
        }
        map
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn grpc_address(&self, name: &str) -> Option<&str> {
        let key = self
            .name_by_canonical
            .get(name)
            .map_or(name, String::as_str);
        self.grpc_addresses.get(key).map(String::as_str)
    }

    pub fn insert(&mut self, mut peer: PeerConfig) -> Result<(), String> {
        if self.peers_by_name.contains_key(&peer.name) {
            return Err(format!("duplicate peer name '{}'", peer.name));
        }
        if let Some(ref pin) = peer.pin {
            let norm_pin = normalize_pin(pin);
            peer.pin = Some(norm_pin.clone());
            self.name_by_pin.insert(norm_pin, peer.name.clone());
        }
        let canonical = derive_canonical(&peer);
        self.name_by_canonical
            .insert(canonical.clone(), peer.name.clone());
        self.canonical_by_name.insert(peer.name.clone(), canonical);
        self.peers_by_name.insert(peer.name.clone(), peer);
        Ok(())
    }

    pub fn insert_with_anchors(
        &mut self,
        mut peer: PeerConfig,
        anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
    ) -> Result<(), String> {
        if self.peers_by_name.contains_key(&peer.name) {
            return Err(format!("duplicate peer name '{}'", peer.name));
        }
        if let Some(ref pin) = peer.pin {
            let norm_pin = normalize_pin(pin);
            peer.pin = Some(norm_pin.clone());
            self.name_by_pin.insert(norm_pin, peer.name.clone());
        }
        let canonical = derive_canonical(&peer);
        self.name_by_canonical
            .insert(canonical.clone(), peer.name.clone());
        self.canonical_by_name.insert(peer.name.clone(), canonical);
        self.ca_bundles_by_name.insert(peer.name.clone(), anchors);
        self.peers_by_name.insert(peer.name.clone(), peer);
        Ok(())
    }

    pub fn set_default_route(&mut self, peer_name: &str) -> Result<(), String> {
        if !self.peers_by_name.contains_key(peer_name) {
            return Err(format!("unknown peer '{peer_name}'"));
        }
        if self.default_route_peer.is_some()
            && self.default_route_peer.as_deref() != Some(peer_name)
        {
            return Err(format!(
                "at most one peer may be marked 'default_route' (default route): found duplicate on '{peer_name}'"
            ));
        }
        self.default_route_peer = Some(peer_name.to_string());
        Ok(())
    }

    pub fn default_route_peer(&self) -> Option<&str> {
        self.default_route_peer.as_deref()
    }

    pub fn default_route_link(&self) -> Option<&PeerConfig> {
        self.default_route_peer
            .as_deref()
            .and_then(|p| self.get(p))
            .filter(|p| !p.is_observe_only())
    }

    /// The hub entry a send to the member node `node` is routed through.
    pub fn route_for(&self, node: &str) -> Option<&str> {
        let route = self.route.as_ref()?;
        (route.members.iter().any(|m| m == node)
            && self.get(&route.via).is_some_and(|p| !p.is_observe_only()))
        .then_some(route.via.as_str())
    }

    /// The route's member nodes this node lists through its hub: every member but itself and
    /// those it peers with directly, which are listed directly. None unless this node's route
    /// allows `list`: one route policy covers every member, so without it no member would
    /// answer, and discovery stays as it was.
    pub fn routed_members(&self) -> Vec<String> {
        let Some(route) = self.route.as_ref().filter(|r| {
            self.get(&r.via).is_some_and(|p| !p.is_observe_only())
                && r.allow.iter().any(|op| op == "list")
        }) else {
            return Vec::new();
        };
        route
            .members
            .iter()
            .filter(|m| self.own_name.as_deref() != Some(m.as_str()) && !self.contains_name(m))
            .cloned()
            .collect()
    }

    /// The route's grant for a `list` the hub entry `hub` relays from the member node
    /// `origin_node`: `list` in the route's `allow`, and no `principals` filter, since a
    /// listing is asked by a node, not by a principal it could match.
    pub fn routed_list_policy(&self, hub: &str, origin_node: &str) -> Result<PeerConfig, AppError> {
        let cfg = self.routed_policy(hub, origin_node).ok_or_else(|| {
            AppError::OpDenied(format!("'{origin_node}' is not routed through this hub"))
        })?;
        if !cfg.allow.iter().any(|op| op == "list") || !cfg.principals.is_empty() {
            return Err(AppError::OpDenied(format!(
                "routed list from '{origin_node}' not allowed"
            )));
        }
        Ok(cfg)
    }

    /// The grant a message relayed by the hub entry `hub` from the member node `origin_node`
    /// is admitted by: the hub's entry with the route's rights and filters. `None` when the
    /// message is not routed traffic of this node's route.
    pub fn routed_policy(&self, hub: &str, origin_node: &str) -> Option<PeerConfig> {
        let route = self.route.as_ref()?;
        if route.via != hub
            || self.own_name.as_deref() == Some(origin_node)
            || !route.members.iter().any(|m| m == origin_node)
        {
            return None;
        }
        Some(PeerConfig {
            allow: route.allow.clone(),
            principals: route.principals.clone(),
            targets: route.targets.clone(),
            ..self.get(hub)?.clone()
        })
    }

    /// As a hub: does this node relay from the entry `from` to the entry `to`?
    pub fn relays_between(&self, from: &str, to: &str) -> bool {
        from != to && self.routed.contains(from) && self.routed.contains(to)
    }

    /// A peer by its entry key, or by its canonical node name.
    pub fn get(&self, name: &str) -> Option<&PeerConfig> {
        self.peers_by_name.get(name).or_else(|| {
            self.name_by_canonical
                .get(name)
                .and_then(|k| self.peers_by_name.get(k))
        })
    }

    /// The entry key for a `peers.json`/CA entry name, canonical name, or full `xmsg-spki1:...`
    /// device ID; never resolves a local pairing alias.
    pub fn key_for<'a>(&'a self, typed: &'a str) -> Option<&'a str> {
        if let Some(p) = self.get(typed) {
            return Some(p.name.as_str());
        }
        if let Ok(dev) = crate::pairing::codec::SpkiDeviceId::parse_device_id_string(typed) {
            if let Some(p) = self.get_by_pin(&hex::encode(dev.0)) {
                return Some(p.name.as_str());
            }
            if self.manual_peer_config(typed).is_some() {
                return Some(typed);
            }
        }
        None
    }

    /// Resolves an entry name, canonical name, or full `xmsg-spki1:...` device ID to its owned
    /// storage/wire key; never resolves a local pairing alias.
    pub fn resolved_key_for(&self, typed: &str) -> Option<String> {
        self.key_for(typed).map(str::to_owned)
    }

    /// The canonical node name of the entry keyed `key`; this is what crosses the wire.
    pub fn canonical_name<'a>(&'a self, key: &'a str) -> Option<&'a str> {
        self.canonical_by_name
            .get(key)
            .map(String::as_str)
            .or_else(|| self.is_manual_peer(key).then_some(key))
    }

    /// How this node shows a canonical node name: its local nickname when it has one, the
    /// canonical name otherwise.
    pub fn display_name<'a>(&'a self, canonical: &'a str) -> &'a str {
        self.name_by_canonical
            .get(canonical)
            .map(String::as_str)
            .unwrap_or(canonical)
    }

    pub fn get_by_pin(&self, pin: &str) -> Option<&PeerConfig> {
        let norm = normalize_pin(pin);
        self.name_by_pin
            .get(&norm)
            .and_then(|name| self.peers_by_name.get(name))
    }

    pub fn ca_peers(&self) -> Vec<&PeerConfig> {
        self.peers_by_name
            .values()
            .filter(|p| p.ca.is_some() || self.ca_bundles_by_name.contains_key(&p.name))
            .collect()
    }

    pub(crate) fn discovery_roots(&self, peer: &str) -> &[[u8; 32]] {
        self.discovery_roots
            .get(peer)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn get_ca_anchors(&self, name: &str) -> Option<&[rustls::pki_types::TrustAnchor<'static>]> {
        self.ca_bundles_by_name.get(name).map(|v| v.as_slice())
    }

    pub fn update_ca_anchors(
        &mut self,
        name: &str,
        anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
    ) {
        self.ca_bundles_by_name.insert(name.to_string(), anchors);
    }

    pub fn all_ca_anchors(&self) -> Vec<rustls::pki_types::TrustAnchor<'static>> {
        let mut anchors = Vec::new();
        for bundle in self.ca_bundles_by_name.values() {
            anchors.extend(bundle.iter().cloned());
        }
        anchors
    }

    fn bind_hub_patterns(&mut self, hub: &mut HubConfig) -> Result<(), String> {
        let bundles: std::collections::HashSet<PathBuf> = self
            .ca_peers()
            .iter()
            .filter_map(|p| p.ca.clone())
            .collect();
        for pattern in &hub.patterns {
            if !hub.pattern_cas.contains_key(pattern) {
                if bundles.len() != 1 {
                    return Err(format!(
                        "pattern '{pattern}' must name its CA bundle: this file has {}",
                        bundles.len()
                    ));
                }
                hub.pattern_cas
                    .insert(pattern.clone(), bundles.iter().next().unwrap().clone());
            }
        }
        for (index, a) in hub.patterns.iter().enumerate() {
            for b in &hub.patterns[index + 1..] {
                if hub.pattern_cas[a] != hub.pattern_cas[b] {
                    if let Some(name) = overlapping_node_name(a, b) {
                        return Err(format!("patterns '{a}' and '{b}' with distinct bundles can both derive node name '{name}'; partition them by user or host"));
                    }
                }
            }
        }
        for rule in &hub.rules {
            let mut compatible = hub
                .patterns
                .iter()
                .filter(|p| patterns_compatible(p, &rule.pattern))
                .map(|p| &hub.pattern_cas[p]);
            if let Some(first) = compatible.next() {
                if compatible.any(|bundle| bundle != first) {
                    return Err(format!("rule '{}' spans bundles; split it", rule.pattern));
                }
            }
        }
        for bundle in hub.pattern_cas.values() {
            let pem =
                std::fs::read(bundle).map_err(|e| format!("cannot read hub CA bundle: {e}"))?;
            let anchors =
                parse_ca_bundle_pem(&pem).map_err(|e| format!("invalid hub CA bundle: {e}"))?;
            if anchors.is_empty() {
                return Err("hub CA bundle has no anchors".into());
            }
            self.hub_bundles.insert(bundle.clone(), anchors);
        }
        Ok(())
    }

    pub fn hub_ca_paths(&self) -> HashMap<String, PathBuf> {
        self.hub
            .as_ref()
            .map(|hub| {
                hub.pattern_cas
                    .iter()
                    .map(|(pattern, bundle)| (format!("hub:{pattern}"), bundle.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn prune_admitted_clients(
        &self,
        db: &rusqlite::Connection,
        now: i64,
    ) -> Result<usize, rusqlite::Error> {
        let expired: Vec<(String, String)> = self
            .admitted_clients
            .read()
            .unwrap()
            .iter()
            .filter(|(_, client)| client.not_after <= now)
            .map(|(uri, client)| (uri.clone(), client.canonical_name.clone()))
            .collect();
        let mut removed = 0;
        for (uri, name) in expired {
            if storage::count_peer_mailbox_messages(db, &name)? == 0 {
                let mut admitted = self.admitted_clients.write().unwrap();
                if admitted
                    .get(&uri)
                    .is_some_and(|client| client.not_after <= now)
                {
                    admitted.remove(&uri);
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    fn hub_certificate_allowed(
        &self,
        uri: &str,
        leaf: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> bool {
        let Some(hub) = &self.hub else {
            return false;
        };
        hub.patterns
            .iter()
            .filter(|p| spiffe_uri_matches_pattern(uri, p))
            .any(|pattern| {
                let anchors = if let Some(bundle) = hub.pattern_cas.get(pattern) {
                    self.hub_bundles.get(bundle)
                } else {
                    let mut bundles = self.ca_bundles_by_name.values();
                    let first = bundles.next();
                    if bundles.any(|bundle| Some(bundle) != first) {
                        return false;
                    }
                    first
                };
                anchors.is_some_and(|anchors| {
                    verify_cert_chain(
                        leaf,
                        intermediates,
                        anchors,
                        now,
                        webpki::KeyUsage::client_auth(),
                    )
                    .is_ok()
                })
            })
    }

    pub fn contains_concrete_name(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn ambiguous_alias_classes(&self) -> Vec<crate::node::AmbiguousAliasClass> {
        self.hub
            .as_ref()
            .map(|hub| crate::node::ambiguous_alias_classes(&hub.patterns))
            .unwrap_or_default()
            .into_iter()
            .filter(|class| {
                class.alias.contains('*')
                    || (self.own_name.as_deref() != Some(class.alias.as_str())
                        && !self.contains_concrete_name(&class.alias))
            })
            .collect()
    }

    pub fn log_ambiguous_alias_classes(&self) {
        for class in self.ambiguous_alias_classes() {
            tracing::warn!(
                alias = ?class.alias,
                forms = ?class.forms,
                multiple_domains = class.multiple_domains,
                "pattern admits ambiguous aliases; give pods concrete CA leaf entries"
            );
        }
    }

    pub fn is_ambiguous_alias(&self, name: &str) -> bool {
        self.own_name.as_deref() != Some(name)
            && self.get(name).is_none()
            && self.hub.as_ref().is_some_and(|hub| {
                matches!(
                    crate::node::pattern_alias_owner(name, &hub.patterns),
                    crate::node::PatternAliasOwner::Ambiguous
                )
            })
    }

    pub fn enrollment_name_available(&self, uri: &str, allow_same_concrete: bool) -> bool {
        let Ok(name) = crate::node::node_name_from_uri(uri) else {
            return false;
        };
        // Loaded CA entries have one URI; pin names cannot be URI-derived dotted names.
        if let Some(peer) = self.get(&name) {
            return allow_same_concrete
                && peer
                    .identities
                    .as_ref()
                    .and_then(|ids| ids.first())
                    .is_some_and(|expected| expected == uri);
        }
        match self
            .hub
            .as_ref()
            .map(|hub| crate::node::pattern_alias_owner(&name, &hub.patterns))
        {
            None | Some(crate::node::PatternAliasOwner::Unclaimed) => true,
            Some(crate::node::PatternAliasOwner::Unique(owner)) => owner == uri,
            Some(crate::node::PatternAliasOwner::Ambiguous) => false,
        }
    }

    fn dynamic_uri_owns_alias(&self, uri: &str, name: &str) -> bool {
        self.own_name.as_deref() != Some(name)
            && self.get(name).is_none()
            && self.hub.as_ref().is_some_and(|hub| {
                matches!(
                    crate::node::pattern_alias_owner(name, &hub.patterns),
                    crate::node::PatternAliasOwner::Unique(owner) if owner == uri
                )
            })
    }

    fn current_dynamic_config(&self, client: &AdmittedClient) -> Option<PeerConfig> {
        if !self.dynamic_uri_owns_alias(&client.uri, &client.canonical_name) {
            return None;
        }
        let hub = self.hub.as_ref()?;
        let rule = hub
            .rules
            .iter()
            .find(|r| spiffe_uri_matches_pattern(&client.uri, &r.pattern));
        let mut config = client.config.clone();
        config.allow = rule.map(|r| r.allow.clone()).unwrap_or_default();
        config.observe_labels = rule.is_some_and(|r| r.observe_labels);
        config.observe_transcript = rule.is_some_and(|r| r.observe_transcript);
        config.observe_public = rule.is_some_and(|r| r.observe_public);
        config.observe_public_overrides = rule.is_some_and(|r| r.observe_public_overrides);
        config.leaf = rule.is_some_and(|r| r.leaf);
        config.targets = rule.and_then(|r| r.targets.clone());
        Some(config)
    }

    pub fn admitted_names(&self) -> Vec<String> {
        self.admitted_clients
            .read()
            .map(|clients| {
                clients
                    .values()
                    .filter(|client| self.current_dynamic_config(client).is_some())
                    .map(|client| client.canonical_name.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn admitted_leaf_uris(&self) -> Vec<String> {
        let clients = self
            .admitted_clients
            .read()
            .map(|clients| clients.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        clients
            .into_iter()
            .filter(|client| {
                client.not_after > crate::storage::now_epoch_secs()
                    && self
                        .current_dynamic_config(client)
                        .is_some_and(|config| config.leaf)
            })
            .map(|client| client.uri)
            .collect()
    }

    pub fn is_manual_peer(&self, name: &str) -> bool {
        crate::pairing::codec::SpkiDeviceId::parse_device_id_string(name).is_ok()
            && !self.peers_by_name.contains_key(name)
    }

    pub fn has_active_manual_grant(
        &self,
        device_id: &crate::pairing::auth::DeviceId,
        now: i64,
    ) -> bool {
        let Some(own_id) = self.own_device_id else {
            return false;
        };
        if self.manual_blocked.contains(device_id) {
            return false;
        }
        let hex_pin = hex::encode(device_id);
        if self.deny.spkis.iter().any(|p| normalize_pin(p) == hex_pin) {
            return false;
        }
        self.manual_grants.iter().any(|g| {
            g.issuer == own_id
                && g.subject == *device_id
                && g.active
                && !self.manual_removed.contains(&g.grant_id)
                && g.not_after.is_none_or(|end| now < end)
        })
    }

    /// Returns an ambiguous-name error if `name` is an active local alias AND also matches
    /// a `peers.json` or CA-enrolled entry with a different key. Same key is not a collision.
    pub fn check_alias_collision(&self, name: &str) -> Option<String> {
        let now = crate::storage::now_epoch_secs();
        let canon = name.to_ascii_lowercase();
        let alias_dev = self.manual_aliases.get(&canon)?;
        if !self.has_active_manual_grant(alias_dev, now) {
            return None;
        }
        let alias_id = crate::pairing::codec::SpkiDeviceId(*alias_dev).to_device_id_string();
        let alias_hex = hex::encode(alias_dev);
        for (k, cfg) in self.iter() {
            let peer_canon = self.canonical_name(k).unwrap_or(cfg.name.as_str());
            if k.eq_ignore_ascii_case(&canon) || peer_canon.eq_ignore_ascii_case(&canon) {
                let entry_pin = cfg.pin.as_deref().map(normalize_pin);
                if entry_pin.as_deref() != Some(alias_hex.as_str()) {
                    return Some(format!(
                        "ambiguous peer name '{name}': matches paired peer {alias_id} and peers.json entry '{}' (pin {}); use the full device ID",
                        cfg.name,
                        entry_pin.as_deref().unwrap_or("ca")
                    ));
                }
            }
        }
        for admitted in self.admitted_names() {
            if admitted.eq_ignore_ascii_case(&canon) {
                return Some(format!(
                    "ambiguous peer name '{name}': matches paired peer {alias_id} and CA-enrolled peer '{admitted}'; use the full device ID"
                ));
            }
        }
        for member in self
            .route
            .iter()
            .flat_map(|r| r.members.iter())
            .chain(self.routed.iter())
        {
            if member.eq_ignore_ascii_case(&canon) {
                return Some(format!(
                    "ambiguous peer name '{name}': matches paired peer {alias_id} and routed peer '{member}'; use the full device ID"
                ));
            }
        }
        None
    }

    /// Returns an ambiguous-name error if `name` is an active local alias AND also matches
    /// the host part of `own_node` or any known peer/CA-enrolled/routed node (for `list --node`).
    pub fn check_host_alias_collision(&self, name: &str, own_node: &str) -> Option<String> {
        if let Some(err) = self.check_alias_collision(name) {
            return Some(err);
        }
        let now = crate::storage::now_epoch_secs();
        let canon = name.to_ascii_lowercase();
        let alias_dev = self.manual_aliases.get(&canon)?;
        if !self.has_active_manual_grant(alias_dev, now) {
            return None;
        }
        let alias_id = crate::pairing::codec::SpkiDeviceId(*alias_dev).to_device_id_string();
        if own_node
            .rsplit_once('.')
            .is_some_and(|(_, h)| h.eq_ignore_ascii_case(&canon))
        {
            return Some(format!(
                "ambiguous peer name '{name}': matches paired peer {alias_id} and host name of local node '{own_node}'; use the full device ID"
            ));
        }
        for (k, cfg) in self.iter() {
            let peer_canon = self.canonical_name(k).unwrap_or(cfg.name.as_str());
            if peer_canon
                .rsplit_once('.')
                .is_some_and(|(_, h)| h.eq_ignore_ascii_case(&canon))
                || k.rsplit_once('.')
                    .is_some_and(|(_, h)| h.eq_ignore_ascii_case(&canon))
            {
                return Some(format!(
                    "ambiguous peer name '{name}': matches paired peer {alias_id} and host name of peer '{peer_canon}'; use the full device ID"
                ));
            }
        }
        for admitted in self.admitted_names() {
            if admitted
                .rsplit_once('.')
                .is_some_and(|(_, h)| h.eq_ignore_ascii_case(&canon))
            {
                return Some(format!(
                    "ambiguous peer name '{name}': matches paired peer {alias_id} and host name of CA-enrolled peer '{admitted}'; use the full device ID"
                ));
            }
        }
        for member in self
            .route
            .iter()
            .flat_map(|r| r.members.iter())
            .chain(self.routed.iter())
        {
            if member
                .rsplit_once('.')
                .is_some_and(|(_, h)| h.eq_ignore_ascii_case(&canon))
            {
                return Some(format!(
                    "ambiguous peer name '{name}': matches paired peer {alias_id} and host name of routed peer '{member}'; use the full device ID"
                ));
            }
        }
        None
    }

    /// Returns the local alias for `id_str` (`xmsg-spki1:...`), if any active manual grant has one.
    pub fn manual_alias_for_id_str(&self, id_str: &str) -> Option<&str> {
        let dev = crate::pairing::codec::SpkiDeviceId::parse_device_id_string(id_str).ok()?;
        let now = crate::storage::now_epoch_secs();
        if !self.has_active_manual_grant(&dev.0, now) {
            return None;
        }
        self.manual_alias_by_id.get(&dev.0).map(String::as_str)
    }

    /// Resolves a local pairing alias typed by a local user to its `xmsg-spki1:...` device ID,
    /// or refuses if it collides or its grant expired. Never called on names from the network.
    pub fn resolve_local_alias(&self, typed: &str) -> LocalAliasResolution {
        if let Some(err) = self.check_alias_collision(typed) {
            return LocalAliasResolution::Refused(err);
        }
        self.resolve_local_alias_inner(typed)
    }

    /// Same as `resolve_local_alias`, also checking host-part collisions for `list --node`.
    pub fn resolve_local_alias_for_list(
        &self,
        typed: &str,
        own_node: &str,
    ) -> LocalAliasResolution {
        if let Some(err) = self.check_host_alias_collision(typed, own_node) {
            return LocalAliasResolution::Refused(err);
        }
        self.resolve_local_alias_inner(typed)
    }

    fn resolve_local_alias_inner(&self, typed: &str) -> LocalAliasResolution {
        let canon = typed.to_ascii_lowercase();
        let Some(dev_id) = self.manual_aliases.get(&canon) else {
            return LocalAliasResolution::NotLocalAlias;
        };
        let id_str = crate::pairing::codec::SpkiDeviceId(*dev_id).to_device_id_string();
        let now = crate::storage::now_epoch_secs();
        if self.has_active_manual_grant(dev_id, now) {
            LocalAliasResolution::DeviceId(id_str)
        } else {
            LocalAliasResolution::Refused(format!(
                "peer name '{typed}' expired (was {id_str}); pair again with 'xmsg pair start {id_str} --name {typed}' or free it with 'xmsg pair remove' or 'xmsg pair block {id_str}'"
            ))
        }
    }

    /// Synthesizes a dial-only `PeerConfig` for an active manual grant (`xmsg-spki1:...` only;
    /// never resolves a local alias). Never overrides or widens a peers-file entry of the same
    /// name or pin, and disappears at the next generation after `remove` or `block`.
    pub fn manual_peer_config(&self, name: &str) -> Option<PeerConfig> {
        let dev_id = crate::pairing::codec::SpkiDeviceId::parse_device_id_string(name)
            .ok()?
            .0;
        let canon_id = crate::pairing::codec::SpkiDeviceId(dev_id).to_device_id_string();
        let hex_pin = hex::encode(dev_id);
        if self.peers_by_name.contains_key(name) || self.name_by_pin.contains_key(&hex_pin) {
            return None;
        }
        let now = crate::storage::now_epoch_secs();
        if !self.has_active_manual_grant(&dev_id, now) {
            return None;
        }
        Some(PeerConfig {
            name: canon_id,
            address: self.manual_addrs.get(&dev_id).cloned().unwrap_or_default(),
            pin: Some(hex_pin),
            ca: None,
            identities: None,
            allow: Vec::new(),
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        })
    }

    /// Returns canonical device-ID strings (`xmsg-spki1:...`) for all actively granted
    /// manual peers not already shadowed by a `peers_by_name` or `name_by_pin` entry.
    pub fn manual_peer_ids(&self) -> Vec<String> {
        let now = crate::storage::now_epoch_secs();
        let mut seen = std::collections::BTreeSet::new();
        for g in self
            .manual_grants
            .iter()
            .filter(|g| self.has_active_manual_grant(&g.subject, now))
        {
            let id_str = crate::pairing::codec::SpkiDeviceId(g.subject).to_device_id_string();
            let hex_pin = hex::encode(g.subject);
            if !self.peers_by_name.contains_key(&id_str) && !self.name_by_pin.contains_key(&hex_pin)
            {
                seen.insert(id_str);
            }
        }
        seen.into_iter().collect()
    }

    pub fn get_peer_config(&self, name: &str) -> Option<PeerConfig> {
        if let Some(peer) = self.get(name) {
            return Some(peer.clone());
        }
        if let Ok(dev) = crate::pairing::codec::SpkiDeviceId::parse_device_id_string(name) {
            if let Some(peer) = self.get_by_pin(&hex::encode(dev.0)) {
                return Some(peer.clone());
            }
            return self.manual_peer_config(name);
        }
        let hub = self.hub.as_ref()?;
        let crate::node::PatternAliasOwner::Unique(uri) =
            crate::node::pattern_alias_owner(name, &hub.patterns)
        else {
            return None;
        };
        let clients = self.admitted_clients.read().ok()?;
        let client = clients.get(&uri)?;
        self.current_dynamic_config(client)
    }

    pub fn get_authenticated_peer_config(
        &self,
        peer: &AuthenticatedPeer,
    ) -> Result<PeerConfig, AppError> {
        peer.leaf_authority.check(self)?;
        let config = self
            .get_peer_config(&peer.name)
            .ok_or_else(|| AppError::UnknownPeer(peer.name.clone()))?;
        let matches = match peer.uri.as_deref() {
            Some(uri) => config
                .identities
                .as_ref()
                .and_then(|ids| ids.first())
                .is_some_and(|expected| expected == uri),
            None => config
                .pin
                .as_deref()
                .is_some_and(|pin| normalize_pin(pin) == normalize_pin(&peer.pin)),
        };
        if matches {
            Ok(config)
        } else {
            Err(AppError::PeerRejected(format!(
                "authenticated identity no longer owns node '{}'",
                peer.name
            )))
        }
    }

    pub fn contains_name(&self, name: &str) -> bool {
        self.get_peer_config(name).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.peers_by_name.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.peers_by_name.keys()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &PeerConfig)> {
        self.peers_by_name.iter()
    }

    /// `(peer, item)` for every `allow` item outside `KNOWN_ALLOW`, sorted.
    pub fn unknown_allow_items(&self) -> Vec<(String, String)> {
        let mut items: Vec<_> = self
            .peers_by_name
            .values()
            .flat_map(|peer| {
                peer.allow
                    .iter()
                    .filter(|op| !KNOWN_ALLOW.contains(&op.as_str()))
                    .map(|op| (peer.name.clone(), op.clone()))
            })
            .collect();
        items.sort();
        items.dedup();
        items
    }

    pub fn values(&self) -> impl Iterator<Item = &PeerConfig> {
        self.peers_by_name.values()
    }

    /// Every pinned entry's pin -> entry key (including active dial-eligible manual grants).
    pub fn pinned_entries(&self) -> HashMap<String, String> {
        let mut out = self.name_by_pin.clone();
        let now = crate::storage::now_epoch_secs();
        for g in &self.manual_grants {
            if self.has_active_manual_grant(&g.subject, now) {
                let hex_pin = hex::encode(g.subject);
                let id_str = crate::pairing::codec::SpkiDeviceId(g.subject).to_device_id_string();
                if !self.peers_by_name.contains_key(&id_str) {
                    out.entry(hex_pin).or_insert(id_str);
                }
            }
        }
        out
    }

    pub fn allowed_pins(&self) -> HashMap<String, String> {
        self.peers_by_name
            .values()
            .filter(|p| !p.allow.is_empty())
            .filter_map(|p| p.pin.as_ref().map(|pin| (pin.clone(), p.name.clone())))
            .collect()
    }
}

fn parse_hub_config(hub_val: &serde_json::Value) -> Result<HubConfig, String> {
    let hub_obj = hub_val
        .as_object()
        .ok_or_else(|| "'hub' field must be an object".to_string())?;

    for k in hub_obj.keys() {
        match k.as_str() {
            "patterns" | "rules" => {}
            other => return Err(format!("unknown field '{other}' in hub config")),
        }
    }

    let pat_arr = hub_obj
        .get("patterns")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "hub config missing required 'patterns' array".to_string())?;
    if pat_arr.is_empty() {
        return Err("hub 'patterns' array must not be empty".to_string());
    }

    let mut patterns = Vec::new();
    let mut pattern_cas = HashMap::new();
    for value in pat_arr {
        let (pattern, ca) = if let Some(pattern) = value.as_str() {
            (pattern, None)
        } else {
            let object = value
                .as_object()
                .ok_or("hub pattern must be a string or object")?;
            if object.keys().any(|key| key != "pattern" && key != "ca") {
                return Err("unknown field in hub pattern".into());
            }
            (
                object
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .ok_or("hub pattern missing pattern")?,
                Some(PathBuf::from(
                    object
                        .get("ca")
                        .and_then(|v| v.as_str())
                        .ok_or("hub pattern missing ca")?,
                )),
            )
        };
        validate_spiffe_pattern(pattern)?;
        if patterns.iter().any(|p| p == pattern) {
            return Err("duplicate hub admission pattern".into());
        }
        patterns.push(pattern.to_string());
        if let Some(ca) = ca {
            pattern_cas.insert(pattern.to_string(), ca);
        }
    }

    let mut rules = Vec::new();
    if let Some(r_val) = hub_obj.get("rules") {
        let r_arr = r_val
            .as_array()
            .ok_or_else(|| "hub 'rules' must be an array".to_string())?;
        let mut seen_rule_patterns = std::collections::HashSet::new();
        for item in r_arr {
            let r_obj = item
                .as_object()
                .ok_or_else(|| "hub rule must be an object".to_string())?;
            for k in r_obj.keys() {
                match k.as_str() {
                    "pattern"
                    | "allow"
                    | "leaf"
                    | "targets"
                    | "observe_labels"
                    | "observe_transcript"
                    | "observe_public"
                    | "observe_public_overrides" => {}
                    other => return Err(format!("unknown field '{other}' in hub rule")),
                }
            }
            let pat = r_obj
                .get("pattern")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "hub rule missing 'pattern'".to_string())?;
            validate_spiffe_pattern(pat)?;
            if !seen_rule_patterns.insert(pat.to_string()) {
                return Err(format!("duplicate hub rule pattern '{pat}'"));
            }

            let allow_arr = r_obj
                .get("allow")
                .and_then(|v| v.as_array())
                .ok_or_else(|| format!("hub rule for pattern '{pat}' missing 'allow' array"))?;
            if allow_arr.is_empty() {
                return Err(format!(
                    "hub rule for pattern '{pat}' has empty 'allow' list"
                ));
            }
            let mut allow = Vec::new();
            for op_val in allow_arr {
                let op = op_val.as_str().ok_or_else(|| {
                    format!("hub rule for pattern '{pat}': 'allow' items must be strings")
                })?;
                match op {
                    "send" | "reply" | "list" | "forward" | "relayed" | "observe" => {
                        allow.push(op.to_string())
                    }
                    other => {
                        return Err(format!(
                            "unknown operation '{other}' in hub rule for pattern '{pat}'"
                        ))
                    }
                }
            }

            if allow.iter().any(|op| op == "observe") && pat.contains('*') {
                return Err(format!(
                    "hub rule for pattern '{pat}': observe requires a literal identity"
                ));
            }
            let observe_labels = parse_observe_flag(r_obj, &allow, "observe_labels")
                .map_err(|e| format!("hub rule for pattern '{pat}': {e}"))?;
            let observe_transcript = parse_observe_flag(r_obj, &allow, "observe_transcript")
                .map_err(|e| format!("hub rule for pattern '{pat}': {e}"))?;
            let observe_public = parse_observe_flag(r_obj, &allow, "observe_public")
                .map_err(|e| format!("hub rule for pattern '{pat}': {e}"))?;
            let observe_public_overrides =
                parse_observe_flag(r_obj, &allow, "observe_public_overrides")
                    .map_err(|e| format!("hub rule for pattern '{pat}': {e}"))?;
            let targets = if let Some(value) = r_obj.get("targets") {
                let values = value.as_array().ok_or_else(|| {
                    format!("hub rule for pattern '{pat}': 'targets' must be an array")
                })?;
                Some(values.iter().map(|value| {
                    let target = value.as_str()
                        .ok_or_else(|| format!("hub rule for pattern '{pat}': 'targets' elements must be strings"))?;
                    check_filter_entry(pat, "targets", target)?;
                    Ok(target.to_string())
                }).collect::<Result<Vec<_>, String>>()?)
            } else {
                None
            };

            // Orphaned rule check (Amendment 7):
            // "Orphaned rule": define it as no admission pattern that could match any URI
            // the rule matches (segment-wise, where * meets literal or *).
            if !patterns.iter().any(|adm| patterns_compatible(adm, pat)) {
                return Err(format!(
                    "orphaned hub rule for pattern '{pat}': no admission pattern matches it"
                ));
            }

            rules.push(HubRule {
                pattern: pat.to_string(),
                allow,
                observe_labels,
                observe_transcript,
                observe_public,
                observe_public_overrides,
                targets,
                leaf: r_obj
                    .get("leaf")
                    .map(|v| v.as_bool().ok_or("hub rule leaf must be boolean"))
                    .transpose()?
                    .unwrap_or(false),
            });
        }
    }

    Ok(HubConfig {
        patterns,
        pattern_cas,
        rules,
    })
}

impl PeersMap {
    pub fn load_from_json(json_str: &str) -> Result<Self, String> {
        Self::load_from_json_for(json_str, None)
    }

    /// Loads a peers file for the node `own` (when known), applying A9's naming rules:
    /// a CA entry is keyed by the name its one identity derives (D10); a pinned entry's
    /// key is a nickname or its key-derived name; every canonical name, this node's own
    /// included, is distinct (A-8); a nickname is not name-shaped (AM-5); no entry pins
    /// this node's own key (AM-6).
    pub fn load_from_json_for(json_str: &str, own: Option<&OwnNode>) -> Result<Self, String> {
        let val: serde_json::Value = serde_json::from_str(json_str)
            .map_err(|e| format!("Failed to parse peers JSON: {e}"))?;

        type PeerObjects = Vec<(String, serde_json::Map<String, serde_json::Value>)>;
        let member_objects = |members: Members| -> Result<PeerObjects, String> {
            members
                .0
                .into_iter()
                .map(|(k, v)| match v {
                    serde_json::Value::Object(obj) => Ok((k, obj)),
                    _ => Err(format!("peer entry for '{k}' must be an object")),
                })
                .collect()
        };
        let mut hub_config: Option<HubConfig> = None;
        let mut reverse_observe = crate::observe_relay::Config::default();
        let mut owner_attested_send = crate::owner_attested_send::Policy::default();
        let mut deny = DenyPolicy::default();
        let mut discovery = crate::discovery::Config::default();
        let mut discovery_roots = HashMap::new();
        let mut is_wrapped = false;
        let owned_entries: PeerObjects = match &val {
            serde_json::Value::Object(map) => {
                is_wrapped = map.contains_key("peers");

                if is_wrapped {
                    for k in map.keys() {
                        match k.as_str() {
                            "peers"
                            | "hub"
                            | "reverse_observe"
                            | "deny"
                            | "discovery"
                            | "owner_attested_send" => {}
                            other => {
                                return Err(format!("unknown field '{other}' in peers config"));
                            }
                        }
                    }

                    if let Some(hub_val) = map.get("hub") {
                        hub_config = Some(parse_hub_config(hub_val)?);
                    }

                    #[derive(Deserialize)]
                    struct Wrapped {
                        peers: Members,
                        #[serde(default)]
                        deny: DenyPolicy,
                        #[serde(default)]
                        reverse_observe: crate::observe_relay::Config,
                        #[serde(default)]
                        owner_attested_send: crate::owner_attested_send::Policy,
                        #[serde(default)]
                        discovery: serde_json::Value,
                    }
                    let w: Wrapped = serde_json::from_str(json_str)
                        .map_err(|_| "'peers' field must be an object".to_string())?;
                    w.reverse_observe.validate()?;
                    w.owner_attested_send.validate()?;
                    owner_attested_send = w.owner_attested_send;
                    w.deny.validate()?;
                    deny = w.deny;
                    reverse_observe = w.reverse_observe;
                    discovery = crate::discovery::Config::parse(w.discovery)?;
                    member_objects(w.peers)?
                } else {
                    for k in map.keys() {
                        if k == "auto_accept"
                            || k.starts_with("auto_accept.")
                            || k == "pairing"
                            || k.starts_with("pairing.")
                            || k == "discovery.announce_identity"
                            || k == "attestation"
                            || k.starts_with("attestation.")
                        {
                            return Err(format!(
                                "unsupported v1a preference key '{k}' in peers config"
                            ));
                        }
                    }
                    let m: Members = serde_json::from_str(json_str)
                        .map_err(|e| format!("Failed to parse peers JSON: {e}"))?;
                    member_objects(m)?
                }
            }
            serde_json::Value::Array(list) => list
                .iter()
                .map(|item| {
                    let obj = item
                        .as_object()
                        .ok_or_else(|| "peer list element must be an object".to_string())?;
                    let name = obj
                        .get("name")
                        .and_then(|n| n.as_str())
                        .ok_or_else(|| "peer list entry missing 'name' field".to_string())?;
                    Ok((name.to_string(), obj.clone()))
                })
                .collect::<Result<Vec<_>, String>>()?,
            _ => return Err("peers JSON must be an object or an array".to_string()),
        };
        let entries = owned_entries.iter().map(|(k, o)| (k.clone(), o));

        // Each parsed entry, with its canonical node name and what derived it.
        let mut parsed: Vec<(
            PeerConfig,
            Option<Vec<rustls::pki_types::TrustAnchor<'static>>>,
            String,
            String,
        )> = Vec::new();
        let mut default_routes: Vec<String> = Vec::new();
        let mut grpc_addresses = HashMap::new();
        let mut route: Option<Route> = None;
        let mut routed = std::collections::HashSet::new();
        let has_default_route = owned_entries.iter().any(|(_, obj)| {
            obj.get("default_route")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        for (key_name, obj) in entries {
            if !is_wrapped
                && key_name == "hub"
                && (obj.contains_key("patterns") || obj.contains_key("rules"))
            {
                return Err(
                    "hub block is only permitted in wrapped form: expected {\"peers\": {...}, \"hub\": {...}}"
                        .to_string(),
                );
            }

            let name = obj
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or(&key_name)
                .to_string();

            // Oracle 5: A peers file that still carries no_whois is a load error naming the field
            if obj.contains_key("no_whois") {
                return Err(format!(
                    "unknown field 'no_whois' in peer config for '{name}': whois has been removed in favor of 'from' CIDR allowlist"
                ));
            }

            // Check for unknown fields
            for k in obj.keys() {
                match k.as_str() {
                    "name"
                    | "address"
                    | "grpc_address"
                    | "pin"
                    | "ca"
                    | "identities"
                    | "allow"
                    | "from"
                    | "leaf"
                    | "principals"
                    | "targets"
                    | "dial"
                    | "default_route"
                    | "observe_labels"
                    | "observe_transcript"
                    | "observe_public"
                    | "observe_public_overrides"
                    | "route"
                    | "routed" => {}
                    other => {
                        return Err(format!(
                            "unknown field '{other}' in peer config for '{name}'"
                        ));
                    }
                }
            }

            let address = match obj.get("address") {
                Some(address) => address
                    .as_str()
                    .ok_or_else(|| format!("peer '{name}': 'address' must be a string"))?,
                None => "",
            }
            .to_string();

            if let Some(value) = obj.get("grpc_address") {
                let endpoint = value
                    .as_str()
                    .filter(|address| !address.contains('@'))
                    .filter(|address| {
                        address
                            .parse::<axum::http::uri::Authority>()
                            .is_ok_and(|authority| {
                                !authority.host().is_empty()
                                    && authority.port_u16().is_some_and(|port| port != 0)
                            })
                    })
                    .ok_or_else(|| format!("peer '{name}': 'grpc_address' must be HOST:PORT"))?;
                grpc_addresses.insert(name.clone(), endpoint.to_owned());
            }

            let has_pin = obj.contains_key("pin");
            let has_ca = obj.contains_key("ca");
            let has_identities = obj.contains_key("identities");

            if has_pin && has_ca {
                return Err(format!(
                    "peer '{name}' specifies both 'pin' and 'ca': exactly one trust mechanism is allowed"
                ));
            }
            if !has_pin && !has_ca {
                return Err(format!(
                    "peer '{name}' missing trust mechanism: must specify either 'pin' or 'ca'"
                ));
            }
            if has_pin && has_identities {
                return Err(format!(
                    "peer '{name}' specifies 'identities' with 'pin': 'identities' is only valid with 'ca'"
                ));
            }
            if has_ca && !has_identities {
                return Err(format!(
                    "peer '{name}' specifies 'ca' but missing required 'identities'"
                ));
            }

            let pin: Option<String> = if has_pin {
                let p = obj
                    .get("pin")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("peer '{name}': 'pin' must be a string"))?;
                Some(p.to_string())
            } else {
                None
            };

            let (ca, identities, ca_anchors) = if has_ca {
                let ca_str = obj
                    .get("ca")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("peer '{name}': 'ca' must be a file path string"))?;
                let ca_path = PathBuf::from(ca_str);
                let pem_bytes = std::fs::read(&ca_path).map_err(|e| {
                    format!(
                        "peer '{name}': failed to read CA file {}: {e}",
                        ca_path.display()
                    )
                })?;
                let anchors =
                    parse_ca_bundle_pem(&pem_bytes).map_err(|e| format!("peer '{name}': {e}"))?;
                discovery_roots.insert(name.clone(), ca_root_fingerprints(&pem_bytes)?);

                let ids_val = obj
                    .get("identities")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| format!("peer '{name}': 'identities' must be an array"))?;
                if ids_val.is_empty() {
                    return Err(format!(
                        "peer '{name}': 'identities' must contain at least one identity"
                    ));
                }
                if ids_val.len() > 1 {
                    return Err(format!(
                        "peer '{name}': a CA entry names exactly one node, so 'identities' holds exactly one identity (found {})",
                        ids_val.len()
                    ));
                }
                let mut ids = Vec::with_capacity(ids_val.len());
                for item in ids_val {
                    let s = item.as_str().ok_or_else(|| {
                        format!("peer '{name}': 'identities' elements must be strings")
                    })?;
                    if s.is_empty() {
                        return Err(format!(
                            "peer '{name}': empty identity pattern is not allowed"
                        ));
                    }
                    if s.contains('*') && (!s.ends_with("/*") || s[..s.len() - 2].contains('*')) {
                        return Err(format!(
                            "peer '{name}': invalid identity pattern '{s}': wildcards only supported as a single trailing '/*'"
                        ));
                    }
                    if s.contains('*') {
                        return Err(format!(
                            "peer '{name}': identity pattern '{s}' names no single node; a CA entry needs one concrete identity"
                        ));
                    }
                    ids.push(s.to_string());
                }
                (Some(ca_path), Some(ids), Some(anchors))
            } else {
                (None, None, None)
            };

            let allow: Vec<String> = if let Some(al) = obj.get("allow") {
                let arr = al
                    .as_array()
                    .ok_or_else(|| format!("peer '{name}': 'allow' must be an array"))?;
                arr.iter()
                    .map(|v| {
                        v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                            format!("peer '{name}': 'allow' elements must be strings")
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?
            } else {
                Vec::new()
            };

            let observe_labels = parse_observe_flag(obj, &allow, "observe_labels")
                .map_err(|e| format!("peer '{name}': {e}"))?;
            let observe_transcript = parse_observe_flag(obj, &allow, "observe_transcript")
                .map_err(|e| format!("peer '{name}': {e}"))?;
            let observe_public = parse_observe_flag(obj, &allow, "observe_public")
                .map_err(|e| format!("peer '{name}': {e}"))?;
            let observe_public_overrides =
                parse_observe_flag(obj, &allow, "observe_public_overrides")
                    .map_err(|e| format!("peer '{name}': {e}"))?;
            if !allow.iter().any(|op| op == "observe") {
                if let Some(right) = allow
                    .iter()
                    .find(|op| EXECUTOR_RIGHTS.contains(&op.as_str()))
                {
                    return Err(format!(
                        "peer '{name}': '{right}' requires observe in 'allow'"
                    ));
                }
            }

            // Oracle 3: from: [] is a config ERROR at load (refuse to start), naming the peer
            let from: Option<Vec<String>> = if let Some(fr) = obj.get("from") {
                let arr = fr
                    .as_array()
                    .ok_or_else(|| format!("peer '{name}': 'from' must be an array"))?;
                if arr.is_empty() {
                    return Err(format!(
                        "peer '{name}' has empty 'from' list: 'from' must contain at least one CIDR, or be omitted for pin-only"
                    ));
                }
                let mut cidr_strings = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| format!("peer '{name}': 'from' items must be strings"))?;
                    IpCidr::parse(s)
                        .map_err(|e| format!("peer '{name}' invalid CIDR in 'from': {e}"))?;
                    cidr_strings.push(s.to_string());
                }
                Some(cidr_strings)
            } else {
                None
            };

            let leaf = obj.get("leaf").and_then(|l| l.as_bool()).unwrap_or(false);

            let dial: Option<String> = if let Some(d) = obj.get("dial") {
                let s = d
                    .as_str()
                    .ok_or_else(|| format!("peer '{name}': 'dial' must be a string"))?;
                if s != "outbound" {
                    return Err(format!(
                        "peer '{name}': invalid value '{s}' for 'dial': expected 'outbound'"
                    ));
                }
                Some(s.to_string())
            } else {
                None
            };

            if leaf && dial.is_some() {
                return Err(format!(
                    "peer '{name}': cannot specify both 'leaf' and 'dial'"
                ));
            }

            let is_default_route = obj
                .get("default_route")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_default_route && address.is_empty() {
                return Err(format!(
                    "peer '{name}' marked 'default_route' missing required field 'address'"
                ));
            }
            if !leaf
                && address.is_empty()
                && !has_default_route
                && !crate::discovery::permits_address_omission(
                    has_pin
                        || (has_ca
                            && identities
                                .as_deref()
                                .is_some_and(|ids| matches!(ids, [uri] if !uri.contains('*')))),
                    discovery.any_source_enabled(),
                )
            {
                return Err(format!("peer '{name}' missing required field 'address'"));
            }

            let principals: Vec<String> = if let Some(pr) = obj.get("principals") {
                let arr = pr
                    .as_array()
                    .ok_or_else(|| format!("peer '{name}': 'principals' must be an array"))?;
                arr.iter()
                    .map(|v| {
                        let s = v.as_str().ok_or_else(|| {
                            format!("peer '{name}': 'principals' elements must be strings")
                        })?;
                        check_filter_entry(&name, "principals", s)?;
                        Ok(s.to_string())
                    })
                    .collect::<Result<Vec<_>, String>>()?
            } else {
                Vec::new()
            };

            let targets: Option<Vec<String>> = if let Some(trg) = obj.get("targets") {
                let arr = trg
                    .as_array()
                    .ok_or_else(|| format!("peer '{name}': 'targets' must be an array"))?;
                let mut target_list = Vec::with_capacity(arr.len());
                for v in arr {
                    let s = v.as_str().ok_or_else(|| {
                        format!("peer '{name}': 'targets' elements must be strings")
                    })?;
                    check_filter_entry(&name, "targets", s)?;
                    target_list.push(s.to_string());
                }
                Some(target_list)
            } else {
                None
            };

            // A9 / B5: the entry's canonical node name, and the key rules (D10, AM-5).
            let (canonical, source) = if let Some(ref p) = pin {
                let canonical = crate::node::node_name_from_pin(p)
                    .map_err(|e| format!("peer '{name}': {e}"))?;
                if name != canonical {
                    if name.contains('.') {
                        return Err(format!(
                            "peer '{name}': a nickname may not contain '.', which marks a certificate-derived node name"
                        ));
                    }
                    if crate::node::is_key_name_shaped(&name) {
                        return Err(format!(
                            "peer '{name}': a nickname may not be {} characters of [a-z2-7], the shape of a key-derived node name",
                            crate::node::KEY_NAME_LEN
                        ));
                    }
                }
                (canonical, format!("pin {}", normalize_pin(p)))
            } else {
                let uri = identities
                    .as_ref()
                    .and_then(|ids| ids.first())
                    .cloned()
                    .unwrap_or_default();
                let canonical = crate::node::node_name_from_uri(&uri)
                    .map_err(|e| format!("peer '{name}': {e}"))?;
                if name != canonical {
                    return Err(format!(
                        "peer '{name}': a CA entry is keyed by its node name; {uri} is '{canonical}'"
                    ));
                }
                (canonical, uri)
            };

            let is_default_route: bool = if let Some(v) = obj.get("default_route") {
                v.as_bool()
                    .ok_or_else(|| format!("peer '{name}': 'default_route' must be a boolean"))?
            } else {
                false
            };

            match obj.get("routed") {
                None => {}
                Some(serde_json::Value::Bool(flag)) => {
                    if *flag {
                        routed.insert(name.clone());
                    }
                }
                Some(_) => return Err(format!("peer '{name}': 'routed' must be a boolean")),
            }
            if let Some(value) = obj.get("route") {
                if leaf {
                    return Err(format!("peer '{name}': a leaf cannot be a route's hub"));
                }
                if route.is_some() {
                    return Err(format!(
                        "at most one peer may carry 'route': found another on '{name}'"
                    ));
                }
                route = Some(parse_route(&name, value)?);
            }

            let peer_config = PeerConfig {
                observe_labels,
                observe_transcript,
                observe_public,
                observe_public_overrides,
                name: name.clone(),
                address,
                pin,
                ca,
                identities,
                allow,
                from,
                leaf,
                principals,
                targets,
                dial,
            };
            parsed.push((peer_config, ca_anchors, canonical, source));
            if is_default_route {
                default_routes.push(name.clone());
            }
        }

        check_node_namespace(&parsed, own)?;

        if default_routes.len() > 1 {
            return Err(format!(
                "at most one peer may be marked 'default_route' (default route): found {}",
                default_routes.len()
            ));
        }

        if let Some(ref hub) = hub_config {
            for pattern in &hub.patterns {
                if !pattern.contains('*') {
                    if let Ok(canonical) = crate::node::node_name_from_uri(pattern) {
                        if let Some(own) = own {
                            if canonical == own.name {
                                return Err(format!(
                                    "hub pattern '{pattern}' derives this node's own name '{canonical}'"
                                ));
                            }
                        }
                        if parsed.iter().any(|(_, _, c, _)| c == &canonical) {
                            return Err(format!(
                                "hub pattern '{pattern}' derives node name '{canonical}', colliding with concrete peer"
                            ));
                        }
                    }
                }
            }
        }

        let mut map = Self::empty();
        map.own_name = own.map(|node| node.name.clone());
        for (peer_config, ca_anchors, _, _) in parsed {
            if let Some(anchors) = ca_anchors {
                map.insert_with_anchors(peer_config, anchors)?;
            } else {
                map.insert(peer_config)?;
            }
        }
        map.default_route_peer = default_routes.into_iter().next();
        map.grpc_addresses = grpc_addresses;
        map.route = route;
        map.routed = routed;
        map.reverse_observe = reverse_observe;
        map.owner_attested_send = owner_attested_send;
        map.deny = deny;
        map.discovery = discovery;
        map.discovery_roots = discovery_roots;
        if let Some(mut hub) = hub_config {
            map.bind_hub_patterns(&mut hub)?;
            map.hub = Some(hub);
        }
        Ok(map)
    }

    /// Applies the node's durable pairing authority (legacy import and device blocks) to this
    /// policy generation. A store that cannot be read refuses the generation.
    pub fn apply_pairing_authority(
        &mut self,
        conn: &rusqlite::Connection,
        own_cert_der: &[u8],
    ) -> Result<u64, String> {
        crate::pairing::store::apply_to_policy(
            conn,
            own_cert_der,
            self,
            crate::storage::now_epoch_secs(),
        )
        .map_err(|e| e.to_string())
    }

    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        Self::load_from_file_for(path, None)
    }

    pub fn load_from_file_for(path: &Path, own: Option<&OwnNode>) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read peers file {}: {e}", path.display()))?;
        Self::load_from_json_for(&content, own)
    }

    /// The CA entries a certificate authenticates as: its single URI SAN matches the
    /// entry's identities and it chains to the entry's anchors for `usage`. Inbound
    /// admission and AM-6 on a pinned dial both use this one test.
    pub fn ca_entries_for(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        usage: webpki::KeyUsage,
    ) -> Vec<(&PeerConfig, String)> {
        let uris = extract_uri_sans(leaf.as_ref()).unwrap_or_default();
        let [uri] = uris.as_slice() else {
            return Vec::new();
        };
        self.ca_peers()
            .into_iter()
            .filter(|peer| {
                peer.identities
                    .as_ref()
                    .is_some_and(|ids| uri_matches_any_identity(uri, ids))
                    && self.get_ca_anchors(&peer.name).is_some_and(|anchors| {
                        verify_cert_chain(leaf, intermediates, anchors, now, usage).is_ok()
                    })
            })
            .map(|peer| (peer, uri.clone()))
            .collect()
    }

    pub fn check_certificate_deny(&self, leaf: &CertificateDer<'_>) -> Result<(), AppError> {
        let pin = spki_sha256_from_der(leaf.as_ref()).map_err(AppError::Internal)?;
        let uris = extract_uri_sans(leaf.as_ref()).map_err(AppError::Internal)?;
        if self.deny.rejects(&pin, &uris) {
            return Err(AppError::PeerRejected("peer certificate is denied".into()));
        }
        Ok(())
    }

    pub fn resolve_incoming_peer(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(PeerConfig, Option<String>), AppError> {
        self.check_certificate_deny(leaf)?;
        let client_pin = spki_sha256_from_der(leaf.as_ref())
            .map_err(|e| AppError::Internal(format!("Failed to compute SPKI pin: {e}")))?;
        let norm_pin = normalize_pin(&client_pin);
        let any_pin_match = self.get_by_pin(&norm_pin);

        let mut ca_matches: Vec<(&PeerConfig, String)> = self
            .ca_entries_for(
                leaf,
                intermediates,
                UnixTime::now(),
                webpki::KeyUsage::client_auth(),
            )
            .into_iter()
            .filter(|(p, _)| !p.allow.is_empty())
            .collect();

        if let Some(pin_peer) = any_pin_match {
            if !ca_matches.is_empty() {
                let msg = one_node_two_names(
                    &pin_peer.name,
                    ca_matches.iter().map(|(p, _)| p.name.as_str()),
                );
                tracing::warn!("{msg}");
                return Err(AppError::PeerRejected(msg));
            }
            if pin_peer.allow.is_empty() {
                return Err(AppError::PeerRejected(format!(
                    "peer '{}' has empty allow list (outbound-only)",
                    pin_peer.name
                )));
            }
            return Ok((pin_peer.clone(), None));
        }

        if ca_matches.len() > 1 {
            tracing::warn!(
                "Presented certificate matches multiple CA peers; refusing (fail closed)"
            );
            return Err(AppError::PeerRejected(
                "client certificate matches multiple CA peers; refusing (fail closed)".to_string(),
            ));
        }

        if ca_matches.len() == 1 {
            let (peer, uri) = ca_matches.remove(0);
            return Ok((peer.clone(), Some(uri)));
        }

        // Manual pairing admission (PR 4, B1): exact Ed25519 SPKI matching an active,
        // non-removed, unblocked, unexpired manual grant issued by this node.
        if let Ok(dev_bytes) = hex::decode(&norm_pin) {
            if let Ok(dev_id) = <[u8; 32]>::try_from(dev_bytes.as_slice()) {
                let spki_ok = crate::pairing::ceremony::spki_der_from_cert(leaf.as_ref())
                    .and_then(|spki| crate::pairing::codec::extract_ed25519_pubkey(&spki))
                    .is_ok();
                let now = crate::storage::now_epoch_secs();
                if spki_ok && self.has_active_manual_grant(&dev_id, now) {
                    let id_str = crate::pairing::codec::SpkiDeviceId(dev_id).to_device_id_string();
                    if self.peers_by_name.contains_key(&id_str) {
                        return Err(AppError::PeerRejected(format!(
                            "manual device ID '{id_str}' collides with peers-file entry"
                        )));
                    }
                    if let Some(cfg) = self.manual_peer_config(&id_str) {
                        return Ok((cfg, None));
                    }
                }
            }
        }

        if let Some(ref hub) = self.hub {
            let uris = extract_uri_sans(leaf.as_ref()).unwrap_or_default();
            if uris.len() == 1 {
                let uri = &uris[0];
                if self.hub_certificate_allowed(uri, leaf, intermediates, UnixTime::now()) {
                    {
                        let canonical =
                            crate::node::node_name_from_uri(uri).map_err(AppError::PeerRejected)?;

                        if !self.dynamic_uri_owns_alias(uri, &canonical) {
                            return Err(AppError::PeerRejected(format!(
                                "node name '{canonical}' is reserved or ambiguous"
                            )));
                        }

                        // Rules table: find matching rule (closed by default if none)
                        let rule = hub
                            .rules
                            .iter()
                            .find(|r| spiffe_uri_matches_pattern(uri, &r.pattern));
                        let allow = rule.map(|r| r.allow.clone()).unwrap_or_default();

                        let peer_config = PeerConfig {
                            observe_labels: rule.is_some_and(|r| r.observe_labels),
                            observe_transcript: rule.is_some_and(|r| r.observe_transcript),
                            observe_public: rule.is_some_and(|r| r.observe_public),
                            observe_public_overrides: rule
                                .is_some_and(|r| r.observe_public_overrides),
                            name: canonical.clone(),
                            address: String::new(),
                            pin: Some(norm_pin.clone()),
                            ca: None,
                            identities: Some(vec![uri.clone()]),
                            allow,
                            from: None,
                            leaf: rule.is_some_and(|r| r.leaf),
                            principals: Vec::new(),
                            targets: rule.and_then(|r| r.targets.clone()),
                            dial: None,
                        };

                        self.admitted_clients
                            .write()
                            .map_err(|e| AppError::Internal(e.to_string()))?
                            .insert(
                                uri.clone(),
                                AdmittedClient {
                                    canonical_name: canonical.clone(),
                                    uri: uri.clone(),
                                    pin: norm_pin,
                                    config: peer_config.clone(),
                                    not_after: certificate_not_after(leaf.as_ref())?,
                                },
                            );

                        return Ok((peer_config, Some(uri.clone())));
                    }
                }
            }
        }

        Err(AppError::PeerRejected(
            "client certificate did not match any allowed pin or CA peer".to_string(),
        ))
    }
}

pub fn load_peers_file(path: &Path) -> Result<PeersMap, String> {
    PeersMap::load_from_file(path)
}

/// A-8 and AM-6 over a parsed peers file: host, pod and key-derived names share one
/// namespace with this node's own name, and no entry pins this node's own key.
#[allow(clippy::type_complexity)]
fn check_node_namespace(
    parsed: &[(
        PeerConfig,
        Option<Vec<rustls::pki_types::TrustAnchor<'static>>>,
        String,
        String,
    )],
    own: Option<&OwnNode>,
) -> Result<(), String> {
    let mut seen: HashMap<&str, (&str, &str)> = HashMap::new();
    for (peer, _, canonical, source) in parsed {
        if let Some(own) = own {
            if *canonical == own.name {
                return Err(format!(
                    "node name '{canonical}' collides: peer '{}' ({source}) has this node's own name",
                    peer.name
                ));
            }
            if let (Some(pin), Some(own_pin)) = (&peer.pin, &own.pin) {
                if normalize_pin(pin) == normalize_pin(own_pin) {
                    return Err(format!(
                        "peer '{}' pins this node's own key; one node has one canonical name ('{}')",
                        peer.name, own.name
                    ));
                }
            }
        }
        if let Some((other, other_source)) = seen.insert(canonical, (&peer.name, source)) {
            return Err(format!(
                "node name '{canonical}' collides: peer '{other}' ({other_source}) and peer '{}' ({source})",
                peer.name
            ));
        }
    }
    Ok(())
}

/// A ref as it goes on the wire: in `<ref>@<node>` (a hop through a hub), a node this
/// node knows by nickname is written as its canonical name.
pub fn wire_ref(peers: &PeersMap, r: &str) -> String {
    match split_peer_ref(r) {
        Some((target, node)) => match peers.get(node).and_then(|p| peers.canonical_name(&p.name)) {
            Some(canonical) => format!("{target}@{canonical}"),
            None => r.to_string(),
        },
        None => r.to_string(),
    }
}

pub fn split_peer_ref(r: &str) -> Option<(&str, &str)> {
    let r = r.trim();
    if let Some(pos) = r.rfind('@') {
        let target = &r[..pos];
        let host = &r[pos + 1..];
        if !target.is_empty() && !host.is_empty() {
            return Some((target, host));
        }
    }
    None
}

// -----------------------------------------------------------------------------
// Pin Extraction & Normalization
// -----------------------------------------------------------------------------

/// Serve start: cancels every open pairing intent (no ceremony survives a restart), then
/// applies the store to the first policy generation. A failed cancel is logged and never
/// blocks serving or revocation; an unreadable store still refuses to start.
pub fn attach_pairing_reloader(fs: &FedState, reloader: &Arc<CredentialReloader>) {
    if fs
        .dynamic_tls
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_none()
    {
        let initial = fs.current_peers();
        crate::pairing::store::revocations_for_db(&fs.db).register_token(&initial.generation_token);
    }
    crate::pairing::service::attach_reloader(fs, reloader);
}

pub fn attempt_pairing_startup_cancel(fs: &FedState) -> Result<usize, String> {
    crate::pairing::service::pairing_runtime(fs)
        .service
        .attempt_startup_cancel(fs)
        .map_err(|e| e.to_string())
}

pub fn startup_pairing_authority(
    conn: &rusqlite::Connection,
    peers: &mut PeersMap,
    own_cert_der: &[u8],
) -> Result<(), String> {
    if let Err(e) = crate::pairing::store::cancel_open_intents(conn) {
        tracing::warn!("pairing: cancelling open intents at startup failed: {e}");
    }
    peers
        .apply_pairing_authority(conn, own_cert_der)
        .map(|_| ())
}

pub fn normalize_pin(pin: &str) -> String {
    let s = pin.trim();
    let s = s.strip_prefix("sha256:").unwrap_or(s);
    let s = s.strip_prefix("SHA256:").unwrap_or(s);
    s.to_ascii_lowercase()
}

pub fn spki_sha256_from_der(cert_der: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("Failed to parse X.509 certificate: {e}"))?;
    let spki_bytes = cert.tbs_certificate.subject_pki.raw;
    use sha2::Digest;
    let hash = sha2::Sha256::digest(spki_bytes);
    Ok(hex::encode(hash))
}

pub fn extract_uri_sans(cert_der: &[u8]) -> Result<Vec<String>, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("Failed to parse X.509 certificate: {e}"))?;
    let mut uris = Vec::new();
    for ext in cert.extensions() {
        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for name in &san.general_names {
                if let x509_parser::extensions::GeneralName::URI(uri) = name {
                    uris.push(uri.to_string());
                }
            }
        }
    }
    Ok(uris)
}

fn ca_root_fingerprints(pem: &[u8]) -> Result<Vec<[u8; 32]>, String> {
    use rustls::pki_types::pem::PemObject;
    use sha2::Digest;
    CertificateDer::pem_slice_iter(pem)
        .map(|cert| {
            cert.map(|der| sha2::Sha256::digest(der.as_ref()).into())
                .map_err(|e| format!("failed to parse CA PEM bundle: {e}"))
        })
        .collect()
}

pub fn parse_ca_bundle_pem(
    pem_bytes: &[u8],
) -> Result<Vec<rustls::pki_types::TrustAnchor<'static>>, String> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse CA PEM bundle: {e}"))?;

    if certs.is_empty() {
        return Err("CA PEM bundle contains 0 certificates".to_string());
    }

    let mut anchors = Vec::with_capacity(certs.len());
    for cert in &certs {
        let is_ca = {
            let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
                .map_err(|e| format!("failed to parse certificate in CA bundle: {e}"))?;
            let mut found_ca = false;
            for ext in parsed.extensions() {
                if let x509_parser::extensions::ParsedExtension::BasicConstraints(bc) =
                    ext.parsed_extension()
                {
                    found_ca = bc.ca;
                    break;
                }
            }
            found_ca
        };
        if !is_ca {
            return Err(
                "CA PEM bundle contains a certificate that is not a CA (basicConstraints CA:TRUE required)"
                    .to_string(),
            );
        }

        let ta = webpki::anchor_from_trusted_cert(cert)
            .map_err(|e| format!("failed to parse trust anchor from certificate: {e}"))?;
        anchors.push(ta.to_owned());
    }
    Ok(anchors)
}

pub fn verify_cert_chain(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    anchors: &[rustls::pki_types::TrustAnchor<'_>],
    now: UnixTime,
    usage: webpki::KeyUsage,
) -> Result<(), rustls::Error> {
    let ee = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        intermediates,
        now,
        usage,
        None,
        None,
    )
    .map_err(|e| match e {
        webpki::Error::CertExpired { .. } => {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)
        }
        webpki::Error::CertNotValidYet { .. } => {
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet)
        }
        webpki::Error::UnknownIssuer => {
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        }
        _ => rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ),
    })?;

    Ok(())
}

// -----------------------------------------------------------------------------
// Custom TLS Verifiers (Pinned SPKI Hash)
// -----------------------------------------------------------------------------

#[derive(Debug)]
pub struct PinnedClientCertVerifier {
    allowed_pins: Arc<HashMap<String, String>>, // pin -> peer_name
}

impl PinnedClientCertVerifier {
    pub fn new(allowed_pins: Arc<HashMap<String, String>>) -> Self {
        Self { allowed_pins }
    }
}

impl rustls::server::danger::ClientCertVerifier for PinnedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let pin = spki_sha256_from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let norm_pin = normalize_pin(&pin);
        if self.allowed_pins.contains_key(&norm_pin) {
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    expected_pin: String,
    /// This pinned entry's key, and the peers file, for AM-6.
    peer_name: String,
    peers: Option<Arc<PeersMap>>,
}

impl PinnedServerCertVerifier {
    pub fn new(expected_pin: &str) -> Self {
        Self {
            expected_pin: normalize_pin(expected_pin),
            peer_name: String::new(),
            peers: None,
        }
    }

    /// Refuse a server that also authenticates as a CA entry of the peers file (AM-6).
    pub fn refusing_ca(mut self, peer_name: &str, peers: Arc<PeersMap>) -> Self {
        self.peer_name = peer_name.to_string();
        self.peers = Some(peers);
        self
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(peers) = &self.peers {
            peers
                .check_certificate_deny(end_entity)
                .map_err(|error| rustls::Error::General(error.to_string()))?;
        }
        let pin = spki_sha256_from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let norm_pin = normalize_pin(&pin);
        if norm_pin != self.expected_pin {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        if let Some(peers) = &self.peers {
            let ca = peers.ca_entries_for(
                end_entity,
                intermediates,
                now,
                webpki::KeyUsage::server_auth(),
            );
            if !ca.is_empty() {
                let msg =
                    one_node_two_names(&self.peer_name, ca.iter().map(|(p, _)| p.name.as_str()));
                tracing::warn!("{msg}");
                return Err(rustls::Error::General(msg));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
pub struct CombinedClientCertVerifier {
    peers: Arc<PeersMap>,
}

impl CombinedClientCertVerifier {
    pub fn new(peers: Arc<PeersMap>) -> Self {
        Self { peers }
    }
}

impl rustls::server::danger::ClientCertVerifier for CombinedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        self.peers
            .check_certificate_deny(end_entity)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        let pin = spki_sha256_from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let norm_pin = normalize_pin(&pin);
        let any_pin_match = self.peers.get_by_pin(&norm_pin);

        let ca_matches: Vec<&PeerConfig> = self
            .peers
            .ca_entries_for(
                end_entity,
                intermediates,
                now,
                webpki::KeyUsage::client_auth(),
            )
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| !p.allow.is_empty())
            .collect();

        // AM-6: a CA-authenticated connection presenting a pinned entry's key is one node
        // under two names; refuse it (including outbound-only pinned peers).
        if let Some(pin_peer) = any_pin_match {
            if !ca_matches.is_empty() {
                tracing::warn!(
                    "{}",
                    one_node_two_names(&pin_peer.name, ca_matches.iter().map(|p| p.name.as_str()))
                );
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
            if pin_peer.allow.is_empty() {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
            return Ok(rustls::server::danger::ClientCertVerified::assertion());
        }

        if ca_matches.len() > 1 {
            tracing::warn!(
                "Presented certificate matches multiple CA peers; refusing (fail closed)"
            );
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        if ca_matches.len() == 1 {
            return Ok(rustls::server::danger::ClientCertVerified::assertion());
        }

        // Manual pairing admission (PR 4, B1): exact Ed25519 SPKI with an active manual grant
        // and no peers-file/CA name collision.
        if let Ok(dev_bytes) = hex::decode(&norm_pin) {
            if let Ok(dev_id) = <[u8; 32]>::try_from(dev_bytes.as_slice()) {
                let spki_ok = crate::pairing::ceremony::spki_der_from_cert(end_entity.as_ref())
                    .and_then(|spki| crate::pairing::codec::extract_ed25519_pubkey(&spki))
                    .is_ok();
                let now = crate::storage::now_epoch_secs();
                let id_str = crate::pairing::codec::SpkiDeviceId(dev_id).to_device_id_string();
                if spki_ok
                    && self.peers.has_active_manual_grant(&dev_id, now)
                    && !self.peers.peers_by_name.contains_key(&id_str)
                {
                    return Ok(rustls::server::danger::ClientCertVerified::assertion());
                }
            }
        }

        if self.peers.hub.is_some() {
            let uris = extract_uri_sans(end_entity.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            if uris.len() == 1 {
                let uri = &uris[0];
                if self
                    .peers
                    .hub_certificate_allowed(uri, end_entity, intermediates, now)
                {
                    let canonical = crate::node::node_name_from_uri(uri).map_err(|_| {
                        rustls::Error::InvalidCertificate(
                            rustls::CertificateError::ApplicationVerificationFailure,
                        )
                    })?;

                    if !self.peers.dynamic_uri_owns_alias(uri, &canonical) {
                        return Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::ApplicationVerificationFailure,
                        ));
                    }

                    return Ok(rustls::server::danger::ClientCertVerified::assertion());
                }
            }
        }

        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The AM-6 refusal: one key reached both as a pinned entry and as CA entries.
fn one_node_two_names<'a>(pinned: &str, ca: impl Iterator<Item = &'a str>) -> String {
    let ca: Vec<String> = ca.map(|n| format!("'{n}'")).collect();
    format!(
        "certificate presents the key pinned for peer '{pinned}' and the CA identity of peer {}; \
         one node has one canonical name, so configure it once; refusing",
        ca.join(", ")
    )
}

#[derive(Debug)]
pub struct CaServerCertVerifier {
    deny: DenyPolicy,
    anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
    allowed_identities: Vec<String>,
    /// This CA entry's key, and the peers file's pinned keys (pin -> entry key), for AM-6.
    peer_name: String,
    pinned: HashMap<String, String>,
}

impl CaServerCertVerifier {
    pub fn new(
        anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
        allowed_identities: Vec<String>,
    ) -> Self {
        Self {
            deny: DenyPolicy::default(),
            anchors,
            allowed_identities,
            peer_name: String::new(),
            pinned: HashMap::new(),
        }
    }

    pub fn with_deny(mut self, deny: DenyPolicy) -> Self {
        self.deny = deny;
        self
    }

    /// Refuse a server whose key is pinned by another entry of the peers file (AM-6).
    pub fn refusing_pinned(mut self, peer_name: &str, pinned: HashMap<String, String>) -> Self {
        self.peer_name = peer_name.to_string();
        self.pinned = pinned;
        self
    }
}

impl rustls::client::danger::ServerCertVerifier for CaServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let pin = spki_sha256_from_der(end_entity.as_ref())
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        let uris = extract_uri_sans(end_entity.as_ref())
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        if self.deny.rejects(&pin, &uris) {
            return Err(rustls::Error::General("peer certificate is denied".into()));
        }
        verify_cert_chain(
            end_entity,
            intermediates,
            &self.anchors,
            now,
            webpki::KeyUsage::server_auth(),
        )?;

        let uris = extract_uri_sans(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if uris.len() != 1 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        if !uri_matches_any_identity(&uris[0], &self.allowed_identities) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        let pin = spki_sha256_from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if let Some(pinned) = self.pinned.get(&normalize_pin(&pin)) {
            let msg = one_node_two_names(pinned, std::iter::once(self.peer_name.as_str()));
            tracing::warn!("{msg}");
            return Err(rustls::Error::General(msg));
        }

        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// -----------------------------------------------------------------------------
// Token Bucket Rate Limiting
// -----------------------------------------------------------------------------

#[derive(Debug)]
struct TokenBucket {
    capacity: f64,
    tokens: f64,
    fill_rate_per_sec: f64,
    last_update: tokio::time::Instant,
}

impl TokenBucket {
    fn new(capacity: f64, fill_rate_per_sec: f64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            fill_rate_per_sec,
            last_update: tokio::time::Instant::now(),
        }
    }

    fn take(&mut self, count: f64) -> bool {
        let now = tokio::time::Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f64();
        self.last_update = now;
        self.tokens = (self.tokens + elapsed * self.fill_rate_per_sec).min(self.capacity);

        if self.tokens >= count {
            self.tokens -= count;
            true
        } else {
            false
        }
    }
}

pub const DEFAULT_OBSERVE_TEXT_PER_MINUTE: u32 = 600;

pub const DEFAULT_OBSERVE_PER_MINUTE: u32 = 240;

#[derive(Debug)]
pub struct RateLimiter {
    peer_limit: f64,
    principal_limit: f64,
    observe_text_limit: f64,
    observe_limit: f64,
    peer_buckets: Mutex<HashMap<String, TokenBucket>>,
    principal_buckets: Mutex<HashMap<(String, String), TokenBucket>>,
    control_buckets: Mutex<HashMap<String, TokenBucket>>,
}

impl RateLimiter {
    pub fn new(peer_per_min: u32, principal_per_min: u32) -> Self {
        Self {
            peer_limit: peer_per_min as f64,
            principal_limit: principal_per_min as f64,
            observe_text_limit: f64::from(DEFAULT_OBSERVE_TEXT_PER_MINUTE),
            observe_limit: peer_per_min as f64,
            peer_buckets: Mutex::new(HashMap::new()),
            principal_buckets: Mutex::new(HashMap::new()),
            control_buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_observe_text_limit(mut self, per_minute: u32) -> Self {
        self.observe_text_limit = f64::from(per_minute);
        self
    }

    pub(crate) fn check_observe_text(&self, peer: &str) -> bool {
        let limit = self.observe_text_limit;
        self.peer_buckets
            .lock()
            .unwrap()
            .entry(format!("observe-text:{peer}"))
            .or_insert_with(|| TokenBucket::new(limit, limit / 60.0))
            .take(1.0)
    }

    pub fn with_observe_limit(mut self, requests_per_minute: u32) -> Self {
        self.observe_limit = f64::from(requests_per_minute);
        self
    }

    pub fn check_control(&self, peer: &str) -> bool {
        let mut buckets = self.control_buckets.lock().unwrap();
        buckets
            .entry(peer.to_string())
            .or_insert_with(|| TokenBucket::new(120.0, 2.0))
            .take(1.0)
    }

    pub fn check_and_consume(&self, peer: &str, principal_key: Option<&str>) -> bool {
        let limit = if peer.starts_with("observe:") {
            self.observe_limit
        } else {
            self.peer_limit
        };
        let mut p_buckets = self.peer_buckets.lock().unwrap();
        let peer_bucket = p_buckets
            .entry(peer.to_string())
            .or_insert_with(|| TokenBucket::new(limit, limit / 60.0));

        if !peer_bucket.take(1.0) {
            return false;
        }

        if let Some(pkey) = principal_key {
            let mut pr_buckets = self.principal_buckets.lock().unwrap();
            let pr_bucket = pr_buckets
                .entry((peer.to_string(), pkey.to_string()))
                .or_insert_with(|| {
                    TokenBucket::new(self.principal_limit, self.principal_limit / 60.0)
                });
            if !pr_bucket.take(1.0) {
                return false;
            }
        }

        true
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn projection_budget_sustains_a_fleet_with_three_open_views_per_node() {
    let nodes: Vec<_> = (0..4)
        .map(|_| RateLimiter::new(60, 20).with_observe_limit(DEFAULT_OBSERVE_PER_MINUTE))
        .collect();
    let mut totals = [0; 4];
    for second in 0..360 {
        let cursor_poll = if second % 30 == 0 { 0 } else { 1 };
        for node in &nodes {
            let mut request = |kind| {
                assert!(
                    node.check_and_consume("observe:collector", None),
                    "limited at second {second}, request kind {kind}"
                );
                totals[kind] += 1;
            };
            request(2);
            if second % 2 == 0 {
                request(cursor_poll);
                for _ in 0..3 {
                    request(3);
                }
            }
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    assert_eq!(totals, [48, 672, 1440, 2160]);
    let node = &nodes[0];
    assert!((0..60).all(|_| node.check_and_consume("ordinary-peer", None)));
    assert!(!node.check_and_consume("ordinary-peer", None));
}

// -----------------------------------------------------------------------------
// Wire Protocol Envelopes
// -----------------------------------------------------------------------------

/// The ordinary send and reply envelope version on `/fed/v2`.
pub const WIRE_VERSION: u32 = 2;
// Only service-only sends use this version. A v2-only peer rejects it before delivery.
pub(crate) const SERVICE_ONLY_WIRE_VERSION: u32 = 3;

/// The hop mark (A3, X26): set by the node that forwarded an envelope, which attests the
/// origin's node. An envelope carrying it is never forwarded again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FedForwarded {
    pub forwarder: String,
    /// The forwarder's `targets` for the destination (A20), which the destination enforces
    /// on what the reference resolves to there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<String>>,
}

/// A message between nodes. Its `origin` is one shape for every sender (A12): the sending
/// node attests the ID or service name, and the receiving node attests the node name from
/// the identity it authenticated (N-2), so `origin.node` is read only on a forwarded
/// envelope, where the forwarder attests it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FedEnvelope {
    pub v: u32,
    pub id: String,
    pub origin: storage::Origin,
    pub to: FedTarget,
    pub body: String,
    pub thread_id: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded: Option<FedForwarded>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
}

/// An envelope's origin with its node attested by this node: the authenticated peer's
/// canonical name, or for a forwarded envelope the node its forwarder attested (N-2). The
/// origin's own parts are checked: a service name, an instance ID, or an anonymous `from`.
fn attested_origin(
    envelope_origin: &storage::Origin,
    sender_node: &str,
    forwarded: Option<&FedForwarded>,
) -> Result<storage::Origin, AppError> {
    let node = match forwarded {
        Some(fwd) if fwd.forwarder != sender_node => {
            return Err(AppError::BadRequest(format!(
                "forwarder '{}' is not the authenticated peer '{sender_node}'",
                fwd.forwarder
            )))
        }
        Some(_) => envelope_origin.node.clone(),
        None => sender_node.to_string(),
    };
    let origin = storage::Origin {
        node,
        ..envelope_origin.clone()
    };
    check_origin(&origin)?;
    Ok(origin)
}

pub fn validate_no_control_chars(field: &str, val: &str) -> Result<(), AppError> {
    if val.contains(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "invalid {field}: contains control characters"
        )));
    }
    Ok(())
}

pub fn check_origin(origin: &storage::Origin) -> Result<(), AppError> {
    if !origin.node.is_empty()
        && (origin.node.contains('@')
            || origin.node.contains('·')
            || origin.node.contains(char::is_control)
            || origin.node.contains(char::is_whitespace))
    {
        return Err(AppError::BadRequest(format!(
            "invalid origin node '{}'",
            origin.node
        )));
    }
    match (&origin.service, &origin.id) {
        (Some(_), Some(_)) => Err(AppError::BadRequest(
            "origin names both a service and an instance".to_string(),
        )),
        (Some(name), None) => crate::claim::validate_service_name(name),
        (None, Some(id))
            if id.is_empty()
                || id.len() > 128
                || id.contains('@')
                || id.contains(char::is_control) =>
        {
            Err(AppError::BadRequest(format!("invalid instance id '{id}'")))
        }
        (None, None) => {
            inbox::sanitize_from("", origin.label.as_deref().unwrap_or_default()).map(|_| ())
        }
        _ => Ok(()),
    }
}

/// Parses a rendered `from_name` (`<label> · <id>@<node>`, `<from> · anon@<node>`, or
/// `<id>@<node>`) back into an `Origin` and validates it with `check_origin` and
/// control-character validation (XB2 F5).
pub fn check_rendered_from_name(from_name: &str) -> Result<(), AppError> {
    validate_no_control_chars("from_name", from_name)?;
    if from_name.is_empty()
        || from_name.contains('"')
        || from_name.contains('<')
        || from_name.contains('>')
    {
        return Err(AppError::BadRequest(format!(
            "invalid from_name '{from_name}'"
        )));
    }
    let origin = if let Some((label, right)) = from_name.split_once(" · ") {
        if label.is_empty() || label.contains('@') || label.contains('·') {
            return Err(AppError::BadRequest(format!(
                "invalid label in from_name '{from_name}'"
            )));
        }
        let Some((key, node)) = right.split_once('@') else {
            return Err(AppError::BadRequest(format!(
                "missing '@node' in from_name '{from_name}'"
            )));
        };
        if node.is_empty() {
            return Err(AppError::BadRequest(format!(
                "empty node in from_name '{from_name}'"
            )));
        }
        if key == "anon" {
            storage::Origin::anonymous(label, node)
        } else {
            storage::Origin::instance(key, node, Some(label))
        }
    } else {
        let Some((key, node)) = from_name.split_once('@') else {
            return Err(AppError::BadRequest(format!(
                "missing '@node' in from_name '{from_name}'"
            )));
        };
        if node.is_empty() {
            return Err(AppError::BadRequest(format!(
                "empty node in from_name '{from_name}'"
            )));
        }
        storage::Origin::instance(key, node, None)
    };
    check_origin(&origin)
}

/// Validates a pulled `FedInboxMessage` on the hub pull path using `check_origin` and
/// control-character validation (XB2 F5).
pub fn validate_pulled_message(msg: &FedInboxMessage) -> Result<(), AppError> {
    if attachments::normalize_refs(&msg.attachments, usize::MAX)? != msg.attachments {
        return Err(AppError::BadRequest(
            "attachment refs must be canonical".into(),
        ));
    }
    if msg.id.is_empty() || msg.id.len() > 128 || msg.id.contains(char::is_whitespace) {
        return Err(AppError::BadRequest(format!(
            "invalid pulled message id '{}'",
            msg.id
        )));
    }
    validate_no_control_chars("id", &msg.id)?;
    if msg.origin.node.is_empty() {
        return Err(AppError::BadRequest(
            "pulled message origin node is empty".to_string(),
        ));
    }
    check_origin(&msg.origin)?;
    if let Some(ref to) = msg.to {
        validate_no_control_chars("to", to)?;
    }
    if msg.selection.is_some()
        && (msg.v == Some(SERVICE_ONLY_WIRE_VERSION)
            || msg.in_reply_to.is_some()
            || !msg.to.as_deref().is_some_and(crate::mesh::is_name))
    {
        return Err(AppError::BadRequest("invalid label selection".into()));
    }
    if let Some(ref in_reply_to) = msg.in_reply_to {
        if in_reply_to.is_empty()
            || in_reply_to.len() > 128
            || in_reply_to.contains(char::is_whitespace)
        {
            return Err(AppError::BadRequest(format!(
                "invalid pulled message in_reply_to '{in_reply_to}'"
            )));
        }
        validate_no_control_chars("in_reply_to", in_reply_to)?;
    }
    match msg.v {
        None | Some(WIRE_VERSION) => {
            if msg.expires_at.is_some() {
                return Err(AppError::BadRequest(
                    "a delivery deadline requires a service-only send".into(),
                ));
            }
        }
        Some(SERVICE_ONLY_WIRE_VERSION) => {
            crate::surface::validate_service_not_expired(msg.expires_at)?;
        }
        Some(other) => {
            return Err(AppError::BadRequest(format!(
                "unsupported pulled message version {other}"
            )));
        }
    }
    Ok(())
}

fn authorize_pulled_relay(
    peers: &PeersMap,
    peer_name: &str,
    msg: &FedInboxMessage,
) -> Result<(), AppError> {
    let peer = peers
        .get(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_owned()))?;
    let hub_node = peers
        .canonical_name(&peer.name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_owned()))?;
    // Transparent routing: a member's message is admitted by the route's grant for its
    // original sender, not by the hub's `relayed` right.
    if msg.origin.node != hub_node {
        if let Some(cfg) = peers.routed_policy(&peer.name, &msg.origin.node) {
            let (op, label) = match msg.in_reply_to {
                Some(_) => (crate::pairing::auth::Operation::Reply, "reply"),
                None => (crate::pairing::auth::Operation::Send, "send"),
            };
            let principal = origin_filter_key(&msg.origin);
            let resource = crate::pairing::auth::Resource {
                target: msg
                    .selection
                    .as_ref()
                    .map(|s| s.id.as_str())
                    .or(msg.to.as_deref()),
                principal: Some(&principal),
                body_bytes: msg.body.len() as u64,
                attachment_bytes: msg.attachments.iter().map(|a| a.size as u64).sum(),
            };
            if !crate::pairing::auth::LegacyPredicates::from_peer(&cfg).allows(op, &resource) {
                return Err(AppError::OpDenied(format!(
                    "routed {label} from '{}' not allowed",
                    msg.origin.node
                )));
            }
            return Ok(());
        }
    }
    if msg.origin.node != hub_node
        && !peer
            .allow
            .iter()
            .any(|right| right == "relayed" || right == "relay")
    {
        return Err(AppError::OpDenied(
            "relayed messages not allowed for peer".into(),
        ));
    }
    Ok(())
}

/// Validates a `Transfer` received in `handoff::step` using `check_origin` and
/// control-character validation (XB2 F5).
pub fn validate_handoff_transfer(
    transfer: &crate::handoff::Transfer,
    holder_node: &str,
) -> Result<(), AppError> {
    for m in &transfer.messages {
        if m.id.is_empty() || m.id.len() > 128 || m.id.contains(char::is_whitespace) {
            return Err(AppError::BadRequest(format!(
                "invalid handoff message id '{}'",
                m.id
            )));
        }
        validate_no_control_chars("id", &m.id)?;
        validate_no_control_chars("instance_id", &m.instance_id)?;
        check_rendered_from_name(&m.from_name)?;
    }
    for r in &transfer.records {
        if r.id.is_empty() || r.id.len() > 128 || r.id.contains(char::is_whitespace) {
            return Err(AppError::BadRequest(format!(
                "invalid handoff record id '{}'",
                r.id
            )));
        }
        validate_no_control_chars("id", &r.id)?;
        validate_no_control_chars("session_id", &r.session_id)?;
        validate_no_control_chars("thread_id", &r.thread_id)?;
        check_rendered_from_name(&r.from_name)?;
        if let Some(ref ret_id) = r.return_session_id {
            let origin = if r.return_harness.as_deref() == Some("svc") {
                storage::Origin::service(ret_id, holder_node)
            } else {
                storage::Origin::instance(ret_id, holder_node, None)
            };
            check_origin(&origin)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FedInboxMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<LabelSelection>,
    pub id: String,
    pub origin: storage::Origin,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// One item of a dial-out client's mailbox: a message, or a `list` query it answers on its
/// next long-poll (A-1, AM-1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FedInboxItem {
    Message(FedInboxMessage),
    Observe {
        request: crate::observe_relay::Control,
    },
    Attachment {
        query: String,
        item_id: String,
        index: usize,
        offset: u64,
        length: usize,
    },
    List {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        v: Option<u32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        read_only: bool,
        /// A routed list: the member node the hub asks on behalf of, answered under the
        /// client's route.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        /// The asker's filter (v4); an older client ignores it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<ListFilter>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FedTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<LabelSelection>,
    pub r#ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// A reply between nodes. The `replier`'s node is attested by the receiving node (N-2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FedReplyEnvelope {
    pub v: u32,
    pub id: String,
    pub in_reply_to: String,
    pub replier: storage::Origin,
    pub text: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
}

/// One entry of a node's `list` answer (A4, A-12, A16, XL1, XF3): an instance ID or a
/// service name, its kind, harness, label and status, the user it belongs to, and its
/// timestamp (`registered_at` when live, `last_seen` when inactive). The asking node adds
/// the node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FedListEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_shadowed: Option<bool>,
    pub status: String,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<crate::session_context::SessionContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// A dial-out client's answer to a mailbox `list` query: its entries, or `denied` when its
/// entry for the asking node withholds `list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum FedListAnswer {
    Ok {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        v: Option<u32>,
        entries: Vec<FedListEntry>,
        /// The node cut its answer to the asker's `limit` or read cap (v4).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        truncated: bool,
    },
    Denied,
}

/// What a `list` asker wants from a peer (v4): the caller's `status`, `within`, `kind`,
/// `name` and `limit`, and the most bytes of entries it reads (`max_bytes`). A node older
/// than v4 ignores them and answers its full listing, which the asker filters itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListFilter {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resolution: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// An entry whose ID or label is this name (bare-reference resolution, handoff).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

impl ListFilter {
    /// The filter as query parameters, `&`-prefixed.
    fn query(&self) -> String {
        let mut q = openidconnect::url::form_urlencoded::Serializer::new(String::new());
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                q.append_pair(k, &v);
            }
        };
        put("resolution", self.resolution.then(|| "true".into()));
        put("status", self.status.clone());
        put("within", self.within.map(|n| n.to_string()));
        put("kind", self.kind.clone());
        put("name", self.name.clone());
        put("limit", self.limit.map(|n| n.to_string()));
        put("max_bytes", self.max_bytes.map(|n| n.to_string()));
        let q = q.finish();
        if q.is_empty() {
            q
        } else {
            format!("&{q}")
        }
    }
}

/// The `detail` of an `ok` node whose `list` answer was cut to the asker's `limit` or read cap.
pub const TRUNCATED_LIST: &str = "truncated";

/// The `status` of a node that answered `list` but whose answer could not be read (over the
/// read cap, or malformed). The node is reachable, so it is not `unreachable`.
pub const LIST_ERROR: &str = "error";

/// `list` queries waiting in dial-out clients' mailboxes, and the askers awaiting them.
#[derive(Default)]
pub struct ListQueries {
    pending: Mutex<HashMap<String, Vec<PendingList>>>,
    waiting: Mutex<HashMap<String, ListWaiter>>,
    strict_service_peers: Mutex<HashMap<String, bool>>,
    /// Per dial-out client: its inbox polls in flight, and when its last one ended.
    polling: Mutex<HashMap<String, (usize, std::time::Instant)>>,
}

/// How long after its last inbox poll a dial-out client still counts as connected: it polls
/// again at once after each answer, and backs off at most 5 s after an error.
const LEAF_POLL_GRACE: Duration = Duration::from_secs(10);

/// An inbox poll in flight; its drop records when the client was last seen.
pub(crate) struct LeafPoll<'a>(&'a ListQueries, String);

impl Drop for LeafPoll<'_> {
    fn drop(&mut self) {
        if let Ok(mut polling) = self.0.polling.lock() {
            let entry = polling
                .entry(self.1.clone())
                .or_insert((1, std::time::Instant::now()));
            *entry = (entry.0.saturating_sub(1), std::time::Instant::now());
        }
    }
}

/// A queued `list` query: its ID, whether it is read-only, for a routed list the member
/// node the hub asks on behalf of, and the asker's filter (v4).
type PendingList = (String, bool, Option<String>, Option<ListFilter>);

/// A `list` asked of a dial-out client: its answer and the answering user, or why its
/// answer could not be read.
type ListOutcome = Result<(FedListAnswer, String), String>;

type ListWaiter = (String, tokio::sync::oneshot::Sender<ListOutcome>);

impl ListQueries {
    pub(crate) fn poll_started(&self, peer: &str) -> LeafPoll<'_> {
        if let Ok(mut polling) = self.polling.lock() {
            let entry = polling
                .entry(peer.to_string())
                .or_insert((0, std::time::Instant::now()));
            *entry = (entry.0 + 1, std::time::Instant::now());
        }
        LeafPoll(self, peer.to_string())
    }

    /// Whether the dial-out client `peer` is polling, or polled within `LEAF_POLL_GRACE`: one
    /// that is not would only let a `list` query wait out its timeout.
    pub fn connected(&self, peer: &str) -> bool {
        self.polling.lock().is_ok_and(|polling| {
            polling
                .get(peer)
                .is_some_and(|(active, last)| *active > 0 || last.elapsed() < LEAF_POLL_GRACE)
        })
    }

    pub fn record_leaf_strict_service(&self, peer: &str, supported: bool) {
        if let Ok(mut map) = self.strict_service_peers.lock() {
            map.insert(peer.to_string(), supported);
        }
    }

    fn leaf_strict_service(&self, peer: &str) -> Option<bool> {
        self.strict_service_peers
            .lock()
            .ok()
            .and_then(|map| map.get(peer).copied())
    }

    fn ask(
        &self,
        peer: &str,
        read_only: bool,
        origin: Option<&str>,
        filter: Option<&ListFilter>,
    ) -> (String, tokio::sync::oneshot::Receiver<ListOutcome>) {
        let query = ulid::Ulid::new().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Ok(mut w) = self.waiting.lock() {
            w.insert(query.clone(), (peer.to_string(), tx));
        }
        if let Ok(mut p) = self.pending.lock() {
            p.entry(peer.to_string()).or_default().push((
                query.clone(),
                read_only,
                origin.map(str::to_string),
                filter.cloned(),
            ));
        }
        (query, rx)
    }

    fn forget(&self, query: &str) {
        if let Ok(mut w) = self.waiting.lock() {
            w.remove(query);
        }
        if let Ok(mut p) = self.pending.lock() {
            for qs in p.values_mut() {
                qs.retain(|(q, ..)| q != query);
            }
        }
    }

    fn next_for(&self, peer: &str) -> Option<PendingList> {
        let mut p = self.pending.lock().ok()?;
        let qs = p.get_mut(peer)?;
        (!qs.is_empty()).then(|| qs.remove(0))
    }

    fn answer(&self, query: &str, peer: &str, answer: FedListAnswer, user: String) -> bool {
        self.settle(query, peer, Ok((answer, user)))
    }

    /// `peer` answered `query` with something that is not a listing.
    fn fail(&self, query: &str, peer: &str, detail: String) -> bool {
        self.settle(query, peer, Err(detail))
    }

    fn settle(&self, query: &str, peer: &str, outcome: ListOutcome) -> bool {
        let Ok(mut w) = self.waiting.lock() else {
            return false;
        };
        match w.get(query) {
            Some((asked, _)) if asked == peer => {
                let (_, tx) = w.remove(query).expect("present");
                tx.send(outcome).is_ok()
            }
            _ => false,
        }
    }
}

// -----------------------------------------------------------------------------
// Authenticated Peer Context
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedPeer {
    pub leaf_authority: LeafAuthority,
    pub name: String,
    pub pin: String,
    pub uri: Option<String>,
    pub certificate_has_uri: bool,
    /// The user of the certificate the peer presented (A16), empty when it names none, so
    /// that no listing entry matches it (P-3).
    pub user: String,
    pub remote_ip: IpAddr,
}

// -----------------------------------------------------------------------------
// Federation State
// -----------------------------------------------------------------------------

#[derive(Clone)]
pub struct DynamicTls {
    pub cert_der: Vec<u8>,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub key_der: Vec<u8>,
    pub ca_anchors: HashMap<String, Vec<rustls::pki_types::TrustAnchor<'static>>>,
    pub acceptor: tokio_rustls::TlsAcceptor,
    pub peers: Arc<PeersMap>,
}

impl DynamicTls {
    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        if !self.cert_chain_der.is_empty() {
            self.cert_chain_der
                .iter()
                .map(|c| CertificateDer::from(c.clone()))
                .collect()
        } else {
            vec![CertificateDer::from(self.cert_der.clone())]
        }
    }
}

mod initial_peers {
    use super::PeersMap;
    use std::sync::{Arc, Mutex};

    /// Startup `PeersMap` fallback used exclusively by `FedState::current_peers()` before any
    /// `CredentialReloader` has populated `dynamic_tls`. Once `dynamic_tls` is populated, the
    /// startup copy is cleared (`None`) so it can never be returned after the first reload, and
    /// `dynamic_tls` reads recover through lock poison (`unwrap_or_else(|e| e.into_inner())`).
    #[derive(Clone, Default)]
    pub struct InitialPeers(Arc<Mutex<Option<Arc<PeersMap>>>>);

    impl From<Arc<PeersMap>> for InitialPeers {
        fn from(peers: Arc<PeersMap>) -> Self {
            Self(Arc::new(Mutex::new(Some(peers))))
        }
    }

    impl super::FedState {
        pub(super) fn dial_initial_peers(&self) -> Arc<PeersMap> {
            self.peers
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .expect("startup peers available before dynamic TLS")
        }

        #[cfg(any(test, feature = "test-hooks"))]
        pub fn fixture_replace_initial_peers(&self, peers: Arc<PeersMap>) {
            *self.peers.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(peers);
        }

        pub(super) fn clear_initial_peers(&self) {
            *self.peers.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }

        pub(crate) fn observe_tls_context(
            &self,
            fallback: &tokio_rustls::TlsAcceptor,
        ) -> (tokio_rustls::TlsAcceptor, Arc<PeersMap>) {
            let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ref tls) = *guard {
                return (tls.acceptor.clone(), tls.peers.clone());
            }
            let initial = self.peers.0.lock().unwrap_or_else(|e| e.into_inner());
            (
                fallback.clone(),
                initial
                    .clone()
                    .expect("startup peers available before dynamic TLS"),
            )
        }

        pub fn current_peers(&self) -> Arc<PeersMap> {
            let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ref dyn_tls) = *guard {
                return dyn_tls.peers.clone();
            }
            let init = self.peers.0.lock().unwrap_or_else(|e| e.into_inner());
            init.clone()
                .expect("initial peers cleared only after dynamic_tls is populated")
        }

        pub fn lease_enrollment_name(
            &self,
            uri: &str,
            allow_same_concrete: bool,
        ) -> Result<super::NameAuthorityLease<'_>, String> {
            let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
            let peers = match guard.as_ref() {
                Some(tls) => tls.peers.clone(),
                None => self
                    .peers
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    .expect("startup peers available before dynamic TLS"),
            };
            let name = crate::node::node_name_from_uri(uri)?;
            if name == self.node_name || !peers.enrollment_name_available(uri, allow_same_concrete)
            {
                return Err(format!("node name '{name}' is reserved or ambiguous"));
            }
            Ok(super::NameAuthorityLease { _tls: guard })
        }
    }
}
pub use initial_peers::InitialPeers;

pub struct NameAuthorityLease<'a> {
    _tls: std::sync::RwLockReadGuard<'a, Option<DynamicTls>>,
}

pub struct FedState {
    pub discovery: Arc<crate::discovery::state::State>,
    pub node_name: String,
    pub peers: InitialPeers,
    pub cert_der: Vec<u8>,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub key_der: Vec<u8>,
    pub rate_limiter: Arc<RateLimiter>,
    pub db: Arc<Mutex<rusqlite::Connection>>,
    /// Every sessions dir this node scans: a fed-side scan that saw fewer would release
    /// the claims held in the others.
    pub sessions_dirs: Vec<PathBuf>,
    pub agy_config: crate::agy::AgyConfig,
    pub agy_store: crate::agy::AgyStore,
    pub pi_store: crate::pi::PiStore,
    pub pi_notify_tx: broadcast::Sender<String>,
    pub svc_store: crate::svc::SvcStore,
    pub svc_notify_tx: broadcast::Sender<String>,
    pub notify_tx: broadcast::Sender<String>,
    pub max_body: usize,
    pub max_attachment_bytes: usize,
    pub is_leaf: bool,
    pub leaf_principal: Option<crate::svc::LeafAdmission>,
    pub outbound_replies_pushed: Arc<AtomicU64>,
    pub dynamic_tls: Arc<std::sync::RwLock<Option<DynamicTls>>>,
    /// How long an instance stays parked after it was last live (A14), for `list`.
    pub reply_ttl: Duration,
    pub list_queries: ListQueries,
    pub plugin_snapshot_cache: crate::observe_snapshot::PluginSnapshotCache,
}

#[cfg(any(test, feature = "test-hooks"))]
static TEST_FED_EPOCH_SECS: std::sync::OnceLock<Mutex<HashMap<usize, (u64, i64)>>> =
    std::sync::OnceLock::new();

#[cfg(any(test, feature = "test-hooks"))]
static TEST_FED_EPOCH_TOKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub struct EpochSecsGuard {
    key: usize,
    token: u64,
}

#[cfg(any(test, feature = "test-hooks"))]
impl EpochSecsGuard {
    pub fn set(&self, epoch_secs: i64) {
        let mut map = TEST_FED_EPOCH_SECS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap();
        map.insert(self.key, (self.token, epoch_secs));
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl Drop for EpochSecsGuard {
    fn drop(&mut self) {
        let mut map = TEST_FED_EPOCH_SECS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap();
        if map.get(&self.key).is_some_and(|(t, _)| *t == self.token) {
            map.remove(&self.key);
        }
    }
}

impl FedState {
    pub(crate) fn epoch_secs(&self) -> i64 {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let key = Arc::as_ptr(&self.db) as usize;
            if let Some(&(_, ts)) = TEST_FED_EPOCH_SECS
                .get_or_init(Mutex::default)
                .lock()
                .unwrap()
                .get(&key)
            {
                return ts;
            }
        }
        crate::storage::now_epoch_secs()
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_epoch_secs_for_test(&self, epoch_secs: Option<i64>) -> EpochSecsGuard {
        let key = Arc::as_ptr(&self.db) as usize;
        let token = TEST_FED_EPOCH_TOKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut map = TEST_FED_EPOCH_SECS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap();
        match epoch_secs {
            Some(ts) => {
                map.insert(key, (token, ts));
            }
            None => {
                map.remove(&key);
            }
        }
        EpochSecsGuard { key, token }
    }

    /// Startup and peer reload share the same eligibility and one worker per peer.
    pub fn start_inbox_pulls(
        self: &Arc<Self>,
        active: &Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let peers = self.current_peers();
        let mut running = active.lock().unwrap();
        let mut tasks = Vec::new();
        for (name, config) in peers.iter() {
            if !config.polls_inbox(self.is_leaf) || !running.insert(name.clone()) {
                continue;
            }
            let active = active.clone();
            let fs = self.clone();
            let peer = name.clone();
            tasks.push(tokio::spawn(async move {
                if fs.is_leaf {
                    let principal = fs
                        .leaf_principal
                        .as_ref()
                        .expect("leaf requires --leaf-principal");
                    crate::svc::run_leaf_inbox(
                        fs.clone(),
                        peer.clone(),
                        principal.clone(),
                        fs.db.clone(),
                        fs.svc_notify_tx.clone(),
                    )
                    .await;
                } else {
                    run_outbound_peer_pull_loop(fs, peer.clone()).await;
                }
                active.lock().unwrap().remove(&peer);
            }));
        }
        tasks
    }

    #[doc(hidden)]
    pub fn leaf_poll_active(&self, peer: &str) -> bool {
        self.list_queries
            .polling
            .lock()
            .is_ok_and(|polling| polling.get(peer).is_some_and(|(active, _)| *active > 0))
    }

    /// Single §5 / §5.4 authorization decision point (default DENY) for all inbound peer
    /// operations (`fed`, `surface`, `handoff`, `observe`, attachments).
    ///
    /// Evaluates the fresh `RevocationRegistry` at this permit point (never reusing an earlier
    /// observation) and `within_own_expiry` at the permit-time clock.
    pub fn authorize_peer_op(
        &self,
        peers: &PeersMap,
        peer: &AuthenticatedPeer,
        op: crate::pairing::auth::Operation,
        resource: &crate::pairing::auth::Resource<'_>,
    ) -> Result<(), AppError> {
        let peer_cfg = if peers.is_manual_peer(&peer.name) {
            None
        } else {
            Some(peers.get_authenticated_peer_config(peer)?)
        };
        self.authorize_peer_op_inner(
            peers,
            &peer.name,
            &peer.pin,
            peer_cfg.as_ref(),
            op,
            resource,
        )
    }

    pub fn authorize_peer_config_op(
        &self,
        peers: &PeersMap,
        peer_name: &str,
        config: &PeerConfig,
        op: crate::pairing::auth::Operation,
        resource: &crate::pairing::auth::Resource<'_>,
    ) -> Result<(), AppError> {
        let pin = config.pin.as_deref().unwrap_or("");
        self.authorize_peer_op_inner(peers, peer_name, pin, Some(config), op, resource)
    }

    fn authorize_peer_op_inner(
        &self,
        peers: &PeersMap,
        peer_name: &str,
        peer_pin: &str,
        peer_cfg: Option<&PeerConfig>,
        op: crate::pairing::auth::Operation,
        resource: &crate::pairing::auth::Resource<'_>,
    ) -> Result<(), AppError> {
        #[cfg(any(test, feature = "test-hooks"))]
        crate::pairing::service::run_before_permit_hook(self);

        let now = {
            #[cfg(any(test, feature = "test-hooks"))]
            {
                crate::pairing::service::test_now_override(self)
                    .unwrap_or_else(crate::storage::now_epoch_secs)
            }
            #[cfg(not(any(test, feature = "test-hooks")))]
            {
                crate::storage::now_epoch_secs()
            }
        };

        let revocations = crate::pairing::store::revocations_for_db(&self.db);
        let peer_dev = crate::pairing::auth::device_id_from_pin(peer_pin);
        if let Some(dev) = peer_dev {
            if revocations.has_blocking_mark(&dev, None, peers.authority_revision) {
                return Err(AppError::OpDenied(
                    "peer is blocked by a pending revocation".to_string(),
                ));
            }
        }

        if peers.is_manual_peer(peer_name) {
            let (Some(own_id), Some(dev)) = (peers.own_device_id, peer_dev) else {
                return Err(AppError::OpDenied(
                    "manual peer identity unavailable".to_string(),
                ));
            };
            let mut blocked = peers.manual_blocked.clone();
            for b in crate::pairing::auth::config_blocks(peers) {
                blocked.insert(b);
            }
            let ctx = crate::pairing::auth::Context {
                now,
                blocked: &blocked,
                removed: &peers.manual_removed,
                config: peers,
            };
            let Some(grant) = crate::pairing::auth::authorize(
                &peers.manual_grants,
                &own_id,
                &dev,
                op,
                resource,
                &ctx,
            ) else {
                return Err(AppError::OpDenied(format!(
                    "operation {op:?} not allowed for manual peer '{peer_name}'",
                )));
            };
            if revocations.has_blocking_mark(&dev, Some(&grant.grant_id), peers.authority_revision)
            {
                return Err(AppError::OpDenied(
                    "grant is revoked by a pending mark".to_string(),
                ));
            }
            return Ok(());
        }

        // Legacy / peers-file / CA / hub path: preserve exact existing PeerConfig predicates.
        let Some(peer_cfg) = peer_cfg else {
            return Err(AppError::UnknownPeer(peer_name.to_string()));
        };
        let preds = crate::pairing::auth::LegacyPredicates::from_peer(peer_cfg);
        let allowed = match op {
            crate::pairing::auth::Operation::Send
            | crate::pairing::auth::Operation::Reply
            | crate::pairing::auth::Operation::SessionList
            | crate::pairing::auth::Operation::Forward
            | crate::pairing::auth::Operation::Relayed
            | crate::pairing::auth::Operation::Observe => preds.allows(op, resource),
            // Handoff uses same_user + non-observe-only in handoff.rs for CA/peers-file peers.
            crate::pairing::auth::Operation::Handoff => !peer_cfg.is_observe_only(),
        };
        if !allowed {
            return Err(match op {
                crate::pairing::auth::Operation::Send => {
                    AppError::OpDenied("send operation not allowed for peer".to_string())
                }
                crate::pairing::auth::Operation::Reply => {
                    AppError::OpDenied("reply operation not allowed for peer".to_string())
                }
                crate::pairing::auth::Operation::SessionList => {
                    AppError::OpDenied("list operation not allowed for peer".to_string())
                }
                crate::pairing::auth::Operation::Forward => {
                    AppError::NoForward("Forwarding cross-host is not permitted".to_string())
                }
                crate::pairing::auth::Operation::Relayed => {
                    AppError::OpDenied("relayed messages not allowed for peer".to_string())
                }
                _ => AppError::OpDenied(format!(
                    "operation {op:?} not allowed for peer '{peer_name}'"
                )),
            });
        }
        Ok(())
    }

    pub fn set_fed_listen(&self, enabled: bool) {
        crate::pairing::service::set_fed_listen(self, enabled);
    }

    pub(crate) fn with_discovery_policy<T>(
        &self,
        expected: &Arc<PeersMap>,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
        let current = guard
            .as_ref()
            .map(|tls| tls.peers.clone())
            .unwrap_or_else(|| self.dial_initial_peers());
        if !Arc::ptr_eq(&current, expected) {
            return None;
        }
        Some(effect())
    }

    pub(crate) fn dial_credentials(
        &self,
    ) -> (Vec<CertificateDer<'static>>, Vec<u8>, Arc<PeersMap>) {
        let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
        if let Some(tls) = guard.as_ref() {
            return (tls.cert_chain(), tls.key_der.clone(), tls.peers.clone());
        }
        let peers = self.dial_initial_peers();
        let chain = if self.cert_chain_der.is_empty() {
            vec![CertificateDer::from(self.cert_der.clone())]
        } else {
            self.cert_chain_der
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect()
        };
        (chain, self.key_der.clone(), peers)
    }

    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
        if let Some(ref dyn_tls) = *guard {
            return dyn_tls.cert_chain();
        }
        if !self.cert_chain_der.is_empty() {
            self.cert_chain_der
                .iter()
                .map(|c| CertificateDer::from(c.clone()))
                .collect()
        } else {
            vec![CertificateDer::from(self.cert_der.clone())]
        }
    }

    pub fn key_der(&self) -> Vec<u8> {
        let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
        if let Some(ref dyn_tls) = *guard {
            return dyn_tls.key_der.clone();
        }
        self.key_der.clone()
    }

    pub fn get_ca_anchors(
        &self,
        peer_name: &str,
    ) -> Option<Vec<rustls::pki_types::TrustAnchor<'static>>> {
        self.current_peers()
            .get_ca_anchors(peer_name)
            .map(|s| s.to_vec())
    }

    pub fn get_tls_acceptor(&self) -> Option<tokio_rustls::TlsAcceptor> {
        let guard = self.dynamic_tls.read().unwrap_or_else(|e| e.into_inner());
        if let Some(ref dyn_tls) = *guard {
            return Some(dyn_tls.acceptor.clone());
        }
        None
    }
}

// -----------------------------------------------------------------------------
// Federation Router & Handlers
// -----------------------------------------------------------------------------

pub fn build_fed_router(fed_state: Arc<FedState>) -> Router {
    let observe = crate::observe_fed::router(fed_state.clone());
    let relay = crate::observe_relay::router(fed_state.clone());
    let max_body_limit = fed_state.max_body + 4096 + 8 * 330;
    Router::new()
        .route(
            "/fed/v2/attachments/{item}/{index}",
            get(fed_attachment_handler),
        )
        .route(
            "/fed/v2/attachment/{query}",
            post(fed_attachment_answer_handler),
        )
        .route("/fed/v2/messages", post(fed_send_message_handler))
        .route(
            crate::owner_attested_send::ROUTE,
            post(fed_owner_message_handler),
        )
        .route("/fed/v2/replies", post(fed_reply_handler))
        .route(
            "/fed/v2/messages/{id}/replies",
            get(fed_get_replies_handler),
        )
        .route("/fed/v2/sessions", get(fed_list_sessions_handler))
        .route("/fed/v2/list/{query}", post(fed_list_answer_handler))
        .route(ROUTED_LIST_URI, get(fed_routed_list_handler))
        .route("/fed/v2/inbox", get(fed_get_inbox_handler))
        .route("/fed/v2/inbox/{id}/ack", post(fed_ack_inbox_handler))
        .route("/fed/v2/handoff", post(crate::handoff::handoff_handler))
        .route("/fed/v2/handoff/ack", post(crate::handoff::ack_handler))
        .route(
            "/fed/v2/sessions/launches/create",
            post(fed_session_launch_create_handler),
        )
        .route(
            "/fed/v2/sessions/launches/lookup",
            post(fed_session_launch_lookup_handler),
        )
        .route(
            "/fed/v2/sessions/get-execution",
            post(fed_session_get_execution_handler),
        )
        .route("/fed/v2/sessions/lookup", post(fed_session_lookup_handler))
        .layer(DefaultBodyLimit::max(max_body_limit))
        .with_state(fed_state)
        .merge(observe)
        .merge(relay)
}

mod custody;
mod mail;
pub use custody::{recover_pending_mail, run_mail_recovery};
#[cfg(feature = "test-hooks")]
pub static MAIL_CUSTODY_CHECKPOINT: std::sync::OnceLock<fn(bool)> = std::sync::OnceLock::new();
#[cfg(feature = "mail-grpc")]
pub mod awaited;
#[cfg(feature = "mail-grpc")]
pub mod link;
#[cfg(feature = "mail-grpc")]
pub mod messaging;
#[cfg(feature = "mail-grpc")]
pub(crate) mod teams;
#[cfg(feature = "mail-grpc")]
mod teams_control;

async fn fed_session_launch_create_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    use prost::Message;
    let req = crate::session_reads::wire::LaunchRequest::decode(body.as_ref())
        .map_err(|e| AppError::BadRequest(format!("invalid LaunchRequest: {e}")))?;
    let peers = fed_state.current_peers();
    let peer_cfg = peers.get(&peer.name);
    let has_execute = peer_cfg.is_some_and(|cfg| cfg.allow.iter().any(|r| r == "execute"));
    let target_allowed = has_execute
        && peer_cfg.is_some_and(|cfg| {
            cfg.targets
                .as_ref()
                .is_none_or(|ts| ts.iter().any(|t| t == &req.template_id))
        });
    let executor_socket =
        crate::session_launches::for_db(&fed_state.db).map(|cfg| cfg.lifecycle_socket);
    let res = crate::session_launches::create_launch(
        &fed_state.db,
        &fed_state.node_name,
        &peer.name,
        executor_socket.as_deref(),
        target_allowed,
        &req,
    );
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        res.encode_to_vec(),
    )
        .into_response())
}

async fn fed_session_launch_lookup_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    use crate::session_reads::wire::{
        launch_result::Result as LaunchOutput, LaunchFailure, LaunchResult, OperationKey,
    };
    use prost::Message;
    let key = OperationKey::decode(body.as_ref())
        .map_err(|e| AppError::BadRequest(format!("invalid OperationKey: {e}")))?;
    let peers = fed_state.current_peers();
    let allowed = peers.get(&peer.name).is_some_and(|cfg| {
        cfg.allow
            .iter()
            .any(|r| r == "execute" || r == "executor_observe")
    });
    let res = if !allowed {
        LaunchResult {
            result: Some(LaunchOutput::Failure(LaunchFailure::Denied.into())),
        }
    } else {
        crate::session_launches::lookup_launch(&fed_state.db, &peer.name, &key)
    };
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        res.encode_to_vec(),
    )
        .into_response())
}

async fn fed_session_get_execution_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    use crate::session_reads::wire::{
        execution_result::Result as ExecOutput, ExecutionRef, ExecutionResult, ReadFailure,
    };
    use prost::Message;
    let exact = ExecutionRef::decode(body.as_ref())
        .map_err(|e| AppError::BadRequest(format!("invalid ExecutionRef: {e}")))?;
    let peers = fed_state.current_peers();
    let allowed = peers.get(&peer.name).is_some_and(|cfg| {
        cfg.allow
            .iter()
            .any(|r| r == "observe" || r == "executor_observe" || r == "execute")
    });
    let res = if !allowed {
        ExecutionResult {
            result: Some(ExecOutput::Failure(ReadFailure::Denied.into())),
        }
    } else {
        crate::session_reads::Sessions::local_fed(&fed_state)
            .get_execution(&exact)
            .map_err(|e| AppError::Internal(e.to_string()))?
    };
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        res.encode_to_vec(),
    )
        .into_response())
}

async fn fed_session_lookup_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    use crate::session_reads::wire::{
        execution_result::Result as ExecOutput, ExecutionResult, ReadFailure, SessionRef,
    };
    use prost::Message;
    let session = SessionRef::decode(body.as_ref())
        .map_err(|e| AppError::BadRequest(format!("invalid SessionRef: {e}")))?;
    let peers = fed_state.current_peers();
    let allowed = peers.get(&peer.name).is_some_and(|cfg| {
        cfg.allow
            .iter()
            .any(|r| r == "observe" || r == "executor_observe" || r == "execute")
    });
    let res = if !allowed {
        ExecutionResult {
            result: Some(ExecOutput::Failure(ReadFailure::Denied.into())),
        }
    } else {
        crate::session_reads::Sessions::local_fed(&fed_state)
            .lookup(&session)
            .map_err(|e| AppError::Internal(e.to_string()))?
    };
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        res.encode_to_vec(),
    )
        .into_response())
}

pub async fn fed_sessions_call(
    fed_state: &FedState,
    peer_name: &str,
    uri: &str,
    body_bytes: Vec<u8>,
) -> Result<Vec<u8>, AppError> {
    let current_peers = fed_state.current_peers();
    let peer = current_peers
        .get(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let crate::discovery::dial::PreparedDirect {
        stream: tls_stream,
        authority,
    } = crate::discovery::dial::resolve_dial(fed_state, peer)
        .await?
        .into_direct()?;
    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| AppError::PeerUnreachable(format!("HTTP handshake failed: {e}")))?;
    let mut sender = authority.sender(sender);
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!("HTTP connection closed: {e}");
        }
    });
    let req = hyper::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/x-protobuf")
        .header("host", peer.name.as_str())
        .body(http_body_util::Full::new(bytes::Bytes::from(body_bytes)))
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?;
    let status = resp.status();
    let max_limit = fed_state.max_body + 4096;
    let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
    use http_body_util::BodyExt;
    let bytes = limited
        .collect()
        .await
        .map_err(|e| map_fed_body_read_error(e, max_limit, true))?
        .to_bytes();
    if status.is_success() {
        Ok(bytes.to_vec())
    } else {
        Err(AppError::Internal(format!(
            "remote sessions call {uri} returned HTTP {}",
            status.as_u16()
        )))
    }
}

async fn fed_send_message_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    headers: axum::http::HeaderMap,
    Json(envelope): Json<FedEnvelope>,
) -> Result<Response, AppError> {
    fed_send_message(
        fed_state,
        peer,
        headers.contains_key(LIVE_ONLY_HEADER),
        envelope,
        None,
        None,
        None,
        false,
    )
    .await
    .map(IntoResponse::into_response)
}

async fn fed_owner_message_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    headers: axum::http::HeaderMap,
    Json(packet): Json<crate::owner_attested_send::Inbound>,
) -> Result<Response, AppError> {
    let mark = packet.attestation.map(serde_json::from_value);
    fed_send_message(
        fed_state,
        peer,
        headers.contains_key(LIVE_ONLY_HEADER),
        packet.message,
        mark,
        None,
        None,
        false,
    )
    .await
    .map(IntoResponse::into_response)
}

#[allow(clippy::too_many_arguments)]
async fn fed_send_message(
    fed_state: Arc<FedState>,
    peer: Arc<AuthenticatedPeer>,
    live_only: bool,
    envelope: FedEnvelope,
    mark: Option<Result<crate::owner_attested_send::Mark, serde_json::Error>>,
    recovery: Option<custody::Recovery>,
    fence: Option<mail::KeyFence<'_>>,
    watched: bool,
) -> Result<mail::Submission, AppError> {
    let service_only = envelope.v == SERVICE_ONLY_WIRE_VERSION;
    if envelope.v != WIRE_VERSION && !service_only {
        return Err(AppError::BadRequest(format!(
            "unsupported protocol version {}",
            envelope.v
        )));
    }

    if !service_only && envelope.to.expires_at.is_some() {
        return Err(AppError::BadRequest(
            "a delivery deadline requires a service-only send".into(),
        ));
    }

    // 1. Check peer config and allow list via single §5/§5.4 decision point.
    let init_peers = fed_state.current_peers();
    let peer_cfg = init_peers.get_authenticated_peer_config(&peer)?;
    let (target_ref_early, dest_host_early) = match split_peer_ref(&envelope.to.r#ref) {
        Some((r, h)) if h != fed_state.node_name => (r, Some(h)),
        Some((r, _)) => (r, None),
        None => (envelope.to.r#ref.as_str(), None),
    };
    // Transparent routing in: a message our designated hub relays from a member is admitted
    // by the route's grant for its original sender, never by the hub's own grant.
    let routed_cfg = envelope.forwarded.as_ref().and_then(|fwd| {
        let hub_node = init_peers.canonical_name(&peer.name).unwrap_or(&peer.name);
        (fwd.forwarder == hub_node)
            .then(|| init_peers.routed_policy(&peer.name, &envelope.origin.node))
            .flatten()
    });
    let routed_in = routed_cfg.is_some();
    let peer_cfg = routed_cfg.unwrap_or(peer_cfg);
    // Transparent routing out: as the hub, relay between two routed entries. The relay
    // transports; the recipient decides acceptance.
    // A routed sender's unknown destination is refused as unknown below.
    let routed_out = envelope.forwarded.is_none()
        && init_peers.routed.contains(&peer.name)
        && dest_host_early.is_some_and(|d| {
            init_peers
                .key_for(d)
                .is_none_or(|d| init_peers.relays_between(&peer.name, d))
        });
    let send_op = if envelope.forwarded.is_some() && !routed_in {
        crate::pairing::auth::Operation::Relayed
    } else if dest_host_early.is_some() && !routed_out {
        crate::pairing::auth::Operation::Forward
    } else {
        crate::pairing::auth::Operation::Send
    };
    let attachment_bytes: u64 = envelope.attachments.iter().map(|a| a.size as u64).sum();
    let is_manual = init_peers.is_manual_peer(&peer.name);
    // Forward otherwise reports a missing forward grant for a disallowed sender.
    if send_op == crate::pairing::auth::Operation::Forward
        && !is_manual
        && !peer_cfg.principals.is_empty()
        && !principal_allowed(&envelope.origin, &peer_cfg.principals)
    {
        return Err(AppError::OpDenied(
            "principal not authorized for peer".to_string(),
        ));
    }
    let authorized_target = match &envelope.to.selection {
        Some(bound)
            if !service_only
                && crate::mesh::is_name(target_ref_early)
                && crate::claim::is_instance_ref(&bound.id)
                && bound.witness.len() == 64
                && bound.witness.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            bound.id.as_str()
        }
        Some(_) => return Err(AppError::BadRequest("invalid label selection".into())),
        None => target_ref_early,
    };
    let sender_key = origin_filter_key(&envelope.origin);
    let send_res = crate::pairing::auth::Resource {
        target: if is_manual {
            Some(authorized_target)
        } else {
            None
        },
        principal: if is_manual {
            envelope.origin.key().or(Some("anon"))
        } else {
            Some(&sender_key)
        },
        body_bytes: envelope.body.len() as u64,
        attachment_bytes,
    };
    if routed_in {
        fed_state.authorize_peer_config_op(
            &init_peers,
            &peer.name,
            &peer_cfg,
            send_op,
            &send_res,
        )?;
    } else {
        fed_state.authorize_peer_op(&init_peers, &peer, send_op, &send_res)?;
    }

    check_received_refs(&fed_state, &envelope.id, &envelope.attachments)?;

    // 2. Validate to.ref and handle forwarding
    let raw_target_ref = &envelope.to.r#ref;
    let (target_ref, dest_host) = match split_peer_ref(raw_target_ref) {
        Some((r, h)) if h != fed_state.node_name => (r, Some(h)),
        Some((r, _)) => (r, None),
        None => (raw_target_ref.as_str(), None),
    };
    if service_only {
        crate::client::validate_service_name(target_ref).map_err(AppError::BadRequest)?;
    }
    // The canonical name this node knows the sender by; it is what crosses the wire.
    let peers = init_peers;
    let sender_node = peers
        .canonical_name(&peer.name)
        .unwrap_or(&peer.name)
        .to_string();

    if (recovery.is_some() || fence.is_some() || watched) && dest_host.is_some() {
        return Err(AppError::OpDenied(
            "direct peer origin or destination mismatch".into(),
        ));
    }
    if service_only && (dest_host.is_some() || envelope.forwarded.is_some()) {
        crate::surface::validate_service_expiry(envelope.to.expires_at)?;
    }
    if let Some(dest) = dest_host {
        let dest = peers.key_for(dest).unwrap_or(dest);
        // One-hop rule: cannot forward an already forwarded message
        if envelope.forwarded.is_some() {
            return Err(AppError::NoForward(
                "message has already been forwarded (one hop maximum)".to_string(),
            ));
        }

        // Sender peer must have "forward" in allow, or be routed to a routed destination
        if !routed_out && !peer_cfg.allow.iter().any(|op| op == "forward") {
            return Err(AppError::NoForward(
                "Forwarding cross-host is not permitted".to_string(),
            ));
        }

        // Dest must be a known peer other than the sender
        let dest_cfg = match peers.get_peer_config(dest) {
            Some(cfg) if dest != peer.name => cfg,
            _ => return Err(AppError::UnknownPeer(dest.to_string())),
        };

        // Dest's targets must allow target_ref
        if let Some(ref allowed_targets) = dest_cfg.targets {
            if !target_ref_could_match(authorized_target, allowed_targets) {
                return Err(AppError::OpDenied(
                    "target not allowed for peer".to_string(),
                ));
            }
        }

        // The origin, its node attested here (N-2): the forwarded envelope carries it.
        let origin = attested_origin(&envelope.origin, &sender_node, None)?;

        // Rate limit sender
        let principal_key = origin_filter_key(&origin);
        if !fed_state
            .rate_limiter
            .check_and_consume(&peer.name, Some(&principal_key))
        {
            return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
        }

        // Check if message already delivered / forwarded (idempotency)
        {
            let db = fed_state
                .db
                .lock()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if let Some(existing) = storage::get_message(&db, &envelope.id)
                .map_err(|e| AppError::Internal(e.to_string()))?
            {
                // A routed retry is answered only from its own sender's record.
                if routed_out && existing.return_host.as_deref() != Some(peer.name.as_str()) {
                    return Err(AppError::Conflict(format!(
                        "message id '{}' is already in use",
                        envelope.id
                    )));
                }
                return match existing.outcome.as_str() {
                    "delivered" | "queued" | "accepted" => Ok(mail::Submission {
                        commit: None,
                        delivery: DeliveryResponse {
                            session_id: existing.session_id,
                            from_name: existing.from_name,
                            bytes: existing.bytes,
                            message_id: existing.id,
                            outcome: Some(existing.outcome),
                        },
                    }),
                    "not_found" => Err(AppError::NotFound(existing.session_id)),
                    "ambiguous" => Err(AppError::Ambiguous(existing.session_id)),
                    "gone" => Err(AppError::Gone {
                        session_id: existing.session_id,
                        pid: 0,
                    }),
                    other => Err(AppError::BadRequest(format!("outcome: {other}"))),
                };
            }
        }

        let forwarded_envelope = FedEnvelope {
            v: envelope.v,
            id: envelope.id.clone(),
            origin: origin.clone(),
            to: FedTarget {
                selection: envelope.to.selection.clone(),
                expires_at: envelope.to.expires_at,
                r#ref: target_ref.to_string(),
            },
            body: envelope.body.clone(),
            attachments: envelope.attachments.clone(),
            thread_id: envelope.thread_id.clone(),
            created_at: envelope.created_at,
            forwarded: Some(FedForwarded {
                forwarder: fed_state.node_name.clone(),
                targets: dest_cfg.targets.clone(),
            }),
        };

        {
            let db = fed_state
                .db
                .lock()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let tx = crate::observe_effects::transaction(&fed_state.db, &db)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            received_refs(
                &fed_state,
                &tx,
                &envelope.id,
                &envelope.attachments,
                &peer.name,
                dest,
                envelope.created_at,
            )?;
            storage::insert_forwarded_message(&tx, &envelope.id, &peer.name, envelope.created_at)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            storage::insert_outbound(
                &tx,
                &envelope.id,
                dest,
                authorized_target,
                "pending",
                envelope.created_at,
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
            tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
        }

        let delivery_resp =
            match send_federated_message(&fed_state, dest, &forwarded_envelope).await {
                Ok(resp) => resp,
                Err(err) => {
                    if let Ok(db) = fed_state.db.lock() {
                        let _ = storage::delete_outbound(&db, &envelope.id);
                        let _ = storage::delete_forwarded_message(&db, &envelope.id);
                    }
                    return Err(err);
                }
            };

        let outcome = delivery_resp.outcome.as_deref().unwrap_or("delivered");

        {
            let db = fed_state
                .db
                .lock()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let observed = crate::observe_effects::Batch::registered(&db);
            let _ = storage::update_outbound_outcome(&db, &envelope.id, outcome);
            // The resolved address, as the destination reported it.
            let _ = storage::update_outbound_target(
                &db,
                &envelope.id,
                &format!("{}@{dest}", delivery_resp.session_id),
            );
            let fwd_msg_record = MessageRecord {
                id: envelope.id.clone(),
                created_at: envelope.created_at,
                session_id: target_ref.to_string(),
                from_name: origin.render(&peer.name),
                bytes: envelope.body.len(),
                outcome: outcome.to_string(),
                recipient_harness: "fed".to_string(),
                return_harness: None,
                return_session_id: origin.key().map(str::to_string),
                return_host: Some(peer.name.clone()),
                thread_id: envelope.thread_id.clone(),
            };
            let _ = storage::insert_message(&db, &fwd_msg_record);
            observed.settled(&db);
        }

        return Ok(mail::Submission {
            delivery: delivery_resp,
            commit: None,
        });
    }

    if target_ref.contains('@') {
        return Err(AppError::NoForward(
            "Forwarding cross-host is not permitted".to_string(),
        ));
    }

    // N-2: the origin's node is attested here, from the authenticated peer or, for a
    // forwarded envelope, its forwarder; it is shown by its local nickname, if any.
    let origin = attested_origin(&envelope.origin, &sender_node, envelope.forwarded.as_ref())?;
    let from_name = origin.render(fed_state.current_peers().display_name(&origin.node));
    let principal_key = origin_filter_key(&origin);
    // Replies always return to the origin node, which decides how they reach the sender
    // (A-2); here the sender is only its key, or anonymous.
    let (return_harness, return_session_id) = match origin.key() {
        Some(key) => (Some("fed".to_string()), Some(key.to_string())),
        None => (None, None),
    };

    if recovery.is_some() {
        check_peer_source(&peer_cfg, &peer.remote_ip)?;
    }
    let owner_mark = recovery.as_ref().map_or(mark.is_some(), |r| r.owner_mark);
    let verified_mark = mark.as_ref().and_then(|value| value.as_ref().ok());
    let required = verified_mark.is_some_and(|m| m.required)
        || recovery.as_ref().is_some_and(|j| j.owner_mark);
    let mut intent = envelope
        .forwarded
        .is_none()
        .then(|| mail::Intent::new(&origin, &sender_node, &envelope, target_ref, owner_mark))
        .transpose()?;
    if watched {
        intent
            .as_mut()
            .ok_or_else(|| AppError::OpDenied("watched mail must be direct".into()))?
            .require_watch();
    }
    if let (Some(intent), Some(m)) = (&mut intent, verified_mark) {
        intent.bind_actor(&origin, m)?;
    }
    let restrict_resolution = |mut error: AppError| {
        if let AppError::LabelResolution(failure) = &mut error {
            mail::restrict_failure(failure, &fed_state, &peer, envelope.forwarded.is_some());
        }
        error
    };
    if let Some(intent) = &intent {
        let db = fed_state.db.lock().map_err(mail::internal)?;
        if let Some(fence) = &fence {
            fence.check(&db)?;
        }
        let existing = intent
            .replay(&db, peer_cfg.targets.as_deref())
            .map_err(restrict_resolution)?;
        if let Some(job) = &recovery {
            if existing.as_ref().and_then(|r| r.commit.as_ref()) != Some(&job.commit) {
                return Err(AppError::AcceptanceGap);
            }
        } else if let Some(replay) = existing {
            return Ok(replay);
        } else if fence.as_ref().is_some_and(|f| f.lookup_only) {
            return Err(AppError::AcceptanceGap);
        }
        crate::surface::validate_service_expiry(envelope.to.expires_at)?;
    }
    let mut selected = None;
    let resolved =
        if envelope.to.selection.is_some() && (service_only || !crate::mesh::is_name(target_ref)) {
            Err(AppError::BadRequest(
                "selection requires an instance label".into(),
            ))
        } else if !service_only && crate::mesh::is_name(target_ref) {
            let scope = format!("{}:{}:{}", fed_state.node_name, peer.name, principal_key);
            crate::mesh::resolve_here(
                &fed_state.local(),
                target_ref,
                &scope,
                envelope.to.selection.as_ref(),
            )
            .await
            .map(|(target, binding)| {
                selected = binding;
                target
            })
        } else if service_only {
            crate::http::resolve_service_target(
                &fed_state.agy_config.proc_root,
                &fed_state.svc_store,
                target_ref,
            )
        } else {
            resolve_target_session_fed(&fed_state, target_ref).await
        };
    let target = match resolved {
        Ok(t) => {
            if let Some(ref allowed_targets) = peer_cfg.targets {
                if !target_matches_allowlist(&t, allowed_targets) {
                    return Err(AppError::OpDenied(
                        "target not allowed for peer".to_string(),
                    ));
                }
            }
            // A20: the forwarder's restriction for this node, on what the ref resolved to.
            if let Some(allowed) = envelope.forwarded.as_ref().and_then(|f| f.targets.as_ref()) {
                if !target_matches_allowlist(&t, allowed) {
                    return Err(AppError::OpDenied(
                        "target not allowed by the forwarder's targets".to_string(),
                    ));
                }
            }
            // C9: a cache-routed send is never queued here. Nothing is recorded, so the
            // sender's re-resolution may bring the same message back.
            if live_only && t.is_parked() {
                let target_id = t.session().session_id.as_str();
                return Err(AppError::NotLive(format!(
                    "'{target_id}' is not live on {}",
                    fed_state.node_name
                )));
            }
            t
        }
        Err(err) => {
            if let AppError::NoListener(ref label) = err {
                if let Ok(db) = fed_state.db.lock() {
                    let _ = storage::record_no_listener_alert(
                        &db,
                        label,
                        &envelope.id,
                        &from_name,
                        storage::now_epoch_secs(),
                    );
                }
            }
            if recovery.is_some() {
                return Err(err);
            }
            if let Some(ref allowed_targets) = peer_cfg.targets {
                if !target_ref_could_match(target_ref, allowed_targets) {
                    return Err(AppError::OpDenied(
                        "target not allowed for peer".to_string(),
                    ));
                }
            }
            if (service_only || owner_mark) && matches!(err, AppError::LabelResolution(_)) {
                return Err(AppError::OpDenied("exact target required".into()));
            }
            let err = if !service_only && !owner_mark && crate::labels::valid(target_ref) {
                match err {
                    AppError::NoListener(_) | AppError::NoListenerDetail(_) => {
                        crate::resolution_failure::failure("no_listener", target_ref)
                    }
                    AppError::NotFound(_) | AppError::NotFoundDetail(_) => {
                        crate::resolution_failure::failure("not_found", target_ref)
                    }
                    AppError::Unavailable(_) => {
                        crate::resolution_failure::failure("unavailable", target_ref)
                    }
                    other => other,
                }
            } else {
                err
            };
            let err = restrict_resolution(err);
            if let AppError::LabelResolution(failure) = &err {
                if let Some(intent) = &intent {
                    let db = fed_state.db.lock().map_err(mail::internal)?;
                    if let Some(fence) = &fence {
                        fence.check(&db)?;
                    }
                    if let Some(replay) = intent
                        .replay(&db, peer_cfg.targets.as_deref())
                        .map_err(restrict_resolution)?
                    {
                        return Ok(replay);
                    }
                    if !fed_state
                        .rate_limiter
                        .check_and_consume(&peer.name, Some(&principal_key))
                    {
                        return Err(AppError::RateLimited("Rate limit exceeded".into()));
                    }
                    if storage::get_message(&db, &envelope.id)
                        .map_err(mail::internal)?
                        .is_some()
                    {
                        return Err(AppError::AcceptanceGap);
                    }
                    intent.record_resolution(&db, target_ref, envelope.body.len(), failure)?;
                }
                return Err(err);
            }
            if watched {
                return Err(err);
            }
            // Target is allowed but not found / gone / ambiguous:
            // Check rate limiter and record failure outcome
            if !fed_state
                .rate_limiter
                .check_and_consume(&peer.name, Some(&principal_key))
            {
                return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
            }
            let body_len = envelope.body.len();
            let outcome_str = match &err {
                AppError::NoListener(_) | AppError::NoListenerDetail(_) => "no_listener",
                AppError::NotFound(_) | AppError::NotFoundDetail(_) => "not_found",
                AppError::Ambiguous(_) => "ambiguous",
                AppError::Gone { .. } => "gone",
                _ => "failed",
            };
            let pre_record = MessageRecord {
                id: envelope.id.clone(),
                created_at: envelope.created_at,
                session_id: target_ref.to_string(),
                from_name,
                bytes: body_len,
                outcome: outcome_str.to_string(),
                recipient_harness: "claude".to_string(),
                return_harness,
                return_session_id,
                return_host: Some(peer.name.clone()),
                thread_id: envelope.thread_id.clone(),
            };
            if let Ok(db) = fed_state.db.lock() {
                if let Some(intent) = &intent {
                    if let Some(replay) = intent
                        .replay(&db, peer_cfg.targets.as_deref())
                        .map_err(restrict_resolution)?
                    {
                        return Ok(replay);
                    }
                }
                if storage::get_message(&db, &envelope.id)
                    .map_err(mail::internal)?
                    .is_some()
                {
                    return Err(err);
                }
                let _ = crate::observe_effects::autocommit_registered(&db, |observed_connection| {
                    crate::storage::upsert_message(observed_connection, &pre_record)
                });
            }
            return Err(err);
        }
    };

    // Recovery spends the original admission.
    if recovery.is_none()
        && !fed_state
            .rate_limiter
            .check_and_consume(&peer.name, Some(&principal_key))
    {
        return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
    }

    let body_len = envelope.body.len();
    let target_session_id = target.session().session_id.clone();
    let recipient_harness = target.recipient_harness().to_string();
    let receipt = if envelope.forwarded.is_none()
        && !target.is_parked()
        && matches!(
            &target,
            crate::http::ResolvedTarget::Claude(..)
                | crate::http::ResolvedTarget::Codex(..)
                | crate::http::ResolvedTarget::Agy(..)
        ) {
        origin.machine_ref().and_then(|sender| {
            let db = fed_state.db.lock().ok()?;
            match crate::recipient_body::bind(
                &db,
                &fed_state.agy_config.proc_root,
                sender,
                format!("{target_session_id}@{}", fed_state.node_name),
                target.session().pid,
            ) {
                Ok(receipt) => receipt,
                Err(error) => {
                    tracing::warn!(%error, "could not verify the inbound receipt");
                    None
                }
            }
        })
    } else {
        None
    };

    let checked_owner_label = || {
        let Some(Ok(mark)) = &mark else { return None };
        let crate::http::ResolvedTarget::Claude(session, _) = &target else {
            return None;
        };
        let endpoint = format!("{}@{}", session.session_id, fed_state.node_name);
        let activity = fed_state.db.lock().ok().and_then(|db| {
            crate::recipient_body::current_incarnation(
                &db,
                &fed_state.agy_config.proc_root,
                &endpoint,
                Some(session.pid),
            )
            .ok()
            .flatten()
        });
        let peers = fed_state.current_peers();
        mark.permits_handoff(
            &peers,
            &peer,
            &envelope,
            &endpoint,
            activity.as_ref(),
            storage::now_epoch_secs(),
        )
        .then(|| {
            crate::owner_attested_send::delivery_label(
                mark,
                envelope.origin.service.as_deref().unwrap_or_default(),
            )
        })
    };
    let marked_at_admission = checked_owner_label().is_some();
    if required && !marked_at_admission {
        return Err(AppError::OpDenied("owner or exact target changed".into()));
    }

    // Recheck under the writer lock after asynchronous resolution.
    let pre_record = MessageRecord {
        id: envelope.id.clone(),
        created_at: envelope.created_at,
        session_id: target_session_id.clone(),
        from_name: from_name.clone(),
        bytes: body_len,
        outcome: "accepted".to_string(),
        recipient_harness,
        return_harness: return_harness.clone(),
        return_session_id: return_session_id.clone(),
        return_host: Some(peer.name.clone()),
        thread_id: envelope.thread_id.clone(),
    };
    let watch_registration = |db: &rusqlite::Connection| {
        crate::awaited_reply::target_registration(&fed_state.local(), db, &target)
    };
    let (marked, commit) = if let Some(job) = recovery {
        let registration = if watched {
            let db = fed_state.db.lock().map_err(mail::internal)?;
            watch_registration(&db)
        } else {
            None
        };
        if job.binding != custody::Binding::of(&target, registration) {
            return Err(AppError::OpDenied("original mail target changed".into()));
        }
        if job.owner_mark && !marked_at_admission {
            return Err(AppError::OpDenied(
                "owner attestation no longer valid".into(),
            ));
        }
        (marked_at_admission, Some(job.commit))
    } else {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        if let Some(intent) = &intent {
            if let Some(replay) = intent
                .replay(&db, peer_cfg.targets.as_deref())
                .map_err(restrict_resolution)?
            {
                return Ok(replay);
            }
        }
        let existing = storage::get_message(&db, &envelope.id).map_err(mail::internal)?;
        let first_admission = existing.is_none();
        if let Some(existing) = existing {
            if existing.return_host.as_deref() != Some(peer.name.as_str()) {
                return Err(AppError::Conflict("message id already in use".into()));
            }
            if intent.is_some()
                && (storage::outcome_reached(&existing.outcome)
                    || existing.outcome == "delivery_failed")
            {
                return Err(AppError::AcceptanceGap);
            }
            if storage::outcome_reached(&existing.outcome) {
                return Ok(mail::Submission {
                    commit: None,
                    delivery: DeliveryResponse {
                        session_id: existing.session_id,
                        from_name: existing.from_name,
                        bytes: existing.bytes,
                        message_id: existing.id,
                        outcome: Some(existing.outcome),
                    },
                });
            }
        }
        let tx = crate::observe_effects::transaction(&fed_state.db, &db)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        if let Some(bound) = &selected {
            if let Err(err) =
                crate::mesh::check(&fed_state.local(), &tx, target_ref, &target, bound)
            {
                if !matches!(err, AppError::Unavailable(_)) {
                    return Err(err);
                }
                let refusal = crate::resolution_failure::failure("unavailable", target_ref);
                if let (Some(intent), Some(failure)) = (&intent, refusal.resolution_failure()) {
                    if let Some(fence) = &fence {
                        fence.check(&tx)?;
                    }
                    intent.record_resolution(&tx, target_ref, envelope.body.len(), failure)?;
                    tx.commit().map_err(mail::internal)?;
                }
                return Err(refusal);
            }
        }
        let watch = if watched {
            if !first_admission {
                return Err(AppError::AcceptanceGap);
            }
            let current = fed_state.current_peers();
            if !Arc::ptr_eq(&peers, &current) {
                return Err(AppError::OpDenied(
                    "watch policy changed during resolution".into(),
                ));
            }
            let cfg = current.get_authenticated_peer_config(&peer)?;
            if cfg.leaf || cfg.is_outbound() || fed_state.is_leaf || fence.is_some() {
                return Err(AppError::Unsupported(
                    "awaited mail requires direct peers".into(),
                ));
            }
            let principal = match (&origin.id, &origin.service) {
                (Some(id), None) => format!("i:{id}"),
                (None, Some(service)) => format!("s:{service}"),
                _ => {
                    return Err(AppError::BadRequest(
                        "awaited mail requires a reply-capable sender".into(),
                    ))
                }
            };
            let registration = watch_registration(&tx).ok_or_else(|| {
                AppError::Unsupported("recipient cannot watch awaited replies".into())
            })?;
            crate::awaited_stream::authorize(&tx, &peer.name, &principal, &current)
                .map_err(mail::internal)?;
            crate::awaited_reply::open(&tx, &envelope.id).map_err(mail::internal)?;
            crate::awaited_stream::bind(
                &tx,
                &envelope.id,
                &peer.name,
                &principal,
                &target_session_id,
                &registration,
            )
            .map_err(mail::internal)?;
            Some(registration)
        } else {
            None
        };
        if let Some(fence) = &fence {
            fence.check(&tx)?;
        }
        received_refs(
            &fed_state,
            &tx,
            &envelope.id,
            &envelope.attachments,
            &peer.name,
            "",
            envelope.created_at,
        )?;
        storage::upsert_message(&tx, &pre_record).map_err(|e| AppError::Internal(e.to_string()))?;
        let marked = marked_at_admission && (first_admission || required);
        if mark.is_some() {
            crate::owner_attested_send::audit(&tx, &envelope.id, marked, storage::now_epoch_secs())
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
        if envelope.forwarded.is_some() {
            storage::insert_forwarded_message(&tx, &envelope.id, &peer.name, envelope.created_at)
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
        let commit = intent
            .as_ref()
            .map(|i| {
                i.record(
                    &tx,
                    &pre_record,
                    target_filter_key(&target),
                    !owner_mark || marked,
                )
            })
            .transpose()?;
        if let Some(id) = &commit {
            let verified = mark
                .as_ref()
                .and_then(|m| m.as_ref().ok())
                .filter(|_| marked);
            let mut admitted = envelope.clone();
            admitted.to.selection = selected;
            custody::enqueue(
                &tx,
                id,
                &peer,
                &admitted,
                custody::Binding::of(&target, watch),
                (owner_mark, verified),
                live_only,
            )?;
        }
        tx.commit().map_err(mail::internal)?;
        (marked, commit)
    };

    let claimed = if let Some(id) = &commit {
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = MAIL_CUSTODY_CHECKPOINT.get() {
            hook(false);
        }
        let Some(claimed) = custody::claim(&fed_state, &envelope.id, id, "delivery_unknown")?
        else {
            let db = fed_state.db.lock().map_err(mail::internal)?;
            return intent
                .as_ref()
                .ok_or(AppError::AcceptanceGap)?
                .replay(&db, peer_cfg.targets.as_deref())?
                .ok_or(AppError::AcceptanceGap);
        };
        Some(claimed)
    } else {
        None
    };
    // 8. Deliver to local target session
    let deliver_res = crate::surface::deliver_federated_until(
        &fed_state.local(),
        &target,
        &from_name,
        &envelope.id,
        &envelope.body,
        origin,
        envelope.to.expires_at,
        envelope.forwarded.as_ref().map(|_| sender_node.as_str()),
        || {
            let label = if marked { checked_owner_label() } else { None };
            if required && label.is_none() {
                return Err(AppError::OpDenied("owner handoff no longer valid".into()));
            }
            Ok(label)
        },
    )
    .await;

    #[cfg(feature = "test-hooks")]
    if let Some(hook) = MAIL_CUSTODY_CHECKPOINT.get() {
        hook(true);
    }
    match deliver_res {
        Ok((target_session_id, _harness, outcome_str)) => {
            {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let recorded = (|| -> rusqlite::Result<()> {
                    let tx = crate::observe_effects::transaction(&fed_state.db, &db)?;
                    if let Some(receipt) = receipt.as_ref().filter(|_| outcome_str == "delivered") {
                        crate::recipient_body::capture(
                            &tx,
                            &fed_state.agy_config.proc_root,
                            &envelope.id,
                            receipt,
                            &envelope.body,
                        )?;
                    }
                    storage::update_message_outcome(&tx, &envelope.id, outcome_str)?;
                    tx.commit()
                })();
                if let Err(error) = recorded {
                    tracing::warn!(%error, "failed to finalize inbound message outcome");
                    let _ = crate::observe_effects::autocommit_registered(&db, |conn| {
                        storage::update_message_outcome(conn, &envelope.id, outcome_str)
                    });
                }
            }
            Ok(mail::Submission {
                commit,
                delivery: DeliveryResponse {
                    session_id: target_session_id,
                    from_name,
                    bytes: body_len,
                    message_id: envelope.id,
                    outcome: Some(outcome_str.to_string()),
                },
            })
        }
        Err(AppError::InboxConnectUnavailable(_)) if claimed.is_some() => {
            if let Some(claimed) = claimed {
                claimed.restore_after_connect_failure(&fed_state)?;
            }
            Ok(mail::Submission {
                commit,
                delivery: DeliveryResponse {
                    session_id: target_session_id,
                    from_name,
                    bytes: body_len,
                    message_id: envelope.id,
                    outcome: Some("accepted".into()),
                },
            })
        }
        Err(err) => {
            let db = fed_state
                .db
                .lock()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let outcome = match err {
                AppError::Gone { .. }
                | AppError::NotFound(_)
                | AppError::BadRequest(_)
                | AppError::OpDenied(_) => "delivery_failed",
                _ if commit.is_some() => "delivery_unknown",
                _ => "delivery_failed",
            };
            let _ = crate::observe_effects::autocommit_registered(&db, |conn| {
                storage::update_message_outcome(conn, &envelope.id, outcome)
            });
            if commit.is_none() {
                return Err(err.without_inbox_write_phase());
            }
            Ok(mail::Submission {
                commit,
                delivery: DeliveryResponse {
                    session_id: target_session_id,
                    from_name,
                    bytes: body_len,
                    message_id: envelope.id,
                    outcome: Some(outcome.into()),
                },
            })
        }
    }
}

/// Stores a reply that came back from `peer_name` and pushes it to the local sender of
/// `in_reply_to` (A10, A-2).
#[allow(clippy::too_many_arguments)]
pub async fn deliver_federated_reply_locally(
    fed_state: &FedState,
    peer_name: &str,
    in_reply_to: &str,
    reply_id: &str,
    replier_badge: &str,
    replier_origin: storage::Origin,
    text: &str,
    ret_harness: &str,
    ret_session_id: &str,
) -> Result<&'static str, AppError> {
    deliver_federated_reply_presented(
        fed_state,
        peer_name,
        in_reply_to,
        reply_id,
        replier_badge,
        replier_origin,
        text,
        ret_harness,
        ret_session_id,
        crate::surface::ReplyPresentation::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn deliver_federated_reply_presented(
    fed_state: &FedState,
    peer_name: &str,
    in_reply_to: &str,
    reply_id: &str,
    replier_badge: &str,
    replier_origin: storage::Origin,
    text: &str,
    ret_harness: &str,
    ret_session_id: &str,
    presentation: crate::surface::ReplyPresentation<'_>,
) -> Result<&'static str, AppError> {
    if ret_harness == "codex" {
        let local = fed_state.local();
        if let Some((target_root, subagent_header)) =
            crate::surface::resolve_codex_reply_target(&local, ret_session_id).await
        {
            let original = {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                storage::get_message(&db, in_reply_to)
                    .map_err(|e| AppError::Internal(e.to_string()))?
            };
            if let (Some(original), Some(replier_id)) = (original, replier_origin.key()) {
                let refs = {
                    let db = fed_state
                        .db
                        .lock()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    attachments::list_rows(&db, reply_id)?
                        .into_iter()
                        .map(|row| row.attachment)
                        .collect::<Vec<_>>()
                };
                if let Some(record) = crate::surface::stage_codex_reply(
                    &local,
                    &original,
                    &target_root,
                    subagent_header.as_deref(),
                    reply_id,
                    replier_badge,
                    text,
                    ("fed", replier_id),
                    &replier_origin,
                    presentation,
                    Some(peer_name),
                    false,
                    Some((&refs, peer_name, storage::now_epoch_secs())),
                )
                .await?
                {
                    return Ok(match record.push_outcome.as_deref() {
                        Some("pushed" | "accepted") => "pushed",
                        Some("queued_for_parked") => "queued_for_parked",
                        Some("push_failed") => "push_failed",
                        _ => "sender_gone",
                    });
                }
            }
        }
    }
    // Check if reply already inserted or delivered (idempotency across poller and mailbox pull).
    let already_pushed = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let _ = storage::upgrade_svc_message_origin(
            &db,
            reply_id,
            replier_badge,
            &replier_origin,
            Some(in_reply_to),
        );
        if let Some(existing) = storage::get_reply_by_pushed_id(&db, reply_id)
            .map_err(|e| AppError::Internal(e.to_string()))?
        {
            matches!(
                existing.push_outcome.as_deref(),
                Some("accepted" | "pushed")
            )
        } else {
            let tx =
                crate::observe_effects::transaction(&fed_state.db, &db).map_err(mail::internal)?;
            crate::storage::insert_reply(
                &tx,
                in_reply_to,
                if fed_state.is_leaf
                    && fed_state
                        .leaf_principal
                        .as_ref()
                        .is_some_and(|p| p.single().is_none())
                {
                    replier_origin.key().unwrap_or("anon")
                } else {
                    ret_session_id
                },
                text,
                Some("accepted"),
                Some(reply_id),
            )
            .map_err(mail::internal)?;
            #[cfg(feature = "mail-grpc")]
            if let Some(id) = replier_origin.id.as_deref() {
                crate::awaited_sender::record_reply(
                    &tx,
                    in_reply_to,
                    &replier_origin.node,
                    &format!("i:{id}"),
                    reply_id,
                )
                .map_err(mail::internal)?;
            }
            tx.commit().map_err(mail::internal)?;
            false
        }
    };
    if already_pushed {
        return Ok("pushed");
    }

    let push_res = crate::surface::push_reply_presented(
        &fed_state.local(),
        ret_harness,
        ret_session_id,
        in_reply_to,
        reply_id,
        replier_badge,
        replier_origin,
        text,
        presentation,
    )
    .await
    .0;

    {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let _ = crate::observe_effects::autocommit_registered(&db, |observed_connection| {
            crate::storage::update_reply_push_outcome(observed_connection, reply_id, push_res)
        });
    }
    let _ = fed_state.notify_tx.send(in_reply_to.to_string());
    Ok(push_res)
}

/// Federated reply authorization: is `replier` the recipient `outbound` records (A7)?
/// - A peer that answered the send resolved the reference first, so the record holds the
///   instance ID or service name it reported, and only that key may reply.
/// - A send queued in a dial-out client's mailbox by a typed reference is resolved there,
///   later, so the record holds the reference as typed. The replier must be what that
///   reference resolves to by the resolver's own steps: its ID, its service name, or its
///   label.
/// - A send queued in a dial-out client's mailbox may instead get the client's own
///   `not_found` or `denied` error reply, which a service sends (the leaf principal, or `system`),
///   never the recipient. Only a reply that is exactly that error object is admitted on
///   that ground.
/// - A send the peer resolved and holds for its recipient's ack also reads `queued`, but
///   the record holds its recipient, so it takes replies by key only.
fn replier_is_recipient(
    o: &storage::OutboundRecord,
    replier: &storage::Origin,
    text: &str,
) -> bool {
    let typed = split_peer_ref(&o.target_ref).map_or(o.target_ref.as_str(), |(r, _)| r);
    if replier.key() == Some(typed) {
        return true;
    }
    o.via_mailbox
        && ((o.outcome == "queued" && !o.resolved && replier.id.is_some()
            && replier.label.as_deref() == Some(typed))
            // Mailbox insertion can commit before the forwarding RPC leaves pending.
            || (matches!(o.outcome.as_str(), "pending" | "queued")
                && replier.service.is_some() && is_mailbox_rejection(text)))
}

/// A mailbox client's exact `not_found` or `denied` rejection object.
fn is_mailbox_rejection(text: &str) -> bool {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ErrorReply {
        error: String,
        #[allow(dead_code)]
        detail: String,
    }
    serde_json::from_str::<ErrorReply>(text)
        .is_ok_and(|e| matches!(e.error.as_str(), "not_found" | "denied"))
}

async fn fed_reply_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    Json(reply): Json<FedReplyEnvelope>,
) -> Result<Response, AppError> {
    if reply.v != WIRE_VERSION {
        return Err(AppError::BadRequest(format!(
            "unsupported protocol version {}",
            reply.v
        )));
    }

    // 1. Check peer config and allow list via single §5/§5.4 decision point.
    let peers = fed_state.current_peers();
    let _peer_cfg = peers.get_authenticated_peer_config(&peer)?;
    let reply_res = crate::pairing::auth::Resource {
        target: None,
        principal: reply.replier.key().or(Some("anon")),
        body_bytes: reply.text.len() as u64,
        attachment_bytes: reply.attachments.iter().map(|a| a.size as u64).sum(),
    };

    // 2. Authorization: in_reply_to MUST exist in outbound table (normal reply)
    // OR in messages table with return_host == peer.name (sender follow-up, XU1 Gate 3).
    let (outbound, orig_msg) = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let out = storage::get_outbound(&db, &reply.in_reply_to)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let msg = storage::get_message(&db, &reply.in_reply_to)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        (out, msg)
    };

    // A reply our designated hub relays for a routed send comes from that send's
    // destination, which the hub authenticated; it is attested and shown as that node.
    let routed_node = outbound
        .as_ref()
        .filter(|o| o.peer == peer.name)
        .and_then(|o| split_peer_ref(&o.target_ref))
        .map(|(_, node)| node.to_string())
        .filter(|node| peers.route_for(node) == Some(peer.name.as_str()));
    // A routed reply is admitted by the route's grant for its original sender, never by
    // the relaying hub's own `reply` grant.
    match &routed_node {
        Some(node) => {
            let cfg = peers
                .routed_policy(&peer.name, node)
                .ok_or_else(|| AppError::OpDenied("routed reply not allowed".to_string()))?;
            fed_state.authorize_peer_config_op(
                &peers,
                &peer.name,
                &cfg,
                crate::pairing::auth::Operation::Reply,
                &reply_res,
            )?;
        }
        None => fed_state.authorize_peer_op(
            &peers,
            &peer,
            crate::pairing::auth::Operation::Reply,
            &reply_res,
        )?,
    }

    check_received_refs(&fed_state, &reply.id, &reply.attachments)?;

    // The replier, its node attested here (N-2).
    let node = peers
        .canonical_name(&peer.name)
        .unwrap_or(&peer.name)
        .to_string();
    let replier = attested_origin(&reply.replier, &node, None)?;
    let replier_key = replier.key().unwrap_or(&peer.name).to_string();

    // Rate limiting: consume peer and principal buckets
    if !fed_state
        .rate_limiter
        .check_and_consume(&peer.name, Some(&origin_filter_key(&replier)))
    {
        return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
    }

    // Deduplicate reply by id: if already processed, return stored outcome
    {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        if let Some(existing) = storage::get_reply_by_pushed_id(&db, &reply.id)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .filter(|r| r.push_outcome.as_deref() != Some("pending"))
        {
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "push_outcome": existing.push_outcome.as_deref().unwrap_or("pushed"),
                    "message_id": reply.id,
                })),
            )
                .into_response());
        }
    }

    let replier = match &routed_node {
        Some(node) => storage::Origin {
            node: node.clone(),
            ..replier
        },
        None => replier,
    };
    let shown_node = routed_node.as_deref().unwrap_or(&peer.name);

    let is_outbound_reply = outbound.as_ref().is_some_and(|o| {
        o.peer == peer.name
            && (replier_is_recipient(o, &replier, &reply.text)
                // The destination leaf's typed rejection of a routed send the hub queued.
                || (routed_node.is_some()
                    && o.outcome == "queued"
                    && replier.service.is_some()
                    && is_mailbox_rejection(&reply.text)))
    });

    let is_sender_followup = !is_outbound_reply
        && orig_msg.as_ref().is_some_and(|m| {
            m.return_host.as_deref() == Some(&peer.name)
                && m.return_session_id.as_deref() == replier.key()
        });

    if !is_outbound_reply && !is_sender_followup {
        return Err(AppError::NotRecipient(format!(
            "in_reply_to '{}' not authorized for replier '{}' of peer '{}'",
            reply.in_reply_to,
            replier.key().unwrap_or("anon"),
            peer.name
        )));
    }

    // 3. Check if this is a reply to a forwarded message (hub forwarding case)
    let forwarded = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        storage::get_forwarded_message(&db, &reply.in_reply_to)
            .map_err(|e| AppError::Internal(e.to_string()))?
    };

    if let Some(fwd) = forwarded {
        let origin_peer_cfg = peers
            .get_peer_config(&fwd.origin_peer)
            .ok_or_else(|| AppError::UnknownPeer(fwd.origin_peer.clone()))?;

        let orig_msg = {
            let db = fed_state
                .db
                .lock()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            storage::get_message(&db, &reply.in_reply_to)
                .map_err(|e| AppError::Internal(e.to_string()))?
        };

        let origin_target_ref = orig_msg
            .as_ref()
            .and_then(|m| m.return_session_id.clone())
            .unwrap_or_default();

        if !origin_peer_cfg.leaf && !origin_peer_cfg.is_outbound() {
            {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let tx = crate::observe_effects::transaction(&fed_state.db, &db)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                received_refs(
                    &fed_state,
                    &tx,
                    &reply.id,
                    &reply.attachments,
                    &peer.name,
                    "",
                    reply.created_at,
                )?;
                if storage::get_reply_by_pushed_id(&tx, &reply.id)
                    .map_err(|e| AppError::Internal(e.to_string()))?
                    .is_none()
                {
                    storage::insert_reply(
                        &tx,
                        &reply.in_reply_to,
                        &replier_key,
                        &reply.text,
                        Some("pending"),
                        Some(&reply.id),
                    )
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                }
                tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
            }

            // Dialable origin: send federated reply to origin peer
            let _ = send_federated_reply(&fed_state, &fwd.origin_peer, &reply).await?;
            if let Ok(db) = fed_state.db.lock() {
                crate::observe_effects::autocommit_registered(&db, |observed_connection| {
                    crate::storage::update_reply_push_outcome(
                        observed_connection,
                        &reply.id,
                        "relayed",
                    )
                })
                .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let _ =
                    storage::insert_forwarded_message(&db, &reply.id, &peer.name, reply.created_at);
                let observed = crate::observe_effects::Batch::registered(&db);
                let _ = storage::insert_outbound(
                    &db,
                    &reply.id,
                    &fwd.origin_peer,
                    &origin_target_ref,
                    "pending",
                    reply.created_at,
                );
                let fwd_reply_record = storage::MessageRecord {
                    id: reply.id.clone(),
                    created_at: reply.created_at,
                    session_id: origin_target_ref,
                    from_name: replier.render(&peer.name),
                    bytes: reply.text.len(),
                    outcome: "relayed".to_string(),
                    recipient_harness: "fed".to_string(),
                    return_harness: None,
                    return_session_id: Some(replier_key.clone()),
                    return_host: Some(peer.name.clone()),
                    thread_id: reply.in_reply_to.clone(),
                };
                let _ = storage::insert_message(&db, &fwd_reply_record);
                observed.settled(&db);
            }
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "push_outcome": "relayed",
                    "message_id": reply.id,
                })),
            )
                .into_response());
        } else {
            // Undialable origin (leaf / outbound link): store reply for polling, and if
            // the origin is a leaf peer, also queue into its mailbox.
            let replier_badge = replier.render(&peer.name);

            let push_outcome = "stored";
            {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let tx = crate::observe_effects::transaction(&fed_state.db, &db)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                received_refs(
                    &fed_state,
                    &tx,
                    &reply.id,
                    &reply.attachments,
                    &peer.name,
                    "",
                    reply.created_at,
                )?;
                if storage::get_reply_by_pushed_id(&tx, &reply.id)
                    .map_err(|e| AppError::Internal(e.to_string()))?
                    .is_none()
                {
                    storage::insert_reply(
                        &tx,
                        &reply.in_reply_to,
                        &replier_key,
                        &reply.text,
                        Some(push_outcome),
                        Some(&reply.id),
                    )
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                } else {
                    storage::update_reply_push_outcome(&tx, &reply.id, push_outcome)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                }
                let _ =
                    storage::insert_forwarded_message(&tx, &reply.id, &peer.name, reply.created_at);
                let _ = storage::insert_outbound(
                    &tx,
                    &reply.id,
                    &fwd.origin_peer,
                    &origin_target_ref,
                    "pending",
                    reply.created_at,
                );
                let fwd_reply_record = storage::MessageRecord {
                    id: reply.id.clone(),
                    created_at: reply.created_at,
                    session_id: origin_target_ref.clone(),
                    from_name: replier_badge.clone(),
                    bytes: reply.text.len(),
                    outcome: "stored".to_string(),
                    recipient_harness: "fed".to_string(),
                    return_harness: Some(
                        if replier.service.is_some() {
                            "svc"
                        } else {
                            "fed"
                        }
                        .to_string(),
                    ),
                    return_session_id: Some(replier_key.clone()),
                    return_host: Some(peer.name.clone()),
                    thread_id: reply.in_reply_to.clone(),
                };
                let _ = storage::insert_message(&tx, &fwd_reply_record);
                if origin_peer_cfg.leaf && !origin_target_ref.is_empty() {
                    let envelope = FedEnvelope {
                        v: WIRE_VERSION,
                        id: reply.id.clone(),
                        origin: replier.clone(),
                        to: FedTarget {
                            selection: None,
                            expires_at: None,
                            r#ref: origin_target_ref,
                        },
                        body: reply.text.clone(),
                        attachments: reply.attachments.clone(),
                        thread_id: reply.in_reply_to.clone(),
                        created_at: reply.created_at,
                        forwarded: Some(FedForwarded {
                            forwarder: fed_state.node_name.clone(),
                            targets: None,
                        }),
                    };
                    queue_leaf_mailbox_reply_in(
                        &fed_state,
                        &tx,
                        &fwd.origin_peer,
                        &envelope.to.r#ref,
                        &envelope,
                        &replier_badge,
                        &reply.in_reply_to,
                    )?;
                }
                tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
            }
            let _ = fed_state.notify_tx.send(reply.in_reply_to.clone());

            return Ok((
                StatusCode::OK,
                Json(json!({
                    "push_outcome": push_outcome,
                    "message_id": reply.id,
                })),
            )
                .into_response());
        }
    }

    // 4. Every reply is stored; it is pushed when the original sender has an inbox (A10,
    // A-2). A sender with none reads it with `replies`.
    let orig_msg = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        storage::get_message(&db, &reply.in_reply_to)
            .map_err(|e| AppError::Internal(e.to_string()))?
    };

    let target = if is_sender_followup {
        orig_msg
            .as_ref()
            .map(|m| (m.recipient_harness.clone(), m.session_id.clone()))
    } else {
        orig_msg
            .as_ref()
            .and_then(|m| Some((m.return_harness.clone()?, m.return_session_id.clone()?)))
    };

    if let Some((ret_harness, ret_session_id)) = target {
        let replier_badge = replier.render(shown_node);
        let replier_id = replier.key().map(str::to_string);

        // The pushed reply is a message its receiver may answer, back across federation
        // to the replier, as a message received from that peer is (A-2). Recorded before
        // the push wakes the receiver (XF2), and removed if the push does not land.
        if let (Some(orig), Some(id)) = (&orig_msg, &replier_id) {
            {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let tx = crate::observe_effects::transaction(&fed_state.db, &db)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                received_refs(
                    &fed_state,
                    &tx,
                    &reply.id,
                    &reply.attachments,
                    &peer.name,
                    "",
                    reply.created_at,
                )?;
                if is_sender_followup {
                    let pushed = storage::MessageRecord {
                        id: reply.id.clone(),
                        created_at: storage::now_epoch_secs(),
                        session_id: orig.session_id.clone(),
                        from_name: replier_badge.clone(),
                        bytes: reply.text.len(),
                        outcome: "delivered".to_string(),
                        recipient_harness: orig.recipient_harness.clone(),
                        return_harness: Some("fed".to_string()),
                        return_session_id: Some(id.clone()),
                        thread_id: if orig.thread_id.is_empty() {
                            orig.id.clone()
                        } else {
                            orig.thread_id.clone()
                        },
                        return_host: Some(peer.name.clone()),
                    };
                    let _ = storage::insert_message(&tx, &pushed);
                } else {
                    let _ = crate::surface::record_pushed_reply(
                        &tx,
                        orig,
                        &reply.id,
                        &replier_badge,
                        &reply.text,
                        ("fed", id),
                        Some(&peer.name),
                    );
                }
                tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }

        let push_res = match deliver_federated_reply_presented(
            &fed_state,
            &peer.name,
            &reply.in_reply_to,
            &reply.id,
            &replier_badge,
            replier,
            &reply.text,
            &ret_harness,
            &ret_session_id,
            crate::surface::ReplyPresentation {
                sent_at: Some(reply.created_at),
                via: routed_node.as_ref().map(|_| node.as_str()),
            },
        )
        .await
        {
            Ok(res) => {
                if res != "pushed" {
                    if let Ok(db) = fed_state.db.lock() {
                        if matches!(storage::get_codex_handoff_state(&db, &reply.id), Ok(None)) {
                            let _ = crate::observe_effects::autocommit_registered(
                                &db,
                                |observed_connection| {
                                    crate::storage::delete_message(observed_connection, &reply.id)
                                },
                            );
                        }
                    }
                }
                res
            }
            Err(e) => {
                if let Ok(db) = fed_state.db.lock() {
                    if matches!(storage::get_codex_handoff_state(&db, &reply.id), Ok(None)) {
                        let _ = crate::observe_effects::autocommit_registered(
                            &db,
                            |observed_connection| {
                                crate::storage::delete_message(observed_connection, &reply.id)
                            },
                        );
                    }
                }
                return Err(e);
            }
        };

        return Ok((
            StatusCode::OK,
            Json(json!({
                "push_outcome": push_res,
                "message_id": reply.id,
            })),
        )
            .into_response());
    }

    let replier_session_id = replier_key;
    let push_outcome = "stored";
    {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let tx = crate::observe_effects::transaction(&fed_state.db, &db)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        received_refs(
            &fed_state,
            &tx,
            &reply.id,
            &reply.attachments,
            &peer.name,
            "",
            reply.created_at,
        )?;
        storage::insert_reply(
            &tx,
            &reply.in_reply_to,
            &replier_session_id,
            &reply.text,
            Some(push_outcome),
            Some(&reply.id),
        )
        .map_err(|e| AppError::Internal(e.to_string()))?;
        #[cfg(feature = "mail-grpc")]
        if let Some(id) = replier.id.as_deref() {
            crate::awaited_sender::record_reply(
                &tx,
                &reply.in_reply_to,
                &replier.node,
                &format!("i:{id}"),
                &reply.id,
            )
            .map_err(mail::internal)?;
        }
        tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
    }
    let _ = fed_state.notify_tx.send(reply.in_reply_to.clone());

    Ok((
        StatusCode::OK,
        Json(json!({
            "push_outcome": push_outcome,
            "message_id": reply.id,
        })),
    )
        .into_response())
}

fn replier_origin_for_stored_reply(
    db: &rusqlite::Connection,
    fed_state: &FedState,
    r: &storage::ReplyRecord,
) -> storage::Origin {
    if let Some(ref reply_id) = r.pushed_message_id {
        if let Ok(Some(msg)) = storage::get_message(db, reply_id) {
            let origin_node = if msg.recipient_harness == "fed" {
                msg.return_host
                    .as_deref()
                    .filter(|h| !h.is_empty())
                    .unwrap_or(&fed_state.node_name)
            } else {
                &fed_state.node_name
            };
            if msg.return_harness.as_deref() == Some("svc") {
                return storage::Origin::service(&r.replier_session_id, origin_node);
            }
            if msg.return_harness.as_deref().is_some_and(|h| h != "fed") {
                let label = msg
                    .from_name
                    .split_once(" · ")
                    .map(|(l, _)| l)
                    .filter(|l| !l.is_empty());
                return storage::Origin::instance(&r.replier_session_id, origin_node, label);
            }
        }
    }
    if crate::svc::resolve_svc_session(
        &fed_state.agy_config.proc_root,
        &fed_state.svc_store,
        &r.replier_session_id,
    )
    .ok()
    .flatten()
    .is_some()
    {
        return storage::Origin::service(&r.replier_session_id, &fed_state.node_name);
    }
    let is_known_claude = crate::registry::read_session_entries(&fed_state.sessions_dirs)
        .iter()
        .any(|e| {
            e.session_id == r.replier_session_id
                || e.name.as_deref() == Some(r.replier_session_id.as_str())
        });
    let is_seen_instance = storage::seen_instance(
        db,
        &r.replier_session_id,
        storage::now_epoch_secs(),
        fed_state.reply_ttl.as_secs() as i64,
    )
    .ok()
    .flatten()
    .is_some();
    if !is_known_claude
        && !is_seen_instance
        && crate::client::validate_service_name(&r.replier_session_id).is_ok()
    {
        storage::Origin::service(&r.replier_session_id, &fed_state.node_name)
    } else {
        storage::Origin::instance(&r.replier_session_id, &fed_state.node_name, None)
    }
}

pub(crate) fn polled_replier_origin(
    r: &storage::ReplyRecord,
    node: &str,
) -> Result<storage::Origin, AppError> {
    if let Some(ref origin) = r.replier {
        let resolved = if origin.node.is_empty() {
            storage::Origin {
                node: node.to_string(),
                ..origin.clone()
            }
        } else {
            origin.clone()
        };
        check_origin(&resolved)?;
        return Ok(resolved);
    }
    if crate::client::validate_service_name(&r.replier_session_id).is_ok() {
        let origin = storage::Origin::service(&r.replier_session_id, node);
        check_origin(&origin)?;
        return Ok(origin);
    }
    let origin = storage::Origin::instance(&r.replier_session_id, node, None);
    check_origin(&origin)?;
    Ok(origin)
}

async fn fed_get_replies_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<crate::http::LongPollQuery>,
) -> Result<Response, AppError> {
    let _peer_cfg = fed_state
        .current_peers()
        .get_authenticated_peer_config(&peer)?;

    // Check rate limiter
    if !fed_state
        .rate_limiter
        .check_and_consume(&peer.name, Some(&format!("poll:{}", peer.name)))
    {
        return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
    }

    let (authorized, exists) = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        if let Some(msg) =
            storage::get_message(&db, &id).map_err(|e| AppError::Internal(e.to_string()))?
        {
            (msg.return_host.as_deref() == Some(&peer.name), true)
        } else if let Some(fwd) = storage::get_forwarded_message(&db, &id)
            .map_err(|e| AppError::Internal(e.to_string()))?
        {
            (fwd.origin_peer == peer.name, true)
        } else {
            (false, false)
        }
    };

    if !exists {
        return Err(AppError::NotFound(format!("message '{id}'")));
    }

    if !authorized {
        return Err(AppError::OpDenied(format!(
            "peer '{}' is not authorized to pull replies for message '{}'",
            peer.name, id
        )));
    }

    let after_seq = query.after.unwrap_or(0);
    let wait_secs = query.wait.unwrap_or(0).min(60);

    let rx = if wait_secs > 0 {
        Some(fed_state.notify_tx.subscribe())
    } else {
        None
    };

    let mut existing = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut rows = storage::get_replies_after(&db, &id, after_seq)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for r in &mut rows {
            r.replier = Some(replier_origin_for_stored_reply(&db, &fed_state, r));
            if let Some(id) = r.pushed_message_id.as_deref() {
                r.attachments = attachments::list_rows(&db, id)?
                    .into_iter()
                    .map(|row| row.attachment)
                    .collect();
                db.execute(
                    "UPDATE attachments SET downstream=?2 WHERE item_id=?1",
                    rusqlite::params![id, peer.name],
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }
        rows
    };

    if !existing.is_empty() || wait_secs == 0 {
        return Ok((StatusCode::OK, Json(std::mem::take(&mut existing))).into_response());
    }

    let mut receiver = rx.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(wait_secs), async {
        loop {
            match receiver.recv().await {
                Ok(msg_id) if msg_id == id => break,
                Err(broadcast::error::RecvError::Lagged(_)) => break,
                Err(_) => break,
                _ => {}
            }
        }
    })
    .await;

    let replies = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut rows = storage::get_replies_after(&db, &id, after_seq)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for r in &mut rows {
            r.replier = Some(replier_origin_for_stored_reply(&db, &fed_state, r));
            if let Some(id) = r.pushed_message_id.as_deref() {
                r.attachments = attachments::list_rows(&db, id)?
                    .into_iter()
                    .map(|row| row.attachment)
                    .collect();
                db.execute(
                    "UPDATE attachments SET downstream=?2 WHERE item_id=?1",
                    rusqlite::params![id, peer.name],
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }
        rows
    };

    Ok((StatusCode::OK, Json(replies)).into_response())
}

#[derive(Debug, Default, Deserialize)]
pub struct FedListQuery {
    #[serde(default)]
    pub v: Option<u32>,
    #[serde(default)]
    pub read_only: bool,
}

async fn fed_list_sessions_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    Query(query): Query<FedListQuery>,
    Query(filter): Query<ListFilter>,
) -> Result<Response, AppError> {
    let list_peers = fed_state.current_peers();
    let peer_cfg = list_peers.get_authenticated_peer_config(&peer)?;

    // Refused with 403 op_denied unless peer is authorized for SessionList.
    fed_state.authorize_peer_op(
        &list_peers,
        &peer,
        crate::pairing::auth::Operation::SessionList,
        &crate::pairing::auth::Resource::default(),
    )?;

    // Source address check
    check_peer_source(&peer_cfg, &peer.remote_ip)?;

    // Rate limiting: consume peer bucket
    if !fed_state
        .rate_limiter
        .check_and_consume(&peer.name, Some(&format!("list:{}", peer.name)))
    {
        return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
    }

    let version = query.v.unwrap_or(1);
    let include_tags = !query.read_only && version >= 3;
    let include_label_details = !query.read_only && version >= 5;
    let filter = (version >= 4).then_some(filter);
    let (entries, truncated) = listing_for_peer(
        &fed_state,
        &peer_cfg,
        version >= 2,
        include_tags,
        include_label_details,
        query.read_only,
        filter.as_ref(),
    )
    .await?;
    if include_tags {
        Ok((
            StatusCode::OK,
            Json(list_wrapper(
                if include_label_details {
                    5
                } else if filter.is_some() {
                    4
                } else {
                    3
                },
                entries,
                truncated,
            )),
        )
            .into_response())
    } else {
        Ok((StatusCode::OK, Json(entries)).into_response())
    }
}

/// A v3, v4, or v5 `list` answer. `truncated` is sent only when set; a v3 reader ignores it.
fn list_wrapper(version: u32, entries: Vec<FedListEntry>, truncated: bool) -> Value {
    let mut answer = json!({ "v": version, "entries": entries });
    if truncated {
        answer["truncated"] = json!(true);
    }
    answer
}

/// This node's user (A16): the user of the identity it presents to its peers.
pub fn own_user(fed_state: &FedState) -> String {
    let chain = fed_state.cert_chain();
    crate::node::own_user(chain.first().map(|c| c.as_ref()))
}

/// What this node lists to `peer_cfg`'s node: its recipients, narrowed by that entry's
/// `targets`, each carrying this node's user (A16). When `!v2` (a plain request from a
/// pre-XL1 reader whose `FedListEntry` uses `#[serde(deny_unknown_fields)]`), the new
/// fields (`registered_at`, `last_seen`, `harness`) are omitted. A v4 `filter` selects the
/// entries the asker's `list` shows, through the same live and inactive listings a local
/// `list` uses. Every answer is cut to the asker's `limit` and read cap (`true` when cut).
async fn listing_for_peer(
    fed_state: &FedState,
    peer_cfg: &PeerConfig,
    v2: bool,
    include_tags: bool,
    include_label_details: bool,
    read_only: bool,
    filter: Option<&ListFilter>,
) -> Result<(Vec<FedListEntry>, bool), AppError> {
    let mut entries = if read_only {
        crate::locator::local_entries(&fed_state.local(), &own_user(fed_state))?
            .into_iter()
            .map(|r| FedListEntry {
                witness: None,
                id: r
                    .address
                    .rsplit_once('@')
                    .map(|(id, _)| id)
                    .unwrap_or("")
                    .into(),
                kind: r.kind,
                harness: r.harness,
                label: r.label,
                status: r.status,
                user: r.user,
                registered_at: r.registered_at,
                last_seen: r.last_seen,
                context: None,
                label_source: None,
                label_revision: None,
                label_shadowed: None,
                tags: Vec::new(),
            })
            .collect()
    } else {
        let (local, user) = (fed_state.local(), own_user(fed_state));
        match filter.and_then(|f| f.status.as_deref()) {
            None => crate::surface::listing(&local, fed_state.reply_ttl, &user).await?,
            Some("live") => {
                crate::surface::listing_live(&local, fed_state.reply_ttl, &user).await?
            }
            Some("inactive") => {
                let within = filter
                    .and_then(|f| f.within)
                    .unwrap_or(crate::surface::DEFAULT_INACTIVE_WITHIN_SECS);
                crate::surface::listing_inactive(&local, fed_state.reply_ttl, within, &user).await?
            }
            Some(other) => {
                return Err(AppError::BadRequest(format!(
                    "status '{other}' is not 'live' or 'inactive'"
                )))
            }
        }
    };
    let resolution = filter
        .filter(|f| f.resolution && !read_only)
        .and_then(|f| f.name.as_deref());
    let mut incomplete = false;
    let mut known_pin = false;
    if let Some(name) = resolution {
        let db = fed_state.db.lock().map_err(mail::internal)?;
        incomplete = crate::claim::has_uncertain_claims(&db).map_err(mail::internal)?;
        // A dormant pin proves only that the label is known. Never export its offline address.
        let mut pins=db.prepare("SELECT id FROM label_pins WHERE label=? AND source IN ('owner','launch','self','inherited','legacy')").map_err(mail::internal)?;
        for row in pins
            .query_map([name], |r| r.get::<_, String>(0))
            .map_err(mail::internal)?
        {
            let id = row.map_err(mail::internal)?;
            if peer_cfg
                .targets
                .as_ref()
                .is_none_or(|targets| targets.contains(&id))
            {
                known_pin = true;
                break;
            }
        }
    } else {
        for entry in &mut entries {
            entry.witness = None;
        }
    }
    if let Some(ref allowed_targets) = peer_cfg.targets {
        if let Some(name) = resolution {
            incomplete |= entries.iter().any(|e| {
                !allowed_targets.contains(&e.id)
                    && ((e.kind == "service" && e.id == name)
                        || (e.kind == "instance" && e.label.as_deref() == Some(name)))
            });
        }
        entries.retain(|e| allowed_targets.contains(&e.id));
        for e in &mut entries {
            if e.label_shadowed == Some(true)
                && e.label
                    .as_deref()
                    .is_some_and(|name| !allowed_targets.iter().any(|t| t == name))
            {
                e.label_shadowed = None;
            }
        }
    }
    if let Some(f) = filter {
        entries.retain(|e| {
            f.kind.as_deref().is_none_or(|k| e.kind == k)
                && f.name
                    .as_deref()
                    .is_none_or(|n| e.id == n || e.label.as_deref() == Some(n))
        });
    }
    let db = fed_state
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    for entry in &mut entries {
        if resolution.is_some()
            && entry.kind == "instance"
            && entry.status == "live"
            && entry.witness.is_none()
        {
            incomplete = true;
        }
        if matches!(entry.status.as_str(), "live" | "registered") && entry.kind != "service" {
            entry.context = crate::session_context::project(
                &db,
                &entry.id,
                entry.harness.as_deref().unwrap_or_default(),
                crate::session_context::Surface::Federation,
            );
        }
    }
    if !v2 {
        for e in &mut entries {
            e.harness = None;
            e.registered_at = None;
            e.last_seen = None;
        }
    }
    if !include_tags || read_only {
        for e in &mut entries {
            e.tags.clear();
        }
    }
    if !include_label_details || read_only {
        for e in &mut entries {
            e.label_source = None;
            e.label_revision = None;
            e.label_shadowed = None;
        }
    }
    if let Some(name) = resolution.filter(|_| known_pin) {
        if !entries
            .iter()
            .any(|e| e.kind == "instance" && e.status == "live" && e.label.as_deref() == Some(name))
        {
            entries.push(FedListEntry {
                id: String::new(),
                harness: None,
                kind: "instance".into(),
                label: Some(name.into()),
                status: "pinned".into(),
                user: own_user(fed_state),
                registered_at: None,
                last_seen: None,
                witness: None,
                context: None,
                label_source: None,
                label_revision: None,
                label_shadowed: None,
                tags: Vec::new(),
            });
        }
    }
    let max_bytes = filter
        .and_then(|f| f.max_bytes)
        .unwrap_or(usize::MAX)
        .min(fed_state.max_body);
    // A read-only answer cannot say it was cut, so it is never cut: whole, or over the cap.
    let truncated =
        !read_only && cap_listing(&mut entries, filter.and_then(|f| f.limit), max_bytes);
    Ok((entries, truncated || incomplete))
}

/// Cuts `entries` to at most `limit` entries and `max_bytes` of serialized entries, keeping
/// live entries first and then the newest, as a `list` shows them. Returns whether it cut.
fn cap_listing(entries: &mut Vec<FedListEntry>, limit: Option<usize>, max_bytes: usize) -> bool {
    let size = |e: &FedListEntry| serde_json::to_vec(e).map_or(0, |b| b.len()) + 1;
    if limit.is_none_or(|l| entries.len() <= l)
        && entries.iter().map(size).sum::<usize>() <= max_bytes
    {
        return false;
    }
    entries.sort_by_key(|e| {
        (
            e.status != "live",
            std::cmp::Reverse(e.registered_at.or(e.last_seen)),
        )
    });
    let (mut kept, mut bytes) = (0, 0);
    for e in entries.iter() {
        let n = size(e);
        if limit.is_some_and(|l| kept >= l) || bytes + n > max_bytes {
            break;
        }
        kept += 1;
        bytes += n;
    }
    entries.truncate(kept);
    true
}

/// P-3: a listing node may list only its own certificate user's recipients. An entry of
/// any other user is dropped, which is all a receiver can enforce. `None` admits every
/// user: a routed listing the hub already admitted against the destination's certificate.
pub(crate) fn admit_entries(
    entries: Vec<FedListEntry>,
    cert_user: Option<&str>,
) -> Vec<FedListEntry> {
    entries
        .into_iter()
        .filter(|e| cert_user.is_none_or(|user| e.user == user))
        .map(|mut entry| {
            if entry
                .context
                .as_ref()
                .is_some_and(|context| !context.is_valid())
            {
                entry.context = None;
            }
            entry
        })
        .collect()
}

/// The endpoint of a routed `list` (transparent routing). An older node answers it 404.
pub const ROUTED_LIST_URI: &str = "/fed/v2/routed/sessions";

/// Transparent routing for `list`. As the hub, a routed member asks for another member's
/// listing (`x-xmsg-routed-node`): the hub attests the asker as the origin and asks the
/// destination, a leaf through its mailbox, reporting its view of that member. As the
/// destination, its route's hub asks on behalf of a member (`x-xmsg-routed-origin`): the
/// listing is answered under this node's route for that member, never the hub's grant.
async fn fed_routed_list_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    Query(query): Query<FedListQuery>,
    Query(filter): Query<ListFilter>,
    headers: axum::http::HeaderMap,
) -> Result<Response, AppError> {
    let version = query.v.unwrap_or(3);
    let include_label_details = !query.read_only && version >= 5;
    let filter = (version >= 4).then_some(filter);
    let peers = fed_state.current_peers();
    let peer_cfg = peers.get_authenticated_peer_config(&peer)?;
    check_peer_source(&peer_cfg, &peer.remote_ip)?;
    let header = |name: &str| {
        headers
            .get(name)
            .map(|v| {
                v.to_str()
                    .map_err(|_| AppError::BadRequest(format!("'{name}' is not a node name")))
            })
            .transpose()
    };
    match (header(ROUTED_NODE_HEADER)?, header(ROUTED_ORIGIN_HEADER)?) {
        (None, Some(origin)) => {
            let grant = peers.routed_list_policy(&peer.name, origin)?;
            fed_state.authorize_peer_config_op(
                &peers,
                &peer.name,
                &grant,
                crate::pairing::auth::Operation::SessionList,
                &crate::pairing::auth::Resource::default(),
            )?;
            if !fed_state
                .rate_limiter
                .check_and_consume(&peer.name, Some(&format!("list:{origin}")))
            {
                return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
            }
            let (entries, truncated) = listing_for_peer(
                &fed_state,
                &grant,
                true,
                true,
                include_label_details,
                false,
                filter.as_ref(),
            )
            .await?;
            Ok((
                StatusCode::OK,
                Json(list_wrapper(
                    if include_label_details {
                        5
                    } else if filter.is_some() {
                        4
                    } else {
                        3
                    },
                    entries,
                    truncated,
                )),
            )
                .into_response())
        }
        (Some(node), None) => {
            let dest = peers
                .key_for(node)
                .filter(|dest| peers.relays_between(&peer.name, dest))
                .ok_or_else(|| {
                    AppError::NotFoundDetail(format!("this hub does not route to '{node}'"))
                })?
                .to_string();
            let origin = peers
                .canonical_name(&peer.name)
                .unwrap_or(&peer.name)
                .to_string();
            if !fed_state
                .rate_limiter
                .check_and_consume(&peer.name, Some(&format!("list:{}", peer.name)))
            {
                return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
            }
            let (mut entries, status, tag_capable) = list_peer_via(
                &fed_state,
                &dest,
                false,
                Routing::Origin(&origin),
                ROUTED_LIST_HOP_TIMEOUT,
                filter.as_ref(),
                include_label_details,
            )
            .await;
            if !include_label_details {
                for entry in &mut entries {
                    entry.label_source = None;
                    entry.label_revision = None;
                    entry.label_shadowed = None;
                }
            }
            let truncated = is_truncated(&status);
            let detail = status.detail.unwrap_or_default();
            match status.status.as_str() {
                "ok" if tag_capable => Ok((
                    StatusCode::OK,
                    Json(list_wrapper(
                        if include_label_details {
                            5
                        } else if filter.is_some() {
                            4
                        } else {
                            3
                        },
                        entries,
                        truncated,
                    )),
                )
                    .into_response()),
                "ok" => Ok((StatusCode::OK, Json(entries)).into_response()),
                _ if detail.starts_with(WITHHOLDS_LIST) => Err(AppError::OpDenied(detail)),
                s => Err(AppError::Unavailable(format!("{s}: {detail}"))),
            }
        }
        _ => Err(AppError::BadRequest(format!(
            "a routed list names exactly one of '{ROUTED_NODE_HEADER}' and '{ROUTED_ORIGIN_HEADER}'"
        ))),
    }
}

/// A dial-out client answers a `list` query from its mailbox (POST, AM-1).
async fn fed_list_answer_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    AxumPath(query): AxumPath<String>,
    body: axum::body::Body,
) -> Result<Response, AppError> {
    fed_state
        .current_peers()
        .get_authenticated_peer_config(&peer)?;
    // Read here, not by an extractor, so that an answer the hub cannot read reaches the
    // asker as `error` instead of leaving it to time out as `unreachable`.
    let limit = fed_state.max_body + 4096 + 8 * 330;
    use http_body_util::BodyExt;
    let parsed = match http_body_util::Limited::new(body, limit).collect().await {
        Ok(bytes) => serde_json::from_slice::<FedListAnswer>(&bytes.to_bytes())
            .map_err(|e| format!("{UNREADABLE_LIST}: {e}")),
        Err(e)
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            Err(format!("list answer over the {limit}-byte read cap"))
        }
        Err(e) => return Err(AppError::BadRequest(format!("list answer not read: {e}"))),
    };
    let (settled, refused) = match parsed {
        Ok(answer) => (
            fed_state
                .list_queries
                .answer(&query, &peer.name, answer, peer.user.clone()),
            None,
        ),
        Err(detail) => (
            fed_state
                .list_queries
                .fail(&query, &peer.name, detail.clone()),
            Some(detail),
        ),
    };
    if !settled {
        return Err(AppError::NotFound(format!("list query '{query}'")));
    }
    match refused {
        Some(detail) => Err(AppError::BadRequest(detail)),
        None => Ok((StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()),
    }
}

#[derive(Debug, Deserialize)]
pub struct FedInboxQuery {
    pub wait: Option<u64>,
    pub control: Option<bool>,
    pub observe_relay: Option<u8>,
    /// `1` when the client answers routed `list` queries under its route's policy.
    pub routed_list: Option<u8>,
    /// `1` when the client preserves strict `service_only` (`v: 3`, `expires_at`) semantics.
    pub strict_service: Option<u8>,
    pub label_selection: Option<u8>,
}

async fn fed_get_inbox_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    tls: Option<Extension<crate::observe_fed::TlsAdmission>>,
    Query(query): Query<FedInboxQuery>,
) -> Result<Response, AppError> {
    let peer_cfg = fed_state
        .current_peers()
        .get_authenticated_peer_config(&peer)?;

    if !peer_cfg.leaf {
        return Err(AppError::OpDenied("peer is not a leaf".to_string()));
    }
    let _polling = fed_state.list_queries.poll_started(&peer.name);
    fed_state
        .list_queries
        .record_leaf_strict_service(&peer.name, query.strict_service == Some(1));

    let admitted = if query.control == Some(true) {
        fed_state.rate_limiter.check_control(&peer.name)
    } else {
        fed_state
            .rate_limiter
            .check_and_consume(&peer.name, Some(&format!("inbox:{}", peer.name)))
    };
    if !admitted {
        return Err(AppError::RateLimited("Rate limit exceeded".to_string()));
    }

    let wait_secs = query.wait.unwrap_or(0).min(60);

    let rx = if wait_secs > 0 {
        Some(fed_state.notify_tx.subscribe())
    } else {
        None
    };

    // A `list` query waiting for this client goes first (AM-1), then its messages.
    let next_item = || -> Result<Option<FedInboxItem>, AppError> {
        if query.control != Some(false) {
            let turn = crate::observe_relay::control_turn(&fed_state, &peer.name);
            for offset in 0..3 {
                match (turn + offset) % 3 {
                    0 if query.control == Some(true) && query.observe_relay == Some(1) => {
                        let current_poll = tls.as_ref().is_some_and(|Extension(tls)| {
                            Arc::ptr_eq(&tls.peers, &fed_state.current_peers())
                                && tls.config.name == peer.name
                        });
                        if let Some(item) =
                            crate::observe_relay::next_for(&fed_state, &peer, current_poll)
                        {
                            return Ok(Some(item));
                        }
                    }
                    1 => {
                        if let Some(item) = attachment_queries(&fed_state).next_for(&peer.name) {
                            return Ok(Some(item));
                        }
                    }
                    2 => {
                        while let Some((id, read_only, origin, filter)) =
                            fed_state.list_queries.next_for(&peer.name)
                        {
                            // A client that does not announce routed list would answer under
                            // its entry for this hub, not its route: it is refused for it.
                            if origin.is_some() && query.routed_list != Some(1) {
                                fed_state.list_queries.answer(
                                    &id,
                                    &peer.name,
                                    FedListAnswer::Denied,
                                    String::new(),
                                );
                                continue;
                            }
                            return Ok(Some(FedInboxItem::List {
                                query: id,
                                v: Some(match (read_only, &filter) {
                                    (false, Some(_)) => 5,
                                    (true, Some(_)) => 4,
                                    (true, None) => 2,
                                    (false, None) => 3,
                                }),
                                read_only,
                                origin,
                                filter,
                            }));
                        }
                    }
                    _ => {}
                }
            }
        }
        if query.control == Some(true) {
            return Ok(None);
        }
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        loop {
            let Some(msg) = storage::get_next_peer_mailbox_message(&db, &peer.name)
                .map_err(|e| AppError::Internal(e.to_string()))?
            else {
                return Ok(None);
            };
            let wire: Value = serde_json::from_str(&msg.envelope)
                .map_err(|e| AppError::Internal(format!("stored mailbox envelope: {e}")))?;
            let refs: Vec<AttachmentRef> = wire
                .get("attachments")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| AppError::Internal(format!("stored attachment refs: {e}")))?
                .unwrap_or_default();
            let in_reply_to = wire
                .get("in_reply_to")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    storage::get_reply_by_pushed_id(&db, &msg.id)
                        .ok()
                        .flatten()
                        .map(|r| r.message_id)
                });
            let wire_v = wire
                .get("v")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let expires_at = wire
                .get("to")
                .and_then(|to| to.get("expires_at"))
                .and_then(Value::as_i64);
            let service_only = wire_v == Some(SERVICE_ONLY_WIRE_VERSION);
            let is_strict = service_only || expires_at.is_some();
            let expired =
                is_strict && expires_at.is_some_and(|exp| exp <= storage::now_epoch_secs());
            let selection: Option<LabelSelection> = wire
                .get("to")
                .and_then(|t| t.get("selection"))
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| AppError::Internal("invalid label selection".into()))?;
            let unsupported = (is_strict && query.strict_service != Some(1))
                || (selection.is_some() && query.label_selection != Some(1));
            if expired || unsupported {
                storage::delete_peer_mailbox_message(&db, &peer.name, &msg.id)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let outcome = if expired { "expired" } else { "denied" };
                let _ = storage::record_message_recipient(&db, &msg.id, &msg.target_ref, outcome);
                let _ = storage::update_message_outcome(&db, &msg.id, outcome);
                let (code, detail) = if expired {
                    (
                        "expired",
                        format!(
                            "service delivery deadline expired before delivery to {}",
                            msg.target_ref
                        ),
                    )
                } else if selection.is_some() {
                    (
                        "denied",
                        "leaf cannot verify the selected registration".into(),
                    )
                } else {
                    (
                        "strict_service_unsupported",
                        format!(
                            "leaf '{}' does not support strict service delivery",
                            peer.name
                        ),
                    )
                };
                let fs = fed_state.clone();
                let peer_name = peer.name.clone();
                tokio::spawn(async move {
                    notify_mailbox_rejection(
                        &fs,
                        &peer_name,
                        &msg.id,
                        &msg.target_ref,
                        &msg.origin,
                        code,
                        &detail,
                    )
                    .await;
                });
                continue;
            }
            let selector = if selection.is_some() {
                wire.get("to")
                    .and_then(|t| t.get("ref"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| AppError::Internal("missing label selector".into()))?
                    .to_string()
            } else {
                msg.target_ref
            };
            return Ok(Some(FedInboxItem::Message(FedInboxMessage {
                selection,
                id: msg.id,
                origin: msg.origin,
                body: msg.body,
                attachments: refs,
                to: Some(selector),
                in_reply_to,
                v: service_only.then_some(SERVICE_ONLY_WIRE_VERSION),
                expires_at,
            })));
        }
    };

    crate::observe_relay::before_dispatch(&fed_state).await;
    if let Some(item) = next_item()? {
        return Ok((StatusCode::OK, Json(Some(item))).into_response());
    }

    if wait_secs == 0 {
        return Ok((StatusCode::OK, Json(None::<FedInboxItem>)).into_response());
    }

    let mut receiver = rx.unwrap();
    if query.control.is_some() {
        let answer = tokio::time::timeout(Duration::from_secs(wait_secs), async {
            loop {
                match receiver.recv().await {
                    Ok(target) if target == peer.name => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return Ok::<_, AppError>(None),
                    _ => continue,
                }
                crate::observe_relay::before_dispatch(&fed_state).await;
                if let Some(item) = next_item()? {
                    return Ok(Some(item));
                }
            }
        })
        .await
        .unwrap_or(Ok(None))?;
        return Ok((StatusCode::OK, Json(answer)).into_response());
    }

    let peer_name_clone = peer.name.clone();
    let _ = tokio::time::timeout(Duration::from_secs(wait_secs), async {
        loop {
            match receiver.recv().await {
                Ok(notif_target) if notif_target == peer_name_clone => break,
                Err(broadcast::error::RecvError::Lagged(_)) => break,
                Err(_) => break,
                _ => {}
            }
        }
    })
    .await;

    Ok((StatusCode::OK, Json(next_item()?)).into_response())
}

async fn fed_ack_inbox_handler(
    State(fed_state): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, AppError> {
    let peer_cfg = fed_state
        .current_peers()
        .get_authenticated_peer_config(&peer)?;

    if !peer_cfg.leaf {
        return Err(AppError::OpDenied("peer is not a leaf".to_string()));
    }

    let deleted = {
        let db = fed_state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        storage::delete_peer_mailbox_message(&db, &peer.name, &id)
            .map_err(|e| AppError::Internal(e.to_string()))?
    };

    if !deleted {
        return Err(AppError::NotFound(format!(
            "message '{id}' not found in mailbox for peer '{}'",
            peer.name
        )));
    }

    Ok((StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response())
}

pub fn queue_leaf_mailbox_message(
    fed_state: &FedState,
    peer_name: &str,
    target_ref: &str,
    envelope: &FedEnvelope,
    from_name: &str,
) -> Result<DeliveryResponse, AppError> {
    queue_leaf_mailbox_message_inner(fed_state, peer_name, target_ref, envelope, from_name, None)
}

pub fn queue_leaf_mailbox_reply(
    fed_state: &FedState,
    peer_name: &str,
    target_ref: &str,
    envelope: &FedEnvelope,
    from_name: &str,
    in_reply_to: &str,
) -> Result<DeliveryResponse, AppError> {
    queue_leaf_mailbox_message_inner(
        fed_state,
        peer_name,
        target_ref,
        envelope,
        from_name,
        Some(in_reply_to),
    )
}

fn queue_leaf_mailbox_message_inner(
    fed_state: &FedState,
    peer_name: &str,
    target_ref: &str,
    envelope: &FedEnvelope,
    from_name: &str,
    in_reply_to: Option<&str>,
) -> Result<DeliveryResponse, AppError> {
    let db = fed_state
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    queue_leaf_mailbox_message_in(
        fed_state,
        &db,
        peer_name,
        target_ref,
        envelope,
        from_name,
        in_reply_to,
    )
}

pub(crate) fn queue_leaf_mailbox_reply_in(
    fed_state: &FedState,
    db: &rusqlite::Connection,
    peer_name: &str,
    target_ref: &str,
    envelope: &FedEnvelope,
    from_name: &str,
    in_reply_to: &str,
) -> Result<DeliveryResponse, AppError> {
    queue_leaf_mailbox_message_in(
        fed_state,
        db,
        peer_name,
        target_ref,
        envelope,
        from_name,
        Some(in_reply_to),
    )
}

fn queue_leaf_mailbox_message_in(
    fed_state: &FedState,
    db: &rusqlite::Connection,
    peer_name: &str,
    target_ref: &str,
    envelope: &FedEnvelope,
    from_name: &str,
    in_reply_to: Option<&str>,
) -> Result<DeliveryResponse, AppError> {
    // Custody and reply matching use the selected identity, never its mutable label.
    let target_ref = envelope
        .to
        .selection
        .as_ref()
        .map_or(target_ref, |s| s.id.as_str());
    let service_only = envelope.v == SERVICE_ONLY_WIRE_VERSION;
    if service_only {
        crate::surface::validate_service_expiry(envelope.to.expires_at)?;
        if fed_state.list_queries.leaf_strict_service(peer_name) == Some(false) {
            return Err(AppError::OpDenied(
                "service-only delivery is unavailable to an older leaf without strict_service support"
                    .into(),
            ));
        }
    } else if envelope.to.expires_at.is_some() {
        return Err(AppError::BadRequest(
            "a delivery deadline requires a service-only send".into(),
        ));
    }
    let current_peers = fed_state.current_peers();
    let peer_cfg = current_peers
        .get_peer_config(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;

    if let Some(ref allowed_targets) = peer_cfg.targets {
        if !target_ref_could_match(target_ref, allowed_targets) {
            return Err(AppError::OpDenied(
                "target not allowed for peer".to_string(),
            ));
        }
    }

    // The sender's node: this one, or the origin a forwarded envelope names (attested by
    // the forwarder, which is this node).
    let origin = match envelope.forwarded {
        Some(_) => envelope.origin.clone(),
        None => storage::Origin {
            node: fed_state.node_name.clone(),
            ..envelope.origin.clone()
        },
    };

    let envelope_json = match in_reply_to {
        Some(irt) => {
            let mut val =
                serde_json::to_value(envelope).map_err(|e| AppError::Internal(e.to_string()))?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "in_reply_to".to_string(),
                    serde_json::Value::String(irt.to_string()),
                );
            }
            serde_json::to_string(&val).map_err(|e| AppError::Internal(e.to_string()))?
        }
        None => serde_json::to_string(envelope).map_err(|e| AppError::Internal(e.to_string()))?,
    };

    let mailbox_msg = storage::PeerMailboxMessage {
        id: envelope.id.clone(),
        peer: peer_name.to_string(),
        target_ref: target_ref.to_string(),
        created_at: envelope.created_at,
        from_name: from_name.to_string(),
        bytes: envelope.body.len(),
        body: envelope.body.clone(),
        envelope: envelope_json,
        origin,
    };

    let limits = storage::peer_mailbox_limits_for_db(&fed_state.db);
    let admitted = !current_peers.contains_concrete_name(peer_name);
    let global = storage::admitted_mailbox_limits_for_db(&fed_state.db);
    if storage::insert_peer_mailbox_with_admission_budget(
        db,
        &mailbox_msg,
        limits,
        admitted,
        global,
    )
    .map_err(|e| AppError::Internal(e.to_string()))?
        == storage::PeerMailboxInsert::Full
    {
        return Err(AppError::PeerMailboxFull(format!(
            "mailbox for '{peer_name}' reached its configured row or byte limit"
        )));
    }

    db.execute(
        "UPDATE attachments SET downstream=?2 WHERE item_id=?1",
        rusqlite::params![envelope.id, peer_name],
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let _ = storage::insert_outbound(
        db,
        &envelope.id,
        peer_name,
        target_ref,
        "queued",
        envelope.created_at,
    );
    if envelope.to.selection.is_some() {
        storage::update_outbound_target(db, &envelope.id, target_ref).map_err(mail::internal)?;
        storage::mark_outbound_resolved(db, &envelope.id).map_err(mail::internal)?;
    }
    // Marked whether this insert or a forwarder's earlier one wrote the record: only a
    // mailbox send takes its client's typed rejection (`replier_is_recipient`).
    if let Err(e) = storage::mark_outbound_via_mailbox(db, &envelope.id) {
        tracing::warn!(message_id = %envelope.id, "mailbox send not marked; its client's rejection reply will be refused: {e}");
    }

    // Notify any waiting long-pollers
    let _ = fed_state.notify_tx.send(peer_name.to_string());

    Ok(DeliveryResponse {
        session_id: target_ref.to_string(),
        from_name: from_name.to_string(),
        bytes: envelope.body.len(),
        message_id: envelope.id.clone(),
        outcome: Some("queued".to_string()),
    })
}

async fn resolve_target_session_fed(
    fed_state: &FedState,
    ref_str: &str,
) -> Result<crate::http::ResolvedTarget, AppError> {
    crate::http::resolve_target(
        &fed_state.sessions_dirs,
        &fed_state.agy_config,
        &fed_state.agy_store,
        &fed_state.pi_store,
        &fed_state.svc_store,
        &fed_state.db,
        &fed_state.node_name,
        ref_str,
        fed_state.reply_ttl,
    )
    .await
}

// -----------------------------------------------------------------------------
// Outbound Federated Client
// -----------------------------------------------------------------------------

#[derive(Clone)]
pub(crate) struct CurrentLeaf {
    #[cfg(any(test, feature = "test-hooks"))]
    controls: Option<Arc<crate::observe_relay::test_hooks::Controls>>,
    leaf: LeafAuthority,
    initial: Arc<PeersMap>,
    dynamic: Arc<std::sync::RwLock<Option<DynamicTls>>>,
}

impl CurrentLeaf {
    pub(crate) fn outbound(
        fs: &FedState,
        mode: AdmissionMode,
        tls: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    ) -> Result<Self, AppError> {
        let cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| AppError::PeerRejected("missing server leaf".into()))?;
        let leaf = LeafAuthority::from_certificate(cert, mode)?;
        let current = Self {
            #[cfg(any(test, feature = "test-hooks"))]
            controls: crate::observe_relay::test_hooks::controls_for_borrowed(fs),
            leaf,
            initial: fs.current_peers(),
            dynamic: fs.dynamic_tls.clone(),
        };
        current.check()?;
        Ok(current)
    }

    pub(crate) fn check(&self) -> Result<(), AppError> {
        let dynamic = self
            .dynamic
            .read()
            .unwrap_or_else(|error| error.into_inner());
        self.leaf
            .check(dynamic.as_ref().map_or(&self.initial, |tls| &tls.peers))
    }

    pub(crate) fn sender<B>(
        &self,
        sender: hyper::client::conn::http1::SendRequest<B>,
    ) -> CheckedSender<B> {
        CheckedSender {
            sender,
            authority: self.clone(),
        }
    }
}

pub(crate) struct CheckedSender<B> {
    sender: hyper::client::conn::http1::SendRequest<B>,
    authority: CurrentLeaf,
}

impl<B> CheckedSender<B>
where
    B: hyper::body::Body + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    pub(crate) async fn send_request(
        &mut self,
        request: hyper::Request<B>,
    ) -> Result<hyper::Response<CheckedBody>, AppError> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(controls) = &self.authority.controls {
            controls.before_outbound_send.pause().await;
        }
        self.authority.check()?;
        let response = self
            .sender
            .send_request(request)
            .await
            .map_err(|error| AppError::PeerUnreachable(error.to_string()))?;
        self.authority.check()?;
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(controls) = &self.authority.controls {
            controls.after_outbound_headers.pause().await;
        }
        Ok(response.map(|body| CheckedBody {
            body,
            authority: self.authority.clone(),
        }))
    }
}

pub(crate) struct CheckedBody {
    body: hyper::body::Incoming,
    authority: CurrentLeaf,
}

impl hyper::body::Body for CheckedBody {
    type Data = bytes::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::task::Poll;
        let frame = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        if frame.is_ready() {
            if let Err(error) = self.authority.check() {
                return Poll::Ready(Some(Err(std::io::Error::other(error.to_string()))));
            }
        }
        frame.map(|frame| {
            frame.map(|result| result.map_err(|error| std::io::Error::other(error.to_string())))
        })
    }
}

pub fn make_tls_connector(
    cert_der: &[u8],
    key_der: &[u8],
    expected_pin: &str,
) -> Result<tokio_rustls::TlsConnector, AppError> {
    let verifier = Arc::new(PinnedServerCertVerifier::new(expected_pin));
    let client_cert = vec![CertificateDer::from(cert_der.to_vec())];
    let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        key_der.to_vec(),
    ));

    let mut client_config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| AppError::Internal(format!("TLS config error: {e}")))?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_client_auth_cert(client_cert, key)
    .map_err(|e| AppError::Internal(format!("Client cert error: {e}")))?;
    client_config.enable_sni = false;

    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_config)))
}

#[derive(Clone)]
pub struct FederationConnector {
    connector: tokio_rustls::TlsConnector,
    mode: AdmissionMode,
}

impl std::ops::Deref for FederationConnector {
    type Target = tokio_rustls::TlsConnector;
    fn deref(&self) -> &Self::Target {
        &self.connector
    }
}

impl FederationConnector {
    pub(crate) fn admission_mode(&self) -> AdmissionMode {
        self.mode
    }
}

pub fn make_tls_connector_for_peer(
    fed_state: &FedState,
    peer: &PeerConfig,
) -> Result<FederationConnector, AppError> {
    if crate::fed_identity::is_reset_stopped(&fed_state.db) {
        return Err(AppError::PeerUnreachable(
            "federation stopped after identity reset; restart required".into(),
        ));
    }
    let (chain, key, peers) = fed_state.dial_credentials();
    make_tls_connector_for_policy(chain, key, peer, peers)
}

pub(crate) fn make_tls_connector_for_policy(
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    peer: &PeerConfig,
    peers: Arc<PeersMap>,
) -> Result<FederationConnector, AppError> {
    let selected = peers
        .get_peer_config(&peer.name)
        .ok_or_else(|| AppError::UnknownPeer(peer.name.clone()))?;
    // Only a configured pin is pin-mode; a learned hub key retains CA provenance.
    let mode = if peers
        .get(&peer.name)
        .is_some_and(|entry| entry.pin.is_some())
    {
        AdmissionMode::Pin
    } else {
        AdmissionMode::Ca
    };
    Ok(FederationConnector {
        connector: make_tls_connector_with_credentials(chain, key, &selected, peers)?,
        mode,
    })
}

pub fn make_tls_connector_with_credentials(
    client_cert: Vec<CertificateDer<'static>>,
    key_der: Vec<u8>,
    peer: &PeerConfig,
    peers: Arc<PeersMap>,
) -> Result<tokio_rustls::TlsConnector, AppError> {
    let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key_der));

    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
        if let Some(ref pin) = peer.pin {
            Arc::new(PinnedServerCertVerifier::new(pin).refusing_ca(&peer.name, peers.clone()))
        } else if let Some(anchors) = peers
            .get_ca_anchors(&peer.name)
            .map(|anchors| anchors.to_vec())
        {
            let identities = peer.identities.clone().unwrap_or_default();
            Arc::new(
                CaServerCertVerifier::new(anchors, identities)
                    .with_deny(peers.deny.clone())
                    .refusing_pinned(&peer.name, peers.pinned_entries()),
            )
        } else {
            return Err(AppError::Internal(format!(
                "peer '{}' has neither pin nor valid CA bundle",
                peer.name
            )));
        };

    let mut client_config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| AppError::Internal(format!("TLS config error: {e}")))?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_client_auth_cert(client_cert, key)
    .map_err(|e| AppError::Internal(format!("Client cert error: {e}")))?;
    client_config.enable_sni = false;

    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_config)))
}

pub fn make_tls_acceptor(
    cert_chain: &[CertificateDer<'static>],
    key_der: &[u8],
    peers: Arc<PeersMap>,
) -> Result<tokio_rustls::TlsAcceptor, AppError> {
    let verifier = Arc::new(CombinedClientCertVerifier::new(peers));
    let server_cert = cert_chain.to_vec();
    let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        key_der.to_vec(),
    ));

    let server_config = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| AppError::Internal(format!("TLS server config error: {e}")))?
    .with_client_cert_verifier(verifier)
    .with_single_cert(server_cert, key)
    .map_err(|e| AppError::Internal(format!("Server cert error: {e}")))?;

    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(server_config)))
}

pub(crate) fn map_tls_connect_error(peer_name: &str, e: std::io::Error) -> AppError {
    if let Some(rustls_err) = e
        .get_ref()
        .and_then(|err| err.downcast_ref::<rustls::Error>())
    {
        if matches!(
            rustls_err,
            rustls::Error::InvalidCertificate(_) | rustls::Error::General(_)
        ) {
            return AppError::PeerRejected(format!(
                "TLS identity verification failed for {peer_name}: {rustls_err}"
            ));
        }
    }
    let s = e.to_string();
    if s.contains("invalid peer certificate")
        || s.contains("UnknownIssuer")
        || s.contains("InvalidCertificate")
        || s.contains("ApplicationVerificationFailure")
    {
        return AppError::PeerRejected(format!(
            "TLS identity verification failed for {peer_name}: {s}"
        ));
    }
    AppError::PeerUnreachable(format!("TLS handshake failed with {peer_name}: {e}"))
}

const OUTBOUND_DIAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

fn outbound_dial_failures(
) -> &'static Mutex<std::collections::HashMap<(String, String), std::time::Instant>> {
    static FAILURES: std::sync::OnceLock<
        Mutex<std::collections::HashMap<(String, String), std::time::Instant>>,
    > = std::sync::OnceLock::new();
    FAILURES.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

impl FedState {
    /// Logs the first outbound federation dial failure per peer immediately, then rate-limits
    /// repeated failures to once per 60 s until a dial succeeds.
    pub(crate) fn log_outbound_dial_failure(&self, peer_name: &str, error: &AppError) {
        let now = std::time::Instant::now();
        let mut map = outbound_dial_failures().lock().unwrap();
        let key = (self.node_name.clone(), peer_name.to_string());
        let should_log = map
            .get(&key)
            .is_none_or(|last| now.duration_since(*last) >= OUTBOUND_DIAL_LOG_INTERVAL);
        if should_log {
            map.insert(key, now);
            tracing::warn!(peer = %peer_name, error = %error, "Outbound federation dial failed");
        }
    }

    pub(crate) fn clear_outbound_dial_failure(&self, peer_name: &str) {
        let mut map = outbound_dial_failures().lock().unwrap();
        map.remove(&(self.node_name.clone(), peer_name.to_string()));
    }
}

pub async fn send_federated_message(
    fed_state: &FedState,
    peer_name: &str,
    envelope: &FedEnvelope,
) -> Result<DeliveryResponse, AppError> {
    send_federated_message_with(fed_state, peer_name, envelope, false).await
}

/// Connect-phase timeout for one federated send connection attempt (TCP + TLS + HTTP/1 handshake).
pub const FED_SEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Request/response-phase timeout once the federated HTTP/1 connection is established.
pub const FED_SEND_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// `send_federated_message`, marked live-only when `live_only` (gate v0 C9).
pub async fn send_federated_message_with(
    fed_state: &FedState,
    peer_name: &str,
    envelope: &FedEnvelope,
    live_only: bool,
) -> Result<DeliveryResponse, AppError> {
    send_federated_message_with_mark(fed_state, peer_name, envelope, live_only, None).await
}

pub(crate) async fn send_federated_message_with_mark(
    fed_state: &FedState,
    peer_name: &str,
    envelope: &FedEnvelope,
    live_only: bool,
    mark: Option<&crate::owner_attested_send::Mark>,
) -> Result<DeliveryResponse, AppError> {
    let current_peers = fed_state.current_peers();
    let peer = current_peers
        .get_peer_config(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let peer = &peer;
    let peer_name = peer.name.as_str();

    if peer.leaf {
        let from_name = envelope.origin.render(&fed_state.node_name);
        return queue_leaf_mailbox_message(
            fed_state,
            peer_name,
            &envelope.to.r#ref,
            envelope,
            &from_name,
        );
    }

    attachment_egress(fed_state, &envelope.id, &envelope.attachments, peer_name)?;

    let mut sender = None;
    for attempt in 0..2 {
        let connect_fut = async move {
            let crate::discovery::dial::PreparedDirect {
                stream: tls_stream,
                authority,
            } = crate::discovery::dial::resolve_messaging_dial(fed_state, peer)
                .await?
                .into_direct()?;
            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let (sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| AppError::PeerUnreachable(format!("HTTP handshake failed: {e}")))?;
            let sender = authority.sender(sender);

            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!("HTTP connection closed: {e}");
                }
            });
            Ok::<_, AppError>(sender)
        };

        match tokio::time::timeout(FED_SEND_CONNECT_TIMEOUT, connect_fut).await {
            Ok(Ok(s)) => {
                sender = Some(s);
                break;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) if attempt == 0 => {
                tracing::warn!(
                    target: "xmsg",
                    peer = %peer_name,
                    address = %peer.address,
                    "federated send connect timed out after 5s; retrying once with a fresh connection"
                );
                continue;
            }
            Err(_) => {
                return Err(AppError::PeerUnreachable(
                    "Outbound call timed out after 5s".to_string(),
                ));
            }
        }
    }
    let sender = sender.expect("connect loop either assigned sender or returned Err");
    send_federated_message_request(
        fed_state, peer_name, envelope, live_only, sender, None, mark,
    )
    .await
}

pub(crate) async fn send_federated_message_prepared_with(
    fed_state: &FedState,
    peer_name: &str,
    envelope: &FedEnvelope,
    live_only: bool,
    dial: crate::discovery::dial::Dial,
    mark: Option<&crate::owner_attested_send::Mark>,
) -> Result<DeliveryResponse, AppError> {
    let policy = dial.current_policy(fed_state)?;
    let peer = policy
        .get(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let peer_name = peer.name.as_str();
    attachment_egress(fed_state, &envelope.id, &envelope.attachments, peer_name)?;
    let crate::discovery::dial::PreparedDirect {
        stream: tls,
        authority,
    } = dial.into_direct()?;
    let (sender, connection) = tokio::time::timeout(
        FED_SEND_CONNECT_TIMEOUT,
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)),
    )
    .await
    .map_err(|_| AppError::PeerUnreachable("Outbound call timed out after 5s".into()))?
    .map_err(|error| AppError::PeerUnreachable(format!("HTTP handshake failed: {error}")))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            debug!("HTTP connection closed: {error}");
        }
    });
    send_federated_message_request(
        fed_state,
        peer_name,
        envelope,
        live_only,
        authority.sender(sender),
        Some(policy.clone()),
        mark,
    )
    .await
}

async fn send_federated_message_request(
    fed_state: &FedState,
    peer_name: &str,
    envelope: &FedEnvelope,
    live_only: bool,
    mut sender: CheckedSender<http_body_util::Full<bytes::Bytes>>,
    expected_policy: Option<Arc<PeersMap>>,
    mark: Option<&crate::owner_attested_send::Mark>,
) -> Result<DeliveryResponse, AppError> {
    let req_fut = async move {
        let peers = fed_state.current_peers();
        let mark = mark.filter(|_| {
            peers
                .owner_attested_send
                .send_to
                .iter()
                .any(|entry| entry == peers.canonical_name(peer_name).unwrap_or(peer_name))
        });
        let (path, body_bytes) = match mark {
            Some(attestation) => (
                crate::owner_attested_send::ROUTE,
                serde_json::to_vec(&crate::owner_attested_send::Outbound {
                    message: envelope,
                    attestation,
                }),
            ),
            None => ("/fed/v2/messages", serde_json::to_vec(envelope)),
        };
        let body_bytes = body_bytes.map_err(|e| AppError::Internal(e.to_string()))?;
        let mut req = hyper::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("host", peer_name);
        if live_only {
            req = req.header(LIVE_ONLY_HEADER, "1");
        }
        let req = req
            .body(http_body_util::Full::new(bytes::Bytes::from(body_bytes)))
            .map_err(|e| AppError::Internal(e.to_string()))?;

        if expected_policy
            .as_ref()
            .is_some_and(|policy| !Arc::ptr_eq(&fed_state.current_peers(), policy))
        {
            return Err(AppError::PeerRejected("discovery policy changed".into()));
        }
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?;

        let status = resp.status();
        let max_limit = fed_state.max_body + 4096 + 8 * 330;
        let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
        use http_body_util::BodyExt;
        let body_bytes = limited
            .collect()
            .await
            .map_err(|e| map_fed_body_read_error(e, max_limit, false))?
            .to_bytes();

        if status.is_success() {
            let delivery_resp: DeliveryResponse = serde_json::from_slice(&body_bytes)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            Ok(delivery_resp)
        } else {
            let selector = (envelope.v == WIRE_VERSION).then(|| {
                split_peer_ref(&envelope.to.r#ref).unwrap_or((
                    &envelope.to.r#ref,
                    peers.canonical_name(peer_name).unwrap_or(peer_name),
                ))
            });
            let err = message_error(status, &body_bytes, selector)?;
            Err(decode_federated_send_error(status, err, max_limit))
        }
    };

    match tokio::time::timeout(FED_SEND_REQUEST_TIMEOUT, req_fut).await {
        Ok(res) => res,
        Err(_) => Err(AppError::PeerUnreachable(
            "Outbound call timed out after 5s".to_string(),
        )),
    }
}

fn map_fed_body_read_error(
    err: Box<dyn std::error::Error + Send + Sync>,
    max_limit: usize,
    allow_payload_too_large: bool,
) -> AppError {
    if allow_payload_too_large
        && err
            .downcast_ref::<http_body_util::LengthLimitError>()
            .is_some()
    {
        AppError::PayloadTooLarge {
            size: max_limit + 1,
            limit: max_limit,
        }
    } else {
        AppError::PeerUnreachable(format!("Failed reading peer response body: {err}"))
    }
}

fn decode_federated_send_error(
    status: StatusCode,
    err: WireErrorResponse,
    max_limit: usize,
) -> AppError {
    match status {
        _ if err.error == "peer_mailbox_full" => AppError::PeerMailboxFull(err.detail),
        _ if err.error == "not_live" => AppError::NotLive(err.detail),
        StatusCode::NOT_FOUND if err.error == "no_listener" => {
            AppError::NoListenerDetail(err.detail)
        }
        StatusCode::NOT_FOUND => AppError::NotFoundDetail(err.detail),
        StatusCode::CONFLICT if err.error == "acceptance_gap" => AppError::AcceptanceGap,
        StatusCode::CONFLICT if err.error == "conflict" => AppError::Conflict(err.detail),
        StatusCode::CONFLICT => AppError::Ambiguous(err.detail),
        StatusCode::GONE => AppError::Gone {
            session_id: err.detail,
            pid: 0,
        },
        StatusCode::FORBIDDEN => AppError::OpDenied(err.detail),
        StatusCode::BAD_REQUEST => AppError::BadRequest(err.detail),
        StatusCode::TOO_MANY_REQUESTS => AppError::RateLimited(err.detail),
        StatusCode::PAYLOAD_TOO_LARGE => AppError::PayloadTooLarge {
            size: 0,
            limit: max_limit,
        },
        StatusCode::GATEWAY_TIMEOUT => AppError::PeerUnreachable(err.detail),
        _ => AppError::ServiceUnavailable(err.detail),
    }
}

pub async fn send_federated_reply(
    fed_state: &FedState,
    peer_name: &str,
    reply: &FedReplyEnvelope,
) -> Result<Value, AppError> {
    fed_state
        .outbound_replies_pushed
        .fetch_add(1, Ordering::SeqCst);

    let current_peers = fed_state.current_peers();
    let peer = current_peers
        .get(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let peer_name = peer.name.as_str();

    attachment_egress(fed_state, &reply.id, &reply.attachments, peer_name)?;

    let reply_fut = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls_stream,
            authority,
        } = crate::discovery::dial::resolve_messaging_dial(fed_state, peer)
            .await?
            .into_direct()?;
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("HTTP handshake failed: {e}")))?;
        let mut sender = authority.sender(sender);

        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("HTTP connection closed: {e}");
            }
        });

        let body_bytes =
            serde_json::to_vec(reply).map_err(|e| AppError::Internal(e.to_string()))?;
        let req = hyper::Request::builder()
            .method("POST")
            .uri("/fed/v2/replies")
            .header("content-type", "application/json")
            .header("host", peer_name)
            .body(http_body_util::Full::new(bytes::Bytes::from(body_bytes)))
            .map_err(|e| AppError::Internal(e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?;

        let status = resp.status();
        let max_limit = fed_state.max_body + 4096 + 8 * 330;
        let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
        use http_body_util::BodyExt;
        let body_bytes = limited
            .collect()
            .await
            .map_err(|e| map_fed_body_read_error(e, max_limit, false))?
            .to_bytes();

        if status.is_success() {
            let val: Value = serde_json::from_slice(&body_bytes)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            Ok(val)
        } else {
            let err = message_error(status, &body_bytes, None)?;
            match status {
                _ if err.error == "peer_mailbox_full" => Err(AppError::PeerMailboxFull(err.detail)),
                StatusCode::NOT_FOUND => Err(AppError::NotFoundDetail(err.detail)),
                StatusCode::CONFLICT => Err(AppError::Ambiguous(err.detail)),
                StatusCode::GONE => Err(AppError::Gone {
                    session_id: err.detail,
                    pid: 0,
                }),
                StatusCode::FORBIDDEN => Err(AppError::OpDenied(err.detail)),
                StatusCode::BAD_REQUEST => Err(AppError::BadRequest(err.detail)),
                StatusCode::TOO_MANY_REQUESTS => Err(AppError::RateLimited(err.detail)),
                StatusCode::PAYLOAD_TOO_LARGE => Err(AppError::PayloadTooLarge {
                    size: 0,
                    limit: max_limit,
                }),
                StatusCode::GATEWAY_TIMEOUT => Err(AppError::PeerUnreachable(err.detail)),
                _ => Err(AppError::ServiceUnavailable(err.detail)),
            }
        }
    };

    match tokio::time::timeout(Duration::from_secs(5), reply_fut).await {
        Ok(res) => res,
        Err(_) => Err(AppError::PeerUnreachable(
            "Outbound call timed out after 5s".to_string(),
        )),
    }
}

pub async fn poll_federated_replies(
    fed_state: &FedState,
    peer_name: &str,
    message_id: &str,
    after_seq: i64,
    wait_secs: u64,
) -> Result<Vec<storage::ReplyRecord>, AppError> {
    let (mut reset_rx, stopped) =
        crate::fed_identity::subscribe_and_check_reset(&fed_state.db, || {});
    if stopped {
        return Err(AppError::PeerUnreachable(
            "federation stopped after identity reset; restart required".into(),
        ));
    }
    let peers_snapshot = fed_state.current_peers();
    let peer = peers_snapshot
        .get_peer_config(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let peer_name = peer.name.as_str();

    let poll_fut = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls_stream,
            authority,
        } = crate::discovery::dial::resolve_messaging_dial(fed_state, &peer)
            .await?
            .into_direct()?;
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("HTTP handshake failed: {e}")))?;
        let mut sender = authority.sender(sender);

        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("HTTP connection closed: {e}");
            }
        });

        let uri =
            format!("/fed/v2/messages/{message_id}/replies?after={after_seq}&wait={wait_secs}");
        let req = hyper::Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", peer_name)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| AppError::Internal(e.to_string()))?;

        let resp = if let Some(ref mut rx) = reset_rx {
            tokio::select! {
                res = sender.send_request(req) => res.map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?,
                _ = rx.changed() => return Err(AppError::PeerUnreachable("federation stopped after identity reset; restart required".into())),
            }
        } else {
            sender
                .send_request(req)
                .await
                .map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?
        };

        let status = resp.status();
        let max_limit = fed_state.max_body + 4096 + 8 * 330;
        let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
        use http_body_util::BodyExt;
        let body_bytes = limited
            .collect()
            .await
            .map_err(|e| map_fed_body_read_error(e, max_limit, true))?
            .to_bytes();

        if status.is_success() {
            let replies: Vec<storage::ReplyRecord> = serde_json::from_slice(&body_bytes)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            {
                let db = fed_state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let tx = crate::observe_effects::transaction(&fed_state.db, &db)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                for reply in &replies {
                    attachments::normalize_refs(
                        &reply.attachments,
                        fed_state.max_attachment_bytes,
                    )?;
                    if let Some(id) = reply.pushed_message_id.as_deref() {
                        received_refs(
                            fed_state,
                            &tx,
                            id,
                            &reply.attachments,
                            peer_name,
                            "",
                            reply.created_at,
                        )?;
                    }
                }
                tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
            }
            Ok(replies)
        } else {
            let err_resp: Result<WireErrorResponse, _> = serde_json::from_slice(&body_bytes);
            if let Ok(err) = err_resp {
                match status {
                    StatusCode::NOT_FOUND => Err(AppError::NotFoundDetail(err.detail)),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                        Err(AppError::OpDenied(err.detail))
                    }
                    _ => Err(AppError::ServiceUnavailable(err.detail)),
                }
            } else if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                Err(AppError::OpDenied(format!(
                    "Remote returned status {status}"
                )))
            } else {
                Err(AppError::ServiceUnavailable(format!(
                    "Remote returned status {status}"
                )))
            }
        }
    };

    let timeout_duration = Duration::from_secs(wait_secs + 5);
    match tokio::time::timeout(timeout_duration, poll_fut).await {
        Ok(res) => res,
        Err(_) => Err(AppError::PeerUnreachable(
            "Outbound reply poll timed out".to_string(),
        )),
    }
}

pub async fn get_federated_inbox(
    fed_state: &FedState,
    peer_name: &str,
    wait_secs: u64,
) -> Result<Option<FedInboxItem>, AppError> {
    let current_peers = fed_state.current_peers();
    get_federated_inbox_with_peers(fed_state, &current_peers, peer_name, wait_secs).await
}

#[doc(hidden)]
pub async fn get_federated_inbox_without_strict_service(
    fed_state: &FedState,
    peer_name: &str,
    wait_secs: u64,
) -> Result<Option<FedInboxItem>, AppError> {
    let current_peers = fed_state.current_peers();
    Ok(get_federated_inbox_witnessed_with_strict(
        fed_state,
        &current_peers,
        peer_name,
        wait_secs,
        None,
        false,
        false,
    )
    .await?
    .0)
}

async fn get_federated_inbox_with_peers(
    fed_state: &FedState,
    current_peers: &PeersMap,
    peer_name: &str,
    wait_secs: u64,
) -> Result<Option<FedInboxItem>, AppError> {
    get_federated_inbox_mode(fed_state, current_peers, peer_name, wait_secs, None).await
}

pub(crate) async fn get_federated_messages(
    fed_state: &FedState,
    peer: &str,
    wait: u64,
    legacy: bool,
) -> Result<Option<FedInboxItem>, AppError> {
    let peers = fed_state.current_peers();
    get_federated_inbox_mode(
        fed_state,
        &peers,
        peer,
        wait,
        if legacy { None } else { Some(false) },
    )
    .await
}

async fn get_federated_inbox_mode(
    fed_state: &FedState,
    current_peers: &PeersMap,
    peer_name: &str,
    wait_secs: u64,
    control: Option<bool>,
) -> Result<Option<FedInboxItem>, AppError> {
    Ok(get_federated_inbox_witnessed(
        fed_state,
        current_peers,
        peer_name,
        wait_secs,
        control,
        false,
    )
    .await?
    .0)
}

pub(crate) async fn get_federated_inbox_witnessed(
    fed_state: &FedState,
    current_peers: &PeersMap,
    peer_name: &str,
    wait_secs: u64,
    control: Option<bool>,
    advertise: bool,
) -> Result<
    (
        Option<FedInboxItem>,
        Option<crate::observe_relay::PollWitness>,
    ),
    AppError,
> {
    get_federated_inbox_witnessed_with_strict(
        fed_state,
        current_peers,
        peer_name,
        wait_secs,
        control,
        advertise,
        true,
    )
    .await
}

async fn get_federated_inbox_witnessed_with_strict(
    fed_state: &FedState,
    current_peers: &PeersMap,
    peer_name: &str,
    wait_secs: u64,
    control: Option<bool>,
    advertise: bool,
    strict_service: bool,
) -> Result<
    (
        Option<FedInboxItem>,
        Option<crate::observe_relay::PollWitness>,
    ),
    AppError,
> {
    let peer = current_peers
        .get(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let peer_name = peer.name.as_str();

    let poll_fut = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls_stream,
            authority,
        } = crate::discovery::dial::resolve_messaging_dial(fed_state, peer)
            .await?
            .into_direct()?;
        let remote_ip = tls_stream
            .get_ref()
            .0
            .peer_addr()
            .map_err(|_| AppError::Unavailable("observation transport unavailable".into()))?
            .ip();

        let witness = if advertise {
            crate::observe_relay::PollWitness::new(
                remote_ip,
                tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|cert| cert.as_ref()),
                peer,
            )
            .ok()
        } else {
            None
        };
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("HTTP handshake failed: {e}")))?;
        let mut sender = authority.sender(sender);

        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("HTTP connection closed: {e}");
            }
        });

        let mode = control
            .map(|value| format!("&control={value}"))
            .unwrap_or_default();
        let capability = if advertise && control == Some(true) {
            "&observe_relay=1"
        } else {
            ""
        };
        let strict = if strict_service {
            "&strict_service=1&label_selection=1"
        } else {
            ""
        };
        let uri = format!("/fed/v2/inbox?wait={wait_secs}{mode}{capability}&routed_list=1{strict}");
        let req = hyper::Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", peer_name)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| AppError::Internal(e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?;

        let status = resp.status();
        let max_limit = if advertise {
            8192
        } else {
            fed_state.max_body + 4096 + 8 * 330
        };
        if resp.headers().get("content-length").is_some_and(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .is_none_or(|n| n > max_limit)
        }) {
            return Err(AppError::BadRequest("invalid control response".into()));
        }
        #[cfg(any(test, feature = "test-hooks"))]
        if advertise {
            if let Some(controls) =
                crate::observe_relay::test_hooks::controls_for_borrowed(fed_state)
            {
                controls
                    .control_read_attempts
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
        use http_body_util::BodyExt;
        let body_bytes = limited
            .collect()
            .await
            .map_err(|e| map_fed_body_read_error(e, max_limit, true))?
            .to_bytes();

        if status.is_success() {
            let msg: Option<FedInboxItem> = serde_json::from_slice(&body_bytes)
                .map_err(|e| AppError::Internal(format!("failed to parse inbox message: {e}")))?;
            #[cfg(any(test, feature = "test-hooks"))]
            if advertise {
                if let Some(controls) =
                    crate::observe_relay::test_hooks::controls_for_borrowed(fed_state)
                {
                    controls
                        .max_buffered_control
                        .fetch_max(body_bytes.len(), Ordering::Relaxed);
                }
            }
            if let Some(FedInboxItem::Observe { request }) = &msg {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct ObserveEnvelope {
                    kind: String,
                    request: crate::observe_relay::Control,
                }
                let closed: ObserveEnvelope = serde_json::from_slice(&body_bytes)
                    .map_err(|_| AppError::BadRequest("invalid observation control".into()))?;
                if closed.kind != "observe"
                    || closed.request != *request
                    || !advertise
                    || witness.is_none()
                    || body_bytes.len() > 8192
                    || !request.wire_valid()
                {
                    return Err(AppError::BadRequest("invalid observation control".into()));
                }
            }
            Ok((msg, witness))
        } else {
            if control == Some(true) && status == StatusCode::BAD_REQUEST {
                return Err(AppError::BadRequest("control inbox unsupported".into()));
            }
            let err_resp: Result<WireErrorResponse, _> = serde_json::from_slice(&body_bytes);
            if let Ok(err) = err_resp {
                match status {
                    StatusCode::NOT_FOUND => Err(AppError::NotFoundDetail(err.detail)),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                        Err(AppError::OpDenied(err.detail))
                    }
                    _ => Err(AppError::ServiceUnavailable(err.detail)),
                }
            } else if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                Err(AppError::OpDenied(format!(
                    "Remote returned status {status}"
                )))
            } else {
                Err(AppError::ServiceUnavailable(format!(
                    "Remote returned status {status}"
                )))
            }
        }
    };

    let timeout_duration = Duration::from_secs(wait_secs + 5);
    match tokio::time::timeout(timeout_duration, poll_fut).await {
        Ok(res) => res,
        Err(_) => Ok((None, None)),
    }
}

pub async fn notify_mailbox_rejection(
    fed_state: &FedState,
    peer_name: &str,
    msg_id: &str,
    target_ref: &str,
    origin: &storage::Origin,
    code: &str,
    detail: &str,
) {
    let replier = storage::Origin::service(target_ref, peer_name);
    let reply_text = serde_json::json!({ "error": code, "detail": detail }).to_string();
    let reply_id = ulid::Ulid::new().to_string();
    if origin.node == fed_state.node_name {
        if let Some(target_key) = origin.key() {
            if let Ok(target) = resolve_target_session_fed(fed_state, target_key).await {
                let badge = replier.render(fed_state.current_peers().display_name(peer_name));
                let _ = crate::surface::deliver_with_in_reply_to(
                    &fed_state.local(),
                    &target,
                    &badge,
                    &reply_id,
                    &reply_text,
                    replier,
                    Some(msg_id),
                )
                .await;
            }
        }
        return;
    }
    let reply_envelope = FedReplyEnvelope {
        attachments: vec![],
        v: WIRE_VERSION,
        id: reply_id,
        in_reply_to: msg_id.to_string(),
        replier,
        text: reply_text,
        created_at: storage::now_epoch_secs(),
    };
    let _ = send_federated_reply(fed_state, &origin.node, &reply_envelope).await;
}

pub async fn ack_federated_inbox(
    fed_state: &FedState,
    peer_name: &str,
    message_id: &str,
) -> Result<(), AppError> {
    let current_peers = fed_state.current_peers();
    let peer = current_peers
        .get(peer_name)
        .ok_or_else(|| AppError::UnknownPeer(peer_name.to_string()))?;
    let peer_name = peer.name.as_str();

    let ack_fut = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls_stream,
            authority,
        } = crate::discovery::dial::resolve_messaging_dial(fed_state, peer)
            .await?
            .into_direct()?;
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("HTTP handshake failed: {e}")))?;
        let mut sender = authority.sender(sender);

        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("HTTP connection closed: {e}");
            }
        });

        let uri = format!("/fed/v2/inbox/{message_id}/ack");
        let req = hyper::Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", peer_name)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| AppError::Internal(e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::PeerUnreachable(format!("Request failed: {e}")))?;

        let status = resp.status();
        let max_limit = 4096;
        let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
        use http_body_util::BodyExt;
        let body_bytes = limited
            .collect()
            .await
            .map_err(|e| map_fed_body_read_error(e, max_limit, false))?
            .to_bytes();

        if status.is_success() {
            Ok(())
        } else {
            let err_resp: Result<WireErrorResponse, _> = serde_json::from_slice(&body_bytes);
            if let Ok(err) = err_resp {
                match status {
                    StatusCode::NOT_FOUND => Err(AppError::NotFoundDetail(err.detail)),
                    StatusCode::FORBIDDEN => Err(AppError::OpDenied(err.detail)),
                    _ => Err(AppError::ServiceUnavailable(err.detail)),
                }
            } else {
                Err(AppError::ServiceUnavailable(format!(
                    "Remote returned status {status}"
                )))
            }
        }
    };

    let timeout_duration = Duration::from_secs(10);
    tokio::time::timeout(timeout_duration, ack_fut)
        .await
        .map_err(|_| AppError::PeerUnreachable("ack request timed out".to_string()))?
}

/// Test seam: waits while `$XMSG_TEST_HOLD_DIR/<point>` exists, to order concurrent paths.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) async fn test_hold(point: &str) {
    if let Some(dir) = std::env::var_os("XMSG_TEST_HOLD_DIR") {
        let hold = std::path::Path::new(&dir).join(point);
        while hold.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[cfg(not(any(test, feature = "test-hooks")))]
#[inline(always)]
pub(crate) async fn test_hold(_point: &str) {}

pub fn spawn_outbound_reply_poller(
    fed_state: Arc<FedState>,
    peer_name: String,
    message_id: String,
) {
    tokio::spawn(async move {
        let mut after_seq = 0i64;
        let mut backoff =
            crate::backoff::Backoff::new(Duration::from_millis(100), Duration::from_millis(2000));
        let wait_secs = 5u64;
        let max_iterations = 60;

        for _ in 0..max_iterations {
            match poll_federated_replies(&fed_state, &peer_name, &message_id, after_seq, wait_secs)
                .await
            {
                Ok(replies) => {
                    backoff.reset();
                    let mut should_stop = false;

                    for r in replies {
                        after_seq = after_seq.max(r.seq);

                        let orig_msg = {
                            if let Ok(db) = fed_state.db.lock() {
                                storage::get_message(&db, &message_id).unwrap_or(None)
                            } else {
                                None
                            }
                        };

                        if let Some(orig) = orig_msg {
                            if let (Some(ret_harness), Some(ret_session_id)) =
                                (&orig.return_harness, &orig.return_session_id)
                            {
                                let Some(reply_id) =
                                    r.pushed_message_id.clone().filter(|id| !id.is_empty())
                                else {
                                    tracing::warn!(
                                        message_id = %message_id,
                                        seq = r.seq,
                                        peer = %peer_name,
                                        "refusing pulled reply without authoritative pushed_message_id"
                                    );
                                    continue;
                                };
                                let node = fed_state
                                    .current_peers()
                                    .canonical_name(&peer_name)
                                    .unwrap_or(&peer_name)
                                    .to_string();
                                let replier_origin = match polled_replier_origin(&r, &node) {
                                    Ok(origin) => origin,
                                    Err(e) => {
                                        tracing::warn!(
                                            message_id = %message_id,
                                            seq = r.seq,
                                            peer = %peer_name,
                                            "refusing pulled reply with invalid replier origin: {e}"
                                        );
                                        continue;
                                    }
                                };
                                let replier_badge = replier_origin.render(
                                    fed_state.current_peers().display_name(&replier_origin.node),
                                );
                                let replier_ret_harness = if replier_origin.service.is_some() {
                                    "svc"
                                } else {
                                    "fed"
                                };
                                if let Ok(db) = fed_state.db.lock() {
                                    crate::observe_effects::autocommit_registered(
                                        &db,
                                        |observed_connection| {
                                            let _ = crate::surface::record_pushed_reply(
                                                observed_connection,
                                                &orig,
                                                &reply_id,
                                                &replier_badge,
                                                &r.text,
                                                (replier_ret_harness, &r.replier_session_id),
                                                Some(&peer_name),
                                            );
                                        },
                                    );
                                }
                                test_hold("reply-poller-recorded").await;
                                match deliver_federated_reply_presented(
                                    &fed_state,
                                    &peer_name,
                                    &message_id,
                                    &reply_id,
                                    &replier_badge,
                                    replier_origin,
                                    &r.text,
                                    ret_harness,
                                    ret_session_id,
                                    crate::surface::ReplyPresentation {
                                        sent_at: Some(r.created_at),
                                        via: None,
                                    },
                                )
                                .await
                                {
                                    Ok("pushed" | "queued_for_parked") => {}
                                    Ok("sender_gone") => {
                                        if let Ok(db) = fed_state.db.lock() {
                                            if matches!(
                                                storage::get_codex_handoff_state(&db, &reply_id),
                                                Ok(None)
                                            ) {
                                                let _ =
                                                    crate::observe_effects::autocommit_registered(
                                                        &db,
                                                        |observed_connection| {
                                                            crate::storage::delete_message(
                                                                observed_connection,
                                                                &reply_id,
                                                            )
                                                        },
                                                    );
                                            }
                                        }
                                        should_stop = true;
                                    }
                                    _ => {
                                        if let Ok(db) = fed_state.db.lock() {
                                            if matches!(
                                                storage::get_codex_handoff_state(&db, &reply_id),
                                                Ok(None)
                                            ) {
                                                let _ =
                                                    crate::observe_effects::autocommit_registered(
                                                        &db,
                                                        |observed_connection| {
                                                            crate::storage::delete_message(
                                                                observed_connection,
                                                                &reply_id,
                                                            )
                                                        },
                                                    );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if should_stop {
                        break;
                    }
                }
                Err(AppError::OpDenied(_) | AppError::Denied(_) | AppError::UnknownPeer(_)) => {
                    break
                }
                Err(e) => {
                    tracing::debug!(
                        "Outbound reply poller error for message {message_id} on {peer_name}: {e}"
                    );
                    tokio::time::sleep(backoff.delay()).await;
                }
            }
        }
    });
}

pub async fn run_outbound_peer_pull_loop(fed_state: Arc<FedState>, peer_name: String) {
    info!(peer = %peer_name, "starting outbound link pull loop");
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(100), Duration::from_millis(5000));
    let wait_secs = 30u64;
    let control_worker = spawn_control_worker(fed_state.clone(), peer_name.clone());

    'inbox: loop {
        // Relay permission must use the same peer identity that authenticates this pull.
        let pull_peers = fed_state.current_peers();
        if !pull_peers
            .get(&peer_name)
            .is_some_and(|p| p.polls_inbox(false))
        {
            info!(peer = %peer_name, "outbound peer removed or no longer outbound, exiting pull loop");
            break;
        }

        match get_federated_inbox_mode(
            &fed_state,
            &pull_peers,
            &peer_name,
            wait_secs,
            if control_worker.legacy() {
                None
            } else {
                Some(false)
            },
        )
        .await
        {
            Ok(Some(FedInboxItem::Observe { .. })) => {}
            Ok(Some(FedInboxItem::Attachment {
                query,
                item_id,
                index,
                offset,
                length,
            })) => {
                let fs = fed_state.clone();
                let peer = peer_name.clone();
                tokio::spawn(async move {
                    answer_attachment_query(&fs, &peer, &query, &item_id, index, offset, length)
                        .await;
                });
            }
            Ok(Some(FedInboxItem::List {
                query,
                v,
                read_only,
                origin,
                filter,
            })) => {
                backoff.reset();
                answer_list_query_mode(
                    &fed_state,
                    &peer_name,
                    &query,
                    v.unwrap_or(1),
                    read_only,
                    origin.as_deref(),
                    filter.as_ref(),
                )
                .await;
            }
            Ok(Some(FedInboxItem::Message(msg))) => {
                if let Err(e) = validate_pulled_message(&msg) {
                    tracing::warn!(
                        peer = %peer_name,
                        "rejecting malformed message pulled from hub: {e}"
                    );
                    if !msg.id.is_empty()
                        && msg.id.len() <= 128
                        && !msg.id.contains('/')
                        && !msg.id.contains(char::is_control)
                        && !msg.id.contains(char::is_whitespace)
                    {
                        let _ = ack_federated_inbox(&fed_state, &peer_name, &msg.id).await;
                    }
                    continue;
                }

                if let Err(error) = check_received_refs(&fed_state, &msg.id, &msg.attachments) {
                    if matches!(error, AppError::Internal(_)) {
                        tracing::warn!(
                            peer = %peer_name,
                            "could not check pulled attachment refs: {error}; backing off without acking hub"
                        );
                        tokio::time::sleep(backoff.delay()).await;
                        continue;
                    }
                    tracing::warn!(peer=%peer_name,"refusing pulled attachment refs: {error}");
                    let _ = ack_federated_inbox(&fed_state, &peer_name, &msg.id).await;
                    continue;
                }
                backoff.reset();

                let target_ref = msg.to.as_deref().unwrap_or("");
                let authorization = authorize_pulled_relay(&pull_peers, &peer_name, &msg);
                // A12: one render, from the origin the hub attests.
                let ret_host = peer_name.clone();
                let from_name = msg
                    .origin
                    .render(fed_state.current_peers().display_name(&msg.origin.node));

                // Idempotency (X1): a message already delivered or queued here is acked
                // and skipped; one recorded as a failure is delivered again.
                let already_processed = authorization.is_ok() && {
                    if let Ok(db) = fed_state.db.lock() {
                        let _ = storage::upgrade_svc_message_origin(
                            &db,
                            &msg.id,
                            &from_name,
                            &msg.origin,
                            msg.in_reply_to.as_deref(),
                        );
                        let msg_done = storage::get_message(&db, &msg.id)
                            .unwrap_or(None)
                            .is_some_and(|m| storage::outcome_reached(&m.outcome));
                        let reply_done = msg.in_reply_to.is_some()
                            && storage::get_reply_by_pushed_id(&db, &msg.id)
                                .unwrap_or(None)
                                .is_some_and(|r| {
                                    matches!(r.push_outcome.as_deref(), Some("accepted" | "pushed"))
                                });
                        msg_done || reply_done
                    } else {
                        false
                    }
                };

                if already_processed {
                    let mut ack_backoff = 100u64;
                    loop {
                        match ack_federated_inbox(&fed_state, &peer_name, &msg.id).await {
                            Ok(()) => break,
                            Err(e) => {
                                tracing::warn!(
                                    "Failed to ack duplicate message {} to hub {}: {e}, retrying",
                                    msg.id,
                                    peer_name
                                );
                                tokio::time::sleep(Duration::from_millis(ack_backoff)).await;
                                ack_backoff = (ack_backoff * 2).min(5000);
                            }
                        }
                    }
                    continue;
                }

                let service_only = msg.v == Some(SERVICE_ONLY_WIRE_VERSION);
                let mut pulled_selection = None;
                let resolved = match authorization {
                    Ok(()) if service_only => crate::http::resolve_service_target(
                        &fed_state.agy_config.proc_root,
                        &fed_state.svc_store,
                        target_ref,
                    ),
                    Ok(()) if crate::mesh::is_name(target_ref) => crate::mesh::resolve_here(
                        &fed_state.local(),
                        target_ref,
                        &peer_name,
                        msg.selection.as_ref(),
                    )
                    .await
                    .map(|(t, bound)| {
                        pulled_selection = bound;
                        t
                    }),
                    Ok(()) if msg.selection.is_some() => {
                        Err(AppError::BadRequest("selection requires label".into()))
                    }
                    Ok(()) => resolve_target_session_fed(&fed_state, target_ref).await,
                    Err(error) => Err(error),
                };

                let err = 'admit: {
                    match resolved {
                        Ok(target) => {
                            // A sender with an inbox gets its reply pushed back through the
                            // hub; an anonymous one reads it with `replies` (A10).
                            let (return_harness, return_session_id) = match msg.origin.key() {
                                Some(key) => (
                                    Some(
                                        if msg.origin.service.is_some() {
                                            "svc"
                                        } else {
                                            "fed"
                                        }
                                        .to_string(),
                                    ),
                                    Some(key.to_string()),
                                ),
                                None => (None, None),
                            };

                            let thread_id = if let Some(ref irt) = msg.in_reply_to {
                                fed_state
                                    .db
                                    .lock()
                                    .ok()
                                    .and_then(|db| storage::get_message(&db, irt).ok().flatten())
                                    .map(|m| m.thread_id)
                                    .filter(|t| !t.is_empty())
                                    .unwrap_or_else(|| irt.clone())
                            } else {
                                msg.id.clone()
                            };

                            // The record is written before the message is delivered, as the
                            // federation receive path writes it: an ack or reply that lands
                            // before delivery returns finds it, and `queued` never replaces the
                            // `delivered` it records. `pending` is not a reached outcome, so a
                            // message whose delivery was interrupted is delivered again.
                            let pre_record = storage::MessageRecord {
                                id: msg.id.clone(),
                                created_at: storage::now_epoch_secs(),
                                session_id: target.session().session_id.clone(),
                                from_name: from_name.clone(),
                                bytes: msg.body.len(),
                                outcome: storage::KEY_PENDING.to_string(),
                                recipient_harness: target.recipient_harness().to_string(),
                                return_harness,
                                return_session_id,
                                thread_id,
                                return_host: Some(ret_host.clone()),
                            };
                            let raced_by_poller = if let Ok(db) = fed_state.db.lock() {
                                let raced = msg.in_reply_to.is_some()
                                    && storage::get_reply_by_pushed_id(&db, &msg.id)
                                        .unwrap_or(None)
                                        .is_some_and(|r| {
                                            matches!(
                                                r.push_outcome.as_deref(),
                                                Some("accepted" | "pushed")
                                            )
                                        });
                                if raced {
                                    let _ = storage::upgrade_svc_message_origin(
                                        &db,
                                        &msg.id,
                                        &from_name,
                                        &msg.origin,
                                        msg.in_reply_to.as_deref(),
                                    );
                                    true
                                } else {
                                    let tx = match crate::observe_effects::transaction(
                                        &fed_state.db,
                                        &db,
                                    ) {
                                        Ok(tx) => tx,
                                        Err(error) => {
                                            tracing::warn!(
                                                "pulled item transaction failed: {error}"
                                            );
                                            continue 'inbox;
                                        }
                                    };
                                    if let Some(bound) = &pulled_selection {
                                        if crate::mesh::check(
                                            &fed_state.local(),
                                            &tx,
                                            target_ref,
                                            &target,
                                            bound,
                                        )
                                        .is_err()
                                        {
                                            break 'admit AppError::Unavailable(
                                                "label registration changed before admission"
                                                    .into(),
                                            );
                                        }
                                    }
                                    if let Err(error) = received_refs(
                                        &fed_state,
                                        &tx,
                                        &msg.id,
                                        &msg.attachments,
                                        &peer_name,
                                        "",
                                        pre_record.created_at,
                                    ) {
                                        tracing::warn!(peer=%peer_name,"refusing pulled attachment metadata: {error}");
                                        continue 'inbox;
                                    }
                                    let _ = storage::upsert_message(&tx, &pre_record);
                                    if let Some(ref irt) = msg.in_reply_to {
                                        let _ = storage::insert_reply(
                                            &tx,
                                            irt,
                                            &target.session().session_id,
                                            &msg.body,
                                            Some("accepted"),
                                            Some(&msg.id),
                                        );
                                    }
                                    if let Err(error) = tx.commit() {
                                        tracing::warn!("pulled item transaction failed: {error}");
                                        continue 'inbox;
                                    }
                                    false
                                }
                            } else {
                                continue 'inbox;
                            };

                            if raced_by_poller {
                                let mut ack_backoff = 100u64;
                                loop {
                                    match ack_federated_inbox(&fed_state, &peer_name, &msg.id).await
                                    {
                                        Ok(()) => break,
                                        Err(e) => {
                                            tracing::warn!(
                                            "Failed to ack duplicate message {} to hub {}: {e}, retrying",
                                            msg.id,
                                            peer_name
                                        );
                                            tokio::time::sleep(Duration::from_millis(ack_backoff))
                                                .await;
                                            ack_backoff = (ack_backoff * 2).min(5000);
                                        }
                                    }
                                }
                                continue 'inbox;
                            }

                            let peers = fed_state.current_peers();
                            let hub = peers.canonical_name(&peer_name).unwrap_or(&peer_name);
                            let via = (msg.origin.node != hub).then_some(hub);
                            let deliver_res = crate::surface::deliver_with_in_reply_to_until(
                                &fed_state.local(),
                                &target,
                                &from_name,
                                &msg.id,
                                &msg.body,
                                msg.origin.clone(),
                                msg.in_reply_to.as_deref(),
                                msg.expires_at,
                                via,
                            )
                            .await;

                            let outcome_str = match deliver_res {
                                Ok((_sess_id, _harness, outcome)) => outcome,
                                Err(e) => {
                                    if let Ok(db) = fed_state.db.lock() {
                                        let _ = storage::record_message_recipient(
                                            &db, &msg.id, target_ref, "system",
                                        );
                                    }
                                    match &e {
                                        AppError::Gone { .. } => "gone",
                                        AppError::NotFound(_) | AppError::NotFoundDetail(_) => {
                                            "not_found"
                                        }
                                        AppError::Ambiguous(_) => "ambiguous",
                                        _ => "failed",
                                    }
                                }
                            };

                            if let Ok(db) = fed_state.db.lock() {
                                let observed = crate::observe_effects::Batch::registered(&db);
                                let _ = storage::complete_message(
                                    &db,
                                    &msg.id,
                                    outcome_str,
                                    Some(&ret_host),
                                );
                                if let Some(ref irt) = msg.in_reply_to {
                                    let push_outcome =
                                        if matches!(outcome_str, "delivered" | "queued") {
                                            "pushed"
                                        } else {
                                            "push_failed"
                                        };
                                    let _ = storage::update_reply_push_outcome(
                                        &db,
                                        &msg.id,
                                        push_outcome,
                                    );
                                    let _ = fed_state.notify_tx.send(irt.clone());
                                }
                                observed.settled(&db);
                            }

                            let mut ack_backoff = 100u64;
                            loop {
                                match ack_federated_inbox(&fed_state, &peer_name, &msg.id).await {
                                    Ok(()) => break,
                                    Err(e) => {
                                        tracing::warn!(
                                            "Failed to ack message {} to hub {}: {e}, retrying",
                                            msg.id,
                                            peer_name
                                        );
                                        tokio::time::sleep(Duration::from_millis(ack_backoff))
                                            .await;
                                        ack_backoff = (ack_backoff * 2).min(5000);
                                    }
                                }
                            }
                            continue 'inbox;
                        }
                        Err(err) => err,
                    }
                };
                tracing::warn!(
                            "message {} target '{target_ref}' rejected ({err}); sending error reply and acking at hub",
                            msg.id
                        );

                let detail = match &err {
                    AppError::NotFound(r) => format!("no live session matches '{r}'"),
                    AppError::Gone { session_id, pid } => {
                        format!("session {session_id} process {pid} exited")
                    }
                    AppError::Ambiguous(d) => d.clone(),
                    AppError::OpDenied(detail) => detail.clone(),
                    _ => format!("no live session matches '{target_ref}'"),
                };

                let error_code = if matches!(&err, AppError::OpDenied(_)) {
                    "denied"
                } else {
                    "not_found"
                };
                let reply_text = serde_json::json!({
                    "error": error_code,
                    "detail": detail,
                })
                .to_string();

                let replier = storage::Origin::service("system", &fed_state.node_name);

                let reply_envelope = FedReplyEnvelope {
                    attachments: Vec::new(),
                    v: WIRE_VERSION,
                    id: ulid::Ulid::new().to_string(),
                    in_reply_to: msg.id.clone(),
                    replier,
                    text: reply_text,
                    created_at: storage::now_epoch_secs(),
                };

                if let Err(error) =
                    send_federated_reply(&fed_state, &ret_host, &reply_envelope).await
                {
                    tracing::warn!(
                        code = error.code().1,
                        "mailbox rejection notice could not be sent"
                    );
                }

                let msg_record = storage::MessageRecord {
                    id: msg.id.clone(),
                    created_at: storage::now_epoch_secs(),
                    session_id: target_ref.to_string(),
                    from_name: from_name.clone(),
                    bytes: msg.body.len(),
                    outcome: error_code.to_string(),
                    recipient_harness: "system".to_string(),
                    return_harness: None,
                    return_session_id: None,
                    thread_id: msg.id.clone(),
                    return_host: Some(ret_host.clone()),
                };

                if let Ok(db) = fed_state.db.lock() {
                    let _ =
                        crate::observe_effects::autocommit_registered(&db, |observed_connection| {
                            crate::storage::upsert_message(observed_connection, &msg_record)
                        });
                }

                let mut ack_backoff = 100u64;
                loop {
                    match ack_federated_inbox(&fed_state, &peer_name, &msg.id).await {
                        Ok(()) => break,
                        Err(e) => {
                            tracing::warn!(
                                "Failed to ack unresolvable message {} to hub {}: {e}, retrying",
                                msg.id,
                                peer_name
                            );
                            tokio::time::sleep(Duration::from_millis(ack_backoff)).await;
                            ack_backoff = (ack_backoff * 2).min(5000);
                        }
                    }
                }
            }
            Ok(None) => {
                backoff.reset();
            }
            Err(AppError::OpDenied(_) | AppError::Denied(_) | AppError::UnknownPeer(_)) => break,
            Err(e) => {
                tracing::warn!("Outbound pull loop error from hub {}: {e}", peer_name);
                tokio::time::sleep(backoff.delay()).await;
            }
        }
    }
}

/// The bound on asking one node for its `list` (D14).
pub const LIST_TIMEOUT: Duration = Duration::from_secs(5);

/// The client-side read bound for `list` over local sockets, exceeding `LIST_TIMEOUT` so one
/// slow peer hitting `LIST_TIMEOUT` still yields partial results instead of timing out the client.
pub const LIST_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// How one node answered a `list` (A-12): `ok`, `unreachable`, `timeout` or `error`. A
/// node that withholds `list` counts as one that could not be asked (gate v0 C4):
/// `unreachable`, with the detail `withholds list`. So does a dial-out client that does not
/// answer in time (A-1). A node whose answer could not be read (over the read cap, or
/// malformed) is `error`; an `ok` node that cut its answer has the detail `truncated`.
pub use crate::client::wire::NodeStatus;

/// Whether `status` is an `ok` answer the node cut to the asker's limit or read cap.
pub fn is_truncated(status: &NodeStatus) -> bool {
    status.status == "ok" && status.detail.as_deref() == Some(TRUNCATED_LIST)
}

/// Asks the peer keyed `peer_key` for its `list` (A4, A-1), bounded by `LIST_TIMEOUT`: a
/// direct peer over `/fed/v2/sessions`, a dial-out client through its mailbox. Returns the
/// entries its certificate user may list (P-3) and its status.
pub async fn list_peer(fed_state: &FedState, peer_key: &str) -> (Vec<FedListEntry>, NodeStatus) {
    let (entries, status, _) = list_peer_mode(fed_state, peer_key, false, None).await;
    (entries, status)
}

/// `list_peer` for the entries whose ID or label is `name` (v4): what bare-reference
/// resolution and handoff need, never the peer's whole listing.
pub async fn list_peer_named(
    fed_state: &FedState,
    peer_key: &str,
    name: &str,
) -> (Vec<FedListEntry>, NodeStatus) {
    let filter = ListFilter {
        name: Some(name.to_string()),
        ..ListFilter::default()
    };
    let (entries, status, _) = list_peer_mode(fed_state, peer_key, false, Some(&filter)).await;
    (entries, status)
}

pub(crate) async fn list_peer_for_list(
    fed_state: &FedState,
    peer_key: &str,
    filter: &ListFilter,
) -> (Vec<FedListEntry>, NodeStatus, bool) {
    list_peer_mode(fed_state, peer_key, false, Some(filter)).await
}

/// The read-only (locate) `list` of `peer_key`; with `name`, only the entries whose ID or
/// label it is (v4). A read-only answer is never cut, so it is whole or it fails.
pub async fn list_peer_read_only(
    fed_state: &FedState,
    peer_key: &str,
    name: Option<&str>,
) -> (Vec<FedListEntry>, NodeStatus) {
    let filter = name.map(|name| ListFilter {
        name: Some(name.to_string()),
        ..ListFilter::default()
    });
    let (entries, status, _) = list_peer_mode(fed_state, peer_key, true, filter.as_ref()).await;
    (entries, status)
}

async fn list_peer_mode(
    fed_state: &FedState,
    peer_key: &str,
    read_only: bool,
    filter: Option<&ListFilter>,
) -> (Vec<FedListEntry>, NodeStatus, bool) {
    list_peer_via(
        fed_state,
        peer_key,
        read_only,
        Routing::None,
        LIST_TIMEOUT,
        filter,
        !read_only,
    )
    .await
}

/// How a `list` is asked of a peer: for itself, or, under transparent routing, for a
/// member through its hub (`Member`), or by that hub for a member (`Origin`).
#[derive(Clone, Copy)]
enum Routing<'a> {
    None,
    /// As a member: ask the hub for this member node's listing.
    Member(&'a str),
    /// As the hub: ask the destination on behalf of this (attested) member node.
    Origin(&'a str),
}

/// The bound on the hub's own hop of a routed `list`, inside the member's `LIST_TIMEOUT`,
/// so the hub's view of the destination reaches the member before the member gives up.
pub const ROUTED_LIST_HOP_TIMEOUT: Duration = Duration::from_secs(4);

/// The headers carrying a routed `list`'s member node (member to hub) and its attested
/// origin (hub to destination) on `/fed/v2/routed/sessions`.
pub const ROUTED_NODE_HEADER: &str = "x-xmsg-routed-node";
pub const ROUTED_ORIGIN_HEADER: &str = "x-xmsg-routed-origin";

/// A route member's `list`, asked through this node's hub for its route (transparent
/// routing). The status is named for the member and reports the hub's view of it.
pub(crate) async fn list_routed_member(
    fed_state: &FedState,
    member: &str,
    filter: &ListFilter,
) -> (Vec<FedListEntry>, NodeStatus, bool) {
    let Some(hub) = fed_state
        .current_peers()
        .route_for(member)
        .map(str::to_string)
    else {
        return (
            Vec::new(),
            NodeStatus::failed(
                member,
                "no_route",
                format!("no peer entry or route for {member}"),
            ),
            false,
        );
    };
    let (entries, mut status, tag_capable) = list_peer_via(
        fed_state,
        &hub,
        false,
        Routing::Member(member),
        LIST_TIMEOUT,
        Some(filter),
        true,
    )
    .await;
    status.node = member.to_string();
    (entries, status, tag_capable)
}

async fn list_peer_via(
    fed_state: &FedState,
    peer_key: &str,
    read_only: bool,
    routing: Routing<'_>,
    timeout: Duration,
    filter: Option<&ListFilter>,
    include_label_details: bool,
) -> (Vec<FedListEntry>, NodeStatus, bool) {
    let Some(peer) = fed_state.current_peers().get_peer_config(peer_key) else {
        return (
            Vec::new(),
            NodeStatus::failed(
                peer_key,
                "no_route",
                format!("no peer entry or route for {peer_key}"),
            ),
            false,
        );
    };
    if peer.leaf && !fed_state.list_queries.connected(&peer.name) {
        return (
            Vec::new(),
            NodeStatus::failed(&peer.name, "unreachable", LEAF_NOT_CONNECTED.to_string()),
            false,
        );
    }
    let asked = async {
        if peer.leaf {
            let origin = match routing {
                Routing::Origin(origin) => Some(origin),
                _ => None,
            };
            list_dial_out_client(fed_state, &peer.name, read_only, origin, filter).await
        } else {
            list_direct_peer_routed(
                fed_state,
                &peer,
                read_only,
                routing,
                filter,
                include_label_details,
            )
            .await
        }
    };
    let Ok(res) = tokio::time::timeout(timeout, asked).await else {
        let detail = format!("did not answer `list` within {}s", timeout.as_secs());
        let status = if peer.leaf { "unreachable" } else { "timeout" };
        return (
            Vec::new(),
            NodeStatus::failed(&peer.name, status, detail),
            false,
        );
    };
    match res {
        Ok((answer, user)) => match answer {
            FedListAnswer::Ok {
                v,
                entries,
                truncated,
            } => {
                let count = entries.len();
                let entries = admit_entries(
                    entries,
                    (!matches!(routing, Routing::Member(_))).then_some(user.as_str()),
                );
                let partial =
                    truncated || (filter.is_some_and(|f| f.resolution) && entries.len() != count);
                (
                    entries,
                    NodeStatus {
                        detail: partial.then(|| TRUNCATED_LIST.to_string()),
                        ..NodeStatus::ok(&peer.name)
                    },
                    v.is_some_and(|version| version >= 3),
                )
            }
            FedListAnswer::Denied => (Vec::new(), withholds_list(&peer.name), false),
        },
        Err(AppError::OpDenied(d)) if d.starts_with(WITHHOLDS_LIST) => (
            Vec::new(),
            NodeStatus::failed(&peer.name, "unreachable", d),
            false,
        ),
        Err(AppError::Unavailable(d)) if !matches!(routing, Routing::None) => {
            let (status, detail) = match d.split_once(": ") {
                Some((s @ ("timeout" | "unreachable" | "no_route" | LIST_ERROR), detail)) => {
                    (s, detail.to_string())
                }
                _ => ("unreachable", d),
            };
            (
                Vec::new(),
                NodeStatus::failed(&peer.name, status, detail),
                false,
            )
        }
        Err(AppError::OpDenied(d)) => (
            Vec::new(),
            NodeStatus::failed(&peer.name, "unreachable", format!("{WITHHOLDS_LIST}: {d}")),
            false,
        ),
        // The node answered; its answer could not be read. It is reachable.
        Err(AppError::PayloadTooLarge { limit, .. }) => (
            Vec::new(),
            NodeStatus::failed(
                &peer.name,
                LIST_ERROR,
                format!("list answer over the {limit}-byte read cap"),
            ),
            false,
        ),
        Err(AppError::ServiceUnavailable(d)) if d.starts_with(UNREADABLE_LIST) => (
            Vec::new(),
            NodeStatus::failed(&peer.name, LIST_ERROR, d),
            false,
        ),
        Err(e) => (
            Vec::new(),
            NodeStatus::failed(&peer.name, "unreachable", e.to_string()),
            false,
        ),
    }
}

fn withholds_list(node: &str) -> NodeStatus {
    NodeStatus::failed(node, "unreachable", WITHHOLDS_LIST.to_string())
}

/// The detail of a dial-out client that is not polling its hub: it is not asked.
pub const LEAF_NOT_CONNECTED: &str = "not connected";

/// The detail of a node that withholds `list` from the asker.
pub const WITHHOLDS_LIST: &str = "withholds list";

/// A dial-out client is asked through its mailbox: the query wakes its waiting long-poll,
/// and it answers on `/fed/v2/list/{query}` (AM-1). Unbounded here; `list_peer` bounds it.
async fn list_dial_out_client(
    fed_state: &FedState,
    peer_key: &str,
    read_only: bool,
    origin: Option<&str>,
    filter: Option<&ListFilter>,
) -> Result<(FedListAnswer, String), AppError> {
    let filter = filter.map(|f| ListFilter {
        max_bytes: Some(f.max_bytes.unwrap_or(usize::MAX).min(fed_state.max_body)),
        ..f.clone()
    });
    let (query, rx) = fed_state
        .list_queries
        .ask(peer_key, read_only, origin, filter.as_ref());
    let _ = fed_state.notify_tx.send(peer_key.to_string());
    struct Forget<'a>(&'a ListQueries, String);
    impl Drop for Forget<'_> {
        fn drop(&mut self) {
            self.0.forget(&self.1);
        }
    }
    let _forget = Forget(&fed_state.list_queries, query);
    rx.await
        .map_err(|_| AppError::PeerUnreachable(format!("'{peer_key}' dropped the list query")))?
        .map_err(|detail| {
            AppError::ServiceUnavailable(format!("{UNREADABLE_LIST} from '{peer_key}': {detail}"))
        })
}

pub async fn list_direct_peer(
    fed_state: &FedState,
    peer: &PeerConfig,
) -> Result<(FedListAnswer, String), AppError> {
    list_direct_peer_mode(fed_state, peer, false).await
}

async fn list_direct_peer_mode(
    fed_state: &FedState,
    peer: &PeerConfig,
    read_only: bool,
) -> Result<(FedListAnswer, String), AppError> {
    list_direct_peer_routed(fed_state, peer, read_only, Routing::None, None, !read_only).await
}

fn list_request_uri(read_only: bool) -> &'static str {
    if read_only {
        "/fed/v2/sessions?v=2&read_only=true"
    } else {
        "/fed/v2/sessions?v=3"
    }
}

/// The detail prefix of a `list` answer that is not a listing.
const UNREADABLE_LIST: &str = "unreadable list";

async fn list_direct_peer_routed(
    fed_state: &FedState,
    peer: &PeerConfig,
    read_only: bool,
    routing: Routing<'_>,
    filter: Option<&ListFilter>,
    include_label_details: bool,
) -> Result<(FedListAnswer, String), AppError> {
    let peer_name = peer.name.as_str();
    // What this node reads of a `list` answer: entries, plus room for the wrapper.
    let max_limit = fed_state.max_body + 4096 + 8 * 330;
    // A v4 asker names its filter and read cap; an older node ignores both.
    let v4 = filter.map(|f| {
        let f = ListFilter {
            max_bytes: Some(f.max_bytes.unwrap_or(usize::MAX).min(fed_state.max_body)),
            ..f.clone()
        };
        let read_only = if read_only { "&read_only=true" } else { "" };
        let version = if read_only.is_empty() && include_label_details {
            5
        } else {
            4
        };
        format!("v={version}{read_only}{}", f.query())
    });
    let crate::discovery::dial::PreparedDirect {
        stream: tls_stream,
        authority,
    } = crate::discovery::dial::resolve_messaging_dial(fed_state, peer)
        .await?
        .into_direct()?;
    // The user the peer's certificate names (A16), read from the certificate it presented.
    let user = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|leaf| crate::node::user_from_cert(leaf.as_ref()).ok())
        .unwrap_or_default();
    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| {
            AppError::PeerUnreachable(format!(
                "HTTP handshake failed with peer '{peer_name}': {e}"
            ))
        })?;
    let mut sender = authority.sender(sender);
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!("HTTP connection closed: {e}");
        }
    });

    let req = hyper::Request::builder()
        .method("GET")
        .header("host", peer_name);
    let routed_uri = match &v4 {
        Some(q) => format!("{ROUTED_LIST_URI}?{q}"),
        None => ROUTED_LIST_URI.to_string(),
    };
    let req = match routing {
        Routing::None => match &v4 {
            Some(q) => req.uri(format!("/fed/v2/sessions?{q}")),
            None => req.uri(list_request_uri(read_only)),
        },
        Routing::Member(node) => req.uri(routed_uri).header(ROUTED_NODE_HEADER, node),
        Routing::Origin(origin) => req.uri(routed_uri).header(ROUTED_ORIGIN_HEADER, origin),
    }
    .body(http_body_util::Empty::<bytes::Bytes>::new())
    .map_err(|e| AppError::Internal(e.to_string()))?;
    let resp = sender.send_request(req).await.map_err(|e| {
        AppError::PeerUnreachable(format!("Request to peer '{peer_name}' failed: {e}"))
    })?;

    let status = resp.status();
    let limited = http_body_util::Limited::new(resp.into_body(), max_limit);
    use http_body_util::BodyExt;
    let body_bytes = limited
        .collect()
        .await
        .map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                AppError::PayloadTooLarge {
                    size: max_limit + 1,
                    limit: max_limit,
                }
            } else {
                AppError::PeerUnreachable(format!(
                    "list answer from peer '{peer_name}' broke off: {e}"
                ))
            }
        })?
        .to_bytes();

    if status.is_success() {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum DirectListResponse {
            Wrapped {
                v: u32,
                entries: Vec<FedListEntry>,
                #[serde(default)]
                truncated: bool,
            },
            Bare(Vec<FedListEntry>),
        }
        let parsed: DirectListResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            AppError::ServiceUnavailable(format!("{UNREADABLE_LIST} from peer '{peer_name}': {e}"))
        })?;
        let (v, entries, truncated) = match parsed {
            DirectListResponse::Wrapped {
                v,
                entries,
                truncated,
            } => (Some(v), entries, truncated),
            DirectListResponse::Bare(entries) => (None, entries, false),
        };
        Ok((
            FedListAnswer::Ok {
                v,
                entries,
                truncated,
            },
            user,
        ))
    } else if status == StatusCode::FORBIDDEN {
        let detail = serde_json::from_slice::<WireErrorResponse>(&body_bytes)
            .map(|e| e.detail)
            .unwrap_or_else(|_| format!("peer '{peer_name}' returned status {status}"));
        Err(AppError::OpDenied(detail))
    } else if let (false, Ok(e)) = (
        matches!(routing, Routing::None),
        serde_json::from_slice::<WireErrorResponse>(&body_bytes),
    ) {
        // A routed list reports the hub's view of the member, `<status>: <detail>`.
        Err(AppError::Unavailable(e.detail))
    } else {
        Err(AppError::ServiceUnavailable(format!(
            "peer '{peer_name}' returned status {status}"
        )))
    }
}

/// A dial-out client answers a `list` query from `peer_key`'s mailbox, applying its own
/// entry for that node (A-1, AM-1): `denied` unless it allows `list`. A routed query (one
/// with `origin`) is answered under this node's route for that member instead.
pub async fn answer_list_query(fed_state: &FedState, peer_key: &str, query: &str, v2: bool) {
    answer_list_query_mode(
        fed_state,
        peer_key,
        query,
        if v2 { 2 } else { 1 },
        false,
        None,
        None,
    )
    .await
}

pub(crate) async fn answer_list_query_mode(
    fed_state: &FedState,
    peer_key: &str,
    query: &str,
    v: u32,
    read_only: bool,
    origin: Option<&str>,
    filter: Option<&ListFilter>,
) {
    let peers = fed_state.current_peers();
    let filter = filter.filter(|_| v >= 4);
    let Some(peer) = peers.get(peer_key).cloned() else {
        return;
    };
    let include_tags = !read_only && v >= 3;
    let include_label_details = !read_only && v >= 5;
    let grant = match origin {
        Some(origin) => peers.routed_list_policy(&peer.name, origin).ok(),
        None => peer
            .allow
            .iter()
            .any(|op| op == "list")
            .then(|| peer.clone()),
    };
    let answer = if let Some(grant) = grant {
        match listing_for_peer(
            fed_state,
            &grant,
            v >= 2,
            include_tags,
            include_label_details,
            read_only,
            filter,
        )
        .await
        {
            Ok((entries, truncated)) => FedListAnswer::Ok {
                v: include_tags.then_some(if include_label_details {
                    5
                } else if filter.is_some() {
                    4
                } else {
                    3
                }),
                entries,
                // A hub older than v4 refuses an answer with fields it does not know.
                truncated: truncated && filter.is_some(),
            },
            Err(e) => {
                tracing::warn!("list for '{peer_key}' failed: {e}");
                return;
            }
        }
    } else {
        FedListAnswer::Denied
    };
    let posted = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls,
            authority,
        } = crate::discovery::dial::resolve_messaging_dial(fed_state, &peer)
            .await?
            .into_direct()?;
        let (sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|e| AppError::PeerUnreachable(e.to_string()))?;
        let mut sender = authority.sender(sender);
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body = serde_json::to_vec(&answer).map_err(|e| AppError::Internal(e.to_string()))?;
        let req = hyper::Request::builder()
            .method("POST")
            .uri(format!("/fed/v2/list/{query}"))
            .header("content-type", "application/json")
            .header("host", peer.name.as_str())
            .body(http_body_util::Full::new(bytes::Bytes::from(body)))
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::PeerUnreachable(e.to_string()))?;
        match resp.status() {
            s if s.is_success() => Ok(()),
            s => Err(AppError::ServiceUnavailable(format!(
                "'{peer_key}' refused the list answer: {s}"
            ))),
        }
    };
    match tokio::time::timeout(LIST_TIMEOUT, posted).await {
        Ok(Ok(())) => {
            #[cfg(any(test, feature = "test-hooks"))]
            if let Some(controls) =
                crate::observe_relay::test_hooks::controls_for_borrowed(fed_state)
            {
                controls
                    .list_answer_successes
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(Err(e)) => tracing::warn!("list answer to '{peer_key}' failed: {e}"),
        Err(_) => tracing::warn!("list answer to '{peer_key}' timed out"),
    }
}

// -----------------------------------------------------------------------------
// Test Identity Generation Helper
// -----------------------------------------------------------------------------

pub fn generate_self_signed_ed25519(host_name: &str) -> Result<(Vec<u8>, Vec<u8>, String), String> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| format!("Failed to generate keypair: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![host_name.to_string()])
        .map_err(|e| format!("Failed to create cert params: {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host_name);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("Failed to sign cert: {e}"))?;

    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    let pin = spki_sha256_from_der(&cert_der)?;
    Ok((cert_der, key_der, pin))
}

pub fn generate_self_signed_ed25519_pem(
    host_name: &str,
) -> Result<(String, String, String), String> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| format!("Failed to generate keypair: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![host_name.to_string()])
        .map_err(|e| format!("Failed to create cert params: {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host_name);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("Failed to sign cert: {e}"))?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let pin = spki_sha256_from_der(cert.der())?;
    Ok((cert_pem, key_pem, pin))
}

// -----------------------------------------------------------------------------
// Run Federated Listener
// -----------------------------------------------------------------------------

const MAX_UNAUTH_PER_IP: usize = 8;
const MAX_CONNS_PER_PEER: usize = 8;

struct UnauthIpGuard {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for UnauthIpGuard {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.counts.lock() {
            if let Some(count) = counts.get_mut(&self.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&self.ip);
                }
            }
        }
    }
}

struct PeerConnGuard {
    peer_name: String,
    counts: Arc<Mutex<HashMap<String, usize>>>,
}

impl Drop for PeerConnGuard {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.counts.lock() {
            if let Some(count) = counts.get_mut(&self.peer_name) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&self.peer_name);
                }
            }
        }
    }
}

pub async fn run_fed_listener(
    listener: tokio::net::TcpListener,
    fed_state: Arc<FedState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let acceptor = match fed_state.get_tls_acceptor() {
        Some(a) => a,
        None => make_tls_acceptor(
            &fed_state.cert_chain(),
            &fed_state.key_der(),
            fed_state.current_peers(),
        )?,
    };
    run_fed_listener_with_acceptor(listener, fed_state, acceptor).await
}

pub async fn run_fed_listener_with_acceptor(
    listener: tokio::net::TcpListener,
    fed_state: Arc<FedState>,
    acceptor: tokio_rustls::TlsAcceptor,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let router = build_fed_router(fed_state.clone());
    #[cfg(any(test, feature = "test-hooks"))]
    {
        crate::observe_relay::test_hooks::controls(&fed_state)
            .listeners
            .fetch_add(1, Ordering::Relaxed);
        crate::observe_fed::test_hooks::controls(&fed_state)
            .listener_ready
            .record();
    }
    let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(128));
    let unauth_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let peer_conn_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    let (mut accept_reset_rx, stopped) =
        crate::fed_identity::subscribe_and_check_reset(&fed_state.db, || {});
    if stopped {
        info!("federation listener stopped after identity reset; restart required");
        return Ok(());
    }
    loop {
        let (mut reset_rx, stopped) =
            crate::fed_identity::subscribe_and_check_reset(&fed_state.db, || {});
        if stopped {
            info!("federation listener stopped after identity reset; restart required");
            return Ok(());
        }
        let (tcp_stream, remote_addr) = if let Some(ref mut rx) = accept_reset_rx {
            tokio::select! {
                res = listener.accept() => match res {
                    Ok(conn) => conn,
                    Err(e) => {
                        tracing::error!("federation listener accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                _ = rx.changed() => {
                    info!("federation listener stopped after identity reset; restart required");
                    return Ok(());
                }
            }
        } else {
            match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::error!("federation listener accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        if crate::fed_identity::is_reset_stopped(&fed_state.db) {
            drop(tcp_stream);
            info!("federation listener stopped after identity reset; restart required");
            return Ok(());
        }

        // N3: Cap pre-handshake connections per source IP before taking a permit
        let remote_ip = remote_addr.ip();
        let unauth_guard = {
            let mut counts = unauth_ip_counts.lock().unwrap();
            let count = counts.entry(remote_ip).or_insert(0);
            if *count >= MAX_UNAUTH_PER_IP {
                debug!("pre-handshake connection cap reached for {remote_addr}, dropping");
                #[cfg(any(test, feature = "test-hooks"))]
                crate::observe_fed::test_hooks::controls(&fed_state)
                    .tls_handshake_done
                    .record();
                drop(tcp_stream);
                continue;
            }
            *count += 1;
            UnauthIpGuard {
                ip: remote_ip,
                counts: unauth_ip_counts.clone(),
            }
        };

        let permit = match conn_semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                debug!("federation listener at max connection capacity, dropping {remote_addr}");
                #[cfg(any(test, feature = "test-hooks"))]
                crate::observe_fed::test_hooks::controls(&fed_state)
                    .tls_handshake_done
                    .record();
                drop(tcp_stream);
                continue;
            }
        };

        let (current_acceptor, tls_peers) = fed_state.observe_tls_context(&acceptor);
        let fed_state = fed_state.clone();
        let router = router.clone();
        let peer_conn_counts = peer_conn_counts.clone();

        tokio::spawn(async move {
            #[cfg(any(test, feature = "test-hooks"))]
            struct TlsHandshakeDoneGuard(Option<Arc<crate::observe_fed::test_hooks::Controls>>);
            #[cfg(any(test, feature = "test-hooks"))]
            impl Drop for TlsHandshakeDoneGuard {
                fn drop(&mut self) {
                    if let Some(controls) = self.0.take() {
                        controls.tls_handshake_done.record();
                    }
                }
            }
            #[cfg(any(test, feature = "test-hooks"))]
            let _handshake_done_guard =
                TlsHandshakeDoneGuard(Some(crate::observe_fed::test_hooks::controls(&fed_state)));

            let _permit = permit;
            let unauth_guard = unauth_guard;
            #[cfg(any(test, feature = "test-hooks"))]
            crate::observe_fed::test_hooks::controls(&fed_state)
                .before_handshake
                .pause()
                .await;
            let accept_at = tokio::time::Instant::now();
            let fed_deadline = accept_at + Duration::from_secs(3);
            let pair_deadline = accept_at + crate::pairing::budgets::INBOUND_HANDSHAKE_TIMEOUT;
            let start_handshake = match tokio::time::timeout_at(
                fed_deadline,
                tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    tcp_stream,
                ),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    debug!("TLS ClientHello failed from {remote_addr}: {e}");
                    #[cfg(any(test, feature = "test-hooks"))]
                    crate::observe_fed::test_hooks::controls(&fed_state)
                        .tls_handshake_refusals
                        .record();
                    return;
                }
                Err(_) => {
                    debug!("TLS handshake timed out from {remote_addr}");
                    return;
                }
            };

            let offers_pairing_alpn = start_handshake
                .client_hello()
                .alpn()
                .is_some_and(|mut alpn| alpn.any(|p| p == crate::pairing::ceremony::PAIRING_ALPN));

            if offers_pairing_alpn {
                let rt = crate::pairing::service::pairing_runtime(&fed_state);
                if !rt.service.is_startup_cancel_done() {
                    rt.service
                        .budgets
                        .record_refusal("pairing.startup_cancel_failed");
                    return;
                }
                if !rt.service.has_live_responder_intent() {
                    rt.service.budgets.record_refusal("pairing.no_intent");
                    return;
                }
                let Some(in_permit) = rt.service.budgets.inbound.try_acquire() else {
                    rt.service.budgets.record_refusal("pairing.inbound_budget");
                    return;
                };
                let (Some(cert_der), Some(key_der)) =
                    (fed_state.own_cert_der(), fed_state.own_key_der())
                else {
                    return;
                };
                let rt_check = rt.clone();
                let allowed_peer: crate::pairing::ceremony::AllowedPeerCheck =
                    Arc::new(move |id| rt_check.service.has_live_responder_intent_for(id));
                let Ok((pairing_cfg, key_alg_flag)) =
                    crate::pairing::ceremony::build_pairing_server_config(
                        vec![CertificateDer::from(cert_der)],
                        key_der,
                        allowed_peer,
                        Some(fed_state.current_peers()),
                    )
                else {
                    return;
                };
                let tls_stream = match tokio::time::timeout_at(
                    pair_deadline,
                    start_handshake.into_stream(pairing_cfg),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        if key_alg_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            rt.service.budgets.record_refusal("pairing.key_algorithm");
                        } else {
                            rt.service
                                .budgets
                                .record_refusal("pairing.handshake_failed");
                        }
                        debug!("Pairing TLS handshake failed from {remote_addr}: {e}");
                        return;
                    }
                    Err(_) => {
                        rt.service
                            .budgets
                            .record_refusal("pairing.handshake_timeout");
                        return;
                    }
                };
                drop(unauth_guard);
                drop(in_permit);
                rt.service
                    .handle_inbound_pairing_stream(&fed_state, tls_stream)
                    .await;
                return;
            }

            let fed_server_cfg = current_acceptor.config().clone();
            let tls_stream = match tokio::time::timeout_at(
                fed_deadline,
                start_handshake.into_stream(fed_server_cfg),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    debug!("TLS handshake failed from {remote_addr}: {e}");
                    #[cfg(any(test, feature = "test-hooks"))]
                    crate::observe_fed::test_hooks::controls(&fed_state)
                        .tls_handshake_refusals
                        .record();
                    return;
                }
                Err(_) => {
                    debug!("TLS handshake timed out from {remote_addr}");
                    return;
                }
            };

            // TLS handshake complete: release pre-handshake socket slot
            drop(unauth_guard);

            let (_, server_conn) = tls_stream.get_ref();
            let certs = match server_conn.peer_certificates() {
                Some(c) if !c.is_empty() => c,
                _ => {
                    debug!("No peer certificate from {remote_addr}");
                    return;
                }
            };

            let leaf = &certs[0];
            let intermediates = &certs[1..];

            let admission_peers = fed_state.current_peers();
            let (peer_config, verified_uri) =
                match admission_peers.resolve_incoming_peer(leaf, intermediates) {
                    Ok(p) => p,
                    Err(e) => {
                        debug!("Failed to resolve peer from TLS certificate: {e}");
                        #[cfg(any(test, feature = "test-hooks"))]
                        crate::observe_fed::test_hooks::controls(&fed_state)
                            .tls_handshake_refusals
                            .record();
                        return;
                    }
                };

            if let Some(ref uri) = verified_uri {
                info!(
                    "Authenticated federated CA peer '{}' with verified URI SAN '{}'",
                    peer_config.name, uri
                );
            }

            let client_pin = spki_sha256_from_der(leaf.as_ref()).unwrap_or_default();

            // N2: Cap connections per authenticated peer
            let peer_guard = {
                let mut counts = peer_conn_counts.lock().unwrap();
                let count = counts.entry(peer_config.name.clone()).or_insert(0);
                if *count >= MAX_CONNS_PER_PEER {
                    debug!(
                        "connection cap reached for peer {}, dropping",
                        peer_config.name
                    );
                    return;
                }
                *count += 1;
                PeerConnGuard {
                    peer_name: peer_config.name.clone(),
                    counts: peer_conn_counts.clone(),
                }
            };

            let leaf_authority = match LeafAuthority::from_certificate(
                leaf,
                if verified_uri.is_some() {
                    AdmissionMode::Ca
                } else {
                    AdmissionMode::Pin
                },
            ) {
                Ok(authority) => authority,
                Err(_) => return,
            };
            #[cfg(any(test, feature = "test-hooks"))]
            drop(_handshake_done_guard);
            let peer_info = Arc::new(AuthenticatedPeer {
                leaf_authority,
                name: peer_config.name.clone(),
                pin: client_pin,
                uri: verified_uri,
                certificate_has_uri: extract_uri_sans(leaf.as_ref())
                    .map_or(true, |uris| !uris.is_empty()),
                user: crate::node::user_from_cert(leaf.as_ref()).unwrap_or_default(),
                remote_ip: remote_addr.ip(),
            });

            let router = router.clone();
            let fed_state_req = fed_state.clone();
            let tls_admission = crate::observe_fed::TlsAdmission {
                peers: tls_peers,
                config: peer_config.clone(),
            };
            let service =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let mut router = router.clone();
                    let peer_info = peer_info.clone();
                    let fed_state_req = fed_state_req.clone();
                    let tls_admission = tls_admission.clone();
                    async move {
                        use axum::response::IntoResponse;
                        // Re-verify peer membership and source-IP CIDR policy (N1) on every
                        // request against current_peers() so reload-time peer removal or `from`
                        // narrowing takes effect immediately on established keep-alive
                        // connections across every /fed/v2/* route.
                        let current_peers = fed_state_req.current_peers();
                        let current_peer_cfg =
                            match current_peers.get_authenticated_peer_config(&peer_info) {
                                Ok(config) => config,
                                Err(error) => {
                                    return Ok::<_, std::convert::Infallible>(error.into_response())
                                }
                            };
                        drop(current_peers);
                        if let Err(err) = check_peer_source(&current_peer_cfg, &peer_info.remote_ip)
                        {
                            return Ok::<_, std::convert::Infallible>(err.into_response());
                        }
                        #[cfg(any(test, feature = "test-hooks"))]
                        crate::observe_relay::test_hooks::record_request(
                            &fed_state_req,
                            req.method().as_str(),
                            req.uri().path(),
                            req.uri().query(),
                        );
                        let mut req = req.map(axum::body::Body::new);
                        req.extensions_mut().insert(peer_info.clone());
                        req.extensions_mut().insert(tls_admission);
                        use tower::Service;
                        let response = router.call(req).await;
                        if let Err(error) = fed_state_req
                            .current_peers()
                            .get_authenticated_peer_config(&peer_info)
                        {
                            return Ok(error.into_response());
                        }
                        response
                    }
                });

            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let mut http1_builder = hyper::server::conn::http1::Builder::new();
            http1_builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5));

            let _peer_guard = peer_guard;
            if let Some(ref mut rx) = reset_rx {
                tokio::select! {
                    res = http1_builder.serve_connection(io, service) => {
                        if let Err(e) = res {
                            debug!("Error serving federated connection: {e}");
                        }
                    }
                    _ = rx.changed() => {
                        debug!("Closing federated connection after identity reset");
                    }
                }
            } else if let Err(e) = http1_builder.serve_connection(io, service).await {
                debug!("Error serving federated connection: {e}");
            }
        });
    }
}

// -----------------------------------------------------------------------------
// Dynamic Credential & CA Bundle Reloader (Unit X17)
// -----------------------------------------------------------------------------

#[derive(Debug)]
struct DummyServerCertVerifier;

impl rustls::client::danger::ServerCertVerifier for DummyServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct CredentialReloader {
    node_identity: std::sync::OnceLock<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub peers_path: Option<PathBuf>,
    pub own: Option<OwnNode>,
    pub ca_paths: Mutex<HashMap<String, PathBuf>>,
    pub file_hashes: Mutex<HashMap<PathBuf, Vec<u8>>>,
    dynamic_tls: Arc<std::sync::RwLock<Option<DynamicTls>>>,
    pub peers: Mutex<Arc<PeersMap>>,
    fed_state: Option<Arc<FedState>>,
    pub active_pull_loops: Arc<Mutex<std::collections::HashSet<String>>>,
    pub initialized: std::sync::atomic::AtomicBool,
    publication: Mutex<()>,
    last_good: Mutex<Option<FileInputs>>,
    #[cfg(test)]
    after_snapshot: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    after_store_snapshot: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    during_unblock_proof: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// The parsed file inputs of the installed generation, kept so a policy-only rebuild reads
/// no file.
#[derive(Clone)]
struct FileInputs {
    /// The parsed peers file, before any store merge.
    peers: PeersMap,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key_pem: Vec<u8>,
    ca_pems: Vec<(String, Vec<u8>)>,
    hub_pems: Vec<(PathBuf, Vec<u8>)>,
}

impl CredentialReloader {
    pub fn new(
        cert_path: PathBuf,
        key_path: PathBuf,
        peers: Arc<PeersMap>,
        dynamic_tls: Arc<std::sync::RwLock<Option<DynamicTls>>>,
    ) -> Result<Self, AppError> {
        Self::init(
            cert_path,
            key_path,
            None,
            None,
            peers,
            dynamic_tls,
            None,
            Arc::new(Mutex::new(std::collections::HashSet::new())),
        )
    }

    pub fn new_full(
        cert_path: PathBuf,
        key_path: PathBuf,
        peers_path: Option<PathBuf>,
        own: Option<OwnNode>,
        peers: Arc<PeersMap>,
        fed_state: Option<Arc<FedState>>,
        active_pull_loops: Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<Self, AppError> {
        let dynamic_tls = fed_state
            .as_ref()
            .map(|fs| fs.dynamic_tls.clone())
            .unwrap_or_default();
        Self::init(
            cert_path,
            key_path,
            peers_path,
            own,
            peers,
            dynamic_tls,
            fed_state,
            active_pull_loops,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn init(
        cert_path: PathBuf,
        key_path: PathBuf,
        peers_path: Option<PathBuf>,
        own: Option<OwnNode>,
        peers: Arc<PeersMap>,
        dynamic_tls: Arc<std::sync::RwLock<Option<DynamicTls>>>,
        fed_state: Option<Arc<FedState>>,
        active_pull_loops: Arc<Mutex<std::collections::HashSet<String>>>,
    ) -> Result<Self, AppError> {
        let mut ca_paths = HashMap::new();
        for peer in peers.ca_peers() {
            if let Some(ref ca_path) = peer.ca {
                ca_paths.insert(peer.name.clone(), ca_path.clone());
            }
        }

        ca_paths.extend(peers.hub_ca_paths());
        let node_identity = std::sync::OnceLock::new();
        if let Some(ref own_node) = own {
            let running_name = fed_state
                .as_ref()
                .map_or(&own_node.name, |state| &state.node_name);
            let _ = node_identity.set(running_name.clone());
        }
        let reloader = Self {
            node_identity,
            cert_path,
            key_path,
            peers_path,
            own,
            ca_paths: Mutex::new(ca_paths),
            file_hashes: Mutex::new(HashMap::new()),
            dynamic_tls,
            peers: Mutex::new(peers),
            fed_state,
            active_pull_loops,
            initialized: std::sync::atomic::AtomicBool::new(false),
            publication: Mutex::new(()),
            last_good: Mutex::new(None),
            #[cfg(test)]
            after_snapshot: Mutex::new(None),
            #[cfg(test)]
            after_store_snapshot: Mutex::new(None),
            #[cfg(test)]
            during_unblock_proof: Mutex::new(None),
        };

        // Populate initial configuration and hashes
        reloader.check_and_reload()?;
        reloader
            .initialized
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(reloader)
    }

    pub fn compute_file_hash(path: &Path) -> Result<Vec<u8>, std::io::Error> {
        let bytes = std::fs::read(path)?;
        use sha2::Digest;
        Ok(sha2::Sha256::digest(&bytes).to_vec())
    }

    pub fn check_and_reload(&self) -> Result<bool, AppError> {
        self.check_and_reload_inner(false)
    }

    pub fn force_reload(&self) -> Result<bool, AppError> {
        self.check_and_reload_inner(true)
    }

    fn check_and_reload_inner(&self, force: bool) -> Result<bool, AppError> {
        if self
            .fed_state
            .as_ref()
            .is_some_and(|fs| crate::fed_identity::is_reset_stopped(&fs.db))
        {
            return Ok(false);
        }
        // One publication at a time: snapshot, build and install never interleave.
        let _publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let file = self.file_rebuild_locked(force);
        // A committed store revision ahead of the installed one is published from the
        // last-good file inputs, whether or not the files changed or still parse.
        let store = self.publish_store_locked();
        match (file, store) {
            (Err(e), _) | (Ok(_), Err(e)) => Err(e),
            (Ok(file), Ok(store)) => Ok(file || store.is_some()),
        }
    }

    fn file_rebuild_locked(&self, force: bool) -> Result<bool, AppError> {
        let initialized = self.initialized.load(std::sync::atomic::Ordering::Acquire);
        let mut notified_reloading = false;
        let ensure_reloading = |notified: &mut bool| {
            if initialized && !*notified {
                crate::systemd::notify_reloading();
                *notified = true;
            }
        };
        if force {
            ensure_reloading(&mut notified_reloading);
        }

        let mut current_hashes = HashMap::new();

        let cert_hash = match Self::compute_file_hash(&self.cert_path) {
            Ok(h) => h,
            Err(e) => {
                ensure_reloading(&mut notified_reloading);
                if initialized {
                    crate::systemd::notify_reload_failed("cannot read cert file");
                }
                tracing::error!("failed to read cert file {}: {e}", self.cert_path.display());
                return Err(AppError::Internal(format!("failed to read cert file: {e}")));
            }
        };
        current_hashes.insert(self.cert_path.clone(), cert_hash);

        let key_hash = match Self::compute_file_hash(&self.key_path) {
            Ok(h) => h,
            Err(e) => {
                ensure_reloading(&mut notified_reloading);
                if initialized {
                    crate::systemd::notify_reload_failed("cannot read key file");
                }
                tracing::error!("failed to read key file {}: {e}", self.key_path.display());
                return Err(AppError::Internal(format!("failed to read key file: {e}")));
            }
        };
        current_hashes.insert(self.key_path.clone(), key_hash);

        if let Some(ref peers_path) = self.peers_path {
            let peers_hash = match Self::compute_file_hash(peers_path) {
                Ok(h) => h,
                Err(e) => {
                    ensure_reloading(&mut notified_reloading);
                    if initialized {
                        crate::systemd::notify_reload_failed("cannot read peers file");
                    }
                    tracing::error!("failed to read peers file {}: {e}", peers_path.display());
                    return Err(AppError::Internal(format!(
                        "failed to read peers file: {e}"
                    )));
                }
            };
            current_hashes.insert(peers_path.clone(), peers_hash);
        }

        let ca_paths = self.ca_paths.lock().unwrap().clone();
        for (peer_name, ca_path) in &ca_paths {
            let ca_hash = match Self::compute_file_hash(ca_path) {
                Ok(h) => h,
                Err(e) => {
                    ensure_reloading(&mut notified_reloading);
                    if initialized {
                        crate::systemd::notify_reload_failed("cannot read ca file");
                    }
                    tracing::error!(
                        "failed to read CA file {} for peer {peer_name}: {e}",
                        ca_path.display()
                    );
                    return Err(AppError::Internal(format!("failed to read CA file: {e}")));
                }
            };
            current_hashes.insert(ca_path.clone(), ca_hash);
        }

        let changed = {
            let old_hashes = self.file_hashes.lock().unwrap();
            *old_hashes != current_hashes
        };

        if !changed && !force {
            return Ok(false);
        }

        ensure_reloading(&mut notified_reloading);

        // If peers file is configured, reload it
        let mut file_peers = if let Some(ref peers_path) = self.peers_path {
            match PeersMap::load_from_file_for(peers_path, self.own.as_ref()) {
                Ok(pm) => pm,
                Err(e) => {
                    if initialized {
                        crate::systemd::notify_reload_failed("invalid peers file");
                    }
                    tracing::error!(
                        "invalid peers file '{}' during reload; keeping previous configuration: {e}",
                        peers_path.display()
                    );
                    return Err(AppError::Internal(format!(
                        "invalid peers file '{}': {e}",
                        peers_path.display()
                    )));
                }
            }
        } else {
            match self.last_good() {
                Some(inputs) => inputs.peers,
                None => (*self.peers.lock().unwrap()).as_ref().clone(),
            }
        };
        // Preserve admitted_clients Arc across reload swap!
        file_peers.admitted_clients = self.peers.lock().unwrap().admitted_clients.clone();

        let built = self.read_inputs(file_peers).and_then(|inputs| {
            let mut merged = inputs.peers.clone();
            if let Some(fs) = &self.fed_state {
                // The credential being loaded is the issuer, not the startup one.
                let conn = fs.db.lock().unwrap_or_else(|e| e.into_inner());
                merged
                    .apply_pairing_authority(&conn, &inputs.certs[0])
                    .map_err(|e| AppError::Internal(format!("pairing authority: {e}")))?;
            }
            #[cfg(test)]
            self.test_after_snapshot();
            let dyn_tls = self.build_from_inputs(&inputs, &merged)?;
            Ok((inputs, merged, dyn_tls))
        });
        match built {
            Ok((inputs, new_peers_map, new_dyn_tls)) => {
                if !self.install(
                    &new_peers_map,
                    new_dyn_tls,
                    Some(current_hashes),
                    Some(inputs),
                ) {
                    if initialized {
                        crate::systemd::notify_reload_failed("stale pairing authority");
                    }
                    return Ok(false);
                }
                let mut new_ca_paths = HashMap::new();
                for peer in new_peers_map.ca_peers() {
                    if let Some(ref ca_path) = peer.ca {
                        new_ca_paths.insert(peer.name.clone(), ca_path.clone());
                    }
                }
                new_ca_paths.extend(new_peers_map.hub_ca_paths());
                *self.ca_paths.lock().unwrap() = new_ca_paths;
                new_peers_map.log_ambiguous_alias_classes();

                if initialized {
                    if let Some(fs) = &self.fed_state {
                        drop(fs.start_inbox_pulls(&self.active_pull_loops));
                    }
                    crate::systemd::notify_ready();
                }
                tracing::info!("successfully reloaded federation TLS credentials and peers");
                Ok(true)
            }
            Err(e) => {
                if initialized {
                    crate::systemd::notify_reload_failed(
                        "invalid tls credentials or pairing authority",
                    );
                }
                tracing::error!(
                    "invalid TLS credentials or unreadable pairing authority during reload; keeping previous configuration: {e}"
                );
                Err(e)
            }
        }
    }

    fn last_good(&self) -> Option<FileInputs> {
        self.last_good
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The authority revision of the installed generation.
    pub fn installed_revision(&self) -> u64 {
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .authority_revision
    }

    /// Installs a generation unless its store snapshot is older than the installed one; a
    /// refused install records nothing, so a file change behind it is retried.
    fn install(
        &self,
        merged: &PeersMap,
        dyn_tls: DynamicTls,
        hashes: Option<HashMap<PathBuf, Vec<u8>>>,
        inputs: Option<FileInputs>,
    ) -> bool {
        let installed = self.installed_revision();
        if merged.authority_revision < installed {
            tracing::warn!(
                "refused a policy generation at authority revision {} below the installed {installed}",
                merged.authority_revision
            );
            return false;
        }
        let watch_db = if let Some(fs) = &self.fed_state {
            let Ok(db) = fs.db.lock() else { return false };
            if crate::awaited_stream::refresh(&db, merged).is_err() {
                return false;
            }
            Some(db)
        } else {
            None
        };
        *self.peers.lock().unwrap_or_else(|e| e.into_inner()) = dyn_tls.peers.clone();
        let token = dyn_tls.peers.generation_token.clone();
        let rev = dyn_tls.peers.authority_revision;
        {
            // Lock order: publication → dynamic_tls → candidates → discovery tables.
            let mut current = self.dynamic_tls.write().unwrap_or_else(|e| e.into_inner());
            if let Some(fs) = &self.fed_state {
                let previous = current
                    .as_ref()
                    .map_or_else(|| fs.dial_initial_peers(), |tls| tls.peers.clone());
                let mut candidates = fs
                    .discovery
                    .candidates
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                candidates.reconcile_tailnet_policy(&previous.discovery, &dyn_tls.peers.discovery);
                let changed = previous.discovery.tailnet != dyn_tls.peers.discovery.tailnet;
                *current = Some(dyn_tls);
                drop(candidates);
                if changed {
                    fs.discovery.reset_tailnet_status();
                }
            } else {
                *current = Some(dyn_tls);
            }
        }
        drop(watch_db);
        if let Some(ref fs) = self.fed_state {
            fs.clear_initial_peers();
            let revocations = crate::pairing::store::revocations_for_db(&fs.db);
            revocations.register_token(&token);
            revocations.gc(rev);
        }
        if let Some(hashes) = hashes {
            *self.file_hashes.lock().unwrap_or_else(|e| e.into_inner()) = hashes;
        }
        if let Some(inputs) = inputs {
            *self.last_good.lock().unwrap_or_else(|e| e.into_inner()) = Some(inputs);
        }
        true
    }

    /// Publishes a policy-only generation when the committed store revision is ahead of the
    /// installed one: the last-good file inputs plus one fresh store snapshot. It reads no file
    /// and sends no systemd reload notification. Returns the installed revision when it
    /// published.
    pub fn publish_store(&self) -> Result<Option<u64>, AppError> {
        let _publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        self.publish_store_locked()
    }

    fn publish_store_locked(&self) -> Result<Option<u64>, AppError> {
        let (Some(fs), Some(inputs)) = (&self.fed_state, self.last_good()) else {
            return Ok(None);
        };
        let mut merged = inputs.peers.clone();
        merged.own_device_id =
            crate::pairing::ceremony::ed25519_device_id_from_cert(&inputs.certs[0])
                .ok()
                .map(|d| d.0);
        merged.admitted_clients = self.peers.lock().unwrap().admitted_clients.clone();
        {
            let conn = fs.db.lock().unwrap_or_else(|e| e.into_inner());
            let committed = crate::pairing::store::authority_revision(&conn)
                .map_err(|e| AppError::Internal(format!("pairing authority: {e}")))?;
            if committed <= self.installed_revision() {
                return Ok(None);
            }
            crate::pairing::store::merge_snapshot(&conn, &mut merged)
                .map_err(|e| AppError::Internal(format!("pairing authority: {e}")))?;
        }
        #[cfg(test)]
        Self::run_hook(&self.after_store_snapshot);
        let dyn_tls = self.build_from_inputs(&inputs, &merged)?;
        if !self.install(&merged, dyn_tls, None, None) {
            return Ok(None);
        }
        tracing::info!(
            "published pairing authority revision {}",
            merged.authority_revision
        );
        Ok(Some(merged.authority_revision))
    }

    /// Lifts a device block under the publication mutex, proving against the installed
    /// generation's parsed peers file that nothing is restored, then publishes the result.
    pub fn unblock_device(&self, device: &crate::pairing::auth::DeviceId) -> Result<u64, AppError> {
        let _publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let (Some(fs), Some(inputs)) = (&self.fed_state, self.last_good()) else {
            return Err(AppError::Internal(
                "no installed generation to prove an unblock against".into(),
            ));
        };
        #[cfg(test)]
        Self::run_hook(&self.during_unblock_proof);
        let revision = {
            let conn = fs.db.lock().unwrap_or_else(|e| e.into_inner());
            crate::pairing::store::unblock_device(&conn, device, &inputs.peers)
                .map_err(|e| AppError::OpDenied(e.to_string()))?
        };
        self.publish_store_locked()?;
        Ok(revision)
    }

    #[cfg(test)]
    fn run_hook(hook: &Mutex<Option<Arc<dyn Fn() + Send + Sync>>>) {
        let hook = hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn test_after_snapshot(&self) {
        let hook = self
            .after_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn read_certs(&self) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, AppError> {
        let cert_pem = std::fs::read(&self.cert_path).map_err(|e| {
            AppError::Internal(format!(
                "failed to read cert file {}: {e}",
                self.cert_path.display()
            ))
        })?;
        use rustls::pki_types::pem::PemObject;
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| AppError::Internal(format!("failed to parse cert pem: {e}")))?;
        if certs.is_empty() {
            return Err(AppError::Internal(
                "cert file contains 0 certificates".to_string(),
            ));
        }
        Ok(certs)
    }

    /// Reads every credential and CA file a generation needs.
    fn read_inputs(&self, peers: PeersMap) -> Result<FileInputs, AppError> {
        let certs = self.read_certs()?;
        let key_pem = std::fs::read(&self.key_path).map_err(|e| {
            AppError::Internal(format!(
                "failed to read key file {}: {e}",
                self.key_path.display()
            ))
        })?;
        let mut ca_pems = Vec::new();
        for peer in peers.ca_peers() {
            if let Some(ca_path) = &peer.ca {
                let pem = std::fs::read(ca_path).map_err(|e| {
                    AppError::Internal(format!("failed to read CA file {}: {e}", ca_path.display()))
                })?;
                ca_pems.push((peer.name.clone(), pem));
            }
        }
        let mut hub_pems = Vec::new();
        if let Some(hub) = &peers.hub {
            for bundle in hub.pattern_cas.values() {
                let pem = std::fs::read(bundle)
                    .map_err(|_| AppError::Internal("cannot read hub CA bundle".into()))?;
                hub_pems.push((bundle.clone(), pem));
            }
        }
        Ok(FileInputs {
            peers,
            certs,
            key_pem,
            ca_pems,
            hub_pems,
        })
    }

    /// Builds a generation's TLS state from retained file inputs and a store-merged policy.
    fn build_from_inputs(
        &self,
        inputs: &FileInputs,
        peers: &PeersMap,
    ) -> Result<DynamicTls, AppError> {
        let certs = inputs.certs.clone();
        let key_pem = &inputs.key_pem;

        use rustls::pki_types::pem::PemObject;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| AppError::Internal(format!("failed to parse key pem: {e}")))?;

        let cert_der = certs[0].to_vec();
        let candidate_identity = crate::node::node_name_from_cert(&cert_der)
            .map_err(|_| AppError::Internal("invalid node identity".to_string()))?;
        if self
            .node_identity
            .get_or_init(|| candidate_identity.clone())
            != &candidate_identity
        {
            tracing::warn!(target: "xmsg_reload", class = "identity_changed", "federation credential reload rejected");
            return Err(AppError::Internal(
                "node identity change refused".to_string(),
            ));
        }
        let cert_chain_der: Vec<Vec<u8>> = certs.iter().map(|c| c.to_vec()).collect();
        let key_der = key.secret_der().to_vec();

        let mut ca_anchors = HashMap::new();
        let mut new_peers = peers.clone();

        for (peer_name, ca_pem) in &inputs.ca_pems {
            let peer_name = peer_name.clone();
            let anchors = parse_ca_bundle_pem(ca_pem).map_err(|e| {
                AppError::Internal(format!(
                    "failed to parse CA bundle for peer '{peer_name}': {e}"
                ))
            })?;
            if anchors.is_empty() {
                return Err(AppError::Internal(format!(
                    "CA bundle for peer '{peer_name}' contains 0 certificates"
                )));
            }
            new_peers.update_ca_anchors(&peer_name, anchors.clone());
            new_peers.discovery_roots.insert(
                peer_name.clone(),
                ca_root_fingerprints(ca_pem).map_err(AppError::Internal)?,
            );
            ca_anchors.insert(peer_name, anchors);
        }

        if new_peers.hub.is_some() {
            for (bundle, pem) in &inputs.hub_pems {
                let anchors = parse_ca_bundle_pem(pem).map_err(AppError::Internal)?;
                if anchors.is_empty() {
                    return Err(AppError::Internal("empty hub CA bundle".into()));
                }
                new_peers.hub_bundles.insert(bundle.clone(), anchors);
            }
        }

        new_peers.generation_token = Arc::new(crate::pairing::store::GenerationToken::new(
            new_peers.authority_revision,
        ));
        let new_peers_arc = Arc::new(new_peers);

        // Validate key matches cert and build acceptor
        let acceptor = make_tls_acceptor(&certs, &key_der, new_peers_arc.clone())?;

        // Also validate client auth config with certs & key (ensures key matches cert)
        let mut validation_client_config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| AppError::Internal(format!("TLS config error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DummyServerCertVerifier))
        .with_client_auth_cert(certs, key)
        .map_err(|e| {
            AppError::Internal(format!("Client cert error (key does not match cert): {e}"))
        })?;
        validation_client_config.enable_sni = false;

        Ok(DynamicTls {
            cert_der,
            cert_chain_der,
            key_der,
            ca_anchors,
            acceptor,
            peers: new_peers_arc,
        })
    }

    pub fn start_watcher(self: Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        if let Some(ref fs) = self.fed_state {
            crate::pairing::service::attach_reloader(fs, &self);
        }
        tokio::spawn(async move {
            let mut interval_timer = tokio::time::interval(interval);
            interval_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval_timer.tick().await; // consume first immediate tick
            loop {
                interval_timer.tick().await;
                if let Some(ref fs) = self.fed_state {
                    let rt = crate::pairing::service::pairing_runtime(fs);
                    if !rt.service.is_startup_cancel_done() {
                        if let Err(e) = rt.service.attempt_startup_cancel(fs) {
                            tracing::warn!("pairing startup cancel retry failed: {e}");
                        }
                    }
                }
                if let Err(e) = self.check_and_reload() {
                    tracing::error!("federation credential reload check failed: {e}");
                }
                if let Err(e) = self.publish_store() {
                    tracing::error!("pairing store reconciliation failed: {e}");
                }
            }
        })
    }
}

type AttachmentWaiter = (
    String,
    usize,
    tokio::sync::oneshot::Sender<Result<Vec<u8>, AppError>>,
);
#[derive(Default)]
struct AttachmentQueries {
    pending: Mutex<HashMap<String, Vec<FedInboxItem>>>,
    waiting: Mutex<HashMap<String, AttachmentWaiter>>,
}

fn attachment_queries(fs: &FedState) -> Arc<AttachmentQueries> {
    type Registry = Vec<(
        std::sync::Weak<Mutex<rusqlite::Connection>>,
        Arc<AttachmentQueries>,
    )>;
    static QUERIES: std::sync::OnceLock<Mutex<Registry>> = std::sync::OnceLock::new();
    let mut registry = QUERIES.get_or_init(Mutex::default).lock().unwrap();
    registry.retain(|(db, _)| db.strong_count() > 0);
    if let Some((_, queries)) = registry
        .iter()
        .find(|(db, _)| db.ptr_eq(&Arc::downgrade(&fs.db)))
    {
        return queries.clone();
    }
    let queries = Arc::new(AttachmentQueries::default());
    registry.push((Arc::downgrade(&fs.db), queries.clone()));
    queries
}

impl AttachmentQueries {
    fn next_for(&self, peer: &str) -> Option<FedInboxItem> {
        let mut pending = self.pending.lock().ok()?;
        let queue = pending.get_mut(peer)?;
        (!queue.is_empty()).then(|| queue.remove(0))
    }
    fn forget(&self, query: &str) {
        self.waiting.lock().unwrap().remove(query);
        for queue in self.pending.lock().unwrap().values_mut() {
            queue.retain(
                |item| !matches!(item, FedInboxItem::Attachment {query:q,..} if q == query),
            );
        }
    }
}

#[derive(Deserialize)]
struct AttachmentRangeQuery {
    offset: Option<u64>,
    length: Option<usize>,
}

fn attachment_peer_row(
    fs: &FedState,
    peer: &str,
    item: &str,
    index: usize,
) -> Result<attachments::AttachmentRow, AppError> {
    let peers = fs.current_peers();
    let config = peers
        .get_peer_config(peer)
        .ok_or_else(|| AppError::UnknownPeer(peer.to_string()))?;
    let db = fs
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let row = attachments::get_row(&db, item, index)?
        .ok_or_else(|| AppError::NotFoundDetail("attachment not found".into()))?;
    if row.downstream != peer {
        return Err(AppError::Denied(
            "attachment is not readable by this peer".into(),
        ));
    }
    if row.expires_at <= storage::now_epoch_secs() {
        return Err(AppError::GoneDetail("attachment expired".into()));
    }
    // A reply range derives its send right from the original sender on this peer.
    let (replies, sender): (i64, Option<String>) = db
        .query_row(
            "SELECT count(*), CASE WHEN count(*) = 1 THEN m.return_session_id END
             FROM replies r LEFT JOIN messages m ON m.id = r.message_id AND m.return_host = ?2
             WHERE r.pushed_message_id = ?1",
            rusqlite::params![item, peer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(mail::internal)?;
    let right_op = if replies != 0 {
        crate::pairing::auth::Operation::Send
    } else {
        crate::pairing::auth::Operation::Reply
    };
    let res = crate::pairing::auth::Resource {
        target: None,
        principal: if peers.is_manual_peer(peer) {
            Some("*")
        } else {
            sender.as_deref()
        },
        body_bytes: 0,
        attachment_bytes: 0,
    };
    fs.authorize_peer_config_op(&peers, peer, &config, right_op, &res)?;
    Ok(row)
}

pub async fn serve_attachment_bytes(
    fs: &Arc<FedState>,
    peer: &str,
    item: &str,
    index: usize,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, AppError> {
    attachment_peer_row(fs, peer, item, index)?;
    if !fs
        .rate_limiter
        .check_and_consume(&format!("attach:{peer}"), None)
    {
        return Err(AppError::RateLimited(
            "attachment rate limit exceeded".into(),
        ));
    }
    crate::federated_attachments::ensure_attachment(fs, item, index).await?;
    let row = attachment_peer_row(fs, peer, item, index)?;
    let offset = usize::try_from(offset)
        .map_err(|_| AppError::BadRequest("attachment offset is too large".into()))?;
    let db = fs
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    attachments::raw_range(
        &db,
        &row,
        offset,
        Some(length),
        fs.max_body,
        storage::now_epoch_secs(),
    )
}

async fn fed_attachment_handler(
    State(fs): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    AxumPath((item, index)): AxumPath<(String, usize)>,
    Query(query): Query<AttachmentRangeQuery>,
) -> Result<Response, AppError> {
    let bytes = serve_attachment_bytes(
        &fs,
        &peer.name,
        &item,
        index,
        query.offset.unwrap_or(0),
        query.length.unwrap_or(fs.max_body),
    )
    .await?;
    Ok((
        StatusCode::OK,
        [("content-type", "application/octet-stream")],
        bytes,
    )
        .into_response())
}

async fn fed_attachment_answer_handler(
    State(fs): State<Arc<FedState>>,
    Extension(peer): Extension<Arc<AuthenticatedPeer>>,
    AxumPath(query): AxumPath<String>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, AppError> {
    let raw = headers
        .get("content-type")
        .is_some_and(|v| v == "application/octet-stream");
    let limit = if raw { fs.max_body } else { 4096 };
    if body.len() > limit {
        return Err(AppError::PayloadTooLarge {
            size: body.len(),
            limit,
        });
    }
    fs.current_peers().get_authenticated_peer_config(&peer)?;
    attachment_queries(&fs).answer(&query, &peer.name, &body, raw)?;
    Ok(StatusCode::OK.into_response())
}

fn decode_attachment_error(error: WireErrorResponse) -> AppError {
    match error.error.as_str() {
        "denied" | "op_denied" => AppError::Denied(error.detail),
        "gone" => AppError::GoneDetail(error.detail),
        "not_found" => AppError::NotFoundDetail(error.detail),
        "integrity" => AppError::Integrity(error.detail),
        "rate_limited" => AppError::RateLimited(error.detail),
        _ => AppError::Unavailable(error.detail),
    }
}

pub async fn fetch_attachment_chunk(
    fs: &FedState,
    upstream: &str,
    item: &str,
    index: usize,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, AppError> {
    let peers = fs.current_peers();
    let peer = peers
        .get_peer_config(upstream)
        .ok_or_else(|| AppError::UnknownPeer(upstream.into()))?;
    let length = length.min(fs.max_body);
    if peer.leaf {
        let queries = attachment_queries(fs);
        let query = ulid::Ulid::new().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        queries
            .waiting
            .lock()
            .unwrap()
            .insert(query.clone(), (peer.name.clone(), length, tx));
        queries
            .pending
            .lock()
            .unwrap()
            .entry(peer.name.clone())
            .or_default()
            .push(FedInboxItem::Attachment {
                query: query.clone(),
                item_id: item.into(),
                index,
                offset,
                length,
            });
        let _ = fs.notify_tx.send(peer.name.clone());
        struct Forget(Arc<AttachmentQueries>, String);
        impl Drop for Forget {
            fn drop(&mut self) {
                self.0.forget(&self.1);
            }
        }
        let _forget = Forget(queries, query);
        return tokio::time::timeout(Duration::from_secs(120), rx)
            .await
            .map_err(|_| AppError::Unavailable("attachment upstream did not answer".into()))?
            .map_err(|_| AppError::Unavailable("attachment upstream disconnected".into()))?;
    }
    let item_segment: String = item
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    let uri = format!("/fed/v2/attachments/{item_segment}/{index}?offset={offset}&length={length}");
    attachment_http(
        fs,
        &peer,
        "GET",
        &uri,
        Vec::new(),
        "application/octet-stream",
        length,
    )
    .await
}

async fn attachment_http(
    fs: &FedState,
    peer: &PeerConfig,
    method: &str,
    uri: &str,
    body: Vec<u8>,
    content_type: &str,
    success_limit: usize,
) -> Result<Vec<u8>, AppError> {
    let request = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls,
            authority,
        } = crate::discovery::dial::resolve_messaging_dial(fs, peer)
            .await?
            .into_direct()?;
        let (sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .map_err(|e| AppError::PeerUnreachable(e.to_string()))?;
        let mut sender = authority.sender(sender);
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = hyper::Request::builder()
            .method(method)
            .uri(uri)
            .header("host", &peer.name)
            .header("content-type", content_type)
            .body(http_body_util::Full::new(bytes::Bytes::from(body)))
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::PeerUnreachable(e.to_string()))?;
        let status = resp.status();
        use http_body_util::BodyExt;
        let bytes = http_body_util::Limited::new(
            resp.into_body(),
            if status.is_success() {
                success_limit
            } else {
                fs.max_body.max(4096)
            },
        )
        .collect()
        .await
        .map_err(|_| AppError::Integrity("attachment chunk exceeded requested bound".into()))?
        .to_bytes();
        if status.is_success() {
            Ok(bytes.to_vec())
        } else {
            Err(serde_json::from_slice::<WireErrorResponse>(&bytes)
                .map(decode_attachment_error)
                .unwrap_or_else(|_| {
                    AppError::Unavailable(format!("attachment upstream returned {status}"))
                }))
        }
    };
    tokio::time::timeout(Duration::from_secs(120), request)
        .await
        .map_err(|_| AppError::Unavailable("attachment request timed out".into()))?
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn answer_attachment_query(
    fs: &Arc<FedState>,
    peer_key: &str,
    query: &str,
    item: &str,
    index: usize,
    offset: u64,
    length: usize,
) {
    let answer = serve_attachment_bytes(fs, peer_key, item, index, offset, length).await;
    let (body, content_type) = match answer {
        Ok(bytes) => (bytes, "application/octet-stream"),
        Err(error) => {
            let (_, code) = error.code();
            (
                serde_json::to_vec(&json!({"error":code,"detail":error.to_string()}))
                    .unwrap_or_default(),
                "application/json",
            )
        }
    };
    let peers = fs.current_peers();
    let Some(peer) = peers.get(peer_key) else {
        return;
    };
    if let Err(error) = attachment_http(
        fs,
        peer,
        "POST",
        &format!("/fed/v2/attachment/{query}"),
        body,
        content_type,
        fs.max_body,
    )
    .await
    {
        tracing::warn!(peer=%peer_key,"attachment answer failed: {error}");
    }
}

fn attachment_expiry(fs: &FedState, created_at: i64) -> i64 {
    created_at.saturating_add(i64::try_from(fs.reply_ttl.as_secs()).unwrap_or(i64::MAX))
}

pub(crate) fn check_received_refs(
    fs: &FedState,
    item: &str,
    refs: &[AttachmentRef],
) -> Result<(), AppError> {
    if attachments::normalize_refs(refs, fs.max_attachment_bytes)? != refs {
        return Err(AppError::BadRequest(
            "attachment refs must be canonical".into(),
        ));
    }
    let db = fs
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let existing = storage::get_message(&db, item)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .is_some()
        || storage::get_reply_by_pushed_id(&db, item)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .is_some();
    if existing {
        let held: Vec<_> = attachments::list_rows(&db, item)?
            .into_iter()
            .map(|r| r.attachment)
            .collect();
        if held != refs {
            return Err(AppError::Conflict(
                "item already has different attachments".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn received_refs(
    fs: &FedState,
    db: &rusqlite::Connection,
    item: &str,
    refs: &[AttachmentRef],
    upstream: &str,
    downstream: &str,
    created_at: i64,
) -> Result<(), AppError> {
    if attachments::normalize_refs(refs, fs.max_attachment_bytes)? != refs {
        return Err(AppError::BadRequest(
            "attachment refs must be canonical".into(),
        ));
    }
    let held = attachments::list_rows(db, item)?;
    if !held.is_empty() {
        if held.iter().map(|row| &row.attachment).ne(refs.iter())
            || held.iter().any(|row| {
                row.upstream != upstream || (!downstream.is_empty() && row.downstream != downstream)
            })
        {
            return Err(AppError::Conflict(
                "item already has different attachment provenance".into(),
            ));
        }
        return Ok(());
    }
    attachments::insert_rows(
        db,
        item,
        refs,
        attachment_expiry(fs, created_at),
        upstream,
        downstream,
    )
}

fn attachment_egress(
    fs: &FedState,
    item: &str,
    refs: &[AttachmentRef],
    downstream: &str,
) -> Result<(), AppError> {
    let db = fs
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let held = attachments::list_rows(&db, item)?;
    if held.iter().map(|r| &r.attachment).ne(refs.iter()) {
        return Err(AppError::Conflict(
            "outbound attachment refs do not match item".into(),
        ));
    }
    db.execute(
        "UPDATE attachments SET downstream=?2 WHERE item_id=?1",
        rusqlite::params![item, downstream],
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

impl AttachmentQueries {
    fn answer(&self, query: &str, peer: &str, body: &[u8], raw: bool) -> Result<(), AppError> {
        let mut waiting = self.waiting.lock().unwrap();
        if !waiting
            .get(query)
            .is_some_and(|(asked, _, _)| asked == peer)
        {
            return Err(AppError::NotFoundDetail(
                "attachment query not found".into(),
            ));
        }
        let answer = if raw {
            if body.len() > waiting.get(query).unwrap().1 {
                Err(AppError::Integrity(
                    "attachment chunk exceeded requested bound".into(),
                ))
            } else {
                Ok(body.to_vec())
            }
        } else {
            let error: WireErrorResponse = serde_json::from_slice(body)
                .map_err(|_| AppError::BadRequest("invalid attachment answer".into()))?;
            Err(decode_attachment_error(error))
        };
        let (_, _, tx) = waiting.remove(query).unwrap();
        let _ = tx.send(answer);
        Ok(())
    }
}

struct ControlOwner {
    task: tokio::task::JoinHandle<()>,
    legacy: Arc<std::sync::atomic::AtomicBool>,
    next_legacy: Mutex<Instant>,
}
impl Drop for ControlOwner {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(crate) struct ControlWorker {
    _owner: Arc<ControlOwner>,
}
impl ControlWorker {
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) async fn stop_for_test(self) {
        let mut owner = match Arc::try_unwrap(self._owner) {
            Ok(owner) => owner,
            Err(_) => panic!("test worker has another owner"),
        };
        owner.task.abort();
        let _ = (&mut owner.task).await;
    }
    pub(crate) fn legacy(&self) -> bool {
        self._owner.legacy.load(Ordering::Relaxed)
    }
    pub(crate) fn legacy_delay(&self) -> Duration {
        let mut next = self._owner.next_legacy.lock().unwrap();
        let now = Instant::now();
        if *next > now {
            return *next - now;
        }
        *next = now + Duration::from_secs(3);
        Duration::ZERO
    }
}
pub(crate) fn spawn_control_worker(fs: Arc<FedState>, peer: String) -> ControlWorker {
    type Registry = Mutex<HashMap<(usize, String), std::sync::Weak<ControlOwner>>>;
    static WORKERS: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    let mut workers = WORKERS.get_or_init(Mutex::default).lock().unwrap();
    workers.retain(|_, worker| worker.strong_count() > 0);
    let key = (Arc::as_ptr(&fs.db) as usize, peer.clone());
    if let Some(owner) = workers.get(&key).and_then(std::sync::Weak::upgrade) {
        return ControlWorker { _owner: owner };
    }
    let legacy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let legacy_task = legacy.clone();
    let task = tokio::spawn(async move {
        let read_slots = crate::observe_fed::read_slots(&fs);
        let _scheduler = crate::observe_relay::keep_scheduler(&fs);
        let mut backoff =
            crate::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
        loop {
            let peers = fs.current_peers();
            if peers.get(&peer).is_none_or(PeerConfig::is_observe_only) {
                return;
            }
            let advertise = peers.reverse_observe.leaf_enabled;
            match get_federated_inbox_witnessed(&fs, &peers, &peer, 30, Some(true), advertise).await
            {
                Ok((Some(FedInboxItem::Observe { request }), Some(witness))) => {
                    backoff.reset();
                    crate::observe_relay::spawn_answer(
                        &fs,
                        &peer,
                        peers,
                        witness,
                        request,
                        &read_slots,
                    )
                    .await;
                }
                Ok((Some(item), _)) => {
                    if matches!(&item, FedInboxItem::Message(_)) {
                        legacy_task.store(true, Ordering::Relaxed);
                        tracing::debug!(peer=%peer,"peer returned a message to control-only inbox; use legacy inbox");
                        return;
                    }
                    backoff.reset();
                    spawn_control_answer(&fs, &peer, item);
                }
                Ok((None, _)) => backoff.reset(),
                Err(AppError::BadRequest(_)) => {
                    legacy_task.store(true, Ordering::Relaxed);
                    return;
                }
                Err(AppError::OpDenied(_) | AppError::Denied(_) | AppError::UnknownPeer(_)) => {
                    return
                }
                Err(_) => tokio::time::sleep(backoff.delay()).await,
            }
        }
    });
    let owner = Arc::new(ControlOwner {
        task,
        legacy,
        next_legacy: Mutex::new(Instant::now()),
    });
    workers.insert(key, Arc::downgrade(&owner));
    ControlWorker { _owner: owner }
}
pub(crate) fn spawn_control_answer(fs: &Arc<FedState>, peer: &str, item: FedInboxItem) {
    let fs = fs.clone();
    let peer = peer.to_string();
    match item {
        FedInboxItem::Attachment {
            query,
            item_id,
            index,
            offset,
            length,
        } => {
            tokio::spawn(async move {
                answer_attachment_query(&fs, &peer, &query, &item_id, index, offset, length).await;
            });
        }
        FedInboxItem::List {
            query,
            v,
            read_only,
            origin,
            filter,
        } => {
            tokio::spawn(async move {
                answer_list_query_mode(
                    &fs,
                    &peer,
                    &query,
                    v.unwrap_or(1),
                    read_only,
                    origin.as_deref(),
                    filter.as_ref(),
                )
                .await;
            });
        }
        FedInboxItem::Observe { .. } | FedInboxItem::Message(_) => {}
    }
}

#[cfg(test)]
mod principal_tests;

#[cfg(test)]
mod attachment_query_tests {
    use super::*;

    fn waiting(
        queries: &AttachmentQueries,
        query: &str,
        length: usize,
    ) -> tokio::sync::oneshot::Receiver<Result<Vec<u8>, AppError>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        queries
            .waiting
            .lock()
            .unwrap()
            .insert(query.into(), ("origin".into(), length, tx));
        rx
    }

    #[tokio::test]
    async fn attachment_answer_is_bound_to_asked_peer_and_consumed_once() {
        let queries = AttachmentQueries::default();
        let mut rx = waiting(&queries, "q", 4);
        assert!(matches!(
            queries.answer("q", "other", b"body", true),
            Err(AppError::NotFoundDetail(_))
        ));
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        queries.answer("q", "origin", b"body", true).unwrap();
        assert_eq!(rx.await.unwrap().unwrap(), b"body");
        assert!(matches!(
            queries.answer("q", "origin", b"body", true),
            Err(AppError::NotFoundDetail(_))
        ));
    }

    #[tokio::test]
    async fn attachment_answer_bound_and_upstream_errors_reach_waiter() {
        let queries = AttachmentQueries::default();
        let rx = waiting(&queries, "large", 3);
        queries.answer("large", "origin", b"body", true).unwrap();
        assert!(matches!(rx.await.unwrap(), Err(AppError::Integrity(_))));
        let rx = waiting(&queries, "gone", 1);
        queries
            .answer(
                "gone",
                "origin",
                br#"{"error":"gone","detail":"expired"}"#,
                false,
            )
            .unwrap();
        assert!(matches!(rx.await.unwrap(), Err(AppError::GoneDetail(_))));
    }

    #[tokio::test]
    async fn forgetting_attachment_query_removes_pending_and_waiter() {
        let queries = AttachmentQueries::default();
        let rx = waiting(&queries, "q", 4);
        queries.pending.lock().unwrap().insert(
            "origin".into(),
            vec![FedInboxItem::Attachment {
                query: "q".into(),
                item_id: "item".into(),
                index: 0,
                offset: 0,
                length: 4,
            }],
        );
        queries.forget("q");
        assert!(queries.next_for("origin").is_none());
        assert!(rx.await.is_err());
        assert!(queries.waiting.lock().unwrap().is_empty());
    }

    #[test]
    fn empty_attachment_refs_leave_legacy_wire_unchanged() {
        let original = json!({"v":2,"id":"item","origin":{"label":"cli","node":"origin"},"to":{"ref":"target"},"body":"text","thread_id":"item","created_at":1});
        let envelope = FedEnvelope {
            v: 2,
            id: "item".into(),
            origin: storage::Origin::anonymous("cli", "origin"),
            to: FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "target".into(),
            },
            body: "text".into(),
            thread_id: "item".into(),
            created_at: 1,
            forwarded: None,
            attachments: Vec::new(),
        };
        let value = serde_json::to_value(&envelope).unwrap();
        assert!(value.get("attachments").is_none());
        let restored: FedEnvelope = serde_json::from_value(value.clone()).unwrap();
        assert!(restored.attachments.is_empty());
        assert_eq!(serde_json::to_value(restored).unwrap(), value);
        assert_eq!(original, value);
    }
}

#[cfg(test)]
#[path = "fed_observe_config_tests.rs"]
mod observe_config_tests;

#[cfg(test)]
pub(crate) fn test_fed(state: &crate::http::AppState) -> FedState {
    locator_readonly_tests::fed(state)
}

#[cfg(test)]
mod locator_readonly_tests {
    use super::*;
    pub(super) fn fed(state: &crate::http::AppState) -> FedState {
        FedState {
            discovery: Arc::new(crate::discovery::state::State::default()),
            node_name: state.node_name.clone(),
            peers: Arc::new(PeersMap::empty()).into(),
            cert_der: Vec::new(),
            cert_chain_der: Vec::new(),
            key_der: Vec::new(),
            rate_limiter: Arc::new(RateLimiter::new(100, 100)),
            db: state.db.clone(),
            sessions_dirs: state.sessions_dirs.clone(),
            agy_config: state.agy_config.clone(),
            agy_store: state.agy_store.clone(),
            pi_store: state.pi_store.clone(),
            pi_notify_tx: state.pi_notify_tx.clone(),
            svc_store: state.svc_store.clone(),
            svc_notify_tx: state.svc_notify_tx.clone(),
            notify_tx: state.notify_tx.clone(),
            max_body: state.max_body,
            max_attachment_bytes: state.max_attachment_bytes,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Arc::new(std::sync::RwLock::new(None)),
            reply_ttl: state.reply_ttl,
            list_queries: ListQueries::default(),
            plugin_snapshot_cache: Default::default(),
        }
    }
    #[tokio::test]
    async fn a_parked_instance_lists_only_its_subagents_within_the_reply_ttl() {
        let (_dir, state) = crate::locator::tests::fixture();
        let fs = fed(&state);
        let now = crate::storage::now_epoch_secs();
        let ttl = fs.reply_ttl.as_secs() as i64;
        {
            let db = fs.db.lock().unwrap();
            crate::storage::mark_live(&db, "parked-parent", "claude", now - 60).unwrap();
            for (agent, stopped) in [("recent", now - 120), ("stale", now - 2 * ttl)] {
                db.execute(
                    "INSERT INTO subagents (parent, agent_id, bound_at, last_active, stopped_at) \
                     VALUES ('parked-parent', ?1, ?2, ?2, ?2)",
                    rusqlite::params![agent, stopped],
                )
                .unwrap();
            }
        }
        let (entries, truncated) =
            listing_for_peer(&fs, &PeerConfig::default(), true, true, false, false, None)
                .await
                .unwrap();
        assert!(!truncated);
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains(&"parked-parent"), "{ids:?}");
        assert!(ids.contains(&"parked-parent/recent"), "{ids:?}");
        assert!(!ids.contains(&"parked-parent/stale"), "{ids:?}");
    }

    #[tokio::test]
    async fn read_only_federated_list_does_not_reconcile_or_purge() {
        let (_dir, state) = crate::locator::tests::fixture();
        let fs = fed(&state);
        {
            let db = fs.db.lock().unwrap();
            db.execute(
                "INSERT INTO instance_seen(id,harness,last_live) VALUES ('expired','pi',1)",
                [],
            )
            .unwrap();
            db.execute("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at,active) VALUES ('cwd-holder','/fixture',0,'unknown',1,'cwd-source','/PRIVATE_CWD',1,0)",[]).unwrap();
            let now = crate::storage::now_epoch_secs();
            db.execute(
                "INSERT INTO plugin_sessions (address, conn, harness, session, registered_at, pid, reg) VALUES ('active-plugin','conn','hermes','plugin',?1,1,'')",
                [now],
            )
            .unwrap();
            db.execute(
                "INSERT INTO session_context VALUES ('active-plugin','hermes','active-plugin',?1,?2,1)",
                rusqlite::params![now, r#"{"branch":"shared-branch","task":"private-task"}"#],
            )
            .unwrap();
            db.execute(
                "INSERT INTO session_context_mask VALUES ('federation','task')",
                [],
            )
            .unwrap();
            crate::locator::record(
                &db,
                "expired",
                "pi",
                "native",
                Some(&crate::locator::Environment {
                    kind: crate::locator::EnvironmentKind::Tmux,
                    reference: Some("PRIVATE_PANE".into()),
                }),
            )
            .unwrap();
        }
        let before = fs.db.lock().unwrap().total_changes();
        let (entries, _) =
            listing_for_peer(&fs, &PeerConfig::default(), true, false, false, true, None)
                .await
                .unwrap();
        assert!(
            entries.iter().any(|r| r.id == "expired"),
            "read-only federation purged the registered history"
        );
        assert_eq!(
            fs.db.lock().unwrap().total_changes(),
            before,
            "read-only federation mutated the database"
        );
        let context = entries
            .iter()
            .find(|entry| entry.id == "active-plugin")
            .unwrap()
            .context
            .as_ref()
            .unwrap();
        assert_eq!(context.fields.branch.as_deref(), Some("shared-branch"));
        assert!(context.fields.task.is_none());
        let json = serde_json::to_string(&entries).unwrap();
        for secret in [
            "native_id",
            "env",
            "PRIVATE_PANE",
            "PRIVATE_CWD",
            "private-task",
        ] {
            assert!(!json.contains(secret), "federated locator leaked {secret}");
        }
    }
    #[test]
    fn a_listing_is_cut_live_first_then_newest_to_its_limit_and_bytes() {
        let entry = |id: usize, live: bool| FedListEntry {
            witness: None,
            id: format!("e{id}"),
            kind: "instance".into(),
            harness: None,
            label: None,
            status: if live { "live" } else { "parked" }.into(),
            user: "u".into(),
            registered_at: live.then_some(id as i64),
            last_seen: (!live).then_some(id as i64),
            context: None,
            label_source: None,
            label_revision: None,
            label_shadowed: None,
            tags: Vec::new(),
        };
        let all: Vec<FedListEntry> = (0..10).map(|i| entry(i, i < 2)).collect();
        let ids = |es: &[FedListEntry]| es.iter().map(|e| e.id.clone()).collect::<Vec<_>>();

        let mut es = all.clone();
        assert!(!cap_listing(&mut es, Some(10), usize::MAX));
        assert_eq!(ids(&es), ids(&all), "an answer within bounds is untouched");

        let mut es = all.clone();
        assert!(cap_listing(&mut es, Some(4), usize::MAX));
        assert_eq!(ids(&es), ["e1", "e0", "e9", "e8"]);

        let one = serde_json::to_vec(&all[0]).unwrap().len() + 1;
        let mut es = all.clone();
        assert!(cap_listing(&mut es, None, 3 * one + 2));
        assert_eq!(ids(&es), ["e1", "e0", "e9"]);
    }

    #[test]
    fn a_cut_entries_array_stays_within_max_bytes_plus_one() {
        let all: Vec<FedListEntry> = (0..100)
            .map(|i| FedListEntry {
                witness: None,
                id: format!("e{}", "x".repeat(i % 7)),
                kind: "instance".into(),
                harness: None,
                label: None,
                status: "parked".into(),
                user: "u".into(),
                registered_at: None,
                last_seen: Some(i as i64),
                context: None,
                label_source: None,
                label_revision: None,
                label_shadowed: None,
                tags: Vec::new(),
            })
            .collect();
        for max in 900..1100 {
            let mut es = all.clone();
            assert!(cap_listing(&mut es, None, max));
            let array = serde_json::to_vec(&es).unwrap().len();
            assert!(array <= max + 1, "{array} bytes for a cap of {max}");
        }
    }

    fn park(fs: &FedState, n: usize) {
        let db = fs.db.lock().unwrap();
        let now = crate::storage::now_epoch_secs();
        for i in 0..n {
            crate::storage::mark_live(
                &db,
                &format!("parked-{i:03}"),
                "claude",
                now - 60 - i as i64,
            )
            .unwrap();
        }
    }

    #[tokio::test]
    async fn the_server_honours_the_askers_limit() {
        let (_dir, state) = crate::locator::tests::fixture();
        let fs = fed(&state);
        park(&fs, 30);
        let filter = ListFilter {
            status: Some("inactive".into()),
            limit: Some(5),
            ..ListFilter::default()
        };
        let (entries, truncated) = listing_for_peer(
            &fs,
            &PeerConfig::default(),
            true,
            true,
            false,
            false,
            Some(&filter),
        )
        .await
        .unwrap();
        assert!(truncated);
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "parked-000",
                "parked-001",
                "parked-002",
                "parked-003",
                "parked-004"
            ]
        );
    }

    #[tokio::test]
    async fn the_server_clamps_an_askers_max_bytes_to_its_own_max_body() {
        let (_dir, state) = crate::locator::tests::fixture();
        let mut fs = fed(&state);
        fs.max_body = 2000;
        park(&fs, 100);
        let filter = ListFilter {
            max_bytes: Some(usize::MAX),
            ..ListFilter::default()
        };
        let (entries, truncated) = listing_for_peer(
            &fs,
            &PeerConfig::default(),
            true,
            true,
            false,
            false,
            Some(&filter),
        )
        .await
        .unwrap();
        assert!(truncated);
        let array = serde_json::to_vec(&entries).unwrap().len();
        assert!(array <= 2001, "{array} bytes over a 2000-byte max_body");
    }

    #[test]
    fn a_v4_filter_rides_the_query_string() {
        let f = ListFilter {
            status: Some("inactive".into()),
            within: Some(60),
            name: Some("a b&c".into()),
            limit: Some(5),
            ..ListFilter::default()
        };
        assert_eq!(f.query(), "&status=inactive&within=60&name=a+b%26c&limit=5");
        assert_eq!(ListFilter::default().query(), "");
    }

    #[test]
    fn direct_and_mailbox_queries_carry_the_read_only_flag() {
        assert_eq!(
            list_request_uri(true),
            "/fed/v2/sessions?v=2&read_only=true",
            "direct locator lost read-only flag"
        );
        assert_eq!(list_request_uri(false), "/fed/v2/sessions?v=3");
        let queries = ListQueries::default();
        let (id, _rx) = queries.ask("peer", true, None, None);
        let (query, read_only, origin, filter) = queries.next_for("peer").unwrap();
        assert_eq!(query, id);
        assert!(read_only, "mailbox locator lost read-only flag");
        let wire = serde_json::to_value(FedInboxItem::List {
            query,
            v: Some(2),
            read_only,
            origin,
            filter,
        })
        .unwrap();
        assert_eq!(wire["read_only"], true);
        let decoded: FedInboxItem = serde_json::from_value(wire).unwrap();
        assert!(matches!(
            decoded,
            FedInboxItem::List {
                read_only: true,
                ..
            }
        ));
    }

    async fn known_leaf_is_located_through_its_mailbox(peers: PeersMap, lookup: &str) {
        let (_dir, mut state) = crate::locator::tests::fixture();
        let expected_peer = peers
            .get_peer_config(lookup)
            .expect("fixture node is known")
            .name;
        let mut federation = fed(&state);
        federation.peers = Arc::new(peers).into();
        let federation = Arc::new(federation);
        state.fed_state = Some(federation.clone());
        // The leaf is connected: its inbox poll is in flight while the query is asked.
        let _poll = federation.list_queries.poll_started(&expected_peer);
        let mut notified = federation.notify_tx.subscribe();
        let query = crate::locator::Query {
            address: Some(format!("remote-session@{lookup}")),
            label: None,
            detail: true,
        };
        let mut locating =
            tokio::spawn(async move { crate::locator::locate(&state, &query).await.unwrap() });
        tokio::select! {
            note=notified.recv()=>assert_eq!(note.unwrap(),expected_peer),
            completed=&mut locating=>panic!("known locator peer must dispatch its read-only list query: {:?}",completed),
        }
        let (query_id, read_only, ..) = federation
            .list_queries
            .next_for(&expected_peer)
            .expect("locator must ask the known leaf");
        assert!(read_only, "known-node lookup must keep the read-only flag");
        assert!(federation.list_queries.answer(
            &query_id,
            &expected_peer,
            FedListAnswer::Ok {
                v: None,
                entries: vec![FedListEntry {
                    witness: None,
                    id: "remote-session".into(),
                    kind: "instance".into(),
                    harness: Some("codex".into()),
                    label: Some("remote".into()),
                    status: "live".into(),
                    user: "person".into(),
                    registered_at: Some(1),
                    last_seen: None,
                    context: None,
                    label_source: None,
                    label_revision: None,
                    label_shadowed: None,
                    tags: Vec::new(),
                }],
                truncated: false,
            },
            "person".into()
        ));
        let result = locating.await.unwrap();
        assert_eq!(
            result.locators.len(),
            1,
            "known locator peer answer was discarded"
        );
        assert!(result.nodes.iter().all(|n| n.status == "ok"));
        let item = &result.locators[0];
        assert_eq!(item.recipient.node, expected_peer);
        assert_eq!(item.native_id, None);
        assert_eq!(item.env, None);
        assert_eq!(item.cwd, None);
        assert_eq!(item.resume, None);
    }

    #[tokio::test(start_paused = true)]
    async fn locate_resolves_a_pinned_peers_canonical_name_to_its_configured_alias() {
        let pin = "ab".repeat(32);
        let canonical = crate::node::node_name_from_pin(&pin).unwrap();
        let peers=PeersMap::load_from_json(&serde_json::json!({"peers":{"laptop":{"address":"127.0.0.1:1","pin":pin,"allow":["list"],"leaf":true}}}).to_string()).unwrap();
        assert_eq!(peers.key_for(&canonical), Some("laptop"));
        known_leaf_is_located_through_its_mailbox(peers, &canonical).await;
    }

    #[tokio::test(start_paused = true)]
    async fn locate_resolves_a_legitimately_admitted_dynamic_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        std::fs::write(&ca_path, ca.self_signed(&key).unwrap().pem()).unwrap();
        let uri = "spiffe://locator.invalid/host/desktop/user/person";
        let mut leaf = rcgen::CertificateParams::default();
        leaf.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().unwrap())];
        leaf.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let leaf = leaf
            .signed_by(
                &rcgen::KeyPair::generate().unwrap(),
                &rcgen::Issuer::from_params(&ca, &key),
            )
            .unwrap();
        let pattern = "spiffe://locator.invalid/host/*/user/*";
        let peers=PeersMap::load_from_json(&serde_json::json!({"peers":{},"hub":{"patterns":[{"pattern":pattern,"ca":ca_path}],"rules":[{"pattern":pattern,"allow":["list"],"leaf":true}]}}).to_string()).unwrap();
        peers
            .resolve_incoming_peer(leaf.der(), &[])
            .expect("signed fixture leaf must be admitted through production resolver");
        assert!(peers.contains_name("person.desktop"));
        assert!(peers.keys().next().is_none());
        known_leaf_is_located_through_its_mailbox(peers, "person.desktop").await;
    }

    #[test]
    fn federated_error_decoding_preserves_no_listener_not_found_and_gone() {
        let no_listener = decode_federated_send_error(
            StatusCode::NOT_FOUND,
            WireErrorResponse {
                error: "no_listener".into(),
                detail: "no live listener matches 'genie-support'".into(),
            },
            1024,
        );
        assert_eq!(no_listener.code(), (StatusCode::NOT_FOUND, "no_listener"));

        let not_found = decode_federated_send_error(
            StatusCode::NOT_FOUND,
            WireErrorResponse {
                error: "not_found".into(),
                detail: "no live recipient matches 'unknown'".into(),
            },
            1024,
        );
        assert_eq!(not_found.code(), (StatusCode::NOT_FOUND, "not_found"));

        let gone = decode_federated_send_error(
            StatusCode::GONE,
            WireErrorResponse {
                error: "gone".into(),
                detail: "pi-exited".into(),
            },
            1024,
        );
        assert_eq!(gone.code(), (StatusCode::GONE, "gone"));
    }

    #[tokio::test]
    async fn listing_for_peer_respects_targets_visibility_and_version_for_label_details() {
        let (_dir, state) = crate::locator::tests::fixture();
        let fs = fed(&state);

        let inst_id = "11111111-1111-4111-8111-111111111111";
        let svc_name = "shadowed-svc";
        let pid = std::process::id();
        let starttime = match crate::process::probe_starttime(&state.agy_config.proc_root, pid) {
            Ok(crate::process::StartTimeProbe::Known(st)) => st,
            other => panic!("expected Known starttime for self pid, got {other:?}"),
        };
        state.pi_store.write().unwrap().insert(
            inst_id.into(),
            crate::pi::PiSessionInfo {
                session_id: inst_id.into(),
                name: Some(svc_name.into()),
                pid,
                starttime: starttime.clone(),
                cwd: String::new(),
                registered_at: 10,
                reg: "reg-1".into(),
            },
        );
        state.svc_store.write().unwrap().insert(
            svc_name.into(),
            crate::svc::SvcSessionInfo {
                session_id: svc_name.into(),
                name: svc_name.into(),
                pid,
                starttime,
                cwd: String::new(),
                registered_at: 10,
                token: 1,
                liveness: None,
            },
        );
        {
            let conn = fs.db.lock().unwrap();
            crate::labels::register_with(
                &conn,
                "pi",
                inst_id,
                "reg-1",
                crate::labels::Launch {
                    launcher: Some(svc_name),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        }

        let open_peer = PeerConfig {
            name: "p".into(),
            targets: None,
            ..PeerConfig::default()
        };
        let (v5_entries, _) = listing_for_peer(&fs, &open_peer, true, true, true, false, None)
            .await
            .unwrap();
        let inst = v5_entries.iter().find(|e| e.id == inst_id).unwrap();
        assert_eq!(inst.label_source.as_deref(), Some("launch"));
        assert_eq!(inst.label_revision, Some(1));
        assert_eq!(inst.label_shadowed, Some(true));

        let scoped_peer = PeerConfig {
            name: "p".into(),
            targets: Some([inst_id.to_string()].into_iter().collect()),
            ..PeerConfig::default()
        };
        let (scoped_entries, _) =
            listing_for_peer(&fs, &scoped_peer, true, true, true, false, None)
                .await
                .unwrap();
        let inst_scoped = scoped_entries.iter().find(|e| e.id == inst_id).unwrap();
        assert_eq!(inst_scoped.label_source.as_deref(), Some("launch"));
        assert_eq!(inst_scoped.label_revision, Some(1));
        assert_eq!(inst_scoped.label_shadowed, None);

        let (v4_entries, _) = listing_for_peer(&fs, &open_peer, true, true, false, false, None)
            .await
            .unwrap();
        let inst_v4 = v4_entries.iter().find(|e| e.id == inst_id).unwrap();
        assert_eq!(inst_v4.label_source, None);
        assert_eq!(inst_v4.label_revision, None);
        assert_eq!(inst_v4.label_shadowed, None);
    }
}

#[cfg(test)]
#[path = "pairing/publish_tests.rs"]
mod pairing_publish_tests;
