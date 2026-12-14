//! Discovery: candidate addresses learned from local sources.
//!
//! A candidate is only an address. It never admits, names or routes a peer: whoever answers at
//! it must still prove an identity in the federation handshake.

pub mod dial;
#[cfg(feature = "mdns")]
pub mod mdns;
pub mod state;
pub mod tailnet;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

/// The longest a candidate lives without a fresh sighting.
pub const MAX_TTL_SECS: u64 = 600;
/// A LAN announcer can flood, so the mDNS source keeps at most this many candidates.
pub const MDNS_CAP: usize = 64;
/// Total candidates retained across all compiled discovery sources.
pub const GLOBAL_CANDIDATE_CAP: usize = 64;
/// Bounded announcement window after a local discoverable activation.
pub const ANNOUNCE_WINDOW_SECS: u64 = 120;
/// Handle, service-instance and target-hostname rotation interval during announcement.
pub const HANDLE_ROTATE_SECS: u64 = 30;
/// Handshake concurrency, per-handshake timeout and resolution budget bounds.
pub const MAX_PAIRING_HANDSHAKES: usize = 4;
pub const PAIRING_HANDSHAKE_TIMEOUT_SECS: u64 = 2;
pub const RESOLVE_BUDGET_SECS: u64 = 8;

/// Controls when an enabled discovery source advertises this node (`discovery.announce`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnounceMode {
    /// Browse-only at rest; announces only during a bounded local-activation window (120 s).
    #[default]
    Timed,
    /// Never announce; browse only.
    BrowseOnly,
    /// Announce continuously (human-only loosening; surfaces a standing doctor warning).
    Always,
}

/// The peers file's top-level `discovery` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub mdns: Option<MdnsConfig>,
    pub tailnet: Option<tailnet::TailnetConfig>,
    pub announce: AnnounceMode,
    pub ttl_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mdns: None,
            tailnet: None,
            announce: AnnounceMode::Timed,
            ttl_secs: MAX_TTL_SECS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdnsConfig {
    #[serde(default = "yes")]
    pub browse: bool,
    #[serde(default = "yes")]
    pub announce: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    mdns: Option<MdnsConfig>,
    #[serde(default, deserialize_with = "deserialize_tailnet_config")]
    tailnet: Option<tailnet::TailnetConfig>,
    #[serde(default)]
    announce: AnnounceMode,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

fn deserialize_tailnet_config<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<tailnet::TailnetConfig>, D::Error> {
    tailnet::TailnetConfig::deserialize(decoder).map(Some)
}

/// An entry may omit `address` only when it names one exact identity (an exact-SPKI pin, or a
/// CA entry with one concrete URI) and an enabled source can find it.
pub(crate) fn permits_address_omission(exact_identity: bool, source_enabled: bool) -> bool {
    exact_identity && source_enabled
}

impl Config {
    /// Parses and validates the `discovery` value; `null` (the key absent) is discovery off.
    pub fn parse(value: serde_json::Value) -> Result<Self, String> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let raw: RawConfig =
            serde_json::from_value(value).map_err(|e| format!("invalid 'discovery': {e}"))?;
        let ttl_secs = raw.ttl_secs.unwrap_or(MAX_TTL_SECS);
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(format!(
                "'discovery.ttl_secs' must be between 1 and {MAX_TTL_SECS}"
            ));
        }
        if let Some(tailnet) = &raw.tailnet {
            tailnet.validate(ttl_secs)?;
        }
        let config = Self {
            mdns: raw.mdns,
            tailnet: raw.tailnet,
            announce: raw.announce,
            ttl_secs,
        };
        if config.configured(Source::Mdns) && !config.source_enabled(Source::Mdns) {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "'discovery.mdns' is configured, but mDNS is not compiled into this build"
                )
            });
        }
        Ok(config)
    }

    /// Effective announce posture for mDNS (`mdns.announce: false` maps to `BrowseOnly`).
    pub fn mdns_announce_mode(&self) -> AnnounceMode {
        match self.mdns {
            Some(m) if !m.announce => AnnounceMode::BrowseOnly,
            Some(_) => self.announce,
            None => AnnounceMode::BrowseOnly,
        }
    }

    /// The peers file turns this source on.
    pub fn configured(&self, source: Source) -> bool {
        match source {
            Source::Tailnet => self.tailnet.as_ref().is_some_and(|config| config.enabled),
            Source::Mdns => self
                .mdns
                .is_some_and(|m| m.browse || self.mdns_announce_mode() != AnnounceMode::BrowseOnly),
        }
    }

    /// The source is configured on and compiled into this build.
    pub fn source_enabled(&self, source: Source) -> bool {
        match source {
            Source::Mdns => self.configured(source) && cfg!(feature = "mdns"),
            Source::Tailnet => self.configured(source),
        }
    }

    pub fn any_source_enabled(&self) -> bool {
        self.source_enabled(Source::Mdns) || self.source_enabled(Source::Tailnet)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Mdns,
    Tailnet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub source: Source,
    /// Opaque announcer id (TXT `id`). Never names or keys a presence.
    pub hint: Option<String>,
    /// Optional untrusted root-selection hint; mDNS supplies None.
    pub root_fp: Option<[u8; 32]>,
    pub seen_at: Instant,
    pub expires_at: Instant,
    /// Assigned by the table when a tailnet row is first inserted.
    pub insertion_gen: u64,
}

/// Plain data, no clock, no I/O; every method takes `now`.
#[derive(Debug, Default)]
pub struct CandidateTable {
    entries: HashMap<(Source, SocketAddr), Candidate>,
    tailnet_snapshot_gen: u64,
}

impl CandidateTable {
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.entries.keys().map(|(_, addr)| *addr).collect()
    }
}

/// Shared handle to the candidate table.
pub type SharedCandidates = std::sync::Arc<std::sync::RwLock<CandidateTable>>;

/// Loopback, unspecified, multicast and link-local (IPv4 169.254/16, IPv6 fe80::/10) addresses
/// are never candidates. A link-local address needs a scope id to be dialled, and none is kept.
pub fn acceptable_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || link_local)
}

impl CandidateTable {
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn inject_for_test(&mut self, candidate: Candidate) {
        self.entries
            .insert((candidate.source, candidate.addr), candidate);
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or refresh by (source, addr). A refresh replaces hint/root_fp and extends expires_at.
    /// Refused (returns false): loopback, unspecified, multicast, IPv6 link-local, already-expired.
    /// At capacity, reclaim a borrowed slot or replace the oldest row from this source.
    pub fn upsert(&mut self, mut c: Candidate, now: Instant) -> bool {
        if !acceptable_ip(c.addr.ip()) || c.addr.port() == 0 || c.expires_at <= now {
            return false;
        }
        self.expire(now);
        let key = (c.source, c.addr);
        if let Some(existing) = self.entries.get_mut(&key) {
            c.insertion_gen = existing.insertion_gen;
            *existing = c;
            return true;
        }
        if self.entries.len() == GLOBAL_CANDIDATE_CAP {
            let own_count = self
                .entries
                .keys()
                .filter(|(source, _)| *source == c.source)
                .count();
            let reclaim = own_count < GLOBAL_CANDIDATE_CAP / 2;
            let oldest = self
                .entries
                .values()
                .filter(|entry| (entry.source != c.source) == reclaim)
                .min_by_key(|entry| (entry.seen_at, entry.addr))
                .map(|entry| (entry.source, entry.addr));
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        if c.source == Source::Tailnet {
            c.insertion_gen = self.advance_tailnet_gen();
        }
        self.entries.insert(key, c);
        true
    }

    fn advance_tailnet_gen(&mut self) -> u64 {
        self.tailnet_snapshot_gen = self
            .tailnet_snapshot_gen
            .checked_add(1)
            .expect("tailnet generation exhausted");
        self.tailnet_snapshot_gen
    }

    pub(crate) fn is_current(&self, copied: &Candidate, now: Instant) -> bool {
        copied.source != Source::Tailnet
            || (copied.expires_at > now
                && self
                    .entries
                    .get(&(copied.source, copied.addr))
                    .is_some_and(|live| {
                        live.insertion_gen == copied.insertion_gen && live.expires_at > now
                    }))
    }

    /// Idempotent; true only when an entry was removed.
    pub fn remove(&mut self, source: Source, addr: SocketAddr) -> bool {
        self.entries.remove(&(source, addr)).is_some()
    }

    /// Interface change / source restart: keep only this source's entries the predicate accepts.
    pub fn retain_source(&mut self, source: Source, mut keep: impl FnMut(&Candidate) -> bool) {
        self.entries.retain(|k, c| k.0 != source || keep(c));
    }

    /// Source stopped (config off): drop all its entries.
    pub fn clear_source(&mut self, source: Source) {
        self.retain_source(source, |_| false);
    }

    /// Drops expired entries; called on the reconcile tick. Readers below also filter by `now`.
    pub fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, c| c.expires_at > now);
    }

    /// Eligibility for a rule: root_fp == Some(rule_root) or root_fp == None, unexpired.
    /// Order: hinted first, then newest seen_at.
    pub fn eligible(&self, rule_root: &[u8; 32], now: Instant) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = self
            .live(now)
            .filter(|c| c.root_fp.is_none_or(|fp| &fp == rule_root))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.hint
                .is_some()
                .cmp(&a.hint.is_some())
                .then(b.seen_at.cmp(&a.seen_at))
        });
        out
    }

    /// Candidates with no root hint, the only ones an exact-SPKI rule may probe.
    /// Order: hinted first, then newest seen_at.
    pub fn unrooted(&self, now: Instant) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = self
            .live(now)
            .filter(|c| c.root_fp.is_none())
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.hint
                .is_some()
                .cmp(&a.hint.is_some())
                .then(b.seen_at.cmp(&a.seen_at))
        });
        out
    }

    /// Every unexpired candidate, newest first.
    pub fn snapshot(&self, now: Instant) -> Vec<Candidate> {
        let mut out: Vec<Candidate> = self.live(now).cloned().collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.seen_at));
        out
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn live(&self, now: Instant) -> impl Iterator<Item = &Candidate> {
        self.entries.values().filter(move |c| c.expires_at > now)
    }
}

/// The mDNS source's detector/runtime state, as health and doctor report it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Off,
    Starting,
    /// A genuine reply from one of our own non-loopback LAN addresses answered our multicast query.
    Active,
    /// Outbound multicast sent without error, or no LAN IPv4 interface; permission not proven.
    Unverified,
    /// Debounced outbound multicast failures: Local Network permission suspected, never proven.
    PermissionSuspected,
    Failed,
}

/// Announce posture reported separately from [`State`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnounceState {
    #[default]
    AtRest,
    WindowOpen(u64),
    Always,
}

/// Monotonic announce posture stored inside [`Status`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AnnouncePosture {
    #[default]
    AtRest,
    WindowOpen {
        until: Instant,
    },
    Always,
}

impl AnnouncePosture {
    pub fn snapshot(self, now: Instant) -> AnnounceState {
        match self {
            Self::AtRest => AnnounceState::AtRest,
            Self::WindowOpen { until } => match until.checked_duration_since(now) {
                Some(rem) if !rem.is_zero() => {
                    let secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                    AnnounceState::WindowOpen(secs)
                }
                _ => AnnounceState::AtRest,
            },
            Self::Always => AnnounceState::Always,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub posture: AnnouncePosture,
    pub detail: String,
    /// Unix seconds of the last state change.
    pub since: Option<u64>,
}

impl Status {
    pub fn set(&mut self, state: State, detail: impl Into<String>) {
        if state != self.state || self.since.is_none() {
            self.since = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs());
        }
        self.state = state;
        self.detail = detail.into();
    }

    pub fn set_posture(&mut self, posture: AnnouncePosture) {
        self.posture = posture;
    }
}

pub type SharedStatus = Arc<Mutex<Status>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TailnetState {
    #[default]
    Disabled,
    Starting,
    EmptyOk,
    Active,
    Unavailable,
    Denied,
    MalformedOrOversized,
}

#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct TailnetStatus {
    state: TailnetState,
    since: Option<u64>,
    listed: usize,
    kept: usize,
    dropped: usize,
    out_of_scope: usize,
    snapshot_gen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

impl TailnetStatus {
    fn starting() -> Self {
        Self {
            state: TailnetState::Starting,
            since: Some(unix_now()),
            ..Self::default()
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

impl CandidateTable {
    pub(crate) fn reconcile_tailnet_policy(&mut self, previous: &Config, next: &Config) {
        let Some(next) = next.tailnet.as_ref().filter(|config| config.enabled) else {
            self.clear_source(Source::Tailnet);
            return;
        };
        if previous
            .tailnet
            .as_ref()
            .is_none_or(|old| !old.same_scope(next))
        {
            self.clear_source(Source::Tailnet);
        } else {
            self.retain_source(Source::Tailnet, |candidate| next.allows(candidate.addr));
        }
    }

    fn reconcile_tailnet_snapshot(
        &mut self,
        config: &tailnet::TailnetConfig,
        snapshot: tailnet::TailnetSnapshot,
        now: Instant,
        ttl: std::time::Duration,
    ) -> TailnetStatus {
        self.advance_tailnet_gen();
        let (addresses, out_of_scope) = tailnet::expand_snapshot(&snapshot, config);
        self.expire(now);
        let occupied = self
            .entries
            .keys()
            .filter(|(source, _)| *source == Source::Mdns)
            .count();
        let capacity = GLOBAL_CANDIDATE_CAP - occupied.min(GLOBAL_CANDIDATE_CAP / 2);
        let count = addresses.len();
        // All rows from this snapshot tie on seen_at. Keep the same rows as sorted eviction.
        let retained = &addresses[count.saturating_sub(capacity)..];
        self.retain_source(Source::Tailnet, |candidate| {
            retained.binary_search(&candidate.addr).is_ok()
        });
        for &addr in retained {
            self.upsert(
                Candidate {
                    addr,
                    source: Source::Tailnet,
                    hint: None,
                    root_fp: None,
                    seen_at: now,
                    expires_at: now + ttl,
                    insertion_gen: 0,
                },
                now,
            );
        }
        let kept = self
            .live(now)
            .filter(|candidate| candidate.source == Source::Tailnet)
            .count();
        TailnetStatus {
            state: if kept == 0 {
                TailnetState::EmptyOk
            } else {
                TailnetState::Active
            },
            since: Some(unix_now()),
            listed: snapshot.listed_raw,
            kept,
            dropped: count - kept,
            out_of_scope,
            snapshot_gen: self.tailnet_snapshot_gen,
            version: snapshot.version,
        }
    }
}

fn commit_tailnet_poll(
    fs: &crate::fed::FedState,
    policy: &Arc<crate::fed::PeersMap>,
    config: &tailnet::TailnetConfig,
    result: Result<tailnet::TailnetSnapshot, tailnet::TailnetError>,
    now: Instant,
) {
    let changed = fs.with_discovery_policy(policy, || {
        let (status, changed) = match result {
            Ok(snapshot) => {
                let status = fs
                    .discovery
                    .candidates
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .reconcile_tailnet_snapshot(
                        config,
                        snapshot,
                        now,
                        std::time::Duration::from_secs(policy.discovery.ttl_secs),
                    );
                (status, true)
            }
            Err(error) => {
                use tailnet::TailnetError;
                let kept = fs
                    .discovery
                    .candidates
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .live(now)
                    .filter(|candidate| candidate.source == Source::Tailnet)
                    .count();
                let state = match error {
                    TailnetError::Unavailable => TailnetState::Unavailable,
                    TailnetError::Denied => TailnetState::Denied,
                    TailnetError::MalformedOrOversized => TailnetState::MalformedOrOversized,
                };
                (
                    TailnetStatus {
                        state,
                        kept,
                        since: Some(unix_now()),
                        ..TailnetStatus::default()
                    },
                    false,
                )
            }
        };
        *fs.discovery
            .tailnet_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = status;
        changed
    });
    if changed == Some(true) {
        fs.discovery.changed.notify_one();
    }
}

async fn poll_tailnet(fs: Arc<crate::fed::FedState>) {
    use std::time::Duration;
    use tailnet::{TailnetPeerSource, TailscaleLocalSource};

    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(300));
    loop {
        let reload = fs.discovery.tailnet_reload.notified();
        let policy = fs.current_peers();
        let Some(config) = policy
            .discovery
            .tailnet
            .as_ref()
            .filter(|config| config.enabled)
        else {
            backoff.reset();
            reload.await;
            continue;
        };
        fs.with_discovery_policy(&policy, || {
            let mut status = fs
                .discovery
                .tailnet_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if matches!(status.state, TailnetState::Disabled) {
                *status = TailnetStatus::starting();
            }
        });
        let result = TailscaleLocalSource::from_config(config).poll_peers().await;
        let denied = matches!(&result, Err(tailnet::TailnetError::Denied));
        let interval = Duration::from_secs(config.poll_interval_secs);
        let delay = if result.is_ok() {
            backoff.reset();
            interval
        } else {
            backoff.delay().max(interval)
        };
        commit_tailnet_poll(&fs, &policy, config, result, Instant::now());
        if denied {
            reload.await;
            backoff.reset();
            continue;
        }
        tokio::select! {
            () = reload => backoff.reset(),
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// The `discovery` health field: `{mdns: {state, announce_state, announce_mode, detail, since, candidates}}`.
pub fn health(fed: Option<&crate::fed::FedState>) -> serde_json::Value {
    let now = Instant::now();
    let (mut status, candidates) = match fed {
        Some(f) => (
            f.discovery
                .mdns_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            f.discovery
                .candidates
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .snapshot(now)
                .iter()
                .filter(|c| c.source == Source::Mdns)
                .count(),
        ),
        None => (Status::default(), 0),
    };
    let config = fed.map(|f| f.current_peers().discovery.clone());
    let announce_mode = config
        .as_ref()
        .map_or(AnnounceMode::Timed, Config::mdns_announce_mode);
    if config
        .as_ref()
        .is_some_and(|c| c.configured(Source::Mdns) && !c.source_enabled(Source::Mdns))
    {
        status.state = State::Off;
        status.posture = AnnouncePosture::AtRest;
        status.detail = "not compiled into this build".into();
    }
    let tailnet = match fed {
        Some(fs) => {
            let policy = fs.current_peers();
            fs.with_discovery_policy(&policy, || {
                if !policy.discovery.source_enabled(Source::Tailnet) {
                    return TailnetStatus::default();
                }
                let mut status = fs
                    .discovery
                    .tailnet_status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if matches!(status.state, TailnetState::Disabled) {
                    status = TailnetStatus::starting();
                }
                status.kept = fs
                    .discovery
                    .candidates
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .live(now)
                    .filter(|candidate| candidate.source == Source::Tailnet)
                    .count();
                status
            })
            .unwrap_or_else(TailnetStatus::starting)
        }
        None => TailnetStatus::default(),
    };
    let announce_state = status.posture.snapshot(now);
    serde_json::json!({"mdns": {
        "state": status.state,
        "announce_state": announce_state,
        "announce_mode": announce_mode,
        "detail": status.detail,
        "since": status.since,
        "candidates": candidates,
    }, "tailnet": tailnet})
}

/// Starts the discovery sources without waiting for a snapshot.
pub fn spawn(
    fed: Option<Arc<crate::fed::FedState>>,
    fed_listen: Option<SocketAddr>,
) -> Option<tokio::task::JoinHandle<()>> {
    #[cfg(not(feature = "mdns"))]
    let _ = (fed_listen, Ordering::SeqCst);
    let fed = fed?;
    #[cfg(feature = "mdns")]
    mdns::spawn(fed.clone(), fed_listen);
    Some(tokio::spawn(poll_tailnet(fed)))
}

/// Local activation hook: requests a bounded 120 s announcement window when `discovery.announce`
/// is `timed` (used by local pairing activation and operator controls).
pub fn trigger_announce(fed: &crate::fed::FedState) -> bool {
    #[cfg(feature = "mdns")]
    {
        fed.discovery.mdns_trigger.store(true, Ordering::SeqCst);
        true
    }
    #[cfg(not(feature = "mdns"))]
    {
        let _ = fed;
        false
    }
}

/// Closes an active timed LAN announcement window when the last responder intent ends (§5.1).
pub fn close_announce(fed: &crate::fed::FedState) -> bool {
    #[cfg(feature = "mdns")]
    {
        fed.discovery
            .mdns_close_trigger
            .store(true, Ordering::SeqCst);
        true
    }
    #[cfg(not(feature = "mdns"))]
    {
        let _ = fed;
        false
    }
}

/// Withdraws the mDNS announcement and stops the source, waiting at most `bound`. Does
/// nothing when no source was started.
pub fn stop(bound: std::time::Duration) {
    #[cfg(feature = "mdns")]
    mdns::stop(bound);
    #[cfg(not(feature = "mdns"))]
    let _ = bound;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cand(addr: &str, root: Option<[u8; 32]>, seen: Instant, ttl: u64) -> Candidate {
        Candidate {
            insertion_gen: 0,
            addr: addr.parse().unwrap(),
            source: Source::Mdns,
            hint: None,
            root_fp: root,
            seen_at: seen,
            expires_at: seen + Duration::from_secs(ttl),
        }
    }

    #[test]
    fn absent_key_is_off_and_defaults_apply() {
        let off = Config::parse(serde_json::Value::Null).unwrap();
        assert_eq!(off, Config::default());
        assert!(!off.configured(Source::Mdns));
        let on = Config::parse(serde_json::json!({"mdns": {}})).unwrap();
        assert_eq!(
            on.mdns,
            Some(MdnsConfig {
                browse: true,
                announce: true
            })
        );
        assert_eq!(on.ttl_secs, MAX_TTL_SECS);
        assert!(on.configured(Source::Mdns));
    }

    #[test]
    fn refuses_unknown_keys_and_bad_ttl() {
        let err = Config::parse(serde_json::json!({"tailnet": {"ports": [7788]}})).unwrap_err();
        assert!(err.contains("invalid 'discovery'"), "{err}");
        for bad in [
            serde_json::json!({"tailnet": null}),
            serde_json::json!({"mdsn": {}}),
            serde_json::json!({"mdns": {"brwse": true}}),
            serde_json::json!({"ttl_secs": 601}),
            serde_json::json!({"ttl_secs": 0}),
            serde_json::json!("on"),
        ] {
            assert!(Config::parse(bad.clone()).is_err(), "{bad} loaded");
        }
        assert_eq!(
            Config::parse(serde_json::json!({"ttl_secs": 600}))
                .unwrap()
                .ttl_secs,
            600
        );
    }

    #[test]
    fn refuses_unroutable_addresses() {
        let now = Instant::now();
        let mut t = CandidateTable::new();
        for addr in [
            "127.0.0.1:7788",
            "[::1]:7788",
            "0.0.0.0:7788",
            "[::]:7788",
            "224.0.0.251:7788",
            "[ff02::fb]:7788",
            "[fe80::1]:7788",
            "[febf::1]:7788",
            "[::ffff:127.0.0.1]:7788",
            "169.254.10.1:7788",
            "[::ffff:169.254.10.1]:7788",
            "10.0.0.1:0",
        ] {
            assert!(!t.upsert(cand(addr, None, now, 60), now), "{addr} accepted");
        }
        assert!(!t.upsert(cand("10.0.0.1:7788", None, now, 0), now));
        assert!(t.upsert(cand("10.0.0.1:7788", None, now, 60), now));
        assert!(t.upsert(cand("[2001:db8::1]:7788", None, now, 60), now));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn removal_is_idempotent() {
        let now = Instant::now();
        let mut t = CandidateTable::new();
        let c = cand("10.0.0.2:7788", None, now, 60);
        assert!(t.upsert(c.clone(), now));
        assert!(t.remove(Source::Mdns, c.addr));
        assert!(!t.remove(Source::Mdns, c.addr));
        assert!(!t.remove(Source::Mdns, c.addr));
        assert!(t.is_empty());
    }

    #[test]
    fn cap_evicts_the_oldest() {
        let start = Instant::now();
        let mut t = CandidateTable::new();
        for i in 0..1000u32 {
            let seen = start + Duration::from_millis(u64::from(i));
            let addr = format!("10.{}.{}.{}:7788", i >> 16, (i >> 8) & 0xff, i & 0xff);
            assert!(t.upsert(cand(&addr, None, seen, 60), seen));
        }
        assert_eq!(t.len(), MDNS_CAP);
        let now = start + Duration::from_secs(1);
        let snap = t.snapshot(now);
        assert_eq!(snap[0].addr, "10.0.3.231:7788".parse().unwrap());
        assert!(snap
            .iter()
            .all(|c| c.seen_at >= start + Duration::from_millis(1000 - MDNS_CAP as u64)));
    }

    #[test]
    fn eligibility_follows_the_root() {
        let now = Instant::now();
        let ours = [1u8; 32];
        let foreign = [2u8; 32];
        let mut t = CandidateTable::new();
        t.upsert(cand("10.0.0.1:7788", Some(foreign), now, 60), now);
        t.upsert(cand("10.0.0.2:7788", None, now, 60), now);
        let mut hinted = cand("10.0.0.3:7788", Some(ours), now, 60);
        hinted.hint = Some("abc".into());
        t.upsert(hinted, now);
        let got: Vec<String> = t
            .eligible(&ours, now)
            .iter()
            .map(|c| c.addr.to_string())
            .collect();
        assert_eq!(got, ["10.0.0.3:7788", "10.0.0.2:7788"]);
        assert!(t
            .eligible(&foreign, now)
            .iter()
            .all(|c| c.root_fp != Some(ours)));
        let later = now + Duration::from_secs(61);
        assert!(t.eligible(&ours, later).is_empty());
        t.expire(later);
        assert!(t.is_empty());
    }

    #[test]
    fn retain_and_clear_touch_only_their_source() {
        let now = Instant::now();
        let mut t = CandidateTable::new();
        t.upsert(cand("10.0.0.1:7788", None, now, 60), now);
        t.upsert(cand("10.0.0.2:7788", None, now, 60), now);
        t.retain_source(Source::Mdns, |c| c.addr.ip().to_string() == "10.0.0.1");
        assert_eq!(t.len(), 1);
        t.clear_source(Source::Mdns);
        assert!(t.is_empty());
    }

    #[test]
    fn peers_file_carries_the_key() {
        let load = |d: &str| {
            crate::fed::PeersMap::load_from_json(&format!(r#"{{"peers":{{}},"discovery":{d}}}"#))
        };
        let map = load(r#"{"mdns":{"announce":false},"ttl_secs":120}"#).unwrap();
        assert_eq!(map.discovery.ttl_secs, 120);
        assert!(!map.discovery.mdns.unwrap().announce);
        let err = load(r#"{"tailnet":{"ports":[7788]}}"#).unwrap_err();
        assert!(err.contains("invalid 'discovery'"), "{err}");
        assert!(load(r#"{"mdns":{"extra":1}}"#).is_err());
        let none = crate::fed::PeersMap::load_from_json(r#"{"peers":{}}"#).unwrap();
        assert_eq!(none.discovery, Config::default());
    }

    #[test]
    fn address_omission_requires_an_exact_identity_and_an_available_source() {
        assert!(permits_address_omission(true, true));
        assert!(
            !permits_address_omission(false, true),
            "entry without an exact identity accepted source-dependent omission"
        );
        assert!(
            !permits_address_omission(true, false),
            "unavailable source accepted omission"
        );
        assert!(!permits_address_omission(false, false));
    }

    fn tailnet_config() -> Config {
        Config::parse(serde_json::json!({
            "tailnet": {
                "enabled": true,
                "provider": "tailscale",
                "ports": [7788],
                "tailscale": { "tags": ["tag:xmsg"] }
            }
        }))
        .unwrap()
    }

    #[test]
    fn tailnet_only_permits_exact_address_omission() {
        assert!(!Config::default().source_enabled(Source::Tailnet));
        let config = tailnet_config();
        assert!(
            config.any_source_enabled(),
            "tailnet-only configuration had no discovery source"
        );
        let peers = crate::fed::PeersMap::load_from_json(
            r#"{
                "discovery": {"tailnet": {"enabled":true, "provider":"tailscale", "ports":[7788],
                    "tailscale":{"tags":["tag:xmsg"]}}},
                "peers":{"p":{"pin":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
            }"#,
        );
        assert!(
            peers.is_ok(),
            "exact peer with omitted address failed: {:?}",
            peers.err()
        );
    }

    #[test]
    fn tailnet_insertion_stamp_survives_refresh_only() {
        let mut table = CandidateTable::new();
        let now = Instant::now();
        let mut c = cand("100.64.0.1:7788", None, now, 3);
        c.source = Source::Tailnet;
        assert!(table.upsert(c.clone(), now));
        let old = table.snapshot(now).pop().unwrap();
        let later = now + Duration::from_secs(1);
        c.expires_at = later + Duration::from_secs(10);
        assert!(table.upsert(c.clone(), later));
        assert!(
            table.is_current(&old, later),
            "refresh invalidated the insertion stamp"
        );
        let expired = now + Duration::from_secs(11);
        c.expires_at = expired + Duration::from_secs(10);
        assert!(table.upsert(c, expired));
        let new = table.snapshot(expired).pop().unwrap();
        assert!(
            new.insertion_gen > old.insertion_gen,
            "expiry and reinsertion reused a stamp"
        );
        assert!(!table.is_current(&old, expired));
    }

    #[test]
    fn sources_reclaim_only_borrowed_slots_in_both_directions() {
        let start = Instant::now();
        let make = |source, id: usize, now| {
            let mut c = cand(
                &format!(
                    "100.64.{}.{id}:7788",
                    if source == Source::Mdns { 1 } else { 2 }
                ),
                None,
                now,
                60,
            );
            c.source = source;
            c
        };
        for (flood, other) in [
            (Source::Mdns, Source::Tailnet),
            (Source::Tailnet, Source::Mdns),
        ] {
            let mut table = CandidateTable::new();
            let late = start + Duration::from_secs(2);
            for i in 1..=GLOBAL_CANDIDATE_CAP {
                assert!(table.upsert(make(flood, i, late), late));
            }
            assert_eq!(table.len(), GLOBAL_CANDIDATE_CAP);
            for i in 1..=32 {
                assert!(table.upsert(make(other, i, start), late));
            }
            for i in 65..=96 {
                assert!(table.upsert(make(flood, i, late), late));
            }
            let count = |source| {
                table
                    .entries
                    .keys()
                    .filter(|(entry_source, _)| *entry_source == source)
                    .count()
            };
            assert_eq!(
                (count(flood), count(other)),
                (32, 32),
                "a flood evicted protected slots"
            );
        }
    }

    #[test]
    fn tailnet_scope_reload_clears_or_prunes_only_tailnet_rows() {
        let now = Instant::now();
        let initial = tailnet_config();
        let mut table = CandidateTable::new();
        let entries = [
            ("100.64.0.1:7788", Source::Tailnet),
            ("100.65.0.1:7788", Source::Tailnet),
            ("100.64.0.1:7789", Source::Tailnet),
            ("10.0.0.1:7788", Source::Mdns),
        ];
        for (addr, source) in entries {
            let mut row = cand(addr, None, now, 60);
            row.source = source;
            assert!(table.upsert(row, now));
        }
        let narrower = Config::parse(serde_json::json!({
            "tailnet": {
                "enabled": true, "provider": "tailscale", "ports": [7788],
                "tailscale": {"tags":["tag:xmsg"], "prefixes":["100.64.0.0/16"]}
            }
        }))
        .unwrap();
        table.reconcile_tailnet_policy(&initial, &narrower);
        let addresses = table.addresses();
        assert_eq!(addresses.len(), 2);
        assert!(addresses.contains(&"100.64.0.1:7788".parse().unwrap()));

        let tags_changed = Config::parse(serde_json::json!({
            "tailnet": {
                "enabled": true, "provider": "tailscale", "ports": [7788],
                "tailscale": {"tags":["tag:other"]}
            }
        }))
        .unwrap();
        table.reconcile_tailnet_policy(&narrower, &tags_changed);
        assert_eq!(
            table.addresses(),
            ["10.0.0.1:7788".parse::<SocketAddr>().unwrap()]
        );
        let mut row = cand("100.64.0.1:7788", None, now, 60);
        row.source = Source::Tailnet;
        assert!(table.upsert(row, now));
        table.reconcile_tailnet_policy(&tags_changed, &Config::default());
        assert_eq!(
            table.addresses(),
            ["10.0.0.1:7788".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn tailnet_copied_row_survives_a_refresh_poll() {
        let config = tailnet_config();
        let config = config.tailnet.as_ref().unwrap();
        let snapshot = || tailnet::TailnetSnapshot {
            peers: vec![tailnet::TailnetPeer {
                ips: vec!["100.64.0.1".parse().unwrap()],
                online: true,
                tags: vec!["tag:xmsg".into()],
            }],
            listed_raw: 1,
            version: None,
        };
        let mut table = CandidateTable::new();
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let first =
            table.reconcile_tailnet_snapshot(config, snapshot(), start, Duration::from_secs(60));
        let copied = table.snapshot(start).pop().unwrap();
        let second =
            table.reconcile_tailnet_snapshot(config, snapshot(), later, Duration::from_secs(60));
        assert!(second.snapshot_gen > first.snapshot_gen);
        assert!(
            table.is_current(&copied, later),
            "global poll generation invalidated a refreshed row"
        );
    }

    #[test]
    fn tailnet_snapshot_reports_deterministic_truncation_and_keeps_stamps() {
        let config = tailnet_config();
        let config = config.tailnet.as_ref().unwrap();
        let start = Instant::now();
        let mut table = CandidateTable::new();
        let snapshot = tailnet::TailnetSnapshot {
            peers: (1..=96)
                .rev()
                .map(|i| tailnet::TailnetPeer {
                    ips: vec![format!("100.64.0.{i}").parse().unwrap()],
                    online: true,
                    tags: vec!["tag:xmsg".into()],
                })
                .collect(),
            listed_raw: 96,
            version: None,
        };
        let reconcile = |table: &mut CandidateTable, now| {
            let status = table.reconcile_tailnet_snapshot(
                config,
                snapshot.clone(),
                now,
                Duration::from_secs(60),
            );
            assert_eq!(
                (
                    status.listed,
                    status.out_of_scope,
                    status.kept,
                    status.dropped
                ),
                (96, 0, 64, 32),
                "tailnet truncation counters diverged"
            );
            let mut rows = table
                .snapshot(now)
                .into_iter()
                .map(|row| (row.addr, row.insertion_gen))
                .collect::<Vec<_>>();
            rows.sort_unstable();
            rows
        };
        assert_eq!(
            reconcile(&mut table, start),
            reconcile(&mut table, start + Duration::from_secs(1)),
            "identical snapshot churned rows or stamps"
        );
    }

    #[test]
    fn mdns_is_enabled_only_when_configured_and_compiled() {
        let off = Config::default();
        assert!(!off.source_enabled(Source::Mdns));
        assert_eq!(off.announce, AnnounceMode::Timed);
        let neither =
            Config::parse(serde_json::json!({"mdns": {"browse": false, "announce": false}}));
        assert!(!neither.unwrap().source_enabled(Source::Mdns));
        let browse_off_mode_off = Config::parse(
            serde_json::json!({"mdns": {"browse": false}, "announce": "browse_only"}),
        )
        .unwrap();
        assert!(!browse_off_mode_off.configured(Source::Mdns));
        let on = Config::parse(serde_json::json!({"mdns": {}})).unwrap();
        assert!(on.configured(Source::Mdns));
        assert_eq!(on.mdns_announce_mode(), AnnounceMode::Timed);
        assert_eq!(on.source_enabled(Source::Mdns), cfg!(feature = "mdns"));
        let compat_off = Config::parse(serde_json::json!({"mdns": {"announce": false}})).unwrap();
        assert_eq!(compat_off.mdns_announce_mode(), AnnounceMode::BrowseOnly);
        let always = Config::parse(serde_json::json!({"mdns": {}, "announce": "always"})).unwrap();
        assert_eq!(always.mdns_announce_mode(), AnnounceMode::Always);
        assert!(Config::parse(serde_json::json!({"mdns": {}, "announce": "bogus"})).is_err());
    }

    #[cfg(not(feature = "mdns"))]
    #[test]
    fn mdns_is_not_enabled_without_a_backend() {
        let on = Config::parse(serde_json::json!({"mdns": {}})).unwrap();
        assert!(on.configured(Source::Mdns));
        assert!(!on.source_enabled(Source::Mdns));
    }
    const PRIVATE_TAILNET_IP: &str = "100.64.97.83";
    const PRIVATE_TAILNET_TAG: &str = "tag:private-tailnet-observation";
    const REPORTED_TAILNET_VERSION: &str = "1.98.0-fixture";

    fn reconcile_privacy_fixture() -> TailnetStatus {
        let config = Config::parse(serde_json::json!({"tailnet":{
            "enabled":true,"provider":"tailscale","ports":[7788],
            "tailscale":{"tags":[PRIVATE_TAILNET_TAG]}
        }}))
        .unwrap();
        let mut table = CandidateTable::new();
        table.reconcile_tailnet_snapshot(
            config.tailnet.as_ref().unwrap(),
            tailnet::TailnetSnapshot {
                peers: vec![tailnet::TailnetPeer {
                    ips: vec![PRIVATE_TAILNET_IP.parse().unwrap()],
                    online: true,
                    tags: vec![PRIVATE_TAILNET_TAG.into()],
                }],
                listed_raw: 1,
                version: Some(REPORTED_TAILNET_VERSION.into()),
            },
            Instant::now(),
            Duration::from_secs(60),
        )
    }

    #[test]
    fn tailnet_snapshot_reconciler_does_not_log_peer_inventory() {
        const CHILD: &str = "XMSG_TAILNET_PRIVACY_TEST_CHILD";
        const STDERR_CONTROL: &str = "tailnet privacy stderr capture control";
        const TRACE_CONTROL: &str = "tailnet privacy tracing capture control";
        if std::env::var_os(CHILD).is_some() {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(std::io::stderr)
                .without_time()
                .try_init()
                .unwrap();
            assert_eq!(reconcile_privacy_fixture().kept, 1);
            eprintln!("{STDERR_CONTROL}");
            tracing::trace!("{TRACE_CONTROL}");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "discovery::tests::tailnet_snapshot_reconciler_does_not_log_peer_inventory",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && stdout.contains("1 passed"));
        assert!(
            stderr.contains(STDERR_CONTROL) && stderr.contains(TRACE_CONTROL),
            "stderr capture did not observe both instrumentation controls"
        );
        assert!(
            [stdout, stderr].iter().all(|text| {
                !text.contains(PRIVATE_TAILNET_IP) && !text.contains(PRIVATE_TAILNET_TAG)
            }),
            "tailnet reconciliation logged private peer inventory"
        );
    }

    #[test]
    fn tailnet_snapshot_reclaims_its_share_from_a_full_mdns_table() {
        let now = Instant::now();
        let mut table = CandidateTable::new();
        for row in 1..=64 {
            assert!(table.upsert(cand(&format!("192.0.2.{row}:7788"), None, now, 60), now));
        }
        let config = tailnet_config();
        let status = table.reconcile_tailnet_snapshot(
            config.tailnet.as_ref().unwrap(),
            tailnet::TailnetSnapshot {
                peers: (1..=64)
                    .map(|row| tailnet::TailnetPeer {
                        ips: vec![format!("100.64.19.{row}").parse().unwrap()],
                        online: true,
                        tags: vec!["tag:xmsg".into()],
                    })
                    .collect(),
                listed_raw: 64,
                version: None,
            },
            now + Duration::from_secs(1),
            Duration::from_secs(60),
        );
        assert_eq!(
            (status.kept, status.dropped, table.len()),
            (32, 32, 64),
            "tailnet snapshot failed to reclaim its protected share"
        );
        assert_eq!(
            table
                .snapshot(now)
                .into_iter()
                .filter(|row| row.source == Source::Mdns)
                .count(),
            32
        );
    }
}
