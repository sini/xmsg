pub mod admin;
#[allow(dead_code, reason = "Mission Control transport integration")]
mod admission;
mod assets;
#[allow(
    dead_code,
    reason = "Mission Control read-only hub staged before transport integration"
)]
mod attention;
pub mod authority;
mod budgets;
pub(crate) mod command;
#[cfg(test)]
mod command_crash_tests;
pub(crate) mod command_http;
#[cfg(test)]
mod command_limits_tests;
#[cfg(test)]
mod command_priority_tests;
mod command_store;
#[cfg(test)]
mod command_transport_tests;
mod command_wire;
mod community_login;
mod community_provider;
#[cfg(test)]
mod community_tests;
#[allow(
    dead_code,
    reason = "Mission Control read-only hub staged before transport integration"
)]
mod cursor;
#[cfg(feature = "mc-contracts")]
mod decision_history;
mod device;
pub(crate) mod executor_wire;
#[cfg(feature = "read-grpc")]
pub(crate) mod grpc_read;
mod harness_transcript;
#[allow(
    dead_code,
    reason = "Mission Control read-only hub staged before transport integration"
)]
mod hub;
mod invites;
pub(crate) mod limits;
mod live_view;
#[cfg(test)]
pub(crate) use live_view::READ_BOUND as LIVE_VIEW_READ_BOUND;
#[cfg(test)]
pub(crate) use websocket::REMOTE_LIVE_POLL_INTERVAL;
#[cfg(test)]
mod live_view_tests;
mod next_assets;
mod pane_view;
#[allow(
    dead_code,
    reason = "Mission Control read-only hub staged before transport integration"
)]
mod protocol;
pub mod public_projection;
#[allow(dead_code, reason = "Mission Control transport integration")]
mod request;
pub(crate) mod send;
mod text_batch;
#[cfg(test)]
mod text_batch_tests;
pub use send::{LeafRouter, LeafSendConfig, LEAF_PRINCIPAL};
pub(crate) mod stream;
pub(crate) mod transport;
#[allow(
    dead_code,
    reason = "Mission Control read-only hub staged before transport integration"
)]
pub(crate) mod upstream;
mod web_shell;
pub(crate) use web_shell::sec_fetch_site;
pub(crate) mod websocket;
#[allow(dead_code, reason = "Mission Control transport integration")]
mod writer;

use crate::enroll_oidc::web::{self, Provider};
use crate::storage::now_epoch_secs;
use authority::{
    AllowlistEntry, Authority, AuthorityConfig, AuthorityError, Carrier, Class, GrantConfigEntry,
    GrantPolicy, GroupEntry, Record, ViewerPolicy,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{header, Method, Request, Response, StatusCode};
use openidconnect::url;
use ring::aead::{self, LessSafeKey, Nonce, UnboundKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;

const FLOW_COOKIE: &str = "__Host-mc_flow";
const SESSION_COOKIE: &str = "__Host-mc_session";
// The callback answers a cross-site navigation from the issuer; it hands the session over in a
// short-lived Lax cookie and /login/finish sets the Strict session cookie on a same-site request.
// The handoff carries the session handle itself; HANDOFF_SECS is only the browser Max-Age, not a
// server-side limit, so the handle stays valid for the session's own lifetime.
const HANDOFF_COOKIE: &str = "__Host-mc_handoff";
const HANDOFF_SECS: u64 = 60;
const MAX_FORM: usize = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub public_origin: String,
    #[serde(default = "header_limit")]
    pub max_handshake_header_bytes: usize,
    #[serde(default = "handshakes")]
    pub pending_handshakes_global: usize,
    #[serde(default = "handshake_timeout")]
    pub handshake_timeout_ms: u64,
    pub issuer: String,
    #[serde(default)]
    pub accepted_iss: Vec<String>,
    #[serde(default)]
    pub(crate) reviewer: invites::ReviewerConfig,
    pub client_id: String,
    pub client_secret_file: Option<PathBuf>,
    pub redirect_uri: String,
    #[serde(default = "yes")]
    pub request_offline_access: bool,
    #[serde(default)]
    pub provider_auth_params: BTreeMap<String, String>,
    #[serde(default = "web::default_signing_algorithms")]
    pub signing_algorithms: Vec<openidconnect::core::CoreJwsSigningAlgorithm>,
    pub allowlist: Option<Vec<String>>,
    pub allowlist_file: Option<PathBuf>,
    #[serde(default)]
    grants: Vec<GrantConfigEntry>,
    #[serde(default = "default_viewer_groups_claim")]
    grants_groups_claim: String,
    #[serde(default)]
    viewer_allowlist: Vec<AllowlistEntry>,
    #[serde(default)]
    viewer_groups: Vec<GroupEntry>,
    #[serde(default = "default_viewer_groups_claim")]
    viewer_groups_claim: String,
    #[serde(default = "quarter")]
    viewer_max_secs: u64,
    pub native_client_id: String,
    pub upstream_token_key_file: Option<PathBuf>,
    #[serde(default = "day")]
    pub upstream_revalidate_secs: u64,
    #[serde(default = "hour")]
    pub jwks_refresh_secs: u64,
    #[serde(default = "minute")]
    pub clock_skew_secs: u64,
    #[serde(default = "ten_minutes")]
    pub login_flow_ttl_secs: u64,
    #[serde(default = "ten_minutes")]
    pub device_code_ttl_secs: u64,
    #[serde(default = "five")]
    pub device_poll_secs: u64,
    #[serde(default = "sixteen")]
    pub device_codes_live: usize,
    #[serde(default = "ten")]
    pub device_authorizations_per_min: usize,
    #[serde(default = "five_usize")]
    pub device_code_attempts_per_session: usize,
    #[serde(default = "week")]
    pub session_idle_secs: u64,
    #[serde(default = "month")]
    pub session_absolute_secs: u64,
    #[serde(default = "month")]
    pub native_idle_secs: u64,
    #[serde(default = "quarter")]
    pub native_absolute_secs: u64,
    #[serde(default = "quarter")]
    pub machine_token_default_secs: u64,
    #[serde(default = "year")]
    pub machine_token_max_secs: u64,
    #[serde(default = "quarter")]
    pub delegated_grant_max_secs: u64,
    #[serde(default = "five_u32")]
    pub delegated_rate_ceiling: u32,
    #[serde(default)]
    pub delegated_wildcards: bool,
    /// Serves the preview client at `/next/` and its assets. Off by default: a 404 like any unknown path.
    #[serde(default)]
    pub preview_next: bool,
    #[serde(default)]
    actor_presentation: BTreeMap<String, web::ActorPresentation>,
    #[serde(default = "slo")]
    pub revocation_slo_ms: u64,
    #[serde(default = "watchdog")]
    pub authority_watchdog_ms: u64,
    #[serde(default)]
    pub(crate) session_limits: limits::ReadLimits,
    #[serde(default = "command_work_max_global")]
    pub(crate) command_work_max_global: usize,
    #[serde(default = "command_work_max_per_record")]
    pub(crate) command_work_max_per_record: usize,
    #[serde(default = "command_reserved_max_global")]
    pub(crate) command_reserved_max_global: usize,
    #[serde(default = "command_reserved_max_per_record")]
    pub(crate) command_reserved_max_per_record: usize,
    #[serde(default = "command_holds_max_global")]
    pub(crate) command_holds_max_global: usize,
    #[serde(default = "command_holds_max_per_record")]
    pub(crate) command_holds_max_per_record: usize,
    #[serde(default = "command_intents_max_global")]
    pub(crate) command_intents_max_global: usize,
    #[serde(default = "command_intents_max_per_record")]
    pub(crate) command_intents_max_per_record: usize,
    #[serde(default = "receipt_lane_max")]
    pub(crate) receipt_lane_max: usize,
    #[serde(default = "intent_ttl_ms")]
    pub(crate) intent_ttl_ms: u64,
    #[serde(default = "request_max_age_secs")]
    pub(crate) request_max_age_secs: u64,
    #[serde(default = "receipt_retention_secs")]
    pub(crate) receipt_retention_secs: u64,
    #[serde(default = "confirm_ttl_secs")]
    pub(crate) confirm_ttl_secs: u64,
    #[serde(default)]
    pub executor: Option<executor_wire::ExecutorConfig>,
    /// Executors on other nodes, reached through each node's federation listener.
    #[serde(default)]
    pub remote_executors: Vec<executor_wire::RemoteExecutorConfig>,
    /// Browser send: the embedded leaf, or the same-UID daemon's `http.sock`, a plane-A message is
    /// posted through.
    #[serde(default)]
    pub(crate) send: Option<send::SendConfig>,
    #[serde(default)]
    pub(crate) live_view: Option<live_view::LiveViewConfig>,
    /// Community sign-in; off unless `enable` is set.
    #[serde(default)]
    pub(crate) community: authority::CommunityConfig,
    /// Community-only identity providers; each mints the community class only.
    #[serde(default)]
    pub(crate) community_providers: Vec<community_provider::ProviderConfig>,
}

fn default_viewer_groups_claim() -> String {
    "groups".into()
}

fn command_work_max_global() -> usize {
    64
}
fn command_work_max_per_record() -> usize {
    8
}
fn command_reserved_max_global() -> usize {
    64
}
fn command_reserved_max_per_record() -> usize {
    8
}
fn command_holds_max_global() -> usize {
    256
}
fn command_holds_max_per_record() -> usize {
    16
}
fn command_intents_max_global() -> usize {
    1_024
}
fn command_intents_max_per_record() -> usize {
    32
}
fn receipt_lane_max() -> usize {
    32
}
fn intent_ttl_ms() -> u64 {
    60_000
}
fn request_max_age_secs() -> u64 {
    86_400
}
fn receipt_retention_secs() -> u64 {
    2_592_000
}
fn confirm_ttl_secs() -> u64 {
    3_600
}

fn yes() -> bool {
    true
}
fn header_limit() -> usize {
    16_384
}
fn handshakes() -> usize {
    64
}
fn handshake_timeout() -> u64 {
    5_000
}
fn day() -> u64 {
    86_400
}
fn hour() -> u64 {
    3_600
}
fn minute() -> u64 {
    60
}
fn ten_minutes() -> u64 {
    600
}
fn five() -> u64 {
    5
}
fn five_usize() -> usize {
    5
}
fn five_u32() -> u32 {
    5
}
fn sixteen() -> usize {
    16
}
fn ten() -> usize {
    10
}
fn week() -> u64 {
    7 * day()
}
fn month() -> u64 {
    30 * day()
}
fn quarter() -> u64 {
    90 * day()
}
fn year() -> u64 {
    365 * day()
}
fn slo() -> u64 {
    1_000
}
fn watchdog() -> u64 {
    250
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid Mission Control configuration: {0}")]
    Configuration(String),
    #[error("invalid Mission Control grant policy: {0}")]
    GrantPolicy(String),
    #[error("Mission Control issuer unavailable")]
    Unavailable,
}

impl Config {
    pub(crate) fn viewer_policy(&self) -> ViewerPolicy {
        ViewerPolicy {
            viewer_allowlist: self.viewer_allowlist.clone(),
            viewer_groups: self.viewer_groups.clone(),
            viewer_groups_claim: self.viewer_groups_claim.clone(),
            viewer_max_secs: self.viewer_max_secs,
        }
    }

    pub fn resolve_files(&mut self, base: &Path) {
        for file in [
            &mut self.client_secret_file,
            &mut self.upstream_token_key_file,
            &mut self.allowlist_file,
        ]
        .into_iter()
        .chain(
            self.community_providers
                .iter_mut()
                .map(|entry| &mut entry.client_secret_file),
        )
        .flatten()
        {
            if file.is_relative() {
                *file = base.join(&*file);
            }
        }
    }

    #[cfg(feature = "test-hooks")]
    pub fn initialize_authority_fixture(
        &self,
        state_dir: &Path,
        nodes: Vec<String>,
    ) -> Result<(), Error> {
        let config = self.authority_config(nodes)?;
        Authority::open(state_dir, config).map_err(|_| Error::Unavailable)?;
        Ok(())
    }

    pub(crate) fn authority_config(&self, nodes: Vec<String>) -> Result<AuthorityConfig, Error> {
        let allowlist = match (&self.allowlist, &self.allowlist_file) {
            (Some(inline), None) => inline.clone(),
            (None, Some(file)) => allowlist_file(file)?,
            (None, None)
                if !self.grants.is_empty()
                    || !self.viewer_allowlist.is_empty()
                    || !self.viewer_groups.is_empty() =>
            {
                Vec::new()
            }
            _ => {
                return Err(Error::Configuration(
                    "mission_control: set exactly one of allowlist or allowlist_file".into(),
                ))
            }
        };
        if allowlist.is_empty()
            && self.grants.is_empty()
            && self.viewer_allowlist.is_empty()
            && self.viewer_groups.is_empty()
        {
            return Err(Error::Configuration(
                "mission_control: configure an allowlist, grants or viewers".into(),
            ));
        }
        let grant_policy = self.grant_policy(&nodes)?;
        Ok(AuthorityConfig {
            allowlist,
            viewer_policy: self.viewer_policy(),
            grant_policy,
            nodes,
            session_idle_secs: self.session_idle_secs,
            session_absolute_secs: self.session_absolute_secs,
            native_idle_secs: self.native_idle_secs,
            native_absolute_secs: self.native_absolute_secs,
            machine_token_default_secs: self.machine_token_default_secs,
            machine_token_max_secs: self.machine_token_max_secs,
            delegated_grant_max_secs: self.delegated_grant_max_secs,
            delegated_rate_ceiling: self.delegated_rate_ceiling,
            delegated_wildcards: self.delegated_wildcards,
            revocation_slo_ms: self.revocation_slo_ms,
            authority_watchdog_ms: self.authority_watchdog_ms,
            community: self.community.clone(),
        })
    }

    pub(crate) fn grant_policy(&self, nodes: &[String]) -> Result<GrantPolicy, Error> {
        GrantPolicy::new(self.grants.clone(), self.grants_groups_claim.clone(), nodes)
            .map_err(|error| Error::GrantPolicy(error.to_string()))
    }

    fn oidc(&self) -> web::Config {
        web::Config {
            issuer: self.issuer.clone(),
            accepted_iss: self.accepted_iss.clone(),
            client_id: self.client_id.clone(),
            client_secret_file: self.client_secret_file.clone(),
            redirect_uri: self.redirect_uri.clone(),
            request_offline_access: self.request_offline_access,
            provider_auth_params: self.provider_auth_params.clone(),
            signing_algorithms: self.signing_algorithms.clone(),
            clock_skew_secs: self.clock_skew_secs,
            jwks_refresh_secs: self.jwks_refresh_secs,
            community: None,
            actor_presentation: self.actor_presentation.clone(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.actor_presentation.iter().any(|(issuer, settings)| {
            (issuer != &self.issuer && !self.accepted_iss.contains(issuer))
                || settings.display_claims.len() > 8
                || settings.display_claims.iter().any(|claim| {
                    claim.is_empty()
                        || claim.len() > 128
                        || !claim
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                })
        }) {
            return Err(Error::Configuration("invalid actor presentation".into()));
        }
        if !(1..=3600).contains(&self.reviewer.invite_ttl_secs)
            || self.reviewer.pending_invites == 0
        {
            return Err(Error::Configuration(
                "reviewer: invalid invite TTL or pending cap".into(),
            ));
        }
        if self.issuer == authority::REVIEWER_ISSUER
            || self
                .accepted_iss
                .iter()
                .any(|issuer| issuer == authority::REVIEWER_ISSUER)
            || self.community_providers.iter().any(|provider| {
                provider.issuer.as_deref() == Some(authority::REVIEWER_ISSUER)
                    || provider
                        .accepted_iss
                        .iter()
                        .any(|issuer| issuer == authority::REVIEWER_ISSUER)
            })
        {
            return Err(Error::Configuration(
                "the reviewer issuer is reserved".into(),
            ));
        }
        let public = url::Url::parse(&self.public_origin).map_err(|error| {
            Error::Configuration(format!("mission_control.public_origin: {error}"))
        })?;
        if public.scheme() != "https" || public.origin().ascii_serialization() != self.public_origin
        {
            return Err(Error::Configuration(
                "mission_control.public_origin: must be an https origin without path or query"
                    .into(),
            ));
        }
        if self.native_client_id.is_empty() || self.native_client_id.len() > 256 {
            return Err(Error::Configuration(
                "mission_control.native_client_id: must be 1..=256 bytes".into(),
            ));
        }
        if self.redirect_uri != format!("{}/login/callback", self.public_origin) {
            return Err(Error::Configuration(
                "mission_control.redirect_uri: must equal '<public_origin>/login/callback'".into(),
            ));
        }
        if [
            self.login_flow_ttl_secs,
            self.device_code_ttl_secs,
            self.device_poll_secs,
            self.upstream_revalidate_secs,
            self.jwks_refresh_secs,
        ]
        .into_iter()
        .any(|value| value == 0 || value > i64::MAX as u64)
            || self.max_handshake_header_bytes == 0
            || self.pending_handshakes_global == 0
            || self.pending_handshakes_global > tokio::sync::Semaphore::MAX_PERMITS
            || self.handshake_timeout_ms == 0
            || self.device_codes_live == 0
            || self.device_authorizations_per_min == 0
            || self.device_code_attempts_per_session == 0
            || !self.session_limits.valid()
            || ![
                (
                    self.command_work_max_per_record,
                    self.command_work_max_global,
                ),
                (
                    self.command_reserved_max_per_record,
                    self.command_reserved_max_global,
                ),
                (
                    self.command_holds_max_per_record,
                    self.command_holds_max_global,
                ),
                (
                    self.command_intents_max_per_record,
                    self.command_intents_max_global,
                ),
                (self.receipt_lane_max, self.receipt_lane_max),
            ]
            .into_iter()
            .all(|(local, global)| {
                local > 0 && local <= global && global <= tokio::sync::Semaphore::MAX_PERMITS
            })
            || ![
                self.intent_ttl_ms,
                self.request_max_age_secs,
                self.receipt_retention_secs,
                self.confirm_ttl_secs,
            ]
            .into_iter()
            .all(|value| value > 0 && value <= i64::MAX as u64 / 1_000)
            || self.clock_skew_secs > i64::MAX as u64 / 1_000
            || self.receipt_retention_secs <= self.request_max_age_secs
            || self.live_view.as_ref().is_some_and(|live| !live.valid())
        {
            return Err(Error::Configuration(
                "mission_control: invalid numeric limit, TTL, or session limit".into(),
            ));
        }
        if let Some(executor) = &self.executor {
            if let Err(message) = executor.validate(None) {
                tracing::error!("{message}");
                return Err(Error::Configuration(message));
            }
        }
        community_provider::validate(self)
    }

    /// Each remote executor names a direct or relay source, once, and never the local executor's node.
    pub fn validate_remote_executors(&self, direct: impl Fn(&str) -> bool) -> Result<(), String> {
        self.validate_remote_executors_sources(|node| (direct(node), false))
    }

    pub fn validate_remote_executors_sources(
        &self,
        source_kind: impl Fn(&str) -> (bool, bool),
    ) -> Result<(), String> {
        let mut seen = std::collections::BTreeSet::new();
        for remote in &self.remote_executors {
            let (direct, relay) = source_kind(&remote.node);
            remote.validate_source(direct, relay)?;
            if !seen.insert(remote.node.as_str())
                || self
                    .executor
                    .as_ref()
                    .is_some_and(|local| local.node == remote.node)
            {
                return Err(format!(
                    "mission_control.remote_executors node '{}' is configured twice",
                    remote.node
                ));
            }
        }
        Ok(())
    }
}

struct Flow {
    expires: i64,
    cookie_hash: [u8; 32],
    pending: web::Pending,
}

pub(crate) struct Issuer {
    config: Config,
    provider: Provider,
    authority: Arc<Authority>,
    key: Option<LessSafeKey>,
    commands: command::Commands,
    #[cfg(feature = "mc-contracts")]
    decision_history_cursors: decision_history::Cursors,
    pane_budget: pane_view::Budget,
    flows: Mutex<HashMap<[u8; 32], Flow>>,
    devices: device::Devices,
    refreshing: Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    requests: Arc<tokio::sync::Semaphore>,
    authority_slots: Arc<tokio::sync::Semaphore>,
    community: community_provider::Community,
}

pub(super) struct AuthorityIo {
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
    authority: Arc<Authority>,
}

impl AuthorityIo {
    pub(super) async fn run<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Arc<Authority>) -> Result<T, AuthorityError> + Send + 'static,
    ) -> Result<T, AuthorityError> {
        let slot = self.slot.clone();
        let authority = self.authority.clone();
        tokio::task::spawn_blocking(move || {
            // Keep the slot until SQLite returns, even if the handshake times out.
            let _slot = slot;
            call(&authority)
        })
        .await
        .map_err(|_| AuthorityError::Storage)?
    }
}

pub(crate) struct Prepared {
    config: Config,
    provider: Provider,
    key: Option<LessSafeKey>,
    community: Vec<community_provider::Entry>,
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

fn opaque() -> Result<String, Error> {
    Ok(hex::encode(random::<32>()?))
}

fn private_config_file(file: &Path, field: &str) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let input = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
        .map_err(|error| {
            Error::Configuration(format!(
                "{field}: cannot open '{}': {error}",
                file.display()
            ))
        })?;
    let metadata = input.metadata().map_err(|error| {
        Error::Configuration(format!(
            "{field}: cannot stat '{}': {error}",
            file.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(Error::Configuration(format!(
            "{field}: '{}' is not a regular file",
            file.display()
        )));
    }
    let expected_uid = crate::agent::current_uid();
    if metadata.uid() != expected_uid {
        return Err(Error::Configuration(format!(
            "{field}: '{}' is owned by uid {}, expected {expected_uid}",
            file.display(),
            metadata.uid()
        )));
    }
    let mode = metadata.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Error::Configuration(format!(
            "{field}: mode {mode:04o} allows group/other access; need owner-only (0400 or 0600)"
        )));
    }
    if mode & !0o600 != 0 || mode & 0o400 == 0 {
        return Err(Error::Configuration(format!(
            "{field}: mode {mode:04o} is not owner-only readable; need owner-only (0400 or 0600)"
        )));
    }
    Ok(input)
}

fn allowlist_file(file: &Path) -> Result<Vec<String>, Error> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let mut text = String::new();
    private_config_file(file, "mission_control.allowlist_file")?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| {
            Error::Configuration(format!(
                "mission_control.allowlist_file: cannot read '{}': {error}",
                file.display()
            ))
        })?;
    if text.len() as u64 > MAX_BYTES {
        return Err(Error::Configuration(
            "mission_control.allowlist_file: exceeds 1 MiB limit".into(),
        ));
    }
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

fn key_file(file: &Path) -> Result<LessSafeKey, Error> {
    let mut bytes = Vec::new();
    private_config_file(file, "mission_control.upstream_token_key_file")?
        .take(33)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Error::Configuration(format!(
                "mission_control.upstream_token_key_file: cannot read '{}': {error}",
                file.display()
            ))
        })?;
    let key = UnboundKey::new(&aead::AES_256_GCM, &bytes).map_err(|_| {
        Error::Configuration(format!(
            "mission_control.upstream_token_key_file: expected 32-byte key (got {} bytes)",
            bytes.len()
        ))
    })?;
    Ok(LessSafeKey::new(key))
}

fn encrypt(key: &LessSafeKey, token: &str) -> Result<Vec<u8>, Error> {
    let nonce = random::<12>()?;
    let mut body = token.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        &mut body,
    )
    .map_err(|_| Error::Unavailable)?;
    Ok([nonce.to_vec(), body].concat())
}

fn decrypt(key: &LessSafeKey, encrypted: &[u8]) -> Result<String, Error> {
    let (nonce, body) = encrypted.split_at_checked(12).ok_or(Error::Unavailable)?;
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Unavailable)?;
    let mut body = body.to_vec();
    let plaintext = key
        .open_in_place(nonce, aead::Aad::empty(), &mut body)
        .map_err(|_| Error::Unavailable)?;
    std::str::from_utf8(plaintext)
        .map(str::to_owned)
        .map_err(|_| Error::Unavailable)
}

fn cookie<'a>(headers: &'a header::HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for line in headers.get_all(header::COOKIE) {
        for pair in line.to_str().ok()?.split(';') {
            if let Some((key, value)) = pair.trim().split_once('=') {
                if key == name {
                    // A duplicated name is ambiguous: refuse it rather than guess which one wins.
                    if found.is_some() || value.is_empty() {
                        return None;
                    }
                    found = Some(value);
                }
            }
        }
    }
    found
}

type WebResponse = Response<Full<Bytes>>;

fn response(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> WebResponse {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, content_type)
        .header("x-content-type-options", "nosniff")
        // `same-origin`, not `no-referrer`: under `no-referrer` browsers send `Origin: null` on the
        // shell's own form POSTs, which the Origin gate refuses. Cross-site requests still get no referrer.
        .header("referrer-policy", "same-origin")
        .header("content-security-policy", web_shell::CANONICAL_CSP)
        .body(Full::new(body.into()))
        .unwrap()
}

fn denied() -> WebResponse {
    response(
        StatusCode::UNAUTHORIZED,
        "text/plain; charset=utf-8",
        "authentication refused\n",
    )
}

fn forbidden() -> WebResponse {
    response(
        StatusCode::FORBIDDEN,
        "text/plain; charset=utf-8",
        "request refused\n",
    )
}

fn unavailable() -> WebResponse {
    response(
        StatusCode::SERVICE_UNAVAILABLE,
        "text/plain; charset=utf-8",
        "issuer unavailable\n",
    )
}

fn redirect(destination: &str) -> WebResponse {
    let Ok(location) = destination.parse() else {
        return unavailable();
    };
    let mut response = response(StatusCode::SEE_OTHER, "text/plain; charset=utf-8", "");
    response.headers_mut().insert(header::LOCATION, location);
    response
}

fn set_cookie(response: &mut WebResponse, name: &str, value: &str, same_site: &str, ttl: u64) {
    if let Ok(cookie) =
        format!("{name}={value}; Secure; HttpOnly; Path=/; SameSite={same_site}; Max-Age={ttl}")
            .parse()
    {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

/// A sign-in callback's answer to the issuer's cross-site navigation: the session handle goes
/// over in the Lax handoff cookie, and `/login/finish` sets the Strict session cookie.
fn handoff(handle: &str) -> WebResponse {
    let mut response = response(
        StatusCode::OK,
        "text/html; charset=utf-8",
        web_shell::callback_bridge(),
    );
    // The bridge's URL carries the authorization code: keep it out of the /login/finish Referer.
    response.headers_mut().insert(
        "referrer-policy",
        header::HeaderValue::from_static("no-referrer"),
    );
    set_cookie(&mut response, HANDOFF_COOKIE, handle, "Lax", HANDOFF_SECS);
    // Drop any stale session now; Lax so a browser applies it on this cross-site response.
    set_cookie(&mut response, SESSION_COOKIE, "", "Lax", 0);
    response
}

fn form_decode<T: serde::de::DeserializeOwned>(encoded: &[u8]) -> Option<T> {
    if encoded.len() > MAX_FORM {
        return None;
    }
    let mut values = serde_json::Map::new();
    for (name, value) in url::form_urlencoded::parse(encoded) {
        if values
            .insert(
                name.into_owned(),
                serde_json::Value::String(value.into_owned()),
            )
            .is_some()
        {
            return None;
        }
    }
    serde_json::from_value(serde_json::Value::Object(values)).ok()
}

async fn form<T: serde::de::DeserializeOwned>(request: Request<Incoming>) -> Option<T> {
    let content_type = request.headers().get(header::CONTENT_TYPE)?.to_str().ok()?;
    if content_type.split(';').next()?.trim() != "application/x-www-form-urlencoded" {
        return None;
    }
    let body = Limited::new(request.into_body(), MAX_FORM)
        .collect()
        .await
        .ok()?;
    form_decode(&body.to_bytes())
}

impl Issuer {
    pub async fn prepare(config: Config) -> Result<Prepared, Error> {
        config.validate()?;
        let key = config
            .upstream_token_key_file
            .as_deref()
            .map(key_file)
            .transpose()?;
        let mut backoff =
            crate::backoff::Backoff::new(Duration::from_millis(250), Duration::from_secs(30));
        let provider = loop {
            match Provider::discover(config.oidc(), &config.public_origin, key.is_some()).await {
                Ok(provider) => break provider,
                Err(crate::enroll_oidc::Error::DiscoveryUnavailable(category)) => {
                    let delay = backoff.delay();
                    tracing::warn!(
                        category,
                        ?delay,
                        "Mission Control issuer discovery unavailable, retrying"
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(error) => {
                    return Err(Error::Configuration(format!(
                        "mission_control.issuer: OIDC discovery failed: {error:?}"
                    )));
                }
            }
        };
        if key.is_none() {
            tracing::info!("Mission Control upstream revalidation disabled");
        }
        let community = community_provider::discover(&config).await?;
        Ok(Prepared {
            config,
            provider,
            key,
            community,
        })
    }

    pub fn start(prepared: Prepared, authority: Arc<Authority>) -> Arc<Self> {
        let commands = command::Commands::configured(prepared.config.executor.clone())
            .with_remotes(&prepared.config.remote_executors)
            .with_send(prepared.config.send.clone());
        let requests = Arc::new(tokio::sync::Semaphore::new(
            prepared.config.pending_handshakes_global,
        ));
        let community = community_provider::Community::new(&prepared.config, prepared.community);
        let authority_slots = Arc::new(tokio::sync::Semaphore::new(
            prepared.config.pending_handshakes_global,
        ));
        Arc::new(Self {
            requests,
            authority_slots,
            community,
            devices: device::Devices::default(),
            config: prepared.config,
            provider: prepared.provider,
            authority,
            key: prepared.key,
            commands,
            #[cfg(feature = "mc-contracts")]
            decision_history_cursors: decision_history::Cursors::default(),
            pane_budget: pane_view::Budget::default(),
            flows: Mutex::new(HashMap::new()),
            refreshing: Mutex::new(HashMap::new()),
        })
    }

    #[cfg(test)]
    pub(crate) fn start_with_command_authority_for_test(
        prepared: Prepared,
        authority: Arc<Authority>,
        fixture: Arc<command::ExactCommandAuthorityFixture>,
    ) -> Arc<Self> {
        let mut issuer = Self::start(prepared, authority);
        Arc::get_mut(&mut issuer)
            .expect("new issuer is unique")
            .commands = command::Commands::exact(fixture);
        issuer
    }

    #[cfg(test)]
    pub(crate) fn start_with_command_double_for_test(
        prepared: Prepared,
        authority: Arc<Authority>,
        fixture: Arc<command::ExactCommandAuthorityFixture>,
        double: Arc<command::CommandDouble>,
    ) -> Arc<Self> {
        let mut issuer = Self::start(prepared, authority);
        Arc::get_mut(&mut issuer)
            .expect("new issuer is unique")
            .commands = command::Commands::with_double(fixture, double);
        issuer
    }

    pub(crate) fn set_remote_executor_client(
        &self,
        client: Arc<crate::observe_collector_net::Client>,
    ) {
        self.commands.set_remote_client(client);
    }

    /// The node records a browser send binds against: the same hub the projection reads.
    pub(crate) fn set_send_view(&self, hub: Arc<upstream::ReadHub>) {
        self.commands.set_send_view(hub);
    }

    /// The embedded leaf to start, and the slot its router is published in, when browser send goes
    /// through it.
    pub(crate) fn send_leaf(&self) -> Option<(send::LeafSendConfig, send::LeafRouter)> {
        self.commands.send_leaf()
    }

    pub(crate) fn observe_executor(&self, view: &mut executor_wire::ExecutorView) {
        self.commands.observe_executor(view);
    }

    pub(crate) fn recover_commands(&self) -> Result<(), Error> {
        let mut state = self.authority.locked().map_err(|_| Error::Unavailable)?;
        command_store::recover(&mut state.conn, command::now_ms())
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }

    pub(crate) async fn maintain_commands(self: Arc<Self>) -> Result<(), Error> {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cursor = 0;
        let mut next_read_audit_prune = tokio::time::Instant::now();
        loop {
            let tick = timer.tick().await;
            let at = command::now_ms();
            let cutoff = at.saturating_sub(self.config.receipt_retention_secs as i64 * 1_000);
            let prune_audits = tick >= next_read_audit_prune;
            let authority = self.authority.clone();
            tokio::task::spawn_blocking(move || -> Result<(), Error> {
                let state = authority.locked().map_err(|_| Error::Unavailable)?;
                command_store::compact(&state.conn, cutoff, at).map_err(|_| Error::Unavailable)?;
                if prune_audits {
                    let oldest = (at / 1_000).saturating_sub(7 * 86_400);
                    state
                        .conn
                        .execute(
                            "DELETE FROM audit WHERE verb IN ('events', 'pane_view') AND at < ?1",
                            [oldest],
                        )
                        .map_err(|_| Error::Unavailable)?;
                }
                Ok(())
            })
            .await
            .map_err(|_| Error::Unavailable)??;
            if prune_audits {
                next_read_audit_prune = tick + std::time::Duration::from_secs(hour());
            }
            let issuer = self.clone();
            let next_cursor = tokio::task::spawn_blocking(move || -> Result<i64, Error> {
                let mut cursor = cursor;
                issuer
                    .sweep_command_holds(&mut cursor, at)
                    .map_err(|_| Error::Unavailable)?;
                Ok(cursor)
            })
            .await
            .map_err(|_| Error::Unavailable)??;
            cursor = next_cursor;
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The collector's `pending_handshakes_global` pool; community sign-in draws at most a
    /// quarter of it.
    pub(crate) fn request_slots(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.requests)
    }

    pub fn set_node_masked(&self, node: &str, masked: bool) {
        let _ = self.authority.set_node_masked(node, masked);
    }

    fn begin(&self) -> Result<WebResponse, Error> {
        let (viewer_claim, grant_claim) = self
            .authority
            .groups_claims()
            .map_err(|_| Error::Unavailable)?;
        let pending = self
            .provider
            .begin_with_grants(viewer_claim, grant_claim)
            .map_err(|_| Error::Unavailable)?;
        let mut response = redirect(&pending.authorization_url);
        let token = opaque()?;
        let now = now_epoch_secs();
        let mut flows = self.flows.lock().map_err(|_| Error::Unavailable)?;
        flows.retain(|_, flow| flow.expires > now);
        if flows.len() >= 64 {
            return Err(Error::Unavailable);
        }
        let state = digest(pending.state());
        if flows.contains_key(&state) {
            return Err(Error::Unavailable);
        }
        flows.insert(
            state,
            Flow {
                expires: now.saturating_add(self.config.login_flow_ttl_secs as i64),
                cookie_hash: digest(&token),
                pending,
            },
        );
        set_cookie(
            &mut response,
            FLOW_COOKIE,
            &token,
            "Lax",
            self.config.login_flow_ttl_secs,
        );
        Ok(response)
    }

    async fn callback(&self, query: Option<&str>, headers: &header::HeaderMap) -> WebResponse {
        #[derive(Deserialize)]
        struct Callback {
            state: String,
            code: Option<String>,
        }
        let cookie_hash = cookie(headers, FLOW_COOKIE).map(digest);
        let query: Option<Callback> = query.and_then(|query| form_decode(query.as_bytes()));
        let flow = self.flows.lock().ok().and_then(|mut flows| {
            let key = cookie_hash
                .and_then(|value| {
                    flows
                        .iter()
                        .find(|(_, flow)| bool::from(flow.cookie_hash.ct_eq(&value)))
                        .map(|(key, _)| *key)
                })
                .or_else(|| query.as_ref().map(|query| digest(&query.state)))?;
            flows.remove(&key)
        });
        let mut response = match (flow, query, cookie_hash) {
            (Some(flow), Some(query), Some(cookie_hash))
                if flow.expires > now_epoch_secs()
                    && bool::from(flow.cookie_hash.ct_eq(&cookie_hash)) =>
            {
                self.finish_login(flow, query.code.as_deref(), &query.state)
                    .await
            }
            _ => denied(),
        };
        set_cookie(&mut response, FLOW_COOKIE, "", "Lax", 0);
        response
    }

    async fn finish_login(&self, flow: Flow, code: Option<&str>, state: &str) -> WebResponse {
        let Some(code) = code else {
            return denied();
        };
        let Ok(login) = self
            .provider
            .exchange(flow.pending, code, state, now_epoch_secs())
            .await
        else {
            return denied();
        };
        let refresh = match self
            .key
            .as_ref()
            .zip(login.refresh_token.as_deref())
            .map(|(key, token)| encrypt(key, token))
            .transpose()
        {
            Ok(refresh) => refresh,
            Err(_) => return unavailable(),
        };
        let claims = login.claims;
        let issuer = self.config.issuer.clone();
        let groups_claim = login.groups_claim;
        let grants_groups_claim = login.grants_groups_claim;
        let grants_groups = login.grants_groups;
        let issued = match self
            .run_authority(move |authority| {
                authority.login_with_grants(
                    &claims,
                    &issuer,
                    groups_claim.as_deref(),
                    grants_groups_claim.as_deref(),
                    &grants_groups,
                    refresh.as_deref(),
                )
            })
            .await
        {
            Ok(issued) => issued,
            Err(AuthorityError::RoleConflict) => {
                return response(StatusCode::FORBIDDEN, "text/plain", "role_conflict\n");
            }
            Err(AuthorityError::ViewerPolicy(reason)) => {
                tracing::warn!(reason, "Mission Control viewer login refused");
                return denied();
            }
            Err(_) => return denied(),
        };
        handoff(&issued.handle)
    }

    async fn login_finish(&self, headers: &header::HeaderMap) -> WebResponse {
        let mut response = redirect("/");
        set_cookie(&mut response, HANDOFF_COOKIE, "", "Lax", 0);
        let Some(handle) = cookie(headers, HANDOFF_COOKIE) else {
            return response;
        };
        let Ok(record) = self.admit(handle, Carrier::Cookie).await else {
            return response;
        };
        set_cookie(
            &mut response,
            SESSION_COOKIE,
            handle,
            "Strict",
            record
                .absolute_expires_at
                .saturating_sub(now_epoch_secs())
                .max(0) as u64,
        );
        response
    }

    pub(super) fn authority_io(&self) -> Result<AuthorityIo, AuthorityError> {
        let slot = self
            .authority_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthorityError::Busy)?;
        Ok(AuthorityIo {
            slot: Arc::new(slot),
            authority: self.authority.clone(),
        })
    }

    pub(super) async fn run_authority<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Arc<Authority>) -> Result<T, AuthorityError> + Send + 'static,
    ) -> Result<T, AuthorityError> {
        self.authority_io()?.run(call).await
    }

    async fn revalidate(&self, owner: &str, now: i64) -> Result<(), ()> {
        let Some(key) = &self.key else {
            return Ok(());
        };
        let flight = {
            let mut refreshing = self.refreshing.lock().map_err(|_| ())?;
            refreshing.retain(|_, lock| lock.strong_count() != 0);
            if let Some(lock) = refreshing.get(owner).and_then(std::sync::Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                refreshing.insert(owner.to_owned(), Arc::downgrade(&lock));
                lock
            }
        };
        let guard = flight.lock_owned().await;
        let io = self.authority_io().map_err(|_| ())?;
        let lookup_owner = owner.to_owned();
        let Some(refresh) = io
            .run(move |authority| authority.refresh(&lookup_owner))
            .await
            .map_err(|_| ())?
        else {
            return Ok(());
        };
        if now.saturating_sub(refresh.checked_at) < self.config.upstream_revalidate_secs as i64 {
            return Ok(());
        }
        let token = decrypt(key, &refresh.encrypted).map_err(|_| ())?;
        let owner = owner.to_owned();
        match self.provider.refresh(&token).await {
            Ok(rotated) => {
                let encrypted = rotated
                    .as_deref()
                    .map(|token| encrypt(key, token))
                    .transpose()
                    .map_err(|_| ())?;
                io.run(move |authority| {
                    let _guard = guard;
                    authority.record_refresh(&owner, &refresh, encrypted.as_deref())
                })
                .await
                .map_err(|_| ())
            }
            Err(web::RefreshError::InvalidGrant) => {
                io.run(move |authority| {
                    let _guard = guard;
                    authority.invalidate_owner_refresh(&owner, &refresh)
                })
                .await
                .map_err(|_| ())?;
                Err(())
            }
            Err(web::RefreshError::Unavailable) => Ok(()),
        }
    }

    pub async fn admit(&self, handle: &str, carrier: Carrier) -> Result<Record, ()> {
        self.admit_at(handle, carrier, now_epoch_secs()).await
    }

    async fn admit_at(&self, handle: &str, carrier: Carrier, now: i64) -> Result<Record, ()> {
        let initial_handle = handle.to_owned();
        let record = self
            .run_authority(move |authority| authority.admit(&initial_handle, carrier))
            .await
            .map_err(|_| ())?;
        if matches!(record.class, Class::Browser | Class::Native) {
            self.revalidate(&record.principal, now).await?;
            let retry_handle = handle.to_owned();
            return self
                .run_authority(move |authority| authority.admit(&retry_handle, carrier))
                .await
                .map_err(|_| ());
        }
        Ok(record)
    }

    async fn browser_reader(&self, headers: &header::HeaderMap) -> Option<(String, Record)> {
        if headers.contains_key(header::AUTHORIZATION) {
            return None;
        }
        let handle = cookie(headers, SESSION_COOKIE)?;
        let record = self.admit(handle, Carrier::Cookie).await.ok()?;
        Some((handle.to_owned(), record))
    }

    async fn browser(&self, headers: &header::HeaderMap) -> Result<(String, Record), StatusCode> {
        let session = self
            .browser_reader(headers)
            .await
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if session.1.class != Class::Browser {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(session)
    }

    fn synchronizer(&self, handle: &str, supplied: &str) -> bool {
        let expected = csrf(handle);
        bool::from(expected.as_bytes().ct_eq(supplied.as_bytes()))
    }

    fn origin_class(&self, headers: &header::HeaderMap) -> OriginClass {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let Some(origin) = origins.next() else {
            return OriginClass::Absent;
        };
        match origin.to_str() {
            _ if origins.next().is_some() => OriginClass::Foreign,
            Ok(origin) if origin == self.config.public_origin => OriginClass::Exact,
            Ok("null") => OriginClass::Null,
            _ => OriginClass::Foreign,
        }
    }

    /// The Origin gate for owner form POSTs. Browsers send `Origin: null` on a form POST from a
    /// page under a `no-referrer` policy (a page cached from before the policy changed, or an
    /// intermediary that rewrites the header), so `null` passes when the browser also vouches
    /// `Sec-Fetch-Site: same-origin`; the caller must then still match the synchronizer token
    /// against a live session. Absent and foreign origins never pass.
    fn owner_origin(&self, headers: &header::HeaderMap) -> Result<OriginClass, OriginClass> {
        match self.origin_class(headers) {
            OriginClass::Exact => Ok(OriginClass::Exact),
            OriginClass::Null if web_shell::sec_fetch_site(headers) == Some("same-origin") => {
                Ok(OriginClass::Null)
            }
            class => Err(class),
        }
    }

    #[cfg(test)]
    pub async fn handle(&self, request: Request<Incoming>) -> WebResponse {
        self.handle_with_hub(request, None).await
    }

    pub(crate) async fn handle_with_hub(
        &self,
        request: Request<Incoming>,
        hub: Option<&upstream::ReadHub>,
    ) -> WebResponse {
        let method = request.method().clone();
        let route = request.uri().path();
        if route == assets::JS_PATH && method == Method::GET {
            return response(
                StatusCode::OK,
                "application/javascript; charset=utf-8",
                assets::JS_BYTES,
            );
        }
        if route == assets::CSS_PATH && method == Method::GET {
            return response(StatusCode::OK, "text/css; charset=utf-8", assets::CSS_BYTES);
        }
        if !self.config.preview_next
            && (route == "/next/"
                || route == next_assets::JS_PATH
                || route == next_assets::CSS_PATH
                || route == next_assets::GRAPH_PATH)
        {
            return response(StatusCode::NOT_FOUND, "text/plain", "not found\n");
        }
        if self.config.preview_next && route == "/next" && method == Method::GET {
            return redirect("/next/");
        }
        if route == next_assets::JS_PATH && method == Method::GET {
            return response(
                StatusCode::OK,
                "application/javascript; charset=utf-8",
                next_assets::JS_BYTES,
            );
        }
        if route == next_assets::GRAPH_PATH && method == Method::GET {
            return response(
                StatusCode::OK,
                "application/javascript; charset=utf-8",
                next_assets::GRAPH_BYTES,
            );
        }
        if route == next_assets::CSS_PATH && method == Method::GET {
            return response(
                StatusCode::OK,
                "text/css; charset=utf-8",
                next_assets::CSS_BYTES,
            );
        }
        if route == "/favicon.ico" && method == Method::GET {
            return response(StatusCode::NO_CONTENT, "image/x-icon", "");
        }
        if route.starts_with("/community/") {
            return self.community_route(request).await;
        }
        if !matches!(
            route,
            "/" | "/next/"
                | "/login"
                | "/login/callback"
                | "/login/finish"
                | "/logout"
                | "/device"
                | "/public-override"
                | "/public-override-status"
                | "/invites"
                | "/invite"
                | "/invite/redeem"
                | "/invites/revoke"
                | "/reviewers/revoke"
                | "/mission-control/health"
                | "/oauth/device_authorization"
                | "/oauth/token"
        ) {
            return response(StatusCode::NOT_FOUND, "text/plain", "not found\n");
        }
        if !matches!(
            (route, &method),
            ("/login/callback", _) | ("/invite", &Method::GET)
        ) && request.uri().query().is_some()
        {
            return response(StatusCode::BAD_REQUEST, "text/plain", "unexpected query\n");
        }
        if matches!(route, "/oauth/device_authorization" | "/oauth/token")
            && cookie(request.headers(), SESSION_COOKIE)
                .is_some_and(|handle| self.authority.read_only_cookie(handle))
        {
            return forbidden();
        }
        match (method, route) {
            (Method::GET, "/login") => self.begin().unwrap_or_else(|_| unavailable()),
            (Method::GET, "/login/callback") => {
                self.callback(request.uri().query(), request.headers())
                    .await
            }
            (Method::GET, "/login/finish") => self.login_finish(request.headers()).await,
            (Method::POST, "/logout") => self.logout(request).await,
            (Method::GET, "/invites") => self.invites_page(request.headers()).await,
            (Method::POST, "/invites") => self.invite_mint(request).await,
            (Method::GET, "/invite") => self.invite_confirm(request.uri().query()),
            (Method::POST, "/invite/redeem") => self.invite_redeem(request).await,
            (Method::POST, "/invites/revoke") => self.invite_revoke(request, false).await,
            (Method::POST, "/reviewers/revoke") => self.invite_revoke(request, true).await,
            (Method::POST, "/public-override") => self.public_override(request, hub).await,
            (Method::POST, "/public-override-status") => {
                self.public_override_status(request, hub).await
            }
            (Method::GET, "/mission-control/health") => {
                let Some((_, record)) = self.browser_reader(request.headers()).await else {
                    return forbidden();
                };
                if record.grants != authority::Grants::Owner {
                    return forbidden();
                }
                let Ok(pruned) = self
                    .run_authority(|authority| authority.community_reads_pruned())
                    .await
                else {
                    return unavailable();
                };
                response(
                    StatusCode::OK,
                    "application/json",
                    serde_json::json!({"status": "ok", "community_reads_pruned": pruned})
                        .to_string(),
                )
            }
            (Method::GET, "/" | "/next/") => match self.browser_reader(request.headers()).await {
                Some((handle, record)) => {
                    if matches!(
                        web_shell::sec_fetch_site(request.headers()),
                        Some("same-origin" | "none")
                    ) {
                        let audit_record = record.clone();
                        if self
                            .run_authority(move |authority| {
                                authority.audit_grant_use(
                                    &audit_record,
                                    "grant_roster",
                                    Some(&authority::Scope::Fleet),
                                )
                            })
                            .await
                            .is_err()
                        {
                            return unavailable();
                        }
                        // The preview client renders from the WebSocket alone: no server-rendered rows.
                        if route == "/next/" {
                            return response(
                                StatusCode::OK,
                                "text/html; charset=utf-8",
                                web_shell::next_shell(
                                    record.grants.is_coarse_projection(record.class),
                                    &csrf(&handle),
                                ),
                            );
                        }
                        let snapshot = hub.and_then(|h| {
                            let grants = transport::grants(&record);
                            if grants.is_empty() {
                                return None;
                            }
                            let masked = self.authority.masked_nodes().ok()?;
                            let scope = authority::Scope::Fleet;
                            let projection = protocol::Projection {
                                reply_transport_ids: false,
                                endpoint_pages: false,
                                endpoint_custom_title: false,
                                endpoint_session_metadata: false,
                                transcript_grant: false,
                                scope: &scope,
                                grants,
                                masked: &|node| masked.contains(node),
                                activity: true,
                                viewer: record.grants.is_coarse_projection(record.class),
                            };
                            h.snapshot(&projection).ok().flatten().map(|(s, _)| s)
                        });
                        response(
                            StatusCode::OK,
                            "text/html; charset=utf-8",
                            if record.grants.is_coarse_projection(record.class) {
                                web_shell::authenticated_shell_for_viewer(
                                    &csrf(&handle),
                                    snapshot.as_ref(),
                                )
                            } else {
                                let invite_record = record.clone();
                                let (can_invite, not_reviewer) = self
                                    .run_authority(move |authority| {
                                        Ok((
                                            authority.can_manage_invites(&invite_record.record_id),
                                            !authority.is_reviewer(&invite_record).unwrap_or(true),
                                        ))
                                    })
                                    .await
                                    .unwrap_or((false, false));
                                web_shell::authenticated_shell(
                                    &csrf(&handle),
                                    snapshot.as_ref(),
                                    record.class == authority::Class::Browser
                                        && record.grants == authority::Grants::Owner,
                                    can_invite,
                                    not_reviewer,
                                )
                            },
                        )
                    } else {
                        response(
                            StatusCode::OK,
                            "text/html; charset=utf-8",
                            if route == "/next/" {
                                web_shell::next_open_shell()
                            } else {
                                web_shell::no_data_shell()
                            },
                        )
                    }
                }
                None => response(
                    StatusCode::OK,
                    "text/html; charset=utf-8",
                    web_shell::signin_shell(&self.community_buttons(), route == "/next/"),
                ),
            },
            (Method::GET, "/device") => self.device_page(request.headers()).await,
            (Method::POST, "/device") => self.device_approval(request).await,
            (Method::POST, "/oauth/device_authorization") => {
                self.device_authorization(request).await
            }
            (Method::POST, "/oauth/token") => self.device_token(request).await,
            _ => response(
                StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                "method refused\n",
            ),
        }
    }

    async fn logout(&self, request: Request<Incoming>) -> WebResponse {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Logout {
            csrf: String,
        }
        let origin = match self.owner_origin(request.headers()) {
            Ok(origin) => origin,
            Err(origin) => return self.logout_refused(None, "origin_mismatch", origin).await,
        };
        let mut signed_out = redirect("/");
        set_cookie(&mut signed_out, SESSION_COOKIE, "", "Strict", 0);
        // An unknown, revoked or expired session has nothing to revoke: clear the cookie so a
        // stale page can still sign out and land on the sign-in shell. `Origin: null` is only
        // trusted alongside a live session's token, so it gets no such cleanup.
        let Some((handle, record)) = self.browser_reader(request.headers()).await else {
            if origin != OriginClass::Exact {
                return self.logout_refused(None, "no_session", origin).await;
            }
            let origin_str = origin.as_str().to_owned();
            if self
                .run_authority(move |authority| {
                    authority.audit_logout("logout_stale_cleared", None, None, &origin_str)
                })
                .await
                .is_err()
            {
                return unavailable();
            }
            return signed_out;
        };
        let Some(payload): Option<Logout> = form(request).await else {
            return self.logout_refused(Some(&record), "bad_form", origin).await;
        };
        if !self.synchronizer(&handle, &payload.csrf) {
            return self
                .logout_refused(Some(&record), "csrf_mismatch", origin)
                .await;
        }
        let record_id = record.record_id.clone();
        if self
            .run_authority(move |authority| authority.revoke(&record_id))
            .await
            .is_err()
        {
            return unavailable();
        }
        signed_out
    }

    async fn public_override_status(
        &self,
        request: Request<Incoming>,
        hub: Option<&upstream::ReadHub>,
    ) -> WebResponse {
        use http_body_util::BodyExt;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Lookup {
            node: String,
            session_id: String,
            csrf: String,
        }

        if self.owner_origin(request.headers()).is_err() {
            return forbidden();
        }
        let headers = request.headers().clone();
        let Ok((handle, record)) = self.browser(&headers).await else {
            return forbidden();
        };
        if record.grants != authority::Grants::Owner {
            return forbidden();
        }
        let Ok(bytes) = http_body_util::Limited::new(request.into_body(), 4096)
            .collect()
            .await
        else {
            return forbidden();
        };
        let Ok(payload) = serde_json::from_slice::<Lookup>(&bytes.to_bytes()) else {
            return forbidden();
        };
        if !self.synchronizer(&handle, &payload.csrf)
            || !self
                .authority
                .masked_nodes()
                .is_ok_and(|nodes| !nodes.contains(&payload.node))
        {
            return forbidden();
        }
        let Some(client) = hub.and_then(|h| h.peer_client()) else {
            return unavailable();
        };
        let result = client
            .public_override_status(
                &payload.node,
                serde_json::json!({
                    "v": 1, "session_id": payload.session_id, "principal": record.principal,
                }),
            )
            .await;
        if !self.browser(&headers).await.is_ok_and(|(_, current)| {
            current.record_id == record.record_id
                && current.principal == record.principal
                && current.grants == authority::Grants::Owner
        }) || !self
            .authority
            .masked_nodes()
            .is_ok_and(|nodes| !nodes.contains(&payload.node))
        {
            return forbidden();
        }
        match result {
            Ok(status)
                if status.key.session_id == payload.session_id
                    && !status.key.generation.is_empty() =>
            {
                response(
                    StatusCode::OK,
                    "application/json",
                    serde_json::to_string(&status).unwrap_or_default(),
                )
            }
            _ => response(
                StatusCode::NOT_FOUND,
                "application/json",
                r#"{"status":"refused","code":"not_found_or_denied"}"#,
            ),
        }
    }

    async fn public_override(
        &self,
        request: Request<Incoming>,
        hub: Option<&upstream::ReadHub>,
    ) -> WebResponse {
        use crate::mission_control::executor_wire::ExchangeError;
        use crate::public_selection as ps;
        use http_body_util::BodyExt;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OverridePost {
            node: String,
            session_id: String,
            generation: String,
            action: ps::Action,
            #[serde(default = "default_override_activation")]
            activation: ps::Activation,
            csrf: String,
        }
        fn default_override_activation() -> ps::Activation {
            ps::Activation::Forward
        }

        if self.owner_origin(request.headers()).is_err() {
            return forbidden();
        }
        let (handle, record) = match self.browser(request.headers()).await {
            Ok(session) if session.1.grants == authority::Grants::Owner => session,
            Ok(_) | Err(StatusCode::FORBIDDEN) => return forbidden(),
            Err(_) => return denied(),
        };
        let is_json = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json"));
        let payload: OverridePost = if is_json {
            let Ok(limited) =
                BodyExt::collect(http_body_util::Limited::new(request.into_body(), 4096)).await
            else {
                return forbidden();
            };
            let Ok(parsed) = serde_json::from_slice(&limited.to_bytes()) else {
                return forbidden();
            };
            parsed
        } else {
            let Some(parsed) = form(request).await else {
                return forbidden();
            };
            parsed
        };
        if !self.synchronizer(&handle, &payload.csrf) {
            return forbidden();
        }
        if payload.node.trim().is_empty()
            || payload.session_id.trim().is_empty()
            || payload.generation.trim().is_empty()
        {
            return response(
                StatusCode::BAD_REQUEST,
                "application/json",
                r#"{"status":"refused","code":"invalid"}"#,
            );
        }
        let action_str = match payload.action {
            ps::Action::Public => "public",
            ps::Action::Private => "private",
            ps::Action::Clear => "clear",
        };
        let activation_str = match payload.activation {
            ps::Activation::Forward => "forward",
            ps::Activation::Backfill => "backfill",
        };
        let audit_record = record.clone();
        let audit_node = payload.node.clone();
        let audit_session = payload.session_id.clone();
        let audit_gen = payload.generation.clone();
        if self
            .run_authority(move |authority| {
                authority.audit_public_override(
                    &audit_record,
                    &audit_node,
                    &audit_session,
                    &audit_gen,
                    action_str,
                    activation_str,
                    "requested",
                )
            })
            .await
            .is_err()
        {
            return unavailable();
        }
        let Some(client) = hub.and_then(|h| h.peer_client()) else {
            return unavailable();
        };
        let wire_body = serde_json::json!({
            "v": 1,
            "session_id": payload.session_id,
            "generation": payload.generation,
            "action": payload.action,
            "activation": payload.activation,
            "principal": record.principal,
        });
        match client.public_override(&payload.node, &wire_body).await {
            Ok(bytes) => {
                let parsed: serde_json::Value =
                    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                let status = match (parsed["status"].as_str(), parsed["code"].as_str()) {
                    (Some("ok"), _) => StatusCode::OK,
                    (Some("refused"), Some("denied")) => StatusCode::FORBIDDEN,
                    (Some("refused"), Some("unrecorded")) => StatusCode::NOT_FOUND,
                    (Some("refused"), Some("invalid")) => StatusCode::BAD_REQUEST,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                response(
                    status,
                    "application/json",
                    String::from_utf8_lossy(&bytes).into_owned(),
                )
            }
            Err(ExchangeError::Ambiguous) => response(
                StatusCode::BAD_GATEWAY,
                "application/json",
                r#"{"status":"effect_unknown","code":"effect_unknown"}"#,
            ),
            Err(_) => response(
                StatusCode::BAD_GATEWAY,
                "application/json",
                r#"{"status":"error","code":"unavailable"}"#,
            ),
        }
    }

    /// Audits and logs a refused sign-out by reason and Origin class; never the token or handle.
    async fn logout_refused(
        &self,
        record: Option<&Record>,
        reason: &'static str,
        origin: OriginClass,
    ) -> WebResponse {
        let origin = origin.as_str().to_owned();
        let record = record.cloned();
        tracing::warn!(reason, origin = %origin, "Mission Control sign-out refused");
        if self
            .run_authority(move |authority| {
                authority.audit_logout("logout_refused", record.as_ref(), Some(reason), &origin)
            })
            .await
            .is_err()
        {
            return unavailable();
        }
        forbidden()
    }
}

/// How a request's Origin header relates to the public origin. Several Origin headers are foreign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OriginClass {
    Exact,
    Null,
    Absent,
    Foreign,
}

impl OriginClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Null => "null",
            Self::Absent => "absent",
            Self::Foreign => "foreign",
        }
    }
}

pub(crate) fn csrf(handle: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"xmsg mission control synchronizer\0");
    hash.update(handle);
    hex::encode(hash.finalize())
}

#[cfg(test)]
pub(crate) mod tests;
