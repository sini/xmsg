use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io,
    net::{Shutdown, TcpStream},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

mod community;
mod general;
pub(super) use general::invites::REVIEWER_ISSUER;
mod grant_policy;
mod viewer;
pub(crate) use community::{valid_provider_id, CommunityCapability, CommunityConfig};
pub(crate) use grant_policy::{GrantConfigEntry, GrantPolicy, GrantPreset, Permission};
pub(crate) use viewer::{AllowlistEntry, GroupEntry, ViewerPolicy};

#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthorityError {
    #[error("invalid authority request or configuration")]
    Invalid,
    #[error("authority request refused")]
    Denied,
    #[error("authority principal no longer entitled")]
    Forbidden,
    #[error("role_conflict")]
    RoleConflict,
    #[error("{0}")]
    ViewerPolicy(&'static str),
    #[error("{0}")]
    GrantPolicy(String),
    #[error("authority lock held")]
    Busy,
    #[error("authority storage unavailable")]
    Storage,
}

impl From<rusqlite::Error> for AuthorityError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

type Result<T> = std::result::Result<T, AuthorityError>;

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AuthorityConfig {
    pub allowlist: Vec<String>,
    pub viewer_policy: ViewerPolicy,
    pub grant_policy: GrantPolicy,
    pub nodes: Vec<String>,
    pub session_idle_secs: u64,
    pub session_absolute_secs: u64,
    pub native_idle_secs: u64,
    pub native_absolute_secs: u64,
    pub machine_token_default_secs: u64,
    pub machine_token_max_secs: u64,
    pub delegated_grant_max_secs: u64,
    pub delegated_rate_ceiling: u32,
    pub delegated_wildcards: bool,
    pub revocation_slo_ms: u64,
    pub authority_watchdog_ms: u64,
    pub community: CommunityConfig,
}

impl Default for AuthorityConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            viewer_policy: ViewerPolicy::default(),
            grant_policy: GrantPolicy::default(),
            nodes: Vec::new(),
            session_idle_secs: 604_800,
            session_absolute_secs: 2_592_000,
            native_idle_secs: 2_592_000,
            native_absolute_secs: 7_776_000,
            machine_token_default_secs: 7_776_000,
            machine_token_max_secs: 31_536_000,
            delegated_grant_max_secs: 7_776_000,
            delegated_rate_ceiling: 5,
            delegated_wildcards: false,
            revocation_slo_ms: 1_000,
            authority_watchdog_ms: 250,
            community: CommunityConfig::default(),
        }
    }
}

impl AuthorityConfig {
    fn validate(&self) -> Result<()> {
        if self.session_idle_secs == 0
            || self.session_absolute_secs < self.session_idle_secs
            || self.native_idle_secs == 0
            || self.native_absolute_secs < self.native_idle_secs
            || self.machine_token_default_secs == 0
            || self.machine_token_max_secs < self.machine_token_default_secs
            || self.delegated_grant_max_secs == 0
            || self.delegated_rate_ceiling == 0
            || self.authority_watchdog_ms == 0
            || self.authority_watchdog_ms.saturating_mul(2) >= self.revocation_slo_ms
            || self.revocation_slo_ms > 86_400_000
            || self.allowlist.iter().any(|email| !bounded(email, 320))
            || self.nodes.iter().any(|node| !valid_node(node))
            || !self.community.valid()
        {
            return Err(AuthorityError::Invalid);
        }
        for seconds in [
            self.session_absolute_secs,
            self.native_absolute_secs,
            self.machine_token_max_secs,
            self.delegated_grant_max_secs,
        ] {
            if seconds > i64::MAX as u64 / 2 {
                return Err(AuthorityError::Invalid);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Class {
    Browser,
    Viewer,
    Native,
    Machine,
    Delegated,
    /// A community-provider login: the fixed read-only community capabilities, never a grant.
    Community,
}

/// The original exact-owner path for captured message bodies.
pub(super) fn allows_message_body(record: &Record, node: Option<&str>) -> bool {
    record.class != Class::Viewer
        && record.grants == Grants::Owner
        && node.is_none_or(|node| record.grants.allows_transcript_node(node))
        && record.grants.has_permission(Permission::ObserveFull)
        && record.grants.has_permission(Permission::Transcript)
}

impl State {
    pub(super) fn allows_message_body(&self, record: &Record, node: Option<&str>) -> bool {
        if allows_message_body(record, node) {
            return true;
        }
        let Grants::Granted {
            preset: Some(GrantPreset::Owner),
            scope,
            ..
        } = &record.grants
        else {
            return false;
        };
        let [Scope::Node { node: allowed }] = scope.as_slice() else {
            return false;
        };
        record.class == Class::Browser
            && record.on_behalf_of.is_none()
            && record.parent_record.is_none()
            && node.is_none_or(|node| node == allowed)
            && record.grants.allows_transcript_node(allowed)
            && self
                .oidc_granted_identity(&record.principal)
                .is_ok_and(|identity| identity.is_some())
    }

    pub(super) fn body_release_allowed(&self, record: &Record, node: &str) -> bool {
        !self.node_masked(node)
            && self.command_record(&record.record_id).is_ok_and(|current| {
                current.policy_generation == record.policy_generation
                    && current.grants == record.grants
                    && self.allows_message_body(&current, Some(node))
            })
    }

    pub(super) fn transcript_release_allowed(
        &self,
        record: &Record,
        node: &str,
        community: bool,
    ) -> bool {
        if self.node_masked(node) {
            return false;
        }
        if community {
            self.community_enabled
                && self.records.get(&record.record_id).is_some_and(|entry| {
                    !entry.record.revoked
                        && fresh(&entry.record, now())
                        && entry.record.policy_generation == record.policy_generation
                        && entry.record.grants == record.grants
                        && entry.record.class == Class::Community
                })
        } else {
            self.command_record(&record.record_id).is_ok_and(|current| {
                current.policy_generation == record.policy_generation
                    && current.grants == record.grants
                    && current.class != Class::Viewer
                    && current.grants.allows_transcript_node(node)
            })
        }
    }
}

impl Authority {
    pub(super) fn allows_message_body(&self, record: &Record, node: Option<&str>) -> bool {
        self.locked()
            .is_ok_and(|state| state.allows_message_body(record, node))
    }

    pub(super) fn current_sender_readback_identity(
        &self,
        record: &Record,
        node: &str,
    ) -> std::result::Result<(String, String), super::request::Code> {
        use super::request::Code;
        let state = self.locked().map_err(|_| Code::Internal)?;
        let current = state
            .command_record(&record.record_id)
            .map_err(|_| Code::Forbidden)?;
        if current.policy_generation != record.policy_generation
            || !state.allows_message_body(&current, Some(node))
        {
            return Err(Code::Forbidden);
        }
        if state.node_masked(node) {
            return Err(Code::NotFoundOrDenied);
        }
        let actor = state
            .owner_send_actor(&current)
            .map_err(|_| Code::Internal)?
            .ok_or(Code::Forbidden)?;
        Ok((actor.issuer, actor.subject))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Carrier {
    Cookie,
    #[allow(dead_code, reason = "Mission Control transport carrier")]
    Bearer,
}

impl Class {
    pub(super) fn matches_carrier(self, carrier: Carrier) -> bool {
        matches!(self, Self::Browser | Self::Viewer | Self::Community)
            == (carrier == Carrier::Cookie)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Scope {
    Fleet,
    Node {
        node: String,
    },
    Session {
        node: String,
        endpoint: String,
    },
    Executor {
        node: String,
    },
    Attention,
    /// One executor session generation's live view. Subscribable by an entitled owner record
    /// only; never a grant, so no machine or delegated mint may carry it.
    LiveView {
        node: String,
        session_id: String,
        generation: u64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub node: String,
    pub endpoint: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DelegatedGrant {
    pub holder: String,
    pub verbs: Vec<String>,
    pub targets: Vec<Target>,
    pub presenter: Option<String>,
    pub expires_at: i64,
    pub rate: u32,
    pub read_scope: Option<Vec<Scope>>,
    #[serde(default)]
    pub confirm_verbs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Grants {
    Owner,
    Granted {
        #[serde(default)]
        preset: Option<GrantPreset>,
        #[serde(default)]
        permissions: Vec<Permission>,
        scope: Vec<Scope>,
        grant_name: String,
    },
    Machine {
        name: String,
        scope: Vec<Scope>,
        rate: u32,
        #[serde(default)]
        permissions: Vec<Permission>,
    },
    Delegated {
        grant: DelegatedGrant,
    },
    /// Carries no permission list; the capabilities are the closed community set.
    Community,
}

impl Grants {
    pub(super) fn has_permission(&self, permission: Permission) -> bool {
        match self {
            Self::Owner => true,
            Self::Granted {
                preset,
                permissions,
                ..
            } => {
                if permissions.is_empty() {
                    preset.is_some_and(|p| p.permissions().contains(&permission))
                } else {
                    permissions.contains(&permission)
                }
            }
            Self::Machine { permissions, .. } => permissions.contains(&permission),
            Self::Delegated { .. } | Self::Community => false,
        }
    }

    pub(super) fn is_coarse_projection(&self, class: Class) -> bool {
        if class == Class::Viewer {
            return true;
        }
        match self {
            Self::Owner | Self::Delegated { .. } => false,
            Self::Community => true,
            Self::Granted { .. } => !self.has_permission(Permission::ObserveFull),
            Self::Machine { permissions, .. } => {
                !permissions.is_empty() && !permissions.contains(&Permission::ObserveFull)
            }
        }
    }

    pub(super) fn allows_device(&self) -> bool {
        self.has_permission(Permission::Device)
    }

    pub(super) fn allows_executor_node(&self, node: &str) -> bool {
        let in_scope = |scope: &[Scope]| {
            scope.iter().any(|allowed| match allowed {
                Scope::Fleet => true,
                Scope::Node { node: allowed_node } | Scope::Executor { node: allowed_node } => {
                    allowed_node == node
                }
                Scope::Session { .. } | Scope::Attention | Scope::LiveView { .. } => false,
            })
        };
        match self {
            Self::Owner => true,
            Self::Granted { scope, .. } | Self::Machine { scope, .. } => in_scope(scope),
            Self::Delegated { .. } | Self::Community => false,
        }
    }

    pub(super) fn allows_transcript_node(&self, node: &str) -> bool {
        if !self.has_permission(Permission::ObserveFull)
            || !self.has_permission(Permission::Transcript)
        {
            return false;
        }
        let in_scope = |scope: &[Scope]| {
            scope.iter().any(|allowed| match allowed {
                Scope::Fleet => true,
                Scope::Node { node: allowed_node } => allowed_node == node,
                Scope::Executor { .. }
                | Scope::Session { .. }
                | Scope::Attention
                | Scope::LiveView { .. } => false,
            })
        };
        match self {
            Self::Owner => true,
            Self::Granted { scope, .. } | Self::Machine { scope, .. } => in_scope(scope),
            Self::Delegated { .. } | Self::Community => false,
        }
    }
}

pub(super) fn scope_contained(requested: &Scope, allowed: &[Scope]) -> bool {
    if allowed.iter().any(|entry| matches!(entry, Scope::Fleet)) {
        return true;
    }
    match requested {
        Scope::Fleet => false,
        Scope::Node { node } => allowed.iter().any(
            |entry| matches!(entry, Scope::Node { node: allowed_node } if allowed_node == node),
        ),
        Scope::Session { node, endpoint } => allowed.iter().any(|entry| match entry {
            Scope::Node { node: allowed_node } => allowed_node == node,
            Scope::Session {
                node: allowed_node,
                endpoint: allowed_endpoint,
            } => allowed_node == node && allowed_endpoint == endpoint,
            _ => false,
        }),
        Scope::Executor { node } => allowed.iter().any(|entry| {
            matches!(
                entry,
                Scope::Node { node: allowed_node } | Scope::Executor { node: allowed_node }
                    if allowed_node == node
            )
        }),
        Scope::Attention => allowed
            .iter()
            .any(|entry| matches!(entry, Scope::Attention)),
        // A live view is never a grant, so no mint can carry it.
        Scope::LiveView { .. } => false,
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub record_id: String,
    pub class: Class,
    pub session_id: String,
    pub principal: String,
    pub on_behalf_of: Option<String>,
    pub parent_record: Option<String>,
    pub grants: Grants,
    pub policy_generation: i64,
    pub created_at: i64,
    pub last_used_at: i64,
    pub idle_expires_at: i64,
    pub absolute_expires_at: i64,
    pub revoked: bool,
}

pub(crate) struct Issued {
    pub handle: String,
    pub record: Record,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Audit {
    pub at: i64,
    pub action: String,
    pub principal: Option<String>,
    pub record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executor_request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_scope: Option<Vec<Scope>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<AuditIdentity>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct AuditIdentity {
    pub iss: String,
    pub sub: String,
    pub email: Option<String>,
}

pub(crate) struct Refresh {
    pub encrypted: Vec<u8>,
    pub checked_at: i64,
}

#[cfg(test)]
thread_local! {
    static TEST_WALL_CLOCK: std::cell::Cell<Option<SystemTime>> = const { std::cell::Cell::new(None) };
}

fn wall_sample() -> SystemTime {
    #[cfg(test)]
    if let Some(time) = TEST_WALL_CLOCK.with(std::cell::Cell::get) {
        return time;
    }
    SystemTime::now()
}

fn checked_wall_time() -> Result<Duration> {
    let since_epoch = wall_sample()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthorityError::Denied)?;
    if !(1..=i64::MAX as u64).contains(&since_epoch.as_secs()) {
        return Err(AuthorityError::Denied);
    }
    Ok(since_epoch)
}

fn now() -> i64 {
    checked_wall_time().map_or(0, |value| value.as_secs() as i64)
}

fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn valid_scopes(nodes: &[String], scopes: &[Scope]) -> bool {
    !scopes.is_empty()
        && scopes.len() <= 256
        && scopes.iter().all(|scope| match scope {
            Scope::Fleet | Scope::Attention => true,
            Scope::Node { node } => nodes.contains(node),
            Scope::Session { node, endpoint } => {
                nodes.contains(node) && valid_endpoint(node, endpoint)
            }
            Scope::Executor { node } => nodes.contains(node),
            Scope::LiveView { .. } => false,
        })
}

pub(super) fn valid_node(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 128
        && node
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub(super) fn valid_endpoint(node: &str, endpoint: &str) -> bool {
    if !valid_node(node) || endpoint.len() > 512 {
        return false;
    }
    endpoint.rsplit_once('@').is_some_and(|(key, suffix)| {
        suffix == node
            && if let Some((_, child)) = crate::client::split_subaddress(key) {
                crate::claim::validate_subagent_id(child).is_ok_and(|checked| checked == child)
            } else {
                crate::client::is_instance_ref(key)
                    || crate::client::validate_service_name(key).is_ok()
            }
    })
}

fn opaque() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| AuthorityError::Storage)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn handle_digest(handle: &str) -> Result<[u8; 32]> {
    if handle.len() != 43
        || URL_SAFE_NO_PAD
            .decode(handle)
            .map_or(true, |decoded| decoded.len() != 32)
    {
        return Err(AuthorityError::Denied);
    }
    Ok(Sha256::digest(handle.as_bytes()).into())
}

fn encode<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|_| AuthorityError::Storage)
}

fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| AuthorityError::Storage)
}

fn private_file(name: &Path, create: bool) -> Result<Option<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(name);
    let file = match file {
        Ok(file) => file,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(AuthorityError::Storage),
    };
    check_private_file(&file)?;
    Ok(Some(file))
}

fn check_private_file(file: &File) -> Result<()> {
    let metadata = file.metadata().map_err(|_| AuthorityError::Storage)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(AuthorityError::Storage);
    }
    Ok(())
}

fn authority_lock(dir: &Path) -> Result<File> {
    let uid = unsafe { libc::geteuid() };
    crate::agent::ensure_secure_socket_dir(dir, uid).map_err(|_| AuthorityError::Storage)?;
    let metadata = fs::symlink_metadata(dir).map_err(|_| AuthorityError::Storage)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(AuthorityError::Storage);
    }
    let file = private_file(&dir.join("authority.lock"), true)?.ok_or(AuthorityError::Storage)?;
    lock_authority(&file, libc::LOCK_EX)?;
    Ok(file)
}

fn lock_authority(file: &File, mode: i32) -> Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err(match io::Error::last_os_error().kind() {
            io::ErrorKind::WouldBlock => AuthorityError::Busy,
            _ => AuthorityError::Storage,
        });
    }
    Ok(())
}

fn inspect_private_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| AuthorityError::Storage)?;
    check_private_file(&file)?;
    Ok(file)
}

pub(super) fn inspect_offline<T>(
    directory: &Path,
    read: impl FnOnce(&Connection) -> Result<T>,
) -> Result<T> {
    // SQLite's no-follow flag rejects symlinks in parent components too.
    let directory = fs::canonicalize(directory).map_err(|_| AuthorityError::Storage)?;
    let lock = inspect_private_file(&directory.join("authority.lock"))?;
    lock_authority(&lock, libc::LOCK_SH)?;
    let path = directory.join("authority.sqlite");
    let _file = inspect_private_file(&path)?;
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    read(&conn)
}

pub(super) fn read_audit_records(conn: &Connection) -> Result<Vec<Audit>> {
    let mut stmt = conn.prepare(
                "SELECT a.at, a.action, a.principal, a.record_id, a.actor, a.on_behalf_of,
                        a.via, a.node, a.endpoint, a.verb, a.request_id, a.outcome, a.read_scope,
                        a.grant_name, a.receipt_id, COALESCE(g.issuer, o.issuer, v.issuer),
                        COALESCE(g.subject, o.subject, v.subject), COALESCE(g.email, o.email),
                        a.executor_request_id, a.code, a.after_cursor
                 FROM audit a
                 LEFT JOIN general_principals g ON g.principal = COALESCE(a.on_behalf_of, a.principal)
                 LEFT JOIN owners o ON o.principal = COALESCE(a.on_behalf_of, a.principal)
                 LEFT JOIN viewers v ON v.principal = COALESCE(a.on_behalf_of, a.principal)
                 ORDER BY a.sequence DESC LIMIT 1000",
            )?;
    let rows = stmt.query_map([], |row| {
        Ok(Audit {
            at: row.get(0)?,
            action: row.get(1)?,
            principal: row.get(2)?,
            record_id: row.get(3)?,
            actor: row.get(4)?,
            on_behalf_of: row.get(5)?,
            via: row.get(6)?,
            node: row.get(7)?,
            endpoint: row.get(8)?,
            verb: row.get(9)?,
            request_id: row.get(10)?,
            executor_request_id: row.get(18)?,
            outcome: row.get(11)?,
            code: row.get(19)?,
            grant_name: row.get(13)?,
            receipt_id: row.get(14)?,
            after: row
                .get::<_, Option<String>>(20)?
                .and_then(|value| value.parse::<i64>().ok()),
            identity: match (row.get(15)?, row.get(16)?) {
                (Some(iss), Some(sub)) => Some(AuditIdentity {
                    iss,
                    sub,
                    email: row.get(17)?,
                }),
                _ => None,
            },
            read_scope: row
                .get::<_, Option<String>>(12)?
                .map(|scope| serde_json::from_str(&scope))
                .transpose()
                .map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        12,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

fn sort_records(records: &mut [Record]) {
    records.sort_unstable_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then(a.record_id.cmp(&b.record_id))
    });
}

pub(super) fn read_records(conn: &Connection) -> Result<Vec<Record>> {
    let mut stmt = conn.prepare("SELECT record FROM records")?;
    let mut records = Vec::new();
    for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
        records.push(decode(&row?)?);
    }
    sort_records(&mut records);
    Ok(records)
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS metadata (
    id INTEGER PRIMARY KEY CHECK(id = 1), generation INTEGER NOT NULL, allowlist TEXT NOT NULL,
    nodes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verified_send_names (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY(issuer, subject)
);
CREATE TABLE IF NOT EXISTS owners (
    principal TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, issuer TEXT NOT NULL,
    subject TEXT NOT NULL, entitled INTEGER NOT NULL, UNIQUE(issuer, subject)
);
CREATE TABLE IF NOT EXISTS owner_email_aliases (
    email TEXT PRIMARY KEY, principal TEXT NOT NULL REFERENCES owners(principal)
);
CREATE INDEX IF NOT EXISTS owner_email_aliases_principal ON owner_email_aliases(principal);
CREATE TABLE IF NOT EXISTS records (
    id TEXT PRIMARY KEY, digest BLOB UNIQUE NOT NULL, record TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS viewer_policy (
    id INTEGER PRIMARY KEY CHECK(id = 1), policy TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS viewers (
    principal TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
    UNIQUE(issuer, subject)
);
CREATE TABLE IF NOT EXISTS viewer_emails (
    email TEXT PRIMARY KEY, principal TEXT NOT NULL REFERENCES viewers(principal)
);
CREATE TABLE IF NOT EXISTS viewer_records (
    record_id TEXT PRIMARY KEY REFERENCES records(id), grant TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS general_policy (
    id INTEGER PRIMARY KEY CHECK(id = 1), policy TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS general_principals (
    principal TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
    email TEXT, UNIQUE(issuer, subject)
);
CREATE TABLE IF NOT EXISTS general_emails (
    email TEXT PRIMARY KEY, principal TEXT NOT NULL REFERENCES general_principals(principal)
);
CREATE TABLE IF NOT EXISTS general_refresh_tokens (
    principal TEXT PRIMARY KEY REFERENCES general_principals(principal),
    ciphertext BLOB NOT NULL, checked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS general_records (
    record_id TEXT PRIMARY KEY REFERENCES records(id), grant_name TEXT NOT NULL,
    decision TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviewer_principals (
    principal TEXT PRIMARY KEY, label TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reviewer_invites (
    digest BLOB PRIMARY KEY, invite_id TEXT UNIQUE NOT NULL,
    grant_name TEXT NOT NULL, label TEXT NOT NULL, minted_by TEXT NOT NULL,
    minted_record TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','redeemed','revoked')),
    redeemed_record TEXT
);
CREATE TABLE IF NOT EXISTS reviewer_transcript_invites (
    invite_id TEXT PRIMARY KEY REFERENCES reviewer_invites(invite_id) ON DELETE CASCADE,
    grant_digest BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS reviewer_invites_pending ON reviewer_invites(expires_at) WHERE state='pending';
CREATE TABLE IF NOT EXISTS native_parent_leases (
    record_id TEXT PRIMARY KEY REFERENCES records(id)
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    owner TEXT PRIMARY KEY REFERENCES owners(principal), ciphertext BLOB NOT NULL,
    checked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL,
    principal TEXT, record_id TEXT
);
CREATE INDEX IF NOT EXISTS audit_record_action_at ON audit(record_id, action, at);
";

/// One audit row of a batched text read.
pub(crate) struct TextAudit<'a> {
    pub body: bool,
    pub recipient_copy: bool,
    pub node: &'a str,
    pub message_id: &'a str,
    pub after: Option<i64>,
    pub outcome: &'a str,
}

struct Stored {
    digest: [u8; 32],
    record: Record,
}

pub(super) struct State {
    pub(super) conn: Connection,
    generation: i64,
    // Viewer policy applies allocate an epoch without changing the global generation floor.
    last_generation: i64,
    records: HashMap<String, Stored>,
    by_digest: HashMap<[u8; 32], String>,
    viewer_policy: ViewerPolicy,
    grant_policy: GrantPolicy,
    #[cfg(test)]
    suppress_push: bool,
    #[cfg(test)]
    test_epoch_secs: Option<i64>,
    #[cfg(test)]
    admission_reads: u64,
    #[cfg(test)]
    synthetic_records: HashSet<[u8; 32]>,
    #[cfg(test)]
    last_revoke: Option<(i64, Instant)>,
    #[cfg(test)]
    last_handoff: Option<Instant>,
    #[cfg(test)]
    watchdog_tick: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    projection_gate: Option<Arc<super::writer::ProjectionGate>>,
    #[cfg(test)]
    abort_delay: Option<Duration>,
    #[cfg(test)]
    abort_fired: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    abort_fired_at: Arc<Mutex<Option<Instant>>>,
    #[cfg(test)]
    abort_armed_at: Arc<Mutex<Option<Instant>>>,

    masked_nodes: HashSet<String>,
    community_enabled: bool,
    /// Community provider id to its current configuration digest.
    community_providers: HashMap<String, String>,
    live: HashMap<u64, Registration>,
    #[allow(dead_code, reason = "Mission Control transport registry")]
    next_live_id: u64,
}

pub(crate) struct Authority {
    state: Mutex<State>,
    config: AuthorityConfig,
    allowlist: HashSet<String>,
    _lock: File,
}

fn audit(
    tx: &Transaction<'_>,
    at: i64,
    action: &str,
    principal: Option<&str>,
    record_id: Option<&str>,
) -> Result<()> {
    tx.execute(
        "INSERT INTO audit(at, action, principal, record_id) VALUES (?1, ?2, ?3, ?4)",
        params![at, action, principal, record_id],
    )?;
    Ok(())
}

fn persist_record(tx: &Transaction<'_>, digest: &[u8; 32], record: &Record) -> Result<()> {
    let changed = tx.execute(
        "UPDATE records SET record=?3 WHERE id=?1 AND digest=?2",
        params![record.record_id, digest.as_slice(), encode(record)?],
    )?;
    if changed != 1 {
        return Err(AuthorityError::Storage);
    }
    Ok(())
}

fn affected(record: &Record, principal: &str) -> bool {
    record.principal == principal || record.on_behalf_of.as_deref() == Some(principal)
}

fn owner_for(record: &Record) -> &str {
    record.on_behalf_of.as_deref().unwrap_or(&record.principal)
}

impl State {
    #[cfg(feature = "read-grpc")]
    pub(super) fn same_read_masks(&self, masks: &HashSet<String>) -> bool {
        self.masked_nodes == *masks
    }

    #[cfg(feature = "mc-contracts")]
    pub(super) fn decision_history_masks(&self) -> Vec<&str> {
        let mut masks: Vec<_> = self.masked_nodes.iter().map(String::as_str).collect();
        masks.sort_unstable();
        masks
    }

    pub(super) fn node_masked(&self, node: &str) -> bool {
        self.masked_nodes.contains(node)
    }

    pub(super) fn grant_name(&self, record_id: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT grant_name FROM general_records WHERE record_id = ?1
                 UNION ALL
                 SELECT g.grant_name FROM records r JOIN general_records g
                     ON g.record_id = json_extract(r.record, '$.parent_record')
                 WHERE r.id = ?1 LIMIT 1",
                [record_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn record_generation(&self, record: &Record) -> i64 {
        self.generation.max(record.policy_generation)
    }

    pub(super) fn publish_command(&self, record_id: &str, reply: super::command::Reply) {
        for registration in self
            .live
            .values()
            .filter(|row| row.record_id == record_id && row.invalidation.is_none())
        {
            if let Some(lane) = &registration.command_lane {
                lane.deliver(reply.clone());
            }
        }
    }

    pub(super) fn command_record(&self, id: &str) -> Result<Record> {
        self.command_record_with_time(id).map(|(record, _)| record)
    }

    pub(super) fn command_record_with_time(&self, id: &str) -> Result<(Record, i64)> {
        let record = &self.records.get(id).ok_or(AuthorityError::Denied)?.record;
        let at = now();
        if matches!(record.class, Class::Viewer | Class::Community)
            || !fresh(record, at)
            || !self.record_entitled(record, at)?
        {
            return Err(AuthorityError::Denied);
        }
        Ok((record.clone(), at))
    }

    #[cfg(any(test, feature = "mc-contracts"))]
    pub(super) fn command_decline_record(
        &self,
        record_id: &str,
        target: &Target,
    ) -> Result<Record> {
        let (record, at) = self.command_record_with_time(record_id)?;
        if self.node_masked(&target.node) {
            return Err(AuthorityError::Denied);
        }
        let scope = Scope::Session {
            node: target.node.clone(),
            endpoint: target.endpoint.clone(),
        };
        let explicit = |permissions: &[Permission], allowed: &[Scope]| {
            permissions.contains(&Permission::DeclineHeld)
                && allowed.iter().any(|entry| {
                    !matches!(entry, Scope::Fleet)
                        && scope_contained(&scope, std::slice::from_ref(entry))
                })
        };
        let owner_class =
            matches!(record.class, Class::Browser | Class::Native) && record.on_behalf_of.is_none();
        let permitted = match &record.grants {
            Grants::Owner => owner_class,
            Grants::Granted {
                preset,
                permissions,
                scope: allowed,
                ..
            } => {
                (owner_class
                    && *preset == Some(GrantPreset::Owner)
                    && scope_contained(&scope, allowed))
                    || explicit(permissions, allowed)
            }
            Grants::Machine {
                permissions,
                scope: allowed,
                ..
            } => explicit(permissions, allowed),
            Grants::Delegated { grant } => {
                grant.expires_at > at
                    && grant.verbs.iter().any(|verb| verb == "decline_held")
                    && grant.targets.contains(target)
            }
            Grants::Community => false,
        };
        if !permitted {
            return Err(AuthorityError::Denied);
        }
        Ok(record)
    }

    fn audit_epoch_secs(&self) -> i64 {
        #[cfg(test)]
        if let Some(ts) = self.test_epoch_secs {
            return ts;
        }
        now()
    }

    pub(super) fn audit_community_read(
        &self,
        record: &Record,
        path: &str,
        node: &str,
        target: &str,
        bytes: usize,
        outcome: &str,
    ) -> Result<()> {
        community::record_read(
            &self.conn,
            &community::CommunityRead {
                principal: &record.principal,
                path,
                node,
                target,
                bytes,
                outcome,
                at: self.audit_epoch_secs(),
            },
        )
    }

    pub(super) fn community_record(&self, id: &str) -> Result<Record> {
        let record = &self.records.get(id).ok_or(AuthorityError::Denied)?.record;
        let at = now();
        if record.class != Class::Community
            || record.grants != Grants::Community
            || !fresh(record, at)
            || !self.record_entitled(record, at)?
        {
            return Err(AuthorityError::Denied);
        }
        Ok(record.clone())
    }

    pub(super) fn oidc_granted_identity(
        &self,
        principal: &str,
    ) -> Result<Option<super::executor_wire::RemoteActorConfig>> {
        self.conn
            .query_row(
                "SELECT issuer, subject FROM general_principals WHERE principal=?1",
                [principal],
                |row| {
                    Ok(super::executor_wire::RemoteActorConfig {
                        iss: row.get(0)?,
                        sub: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub(super) fn send_display_identity(
        &self,
        record: &Record,
    ) -> Result<Option<(String, String)>> {
        if record.class != Class::Browser
            || record.parent_record.is_some()
            || record.on_behalf_of.is_some()
            || self.reviewer_record(record)?
        {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT issuer, subject FROM owners WHERE principal=?1 AND entitled=1
             UNION ALL SELECT issuer, subject FROM general_principals WHERE principal=?1",
                [&record.principal],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    pub(super) fn send_actor(
        &self,
        record: &Record,
    ) -> Result<Option<crate::owner_attested_send::Actor>> {
        let Some((issuer, subject)) = self.send_display_identity(record)? else {
            return Ok(None);
        };
        let display_name = self
            .conn
            .query_row(
                "SELECT name FROM verified_send_names WHERE issuer=?1 AND subject=?2",
                params![issuer, subject],
                |row| row.get(0),
            )
            .optional()?;
        Ok(Some(crate::owner_attested_send::Actor {
            issuer,
            subject,
            display_name,
        }))
    }

    pub(super) fn owner_send_actor(
        &self,
        record: &Record,
    ) -> Result<Option<crate::owner_attested_send::Actor>> {
        if record.grants != Grants::Owner {
            return Ok(None);
        }
        self.send_actor(record)
    }

    pub(super) fn approval_decision_carrier(
        &self,
        record_id: &str,
    ) -> Result<Option<super::executor_wire::ApprovalChannelDecisionCarrier>> {
        let record = self.command_record(record_id)?;
        if record.class != Class::Browser || record.on_behalf_of.is_some() {
            return Err(AuthorityError::Denied);
        }
        let mut query = self.conn.prepare(
            "SELECT issuer, subject FROM owners WHERE principal=?1
             UNION ALL SELECT issuer, subject FROM general_principals WHERE principal=?1
             UNION ALL SELECT ?2, label FROM reviewer_principals WHERE principal=?1",
        )?;
        let mut rows = query.query(params![record.principal, REVIEWER_ISSUER])?;
        let Some(row) = rows.next()? else {
            #[cfg(test)]
            if record.grants == Grants::Owner {
                return Ok(None);
            }
            return Err(AuthorityError::Denied);
        };
        let (issuer, subject) = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        if rows.next()?.is_some() {
            return Err(AuthorityError::Denied);
        }
        Ok(Some(
            super::executor_wire::ApprovalChannelDecisionCarrier::MissionControl {
                issuer,
                subject,
                actor: record.principal,
            },
        ))
    }

    fn native_parent(&self, id: &str, at: i64) -> Result<&Record> {
        self.records
            .get(id)
            .map(|entry| &entry.record)
            .filter(|record| record.class == Class::Browser && fresh(record, at))
            .ok_or(AuthorityError::Denied)
    }
}

fn generation_after(generation: i64) -> Result<i64> {
    generation.checked_add(1).ok_or(AuthorityError::Storage)
}

fn set_generation(tx: &Transaction<'_>, generation: i64) -> Result<()> {
    tx.execute(
        "UPDATE metadata SET generation = ?1 WHERE id = 1",
        [generation],
    )?;
    Ok(())
}

impl Authority {
    pub(crate) fn open(state_dir: &Path, config: AuthorityConfig) -> Result<Arc<Self>> {
        Self::open_with_config(state_dir, || Ok(config))
    }

    pub(crate) fn open_with_config(
        state_dir: &Path,
        config: impl FnOnce() -> Result<AuthorityConfig>,
    ) -> Result<Arc<Self>> {
        let lock = authority_lock(state_dir)?;
        let mut config = config()?;
        config.validate()?;
        config.community.capabilities.sort_unstable();
        config.community.capabilities.dedup();
        let at = now();
        let viewer_policy = std::mem::take(&mut config.viewer_policy).normalized(&config, at)?;
        general::validate_policy(&config, &viewer_policy, &config.grant_policy)?;
        general::log_policy(&config, &viewer_policy, &config.grant_policy);
        config.allowlist.sort_unstable();
        config.allowlist.dedup();
        config.nodes.sort_unstable();
        config.nodes.dedup();
        let path = state_dir.join("authority.sqlite");
        let file = private_file(&path, true)?;
        for suffix in [
            "authority.sqlite-journal",
            "authority.sqlite-wal",
            "authority.sqlite-shm",
        ] {
            private_file(&state_dir.join(suffix), false)?;
        }
        let mut conn = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        drop(file);
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;
             PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY;",
        )?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(community::SCHEMA)?;
        super::command_store::migrate(&mut conn)?;
        {
            let tx = conn.transaction()?;
            for field in [
                "actor",
                "on_behalf_of",
                "via",
                "node",
                "endpoint",
                "verb",
                "request_id",
                "executor_request_id",
                "outcome",
                "code",
                "read_scope",
                "grant_name",
                "receipt_id",
                "after_cursor",
                "message_id",
                "send_display",
                "decision_fact",
            ] {
                let present: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit') WHERE name = ?)",
                    [field],
                    |row| row.get(0),
                )?;
                if !present {
                    tx.execute(&format!("ALTER TABLE audit ADD COLUMN {field} TEXT"), [])?;
                }
            }
            tx.execute(
                "CREATE INDEX IF NOT EXISTS audit_held_decisions_at
                 ON audit(at, sequence) WHERE action = 'held_intent_declined'",
                [],
            )?;
            tx.execute(
                "CREATE INDEX IF NOT EXISTS audit_events_at ON audit(at) WHERE verb = 'events'",
                [],
            )?;
            tx.execute(
                "CREATE INDEX IF NOT EXISTS audit_send_lookup ON audit(message_id, node, endpoint)
                 WHERE action='command_settle' AND verb='send' AND outcome='admitted'",
                [],
            )?;
            tx.commit()?;
        }
        let mut records = HashMap::new();
        let mut by_digest = HashMap::new();
        {
            let mut stmt = conn.prepare("SELECT id, digest, record FROM records")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, digest, serialized) = row?;
                let record: Record = decode(&serialized)?;
                let digest = digest.try_into().map_err(|_| AuthorityError::Storage)?;
                if record.record_id != id {
                    return Err(AuthorityError::Storage);
                }
                by_digest.insert(digest, id.clone());
                records.insert(id, Stored { digest, record });
            }
        }
        let allowlist = config.allowlist.iter().cloned().collect::<HashSet<_>>();
        let tx = conn.transaction()?;
        let configured = (encode(&config.allowlist)?, encode(&config.nodes)?);
        let existing: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT generation, allowlist, nodes FROM metadata WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let generation = match existing {
            None => {
                tx.execute(
                    "INSERT INTO metadata VALUES (1, 0, ?1, ?2)",
                    params![configured.0, configured.1],
                )?;
                0
            }
            Some((value, ref previous_allowlist, ref previous_nodes))
                if previous_allowlist != &configured.0 || previous_nodes != &configured.1 =>
            {
                let next = generation_after(value)?;
                tx.execute(
                    "UPDATE metadata SET generation=?1, allowlist=?2, nodes=?3 WHERE id=1",
                    params![next, configured.0, configured.1],
                )?;
                audit(&tx, now(), "configured_policy_changed", None, None)?;
                next
            }
            Some((value, _, _)) => value,
        };
        let (generation, revoked_owners) = general::reconcile_email_owners(
            &tx,
            &records,
            &config,
            &config.grant_policy,
            generation,
            at,
        )?;
        let (generation, revoked_viewers) =
            viewer::persist_viewer_policy(&tx, &records, &viewer_policy, generation, at)?;
        let (generation, revoked_grants) = general::persist_general_policy(
            &tx,
            &records,
            &config,
            &viewer_policy,
            &config.grant_policy,
            generation,
            at,
        )?;
        for record in &revoked_owners {
            let entry = records
                .get(&record.record_id)
                .ok_or(AuthorityError::Storage)?;
            persist_record(&tx, &entry.digest, record)?;
        }
        let revoked_community = community::disabled_records(&tx, &records, &config.community, at)?;
        tx.commit()?;
        for record in revoked_viewers
            .into_iter()
            .chain(revoked_grants)
            .chain(revoked_owners)
            .chain(revoked_community)
        {
            let entry = records
                .get_mut(&record.record_id)
                .expect("record was loaded");
            entry.record = record;
        }
        Ok(Arc::new(Self {
            state: Mutex::new(State {
                conn,
                generation,
                last_generation: generation,
                records,
                by_digest,
                viewer_policy,
                grant_policy: config.grant_policy.clone(),
                #[cfg(test)]
                suppress_push: false,
                #[cfg(test)]
                test_epoch_secs: None,
                #[cfg(test)]
                admission_reads: 0,
                #[cfg(test)]
                synthetic_records: HashSet::new(),
                #[cfg(test)]
                last_revoke: None,
                #[cfg(test)]
                last_handoff: None,
                #[cfg(test)]
                watchdog_tick: Arc::default(),
                #[cfg(test)]
                projection_gate: None,
                #[cfg(test)]
                abort_delay: None,
                #[cfg(test)]
                abort_fired: Arc::default(),
                #[cfg(test)]
                abort_fired_at: Arc::default(),
                #[cfg(test)]
                abort_armed_at: Arc::default(),

                masked_nodes: HashSet::new(),
                community_enabled: config.community.enable,
                community_providers: HashMap::new(),
                live: HashMap::new(),
                next_live_id: 0,
            }),
            config,
            allowlist,
            _lock: lock,
        }))
    }

    pub(super) fn locked(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| AuthorityError::Storage)
    }
}

struct NewRecord {
    class: Class,
    parent_record: Option<String>,
    grants: Grants,
    idle: i64,
    absolute: i64,
}

fn issue(
    tx: &Transaction<'_>,
    owner: &str,
    generation: i64,
    at: i64,
    new: NewRecord,
) -> Result<(Issued, [u8; 32])> {
    if at <= 0 {
        return Err(AuthorityError::Denied);
    }
    let attributed = matches!(new.class, Class::Machine | Class::Delegated);
    let record = Record {
        record_id: opaque()?,
        class: new.class,
        session_id: opaque()?,
        principal: if attributed { opaque()? } else { owner.into() },
        on_behalf_of: attributed.then(|| owner.into()),
        parent_record: new.parent_record,
        grants: new.grants,
        policy_generation: generation,
        created_at: at,
        last_used_at: at,
        idle_expires_at: new.idle,
        absolute_expires_at: new.absolute,
        revoked: false,
    };
    let handle = opaque()?;
    let digest = handle_digest(&handle)?;
    tx.execute(
        "INSERT INTO records(id, digest, record) VALUES (?1, ?2, ?3)",
        params![record.record_id, digest.as_slice(), encode(&record)?],
    )?;
    if record.class != Class::Viewer {
        audit(tx, at, "issue", Some(owner), Some(&record.record_id))?;
    }
    Ok((Issued { handle, record }, digest))
}

impl State {
    fn install(&mut self, (issued, digest): (Issued, [u8; 32])) -> Issued {
        let record = issued.record.clone();
        let id = record.record_id.clone();
        self.by_digest.insert(digest, id.clone());
        self.records.insert(id, Stored { digest, record });
        issued
    }
}

fn store_verified_send_name(
    db: &Connection,
    issuer: &str,
    subject: &str,
    name: Option<&str>,
) -> Result<()> {
    if let Some(name) = name.filter(|name| crate::owner_attested_send::valid_display_name(name)) {
        db.execute(
            "INSERT INTO verified_send_names VALUES(?1,?2,?3)
             ON CONFLICT(issuer,subject) DO UPDATE SET name=excluded.name",
            params![issuer, subject, name],
        )?;
    } else {
        db.execute(
            "DELETE FROM verified_send_names WHERE issuer=?1 AND subject=?2",
            params![issuer, subject],
        )?;
    }
    Ok(())
}

impl Authority {
    #[cfg(test)]
    pub(crate) fn login(
        &self,
        email: &str,
        iss: &str,
        sub: &str,
        refresh: Option<&[u8]>,
    ) -> Result<Issued> {
        self.login_at(email, iss, sub, refresh, now())
    }

    #[cfg(test)]
    fn login_at(
        &self,
        email: &str,
        iss: &str,
        sub: &str,
        refresh: Option<&[u8]>,
        at: i64,
    ) -> Result<Issued> {
        let mut state = self.locked()?;
        self.login_owner(&mut state, email, (iss, sub), None, refresh, at)
    }

    fn login_owner(
        &self,
        state: &mut State,
        email: &str,
        identity: (&str, &str),
        display_name: Option<&str>,
        refresh: Option<&[u8]>,
        at: i64,
    ) -> Result<Issued> {
        let (iss, sub) = identity;
        if !bounded(email, 320) || !bounded(iss, 2_048) || !bounded(sub, 512) {
            return Err(AuthorityError::Denied);
        }
        let mut generation = state.generation;
        let tx = state.conn.transaction()?;
        let bound: Option<(String, String, bool)> = tx
            .query_row(
                "SELECT principal, email, entitled FROM owners WHERE issuer=?1 AND subject=?2",
                params![iss, sub],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let owner = if let Some((principal, original_email, was_entitled)) = bound {
            if !self.allowlist.contains(&original_email) {
                audit(&tx, at, "login_refused", Some(&principal), None)?;
                tx.commit()?;
                return Err(AuthorityError::Denied);
            }
            if !was_entitled {
                tx.execute(
                    "UPDATE owners SET entitled=1 WHERE principal=?1",
                    [&principal],
                )?;
                generation = generation_after(state.last_generation)?;
                set_generation(&tx, generation)?;
                audit(&tx, at, "owner_restored", Some(&principal), None)?;
            }
            principal
        } else {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT principal FROM owners WHERE email=?1",
                    [email],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_some() || !self.allowlist.contains(email) {
                audit(&tx, at, "login_refused", existing.as_deref(), None)?;
                tx.commit()?;
                return Err(AuthorityError::Denied);
            }
            let principal = opaque()?;
            tx.execute(
                "INSERT INTO owners VALUES (?1, ?2, ?3, ?4, 1)",
                params![principal, email, iss, sub],
            )?;
            generation = generation_after(state.last_generation)?;
            set_generation(&tx, generation)?;
            audit(&tx, at, "owner_bound", Some(&principal), None)?;
            principal
        };
        store_verified_send_name(&tx, iss, sub, display_name)?;
        if let Some(refresh) = refresh {
            save_refresh(&tx, &owner, refresh, at)?;
        }
        let issued = issue(
            &tx,
            &owner,
            generation,
            at,
            NewRecord {
                class: Class::Browser,
                parent_record: None,
                grants: Grants::Owner,
                idle: at.saturating_add(self.config.session_idle_secs as i64),
                absolute: at.saturating_add(self.config.session_absolute_secs as i64),
            },
        )?;
        tx.commit()?;
        let change = Instant::now();
        state.set_generation(generation, change, self.cutoff());
        Ok(state.install(issued))
    }

    pub(crate) fn issue_native(&self, parent: &str) -> Result<Issued> {
        let at = now();
        let mut state = self.locked()?;
        let parent_record = state.native_parent(parent, at)?.clone();
        if !parent_record.grants.allows_device()
            || !state.record_entitled(&parent_record, at)?
            || state.reviewer_record(&parent_record)?
        {
            return Err(AuthorityError::Denied);
        }
        let general_grant = state.general_grant(parent)?;
        let absolute = at
            .saturating_add(self.config.native_absolute_secs as i64)
            .min(parent_record.absolute_expires_at);
        let generation = state.record_generation(&parent_record);
        let tx = state.conn.transaction()?;
        let issued = issue(
            &tx,
            &parent_record.principal,
            generation,
            at,
            NewRecord {
                class: Class::Native,
                parent_record: Some(parent.into()),
                grants: parent_record.grants,
                idle: at
                    .saturating_add(self.config.native_idle_secs as i64)
                    .min(absolute),
                absolute,
            },
        )?;
        tx.execute(
            "INSERT INTO native_parent_leases(record_id) VALUES (?1)",
            [&issued.0.record.record_id],
        )?;
        if let Some((name, decision)) = general_grant {
            tx.execute(
                "INSERT INTO general_records(record_id, grant_name, decision) VALUES (?1, ?2, ?3)",
                params![issued.0.record.record_id, name, decision],
            )?;
        }
        tx.commit()?;
        Ok(state.install(issued))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn mint_machine(
        &self,
        owner: &str,
        name: &str,
        scope: Vec<Scope>,
        expires_at: Option<i64>,
        rate: u32,
    ) -> Result<Issued> {
        self.mint_machine_with_permissions(owner, name, scope, expires_at, rate, None)
    }

    pub(crate) fn mint_machine_with_permissions(
        &self,
        owner: &str,
        name: &str,
        scope: Vec<Scope>,
        expires_at: Option<i64>,
        rate: u32,
        permissions: Option<Vec<Permission>>,
    ) -> Result<Issued> {
        let at = now();
        let expires_at = expires_at
            .unwrap_or_else(|| at.saturating_add(self.config.machine_token_default_secs as i64));
        let requested_permissions = match permissions {
            Some(mut perms) => {
                if perms.is_empty() {
                    return Err(AuthorityError::Invalid);
                }
                perms.sort_unstable();
                perms.dedup();
                Some(perms)
            }
            None => None,
        };
        if !bounded(name, 128)
            || rate == 0
            || !self.valid_scope(&scope)
            || expires_at <= at
            || expires_at > at.saturating_add(self.config.machine_token_max_secs as i64)
        {
            return Err(AuthorityError::Invalid);
        }
        let mut state = self.locked()?;
        let Some(minter) = state.minter_grant(owner, at)? else {
            return Err(AuthorityError::Denied);
        };
        if !scope
            .iter()
            .all(|requested| scope_contained(requested, &minter.scope))
        {
            return Err(AuthorityError::Denied);
        }
        let minter_perms = minter.effective_permissions();
        let permissions = match requested_permissions {
            Some(perms) => {
                if perms.iter().any(|perm| !minter_perms.contains(perm)) {
                    return Err(AuthorityError::Denied);
                }
                perms
            }
            None => {
                if minter_perms.contains(&Permission::ObserveFull) {
                    Vec::new()
                } else if minter_perms.contains(&Permission::Observe) {
                    vec![Permission::Observe]
                } else {
                    return Err(AuthorityError::Denied);
                }
            }
        };
        self.issue_for_owner(
            &mut state,
            owner,
            at,
            NewRecord {
                class: Class::Machine,
                parent_record: None,
                grants: Grants::Machine {
                    name: name.into(),
                    scope,
                    rate,
                    permissions,
                },
                idle: expires_at,
                absolute: expires_at,
            },
        )
    }

    pub(crate) fn mint_delegated(&self, owner: &str, grant: DelegatedGrant) -> Result<Issued> {
        let at = now();
        let wildcards = self.config.delegated_wildcards;
        if !bounded(&grant.holder, 128)
            || grant.targets.is_empty()
            || grant.targets.len() > 256
            || grant.targets.iter().any(|target| {
                if target.node == "*" {
                    !wildcards || target.endpoint != "*"
                } else if wildcards && target.endpoint == "*" {
                    !self.config.nodes.contains(&target.node)
                } else {
                    !self.config.nodes.contains(&target.node)
                        || !valid_endpoint(&target.node, &target.endpoint)
                }
            })
            || grant.verbs.is_empty()
            || grant.verbs.len() > 32
            || grant.verbs.iter().any(|verb| {
                if wildcards && verb == "*" {
                    false
                } else {
                    !bounded(verb, 64)
                        || !verb
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                }
            })
            || !grant.confirm_verbs.is_empty()
            || grant.presenter.is_some()
            || !self.delegated_rate_allowed(grant.rate)
            || grant
                .read_scope
                .as_ref()
                .is_some_and(|scope| !self.valid_scope(scope))
            || grant.expires_at <= at
            || grant.expires_at > at.saturating_add(self.config.delegated_grant_max_secs as i64)
        {
            return Err(AuthorityError::Invalid);
        }
        let expires_at = grant.expires_at;
        let mut state = self.locked()?;
        self.issue_for_owner(
            &mut state,
            owner,
            at,
            NewRecord {
                class: Class::Delegated,
                parent_record: None,
                grants: Grants::Delegated { grant },
                idle: expires_at,
                absolute: expires_at,
            },
        )
    }

    fn issue_for_owner(
        &self,
        state: &mut State,
        owner: &str,
        at: i64,
        mut new: NewRecord,
    ) -> Result<Issued> {
        let generation = state.generation;
        if let Some(expiry) = state.email_owner_expiry(owner, at)? {
            new.absolute = new.absolute.min(expiry);
            new.idle = new.idle.min(new.absolute);
        } else if let Some(parent) = state.admin_record(owner, at)? {
            new.parent_record = Some(parent.record_id);
            new.absolute = new.absolute.min(parent.absolute_expires_at);
            new.idle = new.idle.min(new.absolute);
        } else {
            return Err(AuthorityError::Denied);
        }
        let tx = state.conn.transaction()?;
        let issued = issue(&tx, owner, generation, at, new)?;
        tx.commit()?;
        Ok(state.install(issued))
    }

    fn valid_scope(&self, scopes: &[Scope]) -> bool {
        valid_scopes(&self.config.nodes, scopes)
    }

    pub(super) fn delegated_rate_allowed(&self, rate: u32) -> bool {
        (1..=self.config.delegated_rate_ceiling).contains(&rate)
    }

    pub(super) fn delegated_wildcards(&self) -> bool {
        self.config.delegated_wildcards
    }

    pub(crate) fn admit(&self, handle: &str, carrier: Carrier) -> Result<Record> {
        self.admit_at(handle, carrier, now())
    }

    fn admit_at(&self, handle: &str, carrier: Carrier, at: i64) -> Result<Record> {
        let digest = handle_digest(handle)?;
        let mut state = self.locked()?;
        #[cfg(test)]
        {
            state.admission_reads += 1;
        }
        let entry = state
            .by_digest
            .get(&digest)
            .and_then(|id| state.records.get(id))
            .ok_or(AuthorityError::Denied)?;
        let mut record = entry.record.clone();
        let delegated_disabled = record.class == Class::Delegated;
        #[cfg(test)]
        let delegated_disabled = delegated_disabled && !state.synthetic_records.contains(&digest);
        if !fresh(&record, at) || !record.class.matches_carrier(carrier) || delegated_disabled {
            return Err(AuthorityError::Denied);
        }
        if !state.record_entitled(&record, at)? {
            return Err(match record.class {
                Class::Browser | Class::Native | Class::Community => AuthorityError::Forbidden,
                Class::Viewer | Class::Machine | Class::Delegated => AuthorityError::Denied,
            });
        }
        let idle = match record.class {
            Class::Browser | Class::Viewer | Class::Community => {
                self.config.session_idle_secs as i64
            }
            Class::Native => self.config.native_idle_secs as i64,
            Class::Machine | Class::Delegated => record.absolute_expires_at.saturating_sub(at),
        };
        record.last_used_at = record.last_used_at.max(at);
        record.idle_expires_at = at.saturating_add(idle).min(record.absolute_expires_at);
        record.policy_generation = state.record_generation(&record);
        let tx = state.conn.transaction()?;
        persist_record(&tx, &digest, &record)?;
        if record.class == Class::Community {
            community::touch(&tx, &record.record_id, at)?;
        }
        tx.commit()?;
        state
            .records
            .get_mut(&record.record_id)
            .ok_or(AuthorityError::Storage)?
            .record = record.clone();
        Ok(record)
    }

    pub(crate) fn list(&self) -> Result<Vec<Record>> {
        let mut state = self.locked()?;
        let mut records: Vec<Record> = state
            .records
            .values()
            .map(|entry| entry.record.clone())
            .collect();
        sort_records(&mut records);
        let tx = state.conn.transaction()?;
        audit(&tx, now(), "list", None, None)?;
        tx.commit()?;
        Ok(records)
    }

    pub(crate) fn audit_records(&self) -> Result<Vec<Audit>> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        audit(&tx, now(), "audit_list", None, None)?;
        let rows = read_audit_records(&tx)?;
        tx.commit()?;
        Ok(rows)
    }

    pub(crate) fn audit_admin_refusal(&self, action: &'static str) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        audit(&tx, now(), action, None, None)?;
        tx.commit()?;
        Ok(())
    }

    /// A sign-out that revoked nothing: `logout_refused` with its reason in `code`, or
    /// `logout_stale_cleared` (no live session, cookie cleared); `outcome` is the Origin class.
    pub(crate) fn audit_logout(
        &self,
        action: &str,
        record: Option<&Record>,
        code: Option<&str>,
        origin: &str,
    ) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        tx.execute(
            "INSERT INTO audit(at, action, principal, record_id, outcome, code)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                now(),
                action,
                record.map(|r| r.principal.as_str()),
                record.map(|r| r.record_id.as_str()),
                origin,
                code
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records an owner public-override act on the collector before it is sent to the node.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audit_public_override(
        &self,
        record: &Record,
        node: &str,
        session_id: &str,
        generation: &str,
        action: &str,
        activation: &str,
        outcome: &str,
    ) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        let request_id = format!("{session_id}:{generation}");
        let verb = format!("{action}:{activation}");
        tx.execute(
            "INSERT INTO audit(at, action, principal, record_id, on_behalf_of, node, verb, request_id, outcome)
             VALUES (?1, 'public_override', ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                now(),
                record.principal,
                record.record_id,
                record.on_behalf_of,
                node,
                verb,
                request_id,
                outcome
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn audit_transcript_fetch(
        &self,
        record: &Record,
        node: &str,
        message_id: &str,
        after: Option<i64>,
        outcome: &str,
    ) -> Result<()> {
        self.audit_text_fetch(
            ("transcript_fetch", "transcript"),
            record,
            node,
            message_id,
            after,
            outcome,
        )
    }

    pub(crate) fn audit_community_read(
        &self,
        record: &Record,
        path: &str,
        node: &str,
        target: &str,
        bytes: usize,
        outcome: &str,
    ) -> Result<()> {
        let state = self.locked()?;
        state.audit_community_read(record, path, node, target, bytes, outcome)
    }

    #[cfg(test)]
    pub(crate) fn prune_community_reads(&self, config: &CommunityConfig, at: i64) -> Result<usize> {
        let mut state = self.locked()?;
        let tx = state
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let pruned = community::prune_reads(&tx, config, at)?;
        tx.commit()?;
        Ok(pruned)
    }

    pub(crate) fn community_reads_pruned(&self) -> Result<u64> {
        let state = self.locked()?;
        community::reads_pruned(&state.conn)
    }

    pub(crate) fn audit_public_withdrawal(
        &self,
        node: &str,
        session_id: &str,
        generation: &str,
    ) -> Result<()> {
        let state = self.locked()?;
        state.conn.execute(
            "INSERT INTO audit(at, action, node, on_behalf_of, outcome)
             VALUES (?1, 'public_withdrawn', ?2, ?3, ?4)",
            params![now(), node, session_id, generation],
        )?;
        Ok(())
    }

    pub(crate) fn audit_message_body_fetch(
        &self,
        record: &Record,
        node: &str,
        message_id: &str,
        outcome: &str,
    ) -> Result<()> {
        self.audit_text_fetch(
            ("message_body_fetch", "message_body"),
            record,
            node,
            message_id,
            None,
            outcome,
        )
    }

    /// Many text reads' audit rows in one transaction: a body row (`after` absent) is a
    /// `message_body_fetch`, a reply row a `transcript_fetch`, exactly as the single reads write.
    pub(crate) fn audit_text_fetches(&self, record: &Record, rows: &[TextAudit<'_>]) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        for row in rows {
            let (action, verb) = if row.body {
                ("message_body_fetch", "message_body")
            } else {
                ("transcript_fetch", "transcript")
            };
            tx.execute(
                "INSERT INTO audit(at, action, principal, record_id, on_behalf_of, node, verb, request_id, after_cursor, outcome, via)
                 VALUES (?1, ?8, ?2, ?3, ?4, ?5, ?9, ?6, ?10, ?7, ?11)",
                params![
                    now(),
                    record.principal,
                    record.record_id,
                    record.on_behalf_of,
                    row.node,
                    row.message_id,
                    row.outcome,
                    action,
                    verb,
                    row.after.map(|cursor| cursor.to_string()),
                    row.recipient_copy.then_some("recipient_copy"),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The grant epoch a cached text read is keyed by: the record's live policy generation, or
    /// `None` once the record is revoked or gone, or its stored grants differ from `record`'s.
    pub(crate) fn grant_epoch(&self, record: &Record) -> Option<i64> {
        let state = self.locked().ok()?;
        let stored = &state.records.get(&record.record_id)?.record;
        (!stored.revoked && stored.principal == record.principal && stored.grants == record.grants)
            .then(|| state.record_generation(stored))
    }

    fn audit_text_fetch(
        &self,
        (action, verb): (&str, &str),
        record: &Record,
        node: &str,
        message_id: &str,
        after: Option<i64>,
        outcome: &str,
    ) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        tx.execute(
            "INSERT INTO audit(at, action, principal, record_id, on_behalf_of, node, verb, request_id, after_cursor, outcome)
             VALUES (?1, ?8, ?2, ?3, ?4, ?5, ?9, ?6, ?10, ?7)",
            params![
                now(),
                record.principal,
                record.record_id,
                record.on_behalf_of,
                node,
                message_id,
                outcome,
                action,
                verb,
                after.map(|cursor| cursor.to_string()),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn revoke(&self, id: &str) -> Result<()> {
        self.revoke_checked(id, None)
    }

    pub(super) fn revoke_reviewer(&self, manager: &str, id: &str) -> Result<()> {
        self.revoke_checked(id, Some(manager))
    }

    fn revoke_checked(&self, id: &str, reviewer_manager: Option<&str>) -> Result<()> {
        let mut state = self.locked()?;
        let entry = state.records.get(id).ok_or(AuthorityError::Denied)?;
        let manager = reviewer_manager
            .map(|manager| state.invite_manager(manager, now()))
            .transpose()?;
        if manager.is_some() && !state.reviewer_record(&entry.record)? {
            return Err(AuthorityError::Denied);
        }
        let mut record = entry.record.clone();
        let digest = entry.digest;
        record.revoked = true;
        let mut children = Vec::new();
        if record.class == Class::Browser {
            for entry in state.records.values().filter(|entry| {
                entry.record.parent_record.as_deref() == Some(id) && !entry.record.revoked
            }) {
                if entry.record.class != Class::Native
                    || !state.native_parent_lease(&entry.record.record_id)?
                {
                    continue;
                }
                let mut child = entry.record.clone();
                child.revoked = true;
                children.push((entry.digest, child));
            }
        }
        let tx = state.conn.transaction()?;
        persist_record(&tx, &digest, &record)?;
        for (digest, child) in &children {
            persist_record(&tx, digest, child)?;
        }
        if let Some(manager) = manager {
            tx.execute("INSERT INTO audit(at,action,principal,record_id,outcome) VALUES(?1,'reviewer_revoke',?2,?3,?4)",
                params![now(),record.principal,id,manager.principal])?;
        } else {
            audit(&tx, now(), "revoke", Some(owner_for(&record)), Some(id))?;
        }
        tx.commit()?;
        let change = Instant::now();
        #[cfg(test)]
        {
            state.last_revoke = Some((state.conn.last_insert_rowid(), change));
        }
        state
            .records
            .get_mut(id)
            .ok_or(AuthorityError::Storage)?
            .record = record;
        let mut revoked = HashSet::from([id.to_owned()]);
        for (_, child) in children {
            revoked.insert(child.record_id.clone());
            let entry = state
                .records
                .get_mut(&child.record_id)
                .ok_or(AuthorityError::Storage)?;
            entry.record = child;
        }
        state.invalidate(
            |registration| {
                revoked
                    .contains(&registration.record_id)
                    .then_some(InvalidationReason::Revoked)
            },
            change,
            self.cutoff(),
        );
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn admission_reads(&self) -> u64 {
        self.locked().unwrap().admission_reads
    }

    #[cfg(test)]
    pub(super) fn edit_fixture_record(&self, id: &str, change: impl FnOnce(&mut Record)) {
        let mut state = self.locked().unwrap();
        change(&mut state.records.get_mut(id).unwrap().record);
    }

    #[cfg(test)]
    pub(super) fn fixture_entitlement(&self, value: bool) {
        self.locked()
            .unwrap()
            .conn
            .execute("UPDATE owners SET entitled=?1", [value])
            .unwrap();
    }

    #[cfg(test)]
    pub(super) fn fail_fixture_store(&self) {
        self.locked()
            .unwrap()
            .conn
            .execute("DROP TABLE owners", [])
            .unwrap();
    }

    #[cfg(test)]
    pub(super) fn projection_gate(&self) -> Option<Arc<super::writer::ProjectionGate>> {
        self.locked().unwrap().projection_gate.clone()
    }

    #[cfg(test)]
    pub(super) fn arm_projection_gate(&self, snapshot: bool) -> Arc<super::writer::ProjectionGate> {
        let gate = Arc::new(super::writer::ProjectionGate::with_snapshot(snapshot));
        self.locked().unwrap().projection_gate = Some(gate.clone());
        gate
    }

    #[cfg(test)]
    pub(crate) fn allow_synthetic_for_test(&self, handle: &str) {
        let digest = handle_digest(handle).unwrap();
        let mut state = self.locked().unwrap();
        assert!(state
            .by_digest
            .get(&digest)
            .and_then(|id| state.records.get(id))
            .is_some_and(|stored| stored.record.class == Class::Delegated));
        state.synthetic_records.insert(digest);
    }

    #[cfg(test)]
    pub(super) fn change_without_register_invalidation(&self, record_id: &str, revoke: bool) {
        let mut state = self.locked().unwrap();
        if revoke {
            state.records.get_mut(record_id).unwrap().record.revoked = true;
        } else {
            state.generation += 1;
        }
    }

    #[cfg(test)]
    pub(crate) fn suppress_push_for_test(&self) {
        self.locked().unwrap().suppress_push = true;
    }

    #[cfg(test)]
    pub(crate) fn set_epoch_secs_for_test(&self, epoch_secs: Option<i64>) {
        self.locked().unwrap().test_epoch_secs = epoch_secs;
    }

    #[cfg(test)]
    pub(crate) fn last_revoke_for_test(&self) -> (i64, Instant) {
        self.locked().unwrap().last_revoke.unwrap()
    }

    #[cfg(test)]
    pub(crate) fn last_handoff_for_test(&self) -> Option<Instant> {
        self.locked().unwrap().last_handoff
    }

    #[cfg(test)]
    pub(crate) fn watchdog_tick_for_test(&self) -> Arc<tokio::sync::Notify> {
        self.locked().unwrap().watchdog_tick.clone()
    }

    #[cfg(test)]
    pub(crate) fn delay_abort_for_test(&self, delay: Duration) {
        self.locked().unwrap().abort_delay = Some(delay);
    }

    #[cfg(test)]
    pub(crate) fn abort_fired_for_test(
        &self,
    ) -> (Arc<tokio::sync::Notify>, Arc<Mutex<Option<Instant>>>) {
        let state = self.locked().unwrap();
        (
            Arc::clone(&state.abort_fired),
            Arc::clone(&state.abort_fired_at),
        )
    }

    pub(crate) fn rebind(&self, owner: &str, issuer: &str, subject: &str) -> Result<()> {
        if !bounded(issuer, 2_048) || !bounded(subject, 512) {
            return Err(AuthorityError::Invalid);
        }
        self.revoke_owner_records(owner, RevokeOwner::Rebind { issuer, subject })
    }

    pub(crate) fn invalidate_owner_refresh(&self, owner: &str, expected: &Refresh) -> Result<()> {
        self.revoke_owner_records(owner, RevokeOwner::Upstream(expected))
    }

    fn revoke_owner_records(&self, owner: &str, action: RevokeOwner<'_>) -> Result<()> {
        let mut state = self.locked()?;
        let generation = generation_after(state.last_generation)?;
        let changed: Vec<_> = state
            .records
            .values()
            .filter(|entry| affected(&entry.record, owner) && !entry.record.revoked)
            .map(|entry| {
                let mut record = entry.record.clone();
                record.revoked = true;
                (entry.digest, record)
            })
            .collect();
        let tx = state.conn.transaction()?;
        let action_name = match action {
            RevokeOwner::Rebind { issuer, subject } => {
                let email = tx
                    .query_row(
                        "SELECT email FROM owners WHERE principal=?1",
                        [owner],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                if !email.is_some_and(|email| self.allowlist.contains(&email))
                    || tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM owners WHERE issuer=?1 AND subject=?2 AND principal<>?3)",
                        params![issuer, subject, owner],
                        |row| row.get::<_, bool>(0),
                    )?
                {
                    return Err(AuthorityError::Denied);
                }
                tx.execute(
                    "UPDATE owners SET issuer=?1, subject=?2, entitled=1 WHERE principal=?3",
                    params![issuer, subject, owner],
                )?;
                "owner_rebound"
            }
            RevokeOwner::Upstream(expected) => {
                if !refresh_matches(&tx, owner, expected)? {
                    return Err(AuthorityError::Denied);
                }
                "upstream_refused"
            }
        };
        tx.execute("DELETE FROM refresh_tokens WHERE owner=?1", [owner])?;
        tx.execute(
            "DELETE FROM general_refresh_tokens WHERE principal=?1",
            [owner],
        )?;
        for (digest, record) in &changed {
            persist_record(&tx, digest, record)?;
        }
        set_generation(&tx, generation)?;
        audit(&tx, now(), action_name, Some(owner), None)?;
        tx.commit()?;
        let change = Instant::now();
        for (_, record) in changed {
            state
                .records
                .get_mut(&record.record_id)
                .ok_or(AuthorityError::Storage)?
                .record = record.clone();
        }
        state.set_generation(generation, change, self.cutoff());
        Ok(())
    }

    pub(crate) fn refresh(&self, owner: &str) -> Result<Option<Refresh>> {
        read_refresh(&self.locked()?.conn, owner)
    }

    pub(crate) fn record_refresh(
        &self,
        owner: &str,
        expected: &Refresh,
        encrypted: Option<&[u8]>,
    ) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        if !refresh_matches(&tx, owner, expected)? {
            return Err(AuthorityError::Denied);
        }
        let general: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM general_refresh_tokens WHERE principal=?1)",
            [owner],
            |row| row.get(0),
        )?;
        let ciphertext = encrypted.unwrap_or(&expected.encrypted);
        if general {
            save_general_refresh(&tx, owner, ciphertext, now())?;
        } else {
            save_refresh(&tx, owner, ciphertext, now())?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn cutoff(&self) -> Duration {
        Duration::from_millis(self.config.revocation_slo_ms)
    }
}

enum RevokeOwner<'a> {
    Rebind { issuer: &'a str, subject: &'a str },
    Upstream(&'a Refresh),
}

fn fresh(record: &Record, at: i64) -> bool {
    at > 0 && !record.revoked && at < record.idle_expires_at && at < record.absolute_expires_at
}

fn save_refresh(tx: &Transaction<'_>, owner: &str, ciphertext: &[u8], at: i64) -> Result<()> {
    if ciphertext.is_empty() || ciphertext.len() > 32 * 1024 {
        return Err(AuthorityError::Invalid);
    }
    tx.execute(
        "INSERT INTO refresh_tokens VALUES (?1, ?2, ?3)
         ON CONFLICT(owner) DO UPDATE SET ciphertext=excluded.ciphertext, checked_at=excluded.checked_at",
        params![owner, ciphertext, at],
    )?;
    Ok(())
}

fn save_general_refresh(
    tx: &Transaction<'_>,
    principal: &str,
    ciphertext: &[u8],
    at: i64,
) -> Result<()> {
    if ciphertext.is_empty() || ciphertext.len() > 32 * 1024 {
        return Err(AuthorityError::Invalid);
    }
    tx.execute(
        "INSERT INTO general_refresh_tokens VALUES (?1, ?2, ?3)
         ON CONFLICT(principal) DO UPDATE SET ciphertext=excluded.ciphertext, checked_at=excluded.checked_at",
        params![principal, ciphertext, at],
    )?;
    Ok(())
}

fn read_refresh(conn: &Connection, owner: &str) -> Result<Option<Refresh>> {
    Ok(conn
        .query_row(
            "SELECT ciphertext, checked_at FROM refresh_tokens WHERE owner=?1
             UNION ALL SELECT ciphertext, checked_at FROM general_refresh_tokens WHERE principal=?1",
            [owner],
            |row| {
                Ok(Refresh {
                    encrypted: row.get(0)?,
                    checked_at: row.get(1)?,
                })
            },
        )
        .optional()?)
}

fn refresh_matches(conn: &Connection, owner: &str, expected: &Refresh) -> Result<bool> {
    Ok(read_refresh(conn, owner)?.is_some_and(|stored| {
        stored.checked_at == expected.checked_at && stored.encrypted == expected.encrypted
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidationReason {
    LeaseExpired,
    Revoked,
    PolicyChanged,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Invalidation {
    #[allow(dead_code, reason = "Mission Control transport close reason")]
    pub reason: InvalidationReason,
    #[allow(dead_code, reason = "Mission Control transport revocation clock")]
    pub changed_at: Instant,
    pub cutoff: Instant,
}

struct Registration {
    record_id: String,
    #[allow(dead_code, reason = "Mission Control transport dequeue fence")]
    generation: i64,
    lease: Instant,
    abort: Arc<TcpStream>,
    runtime: tokio::runtime::Handle,
    sender: watch::Sender<Option<Invalidation>>,
    invalidation: Option<Invalidation>,
    command_lane: Option<super::command::CommandLane>,
    #[cfg(test)]
    abort_delay: Option<Duration>,
    #[cfg(test)]
    abort_fired: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    abort_fired_at: Arc<Mutex<Option<Instant>>>,
    #[cfg(test)]
    abort_armed_at: Arc<Mutex<Option<Instant>>>,
}

#[allow(dead_code, reason = "Mission Control transport registration handle")]
pub(crate) struct Live {
    authority: Weak<Authority>,
    id: u64,
    receiver: watch::Receiver<Option<Invalidation>>,
}

impl Registration {
    fn invalidate(
        &mut self,
        reason: InvalidationReason,
        changed_at: Instant,
        slo: Duration,
        push: bool,
    ) {
        if self.invalidation.is_some() {
            return;
        }
        self.invalidation = Some(Invalidation {
            reason,
            changed_at,
            cutoff: changed_at + slo,
        });
        if push {
            self.dispatch();
        }
    }

    fn dispatch(&mut self) {
        let Some(change) = self.invalidation else {
            return;
        };
        if self.sender.borrow().is_some() {
            return;
        }
        self.sender.send_replace(Some(change));
        let socket = Arc::clone(&self.abort);
        let slo = change.cutoff - change.changed_at;
        // Keep half the SLO for scheduling and socket wake-up, even after a missed push.
        let abort_at = change.changed_at + slo / 2;
        #[cfg(test)]
        {
            *self.abort_armed_at.lock().unwrap() = Some(abort_at);
        }
        #[cfg(test)]
        let abort_delay = self.abort_delay;
        #[cfg(test)]
        let abort_fired = Arc::clone(&self.abort_fired);
        #[cfg(test)]
        let abort_fired_at = Arc::clone(&self.abort_fired_at);
        self.runtime.spawn(async move {
            tokio::time::sleep_until(abort_at.into()).await;
            #[cfg(test)]
            if let Some(delay) = abort_delay {
                tokio::time::sleep(delay).await;
            }
            #[cfg(test)]
            {
                *abort_fired_at.lock().unwrap() = Some(Instant::now());
                abort_fired.notify_one();
            }
            let _ = socket.shutdown(Shutdown::Both);
        });
    }
}

impl State {
    fn invalidate(
        &mut self,
        mut reason: impl FnMut(&Registration) -> Option<InvalidationReason>,
        changed_at: Instant,
        slo: Duration,
    ) {
        #[cfg(test)]
        let push = !self.suppress_push;
        #[cfg(not(test))]
        let push = true;
        for registration in self.live.values_mut() {
            if let Some(reason) = reason(registration) {
                registration.invalidate(reason, changed_at, slo, push);
            }
        }
    }

    fn set_generation(&mut self, generation: i64, changed_at: Instant, slo: Duration) {
        if generation == self.generation {
            return;
        }
        self.generation = generation;
        self.last_generation = generation;
        self.invalidate(|_| Some(InvalidationReason::PolicyChanged), changed_at, slo);
    }
}

impl Authority {
    #[allow(dead_code, reason = "Mission Control transport registration entry")]
    pub(crate) fn register(
        self: &Arc<Self>,
        record: &Record,
        lease: Instant,
        abort: TcpStream,
    ) -> Result<Live> {
        let mut state = self.locked()?;
        let current = state
            .records
            .get(&record.record_id)
            .ok_or(AuthorityError::Denied)?;
        let wall_since_epoch = checked_wall_time()?;
        let wall_at = wall_since_epoch.as_secs() as i64;
        let monotonic = Instant::now();
        if record.policy_generation != state.record_generation(&current.record)
            || !fresh(&current.record, wall_at)
            || !state.record_entitled(&current.record, wall_at)?
            || lease <= monotonic
        {
            return Err(AuthorityError::Denied);
        }
        let mut wall_expiry = current
            .record
            .absolute_expires_at
            .min(current.record.idle_expires_at);
        if current.record.class == Class::Native
            && state.native_parent_lease(&current.record.record_id)?
        {
            if let Some(parent) = current
                .record
                .parent_record
                .as_ref()
                .and_then(|id| state.records.get(id))
            {
                wall_expiry = wall_expiry.min(parent.record.absolute_expires_at);
            }
        }
        match current.record.class {
            Class::Browser | Class::Native
                if state.general_grant(&current.record.record_id)?.is_none() =>
            {
                if let Some(deadline) =
                    state.email_owner_expiry(&current.record.principal, wall_at)?
                {
                    wall_expiry = wall_expiry.min(deadline);
                }
            }
            Class::Machine | Class::Delegated => {
                if let Some(deadline) = state.machine_admin_expiry(&current.record, wall_at)? {
                    wall_expiry = wall_expiry.min(deadline);
                }
            }
            _ => {}
        }
        let wall_remaining =
            Duration::from_secs(wall_expiry as u64).saturating_sub(wall_since_epoch);
        let lease = monotonic
            .checked_add(wall_remaining)
            .map_or(lease, |expiry| expiry.min(lease));
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| AuthorityError::Invalid)?;
        let (sender, receiver) = watch::channel(None);
        let id = state.next_live_id;
        state.next_live_id = id.checked_add(1).ok_or(AuthorityError::Storage)?;
        #[cfg(test)]
        let abort_delay = state.abort_delay;
        #[cfg(test)]
        let abort_fired = Arc::clone(&state.abort_fired);
        #[cfg(test)]
        let abort_fired_at = Arc::clone(&state.abort_fired_at);
        #[cfg(test)]
        let abort_armed_at = Arc::clone(&state.abort_armed_at);
        state.live.insert(
            id,
            Registration {
                record_id: record.record_id.clone(),
                generation: record.policy_generation,
                lease,
                abort: Arc::new(abort),
                runtime,
                sender,
                invalidation: None,
                command_lane: None,
                #[cfg(test)]
                abort_delay,
                #[cfg(test)]
                abort_fired,
                #[cfg(test)]
                abort_fired_at,
                #[cfg(test)]
                abort_armed_at,
            },
        );
        Ok(Live {
            authority: Arc::downgrade(self),
            id,
            receiver,
        })
    }

    /// Withdraws `live_view` from these records' open sessions through the same `PolicyChanged`
    /// invalidation a policy change uses, so an open view ends now, not at the next hello.
    #[allow(
        dead_code,
        reason = "the grants model calls this when a live_view permission is removed"
    )]
    pub(crate) fn withdraw_live_view(&self, record_ids: &HashSet<String>) -> Result<()> {
        let mut state = self.locked()?;
        state.invalidate(
            |registration| {
                record_ids
                    .contains(&registration.record_id)
                    .then_some(InvalidationReason::PolicyChanged)
            },
            Instant::now(),
            self.cutoff(),
        );
        Ok(())
    }

    pub(super) fn masked_nodes(&self) -> Result<HashSet<String>> {
        Ok(self.locked()?.masked_nodes.clone())
    }

    pub(crate) fn set_node_masked(&self, node: &str, masked: bool) -> Result<()> {
        if !self
            .config
            .nodes
            .iter()
            .any(|configured| configured == node)
        {
            return Err(AuthorityError::Invalid);
        }
        let mut state = self.locked()?;
        if masked {
            state.masked_nodes.insert(node.into());
        } else {
            state.masked_nodes.remove(node);
        }
        Ok(())
    }

    pub(crate) async fn watchdog(self: Arc<Self>) -> Result<()> {
        let interval = Duration::from_millis(self.config.authority_watchdog_ms);
        let authority = Arc::downgrade(&self);
        drop(self);
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_community_prune: Option<Instant> = None;
        loop {
            ticker.tick().await;
            let Some(authority) = authority.upgrade() else {
                return Ok(());
            };
            let mut state = authority.locked()?;
            #[cfg(test)]
            state.watchdog_tick.notify_one();
            let now = Instant::now();
            if last_community_prune.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
            {
                if let Ok(tx) = state
                    .conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                {
                    if community::prune_reads(
                        &tx,
                        &authority.config.community,
                        super::authority::now(),
                    )
                    .is_ok()
                    {
                        let _ = tx.commit();
                    }
                }
                last_community_prune = Some(now);
            }
            for registration in state.live.values_mut() {
                if let Some(change) = registration.invalidation {
                    registration.dispatch();
                    if now >= change.cutoff {
                        let _ = registration.abort.shutdown(Shutdown::Both);
                    }
                } else if now >= registration.lease {
                    registration.invalidate(
                        InvalidationReason::LeaseExpired,
                        registration.lease,
                        authority.cutoff(),
                        true,
                    );
                }
            }
        }
    }
}

impl Live {
    #[allow(dead_code, reason = "Mission Control transport cancellation signal")]
    pub(crate) async fn invalidated(&mut self) -> Option<Invalidation> {
        loop {
            if let Some(change) = *self.receiver.borrow_and_update() {
                return Some(change);
            }
            self.receiver.changed().await.ok()?;
        }
    }

    pub(super) fn set_command_lane(&self, lane: super::command::CommandLane) -> Result<()> {
        let authority = self.authority.upgrade().ok_or(AuthorityError::Denied)?;
        let mut state = authority.locked()?;
        let registration = state.live.get_mut(&self.id).ok_or(AuthorityError::Denied)?;
        registration.command_lane = Some(lane);
        Ok(())
    }

    #[allow(dead_code)]
    pub(super) fn is_current(&self) -> bool {
        self.receiver.borrow().is_none()
    }

    pub(super) async fn change(&self) -> Option<Invalidation> {
        let mut receiver = self.receiver.clone();
        loop {
            if let Some(change) = *receiver.borrow_and_update() {
                return Some(change);
            }
            receiver.changed().await.ok()?;
        }
    }

    #[allow(dead_code, reason = "Mission Control transport dequeue fence")]
    pub(crate) fn authorize_send<T>(
        &self,
        node: Option<&str>,
        handoff: impl FnOnce() -> T,
    ) -> Result<T> {
        self.authorize_payload(node, || true, handoff)
    }

    pub(super) fn authorize_payload<'a, T>(
        &self,
        nodes: impl IntoIterator<Item = &'a str>,
        current: impl FnOnce() -> bool,
        handoff: impl FnOnce() -> T,
    ) -> Result<T> {
        self.authorize_payload_by_state(nodes, |_| current(), handoff)
    }

    pub(super) fn authorize_payload_by_state<'a, T>(
        &self,
        nodes: impl IntoIterator<Item = &'a str>,
        current: impl FnOnce(&State) -> bool,
        handoff: impl FnOnce() -> T,
    ) -> Result<T> {
        let authority = self.authority.upgrade().ok_or(AuthorityError::Denied)?;
        let state = authority.locked()?;
        #[cfg(test)]
        let mut state = state;
        let reg = state.live.get(&self.id).ok_or(AuthorityError::Denied)?;
        if let Some(entry) = state.records.get(&reg.record_id) {
            if matches!(
                entry.record.class,
                Class::Machine | Class::Delegated | Class::Community
            ) && !state.record_entitled(&entry.record, now())?
            {
                return Err(AuthorityError::Denied);
            }
        }
        if reg.invalidation.is_some()
            || Instant::now() >= reg.lease
            || !state.records.get(&reg.record_id).is_some_and(|entry| {
                !entry.record.revoked && reg.generation == state.record_generation(&entry.record)
            })
            || nodes
                .into_iter()
                .any(|name| state.masked_nodes.contains(name))
            || !current(&state)
        {
            return Err(AuthorityError::Denied);
        }
        #[cfg(test)]
        {
            state.last_handoff = Some(Instant::now());
        }
        // Serialize the caller's nonblocking socket handoff with authority changes.
        Ok(handoff())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if let Some(authority) = self.authority.upgrade() {
            if let Ok(mut state) = authority.state.lock() {
                state.live.remove(&self.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, net::TcpListener, sync::Barrier};

    fn state_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn configured() -> AuthorityConfig {
        AuthorityConfig {
            allowlist: vec!["owner@example.test".into()],
            nodes: vec!["here".into()],
            ..AuthorityConfig::default()
        }
    }

    const EMAIL: &str = "owner@example.test";
    const ISSUER: &str = "https://issuer.example.test";

    #[test]
    fn g3_decision_carrier_uses_current_browser_identity() {
        use super::super::executor_wire::ApprovalChannelDecisionCarrier;
        let directory = state_dir();
        let mut config = configured();
        config.grant_policy = GrantPolicy::new(
            serde_json::from_value(serde_json::json!([{
                "match": { "group": "operators" },
                "preset": "operator",
                "scope": [{ "kind": "node", "node": "here" }],
                "expires_at": "never"
            }]))
            .unwrap(),
            "groups".into(),
            &config.nodes,
        )
        .unwrap();
        let authority = Authority::open(directory.path(), config).unwrap();
        let owner = authority
            .login(EMAIL, ISSUER, "actor-subject", None)
            .unwrap();
        let native = authority.issue_native(&owner.record.record_id).unwrap();
        let grantee = authority
            .login_with_grants(
                &crate::enroll_ca::VerifiedClaims {
                    provider: ISSUER.into(),
                    iss: ISSUER.into(),
                    sub: "group-subject".into(),
                    email: None,
                    email_verified: false,
                    hd: None,
                    groups: Vec::new(),
                    display_name: None,
                    preferred_username: None,
                },
                ISSUER,
                None,
                Some("groups"),
                &["operators".into()],
                None,
            )
            .unwrap();
        {
            let state = authority.locked().unwrap();
            assert_eq!(
                state
                    .owner_send_actor(&owner.record)
                    .unwrap()
                    .map(|actor| (actor.issuer, actor.subject)),
                Some((ISSUER.into(), "actor-subject".into()))
            );
            assert_eq!(state.owner_send_actor(&native.record).unwrap(), None);
            assert_eq!(state.owner_send_actor(&grantee.record).unwrap(), None);
            assert_eq!(
                state
                    .approval_decision_carrier(&owner.record.record_id)
                    .unwrap(),
                Some(ApprovalChannelDecisionCarrier::MissionControl {
                    issuer: ISSUER.into(),
                    subject: "actor-subject".into(),
                    actor: owner.record.principal.clone(),
                })
            );
            assert_eq!(
                state
                    .approval_decision_carrier(&grantee.record.record_id)
                    .unwrap(),
                Some(ApprovalChannelDecisionCarrier::MissionControl {
                    issuer: ISSUER.into(),
                    subject: "group-subject".into(),
                    actor: grantee.record.principal.clone(),
                })
            );
            assert!(state
                .approval_decision_carrier(&native.record.record_id)
                .is_err());
        }
        authority.revoke(&owner.record.record_id).unwrap();
        assert!(authority
            .locked()
            .unwrap()
            .approval_decision_carrier(&owner.record.record_id)
            .is_err());
    }

    #[test]
    fn sl3_concurrent_first_subject_binding_has_one_winner() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), configured()).unwrap();
        let gate = Arc::new(Barrier::new(2));

        let threads = ["first", "second"].map(|subject| {
            let authority = Arc::clone(&authority);
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                gate.wait();
                (subject, authority.login(EMAIL, ISSUER, subject, None))
            })
        });
        let results = threads.map(|thread| thread.join().unwrap());
        let winners = results
            .iter()
            .filter(|(_, result)| result.is_ok())
            .collect::<Vec<_>>();
        assert_eq!(winners.len(), 1, "only one binding may succeed");
        let winner = winners[0].0;
        assert!(authority
            .login("new@example.test", ISSUER, winner, None)
            .is_ok());
        assert!(matches!(
            authority.login(EMAIL, "https://new-issuer.example.test", winner, None),
            Err(AuthorityError::Denied)
        ));
        let losing_subject = if winner == "first" { "second" } else { "first" };
        assert!(matches!(
            authority.login(EMAIL, ISSUER, losing_subject, None),
            Err(AuthorityError::Denied)
        ));
        assert!(authority
            .audit_records()
            .unwrap()
            .iter()
            .any(|row| row.action == "login_refused"));
    }

    #[tokio::test]
    async fn invalid_wall_time_denies_admission_and_new_leases() {
        struct RestoreClock;
        impl Drop for RestoreClock {
            fn drop(&mut self) {
                TEST_WALL_CLOCK.with(|clock| clock.set(None));
            }
        }

        let directory = state_dir();
        let authority = Authority::open(directory.path(), configured()).unwrap();
        let expired = authority
            .login_at(EMAIL, ISSUER, "subject", None, 1)
            .unwrap();
        let healthy = authority.login(EMAIL, ISSUER, "subject", None).unwrap();
        assert!(authority.admit(&expired.handle, Carrier::Cookie).is_err());
        let (writer, _reader) = stalled_socket();
        let deadline = Instant::now() + Duration::from_secs(30);
        let live = authority
            .register(&healthy.record, deadline, writer.try_clone().unwrap())
            .unwrap();

        TEST_WALL_CLOCK.with(|clock| clock.set(Some(UNIX_EPOCH - Duration::from_secs(1))));
        let restore = RestoreClock;
        assert!(
            matches!(
                authority.admit(&expired.handle, Carrier::Cookie),
                Err(AuthorityError::Denied)
            ),
            "invalid time resurrected an expired credential"
        );
        assert!(authority
            .locked()
            .unwrap()
            .command_record(&healthy.record.record_id)
            .is_err());
        assert!(authority.login(EMAIL, ISSUER, "subject", None).is_err());
        assert!(authority
            .register(&healthy.record, deadline, writer)
            .is_err());
        assert_eq!(live.authorize_send(Some("here"), || 1).unwrap(), 1);

        drop(restore);
        assert!(authority.admit(&healthy.handle, Carrier::Cookie).is_ok());
        assert!(authority
            .locked()
            .unwrap()
            .command_record(&healthy.record.record_id)
            .is_ok());
        assert_eq!(live.authorize_send(Some("here"), || 2).unwrap(), 2);
    }

    #[test]
    fn owner_credential_lifetime_and_carrier_are_distinct() {
        let directory = state_dir();
        let config = AuthorityConfig {
            session_idle_secs: 10,
            session_absolute_secs: 15,
            ..configured()
        };
        let authority = Authority::open(directory.path(), config).unwrap();
        let at = now();
        let browser = authority
            .login_at(EMAIL, ISSUER, "subject", None, at)
            .unwrap();
        assert!(matches!(
            authority.admit_at(&browser.handle, Carrier::Bearer, at),
            Err(AuthorityError::Denied)
        ));
        let admitted = authority
            .admit_at(&browser.handle, Carrier::Cookie, at + 9)
            .unwrap();
        assert_eq!(admitted.idle_expires_at, at + 15);
        assert!(matches!(
            authority.admit_at(&browser.handle, Carrier::Cookie, at + 15),
            Err(AuthorityError::Denied)
        ));
    }

    #[test]
    fn sl5_upstream_refusal_invalidates_every_owned_record() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), configured()).unwrap();
        let browser = authority
            .login(EMAIL, ISSUER, "subject", Some(b"ciphertext"))
            .unwrap();
        let owner = &browser.record.principal;
        let native = authority.issue_native(&browser.record.record_id).unwrap();
        let machine = authority
            .mint_machine(owner, "poller", vec![Scope::Fleet], None, 1)
            .unwrap();
        let old = authority.refresh(owner).unwrap().unwrap();
        authority
            .record_refresh(owner, &old, Some(b"rotated ciphertext"))
            .unwrap();
        assert!(matches!(
            authority.invalidate_owner_refresh(owner, &old),
            Err(AuthorityError::Denied)
        ));
        let current = authority.refresh(owner).unwrap().unwrap();
        authority.invalidate_owner_refresh(owner, &current).unwrap();
        for (issued, carrier) in [
            (browser, Carrier::Cookie),
            (native, Carrier::Bearer),
            (machine, Carrier::Bearer),
        ] {
            assert!(matches!(
                authority.admit(&issued.handle, carrier),
                Err(AuthorityError::Denied)
            ));
        }
    }

    #[test]
    fn sl7_owner_entitlement_is_rechecked_even_for_an_unrevoked_record() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), configured()).unwrap();
        let browser = authority.login(EMAIL, ISSUER, "subject", None).unwrap();
        let machine = authority
            .mint_machine(
                &browser.record.principal,
                "poller",
                vec![Scope::Attention],
                None,
                1,
            )
            .unwrap();
        assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());
        {
            let state = authority.locked().unwrap();
            state
                .conn
                .execute("UPDATE owners SET entitled=0", [])
                .unwrap();
        }
        assert!(matches!(
            authority.admit(&machine.handle, Carrier::Bearer),
            Err(AuthorityError::Denied)
        ));
    }

    #[test]
    fn sl7_removing_the_owner_persists_revocation_across_restart() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), configured()).unwrap();
        let browser = authority.login(EMAIL, ISSUER, "subject", None).unwrap();
        let machine = authority
            .mint_machine(
                &browser.record.principal,
                "poller",
                vec![Scope::Fleet],
                None,
                1,
            )
            .unwrap();
        drop(authority);
        let removed = Authority::open(directory.path(), AuthorityConfig::default()).unwrap();
        assert!(matches!(
            removed.admit(&machine.handle, Carrier::Bearer),
            Err(AuthorityError::Denied)
        ));
        assert!(removed
            .list()
            .unwrap()
            .into_iter()
            .all(|record| record.revoked));
        drop(removed);
        let restored = Authority::open(directory.path(), configured()).unwrap();
        restored
            .rebind(&browser.record.principal, ISSUER, "replacement")
            .unwrap();
        assert!(restored.login(EMAIL, ISSUER, "replacement", None).is_ok());
        assert!(matches!(
            restored.admit(&machine.handle, Carrier::Bearer),
            Err(AuthorityError::Denied)
        ));
    }

    fn stalled_socket() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let reader = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut writer, _) = listener.accept().unwrap();
        writer.set_nonblocking(true).unwrap();
        let chunk = [0; 16 * 1024];
        let stalled = (0..4096).any(|_| match writer.write(&chunk) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
            Ok(_) => false,
            Err(error) => panic!("cannot fill loopback send buffer: {error}"),
        });
        assert!(stalled, "would-block positive control");
        writer.set_nonblocking(false).unwrap();
        (writer, reader)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sl6_sl7_revocation_aborts_a_blocked_production_registration_by_cutoff() {
        for rebind in [false, true] {
            let directory = state_dir();
            let authority = Authority::open(directory.path(), configured()).unwrap();
            let browser = authority.login(EMAIL, ISSUER, "subject", None).unwrap();
            let owner = browser.record.principal;
            let machine = authority
                .mint_machine(&owner, "poller", vec![Scope::Attention], None, 1)
                .unwrap();
            let (mut writer, _reader) = stalled_socket();
            let mut live = authority
                .register(
                    &machine.record,
                    Instant::now() + Duration::from_secs(10),
                    writer.try_clone().unwrap(),
                )
                .unwrap();
            assert_eq!(live.authorize_send(None, || 1).unwrap(), 1);
            authority.set_node_masked("here", true).unwrap();
            assert!(live
                .authorize_send(Some("here"), || panic!("masked write admitted"))
                .is_err());
            assert_eq!(live.authorize_send(None, || 1).unwrap(), 1);
            let (entered_send, entered) = tokio::sync::oneshot::channel();
            let mut block = tokio::task::spawn_blocking(move || {
                entered_send.send(()).unwrap();
                let result = writer.write_all(&vec![0; 8 * 1024 * 1024]);
                (Instant::now(), result)
            });
            entered.await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(30), &mut block)
                    .await
                    .is_err(),
                "blocking write control"
            );
            if rebind {
                authority.rebind(&owner, ISSUER, "replacement").unwrap();
            } else {
                authority.revoke(&machine.record.record_id).unwrap();
            }
            assert!(live
                .authorize_send(None, || panic!("revoked write admitted"))
                .is_err());
            let invalidation = live.invalidated().await.unwrap();
            assert_eq!(
                invalidation.reason,
                if rebind {
                    InvalidationReason::PolicyChanged
                } else {
                    InvalidationReason::Revoked
                }
            );
            assert_eq!(
                invalidation.cutoff - invalidation.changed_at,
                Duration::from_secs(1)
            );
            let (completed, result) = tokio::time::timeout_at(invalidation.cutoff.into(), block)
                .await
                .expect("blocked writer should exit within the recorded cutoff")
                .unwrap();
            assert!(result.is_err() && completed <= invalidation.cutoff);
            assert!(matches!(
                authority.admit(&machine.handle, Carrier::Bearer),
                Err(AuthorityError::Denied)
            ));
        }
    }
    #[tokio::test]
    async fn write_boundary_rechecks_generation_and_record_with_push_suppressed() {
        use std::io::Read;
        const OTHER: &str = "other@example.test";
        for (revoke, backstop) in [(false, false), (true, false), (false, true), (true, true)] {
            let directory = state_dir();
            let mut settings = configured();
            settings.allowlist.push(OTHER.to_owned());
            let authority = Authority::open(directory.path(), settings).unwrap();
            let browser = authority
                .login(EMAIL, ISSUER, "owner-subject", None)
                .unwrap();
            let other = authority
                .login(OTHER, ISSUER, "other-subject", None)
                .unwrap();
            let issued = authority
                .mint_machine(
                    &browser.record.principal,
                    "writer-fixture",
                    vec![Scope::Fleet],
                    None,
                    1,
                )
                .unwrap();
            let current = authority.admit(&issued.handle, Carrier::Bearer).unwrap();
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut reader = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut writer, _) = listener.accept().unwrap();
            writer.set_nonblocking(true).unwrap();
            let live = authority
                .register(
                    &current,
                    Instant::now() + Duration::from_secs(10),
                    writer.try_clone().unwrap(),
                )
                .unwrap();
            live.authorize_payload([], || true, || writer.write_all(b"a"))
                .unwrap()
                .unwrap();
            reader
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut byte = [0];
            reader.read_exact(&mut byte).unwrap();
            assert_eq!(byte, *b"a");

            authority.suppress_push_for_test();
            if backstop {
                authority.change_without_register_invalidation(&current.record_id, revoke);
            } else if revoke {
                authority.revoke(&current.record_id).unwrap();
            } else {
                authority
                    .rebind(&other.record.principal, ISSUER, "new-other-subject")
                    .unwrap();
            }
            {
                let state = authority.locked().unwrap();
                assert_eq!(state.records[&current.record_id].record.revoked, revoke);
                assert_eq!(state.generation == current.policy_generation, revoke);
                assert!(state.masked_nodes.is_empty());
                assert_eq!(
                    state.live[&live.id].invalidation.is_none(),
                    backstop,
                    "fixture must isolate the table-only backstop",
                );
            }
            assert!(live.receiver.borrow().is_none(), "test requires no push");
            let result = live.authorize_payload([], || true, || writer.write_all(b"b"));
            if revoke {
                assert!(
                    result.is_err(),
                    "revoked record reached the socket without a push"
                );
            } else {
                assert!(
                    result.is_err(),
                    "stale generation reached the socket without a push"
                );
            }
        }
    }

    #[tokio::test]
    async fn abort_timer_is_armed_from_audited_change_not_dispatch_time() {
        let directory = state_dir();
        let authority = Authority::open(directory.path(), configured()).unwrap();
        let issued = authority.login(EMAIL, ISSUER, "subject", None).unwrap();
        let (writer, _reader) = stalled_socket();
        let live = authority
            .register(
                &issued.record,
                Instant::now() + Duration::from_secs(30),
                writer,
            )
            .unwrap();
        authority.suppress_push_for_test();
        authority.revoke(&issued.record.record_id).unwrap();
        let (_, change) = authority.last_revoke_for_test();
        let slo = authority.cutoff();

        // Simulate a delayed watchdog tick before dispatch() arms the abort timer.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let dispatch_time = Instant::now();
        let armed_at_ref = {
            let mut state = authority.locked().unwrap();
            let reg = state.live.get_mut(&live.id).unwrap();
            reg.dispatch();
            Arc::clone(&reg.abort_armed_at)
        };

        let armed_at = armed_at_ref
            .lock()
            .unwrap()
            .expect("abort_armed_at recorded");
        assert_eq!(
            armed_at,
            change + slo / 2,
            "abort deadline must derive from audited T_change + SLO/2"
        );
        assert!(
            armed_at < dispatch_time + slo / 2,
            "abort deadline must not be armed relative to dispatch_time"
        );
    }
}
