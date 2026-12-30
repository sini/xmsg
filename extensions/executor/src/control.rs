use crate::{
    auth::{self, CallBinding, CredentialRole, HostAttestor, PeerWitness, ProvisionedCredentials},
    capability::{ResolvedDispatch, TrustProfile},
    journal::Journal,
    protocol::{ControlRequest, OperationReceipt, Target},
};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    #[error("caller_scope_unproven")]
    CallerScopeUnproven,
    #[error("caller_policy_store_unproven")]
    CallerPolicyStoreUnproven,
    #[error("caller_artifact_unproven")]
    CallerArtifactUnproven,
    #[error("caller_qualification_unavailable")]
    CallerQualificationUnavailable,
    #[error("caller_reference_unavailable")]
    CallerReferenceUnavailable,
    #[error("pre_launch_failed")]
    PreLaunchFailed,
    #[error("peer_uid")]
    PeerUid,
    #[error("attestation_unavailable")]
    AttestationUnavailable,
    #[error("attestation_binding")]
    AttestationBinding,
    #[error("grant_denied")]
    GrantDenied,
    #[error("request_conflict")]
    RequestConflict,
    #[error("stale_generation")]
    StaleGeneration,
    #[error("stale_turn")]
    StaleTurn,
    #[error("deadline_expired")]
    DeadlineExpired,
    #[error("profile_denied")]
    ProfileDenied,
    #[error("native_descriptor_inventory_unavailable")]
    NativeDescriptorInventoryUnavailable,
    #[error("native_descriptor_limit_unsupported")]
    NativeDescriptorLimitUnsupported,
    #[error("native_descriptor_outside_limit")]
    NativeDescriptorOutsideLimit,
    #[error("journal_busy")]
    JournalBusy,
    #[error("already_running")]
    AlreadyRunning,
    #[error("invalid_configuration")]
    InvalidConfiguration,
    #[error("unknown_target")]
    UnknownTarget,
    #[error("not_found")]
    NotFound,
    #[error("credential_denied")]
    CredentialDenied,
    #[serde(alias = "human_required")]
    #[error("approval_channel_required")]
    ApprovalChannelRequired,
    #[error("pending_mismatch")]
    PendingMismatch,
    #[error("already_consumed")]
    AlreadyConsumed,
    /// The adapter withdrew the parked choice (`$/cancel_request`); nothing was written.
    #[error("choice_withdrawn")]
    ChoiceWithdrawn,
    #[error("not_supported")]
    NotSupported,
    #[error("replyable_brief_unsupported")]
    ReplyableBriefUnsupported,
    #[error("resource_limit")]
    ResourceLimit,
    #[error("storage")]
    Storage,
    #[error("malformed_frame")]
    MalformedFrame,
    /// No bytes were sent: the socket could not be opened or connected within the retry budget.
    #[error("socket_unavailable")]
    SocketUnavailable,
    /// The client sent the request but got no reply in time: it may or may not be admitted.
    #[error("outcome_unknown")]
    OutcomeUnknown,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaudeSettingsEnv {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub beads_dir_in_worktree: bool,
}
impl ClaudeSettingsEnv {
    pub fn is_default(&self) -> bool {
        !self.beads_dir_in_worktree
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerProfile {
    pub id: String,
    pub revision: String,
    pub project: String,
    pub harness: crate::protocol::Harness,
    pub environment: String,
    pub mode: TrustProfile,
    pub enabled: bool,
    pub owner_selected: bool,
    /// Advertise ACP form elicitation and route typed choices to `choose`. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub typed_choices: bool,
    /// Render a private per-launch Claude settings file with `env.BEADS_DIR = <worktree>/.beads`.
    /// Off by default.
    #[serde(default, skip_serializing_if = "ClaudeSettingsEnv::is_default")]
    pub claude_settings_env: ClaudeSettingsEnv,
    /// On an owner-selected UNSAFE Claude ACP profile whose native mode is `auto`: start the
    /// adapter with `allowDangerouslySkipPermissions: false`, so `auto` runs with bypass
    /// unavailable, and refuse a session whose mode catalog still offers `bypassPermissions`.
    /// Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claude_auto_without_bypass: bool,
    /// Register an `xmsg-session` ACP MCP server and resolve `harness_addresses` from owned descendants.
    /// Off by default; only supported for headless Claude ACP profiles.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claude_session_mcp: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchTemplate {
    pub team_id: String,
    pub profile_id: String,
    pub resolved: ResolvedDispatch,
    #[serde(default)]
    pub lifecycle_verbs: Vec<crate::protocol::Verb>,
    /// Optional tag name used by `verify_handoff` to check sole live node-local holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_label: Option<String>,
}
pub use crate::teammate_stall::NoticeLimits as StallNoticeLimits;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerConfig {
    pub revision: u64,
    pub local_host: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub stall_leads: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "StallNoticeLimits::is_default")]
    pub stall_notice_limits: StallNoticeLimits,
    pub grants: Vec<crate::auth::Grant>,
    pub profiles: Vec<OwnerProfile>,
    pub defaults: Vec<DispatchTemplate>,
    /// By default, decisions go through the approval channel and nobody is notified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<crate::approval::ApprovalPolicy>,
    /// Default-OFF switch enabling first-pass Codex compaction on managed sessions.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compact_codex_enabled: bool,
    /// Default-OFF switch enabling first-pass Claude compaction on manager-owned stream-json sessions.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compact_claude_enabled: bool,
}
impl OwnerConfig {
    #[cfg(test)]
    pub(crate) fn validate(&self) -> Result<(), ErrorCode> {
        self.validate_with_bridge(false)
    }
    #[cfg(test)]
    pub(crate) fn validate_with_bridge(&self, bridge_configured: bool) -> Result<(), ErrorCode> {
        self.validate_config(bridge_configured)
            .map_err(|_| ErrorCode::InvalidConfiguration)
    }

    pub(crate) fn validate_with_bridge_and_owner_trust(
        &self,
        bridge_configured: bool,
        owner_trust: bool,
    ) -> Result<(), ErrorCode> {
        self.validate_config_with_owner_trust(bridge_configured, owner_trust)
            .map_err(|_| ErrorCode::InvalidConfiguration)
    }

    #[cfg(test)]
    pub(crate) fn validate_config(&self, bridge_configured: bool) -> Result<(), String> {
        self.validate_config_with_owner_trust(bridge_configured, false)
    }

    pub(crate) fn validate_config_with_owner_trust(
        &self,
        bridge_configured: bool,
        owner_trust: bool,
    ) -> Result<(), String> {
        let limits = &self.stall_notice_limits;
        if !(1..=256).contains(&limits.per_session)
            || !(1..=16).contains(&limits.attempts)
            || !(1..=365).contains(&limits.retention_days)
            || !(60..=86_400).contains(&limits.idle_after_secs)
            || limits.input_wait_secs > 86_400
            // prune could otherwise delete a row before it falls due.
            || u64::from(limits.idle_after_secs.max(limits.input_wait_secs))
                >= u64::from(limits.retention_days) * 86_400
        {
            return Err("control.stall_notice_limits: expected per_session 1–256, attempts 1–16, retention_days 1–365, idle_after_secs 60–86400, input_wait_secs 0–86400, each bound less than retention_days × 86400".into());
        }
        for (team, lead) in &self.stall_leads {
            if !self.defaults.iter().any(|entry| &entry.team_id == team)
                || lead.is_empty()
                || lead.len() > 256
                || lead.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(
                    "control.stall_leads: expected a configured team and a nonempty lead address"
                        .into(),
                );
            }
        }
        if self.revision == 0 {
            return Err("control.revision: expected a positive revision".into());
        }
        if self.local_host.is_empty() {
            return Err("control.local_host: expected a nonempty host".into());
        }
        if let Some(reason) = self
            .approval
            .as_ref()
            .and_then(|a| a.refusal_with_bridge_and_owner_trust(bridge_configured, owner_trust))
        {
            return Err(format!("control.approval: {reason}"));
        }
        for (index, grant) in self.grants.iter().enumerate() {
            if matches!(grant.target, crate::auth::GrantTarget::NodeSessions {})
                && !matches!(
                    grant.verb,
                    crate::protocol::Verb::Status
                        | crate::protocol::Verb::Result
                        | crate::protocol::Verb::Stop
                        | crate::protocol::Verb::Interrupt
                        | crate::protocol::Verb::Approve
                        | crate::protocol::Verb::Choose
                        | crate::protocol::Verb::Events
                        | crate::protocol::Verb::Pane
                )
            {
                let verb = serde_json::to_string(&grant.verb).unwrap_or_default();
                return Err(format!(
                    "control.grants[{index}].target: node_sessions does not take verb {verb}; it is valid only with status, result, stop, interrupt, approve, choose, events or pane"
                ));
            }
        }
        let mut ids = std::collections::HashSet::new();
        for (index, p) in self.profiles.iter().enumerate() {
            if p.id.is_empty() || !ids.insert(&p.id) {
                return Err(format!(
                    "control.profiles[{index}].id: expected a unique nonempty ID"
                ));
            }
            if p.revision.is_empty() {
                return Err(format!(
                    "control.profiles[{index}].revision: expected a nonempty revision"
                ));
            }
            if p.mode == TrustProfile::Unsafe && !p.owner_selected {
                return Err(format!(
                    "control.profiles[{index}].owner_selected: must be true for an unsafe profile"
                ));
            }
            if p.claude_settings_env.beads_dir_in_worktree
                && p.harness != crate::protocol::Harness::Claude
            {
                return Err(format!(
                    "control.profiles[{index}].claude_settings_env.beads_dir_in_worktree: only supported for claude profiles"
                ));
            }
            if p.claude_auto_without_bypass
                && (p.harness != crate::protocol::Harness::Claude || p.mode != TrustProfile::Unsafe)
            {
                return Err(format!(
                    "control.profiles[{index}].claude_auto_without_bypass: only supported for an owner-selected unsafe claude profile"
                ));
            }
            if p.claude_session_mcp && p.harness != crate::protocol::Harness::Claude {
                return Err(format!(
                    "control.profiles[{index}].claude_session_mcp: only supported for claude profiles"
                ));
            }
        }
        for (template, d) in self.defaults.iter().enumerate() {
            if d.launch_label
                .as_deref()
                .is_some_and(|label| !xmsg::client::valid_launch_label(label))
            {
                return Err(format!(
                    "control.defaults[{template}].launch_label: expected a canonical session label"
                ));
            }
            if let Some(tag) = &d.chain_tag {
                if tag.is_empty()
                    || tag.len() > 128
                    || tag.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                {
                    return Err(format!(
                        "control.defaults[{template}].chain_tag: expected a nonempty token up to 128 bytes without whitespace"
                    ));
                }
            }
            for (index, verb) in d.lifecycle_verbs.iter().enumerate() {
                if !matches!(
                    verb,
                    crate::protocol::Verb::Send
                        | crate::protocol::Verb::Steer
                        | crate::protocol::Verb::Interrupt
                        | crate::protocol::Verb::Choose
                        | crate::protocol::Verb::Resume
                        | crate::protocol::Verb::Stop
                        | crate::protocol::Verb::Compact
                        | crate::protocol::Verb::Replace
                        | crate::protocol::Verb::Status
                        | crate::protocol::Verb::Result
                ) || d.lifecycle_verbs[..index].contains(verb)
                {
                    return Err(format!("control.defaults[{template}].lifecycle_verbs[{index}]: unsupported or repeated lifecycle verb"));
                }
            }
            let p = self
                .profiles
                .iter()
                .find(|p| p.id == d.profile_id)
                .ok_or_else(|| {
                    format!(
                        "control.defaults[{template}].profile_id: no profile with the selected ID"
                    )
                })?;
            if d.resolved.environment.host != self.local_host
                || p.project != d.resolved.environment.project
                || p.harness != d.resolved.harness
                || p.environment != d.resolved.environment.id
                || p.id != d.resolved.environment.profile
                || p.mode != d.resolved.profile.mode
            {
                return Err(format!("control.defaults[{template}].resolved: host, project, harness, environment or trust profile does not match"));
            }
            if p.claude_auto_without_bypass
                && d.resolved.environment.backend != crate::protocol::EnvironmentBackend::Headless
            {
                return Err(format!("control.defaults[{template}].resolved.environment.backend: claude_auto_without_bypass needs a headless ACP launch"));
            }
            d.resolved.profile.validate_metadata().map_err(|reason| {
                format!("control.defaults[{template}].resolved.profile: {reason}")
            })?;
            if d.resolved.budget.worker_slots == 0 {
                return Err(format!("control.defaults[{template}].resolved.budget.worker_slots: expected a positive worker count"));
            }
            if !d.resolved.budget.valid_turn_cap() {
                return Err(format!("control.defaults[{template}].resolved.budget.max_prompt_turns: turn cap is outside the supported bounds"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
pub(crate) mod tests;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminCommand {
    RevokeCallerQualification {
        request_id: String,
        expected_revision: u64,
        record_id: String,
        record_revision: u64,
    },
    DisableRuntime {
        request_id: String,
        expected_revision: u64,
    },
    ReplacePolicy {
        request_id: String,
        expected_revision: u64,
        configuration: OwnerConfig,
    },
    RevokeProfile {
        request_id: String,
        expected_revision: u64,
        profile_id: String,
    },
    SetRoleHolder {
        request_id: String,
        expected_revision: u64,
        role: String,
        session_address: String,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlReply {
    pub request_id: String,
    pub replayed: bool,
    pub historical: bool,
    pub receipt: OperationReceipt,
    pub dispatch: Option<AdmittedDispatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_message_id: Option<String>,
    pub decision: Option<crate::protocol::ApproveArgs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_launch_failure: Option<PreLaunchFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<crate::protocol::StatusReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<crate::protocol::NormalizedResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect: Option<crate::protocol::ReconnectReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_budget_refusal: Option<TurnBudgetRefusal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<crate::protocol::ListReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<crate::protocol::EventsPage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_receipt: Option<crate::protocol::HandoffReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<crate::protocol::ChoiceView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TurnBudgetRefusal {
    pub error: ErrorCode,
    pub max_prompt_turns: Option<i64>,
    pub used: i64,
    pub generation: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreLaunchFailure {
    Failed {
        admission_id: i64,
        code: ErrorCode,
        submission: PreLaunchSubmission,
        /// The failure reason, a fixed error text bounded in length; absent when none was recorded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreLaunchSubmission {
    NotAttempted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedDispatch {
    pub session_id: String,
    pub resolved: ResolvedDispatch,
    #[serde(default)]
    pub delegated_verbs: Vec<crate::protocol::Verb>,
}

pub(crate) struct ExistingPaneContext {
    pub(crate) journal: std::path::PathBuf,
    pub(crate) list_socket: Option<std::path::PathBuf>,
}

pub struct ControlService {
    pub(crate) journal: Mutex<Journal>,
    pub(crate) uid: u32,
    pub(crate) pane_source: Option<crate::pane_view::Source>,
    pub(crate) existing_pane_ctx: Option<ExistingPaneContext>,
    credentials: ProvisionedCredentials,
    pub(crate) attestor: Box<dyn HostAttestor>,
    next_call: AtomicU64,
    bridge: Option<DaemonAttributionConfig>,
    pub(crate) owner_trust: bool,
    runtime_epoch: String,
    pub(crate) clock: Box<dyn WallClock>,
    #[cfg(test)]
    after_attestation: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    on_journal_contended: Mutex<Option<Box<dyn FnMut() + Send>>>,
}
pub use crate::auth::daemon::DaemonAttributionConfig;
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleCall {
    pub request: ControlRequest,
    #[serde(default)]
    pub caller_context: Option<xmsg::client::caller_attribution::CallerContext>,
}
pub(crate) use xmsg::client::remote_caller::{
    forwarded_namespace, ForwardedNamespace, AGENT_PRINCIPAL_PREFIX,
};
pub use xmsg::client::remote_caller::{RemoteCaller, REMOTE_PRINCIPAL_PREFIX};

/// The lifecycle socket's frame: a call plus, from a node daemon only, the remote principal.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LifecycleFrame {
    pub(crate) request: ControlRequest,
    #[serde(default)]
    pub(crate) caller_context: Option<xmsg::client::caller_attribution::CallerContext>,
    #[serde(default)]
    pub(crate) remote: Option<RemoteCaller>,
    #[serde(default)]
    pub(crate) lead_address: Option<String>,
}
pub(crate) trait WallClock: Send + Sync {
    fn now(&self) -> i64;
    fn now_ms(&self) -> i64 {
        self.now().saturating_mul(1000)
    }
}
struct SystemClock;
impl WallClock for SystemClock {
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}
impl ControlService {
    /// Adds the reviewed runtime admission fence without enabling an unqualified tuple.
    pub fn with_runtime_configuration(
        mut self,
        configuration: crate::runtime_config::RuntimeConfig,
    ) -> Result<Self, ErrorCode> {
        self.pane_source = configuration
            .multiplexers
            .iter()
            .find(|config| {
                matches!(
                    config.adapter,
                    crate::protocol::MultiplexerKind::Tmux
                        | crate::protocol::MultiplexerKind::Herdr
                ) && config.observe_pane
            })
            .map(|config| crate::pane_view::Source {
                config: config.clone(),
                journal: configuration.paths.journal.clone(),
                budget: Mutex::default(),
            });
        self.existing_pane_ctx = Some(ExistingPaneContext {
            journal: configuration.paths.journal.clone(),
            list_socket: configuration.bus.as_ref().map(|bus| {
                bus.list_socket
                    .clone()
                    .unwrap_or_else(|| bus.agent_socket.clone())
            }),
        });
        let policy = crate::runtime_policy::RuntimePolicy::reviewed(configuration)?;
        self.journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .runtime_policy = Some(std::sync::Arc::new(policy));
        Ok(self)
    }
    #[cfg(test)]
    pub(crate) fn fixture_attributed(mut self, principal: &str) -> Self {
        self.attestor = Box::new(auth::fake::FakeAttestor {
            principal: principal.into(),
            wrong_binding: false,
        });
        self
    }
    #[cfg(test)]
    pub(crate) fn fixture_time(mut self, at: i64) -> Self {
        struct Fixed(i64);
        impl WallClock for Fixed {
            fn now(&self) -> i64 {
                self.0
            }
        }
        self.clock = Box::new(Fixed(at));
        self
    }
    #[cfg(test)]
    pub(crate) fn fixture_call_count(&self) -> u64 {
        self.next_call.load(Ordering::Relaxed)
    }
    pub fn open(
        path: &Path,
        uid: u32,
        configuration: OwnerConfig,
        credentials: ProvisionedCredentials,
    ) -> Result<Self, ErrorCode> {
        Self::open_inner(path, uid, configuration, credentials, None, false)
    }

    pub fn open_with_daemon_attribution(
        path: &Path,
        uid: u32,
        configuration: OwnerConfig,
        credentials: ProvisionedCredentials,
        bridge: DaemonAttributionConfig,
    ) -> Result<Self, ErrorCode> {
        bridge.validate(uid)?;
        Self::open_inner(path, uid, configuration, credentials, Some(bridge), false)
    }

    /// Attests every same-UID lifecycle caller as the owner; no daemon bridge is consulted.
    pub fn open_owner_trust(
        path: &Path,
        uid: u32,
        configuration: OwnerConfig,
        credentials: ProvisionedCredentials,
    ) -> Result<Self, ErrorCode> {
        let mut service = Self::open_inner(path, uid, configuration, credentials, None, true)?;
        service.attestor = Box::new(auth::OwnerUid);
        Ok(service)
    }

    #[cfg(test)]
    pub(crate) fn set_attestor(&mut self, attestor: Box<dyn crate::auth::HostAttestor>) {
        self.attestor = attestor;
    }

    #[cfg(test)]
    pub(crate) fn open_owner_trust_with_bridge(
        path: &Path,
        uid: u32,
        configuration: OwnerConfig,
        credentials: ProvisionedCredentials,
        bridge: DaemonAttributionConfig,
    ) -> Result<Self, ErrorCode> {
        bridge.validate(uid)?;
        let mut service =
            Self::open_inner(path, uid, configuration, credentials, Some(bridge), true)?;
        service.attestor = Box::new(auth::OwnerUid);
        Ok(service)
    }

    fn open_inner(
        path: &Path,
        uid: u32,
        configuration: OwnerConfig,
        credentials: ProvisionedCredentials,
        bridge: Option<DaemonAttributionConfig>,
        owner_trust: bool,
    ) -> Result<Self, ErrorCode> {
        configuration.validate_with_bridge_and_owner_trust(bridge.is_some(), owner_trust)?;
        let database_path = crate::unix::private_parent(path, uid)?;
        let mut epoch = [0u8; 16];
        getrandom::fill(&mut epoch).map_err(|_| ErrorCode::Storage)?;
        Ok(Self {
            journal: Mutex::new(Journal::open(&database_path, &configuration)?),
            uid,
            pane_source: None,
            existing_pane_ctx: None,
            credentials,
            attestor: Box::new(auth::Unavailable),
            next_call: AtomicU64::new(1),
            bridge,
            owner_trust,
            runtime_epoch: hex::encode(epoch),
            clock: Box::new(SystemClock),
            #[cfg(test)]
            after_attestation: Mutex::new(None),
            #[cfg(test)]
            on_journal_contended: Mutex::new(None),
        })
    }

    pub(crate) fn owner_trust_enabled(&self) -> bool {
        self.owner_trust
    }

    pub(crate) fn bridge_configured(&self) -> bool {
        self.bridge.is_some()
    }

    fn lock_journal_with_backoff(
        &self,
        deadline: std::time::Instant,
    ) -> Result<std::sync::MutexGuard<'_, Journal>, ErrorCode> {
        // Leave time to return a refusal before the lifecycle client gives up.
        let journal_deadline = std::time::Instant::now() + crate::journal::RUNTIME_BUSY_TIMEOUT;
        let mut backoff = xmsg::backoff::Backoff::new(
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(16),
        );
        loop {
            match self.journal.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(std::sync::TryLockError::Poisoned(_)) => return Err(ErrorCode::Storage),
                Err(std::sync::TryLockError::WouldBlock) => {
                    #[cfg(test)]
                    if let Some(hook) = self
                        .on_journal_contended
                        .lock()
                        .map_err(|_| ErrorCode::Storage)?
                        .as_mut()
                    {
                        hook();
                    }
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(ErrorCode::DeadlineExpired);
                    }
                    if now >= journal_deadline {
                        return Err(ErrorCode::JournalBusy);
                    }
                    let remaining = journal_deadline
                        .min(deadline)
                        .saturating_duration_since(now);
                    let delay = backoff.delay().min(remaining);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                }
            }
        }
    }

    fn call_nonce(&self) -> Result<u64, ErrorCode> {
        let mut value = self.next_call.load(Ordering::Relaxed);
        loop {
            let next = value.checked_add(1).ok_or(ErrorCode::ResourceLimit)?;
            match self.next_call.compare_exchange_weak(
                value,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(previous) => return Ok(previous),
                Err(current) => value = current,
            }
        }
    }

    pub(crate) fn forwarded_pane(
        &self,
        frame: crate::pane_view::ForwardedFrame,
        peer: auth::PeerWitness,
        body: &[u8],
        now: i64,
    ) -> Result<Vec<u8>, ErrorCode> {
        use sha2::{Digest, Sha256};

        if !frame.remote.valid()
            || forwarded_namespace(&frame.remote.principal) != Some(ForwardedNamespace::Human)
        {
            return Err(ErrorCode::MalformedFrame);
        }
        crate::protocol::token(&frame.request_id, "request_id")
            .map_err(|_| ErrorCode::MalformedFrame)?;
        if !self.owner_trust {
            return Err(ErrorCode::AttestationUnavailable);
        }
        let binding = auth::CallBinding {
            peer,
            call_nonce: self.call_nonce()?,
            input_digest: hex::encode(Sha256::digest(body)),
        };
        let owner = auth::principal(self.attestor.as_ref(), &binding, self.uid)?;
        let remote = auth::TrustedPrincipal::remote(owner, frame.remote)?;
        let caller = crate::caller_policy::TrustedCallerContext::remote(&remote)
            .map_err(|_| ErrorCode::CallerScopeUnproven)?;
        self.pane_source
            .as_ref()
            .ok_or(ErrorCode::NotSupported)?
            .read(
                frame.pane_view,
                peer,
                now,
                Some((&caller, &frame.request_id)),
            )
    }

    #[cfg(test)]
    pub(crate) fn lifecycle_from_stream(
        &self,
        stream: &std::os::unix::net::UnixStream,
        call: LifecycleCall,
    ) -> Result<ControlReply, ErrorCode> {
        self.lifecycle_from_frame(stream, call, None, None)
    }

    /// A call with `remote` is accepted only on a connection that qualifies as `owner` under
    /// owner trust, and then runs as the remote principal, never as `owner`.
    pub(crate) fn lifecycle_from_frame(
        &self,
        stream: &std::os::unix::net::UnixStream,
        call: LifecycleCall,
        remote: Option<RemoteCaller>,
        lead_address: Option<&str>,
    ) -> Result<ControlReply, ErrorCode> {
        call.request
            .validate()
            .map_err(|_| ErrorCode::MalformedFrame)?;
        if let Some(address) = lead_address {
            if !self.owner_trust
                || remote.as_ref().is_some_and(|remote| {
                    remote.principal.strip_prefix(AGENT_PRINCIPAL_PREFIX) != Some(address)
                })
                || call.caller_context.is_some()
                || !(matches!(call.request.action, crate::protocol::Action::Dispatch(_))
                    || matches!(
                        (&call.request.action, &call.request.target),
                        (
                            crate::protocol::Action::Status(_),
                            Some(crate::protocol::Target::Execution { .. })
                        )
                    ))
                || address.len() > 512
                || address.chars().any(|c| c.is_control() || c.is_whitespace())
                || address
                    .split_once('@')
                    .is_none_or(|(id, node)| id.is_empty() || node.is_empty() || node.contains('@'))
            {
                return Err(ErrorCode::MalformedFrame);
            }
        }
        if let Some(remote) = &remote {
            if call.caller_context.is_some() || !remote.valid() {
                return Err(ErrorCode::MalformedFrame);
            }
            if !self.owner_trust {
                return Err(ErrorCode::AttestationUnavailable);
            }
            use crate::protocol::{Action, ReplaceReason, Verb};
            if forwarded_namespace(&remote.principal) == Some(ForwardedNamespace::Agent) {
                match &call.request.action {
                    Action::Dispatch(dispatch)
                        if lead_address.is_some()
                            && dispatch.requested.replyable_brief_required
                            && dispatch.requested.initial_message.is_some() => {}
                    Action::Lookup(args) if lead_address.is_none() && args.spawn.is_none() => {}
                    _ => return Err(ErrorCode::NotSupported),
                }
            }
            // The only hop that restricts a remote `replace` reason: the node forwards any reason.
            let interrupted_replace = matches!(
                &call.request.action,
                Action::Replace(args) if args.reason == ReplaceReason::Interrupted
            );
            if !interrupted_replace
                && !matches!(
                    call.request.action.verb(),
                    Verb::List
                        | Verb::Status
                        | Verb::Result
                        | Verb::Dispatch
                        | Verb::Stop
                        | Verb::Events
                        | Verb::Interrupt
                        | Verb::Lookup
                )
            {
                return Err(ErrorCode::NotSupported);
            }
        }
        let bridge = self.bridge.clone();
        if bridge.is_none() && !self.owner_trust {
            return Err(ErrorCode::AttestationUnavailable);
        }
        let peer = crate::unix::peer(stream)?;
        let input = match remote
            .as_ref()
            .filter(|_| crate::journal::is_remote_effect(&call.request))
        {
            Some(remote) => crate::journal::remote_input_digest(&call.request, remote)?,
            None if lead_address.is_some() => crate::journal::lead_input_digest(&call.request)?,
            None => crate::journal::input_digest(&call.request)?,
        };
        let binding = auth::CallBinding {
            peer,
            call_nonce: self.call_nonce()?,
            input_digest: input.clone(),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let needs_bridge =
            !self.owner_trust || matches!(call.request.action, crate::protocol::Action::Approve(_));
        let principal = match (bridge, needs_bridge) {
            (Some(bridge), true) => {
                let duplicate = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| {
                    stream.try_clone()
                })
                .map_err(|_| ErrorCode::Storage)?;
                let attestor = auth::daemon::ScopedDaemonAttestor::new(
                    bridge,
                    duplicate.into(),
                    self.runtime_epoch.clone(),
                    call.caller_context,
                    deadline,
                )?;
                auth::principal(&attestor, &binding, self.uid)?
            }
            _ => auth::principal(self.attestor.as_ref(), &binding, self.uid)?,
        };
        let principal = match remote {
            Some(remote) => auth::TrustedPrincipal::remote(principal, remote)?,
            None => principal,
        };
        #[cfg(test)]
        if let Some(barrier) = self
            .after_attestation
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .take()
        {
            barrier();
        }
        let mut journal = self.lock_journal_with_backoff(deadline)?;
        if std::time::Instant::now() >= deadline {
            return Err(ErrorCode::DeadlineExpired);
        }
        if let crate::protocol::Action::List(args) = &call.request.action {
            return journal.list_attested(
                principal.id(),
                &call.request.request_id,
                args,
                self.clock.now(),
            );
        }
        if let crate::protocol::Action::Lookup(args) = &call.request.action {
            return journal.lookup_attested(principal.id(), args);
        }
        if let crate::protocol::Action::VerifyHandoff(args) = &call.request.action {
            let outcome = crate::handoff::verify_handoff_tx1(
                &mut journal,
                &principal,
                &input,
                &call.request,
                args,
                self.clock.now(),
            )?;
            drop(journal);
            let ctx = match outcome {
                crate::handoff::Tx1Outcome::Replay(reply) => return Ok(*reply),
                crate::handoff::Tx1Outcome::Proceed(ctx) => ctx,
            };
            let daemon_obs = crate::handoff::query_daemon_list(
                &ctx.list_socket,
                &ctx.chain_tag,
                &ctx.node,
                self.clock.now(),
            );
            let mut journal = self.lock_journal_with_backoff(deadline)?;
            if std::time::Instant::now() >= deadline {
                return Err(ErrorCode::DeadlineExpired);
            }
            return crate::handoff::verify_handoff_tx2(
                &mut journal,
                &principal,
                &input,
                &call.request,
                args,
                &ctx,
                daemon_obs,
                self.clock.now(),
            );
        }
        if let crate::protocol::Action::Choice(args) = &call.request.action {
            let read = journal.choice_read(&principal, &call.request, args, self.clock.now())?;
            drop(journal);
            return read.ask(deadline);
        }
        let old_timeout: u32 = journal
            .db
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .map_err(crate::journal::metadata_error)?;
        // Contract: one attempt with SQLite lock-wait (`busy_timeout`) capped to
        // `RUNTIME_BUSY_TIMEOUT.min(remaining)` (not a hard wall-clock cap on all work inside);
        // `DatabaseBusy`/`DatabaseLocked` maps to `ErrorCode::JournalBusy` with no control retry.
        journal
            .db
            .busy_timeout(
                crate::journal::RUNTIME_BUSY_TIMEOUT
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            )
            .map_err(crate::journal::metadata_error)?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            journal.admit_attested_bound(
                &principal,
                &input,
                &call.request,
                self.clock.as_ref(),
                deadline,
                lead_address,
            )
        }));
        let restored = journal
            .db
            .busy_timeout(std::time::Duration::from_millis(u64::from(old_timeout)))
            .map_err(crate::journal::metadata_error);
        restored?;
        match result {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    pub(crate) fn session_control_from_frame(
        &self,
        stream: &std::os::unix::net::UnixStream,
        frame: xmsg::client::session_controls::SessionControlFrame,
    ) -> Result<xmsg::client::session_controls::CommandResult, ErrorCode> {
        use xmsg::client::session_controls::SessionControlOp;

        if let Some(remote) = &frame.remote {
            if frame.caller_context.is_some() || !remote.valid() {
                return Err(ErrorCode::MalformedFrame);
            }
            if forwarded_namespace(&remote.principal) == Some(ForwardedNamespace::Agent) {
                use xmsg::client::session_controls::CommandAction;
                let command = match &frame.session_control {
                    SessionControlOp::Prepare(command) => Some(command),
                    SessionControlOp::Commit(approval) => Some(&approval.command),
                    SessionControlOp::Lookup { .. } => None,
                };
                if command.is_some_and(|cmd| !matches!(cmd.action, CommandAction::Stop(_))) {
                    return Err(ErrorCode::NotSupported);
                }
            }
            if !self.owner_trust {
                return Err(ErrorCode::AttestationUnavailable);
            }
        }
        let bridge = self.bridge.clone();
        if bridge.is_none() && !self.owner_trust {
            return Err(ErrorCode::AttestationUnavailable);
        }
        let peer = crate::unix::peer(stream)?;
        let input = crate::journal::session_controls::frame_digest(&frame)?;
        let binding = auth::CallBinding {
            peer,
            call_nonce: self.call_nonce()?,
            input_digest: input,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let principal = match (bridge, !self.owner_trust) {
            (Some(bridge), true) => {
                let duplicate = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| {
                    stream.try_clone()
                })
                .map_err(|_| ErrorCode::Storage)?;
                let attestor = auth::daemon::ScopedDaemonAttestor::new(
                    bridge,
                    duplicate.into(),
                    self.runtime_epoch.clone(),
                    frame.caller_context,
                    deadline,
                )?;
                auth::principal(&attestor, &binding, self.uid)?
            }
            _ => auth::principal(self.attestor.as_ref(), &binding, self.uid)?,
        };
        let principal = match frame.remote {
            Some(remote) => auth::TrustedPrincipal::remote(principal, remote)?,
            None => principal,
        };
        let mut journal = self.lock_journal_with_backoff(deadline)?;
        if std::time::Instant::now() >= deadline {
            return Err(ErrorCode::DeadlineExpired);
        }
        match frame.session_control {
            SessionControlOp::Prepare(command) => {
                journal.prepare_session_control(&principal, command, self.clock.as_ref())
            }
            SessionControlOp::Commit(approval) => {
                journal.commit_session_control(&principal, approval, self.clock.as_ref())
            }
            SessionControlOp::Lookup { operation_id } => {
                journal.lookup_session_control(&principal, &operation_id)
            }
        }
    }

    fn attest_lifecycle_principal(
        &self,
        binding: &CallBinding,
        action: &crate::protocol::Action,
    ) -> Result<auth::TrustedPrincipal, ErrorCode> {
        if matches!(action, crate::protocol::Action::Approve(_)) && self.owner_trust {
            return Err(ErrorCode::AttestationUnavailable);
        }
        auth::principal(self.attestor.as_ref(), binding, self.uid)
    }

    pub(crate) fn lifecycle(
        &self,
        peer: PeerWitness,
        request: ControlRequest,
        now: i64,
    ) -> Result<ControlReply, ErrorCode> {
        request.validate().map_err(|_| ErrorCode::MalformedFrame)?;
        let input = crate::journal::input_digest(&request)?;
        let binding = CallBinding {
            peer,
            call_nonce: self.call_nonce()?,
            input_digest: input.clone(),
        };
        let principal = self.attest_lifecycle_principal(&binding, &request.action)?;
        let mut journal = self.journal.lock().map_err(|_| ErrorCode::Storage)?;
        if matches!(request.action, crate::protocol::Action::VerifyHandoff(_)) {
            return Err(ErrorCode::NotSupported);
        }
        if let crate::protocol::Action::Lookup(args) = &request.action {
            return journal.lookup_attested(principal.id(), args);
        }
        if let crate::protocol::Action::List(args) = &request.action {
            return journal.list_attested(principal.id(), &request.request_id, args, now);
        }
        if let crate::protocol::Action::Choice(args) = &request.action {
            let read = journal.choice_read(&principal, &request, args, now)?;
            drop(journal);
            return read.ask(std::time::Instant::now() + crate::supervisor::CHOICE_READ_TIMEOUT);
        }
        journal.admit_attested(&principal, &input, &request, now)
    }

    pub(crate) fn admin(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        command: AdminCommand,
        now: i64,
    ) -> Result<u64, ErrorCode> {
        self.authorize_role(peer, credential, CredentialRole::Owner)?;
        if matches!(command, AdminCommand::SetRoleHolder { .. }) && !self.owner_trust {
            return Err(ErrorCode::GrantDenied);
        }
        if let AdminCommand::ReplacePolicy {
            configuration: ref new,
            ..
        } = command
        {
            new.validate_with_bridge_and_owner_trust(self.bridge.is_some(), self.owner_trust)?;
        }
        self.journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .admin(command, now)
    }

    pub(crate) fn approval(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        request: ControlRequest,
        now: i64,
    ) -> Result<ControlReply, ErrorCode> {
        self.authorize_role(peer, credential, CredentialRole::ApprovalChannel)?;
        self.journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .approval(request, now)
    }

    fn authorize_role(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        role: CredentialRole,
    ) -> Result<(), ErrorCode> {
        if peer.uid != self.uid {
            return Err(ErrorCode::PeerUid);
        }
        if !self.credentials.verify(credential, role) {
            return Err(ErrorCode::CredentialDenied);
        }
        Ok(())
    }

    pub(crate) fn role_action(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        call: crate::approval::ApprovalChannelRoleCall,
    ) -> Result<serde_json::Value, ErrorCode> {
        self.authorize_role(peer, credential, CredentialRole::ApprovalChannel)?;
        if !self.owner_trust {
            return Err(ErrorCode::GrantDenied);
        }
        let now = self.clock.now();
        if now <= 0 {
            return Err(ErrorCode::DeadlineExpired);
        }
        self.journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .role_action(call, now)
    }

    pub(crate) fn native_approval(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        call: crate::approval::ApprovalChannelDecisionCall,
    ) -> Result<ControlReply, ErrorCode> {
        self.authorize_role(peer, credential, CredentialRole::ApprovalChannel)?;
        let mut journal = self.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal.approval_at(call.request, Some(call.confirmation), call.carrier, &|| {
            let at = self.clock.now();
            if at <= 0 {
                Err(ErrorCode::DeadlineExpired)
            } else {
                Ok(at)
            }
        })
    }
    pub(crate) fn review_approval(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        query: crate::approval::ApprovalChannelReviewQuery,
    ) -> Result<Option<crate::approval::NativePending>, ErrorCode> {
        self.authorize_role(peer, credential, CredentialRole::ApprovalChannel)?;
        self.journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .review_approval(&query, &|| {
                let at = self.clock.now();
                if at <= 0 {
                    Err(ErrorCode::DeadlineExpired)
                } else {
                    Ok(at)
                }
            })
    }

    pub(crate) fn pending_approval(
        &self,
        peer: PeerWitness,
        credential: &[u8],
        query: crate::approval::ApprovalChannelPendingQuery,
    ) -> Result<Option<crate::approval::NativePending>, ErrorCode> {
        self.authorize_role(peer, credential, CredentialRole::ApprovalChannel)?;
        self.journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .pending_approval(&query, &|| {
                let at = self.clock.now();
                if at <= 0 {
                    Err(ErrorCode::DeadlineExpired)
                } else {
                    Ok(at)
                }
            })
    }
}

pub(crate) fn resolved_target(target: &Target, generation: u64) -> Target {
    match target {
        Target::Session { session_id } => Target::Execution {
            session_id: session_id.clone(),
            generation,
        },
        other => other.clone(),
    }
}

#[cfg(test)]
impl ControlService {
    pub(crate) fn compact_fixture_call<'a>(
        &'a self,
        stream: &std::os::unix::net::UnixStream,
        input: &[u8],
    ) -> Result<(auth::TrustedPrincipal, std::sync::MutexGuard<'a, Journal>), ErrorCode> {
        use sha2::{Digest, Sha256};
        let binding = CallBinding {
            peer: crate::unix::peer(stream)?,
            call_nonce: self.call_nonce()?,
            input_digest: hex::encode(Sha256::digest(input)),
        };
        let principal = auth::principal(self.attestor.as_ref(), &binding, self.uid)?;
        Ok((
            principal,
            self.lock_journal_with_backoff(
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            )?,
        ))
    }
}
