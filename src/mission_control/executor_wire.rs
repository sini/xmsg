use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::approval_action::{review_detail::ReviewDetail, ActionSummary};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::protocol::Delivery;

const MAX_EXECUTOR_SESSIONS: usize = 64;
const MAX_STRING_BYTES: usize = 4096;
const MAX_REPLY_BYTES: usize = 262_144;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);

fn default_executor_poll_ms() -> u64 {
    5000
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorConfig {
    pub lifecycle_socket: PathBuf,
    pub node: String,
    #[serde(default)]
    pub observe: bool,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default = "default_executor_poll_ms")]
    pub poll_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_credential_file: Option<PathBuf>,
}

pub(crate) const LIVE_PAGE_ROWS: u16 = 32;
pub(crate) const LIVE_PAGE_TEXT_BYTES: u32 = 16 * 1024;

/// An executor on another node, reached over the federation channel
/// (`POST /fed/v2/executor/call` on that node).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteExecutorConfig {
    pub node: String,
    #[serde(default)]
    pub observe: bool,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub live_view: bool,
    #[serde(default)]
    pub pane: bool,
    #[serde(default = "default_executor_poll_ms")]
    pub poll_ms: u64,
    /// The Mission Control identity the node sees for this collector's polls: the node's
    /// executor grants name `remote:<collector peer>/<iss>#<sub>`.
    pub actor: RemoteActorConfig,
    /// Exact verified OIDC identities eligible for scoped browser Decide on this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approve_identities: Vec<RemoteActorConfig>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TransportPhase {
    Connecting,
    Sent,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteActorConfig {
    pub iss: String,
    pub sub: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DecideActorClass {
    Owner,
    ScopedHuman,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecideActor {
    pub identity: RemoteActorConfig,
    pub class: DecideActorClass,
}

impl DecideActor {
    pub fn wire(&self) -> serde_json::Value {
        serde_json::json!({
            "iss": self.identity.iss,
            "sub": self.identity.sub,
            "class": self.class,
            "grant": "approve",
        })
    }
}

impl RemoteExecutorConfig {
    pub fn validate(&self, direct_source: bool) -> Result<(), String> {
        self.validate_source(direct_source, false)
    }

    pub fn validate_source(&self, direct_source: bool, relay_source: bool) -> Result<(), String> {
        let node = &self.node;
        if node.trim().is_empty() {
            return Err("mission_control.remote_executors[].node must be non-empty".into());
        }
        if relay_source {
            if !self.observe || !self.commands.is_empty() || self.live_view || self.pane {
                return Err(format!(
                    "mission_control.remote_executors node '{node}': relay source allows only observe = true with commands = [], live_view = false, pane = false"
                ));
            }
        } else if !direct_source {
            return Err(format!(
                "mission_control.remote_executors node '{node}' must name a direct source"
            ));
        }
        if self.poll_ms < 1000 {
            return Err(format!(
                "mission_control.remote_executors node '{node}': poll_ms must be at least 1000"
            ));
        }
        if self.pane && !self.observe {
            return Err(format!(
                "mission_control.remote_executors node '{node}': pane requires observe"
            ));
        }
        if self.commands.iter().any(|verb| {
            !matches!(
                verb.as_str(),
                "dispatch" | "stop" | "decide" | "interrupt" | "replace"
            )
        }) || (!self.observe && !self.commands.is_empty())
        {
            return Err(format!("mission_control.remote_executors node '{node}': commands require observe and support only dispatch, stop, decide, interrupt or replace"));
        }
        let bounded = |v: &str| !v.is_empty() && v.len() <= 512 && !v.chars().any(char::is_control);
        if !bounded(&self.actor.iss) || !bounded(&self.actor.sub) || self.actor.iss.contains('#') {
            return Err(format!(
                "mission_control.remote_executors node '{node}': actor.iss and actor.sub must be bounded text, iss without '#'"
            ));
        }
        if !self.approve_identities.is_empty()
            && (!self.commands.iter().any(|verb| verb == "decide")
                || self.approve_identities.len() > 32
                || self
                    .approve_identities
                    .iter()
                    .enumerate()
                    .any(|(index, identity)| {
                        !bounded(&identity.iss)
                            || !bounded(&identity.sub)
                            || identity.iss.contains('#')
                            || identity.iss == "*"
                            || identity.sub == "*"
                            || identity.iss == super::authority::REVIEWER_ISSUER
                            || self.approve_identities[..index].contains(identity)
                    }))
        {
            return Err(format!(
                "mission_control.remote_executors node '{node}': approve_identities requires decide and at most 32 distinct exact OIDC identities"
            ));
        }
        Ok(())
    }

    /// The route body for one call, as this collector's configured actor.
    pub(crate) fn call_body(&self, request: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "actor": {"iss": self.actor.iss, "sub": self.actor.sub,
                "class": "collector", "grant": "executor_observe"},
            "call": {"request": request},
        })
    }
}

/// Maps the node's route answer onto the local transport's outcomes, so one view logic serves
/// both: `forwarded:false` before the write, the executor's reply or `effect_unknown` after it.
pub(crate) fn remote_reply(
    answer: Result<Vec<u8>, ()>,
) -> Result<WireReply<ControlReply>, ExchangeError> {
    let bytes = answer.map_err(|()| ExchangeError::Unreachable)?;
    let answer: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| ExchangeError::Ambiguous)?;
    match (answer["forwarded"].as_bool(), answer["code"].as_str()) {
        (Some(false), Some("not_found_or_denied")) => Ok(WireReply::Error {
            code: "not_found_or_denied".into(),
        }),
        (Some(false), Some("executor_unreachable")) => Err(ExchangeError::Unreachable),
        (Some(true), None) if answer.get("reply").is_some() => {
            serde_json::from_value(answer["reply"].clone()).map_err(|_| ExchangeError::Ambiguous)
        }
        _ => Err(ExchangeError::Ambiguous),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ApprovalChannelConfig {
    pub node: String,
    pub approval_socket: PathBuf,
    pub approval_credential_file: PathBuf,
}

impl ExecutorConfig {
    pub(crate) fn approval_channel(&self) -> Option<ApprovalChannelConfig> {
        if !self.observe || !self.commands.iter().any(|v| v == "decide") {
            return None;
        }
        Some(ApprovalChannelConfig {
            node: self.node.clone(),
            approval_socket: self.approval_socket.clone()?,
            approval_credential_file: self.approval_credential_file.clone()?,
        })
    }

    pub fn validate(&self, local_node: Option<&str>) -> Result<(), String> {
        if !self.lifecycle_socket.is_absolute() {
            return Err(format!(
                "mission_control.executor.lifecycle_socket must be absolute: {}",
                self.lifecycle_socket.display()
            ));
        }
        if self.node.trim().is_empty() {
            return Err("mission_control.executor.node must be non-empty".to_owned());
        }
        if let Some(local) = local_node {
            if self.node != local {
                return Err(format!(
                    "mission_control.executor.node '{}' does not match local node '{}'",
                    self.node, local
                ));
            }
        }
        if self.poll_ms == 0 {
            return Err("mission_control.executor.poll_ms must be > 0".to_owned());
        }
        let mut seen = std::collections::BTreeSet::new();
        for verb in &self.commands {
            if !matches!(
                verb.as_str(),
                "dispatch" | "stop" | "interrupt" | "replace" | "choose" | "decide"
            ) {
                return Err(format!(
                    "mission_control.executor.commands contains unsupported verb '{verb}'"
                ));
            }
            if !seen.insert(verb.as_str()) {
                return Err(format!(
                    "mission_control.executor.commands contains duplicate verb '{verb}'"
                ));
            }
        }
        if !self.commands.is_empty() && !self.observe {
            return Err(
                "mission_control.executor.commands requires mission_control.executor.observe = true"
                    .to_owned(),
            );
        }
        match (&self.approval_socket, &self.approval_credential_file) {
            (Some(socket), Some(cred)) => {
                if !socket.is_absolute() {
                    return Err(format!(
                        "mission_control.executor.approval_socket must be absolute: {}",
                        socket.display()
                    ));
                }
                if !cred.is_absolute() {
                    return Err(format!(
                        "mission_control.executor.approval_credential_file must be absolute: {}",
                        cred.display()
                    ));
                }
            }
            (None, None) => {
                if seen.contains("decide") {
                    return Err(
                        "mission_control.executor.commands 'decide' requires approval_socket and approval_credential_file"
                            .to_owned(),
                    );
                }
            }
            _ => {
                return Err(
                    "mission_control.executor.approval_socket and approval_credential_file must be configured together"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }
}

fn allow_tool_label(label: &str) -> &'static str {
    match label {
        "read" => "read",
        "edit" => "edit",
        "delete" => "delete",
        "move" => "move",
        "search" => "search",
        "execute" => "execute",
        "think" => "think",
        "fetch" => "fetch",
        "switch_mode" => "switch_mode",
        "other" => "other",
        _ => "permission",
    }
}

fn bound_str(value: &str) -> String {
    if value.len() <= MAX_STRING_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_STRING_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExecutorAvailability {
    Ok,
    Unreachable,
    Refused { code: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingApprovalSummary {
    pub tool_label: String,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
    /// Re-validated on read; projected only to those who may decide the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionSummary>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LastDecisionDecider {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LastDecisionSummary {
    pub approval_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decider: Option<LastDecisionDecider>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorAttention {
    pub state: AttentionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall: Option<Stall>,
    pub stop_reason: Option<String>,
    pub not_supported: Vec<AttentionSignal>,
    pub refused_permissions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_decision: Option<LastDecisionSummary>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExecutorBackend {
    Headless,
    Tmux,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorSessionRow {
    pub session_id: String,
    pub generation: u64,
    pub team_id: String,
    pub harness: String,
    pub repo_identity: String,
    pub base_revision: String,
    pub state: SessionState,
    pub attention: ExecutorAttention,
    pub ready: bool,
    pub address: Option<String>,
    pub observed_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<ExecutorBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_fallback: Option<CloseFallback>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_launch_failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_failure: Option<ExecutorStartupFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupt: Option<InterruptStatus>,
    /// The executor's readiness for new work; never derived from `ready` or `state`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ready_for_work: bool,
    /// The newest pending typed choice; projected per record before it leaves Mission Control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_choice: Option<PendingChoice>,
    /// The newest settled typed choice and its state; projected per record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_choice: Option<LastChoice>,
    /// The executor's harness address resolution, kept in this process to build `binding`.
    #[serde(skip)]
    pub harness_address: Option<HarnessAddressMirror>,
    /// The conversation this row is attested to, while that is exactly the node's current
    /// activity (`send::executor_binding`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<ExecutorBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_occupancy: Option<crate::client::session_controls::ContextOccupancy>,
}

/// An executor row's attested conversation: the endpoint id, the daemon's `state_epoch` and the
/// activity incarnation, as `send::resolve` matched them against the node's current record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorBinding {
    pub endpoint: String,
    pub state_epoch: String,
    pub incarnation: u64,
}

/// A pending typed choice as a browser row shows it: its id, expiry and question count. The
/// binding (turn, request digest, policy revision, option digests) stays in this process and is
/// never serialized, so no browser frame or relay carries it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingChoice {
    pub choice_id: String,
    /// Executor seconds.
    pub expires_at: i64,
    /// How many questions the choice asks.
    pub selects: usize,
    #[serde(skip)]
    pub binding: Option<ChoiceBinding>,
}

/// What `bind_executor` checks a `choose` against and freezes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChoiceBinding {
    pub turn_id: String,
    pub request_digest: String,
    pub policy_revision: String,
    pub selects: Vec<SelectShape>,
}

/// One select's shape and salted option digests, mirrored from the executor's status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectShape {
    pub name: String,
    pub multi: bool,
    pub required: bool,
    pub options: Vec<String>,
}

/// The executor's pending-choice summary, mirrored strictly.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingChoiceSummary {
    pub choice_id: String,
    pub turn_id: String,
    pub expires_at: i64,
    pub request_digest: String,
    pub policy_revision: String,
    pub selects: Vec<SelectShape>,
}

/// The newest settled choice of a generation, mirrored from the executor's status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LastChoice {
    pub choice_id: String,
    pub state: String,
}

/// The executor's interrupt record for a generation's last interrupt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InterruptStatus {
    pub turn_id: String,
    pub state: InterruptState,
}

/// Closed like `SessionState`: an executor adds a value only after its readers know it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InterruptState {
    Requested,
    ProtocolCancelled,
    TurnFinished,
    StopUnqualified,
    PromptFailed,
    TransportLost,
    Replaced,
    #[serde(other)]
    Unknown,
}

impl InterruptState {
    /// Closed allowlist of open-interrupt states that may trigger a `replace{interrupted}` restart.
    pub(crate) fn is_restartable(self) -> bool {
        match self {
            Self::Requested
            | Self::ProtocolCancelled
            | Self::StopUnqualified
            | Self::PromptFailed
            | Self::TransportLost => true,
            Self::TurnFinished | Self::Replaced | Self::Unknown => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorView {
    pub node: String,
    pub(super) delivery: Delivery,
    pub observed_at: i64,
    pub available: ExecutorAvailability,
    pub truncated: bool,
    pub sessions: Vec<ExecutorSessionRow>,
    pub templates: Vec<TemplateSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) allow_unsafe_launch: bool,
}

impl ExecutorView {
    pub(super) fn attach_node(&self) -> Option<&str> {
        self.sessions
            .iter()
            .any(|row| row.attach_command.is_some())
            .then_some(self.node.as_str())
    }

    pub(crate) fn initial(node: String, observed_at: i64) -> Self {
        Self {
            node,
            delivery: Delivery::Delayed,
            observed_at,
            available: ExecutorAvailability::Unreachable,
            truncated: false,
            sessions: Vec::new(),
            templates: Vec::new(),
            commands: Vec::new(),
            allow_unsafe_launch: false,
        }
    }
}

// Strict mirror of executor-lifecycle/v1 wire types.

#[derive(Serialize)]
struct LifecycleListCall<'a> {
    request: ListRequest<'a>,
}

#[derive(Serialize)]
struct ListRequest<'a> {
    version: u16,
    request_id: &'a str,
    target: Option<()>,
    verb: &'static str,
    args: ListArgs,
    deadline: Option<i64>,
}

#[derive(Serialize)]
struct ListArgs {
    max_sessions: u16,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WireReply<T> {
    Ok { result: T },
    Error { code: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct ControlReply {
    pub request_id: String,
    pub replayed: bool,
    pub historical: bool,
    pub receipt: OperationReceipt,
    pub dispatch: Option<AdmittedDispatch>,
    #[serde(default)]
    pub lead_address: Option<String>,
    pub decision: Option<serde_json::Value>,
    #[serde(default)]
    pub pre_launch_failure: Option<PreLaunchFailure>,
    #[serde(default)]
    pub status: Option<StatusReport>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub reconnect: Option<serde_json::Value>,
    #[serde(default)]
    pub turn_budget_refusal: Option<serde_json::Value>,
    #[serde(default)]
    pub list: Option<ListReport>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmittedDispatch {
    session_id: String,
    #[serde(rename = "resolved")]
    _resolved: ResolvedDispatch,
    #[serde(default, rename = "delegated_verbs")]
    _delegated_verbs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    dead_code,
    reason = "strict mirror of the executor's dispatch envelope"
)]
struct ResolvedDispatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program_mode: Option<String>,
    harness: String,
    model: Model,
    environment: serde_json::Value,
    profile: serde_json::Value,
    qualification: serde_json::Value,
    workspace: serde_json::Value,
    required_capabilities: Vec<String>,
    budget: serde_json::Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationReceipt {
    request_id: String,
    target: Option<LifecycleTarget>,
    authorization: Authorization,
    admission: Admission,
    submission: Submission,
    observed_effect: ObservedEffect,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum LifecycleTarget {
    Team {
        team_id: String,
    },
    Session {
        session_id: String,
    },
    Execution {
        session_id: String,
        generation: u64,
    },
    Turn {
        session_id: String,
        generation: u64,
        turn_id: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Authorization {
    Unassessed,
    Allowed { policy_revision: String },
    Denied { code: String },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Admission {
    NotAdmitted,
    Durable {
        admission_id: String,
        generation: u64,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Submission {
    NotWritten,
    NotAttempted,
    Submitted,
    Unknown,
    NotSupported,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ObservedEffect {
    NotObserved,
    Injected { turn_id: String },
    Interrupted { turn_id: String },
    Ended,
    Unknown { reason: String },
    NotSupported { reason: String },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) enum PreLaunchFailure {
    Failed {
        admission_id: i64,
        code: String,
        submission: String,
        #[serde(default)]
        detail: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListReport {
    pub observed_at: i64,
    pub truncated: bool,
    pub sessions: Vec<SessionSummary>,
    pub templates: Vec<TemplateSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionSummary {
    pub team_id: String,
    pub harness: String,
    pub repo_identity: String,
    pub base_revision: String,
    #[serde(default)]
    pub backend: Option<ExecutorBackend>,
    pub status: StatusReport,
    #[serde(default)]
    pub pre_launch_failure: Option<PreLaunchFailure>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TemplateSummary {
    pub team_id: String,
    pub harness: String,
    pub model: Model,
    pub repo_identity: String,
    pub base_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<ExecutorBackend>,
    pub profile_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

impl TemplateSummary {
    pub(super) fn is_unsafe(&self) -> bool {
        self.profile_mode != "safe"
    }

    pub(super) fn command_identity_present(&self) -> bool {
        self.template_identity.as_ref().is_some_and(|identity| {
            identity.len() == 64
                && identity
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) && self
            .policy_revision
            .as_ref()
            .is_some_and(|revision| revision.parse::<u64>().is_ok())
            && self.profile_id.as_ref().is_some_and(|id| !id.is_empty())
    }

    fn bounded(&self) -> bool {
        [
            &self.team_id,
            &self.harness,
            &self.model.provider,
            &self.model.name,
            &self.repo_identity,
            &self.base_revision,
            &self.profile_mode,
        ]
        .into_iter()
        .chain(self.template_identity.iter())
        .chain(self.policy_revision.iter())
        .chain(self.profile_id.iter())
        .all(|value| value.len() <= MAX_STRING_BYTES)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Model {
    pub provider: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct StatusReport {
    #[serde(default)]
    pub context: Option<crate::client::session_controls::ContextProgress>,
    pub session_id: String,
    pub generation: u64,
    #[serde(default)]
    pub trust_profile: Option<TrustProfile>,
    pub turn_id: Option<String>,
    pub state: SessionState,
    pub observed_at: i64,
    pub source: String,
    pub attention: Attention,
    pub ready: bool,
    pub address: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub close_fallback: Option<CloseFallback>,
    #[serde(default)]
    pub replacement: Option<serde_json::Value>,
    #[serde(default)]
    pub startup_failure: Option<ExecutorStartupFailure>,
    /// Accepted so a refused registration cannot make the node unreadable; not in the viewer row.
    #[serde(default)]
    pub registration: Option<serde_json::Value>,
    /// Informational events the runtime dropped under journal contention; not shown in the row.
    #[serde(default)]
    pub observe_drops: Option<u64>,
    /// Why the runtime ended itself on a limit (`resource_limit`); not shown in the row.
    #[serde(default)]
    pub exit_cause: Option<String>,
    #[serde(default)]
    pub attach: Option<TerminalAttach>,
    /// The executor's interrupt record, copied to the row.
    #[serde(default)]
    pub interrupt: Option<InterruptStatus>,
    /// Readiness for new work, distinct from bus `ready`; absent reads as not ready.
    #[serde(default)]
    pub ready_for_work: bool,
    #[serde(default)]
    pub last_choice: Option<LastChoice>,
    /// The harness address resolution; never shown, only bound against the node (`binding`).
    #[serde(default)]
    pub harness_address: Option<HarnessAddressMirror>,
}

/// Every field the executor's `HarnessAddressReport` can emit, the attested incarnation included.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct HarnessAddressMirror {
    pub state: HarnessAddressState,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub state_epoch: Option<String>,
    #[serde(default)]
    pub incarnation: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HarnessAddressState {
    Pending,
    Resolved,
    Refused,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustProfile {
    Safe,
    Unsafe,
}

#[derive(Debug, Deserialize)]
pub(crate) struct TerminalAttach {
    kind: ExecutorBackend,
    command: String,
}

impl TerminalAttach {
    fn tmux_command(self) -> Option<String> {
        (self.kind == ExecutorBackend::Tmux
            && self.command.starts_with("tmux -S ")
            && self.command.len() <= MAX_STRING_BYTES
            && !self.command.chars().any(char::is_control))
        .then_some(self.command)
    }
}

/// Bounded startup diagnostics. Runtime logs stay local to the executor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ExecutorStartupFailure {
    code: StartupFailureCode,
    phase: Option<StartupPhase>,
    exit_status: Option<i32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StartupFailureCode {
    StartupTimeout,
    AdapterExited,
    RuntimeExited,
    BootstrapProtocolError,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StartupPhase {
    Checking,
    Initialize,
    SessionNew,
    Configure,
    TerminalComposer,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SessionState {
    Starting,
    Working,
    #[serde(alias = "needs_human")]
    AwaitingApproval,
    Background,
    Unknown,
    Stopped,
    Closed,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CloseFallback {
    Stop,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct Attention {
    pub state: AttentionState,
    #[serde(default)]
    pub stall: Option<Stall>,
    pub stop_reason: Option<String>,
    pub not_supported: Vec<AttentionSignal>,
    pub refused_permissions: u64,
    pub last_refused_permission: Option<serde_json::Value>,
    #[serde(default)]
    pub last_decision: Option<serde_json::Value>,
    #[serde(default)]
    pub pending_approval: Option<PendingApprovalSummary>,
    #[serde(default)]
    pub pending_choice: Option<PendingChoiceSummary>,
    #[serde(default)]
    pub blocked: Option<AttentionBlock>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AttentionBlock {
    pub reason: BlockReason,
    pub screen: OnboardingScreen,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BlockReason {
    OwnerOnboardingRequired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OnboardingScreen {
    Theme,
    Terms,
    Login,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stall {
    pub reason: StallReason,
    pub last_activity: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notice_registration_refused: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notice_exhausted: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StallReason {
    ProviderRefusal,
    AwaitingApproval,
    ProcessExit,
    IdleUnfinished,
    AwaitingChoice,
    /// A reason added after this build; it renders as "needs attention" instead of refusing the list.
    #[serde(other)]
    Unrecognized,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttentionState {
    Working,
    AwaitingApproval,
    TurnEnded,
    ContextExhausted,
    Ended,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttentionSignal {
    AwaitingAnswer,
    ScheduledWake,
}

pub(crate) struct ExecutorPoller {
    node: String,
    socket: PathBuf,
    seq: u64,
    last_sessions: Vec<ExecutorSessionRow>,
    last_templates: Vec<TemplateSummary>,
    last_truncated: bool,
    last_observed_at: i64,
    consecutive_busy: u8,
}

impl ExecutorPoller {
    pub(crate) fn new(node: String, socket: PathBuf) -> Self {
        Self {
            node,
            socket,
            seq: 0,
            last_sessions: Vec::new(),
            last_templates: Vec::new(),
            last_truncated: false,
            last_observed_at: 0,
            consecutive_busy: 0,
        }
    }

    pub(crate) fn poll_once(&mut self, now_ms: i64) -> ExecutorView {
        let req_id = self.next_request_id();
        let reply = self.exchange_list(&req_id);
        self.view(&req_id, reply, now_ms)
    }

    pub(crate) fn next_request_id(&mut self) -> String {
        self.seq = self.seq.saturating_add(1);
        format!("mc-poll-{}", self.seq)
    }

    /// The `list` request a poll sends, for a transport other than this poller's socket.
    pub(crate) fn list_request(request_id: &str) -> serde_json::Value {
        serde_json::to_value(list_call(request_id).request).unwrap_or_default()
    }

    pub(crate) fn remote_busy(&mut self, now_ms: i64) -> Option<ExecutorView> {
        self.consecutive_busy = self.consecutive_busy.saturating_add(1);
        (self.consecutive_busy == 5)
            .then(|| self.unavailable(ExecutorAvailability::Unreachable, now_ms))
    }

    pub(crate) fn view(
        &mut self,
        req_id: &str,
        reply: Result<WireReply<ControlReply>, ExchangeError>,
        now_ms: i64,
    ) -> ExecutorView {
        self.consecutive_busy = 0;
        match reply {
            Ok(WireReply::Ok { result }) => {
                if result.request_id != req_id
                    || result.receipt.request_id != req_id
                    || result.receipt.target.is_some()
                    || !matches!(result.receipt.admission, Admission::NotAdmitted)
                    || !matches!(result.receipt.submission, Submission::NotAttempted)
                    || !matches!(result.receipt.observed_effect, ObservedEffect::NotObserved)
                {
                    return self.refused("unattested", now_ms);
                }
                match result.receipt.authorization {
                    Authorization::Allowed {
                        ref policy_revision,
                    } if !policy_revision.is_empty() => {}
                    Authorization::Denied { ref code } => return self.refused(code, now_ms),
                    _ => return self.refused("unattested", now_ms),
                }
                if let Some(list) = result.list {
                    let mut truncated = list.truncated;
                    let mut sessions =
                        Vec::with_capacity(list.sessions.len().min(MAX_EXECUTOR_SESSIONS));
                    for item in list.sessions {
                        if sessions.len() >= MAX_EXECUTOR_SESSIONS {
                            truncated = true;
                            break;
                        }
                        let pre_launch_failure = item.pre_launch_failure.map(|f| match f {
                            PreLaunchFailure::Failed { code, .. } => bound_str(&code),
                        });
                        sessions.push(ExecutorSessionRow {
                            session_id: bound_str(&item.status.session_id),
                            generation: item.status.generation,
                            team_id: bound_str(&item.team_id),
                            harness: bound_str(&item.harness),
                            repo_identity: bound_str(&item.repo_identity),
                            base_revision: bound_str(&item.base_revision),
                            state: item.status.state,
                            attention: ExecutorAttention {
                                state: item.status.attention.state,
                                stall: item.status.attention.stall,
                                stop_reason: item
                                    .status
                                    .attention
                                    .stop_reason
                                    .map(|s| bound_str(&s)),
                                not_supported: item.status.attention.not_supported,
                                refused_permissions: item.status.attention.refused_permissions,
                                pending_approval: (item.status.attention.state
                                    == AttentionState::AwaitingApproval)
                                    .then_some(item.status.attention.pending_approval)
                                    .flatten()
                                    .map(|p| PendingApprovalSummary {
                                        tool_label: allow_tool_label(&p.tool_label).to_owned(),
                                        expires_at: p.expires_at,
                                        approval_ref: p.approval_ref.map(|s| bound_str(&s)),
                                        action: p.action.and_then(ActionSummary::revalidated),
                                    }),
                                last_decision: item.status.attention.last_decision.and_then(|v| {
                                    let approval_id = v.get("approval_id")?.as_str()?;
                                    let delivery = v
                                        .get("delivery")
                                        .and_then(|x| x.as_str())
                                        .filter(|d| {
                                            matches!(*d, "submitted" | "unknown" | "not_submitted")
                                        })
                                        .map(bound_str);
                                    let decider = v.get("decider").and_then(|d| {
                                        let kind = d.get("kind")?.as_str()?;
                                        Some(LastDecisionDecider {
                                            kind: bound_str(kind),
                                            role: d
                                                .get("role")
                                                .and_then(|x| x.as_str())
                                                .map(bound_str),
                                            session: d
                                                .get("session")
                                                .and_then(|x| x.as_str())
                                                .map(bound_str),
                                        })
                                    });
                                    Some(LastDecisionSummary {
                                        approval_id: bound_str(approval_id),
                                        delivery,
                                        decider,
                                    })
                                }),
                            },
                            ready: item.status.ready,
                            address: item.status.address.map(|s| bound_str(&s)),
                            observed_at: item.status.observed_at.saturating_mul(1000),
                            backend: item.backend,
                            attach_command: item
                                .status
                                .attach
                                .and_then(TerminalAttach::tmux_command),
                            exit_code: item.status.exit_code,
                            close_fallback: item.status.close_fallback,
                            pre_launch_failure,
                            startup_failure: item.status.startup_failure,
                            replacement: item.status.replacement,
                            turn_id: item.status.turn_id.map(|s| bound_str(&s)),
                            interrupt: item.status.interrupt.map(|i| InterruptStatus {
                                turn_id: bound_str(&i.turn_id),
                                state: i.state,
                            }),
                            ready_for_work: item.status.ready_for_work,
                            pending_choice: item.status.attention.pending_choice.map(|p| {
                                PendingChoice {
                                    choice_id: bound_str(&p.choice_id),
                                    expires_at: p.expires_at,
                                    selects: p.selects.len(),
                                    binding: Some(ChoiceBinding {
                                        turn_id: p.turn_id,
                                        request_digest: p.request_digest,
                                        policy_revision: p.policy_revision,
                                        selects: p.selects,
                                    }),
                                }
                            }),
                            last_choice: item.status.last_choice.map(|c| LastChoice {
                                choice_id: bound_str(&c.choice_id),
                                state: bound_str(&c.state),
                            }),
                            harness_address: item.status.harness_address,
                            binding: None,
                            context_occupancy: item.status.context.and_then(|c| c.occupancy),
                        });
                    }
                    let mut templates = Vec::new();
                    for template in list.templates {
                        if templates.len() >= MAX_EXECUTOR_SESSIONS {
                            truncated = true;
                            break;
                        }
                        if !template.bounded() {
                            truncated = true;
                            continue;
                        }
                        templates.push(template);
                    }
                    self.last_sessions = sessions;
                    self.last_templates = templates;
                    self.last_truncated = truncated;
                    self.last_observed_at = list.observed_at.saturating_mul(1000);
                    ExecutorView {
                        node: self.node.clone(),
                        delivery: Delivery::Delayed,
                        observed_at: self.last_observed_at,
                        available: ExecutorAvailability::Ok,
                        truncated: self.last_truncated,
                        sessions: self.last_sessions.clone(),
                        templates: self.last_templates.clone(),
                        commands: Vec::new(),
                        allow_unsafe_launch: false,
                    }
                } else {
                    self.unavailable(ExecutorAvailability::Unreachable, now_ms)
                }
            }
            Ok(WireReply::Error { code }) => self.refused(&code, now_ms),
            Err(_) => self.unavailable(ExecutorAvailability::Unreachable, now_ms),
        }
    }

    fn refused(&mut self, code: &str, now_ms: i64) -> ExecutorView {
        self.last_sessions.clear();
        self.last_templates.clear();
        self.last_truncated = false;
        self.unavailable(
            ExecutorAvailability::Refused {
                code: bound_str(code),
            },
            now_ms,
        )
    }

    fn unavailable(&self, available: ExecutorAvailability, now_ms: i64) -> ExecutorView {
        ExecutorView {
            node: self.node.clone(),
            delivery: Delivery::Delayed,
            observed_at: if self.last_observed_at > 0 {
                self.last_observed_at
            } else {
                now_ms
            },
            available,
            truncated: self.last_truncated,
            sessions: self.last_sessions.clone(),
            templates: self.last_templates.clone(),
            commands: Vec::new(),
            allow_unsafe_launch: false,
        }
    }

    fn exchange_list(&self, request_id: &str) -> Result<WireReply<ControlReply>, ExchangeError> {
        exchange(&self.socket, &encode(&list_call(request_id))?)
    }
}

fn list_call(request_id: &str) -> LifecycleListCall<'_> {
    LifecycleListCall {
        request: ListRequest {
            version: 1,
            request_id,
            target: None,
            verb: "list",
            args: ListArgs {
                max_sessions: MAX_EXECUTOR_SESSIONS as u16,
            },
            deadline: None,
        },
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct PendingOptionView {
    pub option_id: String,
    pub kind: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct NativePendingBindingIdentity {
    pub session_id: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct NativePendingBinding {
    pub identity: NativePendingBindingIdentity,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct NativePendingView {
    pub approval_id: String,
    pub binding: NativePendingBinding,
    pub turn_id: String,
    pub operation_digest: String,
    pub policy_revision: u64,
    pub expires_at: i64,
    pub options: Vec<PendingOptionView>,
    #[serde(default)]
    pub raw: serde_json::Value,
    #[serde(default)]
    pub review_detail: Option<ReviewDetail>,
}

impl NativePendingView {
    pub(crate) fn action(&self) -> Option<ActionSummary> {
        crate::approval_action::summarize(&self.raw)
    }

    pub(crate) fn tool_label(&self) -> &'static str {
        allow_tool_label(
            self.raw
                .get("toolCall")
                .and_then(|c| c.get("kind"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("permission"),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ApprovalChannelError {
    Unreachable,
    Refused(&'static str),
    EffectUnknown,
}

pub(crate) fn read_approval_proof(path: &std::path::Path) -> Result<Vec<u8>, ApprovalChannelError> {
    let raw = std::fs::read(path).map_err(|_| ApprovalChannelError::Unreachable)?;
    let trimmed = raw
        .strip_suffix(b"\n")
        .unwrap_or(&raw)
        .strip_suffix(b"\r")
        .unwrap_or(raw.strip_suffix(b"\n").unwrap_or(&raw));
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.contains(&b'\n') {
        return Err(ApprovalChannelError::Unreachable);
    }
    Ok(trimmed.to_vec())
}

fn map_executor_error_code(code: &str) -> &'static str {
    match code {
        "deadline_expired" => "expired",
        "already_consumed" => "already_decided",
        "pending_mismatch" | "stale_turn" | "stale_generation" => "stale_approval",
        "malformed_frame" => "malformed_frame",
        _ => "refused",
    }
}

fn exchange_approval<B: Serialize, R: serde::de::DeserializeOwned>(
    door: &ApprovalChannelConfig,
    body: &B,
    write: impl FnOnce(&mut UnixStream, &[u8]) -> Result<(), ApprovalChannelError>,
) -> Result<R, ApprovalChannelError> {
    let proof = read_approval_proof(&door.approval_credential_file)?;
    let uid = crate::agent::current_uid();
    crate::client::caller_attribution::private_socket(&door.approval_socket, uid)
        .map_err(|_| ApprovalChannelError::Unreachable)?;
    let mut stream = UnixStream::connect(&door.approval_socket)
        .map_err(|_| ApprovalChannelError::Unreachable)?;
    let timeout = Duration::from_secs(2);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| ApprovalChannelError::Unreachable)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| ApprovalChannelError::Unreachable)?;
    let encoded = serde_json::to_vec(body).map_err(|_| ApprovalChannelError::Refused("refused"))?;
    let mut frame = Vec::with_capacity(proof.len() + encoded.len() + 2);
    frame.extend_from_slice(&proof);
    frame.push(b'\n');
    frame.extend_from_slice(&encoded);
    frame.push(b'\n');
    write(&mut stream, &frame)?;

    let mut reader = std::io::BufReader::new(stream);
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = std::io::Read::read(&mut reader, &mut byte)
            .map_err(|_| ApprovalChannelError::EffectUnknown)?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        if line.len() >= MAX_REPLY_BYTES {
            return Err(ApprovalChannelError::EffectUnknown);
        }
        line.push(byte[0]);
    }
    if line.is_empty() {
        return Err(ApprovalChannelError::EffectUnknown);
    }
    #[derive(Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum ApprovalChannelWireReply<T> {
        Ok { result: T },
        Error { code: String },
    }
    match serde_json::from_slice::<ApprovalChannelWireReply<R>>(&line)
        .map_err(|_| ApprovalChannelError::EffectUnknown)?
    {
        ApprovalChannelWireReply::Ok { result } => Ok(result),
        ApprovalChannelWireReply::Error { code } => Err(ApprovalChannelError::Refused(
            map_executor_error_code(&code),
        )),
    }
}

pub(crate) fn approval_pending(
    door: &ApprovalChannelConfig,
    session_id: &str,
    generation: u64,
) -> Result<Option<NativePendingView>, ApprovalChannelError> {
    read_approval_pending(door, &approval_pending_call(session_id, generation))
}

pub(super) fn approval_pending_review(
    door: &ApprovalChannelConfig,
    session_id: &str,
    generation: u64,
    review_ref: &str,
) -> Result<Option<NativePendingView>, ApprovalChannelError> {
    let query = serde_json::json!({
        "operation": "pending", "session_id": session_id, "generation": generation,
        "review_ref": review_ref,
    });
    match read_approval_pending(door, &query) {
        Err(ApprovalChannelError::Refused("malformed_frame")) => {
            approval_pending(door, session_id, generation)
        }
        response => response,
    }
}

fn read_approval_pending(
    door: &ApprovalChannelConfig,
    query: &impl Serialize,
) -> Result<Option<NativePendingView>, ApprovalChannelError> {
    exchange_approval(door, query, |stream, frame| {
        stream
            .write_all(frame)
            .map_err(|_| ApprovalChannelError::Unreachable)?;
        stream
            .flush()
            .map_err(|_| ApprovalChannelError::EffectUnknown)
    })
}

pub(crate) fn approval_pending_call(session_id: &str, generation: u64) -> impl Serialize + '_ {
    #[derive(Serialize)]
    struct Query<'a> {
        operation: &'static str,
        session_id: &'a str,
        generation: u64,
    }
    Query {
        operation: "pending",
        session_id,
        generation,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ApprovalChannelDecisionCarrier {
    MissionControl {
        issuer: String,
        subject: String,
        actor: String,
    },
    Session {
        address: String,
        pid: u32,
        start_time: String,
    },
}

#[derive(Serialize)]
pub(crate) struct ApprovalChannelDecideParams<'a> {
    pub request_id: &'a str,
    pub session_id: &'a str,
    pub generation: u64,
    pub turn_id: &'a str,
    pub approval_id: &'a str,
    pub operation_digest: &'a str,
    pub policy_revision: &'a str,
    pub expires_at: i64,
    pub option_id: &'a str,
    pub decision: &'a str,
    pub confirmed_at: i64,
    pub carrier: Option<&'a ApprovalChannelDecisionCarrier>,
}

pub(crate) fn approval_decide(
    door: &ApprovalChannelConfig,
    params: &ApprovalChannelDecideParams<'_>,
    write: impl FnOnce(&mut UnixStream, &[u8]) -> Result<(), ApprovalChannelError>,
) -> Result<(), ApprovalChannelError> {
    let call = approval_decide_call(params)?;
    let reply: serde_json::Value = exchange_approval(door, &call, write)?;
    validate_approval_reply(&reply)
}

pub(crate) fn approval_decide_call(
    params: &ApprovalChannelDecideParams<'_>,
) -> Result<serde_json::Value, ApprovalChannelError> {
    let mut call = serde_json::json!({
        "request": {
            "version": 1,
            "request_id": params.request_id,
            "target": {
                "kind": "turn",
                "session_id": params.session_id,
                "generation": params.generation,
                "turn_id": params.turn_id,
            },
            "verb": "approve",
            "args": {
                "approval_id": params.approval_id,
                "operation_digest": params.operation_digest,
                "policy_revision": params.policy_revision,
                "expires_at": params.expires_at,
                "option_id": params.option_id,
                "decision": params.decision,
            }
        },
        "confirmation": {
            "approval_id": params.approval_id,
            "operation_digest": params.operation_digest,
            "confirmed_at": params.confirmed_at,
        }
    });
    if let Some(carrier) = params.carrier {
        call["carrier"] =
            serde_json::to_value(carrier).map_err(|_| ApprovalChannelError::Refused("refused"))?;
    }
    Ok(call)
}

fn validate_approval_reply(reply: &serde_json::Value) -> Result<(), ApprovalChannelError> {
    let auth_state = reply
        .get("receipt")
        .and_then(|r| r.get("authorization"))
        .and_then(|a| a.get("state"))
        .and_then(|s| s.as_str());
    match auth_state {
        Some("allowed") => Ok(()),
        Some("denied") => {
            let code = reply
                .get("receipt")
                .and_then(|r| r.get("authorization"))
                .and_then(|a| a.get("code"))
                .and_then(|s| s.as_str())
                .unwrap_or("refused");
            Err(ApprovalChannelError::Refused(map_executor_error_code(code)))
        }
        _ => Err(ApprovalChannelError::EffectUnknown),
    }
}

/// One option of a typed choice as the executor's `choice` read returns it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChoiceOption {
    pub value: String,
    pub title: String,
}

/// One select of a typed choice. Free-text properties are never in the executor's reply.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChoiceSelect {
    pub name: String,
    pub title: Option<String>,
    pub multi: bool,
    pub required: bool,
    pub options: Vec<ChoiceOption>,
}

/// The live form of a pending choice. Forwarded to the asking browser and never kept.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChoiceView {
    pub choice_id: String,
    pub expires_at: i64,
    pub message: String,
    pub selects: Vec<ChoiceSelect>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ChoiceRead {
    View(ChoiceView),
    /// The choice is no longer answerable: the executor's code says why.
    Closed(String),
    /// The form could not be read (no runtime, a timeout, a refusal); the choice may still be
    /// pending and is answered in the session.
    Unavailable,
}

const CHOICE_READ_TIMEOUT: Duration = Duration::from_secs(4);

/// Reads a pending choice's live form over the local lifecycle socket; writes nothing.
pub(crate) fn read_choice(
    socket: &Path,
    session_id: &str,
    generation: u64,
    turn_id: &str,
    choice_id: &str,
) -> ChoiceRead {
    let request_id = format!(
        "choice-{}",
        ulid::Ulid::new().to_string().to_ascii_lowercase()
    );
    let call = serde_json::json!({"request": {
        "version": 1, "request_id": request_id, "verb": "choice",
        "target": {"kind": "turn", "session_id": session_id, "generation": generation, "turn_id": turn_id},
        "args": {"choice_id": choice_id}, "deadline": null,
    }});
    let reply = encode(&call).and_then(|payload| {
        exchange_with_limit_hook::<ChoiceReply>(
            socket,
            &payload,
            MAX_REPLY_BYTES,
            CHOICE_READ_TIMEOUT,
            || {},
        )
    });
    choice_read_outcome(reply, &request_id, choice_id)
}

#[derive(Deserialize)]
pub(crate) struct ChoiceReply {
    request_id: String,
    #[serde(default)]
    choice: Option<ChoiceView>,
}

fn choice_read_outcome(
    reply: Result<WireReply<ChoiceReply>, ExchangeError>,
    request_id: &str,
    choice_id: &str,
) -> ChoiceRead {
    match reply {
        Ok(WireReply::Ok { result }) => match (result.request_id, result.choice) {
            (id, Some(view))
                if id == request_id
                    && view.choice_id == choice_id
                    && (1..=4).contains(&view.selects.len())
                    && view
                        .selects
                        .iter()
                        .all(|select| (1..=16).contains(&select.options.len())) =>
            {
                ChoiceRead::View(view)
            }
            _ => ChoiceRead::Unavailable,
        },
        Ok(WireReply::Error { code })
            if matches!(
                code.as_str(),
                "stale_turn"
                    | "stale_generation"
                    | "already_consumed"
                    | "choice_withdrawn"
                    | "deadline_expired"
            ) =>
        {
            ChoiceRead::Closed(code)
        }
        _ => ChoiceRead::Unavailable,
    }
}

#[derive(Clone)]
pub(super) struct LocalExecutorSubmitter {
    socket: PathBuf,
}

pub(super) enum ExecutorAction<'a> {
    Dispatch {
        template: &'a TemplateSummary,
        brief: &'a str,
        base_revision: Option<&'a str>,
    },
    Stop {
        session_id: &'a str,
        generation: u64,
        graceful: bool,
    },
    Interrupt {
        session_id: &'a str,
        generation: u64,
        turn_id: &'a str,
    },
    Replace {
        session_id: &'a str,
        generation: u64,
    },
    Choose {
        session_id: &'a str,
        generation: u64,
        turn_id: &'a str,
        choice: &'a super::command_wire::FrozenChoice,
        answers: &'a std::collections::BTreeMap<String, Vec<String>>,
    },
}

#[derive(Debug, PartialEq)]
pub(super) enum ExecutorOutcome {
    Admitted {
        receipt: serde_json::Value,
        session_id: Option<String>,
    },
    Refused {
        code: &'static str,
        executor_code: Option<String>,
    },
    EffectUnknown,
}

#[derive(Clone, Debug)]
pub(crate) enum ExchangeError {
    Unreachable,
    Unattested,
    MalformedRequest,
    Ambiguous,
    /// The pre-write recheck refused: connected, but no byte was written.
    Withdrawn,
    /// A federation node answered `forwarded:false` with this code: it refused before writing to
    /// its executor, so the code is the node's, never an executor verdict.
    NodeRefused(String),
}

#[derive(Serialize)]
struct LifecycleCommandCall<'a> {
    request: LifecycleCommandRequest<'a>,
}

#[derive(Serialize)]
struct LifecycleCommandRequest<'a> {
    version: u16,
    request_id: &'a str,
    target: Option<&'a LifecycleTarget>,
    #[serde(flatten)]
    action: LifecycleVerb<'a>,
    deadline: Option<i64>,
}

#[derive(Serialize)]
#[serde(tag = "verb", content = "args", rename_all = "snake_case")]
enum LifecycleVerb<'a> {
    Dispatch {
        brief: &'a str,
        requested: RequestedDispatch<'a>,
    },
    Stop {
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'static str>,
    },
    Interrupt {},
    Replace {
        reason: &'static str,
    },
    Choose {
        choice_id: &'a str,
        request_digest: &'a str,
        policy_revision: &'a str,
        expires_at: i64,
        answers: &'a std::collections::BTreeMap<String, Vec<String>>,
    },
    Lookup {
        request_id: &'a str,
    },
}

#[derive(Serialize)]
struct RequestedDispatch<'a> {
    harness: &'a str,
    model: &'a Model,
    base_revision: Option<&'a str>,
    template_identity: &'a str,
}

impl LocalExecutorSubmitter {
    pub(super) fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    pub(super) async fn submit(
        &self,
        request_id: &str,
        action: ExecutorAction<'_>,
    ) -> ExecutorOutcome {
        submit_executor_action(request_id, action, |call| self.exchange_call(call)).await
    }

    pub(super) async fn lookup(
        &self,
        request_id: &str,
        target: &LifecycleTarget,
        dispatch: bool,
    ) -> ExecutorOutcome {
        lookup_executor_action(request_id, target, dispatch, |call| {
            self.exchange_call(call)
        })
        .await
    }

    async fn exchange_call(
        &self,
        call: serde_json::Value,
    ) -> Result<WireReply<ControlReply>, ExchangeError> {
        let socket = self.socket.clone();
        let payload = encode(&call);
        tokio::task::spawn_blocking(move || payload.and_then(|payload| exchange(&socket, &payload)))
            .await
            .unwrap_or(Err(ExchangeError::Ambiguous))
    }
}

pub(super) async fn lookup_executor_action<F>(
    request_id: &str,
    target: &LifecycleTarget,
    dispatch: bool,
    mut exchange: impl FnMut(serde_json::Value) -> F,
) -> ExecutorOutcome
where
    F: std::future::Future<Output = Result<WireReply<ControlReply>, ExchangeError>>,
{
    let call = LifecycleCommandCall {
        request: LifecycleCommandRequest {
            version: 1,
            request_id,
            target: None,
            action: LifecycleVerb::Lookup { request_id },
            deadline: None,
        },
    };
    let Ok(value) = serde_json::to_value(&call) else {
        return refused("executor_refused", Some("malformed_frame".into()));
    };
    let reply = exchange(value).await;
    classify(reply, request_id, target, dispatch)
}

const PRECOMMIT_RETRY_ATTEMPTS: usize = 4;
const PRECOMMIT_BACKOFF_BASE: Duration = Duration::from_millis(50);
const PRECOMMIT_BACKOFF_CAP: Duration = Duration::from_millis(400);

pub(super) async fn submit_executor_action<F>(
    request_id: &str,
    action: ExecutorAction<'_>,
    mut exchange: impl FnMut(serde_json::Value) -> F,
) -> ExecutorOutcome
where
    F: std::future::Future<Output = Result<WireReply<ControlReply>, ExchangeError>>,
{
    let (target, action) = match action {
        ExecutorAction::Dispatch {
            template,
            brief,
            base_revision,
        } => {
            let Some(identity) = template
                .template_identity
                .as_deref()
                .filter(|_| template.command_identity_present())
            else {
                return refused("target_changed", None);
            };
            (
                LifecycleTarget::Team {
                    team_id: template.team_id.clone(),
                },
                LifecycleVerb::Dispatch {
                    brief,
                    requested: RequestedDispatch {
                        harness: &template.harness,
                        model: &template.model,
                        base_revision,
                        template_identity: identity,
                    },
                },
            )
        }
        ExecutorAction::Stop {
            session_id,
            generation,
            graceful,
        } => (
            LifecycleTarget::Execution {
                session_id: session_id.into(),
                generation,
            },
            LifecycleVerb::Stop {
                mode: graceful.then_some("graceful"),
            },
        ),
        ExecutorAction::Interrupt {
            session_id,
            generation,
            turn_id,
        } => (
            LifecycleTarget::Turn {
                session_id: session_id.into(),
                generation,
                turn_id: turn_id.into(),
            },
            LifecycleVerb::Interrupt {},
        ),
        ExecutorAction::Replace {
            session_id,
            generation,
        } => (
            LifecycleTarget::Execution {
                session_id: session_id.into(),
                generation,
            },
            LifecycleVerb::Replace {
                reason: "interrupted",
            },
        ),
        ExecutorAction::Choose {
            session_id,
            generation,
            turn_id,
            choice,
            answers,
        } => (
            LifecycleTarget::Turn {
                session_id: session_id.into(),
                generation,
                turn_id: turn_id.into(),
            },
            LifecycleVerb::Choose {
                choice_id: &choice.choice_id,
                request_digest: &choice.request_digest,
                policy_revision: &choice.policy_revision,
                expires_at: choice.expires_at,
                answers,
            },
        ),
    };
    let dispatch = matches!(action, LifecycleVerb::Dispatch { .. });
    let call = LifecycleCommandCall {
        request: LifecycleCommandRequest {
            version: 1,
            request_id,
            target: Some(&target),
            action,
            deadline: None,
        },
    };
    let Ok(value) = serde_json::to_value(&call) else {
        return refused("executor_refused", Some("malformed_frame".into()));
    };
    let mut reply = exchange(value.clone()).await;
    for attempt in 1..PRECOMMIT_RETRY_ATTEMPTS {
        let Ok(WireReply::Error { code }) = &reply else {
            break;
        };
        if !crate::backoff::is_precommit_contention_code(code) {
            break;
        }
        tokio::time::sleep(crate::backoff::jittered_backoff(
            PRECOMMIT_BACKOFF_BASE,
            PRECOMMIT_BACKOFF_CAP,
            attempt,
        ))
        .await;
        reply = exchange(value.clone()).await;
    }
    classify(reply, request_id, &target, dispatch)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RemoteEffectReply<T> {
    Refused(RemoteEffectRefusal),
    Forwarded(RemoteForwardedReply<T>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteEffectRefusal {
    forwarded: bool,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteForwardedReply<T> {
    forwarded: bool,
    reply: Box<WireReply<T>>,
}

pub(super) fn remote_effect_reply(
    wire: Result<Vec<u8>, ExchangeError>,
) -> Result<WireReply<ControlReply>, ExchangeError> {
    remote_executor_reply(wire)
}

fn remote_executor_reply<T: serde::de::DeserializeOwned>(
    wire: Result<Vec<u8>, ExchangeError>,
) -> Result<WireReply<T>, ExchangeError> {
    let bytes = wire?;
    let reply = serde_json::from_slice::<RemoteEffectReply<T>>(&bytes)
        .map_err(|_| ExchangeError::Ambiguous)?;
    match reply {
        // `forwarded:false` is always before the write (the node's contract), so it is definite.
        RemoteEffectReply::Refused(reply) if !reply.forwarded => match reply.code.as_str() {
            "executor_unreachable" => Err(ExchangeError::Unreachable),
            _ => Err(ExchangeError::NodeRefused(bound_str(&reply.code))),
        },
        RemoteEffectReply::Forwarded(reply) if reply.forwarded => Ok(*reply.reply),
        _ => Err(ExchangeError::Ambiguous),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoteApprovalReview {
    pub approval_id: String,
    pub session_id: String,
    pub generation: u64,
    pub turn_id: String,
    pub operation_digest: String,
    pub expires_at: i64,
    pub tool_label: String,
    pub allow_once_option_id: Option<String>,
    pub reject_once_option_id: Option<String>,
    /// Computed on the executor host from the live pending; re-validated by the reader.
    #[serde(default)]
    pub action: Option<ActionSummary>,
    #[serde(default)]
    pub review_detail: Option<ReviewDetail>,
}

pub(super) fn remote_approval_review_reply(
    wire: Result<Vec<u8>, ExchangeError>,
) -> Result<Option<RemoteApprovalReview>, ApprovalChannelError> {
    match remote_executor_reply(wire) {
        Ok(WireReply::Ok { result }) => Ok(result),
        Ok(WireReply::Error { code }) => Err(ApprovalChannelError::Refused(
            map_executor_error_code(&code),
        )),
        Err(ExchangeError::Withdrawn) => Err(ApprovalChannelError::Refused("denied")),
        Err(ExchangeError::NodeRefused(code)) if code == "approval_shape" => {
            Err(ApprovalChannelError::Refused("approval_shape"))
        }
        Err(ExchangeError::NodeRefused(_)) => Err(ApprovalChannelError::Refused("refused")),
        Err(_) => Err(ApprovalChannelError::Unreachable),
    }
}

pub(super) fn remote_approval_decision_reply(
    wire: Result<Vec<u8>, ExchangeError>,
    request_id: &str,
    approval: &super::command_wire::FrozenApproval,
) -> Result<(), ApprovalChannelError> {
    let target = LifecycleTarget::Turn {
        session_id: approval.session_id.clone(),
        generation: approval.generation,
        turn_id: approval.turn_id.clone(),
    };
    match remote_effect_reply(wire) {
        Ok(WireReply::Ok { result })
            if result.request_id == request_id
                && result.receipt.request_id == request_id
                && result.receipt.target.as_ref() == Some(&target)
                && matches!(result.receipt.authorization, Authorization::Allowed { .. })
                && matches!(result.receipt.admission, Admission::Durable { generation, .. } if generation == approval.generation)
                && result.decision.is_some() =>
        {
            Ok(())
        }
        Ok(WireReply::Error { code }) => Err(ApprovalChannelError::Refused(
            map_executor_error_code(&code),
        )),
        Err(ExchangeError::Withdrawn) => Err(ApprovalChannelError::Refused("denied")),
        Err(ExchangeError::Unreachable | ExchangeError::Unattested) => {
            Err(ApprovalChannelError::Unreachable)
        }
        Err(ExchangeError::MalformedRequest | ExchangeError::NodeRefused(_)) => {
            Err(ApprovalChannelError::Refused("refused"))
        }
        Ok(_) | Err(ExchangeError::Ambiguous) => Err(ApprovalChannelError::EffectUnknown),
    }
}

fn refused(code: &'static str, executor_code: Option<String>) -> ExecutorOutcome {
    ExecutorOutcome::Refused {
        code,
        executor_code,
    }
}

pub(super) fn is_attestation_refusal(code: &str) -> bool {
    matches!(
        code,
        "attestation_unavailable" | "attestation_binding" | "peer_uid" | "unattested"
    ) || code.starts_with("caller_")
}

fn executor_refusal(code: String, durable_denial: bool) -> ExecutorOutcome {
    match code.as_str() {
        "human_required" => refused("executor_refused", Some("approval_channel_required".into())),
        "stale_generation" | "stale_turn" => refused("target_changed", None),
        // The executor refuses these inside its admission transaction, before any commit (only
        // `metadata_error` can follow its `tx.commit()`), so even a bare reply means no effect.
        "choice_withdrawn" | "already_consumed" => refused("target_changed", Some(code)),
        "pending_mismatch" => refused("executor_refused", Some(code)),
        code if is_attestation_refusal(code) => refused("unattested", None),
        "grant_denied"
        | "not_found_or_denied"
        | "request_conflict"
        | "profile_denied"
        | "invalid_configuration"
        | "unknown_target"
        | "not_supported"
        | "resource_limit"
        | "malformed_frame"
        | "approval_channel_required"
        | "credential_denied" => refused("executor_refused", Some(code)),
        // Returned before the admission transaction: nothing was written; typed busy after retries.
        "deadline_expired" | "journal_busy" => refused("executor_busy", Some(code)),
        _ if durable_denial => refused("executor_refused", Some(bound_str(&code))),
        _ => ExecutorOutcome::EffectUnknown,
    }
}

fn classify(
    reply: Result<WireReply<ControlReply>, ExchangeError>,
    request_id: &str,
    target: &LifecycleTarget,
    dispatch: bool,
) -> ExecutorOutcome {
    match reply {
        Err(ExchangeError::Unreachable) => refused("executor_unreachable", None),
        Err(ExchangeError::Withdrawn) => refused("denied", None),
        Err(ExchangeError::Unattested) => refused("unattested", None),
        Err(ExchangeError::MalformedRequest) => {
            refused("executor_refused", Some("malformed_frame".into()))
        }
        Err(ExchangeError::Ambiguous) => ExecutorOutcome::EffectUnknown,
        Err(ExchangeError::NodeRefused(code)) => refused("executor_refused", Some(code)),
        Ok(WireReply::Error { code }) => executor_refusal(code, false),
        Ok(WireReply::Ok { result })
            if result.request_id == request_id
                && result.receipt.request_id == request_id
                && result.receipt.target.as_ref() == Some(target) =>
        {
            let receipt = result.receipt;
            match (&receipt.authorization, &receipt.admission) {
                (Authorization::Denied { code }, Admission::NotAdmitted)
                    if matches!(receipt.submission, Submission::NotAttempted)
                        && matches!(receipt.observed_effect, ObservedEffect::NotObserved) =>
                {
                    executor_refusal(code.clone(), true)
                }
                (
                    Authorization::Allowed { policy_revision },
                    Admission::Durable {
                        admission_id,
                        generation,
                    },
                ) if !policy_revision.is_empty()
                    && !admission_id.is_empty()
                    && *generation > 0
                    && !matches!(target, LifecycleTarget::Execution { generation: expected, .. }
                        | LifecycleTarget::Turn { generation: expected, .. } if expected != generation) =>
                {
                    if matches!(receipt.submission, Submission::NotWritten)
                        && !matches!(receipt.observed_effect, ObservedEffect::NotObserved)
                    {
                        return ExecutorOutcome::EffectUnknown;
                    }
                    let session_id = result.dispatch.map(|dispatch| dispatch.session_id);
                    if dispatch != session_id.is_some()
                        || session_id
                            .as_ref()
                            .is_some_and(|id| id.is_empty() || id.len() > MAX_STRING_BYTES)
                    {
                        return ExecutorOutcome::EffectUnknown;
                    }
                    match serde_json::to_value(receipt) {
                        Ok(receipt) => ExecutorOutcome::Admitted {
                            receipt,
                            session_id,
                        },
                        Err(_) => ExecutorOutcome::EffectUnknown,
                    }
                }
                _ => ExecutorOutcome::EffectUnknown,
            }
        }
        _ => ExecutorOutcome::EffectUnknown,
    }
}

fn encode(call: &impl Serialize) -> Result<Vec<u8>, ExchangeError> {
    let mut payload = serde_json::to_vec(call).map_err(|_| ExchangeError::MalformedRequest)?;
    if payload.len() >= MAX_REQUEST_BYTES {
        return Err(ExchangeError::MalformedRequest);
    }
    payload.push(b'\n');
    Ok(payload)
}

pub(super) fn exchange_bounded<T: serde::de::DeserializeOwned>(
    socket: &Path,
    call: &impl Serialize,
    max_reply: usize,
) -> Result<WireReply<T>, ExchangeError> {
    exchange_with_limit(socket, &encode(call)?, max_reply)
}

pub(super) fn exchange_bounded_timeout<T: serde::de::DeserializeOwned>(
    socket: &Path,
    call: &impl Serialize,
    max_reply: usize,
    timeout: Duration,
) -> Result<WireReply<T>, ExchangeError> {
    exchange_with_limit_hook(socket, &encode(call)?, max_reply, timeout, || {})
}

fn exchange(socket: &Path, payload: &[u8]) -> Result<WireReply<ControlReply>, ExchangeError> {
    exchange_with_limit(socket, payload, MAX_REPLY_BYTES)
}

fn exchange_with_limit<T: serde::de::DeserializeOwned>(
    socket: &Path,
    payload: &[u8],
    max_reply: usize,
) -> Result<WireReply<T>, ExchangeError> {
    exchange_with_limit_hook(socket, payload, max_reply, EXCHANGE_TIMEOUT, || {})
}

fn exchange_with_limit_hook<T: serde::de::DeserializeOwned>(
    socket: &Path,
    payload: &[u8],
    max_reply: usize,
    timeout: Duration,
    before_read: impl FnOnce(),
) -> Result<WireReply<T>, ExchangeError> {
    let line = exchange_line(socket, payload, max_reply, timeout, || true, before_read)?;
    serde_json::from_slice(&line).map_err(|_| ExchangeError::Ambiguous)
}

/// One newline-framed exchange on a private same-UID socket, returning the reply line's bytes.
/// `before_write` runs after connect and immediately before the first byte; `false` withdraws
/// with nothing written. Every error after the first byte is `Ambiguous`.
pub(crate) fn exchange_line(
    socket: &Path,
    payload: &[u8],
    max_reply: usize,
    timeout: Duration,
    before_write: impl FnOnce() -> bool,
    before_read: impl FnOnce(),
) -> Result<Vec<u8>, ExchangeError> {
    use crate::client::caller_attribution as wire;
    let uid = crate::agent::current_uid();
    let endpoint = match wire::private_socket(socket, uid) {
        Ok(identity) => identity,
        Err(_) if !socket.exists() => return Err(ExchangeError::Unreachable),
        Err(_) => return Err(ExchangeError::Unattested),
    };
    let deadline = Instant::now() + timeout;
    let mut stream = wire::connect(socket, deadline).map_err(|_| ExchangeError::Unreachable)?;
    let (peer_uid, _) = wire::socket_peer(stream.as_fd()).map_err(|_| ExchangeError::Unattested)?;
    if peer_uid != uid || wire::private_socket(socket, uid).ok() != Some(endpoint) {
        return Err(ExchangeError::Unattested);
    }
    // Keep nonblocking and enforce the total deadline with poll(2): Darwin returns EINVAL from
    // setsockopt(SO_RCVTIMEO) once the peer has closed, even with a full reply still buffered.
    stream
        .set_nonblocking(true)
        .map_err(|_| ExchangeError::Unreachable)?;
    if !before_write() {
        return Err(ExchangeError::Withdrawn);
    }

    let mut written = 0;
    while written < payload.len() {
        let error = if written == 0 {
            ExchangeError::Unreachable
        } else {
            ExchangeError::Ambiguous
        };
        crate::io_poll::poll_ready(stream.as_fd(), libc::POLLOUT, deadline)
            .map_err(|_| error.clone())?;
        match stream.write(&payload[written..]) {
            Ok(0) => return Err(error),
            Ok(count) => written += count,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Err(error),
        }
    }

    before_read();

    let mut line = Vec::new();
    let mut bytes = [0; 4096];
    loop {
        crate::io_poll::poll_ready(stream.as_fd(), libc::POLLIN, deadline)
            .map_err(|_| ExchangeError::Ambiguous)?;
        let count = match stream.read(&mut bytes) {
            Ok(0) => return Err(ExchangeError::Ambiguous),
            Ok(count) => count,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Err(ExchangeError::Ambiguous),
        };
        if let Some(end) = bytes[..count].iter().position(|byte| *byte == b'\n') {
            if line.len() + end > max_reply || end + 1 != count {
                return Err(ExchangeError::Ambiguous);
            }
            line.extend_from_slice(&bytes[..end]);
            return Ok(line);
        }
        if line.len() + count > max_reply {
            return Err(ExchangeError::Ambiguous);
        }
        line.extend_from_slice(&bytes[..count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_pane_requires_direct_observed_opt_in() {
        let mut config: RemoteExecutorConfig = serde_json::from_value(serde_json::json!({
            "node":"pane.fixture",
            "observe":true,
            "actor":{"iss":"https://issuer.fixture","sub":"poller"}
        }))
        .unwrap();
        assert!(!config.pane);
        assert!(config.validate(true).is_ok());
        config.pane = true;
        assert!(
            config.validate(true).is_ok(),
            "allow an observed direct pane source"
        );
        assert!(config.validate(false).is_err(), "no relayed pane source");
        config.observe = false;
        assert!(
            config.validate(true).is_err(),
            "pane needs an observed executor"
        );
    }

    #[test]
    fn remote_effect_requires_an_unambiguous_node_reply_to_claim_refusal() {
        let decode = |body: &str| remote_effect_reply(Ok(body.as_bytes().to_vec()));
        assert!(matches!(
            decode(r#"{"forwarded":false,"code":"executor_unreachable"}"#),
            Err(ExchangeError::Unreachable)
        ));
        for code in ["not_found_or_denied", "unrecognized"] {
            let body = format!(r#"{{"forwarded":false,"code":"{code}"}}"#);
            assert!(
                matches!(decode(&body), Err(ExchangeError::NodeRefused(ref c)) if c == code),
                "{body}"
            );
        }
        for body in [
            r#"{"forwarded":true,"outcome":"effect_unknown"}"#,
            r#"{"forwarded":false,"reply":{"status":"error","code":"grant_denied"}}"#,
            r#"{"forwarded":false,"code":"executor_unreachable","reply":null}"#,
            r#"{"forwarded":true,"forwarded":false,"code":"executor_unreachable"}"#,
        ] {
            assert!(
                matches!(decode(body), Err(ExchangeError::Ambiguous)),
                "{body}"
            );
        }
    }

    use std::io::{BufRead, BufReader};
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn g3_approval_decide_frame_contains_carrier_and_respects_write_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let door = ApprovalChannelConfig {
            node: "fixture.node".into(),
            approval_socket: root.join("approval.sock"),
            approval_credential_file: root.join("fixture-proof"),
        };
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&door.approval_credential_file, "fixture-proof\n").unwrap();
        let listener = UnixListener::bind(&door.approval_socket).unwrap();
        std::fs::set_permissions(
            &door.approval_socket,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let carrier = ApprovalChannelDecisionCarrier::MissionControl {
            issuer: "https://issuer.example.test".into(),
            subject: "subject".into(),
            actor: "principal".into(),
        };
        let mut params = ApprovalChannelDecideParams {
            request_id: "request",
            session_id: "session",
            generation: 1,
            turn_id: "turn",
            approval_id: "approval",
            operation_digest: "digest",
            policy_revision: "1",
            expires_at: 200,
            option_id: "once",
            decision: "allow_once",
            confirmed_at: 100,
            carrier: Some(&carrier),
        };

        for (allow_write, expect_carrier) in [(true, true), (true, false), (false, false)] {
            params.carrier = expect_carrier.then_some(&carrier);
            std::thread::scope(|scope| {
                let fixture = scope.spawn(|| {
                    let (mut stream, _) = listener.accept().unwrap();
                    // Darwin returns EINVAL from setsockopt once the refused peer has closed.
                    if allow_write {
                        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    } else {
                        crate::test_socket::set_read_timeout_or_closed(
                            &stream,
                            Duration::from_secs(2),
                        );
                    }
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut proof = String::new();
                    let count = reader.read_line(&mut proof).unwrap();
                    if !allow_write {
                        assert_eq!(count, 0, "refused callback must send no bytes");
                        return;
                    }
                    assert_eq!(proof, "fixture-proof\n");
                    let mut body = String::new();
                    reader.read_line(&mut body).unwrap();
                    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(body["request"]["request_id"], "request");
                    assert_eq!(body["confirmation"]["approval_id"], "approval");
                    if expect_carrier {
                        assert_eq!(body["carrier"], serde_json::json!({
                            "kind": "mission_control",
                            "issuer": "https://issuer.example.test",
                            "subject": "subject",
                            "actor": "principal"
                        }));
                    } else {
                        assert!(body.get("carrier").is_none());
                    }
                    writeln!(stream, r#"{{"status":"ok","result":{{"receipt":{{"authorization":{{"state":"allowed"}}}}}}}}"#).unwrap();
                });
                let result = approval_decide(&door, &params, |stream, frame| {
                    if !allow_write {
                        return Err(ApprovalChannelError::Refused("denied"));
                    }
                    stream.write_all(frame).unwrap();
                    Ok(())
                });
                if allow_write {
                    assert_eq!(result, Ok(()));
                } else {
                    assert_eq!(result, Err(ApprovalChannelError::Refused("denied")));
                }
                fixture.join().unwrap();
            });
        }
    }

    fn write_poll_reply(stream: &mut UnixStream, request: &str, mut reply: serde_json::Value) {
        let request: serde_json::Value = serde_json::from_str(request).unwrap();
        let id = request["request"]["request_id"].clone();
        reply["request_id"] = id.clone();
        reply["receipt"]["request_id"] = id;
        writeln!(
            stream,
            "{}",
            serde_json::json!({"status": "ok", "result": reply})
        )
        .unwrap();
    }

    #[test]
    fn lc4_executor_config_strict_validation() {
        let valid: ExecutorConfig = serde_json::from_str(
            r#"{
                "lifecycle_socket": "/run/user/1000/xmsg-executor/lifecycle.sock",
                "node": "cortex",
                "observe": true,
                "commands": ["dispatch", "stop"],
                "poll_ms": 5000
            }"#,
        )
        .unwrap();
        assert!(valid.validate(Some("cortex")).is_ok());

        for bad_verb in ["send", "approve"] {
            let mut cfg = valid.clone();
            cfg.commands = vec![bad_verb.to_owned()];
            let err = cfg.validate(Some("cortex")).unwrap_err();
            assert!(err.contains(bad_verb), "error must name {bad_verb}: {err}");
        }

        let mut no_observe = valid.clone();
        no_observe.observe = false;
        assert!(no_observe.validate(Some("cortex")).is_err());

        let mut rel_sock = valid.clone();
        rel_sock.lifecycle_socket = PathBuf::from("relative.sock");
        assert!(rel_sock.validate(Some("cortex")).is_err());

        let unknown: Result<ExecutorConfig, _> = serde_json::from_str(
            r#"{
                "lifecycle_socket": "/run/user/1000/xmsg-executor/lifecycle.sock",
                "node": "cortex",
                "observe": true,
                "extra_key": 1
            }"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn lc10_executor_owner_onboarding_attention_decodes_strictly() {
        let raw = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_owner_onboarding.json"
        );
        let reply: ControlReply = serde_json::from_str(raw)
            .expect("a session held at an onboarding screen made the whole list unreadable");
        assert_eq!(
            reply.list.unwrap().sessions[0].status.attention.blocked,
            Some(AttentionBlock {
                reason: BlockReason::OwnerOnboardingRequired,
                screen: OnboardingScreen::Terms,
            })
        );
        for (field, value) in [
            ("screen", serde_json::json!("privacy")),
            ("reason", serde_json::json!("onboarding")),
            ("text", serde_json::json!("Terms of Service & Data Use")),
        ] {
            let mut changed: serde_json::Value = serde_json::from_str(raw).unwrap();
            changed["list"]["sessions"][0]["status"]["attention"]["blocked"][field] = value;
            assert!(
                serde_json::from_value::<ControlReply>(changed).is_err(),
                "blocked.{field} was accepted"
            );
        }
    }

    #[test]
    fn stall_reasons_parse_and_a_later_reason_keeps_the_list() {
        let raw = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_owner_onboarding.json"
        );
        for (wire, reason) in [
            ("process_exit", StallReason::ProcessExit),
            ("idle_unfinished", StallReason::IdleUnfinished),
            ("awaiting_choice", StallReason::AwaitingChoice),
            (
                "waiting_on_a_reason_from_the_future",
                StallReason::Unrecognized,
            ),
        ] {
            let mut changed: serde_json::Value = serde_json::from_str(raw).unwrap();
            changed["list"]["sessions"][0]["status"]["attention"]["stall"] =
                serde_json::json!({"reason": wire, "last_activity": 1});
            let sessions = serde_json::from_value::<ControlReply>(changed)
                .unwrap_or_else(|error| panic!("stall reason {wire} refused the list: {error}"))
                .list
                .unwrap()
                .sessions;
            assert!(!sessions.is_empty());
            assert_eq!(
                sessions[0]
                    .status
                    .attention
                    .stall
                    .as_ref()
                    .map(|stall| stall.reason),
                Some(reason)
            );
        }
    }

    /// Reader x executor rollout for the executor's interrupt record and `ready_for_work`.
    fn executor_status_rollout_matrix(raw: &str) {
        let row = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut reply: serde_json::Value = serde_json::from_str(raw).unwrap();
            edit(&mut reply["list"]["sessions"][0]["status"]);
            serde_json::from_value::<ControlReply>(reply)
        };
        // (1) This reader, an executor that predates the fields.
        let old_executor = row(&|status| {
            assert!(status.get("ready_for_work").is_none() && status.get("interrupt").is_none());
        });
        assert!(
            old_executor.is_ok_and(|reply| !reply.list.unwrap().sessions[0].status.ready_for_work),
            "a status without the new fields was refused or read as ready for work"
        );
        // (2) This reader, a new idle executor ready for work, typed choices off.
        let idle = row(&|status| {
            status["state"] = serde_json::json!("background");
            status["ready"] = serde_json::json!(true);
            status["address"] = serde_json::json!("team_a@node");
            status["ready_for_work"] = serde_json::json!(true);
        });
        assert!(
            idle.is_ok_and(|reply| reply.list.unwrap().sessions[0].status.ready_for_work),
            "an idle new executor's ready_for_work made the list unreadable or was lost"
        );
        // (3) This reader, an interrupted row from a new executor.
        let interrupted = row(&|status| {
            status["state"] = serde_json::json!("unknown");
            status["interrupt"] =
                serde_json::json!({"turn_id":"turn-2","state":"protocol_cancelled"});
        });
        assert!(
            interrupted.is_ok(),
            "an executor's interrupt record made the list unreadable"
        );
        // (4) Expected negative: a strict reader refuses a status field it does not know, which
        // is what a reader older than these fields does with a new executor's ready_for_work.
        // Readers deploy before any executor that emits them.
        let unknown_to_reader = row(&|status| {
            status["ready_for_work_next"] = serde_json::json!(true);
        });
        assert!(
            unknown_to_reader.is_err(),
            "the strict status decoder accepted a field it does not know"
        );
        // (5) C0: every harness_address form the executor's serializer emits, the attested
        // form included, decodes; the field is accepted and not projected.
        let forms: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/harness_address_forms.json"
        ))
        .unwrap();
        assert_eq!(forms.len(), 3);
        for form in forms {
            let decoded = row(&|status| status["harness_address"] = form.clone());
            assert!(
                decoded.is_ok(),
                "harness_address {form} made the list unreadable: {:?}",
                decoded.err()
            );
        }
        let unknown_in_mirror = row(&|status| {
            status["harness_address"] = serde_json::json!({"state":"resolved","bound":true});
        });
        assert!(
            unknown_in_mirror.is_err(),
            "the harness_address mirror is not strict"
        );
    }

    /// C5: Mission Control re-applies the subject rule with no reference to kind, and a content
    /// failure drops the subject without refusing the list.
    #[test]
    fn c5_pending_action_is_revalidated_and_never_refuses_the_list() {
        let raw = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_owner_onboarding.json"
        );
        let project = |action: serde_json::Value| {
            let mut reply: serde_json::Value = serde_json::from_str(raw).unwrap();
            let status = &mut reply["list"]["sessions"][0]["status"];
            status["attention"]["state"] = serde_json::json!("awaiting_approval");
            status["attention"]["pending_approval"] = serde_json::json!({
                "tool_label":"execute","expires_at":4_000_000_000_i64,"approval_ref":"appr-1",
                "action": action,
            });
            let parsed = serde_json::from_value::<ControlReply>(reply);
            assert!(
                parsed.is_ok(),
                "a content failure refused the list: {:?}",
                parsed.err()
            );
            let mut poller = ExecutorPoller::new("cortex".into(), PathBuf::from("/nonexistent"));
            let view = poller.view(
                "vec-list-1",
                Ok(WireReply::Ok {
                    result: parsed.unwrap(),
                }),
                1000,
            );
            assert_eq!(view.available, ExecutorAvailability::Ok);
            let row = serde_json::to_value(&view.sessions[0]).unwrap();
            row["attention"]["pending_approval"]["action"].clone()
        };
        let long = "a.".repeat(40);
        for bad in [
            "curl;rm",
            long.as_str(),
            "ghp_x",
            "AKIA0",
            "abcdefghijklmnopqrstuvwxyz",
            "disk-usage",
        ] {
            assert_eq!(
                project(serde_json::json!({"subject":bad,"more":1})),
                serde_json::json!({"more":1,"withheld":true}),
                "{bad}"
            );
        }
        assert_eq!(
            project(serde_json::json!({"subject":"curl","more":4000})),
            serde_json::json!({"subject":"curl","more":999})
        );
        assert_eq!(
            project(serde_json::json!({"subject":"curl","more":2})),
            serde_json::json!({"subject":"curl","more":2})
        );
        assert_eq!(
            project(serde_json::json!({"more":0,"withheld":true})),
            serde_json::json!({"more":0,"withheld":true})
        );
    }

    #[test]
    fn lc10_executor_lifecycle_vectors_and_socket_decode() {
        let raw = include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply.json");
        let reply: ControlReply = serde_json::from_str(raw).unwrap();
        assert_eq!(reply.request_id, "vec-list-1");
        assert_eq!(reply.list.as_ref().unwrap().sessions.len(), 1);

        let mut labelled: serde_json::Value = serde_json::from_str(raw).unwrap();
        let mut status = labelled["list"]["sessions"][0]["status"].take();
        status["trust_profile"] = serde_json::json!("unsafe");
        labelled["status"] = status;
        labelled["list"] = serde_json::Value::Null;
        let reply: ControlReply = serde_json::from_value(labelled.clone()).unwrap();
        assert!(matches!(
            reply.status.unwrap().trust_profile,
            Some(TrustProfile::Unsafe)
        ));
        labelled["status"]["trust_profile"] = serde_json::json!("unrecognized");
        assert!(serde_json::from_value::<ControlReply>(labelled).is_err());

        let extra =
            include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply_extra_field.json");
        assert!(serde_json::from_str::<ControlReply>(extra).is_err());

        let failed = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_startup_failure.json"
        );
        let reply: ControlReply = serde_json::from_str(failed)
            .expect("a session's startup failure made the whole list unreadable");
        let list = reply.list.unwrap();
        assert_eq!(list.sessions.len(), 1);
        assert_eq!(
            serde_json::to_value(&list.sessions[0].status.startup_failure).unwrap(),
            serde_json::json!({"code":"startup_timeout","phase":"session_new","exit_status":null}),
        );

        let refused = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_registration_refused.json"
        );
        let reply: Result<ControlReply, _> = serde_json::from_str(refused);
        assert!(
            reply.is_ok_and(|reply| reply.list.unwrap().sessions.len() == 1),
            "a session's refused registration made the whole list unreadable"
        );
        let mut failed: serde_json::Value = serde_json::from_str(raw).unwrap();
        let session = &mut failed["list"]["sessions"][0];
        session["status"]["state"] = serde_json::json!("failed");
        session["pre_launch_failure"] = serde_json::json!({"state":"failed","admission_id":1,"code":"invalid_configuration","submission":"not_attempted","detail":"workspace refused execution: Git operation failed or exceeded its bound"});
        let reply: ControlReply = serde_json::from_value(failed)
            .expect("a launch that failed before any process ran made the list unreadable");
        assert_eq!(
            reply.list.unwrap().sessions[0].status.state,
            SessionState::Failed
        );
        let dropped =
            include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply_observe_drops.json");
        let reply: Result<ControlReply, _> = serde_json::from_str(dropped);
        assert_eq!(
            reply
                .map_err(|error| error.to_string())
                .map(|reply| reply.list.unwrap().sessions[0].status.observe_drops),
            Ok(Some(3)),
            "a session's dropped-observation count made the list unreadable or was lost"
        );
        executor_status_rollout_matrix(raw);

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().canonicalize().unwrap().join("lifecycle.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        crate::client::caller_attribution::private_socket(&sock_path, crate::agent::current_uid())
            .unwrap();
        let mut reply: serde_json::Value = serde_json::from_str(raw).unwrap();
        reply["list"]["templates"][0]["backend"] = serde_json::json!("tmux");
        reply["list"]["sessions"][0]["backend"] = serde_json::json!("tmux");
        reply["list"]["sessions"][0]["status"]["attach"] = serde_json::json!({
            "kind":"tmux","pane":"%1","pid":42,"socket":"/tmp/test-socket","session":"fixture",
            "command":"tmux -S /tmp/test-socket attach -t fixture",
        });
        let mut closed = reply.clone();
        let status = &mut closed["list"]["sessions"][0]["status"];
        status["state"] = serde_json::json!("closed");
        status["ready"] = serde_json::json!(false);
        status["exit_code"] = serde_json::json!(0);
        status.as_object_mut().unwrap().remove("attach");
        let server = std::thread::spawn(move || {
            // 1. Valid Ok reply
            let (mut s1, _) = listener.accept().unwrap();
            let mut req = String::new();
            BufReader::new(&mut s1).read_line(&mut req).unwrap();
            assert!(req.contains("\"verb\":\"list\""));
            write_poll_reply(&mut s1, &req, reply.clone());
            // 2. A graceful close retains its exit code in the projection.
            let (mut s2, _) = listener.accept().unwrap();
            let mut req2 = String::new();
            BufReader::new(&mut s2).read_line(&mut req2).unwrap();
            write_poll_reply(&mut s2, &req2, closed);
            // A valid denial is an Ok wire reply with a denied receipt and no list.
            let (mut denied, _) = listener.accept().unwrap();
            let mut req_denied = String::new();
            BufReader::new(&mut denied)
                .read_line(&mut req_denied)
                .unwrap();
            let mut reply_denied = reply.clone();
            reply_denied["receipt"]["authorization"] =
                serde_json::json!({"state":"denied","code":"grant_denied"});
            reply_denied["list"] = serde_json::Value::Null;
            write_poll_reply(&mut denied, &req_denied, reply_denied);
            // 3. Refused Error reply (must clear cached rows)
            let (mut s3, _) = listener.accept().unwrap();
            let mut req3 = String::new();
            BufReader::new(&mut s3).read_line(&mut req3).unwrap();
            s3.write_all(b"{\"status\":\"error\",\"code\":\"peer_uid\"}\n")
                .unwrap();
        });

        let mut poller = ExecutorPoller::new("cortex".into(), sock_path.clone());
        let v1 = poller.poll_once(1000);
        assert_eq!(v1.available, ExecutorAvailability::Ok);
        assert_eq!(v1.sessions.len(), 1);
        assert_eq!(v1.sessions[0].session_id, "session-1");
        assert_eq!(v1.templates[0].backend, Some(ExecutorBackend::Tmux));
        assert_eq!(v1.sessions[0].backend, Some(ExecutorBackend::Tmux));
        assert_eq!(
            v1.sessions[0].attach_command.as_deref(),
            Some("tmux -S /tmp/test-socket attach -t fixture")
        );

        let v2 = poller.poll_once(1500);
        assert_eq!(v2.available, ExecutorAvailability::Ok);
        assert_eq!(v2.sessions.len(), 1);
        assert_eq!(v2.sessions[0].state, SessionState::Closed);
        assert_eq!(v2.sessions[0].exit_code, Some(0));
        assert!(!v2.sessions[0].ready);
        assert_eq!(v2.sessions[0].backend, Some(ExecutorBackend::Tmux));
        assert!(v2.sessions[0].attach_command.is_none());

        // Refused clears cached sessions and templates.
        let denied = poller.poll_once(1750);
        assert_eq!(
            denied.available,
            ExecutorAvailability::Refused {
                code: "grant_denied".into()
            },
            "denied list receipt did not surface its refusal"
        );
        assert!(denied.sessions.is_empty() && denied.templates.is_empty());
        let v3 = poller.poll_once(2000);
        assert_eq!(
            v3.available,
            ExecutorAvailability::Refused {
                code: "peer_uid".into()
            }
        );
        assert!(v3.sessions.is_empty(), "refusal must clear cached sessions");
        assert!(
            v3.templates.is_empty(),
            "refusal must clear cached templates"
        );
        server.join().unwrap();

        // Unreachable after Refused stays empty; Unreachable after Ok preserves stale.
        std::fs::remove_file(&sock_path).unwrap();
        let v4 = poller.poll_once(3000);
        assert_eq!(v4.available, ExecutorAvailability::Unreachable);
        assert!(v4.sessions.is_empty());
    }
    fn current_template() -> TemplateSummary {
        TemplateSummary {
            team_id: "team".into(),
            harness: "claude".into(),
            model: Model {
                provider: "fixture".into(),
                name: "no-model".into(),
            },
            repo_identity: "repo".into(),
            base_revision: "b".repeat(40),
            backend: None,
            profile_mode: "safe".into(),
            template_identity: Some("a".repeat(64)),
            policy_revision: Some("1".into()),
            profile_id: Some("reviewed".into()),
        }
    }

    async fn command_roundtrip(
        request_id: &str,
        action: ExecutorAction<'_>,
        reply: &str,
    ) -> (ExecutorOutcome, serde_json::Value) {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let directory_path = directory.path().canonicalize().unwrap();
        let socket = directory_path.join("lifecycle.sock");
        std::fs::set_permissions(&directory_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server_listener = listener.try_clone().unwrap();
        let reply = reply.to_owned();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + EXCHANGE_TIMEOUT;
            let mut stream = loop {
                match server_listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("expected one executor connection: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(EXCHANGE_TIMEOUT)).unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            serde_json::from_str(&line).unwrap()
        });
        let outcome = LocalExecutorSubmitter::new(socket)
            .submit(request_id, action)
            .await;
        let observed = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        (outcome, observed)
    }

    async fn command_roundtrip_many(
        request_id: &str,
        action: ExecutorAction<'_>,
        replies: &[&str],
    ) -> (ExecutorOutcome, Vec<serde_json::Value>) {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let directory_path = directory.path().canonicalize().unwrap();
        let socket = directory_path.join("lifecycle.sock");
        std::fs::set_permissions(&directory_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let replies: Vec<String> = replies.iter().map(|s| (*s).to_owned()).collect();
        let server_listener = listener.try_clone().unwrap();
        let server = std::thread::spawn(move || {
            server_listener.set_nonblocking(true).unwrap();
            let mut observed = Vec::new();
            for reply in replies {
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut stream = loop {
                    match server_listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("expected executor connection: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(EXCHANGE_TIMEOUT)).unwrap();
                let mut line = String::new();
                BufReader::new(&mut stream).read_line(&mut line).unwrap();
                stream.write_all(reply.as_bytes()).unwrap();
                observed.push(serde_json::from_str(&line).unwrap());
            }
            observed
        });
        let outcome = LocalExecutorSubmitter::new(socket)
            .submit(request_id, action)
            .await;
        let observed = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        (outcome, observed)
    }

    #[tokio::test]
    async fn lc5_dispatch_preserves_the_executor_admission_layers() {
        let reply =
            include_str!("../../tests/vectors/executor-lifecycle/v1/dispatch_admitted_reply.json");
        let template = current_template();
        let (outcome, observed) = command_roundtrip(
            "vec-dispatch-ok",
            ExecutorAction::Dispatch {
                template: &template,
                brief: "inspect",
                base_revision: None,
            },
            reply,
        )
        .await;
        let ExecutorOutcome::Admitted {
            receipt,
            session_id,
        } = outcome
        else {
            panic!("expected a durable admission, got {outcome:?}");
        };
        assert_eq!(session_id.as_deref(), Some("session-2"));
        assert_eq!(receipt["authorization"]["state"], "allowed");
        assert_eq!(receipt["admission"]["state"], "durable");
        assert_eq!(receipt["submission"], "not_attempted");
        assert_eq!(receipt["observed_effect"]["state"], "not_observed");
        assert_eq!(observed["request"]["request_id"], "vec-dispatch-ok");
    }

    #[tokio::test]
    async fn lc8_command_denials_use_real_executor_replies() {
        let cases = [
            (
                include_str!("../../tests/vectors/executor-lifecycle/v1/stop_stale_generation_reply.json"),
                "target_changed",
                None,
            ),
            (
                include_str!("../../tests/vectors/executor-lifecycle/v1/dispatch_grant_denied_reply.json"),
                "executor_refused",
                Some("grant_denied"),
            ),
            (
                include_str!("../../tests/vectors/executor-lifecycle/v1/dispatch_invalid_configuration_reply.json"),
                "executor_refused",
                Some("invalid_configuration"),
            ),
        ];
        for (reply, code, executor_code) in cases {
            let parsed: WireReply<ControlReply> = serde_json::from_str(reply).unwrap();
            let WireReply::Ok { result } = parsed else {
                panic!("a durable denial must be an Ok wire reply");
            };
            let template = current_template();
            let target = result.receipt.target.as_ref().unwrap();
            let action = match target {
                LifecycleTarget::Execution {
                    session_id,
                    generation,
                } => ExecutorAction::Stop {
                    session_id,
                    generation: *generation,
                    graceful: false,
                },
                LifecycleTarget::Team { team_id } => {
                    assert_eq!(team_id, &template.team_id);
                    ExecutorAction::Dispatch {
                        template: &template,
                        brief: "inspect",
                        base_revision: Some(&template.base_revision),
                    }
                }
                _ => panic!("unexpected denied target {target:?}"),
            };
            let (actual, call) = command_roundtrip(&result.request_id, action, reply).await;
            assert_eq!(actual, refused(code, executor_code.map(str::to_owned)));
            assert_eq!(
                call["request"]["target"],
                serde_json::to_value(target).unwrap()
            );
            if matches!(target, LifecycleTarget::Team { .. }) {
                assert_eq!(call["request"]["verb"], "dispatch");
                assert_eq!(
                    call["request"]["args"]["requested"]["template_identity"],
                    "a".repeat(64)
                );
                assert_eq!(
                    call["request"]["args"]["requested"]["base_revision"],
                    template.base_revision
                );
            } else {
                assert_eq!(call["request"]["verb"], "stop");
                assert_eq!(call["request"]["args"], serde_json::json!({}));
            }
        }
    }

    #[tokio::test]
    async fn lc8_executor_failures_preserve_the_handoff_boundary() {
        let directory = tempfile::tempdir().unwrap();
        let submitter = LocalExecutorSubmitter::new(directory.path().join("missing.sock"));
        let stop = || ExecutorAction::Stop {
            session_id: "session-1",
            generation: 2,
            graceful: false,
        };
        assert_eq!(
            submitter.submit("mc-1", stop()).await,
            refused("executor_unreachable", None)
        );
        for (response, expected) in [
            ("", ExecutorOutcome::EffectUnknown),
            (
                "{\"status\":\"error\",\"code\":\"stale_generation\"}",
                ExecutorOutcome::EffectUnknown,
            ),
            (
                "{\"status\":\"error\",\"code\":\"storage\"}\n",
                ExecutorOutcome::EffectUnknown,
            ),
            (
                "{\"status\":\"error\",\"code\":\"attestation_unavailable\"}\n",
                refused("unattested", None),
            ),
        ] {
            assert_eq!(
                command_roundtrip("mc-1", stop(), response).await.0,
                expected
            );
        }
    }

    /// The executor answers `journal_busy` only when it could not take its journal before the
    /// admission transaction, so nothing was written: both carriers retry with bounded backoff,
    /// then surface `executor_busy` (distinct from a policy refusal).
    #[tokio::test]
    async fn journal_busy_retries_then_returns_executor_busy_on_both_carriers() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let busy = || refused("executor_busy", Some("journal_busy".into()));
        let stop = || ExecutorAction::Stop {
            session_id: "session-1",
            generation: 2,
            graceful: false,
        };
        let (local, local_reqs) = command_roundtrip_many(
            "mc-1",
            stop(),
            &[
                "{\"status\":\"error\",\"code\":\"journal_busy\"}\n",
                "{\"status\":\"error\",\"code\":\"journal_busy\"}\n",
                "{\"status\":\"error\",\"code\":\"journal_busy\"}\n",
                "{\"status\":\"error\",\"code\":\"journal_busy\"}\n",
            ],
        )
        .await;
        assert_eq!(local_reqs.len(), PRECOMMIT_RETRY_ATTEMPTS);
        let attempts = Arc::new(AtomicUsize::new(0));
        let remote = submit_executor_action("mc-1", stop(), |_| {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                remote_effect_reply(Ok(
                    br#"{"forwarded":true,"reply":{"status":"error","code":"journal_busy"}}"#
                        .to_vec(),
                ))
            }
        })
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), PRECOMMIT_RETRY_ATTEMPTS);
        let mut denial: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/stop_stale_generation_reply.json"
        ))
        .unwrap();
        denial["result"]["request_id"] = "mc-1".into();
        denial["result"]["receipt"]["request_id"] = "mc-1".into();
        denial["result"]["receipt"]["authorization"]["code"] = "journal_busy".into();
        let durable = command_roundtrip("mc-1", stop(), &format!("{denial}\n"))
            .await
            .0;
        assert_eq!((local, remote, durable), (busy(), busy(), busy()));
    }

    #[tokio::test]
    async fn journal_busy_once_then_success_is_admitted_on_both_carriers() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let stop = || ExecutorAction::Stop {
            session_id: "session-1",
            generation: 1,
            graceful: false,
        };
        let ok_reply =
            include_str!("../../tests/vectors/executor-lifecycle/v1/stop_admitted_reply.json");
        let mut ok_json: serde_json::Value = serde_json::from_str(ok_reply).unwrap();
        ok_json["result"]["request_id"] = "mc-retry-1".into();
        ok_json["result"]["receipt"]["request_id"] = "mc-retry-1".into();
        let ok_line = format!("{ok_json}\n");
        let (local_outcome, local_reqs) = command_roundtrip_many(
            "mc-retry-1",
            stop(),
            &[
                "{\"status\":\"error\",\"code\":\"journal_busy\"}\n",
                &ok_line,
            ],
        )
        .await;
        assert_eq!(local_reqs.len(), 2);
        assert!(
            matches!(local_outcome, ExecutorOutcome::Admitted { .. }),
            "{local_outcome:?}"
        );
        let ok_wire = serde_json::to_vec(&serde_json::json!({
            "forwarded": true,
            "reply": ok_json
        }))
        .unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let outcome = submit_executor_action("mc-retry-1", stop(), |_| {
            let attempts = Arc::clone(&attempts);
            let ok_wire = ok_wire.clone();
            async move {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    remote_effect_reply(Ok(
                        br#"{"forwarded":true,"reply":{"status":"error","code":"journal_busy"}}"#
                            .to_vec(),
                    ))
                } else {
                    remote_effect_reply(Ok(ok_wire))
                }
            }
        })
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            matches!(outcome, ExecutorOutcome::Admitted { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn policy_refusal_is_never_retried_on_both_carriers() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let stop = || ExecutorAction::Stop {
            session_id: "session-1",
            generation: 2,
            graceful: false,
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let outcome = submit_executor_action("mc-denied-1", stop(), |_| {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                remote_effect_reply(Ok(
                    br#"{"forwarded":true,"reply":{"status":"error","code":"grant_denied"}}"#
                        .to_vec(),
                ))
            }
        })
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            outcome,
            refused("executor_refused", Some("grant_denied".into()))
        );
    }

    #[test]
    fn lc10_receipt_decoder_rejects_unknown_nested_fields() {
        let raw = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/stop_stale_generation_reply.json"
        );
        let mut reply: serde_json::Value = serde_json::from_str(raw).unwrap();
        reply["result"]["receipt"]["authorization"]["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<WireReply<ControlReply>>(reply).is_err());
    }

    #[test]
    fn u2_pending_approval_wire_roundtrip_and_clears_when_not_awaiting() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let sock_path = dir.path().canonicalize().unwrap().join("lifecycle.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(
            &sock_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();

        let mut waiting: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();
        waiting["list"]["sessions"][0]["status"]["state"] = serde_json::json!("awaiting_approval");
        waiting["list"]["sessions"][0]["status"]["attention"]["state"] =
            serde_json::json!("awaiting_approval");
        waiting["list"]["sessions"][0]["status"]["attention"]["pending_approval"] =
            serde_json::json!({"tool_label": "execute", "expires_at": 1795000060});

        let mut raw_leaked: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();
        raw_leaked["list"]["sessions"][0]["status"]["state"] = serde_json::json!("needs_human");
        raw_leaked["list"]["sessions"][0]["status"]["attention"]["state"] =
            serde_json::json!("awaiting_approval");
        raw_leaked["list"]["sessions"][0]["status"]["attention"]["pending_approval"] = serde_json::json!({"tool_label": "Bash: curl -H 'Authorization: Bearer ghp_secret1234567890'", "expires_at": 1795000060});

        let cleared: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();

        let server = std::thread::spawn(move || {
            for reply in [waiting, raw_leaked, cleared] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = String::new();
                BufReader::new(&mut stream).read_line(&mut req).unwrap();
                write_poll_reply(&mut stream, &req, reply);
            }
        });

        let mut poller = ExecutorPoller::new("cortex".into(), sock_path);
        let v1 = poller.poll_once(1000);
        assert_eq!(v1.sessions.len(), 1);
        assert_eq!(
            v1.sessions[0].attention.pending_approval,
            Some(PendingApprovalSummary {
                tool_label: "execute".into(),
                expires_at: 1795000060,
                approval_ref: None,
                action: None,
            })
        );
        let v2 = poller.poll_once(1500);
        assert_eq!(
            v2.sessions[0].attention.pending_approval,
            Some(PendingApprovalSummary {
                tool_label: "permission".into(),
                expires_at: 1795000060,
                approval_ref: None,
                action: None,
            })
        );
        assert!(!serde_json::to_string(&v2)
            .unwrap()
            .contains("ghp_secret1234567890"));
        let v3 = poller.poll_once(2000);
        assert_eq!(v3.sessions[0].attention.pending_approval, None);
        server.join().unwrap();
    }

    #[test]
    fn exchange_with_limit_reads_reply_after_peer_closes_before_read_loop() {
        use std::os::unix::fs::PermissionsExt;
        const FIXTURE_WAIT: Duration = Duration::from_secs(30);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("lifecycle.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut input = String::new();
            BufReader::new(&peer).read_line(&mut input).unwrap();
            assert_eq!(input, "{\"ping\":true}\n");
            peer.write_all(b"{\"status\":\"ok\",\"result\":{\"value\":42}}\n")
                .unwrap();
            drop(peer);
            closed_tx.send(()).unwrap();
        });
        let reply: WireReply<serde_json::Value> = exchange_with_limit_hook(
            &socket,
            b"{\"ping\":true}\n",
            MAX_REPLY_BYTES,
            FIXTURE_WAIT,
            || {
                closed_rx.recv_timeout(FIXTURE_WAIT).unwrap();
            },
        )
        .expect("complete reply written before peer close must be readable");
        server.join().unwrap();
        match reply {
            WireReply::Ok { result } => assert_eq!(result, serde_json::json!({"value": 42})),
            WireReply::Error { code } => panic!("unexpected error reply: {code}"),
        }
    }

    #[test]
    fn exchange_with_limit_enforces_total_read_deadline_on_silent_peer() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("silent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (_peer, _) = listener.accept().unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        });
        let started = Instant::now();
        let result: Result<WireReply<serde_json::Value>, ExchangeError> = exchange_with_limit_hook(
            &socket,
            b"{\"ping\":true}\n",
            MAX_REPLY_BYTES,
            Duration::from_millis(120),
            || {},
        );
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        server.join().unwrap();
        assert!(matches!(result, Err(ExchangeError::Ambiguous)));
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(1),
            "unexpected deadline wait: {elapsed:?}"
        );
    }

    // A1: the local switch admits interrupt and still refuses any other verb; a remote node with
    // an actor admits it too.
    #[test]
    fn lc_interrupt_switch_admits_interrupt_locally_and_remotely() {
        let local = |verb: &str| {
            ExecutorConfig {
                lifecycle_socket: "/run/xmsg/lifecycle.sock".into(),
                node: "fixture.node".into(),
                observe: true,
                commands: vec![verb.into()],
                poll_ms: 5000,
                approval_socket: None,
                approval_credential_file: None,
            }
            .validate(None)
        };
        assert_eq!(local("interrupt"), Ok(()));
        assert_eq!(local("stop"), Ok(()));
        assert_eq!(
            local("resume"),
            Err("mission_control.executor.commands contains unsupported verb 'resume'".into())
        );
        let remote: RemoteExecutorConfig = serde_json::from_value(serde_json::json!({
            "node":"other.node","observe":true,"commands":["interrupt"],
            "actor":{"iss":"https://issuer.example.test","sub":"collector"}
        }))
        .unwrap();
        assert_eq!(remote.validate(true), Ok(()));
    }

    fn interrupt_row(vector: &str, request_id: &str) -> ExecutorSessionRow {
        let reply: ControlReply = serde_json::from_str(vector).unwrap();
        let mut poller = ExecutorPoller::new("fixture.node".into(), "/run/x.sock".into());
        let mut view = poller.view(request_id, Ok(WireReply::Ok { result: reply }), 1);
        assert_eq!(view.available, ExecutorAvailability::Ok);
        view.sessions.remove(0)
    }

    // A3: the row carries the executor's turn, interrupt record and readiness for work, from
    // executor-produced lists; readiness never comes from bus `ready`.
    #[test]
    fn lc_interrupt_row_copies_turn_interrupt_and_ready_for_work() {
        let active = interrupt_row(
            include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply_active_turn.json"),
            "vec-list-active",
        );
        assert!(active.ready, "the active-turn vector must be bus-ready");
        assert_eq!(active.turn_id.as_deref(), Some("turn-2"));
        assert_eq!((active.interrupt, active.ready_for_work), (None, false));
        let interrupted = interrupt_row(
            include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply_interrupted.json"),
            "vec-list-interrupted",
        );
        assert_eq!(interrupted.turn_id.as_deref(), Some("turn-2"));
        assert_eq!(
            interrupted.interrupt,
            Some(InterruptStatus {
                turn_id: "turn-2".into(),
                state: InterruptState::ProtocolCancelled
            })
        );
        assert!(!interrupted.ready_for_work);
        let idle = interrupt_row(
            include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply_idle.json"),
            "vec-list-idle",
        );
        assert_eq!((idle.interrupt, idle.ready_for_work), (None, true));
        let wire = serde_json::to_value(&interrupted).unwrap();
        assert_eq!(
            wire["interrupt"],
            serde_json::json!({"turn_id":"turn-2","state":"protocol_cancelled"})
        );
        assert!(wire.get("ready_for_work").is_none());
    }

    // A6: interrupt outcomes, from the executor's own receipts where it writes one.
    #[tokio::test]
    async fn lc_interrupt_outcomes_follow_the_executor_receipt() {
        let interrupt = || ExecutorAction::Interrupt {
            session_id: "session-1",
            generation: 1,
            turn_id: "turn-1",
        };
        let stale = include_str!(
            "../../tests/vectors/executor-lifecycle/v1/interrupt_stale_turn_reply.json"
        );
        let (outcome, call) = command_roundtrip("vec-interrupt-stale", interrupt(), stale).await;
        assert_eq!(outcome, refused("target_changed", None));
        assert_eq!(call["request"]["verb"], "interrupt");
        assert_eq!(call["request"]["args"], serde_json::json!({}));
        assert_eq!(
            call["request"]["target"],
            serde_json::json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-1"})
        );
        for (code, expected) in [
            (
                "not_supported",
                refused("executor_refused", Some("not_supported".into())),
            ),
            (
                "grant_denied",
                refused("executor_refused", Some("grant_denied".into())),
            ),
        ] {
            let denied = stale.replace("\"stale_turn\"", &format!("\"{code}\""));
            assert_ne!(denied, stale);
            assert_eq!(
                command_roundtrip("vec-interrupt-stale", interrupt(), &denied)
                    .await
                    .0,
                expected
            );
        }
        for (reply, expected) in [
            (
                "{\"status\":\"error\",\"code\":\"stale_turn\"}\n",
                refused("target_changed", None),
            ),
            ("", ExecutorOutcome::EffectUnknown),
        ] {
            assert_eq!(
                command_roundtrip("mc-1", interrupt(), reply).await.0,
                expected
            );
        }
        let admitted =
            include_str!("../../tests/vectors/executor-lifecycle/v1/interrupt_admitted_reply.json");
        let (outcome, _) = command_roundtrip(
            "vec-interrupt-ok",
            ExecutorAction::Interrupt {
                session_id: "session-1",
                generation: 1,
                turn_id: "turn-2",
            },
            admitted,
        )
        .await;
        let ExecutorOutcome::Admitted {
            receipt,
            session_id: None,
        } = outcome
        else {
            panic!("expected an admitted interrupt, got {outcome:?}");
        };
        assert_eq!(receipt["admission"]["state"], "durable");
        let unwritten = admitted.replace("not_attempted", "not_written");
        let (outcome, _) = command_roundtrip(
            "vec-interrupt-ok",
            ExecutorAction::Interrupt {
                session_id: "session-1",
                generation: 1,
                turn_id: "turn-2",
            },
            &unwritten,
        )
        .await;
        assert!(
            matches!(outcome, ExecutorOutcome::Admitted { receipt, .. } if receipt["submission"] == "not_written")
        );
        // An admission for another generation is not this interrupt's.
        let (outcome, _) = command_roundtrip(
            "vec-interrupt-ok",
            ExecutorAction::Interrupt {
                session_id: "session-1",
                generation: 1,
                turn_id: "turn-2",
            },
            &admitted.replace("\"generation\":1}", "\"generation\":2}"),
        )
        .await;
        assert_eq!(outcome, ExecutorOutcome::EffectUnknown);
    }

    #[test]
    fn lc_b2_replace_switch_admits_replace_locally_and_remotely() {
        let local = |verb: &str| {
            let mut raw = serde_json::json!({
                "node": "example.node",
                "lifecycle_socket": "/run/xmsg/executor.sock",
                "observe": true,
                "commands": [verb],
            });
            if verb == "dispatch" {
                raw["templates"] = serde_json::json!([{
                    "team_id": "t", "harness": "codex",
                    "model": {"provider":"p","id":"m"},
                    "base_revision": "0".repeat(40),
                }]);
            }
            serde_json::from_value::<super::ExecutorConfig>(raw)
                .map_err(|e| e.to_string())
                .and_then(|cfg| cfg.validate(Some("example.node")))
        };
        assert_eq!(local("replace"), Ok(()));
        let remote: super::RemoteExecutorConfig = serde_json::from_value(serde_json::json!({
            "node":"other.node","observe":true,"commands":["replace"],
            "actor":{"iss":"https://issuer.example.test","sub":"collector"}
        }))
        .unwrap();
        assert_eq!(remote.validate(true), Ok(()));
    }

    #[tokio::test]
    async fn lc_b2_replace_outcomes_follow_the_executor_receipt() {
        let replace = || ExecutorAction::Replace {
            session_id: "session-1",
            generation: 1,
        };
        let admitted =
            include_str!("../../tests/vectors/executor-lifecycle/v1/replace_admitted_reply.json");
        let (outcome, call) = command_roundtrip("vec-replace-ok", replace(), admitted).await;
        assert_eq!(call["request"]["verb"], "replace");
        assert_eq!(call["request"]["args"]["reason"], "interrupted");
        assert_eq!(
            call["request"]["target"],
            serde_json::json!({"kind":"execution","session_id":"session-1","generation":1})
        );
        let ExecutorOutcome::Admitted {
            receipt,
            session_id: None,
        } = outcome
        else {
            panic!("expected an admitted replace, got {outcome:?}");
        };
        assert_eq!(receipt["admission"]["state"], "durable");

        for (reply, expected) in [
            (
                "{\"status\":\"error\",\"code\":\"stale_generation\"}\n",
                refused("target_changed", None),
            ),
            (
                "{\"status\":\"error\",\"code\":\"grant_denied\"}\n",
                refused("executor_refused", Some("grant_denied".into())),
            ),
            ("", ExecutorOutcome::EffectUnknown),
        ] {
            assert_eq!(
                command_roundtrip("mc-1", replace(), reply).await.0,
                expected
            );
        }
    }

    // R1: a remote config with an actor admits interrupt and replace; any other verb stays refused.
    #[test]
    fn r1_remote_switch_admits_interrupt_and_replace_with_an_actor() {
        let remote = |verbs: &[&str]| {
            serde_json::from_value::<RemoteExecutorConfig>(serde_json::json!({
                "node":"other.node","observe":true,"commands":verbs,
                "actor":{"iss":"https://issuer.example.test","sub":"collector"}
            }))
            .unwrap()
            .validate(true)
        };
        assert_eq!(remote(&["interrupt", "replace"]), Ok(()));
        assert_eq!(
            remote(&["dispatch", "stop", "decide", "interrupt", "replace"]),
            Ok(())
        );
        for verb in ["resume", "send", "steer", "approve"] {
            assert_eq!(
                remote(&[verb]),
                Err("mission_control.remote_executors node 'other.node': commands require observe and support only dispatch, stop, decide, interrupt or replace".into()),
                "{verb}"
            );
        }
    }

    // R6 (stubbed node answers): a node's `forwarded:false` answer is definite and keeps the
    // node's code; only a forwarded executor reply goes through the executor's code table.
    #[test]
    fn r6_node_refusals_are_definite_and_keep_the_node_code() {
        let target = LifecycleTarget::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: "turn-2".into(),
        };
        let outcome = |body: &str| {
            classify(
                remote_effect_reply(Ok(body.as_bytes().to_vec())),
                "mc-1",
                &target,
                false,
            )
        };
        for code in [
            "rate_limited",
            "future_code",
            "stale_turn",
            "not_found_or_denied",
        ] {
            assert_eq!(
                outcome(&format!(r#"{{"forwarded":false,"code":"{code}"}}"#)),
                refused("executor_refused", Some(code.into())),
                "{code}"
            );
        }
        assert_eq!(
            outcome(r#"{"forwarded":false,"code":"executor_unreachable"}"#),
            refused("executor_unreachable", None)
        );
        for code in ["stale_turn", "stale_generation"] {
            let body =
                format!(r#"{{"forwarded":true,"reply":{{"status":"error","code":"{code}"}}}}"#);
            assert_eq!(outcome(&body), refused("target_changed", None), "{code}");
        }
        assert_eq!(
            outcome(r#"{"forwarded":true,"reply":{"status":"error","code":"grant_denied"}}"#),
            refused("executor_refused", Some("grant_denied".into()))
        );
        assert_eq!(
            outcome(r#"{"forwarded":true,"outcome":"effect_unknown"}"#),
            ExecutorOutcome::EffectUnknown
        );
    }

    // The same reply map serves remote decide and approval review: an unknown `forwarded:false`
    // code is a refusal there too, never effect-unknown or unreachable.
    #[test]
    fn remote_decide_and_review_read_an_unknown_node_refusal_as_refused() {
        let approval = super::super::command_wire::FrozenApproval {
            approval_id: "approval-1".into(),
            expires_at: 4_000_000_000_000,
            generation: 1,
            operation_digest: "0".repeat(64),
            option_id: "allow".into(),
            policy_revision: "1".into(),
            session_id: "session-1".into(),
            turn_id: "turn-2".into(),
        };
        let body = || Ok(br#"{"forwarded":false,"code":"future_code"}"#.to_vec());
        assert_eq!(
            remote_approval_decision_reply(body(), "mc-1", &approval),
            Err(ApprovalChannelError::Refused("refused"))
        );
        assert_eq!(
            remote_approval_review_reply(body()).map(|_| ()),
            Err(ApprovalChannelError::Refused("refused"))
        );
    }

    // K1: the local switch admits choose and still refuses a verb it does not know; a remote
    // node keeps refusing choose with the remote executors' message.
    #[test]
    fn mc_choose_switch_admits_choose_locally_only() {
        let local = |verb: &str| {
            ExecutorConfig {
                lifecycle_socket: "/run/xmsg/lifecycle.sock".into(),
                node: "fixture.node".into(),
                observe: true,
                commands: vec![verb.into()],
                poll_ms: 5000,
                approval_socket: None,
                approval_credential_file: None,
            }
            .validate(None)
        };
        assert_eq!(local("choose"), Ok(()));
        assert_eq!(
            local("resume"),
            Err("mission_control.executor.commands contains unsupported verb 'resume'".into())
        );
        let remote: RemoteExecutorConfig = serde_json::from_value(serde_json::json!({
            "node":"other.node","observe":true,"commands":["choose"],
            "actor":{"iss":"https://issuer.example.test","sub":"collector"}
        }))
        .unwrap();
        assert_eq!(
            remote.validate(true),
            Err("mission_control.remote_executors node 'other.node': commands require observe and support only dispatch, stop, decide, interrupt or replace".into())
        );
    }

    // K9: choose outcomes from the executor's own replies. Withdrawn and consumed read "target
    // changed" with the executor's code, on the durable and the bare path alike; a bare
    // `pending_mismatch` is a refusal; only a reply lost after the write is `effect_unknown`.
    #[tokio::test]
    async fn mc_choose_outcomes_follow_the_executor_receipt() {
        let frozen = super::super::command_wire::FrozenChoice {
            choice_id: "c".repeat(32),
            expires_at: 170,
            policy_revision: "1".into(),
            request_digest: "d".repeat(64),
            turn_id: "turn-2".into(),
        };
        let answers: std::collections::BTreeMap<String, Vec<String>> =
            [("question_0".to_owned(), vec!["Alpha 1".to_owned()])].into();
        let choose_on = |turn_id| ExecutorAction::Choose {
            session_id: "session-1",
            generation: 1,
            turn_id,
            choice: &frozen,
            answers: &answers,
        };
        let choose = || choose_on("turn-2");
        for (id, turn, vector, expected) in [
            (
                "vec-choose-withdrawn",
                "turn-2",
                include_str!(
                    "../../tests/vectors/executor-lifecycle/v1/choose_withdrawn_reply.json"
                ),
                refused("target_changed", Some("choice_withdrawn".into())),
            ),
            (
                "vec-choose-consumed",
                "turn-2",
                include_str!(
                    "../../tests/vectors/executor-lifecycle/v1/choose_consumed_reply.json"
                ),
                refused("target_changed", Some("already_consumed".into())),
            ),
            (
                "vec-choose-stale",
                "turn-1",
                include_str!(
                    "../../tests/vectors/executor-lifecycle/v1/choose_stale_turn_reply.json"
                ),
                refused("target_changed", None),
            ),
        ] {
            let (outcome, call) = command_roundtrip(id, choose_on(turn), vector).await;
            assert_eq!(outcome, expected, "{id}");
            assert_eq!(call["request"]["verb"], "choose");
        }
        for (code, expected) in [
            (
                "choice_withdrawn",
                refused("target_changed", Some("choice_withdrawn".into())),
            ),
            (
                "already_consumed",
                refused("target_changed", Some("already_consumed".into())),
            ),
            (
                "pending_mismatch",
                refused("executor_refused", Some("pending_mismatch".into())),
            ),
        ] {
            let bare = format!("{{\"status\":\"error\",\"code\":\"{code}\"}}\n");
            assert_eq!(
                command_roundtrip("mc-1", choose(), &bare).await.0,
                expected,
                "{code}"
            );
        }
        assert_eq!(
            command_roundtrip("mc-1", choose(), "").await.0,
            ExecutorOutcome::EffectUnknown
        );
        let (outcome, _) = command_roundtrip(
            "vec-choose-ok",
            choose(),
            include_str!("../../tests/vectors/executor-lifecycle/v1/choose_admitted_reply.json"),
        )
        .await;
        assert!(
            matches!(outcome, ExecutorOutcome::Admitted { .. }),
            "{outcome:?}"
        );
    }

    // The poller copies a parked choice's binding into the row and `last_choice` beside it, from
    // the executor's own lists.
    #[test]
    fn mc_choose_row_carries_the_choice_binding_and_last_choice() {
        let pending = interrupt_row(
            include_str!(
                "../../tests/vectors/executor-lifecycle/v1/list_reply_pending_choice.json"
            ),
            "vec-list-pending-choice",
        );
        let choice = pending.pending_choice.as_ref().unwrap();
        assert_eq!(
            (choice.choice_id.as_str(), choice.selects),
            ("c".repeat(32).as_str(), 1)
        );
        let binding = choice.binding.as_ref().unwrap();
        assert_eq!(
            (binding.turn_id.as_str(), binding.policy_revision.as_str()),
            ("turn-2", "1")
        );
        assert_eq!(binding.selects[0].options.len(), 3);
        let wire = serde_json::to_value(&pending).unwrap();
        assert_eq!(
            wire["pending_choice"],
            serde_json::json!({"choice_id":"c".repeat(32),"expires_at":170,"selects":1})
        );
        let answered = interrupt_row(
            include_str!(
                "../../tests/vectors/executor-lifecycle/v1/list_reply_choice_answered.json"
            ),
            "vec-list-choice-answered",
        );
        assert_eq!(answered.pending_choice, None);
        assert_eq!(
            answered.last_choice,
            Some(LastChoice {
                choice_id: "c".repeat(32),
                state: "response_submitted".into()
            })
        );
    }

    #[test]
    fn mc_attention_last_decision_carries_optional_delivery() {
        let base: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_choice_answered.json"
        ))
        .unwrap();
        let mut with_delivery = base.clone();
        with_delivery["list"]["sessions"][0]["status"]["attention"]["last_decision"] = serde_json::json!({
            "approval_id": "appr-1",
            "decision": "allow_once",
            "decider": {"kind": "approval_channel", "door": "approval_channel"},
            "decided_at": 170,
            "delivery": "unknown",
        });
        let row = interrupt_row(&with_delivery.to_string(), "vec-list-choice-answered");
        assert_eq!(
            row.attention.last_decision,
            Some(LastDecisionSummary {
                approval_id: "appr-1".into(),
                delivery: Some("unknown".into()),
                decider: Some(LastDecisionDecider {
                    kind: "approval_channel".into(),
                    role: None,
                    session: None,
                }),
            })
        );

        let mut legacy = base;
        legacy["list"]["sessions"][0]["status"]["attention"]["last_decision"] = serde_json::json!({
            "approval_id": "appr-legacy",
            "decision": "allow_once",
            "decider": {"kind": "approval_channel", "door": "approval_channel"},
            "decided_at": 170,
        });
        let legacy_row = interrupt_row(&legacy.to_string(), "vec-list-choice-answered");
        assert_eq!(
            legacy_row.attention.last_decision,
            Some(LastDecisionSummary {
                approval_id: "appr-legacy".into(),
                delivery: None,
                decider: Some(LastDecisionDecider {
                    kind: "approval_channel".into(),
                    role: None,
                    session: None,
                }),
            })
        );
    }
}
