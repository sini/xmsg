//! Pure ACP-v1 mapping; the supervisor owns I/O, authority and effect qualification.

mod agy;
mod claude;
pub(crate) mod codex;
pub mod form;
#[cfg(test)]
mod tests;
mod transport;

pub use transport::Driver;

use crate::{capability::HarnessPin, framing::RequestId, protocol::Harness};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_PENDING_REQUESTS: usize = 32;
pub const MAX_PENDING_PERMISSIONS: usize = 32;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("unsupported pinned adapter tuple")]
    Pin,
    #[error("invalid ACP frame or payload")]
    Protocol,
    #[error("ACP pending request bound exceeded")]
    PendingLimit,
    #[error("ACP driver is unavailable after a protocol or transport failure")]
    Unavailable,
    #[error("ACP initialization is required")]
    NotInitialized,
    #[error("native session does not match this driver")]
    Session,
    #[error("an active native turn does not match the requested turn")]
    Turn,
    #[error("native approval mode has not been selected and observed")]
    Mode,
    #[error("the selected native model has not been applied and observed")]
    Model,
    #[error("native capability is unsupported or unadvertised")]
    Unsupported,
    #[error("native response does not match an outstanding request")]
    UnknownReply,
    #[error("permission response is not a genuine one-use option")]
    Permission,
    #[error("choice answer does not match the parked form")]
    Choice,
}

#[derive(Debug, Clone)]
pub struct Adapter {
    harness: Harness,
    owner_mode: Option<String>,
    declared_model: Option<String>,
    typed_choices: bool,
    claude_settings_file: Option<String>,
    claude_auto_without_bypass: bool,
    claude_session_mcp: bool,
}
pub(crate) fn allowed_approval_modes(harness: &Harness) -> &'static [&'static str] {
    match harness {
        Harness::Claude => claude::ALLOWED_APPROVAL_MODES,
        Harness::Codex => codex::ALLOWED_APPROVAL_MODES,
        Harness::Agy => agy::ALLOWED_APPROVAL_MODES,
        Harness::Demo => &["review"],
    }
}

impl Adapter {
    pub(super) fn pinned_adapter_version(&self) -> Option<&'static str> {
        match self.harness {
            Harness::Claude => Some(claude::ADAPTER_VERSION),
            Harness::Codex => Some(codex::ADAPTER_VERSION),
            Harness::Agy | Harness::Demo => None,
        }
    }
    pub fn for_pin(pin: &HarnessPin) -> Result<Self, Error> {
        let matches = pin.protocol_version == 1
            && match pin.harness {
                Harness::Claude => {
                    pin.adapter == "claude-agent-acp"
                        && pin.adapter_version == claude::ADAPTER_VERSION
                        && pin.runtime_version == claude::RUNTIME_VERSION
                        && pin.source_revision.as_deref() == Some(claude::REVISION)
                }
                Harness::Codex => {
                    pin.adapter == "codex-acp"
                        && pin.adapter_version == codex::ADAPTER_VERSION
                        && pin.runtime_version == codex::RUNTIME_VERSION
                        && pin.source_revision.as_deref() == Some(codex::REVISION)
                }
                Harness::Demo => {
                    pin.id == "demo-v1"
                        && pin.adapter == "xmsg-executor-demo"
                        && pin.adapter_version == "1"
                        && pin.runtime_version == "1"
                        && pin.source_revision.is_none()
                }
                Harness::Agy => {
                    pin.adapter == "agy acp"
                        && pin.adapter_version == agy::VERSION
                        && pin.runtime_version == agy::VERSION
                        && pin.source_revision.is_none()
                }
            };
        if !matches {
            return Err(Error::Pin);
        }
        Ok(Self {
            harness: pin.harness.clone(),
            owner_mode: None,
            declared_model: None,
            typed_choices: false,
            claude_settings_file: None,
            claude_auto_without_bypass: false,
            claude_session_mcp: false,
        })
    }
    /// Owner trust. An owner-selected UNSAFE profile passes its configured native mode, with
    /// Claude told to skip permission prompts. agy has no model selection, so its configured
    /// model stands without a `SetModel` round trip.
    pub fn owner_trust(mut self, unsafe_mode: Option<String>, model_id: &str) -> Self {
        self.owner_mode = unsafe_mode;
        if self.harness == Harness::Agy {
            self.declared_model = Some(model_id.to_owned());
        }
        self
    }
    /// The owner profile's `typed_choices` flag: advertise form elicitation and route it.
    pub fn typed_choices(mut self, enabled: bool) -> Self {
        self.typed_choices = enabled;
        self
    }
    /// Private per-launch Claude settings file path passed via `_meta.claudeCode.options.settings`.
    pub fn claude_settings_file(mut self, path: Option<String>) -> Self {
        self.claude_settings_file = path;
        self
    }
    /// Disallow `mcp__xmsg-session` tools via `_meta.claudeCode.options.disallowedTools`.
    pub fn claude_session_mcp(mut self, enabled: bool) -> Self {
        self.claude_session_mcp = enabled;
        self
    }
    /// The owner profile's `claude_auto_without_bypass` flag: Claude starts with bypass
    /// unavailable, and a session whose mode catalog offers `bypassPermissions` is refused.
    pub fn claude_auto_without_bypass(mut self, enabled: bool) -> Self {
        self.claude_auto_without_bypass = enabled;
        self
    }
    /// True when a session must not offer or select `bypassPermissions`. The pinned adapter
    /// derives both its `bypassPermissions` mode entry and the CLI's
    /// `--allow-dangerously-skip-permissions` flag from one `allowBypass` value, so the mode
    /// catalog the adapter reports stands in for the argv the executor cannot see.
    pub(crate) fn bypass_must_be_unavailable(&self) -> bool {
        self.claude_auto_without_bypass
    }
    pub fn typed_choices_enabled(&self) -> bool {
        self.typed_choices
    }
    pub fn declared_model(&self) -> Option<&str> {
        self.declared_model.as_deref()
    }
    pub fn harness(&self) -> &Harness {
        &self.harness
    }
    pub fn approval_mode(&self, mode: &str) -> bool {
        if self.owner_mode.as_deref() == Some(mode) {
            return true;
        }
        allowed_approval_modes(&self.harness).contains(&mode)
    }
    pub(crate) fn session_params(
        &self,
        session: Option<&str>,
        cwd: &str,
        servers: &[Value],
    ) -> Value {
        let mut params = json!({"cwd":cwd,"mcpServers":servers});
        if let Some(session) = session {
            params["sessionId"] = json!(session);
        }
        if self.harness == Harness::Claude {
            params["_meta"] = claude::session_meta(
                self.owner_mode.is_some() && !self.claude_auto_without_bypass,
                self.claude_settings_file.as_deref(),
                self.claude_session_mcp,
            );
        }
        params
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Initialize {
        client_name: String,
    },
    NewSession {
        cwd: String,
        mcp_servers: Vec<Value>,
    },
    LoadSession {
        native_session_id: String,
        cwd: String,
        mcp_servers: Vec<Value>,
    },
    SetMode {
        native_session_id: String,
        mode_id: String,
    },
    SetModel {
        native_session_id: String,
        model_id: String,
    },
    SetConfigOption {
        native_session_id: String,
        config_id: String,
        value: String,
    },
    Prompt {
        native_session_id: String,
        turn_id: String,
        text: String,
    },
    Compact {
        native_session_id: String,
        turn_id: String,
    },
    Steer {
        native_session_id: String,
        turn_id: String,
        text: String,
    },
    Cancel {
        native_session_id: String,
        turn_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PermissionKind {
    AllowOnce,
    RejectOnce,
    AllowAlways,
    RejectAlways,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionOption {
    pub option_id: String,
    pub kind: PermissionKind,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum PermissionDecision {
    SelectOnce { option_id: String },
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SteeringOutcome {
    Injected,
    PromptRequired,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRequiredProvenance {
    Unproven,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Initialized {
        advertised_capabilities: Value,
    },
    SessionReady {
        native_session_id: String,
        current_mode: Option<String>,
        raw: Value,
    },
    ModeRequested {
        native_session_id: String,
        mode_id: String,
    },
    ModeObserved {
        native_session_id: String,
        mode_id: String,
    },
    ModelObserved {
        native_session_id: String,
        model_id: String,
    },
    PromptFinished {
        turn_id: String,
        stop_reason: String,
        quiescence_unproven: bool,
    },
    SteeringOutcome {
        turn_id: String,
        outcome: SteeringOutcome,
        raw: Value,
    },
    CancellationSubmitted {
        turn_id: String,
    },
    PendingPermission {
        request_id: RequestId,
        native_session_id: String,
        turn_id: String,
        tool_call_id: String,
        options: Vec<PermissionOption>,
        raw: Value,
        #[serde(alias = "human_mandatory_provenance")]
        approval_required_provenance: ApprovalRequiredProvenance,
    },
    PermissionAutoCancelled {
        request_id: RequestId,
        response: crate::framing::Frame,
    },
    /// A parked typed choice. Metadata only: the labels and message stay in the driver.
    PendingChoice {
        request_id: RequestId,
        native_session_id: String,
        turn_id: String,
        tool_call_id: Option<String>,
        request_digest: String,
        selects: Vec<form::SelectShape>,
    },
    /// A form request answered without parking (`cancel`, or `-32602` for an unadvertised mode).
    /// `withdrawn` means the adapter sent `$/cancel_request` for a parked choice.
    ChoiceAnswered {
        request_id: RequestId,
        reason: String,
        response: crate::framing::Frame,
    },
    ToolUpdate {
        native_session_id: String,
        raw: Value,
    },
    NativeChildObserved {
        raw: Value,
    },
    Content {
        native_session_id: String,
        raw: Value,
    },
    UnsupportedRequest {
        request_id: RequestId,
        method: String,
    },
    RequestFailed {
        operation: String,
        turn_id: Option<String>,
        code: i64,
    },
    UnknownNotification {
        method: String,
        raw: Option<Value>,
    },
}
