//! Shared typed session control wire types between the daemon and executor.

use crate::client::caller_attribution::CallerContext;
use crate::client::remote_caller::RemoteCaller;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CompactionCause {
    Manual,
    Automatic,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextCompacted {
    pub execution: ExecutionRef,
    pub before: u64,
    pub after: u64,
    pub marker_id: [u8; 16],
    pub position: i64,
    pub at_ms: i64,
    pub cause: CompactionCause,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompactUnsupportedKind {
    NoAdapter,
    NoControl,
    IncompatibleRevision,
    NoExclusiveBinding,
    NoCompletionEvidence,
    DisabledByConfig,
    NotManaged,
    MethodNotAdvertised,
    NoCommitPath,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompactReadiness {
    Idle,
    Busy,
    Uncertain,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompactDiscovery {
    pub harness: Option<String>,
    pub adapter_revision: Option<String>,
    pub supported: bool,
    pub unsupported_reason: Option<CompactUnsupportedKind>,
    pub readiness: CompactReadiness,
    pub approval_required: Option<bool>,
    pub capability_revision: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WindowBasis {
    #[default]
    Unknown,
    Effective,
    Advertised,
    CodexNativeBaseline,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OccupancySource {
    #[default]
    None,
    ClaudeStatusline,
    ClaudeSdkContextUsage,
    CodexTokenUsage,
    Adapter,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OccupancySupport {
    Supported,
    Unsupported,
    #[default]
    UnavailableYet,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ContextOccupancy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_ratio: Option<f64>,
    #[serde(default)]
    pub basis: WindowBasis,
    #[serde(default)]
    pub source: OccupancySource,
    #[serde(default)]
    pub support: OccupancySupport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_at: Option<i64>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_used_ratio: Option<f64>,
    #[serde(default)]
    pub native_basis: WindowBasis,
}

pub const CODEX_BASELINE_TOKENS: u64 = 12_000;

pub const DEFAULT_OCCUPANCY_STALE_AFTER_MS: i64 = 900_000;

/// Computes Codex native-equivalent context occupancy ratio in `[0.0, 1.0]`.
pub fn codex_native_ratio(used_tokens: u64, window_tokens: u64) -> Option<f64> {
    if window_tokens <= CODEX_BASELINE_TOKENS {
        return None;
    }
    let numerator = used_tokens.saturating_sub(CODEX_BASELINE_TOKENS) as f64;
    let denominator = (window_tokens - CODEX_BASELINE_TOKENS) as f64;
    Some((numerator / denominator).clamp(0.0, 1.0))
}

impl ContextOccupancy {
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self {
            support: OccupancySupport::Unsupported,
            unsupported_reason: Some(reason.into()),
            ..Default::default()
        }
    }

    pub fn unavailable_yet(epoch: Option<u64>, reason: Option<String>) -> Self {
        Self {
            support: OccupancySupport::UnavailableYet,
            context_epoch: epoch,
            unsupported_reason: reason,
            ..Default::default()
        }
    }

    pub fn with_staleness(mut self, now_ms: i64) -> Self {
        if self.support == OccupancySupport::Supported {
            if let Some(observed_at) = self.observed_at {
                self.stale = now_ms.saturating_sub(observed_at) > DEFAULT_OCCUPANCY_STALE_AFTER_MS;
            }
        }
        self
    }

    pub fn for_epoch(self, current_epoch: u64) -> Self {
        if self.support == OccupancySupport::Supported && self.context_epoch != Some(current_epoch)
        {
            return Self::unavailable_yet(
                Some(current_epoch),
                Some("post-compaction; awaiting fresh usage".to_string()),
            );
        }
        self
    }
}

/// Verified metadata only. Actor, command and native identifiers remain in the journal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContextProgress {
    pub epoch: std::num::NonZeroU64,
    pub marker_id: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact: Option<CompactDiscovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occupancy: Option<ContextOccupancy>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRef {
    pub node: String,
    pub session_id: String,
    pub generation: u64,
    pub turn_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompactCommandArgs {
    pub execution: ExecutionRef,
    pub expected_context_epoch: u64,
    pub capability_revision: Vec<u8>,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandAction {
    Stop(ExecutionRef),
    Interrupt(ExecutionRef),
    Compact(Box<CompactCommandArgs>),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub operation_id: String,
    pub action: CommandAction,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub command: Command,
    pub intent: Vec<u8>,
    pub expires_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    NotFound,
    Conflict,
    Stale,
    Expired,
    Denied,
    Unsupported,
    Invalid,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Unknown,
    Admitted,
    Submitted,
    Confirmed,
    Refused,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompactionOutcome {
    Prepared {
        expires_unix_ms: u64,
        decision_id: Option<String>,
    },
    Submitted {
        thread_id: String,
        ack_at_ms: i64,
    },
    Completed {
        previous_context_epoch: u64,
        context_epoch: u64,
        marker_id: [u8; 16],
        observed_unix_ms: u64,
    },
    Unknown,
    NotWritten,
    Unsupported(CompactUnsupportedKind),
    Refused(Failure),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompactionReceipt {
    pub command: Command,
    pub actor: String,
    pub effect: Effect,
    pub outcome: CompactionOutcome,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandResult {
    Prepared(Approval),
    Receipt { command: Command, effect: Effect },
    Compaction(Box<CompactionReceipt>),
    Failure(Failure),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionControlOp {
    Prepare(Command),
    Commit(Approval),
    Lookup { operation_id: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionControlFrame {
    pub session_control: SessionControlOp,
    #[serde(default)]
    pub caller_context: Option<CallerContext>,
    #[serde(default)]
    pub remote: Option<RemoteCaller>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SessionControlReply {
    Ok { result: CommandResult },
    Error { code: String },
}
