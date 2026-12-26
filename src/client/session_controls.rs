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

/// Verified metadata only. Actor, command and native identifiers remain in the journal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContextProgress {
    pub epoch: std::num::NonZeroU64,
    pub marker_id: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact: Option<CompactDiscovery>,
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
