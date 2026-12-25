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

/// Verified metadata only. Actor, command and native identifiers remain in the journal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContextProgress {
    pub epoch: std::num::NonZeroU64,
    pub marker_id: Option<[u8; 16]>,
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
#[serde(rename_all = "snake_case")]
pub enum CommandAction {
    Stop(ExecutionRef),
    Interrupt(ExecutionRef),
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
    Confirmed,
    Refused,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommandResult {
    Prepared(Approval),
    Receipt { command: Command, effect: Effect },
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
