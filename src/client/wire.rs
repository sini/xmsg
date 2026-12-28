use super::Origin;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRef {
    pub name: String,
    pub size: usize,
    pub media_type: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// A service's registration frame on `register.sock`. Unknown fields are refused (plan
/// §6 D3); `harness` is the multiplexer's tag.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SvcRegisterRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub name: String,
    #[serde(default)]
    pub cwd: Option<String>,
}

/// A registered service's frames on `register.sock`: `poll`, `ack` and `reply`. It runs
/// `list`, `send` and `replies` over `agent.sock` (AM-4; plan §6 D15).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SvcFrame {
    Poll {
        #[serde(default, rename = "waitSecs")]
        wait_secs: Option<u64>,
    },
    Ack {
        #[serde(rename = "messageId")]
        message_id: String,
    },
    Reply {
        #[serde(rename = "messageId")]
        message_id: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
        #[serde(default, rename = "idempotencyKey")]
        idempotency_key: Option<String>,
    },
}

/// One `agent.sock` request (AM-4): A13's four operations, mirroring the MCP tools field
/// for field with `idempotency_key` added, and the MCP server's registration. A frame with
/// a field it does not know is refused `bad_request`, naming the field (plan §6 D3).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentFrame {
    ExecutorMcpCaller {
        schema_version: u32,
        codex_session: Option<String>,
        codex_thread: Option<String>,
        codex_turn: Option<String>,
    },
    ExecutorBriefPrepare {
        schema_version: u32,
        key: String,
        team: String,
        brief: String,
        codex_session: Option<String>,
        codex_thread: Option<String>,
        codex_turn: Option<String>,
    },
    ExecutorLaunchLookup {
        schema_version: u32,
        nonce: String,
        pane_pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<super::ExecutorLaunchLabel>,
    },
    RemoteSessionLaunchCreate {
        schema_version: u32,
        target_node: String,
        operation_id: String,
        template_id: String,
        brief: Option<String>,
        lead_address: Option<String>,
    },
    RemoteSessionLaunchLookup {
        schema_version: u32,
        target_node: String,
        operation_id: String,
    },
    RemoteSessionGetExecution {
        schema_version: u32,
        target_node: String,
        session_id: String,
        generation: u64,
    },
    UpdateContext {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
        context: crate::session_context::ContextFields,
    },
    ClearContext {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    SessionMeta {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        claude_launch_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effort: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        terminal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        started_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_active_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<crate::session_context::ContextFields>,
    },
    Usage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sample_key: Option<String>,
        occupancy: crate::client::session_controls::ContextOccupancy,
    },
    Attach {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upload: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    ReadAttachment {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
        message_id: String,
        index: usize,
        #[serde(default)]
        offset: Option<usize>,
        #[serde(default)]
        length: Option<usize>,
    },
    McpStart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ls_address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        csrf_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registered_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executor_launch: Option<String>,
    },
    List {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label_details: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[allow(dead_code)]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    Capabilities {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    Label {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
        operation_id: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    LabelShow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    Tag {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        add: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remove: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[allow(dead_code)]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[allow(dead_code)]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    Send {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        awaits_reply: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        to: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    SendService {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        to: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    Reply {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        completes: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        message_id: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<AttachmentRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    ReleaseAwaited {
        schema_version: Option<u32>,
        as_agent: Option<String>,
        codex_session: Option<String>,
        codex_thread: Option<String>,
        codex_turn: Option<String>,
        message_id: String,
    },
    Replies {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        message_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[allow(dead_code)]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    Inbox {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_thread: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codex_turn: Option<String>,
    },
    Subagent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        event: String,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_use_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transcript_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin_name: Option<String>,
    },
    CodexHook {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        event: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        payload: serde_json::Value,
    },
    #[serde(alias = "codex-revoke")]
    CodexRevoke {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        session_id: String,
        #[serde(default = "default_true")]
        revoked: bool,
    },
    RemoteTeamsSpawn {
        schema_version: u32,
        target_node: String,
        operation: String,
        template: String,
        brief: String,
        codex_session: Option<String>,
        codex_thread: Option<String>,
        codex_turn: Option<String>,
    },
    RemoteTeamsLookup {
        schema_version: u32,
        target_node: String,
        operation: String,
        codex_session: Option<String>,
        codex_thread: Option<String>,
        codex_turn: Option<String>,
    },
    RemoteTeamsExecution {
        schema_version: u32,
        target_node: String,
        session_id: String,
        generation: u64,
        result: bool,
        stop_operation: Option<String>,
        codex_session: Option<String>,
        codex_thread: Option<String>,
        codex_turn: Option<String>,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_id: Option<String>,
    pub status: String,
    pub address: String,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub svc_queue_cap: Option<usize>,
    /// Effective maximum message body length in BYTES (`--max-body` / `XMSG_MAX_BODY`),
    /// sourced from `state.max_body` enforced by `surface::send` and `surface::reply`.
    /// `None` when registering against an older daemon that omits `max_body_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attachment_bytes: Option<usize>,
    /// Local daemon capabilities. Empty when an older daemon omits the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryFrame {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
    #[serde(rename = "messageId")]
    pub message_id: String,
    #[serde(rename = "fromName")]
    pub from_name: String,
    pub text: String,
    pub envelope: String,
    pub origin: Origin,
    #[serde(rename = "inReplyTo")]
    pub in_reply_to: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ServiceResponse {
    Deliver(Box<DeliveryFrame>),
    Timeout,
}

#[cfg(feature = "daemon")]
impl DeliveryFrame {
    pub fn envelope(self) -> ServiceResponse {
        ServiceResponse::Deliver(Box::new(self))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReplyRecord {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
    pub seq: i64,
    pub message_id: String,
    pub created_at: i64,
    pub replier_session_id: String,
    pub text: String,
    #[serde(default)]
    pub push_outcome: Option<String>,
    #[serde(default)]
    pub pushed_message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replier: Option<Origin>,
}

/// One entry of `list` (A13, A-12, A16, XL1, XF3): its address, kind, harness, label and
/// status (`live`, `parked` or `closed`), the node holding it, the user it belongs to, and
/// its timestamp (`registered_at` when live, `last_seen` when inactive).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    pub address: String,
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
    pub node: String,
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

/// Tag-filter coverage across the nodes asked (§3.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListCoverage {
    pub complete: bool,
    pub unanswered: Vec<String>,
    pub tag_incapable: Vec<String>,
}

/// What `list` returns: the recipients, and how each node asked answered (A-12).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListResult {
    pub recipients: Vec<Recipient>,
    pub nodes: Vec<NodeStatus>,
    pub total: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<ListCoverage>,
}

/// What `tag` returns (§3.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TagResult {
    pub address: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SendResult {
    pub message_id: String,
    pub address: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeStatus {
    pub node: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl NodeStatus {
    pub fn ok(node: &str) -> Self {
        Self {
            node: node.to_string(),
            status: "ok".to_string(),
            alias: None,
            detail: None,
        }
    }

    #[cfg(feature = "daemon")]
    pub(crate) fn failed(node: &str, status: &str, detail: String) -> Self {
        Self {
            node: node.to_string(),
            status: status.to_string(),
            alias: None,
            detail: Some(detail),
        }
    }
}

#[cfg(test)]
mod attachment_tests {
    use super::*;

    #[test]
    fn old_message_frames_keep_their_shape() {
        let frame: AgentFrame =
            serde_json::from_str(r#"{"action":"send","to":"target","text":"hi"}"#).unwrap();
        let value = serde_json::to_value(frame).unwrap();
        assert!(value.get("attachments").is_none());
        let reply: SvcFrame =
            serde_json::from_str(r#"{"action":"reply","messageId":"id","text":"hi"}"#).unwrap();
        assert!(serde_json::to_value(reply)
            .unwrap()
            .get("attachments")
            .is_none());
    }

    #[test]
    fn attachment_frames_preserve_metadata_and_reject_unknown_fields() {
        let value = serde_json::json!({"action":"attach","data":"YQ==","name":"a.txt","codex_session":"s","codex_thread":"t"});
        let frame: AgentFrame = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(frame).unwrap(), value);
        let mut extra = value;
        extra["surprise"] = serde_json::json!(true);
        assert!(serde_json::from_value::<AgentFrame>(extra).is_err());
        let unknown = serde_json::json!({"name":"a","size":1,"media_type":"text/plain","sha256":"a".repeat(64),"path":"/tmp/a"});
        assert!(serde_json::from_value::<AttachmentRef>(unknown).is_err());
    }
}
