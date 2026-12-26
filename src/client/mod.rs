//! Bounded, same-process service transport shared by xmsg consumers.

pub mod caller_attribution;
pub mod exact_execution;
mod health;
mod origin;
pub mod remote_caller;
pub mod session_controls;
pub(crate) mod wire;

pub use origin::Origin;
pub use wire::{AttachRequest, AttachmentRef};
pub use wire::{ListCoverage, TagResult};
pub use wire::{ListResult, NodeStatus, Recipient, Registration, ReplyRecord, SendResult};

use health::RegistrationHealth;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;
use wire::{AgentFrame, DeliveryFrame, ServiceResponse, SvcFrame, SvcRegisterRequest};

/// The daemon can show and update the attested calling session's label.
pub const CAP_LABEL_V2: &str = "label_v2";

/// The local daemon supports exact service delivery.
pub const CAP_STRICT_SERVICE_SEND: &str = "strict_service_send";

/// The local daemon accepts attachment references on exact service sends.
pub const CAP_STRICT_ATTACHMENTS: &str = "strict_attachments";

/// The leaf requires the registered service to bind each new agent connection.
pub const CAP_LEAF_BINDING: &str = "leaf_bind_v1";

/// Private control endpoint passed to the executor-owned Codex backend.
pub const MANAGED_CONTROL_SOCKET_ENV: &str = "XMSG_EXECUTOR_CODEX_CONTROL_SOCKET";

/// Returns the real process UID used by the daemon's same-user service checks.
pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

pub(crate) fn is_uuid_shaped(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub(crate) fn is_instance_ref(s: &str) -> bool {
    match s.split_once('~') {
        Some((base, n)) => n.parse::<u32>().is_ok() && is_uuid_shaped(base),
        None => is_uuid_shaped(s),
    }
}

pub(crate) fn split_subaddress(ref_str: &str) -> Option<(&str, &str)> {
    let (parent, child) = ref_str.split_once('/')?;
    if is_instance_ref(parent) {
        Some((parent, child))
    } else {
        None
    }
}

/// Validates a service name across consumer configuration (`xmsg::client::validate_service_name`),
/// service registration (`register.sock` in `src/svc.rs`), subagent names (`validate_subagent_name`),
/// and origin checking (`check_origin` in `src/fed.rs`):
/// - non-empty and at most 32 bytes;
/// - not the reserved `"xmsg"`;
/// - no collision with the instance or subagent namespace (`is_instance_ref`, `split_subaddress`, or `'/'`);
/// - no forbidden address/delimiter characters (`@`, `·`, `~`, `.`, `:`, `/`) and only ASCII `[A-Za-z0-9_-]`.
pub fn validate_service_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("service name must not be empty".to_string());
    }
    if name.len() > 32 {
        return Err(format!(
            "service name '{name}' exceeds maximum length of 32 bytes"
        ));
    }
    if name == "xmsg" {
        return Err("service name 'xmsg' is reserved".to_string());
    }
    if is_instance_ref(name) || split_subaddress(name).is_some() {
        return Err(format!(
            "service name '{name}' is UUID-shaped or collides with the instance/subagent namespace"
        ));
    }
    if name.contains('@')
        || name.contains('·')
        || name.contains('~')
        || name.contains('.')
        || name.contains(':')
        || name.contains('/')
    {
        return Err(format!(
            "service name '{name}' contains forbidden character (@, ·, ~, ., : or /)"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("invalid service name '{name}'"));
    }
    Ok(())
}

pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid client configuration")]
    Configuration,
    #[error("untrusted local socket")]
    Peer,
    #[error("xmsg transport I/O failed")]
    Io(#[from] std::io::Error),
    #[error("xmsg transport deadline exceeded; submission may be unknown")]
    Timeout,
    #[error("invalid xmsg protocol response")]
    Protocol,
    #[error("xmsg refused request: {code}")]
    Refused { code: String },
    #[error("service is disconnected")]
    Disconnected,
}

#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub register_socket: PathBuf,
    pub agent_socket: PathBuf,
    pub max_frame_bytes: usize,
    pub operation_timeout: Duration,
    pub service: String,
    pub expected_node: Option<String>,
    pub daemon_uid: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ListQuery {
    pub name: Option<String>,
    pub node: Option<String>,
    pub kind: Option<String>,
    pub status: Option<String>,
    pub within: Option<u64>,
    pub limit: Option<usize>,
    pub tag: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Delivery(DeliveryFrame);

impl Delivery {
    pub fn message_id(&self) -> &str {
        &self.0.message_id
    }
    pub fn from_name(&self) -> &str {
        &self.0.from_name
    }
    pub fn attachments(&self) -> &[AttachmentRef] {
        &self.0.attachments
    }
    pub fn text(&self) -> &str {
        &self.0.text
    }
    pub fn envelope(&self) -> &str {
        &self.0.envelope
    }
    pub fn origin(&self) -> &Origin {
        &self.0.origin
    }
    pub fn in_reply_to(&self) -> Option<&str> {
        self.0.in_reply_to.as_deref()
    }
}

struct Connection {
    stream: BufReader<UnixStream>,
    max_frame_bytes: usize,
    registration: Option<Arc<RegistrationHealth>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(live) = &self.registration {
            live.dispose();
        }
    }
}

impl Connection {
    async fn connect(
        file: &Path,
        options: &ClientOptions,
        expected_uid: u32,
    ) -> Result<Self, ClientError> {
        let parent = file.parent().ok_or(ClientError::Configuration)?;
        let dir = tokio::fs::symlink_metadata(parent).await?;
        let socket = tokio::fs::symlink_metadata(file).await?;
        if !dir.is_dir()
            || dir.uid() != expected_uid
            || dir.permissions().mode() & 0o077 != 0
            || !socket.file_type().is_socket()
            || socket.uid() != expected_uid
        {
            return Err(ClientError::Peer);
        }
        let stream = UnixStream::connect(file).await?;
        if stream.peer_cred()?.uid() != expected_uid {
            return Err(ClientError::Peer);
        }
        Ok(Self {
            stream: BufReader::new(stream),
            max_frame_bytes: options.max_frame_bytes,
            registration: None,
        })
    }

    async fn exchange(&mut self, request: &impl Serialize) -> Result<Value, ClientError> {
        self.exchange_with_eof(request, false).await
    }

    async fn exchange_with_eof(
        &mut self,
        request: &impl Serialize,
        recover_eof: bool,
    ) -> Result<Value, ClientError> {
        self.exchange_with_eof_into(request, recover_eof, None)
            .await
    }

    async fn exchange_with_eof_into(
        &mut self,
        request: &impl Serialize,
        recover_eof: bool,
        detail_out: Option<&mut Option<String>>,
    ) -> Result<Value, ClientError> {
        let mut bytes = serde_json::to_vec(request).map_err(|_| ClientError::Protocol)?;
        bytes.push(b'\n');
        if bytes.len() > self.max_frame_bytes {
            return Err(ClientError::Protocol);
        }
        self.stream.get_mut().write_all(&bytes).await?;
        self.stream.get_mut().flush().await?;
        let mut response = Vec::new();
        (&mut self.stream)
            .take(self.max_frame_bytes as u64 + 1)
            .read_until(b'\n', &mut response)
            .await?;
        if response.len() > self.max_frame_bytes {
            return Err(ClientError::Protocol);
        }
        if !response.ends_with(b"\n") {
            return Err(if recover_eof {
                ClientError::Disconnected
            } else {
                ClientError::Protocol
            });
        }
        let value: Value = serde_json::from_slice(&response).map_err(|_| ClientError::Protocol)?;
        if value.get("status").and_then(Value::as_str) == Some("error") {
            let code = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("error");
            if code.len() > 64 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(ClientError::Protocol);
            }
            if let Some(slot) = detail_out {
                *slot = value
                    .get("detail")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            return Err(ClientError::Refused {
                code: code.to_owned(),
            });
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorBriefRefusal {
    pub code: String,
    pub detail: Option<String>,
}

#[derive(Clone, Debug)]
pub enum ExecutorBriefOutcome {
    Brief(Option<ExecutorBrief>),
    Refused(ExecutorBriefRefusal),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorBriefRequest {
    pub request_id: String,
    pub team: String,
    pub brief_digest: String,
    pub parent: String,
    pub session: String,
    pub generation: u64,
    pub nonce: String,
    pub pane_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_executable: Option<std::path::PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorBrief {
    pub message_id: String,
    pub parent: String,
    pub submit: bool,
}

pub async fn materialize_executor_brief(
    options: &ClientOptions,
    request: &ExecutorBriefRequest,
) -> Result<Option<ExecutorBrief>, ClientError> {
    match materialize_executor_brief_detailed(options, request).await? {
        ExecutorBriefOutcome::Brief(brief) => Ok(brief),
        ExecutorBriefOutcome::Refused(refusal) => Err(ClientError::Refused { code: refusal.code }),
    }
}

pub async fn materialize_executor_brief_detailed(
    options: &ClientOptions,
    request: &ExecutorBriefRequest,
) -> Result<ExecutorBriefOutcome, ClientError> {
    materialize_brief(
        options,
        serde_json::json!({
            "action":"executor_initial_brief", "request":request,
        }),
    )
    .await
}

pub async fn materialize_executor_service_brief(
    options: &ClientOptions,
    request: &ExecutorBriefRequest,
    service: &str,
) -> Result<ExecutorBriefOutcome, ClientError> {
    materialize_brief(
        options,
        serde_json::json!({
            "action":"executor_service_brief", "request":request, "service":service,
        }),
    )
    .await
}

async fn materialize_brief(
    options: &ClientOptions,
    frame: Value,
) -> Result<ExecutorBriefOutcome, ClientError> {
    timeout(options.operation_timeout, async {
        let mut connection =
            Connection::connect(&options.register_socket, options, options.daemon_uid).await?;
        let mut detail = None;
        let response = match connection
            .exchange_with_eof_into(&frame, true, Some(&mut detail))
            .await
        {
            Ok(value) => value,
            Err(ClientError::Refused { code }) => {
                return Ok(ExecutorBriefOutcome::Refused(ExecutorBriefRefusal {
                    code,
                    detail,
                }));
            }
            Err(err) => return Err(err),
        };
        if response["status"] != "ok"
            || response["node"].as_str() != options.expected_node.as_deref()
        {
            return Err(ClientError::Protocol);
        }
        let brief =
            serde_json::from_value(response["brief"].clone()).map_err(|_| ClientError::Protocol)?;
        Ok(ExecutorBriefOutcome::Brief(brief))
    })
    .await
    .map_err(|_| ClientError::Timeout)?
}

/// Resolves a private launch tag through the local daemon without registering a service.
pub async fn lookup_executor_launch(
    options: &ClientOptions,
    nonce: &str,
    pane_pid: u32,
) -> Result<Option<String>, ClientError> {
    Ok(lookup_executor_launch_attested(options, nonce, pane_pid)
        .await?
        .map(|(address, _)| address))
}

/// The activity a launch lookup attests for its session: the daemon's `state_epoch` and the
/// session's activity incarnation. Display only; it never decides the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityBinding {
    pub state_epoch: String,
    pub incarnation: u64,
}

impl ActivityBinding {
    /// A malformed `activity` reads as absent, never as an error, so it cannot refuse the address.
    fn parse(value: Option<&Value>) -> Option<Self> {
        let value = value?;
        let state_epoch = value.get("state_epoch")?.as_str()?;
        if state_epoch.is_empty()
            || state_epoch.len() > 64
            || !state_epoch.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return None;
        }
        Some(Self {
            state_epoch: state_epoch.to_owned(),
            incarnation: value.get("incarnation")?.as_u64()?,
        })
    }
}

/// [`lookup_executor_launch`], with the activity binding the daemon attests for the address.
pub async fn lookup_executor_launch_attested(
    options: &ClientOptions,
    nonce: &str,
    pane_pid: u32,
) -> Result<Option<(String, Option<ActivityBinding>)>, ClientError> {
    Ok(executor_launch_binding(options, nonce, pane_pid)
        .await?
        .map(|found| (found.address, found.activity)))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorLaunchLabel {
    pub(crate) value: String,
    pub(crate) witness: String,
    pub(crate) node: String,
}

/// Owner template labels must already be canonical. The daemon also checks service reservations.
pub fn valid_launch_label(label: &str) -> bool {
    !matches!(label, "" | "xmsg" | "system" | "." | "..")
        && !label.starts_with("svc:")
        && !is_instance_ref(label)
        && label.len() <= 64
        && label.trim() == label
        && !label.contains("  ")
        && !label.contains(['/', '\\', '@', '"', '<', '>'])
        && label.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
}

pub struct ExecutorLaunchBinding {
    pub address: String,
    pub activity: Option<ActivityBinding>,
    witness: Option<String>,
    nonce: String,
    pid: u32,
}
/// One supervisor publication. A lost acknowledgement can only retry the original registration.
pub struct PendingLaunchLabel {
    value: String,
    bound: Option<ExecutorLaunchLabel>,
}

impl PendingLaunchLabel {
    pub fn new(value: String) -> Self {
        Self { value, bound: None }
    }

    pub async fn publish(
        &mut self,
        options: &ClientOptions,
        binding: &ExecutorLaunchBinding,
    ) -> Result<bool, ClientError> {
        let Some(witness) = &binding.witness else {
            return Ok(false);
        };
        if !valid_launch_label(&self.value) {
            return Err(ClientError::Configuration);
        }
        let node = options
            .expected_node
            .as_ref()
            .ok_or(ClientError::Configuration)?;
        let label = self.bound.get_or_insert_with(|| ExecutorLaunchLabel {
            value: self.value.clone(),
            witness: witness.clone(),
            node: node.clone(),
        });
        if label.witness != *witness || label.node != *node {
            return Ok(false);
        }
        Ok(
            lookup_binding(options, &binding.nonce, binding.pid, Some(label.clone()))
                .await?
                .is_some_and(|updated| {
                    updated.address == binding.address && updated.witness == binding.witness
                }),
        )
    }
}

pub async fn executor_launch_binding(
    options: &ClientOptions,
    nonce: &str,
    pane_pid: u32,
) -> Result<Option<ExecutorLaunchBinding>, ClientError> {
    lookup_binding(options, nonce, pane_pid, None).await
}

async fn lookup_binding(
    options: &ClientOptions,
    nonce: &str,
    pane_pid: u32,
    label: Option<ExecutorLaunchLabel>,
) -> Result<Option<ExecutorLaunchBinding>, ClientError> {
    let expected_node = options
        .expected_node
        .as_deref()
        .ok_or(ClientError::Configuration)?;
    if !valid_executor_launch_nonce(nonce) || pane_pid <= 1 || !options.agent_socket.is_absolute() {
        return Err(ClientError::Configuration);
    }
    timeout(options.operation_timeout, async {
        let mut connection =
            Connection::connect(&options.agent_socket, options, options.daemon_uid).await?;
        let recover_eof = label.is_some();
        let response = connection
            .exchange_with_eof(
                &AgentFrame::ExecutorLaunchLookup {
                    schema_version: SCHEMA_VERSION,
                    nonce: nonce.to_owned(),
                    pane_pid,
                    label,
                },
                recover_eof,
            )
            .await?;
        if response.get("status").and_then(Value::as_str) != Some("ok")
            || response.get("node").and_then(Value::as_str) != Some(expected_node)
        {
            return Err(ClientError::Protocol);
        }
        match response.get("address") {
            Some(Value::Null) => Ok(None),
            Some(Value::String(address))
                if address
                    .split_once('@')
                    .is_some_and(|(id, node)| is_instance_ref(id) && node == expected_node) =>
            {
                Ok(Some(ExecutorLaunchBinding {
                    address: address.clone(),
                    activity: ActivityBinding::parse(response.get("activity")),
                    witness: response
                        .get("registration_witness")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    nonce: nonce.to_owned(),
                    pid: pane_pid,
                }))
            }
            _ => Err(ClientError::Protocol),
        }
    })
    .await
    .map_err(|_| ClientError::Timeout)?
}

pub fn valid_executor_launch_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub struct RegisteredService {
    connection: Option<Connection>,
    options: ClientOptions,
    registration: Registration,
    live: Arc<RegistrationHealth>,
}

#[derive(Clone)]
pub struct AgentClient {
    options: ClientOptions,
    leaf_binding: Option<(String, String)>,
    live: Arc<RegistrationHealth>,
}

impl RegisteredService {
    pub async fn register(options: ClientOptions) -> Result<Self, ClientError> {
        if options.max_frame_bytes == 0
            || options.max_frame_bytes > 16 * 1024 * 1024
            || options.operation_timeout.is_zero()
            || !options.register_socket.is_absolute()
            || !options.agent_socket.is_absolute()
            || options.service.is_empty()
            || options.service.contains('@')
            || options
                .expected_node
                .as_ref()
                .is_some_and(|node| node.is_empty())
        {
            return Err(ClientError::Configuration);
        }
        let (mut connection, registration) = timeout(options.operation_timeout, async {
            let mut connection =
                Connection::connect(&options.register_socket, &options, options.daemon_uid).await?;
            let response = connection
                .exchange(&SvcRegisterRequest {
                    harness: Some("svc".to_owned()),
                    name: options.service.clone(),
                    cwd: Some("/".to_owned()),
                })
                .await?;
            let registration: Registration =
                serde_json::from_value(response).map_err(|_| ClientError::Protocol)?;
            if registration.status != "ok"
                || registration.node.is_empty()
                || options
                    .expected_node
                    .as_ref()
                    .is_some_and(|node| node != &registration.node)
                || registration.address != format!("{}@{}", options.service, registration.node)
            {
                return Err(ClientError::Peer);
            }
            let binding = registration
                .capabilities
                .iter()
                .any(|c| c == CAP_LEAF_BINDING);
            if registration.registration_id.is_some() != binding
                || registration.registration_id.as_deref() == Some("")
            {
                return Err(ClientError::Protocol);
            }
            Ok((connection, registration))
        })
        .await
        .map_err(|_| ClientError::Timeout)??;
        let live = Arc::new(RegistrationHealth::new(
            connection.stream.get_ref().as_raw_fd(),
        ));
        connection.registration = Some(live.clone());
        Ok(Self {
            connection: Some(connection),
            options,
            registration,
            live,
        })
    }

    pub fn registration(&self) -> Option<&Registration> {
        self.connection.as_ref().map(|_| &self.registration)
    }
    /// Whether the local daemon advertised this capability during registration.
    pub fn supports_capability(&self, name: &str) -> bool {
        self.registration()
            .is_some_and(|registration| registration.capabilities.iter().any(|item| item == name))
    }
    /// Non-consuming, point-in-time health of the registration transport.
    pub fn health(&self) -> Result<(), ClientError> {
        self.live.check()
    }
    pub fn address(&self) -> Option<&str> {
        self.connection
            .as_ref()
            .map(|_| self.registration.address.as_str())
    }
    pub fn node(&self) -> Option<&str> {
        self.connection
            .as_ref()
            .map(|_| self.registration.node.as_str())
    }
    pub fn reply_ttl_secs(&self) -> Option<u64> {
        self.connection
            .as_ref()
            .and(self.registration.reply_ttl_secs)
    }
    pub fn idempotency_ttl_secs(&self) -> Option<u64> {
        self.connection
            .as_ref()
            .and(self.registration.idempotency_ttl_secs)
    }
    pub fn svc_queue_cap(&self) -> Option<usize> {
        self.connection
            .as_ref()
            .and(self.registration.svc_queue_cap)
    }
    /// Effective maximum message body length in BYTES (`--max-body` / `XMSG_MAX_BODY`),
    /// sourced from `state.max_body` enforced by `surface::send` and `surface::reply`,
    /// or `None` when disconnected or when an older daemon omitted the field.
    pub fn max_body_bytes(&self) -> Option<usize> {
        self.connection
            .as_ref()
            .and(self.registration.max_body_bytes)
    }

    pub fn max_attachment_bytes(&self) -> Option<usize> {
        self.connection
            .as_ref()
            .and(self.registration.max_attachment_bytes)
    }

    async fn service_exchange(
        &mut self,
        frame: SvcFrame,
        wait: Duration,
    ) -> Result<Value, ClientError> {
        // Taking ownership makes cancellation and timeout discard the partially read stream.
        let mut connection = self.connection.take().ok_or(ClientError::Disconnected)?;
        let response = timeout(wait, connection.exchange(&frame))
            .await
            .map_err(|_| ClientError::Timeout)??;
        self.connection = Some(connection);
        Ok(response)
    }

    pub async fn poll(&mut self, wait_secs: u64) -> Result<Option<Delivery>, ClientError> {
        if wait_secs > 60 {
            return Err(ClientError::Configuration);
        }
        let wait = self
            .options
            .operation_timeout
            .checked_add(Duration::from_secs(wait_secs))
            .ok_or(ClientError::Configuration)?;
        let response = self
            .service_exchange(
                SvcFrame::Poll {
                    wait_secs: Some(wait_secs),
                },
                wait,
            )
            .await?;
        let parsed: ServiceResponse = match serde_json::from_value(response) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.connection = None;
                return Err(ClientError::Protocol);
            }
        };
        match parsed {
            ServiceResponse::Timeout => Ok(None),
            ServiceResponse::Deliver(frame) => {
                if frame.message_id.is_empty()
                    || frame.origin.node.is_empty()
                    || (frame.origin.id.is_some() && frame.origin.service.is_some())
                {
                    self.connection = None;
                    return Err(ClientError::Protocol);
                }
                Ok(Some(Delivery(*frame)))
            }
        }
    }

    pub async fn ack(&mut self, message_id: &str) -> Result<(), ClientError> {
        let response = self
            .service_exchange(
                SvcFrame::Ack {
                    message_id: message_id.to_owned(),
                },
                self.options.operation_timeout,
            )
            .await?;
        if response.get("status").and_then(Value::as_str) != Some("ok") {
            self.connection = None;
            return Err(ClientError::Protocol);
        }
        Ok(())
    }

    pub fn agent_client(&self) -> AgentClient {
        AgentClient {
            options: self.options.clone(),
            leaf_binding: self
                .registration
                .registration_id
                .as_ref()
                .map(|id| (self.registration.address.clone(), id.clone())),
            live: self.live.clone(),
        }
    }
    pub async fn send(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<SendResult, ClientError> {
        self.agent_client().send(to, text, key).await
    }
    /// Sends text to an exact registered service at a qualified `name@node` address.
    pub async fn send_service(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<SendResult, ClientError> {
        self.agent_client().send_service(to, text, key).await
    }

    /// Sends text and staged attachment references to an exact registered service.
    pub async fn send_service_with_attachments(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Result<SendResult, ClientError> {
        self.agent_client()
            .send_service_with_attachments(to, text, key, attachments)
            .await
    }

    /// Sends text to an exact service with an exclusive Unix-seconds delivery deadline.
    pub async fn send_service_until(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
        expires_at: i64,
    ) -> Result<SendResult, ClientError> {
        self.agent_client()
            .send_service_until(to, text, key, expires_at)
            .await
    }

    pub async fn reply(
        &self,
        message_id: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<ReplyRecord, ClientError> {
        self.agent_client().reply(message_id, text, key).await
    }
    pub async fn list(&self, query: ListQuery) -> Result<ListResult, ClientError> {
        self.agent_client().list(query).await
    }
    pub async fn tag(
        &self,
        add: Option<String>,
        remove: Option<String>,
    ) -> Result<TagResult, ClientError> {
        self.agent_client().tag(add, remove).await
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum AttachmentRead {
    Ready(Value),
    Pending,
}

impl AgentClient {
    /// Non-consuming, point-in-time health shared with the registration owner.
    pub fn health(&self) -> Result<(), ClientError> {
        self.live.check()
    }

    async fn agent(&self, request: AgentFrame) -> Result<Value, ClientError> {
        let attachment_read = matches!(&request, AgentFrame::ReadAttachment { .. });
        self.health()?;
        let result = timeout(self.options.operation_timeout, async {
            let mut connection = Connection::connect(
                &self.options.agent_socket,
                &self.options,
                self.options.daemon_uid,
            )
            .await?;
            if let Some((address, registration_id)) = &self.leaf_binding {
                let binding = connection
                    .exchange(&serde_json::json!({
                        "action": "bind_service",
                        "registration_id": registration_id,
                        "name": self.options.service,
                    }))
                    .await?;
                if binding["status"] != "ok" {
                    return Err(ClientError::Protocol);
                }
                if binding["address"].as_str().ok_or(ClientError::Protocol)? != address {
                    return Err(ClientError::Peer);
                }
                self.health()?;
            }
            let result = connection.exchange(&request).await?;
            let status = result.get("status").and_then(Value::as_str);
            if status != Some("ok") && !(attachment_read && status == Some("pending")) {
                return Err(ClientError::Protocol);
            }
            Ok(result)
        })
        .await
        .map_err(|_| ClientError::Timeout)
        .and_then(|result| result);
        if result.is_err() {
            if let Err(ClientError::Disconnected) = self.health() {
                return Err(ClientError::Disconnected);
            }
        }
        result
    }

    pub async fn attach(&self, request: AttachRequest) -> Result<Value, ClientError> {
        self.agent(AgentFrame::Attach {
            schema_version: Some(SCHEMA_VERSION),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
            name: request.name,
            media_type: request.media_type,
            data: request.data,
            path: request.path,
            upload: request.upload,
            offset: request.offset,
            sha256: request.sha256,
        })
        .await
    }

    pub async fn read_attachment(
        &self,
        message_id: &str,
        index: usize,
        offset: usize,
        length: Option<usize>,
    ) -> Result<AttachmentRead, ClientError> {
        let result = self
            .agent(AgentFrame::ReadAttachment {
                schema_version: Some(SCHEMA_VERSION),
                as_agent: None,
                codex_session: None,
                codex_thread: None,
                codex_turn: None,
                message_id: message_id.to_owned(),
                index,
                offset: Some(offset),
                length,
            })
            .await?;
        match result.get("status").and_then(Value::as_str) {
            Some("ok") => Ok(AttachmentRead::Ready(result)),
            Some("pending") => Ok(AttachmentRead::Pending),
            _ => Err(ClientError::Protocol),
        }
    }

    pub async fn send(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<SendResult, ClientError> {
        self.send_with_attachments(to, text, key, &[]).await
    }

    /// Sends text to `name@node`, refusing instance-label fallback and unsupported peers.
    pub async fn send_service(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<SendResult, ClientError> {
        self.send_service_with_attachments(to, text, key, &[]).await
    }

    /// Sends text and staged attachment references to an exact registered service.
    pub async fn send_service_with_attachments(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Result<SendResult, ClientError> {
        self.send_service_inner(to, text, key, attachments, None)
            .await
    }

    /// Sends text to an exact service with an exclusive Unix-seconds delivery deadline.
    /// The deadline must be at most an hour ahead and stay fixed on keyed retries.
    pub async fn send_service_until(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
        expires_at: i64,
    ) -> Result<SendResult, ClientError> {
        self.send_service_inner(to, text, key, &[], Some(expires_at))
            .await
    }

    async fn send_service_inner(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
        attachments: &[AttachmentRef],
        expires_at: Option<i64>,
    ) -> Result<SendResult, ClientError> {
        self.send_frame(AgentFrame::SendService {
            expires_at,
            attachments: attachments.to_vec(),
            schema_version: Some(SCHEMA_VERSION),
            to: to.to_owned(),
            text: text.to_owned(),
            idempotency_key: key.map(str::to_owned),
        })
        .await
    }

    pub async fn send_with_attachments(
        &self,
        to: &str,
        text: &str,
        key: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Result<SendResult, ClientError> {
        self.send_frame(AgentFrame::Send {
            awaits_reply: false,
            schema_version: Some(SCHEMA_VERSION),
            to: to.to_owned(),
            text: text.to_owned(),
            attachments: attachments.to_vec(),
            idempotency_key: key.map(str::to_owned),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        })
        .await
    }

    async fn send_frame(&self, frame: AgentFrame) -> Result<SendResult, ClientError> {
        let mut value = self.agent(frame).await?;
        value
            .as_object_mut()
            .ok_or(ClientError::Protocol)?
            .remove("status");
        serde_json::from_value(value).map_err(|_| ClientError::Protocol)
    }

    pub async fn reply(
        &self,
        message_id: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<ReplyRecord, ClientError> {
        self.reply_with_attachments(message_id, text, key, &[])
            .await
    }

    pub async fn reply_with_attachments(
        &self,
        message_id: &str,
        text: &str,
        key: Option<&str>,
        attachments: &[AttachmentRef],
    ) -> Result<ReplyRecord, ClientError> {
        let reply = self
            .reply_value(message_id, text, key, attachments, false)
            .await?;
        serde_json::from_value(reply).map_err(|_| ClientError::Protocol)
    }

    pub async fn complete_brief(
        &self,
        message_id: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<Value, ClientError> {
        if !message_id
            .strip_prefix("team-brief-")
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ClientError::Configuration);
        }
        let reply = self.reply_value(message_id, text, key, &[], true).await?;
        if reply["pushOutcome"] != "stored" || reply["reply_id"].as_str().is_none_or(str::is_empty)
        {
            return Err(ClientError::Protocol);
        }
        Ok(reply)
    }

    async fn reply_value(
        &self,
        message_id: &str,
        text: &str,
        key: Option<&str>,
        attachments: &[AttachmentRef],
        completes: bool,
    ) -> Result<Value, ClientError> {
        let response = self
            .agent(AgentFrame::Reply {
                completes,
                schema_version: Some(SCHEMA_VERSION),
                message_id: message_id.to_owned(),
                text: text.to_owned(),
                attachments: attachments.to_vec(),
                idempotency_key: key.map(str::to_owned),
                as_agent: None,
                codex_session: None,
                codex_thread: None,
                codex_turn: None,
            })
            .await?;
        response.get("reply").cloned().ok_or(ClientError::Protocol)
    }

    pub async fn list(&self, query: ListQuery) -> Result<ListResult, ClientError> {
        let mut value = self
            .agent(AgentFrame::List {
                schema_version: Some(SCHEMA_VERSION),
                name: query.name,
                node: query.node,
                kind: query.kind,
                status: query.status,
                within: query.within,
                limit: query.limit,
                tag: query.tag,
                label_details: None,
                as_agent: None,
                codex_session: None,
                codex_thread: None,
                codex_turn: None,
            })
            .await?;
        value
            .as_object_mut()
            .ok_or(ClientError::Protocol)?
            .remove("status");
        serde_json::from_value(value).map_err(|_| ClientError::Protocol)
    }

    pub async fn tag(
        &self,
        add: Option<String>,
        remove: Option<String>,
    ) -> Result<TagResult, ClientError> {
        let mut value = self
            .agent(AgentFrame::Tag {
                schema_version: Some(SCHEMA_VERSION),
                add,
                remove,
                session_id: None,
                as_agent: None,
                codex_session: None,
                codex_thread: None,
                codex_turn: None,
            })
            .await?;
        value
            .as_object_mut()
            .ok_or(ClientError::Protocol)?
            .remove("status");
        serde_json::from_value(value).map_err(|_| ClientError::Protocol)
    }
}

#[cfg(test)]
mod feature_tests {
    #[test]
    #[ignore = "client-only CI explicitly executes this feature-leak sentinel"]
    fn no_daemon() {
        #[cfg(feature = "daemon")]
        panic!("daemon leaked into client-only tests");
    }
}
