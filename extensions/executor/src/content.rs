use crate::{
    framing::{RequestId, MAX_FRAME_BYTES},
    membership::{ContentOperation, ContentProxy, ContentStore, ProxyBinding, SharedContentStore},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io::{self, BufRead, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixListener as StdListener,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::watch,
};
use xmsg::client::{AgentClient, ClientError, ClientOptions, ListQuery};

const PREAMBLE: &[u8] = b"XMSG-EXECUTOR-CONTENT/1\n";
const REGISTRATION_BACKOFF_INITIAL: Duration = Duration::from_millis(250);
const REGISTRATION_BACKOFF_MAX: Duration = Duration::from_secs(30);
const REGISTRATION_SOCKET_SCAN: Duration = Duration::from_millis(250);
const SDK_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_WORKERS: usize = 4;
const MAX_TEXT_BYTES: usize = 64 * 1024;
const PROTOCOL: &str = "2025-06-18";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusConfig {
    pub node: String,
    pub register_socket: PathBuf,
    pub agent_socket: PathBuf,
    #[serde(default)]
    pub auto_input: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmsg_executable: Option<crate::runtime_config::PinnedExecutable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_socket: Option<PathBuf>,
}
impl BusConfig {
    pub fn validate(&self) -> Result<(), ContentError> {
        if self.node.is_empty()
            || self.node.len() > 256
            || self.node.chars().any(char::is_control)
            || !self.register_socket.is_absolute()
            || !self.agent_socket.is_absolute()
            || self.register_socket == self.agent_socket
            || self.list_socket.as_ref().is_some_and(|p| {
                !p.is_absolute() || p == &self.register_socket || p == &self.agent_socket
            })
        {
            return Err(ContentError::Configuration);
        }
        Ok(())
    }
    pub(crate) fn client_options(&self) -> Result<ClientOptions, ContentError> {
        self.validate()?;
        Ok(ClientOptions {
            register_socket: self.register_socket.clone(),
            agent_socket: self.agent_socket.clone(),
            max_frame_bytes: MAX_FRAME_BYTES,
            operation_timeout: SDK_TIMEOUT,
            service: String::new(),
            expected_node: Some(self.node.clone()),
            daemon_uid: xmsg::client::current_uid(),
        })
    }
    pub(crate) fn mcp_env_pairs(&self) -> Vec<(&'static str, &Path)> {
        let mut pairs = vec![
            ("XMSG_AGENT_SOCK", self.agent_socket.as_path()),
            ("XMSG_REGISTER_SOCK", self.register_socket.as_path()),
        ];
        if let Some(list_socket) = &self.list_socket {
            pairs.push(("XMSG_HTTP_SOCK", list_socket.as_path()));
        }
        pairs
    }
    pub(crate) fn mcp_env_json(&self) -> Vec<serde_json::Value> {
        self.mcp_env_pairs()
            .into_iter()
            .filter_map(|(name, path)| {
                path.to_str()
                    .map(|value| serde_json::json!({"name": name, "value": value}))
            })
            .collect()
    }
}

pub(crate) fn codex_mcp_env_args(bus: &BusConfig) -> Vec<String> {
    let mut args = Vec::new();
    for (name, path) in bus.mcp_env_pairs() {
        let Some(value) = path.to_str() else {
            continue;
        };
        if let Ok(toml_literal) = serde_json::to_string(value) {
            args.push("-c".into());
            args.push(format!("mcp_servers.xmsg.env.{name}={toml_literal}"));
        }
    }
    args
}

#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    #[error("invalid content bridge configuration")]
    Configuration,
    #[error("untrusted content socket")]
    Peer,
    #[error("content transport failed")]
    Io(#[from] io::Error),
    #[error("content frame invalid or exceeds limit")]
    Frame,
    #[error("content bus unavailable")]
    Bus,
    #[error("content service shutdown is uncertain")]
    ShutdownUnknown,
}

/// An executor-originated pointer message, sent once on the teammate's bus client.
struct Notice {
    to: String,
    text: String,
    key: String,
    outcome: mpsc::SyncSender<crate::approval::NoticeOutcome>,
}

pub(crate) struct BriefClaim {
    pub(crate) deadline: std::time::Instant,
    pub(crate) result:
        tokio::sync::oneshot::Receiver<Result<xmsg::client::ExecutorBriefOutcome, ClientError>>,
    registration: watch::Receiver<Option<Registration>>,
    client: AgentClient,
}

impl BriefClaim {
    pub(crate) fn current(&self) -> bool {
        std::time::Instant::now() < self.deadline
            && matches!(self.registration.has_changed(), Ok(false))
            && self.client.health().is_ok()
    }
}

struct Registration {
    transport: Option<(AgentClient, tokio::runtime::Handle, ClientOptions)>,
    address: String,
    notices: mpsc::SyncSender<Notice>,
}

pub(crate) struct ContentServiceHandle {
    stop: Arc<AtomicBool>,
    config: watch::Sender<BusConfig>,
    registration: watch::Receiver<Option<Registration>>,
    refusal: watch::Receiver<Option<crate::protocol::RegistrationReport>>,
    done: mpsc::Receiver<()>,
    thread: Option<thread::JoinHandle<()>>,
}
impl ContentServiceHandle {
    pub(crate) fn update_bus(&self, new_config: BusConfig) {
        if new_config.validate().is_ok() && *self.config.borrow() != new_config {
            let _ = self.config.send(new_config);
        }
    }
    pub(crate) fn claim_brief(
        &self,
        request: xmsg::client::ExecutorBriefRequest,
        service: String,
        deadline: std::time::Instant,
    ) -> Option<BriefClaim> {
        let mut registration = self.registration.clone();
        let (client, runtime, mut options) = registration
            .borrow_and_update()
            .as_ref()?
            .transport
            .clone()?;
        client.health().ok()?;
        options.operation_timeout = options
            .operation_timeout
            .min(deadline.checked_duration_since(std::time::Instant::now())?);
        let (send, result) = tokio::sync::oneshot::channel();
        runtime.spawn(async move {
            let outcome =
                xmsg::client::materialize_executor_service_brief(&options, &request, &service)
                    .await;
            let _ = send.send(outcome);
        });
        Some(BriefClaim {
            deadline,
            result,
            registration,
            client,
        })
    }

    pub(crate) fn registered_address(&self) -> Option<String> {
        if self.registration.has_changed().is_err() {
            return None;
        }
        self.registration
            .borrow()
            .as_ref()
            .map(|live| live.address.clone())
    }
    /// Why the last registration attempt failed; `None` once one succeeds.
    pub(crate) fn registration_refusal(&self) -> Option<crate::protocol::RegistrationReport> {
        self.refusal.borrow().clone()
    }
    /// One bounded send attempt; the caller waits at most one SDK deadline and a margin.
    pub(crate) fn notify(&self, to: &str, text: &str, key: &str) -> crate::approval::NoticeOutcome {
        let (outcome, received) = mpsc::sync_channel(1);
        let notice = Notice {
            to: to.into(),
            text: text.into(),
            key: key.into(),
            outcome,
        };
        let notices = self.wait_for_notices(SDK_TIMEOUT);
        if notices.is_none_or(|notices| notices.try_send(notice).is_err()) {
            return crate::approval::NoticeOutcome::BusUnavailable;
        }
        received
            .recv_timeout(SDK_TIMEOUT + Duration::from_millis(500))
            .unwrap_or(crate::approval::NoticeOutcome::Unknown)
    }

    fn wait_for_notices(&self, bound: Duration) -> Option<mpsc::SyncSender<Notice>> {
        let deadline = std::time::Instant::now() + bound;
        loop {
            if let Some(live) = self.registration.borrow().as_ref() {
                return Some(live.notices.clone());
            }
            if self.stop.load(Ordering::Acquire)
                || self.registration.has_changed().is_err()
                || self.refusal.borrow().is_some()
                || std::time::Instant::now() >= deadline
            {
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    pub(crate) fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
    pub(crate) fn shutdown(&mut self, bound: Duration) -> Result<(), ContentError> {
        self.request_stop();
        self.done
            .recv_timeout(bound)
            .map_err(|_| ContentError::ShutdownUnknown)?;
        if let Some(handle) = self.thread.take() {
            handle.join().map_err(|_| ContentError::ShutdownUnknown)?;
        }
        Ok(())
    }
}
impl Drop for ContentServiceHandle {
    fn drop(&mut self) {
        self.request_stop();
    }
}

pub(crate) fn start_content_service<S: ContentStore + Send + 'static>(
    config: BusConfig,
    binding: ProxyBinding,
    store: S,
    listener: StdListener,
) -> Result<ContentServiceHandle, ContentError> {
    config.validate()?;
    let socket = listener
        .local_addr()?
        .as_pathname()
        .ok_or(ContentError::Configuration)?
        .to_owned();
    if socket == config.register_socket || socket == config.agent_socket {
        return Err(ContentError::Configuration);
    }
    private_socket(&socket)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let running = stop.clone();
    let (config_tx, config_rx) = watch::channel(config);
    let (registration_tx, registration) = watch::channel(None);
    let (refusal_tx, refusal) = watch::channel(None);
    let (done_tx, done) = mpsc::sync_channel(1);
    let handle = thread::Builder::new()
        .name("executor-content".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(runtime) = runtime {
                let _ = runtime.block_on(run_content_service(
                    config_rx,
                    binding,
                    store,
                    listener,
                    running,
                    registration_tx,
                    refusal_tx,
                ));
            }
            let _ = done_tx.try_send(());
        })?;
    Ok(ContentServiceHandle {
        stop,
        config: config_tx,
        registration,
        refusal,
        done,
        thread: Some(handle),
    })
}

#[derive(PartialEq, Eq)]
struct RegistrationSocket {
    device: u64,
    inode: u64,
    changed: (i64, i64),
}

impl RegistrationSocket {
    async fn observe(path: &Path, uid: u32) -> Option<Self> {
        let metadata = tokio::fs::symlink_metadata(path).await.ok()?;
        if !metadata.file_type().is_socket() || metadata.uid() != uid {
            return None;
        }
        Some(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

async fn wait_for_replacement_socket(path: &Path, uid: u32, before: Option<RegistrationSocket>) {
    loop {
        if RegistrationSocket::observe(path, uid)
            .await
            .is_some_and(|current| Some(current) != before)
        {
            return;
        }
        tokio::time::sleep(REGISTRATION_SOCKET_SCAN).await;
    }
}

async fn run_content_service<S: ContentStore + Send + 'static>(
    mut config_rx: watch::Receiver<BusConfig>,
    binding: ProxyBinding,
    store: S,
    listener: StdListener,
    stop: Arc<AtomicBool>,
    registration: watch::Sender<Option<Registration>>,
    refusal: watch::Sender<Option<crate::protocol::RegistrationReport>>,
) -> Result<(), ContentError> {
    let store = SharedContentStore::new(store);
    let listener = UnixListener::from_std(listener)?;
    let mut backoff =
        xmsg::backoff::Backoff::new(REGISTRATION_BACKOFF_INITIAL, REGISTRATION_BACKOFF_MAX);
    while !stop.load(Ordering::Acquire) {
        let current_config = config_rx.borrow_and_update().clone();
        let options = current_config.client_options()?;
        // Sample before connecting so a replacement during the attempt still wakes recovery.
        let socket =
            RegistrationSocket::observe(&options.register_socket, options.daemon_uid).await;
        let uid = options.daemon_uid;
        let attempt = ContentProxy::register(options.clone(), binding.clone()).await;
        let watch_socket = match &attempt {
            Ok(_) => true,
            Err(crate::membership::MembershipError::Transport(error)) => {
                classify_client_error(error) == RegistrationRetry::TransientTransport
            }
            Err(_) => false,
        };
        refusal.send_replace(attempt.as_ref().err().map(registration_report));
        match attempt {
            Ok(proxy) => {
                let (notices, notice_rx) = mpsc::sync_channel(crate::approval::MAX_NOTIFY);
                registration.send_replace(Some(Registration {
                    transport: proxy
                        .agent_client()
                        .ok()
                        .map(|client| (client, tokio::runtime::Handle::current(), options)),
                    address: proxy.address().to_owned(),
                    notices,
                }));
                let had_traffic = serve_registration(
                    &mut config_rx,
                    &binding,
                    &store,
                    &listener,
                    &stop,
                    proxy,
                    notice_rx,
                )
                .await;
                registration.send_replace(None);
                if had_traffic {
                    backoff.reset();
                }
            }
            Err(ref error) if is_terminal_authority_registration_error(error) => {
                break;
            }
            Err(_) => {}
        }
        if !stop.load(Ordering::Acquire) && !config_rx.has_changed().unwrap_or(false) {
            let delay = backoff.delay();
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = wait_for_replacement_socket(&current_config.register_socket, uid, socket),
                    if watch_socket =>
                {
                    backoff.reset();
                }
                _ = config_rx.changed() => {
                    backoff.reset();
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistrationRetry {
    TerminalAuthority,
    TransientRefused,
    TransientTransport,
}

pub(crate) fn is_retryable_refusal(code: &str) -> bool {
    matches!(
        code,
        "unavailable"
            | "service_unavailable"
            | "inbox_unavailable"
            | "inbox_timeout"
            | "peer_unreachable"
            | "rate_limited"
            | "peer_mailbox_full"
            | "credentials_stale"
            | "internal"
            | "process_already_registered"
    )
}

pub(crate) fn classify_client_error(error: &xmsg::client::ClientError) -> RegistrationRetry {
    match error {
        xmsg::client::ClientError::Configuration | xmsg::client::ClientError::Peer => {
            RegistrationRetry::TerminalAuthority
        }
        xmsg::client::ClientError::Refused { code } => {
            if is_retryable_refusal(code) {
                RegistrationRetry::TransientRefused
            } else {
                RegistrationRetry::TerminalAuthority
            }
        }
        _ => RegistrationRetry::TransientTransport,
    }
}

fn is_terminal_authority_registration_error(error: &crate::membership::MembershipError) -> bool {
    match error {
        crate::membership::MembershipError::InvalidBinding => true,
        crate::membership::MembershipError::Transport(client_err) => {
            classify_client_error(client_err) == RegistrationRetry::TerminalAuthority
        }
        _ => false,
    }
}

/// A failed registration as Status reports it: the daemon's own refusal code, or why it could not
/// be asked. The code is a short token; no daemon detail text is kept.
fn registration_report(
    error: &crate::membership::MembershipError,
) -> crate::protocol::RegistrationReport {
    use crate::membership::MembershipError;
    use crate::protocol::{RegistrationReport, RegistrationState};
    use xmsg::client::ClientError;
    let (state, code) = match error {
        MembershipError::Transport(ClientError::Refused { code }) => {
            (RegistrationState::Refused, code.as_str())
        }
        MembershipError::Transport(ClientError::Timeout) => {
            (RegistrationState::Unavailable, "timeout")
        }
        MembershipError::Transport(ClientError::Peer) => {
            (RegistrationState::Unavailable, "untrusted_socket")
        }
        MembershipError::Transport(ClientError::Protocol) => {
            (RegistrationState::Unavailable, "protocol")
        }
        MembershipError::InvalidBinding => (RegistrationState::Refused, "invalid_binding"),
        _ => (RegistrationState::Unavailable, "transport"),
    };
    RegistrationReport {
        state,
        code: code.to_owned(),
    }
}

async fn serve_registration<S: ContentStore + Send + 'static>(
    config_rx: &mut watch::Receiver<BusConfig>,
    binding: &ProxyBinding,
    store: &SharedContentStore<S>,
    listener: &UnixListener,
    stop: &Arc<AtomicBool>,
    mut proxy: ContentProxy,
    notices: mpsc::Receiver<Notice>,
) -> bool {
    let Ok(bus) = proxy.agent_client() else {
        return false;
    };
    let had_traffic = Arc::new(AtomicBool::new(false));
    let mut input_task = None;
    let retained_proxy;
    if config_rx.borrow().auto_input {
        let input_stop = stop.clone();
        let mut input_store = store.clone();
        let input_traffic = had_traffic.clone();
        input_task = Some(tokio::spawn(async move {
            while !input_stop.load(Ordering::Acquire) {
                let outcome = proxy
                    .receive_once(&mut input_store, 0)
                    .await
                    .map_err(|_| ContentError::Bus)?;
                if matches!(
                    outcome,
                    crate::membership::ReceiveOutcome::Acknowledged { .. }
                ) {
                    input_traffic.store(true, Ordering::Release);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok::<(), ContentError>(())
        }));
        retained_proxy = None;
    } else {
        retained_proxy = Some(proxy);
    }
    let mut workers = Vec::<tokio::task::JoinHandle<()>>::new();
    while !stop.load(Ordering::Acquire) {
        if config_rx.has_changed().unwrap_or(false)
            || bus.health().is_err()
            || input_task.as_ref().is_some_and(|task| task.is_finished())
        {
            break;
        }
        workers.retain(|worker| !worker.is_finished());
        while let Ok(notice) = notices.try_recv() {
            let client = bus.clone();
            let notice_traffic = had_traffic.clone();
            workers.push(tokio::spawn(async move {
                let sent = tokio::time::timeout(
                    SDK_TIMEOUT,
                    AgentClient::send(&client, &notice.to, &notice.text, Some(&notice.key)),
                )
                .await;
                let _ = notice.outcome.try_send(match sent {
                    Ok(Ok(_)) => {
                        notice_traffic.store(true, Ordering::Release);
                        crate::approval::NoticeOutcome::Sent
                    }
                    Ok(Err(ClientError::Timeout)) | Err(_) => {
                        crate::approval::NoticeOutcome::Unknown
                    }
                    Ok(Err(_)) => crate::approval::NoticeOutcome::BusUnavailable,
                });
            }));
        }
        match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
            Ok(Ok((stream, _))) if workers.len() < MAX_WORKERS => {
                let client = bus.clone();
                let bound = binding.clone();
                let mut gate = store.clone();
                let conn_traffic = had_traffic.clone();
                workers.push(tokio::spawn(async move {
                    if let Ok(Ok(())) = tokio::time::timeout(
                        REQUEST_TIMEOUT,
                        serve_connection(stream, &client, &bound, &mut gate),
                    )
                    .await
                    {
                        conn_traffic.store(true, Ordering::Release);
                    }
                }));
            }
            Ok(Err(_)) => break,
            _ => {}
        }
    }
    for worker in workers {
        worker.abort();
    }
    if let Some(task) = input_task {
        task.abort();
        let _ = task.await;
    }
    drop(retained_proxy);
    had_traffic.load(Ordering::Acquire)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "tool",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ContentCall {
    List(ListArgs),
    Send(SendArgs),
    Reply(ReplyArgs),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    name: Option<String>,
    node: Option<String>,
    kind: Option<String>,
    status: Option<String>,
    within: Option<u64>,
    #[serde(default = "default_limit")]
    limit: u16,
}
fn default_limit() -> u16 {
    50
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SendArgs {
    to: String,
    text: String,
    request_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyArgs {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    completes: bool,
    message_id: String,
    text: String,
    request_id: String,
}
impl ContentCall {
    fn validate(&self) -> Result<(), ContentError> {
        fn token(value: &str) -> bool {
            !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
        }
        fn key(value: &str) -> bool {
            token(value) && value.len() <= 128
        }
        match self {
            Self::List(args) => {
                if !(1..=500).contains(&args.limit)
                    || [&args.name, &args.node]
                        .iter()
                        .any(|v| v.as_ref().is_some_and(|s| !token(s)))
                    || args
                        .kind
                        .as_ref()
                        .is_some_and(|s| !matches!(s.as_str(), "service" | "instance" | "subagent"))
                    || args
                        .status
                        .as_ref()
                        .is_some_and(|s| !matches!(s.as_str(), "live" | "inactive"))
                {
                    return Err(ContentError::Frame);
                }
            }
            Self::Send(args) => {
                if !token(&args.to) || !key(&args.request_id) || args.text.len() > MAX_TEXT_BYTES {
                    return Err(ContentError::Frame);
                }
            }
            Self::Reply(args) => {
                if args.completes != args.message_id.starts_with("team-brief-")
                    || !token(&args.message_id)
                    || !key(&args.request_id)
                    || args.text.len() > MAX_TEXT_BYTES
                {
                    return Err(ContentError::Frame);
                }
            }
        }
        Ok(())
    }
}
trait TextBus: Sync {
    fn list(&self, args: &ListArgs) -> impl Future<Output = Result<Value, ClientError>> + Send;
    fn send(
        &self,
        args: &SendArgs,
        key: &str,
    ) -> impl Future<Output = Result<Value, ClientError>> + Send;
    fn reply(
        &self,
        args: &ReplyArgs,
        key: &str,
    ) -> impl Future<Output = Result<Value, ClientError>> + Send;
}
impl TextBus for AgentClient {
    async fn list(&self, a: &ListArgs) -> Result<Value, ClientError> {
        serde_json::to_value(
            AgentClient::list(
                self,
                ListQuery {
                    tag: None,
                    name: a.name.clone(),
                    node: a.node.clone(),
                    kind: a.kind.clone(),
                    status: a.status.clone(),
                    within: a.within,
                    limit: Some(usize::from(a.limit)),
                },
            )
            .await?,
        )
        .map_err(|_| ClientError::Protocol)
    }
    async fn send(&self, a: &SendArgs, key: &str) -> Result<Value, ClientError> {
        serde_json::to_value(AgentClient::send(self, &a.to, &a.text, Some(key)).await?)
            .map_err(|_| ClientError::Protocol)
    }
    async fn reply(&self, a: &ReplyArgs, key: &str) -> Result<Value, ClientError> {
        if a.completes {
            return AgentClient::complete_brief(self, &a.message_id, &a.text, Some(key)).await;
        }
        serde_json::to_value(AgentClient::reply(self, &a.message_id, &a.text, Some(key)).await?)
            .map_err(|_| ClientError::Protocol)
    }
}
fn idempotency_key(binding: &ProxyBinding, request_id: &str) -> String {
    let bytes = serde_json::to_vec(&(
        "executor-content-v1",
        binding.session_id(),
        binding.generation(),
        request_id,
    ))
    .expect("fixed tuple serializes");
    hex::encode(Sha256::digest(bytes))
}
async fn dispatch(
    bus: &impl TextBus,
    binding: &ProxyBinding,
    call: &ContentCall,
    store: &mut (impl ContentStore + Send),
) -> Value {
    if call.validate().is_err() {
        return json!({"ok":false,"error":"invalid_content_call"});
    }
    let (kind, request_key) = match call {
        ContentCall::List(_) => {
            let mut random = [0u8; 16];
            if getrandom::fill(&mut random).is_err() {
                return json!({"ok":false,"error":"content_effect_denied"});
            }
            (
                ContentOperation::List,
                idempotency_key(binding, &format!("list:{}", hex::encode(random))),
            )
        }
        ContentCall::Send(args) => (
            ContentOperation::Send,
            idempotency_key(binding, &args.request_id),
        ),
        ContentCall::Reply(args) => (
            ContentOperation::Reply,
            idempotency_key(binding, &args.request_id),
        ),
    };
    if store.admit_outgoing(binding, kind, &request_key).is_err() {
        return json!({"ok":false,"error":"content_effect_denied"});
    }
    let operation = async {
        match call {
            ContentCall::List(a) => bus.list(a).await,
            ContentCall::Send(a) => bus.send(a, &request_key).await,
            ContentCall::Reply(a) => bus.reply(a, &request_key).await,
        }
    };
    match tokio::time::timeout(SDK_TIMEOUT, operation).await {
        Ok(Ok(result)) => json!({"ok":true,"result":result}),
        Ok(Err(ClientError::Timeout)) | Err(_) => {
            json!({"ok":false,"error":"content_submission_unknown"})
        }
        Ok(Err(_)) => json!({"ok":false,"error":"content_bus_unavailable"}),
    }
}
async fn read_async_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    limit: usize,
) -> Result<Vec<u8>, ContentError> {
    let mut line = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if line.len() > limit || line.last() != Some(&b'\n') {
        return Err(ContentError::Frame);
    }
    Ok(line)
}
async fn serve_connection(
    stream: UnixStream,
    bus: &impl TextBus,
    binding: &ProxyBinding,
    store: &mut (impl ContentStore + Send),
) -> Result<(), ContentError> {
    if stream.peer_cred()?.uid() != xmsg::client::current_uid() {
        return Err(ContentError::Peer);
    }
    let mut reader = BufReader::new(stream);
    if read_async_line(&mut reader, PREAMBLE.len()).await? != PREAMBLE {
        return Err(ContentError::Frame);
    }
    reader.get_mut().write_all(PREAMBLE).await?;
    let bytes = read_async_line(&mut reader, MAX_FRAME_BYTES).await?;
    let response = match serde_json::from_slice::<ContentCall>(&bytes) {
        Ok(call) => dispatch(bus, binding, &call, store).await,
        Err(_) => json!({"ok":false,"error":"invalid_content_call"}),
    };
    let mut bytes = serde_json::to_vec(&response).map_err(|_| ContentError::Frame)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ContentError::Frame);
    }
    reader.get_mut().write_all(&bytes).await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpFrame {
    jsonrpc: String,
    #[serde(default)]
    id: IncomingId,
    method: String,
    params: Option<Box<RawValue>>,
}
#[derive(Default)]
enum IncomingId {
    #[default]
    Absent,
    Present(RequestId),
}
impl<'de> Deserialize<'de> for IncomingId {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        RequestId::deserialize(decoder).map(Self::Present)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolParams {
    name: String,
    // MCP makes `arguments` optional; omitted means `{}`, so tools with required arguments still refuse.
    #[serde(default = "empty_arguments")]
    arguments: Box<RawValue>,
    // Standard MCP request metadata (progressToken and the like); its values are never read, identity comes from the binding.
    #[serde(rename = "_meta", default)]
    meta: serde_json::Map<String, Value>,
}
fn empty_arguments() -> Box<RawValue> {
    RawValue::from_string("{}".into()).expect("static JSON object")
}
/// `_meta` keys that would claim identity or authority; a frame carrying one is refused, not trusted.
const META_CLAIMS: &[&str] = &[
    "as_agent",
    "from",
    "sender",
    "identity",
    "session",
    "session_id",
    "generation",
    "nonce",
    "owner",
    "approval",
    "lifecycle",
];
enum LocalAction {
    Response(Value),
    Forward { id: RequestId, call: ContentCall },
    Ignore,
}
fn rpc_error(id: RequestId, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn tool_result(id: RequestId, result: Value) -> Value {
    let error = result.get("ok").and_then(Value::as_bool) != Some(true);
    let text = if error {
        result
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("invalid_content_response")
            .to_owned()
    } else {
        result.get("result").unwrap_or(&Value::Null).to_string()
    };
    json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":text}],"isError":error}})
}
fn tool_definitions() -> Value {
    json!([
        {"name":"list","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"description":"List bus recipients; narrow filters or raise limit.","inputSchema":{"type":"object","properties":{"name":{"type":"string"},"node":{"type":"string"},"kind":{"enum":["service","instance","subagent"]},"status":{"enum":["live","inactive"]},"within":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50}},"additionalProperties":false}},
        {"name":"send","description":"Send text as this execution's ordinary bus service.","inputSchema":{"type":"object","properties":{"to":{"type":"string"},"text":{"type":"string","maxLength":65536},"request_id":{"type":"string","maxLength":128}},"required":["to","text","request_id"],"additionalProperties":false}},
        {"name":"reply","description":"Reply as this execution. Set completes=true only for your original Teams brief.","inputSchema":{"type":"object","properties":{"completes":{"type":"boolean"},"message_id":{"type":"string"},"text":{"type":"string","maxLength":65536},"request_id":{"type":"string","maxLength":128}},"required":["message_id","text","request_id"],"additionalProperties":false}}
    ])
}
fn local_action(bytes: &[u8]) -> LocalAction {
    let frame = match serde_json::from_slice::<McpFrame>(bytes) {
        Ok(frame) => frame,
        Err(_) => {
            return LocalAction::Response(rpc_error(
                RequestId::Null(()),
                -32700,
                "invalid content MCP frame",
            ))
        }
    };
    let IncomingId::Present(id) = frame.id else {
        return LocalAction::Ignore;
    };
    if frame.jsonrpc != "2.0" {
        return LocalAction::Response(rpc_error(id, -32600, "invalid JSON-RPC version"));
    }
    match frame.method.as_str() {
        "notifications/initialized" | "notifications/cancelled" => LocalAction::Ignore,
        "initialize" => LocalAction::Response(
            json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":PROTOCOL,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"xmsg-executor-content","version":env!("CARGO_PKG_VERSION")}}}),
        ),
        "ping" => LocalAction::Response(json!({"jsonrpc":"2.0","id":id,"result":{}})),
        "tools/list" => LocalAction::Response(
            json!({"jsonrpc":"2.0","id":id,"result":{"tools":tool_definitions()}}),
        ),
        "tools/call" => {
            let parsed = frame
                .params
                .as_ref()
                .and_then(|p| serde_json::from_str::<ToolParams>(p.get()).ok())
                .filter(|p| !META_CLAIMS.iter().any(|claim| p.meta.contains_key(*claim)));
            let Some(params) = parsed else {
                return LocalAction::Response(rpc_error(
                    id,
                    -32602,
                    "invalid text-only tool arguments",
                ));
            };
            let parsed = match params.name.as_str() {
                "list" => {
                    serde_json::from_str::<ListArgs>(params.arguments.get()).map(ContentCall::List)
                }
                "send" => {
                    serde_json::from_str::<SendArgs>(params.arguments.get()).map(ContentCall::Send)
                }
                "reply" => serde_json::from_str::<ReplyArgs>(params.arguments.get())
                    .map(ContentCall::Reply),
                _ => return LocalAction::Response(rpc_error(id, -32601, "unknown content tool")),
            };
            match parsed {
                Ok(call) if call.validate().is_ok() => LocalAction::Forward { id, call },
                _ => {
                    LocalAction::Response(rpc_error(id, -32602, "invalid text-only tool arguments"))
                }
            }
        }
        _ => LocalAction::Response(rpc_error(id, -32601, "unknown content MCP method")),
    }
}
fn private_socket(socket: &Path) -> Result<(), ContentError> {
    let parent = socket.parent().ok_or(ContentError::Configuration)?;
    let dir = std::fs::symlink_metadata(parent)?;
    let entry = std::fs::symlink_metadata(socket)?;
    use std::os::unix::fs::FileTypeExt;
    let uid = xmsg::client::current_uid();
    if !dir.is_dir()
        || dir.uid() != uid
        || dir.mode() & 0o077 != 0
        || !entry.file_type().is_socket()
        || entry.uid() != uid
        || entry.mode() & 0o077 != 0
    {
        return Err(ContentError::Peer);
    }
    Ok(())
}
fn forward(socket: &Path, call: &ContentCall) -> Result<Value, ContentError> {
    private_socket(socket)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let mut stream = UnixStream::connect(socket).await?;
            if stream.peer_cred()?.uid() != xmsg::client::current_uid() {
                return Err(ContentError::Peer);
            }
            // The static preamble is a protocol discriminator, never an identity credential.
            stream.write_all(PREAMBLE).await?;
            let mut reader = BufReader::new(stream);
            if read_async_line(&mut reader, PREAMBLE.len()).await? != PREAMBLE {
                return Err(ContentError::Peer);
            }
            let mut request = serde_json::to_vec(call).map_err(|_| ContentError::Frame)?;
            request.push(b'\n');
            if request.len() > MAX_FRAME_BYTES {
                return Err(ContentError::Frame);
            }
            reader.get_mut().write_all(&request).await?;
            serde_json::from_slice(&read_async_line(&mut reader, MAX_FRAME_BYTES).await?)
                .map_err(|_| ContentError::Frame)
        })
        .await
        .map_err(|_| ContentError::Bus)?
    })
}
fn read_line(reader: &mut impl BufRead, limit: usize) -> Result<Vec<u8>, ContentError> {
    let mut line = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut line)?;
    if line.len() > limit || line.last() != Some(&b'\n') {
        return Err(ContentError::Frame);
    }
    Ok(line)
}
pub(crate) fn run_stdio(socket: &Path) -> Result<(), ContentError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_stdio_with(socket, stdin.lock(), stdout.lock())
}
fn run_stdio_with(
    socket: &Path,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), ContentError> {
    loop {
        if input.fill_buf()?.is_empty() {
            return Ok(());
        }
        let line = read_line(&mut input, MAX_FRAME_BYTES)?;
        let response = match local_action(&line) {
            LocalAction::Response(value) => Some(value),
            LocalAction::Ignore => None,
            LocalAction::Forward { id, call } => Some(tool_result(
                id,
                forward(socket, &call)
                    .unwrap_or_else(|_| json!({"ok":false,"error":"content_bus_unavailable"})),
            )),
        };
        if let Some(response) = response {
            let mut bytes = serde_json::to_vec(&response).map_err(|_| ContentError::Frame)?;
            bytes.push(b'\n');
            if bytes.len() > MAX_FRAME_BYTES {
                return Err(ContentError::Frame);
            }
            output.write_all(&bytes)?;
            output.flush()?;
        }
    }
}

#[cfg(test)]
#[path = "content_tests.rs"]
mod tests;
