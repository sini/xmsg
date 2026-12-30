use crate::{
    control::{ControlService, ErrorCode},
    execution::{ExecutionIdentity, ExecutionObservation, ExecutionState, LaunchLease},
    workspace::{
        OwnedWorkspaceIdentity, OwnerWorkspaceBinding, PreparedWorkspace, WorkspaceError,
        WorkspacePlan,
    },
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::os::unix::{fs::PermissionsExt, net::UnixListener};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

const MAX_CONTROL: usize = crate::framing::MAX_FRAME_BYTES;
#[derive(Debug, thiserror::Error)]
pub(crate) enum SupervisorError {
    #[error("backend unavailable")]
    BackendUnavailable,
    #[error("frame_too_large: WebSocket text frame is {bytes} bytes (limit {limit} bytes)")]
    FrameTooLarge { bytes: u64, limit: usize },
    #[error(transparent)]
    SystemdScope(#[from] SystemdScopeFailure),
    #[error("execution ownership is unknown")]
    Unknown,
    #[error("execution already has an owner")]
    Busy,
    #[error("supervisor protocol or identity mismatch")]
    Protocol,
    #[error("configure failed at {phase}: {detail}")]
    Configure { phase: &'static str, detail: String },
    #[error("unsupported native_mode")]
    UnsupportedNativeMode,
    #[error("unsafe owner runtime directory")]
    Directory,
    #[error("runtime socket path would be {bytes} bytes, over the {capacity}-byte {platform} Unix socket path limit (sun_path, including its terminating NUL); use a shorter runtime_root")]
    SocketPath {
        bytes: usize,
        capacity: usize,
        platform: &'static str,
    },
    #[error("supervisor I/O failed")]
    Io(#[from] std::io::Error),
    #[error("journal rejected execution: {0}")]
    Journal(#[from] ErrorCode),
    #[error("workspace refused execution: {0}")]
    Workspace(#[from] WorkspaceError),
}
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize, thiserror::Error,
)]
pub(crate) enum SystemdScopeFailure {
    #[error("systemd-run scope unit already exists")]
    UnitExists,
    #[error("systemd user manager is unavailable")]
    ManagerUnavailable,
    #[error("systemd-run refused to start the scope; see the local runtime log")]
    Refused,
    #[error("the tmux server is outside its configured systemd scope")]
    ServerOutsideScope,
}

impl SystemdScopeFailure {
    pub(crate) fn from_log(directory: &Path) -> Option<Self> {
        let log = crate::runtime_config::private_bytes(&directory.join(STDERR_LOG), MAX_STDERR_LOG)
            .ok()?;
        let log = String::from_utf8_lossy(&log).to_ascii_lowercase();
        if log.contains("already exists")
            || log.contains("was already loaded")
            || log.contains("file exists")
        {
            Some(Self::UnitExists)
        } else if log.contains("failed to connect to")
            && (log.contains("bus") || log.contains("manager"))
        {
            Some(Self::ManagerUnavailable)
        } else if !log.trim().is_empty() {
            Some(Self::Refused)
        } else {
            None
        }
    }
}

pub(crate) fn systemd_runtime_dir() -> std::ffi::OsString {
    std::env::var_os("XDG_RUNTIME_DIR")
        .unwrap_or_else(|| format!("/run/user/{}", xmsg::client::current_uid()).into())
}

#[derive(Clone)]
pub(crate) struct OwnerRuntimeConfig {
    root: PathBuf,
    workspace: Arc<OwnerWorkspaceBinding>,
    namespace_identity: Option<Vec<u8>>,
    private_parent: Option<PathBuf>,
    #[cfg(test)]
    pub(crate) fixture: Option<FixtureProgram>,
    #[cfg(test)]
    barrier: Option<FixtureBarrier>,
}
impl OwnerRuntimeConfig {
    pub(crate) fn new(
        root: PathBuf,
        workspace: Arc<OwnerWorkspaceBinding>,
    ) -> Result<Self, SupervisorError> {
        private_directory(&root)?;
        let root = root.canonicalize()?;
        Ok(Self {
            root,
            workspace,
            namespace_identity: None,
            private_parent: None,
            #[cfg(test)]
            fixture: None,
            #[cfg(test)]
            barrier: None,
        })
    }
    pub(crate) fn for_user(
        journal: &Path,
        workspace: Arc<OwnerWorkspaceBinding>,
    ) -> Result<Self, SupervisorError> {
        use sha2::{Digest, Sha256};
        let journal = journal.canonicalize()?;
        let metadata = fs::symlink_metadata(&journal)?;
        let identity = serde_json::to_vec(&(
            journal.as_os_str().as_bytes(),
            metadata.dev(),
            metadata.ino(),
            metadata.uid(),
        ))
        .map_err(|_| SupervisorError::Directory)?;
        let parent = user_runtime_parent()?;
        let private_parent =
            if cfg!(target_os = "linux") && std::env::var_os("XDG_RUNTIME_DIR").is_some() {
                Some(parent.clone())
            } else {
                None
            };
        let root = parent.join(format!(
            "xe-{}-{}",
            xmsg::client::current_uid(),
            hex::encode(&Sha256::digest(&identity)[..6])
        ));
        Ok(Self {
            root,
            workspace,
            namespace_identity: Some(identity),
            private_parent,
            #[cfg(test)]
            fixture: None,
            #[cfg(test)]
            barrier: None,
        })
    }
    fn ensure_root(&self) -> Result<(), SupervisorError> {
        let Some(identity) = &self.namespace_identity else {
            return private_directory(&self.root);
        };
        if let Some(parent) = &self.private_parent {
            private_directory(parent)?;
        }
        let created = match fs::DirBuilder::new().mode(0o700).create(&self.root) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(e.into()),
        };
        private_directory(&self.root)?;
        let marker = self.root.join("journal.identity");
        if created {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&marker)?;
            file.write_all(identity)?;
            file.sync_all()?;
        }
        let metadata = fs::symlink_metadata(&marker)?;
        if !metadata.is_file()
            || metadata.uid() != xmsg::client::current_uid()
            || metadata.mode() & 0o7777 != 0o600
            || fs::read(marker)? != *identity
        {
            return Err(SupervisorError::Directory);
        }
        Ok(())
    }
    fn program(
        &self,
        service: &ControlService,
        admission: i64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<TrustedProgram, SupervisorError> {
        #[cfg(test)]
        if let Some(p) = &self.fixture {
            return Ok(TrustedProgram {
                executable: p.executable.clone(),
                scoped: false,
                args: vec![
                    "--ignored".into(),
                    "--exact".into(),
                    "supervisor::tests::fixture_process_entrypoint".into(),
                    "--nocapture".into(),
                ],
                backend: if let Some(configuration) = &p.acp_configuration {
                    let policy = service
                        .journal
                        .lock()
                        .map_err(|_| ErrorCode::Storage)?
                        .runtime_policy
                        .clone()
                        .ok_or(SupervisorError::BackendUnavailable)?;
                    crate::runtime_process::Backend::Acp {
                        configuration: Box::new(configuration.clone()),
                        admission_id: admission,
                        load_native: None,
                        fixture_records: Some(policy.fixture_records()),
                    }
                } else {
                    crate::runtime_process::Backend::Fixture {
                        script: p.backend.clone(),
                        python: p.python.clone(),
                    }
                },
                // The python fixture backend answers at once; its fault tests keep the short wait.
                startup_timeout: p
                    .acp_configuration
                    .as_ref()
                    .map_or(Duration::from_secs(3), |c| c.startup_timeout()),
                onboarding_timeout: p
                    .acp_configuration
                    .as_ref()
                    .map_or(Duration::ZERO, |c| c.onboarding_timeout()),
                #[cfg(test)]
                accept_probe: p.accept_probe.clone(),
                environment: p
                    .acp_configuration
                    .as_ref()
                    .map(|c| c.launch_environment.snapshot())
                    .transpose()?,
            });
        }
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let policy = journal
            .runtime_policy
            .clone()
            .ok_or(SupervisorError::BackendUnavailable)?;
        drop(journal);
        let environment = policy.configuration.launch_environment.snapshot()?;
        let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let now = clock()?;
        let tx = journal
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let selected = crate::execution::revalidate_dispatch(&tx, admission, now)?;
        let configuration = crate::journal::config(&tx)?;
        policy.require(
            &selected,
            configuration.revision,
            now,
            crate::journal::runtime_disabled(&tx)?,
        )?;
        if policy.configuration.paths.runtime_root.canonicalize()? != self.root {
            return Err(SupervisorError::Directory);
        }
        let mut environment = environment;
        let scope = self.scope(&policy.configuration, &selected, admission)?;
        let scoped = scope.is_some();
        let (executable, args) = match scope {
            Some((scope, args)) => {
                // systemd-run reaches the user manager through the runtime directory.
                let runtime_dir = systemd_runtime_dir();
                environment.retain(|(name, _)| name != "XDG_RUNTIME_DIR");
                environment.push(("XDG_RUNTIME_DIR".into(), runtime_dir));
                (scope, args)
            }
            None => (std::env::current_exe()?, vec!["runtime".into()]),
        };
        Ok(TrustedProgram {
            executable,
            scoped,
            args,
            backend: crate::runtime_process::Backend::Acp {
                configuration: Box::new(policy.configuration.clone()),
                admission_id: admission,
                load_native: None,
                #[cfg(test)]
                fixture_records: Some(policy.fixture_records()),
            },
            startup_timeout: policy.configuration.startup_timeout(),
            onboarding_timeout: policy.configuration.onboarding_timeout(),
            #[cfg(test)]
            accept_probe: None,
            environment: Some(environment),
        })
    }
}
impl OwnerRuntimeConfig {
    /// For a multiplexer teammate with `systemd_run` configured: the pinned `systemd-run` and
    /// the arguments that start the runtime in its own transient user scope, so a restart of
    /// the executor service does not end the runtime.
    fn scope(
        &self,
        configuration: &crate::runtime_config::RuntimeConfig,
        selected: &crate::capability::ResolvedDispatch,
        admission: i64,
    ) -> Result<Option<(PathBuf, Vec<String>)>, SupervisorError> {
        use sha2::{Digest, Sha256};
        let crate::protocol::EnvironmentBackend::Multiplexer { adapter } =
            selected.environment.backend
        else {
            return Ok(None);
        };
        let Some(scope) = &configuration.multiplexer(adapter)?.systemd_run else {
            return Ok(None);
        };
        scope.verify()?;
        let executor = std::env::current_exe()?;
        // One unit per runtime root and admission: two executors never share a name.
        let unit = format!(
            "--unit=xmsg-teammate-{}-a{admission}",
            hex::encode(&Sha256::digest(self.root.as_os_str().as_bytes())[..6])
        );
        Ok(Some((
            scope.path.clone(),
            vec![
                "--user".into(),
                "--scope".into(),
                "--quiet".into(),
                "--collect".into(),
                unit,
                "--".into(),
                executor
                    .to_str()
                    .ok_or(ErrorCode::InvalidConfiguration)?
                    .into(),
                "runtime".into(),
            ],
        )))
    }
}
fn user_runtime_parent() -> Result<PathBuf, SupervisorError> {
    #[cfg(target_os = "linux")]
    if let Some(root) = std::env::var_os("XDG_RUNTIME_DIR") {
        return checked_xdg_parent(Path::new(&root));
    }
    Ok(Path::new("/tmp").canonicalize()?)
}
#[cfg(any(target_os = "linux", test))]
fn checked_xdg_parent(root: &Path) -> Result<PathBuf, SupervisorError> {
    if !root.is_absolute() {
        return Err(SupervisorError::Directory);
    }
    private_directory(root)?;
    Ok(root.canonicalize()?)
}
pub(crate) fn validate_socket_path(socket: &Path) -> Result<(), SupervisorError> {
    let capacity = unsafe { std::mem::zeroed::<libc::sockaddr_un>() }
        .sun_path
        .len();
    let bytes = socket.as_os_str().as_bytes();
    if bytes.contains(&0) || bytes.len() >= capacity {
        return Err(SupervisorError::SocketPath {
            bytes: bytes.len(),
            capacity,
            platform: if cfg!(target_os = "macos") {
                "macOS"
            } else {
                std::env::consts::OS
            },
        });
    }
    Ok(())
}
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct FixtureProgram {
    pub(crate) executable: PathBuf,
    pub(crate) backend: PathBuf,
    pub(crate) python: PathBuf,
    pub(crate) accept_probe: Option<PathBuf>,
    pub(crate) acp_configuration: Option<crate::runtime_config::RuntimeConfig>,
}
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct FixtureBarrier {
    pub(crate) point: String,
    pub(crate) fd: RawFd,
}
struct TrustedProgram {
    executable: PathBuf,
    scoped: bool,
    args: Vec<String>,
    backend: crate::runtime_process::Backend,
    /// How long the launch waits for the runtime's ready report.
    startup_timeout: Duration,
    /// How much longer it waits once a terminal starter reports an owner onboarding screen.
    onboarding_timeout: Duration,
    environment: Option<Vec<(std::ffi::OsString, std::ffi::OsString)>>,
    #[cfg(test)]
    accept_probe: Option<PathBuf>,
}
fn private_directory(path: &Path) -> Result<(), SupervisorError> {
    let mut prefix = PathBuf::new();
    for part in path.components() {
        prefix.push(part.as_os_str());
        if fs::symlink_metadata(&prefix)?.file_type().is_symlink() {
            return Err(SupervisorError::Directory);
        }
    }
    let m = fs::symlink_metadata(path)?;
    if !private_directory_metadata(m.is_dir(), m.uid(), m.mode(), xmsg::client::current_uid()) {
        return Err(SupervisorError::Directory);
    }
    Ok(())
}
fn private_directory_metadata(is_dir: bool, uid: u32, mode: u32, expected_uid: u32) -> bool {
    is_dir && uid == expected_uid && mode & 0o7777 == 0o700
}
/// The supervisor's socket in its execution's runtime directory.
pub(crate) const SUPERVISOR_SOCKET: &str = "sup.sock";
/// Longest generation the runtime root is checked against up front (`u32::MAX`, ten digits);
/// a launch past it is still checked against its own socket path.
const CHECKED_GENERATION: u64 = u32::MAX as u64;

/// The per-execution directory under the runtime root: 16 hex digits of the session's hash and
/// the generation, short so the sockets under it fit `sun_path` from ordinary roots.
fn runtime_component(session: &str, generation: u64) -> String {
    format!("{}-{generation}", &component(session, generation)[..16])
}

/// The supervisor socket for an execution. A supervisor launched before the short layout keeps
/// its socket at the old path, which is used while it is the only one present.
pub(crate) fn supervisor_socket(root: &Path, session: &str, generation: u64) -> PathBuf {
    let socket = root
        .join(runtime_component(session, generation))
        .join(SUPERVISOR_SOCKET);
    let legacy = root
        .join(component(session, generation))
        .join("supervisor.sock");
    if fs::symlink_metadata(&socket).is_err() && fs::symlink_metadata(&legacy).is_ok() {
        return legacy;
    }
    socket
}

/// Refuses a runtime root under which the longest runtime socket (a checked generation's
/// supervisor socket) would not fit `sun_path`; the error names the limit and the length.
pub(crate) fn check_runtime_root(root: &Path) -> Result<(), SupervisorError> {
    validate_socket_path(
        &root
            .join(runtime_component("", CHECKED_GENERATION))
            .join(SUPERVISOR_SOCKET),
    )
}

fn component(session: &str, generation: u64) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "{}-{generation}",
        hex::encode(&Sha256::digest(session.as_bytes())[..12])
    )
}
struct ExecutionLock {
    file: File,
    directory: PathBuf,
}
impl ExecutionLock {
    fn acquire(root: &Path, session: &str, generation: u64) -> Result<Self, SupervisorError> {
        private_directory(root)?;
        let directory = root.join(runtime_component(session, generation));
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        };
        private_directory(&directory)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join("execution.lock"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(SupervisorError::Busy);
        }
        Ok(Self { file, directory })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisorHello {
    pub(crate) identity: ExecutionIdentity,
    pub(crate) event_cursor: u64,
    pub(crate) diagnostic_pid: u32,
    pub(crate) stopped: bool,
    pub(crate) running: bool,
    pub(crate) events: Vec<SupervisorEvent>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) compact_not_written: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisorEvent {
    pub(crate) cursor: u64,
    pub(crate) frame: serde_json::Value,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SupervisorRequest {
    Attach {
        identity: ExecutionIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bus: Option<crate::content::BusConfig>,
    },
    Stop {
        identity: ExecutionIdentity,
    },
    ReadEvents {
        identity: ExecutionIdentity,
        after: u64,
        max: u16,
    },
    SubmitNative {
        identity: ExecutionIdentity,
        admission_id: i64,
        transport_epoch: String,
    },
    SubmitDecision {
        identity: ExecutionIdentity,
        approval_id: String,
        transport_epoch: String,
    },
    /// The live form of a pending typed choice, answered from the runtime's driver only when the
    /// journal row is pending on this transport epoch with the driver's request digest.
    ReadChoice {
        identity: ExecutionIdentity,
        transport_epoch: String,
        choice_id: String,
    },
    /// Forwards a fenced `thread/compact/start` request through the supervisor to `managed_codex`.
    Compact {
        identity: ExecutionIdentity,
        thread_id: String,
        digest: String,
    },
}
/// The runtime's answer to `ReadChoice`; a refused read gets no reply at all.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisorChoice {
    pub(crate) identity: ExecutionIdentity,
    pub(crate) choice_id: String,
    pub(crate) form: crate::acp::form::Form,
}
/// How long the daemon waits for a runtime's `ReadChoice` answer before it reads `not_found`.
pub(crate) const CHOICE_READ_TIMEOUT: Duration = Duration::from_secs(3);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChildManifest {
    pub(crate) identity: ExecutionIdentity,
    pub(crate) socket: PathBuf,
    pub(crate) lock_fd: RawFd,
    pub(crate) startup_fd: RawFd,
    #[cfg(test)]
    accept_probe: Option<PathBuf>,
    pub(crate) max_wall_ms: u64,
    pub(crate) max_content_bytes: u32,
    pub(crate) workspace: PathBuf,
    pub(crate) backend: crate::runtime_process::Backend,
}
pub(crate) struct DeadlineIo<'a, T: AsRawFd> {
    inner: &'a mut T,
    expires: std::time::Instant,
    original_flags: i32,
    #[cfg(test)]
    fixture_write_deadline: Option<std::time::Instant>,
    #[cfg(test)]
    before_poll: Option<Box<dyn FnOnce() + Send>>,
}
impl<'a, T: AsRawFd> DeadlineIo<'a, T> {
    pub(crate) fn set_deadline(&mut self, expires: std::time::Instant) {
        self.expires = expires;
    }
    pub(crate) fn deadline(&self) -> std::time::Instant {
        self.expires
    }
    pub(crate) fn limit_to(&mut self, expires: std::time::Instant) {
        #[cfg(test)]
        let expires = self.fixture_write_deadline.unwrap_or(expires);
        self.expires = self.expires.min(expires);
    }
    pub(crate) fn new(inner: &'a mut T, expires: std::time::Instant) -> std::io::Result<Self> {
        let fd = inner.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            inner,
            expires,
            original_flags: flags,
            #[cfg(test)]
            fixture_write_deadline: None,
            #[cfg(test)]
            before_poll: None,
        })
    }
    #[cfg(test)]
    pub(crate) fn fixture_writer(inner: &'a mut T) -> std::io::Result<Self> {
        // State-machine fixtures need a hang guard independent of native write latency.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut writer = Self::new(inner, deadline)?;
        writer.fixture_write_deadline = Some(deadline);
        Ok(writer)
    }
    #[cfg(test)]
    pub(crate) fn fixture_before_poll(&mut self, callback: impl FnOnce() + Send + 'static) {
        self.before_poll = Some(Box::new(callback));
    }
    fn ready(&mut self, event: i16) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(callback) = self.before_poll.take() {
            callback();
        }
        loop {
            let left = self
                .expires
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "execution deadline",
                ));
            }
            let wait = i32::try_from(left.as_millis().saturating_add(1).min(i32::MAX as u128))
                .unwrap_or(i32::MAX);
            let mut p = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: event,
                revents: 0,
            };
            let n = unsafe { libc::poll(&mut p, 1, wait) };
            if n > 0 {
                return Ok(());
            }
            if n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
}
impl<T: AsRawFd> Drop for DeadlineIo<'_, T> {
    fn drop(&mut self) {
        unsafe {
            libc::fcntl(self.inner.as_raw_fd(), libc::F_SETFL, self.original_flags);
        }
    }
}
impl<T: Read + AsRawFd> Read for DeadlineIo<'_, T> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        loop {
            self.ready(libc::POLLIN)?;
            match self.inner.read(bytes) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                other => return other,
            }
        }
    }
}
impl<T: Write + AsRawFd> Write for DeadlineIo<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        loop {
            self.ready(libc::POLLOUT)?;
            match self.inner.write(bytes) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                other => return other,
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
pub(crate) fn frame_until<T: Serialize>(
    stream: &mut UnixStream,
    value: &T,
    expires: std::time::Instant,
) -> Result<(), SupervisorError> {
    let mut data = serde_json::to_vec(value).map_err(|_| SupervisorError::Protocol)?;
    if data.len() + 1 > MAX_CONTROL {
        return Err(SupervisorError::Protocol);
    }
    data.push(b'\n');
    DeadlineIo::new(stream, expires)?.write_all(&data)?;
    Ok(())
}
fn frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<(), SupervisorError> {
    frame_until(
        stream,
        value,
        std::time::Instant::now() + Duration::from_secs(3),
    )
}
pub(crate) fn read_frame_until<T: serde::de::DeserializeOwned>(
    stream: &UnixStream,
    expires: std::time::Instant,
) -> Result<T, SupervisorError> {
    let mut copy =
        xmsg::client::caller_attribution::with_fd_inheritance_gate(|| stream.try_clone())?;
    let mut data = Vec::new();
    BufReader::new(DeadlineIo::new(&mut copy, expires)?)
        .take((MAX_CONTROL + 1) as u64)
        .read_until(b'\n', &mut data)?;
    if data.len() > MAX_CONTROL || data.last() != Some(&b'\n') {
        return Err(SupervisorError::Protocol);
    }
    serde_json::from_slice(&data).map_err(|_| SupervisorError::Protocol)
}
fn read_frame<T: serde::de::DeserializeOwned>(stream: &UnixStream) -> Result<T, SupervisorError> {
    read_frame_until(stream, std::time::Instant::now() + Duration::from_secs(3))
}

fn call(
    socket: &Path,
    expected: &ExecutionIdentity,
    stop: bool,
) -> Result<SupervisorHello, SupervisorError> {
    call_with_bus(socket, expected, stop, None)
}

fn call_with_bus(
    socket: &Path,
    expected: &ExecutionIdentity,
    stop: bool,
    bus: Option<&crate::content::BusConfig>,
) -> Result<SupervisorHello, SupervisorError> {
    let meta = fs::symlink_metadata(socket)?;
    if !meta.file_type().is_socket()
        || meta.uid() != xmsg::client::current_uid()
        || meta.mode() & 0o077 != 0
    {
        return Err(SupervisorError::Protocol);
    }
    let expires = std::time::Instant::now() + Duration::from_secs(3);
    let mut stream = xmsg::client::caller_attribution::connect(socket, expires)
        .map_err(|_| SupervisorError::Unknown)?;
    if crate::unix::peer(&stream)?.uid != xmsg::client::current_uid() {
        return Err(SupervisorError::Protocol);
    }
    let request = if stop {
        SupervisorRequest::Stop {
            identity: expected.clone(),
        }
    } else {
        SupervisorRequest::Attach {
            identity: expected.clone(),
            bus: bus.cloned(),
        }
    };
    frame_until(&mut stream, &request, expires)?;
    let hello: SupervisorHello = read_frame_until(&stream, expires)?;
    if hello.identity != *expected {
        return Err(SupervisorError::Protocol);
    }
    Ok(hello)
}

/// Asks a session's runtime for a pending choice's live form over its supervisor socket. Every
/// failure (no socket, a refused connect, the deadline, EOF from a runtime that refused or does
/// not know the request) is an error; the caller reports it `not_found` with no content.
pub(crate) fn read_choice(
    root: &Path,
    identity: &ExecutionIdentity,
    transport_epoch: &str,
    choice_id: &str,
    deadline: std::time::Instant,
) -> Result<crate::acp::form::Form, SupervisorError> {
    let socket = supervisor_socket(root, &identity.session_id, identity.generation);
    let meta = fs::symlink_metadata(&socket)?;
    if !meta.file_type().is_socket()
        || meta.uid() != xmsg::client::current_uid()
        || meta.mode() & 0o077 != 0
    {
        return Err(SupervisorError::Protocol);
    }
    let expires = deadline.min(std::time::Instant::now() + CHOICE_READ_TIMEOUT);
    let mut stream = xmsg::client::caller_attribution::connect(&socket, expires)
        .map_err(|_| SupervisorError::Unknown)?;
    if crate::unix::peer(&stream)?.uid != xmsg::client::current_uid() {
        return Err(SupervisorError::Protocol);
    }
    frame_until(
        &mut stream,
        &SupervisorRequest::ReadChoice {
            identity: identity.clone(),
            transport_epoch: transport_epoch.to_owned(),
            choice_id: choice_id.to_owned(),
        },
        expires,
    )?;
    let reply: SupervisorChoice = read_frame_until(&stream, expires)?;
    if reply.identity != *identity || reply.choice_id != choice_id {
        return Err(SupervisorError::Protocol);
    }
    Ok(reply.form)
}

pub(crate) fn attach_existing(
    root: &Path,
    identity: &ExecutionIdentity,
) -> Result<SupervisorHello, SupervisorError> {
    call(
        &supervisor_socket(root, &identity.session_id, identity.generation),
        identity,
        false,
    )
}
struct OwnedProcessGroup {
    child: Child,
    scoped: bool,
    startup: UnixStream,
    bootstrap: Option<ChildManifest>,
}

/// The runtime's and its adapter's stderr, one private file per execution under the runtime root.
pub(crate) const STDERR_LOG: &str = "stderr.log";
/// Adapter output past this many bytes is read and dropped, so the log stays bounded.
pub(crate) const MAX_STDERR_LOG: u64 = 64 * 1024;
/// The runtime's own error line in that log is cut to this many bytes.
const MAX_RUNTIME_LINE: usize = 512;

pub(crate) fn open_stderr_log(directory: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(STDERR_LOG))
}

const STARTUP_EXIT_GRACE: Duration = Duration::from_secs(3);

/// How much longer serve waits for the ready report: the onboarding cap, once, and only when the
/// first wait timed out with the runtime's marker reporting an owner onboarding screen.
fn hello_extension(
    hello: &Result<SupervisorHello, SupervisorError>,
    directory: &Path,
    onboarding_timeout: Duration,
) -> Option<Duration> {
    let timed_out =
        matches!(hello, Err(SupervisorError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut);
    (timed_out
        && crate::runtime_process::StartupMarker::read(directory).is_some_and(|m| m.onboarding))
    .then_some(onboarding_timeout)
}

/// Names why a launch got no ready report, from what serve saw and the runtime's own marker.
fn startup_failure(
    startup: &Result<SupervisorHello, SupervisorError>,
    runtime: &mut Child,
    directory: &Path,
    timeout: Duration,
    elapsed: Duration,
) -> crate::protocol::StartupFailure {
    use crate::protocol::StartupFailureCode as Code;
    // Let a failing runtime finish first: its marker and its last log line are written on the
    // way out, and the group abort that follows would cut them short. Bounded, since a runtime
    // still starting at the deadline need not exit.
    // Background scheduling can coalesce many 10 ms wakeups into much longer sleeps.
    let deadline = std::time::Instant::now() + STARTUP_EXIT_GRACE;
    let exited = loop {
        if let Ok(Some(status)) = runtime.try_wait() {
            break Some(status.code());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break None;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    };
    let marker = crate::runtime_process::StartupMarker::read(directory);
    let timed_out = matches!(startup, Err(SupervisorError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut)
        || marker.as_ref().is_some_and(|m| m.timed_out);
    let unsupported_native_mode = marker
        .as_ref()
        .and_then(|m| m.unsupported_native_mode.clone());
    let (code, exit_status) = if timed_out {
        (Code::StartupTimeout, None)
    } else if unsupported_native_mode.is_some() {
        (Code::UnsupportedNativeMode, exited.flatten())
    } else if marker.as_ref().is_some_and(|m| m.adapter_exited) {
        (
            Code::AdapterExited,
            marker.as_ref().and_then(|m| m.adapter_status),
        )
    } else if startup.is_ok() {
        (Code::BootstrapProtocolError, None)
    } else {
        match exited {
            Some(status) => (Code::RuntimeExited, status),
            None => (Code::BootstrapProtocolError, None),
        }
    };
    let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let reason = unsupported_native_mode.or_else(|| match startup {
        Err(err @ SupervisorError::FrameTooLarge { .. }) => Some(err.to_string()),
        _ => crate::multiplexer::managed_codex::read_backend_failure(directory)
            .map(|err| err.to_string()),
    });
    crate::protocol::StartupFailure {
        code,
        exit_status,
        phase: marker.map(|m| m.phase),
        timeout_ms: millis(timeout),
        elapsed_ms: millis(elapsed),
        local_log: fs::metadata(directory.join(STDERR_LOG)).is_ok_and(|m| m.len() > 0),
        reason,
    }
}

fn negative_owned_group(group: i32) -> Result<i32, SupervisorError> {
    if group <= 1 {
        return Err(SupervisorError::Unknown);
    }
    group.checked_neg().ok_or(SupervisorError::Unknown)
}
impl OwnedProcessGroup {
    fn spawn(
        program: TrustedProgram,
        identity: &ExecutionIdentity,
        workspace: &Path,
        lock: &ExecutionLock,
        budget: &crate::protocol::ResourceBudget,
    ) -> Result<Self, SupervisorError> {
        let socket = lock.directory.join(SUPERVISOR_SOCKET);
        if fs::symlink_metadata(&socket).is_ok() {
            return Err(SupervisorError::Unknown);
        }
        let (startup, child_startup) =
            xmsg::client::caller_attribution::with_fd_inheritance_gate(UnixStream::pair)?;
        startup.set_read_timeout(Some(Duration::from_secs(10)))?;
        let manifest = ChildManifest {
            identity: identity.clone(),
            socket,
            lock_fd: lock.file.as_raw_fd(),
            startup_fd: child_startup.as_raw_fd(),
            #[cfg(test)]
            accept_probe: program.accept_probe,
            max_wall_ms: budget.max_wall_ms,
            max_content_bytes: budget.max_content_bytes,
            workspace: workspace.into(),
            backend: program.backend,
        };
        let encoded = serde_json::to_string(&manifest).map_err(|_| SupervisorError::Protocol)?;
        if encoded.len() + 1 > MAX_CONTROL {
            return Err(SupervisorError::Protocol);
        }
        let fds = [lock.file.as_raw_fd(), child_startup.as_raw_fd()];
        let mut command = Command::new(program.executable);
        command
            .args(program.args)
            .env_clear()
            .env("LANG", "C")
            .current_dir(workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(environment) = program.environment {
            command.env_remove("LANG").envs(environment);
        }
        if program.scoped {
            command
                .env("LC_ALL", "C")
                .stderr(Stdio::from(open_stderr_log(&lock.directory)?));
        }
        #[cfg(test)]
        let fixture_entry = command.get_args().any(|arg| arg == "--ignored");
        #[cfg(not(test))]
        let fixture_entry = false;
        #[cfg(test)]
        if fixture_entry {
            crate::proof_processes::configure(&mut command);
            command
                .stderr(Stdio::inherit())
                .env("XMSG_EXECUTOR_FIXTURE_ROLE", "supervisor")
                .env("XMSG_EXECUTOR_FIXTURE_MANIFEST", &encoded);
        }
        if !fixture_entry
            && matches!(
                manifest.backend,
                crate::runtime_process::Backend::Acp { .. }
            )
        {
            command
                .arg("--manifest-fd")
                .arg(child_startup.as_raw_fd().to_string())
                .arg("--max-wall-ms")
                .arg(manifest.max_wall_ms.to_string());
        }
        unsafe {
            command.pre_exec(move || {
                for fd in fds {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        #[cfg(test)]
        crate::proof_processes::record(&child);
        drop(child_startup);
        let bootstrap = match manifest.backend {
            crate::runtime_process::Backend::Acp { .. } => Some(manifest),
            #[cfg(test)]
            crate::runtime_process::Backend::Fixture { .. } => None,
        };
        Ok(Self {
            child,
            scoped: program.scoped,
            startup,
            bootstrap,
        })
    }
    fn begin_bootstrap(&mut self) -> Result<(), SupervisorError> {
        if let Some(manifest) = self.bootstrap.take() {
            if let Err(error) = frame_until(
                &mut self.startup,
                &manifest,
                std::time::Instant::now() + Duration::from_secs(2),
            ) {
                let _ = self.abort_owned();
                return Err(error);
            }
        }
        Ok(())
    }
    fn abort_owned(&mut self) -> Result<(), SupervisorError> {
        if self.child.try_wait()?.is_some() {
            return Err(SupervisorError::Unknown);
        }
        let pgid = i32::try_from(self.child.id()).map_err(|_| SupervisorError::Unknown)?;
        if unsafe { libc::kill(negative_owned_group(pgid)?, libc::SIGKILL) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        self.child.wait()?;
        Ok(())
    }
}

pub(crate) struct SupervisorController {
    config: OwnerRuntimeConfig,
}
impl SupervisorController {
    pub(crate) fn new(config: OwnerRuntimeConfig) -> Self {
        Self { config }
    }
    pub(crate) fn start_admitted(
        &self,
        service: &ControlService,
        admission_id: i64,
        now: i64,
    ) -> Result<ExecutionObservation, SupervisorError> {
        self.start_admitted_at(service, admission_id, &|| Ok(now))
    }
    pub(crate) fn start_admitted_at(
        &self,
        service: &ControlService,
        admission_id: i64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<ExecutionObservation, SupervisorError> {
        self.start_admitted_tracked(service, admission_id, clock, &mut Vec::new())
    }
    /// Adds the supervisor's pid to `launched` as soon as it is spawned, so the caller can reap
    /// it whatever happens to the launch afterwards.
    pub(crate) fn start_admitted_tracked(
        &self,
        service: &ControlService,
        admission_id: i64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        launched: &mut Vec<u32>,
    ) -> Result<ExecutionObservation, SupervisorError> {
        let program = self.config.program(service, admission_id, clock)?;
        let (session, generation) = service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .dispatch_identity(admission_id, clock()?)?;
        validate_socket_path(
            &self
                .config
                .root
                .join(runtime_component(&session, generation))
                .join(SUPERVISOR_SOCKET),
        )?;
        self.config.ensure_root()?;
        let lock = ExecutionLock::acquire(&self.config.root, &session, generation)?;
        let existing = {
            let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
            journal.execution(&session, generation)?
        };
        if let Some(observation) = existing {
            if observation.state != ExecutionState::Reserved {
                if observation.state != ExecutionState::Stopped {
                    service
                        .journal
                        .lock()
                        .map_err(|_| ErrorCode::Storage)?
                        .mark_execution(&observation.identity, false)?;
                }
                return Err(SupervisorError::Unknown);
            }
        }
        let lease = service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .reserve_launch(admission_id, clock()?)?;
        let (workspace, is_replay) = self.prepare_workspace(service, &lease, clock)?;
        let (active_control, runtime_cfg) = {
            use rusqlite::OptionalExtension;
            let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
            let body: Option<String> = journal
                .db
                .query_row(
                    "SELECT body FROM configuration WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(crate::journal::metadata_error)?;
            let active_control: Option<crate::control::OwnerConfig> = body
                .map(|b| serde_json::from_str(&b))
                .transpose()
                .map_err(|_| ErrorCode::Storage)?;
            let cfg = journal
                .runtime_policy
                .as_ref()
                .map(|p| p.configuration.clone());
            (active_control, cfg)
        };
        let runtime_cfg = runtime_cfg.or_else(|| match &program.backend {
            crate::runtime_process::Backend::Acp { configuration, .. } => {
                Some((**configuration).clone())
            }
            #[cfg(test)]
            crate::runtime_process::Backend::Fixture { .. } => None,
        });
        let beads_dir_in_worktree = lease.resolved.harness == crate::protocol::Harness::Claude
            && active_control
                .as_ref()
                .or(runtime_cfg.as_ref().map(|c| &c.control))
                .is_some_and(|control| {
                    control.profiles.iter().any(|p| {
                        p.id == lease.resolved.environment.profile
                            && p.enabled
                            && p.claude_settings_env.beads_dir_in_worktree
                    })
                });
        if beads_dir_in_worktree {
            let exec_dir = self
                .config
                .root
                .join(runtime_component(&session, generation));
            crate::claude_settings::prepare_for_launch(&exec_dir, workspace.path(), is_replay)?;
        }
        let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        #[cfg(test)]
        self.fixture_pause("before_spawn", 0)?;
        journal.commit_spawn_intent(&lease, clock()?)?;
        let startup_timeout = program.startup_timeout;
        let onboarding_timeout = program.onboarding_timeout;
        // The one startup deadline runs from the spawn, as the runtime's own does.
        let startup_wait = std::time::Instant::now();
        let mut group = match OwnedProcessGroup::spawn(
            program,
            &lease.identity,
            workspace.path(),
            &lock,
            &lease.resolved.budget,
        ) {
            Ok(g) => {
                launched.push(g.child.id());
                g
            }
            Err(e) => {
                journal.mark_execution(&lease.identity, false)?;
                return Err(e);
            }
        };
        let started_at = process_start(group.child.id()).and_then(|t| i64::try_from(t).ok());
        journal.db.execute("UPDATE executions SET diagnostic_pid=?1,diagnostic_start=?4,diagnostic_boot=?5 WHERE session_id=?2 AND generation=?3 AND state='spawn_intent'",rusqlite::params![i64::from(group.child.id()),lease.identity.session_id,i64::try_from(lease.identity.generation).map_err(|_|ErrorCode::InvalidConfiguration)?,started_at,boot_id()]).map_err(|_|ErrorCode::Storage)?;
        drop(journal);
        let bootstrap = group.begin_bootstrap();
        if !group.scoped {
            if let Err(error) = bootstrap {
                service
                    .journal
                    .lock()
                    .map_err(|_| ErrorCode::Storage)?
                    .mark_execution(&lease.identity, false)?;
                return Err(error);
            }
        }
        let startup = bootstrap.and_then(|()| {
            let hello =
                read_frame_until::<SupervisorHello>(&group.startup, startup_wait + startup_timeout);
            match hello_extension(&hello, &lock.directory, onboarding_timeout) {
                // The runtime enforces its paused deadline itself; this only stops serve giving
                // up on it first.
                Some(extra) => read_frame_until::<SupervisorHello>(
                    &group.startup,
                    startup_wait + startup_timeout + extra,
                ),
                None => hello,
            }
        });
        let hello: SupervisorHello = match startup {
            Ok(hello)
                if hello.identity == lease.identity
                    && hello.diagnostic_pid == group.child.id()
                    && hello.running =>
            {
                hello
            }
            _invalid => {
                #[cfg(test)]
                {
                    let receipt = serde_json::json!({"error":_invalid.as_ref().err().map(|error|format!("{error:?}")),"hello_received":_invalid.is_ok(),"elapsed_ms":startup_wait.elapsed().as_millis()});
                    let _ = fs::write(
                        lock.directory.join("startup-error.json"),
                        serde_json::to_vec(&receipt).unwrap(),
                    );
                }
                let elapsed = startup_wait.elapsed();
                let failure = startup_failure(
                    &_invalid,
                    &mut group.child,
                    &lock.directory,
                    startup_timeout,
                    elapsed,
                );
                let _ = group.abort_owned();
                if matches!(
                    lease.resolved.environment.backend,
                    crate::protocol::EnvironmentBackend::Multiplexer { .. }
                ) && crate::multiplexer::cleanup_failed_startup(service, &lease.identity)
                    .is_err()
                {
                    eprintln!("executor: could not confirm terminal cleanup after startup failure");
                }
                let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
                journal.mark_execution(&lease.identity, false)?;
                if group.scoped {
                    let scope_refusal =
                        match crate::runtime_process::StartupMarker::read(&lock.directory) {
                            Some(marker) => marker.scope_failure,
                            None if failure.exit_status.is_some_and(|status| status != 0) => {
                                SystemdScopeFailure::from_log(&lock.directory)
                            }
                            None => None,
                        };
                    if let Some(refusal) = scope_refusal {
                        return Err(refusal.into());
                    }
                }
                journal.record_startup_failure(&lease.identity, &failure)?;
                return Err(SupervisorError::Unknown);
            }
        };
        #[cfg(test)]
        self.fixture_pause("after_spawn", group.child.id())?;
        service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .mark_running(
                &lease.identity,
                hello.diagnostic_pid,
                hello.event_cursor,
                clock()?,
            )?;
        Ok(ExecutionObservation {
            identity: lease.identity,
            state: ExecutionState::Running,
            cursor: hello.event_cursor,
            diagnostic_pid: Some(group.child.id()),
        })
    }
    fn prepare_workspace(
        &self,
        service: &ControlService,
        lease: &LaunchLease,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<(PreparedWorkspace, bool), SupervisorError> {
        let stored: Option<String> = service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .db
            .query_row(
                "SELECT workspace FROM executions WHERE session_id=?1 AND generation=?2",
                rusqlite::params![
                    lease.identity.session_id,
                    i64::try_from(lease.identity.generation)
                        .map_err(|_| ErrorCode::InvalidConfiguration)?
                ],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        if let Some(stored) = stored {
            let identity: OwnedWorkspaceIdentity =
                serde_json::from_str(&stored).map_err(|_| SupervisorError::Protocol)?;
            return Ok((
                PreparedWorkspace::recover(&self.config.workspace, identity)?,
                true,
            ));
        }
        let plan = WorkspacePlan::prepare(
            &self.config.workspace,
            &lease.resolved.workspace,
            &component(&lease.identity.session_id, lease.identity.generation),
            &lease.identity.launch_nonce,
        )?;
        service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .validate_reserved(lease, clock()?)?;
        let intended = plan.destination().to_string_lossy().into_owned();
        service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .db
            .execute(
                "INSERT INTO execution_events VALUES(?1,?2,0,?3)",
                rusqlite::params![
                    lease.identity.session_id,
                    i64::try_from(lease.identity.generation)
                        .map_err(|_| ErrorCode::InvalidConfiguration)?,
                    serde_json::to_string(
                        &serde_json::json!({"kind":"workspace_intent","destination":intended})
                    )
                    .map_err(|_| SupervisorError::Protocol)?
                ],
            )
            .map_err(|_| ErrorCode::Storage)?;
        let workspace = plan.create()?;
        let metadata:Vec<_>=workspace.contexts().iter().map(|c|serde_json::json!({"reference":c.reference,"sha256":c.sha256,"bytes":c.bytes.len()})).collect();
        service.journal.lock().map_err(|_|ErrorCode::Storage)?.db.execute("UPDATE execution_events SET event=?1 WHERE session_id=?2 AND generation=?3 AND cursor=0",rusqlite::params![serde_json::to_string(&serde_json::json!({"kind":"workspace_prepared","contexts":metadata})).map_err(|_|SupervisorError::Protocol)?,lease.identity.session_id,i64::try_from(lease.identity.generation).map_err(|_|ErrorCode::InvalidConfiguration)?]).map_err(|_|ErrorCode::Storage)?;
        service.journal.lock().map_err(|_|ErrorCode::Storage)?.db.execute("UPDATE executions SET workspace=?1 WHERE session_id=?2 AND generation=?3 AND state='reserved'",rusqlite::params![serde_json::to_string(workspace.identity()).map_err(|_|SupervisorError::Protocol)?,lease.identity.session_id,i64::try_from(lease.identity.generation).map_err(|_|ErrorCode::InvalidConfiguration)?]).map_err(|_|ErrorCode::Storage)?;
        Ok((workspace, false))
    }
    pub(crate) fn reconcile(
        &self,
        service: &ControlService,
        session: &str,
        generation: u64,
        now: i64,
    ) -> Result<ExecutionObservation, SupervisorError> {
        reconcile_at(&self.config.root, service, session, generation, now)
    }
    pub(crate) fn stop_owned(
        &self,
        service: &ControlService,
        admission_id: i64,
        now: i64,
    ) -> Result<ExecutionObservation, SupervisorError> {
        stop_owned_at(&self.config.root, service, admission_id, now)
    }
    #[cfg(test)]
    fn fixture_pause(&self, point: &str, pid: u32) -> Result<(), SupervisorError> {
        use std::os::fd::FromRawFd;
        if let Some(b) = &self.config.barrier {
            if b.point == point {
                let fd = unsafe { libc::dup(b.fd) };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
                stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                frame(&mut stream, &serde_json::json!({"point":point,"pid":pid}))?;
                let mut byte = [0];
                stream.read_exact(&mut byte)?;
            }
        }
        Ok(())
    }
    pub(crate) fn cleanup_stopped(
        &self,
        service: &ControlService,
        session: &str,
        generation: u64,
    ) -> Result<(), SupervisorError> {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let observation = journal
            .execution(session, generation)?
            .ok_or(ErrorCode::UnknownTarget)?;
        if observation.state != ExecutionState::Stopped {
            return Err(SupervisorError::Unknown);
        }
        let data: String = journal
            .db
            .query_row(
                "SELECT workspace FROM executions WHERE session_id=?1 AND generation=?2",
                rusqlite::params![
                    session,
                    i64::try_from(generation).map_err(|_| ErrorCode::InvalidConfiguration)?
                ],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        let shared: bool = journal
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executions WHERE json_extract(workspace,'$.destination')=json_extract(?1,'$.destination') AND NOT(session_id=?2 AND generation=?3))",
                rusqlite::params![
                    data,
                    session,
                    i64::try_from(generation).map_err(|_| ErrorCode::InvalidConfiguration)?
                ],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        drop(journal);
        if shared {
            return Err(SupervisorError::Unknown);
        }
        PreparedWorkspace::recover(
            &self.config.workspace,
            serde_json::from_str(&data).map_err(|_| SupervisorError::Protocol)?,
        )?
        .cleanup()?;
        Ok(())
    }
}

/// Runs once when `serve` starts, before its dispatch loop. Every execution the journal holds as
/// reserved, spawn intent or running is settled against the process table: a supervisor that
/// answers is re-adopted without rewriting its session's recorded state, one whose process group
/// is observed gone is recorded `stopped`, and anything else is recorded `unknown` with an
/// audited reason. Nothing is relaunched.
pub(crate) fn reconcile_on_start(
    root: &Path,
    service: &ControlService,
    now: i64,
) -> Result<Vec<ExecutionObservation>, SupervisorError> {
    reconcile_on_start_with_bus(root, service, now, None)
}

pub(crate) fn reconcile_on_start_with_bus(
    root: &Path,
    service: &ControlService,
    now: i64,
    bus: Option<&crate::content::BusConfig>,
) -> Result<Vec<ExecutionObservation>, SupervisorError> {
    let pending: Vec<(String, i64)> = {
        let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal.settle_unwritten(None)?;
        let mut query = journal
            .db
            .prepare("SELECT session_id,generation FROM executions WHERE state IN('reserved','spawn_intent','running') ORDER BY admission_id")
            .map_err(crate::journal::metadata_error)?;
        let rows = query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(crate::journal::metadata_error)?;
        rows.collect::<Result<_, _>>()
            .map_err(crate::journal::metadata_error)?
    };
    let mut observed = Vec::with_capacity(pending.len());
    for (session, generation) in pending {
        let generation = u64::try_from(generation).map_err(|_| ErrorCode::Storage)?;
        match reconcile_after_restart(root, service, &session, generation, now, bus) {
            Ok(item) => observed.push(item),
            Err(SupervisorError::Journal(ErrorCode::Storage)) => {
                return Err(SupervisorError::Journal(ErrorCode::Storage));
            }
            Err(err) => {
                eprintln!(
                    "xmsg-executor: reconcile failed for {session} generation {generation}: {err}"
                );
                let existing = service
                    .journal
                    .lock()
                    .map_err(|_| ErrorCode::Storage)?
                    .execution(&session, generation)?;
                if let Some(old) = existing {
                    match record_unknown(service, old, &format!("reconcile_failed: {err}"), now) {
                        Ok(item) => observed.push(item),
                        Err(SupervisorError::Journal(ErrorCode::Storage)) => {
                            return Err(SupervisorError::Journal(ErrorCode::Storage));
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }
    Ok(observed)
}

fn reconcile_after_restart(
    root: &Path,
    service: &ControlService,
    session: &str,
    generation: u64,
    now: i64,
    bus: Option<&crate::content::BusConfig>,
) -> Result<ExecutionObservation, SupervisorError> {
    let old = service
        .journal
        .lock()
        .map_err(|_| ErrorCode::Storage)?
        .execution(session, generation)?
        .ok_or(ErrorCode::UnknownTarget)?;
    if old.state == ExecutionState::Reserved {
        // Spawn intent is committed before any spawn, so this launch never started a process.
        return record_unknown(service, old, "launch interrupted before spawn", now);
    }
    let (mut observed, mut why) =
        reconcile_why_with_bus(root, service, session, generation, now, bus)?;
    // A supervisor that is only stalled (a long iteration, a freeze, swap) gets more chances to
    // answer before anything lethal happens to it.
    for backoff in [1, 2] {
        if why != Some(Unanswered::Silent)
            || observed
                .diagnostic_pid
                .map_or(Ok(true), |pid| owned_group_gone(pid, Duration::ZERO))?
        {
            break;
        }
        std::thread::sleep(Duration::from_secs(backoff));
        (observed, why) = reconcile_why_with_bus(root, service, session, generation, now, bus)?;
    }
    let Some(why) = why else {
        return Ok(observed);
    };
    let Some(pid) = observed.diagnostic_pid else {
        return record_unknown(service, observed, "no supervisor process recorded", now);
    };
    if why == Unanswered::OtherPid {
        // Something answered as this execution from another process: kill nothing.
        return record_unknown(service, observed, why.reason(), now);
    }
    // A supervisor told to stop is given a moment to exit on its own.
    let wait = if why == Unanswered::AdministrativeStop {
        Duration::from_secs(3)
    } else {
        Duration::ZERO
    };
    if owned_group_gone(pid, wait)? {
        return settle_stopped(
            service,
            observed,
            &format!("reconciled_stopped: {}", why.reason()),
            why,
            now,
        );
    }
    // Stop its process group, but only the one recorded at launch in this boot, never a
    // later group that reused the pid.
    if !fence_recorded_group(service, &observed.identity, pid)? {
        return record_unknown(
            service,
            observed,
            &format!(
                "{}; process group still present; its identity is unverified",
                why.reason()
            ),
            now,
        );
    }
    settle_stopped(
        service,
        observed,
        &format!("reconciled_fenced: {}", why.reason()),
        why,
        now,
    )
}

/// Why a reconcile left an execution `unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unanswered {
    Silent,
    NotRunning,
    OtherPid,
    AdministrativeStop,
}
impl Unanswered {
    fn reason(self) -> &'static str {
        match self {
            Self::Silent => "supervisor did not answer",
            Self::NotRunning => "supervisor reported its runtime not running",
            Self::OtherPid => "supervisor answered with an unrecorded pid",
            Self::AdministrativeStop => "administrative stop",
        }
    }
}

/// Records an execution whose process group is gone as `stopped`, settling any graceful close
/// still pending against it, and audits why.
fn settle_stopped(
    service: &ControlService,
    observed: ExecutionObservation,
    reason: &str,
    why: Unanswered,
    now: i64,
) -> Result<ExecutionObservation, SupervisorError> {
    let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    if matches!(why, Unanswered::Silent | Unanswered::NotRunning) {
        journal.mark_exited(&observed.identity, observed.cursor, now)?;
    } else {
        journal.mark_stopped(&observed.identity, observed.cursor)?;
    }
    journal.settle_pending_close(&observed.identity)?;
    reconcile_audit(&journal, &observed.identity, reason, now)?;
    Ok(ExecutionObservation {
        state: ExecutionState::Stopped,
        ..observed
    })
}

/// Reads a `/proc/<pid>` file. Under `hidepid=invisible` the entry of a live process vanishes for
/// a moment while the process runs `execve`, so a missing entry is final only once `ours` is false.
#[cfg(not(target_os = "macos"))]
fn read_through_exec(
    mut read: impl FnMut() -> std::io::Result<String>,
    ours: impl Fn() -> bool,
) -> std::io::Result<String> {
    let until = std::time::Instant::now() + Duration::from_millis(500);
    loop {
        match read() {
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && ours()
                    && std::time::Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

/// When a process started, in the kernel's clock ticks since boot; with the pid it names one
/// process within that boot. `None` where it cannot be read.
#[cfg(not(target_os = "macos"))]
pub(crate) fn process_start(pid: u32) -> Option<u64> {
    let stat = read_through_exec(
        || fs::read_to_string(format!("/proc/{pid}/stat")),
        // Signal 0 succeeds only for a live process this user owns.
        || i32::try_from(pid).is_ok_and(|pid| unsafe { libc::kill(pid, 0) } == 0),
    )
    .ok()?;
    // Field 22; the command name before it is parenthesised and may hold spaces.
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn process_start(pid: u32) -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let pid = i32::try_from(pid).ok()?;
    if unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    } != size
    {
        return None;
    }
    let info = unsafe { info.assume_init() };
    info.pbi_start_tvsec
        .checked_mul(1_000_000)?
        .checked_add(info.pbi_start_tvusec)
}

pub(crate) use xmsg::process_identity::{boot_id, launch_boot_id};

/// Verifies that `pid` is still the recorded process-group leader (same boot, same pid,
/// same start time, still leading its group). Returns `Some(leader)` if verified, `None`
/// (touching nothing) when that cannot be verified (e.g., if `/proc` proofs are unavailable).
fn verify_recorded_group(
    pid: u32,
    recorded: Option<i64>,
    boot: Option<String>,
) -> Result<Option<i32>, SupervisorError> {
    let leader = i32::try_from(pid).map_err(|_| SupervisorError::Unknown)?;
    // A start time names one process only within one boot (or one pod sandbox).
    let same_boot = boot.is_some_and(|boot| boot_id().as_deref() == Some(boot.as_str()));
    let verified = same_boot
        && recorded.is_some_and(|start| {
            process_start(pid).and_then(|t| i64::try_from(t).ok()) == Some(start)
                && unsafe { libc::getpgid(leader) } == leader
        });
    Ok(verified.then_some(leader))
}

/// Kills the supervisor's process group when its leader is still the process recorded at launch
/// (same boot, same pid, same start time, still leading its group), then waits for the group to
/// go.
/// Returns false, touching nothing, when that cannot be verified.
fn fence_recorded_group(
    service: &ControlService,
    identity: &ExecutionIdentity,
    pid: u32,
) -> Result<bool, SupervisorError> {
    let (recorded, boot): (Option<i64>, Option<String>) = service
        .journal
        .lock()
        .map_err(|_| ErrorCode::Storage)?
        .db
        .query_row(
            "SELECT diagnostic_start,diagnostic_boot FROM executions WHERE session_id=?1 AND generation=?2 AND diagnostic_pid=?3",
            rusqlite::params![
                identity.session_id,
                i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?,
                i64::from(pid)
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(crate::journal::metadata_error)?;
    let Some(leader) = verify_recorded_group(pid, recorded, boot)? else {
        return Ok(false);
    };
    if unsafe { libc::kill(negative_owned_group(leader)?, libc::SIGKILL) } != 0 {
        return Ok(false);
    }
    owned_group_gone(pid, Duration::from_secs(3))
}

/// The bounded reason recorded when a runtime exits on its own, naming the limit it recorded.
fn exit_reason(status: Option<i32>, cause: Option<crate::protocol::RuntimeExitCause>) -> String {
    let detail = match status {
        Some(status) if libc::WIFEXITED(status) => {
            Some(format!("exit status {}", libc::WEXITSTATUS(status)))
        }
        Some(status) if libc::WIFSIGNALED(status) => {
            Some(format!("signal {}", libc::WTERMSIG(status)))
        }
        _ => None,
    };
    match (cause.map(crate::protocol::RuntimeExitCause::as_str), detail) {
        (Some(cause), Some(detail)) => format!("runtime_exited: {cause} ({detail})"),
        (Some(cause), None) => format!("runtime_exited: {cause}"),
        (None, Some(detail)) => format!("runtime_exited: {detail}"),
        (None, None) => "runtime_exited".into(),
    }
}

/// How long a runtime exit waits for the rest of its process group to be gone.
const RUNTIME_EXIT_GRACE: Duration = Duration::from_secs(1);
/// Records an execution whose supervisor (`pid`) has exited. With its whole process group gone
/// within [`RUNTIME_EXIT_GRACE`] it is `stopped`, so its session reads ended and never ready;
/// with members left it is `unknown`. Either way the reason is audited. An execution already
/// settled is left as it is.
pub(crate) fn settle_runtime_exit(
    service: &ControlService,
    pid: u32,
    status: Option<i32>,
    now: i64,
) -> Result<Option<ExecutionObservation>, SupervisorError> {
    use rusqlite::OptionalExtension;
    let observed = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let row: Option<(String, i64)> = journal
            .db
            .query_row(
                "SELECT e.session_id,e.generation FROM executions e JOIN sessions s ON s.id=e.session_id AND s.generation=e.generation WHERE e.diagnostic_pid=?1 AND e.state IN('spawn_intent','running','unknown') AND s.state<>'failed' ORDER BY e.admission_id DESC LIMIT 1",
                [i64::from(pid)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let Some((session, generation)) = row else {
            return Ok(None);
        };
        journal
            .execution(
                &session,
                u64::try_from(generation).map_err(|_| ErrorCode::Storage)?,
            )?
            .ok_or(ErrorCode::UnknownTarget)?
    };
    let cause = crate::execution::runtime_exit_cause(
        &service.journal.lock().map_err(|_| ErrorCode::Storage)?.db,
        &observed.identity.session_id,
        observed.identity.generation,
    )?;
    let reason = exit_reason(status, cause);
    // Members killed with the leader can still be present a moment after it is reaped (not yet
    // reaped by their new parent, slower under load), so absence gets a short bound.
    if !owned_group_gone(pid, RUNTIME_EXIT_GRACE)? {
        let unknown = record_unknown(
            service,
            observed,
            &format!("{reason}; process group still present"),
            now,
        )?;
        // No runtime is left to finish a graceful close, so it ends as its Stop fallback.
        service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .settle_pending_close(&unknown.identity)?;
        return Ok(Some(unknown));
    }
    let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    journal.mark_exited(&observed.identity, observed.cursor, now)?;
    journal.settle_pending_close(&observed.identity)?;
    reconcile_audit(&journal, &observed.identity, &reason, now)?;
    Ok(Some(ExecutionObservation {
        state: ExecutionState::Stopped,
        ..observed
    }))
}

/// Settles re-adopted executions whose supervisor has exited. Runs at most once a second
/// per process.
pub(crate) fn settle_adopted_exits(
    service: &ControlService,
    launched: &[u32],
    now: i64,
) -> Result<(), SupervisorError> {
    static LAST: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN);
    if LAST.swap(now, std::sync::atomic::Ordering::AcqRel) == now {
        return Ok(());
    }
    let adopted: Vec<u32> = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let mut query = journal
            .db
            .prepare("SELECT e.diagnostic_pid FROM executions e JOIN sessions s ON s.id=e.session_id AND s.generation=e.generation WHERE e.state IN('running','unknown') AND e.diagnostic_pid IS NOT NULL AND s.state<>'failed'")
            .map_err(crate::journal::metadata_error)?;
        let rows = query
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(crate::journal::metadata_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(crate::journal::metadata_error)?;
        rows.into_iter()
            .filter_map(|pid| u32::try_from(pid).ok())
            .filter(|pid| !launched.contains(pid))
            .collect()
    };
    for pid in adopted {
        let leader = i32::try_from(pid).map_err(|_| SupervisorError::Unknown)?;
        if owned_group_gone(pid, Duration::ZERO)? || signal_target_absent(leader) {
            settle_runtime_exit(service, pid, None, now)?;
        }
    }
    Ok(())
}

fn record_unknown(
    service: &ControlService,
    observed: ExecutionObservation,
    reason: &str,
    now: i64,
) -> Result<ExecutionObservation, SupervisorError> {
    let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    journal.mark_execution(&observed.identity, false)?;
    reconcile_audit(
        &journal,
        &observed.identity,
        &format!("reconciled_unknown: {reason}"),
        now,
    )?;
    Ok(ExecutionObservation {
        state: ExecutionState::Unknown,
        ..observed
    })
}

fn reconcile_audit(
    journal: &crate::journal::Journal,
    identity: &ExecutionIdentity,
    event: &str,
    now: i64,
) -> Result<(), SupervisorError> {
    journal.db.execute("INSERT INTO audit(principal,request_id,event,at) SELECT a.principal,a.request_id,?3,?4 FROM executions e JOIN admissions a ON a.id=e.admission_id WHERE e.session_id=?1 AND e.generation=?2",rusqlite::params![identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::InvalidConfiguration)?,event,now]).map_err(|_|ErrorCode::Storage)?;
    Ok(())
}

fn reconcile_at(
    root: &Path,
    service: &ControlService,
    session: &str,
    generation: u64,
    now: i64,
) -> Result<ExecutionObservation, SupervisorError> {
    reconcile_why(root, service, session, generation, now).map(|(observed, _)| observed)
}

/// Reconciles one execution against its supervisor; an `unknown` result carries why.
fn reconcile_why(
    root: &Path,
    service: &ControlService,
    session: &str,
    generation: u64,
    now: i64,
) -> Result<(ExecutionObservation, Option<Unanswered>), SupervisorError> {
    reconcile_why_with_bus(root, service, session, generation, now, None)
}

fn reconcile_why_with_bus(
    root: &Path,
    service: &ControlService,
    session: &str,
    generation: u64,
    now: i64,
    bus: Option<&crate::content::BusConfig>,
) -> Result<(ExecutionObservation, Option<Unanswered>), SupervisorError> {
    let old = service
        .journal
        .lock()
        .map_err(|_| ErrorCode::Storage)?
        .execution(session, generation)?
        .ok_or(ErrorCode::UnknownTarget)?;
    if matches!(
        old.state,
        ExecutionState::Stopped | ExecutionState::Reserved
    ) {
        return Ok((old, None));
    }
    let socket = supervisor_socket(root, session, generation);
    let administrative_stop = service
        .journal
        .lock()
        .map_err(|_| ErrorCode::Storage)?
        .administrative_stop_needed(&old.identity)?;
    let why = if administrative_stop {
        let _ = call(&socket, &old.identity, true);
        Unanswered::AdministrativeStop
    } else {
        match call_with_bus(&socket, &old.identity, false, bus) {
            // Adopt only the supervisor launched for this execution, never another answering
            // for its identity.
            Ok(hello)
                if old
                    .diagnostic_pid
                    .is_some_and(|pid| pid != hello.diagnostic_pid) =>
            {
                Unanswered::OtherPid
            }
            Ok(hello) if !hello.running => Unanswered::NotRunning,
            Ok(hello) => {
                match service
                    .journal
                    .lock()
                    .map_err(|_| ErrorCode::Storage)?
                    .readopt_running(&old.identity, hello.diagnostic_pid, hello.event_cursor, now)
                {
                    Ok(()) => {
                        return Ok((
                            ExecutionObservation {
                                identity: old.identity,
                                state: ExecutionState::Running,
                                cursor: hello.event_cursor,
                                diagnostic_pid: Some(hello.diagnostic_pid),
                            },
                            None,
                        ));
                    }
                    Err(ErrorCode::RequestConflict | ErrorCode::GrantDenied) => {
                        Unanswered::NotRunning
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            Err(_) => Unanswered::Silent,
        }
    };
    service
        .journal
        .lock()
        .map_err(|_| ErrorCode::Storage)?
        .mark_execution(&old.identity, false)?;
    Ok((
        ExecutionObservation {
            state: ExecutionState::Unknown,
            ..old
        },
        Some(why),
    ))
}

pub(crate) fn refresh_bus_on_transport_failure(
    root: &Path,
    service: &ControlService,
    bus: Option<&crate::content::BusConfig>,
) {
    use std::sync::{Mutex, OnceLock};
    static LAST_CHECK: OnceLock<Mutex<Option<std::time::Instant>>> = OnceLock::new();
    let Some(bus) = bus else { return };
    {
        let mut last = LAST_CHECK.get_or_init(|| Mutex::new(None)).lock().unwrap();
        let now = std::time::Instant::now();
        if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(2)) {
            return;
        }
        *last = Some(now);
    }
    let candidates: Vec<(String, i64, String)> = {
        let Ok(journal) = service.journal.lock() else {
            return;
        };
        let Ok(mut stmt) = journal.db.prepare(
            "SELECT e.session_id, e.generation, e.identity
             FROM executions e
             JOIN bus_registration_failures f
               ON f.session_id = e.session_id AND f.generation = e.generation
             WHERE e.state = 'running' AND json_extract(f.report, '$.state') = 'unavailable'",
        ) else {
            return;
        };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))) else {
            return;
        };
        rows.filter_map(Result::ok).collect()
    };
    for (session, gen_i64, raw_id) in candidates {
        let Ok(generation) = u64::try_from(gen_i64) else {
            continue;
        };
        let Ok(identity) = serde_json::from_str::<ExecutionIdentity>(&raw_id) else {
            continue;
        };
        let socket = supervisor_socket(root, &session, generation);
        let _ = call_with_bus(&socket, &identity, false, Some(bus));
    }
}

fn stop_owned_at(
    root: &Path,
    service: &ControlService,
    admission_id: i64,
    now: i64,
) -> Result<ExecutionObservation, SupervisorError> {
    stop_owned_at_inner(root, service, admission_id, now, false)
}

fn stop_owned_at_inner(
    root: &Path,
    service: &ControlService,
    admission_id: i64,
    now: i64,
    for_replace: bool,
) -> Result<ExecutionObservation, SupervisorError> {
    let identity = {
        let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        if for_replace {
            journal.authorize_stop_for_replace(admission_id, now)?
        } else {
            journal.authorize_stop(admission_id, now)?
        }
    };
    #[cfg(test)]
    if for_replace {
        tests::replace_stop_effect_barrier();
    }
    let socket = supervisor_socket(root, &identity.session_id, identity.generation);
    match call(&socket, &identity, true) {
        Ok(hello) => {
            let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
            journal.mark_execution(&identity, false)?;
            journal.db.execute("UPDATE executions SET cursor=MAX(cursor,?1) WHERE session_id=?2 AND generation=?3 AND identity=?4",rusqlite::params![i64::try_from(hello.event_cursor).map_err(|_|ErrorCode::InvalidConfiguration)?,identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::InvalidConfiguration)?,serde_json::to_string(&identity).map_err(|_|SupervisorError::Protocol)?]).map_err(|_|ErrorCode::Storage)?;
            Ok(ExecutionObservation {
                identity,
                state: ExecutionState::Unknown,
                cursor: hello.event_cursor,
                diagnostic_pid: Some(hello.diagnostic_pid),
            })
        }
        Err(_) => {
            // No supervisor answered. Keep its journaled pid so the caller can still observe
            // that the process group is gone and record the stop, rather than leave it unknown.
            let mut silent = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
            let recorded = silent.execution(&identity.session_id, identity.generation)?;
            silent.mark_execution(&identity, false)?;
            Ok(ExecutionObservation {
                identity,
                state: ExecutionState::Unknown,
                cursor: recorded.as_ref().map_or(0, |r| r.cursor),
                diagnostic_pid: recorded.and_then(|r| r.diagnostic_pid),
            })
        }
    }
}

/// Executes an admitted Stop. The execution is recorded `stopped` only once the supervisor
/// acknowledged the stop and its whole process group is observed gone; otherwise it stays `unknown`.
pub(crate) fn stop_admitted(
    root: &Path,
    service: &ControlService,
    admission_id: i64,
    now: i64,
) -> Result<ExecutionObservation, SupervisorError> {
    let started = std::time::Instant::now();
    stop_admitted_inner(
        root,
        service,
        admission_id,
        &|| now.saturating_add(i64::try_from(started.elapsed().as_secs()).unwrap_or(i64::MAX)),
        false,
    )
}

#[cfg(test)]
pub(crate) fn stop_admitted_with_clock(
    root: &Path,
    service: &ControlService,
    admission_id: i64,
    clock: &dyn Fn() -> i64,
) -> Result<ExecutionObservation, SupervisorError> {
    stop_admitted_inner(root, service, admission_id, clock, false)
}

pub(crate) fn stop_for_replace(
    root: &Path,
    service: &ControlService,
    admission_id: i64,
    now: i64,
) -> Result<ExecutionObservation, SupervisorError> {
    stop_admitted_inner(root, service, admission_id, &|| now, true)
}

fn stop_admitted_inner(
    root: &Path,
    service: &ControlService,
    admission_id: i64,
    clock: &dyn Fn() -> i64,
    for_replace: bool,
) -> Result<ExecutionObservation, SupervisorError> {
    let initial_now = clock();
    let observation = stop_owned_at_inner(root, service, admission_id, initial_now, for_replace)?;
    let Some(pid) = observation.diagnostic_pid else {
        return Ok(observation);
    };
    let mut gone = owned_group_gone(pid, Duration::from_secs(3))?;
    if !gone && !for_replace {
        let reserved = {
            let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
            let sigterm_now = clock();
            journal.reserve_stop_sigterm(admission_id, sigterm_now, for_replace, pid)?
        };
        if let Some((recorded, boot)) = reserved {
            if let Some(leader) = verify_recorded_group(pid, recorded, boot)? {
                let sig_ok = unsafe { libc::kill(negative_owned_group(leader)?, libc::SIGTERM) }
                    == 0
                    || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
                if sig_ok {
                    gone = owned_group_gone(pid, Duration::from_secs(2))?;
                }
            }
        }
    }
    if !gone {
        return Ok(observation);
    }
    let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    let cursor = journal
        .execution(
            &observation.identity.session_id,
            observation.identity.generation,
        )?
        .map_or(observation.cursor, |current| current.cursor);
    journal.mark_stopped(&observation.identity, cursor)?;
    Ok(ExecutionObservation {
        state: ExecutionState::Stopped,
        cursor,
        ..observation
    })
}

fn signal_target_absent(target: i32) -> bool {
    (unsafe { libc::kill(target, 0) }) != 0
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// The supervisor leads its own process group; reap it when this process spawned it, then wait
/// for the group to have no member left.
pub(crate) fn owned_group_gone(pid: u32, wait: Duration) -> Result<bool, SupervisorError> {
    let leader = i32::try_from(pid).map_err(|_| SupervisorError::Unknown)?;
    let group = negative_owned_group(leader)?;
    let expires = std::time::Instant::now() + wait;
    loop {
        unsafe { libc::waitpid(leader, std::ptr::null_mut(), libc::WNOHANG) };
        if signal_target_absent(group) {
            return Ok(true);
        }
        if std::time::Instant::now() >= expires {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
#[path = "supervisor_tests.rs"]
mod tests;

pub(crate) fn terminate_owned_backend_group(backend: &mut Child) -> Result<(), SupervisorError> {
    let own = i32::try_from(std::process::id()).map_err(|_| SupervisorError::Unknown)?;
    if unsafe { libc::getpgrp() } != own {
        return Err(SupervisorError::Unknown);
    }
    let target = negative_owned_group(own)?;
    if unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(std::io::Error::last_os_error().into());
    }
    if unsafe { libc::kill(target, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if backend.try_wait()?.is_none() {
        backend.kill()?;
    }
    backend.wait()?;
    Ok(())
}

pub(crate) fn backend_live(backend: &mut Child, output_fd: RawFd) -> Result<bool, SupervisorError> {
    if backend.try_wait()?.is_some() {
        return Ok(false);
    }
    let mut pipe = libc::pollfd {
        fd: output_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut pipe, 1, 0) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(pipe.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0)
}
fn run_supervisor_process(manifest: ChildManifest) -> Result<(), SupervisorError> {
    run_supervisor_process_at(manifest, std::time::Instant::now())
}

fn run_supervisor_process_at(
    manifest: ChildManifest,
    started: std::time::Instant,
) -> Result<(), SupervisorError> {
    let expires = started
        .checked_add(Duration::from_millis(manifest.max_wall_ms))
        .ok_or(SupervisorError::Protocol)?;
    #[cfg(test)]
    let diagnostic_path = match &manifest.backend {
        crate::runtime_process::Backend::Acp {
            configuration,
            fixture_records: Some(_),
            ..
        } => configuration
            .programs
            .first()
            .and_then(|p| p.arguments.get(1))
            .map(|trace| PathBuf::from(trace).with_extension("runtime-result")),
        _ => None,
    };
    let log_directory = manifest.socket.parent().map(Path::to_path_buf);
    let mut lease: Option<File> = None;
    let result = run_supervisor_until(manifest, expires, started, &mut lease);
    if let (Err(error), Some(directory)) = (&result, log_directory) {
        // The runtime's own last word, one bounded line, beside its adapter's output.
        let mut line = format!("xmsg-executor runtime: {error}");
        let mut cut = line.len().min(MAX_RUNTIME_LINE);
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        line.truncate(cut);
        line.push('\n');
        if let Ok(mut log) = open_stderr_log(&directory) {
            let _ = log.write_all(line.as_bytes());
        }
    }
    #[cfg(test)]
    if let Some(destination) = diagnostic_path {
        let receipt = serde_json::json!({"error":result.as_ref().err().map(|e|format!("{e:?}")),"elapsed_ms":started.elapsed().as_millis(),"pid":std::process::id()});
        let temp = destination.with_extension(format!("runtime-result.{}.tmp", std::process::id()));
        if fs::write(&temp, serde_json::to_vec(&receipt).unwrap()).is_ok() {
            let _ = fs::rename(&temp, &destination);
        }
    }
    // Release the execution lease only after the exit cause, stderr line, and test result file
    // are on disk so any waiter polling the lease observes them already committed.
    drop(lease);
    let group = unsafe { libc::getpgrp() };
    if group == i32::try_from(std::process::id()).unwrap_or(-1) {
        if let Ok(target) = negative_owned_group(group) {
            unsafe {
                libc::kill(target, libc::SIGKILL);
            }
        }
    }
    result
}

pub(crate) fn run_inherited(fd: RawFd, max_wall_ms: u64) -> Result<(), SupervisorError> {
    use std::os::fd::{FromRawFd, IntoRawFd};
    let started = std::time::Instant::now();
    if fd <= 2 || max_wall_ms == 0 {
        return Err(SupervisorError::Protocol);
    }
    let own = i32::try_from(std::process::id()).map_err(|_| SupervisorError::Unknown)?;
    let group = unsafe { libc::getpgrp() };
    if group != own {
        return Err(SupervisorError::Unknown);
    }
    negative_owned_group(group)?;
    let mut kind: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&kind) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut libc::c_int).cast(),
            &mut length,
        )
    } != 0
        || kind != libc::SOCK_STREAM
    {
        return Err(SupervisorError::Protocol);
    }
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut address_length = std::mem::size_of_val(&address) as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut address_length,
        )
    } != 0
        || i32::from(address.ss_family) != libc::AF_UNIX
    {
        return Err(SupervisorError::Protocol);
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    if crate::unix::peer(&stream)?.uid != xmsg::client::current_uid() {
        return Err(ErrorCode::PeerUid.into());
    }
    xmsg::client::caller_attribution::with_fd_inheritance_gate(|| restore_startup_cloexec(fd))?;
    let deadline = started
        .checked_add(Duration::from_millis(max_wall_ms))
        .ok_or(SupervisorError::Protocol)?
        .min(started + Duration::from_secs(2));
    let mut manifest: ChildManifest = read_frame_until(&stream, deadline)?;
    if manifest.startup_fd != fd {
        return Err(SupervisorError::Protocol);
    }
    manifest.max_wall_ms = manifest.max_wall_ms.min(max_wall_ms);
    if std::time::Instant::now()
        >= started
            .checked_add(Duration::from_millis(manifest.max_wall_ms))
            .ok_or(SupervisorError::Protocol)?
    {
        return Err(ErrorCode::DeadlineExpired.into());
    }
    let _owned = stream.into_raw_fd();
    run_supervisor_process_at(manifest, started)
}
fn run_supervisor_until(
    manifest: ChildManifest,
    expires: std::time::Instant,
    started: std::time::Instant,
    lease: &mut Option<File>,
) -> Result<(), SupervisorError> {
    #[cfg(test)]
    if matches!(
        manifest.backend,
        crate::runtime_process::Backend::Fixture { .. }
    ) {
        return run_fixture_supervisor_until(manifest, expires);
    }
    crate::runtime_process::run_until(manifest, expires, started, lease)
}

#[cfg(test)]
fn run_fixture_supervisor_until(
    manifest: ChildManifest,
    expires: std::time::Instant,
) -> Result<(), SupervisorError> {
    use std::os::fd::FromRawFd;
    let mut expires = if manifest.accept_probe.is_some() {
        expires.max(std::time::Instant::now() + Duration::from_secs(10))
    } else {
        expires
    };
    let _lock = unsafe { File::from_raw_fd(manifest.lock_fd) };
    let mut startup = unsafe { UnixStream::from_raw_fd(manifest.startup_fd) };
    private_directory(manifest.socket.parent().ok_or(SupervisorError::Directory)?)?;
    let listener = UnixListener::bind(&manifest.socket)?;
    fs::set_permissions(&manifest.socket, fs::Permissions::from_mode(0o600))?;
    let crate::runtime_process::Backend::Fixture { python, script } = &manifest.backend else {
        return Err(SupervisorError::Protocol);
    };
    let mut backend = Command::new(python)
        .arg(script)
        .env_clear()
        .env("LANG", "C")
        .current_dir(&manifest.workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = backend.stdin.take().ok_or(SupervisorError::Protocol)?;
    let mut output = backend.stdout.take().ok_or(SupervisorError::Protocol)?;
    let output_fd = output.as_raw_fd();
    let mut reader =
        crate::framing::FrameReader::new(BufReader::new(DeadlineIo::new(&mut output, expires)?));
    let mut events = Vec::<SupervisorEvent>::new();
    let mut event_bytes = 0usize;
    let mut log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(
            manifest
                .socket
                .parent()
                .ok_or(SupervisorError::Directory)?
                .join("events.jsonl"),
        )?;
    for (id, method, params) in [
        (
            1,
            "initialize",
            serde_json::json!({"protocolVersion":1,"clientCapabilities":{}}),
        ),
        (
            2,
            "session/new",
            serde_json::json!({"cwd":manifest.workspace,"mcpServers":[]}),
        ),
    ] {
        let request = crate::framing::Frame::Request(crate::framing::Request {
            jsonrpc: "2.0".into(),
            id: crate::framing::RequestId::Number(id),
            method: method.into(),
            params: Some(params),
        });
        crate::framing::write_frame(&mut DeadlineIo::new(&mut input, expires)?, &request)
            .map_err(|_| SupervisorError::Protocol)?;
        match reader.next_frame().map_err(|_| SupervisorError::Protocol)? {
            Some(crate::framing::Frame::Success(response))
                if response.id == crate::framing::RequestId::Number(id) =>
            {
                let event = SupervisorEvent {
                    cursor: events.len() as u64 + 1,
                    frame: serde_json::to_value(response).map_err(|_| SupervisorError::Protocol)?,
                };
                let raw = serde_json::to_vec(&event).map_err(|_| SupervisorError::Protocol)?;
                event_bytes = event_bytes
                    .checked_add(raw.len() + 1)
                    .ok_or(SupervisorError::Protocol)?;
                if event_bytes > manifest.max_content_bytes as usize {
                    return Err(SupervisorError::Protocol);
                }
                log.write_all(&raw)?;
                log.write_all(b"\n")?;
                log.sync_data()?;
                events.push(event);
            }
            _ => {
                let _ = backend.kill();
                let _ = backend.wait();
                return Err(SupervisorError::Protocol);
            }
        }
    }
    let mut hello = SupervisorHello {
        identity: manifest.identity.clone(),
        event_cursor: 2,
        diagnostic_pid: std::process::id(),
        stopped: false,
        running: backend_live(&mut backend, output_fd)?,
        events: Vec::new(),
        compact_not_written: false,
    };
    let _ = frame_until(&mut startup, &hello, expires);
    drop(startup);
    listener.set_nonblocking(true)?;
    loop {
        let remaining = expires.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            terminate_owned_backend_group(&mut backend)?;
            return Ok(());
        }
        let mut poll = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let wait = i32::try_from(remaining.as_millis().min(i32::MAX as u128)).unwrap_or(i32::MAX);
        let ready = unsafe { libc::poll(&mut poll, 1, wait) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(std::io::Error::last_os_error().into());
        }
        if ready == 0 {
            continue;
        }
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        };
        if crate::unix::peer(&stream)?.uid != xmsg::client::current_uid() {
            continue;
        }
        #[cfg(test)]
        let mut accept_signal = if let Some(probe) = &manifest.accept_probe {
            let mut signal = UnixStream::connect(probe)?;
            frame_until(&mut signal, &"accepted", expires)?;
            let mut go = [0u8; 1];
            DeadlineIo::new(&mut signal, expires)?.read_exact(&mut go)?;
            expires = std::time::Instant::now() + Duration::from_millis(manifest.max_wall_ms);
            Some(signal)
        } else {
            None
        };
        let per_request_deadline = std::time::Instant::now() + Duration::from_secs(3);
        let request_deadline = expires.min(per_request_deadline);
        let request: SupervisorRequest = match read_frame_until(&stream, request_deadline) {
            Ok(r) => r,
            Err(_) => {
                #[cfg(test)]
                if let Some(mut signal) = accept_signal.take() {
                    let now = std::time::Instant::now();
                    let reason = if now >= per_request_deadline {
                        "request_deadline_expired"
                    } else if now >= expires {
                        "wall_budget_expired"
                    } else {
                        "read_error"
                    };
                    let _ = frame_until(&mut signal, &reason, now + Duration::from_secs(1));
                }
                continue;
            }
        };
        hello.running = backend_live(&mut backend, output_fd)?;
        let expected = match &request {
            SupervisorRequest::Attach { identity, .. }
            | SupervisorRequest::Stop { identity }
            | SupervisorRequest::ReadEvents { identity, .. }
            | SupervisorRequest::SubmitNative { identity, .. }
            | SupervisorRequest::SubmitDecision { identity, .. }
            | SupervisorRequest::ReadChoice { identity, .. }
            | SupervisorRequest::Compact { identity, .. } => identity,
        };
        if expected != &manifest.identity {
            continue;
        }
        if matches!(
            request,
            SupervisorRequest::SubmitNative { .. }
                | SupervisorRequest::SubmitDecision { .. }
                | SupervisorRequest::ReadChoice { .. }
                | SupervisorRequest::Compact { .. }
        ) {
            continue;
        }
        if let SupervisorRequest::ReadEvents { after, max, .. } = request {
            if max == 0 || max > 32 || after > hello.event_cursor {
                continue;
            }
            let mut response = hello.clone();
            response.events = events
                .iter()
                .filter(|e| e.cursor > after)
                .take(usize::from(max))
                .cloned()
                .collect();
            frame_until(&mut stream, &response, request_deadline)?;
            continue;
        }
        if matches!(request, SupervisorRequest::Stop { .. }) {
            terminate_owned_backend_group(&mut backend)?;
            hello.event_cursor += 1;
            let event = SupervisorEvent {
                cursor: hello.event_cursor,
                frame: serde_json::json!({"kind":"owned_backend_stop_attempt"}),
            };
            let raw = serde_json::to_vec(&event).map_err(|_| SupervisorError::Protocol)?;
            if event_bytes
                .checked_add(raw.len() + 1)
                .is_none_or(|n| n > manifest.max_content_bytes as usize)
            {
                return Err(SupervisorError::Protocol);
            }
            log.write_all(&raw)?;
            log.write_all(b"\n")?;
            log.sync_data()?;
            hello.running = false;
            hello.stopped = false;
            frame_until(&mut stream, &hello, request_deadline)?;
            return Ok(());
        }
        // A caller that gave up waiting does not end the supervisor, as in the real runtime.
        let _ = frame_until(&mut stream, &hello, request_deadline);
    }
}

fn restore_startup_cloexec(fd: libc::c_int) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
