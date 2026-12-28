use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

use crate::agy::AgyConfig;
use crate::error::AppError;
use crate::http::AppState;
use crate::pi::PiStore;
use crate::process;
use crate::registry::{self, Session};
use crate::surface;

pub(crate) mod connection;
mod leaf;

pub use crate::client::wire::AgentFrame;

/// Parses one `agent.sock` frame, refusing mismatched `schema_version` or retired v1 fields
/// with an actionable stale-client diagnostic naming the session restart.
pub fn parse_agent_frame(line: &str) -> Result<AgentFrame, AppError> {
    let raw: Option<serde_json::Value> = serde_json::from_str(line).ok();
    let mut normalized_line: Option<String> = None;
    if let Some(obj) = raw.as_ref().and_then(serde_json::Value::as_object) {
        if let Some(ver_val) = obj.get("schema_version") {
            match ver_val.as_u64() {
                Some(v) if v == u64::from(surface::MCP_SCHEMA_VERSION) => {}
                Some(v) => {
                    return Err(AppError::BadRequest(format!(
                        "stale xmsg mcp client (schema_version {v}, server expects {}): restart the session to load the current xmsg mcp binary",
                        surface::MCP_SCHEMA_VERSION
                    )));
                }
                None => {
                    return Err(AppError::BadRequest(
                        "schema_version must be an integer".to_string(),
                    ));
                }
            }
        }
        if !obj.contains_key("action") {
            if let Some(op_val) = obj.get("op").and_then(serde_json::Value::as_str) {
                let mut cloned = obj.clone();
                cloned.remove("op");
                cloned.insert(
                    "action".to_string(),
                    serde_json::Value::String(op_val.to_string()),
                );
                normalized_line = serde_json::to_string(&cloned).ok();
            }
        }
    }

    let to_parse = normalized_line.as_deref().unwrap_or(line);
    match surface::parse_frame::<AgentFrame>(to_parse) {
        Ok(frame) => Ok(frame),
        Err(AppError::BadRequest(detail)) => {
            if let Some(obj) = raw.as_ref().and_then(serde_json::Value::as_object) {
                let is_stale_v1 = obj
                    .get("schema_version")
                    .and_then(serde_json::Value::as_u64)
                    != Some(u64::from(surface::MCP_SCHEMA_VERSION));
                if is_stale_v1 {
                    let hint = if obj.contains_key("ref") || obj.contains_key("push_replies") {
                        Some("use 'to' instead of 'ref'")
                    } else if obj.contains_key("messageId") {
                        Some("use 'message_id' instead of 'messageId'")
                    } else if obj.contains_key("host") {
                        Some("use 'node' instead of 'host'")
                    } else {
                        None
                    };
                    if let Some(hint) = hint {
                        return Err(AppError::BadRequest(format!(
                            "{detail}; stale xmsg mcp client (schema v1 talking to server v{}): {hint}, and restart the session to load the current xmsg mcp binary",
                            surface::MCP_SCHEMA_VERSION
                        )));
                    }
                }
            }
            Err(AppError::BadRequest(detail))
        }
        Err(other) => Err(other),
    }
}

pub(crate) fn own_executor_launch() -> Option<String> {
    std::env::var("XMSG_EXECUTOR_LAUNCH")
        .ok()
        .filter(|nonce| crate::client::valid_executor_launch_nonce(nonce))
}

pub use crate::client::current_uid;

/// Creates `dir` and any missing parents at mode 0700 in the `mkdir` call itself, so no
/// concurrent caller can observe it at the umask mode; an existing directory is left as is.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Binds a unix listener and publishes it at `sock_path` already at mode 0600. It binds at a
/// temporary sibling in the same directory, sets the mode there, then renames it into place, so
/// no client ever sees the final path at the umask mode. The caller has already refused a live
/// listener at `sock_path`; the rename replaces only a stale file.
pub fn bind_private_socket(sock_path: &Path) -> io::Result<UnixListener> {
    let mut random = [0u8; 4];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let tmp = sock_path.with_file_name(format!(
        ".{:x}.{:08x}",
        std::process::id(),
        u32::from_ne_bytes(random)
    ));
    if std::os::unix::net::SocketAddr::from_pathname(&tmp).is_err() {
        // The temp name overflows sun_path (104 bytes on macOS) where the final path may still
        // fit: bind in place and accept the bind-to-chmod window rather than refuse a path that
        // binds today. A final path that does not fit fails in this bind as it did before.
        let listener = UnixListener::bind(sock_path)?;
        #[cfg(any(test, feature = "test-hooks"))]
        socket_publish_hook::hit(sock_path);
        set_socket_private(sock_path)?;
        return Ok(listener);
    }
    let listener = UnixListener::bind(&tmp)?;
    #[cfg(any(test, feature = "test-hooks"))]
    socket_publish_hook::hit(sock_path);
    let published = set_socket_private(&tmp).and_then(|()| {
        fs::rename(&tmp, sock_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to publish socket at {}: {e}", sock_path.display()),
            )
        })
    });
    if let Err(e) = published {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(listener)
}

fn set_socket_private(sock_path: &Path) -> io::Result<()> {
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("failed to set permissions on {}: {e}", sock_path.display()),
        )
    })
}

/// Pauses [`bind_private_socket`] between its bind and its publish, for the test that proves the
/// final path is never visible at a non-0600 mode.
#[cfg(any(test, feature = "test-hooks"))]
pub mod socket_publish_hook {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Barrier, Mutex};

    static PAUSE: Mutex<Option<(PathBuf, Arc<Barrier>)>> = Mutex::new(None);

    /// The next bind of `sock_path` waits on `barrier` twice: once on reaching the pause, once
    /// to be released.
    pub fn pause_once(sock_path: PathBuf, barrier: Arc<Barrier>) {
        *PAUSE.lock().unwrap() = Some((sock_path, barrier));
    }

    pub(crate) fn hit(sock_path: &Path) {
        let barrier = {
            let mut pause = PAUSE.lock().unwrap();
            match pause.as_ref() {
                Some((path, _)) if path == sock_path => pause.take().map(|(_, b)| b),
                _ => None,
            }
        };
        if let Some(barrier) = barrier {
            barrier.wait();
            barrier.wait();
        }
    }
}

pub fn ensure_secure_socket_dir(dir: &Path, expected_uid: u32) -> Result<(), AppError> {
    if !dir.exists() {
        create_private_dir(dir).map_err(|e| {
            AppError::InsecureSocketDir(format!(
                "failed to create directory {}: {e}",
                dir.display()
            ))
        })?;
    }

    let meta = fs::symlink_metadata(dir).map_err(|e| {
        AppError::InsecureSocketDir(format!("failed to inspect {}: {e}", dir.display()))
    })?;

    if meta.file_type().is_symlink() {
        return Err(AppError::InsecureSocketDir(format!(
            "path {} is a symlink",
            dir.display()
        )));
    }

    if !meta.is_dir() {
        return Err(AppError::InsecureSocketDir(format!(
            "path {} is not a directory",
            dir.display()
        )));
    }

    let actual_uid = meta.uid();
    if actual_uid != expected_uid {
        return Err(AppError::InsecureSocketDir(format!(
            "directory {} is owned by UID {}, expected UID {}",
            dir.display(),
            actual_uid,
            expected_uid
        )));
    }

    let actual_mode = meta.permissions().mode() & 0o777;
    if actual_mode != 0o700 {
        return Err(AppError::InsecureSocketDir(format!(
            "directory {} has mode {:o}, expected 0700",
            dir.display(),
            actual_mode
        )));
    }

    Ok(())
}

/// Resolves `<runtime dir>/xmsg`: `$XDG_RUNTIME_DIR` when set, otherwise the
/// platform's per-user runtime dir (the Darwin user temp dir on macOS).
pub fn socket_dir_for_env(xdg_var: Option<&str>) -> Result<PathBuf, AppError> {
    match xdg_var {
        Some(val) if !val.trim().is_empty() => Ok(PathBuf::from(val).join("xmsg")),
        _ => crate::process::fallback_runtime_dir()
            .map(|d| d.join("xmsg"))
            .ok_or_else(|| AppError::InsecureSocketDir(
                "XDG_RUNTIME_DIR environment variable is not set. Sockets cannot be safely created without a secure runtime directory."
                    .to_string(),
            )),
    }
}

pub fn default_register_sock_path() -> Result<PathBuf, AppError> {
    crate::install_paths::resolve_client_endpoint("register", None, None, false)
        .map_err(|e| AppError::InsecureSocketDir(e.to_string()))
}

pub fn default_agent_sock_path() -> Result<PathBuf, AppError> {
    crate::install_paths::resolve_client_endpoint("agent", None, None, false)
        .map_err(|e| AppError::InsecureSocketDir(e.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_caller_session(
    proc_root: &Path,
    sessions_dirs: &(impl crate::registry::SessionDirs + ?Sized),
    agy_config: &AgyConfig,
    agy_store: &crate::agy::AgyStore,
    pi_store: &PiStore,
    svc_store: &crate::svc::SvcStore,
    conn: Option<&rusqlite::Connection>,
    peer_pid: u32,
) -> Result<Session, AppError> {
    let peer = crate::process::PeerCred::unpinned(0, peer_pid);
    resolve_caller_session_peer(
        proc_root,
        sessions_dirs,
        agy_config,
        agy_store,
        pi_store,
        svc_store,
        conn,
        &peer,
    )
}

#[derive(Debug, Clone)]
pub enum CallerTrace {
    Session(Session),
    SessionWithReg(Session, String),
    CodexOwner {
        owner_pid: u32,
        owner_starttime: String,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_caller_session_peer(
    proc_root: &Path,
    sessions_dirs: &(impl crate::registry::SessionDirs + ?Sized),
    agy_config: &AgyConfig,
    agy_store: &crate::agy::AgyStore,
    pi_store: &PiStore,
    svc_store: &crate::svc::SvcStore,
    conn: Option<&rusqlite::Connection>,
    peer: &crate::process::PeerCred,
) -> Result<Session, AppError> {
    match resolve_caller_session_peer_inner(
        proc_root,
        &registry::read_session_entries(sessions_dirs),
        agy_config,
        agy_store,
        pi_store,
        svc_store,
        conn,
        None,
        peer,
    )? {
        CallerTrace::Session(s) | CallerTrace::SessionWithReg(s, _) => Ok(s),
        CallerTrace::CodexOwner { .. } => Err(AppError::NotRecipient(
            "codex MCP call is missing runtime _meta (sessionId/threadId); refresh MCP or restart the codex session"
                .to_string(),
        )),
    }
}

fn walk_end_not_recipient(peer_pid: u32, end: Option<crate::process::WalkEnd>) -> AppError {
    use crate::process::WalkEnd;
    AppError::NotRecipient(match end {
        Some(WalkEnd::Younger { parent, child }) => {
            format!("peer PID {peer_pid}: parent {parent} of {child} is not older than it")
        }
        Some(WalkEnd::Unreadable(pid)) => format!(
            "peer PID {peer_pid}: the start time of {pid} cannot be read, so its ancestry is unproven"
        ),
        Some(WalkEnd::Reused(pid)) => {
            format!("peer PID {peer_pid}: PID {pid} was reused while its ancestry was walked")
        }
        Some(WalkEnd::Root) | None => {
            format!("peer PID {peer_pid} does not descend from an active agent session")
        }
    })
}

fn trace_caller_with_steps<I>(
    state: &AppState,
    peer_pid: u32,
    steps: I,
) -> Result<Option<CallerTrace>, AppError>
where
    I: Iterator<Item = (u32, String)>,
{
    if state.multi_principal_leaf() {
        return Err(AppError::NotRecipient(
            "leaf service connection is unbound".into(),
        ));
    }
    // In leaf mode the caller's identity is the leaf principal plus the existing uid check, matching http_sender.
    if let Some(p) = state.leaf_principal().filter(|_| state.is_leaf()) {
        return Ok(Some(CallerTrace::Session(surface::service_session(
            surface::leaf_service_name(p),
        ))));
    }
    let codex_cfg = {
        let rt_arc = crate::codex::for_state(state);
        let mut cfg = rt_arc.lock().unwrap().config.clone();
        cfg.proc_root = state.agy_config.proc_root.clone();
        Some(cfg)
    };
    let claude_sessions = registry::read_session_entries(&state.sessions_dirs);
    let db = state.db.lock().ok();
    resolve_caller_session_steps(
        &state.agy_config.proc_root,
        &claude_sessions,
        &state.agy_config,
        &state.agy_store,
        &state.pi_store,
        &state.svc_store,
        db.as_deref(),
        codex_cfg.as_ref(),
        peer_pid,
        steps,
    )
}

pub fn trace_caller_or_codex_owner(
    state: &AppState,
    peer: &crate::process::PeerCred,
) -> Result<CallerTrace, AppError> {
    let mut walk = crate::process::Ancestry::from_peer(&state.agy_config.proc_root, peer);
    match trace_caller_with_steps(state, peer.pid_or_zero(), walk.by_ref().take(32))? {
        Some(trace) => Ok(trace),
        None => Err(walk_end_not_recipient(peer.pid_or_zero(), walk.end())),
    }
}

fn trace_caller_or_codex_owner_from_ancestry(
    state: &AppState,
    peer: &crate::process::PeerCred,
    accept_ancestry: &[(u32, String)],
) -> Result<CallerTrace, AppError> {
    match trace_caller_with_steps(
        state,
        peer.pid_or_zero(),
        accept_ancestry.iter().take(32).cloned(),
    )? {
        Some(trace) => Ok(trace),
        None => Err(walk_end_not_recipient(peer.pid_or_zero(), None)),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_caller_session_peer_inner(
    proc_root: &Path,
    claude_sessions: &[crate::registry::SessionFileEntry],
    agy_config: &AgyConfig,
    agy_store: &crate::agy::AgyStore,
    pi_store: &PiStore,
    svc_store: &crate::svc::SvcStore,
    conn: Option<&rusqlite::Connection>,
    codex_config: Option<&crate::codex::CodexConfig>,
    peer: &crate::process::PeerCred,
) -> Result<CallerTrace, AppError> {
    let mut walk = crate::process::Ancestry::from_peer(proc_root, peer);
    match resolve_caller_session_steps(
        proc_root,
        claude_sessions,
        agy_config,
        agy_store,
        pi_store,
        svc_store,
        conn,
        codex_config,
        peer.pid_or_zero(),
        walk.by_ref().take(32),
    ) {
        Ok(Some(trace)) => Ok(trace),
        Err(e) => Err(e),
        Ok(None) => {
            use crate::process::WalkEnd;
            Err(AppError::NotRecipient(match walk.end() {
                Some(WalkEnd::Younger { parent, child }) => {
                    format!(
                        "peer PID {}: parent {parent} of {child} is not older than it",
                        peer.pid_or_zero()
                    )
                }
                Some(WalkEnd::Unreadable(pid)) => format!(
                    "peer PID {}: the start time of {pid} cannot be read, so its ancestry is unproven",
                    peer.pid_or_zero()
                ),
                Some(WalkEnd::Reused(pid)) => {
                    format!(
                        "peer PID {}: PID {pid} was reused while its ancestry was walked",
                        peer.pid_or_zero()
                    )
                }
                Some(WalkEnd::Root) | None => {
                    format!(
                        "peer PID {} does not descend from an active agent session",
                        peer.pid_or_zero()
                    )
                }
            }))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_caller_session_steps<I>(
    proc_root: &Path,
    claude_sessions: &[crate::registry::SessionFileEntry],
    _agy_config: &AgyConfig,
    agy_store: &crate::agy::AgyStore,
    pi_store: &PiStore,
    svc_store: &crate::svc::SvcStore,
    conn: Option<&rusqlite::Connection>,
    codex_config: Option<&crate::codex::CodexConfig>,
    peer_pid: u32,
    steps: I,
) -> Result<Option<CallerTrace>, AppError>
where
    I: Iterator<Item = (u32, String)>,
{
    for (curr_pid, st) in steps.take(32) {
        // Each store is matched against `st`, the start the walk read, never a re-read.
        // 0. A plugin process holds its addresses per session, so it maps to none: a caller
        // reaching it is anonymous (HA2, harness gate v0 C2).
        if let Some(c) = conn {
            if crate::plugin::is_plugin_process(c, curr_pid, &st)
                .map_err(|e| AppError::Internal(e.to_string()))?
            {
                return Err(AppError::NotRecipient(format!(
                    "peer PID {peer_pid} reaches plugin process {curr_pid}, whose addresses are per session"
                )));
            }
        }

        // 1. Check Claude sessions
        for entry in claude_sessions {
            if entry.pid == curr_pid
                && crate::process::claude_start_token_matches(proc_root, &st, &entry.proc_start)
            {
                if let Some(c) = conn {
                    if crate::claim::is_non_claude_instance(c, &entry.session_id).unwrap_or(false) {
                        continue;
                    }
                }
                let mut session: Session = entry.clone().into();
                let mut reg = None;
                if let Some(c) = conn {
                    if let Ok(Some(claim)) =
                        crate::claim::get_active_claim_for_proc(c, entry.pid, &entry.proc_start)
                    {
                        if claim.id != entry.session_id {
                            continue;
                        }
                        session.name = crate::claim::effective_label(c, &claim)
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                        session.session_id = claim.address();
                        reg = Some(claim.reg());
                    }
                }
                return Ok(Some(match reg {
                    Some(r) => CallerTrace::SessionWithReg(session, r),
                    None => CallerTrace::Session(session),
                }));
            }
        }

        // 2. Check Antigravity registered sessions
        {
            let agy_lock = agy_store.read().unwrap();
            for info in agy_lock.values() {
                if info.pid > 0
                    && info.pid == curr_pid
                    && !info.starttime.is_empty()
                    && info.starttime == st
                {
                    let session = Session {
                        session_id: info.conversation_id.clone(),
                        name: info.label.clone(),
                        pid: info.pid,
                        cwd: "/".to_string(),
                        status: "idle".to_string(),
                        kind: "interactive".to_string(),
                        entrypoint: None,
                        version: None,
                        started_at: info.registered_at.max(0) as u64,
                        updated_at: info.registered_at.max(0) as u64,
                        harness: "agy".to_string(),
                        registered: Some(info.has_credentials()),
                    };
                    return Ok(Some(if info.reg.is_empty() {
                        CallerTrace::Session(session)
                    } else {
                        CallerTrace::SessionWithReg(session, info.reg.clone())
                    }));
                }
            }
        }

        // 3. Check Pi sessions
        {
            let pi_lock = pi_store.read().unwrap();
            for info in pi_lock.values() {
                if info.pid == curr_pid && info.starttime == st {
                    let session = Session {
                        session_id: info.session_id.clone(),
                        name: info.name.clone(),
                        pid: info.pid,
                        cwd: info.cwd.clone(),
                        status: "idle".to_string(),
                        kind: "interactive".to_string(),
                        entrypoint: None,
                        version: None,
                        started_at: info.registered_at as u64,
                        updated_at: info.registered_at as u64,
                        harness: "pi".to_string(),
                        registered: Some(true),
                    };
                    return Ok(Some(if info.reg.is_empty() {
                        CallerTrace::Session(session)
                    } else {
                        CallerTrace::SessionWithReg(session, info.reg.clone())
                    }));
                }
            }
        }

        // 4. Check Svc sessions (hop 0 only: a service daemon is attested by its own
        //    --svc-exe binary at peer_pid (GI-9); child processes spawned by a service
        //    must not inherit the service's identity on agent.sock). Collect all matching
        //    entries for `(curr_pid, st)` and refuse if more than one matches (XR4), never
        //    taking the first match in HashMap iteration order.
        if curr_pid == peer_pid {
            let svc_lock = svc_store.read().unwrap();
            let matches: Vec<&crate::svc::SvcSessionInfo> = svc_lock
                .values()
                .filter(|info| info.pid == curr_pid && info.starttime == st)
                .collect();
            match matches.as_slice() {
                [] => {}
                [info] => {
                    return Ok(Some(CallerTrace::Session(Session {
                        session_id: info.session_id.clone(),
                        name: Some(info.name.clone()),
                        pid: info.pid,
                        cwd: info.cwd.clone(),
                        status: "idle".to_string(),
                        kind: "daemon".to_string(),
                        entrypoint: None,
                        version: None,
                        started_at: info.registered_at as u64,
                        updated_at: info.registered_at as u64,
                        harness: "svc".to_string(),
                        registered: Some(true),
                    })));
                }
                many => {
                    let mut names: Vec<&str> =
                        many.iter().map(|info| info.session_id.as_str()).collect();
                    names.sort_unstable();
                    return Err(AppError::Ambiguous(format!(
                        "process {curr_pid} matches multiple registered services: {}",
                        names.join(", ")
                    )));
                }
            }
        }

        // 5. Check trusted Codex owner (HA9-A.codex §2.2, C4): stop the ancestry walk at
        //    the nearest trusted Codex process `O = (curr_pid, st)` so a Codex caller never
        //    falls through to an outer shell or ancestor harness session.
        if let Some(cfg) = codex_config {
            if crate::codex::is_trusted_codex_owner_step(cfg, curr_pid, &st).is_some() {
                return Ok(Some(CallerTrace::CodexOwner {
                    owner_pid: curr_pid,
                    owner_starttime: st,
                }));
            }
        }
    }

    Ok(None)
}

pub async fn bind_agent_listener(sock_path: &Path, my_uid: u32) -> io::Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        if let Err(e) = ensure_secure_socket_dir(parent, my_uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                e.to_string(),
            ));
        }
    }
    if sock_path.exists() {
        if tokio::net::UnixStream::connect(sock_path).await.is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another server instance is actively listening on {}",
                    sock_path.display()
                ),
            ));
        }
        let _ = fs::remove_file(sock_path);
    }

    bind_private_socket(sock_path)
}

pub async fn run_agent_server(
    sock_path: PathBuf,
    state: Arc<AppState>,
    my_uid: u32,
) -> io::Result<()> {
    let listener = bind_agent_listener(&sock_path, my_uid).await?;
    run_agent_server_with_listener(listener, state, my_uid).await
}

fn record_codex_executor_launch(
    state: &AppState,
    peer: &process::PeerCred,
    root_id: &str,
    payload: &serde_json::Value,
) {
    let Some(nonce) = payload
        .get("xmsg_executor_launch")
        .and_then(|nonce| nonce.as_str())
        .filter(|nonce| crate::client::valid_executor_launch_nonce(nonce))
    else {
        return;
    };
    let Ok((owner_pid, owner_starttime)) = find_trusted_codex_owner_for_hook(state, peer) else {
        return;
    };
    if let Some(root) = crate::codex::resolve_codex_root(&state.db, root_id)
        .filter(|root| root.owner_pid == owner_pid && root.owner_starttime == owner_starttime)
    {
        if let Ok(environment) = crate::process::environ(&state.agy_config.proc_root, owner_pid) {
            if crate::codex_relay::managed_control_socket_from_env(&environment).is_some() {
                let mut candidates = environment
                    .split(|byte| *byte == 0)
                    .filter_map(|entry| entry.strip_prefix(b"XMSG_EXECUTOR_LAUNCH="));
                if candidates.next() != Some(nonce.as_bytes()) || candidates.next().is_some() {
                    return;
                }
            }
        }
        record_executor_launch(
            state,
            Some(nonce),
            &root.root_id,
            "codex",
            &format!("codex:{}", root.generation),
        );
    }
}

fn record_executor_launch(
    state: &AppState,
    nonce: Option<&str>,
    address: &str,
    harness: &str,
    registration: &str,
) {
    let Some(nonce) = nonce.filter(|n| crate::client::valid_executor_launch_nonce(n)) else {
        return;
    };
    let result = (|| -> rusqlite::Result<()> {
        let mut db = state.db.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        let tx = db.transaction()?;
        tx.execute(
            "DELETE FROM executor_launch_tags
             WHERE address=?2 AND harness=?3 AND (nonce!=?1 OR registration!=?4)",
            rusqlite::params![nonce, address, harness, registration],
        )?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO executor_launch_tags(nonce,address,harness,registration)
             VALUES (?1,?2,?3,?4)",
            rusqlite::params![nonce, address, harness, registration],
        )?;
        if inserted != 0 {
            tx.execute(
                "DELETE FROM executor_launch_tags WHERE rowid IN
                 (SELECT rowid FROM executor_launch_tags ORDER BY rowid DESC LIMIT -1 OFFSET 2048)",
                [],
            )?;
        }
        tx.commit()
    })();
    if result.is_err() {
        tracing::warn!("failed to record executor launch tag");
    }
}

pub(crate) async fn resolve_executor_launch(
    state: &AppState,
    nonce: &str,
    pane_pid: u32,
) -> Result<Option<crate::team_brief::Endpoint>, AppError> {
    if !crate::client::valid_executor_launch_nonce(nonce) || pane_pid <= 1 {
        return Err(AppError::BadRequest(
            "invalid executor launch lookup".to_owned(),
        ));
    }
    let db_err = |e: rusqlite::Error| AppError::Internal(e.to_string());
    let tags: Vec<(String, String, String)> = {
        let db = state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut query = db
            .prepare("SELECT address,harness,registration FROM executor_launch_tags WHERE nonce=?1")
            .map_err(db_err)?;
        let rows = query
            .query_map([nonce], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)?
    };
    let claims = if tags.iter().any(|(_, harness, _)| harness == "claude") {
        crate::claim::sync_claims(
            &state.db,
            &state.agy_config.proc_root,
            &state.sessions_dirs,
            &state.node_name,
        )
        .await?
    } else {
        Vec::new()
    };
    let awaiting = if tags.iter().any(|(_, harness, _)| harness == "codex") {
        crate::codex::awaiting_startup_recovery(&state.db)
    } else {
        Default::default()
    };
    let mut live = None;
    for (address, harness, registration) in tags {
        let registered = match harness.as_str() {
            "claude" => claims.iter().any(|(claim, _)| {
                claim.pid == pane_pid && claim.address() == address && claim.reg() == registration
            }),
            "codex" => {
                !awaiting.contains(&address)
                    && crate::codex::resolve_codex_root(&state.db, &address).is_some_and(|root| {
                        root.owner_pid == pane_pid
                            && format!("codex:{}", root.generation) == registration
                    })
            }
            "agy" => state
                .agy_store
                .read()
                .unwrap()
                .get(&address)
                .is_some_and(|info| {
                    info.pid == pane_pid
                        && info.reg == registration
                        && crate::agy::is_agy_session_alive(&state.agy_config.proc_root, info)
                }),
            _ => false,
        };
        if registered {
            // Inherited tags on multiple live roots do not identify a single pane.
            if live.is_some() {
                live = None;
                break;
            }
            live = Some(crate::team_brief::Endpoint {
                session: address,
                harness,
                registration,
            });
        }
    }
    Ok(live)
}

async fn lookup_executor_launch(
    state: &AppState,
    label: Option<&crate::client::ExecutorLaunchLabel>,
    nonce: &str,
    pane_pid: u32,
) -> Result<serde_json::Value, AppError> {
    let live = resolve_executor_launch(state, nonce, pane_pid).await?;
    let witness = live
        .as_ref()
        .map(|e| crate::mesh::witness(&e.harness, &e.session, &e.registration));
    if let Some(label) = label {
        let endpoint = live
            .as_ref()
            .ok_or_else(|| AppError::NotFoundDetail("no matching executor registration".into()))?;
        if label.node != state.node_name
            || witness.as_ref() != Some(&label.witness)
            || !crate::labels::record_executor(state, nonce, pane_pid, endpoint, &label.value)
                .map_err(|e| AppError::Internal(e.to_string()))?
        {
            return Err(AppError::Denied(
                "executor launch label does not match registration".into(),
            ));
        }
    }
    let mut response = serde_json::json!({
        "status":"ok",
        "registration_witness":witness,
        "address":live.as_ref().map(|endpoint| format!("{}@{}", endpoint.session, state.node_name)),
        "node":state.node_name,
    });
    if let Some(activity) = live
        .filter(|endpoint| endpoint.harness == "claude")
        .and_then(|endpoint| {
            let db = state.db.lock().ok()?;
            launch_activity(
                &db,
                &state.agy_config.proc_root,
                &endpoint.session,
                pane_pid,
            )
        })
    {
        response["activity"] = activity;
    }
    Ok(response)
}

/// The activity binding a launch lookup attests: the session's `state_epoch` and incarnation,
/// only while its activity row is owned by the pane's own live process on the current boot and not
/// ended. Only a bare Claude session id is looked up; an `id~N` instance never attests.
fn launch_activity(
    db: &rusqlite::Connection,
    proc_root: &Path,
    session_id: &str,
    pane_pid: u32,
) -> Option<serde_json::Value> {
    if session_id.contains('~') {
        return None;
    }
    let (state_epoch, incarnation, owner_pid, owner_started_at, owner_boot_id, ended_at) = db
        .query_row(
            "SELECT m.state_epoch,a.incarnation,a.owner_pid,a.owner_started_at,a.owner_boot_id,a.ended_at
             FROM session_activity a JOIN session_activity_meta m ON m.singleton=1
             WHERE a.address=?1",
            [session_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .ok()?;
    let current_boot = crate::process_identity::boot_id_for_proc_root(proc_root);
    // `ended_at` can stay NULL after the session stops, so the owner's boot + liveness are load-bearing.
    let owned = owner_pid == Some(i64::from(pane_pid))
        && ended_at.is_none()
        && current_boot
            .zip(owner_boot_id)
            .is_some_and(|(cur, row)| cur == row)
        && owner_pid.zip(owner_started_at).is_some_and(|(pid, start)| {
            u32::try_from(pid)
                .is_ok_and(|pid| registry::is_pid_live_in(proc_root, pid, &start.to_string()))
        });
    let incarnation = u64::try_from(incarnation).ok()?;
    owned.then(|| serde_json::json!({"state_epoch":state_epoch,"incarnation":incarnation}))
}

pub async fn run_agent_server_with_listener(
    listener: UnixListener,
    state: Arc<AppState>,
    my_uid: u32,
) -> io::Result<()> {
    run_agent_listener(
        listener,
        state,
        my_uid,
        #[cfg(feature = "mc-contracts")]
        None,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(feature = "mc-contracts")]
pub async fn run_agent_server_with_listener_and_requests(
    listener: UnixListener,
    state: Arc<AppState>,
    my_uid: u32,
    requests: Option<Arc<crate::session_reads::requests::daemon::DaemonRequests>>,
) -> io::Result<()> {
    run_agent_listener(
        listener,
        state,
        my_uid,
        requests,
        #[cfg(test)]
        None,
    )
    .await
}

async fn run_agent_listener(
    listener: UnixListener,
    state: Arc<AppState>,
    my_uid: u32,
    #[cfg(feature = "mc-contracts")] requests: Option<
        Arc<crate::session_reads::requests::daemon::DaemonRequests>,
    >,
    #[cfg(test)] after_activity_ack: Option<Arc<dyn Fn() + Send + Sync>>,
) -> io::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        let (stream, _) = tokio::select! {
            res = listener.accept() => match res {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("agent server accept error: {e}");
                    continue;
                }
            },
            Some(_) = tasks.join_next() => {
                continue;
            }
        };

        let peer = match process::peer_cred(&stream) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("failed to get peer creds on agent.sock: {e}");
                continue;
            }
        };

        let peer_uid = peer.uid;
        let peer_pid = peer.pid_or_zero();

        if peer_uid != my_uid {
            tracing::warn!("agent.sock rejected connection: UID mismatch {peer_uid} != {my_uid}");
            continue;
        }

        // In leaf mode the caller's identity is the leaf principal plus the uid check above, without /proc.
        let (initial_starttime, accept_dead_peer, accept_ancestry) = if state.is_leaf()
            || (peer.is_unmapped() && peer.is_pin_alive())
        {
            ("0".to_string(), false, Vec::new())
        } else if cfg!(target_os = "linux") {
            match peer.starttime(&state.agy_config.proc_root) {
                Ok(st) => {
                    let ancestry: Vec<(u32, String)> =
                        process::Ancestry::from_peer(&state.agy_config.proc_root, &peer)
                            .take(32)
                            .collect();
                    (st, false, ancestry)
                }
                Err(e) => {
                    tracing::debug!("peer PID {peer_pid} exited before accept starttime read: {e}");
                    (String::new(), true, Vec::new())
                }
            }
        } else {
            let st = match peer.starttime(&state.agy_config.proc_root) {
                Ok(st) => st,
                Err(e) => {
                    tracing::warn!(
                        "agent.sock: peer PID {peer_pid} disappeared before starttime read: {e}"
                    );
                    continue;
                }
            };
            let ancestry: Vec<(u32, String)> =
                process::Ancestry::from_peer(&state.agy_config.proc_root, &peer)
                    .take(32)
                    .collect();
            (st, false, ancestry)
        };

        let state_clone = state.clone();
        #[cfg(feature = "mc-contracts")]
        let requests_clone = requests.clone();
        #[cfg(test)]
        let after_activity_ack = after_activity_ack.clone();

        tasks.spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut buf_reader = BufReader::new(reader);
            let mut byte_buf = Vec::new();
            let max_frame = state_clone.max_body * 6 + 4096;
            let mut leaf_binding = None;
            let mut attested_agy_peer: Option<(String, u32, String)> = None;
            let mut last_pushed_escrow = crate::agy::AgyEscrowState::Empty;
            let mut escrow_rx = crate::agy::subscribe_agy_escrow();

            loop {
                if let Some((ref session_key, reg_pid, ref reg_starttime)) = attested_agy_peer {
                    if !peer.is_alive(&state_clone.agy_config.proc_root, &initial_starttime)
                        || crate::process::starttime(&state_clone.agy_config.proc_root, reg_pid)
                            .ok()
                            .as_deref()
                            != Some(reg_starttime.as_str())
                    {
                        break;
                    }
                    let desired = crate::agy::current_agy_escrow_state(
                        &state_clone.agy_store,
                        session_key,
                        reg_pid,
                        reg_starttime,
                    );
                    if desired != last_pushed_escrow {
                        let ev = match &desired {
                            crate::agy::AgyEscrowState::Active {
                                ls_address,
                                csrf_token,
                                label,
                                registered_at,
                            } => Some(serde_json::json!({
                                "event": "agy_escrow",
                                "ls_address": ls_address,
                                "csrf_token": csrf_token,
                                "label": label,
                                "registered_at": registered_at,
                            })),
                            crate::agy::AgyEscrowState::Stale => Some(serde_json::json!({
                                "event": "agy_escrow_clear",
                            })),
                            crate::agy::AgyEscrowState::Empty => {
                                if last_pushed_escrow != crate::agy::AgyEscrowState::Empty {
                                    Some(serde_json::json!({
                                        "event": "agy_escrow_clear",
                                    }))
                                } else {
                                    None
                                }
                            }
                        };
                        if let Some(ev) = ev {
                            if writer
                                .write_all(format!("{ev}\n").as_bytes())
                                .await
                                .is_err()
                                || writer.flush().await.is_err()
                            {
                                break;
                            }
                        }
                        last_pushed_escrow = desired;
                    }
                }

                let n = if attested_agy_peer.is_some() {
                    let mut limited = (&mut buf_reader).take((max_frame + 1) as u64);
                    tokio::select! {
                        res = limited.read_until(b'\n', &mut byte_buf) => res.unwrap_or(0),
                        _ = escrow_rx.changed() => {
                            continue;
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {
                            continue;
                        }
                    }
                } else {
                    (&mut buf_reader)
                        .take((max_frame + 1) as u64)
                        .read_until(b'\n', &mut byte_buf)
                        .await
                        .unwrap_or(0)
                };
                if n == 0 {
                    break;
                }
                if byte_buf.len() > max_frame || (n >= max_frame && !byte_buf.ends_with(b"\n")) {
                    let err_resp = serde_json::json!({
                        "status": "error",
                        "error": "bad_request",
                        "detail": "frame exceeds maximum allowed size"
                    });
                    let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                    break;
                }
                if !byte_buf.ends_with(b"\n") {
                    break;
                }

                let peer_dead = !state_clone.is_leaf()
                    && (accept_dead_peer
                        || !peer.is_alive(&state_clone.agy_config.proc_root, &initial_starttime));
                if !cfg!(target_os = "linux") && peer_dead {
                    tracing::warn!("agent.sock: peer PID {peer_pid} is no longer alive; closing");
                    break;
                }

                let line = match std::str::from_utf8(&byte_buf) {
                    Ok(s) => s.to_string(),
                    Err(_) => {
                        let err_resp = serde_json::json!({
                            "status": "error",
                            "error": "bad_request",
                            "detail": "invalid utf-8"
                        });
                        let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                        break;
                    }
                };
                byte_buf.clear();

                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                if state_clone.multi_principal_leaf() {
                    let response = leaf::dispatch(&state_clone, &peer, &mut leaf_binding, trimmed).await;
                    let written = match (&leaf_binding, response) {
                        (Some(bound), Ok(value)) => bound.generation.write(&mut writer, format!("{value}\n").as_bytes()).await,
                        (_, Err(error)) => writer.write_all(format!("{}\n", error.frame()).as_bytes()).await,
                        (None, Ok(_)) => break,
                    };
                    if written.is_err() || leaf_binding.is_none() {
                        break;
                    }
                    continue;
                }

                if let Ok(mut act_frame) =
                    serde_json::from_str::<crate::activity::ActivityFrame>(trimmed)
                {
                    if act_frame.action == "activity" {
                        if act_frame.harness == crate::activity::ActivityHarness::Claude {
                            let proc_root = &state_clone.agy_config.proc_root;
                            let mut walk = crate::process::Ancestry::from_peer(proc_root, &peer);
                            let step0 = if accept_dead_peer {
                                None
                            } else {
                                let s0 = accept_ancestry.first().cloned().or_else(|| walk.next());
                                let _ = writer.write_all(b"{\"ok\":true}\n").await;
                                let _ = writer.flush().await;
                                #[cfg(test)]
                                if let Some(after_ack) = &after_activity_ack {
                                    after_ack();
                                }
                                s0
                            };

                            #[cfg(test)]
                            {
                                let delay_ms = tests::POST_ACCEPT_DELAY_MS
                                    .load(std::sync::atomic::Ordering::SeqCst);
                                if delay_ms > 0 {
                                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms))
                                        .await;
                                }
                            }
                            let sessions =
                                crate::registry::read_session_entries(&state_clone.sessions_dirs);
                            let attested = step0.and_then(|s0| {
                                let match_entry = |(pid, st): &(u32, String)| {
                                    sessions.iter().find_map(|entry| {
                                        (entry.session_id == act_frame.session
                                            && entry.pid == *pid
                                            && crate::process::claude_start_token_matches(
                                                proc_root,
                                                st,
                                                &entry.proc_start,
                                            ))
                                        .then_some(crate::activity::OwnerProof {
                                            pid: *pid,
                                            started_at: st.parse::<u64>().unwrap_or(0),
                                        })
                                    })
                                };
                                if !accept_ancestry.is_empty() {
                                    accept_ancestry.iter().find_map(match_entry)
                                } else {
                                    std::iter::once(s0)
                                        .chain(walk.take(31))
                                        .find_map(|pair| match_entry(&pair))
                                }
                            });
                            let Some(attested) = attested else {
                                // Over-the-cap or unattested hook: only an existing, unambiguous
                                // live Claude registration matching the session may receive an
                                // ephemeral hint; otherwise record an unattributed drop.
                                let live_claude: Vec<_> = sessions
                                    .iter()
                                    .filter(|entry| {
                                        crate::process::starttime(proc_root, entry.pid)
                                            .ok()
                                            .is_some_and(|st| {
                                                crate::process::claude_start_token_matches(
                                                    proc_root,
                                                    &st,
                                                    &entry.proc_start,
                                                )
                                            })
                                    })
                                    .collect();
                                if live_claude.len() == 1
                                    && live_claude[0].session_id == act_frame.session
                                {
                                    crate::activity::record_internal_unverified_hook_hint(
                                        &state_clone.db,
                                        &live_claude[0].session_id,
                                        std::time::Instant::now(),
                                    );
                                } else {
                                    crate::activity::record_unverified_hook_drop(&state_clone.db);
                                }
                                if accept_dead_peer {
                                    break;
                                }
                                continue;
                            };
                            act_frame.owner = Some(attested);
                            if act_frame.event == "user_prompt_submit" {
                                if let Ok(db) = state_clone.db.lock() {
                                    let _ =
                                        crate::awaited_reply::note_prompt(&db, &act_frame.session);
                                }
                            }
                            if let Some(rt) = crate::activity::runtime_for_db(&state_clone.db) {
                                let _ = rt.tx.try_send(act_frame);
                            }
                            continue;
                        }
                        if !accept_dead_peer && !accept_ancestry.is_empty() {
                    if let Ok(AgentFrame::Usage {
                        session_id,
                        codex_session,
                        codex_thread,
                        codex_turn,
                        generation,
                        sample_key,
                        occupancy,
                        ..
                    }) = parse_agent_frame(trimmed)
                    {
                        let caller_trace = trace_caller_or_codex_owner_from_ancestry(
                            &state_clone,
                            &peer,
                            &accept_ancestry,
                        );
                        let resp = handle_agent_usage(
                            &state_clone,
                            caller_trace,
                            session_id,
                            codex_session,
                            codex_thread,
                            codex_turn,
                            generation,
                            sample_key,
                            occupancy,
                        );
                        let line = match resp {
                            Ok(val) => val.to_string(),
                            Err(e) => e.frame().to_string(),
                        };
                        if writer.write_all(format!("{line}\n").as_bytes()).await.is_err()
                            || writer.flush().await.is_err()
                        {
                            break;
                        }
                        continue;
                    }
                }

                if peer_dead {
                            tracing::warn!("peer PID {peer_pid} died or starttime changed");
                            break;
                        }
                        if act_frame.harness == crate::activity::ActivityHarness::Agy {
                            let fallback;
                            let ancestry = if accept_ancestry.is_empty() {
                                fallback = crate::process::Ancestry::from_peer(&state_clone.agy_config.proc_root, &peer)
                                    .take(32).collect::<Vec<_>>();
                                &fallback
                            } else {
                                &accept_ancestry
                            };
                            act_frame.owner = agy_activity_owner(&state_clone, &act_frame.session, ancestry);
                        }
                        let _ = writer.write_all(b"{\"ok\":true}\n").await;
                        let _ = writer.flush().await;
                        if act_frame.harness == crate::activity::ActivityHarness::Agy && act_frame.owner.is_none() {
                            continue;
                        }
                        if let Some(rt) = crate::activity::runtime_for_db(&state_clone.db) {
                            let _ = rt.tx.try_send(act_frame);
                        }
                        continue;
                    }
                }

                if !accept_dead_peer && !accept_ancestry.is_empty() {
                    if let Ok(AgentFrame::Usage {
                        session_id,
                        codex_session,
                        codex_thread,
                        codex_turn,
                        generation,
                        sample_key,
                        occupancy,
                        ..
                    }) = parse_agent_frame(trimmed)
                    {
                        let caller_trace = trace_caller_or_codex_owner_from_ancestry(
                            &state_clone,
                            &peer,
                            &accept_ancestry,
                        );
                        let resp = handle_agent_usage(
                            &state_clone,
                            caller_trace,
                            session_id,
                            codex_session,
                            codex_thread,
                            codex_turn,
                            generation,
                            sample_key,
                            occupancy,
                        );
                        let line = match resp {
                            Ok(val) => val.to_string(),
                            Err(e) => e.frame().to_string(),
                        };
                        if writer.write_all(format!("{line}\n").as_bytes()).await.is_err()
                            || writer.flush().await.is_err()
                        {
                            break;
                        }
                        continue;
                    }
                }

                if peer_dead {
                    tracing::warn!("peer PID {peer_pid} died or starttime changed");
                    break;
                }

                #[cfg(feature = "mc-contracts")]
                if let Ok(perm_frame) = serde_json::from_str::<
                    crate::session_reads::requests::daemon::ClaudePermissionFrame,
                >(trimmed)
                {
                    if matches!(
                        perm_frame.action.as_str(),
                        crate::session_reads::requests::daemon::CLAUDE_PERMISSION_ACTION
                            | crate::session_reads::requests::daemon::CODEX_PERMISSION_ACTION
                    ) {
                        let Some(reqs) = requests_clone.as_ref() else {
                            let _ = writer
                                .write_all(b"{\"status\":\"unavailable\"}\n")
                                .await;
                            let _ = writer.flush().await;
                            break;
                        };
                        match reqs.publish_frame(&perm_frame).await {
                            Ok((req_ref, mut rx)) => {
                                if writer.write_all(b"{\"status\":\"pending\"}\n").await.is_err()
                                    || writer.flush().await.is_err()
                                {
                                    reqs.withdraw(req_ref).await;
                                    break;
                                }
                                let mut cancel_buf = Vec::new();
                                let mut limited_cancel = (&mut buf_reader).take(64);
                                tokio::select! {
                                    res = &mut rx => {
                                        if let Ok(choice) = res {
                                            let decision = match choice {
                                                crate::session_reads::wire::PermissionDecision::AllowOnce => "allow_once",
                                                crate::session_reads::wire::PermissionDecision::Deny => "deny",
                                                _ => "",
                                            };
                                            if !decision.is_empty() {
                                                let msg = serde_json::json!({
                                                    "status": "decided",
                                                    "decision": decision,
                                                });
                                                let _ = writer.write_all(format!("{msg}\n").as_bytes()).await;
                                                let _ = writer.flush().await;
                                            }
                                        } else {
                                            reqs.withdraw(req_ref).await;
                                        }
                                    }
                                    _ = limited_cancel.read_until(b'\n', &mut cancel_buf) => {
                                        reqs.withdraw(req_ref).await;
                                    }
                                }
                            }
                            Err(status) => {
                                let msg = serde_json::json!({
                                    "status": "error",
                                    "detail": status.message(),
                                });
                                let _ = writer.write_all(format!("{msg}\n").as_bytes()).await;
                                let _ = writer.flush().await;
                            }
                        }
                        break;
                    }
                }

                let frame: AgentFrame = match parse_agent_frame(trimmed) {
                    Ok(f) => f,
                    Err(e) => {
                        let err = e.frame();
                        let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
                        continue;
                    }
                };

                if let AgentFrame::CodexHook {
                    event,
                    label,
                    payload,
                    ..
                } = frame
                {
                    let hook = match find_trusted_codex_owner_for_hook(&state_clone, &peer) {
                        Ok(owner) => handle_codex_hook_frame_for_owner(
                            &state_clone,
                            owner.clone(),
                            &event,
                            label.as_deref(),
                            &payload,
                        )
                        .await
                        .map(|outcome| (outcome, owner)),
                        Err(e) => Err(e),
                    };
                    match hook {
                        Ok((outcome, owner)) => {
                            record_codex_executor_launch(&state_clone, &peer, &outcome.root_id, &payload);
                            if let Some(rt) = crate::activity::runtime_for_db(&state_clone.db) {
                                let bg = if outcome.stdout.contains("\"decision\"")
                                    && outcome.stdout.contains("\"block\"")
                                {
                                    crate::activity::BackgroundPresence::Active
                                } else {
                                    crate::activity::BackgroundPresence::None
                                };
                                if let Some(frame) = codex_hook_activity(&event, &payload, &owner, bg) {
                                    let _ = rt.tx.try_send(frame);
                                }
                            }
                            let has_handoff = !outcome.handoff_ids.is_empty();
                            let resp_json = serde_json::json!({
                                "status": "ok",
                                "stdout": outcome.stdout,
                                "handoff_ids": outcome.handoff_ids,
                            });
                            let write_res = writer
                                .write_all(format!("{resp_json}\n").as_bytes())
                                .await;
                            let flush_res = writer.flush().await;
                            if has_handoff {
                                if write_res.is_err() || flush_res.is_err() {
                                    if let Ok(db) = state_clone.db.lock() {
                                        let _ = crate::storage::release_codex_handoff_to_pending(
                                            &db,
                                            &outcome.handoff_ids,
                                        );
                                    }
                                    break;
                                }
                                let mut ack_buf = Vec::new();
                                let mut limited = (&mut buf_reader).take(4096);
                                let ack_read = tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    limited.read_until(b'\n', &mut ack_buf),
                                )
                                .await;
                                let ack_action = match ack_read {
                                    Ok(Ok(n)) if n > 0 => std::str::from_utf8(&ack_buf)
                                        .ok()
                                        .and_then(|s| {
                                            serde_json::from_str::<serde_json::Value>(s.trim()).ok()
                                        })
                                        .and_then(|v| {
                                            v.get("ack")
                                                .and_then(serde_json::Value::as_str)
                                                .map(str::to_string)
                                        }),
                                    _ => None,
                                };
                                match ack_action.as_deref() {
                                    Some("accepted") => {
                                        if let Ok(db) = state_clone.db.lock() {
                                            let _ =
                                                crate::observe_effects::autocommit_registered(&db, |observed_connection| crate::storage::complete_codex_handoff_accepted(observed_connection, &outcome.root_id,
                                                &outcome.handoff_ids,));
                                        }
                                        let ok_line = serde_json::json!({ "status": "ok" });
                                        let _ = writer
                                            .write_all(format!("{ok_line}\n").as_bytes())
                                            .await;
                                        let _ = writer.flush().await;
                                    }
                                    Some("abort") => {
                                        if let Ok(db) = state_clone.db.lock() {
                                            let _ =
                                                crate::storage::release_codex_handoff_to_pending(
                                                    &db,
                                                    &outcome.handoff_ids,
                                                );
                                        }
                                        let ok_line = serde_json::json!({ "status": "ok" });
                                        let _ = writer
                                            .write_all(format!("{ok_line}\n").as_bytes())
                                            .await;
                                        let _ = writer.flush().await;
                                    }
                                    _ => {
                                        if let Ok(db) = state_clone.db.lock() {
                                            let _ = crate::observe_effects::autocommit_registered(&db, |observed_connection| crate::storage::mark_codex_handoff_unknown(observed_connection, &outcome.handoff_ids,));
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            let emit_note = if canonical_codex_note_event(&event).is_some() {
                                if let Some(sid) = payload
                                    .get("session_id")
                                    .and_then(serde_json::Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    let rt_arc = crate::codex::for_state(&state_clone);
                                    let mut rt = rt_arc.lock().unwrap();
                                    rt.store.take_unavailable_note(sid)
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            let mut err = e.frame();
                            if let Some(obj) = err.as_object_mut() {
                                obj.insert(
                                    "emit_unavailable_note".to_string(),
                                    serde_json::Value::Bool(emit_note),
                                );
                            }
                            let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
                            let _ = writer.flush().await;
                        }
                    }
                    continue;
                }
                if let AgentFrame::CodexRevoke {
                    session_id,
                    revoked,
                    ..
                } = frame
                {
                    let line = match apply_codex_revoke(&state_clone, &session_id, revoked) {
                        Ok(ok_val) => ok_val.to_string(),
                        Err(e) => e.frame().to_string(),
                    };
                    let _ = writer.write_all(format!("{line}\n").as_bytes()).await;
                    let _ = writer.flush().await;
                    continue;
                }

                if let AgentFrame::ExecutorLaunchLookup { nonce, pane_pid, label, .. } = frame {
                    let response = match lookup_executor_launch(&state_clone, label.as_ref(), &nonce, pane_pid).await {
                        Ok(value) => value,
                        Err(error) => error.frame(),
                    };
                    let _ = writer.write_all(format!("{response}\n").as_bytes()).await;
                    continue;
                }

                let resp: Result<serde_json::Value, AppError> = match frame {
                    AgentFrame::CodexHook { .. } | AgentFrame::CodexRevoke { .. } | AgentFrame::ExecutorLaunchLookup { .. } => unreachable!(),
                    AgentFrame::McpStart {
                        ls_address,
                        csrf_token,
                        label,
                        registered_at,
                        executor_launch,
                        ..
                    } => {
                        let _ = crate::claim::sync_claims(
                            &state_clone.db,
                            &state_clone.agy_config.proc_root,
                            &state_clone.sessions_dirs,
                            &state_clone.node_name,
                        )
                        .await;
                        let caller_trace = trace_caller_or_codex_owner(&state_clone, &peer);

                        let has_escrow_fields = ls_address.is_some()
                            || csrf_token.is_some()
                            || label.is_some()
                            || registered_at.is_some();
                        match crate::agy::attest_mcp_caller_peer(
                            &state_clone.agy_config,
                            my_uid,
                            &peer,
                        ) {
                            Ok((reg, conv_id)) => {
                                let escrow_creds = match (ls_address, csrf_token) {
                                    (Some(ls), Some(csrf)) => {
                                        if ls.trim().is_empty()
                                            || csrf.trim().is_empty()
                                            || ls.contains('\0')
                                            || csrf.contains('\0')
                                        {
                                            let err = AppError::BadRequest(
                                                "ls_address and csrf_token in mcp_start must be non-empty"
                                                    .to_string(),
                                            )
                                            .frame();
                                            let _ = writer
                                                .write_all(format!("{err}\n").as_bytes())
                                                .await;
                                            continue;
                                        }
                                        Some(crate::agy::AgyCredentials {
                                            ls_address: ls,
                                            csrf_token: csrf,
                                            is_stale: false,
                                        })
                                    }
                                    (None, None) => None,
                                    _ => {
                                        let err = AppError::BadRequest(
                                            "mcp_start credential escrow requires both ls_address and csrf_token"
                                                .to_string(),
                                        )
                                        .frame();
                                        let _ = writer
                                            .write_all(format!("{err}\n").as_bytes())
                                            .await;
                                        continue;
                                    }
                                };
                                let evidence = crate::agy::RegistrationLabel::capture(&state_clone.agy_config.proc_root, reg.pid, &reg.starttime);
                                let session_key = conv_id.clone();
                                let mut restored_creds = false;
                                let registration_changed;
                                {
                                    // Decided and recorded under the db lock, as the agy hook request
                                    // does, so this env clear cannot land after the hook's env write.
                                    let db = state_clone.db.lock();
                                    let mut store_lock = state_clone.agy_store.write().unwrap();
                                    registration_changed = store_lock.get(&session_key).is_none_or(|info| info.pid != reg.pid || info.starttime != reg.starttime);
                                    if let (true, Ok(db)) = (registration_changed, &db) {
                                        let _ = crate::locator::record(db, &session_key, "agy", &conv_id, None);
                                    }
                                    let registered = store_lock
                                        .entry(session_key.clone())
                                        .and_modify(|current| {
                                            if current.pid != reg.pid
                                                || current.starttime != reg.starttime
                                            {
                                                restored_creds = escrow_creds.is_some();
                                                let mut info = crate::agy::AgySessionInfo::new(
                                                    conv_id.clone(),
                                                    reg.pid,
                                                    reg.starttime.clone(),
                                                    escrow_creds.clone(),
                                                );
                                                if let Some(reg_at) =
                                                    registered_at.filter(|&t| t > 0)
                                                {
                                                    info.registered_at = reg_at;
                                                }
                                                *current = info;
                                            } else {
                                                if current.credentials.is_none()
                                                    && escrow_creds.is_some()
                                                {
                                                    current.credentials = escrow_creds.clone();
                                                    restored_creds = true;
                                                }
                                                if let Some(reg_at) =
                                                    registered_at.filter(|&t| t > 0)
                                                {
                                                    if current.registered_at == 0
                                                        || reg_at < current.registered_at
                                                    {
                                                        current.registered_at = reg_at;
                                                    }
                                                }
                                            }
                                        })
                                        .or_insert_with(|| {
                                            restored_creds = escrow_creds.is_some();
                                            let mut info = crate::agy::AgySessionInfo::new(
                                                conv_id.clone(),
                                                reg.pid,
                                                reg.starttime.clone(),
                                                escrow_creds,
                                            );
                                            if let Some(reg_at) = registered_at.filter(|&t| t > 0) {
                                                info.registered_at = reg_at;
                                            }
                                            info
                                        });
                                    if let Ok(db) = &db {
                                        evidence.apply(db, registered);
                                    }
                                }
                                crate::agy::notify_agy_escrow();
                                if let Ok(db) = state_clone.db.lock() {
                                    let now = crate::storage::now_epoch_secs();
                                    let _ = crate::storage::mark_live(
                                        &db,
                                        &session_key,
                                        "agy",
                                        now,
                                    );
                                    let _ = crate::agy::rescan_agy_subagents(
                                        &db,
                                        &state_clone.agy_config.effective_brain_dir(),
                                        &session_key,
                                        now,
                                    );
                                    let _ = crate::agy::sweep_agy_subagent_queues(
                                        &db,
                                        &state_clone.agy_config.proc_root,
                                        &state_clone.agy_store,
                                    );
                                }
                                let _ = crate::claim::sync_claims(
                                    &state_clone.db,
                                    &state_clone.agy_config.proc_root,
                                    &state_clone.sessions_dirs,
                                    &state_clone.node_name,
                                )
                                .await;
                                if executor_launch.is_some() {
                                    let registration = state_clone
                                        .agy_store
                                        .read()
                                        .unwrap()
                                        .get(&session_key)
                                        .map(|info| info.reg.clone());
                                    if let Some(registration) = registration {
                                        record_executor_launch(
                                            &state_clone,
                                            executor_launch.as_deref(),
                                            &session_key,
                                            "agy",
                                            &registration,
                                        );
                                    }
                                }
                                attested_agy_peer = Some((
                                    session_key.clone(),
                                    reg.pid,
                                    reg.starttime.clone(),
                                ));
                                let resp = serde_json::json!({
                                    "status": "ok",
                                    "sessionId": session_key,
                                    "address": session_key,
                                });
                                let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                                let _ = writer.flush().await;
                                let has_creds = restored_creds
                                    || state_clone
                                        .agy_store
                                        .read()
                                        .unwrap()
                                        .get(&session_key)
                                        .and_then(|info| info.credentials.as_ref())
                                        .is_some_and(|c| !c.is_stale);
                                if has_creds {
                                    crate::agy::flush_agy_queue(
                                        &state_clone.agy_config,
                                        &state_clone.agy_store,
                                        &state_clone.db,
                                        &session_key,
                                        &conv_id,
                                        state_clone.reply_ttl,
                                    )
                                    .await;
                                }
                            }
                            Err(e) => {
                                if has_escrow_fields {
                                    let err_resp = serde_json::json!({
                                        "status": "error",
                                        "error": "unattested",
                                        "detail": format!("agy credential escrow rejected for non-agy caller: {e}"),
                                    });
                                    let _ = writer
                                        .write_all(format!("{err_resp}\n").as_bytes())
                                        .await;
                                    continue;
                                }
                                // Re-attest Codex root on MCP worker reconnect using the same writer-lock
                                // attestation as the hook path, or check Claude Code sessions via claim table.
                                // Check stale candidates before already-live roots so owners with multiple
                                // roots re-admit every stale root across reconnects. Only startup-recovery
                                // roots (`restart_pending`) qualify: an unsubscribe or SessionEnd park stays
                                // parked until its next turn re-attests it.
                                let codex_res = if let Ok(CallerTrace::CodexOwner {
                                    owner_pid,
                                    ref owner_starttime,
                                }) = caller_trace
                                {
                                    let runtime = crate::codex::for_state(&state_clone);
                                    let mut candidates: Vec<String> = Vec::new();
                                    if let Ok(db) = state_clone.db.lock() {
                                        if let Ok(mut stmt) = db.prepare(
                                            "SELECT root_id FROM codex_roots \
                                             WHERE owner_pid = ?1 AND owner_starttime = ?2 AND revoked = 0 \
                                             AND restart_pending = 1 \
                                             ORDER BY generation DESC",
                                        ) {
                                            if let Ok(rows) = stmt.query_map(
                                                rusqlite::params![owner_pid, owner_starttime],
                                                |r| r.get::<_, String>(0),
                                            ) {
                                                for r in rows.flatten() {
                                                    candidates.push(r);
                                                }
                                            }
                                        }
                                    }
                                    let mut rebound_snap = None;
                                    if !candidates.is_empty() {
                                        let mut rt = runtime.lock().unwrap();
                                        let mut cfg = rt.config.clone();
                                        cfg.proc_root = state_clone.agy_config.proc_root.clone();
                                        for root_id in candidates {
                                            if !rt.store.is_stale(&root_id)
                                                || rt.store.is_revoked(&root_id)
                                            {
                                                continue;
                                            }
                                            if let Ok(snap) = rt.store.rebind_resumed_root(
                                                &cfg,
                                                owner_pid,
                                                owner_starttime,
                                                &root_id,
                                                None,
                                                None,
                                            ) {
                                                rebound_snap = Some(snap);
                                                break;
                                            }
                                        }
                                    }
                                    if let Some(snap) = rebound_snap {
                                        let startup_gen = state_clone.db.lock().ok().and_then(|db| {
                                            crate::storage::codex_startup_pending_generation(
                                                &db,
                                                &snap.root_id,
                                                snap.owner_pid,
                                                &snap.owner_starttime,
                                            )
                                            .ok()
                                            .flatten()
                                        });
                                        let db_ok = state_clone
                                            .db
                                            .lock()
                                            .ok()
                                            .and_then(|db| match startup_gen {
                                                Some(old_gen) if snap.generation != old_gen => {
                                                    crate::storage::rebind_startup_codex_root(
                                                        &db, &snap, old_gen,
                                                    )
                                                    .ok()
                                                    .filter(|&ok| ok)
                                                    .map(|_| ())
                                                }
                                                _ => crate::storage::rebind_codex_root(&db, &snap)
                                                    .ok(),
                                            })
                                            .is_some();
                                        if db_ok {
                                            let mut rt = runtime.lock().unwrap();
                                            if startup_gen.is_some() {
                                                rt.update_restart_recovery_generation(
                                                    &snap.root_id,
                                                    snap.generation,
                                                );
                                            } else {
                                                rt.clear_restart_recovery(&snap.root_id);
                                            }
                                            Some((
                                                snap.root_id,
                                                format!("codex:{}", snap.generation),
                                                true,
                                            ))
                                        } else {
                                            None
                                        }
                                    } else {
                                        let rt = runtime.lock().unwrap();
                                        let mut cfg = rt.config.clone();
                                        cfg.proc_root = state_clone.agy_config.proc_root.clone();
                                        let mut already_live = None;
                                        for (rid, entry) in rt.store.roots_iter() {
                                            if entry.owner_pid == owner_pid
                                                && entry.owner_starttime == *owner_starttime
                                                && entry
                                                    .watch
                                                    .verify_continuity(
                                                        &cfg.proc_root,
                                                        owner_pid,
                                                        owner_starttime,
                                                    )
                                                    .is_ok()
                                            {
                                                already_live = Some((
                                                    rid.clone(),
                                                    format!("codex:{}", entry.generation),
                                                    false,
                                                ));
                                                break;
                                            }
                                        }
                                        already_live
                                    }
                                } else {
                                    None
                                };

                                let claude_res = if matches!(
                                    caller_trace,
                                    Ok(CallerTrace::CodexOwner { .. })
                                ) {
                                    None
                                } else {
                                    crate::claim::sync_claims(
                                        &state_clone.db,
                                        &state_clone.agy_config.proc_root,
                                        &state_clone.sessions_dirs,
                                        &state_clone.node_name,
                                    )
                                    .await
                                    .ok()
                                    .and_then(|active_pairs| {
                                        let proc_root = &state_clone.agy_config.proc_root;
                                        process::Ancestry::from_peer(proc_root, &peer)
                                            .take(32)
                                            .find_map(|(pid, st)| {
                                                active_pairs.iter().find_map(|(c, _)| {
                                                    (c.pid == pid
                                                        && process::claude_start_token_matches(
                                                            proc_root,
                                                            &st,
                                                            &c.proc_start,
                                                        ))
                                                    .then(|| (c.address(), c.reg()))
                                                })
                                            })
                                    })
                                };

                                if let Some((address, registration, should_drain)) = codex_res {
                                    record_executor_launch(
                                        &state_clone,
                                        executor_launch.as_deref(),
                                        &address,
                                        "codex",
                                        &registration,
                                    );
                                    let resp = serde_json::json!({
                                        "status": "ok",
                                        "sessionId": address,
                                        "address": address,
                                    });
                                    let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                                    let _ = writer.flush().await;
                                    if should_drain {
                                        let _ = drain_codex_pending_envelopes(
                                            &state_clone,
                                            &address,
                                        )
                                        .await;
                                    }
                                } else if let Some((address, registration)) = claude_res {
                                    record_executor_launch(
                                        &state_clone,
                                        executor_launch.as_deref(),
                                        &address,
                                        "claude",
                                        &registration,
                                    );
                                    let resp = serde_json::json!({
                                        "status": "ok",
                                        "sessionId": address,
                                        "address": address,
                                    });
                                    let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                                } else {
                                    let err_resp = serde_json::json!({
                                        "status": "error",
                                        "error": "unattested",
                                        "detail": format!("caller is not an attested agent session: {e}"),
                                    });
                                    let _ = writer
                                        .write_all(format!("{err_resp}\n").as_bytes())
                                        .await;
                                }
                            }
                        }
                        continue;
                    }
                    other_frame => handle_agent_frame(&state_clone, &peer, other_frame).await,
                };
                let line = match resp {
                    Ok(v) => v,
                    Err(e) => e.frame(),
                };
                let _ = writer.write_all(format!("{line}\n").as_bytes()).await;
            }
        });
    }
}

/// Evaluates a non-`McpStart`/`CodexHook` `AgentFrame` on `agent.sock`.
pub async fn handle_agent_frame(
    state: &Arc<AppState>,
    peer: &crate::process::PeerCred,
    frame: AgentFrame,
) -> Result<serde_json::Value, AppError> {
    if state.multi_principal_leaf() {
        return Err(AppError::NotRecipient(
            "leaf service connection is unbound".into(),
        ));
    }
    handle_agent_frame_with_caller(state, peer, frame, None).await
}

async fn handle_agent_frame_with_caller(
    state: &Arc<AppState>,
    peer: &crate::process::PeerCred,
    frame: AgentFrame,
    bound: Option<Session>,
) -> Result<serde_json::Value, AppError> {
    let request = matches!(&frame, AgentFrame::List { .. } | AgentFrame::Send { .. })
        .then(|| crate::claim::ClaimRequest::new(&state.db));
    crate::claim::in_claim_request(
        request,
        handle_agent_frame_in_request(state, peer, frame, bound),
    )
    .await
}

async fn handle_agent_frame_in_request(
    state: &Arc<AppState>,
    peer: &crate::process::PeerCred,
    frame: AgentFrame,
    bound: Option<Session>,
) -> Result<serde_json::Value, AppError> {
    let _ = crate::claim::sync_claims(
        &state.db,
        &state.agy_config.proc_root,
        &state.sessions_dirs,
        &state.node_name,
    )
    .await;
    let caller_trace = bound.map_or_else(
        || trace_caller_or_codex_owner(state, peer),
        |caller| Ok(CallerTrace::Session(caller)),
    );
    match frame {
        AgentFrame::ExecutorMcpCaller {
            ref codex_session,
            ref codex_thread,
            ref codex_turn,
            ..
        }
        | AgentFrame::ExecutorBriefPrepare {
            ref codex_session,
            ref codex_thread,
            ref codex_turn,
            ..
        } => {
            let codex_owner = match &caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    owner_starttime,
                }) => Some((i64::from(*owner_pid), owner_starttime.clone())),
                _ => None,
            };
            let caller = context_owner(
                state,
                caller_trace,
                None,
                codex_session.as_deref(),
                codex_thread.as_deref(),
                codex_turn.as_deref(),
            )?;
            let mut db = state
                .db
                .lock()
                .map_err(|_| AppError::Internal("session storage unavailable".into()))?;
            let reg = lookup_current_reg(
                state,
                &db,
                &caller,
                codex_owner
                    .as_ref()
                    .map(|(pid, start)| (*pid, start.as_str())),
            )?;
            let executor_launched: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM executor_launch_tags
                 WHERE address=?1 AND harness=?2 AND registration=?3)",
                    rusqlite::params![caller.session_id, caller.harness, reg],
                    |r| r.get(0),
                )
                .map_err(|_| AppError::Internal("session storage unavailable".into()))?;
            if let AgentFrame::ExecutorBriefPrepare {
                key, team, brief, ..
            } = frame
            {
                if executor_launched
                    || !team_brief_token(&key)
                    || !team_brief_token(&team)
                    || brief.is_empty()
                    || brief.len() > state.max_body
                {
                    return Err(AppError::Denied(
                        "executor brief preparation refused".into(),
                    ));
                }
                let address = format!("{}@{}", caller.session_id, state.node_name);
                let request = crate::team_brief::scoped_request(&address, &key);
                let parent = crate::team_brief::Endpoint {
                    session: caller.session_id,
                    harness: caller.harness,
                    registration: reg
                        .ok_or_else(|| AppError::NotRecipient("unregistered parent".into()))?,
                };
                let id = crate::team_brief::prepare(
                    &mut db,
                    &request,
                    parent,
                    team,
                    &brief,
                    crate::storage::now_epoch_secs(),
                    i64::try_from(state.reply_ttl.as_secs()).unwrap_or(i64::MAX),
                )?;
                return Ok(serde_json::json!({ "status":"ok", "message_id":id }));
            }
            Ok(serde_json::json!({
                "status":"ok",
                "address":format!("{}@{}", caller.session_id, state.node_name),
                "node":state.node_name,
                "executor_launched": executor_launched,
                "team_brief": true,
            }))
        }
        AgentFrame::UpdateContext {
            session_id,
            codex_session,
            codex_thread,
            codex_turn,
            context,
            ..
        } => {
            let session = context_owner(
                state,
                caller_trace,
                session_id.as_deref(),
                codex_session.as_deref(),
                codex_thread.as_deref(),
                codex_turn.as_deref(),
            )?;
            crate::session_context::update(&state.db, &session, context)?;
            Ok(serde_json::json!({ "status": "ok" }))
        }
        AgentFrame::ClearContext {
            session_id,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            let session = context_owner(
                state,
                caller_trace,
                session_id.as_deref(),
                codex_session.as_deref(),
                codex_thread.as_deref(),
                codex_turn.as_deref(),
            )?;
            crate::session_context::clear(&state.db, &session)?;
            Ok(serde_json::json!({ "status": "ok" }))
        }
        AgentFrame::SessionMeta {
            session_id,
            codex_session,
            model,
            effort,
            terminal,
            started_at,
            last_active_at,
            context,
            ..
        } => {
            let session = context_owner(
                state,
                caller_trace,
                session_id.as_deref(),
                codex_session.as_deref(),
                None,
                None,
            )?;
            if let Some(fields) = context {
                let _ = crate::session_context::merge_auto_context(&state.db, &session, fields);
            }
            let meta = crate::session_context::SessionMetadata {
                model,
                effort,
                terminal,
                started_at,
                last_active_at,
            };
            if let Ok(db) = state.db.lock() {
                let _ = crate::session_context::record_metadata(&db, &session.session_id, &meta);
            }
            Ok(serde_json::json!({ "status": "ok" }))
        }
        AgentFrame::Usage {
            session_id,
            codex_session,
            codex_thread,
            codex_turn,
            generation,
            sample_key,
            occupancy,
            ..
        } => handle_agent_usage(
            state,
            caller_trace,
            session_id,
            codex_session,
            codex_thread,
            codex_turn,
            generation,
            sample_key,
            occupancy,
        ),
        AgentFrame::McpStart { .. }
        | AgentFrame::CodexHook { .. }
        | AgentFrame::ExecutorLaunchLookup { .. } => Err(AppError::BadRequest(
            "registration and launch lookup are handled at stream level".to_string(),
        )),
        AgentFrame::RemoteTeamsSpawn {
            target_node,
            operation,
            template,
            brief,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            #[cfg(feature = "mail-grpc")]
            {
                let Some(fed) = state.fed_state.as_ref() else {
                    return Ok(serde_json::json!({
                        "status":"unavailable", "code":"federation_not_configured",
                    }));
                };
                let (caller, owner) = team_brief_caller(
                    state,
                    caller_trace,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                )?;
                let endpoint = {
                    let db = state
                        .db
                        .lock()
                        .map_err(|_| AppError::Internal("session storage unavailable".into()))?;
                    let endpoint = team_brief_endpoint(state, &db, &caller, &owner)?;
                    let managed: bool = db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM executor_launch_tags
                         WHERE address=?1 AND harness=?2 AND registration=?3)",
                            rusqlite::params![
                                endpoint.session,
                                endpoint.harness,
                                endpoint.registration
                            ],
                            |row| row.get(0),
                        )
                        .map_err(|_| AppError::Internal("session storage unavailable".into()))?;
                    if managed {
                        return Ok(serde_json::json!({"status":"refused","code":"managed_spawn"}));
                    }
                    endpoint
                };
                crate::fed::teams::launch(
                    fed,
                    &target_node,
                    endpoint,
                    &operation,
                    Some((template, brief)),
                )
                .await
            }
            #[cfg(not(feature = "mail-grpc"))]
            {
                let _ = (
                    target_node,
                    operation,
                    template,
                    brief,
                    codex_session,
                    codex_thread,
                    codex_turn,
                );
                let (status, code) = if state.fed_state.is_some() {
                    ("refused", "cross_host_teams_unsupported")
                } else {
                    ("unavailable", "federation_not_configured")
                };
                Ok(serde_json::json!({"status": status, "code": code}))
            }
        }
        AgentFrame::RemoteTeamsLookup {
            target_node,
            operation,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            #[cfg(feature = "mail-grpc")]
            {
                let Some(fed) = state.fed_state.as_ref() else {
                    return Ok(
                        serde_json::json!({"status":"unavailable","code":"federation_not_configured"}),
                    );
                };
                let (caller, owner) = team_brief_caller(
                    state,
                    caller_trace,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                )?;
                let endpoint = {
                    let db = state
                        .db
                        .lock()
                        .map_err(|_| AppError::Internal("session storage unavailable".into()))?;
                    team_brief_endpoint(state, &db, &caller, &owner)?
                };
                crate::fed::teams::launch(fed, &target_node, endpoint, &operation, None).await
            }
            #[cfg(not(feature = "mail-grpc"))]
            {
                let _ = (
                    target_node,
                    operation,
                    codex_session,
                    codex_thread,
                    codex_turn,
                );
                Ok(serde_json::json!({"status":"refused","code":"cross_host_teams_unsupported"}))
            }
        }
        AgentFrame::RemoteTeamsExecution {
            target_node,
            session_id,
            generation,
            result,
            stop_operation,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            #[cfg(feature = "mail-grpc")]
            {
                let Some(fed) = state.fed_state.as_ref() else {
                    return Ok(
                        serde_json::json!({"status":"unavailable","code":"federation_not_configured"}),
                    );
                };
                let (caller, owner) = team_brief_caller(
                    state,
                    caller_trace,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                )?;
                let endpoint = {
                    let db = state
                        .db
                        .lock()
                        .map_err(|_| AppError::Internal("session storage unavailable".into()))?;
                    team_brief_endpoint(state, &db, &caller, &owner)?
                };
                if let Some(key) = stop_operation {
                    return crate::fed::teams::stop(
                        fed,
                        &target_node,
                        &endpoint,
                        session_id,
                        generation,
                        &key,
                    )
                    .await;
                }
                crate::fed::teams::read(
                    fed,
                    &target_node,
                    &endpoint,
                    session_id,
                    generation,
                    result,
                )
                .await
            }
            #[cfg(not(feature = "mail-grpc"))]
            {
                let _ = (
                    target_node,
                    session_id,
                    generation,
                    result,
                    stop_operation,
                    codex_session,
                    codex_thread,
                    codex_turn,
                );
                Ok(serde_json::json!({"status":"refused","code":"cross_host_teams_unsupported"}))
            }
        }
        AgentFrame::RemoteSessionLaunchCreate {
            target_node,
            operation_id,
            template_id,
            brief,
            lead_address,
            ..
        } => {
            use crate::session_reads::wire::{
                launch_result::Result as LaunchOutput, LaunchFailure, LaunchRequest, LaunchResult,
                LaunchState, OperationKey,
            };
            use prost::Message;
            let Some(fed) = state.fed_state.as_ref() else {
                return Ok(
                    serde_json::json!({"status":"error","code":"federation_not_configured"}),
                );
            };
            let req = LaunchRequest {
                key: Some(OperationKey { operation_id }),
                node: target_node.clone(),
                template_id,
                brief,
                lead_address,
            };
            let raw = crate::fed::fed_sessions_call(
                fed,
                &target_node,
                "/fed/v2/sessions/launches/create",
                req.encode_to_vec(),
            )
            .await?;
            let decoded = LaunchResult::decode(raw.as_slice())
                .map_err(|e| AppError::Internal(format!("invalid LaunchResult: {e}")))?;
            Ok(match decoded.result {
                Some(LaunchOutput::Receipt(r)) => {
                    let state_str = match LaunchState::try_from(r.state) {
                        Ok(LaunchState::Admitted) => "admitted",
                        Ok(LaunchState::Pending) => "pending",
                        Ok(LaunchState::Refused) => "refused",
                        _ => "unknown",
                    };
                    let mut out = serde_json::json!({
                        "status": "ok",
                        "receipt": {
                            "operation_id": r.key.map(|k| k.operation_id).unwrap_or_default(),
                            "node": r.node,
                            "template_id": r.template_id,
                            "state": state_str,
                        }
                    });
                    if let Some(exec) = r.execution {
                        if let Some(sess) = exec.session {
                            out["execution"] = serde_json::json!({
                                "executor": sess.node,
                                "session_id": sess.session_id,
                                "generation": exec.generation,
                            });
                        }
                    }
                    out
                }
                Some(LaunchOutput::Failure(code)) => {
                    let code_str = match LaunchFailure::try_from(code) {
                        Ok(LaunchFailure::NotFound) => "not_found",
                        Ok(LaunchFailure::Conflict) => "conflict",
                        Ok(LaunchFailure::Denied) => "denied",
                        Ok(LaunchFailure::Unsupported) => "unsupported",
                        _ => "invalid",
                    };
                    serde_json::json!({"status": "error", "code": code_str})
                }
                None => serde_json::json!({"status": "error", "code": "unknown"}),
            })
        }
        AgentFrame::RemoteSessionLaunchLookup {
            target_node,
            operation_id,
            ..
        } => {
            use crate::session_reads::wire::{
                launch_result::Result as LaunchOutput, LaunchFailure, LaunchResult, LaunchState,
                OperationKey,
            };
            use prost::Message;
            let Some(fed) = state.fed_state.as_ref() else {
                return Ok(
                    serde_json::json!({"status":"error","code":"federation_not_configured"}),
                );
            };
            let req = OperationKey { operation_id };
            let raw = crate::fed::fed_sessions_call(
                fed,
                &target_node,
                "/fed/v2/sessions/launches/lookup",
                req.encode_to_vec(),
            )
            .await?;
            let decoded = LaunchResult::decode(raw.as_slice())
                .map_err(|e| AppError::Internal(format!("invalid LaunchResult: {e}")))?;
            Ok(match decoded.result {
                Some(LaunchOutput::Receipt(r)) => {
                    let state_str = match LaunchState::try_from(r.state) {
                        Ok(LaunchState::Admitted) => "admitted",
                        Ok(LaunchState::Pending) => "pending",
                        Ok(LaunchState::Refused) => "refused",
                        _ => "unknown",
                    };
                    let mut out = serde_json::json!({
                        "status": "ok",
                        "receipt": {
                            "operation_id": r.key.map(|k| k.operation_id).unwrap_or_default(),
                            "node": r.node,
                            "template_id": r.template_id,
                            "state": state_str,
                        }
                    });
                    if let Some(exec) = r.execution {
                        if let Some(sess) = exec.session {
                            out["execution"] = serde_json::json!({
                                "executor": sess.node,
                                "session_id": sess.session_id,
                                "generation": exec.generation,
                            });
                        }
                    }
                    out
                }
                Some(LaunchOutput::Failure(code)) => {
                    let code_str = match LaunchFailure::try_from(code) {
                        Ok(LaunchFailure::NotFound) => "not_found",
                        Ok(LaunchFailure::Conflict) => "conflict",
                        Ok(LaunchFailure::Denied) => "denied",
                        Ok(LaunchFailure::Unsupported) => "unsupported",
                        _ => "invalid",
                    };
                    serde_json::json!({"status": "error", "code": code_str})
                }
                None => serde_json::json!({"status": "error", "code": "unknown"}),
            })
        }
        AgentFrame::RemoteSessionGetExecution {
            target_node,
            session_id,
            generation,
            ..
        } => {
            let Some(fed) = state.fed_state.as_ref() else {
                return Ok(
                    serde_json::json!({"status":"error","code":"federation_not_configured"}),
                );
            };
            remote_execution_status(fed, target_node, session_id, generation).await
        }
        AgentFrame::List {
            name,
            node,
            kind,
            status,
            within,
            limit,
            tag,
            label_details,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            authorize_list_or_replies_caller(
                state,
                caller_trace,
                as_agent.as_deref(),
                codex_session.as_deref(),
                codex_thread.as_deref(),
                codex_turn.as_deref(),
            )
            .await?;
            let query = surface::ListQuery {
                name,
                node,
                kind,
                status,
                within,
                limit,
                host: None,
                tag,
                label_details: label_details.unwrap_or(false),
            };
            surface::list(state, &query).await.map(|r| {
                let mut value = serde_json::to_value(r).expect("list serializes");
                value["status"] = serde_json::json!("ok");
                value
            })
        }
        AgentFrame::Attach {
            name,
            media_type,
            data,
            path,
            upload,
            offset,
            sha256,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            let effective_res = match caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    ref owner_starttime,
                }) => resolve_codex_mcp_caller_and_drain(
                    state,
                    owner_pid,
                    owner_starttime,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                    false,
                ).await,
                _ if codex_session.is_some() || codex_thread.is_some() => {
                    Err(AppError::NotRecipient(
                        "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                            .to_string(),
                    ))
                }
                Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                    resolve_as_agent(state, parent, as_agent.as_deref(), false)
                }
                Err(e) => Err(e),
            };
            let caller = effective_res?;
            surface::attach(
                state,
                &surface::Sender::Session(caller),
                crate::client::AttachRequest {
                    name,
                    media_type,
                    data,
                    path,
                    upload,
                    offset,
                    sha256,
                },
            )
            .await
        }
        AgentFrame::ReadAttachment {
            message_id,
            index,
            offset,
            length,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            let effective_res = match caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    ref owner_starttime,
                }) => resolve_codex_mcp_caller_and_drain(
                    state,
                    owner_pid,
                    owner_starttime,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                    false,
                ).await,
                _ if codex_session.is_some() || codex_thread.is_some() => {
                    Err(AppError::NotRecipient(
                        "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                            .to_string(),
                    ))
                }
                Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                    resolve_as_agent(state, parent, as_agent.as_deref(), false)
                }
                Err(e) => Err(e),
            };
            let caller = effective_res?;
            surface::read_attachment(
                state,
                Some(&caller),
                &message_id,
                index,
                offset.unwrap_or(0),
                length,
            )
            .await
        }
        AgentFrame::Send {
            to,
            text,
            awaits_reply,
            attachments,
            idempotency_key,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            let effective_res = match caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    ref owner_starttime,
                }) => resolve_codex_mcp_caller_and_drain(
                    state,
                    owner_pid,
                    owner_starttime,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                    false,
                ).await,
                _ if codex_session.is_some() || codex_thread.is_some() => {
                    Err(AppError::NotRecipient(
                        "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                            .to_string(),
                    ))
                }
                Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                    resolve_as_agent(state, parent, as_agent.as_deref(), false)
                }
                Err(e) => Err(e),
            };
            match effective_res {
                Ok(effective_caller) => {
                    let sender = surface::Sender::Session(effective_caller);
                    surface::send_with_awaited_reply(
                        state,
                        &sender,
                        &to,
                        &text,
                        idempotency_key.as_deref(),
                        &attachments,
                        awaits_reply,
                    )
                    .await
                    .map(|r| {
                        serde_json::json!({
                            "status": "ok",
                            "message_id": r.message_id,
                            "address": r.address,
                            "outcome": r.outcome,
                        })
                    })
                }
                Err(e) => Err(e),
            }
        }
        AgentFrame::SendService {
            to,
            text,
            attachments,
            expires_at,
            idempotency_key,
            ..
        } => {
            let caller = match caller_trace {
                Ok(CallerTrace::Session(caller) | CallerTrace::SessionWithReg(caller, _)) => caller,
                Ok(_) => {
                    return Err(AppError::NotRecipient(
                        "send_service requires an attested session".into(),
                    ))
                }
                Err(error) => return Err(error),
            };
            surface::send_service(
                state,
                &surface::Sender::Session(caller),
                &to,
                &text,
                idempotency_key.as_deref(),
                &attachments,
                expires_at,
            )
            .await
            .map(|r| {
                serde_json::json!({
                    "status": "ok",
                    "message_id": r.message_id,
                    "address": r.address,
                    "outcome": r.outcome,
                })
            })
        }
        AgentFrame::Reply {
            message_id,
            text,
            completes,
            attachments,
            idempotency_key,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            if crate::team_brief::is_message(&message_id) {
                if as_agent.is_some()
                    || !completes
                    || !attachments.is_empty()
                    || text.is_empty()
                    || text.len() > state.max_body
                {
                    return Err(AppError::BadRequest(
                        "the executor handback requires one text reply with completes=true".into(),
                    ));
                }
                let reply = match caller_trace {
                    Ok(CallerTrace::Session(caller))
                        if caller.harness == "svc"
                            && codex_session.is_none()
                            && codex_thread.is_none()
                            && codex_turn.is_none() =>
                    {
                        crate::team_brief::with_service_worker(
                            state,
                            peer,
                            &caller.session_id,
                            |db, worker, process| {
                                crate::team_brief::answer(
                                    db,
                                    &message_id,
                                    &worker,
                                    Some(&process),
                                    &text,
                                    crate::storage::now_epoch_secs(),
                                )
                            },
                        )?
                    }
                    caller_trace => {
                        let (caller, owner) = team_brief_caller(
                            state,
                            caller_trace,
                            codex_session.as_deref(),
                            codex_thread.as_deref(),
                            codex_turn.as_deref(),
                        )?;
                        {
                            let mut db = state.db.lock().map_err(|_| {
                                AppError::Internal("executor brief storage unavailable".into())
                            })?;
                            let worker = team_brief_endpoint(state, &db, &caller, &owner)?;
                            let pid = owner.as_ref().map_or(caller.pid, |(pid, _)| *pid as u32);
                            let process = crate::team_brief::WorkerProcess::read(
                                &state.agy_config.proc_root,
                                pid,
                            );
                            crate::team_brief::answer(
                                &mut db,
                                &message_id,
                                &worker,
                                process.as_ref(),
                                &text,
                                crate::storage::now_epoch_secs(),
                            )?
                        }
                    }
                };
                #[cfg(feature = "mail-grpc")]
                if let Some(federation) = state.fed_state.clone() {
                    let publication = state.db.lock().ok().and_then(|db| {
                        crate::team_brief::remote_publication(
                            &db,
                            &message_id,
                            &state.node_name,
                            crate::storage::now_epoch_secs(),
                        )
                        .ok()
                        .flatten()
                    });
                    if let Some((node, completion)) = publication {
                        tokio::spawn(async move {
                            crate::fed::teams::publish(&federation, &node, completion).await;
                        });
                    }
                }
                let _ = state.notify_tx.send(message_id);
                return Ok(serde_json::json!({
                    "status":"ok", "reply":{"pushOutcome":"stored","reply_id":reply.reply_id},
                }));
            }
            let effective_res = match caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    ref owner_starttime,
                }) => resolve_codex_mcp_caller_and_drain(
                    state,
                    owner_pid,
                    owner_starttime,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                    false,
                ).await,
                _ if codex_session.is_some() || codex_thread.is_some() => {
                    Err(AppError::NotRecipient(
                        "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                            .to_string(),
                    ))
                }
                Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                    resolve_as_agent(state, parent, as_agent.as_deref(), false)
                }
                Err(e) => Err(e),
            };
            match effective_res {
                Ok(effective_caller) => surface::reply_with_completion(
                    state,
                    &effective_caller,
                    &message_id,
                    &text,
                    idempotency_key.as_deref(),
                    &attachments,
                    completes,
                )
                .await
                .map(|r| serde_json::json!({ "status": "ok", "reply": r })),
                Err(e) => Err(e),
            }
        }
        AgentFrame::ReleaseAwaited {
            message_id,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            let effective_res = match caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    ref owner_starttime,
                }) => resolve_codex_mcp_caller_and_drain(
                    state,
                    owner_pid,
                    owner_starttime,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                    false,
                ).await,
                _ if codex_session.is_some() || codex_thread.is_some() => {
                    Err(AppError::NotRecipient(
                        "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                            .to_string(),
                    ))
                }
                Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                    resolve_as_agent(state, parent, as_agent.as_deref(), false)
                }
                Err(e) => Err(e),
            };
            surface::release_awaited(state, &effective_res?, &message_id)?;
            Ok(serde_json::json!({"status": "ok"}))
        }
        AgentFrame::Replies {
            message_id,
            wait,
            after,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            if crate::team_brief::is_message(&message_id) {
                let (caller, owner) = team_brief_caller(
                    state,
                    caller_trace,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                )?;
                let wait = wait.unwrap_or(0).min(60);
                let _permit = if wait > 0 {
                    Some(
                        state
                            .long_poll_semaphore
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| {
                                AppError::ServiceUnavailable(
                                    "too many concurrent long-poll requests".into(),
                                )
                            })?,
                    )
                } else {
                    None
                };
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
                let mut notifications = state.notify_tx.subscribe();
                loop {
                    let replies = {
                        let db = state.db.lock().map_err(|_| {
                            AppError::Internal("executor brief storage unavailable".into())
                        })?;
                        let parent = team_brief_endpoint(state, &db, &caller, &owner)?;
                        if let Some((_, route)) = crate::team_brief::remote_binding(
                            &db,
                            &message_id,
                            crate::storage::now_epoch_secs(),
                        )? {
                            #[cfg(feature = "mail-grpc")]
                            let allowed = state.fed_state.as_ref().is_some_and(|fed| {
                                route.origin == state.node_name
                                    && crate::fed::teams::can_receive(
                                        fed,
                                        &route.destination,
                                        &parent,
                                    )
                            });
                            #[cfg(not(feature = "mail-grpc"))]
                            let allowed = {
                                let _ = route;
                                false
                            };
                            if !allowed {
                                return Err(AppError::NotRecipient(
                                    "remote brief unavailable".into(),
                                ));
                            }
                        }
                        crate::team_brief::replies(
                            &db,
                            &message_id,
                            &parent,
                            after.unwrap_or(0),
                            crate::storage::now_epoch_secs(),
                        )?
                    };
                    if !replies.is_empty() || tokio::time::Instant::now() >= deadline {
                        return Ok(serde_json::json!({ "status": "ok", "replies": replies }));
                    }
                    let _ = tokio::time::timeout_at(deadline, notifications.recv()).await;
                }
            }
            authorize_list_or_replies_caller(
                state,
                caller_trace,
                as_agent.as_deref(),
                codex_session.as_deref(),
                codex_thread.as_deref(),
                codex_turn.as_deref(),
            )
            .await?;
            surface::replies(state, &message_id, after.unwrap_or(0), wait.unwrap_or(0))
                .await
                .map(|r| serde_json::json!({ "status": "ok", "replies": r }))
        }
        AgentFrame::Inbox {
            wait,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => {
            let effective_res = match caller_trace {
                Ok(CallerTrace::CodexOwner {
                    owner_pid,
                    ref owner_starttime,
                }) => resolve_codex_mcp_caller_and_drain(
                    state,
                    owner_pid,
                    owner_starttime,
                    codex_session.as_deref(),
                    codex_thread.as_deref(),
                    codex_turn.as_deref(),
                    true,
                ).await,
                _ if codex_session.is_some() || codex_thread.is_some() => {
                    Err(AppError::NotRecipient(
                        "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                            .to_string(),
                    ))
                }
                Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                    resolve_as_agent(state, parent, as_agent.as_deref(), true)
                }
                Err(e) => Err(e),
            };
            match effective_res {
                Ok(effective_caller) => surface::inbox(state, &effective_caller, wait.unwrap_or(0))
                    .await
                    .map(|r| {
                        serde_json::json!({
                            "status": "ok",
                            "address": r.address,
                            "messages": r.messages,
                        })
                    }),
                Err(e) => Err(e),
            }
        }
        AgentFrame::Subagent {
            event,
            agent_id,
            name,
            agent_type,
            tool_use_id,
            transcript_path,
            to,
            pin_name,
            ..
        } => match caller_trace {
            Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _)) => {
                handle_subagent_frame(
                    state,
                    &parent,
                    &event,
                    &agent_id,
                    name.as_deref(),
                    agent_type.as_deref(),
                    tool_use_id.as_deref(),
                    transcript_path.as_deref(),
                    to.as_deref(),
                    pin_name.as_deref(),
                )
                .await
            }
            Ok(CallerTrace::CodexOwner { .. }) => Err(AppError::BadRequest(
                "subagent frame on agent.sock is only valid for Claude or agy sessions".to_string(),
            )),
            Err(e) => Err(e),
        },
        AgentFrame::CodexRevoke {
            session_id,
            revoked,
            ..
        } => apply_codex_revoke(state, &session_id, revoked),
        AgentFrame::Capabilities {
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => Ok(crate::labels::directory::handle(
            state,
            caller_trace,
            [codex_session, codex_thread, codex_turn],
            crate::labels::directory::Op::Describe,
        )),
        AgentFrame::LabelShow {
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => Ok(crate::labels::directory::handle(
            state,
            caller_trace,
            [codex_session, codex_thread, codex_turn],
            crate::labels::directory::Op::Show,
        )),
        AgentFrame::Label {
            codex_session,
            codex_thread,
            codex_turn,
            label,
            operation_id,
            expected_revision,
            ..
        } => Ok(crate::labels::directory::handle(
            state,
            caller_trace,
            [codex_session, codex_thread, codex_turn],
            crate::labels::directory::Op::Set(
                crate::labels::directory::wire::SetSelfLabelRequest {
                    label,
                    operation_id,
                    expected_revision,
                },
            ),
        )),
        AgentFrame::Tag {
            add,
            remove,
            session_id,
            as_agent,
            codex_session,
            codex_thread,
            codex_turn,
            ..
        } => handle_agent_tag(
            state,
            caller_trace,
            add,
            remove,
            session_id,
            as_agent,
            codex_session.as_deref(),
            codex_thread.as_deref(),
            codex_turn.as_deref(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_usage(
    state: &AppState,
    caller_trace: Result<CallerTrace, AppError>,
    session_id: Option<String>,
    codex_session: Option<String>,
    codex_thread: Option<String>,
    codex_turn: Option<String>,
    generation: Option<u64>,
    sample_key: Option<String>,
    mut occupancy: crate::client::session_controls::ContextOccupancy,
) -> Result<serde_json::Value, AppError> {
    let session = context_owner(
        state,
        caller_trace,
        session_id.as_deref(),
        codex_session.as_deref(),
        codex_thread.as_deref(),
        codex_turn.as_deref(),
    )?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    if occupancy.received_at.is_none() {
        occupancy.received_at = Some(now_ms);
    }
    let gen_id = generation.unwrap_or_else(|| {
        crate::session_reads::resolve_session_generation(
            &state.db,
            &state.sessions_dirs,
            &state.agy_config.proc_root,
            &session.session_id,
        )
        .unwrap_or(0)
    });
    if let Ok(db) = state.db.lock() {
        let _ = crate::usage::record_context_occupancy_with_key(
            &db,
            &session.session_id,
            gen_id,
            &occupancy,
            sample_key.as_deref(),
        );
    }
    Ok(serde_json::json!({ "status": "ok" }))
}

fn context_owner(
    state: &AppState,
    caller_trace: Result<CallerTrace, AppError>,
    session_id: Option<&str>,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
) -> Result<Session, AppError> {
    let denied = || AppError::Denied("context requires the attested session owner".to_string());
    let caller = match caller_trace {
        Ok(CallerTrace::Session(session)) | Ok(CallerTrace::SessionWithReg(session, _))
            if codex_session.is_none() && codex_thread.is_none() && codex_turn.is_none() =>
        {
            session
        }
        Ok(CallerTrace::CodexOwner {
            owner_pid,
            owner_starttime,
        }) => resolve_codex_mcp_caller(
            state,
            owner_pid,
            &owner_starttime,
            codex_session,
            codex_thread,
            codex_turn,
            false,
        )
        .map_err(|_| denied())?,
        _ => return Err(denied()),
    };
    if caller.harness == "svc" || session_id.is_some_and(|id| id != caller.session_id) {
        return Err(denied());
    }
    Ok(caller)
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_tag(
    state: &AppState,
    caller_trace: Result<CallerTrace, AppError>,
    add: Option<String>,
    remove: Option<String>,
    session_id: Option<String>,
    as_agent: Option<String>,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
) -> Result<serde_json::Value, AppError> {
    handle_agent_tag_with_before_lock(
        state,
        caller_trace,
        add,
        remove,
        session_id,
        as_agent,
        codex_session,
        codex_thread,
        codex_turn,
        || {},
    )
}

pub(crate) async fn remote_execution_status(
    fed: &crate::fed::FedState,
    target_node: String,
    session_id: String,
    generation: u64,
) -> Result<serde_json::Value, AppError> {
    use crate::session_reads::wire::{
        execution_result::Result as ExecOutput, ExecutionRef, ExecutionResult, ExecutionState,
        ReadFailure, SessionRef,
    };
    use prost::Message;
    let req = ExecutionRef {
        session: Some(SessionRef {
            node: target_node.clone(),
            session_id,
        }),
        generation,
        turn_id: None,
    };
    let raw = crate::fed::fed_sessions_call(
        fed,
        &target_node,
        "/fed/v2/sessions/get-execution",
        req.encode_to_vec(),
    )
    .await?;
    let decoded = ExecutionResult::decode(raw.as_slice())
        .map_err(|e| AppError::Internal(format!("invalid ExecutionResult: {e}")))?;
    Ok(match decoded.result {
        Some(ExecOutput::Status(s)) => {
            if s.execution.as_ref() != Some(&req) {
                return Err(AppError::Unavailable("execution identity changed".into()));
            }
            let state_str = match ExecutionState::try_from(s.state) {
                Ok(ExecutionState::Running) => "running",
                Ok(ExecutionState::Exited) => "exited",
                _ => "unknown",
            };
            serde_json::json!({"status": "ok", "state": state_str, "execution": s.execution.and_then(|e| e.session.map(|sess| serde_json::json!({"executor": sess.node, "session_id": sess.session_id, "generation": e.generation})))})
        }
        Some(ExecOutput::Failure(code)) => {
            let code_str = match ReadFailure::try_from(code) {
                Ok(ReadFailure::NotFound) => "not_found",
                Ok(ReadFailure::Stale) => "stale",
                Ok(ReadFailure::Unsupported) => "unsupported",
                _ => "denied",
            };
            serde_json::json!({"status": "error", "code": code_str})
        }
        None => serde_json::json!({"status": "error", "code": "unknown"}),
    })
}

fn team_brief_caller(
    state: &AppState,
    trace: Result<CallerTrace, AppError>,
    session: Option<&str>,
    thread: Option<&str>,
    turn: Option<&str>,
) -> Result<(Session, Option<(i64, String)>), AppError> {
    let owner = match &trace {
        Ok(CallerTrace::CodexOwner {
            owner_pid,
            owner_starttime,
        }) => Some((i64::from(*owner_pid), owner_starttime.clone())),
        _ => None,
    };
    let caller = context_owner(state, trace, None, session, thread, turn)?;
    Ok((caller, owner))
}

fn team_brief_endpoint(
    state: &AppState,
    db: &rusqlite::Connection,
    caller: &Session,
    owner: &Option<(i64, String)>,
) -> Result<crate::team_brief::Endpoint, AppError> {
    let registration = lookup_current_reg(
        state,
        db,
        caller,
        owner.as_ref().map(|(pid, start)| (*pid, start.as_str())),
    )?
    .ok_or_else(|| AppError::NotRecipient("unregistered executor brief caller".into()))?;
    Ok(crate::team_brief::Endpoint {
        session: caller.session_id.clone(),
        harness: caller.harness.clone(),
        registration,
    })
}

fn team_brief_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

pub(crate) fn lookup_current_reg(
    state: &AppState,
    db: &rusqlite::Connection,
    caller: &Session,
    codex_owner: Option<(i64, &str)>,
) -> Result<Option<String>, AppError> {
    lookup_local_reg(&state.local(), db, caller, codex_owner)
}

pub(crate) fn lookup_local_reg(
    state: &crate::surface::Local<'_>,
    db: &rusqlite::Connection,
    caller: &Session,
    codex_owner: Option<(i64, &str)>,
) -> Result<Option<String>, AppError> {
    match caller.harness.as_str() {
        "claude" => {
            let mut stmt = db
                .prepare(
                    "SELECT id, pid, proc_start, suffix, released, created_at FROM instance_claims WHERE released = 0",
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let claims = stmt
                .query_map([], |row| {
                    Ok(crate::claim::InstanceClaim {
                        id: row.get(0)?,
                        pid: row.get(1)?,
                        proc_start: row.get(2)?,
                        suffix: row.get(3)?,
                        released: row.get::<_, i64>(4)? != 0,
                        created_at: row.get(5)?,
                    })
                })
                .map_err(|e| AppError::Internal(e.to_string()))?;
            for claim in claims {
                let claim = claim.map_err(|e| AppError::Internal(e.to_string()))?;
                if claim.address() == caller.session_id && claim.pid == caller.pid {
                    return Ok(Some(claim.reg()));
                }
            }
            Ok(None)
        }
        "codex" => {
            let Some((owner_pid, owner_starttime)) = codex_owner else {
                return Ok(None);
            };
            let gen: Option<i64> = db
                .query_row(
                    "SELECT generation FROM codex_roots WHERE root_id = ?1 AND owner_pid = ?2 AND owner_starttime = ?3 AND active = 1 AND revoked = 0",
                    rusqlite::params![&caller.session_id, owner_pid, owner_starttime],
                    |row| row.get(0),
                )
                .ok();
            Ok(gen.map(|g| format!("codex:{g}")))
        }
        "agy" => {
            let store = state
                .agy_store
                .read()
                .map_err(|_| AppError::Internal("session registry unavailable".into()))?;
            Ok(store
                .get(&caller.session_id)
                .filter(|info| !info.reg.is_empty() && info.pid == caller.pid)
                .map(|info| info.reg.clone()))
        }
        "pi" => {
            let store = state
                .pi_store
                .read()
                .map_err(|_| AppError::Internal("session registry unavailable".into()))?;
            Ok(store
                .get(&caller.session_id)
                .filter(|info| !info.reg.is_empty() && info.pid == caller.pid)
                .map(|info| info.reg.clone()))
        }
        _ => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_tag_with_before_lock(
    state: &AppState,
    caller_trace: Result<CallerTrace, AppError>,
    add: Option<String>,
    remove: Option<String>,
    session_id: Option<String>,
    as_agent: Option<String>,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
    before_lock: impl FnOnce(),
) -> Result<serde_json::Value, AppError> {
    if session_id.is_some() {
        return Err(AppError::BadRequest(
            "'session_id' is not accepted on tag".to_string(),
        ));
    }
    if as_agent.is_some() {
        return Err(AppError::BadRequest(
            "'as_agent' is not accepted on tag".to_string(),
        ));
    }
    enum TagOp {
        Add(String),
        Remove(String),
    }
    let op = match (add, remove) {
        (Some(tag), None) => {
            crate::session_context::validate_tag(&tag)?;
            TagOp::Add(tag)
        }
        (None, Some(tag)) => {
            crate::session_context::validate_tag(&tag)?;
            TagOp::Remove(tag)
        }
        _ => {
            return Err(AppError::BadRequest(
                "tag requires exactly one of 'add' or 'remove'".to_string(),
            ));
        }
    };
    let denied = || AppError::Denied("tag requires the attested session owner".to_string());
    let (caller, codex_owner, traced_reg) = match caller_trace {
        Ok(CallerTrace::SessionWithReg(session, reg))
            if codex_session.is_none() && codex_thread.is_none() && codex_turn.is_none() =>
        {
            if session.harness == "svc" {
                return Err(denied());
            }
            if session.session_id.contains('/') {
                return Err(AppError::Denied(
                    "tag requires a whole session, not a subagent".to_string(),
                ));
            }
            (session, None, reg)
        }
        Ok(CallerTrace::Session(_))
            if codex_session.is_none() && codex_thread.is_none() && codex_turn.is_none() =>
        {
            return Err(AppError::Denied(
                "tag requires a registered live session".to_string(),
            ));
        }
        Ok(CallerTrace::CodexOwner {
            owner_pid,
            owner_starttime,
        }) => {
            let (session, reg) = resolve_codex_mcp_caller_with_reg(
                state,
                owner_pid,
                &owner_starttime,
                codex_session,
                codex_thread,
                codex_turn,
                false,
            )
            .map_err(|_| denied())?;
            if session.session_id.contains('/') {
                return Err(AppError::Denied(
                    "tag requires a whole session, not a subagent".to_string(),
                ));
            }
            (session, Some((owner_pid as i64, owner_starttime)), reg)
        }
        _ => return Err(denied()),
    };
    before_lock();
    let db = state
        .db
        .lock()
        .map_err(|e| AppError::Internal(format!("db lock poisoned: {e}")))?;
    let codex_owner_ref = codex_owner.as_ref().map(|(pid, st)| (*pid, st.as_str()));
    let Some(current) = lookup_current_reg(state, &db, &caller, codex_owner_ref)? else {
        return Err(AppError::Denied(
            "tag requires a registered live session".to_string(),
        ));
    };
    if current != traced_reg {
        return Err(AppError::Denied(
            "tag requires the attested session registration".to_string(),
        ));
    }
    let is_current = || {
        Ok(
            lookup_current_reg(state, &db, &caller, codex_owner_ref)?.as_deref()
                == Some(traced_reg.as_str()),
        )
    };
    let tags = match op {
        TagOp::Add(tag) => crate::session_context::add_tag_with_check(
            &db,
            &caller.session_id,
            &caller.harness,
            &traced_reg,
            &tag,
            crate::storage::now_epoch_secs(),
            is_current,
        )?,
        TagOp::Remove(tag) => crate::session_context::remove_tag_with_check(
            &db,
            &caller.session_id,
            &caller.harness,
            &traced_reg,
            &tag,
            is_current,
        )?,
    };
    Ok(serde_json::json!({
        "status": "ok",
        "address": format!("{}@{}", caller.session_id, state.node_name),
        "tags": tags,
    }))
}

/// Persist operator `revoke` / `unrevoke` to SQLite first, updating in-memory `CodexStore`
/// and returning `status: "ok"` only when the SQLite write succeeds so in-memory and DB
/// state cannot diverge (`XR7`, §6.2.1).
pub fn apply_codex_revoke(
    state: &AppState,
    session_id: &str,
    revoked: bool,
) -> Result<serde_json::Value, AppError> {
    let sid = session_id.trim();
    if !crate::claim::is_uuid_shaped(sid) {
        return Err(AppError::BadRequest(format!(
            "invalid codex session_id '{sid}': must be UUID-shaped"
        )));
    }
    {
        let db = state
            .db
            .lock()
            .map_err(|e| AppError::Internal(format!("failed to lock db for codex_revoke: {e}")))?;
        if revoked {
            crate::storage::invalidate_codex_root(&db, sid).map_err(|e| {
                AppError::Internal(format!("failed to persist codex revoke for '{sid}': {e}"))
            })?;
        } else {
            crate::storage::unrevoke_codex_root_by_operator(&db, sid).map_err(|e| {
                AppError::Internal(format!("failed to persist codex unrevoke for '{sid}': {e}"))
            })?;
        }
    }
    let rt_arc = crate::codex::for_state(state);
    {
        let mut rt = rt_arc.lock().unwrap();
        if revoked {
            let _ = rt.store.revoke_by_operator(sid);
        } else {
            rt.store.unrevoke_by_operator(sid);
        }
    }
    Ok(serde_json::json!({
        "status": "ok",
        "session_id": sid,
        "revoked": revoked,
    }))
}

/// Enforces Codex and `as_agent` caller checks on `list` and `replies` while preserving
/// unattributed (`as_agent: None`) reads on `agent.sock`.
async fn authorize_list_or_replies_caller(
    state: &AppState,
    caller_trace: Result<CallerTrace, AppError>,
    as_agent: Option<&str>,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
) -> Result<(), AppError> {
    match caller_trace {
        Ok(CallerTrace::CodexOwner {
            owner_pid,
            ref owner_starttime,
        }) => resolve_codex_mcp_caller_and_drain(
            state,
            owner_pid,
            owner_starttime,
            codex_session,
            codex_thread,
            codex_turn,
            false,
        )
        .await
        .map(|_| ()),
        _ if codex_session.is_some() || codex_thread.is_some() => Err(AppError::NotRecipient(
            "codex runtime metadata rejected: caller does not descend from a trusted --codex-exe process"
                .to_string(),
        )),
        Ok(CallerTrace::Session(parent)) | Ok(CallerTrace::SessionWithReg(parent, _))
            if as_agent.is_some() =>
        {
            resolve_as_agent(state, parent, as_agent, false).map(|_| ())
        }
        Err(e) if as_agent.is_some() => Err(e),
        _ => Ok(()),
    }
}

/// Resolves `as_agent` against `parent` in `subagents` (HA9-A §2.3 step 3, E1, E2, D1, D5, D6).
/// When `as_agent` is absent, empty, or equal to `parent.session_id` (D6), acts as `parent`
/// unless `require_subagent` is true (`inbox` requires a non-empty bound child `as_agent`).
pub fn resolve_as_agent(
    state: &AppState,
    parent: Session,
    as_agent: Option<&str>,
    require_subagent: bool,
) -> Result<Session, AppError> {
    let agent_id = as_agent.map(str::trim).unwrap_or("");
    if agent_id.is_empty() || agent_id == parent.session_id {
        if require_subagent {
            return Err(AppError::NotRecipient(format!(
                "'{}' is a parent session and receives messages on its channel; 'inbox' is only for subagents",
                parent.session_id
            )));
        }
        return Ok(parent);
    }
    let db = state
        .db
        .lock()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let maybe_binding = match crate::storage::get_subagent(&db, &parent.session_id, agent_id)
        .map_err(|e| AppError::Internal(e.to_string()))?
    {
        Some(b) => Some(b),
        None if parent.harness == "agy" => crate::agy::admit_agy(
            &db,
            &state.agy_config.effective_brain_dir(),
            &parent.session_id,
            agent_id,
            crate::storage::now_epoch_secs(),
        )?,
        None => None,
    };
    let binding = maybe_binding.ok_or_else(|| {
        AppError::NotRecipient(format!(
            "subagent '{agent_id}' is not bound under '{}'",
            parent.session_id
        ))
    })?;
    let _ = crate::storage::subagent_touch_activity(
        &db,
        &binding.parent,
        &binding.agent_id,
        crate::storage::now_epoch_secs(),
    );
    Ok(Session {
        session_id: format!("{}/{}", binding.parent, binding.agent_id),
        name: binding.display_label().map(str::to_string),
        pid: binding.turn_pid.unwrap_or(parent.pid),
        cwd: parent.cwd,
        status: parent.status,
        kind: "subagent".to_string(),
        entrypoint: parent.entrypoint,
        version: parent.version,
        started_at: binding.bound_at as u64,
        updated_at: binding.bound_at as u64,
        harness: parent.harness,
        registered: parent.registered,
    })
}

/// Maximum byte size of a subagent `meta.json` file read from disk (XB2 F2).
const MAX_META_JSON_BYTES: u64 = 65_536;

/// Reads optional `("name", "agentType")` from the subagent `meta.json` beside `transcript_path`
/// (HA9-A §2.5, O12; XB2 F2).
///
/// Confines `transcript_path` and `agent_id` to the expected session directory (absolute path,
/// no `..`, not in `/dev`/`/proc`/`/sys`/`/etc`, valid `agent_id`), and reads only a regular
/// file via `symlink_metadata` with a size cap (`MAX_META_JSON_BYTES`).
pub fn read_meta_json_fields(
    transcript_path: &str,
    agent_id: &str,
) -> (Option<String>, Option<String>) {
    use std::path::Component;
    let Ok(agent_id) = crate::claim::validate_subagent_id(agent_id) else {
        return (None, None);
    };
    if agent_id.contains("..") {
        return (None, None);
    }
    let tp_path = Path::new(transcript_path);
    if !tp_path.is_absolute()
        || tp_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return (None, None);
    }
    let Some(expected_session_dir) = tp_path.parent() else {
        return (None, None);
    };
    if expected_session_dir == Path::new("/") {
        return (None, None);
    }
    for blocked in ["/dev", "/proc", "/sys", "/etc", "/private/etc"] {
        if tp_path.starts_with(blocked) {
            return (None, None);
        }
    }
    let canon_session_dir = fs::canonicalize(expected_session_dir).ok();
    if let Some(ref canon_dir) = canon_session_dir {
        if canon_dir == Path::new("/") {
            return (None, None);
        }
        for blocked in ["/dev", "/proc", "/sys", "/etc", "/private/etc"] {
            if canon_dir.starts_with(blocked) {
                return (None, None);
            }
        }
    }

    let mut candidates = Vec::new();
    let stem = transcript_path
        .strip_suffix(".jsonl")
        .unwrap_or(transcript_path);
    candidates.push(
        PathBuf::from(stem)
            .join("subagents")
            .join(format!("agent-{agent_id}.meta.json")),
    );
    candidates.push(PathBuf::from(format!("{stem}.meta.json")));
    candidates.push(
        expected_session_dir
            .join("subagents")
            .join(format!("agent-{agent_id}.meta.json")),
    );
    candidates.push(expected_session_dir.join(format!("agent-{agent_id}.meta.json")));
    candidates.push(expected_session_dir.join("meta.json"));

    for path in candidates {
        if !path.starts_with(expected_session_dir)
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_file() || meta.len() > MAX_META_JSON_BYTES {
            continue;
        }
        if let Some(ref canon_dir) = canon_session_dir {
            let Ok(canon_path) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon_path.starts_with(canon_dir) {
                continue;
            }
        }
        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        let mut raw = String::new();
        use std::io::Read;
        if file
            .take(MAX_META_JSON_BYTES + 1)
            .read_to_string(&mut raw)
            .is_err()
            || raw.len() as u64 > MAX_META_JSON_BYTES
        {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            let name = val
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            let agent_type = val
                .get("agentType")
                .or_else(|| val.get("agent_type"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            return (name, agent_type);
        }
    }
    (None, None)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_subagent_frame(
    state: &AppState,
    parent: &Session,
    event: &str,
    agent_id: &str,
    name: Option<&str>,
    agent_type: Option<&str>,
    tool_use_id: Option<&str>,
    transcript_path: Option<&str>,
    to: Option<&str>,
    pin_name: Option<&str>,
) -> Result<serde_json::Value, AppError> {
    if parent.harness != "claude" && parent.harness != "agy" {
        return Err(AppError::BadRequest(
            "subagent frame on agent.sock is only valid for Claude or agy sessions".to_string(),
        ));
    }
    let agent_id = crate::claim::validate_subagent_id(agent_id)?;
    let now = crate::storage::now_epoch_secs();
    if parent.harness == "agy" {
        return match event {
            "start" | "SubagentStart" | "subagent_start" => {
                if agent_id == parent.session_id {
                    return Ok(serde_json::json!({
                        "status": "ok",
                        "role": "parent",
                    }));
                }
                let (turn_pid, turn_start) = {
                    let store_lock = state.agy_store.read().unwrap();
                    store_lock
                        .values()
                        .find(|info| {
                            info.session_key == parent.session_id
                                || info.conversation_id == parent.session_id
                        })
                        .map(|info| (info.pid, info.starttime.clone()))
                        .ok_or_else(|| {
                            AppError::NotRecipient(format!(
                                "parent agy session '{}' is not registered",
                                parent.session_id
                            ))
                        })?
                };
                let binding = {
                    let db = state
                        .db
                        .lock()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let b = crate::agy::admit_agy(
                        &db,
                        &state.agy_config.effective_brain_dir(),
                        &parent.session_id,
                        agent_id,
                        now,
                    )?
                    .ok_or_else(|| {
                        AppError::NotRecipient(format!(
                            "subagent '{agent_id}' is not bound under '{}'",
                            parent.session_id
                        ))
                    })?;
                    crate::storage::subagent_set_turn(
                        &db,
                        &parent.session_id,
                        agent_id,
                        turn_pid,
                        &turn_start,
                    )
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                    b
                };
                let child_part = binding.name.as_deref().unwrap_or(&binding.agent_id);
                let addr = format!("{}/{child_part}@{}", binding.parent, state.node_name);
                Ok(serde_json::json!({
                    "status": "ok",
                    "role": "subagent",
                    "address": addr,
                }))
            }
            "stop" | "SubagentStop" | "subagent_stop" => {
                if agent_id == parent.session_id {
                    return Ok(serde_json::json!({
                        "status": "ok",
                        "role": "parent",
                    }));
                }
                {
                    let db = state
                        .db
                        .lock()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    crate::storage::subagent_stop_turn(&db, &parent.session_id, agent_id)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let _ = crate::agy::sweep_agy_subagent_queues(
                        &db,
                        &state.agy_config.proc_root,
                        &state.agy_store,
                    );
                }
                let has_creds = state.agy_store.read().unwrap().values().any(|info| {
                    (info.session_key == parent.session_id
                        || info.conversation_id == parent.session_id)
                        && info.credentials.as_ref().is_some_and(|c| !c.is_stale)
                });
                if has_creds {
                    crate::agy::flush_agy_queue(
                        &state.agy_config,
                        &state.agy_store,
                        &state.db,
                        &parent.session_id,
                        &parent.session_id,
                        state.reply_ttl,
                    )
                    .await;
                }
                Ok(serde_json::json!({ "status": "ok" }))
            }
            other => Err(AppError::BadRequest(format!(
                "unknown agy subagent event '{other}'"
            ))),
        };
    }
    match event {
        "start" | "SubagentStart" | "subagent_start" => {
            if agent_id == parent.session_id {
                return Ok(serde_json::json!({
                    "status": "ok",
                    "role": "parent",
                }));
            }
            let turn_start =
                process::starttime(&state.agy_config.proc_root, parent.pid).map_err(|e| {
                    AppError::Internal(format!(
                        "failed to read starttime for parent PID {}: {e}",
                        parent.pid
                    ))
                })?;
            let (meta_name, meta_type) = match transcript_path {
                Some(tp) if !tp.is_empty() => read_meta_json_fields(tp, agent_id),
                _ => (None, None),
            };
            let candidate_name = name.or(meta_name.as_deref());
            let valid_name =
                candidate_name.filter(|n| crate::claim::validate_subagent_name(n).is_ok());
            let effective_type = agent_type
                .filter(|s| !s.is_empty())
                .or(meta_type.as_deref().filter(|s| !s.is_empty()));
            let child_part = {
                let db = state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::subagent_start_turn(
                    &db,
                    &parent.session_id,
                    agent_id,
                    parent.pid,
                    &turn_start,
                    valid_name,
                    effective_type,
                    tool_use_id,
                    now,
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::get_subagent(&db, &parent.session_id, agent_id)
                    .ok()
                    .flatten()
                    .and_then(|b| b.name)
                    .unwrap_or_else(|| agent_id.to_string())
            };
            let addr = format!("{}/{child_part}@{}", parent.session_id, state.node_name);
            Ok(serde_json::json!({
                "status": "ok",
                "role": "subagent",
                "address": addr,
            }))
        }
        "bind_spawn" | "post_agent" | "spawn" => {
            let valid_name = name.filter(|n| crate::claim::validate_subagent_name(n).is_ok());
            {
                let db = state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::subagent_bind_spawn(
                    &db,
                    &parent.session_id,
                    agent_id,
                    valid_name,
                    tool_use_id,
                    now,
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            Ok(serde_json::json!({ "status": "ok" }))
        }
        "reassert_resume" | "post_send_message" | "resume" => {
            let candidate_name = if let Some(t) = to.filter(|t| !t.is_empty()) {
                if !crate::claim::is_subagent_id_shaped(t) {
                    Some(t)
                } else {
                    pin_name.filter(|p| {
                        !p.is_empty() && *p != agent_id && !crate::claim::is_subagent_id_shaped(p)
                    })
                }
            } else if let Some(p) = pin_name.filter(|p| !p.is_empty()) {
                if p != agent_id && !crate::claim::is_subagent_id_shaped(p) {
                    Some(p)
                } else {
                    None
                }
            } else {
                name.filter(|n| {
                    !n.is_empty() && *n != agent_id && !crate::claim::is_subagent_id_shaped(n)
                })
            };
            let valid_name =
                candidate_name.filter(|n| crate::claim::validate_subagent_name(n).is_ok());
            {
                let db = state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::subagent_reassert_resume(
                    &db,
                    &parent.session_id,
                    agent_id,
                    valid_name,
                    now,
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            Ok(serde_json::json!({ "status": "ok" }))
        }
        "stop" | "SubagentStop" | "subagent_stop" => {
            {
                let db = state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::subagent_stop_turn(&db, &parent.session_id, agent_id)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            // Sweep any messages queued during the turn back to P's socket (HA9-A §2.4, O5).
            let _ = crate::claim::sync_claims(
                &state.db,
                &state.agy_config.proc_root,
                &state.sessions_dirs,
                &state.node_name,
            )
            .await;
            Ok(serde_json::json!({ "status": "ok" }))
        }
        other => Err(AppError::BadRequest(format!(
            "unknown subagent event '{other}'"
        ))),
    }
}

/// Target socket mode for `xmsg register claude --hook`.
#[derive(Clone, Copy, Debug)]
pub enum ClaudeHookSocket<'a> {
    /// Implicit default socket lookup (`default_agent_sock_path()`).
    Default,
    /// Explicit socket path (from `--sock` or resolved `--db-path`).
    Explicit(&'a Path),
    /// Explicit endpoint resolution failed (e.g. legacy migration guard); skip socket I/O without
    /// falling back to the default endpoint.
    Disabled,
}

/// Runs `xmsg register claude --hook`: processes a Claude Code hook JSON payload from
/// `input` (`PreToolUse`, `SubagentStart`, `PostToolUse`, `SubagentStop`, `Stop`, `StopFailure`,
/// `UserPromptSubmit`).
/// Returns `Ok(stdout_json)` on success, or `Err((exit_code, reason))` where `exit_code == 2` is
/// reserved for `PreToolUse` identity-check failures and `exit_code == 1` is a non-blocking
/// diagnostic for observational hooks and internal/payload errors.
pub fn run_claude_hook_with_socket(
    input: &str,
    socket: ClaudeHookSocket<'_>,
) -> Result<String, (i32, String)> {
    use serde_json::Value;
    let val: Value = serde_json::from_str(input)
        .map_err(|e| (1, format!("malformed hook JSON on stdin: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| (1, "hook stdin JSON must be an object".to_string()))?;
    let event_name = obj
        .get("hook_event_name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                1,
                "missing string 'hook_event_name' in hook JSON".to_string(),
            )
        })?;

    let resolve_sock = || -> Result<Option<PathBuf>, String> {
        match socket {
            ClaudeHookSocket::Default => default_agent_sock_path()
                .map(Some)
                .map_err(|e| e.to_string()),
            ClaudeHookSocket::Explicit(p) => Ok(Some(p.to_path_buf())),
            ClaudeHookSocket::Disabled => Ok(None),
        }
    };

    let send_lifecycle_frame = |frame: &Value| match resolve_sock() {
        Ok(Some(sock)) => {
            if let Err(e) = crate::mcp::call_agent_sock(&sock, frame) {
                eprintln!("xmsg: {e}");
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("xmsg: {e}"),
    };

    match event_name {
        "PreToolUse" => {
            // Parent-only delivery default: PreToolUse omits permissionDecision and updatedInput
            // (no unverified agent_id stamping, no strip); receiver-side resolve_as_agent enforces
            // verified subagent bindings and rejects unbound claims.
            let out = serde_json::json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                }
            });
            Ok(out.to_string())
        }
        "SubagentStart" => {
            let agent_id = obj
                .get("agent_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    (
                        1,
                        "SubagentStart hook input missing non-empty 'agent_id'".to_string(),
                    )
                })?;
            let mut frame = serde_json::json!({
                "action": "subagent",
                "schema_version": surface::MCP_SCHEMA_VERSION,
                "event": "start",
                "agent_id": agent_id,
            });
            if let Some(at) = obj.get("agent_type").and_then(Value::as_str) {
                frame["agent_type"] = Value::String(at.to_string());
            }
            if let Some(tp) = obj
                .get("transcript_path")
                .or_else(|| obj.get("agent_transcript_path"))
                .and_then(Value::as_str)
            {
                frame["transcript_path"] = Value::String(tp.to_string());
            }
            send_lifecycle_frame(&frame);
            Ok("{}".to_string())
        }
        "PostToolUse" => {
            let tool_name = obj
                .get("tool_name")
                .and_then(Value::as_str)
                .ok_or_else(|| (1, "PostToolUse hook input missing 'tool_name'".to_string()))?;
            match tool_name {
                "Agent" => {
                    let tool_resp = obj
                        .get("tool_response")
                        .and_then(Value::as_object)
                        .ok_or_else(|| {
                            (
                                1,
                                "PostToolUse(Agent) missing 'tool_response' object".to_string(),
                            )
                        })?;
                    let agent_id = tool_resp
                        .get("agentId")
                        .or_else(|| tool_resp.get("teammate_id"))
                        .or_else(|| tool_resp.get("agent_id"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty());
                    if let Some(agent_id) = agent_id {
                        let name = obj
                            .get("tool_input")
                            .and_then(|ti| ti.get("name"))
                            .and_then(Value::as_str)
                            .or_else(|| tool_resp.get("name").and_then(Value::as_str));
                        let tool_use_id = obj.get("tool_use_id").and_then(Value::as_str);
                        let mut frame = serde_json::json!({
                            "action": "subagent",
                            "schema_version": surface::MCP_SCHEMA_VERSION,
                            "event": "bind_spawn",
                            "agent_id": agent_id,
                        });
                        if let Some(n) = name {
                            frame["name"] = Value::String(n.to_string());
                        }
                        if let Some(tu) = tool_use_id {
                            frame["tool_use_id"] = Value::String(tu.to_string());
                        }
                        send_lifecycle_frame(&frame);
                    }
                    Ok("{}".to_string())
                }
                "SendMessage" => {
                    if let Some(tool_resp) = obj.get("tool_response").and_then(Value::as_object) {
                        if let Some(resumed_id) = tool_resp
                            .get("resumedAgentId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                        {
                            let to = obj
                                .get("tool_input")
                                .and_then(|ti| ti.get("to"))
                                .and_then(Value::as_str);
                            let pin_name = tool_resp
                                .get("pin")
                                .and_then(|p| p.get("name"))
                                .and_then(Value::as_str);
                            let mut frame = serde_json::json!({
                                "action": "subagent",
                                "schema_version": surface::MCP_SCHEMA_VERSION,
                                "event": "reassert_resume",
                                "agent_id": resumed_id,
                            });
                            if let Some(t) = to {
                                frame["to"] = Value::String(t.to_string());
                            }
                            if let Some(pn) = pin_name {
                                frame["pin_name"] = Value::String(pn.to_string());
                            }
                            send_lifecycle_frame(&frame);
                        }
                    }
                    Ok("{}".to_string())
                }
                _ => Ok("{}".to_string()),
            }
        }
        "SubagentStop" => {
            let agent_id = obj
                .get("agent_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    (
                        1,
                        "SubagentStop hook input missing non-empty 'agent_id'".to_string(),
                    )
                })?;
            let frame = serde_json::json!({
                "action": "subagent",
                "schema_version": surface::MCP_SCHEMA_VERSION,
                "event": "stop",
                "agent_id": agent_id,
            });
            send_lifecycle_frame(&frame);
            Ok("{}".to_string())
        }
        "Stop" | "StopFailure" | "UserPromptSubmit" | "PermissionRequest" | "PermissionDenied"
        | "PostToolUseFailure" | "Notification" => {
            if event_name == "Stop"
                && obj
                    .get("agent_id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            {
                return Ok("{}".to_string());
            }
            if let Some(frame) = crate::activity::hook::normalize_hook_payload(
                crate::activity::ActivityHarness::Claude,
                input.as_bytes(),
                false,
                None,
            ) {
                if let Ok(Some(sock)) = resolve_sock() {
                    let _ = crate::activity::hook::send_frame_with_deadline(
                        &sock,
                        &frame,
                        std::time::Instant::now() + std::time::Duration::from_millis(500),
                    );
                }
            }
            if matches!(event_name, "Stop" | "StopFailure" | "UserPromptSubmit") {
                if let Ok(Some(sock)) = resolve_sock() {
                    send_hook_session_meta(&sock, obj, false);
                }
                Ok("{}".to_string())
            } else {
                Ok(String::new())
            }
        }
        _ => Err((1, "unsupported hook_event_name".to_string())),
    }
}

pub fn detect_git_context(cwd: &Path) -> Option<crate::session_context::ContextFields> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args([
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
        ])
        .output()
        .ok();
    let mut fields = crate::session_context::ContextFields::default();
    if let Some(out) = out.filter(|o| o.status.success()) {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        let toplevel = lines.next().map(Path::new);
        let git_dir = lines.next().map(Path::new);
        let common_dir = lines.next().map(Path::new);
        if let Some(slug) = toplevel
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|s| format!("id:{s}"))
            .filter(|s| crate::session_context::repo_slug(s))
        {
            fields.repo = Some(slug);
        }
        let branch_out = std::process::Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(["symbolic-ref", "--short", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .or_else(|| {
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(cwd)
                    .args(["rev-parse", "--abbrev-ref", "HEAD"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            });
        if let Some(br_out) = branch_out {
            let br = String::from_utf8_lossy(&br_out.stdout).trim().to_string();
            if !br.is_empty() && br != "HEAD" {
                fields.branch = Some(br);
            }
        }
        if let (Some(gd), Some(cd), Some(tl)) = (git_dir, common_dir, toplevel) {
            let resolve = |p: &Path| {
                let joined = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cwd.join(p)
                };
                std::fs::canonicalize(&joined).unwrap_or(joined)
            };
            if resolve(gd) != resolve(cd) {
                if let Some(wt) = tl.file_name().and_then(|n| n.to_str()) {
                    fields.worktree = Some(wt.to_string());
                }
            }
        }
    } else if let Some((tl, br)) = cwd.ancestors().find_map(|dir| {
        let head = std::fs::read_to_string(dir.join(".git").join("HEAD")).ok()?;
        let br = head
            .trim()
            .strip_prefix("ref: refs/heads/")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Some((dir, br))
    }) {
        if let Some(slug) = tl
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| format!("id:{s}"))
            .filter(|s| crate::session_context::repo_slug(s))
        {
            fields.repo = Some(slug);
        }
        fields.branch = br;
    } else if let Some(slug) = cwd
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| format!("id:{s}"))
        .filter(|s| crate::session_context::repo_slug(s))
    {
        fields.repo = Some(slug);
    }
    if fields.validate().is_ok() && fields != crate::session_context::ContextFields::default() {
        Some(fields)
    } else {
        None
    }
}

fn send_hook_session_meta(
    sock: &Path,
    obj: &serde_json::Map<String, serde_json::Value>,
    is_codex: bool,
) {
    let cwd = obj
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(Path::new);
    let context = cwd.and_then(detect_git_context);
    let model = obj
        .get("model")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let effort = obj
        .get("effort")
        .or_else(|| obj.get("reasoning_effort"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let terminal = crate::locator::own_environment()
        .kind
        .terminal_label()
        .map(str::to_string);
    let now = crate::storage::now_epoch_secs();
    let sid = obj
        .get("session_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut frame = serde_json::json!({
        "action": "session_meta",
        "schema_version": surface::MCP_SCHEMA_VERSION,
        "last_active_at": now,
    });
    if let Some(id) = sid {
        frame[if is_codex {
            "codex_session"
        } else {
            "session_id"
        }] = serde_json::Value::String(id);
    }
    if let Some(m) = model {
        frame["model"] = serde_json::Value::String(m);
    }
    if let Some(e) = effort {
        frame["effort"] = serde_json::Value::String(e);
    }
    if let Some(t) = terminal {
        frame["terminal"] = serde_json::Value::String(t);
    }
    if let Some(ctx) = context {
        if let Ok(v) = serde_json::to_value(ctx) {
            frame["context"] = v;
        }
    }
    let _ = crate::mcp::call_agent_sock(sock, &frame);
}

pub fn run_claude_hook_exit(
    input: &str,
    agent_sock: Option<&Path>,
) -> Result<String, (i32, String)> {
    let socket = match agent_sock {
        Some(p) => ClaudeHookSocket::Explicit(p),
        None => ClaudeHookSocket::Default,
    };
    run_claude_hook_with_socket(input, socket)
}

pub fn run_claude_hook(input: &str, agent_sock: Option<&Path>) -> Result<String, String> {
    run_claude_hook_exit(input, agent_sock).map_err(|(_, msg)| msg)
}

async fn resolve_codex_mcp_caller_and_drain(
    state: &AppState,
    owner_pid: u32,
    owner_starttime: &str,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
    require_subagent: bool,
) -> Result<Session, AppError> {
    let codex_session = codex_session.map(str::trim);
    let codex_thread = codex_thread.map(str::trim);
    let mut initial_res = resolve_codex_mcp_caller(
        state,
        owner_pid,
        owner_starttime,
        codex_session,
        codex_thread,
        codex_turn,
        require_subagent,
    );
    // On fresh Codex startup, SessionStart can admit the root as a retry candidate
    // before the rollout JSONL file finishes flushing to disk; wait briefly for it
    // instead of failing the first parallel MCP tool call immediately.
    for _ in 0..40 {
        if !matches!(initial_res, Err(AppError::RolloutNotReady(_))) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        initial_res = resolve_codex_mcp_caller(
            state,
            owner_pid,
            owner_starttime,
            codex_session,
            codex_thread,
            codex_turn,
            require_subagent,
        );
    }
    let caller = match initial_res {
        Ok(caller) => caller,
        Err(initial) => {
            let (Some(root_id), Some(thread_id)) = (codex_session, codex_thread) else {
                return Err(initial);
            };
            if !crate::claim::is_uuid_shaped(root_id)
                || !crate::claim::is_uuid_shaped(thread_id)
                || (require_subagent && root_id == thread_id)
            {
                return Err(initial);
            }
            let snapshot = {
                let runtime = crate::codex::for_state(state);
                let mut rt = runtime.lock().unwrap();
                if !rt.store.is_stale(root_id) || rt.store.is_revoked(root_id) {
                    return Err(initial);
                }
                let mut config = rt.config.clone();
                config.proc_root = state.agy_config.proc_root.clone();
                rt.store
                    .rebind_resumed_root(&config, owner_pid, owner_starttime, root_id, None, None)
                    .map_err(AppError::NotRecipient)?
            };
            {
                let db = state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::rebind_codex_root(&db, &snapshot)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            resolve_codex_mcp_caller(
                state,
                owner_pid,
                owner_starttime,
                codex_session,
                codex_thread,
                codex_turn,
                require_subagent,
            )?
        }
    };
    // Attestation precedes queue inspection. The existing relay bounds each handoff
    // to two seconds; use the same eight-envelope bound as the hook drain.
    if let Some(root_id) = codex_session {
        drain_codex_pending_envelopes(state, root_id).await?;
    }
    Ok(caller)
}

async fn drain_codex_pending_envelopes(state: &AppState, root_id: &str) -> Result<(), AppError> {
    if let Some(snap) = crate::codex::resolve_codex_root(&state.db, root_id) {
        let drain_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        for _ in 0..8 {
            if tokio::time::Instant::now() >= drain_deadline {
                break;
            }
            let next = {
                let db = state
                    .db
                    .lock()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                crate::storage::next_codex_relay_pending(
                    &db,
                    root_id,
                    snap.generation,
                    state.reply_ttl.as_secs(),
                )
                .map_err(|e| AppError::Internal(e.to_string()))?
            };
            let Some((id, envelope)) = next else {
                break;
            };
            if !matches!(
                surface::try_push_codex_queued_message(&state.local(), &snap, &id, &envelope).await,
                Ok("delivered")
            ) {
                break;
            }
        }
    }
    Ok(())
}

/// Resolves a Codex MCP caller under trusted owner `(owner_pid, owner_starttime)` using
/// `params._meta` (`codex_session`, `codex_thread`, `codex_turn`) (HA9-A.codex §2.2).
pub fn resolve_codex_mcp_caller(
    state: &AppState,
    owner_pid: u32,
    owner_starttime: &str,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
    require_subagent: bool,
) -> Result<Session, AppError> {
    resolve_codex_mcp_caller_with_reg(
        state,
        owner_pid,
        owner_starttime,
        codex_session,
        codex_thread,
        codex_turn,
        require_subagent,
    )
    .map(|(session, _)| session)
}

pub(crate) fn resolve_codex_mcp_caller_with_reg(
    state: &AppState,
    owner_pid: u32,
    owner_starttime: &str,
    codex_session: Option<&str>,
    codex_thread: Option<&str>,
    codex_turn: Option<&str>,
    require_subagent: bool,
) -> Result<(Session, String), AppError> {
    let session_id = codex_session
        .map(str::trim)
        .filter(|s| !s.is_empty() && crate::claim::is_uuid_shaped(s))
        .ok_or_else(|| {
            AppError::NotRecipient(
                "codex MCP call is missing runtime _meta (sessionId/threadId); refresh MCP or restart the codex session"
                    .to_string(),
            )
        })?;
    let thread_id = codex_thread
        .map(str::trim)
        .filter(|s| !s.is_empty() && crate::claim::is_uuid_shaped(s))
        .ok_or_else(|| {
            AppError::NotRecipient(
                "codex MCP call is missing runtime _meta (sessionId/threadId); refresh MCP or restart the codex session"
                    .to_string(),
            )
        })?;

    let rt_arc = crate::codex::for_state(state);
    let (root_res, is_revoked, has_root) = {
        let mut rt = rt_arc.lock().unwrap();
        let mut cfg = rt.config.clone();
        cfg.proc_root = state.agy_config.proc_root.clone();
        let res =
            rt.store
                .validate_or_retry_root(&cfg, owner_pid, owner_starttime, session_id, true);
        let rev = rt.store.is_revoked(session_id);
        let has = rt.store.has_root(session_id);
        (res, rev, has)
    };

    let root_snap = match root_res {
        Ok(snap) => {
            if let Ok(db) = state.db.lock() {
                let _ = crate::storage::upsert_codex_root(&db, &snap);
            }
            snap
        }
        Err(err) => {
            if let Ok(db) = state.db.lock() {
                if is_revoked {
                    let _ = crate::storage::invalidate_codex_root(&db, session_id);
                } else if !has_root {
                    let _ = crate::storage::park_codex_root(&db, session_id);
                }
            }
            return Err(match err {
                crate::codex::ValidateRootError::RolloutNotReady(msg) => {
                    AppError::RolloutNotReady(msg)
                }
                crate::codex::ValidateRootError::Rejected(msg) => AppError::NotRecipient(msg),
            });
        }
    };

    if thread_id == session_id {
        if require_subagent {
            return Err(AppError::NotRecipient(format!(
                "'{session_id}' is a parent session and receives messages on its channel; 'inbox' is only for subagents"
            )));
        }
        return Ok((
            crate::codex::codex_root_to_session(&root_snap),
            format!("codex:{}", root_snap.generation),
        ));
    }

    let (root_snap, _child_state, binding) =
        crate::codex::admit_codex_subagent(&state.db, session_id, thread_id, None)?;
    if let Ok(db) = state.db.lock() {
        let _ = crate::storage::subagent_touch_activity(
            &db,
            session_id,
            thread_id,
            crate::storage::now_epoch_secs(),
        );
    }

    if let Some(turn_id) = codex_turn.map(str::trim).filter(|s| !s.is_empty()) {
        let repaired = {
            let mut rt = rt_arc.lock().unwrap();
            rt.store.repair_child_turn_from_meta(
                session_id,
                thread_id,
                root_snap.generation,
                turn_id,
            )
        };
        if let Some(repaired_state) = repaired {
            if let Ok(db) = state.db.lock() {
                let now = crate::storage::now_epoch_secs();
                let _ = crate::storage::subagent_start_turn(
                    &db,
                    session_id,
                    thread_id,
                    root_snap.owner_pid,
                    &root_snap.owner_starttime,
                    None,
                    repaired_state.agent_type.as_deref(),
                    None,
                    now,
                );
            }
        }
    }

    Ok((
        Session {
            session_id: format!("{session_id}/{thread_id}"),
            name: binding.display_label().map(str::to_string),
            pid: root_snap.owner_pid,
            cwd: root_snap.cwd.unwrap_or_else(|| "/".to_string()),
            status: "idle".to_string(),
            kind: "subagent".to_string(),
            entrypoint: None,
            version: None,
            started_at: binding.bound_at as u64,
            updated_at: binding.bound_at as u64,
            harness: "codex".to_string(),
            registered: Some(true),
        },
        format!("codex:{}", root_snap.generation),
    ))
}

#[derive(Debug, Clone)]
pub struct CodexHookOutcome {
    pub root_id: String,
    pub stdout: String,
    pub handoff_ids: Vec<String>,
}

fn find_trusted_codex_owner_for_hook(
    state: &AppState,
    peer: &crate::process::PeerCred,
) -> Result<(u32, String), AppError> {
    let rt_arc = crate::codex::for_state(state);
    let mut cfg = rt_arc.lock().unwrap().config.clone();
    cfg.proc_root = state.agy_config.proc_root.clone();
    let peer_pid = peer.pid_or_zero();
    let mut walk = crate::process::Ancestry::from_peer(&cfg.proc_root, peer);
    for (curr_pid, st) in walk.by_ref().take(32) {
        if crate::codex::is_trusted_codex_owner_step(&cfg, curr_pid, &st).is_some() {
            return Ok((curr_pid, st));
        }
    }
    Err(AppError::NotRecipient(format!(
        "peer PID {peer_pid} does not descend from a trusted --codex-exe process"
    )))
}

fn agy_activity_owner(
    state: &AppState,
    session: &str,
    ancestry: &[(u32, String)],
) -> Option<crate::activity::OwnerProof> {
    let store = state.agy_store.read().ok()?;
    // A nested session cannot name a registered ancestor in place of its own owner.
    for (pid, start) in ancestry {
        let mut matches = store
            .values()
            .filter(|info| info.pid == *pid && info.starttime == *start);
        let Some(info) = matches.next() else { continue };
        if matches.next().is_some()
            || info.conversation_id != session
            || !crate::agy::is_agy_session_alive(&state.agy_config.proc_root, info)
        {
            return None;
        }
        return Some(crate::activity::OwnerProof {
            pid: *pid,
            started_at: start.parse().ok()?,
        });
    }
    None
}

pub fn codex_hook_activity(
    event: &str,
    payload: &serde_json::Value,
    owner: &(u32, String),
    background: crate::activity::BackgroundPresence,
) -> Option<crate::activity::ActivityFrame> {
    let mut frame = codex_activity_frame(
        event,
        payload.get("session_id")?.as_str()?,
        owner,
        background,
    )?;
    if event == "PreModelRequest" {
        frame.event_id = crate::activity::hook::opaque_id(payload, "request_id");
    }
    Some(frame)
}

/// The activity frame for a codex hook event, owned by the codex process the trusted-owner walk
/// found, so it binds against that root's recorded owner. `None` for events activity ignores.
pub fn codex_activity_frame(
    event: &str,
    session: &str,
    (owner_pid, owner_starttime): &(u32, String),
    background: crate::activity::BackgroundPresence,
) -> Option<crate::activity::ActivityFrame> {
    let event = match event {
        "UserPromptSubmit" => "user_prompt_submit",
        "PreModelRequest" => "pre_model_request",
        "Stop" => "stop",
        "PermissionRequest" => "permission_request",
        "Interrupt" => "interrupt",
        "SessionStart" => "session_start",
        _ => return None,
    };
    Some(crate::activity::ActivityFrame {
        action: "activity".to_owned(),
        schema_version: 1,
        harness: crate::activity::ActivityHarness::Codex,
        event: event.to_owned(),
        session: session.to_owned(),
        owner: owner_starttime
            .parse()
            .ok()
            .map(|started_at| crate::activity::OwnerProof {
                pid: *owner_pid,
                started_at,
            }),
        native_seq: None,
        event_id: None,
        correlation: None,
        prompt_id: None,
        block: (event == "permission_request").then_some(crate::activity::BlockKind::Permission),
        background,
        wake: crate::activity::WakePresence::Absent,
        failed: None,
    })
}

/// Handles `AgentFrame::CodexHook` on `agent.sock` (HA9-A.codex §2.1, §2.3, §2.5, §2.7).
pub async fn handle_codex_hook_frame(
    state: &AppState,
    peer: &crate::process::PeerCred,
    event: &str,
    label: Option<&str>,
    raw_payload: &serde_json::Value,
) -> Result<CodexHookOutcome, AppError> {
    let owner = find_trusted_codex_owner_for_hook(state, peer)?;
    handle_codex_hook_frame_for_owner(state, owner, event, label, raw_payload).await
}

/// [`handle_codex_hook_frame`] for an owner already found by the trusted-owner walk.
async fn handle_codex_hook_frame_for_owner(
    state: &AppState,
    (owner_pid, owner_starttime): (u32, String),
    event: &str,
    _label: Option<&str>,
    raw_payload: &serde_json::Value,
) -> Result<CodexHookOutcome, AppError> {
    let hook_payload: crate::codex::CodexHookPayload = serde_json::from_value(raw_payload.clone())
        .map_err(|e| AppError::BadRequest(format!("invalid codex hook payload: {e}")))?;

    let session_id = hook_payload
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest("codex hook payload missing 'session_id'".to_string())
        })?;
    if !crate::claim::is_uuid_shaped(session_id) {
        return Err(AppError::NotRecipient(format!(
            "codex hook session_id '{session_id}' is not UUID-shaped"
        )));
    }

    let rt_arc = crate::codex::for_state(state);
    let mut cfg = rt_arc.lock().unwrap().config.clone();
    cfg.proc_root = state.agy_config.proc_root.clone();
    let label: Option<&str> = None;

    let sync_root_failure_db = |sid: &str| {
        let is_rev = rt_arc.lock().unwrap().store.is_revoked(sid);
        if let Ok(db) = state.db.lock() {
            if is_rev {
                let _ = crate::storage::invalidate_codex_root(&db, sid);
            } else {
                let _ = crate::storage::park_codex_root(&db, sid);
            }
        }
    };

    match event {
        "SessionStart" | "session-start" => {
            let source = hook_payload.source.as_deref().map(str::trim).unwrap_or("");
            match source {
                "startup" | "clear" | "fork" => {
                    let reg_res = {
                        let mut rt = rt_arc.lock().unwrap();
                        rt.store.register_fresh_root(
                            &cfg,
                            crate::codex::FreshRootRegistration {
                                owner_pid,
                                owner_starttime: &owner_starttime,
                                root_id: session_id,
                                cwd_hint: hook_payload.cwd.as_deref(),
                                label_override: label,
                                allow_candidate: true,
                            },
                        )
                    };
                    match reg_res {
                        Ok(Some(root_snap)) => {
                            let reserved = {
                                let db = state
                                    .db
                                    .lock()
                                    .map_err(|e| AppError::Internal(e.to_string()))?;
                                crate::storage::rebind_codex_root(&db, &root_snap)
                                    .map_err(|e| AppError::Internal(e.to_string()))?;
                                let env = raw_payload.get("xmsg_env").cloned().and_then(|value| {
                                    serde_json::from_value::<crate::locator::Environment>(value)
                                        .ok()
                                });
                                crate::locator::record(
                                    &db,
                                    session_id,
                                    "codex",
                                    session_id,
                                    env.as_ref(),
                                )
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                                crate::storage::reserve_codex_hook_batch(
                                    &db,
                                    session_id,
                                    root_snap.generation,
                                    state.reply_ttl.as_secs(),
                                )
                                .map_err(|e| AppError::Internal(e.to_string()))?
                            };
                            match reserved {
                                Some((handoff_ids, context_text)) => {
                                    let out = serde_json::json!({
                                        "hookSpecificOutput": {
                                            "hookEventName": "SessionStart",
                                            "additionalContext": context_text,
                                        }
                                    });
                                    Ok(CodexHookOutcome {
                                        root_id: session_id.to_string(),
                                        stdout: out.to_string(),
                                        handoff_ids,
                                    })
                                }
                                None => Ok(CodexHookOutcome {
                                    root_id: session_id.to_string(),
                                    stdout: String::new(),
                                    handoff_ids: Vec::new(),
                                }),
                            }
                        }
                        Ok(None) => Ok(CodexHookOutcome {
                            root_id: session_id.to_string(),
                            stdout: String::new(),
                            handoff_ids: Vec::new(),
                        }),
                        Err(msg) => {
                            sync_root_failure_db(session_id);
                            Err(AppError::NotRecipient(msg))
                        }
                    }
                }
                "compact" => {
                    let val_res = {
                        let mut rt = rt_arc.lock().unwrap();
                        rt.store
                            .validate_or_retry_root(
                                &cfg,
                                owner_pid,
                                &owner_starttime,
                                session_id,
                                false,
                            )
                            .map_err(|e| e.to_string())
                    };
                    match val_res {
                        Ok(root_snap) => {
                            if let Ok(db) = state.db.lock() {
                                let _ = crate::storage::upsert_codex_root(&db, &root_snap);
                            }
                            Ok(CodexHookOutcome {
                                root_id: session_id.to_string(),
                                stdout: String::new(),
                                handoff_ids: Vec::new(),
                            })
                        }
                        Err(msg) => {
                            sync_root_failure_db(session_id);
                            Err(AppError::NotRecipient(msg))
                        }
                    }
                }
                "resume" => {
                    let rebind_res = {
                        let mut rt = rt_arc.lock().unwrap();
                        rt.store.rebind_resumed_root(
                            &cfg,
                            owner_pid,
                            &owner_starttime,
                            session_id,
                            hook_payload.cwd.as_deref(),
                            label,
                        )
                    };
                    match rebind_res {
                        Ok(root_snap) => {
                            let reserved = {
                                let db = state
                                    .db
                                    .lock()
                                    .map_err(|e| AppError::Internal(e.to_string()))?;
                                crate::storage::rebind_codex_root(&db, &root_snap)
                                    .map_err(|e| AppError::Internal(e.to_string()))?;
                                let env = raw_payload.get("xmsg_env").cloned().and_then(|value| {
                                    serde_json::from_value::<crate::locator::Environment>(value)
                                        .ok()
                                });
                                crate::locator::record(
                                    &db,
                                    session_id,
                                    "codex",
                                    session_id,
                                    env.as_ref(),
                                )
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                                crate::storage::reserve_codex_hook_batch(
                                    &db,
                                    session_id,
                                    root_snap.generation,
                                    state.reply_ttl.as_secs(),
                                )
                                .map_err(|e| AppError::Internal(e.to_string()))?
                            };
                            match reserved {
                                Some((handoff_ids, context_text)) => {
                                    let out = serde_json::json!({
                                        "hookSpecificOutput": {
                                            "hookEventName": "SessionStart",
                                            "additionalContext": context_text,
                                        }
                                    });
                                    Ok(CodexHookOutcome {
                                        root_id: session_id.to_string(),
                                        stdout: out.to_string(),
                                        handoff_ids,
                                    })
                                }
                                None => Ok(CodexHookOutcome {
                                    root_id: session_id.to_string(),
                                    stdout: String::new(),
                                    handoff_ids: Vec::new(),
                                }),
                            }
                        }
                        Err(msg) => {
                            sync_root_failure_db(session_id);
                            Err(AppError::NotRecipient(msg))
                        }
                    }
                }
                other => {
                    {
                        let mut rt = rt_arc.lock().unwrap();
                        let _ = rt.store.park_root_for_resume(session_id);
                    }
                    if let Ok(db) = state.db.lock() {
                        let _ = crate::storage::park_codex_root(&db, session_id);
                    }
                    Err(AppError::NotRecipient(format!(
                        "unsupported or missing SessionStart source '{other}' for session '{session_id}'"
                    )))
                }
            }
        }
        "UserPromptSubmit" | "user-prompt-submit" => {
            let val_res = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store.validate_or_rebind_root_on_hook(
                    &cfg,
                    owner_pid,
                    &owner_starttime,
                    session_id,
                    hook_payload.cwd.as_deref(),
                    label,
                )
            };
            match val_res {
                Ok((root_snap, did_rebind)) => {
                    if did_rebind {
                        let db = state
                            .db
                            .lock()
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                        crate::storage::rebind_codex_root(&db, &root_snap)
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                    }
                    if let Some(agent_id) = hook_payload
                        .agent_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != session_id)
                    {
                        let (root_snap, _, _) = crate::codex::admit_codex_subagent(
                            &state.db,
                            session_id,
                            agent_id,
                            hook_payload.agent_type.as_deref(),
                        )?;
                        let updated_child = {
                            let mut rt = rt_arc.lock().unwrap();
                            match hook_payload
                                .turn_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                Some(tid) => rt.store.repair_child_turn_from_meta(
                                    session_id,
                                    agent_id,
                                    root_snap.generation,
                                    tid,
                                ),
                                None => rt.store.mark_child_turn_active(
                                    session_id,
                                    agent_id,
                                    root_snap.generation,
                                    None,
                                ),
                            }
                        };
                        let subagent_addr = format!("{session_id}/{agent_id}");
                        let reserved = {
                            let db = state
                                .db
                                .lock()
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                            crate::storage::upsert_codex_root(&db, &root_snap)
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                            if let Some(child_state) = updated_child {
                                let now = crate::storage::now_epoch_secs();
                                let _ = crate::storage::subagent_start_turn(
                                    &db,
                                    session_id,
                                    agent_id,
                                    root_snap.owner_pid,
                                    &root_snap.owner_starttime,
                                    None,
                                    child_state.agent_type.as_deref(),
                                    None,
                                    now,
                                );
                            }
                            crate::storage::reserve_codex_child_hook_batch(
                                &db,
                                &subagent_addr,
                                root_snap.generation,
                            )
                            .map_err(|e| AppError::Internal(e.to_string()))?
                        };
                        return match reserved {
                            Some((handoff_ids, context_text)) => {
                                let out = serde_json::json!({
                                    "hookSpecificOutput": {
                                        "hookEventName": "UserPromptSubmit",
                                        "additionalContext": context_text,
                                    }
                                });
                                Ok(CodexHookOutcome {
                                    root_id: subagent_addr,
                                    stdout: out.to_string(),
                                    handoff_ids,
                                })
                            }
                            None => Ok(CodexHookOutcome {
                                root_id: subagent_addr,
                                stdout: String::new(),
                                handoff_ids: Vec::new(),
                            }),
                        };
                    }

                    let reserved = {
                        let db = state
                            .db
                            .lock()
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                        if !did_rebind {
                            crate::storage::upsert_codex_root(&db, &root_snap)
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                        }
                        let _ = crate::awaited_reply::note_prompt(&db, session_id);
                        crate::storage::reserve_codex_hook_batch(
                            &db,
                            session_id,
                            root_snap.generation,
                            state.reply_ttl.as_secs(),
                        )
                        .map_err(|e| AppError::Internal(e.to_string()))?
                    };
                    match reserved {
                        Some((handoff_ids, context_text)) => {
                            let out = serde_json::json!({
                                "hookSpecificOutput": {
                                    "hookEventName": "UserPromptSubmit",
                                    "additionalContext": context_text,
                                }
                            });
                            Ok(CodexHookOutcome {
                                root_id: session_id.to_string(),
                                stdout: out.to_string(),
                                handoff_ids,
                            })
                        }
                        None => Ok(CodexHookOutcome {
                            root_id: session_id.to_string(),
                            stdout: String::new(),
                            handoff_ids: Vec::new(),
                        }),
                    }
                }
                Err(msg) => {
                    sync_root_failure_db(session_id);
                    Err(AppError::NotRecipient(msg))
                }
            }
        }
        "PreModelRequest" | "pre-model-request" => {
            let val_res = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store.validate_or_rebind_root_on_hook(
                    &cfg,
                    owner_pid,
                    &owner_starttime,
                    session_id,
                    hook_payload.cwd.as_deref(),
                    label,
                )
            };
            let _root_snap = match val_res {
                Ok((snap, did_rebind)) => {
                    if let Ok(db) = state.db.lock() {
                        if did_rebind {
                            let _ = crate::storage::rebind_codex_root(&db, &snap);
                        } else {
                            let _ = crate::storage::upsert_codex_root(&db, &snap);
                        }
                    }
                    snap
                }
                Err(msg) => {
                    sync_root_failure_db(session_id);
                    return Err(AppError::NotRecipient(msg));
                }
            };
            if let Some(agent_id) = hook_payload
                .agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != session_id)
            {
                let (root_snap, _, _) = crate::codex::admit_codex_subagent(
                    &state.db,
                    session_id,
                    agent_id,
                    hook_payload.agent_type.as_deref(),
                )?;
                let updated_child = {
                    let mut rt = rt_arc.lock().unwrap();
                    rt.store.mark_child_turn_active(
                        session_id,
                        agent_id,
                        root_snap.generation,
                        hook_payload.turn_id.as_deref(),
                    )
                };
                if let Some(child_state) = updated_child {
                    if let Ok(db) = state.db.lock() {
                        let now = crate::storage::now_epoch_secs();
                        let _ = crate::storage::subagent_start_turn(
                            &db,
                            session_id,
                            agent_id,
                            root_snap.owner_pid,
                            &root_snap.owner_starttime,
                            None,
                            child_state.agent_type.as_deref(),
                            None,
                            now,
                        );
                    }
                }
            }
            Ok(CodexHookOutcome {
                root_id: session_id.to_string(),
                stdout: String::new(),
                handoff_ids: Vec::new(),
            })
        }
        "SubagentStart" | "subagent-start" => {
            let agent_id = hook_payload
                .agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "SubagentStart hook payload missing non-empty 'agent_id'".to_string(),
                    )
                })?;
            let val_res = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store.validate_or_rebind_root_on_hook(
                    &cfg,
                    owner_pid,
                    &owner_starttime,
                    session_id,
                    hook_payload.cwd.as_deref(),
                    label,
                )
            };
            let did_rebind = match val_res {
                Ok((ref snap, rebound)) => {
                    if rebound {
                        if let Ok(db) = state.db.lock() {
                            let _ = crate::storage::rebind_codex_root(&db, snap);
                        }
                    }
                    rebound
                }
                Err(msg) => {
                    sync_root_failure_db(session_id);
                    return Err(AppError::NotRecipient(msg));
                }
            };
            let (root_snap, _, _) = crate::codex::admit_codex_subagent(
                &state.db,
                session_id,
                agent_id,
                hook_payload.agent_type.as_deref(),
            )?;
            let child_state = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store.mark_child_turn_active(
                    session_id,
                    agent_id,
                    root_snap.generation,
                    hook_payload.turn_id.as_deref(),
                )
            };
            if let Ok(db) = state.db.lock() {
                let now = crate::storage::now_epoch_secs();
                if !did_rebind {
                    let _ = crate::storage::upsert_codex_root(&db, &root_snap);
                }
                let _ = crate::storage::subagent_start_turn(
                    &db,
                    session_id,
                    agent_id,
                    root_snap.owner_pid,
                    &root_snap.owner_starttime,
                    None,
                    child_state.and_then(|c| c.agent_type).as_deref(),
                    None,
                    now,
                );
            }
            Ok(CodexHookOutcome {
                root_id: session_id.to_string(),
                stdout: String::new(),
                handoff_ids: Vec::new(),
            })
        }
        "SubagentStop" | "subagent-stop" => {
            let agent_id = hook_payload
                .agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "SubagentStop hook payload missing non-empty 'agent_id'".to_string(),
                    )
                })?;
            let val_res = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store
                    .validate_or_retry_root(&cfg, owner_pid, &owner_starttime, session_id, false)
                    .map_err(|e| e.to_string())
            };
            let root_snap = match val_res {
                Ok(snap) => snap,
                Err(msg) => {
                    sync_root_failure_db(session_id);
                    return Err(AppError::NotRecipient(msg));
                }
            };
            let stop_res = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store.stop_child_turn(
                    session_id,
                    agent_id,
                    root_snap.generation,
                    hook_payload.turn_id.as_deref(),
                )
            };
            let all_stopped = stop_res.map_err(AppError::NotRecipient)?;
            if all_stopped {
                let moved = {
                    let db = state
                        .db
                        .lock()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    crate::storage::subagent_stop_turn(&db, session_id, agent_id)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let now = crate::storage::now_epoch_secs();
                    crate::storage::take_codex_subagent_queue_to_parent(
                        &db,
                        session_id,
                        root_snap.generation,
                        agent_id,
                        now,
                    )
                    .map_err(|e| AppError::Internal(e.to_string()))?
                };
                let local = state.local();
                for msg in moved {
                    let _ = surface::try_push_codex_queued_message(
                        &local,
                        &root_snap,
                        &msg.id,
                        &msg.envelope,
                    )
                    .await;
                }
            }
            Ok(CodexHookOutcome {
                root_id: session_id.to_string(),
                stdout: String::new(),
                handoff_ids: Vec::new(),
            })
        }
        "Stop" | "stop" => {
            if hook_payload
                .agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some()
            {
                return Ok(CodexHookOutcome {
                    root_id: session_id.to_string(),
                    stdout: String::new(),
                    handoff_ids: Vec::new(),
                });
            }
            let val_res = {
                let mut rt = rt_arc.lock().unwrap();
                rt.store.validate_or_rebind_root_on_hook(
                    &cfg,
                    owner_pid,
                    &owner_starttime,
                    session_id,
                    hook_payload.cwd.as_deref(),
                    label,
                )
            };
            match val_res {
                Ok((root_snap, did_rebind)) => {
                    let reserved = {
                        let db = state
                            .db
                            .lock()
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                        if did_rebind {
                            crate::storage::rebind_codex_root(&db, &root_snap)
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                        } else {
                            crate::storage::upsert_codex_root(&db, &root_snap)
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                        }
                        crate::storage::reserve_codex_hook_batch(
                            &db,
                            session_id,
                            root_snap.generation,
                            state.reply_ttl.as_secs(),
                        )
                        .map_err(|e| AppError::Internal(e.to_string()))?
                    };
                    match reserved {
                        Some((handoff_ids, reason_text)) => {
                            let out = serde_json::json!({
                                "decision": "block",
                                "reason": reason_text,
                            });
                            Ok(CodexHookOutcome {
                                root_id: session_id.to_string(),
                                stdout: out.to_string(),
                                handoff_ids,
                            })
                        }
                        None => {
                            if let Some(turn) = hook_payload
                                .turn_id
                                .as_deref()
                                .filter(|turn| !turn.is_empty() && turn.len() <= 128)
                            {
                                if let Ok(db) = state.db.lock() {
                                    let _ = crate::awaited_reply::note_stop(
                                        &db,
                                        session_id,
                                        root_snap.generation,
                                        turn,
                                    );
                                }
                            }
                            Ok(CodexHookOutcome {
                                root_id: session_id.to_string(),
                                stdout: String::new(),
                                handoff_ids: Vec::new(),
                            })
                        }
                    }
                }
                Err(msg) => {
                    sync_root_failure_db(session_id);
                    Err(AppError::NotRecipient(msg))
                }
            }
        }
        "SessionEnd" | "session-end" => {
            let (ended_ok, is_rev) = {
                let mut rt = rt_arc.lock().unwrap();
                let owned = rt
                    .store
                    .validate_or_retry_root(&cfg, owner_pid, &owner_starttime, session_id, false)
                    .is_ok();
                if owned {
                    let _ = rt.store.end_root(session_id);
                    (true, rt.store.is_revoked(session_id))
                } else {
                    let rev = rt.store.is_revoked(session_id);
                    let stale = rt.store.is_stale(session_id);
                    (rev || stale, rev)
                }
            };
            if ended_ok {
                if let Ok(db) = state.db.lock() {
                    if is_rev {
                        let _ = crate::storage::invalidate_codex_root(&db, session_id);
                    } else {
                        let _ = crate::storage::park_codex_root(&db, session_id);
                    }
                }
                Ok(CodexHookOutcome {
                    root_id: session_id.to_string(),
                    stdout: String::new(),
                    handoff_ids: Vec::new(),
                })
            } else {
                Err(AppError::NotRecipient(format!(
                    "codex SessionEnd for '{session_id}' rejected: not owned by caller"
                )))
            }
        }
        other => Err(AppError::BadRequest(format!(
            "unsupported codex hook event '{other}'"
        ))),
    }
}

pub const CODEX_HOOK_RETRY_NOTE: &str = "xmsg temporarily unavailable, retrying";
const CODEX_HOOK_LOCAL_NOTE: &str =
    "xmsg unavailable, check the local agent socket and configuration";
/// Reserved for an explicit daemon refusal, never inferred from a transport error.
pub const CODEX_HOOK_UNAVAILABLE_NOTE: &str =
    "xmsg unavailable for this thread (resumed); start a fresh thread to use xmsg";

pub fn canonical_codex_note_event(event: &str) -> Option<&'static str> {
    match event {
        "SessionStart" | "session-start" => Some("SessionStart"),
        "UserPromptSubmit" | "user-prompt-submit" => Some("UserPromptSubmit"),
        _ => None,
    }
}

pub fn codex_unavailable_hook_stdout(event: &str) -> Option<String> {
    codex_note_stdout(event, CODEX_HOOK_UNAVAILABLE_NOTE)
}

fn codex_note_stdout(event: &str, note: &str) -> Option<String> {
    let canonical = canonical_codex_note_event(event)?;
    Some(
        serde_json::json!({
            "systemMessage": note,
            "hookSpecificOutput": {
                "hookEventName": canonical,
                "additionalContext": note,
            }
        })
        .to_string(),
    )
}

fn codex_client_note_marker_path(sock_path: Option<&Path>, session_id: &str) -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let safe_sid: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_sid.is_empty() {
        return None;
    }
    let my_uid = current_uid();
    let base_dir = sock_path
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("xmsg-codex-unavail-{my_uid}")));
    if !base_dir.exists() {
        let _ = std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&base_dir);
    }
    let meta = std::fs::symlink_metadata(&base_dir).ok()?;
    if !meta.is_dir() || meta.uid() != my_uid {
        return None;
    }
    Some(base_dir.join(format!(".codex-unavail-{safe_sid}")))
}

fn take_client_unavailable_note(
    sock_path: Option<&Path>,
    session_id: Option<&str>,
    note: &str,
) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(sid) = session_id else {
        return false;
    };
    let Some(mut marker) = codex_client_note_marker_path(sock_path, sid) else {
        return false;
    };
    if note == CODEX_HOOK_LOCAL_NOTE {
        marker.set_extension("local");
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(marker)
        .is_ok()
}

fn clear_client_unavailable_note(sock_path: Option<&Path>, session_id: Option<&str>) {
    let Some(sid) = session_id else {
        return;
    };
    if let Some(marker) = codex_client_note_marker_path(sock_path, sid) {
        let _ = std::fs::remove_file(marker.with_extension("local"));
        let _ = std::fs::remove_file(marker);
    }
}

/// Runs `xmsg register codex --hook --event <event>`: sends `AgentFrame::CodexHook` to
/// `agent.sock`, writes the returned hook JSON (if any) to `stdout_writer` and flushes it,
/// and completes the two-phase `codex_handoff` acknowledgement on the same socket stream (§2.5, §2.7).
///
/// All Codex lifecycle and drain hooks (`SessionStart`, `UserPromptSubmit`, `PreModelRequest`,
/// `Stop`, `SubagentStart`, `SubagentStop`, `SessionEnd`) fail open (`Ok(())`) on registration/validation
/// refusal or an unreachable daemon, emitting a one-shot note on `SessionStart` / `UserPromptSubmit`.
pub fn run_codex_hook<W: std::io::Write>(
    event: &str,
    label: Option<&str>,
    input: &str,
    agent_sock: Option<&Path>,
    stdout_writer: W,
) -> Result<(), String> {
    run_codex_hook_with_launch(
        event,
        label,
        input,
        agent_sock,
        own_executor_launch(),
        stdout_writer,
    )
}

fn run_codex_hook_with_launch<W: std::io::Write>(
    event: &str,
    label: Option<&str>,
    input: &str,
    agent_sock: Option<&Path>,
    executor_launch: Option<String>,
    mut stdout_writer: W,
) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;

    let payload_val: serde_json::Value = match serde_json::from_str::<serde_json::Value>(input) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            let msg = "hook stdin JSON must be an object".to_string();
            eprintln!("xmsg register codex notice: {msg}");
            return Ok(());
        }
        Err(e) => {
            let msg = format!("malformed hook JSON on stdin: {e}");
            eprintln!("xmsg register codex notice: {msg}");
            return Ok(());
        }
    };

    let session_id = payload_val
        .get("session_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let executor_launched = executor_launch.is_some();
    let transport_note = |error: &io::Error| {
        if connection::interrupted(error) {
            CODEX_HOOK_RETRY_NOTE
        } else {
            CODEX_HOOK_LOCAL_NOTE
        }
    };
    let fail_open_or_err = |reason: String,
                            sock_opt: Option<&Path>,
                            note: &str,
                            server_note_decision: Option<bool>,
                            writer: &mut W|
     -> Result<(), String> {
        eprintln!("xmsg register codex notice: {reason}");
        if !executor_launched {
            if let Some(note_json) = codex_note_stdout(event, note) {
                let should_emit = match server_note_decision {
                    Some(decision) => {
                        if decision {
                            let _ = take_client_unavailable_note(sock_opt, session_id, note);
                        }
                        decision
                    }
                    None => take_client_unavailable_note(sock_opt, session_id, note),
                };
                if should_emit {
                    let out_bytes = format!("{note_json}\n");
                    let _ = writer
                        .write_all(out_bytes.as_bytes())
                        .and_then(|()| writer.flush());
                }
            }
        }
        Ok(())
    };

    let sock_path = match agent_sock {
        Some(p) => p.to_path_buf(),
        None => match default_agent_sock_path() {
            Ok(p) => p,
            Err(e) => {
                return fail_open_or_err(
                    e.to_string(),
                    None,
                    CODEX_HOOK_LOCAL_NOTE,
                    None,
                    &mut stdout_writer,
                );
            }
        },
    };
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    let mut stream = match connection::connect(&sock_path, deadline, true) {
        Ok(s) => s,
        Err(e) => {
            return fail_open_or_err(
                format!(
                    "failed to connect to agent socket at {}: {e}",
                    sock_path.display()
                ),
                Some(&sock_path),
                transport_note(&e),
                None,
                &mut stdout_writer,
            );
        }
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let mut frame = serde_json::json!({
        "action": "codex_hook",
        "schema_version": surface::MCP_SCHEMA_VERSION,
        "event": event,
        "payload": payload_val,
    });
    if let Some(payload) = frame["payload"].as_object_mut() {
        payload.remove("xmsg_executor_launch");
        payload.remove("xmsg_label_fallback");
        if let Some(nonce) = executor_launch {
            payload.insert(
                "xmsg_executor_launch".to_owned(),
                serde_json::Value::String(nonce),
            );
        }
        payload.insert(
            "xmsg_env".to_string(),
            serde_json::to_value(crate::locator::own_environment()).map_err(|e| e.to_string())?,
        );
    }
    if let Some(lbl) = label.filter(|s| !s.trim().is_empty()) {
        frame["label"] = serde_json::Value::String(lbl.to_string());
    }

    let line = format!("{frame}\n");
    if let Err(e) = stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.flush())
    {
        return fail_open_or_err(
            format!("failed to write to agent socket: {e}"),
            Some(&sock_path),
            transport_note(&e),
            None,
            &mut stdout_writer,
        );
    }

    let mut reader = match stream.try_clone() {
        Ok(s) => BufReader::new(s),
        Err(e) => {
            return fail_open_or_err(
                format!("failed to clone agent socket stream: {e}"),
                Some(&sock_path),
                transport_note(&e),
                None,
                &mut stdout_writer,
            );
        }
    };
    let mut resp_line = String::new();
    if let Err(e) = reader.read_line(&mut resp_line) {
        return fail_open_or_err(
            format!("failed to read response from agent socket: {e}"),
            Some(&sock_path),
            transport_note(&e),
            None,
            &mut stdout_writer,
        );
    }

    let resp_val: serde_json::Value = match serde_json::from_str(&resp_line) {
        Ok(v) => v,
        Err(e) => {
            return fail_open_or_err(
                format!("invalid response JSON from agent socket: {e}"),
                Some(&sock_path),
                if e.is_eof() {
                    CODEX_HOOK_RETRY_NOTE
                } else {
                    CODEX_HOOK_LOCAL_NOTE
                },
                None,
                &mut stdout_writer,
            );
        }
    };

    if resp_val.get("status").and_then(serde_json::Value::as_str) == Some("error") {
        let err_kind = resp_val
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("error");
        let detail = resp_val
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown error");
        let server_decision = resp_val
            .get("emit_unavailable_note")
            .and_then(serde_json::Value::as_bool);
        return fail_open_or_err(
            format!("{err_kind}: {detail}"),
            Some(&sock_path),
            if matches!(err_kind, "unavailable" | "service_unavailable") {
                CODEX_HOOK_RETRY_NOTE
            } else {
                CODEX_HOOK_UNAVAILABLE_NOTE
            },
            server_decision,
            &mut stdout_writer,
        );
    }

    if resp_val["status"] != "ok" {
        return fail_open_or_err(
            "missing agent response status".into(),
            Some(&sock_path),
            CODEX_HOOK_LOCAL_NOTE,
            None,
            &mut stdout_writer,
        );
    }
    clear_client_unavailable_note(Some(&sock_path), session_id);
    if matches!(
        event,
        "SessionStart"
            | "session-start"
            | "UserPromptSubmit"
            | "user-prompt-submit"
            | "Stop"
            | "stop"
    ) {
        if let Some(obj) = payload_val.as_object() {
            send_hook_session_meta(&sock_path, obj, true);
        }
    }

    let stdout_str = resp_val
        .get("stdout")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let has_handoff = resp_val
        .get("handoff_ids")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|a| !a.is_empty());

    if !stdout_str.is_empty() {
        let out_bytes = format!("{stdout_str}\n");
        if let Err(e) = stdout_writer
            .write_all(out_bytes.as_bytes())
            .and_then(|()| stdout_writer.flush())
        {
            if has_handoff {
                let _ = stream.write_all(b"{\"ack\":\"abort\"}\n");
                let _ = stream.flush();
            }
            return Err(format!("failed to write hook output to stdout: {e}"));
        }
    }

    if has_handoff {
        stream
            .write_all(b"{\"ack\":\"accepted\"}\n")
            .map_err(|e| format!("failed to write handoff ack to agent socket: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed to flush handoff ack to agent socket: {e}"))?;
        let mut ack_resp = String::new();
        let _ = reader.read_line(&mut ack_resp);
    }

    Ok(())
}

/// Runs `xmsg register codex --revoke <session_id>` / `--unrevoke <session_id>` or
/// `xmsg unregister --codex-session <session_id>`, sending `AgentFrame::CodexRevoke`
/// on `agent.sock` (§6.2.1).
pub fn run_codex_revoke(
    session_id: &str,
    revoked: bool,
    agent_sock: Option<&Path>,
) -> Result<(), String> {
    let sock_path = match agent_sock {
        Some(p) => p.to_path_buf(),
        None => default_agent_sock_path().map_err(|e| e.to_string())?,
    };
    let my_uid = current_uid();
    if let Some(parent) = sock_path.parent() {
        if parent.exists() {
            ensure_secure_socket_dir(parent, my_uid).map_err(|e| e.to_string())?;
        }
    }
    let frame = serde_json::json!({
        "action": "codex_revoke",
        "schema_version": surface::MCP_SCHEMA_VERSION,
        "session_id": session_id.trim(),
        "revoked": revoked,
    });
    let resp = crate::mcp::call_agent_sock(&sock_path, &frame)?;
    match resp.get("status").and_then(serde_json::Value::as_str) {
        Some("ok") => {}
        Some("error") => {
            let detail = resp
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown error");
            return Err(detail.to_string());
        }
        _ => {
            return Err(format!("unexpected response from agent socket: {resp}"));
        }
    }
    if !revoked {
        clear_client_unavailable_note(Some(&sock_path), Some(session_id.trim()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_app_state() -> AppState {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&connection).unwrap();
        AppState {
            sessions_dirs: vec![],
            agy_config: Default::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "tag-u3-test".into(),
            max_body: 65536,
            max_attachment_bytes: 65536,
            request_counter: std::sync::atomic::AtomicU64::new(1),
            db: Arc::new(std::sync::Mutex::new(connection)),
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: std::time::Duration::from_secs(60),
            idempotency_ttl: std::time::Duration::from_secs(60),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        }
    }

    #[tokio::test]
    async fn service_brief_requires_the_live_executor_and_replays_only_its_marked_answer() {
        use crate::client::{
            materialize_executor_service_brief as materialize, ClientError, ClientOptions,
            ExecutorBriefOutcome, ExecutorBriefRequest, RegisteredService,
        };
        use sha2::{Digest, Sha256};
        const SERVICE: &str = "team_aaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dir = tempfile::tempdir().unwrap();
        let mut state = test_app_state();
        state.agy_config.presence_dir = dir.path().join("presence");
        state.agy_config.proc_locks_path = dir.path().join("locks");
        let app = Arc::new(state);
        let uid = crate::client::current_uid();
        let mut options = ClientOptions {
            register_socket: dir.path().join("sock/register"),
            agent_socket: dir.path().join("sock/agent"),
            max_frame_bytes: 65536,
            operation_timeout: std::time::Duration::from_secs(5),
            service: SERVICE.into(),
            expected_node: Some(app.node_name.clone()),
            daemon_uid: uid,
        };
        let exe = std::env::current_exe().unwrap();
        let register = crate::agy::bind_register_listener(&options.register_socket, uid)
            .await
            .unwrap();
        let agent = bind_agent_listener(&options.agent_socket, uid)
            .await
            .unwrap();
        let _register = tokio::spawn(crate::agy::run_register_server_with_listener(
            register,
            app.clone(),
            uid,
            std::collections::HashMap::from([
                (crate::svc::TEAM_PREFIX_KEY.into(), exe.clone()),
                ("ordinary".into(), exe.clone()),
            ]),
        ));
        let _agent = tokio::spawn(run_agent_server_with_listener(agent, app.clone(), uid));
        let now = crate::storage::now_epoch_secs();
        let parent = crate::team_brief::Endpoint {
            session: "lead".into(),
            harness: "claude".into(),
            registration: "lead-current".into(),
        };
        let mut request = ExecutorBriefRequest {
            request_id: crate::team_brief::scoped_request("lead", "one"),
            team: "worker".into(),
            brief_digest: hex::encode(Sha256::digest(b"work")),
            parent: format!("lead@{}", app.node_name),
            session: "session-7".into(),
            generation: 1,
            nonce: "0".repeat(32),
            pane_pid: std::process::id(),
            backend_executable: None,
        };
        let id = crate::team_brief::prepare(
            &mut app.db.lock().unwrap(),
            &request.request_id,
            parent.clone(),
            request.team.clone(),
            "work",
            now,
            60,
        )
        .unwrap();
        let refused = |result| {
            assert!(
                matches!(result, Ok(ExecutorBriefOutcome::Refused(_))),
                "unexpected materialization: {result:?}"
            )
        };
        refused(materialize(&options, &request, SERVICE).await);
        let service = RegisteredService::register(options.clone()).await.unwrap();
        let client = service.agent_client();
        refused(materialize(&options, &request, "team_bbbbbbbbbbbbbbbbbbbbbbbbba").await);
        request.pane_pid += 1;
        refused(materialize(&options, &request, SERVICE).await);
        request.pane_pid -= 1;
        request.nonce = "1".repeat(32);
        refused(materialize(&options, &request, SERVICE).await);
        request.nonce = "0".repeat(32);
        request.generation = 2;
        refused(materialize(&options, &request, SERVICE).await);
        request.generation = 1;
        let mut untrusted = options.clone();
        untrusted.register_socket = dir.path().join("sock/untrusted");
        let listener = crate::agy::bind_register_listener(&untrusted.register_socket, uid)
            .await
            .unwrap();
        let _untrusted = tokio::spawn(crate::agy::run_register_server_with_listener(
            listener,
            app.clone(),
            uid,
            std::collections::HashMap::from([(SERVICE.into(), exe)]),
        ));
        refused(materialize(&untrusted, &request, SERVICE).await);
        assert!(matches!(
            client.complete_brief(&id, "answer", None).await,
            Err(ClientError::Refused { .. })
        ));
        let claimed = materialize(&options, &request, SERVICE).await.unwrap();
        assert!(
            matches!(claimed, ExecutorBriefOutcome::Brief(Some(ref b)) if b.submit && b.message_id==id),
            "{claimed:?}"
        );
        request.session = "other".into();
        refused(materialize(&options, &request, SERVICE).await);
        request.session = "session-7".into();
        assert!(matches!(
            client.reply(&id, "answer", None).await,
            Err(ClientError::Refused { .. })
        ));
        let renewed = RegisteredService::register(options.clone()).await.unwrap();
        drop(service);
        let claimed = materialize(&options, &request, SERVICE).await.unwrap();
        assert!(
            matches!(claimed, ExecutorBriefOutcome::Brief(Some(ref b)) if !b.submit && b.message_id==id),
            "{claimed:?}"
        );
        let renewed_client = renewed.agent_client();
        let saved: String = app
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT claim FROM executor_initial_briefs WHERE message_id=?1",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        let set_claim = |claim: &str| {
            assert_eq!(
                app.db
                    .lock()
                    .unwrap()
                    .execute(
                        "UPDATE executor_initial_briefs SET claim=?2 WHERE message_id=?1",
                        rusqlite::params![id, claim]
                    )
                    .unwrap(),
                1
            );
        };
        let mut stale: serde_json::Value = serde_json::from_str(&saved).unwrap();
        stale["launch"]["process"]["start"] = "stale-generation".into();
        set_claim(&stale.to_string());
        assert!(
            matches!(
                renewed_client.complete_brief(&id, "answer", None).await,
                Err(ClientError::Refused { .. })
            ),
            "stale runtime completed the brief"
        );
        set_claim(&saved);
        let reply = renewed_client
            .complete_brief(&id, "answer", Some("key"))
            .await
            .unwrap();
        assert_eq!(reply["pushOutcome"], "stored");
        assert_eq!(
            renewed_client
                .complete_brief(&id, "answer", Some("key"))
                .await
                .unwrap(),
            reply
        );
        assert!(matches!(
            renewed_client
                .complete_brief(&id, "changed", Some("key"))
                .await,
            Err(ClientError::Refused { .. })
        ));
        let answers =
            crate::team_brief::replies(&app.db.lock().unwrap(), &id, &parent, 0, now).unwrap();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].session_id, "session-7");
        assert_eq!(answers[0].generation, 1);
        assert_eq!(answers[0].replier_session_id.as_deref(), Some(SERVICE));
        assert_eq!(answers[0].reply_id, reply["reply_id"]);
        assert!(answers[0].completes);
        drop(renewed);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while app.svc_store.read().unwrap().contains_key(SERVICE) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        refused(materialize(&options, &request, SERVICE).await);
        options.service = "ordinary".into();
        let ordinary = RegisteredService::register(options.clone()).await.unwrap();
        refused(materialize(&options, &request, "ordinary").await);
        assert!(matches!(
            ordinary
                .agent_client()
                .complete_brief(&id, "answer", None)
                .await,
            Err(ClientError::Refused { .. })
        ));
    }

    fn c1_proc_stat(proc_root: &Path, pid: u32, start: &str) {
        let dir = proc_root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("stat"),
            format!("{pid} (proc_{pid}) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start} 0 0\n"),
        )
        .unwrap();
    }

    fn c1_session_file(sessions: &Path, pid: u32, session_id: &str, start: &str) {
        let entry = serde_json::json!({
            "pid": pid, "sessionId": session_id, "name": "c1", "cwd": "/workspace/c1",
            "status": "idle", "kind": "interactive", "startedAt": 1000, "updatedAt": 2000,
            "procStart": start,
            "messagingSocketPath": sessions.join(format!("{pid}.sock")).display().to_string(),
        });
        fs::write(sessions.join(format!("{pid}.json")), entry.to_string()).unwrap();
    }

    /// C1: a launch lookup attests the session's activity only for one live bare-id Claude tag
    /// whose activity row is owned by the pane's own live process and not ended.
    #[tokio::test]
    async fn c1_launch_lookup_attests_activity_only_for_the_live_owning_pane() {
        const NONCE: &str = "0123456789abcdef0123456789abcdef";
        const FORK_NONCE: &str = "fedcba9876543210fedcba9876543210";
        const SESSION: &str = "0199cecf-5000-7000-8000-00000000c1c1";
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        let proc_root = dir.path().join("proc");
        fs::create_dir_all(&sessions).unwrap();
        fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
        fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot-1\n").unwrap();
        let mut state = test_app_state();
        state.sessions_dirs = vec![sessions.clone()];
        state.agy_config.proc_root = proc_root.clone();
        // The pane (5000) and a second live instance of the same session (7000, `~2`).
        c1_proc_stat(&proc_root, 5000, "201");
        c1_session_file(&sessions, 5000, SESSION, "201");
        c1_proc_stat(&proc_root, 7000, "401");
        c1_session_file(&sessions, 7000, SESSION, "401");
        // Another live process that is not the pane.
        c1_proc_stat(&proc_root, 6000, "301");
        let claims = crate::claim::sync_claims(
            &state.db,
            &state.agy_config.proc_root,
            &state.sessions_dirs,
            &state.node_name,
        )
        .await
        .unwrap();
        let claim = |pid: u32| claims.iter().find(|(c, _)| c.pid == pid).unwrap().0.clone();
        let (pane, fork) = (claim(5000), claim(7000));
        assert_eq!(pane.address(), SESSION, "the pane holds the bare id");
        assert_ne!(
            fork.address(),
            SESSION,
            "the second instance is an `~N` address"
        );
        record_executor_launch(&state, Some(NONCE), &pane.address(), "claude", &pane.reg());
        record_executor_launch(
            &state,
            Some(FORK_NONCE),
            &fork.address(),
            "claude",
            &fork.reg(),
        );
        let epoch = {
            let db = state.db.lock().unwrap();
            crate::activity::store::ensure_meta(&db).unwrap().0
        };
        let set_row = |owner_pid: u32,
                       owner_started_at: i64,
                       owner_boot_id: Option<&str>,
                       ended_at: Option<i64>| {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT OR REPLACE INTO session_activity(address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at,ended_at)
                 VALUES(?1,'claude',?2,?3,?4,?5,'idle','[]',1,1,?6)",
                rusqlite::params![
                    SESSION,
                    owner_started_at,
                    owner_pid,
                    owner_started_at,
                    owner_boot_id,
                    ended_at
                ],
            )
            .unwrap();
        };
        let lookup = |nonce: &'static str, pid: u32| {
            let state = &state;
            async move {
                lookup_executor_launch(state, None, nonce, pid)
                    .await
                    .unwrap()
            }
        };
        let address = format!("{SESSION}@{}", state.node_name);

        // One live tag, the activity row owned by the pane on the current boot: attested.
        set_row(5000, 201, Some("boot-1"), None);
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert_eq!(
            found["activity"],
            serde_json::json!({"state_epoch": epoch, "incarnation": 201}),
            "{found}"
        );
        let mut offer = crate::client::ExecutorLaunchLabel {
            node: state.node_name.clone(),
            value: "worker".into(),
            witness: "stale".into(),
        };
        assert!(lookup_executor_launch(&state, Some(&offer), NONCE, 5000)
            .await
            .is_err());
        offer.witness = found["registration_witness"].as_str().unwrap().into();
        assert!(lookup_executor_launch(&state, Some(&offer), NONCE, 7000)
            .await
            .is_err());
        assert!(
            lookup_executor_launch(&state, Some(&offer), FORK_NONCE, 7000)
                .await
                .is_err()
        );
        lookup_executor_launch(&state, Some(&offer), NONCE, 5000)
            .await
            .unwrap();
        assert_eq!(
            crate::labels::effective(&state.db.lock().unwrap(), "claude", SESSION)
                .unwrap()
                .as_deref(),
            Some("worker")
        );
        // Boot mismatch with identical live PID + start_time: address-only fallback, no activity.
        set_row(5000, 201, Some("boot-0"), None);
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert!(found.get("activity").is_none(), "{found}");
        // Pre-boot row (NULL owner_boot_id): address-only fallback, no activity.
        set_row(5000, 201, None, None);
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert!(found.get("activity").is_none(), "{found}");
        // Boot cannot be verified (boot_id absent): address-only fallback, no activity.
        set_row(5000, 201, Some("boot-1"), None);
        fs::remove_file(proc_root.join("sys/kernel/random/boot_id")).unwrap();
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert!(found.get("activity").is_none(), "{found}");
        fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot-1\n").unwrap();
        // Owned by a live process other than the pane: none.
        set_row(6000, 301, Some("boot-1"), None);
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert!(found.get("activity").is_none(), "{found}");
        // Ended, with a live matching owner: none.
        set_row(5000, 201, Some("boot-1"), Some(5));
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert!(found.get("activity").is_none(), "{found}");
        // A dead owner whose `ended_at` stayed NULL (an earlier process under the pane's pid):
        // none. The stop does not record `ended_at`, so liveness is what refuses it.
        set_row(5000, 150, Some("boot-1"), None);
        let found = lookup(NONCE, 5000).await;
        assert_eq!(found["address"], address.as_str());
        assert!(found.get("activity").is_none(), "{found}");
        // An `~N` tag never attests, even with an activity row its own live process owns.
        set_row(7000, 401, Some("boot-1"), None);
        let found = lookup(FORK_NONCE, 7000).await;
        assert_eq!(
            found["address"],
            format!("{}@{}", fork.address(), state.node_name).as_str()
        );
        assert!(found.get("activity").is_none(), "{found}");
        // Two live tags for one pane: no address and no activity.
        set_row(5000, 201, Some("boot-1"), None);
        let agy = "0199cecf-5000-7000-8000-00000000a9a9";
        let info = crate::agy::AgySessionInfo::new(agy.into(), 5000, "201".into(), None);
        record_executor_launch(&state, Some(NONCE), agy, "agy", &info.reg);
        let refreshed = crate::agy::AgySessionInfo::new(agy.into(), 5000, "201".into(), None);
        assert_ne!(info.reg, refreshed.reg);
        record_executor_launch(&state, Some(NONCE), agy, "agy", &refreshed.reg);
        let tag_count: u32 = state.db.lock().unwrap().query_row(
            "SELECT count(*) FROM executor_launch_tags WHERE nonce=?1 AND address=?2 AND harness='agy'",
            rusqlite::params![NONCE, agy],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(
            tag_count, 1,
            "a re-registration must retire its predecessor"
        );
        state
            .agy_store
            .write()
            .unwrap()
            .insert(agy.into(), refreshed);
        let found = lookup(NONCE, 5000).await;
        assert!(found["address"].is_null(), "{found}");
        assert!(found.get("activity").is_none(), "{found}");
    }

    /// C1 (restart-policy arm): restart reconciliation on a retained Working/Blocked row from an
    /// earlier boot must preserve its old `owner_boot_id` and never re-stamp the current boot.
    #[tokio::test]
    async fn c1_restart_policy_preserves_old_boot_and_cannot_restamp_activity() {
        const NONCE: &str = "0123456789abcdef0123456789abcdef";
        const SESSION: &str = "0199cecf-5000-7000-8000-00000000c1c2";
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        let proc_root = dir.path().join("proc");
        let current_boot = crate::process_identity::launch_boot_id().unwrap();
        fs::create_dir_all(&sessions).unwrap();
        fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
        fs::write(
            proc_root.join("sys/kernel/random/boot_id"),
            format!("{current_boot}\n"),
        )
        .unwrap();
        let mut state = test_app_state();
        state.sessions_dirs = vec![sessions.clone()];
        state.agy_config.proc_root = proc_root.clone();
        c1_proc_stat(&proc_root, 5000, "201");
        c1_session_file(&sessions, 5000, SESSION, "201");
        let claims = crate::claim::sync_claims(
            &state.db,
            &state.agy_config.proc_root,
            &state.sessions_dirs,
            &state.node_name,
        )
        .await
        .unwrap();
        let pane = claims
            .iter()
            .find(|(c, _)| c.pid == 5000)
            .unwrap()
            .0
            .clone();
        record_executor_launch(&state, Some(NONCE), &pane.address(), "claude", &pane.reg());
        {
            let mut db = state.db.lock().unwrap();
            crate::activity::store::ensure_meta(&db).unwrap();
            db.execute(
                "INSERT OR REPLACE INTO session_activity(address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at,ended_at)
                 VALUES(?1,'claude',201,5000,201,'boot-0','working','[]',1,1,NULL)",
                rusqlite::params![SESSION],
            )
            .unwrap();
            crate::activity::store::apply_restart_policy(
                &mut db,
                |o| registry::is_pid_live_in(&proc_root, o.pid, &o.started_at.to_string()),
                10,
            )
            .unwrap();
        }
        let found = lookup_executor_launch(&state, None, NONCE, 5000)
            .await
            .unwrap();
        assert_eq!(found["address"], format!("{SESSION}@{}", state.node_name));
        assert!(
            found.get("activity").is_none(),
            "restart restamped stale activity: {found}"
        );
    }

    fn count_session_tags(state: &AppState) -> i64 {
        let db = state.db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM session_tag", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn u3_tag_refuses_when_registration_changes_before_lock() {
        // 1. Claude re-claim between trace and db lock
        let state = test_app_state();
        let claude_id = "11111111-1111-4111-8111-111111111111";
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 1001, 'st1', 1, 0, 10)",
                [claude_id],
            )
            .unwrap();
        }
        let caller = Session {
            session_id: claude_id.to_string(),
            name: Some("c1".into()),
            pid: 1001,
            cwd: "/".into(),
            status: "idle".into(),
            kind: "interactive".into(),
            entrypoint: None,
            version: None,
            started_at: 10,
            updated_at: 10,
            harness: "claude".into(),
            registered: Some(true),
        };
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(CallerTrace::SessionWithReg(
                caller.clone(),
                "claude:1001:st1:10".into(),
            )),
            Some("review".into()),
            None,
            None,
            None,
            None,
            None,
            None,
            || {
                let db = state.db.lock().unwrap();
                db.execute(
                    "UPDATE instance_claims SET released = 1 WHERE id = ?1",
                    [claude_id],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 2002, 'st2', 1, 0, 20)",
                    [claude_id],
                )
                .unwrap();
            },
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on Claude re-claim, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        // 2. Agy takeover between trace and db lock
        let state = test_app_state();
        let agy_id = "22222222-2222-4222-8222-222222222222";
        {
            let mut store = state.agy_store.write().unwrap();
            store.insert(
                agy_id.to_string(),
                crate::agy::AgySessionInfo {
                    session_key: agy_id.to_string(),
                    conversation_id: agy_id.to_string(),
                    pid: 3001,
                    starttime: "3001".into(),
                    label: Some("a1".into()),
                    credentials: None,
                    registered_at: 10,
                    reg: "agy:mint1".into(),
                },
            );
        }
        let agy_caller = Session {
            session_id: agy_id.to_string(),
            name: Some("a1".into()),
            pid: 3001,
            cwd: "/".into(),
            status: "idle".into(),
            kind: "interactive".into(),
            entrypoint: None,
            version: None,
            started_at: 10,
            updated_at: 10,
            harness: "agy".into(),
            registered: Some(true),
        };
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(CallerTrace::SessionWithReg(
                agy_caller.clone(),
                "agy:mint1".into(),
            )),
            Some("review".into()),
            None,
            None,
            None,
            None,
            None,
            None,
            || {
                let mut store = state.agy_store.write().unwrap();
                if let Some(info) = store.get_mut(agy_id) {
                    info.pid = 4002;
                    info.starttime = "4002".into();
                    info.reg = "agy:mint2".into();
                }
            },
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on agy takeover, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        // 3. Claude same-pid re-claim (created_at 10 -> 20) between trace and db lock
        let state = test_app_state();
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 1001, 'st1', 1, 0, 10)",
                [claude_id],
            )
            .unwrap();
        }
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(CallerTrace::SessionWithReg(
                caller.clone(),
                "claude:1001:st1:10".into(),
            )),
            Some("review".into()),
            None,
            None,
            None,
            None,
            None,
            None,
            || {
                let db = state.db.lock().unwrap();
                db.execute(
                    "INSERT OR REPLACE INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 1001, 'st1', 1, 0, 20)",
                    [claude_id],
                )
                .unwrap();
            },
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on same-pid Claude re-claim, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        // 3b. Claude same-pid re-claim AFTER trace and BEFORE handler entry (before_lock is no-op)
        let state = test_app_state();
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 1001, 'st1', 1, 0, 10)",
                [claude_id],
            )
            .unwrap();
        }
        let traced_claude = CallerTrace::SessionWithReg(caller, "claude:1001:st1:10".into());
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT OR REPLACE INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 1001, 'st1', 1, 0, 20)",
                [claude_id],
            )
            .unwrap();
        }
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(traced_claude),
            Some("review".into()),
            None,
            None,
            None,
            None,
            None,
            None,
            || {},
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on same-pid Claude re-claim between trace and handler entry, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        // 4. Agy same-pid re-mint (agy:mint1 -> agy:mint2) between trace and db lock
        let state = test_app_state();
        {
            let mut store = state.agy_store.write().unwrap();
            store.insert(
                agy_id.to_string(),
                crate::agy::AgySessionInfo {
                    session_key: agy_id.to_string(),
                    conversation_id: agy_id.to_string(),
                    pid: 3001,
                    starttime: "3001".into(),
                    label: Some("a1".into()),
                    credentials: None,
                    registered_at: 10,
                    reg: "agy:mint1".into(),
                },
            );
        }
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(CallerTrace::SessionWithReg(
                agy_caller.clone(),
                "agy:mint1".into(),
            )),
            Some("review".into()),
            None,
            None,
            None,
            None,
            None,
            None,
            || {
                let mut store = state.agy_store.write().unwrap();
                if let Some(info) = store.get_mut(agy_id) {
                    info.reg = "agy:mint2".into();
                }
            },
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on same-pid agy re-mint, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        // 4b. Agy same-pid re-mint AFTER trace and BEFORE handler entry (before_lock is no-op)
        let state = test_app_state();
        {
            let mut store = state.agy_store.write().unwrap();
            store.insert(
                agy_id.to_string(),
                crate::agy::AgySessionInfo {
                    session_key: agy_id.to_string(),
                    conversation_id: agy_id.to_string(),
                    pid: 3001,
                    starttime: "3001".into(),
                    label: Some("a1".into()),
                    credentials: None,
                    registered_at: 10,
                    reg: "agy:mint1".into(),
                },
            );
        }
        let traced_agy = CallerTrace::SessionWithReg(agy_caller, "agy:mint1".into());
        {
            let mut store = state.agy_store.write().unwrap();
            if let Some(info) = store.get_mut(agy_id) {
                info.reg = "agy:mint2".into();
            }
        }
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(traced_agy),
            Some("review".into()),
            None,
            None,
            None,
            None,
            None,
            None,
            || {},
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on same-pid agy re-mint between trace and handler entry, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        // 5. Codex same-owner generation bump (generation 1 -> 2) and different-owner takeover
        let codex_id = "33333333-3333-4333-8333-333333333333";
        let my_pid = std::process::id();
        let my_st = crate::process::starttime(std::path::Path::new("/proc"), my_pid)
            .expect("starttime for self");
        let setup_codex_state = || {
            let mut state = test_app_state();
            state.agy_config.proc_root = std::path::PathBuf::from("/proc");
            let tmp = tempfile::tempdir().unwrap();
            let rollout_dir = tmp.path().join("sessions/2026/11/24");
            std::fs::create_dir_all(&rollout_dir).unwrap();
            let rollout_path =
                rollout_dir.join(format!("rollout-2026-11-24T00-00-00-{codex_id}.jsonl"));
            std::fs::write(
                &rollout_path,
                format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{codex_id}\",\"session_id\":\"{codex_id}\",\"cwd\":\"/\"}}}}\n"),
            )
            .unwrap();
            let locks_dir = tmp.path().join("thread-writer-locks");
            std::fs::create_dir_all(&locks_dir).unwrap();
            let lock_path = locks_dir.join(format!("{codex_id}.lock"));
            let lock_file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap();
            {
                use std::os::unix::io::AsRawFd;
                let rc =
                    unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                assert_eq!(rc, 0, "flock lock_path failed");
            }
            {
                let rt_arc = crate::codex::for_state(&state);
                let mut rt = rt_arc.lock().unwrap();
                rt.config.codex_homes = vec![tmp.path().to_path_buf()];
                rt.config.proc_root = std::path::PathBuf::from("/proc");
                let cfg = rt.config.clone();
                let snap = rt
                    .store
                    .register_fresh_root(
                        &cfg,
                        crate::codex::FreshRootRegistration {
                            owner_pid: my_pid,
                            owner_starttime: &my_st,
                            root_id: codex_id,
                            cwd_hint: Some("/"),
                            label_override: Some("cx"),
                            allow_candidate: true,
                        },
                    )
                    .unwrap()
                    .expect("codex root");
                let db = state.db.lock().unwrap();
                crate::storage::upsert_codex_root(&db, &snap).unwrap();
            }
            (state, tmp, lock_file)
        };
        let (state, _tmp, _lock1) = setup_codex_state();
        let mut called_gen = false;
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(CallerTrace::CodexOwner {
                owner_pid: my_pid,
                owner_starttime: my_st.clone(),
            }),
            Some("review".into()),
            None,
            None,
            None,
            Some(codex_id),
            Some(codex_id),
            None,
            || {
                called_gen = true;
                let db = state.db.lock().unwrap();
                db.execute(
                    "UPDATE codex_roots SET generation = generation + 1 WHERE root_id = ?1",
                    [codex_id],
                )
                .unwrap();
            },
        );
        assert!(
            called_gen,
            "Codex generation bump arm must reach before_lock"
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on same-owner Codex generation bump, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);

        let (state, _tmp2, _lock2) = setup_codex_state();
        let mut called_owner = false;
        let res = handle_agent_tag_with_before_lock(
            &state,
            Ok(CallerTrace::CodexOwner {
                owner_pid: my_pid,
                owner_starttime: my_st.clone(),
            }),
            Some("review".into()),
            None,
            None,
            None,
            Some(codex_id),
            Some(codex_id),
            None,
            || {
                called_owner = true;
                let db = state.db.lock().unwrap();
                db.execute(
                    "UPDATE codex_roots SET owner_pid = 9999999, owner_starttime = '9999999' WHERE root_id = ?1",
                    [codex_id],
                )
                .unwrap();
            },
        );
        assert!(
            called_owner,
            "Codex owner takeover arm must reach before_lock"
        );
        assert!(
            matches!(res, Err(AppError::Denied(_))),
            "expected Denied on Codex different-owner takeover, got {res:?}"
        );
        assert_eq!(count_session_tags(&state), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn claude_activity_early_ack_binds_to_right_claude_pid() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let my_pid = std::process::id();
        let my_start = crate::process::starttime(Path::new("/proc"), my_pid).unwrap();
        let session_id = "0199cecf-5000-7000-8000-00000000beef";
        c1_session_file(&sessions, my_pid, session_id, &my_start);

        let mut state = test_app_state();
        state.sessions_dirs = vec![sessions];
        state.agy_config.proc_root = PathBuf::from("/proc");
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let engine = Arc::new(std::sync::Mutex::new(
            crate::activity::ActivityEngine::disabled(),
        ));
        crate::activity::register_runtime(
            &state.db,
            crate::activity::ActivityRuntime { engine, tx },
        );

        let sock_dir = dir.path().join("sock");
        fs::create_dir_all(&sock_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let my_uid = unsafe { libc::getuid() };
        let sock_path = sock_dir.join("agent.sock");
        let listener = bind_agent_listener(&sock_path, my_uid).await.unwrap();
        let srv_state = Arc::new(state);
        let srv = tokio::spawn(async move {
            let _ = run_agent_server_with_listener(listener, srv_state, my_uid).await;
        });

        let payload = serde_json::json!({
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
        })
        .to_string();
        let frame = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            payload.as_bytes(),
            false,
            None,
        )
        .unwrap();
        let ok = crate::activity::hook::send_frame_with_deadline(
            &sock_path,
            &frame,
            std::time::Instant::now()
                + std::time::Duration::from_millis(
                    crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS,
                ),
        );
        assert!(ok, "hook must receive early ack");

        let received = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received.owner,
            Some(crate::activity::OwnerProof {
                pid: my_pid,
                started_at: my_start.parse::<u64>().unwrap(),
            })
        );
        srv.abort();
    }

    #[cfg(test)]
    pub(super) static POST_ACCEPT_DELAY_MS: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn claude_hook_acks_before_session_dir_scan_under_post_accept_delay() {
        struct DelayGuard;
        impl Drop for DelayGuard {
            fn drop(&mut self) {
                POST_ACCEPT_DELAY_MS.store(0, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _guard = DelayGuard;
        POST_ACCEPT_DELAY_MS.store(250, std::sync::atomic::Ordering::SeqCst);

        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let my_pid = std::process::id();
        let my_start =
            crate::process::starttime(Path::new(crate::process::LIVE_PROC_ROOT), my_pid).unwrap();
        let session_id = "0199cecf-5000-7000-8000-00000000d4ad";
        c1_session_file(&sessions, my_pid, session_id, &my_start);

        let mut state = test_app_state();
        state.sessions_dirs = vec![sessions];
        state.agy_config.proc_root = PathBuf::from(crate::process::LIVE_PROC_ROOT);
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let engine = Arc::new(std::sync::Mutex::new(
            crate::activity::ActivityEngine::disabled(),
        ));
        crate::activity::register_runtime(
            &state.db,
            crate::activity::ActivityRuntime { engine, tx },
        );

        let sock_dir = dir.path().join("sock");
        fs::create_dir_all(&sock_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let my_uid = unsafe { libc::getuid() };
        let sock_path = sock_dir.join("agent.sock");
        let listener = bind_agent_listener(&sock_path, my_uid).await.unwrap();
        let srv = tokio::spawn(run_agent_server_with_listener(
            listener,
            Arc::new(state),
            my_uid,
        ));

        let payload = serde_json::json!({
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
        })
        .to_string();
        let frame = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            payload.as_bytes(),
            false,
            None,
        )
        .unwrap();

        // Use the 150ms macOS-equivalent hook budget while post-accept work sleeps 250ms.
        let acked = crate::activity::hook::send_frame_with_deadline(
            &sock_path,
            &frame,
            std::time::Instant::now() + std::time::Duration::from_millis(150),
        );
        assert!(
            acked,
            "server must ACK immediately after step0 before slow read_session_entries"
        );

        let received = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("attested frame must still arrive after post-ack delay")
            .unwrap();
        assert_eq!(received.owner.map(|o| o.pid), Some(my_pid));
        srv.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn claude_activity_client_owner_not_trusted_and_unattested_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let my_pid = std::process::id();
        let my_start = crate::process::starttime(Path::new("/proc"), my_pid).unwrap();
        let attested_session = "0199cecf-5000-7000-8000-00000000c201";
        let unattested_session = "0199cecf-5000-7000-8000-00000000c202";
        c1_session_file(&sessions, my_pid, attested_session, &my_start);

        let mut state = test_app_state();
        state.sessions_dirs = vec![sessions];
        state.agy_config.proc_root = PathBuf::from("/proc");
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let engine = Arc::new(std::sync::Mutex::new(
            crate::activity::ActivityEngine::disabled(),
        ));
        crate::activity::register_runtime(
            &state.db,
            crate::activity::ActivityRuntime { engine, tx },
        );

        let sock_dir = dir.path().join("sock");
        fs::create_dir_all(&sock_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let my_uid = unsafe { libc::getuid() };
        let sock_path = sock_dir.join("agent.sock");
        let listener = bind_agent_listener(&sock_path, my_uid).await.unwrap();
        let srv_state = Arc::new(state);
        let srv = tokio::spawn(async move {
            let _ = run_agent_server_with_listener(listener, srv_state, my_uid).await;
        });

        let forged_owner = Some(crate::activity::OwnerProof {
            pid: 999_999,
            started_at: 42,
        });
        let unattested_payload = serde_json::json!({
            "session_id": unattested_session,
            "hook_event_name": "UserPromptSubmit",
        })
        .to_string();
        let unattested_frame = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            unattested_payload.as_bytes(),
            false,
            forged_owner,
        )
        .unwrap();
        assert!(crate::activity::hook::send_frame_with_deadline(
            &sock_path,
            &unattested_frame,
            std::time::Instant::now()
                + std::time::Duration::from_millis(
                    crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS
                ),
        ));

        let attested_payload = serde_json::json!({
            "session_id": attested_session,
            "hook_event_name": "UserPromptSubmit",
        })
        .to_string();
        let attested_frame = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            attested_payload.as_bytes(),
            false,
            forged_owner,
        )
        .unwrap();
        assert!(crate::activity::hook::send_frame_with_deadline(
            &sock_path,
            &attested_frame,
            std::time::Instant::now()
                + std::time::Duration::from_millis(
                    crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS
                ),
        ));

        let received = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.session, attested_session);
        assert_eq!(
            received.owner,
            Some(crate::activity::OwnerProof {
                pid: my_pid,
                started_at: my_start.parse::<u64>().unwrap(),
            })
        );
        srv.abort();
    }

    #[test]
    fn hook_deadline_respects_measured_budget() {
        #[cfg(target_os = "linux")]
        {
            assert_eq!(crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS, 450);
            const {
                assert!(crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS <= 500);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(
                crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS,
                crate::activity::model::ACTIVITY_HOOK_ACK_CAP_MS + 100
            );
            const {
                assert!(crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS <= 200);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("wedged.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let accept_thread = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(600));
        });

        let frame = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            br#"{"session_id":"0199cecf-5000-7000-8000-00000000d3ad","hook_event_name":"UserPromptSubmit"}"#,
            false,
            None,
        )
        .unwrap();

        let t0 = std::time::Instant::now();
        let ok = crate::activity::hook::send_frame_with_deadline(
            &sock_path,
            &frame,
            t0 + std::time::Duration::from_millis(
                crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS,
            ),
        );
        let elapsed = t0.elapsed();
        assert!(!ok, "wedged server without ack must fail-open via timeout");
        let bound_ms = if cfg!(target_os = "linux") {
            500
        } else {
            crate::activity::model::ACTIVITY_HOOK_ACK_CAP_MS + 150
        };
        assert!(
            elapsed < std::time::Duration::from_millis(bound_ms),
            "hook took {:?}, expected bounded by {} ms",
            elapsed,
            bound_ms
        );
        let _ = accept_thread.join();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn claude_activity_step0_pinned_before_ack_survives_reap() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        let proc_root = dir.path().join("proc");
        fs::create_dir_all(&sessions).unwrap();
        fs::create_dir_all(&proc_root).unwrap();

        let my_pid = std::process::id();
        let parent_pid = if my_pid == 42424 { 42425 } else { 42424 };
        let session_id = "0199cecf-5000-7000-8000-00000000d404";

        // The synthetic parent holds the Claude session and the peer points to it.
        c1_proc_stat(&proc_root, parent_pid, "200");
        c1_session_file(&sessions, parent_pid, session_id, "200");
        let peer_dir = proc_root.join(my_pid.to_string());
        fs::create_dir_all(&peer_dir).unwrap();
        fs::write(
            peer_dir.join("stat"),
            format!("{my_pid} (hook) S {parent_pid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 300 0 0\n"),
        )
        .unwrap();

        let mut state = test_app_state();
        state.sessions_dirs = vec![sessions];
        state.agy_config.proc_root = proc_root.clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let engine = Arc::new(std::sync::Mutex::new(
            crate::activity::ActivityEngine::disabled(),
        ));
        crate::activity::register_runtime(
            &state.db,
            crate::activity::ActivityRuntime { engine, tx },
        );

        let sock_dir = dir.path().join("sock");
        fs::create_dir_all(&sock_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let my_uid = unsafe { libc::getuid() };
        let sock_path = sock_dir.join("agent.sock");
        let listener = bind_agent_listener(&sock_path, my_uid).await.unwrap();
        let other_path = sock_dir.join("other.sock");
        let other_listener = bind_agent_listener(&other_path, my_uid).await.unwrap();
        let state = Arc::new(state);
        let srv = tokio::spawn(run_agent_listener(
            listener,
            state.clone(),
            my_uid,
            #[cfg(feature = "mc-contracts")]
            None,
            Some({
                let peer_dir = peer_dir.clone();
                Arc::new(move || fs::remove_dir_all(&peer_dir).unwrap())
            }),
        ));
        let other = tokio::spawn(run_agent_server_with_listener(
            other_listener,
            state.clone(),
            my_uid,
        ));

        let payload = serde_json::json!({
            "session_id": session_id,
            "hook_event_name": "UserPromptSubmit",
        })
        .to_string();
        let frame = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            payload.as_bytes(),
            false,
            None,
        )
        .unwrap();
        let send = |path: &Path| {
            assert!(crate::activity::hook::send_frame_with_deadline(
                path,
                &frame,
                std::time::Instant::now()
                    + std::time::Duration::from_millis(
                        crate::activity::model::ACTIVITY_HOOK_DEADLINE_MS,
                    ),
            ));
        };

        send(&other_path);
        tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
            .await
            .expect("competing ACK must finish ingestion")
            .unwrap();
        assert!(
            peer_dir.is_dir(),
            "another listener must not reap this fixture's peer"
        );
        send(&sock_path);

        let received = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
            .await
            .expect("step 0 must pin peer before ack so post-ack reap still binds to parent")
            .unwrap();
        assert_eq!(
            received.owner,
            Some(crate::activity::OwnerProof {
                pid: parent_pid,
                started_at: 200,
            })
        );
        assert!(
            !peer_dir.exists(),
            "the target listener must reap the peer after ACK"
        );
        srv.abort();
        other.abort();
        crate::activity::unregister_runtime(&state.db);
    }

    #[test]
    fn codex_hook_suppresses_unavailable_note_for_executor_launch() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing_sock = dir.path().join("missing-agent.sock");
        let input = serde_json::json!({
            "session_id": "01a28202-10ff-7c50-80a1-77e59bc88bb8",
            "cwd": dir.path(),
        })
        .to_string();

        let mut standalone_out = Vec::new();
        run_codex_hook_with_launch(
            "UserPromptSubmit",
            None,
            &input,
            Some(&missing_sock),
            None,
            &mut standalone_out,
        )
        .unwrap();
        let standalone_str = String::from_utf8(standalone_out).unwrap();
        assert!(
            standalone_str.contains(CODEX_HOOK_RETRY_NOTE),
            "standalone codex hook must emit unavailable note, got: {standalone_str}"
        );

        let executor_input = input.replace("01a28202", "01a28203");
        let mut executor_out = Vec::new();
        run_codex_hook_with_launch(
            "UserPromptSubmit",
            None,
            &executor_input,
            Some(&missing_sock),
            Some("0123456789abcdef0123456789abcdef".to_string()),
            &mut executor_out,
        )
        .unwrap();
        assert!(
            executor_out.is_empty(),
            "executor-attached codex hook must not emit unavailable note, got: {:?}",
            String::from_utf8_lossy(&executor_out)
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut local_out = Vec::new();
        run_codex_hook_with_launch(
            "UserPromptSubmit",
            None,
            &input,
            Some(&missing_sock),
            None,
            &mut local_out,
        )
        .unwrap();
        assert!(String::from_utf8(local_out)
            .unwrap()
            .contains(CODEX_HOOK_LOCAL_NOTE));
    }

    #[test]
    fn detect_git_context_and_merge_auto_context_preserves_manual_fields() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("my-repo");
        std::fs::create_dir_all(&repo).unwrap();
        match std::process::Command::new("git")
            .args(["init", "-b", "feat/cards"])
            .current_dir(&repo)
            .status()
        {
            Ok(status) => assert!(status.success()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(repo.join(".git")).unwrap();
                std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/feat/cards\n").unwrap();
            }
            Err(err) => panic!("git init failed: {err}"),
        }
        let ctx = detect_git_context(&repo).unwrap();
        assert_eq!(ctx.repo.as_deref(), Some("id:my-repo"));
        assert_eq!(ctx.branch.as_deref(), Some("feat/cards"));
        assert!(ctx.worktree.is_none());

        let db = std::sync::Arc::new(std::sync::Mutex::new(
            rusqlite::Connection::open_in_memory().unwrap(),
        ));
        {
            let conn = db.lock().unwrap();
            crate::storage::init_db(&conn).unwrap();
        }
        let session = crate::registry::Session {
            session_id: "00000000-cccc-4111-8111-111111111111".into(),
            name: None,
            pid: 1,
            cwd: repo.to_string_lossy().into_owned(),
            status: "busy".into(),
            kind: "interactive".into(),
            entrypoint: None,
            version: None,
            started_at: 1,
            updated_at: 1,
            harness: "claude".into(),
            registered: Some(true),
        };
        crate::session_context::update(
            &db,
            &session,
            crate::session_context::ContextFields {
                task: Some("xmsg-clsb".into()),
                pr: Some("873".into()),
                ..Default::default()
            },
        )
        .unwrap();
        crate::session_context::merge_auto_context(&db, &session, ctx).unwrap();
        let projected = {
            let conn = db.lock().unwrap();
            crate::session_context::project(
                &conn,
                &session.session_id,
                "claude",
                crate::session_context::Surface::Observe,
            )
            .unwrap()
        };
        assert_eq!(projected.fields.repo.as_deref(), Some("id:my-repo"));
        assert_eq!(projected.fields.branch.as_deref(), Some("feat/cards"));
        assert_eq!(projected.fields.task.as_deref(), Some("xmsg-clsb"));
        assert_eq!(projected.fields.pr.as_deref(), Some("873"));
    }

    #[test]
    fn claude_hook_emits_activity_for_working_blocked_permission_and_stop() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_srv = done.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            while !done_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut line = String::new();
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let _ = reader.read_line(&mut line);
                        let _ = stream.write_all(b"{\"ok\":true}\n");
                        let _ = stream.flush();
                        let _ = tx.send(line);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let sid = "00000000-dddd-4111-8111-111111111111";
        let repo = dir.path().join("hook-repo");
        std::fs::create_dir_all(&repo).unwrap();
        for payload in [
            serde_json::json!({
                "session_id": sid,
                "hook_event_name": "UserPromptSubmit",
                "cwd": repo.to_string_lossy(),
            }),
            serde_json::json!({
                "session_id": sid,
                "hook_event_name": "PermissionRequest",
                "tool_name": "Bash",
                "tool_use_id": "toolu_01",
            }),
            serde_json::json!({
                "session_id": sid,
                "hook_event_name": "Stop",
                "cwd": repo.to_string_lossy(),
            }),
        ] {
            let out = run_claude_hook_with_socket(
                &payload.to_string(),
                ClaudeHookSocket::Explicit(&sock),
            )
            .unwrap();
            if payload["hook_event_name"] == "PermissionRequest" {
                assert!(
                    out.is_empty(),
                    "PermissionRequest activity hook must emit nothing to stdout, got: {out:?}"
                );
            } else {
                assert_eq!(out, "{}");
            }
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();

        let frames: Vec<serde_json::Value> = rx
            .try_iter()
            .filter_map(|line| serde_json::from_str(&line).ok())
            .filter(|v: &serde_json::Value| {
                v.get("action").and_then(|a| a.as_str()) == Some("activity")
            })
            .collect();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0]["event"], "user_prompt_submit");
        assert_eq!(frames[1]["event"], "permission_request");
        assert_eq!(frames[2]["event"], "stop");
    }

    #[test]
    fn claude_hook_permission_and_notification_are_silent_and_bounded_when_daemon_down_or_slow() {
        let dir = tempfile::tempdir().unwrap();
        let missing_sock = dir.path().join("missing.sock");
        for (event_name, extra) in [
            (
                "PermissionRequest",
                serde_json::json!({"tool_name": "Bash", "tool_use_id": "toolu_02"}),
            ),
            (
                "Notification",
                serde_json::json!({"notification_type": "permission_prompt"}),
            ),
        ] {
            let mut payload = extra;
            payload["session_id"] = serde_json::json!("00000000-eeee-4111-8111-111111111111");
            payload["hook_event_name"] = serde_json::json!(event_name);
            let t0 = std::time::Instant::now();
            let out = run_claude_hook_with_socket(
                &payload.to_string(),
                ClaudeHookSocket::Explicit(&missing_sock),
            )
            .unwrap();
            assert!(
                out.is_empty(),
                "{event_name} must write nothing to stdout when daemon is down"
            );
            assert!(t0.elapsed() < std::time::Duration::from_millis(250));
        }

        let slow_sock = dir.path().join("slow.sock");
        let listener = std::os::unix::net::UnixListener::bind(&slow_sock).unwrap();
        let srv = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(1200));
        });
        let payload = serde_json::json!({
            "session_id": "00000000-eeee-4111-8111-111111111111",
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "tool_use_id": "toolu_03",
        });
        let t0 = std::time::Instant::now();
        let out = run_claude_hook_with_socket(
            &payload.to_string(),
            ClaudeHookSocket::Explicit(&slow_sock),
        )
        .unwrap();
        let elapsed = t0.elapsed();
        assert!(
            out.is_empty(),
            "PermissionRequest must write nothing to stdout when daemon is slow"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(900),
            "PermissionRequest activity hook must be bounded, took {elapsed:?}"
        );
        srv.join().unwrap();
    }

    #[tokio::test]
    async fn codex_mcp_caller_waits_for_candidate_rollout_persistence() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{symlink, OpenOptionsExt};

        let dir = tempfile::tempdir().unwrap();
        let home_raw = dir.path().join("codex");
        fs::create_dir_all(home_raw.join("sessions")).unwrap();
        fs::create_dir_all(home_raw.join("thread-writer-locks")).unwrap();
        let home = home_raw.canonicalize().unwrap();
        let proc_root = dir.path().join("proc");
        let pid = std::process::id();
        let owner_dir = proc_root.join(pid.to_string());
        fs::create_dir_all(owner_dir.join("fd")).unwrap();
        fs::create_dir_all(owner_dir.join("fdinfo")).unwrap();
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        fields[19] = "42";
        fs::write(
            owner_dir.join("stat"),
            format!("{pid} (fixture) {}\n", fields.join(" ")),
        )
        .unwrap();

        let root_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let lock_path = home
            .join("thread-writer-locks")
            .join(format!("{root_id}.lock"));
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        use std::os::unix::fs::MetadataExt;
        let meta = lock_file.metadata().unwrap();
        symlink(&lock_path, owner_dir.join("fd/4")).unwrap();
        fs::write(
            owner_dir.join("fdinfo/4"),
            format!(
                "lock: 1: FLOCK ADVISORY WRITE {pid} {:02x}:{:02x}:{} 0 EOF\n",
                crate::agy::dev_major(meta.dev()),
                crate::agy::dev_minor(meta.dev()),
                meta.ino()
            ),
        )
        .unwrap();

        let mut state = test_app_state();
        state.agy_config.proc_root = proc_root.clone();
        {
            let rt_arc = crate::codex::for_state(&state);
            let mut rt = rt_arc.lock().unwrap();
            let cfg = crate::codex::CodexConfig {
                proc_root: proc_root.clone(),
                codex_homes: vec![home.clone()],
                ..Default::default()
            };
            rt.config = cfg.clone();
            let initial = rt
                .store
                .register_fresh_root(
                    &cfg,
                    crate::codex::FreshRootRegistration {
                        owner_pid: pid,
                        owner_starttime: "42",
                        root_id,
                        cwd_hint: None,
                        label_override: None,
                        allow_candidate: true,
                    },
                )
                .unwrap();
            assert!(
                initial.is_none(),
                "expected candidate retention before rollout flush"
            );
        }

        let rollout_path = home
            .join("sessions")
            .join(format!("rollout-{root_id}.jsonl"));
        let writer = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            fs::write(
                &rollout_path,
                format!(
                    "{}\n",
                    serde_json::json!({
                        "type": "session_meta",
                        "payload": {
                            "id": root_id,
                            "session_id": root_id,
                            "parent_thread_id": serde_json::Value::Null
                        }
                    })
                ),
            )
            .unwrap();
        });

        let caller = resolve_codex_mcp_caller_and_drain(
            &state,
            pid,
            "42",
            Some(root_id),
            Some(root_id),
            None,
            false,
        )
        .await
        .expect("MCP caller resolution must wait for candidate rollout persistence");
        assert_eq!(caller.session_id, root_id);
        writer.await.unwrap();
        drop(lock_file);
    }
}
