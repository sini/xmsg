use super::{TerminalExec, HERDR_TERMINAL_ENV, TERMINAL_ENV};
use crate::{control::ErrorCode, supervisor::SupervisorError};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const RECORD: &str = "codex-backend.json";
const BACKEND_FAILURE: &str = "backend-failure.json";
/// Bound for a single WebSocket text frame from `codex app-server` (for example `mcpServerStatus/list`
/// when `codex_apps` and other MCP servers carry large tool schemas).
pub(crate) const MAX_WS_TEXT_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct BackendFailure {
    bytes: u64,
    limit: usize,
}

fn write_backend_failure(directory: &Path, error: &SupervisorError) {
    let SupervisorError::FrameTooLarge { bytes, limit } = *error else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec(&BackendFailure { bytes, limit }) else {
        return;
    };
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(BACKEND_FAILURE))
    {
        let _ = file.write_all(&bytes);
    }
}

pub(crate) fn read_backend_failure(directory: &Path) -> Option<SupervisorError> {
    let bytes =
        crate::runtime_config::private_bytes(&directory.join(BACKEND_FAILURE), 4096).ok()?;
    let failure: BackendFailure = serde_json::from_slice(&bytes).ok()?;
    Some(SupervisorError::FrameTooLarge {
        bytes: failure.bytes,
        limit: failure.limit,
    })
}

#[derive(Serialize, Deserialize)]
struct BackendIdentity {
    pid: u32,
    start: u64,
    boot: String,
    nonce: String,
}

impl BackendIdentity {
    fn current(pid: u32, nonce: String) -> Result<Self, SupervisorError> {
        Ok(Self {
            pid,
            start: crate::supervisor::process_start(pid).ok_or(SupervisorError::Unknown)?,
            boot: crate::supervisor::launch_boot_id().ok_or(SupervisorError::Unknown)?,
            nonce,
        })
    }

    fn is_live(&self, nonce: &str) -> bool {
        self.nonce == nonce
            && crate::supervisor::launch_boot_id().as_deref() == Some(&self.boot)
            && crate::supervisor::process_start(self.pid) == Some(self.start)
    }
}

pub(super) fn backend_pid(directory: &Path, nonce: &str) -> Option<u32> {
    let bytes = crate::runtime_config::private_bytes(&directory.join(RECORD), 4096).ok()?;
    let identity: BackendIdentity = serde_json::from_slice(&bytes).ok()?;
    identity.is_live(nonce).then_some(identity.pid)
}

struct OwnedChild(Child);

impl OwnedChild {
    fn stop(&mut self) -> Result<(), SupervisorError> {
        if self.0.try_wait()?.is_some() {
            return Ok(());
        }
        let pid = i32::try_from(self.0.id()).map_err(|_| SupervisorError::Unknown)?;
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        while self.0.try_wait()?.is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn codex_config_overrides(arguments: &[String]) -> Vec<&str> {
    let mut overrides = Vec::new();
    let mut i = 0;
    while i + 1 < arguments.len() {
        if arguments[i] == "-c" || arguments[i] == "--config" {
            overrides.push("-c");
            overrides.push(arguments[i + 1].as_str());
            i += 2;
        } else {
            i += 1;
        }
    }
    overrides
}

fn pinned_socket(directory: &Path) -> Result<PathBuf, SupervisorError> {
    let candidate = directory.join("codex.sock");
    let socket = crate::unix::private_parent(&candidate, xmsg::client::current_uid())?;
    crate::supervisor::validate_socket_path(&socket)?;
    match socket.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(socket),
        _ => Err(SupervisorError::Directory),
    }
}

pub(crate) const TELEMETRY_FILE: &str = "codex-telemetry.ndjson";
pub(crate) const INGEST_FILE: &str = "codex-telemetry.ndjson.ingest";
const MAX_COMPACT_TURN_FRAMES: usize = 8;
pub(crate) const COMPACT_SOCKET: &str = "codex-compact.sock";
pub(crate) const COMPACT_RECOVERY_REQ: &str = "compact-recovery.req";
pub(crate) const COMPACT_BASELINE_FILE: &str = "codex-compact-baseline.json";
const MAX_TELEMETRY_BYTES: u64 = 256 * 1024;
const MAX_SEEN_SAMPLE_KEYS: usize = 1024;

#[derive(Default)]
pub(crate) struct TelemetryRecorder {
    seen_keys: std::collections::HashSet<String>,
    ephemeral_threads: std::collections::HashSet<String>,
    current_turn_id: Option<String>,
    thread_recorded: Option<String>,
    thread_left: bool,
    commit_path_live: Option<bool>,
    /// The worker thread's current turn, held until it ends: a drain between two frames of one
    /// compaction would otherwise see neither half as complete.
    compact_turn: Vec<serde_json::Value>,
    /// Set when a turn holding a compaction ended: whether the journal was given a complete one.
    compact_ended: Option<bool>,
}

fn is_ephemeral_thread(thread: &serde_json::Value) -> bool {
    thread["ephemeral"].as_bool() == Some(true)
}

impl TelemetryRecorder {
    fn on_worker_thread(&self, params: &serde_json::Value) -> bool {
        if let Some(seen) = params["threadId"].as_str() {
            if self.ephemeral_threads.contains(seen) {
                return false;
            }
            return self
                .thread_recorded
                .as_deref()
                .is_none_or(|own| own == seen);
        }
        true
    }

    pub(crate) fn set_commit_path_live(
        &mut self,
        directory: &Path,
        live: bool,
        observed_at_ms: i64,
    ) {
        if self.commit_path_live == Some(live) {
            return;
        }
        self.commit_path_live = Some(live);
        let line = serde_json::json!({
            "kind": "commit_path",
            "live": live,
            "observed_at_ms": observed_at_ms,
        });
        append_telemetry_line(directory, &line);
    }

    pub(crate) fn observe_frame(
        &mut self,
        directory: &Path,
        frame: &serde_json::Value,
        observed_at_ms: i64,
    ) {
        let Some(method) = frame.get("method").and_then(serde_json::Value::as_str) else {
            return;
        };
        let params = &frame["params"];
        match method {
            "turn/started" => {
                if self.on_worker_thread(params) {
                    if let Some(turn_id) = params
                        .pointer("/turn/id")
                        .or_else(|| params.get("turnId"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.current_turn_id = Some(turn_id.to_owned());
                    }
                    self.compact_turn = vec![with_emitted_at(frame, observed_at_ms)];
                }
            }
            "thread/started" => {
                // Ignore child/subagent threads; only bind the worker's root thread.
                if params
                    .pointer("/thread/parentThreadId")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                {
                    return;
                }
                // Codex runs helpers such as title generation in ephemeral root threads.
                if is_ephemeral_thread(&params["thread"]) {
                    if let Some(id) = params
                        .pointer("/thread/id")
                        .or_else(|| params.get("threadId"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.ephemeral_threads.insert(id.to_owned());
                    }
                    return;
                }
                let Some(thread_id) = params
                    .pointer("/thread/id")
                    .or_else(|| params.get("threadId"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return;
                };
                if let Some(ref existing) = self.thread_recorded {
                    if existing != thread_id {
                        // Worker started a new root thread (/new or /clear); mark old binding unsupported.
                        self.thread_left = true;
                        self.set_commit_path_live(directory, false, observed_at_ms);
                    }
                    return;
                }
                self.thread_recorded = Some(thread_id.to_owned());
                let line = serde_json::json!({
                    "kind": "thread_started",
                    "thread_id": thread_id,
                    "observed_at_ms": observed_at_ms,
                });
                append_telemetry_line(directory, &line);
            }
            "thread/tokenUsage/updated" => {
                if !self.on_worker_thread(params) {
                    return;
                }
                let Some(thread_id) = params
                    .get("threadId")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return;
                };
                let turn_id = params
                    .get("turnId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if let Some(ref active_turn) = self.current_turn_id {
                    if !turn_id.is_empty() && turn_id != active_turn {
                        return;
                    }
                }
                let Some(total_tokens) = params
                    .pointer("/tokenUsage/last/totalTokens")
                    .and_then(serde_json::Value::as_u64)
                else {
                    return;
                };
                let sample_key = format!("{thread_id}:{turn_id}:{total_tokens}");
                if !self.seen_keys.insert(sample_key) {
                    return;
                }
                if self.seen_keys.len() > MAX_SEEN_SAMPLE_KEYS {
                    self.seen_keys.clear();
                }
                let sanitized = serde_json::json!({
                    "method": "thread/tokenUsage/updated",
                    "params": {
                        "threadId": thread_id,
                        "turnId": turn_id,
                        "tokenUsage": params["tokenUsage"],
                    }
                });
                let line = serde_json::json!({
                    "kind": "token_usage",
                    "thread_id": thread_id,
                    "observed_at_ms": observed_at_ms,
                    "frame": sanitized,
                });
                append_telemetry_line(directory, &line);
            }
            "item/started" | "item/completed" | "turn/completed" => {
                if method == "turn/completed" {
                    self.current_turn_id = None;
                }
                if !self.on_worker_thread(params) {
                    return;
                }
                if method != "turn/completed" {
                    if params
                        .pointer("/item/type")
                        .and_then(serde_json::Value::as_str)
                        == Some("contextCompaction")
                        && self.compact_turn.len() < MAX_COMPACT_TURN_FRAMES
                    {
                        self.compact_turn
                            .push(with_emitted_at(frame, observed_at_ms));
                    }
                    return;
                }
                let mut frames = std::mem::take(&mut self.compact_turn);
                let holds_compaction = frames.iter().any(|f| f["method"] != "turn/started");
                if !holds_compaction
                    || params
                        .pointer("/turn/status")
                        .and_then(serde_json::Value::as_str)
                        != Some("completed")
                {
                    return;
                }
                frames.push(with_emitted_at(frame, observed_at_ms));
                let complete = crate::journal::compaction::history::completed_codex_compaction(
                    &frames,
                    params["threadId"].as_str().unwrap_or_default(),
                    params["turn"]["id"].as_str().unwrap_or_default(),
                )
                .is_some();
                let written = try_append_telemetry_line(
                    directory,
                    &serde_json::json!({
                        "kind": "compact_turn",
                        "observed_at_ms": observed_at_ms,
                        "frames": frames,
                    }),
                )
                .is_ok();
                self.compact_ended = Some(complete && written);
            }
            _ => {}
        }
    }
}

fn with_emitted_at(frame: &serde_json::Value, observed_at_ms: i64) -> serde_json::Value {
    let mut frame = frame.clone();
    if frame.get("emittedAtMs").is_none() {
        frame["emittedAtMs"] = serde_json::json!(observed_at_ms);
    }
    frame
}

/// `Ok(false)` when `wait` is false and another process holds the lock.
fn lock_telemetry(file: &std::fs::File, wait: bool) -> std::io::Result<bool> {
    let operation = libc::LOCK_EX | if wait { 0 } else { libc::LOCK_NB };
    loop {
        // SAFETY: `file` is an open descriptor for the whole call.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::Interrupted => {}
            std::io::ErrorKind::WouldBlock => return Ok(false),
            _ => return Err(error),
        }
    }
}

/// Rotates the recorder's file and returns every line written to it. `None`: nothing to read, or
/// a line is being written now. The caller removes `INGEST_FILE` once it has stored the lines.
pub(crate) fn rotated_telemetry(directory: &Path) -> std::io::Result<Option<String>> {
    let path = directory.join(TELEMETRY_FILE);
    let ingest = directory.join(INGEST_FILE);
    let filled = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.len() > 0)
    };
    if !filled(&ingest) && filled(&path) {
        std::fs::rename(&path, &ingest)?;
    }
    let mut file = match std::fs::File::open(&ingest) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    // A writer that opened the file before the rename finishes its line first.
    if !lock_telemetry(&file, false)? {
        return Ok(None);
    }
    let mut lines = String::new();
    file.read_to_string(&mut lines)?;
    Ok(Some(lines))
}

fn append_telemetry_line(directory: &Path, line: &serde_json::Value) {
    let _ = try_append_telemetry_line(directory, line);
}

fn try_append_telemetry_line(
    directory: &Path,
    line: &serde_json::Value,
) -> Result<(), SupervisorError> {
    let path = directory.join(TELEMETRY_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || meta.len() >= MAX_TELEMETRY_BYTES {
            return Err(SupervisorError::BackendUnavailable);
        }
    }
    let mut encoded = serde_json::to_vec(line).map_err(|_| SupervisorError::BackendUnavailable)?;
    encoded.push(b'\n');
    let mut file = loop {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| SupervisorError::BackendUnavailable)?;
        lock_telemetry(&file, true)?;
        // Rotated between the open and the lock: its reader may have finished with it.
        let opened = file.metadata()?;
        if std::fs::symlink_metadata(&path)
            .is_ok_and(|now| (now.dev(), now.ino()) == (opened.dev(), opened.ino()))
        {
            break file;
        }
    };
    file.write_all(&encoded)
        .and_then(|()| file.flush())
        .map_err(|_| SupervisorError::BackendUnavailable)?;
    Ok(())
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn now_monotonic_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointer to initialized `timespec` for `CLOCK_MONOTONIC`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    let sec = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nsec = u64::try_from(ts.tv_nsec).unwrap_or(0);
    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
}

pub(super) fn run(
    handoff: TerminalExec,
    directory: &Path,
    timeout_ms: u64,
) -> Result<i32, SupervisorError> {
    let nonce = handoff
        .environment
        .iter()
        .find_map(|(name, value)| (name == "XMSG_EXECUTOR_LAUNCH").then_some(value))
        .filter(|nonce| xmsg::client::valid_executor_launch_nonce(nonce))
        .ok_or(SupervisorError::Protocol)?;
    let socket = pinned_socket(directory)?;
    let listen = format!(
        "unix://{}",
        socket.to_str().ok_or(SupervisorError::Directory)?
    );

    let mut backend = Command::new(&handoff.program.path);
    backend
        .env_clear()
        .envs(handoff.environment.iter().cloned())
        .env(xmsg::client::MANAGED_CONTROL_SOCKET_ENV, &socket)
        .args(["app-server", "--listen", &listen])
        .args(codex_config_overrides(&handoff.arguments))
        .current_dir(&handoff.workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let mut backend = OwnedChild(backend.spawn()?);
    let identity = BackendIdentity::current(backend.0.id(), nonce.clone())?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let connected_stream = loop {
        if let Ok(stream) = UnixStream::connect(&socket) {
            let peer = crate::unix::peer(&stream)?;
            if peer.uid != xmsg::client::current_uid()
                || peer.pid != Some(identity.pid)
                || !identity.is_live(nonce)
            {
                return Err(ErrorCode::PeerUid.into());
            }
            break stream;
        }
        if backend.0.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(SupervisorError::BackendUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut recorder = TelemetryRecorder::default();
    let mut ws = match connect_ws_client(connected_stream, deadline) {
        Ok(mut client) => {
            if codex_home_has_xmsg_mcp(&handoff.environment) {
                if let Err(err) = wait_for_xmsg_mcp_ready(
                    &mut client,
                    &mut backend.0,
                    deadline,
                    directory,
                    &mut recorder,
                ) {
                    write_backend_failure(directory, &err);
                    return Err(err);
                }
            }
            Some(client)
        }
        Err(err) => {
            if codex_home_has_xmsg_mcp(&handoff.environment) {
                write_backend_failure(directory, &err);
                return Err(err);
            }
            None
        }
    };
    let mut record = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(RECORD))?;
    record.write_all(&serde_json::to_vec(&identity).map_err(std::io::Error::other)?)?;

    let mut tui = Command::new(&handoff.program.path);
    tui.env_clear().envs(handoff.environment);
    for name in TERMINAL_ENV {
        if let Some(value) = std::env::var_os(name) {
            tui.env(name, value);
        }
    }
    if handoff.exit_status_path.is_some() {
        for name in HERDR_TERMINAL_ENV {
            if let Some(value) = std::env::var_os(name) {
                tui.env(name, value);
            }
        }
    }
    tui.args(["--remote", &listen])
        .args(handoff.arguments.iter().filter(|arg| *arg != "--no-daemon"))
        .current_dir(handoff.workspace);
    let mut tui = OwnedChild(tui.spawn()?);
    let mut reconnect_backoff =
        xmsg::backoff::Backoff::new(Duration::from_millis(100), Duration::from_secs(5));
    let mut next_reconnect_at = Instant::now();
    let mut attach_backoff =
        xmsg::backoff::Backoff::new(Duration::from_millis(100), Duration::from_secs(5));
    let mut next_attach_at = Instant::now();
    const MAX_RECOVERY_TRIES: u32 = 6;
    const RECOVERY_IDLE_WAIT: Duration = Duration::from_secs(60);
    let mut recovery_backoff =
        xmsg::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
    let mut next_recovery_at = Instant::now();
    let mut recovery_exhausted = false;
    let mut recovery_due = false;
    let mut recovery_attempts = 0u32;
    let mut compact_pending = false;
    let mut compact_started_at: Option<Instant> = None;
    let mut compact_listener: Option<std::os::unix::net::UnixListener> = None;
    let mut next_rpc_id = 10_000u64;
    let mut attached_thread: Option<String> = None;
    if let Some(client) = ws.as_mut() {
        compact_listener = bind_compact_listener(directory);
        step_attach(
            client,
            &mut next_rpc_id,
            directory,
            &mut recorder,
            &mut attached_thread,
            &mut attach_backoff,
            &mut next_attach_at,
            compact_listener.is_some(),
        );
    } else {
        recorder.set_commit_path_live(directory, false, now_unix_ms());
    }
    loop {
        if let Some(status) = tui.0.try_wait()? {
            drop(compact_listener);
            let _ = std::fs::remove_file(directory.join(COMPACT_SOCKET));
            recorder.set_commit_path_live(directory, false, now_unix_ms());
            backend.stop()?;
            return Ok(status.code().unwrap_or(1));
        }
        if backend.0.try_wait()?.is_some() {
            drop(compact_listener);
            let _ = std::fs::remove_file(directory.join(COMPACT_SOCKET));
            recorder.set_commit_path_live(directory, false, now_unix_ms());
            return Err(SupervisorError::BackendUnavailable);
        }
        if let (Some(client), Some(listener)) = (ws.as_mut(), compact_listener.as_ref()) {
            if let Ok((mut stream, _)) = listener.accept() {
                let authorized = crate::unix::peer(&stream).is_ok_and(|peer| {
                    authorize_compact_peer(
                        peer.uid,
                        peer.pid,
                        handoff.managed_codex_supervisor_pid,
                        handoff.managed_codex_supervisor_start,
                    )
                });
                if authorized {
                    match read_compact_socket_request(&mut stream) {
                        Some(CompactSocketRequest::Compact {
                            thread_id,
                            deadline_mono_ms,
                        }) => {
                            let remaining = deadline_mono_ms
                                .map(|dl| {
                                    Duration::from_millis(dl.saturating_sub(now_monotonic_ms()))
                                })
                                .unwrap_or_else(|| Duration::from_millis(2500));
                            if remaining.is_zero() {
                                let _ = writeln!(
                                    stream,
                                    "{}",
                                    serde_json::json!({"ack": false, "reason": "not_written"})
                                );
                                continue;
                            }
                            let compact_deadline = Instant::now() + remaining;
                            let attach_ok = if recorder.thread_left {
                                false
                            } else if attached_thread.as_deref() == Some(thread_id.as_str()) {
                                true
                            } else if Instant::now() < compact_deadline
                                && try_attach_thread(
                                    client,
                                    &mut next_rpc_id,
                                    &thread_id,
                                    directory,
                                    &mut recorder,
                                    compact_deadline,
                                )
                                .is_ok()
                            {
                                attached_thread = Some(thread_id.clone());
                                attach_backoff.reset();
                                recorder.set_commit_path_live(directory, true, now_unix_ms());
                                true
                            } else {
                                attached_thread = None;
                                recorder.set_commit_path_live(directory, false, now_unix_ms());
                                false
                            };
                            let baseline_ok = attach_ok
                                && Instant::now() < compact_deadline
                                && fetch_and_record_compaction_baseline_over_socket(
                                    &socket,
                                    &mut next_rpc_id,
                                    &thread_id,
                                    directory,
                                    compact_deadline,
                                )
                                .is_ok();
                            let ok = baseline_ok && Instant::now() < compact_deadline && {
                                let rpc_id = next_rpc_id;
                                next_rpc_id += 1;
                                client
                                    .send_compact_start(
                                        rpc_id,
                                        &thread_id,
                                        directory,
                                        &mut recorder,
                                        compact_deadline,
                                    )
                                    .is_ok()
                            };
                            if ok {
                                // Read during the request, so it belongs to an earlier turn.
                                recorder.compact_ended = None;
                                compact_pending = true;
                                compact_started_at = Some(Instant::now());
                                recovery_due = false;
                                recovery_attempts = 0;
                                recovery_exhausted = false;
                                recovery_backoff.reset();
                            }
                            let reply = if !baseline_ok {
                                serde_json::json!({"ack": false, "reason": "not_written"})
                            } else {
                                serde_json::json!({"ack": ok})
                            };
                            let _ = writeln!(stream, "{reply}");
                            if baseline_ok && !ok {
                                ws = None;
                                attached_thread = None;
                                drop(compact_listener);
                                compact_listener = None;
                                let _ = std::fs::remove_file(directory.join(COMPACT_SOCKET));
                                recorder.set_commit_path_live(directory, false, now_unix_ms());
                                next_reconnect_at = Instant::now() + reconnect_backoff.delay();
                                continue;
                            }
                        }
                        None => {
                            let _ = writeln!(stream, "{}", serde_json::json!({"ack": false}));
                        }
                    }
                }
            }
        }
        if let Some(client) = ws.as_mut() {
            if recorder.thread_left && attached_thread.is_some() {
                attached_thread = None;
                recorder.set_commit_path_live(directory, false, now_unix_ms());
            }
            if !recorder.thread_left
                && attached_thread.is_none()
                && Instant::now() >= next_attach_at
            {
                step_attach(
                    client,
                    &mut next_rpc_id,
                    directory,
                    &mut recorder,
                    &mut attached_thread,
                    &mut attach_backoff,
                    &mut next_attach_at,
                    compact_listener.is_some(),
                );
            }
            let startup_req = directory.join(COMPACT_RECOVERY_REQ).exists();
            let elapsed_60s = compact_pending
                && compact_started_at.is_some_and(|t| t.elapsed() >= RECOVERY_IDLE_WAIT);
            if !recovery_exhausted
                && !recorder.thread_left
                && (recovery_due || startup_req || elapsed_60s)
                && Instant::now() >= next_recovery_at
            {
                let _ = std::fs::remove_file(directory.join(COMPACT_RECOVERY_REQ));
                if let Some(tid) = attached_thread
                    .clone()
                    .or_else(|| recorder.thread_recorded.clone())
                {
                    let outcome = recover_compaction_over_socket(
                        &socket,
                        &mut next_rpc_id,
                        &tid,
                        directory,
                        Instant::now() + Duration::from_secs(5),
                    );
                    let still_open = matches!(outcome, Ok(RecoveryOutcome::StillOpen) | Err(_));
                    if still_open {
                        recovery_attempts += 1;
                    }
                    let matched = matches!(outcome, Ok(RecoveryOutcome::Matched { .. }));
                    let line = match outcome {
                        Ok(RecoveryOutcome::Matched { turn_id, item_id }) => {
                            Some(serde_json::json!({
                                "kind": "compact_recovery_match",
                                "thread_id": tid,
                                "turn_id": turn_id,
                                "item_id": item_id,
                                "observed_at_ms": now_unix_ms(),
                            }))
                        }
                        _ if still_open && recovery_attempts < MAX_RECOVERY_TRIES => None,
                        _ => Some(serde_json::json!({
                            "kind": "compact_recovery_exhausted",
                            "thread_id": tid,
                            "observed_at_ms": now_unix_ms(),
                        })),
                    };
                    // An answer that could not be written is not an answer yet: read again.
                    if line.is_some_and(|line| try_append_telemetry_line(directory, &line).is_ok())
                    {
                        recovery_due = false;
                        recovery_exhausted = !matched;
                        if !still_open {
                            compact_pending = false;
                            compact_started_at = None;
                        }
                    } else {
                        recovery_due = true;
                        next_recovery_at = Instant::now() + recovery_backoff.delay();
                    }
                }
            }
            match recorder.compact_ended.take() {
                Some(true) => {
                    compact_pending = false;
                    compact_started_at = None;
                    recovery_due = false;
                }
                // The journal has no complete compaction, so read the finished turn back.
                Some(false) if compact_pending => {
                    recovery_attempts = 0;
                    recovery_exhausted = false;
                    recovery_backoff.reset();
                    recovery_due = true;
                    next_recovery_at = Instant::now();
                }
                _ => {}
            }
            match client.try_read_text(Duration::from_millis(50)) {
                Ok(Some(frame)) => {
                    reconnect_backoff.reset();
                    recorder.observe_frame(directory, &frame, now_unix_ms());
                    if recorder.thread_left {
                        attached_thread = None;
                    } else if let Some(tid) = recorder.thread_recorded.clone() {
                        if attached_thread.as_deref() != Some(tid.as_str())
                            && Instant::now() >= next_attach_at
                        {
                            step_attach(
                                client,
                                &mut next_rpc_id,
                                directory,
                                &mut recorder,
                                &mut attached_thread,
                                &mut attach_backoff,
                                &mut next_attach_at,
                                compact_listener.is_some(),
                            );
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    ws = None;
                    attached_thread = None;
                    drop(compact_listener);
                    compact_listener = None;
                    let _ = std::fs::remove_file(directory.join(COMPACT_SOCKET));
                    recorder.set_commit_path_live(directory, false, now_unix_ms());
                    next_reconnect_at = Instant::now() + reconnect_backoff.delay();
                }
            }
        } else {
            if Instant::now() >= next_reconnect_at {
                let reconnect_deadline = Instant::now() + Duration::from_millis(250);
                if let Ok(stream) = UnixStream::connect(&socket) {
                    if let Ok(mut client) = connect_ws_client(stream, reconnect_deadline) {
                        reconnect_backoff.reset();
                        attach_backoff.reset();
                        next_attach_at = Instant::now();
                        compact_listener = bind_compact_listener(directory);
                        if !recorder.thread_left {
                            step_attach(
                                &mut client,
                                &mut next_rpc_id,
                                directory,
                                &mut recorder,
                                &mut attached_thread,
                                &mut attach_backoff,
                                &mut next_attach_at,
                                compact_listener.is_some(),
                            );
                        }
                        if compact_pending && !recovery_exhausted {
                            recovery_due = true;
                            next_recovery_at = Instant::now();
                        }
                        ws = Some(client);
                    } else {
                        next_reconnect_at = Instant::now() + reconnect_backoff.delay();
                    }
                } else {
                    next_reconnect_at = Instant::now() + reconnect_backoff.delay();
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_attach(
    client: &mut WsUnixClient,
    next_rpc_id: &mut u64,
    directory: &Path,
    recorder: &mut TelemetryRecorder,
    attached_thread: &mut Option<String>,
    attach_backoff: &mut xmsg::backoff::Backoff,
    next_attach_at: &mut Instant,
    compact_listener_up: bool,
) {
    let candidate = recorder.thread_recorded.clone().or_else(|| {
        discover_single_root_thread(
            client,
            next_rpc_id,
            directory,
            recorder,
            Instant::now() + Duration::from_secs(2),
        );
        recorder.thread_recorded.clone()
    });
    if let Some(tid) = candidate {
        if try_attach_thread(
            client,
            next_rpc_id,
            &tid,
            directory,
            recorder,
            Instant::now() + Duration::from_secs(5),
        )
        .is_ok()
        {
            *attached_thread = Some(tid);
            attach_backoff.reset();
            recorder.set_commit_path_live(directory, compact_listener_up, now_unix_ms());
        } else {
            *attached_thread = None;
            *next_attach_at = Instant::now() + attach_backoff.delay();
            recorder.set_commit_path_live(directory, false, now_unix_ms());
        }
    } else {
        *next_attach_at = Instant::now() + attach_backoff.delay();
        recorder.set_commit_path_live(directory, false, now_unix_ms());
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RecoveryOutcome {
    Matched { turn_id: String, item_id: String },
    StillOpen,
    Unknown,
}

fn is_unmaterialized_thread_error(err: &serde_json::Value) -> bool {
    err.get("code").and_then(serde_json::Value::as_i64) == Some(-32600)
        && err
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m.contains("not materialized yet"))
}

fn load_baseline_file(directory: &Path, thread_id: &str) -> Option<Option<String>> {
    let raw = std::fs::read_to_string(directory.join(COMPACT_BASELINE_FILE)).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    if val.get("thread_id").and_then(serde_json::Value::as_str) != Some(thread_id) {
        return None;
    }
    match val
        .get("baseline_turn_id")
        .and_then(serde_json::Value::as_str)
    {
        Some("none") => Some(None),
        Some(tid) if !tid.is_empty() => Some(Some(tid.to_owned())),
        _ => None,
    }
}

fn recover_compaction_over_socket(
    socket: &Path,
    next_rpc_id: &mut u64,
    thread_id: &str,
    directory: &Path,
    deadline: Instant,
) -> Result<RecoveryOutcome, SupervisorError> {
    let stream = UnixStream::connect(socket).map_err(|_| SupervisorError::BackendUnavailable)?;
    let mut client = connect_ws_client(stream, deadline)?;
    recover_compaction_with_client(&mut client, next_rpc_id, thread_id, directory, deadline)
}

fn recover_compaction_with_client(
    client: &mut WsUnixClient,
    next_rpc_id: &mut u64,
    thread_id: &str,
    directory: &Path,
    deadline: Instant,
) -> Result<RecoveryOutcome, SupervisorError> {
    let Some(baseline_turn_id) = load_baseline_file(directory, thread_id) else {
        return Ok(RecoveryOutcome::Unknown);
    };
    const PAGE_LIMIT: usize = 5;
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut baseline_found = false;
    let mut cursor: Option<String> = None;
    for _page in 0..PAGE_LIMIT {
        let id = *next_rpc_id;
        *next_rpc_id += 1;
        let mut params = serde_json::json!({
            "threadId": thread_id,
            "limit": 20,
            "sortDirection": "desc",
            "itemsView": "full",
        });
        if let Some(ref c) = cursor {
            params["cursor"] = serde_json::json!(c);
        }
        let res = client.request_with(id, "thread/turns/list", params, deadline, |_| {})?;
        if let Some(err) = res.get("error") {
            if is_unmaterialized_thread_error(err) {
                return Ok(if baseline_turn_id.is_none() {
                    RecoveryOutcome::StillOpen
                } else {
                    RecoveryOutcome::Unknown
                });
            }
            return Err(SupervisorError::BackendUnavailable);
        }
        let data = res
            .pointer("/result/data")
            .and_then(serde_json::Value::as_array)
            .ok_or(SupervisorError::BackendUnavailable)?;
        for turn in data {
            let Some(turn_id) = turn.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if baseline_turn_id.as_deref() == Some(turn_id) {
                baseline_found = true;
                break;
            }
            if turn.get("status").and_then(serde_json::Value::as_str) != Some("completed") {
                continue;
            }
            // A manual compaction is alone in its turn. One beside other items is Codex's own.
            let Some([item]) = turn
                .get("items")
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
            else {
                continue;
            };
            if item.get("type").and_then(serde_json::Value::as_str)
                == Some(crate::journal::compaction::history::CODEX_COMPACT_ITEM_TYPE)
            {
                if let Some(item_id) = item
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    candidates.push((turn_id.to_owned(), item_id.to_owned()));
                }
            }
        }
        if baseline_found {
            break;
        }
        cursor = res
            .pointer("/result/nextCursor")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if cursor.is_none() {
            if baseline_turn_id.is_none() {
                baseline_found = true;
            }
            break;
        }
    }
    if !baseline_found || candidates.len() > 1 {
        return Ok(RecoveryOutcome::Unknown);
    }
    Ok(match candidates.into_iter().next() {
        Some((turn_id, item_id)) => RecoveryOutcome::Matched { turn_id, item_id },
        None => RecoveryOutcome::StillOpen,
    })
}

fn fetch_and_record_compaction_baseline_over_socket(
    socket: &Path,
    next_rpc_id: &mut u64,
    thread_id: &str,
    directory: &Path,
    deadline: Instant,
) -> Result<(), SupervisorError> {
    let stream = UnixStream::connect(socket).map_err(|_| SupervisorError::BackendUnavailable)?;
    let mut client = connect_ws_client(stream, deadline)?;
    fetch_and_record_compaction_baseline(&mut client, next_rpc_id, thread_id, directory, deadline)
}

fn fetch_and_record_compaction_baseline(
    client: &mut WsUnixClient,
    next_rpc_id: &mut u64,
    thread_id: &str,
    directory: &Path,
    deadline: Instant,
) -> Result<(), SupervisorError> {
    let id = *next_rpc_id;
    *next_rpc_id += 1;
    let params = serde_json::json!({
        "threadId": thread_id,
        "limit": 1,
        "sortDirection": "desc",
        "itemsView": "notLoaded",
    });
    let res = client.request_with(id, "thread/turns/list", params, deadline, |_| {})?;
    let baseline_turn_id: Option<String> = if let Some(err) = res.get("error") {
        if is_unmaterialized_thread_error(err) {
            None
        } else {
            return Err(SupervisorError::BackendUnavailable);
        }
    } else {
        let data = res
            .pointer("/result/data")
            .and_then(serde_json::Value::as_array)
            .ok_or(SupervisorError::BackendUnavailable)?;
        match data.first() {
            None => None,
            Some(turn) => {
                let tid = turn
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(SupervisorError::BackendUnavailable)?;
                Some(tid.to_owned())
            }
        }
    };
    let baseline_label = baseline_turn_id.as_deref().unwrap_or("none");
    let baseline = serde_json::json!({
        "thread_id": thread_id,
        "baseline_turn_id": baseline_label,
    });
    let tmp = directory.join(format!("{COMPACT_BASELINE_FILE}.tmp"));
    let encoded = serde_json::to_vec(&baseline).map_err(|_| SupervisorError::BackendUnavailable)?;
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| SupervisorError::BackendUnavailable)?;
    tmp_file
        .write_all(&encoded)
        .and_then(|()| tmp_file.sync_all())
        .map_err(|_| SupervisorError::BackendUnavailable)?;
    std::fs::rename(&tmp, directory.join(COMPACT_BASELINE_FILE))
        .map_err(|_| SupervisorError::BackendUnavailable)?;
    try_append_telemetry_line(
        directory,
        &serde_json::json!({
            "kind": "compact_baseline",
            "thread_id": thread_id,
            "baseline_turn_id": baseline_label,
            "observed_at_ms": now_unix_ms(),
        }),
    )?;
    Ok(())
}

enum CompactSocketRequest {
    Compact {
        thread_id: String,
        deadline_mono_ms: Option<u64>,
    },
}

fn read_compact_socket_request(stream: &mut UnixStream) -> Option<CompactSocketRequest> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let mut line = String::new();
    {
        use std::io::BufRead;
        std::io::BufReader::new(&*stream).read_line(&mut line).ok()
    }
    .filter(|&n| n > 0)?;
    let v = serde_json::from_str::<serde_json::Value>(&line).ok()?;
    let thread_id = v["thread_id"]
        .as_str()
        .map(str::to_owned)
        .filter(|s| !s.is_empty())?;
    let deadline_mono_ms = v["deadline_mono_ms"].as_u64();
    Some(CompactSocketRequest::Compact {
        thread_id,
        deadline_mono_ms,
    })
}

fn try_attach_thread(
    client: &mut WsUnixClient,
    next_rpc_id: &mut u64,
    thread_id: &str,
    directory: &Path,
    recorder: &mut TelemetryRecorder,
    deadline: Instant,
) -> Result<(), SupervisorError> {
    let id = *next_rpc_id;
    *next_rpc_id += 1;
    let res = client.request_with(
        id,
        "thread/resume",
        serde_json::json!({"threadId": thread_id, "excludeTurns": true}),
        deadline,
        |note| recorder.observe_frame(directory, note, now_unix_ms()),
    )?;
    if res.get("error").is_some() || res.get("result").is_none() {
        return Err(SupervisorError::BackendUnavailable);
    }
    Ok(())
}

fn discover_single_root_thread(
    client: &mut WsUnixClient,
    next_rpc_id: &mut u64,
    directory: &Path,
    recorder: &mut TelemetryRecorder,
    deadline: Instant,
) -> Option<String> {
    let id = *next_rpc_id;
    *next_rpc_id += 1;
    let res = client
        .request_with(id, "thread/list", serde_json::json!({}), deadline, |note| {
            recorder.observe_frame(directory, note, now_unix_ms())
        })
        .ok()?;
    let list = res
        .pointer("/result/data")
        .or_else(|| res.pointer("/result/threads"))
        .and_then(serde_json::Value::as_array)?;
    let roots: Vec<&str> = list
        .iter()
        .filter(|t| {
            t.get("parentThreadId")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty)
        })
        .filter(|t| !is_ephemeral_thread(t))
        .filter_map(|t| t.get("id").and_then(serde_json::Value::as_str))
        .filter(|s| !s.is_empty())
        .collect();
    if roots.len() == 1 {
        let tid = roots[0].to_owned();
        if recorder.thread_recorded.is_none() {
            recorder.thread_recorded = Some(tid.clone());
            append_telemetry_line(
                directory,
                &serde_json::json!({
                    "kind": "thread_started",
                    "thread_id": tid,
                    "observed_at_ms": now_unix_ms(),
                }),
            );
        }
        Some(tid)
    } else {
        None
    }
}

fn authorize_compact_peer(
    peer_uid: u32,
    peer_pid: Option<u32>,
    expected_pid: Option<u32>,
    expected_start: Option<u64>,
) -> bool {
    if peer_uid != xmsg::client::current_uid() {
        return false;
    }
    let Some(sup_pid) = expected_pid else {
        return true;
    };
    if peer_pid != Some(sup_pid) {
        return false;
    }
    expected_start
        .is_none_or(|sup_start| crate::supervisor::process_start(sup_pid) == Some(sup_start))
}

fn bind_compact_listener(directory: &Path) -> Option<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join(COMPACT_SOCKET);
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).ok()?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let _ = listener.set_nonblocking(true);
    Some(listener)
}

fn connect_ws_client(
    stream: UnixStream,
    deadline: Instant,
) -> Result<WsUnixClient, SupervisorError> {
    let mut ws = WsUnixClient::handshake(stream, deadline)?;
    let init = ws.request(
        1,
        "initialize",
        serde_json::json!({"clientInfo": {"name": "xmsg-executor", "version": "0.1.0"}}),
        deadline,
    )?;
    if init.get("result").is_none() {
        return Err(SupervisorError::BackendUnavailable);
    }
    ws.notify("initialized", serde_json::json!({}))?;
    Ok(ws)
}

fn codex_home_has_xmsg_mcp(environment: &[(String, String)]) -> bool {
    let home = environment
        .iter()
        .find_map(|(k, v)| (k == "CODEX_HOME").then(|| PathBuf::from(v)))
        .or_else(|| {
            environment
                .iter()
                .find_map(|(k, v)| (k == "HOME").then(|| PathBuf::from(v).join(".codex")))
        });
    let Some(config_path) = home.map(|h| h.join("config.toml")) else {
        return false;
    };
    let Ok(contents) = std::fs::read_to_string(config_path) else {
        return false;
    };
    contents.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        line == "[mcp_servers.xmsg]" || line.starts_with("mcp_servers.xmsg.")
    })
}

fn wait_for_xmsg_mcp_ready(
    ws: &mut WsUnixClient,
    backend: &mut Child,
    deadline: Instant,
    directory: &Path,
    recorder: &mut TelemetryRecorder,
) -> Result<(), SupervisorError> {
    let mut next_id = 2u64;
    loop {
        if backend.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(SupervisorError::BackendUnavailable);
        }
        let res = ws.request_with(
            next_id,
            "mcpServerStatus/list",
            serde_json::json!({"serverName":"xmsg","detail":"toolsAndAuthOnly"}),
            deadline,
            |note| recorder.observe_frame(directory, note, now_unix_ms()),
        )?;
        next_id += 1;
        if let Some(servers) = res.pointer("/result/data").and_then(|v| v.as_array()) {
            let ready = servers.iter().any(|srv| {
                srv.get("name").and_then(|n| n.as_str()) == Some("xmsg")
                    && match srv.get("tools") {
                        Some(serde_json::Value::Object(map)) => !map.is_empty(),
                        Some(serde_json::Value::Array(arr)) => !arr.is_empty(),
                        _ => false,
                    }
            });
            if ready {
                return Ok(());
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SupervisorError::BackendUnavailable);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

struct WsUnixClient {
    stream: UnixStream,
    buf: Vec<u8>,
}

impl WsUnixClient {
    fn handshake(stream: UnixStream, deadline: Instant) -> Result<Self, SupervisorError> {
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut client = Self {
            stream,
            buf: Vec::new(),
        };
        let req = "GET / HTTP/1.1\r\n\
            Host: localhost\r\n\
            Upgrade: websocket\r\n\
            Connection: Upgrade\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\n\r\n";
        client
            .stream
            .write_all(req.as_bytes())
            .map_err(|_| SupervisorError::BackendUnavailable)?;
        client
            .stream
            .flush()
            .map_err(|_| SupervisorError::BackendUnavailable)?;
        let mut header_end = None;
        let mut tmp = [0u8; 1024];
        while header_end.is_none() {
            if Instant::now() >= deadline {
                return Err(SupervisorError::BackendUnavailable);
            }
            let n = client
                .stream
                .read(&mut tmp)
                .map_err(|_| SupervisorError::BackendUnavailable)?;
            if n == 0 {
                return Err(SupervisorError::BackendUnavailable);
            }
            client.buf.extend_from_slice(&tmp[..n]);
            if client.buf.len() > 16384 {
                return Err(SupervisorError::BackendUnavailable);
            }
            header_end = client
                .buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4);
        }
        let end = header_end.unwrap();
        let status_line = client.buf[..end]
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or(&[]);
        if !status_line.windows(3).any(|w| w == b"101") {
            return Err(SupervisorError::BackendUnavailable);
        }
        client.buf.drain(..end);
        Ok(client)
    }

    fn write_text(&mut self, payload: &[u8]) -> Result<(), SupervisorError> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|_| SupervisorError::BackendUnavailable)?;
        self.stream
            .flush()
            .map_err(|_| SupervisorError::BackendUnavailable)?;
        Ok(())
    }

    fn read_exact_bytes(
        &mut self,
        need: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, SupervisorError> {
        let mut tmp = [0u8; 4096];
        while self.buf.len() < need {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SupervisorError::BackendUnavailable);
            }
            let _ = self
                .stream
                .set_read_timeout(Some(remaining.min(Duration::from_millis(50))));
            match self.stream.read(&mut tmp) {
                Ok(0) => return Err(SupervisorError::BackendUnavailable),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(SupervisorError::BackendUnavailable),
            }
        }
        Ok(self.buf.drain(..need).collect())
    }

    fn read_text(&mut self, deadline: Instant) -> Result<serde_json::Value, SupervisorError> {
        let mut frag_buf: Option<Vec<u8>> = None;
        loop {
            let hdr = self.read_exact_bytes(2, deadline)?;
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7f) as u64;
            if len == 126 {
                let ext = self.read_exact_bytes(2, deadline)?;
                len = u16::from_be_bytes([ext[0], ext[1]]) as u64;
            } else if len == 127 {
                let ext = self.read_exact_bytes(8, deadline)?;
                len = u64::from_be_bytes(ext.try_into().unwrap());
            }
            let current_len = frag_buf.as_ref().map_or(0, Vec::len) as u64;
            if len > MAX_WS_TEXT_FRAME_BYTES as u64
                || current_len.saturating_add(len) > MAX_WS_TEXT_FRAME_BYTES as u64
            {
                let total = current_len.saturating_add(len);
                eprintln!(
                    "executor: managed Codex WebSocket frame exceeded limit (frame_too_large): {total} bytes (limit {MAX_WS_TEXT_FRAME_BYTES} bytes)"
                );
                return Err(SupervisorError::FrameTooLarge {
                    bytes: total,
                    limit: MAX_WS_TEXT_FRAME_BYTES,
                });
            }
            let mask = if masked {
                Some(self.read_exact_bytes(4, deadline)?)
            } else {
                None
            };
            let mut payload = self.read_exact_bytes(len as usize, deadline)?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            match opcode {
                0x1 => {
                    if frag_buf.is_some() {
                        return Err(SupervisorError::BackendUnavailable);
                    }
                    if fin {
                        return serde_json::from_slice(&payload)
                            .map_err(|_| SupervisorError::BackendUnavailable);
                    }
                    frag_buf = Some(payload);
                }
                0x0 => {
                    let Some(ref mut acc) = frag_buf else {
                        return Err(SupervisorError::BackendUnavailable);
                    };
                    acc.extend_from_slice(&payload);
                    if fin {
                        return serde_json::from_slice(acc)
                            .map_err(|_| SupervisorError::BackendUnavailable);
                    }
                }
                0x8 => return Err(SupervisorError::BackendUnavailable),
                0x9 | 0xa => continue,
                _ => continue,
            }
        }
    }

    fn notify(&mut self, method: &str, params: serde_json::Value) -> Result<(), SupervisorError> {
        let msg = serde_json::json!({"jsonrpc": "2.0", "method": method, "params": params});
        let bytes = serde_json::to_vec(&msg).map_err(|_| SupervisorError::BackendUnavailable)?;
        self.write_text(&bytes)
    }

    fn try_read_text(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<serde_json::Value>, SupervisorError> {
        let _ = self.stream.set_read_timeout(Some(timeout));
        if self.buf.is_empty() {
            let mut first = [0u8; 4096];
            match self.stream.read(&mut first) {
                Ok(0) => return Err(SupervisorError::BackendUnavailable),
                Ok(n) => self.buf.extend_from_slice(&first[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(None);
                }
                Err(_) => return Err(SupervisorError::BackendUnavailable),
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let _ = self.stream.set_read_timeout(Some(Duration::from_secs(2)));
        self.read_text(deadline).map(Some)
    }

    fn send_compact_start(
        &mut self,
        id: u64,
        thread_id: &str,
        directory: &Path,
        recorder: &mut TelemetryRecorder,
        deadline: Instant,
    ) -> Result<(), SupervisorError> {
        let _ = self.stream.set_read_timeout(Some(Duration::from_secs(5)));
        let res = self.request_with(
            id,
            crate::journal::compaction::history::CODEX_COMPACT_METHOD,
            serde_json::json!({"threadId": thread_id}),
            deadline,
            |note| recorder.observe_frame(directory, note, now_unix_ms()),
        )?;
        if res.get("error").is_some() || res.get("result").is_none() {
            return Err(SupervisorError::BackendUnavailable);
        }
        Ok(())
    }

    fn request(
        &mut self,
        id: u64,
        method: &str,
        params: serde_json::Value,
        deadline: Instant,
    ) -> Result<serde_json::Value, SupervisorError> {
        self.request_with(id, method, params, deadline, |_| {})
    }

    fn request_with<F: FnMut(&serde_json::Value)>(
        &mut self,
        id: u64,
        method: &str,
        params: serde_json::Value,
        deadline: Instant,
        mut on_notification: F,
    ) -> Result<serde_json::Value, SupervisorError> {
        let msg =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let bytes = serde_json::to_vec(&msg).map_err(|_| SupervisorError::BackendUnavailable)?;
        self.write_text(&bytes)?;
        loop {
            let value = self.read_text(deadline)?;
            if value.get("method").is_none() && value.get("id").and_then(|v| v.as_u64()) == Some(id)
            {
                return Ok(value);
            }
            on_notification(&value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_fake_codex(path: &std::path::Path, script: &str) {
        let python = Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let python = String::from_utf8(python.stdout).unwrap();
        std::fs::write(path, format!("#!{}\n{script}", python.trim())).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn managed_backends_share_home_and_stop_independently() {
        let dir = tempfile::Builder::new()
            .prefix("mcb-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let fake_codex = dir.path().join("codex");
        write_fake_codex(
            &fake_codex,
            include_str!("../../tests/support/managed-codex-fixture.py"),
        );

        let launch = |name: &str, mode: &str, nonce: &str| {
            let workspace = dir.path().canonicalize().unwrap().join(name);
            std::fs::create_dir(&workspace).unwrap();
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
            let handoff = TerminalExec {
                program: crate::runtime_config::PinnedExecutable {
                    path: fake_codex.clone(),
                    sha256: String::new(),
                },
                arguments: vec!["--no-daemon".into(), "--sandbox".into(), mode.into()],
                workspace: workspace.clone(),
                environment: vec![
                    ("PATH".into(), std::env::var("PATH").unwrap()),
                    ("HOME".into(), home.to_str().unwrap().into()),
                    ("CODEX_HOME".into(), home.to_str().unwrap().into()),
                    ("XMSG_EXECUTOR_LAUNCH".into(), nonce.into()),
                ],
                managed_codex_timeout_ms: Some(20_000),
                managed_codex_supervisor_pid: None,
                managed_codex_supervisor_start: None,
                exit_status_path: None,
                terminal_nonce: None,
                go_path: None,
                go_nonce: None,
                go_timeout_ms: None,
            };
            let thread_directory = workspace.clone();
            (
                workspace,
                std::thread::spawn(move || run(handoff, &thread_directory, 20_000)),
            )
        };
        let nonce_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let nonce_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let (a, run_a) = launch("worker-a", "workspace-write", nonce_a);
        let (b, run_b) = launch("worker-b", "read-only", nonce_b);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !(a.join("policy").exists() && b.join("policy").exists()) {
            if run_a.is_finished() || run_b.is_finished() || Instant::now() >= deadline {
                std::fs::write(a.join("exit"), []).unwrap();
                std::fs::write(b.join("exit"), []).unwrap();
                panic!(
                    "both TUIs must attach: A={:?}, B={:?}",
                    run_a.join(),
                    run_b.join()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            std::fs::read_to_string(a.join("policy")).unwrap(),
            "workspace-write"
        );
        assert_eq!(
            std::fs::read_to_string(b.join("policy")).unwrap(),
            "read-only"
        );
        let pid_a = backend_pid(&a, nonce_a).unwrap();
        let pid_b = backend_pid(&b, nonce_b).unwrap();
        assert_ne!(pid_a, pid_b);
        assert_eq!(backend_pid(&a, nonce_b), None);

        std::fs::write(a.join("exit"), []).unwrap();
        assert_eq!(run_a.join().unwrap().unwrap(), 0);
        assert_eq!(backend_pid(&a, nonce_a), None);
        assert_eq!(backend_pid(&b, nonce_b), Some(pid_b));

        std::fs::write(b.join("exit"), []).unwrap();
        assert_eq!(run_b.join().unwrap().unwrap(), 0);
        assert_eq!(backend_pid(&b, nonce_b), None);
    }

    #[test]
    fn codex_config_overrides_extracts_mcp_env_flags_only() {
        let args = vec![
            "--no-daemon".to_owned(),
            "-c".to_owned(),
            r#"mcp_servers.xmsg.env.XMSG_AGENT_SOCK="/pilot/agent.sock""#.to_owned(),
            "--sandbox".to_owned(),
            "workspace-write".to_owned(),
            "--config".to_owned(),
            r#"mcp_servers.xmsg.env.XMSG_REGISTER_SOCK="/pilot/register.sock""#.to_owned(),
        ];
        assert_eq!(
            codex_config_overrides(&args),
            vec![
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_AGENT_SOCK="/pilot/agent.sock""#,
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_REGISTER_SOCK="/pilot/register.sock""#,
            ]
        );
    }

    fn delayed_mcp_fixture(dir: &Path, ready_after_polls: usize) -> (PathBuf, PathBuf, PathBuf) {
        let codex_home = dir.join("codex-home");
        std::fs::create_dir_all(&codex_home).unwrap();
        std::fs::write(
            codex_home.join("config.toml"),
            "[mcp_servers.xmsg]\ncommand = \"xmsg\"\nargs = [\"mcp\"]\nstartup_timeout_sec = 30\n",
        )
        .unwrap();
        let fake_codex = dir.join("fake-codex");
        let ready_marker = dir.join("mcp-ready-marker");
        let script = r#"import base64, hashlib, json, os, socket, struct, sys
from pathlib import Path

args = sys.argv[1:]
ready_after = int(os.environ["READY_AFTER_POLLS"])
marker = Path(os.environ["MCP_READY_MARKER"])

def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def read_ws_text(conn):
    hdr = recv_exact(conn, 2)
    if not hdr:
        return None
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7f
    if length == 126:
        length = struct.unpack("!H", recv_exact(conn, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if masked else b""
    payload = bytearray(recv_exact(conn, length))
    if masked:
        for i in range(len(payload)):
            payload[i] ^= mask[i % 4]
    return json.loads(payload.decode("utf-8"))

def inventory(count):
    fields = ("title description owner assignee location project category priority "
              "created_after created_before updated_after updated_before deadline "
              "status permission region language organization folder repository branch "
              "reviewer author visibility format extension label milestone account timezone source workspace").split()
    tools = {}
    for index in range(count):
        name = f"search_records_{index:03}"
        props = {field: {"type": "string", "description":
                 f"Filter records by {field} in collection {index}. Omit this field to include all values.",
                 "maxLength": 256} for field in fields}
        tools[name] = {"name": name, "title": "Search records", "description": f"Find records in collection {index}.",
                       "inputSchema": {"type": "object", "properties": props, "additionalProperties": False},
                       "annotations": {"readOnlyHint": True}, "_meta": {"connector_id": "fixture"}}
    return tools

def server(name, tools):
    return {"name": name, "tools": tools, "authStatus": "unsupported", "resources": [], "resourceTemplates": []}

def write_ws_text(conn, obj, large=False):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if large:
        assert 1_635_000 <= len(data) < 1_645_000, len(data)
    hdr = bytearray([0x81])
    if len(data) < 126:
        hdr.append(len(data))
    elif len(data) <= 65535:
        hdr.append(126)
        hdr.extend(struct.pack("!H", len(data)))
    else:
        hdr.append(127)
        hdr.extend(struct.pack("!Q", len(data)))
    conn.sendall(bytes(hdr) + data)

if args[0] == "app-server":
    endpoint = args[2].removeprefix("unix://")
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(endpoint)
    os.chmod(endpoint, 0o600)
    srv.listen()
    polls = 0
    while True:
        conn, _ = srv.accept()
        with conn:
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                req += chunk
            key = ""
            for line in req.decode().splitlines():
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
            while True:
                msg = read_ws_text(conn)
                if msg is None:
                    break
                method = msg.get("method")
                if method == "initialize":
                    write_ws_text(conn, {"jsonrpc": "2.0", "id": msg["id"], "result": {"userAgent": "fake"}})
                elif method == "mcpServerStatus/list":
                    assert msg["params"] == {"serverName": "xmsg", "detail": "toolsAndAuthOnly"}, msg["params"]
                    polls += 1
                    tools = {"send": {"name": "send", "inputSchema": {"type": "object"}}} if polls >= ready_after else {}
                    if tools:
                        marker.write_text(str(polls))
                    entry = server("xmsg", tools)
                    data = [entry]
                    # A peer ignoring the selector can still send the entire inventory.
                    large = "MCP_FULL_INVENTORY" in os.environ
                    if large:
                        data.insert(0, server("codex_apps", inventory(331)))
                    if "MCP_PAD_BYTES" in os.environ:
                        entry["pad"] = "x" * int(os.environ["MCP_PAD_BYTES"])
                    write_ws_text(conn, {"jsonrpc": "2.0", "id": msg["id"],
                                         "result": {"data": data, "nextCursor": None}}, large)
else:
    assert args[0] == "--remote"
    assert marker.exists(), "TUI launched before xmsg MCP became ready!"
"#;
        write_fake_codex(&fake_codex, script);
        std::fs::write(&ready_marker, "").ok();
        let _ = std::fs::remove_file(&ready_marker);
        let _ = ready_after_polls;
        (codex_home, fake_codex, ready_marker)
    }

    #[test]
    fn managed_codex_waits_for_delayed_xmsg_mcp_readiness_before_launching_tui() {
        let dir = tempfile::Builder::new().prefix("mcw-").tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (codex_home, fake_codex, ready_marker) = delayed_mcp_fixture(&root, 4);
        let runtime = root.join("rt");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let handoff = TerminalExec {
            program: crate::runtime_config::PinnedExecutable {
                path: fake_codex,
                sha256: "0".repeat(64),
            },
            arguments: vec![],
            workspace: root,
            environment: vec![
                ("PATH".into(), std::env::var("PATH").unwrap()),
                (
                    "XMSG_EXECUTOR_LAUNCH".into(),
                    "0123456789abcdef0123456789abcdef".into(),
                ),
                ("CODEX_HOME".into(), codex_home.to_string_lossy().into()),
                ("READY_AFTER_POLLS".into(), "4".into()),
                (
                    "MCP_READY_MARKER".into(),
                    ready_marker.to_string_lossy().into(),
                ),
            ],
            managed_codex_timeout_ms: Some(20_000),
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: None,
            go_nonce: None,
            go_timeout_ms: None,
        };
        let status = run(handoff, &runtime, 20_000).unwrap();
        assert_eq!(status, 0);
        assert_eq!(std::fs::read_to_string(&ready_marker).unwrap(), "4");
    }

    #[test]
    fn managed_codex_times_out_if_xmsg_mcp_never_becomes_ready() {
        let dir = tempfile::Builder::new().prefix("mct-").tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (codex_home, fake_codex, ready_marker) = delayed_mcp_fixture(&root, 999);
        let runtime = root.join("rt");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let handoff = TerminalExec {
            program: crate::runtime_config::PinnedExecutable {
                path: fake_codex,
                sha256: "0".repeat(64),
            },
            arguments: vec![],
            workspace: root,
            environment: vec![
                ("PATH".into(), std::env::var("PATH").unwrap()),
                (
                    "XMSG_EXECUTOR_LAUNCH".into(),
                    "0123456789abcdef0123456789abcdef".into(),
                ),
                ("CODEX_HOME".into(), codex_home.to_string_lossy().into()),
                ("READY_AFTER_POLLS".into(), "999".into()),
                (
                    "MCP_READY_MARKER".into(),
                    ready_marker.to_string_lossy().into(),
                ),
            ],
            managed_codex_timeout_ms: Some(300),
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: None,
            go_nonce: None,
            go_timeout_ms: None,
        };
        let err = run(handoff, &runtime, 300).unwrap_err();
        assert!(matches!(err, SupervisorError::BackendUnavailable));
        assert!(!ready_marker.exists());
    }

    #[test]
    fn managed_codex_accepts_large_mcp_server_status_frame_above_one_mib() {
        let dir = tempfile::Builder::new().prefix("mcl-").tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (codex_home, fake_codex, ready_marker) = delayed_mcp_fixture(&root, 2);
        let runtime = root.join("rt");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let handoff = TerminalExec {
            program: crate::runtime_config::PinnedExecutable {
                path: fake_codex,
                sha256: "0".repeat(64),
            },
            arguments: vec![],
            workspace: root,
            environment: vec![
                ("PATH".into(), std::env::var("PATH").unwrap()),
                (
                    "XMSG_EXECUTOR_LAUNCH".into(),
                    "0123456789abcdef0123456789abcdef".into(),
                ),
                ("CODEX_HOME".into(), codex_home.to_string_lossy().into()),
                ("READY_AFTER_POLLS".into(), "2".into()),
                ("MCP_FULL_INVENTORY".into(), "1".into()),
                (
                    "MCP_READY_MARKER".into(),
                    ready_marker.to_string_lossy().into(),
                ),
            ],
            managed_codex_timeout_ms: Some(20_000),
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: None,
            go_nonce: None,
            go_timeout_ms: None,
        };
        let status = run(handoff, &runtime, 20_000).unwrap();
        assert_eq!(status, 0);
        assert_eq!(std::fs::read_to_string(&ready_marker).unwrap(), "2");
    }

    #[test]
    fn managed_codex_refuses_oversized_ws_frame_with_typed_frame_too_large() {
        let dir = tempfile::Builder::new().prefix("mco-").tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (codex_home, fake_codex, ready_marker) = delayed_mcp_fixture(&root, 1);
        let runtime = root.join("rt");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pad_bytes = MAX_WS_TEXT_FRAME_BYTES + 1;
        let handoff = TerminalExec {
            program: crate::runtime_config::PinnedExecutable {
                path: fake_codex,
                sha256: "0".repeat(64),
            },
            arguments: vec![],
            workspace: root,
            environment: vec![
                ("PATH".into(), std::env::var("PATH").unwrap()),
                (
                    "XMSG_EXECUTOR_LAUNCH".into(),
                    "0123456789abcdef0123456789abcdef".into(),
                ),
                ("CODEX_HOME".into(), codex_home.to_string_lossy().into()),
                ("READY_AFTER_POLLS".into(), "1".into()),
                ("MCP_PAD_BYTES".into(), pad_bytes.to_string()),
                (
                    "MCP_READY_MARKER".into(),
                    ready_marker.to_string_lossy().into(),
                ),
            ],
            managed_codex_timeout_ms: Some(20_000),
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: None,
            go_nonce: None,
            go_timeout_ms: None,
        };
        let err = run(handoff, &runtime, 20_000).unwrap_err();
        match err {
            SupervisorError::FrameTooLarge { bytes, limit } => {
                assert_eq!(limit, MAX_WS_TEXT_FRAME_BYTES);
                assert!(bytes > limit as u64, "expected bytes > limit, got {bytes}");
            }
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
        assert!(!runtime.join(RECORD).exists());
        assert!(matches!(
            read_backend_failure(&runtime),
            Some(SupervisorError::FrameTooLarge { limit, .. }) if limit == MAX_WS_TEXT_FRAME_BYTES
        ));
    }

    #[test]
    fn managed_codex_reports_disabled_by_config_and_context_occupancy() {
        use crate::{
            capability::{
                ProfileContract, ProtectionReport, ProtectionState, QualificationKey,
                ResolvedDispatch, ReviewMode, TrustProfile,
            },
            control::tests::{config, grant},
            execution::{journal_reports, ExecutionIdentity},
            journal::Journal,
            multiplexer::drain_managed_codex_telemetry,
            protocol::{
                EnvironmentBackend, EnvironmentDescriptor, Harness, Model, MultiplexerKind,
                ResourceBudget, Target, TerminalAttach, Verb, WorkspaceSpec,
            },
        };
        use xmsg::client::session_controls::{
            CompactUnsupportedKind, OccupancySource, OccupancySupport,
        };

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let runtime = root.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 1. TelemetryRecorder dedupes, rejects late old-turn samples, and forwards tokenUsage.
        let mut rec = TelemetryRecorder::default();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "thread/started",
                "params": {"thread": {"id": "thr-tmux-1"}}
            }),
            1000,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "turn/started",
                "params": {"turn": {"id": "turn-2"}}
            }),
            1005,
        );
        // Late sample from old turn-1 must be rejected.
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "thread/tokenUsage/updated",
                "params": {
                    "threadId": "thr-tmux-1",
                    "turnId": "turn-1",
                    "tokenUsage": {"last": {"totalTokens": 9999}, "modelContextWindow": 200000}
                }
            }),
            1006,
        );
        let valid_usage = serde_json::json!({
            "method": "thread/tokenUsage/updated",
            "params": {
                "threadId": "thr-tmux-1",
                "turnId": "turn-2",
                "tokenUsage": {"last": {"totalTokens": 42000}, "modelContextWindow": 200000}
            }
        });
        rec.observe_frame(&runtime, &valid_usage, 1010);
        // Duplicate sample_key must not be appended twice.
        let size_before = std::fs::metadata(runtime.join(TELEMETRY_FILE))
            .unwrap()
            .len();
        rec.observe_frame(&runtime, &valid_usage, 1011);
        let size_after = std::fs::metadata(runtime.join(TELEMETRY_FILE))
            .unwrap()
            .len();
        assert_eq!(size_before, size_after);

        // 2. Journal setup with tmux-managed Codex (compact_codex_enabled = false).
        let db_path = root.join("exec.sqlite");
        let cfg = config([grant(Verb::Status, "sess-tmux", 1)].into_iter().collect());
        assert!(!cfg.compact_codex_enabled);
        let mut j = Journal::open(&db_path, &cfg).unwrap();
        let model = Model {
            name: "gpt-5.4".into(),
            provider: "openai".into(),
        };
        let resolved = ResolvedDispatch {
            program_mode: None,
            harness: Harness::Codex,
            model: model.clone(),
            environment: EnvironmentDescriptor {
                id: "env".into(),
                executor: "local".into(),
                host: "cortex".into(),
                backend: EnvironmentBackend::Multiplexer {
                    adapter: MultiplexerKind::Tmux,
                },
                project: "proj".into(),
                profile: "safe".into(),
            },
            profile: ProfileContract {
                mode: TrustProfile::Safe,
                owner_selection_required: false,
                protections: ProtectionReport {
                    hard_denials: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                    approval_checkpoints: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                },
            },
            qualification: QualificationKey {
                pin_id: "codex-0.169.1".into(),
                adapter_version: "0.169.1".into(),
                runtime_version: "0.169.1".into(),
                protocol_version: 1,
                profile: TrustProfile::Safe,
                native_mode: "default".into(),
                review_mode: ReviewMode::ApprovalChannelOnly,
                protocol_schema: "fixture-schema".into(),
                model,
                effective_config_digest: "a".repeat(64),
            },
            workspace: WorkspaceSpec {
                repo_identity: "repo".into(),
                base_revision: "b".repeat(40),
                destination_selector: "owned".into(),
                context_refs: vec![],
                patch_ref: None,
            },
            required_capabilities: vec![],
            budget: ResourceBudget {
                worker_slots: 1,
                reviewer_slots: 0,
                max_wall_ms: 60000,
                max_content_bytes: 1024 * 1024,
                max_prompt_turns: Some(4),
            },
        };
        let id = ExecutionIdentity {
            session_id: "sess-tmux".into(),
            generation: 1,
            launch_nonce: "nonce-1".into(),
            protocol_version: 1,
            build_version: "1".into(),
            policy_revision: 1,
        };
        j.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-yo25-3','\"dispatch\"','{}',1,'{}',?1,'sess-tmux')",
            rusqlite::params![serde_json::to_string(&resolved).unwrap()],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('sess-tmux','team',1,NULL,'running','safe')",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES('sess-tmux',1,1,?1,'svc','spawn_intent',0,1234)",
            rusqlite::params![serde_json::to_string(&id).unwrap()],
        )
        .unwrap();
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: "xmsg-sess-tmux".into(),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        j.record_terminal(&id, &attach, None, None).unwrap();
        j.db.execute(
            "UPDATE executions SET state='running' WHERE session_id='sess-tmux' AND generation=1",
            [],
        )
        .unwrap();

        // Pre-telemetry (at launch): status must already show DisabledByConfig (not NoAdapter / None).
        let (launch_status, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-tmux".into(),
            },
            1005,
        )
        .unwrap();
        let launch_progress = launch_status
            .context
            .expect("expected launch context progress");
        assert_eq!(launch_progress.epoch.get(), 1);
        assert_eq!(launch_progress.marker_id, None);
        assert_eq!(
            launch_progress
                .compact
                .expect("expected launch compact")
                .unsupported_reason,
            Some(CompactUnsupportedKind::DisabledByConfig)
        );

        // 3. Drain telemetry into Journal (rotated to .ingest and deleted); an append
        // after rotation lands in a fresh TELEMETRY_FILE and is ingested on the next drain.
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        assert!(!runtime.join(TELEMETRY_FILE).exists());
        assert!(!runtime.join(format!("{TELEMETRY_FILE}.ingest")).exists());

        // Simulate concurrent append after rotation: write a sample to .ingest and a newer
        // sample to TELEMETRY_FILE, then verify both are preserved and ingested in order.
        let rotated_usage = serde_json::json!({
            "kind": "token_usage",
            "thread_id": "thr-tmux-1",
            "observed_at_ms": 1012,
            "frame": {
                "method": "thread/tokenUsage/updated",
                "params": {
                    "threadId": "thr-tmux-1",
                    "turnId": "turn-2",
                    "tokenUsage": {"last": {"totalTokens": 45000}, "modelContextWindow": 200000}
                }
            }
        });
        std::fs::write(
            runtime.join(format!("{TELEMETRY_FILE}.ingest")),
            format!("{rotated_usage}\n"),
        )
        .unwrap();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "thread/tokenUsage/updated",
                "params": {
                    "threadId": "thr-tmux-1",
                    "turnId": "turn-2",
                    "tokenUsage": {"last": {"totalTokens": 50000}, "modelContextWindow": 200000}
                }
            }),
            1015,
        );
        // First drain ingests .ingest (45000) without touching the new TELEMETRY_FILE (50000).
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        assert!(runtime.join(TELEMETRY_FILE).exists());
        // Second drain rotates and ingests 50000.
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        assert!(!runtime.join(TELEMETRY_FILE).exists());

        // 4. Status must show epoch=1 (baseline, marker_id=None), DisabledByConfig (NOT NoAdapter), and ContextOccupancy!
        let (status, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-tmux".into(),
            },
            1020,
        )
        .unwrap();
        let progress = status.context.expect("expected context progress");
        assert_eq!(progress.epoch.get(), 1);
        assert_eq!(progress.marker_id, None);
        let compact = progress.compact.expect("expected compact discovery");
        assert!(!compact.supported);
        assert_eq!(
            compact.unsupported_reason,
            Some(CompactUnsupportedKind::DisabledByConfig)
        );
        let occ = progress.occupancy.expect("expected ContextOccupancy");
        assert_eq!(occ.support, OccupancySupport::Supported);
        assert_eq!(occ.source, OccupancySource::CodexTokenUsage);
        assert_eq!(occ.used_tokens, Some(50000));
        assert_eq!(occ.window_tokens, Some(200000));
    }

    #[test]
    fn managed_codex_compact_commit_path_through_kept_ws() {
        use crate::{
            capability::{
                ProfileContract, ProtectionReport, ProtectionState, QualificationKey,
                ResolvedDispatch, ReviewMode, TrustProfile,
            },
            control::tests::{config, grant},
            execution::{journal_reports, ExecutionIdentity},
            journal::Journal,
            multiplexer::drain_managed_codex_telemetry,
            protocol::{
                EnvironmentBackend, EnvironmentDescriptor, Harness, Model, MultiplexerKind,
                ResourceBudget, Target, TerminalAttach, Verb, WorkspaceSpec,
            },
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use xmsg::client::session_controls::{
            Command, CommandAction, CommandResult, CompactCommandArgs, CompactUnsupportedKind,
            CompactionOutcome, Effect, ExecutionRef,
        };

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let runtime = root.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        let db_path = root.join("exec.sqlite");
        let mut cfg = config(
            [
                grant(Verb::Status, "sess-compact", 1),
                grant(Verb::Compact, "sess-compact", 1),
            ]
            .into_iter()
            .collect(),
        );
        cfg.compact_codex_enabled = true;
        cfg.approval = None;
        let mut j = Journal::open(&db_path, &cfg).unwrap();
        let model = Model {
            name: "gpt-5.4".into(),
            provider: "openai".into(),
        };
        let resolved = ResolvedDispatch {
            program_mode: None,
            harness: Harness::Codex,
            model: model.clone(),
            environment: EnvironmentDescriptor {
                id: "env".into(),
                executor: "local".into(),
                host: "cortex".into(),
                backend: EnvironmentBackend::Multiplexer {
                    adapter: MultiplexerKind::Tmux,
                },
                project: "proj".into(),
                profile: "safe".into(),
            },
            profile: ProfileContract {
                mode: TrustProfile::Safe,
                owner_selection_required: false,
                protections: ProtectionReport {
                    hard_denials: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                    approval_checkpoints: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                },
            },
            qualification: QualificationKey {
                pin_id: "codex-0.169.1".into(),
                adapter_version: "0.169.1".into(),
                runtime_version: "0.169.1".into(),
                protocol_version: 1,
                profile: TrustProfile::Safe,
                native_mode: "default".into(),
                review_mode: ReviewMode::ApprovalChannelOnly,
                protocol_schema: "fixture-schema".into(),
                model,
                effective_config_digest: "a".repeat(64),
            },
            workspace: WorkspaceSpec {
                repo_identity: "repo".into(),
                base_revision: "b".repeat(40),
                destination_selector: "owned".into(),
                context_refs: vec![],
                patch_ref: None,
            },
            required_capabilities: vec![],
            budget: ResourceBudget {
                worker_slots: 1,
                reviewer_slots: 0,
                max_wall_ms: 60000,
                max_content_bytes: 1024 * 1024,
                max_prompt_turns: Some(4),
            },
        };
        let id = ExecutionIdentity {
            session_id: "sess-compact".into(),
            generation: 1,
            launch_nonce: "nonce-c".into(),
            protocol_version: 1,
            build_version: "1".into(),
            policy_revision: 1,
        };
        j.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-c','\"dispatch\"','{}',1,'{}',?1,'sess-compact')",
            rusqlite::params![serde_json::to_string(&resolved).unwrap()],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('sess-compact','team',1,NULL,'running','safe')",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES('sess-compact',1,1,?1,'svc','spawn_intent',0,1234)",
            rusqlite::params![serde_json::to_string(&id).unwrap()],
        )
        .unwrap();
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: "xmsg-sess-compact".into(),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        j.record_terminal(&id, &attach, None, None).unwrap();
        j.db.execute(
            "UPDATE executions SET state='running' WHERE session_id='sess-compact' AND generation=1",
            [],
        )
        .unwrap();

        let mut rec = TelemetryRecorder::default();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": "thr-c-1"}}}),
            1000,
        );
        // 1. Connection down -> NoCommitPath (never Supported).
        rec.set_commit_path_live(&runtime, false, 1001);
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        let (down_status, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-compact".into(),
            },
            1002,
        )
        .unwrap();
        let down_compact = down_status.context.unwrap().compact.unwrap();
        assert!(!down_compact.supported);
        assert_eq!(
            down_compact.unsupported_reason,
            Some(CompactUnsupportedKind::NoCommitPath)
        );

        let principal =
            crate::auth::TrustedPrincipal::fixture_attested("worker", "fixture", "first");
        struct FixedClock(i64);
        impl crate::control::WallClock for FixedClock {
            fn now(&self) -> i64 {
                self.0
            }
        }
        let clock = FixedClock(1005);
        let mk_cmd_epoch = |op: &str, epoch: u64| Command {
            operation_id: op.into(),
            action: CommandAction::Compact(Box::new(CompactCommandArgs {
                execution: ExecutionRef {
                    node: cfg.local_host.clone(),
                    session_id: "sess-compact".into(),
                    generation: 1,
                    turn_id: None,
                },
                expected_context_epoch: epoch,
                capability_revision: crate::journal::compaction::capability_revision(&cfg),
                reason: "manual".into(),
            })),
        };
        let mk_cmd = |op: &str| mk_cmd_epoch(op, 1);
        // Prepare while connection down -> Refused(NoCommitPath).
        match j
            .prepare_session_control(&principal, mk_cmd("op-down"), &clock)
            .unwrap()
        {
            CommandResult::Compaction(receipt) => {
                assert_eq!(receipt.effect, Effect::Refused);
                assert_eq!(
                    receipt.outcome,
                    CompactionOutcome::Unsupported(CompactUnsupportedKind::NoCommitPath)
                );
            }
            other => panic!("expected Compaction refusal, got {other:?}"),
        }

        // 2. Connection up -> Supported.
        rec.set_commit_path_live(&runtime, true, 1006);
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        let (up_status, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-compact".into(),
            },
            1007,
        )
        .unwrap();
        let up_compact = up_status.context.unwrap().compact.unwrap();
        assert!(up_compact.supported);
        assert_eq!(up_compact.unsupported_reason, None);

        // 3. Busy session -> refused before any write.
        j.db.execute(
            "UPDATE sessions SET active_turn='turn-busy' WHERE id='sess-compact' AND generation=1",
            [],
        )
        .unwrap();
        assert!(j
            .prepare_session_control(&principal, mk_cmd("op-busy"), &clock)
            .is_err());
        j.db.execute(
            "UPDATE sessions SET active_turn=NULL WHERE id='sess-compact' AND generation=1",
            [],
        )
        .unwrap();

        // 4. Mock supervisor + kept WS sending exactly one thread/compact/start -> {} -> SUBMITTED -> contextCompaction -> COMPLETED.
        let sup_sock = crate::supervisor::supervisor_socket(&root.join("rt"), "sess-compact", 1);
        std::fs::create_dir_all(sup_sock.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sup_sock).unwrap();
        let compact_calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = compact_calls.clone();
        let id_srv = id.clone();
        let srv = std::thread::spawn(move || {
            for mode in ["ack", "lost"] {
                let (mut stream, _) = listener.accept().unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                let req: crate::supervisor::SupervisorRequest =
                    crate::supervisor::read_frame_until(&stream, deadline).unwrap();
                assert!(matches!(
                    req,
                    crate::supervisor::SupervisorRequest::Compact { ref thread_id, .. } if thread_id == "thr-c-1"
                ));
                calls_srv.fetch_add(1, Ordering::SeqCst);
                if mode == "ack" {
                    let hello = crate::supervisor::SupervisorHello {
                        identity: id_srv.clone(),
                        event_cursor: 0,
                        diagnostic_pid: std::process::id(),
                        stopped: false,
                        running: true,
                        events: vec![],
                        compact_not_written: false,
                    };
                    crate::supervisor::frame_until(&mut stream, &hello, deadline).unwrap();
                } else {
                    drop(stream);
                }
            }
        });
        let _rt_guard =
            crate::journal::session_controls::TestRuntimeRootGuard::set(root.join("rt"));

        let CommandResult::Prepared(approval) = j
            .prepare_session_control(&principal, mk_cmd("op-ok"), &clock)
            .unwrap()
        else {
            panic!("expected Prepared");
        };
        let CommandResult::Compaction(sub) = j
            .commit_session_control(&principal, approval, &clock)
            .unwrap()
        else {
            panic!("expected Compaction");
        };
        assert_eq!(sub.effect, Effect::Submitted);
        assert_eq!(compact_calls.load(Ordering::SeqCst), 1);

        // Completion via observe_codex (contextCompaction turn).
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "turn/started",
                "params": {
                    "threadId": "thr-c-1",
                    "turn": {"id": "turn-c-1", "status": "inProgress"}
                }
            }),
            1008,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "item/started",
                "params": {
                    "threadId": "thr-c-1",
                    "turnId": "turn-c-1",
                    "startedAtMs": 1009,
                    "item": {"id": "cc-1", "type": "contextCompaction"}
                }
            }),
            1009,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thr-c-1",
                    "turnId": "turn-c-1",
                    "completedAtMs": 1010,
                    "item": {"id": "cc-1", "type": "contextCompaction"}
                }
            }),
            1010,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thr-c-1",
                    "turnId": "turn-c-1",
                    "turn": {"id": "turn-c-1", "status": "completed"}
                }
            }),
            1015,
        );
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        let (done_status, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-compact".into(),
            },
            1020,
        )
        .unwrap();
        assert_eq!(done_status.context.unwrap().epoch.get(), 2);

        // 5. Lost ack -> Unknown, no resend.
        let CommandResult::Prepared(approval_lost) = j
            .prepare_session_control(&principal, mk_cmd_epoch("op-lost", 2), &clock)
            .unwrap()
        else {
            panic!("expected Prepared");
        };
        let CommandResult::Compaction(lost) = j
            .commit_session_control(&principal, approval_lost, &clock)
            .unwrap()
        else {
            panic!("expected Compaction");
        };
        assert_eq!(lost.effect, Effect::Unknown);
        assert_eq!(compact_calls.load(Ordering::SeqCst), 2);
        srv.join().unwrap();

        // 6. Same-UID non-supervisor peer (wrong PID) and reused PID (wrong starttime) are refused.
        let my_uid = xmsg::client::current_uid();
        let my_pid = std::process::id();
        let my_start = crate::supervisor::process_start(my_pid);
        assert!(authorize_compact_peer(
            my_uid,
            Some(my_pid),
            Some(my_pid),
            my_start
        ));
        assert!(!authorize_compact_peer(
            my_uid,
            Some(my_pid + 1),
            Some(my_pid),
            my_start
        ));
        if let Some(start) = my_start {
            assert!(!authorize_compact_peer(
                my_uid,
                Some(my_pid),
                Some(my_pid),
                Some(start.wrapping_add(1))
            ));
        }
    }

    #[test]
    fn compact_reader_clears_nonblocking_on_accepted_stream() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join(COMPACT_SOCKET);
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            std::thread::sleep(Duration::from_millis(30));
            writeln!(stream, r#"{{"thread_id":"thr-nb"}}"#).unwrap();
        });

        let mut accepted = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        // Simulate macOS/BSD accept() inheriting O_NONBLOCK from the listener.
        accepted.set_nonblocking(true).unwrap();

        assert!(matches!(
            read_compact_socket_request(&mut accepted),
            Some(CompactSocketRequest::Compact { ref thread_id, .. }) if thread_id == "thr-nb"
        ));
        client.join().unwrap();
    }

    fn send_unmasked_ws_frame(stream: &mut UnixStream, fin: bool, opcode: u8, payload: &[u8]) {
        let mut hdr = vec![(if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f)];
        if payload.len() < 126 {
            hdr.push(payload.len() as u8);
        } else if payload.len() < 65536 {
            hdr.push(126);
            hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            hdr.push(127);
            hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        stream.write_all(&hdr).unwrap();
        stream.write_all(payload).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn ws_client_reassembles_fragmented_text_and_ignores_server_request_with_same_id() {
        let (mut srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let srv_thread = std::thread::spawn(move || {
            let mut tmp = [0u8; 4096];
            let _ = srv.read(&mut tmp);
            // Send a ServerRequest with id=42 (same as our ClientRequest id!)
            let server_req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "item/commandExecution/requestApproval",
                "params": {"threadId": "thr-1", "turnId": "t-1", "itemId": "i-1"}
            });
            send_unmasked_ws_frame(&mut srv, true, 0x1, server_req.to_string().as_bytes());
            // Send our ClientResponse fragmented across 2 frames with an interleaved ping
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 42,
                "result": {"thread": {"id": "thr-1", "turns": []}}
            })
            .to_string();
            let mid = resp.len() / 2;
            send_unmasked_ws_frame(&mut srv, false, 0x1, &resp.as_bytes()[..mid]);
            send_unmasked_ws_frame(&mut srv, true, 0x9, b"ping");
            send_unmasked_ws_frame(&mut srv, true, 0x0, &resp.as_bytes()[mid..]);
            // Ensure client never wrote any reply/rejection to the ServerRequest
            srv.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let mut extra = [0u8; 64];
            assert!(srv.read(&mut extra).is_err());
        });

        let mut ignored_notes = 0usize;
        let res = ws
            .request_with(
                42,
                "thread/resume",
                serde_json::json!({"threadId": "thr-1", "excludeTurns": true}),
                Instant::now() + Duration::from_secs(2),
                |_| ignored_notes += 1,
            )
            .unwrap();
        assert_eq!(res["result"]["thread"]["id"], "thr-1");
        assert_eq!(ignored_notes, 1);
        srv_thread.join().unwrap();
    }

    #[test]
    fn attach_refused_blocks_compact_and_multi_root_refuses_attach() {
        let dir = tempfile::tempdir().unwrap();
        let (mut srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let srv_thread = std::thread::spawn(move || {
            let mut tmp = [0u8; 4096];
            // 1. thread/list returns 2 root threads -> discover_single_root_thread returns None
            let _ = srv.read(&mut tmp);
            let list_resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"data": [{"id": "thr-1"}, {"id": "thr-2"}]}
            });
            send_unmasked_ws_frame(&mut srv, true, 0x1, list_resp.to_string().as_bytes());

            // 2. thread/resume returns error -> try_attach_thread returns Err
            let _ = srv.read(&mut tmp);
            let err_resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "error": {"code": -32000, "message": "resume refused"}
            });
            send_unmasked_ws_frame(&mut srv, true, 0x1, err_resp.to_string().as_bytes());
        });

        let mut rec = TelemetryRecorder::default();
        // Child thread with parentThreadId is ignored; root thread is recorded once
        rec.observe_frame(
            dir.path(),
            &serde_json::json!({
                "method": "thread/started",
                "params": {"thread": {"id": "thr-child", "parentThreadId": "thr-root"}}
            }),
            100,
        );
        assert!(rec.thread_recorded.is_none());

        let mut rpc_id = 1u64;
        assert!(discover_single_root_thread(
            &mut ws,
            &mut rpc_id,
            dir.path(),
            &mut rec,
            Instant::now() + Duration::from_secs(2)
        )
        .is_none());
        assert!(try_attach_thread(
            &mut ws,
            &mut rpc_id,
            "thr-1",
            dir.path(),
            &mut rec,
            Instant::now() + Duration::from_secs(2)
        )
        .is_err());
        srv_thread.join().unwrap();
    }

    #[test]
    fn thread_read_recovery_ignores_unrelated_turns_and_recovers_once_across_restart() {
        use crate::{
            capability::{
                ProfileContract, ProtectionReport, ProtectionState, QualificationKey,
                ResolvedDispatch, ReviewMode, TrustProfile,
            },
            control::tests::{config, grant},
            execution::{journal_reports, ExecutionIdentity},
            journal::Journal,
            multiplexer::drain_managed_codex_telemetry,
            protocol::{
                EnvironmentBackend, EnvironmentDescriptor, Harness, Model, MultiplexerKind,
                ResourceBudget, Target, TerminalAttach, Verb, WorkspaceSpec,
            },
        };
        use xmsg::client::session_controls::{
            Command, CommandAction, CommandResult, CompactCommandArgs, Effect, ExecutionRef,
        };

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let runtime = root.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        let db_path = root.join("journal.db");
        let mut cfg = config(
            [
                grant(Verb::Status, "sess-rec", 1),
                grant(Verb::Compact, "sess-rec", 1),
            ]
            .into_iter()
            .collect(),
        );
        cfg.compact_codex_enabled = true;
        cfg.approval = None;
        let mut j = Journal::open(&db_path, &cfg).unwrap();
        let model = Model {
            name: "gpt-5.4".into(),
            provider: "openai".into(),
        };
        let resolved = ResolvedDispatch {
            program_mode: None,
            harness: Harness::Codex,
            model: model.clone(),
            environment: EnvironmentDescriptor {
                id: "env".into(),
                executor: "local".into(),
                host: "cortex".into(),
                backend: EnvironmentBackend::Multiplexer {
                    adapter: MultiplexerKind::Tmux,
                },
                project: "proj".into(),
                profile: "safe".into(),
            },
            profile: ProfileContract {
                mode: TrustProfile::Safe,
                owner_selection_required: false,
                protections: ProtectionReport {
                    hard_denials: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                    approval_checkpoints: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                },
            },
            qualification: QualificationKey {
                pin_id: "codex-0.169.1".into(),
                adapter_version: "0.169.1".into(),
                runtime_version: "0.169.1".into(),
                protocol_version: 1,
                profile: TrustProfile::Safe,
                native_mode: "default".into(),
                review_mode: ReviewMode::ApprovalChannelOnly,
                protocol_schema: "fixture-schema".into(),
                model,
                effective_config_digest: "a".repeat(64),
            },
            workspace: WorkspaceSpec {
                repo_identity: "repo".into(),
                base_revision: "b".repeat(40),
                destination_selector: "owned".into(),
                context_refs: vec![],
                patch_ref: None,
            },
            required_capabilities: vec![],
            budget: ResourceBudget {
                worker_slots: 1,
                reviewer_slots: 0,
                max_wall_ms: 1000,
                max_content_bytes: 1024,
                max_prompt_turns: Some(1),
            },
        };
        let id = ExecutionIdentity {
            session_id: "sess-rec".into(),
            generation: 1,
            launch_nonce: "nonce-r".into(),
            protocol_version: 1,
            build_version: "1".into(),
            policy_revision: 1,
        };
        j.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-rec','\"dispatch\"','{}',1,'{}',?1,'sess-rec')",
            rusqlite::params![serde_json::to_string(&resolved).unwrap()],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('sess-rec','team',1,NULL,'running','safe')",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES('sess-rec',1,1,?1,'svc','spawn_intent',0,1234)",
            rusqlite::params![serde_json::to_string(&id).unwrap()],
        )
        .unwrap();
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: "xmsg-rec".into(),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        let principal =
            crate::auth::TrustedPrincipal::fixture_attested("worker", "fixture", "first");
        j.record_terminal(&id, &attach, None, None).unwrap();
        j.db.execute(
            "UPDATE executions SET state='running' WHERE session_id='sess-rec' AND generation=1",
            [],
        )
        .unwrap();

        let mut rec = TelemetryRecorder::default();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": "thr-rec-1"}}}),
            1000,
        );
        rec.set_commit_path_live(&runtime, true, 1001);
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();

        let sup_sock = crate::supervisor::supervisor_socket(&root.join("rt"), "sess-rec", 1);
        std::fs::create_dir_all(sup_sock.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sup_sock).unwrap();
        let id_srv = id.clone();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let _req: crate::supervisor::SupervisorRequest =
                crate::supervisor::read_frame_until(&stream, deadline).unwrap();
            let hello = crate::supervisor::SupervisorHello {
                identity: id_srv,
                event_cursor: 0,
                diagnostic_pid: std::process::id(),
                stopped: false,
                running: true,
                events: vec![],
                compact_not_written: false,
            };
            crate::supervisor::frame_until(&mut stream, &hello, deadline).unwrap();
        });
        let _rt_guard =
            crate::journal::session_controls::TestRuntimeRootGuard::set(root.join("rt"));

        struct FixedClock(i64);
        impl crate::control::WallClock for FixedClock {
            fn now(&self) -> i64 {
                self.0
            }
        }
        let clock = FixedClock(1005);
        let cmd = Command {
            operation_id: "op-rec".into(),
            action: CommandAction::Compact(Box::new(CompactCommandArgs {
                execution: ExecutionRef {
                    node: cfg.local_host.clone(),
                    session_id: "sess-rec".into(),
                    generation: 1,
                    turn_id: None,
                },
                expected_context_epoch: 1,
                capability_revision: crate::journal::compaction::capability_revision(&cfg),
                reason: "manual".into(),
            })),
        };
        let CommandResult::Prepared(approval) =
            j.prepare_session_control(&principal, cmd, &clock).unwrap()
        else {
            panic!("expected Prepared");
        };
        let CommandResult::Compaction(sub) = j
            .commit_session_control(&principal, approval, &clock)
            .unwrap()
        else {
            panic!("expected Compaction");
        };
        assert_eq!(sub.effect, Effect::Submitted);
        srv.join().unwrap();

        // Simulate executor restart: reopen Journal from db_path
        drop(j);
        let mut j2 = Journal::open(&db_path, &cfg).unwrap();

        // 1. Unrelated finished turn AND unrecorded earlier automatic compaction (baseline) must NOT complete it
        std::fs::write(
            runtime.join(COMPACT_BASELINE_FILE),
            serde_json::to_vec(&serde_json::json!({
                "thread_id": "thr-rec-1",
                "baseline_turn_id": "turn-auto-old",
            }))
            .unwrap(),
        )
        .unwrap();
        crate::journal::compaction::history::record_codex_compact_baseline(
            &mut j2,
            "sess-rec",
            1,
            "thr-rec-1",
            Some("turn-auto-old"),
        )
        .unwrap();
        let (mut srv_unrel, cli_unrel) = UnixStream::pair().unwrap();
        let mut ws_unrel = WsUnixClient {
            stream: cli_unrel,
            buf: Vec::new(),
        };
        let thr_unrel = std::thread::spawn(move || {
            let req = read_masked_ws_json(&mut srv_unrel);
            assert_eq!(req["method"], "thread/turns/list");
            let id = req["id"].as_u64().unwrap();
            let resp = serde_json::json!({
                "id": id,
                "result": {
                    "data": [
                        {"id": "turn-after-unrel", "status": "completed", "items": [{"id": "m-1", "type": "agentMessage"}]},
                        {"id": "turn-auto-old", "status": "completed", "items": [{"id": "cc-auto-old", "type": "contextCompaction"}]}
                    ],
                    "nextCursor": null
                }
            });
            send_unmasked_ws_frame(&mut srv_unrel, true, 0x1, resp.to_string().as_bytes());
        });
        let mut rpc_id = 1u64;
        assert_eq!(
            recover_compaction_with_client(
                &mut ws_unrel,
                &mut rpc_id,
                "thr-rec-1",
                &runtime,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap(),
            RecoveryOutcome::StillOpen
        );
        thr_unrel.join().unwrap();
        let (mid_status, _) = journal_reports(
            &j2.db,
            &Target::Session {
                session_id: "sess-rec".into(),
            },
            1002,
        )
        .unwrap();
        assert_eq!(mid_status.context.unwrap().epoch.get(), 1);

        // 2. Matching new finished compaction turn completes once (epoch 1 -> 2), and replay is a no-op
        let (mut srv_match, cli_match) = UnixStream::pair().unwrap();
        let mut ws_match = WsUnixClient {
            stream: cli_match,
            buf: Vec::new(),
        };
        let thr_match = std::thread::spawn(move || {
            let req = read_masked_ws_json(&mut srv_match);
            assert_eq!(req["method"], "thread/turns/list");
            let id = req["id"].as_u64().unwrap();
            let resp = serde_json::json!({
                "id": id,
                "result": {
                    "data": [
                        {"id": "turn-compact-1", "status": "completed", "items": [{"id": "cc-rec-1", "type": "contextCompaction"}]},
                        {"id": "turn-auto-old", "status": "completed", "items": [{"id": "cc-auto-old", "type": "contextCompaction"}]},
                        {"id": "turn-normal", "status": "completed", "items": [{"id": "m-1", "type": "agentMessage"}]}
                    ],
                    "nextCursor": null
                }
            });
            send_unmasked_ws_frame(&mut srv_match, true, 0x1, resp.to_string().as_bytes());
        });
        let matched = recover_compaction_with_client(
            &mut ws_match,
            &mut rpc_id,
            "thr-rec-1",
            &runtime,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        thr_match.join().unwrap();
        assert_eq!(
            matched,
            RecoveryOutcome::Matched {
                turn_id: "turn-compact-1".into(),
                item_id: "cc-rec-1".into(),
            }
        );
        let binding2 = crate::lifecycle::binding(&j2.db, &id.session_id, id.generation).unwrap();
        let pos1: i64 = j2
            .db
            .query_row(
                "SELECT cursor + 1 FROM executions WHERE session_id=?1 AND generation=1",
                rusqlite::params![&id.session_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            crate::journal::compaction::history::reconcile_open_codex_from_match(
                &mut j2,
                &binding2,
                pos1,
                "turn-compact-1",
                "cc-rec-1",
            )
            .unwrap()
            .is_some()
        );
        assert!(
            crate::journal::compaction::history::reconcile_open_codex_from_match(
                &mut j2,
                &binding2,
                pos1 + 1,
                "turn-compact-1",
                "cc-rec-1",
            )
            .unwrap()
            .is_none()
        );
        let (done_status, _) = journal_reports(
            &j2.db,
            &Target::Session {
                session_id: "sess-rec".into(),
            },
            1003,
        )
        .unwrap();
        let ctx = done_status.context.unwrap();
        assert_eq!(ctx.epoch.get(), 2);
        assert!(ctx.marker_id.is_some());
    }

    #[test]
    fn reconnect_reattaches_and_receives_post_reconnect_events() {
        let dir = tempfile::tempdir().unwrap();
        let (srv1, cli1) = UnixStream::pair().unwrap();
        drop(srv1);
        let _ws1 = WsUnixClient {
            stream: cli1,
            buf: Vec::new(),
        };
        drop(_ws1);

        let (mut srv2, cli2) = UnixStream::pair().unwrap();
        let mut ws2 = WsUnixClient {
            stream: cli2,
            buf: Vec::new(),
        };
        let srv = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Reconnected connection MUST receive thread/resume before emitting thread events
            let n = srv2.read(&mut buf).unwrap();
            assert!(n > 0);
            send_unmasked_ws_frame(
                &mut srv2,
                true,
                0x1,
                serde_json::json!({"jsonrpc": "2.0", "id": 10, "result": {"thread": {"id": "thr-re", "turns": []}}})
                    .to_string()
                    .as_bytes(),
            );
            send_unmasked_ws_frame(
                &mut srv2,
                true,
                0x1,
                serde_json::json!({
                    "method": "turn/completed",
                    "params": {"threadId": "thr-re", "turnId": "t-1", "turn": {"id": "t-1", "status": "completed"}}
                })
                .to_string()
                .as_bytes(),
            );
        });

        let mut rec = TelemetryRecorder::default();
        let mut rpc_id = 10u64;
        try_attach_thread(
            &mut ws2,
            &mut rpc_id,
            "thr-re",
            dir.path(),
            &mut rec,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let note = ws2
            .try_read_text(Duration::from_millis(500))
            .unwrap()
            .expect("expected post-reconnect turn/completed after thread/resume");
        assert_eq!(note["method"], "turn/completed");
        srv.join().unwrap();
    }

    #[test]
    fn attach_retries_without_incoming_frame_and_new_thread_marks_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let (mut srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let srv_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // 1. First attach attempt refused
            let _ = srv.read(&mut buf).unwrap();
            send_unmasked_ws_frame(
                &mut srv,
                true,
                0x1,
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "busy"}})
                    .to_string()
                    .as_bytes(),
            );
            // 2. Second attach attempt (no frame in between!) succeeds
            let _ = srv.read(&mut buf).unwrap();
            send_unmasked_ws_frame(
                &mut srv,
                true,
                0x1,
                serde_json::json!({"jsonrpc": "2.0", "id": 2, "result": {"thread": {"id": "thr-r", "turns": []}}})
                    .to_string()
                    .as_bytes(),
            );
        });

        let mut rec = TelemetryRecorder::default();
        rec.observe_frame(
            dir.path(),
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": "thr-r"}}}),
            100,
        );
        let mut rpc_id = 1u64;
        let mut attached = None;
        let mut backoff =
            xmsg::backoff::Backoff::new(Duration::from_millis(10), Duration::from_millis(50));
        let mut next_at = Instant::now();

        step_attach(
            &mut ws,
            &mut rpc_id,
            dir.path(),
            &mut rec,
            &mut attached,
            &mut backoff,
            &mut next_at,
            true,
        );
        assert!(attached.is_none());
        assert_eq!(rec.commit_path_live, Some(false));

        step_attach(
            &mut ws,
            &mut rpc_id,
            dir.path(),
            &mut rec,
            &mut attached,
            &mut backoff,
            &mut next_at,
            true,
        );
        assert_eq!(attached.as_deref(), Some("thr-r"));
        assert_eq!(rec.commit_path_live, Some(true));

        // /new or /clear starts a new root thread -> thread_left=true and commit_path_live=false
        rec.observe_frame(
            dir.path(),
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": "thr-new"}}}),
            200,
        );
        assert!(rec.thread_left);
        assert_eq!(rec.commit_path_live, Some(false));
        srv_thread.join().unwrap();
    }

    #[test]
    fn title_thread_neither_binds_nor_ends_the_worker_thread() {
        // Notification fields as Codex 0.169.1 sends them.
        let title = serde_json::json!({"method": "thread/started", "params": {"thread": {
            "id": "thr-title", "ephemeral": true, "parentThreadId": null,
            "source": "vscode", "threadSource": "thread_title",
        }}});
        let user = |id: &str| {
            serde_json::json!({"method": "thread/started", "params": {"thread": {
                "id": id, "ephemeral": false, "parentThreadId": null,
                "source": "vscode", "threadSource": "user",
            }}})
        };
        let dir = tempfile::tempdir().unwrap();
        let mut rec = TelemetryRecorder::default();

        rec.observe_frame(dir.path(), &title, 100);
        assert_eq!(rec.thread_recorded, None);
        rec.observe_frame(dir.path(), &user("thr-user"), 101);
        assert_eq!(rec.thread_recorded.as_deref(), Some("thr-user"));
        rec.set_commit_path_live(dir.path(), true, 102);

        rec.observe_frame(dir.path(), &title, 103);
        assert!(!rec.thread_left);
        assert_eq!(rec.commit_path_live, Some(true));

        rec.observe_frame(
            dir.path(),
            &serde_json::json!({"method": "turn/started", "params": {"threadId": "thr-title", "turn": {"id": "turn-title"}}}),
            103,
        );
        rec.observe_frame(
            dir.path(),
            &serde_json::json!({"method": "thread/tokenUsage/updated", "params": {"threadId": "thr-title", "turnId": "turn-title", "tokenUsage": {"last": {"totalTokens": 999}}}}),
            103,
        );
        assert_ne!(rec.current_turn_id.as_deref(), Some("turn-title"));
        let raw_tel = std::fs::read_to_string(dir.path().join(TELEMETRY_FILE)).unwrap();
        assert!(!raw_tel.contains("turn-title"));

        rec.observe_frame(dir.path(), &user("thr-new"), 104);
        assert!(rec.thread_left);
        assert_eq!(rec.commit_path_live, Some(false));
    }

    #[test]
    fn arrival_order_batch_keeps_pre_and_post_compaction_occupancy_in_correct_epochs() {
        use crate::{
            capability::{
                ProfileContract, ProtectionReport, ProtectionState, QualificationKey,
                ResolvedDispatch, ReviewMode, TrustProfile,
            },
            control::tests::{config, grant},
            execution::{journal_reports, ExecutionIdentity},
            journal::Journal,
            multiplexer::drain_managed_codex_telemetry,
            protocol::{
                EnvironmentBackend, EnvironmentDescriptor, Harness, Model, MultiplexerKind,
                ResourceBudget, Target, TerminalAttach, Verb, WorkspaceSpec,
            },
        };
        use xmsg::client::session_controls::{
            Command, CommandAction, CommandResult, CompactCommandArgs, Effect, ExecutionRef,
        };

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let runtime = root.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        let db_path = root.join("exec.sqlite");
        let mut cfg = config(
            [
                grant(Verb::Status, "sess-ord", 1),
                grant(Verb::Compact, "sess-ord", 1),
            ]
            .into_iter()
            .collect(),
        );
        cfg.compact_codex_enabled = true;
        cfg.approval = None;
        let mut j = Journal::open(&db_path, &cfg).unwrap();
        let model = Model {
            name: "gpt-5.4".into(),
            provider: "openai".into(),
        };
        let resolved = ResolvedDispatch {
            program_mode: None,
            harness: Harness::Codex,
            model: model.clone(),
            environment: EnvironmentDescriptor {
                id: "env".into(),
                executor: "local".into(),
                host: "cortex".into(),
                backend: EnvironmentBackend::Multiplexer {
                    adapter: MultiplexerKind::Tmux,
                },
                project: "proj".into(),
                profile: "safe".into(),
            },
            profile: ProfileContract {
                mode: TrustProfile::Safe,
                owner_selection_required: false,
                protections: ProtectionReport {
                    hard_denials: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                    approval_checkpoints: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                },
            },
            qualification: QualificationKey {
                pin_id: "codex-0.169.1".into(),
                adapter_version: "0.169.1".into(),
                runtime_version: "0.169.1".into(),
                protocol_version: 1,
                profile: TrustProfile::Safe,
                native_mode: "default".into(),
                review_mode: ReviewMode::ApprovalChannelOnly,
                protocol_schema: "fixture-schema".into(),
                model,
                effective_config_digest: "a".repeat(64),
            },
            workspace: WorkspaceSpec {
                repo_identity: "repo".into(),
                base_revision: "b".repeat(40),
                destination_selector: "owned".into(),
                context_refs: vec![],
                patch_ref: None,
            },
            required_capabilities: vec![],
            budget: ResourceBudget {
                worker_slots: 1,
                reviewer_slots: 0,
                max_wall_ms: 60000,
                max_content_bytes: 1024 * 1024,
                max_prompt_turns: Some(4),
            },
        };
        let id = ExecutionIdentity {
            session_id: "sess-ord".into(),
            generation: 1,
            launch_nonce: "nonce-o".into(),
            protocol_version: 1,
            build_version: "1".into(),
            policy_revision: 1,
        };
        j.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-o','\"dispatch\"','{}',1,'{}',?1,'sess-ord')",
            rusqlite::params![serde_json::to_string(&resolved).unwrap()],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('sess-ord','team',1,NULL,'running','safe')",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES('sess-ord',1,1,?1,'svc','spawn_intent',0,1234)",
            rusqlite::params![serde_json::to_string(&id).unwrap()],
        )
        .unwrap();
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: "xmsg-ord".into(),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        j.record_terminal(&id, &attach, None, None).unwrap();
        j.db.execute(
            "UPDATE executions SET state='running' WHERE session_id='sess-ord' AND generation=1",
            [],
        )
        .unwrap();

        let mut rec = TelemetryRecorder::default();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": "thr-o-1"}}}),
            1000,
        );
        rec.set_commit_path_live(&runtime, true, 1001);
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();

        let sup_sock = crate::supervisor::supervisor_socket(&root.join("rt"), "sess-ord", 1);
        std::fs::create_dir_all(sup_sock.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sup_sock).unwrap();
        let id_srv = id.clone();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let _req: crate::supervisor::SupervisorRequest =
                crate::supervisor::read_frame_until(&stream, deadline).unwrap();
            let hello = crate::supervisor::SupervisorHello {
                identity: id_srv,
                event_cursor: 0,
                diagnostic_pid: std::process::id(),
                stopped: false,
                running: true,
                events: vec![],
                compact_not_written: false,
            };
            crate::supervisor::frame_until(&mut stream, &hello, deadline).unwrap();
        });
        let _rt_guard =
            crate::journal::session_controls::TestRuntimeRootGuard::set(root.join("rt"));
        let principal =
            crate::auth::TrustedPrincipal::fixture_attested("worker", "fixture", "first");
        struct FixedClock(i64);
        impl crate::control::WallClock for FixedClock {
            fn now(&self) -> i64 {
                self.0
            }
        }
        let clock = FixedClock(1005);
        let cmd = Command {
            operation_id: "op-ord".into(),
            action: CommandAction::Compact(Box::new(CompactCommandArgs {
                execution: ExecutionRef {
                    node: cfg.local_host.clone(),
                    session_id: "sess-ord".into(),
                    generation: 1,
                    turn_id: None,
                },
                expected_context_epoch: 1,
                capability_revision: crate::journal::compaction::capability_revision(&cfg),
                reason: "manual".into(),
            })),
        };
        let CommandResult::Prepared(approval) =
            j.prepare_session_control(&principal, cmd, &clock).unwrap()
        else {
            panic!("expected Prepared");
        };
        let CommandResult::Compaction(sub) = j
            .commit_session_control(&principal, approval, &clock)
            .unwrap()
        else {
            panic!("expected Compaction");
        };
        assert_eq!(sub.effect, Effect::Submitted);
        srv.join().unwrap();

        // Single batch: pre-compaction usage (90%), then compaction completion, NO post-compaction usage.
        // Epoch 2 must NOT inherit the pre-compaction 90% sample.
        rec.observe_frame(
            &runtime,
            &serde_json::json!({
                "method": "thread/tokenUsage/updated",
                "params": {
                    "threadId": "thr-o-1",
                    "turnId": "turn-pre",
                    "tokenUsage": {"last": {"totalTokens": 180000}, "modelContextWindow": 200000}
                }
            }),
            1006,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "turn/started", "params": {"threadId": "thr-o-1", "turn": {"id": "turn-c-1", "status": "inProgress"}}}),
            1007,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "item/started", "params": {"threadId": "thr-o-1", "turnId": "turn-c-1", "startedAtMs": 1008, "item": {"id": "cc-o-1", "type": "contextCompaction"}}}),
            1008,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "item/completed", "params": {"threadId": "thr-o-1", "turnId": "turn-c-1", "completedAtMs": 1009, "item": {"id": "cc-o-1", "type": "contextCompaction"}}}),
            1009,
        );
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "turn/completed", "params": {"threadId": "thr-o-1", "turnId": "turn-c-1", "turn": {"id": "turn-c-1", "status": "completed"}}}),
            1010,
        );
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();

        let (st, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-ord".into(),
            },
            1011,
        )
        .unwrap();
        let ctx = st.context.unwrap();
        assert_eq!(ctx.epoch.get(), 2);
        let occ = ctx.occupancy.unwrap();
        assert_eq!(occ.used_tokens, None);
        assert_eq!(
            occ.unsupported_reason.as_deref(),
            Some("post-compaction; awaiting fresh usage")
        );
    }

    #[test]
    fn oversized_recovery_response_marks_unknown_without_retried_loop() {
        let (mut srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(COMPACT_BASELINE_FILE),
            serde_json::to_vec(&serde_json::json!({
                "thread_id": "thr-long",
                "baseline_turn_id": "turn-0",
            }))
            .unwrap(),
        )
        .unwrap();
        let srv_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let _ = srv.read(&mut buf).unwrap();
            // Send an oversized WebSocket frame header (> MAX_WS_TEXT_FRAME_BYTES)
            let over_len = (MAX_WS_TEXT_FRAME_BYTES as u64) + 1;
            let mut hdr = vec![0x81, 127];
            hdr.extend_from_slice(&over_len.to_be_bytes());
            srv.write_all(&hdr).unwrap();
            srv.flush().unwrap();
        });
        let mut rpc_id = 1u64;
        let err = recover_compaction_with_client(
            &mut ws,
            &mut rpc_id,
            "thr-long",
            dir.path(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(matches!(err, SupervisorError::FrameTooLarge { .. }));
        srv_thread.join().unwrap();
    }

    fn read_masked_ws_json(stream: &mut UnixStream) -> serde_json::Value {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).unwrap();
        let len = match hdr[1] & 0x7f {
            126 => {
                let mut b = [0u8; 2];
                stream.read_exact(&mut b).unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                stream.read_exact(&mut b).unwrap();
                u64::from_be_bytes(b) as usize
            }
            n => n as usize,
        };
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).unwrap();
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).unwrap();
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        serde_json::from_slice(&data).unwrap()
    }

    #[test]
    fn recovery_older_than_page_limit_marks_unknown() {
        let (mut srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(COMPACT_BASELINE_FILE),
            serde_json::to_vec(&serde_json::json!({
                "thread_id": "thr-old",
                "baseline_turn_id": "turn-0",
            }))
            .unwrap(),
        )
        .unwrap();
        let srv_thread = std::thread::spawn(move || {
            for page in 0..5 {
                let req = read_masked_ws_json(&mut srv);
                assert_eq!(req["method"], "thread/turns/list");
                let id = req["id"].as_u64().unwrap();
                let turns = if page == 0 {
                    vec![serde_json::json!({
                        "id": "turn-new-cc",
                        "status": "completed",
                        "items": [{"id": "cc-1", "type": "contextCompaction"}]
                    })]
                } else {
                    vec![serde_json::json!({
                        "id": format!("turn-mid-{page}"),
                        "status": "completed",
                        "items": []
                    })]
                };
                let resp = serde_json::json!({
                    "id": id,
                    "result": {
                        "data": turns,
                        "nextCursor": format!("cursor-{}", page + 1)
                    }
                });
                send_unmasked_ws_frame(&mut srv, true, 0x1, resp.to_string().as_bytes());
            }
        });
        let mut rpc_id = 1u64;
        let outcome = recover_compaction_with_client(
            &mut ws,
            &mut rpc_id,
            "thr-old",
            dir.path(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(outcome, RecoveryOutcome::Unknown);
        srv_thread.join().unwrap();
    }

    fn setup_codex_journal_session(
        root: &Path,
        sess_id: &str,
        thread_id: &str,
    ) -> (
        crate::control::OwnerConfig,
        crate::journal::Journal,
        crate::multiplexer::ExecutionIdentity,
        crate::lifecycle::NativeBinding,
    ) {
        use crate::{
            capability::{
                ProfileContract, ProtectionReport, ProtectionState, QualificationKey,
                ResolvedDispatch, ReviewMode, TrustProfile,
            },
            control::tests::grant,
            journal::Journal,
            multiplexer::{drain_managed_codex_telemetry, ExecutionIdentity, TerminalAttach},
            protocol::{
                EnvironmentBackend, EnvironmentDescriptor, Harness, Model, MultiplexerKind,
                ResourceBudget, Verb, WorkspaceSpec,
            },
        };
        // The journal refuses a path through a symlink, as macOS temporary directories have.
        let root = root.canonicalize().unwrap();
        let runtime = root.join("rt");
        std::fs::create_dir_all(&runtime).unwrap();
        let mut cfg = crate::control::tests::config(
            [
                grant(Verb::Status, sess_id, 1),
                grant(Verb::Compact, sess_id, 1),
            ]
            .into_iter()
            .collect(),
        );
        cfg.compact_codex_enabled = true;
        cfg.approval = None;
        let mut j = Journal::open(&root.join("x.db"), &cfg).unwrap();
        let id = ExecutionIdentity {
            session_id: sess_id.into(),
            generation: 1,
            launch_nonce: format!("nonce-{sess_id}"),
            protocol_version: 1,
            build_version: "1".into(),
            policy_revision: 1,
        };
        let model = Model {
            name: "gpt-5.4".into(),
            provider: "openai".into(),
        };
        let resolved = ResolvedDispatch {
            program_mode: None,
            harness: Harness::Codex,
            model: model.clone(),
            environment: EnvironmentDescriptor {
                id: "env".into(),
                executor: "local".into(),
                host: "cortex".into(),
                backend: EnvironmentBackend::Multiplexer {
                    adapter: MultiplexerKind::Tmux,
                },
                project: "proj".into(),
                profile: "safe".into(),
            },
            profile: ProfileContract {
                mode: TrustProfile::Safe,
                owner_selection_required: false,
                protections: ProtectionReport {
                    hard_denials: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                    approval_checkpoints: ProtectionState::Unknown {
                        reason: "test".into(),
                    },
                },
            },
            qualification: QualificationKey {
                pin_id: "codex-0.169.1".into(),
                adapter_version: "0.169.1".into(),
                runtime_version: "0.169.1".into(),
                protocol_version: 1,
                profile: TrustProfile::Safe,
                native_mode: "default".into(),
                review_mode: ReviewMode::ApprovalChannelOnly,
                protocol_schema: "fixture-schema".into(),
                model,
                effective_config_digest: "a".repeat(64),
            },
            workspace: WorkspaceSpec {
                repo_identity: "repo".into(),
                base_revision: "b".repeat(40),
                destination_selector: "owned".into(),
                context_refs: vec![],
                patch_ref: None,
            },
            required_capabilities: vec![],
            budget: ResourceBudget {
                worker_slots: 1,
                reviewer_slots: 0,
                max_wall_ms: 1000,
                max_content_bytes: 1024,
                max_prompt_turns: Some(1),
            },
        };
        j.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-1','\"dispatch\"','{}',1,'{}',?1,?2)",
            rusqlite::params![serde_json::to_string(&resolved).unwrap(), sess_id],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES(?1,'team',1,NULL,'running','safe')",
            rusqlite::params![sess_id],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES(?1,1,1,?2,'svc','spawn_intent',0,1234)",
            rusqlite::params![sess_id, serde_json::to_string(&id).unwrap()],
        )
        .unwrap();
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: format!("xmsg-{sess_id}"),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        j.record_terminal(&id, &attach, None, None).unwrap();
        j.db.execute(
            "UPDATE executions SET state='running' WHERE session_id=?1 AND generation=1",
            rusqlite::params![sess_id],
        )
        .unwrap();
        let mut rec = TelemetryRecorder::default();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": thread_id}}}),
            1000,
        );
        rec.set_commit_path_live(&runtime, true, 1001);
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        let binding = crate::lifecycle::binding(&j.db, &id.session_id, id.generation).unwrap();
        (cfg, j, id, binding)
    }

    #[test]
    fn recovery_without_stored_baseline_marks_unknown() {
        let (_srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        let mut rpc_id = 1u64;
        let outcome = recover_compaction_with_client(
            &mut ws,
            &mut rpc_id,
            "thr-nobase",
            dir.path(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(outcome, RecoveryOutcome::Unknown);

        // Also verify journal-side reconciliation without a stored baseline marks unknown.
        let jdir = tempfile::tempdir().unwrap();
        let (_cfg, mut j, id, binding) =
            setup_codex_journal_session(jdir.path(), "sess-nobase", "thr-nobase");
        let digest = format!("{:064x}", 1u8);
        j.db.execute(
            "INSERT INTO compactions(actor, op, session_id, generation, epoch, digest, review, state)
             VALUES('worker', 'op-nb', ?1, 1, 1, ?2, '{}', 'submitted')",
            rusqlite::params![&id.session_id, &digest],
        )
        .unwrap();
        assert!(
            crate::journal::compaction::history::reconcile_open_codex_from_match(
                &mut j, &binding, 10, "turn-2", "cc-2",
            )
            .unwrap()
            .is_none()
        );
        let state: String =
            j.db.query_row(
                "SELECT state FROM compactions WHERE session_id='sess-nobase' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "unknown");
    }

    #[test]
    fn no_telemetry_line_is_lost_while_the_file_is_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TELEMETRY_FILE);
        let ingest = dir.path().join(INGEST_FILE);
        let line = |n: u64| serde_json::json!({ "n": n });

        // Rotated while a writer is still in the file: nothing is read until its line is there.
        try_append_telemetry_line(dir.path(), &line(1)).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        assert!(lock_telemetry(&writer, true).unwrap());
        assert_eq!(rotated_telemetry(dir.path()).unwrap(), None);
        writeln!(writer, "{}", line(2)).unwrap();
        drop(writer);
        assert_eq!(
            rotated_telemetry(dir.path()).unwrap().unwrap(),
            format!("{}\n{}\n", line(1), line(2))
        );
        std::fs::remove_file(&ingest).unwrap();

        // Rotated and stored while a writer waits for the lock: it must not write to that file.
        try_append_telemetry_line(dir.path(), &line(3)).unwrap();
        let reader = std::fs::File::open(&path).unwrap();
        assert!(lock_telemetry(&reader, true).unwrap());
        let directory = dir.path().to_owned();
        let waiting = std::thread::spawn(move || {
            try_append_telemetry_line(&directory, &serde_json::json!({ "n": 4 })).unwrap();
        });
        std::thread::sleep(Duration::from_millis(200));
        std::fs::rename(&path, &ingest).unwrap();
        std::fs::remove_file(&ingest).unwrap();
        try_append_telemetry_line(dir.path(), &line(5)).unwrap();
        drop(reader);
        waiting.join().unwrap();
        assert_eq!(
            rotated_telemetry(dir.path()).unwrap().unwrap(),
            format!("{}\n{}\n", line(5), line(4))
        );
    }

    #[test]
    fn a_compaction_turn_reports_whether_every_frame_was_seen() {
        let dir = tempfile::tempdir().unwrap();
        let mut rec = TelemetryRecorder {
            thread_recorded: Some("thr".into()),
            ..Default::default()
        };
        let frames = codex_compact_turn_frames("thr", "turn-c", "cc");
        // Attached after the turn began.
        for frame in &frames[2..] {
            rec.observe_frame(dir.path(), frame, 1000);
        }
        assert_eq!(rec.compact_ended.take(), Some(false));
        // An ordinary turn says nothing about a compaction.
        for frame in [&frames[0], &frames[3]] {
            rec.observe_frame(dir.path(), frame, 1000);
        }
        assert_eq!(rec.compact_ended.take(), None);
        // Another thread's turn neither ends nor replaces the worker's.
        let other = codex_compact_turn_frames("child", "turn-x", "cc-x");
        for frame in [
            &frames[0], &other[0], &frames[1], &other[3], &frames[2], &frames[3],
        ] {
            rec.observe_frame(dir.path(), frame, 1000);
        }
        assert_eq!(rec.compact_ended.take(), Some(true));
    }

    /// Prepares and commits one compaction against a mock supervisor, leaving it submitted.
    fn submit_codex_compaction(
        root: &Path,
        cfg: &crate::control::OwnerConfig,
        j: &mut crate::journal::Journal,
        id: &crate::multiplexer::ExecutionIdentity,
    ) {
        use xmsg::client::session_controls::{
            Command, CommandAction, CommandResult, CompactCommandArgs, Effect, ExecutionRef,
        };
        let sup_sock = crate::supervisor::supervisor_socket(&root.join("rt"), &id.session_id, 1);
        std::fs::create_dir_all(sup_sock.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sup_sock).unwrap();
        let id_srv = id.clone();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let _req: crate::supervisor::SupervisorRequest =
                crate::supervisor::read_frame_until(&stream, deadline).unwrap();
            let hello = crate::supervisor::SupervisorHello {
                identity: id_srv,
                event_cursor: 0,
                diagnostic_pid: std::process::id(),
                stopped: false,
                running: true,
                events: vec![],
                compact_not_written: false,
            };
            crate::supervisor::frame_until(&mut stream, &hello, deadline).unwrap();
        });
        let _rt_guard =
            crate::journal::session_controls::TestRuntimeRootGuard::set(root.join("rt"));
        struct FixedClock(i64);
        impl crate::control::WallClock for FixedClock {
            fn now(&self) -> i64 {
                self.0
            }
        }
        let clock = FixedClock(1005);
        let principal =
            crate::auth::TrustedPrincipal::fixture_attested("worker", "fixture", "first");
        let cmd = Command {
            operation_id: "op-open".into(),
            action: CommandAction::Compact(Box::new(CompactCommandArgs {
                execution: ExecutionRef {
                    node: cfg.local_host.clone(),
                    session_id: id.session_id.clone(),
                    generation: 1,
                    turn_id: None,
                },
                expected_context_epoch: 1,
                capability_revision: crate::journal::compaction::capability_revision(cfg),
                reason: "manual".into(),
            })),
        };
        let CommandResult::Prepared(approval) =
            j.prepare_session_control(&principal, cmd, &clock).unwrap()
        else {
            panic!("expected Prepared");
        };
        let CommandResult::Compaction(sub) = j
            .commit_session_control(&principal, approval, &clock)
            .unwrap()
        else {
            panic!("expected Compaction");
        };
        assert_eq!(sub.effect, Effect::Submitted);
        srv.join().unwrap();
    }

    /// Shaped as Codex sends them: each copy of the item has its own times, and the turn has no items.
    fn codex_compact_turn_frames(thread: &str, turn: &str, item: &str) -> [serde_json::Value; 4] {
        [
            serde_json::json!({"method": "turn/started", "params": {"threadId": thread, "turn": {"id": turn, "items": [], "status": "inProgress"}}}),
            serde_json::json!({"method": "item/started", "params": {"threadId": thread, "turnId": turn, "startedAtMs": 1001, "item": {"id": item, "type": "contextCompaction", "startedAtMs": 1001, "completedAtMs": null}}}),
            serde_json::json!({"method": "item/completed", "params": {"threadId": thread, "turnId": turn, "completedAtMs": 1002, "item": {"id": item, "type": "contextCompaction", "startedAtMs": 1001, "completedAtMs": 1002}}}),
            serde_json::json!({"method": "turn/completed", "params": {"threadId": thread, "turn": {"id": turn, "items": [], "status": "completed"}}}),
        ]
    }

    fn compaction_state(j: &crate::journal::Journal, session: &str) -> String {
        j.db.query_row(
            "SELECT state FROM compactions WHERE session_id=?1",
            [session],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// Events captured from the pinned Codex versions, token usage between them included.
    #[test]
    fn captured_codex_compactions_complete() {
        let captured: std::collections::BTreeMap<String, Vec<serde_json::Value>> =
            serde_json::from_str(include_str!("../../fixtures/codex-compaction-turns.json"))
                .unwrap();
        let versions: Vec<&str> = captured.keys().map(String::as_str).collect();
        let pinned: Vec<&str> = crate::journal::compaction::history::CODEX_PINNED_SCHEMAS
            .iter()
            .map(|(version, _, _)| *version)
            .collect();
        assert_eq!(versions, pinned);
        for (version, frames) in captured {
            let jdir = tempfile::tempdir().unwrap();
            let root = jdir.path().canonicalize().unwrap();
            let thread = frames[0]["params"]["threadId"].as_str().unwrap();
            let (cfg, mut j, id, _binding) =
                setup_codex_journal_session(&root, "sess-captured", thread);
            let runtime = root.join("rt");
            submit_codex_compaction(&root, &cfg, &mut j, &id);
            let mut rec = TelemetryRecorder {
                thread_recorded: Some(thread.into()),
                ..Default::default()
            };
            for frame in &frames {
                rec.observe_frame(&runtime, frame, 1000);
                crate::multiplexer::drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
            }
            assert_eq!(
                compaction_state(&j, &id.session_id),
                "completed",
                "{version}"
            );
            assert_eq!(rec.compact_ended.take(), Some(true), "{version}");
        }
    }

    /// Recovery may stop only for a compaction the journal was given and accepts.
    #[test]
    fn recovery_continues_after_an_unusable_compaction_turn() {
        let ended = |frames: &[&serde_json::Value], file_bytes: u64| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join(TELEMETRY_FILE),
                vec![b'x'; usize::try_from(file_bytes).unwrap()],
            )
            .unwrap();
            let mut rec = TelemetryRecorder {
                thread_recorded: Some("thr".into()),
                ..Default::default()
            };
            for frame in frames {
                rec.observe_frame(dir.path(), frame, 1000);
            }
            rec.compact_ended
        };
        let old = codex_compact_turn_frames("thr", "turn-old", "cc-old");
        let new = codex_compact_turn_frames("thr", "turn-new", "cc-new");
        let whole = [&new[0], &new[1], &new[2], &new[3]];
        assert_eq!(ended(&whole, 0), Some(true));
        // The connection dropped after one turn began and came back inside the next.
        assert_eq!(ended(&[&old[0], &new[1], &new[2], &new[3]], 0), Some(false));
        // The file is full, so the line was dropped.
        assert_eq!(ended(&whole, MAX_TELEMETRY_BYTES), Some(false));
        // An ordinary turn that compacted on its own.
        let mut ordinary = new[3].clone();
        ordinary["params"]["turn"]["items"] =
            serde_json::json!([{"id": "m1", "type": "agentMessage"}]);
        assert_eq!(
            ended(&[&new[0], &new[1], &new[2], &ordinary], 0),
            Some(false)
        );
    }

    #[test]
    fn a_recovered_compaction_already_recorded_is_ignored() {
        let jdir = tempfile::tempdir().unwrap();
        let root = jdir.path().canonicalize().unwrap();
        let (cfg, mut j, id, binding) =
            setup_codex_journal_session(&root, "sess-again", "thr-again");
        submit_codex_compaction(&root, &cfg, &mut j, &id);
        crate::journal::compaction::history::record_codex_compact_baseline(
            &mut j,
            &id.session_id,
            1,
            "thr-again",
            None,
        )
        .unwrap();
        let recover = |j: &mut crate::journal::Journal| {
            let position: i64 =
                j.db.query_row(
                    "SELECT cursor + 1 FROM executions WHERE session_id=?1 AND generation=1",
                    [&id.session_id],
                    |r| r.get(0),
                )
                .unwrap();
            crate::journal::compaction::history::reconcile_open_codex_from_match(
                j, &binding, position, "turn-c", "cc-again",
            )
        };
        assert!(recover(&mut j).unwrap().is_some());
        // Stands in for the next operation, open while the first one's recovery line is read.
        j.db.execute("UPDATE compactions SET state='submitted'", [])
            .unwrap();
        assert!(recover(&mut j).unwrap().is_none());
        let replayed = crate::journal::compaction::history::observe_open_codex_compaction(
            &mut j,
            &binding,
            2,
            &codex_compact_turn_frames("thr-again", "turn-c", "cc-again"),
        );
        assert!(replayed.unwrap().is_none());
        assert_eq!(compaction_state(&j, &id.session_id), "submitted");
    }

    /// Histories captured from the pinned Codex versions. In the second, the manual compaction
    /// failed and Codex compacted on its own inside the next ordinary turn.
    #[test]
    fn recovery_matches_only_the_manual_compaction_in_captured_histories() {
        let captured: serde_json::Value = serde_json::from_str(include_str!(
            "../../fixtures/codex-compaction-histories.json"
        ))
        .unwrap();
        for (version, _, _) in crate::journal::compaction::history::CODEX_PINNED_SCHEMAS {
            for case in ["manual", "automatic_after_failed_manual"] {
                let turns = captured[version][case].as_array().unwrap().clone();
                let expected = match case {
                    "manual" => RecoveryOutcome::Matched {
                        turn_id: turns[0]["id"].as_str().unwrap().into(),
                        item_id: turns[0]["items"][0]["id"].as_str().unwrap().into(),
                    },
                    _ => RecoveryOutcome::StillOpen,
                };
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(
                    dir.path().join(COMPACT_BASELINE_FILE),
                    serde_json::json!({"thread_id": "thr", "baseline_turn_id": turns.last().unwrap()["id"]})
                        .to_string(),
                )
                .unwrap();
                let (mut srv, cli) = UnixStream::pair().unwrap();
                let mut client = WsUnixClient {
                    stream: cli,
                    buf: Vec::new(),
                };
                let server = std::thread::spawn(move || {
                    let request = read_masked_ws_json(&mut srv);
                    assert_eq!(request["method"], "thread/turns/list");
                    let reply = serde_json::json!({
                        "id": request["id"],
                        "result": {"data": turns, "nextCursor": null}
                    });
                    send_unmasked_ws_frame(&mut srv, true, 0x1, reply.to_string().as_bytes());
                });
                let outcome = recover_compaction_with_client(
                    &mut client,
                    &mut 1,
                    "thr",
                    dir.path(),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
                server.join().unwrap();
                assert_eq!(outcome, expected, "{version} {case}");
            }
        }
    }

    /// A real compaction takes seconds, and the supervisor drains many times within it.
    #[test]
    fn compaction_completes_when_drained_between_its_frames() {
        let jdir = tempfile::tempdir().unwrap();
        let root = jdir.path().canonicalize().unwrap();
        let (cfg, mut j, id, _binding) =
            setup_codex_journal_session(&root, "sess-split", "thr-split");
        let runtime = root.join("rt");
        submit_codex_compaction(&root, &cfg, &mut j, &id);
        let mut rec = TelemetryRecorder {
            thread_recorded: Some("thr-split".into()),
            ..Default::default()
        };
        for frame in codex_compact_turn_frames("thr-split", "turn-c", "cc-split") {
            rec.observe_frame(&runtime, &frame, 1000);
            crate::multiplexer::drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
        }
        assert_eq!(compaction_state(&j, &id.session_id), "completed");
    }

    #[test]
    fn live_completion_completes_operation_in_unknown_state() {
        let jdir = tempfile::tempdir().unwrap();
        let root = jdir.path().canonicalize().unwrap();
        let (cfg, mut j, id, binding) =
            setup_codex_journal_session(&root, "sess-unk-live", "thr-ul");
        submit_codex_compaction(&root, &cfg, &mut j, &id);

        crate::journal::compaction::history::mark_open_codex_unknown(&mut j, &binding).unwrap();
        let state_before: String =
            j.db.query_row(
                "SELECT state FROM compactions WHERE session_id='sess-unk-live' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state_before, "unknown");
        crate::journal::compaction::history::record_codex_compact_baseline(
            &mut j,
            &id.session_id,
            1,
            "thr-ul",
            Some("turn-base"),
        )
        .unwrap();
        let frames = [
            serde_json::json!({
                "method": "turn/started",
                "params": {"threadId": "thr-ul", "turn": {"id": "turn-after", "status": "inProgress"}}
            }),
            serde_json::json!({
                "method": "item/started",
                "params": {"threadId": "thr-ul", "turnId": "turn-after", "startedAtMs": 1001, "item": {"id": "cc-after", "type": "contextCompaction"}}
            }),
            serde_json::json!({
                "method": "item/completed",
                "params": {"threadId": "thr-ul", "turnId": "turn-after", "completedAtMs": 1002, "item": {"id": "cc-after", "type": "contextCompaction"}}
            }),
            serde_json::json!({
                "method": "turn/completed",
                "params": {"threadId": "thr-ul", "turnId": "turn-after", "turn": {"id": "turn-after", "status": "completed"}}
            }),
        ];
        let pos: i64 =
            j.db.query_row(
                "SELECT cursor + 1 FROM executions WHERE session_id=?1 AND generation=1",
                rusqlite::params![&id.session_id],
                |r| r.get(0),
            )
            .unwrap();
        let done = crate::journal::compaction::history::observe_open_codex_compaction(
            &mut j, &binding, pos, &frames,
        )
        .unwrap();
        assert!(done.is_some());
        let state: String =
            j.db.query_row(
                "SELECT state FROM compactions WHERE session_id='sess-unk-live' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "completed");
    }

    #[test]
    fn caller_deadline_before_start_records_unknown_and_sends_no_compact_start() {
        let (mut srv, cli) = UnixStream::pair().unwrap();
        let mut ws = WsUnixClient {
            stream: cli,
            buf: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        let srv_thread = std::thread::spawn(move || {
            let req = read_masked_ws_json(&mut srv);
            assert_eq!(req["method"], "thread/turns/list");
            let id = req["id"].as_u64().unwrap();
            // Sleep longer than the shared deadline so baseline times out before compact/start.
            std::thread::sleep(Duration::from_millis(300));
            let resp = serde_json::json!({
                "id": id,
                "result": {"data": [{"id": "turn-1"}], "nextCursor": null}
            });
            send_unmasked_ws_frame(&mut srv, true, 0x1, resp.to_string().as_bytes());
        });
        let mut rpc_id = 1u64;
        let deadline = Instant::now() + Duration::from_millis(50);
        let res = fetch_and_record_compaction_baseline(
            &mut ws,
            &mut rpc_id,
            "thr-dl",
            dir.path(),
            deadline,
        );
        assert!(res.is_err());
        assert!(Instant::now() >= deadline);
        // No COMPACT_BASELINE_FILE or compact/start was written.
        assert!(!dir.path().join(COMPACT_BASELINE_FILE).exists());
        srv_thread.join().unwrap();
    }

    #[test]
    fn control_compact_deadline_expired_late_accept_sends_no_compact_start() {
        let jdir = tempfile::tempdir().unwrap();
        let root = jdir.path().canonicalize().unwrap();
        let (_cfg, mut j, id, _binding) =
            setup_codex_journal_session(&root, "sess-late", "thr-late");
        let rt = root.join("rt");
        let compact_sock = rt.join(COMPACT_SOCKET);
        let listener = std::os::unix::net::UnixListener::bind(&compact_sock).unwrap();
        let compact_start_sent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let compact_start_flag = compact_start_sent.clone();
        let accept_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Simulate the managed process being busy (e.g. in a recovery read) longer than control()'s budget.
            std::thread::sleep(Duration::from_millis(2600));
            let req = read_compact_socket_request(&mut stream).unwrap();
            let CompactSocketRequest::Compact {
                deadline_mono_ms, ..
            } = req;
            let remaining = deadline_mono_ms
                .map(|dl| Duration::from_millis(dl.saturating_sub(now_monotonic_ms())))
                .unwrap_or(Duration::ZERO);
            if remaining.is_zero() {
                let _ = writeln!(
                    stream,
                    "{}",
                    serde_json::json!({"ack": false, "reason": "not_written"})
                );
            } else {
                compact_start_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = writeln!(stream, "{}", serde_json::json!({"ack": true}));
            }
        });

        let (mut cli_stream, srv_stream) = UnixStream::pair().unwrap();
        let req = crate::supervisor::SupervisorRequest::Compact {
            identity: id.clone(),
            thread_id: "thr-late".into(),
            digest: format!("{:064x}", 9u8),
        };
        crate::supervisor::frame_until(
            &mut cli_stream,
            &req,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let attach = crate::multiplexer::TerminalAttach {
            kind: crate::protocol::MultiplexerKind::Tmux,
            session: "xmsg-sess-late".into(),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        let adapter = crate::multiplexer::adapter(&crate::runtime_config::MultiplexerConfig {
            adapter: crate::protocol::MultiplexerKind::Tmux,
            session_prefix: "xmsg".into(),
            executable: crate::runtime_config::PinnedExecutable {
                path: PathBuf::from("/bin/true"),
                sha256: "0".repeat(64),
            },
            socket: None,
            session: None,
            workspace: None,
            systemd_run: None,
            observe_pane: false,
        })
        .unwrap();
        let res = crate::multiplexer::control(
            &mut j,
            &id,
            adapter.as_ref(),
            &attach,
            &rt,
            srv_stream,
            Instant::now() + Duration::from_secs(2),
        );
        // Either control() timed out reading from compact_sock or received not_written; either way no compact/start was sent.
        let _ = res;
        accept_thread.join().unwrap();
        assert!(!compact_start_sent.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn baseline_refused_records_not_written_and_ignores_automatic_compaction() {
        use xmsg::client::session_controls::{
            Command, CommandAction, CommandResult, CompactCommandArgs, Effect, ExecutionRef,
        };
        let jdir = tempfile::tempdir().unwrap();
        let root = jdir.path().canonicalize().unwrap();
        let (cfg, mut j, id, binding) = setup_codex_journal_session(&root, "sess-nw", "thr-nw");
        let sup_sock = crate::supervisor::supervisor_socket(&root.join("rt"), "sess-nw", 1);
        std::fs::create_dir_all(sup_sock.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sup_sock).unwrap();
        let id_srv = id.clone();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let _req: crate::supervisor::SupervisorRequest =
                crate::supervisor::read_frame_until(&stream, deadline).unwrap();
            let hello = crate::supervisor::SupervisorHello {
                identity: id_srv,
                event_cursor: 0,
                diagnostic_pid: std::process::id(),
                stopped: false,
                running: true,
                events: vec![],
                compact_not_written: true,
            };
            crate::supervisor::frame_until(&mut stream, &hello, deadline).unwrap();
        });
        let _rt_guard =
            crate::journal::session_controls::TestRuntimeRootGuard::set(root.join("rt"));
        struct FixedClock(i64);
        impl crate::control::WallClock for FixedClock {
            fn now(&self) -> i64 {
                self.0
            }
        }
        let clock = FixedClock(1005);
        let principal =
            crate::auth::TrustedPrincipal::fixture_attested("worker", "fixture", "first");
        let cmd = Command {
            operation_id: "op-nw".into(),
            action: CommandAction::Compact(Box::new(CompactCommandArgs {
                execution: ExecutionRef {
                    node: cfg.local_host.clone(),
                    session_id: "sess-nw".into(),
                    generation: 1,
                    turn_id: None,
                },
                expected_context_epoch: 1,
                capability_revision: crate::journal::compaction::capability_revision(&cfg),
                reason: "manual".into(),
            })),
        };
        let CommandResult::Prepared(approval) =
            j.prepare_session_control(&principal, cmd, &clock).unwrap()
        else {
            panic!("expected Prepared");
        };
        let CommandResult::Compaction(receipt) = j
            .commit_session_control(&principal, approval, &clock)
            .unwrap()
        else {
            panic!("expected Compaction");
        };
        assert_eq!(receipt.effect, Effect::Refused);
        srv.join().unwrap();

        let state_before: String =
            j.db.query_row(
                "SELECT state FROM compactions WHERE session_id='sess-nw' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state_before, "not_written");

        // Now an automatic compaction completes on the thread: the not_written operation must NOT complete.
        let pos: i64 =
            j.db.query_row(
                "SELECT cursor + 1 FROM executions WHERE session_id='sess-nw' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let auto_frames = [
            serde_json::json!({
                "method": "turn/started",
                "params": {"threadId": "thr-nw", "turn": {"id": "turn-auto-2", "status": "inProgress"}}
            }),
            serde_json::json!({
                "method": "item/started",
                "params": {"threadId": "thr-nw", "turnId": "turn-auto-2", "startedAtMs": 1006, "item": {"id": "cc-auto-2", "type": "contextCompaction"}}
            }),
            serde_json::json!({
                "method": "item/completed",
                "params": {"threadId": "thr-nw", "turnId": "turn-auto-2", "completedAtMs": 1007, "item": {"id": "cc-auto-2", "type": "contextCompaction"}}
            }),
            serde_json::json!({
                "method": "turn/completed",
                "params": {"threadId": "thr-nw", "turnId": "turn-auto-2", "turn": {"id": "turn-auto-2", "status": "completed"}}
            }),
        ];
        assert!(
            crate::journal::compaction::history::observe_open_codex_compaction(
                &mut j,
                &binding,
                pos,
                &auto_frames,
            )
            .unwrap()
            .is_none()
        );
        let state_after: String =
            j.db.query_row(
                "SELECT state FROM compactions WHERE session_id='sess-nw' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state_after, "not_written");
    }

    #[test]
    fn managed_codex_forwards_herdr_env_only_with_exit_status_path() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        const BUDGET_MS: u64 = 60_000;

        if std::env::var_os("XMSG_TEST_HERDR_ENV_CHILD").as_deref()
            != Some(std::ffi::OsStr::new("1"))
        {
            // Captured: the census reads this suite's output, and a second result line would not match.
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "multiplexer::managed_codex::tests::managed_codex_forwards_herdr_env_only_with_exit_status_path",
                ])
                .env("XMSG_TEST_HERDR_ENV_CHILD", "1")
                .env("HERDR_SESSION", "mc-herdr-sess")
                .env("HERDR_SOCKET_PATH", "/tmp/mc-herdr.sock")
                .output()
                .unwrap();
            assert!(child.status.success(), "{child:?}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let py = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|p| p.join("python3"))
            .find(|p| p.is_file())
            .unwrap();
        let dump_herdr = dir.path().join("herdr-env.txt");
        let dump_tmux = dir.path().join("tmux-env.txt");
        let prog = dir.path().join("fake-codex.sh");
        std::fs::write(
            &prog,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"app-server\" ]; then\n  exec {} -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1][7:]); s.listen(1); c,_=s.accept(); c.sendall(b\"refused\\r\\n\\r\\n\"); time.sleep(600)' \"$3\"\nfi\nprintf '%s\\n%s\\n' \"HERDR_SESSION=${{HERDR_SESSION:-}}\" \"HERDR_SOCKET_PATH=${{HERDR_SOCKET_PATH:-}}\" > \"$DUMP_OUT\"\nexit 0\n",
                py.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o700)).unwrap();
        let program = crate::runtime_config::PinnedExecutable {
            path: prog.clone(),
            sha256: hex::encode(Sha256::digest(std::fs::read(&prog).unwrap())),
        };
        let make_handoff =
            |dump: &std::path::Path, exit_status_path: Option<PathBuf>| TerminalExec {
                program: program.clone(),
                arguments: Vec::new(),
                workspace: dir.path().to_path_buf(),
                environment: vec![
                    ("DUMP_OUT".into(), dump.to_string_lossy().into_owned()),
                    (
                        "XMSG_EXECUTOR_LAUNCH".into(),
                        "0123456789abcdef0123456789abcdef".into(),
                    ),
                ],
                managed_codex_timeout_ms: Some(BUDGET_MS),
                managed_codex_supervisor_pid: None,
                managed_codex_supervisor_start: None,
                exit_status_path,
                terminal_nonce: None,
                go_path: None,
                go_nonce: None,
                go_timeout_ms: None,
            };
        let dir_h = dir.path().join("h");
        let dir_t = dir.path().join("t");
        std::fs::create_dir_all(&dir_h).unwrap();
        std::fs::create_dir_all(&dir_t).unwrap();
        std::fs::set_permissions(&dir_h, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&dir_t, std::fs::Permissions::from_mode(0o700)).unwrap();
        let herdr = run(
            make_handoff(&dump_herdr, Some(dir_h.join("terminal-exit-status"))),
            &dir_h,
            BUDGET_MS,
        );
        assert!(matches!(herdr, Ok(0)), "{herdr:?}");
        let tmux = run(make_handoff(&dump_tmux, None), &dir_t, BUDGET_MS);
        assert!(matches!(tmux, Ok(0)), "{tmux:?}");
        let herdr_env = std::fs::read_to_string(&dump_herdr).unwrap();
        assert!(
            herdr_env.contains("HERDR_SESSION=mc-herdr-sess"),
            "{herdr_env}"
        );
        assert!(
            herdr_env.contains("HERDR_SOCKET_PATH=/tmp/mc-herdr.sock"),
            "{herdr_env}"
        );
        let tmux_env = std::fs::read_to_string(&dump_tmux).unwrap();
        assert!(!tmux_env.contains("mc-herdr"), "{tmux_env}");
    }
}

#[cfg(test)]
#[path = "../../tests/support/codex_compact.rs"]
pub(crate) mod compact_mock;
