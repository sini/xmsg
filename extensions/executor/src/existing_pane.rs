//! Read-only pane view and owner settings for owner-started sessions in herdr.
use crate::{
    control::ErrorCode,
    journal::{self, metadata_error, Journal},
    multiplexer::herdr_rpc,
    pane_view::{encode, project, MAX_ROWS},
    supervisor::process_start,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io::{ErrorKind, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

pub(crate) const MAX_EXISTING_PANE_OVERRIDES: usize = 4096;
const MAX_HERDR_SOCKETS: usize = 16;
const MAX_PANES_PER_SOCKET: usize = 100;
const RPC_BUDGET: Duration = Duration::from_millis(250);
const DISCOVERY_BUDGET: Duration = Duration::from_millis(1000);
const DAEMON_READ_BUDGET: Duration = Duration::from_millis(750);
const CONNECT_BUDGET: Duration = Duration::from_millis(200);
const MAX_DAEMON_HTTP_BYTES: usize = 4 * 1024 * 1024;
const DISCOVERY_WORKERS: usize = 8;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS existing_pane_settings(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    all_enabled INTEGER NOT NULL CHECK(all_enabled IN(0,1)),
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL
);
INSERT OR IGNORE INTO existing_pane_settings VALUES(1, 0, 0, '');
CREATE TABLE IF NOT EXISTS existing_pane_overrides(
    session_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK(mode IN('on','off')),
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS existing_pane_stop_requests(
    actor TEXT NOT NULL,
    request_id TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pid INTEGER,
    start_time TEXT,
    state TEXT NOT NULL,
    reply_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(actor, request_id)
);
CREATE TABLE IF NOT EXISTS existing_pane_stop_confirmations(
    token TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    start_time TEXT NOT NULL,
    reason TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OverrideMode {
    On,
    Off,
    Unset,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct EffectivePolicy {
    pub(crate) enabled: bool,
    pub(crate) all_enabled: bool,
    pub(crate) session_override: Option<String>,
    pub(crate) unlocked_by: Option<String>,
}

pub(crate) fn get_policy(
    db: &Connection,
    session_id: Option<&str>,
) -> Result<EffectivePolicy, ErrorCode> {
    let all_enabled: bool = db
        .query_row(
            "SELECT all_enabled FROM existing_pane_settings WHERE singleton=1",
            [],
            |row| Ok(row.get::<_, i64>(0)? != 0),
        )
        .optional()
        .map_err(metadata_error)?
        .unwrap_or(false);
    let session_override: Option<String> = match session_id {
        Some(id) => db
            .query_row(
                "SELECT mode FROM existing_pane_overrides WHERE session_id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(metadata_error)?,
        None => None,
    };
    let (enabled, unlocked_by) = match session_override.as_deref() {
        Some("off") => (false, None),
        Some("on") => (true, Some("this_session".to_owned())),
        _ if all_enabled => (true, Some("all_sessions".to_owned())),
        _ => (false, None),
    };
    Ok(EffectivePolicy {
        enabled,
        all_enabled,
        session_override,
        unlocked_by,
    })
}

pub(crate) fn set_all(
    journal: &mut Journal,
    enabled: bool,
    actor: &str,
    request_id: &str,
    now: i64,
) -> Result<EffectivePolicy, ErrorCode> {
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    tx.execute(
        "INSERT INTO existing_pane_settings(singleton,all_enabled,updated_at,updated_by) VALUES(1,?1,?2,?3)
         ON CONFLICT(singleton) DO UPDATE SET all_enabled=excluded.all_enabled,updated_at=excluded.updated_at,updated_by=excluded.updated_by",
        params![i64::from(enabled), now, actor],
    )
    .map_err(metadata_error)?;
    let event = if enabled {
        "existing_pane_all:on"
    } else {
        "existing_pane_all:off"
    };
    journal::audit(&tx, actor, request_id, event, now)?;
    tx.commit().map_err(metadata_error)?;
    if !enabled {
        clear_cache_all();
    }
    get_policy(&journal.db, None)
}

pub(crate) fn set_session(
    journal: &mut Journal,
    session_id: &str,
    mode: OverrideMode,
    actor: &str,
    request_id: &str,
    now: i64,
) -> Result<EffectivePolicy, ErrorCode> {
    if session_id.is_empty() || session_id.len() > 256 || session_id.chars().any(char::is_control) {
        return Err(ErrorCode::MalformedFrame);
    }
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    match mode {
        OverrideMode::Unset => {
            tx.execute(
                "DELETE FROM existing_pane_overrides WHERE session_id=?1",
                [session_id],
            )
            .map_err(metadata_error)?;
        }
        OverrideMode::On | OverrideMode::Off => {
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM existing_pane_overrides WHERE session_id=?1)",
                    [session_id],
                    |row| row.get(0),
                )
                .map_err(metadata_error)?;
            if !exists {
                let count: i64 = tx
                    .query_row("SELECT COUNT(*) FROM existing_pane_overrides", [], |row| {
                        row.get(0)
                    })
                    .map_err(metadata_error)?;
                if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_EXISTING_PANE_OVERRIDES {
                    return Err(ErrorCode::ResourceLimit);
                }
            }
            let mode_str = if mode == OverrideMode::On {
                "on"
            } else {
                "off"
            };
            tx.execute(
                "INSERT INTO existing_pane_overrides(session_id,mode,updated_at,updated_by) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(session_id) DO UPDATE SET mode=excluded.mode,updated_at=excluded.updated_at,updated_by=excluded.updated_by",
                params![session_id, mode_str, now, actor],
            )
            .map_err(metadata_error)?;
        }
    }
    let label = match mode {
        OverrideMode::On => "on",
        OverrideMode::Off => "off",
        OverrideMode::Unset => "unset",
    };
    journal::audit(
        &tx,
        actor,
        request_id,
        &format!("existing_pane_session:{session_id}:{label}"),
        now,
    )?;
    tx.commit().map_err(metadata_error)?;
    if matches!(mode, OverrideMode::Off | OverrideMode::Unset) {
        clear_cache_session(session_id);
    }
    get_policy(&journal.db, Some(session_id))
}

/// Validates a herdr socket and its two ancestor directories without loosening `unix::private_parent`.
/// Real `~/.config/herdr` and `~/.config/herdr/sessions` directories are mode `0755`.
pub(crate) fn herdr_socket_stamp(socket: &Path, uid: u32) -> Result<(u64, u64), ErrorCode> {
    let parent = socket.parent().ok_or(ErrorCode::InvalidConfiguration)?;
    let grandparent = parent.parent().ok_or(ErrorCode::InvalidConfiguration)?;
    for dir in [parent, grandparent] {
        let meta = std::fs::symlink_metadata(dir).map_err(|_| ErrorCode::InvalidConfiguration)?;
        if !meta.is_dir() || meta.uid() != uid || (meta.mode() & 0o022) != 0 {
            return Err(ErrorCode::InvalidConfiguration);
        }
    }
    let meta = std::fs::symlink_metadata(socket).map_err(|_| ErrorCode::NotSupported)?;
    if !meta.file_type().is_socket() || meta.uid() != uid || (meta.mode() & 0o777) != 0o600 {
        return Err(ErrorCode::NotSupported);
    }
    Ok((meta.dev(), meta.ino()))
}

pub(crate) fn discover_herdr_sockets() -> Vec<PathBuf> {
    let cfg_dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        });
    let Some(cfg_dir) = cfg_dir else {
        return Vec::new();
    };
    let herdr_dir = cfg_dir.join("herdr");
    let mut out = Vec::new();
    let default_sock = herdr_dir.join("herdr.sock");
    if default_sock.exists()
        && crate::multiplexer::connect_unix_before(&default_sock, Instant::now() + CONNECT_BUDGET)
            .is_ok()
    {
        out.push(default_sock);
    }
    if let Ok(entries) = std::fs::read_dir(herdr_dir.join("sessions")) {
        for entry in entries.flatten() {
            if out.len() > MAX_HERDR_SOCKETS {
                break;
            }
            let sock = entry.path().join("herdr.sock");
            if sock.exists()
                && crate::multiplexer::connect_unix_before(&sock, Instant::now() + CONNECT_BUDGET)
                    .is_ok()
            {
                out.push(sock);
            }
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    session_id: String,
    pid: u32,
    start_time: String,
}

#[derive(Clone, Debug)]
struct CachedPane {
    socket: PathBuf,
    stamp: (u64, u64),
    pane_id: String,
}

static PANE_CACHE: OnceLock<Mutex<HashMap<CacheKey, CachedPane>>> = OnceLock::new();

fn pane_cache() -> &'static Mutex<HashMap<CacheKey, CachedPane>> {
    PANE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn clear_cache_all() {
    if let Ok(mut cache) = pane_cache().lock() {
        cache.clear();
    }
}

pub(crate) fn clear_cache_session(session_id: &str) {
    if let Ok(mut cache) = pane_cache().lock() {
        cache.retain(|k, _| k.session_id != session_id);
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DaemonSessionInfo {
    pub(crate) pid: u32,
    pub(crate) start_time: String,
    pub(crate) shared_pid_count: usize,
    pub(crate) activity_state: String,
}

#[derive(Deserialize)]
struct DaemonSnapshot {
    recipients: Vec<DaemonRecipient>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct DaemonRecipient {
    address: String,
    process_liveness: Option<DaemonLiveness>,
}

#[derive(Deserialize)]
struct DaemonLiveness {
    pid: Option<u32>,
    start_time: Option<String>,
    shared_pid_count: Option<usize>,
    #[serde(default)]
    activity_state: Option<String>,
}

pub(crate) fn exchange_lifecycle<T: serde::de::DeserializeOwned>(
    socket: &Path,
    req: &serde_json::Value,
) -> Result<T, ErrorCode> {
    exchange_lifecycle_with_timeout(socket, req, DAEMON_READ_BUDGET)
}

pub(crate) fn exchange_lifecycle_with_timeout<T: serde::de::DeserializeOwned>(
    socket: &Path,
    req: &serde_json::Value,
    timeout: Duration,
) -> Result<T, ErrorCode> {
    use std::io::{BufRead, BufReader};
    let mut stream = UnixStream::connect(socket).map_err(|_| ErrorCode::SocketUnavailable)?;
    let mut io = crate::supervisor::DeadlineIo::new(&mut stream, Instant::now() + timeout)
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let mut line = serde_json::to_vec(req).map_err(|_| ErrorCode::MalformedFrame)?;
    line.push(b'\n');
    io.write_all(&line)
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let mut resp = String::new();
    let n = BufReader::new(io)
        .read_line(&mut resp)
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    if n == 0 {
        return Err(ErrorCode::SocketUnavailable);
    }
    match serde_json::from_str::<crate::unix::WireReply<T>>(&resp)
        .map_err(|_| ErrorCode::MalformedFrame)?
    {
        crate::unix::WireReply::Ok { result } => Ok(result),
        crate::unix::WireReply::Error { code } => Err(code),
    }
}

fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
            out.push(char::from_digit((b & 0x0f) as u32, 16).unwrap_or('0'));
        }
    }
    out
}

pub(crate) fn query_daemon_session(
    list_socket: &Path,
    session_id: &str,
) -> Result<DaemonSessionInfo, ErrorCode> {
    let deadline = Instant::now() + DAEMON_READ_BUDGET;
    let mut stream =
        crate::multiplexer::connect_unix_before(list_socket, deadline).map_err(|e| match e {
            ErrorCode::DeadlineExpired => ErrorCode::DeadlineExpired,
            _ => ErrorCode::SocketUnavailable,
        })?;
    let mut io = crate::supervisor::DeadlineIo::new(&mut stream, deadline)
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let encoded_id = percent_encode_query(session_id);
    let req = format!(
        "GET /v1/recipients?read_only=true&liveness=true&kind=instance&id={encoded_id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    io.write_all(req.as_bytes()).map_err(|e| {
        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            ErrorCode::DeadlineExpired
        } else {
            ErrorCode::SocketUnavailable
        }
    })?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match io.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_DAEMON_HTTP_BYTES {
                    return Err(ErrorCode::ResourceLimit);
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ErrorCode::DeadlineExpired);
            }
            Err(_) => return Err(ErrorCode::SocketUnavailable),
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ErrorCode::MalformedFrame)?;
    let status_line = std::str::from_utf8(&raw[..split])
        .ok()
        .and_then(|h| h.lines().next())
        .unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(ErrorCode::SocketUnavailable);
    }
    let body = &raw[split + 4..];
    let snap: DaemonSnapshot =
        serde_json::from_slice(body).map_err(|_| ErrorCode::MalformedFrame)?;
    if snap.truncated {
        return Err(ErrorCode::SearchIncomplete);
    }
    let found = snap
        .recipients
        .into_iter()
        .find(|r| {
            let short = r
                .address
                .rsplit_once('@')
                .map_or(r.address.as_str(), |(id, _)| id);
            short == session_id || r.address == session_id
        })
        .ok_or(ErrorCode::NotFound)?;
    let live = found.process_liveness.ok_or(ErrorCode::UnknownTarget)?;
    let pid = live
        .pid
        .filter(|&p| p > 0)
        .ok_or(ErrorCode::UnknownTarget)?;
    let start_time = live
        .start_time
        .filter(|s| !s.is_empty() && s != "0")
        .ok_or(ErrorCode::UnknownTarget)?;
    // Absent shared_pid_count is treated as unknown (never 1).
    let shared_pid_count = live.shared_pid_count.ok_or(ErrorCode::NotSupported)?;
    if shared_pid_count != 1 {
        return Err(ErrorCode::NotSupported);
    }
    Ok(DaemonSessionInfo {
        pid,
        start_time,
        shared_pid_count,
        activity_state: live.activity_state.unwrap_or_else(|| "unknown".to_string()),
    })
}

fn start_time_matches(expected: &str, actual: u64) -> bool {
    if expected.parse::<u64>() == Ok(actual) {
        return true;
    }
    // Claude claim start tokens may carry boot-id or suffix metadata around the tick count.
    expected
        .split(|c: char| !c.is_ascii_digit())
        .any(|part| !part.is_empty() && part.parse::<u64>() == Ok(actual))
}

fn verify_pane_process(
    socket: &Path,
    pane_id: &str,
    pid: u32,
    expected_start: &str,
    deadline: Instant,
) -> Result<bool, ErrorCode> {
    verify_pane_process_detail(socket, pane_id, pid, expected_start, deadline)
        .map(|shell| shell.is_some())
}

fn verify_pane_process_detail(
    socket: &Path,
    pane_id: &str,
    pid: u32,
    expected_start: &str,
    deadline: Instant,
) -> Result<Option<Option<u32>>, ErrorCode> {
    let info = herdr_rpc(
        socket,
        "pane.process_info",
        serde_json::json!({ "pane_id": pane_id }),
        deadline,
    )?;
    let pi = &info["process_info"];
    let shell_pid = pi["shell_pid"].as_u64().and_then(|v| u32::try_from(v).ok());
    let in_fg = pi["foreground_processes"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|p| p["pid"].as_u64().and_then(|v| u32::try_from(v).ok()) == Some(pid))
    });
    if !in_fg && shell_pid != Some(pid) {
        return Ok(None);
    }
    let Some(actual_start) = process_start(pid) else {
        return Ok(None);
    };
    if start_time_matches(expected_start, actual_start) {
        Ok(Some(shell_pid))
    } else {
        Ok(None)
    }
}

fn scan_socket_for_pane(
    socket: &Path,
    uid: u32,
    pid: u32,
    expected_start: &str,
    deadline: Instant,
) -> Result<Option<(CachedPane, usize)>, ErrorCode> {
    let stamp = herdr_socket_stamp(socket, uid)?;
    let list_deadline = deadline.min(Instant::now() + RPC_BUDGET);
    let list = herdr_rpc(socket, "pane.list", serde_json::json!({}), list_deadline)?;
    let all_panes: Vec<String> = list["panes"]
        .as_array()
        .ok_or(ErrorCode::MalformedFrame)?
        .iter()
        .filter_map(|p| p["pane_id"].as_str().map(str::to_owned))
        .collect();
    let panes_truncated = all_panes.len() > MAX_PANES_PER_SOCKET;
    let panes: Vec<String> = all_panes.into_iter().take(MAX_PANES_PER_SOCKET).collect();
    if panes.is_empty() {
        return Ok(None);
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let matches = Mutex::new(Vec::new());
    let saw_timeout = std::sync::atomic::AtomicBool::new(false);
    let saw_incomplete = std::sync::atomic::AtomicBool::new(panes_truncated);
    let workers = panes.len().min(DISCOVERY_WORKERS);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if Instant::now() >= deadline {
                    saw_timeout.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(pane_id) = panes.get(idx) else {
                    break;
                };
                let rpc_deadline = deadline.min(Instant::now() + RPC_BUDGET);
                match verify_pane_process(socket, pane_id, pid, expected_start, rpc_deadline) {
                    Ok(true) => {
                        if let Ok(mut m) = matches.lock() {
                            m.push(pane_id.clone());
                        }
                    }
                    Ok(false) => {}
                    Err(ErrorCode::DeadlineExpired) => {
                        saw_timeout.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(_) => {
                        saw_incomplete.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
        }
    });
    let found = matches.into_inner().map_err(|_| ErrorCode::Storage)?;
    if found.len() > 1 {
        return Err(ErrorCode::StaleGeneration);
    }
    if let Some(pane_id) = found.into_iter().next() {
        return Ok(Some((
            CachedPane {
                socket: socket.to_path_buf(),
                stamp,
                pane_id,
            },
            panes.len(),
        )));
    }
    if saw_timeout.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(ErrorCode::DeadlineExpired);
    }
    if saw_incomplete.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(ErrorCode::SearchIncomplete);
    }
    Ok(None)
}

fn tail_last_lines(text: &str, max_lines: usize) -> (&str, bool) {
    if max_lines == 0 {
        return ("", !text.is_empty());
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let mut seen = 0usize;
    for (idx, _) in trimmed.rmatch_indices('\n') {
        seen += 1;
        if seen == max_lines {
            return (&text[idx + 1..], true);
        }
    }
    (text, false)
}

pub(crate) fn read_pane_from_sockets(
    journal_path: &Path,
    session_id: &str,
    info: &DaemonSessionInfo,
    actor: &str,
    request_id: &str,
    now: i64,
    sockets: &[PathBuf],
) -> Result<(Vec<u8>, String), ErrorCode> {
    let mut journal = Journal::open_existing(journal_path)?;
    let policy = get_policy(&journal.db, Some(session_id))?;
    if !policy.enabled {
        return Err(ErrorCode::GrantDenied);
    }
    let unlocked_by = policy.unlocked_by.unwrap_or_else(|| "all_sessions".into());
    if info.shared_pid_count != 1 {
        return Err(ErrorCode::NotSupported);
    }
    {
        let tx = journal
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        journal::audit(&tx, actor, request_id, "existing_pane_view_intent", now)?;
        tx.commit().map_err(metadata_error)?;
    }

    let uid = xmsg::client::current_uid();
    let cache_key = CacheKey {
        session_id: session_id.to_owned(),
        pid: info.pid,
        start_time: info.start_time.clone(),
    };
    let deadline = Instant::now() + DISCOVERY_BUDGET;

    let mut target: Option<CachedPane> = pane_cache()
        .lock()
        .ok()
        .and_then(|c| c.get(&cache_key).cloned());
    if let Some(cached) = &target {
        let valid_cached = herdr_socket_stamp(&cached.socket, uid).ok() == Some(cached.stamp)
            && verify_pane_process(
                &cached.socket,
                &cached.pane_id,
                info.pid,
                &info.start_time,
                deadline.min(Instant::now() + RPC_BUDGET),
            )
            .unwrap_or(false);
        if !valid_cached {
            clear_cache_session(session_id);
            target = None;
        }
    }

    let matched = if let Some(cached) = target {
        cached
    } else {
        let mut seen_stamps = HashSet::new();
        let mut found_matches = Vec::new();
        let mut saw_timeout = false;
        let mut saw_incomplete = sockets.len() > MAX_HERDR_SOCKETS;
        for sock in sockets.iter().take(MAX_HERDR_SOCKETS) {
            if Instant::now() >= deadline {
                saw_timeout = true;
                break;
            }
            let Ok(stamp) = herdr_socket_stamp(sock, uid) else {
                continue;
            };
            if !seen_stamps.insert(stamp) {
                continue;
            }
            match scan_socket_for_pane(sock, uid, info.pid, &info.start_time, deadline) {
                Ok(Some((pane, _))) => found_matches.push(pane),
                Ok(None) => {}
                Err(ErrorCode::StaleGeneration) => return Err(ErrorCode::StaleGeneration),
                Err(ErrorCode::DeadlineExpired) => saw_timeout = true,
                Err(_) => saw_incomplete = true,
            }
        }
        if found_matches.len() > 1 {
            return Err(ErrorCode::StaleGeneration);
        }
        let Some(chosen) = found_matches.into_iter().next() else {
            return Err(if saw_timeout {
                ErrorCode::DeadlineExpired
            } else if saw_incomplete {
                ErrorCode::SearchIncomplete
            } else {
                ErrorCode::NotFound
            });
        };
        if get_policy(&journal.db, Some(session_id))?.enabled {
            if let Ok(mut cache) = pane_cache().lock() {
                cache.insert(cache_key.clone(), chosen.clone());
            }
        }
        chosen
    };

    let read_result = (|| -> Result<Vec<u8>, ErrorCode> {
        let before = verify_pane_process(
            &matched.socket,
            &matched.pane_id,
            info.pid,
            &info.start_time,
            deadline.min(Instant::now() + RPC_BUDGET),
        )?;
        if !before {
            return Err(ErrorCode::StaleGeneration);
        }
        let res = herdr_rpc(
            &matched.socket,
            "pane.read",
            serde_json::json!({ "pane_id": matched.pane_id, "source": "visible" }),
            deadline.min(Instant::now() + RPC_BUDGET),
        )?;
        let text = res["read"]["text"]
            .as_str()
            .ok_or(ErrorCode::MalformedFrame)?;
        let list = herdr_rpc(
            &matched.socket,
            "pane.list",
            serde_json::json!({}),
            deadline.min(Instant::now() + RPC_BUDGET),
        )?;
        let rows = list["panes"]
            .as_array()
            .and_then(|panes| {
                panes
                    .iter()
                    .find(|p| p["pane_id"].as_str() == Some(matched.pane_id.as_str()))
            })
            .and_then(|p| p["scroll"]["viewport_rows"].as_u64())
            .and_then(|r| usize::try_from(r).ok())
            .filter(|&r| r >= 1)
            .map(|r| r.min(MAX_ROWS))
            .unwrap_or(MAX_ROWS);
        let after = verify_pane_process(
            &matched.socket,
            &matched.pane_id,
            info.pid,
            &info.start_time,
            deadline.min(Instant::now() + RPC_BUDGET),
        )?;
        if !after {
            return Err(ErrorCode::StaleGeneration);
        }
        if !get_policy(&journal.db, Some(session_id))?.enabled {
            return Err(ErrorCode::GrantDenied);
        }
        let (tail, dropped_head) = tail_last_lines(text, rows);
        let mut snap = project(tail.as_bytes(), rows);
        snap.truncated |= dropped_head;
        encode(snap)
    })();

    if read_result.is_err() {
        clear_cache_session(session_id);
    }
    let outcome = match &read_result {
        Ok(bytes) => format!("existing_pane_view_success:{}", bytes.len()),
        Err(code) => format!("existing_pane_view_{code}:0"),
    };
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    journal::audit(&tx, actor, request_id, &outcome, now)?;
    tx.commit().map_err(metadata_error)?;
    read_result.map(|bytes| (bytes, unlocked_by))
}

const SIGINT_WAIT: Duration = Duration::from_secs(2);
const SIGTERM_WAIT: Duration = Duration::from_secs(10);
const CONFIRM_TTL_SECS: i64 = 60;
const STOP_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct StopChallenge {
    pub(crate) session_id: String,
    pub(crate) pid: u32,
    pub(crate) start_time: String,
    pub(crate) expires_at: i64,
    pub(crate) token: String,
    pub(crate) reason: String,
    pub(crate) pane_will_close: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct StopConfirmationInput {
    pub(crate) pid: u32,
    pub(crate) start_time: String,
    pub(crate) expires_at: i64,
    pub(crate) token: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct ExistingPaneStopReply {
    pub(crate) status: String,
    pub(crate) request_id: String,
    pub(crate) session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pane_closed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) confirm: Option<StopChallenge>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessExitState {
    Alive,
    Gone,
    Unknown,
}

#[cfg(test)]
std::thread_local! {
    static FORCE_UNREADABLE_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CRASH_AFTER_SIGNALLING_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn effective_process_start(pid: u32) -> Option<u64> {
    #[cfg(test)]
    if FORCE_UNREADABLE_START.with(|f| f.get()) {
        return None;
    }
    process_start(pid)
}

#[cfg(target_os = "linux")]
fn open_pidfd(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        None
    } else {
        Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as std::os::fd::RawFd) })
    }
}

#[cfg(not(target_os = "linux"))]
fn open_pidfd(_pid: u32) -> Option<std::os::fd::OwnedFd> {
    None
}

#[cfg(target_os = "linux")]
fn pidfd_is_gone(fd: &std::os::fd::OwnedFd, expected_pid: u32) -> bool {
    use std::os::fd::AsRawFd;
    let path = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            if let Ok(val) = rest.trim().parse::<i64>() {
                return match val {
                    -1 => true,
                    0 => false,
                    p if p > 0 => p as u32 != expected_pid,
                    _ => true,
                };
            }
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn pidfd_is_gone(_fd: &std::os::fd::OwnedFd, _expected_pid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn is_zombie(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .is_some_and(|state| matches!(state, "Z" | "X"))
}

#[cfg(target_os = "macos")]
fn is_zombie(pid: u32) -> bool {
    // `struct kinfo_proc` on 64-bit Darwin is 648 bytes with `kp_proc.p_stat` at byte offset 36
    // (`SZOMB == 5`). `proc_pidinfo(PROC_PIDTBSDINFO)` fails on zombies, so `sysctl` is needed.
    const KINFO_PROC_SIZE: usize = 648;
    const P_STAT_OFFSET: usize = 36;
    const SZOMB: u8 = 5;
    let Ok(pid) = libc::c_int::try_from(pid) else {
        return false;
    };
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut buf = [0u8; KINFO_PROC_SIZE];
    let mut len = buf.len();
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    rc == 0 && len == KINFO_PROC_SIZE && buf[P_STAT_OFFSET] == SZOMB
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn is_zombie(_pid: u32) -> bool {
    false
}

fn process_liveness(
    pidfd: Option<&std::os::fd::OwnedFd>,
    pid: u32,
    expected_start: &str,
) -> ProcessExitState {
    if pidfd.is_some_and(|fd| pidfd_is_gone(fd, pid)) || is_zombie(pid) {
        return ProcessExitState::Gone;
    }
    let kill_rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if kill_rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return ProcessExitState::Gone;
    }
    match effective_process_start(pid) {
        Some(actual) if start_time_matches(expected_start, actual) => ProcessExitState::Alive,
        Some(_) => ProcessExitState::Gone,
        None => ProcessExitState::Unknown,
    }
}

fn send_signal(
    pidfd: Option<&std::os::fd::OwnedFd>,
    pid: u32,
    sig: libc::c_int,
) -> Result<bool, ErrorCode> {
    #[cfg(target_os = "linux")]
    if let Some(fd) = pidfd {
        use std::os::fd::AsRawFd;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error().raw_os_error();
        if err == Some(libc::ESRCH) {
            return Ok(false);
        }
        if err != Some(libc::ENOSYS) {
            return Err(ErrorCode::SocketUnavailable);
        }
    }
    let _ = pidfd;
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        return Ok(true);
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(ErrorCode::SocketUnavailable)
}

fn stop_input_digest(session_id: &str, confirmation: Option<&StopConfirmationInput>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"existing-pane-stop-v1:");
    hasher.update((session_id.len() as u64).to_le_bytes());
    hasher.update(session_id.as_bytes());
    if let Some(conf) = confirmation {
        hasher.update(b"\x01");
        hasher.update(conf.pid.to_le_bytes());
        hasher.update((conf.start_time.len() as u64).to_le_bytes());
        hasher.update(conf.start_time.as_bytes());
        hasher.update(conf.expires_at.to_le_bytes());
        hasher.update((conf.token.len() as u64).to_le_bytes());
        hasher.update(conf.token.as_bytes());
    } else {
        hasher.update(b"\x00");
    }
    hex::encode(hasher.finalize())
}

fn prune_stop_records(tx: &Connection, now: i64) -> Result<(), ErrorCode> {
    let cutoff = now.saturating_sub(STOP_RETENTION_SECS);
    tx.execute(
        "DELETE FROM existing_pane_stop_confirmations WHERE expires_at < ?1",
        params![cutoff],
    )
    .map_err(metadata_error)?;
    tx.execute(
        "DELETE FROM existing_pane_stop_requests WHERE updated_at < ?1",
        params![cutoff],
    )
    .map_err(metadata_error)?;
    Ok(())
}

const MAX_CONCURRENT_STOPS: usize = 2;

struct InFlightStop {
    session_id: String,
    input_digest: String,
}

#[derive(Default)]
struct StopCoordinator {
    in_flight: HashMap<(String, String), InFlightStop>,
    active_sessions: HashSet<String>,
}

static STOP_COORDINATOR: OnceLock<Mutex<HashMap<PathBuf, StopCoordinator>>> = OnceLock::new();

fn stop_coordinator() -> &'static Mutex<HashMap<PathBuf, StopCoordinator>> {
    STOP_COORDINATOR.get_or_init(|| Mutex::new(HashMap::new()))
}

struct StopExecutionGuard {
    journal_path: PathBuf,
    actor: String,
    request_id: String,
    session_id: String,
    finished: bool,
}

impl StopExecutionGuard {
    fn complete(mut self) {
        if let Ok(mut map) = stop_coordinator().lock() {
            if let Some(coord) = map.get_mut(&self.journal_path) {
                coord
                    .in_flight
                    .remove(&(self.actor.clone(), self.request_id.clone()));
                coord.active_sessions.remove(&self.session_id);
            }
        }
        self.finished = true;
    }
}

impl Drop for StopExecutionGuard {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut map) = stop_coordinator().lock() {
                if let Some(coord) = map.get_mut(&self.journal_path) {
                    coord
                        .in_flight
                        .remove(&(self.actor.clone(), self.request_id.clone()));
                    coord.active_sessions.remove(&self.session_id);
                }
            }
        }
    }
}

struct StopReplyMeta<'a> {
    actor: &'a str,
    request_id: &'a str,
    input_digest: &'a str,
    pid: Option<u32>,
    start_time: Option<&'a str>,
    audit_event: Option<&'a str>,
    now: i64,
}

struct StoredStopRow {
    input_digest: String,
    session_id: String,
    pid: Option<u32>,
    start_time: Option<String>,
    state: String,
    reply_json: String,
}

struct ChallengeTarget<'a> {
    session_id: &'a str,
    pid: u32,
    start_time: &'a str,
    reason: &'a str,
    pane_will_close: bool,
}

fn store_terminal_stop_reply(
    journal: &mut Journal,
    meta: &StopReplyMeta<'_>,
    reply: &ExistingPaneStopReply,
) -> Result<(), ErrorCode> {
    let reply_json = serde_json::to_string(reply).map_err(|_| ErrorCode::Storage)?;
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    prune_stop_records(&tx, meta.now)?;
    tx.execute(
        "INSERT INTO existing_pane_stop_requests(actor,request_id,input_digest,session_id,pid,start_time,state,reply_json,updated_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(actor,request_id) DO UPDATE SET
           state=excluded.state,
           reply_json=excluded.reply_json,
           updated_at=excluded.updated_at",
        params![
            meta.actor,
            meta.request_id,
            meta.input_digest,
            reply.session_id,
            meta.pid.map(i64::from),
            meta.start_time,
            reply.status,
            reply_json,
            meta.now
        ],
    )
    .map_err(metadata_error)?;
    if let Some(event) = meta.audit_event {
        journal::audit(&tx, meta.actor, meta.request_id, event, meta.now)?;
    }
    tx.commit().map_err(metadata_error)?;
    Ok(())
}

fn resolve_inflight_or_uncertain(
    journal: &mut Journal,
    actor: &str,
    request_id: &str,
    row: &StoredStopRow,
    now: i64,
) -> Result<ExistingPaneStopReply, ErrorCode> {
    let (Some(pid), Some(start)) = (row.pid, row.start_time.as_deref()) else {
        if !row.reply_json.is_empty() {
            return serde_json::from_str(&row.reply_json).map_err(|_| ErrorCode::Storage);
        }
        return Ok(ExistingPaneStopReply {
            status: "uncertain".into(),
            request_id: request_id.to_owned(),
            session_id: row.session_id.clone(),
            reason: Some("unknown_liveness".into()),
            pane_closed: None,
            confirm: None,
        });
    };
    let (next_status, next_reason, audit_event) = match process_liveness(None, pid, start) {
        ProcessExitState::Gone => ("stopped", None, Some("existing_pane_stop_stopped")),
        ProcessExitState::Alive | ProcessExitState::Unknown => (
            "uncertain",
            Some("unknown_liveness".to_string()),
            (row.state == "signalling").then_some("existing_pane_stop_uncertain"),
        ),
    };
    if next_status == "stopped" || row.state == "signalling" {
        let reply = ExistingPaneStopReply {
            status: next_status.into(),
            request_id: request_id.to_owned(),
            session_id: row.session_id.clone(),
            reason: next_reason,
            pane_closed: None,
            confirm: None,
        };
        store_terminal_stop_reply(
            journal,
            &StopReplyMeta {
                actor,
                request_id,
                input_digest: &row.input_digest,
                pid: Some(pid),
                start_time: Some(start),
                audit_event,
                now,
            },
            &reply,
        )?;
        return Ok(reply);
    }
    serde_json::from_str(&row.reply_json).map_err(|_| ErrorCode::Storage)
}

pub(crate) fn lookup_existing_pane_stop(
    journal_path: &Path,
    actor: &str,
    request_id: &str,
    now: i64,
) -> Result<ExistingPaneStopReply, ErrorCode> {
    if let Ok(map) = stop_coordinator().lock() {
        if let Some(entry) = map
            .get(journal_path)
            .and_then(|c| c.in_flight.get(&(actor.to_owned(), request_id.to_owned())))
        {
            return Ok(ExistingPaneStopReply {
                status: "pending".into(),
                request_id: request_id.to_owned(),
                session_id: entry.session_id.clone(),
                reason: Some("still_stopping".into()),
                pane_closed: None,
                confirm: None,
            });
        }
    }
    let mut journal = Journal::open_existing(journal_path)?;
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    prune_stop_records(&tx, now)?;
    let row: Option<StoredStopRow> = tx
        .query_row(
            "SELECT input_digest, session_id, pid, start_time, state, reply_json
             FROM existing_pane_stop_requests WHERE actor=?1 AND request_id=?2",
            params![actor, request_id],
            |r| {
                let pid_i64: Option<i64> = r.get(2)?;
                Ok(StoredStopRow {
                    input_digest: r.get(0)?,
                    session_id: r.get(1)?,
                    pid: pid_i64.and_then(|p| u32::try_from(p).ok()),
                    start_time: r.get(3)?,
                    state: r.get(4)?,
                    reply_json: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(metadata_error)?;
    let Some(row) = row else {
        let reply = ExistingPaneStopReply {
            status: "not_recorded".into(),
            request_id: request_id.to_owned(),
            session_id: String::new(),
            reason: Some("not_recorded".into()),
            pane_closed: None,
            confirm: None,
        };
        let reply_json = serde_json::to_string(&reply).map_err(|_| ErrorCode::Storage)?;
        tx.execute(
            "INSERT INTO existing_pane_stop_requests(actor,request_id,input_digest,session_id,pid,start_time,state,reply_json,updated_at)
             VALUES(?1,?2,'','',NULL,NULL,'not_recorded',?3,?4)",
            params![actor, request_id, reply_json, now],
        )
        .map_err(metadata_error)?;
        tx.commit().map_err(metadata_error)?;
        return Ok(reply);
    };
    tx.commit().map_err(metadata_error)?;
    if row.state == "signalling" || row.state == "uncertain" {
        return resolve_inflight_or_uncertain(&mut journal, actor, request_id, &row, now);
    }
    serde_json::from_str(&row.reply_json).map_err(|_| ErrorCode::Storage)
}

fn find_pane_with_shell_pid(
    session_id: &str,
    pid: u32,
    start_time: &str,
    sockets: &[PathBuf],
    uid: u32,
    deadline: Instant,
) -> Result<(CachedPane, Option<u32>), ErrorCode> {
    let cache_key = CacheKey {
        session_id: session_id.to_owned(),
        pid,
        start_time: start_time.to_owned(),
    };
    let cached = pane_cache()
        .lock()
        .ok()
        .and_then(|guard| guard.get(&cache_key).cloned());
    if let Some(hit) = cached {
        if herdr_socket_stamp(&hit.socket, uid).ok() == Some(hit.stamp) {
            if let Ok(Some(shell_pid)) = verify_pane_process_detail(
                &hit.socket,
                &hit.pane_id,
                pid,
                start_time,
                deadline.min(Instant::now() + RPC_BUDGET),
            ) {
                return Ok((hit, shell_pid));
            }
        }
        clear_cache_session(session_id);
    }
    let mut found: Option<CachedPane> = None;
    let mut saw_timeout = false;
    let mut saw_incomplete = false;
    let mut seen_stamps = HashSet::new();
    for sock in sockets.iter().take(MAX_HERDR_SOCKETS) {
        if Instant::now() >= deadline {
            saw_timeout = true;
            break;
        }
        let Ok(stamp) = herdr_socket_stamp(sock, uid) else {
            continue;
        };
        if !seen_stamps.insert(stamp) {
            continue;
        }
        match scan_socket_for_pane(sock, uid, pid, start_time, deadline) {
            Ok(Some((pane, _count))) => {
                if found.is_some() {
                    return Err(ErrorCode::StaleGeneration);
                }
                found = Some(pane);
            }
            Ok(None) => {}
            Err(ErrorCode::DeadlineExpired) => saw_timeout = true,
            Err(ErrorCode::StaleGeneration) => return Err(ErrorCode::StaleGeneration),
            Err(_) => saw_incomplete = true,
        }
    }
    if found.is_some() && (saw_timeout || saw_incomplete) {
        return Err(ErrorCode::SearchIncomplete);
    }
    let Some(matched) = found else {
        return if saw_timeout {
            Err(ErrorCode::DeadlineExpired)
        } else if saw_incomplete {
            Err(ErrorCode::SearchIncomplete)
        } else {
            Err(ErrorCode::NotFound)
        };
    };
    let shell_pid = verify_pane_process_detail(
        &matched.socket,
        &matched.pane_id,
        pid,
        start_time,
        deadline.min(Instant::now() + RPC_BUDGET),
    )?
    .ok_or(ErrorCode::NotFound)?;
    if let Ok(mut guard) = pane_cache().lock() {
        guard.insert(cache_key, matched.clone());
    }
    Ok((matched, shell_pid))
}

fn issue_stop_challenge(
    journal: &mut Journal,
    actor: &str,
    request_id: &str,
    input_digest: &str,
    target: &ChallengeTarget<'_>,
    now: i64,
) -> Result<ExistingPaneStopReply, ErrorCode> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
    let token = hex::encode(nonce);
    let expires_at = now.saturating_add(CONFIRM_TTL_SECS);
    let reply = ExistingPaneStopReply {
        status: "confirm_required".into(),
        request_id: request_id.to_owned(),
        session_id: target.session_id.to_owned(),
        reason: Some(target.reason.to_owned()),
        pane_closed: None,
        confirm: Some(StopChallenge {
            session_id: target.session_id.to_owned(),
            pid: target.pid,
            start_time: target.start_time.to_owned(),
            expires_at,
            token: token.clone(),
            reason: target.reason.to_owned(),
            pane_will_close: target.pane_will_close,
        }),
    };
    let reply_json = serde_json::to_string(&reply).map_err(|_| ErrorCode::Storage)?;
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    prune_stop_records(&tx, now)?;
    tx.execute(
        "INSERT INTO existing_pane_stop_confirmations(token,actor,session_id,pid,start_time,reason,expires_at,consumed)
         VALUES(?1,?2,?3,?4,?5,?6,?7,0)",
        params![
            token,
            actor,
            target.session_id,
            i64::from(target.pid),
            target.start_time,
            target.reason,
            expires_at
        ],
    )
    .map_err(metadata_error)?;
    tx.execute(
        "INSERT INTO existing_pane_stop_requests(actor,request_id,input_digest,session_id,pid,start_time,state,reply_json,updated_at)
         VALUES(?1,?2,?3,?4,?5,?6,'confirm_required',?7,?8)",
        params![
            actor,
            request_id,
            input_digest,
            target.session_id,
            i64::from(target.pid),
            target.start_time,
            reply_json,
            now
        ],
    )
    .map_err(metadata_error)?;
    journal::audit(
        &tx,
        actor,
        request_id,
        "existing_pane_stop_confirm_required",
        now,
    )?;
    tx.commit().map_err(metadata_error)?;
    Ok(reply)
}

fn lookup_recorded_stop_for_replay(
    journal: &mut Journal,
    session_id: &str,
    actor: &str,
    request_id: &str,
    input_digest: &str,
    now: i64,
) -> Result<Option<ExistingPaneStopReply>, ErrorCode> {
    let Some((stored_digest, pid_i64, start_time, state, reply_json)) = journal
        .db
        .query_row(
            "SELECT input_digest, pid, start_time, state, reply_json
             FROM existing_pane_stop_requests WHERE actor=?1 AND request_id=?2",
            params![actor, request_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()
        .map_err(metadata_error)?
    else {
        return Ok(None);
    };
    if state == "not_recorded" {
        return Ok(Some(ExistingPaneStopReply {
            status: "refused".into(),
            request_id: request_id.to_owned(),
            session_id: session_id.to_owned(),
            reason: Some("not_recorded".into()),
            pane_closed: None,
            confirm: None,
        }));
    }
    if stored_digest != input_digest {
        return Err(ErrorCode::RequestConflict);
    }
    let pid = pid_i64.and_then(|p| u32::try_from(p).ok());
    if state == "signalling" || state == "uncertain" {
        let row = StoredStopRow {
            input_digest: stored_digest,
            session_id: session_id.to_owned(),
            pid,
            start_time,
            state,
            reply_json,
        };
        return resolve_inflight_or_uncertain(journal, actor, request_id, &row, now).map(Some);
    }
    serde_json::from_str(&reply_json)
        .map(Some)
        .map_err(|_| ErrorCode::Storage)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stop_existing_pane(
    journal_path: &Path,
    list_socket: &Path,
    session_id: &str,
    actor: &str,
    request_id: &str,
    confirmation: Option<&StopConfirmationInput>,
    now: i64,
    sockets: &[PathBuf],
) -> Result<ExistingPaneStopReply, ErrorCode> {
    if request_id.is_empty() || request_id.len() > 128 || request_id.chars().any(char::is_control) {
        return Err(ErrorCode::MalformedFrame);
    }
    let input_digest = stop_input_digest(session_id, confirmation);

    {
        let map = stop_coordinator().lock().map_err(|_| ErrorCode::Storage)?;
        if let Some(existing) = map
            .get(journal_path)
            .and_then(|c| c.in_flight.get(&(actor.to_owned(), request_id.to_owned())))
        {
            if existing.input_digest != input_digest {
                return Err(ErrorCode::RequestConflict);
            }
            return Ok(ExistingPaneStopReply {
                status: "pending".into(),
                request_id: request_id.to_owned(),
                session_id: existing.session_id.clone(),
                reason: Some("still_stopping".into()),
                pane_closed: None,
                confirm: None,
            });
        }
    }

    {
        let mut journal = Journal::open_existing(journal_path)?;
        if let Some(reply) = lookup_recorded_stop_for_replay(
            &mut journal,
            session_id,
            actor,
            request_id,
            &input_digest,
            now,
        )? {
            return Ok(reply);
        }
    }

    enum CoordAcquire {
        Owner(StopExecutionGuard),
        Pending(String),
        Refuse(&'static str),
    }

    let acquire = {
        let mut map = stop_coordinator().lock().map_err(|_| ErrorCode::Storage)?;
        let coord = map.entry(journal_path.to_path_buf()).or_default();
        if let Some(existing) = coord
            .in_flight
            .get(&(actor.to_owned(), request_id.to_owned()))
        {
            if existing.input_digest != input_digest {
                return Err(ErrorCode::RequestConflict);
            }
            CoordAcquire::Pending(existing.session_id.clone())
        } else if coord.active_sessions.contains(session_id) {
            CoordAcquire::Refuse("stop_in_progress")
        } else if coord.active_sessions.len() >= MAX_CONCURRENT_STOPS {
            CoordAcquire::Refuse("busy")
        } else {
            coord.in_flight.insert(
                (actor.to_owned(), request_id.to_owned()),
                InFlightStop {
                    session_id: session_id.to_owned(),
                    input_digest: input_digest.clone(),
                },
            );
            coord.active_sessions.insert(session_id.to_owned());
            CoordAcquire::Owner(StopExecutionGuard {
                journal_path: journal_path.to_path_buf(),
                actor: actor.to_owned(),
                request_id: request_id.to_owned(),
                session_id: session_id.to_owned(),
                finished: false,
            })
        }
    };

    let guard = match acquire {
        CoordAcquire::Owner(g) => g,
        CoordAcquire::Pending(running_session) => {
            return Ok(ExistingPaneStopReply {
                status: "pending".into(),
                request_id: request_id.to_owned(),
                session_id: running_session,
                reason: Some("still_stopping".into()),
                pane_closed: None,
                confirm: None,
            });
        }
        CoordAcquire::Refuse(reason) => {
            return Ok(ExistingPaneStopReply {
                status: "refused".into(),
                request_id: request_id.to_owned(),
                session_id: session_id.to_owned(),
                reason: Some(reason.into()),
                pane_closed: None,
                confirm: None,
            });
        }
    };

    let res = stop_existing_pane_inner(
        journal_path,
        list_socket,
        session_id,
        actor,
        request_id,
        &input_digest,
        confirmation,
        now,
        sockets,
    );
    guard.complete();
    res
}

#[allow(clippy::too_many_arguments)]
fn stop_existing_pane_inner(
    journal_path: &Path,
    list_socket: &Path,
    session_id: &str,
    actor: &str,
    request_id: &str,
    input_digest: &str,
    confirmation: Option<&StopConfirmationInput>,
    now: i64,
    sockets: &[PathBuf],
) -> Result<ExistingPaneStopReply, ErrorCode> {
    let mut journal = Journal::open_existing(journal_path)?;

    if let Some(reply) = lookup_recorded_stop_for_replay(
        &mut journal,
        session_id,
        actor,
        request_id,
        input_digest,
        now,
    )? {
        return Ok(reply);
    }

    let refuse = |journal: &mut Journal,
                  reason: &str,
                  pid: Option<u32>,
                  start: Option<&str>|
     -> Result<ExistingPaneStopReply, ErrorCode> {
        let reply = ExistingPaneStopReply {
            status: "refused".into(),
            request_id: request_id.to_owned(),
            session_id: session_id.to_owned(),
            reason: Some(reason.to_owned()),
            pane_closed: None,
            confirm: None,
        };
        let event = format!("existing_pane_stop_refused:{reason}");
        store_terminal_stop_reply(
            journal,
            &StopReplyMeta {
                actor,
                request_id,
                input_digest,
                pid,
                start_time: start,
                audit_event: Some(&event),
                now,
            },
            &reply,
        )?;
        Ok(reply)
    };

    if !get_policy(&journal.db, Some(session_id))?.enabled {
        return refuse(&mut journal, "switched_off", None, None);
    }

    let info = match query_daemon_session(list_socket, session_id) {
        Ok(info) => info,
        Err(ErrorCode::NotSupported) => return refuse(&mut journal, "shared_process", None, None),
        Err(ErrorCode::NotFound | ErrorCode::UnknownTarget) => {
            return refuse(&mut journal, "no_live_process", None, None);
        }
        Err(ErrorCode::DeadlineExpired) => {
            return refuse(&mut journal, "search_timeout", None, None)
        }
        Err(ErrorCode::SocketUnavailable | ErrorCode::MalformedFrame) => {
            return refuse(&mut journal, "daemon_unavailable", None, None)
        }
        Err(ErrorCode::InvalidConfiguration) => {
            return refuse(&mut journal, "list_socket_unconfigured", None, None)
        }
        Err(other) => return Err(other),
    };

    let uid = xmsg::client::current_uid();
    let deadline = Instant::now() + DISCOVERY_BUDGET;
    let (matched, shell_pid) = match find_pane_with_shell_pid(
        session_id,
        info.pid,
        &info.start_time,
        sockets,
        uid,
        deadline,
    ) {
        Ok(v) => v,
        Err(ErrorCode::DeadlineExpired) => {
            return refuse(
                &mut journal,
                "search_timeout",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        Err(ErrorCode::SearchIncomplete) => {
            return refuse(
                &mut journal,
                "search_incomplete",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        Err(ErrorCode::StaleGeneration) => {
            return refuse(
                &mut journal,
                "ambiguous_pane",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        Err(ErrorCode::NotFound) => {
            return refuse(
                &mut journal,
                "not_in_pane",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        Err(other) => return Err(other),
    };

    let pane_will_close = shell_pid == Some(info.pid);
    let needs_confirm = pane_will_close || info.activity_state != "idle";
    if let Some(conf) = confirmation {
        let row: Option<(String, String, i64, String, i64, i64)> = journal
            .db
            .query_row(
                "SELECT actor, session_id, pid, start_time, expires_at, consumed
                 FROM existing_pane_stop_confirmations WHERE token=?1",
                params![conf.token],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(metadata_error)?;
        let Some((c_actor, c_sid, c_pid, c_start, c_exp, consumed)) = row else {
            return refuse(
                &mut journal,
                "confirmation_mismatch",
                Some(info.pid),
                Some(&info.start_time),
            );
        };
        if c_actor != actor
            || c_sid != session_id
            || c_pid != i64::from(conf.pid)
            || c_start != conf.start_time
            || c_exp != conf.expires_at
            || conf.pid != info.pid
            || conf.start_time != info.start_time
        {
            return refuse(
                &mut journal,
                "confirmation_mismatch",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        if consumed != 0 {
            return refuse(
                &mut journal,
                "confirmation_reused",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        if now > c_exp {
            return refuse(
                &mut journal,
                "confirmation_expired",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
    } else if needs_confirm {
        let reason = if pane_will_close {
            "pane_will_close"
        } else if info.activity_state == "working" {
            "work_in_progress"
        } else {
            "activity_unknown"
        };
        return issue_stop_challenge(
            &mut journal,
            actor,
            request_id,
            input_digest,
            &ChallengeTarget {
                session_id,
                pid: info.pid,
                start_time: &info.start_time,
                reason,
                pane_will_close,
            },
            now,
        );
    }

    // Re-read activity state right before SIGINT when proceeding without confirmation.
    if confirmation.is_none() {
        match query_daemon_session(list_socket, session_id) {
            Ok(fresh) => {
                if fresh.pid != info.pid || fresh.start_time != info.start_time {
                    return refuse(
                        &mut journal,
                        "identity_changed",
                        Some(info.pid),
                        Some(&info.start_time),
                    );
                }
                if fresh.activity_state != "idle" {
                    let reason = if fresh.activity_state == "working" {
                        "work_in_progress"
                    } else {
                        "activity_unknown"
                    };
                    return issue_stop_challenge(
                        &mut journal,
                        actor,
                        request_id,
                        input_digest,
                        &ChallengeTarget {
                            session_id,
                            pid: info.pid,
                            start_time: &info.start_time,
                            reason,
                            pane_will_close,
                        },
                        now,
                    );
                }
            }
            Err(ErrorCode::NotSupported) => {
                return refuse(
                    &mut journal,
                    "shared_process",
                    Some(info.pid),
                    Some(&info.start_time),
                );
            }
            Err(ErrorCode::NotFound | ErrorCode::UnknownTarget) => {
                return refuse(
                    &mut journal,
                    "no_live_process",
                    Some(info.pid),
                    Some(&info.start_time),
                );
            }
            Err(ErrorCode::DeadlineExpired) => {
                return refuse(
                    &mut journal,
                    "search_timeout",
                    Some(info.pid),
                    Some(&info.start_time),
                );
            }
            Err(ErrorCode::SocketUnavailable | ErrorCode::MalformedFrame) => {
                return refuse(
                    &mut journal,
                    "daemon_unavailable",
                    Some(info.pid),
                    Some(&info.start_time),
                );
            }
            Err(other) => return Err(other),
        }
    }

    let pidfd = open_pidfd(info.pid);
    if process_liveness(pidfd.as_ref(), info.pid, &info.start_time) != ProcessExitState::Alive {
        return refuse(
            &mut journal,
            "identity_changed",
            Some(info.pid),
            Some(&info.start_time),
        );
    }
    let pane_ok = match verify_pane_process(
        &matched.socket,
        &matched.pane_id,
        info.pid,
        &info.start_time,
        Instant::now() + RPC_BUDGET,
    ) {
        Ok(ok) => ok,
        Err(ErrorCode::DeadlineExpired) => {
            return refuse(
                &mut journal,
                "search_timeout",
                Some(info.pid),
                Some(&info.start_time),
            );
        }
        Err(_) => false,
    };
    if !pane_ok {
        return refuse(
            &mut journal,
            "not_in_pane",
            Some(info.pid),
            Some(&info.start_time),
        );
    }

    // Commit state='signalling' before sending the first signal.
    {
        let tx = journal
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        prune_stop_records(&tx, now)?;
        if let Some(conf) = confirmation {
            let changed = tx
                .execute(
                    "UPDATE existing_pane_stop_confirmations SET consumed=1 WHERE token=?1 AND consumed=0",
                    params![conf.token],
                )
                .map_err(metadata_error)?;
            if changed == 0 {
                drop(tx);
                return refuse(
                    &mut journal,
                    "confirmation_reused",
                    Some(info.pid),
                    Some(&info.start_time),
                );
            }
        }
        tx.execute(
            "INSERT INTO existing_pane_stop_requests(actor,request_id,input_digest,session_id,pid,start_time,state,reply_json,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,'signalling','',?7)",
            params![actor, request_id, input_digest, session_id, i64::from(info.pid), info.start_time, now],
        )
        .map_err(metadata_error)?;
        journal::audit(&tx, actor, request_id, "existing_pane_stop_intent", now)?;
        tx.commit().map_err(metadata_error)?;
    }

    #[cfg(test)]
    if CRASH_AFTER_SIGNALLING_COMMIT.with(|f| f.get()) {
        return Err(ErrorCode::Storage);
    }

    let finish = |journal: &mut Journal,
                  status: &str,
                  reason: Option<&str>,
                  closed: Option<bool>|
     -> Result<ExistingPaneStopReply, ErrorCode> {
        let reply = ExistingPaneStopReply {
            status: status.to_owned(),
            request_id: request_id.to_owned(),
            session_id: session_id.to_owned(),
            reason: reason.map(str::to_owned),
            pane_closed: closed,
            confirm: None,
        };
        let audit_event = if status == "stopped" {
            "existing_pane_stop_stopped"
        } else {
            "existing_pane_stop_uncertain"
        };
        store_terminal_stop_reply(
            journal,
            &StopReplyMeta {
                actor,
                request_id,
                input_digest,
                pid: Some(info.pid),
                start_time: Some(&info.start_time),
                audit_event: Some(audit_event),
                now,
            },
            &reply,
        )?;
        Ok(reply)
    };

    match send_signal(pidfd.as_ref(), info.pid, libc::SIGINT) {
        Ok(false) => return finish(&mut journal, "stopped", None, Some(pane_will_close)),
        Err(_) => return finish(&mut journal, "uncertain", Some("sigint_failed"), None),
        Ok(true) => {}
    }

    let sigint_deadline = Instant::now() + SIGINT_WAIT;
    loop {
        match process_liveness(pidfd.as_ref(), info.pid, &info.start_time) {
            ProcessExitState::Gone => {
                return finish(&mut journal, "stopped", None, Some(pane_will_close));
            }
            ProcessExitState::Unknown => {
                return finish(&mut journal, "uncertain", Some("unknown_liveness"), None);
            }
            ProcessExitState::Alive => {
                if Instant::now() >= sigint_deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    // Re-check identity and pane right before SIGTERM.
    if process_liveness(pidfd.as_ref(), info.pid, &info.start_time) != ProcessExitState::Alive {
        return finish(&mut journal, "uncertain", Some("identity_changed"), None);
    }
    let pane_still_ok = verify_pane_process(
        &matched.socket,
        &matched.pane_id,
        info.pid,
        &info.start_time,
        Instant::now() + RPC_BUDGET,
    )
    .unwrap_or(false);
    if !pane_still_ok {
        return finish(&mut journal, "uncertain", Some("not_in_pane"), None);
    }

    match send_signal(pidfd.as_ref(), info.pid, libc::SIGTERM) {
        Ok(false) => return finish(&mut journal, "stopped", None, Some(pane_will_close)),
        Err(_) => return finish(&mut journal, "uncertain", Some("sigterm_failed"), None),
        Ok(true) => {}
    }

    let sigterm_deadline = Instant::now() + SIGTERM_WAIT;
    loop {
        match process_liveness(pidfd.as_ref(), info.pid, &info.start_time) {
            ProcessExitState::Gone => {
                return finish(&mut journal, "stopped", None, Some(pane_will_close));
            }
            ProcessExitState::Unknown => {
                return finish(&mut journal, "uncertain", Some("unknown_liveness"), None);
            }
            ProcessExitState::Alive => {
                if Instant::now() >= sigterm_deadline {
                    return finish(&mut journal, "uncertain", Some("timeout"), None);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix::WireReply;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};

    fn test_journal(dir: &Path) -> PathBuf {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("executor.db");
        let db = Connection::open(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,principal TEXT,request_id TEXT NOT NULL,event TEXT NOT NULL,at INTEGER NOT NULL,carrier_asserted_actor TEXT);
             CREATE TABLE IF NOT EXISTS runtime_control(singleton INTEGER PRIMARY KEY CHECK(singleton=1),disabled INTEGER NOT NULL CHECK(disabled IN(0,1)));
             INSERT OR IGNORE INTO runtime_control VALUES(1,0);
             CREATE TABLE IF NOT EXISTS native_operations(id TEXT PRIMARY KEY);"
        ).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        path
    }

    #[test]
    fn herdr_socket_stamp_accepts_0755_and_rejects_0775_and_0666() {
        let dir = tempfile::tempdir().unwrap();
        let uid = xmsg::client::current_uid();
        let outer = dir.path().join("herdr");
        let inner = outer.join("sessions");
        let sess = inner.join("s1");
        std::fs::create_dir_all(&sess).unwrap();
        std::fs::set_permissions(&outer, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&sess, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = sess.join("herdr.sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert!(herdr_socket_stamp(&sock, uid).is_ok());
        // private_parent for other callers stays strict 0700.
        assert!(crate::unix::private_parent(&sock, uid).is_err());

        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(herdr_socket_stamp(&sock, uid).is_err());
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

        std::fs::set_permissions(&sess, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(herdr_socket_stamp(&sock, uid).is_err());
    }

    #[test]
    fn settings_off_wins_over_all_and_bounds_overrides_and_audits() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = test_journal(dir.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        assert!(!get_policy(&j.db, Some("s1")).unwrap().enabled);

        set_all(&mut j, true, "owner", "r1", 10).unwrap();
        let p = get_policy(&j.db, Some("s1")).unwrap();
        assert!(p.enabled);
        assert_eq!(p.unlocked_by.as_deref(), Some("all_sessions"));

        set_session(&mut j, "s1", OverrideMode::Off, "owner", "r2", 11).unwrap();
        let p_off = get_policy(&j.db, Some("s1")).unwrap();
        assert!(!p_off.enabled);
        assert_eq!(p_off.session_override.as_deref(), Some("off"));
        assert!(get_policy(&j.db, Some("s2")).unwrap().enabled);

        // Fill up to MAX_EXISTING_PANE_OVERRIDES and verify new entry is refused without dropping `s1` = off.
        for i in 1..MAX_EXISTING_PANE_OVERRIDES {
            j.db.execute(
                "INSERT INTO existing_pane_overrides(session_id,mode,updated_at,updated_by) VALUES(?1,'on',12,'owner')",
                [format!("fill-{i}")],
            )
            .unwrap();
        }
        assert_eq!(
            set_session(&mut j, "overflow", OverrideMode::On, "owner", "r3", 13),
            Err(ErrorCode::ResourceLimit)
        );
        assert!(!get_policy(&j.db, Some("s1")).unwrap().enabled);
        let audit_count: i64 =
            j.db.query_row(
                "SELECT COUNT(*) FROM audit WHERE event LIKE 'existing_pane_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 2);
    }

    #[test]
    fn switching_off_drops_kept_match_and_timeout_answers_deadline_expired() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = test_journal(dir.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r1", 10).unwrap();

        let outer = dir.path().join("herdr");
        let sess = outer.join("sessions").join("slow");
        std::fs::create_dir_all(&sess).unwrap();
        std::fs::set_permissions(&outer, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&sess, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = sess.join("herdr.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

        let _srv = std::thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_millis(600));
            }
        });

        let pid = std::process::id();
        let start = process_start(pid).unwrap().to_string();
        let info = DaemonSessionInfo {
            pid,
            start_time: start.clone(),
            shared_pid_count: 1,
            activity_state: "idle".into(),
        };
        let err = read_pane_from_sockets(
            &jpath,
            "s-timeout",
            &info,
            "owner",
            "req-t",
            20,
            std::slice::from_ref(&sock),
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::DeadlineExpired);

        // Seed cache and verify switching off drops it immediately.
        if let Ok(mut cache) = pane_cache().lock() {
            cache.insert(
                CacheKey {
                    session_id: "s-drop".into(),
                    pid,
                    start_time: start,
                },
                CachedPane {
                    socket: sock.clone(),
                    stamp: herdr_socket_stamp(&sock, xmsg::client::current_uid()).unwrap(),
                    pane_id: "w1:p1".into(),
                },
            );
        }
        set_session(&mut j, "s-drop", OverrideMode::Off, "owner", "r2", 21).unwrap();
        let has_cached = pane_cache()
            .lock()
            .unwrap()
            .keys()
            .any(|k| k.session_id == "s-drop");
        assert!(!has_cached);

        // Shared pid (>1) is refused.
        let shared = DaemonSessionInfo {
            pid,
            start_time: process_start(pid).unwrap().to_string(),
            shared_pid_count: 17,
            activity_state: "idle".into(),
        };
        assert_eq!(
            read_pane_from_sockets(&jpath, "s-shared", &shared, "owner", "req-s", 22, &[])
                .unwrap_err(),
            ErrorCode::NotSupported
        );
    }

    struct ScratchHerdr {
        child: std::process::Child,
        sock: PathBuf,
    }

    impl Drop for ScratchHerdr {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn start_scratch_herdr(root: &Path, session: &str) -> Option<ScratchHerdr> {
        let home = root.join("home");
        let cfg = root.join("config");
        std::fs::create_dir_all(&home).ok()?;
        std::fs::create_dir_all(&cfg).ok()?;
        let child = std::process::Command::new("herdr")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &cfg)
            .args(["--session", session, "server"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let sock = cfg
            .join("herdr")
            .join("sessions")
            .join(session)
            .join("herdr.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if sock.exists()
                && herdr_rpc(
                    &sock,
                    "pane.list",
                    serde_json::json!({}),
                    Instant::now() + RPC_BUDGET,
                )
                .is_ok()
            {
                return Some(ScratchHerdr { child, sock });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    #[test]
    fn real_herdr_two_servers_discovery_exit_reuse_and_no_pane_text_in_journal() {
        let require_herdr =
            std::env::var_os("XMSG_EXECUTOR_REQUIRE_HERDR").is_some_and(|v| v == "1");
        if std::process::Command::new("herdr")
            .arg("--version")
            .output()
            .is_err()
        {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but herdr is not installed");
            }
            return;
        }
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let Some(srv_a) = start_scratch_herdr(&root_path, "srv-a") else {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but scratch herdr srv-a failed to start");
            }
            return;
        };
        let Some(srv_b) = start_scratch_herdr(&root_path, "srv-b") else {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but scratch herdr srv-b failed to start");
            }
            return;
        };
        let d = Instant::now() + Duration::from_secs(3);
        herdr_rpc(
            &srv_a.sock,
            "workspace.create",
            serde_json::json!({"cwd": &root_path, "label": "a"}),
            d,
        )
        .unwrap();
        herdr_rpc(
            &srv_b.sock,
            "workspace.create",
            serde_json::json!({"cwd": &root_path, "label": "b"}),
            d,
        )
        .unwrap();

        let sentinel = "PANE_SECRET_SENTINEL_XYZ";
        // The pane's shell may reset PATH, so name the interpreter by its full path.
        let python = std::process::Command::new("python3")
            .args(["-c", "import sys; print(sys.executable, end='')"])
            .output()
            .unwrap();
        let python = String::from_utf8(python.stdout).unwrap();
        herdr_rpc(
            &srv_b.sock,
            "pane.send_input",
            serde_json::json!({
                "pane_id": "w1:p1",
                "text": format!("{python} -c \"import time; print('{sentinel}', flush=True); time.sleep(15)\""),
                "keys": ["Enter"],
            }),
            d,
        )
        .unwrap();

        // Wait until python3 is visible in pane.process_info of srv_b.
        let mut child_pid = None;
        let wait_until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < wait_until {
            if let Ok(info) = herdr_rpc(
                &srv_b.sock,
                "pane.process_info",
                serde_json::json!({ "pane_id": "w1:p1" }),
                Instant::now() + RPC_BUDGET,
            ) {
                let shell_pid = info["process_info"]["shell_pid"].as_u64().unwrap_or(0);
                if let Some(p) = info["process_info"]["foreground_processes"]
                    .as_array()
                    .and_then(|arr| {
                        arr.iter().find(|p| {
                            p["pid"].as_u64().unwrap_or(0) != shell_pid
                                && p["name"].as_str().is_some_and(|n| {
                                    n.eq_ignore_ascii_case("python") || n.starts_with("python")
                                })
                        })
                    })
                {
                    child_pid = p["pid"].as_u64().and_then(|v| u32::try_from(v).ok());
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let child_pid = child_pid.unwrap_or_else(|| {
            let info = herdr_rpc(
                &srv_b.sock,
                "pane.process_info",
                serde_json::json!({ "pane_id": "w1:p1" }),
                Instant::now() + RPC_BUDGET,
            );
            let screen = herdr_rpc(
                &srv_b.sock,
                "pane.read",
                serde_json::json!({ "pane_id": "w1:p1", "source": "visible" }),
                Instant::now() + RPC_BUDGET,
            );
            panic!("python3 child in srv_b; info={info:?}, screen={screen:?}");
        });
        let start = process_start(child_pid).unwrap().to_string();

        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r1", 100).unwrap();

        let info = DaemonSessionInfo {
            pid: child_pid,
            start_time: start.clone(),
            shared_pid_count: 1,
            activity_state: "idle".into(),
        };
        let sockets = vec![srv_a.sock.clone(), srv_b.sock.clone()];
        let (bytes, unlocked_by) = read_pane_from_sockets(
            &jpath,
            "sess-real",
            &info,
            "owner",
            "req-real",
            101,
            &sockets,
        )
        .unwrap();
        assert_eq!(unlocked_by, "all_sessions");
        let decoded: WireReply<crate::pane_view::Snapshot> =
            serde_json::from_slice(&bytes).unwrap();
        let WireReply::Ok { result } = decoded else {
            panic!("expected ok snapshot");
        };
        assert!(result.text.contains(sentinel));

        // Pane text must never appear in audit.
        let leaked: i64 =
            j.db.query_row(
                "SELECT COUNT(*) FROM audit WHERE event LIKE ?1",
                [format!("%{sentinel}%")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(leaked, 0);

        // End child process and verify pane_view refuses after exit / reuse.
        unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGTERM) };
        let gone_by = Instant::now() + Duration::from_secs(3);
        while Instant::now() < gone_by && process_start(child_pid).is_some() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(read_pane_from_sockets(
            &jpath,
            "sess-real",
            &info,
            "owner",
            "req-after",
            102,
            &sockets,
        )
        .is_err());
    }

    #[test]
    fn query_daemon_session_rejects_absent_count_truncated_and_slow_drip_deadline() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();

        // 1. Absent shared_pid_count must be rejected as NotSupported (never treated as 1).
        let absent_sock = dir.path().join("absent.sock");
        let l1 = UnixListener::bind(&absent_sock).unwrap();
        let t1 = std::thread::spawn(move || {
            let (mut s, _) = l1.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let body = r#"{"recipients":[{"address":"s1@host","process_liveness":{"pid":123,"start_time":"456","shared_pid_count":null}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        });
        assert_eq!(
            query_daemon_session(&absent_sock, "s1").unwrap_err(),
            ErrorCode::NotSupported
        );
        t1.join().unwrap();

        // 2. truncated: true must return SearchIncomplete (could not search every pane).
        let trunc_sock = dir.path().join("trunc.sock");
        let l2 = UnixListener::bind(&trunc_sock).unwrap();
        let t2 = std::thread::spawn(move || {
            let (mut s, _) = l2.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let body = r#"{"truncated":true,"recipients":[{"address":"s1@host","process_liveness":{"pid":123,"start_time":"456","shared_pid_count":1}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        });
        assert_eq!(
            query_daemon_session(&trunc_sock, "s1").unwrap_err(),
            ErrorCode::SearchIncomplete
        );
        t2.join().unwrap();

        // 2b. Missing live process returns UnknownTarget (distinct from NotSupported shared process).
        let nolive_sock = dir.path().join("nolive.sock");
        let l2b = UnixListener::bind(&nolive_sock).unwrap();
        let t2b = std::thread::spawn(move || {
            let (mut s, _) = l2b.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let body = r#"{"recipients":[{"address":"s1@host","process_liveness":null}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        });
        assert_eq!(
            query_daemon_session(&nolive_sock, "s1").unwrap_err(),
            ErrorCode::UnknownTarget
        );
        t2b.join().unwrap();

        // 3. Slow drip hits the 750ms overall daemon deadline (<1500ms), shorter than MC's 2s limit.
        let drip_sock = dir.path().join("drip.sock");
        let l3 = UnixListener::bind(&drip_sock).unwrap();
        let t3 = std::thread::spawn(move || {
            let (mut s, _) = l3.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n{");
            for _ in 0..4 {
                std::thread::sleep(Duration::from_millis(400));
                if s.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        assert_eq!(
            query_daemon_session(&drip_sock, "s1").unwrap_err(),
            ErrorCode::DeadlineExpired
        );
        assert!(started.elapsed() < Duration::from_millis(1500));
        t3.join().unwrap();
    }

    fn spawn_fake_herdr<F>(sock: &Path, handler: F) -> std::thread::JoinHandle<()>
    where
        F: Fn(&str, &serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
    {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(sock).unwrap();
        std::fs::set_permissions(sock, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let handler = std::sync::Arc::new(handler);
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                let mut line = String::new();
                if BufReader::new(&stream).read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                let method = req["method"].as_str().unwrap_or("");
                if method == "__stop" {
                    break;
                }
                let id = req["id"].clone();
                let result = handler(method, &req["params"]);
                let reply = if result.is_null() {
                    serde_json::json!({ "id": id, "error": { "code": -1, "message": "boom" } })
                } else {
                    serde_json::json!({ "id": id, "result": result })
                };
                let _ = writeln!(stream, "{reply}");
            }
        })
    }

    fn stop_fake_herdr(sock: &Path) {
        if let Ok(mut s) = UnixStream::connect(sock) {
            let _ = writeln!(s, r#"{{"id":"stop","method":"__stop","params":{{}}}}"#);
        }
    }

    #[test]
    fn fake_herdr_kills_start_time_after_checks_two_servers_tall_tail_incomplete_and_uid() {
        let root = tempfile::tempdir().unwrap();
        let sock_dir = root.path().join("herdr").join("sessions").join("fake");
        std::fs::create_dir_all(&sock_dir).unwrap();
        for d in [
            root.path(),
            &root.path().join("herdr"),
            &root.path().join("herdr").join("sessions"),
            &sock_dir,
        ] {
            std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
        }
        let dir_path = sock_dir.as_path();
        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r0", 100).unwrap();

        let self_pid = std::process::id();
        let self_start = process_start(self_pid).unwrap();
        let info = DaemonSessionInfo {
            pid: self_pid,
            start_time: self_start.to_string(),
            shared_pid_count: 1,
            activity_state: "idle".into(),
        };
        let wrong_start_info = DaemonSessionInfo {
            pid: self_pid,
            start_time: (self_start + 1).to_string(),
            shared_pid_count: 1,
            activity_state: "idle".into(),
        };

        // 1. Start time mismatch with same PID must be refused.
        let sock_start = dir_path.join("start.sock");
        let h1 = spawn_fake_herdr(&sock_start, move |method, _| match method {
            "pane.list" => {
                serde_json::json!({"panes":[{"pane_id":"w1:p1","scroll":{"viewport_rows":25}}]})
            }
            "pane.process_info" => serde_json::json!({
                "process_info": {
                    "shell_pid": 1,
                    "foreground_processes": [{"pid": self_pid}]
                }
            }),
            _ => serde_json::json!({}),
        });
        assert_eq!(
            read_pane_from_sockets(
                &jpath,
                "sess-start",
                &wrong_start_info,
                "owner",
                "r1",
                101,
                std::slice::from_ref(&sock_start)
            )
            .unwrap_err(),
            ErrorCode::NotFound
        );
        // Wrong UID check on socket stamp.
        assert_eq!(
            herdr_socket_stamp(&sock_start, xmsg::client::current_uid() + 1).unwrap_err(),
            ErrorCode::InvalidConfiguration
        );
        stop_fake_herdr(&sock_start);
        h1.join().unwrap();

        // 2. Process disappears after pane.read -> post-read check refuses (StaleGeneration).
        let sock_after_proc = dir_path.join("after_proc.sock");
        let read_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rd_flag = read_done.clone();
        let h2 = spawn_fake_herdr(&sock_after_proc, move |method, _| match method {
            "pane.list" => {
                serde_json::json!({"panes":[{"pane_id":"w1:p1","scroll":{"viewport_rows":25}}]})
            }
            "pane.process_info" => {
                let pid = if rd_flag.load(std::sync::atomic::Ordering::SeqCst) {
                    self_pid + 999_999
                } else {
                    self_pid
                };
                serde_json::json!({
                    "process_info": {
                        "shell_pid": 1,
                        "foreground_processes": [{"pid": pid}]
                    }
                })
            }
            "pane.read" => {
                rd_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                serde_json::json!({"read":{"text":"secret"}})
            }
            _ => serde_json::json!({}),
        });
        assert_eq!(
            read_pane_from_sockets(
                &jpath,
                "sess-after-proc",
                &info,
                "owner",
                "r2",
                102,
                std::slice::from_ref(&sock_after_proc)
            )
            .unwrap_err(),
            ErrorCode::StaleGeneration
        );
        stop_fake_herdr(&sock_after_proc);
        h2.join().unwrap();

        // 3. Setting flipped off during pane.read -> post-read setting check refuses (GrantDenied).
        let sock_after_set = dir_path.join("after_set.sock");
        let jpath_clone = jpath.clone();
        let h3 = spawn_fake_herdr(&sock_after_set, move |method, _| match method {
            "pane.list" => {
                serde_json::json!({"panes":[{"pane_id":"w1:p1","scroll":{"viewport_rows":25}}]})
            }
            "pane.process_info" => serde_json::json!({
                "process_info": {
                    "shell_pid": 1,
                    "foreground_processes": [{"pid": self_pid}]
                }
            }),
            "pane.read" => {
                let mut jj = Journal::open_existing(&jpath_clone).unwrap();
                set_session(
                    &mut jj,
                    "sess-after-set",
                    OverrideMode::Off,
                    "owner",
                    "r-flip",
                    103,
                )
                .unwrap();
                serde_json::json!({"read":{"text":"secret"}})
            }
            _ => serde_json::json!({}),
        });
        assert_eq!(
            read_pane_from_sockets(
                &jpath,
                "sess-after-set",
                &info,
                "owner",
                "r3",
                103,
                std::slice::from_ref(&sock_after_set)
            )
            .unwrap_err(),
            ErrorCode::GrantDenied
        );
        stop_fake_herdr(&sock_after_set);
        h3.join().unwrap();

        // 4. Two matching servers -> refused (StaleGeneration), never first-wins.
        let sock_two_a = dir_path.join("two_a.sock");
        let sock_two_b = dir_path.join("two_b.sock");
        let ha = spawn_fake_herdr(&sock_two_a, move |method, _| match method {
            "pane.list" => {
                serde_json::json!({"panes":[{"pane_id":"w1:p1","scroll":{"viewport_rows":25}}]})
            }
            "pane.process_info" => {
                serde_json::json!({"process_info":{"shell_pid":1,"foreground_processes":[{"pid":self_pid}]}})
            }
            _ => serde_json::json!({}),
        });
        let hb = spawn_fake_herdr(&sock_two_b, move |method, _| match method {
            "pane.list" => {
                serde_json::json!({"panes":[{"pane_id":"w1:p1","scroll":{"viewport_rows":25}}]})
            }
            "pane.process_info" => {
                serde_json::json!({"process_info":{"shell_pid":1,"foreground_processes":[{"pid":self_pid}]}})
            }
            _ => serde_json::json!({}),
        });
        assert_eq!(
            read_pane_from_sockets(
                &jpath,
                "sess-two",
                &info,
                "owner",
                "r4",
                104,
                &[sock_two_a.clone(), sock_two_b.clone()]
            )
            .unwrap_err(),
            ErrorCode::StaleGeneration
        );
        stop_fake_herdr(&sock_two_a);
        stop_fake_herdr(&sock_two_b);
        ha.join().unwrap();
        hb.join().unwrap();

        // 5. Tall pane (60 lines, viewport_rows=60) keeps last 50 rows (L11..L60) with truncated=true.
        let sock_tall = dir_path.join("tall.sock");
        let ht = spawn_fake_herdr(&sock_tall, move |method, _| match method {
            "pane.list" => {
                serde_json::json!({"panes":[{"pane_id":"w1:p1","scroll":{"viewport_rows":60}}]})
            }
            "pane.process_info" => {
                serde_json::json!({"process_info":{"shell_pid":1,"foreground_processes":[{"pid":self_pid}]}})
            }
            "pane.read" => {
                let text = (1..=60)
                    .map(|i| format!("L{i}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                serde_json::json!({"read":{"text": text}})
            }
            _ => serde_json::json!({}),
        });
        let (bytes, _) = read_pane_from_sockets(
            &jpath,
            "sess-tall",
            &info,
            "owner",
            "r5",
            105,
            std::slice::from_ref(&sock_tall),
        )
        .unwrap();
        let WireReply::Ok { result } =
            serde_json::from_slice::<WireReply<crate::pane_view::Snapshot>>(&bytes).unwrap()
        else {
            panic!("expected ok");
        };
        assert!(result.truncated);
        assert!(!result.text.contains("L10\n"));
        assert!(result.text.contains("L11\n"));
        assert!(result.text.contains("L60"));
        stop_fake_herdr(&sock_tall);
        ht.join().unwrap();

        // 6. RPC error during scan returns SearchIncomplete (could not search every pane), never NotFound.
        let sock_err = dir_path.join("err.sock");
        let he = spawn_fake_herdr(&sock_err, |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            _ => serde_json::Value::Null,
        });
        assert_eq!(
            read_pane_from_sockets(
                &jpath,
                "sess-err",
                &info,
                "owner",
                "r6",
                106,
                std::slice::from_ref(&sock_err)
            )
            .unwrap_err(),
            ErrorCode::SearchIncomplete
        );
        stop_fake_herdr(&sock_err);
        he.join().unwrap();
    }

    fn spawn_fake_daemon(
        sock: &Path,
        handler: impl Fn(&str) -> serde_json::Value + Send + Sync + 'static,
    ) -> std::thread::JoinHandle<()> {
        let _ = std::fs::remove_file(sock);
        let listener = UnixListener::bind(sock).unwrap();
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop_path = sock.with_extension("stop");
        let _ = std::fs::remove_file(&stop_path);
        std::thread::spawn(move || loop {
            if stop_path.exists() {
                break;
            }
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    let body = handler(&req_line).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        })
    }

    fn stop_fake_daemon(sock: &Path) {
        let _ = std::fs::write(sock.with_extension("stop"), b"1");
    }

    fn daemon_payload(
        session_id: &str,
        pid: u32,
        start_time: &str,
        shared: usize,
        activity_state: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "recipients": [{
                "address": format!("{session_id}@test-host"),
                "process_liveness": {
                    "state": "live",
                    "reason": "identity_match",
                    "pid": pid,
                    "start_time": start_time,
                    "shared_pid_count": shared,
                    "activity_state": activity_state,
                }
            }],
            "truncated": false
        })
    }

    fn spawn_signal_test_child(script: &str, ready_file: &Path) -> std::process::Child {
        let ready = ready_file.display().to_string();
        let cmd = if script.contains("__READY__") {
            script.replace("__READY__", &ready)
        } else {
            format!("touch '{ready}'; {script}")
        };
        let child = std::process::Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready_file.exists(), "child did not reach ready_file");
        child
    }

    fn fake_herdr_sock(root: &Path, name: &str) -> PathBuf {
        let dir = root.join("herdr").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(root.join("herdr"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir.join("herdr.sock")
    }

    #[test]
    fn stop_refuses_switched_off_shared_not_in_pane_and_pid_reuse() {
        let root = tempfile::tempdir().unwrap();
        let jpath = test_journal(root.path());
        let lsock = root.path().join("list.sock");
        let hsock = fake_herdr_sock(root.path(), "refuse");

        let mut child = spawn_signal_test_child("sleep 30", &root.path().join("r1"));
        let pid = child.id();
        let start = process_start(pid).unwrap().to_string();

        let hd = spawn_fake_daemon(&lsock, move |_| {
            daemon_payload("s1", pid, &start, 1, "idle")
        });
        let hh = spawn_fake_herdr(&hsock, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => serde_json::json!({
                "process_info": { "shell_pid": 1, "foreground_processes": [{"pid": pid}] }
            }),
            _ => serde_json::json!({}),
        });

        // 1. Switched off -> refused(switched_off)
        let r = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-off",
            None,
            100,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(r.status, "refused");
        assert_eq!(r.reason.as_deref(), Some("switched_off"));

        // Enable policy
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r-on", 101).unwrap();

        // 2. Shared pid (>1) -> refused(shared_process)
        let lsock_shared = root.path().join("list_shared.sock");
        let hd_shared = spawn_fake_daemon(&lsock_shared, move |_| {
            daemon_payload("s-shared", pid, "100", 5, "idle")
        });
        let r_shared = stop_existing_pane(
            &jpath,
            &lsock_shared,
            "s-shared",
            "owner",
            "req-sh",
            None,
            102,
            &[],
        )
        .unwrap();
        assert_eq!(r_shared.status, "refused");
        assert_eq!(r_shared.reason.as_deref(), Some("shared_process"));
        stop_fake_daemon(&lsock_shared);
        hd_shared.join().unwrap();

        // 3. Not in pane -> refused(not_in_pane)
        let r_nopane =
            stop_existing_pane(&jpath, &lsock, "s1", "owner", "req-np", None, 103, &[]).unwrap();
        assert_eq!(r_nopane.status, "refused");
        assert_eq!(r_nopane.reason.as_deref(), Some("not_in_pane"));

        // 4. PID reused (start_time mismatch) -> refused(not_in_pane) without signalling child
        let lsock_reused = root.path().join("list_reused.sock");
        let hd_reused = spawn_fake_daemon(&lsock_reused, move |_| {
            daemon_payload("s1", pid, "999999999", 1, "idle")
        });
        let r_reused = stop_existing_pane(
            &jpath,
            &lsock_reused,
            "s1",
            "owner",
            "req-reuse",
            None,
            104,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(r_reused.status, "refused");
        assert_eq!(r_reused.reason.as_deref(), Some("not_in_pane"));
        assert!(
            child.try_wait().unwrap().is_none(),
            "reused PID must never be signalled"
        );

        let _ = child.kill();
        let _ = child.wait();
        stop_fake_daemon(&lsock_reused);
        hd_reused.join().unwrap();
        stop_fake_daemon(&lsock);
        hd.join().unwrap();
        stop_fake_herdr(&hsock);
        hh.join().unwrap();
    }

    #[test]
    fn stop_sigint_ignored_escalates_to_sigterm_and_both_ignored_is_uncertain() {
        let root = tempfile::tempdir().unwrap();
        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r-on", 100).unwrap();

        // A. Agent ignores SIGINT, exits on SIGTERM -> stopped
        let mut c_term = spawn_signal_test_child(
            "trap '' INT; trap 'exit 0' TERM; touch '__READY__'; while :; do sleep 1; done",
            &root.path().join("r_term"),
        );
        let pid_t = c_term.id();
        let start_t = process_start(pid_t).unwrap().to_string();
        let lsock_t = root.path().join("lt.sock");
        let hsock_t = fake_herdr_sock(root.path(), "ht");
        let hd_t = spawn_fake_daemon(&lsock_t, move |_| {
            daemon_payload("s-term", pid_t, &start_t, 1, "idle")
        });
        let hh_t = spawn_fake_herdr(&hsock_t, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => serde_json::json!({
                "process_info": { "shell_pid": 1, "foreground_processes": [{"pid": pid_t}] }
            }),
            _ => serde_json::json!({}),
        });
        let res_t = stop_existing_pane(
            &jpath,
            &lsock_t,
            "s-term",
            "owner",
            "req-term",
            None,
            101,
            std::slice::from_ref(&hsock_t),
        )
        .unwrap();
        assert_eq!(res_t.status, "stopped");
        assert_eq!(res_t.pane_closed, Some(false));
        let _ = c_term.wait();
        stop_fake_daemon(&lsock_t);
        hd_t.join().unwrap();
        stop_fake_herdr(&hsock_t);
        hh_t.join().unwrap();

        // B. Agent ignores both SIGINT and SIGTERM -> uncertain, never SIGKILL; lookup turns into stopped once exited
        let mut c_ign = spawn_signal_test_child(
            "trap '' INT TERM; touch '__READY__'; while :; do sleep 1; done",
            &root.path().join("r_ign"),
        );
        let pid_i = c_ign.id();
        let start_i = process_start(pid_i).unwrap().to_string();
        let lsock_i = root.path().join("li.sock");
        let hsock_i = fake_herdr_sock(root.path(), "hi");
        let hd_i = spawn_fake_daemon(&lsock_i, move |_| {
            daemon_payload("s-ign", pid_i, &start_i, 1, "idle")
        });
        let hh_i = spawn_fake_herdr(&hsock_i, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => serde_json::json!({
                "process_info": { "shell_pid": 1, "foreground_processes": [{"pid": pid_i}] }
            }),
            _ => serde_json::json!({}),
        });
        let res_i = stop_existing_pane(
            &jpath,
            &lsock_i,
            "s-ign",
            "owner",
            "req-ign",
            None,
            102,
            std::slice::from_ref(&hsock_i),
        )
        .unwrap();
        assert_eq!(res_i.status, "uncertain");
        assert!(c_ign.try_wait().unwrap().is_none(), "never SIGKILL");

        // Now kill test child ourselves and verify lookup turns uncertain -> stopped without signalling
        let _ = c_ign.kill();
        let _ = c_ign.wait();
        let after_lookup = lookup_existing_pane_stop(&jpath, "owner", "req-ign", 115).unwrap();
        assert_eq!(after_lookup.status, "stopped");

        stop_fake_daemon(&lsock_i);
        hd_i.join().unwrap();
        stop_fake_herdr(&hsock_i);
        hh_i.join().unwrap();
    }

    #[test]
    fn stop_confirmations_shell_pid_idle_recheck_crash_liveness_and_retention() {
        let root = tempfile::tempdir().unwrap();
        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r-on", 100).unwrap();

        let mut child = spawn_signal_test_child("sleep 30", &root.path().join("r_main"));
        let pid = child.id();
        let start = process_start(pid).unwrap().to_string();

        // 1. Point 4: agent_pid == shell_pid even when idle -> confirm_required(pane_will_close)
        let lsock = root.path().join("l_shell.sock");
        let hsock = fake_herdr_sock(root.path(), "h_shell");
        let start_c = start.clone();
        let hd = spawn_fake_daemon(&lsock, move |_| {
            daemon_payload("s-shell", pid, &start_c, 1, "idle")
        });
        let hh = spawn_fake_herdr(&hsock, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => serde_json::json!({
                "process_info": { "shell_pid": pid, "foreground_processes": [] }
            }),
            _ => serde_json::json!({}),
        });
        let challenge = stop_existing_pane(
            &jpath,
            &lsock,
            "s-shell",
            "owner",
            "req-sh-1",
            None,
            200,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(challenge.status, "confirm_required");
        let conf = challenge.confirm.clone().unwrap();
        assert!(conf.pane_will_close);
        assert_eq!(conf.reason, "pane_will_close");

        // Token must NOT appear in audit
        let audit_hits: i64 = j.db.query_row(
            "SELECT COUNT(*) FROM audit WHERE event LIKE '%' || ?1 || '%' OR request_id LIKE '%' || ?1 || '%'",
            params![conf.token],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(audit_hits, 0);

        // Expired confirmation refused
        let expired_input = StopConfirmationInput {
            pid: conf.pid,
            start_time: conf.start_time.clone(),
            expires_at: conf.expires_at,
            token: conf.token.clone(),
        };
        let exp_res = stop_existing_pane(
            &jpath,
            &lsock,
            "s-shell",
            "owner",
            "req-sh-exp",
            Some(&expired_input),
            conf.expires_at + 1,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(exp_res.status, "refused");
        assert_eq!(exp_res.reason.as_deref(), Some("confirmation_expired"));

        // Mismatched confirmation refused
        let bad_input = StopConfirmationInput {
            pid: conf.pid + 1,
            start_time: conf.start_time.clone(),
            expires_at: conf.expires_at,
            token: conf.token.clone(),
        };
        let bad_res = stop_existing_pane(
            &jpath,
            &lsock,
            "s-shell",
            "owner",
            "req-sh-bad",
            Some(&bad_input),
            205,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(bad_res.status, "refused");
        assert_eq!(bad_res.reason.as_deref(), Some("confirmation_mismatch"));

        // Point 1: Crash right after committing 'signalling' (before SIGINT)
        CRASH_AFTER_SIGNALLING_COMMIT.with(|f| f.set(true));
        let crash_err = stop_existing_pane(
            &jpath,
            &lsock,
            "s-shell",
            "owner",
            "req-sh-crash",
            Some(&expired_input),
            206,
            std::slice::from_ref(&hsock),
        )
        .unwrap_err();
        CRASH_AFTER_SIGNALLING_COMMIT.with(|f| f.set(false));
        assert_eq!(crash_err, ErrorCode::Storage);

        // Replay while child is still alive -> uncertain (never signals again)
        let replay_alive = stop_existing_pane(
            &jpath,
            &lsock,
            "s-shell",
            "owner",
            "req-sh-crash",
            Some(&expired_input),
            207,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(replay_alive.status, "uncertain");
        assert!(child.try_wait().unwrap().is_none());

        // Confirmed token cannot be reused
        let reused_res = stop_existing_pane(
            &jpath,
            &lsock,
            "s-shell",
            "owner",
            "req-sh-reuse",
            Some(&expired_input),
            208,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(reused_res.status, "refused");
        assert_eq!(reused_res.reason.as_deref(), Some("confirmation_reused"));

        // Point 3: Unreadable start time without ESRCH -> Unknown -> uncertain
        FORCE_UNREADABLE_START.with(|f| f.set(true));
        assert_eq!(
            process_liveness(None, pid, &start),
            ProcessExitState::Unknown
        );
        FORCE_UNREADABLE_START.with(|f| f.set(false));

        // Kill child and stop fake herdr; lookup on crash-uncertain must still turn into stopped even with herdr unreachable!
        let _ = child.kill();
        let _ = child.wait();
        stop_fake_herdr(&hsock);
        hh.join().unwrap();
        let lookup_gone = lookup_existing_pane_stop(&jpath, "owner", "req-sh-crash", 209).unwrap();
        assert_eq!(lookup_gone.status, "stopped");
        stop_fake_daemon(&lsock);
        hd.join().unwrap();

        // Point 6: Idle on first read, becomes working right before SIGINT -> confirm_required
        let mut c2 = spawn_signal_test_child("sleep 30", &root.path().join("r_flip"));
        let pid2 = c2.id();
        let start2 = process_start(pid2).unwrap().to_string();
        let lsock2 = root.path().join("l_flip.sock");
        let hsock2 = fake_herdr_sock(root.path(), "h_flip");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_c = calls.clone();
        let hd2 = spawn_fake_daemon(&lsock2, move |_| {
            let n = calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let act = if n == 0 { "idle" } else { "working" };
            daemon_payload("s-flip", pid2, &start2, 1, act)
        });
        let hh2 = spawn_fake_herdr(&hsock2, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => serde_json::json!({
                "process_info": { "shell_pid": 1, "foreground_processes": [{"pid": pid2}] }
            }),
            _ => serde_json::json!({}),
        });
        let flip_res = stop_existing_pane(
            &jpath,
            &lsock2,
            "s-flip",
            "owner",
            "req-flip",
            None,
            300,
            std::slice::from_ref(&hsock2),
        )
        .unwrap();
        assert_eq!(flip_res.status, "confirm_required");
        assert_eq!(flip_res.reason.as_deref(), Some("work_in_progress"));
        assert!(
            c2.try_wait().unwrap().is_none(),
            "must not signal when activity flipped to working"
        );
        let _ = c2.kill();
        let _ = c2.wait();
        stop_fake_daemon(&lsock2);
        hd2.join().unwrap();
        stop_fake_herdr(&hsock2);
        hh2.join().unwrap();

        // Point 7: Retention pruning removes records older than 7 days
        let old_now = 300 + STOP_RETENTION_SECS + 100;
        let tx =
            j.db.transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
        prune_stop_records(&tx, old_now).unwrap();
        tx.commit().unwrap();
        let remaining: i64 =
            j.db.query_row(
                "SELECT COUNT(*) FROM existing_pane_stop_requests",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn real_herdr_stop_ends_agent_while_shell_child_and_pane_survive() {
        let require_herdr =
            std::env::var_os("XMSG_EXECUTOR_REQUIRE_HERDR").is_some_and(|v| v == "1");
        if std::process::Command::new("herdr")
            .arg("--version")
            .output()
            .is_err()
        {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but herdr is not installed");
            }
            return;
        }
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let root_path = root.path().canonicalize().unwrap();
        std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Some(srv) = start_scratch_herdr(&root_path, "stop-test") else {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but scratch herdr failed to start");
            }
            return;
        };
        let d = Instant::now() + Duration::from_secs(3);
        herdr_rpc(
            &srv.sock,
            "workspace.create",
            serde_json::json!({"cwd": &root_path, "label": "stop"}),
            d,
        )
        .unwrap();

        let ready_agent = root_path.join("agent.ready");
        let ready_child = root_path.join("child.ready");
        let child_pid_file = root_path.join("child.pid");
        let agent_cmd = format!(
            "sh -c 'sh -c \"echo \\$\\$ > {}; touch {}; sleep 30\" & trap \"exit 0\" INT; touch {}; while :; do sleep 1; done'",
            child_pid_file.display(),
            ready_child.display(),
            ready_agent.display(),
        );
        herdr_rpc(
            &srv.sock,
            "pane.send_input",
            serde_json::json!({"pane_id": "w1:p1", "text": agent_cmd, "keys": ["Enter"]}),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while (!ready_agent.exists() || !ready_child.exists()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            ready_agent.exists() && ready_child.exists(),
            "agent/child did not start in real herdr"
        );

        let pinfo = herdr_rpc(
            &srv.sock,
            "pane.process_info",
            serde_json::json!({"pane_id": "w1:p1"}),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        let shell_pid = pinfo["process_info"]["shell_pid"].as_u64().unwrap() as u32;
        let child_pid: u32 = std::fs::read_to_string(&child_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let agent_pid = pinfo["process_info"]["foreground_processes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| {
                p["cmdline"]
                    .as_str()
                    .is_some_and(|c| c.contains("while :; do sleep 1; done"))
            })
            .filter_map(|p| p["pid"].as_u64().map(|v| v as u32))
            .find(|&p| p != child_pid && p != shell_pid)
            .expect("agent pid in foreground_processes");
        let agent_start = process_start(agent_pid).unwrap().to_string();

        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r1", 100).unwrap();
        let lsock = root.path().join("list.sock");
        let hd = spawn_fake_daemon(&lsock, move |_| {
            daemon_payload("sess-real-stop", agent_pid, &agent_start, 1, "idle")
        });

        let res = stop_existing_pane(
            &jpath,
            &lsock,
            "sess-real-stop",
            "owner",
            "req-real-stop",
            None,
            101,
            std::slice::from_ref(&srv.sock),
        )
        .unwrap();
        assert_eq!(res.status, "stopped", "res={res:?} agent_pid={agent_pid} shell_pid={shell_pid} child_pid={child_pid} pinfo={pinfo:?}");
        assert_eq!(res.pane_closed, Some(false));

        // Repeated request_id returns same stopped result without signalling again.
        let replay = stop_existing_pane(
            &jpath,
            &lsock,
            "sess-real-stop",
            "owner",
            "req-real-stop",
            None,
            102,
            std::slice::from_ref(&srv.sock),
        )
        .unwrap();
        assert_eq!(replay, res);

        // Shell, w1:p1 pane, and child of the agent all survived!
        assert!(process_start(shell_pid).is_some(), "shell_pid must survive");
        assert!(
            process_start(child_pid).is_some(),
            "child of agent must survive"
        );
        let panes = herdr_rpc(
            &srv.sock,
            "pane.list",
            serde_json::json!({}),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(panes["panes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["pane_id"] == "w1:p1"));

        unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGTERM) };
        stop_fake_daemon(&lsock);
        hd.join().unwrap();
    }

    #[test]
    fn stop_table_b_signal_count_actor_session_bounds_recheck_and_group() {
        let root = tempfile::tempdir().unwrap();
        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r-on", 100).unwrap();

        // 1. Signal-counting fake agent + group-signal child (child keeps SIGINT=SIG_DFL).
        // If killpg were used, the child would die; signalling agent_pid only keeps child alive.
        let sig_log = root.path().join("sig.log");
        let child_pid_file = root.path().join("grp_child.pid");
        let ready = root.path().join("py.ready");
        let py_script = [
            "import signal, subprocess, sys, time, pathlib",
            &format!(
                "pathlib.Path({:?}).write_text(str(subprocess.Popen(['sleep', '30']).pid))",
                child_pid_file.to_string_lossy()
            ),
            "def h(signum, _):",
            &format!(
                "    open({:?}, 'a').write(f'{{signum}}\\n')",
                sig_log.to_string_lossy()
            ),
            "    if signum == signal.SIGTERM:",
            "        sys.exit(0)",
            "signal.signal(signal.SIGINT, h)",
            "signal.signal(signal.SIGTERM, h)",
            &format!(
                "pathlib.Path({:?}).write_text('1')",
                ready.to_string_lossy()
            ),
            "while True:",
            "    time.sleep(0.1)",
        ]
        .join("\n");
        let mut py = std::process::Command::new("python3")
            .arg("-c")
            .arg(&py_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let d = Instant::now() + Duration::from_secs(5);
        while !ready.exists() && Instant::now() < d {
            if let Ok(Some(st)) = py.try_wait() {
                let mut err = String::new();
                if let Some(mut s) = py.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                panic!("python fake agent exited early ({st}): {err}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready.exists(), "python fake agent did not start");
        let py_pid = py.id();
        let py_start = process_start(py_pid).unwrap().to_string();
        let grp_child_pid: u32 = std::fs::read_to_string(&child_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        let lsock = root.path().join("l.sock");
        let hsock = fake_herdr_sock(root.path(), "hb");
        let py_start_c = py_start.clone();
        let hd = spawn_fake_daemon(&lsock, move |_| {
            daemon_payload("s1", py_pid, &py_start_c, 1, "working")
        });
        let hh = spawn_fake_herdr(&hsock, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => serde_json::json!({
                "process_info": { "shell_pid": 1, "foreground_processes": [{"pid": py_pid}] }
            }),
            _ => serde_json::json!({}),
        });

        // Token bound to actor="owner" and session="s1"
        let chal = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-c",
            None,
            101,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(chal.status, "confirm_required");
        let c = chal.confirm.unwrap();
        let conf = StopConfirmationInput {
            pid: c.pid,
            start_time: c.start_time.clone(),
            expires_at: c.expires_at,
            token: c.token.clone(),
        };

        // Other actor refused
        let other_actor = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "other-owner",
            "req-oa",
            Some(&conf),
            102,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(other_actor.status, "refused");
        assert_eq!(other_actor.reason.as_deref(), Some("confirmation_mismatch"));

        // Other session refused
        let lsock_s2 = root.path().join("l_s2.sock");
        let py_start_c2 = py_start.clone();
        let hd_s2 = spawn_fake_daemon(&lsock_s2, move |_| {
            daemon_payload("s2", py_pid, &py_start_c2, 1, "working")
        });
        let other_sess = stop_existing_pane(
            &jpath,
            &lsock_s2,
            "s2",
            "owner",
            "req-os",
            Some(&conf),
            103,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(other_sess.status, "refused");
        assert_eq!(other_sess.reason.as_deref(), Some("confirmation_mismatch"));
        stop_fake_daemon(&lsock_s2);
        hd_s2.join().unwrap();

        // Missing activity_state field in daemon JSON -> confirm_required(activity_unknown)
        let lsock_nofield = root.path().join("l_nf.sock");
        let py_start_c3 = py_start.clone();
        let hd_nf = spawn_fake_daemon(&lsock_nofield, move |_| {
            serde_json::json!({
                "recipients": [{
                    "address": "s1@test-host",
                    "process_liveness": {
                        "state": "live",
                        "reason": "identity_match",
                        "pid": py_pid,
                        "start_time": py_start_c3,
                        "shared_pid_count": 1
                    }
                }],
                "truncated": false
            })
        });
        let nf_res = stop_existing_pane(
            &jpath,
            &lsock_nofield,
            "s1",
            "owner",
            "req-nf",
            None,
            104,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(nf_res.status, "confirm_required");
        assert_eq!(nf_res.reason.as_deref(), Some("activity_unknown"));
        stop_fake_daemon(&lsock_nofield);
        hd_nf.join().unwrap();

        // Crash after committing signalling -> lookup & replay send 0 signals!
        CRASH_AFTER_SIGNALLING_COMMIT.with(|f| f.set(true));
        let _ = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-crash0",
            Some(&conf),
            105,
            std::slice::from_ref(&hsock),
        )
        .unwrap_err();
        CRASH_AFTER_SIGNALLING_COMMIT.with(|f| f.set(false));
        let lk = lookup_existing_pane_stop(&jpath, "owner", "req-crash0", 106).unwrap();
        assert_eq!(lk.status, "uncertain");
        let rp = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-crash0",
            Some(&conf),
            107,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(rp.status, "uncertain");
        assert!(
            !sig_log.exists(),
            "lookup/replay of crashed stop must send 0 signals"
        );

        // Pane drops right before SIGINT -> refused(not_in_pane), 0 signals
        let hsock_pre_int = fake_herdr_sock(root.path(), "h_pre_int");
        let calls_int = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_int_c = calls_int.clone();
        let hh_pre_int = spawn_fake_herdr(&hsock_pre_int, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => {
                let n = calls_int_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let fg = if n < 2 {
                    serde_json::json!([{"pid": py_pid}])
                } else {
                    serde_json::json!([])
                };
                serde_json::json!({"process_info": { "shell_pid": 1, "foreground_processes": fg }})
            }
            _ => serde_json::json!({}),
        });
        let chal2 = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-c2",
            None,
            108,
            std::slice::from_ref(&hsock),
        )
        .unwrap()
        .confirm
        .unwrap();
        let conf2 = StopConfirmationInput {
            pid: chal2.pid,
            start_time: chal2.start_time,
            expires_at: chal2.expires_at,
            token: chal2.token,
        };
        clear_cache_session("s1");
        let pre_int_res = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-pre-int",
            Some(&conf2),
            109,
            std::slice::from_ref(&hsock_pre_int),
        )
        .unwrap();
        assert_eq!(pre_int_res.status, "refused");
        assert_eq!(pre_int_res.reason.as_deref(), Some("not_in_pane"));
        assert!(
            !sig_log.exists(),
            "pane change before SIGINT must send 0 signals"
        );
        stop_fake_herdr(&hsock_pre_int);
        hh_pre_int.join().unwrap();

        // Pane drops right before SIGTERM (after SIGINT) -> uncertain(not_in_pane), only 1 SIGINT, 0 SIGTERM
        let hsock_pre_term = fake_herdr_sock(root.path(), "h_pre_term");
        let calls_term = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_term_c = calls_term.clone();
        let hh_pre_term = spawn_fake_herdr(&hsock_pre_term, move |method, _| match method {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => {
                let n = calls_term_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let fg = if n < 3 {
                    serde_json::json!([{"pid": py_pid}])
                } else {
                    serde_json::json!([])
                };
                serde_json::json!({"process_info": { "shell_pid": 1, "foreground_processes": fg }})
            }
            _ => serde_json::json!({}),
        });
        let chal3 = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-c3",
            None,
            110,
            std::slice::from_ref(&hsock),
        )
        .unwrap()
        .confirm
        .unwrap();
        let conf3 = StopConfirmationInput {
            pid: chal3.pid,
            start_time: chal3.start_time,
            expires_at: chal3.expires_at,
            token: chal3.token,
        };
        clear_cache_session("s1");
        let pre_term_res = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-pre-term",
            Some(&conf3),
            111,
            std::slice::from_ref(&hsock_pre_term),
        )
        .unwrap();
        assert_eq!(pre_term_res.status, "uncertain");
        assert_eq!(pre_term_res.reason.as_deref(), Some("not_in_pane"));
        let sigs_after_pre_term = std::fs::read_to_string(&sig_log).unwrap_or_default();
        assert_eq!(
            sigs_after_pre_term.lines().count(),
            1,
            "must receive only SIGINT, not SIGTERM: {sigs_after_pre_term}"
        );
        stop_fake_herdr(&hsock_pre_term);
        hh_pre_term.join().unwrap();

        // Full stop: SIGINT ignored -> SIGTERM exits python agent, and group child (SIGINT=SIG_DFL) SURVIVES!
        let chal4 = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-c4",
            None,
            112,
            std::slice::from_ref(&hsock),
        )
        .unwrap()
        .confirm
        .unwrap();
        let conf4 = StopConfirmationInput {
            pid: chal4.pid,
            start_time: chal4.start_time,
            expires_at: chal4.expires_at,
            token: chal4.token,
        };
        clear_cache_session("s1");
        let final_res = stop_existing_pane(
            &jpath,
            &lsock,
            "s1",
            "owner",
            "req-final",
            Some(&conf4),
            113,
            std::slice::from_ref(&hsock),
        )
        .unwrap();
        assert_eq!(final_res.status, "stopped");
        assert!(
            process_start(grp_child_pid).is_some(),
            "child with SIGINT=SIG_DFL in agent group must survive"
        );

        unsafe { libc::kill(grp_child_pid as libc::pid_t, libc::SIGTERM) };
        let _ = py.wait();
        stop_fake_daemon(&lsock);
        hd.join().unwrap();
        stop_fake_herdr(&hsock);
        hh.join().unwrap();
    }

    #[test]
    fn stop_concurrency_limit_same_session_same_id_and_pending_lookup() {
        let root = tempfile::tempdir().unwrap();
        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r-on", 100).unwrap();

        // Two slow agents that ignore SIGINT (take >=2s) and exit on SIGTERM.
        let mut c1 = spawn_signal_test_child(
            "trap '' INT; trap 'exit 0' TERM; touch '__READY__'; while :; do sleep 1; done",
            &root.path().join("r1"),
        );
        let mut c2 = spawn_signal_test_child(
            "trap '' INT; trap 'exit 0' TERM; touch '__READY__'; while :; do sleep 1; done",
            &root.path().join("r2"),
        );
        let (p1, p2) = (c1.id(), c2.id());
        let (s1, s2) = (
            process_start(p1).unwrap().to_string(),
            process_start(p2).unwrap().to_string(),
        );

        // Record a finished stop for sess-1 first so we can verify replay during an active stop (item 6).
        let finished_reply = ExistingPaneStopReply {
            status: "stopped".into(),
            request_id: "req-c1-prev".into(),
            session_id: "sess-1".into(),
            reason: None,
            pane_closed: Some(false),
            confirm: None,
        };
        store_terminal_stop_reply(
            &mut j,
            &StopReplyMeta {
                actor: "owner",
                request_id: "req-c1-prev",
                input_digest: &stop_input_digest("sess-1", None),
                pid: Some(p1),
                start_time: Some(&s1),
                audit_event: None,
                now: 199,
            },
            &finished_reply,
        )
        .unwrap();

        let ls1 = root.path().join("l1.sock");
        let ls2 = root.path().join("l2.sock");
        let hs1 = fake_herdr_sock(root.path(), "h1");
        let hs2 = fake_herdr_sock(root.path(), "h2");
        let hd1 = spawn_fake_daemon(&ls1, move |_| daemon_payload("sess-1", p1, &s1, 1, "idle"));
        let hd2 = spawn_fake_daemon(&ls2, move |_| daemon_payload("sess-2", p2, &s2, 1, "idle"));
        let hh1 = spawn_fake_herdr(&hs1, move |m, _| match m {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => {
                serde_json::json!({"process_info": {"shell_pid": 1, "foreground_processes": [{"pid": p1}]}})
            }
            _ => serde_json::json!({}),
        });
        let hh2 = spawn_fake_herdr(&hs2, move |m, _| match m {
            "pane.list" => serde_json::json!({"panes":[{"pane_id":"w1:p1"}]}),
            "pane.process_info" => {
                serde_json::json!({"process_info": {"shell_pid": 1, "foreground_processes": [{"pid": p2}]}})
            }
            _ => serde_json::json!({}),
        });

        let jpath_c1 = jpath.clone();
        let ls1_c = ls1.clone();
        let hs1_c = hs1.clone();
        let t1 = std::thread::spawn(move || {
            stop_existing_pane(
                &jpath_c1,
                &ls1_c,
                "sess-1",
                "owner",
                "req-c1",
                None,
                200,
                std::slice::from_ref(&hs1_c),
            )
            .unwrap()
        });
        let jpath_c2 = jpath.clone();
        let ls2_c = ls2.clone();
        let hs2_c = hs2.clone();
        let t2 = std::thread::spawn(move || {
            stop_existing_pane(
                &jpath_c2,
                &ls2_c,
                "sess-2",
                "owner",
                "req-c2",
                None,
                200,
                std::slice::from_ref(&hs2_c),
            )
            .unwrap()
        });

        // Wait until both stops are in-flight in STOP_COORDINATOR.
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_deadline {
            let count = stop_coordinator()
                .lock()
                .unwrap()
                .get(&jpath)
                .map_or(0, |c| c.active_sessions.len());
            if count == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            stop_coordinator()
                .lock()
                .unwrap()
                .get(&jpath)
                .map_or(0, |c| c.active_sessions.len()),
            2
        );

        // 1. Third stop refused as busy; unrelated get_policy stays fast (< 500ms).
        let t_pol = Instant::now();
        let _ = get_policy(&j.db, Some("sess-1")).unwrap();
        assert!(t_pol.elapsed() < Duration::from_millis(500));
        let busy_res = stop_existing_pane(
            &jpath,
            &ls1,
            "sess-3",
            "owner",
            "req-c3",
            None,
            201,
            std::slice::from_ref(&hs1),
        )
        .unwrap();
        assert_eq!(busy_res.status, "refused");
        assert_eq!(busy_res.reason.as_deref(), Some("busy"));

        // 2. Different request_id on sess-1 refused as stop_in_progress.
        let dup_sess = stop_existing_pane(
            &jpath,
            &ls1,
            "sess-1",
            "owner",
            "req-c1-other",
            None,
            201,
            std::slice::from_ref(&hs1),
        )
        .unwrap();
        assert_eq!(dup_sess.status, "refused");
        assert_eq!(dup_sess.reason.as_deref(), Some("stop_in_progress"));

        // 3. Lookup while running returns pending(still_stopping) and writes 0 uncertain audit rows.
        let pending_lk = lookup_existing_pane_stop(&jpath, "owner", "req-c1", 201).unwrap();
        assert_eq!(pending_lk.status, "pending");
        assert_eq!(pending_lk.reason.as_deref(), Some("still_stopping"));
        let uncertain_audits: i64 =
            j.db.query_row(
                "SELECT COUNT(*) FROM audit WHERE event='existing_pane_stop_uncertain'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(uncertain_audits, 0);

        // 4. Same (actor, request_id) sent while running returns pending(still_stopping) at once without waiting,
        //    and an unrelated call stays quick with two stops and both ids repeated (item 5).
        let t_dup = Instant::now();
        let r1_dup = stop_existing_pane(
            &jpath,
            &ls1,
            "sess-1",
            "owner",
            "req-c1",
            None,
            201,
            std::slice::from_ref(&hs1),
        )
        .unwrap();
        let r2_dup = stop_existing_pane(
            &jpath,
            &ls2,
            "sess-2",
            "owner",
            "req-c2",
            None,
            201,
            std::slice::from_ref(&hs2),
        )
        .unwrap();
        let _ = get_policy(&j.db, Some("sess-1")).unwrap();
        assert!(t_dup.elapsed() < Duration::from_millis(500));
        assert_eq!(r1_dup.status, "pending");
        assert_eq!(r1_dup.reason.as_deref(), Some("still_stopping"));
        assert_eq!(r2_dup.status, "pending");
        assert_eq!(r2_dup.reason.as_deref(), Some("still_stopping"));

        // 4b. Replay of a finished id on sess-1 while req-c1 runs returns its recorded result, not stop_in_progress (item 6).
        let replay_prev = stop_existing_pane(
            &jpath,
            &ls1,
            "sess-1",
            "owner",
            "req-c1-prev",
            None,
            201,
            std::slice::from_ref(&hs1),
        )
        .unwrap();
        assert_eq!(replay_prev, finished_reply);

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(r1.status, "stopped");
        assert_eq!(r2.status, "stopped");

        // 5. Unrecorded lookup records not_recorded in one tx; later stop with that id is refused with nothing signalled (item 1).
        let unrec = lookup_existing_pane_stop(&jpath, "owner", "never-sent", 205).unwrap();
        assert_eq!(unrec.status, "not_recorded");
        let later_stop = stop_existing_pane(
            &jpath,
            &ls1,
            "sess-1",
            "owner",
            "never-sent",
            None,
            206,
            std::slice::from_ref(&hs1),
        )
        .unwrap();
        assert_eq!(later_stop.status, "refused");
        assert_eq!(later_stop.reason.as_deref(), Some("not_recorded"));
        let missing_lsock = root.path().join("missing-daemon.sock");
        let daem_err = stop_existing_pane(
            &jpath,
            &missing_lsock,
            "sess-1",
            "owner",
            "req-daem",
            None,
            206,
            &[],
        )
        .unwrap();
        assert_eq!(daem_err.status, "refused");
        assert_eq!(daem_err.reason.as_deref(), Some("daemon_unavailable"));

        // 6. Panic while holding StopExecutionGuard releases both active_sessions and in_flight (item 8).
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            {
                let mut map = stop_coordinator().lock().unwrap();
                let coord = map.entry(jpath.clone()).or_default();
                coord.in_flight.insert(
                    ("owner".into(), "req-panic".into()),
                    InFlightStop {
                        session_id: "sess-panic".into(),
                        input_digest: "d".into(),
                    },
                );
                coord.active_sessions.insert("sess-panic".into());
            }
            let _guard = StopExecutionGuard {
                journal_path: jpath.clone(),
                actor: "owner".into(),
                request_id: "req-panic".into(),
                session_id: "sess-panic".into(),
                finished: false,
            };
            panic!("simulated mid-stop panic");
        }));
        assert!(panic_res.is_err());
        {
            let map = stop_coordinator().lock().unwrap();
            let coord = map.get(&jpath).unwrap();
            assert!(!coord.active_sessions.contains("sess-panic"));
            assert!(!coord
                .in_flight
                .contains_key(&("owner".into(), "req-panic".into())));
        }
        let after_panic = stop_existing_pane(
            &jpath,
            &missing_lsock,
            "sess-panic",
            "owner",
            "req-after-panic",
            None,
            207,
            &[],
        )
        .unwrap();
        assert_eq!(after_panic.reason.as_deref(), Some("daemon_unavailable"));

        // 7. Stale crashed 'signalling' and 'not_recorded' rows older than 7 days are pruned.
        {
            let tx =
                j.db.transaction_with_behavior(TransactionBehavior::Immediate)
                    .unwrap();
            tx.execute(
                "INSERT INTO existing_pane_stop_requests(actor,request_id,input_digest,session_id,pid,start_time,state,reply_json,updated_at)
                 VALUES('owner','stale-sig','d','s1',1,'1','signalling','',10)",
                [],
            ).unwrap();
            prune_stop_records(&tx, 205 + STOP_RETENTION_SECS + 1).unwrap();
            tx.commit().unwrap();
            let left: i64 =
                j.db.query_row(
                    "SELECT COUNT(*) FROM existing_pane_stop_requests WHERE request_id IN ('stale-sig','never-sent')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(left, 0);
        }

        let _ = c1.wait();
        let _ = c2.wait();
        stop_fake_daemon(&ls1);
        stop_fake_daemon(&ls2);
        hd1.join().unwrap();
        hd2.join().unwrap();
        stop_fake_herdr(&hs1);
        stop_fake_herdr(&hs2);
        hh1.join().unwrap();
        hh2.join().unwrap();
    }

    #[test]
    fn query_daemon_session_reads_reply_after_peer_closes() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let sock = dir.path().join("close.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let body = r#"{"recipients":[{"address":"s1@host","process_liveness":{"pid":123,"start_time":"456","shared_pid_count":1}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            let _ = s.shutdown(std::net::Shutdown::Both);
            drop(s);
        });
        let info = query_daemon_session(&sock, "s1").expect("reply after peer close must succeed");
        assert_eq!(info.pid, 123);
        assert_eq!(info.start_time, "456");
        server.join().unwrap();
    }

    #[test]
    fn herdr_rpc_respects_deadline_when_peer_stays_open() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let sock = dir.path().join("hang.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            let _ = done_rx.recv();
        });
        let start = Instant::now();
        let err = herdr_rpc(
            &sock,
            "pane.list",
            serde_json::json!({}),
            start + Duration::from_millis(120),
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::DeadlineExpired);
        assert!(start.elapsed() < Duration::from_millis(500));
        let _ = done_tx.send(());
        server.join().unwrap();
    }

    #[test]
    fn zombie_child_is_reported_gone_before_wait() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !is_zombie(pid) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(is_zombie(pid), "exited un-reaped child must be zombie");
        assert_eq!(process_liveness(None, pid, "1"), ProcessExitState::Gone);
        let _ = child.wait();
        assert!(!is_zombie(pid));
    }
}
