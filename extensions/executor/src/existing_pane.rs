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
}

pub(crate) fn exchange_lifecycle<T: serde::de::DeserializeOwned>(
    socket: &Path,
    req: &serde_json::Value,
) -> Result<T, ErrorCode> {
    use std::io::{BufRead, BufReader};
    let mut stream = UnixStream::connect(socket).map_err(|_| ErrorCode::SocketUnavailable)?;
    stream
        .set_read_timeout(Some(DAEMON_READ_BUDGET))
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    stream
        .set_write_timeout(Some(DAEMON_READ_BUDGET))
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let mut line = serde_json::to_vec(req).map_err(|_| ErrorCode::MalformedFrame)?;
    line.push(b'\n');
    stream
        .write_all(&line)
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let mut resp = String::new();
    let n = BufReader::new(stream)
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
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ErrorCode::DeadlineExpired)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let encoded_id = percent_encode_query(session_id);
    let req = format!(
        "GET /v1/recipients?read_only=true&liveness=true&kind=instance&id={encoded_id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            ErrorCode::DeadlineExpired
        } else {
            ErrorCode::SocketUnavailable
        }
    })?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(ErrorCode::DeadlineExpired);
        };
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| ErrorCode::SocketUnavailable)?;
        match stream.read(&mut buf) {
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
        return Ok(false);
    }
    let Some(actual_start) = process_start(pid) else {
        return Ok(false);
    };
    Ok(start_time_matches(expected_start, actual_start))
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
        let root = tempfile::tempdir().unwrap();
        let Some(srv_a) = start_scratch_herdr(root.path(), "srv-a") else {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but scratch herdr srv-a failed to start");
            }
            return;
        };
        let Some(srv_b) = start_scratch_herdr(root.path(), "srv-b") else {
            if require_herdr {
                panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but scratch herdr srv-b failed to start");
            }
            return;
        };
        let d = Instant::now() + Duration::from_secs(3);
        herdr_rpc(
            &srv_a.sock,
            "workspace.create",
            serde_json::json!({"cwd": root.path(), "label": "a"}),
            d,
        )
        .unwrap();
        herdr_rpc(
            &srv_b.sock,
            "workspace.create",
            serde_json::json!({"cwd": root.path(), "label": "b"}),
            d,
        )
        .unwrap();

        let sentinel = "PANE_SECRET_SENTINEL_XYZ";
        herdr_rpc(
            &srv_b.sock,
            "pane.send_input",
            serde_json::json!({
                "pane_id": "w1:p1",
                "text": format!("python3 -c \"import time; print('{sentinel}', flush=True); time.sleep(15)\""),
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
                            p["pid"].as_u64().unwrap_or(0) != shell_pid && p["name"] == "python3"
                        })
                    })
                {
                    child_pid = p["pid"].as_u64().and_then(|v| u32::try_from(v).ok());
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let child_pid = child_pid.expect("python3 child in srv_b");
        let start = process_start(child_pid).unwrap().to_string();

        let jpath = test_journal(root.path());
        let mut j = Journal::open_existing(&jpath).unwrap();
        set_all(&mut j, true, "owner", "r1", 100).unwrap();

        let info = DaemonSessionInfo {
            pid: child_pid,
            start_time: start.clone(),
            shared_pid_count: 1,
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
        };
        let wrong_start_info = DaemonSessionInfo {
            pid: self_pid,
            start_time: (self_start + 1).to_string(),
            shared_pid_count: 1,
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
}
