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
const DISCOVERY_BUDGET: Duration = Duration::from_secs(2);
const DAEMON_READ_BUDGET: Duration = Duration::from_secs(2);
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
    if default_sock.exists() {
        out.push(default_sock);
    }
    if let Ok(entries) = std::fs::read_dir(herdr_dir.join("sessions")) {
        for entry in entries.flatten() {
            if out.len() >= MAX_HERDR_SOCKETS {
                break;
            }
            let sock = entry.path().join("herdr.sock");
            if sock.exists() {
                out.push(sock);
            }
        }
    }
    out.truncate(MAX_HERDR_SOCKETS);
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

pub(crate) fn query_daemon_session(
    list_socket: &Path,
    session_id: &str,
) -> Result<DaemonSessionInfo, ErrorCode> {
    let mut stream = UnixStream::connect(list_socket).map_err(|_| ErrorCode::SocketUnavailable)?;
    stream
        .set_read_timeout(Some(DAEMON_READ_BUDGET))
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    stream
        .set_write_timeout(Some(DAEMON_READ_BUDGET))
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let req = "GET /v1/recipients?read_only=true&liveness=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    stream
        .write_all(req.as_bytes())
        .map_err(|_| ErrorCode::SocketUnavailable)?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_DAEMON_HTTP_BYTES {
                    return Err(ErrorCode::ResourceLimit);
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ErrorCode::SocketUnavailable),
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ErrorCode::MalformedFrame)?;
    let body = &raw[split + 4..];
    let snap: DaemonSnapshot =
        serde_json::from_slice(body).map_err(|_| ErrorCode::MalformedFrame)?;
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
        .ok_or(ErrorCode::StaleGeneration)?;
    let live = found.process_liveness.ok_or(ErrorCode::NotSupported)?;
    let pid = live.pid.filter(|&p| p > 0).ok_or(ErrorCode::NotSupported)?;
    let start_time = live
        .start_time
        .filter(|s| !s.is_empty() && s != "0")
        .ok_or(ErrorCode::NotSupported)?;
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
    let panes: Vec<String> = list["panes"]
        .as_array()
        .ok_or(ErrorCode::MalformedFrame)?
        .iter()
        .filter_map(|p| p["pane_id"].as_str().map(str::to_owned))
        .take(MAX_PANES_PER_SOCKET)
        .collect();
    if panes.is_empty() {
        return Ok(None);
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let matches = Mutex::new(Vec::new());
    let timed_out = std::sync::atomic::AtomicBool::new(false);
    let workers = panes.len().min(DISCOVERY_WORKERS);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if Instant::now() >= deadline {
                    timed_out.store(true, std::sync::atomic::Ordering::Relaxed);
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
                        timed_out.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(_) => {}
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
    if timed_out.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(ErrorCode::DeadlineExpired);
    }
    Ok(None)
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
                Err(ErrorCode::DeadlineExpired) => saw_timeout = true,
                Err(ErrorCode::StaleGeneration) => return Err(ErrorCode::StaleGeneration),
                Err(_) => {}
            }
        }
        if found_matches.len() > 1 {
            return Err(ErrorCode::StaleGeneration);
        }
        let Some(chosen) = found_matches.into_iter().next() else {
            return Err(if saw_timeout {
                ErrorCode::DeadlineExpired
            } else {
                ErrorCode::StaleGeneration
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
            .filter(|&r| (1..=MAX_ROWS).contains(&r))
            .unwrap_or(40);
        let after = verify_pane_process(
            &matched.socket,
            &matched.pane_id,
            info.pid,
            &info.start_time,
            deadline.min(Instant::now() + RPC_BUDGET),
        )?;
        if !after || !get_policy(&journal.db, Some(session_id))?.enabled {
            return Err(ErrorCode::StaleGeneration);
        }
        encode(project(text.as_bytes(), rows))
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
        if std::process::Command::new("herdr")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let Some(srv_a) = start_scratch_herdr(root.path(), "srv-a") else {
            return;
        };
        let Some(srv_b) = start_scratch_herdr(root.path(), "srv-b") else {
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
}
