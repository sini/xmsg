use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

use crate::error::AppError;
use crate::process;

pub trait SessionDirs {
    fn to_dirs(&self) -> Vec<PathBuf>;
}

impl SessionDirs for Path {
    fn to_dirs(&self) -> Vec<PathBuf> {
        vec![self.to_path_buf()]
    }
}

impl SessionDirs for PathBuf {
    fn to_dirs(&self) -> Vec<PathBuf> {
        vec![self.clone()]
    }
}

impl SessionDirs for &Path {
    fn to_dirs(&self) -> Vec<PathBuf> {
        vec![self.to_path_buf()]
    }
}

impl SessionDirs for [PathBuf] {
    fn to_dirs(&self) -> Vec<PathBuf> {
        self.to_vec()
    }
}

impl SessionDirs for Vec<PathBuf> {
    fn to_dirs(&self) -> Vec<PathBuf> {
        self.clone()
    }
}

impl SessionDirs for &[PathBuf] {
    fn to_dirs(&self) -> Vec<PathBuf> {
        self.to_vec()
    }
}

impl SessionDirs for &Vec<PathBuf> {
    fn to_dirs(&self) -> Vec<PathBuf> {
        (*self).clone()
    }
}

impl SessionDirs for [&Path] {
    fn to_dirs(&self) -> Vec<PathBuf> {
        self.iter().map(|p| p.to_path_buf()).collect()
    }
}

impl SessionDirs for &[&Path] {
    fn to_dirs(&self) -> Vec<PathBuf> {
        self.iter().map(|p| p.to_path_buf()).collect()
    }
}

pub fn expand_tilde(p: PathBuf) -> PathBuf {
    let lookup = crate::install_paths::SystemHomeLookup;
    let env = crate::install_paths::ResolveEnv::from_process(&lookup);
    crate::install_paths::expand_explicit_path(&p, &env).unwrap_or(p)
}

pub fn resolve_sessions_dirs(dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut raw_dirs = dirs;
    if raw_dirs.is_empty() {
        if let Ok(val) =
            std::env::var("XMSG_SESSIONS_DIRS").or_else(|_| std::env::var("XMSG_SESSIONS_DIR"))
        {
            for part in val.split(':') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    raw_dirs.push(PathBuf::from(trimmed));
                }
            }
        }
    }

    let lookup = crate::install_paths::SystemHomeLookup;
    let env = crate::install_paths::ResolveEnv::from_process(&lookup);

    if raw_dirs.is_empty() {
        // Optional harness discovery input: omit when account home is unavailable; never fall back to CWD.
        return crate::install_paths::resolve_optional_home(&env)
            .map(|home| vec![home.join(".claude").join("sessions")])
            .unwrap_or_default();
    }

    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for p in raw_dirs {
        let p_str = p.to_string_lossy();
        let parts: Vec<&str> = if p_str.contains(':') {
            p_str.split(':').collect()
        } else {
            vec![&p_str]
        };

        for part in parts {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = expand_tilde(PathBuf::from(trimmed));
            let canonical_key =
                std::fs::canonicalize(&expanded).unwrap_or_else(|_| expanded.clone());
            if seen.insert(canonical_key) {
                result.push(expanded);
            }
        }
    }

    if result.is_empty() {
        return crate::install_paths::resolve_optional_home(&env)
            .map(|home| vec![home.join(".claude").join("sessions")])
            .unwrap_or_default();
    }

    result
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionFileEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<crate::locator::Environment>,
    pub pid: u32,
    pub session_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_source: Option<String>,
    #[serde(skip)]
    pub forked_from: Option<String>,
    #[serde(skip)]
    pub sessions_root: Option<PathBuf>,
    pub cwd: String,
    pub status: String,
    pub kind: String,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    pub started_at: u64,
    pub updated_at: u64,
    pub proc_start: String,
    pub messaging_socket_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub session_id: String,
    pub name: Option<String>,
    pub pid: u32,
    pub cwd: String,
    pub status: String,
    pub kind: String,
    pub entrypoint: Option<String>,
    pub version: Option<String>,
    pub started_at: u64,
    pub updated_at: u64,
    #[serde(default = "default_unknown_harness")]
    pub harness: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered: Option<bool>,
}

fn default_unknown_harness() -> String {
    "unknown".to_string()
}

/// Encodes a working directory into Claude Code's `projects/<dir>` segment.
pub(crate) fn encode_claude_project_dir(cwd: &str) -> String {
    cwd.encode_utf16()
        .map(|unit| match char::from_u32(unit.into()) {
            Some(c) if c.is_ascii_alphanumeric() => c,
            _ => '-',
        })
        .collect()
}

fn is_uuid_shape(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClaudeLineageRead {
    Unresolved,
    NotForked,
    ForkedFrom(String),
}

/// Reads `forkedFrom.sessionId` from the head of a Claude transcript in `sessions_dir`'s root
/// (bounded to 64 KiB / 64 lines, verifying row `sessionId == session_id`).
/// Only concludes `NotForked` once a complete conversation/system/user/assistant/attachment record
/// is observed without a trailing partial line; otherwise returns `Unresolved` so callers retry.
pub(crate) fn read_claude_forked_from_in_root(
    sessions_dir: &Path,
    cwd: &str,
    session_id: &str,
) -> ClaudeLineageRead {
    use std::io::Read;

    const MAX_HEAD_BYTES: usize = 64 * 1024;
    const MAX_HEAD_LINES: usize = 64;

    if !is_uuid_shape(session_id) {
        return ClaudeLineageRead::NotForked;
    }
    if cwd.is_empty() {
        return ClaudeLineageRead::Unresolved;
    }
    let Some(root) = sessions_dir.parent() else {
        return ClaudeLineageRead::Unresolved;
    };
    let project_dir = root.join("projects").join(encode_claude_project_dir(cwd));
    let Ok(dir) = crate::transcript_fs::open_owned_directory(&project_dir) else {
        return ClaudeLineageRead::Unresolved;
    };
    let file_name = format!("{session_id}.jsonl");
    let Ok(file) = crate::transcript_fs::open_owned_file(&dir, file_name.as_ref()) else {
        return ClaudeLineageRead::Unresolved;
    };
    let mut buf = Vec::new();
    if file
        .take((MAX_HEAD_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return ClaudeLineageRead::Unresolved;
    }
    let hit_byte_cap = buf.len() > MAX_HEAD_BYTES;
    if hit_byte_cap {
        buf.truncate(MAX_HEAD_BYTES);
    }
    let text = String::from_utf8_lossy(&buf);
    let has_trailing_partial = !hit_byte_cap && !text.is_empty() && !text.ends_with('\n');
    let mut saw_conclusive_record = false;
    let mut saw_partial_line = has_trailing_partial;

    for raw_line in text.lines().take(MAX_HEAD_LINES) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            saw_partial_line = true;
            continue;
        };
        if val.get("sessionId").and_then(|s| s.as_str()) != Some(session_id) {
            continue;
        }
        if let Some(parent_id) = val
            .get("forkedFrom")
            .and_then(|f| f.get("sessionId"))
            .and_then(|s| s.as_str())
        {
            if parent_id != session_id && is_uuid_shape(parent_id) {
                return ClaudeLineageRead::ForkedFrom(parent_id.to_string());
            }
        }
        if matches!(
            val.get("type").and_then(|t| t.as_str()),
            Some("user" | "assistant" | "system" | "attachment")
        ) {
            saw_conclusive_record = true;
        }
    }
    if saw_conclusive_record && !saw_partial_line {
        ClaudeLineageRead::NotForked
    } else {
        ClaudeLineageRead::Unresolved
    }
}

impl From<SessionFileEntry> for Session {
    fn from(entry: SessionFileEntry) -> Self {
        Self {
            session_id: entry.session_id,
            // A label containing `@` or `·` is dropped; the session stays listed (AM-8).
            name: entry.name.as_deref().and_then(crate::inbox::clean_label),
            pid: entry.pid,
            cwd: entry.cwd,
            status: entry.status,
            kind: entry.kind,
            entrypoint: entry.entrypoint,
            version: entry.version,
            started_at: entry.started_at,
            updated_at: entry.updated_at,
            harness: "claude".to_string(),
            registered: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SessionsQuery {
    pub cwd: Option<String>,
    pub status: Option<String>,
    pub peer: Option<String>,
}

pub fn is_pid_live(pid: u32, expected_proc_start: &str) -> bool {
    process::claude_proc_start_matches(Path::new(process::LIVE_PROC_ROOT), pid, expected_proc_start)
}

pub fn is_pid_live_in(proc_root: &Path, pid: u32, expected_proc_start: &str) -> bool {
    process::claude_proc_start_matches(proc_root, pid, expected_proc_start)
}

/// Validates a `messaging_socket_path` from a `SessionFileEntry` (XB2 F3):
/// - must be an absolute path (`is_absolute()`),
/// - must contain no `..` (`Component::ParentDir`),
/// - must not name `xmsg`'s own sockets (`agent.sock`, `register.sock`, `http.sock`,
///   `leaf-register.sock`) or reside directly inside `.../xmsg/<file>`,
/// - must have a parent directory that is not `/`, not `/dev`/`/proc`/`/sys`/`/etc`, and
///   when the path exists on disk, `symlink_metadata` must not be a symlink, regular file,
///   directory, FIFO, block, or char device (only a Unix socket or not-yet-bound path).
pub fn validate_messaging_socket_path(sock: &Path) -> Result<(), AppError> {
    use std::path::Component;
    if !sock.is_absolute() {
        return Err(AppError::BadRequest(format!(
            "messaging_socket_path '{}' must be an absolute path",
            sock.display()
        )));
    }
    if sock.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::BadRequest(format!(
            "messaging_socket_path '{}' must not contain '..'",
            sock.display()
        )));
    }
    let Some(file_name) = sock.file_name().and_then(|s| s.to_str()) else {
        return Err(AppError::BadRequest(format!(
            "messaging_socket_path '{}' has no file name",
            sock.display()
        )));
    };
    if matches!(
        file_name,
        "agent.sock" | "register.sock" | "http.sock" | "leaf-register.sock"
    ) {
        return Err(AppError::BadRequest(format!(
            "messaging_socket_path '{}' must not name an xmsg daemon socket",
            sock.display()
        )));
    }
    let Some(parent) = sock.parent() else {
        return Err(AppError::BadRequest(format!(
            "messaging_socket_path '{}' has no parent directory",
            sock.display()
        )));
    };
    if parent == Path::new("/") {
        return Err(AppError::BadRequest(format!(
            "messaging_socket_path '{}' must not reside directly in '/'",
            sock.display()
        )));
    }
    for blocked in ["/dev", "/proc", "/sys", "/etc", "/private/etc"] {
        if sock.starts_with(blocked) {
            return Err(AppError::BadRequest(format!(
                "messaging_socket_path '{}' is not in an allowed socket directory",
                sock.display()
            )));
        }
    }
    if let Ok(canon_parent) = std::fs::canonicalize(parent) {
        if canon_parent == Path::new("/") {
            return Err(AppError::BadRequest(format!(
                "messaging_socket_path '{}' must not reside directly in '/'",
                sock.display()
            )));
        }
        for blocked in ["/dev", "/proc", "/sys", "/etc", "/private/etc"] {
            if canon_parent.starts_with(blocked) {
                return Err(AppError::BadRequest(format!(
                    "messaging_socket_path '{}' is not in an allowed socket directory",
                    sock.display()
                )));
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(sock) {
        use std::os::unix::fs::FileTypeExt;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_socket() {
            return Err(AppError::BadRequest(format!(
                "messaging_socket_path '{}' is not a Unix domain socket",
                sock.display()
            )));
        }
    }
    Ok(())
}

/// Validates a `SessionFileEntry` at ingestion and use sites (XB2 F3):
/// requires a UUID-shaped `session_id` and a valid `messaging_socket_path`.
pub fn validate_session_file_entry(entry: &SessionFileEntry) -> bool {
    crate::claim::is_uuid_shaped(&entry.session_id)
        && validate_messaging_socket_path(Path::new(&entry.messaging_socket_path)).is_ok()
}

/// Reads all session files across `sessions_dirs`, ignoring `.key` files and invalid entries.
/// If the same sessionId appears in multiple directories, an error is logged once
/// and the duplicate session is excluded from the returned entries (fail closed).
pub fn read_session_entries(sessions_dirs: &(impl SessionDirs + ?Sized)) -> Vec<SessionFileEntry> {
    let dirs = sessions_dirs.to_dirs();
    let mut entries: Vec<SessionFileEntry> = Vec::new();

    for dir in &dirs {
        let read_dir = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => {
                debug!(
                    "Unable to read sessions directory {}: {}",
                    dir.display(),
                    err
                );
                continue;
            }
        };

        for entry in read_dir.flatten() {
            let path = entry.path();
            // Strictly ignore anything that is not a .json file (e.g. .key files, sockets)
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }

            let content = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(e) => {
                    warn!("Failed reading session file {}: {}", path.display(), e);
                    continue;
                }
            };

            match serde_json::from_str::<SessionFileEntry>(&content) {
                Ok(session_entry) => {
                    if !validate_session_file_entry(&session_entry) {
                        warn!(
                            "Ignoring session file {} with invalid session_id or messaging_socket_path",
                            path.display()
                        );
                        continue;
                    }
                    entries.push(session_entry);
                }
                Err(e) => {
                    warn!("Failed parsing session file {}: {}", path.display(), e);
                }
            }
        }
    }

    entries
}

pub(crate) fn read_session_entries_for_inventory(
    sessions_dirs: &(impl SessionDirs + ?Sized),
) -> (Vec<SessionFileEntry>, bool) {
    read_session_entries_with_witness(sessions_dirs, |_, _| {})
}

pub(crate) fn read_session_entries_with_witness(
    sessions_dirs: &(impl SessionDirs + ?Sized),
    mut witness: impl FnMut(&Path, Option<&std::fs::Metadata>),
) -> (Vec<SessionFileEntry>, bool) {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    const MAX_DIRS: usize = 32;
    const MAX_ENTRIES: usize = 4096;
    const MAX_FILE_BYTES: usize = 64 * 1024;
    const MAX_BYTES: usize = 8 * 1024 * 1024;

    let mut entries = Vec::new();
    let mut attempted = 0;
    let mut bytes_read = 0;
    let dirs = sessions_dirs.to_dirs();
    let mut partial = dirs.len() > MAX_DIRS;
    for dir in dirs.into_iter().take(MAX_DIRS) {
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() && meta.uid() == crate::agent::current_uid() => {
                witness(&dir, Some(&meta));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                witness(&dir, None);
                continue;
            }
            _ => {
                partial = true;
                continue;
            }
        }
        let files = match std::fs::read_dir(&dir) {
            Ok(files) => files,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                partial = true;
                continue;
            }
        };
        for file in files {
            if attempted == MAX_ENTRIES || bytes_read >= MAX_BYTES {
                return (entries, true);
            }
            attempted += 1;
            let Ok(file) = file else {
                partial = true;
                continue;
            };
            if file.path().extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            enum ReadOutcome {
                Bytes(Vec<u8>),
                NotFound,
                Failed,
            }
            let file_path = file.path();
            let mut read = || -> ReadOutcome {
                let file = match std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&file_path)
                {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return ReadOutcome::NotFound;
                    }
                    Err(_) => return ReadOutcome::Failed,
                };
                let Ok(meta) = file.metadata() else {
                    return ReadOutcome::Failed;
                };
                if !meta.is_file() || meta.uid() != crate::agent::current_uid() {
                    return ReadOutcome::Failed;
                }
                witness(&file_path, Some(&meta));
                let mut bytes = Vec::new();
                if file
                    .take((MAX_FILE_BYTES.min(MAX_BYTES - bytes_read) + 1) as u64)
                    .read_to_end(&mut bytes)
                    .is_err()
                {
                    return ReadOutcome::Failed;
                }
                ReadOutcome::Bytes(bytes)
            };
            let bytes = match read() {
                ReadOutcome::Bytes(b) => b,
                ReadOutcome::NotFound => continue,
                ReadOutcome::Failed => {
                    partial = true;
                    continue;
                }
            };
            bytes_read += bytes.len();
            if bytes.len() > MAX_FILE_BYTES || bytes_read > MAX_BYTES {
                partial = true;
                continue;
            }
            match serde_json::from_slice::<SessionFileEntry>(&bytes) {
                Ok(mut entry) if validate_session_file_entry(&entry) => {
                    entry.sessions_root = Some(dir.clone());
                    entries.push(entry);
                }
                _ => partial = true,
            }
        }
    }
    (entries, partial)
}

/// Lists all active (live) sessions matching optional query filters across all configured session directories.
pub fn list_sessions(
    sessions_dirs: &(impl SessionDirs + ?Sized),
    query: &SessionsQuery,
) -> Vec<Session> {
    let entries = read_session_entries(sessions_dirs);
    let mut sessions = Vec::new();

    for entry in entries {
        if !is_pid_live(entry.pid, &entry.proc_start) {
            debug!(
                "Skipping dead/reused session pid {} ({})",
                entry.pid, entry.session_id
            );
            continue;
        }

        if let Some(ref q_cwd) = query.cwd {
            if &entry.cwd != q_cwd && !entry.cwd.starts_with(q_cwd) {
                continue;
            }
        }

        if let Some(ref q_status) = query.status {
            if &entry.status != q_status {
                continue;
            }
        }

        sessions.push(entry.into());
    }

    sessions
}

/// Walks ancestor process parent PIDs up to PID 1,
/// searching for the first ancestor that has an active session file in any directory in `sessions_dirs`.
pub fn find_ancestor_session_in_dirs(
    proc_root: &Path,
    sessions_dirs: &[PathBuf],
    start_pid: u32,
) -> Result<Session, AppError> {
    find_ancestor_session_entry(proc_root, sessions_dirs, start_pid)
        .map(|(_, _, entry)| entry.into())
        .ok_or_else(|| AppError::NotFound("no live ancestor agent session found".to_string()))
}

/// The ancestor walk of [`find_ancestor_session_in_dirs`], returning the matched ancestor's pid,
/// its start token as read from `proc_root`, and its session file.
pub fn find_ancestor_session_entry(
    proc_root: &Path,
    sessions_dirs: &[PathBuf],
    start_pid: u32,
) -> Option<(u32, String, SessionFileEntry)> {
    for (pid, start) in process::Ancestry::new(proc_root, start_pid)
        .skip(1)
        .take(32)
    {
        for dir in sessions_dirs {
            let session_file = dir.join(format!("{pid}.json"));
            if session_file.exists() {
                if let Ok(content) = std::fs::read_to_string(&session_file) {
                    if let Ok(entry) = serde_json::from_str::<SessionFileEntry>(&content) {
                        if validate_session_file_entry(&entry)
                            && process::claude_start_token_matches(
                                proc_root,
                                &start,
                                &entry.proc_start,
                            )
                        {
                            return Some((pid, start, entry));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Compatibility wrapper for single-directory ancestor walk.
pub fn find_ancestor_session_in(
    proc_root: &Path,
    sessions_dir: &Path,
    start_pid: u32,
) -> Result<Session, AppError> {
    find_ancestor_session_in_dirs(proc_root, &[sessions_dir.to_path_buf()], start_pid)
}

/// Convenience wrapper for live runtime ancestor walk using the running system and current PID.
pub fn find_ancestor_session(
    sessions_dirs: &(impl SessionDirs + ?Sized),
) -> Result<Session, AppError> {
    let dirs = sessions_dirs.to_dirs();
    find_ancestor_session_in_dirs(
        Path::new(process::LIVE_PROC_ROOT),
        &dirs,
        std::process::id(),
    )
}
pub fn read_session_entries_checked(
    sessions_dirs: &(impl SessionDirs + ?Sized),
    deadline: std::time::Instant,
) -> Result<Vec<SessionFileEntry>, crate::client::caller_attribution::FailureReason> {
    use crate::client::caller_attribution::FailureReason;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    const MAX_FILES: usize = 4096;
    const MAX_BYTES: u64 = 65536;
    let dirs = sessions_dirs.to_dirs();
    if dirs.len() > 32 {
        return Err(FailureReason::Limit);
    }
    let mut entries = Vec::new();
    let mut seen = 0usize;
    let mut keys = std::collections::HashSet::new();
    for dir in dirs {
        if std::time::Instant::now() >= deadline {
            return Err(FailureReason::Deadline);
        }
        let meta =
            std::fs::symlink_metadata(&dir).map_err(|_| FailureReason::AuthorityUnavailable)?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(FailureReason::AuthorityUnavailable);
        }
        let listing = std::fs::read_dir(&dir).map_err(|_| FailureReason::AuthorityUnavailable)?;
        for item in listing {
            if std::time::Instant::now() >= deadline {
                return Err(FailureReason::Deadline);
            }
            seen += 1;
            if seen > 8192 {
                return Err(FailureReason::Limit);
            }
            let item = item.map_err(|_| FailureReason::AuthorityUnavailable)?;
            let file_path = item.path();
            if file_path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if entries.len() >= MAX_FILES {
                return Err(FailureReason::Limit);
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&file_path)
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            let meta = file
                .metadata()
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.len() > MAX_BYTES
            {
                return Err(FailureReason::AuthorityUnavailable);
            }
            let mut bytes = Vec::new();
            file.take(MAX_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| FailureReason::AuthorityUnavailable)?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(FailureReason::Limit);
            }
            let entry: SessionFileEntry =
                serde_json::from_slice(&bytes).map_err(|_| FailureReason::AuthorityUnavailable)?;
            let socket = std::path::Path::new(&entry.messaging_socket_path);
            if entry.pid == 0
                || entry.proc_start.is_empty()
                || !crate::claim::is_uuid_shaped(&entry.session_id)
                || !socket.is_absolute()
                || socket
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || socket.parent() == Some(std::path::Path::new("/"))
                || matches!(
                    socket.file_name().and_then(|s| s.to_str()),
                    Some("agent.sock" | "register.sock" | "http.sock" | "leaf-register.sock")
                )
            {
                return Err(FailureReason::AuthorityUnavailable);
            }
            if !keys.insert((
                entry.session_id.clone(),
                entry.pid,
                entry.proc_start.clone(),
            )) {
                return Err(FailureReason::Ambiguous);
            }
            entries.push(entry);
        }
    }
    if std::time::Instant::now() >= deadline {
        return Err(FailureReason::Deadline);
    }
    entries.sort_by(|a, b| {
        (&a.session_id, a.pid, &a.proc_start).cmp(&(&b.session_id, b.pid, &b.proc_start))
    });
    Ok(entries)
}
