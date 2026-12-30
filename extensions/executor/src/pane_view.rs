use crate::{
    auth::PeerWitness,
    caller_policy::TrustedCallerContext,
    control::{ErrorCode, RemoteCaller},
    journal::{metadata_error, Journal},
    protocol::{MultiplexerKind, Target, TerminalAttach, Verb},
    runtime_config::{ExecutableArtifact, MultiplexerConfig},
    unix::WireReply,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_BYTES: usize = 32 * 1024;
const COMMAND_BUDGET: Duration = Duration::from_millis(250);
const MAX_COLS: usize = 160;
const MAX_ROWS: usize = 50;

fn capture_budget() -> Duration {
    #[cfg(all(debug_assertions, feature = "test-hooks"))]
    if let Some(millis) = std::env::var("XMSG_EXECUTOR_TEST_PANE_BUDGET_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|millis| (250..=30_000).contains(millis))
    {
        return Duration::from_millis(millis);
    }
    COMMAND_BUDGET
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Frame {
    pub pane_view: Request,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ForwardedFrame {
    pub pane_view: Request,
    pub remote: RemoteCaller,
    pub request_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    session_id: String,
    generation: i64,
}

#[derive(Serialize)]
struct Snapshot {
    text: String,
    truncated: bool,
}

pub(crate) struct Source {
    pub config: MultiplexerConfig,
    pub journal: PathBuf,
    pub budget: Mutex<Budget>,
}

#[derive(Default)]
pub(crate) struct Budget {
    active: usize,
    starts: VecDeque<Instant>,
}

struct Slot<'a>(&'a Mutex<Budget>);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Ok(mut budget) = self.0.lock() {
            budget.active -= 1;
        }
    }
}

impl Source {
    fn reserve(&self, now: Instant) -> Result<Slot<'_>, ErrorCode> {
        let mut budget = self.budget.lock().map_err(|_| ErrorCode::Storage)?;
        while budget
            .starts
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            budget.starts.pop_front();
        }
        if budget.active >= 2 || budget.starts.len() >= 60 {
            return Err(ErrorCode::ResourceLimit);
        }
        budget.active += 1;
        budget.starts.push_back(now);
        Ok(Slot(&self.budget))
    }

    pub(crate) fn read(
        &self,
        ask: Request,
        peer: PeerWitness,
        now: i64,
        remote: Option<(&TrustedCallerContext, &str)>,
    ) -> Result<Vec<u8>, ErrorCode> {
        if !crate::runtime_config::session_name_part(&ask.session_id) || ask.generation <= 0 {
            return Err(ErrorCode::MalformedFrame);
        }
        let _slot = self.reserve(Instant::now())?;
        let mut journal = Journal::open_existing(&self.journal)?;
        let tx = journal
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        let (actor, request_id) = if let Some((caller, request_id)) = remote {
            authorize_remote(&tx, &ask, caller)?;
            (caller.principal().to_owned(), request_id.to_owned())
        } else {
            let actor = format!(
                "local-collector:uid={}:pid={}",
                peer.uid,
                peer.pid.unwrap_or_default()
            );
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
            let request_id = format!(
                "{}:{}:{}",
                ask.session_id,
                ask.generation,
                hex::encode(nonce)
            );
            (actor, request_id)
        };
        let bound = live_binding(&tx, &ask)?;
        crate::journal::audit(&tx, &actor, &request_id, "pane_view_intent", now)?;
        tx.commit().map_err(metadata_error)?;

        let result = capture(&self.config, &bound, Instant::now() + capture_budget());
        let tx = journal
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(metadata_error)?;
        let result = result.and_then(|body| {
            if let Some((caller, _)) = remote {
                authorize_remote(&tx, &ask, caller)?;
            }
            if live_binding(&tx, &ask)? != bound {
                return Err(ErrorCode::StaleGeneration);
            }
            Ok(body)
        });
        let outcome = match &result {
            Ok(body) => format!("pane_view_success:{}", body.len()),
            Err(code) => format!("pane_view_{code}:0"),
        };
        crate::journal::audit(
            &tx,
            &actor,
            &request_id,
            &outcome,
            crate::runtime_process::unix_now()?,
        )?;
        tx.commit().map_err(metadata_error)?;
        result
    }
}

fn authorize_remote(
    tx: &Transaction<'_>,
    ask: &Request,
    caller: &TrustedCallerContext,
) -> Result<(), ErrorCode> {
    crate::caller_admission::require_record_not_revoked(
        tx,
        crate::caller_policy::REMOTE_RECORD,
        1,
    )?;
    let target = Target::Execution {
        session_id: ask.session_id.clone(),
        generation: u64::try_from(ask.generation).map_err(|_| ErrorCode::MalformedFrame)?,
    };
    if !crate::journal::has_current_grant(
        tx,
        &crate::journal::config(tx)?,
        caller.principal(),
        Verb::Pane,
        &target,
    )? {
        return Err(ErrorCode::GrantDenied);
    }
    Ok(())
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Binding {
    socket: (u64, u64),
    session: String,
    window: String,
    pane: String,
    server_pid: u32,
    server_start: u64,
    pane_pid: u32,
    process_starts: ProcessStarts,
    executable_sha256: String,
}

#[derive(Debug, PartialEq, Eq)]
struct LiveBinding {
    attach: TerminalAttach,
    binding: Binding,
}

fn live_binding(db: &rusqlite::Connection, ask: &Request) -> Result<LiveBinding, ErrorCode> {
    if crate::journal::runtime_disabled(db)? {
        return Err(ErrorCode::GrantDenied);
    }
    let (attach, binding): (String, String) = db
        .query_row(
            "SELECT t.record,b.record FROM execution_pane_bindings b
         JOIN execution_terminals t USING(session_id,generation)
         JOIN executions e USING(session_id,generation)
         JOIN sessions s ON s.id=e.session_id AND s.generation=e.generation
         WHERE s.id=?1 AND s.generation=?2 AND s.state='running' AND e.state='running'",
            params![ask.session_id, ask.generation],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?
        .ok_or(ErrorCode::StaleGeneration)?;
    Ok(LiveBinding {
        attach: serde_json::from_str(&attach).map_err(|_| ErrorCode::Storage)?,
        binding: serde_json::from_str(&binding).map_err(|_| ErrorCode::Storage)?,
    })
}

pub(crate) fn record(
    config: &MultiplexerConfig,
    attach: &TerminalAttach,
    launched: &str,
) -> Option<Binding> {
    if !config.observe_pane {
        return None;
    }
    if config.adapter == MultiplexerKind::Herdr {
        let socket = attach
            .socket
            .as_deref()
            .filter(|s| config.socket.as_deref().is_none_or(|cfg_s| cfg_s == *s))?;
        let stamp = socket_stamp(socket).ok()?;
        let pid_start = crate::supervisor::process_start(attach.pid)?;
        let starts = process_starts(attach.pid, attach.pid).ok()?;
        return Some(Binding {
            socket: stamp,
            session: attach.session.clone(),
            window: attach.pane.clone(),
            pane: attach.pane.clone(),
            server_pid: attach.pid,
            server_start: pid_start,
            pane_pid: attach.pid,
            process_starts: starts,
            executable_sha256: config.executable.sha256.clone(),
        });
    }
    let artifact = config.executable.observe_verified().ok()?;
    let (recorded, _) = inspect(config, attach, &artifact, Instant::now() + COMMAND_BUDGET).ok()?;
    let mut fields = launched.split_ascii_whitespace();
    if fields.next() != Some(recorded.session.as_str())
        || fields.next() != Some(recorded.window.as_str())
        || fields.next()?.parse() != Ok(recorded.server_pid)
        || fields.next()?.parse() != Ok(recorded.server_start)
        || fields.next().is_some()
    {
        return None;
    }
    Some(recorded)
}

fn capture(
    config: &MultiplexerConfig,
    live: &LiveBinding,
    deadline: Instant,
) -> Result<Vec<u8>, ErrorCode> {
    if !config.observe_pane || config.executable.sha256 != live.binding.executable_sha256 {
        return Err(ErrorCode::GrantDenied);
    }
    if config.adapter == MultiplexerKind::Herdr {
        return capture_herdr(config, live, deadline);
    }
    let artifact = config.executable.observe_verified()?;
    let (before, dimensions) = inspect(config, &live.attach, &artifact, deadline)?;
    if before != live.binding {
        return Err(ErrorCode::StaleGeneration);
    }
    let (cols, rows) = dimensions;
    if !(1..=MAX_COLS).contains(&cols) || !(1..=MAX_ROWS).contains(&rows) {
        return Err(ErrorCode::ResourceLimit);
    }
    let socket = live
        .attach
        .socket
        .as_deref()
        .ok_or(ErrorCode::NotSupported)?;
    let raw = command(
        config,
        socket,
        &artifact,
        &["capture-pane", "-p", "-t", &live.attach.pane],
        deadline,
    )?;
    let after = inspect(config, &live.attach, &artifact, deadline)?;
    if after != (before, dimensions) {
        return Err(ErrorCode::StaleGeneration);
    }
    encode(project(&raw, rows))
}

fn herdr_rpc(
    socket: &Path,
    method: &str,
    params: serde_json::Value,
    deadline: Instant,
) -> Result<serde_json::Value, ErrorCode> {
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixStream;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ErrorCode::DeadlineExpired);
    }
    let mut stream = UnixStream::connect(socket).map_err(|_| ErrorCode::NotSupported)?;
    let _ = stream.set_read_timeout(Some(remaining));
    let _ = stream.set_write_timeout(Some(remaining.min(Duration::from_secs(1))));
    let req = serde_json::json!({ "id": "1", "method": method, "params": params });
    writeln!(stream, "{req}").map_err(|_| ErrorCode::NotSupported)?;
    let mut line = String::new();
    let n = std::io::BufReader::new(&stream)
        .read_line(&mut line)
        .map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                ErrorCode::DeadlineExpired
            } else {
                ErrorCode::NotSupported
            }
        })?;
    if n == 0 {
        return Err(ErrorCode::NotSupported);
    }
    let resp: serde_json::Value =
        serde_json::from_str(&line).map_err(|_| ErrorCode::MalformedFrame)?;
    if resp.get("error").is_some() {
        return Err(ErrorCode::StaleGeneration);
    }
    Ok(resp["result"].clone())
}

fn inspect_herdr(
    config: &MultiplexerConfig,
    attach: &TerminalAttach,
    socket: &Path,
    deadline: Instant,
) -> Result<Binding, ErrorCode> {
    let info = herdr_rpc(
        socket,
        "pane.process_info",
        serde_json::json!({ "pane_id": attach.pane }),
        deadline,
    )?;
    let shell_pid = info["process_info"]["shell_pid"]
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or(ErrorCode::StaleGeneration)?;
    if shell_pid != attach.pid {
        return Err(ErrorCode::StaleGeneration);
    }
    let stamp = socket_stamp(socket)?;
    let pid_start =
        crate::supervisor::process_start(attach.pid).ok_or(ErrorCode::StaleGeneration)?;
    let starts = process_starts(attach.pid, attach.pid)?;
    Ok(Binding {
        socket: stamp,
        session: attach.session.clone(),
        window: attach.pane.clone(),
        pane: attach.pane.clone(),
        server_pid: attach.pid,
        server_start: pid_start,
        pane_pid: attach.pid,
        process_starts: starts,
        executable_sha256: config.executable.sha256.clone(),
    })
}

fn capture_herdr(
    config: &MultiplexerConfig,
    live: &LiveBinding,
    deadline: Instant,
) -> Result<Vec<u8>, ErrorCode> {
    let bad = ErrorCode::StaleGeneration;
    if live.attach.kind != MultiplexerKind::Herdr {
        return Err(bad);
    }
    let socket = live
        .attach
        .socket
        .as_deref()
        .filter(|s| config.socket.as_deref().is_none_or(|cfg_s| cfg_s == *s))
        .ok_or(bad)?;
    let _stamp = socket_stamp(socket)?;
    let before = inspect_herdr(config, &live.attach, socket, deadline)?;
    if before != live.binding {
        return Err(bad);
    }
    let res = herdr_rpc(
        socket,
        "pane.read",
        serde_json::json!({ "pane_id": live.attach.pane, "source": "visible" }),
        deadline,
    )?;
    let text = res["read"]["text"].as_str().unwrap_or_default();
    let rows = res["read"]["scroll"]["viewport_rows"]
        .as_u64()
        .and_then(|r| usize::try_from(r).ok())
        .filter(|&r| (1..=MAX_ROWS).contains(&r))
        .unwrap_or(40);
    let after = inspect_herdr(config, &live.attach, socket, deadline)?;
    if after != before {
        return Err(bad);
    }
    encode(project(text.as_bytes(), rows))
}

fn socket_stamp(socket: &Path) -> Result<(u64, u64), ErrorCode> {
    let uid = xmsg::client::current_uid();
    if crate::unix::private_parent(socket, uid)? != socket {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let meta = std::fs::symlink_metadata(socket).map_err(|_| ErrorCode::NotSupported)?;
    if !meta.file_type().is_socket() || meta.uid() != uid {
        return Err(ErrorCode::NotSupported);
    }
    Ok((meta.dev(), meta.ino()))
}

fn inspect(
    config: &MultiplexerConfig,
    attach: &TerminalAttach,
    artifact: &ExecutableArtifact,
    deadline: Instant,
) -> Result<(Binding, (usize, usize)), ErrorCode> {
    let bad = ErrorCode::StaleGeneration;
    let socket = config
        .socket
        .as_deref()
        .filter(|s| Some(*s) == attach.socket.as_deref())
        .filter(|_| attach.kind == MultiplexerKind::Tmux && tmux_id(&attach.pane, '%'))
        .ok_or(bad)?;
    let stamp = socket_stamp(socket)?;
    let raw = command(config, socket, artifact, &[
        "display-message", "-p", "-t", &attach.pane,
        "#{session_name} #{session_id} #{window_id} #{pane_id} #{pane_pid} #{pane_dead} #{pid} #{start_time} #{pane_width} #{pane_height}",
    ], deadline)?;
    let raw = std::str::from_utf8(&raw).map_err(|_| bad)?;
    let fields: Vec<_> = raw.split_ascii_whitespace().collect();
    let [name, session, window, pane, pane_pid, dead, server_pid, server_start, cols, rows] =
        fields.as_slice()
    else {
        return Err(bad);
    };
    let server_pid: u32 = server_pid.parse().map_err(|_| bad)?;
    if *name != attach.session
        || *pane != attach.pane
        || pane_pid.parse() != Ok(attach.pid)
        || *dead != "0"
        || !tmux_id(session, '$')
        || !tmux_id(window, '@')
        || server_pid <= 1
        || socket_stamp(socket)? != stamp
    {
        return Err(bad);
    }
    let server_start = server_start
        .parse()
        .ok()
        .filter(|start| *start > 0)
        .ok_or(bad)?;
    let process_starts = process_starts(server_pid, attach.pid)?;
    let dimensions = (
        cols.parse().map_err(|_| bad)?,
        rows.parse().map_err(|_| bad)?,
    );
    Ok((
        Binding {
            socket: stamp,
            session: (*session).into(),
            window: (*window).into(),
            pane: (*pane).into(),
            server_pid,
            server_start,
            pane_pid: attach.pid,
            process_starts,
            executable_sha256: config.executable.sha256.clone(),
        },
        dimensions,
    ))
}

type ProcessStarts = Option<(Option<String>, u64, u64)>;

#[cfg(target_os = "linux")]
fn process_starts(server: u32, pane: u32) -> Result<ProcessStarts, ErrorCode> {
    let bad = ErrorCode::StaleGeneration;
    Ok(Some((
        Some(crate::supervisor::boot_id().ok_or(bad)?),
        crate::supervisor::process_start(server).ok_or(bad)?,
        crate::supervisor::process_start(pane).ok_or(bad)?,
    )))
}

#[cfg(target_os = "macos")]
fn process_starts(server: u32, pane: u32) -> Result<ProcessStarts, ErrorCode> {
    let bad = ErrorCode::StaleGeneration;
    Ok(Some((
        None,
        crate::supervisor::process_start(server).ok_or(bad)?,
        crate::supervisor::process_start(pane).ok_or(bad)?,
    )))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_starts(_: u32, _: u32) -> Result<ProcessStarts, ErrorCode> {
    Ok(None)
}

fn tmux_id(id: &str, prefix: char) -> bool {
    id.strip_prefix(prefix).is_some_and(|digits| {
        (1..=15).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn command(
    config: &MultiplexerConfig,
    socket: &Path,
    artifact: &ExecutableArtifact,
    args: &[&str],
    deadline: Instant,
) -> Result<Vec<u8>, ErrorCode> {
    command_with_clock(config, socket, artifact, args, deadline, Instant::now)
}

fn command_with_clock(
    config: &MultiplexerConfig,
    socket: &Path,
    artifact: &ExecutableArtifact,
    args: &[&str],
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
) -> Result<Vec<u8>, ErrorCode> {
    if now() >= deadline {
        return Err(ErrorCode::DeadlineExpired);
    }
    artifact.unchanged()?;
    let mut command = Command::new(&config.executable.path);
    command
        .env_clear()
        .args(["-u", "-N", "-S"])
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())
        .map_err(|_| ErrorCode::NotSupported)?;
    let result = (|| {
        let mut stdout = child.stdout.take().ok_or(ErrorCode::Storage)?;
        if unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
            return Err(ErrorCode::Storage);
        }
        let mut output = Vec::new();
        let mut buffer = [0u8; 4096];
        let mut eof = false;
        loop {
            if now() >= deadline {
                return Err(ErrorCode::DeadlineExpired);
            }
            if !eof {
                match stdout.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) if output.len() + n > MAX_BYTES => return Err(ErrorCode::ResourceLimit),
                    Ok(n) => {
                        output.extend_from_slice(&buffer[..n]);
                        continue;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err(ErrorCode::Storage),
                }
            }
            if eof {
                if let Some(status) = child.try_wait().map_err(|_| ErrorCode::Storage)? {
                    artifact.unchanged()?;
                    return if status.success() {
                        Ok(output)
                    } else {
                        Err(ErrorCode::NotSupported)
                    };
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn project(raw: &[u8], rows: usize) -> Snapshot {
    enum State {
        Text,
        Escape,
        EscapeIntermediate,
        Csi,
        String { osc: bool, escaped: bool },
    }
    let mut state = State::Text;
    let mut text = String::new();
    let mut row = 0;
    let mut truncated = false;
    let chars = raw.utf8_chunks().flat_map(|chunk| {
        chunk
            .valid()
            .chars()
            .chain(chunk.invalid().iter().map(|byte| {
                if (0x80..=0x9f).contains(byte) {
                    char::from(*byte)
                } else {
                    char::REPLACEMENT_CHARACTER
                }
            }))
    });
    for ch in chars {
        state = match state {
            State::String { osc, escaped } => {
                if ch == '\u{9c}' || escaped && ch == '\\' || osc && ch == '\u{7}' {
                    State::Text
                } else {
                    State::String {
                        osc,
                        escaped: ch == '\u{1b}',
                    }
                }
            }
            _ if ch == '\u{1b}' => State::Escape,
            _ if ch == '\u{9b}' => State::Csi,
            _ if matches!(ch, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}') => {
                State::String {
                    osc: ch == '\u{9d}',
                    escaped: false,
                }
            }
            State::Escape => match ch {
                '[' => State::Csi,
                ']' | 'P' | 'X' | '^' | '_' => State::String {
                    osc: ch == ']',
                    escaped: false,
                },
                ' '..='/' => State::EscapeIntermediate,
                '0'..='~' => State::Text,
                _ => State::EscapeIntermediate,
            },
            State::EscapeIntermediate if ('0'..='~').contains(&ch) => State::Text,
            State::Csi if ('@'..='~').contains(&ch) => State::Text,
            State::EscapeIntermediate | State::Csi => state,
            State::Text => {
                if ch == '\n' {
                    if row < rows {
                        text.push(ch);
                    } else {
                        truncated = true;
                    }
                    row += 1;
                } else if !ch.is_control() {
                    if row < rows {
                        text.push(ch);
                    } else {
                        truncated = true;
                    }
                }
                State::Text
            }
        };
    }
    if text.ends_with('\n') {
        text.pop();
    }
    Snapshot { text, truncated }
}

fn encode(mut snapshot: Snapshot) -> Result<Vec<u8>, ErrorCode> {
    loop {
        let mut bytes = serde_json::to_vec(&WireReply::Ok { result: &snapshot })
            .map_err(|_| ErrorCode::Storage)?;
        if bytes.len() < MAX_BYTES {
            bytes.push(b'\n');
            return Ok(bytes);
        }
        let mut boundary =
            snapshot.text.len() - (bytes.len() - MAX_BYTES + 1).min(snapshot.text.len());
        while !snapshot.text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        snapshot.text.truncate(boundary);
        snapshot.truncated = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_config::PinnedExecutable;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn strips_terminal_sequences_and_bounds_the_encoded_frame() {
        let raw = b"first\x1b]52;c;clipboard\x07\x1bPsecret\x1b\\\x1b[31m<ok>\x1b[0m\x9dhidden\x9c\nsecond\x1b]unterminated";
        let projected = project(raw, MAX_ROWS);
        assert_eq!(projected.text, "first<ok>\nsecond");
        assert!(!projected.truncated);
        let projected = project(b"first row\nextra row", 1);
        assert_eq!(projected.text, "first row");
        assert!(projected.truncated);
        let encoded = encode(Snapshot {
            text: "😀".repeat(MAX_BYTES / 4),
            truncated: false,
        })
        .unwrap();
        assert!(encoded.len() <= MAX_BYTES);
        let decoded: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded["result"]["truncated"], true);
    }

    #[test]
    fn preserves_decomposed_accents_in_the_viewport() {
        let row = "e\u{301}".repeat(100);
        let projected = project(row.as_bytes(), MAX_ROWS);
        assert_eq!(projected.text, row);
        assert!(!projected.truncated);
    }

    #[test]
    fn bounded_command_stops_on_overflow_or_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        for (script, expected) in [
            (
                r#"i=0; while [ "$i" -lt 33 ]; do printf '%01024d' 0; i=$((i + 1)); done"#,
                ErrorCode::ResourceLimit,
            ),
            ("while :; do :; done", ErrorCode::DeadlineExpired),
        ] {
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            let artifact = ExecutableArtifact::observe(&path).unwrap();
            let config = MultiplexerConfig {
                adapter: MultiplexerKind::Tmux,
                observe_pane: true,
                executable: PinnedExecutable {
                    path: path.clone(),
                    sha256: artifact.sha256.clone(),
                },
                socket: None,
                session: None,
                workspace: None,
                session_prefix: "test".into(),
                systemd_run: None,
            };
            // Hold time still for overflow. Expire the stalled child after its first read attempt.
            let start = Instant::now();
            let deadline = start + COMMAND_BUDGET;
            let mut ticks = [start, start].into_iter();
            let clock = || match expected {
                ErrorCode::DeadlineExpired => ticks.next().unwrap_or(deadline),
                _ => start,
            };
            assert_eq!(
                command_with_clock(&config, &path, &artifact, &[], deadline, clock),
                Err(expected)
            );
        }
    }

    #[test]
    fn node_budget_refuses_instead_of_queueing() {
        let source = Source {
            config: serde_json::from_value(serde_json::json!({
                "adapter":"tmux", "executable":{"path":"/test","sha256":""}
            }))
            .unwrap(),
            journal: PathBuf::new(),
            budget: Mutex::default(),
        };
        assert!(!source.config.observe_pane);
        let now = Instant::now();
        let a = source.reserve(now).unwrap();
        let b = source.reserve(now).unwrap();
        assert!(matches!(source.reserve(now), Err(ErrorCode::ResourceLimit)));
        drop((a, b));
        for _ in 2..60 {
            drop(source.reserve(now).unwrap());
        }
        assert!(matches!(source.reserve(now), Err(ErrorCode::ResourceLimit)));
        assert!(source.reserve(now + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn herdr_capture_verifies_identity_before_and_after_read() {
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixListener;
        let dir = tempfile::Builder::new()
            .prefix("herdr-pv-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = dir.path().join("herdr.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let my_pid = std::process::id();
        let my_start = crate::supervisor::process_start(my_pid).unwrap();
        let srv = std::thread::spawn(move || {
            let mut info_calls = 0usize;
            for conn in listener.incoming().take(3) {
                let stream = conn.unwrap();
                let mut reader = std::io::BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = req["id"].as_str().unwrap_or("1");
                let method = req["method"].as_str().unwrap_or("");
                let resp = match method {
                    "pane.process_info" => {
                        info_calls += 1;
                        let pid = if info_calls == 1 { my_pid } else { my_pid + 1 };
                        serde_json::json!({
                            "id": id,
                            "result": {
                                "type": "pane_process_info",
                                "process_info": { "pane_id": "w1:p2", "shell_pid": pid }
                            }
                        })
                    }
                    "pane.read" => serde_json::json!({
                        "id": id,
                        "result": {
                            "type": "pane_read",
                            "read": {
                                "pane_id": "w1:p2",
                                "text": "hello",
                                "scroll": { "viewport_rows": 40 }
                            }
                        }
                    }),
                    _ => unreachable!("unexpected method {method}"),
                };
                let mut w = &stream;
                writeln!(w, "{resp}").unwrap();
            }
        });
        let config = MultiplexerConfig {
            adapter: MultiplexerKind::Herdr,
            observe_pane: true,
            executable: PinnedExecutable {
                path: PathBuf::from("/bin/true"),
                sha256: "a".repeat(64),
            },
            socket: Some(sock.clone()),
            session: Some("pv-test".into()),
            workspace: None,
            session_prefix: "test".into(),
            systemd_run: None,
        };
        let attach = TerminalAttach {
            kind: MultiplexerKind::Herdr,
            session: "pv-test".into(),
            pane: "w1:p2".into(),
            pid: my_pid,
            socket: Some(sock.clone()),
            command: "herdr session attach pv-test".into(),
        };
        let binding = record(&config, &attach, "").unwrap();
        assert_eq!(binding.server_start, my_start);
        let live = LiveBinding { attach, binding };
        let res = capture(&config, &live, Instant::now() + Duration::from_secs(2));
        assert_eq!(res, Err(ErrorCode::StaleGeneration));
        srv.join().unwrap();
    }
}
