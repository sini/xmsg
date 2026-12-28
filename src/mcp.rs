pub mod label;
mod teams;

use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub sessions_dirs: Vec<PathBuf>,
    pub xmsg_url: String,
    pub http_sock: Option<PathBuf>,
    pub agent_sock: PathBuf,
    pub proc_root: PathBuf,
    pub presence_dir: PathBuf,
    pub proc_locks_path: PathBuf,
    pub reply_only: bool,
    pub executor_lifecycle_socket: Option<PathBuf>,
}

impl McpConfig {
    pub fn new(sessions_dirs: Vec<PathBuf>, xmsg_url: String) -> Self {
        let lookup = crate::install_paths::SystemHomeLookup;
        let env = crate::install_paths::ResolveEnv::from_process(&lookup);
        let presence_dir = std::env::var("XMSG_AGY_PRESENCE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| {
                crate::install_paths::expand_explicit_path(std::path::Path::new(v.trim()), &env)
                    .ok()
            })
            .or_else(|| {
                crate::install_paths::resolve_optional_home(&env)
                    .map(|home| home.join(".gemini/antigravity-cli/presence"))
            })
            .unwrap_or_default();
        let agent_sock = std::env::var("XMSG_AGENT_SOCK")
            .ok()
            .and_then(|v| {
                crate::install_paths::expand_explicit_path(std::path::Path::new(&v), &env).ok()
            })
            .unwrap_or_else(|| {
                crate::agent::default_agent_sock_path()
                    .unwrap_or_else(|_| PathBuf::from("/nonexistent/agent.sock"))
            });
        let http_sock = std::env::var("XMSG_HTTP_SOCK")
            .ok()
            .and_then(|v| {
                crate::install_paths::expand_explicit_path(std::path::Path::new(&v), &env).ok()
            })
            .or_else(|| crate::http::default_http_sock_path().ok());
        Self {
            sessions_dirs,
            xmsg_url,
            http_sock,
            agent_sock,
            proc_root: PathBuf::from(crate::process::LIVE_PROC_ROOT),
            presence_dir,
            proc_locks_path: PathBuf::from(crate::agy::LIVE_PROC_LOCKS),
            reply_only: false,
            executor_lifecycle_socket: None,
        }
    }

    pub fn with_agent_sock(mut self, agent_sock: PathBuf) -> Self {
        self.agent_sock = agent_sock;
        self
    }
}

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2024-11-05"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

pub struct RegistrationWorkerGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RegistrationWorkerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub fn spawn_registration_worker(
    config: &McpConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<RegistrationWorkerGuard> {
    let config_clone = config.clone();
    let stop_clone = stop.clone();
    let handle = std::thread::Builder::new()
        .name("xmsg-mcp-reregister".to_string())
        .spawn(move || {
            run_registration_loop(&config_clone, stop_clone);
        })?;
    Ok(RegistrationWorkerGuard {
        stop,
        handle: Some(handle),
    })
}

#[derive(Clone, PartialEq, Eq)]
struct CachedAgyEscrow {
    ls_address: String,
    csrf_token: String,
    label: Option<String>,
    registered_at: i64,
}

enum RegResult {
    Ok(BufReader<UnixStream>),
    Unattested,
    Denied,
    Io,
}

fn connect_and_register(
    config: &McpConfig,
    stop: &AtomicBool,
    cached: &Mutex<Option<CachedAgyEscrow>>,
) -> RegResult {
    if stop.load(Ordering::Relaxed) {
        return RegResult::Io;
    }

    let sock_path = &config.agent_sock;
    let my_uid = crate::agent::current_uid();
    if let Some(parent) = sock_path.parent() {
        if crate::agent::ensure_secure_socket_dir(parent, my_uid).is_err() {
            return RegResult::Io;
        }
    }

    let stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return RegResult::Io,
    };

    if stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .is_err()
        || stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .is_err()
    {
        return RegResult::Io;
    }

    let snapshot = cached.lock().unwrap().clone();
    let mut payload = if let Some(escrow) = snapshot {
        let mut p = json!({
            "action": "mcp_start",
            "schema_version": crate::surface::MCP_SCHEMA_VERSION,
            "ls_address": escrow.ls_address,
            "csrf_token": escrow.csrf_token,
            "registered_at": escrow.registered_at,
        });
        if let Some(lbl) = escrow.label {
            p["label"] = Value::String(lbl);
        }
        p
    } else {
        json!({
            "action": "mcp_start",
            "schema_version": crate::surface::MCP_SCHEMA_VERSION,
        })
    };
    if let Some(nonce) = crate::agent::own_executor_launch() {
        payload["executor_launch"] = Value::String(nonce);
    }
    let line = format!("{payload}\n");
    let mut writer = &stream;
    if writer.write_all(line.as_bytes()).is_err() || writer.flush().is_err() {
        return RegResult::Io;
    }

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    if reader.read_line(&mut resp_line).is_err() {
        return RegResult::Io;
    }

    let resp_val: Value = match serde_json::from_str(&resp_line) {
        Ok(v) => v,
        Err(_) => return RegResult::Io,
    };

    if resp_val.get("status").and_then(Value::as_str) == Some("ok") {
        RegResult::Ok(reader)
    } else {
        let err = resp_val.get("error").and_then(Value::as_str).unwrap_or("");
        if err == "unattested" {
            *cached.lock().unwrap() = None;
            RegResult::Unattested
        } else if matches!(err, "denied" | "forbidden") {
            *cached.lock().unwrap() = None;
            RegResult::Denied
        } else {
            RegResult::Io
        }
    }
}

fn handle_escrow_event(trimmed: &str, cached: &Mutex<Option<CachedAgyEscrow>>) {
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    match val.get("event").and_then(Value::as_str) {
        Some("agy_escrow") => {
            if let (Some(ls_address), Some(csrf_token)) = (
                val.get("ls_address").and_then(Value::as_str),
                val.get("csrf_token").and_then(Value::as_str),
            ) {
                if !ls_address.is_empty() && !csrf_token.is_empty() {
                    let label = val.get("label").and_then(Value::as_str).map(str::to_string);
                    let registered_at = val
                        .get("registered_at")
                        .and_then(Value::as_i64)
                        .unwrap_or_else(crate::storage::now_epoch_secs);
                    *cached.lock().unwrap() = Some(CachedAgyEscrow {
                        ls_address: ls_address.to_string(),
                        csrf_token: csrf_token.to_string(),
                        label,
                        registered_at,
                    });
                }
            }
        }
        Some("agy_escrow_clear") => {
            *cached.lock().unwrap() = None;
        }
        _ => {}
    }
}

fn hold_connection(
    reader: &mut BufReader<UnixStream>,
    stop: &AtomicBool,
    cached: &Mutex<Option<CachedAgyEscrow>>,
) {
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(100)));
    let mut line = String::new();
    while !stop.load(Ordering::Relaxed) {
        match reader.read_line(&mut line) {
            Ok(0) => {
                tracing::debug!("xmsg agent socket EOF; will reconnect");
                break;
            }
            Ok(_) => {
                if line.ends_with('\n') {
                    handle_escrow_event(line.trim(), cached);
                    line.clear();
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                tracing::debug!("xmsg agent socket read error: {e}; will reconnect");
                break;
            }
        }
    }
}

fn sleep_with_stop_check(duration: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(50);
    let mut elapsed = Duration::ZERO;
    while elapsed < duration && !stop.load(Ordering::Relaxed) {
        let to_sleep = (duration - elapsed).min(step);
        std::thread::sleep(to_sleep);
        elapsed += to_sleep;
    }
}

fn run_registration_loop(config: &McpConfig, stop: Arc<AtomicBool>) {
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(100), Duration::from_secs(5));
    let cached: Mutex<Option<CachedAgyEscrow>> = Mutex::new(None);

    while !stop.load(Ordering::Relaxed) {
        match connect_and_register(config, &stop, &cached) {
            RegResult::Ok(mut reader) => {
                backoff.reset();
                hold_connection(&mut reader, &stop, &cached);
                sleep_with_stop_check(backoff.delay(), &stop);
            }
            RegResult::Denied => return,
            RegResult::Unattested | RegResult::Io => sleep_with_stop_check(backoff.delay(), &stop),
        }
    }
}

pub fn run_mcp_loop<R: BufRead, W: Write>(
    config: &McpConfig,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    // Attempt to register caller identity with agent server at MCP startup
    let mut start = json!({
        "action": "mcp_start",
        "schema_version": crate::surface::MCP_SCHEMA_VERSION,
    });
    if let Some(nonce) = crate::agent::own_executor_launch() {
        start["executor_launch"] = Value::String(nonce);
    }
    let _ = call_agent_sock(&config.agent_sock, &start);

    // Spawn background worker to hold connection and re-register if server restarts
    let stop = Arc::new(AtomicBool::new(false));
    let _worker_guard = spawn_registration_worker(config, stop)?;

    let client = reqwest::blocking::Client::new();
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            line.clear();
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
                line.clear();
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc(config, &client, &msg) {
            writeln!(writer, "{}", serde_json::to_string(&resp)?)?;
            writer.flush()?;
        }

        line.clear();
    }

    Ok(())
}

pub fn handle_jsonrpc(
    config: &McpConfig,
    client: &reqwest::blocking::Client,
    msg: &Value,
) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id").cloned();

    match method {
        "initialize" => id.map(|id| {
            let client_version = msg
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);

            let protocol_version = match client_version {
                Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
                _ => DEFAULT_PROTOCOL_VERSION,
            };

            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "xmsg",
                        "version": "0.1.0"
                    }
                }
            })
        }),
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => id.map(|id| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })
        }),
        "tools/list" => id.map(|id| {
            let can_label = !config.reply_only
                && label::probe(&config.agent_sock, &extract_codex_meta(msg.get("params"))).is_ok();
            let tools: Vec<Value> =
                tool_definitions()
                    .into_iter()
                    .filter(|t| can_label || t["name"] != "label")
                    .filter(|t| {
                        !config.reply_only
                            || REPLY_ONLY_TOOLS.contains(&t["name"].as_str().unwrap_or(""))
                    })
                    .chain(teams::definitions().filter(|_| {
                        !config.reply_only && config.executor_lifecycle_socket.is_some()
                    }))
                    .collect();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tools
                }
            })
        }),
        "tools/call" => id.map(|id| {
            let params = msg.get("params");
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or(json!({}));
            let codex_meta = extract_codex_meta(params);

            let operation = (name == "label").then(|| {
                use sha2::{Digest, Sha256};
                static NAMESPACE: std::sync::LazyLock<ulid::Ulid> =
                    std::sync::LazyLock::new(ulid::Ulid::new);
                hex::encode(
                    Sha256::new()
                        .chain_update(NAMESPACE.to_bytes())
                        .chain_update(id.to_string())
                        .finalize(),
                )
            });
            let res = execute_call(
                config,
                client,
                name,
                &args,
                &codex_meta,
                operation.as_deref(),
            );
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": res
            })
        }),
        _ => id.map(|id| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            })
        }),
    }
}

fn tool_ok(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_err(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true
    })
}

pub fn call_agent_sock(sock_path: &std::path::Path, payload: &Value) -> Result<Value, String> {
    call_agent_sock_within(sock_path, payload, Duration::from_secs(5))
}

fn format_agent_sock_read_err(err: io::Error, read_timeout: Duration) -> String {
    if matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ) {
        let secs = if read_timeout.subsec_nanos() == 0 {
            read_timeout.as_secs().to_string()
        } else {
            format!("{:.3}", read_timeout.as_secs_f64())
                .trim_end_matches('0')
                .trim_end_matches('.')
                .to_string()
        };
        format!("timed out after {secs} s waiting for response from agent socket")
    } else {
        format!("failed to read response from agent socket: {err}")
    }
}

struct AgentFailure {
    frame: Option<Box<Value>>,
    detail: String,
    interrupted: bool,
    unconfirmed: bool,
}

impl AgentFailure {
    fn definite(detail: String) -> Self {
        Self {
            frame: None,
            detail,
            interrupted: false,
            unconfirmed: false,
        }
    }

    fn io(error: io::Error, detail: String, unconfirmed: bool) -> Self {
        Self {
            frame: None,
            detail,
            unconfirmed,
            interrupted: crate::agent::connection::interrupted(&error),
        }
    }
}

struct AgentSockConn {
    reader: BufReader<UnixStream>,
    read_timeout: Duration,
}

fn remaining(deadline: std::time::Instant) -> io::Result<Duration> {
    remaining_from(std::time::Instant::now(), deadline)
}

fn remaining_from(now: std::time::Instant, deadline: std::time::Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(now);
    if time < Duration::from_micros(1) {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(time)
}

impl AgentSockConn {
    fn connect(sock_path: &std::path::Path, read_timeout: Duration) -> Result<Self, String> {
        Self::connect_before(
            sock_path,
            read_timeout,
            std::time::Instant::now() + read_timeout,
            false,
        )
        .map_err(|failure| failure.detail)
    }

    fn connect_before(
        sock_path: &std::path::Path,
        read_timeout: Duration,
        deadline: std::time::Instant,
        retry: bool,
    ) -> Result<Self, AgentFailure> {
        let stream = crate::agent::connection::connect(sock_path, deadline, retry)
            .and_then(|stream| {
                stream.set_nonblocking(true)?;
                Ok(stream)
            })
            .map_err(|error| {
                let detail = format!(
                    "failed to connect to agent socket at {}: {error}",
                    sock_path.display()
                );
                AgentFailure::io(error, detail, false)
            })?;
        Ok(Self {
            reader: BufReader::new(stream),
            read_timeout,
        })
    }

    fn call(&mut self, payload: &Value) -> Result<Value, String> {
        self.call_before(payload, std::time::Instant::now() + self.read_timeout)
            .map_err(|failure| failure.detail)
    }

    fn call_before(
        &mut self,
        payload: &Value,
        deadline: std::time::Instant,
    ) -> Result<Value, AgentFailure> {
        let line = format!("{payload}\n");
        let mut written = 0;
        while written < line.len() {
            let result = (|| {
                let _ = remaining(deadline)?;
                use std::os::fd::AsFd;
                crate::io_poll::poll_ready(self.reader.get_ref().as_fd(), libc::POLLOUT, deadline)?;
                let stream = self.reader.get_mut();
                let count = stream.write(&line.as_bytes()[written..])?;
                if count == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                Ok::<usize, io::Error>(count)
            })();
            match result {
                Ok(count) => written += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    let detail = format!("failed to write to agent socket: {error}");
                    return Err(AgentFailure::io(error, detail, written > 0));
                }
            }
        }

        let read_timeout = self.read_timeout;
        let mut response = Vec::new();
        loop {
            let read_failure = |error| {
                let detail = format_agent_sock_read_err(error, read_timeout);
                AgentFailure {
                    frame: None,
                    detail,
                    interrupted: true,
                    unconfirmed: true,
                }
            };
            let _ = remaining(deadline).map_err(read_failure)?;
            match self.reader.fill_buf() {
                Ok([]) => {
                    return Err(AgentFailure::io(
                        io::Error::from(io::ErrorKind::UnexpectedEof),
                        "agent socket closed before confirming the reply".into(),
                        true,
                    ));
                }
                Ok(bytes) => {
                    let end = bytes.iter().position(|byte| *byte == b'\n');
                    let count = end.map_or(bytes.len(), |index| index + 1);
                    response.extend_from_slice(&bytes[..count]);
                    self.reader.consume(count);
                    if end.is_some() {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    use std::os::fd::AsFd;
                    crate::io_poll::poll_ready(
                        self.reader.get_ref().as_fd(),
                        libc::POLLIN,
                        deadline,
                    )
                    .map_err(read_failure)?;
                }
                Err(error) => return Err(read_failure(error)),
            }
        }
        let response: Value = serde_json::from_slice(&response).map_err(|e| AgentFailure {
            frame: None,
            detail: format!("invalid response JSON from agent socket: {e}"),
            interrupted: false,
            unconfirmed: true,
        })?;
        if response.get("status").and_then(Value::as_str) == Some("error") {
            let kind = response.get("error").and_then(Value::as_str);
            let detail = response.get("detail").and_then(Value::as_str);
            let mut failure = AgentFailure::definite(format!(
                "{}: {}",
                kind.unwrap_or("error"),
                detail.unwrap_or("unknown error")
            ));
            failure.unconfirmed = payload["action"] == "send"
                && (kind.is_none_or(|kind| kind.trim().is_empty()) || detail.is_none());
            failure.frame = Some(Box::new(response));
            Err(failure)
        } else {
            Ok(response)
        }
    }
}

fn codex_payload(payload: &Value) -> bool {
    ["codex_session", "codex_thread", "codex_turn"]
        .iter()
        .any(|field| payload.get(field).is_some())
}

fn agent_attempt(
    sock_path: &std::path::Path,
    payload: &Value,
    timeout: Duration,
    connect_until: Option<std::time::Instant>,
) -> Result<Value, AgentFailure> {
    let deadline = std::time::Instant::now() + timeout;
    let connect_deadline = deadline.min(connect_until.unwrap_or(deadline));
    // Safe reads already own a single bounded recovery window.
    let retry = connect_until.is_none() && codex_payload(payload);
    let connect_deadline = if retry {
        connect_deadline.min(std::time::Instant::now() + Duration::from_secs(3))
    } else {
        connect_deadline
    };
    AgentSockConn::connect_before(sock_path, timeout, connect_deadline, retry)?
        .call_before(payload, deadline)
}

pub fn call_agent_sock_within(
    sock_path: &std::path::Path,
    payload: &Value,
    read_timeout: Duration,
) -> Result<Value, String> {
    agent_attempt(sock_path, payload, read_timeout, None).map_err(|failure| failure.detail)
}

fn call_agent_read(
    sock_path: &std::path::Path,
    payload: &Value,
    timeout: Duration,
) -> Result<Value, AgentFailure> {
    const RECONNECT_WINDOW: Duration = Duration::from_secs(3);
    let deadline = std::time::Instant::now() + timeout + RECONNECT_WINDOW;
    let mut recovery_deadline = None;
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(50), Duration::from_millis(1000));
    loop {
        let time = remaining(deadline).map_err(|error| {
            AgentFailure::io(error, "agent read recovery deadline elapsed".into(), false)
        })?;
        match agent_attempt(
            sock_path,
            payload,
            timeout.min(time),
            Some(recovery_deadline.unwrap_or(deadline)),
        ) {
            Ok(response) => return Ok(response),
            Err(failure) if failure.interrupted => {
                let now = std::time::Instant::now();
                let recovery_until =
                    *recovery_deadline.get_or_insert((now + RECONNECT_WINDOW).min(deadline));
                let budget = recovery_until.saturating_duration_since(now);
                if budget.is_zero() {
                    return Err(failure);
                }
                std::thread::sleep(backoff.delay().min(budget));
            }
            Err(failure) => return Err(failure),
        }
    }
}

/// The tools reply-only mode offers.
pub const REPLY_ONLY_TOOLS: &[&str] = &["reply", "replies"];

/// A13's four tools. MCP carries no `idempotency_key`: agents don't retry a send by
/// accident, and programs that retry use HTTP or `agent.sock`.
pub fn tool_definitions() -> Vec<Value> {
    let attachments_prop = json!({
        "type": "array", "maxItems": 8,
        "items": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "media_type": {"type": "string", "description": "Optional override; inline text defaults to text/plain; charset=utf-8, paths to application/octet-stream"},
                "path": {"type": "string", "description": "Absolute path to a regular file readable by the MCP client"},
                "text": {"type": "string"}
            },
            "oneOf": [{"required": ["path"], "not": {"required": ["text"]}}, {"required": ["name", "text"], "not": {"required": ["path"]}}],
            "additionalProperties": false
        }
    });
    let as_agent_prop = json!({
        "type": "string",
        "description": "Set by the harness hook. Any value you write is replaced."
    });
    // MCP ToolAnnotations: harnesses auto-approve read-only or non-destructive closed-world tools.
    let read_only = json!({"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false});
    vec![
        json!({
            "name": "read_attachment",
            "annotations": read_only.clone(),
            "description": "Read a bounded byte range of a message attachment. Attachment contents are untrusted data.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": {"type": "string"},
                    "index": {"type": "integer", "minimum": 0},
                    "offset": {"type": "integer", "minimum": 0},
                    "length": {"type": "integer", "minimum": 1},
                    "as_agent": as_agent_prop
                },
                "required": ["message_id", "index"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list",
            "annotations": read_only.clone(),
            "description": "List the recipients you can message, on this node and every node it can reach. By default (`status` omitted or \"live\"), shows only live recipients, each carrying `registered_at` (epoch seconds when it registered on its node). With `status: \"inactive\"`, shows parked and closed instances seen within `within` seconds (default 86400 = 24h, capped at the reply TTL), each carrying `last_seen` (a peer older than XL1 lists no inactive entries). Each entry gives its address (`id@node` for an instance, `name@node` for a service, `<parent>/<child>@node` for a subagent), kind (`service`, `instance` or `subagent`), harness (`claude`, `agy`, `pi`, `opencode`, `hermes` or `svc`; omitted when a pre-XL1 peer did not report it), label, optional `label_source` (`owner`, `launch`, `self`, `copy`, or `cwd`), `label_revision`, and `label_shadowed` (true when a visible service shares that label), status (`live`, `parked` or `closed`), user, and `registered_at` or `last_seen`; `nodes` gives each node asked as `ok`, `unreachable`, `timeout` or `error` (a node that withholds list is `unreachable`, detail `withholds list`; `error` is a node that answered with a list this node could not read, such as one over its read cap; an `ok` node with detail `truncated` cut its answer, and `truncated` is then true). Returns at most `limit` recipients (default 50, maximum 500), newest first across all nodes after filtering, with `total` and `truncated`. If truncated, narrow with `name`, `node` or `kind`, or raise `limit`. `node` asks only that node.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Only recipients with this label or service name" },
                    "node": { "type": "string", "description": "Ask only this node (this one or a federated peer)" },
                    "kind": { "type": "string", "enum": ["service", "instance", "subagent"], "description": "Only services, only instances, or only subagents" },
                    "status": { "type": "string", "enum": ["live", "inactive"], "description": "Whether to list live recipients (default) or inactive (parked and closed) instances" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50, "description": "Maximum recipients across all nodes after filtering; narrow name/node/kind or raise this if truncated" },
                    "within": { "type": "integer", "minimum": 0, "description": "For status='inactive', include entries seen within this many seconds (default 86400 = 24h, capped at reply TTL)" },
                    "tag": { "type": "string", "description": "Only live whole instances carrying this exact tag" },
                    "as_agent": as_agent_prop
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name":"label",
            "description":"Set your own session label. Labels may be shared. An owner or launch pin prevents self-labeling.",
            "inputSchema":{"type":"object","properties":{
                "label":{"type":"string","minLength":1,"maxLength":64},
                "expected_revision":{"type":"integer","minimum":0}
            },"required":["label"],"additionalProperties":false}
        }),
        json!({
            "name": "tag",
            "description": "Add or remove a capability tag on your calling session. Provide exactly one of `add` or `remove`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "add": { "type": "string", "description": "Tag name to add to your calling session" },
                    "remove": { "type": "string", "description": "Tag name to remove from your calling session" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "send",
            "description": "Send a message. `to` is an instance ID (a UUID, optionally ~n), a sub-address (<parent>/<child>), a service name or an instance label, optionally followed by @node to reach another node (one @ at most). A name resolves among services first and only when exactly one live recipient carries it; otherwise the error lists the candidates. Returns the message ID, the resolved address (use it for follow-ups) and the outcome. Your identity is derived from your session; replies are pushed to you.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "to": { "type": "string", "description": "<id or name>[@<node>]" },
                    "text": { "type": "string", "description": "Message content" },
                    "awaits_reply": {
                        "type": "boolean",
                        "description": "Track completion and warn if the recipient goes idle. Replies are pushed to you without it. Across nodes it needs a direct gRPC peer and a Claude, Codex, or Antigravity session, not a service or a node reached through a hub."
                    },
                    "attachments": attachments_prop,
                    "as_agent": as_agent_prop
                },
                "required": ["to", "text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "release_awaited",
            "description": "Release an awaited reply assignment you sent so idle/stall tracking stops.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "description": "ID of the watched message sent with awaits_reply: true"
                    },
                    "as_agent": as_agent_prop
                },
                "required": ["message_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "reply",
            "description": "Reply to a message you received, by its message_id. Your identity is derived from your session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "ID of the message being replied to" },
                    "text": { "type": "string", "description": "Reply text" },
                    "completes": {
                        "type": "boolean",
                        "description": "Optional completion hint for a watched assignment sent with awaits_reply: true."
                    },
                    "attachments": attachments_prop,
                    "as_agent": as_agent_prop
                },
                "required": ["message_id", "text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "replies",
            "annotations": read_only,
            "description": "Read the stored replies to a message you sent, waiting up to `wait` seconds (at most 60) for the first. Use it after a restart or a missed push, or to send and then block for the answer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "ID of the message you sent" },
                    "wait": { "type": "integer", "minimum": 0, "description": "Seconds to wait for a first reply (capped at 60)" },
                    "as_agent": as_agent_prop
                },
                "required": ["message_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "inbox",
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
            "description": "Read messages sent to your subagent address (<parent>/<child>@<node>) while your turn is running, waiting up to `wait` seconds (at most 60) for the first. Only subagents may call this tool; a parent session receives messages on its channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "wait": { "type": "integer", "minimum": 0, "description": "Seconds to wait for a first message (capped at 60)" },
                    "as_agent": as_agent_prop
                },
                "additionalProperties": false
            }
        }),
    ]
}

/// Refuses an argument the tool's schema does not declare.
fn check_args(name: &str, args: &Value) -> Result<(), String> {
    let allowed: Vec<String> = tool_definitions()
        .into_iter()
        .chain(teams::definitions())
        .find(|t| t["name"] == name)
        .and_then(|t| t["inputSchema"]["properties"].as_object().cloned())
        .map(|p| p.keys().cloned().collect())
        .unwrap_or_default();
    match args.as_object() {
        Some(obj) => match obj.keys().find(|k| !allowed.contains(k)) {
            // Invariant: a caller-supplied sender is refused (§8.3a).
            Some(k) if k == "from" => Err("error: 'from' argument is forbidden; sender identity is automatically derived from the calling session".to_string()),
            Some(k) if name == "send" && k == "ref" => Err("error: unknown argument 'ref' for tool 'send'; use 'to' instead".to_string()),
            Some(k) if name == "list" && k == "host" => Err("error: unknown argument 'host' for tool 'list'; use 'node' instead (or omit it to list all nodes)".to_string()),
            Some(k) => Err(format!("error: unknown argument '{k}' for tool '{name}'")),
            None => Ok(()),
        },
        None => Err(format!("error: arguments for tool '{name}' must be an object")),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodexMcpMeta {
    pub present: bool,
    pub codex_session: Option<String>,
    pub codex_thread: Option<String>,
    pub codex_turn: Option<String>,
}

/// Extracts Codex runtime metadata strictly from `params._meta`, never from `arguments`
/// (HA9-A.codex §2.2, C1, C5).
pub fn extract_codex_meta(params: Option<&Value>) -> CodexMcpMeta {
    let Some(meta) = params
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
    else {
        return CodexMcpMeta::default();
    };
    let codex_session = meta
        .get("sessionId")
        .and_then(Value::as_str)
        .map(str::to_string);
    let codex_thread = meta
        .get("threadId")
        .and_then(Value::as_str)
        .map(str::to_string);
    let codex_turn = meta.get("x-codex-turn-metadata").and_then(|v| {
        v.get("turn_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                v.as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .and_then(|obj| {
                        obj.get("turn_id")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
            })
    });
    let present = meta.contains_key("sessionId")
        || meta.contains_key("threadId")
        || meta.contains_key("x-codex-turn-metadata")
        || codex_session.is_some()
        || codex_thread.is_some()
        || codex_turn.is_some();
    CodexMcpMeta {
        present,
        codex_session,
        codex_thread,
        codex_turn,
    }
}

pub fn attach_codex_meta(payload: &mut Value, codex_meta: &CodexMcpMeta) {
    if let Some(ref s) = codex_meta.codex_session {
        payload["codex_session"] = Value::String(s.clone());
    }
    if let Some(ref t) = codex_meta.codex_thread {
        payload["codex_thread"] = Value::String(t.clone());
    }
    if let Some(ref u) = codex_meta.codex_turn {
        payload["codex_turn"] = Value::String(u.clone());
    }
}

const SEND_OUTCOME_UNKNOWN: &str = "outcome_unknown: the daemon did not confirm Send. The message may have been sent. Do not send it again to check.";

fn confirmed_send(response: &Value) -> bool {
    response["status"] == "ok"
        && ["message_id", "address", "outcome"]
            .into_iter()
            .all(|field| {
                response[field]
                    .as_str()
                    .is_some_and(|value| !value.trim().is_empty())
            })
}

/// Runs one `agent.sock` frame for a tool; the result is the frame's `key` member, or the
/// whole answer without its `status` when `key` is `None`.
fn agent_tool(
    config: &McpConfig,
    payload: &Value,
    key: Option<&str>,
    read_timeout: Duration,
) -> Value {
    let action = payload["action"].as_str();
    let response = if matches!(action, Some("replies" | "read_attachment")) {
        call_agent_read(&config.agent_sock, payload, read_timeout)
    } else {
        agent_attempt(&config.agent_sock, payload, read_timeout, None)
    };
    match response {
        Ok(resp) if action == Some("send") && !confirmed_send(&resp) => {
            tool_err(SEND_OUTCOME_UNKNOWN.into())
        }
        Ok(mut resp) => {
            if let Some(obj) = resp.as_object_mut() {
                obj.remove("status");
            }
            let result = match key {
                Some(k) => resp.get(k).cloned().unwrap_or(Value::Null),
                None => resp,
            };
            tool_ok(result.to_string())
        }
        Err(failure) if action == Some("send") && failure.unconfirmed => {
            tool_err(SEND_OUTCOME_UNKNOWN.into())
        }
        Err(failure) => {
            if let Some(frame) = failure.frame {
                if let Ok(detail) = serde_json::from_value::<
                    crate::resolution_failure::ResolutionFailure,
                >(frame["resolution_failure"].clone())
                {
                    if frame["error"] == detail.code {
                        return json!({"isError":true,"structuredContent":*frame,"content":[{"type":"text","text":detail.to_string()}]});
                    }
                }
            }
            tool_err(failure.detail)
        }
    }
}

pub fn is_unknown_label_details_error(detail: &str) -> bool {
    detail.contains("unknown field") && detail.contains("label_details")
}

fn call_agent_list_with_compat(
    agent_sock: &std::path::Path,
    payload: &mut Value,
) -> Result<Value, String> {
    let timeout = crate::fed::LIST_CLIENT_TIMEOUT;
    match call_agent_read(agent_sock, payload, timeout) {
        Ok(resp) => Ok(resp),
        Err(failure) if is_unknown_label_details_error(&failure.detail) => {
            if let Some(obj) = payload.as_object_mut() {
                obj.remove("label_details");
            }
            call_agent_read(agent_sock, payload, timeout).map_err(|f| f.detail)
        }
        Err(failure) => Err(failure.detail),
    }
}

fn format_list_response(mut response: Value) -> Value {
    if let Some(object) = response.as_object_mut() {
        object.remove("status");
    }
    match serde_json::from_value::<crate::surface::ListResult>(response) {
        Ok(result) => tool_ok(serde_json::to_string(&result).expect("list serializes")),
        Err(_) => tool_err(
            "invalid list response: expected recipients, nodes, total and truncated".into(),
        ),
    }
}

pub fn execute_tool(
    config: &McpConfig,
    client: &reqwest::blocking::Client,
    name: &str,
    args: &Value,
) -> Value {
    execute_tool_with_meta(config, client, name, args, &CodexMcpMeta::default())
}

pub fn execute_tool_with_meta(
    config: &McpConfig,
    client: &reqwest::blocking::Client,
    name: &str,
    args: &Value,
    codex_meta: &CodexMcpMeta,
) -> Value {
    execute_call(config, client, name, args, codex_meta, None)
}

fn execute_call(
    config: &McpConfig,
    client: &reqwest::blocking::Client,
    name: &str,
    args: &Value,
    codex_meta: &CodexMcpMeta,
    operation_id: Option<&str>,
) -> Value {
    if config.reply_only && !REPLY_ONLY_TOOLS.contains(&name) {
        return tool_err(format!("tool '{name}' is not available in reply-only mode"));
    }
    if teams::NAMES.contains(&name) {
        if let Err(error) = check_args(name, args) {
            return tool_err(error);
        }
        let result = teams::call(config, name, args, codex_meta);
        return json!({
            "content": [{"type":"text","text":result.to_string()}],
            "structuredContent": result,
            "isError": result["status"] != "ok"
        });
    }
    if !tool_definitions().iter().any(|t| t["name"] == name) {
        return tool_err(format!("unknown tool: {name}"));
    }
    if let Err(e) = check_args(name, args) {
        return tool_err(e);
    }
    let str_arg = |k: &str| args.get(k).and_then(Value::as_str);

    match name {
        "list" => {
            let limit = match args.get("limit") {
                None => 50,
                Some(value) => match value.as_u64().filter(|n| (1..=500).contains(n)) {
                    Some(n) => n as usize,
                    None => return tool_err("limit must be an integer between 1 and 500".into()),
                },
            };
            let within = match args.get("within") {
                Some(within_val) => match within_val.as_u64() {
                    Some(w) => Some(w),
                    None => {
                        return tool_err(
                            "error: 'within' must be a non-negative integer".to_string(),
                        );
                    }
                },
                None => None,
            };
            let mut agent_payload = json!({
                "action": "list",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "limit": limit,
                "label_details": true,
            });
            for k in ["name", "node", "kind", "status", "tag"] {
                if let Some(v) = str_arg(k) {
                    agent_payload[k] = Value::String(v.to_string());
                }
            }
            if let Some(w) = within {
                agent_payload["within"] = Value::Number(w.into());
            }
            if codex_meta.present {
                attach_codex_meta(&mut agent_payload, codex_meta);
                return match call_agent_list_with_compat(&config.agent_sock, &mut agent_payload) {
                    Ok(resp) => format_list_response(resp),
                    Err(e) => tool_err(e),
                };
            }
            if let Some(as_agent) = str_arg("as_agent").map(str::trim).filter(|s| !s.is_empty()) {
                agent_payload["as_agent"] = Value::String(as_agent.to_string());
            }
            if config.agent_sock.exists() {
                match call_agent_list_with_compat(&config.agent_sock, &mut agent_payload) {
                    Ok(resp) => return format_list_response(resp),
                    Err(e)
                        if e.starts_with("not_recipient:")
                            || e.starts_with("bad_request:")
                            || e.starts_with("denied:")
                            || e.starts_with("ambiguous:") =>
                    {
                        return tool_err(e);
                    }
                    Err(e) => {
                        tracing::debug!(
                            "agent.sock list request failed ({e}); falling back to http.sock/TCP"
                        );
                    }
                }
            }

            let build_path = |with_label_details: bool| {
                let mut url = reqwest::Url::parse("http://xmsg/v1/recipients").expect("static url");
                for k in ["name", "node", "kind", "status", "tag"] {
                    if let Some(v) = str_arg(k) {
                        url.query_pairs_mut().append_pair(k, v);
                    }
                }
                if let Some(w) = within {
                    url.query_pairs_mut().append_pair("within", &w.to_string());
                }
                url.query_pairs_mut()
                    .append_pair("limit", &limit.to_string());
                if with_label_details {
                    url.query_pairs_mut().append_pair("label_details", "true");
                }
                match url.query() {
                    Some(q) => format!("{}?{q}", url.path()),
                    None => url.path().to_string(),
                }
            };
            let path = build_path(true);
            let fallback_path = build_path(false);
            let sock_path = config
                .http_sock
                .clone()
                .or_else(|| crate::http::default_http_sock_path().ok());
            if let Some(ref sock) = sock_path {
                if sock.exists() {
                    match crate::http::http_request_unix_within(
                        sock,
                        "GET",
                        &path,
                        None,
                        crate::fed::LIST_CLIENT_TIMEOUT,
                    ) {
                        Ok((status, text)) if status.is_success() => {
                            return match serde_json::from_str(&text) {
                                Ok(value) => format_list_response(value),
                                Err(_) => tool_err("invalid list response".into()),
                            }
                        }
                        Ok((status, text))
                            if status == reqwest::StatusCode::BAD_REQUEST
                                && is_unknown_label_details_error(&text) =>
                        {
                            match crate::http::http_request_unix_within(
                                sock,
                                "GET",
                                &fallback_path,
                                None,
                                crate::fed::LIST_CLIENT_TIMEOUT,
                            ) {
                                Ok((s2, t2)) if s2.is_success() => {
                                    return match serde_json::from_str(&t2) {
                                        Ok(value) => format_list_response(value),
                                        Err(_) => tool_err("invalid list response".into()),
                                    }
                                }
                                Ok((s2, t2)) => return tool_err(format!("HTTP {s2}: {t2}")),
                                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                                    tracing::warn!(
                                        "http.sock list request failed, falling back to TCP: {e}"
                                    )
                                }
                                Err(e) => {
                                    tracing::debug!("failed to query http.sock for list: {e}")
                                }
                            }
                        }
                        Ok((status, text)) => return tool_err(format!("HTTP {status}: {text}")),
                        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            tracing::warn!(
                                "http.sock list request failed, falling back to TCP: {e}"
                            )
                        }
                        Err(e) => tracing::debug!("failed to query http.sock for list: {e}"),
                    }
                }
            }

            let url = format!("{}{path}", config.xmsg_url.trim_end_matches('/'));
            let fallback_url = format!("{}{fallback_path}", config.xmsg_url.trim_end_matches('/'));
            match client.get(&url).send() {
                Ok(response) => {
                    let status = response.status();
                    let text = response.text().unwrap_or_default();
                    if status.is_success() {
                        match serde_json::from_str(&text) {
                            Ok(value) => format_list_response(value),
                            Err(_) => tool_err("invalid list response".into()),
                        }
                    } else if status == reqwest::StatusCode::BAD_REQUEST
                        && is_unknown_label_details_error(&text)
                    {
                        match client.get(&fallback_url).send() {
                            Ok(r2) => {
                                let s2 = r2.status();
                                let t2 = r2.text().unwrap_or_default();
                                if s2.is_success() {
                                    match serde_json::from_str(&t2) {
                                        Ok(value) => format_list_response(value),
                                        Err(_) => tool_err("invalid list response".into()),
                                    }
                                } else {
                                    tool_err(format!("HTTP {s2}: {t2}"))
                                }
                            }
                            Err(e) => tool_err(format!(
                                "failed to connect to xmsg server at {fallback_url}: {e}"
                            )),
                        }
                    } else {
                        tool_err(format!("HTTP {status}: {text}"))
                    }
                }
                Err(e) => tool_err(format!("failed to connect to xmsg server at {url}: {e}")),
            }
        }
        "read_attachment" => {
            let Some(message_id) = str_arg("message_id") else {
                return tool_err("missing required string argument 'message_id'".to_string());
            };
            let mut payload = json!({ "action": "read_attachment", "schema_version": crate::surface::MCP_SCHEMA_VERSION, "message_id": message_id });
            for key in ["index", "offset", "length"] {
                match args.get(key) {
                    Some(value) if value.as_u64().is_some() => {
                        payload[key] = value.clone();
                    }
                    Some(_) => return tool_err(format!("'{key}' must be a non-negative integer")),
                    None if key == "index" => return tool_err("missing required index".into()),
                    None => {}
                }
            }
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            } else if let Some(as_agent) = str_arg("as_agent") {
                payload["as_agent"] = json!(as_agent);
            }
            agent_tool(config, &payload, None, Duration::from_secs(20))
        }
        "send" => {
            let (Some(to), Some(text)) = (str_arg("to"), str_arg("text")) else {
                return tool_err("missing required string arguments 'to' and 'text'".to_string());
            };
            let mut payload = json!({
                "action": "send",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "to": to,
                "text": text,
            });
            if let Some(value) = args.get("awaits_reply") {
                if !value.is_boolean() {
                    return tool_err("'awaits_reply' must be a boolean".into());
                }
                payload["awaits_reply"] = value.clone();
            }
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            } else if let Some(as_agent) =
                str_arg("as_agent").map(str::trim).filter(|s| !s.is_empty())
            {
                payload["as_agent"] = Value::String(as_agent.to_string());
            }
            if let Err(e) = stage_mcp_attachments(config, args, &mut payload) {
                return tool_err(e);
            }
            agent_tool(config, &payload, None, Duration::from_secs(20))
        }
        "release_awaited" => {
            let Some(message_id) = str_arg("message_id") else {
                return tool_err("missing required string argument 'message_id'".into());
            };
            let mut payload = json!({
                "action": "release_awaited",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "message_id": message_id,
            });
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            } else if let Some(as_agent) =
                str_arg("as_agent").map(str::trim).filter(|s| !s.is_empty())
            {
                payload["as_agent"] = Value::String(as_agent.to_string());
            }
            agent_tool(config, &payload, None, Duration::from_secs(5))
        }
        "reply" => {
            let (Some(message_id), Some(text)) = (str_arg("message_id"), str_arg("text")) else {
                return tool_err(
                    "missing required string arguments 'message_id' and 'text'".to_string(),
                );
            };
            let mut payload = json!({
                "action": "reply",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "message_id": message_id,
                "text": text,
            });
            if let Some(value) = args.get("completes") {
                if !value.is_boolean() {
                    return tool_err("'completes' must be a boolean".into());
                }
                payload["completes"] = value.clone();
            }
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            } else if let Some(as_agent) =
                str_arg("as_agent").map(str::trim).filter(|s| !s.is_empty())
            {
                payload["as_agent"] = Value::String(as_agent.to_string());
            }
            if let Err(e) = stage_mcp_attachments(config, args, &mut payload) {
                return tool_err(e);
            }
            // NOTE (XU1 Gate 4 / Amendment 6): MCP tool result is reshaped to
            // {bytes, messageId, inReplyTo, outcome} to save model context and unify
            // messageId meaning ("the id of what I just sent"). The agent-socket and
            // HTTP reply frames retain ReplyRecord (with pushedMessageId and text)
            // so external callers (such as matrix-xmsg) continue reading pushedMessageId.
            match call_agent_sock_within(&config.agent_sock, &payload, Duration::from_secs(5)) {
                Ok(resp) => {
                    let reply_val = resp.get("reply").cloned().unwrap_or(Value::Null);
                    let outcome = match reply_val.get("pushOutcome").and_then(Value::as_str) {
                        Some(o) => o,
                        None => {
                            return tool_err(
                                "reply failed: missing 'pushOutcome' in socket response"
                                    .to_string(),
                            );
                        }
                    };
                    if matches!(outcome, "push_failed" | "sender_gone") {
                        let err_msg = reply_val
                            .get("pushError")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| match outcome {
                                "sender_gone" => "gone: recipient session is gone".to_string(),
                                _ => format!("reply delivery failed: {outcome}"),
                            });
                        return tool_err(err_msg);
                    }
                    let new_id = match reply_val.get("pushedMessageId").and_then(Value::as_str) {
                        Some(id) => Value::String(id.to_string()),
                        None if outcome == "stored"
                            && crate::team_brief::is_message(message_id) =>
                        {
                            reply_val["reply_id"].clone()
                        }
                        None if outcome == "stored" => Value::Null,
                        None => {
                            return tool_err(
                                "reply failed: missing 'pushedMessageId' in socket response"
                                    .to_string(),
                            );
                        }
                    };
                    let mcp_res = json!({
                        "bytes": text.len(),
                        "messageId": new_id,
                        "inReplyTo": message_id,
                        "outcome": outcome,
                    });
                    tool_ok(mcp_res.to_string())
                }
                Err(e) => tool_err(e),
            }
        }
        "replies" => {
            let Some(message_id) = str_arg("message_id") else {
                return tool_err("missing required string argument 'message_id'".to_string());
            };
            let wait = args
                .get("wait")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(crate::surface::MAX_WAIT_SECS);
            let mut payload = json!({
                "action": "replies",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "message_id": message_id,
                "wait": wait,
            });
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            } else if let Some(as_agent) =
                str_arg("as_agent").map(str::trim).filter(|s| !s.is_empty())
            {
                payload["as_agent"] = Value::String(as_agent.to_string());
            }
            agent_tool(
                config,
                &payload,
                Some("replies"),
                Duration::from_secs(wait + 5),
            )
        }
        "inbox" => {
            let wait = args
                .get("wait")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(crate::surface::MAX_WAIT_SECS);
            let mut payload = json!({
                "action": "inbox",
                "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                "wait": wait,
            });
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            } else if let Some(as_agent) =
                str_arg("as_agent").map(str::trim).filter(|s| !s.is_empty())
            {
                payload["as_agent"] = Value::String(as_agent.to_string());
            }
            agent_tool(config, &payload, None, Duration::from_secs(wait + 5))
        }
        "label" => label::call(&config.agent_sock, codex_meta, args, operation_id),
        "tag" => {
            if args.get("add").is_some_and(|v| !v.is_string())
                || args.get("remove").is_some_and(|v| !v.is_string())
            {
                return tool_err("error: 'add' and 'remove' must be strings".to_string());
            }
            let add = str_arg("add");
            let remove = str_arg("remove");
            let mut payload = match (add, remove) {
                (Some(tag), None) => json!({
                    "action": "tag",
                    "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                    "add": tag,
                }),
                (None, Some(tag)) => json!({
                    "action": "tag",
                    "schema_version": crate::surface::MCP_SCHEMA_VERSION,
                    "remove": tag,
                }),
                _ => {
                    return tool_err(
                        "error: 'tag' requires exactly one of 'add' or 'remove'".to_string(),
                    );
                }
            };
            if codex_meta.present {
                attach_codex_meta(&mut payload, codex_meta);
            }
            match call_agent_sock_within(&config.agent_sock, &payload, Duration::from_secs(10)) {
                Ok(resp) => tool_ok(serde_json::to_string(&resp).unwrap_or_default()),
                Err(e) => tool_err(e),
            }
        }
        _ => tool_err(format!("unknown tool: {name}")),
    }
}

const MCP_ATTACH_CHUNK_BYTES: usize = 16 * 1024;

fn open_client_attachment_file(path: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!("attachment path '{}' must not be a symlink", path.display())
            } else {
                format!("failed to open attachment '{}': {e}", path.display())
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat attachment '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "attachment path '{}' must name a regular file",
            path.display()
        ));
    }
    Ok(file)
}

fn read_up_to(reader: &mut impl io::Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(MCP_ATTACH_CHUNK_BYTES + 1));
    let mut buf = [0u8; 8192];
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn stage_reader_on_sock(
    sock_path: &std::path::Path,
    base_attach: &Value,
    name: &str,
    media_type: Option<&str>,
    reader: &mut impl io::Read,
    source_label: &str,
) -> Result<Value, String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let first = read_up_to(reader, MCP_ATTACH_CHUNK_BYTES + 1)
        .map_err(|e| format!("failed to read attachment {source_label}: {e}"))?;

    let timeout = Duration::from_secs(20);
    let mut conn = if codex_payload(base_attach) {
        AgentSockConn::connect_before(
            sock_path,
            timeout,
            std::time::Instant::now() + Duration::from_secs(3),
            true,
        )
        .map_err(|e| e.detail)?
    } else {
        AgentSockConn::connect(sock_path, timeout)?
    };
    if first.len() <= MCP_ATTACH_CHUNK_BYTES {
        let mut attach = base_attach.clone();
        attach["data"] = json!(base64::engine::general_purpose::STANDARD.encode(&first));
        attach["name"] = json!(name);
        if let Some(mt) = media_type {
            attach["media_type"] = json!(mt);
        }
        return conn.call(&attach);
    }

    let upload = ulid::Ulid::new().to_string();
    let mut hasher = Sha256::new();
    let mut offset = 0usize;

    let send_chunk = |conn: &mut AgentSockConn,
                      hasher: &mut Sha256,
                      offset: &mut usize,
                      chunk: &[u8]|
     -> Result<(), String> {
        let mut frame = base_attach.clone();
        frame["upload"] = json!(upload);
        frame["offset"] = json!(*offset);
        frame["data"] = json!(base64::engine::general_purpose::STANDARD.encode(chunk));
        conn.call(&frame)?;
        hasher.update(chunk);
        *offset = offset
            .checked_add(chunk.len())
            .ok_or_else(|| "attachment size overflow".to_string())?;
        Ok(())
    };

    send_chunk(
        &mut conn,
        &mut hasher,
        &mut offset,
        &first[..MCP_ATTACH_CHUNK_BYTES],
    )?;
    let mut carry = first[MCP_ATTACH_CHUNK_BYTES..].to_vec();
    loop {
        let more = read_up_to(reader, MCP_ATTACH_CHUNK_BYTES - carry.len())
            .map_err(|e| format!("failed to read attachment {source_label}: {e}"))?;
        carry.extend_from_slice(&more);
        if carry.is_empty() {
            break;
        }
        let reached_eof = carry.len() < MCP_ATTACH_CHUNK_BYTES;
        send_chunk(&mut conn, &mut hasher, &mut offset, &carry)?;
        carry.clear();
        if reached_eof {
            break;
        }
    }

    let mut finalize = base_attach.clone();
    finalize["upload"] = json!(upload);
    finalize["name"] = json!(name);
    finalize["sha256"] = json!(hex::encode(hasher.finalize()));
    if let Some(mt) = media_type {
        finalize["media_type"] = json!(mt);
    }
    conn.call(&finalize)
}

fn stage_mcp_attachments(
    config: &McpConfig,
    args: &Value,
    payload: &mut Value,
) -> Result<(), String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        name: Option<String>,
        media_type: Option<String>,
        path: Option<String>,
        text: Option<String>,
    }
    enum Source {
        File {
            path_display: String,
            file: std::fs::File,
        },
        Text(String),
    }
    struct Prepared {
        name: String,
        media_type: Option<String>,
        source: Source,
    }

    let Some(entries) = args.get("attachments") else {
        return Ok(());
    };
    let entries: Vec<Input> =
        serde_json::from_value(entries.clone()).map_err(|e| format!("invalid attachments: {e}"))?;
    if entries.len() > 8 {
        return Err("at most 8 attachments are allowed".into());
    }

    let mut prepared = Vec::with_capacity(entries.len());
    for entry in entries {
        match (entry.path, entry.text) {
            (Some(file_str), None) => {
                let file_path = std::path::Path::new(&file_str);
                if !file_path.is_absolute() {
                    return Err("attachment path must be absolute".into());
                }
                let name = entry
                    .name
                    .as_deref()
                    .or_else(|| file_path.file_name().and_then(|n| n.to_str()))
                    .ok_or("attachment name is required")?
                    .to_string();
                let file = open_client_attachment_file(file_path)?;
                prepared.push(Prepared {
                    name,
                    media_type: entry.media_type,
                    source: Source::File {
                        path_display: format!("'{}'", file_path.display()),
                        file,
                    },
                });
            }
            (None, Some(text)) => {
                let name = entry
                    .name
                    .as_deref()
                    .ok_or("text attachment name is required")?
                    .to_string();
                let media_type = Some(
                    entry
                        .media_type
                        .unwrap_or_else(|| crate::attachments::TEXT_UTF8_MEDIA_TYPE.to_string()),
                );
                prepared.push(Prepared {
                    name,
                    media_type,
                    source: Source::Text(text),
                });
            }
            _ => return Err("each attachment requires exactly one of path and text".into()),
        }
    }

    let mut base_attach =
        json!({ "action": "attach", "schema_version": crate::surface::MCP_SCHEMA_VERSION });
    for key in ["as_agent", "codex_session", "codex_thread", "codex_turn"] {
        if let Some(value) = payload.get(key) {
            base_attach[key] = value.clone();
        }
    }

    let mut refs = Vec::with_capacity(prepared.len());
    for mut item in prepared {
        let result = match &mut item.source {
            Source::File { path_display, file } => stage_reader_on_sock(
                &config.agent_sock,
                &base_attach,
                &item.name,
                item.media_type.as_deref(),
                file,
                path_display,
            )?,
            Source::Text(text) => {
                let mut cursor = io::Cursor::new(text.as_bytes());
                stage_reader_on_sock(
                    &config.agent_sock,
                    &base_attach,
                    &item.name,
                    item.media_type.as_deref(),
                    &mut cursor,
                    "inline text",
                )?
            }
        };
        refs.push(
            result
                .get("attachment")
                .cloned()
                .ok_or("attach response missing reference")?,
        );
    }
    if !refs.is_empty() {
        payload["attachments"] = json!(refs);
    }
    Ok(())
}

#[cfg(test)]
mod attachment_tests {
    #[test]
    fn registration_stops_after_explicit_authorization_denial() {
        use super::*;
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let config = McpConfig {
            sessions_dirs: vec![],
            xmsg_url: "http://127.0.0.1:1".into(),
            http_sock: None,
            agent_sock: socket,
            proc_root: dir.path().join("proc"),
            presence_dir: dir.path().join("presence"),
            proc_locks_path: dir.path().join("locks"),
            reply_only: false,
            executor_lifecycle_socket: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let (send, finished) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            run_registration_loop(&config, worker_stop);
            let _ = send.send(());
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let first = loop {
            match crate::io_poll::accept_blocking(&listener) {
                Ok(socket) => break Some(socket),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(_) => break None,
            }
        };
        let acknowledged = first.map(|socket| {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut frame = String::new();
            socket.read_line(&mut frame).unwrap();
            let request: Value = serde_json::from_str(&frame).unwrap();
            assert_eq!(request["action"], "mcp_start");
            writeln!(
                socket.get_mut(),
                "{}",
                json!({"status":"error","error":"denied"})
            )
            .unwrap();
        });
        let result = finished.recv_timeout(Duration::from_secs(1));
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        assert!(acknowledged.is_some(), "registration was not exercised");
        assert!(result.is_ok(), "explicitly denied registration was retried");
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn list_response_requires_metadata_and_preserves_it() {
        for response in [
            serde_json::json!({"recipients":[],"nodes":[]}),
            serde_json::json!({"recipients":[],"nodes":[],"total":"0","truncated":false}),
            serde_json::json!({"recipients":[],"nodes":[],"total":0,"truncated":false,"extra":1}),
        ] {
            assert_eq!(super::format_list_response(response)["isError"], true);
        }
        let expected = serde_json::json!({"recipients":[],"nodes":[],"total":60,"truncated":true});
        let response = super::format_list_response(expected.clone());
        assert_eq!(response["isError"], false);
        let actual: serde_json::Value =
            serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(actual, expected);
    }

    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    #[test]
    fn chunked_text_staging_preserves_caller_metadata() {
        for provided_type in [Some("text/markdown"), None] {
            let home = tempfile::tempdir().unwrap();
            std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let sock = home.path().join("agent.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let expected_type = provided_type.unwrap_or("text/plain; charset=utf-8");
            let worker = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                for expected_offset in [Some(0), Some(16 * 1024), None] {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    assert_eq!(frame["action"], "attach");
                    assert_eq!(frame["codex_session"], "root");
                    assert_eq!(frame["codex_thread"], "child");
                    assert_eq!(frame["codex_turn"], "turn");
                    assert!(frame.get("as_agent").is_none());
                    assert!(frame.get("path").is_none());
                    if let Some(offset) = expected_offset {
                        assert_eq!(frame["offset"], offset);
                        assert!(frame.get("name").is_none());
                        writeln!(stream, "{}", json!({"status":"ok","size":offset+1})).unwrap();
                    } else {
                        assert_eq!(frame["name"], "report.md");
                        assert_eq!(frame["media_type"], expected_type);
                        assert_eq!(frame["sha256"].as_str().map(str::len), Some(64));
                        writeln!(stream, "{}", json!({"status":"ok","attachment":{"name":"report.md","size":16385,"media_type":expected_type,"sha256":"a".repeat(64)}})).unwrap();
                    }
                }
                listener.set_nonblocking(true).unwrap();
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            });
            let config = McpConfig::new(vec![], "http://unused".into()).with_agent_sock(sock);
            let mut entry = json!({"name":"report.md","text":"x".repeat(16385)});
            if let Some(media_type) = provided_type {
                entry["media_type"] = json!(media_type);
            }
            let args = json!({"attachments":[entry]});
            let mut payload = json!({"action":"send","codex_session":"root","codex_thread":"child","codex_turn":"turn"});
            stage_mcp_attachments(&config, &args, &mut payload).unwrap();
            assert_eq!(payload["attachments"][0]["size"], 16385);
            assert_eq!(payload["attachments"][0]["name"], "report.md");
            worker.join().unwrap();
        }
    }
    #[test]
    fn inline_text_defaults_to_utf8_plain_while_paths_keep_binary_default() {
        for action in ["send", "reply"] {
            let home = tempfile::tempdir().unwrap();
            std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let sock = home.path().join("agent.sock");
            let file = home.path().join("looks-like-text.txt");
            std::fs::write(&file, "héllo").unwrap();
            let listener = UnixListener::bind(&sock).unwrap();
            let worker = std::thread::spawn(move || {
                for expected in [
                    Some("text/plain; charset=utf-8"),
                    Some("text/markdown"),
                    None,
                ] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    BufReader::new(stream.try_clone().unwrap())
                        .read_line(&mut line)
                        .unwrap();
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    assert!(frame.get("path").is_none());
                    assert_eq!(frame.get("media_type").and_then(Value::as_str), expected);
                    writeln!(stream, "{}", json!({"status":"ok","attachment":{"name":"a.txt","size":6,"media_type":expected.unwrap_or("application/octet-stream"),"sha256":"a".repeat(64)}})).unwrap();
                }
            });
            let config = McpConfig::new(vec![], "http://unused".into()).with_agent_sock(sock);
            let args = json!({"attachments":[
                {"name":"a.txt","text":"héllo"},
                {"name":"a.md","text":"héllo","media_type":"text/markdown"},
                {"path":file}
            ]});
            let mut payload = json!({"action":action});
            stage_mcp_attachments(&config, &args, &mut payload).unwrap();
            assert_eq!(
                payload["attachments"][0]["media_type"],
                "text/plain; charset=utf-8"
            );
            assert_eq!(
                payload["attachments"][2]["media_type"],
                "application/octet-stream"
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn expired_or_submicrosecond_deadline_reports_timeout_not_einval() {
        let now = std::time::Instant::now();
        let sub_us = remaining_from(now, now + Duration::from_nanos(100));
        assert_eq!(
            sub_us.unwrap_err().kind(),
            io::ErrorKind::TimedOut,
            "sub-microsecond remaining budget must time out before setsockopt"
        );
        let home = tempfile::tempdir().unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = home.path().join("agent.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let _accept = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let mut conn = AgentSockConn::connect(&sock, Duration::from_secs(1)).unwrap();
        for deadline in [
            std::time::Instant::now(),
            std::time::Instant::now() + Duration::from_nanos(100),
        ] {
            let err = conn
                .call_before(&json!({"action": "ping"}), deadline)
                .unwrap_err();
            assert!(
                err.detail.contains("timed out"),
                "expected timeout detail, got: {}",
                err.detail
            );
        }
    }

    #[test]
    fn peer_write_and_close_before_read_succeeds_without_einval() {
        let home = tempfile::tempdir().unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = home.path().join("agent.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            writeln!(stream, "{}", json!({"status":"ok","echo":true})).unwrap();
            drop(stream);
            let _ = done_tx.send(());
        });
        let mut conn = AgentSockConn::connect(&sock, Duration::from_secs(2)).unwrap();
        let reply = conn.call(&json!({"action": "ping"})).unwrap();
        done_rx.recv().unwrap();
        assert_eq!(reply["echo"], true);
        worker.join().unwrap();
    }

    #[test]
    fn invalid_attachment_inputs_are_refused_before_socket_access() {
        let config = McpConfig::new(vec![], "http://unused".into());
        for input in [
            json!({"name":"a","path":"/tmp/a","text":"both"}),
            json!({"text":"missing name"}),
            json!({"path":"relative"}),
            json!({"name":"a","text":"hello","surprise":true}),
        ] {
            let mut payload = json!({"action":"send"});
            assert!(
                stage_mcp_attachments(&config, &json!({"attachments":[input]}), &mut payload)
                    .is_err()
            );
        }
    }

    #[test]
    fn tool_schemas_forbid_top_level_boolean_combinators() {
        for tool in tool_definitions() {
            let name = tool["name"].as_str().unwrap_or("<unnamed>");
            let schema = tool["inputSchema"]
                .as_object()
                .expect("tool inputSchema must be a JSON object");
            for forbidden in ["oneOf", "anyOf", "allOf"] {
                assert!(
                    !schema.contains_key(forbidden),
                    "tool {name} inputSchema must not declare top-level {forbidden}"
                );
            }
        }
    }

    #[test]
    fn tools_list_declares_exact_annotations() {
        let mut config = McpConfig::new(vec![], "http://unused".into());
        config.agent_sock = PathBuf::from("/nonexistent/agent.sock");
        config.executor_lifecycle_socket = Some(PathBuf::from("/nonexistent/executor.sock"));
        let client = reqwest::blocking::Client::new();
        let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        let resp = handle_jsonrpc(&config, &client, &list).unwrap();
        let read = json!({"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false});
        let expected = [
            ("read_attachment", read.clone()),
            ("list", read.clone()),
            ("tag", Value::Null),
            ("send", Value::Null),
            ("release_awaited", Value::Null),
            ("reply", Value::Null),
            ("replies", read.clone()),
            (
                "inbox",
                json!({"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}),
            ),
            (
                "spawn",
                json!({"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":true}),
            ),
            ("status", read.clone()),
            (
                "stop",
                json!({"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}),
            ),
            ("result", read),
        ];
        let tools = resp["result"]["tools"].as_array().unwrap();
        let actual: Vec<(&str, &Value)> = tools
            .iter()
            .map(|t| (t["name"].as_str().unwrap(), &t["annotations"]))
            .collect();
        let expected: Vec<(&str, &Value)> = expected.iter().map(|(n, a)| (*n, a)).collect();
        assert_eq!(actual, expected);
    }
}

#[cfg(test)]
mod restart_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn interrupt_receipt(
        tool: &str,
        args: Value,
        first_response: Option<Value>,
    ) -> (Value, Vec<Value>) {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket_path = directory.path().join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let worker_path = socket_path.clone();
        let tool_name = tool.to_owned();
        let receipt = directory.path().join("committed");
        let durable = receipt.clone();
        let server = std::thread::spawn(move || {
            let read_request = |stream: &UnixStream| {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                serde_json::from_str::<Value>(&line).unwrap()
            };
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let mut first = loop {
                match crate::io_poll::accept_blocking(&listener) {
                    Ok(stream) => break stream,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("fixture initial accept: {error}"),
                }
            };
            let request = read_request(&first);
            assert_eq!(request["action"], tool_name);
            if tool_name == "send" {
                std::fs::write(durable, b"one effect").unwrap();
            }
            if let Some(response) = first_response {
                writeln!(first, "{response}").unwrap();
            }
            drop(listener);
            std::fs::remove_file(&worker_path).unwrap();
            let replacement = UnixListener::bind(worker_path).unwrap();
            replacement.set_nonblocking(true).unwrap();
            drop(first);
            let deadline = std::time::Instant::now() + Duration::from_millis(900);
            loop {
                match crate::io_poll::accept_blocking(&replacement) {
                    Ok(mut stream) => {
                        let retried = read_request(&stream);
                        writeln!(
                            stream,
                            "{}",
                            json!({"status":"ok","replies":[{"text":"fixture reply"}]})
                        )
                        .unwrap();
                        return vec![request, retried];
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        return vec![request]
                    }
                    Err(error) => panic!("fixture replacement accept: {error}"),
                }
            }
        });
        let config = McpConfig {
            agent_sock: socket_path,
            http_sock: None,
            sessions_dirs: vec![],
            xmsg_url: "http://127.0.0.1:1".into(),
            proc_root: directory.path().join("proc"),
            presence_dir: directory.path().join("presence"),
            proc_locks_path: directory.path().join("locks"),
            reply_only: false,
            executor_lifecycle_socket: None,
        };
        let result = handle_jsonrpc(
            &config,
            &reqwest::blocking::Client::new(),
            &json!({
                "jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":tool, "arguments":args,
                    "_meta":{"sessionId":"scripted-session","threadId":"scripted-thread"}}
            }),
        )
        .unwrap();
        let requests = server.join().unwrap();
        if tool == "send" {
            assert_eq!(std::fs::read(receipt).unwrap(), b"one effect");
        }
        (result["result"].clone(), requests)
    }

    #[test]
    fn mcp_pending_replies_read_recovers_across_socket_restart() {
        let (result, requests) =
            interrupt_receipt("replies", json!({"message_id":"fixture-message"}), None);
        assert_eq!(result["isError"], false, "{result}");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0], requests[1],
            "read recovery changed its binding"
        );
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("fixture reply"));
        let (denied, requests) = interrupt_receipt(
            "replies",
            json!({"message_id":"fixture-message"}),
            Some(json!({"status":"error","error":"denied","detail":"fixture denial"})),
        );
        assert_eq!(denied["isError"], true);
        assert_eq!(denied["content"][0]["text"], "denied: fixture denial");
        assert_eq!(requests.len(), 1, "a terminal denial was retried");
    }

    #[test]
    fn mcp_send_lost_receipt_is_unknown_without_replay_after_restart() {
        let (result, requests) = interrupt_receipt(
            "send",
            json!({"to":"fixture","text":"fixture message"}),
            None,
        );
        assert_eq!(result["isError"], true);
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("outcome_unknown:"),
            "{result}"
        );
        assert_eq!(requests.len(), 1, "recovery sent the mutation again");
        assert_eq!(requests[0]["codex_thread"], "scripted-thread");
    }

    #[test]
    fn mcp_send_requires_a_confirmed_daemon_receipt() {
        let send = |reply| {
            let (result, requests) = interrupt_receipt(
                "send",
                json!({"to":"fixture","text":"fixture message"}),
                Some(reply),
            );
            assert_eq!(requests.len(), 1, "Send was submitted again");
            result
        };
        for reply in [
            json!({}),
            json!({"status":"error"}),
            json!({"status":"ok","outcome":"queued","address":"fixture@node"}),
            json!({"status":"ok","message_id":"fixture-message","address":"fixture@node"}),
            json!({"status":"ok","message_id":"fixture-message","outcome":"delivered"}),
        ] {
            let result = send(reply);
            assert_eq!(result["isError"], true, "{result}");
            assert!(
                result["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .starts_with("outcome_unknown:"),
                "{result}"
            );
        }
        for outcome in ["delivered", "queued"] {
            let reply = json!({
                "status":"ok",
                "message_id":"fixture-message",
                "address":"fixture@node",
                "outcome":outcome
            });
            let result = send(reply.clone());
            assert_eq!(result["isError"], false, "{result}");
            let body: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            let mut expected = reply;
            expected.as_object_mut().unwrap().remove("status");
            assert_eq!(body, expected);
        }
        let result = send(json!({
            "status":"error",
            "error":"denied",
            "detail":"fixture denial"
        }));
        assert_eq!(result["isError"], true, "{result}");
        assert_eq!(result["content"][0]["text"], "denied: fixture denial");
    }

    #[test]
    fn call_agent_read_retries_interrupted_with_backoff() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
        let sock = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (conn1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(conn1);
            let mut line = String::new();
            let _ = r1.read_line(&mut line);
            drop(r1);

            let (mut conn2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(conn2.try_clone().unwrap());
            let mut line2 = String::new();
            let _ = r2.read_line(&mut line2);
            writeln!(conn2, "{{\"status\":\"ok\",\"retried\":true}}").unwrap();
        });

        let resp = call_agent_read(&sock, &json!({"action":"list"}), Duration::from_secs(2))
            .unwrap_or_else(|e| panic!("call_agent_read failed: {}", e.detail));
        assert_eq!(resp["status"], "ok");
        assert_eq!(resp["retried"], true);
        server.join().unwrap();
    }
}
