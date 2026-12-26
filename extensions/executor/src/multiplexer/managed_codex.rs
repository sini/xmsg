use super::{TerminalExec, TERMINAL_ENV};
use crate::{control::ErrorCode, supervisor::SupervisorError};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream},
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
    if codex_home_has_xmsg_mcp(&handoff.environment) {
        if let Err(err) = wait_for_xmsg_mcp_ready(connected_stream, &mut backend.0, deadline) {
            write_backend_failure(directory, &err);
            return Err(err);
        }
    } else {
        drop(connected_stream);
    }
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
    tui.args(["--remote", &listen])
        .args(handoff.arguments.iter().filter(|arg| *arg != "--no-daemon"))
        .current_dir(handoff.workspace);
    let mut tui = OwnedChild(tui.spawn()?);
    loop {
        if let Some(status) = tui.0.try_wait()? {
            backend.stop()?;
            return Ok(status.code().unwrap_or(1));
        }
        if backend.0.try_wait()?.is_some() {
            return Err(SupervisorError::BackendUnavailable);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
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
    stream: UnixStream,
    backend: &mut Child,
    deadline: Instant,
) -> Result<(), SupervisorError> {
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
    let mut next_id = 2u64;
    loop {
        if backend.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(SupervisorError::BackendUnavailable);
        }
        let res = ws.request(
            next_id,
            "mcpServerStatus/list",
            serde_json::json!({"serverName":"xmsg","detail":"toolsAndAuthOnly"}),
            deadline,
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
            if Instant::now() >= deadline {
                return Err(SupervisorError::BackendUnavailable);
            }
            let n = self
                .stream
                .read(&mut tmp)
                .map_err(|_| SupervisorError::BackendUnavailable)?;
            if n == 0 {
                return Err(SupervisorError::BackendUnavailable);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(self.buf.drain(..need).collect())
    }

    fn read_text(&mut self, deadline: Instant) -> Result<serde_json::Value, SupervisorError> {
        loop {
            let hdr = self.read_exact_bytes(2, deadline)?;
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
            if len > MAX_WS_TEXT_FRAME_BYTES as u64 {
                eprintln!(
                    "executor: managed Codex WebSocket frame exceeded limit (frame_too_large): {len} bytes (limit {MAX_WS_TEXT_FRAME_BYTES} bytes)"
                );
                return Err(SupervisorError::FrameTooLarge {
                    bytes: len,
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
                    return serde_json::from_slice(&payload)
                        .map_err(|_| SupervisorError::BackendUnavailable);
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

    fn request(
        &mut self,
        id: u64,
        method: &str,
        params: serde_json::Value,
        deadline: Instant,
    ) -> Result<serde_json::Value, SupervisorError> {
        let msg =
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let bytes = serde_json::to_vec(&msg).map_err(|_| SupervisorError::BackendUnavailable)?;
        self.write_text(&bytes)?;
        loop {
            let value = self.read_text(deadline)?;
            if value.get("id").and_then(|v| v.as_u64()) == Some(id) {
                return Ok(value);
            }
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
}

#[cfg(test)]
#[path = "../../tests/support/codex_compact.rs"]
pub(crate) mod compact_mock;
