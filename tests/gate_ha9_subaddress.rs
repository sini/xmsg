//! HA9-A — Delegated Sub-addresses (`<parent>/<child>`), `as_agent` MCP attestation,
//! `inbox` tool, `xmsg register claude --hook`, and harness-neutral sub-addressing (D1–D5).
//!
//! Covers:
//! - O1: `xmsg register claude --hook` PreToolUse stamp (with/without `agent_id`), fail-closed
//!   exit 2 on malformed input, and E2 (`as_agent` in all 5 MCP tool schemas).
//! - O2: Attested child `send` (`<name> · <P>/<id>@<node>`) + parent control (`<P>@<node>`) in
//!   the same run.
//! - O3: Forgery refused (`denied` / `AppError::NotRecipient`) for unbound `as_agent`, cross-session
//!   `as_agent` bound under another parent `Q`, and parent calling `inbox`.
//! - O4: Child in a turn: `send` to `<P>/<name>` returns `queued`; child `inbox` returns the
//!   message and its `<P>/<name>@<node>` address; message outcome becomes `delivered`.
//! - O5: Fallback to parent on `SubagentStop`, new send while idle, dead `turn_pid` sweep on
//!   claim scan, and socket-refused fallback retry on next claim scan.
//! - O6: Restart persistence across `xmsg serve` restart on the same `--db-path`.
//! - O7: Name collision rebind (`n` moves from `id1` to `id2`), E5 (`meta.json` at `SubagentStart`
//!   never displaces `id2`), and E1 (`reply` to `id1`'s message routes to `id1` and refuses `id2`).
//! - O9: `list` returns `kind: "subagent"` entries with parent's status; a file name
//!   containing `/` cannot create a route; id-shaped / `atm…` / `/` names are rejected while the
//!   child remains reachable by `<P>/<id>`.
//! - O10: Purging `P`'s `instance_seen` row cascades to `subagents` (`not_found` on send, `denied`
//!   on `as_agent`).
//! - O11 & D4: Recipient's `reply` to a child's message reaches child's `inbox` while in a turn
//!   and falls back to parent with `to=<P>/<child> agent_id=<id>` when idle, for both Claude (`O11`)
//!   and plugin (`opencode`, `D1–D5`) parents.
//! - O12: `SubagentStart` reads `meta.json` beside `transcript_path` to bind `"kid"`;
//!   `PostToolUse(SendMessage)` (`reassert_resume`) with id-shaped `to` and `pin_name == id`
//!   binds no name.

mod agy_env;
#[path = "support/spawn.rs"]
mod spawn;
use agy_env::ScrubAgyEnv;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use xmsg::http::{build_router, AppState};
use xmsg::mcp::{run_mcp_loop, tool_definitions, McpConfig};
use xmsg::registry::Session;

fn write_proc_stat(proc_dir: &Path, pid: u32, ppid: u32, proc_start: &str) {
    let pid_dir = proc_dir.join(pid.to_string());
    fs::create_dir_all(&pid_dir).expect("create pid dir");
    let stat_content =
        format!("{pid} (proc_{pid}) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {proc_start} 0 0\n");
    fs::write(pid_dir.join("stat"), stat_content).expect("write stat file");
}

fn remove_proc_stat(proc_dir: &Path, pid: u32) {
    let _ = fs::remove_dir_all(proc_dir.join(pid.to_string()));
}

fn write_claude_session_file(
    sessions_dir: &Path,
    pid: u32,
    session_id: &str,
    name: &str,
    proc_start: &str,
    sock_path: &Path,
) {
    let uuid_id = if xmsg::claim::is_uuid_shaped(session_id) {
        session_id.to_string()
    } else {
        format!("00000000-0000-4000-8000-{pid:012x}")
    };
    let session_json = json!({
        "pid": pid,
        "sessionId": uuid_id,
        "nameSource": "user", "name": name,
        "cwd": format!("/workspace/test/{name}"),
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": proc_start,
        "messagingSocketPath": sock_path.display().to_string()
    });
    fs::write(
        sessions_dir.join(format!("{pid}.json")),
        session_json.to_string(),
    )
    .expect("write claude session file");
}

fn remove_claude_session_file(sessions_dir: &Path, pid: u32, _session_id: &str) {
    let _ = fs::remove_file(sessions_dir.join(format!("{pid}.json")));
}

struct SocketListener {
    _sock_dir: TempDir,
    sock_path: PathBuf,
    received_lines: Arc<Mutex<Vec<String>>>,
    stop_signal: Arc<AtomicBool>,
}

impl SocketListener {
    async fn start(name: &str) -> Self {
        let sock_dir = tempdir().expect("tempdir for socket");
        let sock_path = sock_dir.path().join(format!("{name}.sock"));
        Self::bind_at(sock_dir, sock_path).await
    }

    async fn bind_at(sock_dir: TempDir, sock_path: PathBuf) -> Self {
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let received_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let received_clone = received_lines.clone();
        let stop_signal = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_signal.clone();

        tokio::spawn(async move {
            while !stop_clone.load(Ordering::Relaxed) {
                tokio::select! {
                    res = listener.accept() => {
                        if let Ok((mut stream, _)) = res {
                            let mut buf = Vec::new();
                            let mut temp = [0u8; 1024];
                            while let Ok(n) = stream.read(&mut temp).await {
                                if n == 0 { break; }
                                buf.extend_from_slice(&temp[..n]);
                                if buf.ends_with(b"\n") {
                                    break;
                                }
                            }
                            if let Ok(s) = String::from_utf8(buf) {
                                received_clone.lock().await.push(s);
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        });

        Self {
            _sock_dir: sock_dir,
            sock_path,
            received_lines,
            stop_signal,
        }
    }

    async fn wait_for_lines(&self, count: usize) -> Vec<String> {
        for _ in 0..300 {
            let lines = self.received_lines.lock().await.clone();
            if lines.len() >= count {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.received_lines.lock().await.clone()
    }

    async fn clear(&self) {
        self.received_lines.lock().await.clear();
    }
}

impl Drop for SocketListener {
    fn drop(&mut self) {
        self.stop_signal.store(true, Ordering::Relaxed);
    }
}

struct Ha9Harness {
    _tmp: TempDir,
    state: Arc<AppState>,
    sessions_dir: PathBuf,
    proc_root: PathBuf,
    agent_sock: PathBuf,
    register_sock: PathBuf,
    http_sock: PathBuf,
    base_url: String,
    node_name: String,
}

impl Ha9Harness {
    async fn start(reply_ttl_secs: u64) -> Self {
        let tmp = tempdir().expect("tempdir for Ha9Harness");
        let sessions_dir = tmp.path().join("sessions");
        let proc_root = tmp.path().join("proc");
        let sock_dir = tmp.path().join("xmsg");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        fs::create_dir_all(&sock_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let db_path = tmp.path().join("xmsg.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        xmsg::storage::init_db(&conn).unwrap();

        let (notify_tx, _) = tokio::sync::broadcast::channel(32);
        let (pi_notify_tx, _) = tokio::sync::broadcast::channel(32);
        let node_name = "test-node".to_string();

        let state = Arc::new(AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![sessions_dir.clone()],
            agy_config: xmsg::agy::AgyConfig {
                presence_dir: tmp.path().join("presence"),
                proc_locks_path: tmp.path().join("proc_locks"),
                proc_root: proc_root.clone(),
                agy_bin: "agy".to_string(),
                trusted_agy_exes: Vec::new(),
                brain_dir: std::path::PathBuf::new(),
                ..Default::default()
            },
            agy_store: xmsg::agy::new_agy_store(),
            pi_store: xmsg::pi::new_pi_store(),
            pi_notify_tx,
            svc_store: xmsg::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: node_name.clone(),
            max_body: 65536,
            request_counter: AtomicU64::new(1),
            db: Arc::new(std::sync::Mutex::new(conn)),
            notify_tx,
            reply_ttl: Duration::from_secs(reply_ttl_secs),
            idempotency_ttl: Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
            fed_state: None,
        });

        let app = build_router(state.clone());
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        tokio::spawn(async move {
            let _ = axum::serve(tcp_listener, app).await;
        });

        let http_sock = sock_dir.join("http.sock");
        let http_listener = UnixListener::bind(&http_sock).unwrap();
        let app_unix = build_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(http_listener, app_unix).await;
        });

        let agent_sock = sock_dir.join("agent.sock");
        let ag_sock = agent_sock.clone();
        let ag_state = state.clone();
        let my_uid = xmsg::agent::current_uid();
        tokio::spawn(async move {
            let _ = xmsg::agent::run_agent_server(ag_sock, ag_state, my_uid).await;
        });

        let register_sock = sock_dir.join("register.sock");
        let reg_sock = register_sock.clone();
        let reg_state = state.clone();
        tokio::spawn(async move {
            let _ = xmsg::agy::run_register_server(
                reg_sock,
                reg_state,
                my_uid,
                std::collections::HashMap::new(),
            )
            .await;
        });

        for _ in 0..500 {
            if std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&register_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&http_sock).is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(agent_sock.exists() && register_sock.exists());

        Self {
            _tmp: tmp,
            state,
            sessions_dir,
            proc_root,
            agent_sock,
            register_sock,
            http_sock,
            base_url,
            node_name,
        }
    }

    fn set_caller_parent(&self, parent_pid: u32) {
        let my_pid = std::process::id();
        write_proc_stat(&self.proc_root, my_pid, parent_pid, "2000");
    }

    fn mcp_config(&self) -> McpConfig {
        McpConfig {
            sessions_dirs: vec![self.sessions_dir.clone()],
            xmsg_url: self.base_url.clone(),
            http_sock: Some(self.http_sock.clone()),
            agent_sock: self.agent_sock.clone(),
            proc_root: self.proc_root.clone(),
            presence_dir: self._tmp.path().join("presence"),
            proc_locks_path: self._tmp.path().join("proc_locks"),
            reply_only: false,
            executor_lifecycle_socket: None,
        }
    }

    async fn agent_frame(&self, frame: Value) -> Value {
        let mut stream = UnixStream::connect(&self.agent_sock).await.unwrap();
        stream
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        let (r, _) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).expect("valid agent.sock json response")
    }

    async fn mcp_tool_call(&self, name: &str, arguments: Value) -> Value {
        let config = self.mcp_config();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
            }
        });
        tokio::task::spawn_blocking(move || {
            let mut req_bytes = serde_json::to_vec(&req).unwrap();
            req_bytes.push(b'\n');
            let reader = Cursor::new(req_bytes);
            let mut writer = Vec::new();
            run_mcp_loop(&config, reader, &mut writer).unwrap();
            let out_str = String::from_utf8(writer).unwrap();
            serde_json::from_str(out_str.trim()).unwrap()
        })
        .await
        .unwrap()
    }

    async fn http(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        let mut stream = UnixStream::connect(&self.http_sock).await.unwrap();
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body_str) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let val =
            serde_json::from_str(body_str).unwrap_or_else(|_| Value::String(body_str.to_string()));
        (status, val)
    }

    async fn http_send(&self, to: &str, text: &str) -> (u16, Value) {
        self.http(
            "POST",
            "/v1/messages",
            Some(&json!({ "to": to, "from": "ci-sender", "text": text })),
        )
        .await
    }

    async fn http_list(&self, query: &str) -> Vec<Value> {
        let path = if query.is_empty() {
            "/v1/recipients".to_string()
        } else {
            format!("/v1/recipients?{query}")
        };
        let (status, body) = self.http("GET", &path, None).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_value(body["recipients"].clone()).unwrap()
    }

    async fn register_claude(
        &self,
        pid: u32,
        _native_id: &str,
        label: &str,
        sock_path: &Path,
    ) -> String {
        let uuid_id = format!("00000000-0000-4000-8000-{pid:012x}");
        write_proc_stat(&self.proc_root, pid, 1, "1000");
        write_claude_session_file(&self.sessions_dir, pid, &uuid_id, label, "1000", sock_path);
        let recs = self.http_list("").await;
        let entry = recs
            .iter()
            .find(|r| r["label"] == label && r["kind"] == "instance")
            .unwrap_or_else(|| panic!("expected claude session '{label}' in {recs:?}"));
        let addr = entry["address"].as_str().unwrap();
        addr.split('@').next().unwrap().to_string()
    }
}

struct PluginConn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next: u64,
}

impl PluginConn {
    async fn open(sock: &Path, harness: &str) -> PluginConn {
        let stream = UnixStream::connect(sock).await.unwrap();
        let (r, w) = stream.into_split();
        let mut conn = PluginConn {
            reader: BufReader::new(r),
            writer: w,
            next: 0,
        };
        conn.writer
            .write_all(format!("{}\n", json!({ "harness": harness })).as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        conn.reader.read_line(&mut line).await.unwrap();
        let hello: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(hello["status"], "ok", "{hello}");
        conn
    }

    async fn call(&mut self, mut frame: Value) -> Value {
        self.next += 1;
        let rid = format!("r{}", self.next);
        frame
            .as_object_mut()
            .unwrap()
            .insert("request_id".into(), Value::String(rid.clone()));
        self.writer
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), self.reader.read_line(&mut line))
            .await
            .expect("register.sock plugin answer")
            .unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["request_id"], rid, "{resp}");
        resp
    }
}

fn run_hook_stdin(stdin_payload: &str) -> (i32, String, String) {
    let mut child = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .arg("register")
        .arg("claude")
        .arg("--hook")
        .env("XDG_RUNTIME_DIR", "/tmp/xmsg-nonexistent-runtime-dir")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xmsg register claude --hook");
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(stdin_payload.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

// =============================================================================
// O1 & E2: Hook stamp (`xmsg register claude --hook`) + fail-closed exit 2 +
// `as_agent` in all 5 MCP tool schemas.
// =============================================================================
#[tokio::test]
async fn test_ha9_o1_hook_stamp_and_fail_closed() {
    // E2: Every MCP tool (`list`, `send`, `reply`, `replies`, `inbox`) must declare `as_agent`.
    let arr = tool_definitions();
    for expected in ["list", "send", "reply", "replies", "inbox"] {
        let tool = arr
            .iter()
            .find(|t| t["name"] == expected)
            .unwrap_or_else(|| panic!("missing MCP tool '{expected}'"));
        assert!(
            tool["inputSchema"]["properties"]["as_agent"].is_object(),
            "E2: tool '{expected}' must declare inputSchema.properties.as_agent: {tool}"
        );
    }
    let list_tool = arr.iter().find(|t| t["name"] == "list").unwrap();
    let kinds = list_tool["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap();
    assert!(
        kinds.iter().any(|k| k == "subagent"),
        "list kind enum must include 'subagent': {kinds:?}"
    );

    // 1. PreToolUse WITH `agent_id` -> parent-only default omits `updatedInput` and `permissionDecision`.
    let (rc1, out1, err1) = run_hook_stdin(
        &json!({
            "hook_event_name": "PreToolUse",
            "agent_id": "0123456789abcdef0",
            "tool_name": "mcp__plugin_hm_xmsg__send",
            "tool_input": {
                "to": "recip",
                "text": "hello",
                "as_agent": "sibling9999999999"
            }
        })
        .to_string(),
    );
    assert_eq!(rc1, 0, "stderr: {err1}");
    let v1: Value = serde_json::from_str(out1.trim()).expect("valid hook JSON output");
    assert!(
        v1["hookSpecificOutput"].get("updatedInput").is_none(),
        "O1/F8: PreToolUse must omit updatedInput: {v1}"
    );
    assert!(
        v1["hookSpecificOutput"].get("permissionDecision").is_none(),
        "O1/F8: PreToolUse must omit permissionDecision: {v1}"
    );

    // 2a. PreToolUse WITHOUT `agent_id`, whose `tool_input.as_agent` names a child -> omits `updatedInput` and `permissionDecision`.
    let (rc2, out2, err2) = run_hook_stdin(
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__plugin_hm_xmsg__send",
            "tool_input": {
                "to": "recip",
                "text": "hello",
                "as_agent": "0123456789abcdef0"
            }
        })
        .to_string(),
    );
    assert_eq!(rc2, 0, "stderr: {err2}");
    let v2: Value = serde_json::from_str(out2.trim()).expect("valid hook JSON output");
    assert!(
        v2["hookSpecificOutput"].get("updatedInput").is_none(),
        "O1/F8: PreToolUse without agent_id must omit updatedInput: {v2}"
    );
    assert!(
        v2["hookSpecificOutput"].get("permissionDecision").is_none(),
        "O1/F8: PreToolUse without agent_id must omit permissionDecision: {v2}"
    );

    // 2b. PreToolUse WITHOUT `agent_id` and WITHOUT `tool_input.as_agent` -> emits no `updatedInput`, no `permissionDecision`, and no `as_agent`.
    let (rc2b, out2b, err2b) = run_hook_stdin(
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__plugin_hm_xmsg__send",
            "tool_input": {
                "to": "recip",
                "text": "hello"
            }
        })
        .to_string(),
    );
    assert_eq!(rc2b, 0, "stderr: {err2b}");
    assert!(
        !out2b.contains("as_agent"),
        "XH1-D1: root PreToolUse without spoofed as_agent must not emit as_agent: {out2b}"
    );
    let v2b: Value = serde_json::from_str(out2b.trim()).expect("valid hook JSON output");
    assert!(
        v2b["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none(),
        "F8: root PreToolUse must omit permissionDecision: {v2b}"
    );
    assert!(
        v2b["hookSpecificOutput"].get("updatedInput").is_none(),
        "XH1-D1: root PreToolUse without spoofed as_agent must omit updatedInput: {v2b}"
    );

    // 3. Unparseable stdin -> non-blocking exit 1 and no `updatedInput`.
    let (rc3, out3, _err3) = run_hook_stdin("{malformed json");
    assert_eq!(
        rc3, 1,
        "unparseable stdin must exit 1 (non-blocking) (got {rc3})"
    );
    assert!(
        !out3.contains("updatedInput"),
        "malformed stdin must not emit updatedInput: {out3}"
    );

    // 4. PreToolUse missing object `tool_input` -> non-blocking exit 0 and no `updatedInput`.
    let (rc4, out4, err4) = run_hook_stdin(
        &json!({
            "hook_event_name": "PreToolUse",
            "agent_id": "0123456789abcdef0"
        })
        .to_string(),
    );
    assert_eq!(
        rc4, 0,
        "F8: PreToolUse must be non-blocking (stderr: {err4})"
    );
    assert!(!out4.contains("updatedInput"));
}

#[test]
fn test_claude_hook_non_blocking_exits_for_all_installed_events() {
    use std::process::{Command, Stdio};

    let run_with_args = |extra_args: &[&str], stdin_payload: &str| -> (i32, String, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xmsg"))
            .args(["register", "claude", "--hook"])
            .args(extra_args)
            .env("XDG_RUNTIME_DIR", "/tmp/xmsg-nonexistent-runtime-dir")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn xmsg register claude --hook");
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(stdin_payload.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // 1a. After a state move (missing --db-path / endpoint_resolution failure), must never block
    //     any installed event and emits a concise stderr diagnostic.
    let db_args = ["--db-path", "/tmp/xmsg-nonexistent-db-dir/xmsg.db"];
    for payload in [
        json!({
            "hook_event_name": "PreToolUse",
            "agent_id": "0123456789abcdef0",
            "tool_name": "mcp__xmsg__send",
            "tool_input": {"to": "recip", "text": "secret-body"}
        }),
        json!({"hook_event_name": "PostToolUse", "tool_name": "Agent", "tool_response": {}}),
        json!({"hook_event_name": "SubagentStart", "agent_id": "sub-1"}),
        json!({"hook_event_name": "SubagentStop", "agent_id": "sub-1"}),
        json!({"hook_event_name": "Stop", "session_id": "sess-1"}),
        json!({"hook_event_name": "StopFailure", "session_id": "sess-1"}),
        json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-1"}),
    ] {
        let (rc, out, err) = run_with_args(&db_args, &payload.to_string());
        assert_eq!(
            rc, 0,
            "moved state / missing endpoint must degrade harmlessly for {}: rc={rc}, out={out}",
            payload["hook_event_name"]
        );
        assert!(
            err.contains("endpoint_resolution"),
            "expected concise endpoint_resolution stderr for {}: {err:?}",
            payload["hook_event_name"]
        );
    }

    // 1b. During the legacy-state migration guard (legacy $HOME/.xmsg/agent.sock still listening
    //     while --db-path points at a migrated state dir), must never block any installed event.
    let mig_tmp = tempfile::tempdir().unwrap();
    let legacy_dir = mig_tmp.path().join(".xmsg");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_listener =
        std::os::unix::net::UnixListener::bind(legacy_dir.join("agent.sock")).unwrap();
    legacy_listener.set_nonblocking(true).unwrap();
    let new_db = mig_tmp.path().join("migrated").join("xmsg.db");
    let new_db_str = new_db.to_str().unwrap().to_owned();
    for payload in [
        json!({
            "hook_event_name": "PreToolUse",
            "agent_id": "0123456789abcdef0",
            "tool_name": "mcp__xmsg__send",
            "tool_input": {"to": "recip", "text": "secret-body"}
        }),
        json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-1"}),
        json!({"hook_event_name": "Stop", "session_id": "sess-1"}),
        json!({"hook_event_name": "StopFailure", "session_id": "sess-1"}),
        json!({"hook_event_name": "SubagentStart", "agent_id": "sub-1"}),
        json!({"hook_event_name": "SubagentStop", "agent_id": "sub-1"}),
        json!({"hook_event_name": "PostToolUse", "tool_name": "Agent", "tool_response": {}}),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xmsg"))
            .args(["register", "claude", "--hook", "--db-path", &new_db_str])
            .env("HOME", mig_tmp.path())
            .env("XDG_RUNTIME_DIR", mig_tmp.path().join("rt"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(payload.to_string().as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let rc = out.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            rc, 0,
            "legacy-state migration guard must not block {}: rc={rc}, stderr={stderr}",
            payload["hook_event_name"]
        );
        assert!(
            stderr.contains("endpoint_resolution"),
            "expected concise endpoint_resolution stderr during migration guard: {stderr:?}"
        );
    }
    assert!(
        matches!(legacy_listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "legacy/default endpoint must receive ZERO connections when explicit --db-path resolution fails"
    );

    // 2. Real internal/payload errors on observational events must exit 1 (never 2), emit empty
    //    stdout (no misleading decision), and never leak sensitive payload values in stderr.
    for payload in [
        json!({"hook_event_name": "SubagentStart", "secret": "sensitive-token-123"}),
        json!({"hook_event_name": "SubagentStop", "secret": "sensitive-token-123"}),
        json!({"hook_event_name": "PostToolUse", "secret": "sensitive-token-123"}),
        json!({"hook_event_name": "PostToolUse", "tool_name": "Agent", "secret": "sensitive-token-123"}),
        json!({"hook_event_name": "UnknownFutureEvent", "secret": "sensitive-token-123"}),
    ] {
        let (rc, out, err) = run_with_args(&[], &payload.to_string());
        assert_eq!(
            rc, 1,
            "observational/payload error must exit 1 (non-blocking) for {}: rc={rc}, stderr={err}",
            payload["hook_event_name"]
        );
        assert!(out.is_empty(), "error path must emit empty stdout: {out:?}");
        assert!(
            !err.contains("sensitive-token-123"),
            "stderr must not echo sensitive payload: {err:?}"
        );
    }

    // 3. PreToolUse with non-string agent_id also exits 0 (non-blocking, parent-only default).
    let (rc_refuse, out_refuse, err_refuse) = run_with_args(
        &[],
        &json!({
            "hook_event_name": "PreToolUse",
            "agent_id": 12345
        })
        .to_string(),
    );
    assert_eq!(
        rc_refuse, 0,
        "PreToolUse must be non-blocking (stderr: {err_refuse})"
    );
    let parsed: Value = serde_json::from_str(out_refuse.trim()).unwrap();
    assert!(parsed["hookSpecificOutput"].get("updatedInput").is_none());
    assert!(parsed["hookSpecificOutput"]
        .get("permissionDecision")
        .is_none());
}

// =============================================================================
// O2: Attested send (`<name> · <P>/<id>@<node>`) + parent control (`<P>@<node>`)
// in the same run.
// =============================================================================
#[tokio::test]
async fn test_ha9_o2_attested_send_and_parent_control() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let r_sock = SocketListener::start("r_inbox").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let r_id = h
        .register_claude(5000, "claude-r", "recip-r", &r_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    let child_id = "0123456789abcdef0";
    let start_resp = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": child_id,
        }))
        .await;
    assert_eq!(start_resp["status"], "ok", "{start_resp}");

    let bind_resp = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "bind_spawn",
            "agent_id": child_id,
            "name": "worker",
        }))
        .await;
    assert_eq!(bind_resp["status"], "ok", "{bind_resp}");

    // Child MCP send with `as_agent = child_id`
    let child_mcp = h
        .mcp_tool_call(
            "send",
            json!({
                "to": r_id,
                "text": "from-child",
                "as_agent": child_id,
            }),
        )
        .await;
    assert_ne!(
        child_mcp["result"]["isError"],
        Value::Bool(true),
        "child mcp send failed: {child_mcp}"
    );

    // Parent MCP send in the same run with `as_agent = ""`
    let parent_mcp = h
        .mcp_tool_call(
            "send",
            json!({
                "to": r_id,
                "text": "from-parent",
                "as_agent": "",
            }),
        )
        .await;
    assert_ne!(
        parent_mcp["result"]["isError"],
        Value::Bool(true),
        "parent mcp send failed: {parent_mcp}"
    );

    let lines = r_sock.wait_for_lines(2).await;
    assert_eq!(lines.len(), 2, "expected 2 lines on R's socket: {lines:?}");

    let c0: Value = serde_json::from_str(&lines[0]).unwrap();
    let content0 = c0["message"]["content"].as_str().unwrap();
    let expected_child_from = format!("from-name=\"worker · {p_id}/{child_id}@{}\"", h.node_name);
    let expected_child_ref = format!("ref={p_id}/{child_id}@{}", h.node_name);
    assert!(
        content0.contains(&expected_child_from) && content0.contains(&expected_child_ref),
        "O2: child send must be labelled '{expected_child_from}' with '{expected_child_ref}', got: {content0}"
    );

    let c1: Value = serde_json::from_str(&lines[1]).unwrap();
    let content1 = c1["message"]["content"].as_str().unwrap();
    let expected_parent_from = format!("from-name=\"parent-p · {p_id}@{}\"", h.node_name);
    let expected_parent_ref = format!("ref={p_id}@{}", h.node_name);
    assert!(
        content1.contains(&expected_parent_from) && content1.contains(&expected_parent_ref),
        "O2: parent send must be labelled '{expected_parent_from}' with '{expected_parent_ref}', got: {content1}"
    );
}

// =============================================================================
// O3: Forgery refused (`denied` / `AppError::NotRecipient`) for unbound `as_agent`,
// cross-session `as_agent` bound under `Q`, and parent calling `inbox`.
// =============================================================================
#[tokio::test]
async fn test_ha9_o3_forgery_refused() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let q_sock = SocketListener::start("q_inbox").await;

    let _p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let q_id = h
        .register_claude(6000, "claude-q", "parent-q", &q_sock.sock_path)
        .await;

    // Bind `id_q` under Q
    h.set_caller_parent(6000);
    let id_q = "fedcba98765432100";
    let start_q = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": id_q,
        }))
        .await;
    assert_eq!(start_q["status"], "ok", "{start_q}");

    // Switch caller back to P (4000)
    h.set_caller_parent(4000);

    // 1. Unbound `as_agent` under P -> refused with wire `denied` (`AppError::NotRecipient`)
    let forged_unbound = h
        .agent_frame(json!({
            "action": "send",
            "to": q_id,
            "text": "forged",
            "as_agent": "unbound1234567890",
        }))
        .await;
    assert_eq!(forged_unbound["status"], "error", "{forged_unbound}");
    assert_eq!(
        forged_unbound["error"], "denied",
        "O3: unbound as_agent must be refused 'denied' (NotRecipient): {forged_unbound}"
    );

    // 2. Cross-session `as_agent` (`id_q` bound under Q, presented by P) -> refused `denied`
    for frame in [
        json!({
            "action": "send",
            "to": q_id,
            "text": "cross-session-forged",
            "as_agent": id_q,
        }),
        json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": id_q,
        }),
    ] {
        let resp = h.agent_frame(frame).await;
        assert_eq!(resp["status"], "error", "{resp}");
        assert_eq!(
            resp["error"], "denied",
            "O3: cross-session as_agent must be refused 'denied': {resp}"
        );
    }

    // 3. Parent calling `inbox` with `as_agent: ""` -> refused `denied`
    let parent_inbox = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": "",
        }))
        .await;
    assert_eq!(parent_inbox["status"], "error", "{parent_inbox}");
    assert_eq!(
        parent_inbox["error"], "denied",
        "O3: parent calling inbox must be refused 'denied': {parent_inbox}"
    );
}

// =============================================================================
// O4: Child in a turn: `send` to `<P>/<name>` returns `queued`; child's `inbox`
// returns the message and its `<P>/<name>@<node>` address; outcome becomes `delivered`.
// =============================================================================
#[tokio::test]
async fn test_ha9_o4_child_in_turn_inbox_delivery() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    let child_id = "0123456789abcdef0";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child_id,
        "name": "worker",
    }))
    .await;

    // Send to `<P>/worker` while child is in a turn -> HTTP 202 `queued`, canonical `<P>/<id>@<node>`
    let (status, sent) = h
        .http_send(&format!("{p_id}/worker"), "task-for-worker")
        .await;
    assert_eq!(status, 202, "{sent}");
    assert_eq!(
        sent["outcome"], "queued",
        "O4: send to in-turn child must queue: {sent}"
    );
    assert_eq!(
        sent["address"],
        format!("{p_id}/{child_id}@{}", h.node_name),
        "O4: send response address must be canonical <P>/<id>@<node>: {sent}"
    );
    let msg_id = sent["message_id"].as_str().unwrap().to_string();

    // Parent socket must NOT have received it while child is in turn
    assert!(p_sock.received_lines.lock().await.is_empty());

    // Child calls `inbox` with `as_agent = child_id`
    let inbox_resp = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": child_id,
        }))
        .await;
    assert_eq!(inbox_resp["status"], "ok", "{inbox_resp}");
    assert_eq!(
        inbox_resp["address"],
        format!("{p_id}/worker@{}", h.node_name),
        "O4: inbox must report child's named address <P>/<name>@<node>: {inbox_resp}"
    );
    let msgs = inbox_resp["messages"].as_array().unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "O4: inbox must return 1 queued message: {inbox_resp}"
    );
    assert_eq!(msgs[0]["id"], msg_id);
    assert!(
        msgs[0]["body"]
            .as_str()
            .unwrap_or("")
            .contains("task-for-worker"),
        "O4: inbox body must contain 'task-for-worker': {}",
        msgs[0]
    );

    // Verify message outcome in `messages` table is now `"delivered"`
    let db_outcome: String = {
        let db = h.state.db.lock().unwrap();
        db.query_row(
            "SELECT outcome FROM messages WHERE id = ?1",
            rusqlite::params![msg_id],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(
        db_outcome, "delivered",
        "O4: inbox must mark taken messages as 'delivered' in messages table"
    );

    // Second `inbox` call must be empty
    let inbox_again = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": child_id,
        }))
        .await;
    assert_eq!(inbox_again["messages"].as_array().unwrap().len(), 0);
}

// =============================================================================
// O5: Fallback to parent on `SubagentStop`, new send while idle, stranded turn
// (`turn_pid` dead) on next claim scan, and fallback push socket-refusal retry.
// =============================================================================
#[tokio::test]
async fn test_ha9_o5_fallback_on_stop_dead_pid_and_socket_retry() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    let child_id = "0123456789abcdef0";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child_id,
        "name": "worker",
    }))
    .await;

    // 1. Queue a message while in a turn, then send `SubagentStop` -> falls back to P's socket
    let (status1, sent1) = h
        .http_send(&format!("{p_id}/worker"), "pending-at-stop")
        .await;
    assert_eq!(status1, 202);
    assert_eq!(sent1["outcome"], "queued");

    let stop_resp = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "stop",
            "agent_id": child_id,
        }))
        .await;
    assert_eq!(stop_resp["status"], "ok", "{stop_resp}");

    let expected_header = format!("to={p_id}/worker agent_id={child_id}");
    let lines1 = p_sock.wait_for_lines(1).await;
    assert_eq!(
        lines1.len(),
        1,
        "O5: pending message must reach P's socket after SubagentStop: {lines1:?}"
    );
    assert!(
        lines1[0].contains(&expected_header) && lines1[0].contains("pending-at-stop"),
        "O5: fallback line must carry '{expected_header}', got: {}",
        lines1[0]
    );
    p_sock.clear().await;

    // 2. New send to `<P>/worker` while child is idle -> reaches P's socket immediately
    let (status2, sent2) = h
        .http_send(&format!("{p_id}/worker"), "sent-while-idle")
        .await;
    assert_eq!(status2, 202, "{sent2}");
    assert_eq!(sent2["outcome"], "delivered", "{sent2}");
    let lines2 = p_sock.wait_for_lines(1).await;
    assert_eq!(lines2.len(), 1);
    assert!(
        lines2[0].contains(&expected_header) && lines2[0].contains("sent-while-idle"),
        "O5: idle send fallback must carry '{expected_header}', got: {}",
        lines2[0]
    );
    p_sock.clear().await;

    // 3. Stranded turn (`turn_pid` dead): falls back on the next claim scan
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child_id,
    }))
    .await;
    let (status3, sent3) = h
        .http_send(&format!("{p_id}/worker"), "stranded-in-dead-turn")
        .await;
    assert_eq!(status3, 202);
    assert_eq!(sent3["outcome"], "queued");

    // Simulate dead `turn_pid` (process 4500 existed at start, then exited)
    {
        let db = h.state.db.lock().unwrap();
        db.execute(
            "UPDATE subagents SET turn_pid = 4500, turn_start = '1500' WHERE parent = ?1 AND agent_id = ?2",
            rusqlite::params![p_id, child_id],
        )
        .unwrap();
    }
    remove_proc_stat(&h.proc_root, 4500);

    // Trigger claim scan via `list`
    let _ = h.http_list("").await;
    let lines3 = p_sock.wait_for_lines(1).await;
    assert_eq!(
        lines3.len(),
        1,
        "O5: stranded turn with dead turn_pid must fall back on next claim scan"
    );
    assert!(
        lines3[0].contains(&expected_header) && lines3[0].contains("stranded-in-dead-turn"),
        "O5: dead-turn fallback must carry '{expected_header}', got: {}",
        lines3[0]
    );
    p_sock.clear().await;

    // 4. Fallback push that P's socket refuses once is queued and delivered on the next claim scan
    let dead_sock_path = h._tmp.path().join("refused_once.sock");
    write_claude_session_file(
        &h.sessions_dir,
        4000,
        "claude-p",
        "parent-p",
        "1000",
        &dead_sock_path,
    );
    let (status4, sent4) = h
        .http_send(&format!("{p_id}/worker"), "retry-after-refusal")
        .await;
    assert_eq!(
        status4, 202,
        "O5: refused fallback socket push must queue for retry: {sent4}"
    );
    assert_eq!(sent4["outcome"], "queued", "{sent4}");

    // Restore P's working socket and run next claim scan
    write_claude_session_file(
        &h.sessions_dir,
        4000,
        "claude-p",
        "parent-p",
        "1000",
        &p_sock.sock_path,
    );
    let _ = h.http_list("").await;
    let lines4 = p_sock.wait_for_lines(1).await;
    assert_eq!(
        lines4.len(),
        1,
        "O5: queued fallback must deliver on next claim scan once P's socket accepts"
    );
    assert!(
        lines4[0].contains(&expected_header) && lines4[0].contains("retry-after-refusal"),
        "O5: retried fallback must carry '{expected_header}', got: {}",
        lines4[0]
    );
}

// =============================================================================
// O6: Restart persistence: kill and restart `xmsg serve` on the same `--db-path`;
// re-register P with the same session id; `<P>/<name>` and `<P>/<id>` both resolve.
// =============================================================================
struct ServeProcess {
    child: Child,
    http_sock: PathBuf,
    agent_sock: PathBuf,
}

impl ServeProcess {
    fn spawn(run_dir: &Path, db_path: &Path, sessions_dir: &Path) -> Self {
        let http_sock = run_dir.join("http.sock");
        let agent_sock = run_dir.join("agent.sock");
        let register_sock = run_dir.join("register.sock");
        let _ = fs::remove_file(&http_sock);
        let _ = fs::remove_file(&agent_sock);
        let _ = fs::remove_file(&register_sock);

        let mut child = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .scrub_agy_env()
            .env("XDG_RUNTIME_DIR", run_dir)
            .env("HOME", run_dir)
            .env_remove("XMSG_HOST_LABEL")
            .arg("serve")
            .arg("--db-path")
            .arg(db_path)
            .arg("--sessions-dir")
            .arg(sessions_dir)
            .arg("--http-sock")
            .arg(&http_sock)
            .arg("--agent-sock")
            .arg(&agent_sock)
            .arg("--register-sock")
            .arg(&register_sock)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn xmsg serve");

        for _ in 0..600 {
            if let Ok(Some(_)) = child.try_wait() {
                panic!("xmsg serve exited early");
            }
            if std::os::unix::net::UnixStream::connect(&http_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&register_sock).is_ok()
            {
                return Self {
                    child,
                    http_sock,
                    agent_sock,
                };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("xmsg serve did not bind sockets in time");
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ServeProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[tokio::test]
async fn test_ha9_o6_restart_persistence() {
    let tmp = tempdir().unwrap();
    let run_dir = tmp.path().join("xmsg");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&run_dir).unwrap();
    fs::create_dir_all(&sessions_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db_path = tmp.path().join("xmsg.db");
    let p_sock = SocketListener::start("p_restart").await;

    // Register the current test process as Claude session P in `/proc`
    let my_pid = std::process::id();
    let my_start = xmsg::process::starttime(Path::new("/proc"), my_pid).unwrap();
    write_claude_session_file(
        &sessions_dir,
        my_pid,
        "claude-persist-p",
        "persist-p",
        &my_start,
        &p_sock.sock_path,
    );

    let mut srv1 = ServeProcess::spawn(&run_dir, &db_path, &sessions_dir);

    // Sync claims via agent.sock `list` and bind subagent `(P, child_id)` with `name = "worker"`
    let mut stream = UnixStream::connect(&srv1.agent_sock).await.unwrap();
    stream
        .write_all(format!("{}\n", json!({ "action": "list" })).as_bytes())
        .await
        .unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let list_val: Value = serde_json::from_str(&line).unwrap();
    let p_addr = list_val["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "persist-p")
        .unwrap()["address"]
        .as_str()
        .unwrap()
        .to_string();
    let p_id = p_addr.split('@').next().unwrap().to_string();

    let child_id = "0123456789abcdef0";
    for frame in [
        json!({ "action": "subagent", "event": "start", "agent_id": child_id, "name": "worker" }),
        json!({ "action": "subagent", "event": "stop", "agent_id": child_id }),
    ] {
        w.write_all(format!("{frame}\n").as_bytes()).await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["status"], "ok", "{resp}");
    }
    drop(w);
    drop(reader);

    // Kill first server and spawn a fresh `xmsg serve` on the same `--db-path`
    srv1.stop();
    let srv2 = ServeProcess::spawn(&run_dir, &db_path, &sessions_dir);

    // Send to both `<P>/worker` and `<P>/<id>` against the restarted server
    for (target, body_text) in [
        (format!("{p_id}/worker"), "after-restart-by-name"),
        (format!("{p_id}/{child_id}"), "after-restart-by-id"),
    ] {
        let mut s = UnixStream::connect(&srv2.http_sock).await.unwrap();
        let payload = json!({ "to": target, "from": "ci", "text": body_text }).to_string();
        let req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).await.unwrap();
        assert!(
            raw.starts_with("HTTP/1.1 202"),
            "O6: {target} must resolve and deliver after restart: {raw}"
        );
    }

    let lines = p_sock.wait_for_lines(2).await;
    assert_eq!(
        lines.len(),
        2,
        "O6: both sends must reach P after restart: {lines:?}"
    );
    assert!(lines[0].contains("after-restart-by-name"));
    assert!(lines[1].contains("after-restart-by-id"));
}

// =============================================================================
// O7, E1 & E5: Name collision (`n` moves from `id1` to `id2`), `meta.json` at
// `SubagentStart` does not steal `n` back (E5), and replies to `id1`'s message
// route to `id1` while `id2`'s reply is refused `denied` (E1).
// =============================================================================
#[tokio::test]
async fn test_ha9_o7_collision_rebind_and_identity_isolation() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let r_sock = SocketListener::start("r_inbox").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let r_id = h
        .register_claude(5000, "claude-r", "recip-r", &r_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    let id1 = "11111111111111111";
    let id2 = "22222222222222222";

    // Bind `n` to `id1`
    h.agent_frame(json!({ "action": "subagent", "event": "start", "agent_id": id1 }))
        .await;
    h.agent_frame(json!({
        "action": "subagent",
        "event": "bind_spawn",
        "agent_id": id1,
        "name": "n"
    }))
    .await;

    // `id1` sends a message `m1` to `R` while holding name `"n"`
    let sent_m1 = h
        .agent_frame(json!({
            "action": "send",
            "to": r_id,
            "text": "from-id1",
            "as_agent": id1,
        }))
        .await;
    assert_eq!(sent_m1["status"], "ok", "{sent_m1}");
    let m1_id = sent_m1["message_id"].as_str().unwrap().to_string();

    // Now bind `n` to `id2` (spawn takeover per OQ1)
    h.agent_frame(json!({ "action": "subagent", "event": "start", "agent_id": id2 }))
        .await;
    h.agent_frame(json!({
        "action": "subagent",
        "event": "bind_spawn",
        "agent_id": id2,
        "name": "n"
    }))
    .await;

    // `<P>/n` must resolve to `id2`, and `<P>/<id1>` must still resolve to `id1`
    let (_, to_n) = h.http_send(&format!("{p_id}/n"), "for-current-n").await;
    assert_eq!(
        to_n["address"],
        format!("{p_id}/{id2}@{}", h.node_name),
        "O7: <P>/n must resolve to id2 after rebind: {to_n}"
    );
    let (_, to_id1) = h
        .http_send(&format!("{p_id}/{id1}"), "for-id1-direct")
        .await;
    assert_eq!(
        to_id1["address"],
        format!("{p_id}/{id1}@{}", h.node_name),
        "O7: <P>/<id1> must still resolve to id1: {to_id1}"
    );
    // Drain the two messages from `id2` and `id1` inboxes
    let _ = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": id2 }))
        .await;
    let _ = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": id1 }))
        .await;

    // E5: A `SubagentStart` for `id1` whose `meta.json` still says `"name": "n"` must NOT take `"n"` back from `id2`!
    let transcript_stem = h._tmp.path().join("sess-e5");
    let subagents_dir = transcript_stem.join("subagents");
    fs::create_dir_all(&subagents_dir).unwrap();
    fs::write(
        subagents_dir.join(format!("agent-{id1}.meta.json")),
        json!({ "name": "n", "agentType": "general-purpose" }).to_string(),
    )
    .unwrap();
    let transcript_path = format!("{}.jsonl", transcript_stem.display());
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": id1,
        "transcript_path": transcript_path,
    }))
    .await;

    let (_, to_n_after_meta) = h.http_send(&format!("{p_id}/n"), "check-n-holder").await;
    assert_eq!(
        to_n_after_meta["address"],
        format!("{p_id}/{id2}@{}", h.node_name),
        "E5/O7: meta.json at SubagentStart for id1 must NOT take 'n' back from id2: {to_n_after_meta}"
    );
    let _ = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": id2 }))
        .await;

    // E1/O7: After `"n"` moved to `id2`, R replies to `m1` (sent by `id1`).
    // The reply must route to `id1` (its inbox), NEVER to `id2`!
    h.set_caller_parent(5000); // caller = R
    let r_reply = h
        .agent_frame(json!({
            "action": "reply",
            "message_id": m1_id,
            "text": "reply-for-id1-only",
        }))
        .await;
    assert_eq!(r_reply["status"], "ok", "{r_reply}");
    let r_reply_pushed_id = r_reply["reply"]["pushedMessageId"]
        .as_str()
        .unwrap()
        .to_string();

    h.set_caller_parent(4000); // caller = P
    let inbox_id2 = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": id2 }))
        .await;
    assert_eq!(
        inbox_id2["messages"].as_array().unwrap().len(),
        0,
        "O7/E1: reply to id1's message must NEVER land in id2's inbox: {inbox_id2}"
    );

    let inbox_id1 = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": id1 }))
        .await;
    let id1_msgs = inbox_id1["messages"].as_array().unwrap();
    assert_eq!(
        id1_msgs.len(),
        1,
        "O7/E1: reply to id1's message must land in id1's inbox: {inbox_id1}"
    );
    assert!(
        id1_msgs[0]["body"]
            .as_str()
            .unwrap_or("")
            .contains("reply-for-id1-only"),
        "O7/E1: inbox body must contain 'reply-for-id1-only': {}",
        id1_msgs[0]
    );

    // E1/O7: `id2` attempting to `reply` to `m1` (or `r_reply_pushed_id`) is refused `denied` (`AppError::NotRecipient`),
    // while `id1` replying succeeds!
    for target_msg in [&m1_id, &r_reply_pushed_id] {
        let id2_attempt = h
            .agent_frame(json!({
                "action": "reply",
                "message_id": target_msg,
                "text": "hijack-by-id2",
                "as_agent": id2,
            }))
            .await;
        assert_eq!(id2_attempt["status"], "error", "{id2_attempt}");
        assert_eq!(
            id2_attempt["error"], "denied",
            "O7/E1: id2 must be refused 'denied' when replying to id1's thread: {id2_attempt}"
        );
    }

    let id1_followup = h
        .agent_frame(json!({
            "action": "reply",
            "message_id": m1_id,
            "text": "followup-from-id1",
            "as_agent": id1,
        }))
        .await;
    assert_eq!(
        id1_followup["status"], "ok",
        "O7/E1: id1 must be allowed to reply on its own thread: {id1_followup}"
    );
}

// =============================================================================
// O9 & E3: `list` with `as_agent: ""` returns `kind: "subagent"` entries with
// parent's status; a slash in a session file name cannot create a route;
// rejected names (`0123456789abcdef0`, `atm1-0123456789abcdef`, `x/y`) are not
// bound and the child stays reachable by its id.
// =============================================================================
#[tokio::test]
async fn test_ha9_o9_list_subagents_slash_label_and_rejected_names() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let slash_sock = SocketListener::start("slash_inbox").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let slash_id = "00000000-0000-4000-8000-000000001b58";
    write_proc_stat(&h.proc_root, 7000, 1, "1000");
    write_claude_session_file(
        &h.sessions_dir,
        7000,
        slash_id,
        "a/b",
        "1000",
        &slash_sock.sock_path,
    );
    h.set_caller_parent(4000);

    let (status, response) = h.http_send("a/b", "invalid-file-label").await;
    assert_eq!(status, 404, "{response}");
    let (status_slash, sent_slash) = h.http_send(slash_id, "hello-slash-label").await;
    assert_eq!(status_slash, 202, "{sent_slash}");
    assert_eq!(sent_slash["outcome"], "delivered");
    let slash_lines = slash_sock.wait_for_lines(1).await;
    assert_eq!(slash_lines.len(), 1);
    assert!(slash_lines[0].contains("hello-slash-label"));

    // 2. Rejected subagent names (`0123456789abcdef0`, `atm1-0123456789abcdef`, `x/y`) are not bound,
    // and that child stays reachable by `<P>/<id>`.
    let child_id = "33333333333333333";
    h.agent_frame(json!({ "action": "subagent", "event": "start", "agent_id": child_id }))
        .await;
    for bad_name in ["0123456789abcdef0", "atm1-0123456789abcdef", "x/y"] {
        h.agent_frame(json!({
            "action": "subagent",
            "event": "bind_spawn",
            "agent_id": child_id,
            "name": bad_name,
        }))
        .await;
        let (st, body) = h
            .http_send(&format!("{p_id}/{bad_name}"), "should-not-resolve")
            .await;
        assert_eq!(
            st, 404,
            "O9: rejected name '{bad_name}' must not be bound: {body}"
        );
    }
    let (st_by_id, body_by_id) = h
        .http_send(&format!("{p_id}/{child_id}"), "reachable-by-id")
        .await;
    assert_eq!(
        st_by_id, 202,
        "O9: child with rejected names must stay reachable by <P>/<id>: {body_by_id}"
    );
    let _ = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": child_id }))
        .await;

    // Bind a valid name on a second subagent and check `list` with `as_agent: ""`
    let child2_id = "44444444444444444";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child2_id,
        "name": "reviewer",
    }))
    .await;

    let list_resp = h
        .agent_frame(json!({ "action": "list", "as_agent": "" }))
        .await;
    assert_eq!(list_resp["status"], "ok", "{list_resp}");
    let recs = list_resp["recipients"].as_array().unwrap();
    let sub_entries: Vec<&Value> = recs.iter().filter(|r| r["kind"] == "subagent").collect();
    assert_eq!(
        sub_entries.len(),
        2,
        "O9: list must return one kind='subagent' entry per binding: {recs:?}"
    );
    let e1 = sub_entries
        .iter()
        .find(|r| r["address"] == format!("{p_id}/{child_id}@{}", h.node_name))
        .expect("child 1 in list");
    assert_eq!(e1["status"], "live");
    assert!(e1["label"].is_null());

    let e2 = sub_entries
        .iter()
        .find(|r| r["address"] == format!("{p_id}/reviewer@{}", h.node_name))
        .expect("child 2 in list");
    assert_eq!(e2["status"], "live");
    assert_eq!(e2["label"], "reviewer");
}

// =============================================================================
// O10: After P's `instance_seen` row is purged, `<P>/<name>` and `<P>/<id>` are
// `not_found`, and `as_agent = id` from a re-registered P is refused `denied`.
// =============================================================================
#[tokio::test]
async fn test_ha9_o10_purge_deletes_subagents() {
    let h = Ha9Harness::start(1).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    let child_id = "0123456789abcdef0";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child_id,
        "name": "worker",
    }))
    .await;

    // Remove P's session file and run one scan so `instance_claims` marks P released
    remove_claude_session_file(&h.sessions_dir, 4000, "claude-p");
    remove_proc_stat(&h.proc_root, 4000);
    let _ = h.http_list("").await;

    // Now backdate `last_live` past `reply_ttl` so the next `list` purges P from `instance_seen`
    {
        let db = h.state.db.lock().unwrap();
        let old = xmsg::storage::now_epoch_secs() - 7200;
        db.execute(
            "UPDATE instance_seen SET last_live = ?1 WHERE id = ?2",
            rusqlite::params![old, p_id],
        )
        .unwrap();
    }

    // Trigger `purge_instance_seen`
    let _ = h.http_list("").await;

    for target in [format!("{p_id}/worker"), format!("{p_id}/{child_id}")] {
        let (st, body) = h.http_send(&target, "after-purge").await;
        assert_eq!(
            st, 404,
            "O10: {target} must be not_found after purge: {body}"
        );
        assert_eq!(body["error"], "not_found", "{body}");
    }

    // Re-register P with the same session id and attempt `send` with `as_agent = child_id` -> refused `denied`
    write_proc_stat(&h.proc_root, 4000, 1, "1000");
    write_claude_session_file(
        &h.sessions_dir,
        4000,
        "claude-p",
        "parent-p",
        "1000",
        &p_sock.sock_path,
    );
    let _ = h.http_list("").await;
    h.set_caller_parent(4000);

    let forged = h
        .agent_frame(json!({
            "action": "send",
            "to": p_id,
            "text": "after-purge-as-agent",
            "as_agent": child_id,
        }))
        .await;
    assert_eq!(forged["status"], "error", "{forged}");
    assert_eq!(
        forged["error"], "denied",
        "O10: purged subagent id must be refused 'denied' after P re-registers: {forged}"
    );
}

// =============================================================================
// O11 & D1–D5: Recipient's `reply` to a child's message reaches the child's
// `inbox` while in a turn, and falls back to P with `to=<P>/<child> agent_id=<id>`
// after stop — for both a Claude parent (O11) and an `opencode` plugin parent (D1–D5).
// =============================================================================
#[tokio::test]
async fn test_ha9_o11_and_d4_reply_to_child_claude_and_plugin() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let r_sock = SocketListener::start("r_inbox").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let r_id = h
        .register_claude(5000, "claude-r", "recip-r", &r_sock.sock_path)
        .await;

    // --- Part A: Claude parent (O11) ---
    h.set_caller_parent(4000);
    let child_id = "0123456789abcdef0";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child_id,
        "name": "worker",
    }))
    .await;

    let sent_c = h
        .agent_frame(json!({
            "action": "send",
            "to": r_id,
            "text": "question-from-claude-child",
            "as_agent": child_id,
        }))
        .await;
    assert_eq!(sent_c["status"], "ok", "{sent_c}");
    let msg_c_id = sent_c["message_id"].as_str().unwrap().to_string();

    // R replies while Claude child is in a turn -> reaches child's `inbox`
    h.set_caller_parent(5000);
    let rep1 = h
        .agent_frame(json!({
            "action": "reply",
            "message_id": msg_c_id,
            "text": "answer-in-turn",
        }))
        .await;
    assert_eq!(rep1["status"], "ok", "{rep1}");
    assert_eq!(rep1["reply"]["pushOutcome"], "pushed");
    assert!(
        p_sock.received_lines.lock().await.is_empty(),
        "O11: reply while child is in turn must not hit parent socket"
    );

    h.set_caller_parent(4000);
    let inbox_c = h
        .agent_frame(json!({ "action": "inbox", "wait": 0, "as_agent": child_id }))
        .await;
    let msgs_c = inbox_c["messages"].as_array().unwrap();
    assert_eq!(
        msgs_c.len(),
        1,
        "O11: reply while child in turn must reach child's inbox: {inbox_c}"
    );
    assert!(
        msgs_c[0]["body"]
            .as_str()
            .unwrap_or("")
            .contains("answer-in-turn"),
        "O11: child inbox body must contain 'answer-in-turn': {}",
        msgs_c[0]
    );

    // Stop Claude child's turn; R replies again -> reaches P's socket with `to=<P>/worker agent_id=<id>`
    h.agent_frame(json!({
        "action": "subagent",
        "event": "stop",
        "agent_id": child_id,
    }))
    .await;
    p_sock.clear().await;

    h.set_caller_parent(5000);
    let rep2 = h
        .agent_frame(json!({
            "action": "reply",
            "message_id": msg_c_id,
            "text": "answer-after-stop",
        }))
        .await;
    assert_eq!(rep2["status"], "ok", "{rep2}");
    assert_eq!(rep2["reply"]["pushOutcome"], "pushed");

    let expected_claude_hdr = format!("to={p_id}/worker agent_id={child_id}");
    let lines_p = p_sock.wait_for_lines(1).await;
    assert_eq!(lines_p.len(), 1);
    assert!(
        lines_p[0].contains(&expected_claude_hdr) && lines_p[0].contains("answer-after-stop"),
        "O11: reply after SubagentStop must reach P's socket with '{expected_claude_hdr}', got: {}",
        lines_p[0]
    );

    // --- Part B: Plugin (`opencode`) parent (D1, D2, D3, D4, D5) ---
    let my_pid = std::process::id();
    write_proc_stat(&h.proc_root, my_pid, 1, "2000");
    let mut oc = PluginConn::open(&h.register_sock, "opencode").await;
    let reg_oc = oc
        .call(json!({
            "action": "register",
            "session": "ses_parent_root",
        }))
        .await;
    assert_eq!(reg_oc["status"], "ok", "{reg_oc}");
    let oc_addr = reg_oc["address"].as_str().unwrap().to_string();
    let oc_id = oc_addr.split('@').next().unwrap().to_string();

    // Bind subagent `(oc_id, "ses_child_1")` with `agent_type = "general"` (D5) in an active turn
    let oc_child_id = "ses_child_1";
    {
        let db = h.state.db.lock().unwrap();
        xmsg::storage::subagent_start_turn(
            &db,
            &oc_id,
            oc_child_id,
            my_pid,
            "2000",
            None,
            Some("general"),
            None,
            xmsg::storage::now_epoch_secs(),
        )
        .unwrap();
    }

    // D1 & D5: `list` shows `<oc_id>/ses_child_1@<node>` with `harness: "opencode"` and `name: "general"`
    let recs = h.http_list("").await;
    let oc_sub_entry = recs
        .iter()
        .find(|e| e["address"] == format!("{oc_id}/{oc_child_id}@{}", h.node_name))
        .unwrap_or_else(|| panic!("D1: expected opencode subagent in list: {recs:?}"));
    assert_eq!(oc_sub_entry["kind"], "subagent");
    assert_eq!(
        oc_sub_entry["harness"], "opencode",
        "D1: child must inherit parent harness"
    );
    assert_eq!(
        oc_sub_entry["label"], "general",
        "D5: display label must fall back to agent_type"
    );

    // Send a message from the opencode child (`<oc_id>/ses_child_1`) to R
    let oc_child_session = Session {
        session_id: format!("{oc_id}/{oc_child_id}"),
        name: Some("general".to_string()),
        pid: my_pid,
        cwd: "/".to_string(),
        status: "idle".to_string(),
        kind: "subagent".to_string(),
        entrypoint: None,
        version: None,
        started_at: 1000,
        updated_at: 1000,
        harness: "opencode".to_string(),
        registered: Some(true),
    };
    let sent_oc = xmsg::surface::send(
        &h.state,
        &xmsg::surface::Sender::Session(oc_child_session.clone()),
        &r_id,
        "question-from-oc-child",
        None,
    )
    .await
    .expect("send from opencode child");

    // D4: While `ses_child_1` is in a turn, R's `reply` to `sent_oc.message_id` queues for child's `inbox`
    // (NOT pushed to parent's plugin poll channel!)
    let r_session = Session {
        session_id: r_id.clone(),
        name: Some("recip-r".to_string()),
        pid: 5000,
        cwd: "/".to_string(),
        status: "idle".to_string(),
        kind: "interactive".to_string(),
        entrypoint: None,
        version: None,
        started_at: 1000,
        updated_at: 1000,
        harness: "claude".to_string(),
        registered: Some(true),
    };
    let rep_oc_1 = xmsg::surface::reply(
        &h.state,
        &r_session,
        &sent_oc.message_id,
        "reply-to-oc-child-in-turn",
        None,
    )
    .await
    .expect("reply to in-turn opencode child");
    assert_eq!(
        rep_oc_1.push_outcome.as_deref(),
        Some("pushed"),
        "D4: reply to in-turn opencode child must push into child's queue: {rep_oc_1:?}"
    );

    let oc_inbox = xmsg::surface::inbox(&h.state, &oc_child_session, 0)
        .await
        .expect("inbox for opencode child");
    assert_eq!(
        oc_inbox.address,
        format!("{oc_id}/{oc_child_id}@{}", h.node_name)
    );
    assert_eq!(oc_inbox.messages.len(), 1);
    assert!(
        oc_inbox.messages[0]
            .body
            .contains("reply-to-oc-child-in-turn"),
        "D4: opencode child inbox must contain 'reply-to-oc-child-in-turn': {:?}",
        oc_inbox.messages[0]
    );

    // Stop `ses_child_1`'s turn; R sends a second reply -> falls back to `oc` parent via `register.sock` `poll`
    // carrying `to=<oc_id>/ses_child_1 agent_id=ses_child_1` in both `envelope` and `text` (D2 + D4)!
    {
        let db = h.state.db.lock().unwrap();
        xmsg::storage::subagent_stop_turn(&db, &oc_id, oc_child_id).unwrap();
    }
    let rep_oc_2 = xmsg::surface::reply(
        &h.state,
        &r_session,
        &sent_oc.message_id,
        "reply-to-oc-child-after-stop",
        None,
    )
    .await
    .expect("reply to idle opencode child");
    assert_eq!(rep_oc_2.push_outcome.as_deref(), Some("pushed"));

    let deliv = oc.call(json!({ "action": "poll", "wait": 1 })).await;
    assert_eq!(deliv["action"], "deliver", "{deliv}");
    let expected_oc_hdr = format!("to={oc_id}/{oc_child_id} agent_id={oc_child_id}");
    assert!(
        deliv["envelope"]
            .as_str()
            .unwrap_or("")
            .contains(&expected_oc_hdr),
        "D2/D4: plugin fallback envelope must contain '{expected_oc_hdr}', got: {deliv}"
    );
    assert!(
        deliv["text"]
            .as_str()
            .unwrap_or("")
            .contains(&expected_oc_hdr)
            && deliv["text"]
                .as_str()
                .unwrap_or("")
                .contains("reply-to-oc-child-after-stop"),
        "D2/D4: plugin fallback text must contain '{expected_oc_hdr}', got: {deliv}"
    );
}

// =============================================================================
// O12: `SubagentStart` frame for an id with no row binds `"kid"` when `meta.json`
// beside `transcript_path` names `"kid"`. `PostToolUse(SendMessage)` (`reassert_resume`)
// whose `to` is id-shaped and whose `pin_name` equals the id binds no name.
// =============================================================================
#[tokio::test]
async fn test_ha9_o12_meta_json_bind_and_send_message_id_shaped_to() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    // 1. `SubagentStart` reads `<transcript_stem>/subagents/agent-<id>.meta.json` and binds `"kid"`
    let id_meta = "44444444444444444";
    let transcript_stem = h._tmp.path().join("sess-o12");
    let subagents_dir = transcript_stem.join("subagents");
    fs::create_dir_all(&subagents_dir).unwrap();
    fs::write(
        subagents_dir.join(format!("agent-{id_meta}.meta.json")),
        json!({ "agentType": "general-purpose", "name": "kid" }).to_string(),
    )
    .unwrap();
    let transcript_path = format!("{}.jsonl", transcript_stem.display());

    let start_resp = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": id_meta,
            "transcript_path": transcript_path,
        }))
        .await;
    assert_eq!(start_resp["status"], "ok", "{start_resp}");

    let (st_kid, body_kid) = h.http_send(&format!("{p_id}/kid"), "hello-kid").await;
    assert_eq!(
        st_kid, 202,
        "O12: SubagentStart must bind 'kid' from meta.json: {body_kid}"
    );
    assert_eq!(
        body_kid["address"],
        format!("{p_id}/{id_meta}@{}", h.node_name)
    );

    // 2. `PostToolUse(SendMessage)` (`reassert_resume`) whose `to` is id-shaped and whose
    // `pin_name` equals the id binds NO name (`name` stays `None`).
    let id_pin = "55555555555555555";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": id_pin,
    }))
    .await;
    let resume_resp = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "reassert_resume",
            "agent_id": id_pin,
            "to": id_pin,
            "pin_name": id_pin,
        }))
        .await;
    assert_eq!(resume_resp["status"], "ok", "{resume_resp}");

    let binding = {
        let db = h.state.db.lock().unwrap();
        xmsg::storage::get_subagent(&db, &p_id, id_pin)
            .unwrap()
            .expect("row for id_pin")
    };
    assert_eq!(
        binding.name, None,
        "O12: reassert_resume with id-shaped `to` and `pin_name == id` must bind no name: {binding:?}"
    );
}

// =============================================================================
// D6: A non-empty `as_agent` equal to the caller's own resolved `session_id`
// acts as the parent `P` (just like `""`) for `send` and `reply`, while `inbox`
// refuses it with `denied` (`AppError::NotRecipient`) because `inbox` is child-only.
// =============================================================================
#[tokio::test]
async fn test_ha9_d6_as_agent_equals_parent_session_id() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox").await;
    let r_sock = SocketListener::start("r_inbox").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let r_id = h
        .register_claude(5000, "claude-r", "recip-r", &r_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    // 1. `send` with `as_agent == p_id` (own resolved session_id) acts as parent `P`
    let sent = h
        .agent_frame(json!({
            "action": "send",
            "to": r_id,
            "text": "from-parent-via-own-id",
            "as_agent": p_id,
        }))
        .await;
    assert_eq!(
        sent["status"], "ok",
        "D6: send with as_agent == own session_id must act as parent: {sent}"
    );
    let lines = r_sock.wait_for_lines(1).await;
    assert_eq!(lines.len(), 1);
    let c0: Value = serde_json::from_str(&lines[0]).unwrap();
    let content0 = c0["message"]["content"].as_str().unwrap();
    let expected_parent_from = format!("from-name=\"parent-p · {p_id}@{}\"", h.node_name);
    assert!(
        content0.contains(&expected_parent_from),
        "D6: send with as_agent == own session_id must carry parent label '{expected_parent_from}', got: {content0}"
    );

    // 2. `inbox` with `as_agent == p_id` is refused `denied` just like `as_agent == ""`
    let inbox_resp = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": p_id,
        }))
        .await;
    assert_eq!(inbox_resp["status"], "error", "{inbox_resp}");
    assert_eq!(
        inbox_resp["error"], "denied",
        "D6: inbox with as_agent == own session_id must be refused 'denied': {inbox_resp}"
    );
}

// =============================================================================
// XH1 (D1 & D2):
// - D1: `xmsg::mcp::execute_tool` never forwards an empty/whitespace `as_agent`
//   onto `agent.sock` for `send`, `reply`, or `inbox`.
// - D2: `SubagentStart`, `PostToolUse`, and `SubagentStop` fail open (`exit 0`,
//   `"{}"`) when `agent.sock` is unreachable, and a child whose `SubagentStart`
//   never reached the daemon is stamped with `as_agent = <child_id>` by
//   `PreToolUse` and refused `denied` (`NotRecipient`) by `agent.sock` — never
//   resolving as the parent.
// =============================================================================
#[tokio::test]
async fn test_xh1_d1_d2_mcp_strips_empty_as_agent_and_unregistered_child_never_acts_as_parent() {
    // --- D1: `execute_tool` never forwards empty/whitespace `as_agent` on `agent.sock` ---
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let sock_path = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let server_task = tokio::spawn(async move {
        let mut received = Vec::new();
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let val: Value = serde_json::from_str(line.trim()).unwrap();
            let action = val["action"].as_str().unwrap_or("").to_string();
            received.push(val);
            let resp = if action == "reply" {
                json!({
                    "status": "ok",
                    "reply": {
                        "pushedMessageId": "01REP",
                        "pushOutcome": "pushed"
                    }
                })
            } else {
                json!({
                    "status": "ok",
                    "message_id": "01MSG",
                    "address": "recip@node",
                    "outcome": "delivered",
                    "messages": []
                })
            };
            w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
        }
        received
    });

    let sock_clone = sock_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut cfg = xmsg::mcp::McpConfig::new(Vec::new(), "http://127.0.0.1:1".to_string());
        cfg.http_sock = None;
        cfg.agent_sock = sock_clone;
        let client = reqwest::blocking::Client::new();
        let r1 = xmsg::mcp::execute_tool(
            &cfg,
            &client,
            "send",
            &json!({ "to": "recip", "text": "hi", "as_agent": "" }),
        );
        assert_ne!(r1["isError"], Value::Bool(true), "send failed: {r1}");
        let r2 = xmsg::mcp::execute_tool(
            &cfg,
            &client,
            "reply",
            &json!({ "message_id": "01M", "text": "yo", "as_agent": "   " }),
        );
        assert_ne!(r2["isError"], Value::Bool(true), "reply failed: {r2}");
        let r3 = xmsg::mcp::execute_tool(
            &cfg,
            &client,
            "inbox",
            &json!({ "wait": 0, "as_agent": "" }),
        );
        assert_ne!(r3["isError"], Value::Bool(true), "inbox failed: {r3}");
    })
    .await
    .unwrap();

    let frames = server_task.await.unwrap();
    assert_eq!(frames.len(), 3);
    for f in &frames {
        assert!(
            f.get("as_agent").is_none(),
            "XH1-D1: mcp.rs must not forward empty/whitespace as_agent onto agent.sock: {f}"
        );
    }

    // --- D2: Lifecycle hooks fail open when `agent.sock` is unreachable ---
    for lifecycle_payload in [
        json!({
            "hook_event_name": "SubagentStart",
            "agent_id": "unregistered_child_1",
            "agent_type": "Explore"
        }),
        json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Agent",
            "tool_input": { "name": "helper" },
            "tool_response": { "agentId": "unregistered_child_1" }
        }),
        json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "SendMessage",
            "tool_input": { "to": "helper" },
            "tool_response": { "resumedAgentId": "unregistered_child_1" }
        }),
        json!({
            "hook_event_name": "SubagentStop",
            "agent_id": "unregistered_child_1"
        }),
    ] {
        let (rc, out, _err) = run_hook_stdin(&lifecycle_payload.to_string());
        assert_eq!(
            rc, 0,
            "XH1-D2: lifecycle hook must fail-open (exit 0) when agent.sock is unreachable: {lifecycle_payload}"
        );
        assert_eq!(
            out.trim(),
            "{}",
            "XH1-D2: lifecycle hook stdout must be '{{}}'"
        );
    }

    // --- D2 Security Proof: When `SubagentStart` failed to reach the daemon, the
    // unregistered child's `PreToolUse` stamps `as_agent = <child_id>` and `agent.sock`
    // refuses `send`, `reply`, and `inbox` as `denied` (`NotRecipient`) — never acting as parent. ---
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox_d2").await;
    let r_sock = SocketListener::start("r_inbox_d2").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let r_id = h
        .register_claude(5000, "claude-r", "recip-r", &r_sock.sock_path)
        .await;

    // Seed a message to `p_id` so we have a valid `message_id` that `parent-p` is recipient of.
    h.set_caller_parent(5000);
    let seed = h
        .agent_frame(json!({
            "action": "send",
            "to": p_id,
            "text": "for parent only",
        }))
        .await;
    assert_eq!(seed["status"], "ok", "{seed}");
    let seed_msg_id = seed["message_id"].as_str().unwrap().to_string();
    let _ = p_sock.wait_for_lines(1).await;

    // Switch caller to parent 4000's process tree, and run `PreToolUse` for `unregistered_child_1`.
    h.set_caller_parent(4000);
    let (rc_pre, out_pre, err_pre) = run_hook_stdin(
        &json!({
            "hook_event_name": "PreToolUse",
            "agent_id": "unregistered_child_1",
            "tool_name": "mcp__plugin_hm_xmsg__send",
            "tool_input": {
                "to": r_id,
                "text": "attempt from unregistered child"
            }
        })
        .to_string(),
    );
    assert_eq!(rc_pre, 0, "stderr: {err_pre}");
    let pre_val: Value = serde_json::from_str(out_pre.trim()).unwrap();
    assert!(
        pre_val["hookSpecificOutput"].get("updatedInput").is_none(),
        "F8: PreToolUse must not stamp unverified agent_id: {pre_val}"
    );
    let stamped_as_agent = "unregistered_child_1";

    for frame in [
        json!({
            "action": "send",
            "to": r_id,
            "text": "attempt from unregistered child",
            "as_agent": stamped_as_agent,
        }),
        json!({
            "action": "reply",
            "message_id": seed_msg_id,
            "text": "reply from unregistered child",
            "as_agent": stamped_as_agent,
        }),
        json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": stamped_as_agent,
        }),
    ] {
        let resp = h.agent_frame(frame.clone()).await;
        assert_eq!(
            resp["status"], "error",
            "XH1-D2 security: unregistered child call must be refused, not act as parent: {resp}"
        );
        assert_eq!(
            resp["error"], "denied",
            "XH1-D2 security: unregistered child call must be refused 'denied': {resp}"
        );
        assert!(
            resp["detail"]
                .as_str()
                .unwrap_or("")
                .contains("subagent 'unregistered_child_1' is not bound under"),
            "XH1-D2 security: expected unbound subagent error detail, got: {resp}"
        );
    }
}

// =============================================================================
// xmsg-ng1.38: Subagent liveness follows SubagentStop, SUBAGENT_IDLE_TTL_SECS,
// and parent parking; list(status=live) omits finished/idle-expired subagents.
// =============================================================================
#[tokio::test]
async fn test_ng1_38_subagent_liveness_stop_idle_ttl_and_parent_park() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox_ng1_38").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    h.set_caller_parent(4000);

    let child_live = "11111111111111111";
    let child_stopped = "22222222222222222";
    let child_idle = "33333333333333333";

    // Start all three subagents.
    for (cid, name) in [
        (child_live, "runner"),
        (child_stopped, "finisher"),
        (child_idle, "stalled"),
    ] {
        let r = h
            .agent_frame(json!({
                "action": "subagent",
                "event": "start",
                "agent_id": cid,
                "name": name,
            }))
            .await;
        assert_eq!(r["status"], "ok", "{r}");
    }

    // While all three are active, `list(status=live)` includes all three with `status == "live"`.
    let live0 = h.http_list("status=live&kind=subagent").await;
    for name in ["runner", "finisher", "stalled"] {
        let addr = format!("{p_id}/{name}@{}", h.node_name);
        assert!(
            live0
                .iter()
                .any(|r| r["address"] == addr && r["status"] == "live"),
            "expected active subagent {addr} in live list: {live0:?}"
        );
    }

    // 1. Stop `child_stopped` (`SubagentStop`), followed by `PostToolUse(Agent)` (`bind_spawn`).
    let stop_r = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "stop",
            "agent_id": child_stopped,
        }))
        .await;
    assert_eq!(stop_r["status"], "ok", "{stop_r}");
    let bind_r = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "bind_spawn",
            "agent_id": child_stopped,
            "name": "finisher",
        }))
        .await;
    assert_eq!(bind_r["status"], "ok", "{bind_r}");

    // `finisher` leaves `list(status=live)` and appears in `list(status=inactive)` as `parked`,
    // while `runner` stays `live`.
    let live1 = h.http_list("status=live&kind=subagent").await;
    let finisher_addr = format!("{p_id}/finisher@{}", h.node_name);
    let runner_addr = format!("{p_id}/runner@{}", h.node_name);
    let stalled_addr = format!("{p_id}/stalled@{}", h.node_name);
    assert!(
        !live1.iter().any(|r| r["address"] == finisher_addr),
        "finished subagent must leave list(status=live): {live1:?}"
    );
    assert!(
        live1
            .iter()
            .any(|r| r["address"] == runner_addr && r["status"] == "live"),
        "running subagent must stay live: {live1:?}"
    );
    let inactive1 = h.http_list("status=inactive&kind=subagent").await;
    assert!(
        inactive1.iter().any(|r| r["address"] == finisher_addr
            && r["status"] == "parked"
            && r["last_seen"].is_i64()),
        "finished subagent must appear as parked in list(status=inactive): {inactive1:?}"
    );

    // Sending to the finished subagent falls back immediately to live parent P.
    let (st_fin, body_fin) = h
        .http_send(&format!("{p_id}/finisher"), "msg-for-finished-subagent")
        .await;
    assert_eq!(st_fin, 202, "{body_fin}");
    assert_eq!(body_fin["outcome"], "delivered", "{body_fin}");
    let p_lines = p_sock.wait_for_lines(1).await;
    assert!(
        p_lines[0].contains(&format!("to={p_id}/finisher agent_id={child_stopped}"))
            && p_lines[0].contains("msg-for-finished-subagent"),
        "expected fallback delivery to P for finished subagent, got: {:?}",
        p_lines[0]
    );

    // 2. Age `child_idle` past `SUBAGENT_IDLE_TTL_SECS` without sending `SubagentStop`
    // (simulating a subagent whose stop hook never fired while P's process stays alive).
    {
        let db = h.state.db.lock().unwrap();
        let expired_ts =
            xmsg::storage::now_epoch_secs() - xmsg::storage::SUBAGENT_IDLE_TTL_SECS - 10;
        db.execute(
            "UPDATE subagents SET last_active = ?1, bound_at = ?1 WHERE parent = ?2 AND agent_id = ?3",
            rusqlite::params![expired_ts, p_id, child_idle],
        )
        .unwrap();
    }

    let live2 = h.http_list("status=live&kind=subagent").await;
    assert!(
        !live2.iter().any(|r| r["address"] == stalled_addr),
        "idle-expired subagent must leave list(status=live): {live2:?}"
    );
    assert!(
        live2
            .iter()
            .any(|r| r["address"] == runner_addr && r["status"] == "live"),
        "running subagent within idle TTL must stay live: {live2:?}"
    );
    let inactive2 = h.http_list("status=inactive&kind=subagent").await;
    assert!(
        inactive2
            .iter()
            .any(|r| r["address"] == stalled_addr && r["status"] == "parked"),
        "idle-expired subagent must appear as parked in list(status=inactive): {inactive2:?}"
    );

    // Sending to the idle-expired subagent falls back to live parent P (not stranded in turn queue).
    let (st_idle, body_idle) = h
        .http_send(&format!("{p_id}/stalled"), "msg-for-idle-expired-subagent")
        .await;
    assert_eq!(st_idle, 202, "{body_idle}");
    assert_eq!(body_idle["outcome"], "delivered", "{body_idle}");
    let p_lines_idle = p_sock.wait_for_lines(2).await;
    assert!(
        p_lines_idle[1].contains(&format!("to={p_id}/stalled agent_id={child_idle}"))
            && p_lines_idle[1].contains("msg-for-idle-expired-subagent"),
        "expected fallback delivery to P for idle-expired subagent, got: {:?}",
        p_lines_idle[1]
    );

    // 3. Park parent P (its process 4000 exits): all its children must park too.
    fs::remove_dir_all(h.proc_root.join("4000")).unwrap();
    let live3 = h.http_list("status=live").await;
    assert!(
        !live3
            .iter()
            .any(|r| r["address"].as_str().unwrap_or("").starts_with(&p_id)),
        "parking parent P must remove P and all its subagents from list(status=live): {live3:?}"
    );
    let inactive3 = h.http_list("status=inactive").await;
    for expected in [
        format!("{p_id}@{}", h.node_name),
        runner_addr.clone(),
        finisher_addr.clone(),
        stalled_addr.clone(),
    ] {
        assert!(
            inactive3
                .iter()
                .any(|r| r["address"] == expected && r["status"] == "parked"),
            "expected {expected} to be parked in list(status=inactive): {inactive3:?}"
        );
    }
    {
        let db = h.state.db.lock().unwrap();
        let b = xmsg::storage::get_subagent(&db, &p_id, child_live)
            .unwrap()
            .unwrap();
        assert!(
            b.stopped_at.is_some() && b.turn_pid.is_none(),
            "parking parent P must park child_live in subagents table: {b:?}"
        );
    }

    // Sending to `<P>/runner` while P is parked queues (`outcome: "queued"`).
    let (st_parked, body_parked) = h
        .http_send(
            &format!("{p_id}/runner"),
            "msg-while-parent-and-child-parked",
        )
        .await;
    assert_eq!(st_parked, 202, "{body_parked}");
    assert_eq!(body_parked["outcome"], "queued", "{body_parked}");

    // 4. OpenCode plugin child session (`register.sock` `Frame::Subagent`):
    //    - `event: "stop"` clears the turn (`turn_pid = None`) so post-turn sends fall back to P,
    //      while keeping the child session `live` across turns within `SUBAGENT_IDLE_TTL_SECS`.
    //    - Detaching P parks the child (`status == "parked"`), and reclaiming P unparks it (`status == "live"`).
    //    - `event: "end"` deletes the child session row.
    let my_pid = std::process::id();
    write_proc_stat(&h.proc_root, my_pid, 1, "2000");
    let mut oc = PluginConn::open(&h.register_sock, "opencode").await;
    let reg_oc = oc
        .call(json!({ "action": "register", "session": "ses_parent_oc" }))
        .await;
    assert_eq!(reg_oc["status"], "ok", "{reg_oc}");
    let oc_addr = reg_oc["address"].as_str().unwrap().to_string();
    let oc_id = oc_addr.split('@').next().unwrap().to_string();
    let oc_secret = reg_oc["reclaim"].as_str().unwrap().to_string();
    let oc_child = "ses_child_oc";

    let start_oc = oc
        .call(json!({
            "action": "subagent",
            "event": "start",
            "session": "ses_parent_oc",
            "agent_id": oc_child,
            "agent_type": "coder",
        }))
        .await;
    assert_eq!(start_oc["status"], "ok", "{start_oc}");

    let stop_oc = oc
        .call(json!({
            "action": "subagent",
            "event": "stop",
            "session": "ses_parent_oc",
            "agent_id": oc_child,
        }))
        .await;
    assert_eq!(stop_oc["status"], "ok", "{stop_oc}");

    let oc_child_addr = format!("{oc_id}/{oc_child}@{}", h.node_name);
    let live_oc = h.http_list("status=live&kind=subagent").await;
    assert!(
        live_oc
            .iter()
            .any(|r| r["address"] == oc_child_addr && r["status"] == "live"),
        "OpenCode child session between prompt turns must stay live within SUBAGENT_IDLE_TTL_SECS: {live_oc:?}"
    );

    let detach_oc = oc
        .call(json!({ "action": "detach", "session": "ses_parent_oc" }))
        .await;
    assert_eq!(detach_oc["status"], "ok", "{detach_oc}");
    let live_oc_detached = h.http_list("status=live&kind=subagent").await;
    assert!(
        !live_oc_detached
            .iter()
            .any(|r| r["address"] == oc_child_addr),
        "detaching OpenCode parent must park its child session: {live_oc_detached:?}"
    );
    let inactive_oc_detached = h.http_list("status=inactive&kind=subagent").await;
    assert!(
        inactive_oc_detached
            .iter()
            .any(|r| r["address"] == oc_child_addr && r["status"] == "parked"),
        "detached OpenCode child session must appear as parked in list(status=inactive): {inactive_oc_detached:?}"
    );

    let reclaim_oc = oc
        .call(json!({
            "action": "register",
            "session": "ses_parent_oc",
            "reclaim": { "id": oc_id, "secret": oc_secret },
        }))
        .await;
    assert_eq!(reclaim_oc["status"], "ok", "{reclaim_oc}");
    let live_oc_reclaimed = h.http_list("status=live&kind=subagent").await;
    assert!(
        live_oc_reclaimed
            .iter()
            .any(|r| r["address"] == oc_child_addr && r["status"] == "live"),
        "reclaiming OpenCode parent must unpark its child session: {live_oc_reclaimed:?}"
    );

    let end_oc = oc
        .call(json!({
            "action": "subagent",
            "event": "end",
            "session": "ses_parent_oc",
            "agent_id": oc_child,
        }))
        .await;
    assert_eq!(end_oc["status"], "ok", "{end_oc}");
    let live_after_end = h.http_list("status=live&kind=subagent").await;
    let inactive_after_end = h.http_list("status=inactive&kind=subagent").await;
    assert!(
        !live_after_end.iter().any(|r| r["address"] == oc_child_addr)
            && !inactive_after_end
                .iter()
                .any(|r| r["address"] == oc_child_addr),
        "event=end must remove OpenCode child session from live and inactive recipient lists: live={live_after_end:?} inactive={inactive_after_end:?}"
    );
}

#[tokio::test]
async fn test_ha9_f8_parent_default_bound_child_and_unbound_refusal_parity() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_f8_parity").await;
    let r_sock = SocketListener::start("r_f8_parity").await;
    let p_id = h
        .register_claude(4000, "claude-p-f8", "P", &p_sock.sock_path)
        .await;
    let _r_id = h
        .register_claude(5000, "claude-r-f8", "R", &r_sock.sock_path)
        .await;

    let bound_c1 = "f8-bound-c1";
    let sibling_c2 = "f8-sibling-c2";
    let unbound_id = "f8-unbound-child";

    // Bind two Claude children via SubagentStart.
    h.set_caller_parent(4000);
    for child in [bound_c1, sibling_c2] {
        let start = h
            .agent_frame(json!({
                "action": "subagent",
                "event": "start",
                "agent_id": child,
            }))
            .await;
        assert_eq!(start["status"], "ok", "{child}: {start}");
    }

    // R sends one parent-targeted message (to P) and one child-targeted message (to P/f8-bound-c1),
    // each with an attachment.
    h.set_caller_parent(5000);
    let seed_attach = h
        .agent_frame(json!({
            "action": "attach",
            "name": "note.txt",
            "data": "aGVsbG8=",
            "media_type": "text/plain",
            "as_agent": ""
        }))
        .await;
    assert_eq!(seed_attach["status"], "ok", "{seed_attach}");

    let parent_send = h
        .agent_frame(json!({
            "action": "send",
            "to": "P",
            "text": "for-parent-only",
            "attachments": [seed_attach["attachment"].clone()],
            "as_agent": ""
        }))
        .await;
    assert_eq!(parent_send["status"], "ok", "{parent_send}");
    let parent_msg_id = parent_send["message_id"].as_str().unwrap().to_owned();

    let c1_send = h
        .agent_frame(json!({
            "action": "send",
            "to": format!("{p_id}/{bound_c1}"),
            "text": "for-bound-c1",
            "attachments": [seed_attach["attachment"].clone()],
            "as_agent": ""
        }))
        .await;
    assert_eq!(c1_send["status"], "ok", "{c1_send}");
    let c1_msg_id = c1_send["message_id"].as_str().unwrap().to_owned();

    // Parent delivery: P receives parent-targeted message on p_sock, and parent inbox is refused.
    let p_delivered = p_sock.wait_for_lines(1).await;
    assert!(
        p_delivered.iter().any(|m| m.contains("for-parent-only")),
        "parent must receive parent-targeted message: {p_delivered:?}"
    );
    assert!(
        !p_delivered.iter().any(|m| m.contains("for-bound-c1")),
        "parent must not receive in-turn child-targeted message: {p_delivered:?}"
    );

    h.set_caller_parent(4000);
    for parent_claim in ["", p_id.as_str()] {
        let p_inbox = h
            .agent_frame(json!({"action": "inbox", "wait": 0, "as_agent": parent_claim}))
            .await;
        assert_eq!(p_inbox["error"], "denied", "{parent_claim}: {p_inbox}");
    }
    let p_read = h
        .agent_frame(json!({
            "action": "read_attachment",
            "message_id": parent_msg_id,
            "index": 0,
            "as_agent": ""
        }))
        .await;
    assert_eq!(p_read["status"], "ok", "{p_read}");

    // No sibling/parent inbox leakage: sibling_c2 sees empty inbox.
    let c2_inbox = h
        .agent_frame(json!({"action": "inbox", "wait": 0, "as_agent": sibling_c2}))
        .await;
    assert_eq!(c2_inbox["status"], "ok", "{c2_inbox}");
    assert_eq!(
        c2_inbox["messages"].as_array().unwrap().len(),
        0,
        "sibling_c2 must not see c1 or parent messages: {c2_inbox}"
    );

    // Bound child parity across all 5 actions + child attribution.
    let c1_inbox = h
        .agent_frame(json!({"action": "inbox", "wait": 0, "as_agent": bound_c1}))
        .await;
    assert_eq!(c1_inbox["status"], "ok", "{c1_inbox}");
    let c1_msgs = c1_inbox["messages"].as_array().unwrap();
    assert_eq!(
        c1_msgs.len(),
        1,
        "c1 must see only its own message: {c1_inbox}"
    );
    assert!(
        c1_msgs[0]["body"]
            .as_str()
            .unwrap()
            .contains("for-bound-c1"),
        "{c1_inbox}"
    );

    let c1_attach = h
        .agent_frame(json!({
            "action": "attach",
            "name": "c1.txt",
            "data": "Yw==",
            "media_type": "text/plain",
            "as_agent": bound_c1
        }))
        .await;
    assert_eq!(c1_attach["status"], "ok", "{c1_attach}");

    let c1_send_out = h
        .agent_frame(json!({
            "action": "send",
            "to": "R",
            "text": "from-bound-c1",
            "as_agent": bound_c1
        }))
        .await;
    assert_eq!(c1_send_out["status"], "ok", "{c1_send_out}");
    let r_delivered = r_sock.wait_for_lines(1).await;
    let expected_from = format!("{p_id}/{bound_c1}@test-node");
    assert!(
        r_delivered
            .iter()
            .any(|m| m.contains("from-bound-c1") && m.contains(&expected_from)),
        "bound child send must carry child attribution ({expected_from}): {r_delivered:?}"
    );

    let c1_reply = h
        .agent_frame(json!({
            "action": "reply",
            "message_id": c1_msg_id,
            "text": "reply-from-c1",
            "as_agent": bound_c1
        }))
        .await;
    assert_eq!(c1_reply["status"], "ok", "{c1_reply}");

    let c1_read = h
        .agent_frame(json!({
            "action": "read_attachment",
            "message_id": c1_msg_id,
            "index": 0,
            "as_agent": bound_c1
        }))
        .await;
    assert_eq!(c1_read["status"], "ok", "{c1_read}");

    // Unbound child claim refused across all 5 actions (never turned into parent action).
    let unbound_frames = [
        (
            "inbox",
            json!({"action": "inbox", "wait": 0, "as_agent": unbound_id}),
        ),
        (
            "send",
            json!({"action": "send", "to": "R", "text": "x", "as_agent": unbound_id}),
        ),
        (
            "attach",
            json!({"action": "attach", "name": "a.txt", "data": "Yg==", "media_type": "text/plain", "as_agent": unbound_id}),
        ),
        (
            "reply",
            json!({"action": "reply", "message_id": parent_msg_id, "text": "r", "as_agent": unbound_id}),
        ),
        (
            "read_attachment",
            json!({"action": "read_attachment", "message_id": parent_msg_id, "index": 0, "as_agent": unbound_id}),
        ),
    ];
    for (name, frame) in unbound_frames {
        let r = h.agent_frame(frame).await;
        assert_eq!(r["status"], "error", "{name}: {r}");
        assert_eq!(r["error"], "denied", "{name}: {r}");
        assert!(
            r["detail"].as_str().unwrap_or("").contains("not bound"),
            "{name}: expected not bound detail, got {r}"
        );
    }
}

// =============================================================================
// xmsg-64fi: Negative contract test — an unbound caller presenting only an
// existing child's `agent_id` is refused across send/reply/inbox/list/replies,
// never treated as the parent, and never shown the parent's or a sibling's inbox.
// =============================================================================
#[tokio::test]
async fn test_64fi_unbound_caller_child_id_refused_all_actions() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox_64fi").await;
    let r_sock = SocketListener::start("r_inbox_64fi").await;

    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    let r_id = h
        .register_claude(5000, "claude-r", "peer-r", &r_sock.sock_path)
        .await;

    // Bind two children under parent P (PID 4000): C1 and sibling C2.
    h.set_caller_parent(4000);
    let c1_id = "11111111111111111";
    let c2_id = "22222222222222222";
    for (cid, name) in [(c1_id, "child-one"), (c2_id, "child-two")] {
        let start_resp = h
            .agent_frame(json!({
                "action": "subagent",
                "event": "start",
                "agent_id": cid,
                "name": name,
            }))
            .await;
        assert_eq!(start_resp["status"], "ok", "{start_resp}");
    }

    // Seed messages from peer R (PID 5000) to parent P, child C1, and sibling C2.
    h.set_caller_parent(5000);
    let seed_parent = h
        .agent_frame(json!({
            "action": "send",
            "to": &p_id,
            "text": "seed-for-parent",
        }))
        .await;
    assert_eq!(seed_parent["status"], "ok", "{seed_parent}");
    let seed_msg_id = seed_parent["message_id"].as_str().unwrap().to_string();

    let seed_c1 = h
        .agent_frame(json!({
            "action": "send",
            "to": format!("{p_id}/{c1_id}"),
            "text": "seed-for-c1-secret",
        }))
        .await;
    assert_eq!(seed_c1["status"], "ok", "{seed_c1}");

    let seed_c2 = h
        .agent_frame(json!({
            "action": "send",
            "to": format!("{p_id}/{c2_id}"),
            "text": "seed-for-c2-secret",
        }))
        .await;
    assert_eq!(seed_c2["status"], "ok", "{seed_c2}");

    // Switch to an unbound caller (PID 9999, not descending from any registered session)
    // presenting ONLY existing child C1's `agent_id`.
    h.set_caller_parent(9999);
    for (action, frame) in [
        (
            "send",
            json!({
                "action": "send",
                "to": &r_id,
                "text": "spoofed-send-as-c1",
                "as_agent": c1_id,
            }),
        ),
        (
            "reply",
            json!({
                "action": "reply",
                "message_id": &seed_msg_id,
                "text": "spoofed-reply-as-c1",
                "as_agent": c1_id,
            }),
        ),
        (
            "inbox",
            json!({
                "action": "inbox",
                "wait": 0,
                "as_agent": c1_id,
            }),
        ),
        (
            "list",
            json!({
                "action": "list",
                "as_agent": c1_id,
            }),
        ),
        (
            "replies",
            json!({
                "action": "replies",
                "message_id": &seed_msg_id,
                "wait": 0,
                "as_agent": c1_id,
            }),
        ),
    ] {
        let resp = h.agent_frame(frame).await;
        assert_eq!(
            resp["status"], "error",
            "64fi: unbound caller presenting only child agent_id must be refused for '{action}': {resp}"
        );
        assert_eq!(
            resp["error"], "denied",
            "64fi: unbound caller presenting only child agent_id must return 'denied' for '{action}': {resp}"
        );
        assert!(
            resp.get("messages").is_none()
                && resp.get("recipients").is_none()
                && resp.get("replies").is_none(),
            "64fi: refused '{action}' must not leak messages/recipients/replies: {resp}"
        );
    }

    // Peer R must not have received anything from the unbound caller (neither as P nor as P/C1),
    // and seed_msg_id must have zero replies.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        r_sock.received_lines.lock().await.is_empty(),
        "64fi: unbound caller send must not deliver to peer R: {:?}",
        r_sock.received_lines.lock().await
    );
    h.set_caller_parent(5000);
    let replies_check = h
        .agent_frame(json!({
            "action": "replies",
            "message_id": &seed_msg_id,
            "wait": 0,
        }))
        .await;
    assert_eq!(replies_check["status"], "ok", "{replies_check}");
    assert!(
        replies_check["replies"].as_array().unwrap().is_empty(),
        "64fi: unbound caller reply must not be recorded: {replies_check}"
    );

    // Switch back to bound parent P (PID 4000): C1 and C2's inboxes must still hold their
    // untouched seeded messages (not drained or leaked to the unbound caller).
    h.set_caller_parent(4000);
    let c1_inbox = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": c1_id,
        }))
        .await;
    assert_eq!(c1_inbox["status"], "ok", "{c1_inbox}");
    let c1_msgs = c1_inbox["messages"].as_array().unwrap();
    assert_eq!(c1_msgs.len(), 1, "C1 inbox must remain intact: {c1_inbox}");
    assert!(
        c1_msgs[0]["body"]
            .as_str()
            .unwrap_or("")
            .contains("seed-for-c1-secret"),
        "C1 inbox content mismatch: {c1_inbox}"
    );

    let c2_inbox = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": c2_id,
        }))
        .await;
    assert_eq!(c2_inbox["status"], "ok", "{c2_inbox}");
    let c2_msgs = c2_inbox["messages"].as_array().unwrap();
    assert_eq!(
        c2_msgs.len(),
        1,
        "C2 sibling inbox must remain intact: {c2_inbox}"
    );
    assert!(
        c2_msgs[0]["body"]
            .as_str()
            .unwrap_or("")
            .contains("seed-for-c2-secret"),
        "C2 sibling inbox content mismatch: {c2_inbox}"
    );
}

#[tokio::test]
async fn claude_subagent_tool_hook_keeps_child_live_and_throttles_writes() {
    let h = Ha9Harness::start(3600).await;
    let p_sock = SocketListener::start("p_inbox_tia3").await;
    let p_id = h
        .register_claude(4000, "claude-p", "parent-p", &p_sock.sock_path)
        .await;
    h.set_caller_parent(4000);
    let child_running = "11111111111111112";
    let child_stopped = "22222222222222223";

    for (cid, name) in [(child_running, "worker"), (child_stopped, "done")] {
        let start_r = h
            .agent_frame(json!({
                "action": "subagent",
                "event": "start",
                "agent_id": cid,
                "name": name,
            }))
            .await;
        assert_eq!(start_r["status"], "ok", "{start_r}");
    }
    let stop_r = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "stop",
            "agent_id": child_stopped,
        }))
        .await;
    assert_eq!(stop_r["status"], "ok", "{stop_r}");

    // Simulate child_running working for >900s (bound_at aged >900s, last_active aged 120s so
    // tool hook refreshes it before TTL expires), and age child_stopped's last_active by 120s
    // so a late tool hook would update it if `stopped_at IS NULL` were missing.
    let stopped_before_ts = {
        let db = h.state.db.lock().unwrap();
        let now = xmsg::storage::now_epoch_secs();
        db.execute(
            "UPDATE subagents SET bound_at = ?1, last_active = ?2 WHERE parent = ?3 AND agent_id = ?4",
            rusqlite::params![now - 1000, now - 120, p_id, child_running],
        )
        .unwrap();
        db.execute(
            "UPDATE subagents SET last_active = ?1 WHERE parent = ?2 AND agent_id = ?3",
            rusqlite::params![now - 120, p_id, child_stopped],
        )
        .unwrap();
        now - 120
    };

    // Touch via agent_frame (PreToolUse subagent touch): refreshes last_active and keeps live.
    let touch_1 = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "touch",
            "agent_id": child_running,
        }))
        .await;
    assert_eq!(touch_1["status"], "ok", "{touch_1}");

    // Repeated touches within 60s must not write to SQLite.
    let changes_before = {
        let db = h.state.db.lock().unwrap();
        db.total_changes()
    };
    for _ in 0..5 {
        let touch_dup = h
            .agent_frame(json!({
                "action": "subagent",
                "event": "touch",
                "agent_id": child_running,
            }))
            .await;
        assert_eq!(touch_dup["status"], "ok", "{touch_dup}");
    }
    let changes_after = {
        let db = h.state.db.lock().unwrap();
        db.total_changes()
    };
    assert_eq!(
        changes_before, changes_after,
        "repeated tool hooks within 60s must not write to SQLite"
    );

    // Late tool hook for stopped child must NOT revive or update last_active.
    let touch_stopped = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "touch",
            "agent_id": child_stopped,
        }))
        .await;
    assert_eq!(touch_stopped["status"], "ok", "{touch_stopped}");
    {
        let db = h.state.db.lock().unwrap();
        let stopped_row = xmsg::storage::get_subagent(&db, &p_id, child_stopped)
            .unwrap()
            .unwrap();
        assert_eq!(
            stopped_row.last_active, stopped_before_ts,
            "late tool hook must not update last_active on stopped child: {stopped_row:?}"
        );
    }

    let live = h.http_list("status=live&kind=subagent").await;
    assert!(
        live.iter()
            .any(|r| r["address"] == format!("{p_id}/worker@{}", h.node_name)),
        "active Claude child touched by tool hook must stay live past 900s from bound_at: {live:?}"
    );
    assert!(
        !live
            .iter()
            .any(|r| r["address"] == format!("{p_id}/done@{}", h.node_name)),
        "stopped Claude child must NOT be revived by late tool hook: {live:?}"
    );

    // Verify PreToolUse and PostToolUse CLI hook handlers emit touch when agent_id is present
    // and update last_active in the database.
    {
        let db = h.state.db.lock().unwrap();
        let now = xmsg::storage::now_epoch_secs();
        db.execute(
            "UPDATE subagents SET last_active = ?1 WHERE parent = ?2 AND agent_id = ?3",
            rusqlite::params![now - 120, p_id, child_running],
        )
        .unwrap();
    }
    let hook_in = json!({
        "hook_event_name": "PreToolUse",
        "session_id": p_id,
        "agent_id": child_running,
        "tool_name": "Read",
    })
    .to_string();
    let sock = h.agent_sock.clone();
    let out =
        tokio::task::spawn_blocking(move || xmsg::agent::run_claude_hook(&hook_in, Some(&sock)))
            .await
            .unwrap()
            .unwrap();
    assert!(out.contains("PreToolUse"), "{out}");
    {
        let db = h.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, &p_id, child_running)
            .unwrap()
            .unwrap();
        assert!(
            xmsg::storage::now_epoch_secs() - row.last_active < 10,
            "PreToolUse hook must refresh last_active in DB: {row:?}"
        );
    }

    // Long tool call (>900s idle inside one tool): listing drops it and drains queued mail to
    // parent once without setting stopped_at; PostToolUse makes it live and in-turn again.
    let (st_q, body_q) = h
        .http_send(&format!("{p_id}/worker"), "queued-during-long-tool")
        .await;
    assert_eq!(st_q, 202, "{body_q}");
    assert_eq!(body_q["outcome"], "queued", "{body_q}");
    {
        let db = h.state.db.lock().unwrap();
        let old = xmsg::storage::now_epoch_secs() - xmsg::storage::SUBAGENT_IDLE_TTL_SECS - 10;
        db.execute(
            "UPDATE subagents SET bound_at = ?1, last_active = ?1 WHERE parent = ?2 AND agent_id = ?3",
            rusqlite::params![old, p_id, child_running],
        )
        .unwrap();
    }
    let live_idle = h.http_list("status=live&kind=subagent").await;
    assert!(
        !live_idle
            .iter()
            .any(|r| r["address"] == format!("{p_id}/worker@{}", h.node_name)),
        "idle child (>900s) must leave live listing: {live_idle:?}"
    );
    let p_lines = p_sock.wait_for_lines(1).await;
    assert!(
        p_lines[0].contains("queued-during-long-tool"),
        "queued mail must drain to parent once after TTL: {:?}",
        p_lines
    );
    {
        let db = h.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, &p_id, child_running)
            .unwrap()
            .unwrap();
        assert!(
            row.stopped_at.is_none() && row.turn_pid.is_some(),
            "idle sweep must NOT set stopped_at when parent process is live: {row:?}"
        );
    }

    // PostToolUse returns from the long tool call -> refreshes last_active, makes child live
    // and in-turn again, and new mail goes to the child's own mailbox.
    let post_hook_in = json!({
        "hook_event_name": "PostToolUse",
        "session_id": p_id,
        "agent_id": child_running,
        "tool_name": "Bash",
        "tool_response": {},
    })
    .to_string();
    let sock = h.agent_sock.clone();
    let post_out = tokio::task::spawn_blocking(move || {
        xmsg::agent::run_claude_hook(&post_hook_in, Some(&sock))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(post_out, "{}");
    let live_resumed = h.http_list("status=live&kind=subagent").await;
    assert!(
        live_resumed
            .iter()
            .any(|r| r["address"] == format!("{p_id}/worker@{}", h.node_name)),
        "PostToolUse after >900s tool call must make child live again: {live_resumed:?}"
    );
    let (st_mb, body_mb) = h
        .http_send(&format!("{p_id}/worker"), "mail-to-resumed-mailbox")
        .await;
    assert_eq!(st_mb, 202, "{body_mb}");
    assert_eq!(body_mb["outcome"], "queued", "{body_mb}");
    let inbox_r = h
        .agent_frame(json!({
            "action": "inbox",
            "wait": 0,
            "as_agent": child_running,
        }))
        .await;
    let msgs = inbox_r["messages"].as_array().unwrap();
    assert!(
        msgs.iter().any(|m| m["body"]
            .as_str()
            .unwrap_or("")
            .contains("mail-to-resumed-mailbox")),
        "new mail after PostToolUse must go to child's own mailbox: {inbox_r}"
    );

    // A child whose process is gone is still stopped by the sweep.
    let child_gone = "33333333333333334";
    h.agent_frame(json!({
        "action": "subagent",
        "event": "start",
        "agent_id": child_gone,
        "name": "gone-worker",
    }))
    .await;
    {
        let db = h.state.db.lock().unwrap();
        db.execute(
            "UPDATE subagents SET turn_pid = 999999, turn_start = 'dead-start' WHERE parent = ?1 AND agent_id = ?2",
            rusqlite::params![p_id, child_gone],
        )
        .unwrap();
    }
    let _ = h.http_list("status=live&kind=subagent").await;
    {
        let db = h.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, &p_id, child_gone)
            .unwrap()
            .unwrap();
        assert!(
            row.stopped_at.is_some() && row.turn_pid.is_none(),
            "child with gone process must still be stopped by sweep: {row:?}"
        );
    }
}
