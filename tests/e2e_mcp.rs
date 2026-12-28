#[path = "support/spawn.rs"]
mod spawn;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use xmsg::http::{build_router, AppState};
use xmsg::inbox::InboxLine;
use xmsg::mcp::{run_mcp_loop, McpConfig};

fn write_proc_stat(proc_dir: &Path, pid: u32, ppid: u32, proc_start: &str) {
    let pid_dir = proc_dir.join(pid.to_string());
    fs::create_dir_all(&pid_dir).expect("create pid dir");
    let stat_content =
        format!("{pid} (proc_{pid}) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {proc_start} 0 0\n");
    fs::write(pid_dir.join("stat"), stat_content).expect("write stat file");
}

fn write_session_file(
    sessions_dir: &Path,
    pid: u32,
    session_id: &str,
    name: &str,
    proc_start: &str,
    sock_path: &Path,
) {
    let session_json = serde_json::json!({
        "pid": pid,
        "sessionId": session_id,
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
    .expect("write session file");
}

struct McpHarness {
    _sess_dir: TempDir,
    _proc_dir: TempDir,
    _sock_dir: TempDir,
    base_url: String,
    sessions_dir: PathBuf,
    proc_root: PathBuf,
    agent_sock: PathBuf,
    received_lines: Arc<Mutex<Vec<String>>>,
    stop_signal: Arc<AtomicBool>,
}

impl McpHarness {
    fn mcp_config(&self) -> McpConfig {
        McpConfig {
            sessions_dirs: vec![self.sessions_dir.clone()],
            xmsg_url: self.base_url.clone(),
            http_sock: Some(PathBuf::from("/tmp/nonexistent-http.sock")),
            agent_sock: self.agent_sock.clone(),
            proc_root: self.proc_root.clone(),
            presence_dir: PathBuf::from("/tmp/nonexistent-presence"),
            proc_locks_path: PathBuf::from("/tmp/nonexistent-proc-locks"),
            reply_only: false,
            executor_lifecycle_socket: None,
        }
    }
}

impl Drop for McpHarness {
    fn drop(&mut self) {
        self.stop_signal.store(true, Ordering::Relaxed);
    }
}

async fn start_mcp_harness() -> McpHarness {
    let sess_dir = tempdir().expect("tempdir for sessions");
    let proc_dir = tempdir().expect("tempdir for proc");
    let sock_dir = tempdir().expect("tempdir for sockets");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_path = sock_dir.path().join("target_inbox.sock");
    let agent_sock_path = sock_dir.path().join("agent.sock");
    let my_uid = xmsg::agent::current_uid();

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
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    });

    let target_pid = 5000;
    let target_proc_start = "100";
    write_proc_stat(proc_dir.path(), target_pid, 1, target_proc_start);
    write_session_file(
        sess_dir.path(),
        target_pid,
        "0199cecf-5000-7000-8000-000000005000",
        "target-agent",
        target_proc_start,
        &sock_path,
    );

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);

    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sess_dir.path().to_path_buf()],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: sess_dir.path().join("presence"),
            proc_locks_path: sess_dir.path().join("proc_locks"),
            proc_root: proc_dir.path().to_path_buf(),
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
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: Arc::new(std::sync::Mutex::new(conn)),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let app = build_router(app_state.clone());
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");

    tokio::spawn(async move {
        axum::serve(tcp_listener, app).await.unwrap();
    });

    let ag_sock = agent_sock_path.clone();
    let ag_state = app_state.clone();
    tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server(ag_sock, ag_state, my_uid).await;
    });

    for _ in 0..1500 {
        if std::os::unix::net::UnixStream::connect(&agent_sock_path).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        std::os::unix::net::UnixStream::connect(&agent_sock_path).is_ok(),
        "the in-process server never bound its socket in 30s"
    );

    McpHarness {
        sessions_dir: sess_dir.path().to_path_buf(),
        proc_root: proc_dir.path().to_path_buf(),
        agent_sock: agent_sock_path,
        _sess_dir: sess_dir,
        _proc_dir: proc_dir,
        _sock_dir: sock_dir,
        base_url,
        received_lines,
        stop_signal,
    }
}

async fn call_mcp_single(config: &McpConfig, req: serde_json::Value) -> Option<serde_json::Value> {
    let config = config.clone();
    tokio::task::spawn_blocking(move || {
        let mut req_bytes = serde_json::to_vec(&req).unwrap();
        req_bytes.push(b'\n');
        let reader = Cursor::new(req_bytes);
        let mut writer = Vec::new();
        run_mcp_loop(&config, reader, &mut writer).unwrap();
        let out_str = String::from_utf8(writer).unwrap();
        let trimmed = out_str.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(serde_json::from_str(trimmed).unwrap())
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn test_mcp_initialize_and_tools_list() {
    let harness = start_mcp_harness().await;
    let config = harness.mcp_config();

    // 1. initialize with default version negotiation
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    });
    let init_resp = call_mcp_single(&config, init_req)
        .await
        .expect("response to initialize");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "xmsg");

    // Negotiate 2024-11-05
    let init_req_2024 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    });
    let init_resp_2024 = call_mcp_single(&config, init_req_2024).await.unwrap();
    assert_eq!(init_resp_2024["result"]["protocolVersion"], "2024-11-05");

    // Negotiate 2025-06-18
    let init_req_2025 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "initialize",
        "params": { "protocolVersion": "2025-06-18" }
    });
    let init_resp_2025 = call_mcp_single(&config, init_req_2025).await.unwrap();
    assert_eq!(init_resp_2025["result"]["protocolVersion"], "2025-06-18");

    // Fallback for unknown version
    let init_req_unknown = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "initialize",
        "params": { "protocolVersion": "3000-01-01" }
    });
    let init_resp_unknown = call_mcp_single(&config, init_req_unknown).await.unwrap();
    assert_eq!(init_resp_unknown["result"]["protocolVersion"], "2025-06-18");

    // 2. notifications/initialized produces no response
    let notif_req = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let notif_resp = call_mcp_single(&config, notif_req).await;
    assert!(notif_resp.is_none(), "notifications produce no response");

    // 3. ping
    let ping_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    });
    let ping_resp = call_mcp_single(&config, ping_req)
        .await
        .expect("response to ping");
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], serde_json::json!({}));

    // 4. tools/list (§8.3a)
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list"
    });
    let list_resp = call_mcp_single(&config, list_req)
        .await
        .expect("response to tools/list");
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(
        tools.len(),
        8,
        "Exactly 8 tools listed, including release_awaited"
    );

    let list_tool = tools.iter().find(|tool| tool["name"] == "list").unwrap();
    let limit_schema = &list_tool["inputSchema"]["properties"]["limit"];
    assert_eq!(limit_schema["default"], 50);
    assert_eq!(limit_schema["minimum"], 1);
    assert_eq!(limit_schema["maximum"], 500);
    assert!(list_tool["description"]
        .as_str()
        .unwrap()
        .contains("truncated"));

    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        tool_names,
        vec![
            "read_attachment",
            "list",
            "tag",
            "send",
            "release_awaited",
            "reply",
            "replies",
            "inbox"
        ]
    );

    // Invariant: None of the tools may have requiresUserInteraction set
    for t in tools {
        assert!(
            t.get("requiresUserInteraction").is_none(),
            "Tool {} must not have requiresUserInteraction",
            t["name"]
        );
    }

    // Invariant: send tool schema must require to and text, and forbid from
    let send_tool = tools.iter().find(|t| t["name"] == "send").unwrap();
    let schema = &send_tool["inputSchema"];
    assert!(
        schema["properties"].get("from").is_none(),
        "send schema must not advertise 'from'"
    );
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(required, vec!["to", "text"]);
    assert_eq!(schema["properties"]["awaits_reply"]["type"], "boolean");
    let reply = tools.iter().find(|tool| tool["name"] == "reply").unwrap();
    assert_eq!(
        reply["inputSchema"]["properties"]["completes"]["type"],
        "boolean"
    );
}

#[tokio::test]
async fn test_mcp_send_awaits_reply_schema_description() {
    let harness = start_mcp_harness().await;
    let config = harness.mcp_config();
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/list",
        "params": {}
    });
    let list_resp = call_mcp_single(&config, list_req)
        .await
        .expect("response to tools/list");
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let send = tools.iter().find(|t| t["name"] == "send").unwrap();
    let awaits_desc = send["inputSchema"]["properties"]["awaits_reply"]["description"]
        .as_str()
        .expect("send.awaits_reply must have a description");
    assert!(
        awaits_desc.contains("idle")
            && awaits_desc.contains("without it")
            && awaits_desc.contains("direct")
            && awaits_desc.contains("hub"),
        "unexpected awaits_reply description: {awaits_desc}"
    );
    let release = tools
        .iter()
        .find(|t| t["name"] == "release_awaited")
        .unwrap();
    assert!(
        release["inputSchema"]["properties"]["message_id"]["description"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "release_awaited.message_id must have a description"
    );
    let reply = tools.iter().find(|t| t["name"] == "reply").unwrap();
    assert!(
        reply["inputSchema"]["properties"]["completes"]["description"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "reply.completes must have a description"
    );
}

#[tokio::test]
async fn test_mcp_send_rejects_from_argument() {
    let harness = start_mcp_harness().await;
    let config = harness.mcp_config();

    let call_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "send",
            "arguments": {
                "to": "target-agent",
                "text": "Hello with spoofed from",
                "from": "spoofed-identity"
            }
        }
    });

    let resp = call_mcp_single(&config, call_req)
        .await
        .expect("response to call");
    assert_eq!(resp["id"], 10);
    let result = &resp["result"];
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("'from' argument is forbidden"),
        "Error message must indicate 'from' is forbidden: {}",
        text
    );
}

#[tokio::test]
async fn test_mcp_send_and_reply_with_derived_caller() {
    let harness = start_mcp_harness().await;
    let my_pid = std::process::id();
    let caller_pid = 6000;
    let dummy_sock = harness.proc_root.join("caller.sock");
    let _caller_listener = tokio::net::UnixListener::bind(&dummy_sock).unwrap();

    // Configure ancestor hierarchy for current process:
    // PID my_pid -> PPID caller_pid (6000) -> PPID 1
    write_proc_stat(&harness.proc_root, my_pid, caller_pid, "200");
    write_proc_stat(&harness.proc_root, caller_pid, 1, "100");
    write_session_file(
        &harness.sessions_dir,
        caller_pid,
        "0199cecf-6000-7000-8000-000000006000",
        "calling-orchestrator",
        "100",
        &dummy_sock,
    );

    let config = harness.mcp_config();

    // 1. send message via MCP
    let send_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "send",
            "arguments": {
                "to": "target-agent",
                "text": "Please report status on milestone 2"
            }
        }
    });

    let send_resp = call_mcp_single(&config, send_req)
        .await
        .expect("response to send");
    assert_eq!(send_resp["id"], 20);
    let result = &send_resp["result"];
    assert_eq!(result["isError"], false);
    let resp_text = result["content"][0]["text"].as_str().unwrap();
    let delivery_json: serde_json::Value = serde_json::from_str(resp_text).unwrap();
    let message_id = delivery_json["message_id"].as_str().unwrap();
    assert_eq!(
        delivery_json["address"],
        "0199cecf-5000-7000-8000-000000005000@test-host"
    );
    assert_eq!(delivery_json["outcome"], "delivered");

    // Check socket delivery to target-agent
    for _ in 0..250 {
        if !harness.received_lines.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let lines = harness.received_lines.lock().await;
    assert_eq!(lines.len(), 1);
    let inbox_line: InboxLine = serde_json::from_str(lines[0].trim()).unwrap();
    assert!(inbox_line.message.content.contains(
        "from-name=\"calling-orchestrator · 0199cecf-6000-7000-8000-000000006000@test-host\""
    ));
    assert!(inbox_line
        .message
        .content
        .contains("Please report status on milestone 2"));
    let expected_footer = format!(
        "[xmsg] ref=0199cecf-6000-7000-8000-000000006000@test-host message_id={message_id} — reply with the xmsg reply tool (tools: send, reply, list, replies)"
    );
    assert!(inbox_line.message.content.contains(&expected_footer));
    drop(lines);

    // 2. reply to the message via MCP
    // Reconfigure ancestor for target-agent (session_id = 0199cecf-5000-7000-8000-000000005000, pid = 5000)
    write_proc_stat(&harness.proc_root, my_pid, 5000, "200");

    let reply_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "reply",
            "arguments": {
                "message_id": message_id,
                "text": "Milestone 2 status: green, all tests passing."
            }
        }
    });

    let reply_resp = call_mcp_single(&config, reply_req)
        .await
        .expect("response to reply");
    assert_eq!(reply_resp["id"], 21);
    let result = &reply_resp["result"];
    assert_eq!(result["isError"], false);
    let reply_text = result["content"][0]["text"].as_str().unwrap();
    let reply_json: serde_json::Value = serde_json::from_str(reply_text).unwrap();
    assert_eq!(reply_json["inReplyTo"], message_id);
    assert_ne!(reply_json["messageId"], message_id);
    assert_eq!(
        reply_json["bytes"],
        "Milestone 2 status: green, all tests passing.".len()
    );
    assert_eq!(reply_json["outcome"], "pushed");
    assert!(reply_json.get("text").is_none());
}

#[tokio::test]
async fn test_mcp_list_sessions() {
    let harness = start_mcp_harness().await;
    let config = harness.mcp_config();

    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "list",
            "arguments": {}
        }
    });

    let list_resp = call_mcp_single(&config, list_req)
        .await
        .expect("response to list");
    assert_eq!(list_resp["id"], 30);
    let result = &list_resp["result"];
    assert_eq!(result["isError"], false);
    let sessions_str = result["content"][0]["text"].as_str().unwrap();
    let sessions: Vec<serde_json::Value> = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(sessions_str).unwrap()["recipients"].take(),
    )
    .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0]["address"],
        "0199cecf-5000-7000-8000-000000005000@test-host"
    );
    assert_eq!(sessions[0]["label"], "target-agent");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_shipped_binary_mcp_initialize_and_tool_call() {
    use std::io::{BufRead, BufReader, Write};

    let harness = start_mcp_harness().await;

    let binary_path = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::command(binary_path)
        .arg("mcp")
        // Never the host's own http.sock: list goes to this harness's --xmsg-url.
        .env("XMSG_HTTP_SOCK", "/nonexistent/xmsg-test/http.sock")
        .arg("--sessions-dir")
        .arg(&harness.sessions_dir)
        .arg("--xmsg-url")
        .arg(&harness.base_url)
        .arg("--agent-sock")
        .arg(&harness.agent_sock)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn xmsg mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    // 1. Send initialize
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18"
        }
    });
    let mut init_bytes = serde_json::to_vec(&init_req).unwrap();
    init_bytes.push(b'\n');
    stdin.write_all(&init_bytes).unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let init_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");

    // 2. Send tools/call list
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "list",
            "arguments": {}
        }
    });
    let mut list_bytes = serde_json::to_vec(&list_req).unwrap();
    list_bytes.push(b'\n');
    stdin.write_all(&list_bytes).unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let list_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(list_resp["id"], 2);
    assert_eq!(list_resp["result"]["isError"], false);

    // Close stdin and assert process exits cleanly
    drop(stdin);
    let status = child.wait().expect("wait on child");
    assert!(
        status.success(),
        "xmsg mcp binary exited cleanly without panic: {:?}",
        status
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn executor_launch_lookup_is_private_and_incarnation_scoped() {
    use std::process::{Command, Stdio};
    use xmsg::client::{lookup_executor_launch, ClientOptions};

    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ROOT: &str = "0199cecf-5000-7000-8000-000000005000";
    let harness = start_mcp_harness().await;
    write_proc_stat(&harness.proc_root, std::process::id(), 1, "200");
    let mut options = ClientOptions {
        register_socket: harness.agent_sock.with_file_name("unused.sock"),
        agent_socket: harness.agent_sock.clone(),
        max_frame_bytes: 4096,
        operation_timeout: Duration::from_secs(3),
        service: String::new(),
        expected_node: Some("test-host".to_owned()),
        daemon_uid: xmsg::client::current_uid(),
    };

    assert_eq!(
        lookup_executor_launch(&options, NONCE, 5000).await.unwrap(),
        None
    );
    let socket = harness.agent_sock.clone();
    let unattested = tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &socket,
            &serde_json::json!({
                "action": "mcp_start",
                "executor_launch": NONCE
            }),
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(unattested.starts_with("unattested:"), "{unattested}");
    assert_eq!(
        lookup_executor_launch(&options, NONCE, 5000).await.unwrap(),
        None
    );

    let mut command = Command::new(env!("CARGO_BIN_EXE_xmsg"));
    spawn::scrub_xmsg_env(&mut command);
    let mut child = command
        .env("XMSG_EXECUTOR_LAUNCH", NONCE)
        .arg("mcp")
        .arg("--sessions-dir")
        .arg(&harness.sessions_dir)
        .arg("--agent-sock")
        .arg(&harness.agent_sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    write_proc_stat(&harness.proc_root, child.id(), 5000, "201");
    // The MCP worker retries initial connection errors while the fixture installs its proc entry.
    let address = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(found) = lookup_executor_launch(&options, NONCE, 5000).await.unwrap() {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(address.unwrap(), format!("{ROOT}@test-host"));
    assert_eq!(
        lookup_executor_launch(&options, OTHER, 5000).await.unwrap(),
        None
    );

    assert_eq!(
        lookup_executor_launch(&options, NONCE, 5001).await.unwrap(),
        None,
        "a matching tag on a different root must not make the pane ready"
    );

    let listing = reqwest::get(format!("{}/v1/recipients", harness.base_url))
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(listing.contains(ROOT), "{listing}");
    assert!(!listing.contains(NONCE), "{listing}");

    options.expected_node = Some("wrong-node".to_owned());
    assert!(matches!(
        lookup_executor_launch(&options, NONCE, 5000).await,
        Err(xmsg::client::ClientError::Protocol)
    ));
    options.expected_node = Some("test-host".to_owned());
    fs::remove_file(harness.sessions_dir.join("5000.json")).unwrap();
    assert_eq!(
        lookup_executor_launch(&options, NONCE, 5000).await.unwrap(),
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn teams_tools_are_discovered_only_with_the_executor_socket() {
    let f = start_mcp_harness().await;
    let tools = |configured| {
        use std::process::{Command, Stdio};
        let mut command = Command::new(env!("CARGO_BIN_EXE_xmsg"));
        spawn::scrub_xmsg_env(&mut command);
        command
            .arg("mcp")
            .arg("--agent-sock")
            .arg(&f.agent_sock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if configured {
            command
                .arg("--executor-lifecycle-socket")
                .arg(f.agent_sock.with_file_name("executor.sock"));
        }
        command
    };
    let mut unconfigured = tools(false);
    let mut configured = tools(true);
    let mut reply_only = tools(true);
    reply_only.arg("--reply-only");
    let names = |command: &mut std::process::Command| {
        let mut child = command.spawn().unwrap();
        use std::io::Write;
        writeln!(
            child.stdin.take().unwrap(),
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "MCP did not accept the executor configuration"
        );
        let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let tools = reply["result"]["tools"].as_array().unwrap();
        if let Some(spawn) = tools.iter().find(|tool| tool["name"] == "spawn") {
            assert!(spawn["description"]
                .as_str()
                .unwrap()
                .contains("verified caller"));
            let schema = &spawn["inputSchema"];
            assert_eq!(schema["properties"]["lead"]["default"], "self");
            assert!(schema["properties"]["lead"]["description"]
                .as_str()
                .unwrap()
                .contains("brief reply recipient"));
            assert!(!schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|argument| argument == "lead"));
        }
        tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let (off, on, replies) = tokio::task::spawn_blocking(move || {
        (
            names(&mut unconfigured),
            names(&mut configured),
            names(&mut reply_only),
        )
    })
    .await
    .unwrap();
    for name in ["spawn", "status", "stop", "result"] {
        assert!(!off.iter().any(|tool| tool == name));
        assert!(!replies.iter().any(|tool| tool == name));
        assert!(on.iter().any(|tool| tool == name), "missing {name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn teams_tools_bind_targets_and_namespace_replay_by_resolved_caller() {
    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let f = start_mcp_harness().await;
    use std::os::unix::fs::PermissionsExt;
    let socket = f
        .agent_sock
        .canonicalize()
        .unwrap()
        .with_file_name("executor.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let (seen_tx, mut seen) = tokio::sync::mpsc::channel(18);
    let proc_root = f.proc_root.clone();
    let caller_pid = std::process::id();
    let executor = tokio::spawn(async move {
        let mut admissions = std::collections::HashMap::<String, Value>::new();
        let mut stored = std::collections::HashMap::new();
        let mut capabilities = 0;
        let mut statuses = 0;
        for index in 0..18 {
            let (stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                stream.peer_cred().unwrap().uid(),
                xmsg::client::current_uid()
            );
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let frame: Value = serde_json::from_str(&line).unwrap();
            let request = &frame["request"];
            let reply = if frame["teams_capabilities"] == true {
                capabilities += 1;
                match capabilities {
                    2 => json!({"status":"error","code":"malformed_frame"}),
                    4 => json!({"status":"ok","result":{}}),
                    _ => json!({"status":"ok","result":{"brief_status_projection":true}}),
                }
            } else {
                let key = request["request_id"].as_str().unwrap();
                let verb = request["verb"].as_str().unwrap();
                if verb == "lookup" {
                    if request["args"]["spawn"]["team_id"] == "old-executor" {
                        json!({"status":"error","code":"malformed_frame"})
                    } else if request["args"]["spawn"]["team_id"] == "ambiguous-receipt" {
                        json!({})
                    } else if let Some(admitted) = admissions.get(key) {
                        if index == 3 {
                            write_proc_stat(&proc_root, caller_pid, 1, "200");
                        }
                        let mut replay = admitted.clone();
                        replay["result"]["replayed"] = json!(true);
                        replay["result"]["historical"] = json!(true);
                        replay
                    } else {
                        json!({"status":"error","code":"not_found"})
                    }
                } else {
                    if verb == "status" {
                        statuses += 1;
                    }
                    let mut dispatch = Value::Null;
                    if verb == "dispatch" {
                        assert_eq!(
                            request["args"]["requested"]["replyable_brief_required"],
                            true
                        );
                        let session_id = format!("session-{}", admissions.len() + 1);
                        stored.insert(
                            session_id.clone(),
                            (
                                frame["lead_address"].clone(),
                                request["args"]["requested"]["initial_message"].clone(),
                            ),
                        );
                        dispatch = json!({"session_id":session_id});
                    }
                    let session = if verb == "dispatch" {
                        &dispatch["session_id"]
                    } else {
                        &request["target"]["session_id"]
                    };
                    let initial_message_id = session
                        .as_str()
                        .and_then(|session| stored.get(session))
                        .filter(|(parent, _)| *parent == frame["lead_address"])
                        .map(|(_, message)| message.clone());
                    let reply = if verb == "status" && statuses == 3 {
                        json!({"status":"error","code":"malformed_frame","detail":"invalid generation"})
                    } else {
                        json!({"status":"ok","result":{
                            "request_id":key,"receipt":{"request_id":key,"target":request["target"],
                                "authorization":{"state":"allowed","policy_revision":"1"},
                                "admission":{"state":"durable","admission_id":"1","generation":1}},
                            "dispatch":dispatch,"initial_message_id":initial_message_id,
                            "replayed":false,"historical":false,"lead_address":frame["lead_address"],
                            "status":{"ready":false,"attention":{"stall":{"reason":"process_exit","last_activity":1}},
                                      "attach":{"socket":"/tmp/PRIVATE-CANARY"}},
                            "result":{"outcome":"completed","replacement":{
                                "from_generation":1,"to_generation":2,"reason":"context_exhausted",
                                "worktree":"/tmp/PRIVATE-CANARY","task":{"brief":"PREVIOUS-BRIEF-CANARY"},
                                "last_result":{"replacement":{"worktree":"/tmp/PRIVATE-CANARY"}}
                            }}
                        }})
                    };
                    if verb == "dispatch" {
                        admissions.insert(key.to_owned(), reply.clone());
                    }
                    reply
                }
            };
            seen_tx.send(frame).await.unwrap();
            stream
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let identify = |pid| write_proc_stat(&f.proc_root, std::process::id(), pid, "200");
    let mut config = f.mcp_config();
    config.agent_sock = config.agent_sock.canonicalize().unwrap();
    config.executor_lifecycle_socket = Some(socket);
    let call = |tool, arguments| {
        call_mcp_single(
            &config,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":arguments}}),
        )
    };
    identify(5000);
    let spawn =
        json!({"team_id":"team","brief":"fixture brief","request_id":"reuse","lead":"self"});
    let foreign = call(
        "spawn",
        json!({"team_id":"team","brief":"ok","request_id":"one","executor":"foreign"}),
    )
    .await
    .unwrap();
    assert_eq!(
        foreign["result"]["structuredContent"],
        json!({"status":"unavailable","code":"federation_not_configured"}),
        "{foreign}"
    );
    assert!(
        seen.try_recv().is_err(),
        "peer spawn reached local executor"
    );

    let mut asserted = spawn.clone();
    asserted["lead"] = json!("asserted@test-host");
    let rejected = call("spawn", asserted).await.unwrap();
    assert!(
        seen.try_recv().is_err(),
        "an asserted lead reached executor admission"
    );

    assert_eq!(
        rejected["result"]["structuredContent"]["code"],
        "invalid_lead"
    );

    let mut asserted = spawn.clone();
    asserted["lead_address"] = json!("asserted@test-host");
    let rejected = call("spawn", asserted).await.unwrap();
    assert_eq!(rejected["result"]["isError"], true);
    assert!(rejected
        .to_string()
        .contains("unknown argument 'lead_address'"));
    assert!(seen.try_recv().is_err());

    let mut implicit = spawn.clone();
    implicit.as_object_mut().unwrap().remove("lead");
    let first = call("spawn", implicit).await.unwrap();
    assert_eq!(
        first["result"]["structuredContent"]["execution"]["session_id"], "session-1",
        "{first}"
    );
    let mut retry = spawn.clone();
    retry["executor"] = json!("test-host");
    let replay = call("spawn", retry).await.unwrap();
    assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
    let stale = call("spawn", spawn.clone()).await.unwrap();
    assert_eq!(stale["result"]["structuredContent"]["replayed"], true);
    assert_eq!(
        stale["result"]["structuredContent"]["lead"]["state"],
        "stale"
    );
    let brief = first["result"]["structuredContent"]["initial_message_id"]
        .as_str()
        .unwrap();
    assert!(brief.starts_with("team-brief-"));
    assert_eq!(
        first["result"]["structuredContent"]["initial_brief_state"],
        "recorded"
    );
    assert_eq!(
        replay["result"]["structuredContent"]["initial_message_id"],
        brief
    );
    identify(5000);
    let bound_status = call(
        "status",
        json!({"session_id":"session-1","generation":1,"request_id":"parent-status"}),
    )
    .await
    .unwrap();
    assert_eq!(
        bound_status["result"]["structuredContent"]["status_report"]["initial_message_id"],
        brief
    );
    write_proc_stat(&f.proc_root, 5001, 1, "101");
    write_session_file(
        &f.sessions_dir,
        5001,
        "0199cecf-5000-7000-8000-000000005001",
        "other-agent",
        "101",
        &f.agent_sock.with_file_name("target_inbox.sock"),
    );
    identify(5001);
    let mut explicit = spawn.clone();
    explicit["executor"] = json!("test-host");
    let second = call("spawn", explicit).await.unwrap();
    assert_eq!(
        second["result"]["structuredContent"]["execution"]["session_id"],
        "session-2"
    );
    let args = json!({"session_id":"session-1","generation":1,"request_id":"read-key","executor":"test-host"});
    let missing = call(
        "status",
        json!({"session_id":"session-1","request_id":"no-generation"}),
    )
    .await
    .unwrap();
    assert_eq!(
        missing["result"]["structuredContent"]["code"], "invalid_execution",
        "{missing}"
    );
    for verb in ["status", "result", "stop"] {
        let reply = call(verb, args.clone()).await.unwrap();
        assert_eq!(
            reply["result"]["structuredContent"]["status"], "ok",
            "{reply}"
        );
        assert!(!reply.to_string().contains("PRIVATE-CANARY"));
        assert!(!reply.to_string().contains("PREVIOUS-BRIEF-CANARY"));
        if verb == "result" {
            assert_eq!(
                reply["result"]["structuredContent"]["result"]["replacement"],
                json!({"from_generation":1,"to_generation":2,"reason":"context_exhausted"})
            );
        }
        if verb == "status" {
            assert!(reply["result"]["structuredContent"]["status_report"]
                .get("initial_message_id")
                .is_none());
            assert_eq!(
                reply["result"]["structuredContent"]["status_report"]["attention"]["stall"]
                    ["reason"],
                "process_exit"
            );
        }
    }
    let malformed = call(
        "status",
        json!({"session_id":"session-1","generation":1,"request_id":"bad-state"}),
    )
    .await
    .unwrap();
    assert_eq!(
        malformed["result"]["structuredContent"]["code"],
        "malformed_frame"
    );
    let unsupported_projection = call(
        "status",
        json!({"session_id":"session-1","generation":1,"request_id":"unknown-projection"}),
    )
    .await
    .unwrap();
    assert_eq!(
        unsupported_projection["result"]["structuredContent"]["status"],
        "ok"
    );
    assert!(
        unsupported_projection["result"]["structuredContent"]["status_report"]
            .get("initial_message_id")
            .is_none()
    );
    let unsupported = call(
        "spawn",
        json!({"team_id":"old-executor","brief":"fixture","request_id":"old"}),
    )
    .await
    .unwrap();
    assert_eq!(
        unsupported["result"]["structuredContent"]["code"],
        "replyable_brief_unsupported"
    );
    let ambiguous = call(
        "spawn",
        json!({"team_id":"ambiguous-receipt","brief":"fixture","request_id":"ambiguous"}),
    )
    .await
    .unwrap();
    assert_eq!(
        ambiguous["result"]["structuredContent"]["status"],
        "effect_unknown"
    );
    executor.await.unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = seen.recv().await {
        frames.push(frame);
    }
    let calls: Vec<_> = frames
        .iter()
        .filter_map(|frame| frame["request"]["verb"].as_str())
        .collect();
    assert_eq!(
        calls,
        [
            "lookup", "dispatch", "lookup", "lookup", "status", "lookup", "dispatch", "status",
            "result", "stop", "status", "status", "lookup", "lookup",
        ]
    );
    assert_eq!(frames[0], frames[2]);
    assert_eq!(frames[0], frames[3]);
    let first = &frames[1];
    let second = &frames[7];
    assert_eq!(
        first["lead_address"],
        "0199cecf-5000-7000-8000-000000005000@test-host"
    );
    assert!(first["request"]["args"].get("lead_address").is_none());
    assert_eq!(frames[5]["lead_address"], first["lead_address"]);
    assert_ne!(second["lead_address"], first["lead_address"]);
    assert_ne!(
        first["request"]["request_id"],
        second["request"]["request_id"]
    );
    assert!(
        frames[9].get("lead_address").is_none(),
        "old executor receives plain Status"
    );
    assert_eq!(frames[13]["lead_address"], second["lead_address"]);
    assert!(frames[15].get("lead_address").is_none());
    for (args, code) in [
        (
            json!({"team_id":"team","brief":"x".repeat(262145),"request_id":"two"}),
            "invalid_brief",
        ),
        (spawn.clone(), "executor_unreachable"),
    ] {
        let reply = call("spawn", args).await.unwrap();
        assert_eq!(
            reply["result"]["structuredContent"]["code"], code,
            "{reply}"
        );
    }
    let asserted = call(
        "spawn",
        json!({"team_id":"team","brief":"ok","request_id":"one","principal":"owner"}),
    )
    .await
    .unwrap();
    assert_eq!(asserted["result"]["isError"], true);
    assert!(asserted.to_string().contains("unknown argument"));
    let agent_socket = config.agent_sock.clone();
    tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &agent_socket,
            &json!({"action":"mcp_start","executor_launch":"0123456789abcdef0123456789abcdef"}),
        )
    })
    .await
    .unwrap()
    .unwrap();
    let managed = call("spawn", spawn.clone()).await.unwrap();
    assert_eq!(
        managed["result"]["structuredContent"]["code"], "managed_spawn",
        "{managed}"
    );
    identify(1);
    let unresolved = call("spawn", spawn).await.unwrap();
    assert_eq!(
        unresolved["result"]["structuredContent"]["code"],
        "caller_unresolved"
    );
}
