mod agy_env;
#[path = "support/spawn.rs"]
mod spawn;
use agy_env::ScrubAgyEnv;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use xmsg::http::{bind_ucred_unix_listener, build_router, http_request_unix_within, AppState};
use xmsg::mcp::{run_mcp_loop, McpConfig};

fn test_app_state() -> Arc<AppState> {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);

    Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![PathBuf::from("/tmp/nonexistent-sessions")],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: PathBuf::from("/tmp/nonexistent-presence"),
            proc_locks_path: PathBuf::from("/tmp/nonexistent-proc-locks"),
            proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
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
    })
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

/// Oracle 1: Injected expected_uid != caller's real UID refuses connection via the peer-cred check.
/// Positive control: matching UID connects and receives 200 OK.
/// Negative control (Oracle 1): listener.expected_uid = my_uid + 1000. Real kernel peer-cred
/// comparison (peer_uid == expected_uid) refuses connection.
/// Mutant 1: skip the peer UID comparison check => connection accepted => RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_1_foreign_uid_refused() {
    let temp_dir = tempdir().expect("tempdir");
    fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = temp_dir.path().join("http.sock");
    let my_uid = xmsg::agent::current_uid();

    // Positive control: expected_uid == my_uid (real peer cred) -> 200 OK
    {
        let listener =
            bind_ucred_unix_listener(&sock_path, my_uid, None).expect("bind ucred listener");
        let app = build_router(test_app_state());
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let (status, body) =
            http_request_unix_within(&sock_path, "GET", "/healthz", None, Duration::from_secs(30))
                .expect("matching UID must succeed");
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(body.contains("\"status\":\"ok\""));

        server_handle.abort();
        let _ = server_handle.await;
        let _ = fs::remove_file(&sock_path);
    }

    // Negative control (Oracle 1): inject expected_uid != my_uid on listener.
    // Filesystem permissions pass (owned by my_uid), but peer-cred comparison refuses!
    {
        let mut listener =
            bind_ucred_unix_listener(&sock_path, my_uid, None).expect("bind ucred listener");
        listener.expected_uid = my_uid + 1000; // Injected expected UID seam

        let app = build_router(test_app_state());
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let res =
            http_request_unix_within(&sock_path, "GET", "/healthz", None, Duration::from_secs(30));
        assert!(
            res.is_err(),
            "Connection from different UID must be refused by peer-cred comparison check, got: {:?}",
            res
        );

        server_handle.abort();
        let _ = server_handle.await;
    }
}

/// Oracle 1A: Socket file permissions must be strictly mode 0600.
/// Mutant 1A: bind with mode 0666 => stat assertion fails => RED.
#[tokio::test]
async fn test_oracle_1a_socket_mode_0600() {
    let temp_dir = tempdir().expect("tempdir");
    fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = temp_dir.path().join("http.sock");
    let my_uid = xmsg::agent::current_uid();

    let _listener = bind_ucred_unix_listener(&sock_path, my_uid, None).expect("bind listener");
    let meta = fs::metadata(&sock_path).expect("socket metadata");
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "Socket permissions must be strictly 0600; got: {:o}",
        mode
    );
}

/// Oracle 1B: Socket directory permissions must be strictly mode 0700 via ensure_secure_socket_dir.
/// Insecure directory modes (0755, 0777) are refused fail-closed.
/// Mutant 1B: skip mode check in ensure_secure_socket_dir => RED.
#[test]
fn test_oracle_1b_dir_mode_0700() {
    let temp_dir = tempdir().expect("tempdir");
    let my_uid = xmsg::agent::current_uid();

    // Permissive mode 0755 must be rejected
    fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let res_755 = xmsg::agent::ensure_secure_socket_dir(temp_dir.path(), my_uid);
    assert!(
        res_755.is_err(),
        "ensure_secure_socket_dir must reject 0755 directory"
    );

    // Permissive mode 0777 must be rejected
    fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let res_777 = xmsg::agent::ensure_secure_socket_dir(temp_dir.path(), my_uid);
    assert!(
        res_777.is_err(),
        "ensure_secure_socket_dir must reject 0777 directory"
    );

    // Secure mode 0700 must be accepted
    fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let res_700 = xmsg::agent::ensure_secure_socket_dir(temp_dir.path(), my_uid);
    assert!(
        res_700.is_ok(),
        "ensure_secure_socket_dir must accept 0700 directory"
    );
}

/// Oracle 2: No flag => no TCP listener bound (assert by probing old port 127.0.0.1:7787,
/// or via a bind tripwire on it when another process already holds the port).
/// Mutant 2: keep default TCP bind => 127.0.0.1:7787 is bound => RED.
#[tokio::test]
async fn test_oracle_2_no_flag_no_tcp_bound() {
    let bin = env!("CARGO_BIN_EXE_xmsg");

    // Sub-oracle 2A: CLI help shows --listen has NO default value
    let help_output = spawn::command(bin)
        .scrub_agy_env()
        .args(["serve", "--help"])
        .output()
        .expect("run xmsg serve --help");
    let help_str = String::from_utf8_lossy(&help_output.stdout);
    assert!(
        !help_str.contains("[default: 127.0.0.1:7787]"),
        "xmsg serve --help must NOT list a default value for --listen; got: {}",
        help_str
    );

    // Sub-oracle 2B: Run server with NO --listen flag; probe old port 127.0.0.1:7787.
    // Must NOT be bound by this server process.
    if std::env::var("XMSG_TEST_NETNS").is_err() {
        let unshare_check = Command::new("unshare").args(["-r", "-n", "true"]).output();
        if unshare_check.map(|o| o.status.success()).unwrap_or(false) {
            let current_exe = std::env::current_exe().expect("current_exe");
            let output = Command::new("unshare")
                .args([
                    "-r",
                    "-n",
                    "sh",
                    "-c",
                    "ip link set lo up 2>/dev/null || true; exec \"$0\" \"$@\"",
                ])
                .arg(current_exe)
                .args(["test_oracle_2_no_flag_no_tcp_bound", "--exact"])
                .env("XMSG_TEST_NETNS", "1")
                .output()
                .expect("execute in unshare netns");
            assert!(
                output.status.success(),
                "Sub-oracle 2B failed in isolated netns:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
    }

    // Without a netns (macOS, or Linux without unshare) a live xmsg daemon may
    // already hold the old default port, and a connect probe cannot tell its
    // listener from ours. Turn the port into a tripwire instead: keep an
    // exact-address listener on it (the occupant's, or ours if the occupant is
    // on a wildcard address) for the server's lifetime. A server that still
    // binds the old default then fails `bind` and exits, which the
    // started/alive assertions below catch.
    let probe_addr: std::net::SocketAddr = "127.0.0.1:7787".parse().unwrap();
    let pre_occupied =
        std::net::TcpStream::connect_timeout(&probe_addr, Duration::from_millis(500)).is_ok();
    let _tripwire = if pre_occupied {
        eprintln!(
            "127.0.0.1:7787 is already in use by another process; \
             asserting via bind tripwire instead of connect probe"
        );
        std::net::TcpListener::bind(probe_addr).ok()
    } else {
        None
    };

    let temp_dir = tempdir().expect("tempdir");
    fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let http_sock = temp_dir.path().join("http.sock");
    let reg_sock = temp_dir.path().join("reg.sock");
    let agent_sock = temp_dir.path().join("agent.sock");
    let db_path = temp_dir.path().join("db.sqlite");

    let mut server = spawn::command(bin)
        .scrub_agy_env()
        .env("HOME", temp_dir.path())
        .env("XDG_RUNTIME_DIR", temp_dir.path())
        .args([
            "serve",
            "--http-sock",
            http_sock.to_str().unwrap(),
            "--register-sock",
            reg_sock.to_str().unwrap(),
            "--agent-sock",
            agent_sock.to_str().unwrap(),
            "--db-path",
            db_path.to_str().unwrap(),
        ])
        .spawn()
        .expect("spawn xmsg serve");

    let mut started = false;
    for _ in 0..600 {
        if std::os::unix::net::UnixStream::connect(&http_sock).is_ok() {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let probe_res = if pre_occupied {
        tokio::time::sleep(Duration::from_millis(500)).await;
        None
    } else {
        Some(std::net::TcpStream::connect_timeout(
            &probe_addr,
            Duration::from_millis(500),
        ))
    };
    let early_exit = server.try_wait().expect("try_wait xmsg serve");

    let _ = server.kill();
    let _ = server.wait();

    assert!(started, "xmsg serve failed to start and bind http.sock");
    assert!(
        early_exit.is_none(),
        "xmsg serve exited while it should be serving ({early_exit:?}); \
         with --listen omitted it must not bind 127.0.0.1:7787"
    );

    match probe_res {
        None => {}
        Some(Ok(_stream)) => {
            panic!(
                "TCP listener 127.0.0.1:7787 must NOT be bound when --listen is omitted, but connection succeeded!"
            );
        }
        Some(Err(e)) => {
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused,
                "Expected ConnectionRefused on 127.0.0.1:7787 when --listen is omitted, got: {:?}",
                e
            );
        }
    }
}

/// Oracle 3: With --reply-only, MCP tools/list = [reply]. Calling send is rejected.
/// Positive control: default mode exposes [list, send, reply].
/// Mutant 3: also expose send in reply-only mode => RED.
#[tokio::test]
async fn test_oracle_3_reply_only_mcp() {
    let bin = env!("CARGO_BIN_EXE_xmsg");

    // Sub-oracle 3A: CLI help shows --reply-only flag
    let help_output = spawn::command(bin)
        .args(["mcp", "--help"])
        .output()
        .expect("run xmsg mcp --help");
    let help_str = String::from_utf8_lossy(&help_output.stdout);
    assert!(
        help_str.contains("--reply-only"),
        "xmsg mcp --help must describe --reply-only; got: {}",
        help_str
    );

    // Sub-oracle 3B: MCP protocol in reply-only mode exposes ONLY reply tool
    let mut config = McpConfig::new(
        vec![PathBuf::from("/tmp/nonexistent-sessions")],
        "http://127.0.0.1:7787".to_string(),
    );
    config.reply_only = true;

    // 1. tools/list
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });
    let list_resp = call_mcp_single(&config, list_req)
        .await
        .expect("response to tools/list");
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array in result");

    assert_eq!(
        tools.len(),
        2,
        "With --reply-only, exactly reply and replies must be listed; got: {:?}",
        tools
    );
    assert_eq!(tools[0]["name"], "reply");
    assert_eq!(tools[1]["name"], "replies");
    assert!(
        !tools.iter().any(|t| t["name"] == "send"),
        "send tool must NOT be exposed in reply-only mode"
    );
    assert!(
        !tools.iter().any(|t| t["name"] == "list"),
        "list tool must NOT be exposed in reply-only mode"
    );

    // 2. Calling send in reply-only mode must fail
    let send_call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "send",
            "arguments": {
                "to": "someone",
                "text": "hello"
            }
        }
    });
    let send_resp = call_mcp_single(&config, send_call)
        .await
        .expect("response to send call");
    assert!(
        send_resp.get("error").is_some() || send_resp["result"]["isError"] == true,
        "Calling send in reply-only mode must return error; got: {:?}",
        send_resp
    );

    // 3. Positive control: with reply_only = false, all 3 tools are listed
    let mut default_config = McpConfig::new(
        vec![PathBuf::from("/tmp/nonexistent-sessions")],
        "http://127.0.0.1:7787".to_string(),
    )
    .with_agent_sock(PathBuf::from("/tmp/nonexistent-xmsg-agent.sock"));
    default_config.reply_only = false;
    let normal_list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list"
    });
    let normal_list_resp = call_mcp_single(&default_config, normal_list_req)
        .await
        .expect("response to normal tools/list");
    let normal_tools = normal_list_resp["result"]["tools"]
        .as_array()
        .expect("normal tools array");
    let names: Vec<&str> = normal_tools
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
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
}
