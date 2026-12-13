mod agy_env;
mod short_sock;
#[path = "support/spawn.rs"]
mod spawn;
mod write_exe;
use agy_env::ScrubAgyEnv;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, UnixListener, UnixStream};

use serde_json::Value;

use xmsg::agent::{current_uid, run_agent_server};
use xmsg::agy::{new_agy_store, run_register_server, AgyConfig};
use xmsg::fed::{
    generate_self_signed_ed25519, generate_self_signed_ed25519_pem, run_fed_listener, FedState,
    PeerConfig, PeersMap, RateLimiter,
};
use xmsg::http::AppState;
use xmsg::pi::new_pi_store;
use xmsg::svc::new_svc_store;

struct ChildGuard(tokio::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

fn setup_mock_proc(proc_root: &Path, pid: u32, exe_target: &Path, starttime: &str) {
    let pid_dir = proc_root.join(pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();

    let exe_link = pid_dir.join("exe");
    let _ = fs::remove_file(&exe_link);
    std::os::unix::fs::symlink(exe_target, &exe_link).unwrap();

    let stat_content =
        format!("{pid} (svc_test) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {starttime} 0 0\n");
    fs::write(pid_dir.join("stat"), stat_content).unwrap();
}

async fn connect_svc(sock_path: &Path) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let stream = UnixStream::connect(sock_path).await.unwrap();
    let (reader, writer) = stream.into_split();
    (BufReader::new(reader), writer)
}

async fn read_json_line(reader: &mut BufReader<OwnedReadHalf>) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

async fn send_via_agent_sock(agent_sock: &Path, target_ref: &str, text: &str) -> Value {
    send_frame_via_agent_sock(agent_sock, "send", target_ref, text, None).await
}

async fn send_frame_via_agent_sock(
    agent_sock: &Path,
    action: &str,
    target_ref: &str,
    text: &str,
    key: Option<&str>,
) -> Value {
    request_via_agent_sock(
        agent_sock,
        serde_json::json!({
            "action": action,
            "to": target_ref,
            "text": text,
            "idempotency_key": key,
        }),
    )
    .await
}

async fn request_via_agent_sock(agent_sock: &Path, send_req: Value) -> Value {
    let stream = UnixStream::connect(agent_sock).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();
    read_json_line(&mut reader).await
}

#[allow(dead_code)]
struct FullTestNode {
    name: String,
    fed_addr: std::net::SocketAddr,
    agent_sock: PathBuf,
    register_sock: PathBuf,
    proc_root: PathBuf,
    fed_state: Arc<FedState>,
    db: Arc<Mutex<rusqlite::Connection>>,
    sessions_dir: PathBuf,
    inbox_rx: Arc<Mutex<Vec<String>>>,
    _temp: TempDir,
}

async fn create_full_test_node(
    name: &str,
    target_session_name: &str,
    peers: Vec<PeerConfig>,
    listener_opt: Option<TcpListener>,
    creds_opt: Option<(Vec<u8>, Vec<u8>, String)>,
    service_name: &str,
) -> FullTestNode {
    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = temp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let agent_sock = short_sock::sock_path(&sock_dir, "agent");
    let register_sock = short_sock::sock_path(&sock_dir, "register");

    let sessions_dir = temp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let proc_root = temp.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();

    let presence_dir = temp.path().join("presence");
    fs::create_dir_all(&presence_dir).unwrap();
    let proc_locks = temp.path().join("proc_locks");
    fs::write(&proc_locks, "").unwrap();

    let my_uid = current_uid();
    let my_pid = std::process::id();
    let live_proc = PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let my_proc_start =
        xmsg::process::starttime(&live_proc, my_pid).unwrap_or_else(|_| "0".to_string());

    // Create trusted exe for service
    let trusted_bin = temp.path().join(format!("trusted_{service_name}"));
    write_exe::write_exe(&trusted_bin, "#!/bin/sh\nexit 0\n");

    let mut trusted_svc_exes: HashMap<String, PathBuf> = HashMap::new();
    trusted_svc_exes.insert(service_name.to_string(), trusted_bin.clone());

    // Setup mock proc for current test process
    setup_mock_proc(&proc_root, my_pid, &trusted_bin, &my_proc_start);

    // Setup Claude inbox listener and session fixture
    let target_inbox_sock = short_sock::sock_path(&sock_dir, "inbox");
    let inbox_listener = UnixListener::bind(&target_inbox_sock).unwrap();
    let inbox_rx = Arc::new(Mutex::new(Vec::new()));
    let rx_clone = inbox_rx.clone();
    tokio::spawn(async move {
        loop {
            if let Ok((mut stream, _)) = inbox_listener.accept().await {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
                if let Ok(s) = String::from_utf8(buf) {
                    rx_clone.lock().unwrap().push(s);
                }
            }
        }
    });

    let session_uuid = if xmsg::claim::is_uuid_shaped(target_session_name) {
        target_session_name.to_string()
    } else {
        use sha2::{Digest, Sha256};
        let h = hex::encode(Sha256::digest(target_session_name.as_bytes()));
        format!(
            "{}-{}-4{}-a{}-{}",
            &h[0..8],
            &h[8..12],
            &h[13..16],
            &h[17..20],
            &h[20..32]
        )
    };
    let session_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": session_uuid,
        "name": target_session_name,
        "cwd": "/workspace",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": my_proc_start,
        "messagingSocketPath": target_inbox_sock.display().to_string()
    });
    fs::write(
        sessions_dir.join(format!("{my_pid}.json")),
        session_json.to_string(),
    )
    .unwrap();

    let (cert_der, key_der, _pin) = match creds_opt {
        Some(creds) => creds,
        None => generate_self_signed_ed25519(name).unwrap(),
    };

    let mut peers_map = HashMap::new();
    for p in peers {
        peers_map.insert(p.name.clone(), p);
    }
    let peers_arc = Arc::new(PeersMap::new(peers_map));

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));

    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (svc_notify_tx, _) = tokio::sync::broadcast::channel(16);

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let pi_store = new_pi_store();
    let svc_store = new_svc_store();

    let fed_state = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: name.to_string(),
        peers: (peers_arc).into(),
        cert_der,
        cert_chain_der: Vec::new(),
        key_der,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: db.clone(),
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store: pi_store.clone(),
        pi_notify_tx: pi_notify_tx.clone(),
        svc_store: svc_store.clone(),
        svc_notify_tx: svc_notify_tx.clone(),
        notify_tx: notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let fed_listener = match listener_opt {
        Some(l) => l,
        None => TcpListener::bind("127.0.0.1:0").await.unwrap(),
    };
    let fed_addr = fed_listener.local_addr().unwrap();
    let fs_clone = fed_state.clone();
    tokio::spawn(async move {
        let _ = run_fed_listener(fed_listener, fs_clone).await;
    });

    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store: pi_store.clone(),
        pi_notify_tx: pi_notify_tx.clone(),
        svc_store: svc_store.clone(),
        svc_notify_tx: svc_notify_tx.clone(),
        node_name: name.to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: Some(fed_state.clone()),
    });

    let s_path = agent_sock.clone();
    let s_state = app_state.clone();
    tokio::spawn(async move {
        let _ = run_agent_server(s_path, s_state, my_uid).await;
    });

    let r_sock = register_sock.clone();

    let r_state_xa3 = app_state.clone();
    tokio::spawn(async move {
        let _ = run_register_server(r_sock, r_state_xa3, my_uid, trusted_svc_exes).await;
    });

    for _ in 0..1500 {
        if std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
            && std::os::unix::net::UnixStream::connect(&register_sock).is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    FullTestNode {
        name: name.to_string(),
        fed_addr,
        agent_sock,
        register_sock,
        proc_root,
        fed_state,
        db,
        sessions_dir,
        inbox_rx,
        _temp: temp,
    }
}

// =============================================================================
// Oracle 1: Full-node register server passes fed_state so svc can reply to federated sender
// (Spawns real `xmsg serve` binary for node B)
// Mutant in src/main.rs: full-node run_register_server gets None for fed_state => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_1_full_node_svc_federated_reply() {
    let (cert_b_pem, key_b_pem, pin_b) = generate_self_signed_ed25519_pem("node_b").unwrap();
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("node_a").unwrap();

    // Pre-bind node A's in-process federation listener (kept open, passed into create_full_test_node)
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fed_addr_a = listener_a.local_addr().unwrap();

    // Set up real node B files and directories
    let tmp_b = tempdir().unwrap();
    fs::set_permissions(tmp_b.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let cert_file = tmp_b.path().join("cert.pem");
    let key_file = tmp_b.path().join("key.pem");
    let peers_file = tmp_b.path().join("peers.json");
    fs::write(&cert_file, &cert_b_pem).unwrap();
    fs::write(&key_file, &key_b_pem).unwrap();

    let peers_json = serde_json::json!({
        "node_a": {
            "address": fed_addr_a.to_string(),
            "pin": pin_a,
            "allow": ["send", "reply"]
        }
    });
    fs::write(&peers_file, peers_json.to_string()).unwrap();

    let sock_dir_b = tmp_b.path().join("run");
    fs::create_dir_all(&sock_dir_b).unwrap();
    fs::set_permissions(&sock_dir_b, fs::Permissions::from_mode(0o700)).unwrap();

    let sessions_dir_b = tmp_b.path().join("sessions");
    fs::create_dir_all(&sessions_dir_b).unwrap();
    fs::set_permissions(&sessions_dir_b, fs::Permissions::from_mode(0o700)).unwrap();

    let db_path_b = tmp_b.path().join("test.db");
    let register_sock_b = sock_dir_b.join("register.sock");
    let agent_sock_b = sock_dir_b.join("agent.sock");
    let http_sock_b = sock_dir_b.join("http.sock");

    let current_exe = std::env::current_exe().unwrap();

    // Spawn node B as real xmsg serve process binding --fed-listen 127.0.0.1:0 itself
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::tokio_command(bin)
        .scrub_agy_env()
        .env("XDG_RUNTIME_DIR", &sock_dir_b)
        .env("HOME", &sock_dir_b)
        .env("RUST_LOG", "info")
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--fed-listen",
            "127.0.0.1:0",
            "--peers-file",
            peers_file.to_str().unwrap(),
            "--fed-cert",
            cert_file.to_str().unwrap(),
            "--fed-key",
            key_file.to_str().unwrap(),
            "--db-path",
            db_path_b.to_str().unwrap(),
            "--sessions-dir",
            sessions_dir_b.to_str().unwrap(),
            "--register-sock",
            register_sock_b.to_str().unwrap(),
            "--agent-sock",
            agent_sock_b.to_str().unwrap(),
            "--http-sock",
            http_sock_b.to_str().unwrap(),
            "--svc-exe",
            &format!("guard={}", current_exe.display()),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_b = short_sock::StdoutCapture::from_tokio(child.stdout.take().unwrap());
    let mut _child_guard = ChildGuard(child);
    let port_b = stdout_b.wait_for_port("bound federation mTLS listener", Duration::from_secs(15));

    // Wait for node B to be ready
    let mut ready = false;
    let mut exited = None;
    for _ in 0..600 {
        if let Ok(Some(status)) = _child_guard.0.try_wait() {
            exited = Some(status);
            break;
        }
        if std::os::unix::net::UnixStream::connect(&register_sock_b).is_ok()
            && tokio::net::TcpStream::connect(("127.0.0.1", port_b))
                .await
                .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if !ready {
        let mut stderr = String::new();
        if let Some(mut err) = _child_guard.0.stderr.take() {
            let _ = tokio::io::AsyncReadExt::read_to_string(&mut err, &mut stderr).await;
        }
        panic!(
            "child node_b exited prematurely: {:?}, stderr:\n{}",
            exited, stderr
        );
    }

    let node_a = create_full_test_node(
        "node_a",
        "sess-a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "node_b".to_string(),
            address: format!("127.0.0.1:{port_b}"),
            pin: Some(pin_b),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        Some(listener_a),
        Some((cert_a, key_a, pin_a)),
        "dummy",
    )
    .await;

    // 1. Connect svc daemon to node_b's register.sock
    let (mut reader_b, mut writer_b) = connect_svc(&register_sock_b).await;

    // Register svc:guard on node_b
    let reg_frame = serde_json::json!({
        "harness": "svc",
        "name": "guard",
    });
    writer_b
        .write_all(format!("{reg_frame}\n").as_bytes())
        .await
        .unwrap();

    let reg_resp = read_json_line(&mut reader_b).await;
    assert_eq!(reg_resp["status"], "ok");
    assert!(
        reg_resp["address"]
            .as_str()
            .is_some_and(|a| a.starts_with("guard@")),
        "{reg_resp}"
    );

    // 2. Node A sends to svc:guard@node_b
    let send_resp = send_via_agent_sock(
        &node_a.agent_sock,
        "guard@node_b",
        "Review request from A to guard",
    )
    .await;
    assert_eq!(send_resp["status"], "ok");
    assert_eq!(send_resp["outcome"], "queued");
    let msg_id = send_resp["message_id"].as_str().unwrap().to_string();

    // 3. On B, guard polls the message
    let poll_frame = serde_json::json!({
        "action": "poll",
        "waitSecs": 5,
    });
    writer_b
        .write_all(format!("{poll_frame}\n").as_bytes())
        .await
        .unwrap();

    let deliver_resp = read_json_line(&mut reader_b).await;
    assert_eq!(deliver_resp["action"], "deliver");
    assert_eq!(deliver_resp["messageId"], msg_id);
    assert_eq!(deliver_resp["text"], "Review request from A to guard");

    // 4. On B, guard replies over register.sock
    let reply_frame = serde_json::json!({
        "action": "reply",
        "messageId": msg_id,
        "text": "Review approved by guard",
    });
    writer_b
        .write_all(format!("{reply_frame}\n").as_bytes())
        .await
        .unwrap();

    let reply_resp = read_json_line(&mut reader_b).await;
    assert_eq!(reply_resp["status"], "ok");
    assert!(reply_resp["messageId"].is_string(), "{reply_resp}");

    // 5. Node A receives the reply from svc:guard
    let mut got_reply = false;
    for _ in 0..50 {
        let lines = node_a.inbox_rx.lock().unwrap().clone();
        if let Some(line) = lines
            .iter()
            .find(|l| l.contains("Review approved by guard"))
        {
            assert!(line.contains(&format!("reply to message_id={msg_id}")));
            assert!(line.contains("guard@node_b"));
            got_reply = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got_reply,
        "Session on node A should receive federated reply from svc:guard on node B"
    );
}

// =============================================================================
// Oracle 2: Svc replying to a local (non-federated) message records outcome 'pushed'
// Mutant: outcome recorded as push_failed on local reply => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_2_local_svc_reply_records_pushed() {
    let node = create_full_test_node("node_b", "sess-b", Vec::new(), None, None, "guard").await;

    // 1. Connect svc daemon to node's register.sock
    let (mut reader, mut writer) = connect_svc(&node.register_sock).await;

    let reg_frame = serde_json::json!({
        "harness": "svc",
        "name": "guard",
    });
    writer
        .write_all(format!("{reg_frame}\n").as_bytes())
        .await
        .unwrap();

    let reg_resp = read_json_line(&mut reader).await;
    assert_eq!(reg_resp["status"], "ok");
    assert!(
        reg_resp["address"]
            .as_str()
            .is_some_and(|a| a.starts_with("guard@")),
        "{reg_resp}"
    );

    // 2. Send local message to svc:guard (non-federated, no @host)
    let send_resp =
        send_via_agent_sock(&node.agent_sock, "guard", "Local task request for guard").await;
    assert_eq!(send_resp["status"], "ok");
    let msg_id = send_resp["message_id"].as_str().unwrap().to_string();

    // 3. Guard polls message
    let poll_frame = serde_json::json!({
        "action": "poll",
        "waitSecs": 5,
    });
    writer
        .write_all(format!("{poll_frame}\n").as_bytes())
        .await
        .unwrap();

    let deliver_resp = read_json_line(&mut reader).await;
    assert_eq!(deliver_resp["action"], "deliver");
    assert_eq!(deliver_resp["messageId"], msg_id);
    assert_eq!(deliver_resp["text"], "Local task request for guard");

    // 4. Guard replies to local message
    let reply_frame = serde_json::json!({
        "action": "reply",
        "messageId": msg_id,
        "text": "Local task completed by guard",
    });
    writer
        .write_all(format!("{reply_frame}\n").as_bytes())
        .await
        .unwrap();

    let reply_resp = read_json_line(&mut reader).await;
    assert_eq!(reply_resp["status"], "ok");
    assert!(reply_resp["messageId"].is_string(), "{reply_resp}");

    // 5. Verify DB: reply is recorded with outcome "pushed"
    let conn = node.db.lock().unwrap();
    let replies = xmsg::storage::get_all_replies(&conn, &msg_id).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].push_outcome.as_deref(), Some("pushed"));
    assert_eq!(replies[0].replier_session_id, "guard");
    assert_eq!(replies[0].text, "Local task completed by guard");
}

async fn register_guard(node: &FullTestNode) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let (mut reader, mut writer) = connect_svc(&node.register_sock).await;
    writer
        .write_all(b"{\"harness\":\"svc\",\"name\":\"guard\"}\n")
        .await
        .unwrap();
    let reply = read_json_line(&mut reader).await;
    assert_eq!(reply["address"], format!("guard@{}", node.name), "{reply}");
    (reader, writer)
}

async fn assert_guard_delivery(
    reader: &mut BufReader<OwnedReadHalf>,
    writer: &mut OwnedWriteHalf,
    send: &Value,
) {
    assert_eq!(send["status"], "ok", "{send}");
    assert_eq!(send["outcome"], "queued", "{send}");
    writer
        .write_all(b"{\"action\":\"poll\",\"waitSecs\":0}\n")
        .await
        .unwrap();
    let delivery = read_json_line(reader).await;
    assert_eq!(delivery["action"], "deliver", "{delivery}");
    assert_eq!(delivery["messageId"], send["message_id"], "{delivery}");
    assert_eq!(delivery["text"], "owner alert");
}

#[tokio::test]
async fn service_only_local_refuses_label_fallback_and_delivers_to_service() {
    let node = create_full_test_node("receiver", "guard", Vec::new(), None, None, "guard").await;

    let bad =
        send_frame_via_agent_sock(&node.agent_sock, "send_service", "guard", "invalid", None).await;
    assert_eq!(bad["error"], "bad_request", "{bad}");
    let bad = send_frame_via_agent_sock(
        &node.agent_sock,
        "send_service",
        "bad.name@receiver",
        "invalid",
        None,
    )
    .await;
    assert_eq!(bad["error"], "bad_request", "{bad}");

    let ordinary = send_frame_via_agent_sock(
        &node.agent_sock,
        "send",
        "guard@receiver",
        "label control",
        Some("mode-bound"),
    )
    .await;
    assert_eq!(ordinary["status"], "ok", "{ordinary}");
    let mismatched = send_frame_via_agent_sock(
        &node.agent_sock,
        "send_service",
        "guard@receiver",
        "label control",
        Some("mode-bound"),
    )
    .await;
    assert_eq!(mismatched["error"], "conflict", "{mismatched}");
    assert_ne!(ordinary["address"], "guard@receiver", "{ordinary}");
    let refused = send_frame_via_agent_sock(
        &node.agent_sock,
        "send_service",
        "guard@receiver",
        "private preview",
        None,
    )
    .await;
    assert_eq!(refused["error"], "not_found", "{refused}");

    let (mut reader, mut writer) = register_guard(&node).await;
    let sent = send_frame_via_agent_sock(
        &node.agent_sock,
        "send_service",
        "guard@receiver",
        "owner alert",
        None,
    )
    .await;
    assert_eq!(sent["address"], "guard@receiver", "{sent}");
    assert_guard_delivery(&mut reader, &mut writer, &sent).await;
}

fn service_test_peer(name: &str, address: std::net::SocketAddr, pin: String) -> PeerConfig {
    PeerConfig {
        observe_labels: false,
        observe_transcript: false,
        observe_public: false,
        observe_public_overrides: false,
        name: name.to_owned(),
        address: address.to_string(),
        pin: Some(pin),
        ca: None,
        identities: None,
        allow: vec!["send".to_string()],
        from: None,
        leaf: false,
        principals: Vec::new(),
        targets: None,
        dial: None,
    }
}

#[tokio::test]
async fn service_only_federation_refuses_label_and_leaf_fallbacks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sender_address = listener.local_addr().unwrap();
    let (certificate, key, pin) = generate_self_signed_ed25519("sender").unwrap();
    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_address = hub_listener.local_addr().unwrap();
    let hub_credentials = generate_self_signed_ed25519("relay").unwrap();
    let hub_pin = hub_credentials.2.clone();
    let hub_name = xmsg::node::node_name_from_pin(&hub_pin).unwrap();
    let mut receiver_relay_policy = service_test_peer("relay", hub_address, hub_pin.clone());
    receiver_relay_policy.allow.push("relayed".into());
    let receiver_credentials = generate_self_signed_ed25519("receiver").unwrap();
    let receiver_pin = receiver_credentials.2.clone();
    let receiver = create_full_test_node(
        "receiver",
        "guard",
        vec![
            service_test_peer("sender", sender_address, pin.clone()),
            receiver_relay_policy,
        ],
        None,
        Some(receiver_credentials),
        "guard",
    )
    .await;
    let mut relay_sender_policy = service_test_peer("sender", sender_address, pin.clone());
    relay_sender_policy.allow.push("forward".into());
    let _hub = create_full_test_node(
        &hub_name,
        "relay",
        vec![
            relay_sender_policy,
            service_test_peer("receiver", receiver.fed_addr, receiver_pin.clone()),
        ],
        Some(hub_listener),
        Some(hub_credentials),
        "relay-service",
    )
    .await;
    let mut leaf = service_test_peer("leaf", receiver.fed_addr, receiver_pin.clone());
    leaf.leaf = true;
    let sender = create_full_test_node(
        "sender",
        "author",
        vec![
            service_test_peer("receiver", receiver.fed_addr, receiver_pin),
            leaf,
            service_test_peer("relay", hub_address, hub_pin),
        ],
        Some(listener),
        Some((certificate, key, pin)),
        "sender-service",
    )
    .await;

    let ordinary = send_via_agent_sock(&sender.agent_sock, "guard@receiver", "label control").await;
    assert_eq!(ordinary["status"], "ok", "{ordinary}");
    assert_ne!(ordinary["address"], "guard@receiver", "{ordinary}");
    let refused = send_frame_via_agent_sock(
        &sender.agent_sock,
        "send_service",
        "guard@receiver",
        "private preview",
        None,
    )
    .await;
    assert_eq!(refused["error"], "not_found", "{refused}");

    let ordinary_leaf =
        send_via_agent_sock(&sender.agent_sock, "guard@leaf", "mailbox control").await;
    assert_eq!(ordinary_leaf["outcome"], "queued", "{ordinary_leaf}");
    // Simulate an older leaf that polls without `strict_service=1`.
    sender
        .fed_state
        .list_queries
        .record_leaf_strict_service("leaf", false);
    let refused_leaf = send_frame_via_agent_sock(
        &sender.agent_sock,
        "send_service",
        "guard@leaf",
        "private preview",
        None,
    )
    .await;
    assert_eq!(refused_leaf["error"], "denied", "{refused_leaf}");
    assert_eq!(
        xmsg::storage::count_peer_mailbox_messages(&sender.db.lock().unwrap(), "leaf").unwrap(),
        1,
        "only the ordinary send can enter the leaf mailbox"
    );

    let (mut reader, mut writer) = register_guard(&receiver).await;
    let now = xmsg::storage::now_epoch_secs();
    let expires_at = now + 60;
    for (version, deadline, error) in [
        (3, now - 1, "service delivery deadline has expired"),
        (
            3,
            now + 7200,
            "service delivery deadline exceeds 3600 seconds",
        ),
        (
            2,
            expires_at,
            "a delivery deadline requires a service-only send",
        ),
    ] {
        let envelope = xmsg::fed::FedEnvelope {
            v: version,
            id: ulid::Ulid::new().to_string(),
            origin: xmsg::client::Origin::service("sender-service", "sender"),
            to: xmsg::fed::FedTarget {
                r#ref: "guard".into(),
                expires_at: Some(deadline),
            },
            body: "must not queue".into(),
            thread_id: ulid::Ulid::new().to_string(),
            created_at: now,
            forwarded: None,
            attachments: Vec::new(),
            target_binding: None,
        };
        let refusal = xmsg::fed::send_federated_message(&sender.fed_state, "receiver", &envelope)
            .await
            .unwrap_err();
        assert!(
            matches!(refusal, xmsg::error::AppError::BadRequest(ref detail) if detail == error),
            "{refusal}"
        );
        assert!(
            !xmsg::storage::has_svc_message(&receiver.db.lock().unwrap(), &envelope.id).unwrap()
        );
    }

    let sent = request_via_agent_sock(
        &sender.agent_sock,
        serde_json::json!({
            "action": "send_service",
            "to": "guard@receiver",
            "text": "owner alert",
            "expires_at": expires_at,
        }),
    )
    .await;
    assert_eq!(sent["address"], "guard@receiver", "{sent}");
    let stored_expiry: i64 = receiver
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT expires_at FROM svc_pending_messages WHERE id = ?1",
            [sent["message_id"].as_str().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_expiry, expires_at);
    assert_guard_delivery(&mut reader, &mut writer, &sent).await;

    let forwarded = xmsg::fed::FedEnvelope {
        v: 3,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::client::Origin::service("sender-service", "sender"),
        to: xmsg::fed::FedTarget {
            r#ref: "guard@receiver".into(),
            expires_at: Some(expires_at),
        },
        body: "forwarded owner alert".into(),
        thread_id: ulid::Ulid::new().to_string(),
        created_at: now,
        forwarded: None,
        attachments: Vec::new(),
        target_binding: None,
    };
    let receipt = xmsg::fed::send_federated_message(&sender.fed_state, "relay", &forwarded)
        .await
        .unwrap();
    assert_eq!(receipt.session_id, "guard");
    let forwarded_expiry: i64 = receiver
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT expires_at FROM svc_pending_messages WHERE id = ?1",
            [&forwarded.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        forwarded_expiry, expires_at,
        "relay preserves the original absolute deadline"
    );
}

#[tokio::test]
async fn service_deadline_filters_pending_rows_without_changing_ordinary_inbox() {
    let node =
        create_full_test_node("receiver", "local-label", Vec::new(), None, None, "guard").await;
    let (mut reader, mut writer) = register_guard(&node).await;
    let ordinary = send_via_agent_sock(&node.agent_sock, "guard@receiver", "owner alert").await;
    let ordinary_id = ordinary["message_id"].as_str().unwrap();
    {
        let db = node.db.lock().unwrap();
        db.execute_batch("ALTER TABLE svc_pending_messages DROP COLUMN expires_at")
            .unwrap();
        xmsg::storage::init_db(&db).unwrap();
        let deadline: Option<i64> = db
            .query_row(
                "SELECT expires_at FROM svc_pending_messages WHERE id = ?1",
                [ordinary_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            deadline, None,
            "migration keeps existing rows without a deadline"
        );
    }
    let deadline = xmsg::storage::now_epoch_secs() + 60;
    let strict = |deadline: Value, key: &'static str| {
        request_via_agent_sock(
            &node.agent_sock,
            serde_json::json!({
                "action": "send_service",
                "to": "guard@receiver",
                "text": "owner alert",
                "idempotency_key": key,
                "expires_at": deadline,
            }),
        )
    };
    for invalid in [
        serde_json::json!(deadline - 61),
        serde_json::json!(deadline + 7200),
        serde_json::json!("invalid"),
    ] {
        let refused = strict(invalid, "expired-or-invalid").await;
        assert_eq!(refused["error"], "bad_request", "{refused}");
    }
    let expiring = strict(serde_json::json!(deadline), "expires-before-poll").await;
    let changes_deadline = strict(serde_json::json!(deadline + 1), "expires-before-poll").await;
    assert_eq!(changes_deadline["error"], "conflict", "{changes_deadline}");
    let valid = strict(serde_json::json!(deadline), "valid-at-poll").await;
    let valid_id = valid["message_id"].as_str().unwrap();
    let expiring_id = expiring["message_id"].as_str().unwrap();
    {
        let db = node.db.lock().unwrap();
        let legacy_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM svc_pending_messages WHERE session_id = 'guard' AND delivered_at IS NULL",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(
            legacy_count, 1,
            "prior poll query sees only the ordinary message"
        );
        assert_eq!(
            xmsg::storage::count_pending_svc_messages(&db, "guard").unwrap(),
            3
        );
        db.execute(
            "UPDATE svc_pending_messages SET expires_at = ?1 WHERE id = ?2",
            rusqlite::params![xmsg::storage::now_epoch_secs(), expiring_id],
        )
        .unwrap();
        assert_eq!(
            xmsg::storage::count_pending_svc_messages(&db, "guard").unwrap(),
            3,
            "expired undelivered rows still count against the physical queue cap"
        );
    }
    assert_guard_delivery(&mut reader, &mut writer, &ordinary).await;
    assert_guard_delivery(&mut reader, &mut writer, &valid).await;
    writer
        .write_all(b"{\"action\":\"poll\",\"waitSecs\":0}\n")
        .await
        .unwrap();
    let no_stale_message = read_json_line(&mut reader).await;
    assert_eq!(no_stale_message["action"], "timeout", "{no_stale_message}");
    node.db
        .lock()
        .unwrap()
        .execute(
            "UPDATE svc_pending_messages SET expires_at = ?1 WHERE id = ?2",
            rusqlite::params![xmsg::storage::now_epoch_secs(), valid_id],
        )
        .unwrap();
    let ack = serde_json::json!({"action":"ack","messageId":valid_id});
    writer
        .write_all(format!("{ack}\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_json_line(&mut reader).await["status"], "ok");
    let db = node.db.lock().unwrap();
    assert_eq!(
        xmsg::storage::get_message(&db, valid_id)
            .unwrap()
            .unwrap()
            .outcome,
        "delivered"
    );
    assert!(!xmsg::storage::is_svc_message_acked(&db, expiring_id).unwrap());
}

#[tokio::test]
async fn strict_service_attachments_preserve_custody_and_key_identity() {
    let node = create_full_test_node("receiver", "guard", Vec::new(), None, None, "guard").await;
    let attachment = request_via_agent_sock(
        &node.agent_sock,
        serde_json::json!({"action":"attach","name":"note.txt","data":"bm90ZQ=="}),
    )
    .await;
    assert_eq!(attachment["status"], "ok", "{attachment}");
    let reference = attachment["attachment"].clone();
    let submit = |reference: Value| {
        request_via_agent_sock(
            &node.agent_sock,
            serde_json::json!({
                "action":"send_service", "to":"guard@receiver", "text":"owner alert",
                "idempotency_key":"strict-attachment", "attachments":[reference],
            }),
        )
    };
    let absent = submit(reference.clone()).await;
    assert_eq!(absent["error"], "not_found", "{absent}");
    let (mut reader, mut writer) = register_guard(&node).await;
    let accepted = submit(reference.clone()).await;
    assert_eq!(accepted["address"], "guard@receiver", "{accepted}");
    assert_eq!(accepted["outcome"], "queued", "{accepted}");
    assert_eq!(submit(reference.clone()).await, accepted);
    let mut changed = reference.clone();
    changed["name"] = "different.txt".into();
    let different = submit(changed).await;
    assert_eq!(different["error"], "conflict", "{different}");
    let text_only = send_frame_via_agent_sock(
        &node.agent_sock,
        "send_service",
        "guard@receiver",
        "owner alert",
        Some("strict-attachment"),
    )
    .await;
    assert_eq!(text_only["error"], "conflict", "{text_only}");

    writer
        .write_all(b"{\"action\":\"poll\",\"waitSecs\":0}\n")
        .await
        .unwrap();
    let delivery = read_json_line(&mut reader).await;
    assert_eq!(delivery["action"], "deliver", "{delivery}");
    assert_eq!(delivery["messageId"], accepted["message_id"]);
    assert_eq!(delivery["attachments"], serde_json::json!([reference]));
    writer
        .write_all(b"{\"action\":\"poll\",\"waitSecs\":0}\n")
        .await
        .unwrap();
    assert_eq!(read_json_line(&mut reader).await["action"], "timeout");
}
