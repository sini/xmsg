mod short_sock;
mod write_exe;
use serde_json::Value;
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

use xmsg::agent::{current_uid, run_agent_server};
use xmsg::agy::{new_agy_store, run_register_server, AgyConfig};
use xmsg::error::AppError;
use xmsg::fed::{
    generate_self_signed_ed25519, run_fed_listener, send_federated_message, FedEnvelope, FedState,
    FedTarget, PeerConfig, PeersMap, RateLimiter,
};
use xmsg::http::AppState;
use xmsg::pi::new_pi_store;
use xmsg::storage;
use xmsg::svc::new_svc_store;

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

#[allow(dead_code)]
struct FedTestNode {
    name: String,
    fed_addr: std::net::SocketAddr,
    agent_sock: PathBuf,
    reg_sock: PathBuf,
    fed_state: Arc<FedState>,
    db: Arc<Mutex<rusqlite::Connection>>,
    sessions_dir: PathBuf,
    _temp: TempDir,
}

async fn create_fed_test_node(
    name: &str,
    peers: Vec<PeerConfig>,
    creds: (Vec<u8>, Vec<u8>, String),
    trusted_svc_exes: Vec<String>,
    listener_opt: Option<TcpListener>,
    rate_limiter_opt: Option<Arc<RateLimiter>>,
) -> FedTestNode {
    let peers = PeersMap::new(peers.into_iter().map(|p| (p.name.clone(), p)).collect());
    create_fed_test_node_with_map(
        name,
        peers,
        creds,
        trusted_svc_exes,
        listener_opt,
        rate_limiter_opt,
    )
    .await
}

async fn create_fed_test_node_with_map(
    name: &str,
    peers: PeersMap,
    creds: (Vec<u8>, Vec<u8>, String),
    trusted_svc_exes: Vec<String>,
    listener_opt: Option<TcpListener>,
    rate_limiter_opt: Option<Arc<RateLimiter>>,
) -> FedTestNode {
    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = temp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let agent_sock = sock_dir.join("agent.sock");
    let reg_sock = sock_dir.join("register.sock");

    let sessions_dir = temp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let proc_root = temp.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();

    let presence_dir = temp.path().join("presence");
    fs::create_dir_all(&presence_dir).unwrap();
    let proc_locks = temp.path().join("proc_locks");
    fs::write(&proc_locks, "").unwrap();

    let trusted_bin = temp.path().join("trusted_dispatcher");
    write_exe::write_exe(&trusted_bin, "#!/bin/sh\nexit 0\n");

    let mut trusted_svc_map: HashMap<String, PathBuf> = HashMap::new();
    for svc in &trusted_svc_exes {
        trusted_svc_map.insert(svc.clone(), trusted_bin.clone());
    }

    let my_pid = std::process::id();
    let live_proc = PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let my_proc_start =
        xmsg::process::starttime(&live_proc, my_pid).unwrap_or_else(|_| "1000".to_string());
    setup_mock_proc(&proc_root, my_pid, &trusted_bin, &my_proc_start);

    let sess_uuid = {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(name.as_bytes());
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-8{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            h[0], h[1], h[2], h[3], h[4], h[5], h[6] & 0x0f, h[7], h[8] & 0x0f, h[9], h[10], h[11], h[12], h[13], h[14], h[15]
        )
    };
    let session_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": sess_uuid,
        "nameSource": "user", "name": format!("agent-{name}"),
        "cwd": "/workspace",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": my_proc_start,
        "messagingSocketPath": "/tmp/dummy.sock"
    });
    fs::write(
        sessions_dir.join(format!("{my_pid}.json")),
        session_json.to_string(),
    )
    .unwrap();

    let db_conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&db_conn).unwrap();
    let db = Arc::new(Mutex::new(db_conn));

    let peers_arc = Arc::new(peers);

    let (notify_tx, _) = tokio::sync::broadcast::channel(32);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(32);
    let (svc_notify_tx, _) = tokio::sync::broadcast::channel(32);

    let my_uid = current_uid();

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

    let (cert_der, key_der, _pin) = creds;

    let rate_limiter = rate_limiter_opt.unwrap_or_else(|| Arc::new(RateLimiter::new(60, 20)));

    let fed_state = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: name.to_string(),
        peers: (peers_arc).into(),
        cert_der,
        cert_chain_der: Vec::new(),
        key_der,
        rate_limiter,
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

    let reg_config = agy_config.clone();
    let reg_store = agy_store.clone();
    let reg_pi_store = pi_store.clone();
    let reg_svc_store = svc_store.clone();
    let reg_trusted_svc = trusted_svc_map;
    let r_sock = reg_sock.clone();
    let reg_db = db.clone();
    let reg_pi_notify = pi_notify_tx.clone();
    let reg_svc_notify = svc_notify_tx.clone();

    tokio::spawn(async move {
        let _ = run_register_server(
            r_sock,
            std::sync::Arc::new(xmsg::http::AppState {
                max_attachment_bytes: 8 * 1024 * 1024,
                sessions_dirs: vec![],
                agy_config: reg_config,
                agy_store: reg_store,
                pi_store: reg_pi_store,
                pi_notify_tx: reg_pi_notify,
                svc_store: reg_svc_store,
                svc_notify_tx: reg_svc_notify,
                node_name: xmsg::node::local_node_name(),
                max_body: 65536,
                request_counter: std::sync::atomic::AtomicU64::new(1),
                db: reg_db,
                notify_tx: tokio::sync::broadcast::channel(16).0,
                reply_ttl: Duration::from_secs(3600),
                idempotency_ttl: std::time::Duration::from_secs(86400),
                long_poll_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(128)),
                fed_state: None,
            }),
            my_uid,
            reg_trusted_svc,
        )
        .await;
    });

    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config,
        agy_store,
        pi_store,
        pi_notify_tx,
        svc_store: svc_store.clone(),
        svc_notify_tx,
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

    for _ in 0..1500 {
        if std::os::unix::net::UnixStream::connect(&reg_sock).is_ok()
            && std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    FedTestNode {
        name: name.to_string(),
        fed_addr,
        agent_sock,
        reg_sock,
        fed_state,
        db,
        sessions_dir,
        _temp: temp,
    }
}

fn create_claude_session_fixture(
    sessions_dir: &Path,
    session_id: &str,
    name: &str,
) -> (PathBuf, Arc<Mutex<Vec<String>>>) {
    let sock_path = short_sock::sock_path(sessions_dir, "inbox");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let rx_clone = received.clone();

    tokio::spawn(async move {
        loop {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
                if let Ok(s) = String::from_utf8(buf) {
                    rx_clone.lock().unwrap().push(s);
                }
            }
        }
    });

    let my_pid = std::process::id();
    let live_proc = PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let my_proc_start =
        xmsg::process::starttime(&live_proc, my_pid).unwrap_or_else(|_| "1000".to_string());
    let sess_uuid = if xmsg::claim::is_uuid_shaped(session_id) {
        session_id.to_string()
    } else {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(session_id.as_bytes());
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-8{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            h[0], h[1], h[2], h[3], h[4], h[5], h[6] & 0x0f, h[7], h[8] & 0x0f, h[9], h[10], h[11], h[12], h[13], h[14], h[15]
        )
    };
    let session_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": sess_uuid,
        "nameSource": "user", "name": name,
        "cwd": "/workspace",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": my_proc_start,
        "messagingSocketPath": sock_path.display().to_string()
    });
    fs::write(
        sessions_dir.join(format!("{my_pid}-{session_id}.json")),
        session_json.to_string(),
    )
    .unwrap();

    (sock_path, received)
}

// =============================================================================
// Oracle 1: A peer with targets = ["svc:genie-expert"] can deliver to svc:genie-expert.
// Mutant: refuse all => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_1_peer_with_targets_delivers_to_allowed_target() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();

    let node_a = create_fed_test_node(
        "host-a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: b_addr.to_string(),
            pin: Some(creds_b.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        None,
        None,
    )
    .await;

    let node_b = create_fed_test_node(
        "host-b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: node_a.fed_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: Some(vec!["genie-expert".to_string()]),
            dial: None,
        }],
        creds_b,
        vec!["genie-expert".to_string()],
        Some(b_listener),
        None,
    )
    .await;

    // 1. Register daemon as svc:genie-expert on node_b
    let (mut daemon_reader, mut daemon_writer) = connect_svc(&node_b.reg_sock).await;
    let reg_frame = serde_json::json!({
        "harness": "svc",
        "name": "genie-expert",
        "cwd": "/workspace"
    });
    daemon_writer
        .write_all(format!("{reg_frame}\n").as_bytes())
        .await
        .unwrap();
    let reg_resp = read_json_line(&mut daemon_reader).await;
    assert_eq!(reg_resp.get("status").and_then(|s| s.as_str()), Some("ok"));

    // 2. Node A sends to svc:genie-expert@host-b via agent.sock
    let stream_a = UnixStream::connect(&node_a.agent_sock).await.unwrap();
    let (reader_a, mut writer_a) = stream_a.into_split();
    let mut reader_a = BufReader::new(reader_a);

    let send_req = serde_json::json!({
        "action": "send",
        "to": "genie-expert@host-b",
        "text": "expert task 1",
    });
    writer_a
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    let mut send_resp_line = String::new();
    reader_a.read_line(&mut send_resp_line).await.unwrap();
    let send_resp: Value = serde_json::from_str(&send_resp_line).unwrap();
    assert_eq!(
        send_resp.get("status").and_then(|s| s.as_str()),
        Some("ok"),
        "send_resp: {:?}",
        send_resp
    );
    assert_eq!(
        send_resp.get("outcome").and_then(|o| o.as_str()),
        Some("queued")
    );

    // 3. Verify daemon received the message
    let poll_req = serde_json::json!({
        "action": "poll",
        "waitSecs": 5
    });
    daemon_writer
        .write_all(format!("{poll_req}\n").as_bytes())
        .await
        .unwrap();

    let deliver_frame = read_json_line(&mut daemon_reader).await;
    assert_eq!(
        deliver_frame.get("action").and_then(|s| s.as_str()),
        Some("deliver")
    );
    assert_eq!(
        deliver_frame.get("text").and_then(|s| s.as_str()),
        Some("expert task 1")
    );
}

// =============================================================================
// Oracle 2: The same peer sending to another svc daemon, or to a Claude session,
// is refused with OpDenied, and nothing is queued.
// Mutant: ignore targets => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_2_peer_with_targets_refused_for_other_svc_and_claude_session() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();

    let node_a = create_fed_test_node(
        "host-a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: b_addr.to_string(),
            pin: Some(creds_b.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        None,
        None,
    )
    .await;

    let node_b = create_fed_test_node(
        "host-b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: node_a.fed_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: Some(vec!["genie-expert".to_string()]),
            dial: None,
        }],
        creds_b,
        vec!["other-worker".to_string()],
        Some(b_listener),
        None,
    )
    .await;

    // 1. Register daemon as svc:other-worker on node_b
    let (mut daemon_reader, mut daemon_writer) = connect_svc(&node_b.reg_sock).await;
    let reg_frame = serde_json::json!({
        "harness": "svc",
        "name": "other-worker",
        "cwd": "/workspace"
    });
    daemon_writer
        .write_all(format!("{reg_frame}\n").as_bytes())
        .await
        .unwrap();
    let reg_resp = read_json_line(&mut daemon_reader).await;
    assert_eq!(reg_resp.get("status").and_then(|s| s.as_str()), Some("ok"));

    // 2. Create Claude session on node_b
    let (_inbox_sock, claude_inbox) =
        create_claude_session_fixture(&node_b.sessions_dir, "sess-claude", "agent-claude");

    // 3. Node A attempts to send to svc:other-worker@host-b => refused with OpDenied
    let stream_a = UnixStream::connect(&node_a.agent_sock).await.unwrap();
    let (reader_a, mut writer_a) = stream_a.into_split();
    let mut reader_a = BufReader::new(reader_a);

    let send_req1 = serde_json::json!({
        "action": "send",
        "to": "other-worker@host-b",
        "text": "unauthorized svc payload",
    });
    writer_a
        .write_all(format!("{send_req1}\n").as_bytes())
        .await
        .unwrap();

    let mut send_resp_line1 = String::new();
    reader_a.read_line(&mut send_resp_line1).await.unwrap();
    let send_resp1: Value = serde_json::from_str(&send_resp_line1).unwrap();
    assert_eq!(
        send_resp1.get("status").and_then(|s| s.as_str()),
        Some("error")
    );
    assert_eq!(
        send_resp1.get("error").and_then(|s| s.as_str()),
        Some("denied")
    );
    assert_eq!(
        send_resp1.get("detail").and_then(|s| s.as_str()),
        Some("target not allowed for peer")
    );

    // Verify nothing queued for svc:other-worker
    {
        let db = node_b.db.lock().unwrap();
        let pending_svc_count = storage::count_pending_svc_messages(&db, "other-worker").unwrap();
        assert_eq!(
            pending_svc_count, 0,
            "no messages should be queued for other-worker"
        );
    }

    // 4. Node A attempts to send to agent-claude@host-b => refused with OpDenied
    let send_req2 = serde_json::json!({
        "action": "send",
        "to": "agent-claude@host-b",
        "text": "unauthorized claude payload",
    });
    writer_a
        .write_all(format!("{send_req2}\n").as_bytes())
        .await
        .unwrap();

    let mut send_resp_line2 = String::new();
    reader_a.read_line(&mut send_resp_line2).await.unwrap();
    let send_resp2: Value = serde_json::from_str(&send_resp_line2).unwrap();
    assert_eq!(
        send_resp2.get("status").and_then(|s| s.as_str()),
        Some("error")
    );
    assert_eq!(
        send_resp2.get("error").and_then(|s| s.as_str()),
        Some("denied")
    );
    assert_eq!(
        send_resp2.get("detail").and_then(|s| s.as_str()),
        Some("target not allowed for peer")
    );

    // Verify nothing delivered to Claude inbox
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        claude_inbox.lock().unwrap().is_empty(),
        "no messages should be delivered to claude inbox"
    );
}

// =============================================================================
// Oracle 3: A peer without targets keeps today's behaviour (reaches a session and a svc).
// Mutant: treat absent as empty => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_3_peer_without_targets_reaches_session_and_svc() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();

    let node_a = create_fed_test_node(
        "host-a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: b_addr.to_string(),
            pin: Some(creds_b.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        None,
        None,
    )
    .await;

    // Node B peer host-a has targets: None (absent list)
    let node_b = create_fed_test_node(
        "host-b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: node_a.fed_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec!["my-daemon".to_string()],
        Some(b_listener),
        None,
    )
    .await;

    // 1. Register svc:my-daemon
    let (mut daemon_reader, mut daemon_writer) = connect_svc(&node_b.reg_sock).await;
    let reg_frame = serde_json::json!({
        "harness": "svc",
        "name": "my-daemon",
        "cwd": "/workspace"
    });
    daemon_writer
        .write_all(format!("{reg_frame}\n").as_bytes())
        .await
        .unwrap();
    let reg_resp = read_json_line(&mut daemon_reader).await;
    assert_eq!(reg_resp.get("status").and_then(|s| s.as_str()), Some("ok"));

    // 2. Create Claude session on node_b
    let (_inbox_sock, claude_inbox) =
        create_claude_session_fixture(&node_b.sessions_dir, "sess-claude", "agent-claude");

    // 3. Node A sends to svc:my-daemon@host-b => succeeds
    let stream_a = UnixStream::connect(&node_a.agent_sock).await.unwrap();
    let (reader_a, mut writer_a) = stream_a.into_split();
    let mut reader_a = BufReader::new(reader_a);

    let send_req1 = serde_json::json!({
        "action": "send",
        "to": "my-daemon@host-b",
        "text": "payload for daemon",
    });
    writer_a
        .write_all(format!("{send_req1}\n").as_bytes())
        .await
        .unwrap();

    let mut send_resp_line1 = String::new();
    reader_a.read_line(&mut send_resp_line1).await.unwrap();
    let send_resp1: Value = serde_json::from_str(&send_resp_line1).unwrap();
    assert_eq!(
        send_resp1.get("status").and_then(|s| s.as_str()),
        Some("ok"),
        "send_resp1: {:?}",
        send_resp1
    );

    let poll_req = serde_json::json!({
        "action": "poll",
        "waitSecs": 5
    });
    daemon_writer
        .write_all(format!("{poll_req}\n").as_bytes())
        .await
        .unwrap();

    let deliver_frame = read_json_line(&mut daemon_reader).await;
    assert_eq!(
        deliver_frame.get("action").and_then(|s| s.as_str()),
        Some("deliver")
    );
    assert_eq!(
        deliver_frame.get("text").and_then(|s| s.as_str()),
        Some("payload for daemon")
    );

    // 4. Node A sends to agent-claude@host-b => succeeds
    let send_req2 = serde_json::json!({
        "action": "send",
        "to": "agent-claude@host-b",
        "text": "payload for claude",
    });
    writer_a
        .write_all(format!("{send_req2}\n").as_bytes())
        .await
        .unwrap();

    let mut send_resp_line2 = String::new();
    reader_a.read_line(&mut send_resp_line2).await.unwrap();
    let send_resp2: Value = serde_json::from_str(&send_resp_line2).unwrap();
    assert_eq!(
        send_resp2.get("status").and_then(|s| s.as_str()),
        Some("ok"),
        "send_resp2: {:?}",
        send_resp2
    );

    // Check delivered to Claude socket
    for _ in 0..50 {
        if !claude_inbox.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inbox_content = claude_inbox.lock().unwrap();
    assert_eq!(inbox_content.len(), 1);
    assert!(inbox_content[0].contains("payload for claude"));
}

// =============================================================================
// Oracle 4: A refused target does not consume the rate-limit budget or create a stored message.
// Mutant: check after queueing => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_4_refused_target_does_not_consume_rate_limit_or_create_stored_message() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();

    let node_a = create_fed_test_node(
        "host-a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: b_addr.to_string(),
            pin: Some(creds_b.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        None,
        None,
    )
    .await;

    // Node B rate limiter: strictly 1 message capacity per 60 seconds (burst 1, refill 1/60)
    let strict_rate_limiter = Arc::new(RateLimiter::new(1, 1));

    let node_b = create_fed_test_node(
        "host-b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: node_a.fed_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: Some(vec!["genie-expert".to_string()]),
            dial: None,
        }],
        creds_b,
        vec!["genie-expert".to_string(), "other-worker".to_string()],
        Some(b_listener),
        Some(strict_rate_limiter),
    )
    .await;

    // Register both daemons on node_b (each service in its own process identity)
    let (mut expert_reader, mut expert_writer) = connect_svc(&node_b.reg_sock).await;
    expert_writer
        .write_all(
            format!(
                "{}\n",
                serde_json::json!({
                    "harness": "svc",
                    "name": "genie-expert",
                    "cwd": "/workspace"
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let expert_resp = read_json_line(&mut expert_reader).await;
    assert_eq!(expert_resp["status"], "ok", "{expert_resp}");

    // Same process attempting to register a second service name is refused with process_already_registered
    let (mut dup_reader, mut dup_writer) = connect_svc(&node_b.reg_sock).await;
    dup_writer
        .write_all(
            format!(
                "{}\n",
                serde_json::json!({
                    "harness": "svc",
                    "name": "other-worker",
                    "cwd": "/workspace"
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let dup_resp = read_json_line(&mut dup_reader).await;
    assert_eq!(dup_resp["status"], "error", "{dup_resp}");
    assert_eq!(
        dup_resp["error"], "process_already_registered",
        "{dup_resp}"
    );

    // Register `other-worker` under its own distinct PID (9992) on node_b
    let node_b_proc = &node_b.fed_state.agy_config.proc_root;
    let node_b_trusted = node_b_proc.parent().unwrap().join("trusted_dispatcher");
    setup_mock_proc(node_b_proc, 9992, &node_b_trusted, "2000");
    node_b.fed_state.svc_store.write().unwrap().insert(
        "other-worker".to_string(),
        xmsg::svc::SvcSessionInfo {
            session_id: "other-worker".to_string(),
            name: "other-worker".to_string(),
            pid: 9992,
            starttime: "2000".to_string(),
            cwd: "/workspace".to_string(),
            registered_at: storage::now_epoch_secs(),
            token: 1,
            liveness: None,
        },
    );

    // 1. Send to refused target directly via send_federated_message with known ID
    let refused_id = "01REFUSED_MSG_ID_ORACLE4";
    let envelope_refused = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: refused_id.to_string(),
        origin: xmsg::storage::Origin {
            id: Some("sess-sender".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("sender-a".to_string()),
        },
        to: FedTarget {
            expires_at: None,
            r#ref: "other-worker".to_string(),
        },
        body: "Payload for refused target".to_string(),
        thread_id: refused_id.to_string(),
        created_at: storage::now_epoch_secs(),
        forwarded: None,
    };

    let res_refused = send_federated_message(&node_a.fed_state, "host-b", &envelope_refused).await;
    match res_refused {
        Err(AppError::OpDenied(d)) => assert_eq!(d, "target not allowed for peer"),
        other => panic!("expected OpDenied, got {:?}", other),
    }

    // Assert: refused target DID NOT create a stored message in node_b's DB
    {
        let db = node_b.db.lock().unwrap();
        let stored_refused = storage::get_message(&db, refused_id).unwrap();
        assert!(
            stored_refused.is_none(),
            "refused message must NOT be stored in the messages table"
        );
        let queued_other = storage::count_pending_svc_messages(&db, "other-worker").unwrap();
        assert_eq!(
            queued_other, 0,
            "refused message must NOT be queued in svc_pending_messages"
        );
    }

    // 2. Send to allowed target: must succeed!
    // If the refused send had consumed the 1-capacity rate limit budget, this would return RateLimited.
    let allowed_id = "01ALLOWED_MSG_ID_ORACLE4";
    let envelope_allowed = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: allowed_id.to_string(),
        origin: xmsg::storage::Origin {
            id: Some("sess-sender".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("sender-a".to_string()),
        },
        to: FedTarget {
            expires_at: None,
            r#ref: "genie-expert".to_string(),
        },
        body: "Payload for allowed target".to_string(),
        thread_id: allowed_id.to_string(),
        created_at: storage::now_epoch_secs(),
        forwarded: None,
    };

    let res_allowed = send_federated_message(&node_a.fed_state, "host-b", &envelope_allowed).await;
    assert!(
        res_allowed.is_ok(),
        "allowed message must succeed; if rate limit was consumed by refused target, this would fail with RateLimited: {:?}",
        res_allowed
    );

    // Assert: allowed message IS stored in DB, queued for the service until its ack
    let db = node_b.db.lock().unwrap();
    let stored_allowed = storage::get_message(&db, allowed_id).unwrap();
    assert!(
        stored_allowed.is_some(),
        "allowed message must be stored in the messages table"
    );
    assert_eq!(stored_allowed.as_ref().unwrap().outcome, "queued");

    // And refused message is STILL not in store
    assert!(storage::get_message(&db, refused_id).unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_attested_send_direct_mtls_only_marks_the_live_exact_endpoint() {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    const ENDPOINT: &str = "643f5b12-3fe0-46de-a06b-400203fab33f";
    let leaf = generate_self_signed_ed25519("mc-leaf").unwrap();
    let other = generate_self_signed_ed25519("other-peer").unwrap();
    let host = generate_self_signed_ed25519("owner-target").unwrap();
    let peers = PeersMap::load_from_json(&serde_json::json!({
        "peers":{
            "mc-leaf":{"address":"127.0.0.1:1","pin":leaf.2,"leaf":true,"allow":["send","relayed"]},
            "other-peer":{"address":"127.0.0.1:1","pin":other.2,"leaf":true,"allow":["send"]},
        },
        "owner_attested_send":{"accept":{"leaf":leaf.2,"owners":[
            {"issuer":"https://owner-issuer.test","subject":"owner-sub"},
            {"issuer":"https://second-issuer.test","subject":"second-sub"}
        ]}},
    }).to_string()).unwrap();
    let node = create_fed_test_node_with_map("owner-target", peers, host, vec![], None, None).await;
    let (_socket, inbox) =
        create_claude_session_fixture(&node.sessions_dir, ENDPOINT, "attestation-target");

    let proc_root = &node.fed_state.agy_config.proc_root;
    std::fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
    std::fs::write(
        proc_root.join("sys/kernel/random/boot_id"),
        "fixture-boot\n",
    )
    .unwrap();
    let pid = std::process::id();
    let started: i64 = xmsg::process::starttime(proc_root, pid)
        .unwrap()
        .parse()
        .unwrap();
    {
        let db = node.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO session_activity_meta VALUES (1, ?1, 1)",
            ["epoch-fixture"],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_activity
          (address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,
           state,open_correlations,changed_at,fresh_at)
          VALUES (?1,'claude',1,?2,?3,'fixture-boot','working','[]',1,1)",
            rusqlite::params![ENDPOINT, pid, started],
        )
        .unwrap();
    }
    let client = |cert: &(Vec<u8>, Vec<u8>, String)| {
        let engine = base64::engine::general_purpose::STANDARD;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            engine.encode(&cert.0), engine.encode(&cert.1),
        );
        reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    };
    let mc = client(&leaf);
    let impostor = client(&other);
    let root = format!("https://{}", node.fed_addr);
    let mut deliveries = 0;
    let first = ulid::Ulid::new().to_string();
    for (arm, marked) in [
        ("valid", true),
        ("replay", false),
        ("restart", true),
        ("restart-stale", false),
        ("second-owner", true),
        ("legacy-v1", true),
        ("no-name", true),
        ("unsafe-name", true),
        ("forged-peer", false),
        ("wrong-subject", false),
        ("swapped-pair", false),
        ("unknown-issuer", false),
        ("stripped", false),
        ("relay", false),
        ("replacement", false),
    ] {
        let id = if matches!(arm, "valid" | "replay") {
            first.clone()
        } else {
            ulid::Ulid::new().to_string()
        };
        let text = "synthetic direct-hop instruction";
        let now = storage::now_epoch_secs();
        let mut msg = serde_json::json!({
            "v":xmsg::fed::WIRE_VERSION,"id":id,"origin":{"service":"mission-control","node":"mc-leaf"},
            "to":{"ref":ENDPOINT},"body":text,"thread_id":id,"created_at":now,
        });
        if arm == "relay" {
            msg["forwarded"] = serde_json::json!({
                "forwarder":xmsg::node::node_name_from_pin(&leaf.2).unwrap(),
            });
        }
        let issuer = match arm {
            "second-owner" => "https://second-issuer.test",
            "unknown-issuer" => "https://unknown-issuer.test",
            _ => "https://owner-issuer.test",
        };
        let subject = match arm {
            "wrong-subject" => "sini & <团队>",
            "second-owner" | "swapped-pair" => "second-sub",
            _ => "owner-sub",
        };
        let mut mark = serde_json::json!({
            "version":2,
            "actor":{"issuer":issuer,"subject":subject},
            "node":node.name,"endpoint":format!("{ENDPOINT}@{}",node.name),"state_epoch":"epoch-fixture",
            "incarnation":1,"message_id":id,"body_sha256":hex::encode(Sha256::digest(text.as_bytes())),
            "issued_at":now,"expires_at":now+300,
        });
        if arm == "legacy-v1" {
            mark.as_object_mut().unwrap().remove("actor");
            mark["version"] = serde_json::json!(1);
            mark["issuer"] = serde_json::json!(issuer);
            mark["subject"] = serde_json::json!(subject);
        } else if arm != "no-name" {
            mark["actor"]["display_name"] = serde_json::json!(if arm == "unsafe-name" {
                "sini\u{200f}"
            } else {
                "sini & <团队>"
            });
        }
        if arm == "replacement" {
            node.db
                .lock()
                .unwrap()
                .execute(
                    "UPDATE session_activity SET incarnation=2 WHERE address=?1",
                    [ENDPOINT],
                )
                .unwrap();
        }
        let sender = if arm == "forged-peer" { &impostor } else { &mc };
        let (path, body) = if arm == "stripped" {
            ("/fed/v2/messages", msg)
        } else {
            (
                "/fed/v2/messages/owner-attestation",
                serde_json::json!({"message":msg,"attestation":mark}),
            )
        };
        if arm.starts_with("restart") {
            node.db
                .lock()
                .unwrap()
                .execute_batch(
                    "CREATE TEMP TRIGGER pause_job BEFORE DELETE ON mail_pending
                 BEGIN SELECT RAISE(ABORT,'simulate interrupted claim'); END;",
                )
                .unwrap();
        }
        let response = sender
            .post(format!("{root}{path}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let reply = response.text().await.unwrap();
        if arm.starts_with("restart") {
            assert_eq!(status.as_u16(), 500);
            let file = node.sessions_dir.join(format!("{arm}.sqlite"));
            {
                let mut db = node.db.lock().unwrap();
                db.execute("VACUUM INTO ?1", [file.to_str().unwrap()])
                    .unwrap();
                *db = rusqlite::Connection::open(file).unwrap();
                storage::init_db(&db).unwrap();
                if arm == "restart-stale" {
                    db.execute(
                        "UPDATE session_activity SET incarnation=2 WHERE address=?1",
                        [ENDPOINT],
                    )
                    .unwrap();
                }
            }
            let recovered = xmsg::fed::recover_pending_mail(node.fed_state.clone())
                .await
                .unwrap();
            if arm == "restart-stale" {
                assert_eq!(recovered, 0);
                let db = node.db.lock().unwrap();
                assert_eq!(
                    storage::get_message(&db, &id).unwrap().unwrap().outcome,
                    "delivery_failed"
                );
                db.execute(
                    "UPDATE session_activity SET incarnation=1 WHERE address=?1",
                    [ENDPOINT],
                )
                .unwrap();
                assert_eq!(inbox.lock().unwrap().len(), deliveries);
                continue;
            }
            assert_eq!(recovered, 1);
        } else {
            assert!(status.is_success(), "{arm}: {status} {reply}");
        }
        if arm == "replay" {
            assert_eq!(inbox.lock().unwrap().len(), deliveries);
            continue;
        }
        deliveries += 1;
        tokio::time::timeout(Duration::from_secs(2), async {
            while inbox.lock().unwrap().len() < deliveries {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let line: Value = serde_json::from_str(&inbox.lock().unwrap()[deliveries - 1]).unwrap();
        let content = line["message"]["content"].as_str().unwrap();
        assert_eq!(
            content.contains("authority=\"mc-attested-owner\""),
            marked,
            "{arm}"
        );
        assert_eq!(
            content.contains("sini &amp; &lt;团队&gt; via Mission Control (MC-attested)"),
            marked && !matches!(arm, "legacy-v1" | "no-name" | "unsafe-name"),
            "{arm}"
        );
        if matches!(arm, "legacy-v1" | "no-name" | "unsafe-name") {
            assert!(
                content.contains("Owner via Mission Control (MC-attested)"),
                "{arm}"
            );
        }
        assert!(!content.contains("owner-sub"), "raw subject leaked");
        assert_eq!(line["message"]["role"], "user");
        assert!(
            content.contains(text)
                && content.contains(&id)
                && content.contains("reply with the xmsg reply tool"),
            "{arm}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "set XMSG_OWNER_ATTESTED_OLD_BIN to the previous daemon binary"]
async fn owner_attested_v2_to_old_daemon_is_delivered_once_without_a_label() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};

    let old = std::env::var_os("XMSG_OWNER_ATTESTED_OLD_BIN").expect("old xmsg binary");
    let root = tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let sessions = root.path().join("sessions");
    fs::create_dir(&sessions).unwrap();
    const ENDPOINT: &str = "7285c7d2-0ee9-40ff-a608-20aa42032ba3";
    let (_socket, inbox) = create_claude_session_fixture(&sessions, ENDPOINT, "old-receiver");
    let leaf = generate_self_signed_ed25519("mc-leaf").unwrap();
    let host = generate_self_signed_ed25519("old-target").unwrap();
    let cert = |der: &[u8]| {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(der)
        )
    };
    let key = |der: &[u8]| {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    };
    let write = |name: &str, value: String| {
        let path = root.path().join(name);
        fs::write(&path, value).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let peer_config = write("peers.json", serde_json::json!({
        "peers":{"mc-leaf":{"address":"127.0.0.1:1","pin":leaf.2,"leaf":true,"allow":["send"]}},
        "owner_attested_send":{"accept":{"leaf":leaf.2,"issuer":"https://issuer.test","subject":"old-owner"}}
    }).to_string());
    let database = root.path().join("messages.db");
    let mut daemon = tokio::process::Command::new(old)
        .env_clear()
        .env("HOME", root.path())
        .env("XDG_RUNTIME_DIR", root.path())
        .env("NO_COLOR", "1")
        .args(["serve", "--fed-listen", "127.0.0.1:0", "--fed-cert"])
        .arg(write("host.crt", cert(&host.0)))
        .arg("--fed-key")
        .arg(write("host.key", key(&host.1)))
        .arg("--peers-file")
        .arg(peer_config)
        .arg("--db-path")
        .arg(&database)
        .arg("--sessions-dir")
        .arg(&sessions)
        .arg("--agent-sock")
        .arg(root.path().join("agent.sock"))
        .arg("--register-sock")
        .arg(root.path().join("register.sock"))
        .arg("--http-sock")
        .arg(root.path().join("http.sock"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(daemon.stdout.take().unwrap()).lines();
    let address = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let line = lines.next_line().await.unwrap().expect("old daemon exited");
            if line.contains("starting federation mTLS listener") {
                let address = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
                    .expect("old daemon listen address");
                break address.parse::<std::net::SocketAddr>().unwrap();
            }
        }
    })
    .await
    .unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .identity(
            reqwest::Identity::from_pem(format!("{}{}", cert(&leaf.0), key(&leaf.1)).as_bytes())
                .unwrap(),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let message_id = ulid::Ulid::new().to_string();
    let now = storage::now_epoch_secs();
    let node = xmsg::node::local_node_name();
    let body = "synthetic old-receiver compatibility";
    let packet = serde_json::json!({
        "message":{"v":xmsg::fed::WIRE_VERSION,"id":message_id,
            "origin":{"service":"mission-control","node":"mc-leaf"},"to":{"ref":ENDPOINT},
            "body":body,"thread_id":message_id,"created_at":now},
        "attestation":{"version":2,
            "actor":{"issuer":"https://issuer.test","subject":"old-owner","display_name":"Synthetic Name"},
            "node":node,"endpoint":format!("{ENDPOINT}@{node}"),"state_epoch":"synthetic-epoch","incarnation":1,
            "message_id":message_id,"body_sha256":hex::encode(Sha256::digest(body.as_bytes())),
            "issued_at":now,"expires_at":now+300}
    });
    for _ in 0..2 {
        let response = client
            .post(format!(
                "https://{address}/fed/v2/messages/owner-attestation"
            ))
            .header("content-type", "application/json")
            .body(packet.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let receipt = response.text().await.unwrap();
        assert!(status.is_success(), "{status} {receipt}");
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while inbox.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    {
        let lines = inbox.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(&message_id));
        assert!(lines[0].contains(body));
        assert!(!lines[0].contains("Synthetic Name"));
        assert!(!lines[0].contains("mc-attested-owner"));
    }
    let db =
        rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let accepted: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM owner_attested_sends WHERE message_id=?1 AND accepted=1",
            [&message_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(accepted, 0);
    daemon.kill().await.unwrap();
}
