mod short_sock;
mod write_exe;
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

use axum::http::StatusCode;
use serde_json::Value;

use xmsg::agent::{current_uid, run_agent_server};
use xmsg::agy::{new_agy_store, run_register_server, AgyConfig};
use xmsg::fed::{
    generate_self_signed_ed25519, list_peer, run_fed_listener, FedState, PeerConfig, PeersMap,
    RateLimiter,
};
use xmsg::http::{bind_ucred_unix_listener, build_router, http_request_unix_within, AppState};
use xmsg::mcp::{execute_tool, McpConfig};
use xmsg::pi::new_pi_store;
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
    http_sock: PathBuf,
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
    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = temp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let agent_sock = sock_dir.join("agent.sock");
    let reg_sock = sock_dir.join("register.sock");
    let http_sock = sock_dir.join("http.sock");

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

    let my_uid = current_uid();

    let agy_config = AgyConfig {
        presence_dir: presence_dir.clone(),
        proc_locks_path: proc_locks.clone(),
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };

    let agy_store = new_agy_store();
    let pi_store = new_pi_store();
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (svc_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);

    let mut peers_map = PeersMap::empty();
    for p in peers {
        peers_map.insert(p).unwrap();
    }
    let peers_arc = Arc::new(peers_map);

    let db_path = temp.path().join("xmsg.db");
    let db = Arc::new(Mutex::new(
        rusqlite::Connection::open(&db_path).expect("open db"),
    ));
    {
        let conn = db.lock().unwrap();
        xmsg::storage::init_db(&conn).expect("init db");
    }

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

    let ucred_listener = bind_ucred_unix_listener(&http_sock, my_uid, None).unwrap();
    let router = build_router(app_state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(ucred_listener, router.into_make_service()).await;
    });

    for _ in 0..1500 {
        if std::os::unix::net::UnixStream::connect(&reg_sock).is_ok()
            && std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
            && std::os::unix::net::UnixStream::connect(&http_sock).is_ok()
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
        http_sock,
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
    let session_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": session_id,
        "cwd": format!("/workspace/{name}"),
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
// Oracle 1: Peer B with allow: ["list"] lists A and gets A's sessions, each ref of form <id>@A.
// Mutant: route refuses all => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_1_peer_with_list_allowed() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = a_listener.local_addr().unwrap();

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
            allow: vec!["list".to_string(), "send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec!["genie-expert".to_string()],
        Some(a_listener),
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
            address: a_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["list".to_string(), "send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(b_listener),
        None,
    )
    .await;

    // Create a Claude session and a Svc daemon on Node A
    let (_sock, _rx) = create_claude_session_fixture(
        &node_a.sessions_dir,
        "0199cecf-000a-7000-8000-00000000000a",
        "agent-a",
    );

    let (mut daemon_reader, mut daemon_writer) = connect_svc(&node_a.reg_sock).await;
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
    assert_eq!(reg_resp["status"], "ok");

    // Node B queries local /v1/recipients?node=host-a over http.sock
    let (status, body) = http_request_unix_within(
        &node_b.http_sock,
        "GET",
        "/v1/recipients?node=host-a",
        None,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(status, StatusCode::OK, "Body: {body}");

    let sessions: Vec<Value> =
        serde_json::from_value(serde_json::from_str::<Value>(&body).unwrap()["recipients"].clone())
            .unwrap();
    assert!(
        sessions.len() >= 2,
        "Expected at least 2 sessions from host-a, got {sessions:?}"
    );

    let claude_sess = sessions
        .iter()
        .find(|s| s["address"] == "0199cecf-000a-7000-8000-00000000000a@host-a")
        .expect("0199cecf-000a-7000-8000-00000000000a found, addressable as 0199cecf-000a-7000-8000-00000000000a@host-a");
    assert_eq!(claude_sess["kind"], "instance");
    assert_eq!(claude_sess["node"], "host-a");

    let svc_sess = sessions
        .iter()
        .find(|s| s["address"] == "genie-expert@host-a")
        .expect("svc daemon found, addressable as genie-expert@host-a");
    assert_eq!(svc_sess["kind"], "service");
}

// =============================================================================
// Oracle 2: Peer B without "list" in allow gets 403 op_denied and no entries.
// Mutant: skip the allow check => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_2_peer_without_list_allowed_403() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = a_listener.local_addr().unwrap();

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
            // Only send and reply, NO "list"
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        Some(a_listener),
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
            address: a_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(b_listener),
        None,
    )
    .await;

    // Create session on Node A
    let (_sock, _rx) = create_claude_session_fixture(
        &node_a.sessions_dir,
        "0199cecf-000a-7000-8000-00000000000a",
        "agent-a",
    );

    // Node B queries /v1/recipients?node=host-a. XA5: a node that withholds `list` is
    // reported in the per-node status, not as an error of the whole list.
    let (status, body) = http_request_unix_within(
        &node_b.http_sock,
        "GET",
        "/v1/recipients?node=host-a",
        None,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(status, StatusCode::OK, "Body: {body}");

    let res: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(res["recipients"], serde_json::json!([]), "{res}");
    assert_eq!(res["nodes"][0]["node"], "host-a", "{res}");
    assert_eq!(res["nodes"][0]["status"], "unreachable", "{res}");
    let detail = res["nodes"][0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("host-a") || detail.contains("list operation not allowed"),
        "Detail must name peer or indicate op denied: {detail}"
    );
}

// =============================================================================
// Oracle 3: Peer B with targets = ["svc:genie-expert"] sees only svc:genie-expert, not A's Claude session.
// Mutant: ignore targets on list => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_3_peer_with_targets() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = a_listener.local_addr().unwrap();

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
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: Some(vec!["genie-expert".to_string()]),
            dial: None,
        }],
        creds_a.clone(),
        vec!["genie-expert".to_string()],
        Some(a_listener),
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
            address: a_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(b_listener),
        None,
    )
    .await;

    // Create Claude session AND svc daemon on Node A
    let (_sock, _rx) = create_claude_session_fixture(
        &node_a.sessions_dir,
        "0199cecf-000a-7000-8000-00000000000a",
        "agent-a",
    );

    let (mut daemon_reader, mut daemon_writer) = connect_svc(&node_a.reg_sock).await;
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
    assert_eq!(reg_resp["status"], "ok");

    // Node B queries /v1/recipients?node=host-a
    let (status, body) = http_request_unix_within(
        &node_b.http_sock,
        "GET",
        "/v1/recipients?node=host-a",
        None,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(status, StatusCode::OK, "Body: {body}");

    let sessions: Vec<Value> =
        serde_json::from_value(serde_json::from_str::<Value>(&body).unwrap()["recipients"].clone())
            .unwrap();
    assert_eq!(
        sessions.len(),
        1,
        "Expected exactly 1 filtered session, got: {sessions:?}"
    );

    let sess = &sessions[0];
    assert_eq!(
        sess["address"], "genie-expert@host-a",
        "Expected genie-expert@host-a, got {sess:?}"
    );
}

// =============================================================================
// Oracle 4: No entry carries cwd or pid (assert the key set exactly).
// Mutant: return the local /v1/sessions entries unchanged => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_4_no_cwd_or_pid() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = a_listener.local_addr().unwrap();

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
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec!["genie-expert".to_string()],
        Some(a_listener),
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
            address: a_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(b_listener),
        None,
    )
    .await;

    // Create session on Node A
    let (_sock, _rx) = create_claude_session_fixture(
        &node_a.sessions_dir,
        "0199cecf-000a-7000-8000-00000000000a",
        "agent-a",
    );

    // Check direct /fed/v2/sessions output first
    let (wire_entries, wire_status) = list_peer(&node_b.fed_state, "host-a").await;
    assert_eq!(wire_status.status, "ok", "{wire_status:?}");
    assert!(!wire_entries.is_empty());

    // Check via client route /v1/recipients?node=host-a
    let (status, body) = http_request_unix_within(
        &node_b.http_sock,
        "GET",
        "/v1/recipients?node=host-a",
        None,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(status, StatusCode::OK);

    let val: Value = serde_json::from_str(&body).unwrap();
    let arr = val["recipients"].as_array().expect("array of recipients");
    assert!(!arr.is_empty());

    for entry in arr {
        let obj = entry.as_object().expect("session entry object");

        // Assert forbidden fields are absent
        assert!(
            !obj.contains_key("cwd"),
            "entry must NOT contain cwd: {entry:?}"
        );
        assert!(
            !obj.contains_key("pid"),
            "entry must NOT contain pid: {entry:?}"
        );
        assert!(
            !obj.contains_key("startedAt"),
            "entry must NOT contain startedAt: {entry:?}"
        );
        assert!(
            !obj.contains_key("updatedAt"),
            "entry must NOT contain updatedAt: {entry:?}"
        );
        assert!(
            !obj.contains_key("entrypoint"),
            "entry must NOT contain entrypoint: {entry:?}"
        );
        assert!(
            !obj.contains_key("version"),
            "entry must NOT contain version: {entry:?}"
        );
        assert!(
            !obj.contains_key("registered"),
            "entry must NOT contain registered: {entry:?}"
        );

        // Assert exact key set on client route (A13, A16, XL1, XF3, ac0v.7.7): address, harness,
        // kind, label, label_revision, label_shadowed, label_source, node, registered_at, status,
        // user
        let mut keys: Vec<String> = obj.keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "address",
                "harness",
                "kind",
                "label",
                "label_revision",
                "label_shadowed",
                "label_source",
                "node",
                "registered_at",
                "status",
                "user"
            ],
            "exact key set mismatch on entry: {entry:?}"
        );
    }
}

// =============================================================================
// Oracle 5: MCP list with host set returns remote entries; without host, local list byte-for-byte as before.
// Mutant: ignore host => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_5_mcp_list_host() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = a_listener.local_addr().unwrap();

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
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        Some(a_listener),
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
            address: a_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(b_listener),
        None,
    )
    .await;

    // Node A has 0199cecf-000a-7000-8000-00000000000a
    let (_sock_a, _rx_a) = create_claude_session_fixture(
        &node_a.sessions_dir,
        "0199cecf-000a-7000-8000-00000000000a",
        "agent-a",
    );
    // Node B has 0199cecf-000b-7000-8000-00000000000b
    let (_sock_b, _rx_b) = create_claude_session_fixture(
        &node_b.sessions_dir,
        "0199cecf-000b-7000-8000-00000000000b",
        "agent-b",
    );

    let mcp_cfg = McpConfig {
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        xmsg_url: "http://127.0.0.1:0".to_string(),
        http_sock: Some(node_b.http_sock.clone()),
        agent_sock: node_b.agent_sock.clone(),
        proc_root: node_b._temp.path().join("proc"),
        presence_dir: node_b._temp.path().join("presence"),
        proc_locks_path: node_b._temp.path().join("proc_locks"),
        reply_only: false,
        executor_lifecycle_socket: None,
    };

    let mcp_cfg_clone = mcp_cfg.clone();
    let (remote_call, local_call) = tokio::task::spawn_blocking(move || {
        let client = reqwest::blocking::Client::new();
        let remote = execute_tool(
            &mcp_cfg_clone,
            &client,
            "list",
            &serde_json::json!({ "node": "host-a" }),
        );
        let local = execute_tool(&mcp_cfg_clone, &client, "list", &serde_json::json!({}));
        (remote, local)
    })
    .await
    .unwrap();

    // 1. MCP list with host set to "host-a": must return remote entries (0199cecf-000a-7000-8000-00000000000a@host-a)
    assert_eq!(remote_call["isError"], false);
    let remote_text = remote_call["content"][0]["text"].as_str().unwrap();
    assert!(
        remote_text.contains("0199cecf-000a-7000-8000-00000000000a@host-a"),
        "MCP list with host=host-a must contain 0199cecf-000a-7000-8000-00000000000a@host-a: {remote_text}"
    );
    assert!(
        !remote_text.contains("0199cecf-000b-7000-8000-00000000000b"),
        "MCP list with host=host-a must NOT contain local session 0199cecf-000b-7000-8000-00000000000b: {remote_text}"
    );

    // 2. MCP list without host: must return local entries byte-for-byte identical to local /v1/sessions
    assert_eq!(local_call["isError"], false);
    let local_mcp_text = local_call["content"][0]["text"].as_str().unwrap();

    let (_status, local_direct_text) = http_request_unix_within(
        &node_b.http_sock,
        "GET",
        "/v1/recipients",
        None,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(
        local_mcp_text, local_direct_text,
        "MCP list without node must match local /v1/recipients byte-for-byte"
    );
}

// =============================================================================
// Oracle 6: /fed/v2/sessions from a source outside the peer's from CIDRs is refused.
// Mutant: skip the from check on this route => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_6_source_outside_from_cidr_refused() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = a_listener.local_addr().unwrap();

    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();

    // Node A configures peer Node B with from: ["10.0.0.0/8"] (loopback 127.0.0.1 is outside)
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
            allow: vec!["list".to_string()],
            from: Some(vec!["10.0.0.0/8".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_a.clone(),
        vec![],
        Some(a_listener),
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
            address: a_addr.to_string(),
            pin: Some(creds_a.2.clone()),
            ca: None,
            identities: None,
            allow: vec!["list".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(b_listener),
        None,
    )
    .await;

    // Create session on Node A
    let (_sock, _rx) = create_claude_session_fixture(
        &node_a.sessions_dir,
        "0199cecf-000a-7000-8000-00000000000a",
        "agent-a",
    );

    // Node B connects from 127.0.0.1 to Node A
    let (entries, status) = list_peer(&node_b.fed_state, "host-a").await;
    // A refusal by the peer's rights: the node could not be asked, `unreachable` (A-12).
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(status.status, "unreachable", "{status:?}");
    let detail = status.detail.unwrap_or_default();
    assert!(
        detail.contains("host-a") || detail.contains("CIDR") || detail.contains("denied"),
        "Detail must indicate source CIDR refusal: {detail}"
    );
}

async fn limit_get(node: &FedTestNode, query: &str) -> Value {
    let (status, body) =
        http_request_unix_within(&node.http_sock, "GET", query, None, Duration::from_secs(10))
            .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

async fn limit_fixtures(node: &FedTestNode, count: usize) {
    for index in 0..count {
        let id = format!("0199cecf-000a-7000-8000-{index:012}");
        create_claude_session_fixture(
            &node.sessions_dir,
            &id,
            if index < 3 { "oldest" } else { "other" },
        );
    }
    limit_get(node, "/v1/recipients").await;
    let conn = node.db.lock().unwrap();
    for index in 0..count {
        conn.execute(
            "UPDATE instance_claims SET created_at=?1 WHERE id=?2",
            rusqlite::params![
                1000 + index as i64,
                format!("0199cecf-000a-7000-8000-{index:012}")
            ],
        )
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_limit_local_oracles() {
    let node = create_fed_test_node(
        "local",
        vec![],
        generate_self_signed_ed25519("local").unwrap(),
        vec![],
        None,
        None,
    )
    .await;
    limit_fixtures(&node, 60).await;
    let bounded = limit_get(&node, "/v1/recipients?limit=50").await;
    assert_eq!(
        bounded["recipients"].as_array().unwrap().len(),
        50,
        "default limit"
    );
    assert_eq!(bounded["total"], 60);
    assert_eq!(bounded["truncated"], true);
    let filtered = limit_get(&node, "/v1/recipients?limit=50&name=oldest").await;
    assert_eq!(
        filtered["recipients"].as_array().unwrap().len(),
        3,
        "filter before limit"
    );
    assert_eq!(filtered["total"], 3);
    assert_eq!(filtered["truncated"], false);
    assert_eq!(
        bounded["recipients"][0]["registered_at"], 1059,
        "newest first"
    );
    assert_eq!(
        bounded["recipients"][49]["registered_at"], 1010,
        "oldest dropped"
    );
    let config = McpConfig {
        sessions_dirs: vec![node.sessions_dir.clone()],
        xmsg_url: "http://127.0.0.1:0".into(),
        http_sock: Some(node.http_sock.clone()),
        agent_sock: node.agent_sock.clone(),
        proc_root: node._temp.path().join("proc"),
        presence_dir: node._temp.path().join("presence"),
        proc_locks_path: node._temp.path().join("proc_locks"),
        reply_only: false,
        executor_lifecycle_socket: None,
    };
    let mcp = tokio::task::spawn_blocking(move || {
        let client = reqwest::blocking::Client::new();
        let response = execute_tool(&config, &client, "list", &serde_json::json!({}));
        assert_eq!(response["isError"], false, "{response}");
        for limit in [
            serde_json::json!(0),
            serde_json::json!(501),
            serde_json::json!(1.5),
        ] {
            assert_eq!(
                execute_tool(
                    &config,
                    &client,
                    "list",
                    &serde_json::json!({"limit":limit})
                )["isError"],
                true
            );
        }
        serde_json::from_str::<Value>(response["content"][0]["text"].as_str().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(mcp["recipients"].as_array().unwrap().len(), 50);
    assert_eq!(mcp["total"], 60);
    assert_eq!(mcp["truncated"], true);
    let default_result = limit_get(&node, "/v1/recipients").await;
    assert_eq!(
        default_result["recipients"].as_array().unwrap().len(),
        50,
        "default bounded"
    );
    assert_eq!(
        default_result.as_object().unwrap().len(),
        4,
        "always metadata"
    );
    for limit in [0, 501] {
        let (status, body) = http_request_unix_within(
            &node.http_sock,
            "GET",
            &format!("/v1/recipients?limit={limit}"),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let now = xmsg::storage::now_epoch_secs();
    {
        let conn = node.db.lock().unwrap();
        for index in 0..3 {
            xmsg::storage::mark_live(
                &conn,
                &format!("0199cecf-000b-7000-8000-{index:012}"),
                "claude",
                now - 100 + index,
            )
            .unwrap();
        }
    }
    let inactive = limit_get(&node, "/v1/recipients?status=inactive&limit=2").await;
    assert_eq!(inactive["total"], 3);
    assert_eq!(
        inactive["recipients"][0]["last_seen"],
        now - 98,
        "inactive newest first"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_limit_federation_oracle() {
    let creds_a = generate_self_signed_ed25519("a").unwrap();
    let creds_b = generate_self_signed_ed25519("b").unwrap();
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = |name: &str, listener: &TcpListener, pin: String| PeerConfig {
        observe_labels: false,
        observe_transcript: false,
        observe_public: false,
        observe_public_overrides: false,
        name: name.into(),
        address: listener.local_addr().unwrap().to_string(),
        pin: Some(pin),
        ca: None,
        identities: None,
        allow: vec!["list".into()],
        from: None,
        leaf: false,
        principals: vec![],
        targets: None,
        dial: None,
    };
    let a = create_fed_test_node(
        "a",
        vec![peer("b", &listener_b, creds_b.2.clone())],
        creds_a.clone(),
        vec![],
        Some(listener_a),
        None,
    )
    .await;
    let b = create_fed_test_node(
        "b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "a".into(),
            address: a.fed_addr.to_string(),
            pin: Some(creds_a.2),
            ca: None,
            identities: None,
            allow: vec!["list".into()],
            from: None,
            leaf: false,
            principals: vec![],
            targets: None,
            dial: None,
        }],
        creds_b,
        vec![],
        Some(listener_b),
        None,
    )
    .await;
    limit_fixtures(&a, 40).await;
    limit_fixtures(&b, 40).await;
    let result = limit_get(&a, "/v1/recipients?limit=50").await;
    assert_eq!(
        result["recipients"].as_array().unwrap().len(),
        50,
        "single global federation cap"
    );
    assert_eq!(result["total"], 80, "all nodes aggregated before cap");
    assert_eq!(result["truncated"], true);
    assert_eq!(
        list_peer(&a.fed_state, "b").await.0.len(),
        40,
        "raw peer vector unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observe_only_peer_skipped_in_list_fanout() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let creds_a = generate_self_signed_ed25519("a").unwrap();
    let creds_b = generate_self_signed_ed25519("b").unwrap();
    let creds_obs = generate_self_signed_ed25519("sini.collector").unwrap();
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap().to_string();
    let b_addr = listener_b.local_addr().unwrap().to_string();
    let dials = Arc::new(AtomicUsize::new(0));
    let dials_bg = Arc::clone(&dials);
    let _trap_task = tokio::spawn(async move {
        while trap_listener.accept().await.is_ok() {
            dials_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let peer = |name: &str, address: String, pin: String, allow: Vec<&str>| PeerConfig {
        observe_labels: false,
        observe_transcript: false,
        observe_public: false,
        observe_public_overrides: false,
        name: name.into(),
        address,
        pin: Some(pin),
        ca: None,
        identities: None,
        allow: allow.into_iter().map(String::from).collect(),
        from: None,
        leaf: false,
        principals: vec![],
        targets: None,
        dial: None,
    };

    let a = create_fed_test_node(
        "a",
        vec![
            peer(
                "sini.collector",
                trap_addr,
                creds_obs.2.clone(),
                vec!["observe"],
            ),
            peer("b.observer", b_addr.clone(), creds_obs.2, vec!["observe"]),
            peer("b", b_addr, creds_b.2.clone(), vec!["list"]),
        ],
        creds_a.clone(),
        vec![],
        Some(listener_a),
        None,
    )
    .await;
    let b = create_fed_test_node(
        "b",
        vec![peer("a", a.fed_addr.to_string(), creds_a.2, vec!["list"])],
        creds_b,
        vec![],
        Some(listener_b),
        None,
    )
    .await;
    limit_fixtures(&b, 1).await;

    let result = limit_get(&a, "/v1/recipients").await;
    let nodes = result["nodes"].as_array().unwrap();
    let node_names: Vec<&str> = nodes.iter().filter_map(|n| n["node"].as_str()).collect();
    assert!(
        node_names.contains(&"b"),
        "list-granting peer at shared address must appear: {nodes:?}"
    );
    assert!(
        !node_names.contains(&"sini.collector") && !node_names.contains(&"b.observer"),
        "observe-only peers must not appear in nodes: {nodes:?}"
    );
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "observe-only peer must not be dialled"
    );
}
