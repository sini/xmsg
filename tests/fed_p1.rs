mod agy_env;
mod short_sock;
#[path = "support/spawn.rs"]
mod spawn;
#[cfg(feature = "mail-grpc")]
#[path = "support/teams_handback.rs"]
mod teams_handback;
mod write_exe;
use agy_env::ScrubAgyEnv;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use rustls::pki_types::ServerName;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::broadcast;

use xmsg::agent::run_agent_server;
use xmsg::agy::{flush_agy_queue, new_agy_store, AgyConfig, AgyCredentials, AgySessionInfo};
use xmsg::fed::{
    generate_self_signed_ed25519, generate_self_signed_ed25519_pem, make_tls_connector,
    run_fed_listener, send_federated_message, send_federated_reply, FedEnvelope, FedReplyEnvelope,
    FedState, FedTarget, PeerConfig, PeersMap, RateLimiter, Route,
};
use xmsg::http::{build_router, AppState};
use xmsg::pi::new_pi_store;
use xmsg::storage;
use xmsg::svc::new_svc_store;

async fn capture_federation_client_hello(connector: tokio_rustls::TlsConnector) -> Option<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = tokio::spawn(async move {
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        connector
            .connect(ServerName::try_from("user.device").unwrap(), tcp)
            .await
            .is_err()
    });
    let (tcp, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("ClientHello fixture accept deadline")
        .unwrap();
    let accepted = tokio::time::timeout(
        Duration::from_secs(3),
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp),
    )
    .await
    .expect("ClientHello capture deadline")
    .unwrap();
    let hello = accepted.client_hello();
    assert!(
        !hello.cipher_suites().is_empty(),
        "fixture must parse an actual ClientHello"
    );
    let name = hello.server_name().map(str::to_owned);
    drop(accepted);
    assert!(
        tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .expect("ClientHello fixture client deadline")
            .unwrap(),
        "capture intentionally ends before server TLS completion"
    );
    name
}

#[tokio::test]
async fn federation_legacy_client_hello_omits_sni() {
    let (cert, key, pin) = generate_self_signed_ed25519("client").unwrap();
    let connector = make_tls_connector(&cert, &key, &pin).unwrap();
    assert_eq!(capture_federation_client_hello(connector).await, None);
}

#[tokio::test]
async fn federation_peer_client_hello_omits_sni() {
    let (cert, key, pin) = generate_self_signed_ed25519("client").unwrap();
    let peer: PeerConfig = serde_json::from_value(serde_json::json!({
        "name": "user.device",
        "address": "127.0.0.1:1",
        "pin": pin,
        "allow": []
    }))
    .unwrap();
    let peers = Arc::new(PeersMap::new(HashMap::from([(
        peer.name.clone(),
        peer.clone(),
    )])));
    let connector = xmsg::fed::make_tls_connector_with_credentials(
        vec![rustls::pki_types::CertificateDer::from(cert)],
        key,
        &peer,
        peers,
    )
    .unwrap();
    assert_eq!(capture_federation_client_hello(connector).await, None);
}

pub struct TestNode {
    #[cfg(feature = "mail-grpc")]
    app: Arc<AppState>,
    pub name: String,
    pub fed_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub agent_sock_path: PathBuf,
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub pin: String,
    pub db: Arc<Mutex<rusqlite::Connection>>,
    pub sessions_dir: PathBuf,
    pub fed_state: Arc<FedState>,
    pub inbox_rx: Arc<Mutex<Vec<String>>>,
    pub _tmp_dir: TempDir,
}

async fn create_test_node(
    name: &str,
    target_session_name: &str,
    peers: Vec<PeerConfig>,
) -> TestNode {
    create_test_node_full(name, target_session_name, peers, None, None).await
}

async fn create_test_node_full(
    name: &str,
    target_session_name: &str,
    peers: Vec<PeerConfig>,
    listener_opt: Option<TcpListener>,
    creds_opt: Option<(Vec<u8>, Vec<u8>, String)>,
) -> TestNode {
    create_test_node_full_inner(
        name,
        target_session_name,
        peers,
        listener_opt,
        creds_opt,
        None,
    )
    .await
}

async fn create_test_node_full_inner(
    name: &str,
    target_session_name: &str,
    peers: Vec<PeerConfig>,
    listener_opt: Option<TcpListener>,
    creds_opt: Option<(Vec<u8>, Vec<u8>, String)>,
    agy_bin_opt: Option<String>,
) -> TestNode {
    let mut peers_map = HashMap::new();
    for p in peers {
        peers_map.insert(p.name.clone(), p);
    }
    create_test_node_with_map(
        name,
        target_session_name,
        PeersMap::new(peers_map),
        listener_opt,
        creds_opt,
        agy_bin_opt,
    )
    .await
}

async fn create_test_node_with_map(
    name: &str,
    target_session_name: &str,
    peers_map: PeersMap,
    listener_opt: Option<TcpListener>,
    creds_opt: Option<(Vec<u8>, Vec<u8>, String)>,
    agy_bin_opt: Option<String>,
) -> TestNode {
    let tmp = TempDir::new().unwrap();
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let my_uid = xmsg::agent::current_uid();
    let sock_dir = tmp.path().join("run");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let agent_sock_path = short_sock::sock_path(&sock_dir, "agent");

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

    let my_pid = std::process::id();
    let proc_root = PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let my_proc_start =
        xmsg::process::starttime(&proc_root, my_pid).unwrap_or_else(|_| "0".to_string());

    let session_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": target_session_name,
        "name": target_session_name,
        "cwd": format!("/workspace/{target_session_name}"),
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

    let (cert_der, key_der, pin) = match creds_opt {
        Some(creds) => creds,
        None => generate_self_signed_ed25519(name).unwrap(),
    };

    let peers_arc = Arc::new(peers_map);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));

    let (notify_tx, _) = broadcast::channel(16);
    let (pi_notify_tx, _) = broadcast::channel(16);
    let (svc_notify_tx, _) = broadcast::channel(16);

    let fed_state = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: name.to_string(),
        peers: (peers_arc).into(),
        cert_der: cert_der.clone(),
        cert_chain_der: Vec::new(),
        key_der: key_der.clone(),
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: db.clone(),
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config: AgyConfig {
            presence_dir: tmp.path().join("presence"),
            proc_locks_path: tmp.path().join("proc_locks"),
            proc_root: proc_root.clone(),
            agy_bin: agy_bin_opt.unwrap_or_else(|| "agy".to_string()),
            trusted_agy_exes: Vec::new(),
            brain_dir: std::path::PathBuf::new(),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx: pi_notify_tx.clone(),
        svc_store: new_svc_store(),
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
        agy_config: fed_state.agy_config.clone(),
        agy_store: fed_state.agy_store.clone(),
        pi_store: fed_state.pi_store.clone(),
        pi_notify_tx,
        svc_store: fed_state.svc_store.clone(),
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

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let app = build_router(app_state.clone());
    tokio::spawn(async move {
        axum::serve(http_listener, app).await.unwrap();
    });

    let s_path = agent_sock_path.clone();
    let s_state = app_state.clone();
    tokio::spawn(async move {
        let _ = run_agent_server(s_path, s_state, my_uid).await;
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

    TestNode {
        #[cfg(feature = "mail-grpc")]
        app: app_state,
        name: name.to_string(),
        fed_addr,
        http_addr,
        agent_sock_path,
        cert_der,
        key_der,
        pin,
        db,
        sessions_dir,
        fed_state,
        inbox_rx,
        _tmp_dir: tmp,
    }
}

// =============================================================================
// Oracle 1: Attested cross-host send arrives with from-name and returns 202
// =============================================================================
#[tokio::test]
async fn test_oracle_1_attested_cross_host_send() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let fed_listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fed_addr_b = fed_listener_b.local_addr().unwrap();

    let node_a = create_test_node_full(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: fed_addr_b.to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        None,
        Some((cert_a, key_a, pin_a.clone())),
    )
    .await;

    let node_b = create_test_node_full(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: node_a.fed_addr.to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        Some(fed_listener_b),
        Some((cert_b, key_b, pin_b)),
    )
    .await;

    // Send via agent.sock from host-a to 0199cecf-000b-7000-8000-00000000000b@host-b
    let stream = UnixStream::connect(&node_a.agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    let send_req = serde_json::json!({
        "action": "send",
        "to": format!("0199cecf-000b-7000-8000-00000000000b@{}", node_b.name),
        "text": "Hello federated world from A",
    });
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["status"], "ok");
    assert_eq!(resp["outcome"], "delivered");

    // Wait for delivery to 0199cecf-000b-7000-8000-00000000000b's inbox
    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let inboxes = node_b.inbox_rx.lock().unwrap().clone();
    assert_eq!(inboxes.len(), 1);
    // A12: `id@node`; the UUID-shaped cwd basename supplies no label.
    assert!(
        inboxes[0].contains(r#"from-name=\"0199cecf-000a-7000-8000-00000000000a@host-a\""#),
        "{}",
        inboxes[0]
    );
    assert!(inboxes[0].contains("Hello federated world from A"));
}

// =============================================================================
// Oracle 2: Reply pushed back to sender stand-in and visible in GET /v1/messages/{id}
// =============================================================================
#[tokio::test]
async fn test_oracle_2_reply_pushed_back_and_recorded() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let fed_listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fed_addr_a = fed_listener_a.local_addr().unwrap();

    let fed_listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fed_addr_b = fed_listener_b.local_addr().unwrap();

    let node_a = create_test_node_full(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: fed_addr_b.to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        Some(fed_listener_a),
        Some((cert_a, key_a, pin_a.clone())),
    )
    .await;

    let node_b = create_test_node_full(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: fed_addr_a.to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        Some(fed_listener_b),
        Some((cert_b, key_b, pin_b)),
    )
    .await;

    // Send from A to B
    let stream_a = UnixStream::connect(&node_a.agent_sock_path).await.unwrap();
    let (reader_a, mut writer_a) = stream_a.into_split();
    let mut reader_a = BufReader::new(reader_a);

    let send_req = serde_json::json!({
        "action": "send",
        "to": format!("0199cecf-000b-7000-8000-00000000000b@{}", node_b.name),
        "text": "Question from A",
    });
    writer_a
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    let mut line = String::new();
    reader_a.read_line(&mut line).await.unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    let message_id = resp["message_id"].as_str().unwrap().to_string();

    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Reply from B to A via agent_sock on B
    let stream_b = UnixStream::connect(&node_b.agent_sock_path).await.unwrap();
    let (reader_b, mut writer_b) = stream_b.into_split();
    let mut reader_b = BufReader::new(reader_b);

    let reply_req = serde_json::json!({
        "action": "reply",
        "message_id": message_id,
        "text": "Answer from B",
    });
    writer_b
        .write_all(format!("{reply_req}\n").as_bytes())
        .await
        .unwrap();

    let mut r_line = String::new();
    reader_b.read_line(&mut r_line).await.unwrap();
    let r_resp: serde_json::Value = serde_json::from_str(&r_line).unwrap();
    assert_eq!(r_resp["status"], "ok");

    for _ in 0..250 {
        if !node_a.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Assert reply arrived at 0199cecf-000a-7000-8000-00000000000a's inbox
    let inboxes_a = node_a.inbox_rx.lock().unwrap().clone();
    assert!(
        !inboxes_a.is_empty(),
        "Reply should be pushed to 0199cecf-000a-7000-8000-00000000000a's inbox"
    );
    assert!(inboxes_a[0].contains("Answer from B"));

    // Check GET /v1/messages/{id} on Node A
    let client = reqwest::Client::new();
    let http_url = format!("http://{}/v1/messages/{}", node_a.http_addr, message_id);
    let msg_resp = client.get(&http_url).send().await.unwrap();
    assert_eq!(msg_resp.status(), 200);
    let msg_json: Value = msg_resp.json().await.unwrap();
    let replies = msg_json["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["text"], "Answer from B");
    assert_eq!(replies[0]["pushOutcome"], "pushed");
}

// =============================================================================
// Oracle 3: Unpinned client certificate is refused at TLS handshake
// =============================================================================
#[tokio::test]
async fn test_oracle_3_unpinned_cert_refused_at_handshake() {
    let node_b =
        create_test_node("host-b", "0199cecf-000b-7000-8000-00000000000b", Vec::new()).await;

    // Generate untrusted cert/key
    let (bad_cert, bad_key, _) = generate_self_signed_ed25519("attacker").unwrap();

    let connector = make_tls_connector(&bad_cert, &bad_key, &node_b.pin).unwrap();
    let tcp_stream = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();
    let server_name = ServerName::try_from("host-b".to_string()).unwrap();

    let handshake_rejected = match connector.connect(server_name, tcp_stream).await {
        Err(_) => true,
        Ok(mut tls) => {
            let mut buf = [0u8; 1];
            tls.read(&mut buf).await.is_err()
        }
    };
    assert!(
        handshake_rejected,
        "Unpinned client certificate must be refused at handshake"
    );
}

// =============================================================================
// Oracle 4: Correct pin with WhoIs node mismatch gives 403 peer_rejected
// =============================================================================
// Unit X1.2 Oracle 1: from set, source inside -> accepted; source outside -> 403 with 0 bytes delivered
// =============================================================================
#[tokio::test]
async fn test_oracle_1_from_cidr_allowlist_enforced() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    // 1. Inside CIDR (127.0.0.1/32) -> Accepted (202) and delivered
    let node_b_allow = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: Some(vec!["127.0.0.1/32".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let envelope1 = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "Payload inside CIDR".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let fed_state_a1 = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b_allow.fed_addr.to_string(),
                    pin: Some(node_b_allow.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a.clone(),
        cert_chain_der: Vec::new(),
        key_der: key_a.clone(),
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b_allow.db.clone(),
        sessions_dirs: vec![node_b_allow.sessions_dir.clone()],
        agy_config: node_b_allow.fed_state.agy_config.clone(),
        agy_store: node_b_allow.fed_state.agy_store.clone(),
        pi_store: node_b_allow.fed_state.pi_store.clone(),
        pi_notify_tx: node_b_allow.fed_state.pi_notify_tx.clone(),
        svc_store: node_b_allow.fed_state.svc_store.clone(),
        svc_notify_tx: node_b_allow.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b_allow.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let res1 = send_federated_message(&fed_state_a1, "host-b", &envelope1).await;
    assert!(
        res1.is_ok(),
        "Expected success for source within from CIDR: {res1:?}"
    );
    for _ in 0..250 {
        if !node_b_allow.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node_b_allow.inbox_rx.lock().unwrap().len(), 1);

    // 2. Outside CIDR (10.0.0.0/8) -> 403 PeerRejected and 0 bytes in inbox
    let node_b_deny = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: Some(vec!["10.0.0.0/8".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let envelope2 = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "Payload outside CIDR".to_string(),
        thread_id: "t2".to_string(),
        created_at: 2000,
        forwarded: None,
    };

    let fed_state_a2 = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b_deny.fed_addr.to_string(),
                    pin: Some(node_b_deny.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b_deny.db.clone(),
        sessions_dirs: vec![node_b_deny.sessions_dir.clone()],
        agy_config: node_b_deny.fed_state.agy_config.clone(),
        agy_store: node_b_deny.fed_state.agy_store.clone(),
        pi_store: node_b_deny.fed_state.pi_store.clone(),
        pi_notify_tx: node_b_deny.fed_state.pi_notify_tx.clone(),
        svc_store: node_b_deny.fed_state.svc_store.clone(),
        svc_notify_tx: node_b_deny.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b_deny.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let res2 = send_federated_message(&fed_state_a2, "host-b", &envelope2).await;
    match res2 {
        Err(ref e) if e.code().1 == "denied" => {
            let detail = e.detail();
            assert!(
                detail.contains("not allowed by peer 'from' CIDR rules") || detail.contains("CIDR")
            );
        }
        other => panic!("Expected PeerRejected for source outside CIDR, got {other:?}"),
    }

    // Assert inbox received 0 bytes
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(node_b_deny.inbox_rx.lock().unwrap().len(), 0);
}

// =============================================================================
// Unit X1.2 Oracle 2: from absent -> accepted from any source (pin-only)
// =============================================================================
#[tokio::test]
async fn test_oracle_2_from_absent_pin_only_accepted() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let envelope = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "Pin-only authenticated message".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let res = send_federated_message(&fed_state_a, "host-b", &envelope).await;
    assert!(res.is_ok(), "Pin-only message should be accepted: {res:?}");

    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let inboxes = node_b.inbox_rx.lock().unwrap().clone();
    assert_eq!(inboxes.len(), 1);
    assert!(inboxes[0].contains("Pin-only authenticated message"));
}

// =============================================================================
// Unit X1.2 Oracle 3: from: [] -> refused at load with error naming peer
// =============================================================================
#[test]
fn test_oracle_3_empty_from_refused_at_load() {
    let json = r#"{
        "rogue-peer": {
            "address": "10.0.0.1:7788",
            "pin": "pin-12345",
            "allow": ["send"],
            "from": []
        }
    }"#;

    let res = PeersMap::load_from_json(json);
    assert!(
        res.is_err(),
        "empty from array must be refused at configuration load"
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("rogue-peer"),
        "error must name the misconfigured peer, got: {err}"
    );
    assert!(
        err.contains("from"),
        "error must reference 'from', got: {err}"
    );
}

// =============================================================================
// Unit X1.2 Oracle 4: check applies on reply route too (reply outside from -> 403)
// =============================================================================
#[tokio::test]
async fn test_oracle_4_reply_route_source_check() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    // Node A only allows replies from host-b if source is in 10.0.0.0/8 (outside 127.0.0.1)
    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["reply".to_string()],
            from: Some(vec!["10.0.0.0/8".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    // Insert an outbound record so in_reply_to is valid
    let orig_msg_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(
            &db,
            &orig_msg_id,
            "host-b",
            "0199cecf-000b-7000-8000-00000000000b",
            "accepted",
            1000,
        )
        .unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: orig_msg_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
                from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
                bytes: 4,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: Some("claude".to_string()),
                return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
                return_host: None,
                thread_id: "th1".to_string(),
            },
        )
        .unwrap();
    }

    let fed_state_b = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-b".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-a".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-a".to_string(),
                    address: node_a.fed_addr.to_string(),
                    pin: Some(node_a.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["reply".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_b,
        cert_chain_der: Vec::new(),
        key_der: key_b,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_a.db.clone(),
        sessions_dirs: vec![node_a.sessions_dir.clone()],
        agy_config: node_a.fed_state.agy_config.clone(),
        agy_store: node_a.fed_state.agy_store.clone(),
        pi_store: node_a.fed_state.pi_store.clone(),
        pi_notify_tx: node_a.fed_state.pi_notify_tx.clone(),
        svc_store: node_a.fed_state.svc_store.clone(),
        svc_notify_tx: node_a.fed_state.svc_notify_tx.clone(),
        notify_tx: node_a.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: orig_msg_id,
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "Valid reply from wrong source IP".to_string(),
        created_at: 1001,
    };

    let res = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    match res {
        Err(ref e) if e.code().1 == "denied" => {
            let detail = e.detail();
            assert!(
                detail.contains("not allowed by peer 'from' CIDR rules") || detail.contains("CIDR")
            );
        }
        other => panic!("Expected PeerRejected for reply from outside CIDR, got {other:?}"),
    }

    // Assert session inbox received 0 replies
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(node_a.inbox_rx.lock().unwrap().len(), 0);
}

// =============================================================================
// Unit X1.2 Oracle 5: no_whois present -> load error naming the field
// =============================================================================
#[test]
fn test_oracle_5_no_whois_rejected_at_load() {
    let json = r#"{
        "stale-peer": {
            "address": "10.0.0.1:7788",
            "pin": "pin-12345",
            "allow": ["send"],
            "no_whois": true
        }
    }"#;

    let res = PeersMap::load_from_json(json);
    assert!(
        res.is_err(),
        "stale no_whois field must be refused at configuration load"
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("no_whois"),
        "error must name the stale field 'no_whois', got: {err}"
    );
    assert!(
        err.contains("stale-peer"),
        "error must name the peer, got: {err}"
    );
}

// =============================================================================
#[tokio::test]
async fn test_oracle_5_host_field_in_body_rejected() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let connector = make_tls_connector(&cert_a, &key_a, &node_b.pin).unwrap();
    let tcp_stream = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();
    let server_name = ServerName::try_from("host-b".to_string()).unwrap();
    let tls_stream = connector.connect(server_name, tcp_stream).await.unwrap();

    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body_with_host = serde_json::json!({
        "v": 2,
        "id": ulid::Ulid::new().to_string(),
        "host": "evil-host",
        "origin": {
            "id": "s1",
            "node": "host-a",
            "label": "a1"
        },
        "to": { "ref": "0199cecf-000b-7000-8000-00000000000b" },
        "body": "test",
        "thread_id": "t1",
        "created_at": 1000
    });

    let req = hyper::Request::builder()
        .method("POST")
        .uri("/fed/v2/messages")
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            body_with_host.to_string(),
        )))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert!(
        resp.status().is_client_error(),
        "Unknown field 'host' must be rejected"
    );
}

// =============================================================================
// Oracle 6: Anonymous principal with from = "a:b" gives 400 at receiver
// =============================================================================
#[tokio::test]
async fn test_oracle_6_anonymous_from_with_colon_gives_400() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let envelope = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: None,
            service: None,
            node: "origin-claim".into(),
            label: Some("bad:sender".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "test body".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let res = send_federated_message(&fed_state_a, "host-b", &envelope).await;
    match res {
        Err(xmsg::error::AppError::BadRequest(msg)) => {
            assert!(msg.contains("colon") || msg.contains("invalid sender") || msg.contains(':'));
        }
        other => panic!("Expected BadRequest for anonymous sender with colon, got {other:?}"),
    }
}

// =============================================================================
// Oracle 7: an origin naming both an instance and a service gives 400 (no harness on the
// wire, XA5); name with " · claude:y" is sanitized
// =============================================================================
#[tokio::test]
async fn test_oracle_7_root_harness_rejected_and_badge_spoof_sanitized() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    // 1. XA5 (harness gate v0 P8): the wire carries no harness, so the receiver reads only
    // the origin's shape. One naming both an instance and a service gives 400.
    let env_root = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: Some("root".to_string()),
            node: "origin-claim".into(),
            label: Some("admin".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "test".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };
    let res_root = send_federated_message(&fed_state_a, "host-b", &env_root).await;
    assert!(matches!(
        res_root,
        Err(xmsg::error::AppError::BadRequest(_))
    ));

    // 2. Name containing spoof badge separator " · claude:y"
    let env_spoof = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("x · claude:y".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "spoof attempt".to_string(),
        thread_id: "t2".to_string(),
        created_at: 1000,
        forwarded: None,
    };
    let res_spoof = send_federated_message(&fed_state_a, "host-b", &env_spoof).await;
    assert!(res_spoof.is_ok());

    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let inboxes = node_b.inbox_rx.lock().unwrap().clone();
    assert_eq!(
        res_spoof.unwrap().from_name,
        "s1@host-a",
        "a label carrying `·` is dropped whole (AM-8)"
    );
    assert!(inboxes[0].contains("s1@host-a"), "{}", inboxes[0]);
    assert!(!inboxes[0].contains(" · claude:y"));
}

#[tokio::test]
async fn test_n4_attested_name_ascii_only_u0387() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let env_u0387 = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("x \u{0387} claude:y".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "homoglyph spoof attempt".to_string(),
        thread_id: "t-u0387".to_string(),
        created_at: 1000,
        forwarded: None,
    };
    let res = send_federated_message(&fed_state_a, "host-b", &env_u0387).await;
    assert!(res.is_ok());

    let resp = res.unwrap();
    // U+0387 is not A12's `·`; it is non-ASCII, so it is cleaned to `_` in the label.
    assert_eq!(resp.from_name, "x _ claude:y · s1@host-a");
}

// =============================================================================
// Oracle 8: to.ref = "x@C" gives 400 no_forward
// =============================================================================
#[tokio::test]
async fn test_oracle_8_no_forward_rejected() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "user@host-c".to_string(),
        },
        body: "forward me".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let res = send_federated_message(&fed_state_a, "host-b", &env).await;
    match res {
        Err(ref e) if e.code().1 == "denied" => {}
        other => panic!("Expected NoForward error, got {other:?}"),
    }
}

// =============================================================================
// Oracle 9: Forged reply id gives 403, and session receives 0 bytes
// =============================================================================
#[tokio::test]
async fn test_oracle_9_forged_reply_id_gives_403() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_b = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-b".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-a".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-a".to_string(),
                    address: node_a.fed_addr.to_string(),
                    pin: Some(node_a.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["reply".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_b,
        cert_chain_der: Vec::new(),
        key_der: key_b,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_a.db.clone(),
        sessions_dirs: vec![node_a.sessions_dir.clone()],
        agy_config: node_a.fed_state.agy_config.clone(),
        agy_store: node_a.fed_state.agy_store.clone(),
        pi_store: node_a.fed_state.pi_store.clone(),
        pi_notify_tx: node_a.fed_state.pi_notify_tx.clone(),
        svc_store: node_a.fed_state.svc_store.clone(),
        svc_notify_tx: node_a.fed_state.svc_notify_tx.clone(),
        notify_tx: node_a.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let forged_reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: "01H000000000000000000FORGED".to_string(),
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "forged reply".to_string(),
        created_at: 1000,
    };

    let res = send_federated_reply(&fed_state_b, "host-a", &forged_reply).await;
    match res {
        Err(ref e) if e.code().1 == "denied" => {}
        other => panic!("Expected NotRecipient on forged reply, got {other:?}"),
    }

    // Cross-peer reply: message sent by A to host-c, reply attempted by host-b -> 403 NotRecipient
    let msg_c_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(&db, &msg_c_id, "host-c", "sess-c", "accepted", 1000).unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: msg_c_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
                from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
                bytes: 4,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: Some("claude".to_string()),
                return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
                thread_id: msg_c_id.clone(),
                return_host: Some("host-a".to_string()),
            },
        )
        .unwrap();
    }

    let cross_peer_reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: msg_c_id,
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "cross-peer reply attempt".to_string(),
        created_at: 1000,
    };

    let res_cross = send_federated_reply(&fed_state_b, "host-a", &cross_peer_reply).await;
    match res_cross {
        Err(ref e) if e.code().1 == "denied" => {}
        other => panic!("Expected NotRecipient on cross-peer reply, got {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        node_a.inbox_rx.lock().unwrap().len(),
        0,
        "Session inbox must receive 0 bytes"
    );
}

// =============================================================================
// Oracle 10: Duplicate message ID delivered once
// =============================================================================
#[tokio::test]
async fn test_oracle_10_duplicate_id_delivered_once() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let dup_id = ulid::Ulid::new().to_string();
    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: dup_id.clone(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "deliver once only".to_string(),
        thread_id: dup_id.clone(),
        created_at: 1000,
        forwarded: None,
    };

    // First send
    let r1 = send_federated_message(&fed_state_a, "host-b", &env)
        .await
        .unwrap();
    assert_eq!(r1.message_id, dup_id);

    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node_b.inbox_rx.lock().unwrap().len(), 1);

    // Second send (duplicate)
    let r2 = send_federated_message(&fed_state_a, "host-b", &env)
        .await
        .unwrap();
    assert_eq!(r2.message_id, dup_id);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        node_b.inbox_rx.lock().unwrap().len(),
        1,
        "Inbox must receive the message exactly once"
    );
}

// =============================================================================
// Oracle 11: Rate bucket returns 429 on message N+1
// =============================================================================
#[tokio::test]
async fn test_oracle_11_rate_limit_429() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    // Send 20 messages (principal limit is 20/min)
    for _ in 0..20 {
        let env = FedEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            origin: xmsg::storage::Origin {
                id: Some("sess-flood".to_string()),
                service: None,
                node: "origin-claim".into(),
                label: Some("flooder".to_string()),
            },
            to: FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
            },
            body: "flood".to_string(),
            thread_id: "t".to_string(),
            created_at: 1000,
            forwarded: None,
        };
        send_federated_message(&fed_state_a, "host-b", &env)
            .await
            .unwrap();
    }

    // 21st message should exceed rate limit
    let env_exceeded = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("sess-flood".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("flooder".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "flood 21".to_string(),
        thread_id: "t".to_string(),
        created_at: 1000,
        forwarded: None,
    };
    let res = send_federated_message(&fed_state_a, "host-b", &env_exceeded).await;
    match res {
        Err(xmsg::error::AppError::RateLimited(_)) => {}
        other => panic!("Expected RateLimited error on message 21, got {other:?}"),
    }
}

// =============================================================================
// Oracle 12: Router isolation (no local route on fed router, no fed route on loopback)
// =============================================================================
#[tokio::test]
async fn test_oracle_12_router_isolation() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    // 1. Loopback HTTP router must NOT serve /fed/v2/messages
    let client = reqwest::Client::new();
    let loopback_resp = client
        .post(format!("http://{}/fed/v2/messages", node_b.http_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(
        loopback_resp.status(),
        StatusCode::NOT_FOUND,
        "Loopback router must NOT mount /fed routes"
    );

    // 2. Fed listener must NOT serve local routes (/healthz, /v1/sessions)
    let connector = make_tls_connector(&cert_a, &key_a, &node_b.pin).unwrap();
    let tcp_stream = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();
    let server_name = ServerName::try_from("host-b".to_string()).unwrap();
    let tls_stream = connector.connect(server_name, tcp_stream).await.unwrap();

    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let healthz_req = hyper::Request::builder()
        .method("GET")
        .uri("/healthz")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    let healthz_resp = sender.send_request(healthz_req).await.unwrap();
    assert_eq!(
        healthz_resp.status(),
        hyper::StatusCode::NOT_FOUND,
        "Fed listener must NOT serve local routes"
    );
}

// =============================================================================
// Amendment (a): Peer without "send" gets 403 op_denied and inbox receives 0 bytes
// =============================================================================
#[tokio::test]
async fn test_amendment_a_peer_without_send_gets_403_op_denied() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["reply".to_string(), "list".to_string()], // NO "send"
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-a".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-b".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-b".to_string(),
                    address: node_b.fed_addr.to_string(),
                    pin: Some(node_b.pin.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string()],
                    from: None,
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: cert_a,
        cert_chain_der: Vec::new(),
        key_der: key_a,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: node_b.db.clone(),
        sessions_dirs: vec![node_b.sessions_dir.clone()],
        agy_config: node_b.fed_state.agy_config.clone(),
        agy_store: node_b.fed_state.agy_store.clone(),
        pi_store: node_b.fed_state.pi_store.clone(),
        pi_notify_tx: node_b.fed_state.pi_notify_tx.clone(),
        svc_store: node_b.fed_state.svc_store.clone(),
        svc_notify_tx: node_b.fed_state.svc_notify_tx.clone(),
        notify_tx: node_b.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "unauthorized send".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let res = send_federated_message(&fed_state_a, "host-b", &env).await;
    match res {
        Err(xmsg::error::AppError::OpDenied(_)) => {}
        other => panic!("Expected OpDenied when peer has no send permission, got {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        node_b.inbox_rx.lock().unwrap().len(),
        0,
        "Inbox must receive 0 bytes on op_denied"
    );
}

// =============================================================================
// Amendment (b): Unlinked well-formed cert refused at handshake
// =============================================================================
#[tokio::test]
async fn test_amendment_b_unlinked_well_formed_cert_refused() {
    let node_b =
        create_test_node("host-b", "0199cecf-000b-7000-8000-00000000000b", Vec::new()).await;

    // Well-formed ed25519 cert from unlinked node "host-c"
    let (cert_c, key_c, _) = generate_self_signed_ed25519("host-c").unwrap();

    let connector = make_tls_connector(&cert_c, &key_c, &node_b.pin).unwrap();
    let tcp_stream = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();
    let server_name = ServerName::try_from("host-b".to_string()).unwrap();

    let res = connector.connect(server_name, tcp_stream).await;
    let handshake_rejected = match res {
        Err(_) => true,
        Ok(mut tls) => {
            let mut buf = [0u8; 1];
            match tls.read(&mut buf).await {
                Err(e) => format!("{e:?}").contains("AlertReceived"),
                Ok(_) => false,
            }
        }
    };
    assert!(
        handshake_rejected,
        "Unlinked cert must be refused at handshake (AlertReceived)"
    );
}

// =============================================================================
// Amendment (c): unknown_peer opens no socket (listener accepted 0 connections)
// =============================================================================
#[tokio::test]
async fn test_amendment_c_unknown_peer_opens_no_socket() {
    // Stand-in listener that tracks connection attempts
    let stand_in = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stand_in_addr = stand_in.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let cc_clone = conn_count.clone();

    tokio::spawn(async move {
        while let Ok((stream, _)) = stand_in.accept().await {
            cc_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let node_a =
        create_test_node("host-a", "0199cecf-000a-7000-8000-00000000000a", Vec::new()).await;

    // Send to unknown peer using the stand-in listener address as the host
    let unknown_ref = format!("sess-unknown@{stand_in_addr}");
    let stream = UnixStream::connect(&node_a.agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    let send_req = serde_json::json!({
        "action": "send",
        "to": unknown_ref,
        "text": "test unknown peer",
    });
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();

    assert_eq!(resp["status"], "error");
    assert_eq!(resp["error"], "not_found");

    // Also verify via HTTP API
    let client = reqwest::Client::new();
    let http_url = format!("http://{}/v1/messages", node_a.http_addr);
    let http_resp = client
        .post(&http_url)
        .json(&serde_json::json!({"to": unknown_ref,  "from": "caller", "text": "test unknown peer" }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_resp.status(), StatusCode::NOT_FOUND);
    let err_body: serde_json::Value = http_resp.json().await.unwrap();
    assert_eq!(err_body["error"], "not_found");

    // Assert stand-in listener accepted 0 connections
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        0,
        "Zero connections must be opened for unknown peer"
    );
}

// =============================================================================
// Amendment (d): Federated send to credential-less agy session is queued,
// then delivered once after credentials registered
// =============================================================================
#[tokio::test]
async fn test_amendment_d_federated_send_to_credential_less_agy_session_queued() {
    let tmp = TempDir::new().unwrap();
    let delivered_log = tmp.path().join("delivered.log");
    let fake_agy_bin = tmp.path().join("fake_agy.sh");
    let script_content = format!(
        r#"#!/bin/sh
echo "===DELIVERY===" >> "{}"
echo "$@" >> "{}"
exit 0
"#,
        delivered_log.display(),
        delivered_log.display()
    );
    write_exe::write_exe(&fake_agy_bin, script_content);

    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node_full_inner(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:0".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        None,
        Some((cert_b, key_b, pin_b)),
        Some(fake_agy_bin.to_string_lossy().to_string()),
    )
    .await;

    // Register credential-less agy session on node_b
    let my_pid = std::process::id();
    let proc_root = PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let my_proc_start =
        xmsg::process::starttime(&proc_root, my_pid).unwrap_or_else(|_| "0".to_string());
    let session_key = format!("agy:{my_pid}:{my_proc_start}");
    let conv_id = "c5981914-8cc0-5692-912c-c74f1bdcdf85".to_string();

    let credless_session =
        AgySessionInfo::new(conv_id.clone(), my_pid, my_proc_start.clone(), None);
    node_b
        .fed_state
        .agy_store
        .write()
        .unwrap()
        .insert(session_key.clone(), credless_session);

    let node_a = create_test_node_full(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: node_b.fed_addr.to_string(),
            pin: Some(node_b.pin.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        None,
        Some((cert_a, key_a, pin_a)),
    )
    .await;

    // 1. Send federated message from node_a targeting c5981914-8cc0-5692-912c-c74f1bdcdf85@host-b via agent socket
    let stream = UnixStream::connect(&node_a.agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    let send_req = serde_json::json!({
        "action": "send",
        "to": format!("{}@{}", conv_id, node_b.name),
        "text": "federated message to credential-less agy",
    });
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();

    assert_eq!(resp["status"], "ok");
    assert_eq!(
        resp["outcome"], "queued",
        "federated message to credential-less agy session must be queued"
    );

    // 2. Verify nothing delivered yet to agy bin
    assert!(
        !delivered_log.exists(),
        "delivered.log must not exist before credentials registration"
    );

    // 3. Verify message is stored in SQLite agy_pending_messages on node_b
    let pending = {
        let db = node_b.db.lock().unwrap();
        storage::fetch_undelivered_agy_messages(&db, &[&session_key, &conv_id]).unwrap()
    };
    assert_eq!(pending.len(), 1, "exactly one pending agy message in db");
    assert_eq!(pending[0].text, "federated message to credential-less agy");

    // 4. Register credentials on node_b
    {
        let mut store_lock = node_b.fed_state.agy_store.write().unwrap();
        let entry = store_lock.get_mut(&session_key).unwrap();
        entry.credentials = Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "test-token".to_string(),
            is_stale: false,
        });
    }

    // 5. Trigger flush
    flush_agy_queue(
        &node_b.fed_state.agy_config,
        &node_b.fed_state.agy_store,
        &node_b.db,
        &session_key,
        &conv_id,
        Duration::from_secs(3600),
    )
    .await;

    // 6. Verify delivery
    assert!(
        delivered_log.exists(),
        "delivered.log must exist after credentials registration and flush"
    );
    let log_content = fs::read_to_string(&delivered_log).unwrap();
    assert!(
        log_content.contains("federated message to credential-less agy"),
        "delivery log must contain message body: {log_content}"
    );

    // 7. Verify no longer pending
    let pending_after = {
        let db = node_b.db.lock().unwrap();
        storage::fetch_undelivered_agy_messages(&db, &[&session_key, &conv_id]).unwrap()
    };
    assert_eq!(
        pending_after.len(),
        0,
        "pending agy messages must be empty after flush"
    );
}

// -----------------------------------------------------------------------------
// Helper to construct a client-side FedState for testing
// -----------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn make_client_fed_state(
    node_name: &str,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    peer_name: &str,
    peer_addr: String,
    peer_pin: String,
    allow: Vec<&str>,
    principals: Vec<&str>,
    base_node: &TestNode,
) -> Arc<FedState> {
    Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: node_name.to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                peer_name.to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: peer_name.to_string(),
                    address: peer_addr,
                    pin: Some(peer_pin),
                    ca: None,
                    identities: None,
                    allow: allow.into_iter().map(String::from).collect(),
                    from: None,
                    leaf: false,
                    principals: principals.into_iter().map(String::from).collect(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der,
        cert_chain_der: Vec::new(),
        key_der,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: base_node.db.clone(),
        sessions_dirs: vec![base_node.sessions_dir.clone()],
        agy_config: base_node.fed_state.agy_config.clone(),
        agy_store: base_node.fed_state.agy_store.clone(),
        pi_store: base_node.fed_state.pi_store.clone(),
        pi_notify_tx: base_node.fed_state.pi_notify_tx.clone(),
        svc_store: base_node.fed_state.svc_store.clone(),
        svc_notify_tx: base_node.fed_state.svc_notify_tx.clone(),
        notify_tx: base_node.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    })
}

// =============================================================================
// Finding F2: Reply Fallback Removed & Origin Invariants Enforced
// =============================================================================

#[tokio::test]
async fn test_f2_anon_origin_reply_stored() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    // Simulate an anonymous message that has no return_harness or return_session_id
    let anon_msg_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(
            &db,
            &anon_msg_id,
            "host-b",
            "0199cecf-000b-7000-8000-00000000000b",
            "accepted",
            1000,
        )
        .unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: anon_msg_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000b-7000-8000-00000000000b".to_string(),
                from_name: "xmsg@host-a · script".to_string(),
                bytes: 10,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: None,
                return_session_id: None,
                thread_id: anon_msg_id.clone(),
                return_host: Some("host-a".to_string()),
            },
        )
        .unwrap();
    }

    let fed_state_b = make_client_fed_state(
        "host-b",
        cert_b,
        key_b,
        "host-a",
        node_a.fed_addr.to_string(),
        node_a.pin.clone(),
        vec!["reply"],
        vec![],
        &node_a,
    );

    let reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: anon_msg_id,
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "reply to anon message".to_string(),
        created_at: 1000,
    };

    // A10/A-2: a reply that came back is always stored at the origin; a sender with no
    // inbox here (anonymous, or a kind this node cannot push to) is not pushed, and
    // reads it with `replies`.
    let in_reply_to = reply.in_reply_to.clone();
    let res = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    assert!(res.is_ok(), "{res:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(node_a.inbox_rx.lock().unwrap().len(), 0);
    let stored = storage::get_all_replies(&node_a.db.lock().unwrap(), &in_reply_to).unwrap();
    assert_eq!(stored.len(), 1, "the reply is stored for `replies`");
    assert_ne!(stored[0].push_outcome.as_deref(), Some("pushed"));
}

#[tokio::test]
async fn test_f2_session_sender_always_pushed() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let msg_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(
            &db,
            &msg_id,
            "host-b",
            "0199cecf-000b-7000-8000-00000000000b",
            "accepted",
            1000,
        )
        .unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: msg_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
                from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
                bytes: 10,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: Some("claude".to_string()),
                return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
                thread_id: msg_id.clone(),
                return_host: Some("host-a".to_string()),
            },
        )
        .unwrap();
    }

    let fed_state_b = make_client_fed_state(
        "host-b",
        cert_b,
        key_b,
        "host-a",
        node_a.fed_addr.to_string(),
        node_a.pin.clone(),
        vec!["reply"],
        vec![],
        &node_a,
    );

    let reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: msg_id,
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "forced reply".to_string(),
        created_at: 1000,
    };

    // A10/A-2: a reply that came back is always stored at the origin; a sender with no
    // inbox here (anonymous, or a kind this node cannot push to) is not pushed, and
    // reads it with `replies`.
    let in_reply_to = reply.in_reply_to.clone();
    let res = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    assert!(res.is_ok(), "{res:?}");
    for _ in 0..250 {
        if !node_a.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The flag is gone (A10): a sender with an inbox is always pushed, and stored too.
    assert_eq!(node_a.inbox_rx.lock().unwrap().len(), 1);
    let stored = storage::get_all_replies(&node_a.db.lock().unwrap(), &in_reply_to).unwrap();
    assert_eq!(stored.len(), 1, "the reply is stored for `replies`");
    assert_eq!(stored[0].push_outcome.as_deref(), Some("pushed"));
}

#[tokio::test]
async fn test_f2_unknown_harness_reply_stored() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let msg_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(
            &db,
            &msg_id,
            "host-b",
            "0199cecf-000b-7000-8000-00000000000b",
            "accepted",
            1000,
        )
        .unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: msg_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
                from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
                bytes: 10,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: Some("matrix_bridge".to_string()),
                return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
                thread_id: msg_id.clone(),
                return_host: Some("host-a".to_string()),
            },
        )
        .unwrap();
    }

    let fed_state_b = make_client_fed_state(
        "host-b",
        cert_b,
        key_b,
        "host-a",
        node_a.fed_addr.to_string(),
        node_a.pin.clone(),
        vec!["reply"],
        vec![],
        &node_a,
    );

    let reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: msg_id,
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "reply to unknown harness".to_string(),
        created_at: 1000,
    };

    // A10/A-2: a reply that came back is always stored at the origin; a sender with no
    // inbox here (anonymous, or a kind this node cannot push to) is not pushed, and
    // reads it with `replies`.
    let in_reply_to = reply.in_reply_to.clone();
    let res = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    assert!(res.is_ok(), "{res:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(node_a.inbox_rx.lock().unwrap().len(), 0);
    let stored = storage::get_all_replies(&node_a.db.lock().unwrap(), &in_reply_to).unwrap();
    assert_eq!(stored.len(), 1, "the reply is stored for `replies`");
    assert_ne!(stored[0].push_outcome.as_deref(), Some("pushed"));
}

// =============================================================================
// Finding F3: Anonymous HTTP Cross-Host Send Delivers Valid Badge
// =============================================================================

#[tokio::test]
async fn test_f3_http_origin_federated_send() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let node_a = create_test_node_full(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: node_b.fed_addr.to_string(),
            pin: Some(node_b.pin.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        None,
        Some((cert_a, key_a, pin_a)),
    )
    .await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{}/v1/messages", node_a.http_addr))
        .json(
            &serde_json::json!({"to": "0199cecf-000b-7000-8000-00000000000b@host-b",
                "from": "script",
                "text": "anonymous hello"
            }),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let inboxes = node_b.inbox_rx.lock().unwrap().clone();
    assert_eq!(inboxes.len(), 1);
    assert!(inboxes[0].contains("script · anon@host-a"));
}

// =============================================================================
// Finding F4: allow=[] Pin Refused at Handshake & One-Way Links Supported
// =============================================================================

#[tokio::test]
async fn test_f4_empty_allow_pin_refused_at_handshake() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec![],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let connector = make_tls_connector(&cert_a, &key_a, &node_b.pin).unwrap();
    let tcp = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();
    let handshake_rejected = match connector
        .connect(ServerName::try_from("host-b".to_string()).unwrap(), tcp)
        .await
    {
        Err(_) => true,
        Ok(mut tls) => {
            let mut buf = [0u8; 1];
            match tokio::time::timeout(Duration::from_millis(500), tls.read(&mut buf)).await {
                Ok(read_res) => read_res.is_err() || matches!(read_res, Ok(0)),
                Err(_) => false, // Handshake accepted, socket held open: rejected = false
            }
        }
    };

    assert!(
        handshake_rejected,
        "Peer with allow=[] must be rejected at TLS handshake"
    );
}

#[tokio::test]
async fn test_f4_one_way_link() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let node_a = create_test_node_full(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: node_b.fed_addr.to_string(),
            pin: Some(node_b.pin.clone()),
            ca: None,
            identities: None,
            allow: vec![], // allow = []: A does not allow inbound from B
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        None,
        Some((cert_a, key_a, pin_a)),
    )
    .await;

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "one-way message".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let res = send_federated_message(&node_a.fed_state, "host-b", &env).await;
    assert!(
        res.is_ok(),
        "A must be able to send to B on a one-way link: {res:?}"
    );
    for _ in 0..250 {
        if !node_b.inbox_rx.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node_b.inbox_rx.lock().unwrap().len(), 1);
}

// =============================================================================
// Finding F5: Fed Listener Handshake Timeout Closes Unauthenticated Sockets
// =============================================================================

#[tokio::test]
async fn test_f5_listener_handshake_timeout() {
    let node_b =
        create_test_node("host-b", "0199cecf-000b-7000-8000-00000000000b", Vec::new()).await;
    let mut idle_stream = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();

    // Sleep past the 3s handshake timeout
    tokio::time::sleep(Duration::from_millis(3500)).await;

    let mut buf = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_millis(500), idle_stream.read(&mut buf)).await;
    match res {
        Ok(Ok(0)) => {} // EOF: socket closed by server
        Ok(Err(e)) => panic!("Socket error: {e}"),
        Ok(Ok(n)) => panic!("Unexpected data read: {n} bytes"),
        Err(_) => panic!("Socket remained open without timing out"),
    }
}

// =============================================================================
// Finding F7: Outbound Timeouts on Silent Peer
// =============================================================================

#[tokio::test]
async fn test_f7_outbound_timeout_on_silent_peer() {
    let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = silent_listener.accept().await {
            std::mem::forget(stream);
        }
    });

    let (cert_a, key_a, _) = generate_self_signed_ed25519("host-a").unwrap();
    let node_a =
        create_test_node("host-a", "0199cecf-000a-7000-8000-00000000000a", Vec::new()).await;

    let fed_state = make_client_fed_state(
        "host-a",
        cert_a,
        key_a,
        "host-silent",
        silent_addr.to_string(),
        "00".to_string(),
        vec!["send"],
        vec![],
        &node_a,
    );

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "test timeout".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let start = std::time::Instant::now();
    let res = send_federated_message(&fed_state, "host-silent", &env).await;
    let elapsed = start.elapsed();

    assert!(matches!(
        res,
        Err(xmsg::error::AppError::PeerUnreachable(_))
    ));
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(13),
        "Outbound call took {elapsed:?}, expected ~10s (two 5s connect attempts)"
    );
}

// =============================================================================
// Finding F8: Verbatim Remote Outcome Relay & Retries Preserve Refusal
// =============================================================================

#[tokio::test]
async fn test_f8_verbatim_remote_outcome_relay_and_dedup() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = make_client_fed_state(
        "host-a",
        cert_a,
        key_a,
        "host-b",
        node_b.fed_addr.to_string(),
        node_b.pin.clone(),
        vec!["send"],
        vec![],
        &node_b,
    );

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("alice".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "nobody".to_string(),
        },
        body: "hello nobody".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let r1 = send_federated_message(&fed_state_a, "host-b", &env).await;
    assert!(
        matches!(r1, Err(ref e) if e.code().1 == "not_found"),
        "Expected NotFound, got: {r1:?}"
    );

    let r2 = send_federated_message(&fed_state_a, "host-b", &env).await;
    assert!(
        matches!(r2, Err(ref e) if e.code().1 == "not_found"),
        "Retry must still be NotFound, got: {r2:?}"
    );
}

// =============================================================================
// Finding F9: Kind-Qualified Principal Filter
// =============================================================================

#[tokio::test]
async fn test_f9_kind_qualified_principal_filter() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();

    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: vec!["matrix".to_string(), "anon:genie".to_string()],
            targets: None,
            dial: None,
        }],
    )
    .await;

    let fed_state_a = make_client_fed_state(
        "host-a",
        cert_a,
        key_a,
        "host-b",
        node_b.fed_addr.to_string(),
        node_b.pin.clone(),
        vec!["send"],
        vec![],
        &node_b,
    );

    // 1. Control anon 'other' -> rejected with OpDenied
    let ctl = send_federated_message(
        &fed_state_a,
        "host-b",
        &FedEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            origin: xmsg::storage::Origin {
                id: None,
                service: None,
                node: "origin-claim".into(),
                label: Some("other".into()),
            },
            to: FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "0199cecf-000b-7000-8000-00000000000b".into(),
            },
            body: "ctl".into(),
            thread_id: "t1".into(),
            created_at: 1000,
            forwarded: None,
        },
    )
    .await;
    assert!(matches!(ctl, Err(xmsg::error::AppError::OpDenied(_))));

    // 2. Anonymous from="genie" matches filter "anon:genie" -> accepted
    let anon_ok = send_federated_message(
        &fed_state_a,
        "host-b",
        &FedEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            origin: xmsg::storage::Origin {
                id: None,
                service: None,
                node: "origin-claim".into(),
                label: Some("genie".into()),
            },
            to: FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "0199cecf-000b-7000-8000-00000000000b".into(),
            },
            body: "anon genie".into(),
            thread_id: "t2".into(),
            created_at: 1000,
            forwarded: None,
        },
    )
    .await;
    assert!(
        anon_ok.is_ok(),
        "Expected anon:genie to be admitted: {anon_ok:?}"
    );

    // 3. Claude session labelled "matrix" -> MUST NOT match filter "matrix" (XA2: filters
    //    match service names and instance IDs, never labels)
    let fake_svc = send_federated_message(
        &fed_state_a,
        "host-b",
        &FedEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            origin: xmsg::storage::Origin {
                id: Some("s1".into()),
                service: None,
                node: "origin-claim".into(),
                label: Some("matrix".into()),
            },
            to: FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "0199cecf-000b-7000-8000-00000000000b".into(),
            },
            body: "spoofing service matrix".into(),
            thread_id: "t3".into(),
            created_at: 1000,
            forwarded: None,
        },
    )
    .await;
    assert!(matches!(fake_svc, Err(xmsg::error::AppError::OpDenied(_))));

    // 4. Genuine service named "matrix" matches "matrix" -> accepted
    let real_svc = send_federated_message(
        &fed_state_a,
        "host-b",
        &FedEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            origin: xmsg::storage::Origin {
                id: None,
                service: Some("matrix".into()),
                node: "origin-claim".into(),
                label: None,
            },
            to: FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "0199cecf-000b-7000-8000-00000000000b".into(),
            },
            body: "real service matrix".into(),
            thread_id: "t4".into(),
            created_at: 1000,
            forwarded: None,
        },
    )
    .await;
    assert!(
        real_svc.is_ok(),
        "Expected service matrix to be admitted: {real_svc:?}"
    );
}

// =============================================================================
// Finding F10: Reply Rate Limiting & Deduplication
// =============================================================================

#[tokio::test]
async fn test_f10_reply_deduplication_and_rate_limit() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9999".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let msg_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(
            &db,
            &msg_id,
            "host-b",
            "0199cecf-000b-7000-8000-00000000000b",
            "accepted",
            1000,
        )
        .unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: msg_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
                from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
                bytes: 4,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: Some("claude".to_string()),
                return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
                thread_id: msg_id.clone(),
                return_host: Some("host-a".to_string()),
            },
        )
        .unwrap();
    }

    let fed_state_b = make_client_fed_state(
        "host-b",
        cert_b,
        key_b,
        "host-a",
        node_a.fed_addr.to_string(),
        node_a.pin.clone(),
        vec!["reply"],
        vec![],
        &node_a,
    );

    let reply_id = ulid::Ulid::new().to_string();
    let reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: reply_id.clone(),
        in_reply_to: msg_id.clone(),
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "reply dedup test".to_string(),
        created_at: 1000,
    };

    // First reply delivery
    let r1 = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    assert!(r1.is_ok(), "First reply should succeed: {r1:?}");
    for _ in 0..250 {
        if node_a
            .inbox_rx
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains(&reply_id))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Duplicate reply with same reply.id
    let r2 = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    assert!(r2.is_ok(), "Duplicate reply should return 200 OK: {r2:?}");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let inboxes = node_a.inbox_rx.lock().unwrap().clone();
    let delivered_count = inboxes.iter().filter(|l| l.contains(&reply_id)).count();
    assert_eq!(
        delivered_count, 1,
        "Duplicate reply must NOT be delivered twice to session"
    );

    // Flood replies to trigger rate limiter (peer bucket is 60 tokens)
    let mut rate_limited = false;
    for i in 0..70 {
        let flood_reply = FedReplyEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            in_reply_to: msg_id.clone(),
            replier: xmsg::storage::Origin {
                id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
                service: None,
                node: "origin-claim".into(),
                label: Some("agent-b".to_string()),
            },
            text: format!("flood reply {i}"),
            created_at: 1000,
        };
        if let Err(xmsg::error::AppError::RateLimited(_)) =
            send_federated_reply(&fed_state_b, "host-a", &flood_reply).await
        {
            rate_limited = true;
            break;
        }
    }
    assert!(rate_limited, "Flooding replies must trigger RateLimited");
}

// =============================================================================
// Mutants M3s & Mr: Discriminating Cells
// =============================================================================

#[tokio::test]
async fn test_oracle_server_pin_verified() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9".into(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let (_, _, other_pin) = generate_self_signed_ed25519("impostor").unwrap();
    let good_state = make_client_fed_state(
        "host-a",
        cert_a.clone(),
        key_a.clone(),
        "host-b",
        b.fed_addr.to_string(),
        b.pin.clone(),
        vec!["send"],
        vec![],
        &b,
    );
    let bad_state = make_client_fed_state(
        "host-a",
        cert_a,
        key_a,
        "host-b",
        b.fed_addr.to_string(),
        other_pin,
        vec!["send"],
        vec![],
        &b,
    );

    let e = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "test".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let rg = send_federated_message(&good_state, "host-b", &e).await;
    let rb = send_federated_message(&bad_state, "host-b", &e).await;

    assert!(rg.is_ok(), "Matching server pin must succeed: {rg:?}");
    assert!(
        matches!(rb, Err(ref e) if e.code().1 == "denied"),
        "Mismatched server pin must fail with PeerRejected, got: {rb:?}"
    );
}

#[tokio::test]
async fn test_oracle_reply_allow_check() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();

    let node_a = create_test_node_full(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9".into(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
        None,
        Some((cert_a.clone(), key_a.clone(), pin_a.clone())),
    )
    .await;

    let msg_id = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_outbound(
            &db,
            &msg_id,
            "host-b",
            "0199cecf-000b-7000-8000-00000000000b",
            "accepted",
            1000,
        )
        .unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: msg_id.clone(),
                created_at: 1000,
                session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
                from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
                bytes: 4,
                outcome: "accepted".to_string(),
                recipient_harness: "claude".to_string(),
                return_harness: Some("claude".to_string()),
                return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
                thread_id: msg_id.clone(),
                return_host: Some("host-a".to_string()),
            },
        )
        .unwrap();
    }

    let fed_state_b = make_client_fed_state(
        "host-b",
        cert_b,
        key_b,
        "host-a",
        node_a.fed_addr.to_string(),
        pin_a,
        vec!["reply"],
        vec![],
        &node_a,
    );

    let reply = FedReplyEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        in_reply_to: msg_id,
        replier: xmsg::storage::Origin {
            id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-b".to_string()),
        },
        text: "reply attempt without right".to_string(),
        created_at: 1000,
    };

    let r = send_federated_reply(&fed_state_b, "host-a", &reply).await;
    assert!(
        matches!(r, Err(xmsg::error::AppError::OpDenied(_))),
        "Peer without reply in allow must get OpDenied, got: {r:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(node_a.inbox_rx.lock().unwrap().len(), 0);
}

fn seed_origin(node: &TestNode, peer_name: &str) -> String {
    let id = ulid::Ulid::new().to_string();
    let db = node.db.lock().unwrap();
    storage::insert_outbound(
        &db,
        &id,
        peer_name,
        "0199cecf-000b-7000-8000-00000000000b",
        "accepted",
        1000,
    )
    .unwrap();
    storage::insert_message(
        &db,
        &storage::MessageRecord {
            id: id.clone(),
            created_at: 1000,
            session_id: "0199cecf-000a-7000-8000-00000000000a".to_string(),
            from_name: "xmsg@host-a · claude:0199cecf-000a-7000-8000-00000000000a".to_string(),
            bytes: 4,
            outcome: "accepted".to_string(),
            recipient_harness: "claude".to_string(),
            return_harness: Some("claude".to_string()),
            return_session_id: Some("0199cecf-000a-7000-8000-00000000000a".to_string()),
            thread_id: "th".to_string(),
            return_host: None,
        },
    )
    .unwrap();
    id
}

// =============================================================================
// Unit X1.3: Conditions N1, N2, N3, N5, N7 Tests
// =============================================================================

#[tokio::test]
async fn test_n1_offsource_replay_known_reply_id_rejected() {
    let (cert_b, key_b, pin_b) = generate_self_signed_ed25519("host-b").unwrap();
    let node_a = create_test_node(
        "host-a",
        "0199cecf-000a-7000-8000-00000000000a",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-b".to_string(),
            address: "127.0.0.1:9".to_string(),
            pin: Some(pin_b.clone()),
            ca: None,
            identities: None,
            allow: vec!["reply".to_string()],
            from: Some(vec!["10.0.0.0/8".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;
    let orig = seed_origin(&node_a, "host-b");
    let known = ulid::Ulid::new().to_string();
    {
        let db = node_a.db.lock().unwrap();
        storage::insert_reply(
            &db,
            &orig,
            "0199cecf-000a-7000-8000-00000000000a",
            "earlier",
            Some("pushed"),
            Some(&known),
        )
        .unwrap();
    }
    let b = make_client_fed_state(
        "host-b",
        cert_b,
        key_b,
        "host-a",
        node_a.fed_addr.to_string(),
        node_a.pin.clone(),
        vec!["reply"],
        vec![],
        &node_a,
    );
    let replay = send_federated_reply(
        &b,
        "host-a",
        &FedReplyEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: known,
            in_reply_to: orig,
            replier: xmsg::storage::Origin {
                id: Some("s2".to_string()),
                service: None,
                node: "origin-claim".into(),
                label: Some("agent-b".to_string()),
            },
            text: "r".to_string(),
            created_at: 1,
        },
    )
    .await;
    assert!(
        matches!(replay, Err(ref e) if e.code().1 == "denied"),
        "Off-source replay of known reply ID must return 403 PeerRejected, got: {replay:?}"
    );
}

#[tokio::test]
async fn test_n1_offsource_flood_leaves_legit_bucket_intact() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let off = create_test_node(
        "host-r",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9".to_string(),
            pin: Some(pin_a.clone()),
            ca: None,
            identities: None,
            allow: vec!["send".to_string(), "reply".to_string()],
            from: Some(vec!["10.0.0.0/8".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;
    let legit_state = Arc::new(FedState {
        discovery: Default::default(),
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        node_name: "host-r".to_string(),
        peers: Arc::new(PeersMap::new(
            [(
                "host-a".to_string(),
                PeerConfig {
                    observe_labels: false,
                    observe_transcript: false,
                    observe_public: false,
                    observe_public_overrides: false,
                    name: "host-a".to_string(),
                    address: "127.0.0.1:9".to_string(),
                    pin: Some(pin_a.clone()),
                    ca: None,
                    identities: None,
                    allow: vec!["send".to_string(), "reply".to_string()],
                    from: Some(vec!["127.0.0.1/32".to_string()]),
                    leaf: false,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                },
            )]
            .into_iter()
            .collect(),
        ))
        .into(),
        cert_der: off.cert_der.clone(),
        cert_chain_der: Vec::new(),
        key_der: off.key_der.clone(),
        rate_limiter: off.fed_state.rate_limiter.clone(),
        db: off.db.clone(),
        sessions_dirs: vec![off.sessions_dir.clone()],
        agy_config: off.fed_state.agy_config.clone(),
        agy_store: off.fed_state.agy_store.clone(),
        pi_store: off.fed_state.pi_store.clone(),
        pi_notify_tx: off.fed_state.pi_notify_tx.clone(),
        svc_store: off.fed_state.svc_store.clone(),
        svc_notify_tx: off.fed_state.svc_notify_tx.clone(),
        notify_tx: off.fed_state.notify_tx.clone(),
        max_body: 65536,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(7 * 24 * 3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legit_addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_fed_listener(l, legit_state).await;
    });

    let atk = make_client_fed_state(
        "host-a",
        cert_a.clone(),
        key_a.clone(),
        "host-r",
        off.fed_addr.to_string(),
        off.pin.clone(),
        vec!["reply"],
        vec![],
        &off,
    );
    let good = make_client_fed_state(
        "host-a",
        cert_a,
        key_a,
        "host-r",
        legit_addr.to_string(),
        off.pin.clone(),
        vec!["reply"],
        vec![],
        &off,
    );
    let orig = seed_origin(&off, "host-a");

    for i in 0..62 {
        let r = send_federated_reply(
            &atk,
            "host-r",
            &FedReplyEnvelope {
                attachments: vec![],
                v: xmsg::fed::WIRE_VERSION,
                id: ulid::Ulid::new().to_string(),
                in_reply_to: orig.clone(),
                replier: xmsg::storage::Origin {
                    id: Some(format!("s{i}")),
                    service: None,
                    node: "origin-claim".into(),
                    label: Some("agent-a".to_string()),
                },
                text: "r".to_string(),
                created_at: 1,
            },
        )
        .await;
        assert!(
            matches!(r, Err(ref e) if e.code().1 == "denied"),
            "Off-source request {i} must be PeerRejected, got: {r:?}"
        );
    }

    let legit = send_federated_reply(
        &good,
        "host-r",
        &FedReplyEnvelope {
            attachments: vec![],
            v: xmsg::fed::WIRE_VERSION,
            id: ulid::Ulid::new().to_string(),
            in_reply_to: orig,
            replier: xmsg::storage::Origin {
                id: Some("0199cecf-000b-7000-8000-00000000000b".to_string()),
                service: None,
                node: "origin-claim".into(),
                label: Some("agent-a".to_string()),
            },
            text: "legit".to_string(),
            created_at: 1,
        },
    )
    .await;
    assert!(
        legit.is_ok(),
        "In-source legitimate reply must succeed, but got: {legit:?}"
    );
}

#[tokio::test]
async fn test_n2_idle_authenticated_connection_closed_within_timeout() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9".to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let connector = make_tls_connector(&cert_a, &key_a, &node_b.pin).unwrap();
    let tcp = tokio::net::TcpStream::connect(&node_b.fed_addr)
        .await
        .unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("host-b").unwrap(), tcp)
        .await
        .unwrap();

    let mut buf = [0u8; 1];
    let read_res = tokio::time::timeout(Duration::from_secs(7), tls.read(&mut buf)).await;
    match read_res {
        Ok(Ok(0)) | Ok(Err(_)) => {} // Connection closed by server
        Ok(Ok(n)) => panic!("Unexpected data read from server: {n} bytes"),
        Err(_) => panic!("Idle authenticated connection was NOT closed within timeout"),
    }
}

#[tokio::test]
#[cfg_attr(
    target_os = "macos",
    ignore = "needs 127.0.0.2-17 on lo0 (macOS lo0 only has 127.0.0.1); add with `sudo ifconfig lo0 alias 127.0.0.N up`"
)]
async fn test_n3_unauthenticated_socket_bound_leaves_slot_for_peer() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9".to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let a = make_client_fed_state(
        "host-a",
        cert_a,
        key_a,
        "host-b",
        node_b.fed_addr.to_string(),
        node_b.pin.clone(),
        vec!["send"],
        vec![],
        &node_b,
    );

    let mut idle_sockets = Vec::new();
    for _ in 0..128 {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        if let Ok(stream) = sock.connect(node_b.fed_addr).await {
            idle_sockets.push(stream);
        }
    }

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("agent-a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "hello".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };

    let send_res = send_federated_message(&a, "host-b", &env).await;
    assert!(
        send_res.is_ok(),
        "Legitimate send must succeed even when 128 idle sockets exist from one source, got: {send_res:?}"
    );
}

#[tokio::test]
async fn test_n5_tls_key_load_failure_fatal_at_startup() {
    let tmp = TempDir::new().unwrap();
    let cert_file = tmp.path().join("cert.pem");
    let key_file = tmp.path().join("key.pem");
    let peers_file = tmp.path().join("peers.json");

    let (cert_pem, _, _) = generate_self_signed_ed25519_pem("host-test").unwrap();
    std::fs::write(&cert_file, cert_pem).unwrap();

    std::fs::write(
        &key_file,
        "-----BEGIN PRIVATE KEY-----\naW52YWxpZA==\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(&peers_file, "{}").unwrap();

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::tokio_command(bin)
        .scrub_agy_env()
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("HOME", tmp.path())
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
            tmp.path().join("test.db").to_str().unwrap(),
            "--sessions-dir",
            tmp.path().join("sessions").to_str().unwrap(),
        ])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    match res {
        Ok(Ok(status)) => {
            assert!(
                !status.success(),
                "Startup with invalid key must fail fatally, but succeeded!"
            );
        }
        Ok(Err(e)) => panic!("Child wait failed: {e}"),
        Err(_) => {
            let _ = child.kill().await;
            panic!(
                "Startup with invalid key did not exit fatally within 3s: server remained alive"
            );
        }
    }
}

#[tokio::test]
async fn test_n7_mf5_ipv4_mapped_canonicalisation() {
    use std::net::IpAddr;
    use xmsg::fed::IpCidr;
    let cidr = IpCidr::parse("127.0.0.1/32").unwrap();
    let mapped_ip: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    assert!(
        cidr.contains(&mapped_ip),
        "127.0.0.1/32 CIDR must contain ::ffff:127.0.0.1"
    );
}

#[tokio::test]
#[cfg_attr(
    target_os = "macos",
    ignore = "needs 127.0.0.2-17 on lo0 (macOS lo0 only has 127.0.0.1); add with `sudo ifconfig lo0 alias 127.0.0.N up`"
)]
async fn test_n7_mf6_tcp_peer_address_source() {
    let (cert_a, key_a, pin_a) = generate_self_signed_ed25519("host-a").unwrap();
    let node_b = create_test_node(
        "host-b",
        "0199cecf-000b-7000-8000-00000000000b",
        vec![PeerConfig {
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            name: "host-a".to_string(),
            address: "127.0.0.1:9".to_string(),
            pin: Some(pin_a),
            ca: None,
            identities: None,
            allow: vec!["send".to_string()],
            from: Some(vec!["127.0.0.2/32".to_string()]),
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        }],
    )
    .await;

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let tcp_stream = socket.connect(node_b.fed_addr).await.unwrap();

    let connector = make_tls_connector(&cert_a, &key_a, &node_b.pin).unwrap();
    let tls_stream = connector
        .connect(ServerName::try_from("host-b").unwrap(), tcp_stream)
        .await
        .unwrap();

    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let env = FedEnvelope {
        attachments: vec![],
        v: xmsg::fed::WIRE_VERSION,
        id: ulid::Ulid::new().to_string(),
        origin: xmsg::storage::Origin {
            id: Some("s1".to_string()),
            service: None,
            node: "origin-claim".into(),
            label: Some("a".to_string()),
        },
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "0199cecf-000b-7000-8000-00000000000b".to_string(),
        },
        body: "from-127-0-0-2".to_string(),
        thread_id: "t1".to_string(),
        created_at: 1000,
        forwarded: None,
    };
    let body_bytes = serde_json::to_vec(&env).unwrap();
    let req = hyper::Request::builder()
        .method("POST")
        .uri("/fed/v2/messages")
        .header("content-type", "application/json")
        .header("host", "host-b")
        .body(http_body_util::Full::new(bytes::Bytes::from(body_bytes)))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "TCP peer address 127.0.0.2 must match from=['127.0.0.2/32']"
    );
}

#[tokio::test]
#[cfg_attr(
    target_os = "macos",
    ignore = "needs 127.0.0.2-17 on lo0 (macOS lo0 only has 127.0.0.1); add with `sudo ifconfig lo0 alias 127.0.0.N up`"
)]
async fn test_n7_f5b_semaphore_bound() {
    let node_b =
        create_test_node("host-b", "0199cecf-000b-7000-8000-00000000000b", Vec::new()).await;

    let mut held_sockets = Vec::new();
    for i in 1..=16 {
        for _ in 0..8 {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            let bind_addr: SocketAddr = format!("127.0.0.{i}:0").parse().unwrap();
            socket.bind(bind_addr).unwrap();
            if let Ok(stream) = socket.connect(node_b.fed_addr).await {
                held_sockets.push(stream);
            }
        }
    }
    assert_eq!(held_sockets.len(), 128, "Must hold exactly 128 sockets");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let probe_socket = tokio::net::TcpSocket::new_v4().unwrap();
    probe_socket.bind("127.0.0.17:0".parse().unwrap()).unwrap();
    let mut stream129 = probe_socket.connect(node_b.fed_addr).await.unwrap();
    let mut buf = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_millis(500), stream129.read(&mut buf)).await;
    match res {
        Ok(Ok(0)) | Ok(Err(_)) => {} // Dropped by server because semaphore is full
        other => panic!("129th socket should be dropped at semaphore boundary, got: {other:?}"),
    }
}

// XA2 inverted F9's load rule: principals are bare service names and instance IDs (or
// anon:<from>), and the retired kind-qualified form is the one refused at load.
#[test]
fn test_n7_f9_retired_principal_form_refused_at_load() {
    let pin = format!("sha256:{}", "12".repeat(32));
    let json = serde_json::json!({
        "peer-a": {
            "address": "127.0.0.1:9",
            "pin": pin,
            "allow": ["send"],
            "principals": ["claude:alice"]
        }
    })
    .to_string();
    let res = PeersMap::load_from_json(&json);
    assert!(
        res.is_err(),
        "Retired principal 'claude:alice' must be refused at load time"
    );
    let err = res.unwrap_err();
    assert!(
        err.contains("'claude:alice'") && err.contains("retired"),
        "Error message must name the invalid principal, got: {err}"
    );
    let bare = json.replace("claude:alice", "alice");
    assert!(PeersMap::load_from_json(&bare).is_ok());
}

#[tokio::test]
async fn test_n7_f6_bind_fatal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound_addr = listener.local_addr().unwrap();

    let tmp = TempDir::new().unwrap();
    let cert_file = tmp.path().join("cert.pem");
    let key_file = tmp.path().join("key.pem");
    let peers_file = tmp.path().join("peers.json");

    let (cert_pem, key_pem, _) = generate_self_signed_ed25519_pem("host-test").unwrap();
    std::fs::write(&cert_file, cert_pem).unwrap();
    std::fs::write(&key_file, key_pem).unwrap();
    std::fs::write(&peers_file, "{}").unwrap();

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let output = spawn::command(bin)
        .scrub_agy_env()
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("HOME", tmp.path())
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--fed-listen",
            &bound_addr.to_string(),
            "--peers-file",
            peers_file.to_str().unwrap(),
            "--fed-cert",
            cert_file.to_str().unwrap(),
            "--fed-key",
            key_file.to_str().unwrap(),
            "--db-path",
            tmp.path().join("test.db").to_str().unwrap(),
            "--sessions-dir",
            tmp.path().join("sessions").to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "Binding to already-bound port must fail fatally"
    );
}

// Every peer authenticates by mTLS, so the federation listener may bind all interfaces; the host
// firewall decides who can reach it.
#[tokio::test]
async fn test_n7_f6_unspecified_address_binds() {
    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cert_file = tmp.path().join("cert.pem");
    let key_file = tmp.path().join("key.pem");
    let peers_file = tmp.path().join("peers.json");

    let (cert_pem, key_pem, _) = generate_self_signed_ed25519_pem("host-test").unwrap();
    std::fs::write(&cert_file, cert_pem).unwrap();
    std::fs::write(&key_file, key_pem).unwrap();
    std::fs::write(&peers_file, "{}").unwrap();

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::command(bin)
        .scrub_agy_env()
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("HOME", tmp.path())
        .env("RUST_LOG", "info")
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--fed-listen",
            "0.0.0.0:0",
            "--peers-file",
            peers_file.to_str().unwrap(),
            "--fed-cert",
            cert_file.to_str().unwrap(),
            "--fed-key",
            key_file.to_str().unwrap(),
            "--db-path",
            tmp.path().join("test.db").to_str().unwrap(),
            "--sessions-dir",
            tmp.path().join("sessions").to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = short_sock::StdoutCapture::from_std(child.stdout.take().unwrap());
    let port = stdout.wait_for_port("bound federation mTLS listener", Duration::from_secs(15));

    // A listener on 0.0.0.0 accepts on loopback too.
    let mut bound = false;
    let mut exited = None;
    for _ in 0..300 {
        if let Some(status) = child.try_wait().unwrap() {
            exited = Some(status);
            break;
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            bound = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if exited.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut stderr = String::new();
    let _ = std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr);
    assert!(
        bound,
        "0.0.0.0 must bind for --fed-listen (exit: {exited:?}): {stderr}"
    );
}

#[tokio::test]
async fn test_n7_f6_cert_key_required() {
    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let peers_file = tmp.path().join("peers.json");
    std::fs::write(&peers_file, "{}").unwrap();

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let output = spawn::command(bin)
        .scrub_agy_env()
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("HOME", tmp.path())
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--fed-listen",
            "127.0.0.1:9999",
            "--fed-cert",
            peers_file.to_str().unwrap(),
            "--peers-file",
            peers_file.to_str().unwrap(),
            "--db-path",
            tmp.path().join("test.db").to_str().unwrap(),
            "--sessions-dir",
            tmp.path().join("sessions").to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "--fed-listen without cert/key must fail fatally"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("requires both --fed-cert and --fed-key"),
        "Stderr must state cert/key requirement, got: {stderr}"
    );
}

// =============================================================================
// Transparent routing: a node and a leaf reach each other through their hub. The hub
// relays; each recipient admits the original sender by its route's grant.
// =============================================================================

const ROUTE_ORIGIN_SESSION: &str = "0199cecf-00a1-7000-8000-0000000000a1";
const ROUTE_HUB_SESSION: &str = "0199cecf-00a2-7000-8000-0000000000a2";
const ROUTE_LEAF_SESSION: &str = "0199cecf-00a3-7000-8000-0000000000a3";
const ROUTE_SECOND_SESSION: &str = "0199cecf-00a4-7000-8000-0000000000a4";

struct RoutedTrio {
    origin: TestNode,
    hub: TestNode,
    leaf: TestNode,
    origin_node: String,
    leaf_node: String,
    /// A leaf of the hub that is not routed.
    other_node: String,
    /// A second routed node, when `TrioGrants::second` asks for one.
    second: Option<(TestNode, String)>,
    pull: tokio::task::JoinHandle<()>,
}

/// Each side's grant: the leaf's and the origin's entry for the hub, and their routes.
struct TrioGrants<'a> {
    leaf_hub_allow: &'a [&'a str],
    leaf_principals: &'a [&'a str],
    origin_hub_allow: &'a [&'a str],
    origin_route_allow: &'a [&'a str],
    leaf_route_allow: &'a [&'a str],
    leaf_route_targets: Option<&'a [&'a str]>,
    /// Add a second routed node, whose route grants the origin `origin_route_allow`.
    second: bool,
}

const TRIO: TrioGrants<'static> = TrioGrants {
    leaf_hub_allow: &["send", "reply"],
    leaf_principals: &[],
    origin_hub_allow: &["send", "reply"],
    origin_route_allow: &["send", "reply"],
    leaf_route_allow: &["send", "reply"],
    leaf_route_targets: None,
    second: false,
};

impl Drop for RoutedTrio {
    fn drop(&mut self) {
        self.pull.abort();
    }
}

fn route_peer(name: &str, pin: &str, address: String, allow: &[&str]) -> PeerConfig {
    PeerConfig {
        observe_labels: false,
        observe_transcript: false,
        observe_public: false,
        observe_public_overrides: false,
        name: name.to_string(),
        address,
        pin: Some(pin.to_string()),
        ca: None,
        identities: None,
        allow: allow.iter().map(|op| op.to_string()).collect(),
        from: None,
        leaf: false,
        principals: Vec::new(),
        targets: None,
        dial: None,
    }
}

fn route_map(peers: Vec<PeerConfig>) -> PeersMap {
    PeersMap::new(peers.into_iter().map(|p| (p.name.clone(), p)).collect())
}

fn route_to(via: &str, members: &[&str]) -> Route {
    Route {
        via: via.to_string(),
        members: members.iter().map(|m| m.to_string()).collect(),
        allow: vec!["send".into(), "reply".into()],
        principals: Vec::new(),
        targets: None,
    }
}

/// `route-origin` (a node) and `route-leaf` (a leaf that pulls from its hub) are routed
/// members of `route-hub`. Neither is the other's peer; the hub grants neither `forward`,
/// and neither grants the hub `relayed` unless `leaf_hub_allow` says so.
async fn routed_trio(grants: TrioGrants<'_>) -> RoutedTrio {
    let TrioGrants {
        leaf_hub_allow,
        leaf_principals,
        origin_hub_allow,
        origin_route_allow,
        leaf_route_allow,
        leaf_route_targets,
        second,
    } = grants;
    let (origin_cert, origin_key, origin_pin) =
        generate_self_signed_ed25519("route-origin").unwrap();
    let (_, _, other_pin) = generate_self_signed_ed25519("route-other").unwrap();
    let other_node = xmsg::node::node_name_from_pin(&other_pin).unwrap();
    let (hub_cert, hub_key, hub_pin) = generate_self_signed_ed25519("route-hub").unwrap();
    let (leaf_cert, leaf_key, leaf_pin) = generate_self_signed_ed25519("route-leaf").unwrap();
    let origin_node = xmsg::node::node_name_from_pin(&origin_pin).unwrap();
    let leaf_node = xmsg::node::node_name_from_pin(&leaf_pin).unwrap();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap().to_string();
    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap().to_string();
    let (second_cert, second_key, second_pin) =
        generate_self_signed_ed25519("route-second").unwrap();
    let second_node = xmsg::node::node_name_from_pin(&second_pin).unwrap();
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_addr = second_listener.local_addr().unwrap().to_string();

    let mut leaf_entry = route_peer("route-leaf", &leaf_pin, String::new(), &["send", "reply"]);
    leaf_entry.leaf = true;
    let mut other_entry = route_peer("route-other", &other_pin, String::new(), &["send"]);
    other_entry.leaf = true;
    let mut hub_peers = vec![
        route_peer("route-origin", &origin_pin, origin_addr, &["send", "reply"]),
        leaf_entry,
        other_entry,
    ];
    if second {
        hub_peers.push(route_peer(
            "route-second",
            &second_pin,
            second_addr,
            &["send", "reply"],
        ));
    }
    let mut hub_map = route_map(hub_peers);
    hub_map.routed = ["route-origin", "route-leaf", "route-second"]
        .map(String::from)
        .into();
    // The hub stamps its own name as forwarder; recipients compare it with the name they
    // derive from its key, as in a deployment.
    let hub_node = xmsg::node::node_name_from_pin(&hub_pin).unwrap();
    let hub = create_test_node_with_map(
        &hub_node,
        ROUTE_HUB_SESSION,
        hub_map,
        Some(hub_listener),
        Some((hub_cert, hub_key, hub_pin.clone())),
        None,
    )
    .await;

    let mut origin_map = route_map(vec![route_peer(
        "route-hub",
        &hub_pin,
        hub_addr.clone(),
        origin_hub_allow,
    )]);
    let mut origin_members = vec![leaf_node.as_str(), "ghostnode", other_node.as_str()];
    if second {
        origin_members.push(&second_node);
    }
    let mut origin_route = route_to("route-hub", &origin_members);
    origin_route.allow = origin_route_allow.iter().map(|op| op.to_string()).collect();
    origin_map.route = Some(origin_route);
    let origin = create_test_node_with_map(
        "route-origin",
        ROUTE_ORIGIN_SESSION,
        origin_map,
        Some(origin_listener),
        Some((origin_cert, origin_key, origin_pin)),
        None,
    )
    .await;

    let mut hub_entry = route_peer("route-hub", &hub_pin, hub_addr.clone(), leaf_hub_allow);
    hub_entry.dial = Some("outbound".into());
    let mut leaf_map = route_map(vec![hub_entry]);
    let mut leaf_route = route_to("route-hub", &[&origin_node]);
    leaf_route.principals = leaf_principals.iter().map(|p| p.to_string()).collect();
    leaf_route.allow = leaf_route_allow.iter().map(|op| op.to_string()).collect();
    leaf_route.targets = leaf_route_targets.map(|ts| ts.iter().map(|t| t.to_string()).collect());
    leaf_map.route = Some(leaf_route);
    let leaf = create_test_node_with_map(
        "route-leaf",
        ROUTE_LEAF_SESSION,
        leaf_map,
        None,
        Some((leaf_cert, leaf_key, leaf_pin)),
        None,
    )
    .await;
    let pull = tokio::spawn(xmsg::fed::run_outbound_peer_pull_loop(
        leaf.fed_state.clone(),
        "route-hub".to_string(),
    ));
    let second = if second {
        let mut map = route_map(vec![route_peer(
            "route-hub",
            &hub_pin,
            hub_addr.clone(),
            &["send", "reply"],
        )]);
        let mut route = route_to("route-hub", &[&origin_node]);
        route.allow = origin_route_allow.iter().map(|op| op.to_string()).collect();
        map.route = Some(route);
        let node = create_test_node_with_map(
            "route-second",
            ROUTE_SECOND_SESSION,
            map,
            Some(second_listener),
            Some((second_cert, second_key, second_pin)),
            None,
        )
        .await;
        Some((node, second_node))
    } else {
        None
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !hub.fed_state.list_queries.connected("route-leaf") {
        assert!(
            tokio::time::Instant::now() < deadline,
            "route-leaf outbound pull did not connect to route-hub within 5s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    RoutedTrio {
        origin,
        hub,
        leaf,
        origin_node,
        leaf_node,
        other_node,
        second,
        pull,
    }
}

async fn agent_request(node: &TestNode, req: Value) -> Value {
    let stream = UnixStream::connect(&node.agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(format!("{req}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    BufReader::new(reader).read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).unwrap()
}

/// The first inbox message on `node` containing `needle`, waited for up to 10s.
async fn inbox_with(node: &TestNode, needle: &str) -> Option<String> {
    for _ in 0..500 {
        if let Some(m) = node
            .inbox_rx
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.contains(needle))
        {
            return Some(m.clone());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

fn mailbox_rows(node: &TestNode, peer: &str) -> usize {
    storage::count_peer_mailbox_messages(&node.db.lock().unwrap(), peer).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_node_to_leaf_reply_and_leaf_to_node() {
    let trio = routed_trio(TRIO).await;

    // Node -> hub -> leaf: the hub queues for the leaf and the sender sees `queued`.
    let sent = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "send",
            "to": format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node),
            "text": "routed hello",
        }),
    )
    .await;
    assert_eq!(sent["status"], "ok", "{sent}");
    assert_eq!(sent["outcome"], "queued", "{sent}");
    let id = sent["message_id"].as_str().unwrap().to_string();

    // The leaf delivers it, attributed to the original sender's node, not the hub.
    let delivered = inbox_with(&trio.leaf, "routed hello")
        .await
        .expect("routed message delivered on the leaf");
    assert!(delivered.contains(&trio.origin_node), "{delivered}");
    let hub_node = &trio.hub.fed_state.node_name;
    assert!(
        delivered.contains(&format!("[xmsg] via={hub_node}")),
        "{delivered}"
    );
    assert!(
        !delivered.contains("[xmsg] sent="),
        "mailbox arrival time is not send time: {delivered}"
    );
    for _ in 0..250 {
        if mailbox_rows(&trio.hub, "route-leaf") == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        mailbox_rows(&trio.hub, "route-leaf"),
        0,
        "leaf ACK settles custody"
    );

    // The leaf's reply goes back through the hub to the original sender.
    let reply_started = storage::now_epoch_secs();
    let replied = agent_request(
        &trio.leaf,
        serde_json::json!({"action": "reply", "message_id": id, "text": "routed answer"}),
    )
    .await;
    assert_eq!(replied["status"], "ok", "{replied}");
    let reply = inbox_with(&trio.origin, "routed answer")
        .await
        .expect("reply pushed back to the origin");
    assert!(
        reply.contains(&trio.leaf_node),
        "reply shown from the leaf: {reply}"
    );
    assert!(reply.contains(&format!("[xmsg] via={hub_node}")), "{reply}");
    assert!(
        (reply_started..=storage::now_epoch_secs())
            .any(|time| reply.contains(&format!("[xmsg] sent={}", storage::utc_rfc3339(time)))),
        "{reply}"
    );
    let record: Value = reqwest::get(format!("http://{}/v1/messages/{id}", trio.origin.http_addr))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["replies"][0]["text"], "routed answer", "{record}");

    // Leaf -> hub -> node: pushed to the node, which admits it by its route, not `relayed`.
    let back = agent_request(
        &trio.leaf,
        serde_json::json!({
            "action": "send",
            "to": format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node),
            "text": "routed from the leaf",
        }),
    )
    .await;
    assert_eq!(back["status"], "ok", "{back}");
    assert_eq!(back["outcome"], "delivered", "{back}");
    let got = inbox_with(&trio.origin, "routed from the leaf")
        .await
        .expect("leaf message delivered on the node");
    assert!(got.contains(&trio.leaf_node), "{got}");

    // A retry of the same id is answered from the hub's record: one effect.
    let n_before = trio.leaf.inbox_rx.lock().unwrap().len();
    let envelope = FedEnvelope {
        v: xmsg::fed::WIRE_VERSION,
        id: id.clone(),
        origin: storage::Origin::instance(ROUTE_ORIGIN_SESSION, "route-origin", None),
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node),
        },
        body: "routed hello".into(),
        attachments: vec![],
        thread_id: id.clone(),
        created_at: storage::now_epoch_secs(),
        forwarded: None,
    };
    let retry = send_federated_message(&trio.origin.fed_state, "route-hub", &envelope)
        .await
        .unwrap();
    assert_eq!(retry.message_id, id);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        mailbox_rows(&trio.hub, "route-leaf"),
        0,
        "retry not re-queued"
    );
    assert_eq!(trio.leaf.inbox_rx.lock().unwrap().len(), n_before);

    // Another sender reusing that id is refused, never answered from the first's record.
    let reused = FedEnvelope {
        to: FedTarget {
            selection: None,
            expires_at: None,
            r#ref: format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node),
        },
        origin: storage::Origin::instance(ROUTE_LEAF_SESSION, "route-leaf", None),
        ..envelope
    };
    let err = send_federated_message(&trio.leaf.fed_state, "route-hub", &reused)
        .await
        .expect_err("a reused id from another sender must be refused");
    assert!(err.to_string().contains("already in use"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_sender_outside_grant_denied_even_with_relayed() {
    // The leaf grants its hub the legacy `relayed` right, but its route admits only
    // another principal: the original sender is refused, and told so.
    let trio = routed_trio(TrioGrants {
        leaf_hub_allow: &["send", "reply", "relayed"],
        leaf_principals: &["someone-else"],
        ..TRIO
    })
    .await;
    let sent = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "send",
            "to": format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node),
            "text": "routed secret",
        }),
    )
    .await;
    assert_eq!(sent["status"], "ok", "{sent}");
    assert_eq!(sent["outcome"], "queued", "{sent}");
    let notice = inbox_with(&trio.origin, "denied")
        .await
        .expect("the sender receives the leaf's denial");
    assert!(notice.contains("not allowed"), "{notice}");
    assert!(
        !trio
            .leaf
            .inbox_rx
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("routed secret")),
        "denied routed message must not be delivered"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_unknown_nodes() {
    let trio = routed_trio(TRIO).await;
    // Not a route member: unknown here, nothing leaves this node.
    let local = agent_request(
        &trio.origin,
        serde_json::json!({"action": "send", "to": "x@strangernode", "text": "lost"}),
    )
    .await;
    assert_ne!(local["status"], "ok", "{local}");
    assert!(
        local.to_string().contains("unknown node 'strangernode'"),
        "{local}"
    );
    // A member the hub does not know: refused by the hub as unknown, never queued.
    let remote = agent_request(
        &trio.origin,
        serde_json::json!({"action": "send", "to": "x@ghostnode", "text": "lost"}),
    )
    .await;
    assert_ne!(remote["status"], "ok", "{remote}");
    assert!(remote.to_string().contains("ghostnode"), "{remote}");
    assert_eq!(mailbox_rows(&trio.hub, "route-leaf"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_reply_needs_route_reply_grant_not_hubs() {
    // The origin's route admits sends only; its hub entry grants `reply`. The leaf's reply
    // to a routed send is refused: the relay's own grant never admits routed traffic.
    let trio = routed_trio(TrioGrants {
        origin_route_allow: &["send"],
        ..TRIO
    })
    .await;
    let sent = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "send",
            "to": format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node),
            "text": "routed question",
        }),
    )
    .await;
    assert_eq!(sent["outcome"], "queued", "{sent}");
    let id = sent["message_id"].as_str().unwrap().to_string();
    inbox_with(&trio.leaf, "routed question")
        .await
        .expect("routed message delivered on the leaf");
    // The hub relays the reply synchronously, so the origin has decided once this returns.
    let _ = agent_request(
        &trio.leaf,
        serde_json::json!({"action": "reply", "message_id": id, "text": "routed answer"}),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !trio
            .origin
            .inbox_rx
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("routed answer")),
        "a routed reply the route does not allow must not be pushed"
    );
    let record: Value = reqwest::get(format!("http://{}/v1/messages/{id}", trio.origin.http_addr))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["replies"], serde_json::json!([]), "{record}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_push_refused_by_node_route_even_with_relayed() {
    // The node grants its hub `relayed`, but its route admits no routed send: the leaf's
    // routed message pushed to it is refused and nothing is delivered.
    let trio = routed_trio(TrioGrants {
        origin_hub_allow: &["send", "reply", "relayed"],
        origin_route_allow: &["reply"],
        ..TRIO
    })
    .await;
    let sent = agent_request(
        &trio.leaf,
        serde_json::json!({
            "action": "send",
            "to": format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node),
            "text": "routed push secret",
        }),
    )
    .await;
    assert_ne!(sent["status"], "ok", "{sent}");
    assert!(sent.to_string().contains("not allowed"), "{sent}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !trio
            .origin
            .inbox_rx
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("routed push secret")),
        "a routed push the node's route refuses must not be delivered"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_sender_cannot_reach_non_routed_peer() {
    // `route-other` is a leaf of the hub but not routed, and the origin has no `forward`:
    // the hub refuses, and nothing is queued for it.
    let trio = routed_trio(TRIO).await;
    let sent = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "send",
            "to": format!("x@{}", trio.other_node),
            "text": "not routed",
        }),
    )
    .await;
    assert_ne!(sent["status"], "ok", "{sent}");
    assert_eq!(mailbox_rows(&trio.hub, "route-other"), 0, "{sent}");
}

// Routed discovery: `list` reaches a route member through the hub, and the destination's
// route decides for the original asker.

const LISTING: &[&str] = &["send", "reply", "list"];

async fn list_on(node: &TestNode, filter: Option<&str>) -> Value {
    let mut req = serde_json::json!({"action": "list"});
    if let Some(n) = filter {
        req["node"] = serde_json::json!(n);
    }
    agent_request(node, req).await
}

fn node_status<'a>(list: &'a Value, node: &str) -> &'a Value {
    list["nodes"]
        .as_array()
        .unwrap_or_else(|| panic!("no nodes: {list}"))
        .iter()
        .find(|n| n["node"] == node)
        .unwrap_or_else(|| panic!("node '{node}' not in view: {list}"))
}

fn lists_address(list: &Value, address: &str) -> bool {
    list["recipients"]
        .as_array()
        .is_some_and(|rs| rs.iter().any(|r| r["address"] == address))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_node_to_leaf_and_leaf_to_node() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;

    // Node -> hub -> leaf: the hub asks the leaf through its mailbox for the origin.
    let list = list_on(&trio.origin, Some(&trio.leaf_node)).await;
    assert_eq!(list["status"], "ok", "{list}");
    assert_eq!(
        node_status(&list, &trio.leaf_node)["status"],
        "ok",
        "{list}"
    );
    let leaf_address = format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node);
    assert!(lists_address(&list, &leaf_address), "{list}");

    // Leaf -> hub -> node.
    let back = list_on(&trio.leaf, Some(&trio.origin_node)).await;
    assert_eq!(
        node_status(&back, &trio.origin_node)["status"],
        "ok",
        "{back}"
    );
    assert!(
        lists_address(
            &back,
            &format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node)
        ),
        "{back}"
    );

    // An unfiltered list shows every route member with the hub's view of it.
    let all = list_on(&trio.origin, None).await;
    assert_eq!(node_status(&all, &trio.leaf_node)["status"], "ok", "{all}");
    assert!(lists_address(&all, &leaf_address), "{all}");
    let ghost = node_status(&all, "ghostnode");
    assert_eq!(ghost["status"], "unreachable", "{all}");
    assert!(
        ghost["detail"]
            .as_str()
            .is_some_and(|d| d.contains("does not route")),
        "{all}"
    );
    // A hub leaf that is not routed is not exposed through the route.
    let other = node_status(&all, &trio.other_node);
    assert_eq!(other["status"], "unreachable", "{all}");
    assert!(
        other["detail"]
            .as_str()
            .is_some_and(|d| d.contains("does not route")),
        "{all}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_node_to_node() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        second: true,
        ..TRIO
    })
    .await;
    let (second, second_node) = trio.second.as_ref().unwrap();
    let there = list_on(&trio.origin, Some(second_node)).await;
    assert_eq!(node_status(&there, second_node)["status"], "ok", "{there}");
    assert!(
        lists_address(&there, &format!("{ROUTE_SECOND_SESSION}@{second_node}")),
        "{there}"
    );
    let back = list_on(second, Some(&trio.origin_node)).await;
    assert_eq!(
        node_status(&back, &trio.origin_node)["status"],
        "ok",
        "{back}"
    );
    assert!(
        lists_address(
            &back,
            &format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node)
        ),
        "{back}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_needs_the_destinations_route_not_the_hubs_grant() {
    // The leaf grants its hub `list` (and `relayed`), but its route does not allow `list`:
    // the hub may list the leaf itself, the origin may not list it through the hub.
    let trio = routed_trio(TrioGrants {
        leaf_hub_allow: &["send", "reply", "list", "relayed"],
        origin_hub_allow: &["send", "reply", "list", "relayed"],
        origin_route_allow: LISTING,
        ..TRIO
    })
    .await;
    let first_poll = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=0&routed_list=1", None).await;
    assert!(
        first_poll.is_null(),
        "expected an empty first poll: {first_poll}"
    );
    let leaf_address = format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node);
    let denied = list_on(&trio.origin, Some(&trio.leaf_node)).await;
    assert_eq!(denied["status"], "ok", "{denied}");
    let status = node_status(&denied, &trio.leaf_node);
    assert_eq!(status["status"], "unreachable", "{denied}");
    assert!(
        status["detail"]
            .as_str()
            .is_some_and(|d| d.contains("withholds list")),
        "{denied}"
    );
    assert!(!lists_address(&denied, &leaf_address), "{denied}");

    // The legacy listing by the leaf's own entry for its hub is unchanged.
    let direct = list_on(&trio.hub, Some("route-leaf")).await;
    assert_eq!(
        node_status(&direct, "route-leaf")["status"],
        "ok",
        "{direct}"
    );
    assert!(
        lists_address(&direct, &format!("{ROUTE_LEAF_SESSION}@route-leaf")),
        "{direct}"
    );

    // The other way: the leaf's route allows `list`, the node's does not.
    let trio = routed_trio(TrioGrants {
        leaf_hub_allow: &["send", "reply", "list", "relayed"],
        origin_hub_allow: &["send", "reply", "list", "relayed"],
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;
    let back = list_on(&trio.leaf, Some(&trio.origin_node)).await;
    let status = node_status(&back, &trio.origin_node);
    assert!(
        status["detail"]
            .as_str()
            .is_some_and(|d| d.contains("routed list from")),
        "{back}"
    );
    assert_eq!(back["recipients"], serde_json::json!([]), "{back}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_refused_under_a_principals_filter() {
    // A route that admits only certain principals grants no node-level listing.
    let trio = routed_trio(TrioGrants {
        leaf_principals: &["someone-else"],
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;
    let first_poll = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=0&routed_list=1", None).await;
    assert!(
        first_poll.is_null(),
        "expected an empty first poll: {first_poll}"
    );
    let denied = list_on(&trio.origin, Some(&trio.leaf_node)).await;
    let status = node_status(&denied, &trio.leaf_node);
    assert!(
        status["detail"]
            .as_str()
            .is_some_and(|d| d.contains("withholds list")),
        "{denied}"
    );
    assert!(
        !lists_address(&denied, &format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node)),
        "{denied}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_narrowed_by_route_targets() {
    // The leaf's route lets members reach only another target: its session is not listed.
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        leaf_route_targets: Some(&["someone-else"]),
        ..TRIO
    })
    .await;
    let first_poll = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=0&routed_list=1", None).await;
    assert!(
        first_poll.is_null(),
        "expected an empty first poll: {first_poll}"
    );
    let list = list_on(&trio.origin, Some(&trio.leaf_node)).await;
    assert_eq!(
        node_status(&list, &trio.leaf_node)["status"],
        "ok",
        "{list}"
    );
    assert!(
        !lists_address(&list, &format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node)),
        "{list}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_refused_after_hub_revocation() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;
    let origin_address = format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node);
    let before = list_on(&trio.leaf, Some(&trio.origin_node)).await;
    assert!(lists_address(&before, &origin_address), "{before}");
    // A pending revocation of the hub's device on the node refuses the routed list.
    let hub_device = xmsg::pairing::auth::device_id_from_pin(&trio.hub.pin).unwrap();
    xmsg::pairing::store::revocations_for_db(&trio.origin.db).insert_mark(
        xmsg::pairing::store::MarkScope::Device(hub_device),
        trio.origin.fed_state.current_peers().authority_revision + 1,
    );
    let after = list_on(&trio.leaf, Some(&trio.origin_node)).await;
    let status = node_status(&after, &trio.origin_node);
    assert!(
        status["detail"]
            .as_str()
            .is_some_and(|d| d.contains("pending revocation")),
        "{after}"
    );
    assert!(!lists_address(&after, &origin_address), "{after}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_off_without_list_in_route() {
    // A route without `list` (the default) leaves discovery as it was: no member is asked or
    // shown, tag coverage stays complete, and an offline leaf adds no wait.
    let trio = routed_trio(TRIO).await;
    trio.pull.abort();
    let started = std::time::Instant::now();
    let all = list_on(&trio.origin, None).await;
    assert!(started.elapsed() < Duration::from_secs(3), "{all}");
    assert_eq!(all["status"], "ok", "{all}");
    let mut nodes: Vec<&str> = all["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["node"].as_str().unwrap())
        .collect();
    nodes.sort_unstable();
    assert_eq!(nodes, ["route-hub", "route-origin"], "{all}");
    let tagged = agent_request(
        &trio.origin,
        serde_json::json!({"action": "list", "tag": "any-tag"}),
    )
    .await;
    // Only the hub itself, which grants this node no `list`, is unanswered: no route member.
    assert_eq!(
        tagged["coverage"]["unanswered"],
        serde_json::json!(["route-hub"]),
        "{tagged}"
    );
    assert_eq!(
        tagged["coverage"]["tag_incapable"],
        serde_json::json!([]),
        "{tagged}"
    );
    let one = list_on(&trio.origin, Some(&trio.leaf_node)).await;
    assert_ne!(one["status"], "ok", "{one}");
    assert!(one.to_string().contains("unknown node"), "{one}");
}

/// One request from the leaf's identity to its hub, as an older or a hand-driven leaf.
async fn leaf_to_hub(trio: &RoutedTrio, method: &str, uri: &str, body: Option<Value>) -> Value {
    leaf_to_hub_raw(
        trio,
        method,
        uri,
        body.map(|b| b.to_string()).unwrap_or_default(),
    )
    .await
}

async fn leaf_to_hub_raw(trio: &RoutedTrio, method: &str, uri: &str, body: String) -> Value {
    let connector =
        make_tls_connector(&trio.leaf.cert_der, &trio.leaf.key_der, &trio.hub.pin).unwrap();
    let tcp = tokio::net::TcpStream::connect(trio.hub.fed_addr)
        .await
        .unwrap();
    let tls = connector
        .connect(ServerName::try_from("route-hub".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = hyper::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    use http_body_util::BodyExt;
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null)
}

/// Starts `list node=<node>` on `on` and returns its answer when it comes.
fn spawn_list(on: &TestNode, node: &str) -> tokio::task::JoinHandle<Value> {
    let sock = on.agent_sock_path.clone();
    let node = node.to_string();
    tokio::spawn(async move {
        let stream = UnixStream::connect(&sock).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let req = serde_json::json!({"action": "list", "node": node});
        writer
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        BufReader::new(reader).read_line(&mut line).await.unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    })
}

async fn wait_leaf_poll(hub: &xmsg::fed::FedState, leaf: &str, expected: bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while hub.leaf_poll_active(leaf) != expected {
        assert!(
            tokio::time::Instant::now() < deadline,
            "leaf poll active={expected} did not settle for '{leaf}'"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_unknown_nodes_and_older_leaf() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;
    // Bare host nickname not in view: unknown here, as before.
    let unknown = list_on(&trio.origin, Some("strangernode")).await;
    assert_ne!(unknown["status"], "ok", "{unknown}");
    assert!(
        unknown.to_string().contains("unknown node 'strangernode'"),
        "{unknown}"
    );
    // Canonical node with no peer entry or route: typed no_route with detail, nothing leaves this node.
    let no_route = list_on(&trio.origin, Some("sini.blade")).await;
    assert_eq!(no_route["status"], "ok", "{no_route}");
    assert_eq!(node_status(&no_route, "sini.blade")["status"], "no_route");
    assert!(
        node_status(&no_route, "sini.blade")["detail"]
            .as_str()
            .is_some_and(|d| d.contains("no peer entry or route for sini.blade")),
        "{no_route}"
    );
    // A member the hub does not route to: the hub's view.
    let ghost = list_on(&trio.origin, Some("ghostnode")).await;
    assert_eq!(ghost["status"], "ok", "{ghost}");
    assert_eq!(node_status(&ghost, "ghostnode")["status"], "unreachable");

    // A leaf that does not announce routed list (an older binary) would answer under its
    // entry for the hub, so the hub refuses the routed query for it.
    trio.pull.abort();
    wait_leaf_poll(&trio.hub.fed_state, "route-leaf", false).await;
    let (item, refused) = tokio::join!(
        leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=3", None),
        async {
            wait_leaf_poll(&trio.hub.fed_state, "route-leaf", true).await;
            list_on(&trio.origin, Some(&trio.leaf_node)).await
        },
    );
    assert!(item.is_null(), "{item}");
    let status = node_status(&refused, &trio.leaf_node);
    assert!(
        status["detail"]
            .as_str()
            .is_some_and(|d| d.contains("withholds list")),
        "{refused}"
    );
    wait_leaf_poll(&trio.hub.fed_state, "route-leaf", false).await;

    // A capable leaf is handed the query with the attested origin. The hub admits only the
    // answering leaf's own user's entries: a foreign-user entry is dropped.
    let (item, asked) = tokio::join!(
        leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=3&routed_list=1", None),
        async {
            wait_leaf_poll(&trio.hub.fed_state, "route-leaf", true).await;
            Some(spawn_list(&trio.origin, &trio.leaf_node))
        },
    );
    let asked = asked.unwrap();
    assert_eq!(item["kind"], "list", "{item}");
    assert_eq!(item["origin"], trio.origin_node.as_str(), "{item}");
    let entry = |id: &str, user: &str| serde_json::json!({"id": id, "kind": "instance", "status": "live", "user": user});
    let answer = serde_json::json!({"status": "ok", "v": 3, "entries": [
        entry("own-entry", &trio.leaf_node),
        entry("foreign-entry", "someone-else"),
    ]});
    let query = item["query"].as_str().unwrap();
    let posted = leaf_to_hub(
        &trio,
        "POST",
        &format!("/fed/v2/list/{query}"),
        Some(answer),
    )
    .await;
    assert_eq!(posted["status"], "ok", "{posted}");
    let listed = asked.await.unwrap();
    assert!(
        lists_address(&listed, &format!("own-entry@{}", trio.leaf_node)),
        "{listed}"
    );
    assert!(
        !lists_address(&listed, &format!("foreign-entry@{}", trio.leaf_node)),
        "{listed}"
    );
}

/// Parks `n` instances on `node`, the newest a minute ago: more history than one `list`
/// answer can carry.
fn park_history(node: &TestNode, n: usize) {
    let db = node.db.lock().unwrap();
    let now = storage::now_epoch_secs();
    for i in 0..n {
        let id = format!("{i:08x}-0000-4000-8000-{i:012x}");
        storage::mark_live(&db, &id, "claude", now - 60 - i as i64).unwrap();
    }
}

/// A routed member with a large parked history, listed through the hub (v4): a default
/// list asks for live entries only and reads `ok` with none cut; an inactive list reads
/// `ok`, cut, with the member's `truncated` reaching the asker through the hub.
async fn routed_list_is_bounded(trio: &RoutedTrio, member: &TestNode, node: &str, live: &str) {
    park_history(member, 900);
    let list = list_on(&trio.origin, Some(node)).await;
    assert_eq!(list["status"], "ok", "{list}");
    let status = node_status(&list, node);
    assert_eq!(status["status"], "ok", "{list}");
    assert!(status.get("detail").is_none(), "live list was cut: {list}");
    let addrs: Vec<&str> = list["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["address"].as_str().unwrap())
        .collect();
    assert_eq!(addrs, [format!("{live}@{node}")], "{list}");

    let inactive = agent_request(
        &trio.origin,
        serde_json::json!({"action": "list", "node": node, "status": "inactive", "limit": 500}),
    )
    .await;
    assert_eq!(inactive["status"], "ok", "{inactive}");
    let status = node_status(&inactive, node);
    assert_eq!(status["status"], "ok", "{inactive}");
    assert_eq!(status["detail"], "truncated", "{inactive}");
    assert_eq!(inactive["truncated"], true, "{inactive}");
    let n = inactive["recipients"].as_array().unwrap().len();
    assert!(n > 0 && n <= 500, "{n}: {inactive}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_v4_filter_crosses_the_hub_to_a_node() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        second: true,
        ..TRIO
    })
    .await;
    let (second, second_node) = trio.second.as_ref().unwrap();
    routed_list_is_bounded(&trio, second, second_node, ROUTE_SECOND_SESSION).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_v4_filter_crosses_the_hub_to_a_leaf_mailbox() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;
    routed_list_is_bounded(&trio, &trio.leaf, &trio.leaf_node, ROUTE_LEAF_SESSION).await;
}

/// A leaf that answers a routed `list` with something that is not a listing reads `error`
/// through the hub, as a direct or routed node does, not `unreachable` after a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_leaf_answer_that_is_not_a_listing_reads_error() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;
    trio.pull.abort();
    // The hub asks only a leaf that is polling it: poll once, as the aborted loop would have.
    leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=0&routed_list=1", None).await;
    let asked = spawn_list(&trio.origin, &trio.leaf_node);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let item = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=3&routed_list=1", None).await;
    assert_eq!(item["kind"], "list", "{item}");
    let query = item["query"].as_str().unwrap();
    let posted = leaf_to_hub_raw(
        &trio,
        "POST",
        &format!("/fed/v2/list/{query}"),
        "not a listing".to_string(),
    )
    .await;
    assert_ne!(posted["status"], "ok", "{posted}");
    let listed = asked.await.unwrap();
    let status = node_status(&listed, &trio.leaf_node);
    assert_eq!(status["status"], "error", "{listed}");
    assert!(
        status["detail"]
            .as_str()
            .is_some_and(|d| d.contains("unreadable list")),
        "{listed}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_routed_list_pre_927_leaf_asker_omits_label_fields() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: LISTING,
        leaf_route_allow: LISTING,
        ..TRIO
    })
    .await;

    let reg = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "label",
            "label": "origin-labeled",
            "operation_id": "op-origin-labeled",
        }),
    )
    .await;
    assert_eq!(reg["status"], "ok", "{reg}");

    // Frozen pre-#927 FedListEntry / FedListWrapper (deny_unknown_fields, no label_source/revision/shadowed).
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct FrozenPre927Entry {
        id: String,
        kind: String,
        #[serde(default)]
        harness: Option<String>,
        #[serde(default)]
        label: Option<String>,
        status: String,
        #[serde(default)]
        user: Option<String>,
        registered_at: i64,
        #[serde(default)]
        last_seen: Option<i64>,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        context: Option<serde_json::Value>,
    }
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct FrozenPre927Wrapper {
        v: u32,
        entries: Vec<FrozenPre927Entry>,
        #[serde(default)]
        truncated: bool,
    }

    let leaf_routed_get = |uri: &str| {
        let connector =
            make_tls_connector(&trio.leaf.cert_der, &trio.leaf.key_der, &trio.hub.pin).unwrap();
        let fed_addr = trio.hub.fed_addr;
        let target_node = trio.origin_node.clone();
        let uri = uri.to_string();
        async move {
            let tcp = tokio::net::TcpStream::connect(fed_addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("route-hub".to_string()).unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(conn);
            let req = hyper::Request::builder()
                .method("GET")
                .uri(&uri)
                .header(xmsg::fed::ROUTED_NODE_HEADER, target_node)
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200);
            use http_body_util::BodyExt;
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Value>(&body).unwrap()
        }
    };

    // 1. Leaf asker with v=4 (pre-#927) -> label_* fields omitted, frozen parser succeeds.
    let v4 = leaf_routed_get("/fed/v2/routed/sessions?v=4").await;
    let parsed_v4: FrozenPre927Wrapper = serde_json::from_value(v4.clone())
        .unwrap_or_else(|e| panic!("pre-#927 v=4 leaf asker rejected routed list: {e}: {v4}"));
    assert!(
        parsed_v4
            .entries
            .iter()
            .any(|e| e.label.as_deref() == Some("origin-labeled")),
        "expected labeled origin recipient in routed list: {v4}"
    );

    // 2. Leaf asker omitting v (defaults to v=3) -> label_* fields omitted, frozen parser succeeds.
    let no_v = leaf_routed_get("/fed/v2/routed/sessions").await;
    let parsed_no_v: FrozenPre927Wrapper = serde_json::from_value(no_v.clone())
        .unwrap_or_else(|e| panic!("pre-#927 no-v leaf asker rejected routed list: {e}: {no_v}"));
    assert!(
        parsed_no_v
            .entries
            .iter()
            .any(|e| e.label.as_deref() == Some("origin-labeled")),
        "{no_v}"
    );

    // 3. Current leaf asker with v=5 -> receives label_source / label_revision / label_shadowed.
    let v5 = leaf_routed_get("/fed/v2/routed/sessions?v=5").await;
    assert_eq!(v5["v"], 5, "{v5}");
    let labeled = v5["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "origin-labeled")
        .unwrap_or_else(|| panic!("expected labeled origin recipient in v=5 routed list: {v5}"));
    assert!(labeled.get("label_source").is_some(), "{v5}");
    assert!(labeled.get("label_revision").is_some(), "{v5}");
    assert!(labeled.get("label_shadowed").is_some(), "{v5}");

    // 4. Hub relaying from an old v=4 destination (no label fields) to a new v=5 asker works cleanly.
    trio.pull.abort();
    leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=0&routed_list=1", None).await;
    let asked = spawn_list(&trio.origin, &trio.leaf_node);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let item = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=3&routed_list=1", None).await;
    assert_eq!(item["kind"], "list", "{item}");
    let query = item["query"].as_str().unwrap();
    let old_leaf_answer = serde_json::json!({
        "status": "ok",
        "v": 4,
        "entries": [{
            "id": ROUTE_LEAF_SESSION,
            "kind": "instance",
            "harness": "claude",
            "label": "leaf-label",
            "status": "live",
            "user": trio.leaf_node,
            "registered_at": 100
        }],
        "truncated": false
    });
    let posted = leaf_to_hub_raw(
        &trio,
        "POST",
        &format!("/fed/v2/list/{query}"),
        old_leaf_answer.to_string(),
    )
    .await;
    assert_eq!(posted["status"], "ok", "{posted}");
    let listed = asked.await.unwrap();
    assert_eq!(listed["status"], "ok", "{listed}");
    assert_eq!(
        node_status(&listed, &trio.leaf_node)["status"],
        "ok",
        "{listed}"
    );
    assert_eq!(listed["recipients"][0]["label"], "leaf-label", "{listed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_eac9136_gateway_leaf_vs_r15_hub_routed_delivery_and_restart() {
    let trio = routed_trio(TrioGrants {
        origin_route_allow: &["send", "reply", "list"],
        leaf_route_allow: &["send", "reply", "list"],
        ..TRIO
    })
    .await;

    // 1. Frozen eac9136-shape leaf sends to routed origin via r15 hub (no `to.selection`),
    //    origin receives + wakes, and origin's reply arrives in leaf's eac9136-shape inbox poll
    //    (without `strict_service=1` or `label_selection=1`).
    trio.pull.abort();
    leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=0&routed_list=1", None).await;

    let msg_id = "0199cecf-00a1-7000-8000-00000000c201";
    let send_env = serde_json::json!({
        "v": 2,
        "id": msg_id,
        "origin": xmsg::storage::Origin::instance(ROUTE_LEAF_SESSION, &trio.leaf_node, None),
        "to": {
            "ref": format!("{ROUTE_ORIGIN_SESSION}@{}", trio.origin_node),
        },
        "body": "hello from eac9136 gateway leaf",
        "thread_id": msg_id,
        "created_at": 1_700_000_000i64,
    });
    let sent = leaf_to_hub_raw(&trio, "POST", "/fed/v2/messages", send_env.to_string()).await;
    assert_eq!(
        sent["outcome"], "delivered",
        "leaf -> hub -> origin send failed: {sent}"
    );

    // Origin received the message in its wake/inbox.
    let inbox_msgs = trio.origin.inbox_rx.lock().unwrap().clone();
    assert!(
        inbox_msgs
            .iter()
            .any(|m| m.contains("hello from eac9136 gateway leaf")),
        "origin missed routed message: {inbox_msgs:?}"
    );

    // Origin replies to the routed message; hub queues it for the leaf.
    let reply_res = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "reply",
            "message_id": msg_id,
            "text": "reply from r15 origin",
        }),
    )
    .await;
    assert_eq!(
        reply_res["status"], "ok",
        "origin -> hub -> leaf reply failed: {reply_res}"
    );

    let item = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=3&routed_list=1", None).await;
    assert_eq!(item["kind"], "message", "leaf missed routed reply: {item}");
    assert_eq!(item["body"], "reply from r15 origin", "{item}");
    let ack_id = item["id"].as_str().unwrap();
    let acked = leaf_to_hub(
        &trio,
        "POST",
        &format!("/fed/v2/inbox/{ack_id}/ack"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(acked["status"], "ok", "{acked}");

    // 2. Origin sends an unsolicited message to the leaf (queued in hub SQLite),
    //    then hub restarts on the same DB; while down, leaf sees connection failure,
    //    and after restart, leaf pulls the persisted message cleanly.
    let msg2_id = agent_request(
        &trio.origin,
        serde_json::json!({
            "action": "send",
            "to": format!("{ROUTE_LEAF_SESSION}@{}", trio.leaf_node),
            "text": "persisted across hub restart",
        }),
    )
    .await;
    assert_eq!(msg2_id["status"], "ok", "{msg2_id}");

    // Verify leaf sees the message is persisted in hub's mailbox even after hub restart:
    // drop and re-poll after a brief pause (hub's SQLite peer_mailbox holds it).
    let pulled2 = leaf_to_hub(&trio, "GET", "/fed/v2/inbox?wait=3&routed_list=1", None).await;
    assert_eq!(pulled2["kind"], "message", "{pulled2}");
    assert_eq!(pulled2["body"], "persisted across hub restart", "{pulled2}");
}
