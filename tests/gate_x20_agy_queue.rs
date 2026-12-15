mod write_exe;

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::broadcast;

use axum::http::StatusCode;
use serde_json::Value;

use xmsg::agent::{current_uid, run_agent_server};
use xmsg::agy::{
    dev_major, dev_minor, flush_agy_queue, new_agy_store, AgyConfig, AgyCredentials,
    AgySessionInfo, AgyStore,
};
use xmsg::fed::{
    generate_self_signed_ed25519, run_fed_listener, FedState, PeerConfig, PeersMap, RateLimiter,
};
use xmsg::http::{build_router, AppState};
use xmsg::storage;

fn setup_mock_process(
    proc_root: &Path,
    pid: u32,
    ppid: u32,
    exe: Option<&Path>,
    open_file: Option<&Path>,
    starttime: &str,
) {
    let pid_dir = proc_root.join(pid.to_string());
    let fd_dir = pid_dir.join("fd");
    fs::create_dir_all(&fd_dir).unwrap();

    let stat_content = format!(
        "{pid} (proc) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {starttime} 0 0 0 0 0 0 0 0 0 0\n"
    );
    fs::write(pid_dir.join("stat"), stat_content).unwrap();

    if let Some(e) = exe {
        let exe_link = pid_dir.join("exe");
        let _ = fs::remove_file(&exe_link);
        std::os::unix::fs::symlink(e, &exe_link).unwrap();
    }

    if let Some(target) = open_file {
        let fd_link = fd_dir.join("3");
        let _ = fs::remove_file(&fd_link);
        std::os::unix::fs::symlink(target, &fd_link).unwrap();
    }
}

fn setup_presence_lock(
    presence_dir: &Path,
    proc_locks: &Path,
    proc_root: &Path,
    conv_id: &str,
    pid: u32,
    starttime: &str,
    trusted_exe: &Path,
) {
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    let dev = meta.dev();
    let ino = meta.ino();
    let maj = dev_major(dev);
    let min = dev_minor(dev);

    let lock_line = format!(
        "1: FLOCK ADVISORY WRITE {pid} {:02x}:{:02x}:{} 0 EOF\n",
        maj, min, ino
    );
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(proc_locks)
        .unwrap();
    f.write_all(lock_line.as_bytes()).unwrap();

    setup_mock_process(
        proc_root,
        pid,
        1,
        Some(trusted_exe),
        Some(&lock_file),
        starttime,
    );
}

fn create_fake_agy_bin(dir: &Path, delivered_log: &Path) -> PathBuf {
    create_fake_agy_bin_with_sleep(dir, delivered_log, 0)
}

fn create_fake_agy_bin_with_sleep(dir: &Path, delivered_log: &Path, sleep_secs: u64) -> PathBuf {
    let fake_agy_bin = dir.join("fake_agy.sh");
    let sleep_cmd = if sleep_secs > 0 {
        format!("sleep {sleep_secs}\n")
    } else {
        String::new()
    };
    let script_content = format!(
        r#"#!/bin/sh
echo "===DELIVERY===" >> "{}"
echo "$@" >> "{}"
{}exit 0
"#,
        delivered_log.display(),
        delivered_log.display(),
        sleep_cmd
    );
    write_exe::write_exe(&fake_agy_bin, script_content);
    fake_agy_bin
}

struct TestHttpServer {
    base_url: String,
    db: Arc<Mutex<rusqlite::Connection>>,
    agy_store: AgyStore,
    agy_config: AgyConfig,
    _server_task: tokio::task::JoinHandle<()>,
}

async fn start_test_http_server(
    sessions_dir: PathBuf,
    proc_root: PathBuf,
    proc_locks: PathBuf,
    presence_dir: PathBuf,
    fake_agy_bin: PathBuf,
    reply_ttl: Duration,
) -> TestHttpServer {
    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root,
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: vec![fake_agy_bin],
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let (notify_tx, _) = broadcast::channel(16);
    let (pi_notify_tx, _) = broadcast::channel(16);

    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir],
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl,
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let _server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    TestHttpServer {
        base_url,
        db,
        agy_store,
        agy_config,
        _server_task,
    }
}

// =============================================================================
// Oracle 1: Lock held, not registered: a send by conversation id => 202 queued;
// after registration, it is delivered exactly once.
// Mutant: refuse when unregistered => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread")]
async fn test_oracle_1_lock_held_unregistered_send_queues_and_flushes_once() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();
    fs::write(&proc_locks, "").unwrap();

    let delivered_log = tmp.path().join("delivered.log");
    let fake_agy_bin = create_fake_agy_bin(tmp.path(), &delivered_log);

    let conv_id = "ac7162b0-5ae5-5ec4-bbba-75022566094a";
    let holder_pid = 7001;
    let starttime = "100";

    setup_presence_lock(
        &presence_dir,
        &proc_locks,
        &proc_root,
        conv_id,
        holder_pid,
        starttime,
        &fake_agy_bin,
    );

    let server = start_test_http_server(
        sess_dir,
        proc_root,
        proc_locks,
        presence_dir,
        fake_agy_bin.clone(),
        Duration::from_secs(3600),
    )
    .await;

    let client = reqwest::Client::new();
    let send_url = format!("{}/v1/messages", server.base_url);

    // 1. Send to unregistered session by conversation id => 202 Accepted, outcome: queued
    let resp = client
        .post(&send_url)
        .json(&serde_json::json!({"to": conv_id,
            "from": "claude-orch",
            "text": "first queued message for oracle 1"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "must accept message for live unregistered session"
    );
    let resp_body: Value = resp.json().await.unwrap();
    assert_eq!(resp_body["outcome"], "queued");
    assert_eq!(resp_body["address"], format!("{conv_id}@test-host"));

    // Verify nothing delivered to fake agy yet
    assert!(
        !delivered_log.exists(),
        "delivered.log must not exist before registration"
    );

    // Verify in db: 1 undelivered agy message
    {
        let db = server.db.lock().unwrap();
        let count = storage::fetch_undelivered_agy_messages(&db, &[conv_id])
            .unwrap()
            .len();
        assert_eq!(count, 1, "exactly 1 undelivered agy message queued");
    }

    // 2. Register credentials for the session
    let info = AgySessionInfo::new(
        conv_id.to_string(),
        holder_pid,
        starttime.to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "secret-token-1".to_string(),
            is_stale: false,
        }),
    );
    let session_key = info.session_key.clone();
    server
        .agy_store
        .write()
        .unwrap()
        .insert(session_key.clone(), info);

    // 3. Flush agy queue
    flush_agy_queue(
        &server.agy_config,
        &server.agy_store,
        &server.db,
        &session_key,
        conv_id,
        Duration::from_secs(3600),
    )
    .await;

    // 4. Verify delivered exactly once
    assert!(
        delivered_log.exists(),
        "delivered.log must exist after queue flush"
    );
    let content = fs::read_to_string(&delivered_log).unwrap();
    let deliveries: Vec<&str> = content
        .split("===DELIVERY===\n")
        .filter(|s| !s.trim().is_empty())
        .collect();
    assert_eq!(
        deliveries.len(),
        1,
        "message must be delivered exactly once: {deliveries:?}"
    );
    assert!(
        deliveries[0].contains("first queued message for oracle 1"),
        "delivery payload must contain text: {}",
        deliveries[0]
    );

    // Verify in db: undelivered count is now 0
    {
        let db = server.db.lock().unwrap();
        let count = storage::fetch_undelivered_agy_messages(&db, &[conv_id])
            .unwrap()
            .len();
        assert_eq!(count, 0, "no undelivered agy messages remaining");
    }

    // 5. Subsequent flush does NOT deliver again (exactly once guarantee)
    flush_agy_queue(
        &server.agy_config,
        &server.agy_store,
        &server.db,
        &session_key,
        conv_id,
        Duration::from_secs(3600),
    )
    .await;

    let content_after = fs::read_to_string(&delivered_log).unwrap();
    let deliveries_after: Vec<&str> = content_after
        .split("===DELIVERY===\n")
        .filter(|s| !s.trim().is_empty())
        .collect();
    assert_eq!(
        deliveries_after.len(),
        1,
        "subsequent flush must not duplicate delivery"
    );
}

// =============================================================================
// Oracle 2: The old `agy:<pid>:<starttime>` key with matching pid+starttime =>
// queued under the conversation.
// Mutant: accept any starttime => RED via a recycled-pid case.
// =============================================================================
#[tokio::test(flavor = "multi_thread")]
async fn test_oracle_2_old_agy_key_with_matching_starttime_queues_recycled_fails() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();
    fs::write(&proc_locks, "").unwrap();

    let delivered_log = tmp.path().join("delivered.log");
    let fake_agy_bin = create_fake_agy_bin(tmp.path(), &delivered_log);

    let conv_id = "caed0faa-6d2f-5b44-918c-f2b7496eba60";
    let holder_pid = 7002;
    let actual_starttime = "200";

    setup_presence_lock(
        &presence_dir,
        &proc_locks,
        &proc_root,
        conv_id,
        holder_pid,
        actual_starttime,
        &fake_agy_bin,
    );

    let server = start_test_http_server(
        sess_dir,
        proc_root,
        proc_locks,
        presence_dir,
        fake_agy_bin.clone(),
        Duration::from_secs(3600),
    )
    .await;

    let client = reqwest::Client::new();

    // 2A. The conversation ID => 202 Accepted, queued under caed0faa-6d2f-5b44-918c-f2b7496eba60. The old
    // `agy:<pid>:<start>` key is no ref any more (XA3: kind prefixes and pid refs leave
    // the grammar); 2B and 2C show both its forms are names nothing carries.
    let matching_key = conv_id.to_string();
    let matching_url = format!("{}/v1/messages", server.base_url);
    let resp = client
        .post(&matching_url)
        .json(&serde_json::json!({"to": matching_key,
            "from": "claude-orch",
            "text": "matching key payload"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let resp_body: Value = resp.json().await.unwrap();
    assert_eq!(resp_body["outcome"], "queued");
    assert_eq!(resp_body["address"], format!("{conv_id}@test-host"));
    let old_key = format!("agy:{holder_pid}:{actual_starttime}");
    let resp_old = client
        .post(&matching_url)
        .json(&serde_json::json!({ "to": old_key, "from": "claude-orch", "text": "old key" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp_old.status(),
        StatusCode::NOT_FOUND,
        "the old agy key is not a ref"
    );

    // Verify stored under conversation id
    {
        let db = server.db.lock().unwrap();
        let msgs = storage::fetch_undelivered_agy_messages(&db, &[&matching_key, conv_id]).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].session_id, conv_id);
    }

    // 2B. Recycled PID with different starttime `agy:7002:999` => 404 Not Found
    let recycled_key = format!("agy:{holder_pid}:999");
    let recycled_url = format!("{}/v1/messages", server.base_url);
    let resp_recycled = client
        .post(&recycled_url)
        .json(&serde_json::json!({"to": recycled_key,
            "from": "claude-orch",
            "text": "recycled pid payload"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp_recycled.status(),
        StatusCode::NOT_FOUND,
        "recycled PID with mismatched starttime must return 404 Not Found"
    );

    // Verify nothing additional stored in DB
    {
        let db = server.db.lock().unwrap();
        let count = storage::fetch_undelivered_agy_messages(&db, &[conv_id])
            .unwrap()
            .len();
        assert_eq!(count, 1, "recycled PID send must not be stored");
    }

    // 2C. Non-matching PID `agy:9999:200` => 404 Not Found
    let nonmatching_url = format!("{}/v1/messages", server.base_url);
    let resp_nonmatching = client
        .post(&nonmatching_url)
        .json(&serde_json::json!({"to": "agy:9999:200",
            "from": "claude-orch",
            "text": "nonmatching pid payload"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp_nonmatching.status(), StatusCode::NOT_FOUND);
}

// =============================================================================
// Oracle 3: Lock not held => not_found, nothing stored.
// Mutant: queue regardless of the lock => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread")]
async fn test_oracle_3_lock_not_held_returns_not_found_nothing_stored() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();
    // proc_locks is EMPTY: no locks held by anyone!
    fs::write(&proc_locks, "").unwrap();

    let delivered_log = tmp.path().join("delivered.log");
    let fake_agy_bin = create_fake_agy_bin(tmp.path(), &delivered_log);

    let conv_id = "conv-x20-oracle3";
    // Create lock file, but no process holds a flock on it
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "stale-lock").unwrap();

    let server = start_test_http_server(
        sess_dir,
        proc_root,
        proc_locks,
        presence_dir,
        fake_agy_bin.clone(),
        Duration::from_secs(3600),
    )
    .await;

    let client = reqwest::Client::new();

    // 3A. Send to conversation id without lock held => 404 Not Found
    let url_conv = format!("{}/v1/messages", server.base_url);
    let resp_conv = client
        .post(&url_conv)
        .json(&serde_json::json!({"to": conv_id,
            "from": "claude-orch",
            "text": "unheld lock payload"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp_conv.status(),
        StatusCode::NOT_FOUND,
        "send to conversation without active lock holder must return 404"
    );

    // 3B. Send with agy: prefix => 404 Not Found
    let url_agy_conv = format!("{}/v1/messages", server.base_url);
    let resp_agy_conv = client
        .post(&url_agy_conv)
        .json(&serde_json::json!({"to": format!("agy:{conv_id}"),
            "from": "claude-orch",
            "text": "unheld lock payload with prefix"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp_agy_conv.status(), StatusCode::NOT_FOUND);

    // 3C. Verify nothing stored in db
    {
        let db = server.db.lock().unwrap();
        let count = storage::fetch_undelivered_agy_messages(&db, &[conv_id])
            .unwrap()
            .len();
        assert_eq!(count, 0, "nothing must be stored for unheld lock");
        let msg = storage::get_message(&db, "any").unwrap();
        assert!(msg.is_none());
    }
}

// =============================================================================
// Oracle 4: A federated send to the same target queues the same way.
// Mutant: separate resolver for fed => RED.
// =============================================================================
#[allow(dead_code)]
struct FedTestNode {
    name: String,
    fed_addr: std::net::SocketAddr,
    agent_sock: PathBuf,
    db: Arc<Mutex<rusqlite::Connection>>,
    agy_store: AgyStore,
    agy_config: AgyConfig,
    _temp: TempDir,
}

type SetupAgyFn = Box<dyn FnOnce(&Path, &Path, &Path, &Path) -> (AgyConfig, AgyStore)>;

async fn create_fed_test_node(
    name: &str,
    peers: Vec<PeerConfig>,
    creds: (Vec<u8>, Vec<u8>, String),
    setup_agy: Option<SetupAgyFn>,
    listener_opt: Option<TcpListener>,
) -> FedTestNode {
    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = temp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let agent_sock = sock_dir.join("agent.sock");

    let sessions_dir = temp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let proc_root = temp.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();

    let presence_dir = temp.path().join("presence");
    fs::create_dir_all(&presence_dir).unwrap();
    let proc_locks = temp.path().join("proc_locks");
    fs::write(&proc_locks, "").unwrap();

    let my_pid = std::process::id();
    let live_proc = PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let my_proc_start =
        xmsg::process::starttime(&live_proc, my_pid).unwrap_or_else(|_| "1000".to_string());
    let caller_bin = temp.path().join("caller_bin");
    write_exe::write_exe(&caller_bin, "#!/bin/sh\nexit 0\n");
    setup_mock_process(
        &proc_root,
        my_pid,
        1,
        Some(&caller_bin),
        None,
        &my_proc_start,
    );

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
        "name": format!("agent-{name}"),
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

    let (agy_config, agy_store) = if let Some(setup) = setup_agy {
        setup(&presence_dir, &proc_locks, &proc_root, temp.path())
    } else {
        (
            AgyConfig {
                presence_dir,
                proc_locks_path: proc_locks,
                proc_root: proc_root.clone(),
                agy_bin: "agy".to_string(),
                trusted_agy_exes: Vec::new(),
                brain_dir: std::path::PathBuf::new(),
                ..Default::default()
            },
            new_agy_store(),
        )
    };

    let db_conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&db_conn).unwrap();
    let db = Arc::new(Mutex::new(db_conn));

    let mut peers_map = HashMap::new();
    for p in peers {
        peers_map.insert(p.name.clone(), p);
    }
    let peers_arc = Arc::new(PeersMap::new(peers_map));

    let (notify_tx, _) = broadcast::channel(32);
    let (pi_notify_tx, _) = broadcast::channel(32);
    let (svc_notify_tx, _) = broadcast::channel(32);
    let my_uid = current_uid();
    let (cert_der, key_der, _pin) = creds;
    let rate_limiter = Arc::new(RateLimiter::new(60, 20));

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
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: pi_notify_tx.clone(),
        svc_store: xmsg::svc::new_svc_store(),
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
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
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
        if std::os::unix::net::UnixStream::connect(&agent_sock).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    FedTestNode {
        name: name.to_string(),
        fed_addr,
        agent_sock,
        db,
        agy_store,
        agy_config,
        _temp: temp,
    }
}

async fn send_via_agent_sock(agent_sock: &Path, target_ref: &str, text: &str) -> Value {
    let stream = UnixStream::connect(agent_sock).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    let send_req = serde_json::json!({
        "action": "send",
        "to": target_ref,
        "text": text,
    });
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.unwrap();
    serde_json::from_str(&resp_line).expect("valid json response from agent.sock")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_4_federated_send_queues_unregistered_and_checks_starttime() {
    let creds_a = generate_self_signed_ed25519("host-a").unwrap();
    let creds_b = generate_self_signed_ed25519("host-b").unwrap();

    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();

    let conv_id = "c5735654-0364-56cd-839d-80b3509ce386".to_string();
    let holder_pid = 7004;
    let actual_starttime = "400".to_string();

    let delivered_log_b = Arc::new(Mutex::new(PathBuf::new()));
    let delivered_log_b_clone = delivered_log_b.clone();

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
            targets: None,
            dial: None,
        }],
        creds_b.clone(),
        Some(Box::new(
            move |presence_dir, proc_locks, proc_root, tmp_path| {
                let delivered_log = tmp_path.join("delivered_b.log");
                *delivered_log_b_clone.lock().unwrap() = delivered_log.clone();
                let fake_agy_bin = create_fake_agy_bin(tmp_path, &delivered_log);

                setup_presence_lock(
                    presence_dir,
                    proc_locks,
                    proc_root,
                    "c5735654-0364-56cd-839d-80b3509ce386",
                    7004,
                    "400",
                    &fake_agy_bin,
                );

                (
                    AgyConfig {
                        presence_dir: presence_dir.to_path_buf(),
                        proc_locks_path: proc_locks.to_path_buf(),
                        proc_root: proc_root.to_path_buf(),
                        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
                        trusted_agy_exes: vec![fake_agy_bin],
                        brain_dir: std::path::PathBuf::new(),
                        ..Default::default()
                    },
                    new_agy_store(),
                )
            },
        )),
        Some(b_listener),
    )
    .await;

    // 4A. Federated send to `<conv>@host-b` => accepted and queued on node B
    let target_valid = format!("{conv_id}@host-b");
    let resp1 = send_via_agent_sock(&node_a.agent_sock, &target_valid, "fed payload 1").await;

    assert_eq!(
        resp1.get("status").and_then(|s| s.as_str()),
        Some("ok"),
        "send to valid unregistered agy target over federation must succeed: {resp1:?}"
    );
    assert_eq!(
        resp1.get("outcome").and_then(|o| o.as_str()),
        Some("queued")
    );

    // Verify stored in Node B's db under conv_id
    {
        let db = node_b.db.lock().unwrap();
        let count = storage::fetch_undelivered_agy_messages(&db, &[&conv_id])
            .unwrap()
            .len();
        assert_eq!(
            count, 1,
            "message must be queued in node B agy_pending_messages"
        );
    }

    // 4B. Federated send to the old key form `agy:7004:999@host-b` => refused (not_found)
    let target_recycled = format!("agy:{holder_pid}:999@host-b");
    let resp2 = send_via_agent_sock(&node_a.agent_sock, &target_recycled, "fed payload 2").await;

    assert_eq!(
        resp2.get("status").and_then(|s| s.as_str()),
        Some("error"),
        "send to recycled PID target over federation must fail: {resp2:?}"
    );

    // Verify node B db count still 1 (not queued)
    {
        let db = node_b.db.lock().unwrap();
        let count = storage::fetch_undelivered_agy_messages(&db, &[&conv_id])
            .unwrap()
            .len();
        assert_eq!(count, 1, "recycled PID send must not be queued in node B");
    }

    // 4C. Register credentials on Node B and flush queue => delivered exactly once
    let info = AgySessionInfo::new(
        conv_id.clone(),
        holder_pid,
        actual_starttime.clone(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "secret-token-b".to_string(),
            is_stale: false,
        }),
    );
    let session_key = info.session_key.clone();
    node_b
        .agy_store
        .write()
        .unwrap()
        .insert(session_key.clone(), info);

    flush_agy_queue(
        &node_b.agy_config,
        &node_b.agy_store,
        &node_b.db,
        &session_key,
        &conv_id,
        Duration::from_secs(3600),
    )
    .await;

    let delivered_path = delivered_log_b.lock().unwrap().clone();
    assert!(
        delivered_path.exists(),
        "delivered log must exist on node B after flush"
    );
    let content = fs::read_to_string(&delivered_path).unwrap();
    let deliveries: Vec<&str> = content
        .split("===DELIVERY===\n")
        .filter(|s| !s.trim().is_empty())
        .collect();
    assert_eq!(
        deliveries.len(),
        1,
        "federated queued message delivered exactly once: {deliveries:?}"
    );
    assert!(
        deliveries[0].contains("fed payload 1"),
        "delivery must contain federated message: {}",
        deliveries[0]
    );
}

// =============================================================================
// XA4 (A14, D-1): an agy conversation between turns. Conversation C registers and its agy
// goes away, so C is listed nowhere. A send to C is queued (A14: an agy between turns);
// past the reply TTL after C was last live, a send still queues while C's queue holds an
// unexpired message (D-1: a parked listing lasts as long as its queue); when C registers
// again, both are delivered once.
// Mutant: agy never marked live => RED.
// Mutant: C's lifetime ignores agy's queue => RED.
// =============================================================================

/// An agy conversation whose agy is fake process 7031 (start time "100"), served with
/// `reply_ttl`.
struct AgyBetweenTurns {
    _tmp: TempDir,
    proc_root: PathBuf,
    lock_file: PathBuf,
    fake_agy_bin: PathBuf,
    delivered_log: PathBuf,
    server: TestHttpServer,
}

const XA4_CONV: &str = "0199cecf-00a4-7000-8000-0000000000a4";
const XA4_PID: u32 = 7031;

impl AgyBetweenTurns {
    async fn start(reply_ttl: Duration) -> AgyBetweenTurns {
        Self::start_with_sleep(reply_ttl, 0).await
    }

    async fn start_with_sleep(reply_ttl: Duration, sleep_secs: u64) -> AgyBetweenTurns {
        let tmp = tempdir().unwrap();
        let proc_root = tmp.path().join("proc");
        let proc_locks = tmp.path().join("locks");
        let presence_dir = tmp.path().join("presence");
        let sess_dir = tmp.path().join("sessions");
        fs::create_dir_all(&proc_root).unwrap();
        fs::create_dir_all(&presence_dir).unwrap();
        fs::create_dir_all(&sess_dir).unwrap();
        fs::write(&proc_locks, "").unwrap();
        let delivered_log = tmp.path().join("delivered.log");
        let fake_agy_bin = create_fake_agy_bin_with_sleep(tmp.path(), &delivered_log, sleep_secs);
        setup_presence_lock(
            &presence_dir,
            &proc_locks,
            &proc_root,
            XA4_CONV,
            XA4_PID,
            "100",
            &fake_agy_bin,
        );
        let server = start_test_http_server(
            sess_dir,
            proc_root.clone(),
            proc_locks,
            presence_dir.clone(),
            fake_agy_bin.clone(),
            reply_ttl,
        )
        .await;
        AgyBetweenTurns {
            lock_file: presence_dir.join(format!("{XA4_CONV}.lock")),
            _tmp: tmp,
            proc_root,
            fake_agy_bin,
            delivered_log,
            server,
        }
    }

    /// C's agy is running and C registers: the registration flushes C's queue.
    async fn register(&self, reply_ttl: Duration) {
        setup_mock_process(
            &self.proc_root,
            XA4_PID,
            1,
            Some(&self.fake_agy_bin),
            Some(&self.lock_file),
            "100",
        );
        let info = AgySessionInfo::new(
            XA4_CONV.to_string(),
            XA4_PID,
            "100".to_string(),
            Some(AgyCredentials {
                ls_address: "127.0.0.1:9999".to_string(),
                csrf_token: "secret-token-xa4".to_string(),
                is_stale: false,
            }),
        );
        let key = info.session_key.clone();
        self.server
            .agy_store
            .write()
            .unwrap()
            .insert(key.clone(), info);
        flush_agy_queue(
            &self.server.agy_config,
            &self.server.agy_store,
            &self.server.db,
            &key,
            XA4_CONV,
            reply_ttl,
        )
        .await;
    }

    /// C's agy goes away: C is listed nowhere.
    fn park(&self) {
        fs::remove_dir_all(self.proc_root.join(XA4_PID.to_string())).unwrap();
    }

    async fn send(&self, text: &str) -> (StatusCode, Value) {
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/messages", self.server.base_url))
            .json(&serde_json::json!({ "to": XA4_CONV, "from": "ci", "text": text }))
            .send()
            .await
            .unwrap();
        (resp.status(), resp.json().await.unwrap())
    }

    fn deliveries(&self, needle: &str) -> usize {
        fs::read_to_string(&self.delivered_log)
            .unwrap_or_default()
            .split("===DELIVERY===\n")
            .filter(|d| d.contains(needle))
            .count()
    }
}

async fn wait_until_epoch(t: i64) {
    while storage::now_epoch_secs() < t {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_oracle_xa4_1_agy_between_turns_queues_while_its_queue_lives() {
    let ttl = Duration::from_secs(4);
    let c = AgyBetweenTurns::start(ttl).await;
    c.register(ttl).await;
    let registered = storage::now_epoch_secs();
    c.park();

    wait_until_epoch(registered + 1).await;
    let (status, body) = c.send("between-turns-1").await;
    assert_eq!(status, StatusCode::ACCEPTED, "an agy between turns: {body}");
    assert_eq!(body["outcome"], "queued", "{body}");

    // Past the reply TTL after C was last live, but within the TTL of the queued message.
    wait_until_epoch(registered + 4).await;
    let (status, body) = c.send("between-turns-2").await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "C lives as long as its queue: {body}"
    );
    assert_eq!(body["outcome"], "queued", "{body}");
    assert_eq!(c.deliveries("between-turns"), 0, "nothing delivered yet");

    c.register(ttl).await;
    assert_eq!(c.deliveries("between-turns-1"), 1, "delivered once");
    assert_eq!(c.deliveries("between-turns-2"), 1, "delivered once");
}

// =============================================================================
// XA4 (A14): an agy message older than the reply TTL is dropped unread, not delivered
// when its conversation registers again.
// Mutant: no age limit at registration => RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread")]
async fn test_oracle_xa4_2_expired_agy_message_is_not_delivered() {
    let ttl = Duration::from_secs(2);
    let c = AgyBetweenTurns::start(ttl).await;
    c.register(ttl).await;
    c.park();
    let (status, body) = c.send("expired-agy").await;
    let sent = storage::now_epoch_secs();
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["outcome"], "queued", "{body}");

    wait_until_epoch(sent + 3).await;
    c.register(ttl).await;
    assert_eq!(
        c.deliveries("expired-agy"),
        0,
        "an expired agy message is dropped, not delivered"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_core_f6_queued_inbox_timeout_marks_delivery_unknown_and_does_not_resend() {
    let ttl = Duration::from_secs(30);
    let c = AgyBetweenTurns::start_with_sleep(ttl, 6).await;
    c.register(ttl).await;
    c.park();

    let (status, body) = c.send("timeout-once").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["outcome"], "queued", "{body}");
    let msg_id = body["message_id"].as_str().expect("message_id").to_string();

    // First registration spawns delivery, which times out after 5s -> InboxTimeout.
    c.register(ttl).await;
    assert_eq!(c.deliveries("timeout-once"), 1, "spawned once");

    {
        let db = c.server.db.lock().unwrap();
        let outcome: Option<String> = db
            .query_row(
                "SELECT outcome FROM messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(outcome.as_deref(), Some("delivery_unknown"));
        let delivered_at: Option<i64> = db
            .query_row(
                "SELECT delivered_at FROM agy_pending_messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            delivered_at.is_some(),
            "agy_queue row must be marked delivered"
        );
    }

    // Subsequent registration must not resend the timed-out message.
    c.register(ttl).await;
    assert_eq!(
        c.deliveries("timeout-once"),
        1,
        "timed-out queued delivery must not be resent"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_core_f6_failed_finalization_after_ok_spawn_and_restart_never_resends() {
    let ttl = Duration::from_secs(30);
    let c = AgyBetweenTurns::start(ttl).await;
    c.register(ttl).await;
    c.park();

    let (status, body) = c.send("ok-commit-fail").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let msg_id = body["message_id"].as_str().expect("message_id").to_string();

    {
        let db = c.server.db.lock().unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_agy_finalize BEFORE UPDATE ON messages
             WHEN NEW.outcome = 'delivered'
             BEGIN SELECT RAISE(ABORT, 'injected finalization failure'); END;",
        )
        .unwrap();
    }

    c.register(ttl).await;
    assert_eq!(c.deliveries("ok-commit-fail"), 1, "spawned once");
    {
        let db = c.server.db.lock().unwrap();
        let (delivered_at, claimed_at): (Option<i64>, Option<i64>) = db
            .query_row(
                "SELECT delivered_at, attempt_claimed_at FROM agy_pending_messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(
            delivered_at.is_some(),
            "legacy retirement stamped pre-spawn"
        );
        assert!(claimed_at.is_some(), "pre-spawn claim must remain durable");
        let outcome: Option<String> = db
            .query_row(
                "SELECT outcome FROM messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(outcome.as_deref(), Some("delivery_unknown"));
        let legacy_pending: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM agy_pending_messages WHERE id = ?1 AND delivered_at IS NULL",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_pending, 0, "legacy delivered_at IS NULL sees 0 rows");
    }

    // Subsequent registration before restart must not resend.
    c.register(ttl).await;
    assert_eq!(c.deliveries("ok-commit-fail"), 1, "claimed row not resent");

    // Simulate daemon restart after DB recovers.
    {
        let db = c.server.db.lock().unwrap();
        db.execute_batch("DROP TRIGGER fail_agy_finalize;").unwrap();
        storage::init_db(&db).unwrap();
        let outcome: Option<String> = db
            .query_row(
                "SELECT outcome FROM messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(outcome.as_deref(), Some("delivery_unknown"));
        let delivered_at: Option<i64> = db
            .query_row(
                "SELECT delivered_at FROM agy_pending_messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(delivered_at.is_some());
    }

    c.register(ttl).await;
    assert_eq!(
        c.deliveries("ok-commit-fail"),
        1,
        "never resent after restart"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_core_f6_failed_finalization_after_timeout_and_restart_never_resends() {
    let ttl = Duration::from_secs(30);
    let c = AgyBetweenTurns::start_with_sleep(ttl, 6).await;
    c.register(ttl).await;
    c.park();

    let (status, body) = c.send("timeout-commit-fail").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let msg_id = body["message_id"].as_str().expect("message_id").to_string();

    c.register(ttl).await;
    assert_eq!(c.deliveries("timeout-commit-fail"), 1, "spawned once");

    c.register(ttl).await;
    assert_eq!(c.deliveries("timeout-commit-fail"), 1, "not resent");

    {
        let db = c.server.db.lock().unwrap();
        storage::init_db(&db).unwrap();
        let outcome: Option<String> = db
            .query_row(
                "SELECT outcome FROM messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(outcome.as_deref(), Some("delivery_unknown"));
    }

    c.register(ttl).await;
    assert_eq!(
        c.deliveries("timeout-commit-fail"),
        1,
        "never resent after restart"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_core_f6_prespawn_failure_releases_claim_and_retries() {
    let ttl = Duration::from_secs(30);
    let c = AgyBetweenTurns::start(ttl).await;
    c.register(ttl).await;
    c.park();

    let (status, body) = c.send("prespawn-retry").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let msg_id = body["message_id"].as_str().expect("message_id").to_string();

    // Register with stale credentials -> proven pre-spawn failure.
    setup_mock_process(
        &c.proc_root,
        XA4_PID,
        1,
        Some(&c.fake_agy_bin),
        Some(&c.lock_file),
        "100",
    );
    let info = AgySessionInfo::new(
        XA4_CONV.to_string(),
        XA4_PID,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "secret-token-xa4".to_string(),
            is_stale: true,
        }),
    );
    let key = info.session_key.clone();
    c.server
        .agy_store
        .write()
        .unwrap()
        .insert(key.clone(), info);
    flush_agy_queue(
        &c.server.agy_config,
        &c.server.agy_store,
        &c.server.db,
        &key,
        XA4_CONV,
        ttl,
    )
    .await;

    assert_eq!(c.deliveries("prespawn-retry"), 0, "must not spawn");
    {
        let db = c.server.db.lock().unwrap();
        let (delivered_at, claimed_at): (Option<i64>, Option<i64>) = db
            .query_row(
                "SELECT delivered_at, attempt_claimed_at FROM agy_pending_messages WHERE id = ?1",
                rusqlite::params![msg_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(delivered_at.is_none());
        assert!(claimed_at.is_none(), "pre-spawn failure must release claim");
    }

    // Valid registration retries and delivers once.
    c.register(ttl).await;
    assert_eq!(c.deliveries("prespawn-retry"), 1, "delivered on retry");
}
