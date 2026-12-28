use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use xmsg::http::{build_router, AppState};
use xmsg::inbox::InboxLine;

fn get_self_proc_start() -> String {
    xmsg::process::starttime(
        std::path::Path::new(xmsg::process::LIVE_PROC_ROOT),
        std::process::id(),
    )
    .expect("live starttime")
}

struct TestHarness {
    _sess_dir: TempDir,
    _sock_dir: TempDir,
    base_url: String,
    received_lines: Arc<Mutex<Vec<String>>>,
    pub app_state: Arc<AppState>,
    stop_signal: Arc<AtomicBool>,
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.stop_signal.store(true, Ordering::Relaxed);
    }
}

async fn start_harness(max_body: usize) -> TestHarness {
    let sess_dir = tempdir().expect("tempdir for sessions");
    let sock_dir = tempdir().expect("tempdir for socket");
    let sock_path = sock_dir.path().join("inbox.sock");

    let my_pid = std::process::id();
    let my_proc_start = get_self_proc_start();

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

    // 1. Live session pointing to live socket
    let live_json = format!(
        r#"{{
            "pid": {my_pid},
            "sessionId": "0199cecf-1234-7000-8000-000000001234",
            "cwd": "/workspace/project-a/my-worker",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": "{my_proc_start}",
            "messagingSocketPath": "{}"
        }}"#,
        sock_path.display()
    );
    fs::write(sess_dir.path().join(format!("{my_pid}.json")), live_json).unwrap();

    // 2. Dead session (PID not running)
    let dead_json = r#"{
        "pid": 4194302,
        "sessionId": "0199cecf-9999-7000-8000-000000009999",
        "cwd": "/workspace/project-b/dead-worker",
        "status": "busy",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": "11111",
        "messagingSocketPath": "/tmp/dead.sock"
    }"#;
    fs::write(sess_dir.path().join("4194302.json"), dead_json).unwrap();

    // 3. Dead socket session (live PID, dead socket)
    let dead_sock_json = format!(
        r#"{{
            "pid": {my_pid},
            "sessionId": "0199cecf-d000-7000-8000-00000000d000",
            "cwd": "/workspace/project-c/dead-sock-worker",
            "status": "busy",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": "{my_proc_start}",
            "messagingSocketPath": "/tmp/non-existent-xmsg-sock-12345.sock"
        }}"#
    );
    fs::write(sess_dir.path().join("dead_sock.json"), dead_sock_json).unwrap();

    // 4. Two live sessions with the same name "twin-worker" for 409 testing
    let twin1_json = format!(
        r#"{{
            "pid": {my_pid},
            "sessionId": "0199cecf-1111-7000-8000-000000001111",
            "cwd": "/workspace/twin1/twin-worker",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": "{my_proc_start}",
            "messagingSocketPath": "{}"
        }}"#,
        sock_path.display()
    );
    fs::write(sess_dir.path().join("twin1.json"), twin1_json).unwrap();

    let twin2_json = format!(
        r#"{{
            "pid": {my_pid},
            "sessionId": "0199cecf-2222-7000-8000-000000002222",
            "cwd": "/workspace/twin2/twin-worker",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": "{my_proc_start}",
            "messagingSocketPath": "{}"
        }}"#,
        sock_path.display()
    );
    fs::write(sess_dir.path().join("twin2.json"), twin2_json).unwrap();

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
            proc_root: PathBuf::from("/proc"),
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
        max_body,
        request_counter: AtomicU64::new(1),
        db: Arc::new(std::sync::Mutex::new(conn)),
        notify_tx,
        reply_ttl: Duration::from_secs(604800),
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

    TestHarness {
        _sess_dir: sess_dir,
        _sock_dir: sock_dir,
        base_url,
        received_lines,
        app_state,
        stop_signal,
    }
}

#[tokio::test]
async fn test_e2e_healthz_200() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();
    let res = client
        .get(format!("{}/healthz", harness.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let health_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(health_val["status"], "ok");
    assert_eq!(health_val["sessions_dir"], "ok");
}

#[tokio::test]
async fn test_e2e_recipients_list_and_query_200() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();
    let get = |q: &'static str| {
        let url = format!("{}/v1/recipients{q}", harness.base_url);
        let client = client.clone();
        async move { client.get(url).send().await.unwrap() }
    };

    // Unfiltered list returns all live sessions (my-worker, dead-sock-worker, twin1, twin2)
    let res = get("").await;
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let entries: Vec<serde_json::Value> =
        serde_json::from_value(res.json::<serde_json::Value>().await.unwrap()["recipients"].take())
            .unwrap();
    assert_eq!(
        entries.len(),
        4,
        "Dead sessions filtered out, 4 live remain"
    );
    assert!(entries
        .iter()
        .all(|e| e["kind"] == "instance" && e["status"] == "live" && e["node"] == "test-host"));

    // Filter by name (a label)
    let filtered: Vec<serde_json::Value> = serde_json::from_value(
        get("?name=my-worker")
            .await
            .json::<serde_json::Value>()
            .await
            .unwrap()["recipients"]
            .take(),
    )
    .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        filtered[0]["address"],
        "0199cecf-1234-7000-8000-000000001234@test-host"
    );
    assert_eq!(filtered[0]["label"], "my-worker");

    // Filter by kind
    let services: Vec<serde_json::Value> = serde_json::from_value(
        get("?kind=service")
            .await
            .json::<serde_json::Value>()
            .await
            .unwrap()["recipients"]
            .take(),
    )
    .unwrap();
    assert!(services.is_empty());
    let instances: Vec<serde_json::Value> = serde_json::from_value(
        get("?kind=instance")
            .await
            .json::<serde_json::Value>()
            .await
            .unwrap()["recipients"]
            .take(),
    )
    .unwrap();
    assert_eq!(instances.len(), 4);
    assert_eq!(
        get("?kind=other").await.status(),
        reqwest::StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn test_e2e_recipient_by_name_200() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let res = client
        .get(format!("{}/v1/recipients?name=my-worker", harness.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let entries: Vec<serde_json::Value> =
        serde_json::from_value(res.json::<serde_json::Value>().await.unwrap()["recipients"].take())
            .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["address"],
        "0199cecf-1234-7000-8000-000000001234@test-host"
    );
    assert!(entries[0].get("messagingSocketPath").is_none());
}

#[tokio::test]
async fn test_e2e_post_message_accepted_202() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let post_body = serde_json::json!({
        "to": "my-worker",
        "from": "claude",
        "text": "hello from test"
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&post_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::ACCEPTED);
    let deliv: serde_json::Value = res.json().await.unwrap();
    assert_eq!(
        deliv["address"],
        "0199cecf-1234-7000-8000-000000001234@test-host"
    );
    assert_eq!(deliv["outcome"], "delivered");

    for _ in 0..250 {
        if !harness.received_lines.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let lines = harness.received_lines.lock().await;
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert!(line.ends_with('\n'));
    let parsed: InboxLine = serde_json::from_str(line).expect("valid wire line JSON");
    assert_eq!(parsed.r#type, "user");
    assert_eq!(parsed.message.role, "user");
    assert!(parsed.message.content.contains("hello from test"));
    assert!(parsed
        .message
        .content
        .contains("from-name=\"claude · anon@test-host\""));
}

/// A dead session file that no request observed live was never listed, so its label
/// answers `not_found` (A14), not `gone`.
#[tokio::test]
async fn test_e2e_post_message_dead_session_never_observed_not_found_404() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let post_body = serde_json::json!({
        "to": "dead-worker",
        "from": "claude",
        "text": "ping"
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&post_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::NOT_FOUND);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "not_found");
}

#[tokio::test]
async fn test_e2e_post_message_unknown_session_not_found_404() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let post_body = serde_json::json!({
        "to": "unknown-ref-xyz",
        "from": "claude",
        "text": "ping"
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&post_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::NOT_FOUND);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "not_found");
}

#[tokio::test]
async fn test_e2e_post_message_ambiguous_conflict_409() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let post_body = serde_json::json!({
        "to": "twin-worker",
        "from": "claude",
        "text": "ping"
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&post_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::CONFLICT);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "ambiguous");
}

#[tokio::test]
async fn test_e2e_post_message_unknown_field_bad_request_400() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let bad_field_body = serde_json::json!({
        "to": "my-worker",
        "from": "claude",
        "text": "hi",
        "unknown_extra": 123
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&bad_field_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "bad_request");
}

#[tokio::test]
async fn test_e2e_post_message_empty_text_bad_request_400() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let empty_text_body = serde_json::json!({
        "to": "my-worker",
        "from": "claude",
        "text": ""
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&empty_text_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "bad_request");
}

#[tokio::test]
async fn test_e2e_post_message_invalid_sender_bad_sender_400() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let bad_sender_body = serde_json::json!({
        "to": "my-worker",
        "from": "   \"\" <> \t  ",
        "text": "valid text"
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&bad_sender_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "bad_sender");
}

#[tokio::test]
async fn test_e2e_post_message_body_too_large_413() {
    let harness = start_harness(256).await;
    let client = reqwest::Client::new();

    let huge_text = "a".repeat(500);
    let huge_body = serde_json::json!({
        "to": "my-worker",
        "from": "claude",
        "text": huge_text
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "payload_too_large");
}

// A body over axum's own 2 MiB cap but under `--max-body` is read and parsed: the bad sender
// answers, not a 413.
#[tokio::test]
async fn test_e2e_post_message_body_over_axum_default_within_max_body() {
    let harness = start_harness(4 << 20).await;
    let client = reqwest::Client::new();

    let body = serde_json::json!({
        "to": "my-worker",
        "from": "   \"\" <> \t  ",
        "text": "a".repeat(3 << 20)
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "bad_sender");
}

#[tokio::test]
async fn test_e2e_post_message_inbox_unavailable_502() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    let post_body = serde_json::json!({
        "to": "dead-sock-worker",
        "from": "claude",
        "text": "hi"
    });
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&post_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_GATEWAY);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "inbox_unavailable");
}

#[tokio::test]
async fn test_e2e_post_message_reserved_session_prefix_400() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    // Red Demo 2 / C1: HTTP POST with from containing ':' or '/' returns 400 Bad Request (bad_sender)
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&serde_json::json!({"to": "my-worker",
            "from": "session:evil",
            "text": "spoofed session prefix"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "bad_sender");
    assert!(err_val["detail"].as_str().unwrap().contains(':'));

    // Also with session/
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&serde_json::json!({"to": "my-worker",
            "from": "session/evil",
            "text": "spoofed session slash prefix"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "bad_sender");
    assert!(err_val["detail"].as_str().unwrap().contains('/'));
}

#[tokio::test]
async fn test_e2e_post_message_pi_queue_full_503() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    // Register a Pi session in the pi_store using current live process
    let my_pid = std::process::id();
    let my_proc_start = get_self_proc_start();
    let pi_session_id = xmsg::claim::mint_uuid_v4();
    {
        let mut store = harness.app_state.pi_store.write().unwrap();
        store.insert(
            pi_session_id.clone(),
            xmsg::pi::PiSessionInfo {
                pid: my_pid,
                session_id: pi_session_id.clone(),
                name: Some("pi-worker".to_string()),
                starttime: my_proc_start,
                registered_at: 1000,
                cwd: "/tmp".to_string(),
                reg: "mint:full".into(),
            },
        );
    }

    // Fill the Pi queue with 100 pending messages
    {
        let db = harness.app_state.db.lock().unwrap();
        db.execute("INSERT INTO label_pins(harness,id,witness,label,source,revision) VALUES('pi',?,'mint:full','pi-worker','launch',1)",[&pi_session_id]).unwrap();
        for i in 0..100 {
            let msg = xmsg::storage::PiPendingMessage {
                id: format!("fill-{i}"),
                session_id: pi_session_id.clone(),
                created_at: 1000,
                from_name: "filler".to_string(),
                bytes: 4,
                text: "fill".to_string(),
                envelope: "env".to_string(),
                delivered_at: None,
            };
            xmsg::storage::insert_pi_message(&db, &msg).unwrap();
        }
    }

    // The 101st message over HTTP must return 503 Service Unavailable
    let res = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&serde_json::json!({"to": "pi-worker",
            "from": "alice",
            "text": "exceeding queue capacity"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        res.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "queue full must return 503 Service Unavailable"
    );
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "service_unavailable");
    assert!(err_val["detail"]
        .as_str()
        .unwrap()
        .contains("queue is full"));
}

#[tokio::test]
async fn test_e2e_post_message_label_rename_same_key_retry_returns_same_receipt() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();
    let body = serde_json::json!({
        "to": "my-worker",
        "from": "claude",
        "text": "hello before rename",
        "idempotency_key": "label-rename-retry-1"
    });

    let res1 = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(res1.status(), reqwest::StatusCode::ACCEPTED);
    let receipt1: serde_json::Value = res1.json().await.unwrap();
    assert_eq!(receipt1["outcome"], "delivered");

    for _ in 0..250 {
        if !harness.received_lines.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(harness.received_lines.lock().await.len(), 1);

    // Rename the holder from my-worker -> renamed-worker.
    let my_pid = std::process::id();
    let my_proc_start = get_self_proc_start();
    let sock_path = harness._sock_dir.path().join("inbox.sock");
    let renamed_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": "0199cecf-1234-7000-8000-000000001234",
        "name": "renamed-worker",
        "cwd": "/workspace/project-a/renamed-worker",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 3000,
        "procStart": my_proc_start,
        "messagingSocketPath": sock_path.display().to_string(),
    });
    fs::write(
        harness._sess_dir.path().join(format!("{my_pid}.json")),
        renamed_json.to_string(),
    )
    .unwrap();

    // Retry with the same idempotency_key after rename: must return the same receipt and deliver once total.
    let res2 = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(res2.status(), reqwest::StatusCode::ACCEPTED);
    let receipt2: serde_json::Value = res2.json().await.unwrap();
    assert_eq!(receipt2, receipt1);
    assert_eq!(harness.received_lines.lock().await.len(), 1);
}

#[tokio::test]
async fn test_e2e_post_message_stale_candidate_replaced_between_resolution_and_admission() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();
    let my_pid = std::process::id();
    let my_proc_start = get_self_proc_start();
    let label = "pi-replace-label";
    let pi_old_id = xmsg::claim::mint_uuid_v4();
    let pi_new_id = xmsg::claim::mint_uuid_v4();

    {
        let mut store = harness.app_state.pi_store.write().unwrap();
        store.insert(
            pi_old_id.clone(),
            xmsg::pi::PiSessionInfo {
                session_id: pi_old_id.clone(),
                name: Some(label.to_string()),
                pid: my_pid,
                starttime: my_proc_start.clone(),
                registered_at: 1000,
                cwd: "/tmp".to_string(),
                reg: "mint:full".into(),
            },
        );
    }

    {
        let db = harness.app_state.db.lock().unwrap();
        db.execute(
            "INSERT INTO label_pins(harness,id,witness,label,source,revision) VALUES('pi',?,'mint:full',?,'launch',1)",
            [&pi_old_id, label],
        )
        .unwrap();
    }

    let (entered_rx, release_tx) =
        xmsg::surface::pause_after_resolve_for_test(&harness.app_state.node_name, label);
    let base_url = harness.base_url.clone();
    let mut send_task = tokio::spawn(async move {
        client
            .post(format!("{base_url}/v1/messages"))
            .json(&serde_json::json!({
                "to": label,
                "from": "claude",
                "text": "must not hit replacement"
            }))
            .send()
            .await
            .unwrap()
    });

    let paused_target = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(5), entered_rx) => {
            res.expect("timed out waiting for post-resolve pause")
                .expect("send reached post-resolve pause")
        }
        early = &mut send_task => {
            let resp = early.unwrap();
            let status = resp.status();
            let body = resp.text().await.unwrap();
            panic!("send finished before post-resolve pause: {status} {body}");
        }
    };
    assert_eq!(paused_target, label);

    // Replace the holder with a different session bearing the same label before admission.
    {
        let mut store = harness.app_state.pi_store.write().unwrap();
        store.remove(&pi_old_id);
        store.insert(
            pi_new_id.clone(),
            xmsg::pi::PiSessionInfo {
                session_id: pi_new_id.clone(),
                name: Some(label.to_string()),
                pid: my_pid,
                starttime: my_proc_start,
                registered_at: 2000,
                cwd: "/tmp".to_string(),
                reg: "mint:full".into(),
            },
        );
    }

    release_tx.send(()).expect("release post-resolve pause");
    let res = send_task.await.unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let err_val: serde_json::Value = res.json().await.unwrap();
    assert_eq!(err_val["error"], "unavailable");
    assert!(err_val["detail"]
        .as_str()
        .unwrap()
        .contains("label registration changed before admission"));

    let delivered_count: i64 = {
        let db = harness.app_state.db.lock().unwrap();
        db.query_row(
            "SELECT COUNT(*) FROM pi_pending_messages WHERE session_id IN (?1, ?2)",
            [&pi_old_id, &pi_new_id],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(delivered_count, 0);
}

#[tokio::test]
async fn test_e2e_frozen_9830f495d_http_send_single_and_ambiguous_holders() {
    let harness = start_harness(65536).await;
    let client = reqwest::Client::new();

    // Exact frozen pre-labels-v2 SendRequest shape from commit 9830f495d.
    let frozen_req = serde_json::json!({
        "to": "my-worker",
        "from": "old-client",
        "text": "hello from 9830f495d"
    });

    // 1. Single holder -> delivers once.
    let res_ok = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&frozen_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res_ok.status(), reqwest::StatusCode::ACCEPTED);
    let body_ok: serde_json::Value = res_ok.json().await.unwrap();
    assert_eq!(body_ok["outcome"], "delivered");

    for _ in 0..250 {
        if !harness.received_lines.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(harness.received_lines.lock().await.len(), 1);

    // 2. Add a second holder with the same label -> ambiguous refusal in old-client-parseable shape, no delivery.
    let my_pid = std::process::id();
    let my_proc_start = get_self_proc_start();
    let sock_path = harness._sock_dir.path().join("inbox.sock");
    let second_holder = serde_json::json!({
        "pid": my_pid,
        "sessionId": "0199cecf-3333-7000-8000-000000003333",
        "name": "my-worker",
        "cwd": "/workspace/project-b/my-worker",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2500,
        "procStart": my_proc_start,
        "messagingSocketPath": sock_path.display().to_string(),
    });
    fs::write(
        harness._sess_dir.path().join("second_holder.json"),
        second_holder.to_string(),
    )
    .unwrap();

    let res_ambig = client
        .post(format!("{}/v1/messages", harness.base_url))
        .json(&frozen_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res_ambig.status(), reqwest::StatusCode::CONFLICT);

    #[derive(serde::Deserialize)]
    struct OldClientErrorBody {
        error: String,
        detail: String,
    }
    let parsed_err: OldClientErrorBody = res_ambig
        .json()
        .await
        .expect("ambiguous refusal must deserialize into pre-labels-v2 error shape");
    assert_eq!(parsed_err.error, "ambiguous");
    assert!(!parsed_err.detail.is_empty());
    assert_eq!(harness.received_lines.lock().await.len(), 1);
}
