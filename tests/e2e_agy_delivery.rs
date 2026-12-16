#[path = "support/spawn.rs"]
mod spawn;
mod write_exe;

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::broadcast;
use write_exe::write_exe;

use xmsg::agy::{dev_major, dev_minor, new_agy_store, AgyConfig, AgyCredentials};
use xmsg::http::{build_router, AppState};

// This process is the attested agy root of the hook tests, and the register server's proc
// watcher registers any descendant carrying agy credentials, including a sibling test's child.
// The tests run one at a time so no sibling child is harvested before a hook registers.
static AGY_ROOT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn test_agy_delivery_env_isolation_and_credentials_lifecycle() {
    let _agy_root = AGY_ROOT.lock().await;
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();

    let my_pid = std::process::id();

    // 1. Create presence lock for c904fe8e-df56-5cf9-8285-e2d97512d4e7
    let conv_id = "c904fe8e-df56-5cf9-8285-e2d97512d4e7";
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    let dev = meta.dev();
    let ino = meta.ino();
    let maj = dev_major(dev);
    let min = dev_minor(dev);

    let locks_content = format!(
        "1: FLOCK ADVISORY WRITE {my_pid} {:02x}:{:02x}:{} 0 EOF\n",
        maj, min, ino
    );
    fs::write(&proc_locks, locks_content).unwrap();

    let pid_dir = proc_root.join(my_pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    let stat_content =
        format!("{my_pid} (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n");
    fs::write(pid_dir.join("stat"), stat_content).unwrap();

    // 2. Create fake agy script
    let fake_agy_bin = tmp.path().join("fake_agy.sh");
    let argv_log = tmp.path().join("captured_argv.txt");
    let env_log = tmp.path().join("captured_env.txt");
    let fail_file = tmp.path().join("fail_unauth");

    let script_content = format!(
        r#"#!/bin/sh
echo "$@" > "{}"
env > "{}"
if [ -f "{}" ]; then
    printf '{{\n  "response": {{}},\n  "error": "rpc error: code = Unauthenticated desc = unauthenticated: invalid CSRF token"\n}}\n'
    exit 1
fi
escaped=$(printf '%s' "$7" | awk 'BEGIN {{ ORS="" }} {{ gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); gsub(/\r/, "\\r"); if (NR > 1) printf "\\n"; printf "%s", $0 }}')
printf '{{\n  "response": {{\n    "sendMessage": {{\n      "recipientId": "%s",\n      "content": "%s"\n    }}\n  }}\n}}\n' "$6" "$escaped"
exit 0
"#,
        argv_log.display(),
        env_log.display(),
        fail_file.display()
    );
    write_exe(&fake_agy_bin, &script_content);

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root,
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();

    // Register initial credentials
    let initial_info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "super-secret-token-xyz".to_string(),
            is_stale: false,
        }),
    );
    let initial_key = initial_info.session_key.clone();
    agy_store
        .write()
        .unwrap()
        .insert(initial_key.clone(), initial_info);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let (notify_tx, _) = broadcast::channel(16);

    let (pi_notify_tx, _) = broadcast::channel(16);
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sess_dir],
        agy_config,
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: Arc::new(Mutex::new(conn)),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let send_url = format!("http://127.0.0.1:{port}/v1/messages");

    // --- Phase 1: Successful Delivery ---
    let resp = client
        .post(&send_url)
        .json(&serde_json::json!({"to": conv_id,
            "from": "claude-orch",
            "text": "Hello Antigravity session!"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), reqwest::StatusCode::ACCEPTED);
    let resp_body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(resp_body["address"], format!("{initial_key}@test-host"));
    let msg_id = resp_body["message_id"].as_str().unwrap().to_string();
    assert!(!msg_id.is_empty());

    // Verify argv: contains session, title, and envelope; NEVER contains csrf_token
    let captured_argv = fs::read_to_string(&argv_log).unwrap();
    assert!(captured_argv.contains("agentapi send-message --title claude-orch · anon@test-host"));
    assert!(captured_argv.contains(conv_id));
    assert!(captured_argv.contains(&format!("[xmsg] from=\"claude-orch · anon@test-host\" message_id={msg_id} — reply with the xmsg reply tool (tools: send, reply, list, replies)")));
    assert!(captured_argv.contains("\n[xmsg] origin_node=test-host\n[xmsg] sent="));
    assert!(captured_argv.contains("\n\nHello Antigravity session!"));
    assert!(
        !captured_argv.contains("super-secret-token-xyz"),
        "Security Invariant: CSRF token MUST NOT appear in argv"
    );

    // Verify env: credentials passed strictly via environment
    let captured_env = fs::read_to_string(&env_log).unwrap();
    assert!(captured_env.contains("ANTIGRAVITY_LS_ADDRESS=127.0.0.1:9999"));
    assert!(captured_env.contains("ANTIGRAVITY_CSRF_TOKEN=super-secret-token-xyz"));

    // --- Phase 2: Unauthenticated / Credentials Stale ---
    fs::write(&fail_file, "trigger fail").unwrap();

    let resp_fail = client
        .post(&send_url)
        .json(&serde_json::json!({
            "to": conv_id,
            "from": "claude-orch",
            "text": "This should fail with credentials_stale"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp_fail.status(), reqwest::StatusCode::ACCEPTED);
    let fail_body: serde_json::Value = resp_fail.json().await.unwrap();
    assert_eq!(fail_body["outcome"], "queued");

    // Verify marked stale in memory store
    {
        let store = agy_store.read().unwrap();
        let creds = store.get(&initial_key).unwrap();
        assert!(
            creds.credentials.as_ref().unwrap().is_stale,
            "Store entry must be marked stale after Unauthenticated error"
        );
        assert!(
            !creds.has_credentials(),
            "has_credentials() must return false when credentials are marked stale"
        );
    }

    // Removing fail_file still queues in agy_pending_messages because store is stale
    fs::remove_file(&fail_file).unwrap();
    let resp_still_stale = client
        .post(&send_url)
        .json(&serde_json::json!({
            "to": conv_id,
            "from": "claude-orch",
            "text": "Still stale before re-registration"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_still_stale.status(), reqwest::StatusCode::ACCEPTED);
    let still_stale_body: serde_json::Value = resp_still_stale.json().await.unwrap();
    assert_eq!(still_stale_body["outcome"], "queued");

    // --- Phase 3: Re-registration Recovery ---
    let refreshed_info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "refreshed-token-456".to_string(),
            is_stale: false,
        }),
    );
    agy_store
        .write()
        .unwrap()
        .insert(refreshed_info.session_key.clone(), refreshed_info);

    let resp_recovered = client
        .post(&send_url)
        .json(&serde_json::json!({
            "to": conv_id,
            "from": "claude-orch",
            "text": "Delivered after refreshed credentials"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp_recovered.status(), reqwest::StatusCode::ACCEPTED);

    // Verify env updated to new token
    let captured_env2 = fs::read_to_string(&env_log).unwrap();
    assert!(captured_env2.contains("ANTIGRAVITY_CSRF_TOKEN=refreshed-token-456"));
}

#[tokio::test]
async fn xa6_exit_zero_body_with_trigger_phrases_delivers_without_stale_and_records_message() {
    let _agy_root = AGY_ROOT.lock().await;
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();

    let my_pid = std::process::id();
    let conv_id = "d904fe8e-df56-5cf9-8285-e2d97512d4e8";
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    let maj = dev_major(meta.dev());
    let min = dev_minor(meta.dev());
    let ino = meta.ino();

    fs::write(
        &proc_locks,
        format!("1: FLOCK ADVISORY WRITE {my_pid} {maj:02x}:{min:02x}:{ino} 0 EOF\n"),
    )
    .unwrap();

    let pid_dir = proc_root.join(my_pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n"),
    )
    .unwrap();

    // Real `agy agentapi send-message` echoes the message body inside `response.sendMessage.content` on exit 0.
    let fake_agy_bin = tmp.path().join("fake_agy_echo.sh");
    let echo_script = r#"#!/bin/sh
escaped=$(printf '%s' "$7" | awk 'BEGIN { ORS="" } { gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); gsub(/\r/, "\\r"); if (NR > 1) printf "\\n"; printf "%s", $0 }')
printf '{\n  "response": {\n    "sendMessage": {\n      "recipientId": "%s",\n      "content": "%s"\n    }\n  }\n}\n' "$6" "$escaped"
exit 0
"#;
    write_exe(&fake_agy_bin, echo_script);

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root,
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let initial_info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "token-xa6-ok".to_string(),
            is_stale: false,
        }),
    );
    let initial_key = initial_info.session_key.clone();
    agy_store
        .write()
        .unwrap()
        .insert(initial_key.clone(), initial_info);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sess_dir],
        agy_config,
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx: broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let recipient_session = xmsg::registry::Session {
        session_id: conv_id.to_string(),
        name: Some("agy".to_string()),
        pid: my_pid,
        cwd: "/tmp".to_string(),
        status: "live".to_string(),
        kind: "interactive".to_string(),
        entrypoint: None,
        version: None,
        started_at: 100,
        updated_at: 100,
        harness: "agy".to_string(),
        registered: Some(true),
    };
    let sender = xmsg::surface::Sender::Anonymous("claude-orch".to_string());

    for phrase in [
        "Investigating Unauthenticated error in logs",
        "Investigating connection refused on port 8787",
        "Failed to connect to bus: Connection refused (os error 111)",
        "rpc error: code = Unauthenticated desc = unauthenticated: invalid CSRF token",
        "rpc error: code = Unavailable desc = connection error",
    ] {
        let send_res = xmsg::surface::send(&state, &sender, conv_id, phrase, None)
            .await
            .expect("exit 0 delivery carrying trigger phrase must succeed");
        assert_eq!(send_res.outcome, "delivered", "phrase={phrase}");
        assert_eq!(send_res.address, format!("{initial_key}@test-host"));

        {
            let store = agy_store.read().unwrap();
            let info = store.get(&initial_key).unwrap();
            assert!(
                !info.credentials.as_ref().unwrap().is_stale,
                "exit 0 body phrase '{phrase}' must never mark credentials stale"
            );
            assert!(info.has_credentials());
        }

        // Verify the message record is present in `messages` and `reply` resolves it.
        {
            let db_lock = db.lock().unwrap();
            let rec = xmsg::storage::get_message(&db_lock, &send_res.message_id)
                .unwrap()
                .expect("messages row must exist after exit 0 delivery");
            assert_eq!(rec.outcome, "delivered");
            assert!(
                xmsg::storage::fetch_undelivered_agy_messages(&db_lock, &[conv_id])
                    .unwrap()
                    .is_empty()
            );
        }

        let reply_res = xmsg::surface::reply(
            &state,
            &recipient_session,
            &send_res.message_id,
            "ack",
            None,
        )
        .await
        .expect("reply must find message_id in messages table");
        assert_eq!(reply_res.message_id, send_res.message_id);
    }
}

#[tokio::test]
async fn xa6_genuine_auth_failure_marks_stale_queues_records_message_rearms_watcher_and_flushes() {
    let _agy_root = AGY_ROOT.lock().await;
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();

    let my_pid = std::process::id();
    let conv_id = "e904fe8e-df56-5cf9-8285-e2d97512d4e9";
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    let maj = dev_major(meta.dev());
    let min = dev_minor(meta.dev());
    let ino = meta.ino();

    fs::write(
        &proc_locks,
        format!("1: FLOCK ADVISORY WRITE {my_pid} {maj:02x}:{min:02x}:{ino} 0 EOF\n"),
    )
    .unwrap();

    let fake_agy_bin = tmp.path().join("fake_agy_xa6.sh");
    let delivered_log = tmp.path().join("delivered_xa6.log");
    let fail_unauth_file = tmp.path().join("fail_unauth_xa6");
    let fail_unavail_file = tmp.path().join("fail_unavail_xa6");
    let hold_reply = tmp.path().join("hold-reply");
    let reply_started = tmp.path().join("reply-started");
    fs::write(&hold_reply, "").unwrap();

    let script_content = format!(
        r#"#!/bin/sh
if [ -f "{}" ]; then
    printf '{{\n  "response": {{}},\n  "error": "rpc error: code = Unauthenticated desc = unauthenticated: invalid CSRF token"\n}}\n'
    exit 1
fi
if [ -f "{}" ]; then
    printf '{{\n  "response": {{}},\n  "error": "rpc error: code = Unavailable desc = connection error: desc = \\"transport: Error while dialing: dial tcp 127.0.0.1:1: connect: connection refused\\""\n}}\n'
    exit 1
fi
case "$7" in
  *"pushed reply while stale"*)
    : > "{}"
    while [ -f "{}" ]; do sleep 0.01; done
    ;;
esac
echo "===DELIVERED===" >> "{}"
echo "$@" >> "{}"
escaped=$(printf '%s' "$7" | awk 'BEGIN {{ ORS="" }} {{ gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); gsub(/\r/, "\\r"); if (NR > 1) printf "\\n"; printf "%s", $0 }}')
printf '{{\n  "response": {{\n    "sendMessage": {{\n      "recipientId": "%s",\n      "content": "%s"\n    }}\n  }}\n}}\n' "$6" "$escaped"
exit 0
"#,
        fail_unauth_file.display(),
        fail_unavail_file.display(),
        reply_started.display(),
        hold_reply.display(),
        delivered_log.display(),
        delivered_log.display()
    );
    write_exe(&fake_agy_bin, &script_content);

    let pid_dir = proc_root.join(my_pid.to_string());
    let fd_dir = pid_dir.join("fd");
    let task_dir = pid_dir.join("task").join(my_pid.to_string());
    fs::create_dir_all(&fd_dir).unwrap();
    fs::create_dir_all(&task_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&fake_agy_bin, pid_dir.join("exe")).unwrap();
    std::os::unix::fs::symlink(&lock_file, fd_dir.join("3")).unwrap();
    fs::write(task_dir.join("children"), "").unwrap();

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root: proc_root.clone(),
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: vec![fake_agy_bin.clone()],
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let initial_info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "stale-token-xa6".to_string(),
            is_stale: false,
        }),
    );
    let initial_key = initial_info.session_key.clone();
    agy_store
        .write()
        .unwrap()
        .insert(initial_key.clone(), initial_info);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sess_dir.clone()],
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx: broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    // Start `run_agy_proc_watcher` while credentials are non-stale so `armed` starts empty.
    let (_arm_tx, arm_rx) = tokio::sync::mpsc::unbounded_channel();
    let watcher_handle = tokio::spawn(xmsg::agy::run_agy_proc_watcher(
        agy_config.clone(),
        agy_store.clone(),
        db.clone(),
        xmsg::agent::current_uid(),
        arm_rx,
        Duration::from_secs(3600),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = xmsg::surface::Sender::Anonymous("claude-orch".to_string());
    let recipient_session = xmsg::registry::Session {
        session_id: conv_id.to_string(),
        name: Some("agy".to_string()),
        pid: my_pid,
        cwd: "/tmp".to_string(),
        status: "live".to_string(),
        kind: "interactive".to_string(),
        entrypoint: None,
        version: None,
        started_at: 100,
        updated_at: 100,
        harness: "agy".to_string(),
        registered: Some(true),
    };

    // 1. Trigger genuine auth failure (exit 1 + JSON `.error` with `code = Unauthenticated` on stdout, stderr empty).
    fs::write(&fail_unauth_file, "fail").unwrap();
    let send_m1 = xmsg::surface::send(
        &state,
        &sender,
        conv_id,
        "message 1 on stale transition",
        None,
    )
    .await
    .expect("genuine auth failure must fall through to agy_pending_messages, not fail send");
    assert_eq!(send_m1.outcome, "queued");
    assert_eq!(send_m1.address, format!("{initial_key}@test-host"));

    {
        let store = agy_store.read().unwrap();
        let info = store.get(&initial_key).unwrap();
        assert!(
            info.credentials.as_ref().unwrap().is_stale,
            "genuine auth failure must mark credentials stale"
        );
        assert!(
            !info.has_credentials(),
            "has_credentials() must be false when credentials are stale"
        );
    }

    // Verify `messages` table recorded `send_m1.message_id` with outcome `queued` so `reply` finds it.
    {
        let db_lock = db.lock().unwrap();
        let rec = xmsg::storage::get_message(&db_lock, &send_m1.message_id)
            .unwrap()
            .expect("messages row must exist when delivery falls through to agy_pending_messages");
        assert_eq!(rec.outcome, "queued");
        let pending = xmsg::storage::fetch_undelivered_agy_messages(&db_lock, &[conv_id]).unwrap();
        assert_eq!(pending.len(), 1);
    }

    let reply_m1 = xmsg::surface::reply(
        &state,
        &recipient_session,
        &send_m1.message_id,
        "reply to queued message",
        None,
    )
    .await
    .expect("reply must find message_id even when initial delivery fell back to queue");
    assert_eq!(reply_m1.message_id, send_m1.message_id);

    // 2. Also verify `push_reply` falls through to `agy_pending_messages` ("pushed") on `CredentialsStale`
    // when `agy_has_creds` is true and `deliver_agy_envelope` fails with JSON `.error` (`code = Unavailable`).
    fs::remove_file(&fail_unauth_file).unwrap();
    fs::write(&fail_unavail_file, "fail").unwrap();
    {
        let mut store = agy_store.write().unwrap();
        store
            .get_mut(&initial_key)
            .unwrap()
            .credentials
            .as_mut()
            .unwrap()
            .is_stale = false;
    }
    let pushed_reply_id = "01M6XA6REPLYPUSH0000000001";
    let push_outcome = xmsg::surface::push_reply(
        &state.local(),
        "agy",
        conv_id,
        &send_m1.message_id,
        pushed_reply_id,
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "pushed reply while stale",
    )
    .await;
    assert_eq!(
        push_outcome, "pushed",
        "push_reply must queue in agy_pending_messages rather than returning sender_gone"
    );
    assert!(
        !agy_store
            .read()
            .unwrap()
            .get(&initial_key)
            .unwrap()
            .has_credentials(),
        "push_reply Unavailable failure must mark credentials stale again"
    );

    // 3. Remove `fail_unavail_file` and expose a descendant process carrying refreshed credentials.
    // Because `deliver_agy_envelope` called `notify_agy_escrow()`, `run_agy_proc_watcher`
    // must wake from `escrow_rx.changed()`, re-arm `conv_id`, harvest the new token, and flush the queue.
    fs::remove_file(&fail_unavail_file).unwrap();
    let child_pid = 99001u32;
    let child_dir = proc_root.join(child_pid.to_string());
    fs::create_dir_all(child_dir.join("fd")).unwrap();
    fs::write(
        child_dir.join("stat"),
        format!("{child_pid} (sh) S {my_pid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0 0 0 0\n"),
    )
    .unwrap();
    fs::write(
        child_dir.join("environ"),
        b"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:9999\0ANTIGRAVITY_CSRF_TOKEN=refreshed-token-xa6\0",
    )
    .unwrap();
    fs::write(task_dir.join("children"), format!("{child_pid} ")).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !reply_started.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the refreshed watcher must start the held reply delivery"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    {
        let conn = db.lock().unwrap();
        let claimed: bool = conn
            .query_row(
                "SELECT attempt_claimed_at IS NOT NULL FROM agy_pending_messages WHERE id = ?1",
                [pushed_reply_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(claimed);
        assert!(
            xmsg::storage::fetch_undelivered_agy_messages(&conn, &[conv_id])
                .unwrap()
                .is_empty(),
            "the pre-spawn claim makes the in-flight reply ineligible for another attempt"
        );
    }
    assert!(
        !fs::read_to_string(&delivered_log)
            .unwrap_or_default()
            .contains("pushed reply while stale"),
        "an empty eligible queue must not prove the reply was delivered"
    );
    fs::remove_file(&hold_reply).unwrap();

    loop {
        let has_fresh = agy_store
            .read()
            .unwrap()
            .get(&initial_key)
            .is_some_and(|info| {
                info.credentials.as_ref().is_some_and(|credentials| {
                    !credentials.is_stale && credentials.csrf_token == "refreshed-token-xa6"
                })
            });
        let message_confirmed =
            xmsg::storage::get_message(&db.lock().unwrap(), &send_m1.message_id)
                .unwrap()
                .is_some_and(|message| message.outcome == "delivered");
        let reply_observed = fs::read_to_string(&delivered_log)
            .unwrap_or_default()
            .contains("pushed reply while stale");
        if has_fresh && message_confirmed && reply_observed {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the re-armed watcher must refresh credentials and deliver both envelopes"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    watcher_handle.abort();

    let delivered_text = fs::read_to_string(&delivered_log).unwrap_or_default();
    assert!(delivered_text.contains("message 1 on stale transition"));
    assert!(delivered_text.contains("pushed reply while stale"));

    let db_lock = db.lock().unwrap();
    let rec_after = xmsg::storage::get_message(&db_lock, &send_m1.message_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec_after.outcome, "delivered");
}

async fn assert_nonzero_exit_not_stale(stdout_payload: &str, stderr_payload: &str) {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();

    let my_pid = std::process::id();
    let conv_id = "f904fe8e-df56-5cf9-8285-e2d97512d4ea";
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    let maj = dev_major(meta.dev());
    let min = dev_minor(meta.dev());
    let ino = meta.ino();

    fs::write(
        &proc_locks,
        format!("1: FLOCK ADVISORY WRITE {my_pid} {maj:02x}:{min:02x}:{ino} 0 EOF\n"),
    )
    .unwrap();

    let pid_dir = proc_root.join(my_pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n"),
    )
    .unwrap();

    let stdout_file = tmp.path().join("fake_stdout.txt");
    let stderr_file = tmp.path().join("fake_stderr.txt");
    fs::write(&stdout_file, stdout_payload).unwrap();
    fs::write(&stderr_file, stderr_payload).unwrap();

    let fake_agy_bin = tmp.path().join("fake_agy_nonzero.sh");
    let script = format!(
        "#!/bin/sh\ncat \"{}\"\ncat \"{}\" >&2\nexit 1\n",
        stdout_file.display(),
        stderr_file.display()
    );
    write_exe(&fake_agy_bin, &script);

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root,
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let initial_info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "token-xa6-nonzero".to_string(),
            is_stale: false,
        }),
    );
    let initial_key = initial_info.session_key.clone();
    agy_store
        .write()
        .unwrap()
        .insert(initial_key.clone(), initial_info);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sess_dir],
        agy_config,
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db,
        notify_tx: broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let sender = xmsg::surface::Sender::Anonymous("claude-orch".to_string());
    let err = xmsg::surface::send(&state, &sender, conv_id, "test body", None)
        .await
        .expect_err("non-auth non-zero exit must fail with InboxUnavailable");
    assert!(
        matches!(err, xmsg::error::AppError::InboxUnavailable(_)),
        "expected InboxUnavailable, got {err:?}"
    );
    let store = agy_store.read().unwrap();
    let info = store.get(&initial_key).unwrap();
    assert!(
        !info.credentials.as_ref().unwrap().is_stale,
        "non-zero exit without auth code in .error must NEVER mark credentials stale"
    );
    assert!(
        info.has_credentials(),
        "non-zero exit without auth code in .error must keep has_credentials() == true"
    );
}

#[tokio::test]
async fn xa6_nonzero_exit_phrases_in_response_without_error_field_not_stale() {
    let _agy_root = AGY_ROOT.lock().await;
    assert_nonzero_exit_not_stale(
        r#"{
  "response": {
    "sendMessage": {
      "recipientId": "f904fe8e-df56-5cf9-8285-e2d97512d4ea",
      "content": "rpc error: code = Unauthenticated desc = unauthenticated: invalid CSRF token; code = Unavailable; connection refused; Connection refused"
    }
  }
}
"#,
        "",
    )
    .await;
}

#[tokio::test]
async fn xa6_nonzero_exit_non_json_stdout_with_phrases_not_stale() {
    let _agy_root = AGY_ROOT.lock().await;
    assert_nonzero_exit_not_stale(
        "rpc error: code = Unauthenticated desc = unauthenticated: invalid CSRF token; code = Unavailable; connection refused; Connection refused\n",
        "",
    )
    .await;
}

#[tokio::test]
async fn xa6_nonzero_exit_phrases_on_stderr_with_non_auth_error_not_stale() {
    let _agy_root = AGY_ROOT.lock().await;
    assert_nonzero_exit_not_stale(
        r#"{
  "response": {},
  "error": "rpc error: code = Internal desc = internal error"
}
"#,
        "rpc error: code = Unauthenticated desc = unauthenticated: invalid CSRF token; code = Unavailable; connection refused; Connection refused\n",
    )
    .await;
}

/// Which fake agy scripts ran.
#[derive(Default, Debug)]
struct Ran {
    holder: bool,
    pinned: bool,
    explicit: bool,
}

/// Re-runs the named test in a child whose PATH is the minimal launchd one and holds no `agy`.
fn in_minimal_path_child(test: &str, child_var: &str) -> bool {
    if std::env::var_os(child_var).is_some() {
        return true;
    }
    assert!(!Path::new("/usr/bin/agy").exists() && !Path::new("/bin/agy").exists());
    let output = spawn::command(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(child_var, "1")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "child failed: {stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

// No --agy-exe: delivery runs the attested holder's own executable, not a PATH lookup.
#[tokio::test]
async fn delivery_runs_the_holder_exe_under_minimal_path_without_agy_exe() {
    let _agy_root = AGY_ROOT.lock().await;
    if !in_minimal_path_child(
        "delivery_runs_the_holder_exe_under_minimal_path_without_agy_exe",
        "XMSG_AGY_HOLDER_CHILD",
    ) {
        return;
    }
    let ran = deliver_with(true, false, false).await;
    assert!(ran.holder, "holder exe was not run: {ran:?}");
}

// Holderless platform (macOS today) with a pin: falls back to the first pinned exe.
#[tokio::test]
async fn delivery_without_a_holder_falls_back_to_the_first_pinned_exe() {
    let _agy_root = AGY_ROOT.lock().await;
    if !in_minimal_path_child(
        "delivery_without_a_holder_falls_back_to_the_first_pinned_exe",
        "XMSG_AGY_PINNED_CHILD",
    ) {
        return;
    }
    let ran = deliver_with(false, true, false).await;
    assert!(ran.pinned, "pinned exe was not run: {ran:?}");
}

#[tokio::test]
async fn explicit_agy_bin_wins_over_holder_and_pin() {
    let _agy_root = AGY_ROOT.lock().await;
    let ran = deliver_with(true, true, true).await;
    assert!(
        ran.explicit && !ran.holder && !ran.pinned,
        "explicit agy_bin must win: {ran:?}"
    );
}

/// `holder`: the synthetic proc entry of the session's pid has an `exe` link to a fake agy.
/// `pin`: `trusted_agy_exes = [fake]`. `explicit`: `agy_bin` is a third fake (else the default).
async fn deliver_with(holder: bool, pin: bool, explicit: bool) -> Ran {
    let tmp = tempdir().unwrap();
    let presence_dir = tmp.path().join("presence");
    fs::create_dir_all(&presence_dir).unwrap();
    let my_pid = std::process::id();
    let proc_root = tmp.path().join("proc");
    let pid_dir = proc_root.join(my_pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n"),
    )
    .unwrap();
    let fake = |name: &str| {
        let bin = tmp.path().join(format!("{name}.sh"));
        let log = tmp.path().join(format!("{name}.ran"));
        write_exe(
            &bin,
            format!("#!/bin/sh\necho ran > \"{}\"\necho '{{}}'\n", log.display()),
        );
        (bin, log)
    };
    let (holder_bin, holder_log) = fake("holder");
    let (pinned_bin, pinned_log) = fake("pinned");
    let (explicit_bin, explicit_log) = fake("explicit");
    if holder {
        std::os::unix::fs::symlink(&holder_bin, pid_dir.join("exe")).unwrap();
    }
    let config = AgyConfig {
        presence_dir,
        proc_locks_path: tmp.path().join("locks"),
        proc_root,
        agy_bin: if explicit {
            explicit_bin.to_string_lossy().to_string()
        } else {
            "agy".to_string()
        },
        trusted_agy_exes: if pin { vec![pinned_bin] } else { Vec::new() },
        brain_dir: PathBuf::new(),
        ..Default::default()
    };
    let store = new_agy_store();
    let conv_id = "e904fe8e-df56-5cf9-8285-e2d97512d4e9";
    let info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "t".to_string(),
            is_stale: false,
        }),
    );
    let key = info.session_key.clone();
    store.write().unwrap().insert(key.clone(), info);
    let session = xmsg::registry::Session {
        session_id: key,
        name: Some(conv_id.to_string()),
        pid: 0,
        cwd: "/".to_string(),
        status: "idle".to_string(),
        kind: "interactive".to_string(),
        entrypoint: None,
        version: None,
        started_at: 0,
        updated_at: 0,
        harness: "agy".to_string(),
        registered: Some(true),
    };
    xmsg::agy::deliver_agy_envelope(&config, &store, &session, "t", "hello")
        .await
        .unwrap();
    Ran {
        holder: holder_log.exists(),
        pinned: pinned_log.exists(),
        explicit: explicit_log.exists(),
    }
}

/// Forced control for the fixture race: a sibling thread forks and execs continuously while
/// fixtures are written and executed. With `write_exe` no exec may fail with ETXTBSY.
#[test]
fn fixtures_written_by_write_exe_never_hit_etxtbsy_under_concurrent_forks() {
    let tmp = tempdir().unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let forker = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            use std::os::unix::process::CommandExt;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // A pre_exec hook forces fork+exec, so each child holds this process's fds until
                // exec: the window the fixture race needs. Plain posix_spawn has no such window.
                let mut c = std::process::Command::new("/bin/sh");
                c.args(["-c", ":"]);
                // SAFETY: the hook does nothing and is async-signal-safe.
                unsafe { c.pre_exec(|| Ok(())) };
                let _ = c.status();
            }
        })
    };
    for i in 0..400 {
        let bin = tmp.path().join(format!("f{i}.sh"));
        write_exe(&bin, "#!/bin/sh\nexit 0\n");
        let r = spawn::command(&bin).status();
        assert!(
            !matches!(&r, Err(e) if e.raw_os_error() == Some(libc::ETXTBSY)),
            "ETXTBSY on fixture {i}"
        );
        assert!(r.unwrap().success());
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    forker.join().unwrap();
}

fn hook_test_app_state(agy_config: AgyConfig, agy_store: xmsg::agy::AgyStore) -> Arc<AppState> {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let (notify_tx, _) = broadcast::channel(16);
    let (pi_notify_tx, _) = broadcast::channel(16);
    Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![],
        agy_config,
        agy_store,
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: Arc::new(Mutex::new(conn)),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_invocation_hook_registers_delivery_and_flushes_queued_message_without_model_command() {
    pre_invocation_hook_delivery(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_invocation_hook_records_environment_after_watcher_wins() {
    pre_invocation_hook_delivery(true).await;
}

async fn pre_invocation_hook_delivery(watcher_first: bool) {
    let _agy_root = AGY_ROOT.lock().await;
    use std::io::Write as _;
    use std::os::unix::io::AsRawFd as _;

    let tmp = tempdir().unwrap();
    let presence_dir = tmp.path().join("presence");
    let bus_dir = tmp.path().join("bus");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&bus_dir).unwrap();
    fs::set_permissions(
        &bus_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();

    let reg_sock = bus_dir.join("register.sock");
    let conv_id = "d904fe8e-df56-5cf9-8285-e2d97512d4e8";
    let canary_csrf = "canary-csrf-46x7-never-leak-token";

    // Hold the presence lock in this process (simulating an attested agy root with NO LS env vars).
    let lock_path = presence_dir.join(format!("{conv_id}.lock"));
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0,
        "test process must acquire presence flock"
    );

    let fake_agy_bin = tmp.path().join("fake_agy.sh");
    let argv_log = tmp.path().join("captured_argv.txt");
    let script_content = format!(
        r#"#!/bin/sh
echo "$@" > "{}"
printf '{{"response":{{"sendMessage":{{"recipientId":"%s","content":"ok"}}}}}}\n' "$6"
exit 0
"#,
        argv_log.display()
    );
    write_exe(&fake_agy_bin, &script_content);

    let agy_store = new_agy_store();
    let agy_config = AgyConfig {
        presence_dir: presence_dir.clone(),
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: vec![std::env::current_exe().unwrap()],
        brain_dir: PathBuf::new(),
        ..Default::default()
    };
    let state = hook_test_app_state(agy_config, agy_store);
    let my_uid = xmsg::agent::current_uid();

    let server_handle = tokio::spawn(xmsg::agy::run_register_server(
        reg_sock.clone(),
        state.clone(),
        my_uid,
        Default::default(),
    ));

    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let http_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Wait for register.sock to bind.
    for _ in 0..50 {
        if reg_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(reg_sock.exists(), "register.sock must exist");

    // Queue a message before PreInvocation runs.
    let client = reqwest::Client::new();
    let send_resp = client
        .post(format!("http://{http_addr}/v1/messages"))
        .json(&serde_json::json!({
            "to": conv_id,
            "text": "hello-without-model-register-cmd",
            "from": "orch"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_resp.status(), reqwest::StatusCode::ACCEPTED);
    let send_json: serde_json::Value = send_resp.json().await.unwrap();
    assert_eq!(send_json["outcome"], "queued");
    assert!(!argv_log.exists(), "must not deliver before hook registers");

    if watcher_first {
        let pid = std::process::id();
        let start = xmsg::process::starttime(&state.agy_config.proc_root, pid).unwrap();
        {
            let db = state.db.lock().unwrap();
            xmsg::locator::record(&db, conv_id, "agy", conv_id, None).unwrap();
            state.agy_store.write().unwrap().insert(
                conv_id.into(),
                xmsg::agy::AgySessionInfo::new_with_credentials(
                    conv_id.into(),
                    pid,
                    start,
                    xmsg::agy::AgyCredentials {
                        ls_address: "127.0.0.1:19998".into(),
                        csrf_token: canary_csrf.into(),
                        is_stale: false,
                    },
                ),
            );
        }
        xmsg::agy::flush_agy_queue(
            &state.agy_config,
            &state.agy_store,
            &state.db,
            conv_id,
            conv_id,
            state.reply_ttl,
        )
        .await;
        assert!(
            argv_log.exists(),
            "watcher state must permit delivery before the hook"
        );
    }

    // The hook's check arms the proc watcher, which then sees the hook process carrying agy
    // credentials. Holding the hook's registration open for several watcher intervals makes the
    // watcher's registration of the same process land inside it on every run: it must not clear
    // the env the hook records.
    xmsg::agy::hook_registration_test_hold::set(xmsg::agy::AGY_PROC_WATCH_INTERVAL * 5);
    // Run PreInvocation hook as a child of the attested agy root, with LS env vars.
    let xmsg_bin = env!("CARGO_BIN_EXE_xmsg");
    let mut hook = spawn::command(xmsg_bin)
        .args([
            "register",
            "agy",
            "--hook",
            "--event",
            "pre-invocation",
            "--sock",
            reg_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:19999")
        .env("ANTIGRAVITY_CSRF_TOKEN", canary_csrf)
        .env_remove("ZELLIJ_SESSION_NAME")
        .env("TMUX_PANE", "%700")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    hook.stdin
        .as_mut()
        .unwrap()
        .write_all(format!(r#"{{"conversationId":"{conv_id}"}}"#).as_bytes())
        .unwrap();
    let out = hook.wait_with_output().unwrap();
    xmsg::agy::hook_registration_test_hold::set(Duration::ZERO);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout.trim(), "{}", "hook must emit {{}} with no prompt");
    assert!(!stdout.contains(canary_csrf), "canary leaked to stdout");
    assert!(!stderr.contains(canary_csrf), "canary leaked to stderr");

    // Wait for flush_agy_queue to invoke fake_agy_bin and mark delivered_at.
    let mut delivered = false;
    for _ in 0..50 {
        if argv_log.exists() {
            let conn = state.db.lock().unwrap();
            let delivered_at: Option<i64> = conn
                .query_row(
                    "SELECT delivered_at FROM agy_pending_messages LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .ok()
                .flatten();
            if delivered_at.is_some() {
                delivered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        delivered,
        "queued message must be delivered without model-run register command"
    );
    let captured = fs::read_to_string(&argv_log).unwrap();
    assert!(captured.contains("hello-without-model-register-cmd"));
    let loc_env: Option<String> = state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT env FROM locator_metadata WHERE native_id = ?1",
            [conv_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        loc_env.is_some(),
        "hook socket registration must record locator_metadata.env (watcher leaves it NULL)"
    );

    if watcher_first {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&loc_env.unwrap()).unwrap(),
            serde_json::json!({"kind":"tmux","ref":"%700"})
        );
        let store = state.agy_store.read().unwrap();
        let observed_address = &store[conv_id].credentials.as_ref().unwrap().ls_address;
        assert_eq!(
            observed_address, "127.0.0.1:19998",
            "locator refresh must retain the usable watcher credentials"
        );
    }

    server_handle.abort();
    http_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_invocation_hook_from_non_descendant_is_refused_without_leaking_canary() {
    let _agy_root = AGY_ROOT.lock().await;
    use std::io::Write as _;
    use std::os::unix::io::AsRawFd as _;

    if let Ok(hold_path) = std::env::var("XMSG_TEST_FLOCK_HOLD_PATH") {
        let f = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&hold_path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        std::thread::sleep(Duration::from_secs(30));
        return;
    }

    let tmp = tempdir().unwrap();
    let presence_dir = tmp.path().join("presence");
    let bus_dir = tmp.path().join("bus");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&bus_dir).unwrap();
    fs::set_permissions(
        &bus_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();

    let reg_sock = bus_dir.join("register.sock");
    let conv_id = "e904fe8e-df56-5cf9-8285-e2d97512d4e9";
    let canary_csrf = "canary-csrf-46x7-non-descendant";

    // Have a live, trusted sibling process acquire and hold the presence lock itself.
    // The hook child is NOT descended from this sibling.
    let lock_path = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_path, "").unwrap();
    let holder_exe = std::env::current_exe().unwrap();
    let mut holder_child = std::process::Command::new(&holder_exe)
        .args([
            "--exact",
            "pre_invocation_hook_from_non_descendant_is_refused_without_leaking_canary",
        ])
        .env("XMSG_TEST_FLOCK_HOLD_PATH", &lock_path)
        .spawn()
        .unwrap();
    let mut held = false;
    for _ in 0..100 {
        let f = fs::File::open(&lock_path).unwrap();
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            held = true;
            break;
        }
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(held, "sibling holder process must hold presence lock");

    let agy_store = new_agy_store();
    let agy_config = AgyConfig {
        presence_dir: presence_dir.clone(),
        trusted_agy_exes: vec![holder_exe],
        brain_dir: PathBuf::new(),
        ..Default::default()
    };
    let state = hook_test_app_state(agy_config, agy_store.clone());
    let my_uid = xmsg::agent::current_uid();

    let server_handle = tokio::spawn(xmsg::agy::run_register_server(
        reg_sock.clone(),
        state,
        my_uid,
        Default::default(),
    ));

    for _ in 0..50 {
        if reg_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(reg_sock.exists(), "register.sock must exist");

    let xmsg_bin = env!("CARGO_BIN_EXE_xmsg");
    let mut hook = spawn::command(xmsg_bin)
        .args([
            "register",
            "agy",
            "--hook",
            "--event",
            "pre-invocation",
            "--sock",
            reg_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:19999")
        .env("ANTIGRAVITY_CSRF_TOKEN", canary_csrf)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    hook.stdin
        .as_mut()
        .unwrap()
        .write_all(format!(r#"{{"conversationId":"{conv_id}"}}"#).as_bytes())
        .unwrap();
    let out = hook.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let json: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let eph = json["injectSteps"][0]["ephemeralMessage"]
        .as_str()
        .expect("non-descendant registration must be refused via ephemeralMessage");
    assert!(eph.contains("xmsg registration check failed"), "got: {eph}");
    assert!(!stdout.contains(canary_csrf), "canary leaked to stdout");
    assert!(!stderr.contains(canary_csrf), "canary leaked to stderr");
    assert!(
        !eph.contains(canary_csrf),
        "canary leaked to ephemeralMessage"
    );
    assert!(
        agy_store
            .read()
            .unwrap()
            .values()
            .all(|info| !info.has_credentials()),
        "non-descendant must not store credentials"
    );

    let _ = holder_child.kill();
    let _ = holder_child.wait();
    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_invocation_hook_keeps_registration_identity_stable_across_turns() {
    let _agy_root = AGY_ROOT.lock().await;
    use std::io::Write as _;
    use std::os::unix::io::AsRawFd as _;

    let tmp = tempdir().unwrap();
    let presence_dir = tmp.path().join("presence");
    let bus_dir = tmp.path().join("bus");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&bus_dir).unwrap();
    fs::set_permissions(
        &bus_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();

    let reg_sock = bus_dir.join("register.sock");
    let conv_id = "f904fe8e-df56-5cf9-8285-e2d97512d4ea";
    let canary_csrf = "canary-csrf-46x7-stable-reg";

    let lock_path = presence_dir.join(format!("{conv_id}.lock"));
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    let agy_store = new_agy_store();
    let agy_config = AgyConfig {
        presence_dir: presence_dir.clone(),
        trusted_agy_exes: vec![std::env::current_exe().unwrap()],
        brain_dir: PathBuf::new(),
        ..Default::default()
    };
    let state = hook_test_app_state(agy_config, agy_store.clone());
    let my_uid = xmsg::agent::current_uid();

    let server_handle = tokio::spawn(xmsg::agy::run_register_server(
        reg_sock.clone(),
        state,
        my_uid,
        Default::default(),
    ));

    for _ in 0..50 {
        if reg_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(reg_sock.exists(), "register.sock must exist");

    let run_turn = || {
        let mut hook = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .args([
                "register",
                "agy",
                "--hook",
                "--event",
                "pre-invocation",
                "--sock",
                reg_sock.to_str().unwrap(),
            ])
            .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:19999")
            .env("ANTIGRAVITY_CSRF_TOKEN", canary_csrf)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        hook.stdin
            .as_mut()
            .unwrap()
            .write_all(format!(r#"{{"conversationId":"{conv_id}"}}"#).as_bytes())
            .unwrap();
        let out = hook.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "{}");
    };

    run_turn();
    let (reg1, ts1) = {
        let guard = agy_store.read().unwrap();
        let info = guard
            .values()
            .find(|i| i.conversation_id == conv_id)
            .unwrap();
        (info.reg.clone(), info.registered_at)
    };

    tokio::time::sleep(Duration::from_millis(1100)).await;
    run_turn();
    let (reg2, ts2) = {
        let guard = agy_store.read().unwrap();
        let info = guard
            .values()
            .find(|i| i.conversation_id == conv_id)
            .unwrap();
        (info.reg.clone(), info.registered_at)
    };

    assert_eq!(reg2, reg1, "second PreInvocation must not mint a new reg");
    assert_eq!(
        ts2, ts1,
        "second PreInvocation must not re-register or bump registered_at"
    );

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn h2ro_agy_deliver_or_queue_seam_preserves_send_reply_and_retry() {
    let _agy_root = AGY_ROOT.lock().await;
    let tmp = tempdir().unwrap();
    let presence_dir = tmp.path().join("presence");
    let sess_dir = tmp.path().join("sessions");
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();
    fs::create_dir_all(&proc_root).unwrap();

    let my_pid = std::process::id();
    let conv_id = "f104fe8e-df56-5cf9-8285-e2d97512d4ea";
    let lock_file = presence_dir.join(format!("{conv_id}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    fs::write(
        &proc_locks,
        format!(
            "1: FLOCK ADVISORY WRITE {my_pid} {:02x}:{:02x}:{} 0 EOF\n",
            dev_major(meta.dev()),
            dev_minor(meta.dev()),
            meta.ino()
        ),
    )
    .unwrap();

    let fake_agy_bin = tmp.path().join("fake_agy_h2ro.sh");
    let fail_non_auth = tmp.path().join("fail_non_auth_h2ro");
    let script = format!(
        r#"#!/bin/sh
if [ -f "{}" ]; then
    echo "unexpected non-auth failure" >&2
    exit 1
fi
printf '{{"response":{{"sendMessage":{{"recipientId":"%s","content":"ok"}}}}}}\n' "$6"
exit 0
"#,
        fail_non_auth.display()
    );
    write_exe(&fake_agy_bin, &script);

    let pid_dir = proc_root.join(my_pid.to_string());
    let fd_dir = pid_dir.join("fd");
    let task_dir = pid_dir.join("task").join(my_pid.to_string());
    fs::create_dir_all(&fd_dir).unwrap();
    fs::create_dir_all(&task_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&fake_agy_bin, pid_dir.join("exe")).unwrap();
    std::os::unix::fs::symlink(&lock_file, fd_dir.join("3")).unwrap();
    fs::write(task_dir.join("children"), "").unwrap();

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks,
        proc_root,
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        trusted_agy_exes: vec![fake_agy_bin],
        brain_dir: PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let info = xmsg::agy::AgySessionInfo::new(
        conv_id.to_string(),
        my_pid,
        "100".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "live-token-h2ro".to_string(),
            is_stale: false,
        }),
    );
    let session_key = info.session_key.clone();
    agy_store.write().unwrap().insert(session_key.clone(), info);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sess_dir],
        agy_config,
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx: broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });
    let sender = xmsg::surface::Sender::Anonymous("claude-orch".to_string());
    let pending_count = || -> i64 {
        let g = db.lock().unwrap();
        g.query_row("SELECT COUNT(*) FROM agy_pending_messages", [], |r| {
            r.get(0)
        })
        .unwrap()
    };

    // 1. Direct delivery: Send -> delivered, Reply -> pushed, 0 queued.
    let direct_send = xmsg::surface::send(&state, &sender, conv_id, "direct hello", None)
        .await
        .unwrap();
    assert_eq!(direct_send.outcome, "delivered");
    let (direct_reply, _) = xmsg::surface::push_reply_with_error(
        &state.local(),
        "agy",
        conv_id,
        &direct_send.message_id,
        "01M9H2RODIRECTRPLY00000001",
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "direct reply",
    )
    .await;
    assert_eq!(direct_reply, "pushed");
    assert_eq!(pending_count(), 0);

    // 2. Absent live credentials: Send queues once & idempotent retry preserves one transport id; Reply queues once.
    let saved_creds = agy_store
        .write()
        .unwrap()
        .get_mut(&session_key)
        .unwrap()
        .credentials
        .take();
    let send_q1 = xmsg::surface::send(
        &state,
        &sender,
        conv_id,
        "absent creds msg",
        Some("idem-h2ro-absent"),
    )
    .await
    .unwrap();
    assert_eq!(send_q1.outcome, "queued");
    let send_q1_retry = xmsg::surface::send(
        &state,
        &sender,
        conv_id,
        "absent creds msg",
        Some("idem-h2ro-absent"),
    )
    .await
    .unwrap();
    assert_eq!(send_q1_retry.message_id, send_q1.message_id);
    assert_eq!(pending_count(), 1);

    let (reply_q1, _) = xmsg::surface::push_reply_with_error(
        &state.local(),
        "agy",
        conv_id,
        &send_q1.message_id,
        "01M9H2ROABSENTRPLY00000001",
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "absent creds reply",
    )
    .await;
    assert_eq!(reply_q1, "pushed");
    assert_eq!(pending_count(), 2);

    // 3. Stale credentials: Send -> queued, Reply -> pushed.
    {
        let mut g = agy_store.write().unwrap();
        let mut stale = saved_creds.clone().unwrap();
        stale.is_stale = true;
        g.get_mut(&session_key).unwrap().credentials = Some(stale);
    }
    let send_q2 = xmsg::surface::send(&state, &sender, conv_id, "stale creds msg", None)
        .await
        .unwrap();
    assert_eq!(send_q2.outcome, "queued");
    let (reply_q2, _) = xmsg::surface::push_reply_with_error(
        &state.local(),
        "agy",
        conv_id,
        &send_q2.message_id,
        "01M9H2ROSTALERPLY000000001",
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "stale creds reply",
    )
    .await;
    assert_eq!(reply_q2, "pushed");
    assert_eq!(pending_count(), 4);

    // 4. Non-stale delivery failure: Send -> Err, Reply -> ("push_failed", Some(_)), no extra queue row.
    {
        let mut g = agy_store.write().unwrap();
        g.get_mut(&session_key).unwrap().credentials = saved_creds;
    }
    fs::write(&fail_non_auth, "fail").unwrap();
    assert!(
        xmsg::surface::send(&state, &sender, conv_id, "fail msg", None)
            .await
            .is_err()
    );
    let (fail_reply, fail_err) = xmsg::surface::push_reply_with_error(
        &state.local(),
        "agy",
        conv_id,
        &direct_send.message_id,
        "01M9H2ROFAILRPLY0000000001",
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "fail reply",
    )
    .await;
    assert_eq!(fail_reply, "push_failed");
    assert!(fail_err.is_some());
    assert_eq!(pending_count(), 4);

    // 5. Missing agy session on Reply -> ("sender_gone", Some(_)).
    let (gone_reply, gone_err) = xmsg::surface::push_reply_with_error(
        &state.local(),
        "agy",
        "00000000-0000-0000-0000-000000000000",
        &direct_send.message_id,
        "01M9H2ROGONERPLY0000000001",
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "gone reply",
    )
    .await;
    assert_eq!(gone_reply, "sender_gone");
    assert!(gone_err.is_some());

    // 6. Queue DB failure on Reply preserves the fixed public detail without leaking DB error.
    let _ = fs::remove_file(&fail_non_auth);
    agy_store
        .write()
        .unwrap()
        .get_mut(&session_key)
        .unwrap()
        .credentials = None;
    db.lock()
        .unwrap()
        .execute("DROP TABLE agy_pending_messages", [])
        .unwrap();
    let (qfail_reply, qfail_err) = xmsg::surface::push_reply_with_error(
        &state.local(),
        "agy",
        conv_id,
        &direct_send.message_id,
        "01M9H2ROQFAILRPLY000000001",
        "claude-orch",
        xmsg::client::Origin::anonymous("claude-orch", "test-host"),
        "queue fail reply",
    )
    .await;
    assert_eq!(qfail_reply, "push_failed");
    assert_eq!(
        qfail_err.as_deref(),
        Some("internal: failed to queue agy reply")
    );
}
