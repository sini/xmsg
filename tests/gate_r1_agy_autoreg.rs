#[path = "support/spawn.rs"]
mod spawn;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use xmsg::agy::{
    attest_mcp_caller, dev_major, dev_minor, flush_agy_queue, new_agy_store, run_register_server,
    AgyConfig, AgyCredentials, AgySessionInfo,
};
use xmsg::error::AppError;
use xmsg::http::{build_router, AppState};
use xmsg::storage;

mod reused_stat;
mod write_exe;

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

// ---------------------------------------------------------------------------
// Oracle 1:
// --hook: credential-less => exactly one ephemeralMessage naming absolute exe;
//         no userMessage;
//         credentialed    => {};
//         malformed stdin => {} with exit 0.
// Mutant: userMessage => RED; always inject => RED.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn oracle_1_hook_credential_less_and_credentialed_and_malformed() {
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let sock_dir = tempdir().unwrap();
    fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let reg_sock = sock_dir.path().join("register.sock");

    let agy_config = AgyConfig {
        presence_dir: sock_dir.path().join("presence"),
        brain_dir: sock_dir.path().join("brain"),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let pi_store = xmsg::pi::new_pi_store();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let (pi_notify_tx, _) = broadcast::channel(1024);
    let my_uid = xmsg::agent::current_uid();

    // Insert 0199cecf-1111-7000-8000-000000001111: no credentials
    let credless_info = AgySessionInfo::new(
        "0199cecf-1111-7000-8000-000000001111".to_string(),
        1111,
        "100".to_string(),
        None,
    );
    agy_store
        .write()
        .unwrap()
        .insert("agy:1111:100".to_string(), credless_info);

    // Insert 0199cecf-2222-7000-8000-000000002222: has credentials
    let creds_info = AgySessionInfo::new(
        "0199cecf-2222-7000-8000-000000002222".to_string(),
        2222,
        "200".to_string(),
        Some(AgyCredentials {
            ls_address: "127.0.0.1:4000".to_string(),
            csrf_token: "secret".to_string(),
            is_stale: false,
        }),
    );
    agy_store
        .write()
        .unwrap()
        .insert("agy:2222:200".to_string(), creds_info);

    let reg_sock_clone = reg_sock.clone();
    let store_clone = agy_store.clone();
    let db_clone = db.clone();
    let pi_tx = pi_notify_tx.clone();
    tokio::spawn(async move {
        let _ = run_register_server(
            reg_sock_clone,
            std::sync::Arc::new(xmsg::http::AppState {
                max_attachment_bytes: 8 * 1024 * 1024,
                sessions_dirs: vec![],
                agy_config,
                agy_store: store_clone,
                pi_store,
                pi_notify_tx: pi_tx,
                svc_store: xmsg::svc::new_svc_store(),
                svc_notify_tx: tokio::sync::broadcast::channel(16).0,
                node_name: xmsg::node::local_node_name(),
                max_body: 65536,
                request_counter: std::sync::atomic::AtomicU64::new(1),
                db: db_clone,
                notify_tx: tokio::sync::broadcast::channel(16).0,
                reply_ttl: Duration::from_secs(60),
                idempotency_ttl: std::time::Duration::from_secs(86400),
                long_poll_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(128)),
                fed_state: None,
            }),
            my_uid,
            std::collections::HashMap::new(),
        )
        .await;
    });

    // Wait for register.sock to exist
    for _ in 0..3000 {
        if std::os::unix::net::UnixStream::connect(&reg_sock).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(reg_sock.exists(), "register.sock must be created");

    // Case 1A: credential-less session => exactly one ephemeralMessage naming absolute exe
    {
        use std::io::Write;
        let mut child = spawn::command(bin)
            .args([
                "register",
                "agy",
                "--hook",
                "--sock",
                reg_sock.to_str().unwrap(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let stdin_payload = serde_json::json!({
            "conversationId": "0199cecf-1111-7000-8000-000000001111"
        });
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_payload.to_string().as_bytes())
            .unwrap();

        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let val: Value = serde_json::from_str(stdout.trim()).expect("valid json output");
        let steps = val["injectSteps"]
            .as_array()
            .expect("injectSteps array must exist");
        assert_eq!(
            steps.len(),
            1,
            "must inject exactly one step for credential-less session"
        );
        let msg = steps[0]["ephemeralMessage"]
            .as_str()
            .expect("ephemeralMessage string must exist");
        assert!(
            steps[0].get("userMessage").is_none(),
            "must not contain userMessage"
        );
        assert!(
            msg.contains("register agy"),
            "message must tell model to run register agy: {msg}"
        );
        let canonical_bin = fs::canonicalize(bin).unwrap();
        let canonical_bin_str = canonical_bin.to_string_lossy();
        assert!(
            msg.contains(canonical_bin_str.as_ref()),
            "message must name the canonical exe path: {canonical_bin_str} in {msg}"
        );
        assert!(
            msg.contains("automatic registration request"),
            "message must state it is an automatic registration request: {msg}"
        );
        assert!(
            msg.contains("needs no reply"),
            "message must state it needs no reply: {msg}"
        );
        assert!(
            !msg.contains("/usr/bin/true"),
            "message must not match a different binary: {msg}"
        );
    }

    // Case 1B: credentialed session => prints {}
    {
        use std::io::Write;
        let mut child = spawn::command(bin)
            .args([
                "register",
                "agy",
                "--hook",
                "--sock",
                reg_sock.to_str().unwrap(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let stdin_payload = serde_json::json!({
            "conversationId": "0199cecf-2222-7000-8000-000000002222"
        });
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_payload.to_string().as_bytes())
            .unwrap();

        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.trim(),
            "{}",
            "credentialed session must return empty object {{}}"
        );
    }

    // Case 1C: malformed stdin => prints {} and exits 0
    {
        use std::io::Write;
        let mut child = spawn::command(bin)
            .args([
                "register",
                "agy",
                "--hook",
                "--sock",
                reg_sock.to_str().unwrap(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"not json at all!")
            .unwrap();

        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "must exit 0 on malformed stdin"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.trim(),
            "{}",
            "malformed stdin must print {{}} to stdout"
        );
    }

    // Case 1D: missing conversationId => prints {} and exits 0
    {
        use std::io::Write;
        let mut child = spawn::command(bin)
            .args([
                "register",
                "agy",
                "--hook",
                "--sock",
                reg_sock.to_str().unwrap(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        child.stdin.as_mut().unwrap().write_all(b"{}").unwrap();

        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "must exit 0 on missing conversationId"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.trim(),
            "{}",
            "missing conversationId must print {{}} to stdout"
        );
    }
}

// ---------------------------------------------------------------------------
// Oracle 2:
// A message sent before credentials arrive is queued, then delivered exactly
// once after register, in order across 2 messages.
// Mutants: drop the flush; flush twice.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn oracle_2_queued_then_delivered_in_order_once() {
    let tmp = tempdir().unwrap();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));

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

    let proc_root = tmp.path().join("proc");
    let pid_dir = proc_root.join("5555");
    fs::create_dir_all(&pid_dir).unwrap();
    let stat_content =
        "5555 (proc) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n";
    fs::write(pid_dir.join("stat"), stat_content).unwrap();

    let agy_config = AgyConfig {
        agy_bin: fake_agy_bin.to_string_lossy().to_string(),
        proc_root,
        presence_dir: tmp.path().join("presence"),
        brain_dir: tmp.path().join("brain"),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let pi_store = xmsg::pi::new_pi_store();
    let (notify_tx, _) = broadcast::channel(1024);
    let (pi_notify_tx, _) = broadcast::channel(1024);

    let session_key = "agy:5555:100".to_string();
    let conv_id = "7d595fed-e22e-53c6-bbca-a4005329531c".to_string();

    // Session has identity from MCP start, but NO credentials yet (credentials: None)
    let credless_session = AgySessionInfo::new(conv_id.clone(), 5555, "100".to_string(), None);
    agy_store
        .write()
        .unwrap()
        .insert(session_key.clone(), credless_session);

    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![tmp.path().join("claude_sessions")],
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store,
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(10)),
        fed_state: None,
    });

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. Send Message 1
    let resp1 = client
        .post(format!("{base_url}/v1/messages"))
        .json(&serde_json::json!({"to": conv_id,
            "from": "test-sender",
            "text": "first message payload"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp1.status(), reqwest::StatusCode::ACCEPTED);
    let body1: Value = resp1.json().await.unwrap();
    assert_eq!(
        body1["outcome"], "queued",
        "message sent before credentials must return outcome=queued"
    );

    // 2. Send Message 2
    let resp2 = client
        .post(format!("{base_url}/v1/messages"))
        .json(&serde_json::json!({"to": conv_id,
            "from": "test-sender",
            "text": "second message payload"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp2.status(), reqwest::StatusCode::ACCEPTED);
    let body2: Value = resp2.json().await.unwrap();
    assert_eq!(
        body2["outcome"], "queued",
        "second message before credentials must return outcome=queued"
    );

    // Verify nothing delivered yet
    assert!(
        !delivered_log.exists(),
        "delivered.log must not exist before registration"
    );

    // 3. Now provide credentials to the store (as if xmsg register agy completed)
    {
        let mut store_lock = agy_store.write().unwrap();
        let entry = store_lock.get_mut(&session_key).unwrap();
        entry.credentials = Some(AgyCredentials {
            ls_address: "127.0.0.1:9999".to_string(),
            csrf_token: "test-token".to_string(),
            is_stale: false,
        });
    }

    // 4. Trigger queue flush
    flush_agy_queue(
        &agy_config,
        &agy_store,
        &db,
        &session_key,
        &conv_id,
        Duration::from_secs(3600),
    )
    .await;

    // 5. Verify delivered in FIFO order
    assert!(
        delivered_log.exists(),
        "delivered.log must exist after flush"
    );
    let log_content = fs::read_to_string(&delivered_log).unwrap();
    let deliveries: Vec<&str> = log_content
        .split("===DELIVERY===\n")
        .filter(|s| !s.trim().is_empty())
        .collect();
    assert_eq!(
        deliveries.len(),
        2,
        "must deliver exactly 2 messages: got {deliveries:?}"
    );

    assert!(
        deliveries[0].contains("first message payload"),
        "delivery 1 must be message 1 in FIFO order: {}",
        deliveries[0]
    );
    assert!(
        deliveries[1].contains("second message payload"),
        "delivery 2 must be message 2 in FIFO order: {}",
        deliveries[1]
    );

    // 6. Verify database records updated to delivered
    {
        let db_lock = db.lock().unwrap();
        let mut stmt = db_lock
            .prepare("SELECT a.text, m.outcome, a.delivered_at FROM messages m JOIN agy_pending_messages a ON m.id = a.id ORDER BY m.created_at ASC")
            .unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })
            .unwrap();
        let records: Vec<_> = rows.map(|r| r.unwrap()).collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].1, "delivered");
        assert!(records[0].2.is_some());
        assert_eq!(records[1].1, "delivered");
        assert!(records[1].2.is_some());
    }

    // 7. Flush again: must NOT deliver again (exactly once!)
    flush_agy_queue(
        &agy_config,
        &agy_store,
        &db,
        &session_key,
        &conv_id,
        Duration::from_secs(3600),
    )
    .await;
    let log_content_after = fs::read_to_string(&delivered_log).unwrap();
    let deliveries_after: Vec<&str> = log_content_after
        .split("===DELIVERY===\n")
        .filter(|s| !s.trim().is_empty())
        .collect();
    assert_eq!(
        deliveries_after.len(),
        2,
        "subsequent flush must not deliver again; got {deliveries_after:?}"
    );
}

// ---------------------------------------------------------------------------
// Oracle 3:
// A live but unattested pid returns `unregistered`; the old "exited" text
// appears nowhere.
// Mutant: restore the old message.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn oracle_3_live_unattested_pid_returns_unregistered_without_exited() {
    let tmp = tempdir().unwrap();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let (notify_tx, _) = broadcast::channel(1024);
    let (pi_notify_tx, _) = broadcast::channel(1024);

    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![tmp.path().join("claude_sessions")],
        agy_config: AgyConfig {
            presence_dir: tmp.path().join("presence"),
            brain_dir: tmp.path().join("brain"),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db,
        notify_tx,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(10)),
        fed_state: None,
    });

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let live_pid = std::process::id();

    // A pid is not a ref (XA3: pid refs are dropped from the grammar); a live process's
    // pid is a name nothing carries, so it is `not_found`, never `exited`.
    let post_resp = client
        .post(format!("{base_url}/v1/messages"))
        .json(&serde_json::json!({
            "to": live_pid.to_string(),
            "from": "someone",
            "text": "hello to unattested process"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "a pid resolves to nothing"
    );
    let post_str = post_resp.text().await.unwrap();
    let post_json: Value = serde_json::from_str(&post_str).expect("valid JSON response");
    assert_eq!(post_json["error"], "not_found", "{post_str}");
    assert!(
        !post_str.to_lowercase().contains("exited"),
        "the old 'exited' text must appear nowhere in send error response: {post_str}"
    );
}

// ---------------------------------------------------------------------------
// Oracle 4:
// A non-agy ancestor (the wrong exe, or no presence lock) gets no identity
// at MCP start.
// ---------------------------------------------------------------------------

#[test]
fn oracle_4_non_agy_ancestor_gets_no_identity_at_mcp_start() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    fs::create_dir_all(&presence_dir).unwrap();

    let lock_file = presence_dir.join("conv-oracle4.lock");
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    let dev = meta.dev();
    let ino = meta.ino();
    let maj = dev_major(dev);
    let min = dev_minor(dev);

    let locks_content = format!(
        "1: FLOCK ADVISORY WRITE 4000 {:02x}:{:02x}:{} 0 EOF\n",
        maj, min, ino
    );
    fs::write(&proc_locks, locks_content).unwrap();

    let trusted_agy = tmp.path().join("trusted_agy");
    fs::write(&trusted_agy, "binary").unwrap();
    let untrusted_exe = tmp.path().join("some_other_exe");
    fs::write(&untrusted_exe, "binary").unwrap();

    let trusted_exes = vec![trusted_agy.clone()];

    // Case 4A: Wrong exe (untrusted_exe), even with presence lock open
    setup_mock_process(
        &proc_root,
        4000,
        1,
        Some(&untrusted_exe),
        Some(&lock_file),
        "100",
    );
    setup_mock_process(&proc_root, 4001, 4000, None, None, "200");

    let cfg = AgyConfig {
        proc_root: proc_root.clone(),
        proc_locks_path: proc_locks.clone(),
        presence_dir: presence_dir.clone(),
        brain_dir: std::path::PathBuf::new(),
        trusted_agy_exes: trusted_exes.clone(),
        ..Default::default()
    };
    let res_wrong_exe = attest_mcp_caller(&cfg, 1000, 1000, 4001);
    match res_wrong_exe {
        Err(AppError::NotRecipient(msg)) => {
            assert!(
                msg.contains("no ancestor matching a trusted agy executable"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected NotRecipient for wrong exe, got {other:?}"),
    }

    // Case 4B: Trusted exe, but presence lock NOT open
    setup_mock_process(
        &proc_root,
        5000,
        1,
        Some(&trusted_agy),
        None, // no open lock!
        "100",
    );
    setup_mock_process(&proc_root, 5001, 5000, None, None, "200");

    let res_no_lock = attest_mcp_caller(&cfg, 1000, 1000, 5001);
    match res_no_lock {
        Err(AppError::NotRecipient(msg)) => {
            assert!(
                msg.contains(
                    "no ancestor matching a trusted agy executable with presence lock open"
                ),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected NotRecipient for missing lock, got {other:?}"),
    }

    // Case 4C: Trusted exe, presence lock open, FLOCK holder equals ancestor PID (positive control)
    let locks_content_4c = format!(
        "1: FLOCK ADVISORY WRITE 6000 {:02x}:{:02x}:{} 0 EOF\n",
        maj, min, ino
    );
    fs::write(&proc_locks, locks_content_4c).unwrap();

    setup_mock_process(
        &proc_root,
        6000,
        1,
        Some(&trusted_agy),
        Some(&lock_file),
        "100",
    );
    setup_mock_process(&proc_root, 6001, 6000, None, None, "200");

    let res_ok = attest_mcp_caller(&cfg, 1000, 1000, 6001);
    match res_ok {
        Ok((reg, conv_id)) => {
            assert_eq!(reg.pid, 6000);
            assert_eq!(reg.starttime, "100");
            assert_eq!(reg.session_key, "conv-oracle4");
            assert_eq!(conv_id, "conv-oracle4");
        }
        other => panic!("expected Ok for valid agy ancestor, got {other:?}"),
    }
}

/// A15 ordering: the MCP-start walk to the agy ancestor steps to a parent only when that
/// parent started no later than its child, and an unreadable start time ends it. A link
/// reused after the step that read it ends the walk too.
#[test]
fn attest_mcp_caller_refuses_parent_younger_than_child_or_unreadable_start() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let proc_locks = tmp.path().join("locks");
    let presence_dir = tmp.path().join("presence");
    fs::create_dir_all(&presence_dir).unwrap();
    let lock_file = presence_dir.join("conv-order.lock");
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    fs::write(
        &proc_locks,
        format!(
            "1: FLOCK ADVISORY WRITE 6000 {:02x}:{:02x}:{} 0 EOF\n",
            dev_major(meta.dev()),
            dev_minor(meta.dev()),
            meta.ino()
        ),
    )
    .unwrap();
    let trusted_agy = tmp.path().join("trusted_agy");
    fs::write(&trusted_agy, "binary").unwrap();
    let trusted_exes = vec![trusted_agy.clone()];
    let cfg = AgyConfig {
        proc_root: proc_root.clone(),
        proc_locks_path: proc_locks,
        presence_dir,
        brain_dir: std::path::PathBuf::new(),
        trusted_agy_exes: trusted_exes,
        ..Default::default()
    };
    let attest = || attest_mcp_caller(&cfg, 1000, 1000, 6001);

    setup_mock_process(
        &proc_root,
        6000,
        1,
        Some(&trusted_agy),
        Some(&lock_file),
        "100",
    );

    // Control: the caller started after its parent.
    setup_mock_process(&proc_root, 6001, 6000, None, None, "200");
    assert_eq!(attest().expect("ordered chain").1, "conv-order");

    // The caller "started" before its parent: 6000 is a reused PID.
    setup_mock_process(&proc_root, 6001, 6000, None, None, "50");
    assert!(
        matches!(attest(), Err(AppError::NotRecipient(_))),
        "a younger parent must refuse: {:?}",
        attest()
    );

    // The caller's stat carries no start time.
    fs::write(proc_root.join("6001").join("stat"), "6001 (proc) S 6000\n").unwrap();
    assert!(
        matches!(attest(), Err(AppError::NotRecipient(_))),
        "an unreadable start must refuse: {:?}",
        attest()
    );

    // Caller 6001 -> 6500: 6001's genuine parent (under init) when the step reads it, and a
    // child of agy 6000 that started after 6001 when the walk reaches it.
    setup_mock_process(&proc_root, 6001, 6500, None, None, "200");
    reused_stat::reused_stat(
        &proc_root,
        6500,
        vec![
            reused_stat::stat_line(6500, 1, 150),
            reused_stat::stat_line(6500, 6000, 250),
        ],
    );
    assert!(
        matches!(attest(), Err(AppError::NotRecipient(_))),
        "a link reused after its step must refuse: {:?}",
        attest()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn oracle_1_canonicalises_dotdot_and_symlink_and_refuses_different_binary() {
    use std::io::Write;
    use tokio::io::AsyncWriteExt;
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let canonical_bin = fs::canonicalize(bin).unwrap();
    let sock_dir = tempdir().unwrap();
    fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let reg_sock = sock_dir.path().join("register.sock");
    let listener = tokio::net::UnixListener::bind(&reg_sock).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        // Reply only after the hook writes its check, as the register server does.
        let line = xmsg::svc::read_initial_register_line(
            &mut tokio::io::BufReader::new(reader),
            &mut writer,
            xmsg::svc::REGISTER_INITIAL_MAX_BYTES,
            xmsg::svc::REGISTER_INITIAL_TIMEOUT,
        )
        .await
        .expect("complete register request");
        let request: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["action"], "check");
        assert_eq!(
            request["conversation_id"],
            "0199cecf-1111-7000-8000-000000001111"
        );
        writer
            .write_all(b"{\"error\":\"unregistered\"}\n")
            .await
            .unwrap();
    });

    let link_dir = sock_dir.path().join("bin-link-dir");
    fs::create_dir_all(&link_dir).unwrap();
    let symlink_bin = link_dir.join("xmsg-symlink");
    std::os::unix::fs::symlink(&canonical_bin, &symlink_bin).unwrap();
    let dotdot_bin = link_dir
        .join("..")
        .join("bin-link-dir")
        .join("xmsg-symlink");

    let mut child = spawn::command(&dotdot_bin)
        .env("XMSG_URL", "http://127.0.0.1:0")
        .env_remove("ANTIGRAVITY_LS_ADDRESS")
        .env_remove("ANTIGRAVITY_CSRF_TOKEN")
        .env("XMSG_HTTP_SOCK", sock_dir.path().join("absent.sock"))
        .env("HOME", sock_dir.path())
        .env("XDG_RUNTIME_DIR", sock_dir.path())
        .args([
            "register",
            "agy",
            "--hook",
            "--sock",
            reg_sock.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"conversationId\":\"0199cecf-1111-7000-8000-000000001111\"}")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("hook did not contact register server")
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let val: Value = serde_json::from_str(stdout.trim()).expect("valid json output");
    let msg = val["injectSteps"][0]["ephemeralMessage"].as_str().unwrap();
    let canonical_str = canonical_bin.to_string_lossy();
    assert!(
        msg.contains(canonical_str.as_ref()),
        "dotdot/symlink invocation must canonicalise to {canonical_str}: {msg}"
    );
    assert!(
        !msg.contains("xmsg-symlink"),
        "symlink alias must be canonicalised before reporting: {msg}"
    );
    assert!(
        !msg.contains("/usr/bin/true"),
        "message must not match a different binary: {msg}"
    );
}
