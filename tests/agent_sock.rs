#[path = "support/spawn.rs"]
mod spawn;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use xmsg::agent::{
    current_uid, ensure_secure_socket_dir, resolve_caller_session, run_agent_server,
};
use xmsg::agy::{new_agy_store, AgyConfig};
use xmsg::error::AppError;
use xmsg::http::AppState;
use xmsg::pi::new_pi_store;

mod reused_stat;

#[test]
fn test_ensure_secure_socket_dir_permissions_and_ownership() {
    let tmp = tempdir().unwrap();
    let my_uid = current_uid();
    let test_dir = tmp.path().join("secure_xmsg");

    // 1. Should create directory with mode 0700 if it does not exist
    assert!(ensure_secure_socket_dir(&test_dir, my_uid).is_ok());
    let meta = fs::metadata(&test_dir).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);

    // 2. Red Demo 3: Directory with mode 0755 fails with InsecureSocketDir
    fs::set_permissions(&test_dir, fs::Permissions::from_mode(0o755)).unwrap();
    match ensure_secure_socket_dir(&test_dir, my_uid) {
        Err(AppError::InsecureSocketDir(msg)) => {
            assert!(msg.contains("0700") || msg.contains("mode"));
        }
        other => panic!(
            "expected InsecureSocketDir error on mode 0755, got: {:?}",
            other
        ),
    }

    // Restore 0700
    fs::set_permissions(&test_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(ensure_secure_socket_dir(&test_dir, my_uid).is_ok());

    // 3. Expected UID mismatch fails
    match ensure_secure_socket_dir(&test_dir, my_uid + 9999) {
        Err(AppError::InsecureSocketDir(msg)) => {
            assert!(msg.contains("UID"));
        }
        other => panic!(
            "expected InsecureSocketDir error on UID mismatch, got: {:?}",
            other
        ),
    }

    // 4. Symlink directory fails with InsecureSocketDir
    let symlink_path = tmp.path().join("symlink_dir");
    std::os::unix::fs::symlink(&test_dir, &symlink_path).unwrap();
    match ensure_secure_socket_dir(&symlink_path, my_uid) {
        Err(AppError::InsecureSocketDir(msg)) => {
            assert!(msg.contains("symlink"));
        }
        other => panic!(
            "expected InsecureSocketDir error on symlink, got: {:?}",
            other
        ),
    }
}

/// Concurrent socket servers create the socket dir at startup: every caller must see 0700,
/// never the umask-mode window between creation and chmod (OCI Image run 38359268103).
#[test]
fn test_ensure_secure_socket_dir_concurrent_create() {
    const THREADS: usize = 16;
    const ITERATIONS: usize = 5000;
    // SAFETY: umask is process-wide and has no failure mode; 022 is the CI default.
    unsafe { libc::umask(0o022) };
    let tmp = tempdir().unwrap();
    let my_uid = current_uid();
    let mut failures = Vec::new();
    for i in 0..ITERATIONS {
        let dir = tmp.path().join(format!("run{i}")).join("xmsg");
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let (dir, barrier) = (dir.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    ensure_secure_socket_dir(&dir, my_uid)
                })
            })
            .collect();
        for h in handles {
            if let Err(e) = h.join().unwrap() {
                failures.push(format!("iteration {i}: {e:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} calls failed; first: {}",
        failures.len(),
        THREADS * ITERATIONS,
        failures[0]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_missing_xdg_runtime_dir_returns_error() {
    let res = xmsg::agent::socket_dir_for_env(None);
    match res {
        Err(AppError::InsecureSocketDir(msg)) => {
            assert!(msg.contains("XDG_RUNTIME_DIR"));
        }
        other => {
            panic!(
                "expected InsecureSocketDir when XDG_RUNTIME_DIR is None, got: {:?}",
                other
            );
        }
    }

    let empty_res = xmsg::agent::socket_dir_for_env(Some("   "));
    assert!(matches!(empty_res, Err(AppError::InsecureSocketDir(_))));
}

#[cfg(target_os = "macos")]
#[test]
fn test_missing_xdg_runtime_dir_uses_darwin_user_temp_dir() {
    let out = std::process::Command::new("/usr/bin/getconf")
        .arg("DARWIN_USER_TEMP_DIR")
        .output()
        .expect("getconf DARWIN_USER_TEMP_DIR");
    let temp_dir = std::path::PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
    let expected = temp_dir.join("xmsg");

    assert_eq!(xmsg::agent::socket_dir_for_env(None).unwrap(), expected);
    assert_eq!(
        xmsg::agent::socket_dir_for_env(Some("   ")).unwrap(),
        expected
    );
    // sun_path is 104 bytes on macOS
    assert!(expected.join("register.sock").as_os_str().len() < 104);

    let meta = fs::metadata(&temp_dir).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
}

#[test]
fn test_xdg_runtime_dir_wins() {
    let valid_res = xmsg::agent::socket_dir_for_env(Some("/run/user/1000"));
    assert_eq!(
        valid_res.unwrap(),
        std::path::PathBuf::from("/run/user/1000/xmsg")
    );
}

#[test]
fn test_resolve_caller_session_ancestor_walk() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("locks");

    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();
    fs::write(&proc_locks_path, "").unwrap();

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path,
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let agy_store = new_agy_store();
    let pi_store = new_pi_store();

    // Setup process hierarchy: PID 3000 -> PPID 2000 -> PPID 1000 -> PPID 1
    // PID 1000 holds a Claude session file
    let pid_3000_dir = proc_root.join("3000");
    let pid_2000_dir = proc_root.join("2000");
    let pid_1000_dir = proc_root.join("1000");
    fs::create_dir_all(&pid_3000_dir).unwrap();
    fs::create_dir_all(&pid_2000_dir).unwrap();
    fs::create_dir_all(&pid_1000_dir).unwrap();

    fs::write(
        pid_3000_dir.join("stat"),
        "3000 (child) S 2000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0\n",
    )
    .unwrap();
    fs::write(
        pid_2000_dir.join("stat"),
        "2000 (wrapper) S 1000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0\n",
    )
    .unwrap();
    fs::write(
        pid_1000_dir.join("stat"),
        "1000 (agent) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0\n",
    )
    .unwrap();

    let session_json = serde_json::json!({
        "pid": 1000,
        "sessionId": "0199cecf-a1fa-7000-8000-00000000a1fa",
        "nameSource": "user", "name": "alpha-agent",
        "cwd": "/workspace",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": "100",
        "messagingSocketPath": "/tmp/dummy.sock"
    });
    fs::write(sessions_dir.join("1000.json"), session_json.to_string()).unwrap();

    let svc_store = xmsg::svc::new_svc_store();

    // 1. Caller PID 3000 should resolve upwards to session 0199cecf-a1fa-7000-8000-00000000a1fa
    let resolved = resolve_caller_session(
        &proc_root,
        &sessions_dir,
        &agy_config,
        &agy_store,
        &pi_store,
        &svc_store,
        None,
        3000,
    )
    .unwrap();
    assert_eq!(resolved.session_id, "0199cecf-a1fa-7000-8000-00000000a1fa");
    assert_eq!(resolved.name, None, "no claim database to attest a label");

    // 2. Caller PID 9999 (not descending from any session) should fail
    let pid_9999_dir = proc_root.join("9999");
    fs::create_dir_all(&pid_9999_dir).unwrap();
    fs::write(
        pid_9999_dir.join("stat"),
        "9999 (rogue) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0\n",
    )
    .unwrap();

    match resolve_caller_session(
        &proc_root,
        &sessions_dir,
        &agy_config,
        &agy_store,
        &pi_store,
        &svc_store,
        None,
        9999,
    ) {
        Err(AppError::NotRecipient(msg)) => {
            assert!(msg.contains("does not descend"));
        }
        other => panic!(
            "expected NotRecipient for unattached process, got: {:?}",
            other
        ),
    }
}

/// The A15 walk over a synthetic chain 3000 -> 2000 -> 1000 (a live Claude session), with
/// 2000's start time `parent_start`; 1000 started at 100 and 3000 at 300.
fn resolve_through_middle_link(parent_start: &str) -> Result<xmsg::registry::Session, AppError> {
    resolve_with_middle_link(|proc_root| {
        let dir = proc_root.join("2000");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("stat"),
            format!("2000 (p) S 1000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {parent_start} 0 0\n"),
        )
        .unwrap();
    })
}

/// The chain of [`resolve_through_middle_link`] with 2000's stat written by `middle`.
fn resolve_with_middle_link(
    middle: impl FnOnce(&std::path::Path),
) -> Result<xmsg::registry::Session, AppError> {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let agy_config = AgyConfig {
        presence_dir: tmp.path().join("presence"),
        proc_locks_path: tmp.path().join("locks"),
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let stat = |pid: u32, ppid: u32, start: &str| {
        let dir = proc_root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("stat"),
            format!("{pid} (p) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start} 0 0\n"),
        )
        .unwrap();
    };
    stat(1000, 1, "100");
    middle(&proc_root);
    stat(3000, 2000, "300");
    let session = serde_json::json!({
        "pid": 1000, "sessionId": "0199cecf-000a-7000-8000-00000000000a", "cwd": "/", "status": "idle",
        "kind": "interactive", "startedAt": 1, "updatedAt": 1, "procStart": "100",
        "messagingSocketPath": "/tmp/dummy.sock",
    });
    fs::write(sessions_dir.join("1000.json"), session.to_string()).unwrap();
    resolve_caller_session(
        &proc_root,
        &sessions_dir,
        &agy_config,
        &new_agy_store(),
        &new_pi_store(),
        &xmsg::svc::new_svc_store(),
        None,
        3000,
    )
}

/// A15: a link whose parent started after its child is a PID reused mid-walk, so the walk
/// fails closed to anonymous instead of attributing the caller to whatever owns the new PID.
#[test]
fn test_resolve_caller_session_rejects_parent_younger_than_child() {
    // Control: 2000 started before its child 3000, so the chain is the session's.
    assert_eq!(
        resolve_through_middle_link("200").unwrap().session_id,
        "0199cecf-000a-7000-8000-00000000000a"
    );
    // 2000 "started" after its child 3000: a reused PID, so the caller is anonymous.
    match resolve_through_middle_link("400") {
        Err(AppError::NotRecipient(msg)) => assert!(msg.contains("not older"), "{msg}"),
        other => panic!("expected NotRecipient for a parent younger than its child: {other:?}"),
    }
}

/// A15: a start time that cannot be read as a number cannot show the parent is older, so the
/// walk fails closed rather than stepping past it.
#[test]
fn test_resolve_caller_session_fails_closed_on_unreadable_start() {
    match resolve_through_middle_link("unreadable") {
        Err(AppError::NotRecipient(msg)) => assert!(msg.contains("cannot be read"), "{msg}"),
        other => panic!("expected NotRecipient for an unreadable start time: {other:?}"),
    }
}

/// A15: 2000 is reused AFTER the step read its start time: 3000's genuine parent (under init)
/// when the step reads it, a child of session 1000 that started after 3000 when the walk
/// reaches it. The walk requires the start it recorded, so the caller stays anonymous.
#[test]
fn test_resolve_caller_session_refuses_parent_reused_after_its_step() {
    let reused = resolve_with_middle_link(|proc_root| {
        reused_stat::reused_stat(
            proc_root,
            2000,
            vec![
                reused_stat::stat_line(2000, 1, 200),
                reused_stat::stat_line(2000, 1000, 400),
            ],
        )
    });
    match reused {
        Err(AppError::NotRecipient(msg)) => assert!(msg.contains("reused"), "{msg}"),
        other => panic!("expected NotRecipient for a PID reused mid-walk: {other:?}"),
    }
}

fn get_self_proc_start() -> String {
    xmsg::process::starttime(
        std::path::Path::new(xmsg::process::LIVE_PROC_ROOT),
        std::process::id(),
    )
    .expect("live starttime")
}

#[tokio::test]
async fn context_updates_require_the_attested_session() {
    let tmp = tempdir().unwrap();
    let live_proc = std::path::PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let uid = current_uid();
    let pid = std::process::id();
    let id = "0199cecf-0123-7000-8000-000000000124";
    let start = xmsg::storage::now_epoch_secs();
    let pi_store = new_pi_store();
    pi_store.write().unwrap().insert(
        id.into(),
        xmsg::pi::PiSessionInfo {
            session_id: id.into(),
            name: None,
            pid,
            starttime: get_self_proc_start(),
            cwd: "/private/workspace".into(),
            registered_at: start,
            reg: String::new(),
        },
    );
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: Vec::new(),
        agy_config: AgyConfig {
            proc_root: live_proc,
            presence_dir: tmp.path().join("presence"),
            brain_dir: tmp.path().join("brain"),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store,
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".into(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: Arc::new(Mutex::new(conn)),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });
    let peer = xmsg::process::PeerCred::unpinned(uid, pid);
    let request = |value: serde_json::Value| {
        xmsg::agent::handle_agent_frame(
            &state,
            &peer,
            xmsg::agent::parse_agent_frame(&value.to_string()).unwrap(),
        )
    };

    request(serde_json::json!({
        "action": "update_context", "context": {"task": "build"}
    }))
    .await
    .unwrap();
    let denied = request(serde_json::json!({
        "action": "update_context", "session_id": "0199cecf-0123-7000-8000-000000000125",
        "context": {"task": "other"}
    }))
    .await
    .unwrap_err();
    assert_eq!(denied.code().1, "denied");
    let denied = request(serde_json::json!({
        "action": "clear_context", "session_id": "0199cecf-0123-7000-8000-000000000125"
    }))
    .await
    .unwrap_err();
    assert_eq!(denied.code().1, "denied");
    let listed = request(serde_json::json!({"action": "list"}))
        .await
        .unwrap();
    let recipients = listed["recipients"].as_array().unwrap();
    let recipient = recipients
        .iter()
        .find(|row| row["address"] == format!("{id}@test-host"))
        .unwrap();
    assert_eq!(recipient["context"]["task"], "build");
    assert!((start..=xmsg::storage::now_epoch_secs())
        .contains(&recipient["context"]["updated_at"].as_i64().unwrap()));

    request(serde_json::json!({"action": "clear_context"}))
        .await
        .unwrap();
    let listed = request(serde_json::json!({"action": "list"}))
        .await
        .unwrap();
    let recipients = listed["recipients"].as_array().unwrap();
    let recipient = recipients
        .iter()
        .find(|row| row["address"] == format!("{id}@test-host"))
        .unwrap();
    assert!(recipient.get("context").is_none(), "{recipient}");
}

#[tokio::test]
async fn test_agent_sock_reply_and_send_flow() {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = tmp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let agent_sock_path = sock_dir.join("agent.sock");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("locks");

    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();
    fs::write(&proc_locks_path, "").unwrap();

    let my_pid = std::process::id();
    let my_uid = current_uid();
    let my_proc_start = get_self_proc_start();

    // Setup proc entry for current test process
    let pid_dir = proc_root.join(my_pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (test) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {my_proc_start} 0 0\n"),
    )
    .unwrap();

    let target_sock = tmp.path().join("target.sock");
    let target_listener = tokio::net::UnixListener::bind(&target_sock).unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_listener.accept().await {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
        }
    });

    // Register current test process as session-sender
    let session_json = serde_json::json!({
        "pid": my_pid,
        "sessionId": "0199cecf-0123-7000-8000-000000000123",
        "cwd": "/workspace/sender-session",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": my_proc_start,
        "messagingSocketPath": target_sock.display().to_string()
    });
    fs::write(
        sessions_dir.join(format!("{my_pid}.json")),
        session_json.to_string(),
    )
    .unwrap();

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));

    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path,
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };

    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config,
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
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

    // Connect to agent.sock
    let stream = UnixStream::connect(&agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    // 1. Insert a message into DB addressed to 0199cecf-0123-7000-8000-000000000123
    let msg_record = xmsg::storage::MessageRecord {
        id: "msg-001".to_string(),
        created_at: xmsg::storage::now_epoch_secs(),
        session_id: "0199cecf-0123-7000-8000-000000000123".to_string(),
        from_name: "orchestrator".to_string(),
        bytes: 20,
        outcome: "delivered".to_string(),
        recipient_harness: "claude".to_string(),
        return_harness: None,
        return_session_id: None,
        thread_id: "msg-001".to_string(),
        return_host: None,
    };
    {
        let db_lock = db.lock().unwrap();
        xmsg::storage::insert_message(&db_lock, &msg_record).unwrap();
    }

    // 2. Reply to msg-001 from 0199cecf-0123-7000-8000-000000000123
    let reply_req = serde_json::json!({
        "action": "reply",
        "message_id": "msg-001",
        "text": "Attested reply over agent.sock"
    });
    writer
        .write_all(format!("{reply_req}\n").as_bytes())
        .await
        .unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["status"], "ok");
    assert_eq!(resp["reply"]["messageId"], "msg-001");
    assert_eq!(resp["reply"]["text"], "Attested reply over agent.sock");
    assert_eq!(
        resp["reply"]["replierSessionId"],
        "0199cecf-0123-7000-8000-000000000123"
    );

    // 3. Insert a message addressed to a different session (sess-other-999)
    let other_msg_record = xmsg::storage::MessageRecord {
        id: "msg-002".to_string(),
        created_at: xmsg::storage::now_epoch_secs(),
        session_id: "sess-other-999".to_string(),
        from_name: "orchestrator".to_string(),
        bytes: 20,
        outcome: "delivered".to_string(),
        recipient_harness: "claude".to_string(),
        return_harness: None,
        return_session_id: None,
        thread_id: "msg-002".to_string(),
        return_host: None,
    };
    {
        let db_lock = db.lock().unwrap();
        xmsg::storage::insert_message(&db_lock, &other_msg_record).unwrap();
    }

    // 4. Try to reply to msg-002 -> not_recipient error
    let imposter_req = serde_json::json!({
        "action": "reply",
        "message_id": "msg-002",
        "text": "Imposter reply attempt"
    });
    writer
        .write_all(format!("{imposter_req}\n").as_bytes())
        .await
        .unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let err_resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(err_resp["status"], "error");
    assert_eq!(err_resp["error"], "denied");

    // 5. Send message over agent.sock (targeting 0199cecf-0123-7000-8000-000000000123)
    let send_req = serde_json::json!({
        "action": "send",
        "to": "sender-session",
        "text": "Hello self over agent.sock"
    });
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let send_resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(send_resp["status"], "ok");
    assert_eq!(
        send_resp["address"],
        "0199cecf-0123-7000-8000-000000000123@test-host"
    );
    let sent = {
        let db_lock = db.lock().unwrap();
        xmsg::storage::get_message(&db_lock, send_resp["message_id"].as_str().unwrap())
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        sent.from_name,
        "sender-session · 0199cecf-0123-7000-8000-000000000123@test-host"
    );
}

/// XS2 (HB1 self-review C4a): `SvcStore` in `resolve_caller_session_peer` admits only hop 0
/// (`curr_pid == peer_pid`). A service daemon is attested by its own `--svc-exe` binary at
/// `peer_pid` (GI-9); a child or descendant process spawned by that service (such as a
/// tier-1 `pi --mode rpc` worker or `bash` subprocess under `genie-root`) must NOT inherit
/// the service's identity on `agent.sock`, while the service process itself (hop 0) still
/// resolves as `svc:<name>` and Claude/agy/pi ancestry walks remain unchanged.
#[tokio::test]
async fn test_xs2_svc_store_admits_only_hop0_while_refusing_child_of_svc() {
    if let Ok(sock) = std::env::var("XS2_CHILD_AGENT_SOCK") {
        let stream = UnixStream::connect(&sock).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let req = serde_json::json!({
            "action": "send",
            "schema_version": 2,
            "to": "genie",
            "text": "bypass from child"
        });
        writer
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        println!("XS2_CHILD_PID:{}", std::process::id());
        print!("XS2_CHILD_JSON:{line}");
        return;
    }

    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = tmp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let agent_sock_path = sock_dir.join("agent.sock");
    let proc_root = std::path::PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("locks");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let my_uid = current_uid();
    let self_pid = std::process::id();
    let self_start = get_self_proc_start();

    let svc_store = xmsg::svc::new_svc_store();
    {
        let mut lock = svc_store.write().unwrap();
        lock.insert(
            "genie".to_string(),
            xmsg::svc::SvcSessionInfo {
                session_id: "genie".to_string(),
                name: "genie".to_string(),
                pid: self_pid,
                starttime: self_start.clone(),
                cwd: "/".to_string(),
                registered_at: 1000,
                token: 1,
                liveness: None,
            },
        );
    }

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path,
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };

    // 1. Unit check over synthetic proc_root: hop 0 resolves to `svc:genie`, hop 1 and hop 2
    //    descending from `svc:genie` are refused (`NotRecipient`), while a Pi ancestor at hop 1
    //    still resolves via ancestry.
    {
        let synth_proc = tmp.path().join("synth_proc");
        let write_stat = |pid: u32, ppid: u32, start: &str| {
            let d = synth_proc.join(pid.to_string());
            fs::create_dir_all(&d).unwrap();
            fs::write(
                d.join("stat"),
                format!("{pid} (p) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start} 0 0\n"),
            )
            .unwrap();
        };
        write_stat(5000, 1, "100");
        write_stat(5001, 5000, "200");
        write_stat(5002, 5001, "300");

        let synth_svc = xmsg::svc::new_svc_store();
        synth_svc.write().unwrap().insert(
            "genie".to_string(),
            xmsg::svc::SvcSessionInfo {
                session_id: "genie".to_string(),
                name: "genie".to_string(),
                pid: 5000,
                starttime: "100".to_string(),
                cwd: "/".to_string(),
                registered_at: 1000,
                token: 1,
                liveness: None,
            },
        );

        // Hop 0 (PID 5000 itself) resolves as svc:genie
        let hop0 = resolve_caller_session(
            &synth_proc,
            &sessions_dir,
            &agy_config,
            &new_agy_store(),
            &new_pi_store(),
            &synth_svc,
            None,
            5000,
        )
        .expect("hop 0 svc process must resolve");
        assert_eq!(hop0.session_id, "genie");
        assert_eq!(hop0.harness, "svc");

        // Hop 1 (child PID 5001 of svc 5000) MUST NOT resolve as svc:genie
        let hop1 = resolve_caller_session(
            &synth_proc,
            &sessions_dir,
            &agy_config,
            &new_agy_store(),
            &new_pi_store(),
            &synth_svc,
            None,
            5001,
        );
        assert!(
            matches!(hop1, Err(AppError::NotRecipient(_))),
            "child of svc (hop 1) must be refused NotRecipient, got: {hop1:?}"
        );

        // Hop 2 (grandchild PID 5002 of svc 5000) MUST NOT resolve as svc:genie
        let hop2 = resolve_caller_session(
            &synth_proc,
            &sessions_dir,
            &agy_config,
            &new_agy_store(),
            &new_pi_store(),
            &synth_svc,
            None,
            5002,
        );
        assert!(
            matches!(hop2, Err(AppError::NotRecipient(_))),
            "grandchild of svc (hop 2) must be refused NotRecipient, got: {hop2:?}"
        );

        // Positive control: a Pi session at PID 5000 still resolves for child PID 5001 (hop 1)
        let synth_pi = new_pi_store();
        synth_pi.write().unwrap().insert(
            "pi-parent-id".to_string(),
            xmsg::pi::PiSessionInfo {
                session_id: "pi-parent-id".to_string(),
                name: Some("pi-parent".to_string()),
                pid: 5000,
                starttime: "100".to_string(),
                cwd: "/".to_string(),
                registered_at: 1000,
                reg: String::new(),
            },
        );
        let pi_hop1 = resolve_caller_session(
            &synth_proc,
            &sessions_dir,
            &agy_config,
            &new_agy_store(),
            &synth_pi,
            &synth_svc,
            None,
            5001,
        )
        .expect("child of pi session must still resolve via ancestry");
        assert_eq!(pi_hop1.session_id, "pi-parent-id");
        assert_eq!(pi_hop1.harness, "pi");
    }

    // 2. Live agent.sock check: this process (registered as svc:genie at self_pid) can send
    //    over agent.sock as genie@test-host, while a real child OS process spawned by self_pid
    //    is refused on agent.sock (`denied` / not a recipient).
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir],
        agy_config,
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx,
        svc_store,
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let s_path = agent_sock_path.clone();
    let s_state = app_state.clone();
    tokio::spawn(async move {
        let _ = run_agent_server(s_path, s_state, my_uid).await;
    });
    for _ in 0..500 {
        if std::os::unix::net::UnixStream::connect(&agent_sock_path).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Hop 0 (self_pid) sends to genie over agent.sock -> succeeds as genie@test-host
    {
        let stream = UnixStream::connect(&agent_sock_path).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let send_req = serde_json::json!({
            "action": "send",
            "schema_version": 2,
            "to": "genie",
            "text": "from genie hop 0"
        });
        writer
            .write_all(format!("{send_req}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["status"], "ok", "hop 0 svc send must succeed: {resp}");
        assert_eq!(resp["address"], "genie@test-host");
    }

    // Hop 1 (real OS child process of self_pid) attempts to send over agent.sock -> refused!
    let child_out = spawn::tokio_command(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("test_xs2_svc_store_admits_only_hop0_while_refusing_child_of_svc")
        .arg("--nocapture")
        .env("XS2_CHILD_AGENT_SOCK", &agent_sock_path)
        .output()
        .await
        .expect("spawn child test binary");
    assert!(
        child_out.status.success(),
        "child exited non-zero: {:?}",
        String::from_utf8_lossy(&child_out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&child_out.stdout);
    let child_pid: u32 = stdout_str
        .lines()
        .find_map(|l| l.strip_prefix("XS2_CHILD_PID:"))
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| panic!("missing XS2_CHILD_PID in stdout: {stdout_str}"));
    let json_line = stdout_str
        .lines()
        .find_map(|l| l.strip_prefix("XS2_CHILD_JSON:"))
        .unwrap_or_else(|| panic!("missing XS2_CHILD_JSON in stdout: {stdout_str}"));
    let child_resp: serde_json::Value =
        serde_json::from_str(json_line).expect("valid json from agent.sock");
    assert_eq!(
        child_resp["status"], "error",
        "child of svc must be refused on agent.sock, got: {child_resp}"
    );
    assert_eq!(child_resp["error"], "denied", "{child_resp}");
    let detail = child_resp["detail"].as_str().unwrap_or("");
    assert!(
        detail.starts_with(&format!("peer PID {child_pid}")),
        "error detail must identify the child peer PID {child_pid}: {child_resp}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        detail.contains("does not descend from an active agent session"),
        "unexpected error detail on linux: {child_resp}"
    );
    // On macOS, `proc_pidinfo(PROC_PIDTBSDINFO)` only reads processes owned by the same UID
    // without root (`src/process.rs:684`). The walk reads hop-0 `child_pid` and hop-1
    // `self_pid` (both owned by `my_uid`), refuses `svc_store` at hop 1 because
    // `curr_pid != peer_pid`, and continues up the same-UID test/cargo chain until it hits
    // the root-owned ancestor above the runner/nix-daemon user switch (`EPERM` ->
    // `WalkEnd::Unreadable(root_ancestor_pid)`), or PID 1 (`WalkEnd::Root`) if no UID
    // boundary sits above `self_pid`. Requiring `!detail.contains(child_pid)` and
    // `!detail.contains(self_pid)` on the `cannot be read` arm proves the walk stepped past
    // both `child_pid` (hop 0) and `self_pid` (hop 1) and rejected `svc_store` at hop 1.
    #[cfg(target_os = "macos")]
    assert!(
        detail.contains("does not descend from an active agent session")
            || (detail.contains("cannot be read, so its ancestry is unproven")
                && !detail.contains(&format!("start time of {child_pid} "))
                && !detail.contains(&format!("start time of {self_pid} "))),
        "unexpected error detail on macos: {child_resp}"
    );
    let _ = self_pid;
    // Also verify no second message was recorded in the DB (only the hop-0 send).
    let msg_count: i64 = db
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(msg_count, 1, "only hop-0 svc send may be recorded");
}

/// XR4 consumer invariant: if `SvcStore` contains more than one entry matching `(curr_pid, st)`
/// at hop 0, `resolve_caller_session` / `agent.sock` refuses the caller with `AppError::Ambiguous`
/// (`error: "ambiguous"`), never taking the first entry in `HashMap` iteration order.
#[tokio::test]
async fn test_xr4_resolve_caller_session_refuses_ambiguous_multi_svc_pid() {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = tmp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let agent_sock_path = sock_dir.join("agent.sock");
    let proc_root = std::path::PathBuf::from(xmsg::process::LIVE_PROC_ROOT);
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("locks");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let my_uid = current_uid();
    let self_pid = std::process::id();
    let self_start = get_self_proc_start();

    let svc_store = xmsg::svc::new_svc_store();
    {
        let mut lock = svc_store.write().unwrap();
        for name in ["matrix-xmsg", "genie"] {
            lock.insert(
                name.to_string(),
                xmsg::svc::SvcSessionInfo {
                    session_id: name.to_string(),
                    name: name.to_string(),
                    pid: self_pid,
                    starttime: self_start.clone(),
                    cwd: "/".to_string(),
                    registered_at: 1000,
                    token: 1,
                    liveness: None,
                },
            );
        }
    }

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path,
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };

    // 1. Direct unit check on resolve_caller_session
    let res = resolve_caller_session(
        &proc_root,
        &sessions_dir,
        &agy_config,
        &new_agy_store(),
        &new_pi_store(),
        &svc_store,
        None,
        self_pid,
    );
    match res {
        Err(AppError::Ambiguous(msg)) => {
            assert!(
                msg.contains("genie") && msg.contains("matrix-xmsg"),
                "ambiguous detail must name both conflicting services: {msg}"
            );
        }
        other => panic!(
            "expected AppError::Ambiguous when two services share (pid, starttime), got: {other:?}"
        ),
    }

    // 2. Live agent.sock check: send from self_pid is refused with error "ambiguous"
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir],
        agy_config,
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx,
        svc_store,
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let s_path = agent_sock_path.clone();
    let s_state = app_state.clone();
    tokio::spawn(async move {
        let _ = run_agent_server(s_path, s_state, my_uid).await;
    });
    for _ in 0..500 {
        if std::os::unix::net::UnixStream::connect(&agent_sock_path).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let stream = UnixStream::connect(&agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let send_req = serde_json::json!({
        "action": "send",
        "schema_version": 2,
        "to": "genie",
        "text": "from ambiguous svc pid"
    });
    writer
        .write_all(format!("{send_req}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        resp["status"], "error",
        "ambiguous svc caller must fail: {resp}"
    );
    assert_eq!(resp["error"], "ambiguous", "{resp}");
    let msg_count: i64 = db
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        msg_count, 0,
        "ambiguous svc caller must not record a message"
    );
}

fn private_dir() -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn dir_entries(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn assert_private_socket(sock: &std::path::Path) {
    use std::os::unix::fs::FileTypeExt;
    let meta = fs::symlink_metadata(sock).unwrap();
    assert!(
        meta.file_type().is_socket(),
        "{} is a socket",
        sock.display()
    );
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_agent_sock_never_visible_before_mode_0600() {
    let dir = private_dir();
    let sock = dir.path().join("agent.sock");
    let barrier = Arc::new(std::sync::Barrier::new(2));
    xmsg::agent::socket_publish_hook::pause_once(sock.clone(), barrier.clone());
    let bind = tokio::spawn({
        let sock = sock.clone();
        async move { xmsg::agent::bind_agent_listener(&sock, current_uid()).await }
    });

    let reached = barrier.clone();
    tokio::task::spawn_blocking(move || reached.wait())
        .await
        .unwrap();
    let paused = fs::symlink_metadata(&sock);
    // Release before asserting, so a failure reports instead of leaving the bind parked.
    tokio::task::spawn_blocking(move || barrier.wait())
        .await
        .unwrap();
    match paused {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(meta) => assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "agent.sock is visible at its final path before its mode is 0600"
        ),
        Err(e) => panic!("stat {}: {e}", sock.display()),
    }

    let listener = bind.await.unwrap().unwrap();
    assert_private_socket(&sock);
    let _client = UnixStream::connect(&sock).await.unwrap();
    listener.accept().await.unwrap();
    assert_eq!(dir_entries(dir.path()), ["agent.sock"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_socket_binds_refuse_live_listener_and_replace_stale() {
    let dir = private_dir();
    let sock = dir.path().join("live.sock");
    let uid = current_uid();
    let live = std::os::unix::net::UnixListener::bind(&sock).unwrap();

    let refusals = [
        xmsg::agent::bind_agent_listener(&sock, uid).await.err(),
        xmsg::agy::bind_register_listener(&sock, uid).await.err(),
        xmsg::http::bind_ucred_unix_listener(&sock, uid, None).err(),
    ];
    for refusal in refusals {
        assert_eq!(
            refusal.expect("a live listener is refused").kind(),
            std::io::ErrorKind::AddrInUse
        );
    }
    // The live listener still owns the path.
    let _client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    live.accept().unwrap();
    assert_eq!(dir_entries(dir.path()), ["live.sock"]);

    // Bound but never listening, so a forked child holding the fd cannot make it look live.
    let stale_sock = dir.path().join("stale.sock");
    let stale = tokio::net::UnixSocket::new_stream().unwrap();
    stale.bind(&stale_sock).unwrap();
    let listener = xmsg::agent::bind_agent_listener(&stale_sock, uid)
        .await
        .unwrap();
    assert_private_socket(&stale_sock);
    let _client = UnixStream::connect(&stale_sock).await.unwrap();
    listener.accept().await.unwrap();
    assert_eq!(dir_entries(dir.path()), ["live.sock", "stale.sock"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_usage_tap_short_lived_process_records_occupancy() {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = tempdir().unwrap();
    let my_pid = std::process::id();
    let my_uid = current_uid();

    let sock_dir = tmp.path().join("sock");
    ensure_secure_socket_dir(&sock_dir, my_uid).unwrap();
    let agent_sock_path = sock_dir.join("agent.sock");
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("proc_locks");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();

    let my_proc_start = get_self_proc_start();

    let session_id = "0199cecf-0123-7000-8000-000000000934";
    let pi_store_tap = new_pi_store();
    pi_store_tap.write().unwrap().insert(
        session_id.into(),
        xmsg::pi::PiSessionInfo {
            session_id: session_id.into(),
            name: None,
            pid: my_pid,
            starttime: my_proc_start,
            cwd: tmp.path().display().to_string(),
            registered_at: xmsg::storage::now_epoch_secs(),
            reg: String::new(),
        },
    );

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));

    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path,
        proc_root: std::path::PathBuf::from("/proc"),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir],
        agy_config,
        agy_store: new_agy_store(),
        pi_store: pi_store_tap,
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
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
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let payload = r#"{"context_window":{"context_window_size":200000,"total_input_tokens":50000,"used_percentage":25.0,"current_usage":{"input_tokens":50000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}"#;
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::command(bin)
        .args([
            "usage",
            "tap",
            "--source",
            "claude-statusline",
            "--sock",
            &agent_sock_path.display().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xmsg usage tap");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), payload);

    // Give the server task time under load if needed, then verify occupancy was persisted.
    let mut found: Option<(Option<i64>, Option<i64>)> = None;
    for _ in 0..250 {
        {
            use rusqlite::OptionalExtension;
            let conn = db.lock().unwrap();
            found = conn
                .query_row(
                    "SELECT used_tokens, window_tokens FROM session_context_occupancy WHERE session_id = ?1",
                    [session_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .unwrap();
        }
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (used_tokens, window_tokens) =
        found.expect("expected session_context_occupancy row from short-lived tap process");
    assert_eq!(used_tokens, Some(50_000));
    assert_eq!(window_tokens, Some(200_000));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_usage_tap_slow_daemon_records_occupancy() {
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;

    let tmp = tempdir().unwrap();
    let my_pid = std::process::id();
    let my_uid = current_uid();

    let sock_dir = tmp.path().join("sock");
    ensure_secure_socket_dir(&sock_dir, my_uid).unwrap();
    let agent_sock_path = sock_dir.join("agent.sock");
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("proc_locks");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();

    let my_proc_start = get_self_proc_start();
    let session_id = "0199cecf-0123-7000-8000-000000000935";
    let pi_store_tap = new_pi_store();
    pi_store_tap.write().unwrap().insert(
        session_id.into(),
        xmsg::pi::PiSessionInfo {
            session_id: session_id.into(),
            name: None,
            pid: my_pid,
            starttime: my_proc_start,
            cwd: tmp.path().display().to_string(),
            registered_at: xmsg::storage::now_epoch_secs(),
            reg: String::new(),
        },
    );

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir],
        agy_config: AgyConfig {
            presence_dir,
            proc_locks_path,
            proc_root: std::path::PathBuf::from("/proc"),
            agy_bin: "agy".to_string(),
            trusted_agy_exes: Vec::new(),
            brain_dir: std::path::PathBuf::new(),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store: pi_store_tap,
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });

    let std_listener = std::os::unix::net::UnixListener::bind(&agent_sock_path).unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

    let payload = r#"{"context_window":{"context_window_size":200000,"total_input_tokens":50000,"used_percentage":25.0,"current_usage":{"input_tokens":50000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}"#;
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::command(bin)
        .args([
            "usage",
            "tap",
            "--source",
            "claude-statusline",
            "--sock",
            &agent_sock_path.display().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xmsg usage tap");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    // Stdout ends before the daemon accepts, so its reader never waits for the daemon.
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    assert_eq!(String::from_utf8(stdout).unwrap(), payload);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let s_state = app_state.clone();
    tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server_with_listener(listener, s_state, my_uid).await;
    });
    assert_eq!(child.wait().unwrap().code(), Some(0));

    let mut found: Option<(Option<i64>, Option<i64>)> = None;
    for _ in 0..250 {
        {
            use rusqlite::OptionalExtension;
            let conn = db.lock().unwrap();
            found = conn
                .query_row(
                    "SELECT used_tokens, window_tokens FROM session_context_occupancy WHERE session_id = ?1",
                    [session_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .unwrap();
        }
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (used_tokens, window_tokens) =
        found.expect("expected session_context_occupancy row when the daemon accepts late");
    assert_eq!(used_tokens, Some(50_000));
    assert_eq!(window_tokens, Some(200_000));
}

const USAGE_TAP_PAYLOAD: &str = r#"{"context_window":{"context_window_size":200000,"total_input_tokens":50000,"used_percentage":25.0,"current_usage":{"input_tokens":50000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}"#;

/// Starts the tap and returns it once its stdout has ended.
fn usage_tap_after_stdout(agent_sock: &std::path::Path) -> std::process::Child {
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;

    let mut child = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .args(["usage", "tap", "--source", "claude-statusline", "--sock"])
        .arg(agent_sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn xmsg usage tap");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(USAGE_TAP_PAYLOAD.as_bytes())
        .unwrap();
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert_eq!(stdout, USAGE_TAP_PAYLOAD);
    child
}

fn full_backlog(
    agent_sock: &std::path::Path,
) -> (std::os::unix::net::UnixListener, Vec<socket2::Socket>) {
    let address = socket2::SockAddr::unix(agent_sock).unwrap();
    let socket = || socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None);
    let listener = socket().unwrap();
    listener.bind(&address).unwrap();
    listener.listen(1).unwrap();
    let mut held = Vec::new();
    loop {
        let client = socket().unwrap();
        client.set_nonblocking(true).unwrap();
        if client.connect(&address).is_err() {
            return (listener.into(), held);
        }
        held.push(client);
        assert!(held.len() < 64, "the backlog never filled");
    }
}

#[test]
fn test_usage_tap_silent_daemon_does_not_hang() {
    let tmp = tempdir().unwrap();
    let agent_sock = tmp.path().join("agent.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&agent_sock).unwrap();
    let start = std::time::Instant::now();
    let mut child = usage_tap_after_stdout(&agent_sock);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(900),
        "gave up early: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(30), "hung: {elapsed:?}");
}

#[test]
fn test_usage_tap_full_backlog_does_not_hang() {
    let tmp = tempdir().unwrap();
    let agent_sock = tmp.path().join("agent.sock");
    let _full = full_backlog(&agent_sock);
    let start = std::time::Instant::now();
    let mut child = usage_tap_after_stdout(&agent_sock);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(30), "hung: {elapsed:?}");
}

// macOS refuses a connection to a full backlog at once.
#[cfg(target_os = "linux")]
#[test]
fn test_usage_tap_waits_for_backlog_space() {
    use std::io::BufRead as _;

    let tmp = tempdir().unwrap();
    let agent_sock = tmp.path().join("agent.sock");
    let (listener, held) = full_backlog(&agent_sock);
    let mut child = usage_tap_after_stdout(&agent_sock);
    std::thread::sleep(Duration::from_millis(200));
    for _ in 0..held.len() {
        drop(listener.accept().unwrap());
    }
    listener.set_nonblocking(true).unwrap();
    let mut line = String::new();
    for _ in 0..500 {
        if let Ok((stream, _)) = listener.accept() {
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            std::io::BufReader::new(stream)
                .read_line(&mut line)
                .unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(line.contains("50000"), "no report arrived: {line:?}");
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[tokio::test]
async fn test_frozen_9830f495d_agent_sock_send_single_and_ambiguous_holders() {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let sock_dir = tmp.path().join("xmsg");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let agent_sock_path = sock_dir.join("agent.sock");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = tmp.path().join("presence");
    let proc_locks_path = tmp.path().join("locks");

    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&presence_dir).unwrap();
    fs::write(&proc_locks_path, "").unwrap();

    let my_pid = std::process::id();
    let my_uid = current_uid();
    let my_proc_start = get_self_proc_start();

    let pid_dir = proc_root.join(my_pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(
        pid_dir.join("stat"),
        format!("{my_pid} (test) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {my_proc_start} 0 0\n"),
    )
    .unwrap();

    let target_sock = tmp.path().join("target.sock");
    let target_listener = tokio::net::UnixListener::bind(&target_sock).unwrap();
    let deliveries = Arc::new(Mutex::new(Vec::<String>::new()));
    let deliveries_clone = deliveries.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_listener.accept().await {
            let mut buf = Vec::new();
            let mut temp = [0u8; 1024];
            while let Ok(n) = tokio::io::AsyncReadExt::read(&mut s, &mut temp).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&temp[..n]);
                if buf.ends_with(b"\n") {
                    break;
                }
            }
            if let Ok(line) = String::from_utf8(buf) {
                deliveries_clone.lock().unwrap().push(line);
            }
        }
    });

    // Attested caller session (must stay distinct from the target label).
    fs::write(
        sessions_dir.join(format!("{my_pid}.json")),
        serde_json::json!({
            "pid": my_pid,
            "sessionId": "0199cecf-0123-7000-8000-000000000123",
            "cwd": "/workspace/sender-session",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": my_proc_start,
            "messagingSocketPath": target_sock.display().to_string(),
        })
        .to_string(),
    )
    .unwrap();

    // First holder of "legacy-worker".
    fs::write(
        sessions_dir.join("holder1.json"),
        serde_json::json!({
            "pid": my_pid,
            "sessionId": "0199cecf-0456-7000-8000-000000000456",
            "name": "legacy-worker",
            "cwd": "/workspace/project-a/legacy-worker",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": my_proc_start,
            "messagingSocketPath": target_sock.display().to_string(),
        })
        .to_string(),
    )
    .unwrap();

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config: AgyConfig {
            presence_dir,
            proc_locks_path,
            proc_root: proc_root.clone(),
            agy_bin: "agy".to_string(),
            trusted_agy_exes: Vec::new(),
            brain_dir: std::path::PathBuf::new(),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-host".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db,
        notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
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
    assert!(std::os::unix::net::UnixStream::connect(&agent_sock_path).is_ok());

    let stream = UnixStream::connect(&agent_sock_path).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    // Exact frozen pre-labels-v2 AgentFrame::Send shape from commit 9830f495d.
    let frozen_send = serde_json::json!({
        "action": "send",
        "to": "legacy-worker",
        "text": "hello from 9830f495d"
    });

    // 1. Single holder -> delivers once.
    writer
        .write_all(format!("{frozen_send}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let ok_resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(ok_resp["status"], "ok", "{ok_resp}");
    assert_eq!(
        ok_resp["address"],
        "0199cecf-0456-7000-8000-000000000456@test-host"
    );
    assert_eq!(ok_resp["outcome"], "delivered");

    for _ in 0..250 {
        if !deliveries.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(deliveries.lock().unwrap().len(), 1);

    // 2. Two holders -> ambiguous refusal in old-client-parseable shape, no delivery.
    fs::write(
        sessions_dir.join("holder2.json"),
        serde_json::json!({
            "pid": my_pid,
            "sessionId": "0199cecf-0789-7000-8000-000000000789",
            "name": "legacy-worker",
            "cwd": "/workspace/project-b/legacy-worker",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2500,
            "procStart": my_proc_start,
            "messagingSocketPath": target_sock.display().to_string(),
        })
        .to_string(),
    )
    .unwrap();

    writer
        .write_all(format!("{frozen_send}\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    #[derive(serde::Deserialize)]
    struct OldAgentError {
        status: String,
        error: String,
        detail: String,
    }
    let err_resp: OldAgentError = serde_json::from_str(&line)
        .expect("ambiguous refusal must deserialize into pre-labels-v2 agent.sock error shape");
    assert_eq!(err_resp.status, "error");
    assert_eq!(err_resp.error, "ambiguous");
    assert!(!err_resp.detail.is_empty());
    assert_eq!(deliveries.lock().unwrap().len(), 1);
}

#[cfg(target_os = "linux")]
fn fill_unix_backlog(sock_path: &std::path::Path) -> (socket2::Socket, Vec<socket2::Socket>) {
    let listener =
        socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    listener
        .bind(&socket2::SockAddr::unix(sock_path).unwrap())
        .unwrap();
    listener.listen(1).unwrap();
    let mut held = Vec::new();
    for _ in 0..64 {
        let c = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        c.set_nonblocking(true).unwrap();
        match c.connect(&socket2::SockAddr::unix(sock_path).unwrap()) {
            Ok(()) => held.push(c),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || matches!(
                        e.raw_os_error(),
                        Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
                    ) =>
            {
                break;
            }
            Err(e) => panic!("unexpected connect error while filling backlog: {e}"),
        }
    }
    (listener, held)
}

fn sample_activity_frame() -> xmsg::activity::ActivityFrame {
    xmsg::activity::ActivityFrame {
        action: "activity".into(),
        schema_version: 1,
        harness: xmsg::activity::ActivityHarness::Claude,
        event: "Stop".into(),
        session: "s1".into(),
        owner: None,
        native_seq: None,
        event_id: None,
        correlation: None,
        prompt_id: None,
        block: None,
        background: xmsg::activity::BackgroundPresence::None,
        wake: xmsg::activity::WakePresence::None,
        failed: None,
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_agent_sock_senders_full_backlog_never_drains() {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = tempdir().unwrap();
    let sock_dir = tmp.path().join("sock");
    ensure_secure_socket_dir(&sock_dir, current_uid()).unwrap();
    let sock_path = sock_dir.join("agent.sock");
    let (_listener, _held) = fill_unix_backlog(&sock_path);

    // 1. activity::hook::send_frame_with_deadline
    let frame = sample_activity_frame();
    let ok = xmsg::activity::hook::send_frame_with_deadline(
        &sock_path,
        &frame,
        std::time::Instant::now() + Duration::from_millis(200),
    );
    assert!(
        !ok,
        "activity hook must fail cleanly when backlog never drains"
    );

    // 2. mcp::call_agent_sock_within
    let mcp_err = xmsg::mcp::call_agent_sock_within(
        &sock_path,
        &serde_json::json!({"action": "list"}),
        Duration::from_millis(200),
    )
    .unwrap_err();
    assert!(!mcp_err.is_empty());

    // 3. usage tap
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let payload = r#"{"context_window":{"context_window_size":200000,"total_input_tokens":1000,"used_percentage":0.5}}"#;
    let mut tap = spawn::command(bin)
        .args([
            "usage",
            "tap",
            "--source",
            "claude-statusline",
            "--sock",
            &sock_path.display().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tap.stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let tap_out = tap.wait_with_output().unwrap();
    assert_eq!(tap_out.status.code(), Some(0));
    assert_eq!(String::from_utf8(tap_out.stdout).unwrap(), payload);

    // 4. agy registration
    let reg_out = spawn::command(bin)
        .args([
            "register",
            "agy",
            "--sock",
            &sock_path.display().to_string(),
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", "conv-1")
        .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:9999")
        .env("ANTIGRAVITY_CSRF_TOKEN", "tok")
        .output()
        .unwrap();
    assert_eq!(reg_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&reg_out.stderr).contains("xmsg register agy notice:"));

    // 5. session check (register agy --hook)
    let mut chk = spawn::command(bin)
        .args([
            "register",
            "agy",
            "--hook",
            "--sock",
            &sock_path.display().to_string(),
            "--url",
            "http://127.0.0.1:1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    chk.stdin
        .take()
        .unwrap()
        .write_all(br#"{"conversationId":"conv-1"}"#)
        .unwrap();
    let chk_out = chk.wait_with_output().unwrap();
    assert_eq!(chk_out.status.code(), Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn test_agent_sock_senders_full_backlog_drains_and_delivers_once() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::Stdio;

    let run_with_drainer =
        |reply_line: &'static str, send_fn: Box<dyn FnOnce(&std::path::Path)>| -> Vec<String> {
            let tmp = tempdir().unwrap();
            let sock_dir = tmp.path().join("sock");
            ensure_secure_socket_dir(&sock_dir, current_uid()).unwrap();
            let sock_path = sock_dir.join("agent.sock");
            let (listener, held) = fill_unix_backlog(&sock_path);
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let received = Arc::new(Mutex::new(Vec::<String>::new()));
            let received_srv = received.clone();
            let drainer = std::thread::spawn(move || {
                let _ = ready_rx.recv();
                // Let the sender enter connect() on the full backlog, then drain until the sender's
                // frame arrives (dropped `held` sockets hit immediate EOF on read_line).
                std::thread::sleep(Duration::from_millis(30));
                drop(held);
                while let Ok((s, _)) = listener.accept() {
                    let mut std_s: std::os::unix::net::UnixStream = s.into();
                    let mut line = String::new();
                    let mut r = BufReader::new(std_s.try_clone().unwrap());
                    if r.read_line(&mut line).is_ok() && !line.is_empty() {
                        received_srv.lock().unwrap().push(line);
                        let _ = std_s.write_all(reply_line.as_bytes());
                        let _ = std_s.flush();
                        break;
                    }
                }
            });
            ready_tx.send(()).unwrap();
            send_fn(&sock_path);
            drainer.join().unwrap();
            let out = received.lock().unwrap().clone();
            out
        };

    // 1. mcp::call_agent_sock_within
    let mcp_msgs = run_with_drainer(
        "{\"status\":\"ok\",\"sessions\":[]}\n",
        Box::new(|sock| {
            let resp = xmsg::mcp::call_agent_sock_within(
                sock,
                &serde_json::json!({"action": "list"}),
                Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(resp["status"], "ok");
        }),
    );
    assert_eq!(mcp_msgs.len(), 1);

    // 2. activity::hook::send_frame_with_deadline
    let act_msgs = run_with_drainer(
        "{\"ok\":true}\n",
        Box::new(|sock| {
            let frame = sample_activity_frame();
            assert!(xmsg::activity::hook::send_frame_with_deadline(
                sock,
                &frame,
                std::time::Instant::now() + Duration::from_secs(5),
            ));
        }),
    );
    assert_eq!(act_msgs.len(), 1);

    let bin = env!("CARGO_BIN_EXE_xmsg");

    // 3. usage tap
    let tap_msgs = run_with_drainer(
        "{\"status\":\"ok\"}\n",
        Box::new(move |sock| {
            let payload = r#"{"context_window":{"context_window_size":200000,"total_input_tokens":1000,"used_percentage":0.5}}"#;
            let mut tap = spawn::command(bin)
                .args([
                    "usage",
                    "tap",
                    "--source",
                    "claude-statusline",
                    "--sock",
                    &sock.display().to_string(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            tap.stdin
                .take()
                .unwrap()
                .write_all(payload.as_bytes())
                .unwrap();
            let out = tap.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(0));
            assert_eq!(String::from_utf8(out.stdout).unwrap(), payload);
        }),
    );
    assert_eq!(tap_msgs.len(), 1);

    // 4. agy registration
    let reg_msgs = run_with_drainer(
        "{\"status\":\"ok\"}\n",
        Box::new(move |sock| {
            let out = spawn::command(bin)
                .args(["register", "agy", "--sock", &sock.display().to_string()])
                .env("ANTIGRAVITY_CONVERSATION_ID", "conv-1")
                .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:9999")
                .env("ANTIGRAVITY_CSRF_TOKEN", "tok")
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(0));
            assert!(
                !String::from_utf8_lossy(&out.stderr).contains("xmsg register agy notice:"),
                "unexpected registration fallback notice: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }),
    );
    assert_eq!(reg_msgs.len(), 1);

    // 5. session check
    let chk_msgs = run_with_drainer(
        "{\"hasCredentials\":true}\n",
        Box::new(move |sock| {
            let mut chk = spawn::command(bin)
                .args([
                    "register",
                    "agy",
                    "--hook",
                    "--sock",
                    &sock.display().to_string(),
                    "--url",
                    "http://127.0.0.1:1",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            chk.stdin
                .take()
                .unwrap()
                .write_all(br#"{"conversationId":"conv-1"}"#)
                .unwrap();
            let out = chk.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(0));
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("{}"),
                "expected allowed hook output, got stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }),
    );
    assert_eq!(chk_msgs.len(), 1);
}

#[test]
fn test_agent_sock_senders_absent_socket_fails_immediately() {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = tempdir().unwrap();
    let sock_dir = tmp.path().join("sock");
    ensure_secure_socket_dir(&sock_dir, current_uid()).unwrap();
    let absent = sock_dir.join("absent.sock");

    let frame = sample_activity_frame();
    assert!(!xmsg::activity::hook::send_frame_with_deadline(
        &absent,
        &frame,
        std::time::Instant::now() + Duration::from_secs(5),
    ));
    assert!(xmsg::mcp::call_agent_sock_within(
        &absent,
        &serde_json::json!({"action": "list"}),
        Duration::from_secs(5),
    )
    .is_err());

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let payload = r#"{"context_window":{"context_window_size":200000,"total_input_tokens":1000,"used_percentage":0.5}}"#;
    let mut tap = spawn::command(bin)
        .args([
            "usage",
            "tap",
            "--source",
            "claude-statusline",
            "--sock",
            &absent.display().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tap.stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let tap_out = tap.wait_with_output().unwrap();
    assert_eq!(tap_out.status.code(), Some(0));
    assert_eq!(String::from_utf8(tap_out.stdout).unwrap(), payload);

    let reg_out = spawn::command(bin)
        .args(["register", "agy", "--sock", &absent.display().to_string()])
        .env("ANTIGRAVITY_CONVERSATION_ID", "conv-1")
        .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:9999")
        .env("ANTIGRAVITY_CSRF_TOKEN", "tok")
        .output()
        .unwrap();
    assert_eq!(reg_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&reg_out.stderr).contains("xmsg register agy notice:"));

    let mut chk = spawn::command(bin)
        .args([
            "register",
            "agy",
            "--hook",
            "--sock",
            &absent.display().to_string(),
            "--url",
            "http://127.0.0.1:1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    chk.stdin
        .take()
        .unwrap()
        .write_all(br#"{"conversationId":"conv-1"}"#)
        .unwrap();
    let chk_out = chk.wait_with_output().unwrap();
    assert_eq!(chk_out.status.code(), Some(0));
}

#[test]
fn test_agent_sock_hook_frame_reaches_listener_in_0755_dir() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempdir().unwrap();
    let sock_dir = tmp.path().join("sock755");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let sock_path = sock_dir.join("agent.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

    let srv = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(s.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(!line.is_empty());
        s.write_all(b"{\"ok\":true}\n").unwrap();
        s.flush().unwrap();
    });

    let frame = sample_activity_frame();
    let ok = xmsg::activity::hook::send_frame_with_deadline(
        &sock_path,
        &frame,
        std::time::Instant::now() + Duration::from_secs(2),
    );
    assert!(ok, "hook frame must reach listener in 0755 directory");
    srv.join().unwrap();
}

#[test]
fn test_agent_sock_sender_missing_dir_returns_without_creating_it() {
    let tmp = tempdir().unwrap();
    let missing_dir = tmp.path().join("missing_dir");
    let sock_path = missing_dir.join("agent.sock");
    assert!(!missing_dir.exists());

    let frame = sample_activity_frame();
    assert!(!xmsg::activity::hook::send_frame_with_deadline(
        &sock_path,
        &frame,
        std::time::Instant::now() + Duration::from_secs(2),
    ));
    assert!(
        !missing_dir.exists(),
        "short-lived sender must not create missing socket directory"
    );
}
