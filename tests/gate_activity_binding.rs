//! Activity owner binding through the real resolver, against the session file Claude Code
//! writes (`startedAt` in epoch milliseconds, `procStart` the process start token) and the
//! owner a codex hook is admitted under.
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use tempfile::TempDir;
use tokio::time::Instant;

use xmsg::activity::hook::normalize_hook_payload;
use xmsg::activity::model::{
    ActivityFrame, ActivityHarness, ActivityState, BackgroundPresence, OwnerProof,
};
use xmsg::activity::reducer::{ActivityEngine, BindingOutcome, OwnerResolver, ProofFlags};
use xmsg::activity::DbOwnerResolver;

const SESSION: &str = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn live_start(pid: u32) -> String {
    xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), pid).unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A session file in Claude Code's own shape.
fn write_claude_session(dir: &Path, pid: u32, proc_start: &str) {
    let started_ms = now_ms();
    let body = serde_json::json!({
        "pid": pid,
        "sessionId": SESSION,
        "name": "binding-probe",
        "cwd": "/synthetic/cwd",
        "status": "idle",
        "kind": "interactive",
        "entrypoint": "cli",
        "version": "2.1.0",
        "startedAt": started_ms,
        "updatedAt": started_ms,
        "procStart": proc_start,
        "messagingSocketPath": format!("/synthetic/claude/{pid}.sock"),
    });
    std::fs::write(dir.join(format!("{pid}.json")), body.to_string()).unwrap();
}

fn setup_db() -> (TempDir, Connection) {
    let dir = TempDir::new().unwrap();
    let conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    (dir, conn)
}

fn ingest_state(
    conn: &mut Connection,
    resolver: &dyn OwnerResolver,
    frame: &ActivityFrame,
    address: &str,
) -> Option<ActivityState> {
    let t0 = Instant::now();
    let (mut engine, _, _) =
        ActivityEngine::load_or_init(conn, true, ProofFlags::default(), resolver, 1000, t0)
            .unwrap();
    let transition = engine.ingest(conn, frame, resolver, 1001, t0).unwrap();
    assert_eq!(
        transition.as_ref().map(|t| t.descriptor.state),
        engine.descriptor_for(address).map(|d| d.state),
        "the transition and the exported descriptor disagree"
    );
    transition.map(|t| t.descriptor.state)
}

#[test]
fn claude_frame_binds_against_a_claude_format_session_file() {
    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let claude = Kill(Command::new("sleep").arg("120").spawn().unwrap());
    let pid = claude.0.id();
    let start = live_start(pid);
    write_claude_session(&sessions, pid, &start);
    let owner = OwnerProof {
        pid,
        started_at: start.parse().unwrap(),
    };
    let frame = normalize_hook_payload(
        ActivityHarness::Claude,
        format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#).as_bytes(),
        false,
        Some(owner),
    )
    .unwrap();
    let resolver = DbOwnerResolver {
        sessions_dirs: vec![sessions],
    };
    let (_db, mut conn) = setup_db();
    assert!(
        matches!(resolver.resolve(&conn, &frame), BindingOutcome::Verified { ref address, .. } if address == SESSION),
        "a Claude-format session file must bind its live owner"
    );
    assert_eq!(
        ingest_state(&mut conn, &resolver, &frame, SESSION),
        Some(ActivityState::Working),
        "a bound UserPromptSubmit must record working"
    );
}

struct HookServer {
    sock: std::path::PathBuf,
    rx: tokio::sync::mpsc::Receiver<ActivityFrame>,
    agy: xmsg::agy::AgyStore,
    srv: tokio::task::JoinHandle<()>,
}

async fn hook_server(tmp: &TempDir) -> HookServer {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = sock_dir.join("agent.sock");

    let conn = Connection::open(tmp.path().join("db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: tmp.path().join("agy-presence"),
        brain_dir: tmp.path().join("agy-brain"),
        proc_locks_path: tmp.path().join("agy-locks"),
        proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
        ..Default::default()
    };
    let state = Arc::new(xmsg::http::AppState {
        sessions_dirs: vec![sessions.clone()],
        agy_config,
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "hook-non-exec-shell-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let engine = Arc::new(Mutex::new(ActivityEngine::disabled()));
    xmsg::activity::register_runtime(&db, xmsg::activity::ActivityRuntime { engine, tx });
    let my_uid = unsafe { libc::getuid() };
    let listener = xmsg::agent::bind_agent_listener(&sock, my_uid)
        .await
        .unwrap();
    let agy = state.agy_store.clone();
    let srv = tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server_with_listener(listener, state, my_uid).await;
    });

    HookServer { sock, rx, agy, srv }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_activity_binds_native_turns_to_the_registered_ancestor() {
    let tmp = TempDir::new().unwrap();
    let HookServer {
        sock,
        mut rx,
        agy,
        srv,
    } = hook_server(&tmp).await;
    let me = std::process::id();
    let other = Kill(Command::new("sleep").arg("120").spawn().unwrap());
    let outer = unsafe { libc::getppid() } as u32;
    for (id, pid) in [(SESSION, me), ("other", other.0.id()), ("outer", outer)] {
        agy.write().unwrap().insert(
            id.into(),
            xmsg::agy::AgySessionInfo::new(id.into(), pid, live_start(pid), None),
        );
    }
    let send = |event: &str, session: &str| {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(r#""$0" activity hook agy --sock "$1"; true"#)
            .arg(env!("CARGO_BIN_EXE_xmsg"))
            .arg(&sock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let data =
            serde_json::json!({"conversationId":session,"hookEventName":event,"fullyIdle":true});
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "{}");
    };
    let (_dir, mut conn) = setup_db();
    let resolver = DbOwnerResolver {
        sessions_dirs: Vec::new(),
    };
    let now = Instant::now();
    let (mut engine, _, _) =
        ActivityEngine::load_or_init(&mut conn, true, ProofFlags::default(), &resolver, 1000, now)
            .unwrap();
    send("PreInvocation", "other");
    send("PreInvocation", "outer");
    agy.write().unwrap().insert(
        "same-process".into(),
        xmsg::agy::AgySessionInfo::new("same-process".into(), me, live_start(me), None),
    );
    send("Stop", SESSION);
    agy.write().unwrap().remove("same-process");
    for (event, expected) in [
        ("PreInvocation", ActivityState::Working),
        ("Stop", ActivityState::Idle),
    ] {
        send(event, SESSION);
        let frame = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.session, SESSION);
        assert_eq!(frame.owner.unwrap().pid, me);
        engine
            .ingest(&mut conn, &frame, &resolver, 1001, now)
            .unwrap();
        assert_eq!(engine.descriptor_for(SESSION).unwrap().state, expected);
    }
    let child = br#"{"hookEventName":"Stop","conversationId":"child","rootConversationId":"parent","fullyIdle":true}"#;
    assert!(normalize_hook_payload(ActivityHarness::Agy, child, false, None).is_none());
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_hook_owner_is_the_session_ancestor_past_a_non_exec_shell() {
    let tmp = TempDir::new().unwrap();
    let HookServer {
        sock, mut rx, srv, ..
    } = hook_server(&tmp).await;
    let sessions = tmp.path().join("sessions");
    let me = std::process::id();
    write_claude_session(&sessions, me, &live_start(me));
    let mut hook = Kill(
        Command::new("sh")
            .arg("-c")
            .arg(r#""$0" activity hook claude --sock "$1"; true"#)
            .arg(env!("CARGO_BIN_EXE_xmsg"))
            .arg(&sock)
            .env("XMSG_SESSIONS_DIRS", &sessions)
            .env("HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    hook.0
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#)
                .as_bytes(),
        )
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for attested frame")
        .expect("activity channel closed");
    let owner = frame.owner.expect("the server attested no owner");
    assert_eq!(
        owner.pid, me,
        "the hook's owner must be the Claude session process, not the intermediate shell"
    );
    let resolver = DbOwnerResolver {
        sessions_dirs: vec![sessions],
    };
    let (_db2, conn2) = setup_db();
    assert!(
        matches!(
            resolver.resolve(&conn2, &frame),
            BindingOutcome::Verified { .. }
        ),
        "the hook's own frame must bind"
    );
    srv.abort();
}

#[test]
fn codex_hook_frame_binds_to_the_trusted_owner() {
    let codex = Kill(Command::new("sleep").arg("120").spawn().unwrap());
    let pid = codex.0.id();
    let start = live_start(pid);
    let (_db, mut conn) = setup_db();
    conn.execute(
        "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at,active,revoked)
         VALUES(?1,'/synthetic/codex',?2,?3,1,'codex-probe',1,1,0)",
        rusqlite::params![SESSION, pid, start],
    )
    .unwrap();
    let frame = xmsg::agent::codex_activity_frame(
        "UserPromptSubmit",
        SESSION,
        &(pid, start),
        BackgroundPresence::None,
    )
    .unwrap();
    let resolver = DbOwnerResolver {
        sessions_dirs: Vec::new(),
    };
    assert!(
        matches!(resolver.resolve(&conn, &frame), BindingOutcome::Verified { ref address, .. } if address == SESSION),
        "a codex frame must carry its root owner's real start time"
    );
    assert_eq!(
        ingest_state(&mut conn, &resolver, &frame, SESSION),
        Some(ActivityState::Working)
    );
    let now = Instant::now();
    let (mut engine, _, _) =
        ActivityEngine::load_or_init(&mut conn, true, ProofFlags::default(), &resolver, 1002, now)
            .unwrap();
    let owner = (pid, live_start(pid));
    for (at, event, id, expected, fresh) in [
        (1003, "PreModelRequest", "a", ActivityState::Working, 1003),
        (1004, "PreModelRequest", "a", ActivityState::Working, 1003),
        (2700, "PreModelRequest", "b", ActivityState::Working, 2700),
        (2900, "Stop", "b", ActivityState::Idle, 2900),
    ] {
        let payload = serde_json::json!({"session_id":SESSION,"request_id":id});
        let frame =
            xmsg::agent::codex_hook_activity(event, &payload, &owner, BackgroundPresence::None)
                .unwrap();
        let instant = now + Duration::from_secs((at - 1002) as u64);
        assert!(engine
            .tick_aging(&mut conn, &resolver, at, instant)
            .unwrap()
            .is_empty());
        engine
            .ingest(&mut conn, &frame, &resolver, at, instant)
            .unwrap();
        let desc = engine.descriptor_for(SESSION).unwrap();
        assert_eq!((desc.state, desc.fresh_at), (expected, fresh));
    }
    assert!(xmsg::agent::codex_activity_frame(
        "Unmapped",
        SESSION,
        &(pid, String::new()),
        BackgroundPresence::None
    )
    .is_none());
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reaped_hook_after_ack_completes_walk() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let sessions = dir.path().join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();

    let my_pid = std::process::id();
    let my_start = xmsg::process::starttime(Path::new("/proc"), my_pid).unwrap();
    let session_id = "0199cecf-5000-7000-8000-00000000cafe";
    let entry = serde_json::json!({
        "pid": my_pid,
        "sessionId": session_id,
        "name": "reap-test",
        "cwd": "/workspace/reap-test",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": my_start,
        "messagingSocketPath": sessions.join(format!("{my_pid}.sock")).display().to_string(),
    });
    std::fs::write(sessions.join(format!("{my_pid}.json")), entry.to_string()).unwrap();

    let conn = Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let db = Arc::new(Mutex::new(conn));
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: dir.path().join("agy-presence"),
        brain_dir: dir.path().join("agy-brain"),
        proc_locks_path: dir.path().join("agy-locks"),
        proc_root: PathBuf::from("/proc"),
        ..Default::default()
    };
    let state = Arc::new(xmsg::http::AppState {
        sessions_dirs: vec![sessions],
        agy_config,
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "hook-early-ack-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });

    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let engine = Arc::new(Mutex::new(ActivityEngine::disabled()));
    xmsg::activity::register_runtime(&db, xmsg::activity::ActivityRuntime { engine, tx });

    let sock_dir = dir.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let my_uid = unsafe { libc::getuid() };
    let sock_path = sock_dir.join("agent.sock");
    let listener = xmsg::agent::bind_agent_listener(&sock_path, my_uid)
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server_with_listener(listener, state, my_uid).await;
    });

    let payload = serde_json::json!({
        "session_id": session_id,
        "hook_event_name": "UserPromptSubmit",
    })
    .to_string();

    for i in 0..10 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xmsg"))
            .args([
                "activity",
                "hook",
                "claude",
                "--sock",
                sock_path.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        assert!(status.success(), "hook iteration {i} failed");

        let received = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for attested frame at iteration {i}"))
            .unwrap();
        assert_eq!(
            received.owner,
            Some(OwnerProof {
                pid: my_pid,
                started_at: my_start.parse::<u64>().unwrap(),
            })
        );
    }

    srv.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn delayed_claude_hook_within_450ms_cap_keeps_attestation() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let me = std::process::id();
    write_claude_session(&sessions, me, &live_start(me));
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = sock_dir.join("agent.sock");

    let (_db_dir, conn) = setup_db();
    let db = Arc::new(Mutex::new(conn));
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: tmp.path().join("agy-presence"),
        brain_dir: tmp.path().join("agy-brain"),
        proc_locks_path: tmp.path().join("agy-locks"),
        proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
        ..Default::default()
    };
    let state = Arc::new(xmsg::http::AppState {
        sessions_dirs: vec![sessions.clone()],
        agy_config,
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "hook-250ms-delay-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let engine = Arc::new(Mutex::new(ActivityEngine::disabled()));
    xmsg::activity::register_runtime(&db, xmsg::activity::ActivityRuntime { engine, tx });
    let my_uid = unsafe { libc::getuid() };
    let listener = xmsg::agent::bind_agent_listener(&sock, my_uid)
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        // 250 ms server delay exceeds the old 150 ms cap, but stays within the 450 ms Linux cap.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = xmsg::agent::run_agent_server_with_listener(listener, state, my_uid).await;
    });

    let mut hook = Kill(
        Command::new("sh")
            .arg("-c")
            .arg(r#""$0" activity hook claude --sock "$1"; true"#)
            .arg(env!("CARGO_BIN_EXE_xmsg"))
            .arg(&sock)
            .env("XMSG_SESSIONS_DIRS", &sessions)
            .env("HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    hook.0
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#)
                .as_bytes(),
        )
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("250 ms delayed hook within 450 ms cap must keep attestation")
        .expect("activity channel closed");
    assert_eq!(frame.owner.expect("attested owner").pid, me);
    assert_eq!(xmsg::activity::unverified_hook_drops(&db), 0);
    srv.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn over_cap_claude_hook_records_unverified_hint_without_overwriting_verified_state() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let me = std::process::id();
    let start = live_start(me);
    write_claude_session(&sessions, me, &start);
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = sock_dir.join("agent.sock");

    let (_db_dir, mut conn) = setup_db();
    let resolver = DbOwnerResolver {
        sessions_dirs: vec![sessions.clone()],
    };
    let (mut engine, _, _) = ActivityEngine::load_or_init(
        &mut conn,
        true,
        ProofFlags::default(),
        &resolver,
        1,
        tokio::time::Instant::now(),
    )
    .unwrap();
    // Seed a stronger verified Working state that an over-cap hint must never overwrite.
    let prompt = xmsg::activity::hook::normalize_hook_payload(
        ActivityHarness::Claude,
        format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#).as_bytes(),
        false,
        Some(OwnerProof {
            pid: me,
            started_at: start.parse::<u64>().unwrap(),
        }),
    )
    .unwrap();
    engine
        .ingest(
            &mut conn,
            &prompt,
            &resolver,
            2,
            tokio::time::Instant::now(),
        )
        .unwrap();
    assert_eq!(
        engine.descriptor_for(SESSION).unwrap().state,
        xmsg::activity::ActivityState::Working
    );

    let db = Arc::new(Mutex::new(conn));
    let engine = Arc::new(Mutex::new(engine));
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    xmsg::activity::register_runtime(
        &db,
        xmsg::activity::ActivityRuntime {
            engine: engine.clone(),
            tx,
        },
    );
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: tmp.path().join("agy-presence"),
        brain_dir: tmp.path().join("agy-brain"),
        proc_locks_path: tmp.path().join("agy-locks"),
        proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
        ..Default::default()
    };
    let state = Arc::new(xmsg::http::AppState {
        sessions_dirs: vec![sessions.clone()],
        agy_config,
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "hook-over-cap-hint-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });

    // Bind listener, wait for client to connect + write and exit over its 450 ms cap BEFORE accept().
    let my_uid = unsafe { libc::getuid() };
    let listener = xmsg::agent::bind_agent_listener(&sock, my_uid)
        .await
        .unwrap();
    let srv_state = state.clone();
    let srv = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let _ = xmsg::agent::run_agent_server_with_listener(listener, srv_state, my_uid).await;
    });

    let mut hook = Command::new(env!("CARGO_BIN_EXE_xmsg"))
        .args([
            "activity",
            "hook",
            "claude",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .env("XMSG_SESSIONS_DIRS", &sessions)
        .env("HOME", tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    hook.stdin
        .take()
        .unwrap()
        .write_all(
            format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#)
                .as_bytes(),
        )
        .unwrap();
    let status = hook.wait().unwrap();
    assert!(status.success(), "over-cap hook must still fail open");

    // Wait for accept() at 700 ms + hint recording.
    let mut hint = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        hint =
            xmsg::activity::internal_unverified_hook_hint(&db, SESSION, std::time::Instant::now());
        if hint.is_some() {
            break;
        }
    }
    assert_eq!(
        hint,
        Some(xmsg::activity::INTERNAL_UNVERIFIED_ACTIVITY_HINT_TEXT),
        "unambiguous existing registration must receive short-lived internal-only unverified hint"
    );
    assert!(
        rx.try_recv().is_err(),
        "over-cap unattested frame must never enter verified ActivityEngine channel"
    );
    assert_eq!(
        engine
            .lock()
            .unwrap()
            .descriptor_for(SESSION)
            .unwrap()
            .state,
        xmsg::activity::ActivityState::Working,
        "hint must never overwrite stronger verified Working state"
    );
    srv.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn untrusted_or_mismatched_over_cap_hook_counts_drop_without_hint() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let me = std::process::id();
    let start = live_start(me);
    write_claude_session(&sessions, me, &start);
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = sock_dir.join("agent.sock");

    let (_db_dir, conn) = setup_db();
    let db = Arc::new(Mutex::new(conn));
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: tmp.path().join("agy-presence"),
        brain_dir: tmp.path().join("agy-brain"),
        proc_locks_path: tmp.path().join("agy-locks"),
        proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
        ..Default::default()
    };
    let state = Arc::new(xmsg::http::AppState {
        sessions_dirs: vec![sessions.clone()],
        agy_config,
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "hook-mismatched-drop-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let engine = Arc::new(Mutex::new(ActivityEngine::disabled()));
    xmsg::activity::register_runtime(&db, xmsg::activity::ActivityRuntime { engine, tx });
    let my_uid = unsafe { libc::getuid() };
    let listener = xmsg::agent::bind_agent_listener(&sock, my_uid)
        .await
        .unwrap();
    let srv_state = state.clone();
    let srv = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let _ = xmsg::agent::run_agent_server_with_listener(listener, srv_state, my_uid).await;
    });

    // Send an over-cap hook claiming a non-existent/mismatched session ID.
    let bogus = "0199cecf-0000-7000-8000-00000000dead";
    let mut hook = Command::new(env!("CARGO_BIN_EXE_xmsg"))
        .args([
            "activity",
            "hook",
            "claude",
            "--sock",
            sock.to_str().unwrap(),
        ])
        .env("XMSG_SESSIONS_DIRS", &sessions)
        .env("HOME", tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    hook.stdin
        .take()
        .unwrap()
        .write_all(
            format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{bogus}"}}"#)
                .as_bytes(),
        )
        .unwrap();
    let status = hook.wait().unwrap();
    assert!(status.success());

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if xmsg::activity::unverified_hook_drops(&db) >= 1 {
            break;
        }
    }
    assert_eq!(xmsg::activity::unverified_hook_drops(&db), 1);
    assert_eq!(
        xmsg::activity::internal_unverified_hook_hint(&db, SESSION, std::time::Instant::now()),
        None
    );
    assert_eq!(
        xmsg::activity::internal_unverified_hook_hint(&db, bogus, std::time::Instant::now()),
        None
    );
    assert!(rx.try_recv().is_err());
    srv.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_common_path_timing_sanity_check() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let me = std::process::id();
    let start = live_start(me);
    write_claude_session(&sessions, me, &start);
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = sock_dir.join("agent.sock");

    let (_db_dir, conn) = setup_db();
    let db = Arc::new(Mutex::new(conn));
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: tmp.path().join("agy-presence"),
        brain_dir: tmp.path().join("agy-brain"),
        proc_locks_path: tmp.path().join("agy-locks"),
        proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
        ..Default::default()
    };
    let state = Arc::new(xmsg::http::AppState {
        sessions_dirs: vec![sessions.clone()],
        agy_config,
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "hook-timing-sanity-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let engine = Arc::new(Mutex::new(ActivityEngine::disabled()));
    xmsg::activity::register_runtime(&db, xmsg::activity::ActivityRuntime { engine, tx });
    let my_uid = unsafe { libc::getuid() };
    let listener = xmsg::agent::bind_agent_listener(&sock, my_uid)
        .await
        .unwrap();
    let srv_state = state.clone();
    let srv = tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server_with_listener(listener, srv_state, my_uid).await;
    });

    const N: usize = 20;
    let hook_frame = format!(
        r#"{{"action":"activity","schema_version":1,"harness":"claude","event":"stop","session":"{SESSION}","background":"none","wake":"none"}}"#
    );
    let t0 = std::time::Instant::now();
    for _ in 0..N {
        let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        w.write_all(format!("{hook_frame}\n").as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();
        let mut line = String::new();
        BufReader::new(r).read_line(&mut line).await.unwrap();
        assert!(line.contains(r#""ok":true"#), "unexpected hook ack: {line}");
    }
    let hooks_elapsed = t0.elapsed();

    let rpc_frame = r#"{"action":"list","schema_version":2}"#;
    let t1 = std::time::Instant::now();
    for _ in 0..N {
        let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        w.write_all(format!("{rpc_frame}\n").as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();
        let mut line = String::new();
        BufReader::new(r).read_line(&mut line).await.unwrap();
        assert!(
            line.contains(r#""status":"ok""#),
            "unexpected rpc resp: {line}"
        );
    }
    let rpcs_elapsed = t1.elapsed();

    eprintln!(
        "linux_common_path_timing_sanity: {N}_hooks={hooks_elapsed:?} ({:.3} ms/op), {N}_rpcs={rpcs_elapsed:?} ({:.3} ms/op)",
        hooks_elapsed.as_secs_f64() * 1000.0 / N as f64,
        rpcs_elapsed.as_secs_f64() * 1000.0 / N as f64,
    );
    assert!(hooks_elapsed < Duration::from_secs(2));
    assert!(rpcs_elapsed < Duration::from_secs(2));
    while rx.try_recv().is_ok() {}
    srv.abort();
}
