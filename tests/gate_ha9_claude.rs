//! HA9-Claude — Real-worker awaited-reply stall & errored-turn notices for unmanaged Claude Code roots.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tokio::net::UnixListener;
use xmsg::activity::{
    ActivityEngine, ActivityHarness, ActivityRuntime, DbOwnerResolver, ProofFlags,
};
use xmsg::http::AppState;
use xmsg::storage;

fn setup_claude_env(
    dir: &std::path::Path,
    session_id: &str,
) -> (Arc<AppState>, std::path::PathBuf, std::path::PathBuf) {
    let (state, agent_sock, claude_sock, _) = setup_claude_env_with_signal(dir, session_id);
    (state, agent_sock, claude_sock)
}

fn setup_claude_env_with_signal(
    dir: &std::path::Path,
    session_id: &str,
) -> (
    Arc<AppState>,
    std::path::PathBuf,
    std::path::PathBuf,
    tokio::sync::watch::Receiver<usize>,
) {
    // Q1: call_agent_sock rejects dirs wider than 0700 without waiting 5 s.
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let mut db = Connection::open_in_memory().unwrap();
    storage::init_db(&db).unwrap();

    let pid = std::process::id();
    let proc_root = std::path::Path::new(xmsg::process::LIVE_PROC_ROOT);
    let proc_start = xmsg::process::starttime(proc_root, pid).unwrap();
    // Real Claude Code session files store `startedAt` in wall-clock epoch ms and
    // `procStart` in /proc ticks (C1).
    let started_at_ms = (storage::now_epoch_secs() - 10).max(1) as u64 * 1000;

    let sessions_dir = dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).unwrap();
    let sock_path = dir.join("claude.sock");
    std::fs::write(
        sessions_dir.join(format!("{pid}.json")),
        serde_json::to_vec(&serde_json::json!({
            "pid": pid,
            "sessionId": session_id,
            "cwd": dir.to_str().unwrap(),
            "status": "idle",
            "startedAt": started_at_ms,
            "updatedAt": started_at_ms,
            "procStart": proc_start,
            "messagingSocketPath": sock_path.to_str().unwrap(),
            "kind": "interactive",
            "entrypoint": "cli",
            "harness": "claude"
        }))
        .unwrap(),
    )
    .unwrap();

    let resolver = DbOwnerResolver {
        sessions_dirs: vec![sessions_dir.clone()],
    };
    let (engine, _, _) = ActivityEngine::load_or_init(
        &mut db,
        true,
        ProofFlags::default(),
        &resolver,
        storage::now_epoch_secs(),
        tokio::time::Instant::now(),
    )
    .unwrap();
    let db_arc = Arc::new(Mutex::new(db));
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let rt = ActivityRuntime {
        engine: Arc::new(Mutex::new(engine)),
        tx,
    };
    xmsg::activity::register_runtime(&db_arc, rt.clone());

    let db_for_ingest = db_arc.clone();
    let engine_for_ingest = rt.engine.clone();
    let (ingested_tx, ingested) = tokio::sync::watch::channel(0usize);
    tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let mut db = db_for_ingest.lock().unwrap();
            let mut eng = engine_for_ingest.lock().unwrap();
            let _ = eng.ingest(
                &mut db,
                &frame,
                &resolver,
                storage::now_epoch_secs(),
                tokio::time::Instant::now(),
            );
            ingested_tx.send_modify(|n| *n += 1);
        }
    });

    let state = Arc::new(AppState {
        sessions_dirs: vec![sessions_dir.clone()],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir.join("agy-presence"),
            brain_dir: dir.join("agy-brain"),
            proc_locks_path: dir.join("agy-locks"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "node-claude-ha9".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db_arc,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });

    let agent_sock = dir.join("agent.sock");
    (state, agent_sock, sessions_dir, ingested)
}

#[tokio::test]
async fn claude_launch_label_comes_from_the_registered_process() {
    const TEST: &str = "claude_launch_label_comes_from_the_registered_process";
    if std::env::var("XMSG_LABEL").as_deref() != Ok("verified-launch") {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("XMSG_LABEL", "verified-launch")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    const SID: &str = "33333333-3333-4333-8333-333333333333";
    let dir = tempfile::tempdir().unwrap();
    let (state, sock, sessions) = setup_claude_env(dir.path(), SID);
    let file = sessions.join(format!("{}.json", std::process::id()));
    let mut entry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    entry["name"] = "named".into();
    entry["nameSource"] = "user".into();
    std::fs::write(&file, serde_json::to_vec(&entry).unwrap()).unwrap();
    let listener = UnixListener::bind(&sock).unwrap();
    let server = tokio::spawn(xmsg::agent::run_agent_server_with_listener(
        listener,
        state.clone(),
        unsafe { libc::geteuid() },
    ));

    for (id, label) in [
        ("44444444-4444-4444-8444-444444444444", "wrong-owner"),
        (SID, "hook-only"),
        (SID, "bad@node"),
    ] {
        let socket = sock.clone();
        let output = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_xmsg"))
                .args(["register", "claude", "--hook", "--sock"])
                .arg(socket)
                .env("XMSG_LABEL", label)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let input = serde_json::json!({
                "hook_event_name": "UserPromptSubmit",
                "session_id": id,
                "claude_launch_label": "forged",
            });
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.to_string().as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap();
        assert!(output.status.success(), "{output:?}");
        let pairs = xmsg::claim::sync_claims(
            &state.db,
            &state.agy_config.proc_root,
            &state.sessions_dirs,
            &state.node_name,
        )
        .await
        .unwrap();
        let matches = xmsg::claim::claude_label_matches(&pairs, "verified-launch");
        assert_eq!(matches.len(), 1, "expected the registered process label");
        assert_eq!(matches[0].0.session_id, SID);
    }
    server.abort();
}

#[tokio::test]
async fn claude_worker_delivers_notice_once_over_real_agent_sock_and_real_ms_session_file() {
    let dir = tempfile::tempdir().unwrap();
    let sid = "33333333-3333-4333-8333-333333333333";
    let (state, agent_sock, _) = setup_claude_env(dir.path(), sid);

    // Seed delivered assignment awaiting reply from Claude root, plus a live svc sender `lead-svc`.
    let lead_sid = "lead-svc";
    let proc_start = xmsg::process::starttime(
        std::path::Path::new(xmsg::process::LIVE_PROC_ROOT),
        std::process::id(),
    )
    .unwrap();
    state.svc_store.write().unwrap().insert(
        lead_sid.to_string(),
        xmsg::svc::SvcSessionInfo {
            session_id: lead_sid.to_string(),
            name: lead_sid.to_string(),
            pid: std::process::id(),
            starttime: proc_start,
            cwd: dir.path().to_str().unwrap().to_string(),
            registered_at: 1,
            token: 1,
            liveness: None,
        },
    );
    // Q2: plant real secrets in message_bodies and an isApiErrorMessage transcript record.
    let proj_dir = dir.path().join("claude-proj");
    std::fs::create_dir_all(&proj_dir).unwrap();
    let jsonl = format!(
        "{}\n{}\n",
        serde_json::json!({
            "type": "user",
            "sessionId": sid,
            "message": {"role": "user", "content": "hi"}
        }),
        serde_json::json!({
            "type": "assistant",
            "sessionId": sid,
            "isApiErrorMessage": true,
            "message": {"role": "assistant", "content": [{"type": "text", "text": "CANARY-CLAUDE-API-ERR-SECRET"}]}
        })
    );
    std::fs::write(proj_dir.join(format!("{sid}.jsonl")), jsonl).unwrap();
    xmsg::harness_transcript::install(
        &state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: std::collections::BTreeMap::from([(
                dir.path().to_path_buf(),
                proj_dir,
            )]),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );

    {
        let db = state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages
                 (id, created_at, session_id, from_name, bytes, outcome, recipient_harness,
                  return_harness, return_session_id, thread_id)
             VALUES ('brief-claude-1', 1, ?1, 'lead-svc@node', 1, 'delivered', 'claude', 'svc', ?2, 'brief-claude-1')",
            rusqlite::params![sid, lead_sid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO message_bodies (message_id, created_at, text, truncated)
             VALUES ('brief-claude-1', 1, 'CANARY-BRIEF-SECRET', 0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO awaited_replies (message_id, opened_at_ms, delivered_at_ms, closed)
             VALUES ('brief-claude-1', 1, 1, 0)",
            [],
        )
        .unwrap();
    }

    let listener = UnixListener::bind(&agent_sock).unwrap();
    let server_state = state.clone();
    let server = tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server_with_listener(listener, server_state, unsafe {
            libc::geteuid()
        })
        .await;
    });

    // Fire root Stop over real agent.sock; must not stall 5 s (C2).
    let sock_clone = agent_sock.clone();
    let payload = serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": sid,
        "stop_hook_active": false,
        "background_tasks": [],
        "session_crons": []
    })
    .to_string();
    let t0 = Instant::now();
    tokio::task::spawn_blocking(move || xmsg::agent::run_claude_hook(&payload, Some(&sock_clone)))
        .await
        .unwrap()
        .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "C2: root Stop hook stalled {:?}",
        t0.elapsed()
    );

    // Run real awaited_reply worker with short grace; notice must be delivered once to `lead`.
    let worker_state = state.clone();
    let worker = tokio::spawn(async move {
        xmsg::awaited_reply::run_with_release_hook_for_test(
            worker_state,
            Duration::from_millis(50),
            |_| {},
        )
        .await;
    });

    let mut delivered_bodies = Vec::new();
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let db = state.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT text FROM svc_pending_messages WHERE session_id = ?1")
            .unwrap();
        let bodies: Vec<String> = stmt
            .query_map([lead_sid], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        if !bodies.is_empty() {
            delivered_bodies = bodies;
            break;
        }
    }
    let notice_outcome: Option<String> = state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT outcome FROM awaited_reply_notices WHERE message_id = 'brief-claude-1'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(
        delivered_bodies.len(),
        1,
        "expected exactly one awaited-reply notice delivered to lead-svc (notice_outcome={notice_outcome:?}), got {delivered_bodies:?}"
    );
    assert!(delivered_bodies[0].contains("brief-claude-1"));
    assert!(!delivered_bodies[0].contains("CANARY-CLAUDE-API-ERR-SECRET"));
    assert!(!delivered_bodies[0].contains("CANARY-BRIEF-SECRET"));
    let notice_count: i64 = state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM awaited_reply_notices WHERE message_id = 'brief-claude-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(notice_count, 1);

    worker.abort();
    server.abort();
}

#[tokio::test]
async fn claude_subagent_stop_and_stop_failure_and_prompt_clear_over_agent_sock() {
    let dir = tempfile::tempdir().unwrap();
    let sid = "44444444-4444-4444-8444-444444444444";
    let (state, agent_sock, _, mut ingested) = setup_claude_env_with_signal(dir.path(), sid);

    {
        let db = state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages
                 (id, created_at, session_id, from_name, bytes, outcome, recipient_harness,
                  return_harness, return_session_id, thread_id)
             VALUES ('brief-claude-2', 1, ?1, 'lead@node', 1, 'delivered', 'claude', 'codex', 'lead', 'brief-claude-2')",
            [sid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO awaited_replies (message_id, opened_at_ms, delivered_at_ms, closed)
             VALUES ('brief-claude-2', 1, 1, 0)",
            [],
        )
        .unwrap();
    }

    let listener = std::os::unix::net::UnixListener::bind(&agent_sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    // Subagent Stop over real agent.sock must be silent (M3).
    let sock_clone = agent_sock.clone();
    let sub_payload = serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": sid,
        "agent_id": "sub-agent-1",
        "background_tasks": [],
        "session_crons": []
    })
    .to_string();
    tokio::task::spawn_blocking(move || {
        xmsg::agent::run_claude_hook(&sub_payload, Some(&sock_clone))
    })
    .await
    .unwrap()
    .unwrap();
    // No acceptor has run yet, so even an already-closed hook connection would be queued.
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(xmsg::activity::runtime_snapshot_state(&state.db, sid).is_none());

    let listener = UnixListener::from_std(listener).unwrap();
    let server_state = state.clone();
    let server = tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server_with_listener(listener, server_state, unsafe {
            libc::geteuid()
        })
        .await;
    });

    // StopFailure over real agent.sock decides errored even with no transcript configured (C3).
    let sock_clone = agent_sock.clone();
    let err_payload = serde_json::json!({
        "hook_event_name": "StopFailure",
        "session_id": sid
    })
    .to_string();
    let t0 = Instant::now();
    tokio::task::spawn_blocking(move || {
        xmsg::agent::run_claude_hook(&err_payload, Some(&sock_clone))
    })
    .await
    .unwrap()
    .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(2));
    tokio::time::timeout(Duration::from_secs(10), ingested.wait_for(|&n| n >= 1))
        .await
        .expect("StopFailure frame must reach activity ingest")
        .unwrap();
    let (desc, stop_failed) =
        xmsg::activity::runtime_snapshot_state_with_stop_failure(&state.db, sid).unwrap();
    assert_eq!(desc.state, xmsg::activity::ActivityState::Idle);
    assert_eq!(desc.reason, None);
    assert!(stop_failed);

    // UserPromptSubmit over real agent.sock updates `last_prompt_ms` via `note_prompt` (M7).
    let before_prompt: Option<i64> = state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_prompt_ms FROM awaited_replies WHERE message_id = 'brief-claude-2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(before_prompt.is_none());
    let sock_clone = agent_sock.clone();
    let prompt_payload = serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": sid
    })
    .to_string();
    let t0 = Instant::now();
    tokio::task::spawn_blocking(move || {
        xmsg::agent::run_claude_hook(&prompt_payload, Some(&sock_clone))
    })
    .await
    .unwrap()
    .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(2));
    tokio::time::timeout(Duration::from_secs(10), ingested.wait_for(|&n| n >= 2))
        .await
        .expect("UserPromptSubmit frame must reach activity ingest")
        .unwrap();
    let after_prompt: Option<i64> = state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_prompt_ms FROM awaited_replies WHERE message_id = 'brief-claude-2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(after_prompt.is_some());

    server.abort();
}

#[test]
fn claude_install_upgrade_preserves_user_hooks_reinstall_is_noop_and_uninstall_removes_managed() {
    let _ = ActivityHarness::Claude;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let claude_dir = home.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    let settings_path = claude_dir.join("settings.json");
    let user_stop =
        serde_json::json!({"hooks": [{"type": "command", "command": "echo user-stop"}]});
    let user_prompt =
        serde_json::json!({"hooks": [{"type": "command", "command": "echo user-prompt"}]});
    let initial = serde_json::json!({
        "theme": "dark",
        "hooks": {
            "Stop": [user_stop],
            "UserPromptSubmit": [user_prompt]
        }
    });
    std::fs::write(&settings_path, serde_json::to_vec_pretty(&initial).unwrap()).unwrap();

    let lookup = xmsg::install_paths::FixtureHomeLookup(Some(home.to_path_buf()));
    let env = xmsg::install_paths::ResolveEnv {
        home: Some(home.as_os_str().to_owned()),
        xdg_config_home: None,
        xdg_state_home: None,
        xdg_runtime_dir: None,
        darwin_user_temp_dir: None,
        system_tmp: "/tmp".into(),
        platform: xmsg::install_paths::Platform::current(),
        euid: unsafe { libc::geteuid() },
        home_lookup: &lookup,
    };
    let input = xmsg::install_paths::ResolveRequest {
        db_path: Some(home.join("state/xmsg.db")),
        ..Default::default()
    };
    let req = xmsg::install::Request::resolve(
        &input,
        &env,
        std::path::PathBuf::from("/usr/bin/xmsg"),
        None,
    )
    .unwrap();

    let applied = xmsg::install::plan(&req, xmsg::install::Action::Install)
        .unwrap()
        .apply()
        .unwrap();
    assert_eq!(applied.status, "applied");
    let settings_after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings_after["theme"], "dark");
    assert_eq!(settings_after["hooks"]["Stop"][0], user_stop);
    assert_eq!(settings_after["hooks"]["Stop"].as_array().unwrap().len(), 2);
    assert_eq!(settings_after["hooks"]["UserPromptSubmit"][0], user_prompt);
    assert!(settings_after["hooks"]["StopFailure"].is_array());

    // Re-run is a no-op.
    let noop = xmsg::install::plan(&req, xmsg::install::Action::Install)
        .unwrap()
        .apply()
        .unwrap();
    assert_eq!(noop.status, "no_op");
    assert!(noop.changes.is_empty());

    // Uninstall removes managed entries and preserves user hooks & theme.
    let removed = xmsg::install::plan(&req, xmsg::install::Action::Uninstall)
        .unwrap()
        .apply()
        .unwrap();
    assert_eq!(removed.status, "applied");
    let settings_uninstalled: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings_uninstalled["theme"], "dark");
    assert_eq!(
        settings_uninstalled["hooks"]["Stop"],
        serde_json::json!([user_stop])
    );
    assert_eq!(
        settings_uninstalled["hooks"]["UserPromptSubmit"],
        serde_json::json!([user_prompt])
    );
    assert!(settings_uninstalled["hooks"].get("StopFailure").is_none());
}

#[tokio::test]
async fn claude_out_of_process_stop_hook_delivers_and_stays_under_1s() {
    oop_stop_hook_delivers(Duration::ZERO, Duration::from_secs(1)).await;
}

// With the server's ack in place the hook exits as soon as attestation is done,
// far under the 500 ms bound a missing ack would cost.
#[tokio::test]
async fn claude_out_of_process_stop_hook_exits_fast_with_ack() {
    oop_stop_hook_delivers(Duration::ZERO, Duration::from_millis(300)).await;
}

// The server accepts 200 ms after the hook wrote its frame: the hook must still
// be connected when peer_cred and attestation run (the Darwin ENOTCONN race).
#[tokio::test]
async fn claude_out_of_process_stop_hook_delivered_on_delayed_accept() {
    oop_stop_hook_delivers(Duration::from_millis(200), Duration::from_secs(1)).await;
}

async fn oop_stop_hook_delivers(accept_delay: Duration, limit: Duration) {
    let dir = tempfile::tempdir().unwrap();
    let sid = "55555555-5555-4555-8555-555555555555";
    let lead_sid = "lead-svc-oop";
    let (state, agent_sock, _, mut ingested) = setup_claude_env_with_signal(dir.path(), sid);

    let proc_start = xmsg::process::starttime(
        std::path::Path::new(xmsg::process::LIVE_PROC_ROOT),
        std::process::id(),
    )
    .unwrap();
    state.svc_store.write().unwrap().insert(
        lead_sid.to_string(),
        xmsg::svc::SvcSessionInfo {
            session_id: lead_sid.to_string(),
            name: lead_sid.to_string(),
            pid: std::process::id(),
            starttime: proc_start,
            cwd: dir.path().to_str().unwrap().to_string(),
            registered_at: 1,
            token: 1,
            liveness: None,
        },
    );

    let proj_dir = dir.path().join("claude-proj");
    std::fs::create_dir_all(&proj_dir).unwrap();
    let jsonl = serde_json::json!({
        "type": "assistant",
        "sessionId": sid,
        "message": {
            "role": "assistant",
            "content": [{ "type": "text", "text": "Out-of-process hook summary" }]
        }
    })
    .to_string();
    std::fs::write(proj_dir.join(format!("{sid}.jsonl")), jsonl).unwrap();
    xmsg::harness_transcript::install(
        &state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: std::collections::BTreeMap::from([(
                dir.path().to_path_buf(),
                proj_dir,
            )]),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );

    {
        let db = state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages
                 (id, created_at, session_id, from_name, bytes, outcome, recipient_harness,
                  return_harness, return_session_id, thread_id)
             VALUES ('brief-claude-oop', 1, ?1, 'lead-svc@node', 1, 'delivered', 'claude', 'svc', ?2, 'brief-claude-oop')",
            rusqlite::params![sid, lead_sid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO awaited_replies (message_id, opened_at_ms, delivered_at_ms, closed)
             VALUES ('brief-claude-oop', 1, 1, 0)",
            [],
        )
        .unwrap();
    }

    let listener = UnixListener::bind(&agent_sock).unwrap();
    let server_state = state.clone();
    let server = tokio::spawn(async move {
        tokio::time::sleep(accept_delay).await;
        let _ = xmsg::agent::run_agent_server_with_listener(listener, server_state, unsafe {
            libc::geteuid()
        })
        .await;
    });

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let payload = serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": sid,
        "stop_hook_active": false,
        "background_tasks": [],
        "session_crons": []
    })
    .to_string();
    let sock_arg = agent_sock.to_string_lossy().into_owned();
    let t0 = Instant::now();
    let output = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = std::process::Command::new(bin)
            .args(["register", "claude", "--hook", "--sock", &sock_arg])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        output.status.success(),
        "out-of-process hook exited {:?}: stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        elapsed < limit,
        "out-of-process Stop hook took {elapsed:?} (expected < {limit:?})"
    );

    // Wait on the real ingest marker so the awaited-reply worker's 2 s interval sees the
    // ingested Stop frame on its first tick rather than racing the post-ack async path.
    tokio::time::timeout(Duration::from_secs(10), ingested.wait_for(|&n| n >= 1))
        .await
        .expect("Stop hook frame must reach ActivityEngine ingest")
        .unwrap();

    let worker_state = state.clone();
    let worker = tokio::spawn(async move {
        xmsg::awaited_reply::run_with_release_hook_for_test(
            worker_state,
            Duration::from_millis(50),
            |_| {},
        )
        .await;
    });

    let mut delivered_bodies = Vec::new();
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let db = state.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT text FROM svc_pending_messages WHERE session_id = ?1")
            .unwrap();
        let bodies: Vec<String> = stmt
            .query_map([lead_sid], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        if !bodies.is_empty() {
            delivered_bodies = bodies;
            break;
        }
    }
    assert_eq!(
        delivered_bodies.len(),
        1,
        "expected awaited-reply notice from out-of-process hook, got {delivered_bodies:?}"
    );
    assert!(delivered_bodies[0].contains("brief-claude-oop"));

    worker.abort();
    server.abort();
}

#[tokio::test]
async fn claude_hook_never_acking_server_is_bounded_at_500ms() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let sock_path = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    // Accept and read the frame, then measure how long the hook holds the socket open waiting
    // for an ack without sending one (excluding process spawn/startup overhead).
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
        if let Ok((stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let ack_start = Instant::now();
            let mut eof = [0u8; 1];
            let closed = matches!(
                tokio::time::timeout(Duration::from_secs(3), reader.read(&mut eof)).await,
                Ok(Ok(0))
            );
            let _ = ack_tx.send((closed, ack_start.elapsed()));
        }
    });

    let bin = env!("CARGO_BIN_EXE_xmsg");
    let payload = serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": "66666666-6666-4666-8666-666666666666",
        "stop_hook_active": false,
        "background_tasks": [],
        "session_crons": []
    })
    .to_string();
    let sock_arg = sock_path.to_string_lossy().into_owned();
    let output = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = std::process::Command::new(bin)
            .args(["register", "claude", "--hook", "--sock", &sock_arg])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    let (closed, ack_elapsed) = ack_rx.await.unwrap();
    assert!(
        output.status.success(),
        "hook exited {:?} against silent server",
        output.status.code()
    );
    assert!(
        closed && ack_elapsed <= Duration::from_millis(750),
        "hook ack wait against never-acking server took {ack_elapsed:?} (closed={closed}, must be bounded at <= 500ms + jitter)"
    );

    server.abort();
}
