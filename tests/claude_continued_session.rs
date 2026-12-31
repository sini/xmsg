use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::Connection;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;
use xmsg::agy::{new_agy_store, AgyConfig};
use xmsg::error::AppError;
use xmsg::fed::{
    generate_self_signed_ed25519, run_fed_listener, send_federated_message, FedEnvelope, FedState,
    FedTarget, PeerConfig, PeersMap, RateLimiter,
};
use xmsg::http::AppState;
use xmsg::pi::new_pi_store;
use xmsg::registry::Session;
use xmsg::storage;
use xmsg::surface::{self, ListQuery, Sender};
use xmsg::svc::new_svc_store;

const OLD_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const NEW_ID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const UNREG_ID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const SENDER_ID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

fn canonical_tempdir() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().canonicalize().unwrap();
    (dir, path)
}

fn write_fake_proc(proc_root: &Path, pid: u32, starttime: &str, exe: &Path) {
    let pdir = proc_root.join(pid.to_string());
    fs::create_dir_all(&pdir).unwrap();
    let mut fields = vec!["0".to_string(); 52];
    fields[1] = "(claude)".to_string();
    fields[2] = "S".to_string();
    fields[21] = starttime.to_string();
    fs::write(pdir.join("stat"), fields.join(" ")).unwrap();
    std::os::unix::fs::symlink(exe, pdir.join("exe")).unwrap();
}

fn spawn_inbox_collector(sock_path: &Path) -> Arc<Mutex<Vec<String>>> {
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path).unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let out = Arc::clone(&received);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let out = Arc::clone(&out);
            tokio::spawn(async move {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf).await;
                if !buf.is_empty() {
                    out.lock().unwrap().push(buf);
                }
            });
        }
    });
    received
}

fn make_claude_session(id: &str, pid: u32, cwd: &Path, label: Option<&str>) -> Session {
    Session {
        session_id: id.into(),
        name: label.map(str::to_string),
        pid,
        cwd: cwd.to_str().unwrap().into(),
        status: "idle".into(),
        kind: "interactive".into(),
        entrypoint: Some("cli".into()),
        version: None,
        started_at: 1,
        updated_at: 1,
        harness: "claude".into(),
        registered: Some(true),
    }
}

fn write_session_file(
    sessions_dir: &Path,
    pid: u32,
    session_id: &str,
    cwd: &Path,
    sock: &Path,
    label: Option<&str>,
) {
    let started_ms = (storage::now_epoch_secs() - 10).max(1) as u64 * 1000;
    let mut val = serde_json::json!({
        "pid": pid,
        "sessionId": session_id,
        "cwd": cwd.to_str().unwrap(),
        "status": "idle",
        "startedAt": started_ms,
        "updatedAt": started_ms,
        "procStart": pid.to_string(),
        "messagingSocketPath": sock.to_str().unwrap(),
        "kind": "interactive",
        "entrypoint": "cli",
        "harness": "claude"
    });
    if let Some(l) = label {
        val["name"] = serde_json::json!(l);
    }
    fs::write(
        sessions_dir.join(format!("{pid}.json")),
        serde_json::to_vec(&val).unwrap(),
    )
    .unwrap();
}

fn write_claude_transcript(dir: &Path, cwd: &Path, id: &str, lines: &[String]) {
    let encoded = cwd
        .to_str()
        .unwrap()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let proj = dir.join("projects").join(encoded);
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join(format!("{id}.jsonl")), lines.join("\n") + "\n").unwrap();
}

fn open_app_state(tmp: &Path, db_path: &Path, node_name: &str) -> Arc<AppState> {
    fs::set_permissions(tmp, fs::Permissions::from_mode(0o700)).unwrap();
    let db = Connection::open(db_path).unwrap();
    storage::init_db(&db).unwrap();
    let (notify_tx, _) = tokio::sync::broadcast::channel(32);
    let sessions_dir = tmp.join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    Arc::new(AppState {
        node_name: node_name.into(),
        db: Arc::new(Mutex::new(db)),
        sessions_dirs: vec![sessions_dir],
        agy_config: AgyConfig {
            presence_dir: tmp.join("presence"),
            proc_locks_path: tmp.join("locks"),
            proc_root: tmp.join("proc"),
            agy_bin: "agy".into(),
            trusted_agy_exes: vec![],
            brain_dir: tmp.join("brain"),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx: notify_tx.clone(),
        svc_store: new_svc_store(),
        svc_notify_tx: notify_tx.clone(),
        notify_tx,
        fed_state: None,
        max_body: 65536,
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        request_counter: AtomicU64::new(1),
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(3600),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
    })
}

async fn wait_for_len(rx: &Arc<Mutex<Vec<String>>>, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if rx.lock().unwrap().len() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rx.lock().unwrap().len(), expected);
}

/// Copies the list first: an assertion that locks it twice would hang instead of failing.
#[track_caller]
fn assert_nothing_received(rx: &Arc<Mutex<Vec<String>>>) {
    let received = rx.lock().unwrap().clone();
    assert!(received.is_empty(), "received {received:?}");
}

async fn agent_send(agent_sock: &Path, body: serde_json::Value) -> serde_json::Value {
    let sock = agent_sock.to_path_buf();
    tokio::task::spawn_blocking(move || xmsg::mcp::call_agent_sock(&sock, &body).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn continued_send_reply_awaited_listing_and_restart() {
    let (_tmp_guard, tmp) = canonical_tempdir();
    let db_path = tmp.as_path().join("xmsg.db");
    let proc_root = tmp.as_path().join("proc");
    let claude_exe = std::env::current_exe().unwrap();
    let sender_pid = std::process::id();
    let sender_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), sender_pid).unwrap();
    write_fake_proc(&proc_root, 7001, "7001", &claude_exe);
    write_fake_proc(&proc_root, 7002, "7002", &claude_exe);
    write_fake_proc(
        &proc_root,
        sender_pid,
        &sender_start,
        &std::env::current_exe().unwrap(),
    );

    let cwd = tmp.as_path().join("work");
    fs::create_dir_all(&cwd).unwrap();
    let sender_cwd = tmp.as_path().join("sender-dir");
    fs::create_dir_all(&sender_cwd).unwrap();
    let sessions_dir = tmp.as_path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();

    let old_sock = tmp.as_path().join("old.sock");
    let new_sock = tmp.as_path().join("new.sock");
    let sender_sock = tmp.as_path().join("sender.sock");
    let old_rx = spawn_inbox_collector(&old_sock);
    let new_rx = spawn_inbox_collector(&new_sock);
    let sender_rx = spawn_inbox_collector(&sender_sock);

    write_session_file(&sessions_dir, 7001, OLD_ID, &cwd, &old_sock, Some("work"));
    write_session_file(&sessions_dir, 7002, NEW_ID, &cwd, &new_sock, Some("work"));
    write_session_file(
        &sessions_dir,
        sender_pid,
        SENDER_ID,
        &sender_cwd,
        &sender_sock,
        Some("sender"),
    );
    {
        // Ensure sender session file has exact procStart matching LIVE_PROC_ROOT
        let sf = sessions_dir.join(format!("{sender_pid}.json"));
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&sf).unwrap()).unwrap();
        v["procStart"] = serde_json::json!(sender_start);
        fs::write(&sf, serde_json::to_vec(&v).unwrap()).unwrap();
    }

    let state = open_app_state(tmp.as_path(), &db_path, "local.node");
    let agent_sock = tmp.as_path().join("agent.sock");
    let agent_listener = UnixListener::bind(&agent_sock).unwrap();
    let agent_server = tokio::spawn(xmsg::agent::run_agent_server_with_listener(
        agent_listener,
        Arc::clone(&state),
        unsafe { libc::geteuid() },
    ));

    let session_old = make_claude_session(OLD_ID, 7001, &cwd, Some("work"));
    let _session_new = make_claude_session(NEW_ID, 7002, &cwd, Some("work"));
    let session_sender = make_claude_session(SENDER_ID, sender_pid, &cwd, Some("sender"));

    // Seed an earlier message sent by OLD_ID before the move, and an awaited send to OLD_ID before the move.
    let earlier = surface::send(
        &state,
        &Sender::Session(session_old.clone()),
        SENDER_ID,
        "before-move",
        Some("mclh-earlier"),
    )
    .await
    .unwrap();
    let pre_move_await = agent_send(
        &agent_sock,
        serde_json::json!({
            "action": "send",
            "to": OLD_ID,
            "text": "pre-move-await",
            "idempotency_key": "mclh-pre-await",
            "awaits_reply": true,
        }),
    )
    .await;
    assert_eq!(pre_move_await["status"], "ok", "{pre_move_await}");
    let pre_await_id = pre_move_await["message_id"].as_str().unwrap().to_string();
    wait_for_len(&old_rx, 1).await;
    old_rx.lock().unwrap().clear();

    // Seed a queued message already stored for OLD_ID before the move.
    {
        let db = state.db.lock().unwrap();
        let now = storage::now_epoch_secs();
        storage::insert_queued(
            &db,
            &storage::QueuedMessage {
                id: "mclh-pre-queued".into(),
                instance_id: OLD_ID.into(),
                created_at: now,
                expires_at: now + 3600,
                from_name: "sender".into(),
                body: "queued-before-move".into(),
            },
        )
        .unwrap();
    }

    // Write continued-in + cost-state tail into OLD_ID's transcript.
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[
            format!(r#"{{"type":"user","sessionId":"{OLD_ID}","message":"hi"}}"#),
            format!(
                r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{NEW_ID}"}}"#
            ),
            format!(r#"{{"type":"cost-state","sessionId":"{OLD_ID}","totalCostUSD":0.01}}"#),
        ],
    );

    // 1. Listing marks OLD_ID as `continued`, while NEW_ID stays `live`.
    let listed = surface::list(&state, &ListQuery::default()).await.unwrap();
    let old_entry = listed
        .recipients
        .iter()
        .find(|r| r.address == format!("{OLD_ID}@local.node"))
        .expect("old entry listed");
    assert_eq!(old_entry.status, "continued");
    let new_entry = listed
        .recipients
        .iter()
        .find(|r| r.address == format!("{NEW_ID}@local.node"))
        .expect("new entry listed");
    assert_eq!(new_entry.status, "live");

    // Mail already queued for OLD_ID stays its own: the observation above delivers it there, once.
    wait_for_len(&old_rx, 1).await;
    assert!(old_rx.lock().unwrap()[0].contains("queued-before-move"));
    old_rx.lock().unwrap().clear();

    // Sending by label `"work"` resolves unambiguously to NEW_ID (OLD_ID no longer competes).
    let by_label = surface::send(
        &state,
        &Sender::Session(session_sender.clone()),
        "work",
        "by-label",
        Some("mclh-by-label"),
    )
    .await
    .unwrap();
    assert_eq!(by_label.address, format!("{NEW_ID}@local.node"));
    wait_for_len(&new_rx, 1).await;
    assert_nothing_received(&old_rx);
    new_rx.lock().unwrap().clear();

    // 2. Send to OLD_ID (with awaits_reply) resolves to NEW_ID, delivers once, names NEW_ID.
    let sent = agent_send(
        &agent_sock,
        serde_json::json!({
            "action": "send",
            "to": OLD_ID,
            "text": "hello-after-move",
            "idempotency_key": "mclh-send-1",
            "awaits_reply": true,
        }),
    )
    .await;
    assert_eq!(sent["status"], "ok", "{sent}");
    let post_await_id = sent["message_id"].as_str().unwrap().to_string();
    assert_eq!(sent["address"], format!("{NEW_ID}@local.node"));
    wait_for_len(&new_rx, 1).await;
    assert_nothing_received(&old_rx);

    // Repeat with same idempotency_key must not deliver a second copy.
    let repeat = agent_send(
        &agent_sock,
        serde_json::json!({
            "action": "send",
            "to": OLD_ID,
            "text": "hello-after-move",
            "idempotency_key": "mclh-send-1",
            "awaits_reply": true,
        }),
    )
    .await;
    assert_eq!(repeat["message_id"], sent["message_id"]);
    assert_eq!(new_rx.lock().unwrap().len(), 1);

    // The queued row is still recorded under OLD_ID (not silently moved).
    {
        let db = state.db.lock().unwrap();
        let count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM instance_queue WHERE id='mclh-pre-queued' AND instance_id=?1",
                [OLD_ID],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    // 3. Reply to earlier message sent by OLD_ID pushes to NEW_ID's socket.
    let new_before_reply = new_rx.lock().unwrap().len();
    let rep_to_old = surface::reply(
        &state,
        &session_sender,
        &earlier.message_id,
        "reply-to-old",
        Some("mclh-rep-old"),
    )
    .await
    .unwrap();
    assert_eq!(rep_to_old.push_outcome.as_deref(), Some("pushed"));
    wait_for_len(&new_rx, new_before_reply + 1).await;
    assert_nothing_received(&old_rx);

    // 4. Awaited replies: NEW_ID answering both pre-move and post-move awaited messages with completes=true closes both.
    let peer_new = xmsg::process::PeerCred::unpinned(unsafe { libc::geteuid() }, 7002);
    let ans_post = xmsg::agent::handle_agent_frame(
        &state,
        &peer_new,
        xmsg::agent::AgentFrame::Reply {
            completes: true,
            attachments: Vec::new(),
            schema_version: None,
            message_id: post_await_id.clone(),
            text: "answer-post".into(),
            idempotency_key: Some("mclh-ans-post".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ans_post["reply"]["pushOutcome"].as_str(),
        Some("pushed"),
        "{ans_post}"
    );
    let ans_pre = xmsg::agent::handle_agent_frame(
        &state,
        &peer_new,
        xmsg::agent::AgentFrame::Reply {
            completes: true,
            attachments: Vec::new(),
            schema_version: None,
            message_id: pre_await_id.clone(),
            text: "answer-pre".into(),
            idempotency_key: Some("mclh-ans-pre".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ans_pre["reply"]["pushOutcome"].as_str(),
        Some("pushed"),
        "{ans_pre}"
    );
    wait_for_len(&sender_rx, 2).await;
    {
        let db = state.db.lock().unwrap();
        let open_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM awaited_replies WHERE closed = 0 AND message_id IN (?1, ?2)",
                [&post_await_id, &pre_await_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            open_count, 0,
            "both awaited replies must close when successor answers"
        );
    }

    // 5. Daemon restart between move and send still routes OLD_ID -> NEW_ID.
    agent_server.abort();
    drop(state);
    let restarted = open_app_state(tmp.as_path(), &db_path, "local.node");
    let after_restart = surface::send(
        &restarted,
        &Sender::Session(session_sender.clone()),
        OLD_ID,
        "after-restart",
        Some("mclh-restart"),
    )
    .await
    .unwrap();
    assert_eq!(after_restart.address, format!("{NEW_ID}@local.node"));
    assert_nothing_received(&old_rx);

    // 6. Owner uses OLD_ID again (appends user turn after continued-in) -> OLD_ID gets its mail.
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[
            format!(r#"{{"type":"user","sessionId":"{OLD_ID}","message":"hi"}}"#),
            format!(
                r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{NEW_ID}"}}"#
            ),
            format!(r#"{{"type":"cost-state","sessionId":"{OLD_ID}","totalCostUSD":0.01}}"#),
            format!(r#"{{"type":"user","sessionId":"{OLD_ID}","message":"owner-is-back"}}"#),
        ],
    );
    let back = surface::send(
        &restarted,
        &Sender::Session(session_sender),
        OLD_ID,
        "to-owner-again",
        Some("mclh-back"),
    )
    .await
    .unwrap();
    assert_eq!(back.address, format!("{OLD_ID}@local.node"));
    wait_for_len(&old_rx, 1).await;
}

#[tokio::test]
async fn continued_unregistered_parked_and_subaddress() {
    let (_tmp_guard, tmp) = canonical_tempdir();
    let db_path = tmp.as_path().join("xmsg.db");
    let proc_root = tmp.as_path().join("proc");
    let claude_exe = std::env::current_exe().unwrap();
    write_fake_proc(&proc_root, 7101, "7101", &claude_exe);

    let cwd = tmp.as_path().join("work");
    fs::create_dir_all(&cwd).unwrap();
    let sessions_dir = tmp.as_path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let old_sock = tmp.as_path().join("old.sock");
    let old_rx = spawn_inbox_collector(&old_sock);
    write_session_file(&sessions_dir, 7101, OLD_ID, &cwd, &old_sock, Some("work"));

    let state = open_app_state(tmp.as_path(), &db_path, "local.node");

    // 1. Unregistered successor changes nothing.
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{UNREG_ID}"}}"#
        )],
    );
    let resolved_unreg = surface::send(
        &state,
        &Sender::Anonymous("tester".into()),
        OLD_ID,
        "to-unreg",
        Some("mclh-unreg"),
    )
    .await
    .unwrap();
    assert_eq!(resolved_unreg.address, format!("{OLD_ID}@local.node"));
    wait_for_len(&old_rx, 1).await;
    old_rx.lock().unwrap().clear();

    // 2. Subaddress `<old>/<child>` does NOT follow continued-in even when NEW_ID is registered.
    {
        let db = state.db.lock().unwrap();
        let now = storage::now_epoch_secs();
        storage::mark_live(&db, NEW_ID, "claude", now).unwrap();
        storage::subagent_bind_spawn(&db, OLD_ID, "child-1", Some("worker"), None, now).unwrap();
    }
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{NEW_ID}"}}"#
        )],
    );
    let sub_sent = surface::send(
        &state,
        &Sender::Anonymous("tester".into()),
        &format!("{OLD_ID}/worker"),
        "to-subagent",
        Some("mclh-subagent"),
    )
    .await
    .unwrap();
    assert!(
        sub_sent.address.starts_with(OLD_ID),
        "subaddress must stay on OLD_ID: {}",
        sub_sent.address
    );
    wait_for_len(&old_rx, 1).await;
    old_rx.lock().unwrap().clear();

    // 3. Registered-but-not-live NEW_ID answers as parked NEW_ID, never falling back to OLD_ID.
    let queued = surface::send(
        &state,
        &Sender::Anonymous("tester".into()),
        OLD_ID,
        "to-parked-successor",
        Some("mclh-parked"),
    )
    .await
    .unwrap();
    assert_eq!(queued.address, format!("{NEW_ID}@local.node"));
    assert_eq!(queued.outcome, "queued");
    assert_nothing_received(&old_rx);
}

#[tokio::test]
async fn continued_federation_authority_enforces_successor_targets() {
    let (_tmp_guard, tmp) = canonical_tempdir();
    fs::set_permissions(tmp.as_path(), fs::Permissions::from_mode(0o700)).unwrap();
    let proc_root = tmp.as_path().join("proc");
    let claude_exe = std::env::current_exe().unwrap();
    write_fake_proc(&proc_root, 7201, "7201", &claude_exe);
    write_fake_proc(&proc_root, 7202, "7202", &claude_exe);

    let cwd = tmp.as_path().join("work");
    fs::create_dir_all(&cwd).unwrap();
    let sessions_dir = tmp.as_path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let old_sock = tmp.as_path().join("old.sock");
    let new_sock = tmp.as_path().join("new.sock");
    let _old_rx = spawn_inbox_collector(&old_sock);
    let new_rx = spawn_inbox_collector(&new_sock);
    write_session_file(&sessions_dir, 7201, OLD_ID, &cwd, &old_sock, Some("work"));
    write_session_file(&sessions_dir, 7202, NEW_ID, &cwd, &new_sock, Some("work"));
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{NEW_ID}"}}"#
        )],
    );

    let (alice_cert, alice_key, alice_pin) = generate_self_signed_ed25519("alice.node").unwrap();
    let (bob_cert, bob_key, bob_pin) = generate_self_signed_ed25519("bob.node").unwrap();
    let (srv_cert, srv_key, srv_pin) = generate_self_signed_ed25519("srv.node").unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap().to_string();

    let srv_db = Connection::open_in_memory().unwrap();
    storage::init_db(&srv_db).unwrap();
    let (notify_tx, _) = tokio::sync::broadcast::channel(32);
    let srv_fed = Arc::new(FedState {
        discovery: Default::default(),
        node_name: "srv.node".into(),
        peers: Arc::new(PeersMap::new(HashMap::from([
            (
                "alice.node".into(),
                PeerConfig {
                    name: "alice.node".into(),
                    pin: Some(alice_pin),
                    allow: vec!["send".into()],
                    targets: Some(vec![OLD_ID.into()]),
                    ..Default::default()
                },
            ),
            (
                "bob.node".into(),
                PeerConfig {
                    name: "bob.node".into(),
                    pin: Some(bob_pin),
                    allow: vec!["send".into()],
                    targets: Some(vec![NEW_ID.into()]),
                    ..Default::default()
                },
            ),
        ])))
        .into(),
        cert_der: srv_cert,
        cert_chain_der: vec![],
        key_der: srv_key,
        rate_limiter: Arc::new(RateLimiter::new(60, 20)),
        db: Arc::new(Mutex::new(srv_db)),
        sessions_dirs: vec![sessions_dir],
        agy_config: AgyConfig {
            presence_dir: tmp.as_path().join("presence"),
            proc_locks_path: tmp.as_path().join("locks"),
            proc_root,
            agy_bin: "agy".into(),
            trusted_agy_exes: vec![],
            brain_dir: tmp.as_path().join("brain"),
            ..Default::default()
        },
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx: notify_tx.clone(),
        svc_store: new_svc_store(),
        svc_notify_tx: notify_tx.clone(),
        notify_tx,
        max_body: 65536,
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let srv_handle = tokio::spawn(run_fed_listener(listener, Arc::clone(&srv_fed)));
    tokio::time::sleep(Duration::from_millis(100)).await;

    let make_client_state = |name: &str, cert: Vec<u8>, key: Vec<u8>| {
        let db = Connection::open_in_memory().unwrap();
        storage::init_db(&db).unwrap();
        let (ntx, _) = tokio::sync::broadcast::channel(16);
        FedState {
            discovery: Default::default(),
            node_name: name.into(),
            peers: Arc::new(PeersMap::new(HashMap::from([(
                "srv.node".into(),
                PeerConfig {
                    name: "srv.node".into(),
                    address: srv_addr.clone(),
                    pin: Some(srv_pin.clone()),
                    allow: vec!["send".into()],
                    ..Default::default()
                },
            )])))
            .into(),
            cert_der: cert,
            cert_chain_der: vec![],
            key_der: key,
            rate_limiter: Arc::new(RateLimiter::new(60, 20)),
            db: Arc::new(Mutex::new(db)),
            sessions_dirs: vec![],
            agy_config: AgyConfig {
                presence_dir: tmp.as_path().join("hub-presence"),
                proc_locks_path: tmp.as_path().join("hub-locks"),
                proc_root: tmp.as_path().join("hub-proc"),
                agy_bin: "agy".into(),
                trusted_agy_exes: vec![],
                brain_dir: tmp.as_path().join("hub-brain"),
                ..Default::default()
            },
            agy_store: new_agy_store(),
            pi_store: new_pi_store(),
            pi_notify_tx: ntx.clone(),
            svc_store: new_svc_store(),
            svc_notify_tx: ntx.clone(),
            notify_tx: ntx,
            max_body: 65536,
            max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: Duration::from_secs(3600),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        }
    };

    let alice_state = make_client_state("alice.node", alice_cert, alice_key);
    let bob_state = make_client_state("bob.node", bob_cert, bob_key);

    // Alice is allowed ONLY for OLD_ID, NOT NEW_ID -> denied!
    let alice_err = send_federated_message(
        &alice_state,
        "srv.node",
        &FedEnvelope {
            v: 2,
            id: "mclh-fed-alice".into(),
            origin: storage::Origin::service("svc", "alice.node"),
            to: FedTarget {
                selection: None,
                r#ref: OLD_ID.into(),
                expires_at: None,
            },
            body: "from-alice".into(),
            thread_id: "thr-alice".into(),
            created_at: 1,
            forwarded: None,
            attachments: vec![],
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(alice_err, AppError::OpDenied(_)),
        "alice allowed only on OLD_ID must be denied for NEW_ID: {alice_err:?}"
    );

    // Positive control: Bob is allowed for NEW_ID -> succeeds and delivers to NEW_ID!
    let bob_ok = send_federated_message(
        &bob_state,
        "srv.node",
        &FedEnvelope {
            v: 2,
            id: "mclh-fed-bob".into(),
            origin: storage::Origin::service("svc", "bob.node"),
            to: FedTarget {
                selection: None,
                r#ref: OLD_ID.into(),
                expires_at: None,
            },
            body: "from-bob".into(),
            thread_id: "thr-bob".into(),
            created_at: 1,
            forwarded: None,
            attachments: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_ok.session_id, NEW_ID);
    wait_for_len(&new_rx, 1).await;

    srv_handle.abort();
}

#[tokio::test]
async fn continued_bare_id_federated_send_and_handoff_counts_continued() {
    let (_tmp_guard, tmp) = canonical_tempdir();
    fs::set_permissions(tmp.as_path(), fs::Permissions::from_mode(0o700)).unwrap();
    let proc_root = tmp.as_path().join("proc");
    let claude_exe = std::env::current_exe().unwrap();
    write_fake_proc(&proc_root, 7301, "7301", &claude_exe);
    write_fake_proc(&proc_root, 7302, "7302", &claude_exe);

    let cwd = tmp.as_path().join("work");
    fs::create_dir_all(&cwd).unwrap();
    let srv_sessions = tmp.as_path().join("srv-sessions");
    fs::create_dir_all(&srv_sessions).unwrap();
    let bob_sessions = tmp.as_path().join("bob-sessions");
    fs::create_dir_all(&bob_sessions).unwrap();

    // Create parent `projects` dir under tmp.as_path() for srv_sessions (same UID).
    let old_sock = tmp.as_path().join("old.sock");
    let new_sock = tmp.as_path().join("new.sock");
    let bob_old_sock = tmp.as_path().join("bob-old.sock");
    let _old_rx = spawn_inbox_collector(&old_sock);
    let new_rx = spawn_inbox_collector(&new_sock);
    let _bob_old_rx = spawn_inbox_collector(&bob_old_sock);

    write_session_file(&srv_sessions, 7301, OLD_ID, &cwd, &old_sock, Some("work"));
    write_session_file(&srv_sessions, 7302, NEW_ID, &cwd, &new_sock, Some("work"));
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{NEW_ID}"}}"#
        )],
    );

    let (hub_cert, hub_key, hub_pin) = generate_self_signed_ed25519("hub.node").unwrap();
    let (srv_cert, srv_key, srv_pin) = (hub_cert.clone(), hub_key.clone(), hub_pin.clone());
    let (bob_cert, bob_key, bob_pin) = (hub_cert.clone(), hub_key.clone(), hub_pin.clone());

    let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap().to_string();
    let bob_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bob_addr = bob_listener.local_addr().unwrap().to_string();

    let make_fed = |name: &str,
                    cert: Vec<u8>,
                    key: Vec<u8>,
                    peers: HashMap<String, PeerConfig>,
                    sessions_dirs: Vec<std::path::PathBuf>| {
        let db = Connection::open_in_memory().unwrap();
        storage::init_db(&db).unwrap();
        let (ntx, _) = tokio::sync::broadcast::channel(16);
        Arc::new(FedState {
            discovery: Default::default(),
            node_name: name.into(),
            peers: Arc::new(PeersMap::new(peers)).into(),
            cert_der: cert,
            cert_chain_der: vec![],
            key_der: key,
            rate_limiter: Arc::new(RateLimiter::new(60, 20)),
            db: Arc::new(Mutex::new(db)),
            sessions_dirs,
            agy_config: AgyConfig {
                presence_dir: tmp.as_path().join("presence"),
                proc_locks_path: tmp.as_path().join("locks"),
                proc_root: proc_root.clone(),
                agy_bin: "agy".into(),
                trusted_agy_exes: vec![],
                brain_dir: tmp.as_path().join("brain"),
                ..Default::default()
            },
            agy_store: new_agy_store(),
            pi_store: new_pi_store(),
            pi_notify_tx: ntx.clone(),
            svc_store: new_svc_store(),
            svc_notify_tx: ntx.clone(),
            notify_tx: ntx,
            max_body: 65536,
            max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: Duration::from_secs(3600),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        })
    };

    let srv_fed = make_fed(
        "srv.node",
        srv_cert,
        srv_key,
        HashMap::from([(
            "hub.node".into(),
            PeerConfig {
                name: "hub.node".into(),
                pin: Some(hub_pin.clone()),
                allow: vec!["send".into(), "list".into()],
                ..Default::default()
            },
        )]),
        vec![srv_sessions],
    );
    let bob_fed = make_fed(
        "bob.node",
        bob_cert,
        bob_key,
        HashMap::from([(
            "hub.node".into(),
            PeerConfig {
                name: "hub.node".into(),
                pin: Some(hub_pin.clone()),
                allow: vec!["send".into(), "list".into()],
                ..Default::default()
            },
        )]),
        vec![bob_sessions.clone()],
    );
    let hub_fed = make_fed(
        "hub.node",
        hub_cert,
        hub_key,
        HashMap::from([
            (
                "srv.node".into(),
                PeerConfig {
                    name: "srv.node".into(),
                    address: srv_addr,
                    pin: Some(srv_pin),
                    allow: vec!["send".into(), "list".into(), "handoff".into()],
                    ..Default::default()
                },
            ),
            (
                "bob.node".into(),
                PeerConfig {
                    name: "bob.node".into(),
                    address: bob_addr,
                    pin: Some(bob_pin.clone()),
                    allow: vec!["send".into(), "list".into(), "handoff".into()],
                    ..Default::default()
                },
            ),
        ]),
        vec![],
    );

    let srv_handle = tokio::spawn(run_fed_listener(srv_listener, Arc::clone(&srv_fed)));
    let bob_handle = tokio::spawn(run_fed_listener(bob_listener, Arc::clone(&bob_fed)));
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 1. Bare old ID without `@node` from hub.node routes to srv.node and delivers to NEW_ID.
    let hub_state = Arc::new(AppState {
        node_name: "hub.node".into(),
        db: Arc::clone(&hub_fed.db),
        sessions_dirs: vec![],
        agy_config: hub_fed.agy_config.clone(),
        agy_store: Arc::clone(&hub_fed.agy_store),
        pi_store: Arc::clone(&hub_fed.pi_store),
        pi_notify_tx: hub_fed.pi_notify_tx.clone(),
        svc_store: hub_fed.svc_store.clone(),
        svc_notify_tx: hub_fed.svc_notify_tx.clone(),
        notify_tx: hub_fed.notify_tx.clone(),
        fed_state: Some(Arc::clone(&hub_fed)),
        max_body: 65536,
        max_attachment_bytes: xmsg::attachments::DEFAULT_MAX_ATTACHMENT_BYTES,
        request_counter: AtomicU64::new(1),
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(3600),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
    });
    let bare_sent = surface::send(
        &hub_state,
        &Sender::Anonymous("hub-caller".into()),
        OLD_ID,
        "bare-old-id",
        Some("mclh-bare-old"),
    )
    .await
    .unwrap();
    assert_eq!(bare_sent.address, format!("{NEW_ID}@srv.node"));
    wait_for_len(&new_rx, 1).await;

    // 2. Handoff: when bob.node also runs OLD_ID while srv.node holds OLD_ID as `continued`,
    // hub.node must count `continued` on srv.node as a live holder and refuse with Ambiguous.
    write_session_file(
        &bob_sessions,
        7301,
        OLD_ID,
        &cwd,
        &bob_old_sock,
        Some("work"),
    );
    {
        let db = hub_fed.db.lock().unwrap();
        let now = storage::now_epoch_secs();
        storage::mark_live(&db, OLD_ID, "claude", now).unwrap();
        storage::insert_queued(
            &db,
            &storage::QueuedMessage {
                id: "mclh-handoff-q".into(),
                instance_id: OLD_ID.into(),
                created_at: now,
                expires_at: now + 3600,
                from_name: "sender".into(),
                body: "queued-for-old".into(),
            },
        )
        .unwrap();
    }
    let own_u = xmsg::node::own_user(Some(&hub_fed.cert_der));
    let bob_cert_der = bob_fed.cert_der.clone();
    let auth_bob = xmsg::fed::AuthenticatedPeer {
        leaf_authority: xmsg::fed::LeafAuthority::from_certificate(
            &rustls::pki_types::CertificateDer::from(bob_cert_der),
            xmsg::fed::AdmissionMode::Pin,
        )
        .unwrap(),
        name: "bob.node".into(),
        pin: bob_pin,
        uri: None,
        certificate_has_uri: false,
        user: own_u,
        remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    let handoff_err = xmsg::handoff::handoff_handler(
        axum::extract::State(Arc::clone(&hub_fed)),
        axum::Extension(Arc::new(auth_bob)),
        axum::Json(xmsg::handoff::HandoffRequest {
            id: OLD_ID.into(),
            limit: None,
        }),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(handoff_err, AppError::Ambiguous(_)),
        "handoff must count continued session on srv.node as live holder, got {handoff_err:?}"
    );

    srv_handle.abort();
    bob_handle.abort();
}

#[tokio::test]
async fn continued_reply_rights_chain_resumption_idempotency_and_federation() {
    const MID_ID: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
    const OTHER_ID: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
    const OTHER_UID_ID: &str = "11111111-1111-4111-8111-111111111111";

    let (_tmp_guard, tmp) = canonical_tempdir();
    let db_path = tmp.as_path().join("xmsg.db");
    let proc_root = tmp.as_path().join("proc");
    let claude_exe = std::env::current_exe().unwrap();
    for (pid, label) in [
        (7201, "7201"),
        (7202, "7202"),
        (7203, "7203"),
        (7204, "7204"),
        (7205, "7205"),
    ] {
        write_fake_proc(&proc_root, pid, label, &claude_exe);
    }

    let cwd = tmp.as_path().join("work");
    fs::create_dir_all(&cwd).unwrap();
    let sessions_dir = tmp.as_path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();

    let old_sock = tmp.as_path().join("old.sock");
    let mid_sock = tmp.as_path().join("mid.sock");
    let new_sock = tmp.as_path().join("new.sock");
    let other_sock = tmp.as_path().join("other.sock");
    let sender_sock = tmp.as_path().join("sender.sock");
    let _old_rx = spawn_inbox_collector(&old_sock);
    let _mid_rx = spawn_inbox_collector(&mid_sock);
    let _new_rx = spawn_inbox_collector(&new_sock);
    let _other_rx = spawn_inbox_collector(&other_sock);
    let sender_rx = spawn_inbox_collector(&sender_sock);

    write_session_file(&sessions_dir, 7201, OLD_ID, &cwd, &old_sock, Some("work"));
    write_session_file(&sessions_dir, 7202, MID_ID, &cwd, &mid_sock, Some("work"));
    write_session_file(&sessions_dir, 7203, NEW_ID, &cwd, &new_sock, Some("work"));
    write_session_file(
        &sessions_dir,
        7204,
        OTHER_ID,
        &cwd,
        &other_sock,
        Some("other"),
    );
    write_session_file(
        &sessions_dir,
        7205,
        SENDER_ID,
        &cwd,
        &sender_sock,
        Some("sender"),
    );

    let state = open_app_state(tmp.as_path(), &db_path, "local.node");
    let session_old = make_claude_session(OLD_ID, 7201, &cwd, Some("work"));
    let session_mid = make_claude_session(MID_ID, 7202, &cwd, Some("work"));
    let session_new = make_claude_session(NEW_ID, 7203, &cwd, Some("work"));
    let session_other = make_claude_session(OTHER_ID, 7204, &cwd, Some("other"));
    let _session_sender = make_claude_session(SENDER_ID, 7205, &cwd, Some("sender"));
    let my_uid = unsafe { libc::geteuid() };
    let peer_mid = xmsg::process::PeerCred::unpinned(my_uid, 7202);
    let peer_new = xmsg::process::PeerCred::unpinned(my_uid, 7203);

    let peer_sender = xmsg::process::PeerCred::unpinned(my_uid, 7205);

    // Seed an awaited message m1 to OLD_ID before the move.
    let m1 = xmsg::agent::handle_agent_frame(
        &state,
        &peer_sender,
        xmsg::agent::AgentFrame::Send {
            awaits_reply: true,
            attachments: Vec::new(),
            schema_version: None,
            to: OLD_ID.into(),
            text: "pre-move-root".into(),
            idempotency_key: Some("mclh-rr-m1".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    let m1_id = m1["message_id"].as_str().unwrap().to_string();
    // Seed a second awaited message m_resumed to OLD_ID for the resumption check later.
    let m_resumed = xmsg::agent::handle_agent_frame(
        &state,
        &peer_sender,
        xmsg::agent::AgentFrame::Send {
            awaits_reply: true,
            attachments: Vec::new(),
            schema_version: None,
            to: OLD_ID.into(),
            text: "pre-move-resumed".into(),
            idempotency_key: Some("mclh-rr-resumed".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    let m_resumed_id = m_resumed["message_id"].as_str().unwrap().to_string();
    // Seed a later message m2 in m1's thread addressed directly to MID_ID.
    {
        let db = state.db.lock().unwrap();
        let now = storage::now_epoch_secs();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: "mclh-rr-m2".into(),
                created_at: now,
                session_id: MID_ID.into(),
                from_name: "sender".into(),
                bytes: 4,
                outcome: "delivered".into(),
                recipient_harness: "claude".into(),
                return_harness: Some("claude".into()),
                return_session_id: Some(SENDER_ID.into()),
                thread_id: m1_id.clone(),
                return_host: None,
            },
        )
        .unwrap();
        storage::insert_reply(
            &db,
            &m1_id,
            OLD_ID,
            "follow-up-link",
            Some("pushed"),
            Some("mclh-rr-m2"),
        )
        .unwrap();
    }

    // Chain: OLD_ID -> MID_ID -> NEW_ID.
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{MID_ID}"}}"#
        )],
    );
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        MID_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{MID_ID}","continuedInSessionId":"{NEW_ID}"}}"#
        )],
    );

    // 1. A non-successor registered session is refused.
    let err_other = surface::reply(&state, &session_other, &m1_id, "no", Some("k-other"))
        .await
        .unwrap_err();
    assert!(
        matches!(err_other, AppError::NotRecipient(_)),
        "{err_other:?}"
    );

    // 2. The middle link of the chain is refused when answering m1 directly.
    let err_mid = surface::reply(&state, &session_mid, &m1_id, "no", Some("k-mid"))
        .await
        .unwrap_err();
    assert!(matches!(err_mid, AppError::NotRecipient(_)), "{err_mid:?}");

    // 3. The middle link answering m2 (addressed to MID_ID) with completes=true must NOT close OLD_ID's awaited m1.
    let mid_m2 = xmsg::agent::handle_agent_frame(
        &state,
        &peer_mid,
        xmsg::agent::AgentFrame::Reply {
            completes: true,
            attachments: Vec::new(),
            schema_version: None,
            message_id: "mclh-rr-m2".into(),
            text: "mid-answer".into(),
            idempotency_key: Some("k-mid-m2".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(mid_m2["status"], "ok", "{mid_m2}");
    wait_for_len(&sender_rx, 1).await;
    {
        let db = state.db.lock().unwrap();
        let closed: i64 = db
            .query_row(
                "SELECT closed FROM awaited_replies WHERE message_id=?1",
                [&m1_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            closed, 0,
            "middle link must not close OLD_ID's awaited reply"
        );
    }

    // 4. Last registered successor (NEW_ID) answers m1 with completes=true -> closes once; same idempotency key gives one reply.
    let new_ans1 = xmsg::agent::handle_agent_frame(
        &state,
        &peer_new,
        xmsg::agent::AgentFrame::Reply {
            completes: true,
            attachments: Vec::new(),
            schema_version: None,
            message_id: m1_id.clone(),
            text: "final-answer".into(),
            idempotency_key: Some("k-new-idem".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        new_ans1["reply"]["pushOutcome"].as_str(),
        Some("pushed"),
        "{new_ans1}"
    );
    wait_for_len(&sender_rx, 2).await;

    let new_ans2 = xmsg::agent::handle_agent_frame(
        &state,
        &peer_new,
        xmsg::agent::AgentFrame::Reply {
            completes: true,
            attachments: Vec::new(),
            schema_version: None,
            message_id: m1_id.clone(),
            text: "final-answer".into(),
            idempotency_key: Some("k-new-idem".into()),
            as_agent: None,
            codex_session: None,
            codex_thread: None,
            codex_turn: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(new_ans2["reply"]["seq"], new_ans1["reply"]["seq"]);
    assert_eq!(
        new_ans2["reply"]["pushedMessageId"],
        new_ans1["reply"]["pushedMessageId"]
    );
    assert_eq!(sender_rx.lock().unwrap().len(), 2);
    {
        let db = state.db.lock().unwrap();
        let closed: i64 = db
            .query_row(
                "SELECT closed FROM awaited_replies WHERE message_id=?1",
                [&m1_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            closed, 1,
            "last registered successor closes awaited reply once"
        );
    }

    // 5. Federated message from another node addressed to OLD_ID: refused locally before anything is stored/reserved/pushed.
    {
        let db = state.db.lock().unwrap();
        let now = storage::now_epoch_secs();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: "mclh-fed-msg".into(),
                created_at: now,
                session_id: OLD_ID.into(),
                from_name: "remote@peer.node".into(),
                bytes: 5,
                outcome: "delivered".into(),
                recipient_harness: "claude".into(),
                return_harness: Some("fed".into()),
                return_session_id: Some("remote-sender".into()),
                thread_id: "mclh-fed-msg".into(),
                return_host: Some("peer.node".into()),
            },
        )
        .unwrap();
    }
    let err_fed = surface::reply(
        &state,
        &session_new,
        "mclh-fed-msg",
        "cannot-answer-fed",
        Some("k-fed-unused"),
    )
    .await
    .unwrap_err();
    match &err_fed {
        AppError::Unsupported(msg) => {
            assert!(msg.contains("peer.node"), "{msg}");
            assert!(msg.contains("remote-sender@peer.node"), "{msg}");
        }
        other => panic!("expected Unsupported naming sender address, got {other:?}"),
    }
    {
        let db = state.db.lock().unwrap();
        let reply_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM replies WHERE message_id='mclh-fed-msg'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(reply_count, 0, "no reply stored on federated refusal");
        let idem_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM reply_idempotency_keys WHERE key='k-fed-unused'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idem_count, 0, "reply idempotency key must stay unused");
    }

    // 6. Owner uses OLD_ID again -> NEW_ID loses reply rights, OLD_ID keeps its rights.
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[
            format!(
                r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{MID_ID}"}}"#
            ),
            format!(r#"{{"type":"user","sessionId":"{OLD_ID}","message":"owner-back"}}"#),
        ],
    );
    let err_after_resume = surface::reply(
        &state,
        &session_new,
        &m_resumed_id,
        "too-late",
        Some("k-after-resume"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_after_resume, AppError::NotRecipient(_)),
        "{err_after_resume:?}"
    );
    let old_ans = surface::reply(
        &state,
        &session_old,
        &m_resumed_id,
        "old-keeps-rights",
        Some("k-old-ok"),
    )
    .await
    .unwrap();
    assert_eq!(old_ans.push_outcome.as_deref(), Some("pushed"));

    // 7. Transcript record naming a session of another UID (not registered on this UID/daemon) gives nothing.
    let session_other_uid = make_claude_session(OTHER_UID_ID, 7299, &cwd, Some("other-uid"));
    write_claude_transcript(
        tmp.as_path(),
        &cwd,
        OLD_ID,
        &[format!(
            r#"{{"type":"continued-in","sessionId":"{OLD_ID}","continuedInSessionId":"{OTHER_UID_ID}"}}"#
        )],
    );
    let err_other_uid = surface::reply(
        &state,
        &session_other_uid,
        &m_resumed_id,
        "cross-uid",
        Some("k-cross-uid"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_other_uid, AppError::NotRecipient(_)),
        "{err_other_uid:?}"
    );
}

struct Rig {
    _tmp_guard: TempDir,
    tmp: PathBuf,
    state: Arc<AppState>,
    cwd: PathBuf,
    sender_rx: Arc<Mutex<Vec<String>>>,
    _rx: Vec<Arc<Mutex<Vec<String>>>>,
}

fn pid_id(n: u32) -> String {
    format!("{n:08x}-1111-4111-8111-111111111111")
}

async fn rig(n: u32) -> Rig {
    let (_tmp_guard, tmp) = canonical_tempdir();
    let exe = std::env::current_exe().unwrap();
    let cwd = tmp.join("work");
    fs::create_dir_all(&cwd).unwrap();
    let sessions = tmp.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    let mut rx = Vec::new();
    for i in 1..=n {
        let pid = 7400 + i;
        write_fake_proc(&tmp.join("proc"), pid, &pid.to_string(), &exe);
        let sock = tmp.join(format!("{i}.sock"));
        rx.push(spawn_inbox_collector(&sock));
        write_session_file(&sessions, pid, &pid_id(i), &cwd, &sock, None);
    }
    write_fake_proc(&tmp.join("proc"), 7499, "7499", &exe);
    let sock = tmp.join("s.sock");
    let sender_rx = spawn_inbox_collector(&sock);
    write_session_file(&sessions, 7499, SENDER_ID, &cwd, &sock, None);
    let state = open_app_state(&tmp, &tmp.join("x.db"), "local.node");
    Rig {
        _tmp_guard,
        tmp,
        state,
        cwd,
        sender_rx,
        _rx: rx,
    }
}

impl Rig {
    fn s(&self, i: u32) -> Session {
        make_claude_session(&pid_id(i), 7400 + i, &self.cwd, None)
    }
    fn link(&self, from: u32, to: u32, extra: &[String]) {
        let mut lines = vec![format!(
            r#"{{"type":"continued-in","sessionId":"{}","continuedInSessionId":"{}"}}"#,
            pid_id(from),
            pid_id(to)
        )];
        lines.extend_from_slice(extra);
        write_claude_transcript(&self.tmp, &self.cwd, &pid_id(from), &lines);
    }
    fn file(&self, i: u32) -> PathBuf {
        let enc: String = self
            .cwd
            .to_str()
            .unwrap()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        self.tmp
            .join("projects")
            .join(enc)
            .join(format!("{}.jsonl", pid_id(i)))
    }
    async fn awaited(&self, to: u32) -> String {
        let peer = xmsg::process::PeerCred::unpinned(unsafe { libc::geteuid() }, 7499);
        let v = xmsg::agent::handle_agent_frame(
            &self.state,
            &peer,
            xmsg::agent::AgentFrame::Send {
                awaits_reply: true,
                attachments: vec![],
                schema_version: None,
                to: pid_id(to),
                text: "q".into(),
                idempotency_key: None,
                as_agent: None,
                codex_session: None,
                codex_thread: None,
                codex_turn: None,
            },
        )
        .await
        .unwrap();
        v["message_id"].as_str().unwrap().into()
    }
    async fn answer(&self, i: u32, id: &str, key: &str) -> Result<serde_json::Value, AppError> {
        self.answer_text(i, id, key, "a").await
    }
    async fn answer_text(
        &self,
        i: u32,
        id: &str,
        key: &str,
        text: &str,
    ) -> Result<serde_json::Value, AppError> {
        let peer = xmsg::process::PeerCred::unpinned(unsafe { libc::geteuid() }, 7400 + i);
        xmsg::agent::handle_agent_frame(
            &self.state,
            &peer,
            xmsg::agent::AgentFrame::Reply {
                completes: true,
                attachments: vec![],
                schema_version: None,
                message_id: id.into(),
                text: text.into(),
                idempotency_key: Some(key.into()),
                as_agent: None,
                codex_session: None,
                codex_thread: None,
                codex_turn: None,
            },
        )
        .await
    }
    fn closed(&self, id: &str) -> i64 {
        self.state
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT closed FROM awaited_replies WHERE message_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
    }
}

async fn middle_after(break_mid: impl FnOnce(&Rig)) {
    let r = rig(3).await;
    let id = r.awaited(1).await;
    r.link(1, 2, &[]);
    r.link(2, 3, &[]);
    let control = surface::reply(&r.state, &r.s(2), &id, "no", None).await;
    assert!(
        matches!(control, Err(AppError::NotRecipient(_))),
        "control: {control:?}"
    );
    break_mid(&r);
    let mid = surface::reply(&r.state, &r.s(2), &id, "mid", None).await;
    let tail = surface::reply(&r.state, &r.s(3), &id, "tail", None).await;
    fs::set_permissions(r.file(2), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        matches!(mid, Err(AppError::NotRecipient(_))),
        "middle link accepted: {mid:?}"
    );
    assert!(
        matches!(tail, Err(AppError::NotRecipient(_))),
        "tail accepted after broken middle link: {tail:?}"
    );
}

#[tokio::test]
async fn probe_middle_with_unreadable_record() {
    middle_after(|r| fs::set_permissions(r.file(2), fs::Permissions::from_mode(0o0)).unwrap())
        .await;
}

#[tokio::test]
async fn probe_middle_with_malformed_line() {
    middle_after(|r| r.link(2, 3, &["{broken".into()])).await;
}

#[tokio::test]
async fn probe_middle_with_record_beyond_tail() {
    middle_after(|r| {
        let pad = format!(r#"{{"type":"cost-state","pad":"{}"}}"#, "x".repeat(700));
        r.link(2, 3, &vec![pad; 100]);
    })
    .await;
}

#[tokio::test]
async fn probe_chain_longer_than_hop_limit() {
    let r = rig(11).await;
    let id = r.awaited(1).await;
    for i in 1..=10 {
        r.link(i, i + 1, &[]);
    }
    let mid = surface::reply(&r.state, &r.s(9), &id, "mid", None).await;
    let last = surface::reply(&r.state, &r.s(11), &id, "last", None).await;
    assert!(
        matches!(mid, Err(AppError::NotRecipient(_))),
        "hop-8 middle link accepted: {mid:?}; true last: {last:?}"
    );
    assert!(matches!(last, Err(AppError::NotRecipient(_))), "{last:?}");
}

async fn stale_copy(hide_real: bool) {
    let r = rig(2).await;
    let id = r.awaited(1).await;
    r.link(1, 2, &[]);
    let copy = r.tmp.join("projects").join("-other");
    fs::create_dir_all(&copy).unwrap();
    let bytes = fs::read(r.file(1)).unwrap();
    r.link(1, 2, &[r#"{"type":"user","message":"back"}"#.into()]);
    let control = surface::reply(&r.state, &r.s(2), &id, "no", None).await;
    assert!(
        matches!(control, Err(AppError::NotRecipient(_))),
        "control: {control:?}"
    );
    if hide_real {
        fs::write(copy.join(format!("{}.jsonl", pid_id(1))), &bytes).unwrap();
        let now = std::time::SystemTime::now() - Duration::from_secs(600);
        fs::File::options()
            .write(true)
            .open(copy.join(format!("{}.jsonl", pid_id(1))))
            .unwrap()
            .set_modified(now)
            .unwrap();
        let old = surface::reply(&r.state, &r.s(2), &id, "no", None).await;
        assert!(
            matches!(old, Err(AppError::NotRecipient(_))),
            "control 2: {old:?}"
        );
        fs::set_permissions(r.file(1), fs::Permissions::from_mode(0o0)).unwrap();
    } else {
        std::thread::sleep(Duration::from_millis(20));
        fs::write(copy.join(format!("{}.jsonl", pid_id(1))), &bytes).unwrap();
    }
    let got = surface::reply(&r.state, &r.s(2), &id, "x", None).await;
    fs::set_permissions(r.file(1), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        matches!(got, Err(AppError::NotRecipient(_))),
        "stale copy accepted: {got:?}"
    );
}

#[tokio::test]
async fn probe_stale_copy_newer_than_used_again() {
    stale_copy(false).await;
}

#[tokio::test]
async fn probe_stale_copy_when_real_record_unreadable() {
    stale_copy(true).await;
}

#[tokio::test]
async fn probe_same_key_across_the_move() {
    let r = rig(2).await;
    let id = r.awaited(1).await;
    let a = r.answer(1, &id, "k").await.unwrap();
    wait_for_len(&r.sender_rx, 1).await;
    r.link(1, 2, &[]);
    let b = r.answer(2, &id, "k").await.unwrap();
    assert_eq!(b["reply"]["seq"], a["reply"]["seq"]);
    assert_eq!(b["reply"]["pushedMessageId"], a["reply"]["pushedMessageId"]);
    let diff = r.answer_text(2, &id, "k", "different").await.unwrap_err();
    assert!(matches!(diff, AppError::Conflict(_)), "{diff:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let n = r.sender_rx.lock().unwrap().len();
    assert_eq!(n, 1, "one key gave {n} replies: {a} / {b}");
}

#[tokio::test]
async fn probe_old_and_new_both_answer_closes_once() {
    let r = rig(2).await;
    let id = r.awaited(1).await;
    r.link(1, 2, &[]);
    let (a, b) = tokio::join!(r.answer(1, &id, "k1"), r.answer(2, &id, "k2"));
    a.unwrap();
    b.unwrap();
    assert_eq!(r.closed(&id), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_scan_failure_after_push_keeps_one_reply() {
    churn_after_push(2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_scan_control_recipient_answers() {
    churn_after_push(1).await;
}

async fn churn_after_push(who: u32) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let r = rig(2).await;
    let id = r.awaited(1).await;
    r.link(1, 2, &[]);
    let stop = Arc::new(AtomicBool::new(false));
    let churn = {
        let (rx, stop, dir) = (r.sender_rx.clone(), stop.clone(), r.tmp.join("sessions"));
        std::thread::spawn(move || {
            while rx.lock().unwrap().is_empty() && !stop.load(Ordering::Relaxed) {}
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                let mut v: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("7401.json")).unwrap()).unwrap();
                v["updatedAt"] = serde_json::json!(1_000_000 + n);
                fs::write(dir.join("t"), serde_json::to_vec(&v).unwrap()).unwrap();
                fs::rename(dir.join("t"), dir.join("7401.json")).unwrap();
            }
        })
    };
    let first = r.answer(who, &id, "k").await.unwrap();
    stop.store(true, Ordering::Relaxed);
    churn.join().unwrap();
    let retry = r.answer(who, &id, "k").await.unwrap();
    assert_eq!(retry["reply"]["seq"], first["reply"]["seq"]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let n = r.sender_rx.lock().unwrap().len();
    let rows: i64 = r
        .state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM replies WHERE message_id=?1",
            [&id],
            |x| x.get(0),
        )
        .unwrap();
    assert_eq!((n, rows, r.closed(&id)), (1, 1, 1));
}
