use super::*;
use crate::{http::AppState, registry::Session};
use writes::{set, Authority::*, Error::*, Target};
const REG: &str = "claude:1001:st1:10";
pub(crate) fn test_app_state() -> AppState {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    crate::storage::init_db(&connection).unwrap();
    AppState {
        sessions_dirs: vec![],
        agy_config: Default::default(),
        agy_store: crate::agy::new_agy_store(),
        pi_store: crate::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: crate::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "label-test".into(),
        max_body: 65536,
        max_attachment_bytes: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: Arc::new(std::sync::Mutex::new(connection)),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: std::time::Duration::from_secs(60),
        idempotency_ttl: std::time::Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    }
}

fn fixture() -> (AppState, Session) {
    let state = test_app_state();
    let claude_id = "11111111-1111-4111-8111-111111111111";
    {
        let db = state.db.lock().unwrap();
        db.execute(
                "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, 1001, 'st1', 1, 0, 10)",
                [claude_id],
            )
            .unwrap();
    }
    let caller = Session {
        session_id: claude_id.to_string(),
        name: Some("c1".into()),
        pid: 1001,
        cwd: "/".into(),
        status: "idle".into(),
        kind: "interactive".into(),
        entrypoint: None,
        version: None,
        started_at: 10,
        updated_at: 10,
        harness: "claude".into(),
        registered: Some(true),
    };

    bind_services(&state.db, &state.svc_store);
    register(
        &state.db.lock().unwrap(),
        "claude",
        claude_id,
        REG,
        None,
        Some("/work/review"),
    )
    .unwrap();
    (state, caller)
}
fn target(caller: &Session) -> Target<'_> {
    Target {
        session: caller,
        registration: REG,
        codex_owner: None,
    }
}
#[test]
fn replay_precedence_and_transaction_rollback() {
    let (s, c) = fixture();
    let edit = |value: &str| {
        set(
            &s,
            target(&c),
            WholeSession { expected: Some(1) },
            "op",
            value,
        )
    };
    let r = edit("review").unwrap();
    assert_eq!(
        (r.revision, r.changed, r.source.as_str()),
        (2, true, "self")
    );
    assert_eq!(edit("review"), Ok(r));
    assert_eq!(edit("other"), Err(RequestConflict));
    assert_eq!(
        set(
            &s,
            target(&c),
            WholeSession { expected: Some(1) },
            "op2",
            "other"
        ),
        Err(RevisionConflict)
    );
    let owner = || {
        set(
            &s,
            target(&c),
            Owner {
                principal: "human",
                expected: 2,
            },
            "set",
            "owner",
        )
    };
    s.db.lock().unwrap().execute_batch("CREATE TRIGGER fail BEFORE INSERT ON label_receipts BEGIN SELECT RAISE(ABORT,'fail'); END;").unwrap();
    assert_eq!(owner(), Err(Unavailable));
    let db = s.db.lock().unwrap();
    assert_eq!(
        read(&db, "claude", &c.session_id)
            .unwrap()
            .unwrap()
            .revision,
        2
    );
    db.execute_batch("DROP TRIGGER fail").unwrap();
    drop(db);
    assert_eq!(owner().unwrap().revision, 3);
    assert_eq!(
        set(
            &s,
            target(&c),
            WholeSession { expected: None },
            "op2",
            "other"
        ),
        Err(HumanLabelPinned)
    );
    let db = s.db.lock().unwrap();
    assert_eq!(
        register(&db, "claude", &c.session_id, REG, Some("late"), None)
            .unwrap()
            .as_deref(),
        Some("owner")
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM label_receipts", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
}
#[test]
fn stale_and_service_refusals_have_no_effect() {
    let (s, mut c) = fixture();
    s.svc_store.write().unwrap().insert(
        "taken".into(),
        crate::svc::SvcSessionInfo {
            session_id: "taken".into(),
            name: "taken".into(),
            pid: 1,
            starttime: "1".into(),
            cwd: String::new(),
            registered_at: 0,
            token: 1,
            liveness: None,
        },
    );
    let edit = |caller: &Session| {
        set(
            &s,
            target(caller),
            WholeSession { expected: None },
            "op",
            "taken",
        )
    };
    assert_eq!(edit(&c), Err(ReservedService));
    {
        let db = s.db.lock().unwrap();
        assert_eq!(
            register(
                &db,
                "claude",
                &c.session_id,
                REG,
                Some("taken"),
                Some("/src/review")
            )
            .unwrap()
            .as_deref(),
            Some("review")
        );
        db.execute("UPDATE instance_claims SET released=1", [])
            .unwrap();
    }
    assert_eq!(edit(&c), Err(StaleRegistration));
    c.session_id.push_str("/child");
    assert_eq!(edit(&c), Err(Denied));
    let db = s.db.lock().unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM label_receipts", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}
#[test]
fn launch_order_and_duplicate_fallbacks() {
    let (s, c) = fixture();
    set(
        &s,
        target(&c),
        WholeSession { expected: None },
        "op",
        "self",
    )
    .unwrap();
    let db = s.db.lock().unwrap();
    let id = &c.session_id;
    for (h, k) in [("codex", "two"), ("pi", "three")] {
        assert_eq!(
            register(&db, h, k, "reg", None, Some("/a/review"))
                .unwrap()
                .as_deref(),
            Some("review")
        );
    }
    for name in [
        "",
        "  foo",
        "xmsg",
        "svc:user",
        "a/b",
        "x@y",
        "<html>",
        "a·b",
        "11111111-1111-4111-8111-111111111111~2",
        &"x".repeat(65),
    ] {
        assert!(!valid(name), "{name}");
    }
    for launch in ["first", "refresh"] {
        assert_eq!(
            register(&db, "claude", id, REG, Some(launch), None)
                .unwrap()
                .as_deref(),
            Some("first")
        );
    }
    assert_eq!(
        register_with(
            &db,
            "claude",
            id,
            REG,
            Launch {
                executor: Some("executor"),
                launcher: Some("launcher"),
                ..Default::default()
            },
            None
        )
        .unwrap()
        .as_deref(),
        Some("executor")
    );
    assert_eq!(
        register(&db, "claude", id, "new", Some("resume"), None)
            .unwrap()
            .as_deref(),
        Some("resume")
    );
}

#[test]
fn exact_fork_write_and_retirement_do_not_mutate_parent() {
    let (s, mut c) = fixture();
    let parent = c.session_id.clone();
    c.session_id.push_str("~2");
    c.pid = 1002;
    let reg = "claude:1002:fork:12";
    let fork = || Target {
        session: &c,
        registration: reg,
        codex_owner: None,
    };
    {
        let db = s.db.lock().unwrap();
        db.execute(
            "INSERT INTO instance_claims VALUES(?,1002,'fork',2,0,12)",
            [&parent],
        )
        .unwrap();
        register(&db, "claude", &c.session_id, reg, None, Some("/")).unwrap();
    }
    let write = || set(&s, fork(), WholeSession { expected: None }, "op", "worker");
    assert_eq!(
        write().unwrap().address,
        format!("{}@{}", c.session_id, s.node_name)
    );
    {
        let db = s.db.lock().unwrap();
        assert_eq!(
            effective(&db, "claude", &parent).unwrap().as_deref(),
            Some("review")
        );
        db.execute("UPDATE instance_claims SET released=1 WHERE suffix=2", [])
            .unwrap();
    }
    assert_eq!(write(), Err(StaleRegistration));
    let db = s.db.lock().unwrap();
    assert_eq!(
        register(&db, "claude", &c.session_id, "successor", None, Some("/")).unwrap(),
        None
    );
}

#[test]
fn owner_and_self_serialize_on_the_reviewed_revision() {
    let (s, c) = fixture();
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            set(
                &s,
                target(&c),
                WholeSession { expected: Some(1) },
                "self",
                "work",
            )
        });
        let b = scope.spawn(|| {
            set(
                &s,
                target(&c),
                Owner {
                    principal: "human",
                    expected: 1,
                },
                "owner",
                "reviewed",
            )
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    match (a, b) {
        (Err(HumanLabelPinned), Ok(r)) => assert_eq!(r.revision, 2),
        (Ok(r), Err(RevisionConflict)) => {
            assert_eq!(r.revision, 2);
            set(
                &s,
                target(&c),
                Owner {
                    principal: "human",
                    expected: 2,
                },
                "review",
                "reviewed",
            )
            .unwrap();
        }
        outcome => panic!("unexpected concurrent result {outcome:?}"),
    }
    let db = s.db.lock().unwrap();
    assert_eq!(
        effective(&db, "claude", &c.session_id).unwrap().as_deref(),
        Some("reviewed")
    );
}

#[test]
fn nested_launch_needs_its_own_environment_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let process = |pid: u32, parent: u32, environment: &str| {
        let folder = root.join(pid.to_string());
        std::fs::create_dir_all(&folder).unwrap();
        let stat = format!("{pid} (session) S {parent} {} {pid} 0\n", "0 ".repeat(17));
        std::fs::write(folder.join("stat"), stat).unwrap();
        std::fs::write(folder.join("environ"), environment).unwrap();
    };
    process(10, 1, "");
    let both = "XMSG_LABEL=review\0XMSG_CODEX_LABEL=alias\0";
    process(20, 10, both);
    process(30, 20, both);
    let db = Connection::open_in_memory().unwrap();
    crate::storage::init_db(&db).unwrap();
    let launch = |pid: u32| {
        let [primary, alias] =
            crate::process::launch_labels(root, pid, &pid.to_string()).unwrap_or_default();
        register_with(
            &db,
            "codex",
            &pid.to_string(),
            "initial",
            Launch {
                environment: primary.as_deref(),
                codex_alias: alias.as_deref(),
                ..Default::default()
            },
            Some("/work/fallback"),
        )
        .unwrap()
        .unwrap()
    };
    assert_eq!(launch(20), "review");
    assert_eq!(
        launch(30),
        "fallback",
        "nested session inherited the parent launch label"
    );
    process(40, 30, "XMSG_LABEL=separate\0XMSG_CODEX_LABEL=alias\0");
    assert_eq!(launch(40), "separate");
    process(50, 99, both);
    assert_eq!(launch(50), "fallback");
}

#[test]
fn no_listener_uses_durable_pins_and_clears_once_on_two_returns() -> Result<()> {
    use crate::storage::*;
    let db = Connection::open_in_memory()?;
    init_db(&db)?;
    register(&db, "codex", "a", "g1", None, Some("/work/review"))?;
    db.execute("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at)
        VALUES('a','/',42,'start',1,'review',10)", [])?;
    assert!(!has_pinned_label(&db, "review")?);
    record_no_listener_alert(&db, "review", "ignored", "sender", 10)?;
    assert!(active_no_listener_alerts(&db, 11)?.is_empty());
    for (harness, source) in [
        ("claude", "owner"),
        ("agy", "launch"),
        ("pi", "self"),
        ("codex", "legacy"),
        ("claude", "inherited"),
    ] {
        db.execute(
            "INSERT INTO label_pins(harness,id,source,label,revision) VALUES(?1,?2,?2,?2,1)",
            [harness, source],
        )?;
        assert!(has_pinned_label(&db, source)?);
    }
    for _ in 0..2 {
        record_no_listener_alert(&db, "owner", "m", "sender", 12)?;
    }
    assert_eq!(active_no_listener_alerts(&db, 13)?.len(), 1);
    db.execute_batch(
        "CREATE TEMP TABLE cleared(label TEXT);
        CREATE TEMP TRIGGER count_clear AFTER DELETE ON no_listener_alerts
        BEGIN INSERT INTO cleared VALUES(OLD.label); END;",
    )?;
    let tx = db.unchecked_transaction()?;
    register(&tx, "pi", "b", "p1", None, Some("/project/owner"))?;
    register(&tx, "agy", "c", "a1", Some("owner"), None)?;
    tx.commit()?;
    assert!(active_no_listener_alerts(&db, 14)?.is_empty());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM cleared", [], |r| r.get::<_, i64>(0))?,
        1
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn no_listener_rename_and_inventory_preserve_remote_evidence() -> Result<()> {
    use crate::storage::*;
    let (s, c) = fixture();
    let edit = |operation, value| {
        set(
            &s,
            target(&c),
            WholeSession { expected: None },
            operation,
            value,
        )
        .unwrap()
    };
    edit("first", "review");
    {
        let db = s.db.lock().unwrap();
        record_no_listener_alert(&db, "review", "left", "sender", 10)?;
        record_federated_no_listener_alert(&db, "next", "right", "sender", 10)?;
    }
    edit("second", "next");
    let db = s.db.lock().unwrap();
    assert!(!has_pinned_label(&db, "review")?);
    assert!(active_no_listener_alerts(&db, 11)?.is_empty());
    record_federated_no_listener_alert(&db, "away", "remote", "sender", 12)?;
    assert!(!reconcile_no_listener_alerts(&db, ["other"])?);
    assert_eq!(active_no_listener_alerts(&db, 13)?.len(), 1);
    assert!(reconcile_federated_no_listener_alert(
        &db, "away", false, false
    )?);
    assert!(active_no_listener_alerts(&db, 14)?.is_empty());
    record_federated_no_listener_alert(&db, "away", "later", "sender", 15)?;
    assert!(reconcile_no_listener_alerts(&db, ["away", "away"])?);
    assert!(!reconcile_no_listener_alerts(&db, ["away"])?);
    assert!(active_no_listener_alerts(&db, 16)?.is_empty());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM no_listener_remote_pins", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn agent_label_requires_an_exact_current_whole_session() {
    use super::directory::{handle, wire::SetSelfLabelRequest, Op};
    use crate::agent::CallerTrace;
    let (state, session) = fixture();
    for field in [
        "session_id",
        "source",
        "as_agent",
        "owner",
        "harness",
        "service",
        "target",
    ] {
        let mut frame = serde_json::json!({"action":"label","operation_id":"one","label":"review"});
        frame[field] = "forged".into();
        assert!(
            crate::agent::parse_agent_frame(&frame.to_string()).is_err(),
            "{field}"
        );
    }
    let request = || {
        Op::Set(SetSelfLabelRequest {
            operation_id: "one".into(),
            label: "review".into(),
            expected_revision: Some(1),
        })
    };
    let invoke = |caller, op| handle(&state, Ok(caller), Default::default(), op);
    assert_eq!(
        invoke(CallerTrace::Session(session.clone()), request())["error"],
        "unsupported"
    );
    let mut child = session.clone();
    child.session_id.push_str("/child");
    assert_eq!(
        invoke(CallerTrace::SessionWithReg(child, REG.into()), request())["error"],
        "denied"
    );
    let trace = || CallerTrace::SessionWithReg(session.clone(), REG.into());
    assert_eq!(
        invoke(trace(), Op::Describe)["capabilities"],
        serde_json::json!(["label_v2"])
    );
    state.agy_store.write().unwrap().insert(
        "another".into(),
        crate::agy::AgySessionInfo::new("another".into(), session.pid, "st1".into(), None),
    );
    assert_eq!(
        invoke(trace(), request())["error"],
        "denied",
        "competing registration won a self-write"
    );
    state.agy_store.write().unwrap().clear();
    assert_eq!(invoke(trace(), request())["source"], "self");
    assert_eq!(invoke(trace(), Op::Show)["revision"], 2);
    state
        .db
        .lock()
        .unwrap()
        .execute("UPDATE instance_claims SET released=1", [])
        .unwrap();
    assert_eq!(invoke(trace(), request())["error"], "stale_registration");
    assert_eq!(
        invoke(trace(), Op::Describe)["capabilities"],
        serde_json::json!([])
    );
    assert_eq!(
        state
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM label_receipts", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn executor_evidence_requires_the_exact_registration_and_is_captured_once() {
    let (s, c) = fixture();
    let id = &c.session_id;
    let endpoint = crate::team_brief::Endpoint {
        session: id.clone(),
        harness: "claude".into(),
        registration: REG.into(),
    };
    let nonce = "0123456789abcdef0123456789abcdef";
    let pin = || read(&s.db.lock().unwrap(), "claude", id).unwrap().unwrap();
    set(
        &s,
        target(&c),
        WholeSession { expected: None },
        "self-set",
        "self",
    )
    .unwrap();
    assert!(!record_executor(&s, nonce, c.pid, &endpoint, "worker").unwrap());
    let tag = |id: &str, reg: &str| {
        s.db.lock().unwrap().execute("INSERT INTO executor_launch_tags(nonce,address,harness,registration) VALUES(?,?,'claude',?)",params![nonce,id,reg]).unwrap();
    };
    tag(id, REG);
    let mut stale = endpoint.clone();
    stale.registration = "prior".into();
    tag(id, "prior");
    assert!(!record_executor(&s, nonce, c.pid, &stale, "worker").unwrap());
    assert_eq!(pin().source, "self");
    assert!(record_executor(&s, nonce, c.pid, &endpoint, "worker").unwrap());
    let launch = pin();
    assert_eq!(
        (launch.source.as_str(), launch.label.as_str()),
        ("launch", "worker")
    );
    assert!(record_executor(&s, nonce, c.pid, &endpoint, "worker").unwrap());
    assert_eq!(launch, pin());
    assert!(!record_executor(&s, nonce, c.pid, &endpoint, "replacement").unwrap());
    let mut nested = endpoint.clone();
    nested.session = "nested".into();
    nested.registration = "claude:1002:st2:11".into();
    s.db.lock().unwrap().execute("INSERT INTO instance_claims(id,pid,proc_start,suffix,released,created_at) VALUES('nested',1002,'st2',1,0,11)",[]).unwrap();
    tag(&nested.session, &nested.registration);
    register(
        &s.db.lock().unwrap(),
        "claude",
        &nested.session,
        &nested.registration,
        None,
        Some("/work/nested"),
    )
    .unwrap();
    assert!(!record_executor(&s, nonce, 1002, &nested, "worker").unwrap());
    assert_eq!(
        effective(&s.db.lock().unwrap(), "claude", "nested")
            .unwrap()
            .as_deref(),
        Some("nested")
    );
    assert_eq!(
        set(
            &s,
            target(&c),
            WholeSession { expected: None },
            "later",
            "self"
        ),
        Err(HumanLabelPinned)
    );
    set(
        &s,
        target(&c),
        Owner {
            principal: "operator",
            expected: launch.revision as u64,
        },
        "owner",
        "owner-pin",
    )
    .unwrap();
    assert!(record_executor(&s, nonce, c.pid, &endpoint, "worker").unwrap());
    assert_eq!(pin().label, "owner-pin");
}

#[tokio::test]
async fn pending_executor_publication_retries_only_its_original_witness() {
    use crate::client::{executor_launch_binding, ClientError, ClientOptions, PendingLaunchLabel};
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.path().join("agent");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let opts = ClientOptions {
        register_socket: dir.path().join("reg"),
        agent_socket: sock,
        max_frame_bytes: 4096,
        operation_timeout: std::time::Duration::from_secs(5),
        service: "test".into(),
        expected_node: Some("local".into()),
        daemon_uid: crate::agent::current_uid(),
    };
    let nonce = "0123456789abcdef0123456789abcdef";
    let worker = tokio::spawn(async move {
        for (index, witness) in ["first", "first", "second", "first"]
            .into_iter()
            .enumerate()
        {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["nonce"], nonce);
            if index == 1 || index == 3 {
                assert_eq!(req["label"]["witness"], "first");
                if index == 1 {
                    continue;
                }
            } else {
                assert!(req.get("label").is_none())
            }
            let reply = serde_json::json!({"status":"ok","node":"local","address":"11111111-1111-4111-8111-111111111111@local","registration_witness":witness});
            stream
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let first = executor_launch_binding(&opts, nonce, 1001)
        .await
        .unwrap()
        .unwrap();
    let mut pending = PendingLaunchLabel::new("worker".into());
    assert!(matches!(
        pending.publish(&opts, &first).await,
        Err(ClientError::Disconnected)
    ));
    let second = executor_launch_binding(&opts, nonce, 1001)
        .await
        .unwrap()
        .unwrap();
    assert!(!pending.publish(&opts, &second).await.unwrap());
    assert!(pending.publish(&opts, &first).await.unwrap());
    worker.await.unwrap();
}

#[test]
fn executor_label_overrides_environment_in_codex_and_agy_projections() {
    let state = test_app_state();
    bind_services(&state.db, &state.svc_store);
    let info = crate::agy::AgySessionInfo::new("agy-id".into(), 111, "start".into(), None);
    let reg = info.reg.clone();
    state
        .agy_store
        .write()
        .unwrap()
        .insert("agy-id".into(), info);
    state.db.lock().unwrap().execute("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at) VALUES('codex-id','/fixture',111,'start',2,'env-name',1)",[]).unwrap();
    for (harness, id, witness, nonce) in [
        ("agy", "agy-id", reg.as_str(), "a".repeat(32)),
        ("codex", "codex-id", "codex:2", "b".repeat(32)),
    ] {
        let endpoint = crate::team_brief::Endpoint {
            session: id.into(),
            harness: harness.into(),
            registration: witness.into(),
        };
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO executor_launch_tags VALUES(?,?,?,?)",
                params![nonce, id, harness, witness],
            )
            .unwrap();
            register_with(&db, harness, id, "stale", Launch::default(), None).unwrap();
        }
        assert!(!record_executor(&state, &nonce, 111, &endpoint, "owner-template").unwrap());
        let initial = register_with(
            &state.db.lock().unwrap(),
            harness,
            id,
            witness,
            Launch {
                environment: Some("env-name"),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(initial.as_deref(), Some("env-name"));
        assert!(record_executor(&state, &nonce, 111, &endpoint, "owner-template").unwrap());
        let db = state.db.lock().unwrap();
        assert_eq!(
            effective(&db, harness, id).unwrap().as_deref(),
            Some("owner-template")
        );
        let projected = if harness == "agy" {
            state
                .agy_store
                .read()
                .unwrap()
                .get(id)
                .unwrap()
                .label
                .clone()
                .unwrap()
        } else {
            db.query_row(
                "SELECT label FROM codex_roots WHERE root_id=?",
                [id],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
        };
        assert_eq!(projected, "owner-template");
    }
}
