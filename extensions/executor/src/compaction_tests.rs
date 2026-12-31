use super::*;
use crate::approval::APPROVAL_CHANNEL_DECIDER;
use crate::control::tests::{config, grant};
use crate::protocol::{EmptyArgs, ReplaceArgs, ReplaceReason};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

struct Clock(i64);
impl WallClock for Clock {
    fn now(&self) -> i64 {
        self.0
    }
}
const NOW: Clock = Clock(100);
#[derive(Default)]
struct Fake {
    writes: AtomicUsize,
    gated: bool,
    epoch: AtomicUsize,
}
impl Manager for Fake {
    fn policy(
        &self,
        _: &TrustedPrincipal,
        _: &crate::execution::ExecutionIdentity,
    ) -> Result<Policy> {
        Ok(Policy {
            gated: self.gated,
            lease_until_ms: 120000,
        })
    }
    fn observe(&self, _: &crate::execution::ExecutionIdentity) -> Result<Observation> {
        Ok(Observation {
            revision: vec![1],
            epoch: 1 + self.epoch.load(SeqCst) as u64,

            idle: true,
        })
    }
    fn submit(&self, _: &Review) {
        self.writes.fetch_add(1, SeqCst);
    }
}
fn actor() -> TrustedPrincipal {
    TrustedPrincipal::fixture_attested("worker", "fixture", "first")
}
fn command(op: &str) -> Command {
    Command {
        op: op.into(),
        execution: ExecutionRef {
            node: "host-a".into(),
            session_id: "s".into(),
            generation: 1,
            turn_id: None,
        },
        epoch: 1,
        revision: vec![1],
        reason: Reason::Operator,
    }
}
fn setup() -> (tempfile::TempDir, OwnerConfig, Journal) {
    let dir = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = config(
        [
            Verb::Compact,
            Verb::Status,
            Verb::Events,
            Verb::Stop,
            Verb::Replace,
            Verb::Send,
        ]
        .into_iter()
        .map(|v| grant(v, "s", 1))
        .collect(),
    );
    let mut j = Journal::open(
        &crate::unix::private_parent(&dir.path().join("db"), xmsg::client::current_uid()).unwrap(),
        &cfg,
    )
    .unwrap();
    j.db.execute_batch(r#"INSERT INTO sessions VALUES('s','team',1,NULL,'running','safe');
 INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state) VALUES('s',1,1,'{"session_id":"s","generation":1,"launch_nonce":"nonce","policy_revision":1,"protocol_version":2,"build_version":"fixture"}','fixture','running');"#).unwrap();
    let raw: String =
        j.db.query_row("SELECT identity FROM executions", [], |r| r.get(0))
            .unwrap();
    let native = crate::lifecycle::NativeBinding {
        identity: serde_json::from_str(&raw).unwrap(),
        native_session_id: "thread".into(),
        transport_epoch: "transport".into(),
        native_mode: "fake".into(),
        native_model_id: "fake".into(),
        expires_at: 200,
    };
    j.db.execute(
        "INSERT INTO native_bindings VALUES('s',1,?,0)",
        [serde_json::to_string(&native).unwrap()],
    )
    .unwrap();
    assert_eq!(history::progress(&j.db, "s", 1), Ok(None));
    history::baseline(&mut j, &native).unwrap();
    (dir, cfg, j)
}
fn boundary(position: i64) -> history::Boundary {
    history::Boundary {
        native_id: format!("boundary-{position}"),
        position,
        at_ms: 100001,
    }
}
fn complete(j: &mut Journal, digest: &str) -> Result<history::ContextCompacted> {
    let native = crate::lifecycle::binding(&j.db, "s", 1)?;
    history::observe(j, &native, history::Evidence::TerminalSuccess(digest))?;
    history::observe(j, &native, history::Evidence::Manual(digest, boundary(1)))?
        .ok_or(ErrorCode::PendingMismatch)
}
fn review(j: &mut Journal, a: &Fake, op: &str) -> Review {
    let Receipt::Prepared(r) = prepare(j, &actor(), command(op), a, &NOW).unwrap() else {
        panic!()
    };
    *r
}
#[test]
fn compact_crash_windows_and_repeated_lookup() {
    for stage in 0..4 {
        let (dir, cfg, mut j) = setup();
        let a = Fake::default();
        let r = review(&mut j, &a, "op");
        let mut finished = None;
        match stage {
            0 => assert_eq!(reserve(&mut j, &actor(), &r, &a, &NOW), Ok(None)),
            1 => {
                reserve(&mut j, &actor(), &r, &a, &NOW).unwrap();
                barrier(&mut j, &actor(), &r, &a, &NOW).unwrap();
            }
            _ => {
                assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW), Ok(Receipt::Unknown));
                assert_eq!(
                    complete(&mut j, "unrelated"),
                    Err(ErrorCode::PendingMismatch)
                );
                if stage == 3 {
                    finished = Some(complete(&mut j, &r.digest().unwrap()).unwrap());
                }
            }
        }
        drop(j);
        let mut j = Journal::open(
            &crate::unix::private_parent(&dir.path().join("db"), xmsg::client::current_uid())
                .unwrap(),
            &cfg,
        )
        .unwrap();
        let expected = match stage {
            0 => Receipt::NotWritten,
            3 => Receipt::Completed(finished.as_ref().unwrap().into()),
            _ => Receipt::Unknown,
        };
        for _ in 0..3 {
            assert_eq!(lookup(&mut j, &actor(), "op").unwrap(), expected);
            assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW).unwrap(), expected);
        }
        if stage == 2 {
            let marker = complete(&mut j, &r.digest().unwrap()).unwrap();
            assert_eq!(
                lookup(&mut j, &actor(), "op"),
                Ok(Receipt::Completed((&marker).into()))
            );
        }
        assert_eq!(a.writes.load(SeqCst), usize::from(stage >= 2));
    }
}
#[test]
fn compact_one_producer_across_connections_and_keys() {
    let (dir, _, mut j) = setup();
    let a = Fake::default();
    let r = review(&mut j, &a, "op");
    let other = review(&mut j, &a, "other");
    let sync = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let mut conn = Journal::open_existing(&dir.path().join("db")).unwrap();
                sync.wait();
                assert!(matches!(
                    commit(&mut conn, &actor(), &r, &a, &NOW),
                    Ok(Receipt::Submitting | Receipt::Unknown)
                ));
            });
        }
    });
    assert_eq!(
        commit(&mut j, &actor(), &other, &a, &NOW),
        Err(ErrorCode::AlreadyRunning)
    );
    let mut changed = command("op");
    changed.reason = Reason::ContextPressure;
    assert_eq!(
        prepare(&mut j, &actor(), changed, &a, &NOW),
        Err(ErrorCode::RequestConflict)
    );
    assert_eq!(a.writes.load(SeqCst), 1);
}
#[test]
fn compact_human_allow_once_bound_to_review() {
    let (_dir, _, mut j) = setup();
    let a = Fake {
        gated: true,
        ..Default::default()
    };
    let r = review(&mut j, &a, "op");
    let d = r.digest().unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::ApprovalChannelRequired)
    );
    assert_eq!(
        decide(&mut j, "wrong", &APPROVAL_CHANNEL_DECIDER, true, &NOW),
        Err(ErrorCode::PendingMismatch)
    );
    let agent = DecisionAuthority::Agent {
        door: DecisionDoor::Lifecycle,
        principal: "worker".into(),
        attestor_epoch: "epoch".into(),
    };
    assert_eq!(
        decide(&mut j, &d, &agent, true, &NOW),
        Err(ErrorCode::GrantDenied)
    );
    let denied = review(&mut j, &a, "denied");
    decide(
        &mut j,
        &denied.digest().unwrap(),
        &APPROVAL_CHANNEL_DECIDER,
        false,
        &NOW,
    )
    .unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &denied, &a, &NOW),
        Ok(Receipt::NotWritten)
    );
    let expired = review(&mut j, &a, "expired");
    decide(
        &mut j,
        &expired.digest().unwrap(),
        &APPROVAL_CHANNEL_DECIDER,
        true,
        &NOW,
    )
    .unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &expired, &a, &Clock(130)),
        Err(ErrorCode::DeadlineExpired)
    );
    decide(&mut j, &d, &APPROVAL_CHANNEL_DECIDER, true, &NOW).unwrap();
    assert_eq!(
        decide(&mut j, &d, &APPROVAL_CHANNEL_DECIDER, true, &NOW),
        Err(ErrorCode::AlreadyConsumed)
    );
    assert_eq!(a.writes.load(SeqCst), 0);
    assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW), Ok(Receipt::Unknown));
    assert_eq!(
        j.db.query_row(
            "SELECT consumed FROM compact_decisions WHERE digest=?",
            [d],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(a.writes.load(SeqCst), 1);
}
fn lifecycle(op: &str, action: Action) -> ControlRequest {
    ControlRequest {
        version: 1,
        request_id: op.into(),
        target: Some(target(&command(op))),
        action,
        deadline: None,
    }
}
fn replace() -> ControlRequest {
    lifecycle(
        "replace",
        Action::Replace(ReplaceArgs {
            reason: ReplaceReason::ContextExhausted,
            note: None,
        }),
    )
}
#[test]
fn compact_stop_remains_available_and_replace_is_excluded() {
    let (_dir, _, mut j) = setup();
    let a = Fake::default();
    let r = review(&mut j, &a, "op");
    reserve(&mut j, &actor(), &r, &a, &NOW).unwrap();
    let stop = lifecycle("stop", Action::Stop(EmptyArgs {}));
    assert_eq!(
        j.admit(
            "worker",
            "digest",
            &lifecycle("op", Action::Stop(EmptyArgs {})),
            100
        )
        .unwrap_err(),
        ErrorCode::RequestConflict
    );
    let reply = j.admit("worker", "digest", &replace(), 100).unwrap();
    assert!(
        matches!(reply.receipt.authorization, Authorization::Denied { .. }),
        "{reply:?}"
    );
    let reply = j.admit("worker", "digest", &stop, 100).unwrap();
    assert!(
        matches!(reply.receipt.admission, Admission::Durable { .. }),
        "{reply:?}"
    );
    assert!(barrier(&mut j, &actor(), &r, &a, &NOW).is_err());
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::NotWritten));
    assert_eq!(a.writes.load(SeqCst), 0);
}
#[test]
fn compact_review_rechecks_execution_turn_epoch_and_authority() {
    let (_dir, mut cfg, mut j) = setup();
    let a = Fake::default();
    let r = review(&mut j, &a, "op");
    let other = TrustedPrincipal::fixture_attested("other", "other", "first");
    assert_eq!(lookup(&mut j, &other, "op"), Err(ErrorCode::NotFound));
    a.epoch.store(1, SeqCst);
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::RequestConflict)
    );
    a.epoch.store(0, SeqCst);
    j.db.execute_batch("UPDATE sessions SET active_turn='busy'")
        .unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::AlreadyRunning)
    );
    j.db.execute_batch("UPDATE sessions SET active_turn=NULL,generation=2")
        .unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::StaleGeneration)
    );
    j.db.execute_batch("UPDATE sessions SET generation=1")
        .unwrap();
    cfg.grants.retain(|g| g.verb != Verb::Compact);
    j.db.execute(
        "UPDATE configuration SET body=?",
        [serde_json::to_string(&cfg).unwrap()],
    )
    .unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::GrantDenied)
    );
    cfg.grants.clear();
    j.db.execute(
        "UPDATE configuration SET body=?",
        [serde_json::to_string(&cfg).unwrap()],
    )
    .unwrap();
    assert_eq!(lookup(&mut j, &actor(), "op"), Err(ErrorCode::GrantDenied));
    assert_eq!(a.writes.load(SeqCst), 0);
}
#[test]
fn compact_replace_first_fences_an_earlier_review() {
    let (_dir, _, mut j) = setup();
    let a = Fake::default();
    let r = review(&mut j, &a, "op");
    let reply = j.admit("worker", "digest", &replace(), 100).unwrap();
    assert!(
        matches!(reply.receipt.admission, Admission::Durable { .. }),
        "{reply:?}"
    );
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::AlreadyRunning)
    );
    assert_eq!(a.writes.load(SeqCst), 0);
}

#[test]
fn compact_completed_epoch_cannot_be_spent_by_second_review() {
    let (_dir, _, mut j) = setup();
    let a = Fake::default();
    let r = review(&mut j, &a, "op");
    let second = review(&mut j, &a, "second");
    assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW), Ok(Receipt::Unknown));
    complete(&mut j, &r.digest().unwrap()).unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &second, &a, &NOW),
        Err(ErrorCode::RequestConflict)
    );
    assert_eq!(a.writes.load(SeqCst), 1);
    a.epoch.store(1, SeqCst);
    let mut next = command("next");
    next.epoch = 2;
    let Receipt::Prepared(next) = prepare(&mut j, &actor(), next, &a, &NOW).unwrap() else {
        panic!()
    };
    assert_eq!(
        commit(&mut j, &actor(), &next, &a, &NOW),
        Ok(Receipt::Unknown)
    );
    assert_eq!(a.writes.load(SeqCst), 2);
}

#[test]
fn compact_lost_lease_and_parked_work_prevent_writes() {
    let (_dir, _, mut j) = setup();
    let a = Fake::default();
    let r = review(&mut j, &a, "op");
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &Clock(120)),
        Err(ErrorCode::DeadlineExpired)
    );
    for (table, insert) in [
        (
            "native_choices",
            "INSERT INTO native_choices VALUES('choice','s',1,'e','t','n','{}','pending')",
        ),
        (
            "native_pending",
            "INSERT INTO native_pending VALUES('id','s',1,'e','t','n','tool','{}','pending')",
        ),
        (
            "native_operations",
            "INSERT INTO native_operations VALUES(1,'s',1,'e',0,'unknown',NULL,NULL)",
        ),
    ] {
        j.db.execute(insert, []).unwrap();
        assert_eq!(
            commit(&mut j, &actor(), &r, &a, &NOW),
            Err(ErrorCode::AlreadyRunning)
        );
        j.db.execute(&format!("DELETE FROM {table}"), []).unwrap();
    }
    let tx = immediate(&mut j).unwrap();
    tx.execute(
        "UPDATE configuration SET revision=2,body=json_set(body,'$.revision',2)",
        [],
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &r, &a, &NOW),
        Err(ErrorCode::StaleGeneration)
    );
    assert_eq!(a.writes.load(SeqCst), 0);
}

use history::{baseline, observe, page, progress, watch, Batch, Cause, Evidence, Item};
fn native(j: &Journal) -> crate::lifecycle::NativeBinding {
    crate::lifecycle::binding(&j.db, "s", 1).unwrap()
}
fn epoch(j: &Journal) -> u64 {
    progress(&j.db, "s", 1).unwrap().unwrap().epoch.get()
}
fn submitted(j: &mut Journal, a: &Fake) -> String {
    let r = review(j, a, "op");
    assert_eq!(commit(j, &actor(), &r, a, &NOW), Ok(Receipt::Unknown));
    r.digest().unwrap()
}

#[test]
fn compact_manual_needs_matching_terminal_and_boundary() {
    let (dir, cfg, mut j) = setup();
    let a = Fake::default();
    let n = native(&j);
    let d = submitted(&mut j, &a);
    assert_eq!(observe(&mut j, &n, Evidence::Acknowledged), Ok(None));
    assert_eq!(epoch(&j), 1);
    for changed in ["thread", "transport"] {
        let mut wrong = n.clone();
        if changed == "thread" {
            wrong.native_session_id.push('x')
        } else {
            wrong.transport_epoch.push('x')
        }
        assert_eq!(
            observe(&mut j, &wrong, Evidence::TerminalSuccess(&d)),
            Err(ErrorCode::PendingMismatch)
        );
    }
    assert_eq!(observe(&mut j, &n, Evidence::TerminalSuccess(&d)), Ok(None));
    assert_eq!(
        observe(&mut j, &n, Evidence::Manual("another", boundary(1))),
        Err(ErrorCode::PendingMismatch)
    );
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
    assert_eq!(epoch(&j), 1);
    drop(j);
    let mut j = Journal::open(
        &crate::unix::private_parent(&dir.path().join("db"), xmsg::client::current_uid()).unwrap(),
        &cfg,
    )
    .unwrap();
    let marker = observe(&mut j, &n, Evidence::Manual(&d, boundary(1)))
        .unwrap()
        .unwrap();
    assert_eq!(
        (marker.before, marker.after, marker.cause.clone()),
        (1, 2, Cause::Manual)
    );
    assert_eq!(
        lookup(&mut j, &actor(), "op"),
        Ok(Receipt::Completed((&marker).into()))
    );
    assert_eq!(
        observe(&mut j, &n, Evidence::Manual(&d, boundary(1))),
        Ok(Some(marker.clone()))
    );
    assert_eq!(observe(&mut j, &n, Evidence::TerminalSuccess(&d)), Ok(None));
    baseline(&mut j, &n).unwrap();
    assert_eq!(epoch(&j), 2);
    let (status, _) =
        crate::execution::journal_reports(&j.db, &target(&command("op")), 101).unwrap();
    assert_eq!(status.context.unwrap().marker_id, Some(marker.marker_id));
    assert_eq!(a.writes.load(SeqCst), 1);
}
#[test]
fn compact_auto_does_not_complete_manual_or_revalidate_a_stale_intent() {
    let (_dir, _, mut j) = setup();
    let a = Fake::default();
    let n = native(&j);
    let stale = review(&mut j, &a, "stale");
    let auto = observe(&mut j, &n, Evidence::Automatic(boundary(1)))
        .unwrap()
        .unwrap();
    assert_eq!(auto.cause, Cause::Automatic);
    assert_eq!(
        commit(&mut j, &actor(), &stale, &a, &NOW),
        Err(ErrorCode::RequestConflict)
    );
    a.epoch.store(1, SeqCst);
    let mut cmd = command("op");
    cmd.epoch = 2;
    let Receipt::Prepared(r) = prepare(&mut j, &actor(), cmd, &a, &NOW).unwrap() else {
        panic!()
    };
    assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW), Ok(Receipt::Unknown));
    let d = r.digest().unwrap();
    observe(&mut j, &n, Evidence::TerminalSuccess(&d)).unwrap();
    let auto = observe(&mut j, &n, Evidence::Automatic(boundary(2)))
        .unwrap()
        .unwrap();
    assert_eq!(
        observe(&mut j, &n, Evidence::Automatic(boundary(2))),
        Ok(Some(auto))
    );
    assert_eq!(
        observe(&mut j, &n, Evidence::Manual(&d, boundary(2))),
        Err(ErrorCode::PendingMismatch)
    );
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
    assert_eq!(epoch(&j), 3);
    assert_eq!(a.writes.load(SeqCst), 1);
}
#[test]
fn compact_late_generation_cannot_change_successor() {
    let (_dir, _, mut j) = setup();
    let n = native(&j);
    let d = submitted(&mut j, &Fake::default());
    observe(&mut j, &n, Evidence::TerminalSuccess(&d)).unwrap();
    j.db.execute_batch("UPDATE sessions SET generation=2;
 INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state)
 SELECT session_id,2,2,json_set(identity,'$.generation',2),service_id,state FROM executions;
 INSERT INTO native_bindings SELECT session_id,2,json_set(binding,'$.identity.generation',2),0 FROM native_bindings;").unwrap();
    let next = crate::lifecycle::binding(&j.db, "s", 2).unwrap();
    baseline(&mut j, &next).unwrap();
    assert_eq!(
        observe(&mut j, &n, Evidence::Manual(&d, boundary(1))),
        Err(ErrorCode::StaleGeneration)
    );
    assert_eq!(
        observe(&mut j, &next, Evidence::TerminalSuccess(&d)),
        Err(ErrorCode::PendingMismatch)
    );
    assert_eq!(epoch(&j), 1);
    assert_eq!(progress(&j.db, "s", 2).unwrap().unwrap().epoch.get(), 1);
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
}
#[test]
fn compact_marker_first_and_failed_outbox_commit_are_recoverable() {
    let (dir, cfg, mut j) = setup();
    let n = native(&j);
    let a = Fake::default();
    let d = submitted(&mut j, &a);
    assert_eq!(
        observe(&mut j, &n, Evidence::Manual(&d, boundary(1))),
        Ok(None)
    );
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
    drop(j);
    let mut j = Journal::open(
        &crate::unix::private_parent(&dir.path().join("db"), xmsg::client::current_uid()).unwrap(),
        &cfg,
    )
    .unwrap();
    j.db.execute_batch("CREATE TEMP TRIGGER fail_publish BEFORE INSERT ON context_markers BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert!(observe(&mut j, &n, Evidence::TerminalSuccess(&d)).is_err());
    assert_eq!(epoch(&j), 1);
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
    j.db.execute_batch("DROP TRIGGER fail_publish").unwrap();
    let marker = observe(&mut j, &n, Evidence::TerminalSuccess(&d))
        .unwrap()
        .unwrap();
    assert_eq!(marker.after, 2);
    j.db.execute("UPDATE context_markers SET retained=0", [])
        .unwrap();
    assert_eq!(
        lookup(&mut j, &actor(), "op"),
        Ok(Receipt::Completed((&marker).into()))
    );
    assert_eq!(a.writes.load(SeqCst), 1);
}

fn message(j: &Journal, position: i64) {
    let row = serde_json::json!({"native_event":{"event":"content","raw":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"visible"}}}}});
    j.db.execute(
        "INSERT INTO execution_events VALUES('s',1,?,?)",
        params![position, row.to_string()],
    )
    .unwrap();
    j.db.execute("UPDATE executions SET cursor=?", [position])
        .unwrap();
}
#[test]
fn compact_page_watch_resume_gap_and_revocation() {
    let (dir, mut cfg, mut j) = setup();
    let n = native(&j);
    let e = command("op").execution;
    message(&j, 1);
    let Batch::Rows(first) = page(&mut j, &actor(), &e, None, 1).unwrap() else {
        panic!()
    };
    let after = &first[0].checkpoint;
    assert_eq!(
        first[0].item,
        Item::Event(crate::protocol::LiveKind::Message, "visible".into())
    );
    let marker = observe(&mut j, &n, Evidence::Automatic(boundary(2)))
        .unwrap()
        .unwrap();
    // Lose all wake-ups and reconnect from the last applied message.
    drop(j);
    let mut j = Journal::open(
        &crate::unix::private_parent(&dir.path().join("db"), xmsg::client::current_uid()).unwrap(),
        &cfg,
    )
    .unwrap();
    message(&j, 3);
    let Batch::Rows(rows) = watch(&mut j, &actor(), &e, after, 10).unwrap() else {
        panic!()
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].item, Item::ContextCompacted(marker));
    assert_eq!(rows[1].item, first[0].item);
    assert_eq!(
        watch(&mut j, &actor(), &e, &rows[0].checkpoint, 10),
        Ok(Batch::Rows(vec![rows[1].clone()]))
    );
    assert_eq!(
        page(&mut j, &actor(), &e, Some(&rows[1].checkpoint), 10),
        Ok(Batch::Rows(vec![rows[0].clone(), first[0].clone()]))
    );
    assert_eq!(
        watch(&mut j, &actor(), &e, &rows[1].checkpoint, 10),
        Ok(Batch::Rows(vec![]))
    );
    j.db.execute("UPDATE context_markers SET retained=0", [])
        .unwrap();
    assert_eq!(watch(&mut j, &actor(), &e, after, 10), Ok(Batch::Gap));
    assert_eq!(page(&mut j, &actor(), &e, None, 10), Ok(Batch::Gap));
    cfg.grants.retain(|g| g.verb != Verb::Events);
    j.db.execute(
        "UPDATE configuration SET body=?",
        [serde_json::to_string(&cfg).unwrap()],
    )
    .unwrap();
    assert_eq!(
        page(&mut j, &actor(), &e, None, 10),
        Err(ErrorCode::GrantDenied)
    );
    assert_eq!(
        watch(&mut j, &actor(), &e, after, 10),
        Err(ErrorCode::GrantDenied)
    );
    assert_eq!(epoch(&j), 2);
}

#[test]
fn compact_unproven_order_is_a_gap_not_a_new_epoch() {
    let (_dir, _, mut j) = setup();
    let n = native(&j);
    let e = command("op").execution;
    message(&j, 1);
    let Batch::Rows(first) = page(&mut j, &actor(), &e, None, 1).unwrap() else {
        panic!()
    };
    assert_eq!(
        observe(&mut j, &n, Evidence::Automatic(boundary(3))),
        Err(ErrorCode::PendingMismatch)
    );
    assert_eq!(progress(&j.db, "s", 1), Ok(None));
    assert_eq!(
        watch(&mut j, &actor(), &e, &first[0].checkpoint, 10),
        Ok(Batch::Gap)
    );
    assert_eq!(page(&mut j, &actor(), &e, None, 10), Ok(Batch::Gap));
    assert_eq!(
        j.db.query_row("SELECT epoch FROM context_epochs", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn compact_reconnected_transport_cannot_settle_previous_submission() {
    let (_dir, _, mut j) = setup();
    let d = submitted(&mut j, &Fake::default());
    let first = native(&j);
    observe(&mut j, &first, Evidence::TerminalSuccess(&d)).unwrap();
    j.db.execute(
        "UPDATE native_bindings SET binding=json_set(binding,'$.transport_epoch','new')",
        [],
    )
    .unwrap();
    let next = native(&j);
    for source in [&first, &next] {
        assert_eq!(
            observe(&mut j, source, Evidence::Manual(&d, boundary(1))),
            Err(ErrorCode::PendingMismatch)
        );
    }
    assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
    assert_eq!(epoch(&j), 1);
}

// Test-only driver for the independent generated Sessions and History client.
pub(crate) fn serve() {
    use serde_json::json;
    use std::io::{BufRead, Write};
    let (dir, cfg, mut j) = setup();
    let manager = Fake {
        gated: true,
        ..Default::default()
    };
    let e = command("fixture").execution;
    message(&j, 1);
    let Batch::Rows(first) = page(&mut j, &actor(), &e, None, 1).unwrap() else {
        panic!()
    };
    let mut reviewed = None::<Review>;
    drop(j);
    let open = || {
        crate::control::ControlService::open(
            &dir.path().join("db"),
            unsafe { libc::geteuid() },
            cfg.clone(),
            crate::auth::ProvisionedCredentials::from_bytes(&[1; 32], &[2; 32]).unwrap(),
        )
        .unwrap()
        .fixture_attributed("worker")
        .fixture_time(NOW.now())
    };
    let mut service = open();
    let mut stream =
        std::os::unix::net::UnixStream::connect(std::env::var_os("XMSG_COMPACT_SOCKET").unwrap())
            .unwrap();
    for line in std::io::BufReader::new(stream.try_clone().unwrap()).lines() {
        let line = line.unwrap();
        let (actor, mut j) = service
            .compact_fixture_call(&stream, line.as_bytes())
            .unwrap();
        let q: serde_json::Value = serde_json::from_str(&line).unwrap();
        let out = match q["method"].as_str().unwrap() {
            "status" => {
                let source = native(&j);
                let observation = manager.observe(&source.identity).unwrap();
                let policy = manager.policy(&actor, &source.identity).unwrap();
                drop(j);
                let request = lifecycle(
                    &format!("status-{}", service.fixture_call_count()),
                    Action::Status(crate::protocol::ReadArgs {
                        max_events: 1,
                        max_text_bytes: 1024,
                    }),
                );
                let report = service
                    .lifecycle(crate::unix::peer(&stream).unwrap(), request, NOW.now())
                    .unwrap()
                    .status
                    .unwrap();
                json!({"context":report.context,"revision":observation.revision,"idle":observation.idle,"gated":policy.gated})
            }
            "prepare" => {
                let mut cmd = command(q["id"].as_str().unwrap());
                cmd.epoch = q["epoch"].as_u64().unwrap();
                cmd.revision = serde_json::from_value(q["revision"].clone()).unwrap();
                let Ok(Receipt::Prepared(r)) = prepare(&mut j, &actor, cmd, &manager, &NOW) else {
                    writeln!(stream, "null").unwrap();
                    continue;
                };
                let r = *r;
                let output = json!({"intent":r.digest().unwrap(),"expires":r.expires});
                reviewed = Some(r);
                output
            }
            "human" => {
                decide(
                    &mut j,
                    q["intent"].as_str().unwrap(),
                    &APPROVAL_CHANNEL_DECIDER,
                    true,
                    &NOW,
                )
                .unwrap();
                json!(true)
            }
            "commit" => {
                let r = reviewed.as_ref().unwrap();
                let d = r.digest().unwrap();
                assert_eq!(q["intent"], d);
                assert_eq!(q["id"], r.command.op);
                match commit(&mut j, &actor, r, &manager, &NOW) {
                    Err(ErrorCode::ApprovalChannelRequired) => json!("pending"),
                    Ok(Receipt::Unknown) => {
                        json!("lost")
                    }
                    other => panic!("{other:?}"),
                }
            }
            "provider" => {
                let r = reviewed.as_ref().unwrap();
                let d = r.digest().unwrap();
                assert_eq!(manager.writes.load(SeqCst), 1);
                assert_eq!(lookup(&mut j, &actor, &r.command.op), Ok(Receipt::Unknown));
                let n = native(&j);
                observe(&mut j, &n, Evidence::TerminalSuccess(&d)).unwrap();
                observe(&mut j, &n, Evidence::Manual(&d, boundary(2))).unwrap();
                manager.epoch.fetch_add(1, SeqCst);
                drop(j);
                drop(service);
                service = open();
                json!(true)
            }
            "lookup" => {
                let Receipt::Completed(c) =
                    lookup(&mut j, &actor, q["id"].as_str().unwrap()).unwrap()
                else {
                    panic!()
                };
                json!({"marker_id":c.marker_id,"before":c.before,"after":c.after,"time":c.at_ms,"writes":manager.writes.load(SeqCst)})
            }
            "watch" | "page" => {
                let batch = if q["method"] == "watch" {
                    watch(&mut j, &actor, &e, &first[0].checkpoint, 1)
                } else {
                    page(&mut j, &actor, &e, None, 1)
                };
                let Batch::Rows(rows) = batch.unwrap() else {
                    panic!()
                };
                let Item::ContextCompacted(marker) = &rows[0].item else {
                    panic!()
                };
                json!(marker)
            }
            _ => panic!("unknown fixture operation"),
        };

        writeln!(stream, "{out}").unwrap();
    }
}

use crate::multiplexer::compact_mock::{Peer, Script};
use serde_json::json;
struct MockCodex {
    peer: Peer,
    busy: std::cell::Cell<bool>,
}
impl Manager for MockCodex {
    fn policy(
        &self,
        _: &TrustedPrincipal,
        _: &crate::execution::ExecutionIdentity,
    ) -> Result<Policy> {
        Ok(Policy {
            gated: true,
            lease_until_ms: 120000,
        })
    }
    fn observe(&self, _: &crate::execution::ExecutionIdentity) -> Result<Observation> {
        Ok(Observation {
            revision: vec![1],
            epoch: 1,
            idle: !self.busy.get(),
        })
    }
    fn submit(&self, _: &Review) {
        self.peer.submit()
    }
}

#[test]
fn compact_codex_mock_requires_owned_item_and_terminal_turn() {
    for script in [
        Script::Busy,
        Script::Delayed,
        Script::RealObserved,
        Script::AckOnly,
        Script::NoMarker,
        Script::NonCompactionTurn,
        Script::Automatic,
        Script::LostAck,
        Script::DropAfterItem,
        Script::Interrupted,
        Script::OtherThread,
        Script::WrongItem,
        Script::WrongTerminalItem,
        Script::ReversedTime,
    ] {
        let (dir, cfg, mut j) = setup();
        let manager = MockCodex {
            peer: Peer::new(script),
            busy: std::cell::Cell::new(false),
        };
        let Receipt::Prepared(r) =
            prepare(&mut j, &actor(), command("op"), &manager, &NOW).unwrap()
        else {
            panic!()
        };
        let digest = r.digest().unwrap();
        decide(&mut j, &digest, &APPROVAL_CHANNEL_DECIDER, true, &NOW).unwrap();
        if script == Script::Busy {
            let started = manager.peer.read().unwrap();
            assert_eq!(started["method"], "turn/started");
            manager
                .busy
                .set(started["params"]["turn"]["status"] == "inProgress");
            assert_eq!(
                commit(&mut j, &actor(), &r, &manager, &NOW),
                Err(ErrorCode::AlreadyRunning)
            );
            assert_eq!(manager.peer.finish().0, 0);
            assert_eq!(epoch(&j), 1);
            continue;
        }
        assert_eq!(
            commit(&mut j, &actor(), &r, &manager, &NOW),
            Ok(Receipt::Unknown)
        );
        let ack = manager.peer.read();
        let mut frames = Vec::new();
        if script == Script::LostAck {
            assert!(ack.is_none());
        } else {
            assert_eq!(ack, Some(json!({"id":3,"result":{}})));
            let n = native(&j);
            observe(&mut j, &n, Evidence::Acknowledged).unwrap();
            assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
            assert_eq!(epoch(&j), 1);
            manager.peer.release();
            let cap = match script {
                Script::RealObserved => 8,
                _ => 4,
            };
            while let Some(frame) = manager.peer.read() {
                frames.push(frame);
                assert!(frames.len() <= cap);
            }
        }
        let (writes, recovered) = manager.peer.finish();
        assert_eq!(writes, 1);
        if matches!(script, Script::LostAck | Script::DropAfterItem) {
            drop(j);
            let local =
                crate::unix::private_parent(&dir.path().join("db"), xmsg::client::current_uid())
                    .unwrap();
            j = Journal::open(&local, &cfg).unwrap();
            assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
            if script == Script::LostAck {
                frames = recovered
            }
        }
        assert_eq!(
            frames.len(),
            match script {
                Script::AckOnly => 0,
                Script::NoMarker => 2,
                Script::DropAfterItem => 3,
                Script::RealObserved => 8,
                _ => 4,
            }
        );
        let n = native(&j);
        assert_eq!(
            history::observe_codex(&mut j, &n, &digest, None, 1, &frames),
            Ok(None)
        );
        let marker = history::observe_codex(&mut j, &n, &digest, Some("t2"), 1, &frames).unwrap();
        assert_eq!(
            marker.is_some(),
            matches!(
                script,
                Script::Delayed | Script::RealObserved | Script::LostAck
            ),
            "{script:?}"
        );
        if let Some(marker) = marker {
            assert_eq!(
                history::observe_codex(&mut j, &n, &digest, Some("t2"), 1, &frames),
                Ok(Some(marker.clone()))
            );
            assert_eq!(
                lookup(&mut j, &actor(), "op"),
                Ok(Receipt::Completed((&marker).into()))
            );
            assert_eq!(epoch(&j), 2);
            assert_eq!(
                j.db.query_row("SELECT count(*) FROM context_markers", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                1
            );
        } else {
            assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Unknown));
            assert_eq!(epoch(&j), 1);
        }
    }
}

#[test]
fn compact_codex_first_pass_submitted_capability_and_thread_read() {
    use xmsg::client::session_controls::{CompactReadiness, CompactUnsupportedKind};

    let (dir, mut cfg, mut j) = setup();
    // 1. Default-OFF switch and typed capability discovery.
    assert!(!cfg.compact_codex_enabled);
    let disabled = discover_codex_capability(&cfg, true, true, true, true, true, vec![1]);
    assert!(!disabled.supported);
    assert_eq!(
        disabled.unsupported_reason,
        Some(CompactUnsupportedKind::DisabledByConfig)
    );
    cfg.compact_codex_enabled = true;
    let not_managed = discover_codex_capability(&cfg, false, true, true, true, true, vec![1]);
    assert!(!not_managed.supported);
    assert_eq!(
        not_managed.unsupported_reason,
        Some(CompactUnsupportedKind::NotManaged)
    );
    let not_adv = discover_codex_capability(&cfg, true, true, false, true, true, vec![1]);
    assert!(!not_adv.supported);
    assert_eq!(
        not_adv.unsupported_reason,
        Some(CompactUnsupportedKind::MethodNotAdvertised)
    );
    let ready = discover_codex_capability(&cfg, true, true, true, true, true, vec![1]);
    assert!(ready.supported);
    assert_eq!(ready.readiness, CompactReadiness::Idle);
    assert_eq!(ready.unsupported_reason, None);

    // 2. Ack -> SUBMITTED (epoch stays 1), then RealObserved -> COMPLETED (epoch advances 1 -> 2).
    let manager = MockCodex {
        peer: Peer::new(Script::RealObserved),
        busy: std::cell::Cell::new(false),
    };
    let Receipt::Prepared(r) =
        prepare(&mut j, &actor(), command("op-sub"), &manager, &NOW).unwrap()
    else {
        panic!()
    };
    let digest = r.digest().unwrap();
    decide(&mut j, &digest, &APPROVAL_CHANNEL_DECIDER, true, &NOW).unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &r, &manager, &NOW),
        Ok(Receipt::Unknown)
    );
    let ack = manager.peer.read();
    assert_eq!(ack, Some(json!({"id":3,"result":{}})));
    assert_eq!(
        acknowledge_submitted(&mut j, &actor(), "op-sub", "thread", 100000).unwrap(),
        Receipt::Submitted {
            thread_id: "thread".into(),
            ack_at_ms: 100000
        }
    );
    assert_eq!(epoch(&j), 1);
    manager.peer.release();
    let mut frames = Vec::new();
    while let Some(frame) = manager.peer.read() {
        frames.push(frame);
    }
    assert_eq!(manager.peer.finish().0, 1);
    let n = native(&j);
    let marker = history::observe_codex(&mut j, &n, &digest, Some("t2"), 1, &frames)
        .unwrap()
        .expect("real observed contextCompaction turn completes");
    assert_eq!(
        lookup(&mut j, &actor(), "op-sub"),
        Ok(Receipt::Completed((&marker).into()))
    );
    assert_eq!(epoch(&j), 2);

    // 3. Reconcile LostAck via thread/read includeTurns=true without resubmitting.
    let (_dir2, _cfg2, mut j2) = setup();
    let manager2 = MockCodex {
        peer: Peer::new(Script::LostAck),
        busy: std::cell::Cell::new(false),
    };
    let Receipt::Prepared(r2) =
        prepare(&mut j2, &actor(), command("op-read"), &manager2, &NOW).unwrap()
    else {
        panic!()
    };
    let digest2 = r2.digest().unwrap();
    decide(&mut j2, &digest2, &APPROVAL_CHANNEL_DECIDER, true, &NOW).unwrap();
    assert_eq!(
        commit(&mut j2, &actor(), &r2, &manager2, &NOW),
        Ok(Receipt::Unknown)
    );
    assert!(manager2.peer.read().is_none());
    assert_eq!(manager2.peer.finish().0, 1);
    assert_eq!(lookup(&mut j2, &actor(), "op-read"), Ok(Receipt::Unknown));
    let n2 = native(&j2);
    let thread_read = json!({
        "id": 5,
        "result": {
            "thread": {
                "id": "thread",
                "status": {"type": "idle"},
                "turns": [
                    {"id": "t2", "status": "completed", "items": [{"id": "i2", "type": "contextCompaction"}]}
                ]
            }
        }
    });
    let marker2 = history::observe_codex_thread_read(
        &mut j2,
        &n2,
        &digest2,
        Some("t2"),
        1,
        100003,
        &thread_read,
    )
    .unwrap()
    .expect("thread/read settles LostAck");
    assert_eq!(
        lookup(&mut j2, &actor(), "op-read"),
        Ok(Receipt::Completed((&marker2).into()))
    );
    assert_eq!(epoch(&j2), 2);
    drop(dir);
}

#[test]
fn codex_thread_token_usage_recorded_and_invalidated_across_compaction_epoch() {
    use xmsg::client::session_controls::{OccupancySupport, WindowBasis};
    let (_dir, _cfg, mut j) = setup();
    let n = native(&j);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let frame = serde_json::json!({
        "method": "thread/tokenUsage/updated",
        "params": {
            "threadId": n.native_session_id,
            "turnId": "t-occ",
            "tokenUsage": {
                "total": {"inputTokens": 500000, "outputTokens": 50000},
                "last": {"totalTokens": 52000},
                "modelContextWindow": 200000
            }
        }
    });
    assert!(history::record_codex_thread_token_usage(&mut j, &n, &frame, now_ms, now_ms).unwrap());
    let p1 = history::progress(&j.db, "s", 1).unwrap().unwrap();
    let occ1 = p1.occupancy.unwrap();
    assert_eq!(occ1.support, OccupancySupport::Supported);
    assert_eq!(occ1.basis, WindowBasis::Advertised);
    assert!((occ1.used_ratio.unwrap() - 0.26).abs() < 1e-9);
    assert_eq!(occ1.native_basis, WindowBasis::CodexNativeBaseline);
    assert_eq!(occ1.context_epoch, Some(1));

    // Compaction advances epoch to 2 -> prior-epoch occupancy is invalidated to UnavailableYet.
    let _ = history::observe(
        &mut j,
        &n,
        history::Evidence::Automatic(history::Boundary {
            native_id: "c-occ".into(),
            position: 1,
            at_ms: now_ms,
        }),
    )
    .unwrap();
    let p2 = history::progress(&j.db, "s", 1).unwrap().unwrap();
    assert_eq!(p2.epoch.get(), 2);
    let occ2 = p2.occupancy.unwrap();
    assert_eq!(occ2.support, OccupancySupport::UnavailableYet);
    assert_eq!(occ2.used_ratio, None);
}

#[path = "../tests/support/claude_compact.rs"]
mod claude_compact;
use claude_compact::{ClaudePeer, ClaudeScript};

struct MockClaude;

impl Manager for MockClaude {
    fn policy(
        &self,
        _: &TrustedPrincipal,
        _: &crate::execution::ExecutionIdentity,
    ) -> Result<Policy> {
        Ok(Policy {
            gated: true,
            lease_until_ms: 999999,
        })
    }
    fn observe(&self, _: &crate::execution::ExecutionIdentity) -> Result<Observation> {
        Ok(Observation {
            revision: vec![1],
            epoch: 1,
            idle: true,
        })
    }
    fn submit(&self, _: &Review) {}
}

#[test]
fn compact_claude_acp_mock_requires_manual_boundary_and_advertised_command() {
    use crate::{
        acp::{Adapter, Command, Driver, Error as AcpError, Event as AcpEvent},
        capability::HarnessPin,
        framing::Frame,
        protocol::Harness,
    };
    use xmsg::client::session_controls::{CompactReadiness, CompactUnsupportedKind};

    let (_dir0, mut cfg0, _) = setup();
    assert!(!cfg0.compact_claude_enabled);
    assert_eq!(
        discover_claude_capability(&cfg0, true, true, true, true, true, vec![1]).unsupported_reason,
        Some(CompactUnsupportedKind::DisabledByConfig)
    );
    cfg0.compact_claude_enabled = true;
    assert_eq!(
        discover_claude_capability(&cfg0, false, true, true, true, true, vec![1])
            .unsupported_reason,
        Some(CompactUnsupportedKind::NotManaged)
    );
    assert_eq!(
        discover_claude_capability(&cfg0, true, false, true, true, true, vec![1])
            .unsupported_reason,
        Some(CompactUnsupportedKind::NoControl)
    );
    assert_eq!(
        discover_claude_capability(&cfg0, true, true, false, true, true, vec![1])
            .unsupported_reason,
        Some(CompactUnsupportedKind::MethodNotAdvertised)
    );
    let ready = discover_claude_capability(&cfg0, true, true, true, true, true, vec![1]);
    assert!(ready.supported);
    assert_eq!(ready.readiness, CompactReadiness::Idle);

    let pin = HarnessPin {
        id: "claude-acp-0.108.0".into(),
        harness: Harness::Claude,
        adapter: "claude-agent-acp".into(),
        adapter_version: "0.108.0".into(),
        runtime_version: "2.1.327".into(),
        protocol_version: 1,
        source_revision: Some("a6ba98ff3cf065d681abfe21042a8ce7ee292a09".into()),
    };

    for script in [
        ClaudeScript::ManualBoundary,
        ClaudeScript::NoopSuccess,
        ClaudeScript::AutoBoundary,
        ClaudeScript::OtherSessionBoundary,
        ClaudeScript::CompactNotAdvertised,
        ClaudeScript::LostResponse,
    ] {
        let (_dir, _cfg, mut j) = setup();
        let peer = ClaudePeer::new(script);
        let mut driver = Driver::new(Adapter::for_pin(&pin).unwrap());

        let step = |driver: &mut Driver, cmd: Command| -> Vec<AcpEvent> {
            let frame = driver.begin(cmd).unwrap();
            peer.send_frame(&frame);
            let raw = peer.read().unwrap();
            let frame: Frame = serde_json::from_value(raw).unwrap();
            driver.observe(frame).unwrap()
        };

        step(
            &mut driver,
            Command::Initialize {
                client_name: "xmsg-test".into(),
            },
        );
        step(
            &mut driver,
            Command::NewSession {
                cwd: "/tmp".into(),
                mcp_servers: vec![],
            },
        );
        // Consume available_commands_update emitted right after session/new.
        let avail_raw = peer.read().unwrap();
        let avail_frame: Frame = serde_json::from_value(avail_raw).unwrap();
        driver.observe(avail_frame).unwrap();

        step(
            &mut driver,
            Command::SetModel {
                native_session_id: "thread".into(),
                model_id: "sonnet".into(),
            },
        );
        step(
            &mut driver,
            Command::SetMode {
                native_session_id: "thread".into(),
                mode_id: "default".into(),
            },
        );
        let mode_raw = peer.read().unwrap();
        driver
            .observe(serde_json::from_value(mode_raw).unwrap())
            .unwrap();

        if script == ClaudeScript::CompactNotAdvertised {
            assert!(!driver.compact_advertised());
            assert_eq!(
                driver.begin(Command::Compact {
                    native_session_id: "thread".into(),
                    turn_id: "compact-turn-1".into(),
                }),
                Err(AcpError::Unsupported)
            );
            assert_eq!(peer.finish(), 0);
            continue;
        }
        assert!(driver.compact_advertised());

        let Receipt::Prepared(r) =
            prepare(&mut j, &actor(), command("op-claude"), &MockClaude, &NOW).unwrap()
        else {
            panic!()
        };
        let digest = r.digest().unwrap();
        decide(&mut j, &digest, &APPROVAL_CHANNEL_DECIDER, true, &NOW).unwrap();
        assert_eq!(
            commit(&mut j, &actor(), &r, &MockClaude, &NOW),
            Ok(Receipt::Unknown)
        );

        let prompt_frame = driver
            .begin(Command::Compact {
                native_session_id: "thread".into(),
                turn_id: "compact-turn-1".into(),
            })
            .unwrap();
        peer.send_frame(&prompt_frame);
        // ACP emits no user echo for /compact; SUBMITTED is recorded on prompt acceptance.
        assert_eq!(
            acknowledge_submitted(&mut j, &actor(), "op-claude", "thread", 100005).unwrap(),
            Receipt::Submitted {
                thread_id: "thread".into(),
                ack_at_ms: 100005
            }
        );
        assert_eq!(epoch(&j), 1);

        let mut frames = Vec::new();
        while let Some(raw) = peer.read() {
            frames.push(raw.clone());
            let is_prompt_reply = raw.get("id").is_some() && raw.get("result").is_some();
            let frame: Frame = serde_json::from_value(raw).unwrap();
            driver.observe(frame).unwrap();
            if is_prompt_reply {
                break;
            }
        }
        assert_eq!(peer.finish(), 1);

        if script == ClaudeScript::LostResponse {
            assert!(frames.is_empty());
            let n = native(&j);
            assert_eq!(
                history::observe_claude(&mut j, &n, &digest, 1, 100010, &frames).unwrap(),
                None
            );
            assert_eq!(
                lookup(&mut j, &actor(), "op-claude"),
                Ok(Receipt::Submitted {
                    thread_id: "thread".into(),
                    ack_at_ms: 100005
                })
            );
            assert_eq!(epoch(&j), 1);
            continue;
        }

        let n = native(&j);
        let marker = history::observe_claude(&mut j, &n, &digest, 1, 100010, &frames).unwrap();
        let should_complete = script == ClaudeScript::ManualBoundary;
        assert_eq!(marker.is_some(), should_complete, "{script:?}");
        if let Some(marker) = marker {
            assert_eq!(
                history::claude_acp_post_tokens(&frames, "thread"),
                Some(4200)
            );
            assert_eq!(
                lookup(&mut j, &actor(), "op-claude"),
                Ok(Receipt::Completed((&marker).into()))
            );
            assert_eq!(epoch(&j), 2);
            assert_eq!(
                j.db.query_row("SELECT count(*) FROM context_markers", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                1
            );
        } else {
            assert_eq!(history::claude_acp_post_tokens(&frames, "thread"), None);
            assert_eq!(
                lookup(&mut j, &actor(), "op-claude"),
                Ok(Receipt::Submitted {
                    thread_id: "thread".into(),
                    ack_at_ms: 100005
                })
            );
            assert_eq!(epoch(&j), 1);
        }
    }
}

#[test]
fn claude_acp_compact_boundary_joins_split_updates_of_one_tool_call() {
    let update = |id: &str, body: serde_json::Value| {
        let mut update = serde_json::json!({
            "_meta": {"claudeCode": {"toolName": "compact"}},
            "sessionUpdate": "tool_call_update",
            "toolCallId": id,
        });
        update
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "thread", "update": update},
        })
    };
    let output = |trigger: &str| {
        serde_json::json!({"rawOutput": {
            "durationMs": 7197, "postTokens": 10924, "preTokens": 37143, "trigger": trigger,
        }})
    };
    let status = |status: &str| serde_json::json!({ "status": status });
    let boundary =
        |frames: &[serde_json::Value]| history::claude_acp_compact_boundary(frames, "thread");

    // The order and shape claude-agent-acp 0.108.0 sends for a manual /compact.
    let live = [
        update("c1", status("in_progress")),
        update("c1", status("completed")),
        update("c1", output("manual")),
    ];
    assert_eq!(boundary(&live), Some(("c1".into(), None, Some(10924))));
    assert_eq!(boundary(&live[..2]), None, "no output yet");
    assert_eq!(
        boundary(&[
            update("c1", output("manual")),
            update("c1", status("completed"))
        ]),
        Some(("c1".into(), None, Some(10924)))
    );
    for refused in [
        [
            update("c1", status("completed")),
            update("c2", output("manual")),
        ],
        [
            update("c1", status("completed")),
            update("c1", output("auto")),
        ],
        [
            update("c1", status("failed")),
            update("c1", output("manual")),
        ],
        [
            update("c1", status("in_progress")),
            update("c1", output("manual")),
        ],
    ] {
        assert_eq!(boundary(&refused), None, "{refused:?}");
    }
    assert_eq!(history::claude_acp_compact_boundary(&live, "other"), None);
}

#[test]
fn compact_claude_acp_requires_latest_generation_command_inventory() {
    let (_dir, _cfg, j) = setup();
    let insert = |gen_id: i64, cursor: i64, sid: &str, cmds: &[&str]| {
        let list: Vec<serde_json::Value> = cmds
            .iter()
            .map(|name| serde_json::json!({"name": name}))
            .collect();
        let ev = serde_json::json!({
            "observed_at": 1,
            "transport_epoch": "e",
            "native_event": {
                "event": "unknown_notification",
                "method": "session/update",
                "raw": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "available_commands_update",
                        "availableCommands": list
                    }
                }
            }
        });
        j.db.execute(
            "INSERT INTO execution_events(session_id,generation,cursor,event) VALUES('s',?1,?2,?3)",
            rusqlite::params![gen_id, cursor, ev.to_string()],
        )
        .unwrap();
    };
    // Stale previous generation (gen 1) must not advertise for gen 2.
    insert(1, 1, "thread", &["help", "compact"]);
    assert!(!claude_compact_advertised(&j.db, "s", 2, "thread"));

    // Latest inventory in gen 2 without "compact" supersedes earlier one with "compact".
    insert(2, 1, "thread", &["help", "compact"]);
    assert!(claude_compact_advertised(&j.db, "s", 2, "thread"));
    insert(2, 2, "thread", &["help"]);
    assert!(!claude_compact_advertised(&j.db, "s", 2, "thread"));

    // Wrong native_session_id must not advertise.
    insert(2, 3, "other-session", &["help", "compact"]);
    assert!(!claude_compact_advertised(&j.db, "s", 2, "thread"));

    // Latest inventory for matching generation & native_session_id with "compact" advertises.
    insert(2, 4, "thread", &["help", "compact"]);
    assert!(claude_compact_advertised(&j.db, "s", 2, "thread"));
}

#[test]
fn claude_admit_new_narrows_verbs_during_and_after_compact() {
    use crate::auth::{Grant, GrantTarget};
    use crate::protocol::{ControlRequest, Verb};
    let (_dir, mut cfg, mut j) = setup();
    cfg.compact_claude_enabled = true;
    for verb in [
        Verb::Send,
        Verb::Steer,
        Verb::Interrupt,
        Verb::Resume,
        Verb::Replace,
    ] {
        cfg.grants.push(Grant {
            principal: actor().id().into(),
            verb,
            target: GrantTarget::NodeSessions {},
        });
    }
    let resolved = serde_json::json!({
        "harness": "claude",
        "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"},
        "environment": {"id": "e", "executor": "local", "host": "local", "project": "p", "profile": "safe", "backend": "headless"},
        "profile": {"mode": "safe", "owner_selection_required": false, "protections": {"hard_denials": {"state": "unknown", "reason": "t"}, "approval_checkpoints": {"state": "unknown", "reason": "t"}}},
        "qualification": {"pin_id": "claude-acp-v1", "adapter_version": "0.108.0", "runtime_version": "2.1.327", "protocol_version": 1, "profile": "safe", "native_mode": "default", "review_mode": "approval_channel_only", "protocol_schema": "acp-v1", "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"}, "effective_config_digest": "0".repeat(64)},
        "workspace": {"repo_identity": "repo", "base_revision": "0".repeat(40), "destination_selector": "owned", "context_refs": [], "patch_ref": null},
        "required_capabilities": [],
        "budget": {"worker_slots": 1, "reviewer_slots": 0, "max_wall_ms": 60000, "max_content_bytes": 1024, "max_prompt_turns": 4}
    });
    j.db.execute(
        "INSERT OR REPLACE INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'actor','req-d','\"dispatch\"','{}',1,'{}',?1,'s')",
        rusqlite::params![resolved.to_string()],
    )
    .unwrap();
    let r = review(&mut j, &Fake::default(), "op-narrow");
    commit(&mut j, &actor(), &r, &Fake::default(), &NOW).unwrap();
    let make_req = |rid: &str, verb: &str, args: serde_json::Value| -> ControlRequest {
        let target = if matches!(verb, "steer" | "interrupt") {
            serde_json::json!({"kind": "turn", "session_id": "s", "generation": 1, "turn_id": "compact-abc"})
        } else {
            serde_json::json!({"kind": "execution", "session_id": "s", "generation": 1})
        };
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "request_id": rid,
            "target": target,
            "verb": verb,
            "args": args,
            "deadline": null
        }))
        .unwrap()
    };
    let verbs = || -> Vec<(&'static str, serde_json::Value)> {
        vec![
            ("send", serde_json::json!({"text": "hi"})),
            ("steer", serde_json::json!({"text": "steer"})),
            ("interrupt", serde_json::json!({})),
            ("resume", serde_json::json!({"kind": "reconnect"})),
            ("replace", serde_json::json!({"reason": "operator"})),
        ]
    };
    // State 1: compact- turn active -> only Send may be admitted; others hit AlreadyRunning.
    j.db.execute(
        "UPDATE sessions SET active_turn='compact-abc' WHERE id='s' AND generation=1",
        [],
    )
    .unwrap();
    for (idx, (verb, args)) in verbs().into_iter().enumerate() {
        let tx = j.db.transaction().unwrap();
        let res = crate::journal::admit_new(
            &tx,
            &cfg,
            actor().id(),
            &make_req(&format!("r-act-{idx}"), verb, args),
            NOW.now(),
            true,
            true,
        );
        if verb == "send" {
            assert_ne!(res.err(), Some(ErrorCode::AlreadyRunning));
        } else {
            assert_eq!(
                res.err(),
                Some(ErrorCode::AlreadyRunning),
                "{verb} during active compact"
            );
        }
    }
    // State 2: compact turn ended with outcome Unknown -> all 5 verbs pass require_available.
    j.db.execute(
        "UPDATE sessions SET active_turn=NULL WHERE id='s' AND generation=1",
        [],
    )
    .unwrap();
    for (idx, (verb, args)) in verbs().into_iter().enumerate() {
        let tx = j.db.transaction().unwrap();
        let res = crate::journal::admit_new(
            &tx,
            &cfg,
            actor().id(),
            &make_req(&format!("r-unk-{idx}"), verb, args),
            NOW.now(),
            true,
            true,
        );
        assert_ne!(
            res.err(),
            Some(ErrorCode::AlreadyRunning),
            "{verb} after unknown"
        );
    }
    // Switch off -> Send is refused by require_available.
    cfg.compact_claude_enabled = false;
    let tx = j.db.transaction().unwrap();
    let res = crate::journal::admit_new(
        &tx,
        &cfg,
        actor().id(),
        &make_req("r-off", "send", serde_json::json!({"text": "hi"})),
        NOW.now(),
        true,
        true,
    );
    assert_eq!(res.err(), Some(ErrorCode::AlreadyRunning));
}

#[test]
fn claude_observe_retry_safe_when_journal_busy_between_two_observe_calls() {
    let (_dir, _cfg, mut j) = setup();
    let r = review(&mut j, &Fake::default(), "op-retry");
    let digest = r.digest().unwrap();
    commit(&mut j, &actor(), &r, &Fake::default(), &NOW).unwrap();
    acknowledge_submitted(&mut j, &actor(), "op-retry", "thread", 100005).unwrap();
    let n = native(&j);
    // Simulate TerminalSuccess committing before a JournalBusy interrupts Evidence::Manual.
    assert_eq!(
        history::observe(&mut j, &n, history::Evidence::TerminalSuccess(&digest)).unwrap(),
        None
    );
    let frames = vec![
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "thread",
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": "compact-retry-1",
                    "status": "completed",
                    "rawOutput": {"trigger": "manual", "postTokens": 4200},
                    "_meta": {"claudeCode": {"toolName": "compact"}}
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {"stopReason": "end_turn"}
        }),
    ];
    let marker = history::observe_claude(&mut j, &n, &digest, 1, 100010, &frames)
        .unwrap()
        .expect("retry after TerminalSuccess should complete");
    assert_eq!(epoch(&j), 2);
    assert_eq!(
        lookup(&mut j, &actor(), "op-retry"),
        Ok(Receipt::Completed((&marker).into()))
    );
}

#[test]
fn rv2_role_handover_between_reserve_and_final_transaction() {
    for (label, moved, unlisted) in [
        ("control", false, false),
        ("handover", true, false),
        ("unlisted", false, true),
    ] {
        let (_dir, _cfg, mut j) = setup();
        let a = Fake {
            gated: true,
            ..Fake::default()
        };
        let r = review(&mut j, &a, "op");
        j.db.execute(
            "UPDATE configuration SET body=json_set(body,'$.approval',json('{\"approvers\":[{\"kind\":\"role\",\"name\":\"o\"}],\"notify\":[]}'))",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO role_holders(role,session_address,epoch,updated_at) VALUES('o','a@n',1,0)",
            [],
        )
        .unwrap();
        let auth = serde_json::to_string(&DecisionAuthority::Role {
            door: DecisionDoor::ApprovalChannel,
            role: "o".into(),
            session: "a@n".into(),
            epoch: 1,
        })
        .unwrap();
        j.db.execute(
            "INSERT INTO compact_decisions(digest,allowed,consumed,decided_ms,authority) VALUES(?1,1,0,100000,?2)",
            params![r.digest().unwrap(), auth],
        )
        .unwrap();
        let _res = reserve(&mut j, &actor(), &r, &a, &NOW).unwrap();
        if moved {
            j.db.execute("UPDATE role_holders SET session_address='b@n',epoch=2", [])
                .unwrap();
        }
        if unlisted {
            j.db.execute(
                "UPDATE configuration SET body=json_set(body,'$.approval',json('{\"approvers\":[{\"kind\":\"operator\"}],\"notify\":[]}'))",
                [],
            )
            .unwrap();
        }
        let bar = barrier(&mut j, &actor(), &r, &a, &NOW);
        assert_eq!(bar.is_ok(), !moved && !unlisted, "{label}: {bar:?}");
    }
}
