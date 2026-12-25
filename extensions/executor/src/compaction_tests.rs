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
            epoch: self.epoch.load(SeqCst) as u64,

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
        epoch: 0,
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
            Verb::Stop,
            Verb::Replace,
            Verb::Send,
        ]
        .into_iter()
        .map(|v| grant(v, "s", 1))
        .collect(),
    );
    let j = Journal::open(&dir.path().join("db"), &cfg).unwrap();
    j.db.execute_batch(r#"INSERT INTO sessions VALUES('s','team',1,NULL,'running','safe');
 INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state) VALUES('s',1,1,'{"session_id":"s","generation":1,"launch_nonce":"nonce","policy_revision":1,"protocol_version":2,"build_version":"fixture"}','fixture','running');"#).unwrap();
    (dir, cfg, j)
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
        match stage {
            0 => assert_eq!(reserve(&mut j, &actor(), &r, &a, &NOW), Ok(None)),
            1 => {
                reserve(&mut j, &actor(), &r, &a, &NOW).unwrap();
                barrier(&mut j, &actor(), &r, &a, &NOW).unwrap();
            }
            _ => {
                assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW), Ok(Receipt::Unknown));
                assert_eq!(
                    reconcile(&mut j, &r, &r.identity, "unrelated"),
                    Err(ErrorCode::PendingMismatch)
                );
                if stage == 3 {
                    reconcile(&mut j, &r, &r.identity, &r.digest().unwrap()).unwrap();
                }
            }
        }
        drop(j);
        let mut j = Journal::open(&dir.path().join("db"), &cfg).unwrap();
        let expected = match stage {
            0 => Receipt::NotWritten,
            3 => Receipt::Completed,
            _ => Receipt::Unknown,
        };
        for _ in 0..3 {
            assert_eq!(lookup(&mut j, &actor(), "op").unwrap(), expected);
            assert_eq!(commit(&mut j, &actor(), &r, &a, &NOW).unwrap(), expected);
        }
        if stage == 2 {
            reconcile(&mut j, &r, &r.identity, &r.digest().unwrap()).unwrap();
            assert_eq!(lookup(&mut j, &actor(), "op"), Ok(Receipt::Completed));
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
    reconcile(&mut j, &r, &r.identity, &r.digest().unwrap()).unwrap();
    assert_eq!(
        commit(&mut j, &actor(), &second, &a, &NOW),
        Err(ErrorCode::RequestConflict)
    );
    assert_eq!(a.writes.load(SeqCst), 1);
    a.epoch.store(1, SeqCst);
    let mut next = command("next");
    next.epoch = 1;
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
