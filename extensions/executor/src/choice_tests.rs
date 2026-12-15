use super::*;
use crate::{
    auth::{Grant, GrantTarget, ProvisionedCredentials},
    control::{ControlReply, ControlService},
    framing::{Frame, Request, Success},
    lifecycle::tests::{fixture_with_control, peer, queue, submit, submit_at, Fixture, EPOCH},
    protocol::{ChooseArgs, EmptyArgs, Verb},
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const CLAUDE: &str =
    include_str!("../fixtures/conformance/claude-acp-0.108.0-ask-user-question.json");
const CODEX: &str = include_str!("../fixtures/conformance/codex-acp-2.7.0-request-user-input.json");

fn case(fixtures: &str, name: &str) -> Value {
    let mut params = serde_json::from_str::<Value>(fixtures).unwrap()["cases"][name].clone();
    assert!(params.is_object(), "missing fixture case {name}");
    params["sessionId"] = json!("native");
    params
}
fn elicit(id: i64, params: Value) -> Frame {
    Frame::Request(Request {
        jsonrpc: "2.0".into(),
        id: RequestId::Number(id),
        method: "elicitation/create".into(),
        params: Some(params),
    })
}
fn native(f: &Fixture) -> NativeBinding {
    crate::lifecycle::binding(&f.service.journal.lock().unwrap().db, "session-1", 1).unwrap()
}
/// The standard lifecycle fixture with the profile flag and a `choose` grant as given, and one
/// prompt (`turn-2`) live.
fn choice_fixture(flag: bool, grant: bool) -> Fixture {
    let mut f = fixture_with_control(false, i64::MAX, Some(16), None, None, &mut |control| {
        control.profiles[0].typed_choices = flag;
        if grant {
            control.grants.push(Grant {
                principal: "worker".into(),
                verb: Verb::Choose,
                target: GrantTarget::Session {
                    session_id: "session-1".into(),
                    generation: 1,
                },
            });
        }
    });
    f.driver.fixture_typed_choices();
    let id = queue(&f);
    assert!(submit(&mut f, id, EPOCH).0.unwrap());
    f
}
fn observe(f: &mut Fixture, frame: Frame, rpc: Option<&RequestId>) -> Vec<Result<(), ErrorCode>> {
    let events = f.driver.observe(frame).unwrap();
    let native = native(f);
    events
        .iter()
        .map(|event| {
            f.service
                .journal
                .lock()
                .unwrap()
                .observe_native(&native, &f.driver, event, rpc, &|| Ok(103))
                .map(drop)
        })
        .collect()
}
fn park(f: &mut Fixture, id: i64, params: Value) -> ChoiceRecord {
    for result in observe(f, elicit(id, params), None) {
        result.unwrap();
    }
    let raw: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT record FROM native_choices WHERE native_request_id=?1",
            [serde_json::to_string(&RequestId::Number(id)).unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&raw).unwrap()
}
fn answers(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
        .collect()
}
fn choose_request(
    id: &str,
    record: &ChoiceRecord,
    picks: BTreeMap<String, Vec<String>>,
) -> ControlRequest {
    ControlRequest {
        version: 1,
        request_id: id.into(),
        target: Some(Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: record.turn_id.clone(),
        }),
        action: Action::Choose(ChooseArgs {
            choice_id: record.choice_id.clone(),
            request_digest: record.request_digest.clone(),
            policy_revision: record.policy_revision.to_string(),
            expires_at: record.expires_at,
            answers: picks,
        }),
        deadline: None,
    }
}
fn denial(reply: &ControlReply) -> Option<String> {
    match &reply.receipt.authorization {
        crate::protocol::Authorization::Denied { code } => Some(code.clone()),
        _ => None,
    }
}
fn choose(f: &Fixture, request: ControlRequest, at: i64) -> Option<String> {
    denial(&f.service.lifecycle(peer(), request, at).unwrap())
}
fn state(f: &Fixture, choice: &str) -> String {
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT state FROM native_choices WHERE choice_id=?1",
            [choice],
            |r| r.get(0),
        )
        .unwrap()
}
fn write_choice(f: &mut Fixture, choice: &str, at: i64) -> (Result<(), ErrorCode>, Vec<u8>) {
    use std::io::Read;
    let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let result = {
        let mut io = crate::supervisor::DeadlineIo::new(
            &mut writer,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        f.service.journal.lock().unwrap().submit_choice(
            choice,
            &mut f.driver,
            EPOCH,
            &|| Ok(at),
            &mut io,
        )
    };
    drop(writer);
    let mut wire = vec![];
    reader.read_to_end(&mut wire).unwrap();
    (result, wire)
}
fn frames(wire: &[u8]) -> Vec<Value> {
    wire.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect()
}
fn interrupt(f: &mut Fixture) -> Vec<Value> {
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "interrupt".into(),
                target: Some(Target::Turn {
                    session_id: "session-1".into(),
                    generation: 1,
                    turn_id: "turn-2".into(),
                }),
                action: Action::Interrupt(EmptyArgs {}),
                deadline: None,
            },
            103,
        )
        .unwrap();
    assert_eq!(denial(&reply), None);
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(3, &|| Ok(103))
        .unwrap();
    let (result, wire) = submit_at(f, 3, EPOCH, 104);
    assert!(result.unwrap());
    frames(&wire)
}
fn prompt_rpc(f: &Fixture) -> RequestId {
    let rpc: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT rpc_id FROM native_operations WHERE admission_id=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&rpc).unwrap()
}
fn reply_prompt(f: &mut Fixture, result: Value) {
    let rpc = prompt_rpc(f);
    for observed in observe(
        f,
        Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id: rpc.clone(),
            result,
        }),
        Some(&rpc),
    ) {
        observed.unwrap();
    }
}
/// Status as a freshly opened journal connection reads it: a restarted serve's view.
fn status(f: &Fixture) -> crate::protocol::StatusReport {
    let journal = Journal::open_existing(&f.configuration.paths.journal).unwrap();
    crate::execution::journal_reports(
        &journal.db,
        &Target::Session {
            session_id: "session-1".into(),
        },
        103,
    )
    .unwrap()
    .0
}
fn register_bus(f: &Fixture) {
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "INSERT OR REPLACE INTO bus_addresses VALUES('session-1',1,'teammate@fixture')",
            [],
        )
        .unwrap();
}
fn interrupt_state(
    report: &crate::protocol::StatusReport,
) -> Option<crate::protocol::InterruptState> {
    report.interrupt.as_ref().map(|i| i.state)
}

#[test]
fn typed_choice_parks_one_metadata_row_bound_to_the_turn() {
    for (fixtures, name) in [(CLAUDE, "four_questions"), (CODEX, "is_other")] {
        let mut f = choice_fixture(true, true);
        let record = park(&mut f, 70, case(fixtures, name));
        assert_eq!(state(&f, &record.choice_id), "pending");
        assert_eq!(
            (
                record.binding.identity.session_id.as_str(),
                record.binding.identity.generation,
                record.turn_id.as_str()
            ),
            ("session-1", 1, "turn-2")
        );
        // A repeated identical request is the same row.
        let again = park(&mut f, 70, case(fixtures, name));
        assert_eq!(again.choice_id, record.choice_id);
        let rows: i64 = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row("SELECT COUNT(*) FROM native_choices", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }
    // Flag off at the owner profile: nothing parks even if the driver routes.
    let mut off = choice_fixture(false, true);
    let results = observe(&mut off, elicit(71, case(CLAUDE, "one_question")), None);
    assert_eq!(results, vec![Err(ErrorCode::NotSupported)]);
}

#[test]
fn typed_choice_choose_refusals_each_have_a_code_and_one_frame_total() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 72, case(CODEX, "four_questions"));
    let ok = answers(&[
        ("q1", &["Alpha 1"]),
        ("q2", &["Beta 2"]),
        ("q3", &["Alpha 3"]),
        ("q4", &["Beta 4"]),
    ]);
    let mut stale = choose_request("stale", &record, ok.clone());
    stale.target = Some(Target::Turn {
        session_id: "session-1".into(),
        generation: 2,
        turn_id: "turn-2".into(),
    });
    let mut revision = choose_request("revision", &record, ok.clone());
    if let Action::Choose(args) = &mut revision.action {
        args.policy_revision = "2".into();
    }
    for (request, code) in [
        (
            choose_request(
                "outside",
                &record,
                answers(&[
                    ("q1", &["Delta"]),
                    ("q2", &["Beta 2"]),
                    ("q3", &["Alpha 3"]),
                    ("q4", &["Beta 4"]),
                ]),
            ),
            "pending_mismatch",
        ),
        (
            choose_request("missing", &record, answers(&[("q1", &["Alpha 1"])])),
            "pending_mismatch",
        ),
        (
            choose_request(
                "two",
                &record,
                answers(&[
                    ("q1", &["Alpha 1", "Beta 1"]),
                    ("q2", &["Beta 2"]),
                    ("q3", &["Alpha 3"]),
                    ("q4", &["Beta 4"]),
                ]),
            ),
            "pending_mismatch",
        ),
        (stale, "stale_generation"),
        (revision, "pending_mismatch"),
        (
            choose_request("expired", &record, ok.clone()),
            "deadline_expired",
        ),
    ] {
        let at = if request.request_id == "expired" {
            171
        } else {
            103
        };
        assert_eq!(
            choose(&f, request.clone(), at).as_deref(),
            Some(code),
            "{}",
            request.request_id
        );
        assert_eq!(
            state(&f, &record.choice_id),
            "pending",
            "{}",
            request.request_id
        );
    }
    // A choice whose own expiry is earlier than its prompt's deadline: only the choice's expiry
    // refuses it.
    let mut early = choice_fixture(true, true);
    let mut short = park(&mut early, 72, case(CODEX, "four_questions"));
    short.expires_at = 150;
    early
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE native_choices SET record=?1 WHERE choice_id=?2",
            rusqlite::params![serde_json::to_string(&short).unwrap(), short.choice_id],
        )
        .unwrap();
    assert_eq!(
        choose(
            &early,
            choose_request("own-expiry", &short, ok.clone()),
            160
        )
        .as_deref(),
        Some("deadline_expired")
    );
    // No grant.
    let mut ungranted = choice_fixture(true, false);
    let other = park(&mut ungranted, 72, case(CODEX, "four_questions"));
    assert_eq!(
        choose(
            &ungranted,
            choose_request("ungranted", &other, ok.clone()),
            103
        )
        .as_deref(),
        Some("grant_denied")
    );
    // The profile flag turned off after the choice parked.
    let mut flagged = choice_fixture(true, true);
    let parked = park(&mut flagged, 72, case(CODEX, "four_questions"));
    flagged
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE configuration SET body=json_remove(body,'$.profiles[0].typed_choices')",
            [],
        )
        .unwrap();
    assert_eq!(
        choose(
            &flagged,
            choose_request("flag-off", &parked, ok.clone()),
            103
        )
        .as_deref(),
        Some("not_supported")
    );
    // The good answer, then a second answer.
    assert_eq!(
        choose(&f, choose_request("first", &record, ok.clone()), 103),
        None
    );
    assert_eq!(state(&f, &record.choice_id), "decision_recorded");
    assert_eq!(
        choose(&f, choose_request("second", &record, ok.clone()), 103).as_deref(),
        Some("already_consumed")
    );
    let (sent, wire) = write_choice(&mut f, &record.choice_id, 103);
    sent.unwrap();
    let (again, repeated) = write_choice(&mut f, &record.choice_id, 103);
    assert!(again.is_err());
    let mut all = frames(&wire);
    all.extend(frames(&repeated));
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(
        all[0]["result"],
        json!({"action":"accept","content":{"q1":"Alpha 1","q2":"Beta 2","q3":"Alpha 3","q4":"Beta 4"}})
    );
    assert_eq!(state(&f, &record.choice_id), "response_submitted");
}

#[test]
fn typed_choice_and_approval_ids_never_cross() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 73, case(CLAUDE, "one_question"));
    // A choice id offered as an approval.
    {
        let mut journal = f.service.journal.lock().unwrap();
        let tx = journal.db.transaction().unwrap();
        let request = ControlRequest {
            version: 1,
            request_id: "approve-choice".into(),
            target: Some(Target::Turn {
                session_id: "session-1".into(),
                generation: 1,
                turn_id: "turn-2".into(),
            }),
            action: Action::Approve(crate::protocol::ApproveArgs {
                approval_id: record.choice_id.clone(),
                operation_digest: record.request_digest.clone(),
                policy_revision: "1".into(),
                expires_at: record.expires_at,
                option_id: "Alpha 1".into(),
                decision: crate::protocol::Decision::AllowOnce,
            }),
            deadline: None,
        };
        let confirmation = crate::approval::ApprovalChannelConfirmation {
            approval_id: record.choice_id.clone(),
            operation_digest: record.request_digest.clone(),
            confirmed_at: 103,
        };
        assert_eq!(
            crate::approval::prepare_decision(
                &tx,
                &request,
                crate::approval::DecisionCallAuthority::ApprovalChannel(Some(&confirmation)),
                &|| Ok(103),
                None,
                crate::approval::DecisionPhase::ApprovalChannel,
            ),
            Err(ErrorCode::PendingMismatch)
        );
    }
    let (approvals, pending): (i64, i64) = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM approvals),(SELECT COUNT(*) FROM native_pending)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (approvals, pending),
        (0, 0),
        "a choice reached the approval tables"
    );
    // An approval id offered as a choice.
    f.driver.observe(Frame::Request(Request {jsonrpc:"2.0".into(),id:RequestId::Number(74),method:"session/request_permission".into(),params:Some(json!({"sessionId":"native","toolCall":{"toolCallId":"tool","title":"t"},"options":[{"optionId":"once","name":"Once","kind":"allow_once"}]}))})).unwrap();
    let native = native(&f);
    let parked = f
        .service
        .journal
        .lock()
        .unwrap()
        .record_native_pending(&native, &f.driver, &RequestId::Number(74), &|| Ok(103))
        .unwrap();
    let mut as_choice = choose_request(
        "approval-as-choice",
        &record,
        answers(&[("question_0", &["Alpha 1"])]),
    );
    if let Action::Choose(args) = &mut as_choice.action {
        args.choice_id = parked.approval_id.clone();
    }
    assert_eq!(
        choose(&f, as_choice, 103).as_deref(),
        Some("pending_mismatch")
    );
    let (_, wire) = write_choice(&mut f, &record.choice_id, 103);
    assert!(wire.is_empty());
}

#[test]
fn typed_choice_choose_while_cancelling_is_a_stale_turn() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 75, case(CLAUDE, "one_question"));
    let reply = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "interrupt".into(),
                target: Some(Target::Turn {
                    session_id: "session-1".into(),
                    generation: 1,
                    turn_id: "turn-2".into(),
                }),
                action: Action::Interrupt(EmptyArgs {}),
                deadline: None,
            },
            103,
        )
        .unwrap();
    assert_eq!(denial(&reply), None);
    assert_eq!(
        choose(
            &f,
            choose_request("late", &record, answers(&[("question_0", &["Alpha 1"])])),
            103
        )
        .as_deref(),
        Some("stale_turn")
    );
    assert_eq!(state(&f, &record.choice_id), "cancelled");
    let (_, wire) = write_choice(&mut f, &record.choice_id, 103);
    assert!(wire.is_empty());
}

#[test]
fn typed_choice_withdrawn_choice_refuses_choose_with_no_frame() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 76, case(CLAUDE, "one_question"));
    let events = f
        .driver
        .observe(Frame::Notification(crate::framing::Notification {
            jsonrpc: "2.0".into(),
            method: "$/cancel_request".into(),
            params: Some(json!({"requestId":76})),
        }))
        .unwrap();
    assert!(matches!(&events[..], [Event::ChoiceAnswered { reason, .. }] if reason == "withdrawn"));
    let native = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .withdraw_choice(&native, &RequestId::Number(76))
        .unwrap();
    assert_eq!(state(&f, &record.choice_id), "withdrawn");
    assert_eq!(
        choose(
            &f,
            choose_request("after", &record, answers(&[("question_0", &["Alpha 1"])])),
            103
        )
        .as_deref(),
        Some("choice_withdrawn")
    );
    let (_, wire) = write_choice(&mut f, &record.choice_id, 103);
    assert!(wire.is_empty());
}

#[test]
fn typed_choice_expiry_is_answered_cancel_and_a_busy_journal_never_parks() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 77, case(CLAUDE, "one_question"));
    let native = native(&f);
    let early = f
        .service
        .journal
        .lock()
        .unwrap()
        .expire_native_choices(&native, record.expires_at - 1)
        .unwrap();
    assert!(early.is_empty());
    let expired = f
        .service
        .journal
        .lock()
        .unwrap()
        .expire_native_choices(&native, record.expires_at)
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(state(&f, &record.choice_id), "expired");
    let frame =
        serde_json::to_value(f.driver.cancel_choice(&expired[0].request_id).unwrap()).unwrap();
    assert_eq!(
        (frame["id"].clone(), frame["result"].clone()),
        (json!(77), json!({"action":"cancel"}))
    );
    // A journal held by another writer: the choice is not parked, and the driver can still answer.
    let events = f
        .driver
        .observe(elicit(78, case(CLAUDE, "one_question")))
        .unwrap();
    let writer = rusqlite::Connection::open(&f.configuration.paths.journal).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .busy_timeout(std::time::Duration::ZERO)
        .unwrap();
    let result = f.service.journal.lock().unwrap().observe_native(
        &native,
        &f.driver,
        &events[0],
        None,
        &|| Ok(103),
    );
    assert!(result.is_err(), "a held journal parked the choice");
    writer.execute_batch("ROLLBACK").unwrap();
    let frame =
        serde_json::to_value(f.driver.cancel_choice(&RequestId::Number(78)).unwrap()).unwrap();
    assert_eq!(frame["result"], json!({"action":"cancel"}));
    let rows: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT COUNT(*) FROM native_choices WHERE native_request_id='78'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn typed_choice_interrupt_states_are_durable_and_ready_needs_proof() {
    // requested, then protocol_cancelled; the parked choice is answered before session/cancel.
    let mut f = choice_fixture(true, true);
    register_bus(&f);
    let record = park(&mut f, 79, case(CLAUDE, "one_question"));
    let written = {
        let reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "interrupt".into(),
                    target: Some(Target::Turn {
                        session_id: "session-1".into(),
                        generation: 1,
                        turn_id: "turn-2".into(),
                    }),
                    action: Action::Interrupt(EmptyArgs {}),
                    deadline: None,
                },
                103,
            )
            .unwrap();
        assert_eq!(denial(&reply), None);
        let report = status(&f);
        assert_eq!(
            interrupt_state(&report),
            Some(crate::protocol::InterruptState::Requested)
        );
        assert!(!report.ready_for_work);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(3, &|| Ok(103))
            .unwrap();
        let (result, wire) = submit_at(&mut f, 3, EPOCH, 104);
        assert!(result.unwrap());
        frames(&wire)
    };
    assert_eq!(written.len(), 2, "{written:?}");
    assert_eq!(
        (written[0]["id"].clone(), written[0]["result"].clone()),
        (json!(79), json!({"action":"cancel"}))
    );
    assert_eq!(written[1]["method"], "session/cancel");
    assert_eq!(state(&f, &record.choice_id), "cancelled");
    reply_prompt(&mut f, json!({"stopReason":"cancelled"}));
    let report = status(&f);
    assert_eq!(
        interrupt_state(&report),
        Some(crate::protocol::InterruptState::ProtocolCancelled)
    );
    assert_eq!(report.state, crate::protocol::SessionState::Unknown);
    assert!(!report.ready_for_work);
    let result = crate::execution::journal_reports(
        &Journal::open_existing(&f.configuration.paths.journal)
            .unwrap()
            .db,
        &Target::Session {
            session_id: "session-1".into(),
        },
        103,
    )
    .unwrap()
    .1;
    assert_eq!(
        result.remaining_work,
        ["replace (interrupted) to continue; the conversation restarts"]
    );
    // Serve passes that re-adopt the live supervisor make the bus `ready` true again; readiness
    // for work still needs proof the interrupted turn is over.
    let identity = native(&f).identity;
    for pass in 0..3 {
        let cursor: i64 = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT cursor FROM executions WHERE session_id='session-1' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        f.service
            .journal
            .lock()
            .unwrap()
            .readopt_running(
                &identity,
                std::process::id(),
                u64::try_from(cursor).unwrap(),
                105 + pass,
            )
            .unwrap();
        let report = status(&f);
        assert_eq!(
            interrupt_state(&report),
            Some(crate::protocol::InterruptState::ProtocolCancelled)
        );
        assert!(
            report.ready,
            "pass {pass}: the fixture lost its live registration"
        );
        assert!(
            !report.ready_for_work,
            "pass {pass}: ready for work without proof of quiescence"
        );
    }

    // The turn won the race: turn_finished, background, ready for work.
    let mut won = choice_fixture(true, true);
    register_bus(&won);
    interrupt(&mut won);
    reply_prompt(&mut won, json!({"stopReason":"end_turn"}));
    let report = status(&won);
    assert_eq!(
        interrupt_state(&report),
        Some(crate::protocol::InterruptState::TurnFinished)
    );
    assert_eq!(report.state, crate::protocol::SessionState::Background);
    assert!(report.ready && report.ready_for_work);

    // An unqualified non-cancelled stop fails closed.
    let mut unqualified = choice_fixture(true, true);
    register_bus(&unqualified);
    interrupt(&mut unqualified);
    unqualified.service.journal.lock().unwrap().runtime_policy = Some(std::sync::Arc::new(
        crate::runtime_policy::RuntimePolicy::reviewed(unqualified.configuration.clone()).unwrap(),
    ));
    reply_prompt(&mut unqualified, json!({"stopReason":"end_turn"}));
    let report = status(&unqualified);
    assert_eq!(
        interrupt_state(&report),
        Some(crate::protocol::InterruptState::StopUnqualified)
    );
    assert!(!report.ready_for_work);

    // The prompt failed.
    let mut failed = choice_fixture(true, true);
    register_bus(&failed);
    interrupt(&mut failed);
    let rpc = prompt_rpc(&failed);
    for observed in observe(
        &mut failed,
        Frame::Failure(crate::framing::Failure {
            jsonrpc: "2.0".into(),
            id: rpc.clone(),
            error: crate::framing::RpcError {
                code: -32603,
                message: "failed".into(),
                data: None,
            },
        }),
        Some(&rpc),
    ) {
        observed.unwrap();
    }
    let report = status(&failed);
    assert_eq!(
        interrupt_state(&report),
        Some(crate::protocol::InterruptState::PromptFailed)
    );
    assert!(!report.ready_for_work);

    // The transport was lost.
    let mut lost = choice_fixture(true, true);
    register_bus(&lost);
    interrupt(&mut lost);
    let native = native(&lost);
    lost.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&native)
        .unwrap();
    let report = status(&lost);
    assert_eq!(
        interrupt_state(&report),
        Some(crate::protocol::InterruptState::TransportLost)
    );
    assert!(!report.ready_for_work);

    // No interrupt at all: a finished turn is ready for work.
    let mut plain = choice_fixture(true, true);
    register_bus(&plain);
    reply_prompt(&mut plain, json!({"stopReason":"end_turn"}));
    let report = status(&plain);
    assert_eq!(report.interrupt, None);
    assert!(report.ready_for_work);
}

#[test]
fn typed_choice_fenced_generation_parks_nothing() {
    let mut f = choice_fixture(true, true);
    let native = native(&f);
    let events = f
        .driver
        .observe(elicit(80, case(CLAUDE, "one_question")))
        .unwrap();
    // The generation moves on (as a replacement's record step does) before the late event lands.
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute("UPDATE sessions SET generation=2,state='admitted',active_turn=NULL WHERE id='session-1'", [])
        .unwrap();
    for event in &events {
        assert!(f
            .service
            .journal
            .lock()
            .unwrap()
            .observe_native(&native, &f.driver, event, None, &|| Ok(103))
            .is_err());
    }
    let rows: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM native_choices)+(SELECT COUNT(*) FROM native_pending)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0, "the fenced incarnation parked a request");
    let stale = ControlRequest {
        version: 1,
        request_id: "stale".into(),
        target: Some(Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: "turn-2".into(),
        }),
        action: Action::Choose(ChooseArgs {
            choice_id: "none".into(),
            request_digest: "none".into(),
            policy_revision: "1".into(),
            expires_at: 170,
            answers: answers(&[("question_0", &["Alpha 1"])]),
        }),
        deadline: None,
    };
    assert_eq!(choose(&f, stale, 103).as_deref(), Some("stale_generation"));
}

#[test]
fn typed_choice_journal_holds_no_question_label_or_answer_text() {
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).unwrap();
    let canary = format!("canary{}", hex::encode(random));
    let mut params = case(CLAUDE, "one_question");
    params["message"] = json!(format!("{canary} question"));
    params["requestedSchema"]["properties"]["question_0"]["oneOf"][0] =
        json!({"const": format!("{canary} label"), "title": format!("{canary} label")});
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 81, params);
    assert_eq!(
        choose(
            &f,
            choose_request(
                "canary",
                &record,
                answers(&[("question_0", &[&format!("{canary} label")])])
            ),
            103
        ),
        None
    );
    // Sweep every column of every journal table. While the frame is unwritten the token is in
    // the `choose` admission's payload only, which is also the sweep's positive control; once
    // the answer is written it is nowhere.
    assert_eq!(
        sweep(&f, &canary),
        ["admissions.payload=1"],
        "question, label or answer text outside the choose admission"
    );
    let (sent, wire) = write_choice(&mut f, &record.choice_id, 103);
    sent.unwrap();
    assert!(
        String::from_utf8_lossy(&wire).contains(&canary),
        "the answer never reached the wire"
    );
    assert_eq!(
        sweep(&f, &canary),
        Vec::<String>::new(),
        "a settled choice kept question, label or answer text"
    );
}
fn sweep(f: &Fixture, canary: &str) -> Vec<String> {
    let journal = f.service.journal.lock().unwrap();
    let names = |sql: &str| -> Vec<String> {
        journal
            .db
            .prepare(sql)
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let tables = names("SELECT name FROM sqlite_master WHERE type='table'");
    assert!(
        tables.len() > 10,
        "the sweep found too few tables: {tables:?}"
    );
    let mut hits = Vec::new();
    for table in &tables {
        for column in names(&format!("SELECT name FROM pragma_table_info('{table}')")) {
            let found: i64 = journal
                .db
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM \"{table}\" WHERE CAST(\"{column}\" AS TEXT) LIKE ?1"
                    ),
                    [format!("%{canary}%")],
                    |r| r.get(0),
                )
                .unwrap();
            if found > 0 {
                hits.push(format!("{table}.{column}={found}"));
            }
        }
    }
    hits
}

#[test]
fn typed_choice_replayed_choose_after_restart_writes_no_second_frame() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 82, case(CLAUDE, "one_question"));
    let request = choose_request(
        "replayed",
        &record,
        answers(&[("question_0", &["Alpha 1"])]),
    );
    let first = f.service.lifecycle(peer(), request.clone(), 103).unwrap();
    assert_eq!(denial(&first), None);
    let (sent, wire) = write_choice(&mut f, &record.choice_id, 103);
    sent.unwrap();
    assert_eq!(frames(&wire).len(), 1);
    // A restarted daemon: a new service over the same journal file.
    let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
    let restarted = ControlService::open(
        &f.configuration.paths.journal,
        xmsg::client::current_uid(),
        f.configuration.control.clone(),
        ProvisionedCredentials::from_bytes(
            b"synthetic-owner-only-proof-0000000000",
            b"synthetic-approval-channel-only-proof-0000000000",
        )
        .unwrap(),
    )
    .unwrap()
    .fixture_attributed("worker")
    .fixture_time(103);
    restarted.journal.lock().unwrap().runtime_policy = policy;
    let again = restarted.lifecycle(peer(), request, 104).unwrap();
    assert!(again.replayed && again.historical);
    assert_eq!(again.receipt, first.receipt);
    drop(restarted);
    let (_, repeated) = write_choice(&mut f, &record.choice_id, 104);
    assert!(
        repeated.is_empty(),
        "a replayed choose wrote a second frame"
    );
    assert_eq!(state(&f, &record.choice_id), "response_submitted");
}

fn choice_notices_at(f: &Fixture, now: i64) -> usize {
    let mut sends = 0;
    crate::teammate_stall::notify_one_at_with_liveness(
        &f.service,
        now,
        &mut |_| Some(true),
        &mut |_, text, _| {
            assert!(text.contains("awaiting_choice"), "{text}");
            sends += 1;
            true
        },
    )
    .unwrap();
    sends
}
fn choice_stall_at(f: &Fixture, now: i64) -> crate::protocol::Attention {
    crate::execution::journal_reports(
        &f.service.journal.lock().unwrap().db,
        &Target::Session {
            session_id: "session-1".into(),
        },
        now,
    )
    .unwrap()
    .0
    .attention
}
/// One live prompt (`turn-2`) under `input_wait_secs: 30`, with a bound lead.
fn lead_fixture() -> Fixture {
    let mut f = fixture_with_control(false, i64::MAX, Some(16), None, None, &mut |control| {
        control.profiles[0].typed_choices = true;
        control.stall_notice_limits.input_wait_secs = 30;
        control.grants.push(Grant {
            principal: "worker".into(),
            verb: Verb::Choose,
            target: GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 1,
            },
        });
    });
    f.driver.fixture_typed_choices();
    let turn = queue(&f);
    assert!(submit(&mut f, turn, EPOCH).0.unwrap());
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "INSERT INTO stall_lead_bindings VALUES('session-1',1,'lead@fixture.node')",
            [],
        )
        .unwrap();
    f
}
/// A choice parked at 103 under `input_wait_secs: 30`, inside the fixture's 170 deadline.
fn choice_with_lead(id: i64) -> (Fixture, ChoiceRecord) {
    let mut f = lead_fixture();
    let record = park(&mut f, id, case(CLAUDE, "one_question"));
    (f, record)
}

#[test]
fn typed_choice_left_unanswered_past_the_bound_is_an_awaiting_choice_stall() {
    let (f, record) = choice_with_lead(80);
    assert!(record.expires_at > 133);
    let early = choice_stall_at(&f, 132);
    assert_eq!(early.stall, None);
    assert_eq!(choice_notices_at(&f, 132), 0);
    let due = choice_stall_at(&f, 133);
    assert_eq!(due.state, crate::protocol::AttentionState::Working);
    assert_eq!(
        due.stall,
        Some(crate::teammate_stall::Stall {
            reason: crate::teammate_stall::Reason::AwaitingChoice,
            last_activity: 103,
            notice_registration_refused: false,
            notice_exhausted: false,
        })
    );
    assert_eq!(choice_notices_at(&f, 133), 1);
    assert_eq!(choice_notices_at(&f, 160), 0);
}

#[test]
fn an_answered_withdrawn_or_expired_choice_sends_no_stall_notice() {
    let (f, record) = choice_with_lead(81);
    assert_eq!(
        choose(
            &f,
            choose_request("answer", &record, answers(&[("question_0", &["Alpha 1"])])),
            103
        ),
        None
    );
    assert_eq!(state(&f, &record.choice_id), "decision_recorded");
    assert_eq!(choice_stall_at(&f, 133).stall, None);
    assert_eq!(choice_notices_at(&f, 133), 0);
    assert_eq!(choice_notices_at(&f, 160), 0);

    let (mut f, record) = choice_with_lead(82);
    f.driver
        .observe(Frame::Notification(crate::framing::Notification {
            jsonrpc: "2.0".into(),
            method: "$/cancel_request".into(),
            params: Some(json!({"requestId":82})),
        }))
        .unwrap();
    let binding = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .withdraw_choice(&binding, &RequestId::Number(82))
        .unwrap();
    assert_eq!(state(&f, &record.choice_id), "withdrawn");
    assert_eq!(choice_notices_at(&f, 133), 0);

    let (f, record) = choice_with_lead(83);
    let binding = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .expire_native_choices(&binding, record.expires_at)
        .unwrap();
    assert_eq!(state(&f, &record.choice_id), "expired");
    assert_eq!(choice_notices_at(&f, 133), 0);
}

/// Whether `token` is anywhere in the journal's bytes: the database file and any rollback
/// journal or WAL beside it. A missing database file panics rather than reading as absent.
fn journal_bytes_hold(f: &Fixture, token: &str) -> bool {
    let base = f.configuration.paths.journal.display().to_string();
    ["", "-journal", "-wal"]
        .iter()
        .any(|suffix| match std::fs::read(format!("{base}{suffix}")) {
            Ok(bytes) => bytes
                .windows(token.len())
                .any(|window| window == token.as_bytes()),
            Err(error) if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => {
                false
            }
            Err(error) => panic!("journal{suffix} unreadable: {error}"),
        })
}
fn token(role: &str) -> String {
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).unwrap();
    format!("{role}{}", hex::encode(random))
}
/// A daemon restart: a new service over the same journal file replaces the fixture's.
fn restart(f: &mut Fixture) {
    let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
    let restarted = ControlService::open(
        &f.configuration.paths.journal,
        xmsg::client::current_uid(),
        f.configuration.control.clone(),
        ProvisionedCredentials::from_bytes(
            b"synthetic-owner-only-proof-0000000000",
            b"synthetic-approval-channel-only-proof-0000000000",
        )
        .unwrap(),
    )
    .unwrap()
    .fixture_attributed("worker")
    .fixture_time(103);
    restarted.journal.lock().unwrap().runtime_policy = policy;
    f.service = restarted;
}
struct Canaries {
    question: String,
    /// The picked label: `pad` filler bytes, then `picked_token`.
    picked: String,
    picked_token: String,
    unpicked: String,
}
/// One choice whose question, picked label and unpicked label are fresh tokens, answered with
/// the picked one: the `choose` admission is recorded and the frame not yet written. `pad`
/// lengthens the picked label so the admission row spills to an overflow page; the token ends
/// the label, so it lies whole on that page.
fn answered_canary_choice(
    id: i64,
    pad: usize,
) -> (Fixture, ChoiceRecord, ControlRequest, Canaries) {
    let picked_token = token("picked");
    let canaries = Canaries {
        question: token("question"),
        picked: format!("{}{picked_token}", "p".repeat(pad)),
        picked_token,
        unpicked: token("unpicked"),
    };
    let mut params = case(CLAUDE, "one_question");
    params["message"] = json!(canaries.question);
    params["requestedSchema"]["properties"]["question_0"]["oneOf"][0] =
        json!({"const": canaries.picked, "title": canaries.picked});
    params["requestedSchema"]["properties"]["question_0"]["oneOf"][1] =
        json!({"const": canaries.unpicked, "title": canaries.unpicked});
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, id, params);
    let request = choose_request(
        "canary",
        &record,
        answers(&[("question_0", &[canaries.picked.as_str()])]),
    );
    assert_eq!(
        denial(&f.service.lifecycle(peer(), request.clone(), 103).unwrap()),
        None
    );
    assert_eq!(state(&f, &record.choice_id), "decision_recorded");
    (f, record, request, canaries)
}
/// Settles the choice by `route`: answered, withdrawn, expired, interrupted or transport lost,
/// and returns the state the row must then read.
fn settle(f: &mut Fixture, record: &ChoiceRecord, route: &str) -> &'static str {
    let native = native(f);
    match route {
        "answered" => {
            let (sent, wire) = write_choice(f, &record.choice_id, 103);
            sent.unwrap();
            assert_eq!(frames(&wire).len(), 1);
            "response_submitted"
        }
        "withdrawn" => {
            f.service
                .journal
                .lock()
                .unwrap()
                .withdraw_choice(&native, &record.request_id)
                .unwrap();
            "withdrawn"
        }
        "expired" => {
            let expired = f
                .service
                .journal
                .lock()
                .unwrap()
                .expire_native_choices(&native, record.expires_at)
                .unwrap();
            assert_eq!(expired.len(), 1);
            "expired"
        }
        "interrupted" => {
            let reply = f
                .service
                .lifecycle(
                    peer(),
                    ControlRequest {
                        version: 1,
                        request_id: "interrupt".into(),
                        target: Some(Target::Turn {
                            session_id: "session-1".into(),
                            generation: 1,
                            turn_id: record.turn_id.clone(),
                        }),
                        action: Action::Interrupt(EmptyArgs {}),
                        deadline: None,
                    },
                    103,
                )
                .unwrap();
            assert_eq!(denial(&reply), None);
            "cancelled"
        }
        "transport_lost" => {
            f.service
                .journal
                .lock()
                .unwrap()
                .native_transport_unknown(&native)
                .unwrap();
            "unknown"
        }
        other => panic!("unknown route {other}"),
    }
}
const SETTLE_ROUTES: [&str; 5] = [
    "answered",
    "withdrawn",
    "expired",
    "interrupted",
    "transport_lost",
];

#[test]
fn a_settled_choice_leaves_no_question_or_label_in_the_journal_bytes() {
    for (route, pad) in SETTLE_ROUTES
        .iter()
        .flat_map(|route| [(*route, 0), (*route, 4000)])
    {
        let (mut f, record, _, canaries) = answered_canary_choice(84, pad);
        // The positive control: while the frame is unwritten, the picked value is on disk.
        assert!(
            journal_bytes_hold(&f, &canaries.picked_token),
            "{route}/{pad}: control"
        );
        let settled = settle(&mut f, &record, route);
        assert_eq!(state(&f, &record.choice_id), settled, "{route}");
        for (role, value) in [
            ("question", &canaries.question),
            ("picked value", &canaries.picked_token),
            ("unpicked label", &canaries.unpicked),
        ] {
            assert!(
                !journal_bytes_hold(&f, value),
                "{route}/{pad}: the {role} is still in the journal bytes"
            );
        }
        // The terminal metadata stays: the choice row, its answer digest and its admission.
        let (digest, admission): (String, i64) = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT json_extract(record,'$.answer_digest'),json_extract(record,'$.decision_admission') FROM native_choices WHERE choice_id=?1",
                [&record.choice_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(digest.len(), 64, "{route}");
        let verb: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT verb FROM admissions WHERE id=?1",
                [admission],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(verb, "\"choose\"", "{route}");
    }
}

#[test]
fn a_settled_choice_still_replays_an_exact_retry_and_refuses_changed_input() {
    for route in SETTLE_ROUTES {
        let (mut f, record, request, canaries) = answered_canary_choice(85, 0);
        let first = f
            .service
            .journal
            .lock()
            .unwrap()
            .lookup_attested(
                "worker",
                &crate::protocol::LookupArgs {
                    request_id: "canary".into(),
                    spawn: None,
                },
            )
            .unwrap();
        settle(&mut f, &record, route);
        assert!(
            !journal_bytes_hold(&f, &canaries.picked),
            "{route}: unscrubbed"
        );
        restart(&mut f);
        let again = f.service.lifecycle(peer(), request.clone(), 104).unwrap();
        assert!(again.replayed && again.historical, "{route}: not a replay");
        assert_eq!(again.receipt, first.receipt, "{route}");
        let mut changed = request.clone();
        if let Action::Choose(args) = &mut changed.action {
            args.answers = answers(&[("question_0", &["Gamma 1"])]);
        }
        assert_eq!(
            f.service.lifecycle(peer(), changed, 104).err(),
            Some(ErrorCode::RequestConflict),
            "{route}: changed input under a settled request id"
        );
        let (_, wire) = write_choice(&mut f, &record.choice_id, 104);
        assert!(wire.is_empty(), "{route}: a retry wrote a frame");
    }
}

#[test]
fn a_restart_while_a_choice_is_pending_keeps_its_answer_until_it_settles() {
    for route in SETTLE_ROUTES {
        let (mut f, record, _, canaries) = answered_canary_choice(86, 0);
        restart(&mut f);
        assert_eq!(state(&f, &record.choice_id), "decision_recorded", "{route}");
        assert!(
            journal_bytes_hold(&f, &canaries.picked),
            "{route}: the restart scrubbed a pending answer"
        );
        if route == "answered" {
            // Reconciliation after the restart still writes the recorded answer.
            let (sent, wire) = write_choice(&mut f, &record.choice_id, 104);
            sent.unwrap();
            assert_eq!(
                frames(&wire)[0]["result"],
                json!({"action":"accept","content":{"question_0": canaries.picked}}),
                "{route}"
            );
            assert_eq!(state(&f, &record.choice_id), "response_submitted");
        } else {
            let settled = settle(&mut f, &record, route);
            assert_eq!(state(&f, &record.choice_id), settled, "{route}");
        }
        assert!(
            !journal_bytes_hold(&f, &canaries.picked),
            "{route}: settled after a restart but unscrubbed"
        );
        restart(&mut f);
        assert!(!journal_bytes_hold(&f, &canaries.picked), "{route}");
    }
}

#[test]
fn a_readopted_session_with_an_open_interrupt_reads_unknown_not_working() {
    let mut f = choice_fixture(true, true);
    register_bus(&f);
    interrupt(&mut f);
    reply_prompt(&mut f, json!({"stopReason":"cancelled"}));
    let identity = native(&f).identity;
    let cursor: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT cursor FROM executions WHERE session_id='session-1' AND generation=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .readopt_running(
            &identity,
            std::process::id(),
            u64::try_from(cursor).unwrap(),
            105,
        )
        .unwrap();
    let recorded: String = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT state FROM sessions WHERE id='session-1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        recorded, "running",
        "the readopt did not relabel the session"
    );
    let report = status(&f);
    assert_eq!(
        interrupt_state(&report),
        Some(crate::protocol::InterruptState::ProtocolCancelled)
    );
    assert_eq!(report.state, crate::protocol::SessionState::Unknown);
    assert_eq!(
        report.attention.state,
        crate::protocol::AttentionState::Unknown
    );
    assert!(!report.ready_for_work);
}

/// After a protocol cancel the interrupt stays open and the re-adopted session keeps its turn,
/// but the driver answers a new elicitation `cancel` without parking it. A pending choice under
/// an open interrupt (seeded below) reads unknown in Status, and the lead is not paged for it.
#[test]
fn a_choice_under_an_open_interrupt_pages_no_lead() {
    let mut f = lead_fixture();
    register_bus(&f);
    interrupt(&mut f);
    reply_prompt(&mut f, json!({"stopReason":"cancelled"}));
    let identity = native(&f).identity;
    let cursor: i64 = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT cursor FROM executions WHERE session_id='session-1' AND generation=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    f.service
        .journal
        .lock()
        .unwrap()
        .readopt_running(
            &identity,
            std::process::id(),
            u64::try_from(cursor).unwrap(),
            105,
        )
        .unwrap();
    let events = f
        .driver
        .observe(elicit(90, case(CLAUDE, "one_question")))
        .unwrap();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, crate::acp::Event::PendingChoice { .. })),
        "a choice parked after a protocol cancel: {events:?}"
    );

    let (f, record) = choice_with_lead(91);
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "INSERT INTO interrupts VALUES('session-1',1,?1,'protocol_cancelled',103)",
            [&record.turn_id],
        )
        .unwrap();
    let due = choice_stall_at(&f, 133);
    assert_eq!(due.state, crate::protocol::AttentionState::Unknown);
    assert_eq!(due.stall, None);
    assert_eq!(
        choice_notices_at(&f, 133),
        0,
        "a choice page went out that no view corroborates"
    );
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute("UPDATE interrupts SET state='turn_finished'", [])
        .unwrap();
    assert_eq!(
        choice_notices_at(&f, 133),
        1,
        "a closed interrupt still held the page"
    );
}

/// The disk state a crash between `submit_choice`'s two phases leaves: phase one's statement
/// committed, no phase two. It is the same in both windows (before or after the frame write).
fn crash_after_phase_one(f: &Fixture, choice: &str) {
    let moved = f
        .service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE native_choices SET state='response_submitting' WHERE choice_id=?1 AND state='decision_recorded'",
            [choice],
        )
        .unwrap();
    assert_eq!(moved, 1);
}
/// A canary choice answered and then crashed mid-submit; the picked token is on disk.
fn submitting_canary_choice(id: i64) -> (Fixture, ChoiceRecord, Canaries) {
    let (f, record, _, canaries) = answered_canary_choice(id, 0);
    crash_after_phase_one(&f, &record.choice_id);
    assert_eq!(state(&f, &record.choice_id), "response_submitting");
    assert!(journal_bytes_hold(&f, &canaries.picked_token));
    (f, record, canaries)
}
/// The daemon records the generation's process gone (`mark_exited`, as `settle_runtime_exit`).
fn reap(f: &Fixture) {
    let mut journal = f.service.journal.lock().unwrap();
    let observed = journal.execution("session-1", 1).unwrap().unwrap();
    journal
        .mark_exited(&observed.identity, observed.cursor, 104)
        .unwrap();
}
/// Every stall notice sent at `now`, by its text, over four sweeps.
fn stall_notices_at(f: &Fixture, now: i64) -> Vec<String> {
    let mut texts = vec![];
    for _ in 0..4 {
        crate::teammate_stall::notify_one_at_with_liveness(
            &f.service,
            now,
            &mut |_| Some(true),
            &mut |_, text, _| {
                texts.push(text.to_owned());
                true
            },
        )
        .unwrap();
    }
    texts
}

#[test]
fn typed_choice_stop_after_phase_one_scrubs_the_answer() {
    let (f, record, canaries) = submitting_canary_choice(110);
    reap(&f);
    assert_ne!(state(&f, &record.choice_id), "response_submitting");
    assert!(!journal_bytes_hold(&f, &canaries.picked_token));
}

#[test]
fn typed_choice_stop_after_phase_one_reads_unknown_never_not_delivered() {
    let (f, record, _) = submitting_canary_choice(111);
    reap(&f);
    assert_eq!(state(&f, &record.choice_id), "unknown");
}

#[test]
fn typed_choice_stop_before_phase_one_reads_cancelled_and_scrubs() {
    let (f, record, _, canaries) = answered_canary_choice(112, 0);
    assert!(journal_bytes_hold(&f, &canaries.picked_token));
    reap(&f);
    assert_eq!(state(&f, &record.choice_id), "cancelled");
    assert!(!journal_bytes_hold(&f, &canaries.picked_token));
}

#[test]
fn typed_choice_stop_with_a_pending_choice_sends_only_process_exit() {
    let (f, record) = choice_with_lead(113);
    reap(&f);
    let notices = stall_notices_at(&f, 133);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("process_exit"), "{notices:?}");
    assert_eq!(state(&f, &record.choice_id), "cancelled");
}

#[test]
fn typed_choice_transport_loss_after_phase_one_reads_unknown() {
    // The control: the sweep and the scrub trigger are live for an unwritten answer.
    let (f, record, _, canaries) = answered_canary_choice(114, 0);
    let binding = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&binding)
        .unwrap();
    assert_eq!(state(&f, &record.choice_id), "unknown");
    assert!(!journal_bytes_hold(&f, &canaries.picked_token));

    let (f, record, canaries) = submitting_canary_choice(115);
    let binding = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .native_transport_unknown(&binding)
        .unwrap();
    assert_eq!(state(&f, &record.choice_id), "unknown");
    assert!(!journal_bytes_hold(&f, &canaries.picked_token));
}

#[test]
fn typed_choice_mode_change_after_phase_one_reads_unknown() {
    let (f, record, canaries) = submitting_canary_choice(116);
    let binding = native(&f);
    let event = crate::acp::Event::ModeObserved {
        native_session_id: binding.native_session_id.clone(),
        mode_id: "another-mode".into(),
    };
    f.service
        .journal
        .lock()
        .unwrap()
        .observe_native(&binding, &f.driver, &event, None, &|| Ok(104))
        .unwrap();
    assert_eq!(state(&f, &record.choice_id), "unknown");
    assert!(!journal_bytes_hold(&f, &canaries.picked_token));
}

#[test]
fn typed_choice_sites_beside_a_live_supervisor_keep_a_submitting_row() {
    let (mut f, record, canaries) = submitting_canary_choice(117);
    settle(&mut f, &record, "interrupted");
    assert_eq!(state(&f, &record.choice_id), "response_submitting");
    assert!(journal_bytes_hold(&f, &canaries.picked_token));

    let (f, record, canaries) = submitting_canary_choice(118);
    {
        let mut journal = f.service.journal.lock().unwrap();
        let tx = journal.db.transaction().unwrap();
        crate::approval::disable_pending(&tx).unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(state(&f, &record.choice_id), "response_submitting");
    assert!(journal_bytes_hold(&f, &canaries.picked_token));
}

#[test]
fn typed_choice_submitting_row_is_never_submitted_again() {
    let (mut f, record, canaries) = submitting_canary_choice(119);
    let (sent, wire) = write_choice(&mut f, &record.choice_id, 104);
    assert_eq!(sent, Err(ErrorCode::AlreadyConsumed));
    assert_eq!(frames(&wire).len(), 0);
    assert_eq!(state(&f, &record.choice_id), "unknown");
    assert!(!journal_bytes_hold(&f, &canaries.picked_token));
}

#[test]
fn typed_choice_restart_keeps_a_submitting_row() {
    // Its supervisor may be alive and readopted, and still owns the row.
    let (mut f, record, canaries) = submitting_canary_choice(120);
    restart(&mut f);
    assert_eq!(state(&f, &record.choice_id), "response_submitting");
    assert!(journal_bytes_hold(&f, &canaries.picked_token));
}

/// Install `grants` as the running configuration, as a reload would.
fn set_grants(f: &Fixture, grants: Vec<Grant>) {
    let mut control = f.configuration.control.clone();
    control.grants = grants;
    assert_eq!(control.validate_config(false), Ok(()));
    let mut journal = f.service.journal.lock().unwrap();
    journal.runtime_policy = None;
    journal
        .db
        .execute(
            "UPDATE configuration SET body=?1",
            [serde_json::to_string(&control).unwrap()],
        )
        .unwrap();
}
fn interrupt_turn(f: &Fixture, id: &str, turn: &str) -> ControlReply {
    f.service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: id.into(),
                target: Some(Target::Turn {
                    session_id: "session-1".into(),
                    generation: 1,
                    turn_id: turn.into(),
                }),
                action: Action::Interrupt(EmptyArgs {}),
                deadline: None,
            },
            103,
        )
        .unwrap()
}

// Mission Control's node route: a `node_sessions` grant for `interrupt` loads and admits an
// interrupt on a session its holder holds no delegation for; it never admits `dispatch`.
#[test]
fn node_sessions_interrupt_grant_admits_interrupt_and_still_refuses_dispatch() {
    let f = choice_fixture(false, false);
    set_grants(&f, vec![]);
    assert_eq!(
        denial(&interrupt_turn(&f, "ungranted", "turn-2")).as_deref(),
        Some("grant_denied")
    );
    set_grants(
        &f,
        vec![Grant {
            principal: "worker".into(),
            verb: Verb::Interrupt,
            target: GrantTarget::NodeSessions {},
        }],
    );
    assert_eq!(denial(&interrupt_turn(&f, "granted", "turn-2")), None);
    assert_eq!(
        interrupt_state(&status(&f)),
        Some(crate::protocol::InterruptState::Requested)
    );
    let mut dispatch = ControlRequest::dispatch("node-dispatch".into(), "brief".into());
    dispatch.target = Some(Target::Team {
        team_id: "team".into(),
    });
    assert_eq!(
        denial(&f.service.lifecycle(peer(), dispatch, 103).unwrap()).as_deref(),
        Some("grant_denied")
    );
    let stop = ControlRequest {
        version: 1,
        request_id: "node-stop".into(),
        target: Some(Target::Execution {
            session_id: "session-1".into(),
            generation: 1,
        }),
        action: Action::Stop(Default::default()),
        deadline: None,
    };
    assert_eq!(
        denial(&f.service.lifecycle(peer(), stop, 104).unwrap()).as_deref(),
        Some("grant_denied")
    );
}

/// Compare `actual` with a pinned shared vector; `XMSG_WRITE_EXECUTOR_VECTORS=1` rewrites it.
fn pinned(name: &str, actual: &str, expected: &str) {
    if std::env::var_os("XMSG_WRITE_EXECUTOR_VECTORS").is_some() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/vectors/executor-lifecycle/v1");
        std::fs::write(dir.join(name), actual).unwrap();
        return;
    }
    assert_eq!(
        actual, expected,
        "{name} no longer matches this executor's reply"
    );
}

// The interrupt bytes Mission Control decodes are this executor's own replies: the list while a
// turn runs (bus-ready, not ready for work), a stale-turn denial, the admitted interrupt, the list
// once the turn stopped `cancelled`, and an idle list.
#[test]
fn interrupt_replies_and_lists_match_real_wire_vectors() {
    let list = |f: &Fixture, id: &str| {
        let reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: id.into(),
                    target: None,
                    action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                    deadline: None,
                },
                105,
            )
            .unwrap();
        let status = reply.list.as_ref().unwrap().sessions[0].status.clone();
        (serde_json::to_string_pretty(&reply).unwrap() + "\n", status)
    };
    let wire = |r: ControlReply| {
        serde_json::to_string(&crate::unix::WireReply::Ok { result: r }).unwrap() + "\n"
    };
    // Pin the template identity for byte-stable lists, keeping the native policy effects need.
    let stabilize = |f: &Fixture| {
        let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
        crate::lifecycle::tests::stabilize_wire_template(f);
        f.service.journal.lock().unwrap().runtime_policy = policy;
    };
    let mut f = choice_fixture(false, false);
    stabilize(&f);
    register_bus(&f);
    let (active, row) = list(&f, "vec-list-active");
    assert!(
        row.ready
            && row.turn_id.as_deref() == Some("turn-2")
            && !row.ready_for_work
            && row.interrupt.is_none(),
        "{row:?}"
    );
    pinned(
        "list_reply_active_turn.json",
        &active,
        include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply_active_turn.json"),
    );
    let stale = interrupt_turn(&f, "vec-interrupt-stale", "turn-1");
    assert_eq!(denial(&stale).as_deref(), Some("stale_turn"));
    pinned(
        "interrupt_stale_turn_reply.json",
        &wire(stale),
        include_str!(
            "../../../tests/vectors/executor-lifecycle/v1/interrupt_stale_turn_reply.json"
        ),
    );
    let admitted = interrupt_turn(&f, "vec-interrupt-ok", "turn-2");
    assert_eq!(denial(&admitted), None);
    let crate::protocol::Admission::Durable { admission_id, .. } = &admitted.receipt.admission
    else {
        panic!("interrupt was not admitted: {admitted:?}")
    };
    let admission: i64 = admission_id
        .trim_start_matches("admission-")
        .parse()
        .unwrap();
    assert_eq!(
        interrupt_state(&status(&f)),
        Some(crate::protocol::InterruptState::Requested)
    );
    pinned(
        "interrupt_admitted_reply.json",
        &wire(admitted),
        include_str!("../../../tests/vectors/executor-lifecycle/v1/interrupt_admitted_reply.json"),
    );
    f.service
        .journal
        .lock()
        .unwrap()
        .queue_native(admission, &|| Ok(103))
        .unwrap();
    assert!(submit_at(&mut f, admission, EPOCH, 104).0.unwrap());
    reply_prompt(&mut f, json!({"stopReason":"cancelled"}));
    let (interrupted, row) = list(&f, "vec-list-interrupted");
    assert_eq!(
        row.interrupt
            .as_ref()
            .map(|i| (i.turn_id.as_str(), i.state)),
        Some(("turn-2", crate::protocol::InterruptState::ProtocolCancelled))
    );
    assert!(!row.ready_for_work, "{row:?}");
    pinned(
        "list_reply_interrupted.json",
        &interrupted,
        include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply_interrupted.json"),
    );
    set_grants(
        &f,
        vec![Grant {
            principal: "worker".into(),
            verb: Verb::Replace,
            target: GrantTarget::Session {
                session_id: "session-1".into(),
                generation: 1,
            },
        }],
    );
    let replace_admitted = f
        .service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "vec-replace-ok".into(),
                target: Some(Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: Action::Replace(crate::protocol::ReplaceArgs {
                    reason: crate::protocol::ReplaceReason::Interrupted,
                    note: None,
                }),
                deadline: None,
            },
            106,
        )
        .unwrap();
    assert_eq!(denial(&replace_admitted), None);
    pinned(
        "replace_admitted_reply.json",
        &wire(replace_admitted),
        include_str!("../../../tests/vectors/executor-lifecycle/v1/replace_admitted_reply.json"),
    );

    let mut idle = choice_fixture(false, false);
    stabilize(&idle);
    register_bus(&idle);
    reply_prompt(&mut idle, json!({"stopReason":"end_turn"}));
    let (idle, row) = list(&idle, "vec-list-idle");
    assert!(row.ready_for_work && row.interrupt.is_none(), "{row:?}");
    pinned(
        "list_reply_idle.json",
        &idle,
        include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply_idle.json"),
    );
}

/// The standard choice fixture with the profile flag on and the configuration edited first.
fn choice_fixture_with(edit: &mut dyn FnMut(&mut crate::control::OwnerConfig)) -> Fixture {
    let mut f = fixture_with_control(false, i64::MAX, Some(16), None, None, &mut |control| {
        control.profiles[0].typed_choices = true;
        edit(control);
    });
    f.driver.fixture_typed_choices();
    let id = queue(&f);
    assert!(submit(&mut f, id, EPOCH).0.unwrap());
    f
}
fn canary() -> String {
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).unwrap();
    format!("canary{}", hex::encode(random))
}
/// Claude's `one_question` with the message and the first option's value and title carrying
/// `token`; its free-text companion `question_0_custom` stays.
fn canary_question(token: &str) -> Value {
    let mut params = case(CLAUDE, "one_question");
    params["message"] = json!(format!("{token} question"));
    params["requestedSchema"]["properties"]["question_0"]["oneOf"][0] =
        json!({"const": format!("{token} label"), "title": format!("{token} label")});
    params
}

// K3: `status` names the parked choice by id, binding and select shapes, and carries no message
// or label; once the answer is delivered `last_choice` reads `response_submitted`.
#[test]
fn mc_choose_status_summary_is_metadata_only_and_last_choice_follows_delivery() {
    let token = canary();
    let mut f = choice_fixture(true, true);
    assert_eq!(status(&f).attention.pending_choice, None);
    let record = park(&mut f, 90, canary_question(&token));
    let report = status(&f);
    let summary = report
        .attention
        .pending_choice
        .clone()
        .expect("no pending_choice");
    assert_eq!(
        (
            summary.choice_id.as_str(),
            summary.turn_id.as_str(),
            summary.expires_at,
            summary.request_digest.as_str(),
            summary.policy_revision.as_str(),
            &summary.selects
        ),
        (
            record.choice_id.as_str(),
            "turn-2",
            record.expires_at,
            record.request_digest.as_str(),
            record.policy_revision.to_string().as_str(),
            &record.selects
        )
    );
    assert_eq!(report.last_choice, None);
    // Positive control: the live driver holds the canary the status must not.
    let view = serde_json::to_string(&f.driver.choice_view(&record.request_id).unwrap()).unwrap();
    assert_eq!(view.matches(&token).count(), 3, "{view}");
    let wire = serde_json::to_string(&report).unwrap();
    assert_eq!(
        wire.matches(&token).count(),
        0,
        "status carries a label: {wire}"
    );
    assert_eq!(
        choose(
            &f,
            choose_request(
                "k3",
                &record,
                answers(&[("question_0", &[&format!("{token} label")])])
            ),
            103
        ),
        None
    );
    let recorded = status(&f);
    assert_eq!(recorded.attention.pending_choice, None);
    assert_eq!(
        recorded.last_choice,
        Some(crate::protocol::LastChoice {
            choice_id: record.choice_id.clone(),
            state: "decision_recorded".into()
        })
    );
    let (sent, _) = write_choice(&mut f, &record.choice_id, 103);
    sent.unwrap();
    assert_eq!(
        status(&f).last_choice,
        Some(crate::protocol::LastChoice {
            choice_id: record.choice_id,
            state: "response_submitted".into()
        })
    );
}

// K4: `choose` takes both of interrupt's grant routes. A `node_sessions` grant loads, admits
// `choose` and still refuses `dispatch`; a template's `lifecycle_verbs` loads and admits it on
// the session the template dispatched.
#[test]
fn mc_choose_node_sessions_and_lifecycle_verbs_grants_admit_choose() {
    let mut f = choice_fixture(true, false);
    let record = park(&mut f, 91, case(CLAUDE, "one_question"));
    let pick = || answers(&[("question_0", &["Alpha 1"])]);
    assert_eq!(
        choose(&f, choose_request("ungranted", &record, pick()), 103).as_deref(),
        Some("grant_denied")
    );
    let mut f = choice_fixture_with(&mut |control| {
        control.grants.push(Grant {
            principal: "worker".into(),
            verb: Verb::Choose,
            target: GrantTarget::NodeSessions {},
        });
    });
    let record = park(&mut f, 89, case(CLAUDE, "one_question"));
    // The grant alone, held by nobody else: it covers `choose` on any session, never `dispatch`.
    let mut only = f.configuration.control.clone();
    only.grants = vec![Grant {
        principal: "holder".into(),
        verb: Verb::Choose,
        target: GrantTarget::NodeSessions {},
    }];
    assert_eq!(only.validate_config(false), Ok(()));
    {
        let mut journal = f.service.journal.lock().unwrap();
        let tx = journal.db.transaction().unwrap();
        let grant = |verb, target: &Target| {
            crate::journal::has_current_grant(&tx, &only, "holder", verb, target).unwrap()
        };
        let turn = Target::Turn {
            session_id: "any-session".into(),
            generation: 3,
            turn_id: "t".into(),
        };
        let team = Target::Team {
            team_id: "team".into(),
        };
        assert!(grant(Verb::Choose, &turn));
        assert!(!grant(Verb::Dispatch, &team));
        assert!(!grant(Verb::Replace, &turn));
    }
    assert_eq!(
        choose(&f, choose_request("node", &record, pick()), 103),
        None
    );
    assert_eq!(state(&f, &record.choice_id), "decision_recorded");

    let mut delegated = choice_fixture_with(&mut |control| {
        control.defaults[0].lifecycle_verbs.push(Verb::Choose);
    });
    assert_eq!(
        delegated.configuration.control.validate_config(false),
        Ok(())
    );
    let record = park(&mut delegated, 92, case(CLAUDE, "one_question"));
    assert_eq!(
        choose(
            &delegated,
            choose_request("delegated", &record, pick()),
            103
        ),
        None
    );
    assert_eq!(state(&delegated, &record.choice_id), "decision_recorded");
}

fn choice_read_request(id: &str, record: &ChoiceRecord) -> ControlRequest {
    ControlRequest {
        version: 1,
        request_id: id.into(),
        target: Some(Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: record.turn_id.clone(),
        }),
        action: Action::Choice(crate::protocol::ChoiceArgs {
            choice_id: record.choice_id.clone(),
        }),
        deadline: None,
    }
}
fn read_choice(
    f: &Fixture,
    id: &str,
    record: &ChoiceRecord,
    at: i64,
) -> Result<ControlReply, String> {
    f.service
        .lifecycle(peer(), choice_read_request(id, record), at)
        .map_err(|code| code.to_string())
}
/// The fixture's supervisor socket, bound and private, as the runtime binds it.
fn supervisor_listener(f: &Fixture) -> (std::os::unix::net::UnixListener, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let socket =
        crate::supervisor::supervisor_socket(&f.configuration.paths.runtime_root, "session-1", 1);
    let parent = socket.parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    (listener, socket)
}
/// One connection within 5 s, so a read that never connects cannot hang the test.
fn accept_within(
    listener: &std::os::unix::net::UnixListener,
) -> Option<std::os::unix::net::UnixStream> {
    listener.set_nonblocking(true).unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < until {
        if let Ok((stream, _)) = listener.accept() {
            stream.set_nonblocking(false).unwrap();
            return Some(stream);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    None
}
/// Serves one supervisor connection with the runtime's `ReadChoice` answer, from `driver` and the
/// journal file under `f`, for the runtime bound as `binding`.
fn serve_once(
    listener: &std::os::unix::net::UnixListener,
    f: &Fixture,
    driver: &Driver,
    binding: &NativeBinding,
) {
    let Some(mut stream) = accept_within(listener) else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let request: crate::supervisor::SupervisorRequest =
        crate::supervisor::read_frame_until(&stream, deadline).unwrap();
    let journal = Journal::open_existing(&f.configuration.paths.journal).unwrap();
    answer_read_choice(&journal, driver, binding, &request, &mut stream, deadline).unwrap();
}
fn journal_rows(f: &Fixture) -> (i64, i64, i64) {
    let journal = f.service.journal.lock().unwrap();
    let count = |table: &str| -> i64 {
        journal
            .db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    (count("requests"), count("admissions"), count("audit"))
}

// K5: the `choice` read returns the live runtime's form (message, every select and option, no
// free-text property) and writes nothing; it needs the caller's current `choose` grant, and a
// settled, withdrawn, expired or interrupted choice reads the code `choose` gets, with no content.
#[test]
fn mc_choose_choice_read_serves_the_live_form_and_writes_nothing() {
    let token = canary();
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 93, canary_question(&token));
    let binding = native(&f);
    let (listener, _socket) = supervisor_listener(&f);
    let before = journal_rows(&f);
    let reply = std::thread::scope(|scope| {
        scope.spawn(|| serve_once(&listener, &f, &f.driver, &binding));
        read_choice(&f, "read-1", &record, 103)
    })
    .unwrap();
    assert_eq!(journal_rows(&f), before, "the read wrote a journal row");
    let view = reply.choice.clone().expect("no choice in the reply");
    let form = f.driver.choice_view(&record.request_id).unwrap();
    assert_eq!(
        (
            view.choice_id.as_str(),
            view.expires_at,
            &view.message,
            &view.selects
        ),
        (
            record.choice_id.as_str(),
            record.expires_at,
            &form.message,
            &form.selects
        )
    );
    assert!(view.message.contains(&token));
    assert!(view.selects[0]
        .options
        .iter()
        .any(|o| o.title.contains(&token)));
    let wire = serde_json::to_string(&reply).unwrap();
    assert!(!wire.contains("question_0_custom"), "{wire}");
    assert_eq!(
        reply.receipt.admission,
        crate::protocol::Admission::NotAdmitted
    );

    // Without a current `choose` grant: refused before any runtime I/O.
    let mut ungranted = choice_fixture(true, false);
    let record = park(&mut ungranted, 93, canary_question(&token));
    assert_eq!(
        read_choice(&ungranted, "read-ungranted", &record, 103)
            .err()
            .as_deref(),
        Some("grant_denied")
    );
}

/// The read of a choice past `pending` gets the code `choose` gets at that moment, no content.
#[test]
fn mc_choose_choice_read_refuses_settled_choices_with_the_choose_code() {
    let pick = |_: &ChoiceRecord| answers(&[("question_0", &["Alpha 1"])]);
    let same = |f: &Fixture, record: &ChoiceRecord, label: &str, at: i64, expected: &str| {
        let read = read_choice(f, &format!("read-{label}"), record, at);
        let answer = choose(
            f,
            choose_request(&format!("choose-{label}"), record, pick(record)),
            at,
        );
        assert_eq!(
            read.as_ref().err().map(String::as_str),
            Some(expected),
            "{label}"
        );
        assert_eq!(answer.as_deref(), Some(expected), "{label}");
    };
    // Answered.
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 94, case(CLAUDE, "one_question"));
    assert_eq!(
        choose(&f, choose_request("answer", &record, pick(&record)), 103),
        None
    );
    same(&f, &record, "answered", 103, "already_consumed");
    // Withdrawn.
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 95, case(CLAUDE, "one_question"));
    let bound = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .withdraw_choice(&bound, &RequestId::Number(95))
        .unwrap();
    same(&f, &record, "withdrawn", 103, "choice_withdrawn");
    // Expired by the sweep, and past its deadline while still pending.
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 96, case(CLAUDE, "one_question"));
    let pending_expired = read_choice(&f, "read-late", &record, record.expires_at);
    let choose_expired = choose(
        &f,
        choose_request("choose-late", &record, pick(&record)),
        record.expires_at,
    );
    assert_eq!(
        pending_expired.as_ref().err().cloned(),
        choose_expired,
        "a pending row past its deadline"
    );
    assert!(pending_expired.is_err());
    let bound = native(&f);
    f.service
        .journal
        .lock()
        .unwrap()
        .expire_native_choices(&bound, record.expires_at)
        .unwrap();
    same(&f, &record, "expired", 103, "already_consumed");
    // Interrupted.
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 97, case(CLAUDE, "one_question"));
    interrupt(&mut f);
    same(&f, &record, "interrupted", 103, "stale_turn");
}

// K5 (C1, C2): the runtime answers only for the row's own question. A runtime whose driver holds
// a different question under the same native id, a new transport epoch, an absent or dead
// runtime, a runtime that closes without answering and one that never answers all read
// `not_found` with no content.
#[test]
fn mc_choose_choice_read_is_not_found_unless_the_live_runtime_holds_that_question() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 98, case(CLAUDE, "one_question"));
    let binding = native(&f);
    // Another question under the same native id, in another driver (RED 2's restarted driver).
    let mut other = choice_fixture(true, true);
    let moved = park(&mut other, 98, case(CODEX, "four_questions"));
    assert_eq!(moved.request_id, record.request_id);
    assert_ne!(moved.request_digest, record.request_digest);
    let (listener, socket) = supervisor_listener(&f);
    let not_found = Some("not_found");
    let read = std::thread::scope(|scope| {
        scope.spawn(|| serve_once(&listener, &f, &other.driver, &binding));
        read_choice(&f, "read-moved", &record, 103)
    });
    assert_eq!(
        read.as_ref().err().map(String::as_str),
        not_found,
        "{read:?}"
    );
    // The same driver behind a new transport epoch.
    let mut restarted = binding.clone();
    restarted.transport_epoch = "epoch-2".into();
    let read = std::thread::scope(|scope| {
        scope.spawn(|| serve_once(&listener, &f, &f.driver, &restarted));
        read_choice(&f, "read-epoch", &record, 103)
    });
    assert_eq!(
        read.as_ref().err().map(String::as_str),
        not_found,
        "{read:?}"
    );
    // Control in the same run: the right driver and epoch answer.
    let read = std::thread::scope(|scope| {
        scope.spawn(|| serve_once(&listener, &f, &f.driver, &binding));
        read_choice(&f, "read-control", &record, 103)
    });
    assert!(read.is_ok_and(|reply| reply.choice.is_some()));
    // A runtime that reads the request and closes (an older runtime that cannot decode it).
    let read = std::thread::scope(|scope| {
        scope.spawn(|| drop(accept_within(&listener)));
        read_choice(&f, "read-eof", &record, 103)
    });
    assert_eq!(
        read.as_ref().err().map(String::as_str),
        not_found,
        "{read:?}"
    );
    // A runtime that never answers: the read gives up at its deadline.
    let started = std::time::Instant::now();
    let read = std::thread::scope(|scope| {
        let held = scope.spawn(|| accept_within(&listener));
        let read = read_choice(&f, "read-silent", &record, 103);
        drop(held.join());
        read
    });
    assert_eq!(
        read.as_ref().err().map(String::as_str),
        not_found,
        "{read:?}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(6));
    // A dead runtime: the socket file remains and nobody listens.
    drop(listener);
    let read = read_choice(&f, "read-dead", &record, 103);
    assert_eq!(
        read.as_ref().err().map(String::as_str),
        not_found,
        "{read:?}"
    );
    // No runtime at all.
    std::fs::remove_file(&socket).unwrap();
    let read = read_choice(&f, "read-absent", &record, 103);
    assert_eq!(
        read.as_ref().err().map(String::as_str),
        not_found,
        "{read:?}"
    );
}

// The executor-produced replies Mission Control maps (K9): `choose` refused withdrawn, consumed
// and stale-turn, and the admitted `choose`.
#[test]
fn choose_replies_match_real_wire_vectors() {
    let wire = |r: ControlReply| {
        serde_json::to_string(&crate::unix::WireReply::Ok { result: r }).unwrap() + "\n"
    };
    let reply =
        |f: &Fixture, request: ControlRequest| f.service.lifecycle(peer(), request, 103).unwrap();
    let pick = answers(&[("question_0", &["Alpha 1"])]);
    let list = |f: &Fixture, id: &str| {
        let reply = f
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: id.into(),
                    target: None,
                    action: Action::List(crate::protocol::ListArgs { max_sessions: 64 }),
                    deadline: None,
                },
                105,
            )
            .unwrap();
        let status = reply.list.as_ref().unwrap().sessions[0].status.clone();
        (serde_json::to_string_pretty(&reply).unwrap() + "\n", status)
    };
    let mut f = choice_fixture(true, true);
    let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
    crate::lifecycle::tests::stabilize_wire_template(&f);
    f.service.journal.lock().unwrap().runtime_policy = policy;
    register_bus(&f);
    let mut record = park(&mut f, 99, case(CLAUDE, "one_question"));
    // A fixed choice id, so the list bytes are stable.
    record.choice_id = "c".repeat(32);
    f.service
        .journal
        .lock()
        .unwrap()
        .db
        .execute(
            "UPDATE native_choices SET choice_id=?1,record=json_set(record,'$.choice_id',?1)",
            [&record.choice_id],
        )
        .unwrap();
    let (pending, row) = list(&f, "vec-list-pending-choice");
    assert_eq!(
        row.attention
            .pending_choice
            .as_ref()
            .map(|p| p.choice_id.as_str()),
        Some(record.choice_id.as_str())
    );
    pinned(
        "list_reply_pending_choice.json",
        &pending,
        include_str!("../../../tests/vectors/executor-lifecycle/v1/list_reply_pending_choice.json"),
    );
    let stale = {
        let mut request = choose_request("vec-choose-stale", &record, pick.clone());
        request.target = Some(Target::Turn {
            session_id: "session-1".into(),
            generation: 1,
            turn_id: "turn-1".into(),
        });
        reply(&f, request)
    };
    assert_eq!(denial(&stale).as_deref(), Some("stale_turn"));
    pinned(
        "choose_stale_turn_reply.json",
        &wire(stale),
        include_str!("../../../tests/vectors/executor-lifecycle/v1/choose_stale_turn_reply.json"),
    );
    let admitted = reply(&f, choose_request("vec-choose-ok", &record, pick.clone()));
    assert_eq!(denial(&admitted), None);
    pinned(
        "choose_admitted_reply.json",
        &wire(admitted),
        include_str!("../../../tests/vectors/executor-lifecycle/v1/choose_admitted_reply.json"),
    );
    let (sent, _) = write_choice(&mut f, &record.choice_id, 103);
    sent.unwrap();
    let (answered, row) = list(&f, "vec-list-choice-answered");
    assert_eq!(
        row.last_choice,
        Some(crate::protocol::LastChoice {
            choice_id: record.choice_id.clone(),
            state: "response_submitted".into()
        })
    );
    pinned(
        "list_reply_choice_answered.json",
        &answered,
        include_str!(
            "../../../tests/vectors/executor-lifecycle/v1/list_reply_choice_answered.json"
        ),
    );
    let consumed = reply(
        &f,
        choose_request("vec-choose-consumed", &record, pick.clone()),
    );
    assert_eq!(denial(&consumed).as_deref(), Some("already_consumed"));
    pinned(
        "choose_consumed_reply.json",
        &wire(consumed),
        include_str!("../../../tests/vectors/executor-lifecycle/v1/choose_consumed_reply.json"),
    );
    let mut w = choice_fixture(true, true);
    let record = park(&mut w, 100, case(CLAUDE, "one_question"));
    let bound = native(&w);
    w.service
        .journal
        .lock()
        .unwrap()
        .withdraw_choice(&bound, &RequestId::Number(100))
        .unwrap();
    let withdrawn = reply(&w, choose_request("vec-choose-withdrawn", &record, pick));
    assert_eq!(denial(&withdrawn).as_deref(), Some("choice_withdrawn"));
    pinned(
        "choose_withdrawn_reply.json",
        &wire(withdrawn),
        include_str!("../../../tests/vectors/executor-lifecycle/v1/choose_withdrawn_reply.json"),
    );
}

#[test]
fn f3_submit_choice_tx2_busy_retries_and_writes_once() {
    let mut f = choice_fixture(true, true);
    let record = park(&mut f, 101, case(CLAUDE, "one_question"));
    let pick = answers(&[("question_0", &["Alpha 1"])]);
    assert_eq!(
        choose(&f, choose_request("f3-choice-busy", &record, pick), 104),
        None
    );

    type BusyHook = Box<dyn FnMut(i32) -> bool>;
    thread_local! {
        static BUSY_HOOK: std::cell::RefCell<Option<BusyHook>> =
            std::cell::RefCell::new(None);
    }
    fn busy_dispatch(attempts: i32) -> bool {
        BUSY_HOOK.with(|cell| cell.borrow_mut().as_mut().is_some_and(|cb| cb(attempts)))
    }
    struct BusyHookGuard;
    impl Drop for BusyHookGuard {
        fn drop(&mut self) {
            BUSY_HOOK.with(|cell| *cell.borrow_mut() = None);
        }
    }
    let _hook_guard = BusyHookGuard;
    let (busy_tx, busy_rx) = std::sync::mpsc::channel();
    let triggered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let triggered_cb = std::sync::Arc::clone(&triggered);
    let released_cb = std::sync::Arc::clone(&released);
    BUSY_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move |_attempts| {
            if !triggered_cb.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let _ = busy_tx.send(());
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !released_cb.load(std::sync::atomic::Ordering::SeqCst) {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            true
        }));
    });
    let journal_path = {
        let j = f.service.journal.lock().unwrap();
        j.db.busy_handler(Some(busy_dispatch)).unwrap();
        j.db.path().unwrap().to_owned()
    };
    let blocker = rusqlite::Connection::open(&journal_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let releaser = std::thread::spawn(move || {
        let recv = busy_rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = blocker.execute_batch("ROLLBACK");
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        recv.expect("writer never observed SQLITE_BUSY within 5s");
    });

    let (res, wire) = write_choice(&mut f, &record.choice_id, 105);
    releaser.join().unwrap();
    res.unwrap();
    assert_eq!(frames(&wire).len(), 1);
    assert_eq!(state(&f, &record.choice_id), "response_submitted");
}
