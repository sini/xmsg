//! The remote principal a node daemon presents for a forwarded call: accepted only on an
//! owner-qualified connection, never `owner`, bounded by the grants written for it.
use crate::{
    auth::{Grant, GrantTarget, OWNER_PRINCIPAL},
    caller_policy::{OWNER_RECORD, REMOTE_RECORD},
    control::{AdminCommand, ControlService, ErrorCode},
    lifecycle::tests::{fixture_with_turn_budget_at, peer, Fixture},
    protocol::{Target, Verb},
    runtime_config::RuntimeConfig,
    runtime_policy::RuntimePolicy,
};
use serde_json::{json, Value};

const OWNER_PROOF: &[u8] = b"remote-principal-fixture-owner-proof-0000";
const APPROVAL_PROOF: &[u8] = b"remote-principal-fixture-approval-proof-00";
const NOW: i64 = 1_700_000_000;
const PEER: &str = "collector.fixture";
const REMOTE: &str = "remote:collector.fixture/https://issuer.fixture#subject-1";

fn base() -> Fixture {
    fixture_with_turn_budget_at(false, i64::MAX, Some(16), None, None)
}
/// Owner trust on, the fixture's dispatch grant moved to `owner`, plus `extra` grants.
fn configuration(f: &Fixture, owner_trust: bool, extra: Vec<Grant>) -> RuntimeConfig {
    let mut c = f.configuration.clone();
    c.owner_trust = owner_trust;
    c.paths.journal = c.paths.journal.with_file_name("remote-principal-journal");
    c.control.grants[0].principal = OWNER_PRINCIPAL.into();
    c.control.grants.extend(extra);
    c
}
fn service(c: &RuntimeConfig) -> ControlService {
    let open = if c.owner_trust {
        ControlService::open_owner_trust
    } else {
        ControlService::open
    };
    open(
        &c.paths.journal,
        xmsg::client::current_uid(),
        c.control.clone(),
        crate::auth::ProvisionedCredentials::from_bytes(OWNER_PROOF, APPROVAL_PROOF).unwrap(),
    )
    .unwrap()
    .with_runtime_configuration(c.clone())
    .unwrap()
    .fixture_time(NOW)
}
fn grant(principal: &str, verb: Verb, target: GrantTarget) -> Grant {
    Grant {
        principal: principal.into(),
        verb,
        target,
    }
}
fn team() -> GrantTarget {
    GrantTarget::Team {
        team_id: "team".into(),
    }
}
fn remote() -> Value {
    json!({"principal": REMOTE, "peer": PEER, "requested_at": 1_700_000_000_000_i64})
}
fn dispatch_request(id: &str) -> Value {
    json!({"version":1,"request_id":id,"target":{"kind":"team","team_id":"team"},"verb":"dispatch",
        "args":{"brief":"brief","requested":{}},"deadline":null})
}
fn list_request(id: &str) -> Value {
    json!({"version":1,"request_id":id,"target":null,"verb":"list","args":{"max_sessions":64},"deadline":null})
}
fn status_request(id: &str, session: &str) -> Value {
    json!({"version":1,"request_id":id,"target":{"kind":"execution","session_id":session,"generation":1},
        "verb":"status","args":{"max_events":8,"max_text_bytes":1024},"deadline":null})
}
/// One frame through the production lifecycle handler, over a same-UID socket pair.
fn call(service: &ControlService, frame: Value) -> Value {
    use std::io::{BufRead, Write};
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut body = serde_json::to_vec(&frame).unwrap();
    body.push(b'\n');
    theirs.write_all(&body).unwrap();
    service.handle_lifecycle_connection(ours).unwrap();
    let mut reply = String::new();
    std::io::BufReader::new(theirs)
        .read_line(&mut reply)
        .unwrap();
    serde_json::from_str(&reply).unwrap()
}
fn as_owner(service: &ControlService, request: Value) -> Value {
    call(service, json!({ "request": request }))
}
fn as_remote(service: &ControlService, request: Value) -> Value {
    call(service, json!({ "request": request, "remote": remote() }))
}
fn state(reply: &Value) -> &str {
    reply["result"]["receipt"]["authorization"]["state"]
        .as_str()
        .unwrap_or_else(|| panic!("no authorization state: {reply}"))
}
fn listed(reply: &Value) -> usize {
    assert_eq!(reply["status"], "ok", "{reply}");
    reply["result"]["list"]["sessions"]
        .as_array()
        .unwrap_or_else(|| panic!("no list: {reply}"))
        .len()
}
fn receipt(service: &ControlService, admission: i64) -> Value {
    let journal = service.journal.lock().unwrap();
    let raw: String = journal
        .db
        .query_row(
            "SELECT receipt FROM caller_receipts WHERE admission_id=?1",
            [admission],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&raw).unwrap()
}

// FS-5 (executor leg): `remote` is accepted only alone, well formed, on an owner-trust connection.
#[test]
fn remote_with_caller_context_or_without_owner_trust_is_refused() {
    let f = base();
    let on = service(&configuration(&f, true, vec![]));
    let both = call(
        &on,
        json!({"request": dispatch_request("both"), "remote": remote(),
            "caller_context": {"kind":"codex","session_id":"00000000-0000-4000-8000-000000000000",
                "thread_id":"00000000-0000-4000-8000-000000000001","turn_id":null}}),
    );
    assert_eq!(both["status"], "error", "{both}");
    assert_eq!(both["code"], "malformed_frame", "{both}");
    for bad in [
        json!({"principal": OWNER_PRINCIPAL, "peer": PEER, "requested_at": 1}),
        json!({"principal": "remote:other.peer/iss#sub", "peer": PEER, "requested_at": 1}),
        json!({"principal": REMOTE, "peer": PEER, "requested_at": 0}),
        json!({"principal": REMOTE, "peer": PEER, "requested_at": 1, "actor": "owner"}),
    ] {
        let reply = call(
            &on,
            json!({"request": dispatch_request("bad"), "remote": bad}),
        );
        assert_eq!(reply["status"], "error", "{bad}: {reply}");
        assert_eq!(reply["code"], "malformed_frame", "{bad}: {reply}");
    }
    let off = {
        let f = base();
        let c = configuration(&f, false, vec![]);
        // Without owner trust the handler reads a bare request; a remote frame is malformed.
        let reply = call(
            &service(&c),
            json!({"request": dispatch_request("off"), "remote": remote()}),
        );
        (reply, f)
    };
    assert_eq!(off.0["status"], "error", "{}", off.0);
    let journal = on.journal.lock().unwrap();
    let admissions: i64 = journal
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(admissions, 0);
}

// FS-3 (list): with only owner grants, the remote principal sees none of owner's sessions.
#[test]
fn remote_list_with_only_owner_grants_sees_no_session() {
    let f = base();
    let service = service(&configuration(&f, true, vec![]));
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner-1"))),
        "allowed"
    );
    assert_eq!(listed(&as_owner(&service, list_request("owner-list"))), 1);
    assert_eq!(listed(&as_remote(&service, list_request("remote-list"))), 0);
    let status = as_remote(&service, status_request("remote-status", "session-1"));
    assert_eq!(state(&status), "denied", "{status}");
}

// FS-3 (dispatch): a remote dispatch grant admits and the launch recheck names `remote:`.
#[test]
fn remote_dispatch_runs_as_the_remote_principal_and_rechecks_its_receipt() {
    let f = base();
    let denied_only = service(&configuration(&f, true, vec![]));
    let refused = as_remote(&denied_only, dispatch_request("no-grant"));
    assert_eq!(state(&refused), "denied", "{refused}");
    assert_eq!(
        refused["result"]["receipt"]["authorization"]["code"],
        "grant_denied"
    );
    drop(denied_only);

    let f = base();
    let c = configuration(&f, true, vec![grant(REMOTE, Verb::Dispatch, team())]);
    let service = service(&c);
    let admitted = as_remote(&service, dispatch_request("remote-1"));
    assert_eq!(state(&admitted), "allowed", "{admitted}");
    let saved = receipt(&service, 1);
    assert_eq!(saved["record_id"], REMOTE_RECORD);
    assert_eq!(saved["context"]["principal"], REMOTE);
    assert_eq!(
        saved["context"]["scope"],
        json!({"source":"remote","peer":PEER})
    );
    {
        let journal = service.journal.lock().unwrap();
        let principal: String = journal
            .db
            .query_row("SELECT principal FROM admissions WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(principal, REMOTE);
        let delegated: i64 = journal
            .db
            .query_row(
                "SELECT COUNT(*) FROM session_delegations WHERE principal=?1",
                [REMOTE],
                |r| r.get(0),
            )
            .unwrap();
        assert!(delegated > 0);
    }
    // The remote principal now sees the session it dispatched, and only that one.
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner-1"))),
        "allowed"
    );
    assert_eq!(listed(&as_remote(&service, list_request("mine"))), 1);

    let journal = service.journal.lock().unwrap();
    let child = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(child.callers.require(&journal.db, 1, 1, 100), Ok(()));
    let original = serde_json::to_string(&saved).unwrap();
    // A receipt rewritten to `owner`, in whole or in any one part, fails both shapes.
    let rewrites: [&[(&str, Value)]; 4] = [
        &[
            ("$.context.principal", json!(OWNER_PRINCIPAL)),
            ("$.context.scope", json!({"source":"owner"})),
            ("$.record_id", json!(OWNER_RECORD)),
        ],
        &[("$.record_id", json!(OWNER_RECORD))],
        &[("$.context.scope", json!({"source":"owner"}))],
        &[("$.context.scope.peer", json!("other.peer"))],
    ];
    for rewrite in rewrites {
        for (field, value) in rewrite {
            journal
                .db
                .execute(
                    "UPDATE caller_receipts SET receipt=json_set(receipt,?1,json(?2)) WHERE admission_id=1",
                    rusqlite::params![field, value.to_string()],
                )
                .unwrap();
        }
        assert_eq!(
            child.callers.require(&journal.db, 1, 1, 100),
            Err(ErrorCode::CallerQualificationUnavailable),
            "{rewrite:?}"
        );
        journal
            .db
            .execute(
                "UPDATE caller_receipts SET receipt=?1 WHERE admission_id=1",
                [&original],
            )
            .unwrap();
        assert_eq!(child.callers.require(&journal.db, 1, 1, 100), Ok(()));
    }
    // The admission row itself rewritten to `owner` no longer matches the receipt.
    journal
        .db
        .execute("UPDATE admissions SET principal='owner' WHERE id=1", [])
        .unwrap();
    assert_eq!(
        child.callers.require(&journal.db, 1, 1, 100),
        Err(ErrorCode::CallerQualificationUnavailable)
    );
}

// Revoking the remote record ends remote admission and recheck; the owner record is separate.
#[test]
fn revoking_the_remote_record_refuses_remote_admission_and_recheck_only() {
    let f = base();
    let c = configuration(&f, true, vec![grant(REMOTE, Verb::Dispatch, team())]);
    let service = service(&c);
    assert_eq!(
        state(&as_remote(&service, dispatch_request("before"))),
        "allowed"
    );
    service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::RevokeCallerQualification {
                request_id: "revoke".into(),
                expected_revision: 1,
                record_id: REMOTE_RECORD.into(),
                record_revision: 1,
            },
            100,
        )
        .unwrap();
    let after = as_remote(&service, dispatch_request("after"));
    assert_eq!(
        after["result"]["receipt"]["authorization"]["code"], "caller_qualification_unavailable",
        "{after}"
    );
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner"))),
        "allowed"
    );
    let journal = service.journal.lock().unwrap();
    let child = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(
        child.callers.require(&journal.db, 1, 1, 100),
        Err(ErrorCode::CallerQualificationUnavailable)
    );
}

// FS-4b (status): `node_sessions` opens owner-dispatched sessions to status, and nothing else.
#[test]
fn node_sessions_status_grant_shows_owner_sessions_to_the_remote_principal() {
    let f = base();
    let service = service(&configuration(
        &f,
        true,
        vec![grant(REMOTE, Verb::Status, GrantTarget::NodeSessions {})],
    ));
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner-1"))),
        "allowed"
    );
    assert_eq!(listed(&as_remote(&service, list_request("remote-list"))), 1);
    let status = as_remote(&service, status_request("remote-status", "session-1"));
    assert_eq!(state(&status), "allowed", "{status}");
    // It does not make the caller `owner`: a dispatch is still refused.
    let dispatch = as_remote(&service, dispatch_request("remote-dispatch"));
    assert_eq!(
        dispatch["result"]["receipt"]["authorization"]["code"], "grant_denied",
        "{dispatch}"
    );
}

#[test]
fn node_sessions_matches_executions_and_turns_never_a_team() {
    let target = GrantTarget::NodeSessions {};
    assert!(target.matches(&Target::Execution {
        session_id: "s".into(),
        generation: 1
    }));
    assert!(target.matches(&Target::Turn {
        session_id: "s".into(),
        generation: 1,
        turn_id: "t".into()
    }));
    assert!(!target.matches(&Target::Team {
        team_id: "team".into()
    }));
    assert!(!target.matches(&Target::Session {
        session_id: "s".into()
    }));
    assert_eq!(
        serde_json::to_value(&target).unwrap(),
        json!({"kind":"node_sessions"})
    );
    assert!(serde_json::from_value::<GrantTarget>(json!({"kind":"node_sessions","x":1})).is_err());
}

// Remote approval extends the staged node_sessions verbs.
#[test]
fn node_sessions_accepts_stop_but_refuses_dispatch_and_later_verbs() {
    let f = base();
    for verb in [
        Verb::Status,
        Verb::Result,
        Verb::Stop,
        Verb::Interrupt,
        Verb::Approve,
        Verb::Choose,
        Verb::Events,
    ] {
        let c = configuration(
            &f,
            true,
            vec![grant(REMOTE, verb.clone(), GrantTarget::NodeSessions {})],
        );
        assert_eq!(c.control.validate_config(false), Ok(()), "{verb:?}");
    }
    for verb in [Verb::Dispatch, Verb::Send, Verb::List, Verb::Replace] {
        let c = configuration(
            &f,
            true,
            vec![grant(REMOTE, verb.clone(), GrantTarget::NodeSessions {})],
        );
        let error = c.control.validate_config(false).unwrap_err();
        let named = serde_json::to_string(&verb).unwrap();
        assert!(
            error.contains("node_sessions") && error.contains(&named),
            "{verb:?}: {error}"
        );
    }
}

#[test]
fn executor_remote_gate_refuses_every_unstaged_verb_before_admission() {
    let f = base();
    let service = service(&configuration(&f, true, vec![]));
    let execution = json!({"kind":"execution","session_id":"session-1","generation":1});
    let turn = json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-1"});
    for (verb, target, args) in [
        ("send", &execution, json!({"text":"fixture"})),
        ("steer", &turn, json!({"text":"fixture"})),
        ("interrupt", &turn, json!({})),
        ("resume", &execution, json!({"kind":"reconnect"})),
        ("replace", &execution, json!({"reason":"operator"})),
        (
            "choose",
            &turn,
            json!({"choice_id":"c","request_digest":"d","policy_revision":"1","expires_at":1,
            "answers":{"q":["v"]}}),
        ),
        ("choice", &turn, json!({"choice_id":"c"})),
        (
            "approve",
            &turn,
            json!({"approval_id":"a","operation_digest":"0".repeat(64),
            "policy_revision":"r","expires_at":4_000_000_000_000_i64,"option_id":"o","decision":"allow_once"}),
        ),
    ] {
        let request = json!({"version":1,"request_id":"unstaged","target":target,"verb":verb,"args":args,"deadline":null});
        let reply = as_remote(&service, request);
        assert_eq!(reply["code"], "not_supported", "{verb}: {reply}");
        let journal = service.journal.lock().unwrap();
        for table in ["admissions", "audit"] {
            let rows: i64 = journal
                .db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(rows, 0, "{table} after {verb}");
        }
    }
}

fn revoke_remote(service: &ControlService) {
    service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::RevokeCallerQualification {
                request_id: "revoke".into(),
                expected_revision: 1,
                record_id: REMOTE_RECORD.into(),
                record_revision: 1,
            },
            NOW,
        )
        .unwrap();
}

#[test]
fn remote_incumbent_replays_its_receipt_after_revocation() {
    let f = base();
    let service = service(&configuration(
        &f,
        true,
        vec![grant(REMOTE, Verb::Dispatch, team())],
    ));
    let request = dispatch_request("replay-me");
    let first = as_remote(&service, request.clone());
    assert_eq!(state(&first), "allowed");
    revoke_remote(&service);
    let replay = as_remote(&service, request);
    assert_eq!(replay["result"]["replayed"], true, "{replay}");
    assert_eq!(replay["result"]["receipt"], first["result"]["receipt"]);
    let rows: i64 = service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT count(*) FROM admissions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn remote_stop_checks_the_revoked_record_before_touching_the_execution() {
    let f = base();
    let service = service(&configuration(
        &f,
        true,
        vec![grant(REMOTE, Verb::Stop, GrantTarget::NodeSessions {})],
    ));
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner-d"))),
        "allowed"
    );
    let stop = as_remote(
        &service,
        json!({"version":1,"request_id":"stop-1","target":{
        "kind":"execution","session_id":"session-1","generation":1},"verb":"stop","args":{},"deadline":null}),
    );
    assert_eq!(state(&stop), "allowed");
    let id: i64 = service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT id FROM admissions WHERE request_id='stop-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(matches!(
        service.journal.lock().unwrap().authorize_stop(id, NOW),
        Err(ErrorCode::UnknownTarget)
    ));
    revoke_remote(&service);
    assert!(matches!(
        service.journal.lock().unwrap().authorize_stop(id, NOW),
        Err(ErrorCode::GrantDenied)
    ));
}

// The daemon's executor leg, pinned by the shared vector the daemon's own test produces.
#[test]
fn the_shared_remote_envelope_runs_as_its_remote_principal() {
    let envelope: Value = serde_json::from_str(include_str!(
        "../../../tests/vectors/executor-lifecycle/v1/remote_list_envelope.json"
    ))
    .unwrap();
    let principal = envelope["remote"]["principal"].as_str().unwrap().to_owned();
    assert!(principal.starts_with("remote:"));
    let f = base();
    let without = service(&configuration(&f, true, vec![]));
    assert_eq!(
        state(&as_owner(&without, dispatch_request("owner-1"))),
        "allowed"
    );
    assert_eq!(listed(&call(&without, envelope.clone())), 0);
    drop(without);
    let f = base();
    let with = service(&configuration(
        &f,
        true,
        vec![grant(
            &principal,
            Verb::Status,
            GrantTarget::NodeSessions {},
        )],
    ));
    assert_eq!(
        state(&as_owner(&with, dispatch_request("owner-1"))),
        "allowed"
    );
    assert_eq!(listed(&call(&with, envelope)), 1);
}

#[test]
fn remote_effect_replay_precedes_freshness_and_binds_original_timestamp() {
    let f = base();
    let c = configuration(&f, true, vec![grant(REMOTE, Verb::Dispatch, team())]);
    let service = service(&c);
    let frame = |id, at| json!({"request":dispatch_request(id),"remote":{"principal":REMOTE,"peer":PEER,"requested_at":at}});
    let now = NOW * 1000;
    let original = frame("incumbent", now);
    let admitted = call(&service, original.clone());
    assert_eq!(state(&admitted), "allowed");
    assert_eq!(call(&service, original.clone())["result"]["replayed"], true);
    assert_eq!(
        call(&service, frame("incumbent", now + 1))["code"],
        "request_conflict"
    );
    assert_eq!(
        call(&service, frame("too-new", now + 30_001))["code"],
        "deadline_expired"
    );
    assert_eq!(
        call(&service, frame("too-old", now - 86_400_001))["code"],
        "deadline_expired"
    );
    let service = service.fixture_time(NOW + 86_401);
    let historical = call(&service, original);
    assert_eq!(historical["result"]["replayed"], true, "{historical}");
    assert_eq!(
        historical["result"]["receipt"],
        admitted["result"]["receipt"]
    );
    assert_eq!(
        call(&service, frame("late-new", now))["code"],
        "deadline_expired"
    );
    let journal = service.journal.lock().unwrap();
    let rows: i64 = journal
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn r4_remote_events_use_the_events_grant_and_recheck_revocation() {
    let f = base();
    let events = |id: &str| {
        json!({"version":1,"request_id":id,"target":{
        "kind":"execution","session_id":"session-1","generation":1},"verb":"events",
        "args":{"after":0,"max_events":32,"max_text_bytes":16384},"deadline":null})
    };
    for allowed in [false, true] {
        let mut configuration = configuration(
            &f,
            true,
            vec![
                grant(OWNER_PRINCIPAL, Verb::Status, GrantTarget::NodeSessions {}),
                grant(
                    REMOTE,
                    if allowed { Verb::Events } else { Verb::Status },
                    GrantTarget::NodeSessions {},
                ),
            ],
        );
        configuration.paths.journal =
            configuration
                .paths
                .journal
                .with_extension(if allowed { "allow" } else { "deny" });
        let service = service(&configuration);
        assert_eq!(
            state(&as_owner(&service, dispatch_request("owner-launch"))),
            "allowed"
        );
        let reply = as_remote(&service, events("remote-events"));
        if allowed {
            assert_eq!(reply["status"], "ok", "{reply}");
            assert!(reply["result"]["events"]["rows"].is_array(), "{reply}");
            revoke_remote(&service);
            let after = as_remote(&service, events("remote-events-after-revoke"));
            assert_eq!(after["code"], "caller_qualification_unavailable", "{after}");
            assert!(after["result"].is_null(), "{after}");
            assert_eq!(as_owner(&service, events("local-events"))["status"], "ok");
        } else {
            assert_eq!(reply["code"], "grant_denied", "{reply}");
            assert!(reply["result"].is_null(), "{reply}");
        }
    }
}
