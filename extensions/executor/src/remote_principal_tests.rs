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
const LEAD: &str = "018fc333-5c8b-7b11-98da-30b40f022999@collector.fixture";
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
    let golden = br#"{"principal":"remote:collector.fixture/https://issuer.fixture#subject-1","peer":"collector.fixture","requested_at":1700000000000}"#;
    let caller: crate::control::RemoteCaller = serde_json::from_value(remote()).unwrap();
    assert!(caller.valid());
    assert_eq!(serde_json::to_vec(&caller).unwrap(), golden);
    assert_eq!(
        serde_json::from_slice::<xmsg::client::remote_caller::RemoteCaller>(golden).unwrap(),
        caller
    );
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

#[test]
fn teams_agent_dispatch_requires_its_own_grant_and_exact_brief_lead() {
    let principal = format!("agent:{LEAD}");
    let brief = "team-brief-0123456789abcdef0123456789abcdef";
    let frame = |id: &str, address: &str| {
        let mut request = dispatch_request(id);
        request["args"]["requested"] = json!({
            "initial_message": brief,
            "replyable_brief_required": true,
        });
        json!({
            "request": request,
            "remote": {"principal":principal, "peer":PEER, "requested_at":NOW * 1000},
            "lead_address": address,
        })
    };
    let no_grant = base();
    let denied = service(&configuration(&no_grant, true, vec![]));
    let refused = call(&denied, frame("teams-denied", LEAD));
    assert_eq!(state(&refused), "denied", "{refused}");
    assert_eq!(
        refused["result"]["receipt"]["authorization"]["code"],
        "grant_denied"
    );

    let has_grant = base();
    let config = configuration(
        &has_grant,
        true,
        vec![grant(&principal, Verb::Dispatch, team())],
    );
    let exact = service(&config);
    let caps = call(&exact, json!({"teams_capabilities":true}));
    assert_eq!(caps["result"]["remote_session_controls"], true);
    assert_eq!(caps["result"]["brief_status_projection"], true);
    for (id, actor) in [
        ("human", remote()),
        (
            "non-instance",
            json!({"principal":"agent:worker@collector.fixture","peer":PEER,"requested_at":NOW*1000}),
        ),
        (
            "other-peer",
            json!({"principal":principal,"peer":"other.fixture","requested_at":NOW*1000}),
        ),
    ] {
        let mut invalid = frame(id, LEAD);
        invalid["remote"] = actor;
        assert_eq!(call(&exact, invalid)["code"], "malformed_frame", "{id}");
    }
    let misbound = call(
        &exact,
        frame("teams-misbound", "different@collector.fixture"),
    );
    assert_eq!(misbound["code"], "malformed_frame", "{misbound}");
    let unqualified_template = call(&exact, frame("teams-unsupported", LEAD));
    assert_eq!(
        state(&unqualified_template),
        "denied",
        "{unqualified_template}"
    );
    assert_eq!(
        unqualified_template["result"]["receipt"]["authorization"]["code"],
        "replyable_brief_unsupported"
    );

    let no_lead = call(
        &exact,
        json!({
            "request":dispatch_request("teams-unbound"),
            "remote":{"principal":principal,"peer":PEER,"requested_at":NOW*1000},
        }),
    );
    assert_eq!(no_lead["code"], "not_supported", "{no_lead}");
    let mut not_replyable = frame("teams-without-reply", LEAD);
    not_replyable["request"]["args"]["requested"]["replyable_brief_required"] = json!(false);
    assert_eq!(call(&exact, not_replyable)["code"], "not_supported");
}

#[test]
fn teams_stop_forwarding_rechecks_generation_and_scopes_lookup() {
    let f = base();
    let principal = format!("agent:{LEAD}");
    let c = configuration(
        &f,
        true,
        [Verb::Status, Verb::Stop]
            .into_iter()
            .map(|verb| grant(&principal, verb, GrantTarget::NodeSessions {}))
            .collect(),
    );
    let service = service(&c);
    let launch = call(
        &service,
        json!({"request":dispatch_request("launch"),"lead_address":LEAD}),
    );
    assert_eq!(state(&launch), "allowed", "{launch}");
    let remote = json!({"principal":principal,"peer":PEER,"requested_at":NOW*1000});
    let run = |command: Value, actor: &Value| {
        call(&service, json!({"session_control":command,"remote":actor}))
    };
    let stop = |operation, generation| {
        json!({
            "operation_id":operation,
            "action":{"stop":{
                "node":c.control.local_host,
                "session_id":"session-1",
                "generation":generation,
                "turn_id":null,
            }},
        })
    };
    let interrupt = json!({"operation_id":"interrupt","action":{"interrupt":{
        "node":c.control.local_host,"session_id":"session-1","generation":1,"turn_id":"turn-1"
    }}});
    assert_eq!(
        run(json!({"prepare":interrupt}), &remote)["code"],
        "not_supported"
    );
    let direct = call(
        &service,
        json!({"request":{
        "version":1,"request_id":"direct","verb":"stop",
        "target":{"kind":"execution","session_id":"session-1","generation":1},"args":{}
    },"remote":remote}),
    );
    assert_eq!(direct["code"], "not_supported", "{direct}");
    let prepare = run(json!({"prepare":stop("stop-original",1)}), &remote);
    let token = prepare["result"]
        .get("prepared")
        .unwrap_or_else(|| panic!("{prepare}"));
    let foreign = run(
        json!({"lookup":{"operation_id":"stop-original"}}),
        &json!({"principal":"remote:collector.fixture/https://other.issuer#lead","peer":PEER,"requested_at":NOW*1000}),
    );
    assert_eq!(foreign["result"]["failure"], "not_found", "{foreign}");
    {
        let journal = service.journal.lock().unwrap();
        assert_eq!(
            journal
                .db
                .execute(
                    "UPDATE sessions SET generation=2 WHERE id='session-1' AND generation=1",
                    [],
                )
                .unwrap(),
            1
        );
    }
    let commit = run(json!({"commit":token}), &remote);
    assert_eq!(commit["result"]["failure"], "stale", "{commit}");
    let journal = service.journal.lock().unwrap();
    let stopped: i64 = journal
        .db
        .query_row(
            "SELECT COUNT(*) FROM admissions WHERE request_id='stop-original'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stopped, 0);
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
    assert_eq!(
        crate::control::forwarded_namespace(&principal),
        Some(crate::control::ForwardedNamespace::Human)
    );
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

// Remote interrupt and restart (Mission Control on a remote executor).
const OTHER_REMOTE: &str = "remote:collector.fixture/https://issuer.fixture#subject-2";

fn as_remote_at(service: &ControlService, principal: &str, at: i64, request: Value) -> Value {
    call(
        service,
        json!({"request": request, "remote": {"principal": principal, "peer": PEER, "requested_at": at}}),
    )
}
fn interrupt_request(id: &str, turn: &str) -> Value {
    json!({"version":1,"request_id":id,"target":{"kind":"turn","session_id":"session-1",
        "generation":1,"turn_id":turn},"verb":"interrupt","args":{},"deadline":null})
}
fn replace_request(id: &str, reason: &str) -> Value {
    json!({"version":1,"request_id":id,"target":{"kind":"execution","session_id":"session-1",
        "generation":1},"verb":"replace","args":{"reason":reason},"deadline":null})
}
/// The denial code of a receipt, or the bare error code; `None` when admitted.
fn refusal(reply: &Value) -> Option<String> {
    let code = if reply["status"] == "error" {
        &reply["code"]
    } else {
        &reply["result"]["receipt"]["authorization"]["code"]
    };
    code.as_str().map(str::to_owned)
}
/// The interrupt record's state as the journal reports it, whoever dispatched the session.
fn interrupt_state_of(service: &ControlService) -> Value {
    let journal = service.journal.lock().unwrap();
    let report = crate::execution::journal_reports(
        &journal.db,
        &Target::Session {
            session_id: "session-1".into(),
        },
        NOW,
    )
    .unwrap()
    .0;
    serde_json::to_value(report.interrupt.map(|i| i.state)).unwrap()
}
/// Launches session-1 (admission 1, already dispatched) in `service`'s journal and starts
/// `turn-2` from the owner's send: the active turn the interrupt cells need.
fn start_turn(f: &mut Fixture, service: &ControlService) {
    let at = NOW;
    {
        let mut journal = service.journal.lock().unwrap();
        let lease = journal.reserve_launch(1, at).unwrap();
        journal.commit_spawn_intent(&lease, at).unwrap();
        journal
            .bind_native(
                &crate::lifecycle::NativeBinding {
                    identity: lease.identity.clone(),
                    native_session_id: "native".into(),
                    transport_epoch: crate::lifecycle::tests::EPOCH.into(),
                    native_mode: "default".into(),
                    native_model_id: f.driver.observed_model_id().unwrap().to_owned(),
                    expires_at: at + 3600,
                },
                at,
            )
            .unwrap();
        journal
            .mark_running(&lease.identity, std::process::id(), 0, at)
            .unwrap();
    }
    let send = json!({"version":1,"request_id":"owner-send","target":{"kind":"execution",
        "session_id":"session-1","generation":1},"verb":"send","args":{"text":"queued content"},"deadline":null});
    let sent = as_owner(service, send);
    assert_eq!(state(&sent), "allowed", "{sent}");
    let id: i64 = service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT id FROM admissions WHERE request_id='owner-send'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    service
        .journal
        .lock()
        .unwrap()
        .queue_native(id, &|| Ok(at))
        .unwrap();
    let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let submitted = {
        let mut io = crate::supervisor::DeadlineIo::new(
            &mut writer,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .unwrap();
        service.journal.lock().unwrap().submit_native(
            id,
            &mut f.driver,
            crate::lifecycle::tests::EPOCH,
            &|| Ok(at),
            &mut io,
        )
    };
    drop(writer);
    std::io::Read::read_to_end(&mut reader, &mut vec![]).unwrap();
    assert_eq!(submitted, Ok(true));
}
/// Owner trust, `extra` grants, `replace` in the template's lifecycle verbs, and the owner's
/// own send grant on session-1 (so the owner can start a turn on a session it did not dispatch).
fn lifecycle_configuration(f: &Fixture, extra: Vec<Grant>, name: &str) -> RuntimeConfig {
    let mut c = configuration(f, true, extra);
    c.paths.journal = c.paths.journal.with_extension(name);
    c.control.defaults[0].lifecycle_verbs.push(Verb::Replace);
    c.control.grants.push(grant(
        OWNER_PRINCIPAL,
        Verb::Send,
        GrantTarget::Session {
            session_id: "session-1".into(),
            generation: 1,
        },
    ));
    c
}

// R3: the remote gate stages `interrupt` and `replace` only with `reason: "interrupted"`; both
// reach admission (here `stale_turn` and `grant_denied`, no active turn and no grant).
#[test]
fn executor_remote_gate_admits_interrupt_and_interrupted_replace_only() {
    let f = base();
    let service = service(&configuration(&f, true, vec![]));
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner-d"))),
        "allowed"
    );
    let interrupt = as_remote(&service, interrupt_request("remote-int", "turn-1"));
    assert_eq!(
        refusal(&interrupt).as_deref(),
        Some("stale_turn"),
        "{interrupt}"
    );
    let replace = as_remote(&service, replace_request("remote-rep", "interrupted"));
    assert_eq!(
        refusal(&replace).as_deref(),
        Some("grant_denied"),
        "{replace}"
    );
    for reason in ["operator", "context_exhausted"] {
        let refused = as_remote(&service, replace_request(&format!("rep-{reason}"), reason));
        assert_eq!(refused["code"], "not_supported", "{reason}: {refused}");
    }
}

// R4: the grant forms for a remote principal on an active turn. `node_sessions` admits interrupt
// on a session someone else dispatched and never replace; the `lifecycle_verbs` delegation
// admits both, only for the principal that dispatched the session.
#[test]
fn remote_interrupt_and_restart_follow_the_per_verb_grant_forms() {
    // (a) node_sessions: an owner-dispatched session.
    let mut f = base();
    let service = service(&lifecycle_configuration(
        &f,
        vec![grant(REMOTE, Verb::Interrupt, GrantTarget::NodeSessions {})],
        "node-sessions",
    ));
    assert_eq!(
        state(&as_owner(&service, dispatch_request("owner-d"))),
        "allowed"
    );
    start_turn(&mut f, &service);
    let interrupt = as_remote(&service, interrupt_request("ns-int", "turn-2"));
    assert_eq!(refusal(&interrupt), None, "{interrupt}");
    assert_eq!(interrupt_state_of(&service), "requested");
    let replace = as_remote(&service, replace_request("ns-rep", "interrupted"));
    assert_eq!(
        refusal(&replace).as_deref(),
        Some("grant_denied"),
        "{replace}"
    );
    drop(service);

    // (b) and (c): a session P dispatched; P' (another sub) holds its own team dispatch grant.
    let mut f = base();
    let service = self::service(&lifecycle_configuration(
        &f,
        vec![
            grant(REMOTE, Verb::Dispatch, team()),
            grant(OTHER_REMOTE, Verb::Dispatch, team()),
        ],
        "delegated",
    ));
    let dispatched = as_remote(&service, dispatch_request("remote-d"));
    assert_eq!(state(&dispatched), "allowed", "{dispatched}");
    start_turn(&mut f, &service);
    let at = NOW * 1000;
    for (id, request) in [
        ("other-int", interrupt_request("other-int", "turn-2")),
        ("other-rep", replace_request("other-rep", "interrupted")),
    ] {
        let reply = as_remote_at(&service, OTHER_REMOTE, at, request);
        assert_eq!(
            refusal(&reply).as_deref(),
            Some("grant_denied"),
            "{id}: {reply}"
        );
    }
    let interrupt = as_remote(&service, interrupt_request("p-int", "turn-2"));
    assert_eq!(refusal(&interrupt), None, "{interrupt}");
    assert_eq!(interrupt_state_of(&service), "requested");
    let replace = as_remote(&service, replace_request("p-rep", "interrupted"));
    assert_eq!(refusal(&replace), None, "{replace}");
}

// R5: a remote interrupt or replace is a remote effect: replay precedes freshness, the input
// digest binds `requested_at`, and an old frame is refused.
#[test]
fn remote_interrupt_and_replace_are_fresh_replayable_remote_effects() {
    let mut f = base();
    let service = service(&lifecycle_configuration(
        &f,
        vec![grant(REMOTE, Verb::Dispatch, team())],
        "fresh",
    ));
    assert_eq!(
        state(&as_remote(&service, dispatch_request("remote-d"))),
        "allowed"
    );
    start_turn(&mut f, &service);
    let now = NOW * 1000;
    for (verb, request) in [
        ("interrupt", interrupt_request as fn(&str, &str) -> Value),
        ("replace", |id: &str, _: &str| {
            replace_request(id, "interrupted")
        }),
    ] {
        let original = request(&format!("{verb}-1"), "turn-2");
        let admitted = as_remote_at(&service, REMOTE, now, original.clone());
        assert_eq!(refusal(&admitted), None, "{verb}: {admitted}");
        let again = as_remote_at(&service, REMOTE, now, original.clone());
        assert_eq!(again["result"]["replayed"], true, "{verb}: {again}");
        let moved = as_remote_at(&service, REMOTE, now + 1, original);
        assert_eq!(moved["code"], "request_conflict", "{verb}: {moved}");
        let old = as_remote_at(
            &service,
            REMOTE,
            now - 86_400_001,
            request(&format!("{verb}-old"), "turn-2"),
        );
        assert_eq!(old["code"], "deadline_expired", "{verb}: {old}");
    }
}

#[test]
fn remote_lookup_only_returns_same_issuer_requests_with_no_existence_leak() {
    let f = base();
    let other_remote = "remote:collector.fixture/https://issuer.other#subject-2";
    let c = configuration(
        &f,
        true,
        vec![
            grant(REMOTE, Verb::Dispatch, team()),
            grant(other_remote, Verb::Dispatch, team()),
        ],
    );
    let service = service(&c);
    let admitted = as_remote(&service, dispatch_request("remote-op-1"));
    assert_eq!(state(&admitted), "allowed", "{admitted}");
    let lookup_req = |id: &str| {
        json!({
            "version": 1,
            "request_id": id,
            "target": null,
            "verb": "lookup",
            "args": {"request_id": id},
            "deadline": null,
        })
    };
    let same = as_remote(&service, lookup_req("remote-op-1"));
    assert_eq!(same["status"], "ok", "{same}");
    assert_eq!(same["result"]["receipt"], admitted["result"]["receipt"]);
    let other = as_remote_at(
        &service,
        other_remote,
        NOW * 1000,
        lookup_req("remote-op-1"),
    );
    let missing = as_remote_at(
        &service,
        other_remote,
        NOW * 1000,
        lookup_req("does-not-exist"),
    );
    assert_eq!(other["status"], "error", "{other}");
    assert_eq!(other["code"], "not_found", "{other}");
    assert_eq!(other, missing, "different issuer must not leak existence");
    let rows: i64 = service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1, "lookup must stay read-only");
}
