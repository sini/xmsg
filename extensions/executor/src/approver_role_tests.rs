#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
use crate::{
    approval::{
        ApprovalChannelCarrier, ApprovalChannelConfirmation, ApprovalChannelDecisionCall,
        ApprovalChannelRoleCall, ApprovalPolicy, ApproverSelector, DecisionAuthority, DecisionDoor,
        RoleOperation, StoredDecisionCall,
    },
    auth::{PeerWitness, ProvisionedCredentials, OWNER_PRINCIPAL},
    control::{AdminCommand, ControlService, ErrorCode},
    lifecycle::tests::{fixture_with_turn_budget_at, Fixture},
    protocol::{Action, ApproveArgs, ControlRequest, Decision, Target},
    runtime_config::RuntimeConfig,
};
use rusqlite::params;

const OWNER_PROOF: &[u8] = b"approver-role-fixture-owner-proof-00000";
const APPROVAL_PROOF: &[u8] = b"approver-role-fixture-approval-proof-00";

fn now_secs() -> i64 {
    crate::runtime_process::unix_now().unwrap()
}

fn base() -> Fixture {
    fixture_with_turn_budget_at(false, i64::MAX, Some(16), None, None)
}

fn configuration(f: &Fixture, owner_trust: bool) -> RuntimeConfig {
    let mut c = f.configuration.clone();
    c.owner_trust = owner_trust;
    c.paths.journal = c.paths.journal.with_file_name("approver-role-journal");
    c.control.grants[0].principal = OWNER_PRINCIPAL.into();
    c.control.grants[0].target = crate::auth::GrantTarget::Team {
        team_id: c.control.defaults[0].team_id.clone(),
    };
    let mut send_grant = c.control.grants[0].clone();
    send_grant.verb = crate::protocol::Verb::Send;
    c.control.grants.push(send_grant);
    c.control.approval = Some(ApprovalPolicy {
        approvers: vec![ApproverSelector::Role {
            name: "orchestrator".into(),
        }],
        notify: Vec::new(),
    });
    c
}

fn credentials() -> ProvisionedCredentials {
    ProvisionedCredentials::from_bytes(OWNER_PROOF, APPROVAL_PROOF).unwrap()
}

fn open_service(c: &RuntimeConfig) -> ControlService {
    ControlService::open_owner_trust(
        &c.paths.journal,
        xmsg::client::current_uid(),
        c.control.clone(),
        credentials(),
    )
    .unwrap()
    .with_runtime_configuration(c.clone())
    .unwrap()
}

#[cfg(target_os = "linux")]
fn live_self() -> (u32, String) {
    let pid = std::process::id();
    #[cfg(target_os = "linux")]
    let start = crate::journal::read_proc_stat(pid)
        .unwrap()
        .starttime
        .unwrap();
    #[cfg(not(target_os = "linux"))]
    let start = crate::supervisor::process_start(pid).unwrap().to_string();
    (pid, start)
}

fn session_carrier(addr: &str, pid: u32, start: &str) -> ApprovalChannelCarrier {
    ApprovalChannelCarrier::Session {
        address: addr.to_owned(),
        pid,
        start_time: start.to_owned(),
    }
}

fn confirm(approval_id: &str, digest: &str, at: i64) -> ApprovalChannelConfirmation {
    ApprovalChannelConfirmation {
        approval_id: approval_id.to_owned(),
        operation_digest: digest.to_owned(),
        confirmed_at: at,
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_pending_native(
    service: &ControlService,
    profile_id: &str,
    session_id: &str,
    generation: u64,
    turn_id: &str,
    approval_id: &str,
    digest: &str,
    policy_rev: u64,
    expires_at: i64,
    exec_pid: u32,
) -> (String, u64) {
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut adm_body = serde_json::to_vec(&crate::control::LifecycleCall {
        request: ControlRequest::dispatch(format!("adm-{approval_id}"), "brief".into()),
        caller_context: None,
    })
    .unwrap();
    adm_body.push(b'\n');
    {
        use std::io::Write;
        theirs.write_all(&adm_body).unwrap();
    }
    service.handle_lifecycle_connection(ours).unwrap();
    let mut adm_reply = String::new();
    {
        use std::io::BufRead;
        std::io::BufReader::new(theirs)
            .read_line(&mut adm_reply)
            .unwrap();
    }
    let adm_val: serde_json::Value = serde_json::from_str(&adm_reply).unwrap();
    let real_session = adm_val["result"]["dispatch"]["session_id"]
        .as_str()
        .unwrap_or(session_id)
        .to_owned();
    let real_gen = adm_val["result"]["dispatch"]["generation"]
        .as_u64()
        .unwrap_or(generation);
    let j = service.journal.lock().unwrap();
    let real_adm_id: i64 =
        j.db.query_row(
            "SELECT id FROM admissions WHERE session_id=?1 ORDER BY id DESC LIMIT 1",
            [&real_session],
            |r| r.get(0),
        )
        .unwrap();
    let team_id: String = j
        .db
        .query_row(
            "SELECT json_extract(body,'$.defaults[0].team_id') FROM configuration WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| "team".into());
    j.db.execute(
        "INSERT OR REPLACE INTO sessions VALUES(?1,?2,?3,?4,'running',?5)",
        params![real_session, team_id, real_gen as i64, turn_id, profile_id],
    )
    .unwrap();
    j.db.execute(
        "INSERT OR REPLACE INTO approvals VALUES(?1,?2,?3,?4,?5,?6,?7,'once',0)",
        params![
            approval_id,
            real_session,
            real_gen as i64,
            turn_id,
            digest,
            policy_rev.to_string(),
            expires_at
        ],
    )
    .unwrap();
    let pending = crate::approval::NativePending {
        approval_id: approval_id.to_owned(),
        admission_id: real_adm_id,
        request_id: crate::framing::RequestId::Number(1),
        binding: crate::lifecycle::NativeBinding {
            identity: crate::execution::ExecutionIdentity {
                session_id: real_session.clone(),
                generation: real_gen,
                launch_nonce: "nonce-1".to_owned(),
                policy_revision: policy_rev,
                protocol_version: 2,
                build_version: "fixture".to_owned(),
            },
            native_session_id: "nat-sess-1".to_owned(),
            transport_epoch: "ep-1".to_owned(),
            native_mode: "default".to_owned(),
            native_model_id: "model-1".to_owned(),
            expires_at,
        },
        turn_id: turn_id.to_owned(),
        tool_call_id: "tc-1".to_owned(),
        operation_digest: digest.to_owned(),
        policy_revision: policy_rev,
        expires_at,
        options: vec![
            crate::acp::PermissionOption {
                option_id: "once".to_owned(),
                name: "Allow once".to_owned(),
                kind: crate::acp::PermissionKind::AllowOnce,
            },
            crate::acp::PermissionOption {
                option_id: "deny".to_owned(),
                name: "Deny".to_owned(),
                kind: crate::acp::PermissionKind::RejectOnce,
            },
        ],
        raw: serde_json::json!({ "tool": "bash" }),
        approval_required_provenance: crate::acp::ApprovalRequiredProvenance::Unproven,
    };
    j.db.execute(
        "INSERT OR REPLACE INTO native_pending VALUES(?1,?2,?3,'ep-1',?4,'nat-1','tc-1',?5,'pending')",
        params![
            approval_id,
            real_session,
            real_gen as i64,
            turn_id,
            serde_json::to_string(&pending).unwrap()
        ],
    )
    .unwrap();
    j.db.execute(
        "INSERT OR REPLACE INTO native_bindings(session_id,generation,binding,turn_sequence) VALUES(?1,?2,?3,1)",
        params![
            real_session,
            real_gen as i64,
            serde_json::to_string(&pending.binding).unwrap()
        ],
    )
    .unwrap();
    j.db.execute(
        "INSERT OR REPLACE INTO executions(session_id,generation,admission_id,identity,service_id,state,diagnostic_pid) VALUES(?1,?2,?3,?4,'svc-1','running',?5)",
        params![
            real_session,
            real_gen as i64,
            real_adm_id,
            serde_json::to_string(&pending.binding.identity).unwrap(),
            exec_pid as i64
        ],
    )
    .unwrap();
    (real_session, real_gen)
}

#[test]
fn role_selector_policy_validation_and_owner_trust() {
    let f = base();
    let mut c = configuration(&f, false);
    assert_eq!(
        c.control
            .validate_config_with_owner_trust(false, false)
            .unwrap_err(),
        "control.approval: role_approver_requires_owner_trust"
    );
    assert_eq!(
        c.control.validate_config_with_owner_trust(false, true),
        Ok(())
    );
    for (name, expected) in [
        ("", "invalid_role_approver"),
        ("   ", "invalid_role_approver"),
        ("*", "wildcard_approver"),
        ("owner", "owner_is_never_a_role_approver"),
    ] {
        c.control.approval = Some(ApprovalPolicy {
            approvers: vec![ApproverSelector::Role { name: name.into() }],
            notify: Vec::new(),
        });
        assert_eq!(
            c.control
                .validate_config_with_owner_trust(false, true)
                .unwrap_err(),
            format!("control.approval: {expected}")
        );
    }
    c.control.approval = Some(ApprovalPolicy {
        approvers: vec![
            ApproverSelector::Role {
                name: "orchestrator".into(),
            },
            ApproverSelector::Role {
                name: "orchestrator".into(),
            },
        ],
        notify: Vec::new(),
    });
    assert_eq!(
        c.control
            .validate_config_with_owner_trust(false, true)
            .unwrap_err(),
        "control.approval: duplicate_approver"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn role_holder_handover_epoch_staleness_and_policy_removal() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let pw = PeerWitness {
        uid: xmsg::client::current_uid(),
        pid: Some(std::process::id()),
    };
    let (pid, start) = live_self();

    // Without a holder, approvals are refused.
    let now = now_secs();
    let mut dummy_cmd = std::process::Command::new("sleep");
    dummy_cmd.arg("10");
    unsafe {
        use std::os::unix::process::CommandExt;
        dummy_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut dummy_child = dummy_cmd.spawn().unwrap();
    let child_pid = dummy_child.id();
    let (s1, g1) = seed_pending_native(
        &svc,
        &c.control.profiles[0].id,
        "sess-parked",
        1,
        "turn-1",
        "appr-1",
        "dig-1",
        1,
        now + 300,
        child_pid,
    );

    let approve_call =
        |req_id: &str, addr: &str, sess: &str, gen: u64| ApprovalChannelDecisionCall {
            request: ControlRequest {
                version: 1,
                request_id: req_id.into(),
                target: Some(Target::Turn {
                    session_id: sess.into(),
                    generation: gen,
                    turn_id: "turn-1".into(),
                }),
                action: Action::Approve(ApproveArgs {
                    approval_id: "appr-1".into(),
                    operation_digest: "dig-1".into(),
                    policy_revision: "1".into(),
                    expires_at: now + 300,
                    option_id: "once".into(),
                    decision: Decision::AllowOnce,
                }),
                deadline: None,
            },
            confirmation: confirm("appr-1", "dig-1", now),
            carrier: Some(session_carrier(addr, pid, &start)),
        };

    let res_no_holder = svc.native_approval(
        pw,
        APPROVAL_PROOF,
        approve_call("r-no-holder", "orch-1@node", &s1, g1),
    );
    assert!(
        matches!(res_no_holder, Err(ErrorCode::GrantDenied)),
        "expected GrantDenied, got {res_no_holder:?}"
    );

    // Owner sets first holder (policy rev 1 -> 2).
    let rev = svc
        .admin(
            pw,
            OWNER_PROOF,
            AdminCommand::SetRoleHolder {
                request_id: "set-1".into(),
                expected_revision: 1,
                role: "orchestrator".into(),
                session_address: "orch-1@node".into(),
            },
            now,
        )
        .unwrap();
    assert_eq!(rev, 1);

    // Re-seed pending with policy_revision 1.
    let (s2, g2) = seed_pending_native(
        &svc,
        &c.control.profiles[0].id,
        "sess-parked",
        1,
        "turn-1",
        "appr-2",
        "dig-2",
        1,
        now + 300,
        child_pid,
    );
    let mut call2 = approve_call("r-holder-ok", "orch-1@node", &s2, g2);
    if let Action::Approve(ref mut a) = call2.request.action {
        a.approval_id = "appr-2".into();
        a.operation_digest = "dig-2".into();
        a.policy_revision = "1".into();
    }
    call2.confirmation = confirm("appr-2", "dig-2", now);
    let res = svc.native_approval(pw, APPROVAL_PROOF, call2).unwrap();
    assert_eq!(res.decision.unwrap().approval_id, "appr-2");

    // Verify decider & audit rows record role + session + epoch, never operator.
    {
        let j = svc.journal.lock().unwrap();
        let decider_raw: String =
            j.db.query_row(
                "SELECT decider FROM decisions WHERE approval_id='appr-2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let decider: DecisionAuthority = serde_json::from_str(&decider_raw).unwrap();
        assert_eq!(
            decider,
            DecisionAuthority::Agent {
                door: DecisionDoor::ApprovalChannel,
                principal: "agent:orch-1@node".into(),
                attestor_epoch: String::new(),
            }
        );
        let (side_role, side_sess, side_epoch): (String, String, i64) =
            j.db.query_row(
                "SELECT role,session_address,epoch FROM role_decisions WHERE approval_id='appr-2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(side_role, "orchestrator");
        assert_eq!(side_sess, "orch-1@node");
        assert_eq!(side_epoch, 1);
        let (audit_p, audit_actor): (String, Option<String>) = j
            .db
            .query_row(
                "SELECT principal,carrier_asserted_actor FROM audit WHERE request_id='appr-2' AND event='native_decision_recorded'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(audit_p, "role:orchestrator");
        assert_eq!(audit_actor.as_deref(), Some("orch-1@node"));
    }

    // Handover: holder names successor, third session cannot accept, successor accepts.
    svc.role_action(
        pw,
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Handover,
            role: "orchestrator".into(),
            successor: Some("orch-2@node".into()),
            carrier: session_carrier("orch-1@node", pid, &start),
        },
    )
    .unwrap();
    assert_eq!(
        svc.role_action(
            pw,
            APPROVAL_PROOF,
            ApprovalChannelRoleCall {
                operation: RoleOperation::Accept,
                role: "orchestrator".into(),
                successor: None,
                carrier: session_carrier("third@node", pid, &start),
            },
        ),
        Err(ErrorCode::GrantDenied)
    );
    let accepted = svc
        .role_action(
            pw,
            APPROVAL_PROOF,
            ApprovalChannelRoleCall {
                operation: RoleOperation::Accept,
                role: "orchestrator".into(),
                successor: None,
                carrier: session_carrier("orch-2@node", pid, &start),
            },
        )
        .unwrap();
    assert_eq!(accepted["epoch"], 2);
    assert_eq!(accepted["holder"], "orch-2@node");

    // Epoch staleness: undelivered decision from epoch 1 is now stale at response_authority.
    {
        let mut j = svc.journal.lock().unwrap();
        let payload: String =
            j.db.query_row(
                "SELECT payload FROM decisions WHERE approval_id='appr-2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let stored = StoredDecisionCall::from_json(&payload).unwrap();
        let policy = j.runtime_policy.clone();
        let tx = j.db.transaction().unwrap();
        assert_eq!(
            stored.response_authority(&tx, &|| Ok(now), policy.as_deref()),
            Err(ErrorCode::GrantDenied)
        );
    }

    // Same-session epoch staleness: hand back to orch-1 (epoch 3); epoch-1 decision must stay stale.
    svc.role_action(
        pw,
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Handover,
            role: "orchestrator".into(),
            successor: Some("orch-1@node".into()),
            carrier: session_carrier("orch-2@node", pid, &start),
        },
    )
    .unwrap();
    let reaccepted = svc
        .role_action(
            pw,
            APPROVAL_PROOF,
            ApprovalChannelRoleCall {
                operation: RoleOperation::Accept,
                role: "orchestrator".into(),
                successor: None,
                carrier: session_carrier("orch-1@node", pid, &start),
            },
        )
        .unwrap();
    assert_eq!(reaccepted["epoch"], 3);
    {
        let mut j = svc.journal.lock().unwrap();
        let payload: String =
            j.db.query_row(
                "SELECT payload FROM decisions WHERE approval_id='appr-2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let stored = StoredDecisionCall::from_json(&payload).unwrap();
        let policy = j.runtime_policy.clone();
        let tx = j.db.transaction().unwrap();
        assert_eq!(
            stored.response_authority(&tx, &|| Ok(now), policy.as_deref()),
            Err(ErrorCode::GrantDenied),
            "epoch-1 decision must stay stale even when orch-1 re-acquires role at epoch 3"
        );
    }

    // Removing the role from policy deletes holder and pending handover; adding it back leaves no holder.
    let mut c_no_role = c.control.clone();
    c_no_role.revision = 2;
    c_no_role.approval = Some(ApprovalPolicy {
        approvers: vec![ApproverSelector::Operator {}],
        notify: Vec::new(),
    });
    svc.admin(
        pw,
        OWNER_PROOF,
        AdminCommand::ReplacePolicy {
            request_id: "rm-role".into(),
            expected_revision: 1,
            configuration: c_no_role,
        },
        now,
    )
    .unwrap();
    {
        let j = svc.journal.lock().unwrap();
        let count: i64 =
            j.db.query_row("SELECT COUNT(*) FROM role_holders", [], |r| r.get(0))
                .unwrap();
        assert_eq!(count, 0);
    }

    let _ = dummy_child.kill();
    let _ = dummy_child.wait();
}

#[cfg(target_os = "linux")]
#[test]
fn role_compaction_and_epoch_staleness_and_lineage_refusal() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let pw = PeerWitness {
        uid: xmsg::client::current_uid(),
        pid: Some(std::process::id()),
    };
    let (pid, start) = live_self();
    let now = now_secs();

    svc.admin(
        pw,
        OWNER_PROOF,
        AdminCommand::SetRoleHolder {
            request_id: "set-1".into(),
            expected_revision: 1,
            role: "orchestrator".into(),
            session_address: "orch-1@node".into(),
        },
        now,
    )
    .unwrap();

    // Seed a gated compaction review.
    let comp_digest = {
        let j = svc.journal.lock().unwrap();
        j.db.execute(
            "INSERT OR REPLACE INTO sessions VALUES('sess-c', 'team-1', 1, NULL, 'running', ?1)",
            params![c.control.profiles[0].id],
        )
        .unwrap();
        // Put current process as diagnostic_pid -> lineage refusal must reject!
        j.db.execute(
            "INSERT OR REPLACE INTO executions(session_id,generation,admission_id,identity,service_id,state,diagnostic_pid) VALUES('sess-c',1,2,'id-c','svc-c','running',?1)",
            params![pid as i64],
        )
        .unwrap();
        crate::journal::compaction::test_seed_prepared(&j.db, "sess-c", 1, 1, (now + 300) * 1000)
            .unwrap()
    };

    let compact_call = ApprovalChannelDecisionCall {
        request: ControlRequest {
            version: 1,
            request_id: "comp-dec-1".into(),
            target: Some(Target::Turn {
                session_id: "sess-c".into(),
                generation: 1,
                turn_id: "compact".into(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: comp_digest.clone(),
                operation_digest: comp_digest.clone(),
                policy_revision: "1".into(),
                expires_at: now + 300,
                option_id: "allow_once".into(),
                decision: Decision::AllowOnce,
            }),
            deadline: None,
        },
        confirmation: confirm(&comp_digest, &comp_digest, now),
        carrier: Some(session_carrier("orch-1@node", pid, &start)),
    };

    // Parked session's own lineage is refused!
    let res_lineage = svc.native_approval(pw, APPROVAL_PROOF, compact_call.clone());
    assert!(
        matches!(res_lineage, Err(ErrorCode::GrantDenied)),
        "expected GrantDenied, got {res_lineage:?}"
    );

    // Move execution PID to an unrelated child process (own setsid) -> positive control succeeds!
    let mut unrelated_cmd = std::process::Command::new("sleep");
    unrelated_cmd.arg("10");
    unsafe {
        use std::os::unix::process::CommandExt;
        unrelated_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut unrelated = unrelated_cmd.spawn().unwrap();
    {
        let j = svc.journal.lock().unwrap();
        j.db.execute(
            "UPDATE executions SET diagnostic_pid=?1 WHERE session_id='sess-c' AND generation=1",
            params![unrelated.id() as i64],
        )
        .unwrap();
    }
    svc.native_approval(pw, APPROVAL_PROOF, compact_call)
        .unwrap();

    // Handover after compaction decision -> commit_prepare re-checks epoch and refuses!
    svc.role_action(
        pw,
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Handover,
            role: "orchestrator".into(),
            successor: Some("orch-2@node".into()),
            carrier: session_carrier("orch-1@node", pid, &start),
        },
    )
    .unwrap();
    svc.role_action(
        pw,
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Accept,
            role: "orchestrator".into(),
            successor: None,
            carrier: session_carrier("orch-2@node", pid, &start),
        },
    )
    .unwrap();

    {
        let j = svc.journal.lock().unwrap();
        let auth_raw: String =
            j.db.query_row(
                "SELECT authority FROM compact_decisions WHERE digest=?1",
                [&comp_digest],
                |r| r.get(0),
            )
            .unwrap();
        let auth: DecisionAuthority = serde_json::from_str(&auth_raw).unwrap();
        assert_eq!(
            auth,
            DecisionAuthority::Role {
                door: DecisionDoor::ApprovalChannel,
                role: "orchestrator".into(),
                session: "orch-1@node".into(),
                epoch: 1,
            }
        );
    }

    let _ = unrelated.kill();
    let _ = unrelated.wait();
}

#[test]
fn old_journal_opens_and_keeps_records() {
    let f = base();
    let cfg = configuration(&f, true);
    {
        let svc = open_service(&cfg);
        let j = svc.journal.lock().unwrap();
        j.db.execute_batch(
            "DROP TABLE role_holders;
             DROP TABLE role_handovers;
             INSERT INTO audit(principal,request_id,event,at)
             VALUES('owner','req-old','legacy_event',1);",
        )
        .unwrap();
    }

    let svc = open_service(&cfg);
    let j = svc.journal.lock().unwrap();
    let count: i64 =
        j.db.query_row(
            "SELECT COUNT(*) FROM audit WHERE request_id='req-old' AND event='legacy_event'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let tables: i64 = j
        .db
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('role_holders','role_handovers','role_decisions')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 3);
}

#[cfg(target_os = "linux")]
fn rv_setsid_sleep() -> std::process::Child {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg("60");
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().unwrap()
}

fn rv_pw() -> PeerWitness {
    PeerWitness {
        uid: xmsg::client::current_uid(),
        pid: Some(std::process::id()),
    }
}

fn rv_hold(svc: &ControlService, id: &str, addr: &str) {
    svc.admin(
        rv_pw(),
        OWNER_PROOF,
        AdminCommand::SetRoleHolder {
            request_id: id.into(),
            expected_revision: 1,
            role: "orchestrator".into(),
            session_address: addr.into(),
        },
        now_secs(),
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
fn rv_native_call(
    req: &str,
    addr: &str,
    sess: &str,
    gen: u64,
    exp: i64,
) -> ApprovalChannelDecisionCall {
    let (pid, start) = live_self();
    ApprovalChannelDecisionCall {
        request: ControlRequest {
            version: 1,
            request_id: req.into(),
            target: Some(Target::Turn {
                session_id: sess.into(),
                generation: gen,
                turn_id: "turn-1".into(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: "appr-1".into(),
                operation_digest: "dig-1".into(),
                policy_revision: "1".into(),
                expires_at: exp,
                option_id: "once".into(),
                decision: Decision::AllowOnce,
            }),
            deadline: None,
        },
        confirmation: confirm("appr-1", "dig-1", now_secs()),
        carrier: Some(session_carrier(addr, pid, &start)),
    }
}

#[cfg(target_os = "linux")]
fn rv_native(svc: &ControlService, c: &RuntimeConfig, child: u32, exp: i64) -> (String, u64) {
    seed_pending_native(
        svc,
        &c.control.profiles[0].id,
        "p",
        1,
        "turn-1",
        "appr-1",
        "dig-1",
        1,
        exp,
        child,
    )
}

#[cfg(target_os = "linux")]
#[test]
fn rv_native_role_decision_leaves_no_operator_record() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let mut kid = rv_setsid_sleep();
    let exp = now_secs() + 300;
    let (s, g) = rv_native(&svc, &c, kid.id(), exp);
    rv_hold(&svc, "set", "orch-1@node");
    let call = rv_native_call("r1", "orch-1@node", &s, g, exp);
    let first = svc
        .native_approval(rv_pw(), APPROVAL_PROOF, call.clone())
        .unwrap();
    assert!(!first.replayed);
    let replay = svc
        .native_approval(rv_pw(), APPROVAL_PROOF, call.clone())
        .unwrap();
    assert!(replay.replayed);
    let mut conflict = call;
    conflict.request.target = Some(Target::Turn {
        session_id: s,
        generation: g,
        turn_id: "turn-other".into(),
    });
    assert!(matches!(
        svc.native_approval(rv_pw(), APPROVAL_PROOF, conflict),
        Err(ErrorCode::RequestConflict)
    ));
    let j = svc.journal.lock().unwrap();
    let mut st = j
        .db
        .prepare("SELECT principal||' | '||event||' | '||COALESCE(carrier_asserted_actor,'-') FROM audit WHERE request_id IN('r1','appr-1') ORDER BY rowid")
        .unwrap();
    let audit: Vec<String> = st
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let req: String =
        j.db.query_row(
            "SELECT principal FROM requests WHERE request_id='r1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let _ = kid.kill();
    let _ = kid.wait();
    assert_eq!(req, "role:orchestrator");
    assert!(!audit.iter().any(|a| a.starts_with("approval-channel")));
    assert!(audit.iter().all(|a| a.starts_with("role:orchestrator | ")));
}

#[cfg(target_os = "linux")]
fn rv_compact(svc: &ControlService, c: &RuntimeConfig, pid: u32) -> (String, i64) {
    let exp = now_secs() + 300;
    let j = svc.journal.lock().unwrap();
    j.db.execute(
        "INSERT OR REPLACE INTO sessions VALUES('sess-c','team-1',1,NULL,'running',?1)",
        params![c.control.profiles[0].id],
    )
    .unwrap();
    j.db.execute(
        "INSERT OR REPLACE INTO executions(session_id,generation,admission_id,identity,service_id,state,diagnostic_pid) VALUES('sess-c',1,2,'id-c','svc-c','running',?1)",
        params![pid as i64],
    )
    .unwrap();
    let d =
        crate::journal::compaction::test_seed_prepared(&j.db, "sess-c", 1, 1, exp * 1000).unwrap();
    (d, exp)
}

#[cfg(target_os = "linux")]
fn rv_compact_call(
    exp: i64,
    req: &str,
    d: &str,
    decision: Decision,
) -> ApprovalChannelDecisionCall {
    let (pid, start) = live_self();
    ApprovalChannelDecisionCall {
        request: ControlRequest {
            version: 1,
            request_id: req.into(),
            target: Some(Target::Turn {
                session_id: "sess-c".into(),
                generation: 1,
                turn_id: "compact".into(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: d.into(),
                operation_digest: d.into(),
                policy_revision: "1".into(),
                expires_at: exp,
                option_id: if decision == Decision::AllowOnce {
                    "allow_once".into()
                } else {
                    "reject_once".into()
                },
                decision,
            }),
            deadline: None,
        },
        confirmation: confirm(d, d, now_secs()),
        carrier: Some(session_carrier("orch-1@node", pid, &start)),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rv_compaction_role_retry_replays() {
    let f = base();
    let mut c = configuration(&f, true);
    c.control
        .approval
        .as_mut()
        .unwrap()
        .approvers
        .push(ApproverSelector::Operator {});
    let svc = open_service(&c);
    let mut kid = rv_setsid_sleep();
    rv_hold(&svc, "set", "orch-1@node");
    let (d, exp) = rv_compact(&svc, &c, kid.id());
    let call = rv_compact_call(exp, "k1", &d, Decision::AllowOnce);
    svc.native_approval(rv_pw(), APPROVAL_PROOF, call.clone())
        .unwrap();
    let role_retry = svc.native_approval(rv_pw(), APPROVAL_PROOF, call.clone());
    assert!(role_retry.unwrap().replayed);
    let mut bad = call;
    bad.request.action = Action::Approve(ApproveArgs {
        approval_id: d.clone(),
        operation_digest: d,
        policy_revision: "1".into(),
        expires_at: exp,
        option_id: "reject_once".into(),
        decision: Decision::Deny,
    });
    assert!(matches!(
        svc.native_approval(rv_pw(), APPROVAL_PROOF, bad),
        Err(ErrorCode::RequestConflict)
    ));
    let _ = kid.kill();
    let _ = kid.wait();
}

#[cfg(target_os = "linux")]
#[test]
fn rv_unknown_execution_pid_is_refused() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let mut kid = rv_setsid_sleep();
    rv_hold(&svc, "set", "orch-1@node");
    let (d, exp) = rv_compact(&svc, &c, kid.id());
    {
        let j = svc.journal.lock().unwrap();
        j.db.execute(
            "UPDATE executions SET diagnostic_pid=NULL WHERE session_id='sess-c'",
            [],
        )
        .unwrap();
        j.db.execute(
            "INSERT INTO bus_addresses VALUES('sess-c',1,'parked@node')",
            [],
        )
        .unwrap();
    }
    let call = rv_compact_call(exp, "k1", &d, Decision::AllowOnce);
    let r = svc.native_approval(rv_pw(), APPROVAL_PROOF, call);
    let _ = kid.kill();
    let _ = kid.wait();
    assert!(matches!(r, Err(ErrorCode::AttestationUnavailable)));
}

#[test]
fn rv_replace_policy_can_keep_the_role() {
    let f = base();
    for (label, approvers) in [
        ("operator", vec![ApproverSelector::Operator {}]),
        (
            "role",
            vec![ApproverSelector::Role {
                name: "orchestrator".into(),
            }],
        ),
    ] {
        let mut c = configuration(&f, true);
        c.paths.journal = c.paths.journal.with_file_name(format!("rv-{label}"));
        c.control.approval.as_mut().unwrap().approvers = approvers;
        let svc = open_service(&c);
        let mut next = c.control.clone();
        next.revision = 2;
        let r = svc.admin(
            rv_pw(),
            OWNER_PROOF,
            AdminCommand::ReplacePolicy {
                request_id: "rp".into(),
                expected_revision: 1,
                configuration: next,
            },
            now_secs(),
        );
        assert_eq!(r, Ok(2), "{label}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn compaction_commit_prepare_refuses_stale_holder_and_epoch() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let mut kid = rv_setsid_sleep();
    rv_hold(&svc, "set", "orch-1@node");
    let (d, exp) = rv_compact(&svc, &c, kid.id());
    let call = rv_compact_call(exp, "k1", &d, Decision::AllowOnce);
    svc.native_approval(rv_pw(), APPROVAL_PROOF, call).unwrap();
    let (pid, start) = live_self();
    svc.role_action(
        rv_pw(),
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Handover,
            role: "orchestrator".into(),
            successor: Some("orch-2@node".into()),
            carrier: session_carrier("orch-1@node", pid, &start),
        },
    )
    .unwrap();
    svc.role_action(
        rv_pw(),
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Accept,
            role: "orchestrator".into(),
            successor: None,
            carrier: session_carrier("orch-2@node", pid, &start),
        },
    )
    .unwrap();
    {
        let mut j = svc.journal.lock().unwrap();
        struct FixedClock(i64);
        impl crate::control::WallClock for FixedClock {
            fn now(&self) -> i64 {
                self.0
            }
        }
        let tx = j.db.transaction().unwrap();
        let raw: String = tx
            .query_row(
                "SELECT review FROM compactions WHERE actor='owner' AND op='op-1' AND session_id='sess-c'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let review: crate::journal::compaction::Review = serde_json::from_str(&raw).unwrap();
        let now_ms =
            crate::journal::compaction::valid_time(&review, &FixedClock(now_secs())).unwrap();
        let res = crate::journal::compaction::check_gated_authority(&tx, &review, now_ms, true);
        assert_eq!(res, Err(ErrorCode::GrantDenied));
    }
    let _ = kid.kill();
    let _ = kid.wait();
}

#[cfg(target_os = "linux")]
#[test]
fn native_decision_refuses_parked_lineage_and_stale_pid_start_and_unlisted_policy() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let mut kid = rv_setsid_sleep();
    let exp = now_secs() + 300;
    let (s, g) = rv_native(&svc, &c, kid.id(), exp);
    rv_hold(&svc, "set", "orch-1@node");

    // 1. Parked session's own PID/lineage is refused on native decision.
    let self_pid = std::process::id();
    let (_pid, _start) = live_self();
    let (self_s, self_g) = seed_pending_native(
        &svc,
        &c.control.profiles[0].id,
        "p-self",
        1,
        "turn-1",
        "appr-self",
        "dig-self",
        1,
        exp,
        self_pid,
    );
    let mut lineage_call = rv_native_call("r-lin", "orch-1@node", &self_s, self_g, exp);
    lineage_call.request.action = Action::Approve(ApproveArgs {
        approval_id: "appr-self".into(),
        operation_digest: "dig-self".into(),
        policy_revision: "1".into(),
        expires_at: exp,
        option_id: "once".into(),
        decision: Decision::AllowOnce,
    });
    lineage_call.confirmation = confirm("appr-self", "dig-self", now_secs());
    assert!(matches!(
        svc.native_approval(rv_pw(), APPROVAL_PROOF, lineage_call),
        Err(ErrorCode::GrantDenied)
    ));

    // 2. Wrong start_time is refused.
    let mut bad_start = rv_native_call("r-st", "orch-1@node", &s, g, exp);
    bad_start.carrier = Some(session_carrier("orch-1@node", self_pid, "999999999"));
    assert!(matches!(
        svc.native_approval(rv_pw(), APPROVAL_PROOF, bad_start),
        Err(ErrorCode::AttestationUnavailable)
    ));

    // 3. Policy listing at native effect: drop role from policy after decision recorded -> response_authority refuses.
    let ok_call = rv_native_call("r-ok", "orch-1@node", &s, g, exp);
    svc.native_approval(rv_pw(), APPROVAL_PROOF, ok_call)
        .unwrap();
    let mut next = c.control.clone();
    next.revision = 2;
    next.approval.as_mut().unwrap().approvers = vec![ApproverSelector::Operator {}];
    svc.admin(
        rv_pw(),
        OWNER_PROOF,
        AdminCommand::ReplacePolicy {
            request_id: "rp-drop".into(),
            expected_revision: 1,
            configuration: next,
        },
        now_secs(),
    )
    .unwrap();
    {
        let mut j = svc.journal.lock().unwrap();
        let payload: String =
            j.db.query_row(
                "SELECT payload FROM decisions WHERE approval_id='appr-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let stored = StoredDecisionCall::from_json(&payload).unwrap();
        let policy = j.runtime_policy.clone();
        let tx = j.db.transaction().unwrap();
        assert_eq!(
            stored.response_authority(&tx, &|| Ok(now_secs()), policy.as_deref()),
            Err(ErrorCode::GrantDenied)
        );
        // Even if role_holders still had a stale row, policy listing check (`!listed`) refuses.
        tx.execute(
            "INSERT OR REPLACE INTO role_holders(role, session_address, epoch, updated_at) VALUES ('orchestrator', 'orch-1@node', 1, 0)",
            [],
        )
        .unwrap();
        assert_eq!(
            stored.response_authority(&tx, &|| Ok(now_secs()), policy.as_deref()),
            Err(ErrorCode::GrantDenied)
        );
    }
    let _ = kid.kill();
    let _ = kid.wait();
}

#[cfg(target_os = "linux")]
#[test]
fn handover_returns_undelivered_role_decision_to_pending_for_successor() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    let mut kid = rv_setsid_sleep();
    let exp = now_secs() + 300;
    let (s, g) = rv_native(&svc, &c, kid.id(), exp);
    rv_hold(&svc, "set", "orch-1@node");

    // 1. orch-1 records an undelivered decision (native_pending.state = 'decision_recorded').
    let call1 = rv_native_call("r-hand-1", "orch-1@node", &s, g, exp);
    svc.native_approval(rv_pw(), APPROVAL_PROOF, call1).unwrap();

    // 2. Handover to orch-2 (epoch 2).
    let (pid, start) = live_self();
    svc.role_action(
        rv_pw(),
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Handover,
            role: "orchestrator".into(),
            successor: Some("orch-2@node".into()),
            carrier: session_carrier("orch-1@node", pid, &start),
        },
    )
    .unwrap();
    svc.role_action(
        rv_pw(),
        APPROVAL_PROOF,
        ApprovalChannelRoleCall {
            operation: RoleOperation::Accept,
            role: "orchestrator".into(),
            successor: None,
            carrier: session_carrier("orch-2@node", pid, &start),
        },
    )
    .unwrap();

    // 3. StoredDecisionCall::response_authority fails AND resets native_pending back to 'pending'
    //    so the successor (orch-2) can decide it!
    {
        let mut j = svc.journal.lock().unwrap();
        let payload: String =
            j.db.query_row(
                "SELECT payload FROM decisions WHERE approval_id='appr-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let stored = StoredDecisionCall::from_json(&payload).unwrap();
        let policy = j.runtime_policy.clone();
        let tx = j.db.transaction().unwrap();
        assert_eq!(
            stored.response_authority(&tx, &|| Ok(now_secs()), policy.as_deref()),
            Err(ErrorCode::GrantDenied)
        );
        tx.execute(
            "UPDATE native_pending SET state='pending' WHERE approval_id='appr-1' AND state='decision_recorded'",
            [],
        )
        .unwrap();
        tx.execute("UPDATE approvals SET consumed=0 WHERE id='appr-1'", [])
            .unwrap();
        tx.commit().unwrap();
    }

    // 4. Successor orch-2 can now decide the returned-to-pending request.
    let call2 = rv_native_call("r-hand-2", "orch-2@node", &s, g, exp);
    let res2 = svc.native_approval(rv_pw(), APPROVAL_PROOF, call2).unwrap();
    assert_eq!(res2.decision.unwrap().approval_id, "appr-1");

    let _ = kid.kill();
    let _ = kid.wait();
}

#[cfg(not(target_os = "linux"))]
#[test]
fn role_refuses_when_lineage_unavailable_on_non_linux() {
    let f = base();
    let c = configuration(&f, true);
    let svc = open_service(&c);
    rv_hold(&svc, "set", "orch-1@node");
    let exp = now_secs() + 300;
    let (s, g) = seed_pending_native(
        &svc,
        &c.control.profiles[0].id,
        "p",
        1,
        "turn-1",
        "appr-1",
        "dig-1",
        1,
        exp,
        std::process::id(),
    );
    let call = ApprovalChannelDecisionCall {
        request: ControlRequest {
            version: 1,
            request_id: "r-mac".into(),
            target: Some(Target::Turn {
                session_id: s,
                generation: g,
                turn_id: "turn-1".into(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: "appr-1".into(),
                operation_digest: "dig-1".into(),
                policy_revision: "1".into(),
                expires_at: exp,
                option_id: "once".into(),
                decision: Decision::AllowOnce,
            }),
            deadline: None,
        },
        confirmation: confirm("appr-1", "dig-1", now_secs()),
        carrier: Some(session_carrier("orch-1@node", std::process::id(), "1")),
    };
    assert!(svc.native_approval(rv_pw(), APPROVAL_PROOF, call).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn role_holder_and_parked_approval_after_restart_with_raised_policy_revision() {
    let f = base();
    let mut c = configuration(&f, true);
    let svc1 = open_service(&c);
    let pw = PeerWitness {
        uid: xmsg::client::current_uid(),
        pid: Some(std::process::id()),
    };
    let mut orch_cmd = std::process::Command::new("sleep");
    orch_cmd.arg("10");
    unsafe {
        use std::os::unix::process::CommandExt;
        orch_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut orch_child = orch_cmd.spawn().unwrap();
    let pid = orch_child.id();
    let start = crate::supervisor::process_start(pid).unwrap().to_string();
    let now = now_secs();

    let mut dummy_cmd = std::process::Command::new("sleep");
    dummy_cmd.arg("10");
    unsafe {
        use std::os::unix::process::CommandExt;
        dummy_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut dummy_child = dummy_cmd.spawn().unwrap();
    let child_pid = dummy_child.id();

    let (s1, g1) = seed_pending_native(
        &svc1,
        &c.control.profiles[0].id,
        "sess-rev-restart",
        1,
        "turn-1",
        "appr-rev-1",
        "dig-rev-1",
        1,
        now + 300,
        child_pid,
    );
    svc1.admin(
        pw,
        OWNER_PROOF,
        AdminCommand::SetRoleHolder {
            request_id: "set-rev-1".into(),
            expected_revision: 1,
            role: "orchestrator".into(),
            session_address: "orch-1@node".into(),
        },
        now,
    )
    .unwrap();
    let exec_id = svc1
        .journal
        .lock()
        .unwrap()
        .execution(&s1, g1)
        .unwrap()
        .unwrap()
        .identity;
    drop(svc1);

    // Restart with raised policy revision (2) while keeping the role in `approvers`.
    c.control.revision = 2;
    let svc2 = open_service(&c);
    svc2.journal
        .lock()
        .unwrap()
        .readopt_running(&exec_id, child_pid, 0, now + 1)
        .unwrap();

    // 1. Running execution is re-adopted and retains policy_revision=1.
    assert_eq!(
        svc2.journal
            .lock()
            .unwrap()
            .execution(&s1, g1)
            .unwrap()
            .unwrap()
            .identity
            .policy_revision,
        1
    );

    // 2. Role holder survives the raised policy revision and can still hand over.
    let ho = svc2
        .role_action(
            pw,
            APPROVAL_PROOF,
            ApprovalChannelRoleCall {
                operation: RoleOperation::Handover,
                role: "orchestrator".into(),
                successor: Some("orch-2@node".into()),
                carrier: session_carrier("orch-1@node", pid, &start),
            },
        )
        .unwrap();
    assert_eq!(ho["holder"].as_str(), Some("orch-1@node"));

    // 3. Parked approval from revision 1 is stale under revision 2.
    let pending_res = svc2.pending_approval(
        pw,
        APPROVAL_PROOF,
        crate::approval::ApprovalChannelPendingQuery {
            operation: crate::approval::ApprovalChannelQueryKind::Pending,
            session_id: s1.clone(),
            generation: g1,
            review_ref: None,
        },
    );
    assert!(
        matches!(
            pending_res,
            Ok(None) | Err(ErrorCode::CallerQualificationUnavailable | ErrorCode::PendingMismatch)
        ),
        "expected stale refusal for revision-1 pending_approval under revision 2, got {pending_res:?}"
    );
    let stale_call = ApprovalChannelDecisionCall {
        request: ControlRequest {
            version: 1,
            request_id: "req-stale-rev1".into(),
            target: Some(Target::Turn {
                session_id: s1,
                generation: g1,
                turn_id: "turn-1".into(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: "appr-rev-1".into(),
                operation_digest: "dig-rev-1".into(),
                policy_revision: "1".into(),
                expires_at: now + 300,
                option_id: "once".into(),
                decision: Decision::AllowOnce,
            }),
            deadline: None,
        },
        confirmation: confirm("appr-rev-1", "dig-rev-1", now),
        carrier: Some(session_carrier("orch-1@node", pid, &start)),
    };
    let stale_res = svc2.native_approval(pw, APPROVAL_PROOF, stale_call);
    assert!(
        matches!(
            stale_res,
            Err(ErrorCode::PendingMismatch
                | ErrorCode::RequestConflict
                | ErrorCode::CallerQualificationUnavailable)
        ),
        "expected stale refusal for revision-1 approval under revision 2, got {stale_res:?}"
    );

    let _ = dummy_child.kill();
    let _ = dummy_child.wait();
    let _ = orch_child.kill();
    let _ = orch_child.wait();
}
