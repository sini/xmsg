//! Test-only adapter for the independently pinned Controls exercise.
use super::*;
use crate::auth::{self, CallBinding, TrustedPrincipal};
use crate::control::WallClock;
use crate::journal::session_controls::{
    Approval, ApprovalExt, Command as ControlsCommand, CommandAction, CommandResult, Effect,
    ExecutionRef, Failure,
};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

struct Clock(i64);
impl WallClock for Clock {
    fn now(&self) -> i64 {
        self.0 / 1000
    }

    fn now_ms(&self) -> i64 {
        self.0
    }
}

fn actor(principal: &str) -> TrustedPrincipal {
    bound_actor(principal, "0".repeat(64))
}

fn bound_actor(principal: &str, input_digest: String) -> TrustedPrincipal {
    let attestor = auth::fake::FakeAttestor {
        principal: principal.into(),
        wrong_binding: false,
    };
    auth::principal(
        &attestor,
        &CallBinding {
            peer: peer(),
            call_nonce: 1,
            input_digest,
        },
        xmsg::client::current_uid(),
    )
    .unwrap()
}

struct ControlsFixture {
    h: ReplaceHarness,
    prompt: Option<UnixStream>,
    clock: Clock,
    principal: TrustedPrincipal,
    effects: Vec<ControlsCommand>,
}

impl ControlsFixture {
    fn new() -> Self {
        let mut h = replace_harness_with(false, |config| {
            for verb in [Verb::Interrupt, Verb::Stop, Verb::Status] {
                config.grants.push(Grant {
                    principal: "worker".into(),
                    verb,
                    target: GrantTarget::NodeSessions {},
                });
            }
        });
        let (_, prompt) = dispatch_and_wait_gen1(&mut h);
        Self {
            clock: Clock(h.now * 1000),
            h,
            prompt: Some(prompt),
            principal: actor("worker"),
            effects: vec![],
        }
    }

    fn current(&self) -> ExecutionRef {
        let journal = self.h.service.journal.lock().unwrap();
        let (generation, turn_id) = journal
            .db
            .query_row(
                "SELECT generation,active_turn FROM sessions WHERE id='session-1'",
                [],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
            )
            .unwrap();
        ExecutionRef {
            node: self.h.configuration.control.local_host.clone(),
            session_id: "session-1".into(),
            generation,
            turn_id,
        }
    }

    fn pass(&mut self) {
        crate::operator::serve_pass_with_fixture(
            &self.h.service,
            &self.h.configuration,
            &mut self.h.launched,
            Some(self.h.fixture.clone()),
        );
    }

    fn next_turn(&mut self) -> ExecutionRef {
        let mut previous = self.prompt.take().unwrap();
        previous.write_all(b"R").unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while self.current().turn_id.is_some() {
            assert!(Instant::now() < deadline, "old prompt did not finish");
            self.pass();
            std::thread::yield_now();
        }
        let current = self.current();
        let response = self
            .h
            .service
            .lifecycle(
                peer(),
                ControlRequest {
                    version: 1,
                    request_id: "fixture-next-turn".into(),
                    target: Some(Target::Execution {
                        session_id: current.session_id,
                        generation: current.generation,
                    }),
                    action: Action::Send(crate::protocol::SendArgs {
                        text: "next fixture turn".into(),
                        prefer_live: None,
                    }),
                    deadline: None,
                },
                self.clock.now(),
            )
            .unwrap();
        assert!(
            matches!(
                response.receipt.admission,
                crate::protocol::Admission::Durable { .. }
            ),
            "{response:?}"
        );
        self.prompt = Some(serve_until_replacement_prompt(&mut self.h, "next turn"));
        self.current()
    }

    fn replace(&mut self, generation: u64) -> ExecutionRef {
        let previous = self.current().generation;
        assert_eq!(generation, previous + 1);
        let key = format!("fixture-replace-{generation}");
        let response = self
            .h
            .service
            .lifecycle(peer(), replace_req(&key, previous, None), self.clock.now())
            .unwrap();
        assert!(
            matches!(
                response.receipt.admission,
                crate::protocol::Admission::Durable { .. }
            ),
            "{response:?}"
        );
        self.prompt = Some(serve_until_replacement_prompt(
            &mut self.h,
            "typed fixture successor",
        ));
        let current = self.current();
        assert_eq!(current.generation, generation);
        current
    }

    fn prepare(&self, command: ControlsCommand) -> CommandResult {
        self.h
            .service
            .journal
            .lock()
            .unwrap()
            .prepare_session_control(&self.principal, command, &self.clock)
            .unwrap()
    }

    fn commit(&self, approval: Approval) -> CommandResult {
        let principal = bound_actor(
            "worker",
            approval
                .admission_digest(&self.h.configuration.control.local_host, None)
                .unwrap_or_else(|_| "0".repeat(64)),
        );
        self.h
            .service
            .journal
            .lock()
            .unwrap()
            .commit_session_control(&principal, approval, &self.clock)
            .unwrap()
    }

    fn lookup(&self, key: &str) -> CommandResult {
        self.h
            .service
            .journal
            .lock()
            .unwrap()
            .lookup_session_control(&self.principal, key)
            .unwrap()
    }

    fn admit_and_run(&mut self, approval: Approval) -> CommandResult {
        let command = approval.command.clone();
        let prior = self.count_admissions(&command.operation_id);
        let result = self.commit(approval);
        if prior == 0
            && matches!(
                result,
                CommandResult::Receipt {
                    effect: Effect::Admitted,
                    ..
                }
            )
        {
            let expected = match command.action {
                CommandAction::Interrupt(_) => {
                    self.prompt.take().unwrap().write_all(b"I").unwrap();
                    Effect::Unknown
                }
                CommandAction::Stop(_) => Effect::Confirmed,
                CommandAction::Compact(_) => Effect::Refused,
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                self.pass();
                let result = self.lookup(&command.operation_id);
                if matches!(result, CommandResult::Receipt { effect, .. } if effect == expected) {
                    if expected == Effect::Unknown {
                        self.await_native_cancel(deadline);
                    }
                    self.effects.push(command);
                    return result;
                }
                if Instant::now() >= deadline
                    || matches!(
                        result,
                        CommandResult::Receipt {
                            effect: Effect::Refused,
                            ..
                        }
                    )
                {
                    let journal = self.h.service.journal.lock().unwrap();
                    let native: Option<(String, String)> = journal.db.query_row(
                        "SELECT n.state, n.command FROM native_operations n JOIN admissions a ON a.id=n.admission_id WHERE a.request_id=?1",
                        [&command.operation_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    ).optional().unwrap();
                    drop(journal);
                    let current = self.current();
                    let execution = self
                        .h
                        .service
                        .journal
                        .lock()
                        .unwrap()
                        .execution(&current.session_id, current.generation)
                        .unwrap()
                        .unwrap();
                    let diagnostic = acp_failure_snapshot(
                        &self.h.service,
                        &self.h._f.dir.path().join("native-wire.jsonl"),
                        &self.h.configuration.paths.runtime_root,
                        &execution.identity,
                        Duration::from_secs(5),
                    );
                    let result_file =
                        fs::read_to_string(self.h._f.dir.path().join("native-wire.runtime-result"))
                            .ok();
                    panic!("executor did not settle {expected:?}: {result:?}, native={native:?}, child={result_file:?}, diagnostic={diagnostic}");
                }
                std::thread::yield_now();
            }
        }
        result
    }

    fn count_admissions(&self, key: &str) -> i64 {
        self.h
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT COUNT(*) FROM admissions WHERE request_id=?1",
                [key],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn await_native_cancel(&self, deadline: Instant) {
        let trace = self.h._f.dir.path().join("native-wire.jsonl");
        loop {
            let cancels = fs::read_to_string(&trace)
                .unwrap()
                .lines()
                .filter(|row| {
                    serde_json::from_str::<Value>(row)
                        .is_ok_and(|frame| frame["method"] == "session/cancel")
                })
                .count();
            assert!(cancels <= 1);
            if cancels == 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "adapter never received the Interrupt"
            );
            std::thread::yield_now();
        }
    }
}

impl Drop for ControlsFixture {
    fn drop(&mut self) {
        cleanup_launched(&mut self.h);
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Request {
    Current,
    NextTurn,
    Replace { generation: u64 },
    Clock { now: i64 },
    Prepare { command: ControlsCommand },
    Commit { approval: Approval },
    Lookup { operation_id: String },
    Effects,
}

pub(super) fn serve() {
    let mut fixture = ControlsFixture::new();
    for line in std::io::stdin().lock().lines() {
        let request = serde_json::from_str::<Request>(&line.unwrap()).unwrap();
        let output = match request {
            Request::Current => json!(fixture.current()),
            Request::NextTurn => json!(fixture.next_turn()),
            Request::Replace { generation } => json!(fixture.replace(generation)),
            Request::Clock { now } => {
                fixture.clock.0 = now;
                json!(null)
            }
            Request::Prepare { command } => json!(fixture.prepare(command)),
            Request::Commit { approval } => json!(fixture.admit_and_run(approval)),
            Request::Lookup { operation_id } => json!(fixture.lookup(&operation_id)),
            Request::Effects => json!(fixture.effects),
        };
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "CONTROL {output}").unwrap();
        stdout.flush().unwrap();
    }
}

fn prepared(result: CommandResult) -> Approval {
    let CommandResult::Prepared(approval) = result else {
        panic!("expected prepare: {result:?}")
    };
    approval
}

#[test]
fn typed_commit_rechecks_the_existing_grant_and_exact_turn() {
    let mut f = ControlsFixture::new();
    let reference = f.current();
    let command = ControlsCommand {
        operation_id: "scope-and-turn".into(),
        action: CommandAction::Interrupt(reference.clone()),
    };
    let mut wrong_generation = reference.clone();
    wrong_generation.generation += 1;
    assert_eq!(
        f.prepare(ControlsCommand {
            operation_id: "already-stale".into(),
            action: CommandAction::Interrupt(wrong_generation),
        }),
        CommandResult::Failure(Failure::Stale)
    );
    let intruder = actor("no-stop-or-interrupt-grant");
    let denied =
        f.h.service
            .journal
            .lock()
            .unwrap()
            .prepare_session_control(&intruder, command.clone(), &f.clock)
            .unwrap();
    assert_eq!(denied, CommandResult::Failure(Failure::Denied));
    let legacy_request = ControlRequest {
        version: 1,
        request_id: "legacy-denied-interrupt".into(),
        target: Some(Target::Turn {
            session_id: reference.session_id.clone(),
            generation: reference.generation,
            turn_id: reference.turn_id.clone().unwrap(),
        }),
        action: Action::Interrupt(crate::protocol::EmptyArgs {}),
        deadline: None,
    };
    let legacy =
        f.h.service
            .journal
            .lock()
            .unwrap()
            .admit_attested(
                &intruder,
                &crate::journal::input_digest(&legacy_request).unwrap(),
                &legacy_request,
                f.clock.now(),
            )
            .unwrap();
    assert_eq!(
        legacy.receipt.authorization,
        crate::protocol::Authorization::Denied {
            code: "grant_denied".into()
        }
    );
    let approval = prepared(f.prepare(command));
    assert_ne!(f.next_turn().turn_id, reference.turn_id);
    assert_eq!(f.commit(approval), CommandResult::Failure(Failure::Stale));
    assert_eq!(f.count_admissions("scope-and-turn"), 0);
    let mut stale_target = f.current();
    stale_target.turn_id = None;
    let stale_stop = prepared(f.prepare(ControlsCommand {
        operation_id: "stop-stale-on-commit".into(),
        action: CommandAction::Stop(stale_target.clone()),
    }));
    assert_eq!(
        f.replace(stale_target.generation + 1).generation,
        stale_target.generation + 1
    );
    assert_eq!(f.commit(stale_stop), CommandResult::Failure(Failure::Stale));
    assert_eq!(f.count_admissions("stop-stale-on-commit"), 0);
    let mut current = f.current();
    current.turn_id = None;
    let stop = prepared(f.prepare(ControlsCommand {
        operation_id: "stop-revoked-after-prepare".into(),
        action: CommandAction::Stop(current),
    }));
    {
        let mut journal = f.h.service.journal.lock().unwrap();
        assert_eq!(
            journal
                .lookup_session_control(&intruder, &stop.command.operation_id)
                .unwrap(),
            CommandResult::Failure(Failure::NotFound)
        );
        assert_eq!(
            journal
                .commit_session_control(&f.principal, stop.clone(), &f.clock)
                .unwrap(),
            CommandResult::Failure(Failure::Denied)
        );
        let mut configuration = f.h.configuration.control.clone();
        let expected_revision = configuration.revision;
        configuration.revision += 1;
        configuration
            .grants
            .retain(|grant| grant.principal != "worker" || grant.verb != Verb::Stop);
        journal
            .admin(
                crate::control::AdminCommand::ReplacePolicy {
                    request_id: "revoke-fixture-stop".into(),
                    expected_revision,
                    configuration,
                },
                f.clock.now(),
            )
            .unwrap();
    }
    assert_eq!(f.commit(stop), CommandResult::Failure(Failure::Denied));
    assert_eq!(f.count_admissions("stop-revoked-after-prepare"), 0);
    assert!(f.effects.is_empty());
}

#[test]
fn session_control_socket_requires_protected_path_and_enforces_remote_stop_oracles() {
    use xmsg::client::remote_caller::RemoteCaller;
    use xmsg::client::session_controls::{
        SessionControlFrame, SessionControlOp, SessionControlReply,
    };

    fn send_socket_frame(
        service: &crate::control::ControlService,
        frame: &SessionControlFrame,
    ) -> SessionControlReply {
        let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut bytes = serde_json::to_vec(frame).unwrap();
        bytes.push(b'\n');
        client.write_all(&bytes).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        service.handle_lifecycle_connection(server).unwrap();
        let mut line = String::new();
        std::io::BufReader::new(client)
            .read_line(&mut line)
            .unwrap();
        serde_json::from_str(line.trim_end()).unwrap()
    }

    let mut f = ControlsFixture::new();
    let mut target = f.current();
    target.turn_id = None;
    let remote = RemoteCaller {
        principal: "remote:source/https://issuer.test#owner-1".into(),
        peer: "source".into(),
        requested_at: f.h.service.clock.now_ms(),
    };

    // Guard 1 negative test: forged RemoteCaller on a service without owner_trust/bridge is refused.
    let forged_frame = SessionControlFrame {
        session_control: SessionControlOp::Prepare(ControlsCommand {
            operation_id: "forged-no-owner-trust".into(),
            action: CommandAction::Stop(target.clone()),
        }),
        caller_context: None,
        remote: Some(remote.clone()),
    };
    let denied_reply = send_socket_frame(&f.h.service, &forged_frame);
    assert_eq!(
        denied_reply,
        SessionControlReply::Error {
            code: "attestation_unavailable".into()
        }
    );

    // Enable daemon protected path (owner_trust + OwnerUid) and grant remote:source/https://issuer.test#owner-1 Stop.
    f.h.service.attestor = Box::new(auth::OwnerUid);
    f.h.service.owner_trust = true;
    {
        let mut configuration = f.h.configuration.control.clone();
        let expected_revision = configuration.revision;
        configuration.revision += 1;
        for verb in [Verb::Stop, Verb::Status] {
            configuration.grants.push(Grant {
                principal: remote.principal.clone(),
                verb,
                target: GrantTarget::NodeSessions {},
            });
        }
        let mut rt = f.h.configuration.clone();
        rt.owner_trust = true;
        rt.control = configuration.clone();
        let policy = crate::runtime_policy::RuntimePolicy::reviewed(rt).unwrap();
        let mut journal = f.h.service.journal.lock().unwrap();
        journal.runtime_policy = Some(std::sync::Arc::new(policy));
        journal
            .admin(
                crate::control::AdminCommand::ReplacePolicy {
                    request_id: "grant-remote-stop".into(),
                    expected_revision,
                    configuration,
                },
                f.clock.now(),
            )
            .unwrap();
    }

    // Prepare + Commit Stop for exact generation reaches authorize_control with verified origin.
    let stop_cmd = ControlsCommand {
        operation_id: "remote-stop-1".into(),
        action: CommandAction::Stop(target.clone()),
    };
    let prep = match send_socket_frame(
        &f.h.service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(stop_cmd.clone()),
            caller_context: None,
            remote: Some(remote.clone()),
        },
    ) {
        SessionControlReply::Ok {
            result: CommandResult::Prepared(approval),
        } => approval,
        other => panic!("expected Prepared, got {other:?}"),
    };

    let commit_res = send_socket_frame(
        &f.h.service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep.clone()),
            caller_context: None,
            remote: Some(remote.clone()),
        },
    );
    let expected_receipt = CommandResult::Receipt {
        command: stop_cmd.clone(),
        effect: Effect::Admitted,
    };
    assert_eq!(
        commit_res,
        SessionControlReply::Ok {
            result: expected_receipt.clone()
        }
    );
    assert_eq!(f.count_admissions("remote-stop-1"), 1);

    // Duplicate Commit with the same key returns the identical receipt with one effect.
    let dup_res = send_socket_frame(
        &f.h.service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep),
            caller_context: None,
            remote: Some(remote.clone()),
        },
    );
    assert_eq!(
        dup_res,
        SessionControlReply::Ok {
            result: expected_receipt.clone()
        }
    );
    assert_eq!(f.count_admissions("remote-stop-1"), 1);

    // Lookup returns the same receipt.
    let lookup_res = send_socket_frame(
        &f.h.service,
        &SessionControlFrame {
            session_control: SessionControlOp::Lookup {
                operation_id: "remote-stop-1".into(),
            },
            caller_context: None,
            remote: Some(remote.clone()),
        },
    );
    assert_eq!(
        lookup_res,
        SessionControlReply::Ok {
            result: expected_receipt
        }
    );

    // Missing origin grant is refused.
    let ungranted = RemoteCaller {
        principal: "remote:ungranted/https://issuer.test#owner-1".into(),
        peer: "ungranted".into(),
        requested_at: 1_000_000,
    };
    let ungranted_res = send_socket_frame(
        &f.h.service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(ControlsCommand {
                operation_id: "remote-stop-denied".into(),
                action: CommandAction::Stop(target.clone()),
            }),
            caller_context: None,
            remote: Some(ungranted),
        },
    );
    assert_eq!(
        ungranted_res,
        SessionControlReply::Ok {
            result: CommandResult::Failure(Failure::Denied)
        }
    );
    assert_eq!(f.count_admissions("remote-stop-denied"), 0);

    // Stale generation is refused and successor is untouched.
    let mut stale_target = target.clone();
    stale_target.generation = target.generation + 99;
    let stale_res = send_socket_frame(
        &f.h.service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(ControlsCommand {
                operation_id: "remote-stop-stale".into(),
                action: CommandAction::Stop(stale_target),
            }),
            caller_context: None,
            remote: Some(remote),
        },
    );
    assert_eq!(
        stale_res,
        SessionControlReply::Ok {
            result: CommandResult::Failure(Failure::Stale)
        }
    );
    assert_eq!(f.count_admissions("remote-stop-stale"), 0);
}

#[test]
fn compaction_approval_channel_oracles() {
    use crate::approval::{
        ApprovalChannelConfirmation, ApprovalChannelDecisionCall, ApprovalChannelPendingQuery,
        ApprovalChannelQueryKind, ApprovalPolicy,
    };
    use crate::capability::{
        ProfileContract, ProtectionReport, ProtectionState, QualificationKey, ResolvedDispatch,
        ReviewMode, TrustProfile,
    };
    use crate::execution::{journal_reports, ExecutionIdentity};
    use crate::multiplexer::drain_managed_codex_telemetry;
    use crate::multiplexer::managed_codex::TelemetryRecorder;
    use crate::protocol::{
        Action, ApproveArgs, ControlRequest, Decision, EnvironmentBackend, EnvironmentDescriptor,
        Harness, Model, MultiplexerKind, ResourceBudget, Target, TerminalAttach, Verb,
        WorkspaceSpec, CONTROL_VERSION,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use xmsg::client::session_controls::{
        Command as ControlsCommand, CommandAction, CommandResult, CompactCommandArgs,
        CompactionOutcome, Effect, ExecutionRef, SessionControlFrame, SessionControlOp,
        SessionControlReply,
    };

    struct TestClock(std::sync::atomic::AtomicI64);
    impl crate::control::WallClock for TestClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst).saturating_mul(1000)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let runtime = root.join("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

    let h_tmp = replace_harness_with(false, |_| {});
    let cfg = {
        let j = h_tmp.service.journal.lock().unwrap();
        let mut c = crate::journal::config(&j.db).unwrap();
        c.compact_codex_enabled = true;
        c.approval = Some(ApprovalPolicy::default());
        for verb in [Verb::Status, Verb::Compact] {
            c.grants.push(Grant {
                principal: "worker".into(),
                verb,
                target: GrantTarget::NodeSessions {},
            });
        }
        j.db.execute(
            "UPDATE configuration SET body=?1 WHERE singleton=1",
            [serde_json::to_string(&c).unwrap()],
        )
        .unwrap();
        c
    };
    let mut rc = h_tmp
        .service
        .journal
        .lock()
        .unwrap()
        .runtime_policy
        .as_ref()
        .unwrap()
        .configuration
        .clone();
    rc.paths.runtime_root = runtime.clone();
    let exe = Arc::new(
        crate::runtime_config::ExecutableArtifact::observe(&std::env::current_exe().unwrap())
            .unwrap(),
    );
    let rp = Arc::new(crate::runtime_policy::RuntimePolicy::fixture(
        rc,
        vec![],
        exe,
    ));
    h_tmp.service.journal.lock().unwrap().runtime_policy = Some(rp.clone());
    let model = Model {
        name: "gpt-5.4".into(),
        provider: "openai".into(),
    };
    let resolved = ResolvedDispatch {
        program_mode: None,
        harness: Harness::Codex,
        model: model.clone(),
        environment: EnvironmentDescriptor {
            id: "env".into(),
            executor: "local".into(),
            host: "cortex".into(),
            backend: EnvironmentBackend::Multiplexer {
                adapter: MultiplexerKind::Tmux,
            },
            project: "proj".into(),
            profile: "safe".into(),
        },
        profile: ProfileContract {
            mode: TrustProfile::Safe,
            owner_selection_required: false,
            protections: ProtectionReport {
                hard_denials: ProtectionState::Unknown {
                    reason: "test".into(),
                },
                approval_checkpoints: ProtectionState::Unknown {
                    reason: "test".into(),
                },
            },
        },
        qualification: QualificationKey {
            pin_id: "codex-0.169.1".into(),
            adapter_version: "0.169.1".into(),
            runtime_version: "0.169.1".into(),
            protocol_version: 1,
            profile: TrustProfile::Safe,
            native_mode: "default".into(),
            review_mode: ReviewMode::ApprovalChannelOnly,
            protocol_schema: "fixture-schema".into(),
            model,
            effective_config_digest: "a".repeat(64),
        },
        workspace: WorkspaceSpec {
            repo_identity: "repo".into(),
            base_revision: "b".repeat(40),
            destination_selector: "owned".into(),
            context_refs: vec![],
            patch_ref: None,
        },
        required_capabilities: vec![],
        budget: ResourceBudget {
            worker_slots: 1,
            reviewer_slots: 0,
            max_wall_ms: 60000,
            max_content_bytes: 1024 * 1024,
            max_prompt_turns: Some(4),
        },
    };
    let id = ExecutionIdentity {
        session_id: "sess-c".into(),
        generation: 1,
        launch_nonce: "nonce-c".into(),
        protocol_version: 1,
        build_version: "1".into(),
        policy_revision: 1,
    };
    let mut rec = TelemetryRecorder::default();
    {
        let mut journal = h_tmp.service.journal.lock().unwrap();
        journal.db.execute(
            "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-c','\"dispatch\"','{}',1,'{}',?1,'sess-c')",
            rusqlite::params![serde_json::to_string(&resolved).unwrap()],
        ).unwrap();
        journal.db.execute(
            "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('sess-c','team',1,NULL,'running','safe')",
            [],
        ).unwrap();
        journal.db.execute(
            "INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,cursor,diagnostic_pid) VALUES('sess-c',1,1,?1,'svc','spawn_intent',0,1234)",
            rusqlite::params![serde_json::to_string(&id).unwrap()],
        ).unwrap();
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: "xmsg-sess-c".into(),
            pane: "%0".into(),
            pid: std::process::id(),
            socket: Some(root.join("tmux.sock")),
            command: "tmux attach".into(),
        };
        journal.record_terminal(&id, &attach, None, None).unwrap();
        rec.observe_frame(
            &runtime,
            &serde_json::json!({"method": "thread/started", "params": {"thread": {"id": "thr-c-1"}}}),
            1000,
        );
        rec.set_commit_path_live(&runtime, true, 1001);
        // Codex can announce its thread before serve reads the hello and marks the execution running.
        drain_managed_codex_telemetry(&mut journal, &id, &runtime).unwrap();
        assert!(crate::lifecycle::binding(&journal.db, "sess-c", 1).is_err());
        journal
            .db
            .execute(
                "UPDATE executions SET state='running' WHERE session_id='sess-c' AND generation=1",
                [],
            )
            .unwrap();
        drain_managed_codex_telemetry(&mut journal, &id, &runtime).unwrap();
    }

    // Supervisor socket listener counting thread/compact/start submissions
    let sup_sock = crate::supervisor::supervisor_socket(&runtime, "sess-c", 1);
    std::fs::create_dir_all(sup_sock.parent().unwrap()).unwrap();
    let sup_listener = std::os::unix::net::UnixListener::bind(&sup_sock).unwrap();
    let compact_starts = Arc::new(AtomicUsize::new(0));
    let compact_starts_srv = compact_starts.clone();
    let id_sup = id.clone();
    let sup_handle = std::thread::spawn(move || {
        while let Ok((mut stream, _)) = sup_listener.accept() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let req: crate::supervisor::SupervisorRequest =
                crate::supervisor::read_frame_until(&stream, deadline).unwrap();
            if matches!(req, crate::supervisor::SupervisorRequest::Compact { .. }) {
                compact_starts_srv.fetch_add(1, Ordering::SeqCst);
            }
            let hello = crate::supervisor::SupervisorHello {
                identity: id_sup.clone(),
                event_cursor: 0,
                diagnostic_pid: std::process::id(),
                stopped: false,
                running: true,
                events: vec![],
                compact_not_written: false,
            };
            crate::supervisor::frame_until(&mut stream, &hello, deadline).unwrap();
        }
    });

    struct SharedClock(Arc<std::sync::atomic::AtomicI64>);
    impl crate::control::WallClock for SharedClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst).saturating_mul(1000)
        }
    }
    let clock_val = Arc::new(std::sync::atomic::AtomicI64::new(1_700_000_000));
    let mut service = h_tmp.service;
    service.owner_trust = true;
    service.clock = Box::new(SharedClock(clock_val.clone()));

    let send_lifecycle = |svc: &crate::control::ControlService,
                          frame: &SessionControlFrame|
     -> SessionControlReply {
        let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut bytes = serde_json::to_vec(frame).unwrap();
        bytes.push(b'\n');
        client.write_all(&bytes).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let res = svc.session_control_from_frame(&server, frame.clone());
        match res {
            Ok(result) => SessionControlReply::Ok { result },
            Err(code) => SessionControlReply::Error {
                code: serde_json::to_value(code)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned(),
            },
        }
    };

    let mk_cmd = |op: &str| ControlsCommand {
        operation_id: op.into(),
        action: CommandAction::Compact(Box::new(CompactCommandArgs {
            execution: ExecutionRef {
                node: cfg.local_host.clone(),
                session_id: "sess-c".into(),
                generation: 1,
                turn_id: None,
            },
            expected_context_epoch: 1,
            capability_revision: crate::journal::compaction::capability_revision(&cfg),
            reason: "operator".into(),
        })),
    };

    let peer = crate::auth::PeerWitness {
        uid: xmsg::client::current_uid(),
        pid: Some(std::process::id()),
    };

    // 1. Prepare returns real expires_unix_ms > 0 and 64-hex digest
    let prep1 = match send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(mk_cmd("op-1")),
            caller_context: None,
            remote: None,
        },
    ) {
        SessionControlReply::Ok {
            result: CommandResult::Prepared(a),
        } => a,
        other => panic!("expected Prepared, got {other:?}"),
    };
    assert_eq!(prep1.expires_unix_ms, 1_700_000_300_000);
    let digest1 = String::from_utf8(prep1.intent.clone()).unwrap();
    assert_eq!(digest1.len(), 64);

    // Operator visibility: pending_approval and journal_reports show the compaction
    let pending = service
        .pending_approval(
            peer,
            APPROVAL_PROOF,
            ApprovalChannelPendingQuery {
                operation: ApprovalChannelQueryKind::Pending,
                session_id: "sess-c".into(),
                generation: 1,
                review_ref: None,
            },
        )
        .unwrap()
        .expect("compaction pending approval should be visible");
    assert_eq!(pending.approval_id, digest1);
    assert_eq!(pending.raw["kind"], "context_compaction");
    assert_eq!(pending.raw["session_id"], "sess-c");
    {
        let j = service.journal.lock().unwrap();
        let (st, _) = journal_reports(
            &j.db,
            &Target::Session {
                session_id: "sess-c".into(),
            },
            clock_val.load(Ordering::SeqCst),
        )
        .unwrap();
        assert_eq!(
            st.attention
                .pending_approval
                .as_ref()
                .unwrap()
                .approval_ref
                .as_deref(),
            Some(digest1.as_str())
        );
    }

    // Extra oracle: Commit without decision -> refused, nothing sent
    let no_dec = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep1.clone()),
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(no_dec, SessionControlReply::Error { ref code } if code == "approval_channel_required"),
        "{no_dec:?}"
    );
    assert_eq!(compact_starts.load(Ordering::SeqCst), 0);

    // Extra oracle: wrong credential / agent carrier cannot decide
    let mk_decide_call = |req_id: &str, approval_id: &str, decision: Decision, exp_secs: i64| {
        ApprovalChannelDecisionCall {
            carrier: None,
            request: ControlRequest {
                version: CONTROL_VERSION,
                request_id: req_id.into(),
                target: Some(Target::Turn {
                    session_id: "sess-c".into(),
                    generation: 1,
                    turn_id: "compact".into(),
                }),
                action: Action::Approve(ApproveArgs {
                    approval_id: approval_id.into(),
                    operation_digest: approval_id.into(),
                    policy_revision: "1".into(),
                    option_id: if matches!(decision, Decision::AllowOnce) {
                        "allow_once".into()
                    } else {
                        "reject_once".into()
                    },
                    decision,
                    expires_at: exp_secs,
                }),
                deadline: None,
            },
            confirmation: ApprovalChannelConfirmation {
                approval_id: approval_id.into(),
                operation_digest: approval_id.into(),
                confirmed_at: clock_val.load(Ordering::SeqCst),
            },
        }
    };
    let exp1_s = (prep1.expires_unix_ms / 1000) as i64;
    assert_eq!(
        service
            .native_approval(
                peer,
                b"wrong-proof",
                mk_decide_call("dec-bad-cred", &digest1, Decision::AllowOnce, exp1_s)
            )
            .unwrap_err(),
        crate::control::ErrorCode::CredentialDenied
    );
    let mut agent_call = mk_decide_call("dec-agent", &digest1, Decision::AllowOnce, exp1_s);
    agent_call.carrier = Some(crate::approval::ApprovalChannelCarrier::MissionControl {
        issuer: "https://issuer.test".into(),
        subject: "agent-1".into(),
        actor: "remote:agent/https://issuer.test#agent-1".into(),
    });
    assert_eq!(
        service
            .native_approval(peer, APPROVAL_PROOF, agent_call)
            .unwrap_err(),
        crate::control::ErrorCode::GrantDenied
    );

    // Extra oracle: Denial refuses Commit and sends nothing
    service
        .native_approval(
            peer,
            APPROVAL_PROOF,
            mk_decide_call("dec-deny", &digest1, Decision::Deny, exp1_s),
        )
        .unwrap();
    let denied_commit = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep1),
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(
            denied_commit,
            SessionControlReply::Ok { result: CommandResult::Compaction(ref r) }
                if r.outcome == CompactionOutcome::NotWritten && r.effect == Effect::Refused
        ),
        "{denied_commit:?}"
    );
    assert_eq!(compact_starts.load(Ordering::SeqCst), 0);

    // Extra oracle: Decision for another review (op-other) does not authorize op-target
    let prep_other = match send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(mk_cmd("op-other")),
            caller_context: None,
            remote: None,
        },
    ) {
        SessionControlReply::Ok {
            result: CommandResult::Prepared(a),
        } => a,
        other => panic!("{other:?}"),
    };
    let digest_other = String::from_utf8(prep_other.intent.clone()).unwrap();
    let prep_target = match send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(mk_cmd("op-target")),
            caller_context: None,
            remote: None,
        },
    ) {
        SessionControlReply::Ok {
            result: CommandResult::Prepared(a),
        } => a,
        other => panic!("{other:?}"),
    };
    let digest_target = String::from_utf8(prep_target.intent.clone()).unwrap();
    service
        .native_approval(
            peer,
            APPROVAL_PROOF,
            mk_decide_call(
                "dec-other",
                &digest_other,
                Decision::AllowOnce,
                (prep_other.expires_unix_ms / 1000) as i64,
            ),
        )
        .unwrap();
    let wrong_rev = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep_target.clone()),
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(wrong_rev, SessionControlReply::Error { ref code } if code == "approval_channel_required"),
        "{wrong_rev:?}"
    );
    assert_eq!(compact_starts.load(Ordering::SeqCst), 0);

    // Extra oracle: Decision + Commit on op-target -> Submitted -> Completed (1 start on wire), and second use refused
    let exp_target_s = (prep_target.expires_unix_ms / 1000) as i64;
    // Fix 3 RED/GREEN checks: expired request.deadline, mismatched expires_at, mismatched option_id
    let mut bad_deadline = mk_decide_call(
        "dec-bad-dl",
        &digest_target,
        Decision::AllowOnce,
        exp_target_s,
    );
    bad_deadline.request.deadline = Some(clock_val.load(Ordering::SeqCst) - 1);
    assert_eq!(
        service
            .native_approval(peer, APPROVAL_PROOF, bad_deadline)
            .unwrap_err(),
        crate::control::ErrorCode::DeadlineExpired
    );
    assert_eq!(
        service
            .native_approval(
                peer,
                APPROVAL_PROOF,
                mk_decide_call(
                    "dec-bad-exp",
                    &digest_target,
                    Decision::AllowOnce,
                    exp_target_s + 1
                )
            )
            .unwrap_err(),
        crate::control::ErrorCode::PendingMismatch
    );
    let mut bad_opt = mk_decide_call(
        "dec-bad-opt",
        &digest_target,
        Decision::AllowOnce,
        exp_target_s,
    );
    if let Action::Approve(ref mut a) = bad_opt.request.action {
        a.option_id = "reject_once".into();
    }
    assert_eq!(
        service
            .native_approval(peer, APPROVAL_PROOF, bad_opt)
            .unwrap_err(),
        crate::control::ErrorCode::PendingMismatch
    );

    service
        .native_approval(
            peer,
            APPROVAL_PROOF,
            mk_decide_call(
                "dec-target",
                &digest_target,
                Decision::AllowOnce,
                exp_target_s,
            ),
        )
        .unwrap();
    // Second decision on same digest is refused
    assert_eq!(
        service
            .native_approval(
                peer,
                APPROVAL_PROOF,
                mk_decide_call(
                    "dec-target-2",
                    &digest_target,
                    Decision::AllowOnce,
                    exp_target_s
                )
            )
            .unwrap_err(),
        crate::control::ErrorCode::AlreadyConsumed
    );
    let committed = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep_target),
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(
            committed,
            SessionControlReply::Ok { result: CommandResult::Compaction(ref r) }
                if r.effect == Effect::Submitted && matches!(r.outcome, CompactionOutcome::Submitted { .. })
        ),
        "{committed:?}"
    );
    assert_eq!(compact_starts.load(Ordering::SeqCst), 1);

    // Complete compaction via telemetry -> Lookup returns Completed epoch 1 -> 2
    rec.observe_frame(
        &runtime,
        &serde_json::json!({"method": "turn/started", "params": {"threadId": "thr-c-1", "turn": {"id": "turn-c-1", "status": "inProgress"}}}),
        1_700_000_002_000,
    );
    rec.observe_frame(
        &runtime,
        &serde_json::json!({"method": "item/started", "params": {"threadId": "thr-c-1", "turnId": "turn-c-1", "startedAtMs": 1_700_000_003_000_i64, "item": {"id": "cc-1", "type": "contextCompaction"}}}),
        1_700_000_003_000,
    );
    rec.observe_frame(
        &runtime,
        &serde_json::json!({"method": "item/completed", "params": {"threadId": "thr-c-1", "turnId": "turn-c-1", "completedAtMs": 1_700_000_004_000_i64, "item": {"id": "cc-1", "type": "contextCompaction"}}}),
        1_700_000_004_000,
    );
    rec.observe_frame(
        &runtime,
        &serde_json::json!({"method": "turn/completed", "params": {"threadId": "thr-c-1", "turn": {"id": "turn-c-1", "status": "completed"}}}),
        1_700_000_005_000,
    );
    {
        let mut j = service.journal.lock().unwrap();
        drain_managed_codex_telemetry(&mut j, &id, &runtime).unwrap();
    }
    let looked = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Lookup {
                operation_id: "op-target".into(),
            },
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(
            looked,
            SessionControlReply::Ok { result: CommandResult::Compaction(ref r) }
                if r.effect == Effect::Confirmed && matches!(r.outcome, CompactionOutcome::Completed { previous_context_epoch: 1, context_epoch: 2, .. })
        ),
        "{looked:?}"
    );

    // Extra oracle: Expired review/decision refuses Commit and sends nothing
    let prep_exp = match send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(ControlsCommand {
                operation_id: "op-exp".into(),
                action: CommandAction::Compact(Box::new(CompactCommandArgs {
                    execution: ExecutionRef {
                        node: cfg.local_host.clone(),
                        session_id: "sess-c".into(),
                        generation: 1,
                        turn_id: None,
                    },
                    expected_context_epoch: 2,
                    capability_revision: crate::journal::compaction::capability_revision(&cfg),
                    reason: "operator".into(),
                })),
            }),
            caller_context: None,
            remote: None,
        },
    ) {
        SessionControlReply::Ok {
            result: CommandResult::Prepared(a),
        } => a,
        other => panic!("{other:?}"),
    };
    let digest_exp = String::from_utf8(prep_exp.intent.clone()).unwrap();
    let exp_exp_s = (prep_exp.expires_unix_ms / 1000) as i64;
    // Fix 1 oracle: gated review lasts 5 min (approve at +2m, commit at +3m works; >5m refuses)
    clock_val.fetch_add(120, Ordering::SeqCst);
    service
        .native_approval(
            peer,
            APPROVAL_PROOF,
            mk_decide_call("dec-2min", &digest_exp, Decision::AllowOnce, exp_exp_s),
        )
        .unwrap();
    clock_val.fetch_add(60, Ordering::SeqCst);
    let ok_3min = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep_exp),
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(
            ok_3min,
            SessionControlReply::Ok { result: CommandResult::Compaction(ref r) }
                if r.effect == Effect::Submitted
        ),
        "{ok_3min:?}"
    );
    assert_eq!(compact_starts.load(Ordering::SeqCst), 2);
    // Advance past 5m and prepare a fresh expired review
    {
        let j = service.journal.lock().unwrap();
        j.db.execute(
            "UPDATE compactions SET state='completed' WHERE op='op-exp'",
            [],
        )
        .unwrap();
    }
    let prep_exp2 = match send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Prepare(ControlsCommand {
                operation_id: "op-exp2".into(),
                action: CommandAction::Compact(Box::new(CompactCommandArgs {
                    execution: ExecutionRef {
                        node: cfg.local_host.clone(),
                        session_id: "sess-c".into(),
                        generation: 1,
                        turn_id: None,
                    },
                    expected_context_epoch: 2,
                    capability_revision: crate::journal::compaction::capability_revision(&cfg),
                    reason: "operator".into(),
                })),
            }),
            caller_context: None,
            remote: None,
        },
    ) {
        SessionControlReply::Ok {
            result: CommandResult::Prepared(a),
        } => a,
        other => panic!("{other:?}"),
    };
    let digest_exp2 = String::from_utf8(prep_exp2.intent.clone()).unwrap();
    let exp_exp2_s = (prep_exp2.expires_unix_ms / 1000) as i64;
    clock_val.fetch_add(301, Ordering::SeqCst);
    assert_eq!(
        service
            .native_approval(
                peer,
                APPROVAL_PROOF,
                mk_decide_call("dec-exp", &digest_exp2, Decision::AllowOnce, exp_exp2_s)
            )
            .unwrap_err(),
        crate::control::ErrorCode::DeadlineExpired
    );
    let exp_commit = send_lifecycle(
        &service,
        &SessionControlFrame {
            session_control: SessionControlOp::Commit(prep_exp2),
            caller_context: None,
            remote: None,
        },
    );
    assert!(
        matches!(exp_commit, SessionControlReply::Error { ref code } if code == "approval_channel_required" || code == "deadline_expired"),
        "{exp_commit:?}"
    );
    assert_eq!(compact_starts.load(Ordering::SeqCst), 2);

    let _ = sup_handle;
}
