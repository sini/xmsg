//! Test-only adapter for the independently pinned Controls exercise.
use super::*;
use crate::auth::{self, CallBinding, TrustedPrincipal};
use crate::control::WallClock;
use crate::journal::session_controls::{
    Approval, Command as ControlsCommand, CommandAction, CommandResult, Effect, ExecutionRef,
    Failure,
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
    fn trace(&self, phase: &str) {
        let path = self.h._f.dir.path();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
        let journal=self.h.service.journal.lock().unwrap();
        let state: (String,Option<String>,String) = journal.db.query_row("SELECT s.state,s.active_turn,e.state FROM sessions s JOIN executions e USING(generation) WHERE s.id='session-1' LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        let ops:String=journal.db.query_row("SELECT coalesce(group_concat(admission_id||':'||state||':'||(rpc_id IS NULL)||':'||CASE WHEN state='refused' THEN command ELSE '-' END), '-') FROM native_operations",[],|r|r.get(0)).unwrap();
        let trace=std::fs::read_to_string(path.join("native-wire.jsonl")).unwrap_or_default();
        let exited=std::fs::read_to_string(path.join("native-wire.runtime-result")).unwrap_or_default();
        let mut log=std::fs::OpenOptions::new().create(true).append(true).open("/home/sini/Documents/repos/sini/.scratch/platform-final/order-observation.log").unwrap();
        writeln!(log,"{now} {phase} age={} state={state:?} ops={ops} prompts={} result={exited}",now-(self.h.now as u128)*1000,trace.matches("session/prompt").count()).unwrap();
    }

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
        self.trace("release-initial");
        let mut previous = self.prompt.take().unwrap();
        previous.write_all(b"R").unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while self.current().turn_id.is_some() {
            assert!(Instant::now() < deadline, "old prompt did not finish");
            self.pass();
            std::thread::yield_now();
        }
        self.trace("old-ended");
        let gate = self.h.configuration.paths.journal.with_extension("wait-refresh");
        std::fs::write(&gate, b"go").unwrap();
        let bound = Instant::now() + Duration::from_secs(5);
        while !gate.with_extension("refreshed").exists() {
            assert!(Instant::now() < bound);
            std::thread::sleep(Duration::from_millis(2));
        }
        self.trace("fixture-refs-loaded-before-send");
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
        self.trace("send-admitted");
        let start=Instant::now();
        let mut sample=0;
        loop {
            self.pass();
            if start.elapsed().as_millis()>=sample {
                self.trace("waiting");
                sample+=500;
            }
            match accept_fixture_within(&self.h.barrier, "next turn", Duration::from_millis(20)) {
                Ok(mut prompt)=>{
                    let mut reached=[0];
                    prompt.read_exact(&mut reached).unwrap();
                    assert_eq!(reached,[b'P']);
                    self.prompt=Some(prompt);
                    self.trace("next-received");
                    break;
                }
                Err(e) if e.kind()==std::io::ErrorKind::TimedOut && start.elapsed()<self.h.configuration.startup_timeout()=>{}
                Err(e)=>{self.trace("failed");panic!("{e}")}
            }
        }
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
