use super::rpc::{
    controls_server::ControlsServer, decision_history_server::DecisionHistoryServer,
    requests_server::RequestsServer,
};
use super::*;
use std::collections::HashMap;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_stream::wrappers::TcpListenerStream;

#[derive(Default)]
struct Native {
    live: HashMap<RequestRef, Witness>,
    answers: Vec<(Vec<u8>, &'static str)>,
    fallback: Vec<Vec<u8>>,
    calls: usize,
    replace_at_answer: bool,
}

struct Fixture(Mutex<Native>);

impl Fixture {
    fn current(&self, key: &RequestRef) -> Option<Witness> {
        self.0.lock().unwrap().live.get(key).cloned()
    }

    fn consume(&self, key: &RequestRef, witness: &Witness, native_choice: &'static str) -> Answer {
        let mut native = self.0.lock().unwrap();
        native.calls += 1;
        if key.request_id == b"uncertain" {
            return Answer::Unknown;
        }
        if native.replace_at_answer {
            native.live.get_mut(key).unwrap().binding[1] += 1;
        }
        if native.live.get(key) != Some(witness) {
            return Answer::Stale;
        }
        native.live.remove(key);
        native.answers.push((key.request_id.clone(), native_choice));
        Answer::Applied
    }
}

struct SyntheticHook(Arc<Fixture>);
impl Adapter for SyntheticHook {
    fn current(&self, key: &RequestRef) -> Option<Witness> {
        if key.target != Some(target(false)) {
            return None;
        }
        self.0.current(key)
    }

    fn answer(&self, key: &RequestRef, witness: &Witness, choice: PermissionDecision) -> Answer {
        let verdict = match choice {
            PermissionDecision::AllowOnce => "allow",
            PermissionDecision::Deny => "deny",
            _ => return Answer::Stale,
        };
        self.0.consume(key, witness, verdict)
    }
}

struct SyntheticExecution(Arc<Fixture>);
impl Adapter for SyntheticExecution {
    fn current(&self, key: &RequestRef) -> Option<Witness> {
        if key.target != Some(target(true)) {
            return None;
        }
        self.0.current(key)
    }

    fn answer(&self, key: &RequestRef, witness: &Witness, choice: PermissionDecision) -> Answer {
        let option = match choice {
            PermissionDecision::AllowOnce => "option-allow-once",
            PermissionDecision::Deny => "option-reject-once",
            _ => return Answer::Stale,
        };
        self.0.consume(key, witness, option)
    }
}

fn target(managed: bool) -> DecisionTarget {
    use decision_target::Selector;
    let selector = if managed {
        Selector::Execution(ExecutionRef {
            session: Some(SessionRef {
                node: "node".into(),
                session_id: "service".into(),
            }),
            generation: 7,
            turn_id: Some("real-turn".into()),
        })
    } else {
        Selector::Endpoint(DecisionEndpoint {
            node: "node".into(),
            endpoint: "service".into(),
            state_epoch: "epoch".into(),
            incarnation: 7,
        })
    };
    DecisionTarget {
        selector: Some(selector),
    }
}

fn reference(managed: bool, id: &str) -> RequestRef {
    RequestRef {
        source_id: "node".into(),
        target: Some(target(managed)),
        request_id: id.as_bytes().to_vec(),
        revision: b"rev".to_vec(),
    }
}

async fn publish(source: &Source, native: &Fixture, managed: bool, id: &str) {
    let key = reference(managed, id);
    if id != "observed" {
        native.0.lock().unwrap().live.insert(
            key.clone(),
            Witness {
                binding: [7; 32],
                relation: if id == "outside" {
                    WorkspaceRelation::Outside
                } else {
                    WorkspaceRelation::Inside
                },
            },
        );
    }
    source
        .publish(PendingRequest {
            request: Some(key),
            action: ReviewAction::Read.into(),
            capability: RequestCapability::Decide.into(),
            scope: Some(RequestScope {
                resource: request_scope::Resource::File.into(),
                extent: request_scope::Extent::SingleRequest.into(),
                resource_ref: id.as_bytes().to_vec(),
            }),
            allowed: vec![
                PermissionDecision::AllowOnce.into(),
                PermissionDecision::Deny.into(),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
}

fn access() -> Access {
    Access {
        fence: vec![1],
        review: true,
        history: true,
        delegation: Some(b"synthetic-delegation".to_vec()),
    }
}

async fn exercise(managed: bool) {
    let fixture = Arc::new(Fixture(Mutex::default()));
    let rights = Arc::new(Mutex::new(Some(access())));
    let policy = rights.clone();
    let db = tempfile::tempdir().unwrap();
    let db_file = db.path().join("receipt.sqlite");
    let source = Source::new(
        Connection::open(&db_file).unwrap(),
        "node".into(),
        "one".into(),
        target(managed),
        move |peer| {
            (peer.0 == b"classifier")
                .then(|| policy.lock().unwrap().clone())
                .flatten()
        },
        if managed {
            Arc::new(SyntheticExecution(fixture.clone()))
        } else {
            Arc::new(SyntheticHook(fixture.clone()))
        },
    )
    .unwrap();
    for name in ["inside", "outside", "observed"] {
        publish(&source, &fixture, managed, name).await;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = hex::encode(opaque().unwrap());
    let expected = token.clone();
    let auth = move |mut req: Request<()>| {
        if req
            .metadata()
            .get("x-fixture")
            .and_then(|v| v.to_str().ok())
            != Some(&expected)
        {
            return Err(Status::unauthenticated("test peer"));
        }
        req.extensions_mut().insert(Peer(b"classifier".to_vec()));
        Ok(req)
    };
    let server = tonic::transport::Server::builder()
        .add_service(RequestsServer::with_interceptor(
            source.clone(),
            auth.clone(),
        ))
        .add_service(ControlsServer::with_interceptor(
            source.clone(),
            auth.clone(),
        ))
        .add_service(DecisionHistoryServer::with_interceptor(
            source.clone(),
            auth,
        ))
        .serve_with_incoming(TcpListenerStream::new(listener));
    let task = tokio::spawn(server);
    let mut command = tokio::process::Command::new(
        std::env::var_os("XMSG_READ_PYTHON").expect("use the generated bindings environment"),
    );
    #[cfg(target_os = "macos")]
    crate::spawn::cloexec_inherited_fds(&mut command);
    let mut child = command
        .arg("proto/client/request_peer.py")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    input
        .write_all(format!("{addr} {token}\n").as_bytes())
        .await
        .unwrap();
    let mut done = false;
    while let Some(step) = lines.next_line().await.unwrap() {
        let (verb, id) = step.split_once(' ').unwrap_or((&step, ""));
        let key = reference(managed, id);
        match verb {
            "publish" => publish(&source, &fixture, managed, id).await,
            "remove" => source.remove(key).await.unwrap(),
            "withdraw" => source.withdraw_decision(key).await.unwrap(),
            "revoked" => *rights.lock().unwrap() = None,
            "restore" => {
                *rights.lock().unwrap() = Some(Access {
                    fence: opaque().unwrap(),
                    ..access()
                })
            }
            "hide" => rights.lock().unwrap().as_mut().unwrap().review = false,
            "observe" => rights.lock().unwrap().as_mut().unwrap().delegation = None,
            "object" | "root" => {
                fixture
                    .0
                    .lock()
                    .unwrap()
                    .live
                    .get_mut(&key)
                    .unwrap()
                    .binding[usize::from(verb == "object")] += 1
            }
            "race" => fixture.0.lock().unwrap().replace_at_answer = true,
            "fallback" => {
                let mut native = fixture.0.lock().unwrap();
                assert!(native.live.remove(&key).is_some());
                native.fallback.push(key.request_id.clone());
            }
            "retention" => {
                for delta in &mut source.0.state.lock().unwrap().changes {
                    delta.at -= RETENTION;
                }
            }
            "expire" => {
                for entry in &mut source.0.state.lock().unwrap().cursors {
                    entry.at -= RETENTION;
                }
            }
            "done" => {
                done = true;
                break;
            }
            _ => panic!("unknown fixture step"),
        }
        input.write_all(b"ok\n").await.unwrap();
    }
    assert!(child.wait().await.unwrap().success() && done);
    task.abort();
    let _ = task.await;
    let native = fixture.0.lock().unwrap();
    assert_eq!(
        native.answers,
        [
            (
                b"inside".to_vec(),
                if managed {
                    "option-allow-once"
                } else {
                    "allow"
                }
            ),
            (
                b"outside".to_vec(),
                if managed {
                    "option-reject-once"
                } else {
                    "deny"
                }
            )
        ]
    );
    assert_eq!(native.calls, 3); // Two winners and one failed native compare.
    assert_eq!(native.fallback, [b"defer".to_vec()]);
    let db = Connection::open(db_file).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM request_ops WHERE op IN ('defer','unsupported')",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    for table in ["request_facts", "request_ops WHERE effect=3"] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the generated Python client"]
async fn public_request_peer() {
    for (id, choice) in [
        ("inside", PermissionDecision::AllowOnce),
        ("outside", PermissionDecision::Deny),
    ] {
        tokio::time::timeout(
            Duration::from_secs(45),
            generated_classifier_keeps_claude_hook_submission_unknown(id, choice),
        )
        .await
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(45),
            generated_classifier_keeps_codex_hook_submission_unknown(id, choice),
        )
        .await
        .unwrap();
    }
    revoke_at_release().await;
    after_reservation(false, false).await;
    after_reservation(true, false).await;
    after_reservation(false, true).await;
    for managed in [false, true] {
        tokio::time::timeout(Duration::from_secs(45), exercise(managed))
            .await
            .unwrap();
    }
}

// Invalidate the view after selecting a page but before releasing it to tonic.
async fn revoke_at_release() {
    use rpc::requests_server::Requests;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_stream::StreamExt;
    let fixture = Arc::new(Fixture(Mutex::default()));
    for membership_loss in [false, true] {
        let calls = AtomicUsize::new(0);
        let source = Source::new(
            Connection::open_in_memory().unwrap(),
            "node".into(),
            "one".into(),
            target(false),
            move |_| {
                if calls.fetch_add(1, Ordering::SeqCst) < 2 {
                    Some(access())
                } else if membership_loss {
                    None
                } else {
                    Some(Access {
                        review: false,
                        ..access()
                    })
                }
            },
            Arc::new(SyntheticHook(fixture.clone())),
        )
        .unwrap();
        publish(&source, &fixture, false, "protected").await;
        let mut req = Request::new(RequestSelection {
            source_id: "node".into(),
            scope_id: "one".into(),
            ..Default::default()
        });
        req.extensions_mut().insert(Peer(b"classifier".to_vec()));
        let mut stream = source.watch(req).await.unwrap().into_inner();
        let first = stream.next().await.unwrap();
        if membership_loss {
            assert_eq!(first.unwrap_err().code(), tonic::Code::PermissionDenied);
        } else {
            assert_eq!(
                first.unwrap().frame,
                Some(request_frame::Frame::Gap(RequestGap::ResetRequired.into()))
            );
        }
        assert!(stream.next().await.is_none());
    }
}

async fn after_reservation(expire: bool, ambiguous: bool) {
    use rpc::{
        controls_server::Controls, decision_history_server::DecisionHistory,
        requests_server::Requests,
    };
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use tokio_stream::StreamExt;
    let native = Arc::new(Fixture(Mutex::default()));
    let db = tempfile::tempdir().unwrap();
    let file = db.path().join("proof.sqlite");
    let writer = Connection::open(&file).unwrap();
    let observer = Mutex::new(Connection::open(&file).unwrap());
    let clock = Arc::new(AtomicI64::new(now()));
    let armed = Arc::new(AtomicBool::new(true));
    let enabled = armed.clone();
    let time = clock.clone();
    let mut source = Source::new(
        writer,
        "node".into(),
        "one".into(),
        target(false),
        move |peer| {
            if peer.0 == b"A" && enabled.load(Ordering::SeqCst) && !ambiguous {
                let reserved: bool = observer
                    .lock()
                    .unwrap()
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM request_ops WHERE actor=?1 AND effect IS NOT NULL)",
                        params![peer.0],
                        |r| r.get(0),
                    )
                    .unwrap();
                if reserved {
                    if !expire {
                        return None;
                    }
                    time.fetch_add(31_000, Ordering::SeqCst);
                }
            }
            Some(Access {
                delegation: Some(peer.0.clone()),
                ..access()
            })
        },
        Arc::new(SyntheticHook(native.clone())),
    )
    .unwrap();
    Arc::get_mut(&mut source.0).unwrap().clock = Box::new(move || clock.load(Ordering::SeqCst));
    let name = if ambiguous { "uncertain" } else { "shared" };
    publish(&source, &native, false, name).await;
    let key = reference(false, name);
    fn call<T>(actor: &[u8], body: T) -> Request<T> {
        let mut req = Request::new(body);
        req.extensions_mut().insert(Peer(actor.to_vec()));
        req
    }
    let cmd = Command {
        key: Some(OperationKey {
            operation_id: "same".into(),
        }),
        action: Some(command::Action::DecideRequest(DecideRequest {
            request: Some(key.clone()),
            decision: PermissionDecision::AllowOnce.into(),
        })),
    };
    let reply = source
        .prepare(call(b"A", cmd.clone()))
        .await
        .unwrap()
        .into_inner();
    let Some(command_result::Result::Prepared(approval)) = reply.result else {
        panic!()
    };
    let a = source.commit(call(b"A", approval.clone())).await;
    if !ambiguous && !expire {
        assert_eq!(a.unwrap_err().code(), tonic::Code::PermissionDenied);
    }
    armed.store(false, Ordering::SeqCst);
    let replay = source
        .commit(call(b"A", approval))
        .await
        .unwrap()
        .into_inner();
    let Some(command_result::Result::Receipt(receipt)) = replay.result else {
        panic!()
    };
    {
        let state = source.0.state.lock().unwrap();
        assert_eq!(
            state
                .db
                .query_row("SELECT count(*) FROM request_facts", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        if ambiguous {
            assert_eq!(receipt.effect(), Effect::Unknown);
            assert_eq!(native.0.lock().unwrap().calls, 1);
            assert!(state.active(&key).is_none());
            let locked: bool = state
                .db
                .query_row(
                    "SELECT released=0 FROM request_ops WHERE actor=?1",
                    [b"A".as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(locked);
            return;
        }
        assert_eq!(receipt.effect(), Effect::Refused);
        assert_eq!(native.0.lock().unwrap().calls, 0);
        assert_eq!(state.seq, 1, "A's no-attempt must not emit Removed");
    }
    let mut stream = source
        .watch(call(
            b"B",
            RequestSelection {
                source_id: "node".into(),
                scope_id: "one".into(),
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    let Some(request_frame::Frame::Snapshot(snapshot)) =
        stream.next().await.unwrap().unwrap().frame
    else {
        panic!()
    };
    assert_eq!(snapshot.pending[0].request.as_ref(), Some(&key));
    let Some(command_result::Result::Prepared(b)) = source
        .prepare(call(b"B", cmd))
        .await
        .unwrap()
        .into_inner()
        .result
    else {
        panic!()
    };
    let Some(command_result::Result::Receipt(winner)) = source
        .commit(call(b"B", b))
        .await
        .unwrap()
        .into_inner()
        .result
    else {
        panic!()
    };
    assert_eq!(winner.effect(), Effect::Confirmed);
    let facts = source
        .page(call(
            b"B",
            DecisionPageRequest {
                source_id: "node".into(),
                page_size: 10,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner()
        .facts;
    assert_eq!(facts.len(), 1);
    let proof = facts[0].evidence.as_ref().unwrap();
    assert_eq!(proof.actor_ref, b"B");
    assert_eq!(proof.delegation_ref.as_deref(), Some(b"B".as_slice()));
    assert_eq!(proof.request.as_ref(), Some(&key));
    let a_lookup = source
        .lookup(call(
            b"A",
            OperationKey {
                operation_id: "same".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        a_lookup.result,
        Some(command_result::Result::Receipt(receipt))
    );
    assert_eq!(native.0.lock().unwrap().calls, 1);
}

async fn generated_classifier_keeps_claude_hook_submission_unknown(
    id: &str,
    choice: PermissionDecision,
) {
    use super::claude_hook::ClaudeHook;
    use tokio::sync::oneshot;

    let request = reference(false, id);
    let witness = Witness {
        binding: [7; 32],
        relation: if id == "inside" {
            WorkspaceRelation::Inside
        } else {
            WorkspaceRelation::Outside
        },
    };
    for version in ["2.1.347", "2.1.348"] {
        let (send, receive) = oneshot::channel();
        let hook = ClaudeHook::new(version, request.clone(), witness.clone(), send);
        assert_eq!(hook.current(&request).is_some(), version == "2.1.347");
        drop(receive);
        assert!(hook.current(&request).is_none());
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::AllowOnce),
            Answer::Stale
        ));
    }
    let (send, receive) = oneshot::channel();
    let adapter = Arc::new(ClaudeHook::new("2.1.347", request.clone(), witness, send));
    let source = Source::new(
        Connection::open_in_memory().unwrap(),
        "node".into(),
        "one".into(),
        target(false),
        |peer| (peer.0 == b"classifier").then(access),
        adapter,
    )
    .unwrap();
    publish(&source, &Fixture(Mutex::default()), false, id).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let token = hex::encode(opaque().unwrap());
    let expected = token.clone();
    let auth = move |mut req: Request<()>| {
        if req
            .metadata()
            .get("x-fixture")
            .and_then(|value| value.to_str().ok())
            != Some(expected.as_str())
        {
            return Err(Status::unauthenticated("test peer"));
        }
        req.extensions_mut().insert(Peer(b"classifier".to_vec()));
        Ok(req)
    };
    let task = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(RequestsServer::with_interceptor(
                source.clone(),
                auth.clone(),
            ))
            .add_service(ControlsServer::with_interceptor(
                source.clone(),
                auth.clone(),
            ))
            .add_service(DecisionHistoryServer::with_interceptor(source, auth))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let mut command = tokio::process::Command::new(
        std::env::var_os("XMSG_READ_PYTHON").expect("use the generated bindings environment"),
    );
    #[cfg(target_os = "macos")]
    crate::spawn::cloexec_inherited_fds(&mut command);
    let mut child = command
        .args(["proto/client/request_peer.py", "claude-hook", id])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{address} {token}\n").as_bytes())
        .await
        .unwrap();
    assert!(child.wait().await.unwrap().success());
    assert_eq!(receive.await.unwrap(), choice);
    task.abort();
    let _ = task.await;
}

async fn generated_classifier_keeps_codex_hook_submission_unknown(
    id: &str,
    choice: PermissionDecision,
) {
    use super::codex_hook::CodexHook;
    use tokio::sync::oneshot;

    let request = reference(false, id);
    let witness = Witness {
        binding: [9; 32],
        relation: if id == "inside" {
            WorkspaceRelation::Inside
        } else {
            WorkspaceRelation::Outside
        },
    };
    for version in ["0.179.0", "0.178.0"] {
        let (send, receive) = oneshot::channel();
        let hook = CodexHook::new(version, request.clone(), witness.clone(), send);
        assert_eq!(hook.current(&request).is_some(), version == "0.179.0");
        drop(receive);
        assert!(hook.current(&request).is_none());
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::AllowOnce),
            Answer::Stale
        ));
    }
    let (send, receive) = oneshot::channel();
    let adapter = Arc::new(CodexHook::new("0.179.0", request.clone(), witness, send));
    let source = Source::new(
        Connection::open_in_memory().unwrap(),
        "node".into(),
        "one".into(),
        target(false),
        |peer| (peer.0 == b"classifier").then(access),
        adapter,
    )
    .unwrap();
    publish(&source, &Fixture(Mutex::default()), false, id).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let token = hex::encode(opaque().unwrap());
    let expected = token.clone();
    let auth = move |mut req: Request<()>| {
        if req
            .metadata()
            .get("x-fixture")
            .and_then(|value| value.to_str().ok())
            != Some(expected.as_str())
        {
            return Err(Status::unauthenticated("test peer"));
        }
        req.extensions_mut().insert(Peer(b"classifier".to_vec()));
        Ok(req)
    };
    let task = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(RequestsServer::with_interceptor(
                source.clone(),
                auth.clone(),
            ))
            .add_service(ControlsServer::with_interceptor(
                source.clone(),
                auth.clone(),
            ))
            .add_service(DecisionHistoryServer::with_interceptor(source, auth))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let mut command = tokio::process::Command::new(
        std::env::var_os("XMSG_READ_PYTHON").expect("use the generated bindings environment"),
    );
    #[cfg(target_os = "macos")]
    crate::spawn::cloexec_inherited_fds(&mut command);
    let mut child = command
        .args(["proto/client/request_peer.py", "claude-hook", id])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{address} {token}\n").as_bytes())
        .await
        .unwrap();
    assert!(child.wait().await.unwrap().success());
    assert_eq!(receive.await.unwrap(), choice);
    task.abort();
    let _ = task.await;
}

mod claude_hook_host {
    use super::super::claude_hook::{begin, sigterm, Host, Outcome};
    use super::*;

    const INPUT: &str = r#"{"session_id":"s1","prompt_id":"p1","hook_event_name":"PermissionRequest","tool_name":"Read","tool_input":{"file_path":"/work/a.txt"},"cwd":"/work"}"#;

    fn host() -> Host {
        Host {
            source_id: "node".into(),
            scope: "one".into(),
            target: target(false),
            db: Connection::open_in_memory().unwrap(),
            authorize: Box::new(|peer| (peer.0 == b"classifier").then(access)),
        }
    }

    #[tokio::test]
    async fn other_versions_and_malformed_input_fall_back_without_publishing() {
        assert!(begin("2.1.348", INPUT, host()).await.unwrap().is_none());
        for bad in ["", "{", r#"{"session_id":"s1","tool_name":"Read"}"#] {
            assert!(begin("2.1.347", bad, host()).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn answer_prints_the_native_reply_once_and_stays_unknown() {
        let pending = begin("2.1.347", INPUT, host()).await.unwrap().unwrap();
        let (source, request, witness) = (
            pending.source.clone(),
            pending.request.clone(),
            pending.witness.clone(),
        );
        assert_eq!(witness.relation, WorkspaceRelation::Inside);
        let hook = pending.hook();
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::Deny),
            Answer::Unknown
        ));
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::AllowOnce),
            Answer::Stale
        ));
        let outcome = pending
            .finish(std::future::pending::<()>(), Duration::from_secs(5))
            .await;
        assert!(matches!(
            outcome,
            Outcome::Decided(PermissionDecision::Deny)
        ));
        let out: serde_json::Value = serde_json::from_str(&outcome.stdout().unwrap()).unwrap();
        assert_eq!(
            out["hookSpecificOutput"]["hookEventName"],
            "PermissionRequest"
        );
        assert_eq!(out["hookSpecificOutput"]["decision"]["behavior"], "deny");
        drop(source);
    }

    #[tokio::test]
    async fn sigterm_withdraws_and_prints_nothing() {
        let pending = begin("2.1.347", INPUT, host()).await.unwrap().unwrap();
        let (request, witness, hook) = (
            pending.request.clone(),
            pending.witness.clone(),
            pending.hook(),
        );
        let outcome = pending
            .finish(std::future::ready(()), Duration::from_secs(5))
            .await;
        assert!(matches!(outcome, Outcome::Withdrawn));
        assert!(outcome.stdout().is_none());
        assert!(hook.current(&request).is_none());
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::AllowOnce),
            Answer::Stale
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_withdraws_and_falls_back_to_the_terminal_prompt() {
        let pending = begin("2.1.347", INPUT, host()).await.unwrap().unwrap();
        let hook = pending.hook();
        let request = pending.request.clone();
        let outcome = pending
            .finish(std::future::pending::<()>(), Duration::from_secs(30))
            .await;
        assert!(matches!(outcome, Outcome::TimedOut));
        assert!(outcome.stdout().is_none());
        assert!(hook.current(&request).is_none());
    }

    #[tokio::test]
    async fn outside_the_working_directory_is_attested_outside() {
        let input = INPUT.replace("/work/a.txt", "/work/../etc/a");
        let pending = begin("2.1.347", &input, host()).await.unwrap().unwrap();
        assert_eq!(pending.witness.relation, WorkspaceRelation::Outside);
    }

    #[tokio::test]
    async fn sigterm_signal_is_delivered() {
        let mut signal = sigterm().unwrap();
        unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
        tokio::time::timeout(Duration::from_secs(5), signal.recv())
            .await
            .unwrap();
    }
}

mod codex_hook_host {
    use super::super::codex_hook::{begin, parse_codex_version, Host, Outcome};
    use super::*;

    const INPUT: &str = r#"{"session_id":"01a29eb5-2465-7780-9df4-5341fdc0186c","turn_id":"01a29eb5-248f-7f93-9664-cf75a30ccfcf","transcript_path":"/tmp/rollout.jsonl","cwd":"/work","hook_event_name":"PermissionRequest","model":"gpt-6.3-astra","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"touch probe_ok.txt","description":"Allow touch probe_ok.txt to run outside the read-only sandbox?","sandbox_permissions":"require_escalated"}}"#;

    fn host() -> Host {
        Host {
            source_id: "node".into(),
            scope: "codex-hook".into(),
            target: target(false),
            db: Connection::open_in_memory().unwrap(),
            authorize: Box::new(|peer| (peer.0 == b"classifier").then(access)),
        }
    }

    #[test]
    fn parse_codex_version_extracts_semver_from_cli_banner() {
        assert_eq!(parse_codex_version("codex-cli 0.179.0\n"), Some("0.179.0"));
        assert_eq!(parse_codex_version("0.179.0"), Some("0.179.0"));
        assert_eq!(parse_codex_version("codex-cli"), None);
        assert_eq!(parse_codex_version(""), None);
    }

    #[tokio::test]
    async fn other_versions_and_malformed_input_fall_back_without_publishing() {
        assert!(begin("0.178.0", INPUT, host()).await.unwrap().is_none());
        assert!(begin("0.180.0", INPUT, host()).await.unwrap().is_none());
        for bad in [
            "",
            "{",
            r#"{"session_id":"s1","tool_name":"Bash"}"#,
            r#"{"session_id":"s1","prompt_id":"p1","hook_event_name":"PermissionRequest","tool_name":"Bash"}"#,
            r#"{"session_id":"s1","turn_id":"t1","hook_event_name":"PreToolUse","tool_name":"Bash"}"#,
        ] {
            assert!(begin("0.179.0", bad, host()).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn answer_prints_the_native_reply_once_and_stays_unknown() {
        let pending = begin("0.179.0", INPUT, host()).await.unwrap().unwrap();
        let (source, request, witness) = (
            pending.source.clone(),
            pending.request.clone(),
            pending.witness.clone(),
        );
        assert_eq!(pending.action, ReviewAction::Execute);
        assert_eq!(pending.resource, request_scope::Resource::Process);
        let hook = pending.hook();
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::Deny),
            Answer::Unknown
        ));
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::AllowOnce),
            Answer::Stale
        ));
        let outcome = pending
            .finish(std::future::pending::<()>(), Duration::from_secs(5))
            .await;
        assert!(matches!(
            outcome,
            Outcome::Decided(PermissionDecision::Deny)
        ));
        let out: serde_json::Value = serde_json::from_str(&outcome.stdout().unwrap()).unwrap();
        assert_eq!(
            out["hookSpecificOutput"]["hookEventName"],
            "PermissionRequest"
        );
        assert_eq!(out["hookSpecificOutput"]["decision"]["behavior"], "deny");
        assert_eq!(
            out["hookSpecificOutput"]["decision"]["message"],
            "Denied via xmsg"
        );
        drop(source);
    }

    #[tokio::test]
    async fn sigterm_withdraws_and_prints_nothing() {
        let pending = begin("0.179.0", INPUT, host()).await.unwrap().unwrap();
        let (request, witness, hook) = (
            pending.request.clone(),
            pending.witness.clone(),
            pending.hook(),
        );
        let outcome = pending
            .finish(std::future::ready(()), Duration::from_secs(5))
            .await;
        assert!(matches!(outcome, Outcome::Withdrawn));
        assert!(outcome.stdout().is_none());
        assert!(hook.current(&request).is_none());
        assert!(matches!(
            hook.answer(&request, &witness, PermissionDecision::AllowOnce),
            Answer::Stale
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_withdraws_and_falls_back_to_the_terminal_prompt() {
        let pending = begin("0.179.0", INPUT, host()).await.unwrap().unwrap();
        let hook = pending.hook();
        let request = pending.request.clone();
        let outcome = pending
            .finish(std::future::pending::<()>(), Duration::from_secs(30))
            .await;
        assert!(matches!(outcome, Outcome::TimedOut));
        assert!(outcome.stdout().is_none());
        assert!(hook.current(&request).is_none());
    }
}
