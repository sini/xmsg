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
    revoke_at_release().await;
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
