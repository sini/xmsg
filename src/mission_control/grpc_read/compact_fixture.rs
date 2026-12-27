//! Disposable loopback service. The executor owns authorization, approvals and evidence.
use super::*;
use crate::session_reads::{
    rpc::{
        controls_server::{Controls, ControlsServer},
        sessions_server::{Sessions, SessionsServer},
    },
    wire::*,
};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    sync::Mutex,
};

struct Executor {
    socket: BufReader<UnixStream>,
    approval: Option<Approval>,
}

impl Executor {
    fn call(&mut self, q: Value) -> Value {
        writeln!(self.socket.get_mut(), "{q}").unwrap();
        let mut line = String::new();
        self.socket.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}
#[derive(Clone)]
struct Peer(Arc<Mutex<Executor>>);
fn execution() -> ExecutionRef {
    ExecutionRef {
        session: Some(SessionRef {
            node: "host-a".into(),
            session_id: "s".into(),
        }),
        generation: 1,
        turn_id: None,
    }
}
fn refuse(why: CommandFailure) -> Response<CommandResult> {
    Response::new(CommandResult {
        result: Some(command_result::Result::Failure(why.into())),
        ..Default::default()
    })
}
#[tonic::async_trait]
impl Sessions for Peer {
    async fn lookup(&self, _: Request<SessionRef>) -> Result<Response<ExecutionResult>, Status> {
        Err(Status::unimplemented("exact execution only"))
    }
    async fn get_execution(
        &self,
        r: Request<ExecutionRef>,
    ) -> Result<Response<ExecutionResult>, Status> {
        if r.into_inner() != execution() {
            return Err(Status::not_found("execution"));
        }
        let report = self.0.lock().unwrap().call(json!({"method":"status"}));
        let state: crate::client::session_controls::ContextProgress =
            serde_json::from_value(report["context"].clone()).unwrap();
        let revision: Vec<u8> = serde_json::from_value(report["revision"].clone()).unwrap();
        assert!(!revision.is_empty() && report["idle"] == true);
        Ok(Response::new(ExecutionResult {
            result: Some(execution_result::Result::Status(ExecutionStatus {
                execution: Some(execution()),
                state: ExecutionState::Running.into(),
                context: Some(ContextStatus {
                    context_epoch: Some(state.epoch.get()),
                    last_marker: state.marker_id.map(|id| ContextMarkerRef {
                        execution: Some(execution()),
                        marker_id: id.to_vec(),
                    }),
                    compact: Some(CompactCapability {
                        support: compact_capability::Support::Supported.into(),
                        readiness: compact_capability::Readiness::Idle.into(),
                        approval_required: report["gated"].as_bool(),
                        capability_revision: revision,
                        ..Default::default()
                    }),
                    occupancy: state.occupancy.map(crate::session_reads::to_wire_occupancy),
                }),
            })),
        }))
    }
}
#[tonic::async_trait]
impl Controls for Peer {
    async fn prepare(&self, r: Request<Command>) -> Result<Response<CommandResult>, Status> {
        let cmd = r.into_inner();
        let (Some(key), Some(command::Action::Compact(a))) = (&cmd.key, &cmd.action) else {
            return Ok(refuse(CommandFailure::Unsupported));
        };
        if a.execution != Some(execution()) || a.reason != compact_args::Reason::Operator as i32 {
            return Ok(refuse(CommandFailure::Denied));
        }
        let mut ex = self.0.lock().unwrap();
        let review=ex.call(json!({"method":"prepare","id":key.operation_id,"epoch":a.expected_context_epoch,"revision":a.capability_revision}));
        if review.is_null() {
            return Ok(refuse(CommandFailure::Stale));
        }
        let id = review["intent"].as_str().unwrap();
        let expires = review["expires"].as_u64().unwrap();
        let approval = Approval {
            command: Some(cmd.clone()),
            intent: hex::decode(id).unwrap(),
            expires_unix_ms: expires,
        };
        ex.approval = Some(approval.clone());
        Ok(Response::new(CommandResult {
            result: Some(command_result::Result::Prepared(approval)),
            compaction: Some(CompactionDetail {
                key: cmd.key,
                execution: a.execution.clone(),
                expected_context_epoch: a.expected_context_epoch,
                receipt_revision: Some(1),
                outcome: Some(compaction_detail::Outcome::Prepared(CompactPrepared {
                    decision_id: Some(id.into()),
                    expires_unix_ms: expires,
                })),
            }),
            review_detail: None,
        }))
    }
    async fn commit(&self, r: Request<Approval>) -> Result<Response<CommandResult>, Status> {
        let a = r.into_inner();
        let mut ex = self.0.lock().unwrap();
        if ex.approval.as_ref() != Some(&a) {
            return Ok(refuse(CommandFailure::Conflict));
        }
        let key = a.command.unwrap().key.unwrap();
        let reply = ex
            .call(json!({"method":"commit","id":key.operation_id,"intent":hex::encode(a.intent)}));
        if reply == "pending" {
            return Ok(refuse(CommandFailure::Denied));
        }
        assert_eq!(reply, "lost");
        Err(Status::unavailable("lost receipt"))
    }
    async fn lookup(&self, r: Request<OperationKey>) -> Result<Response<CommandResult>, Status> {
        let key = r.into_inner();
        let mut ex = self.0.lock().unwrap();
        let cmd = ex.approval.as_ref().and_then(|a| a.command.clone());
        if cmd.as_ref().and_then(|c| c.key.as_ref()) != Some(&key) {
            return Ok(refuse(CommandFailure::NotFound));
        }
        let done = ex.call(json!({"method":"lookup","id":key.operation_id}));
        assert_eq!(done["writes"], 1);
        let completed = CompactCompleted {
            previous_context_epoch: done["before"].as_u64().unwrap(),
            context_epoch: done["after"].as_u64().unwrap(),
            observed_unix_ms: done["time"].as_u64().unwrap(),
            marker: Some(ContextMarkerRef {
                execution: Some(execution()),
                marker_id: serde_json::from_value(done["marker_id"].clone()).unwrap(),
            }),
        };
        Ok(Response::new(CommandResult {
            result: Some(command_result::Result::Receipt(CommandReceipt {
                command: cmd,
                effect: Effect::Confirmed.into(),
            })),
            review_detail: None,
            compaction: Some(CompactionDetail {
                key: Some(key),
                execution: Some(execution()),
                expected_context_epoch: completed.previous_context_epoch,
                receipt_revision: Some(3),
                outcome: Some(compaction_detail::Outcome::Completed(completed)),
            }),
        }))
    }
}
impl Peer {
    fn event(
        &self,
        source: Option<history::Source>,
        method: &str,
    ) -> Result<history::TranscriptEvent, Status> {
        if source
            != Some(history::Source {
                source_id: "host-a".into(),
                scope_id: "session/s@host-a".into(),
            })
        {
            return Err(Status::permission_denied("source"));
        }
        let marker: crate::client::session_controls::ContextCompacted =
            serde_json::from_value(self.0.lock().unwrap().call(json!({"method":method}))).unwrap();
        marker.try_into()
    }
}
#[tonic::async_trait]
impl History for Peer {
    type PageStream = Output<Frame>;
    type WatchStream = Output<Frame>;
    type WatchTranscriptStream = Output<history::TranscriptFrame>;
    async fn describe(
        &self,
        _: Request<history::Source>,
    ) -> Result<Response<history::Capabilities>, Status> {
        Err(Status::unimplemented("fixture"))
    }
    async fn latest(
        &self,
        _: Request<history::LatestRequest>,
    ) -> Result<Response<history::Window>, Status> {
        Err(Status::unimplemented("fixture"))
    }
    async fn page(
        &self,
        _: Request<history::PageRequest>,
    ) -> Result<Response<Self::PageStream>, Status> {
        Err(Status::unimplemented("fixture"))
    }
    async fn watch(
        &self,
        _: Request<history::Resume>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        Err(Status::unimplemented("fixture"))
    }
    async fn bodies(
        &self,
        _: Request<history::BodiesRequest>,
    ) -> Result<Response<history::BodiesResponse>, Status> {
        Err(Status::unimplemented("fixture"))
    }
    async fn transcript_page(
        &self,
        r: Request<history::TranscriptPageRequest>,
    ) -> Result<Response<history::TranscriptPageResponse>, Status> {
        let q = r.into_inner();
        assert_eq!(q.limit, 1);
        Ok(Response::new(history::TranscriptPageResponse {
            source_id: "host-a".into(),
            status: history::TranscriptStatus::Ok.into(),
            events: vec![self.event(q.source, "page")?],
            has_more: true,
            next_cursor: b"prior".to_vec(),
            ..Default::default()
        }))
    }
    async fn watch_transcript(
        &self,
        r: Request<history::WatchTranscriptRequest>,
    ) -> Result<Response<Self::WatchTranscriptStream>, Status> {
        let q = r.into_inner();
        let mut cp = q.after.unwrap();
        assert_eq!((&*cp.incarnation, cp.offset), ("s-1", 1));
        let ev = self.event(q.source, "watch")?;
        cp.offset = ev.context_compacted.as_ref().unwrap().source_position;
        let row = history::TranscriptRow {
            timestamp: Default::default(),
            event: Some(ev),
            checkpoint: Some(cp),
        };
        Ok(Response::new(Box::pin(tokio_stream::iter([Ok(
            history::TranscriptFrame {
                result: Some(history::transcript_frame::Result::Row(row)),
            },
        )]))))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires generated client and executor libtest"]
async fn compact_generated_roundtrip() {
    use std::process::{Command as Process, Stdio};
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("control");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut child = Process::new(std::env::var_os("XMSG_COMPACT_FIXTURE").unwrap())
        .args([
            "--ignored",
            "--exact",
            "supervisor::tests::fixture_process_entrypoint",
            "--nocapture",
        ])
        .env("XMSG_EXECUTOR_FIXTURE_ROLE", "compact-controls")
        .env("XMSG_COMPACT_SOCKET", &socket)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    listener.set_nonblocking(true).unwrap();
    let (stream, _) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::UnixListener::from_std(listener)
            .unwrap()
            .accept(),
    )
    .await
    .unwrap()
    .unwrap();
    let stream = stream.into_std().unwrap();
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let peer = Peer(Arc::new(Mutex::new(Executor {
        socket: BufReader::new(stream),
        approval: None,
    })));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let server = tokio::spawn(
        Server::builder()
            .add_service(ControlsServer::new(peer.clone()))
            .add_service(SessionsServer::new(peer.clone()))
            .add_service(history::history_server::HistoryServer::new(peer.clone()))
            .serve_with_incoming(TcpListenerStream::new(tcp)),
    );
    let mut client = Process::new(std::env::var_os("XMSG_READ_PYTHON").unwrap())
        .arg(std::env::var_os("XMSG_COMPACT_CLIENT").unwrap())
        .arg(addr.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut steps = BufReader::new(client.stdout.take().unwrap()).lines();
    let mut ack = client.stdin.take().unwrap();
    let mut completed = false;
    if let Some(Ok(line)) = steps.next() {
        let id = line.strip_prefix("APPROVE ").unwrap();
        assert_eq!(
            peer.0
                .lock()
                .unwrap()
                .call(json!({"method":"human","intent":id})),
            true
        );
        writeln!(ack, "ok").unwrap();
        if let Some(Ok(line)) = steps.next() {
            assert_eq!(line, "LOST");
            assert_eq!(
                peer.0.lock().unwrap().call(json!({"method":"provider"})),
                true
            );
            writeln!(ack, "ok").unwrap();
            completed = true;
        }
    }
    drop(ack);
    let result = client.wait().unwrap();
    server.abort();
    peer.0
        .lock()
        .unwrap()
        .socket
        .get_ref()
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert!(result.success() && completed);
}
