use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::os::fd::AsRawFd;
use std::path::Path;
use tokio::time::timeout;
const LEAD: &str = "0199cecf-000a-7000-8000-00000000000a";
const WORKER: &str = "0199cecf-000b-7000-8000-00000000000b";
const OTHER: &str = "0199cecf-000c-7000-8000-00000000000c";
const NONCE: &str = "abbaabbaabbaabbaabbaabbaabbaabba";
const CHILD: &str = "XMSG_TEST_TEAMS_CODEX_CHILD";
const LIMIT: Duration = Duration::from_secs(15);

async fn exchange(stream: &mut BufReader<UnixStream>, value: Value) -> Value {
    stream
        .get_mut()
        .write_all(format!("{value}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    timeout(LIMIT, stream.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&line).unwrap()
}
async fn tool(node: &TestNode, name: &'static str, args: Value) -> Value {
    let socket = node.agent_sock_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut config = xmsg::mcp::McpConfig::new(vec![], String::new());
        config.agent_sock = socket;
        let reply =
            xmsg::mcp::execute_tool(&config, &reqwest::blocking::Client::new(), name, &args);
        reply
            .get("structuredContent")
            .unwrap_or_else(|| panic!("{reply}"))
            .clone()
    })
    .await
    .unwrap()
}

async fn codex_child(home: PathBuf) {
    let locks = home.join("thread-writer-locks");
    fs::create_dir_all(&locks).unwrap();
    let file = fs::File::create_new(locks.join(format!("{WORKER}.lock"))).unwrap();
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let dir = home.join("sessions/2026/11/04");
    fs::create_dir_all(&dir).unwrap();
    let meta = json!({"type":"session_meta","payload":{"id":WORKER,"session_id":WORKER,"cwd":"/workspace"}});
    fs::write(
        dir.join(format!("rollout-2026-11-04T12-00-00-{WORKER}.jsonl")),
        format!("{meta}\n"),
    )
    .unwrap();
    let sock = PathBuf::from(std::env::var_os("XMSG_TEST_TEAMS_AGENT").unwrap());
    let mut agent = BufReader::new(UnixStream::connect(&sock).await.unwrap());
    let registered = exchange(
        &mut agent,
        json!({"action":"codex_hook","event":"SessionStart","payload":{
            "session_id":WORKER,"source":"startup","xmsg_executor_launch":NONCE
        }}),
    )
    .await;
    assert_eq!(registered["status"], "ok", "{registered}");
    let mut control = BufReader::new(UnixStream::connect(home.join("control")).await.unwrap());
    loop {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(90), control.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        if line.trim() == "stop" {
            break;
        }
        let mut request: Value = serde_json::from_str(&line).unwrap();
        request["codex_session"] = json!(WORKER);
        request["codex_thread"] = json!(WORKER);
        let result = exchange(
            &mut BufReader::new(UnixStream::connect(&sock).await.unwrap()),
            request,
        )
        .await;
        control
            .get_mut()
            .write_all(format!("{result}\n").as_bytes())
            .await
            .unwrap();
    }
}

struct NativeWorker {
    child: tokio::process::Child,
    control: BufReader<UnixStream>,
}
impl NativeWorker {
    async fn start(b: &TestNode, home: &Path) -> Self {
        let listener = UnixListener::bind(home.join("control")).unwrap();
        let child = spawn::tokio_command(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "teams_handback::direct_teams_handback_keeps_the_original_brief_and_generation",
                "--nocapture",
            ])
            .env(CHILD, home)
            .env("CODEX_HOME", home)
            .env("XMSG_TEST_TEAMS_AGENT", &b.agent_sock_path)
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (socket, _) = timeout(LIMIT, listener.accept())
            .await
            .expect("Codex worker registration")
            .unwrap();
        Self {
            child,
            control: BufReader::new(socket),
        }
    }
    async fn answer(&mut self, id: &str, completes: bool, text: &str) -> Value {
        exchange(
            &mut self.control,
            json!({"action":"reply","message_id":id,"text":text,"completes":completes}),
        )
        .await
    }
    async fn stop(mut self) {
        self.control.get_mut().write_all(b"stop\n").await.unwrap();
        assert!(timeout(LIMIT, self.child.wait())
            .await
            .unwrap()
            .unwrap()
            .success());
    }
}
#[tokio::test(flavor = "current_thread")]
async fn direct_teams_handback_keeps_the_original_brief_and_generation() {
    if let Some(home) = std::env::var_os(CHILD) {
        return codex_child(home.into()).await;
    }
    roundtrip(Scenario::SwitchDuringPrepare).await;
    roundtrip(Scenario::LostPush).await;
    roundtrip(Scenario::WithdrawAfterCommit).await;
}

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    LostPush,
    WithdrawAfterCommit,
    SwitchDuringPrepare,
}

fn restrict_target(node: &TestNode, peer: &str) -> xmsg::fed::DynamicTls {
    let mut policy = (*node.fed_state.current_peers()).clone();
    policy.peers_by_name.get_mut(peer).unwrap().targets = Some(vec![OTHER.into()]);
    let peers = Arc::new(policy);
    xmsg::fed::DynamicTls {
        cert_der: node.cert_der.clone(),
        cert_chain_der: vec![],
        key_der: node.key_der.clone(),
        ca_anchors: HashMap::new(),
        acceptor: xmsg::fed::make_tls_acceptor(
            &node.fed_state.cert_chain(),
            &node.key_der,
            peers.clone(),
        )
        .unwrap(),
        peers,
    }
}

fn switch_lead(file: &Path) {
    let mut entry: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    entry["sessionId"] = json!(OTHER);
    fs::write(file, entry.to_string()).unwrap();
}

async fn roundtrip(scenario: Scenario) {
    let drop_push = scenario == Scenario::LostPush;
    let grpc_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = generate_self_signed_ed25519("team-lead").unwrap();
    let cb = generate_self_signed_ed25519("team-worker").unwrap();
    let lead_node = xmsg::node::node_name_from_pin(&ca.2).unwrap();
    let worker_node = xmsg::node::node_name_from_pin(&cb.2).unwrap();
    let status_port = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peers = |id: &str, pin: &str, grpc: &TcpListener| {
        PeersMap::load_from_json(
            &json!({id:{
                "address":status_port.local_addr().unwrap(),
                "grpc_address":grpc.local_addr().unwrap(),
                "pin":pin,
                "allow":["observe","execute","reply"],
            }})
            .to_string(),
        )
        .unwrap()
    };
    let a_peers = peers(&worker_node, &cb.2, &grpc_b);
    let b_peers = peers(&lead_node, &ca.2, &grpc_a);
    let a = create_test_node_with_map(&lead_node, LEAD, a_peers, None, Some(ca), None).await;
    let b = create_test_node_with_map(
        &worker_node,
        OTHER,
        b_peers,
        Some(status_port),
        Some(cb),
        None,
    )
    .await;
    let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let home = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    xmsg::codex::init_for_state(
        &b.app,
        xmsg::codex::CodexConfig {
            trusted_codex_exes: vec![exe.clone()],
            codex_exe_strict: true,
            codex_homes: vec![home.clone()],
            proc_root: xmsg::process::LIVE_PROC_ROOT.into(),
            ..Default::default()
        },
    );
    let opts = xmsg::client::ClientOptions {
        register_socket: home.join("register.sock"),
        agent_socket: b.agent_sock_path.clone(),
        max_frame_bytes: 1024 * 1024,
        operation_timeout: LIMIT,
        service: "team_fixture".into(),
        expected_node: Some(worker_node.clone()),
        daemon_uid: xmsg::agent::current_uid(),
    };
    let register = xmsg::agy::bind_register_listener(&opts.register_socket, opts.daemon_uid)
        .await
        .unwrap();
    let registration = tokio::spawn(xmsg::agy::run_register_server_with_listener(
        register,
        b.app.clone(),
        opts.daemon_uid,
        HashMap::from([(xmsg::svc::TEAM_PREFIX_KEY.into(), exe)]),
    ));
    let (dispatch_tx, mut dispatch_rx) = tokio::sync::oneshot::channel();
    let (worker_tx, mut worker_rx) = tokio::sync::oneshot::channel::<NativeWorker>();
    let lifecycle_path = short_sock::sock_path(&b._tmp_dir.path().join("run"), "executor");
    let lifecycle = std::os::unix::net::UnixListener::bind(&lifecycle_path).unwrap();
    lifecycle.set_nonblocking(true).unwrap();
    fs::set_permissions(&lifecycle_path, fs::Permissions::from_mode(0o600)).unwrap();
    xmsg::session_launches::init_for_db(
        &b.db,
        xmsg::session_launches::LaunchExecutorConfig {
            lifecycle_socket: lifecycle_path.clone(),
        },
    );

    let stop_commits = Arc::new(AtomicUsize::new(0));

    let commits = stop_commits.clone();
    let actor = format!("agent:{LEAD}@{lead_node}");
    let lead_file = a.sessions_dir.join(format!("{}.json", std::process::id()));
    let file = lead_file.clone();
    let destination_tls = b.fed_state.dynamic_tls.clone();
    let revoked_stop = restrict_target(&b, &lead_node);
    let serve_executor = async move {
        let lifecycle = UnixListener::from_std(lifecycle).unwrap();
        let mut dispatch_tx = Some(dispatch_tx);
        let mut stopped: Option<Value> = None;
        let mut admitted_dispatch = None;
        while let Ok((mut connection, _)) = lifecycle.accept().await {
            let mut line = String::new();
            BufReader::new(&mut connection)
                .read_line(&mut line)
                .await
                .unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let result = if request["teams_capabilities"] == true {
                json!({"remote_session_controls":true})
            } else if request["request"]["verb"] == "status" {
                assert_eq!(request["request"]["target"]["generation"], 1);
                json!({"receipt":{"admission":{"generation":1}},"status":{"state":if stopped.is_some() {"exited"} else {"running"}}})
            } else if request["request"]["verb"] == "dispatch" {
                assert_eq!(request["remote"]["principal"], actor);

                let receipt = json!({
                    "dispatch":{"session_id":"worker-execution"},
                    "initial_message_id":request["request"]["args"]["requested"]["initial_message"],
                    "receipt":{"authorization":{"state":"allowed"},"admission":{"generation":1}},
                });
                admitted_dispatch = Some((request["request"]["request_id"].clone(), receipt));
                dispatch_tx
                    .take()
                    .expect("duplicate dispatch")
                    .send(request)
                    .unwrap();
                continue;
            } else if request["request"]["verb"] == "lookup" {
                assert_eq!(request["remote"]["principal"], actor);
                let (original, receipt) = admitted_dispatch.as_ref().unwrap();
                assert_eq!(request["request"]["args"]["request_id"], *original);
                receipt.clone()
            } else if let Some(command) = request["session_control"].get("prepare") {
                assert_eq!(request["remote"]["principal"], actor);
                assert!(stopped.is_none(), "replayed Prepare after lost Commit");
                if scenario == Scenario::SwitchDuringPrepare {
                    switch_lead(&file);
                }
                json!({"prepared":{"command":command,"intent":[1,2,3],"expires_unix_ms":u64::MAX}})
            } else if let Some(commit) = request["session_control"].get("commit") {
                assert_eq!(request["remote"]["principal"], actor);
                let command = commit["command"].clone();
                assert_eq!(command["action"]["stop"]["generation"], 1);
                assert_eq!(command["action"]["stop"]["session_id"], "worker-execution");
                assert_eq!(commits.fetch_add(1, Ordering::SeqCst), 0);
                assert!(
                    scenario != Scenario::SwitchDuringPrepare,
                    "stale lead reached executor Commit"
                );
                (&mut worker_rx).await.unwrap().stop().await;
                stopped = Some(command.clone());
                if scenario == Scenario::WithdrawAfterCommit {
                    *destination_tls.write().unwrap() = Some(revoked_stop.clone());
                    json!({"receipt":{"command":command,"effect":"confirmed"}})
                } else {
                    continue;
                }
            } else {
                assert_eq!(request["remote"]["principal"], actor);
                let command = stopped.as_ref().unwrap();
                assert_eq!(
                    request["session_control"]["lookup"]["operation_id"],
                    command["operation_id"]
                );
                json!({"receipt":{"command":command,"effect":"confirmed"}})
            };
            let response = json!({"status":"ok","result":result});
            connection
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        }
    };
    // A synchronous status read blocks the daemon's thread. The executor must drive its own socket.
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let lifecycle_task = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                tokio::select! {
                    _ = stopped => {}
                    _ = serve_executor => panic!("fixture executor stopped before shutdown"),
                }
            });
    });
    let worker_server = tokio::spawn(xmsg::fed::messaging::serve(grpc_b, b.fed_state.clone()));
    let spawn = json!({"executor":worker_node,"request_id":"pipeline","team_id":"codex","brief":"A bounded fixture brief"});
    let unsupported = tool(&a, "spawn", spawn.clone()).await;
    assert_eq!(
        unsupported["code"], "cross_host_teams_unsupported",
        "{unsupported}"
    );
    assert!(matches!(
        dispatch_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    xmsg::executor_forward::install(
        &b.db,
        xmsg::executor_forward::Config {
            socket: lifecycle_path,
            approval: None,
            read_retention_secs: 60,
            effect_retention_secs: 60,
        },
    );
    let first = tool(&a, "spawn", spawn.clone()).await;
    assert_eq!(first["status"], "effect_unknown", "{first}");
    let dispatched = timeout(LIMIT, dispatch_rx).await.unwrap().unwrap();
    let status = json!({"executor":worker_node,"request_id":"pipeline"});
    let brief = first["initial_message_id"].as_str().unwrap();
    let mut worker = NativeWorker::start(&b, &home).await;
    let pid = worker.child.id().unwrap();
    let request = xmsg::client::ExecutorBriefRequest {
        request_id: dispatched["request"]["request_id"].as_str().unwrap().into(),
        team: dispatched["request"]["target"]["team_id"]
            .as_str()
            .unwrap()
            .into(),
        brief_digest: hex::encode(Sha256::digest(
            dispatched["request"]["args"]["brief"].as_str().unwrap(),
        )),
        parent: dispatched["lead_address"].as_str().unwrap().into(),
        session: "worker-execution".into(),
        generation: 1,
        nonce: NONCE.into(),
        pane_pid: pid,
        backend_executable: None,
    };
    let bound = xmsg::client::materialize_executor_brief(&opts, &request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound.message_id, brief);
    assert_eq!(bound.parent, format!("{LEAD}@{lead_node}"));
    assert!(bound.submit);
    assert!(
        !xmsg::client::materialize_executor_brief(&opts, &request)
            .await
            .unwrap()
            .unwrap()
            .submit
    );
    assert_eq!(
        worker.answer(brief, false, "ordinary").await["status"],
        "error"
    );
    let mut events = a.fed_state.notify_tx.subscribe();
    let answer = worker.answer(brief, true, "the durable result").await;
    assert_eq!(answer["status"], "ok", "{answer}");
    // Cut the reverse transport before its first TLS handshake, then restore it.
    if drop_push {
        let (lost, _) = timeout(LIMIT, grpc_a.accept()).await.unwrap().unwrap();
        drop(lost);
    }
    let lead_server = tokio::spawn(xmsg::fed::messaging::serve(grpc_a, a.fed_state.clone()));
    if !drop_push {
        assert_eq!(
            timeout(LIMIT, events.recv())
                .await
                .expect("early push did not reconcile")
                .unwrap(),
            brief
        );
    }
    let admitted = tool(&a, "status", status.clone()).await;
    assert_eq!(admitted["status"], "ok", "{admitted}");
    assert_eq!(admitted["execution"]["generation"], 1);
    assert_eq!(admitted["initial_message_id"], first["initial_message_id"]);
    assert_eq!(tool(&a, "spawn", spawn).await["initial_message_id"], brief);
    let exec = |generation| json!({"executor":worker_node,"request_id":"exact","session_id":"worker-execution","generation":generation});
    let live = tool(&a, "status", exec(1)).await;
    assert_eq!(live["state"], "running", "{live}");
    assert_eq!(live["initial_message_id"], brief);
    let restricted = restrict_target(&a, &worker_node);
    *a.fed_state.dynamic_tls.write().unwrap() = Some(restricted);
    let withdrawn = tool(&a, "result", exec(1)).await;
    assert_eq!(
        withdrawn["status"], "refused",
        "withdrawn lead scope disclosed completion: {withdrawn}"
    );
    *a.fed_state.dynamic_tls.write().unwrap() = None;
    assert_ne!(tool(&a, "result", exec(2)).await["status"], "ok");
    let result = tool(&a, "result", exec(1)).await;
    assert_eq!(
        result["replies"][0]["reply_id"], answer["reply"]["reply_id"],
        "lost push recovery: {result}"
    );
    assert_eq!(result["replies"][0]["generation"], 1);
    assert_eq!(result["execution"]["executor"], worker_node);
    assert_eq!(result["replies"][0]["session_id"], "worker-execution");
    assert!(result["replies"][0].get("replier_session_id").is_none());
    assert_eq!(result["replies"][0]["message_id"], brief);
    assert_eq!(result["replies"][0]["text"], "the durable result");
    assert_eq!(result["replies"].as_array().unwrap().len(), 1);
    if drop_push {
        assert_eq!(
            timeout(LIMIT, events.recv())
                .await
                .expect("recovery failed to wake the lead")
                .unwrap(),
            brief
        );
    }
    assert_eq!(
        worker.answer(brief, true, "the durable result").await["reply"],
        answer["reply"]
    );
    assert_eq!(
        worker.answer(brief, true, "changed").await["status"],
        "error"
    );
    assert_eq!(tool(&a, "result", exec(1)).await, result);
    assert_ne!(tool(&a, "stop", exec(2)).await["status"], "ok");
    assert_eq!(stop_commits.load(Ordering::SeqCst), 0);
    assert_eq!(
        xmsg::client::lookup_executor_launch(&opts, NONCE, pid)
            .await
            .unwrap(),
        Some(format!("{WORKER}@{worker_node}"))
    );
    if scenario == Scenario::SwitchDuringPrepare {
        let attempt = tool(&a, "stop", exec(1)).await;
        assert_eq!(
            stop_commits.load(Ordering::SeqCst),
            0,
            "changed lead committed Stop"
        );
        assert_eq!(attempt["status"], "refused", "{attempt}");
        assert_eq!(
            xmsg::client::lookup_executor_launch(&opts, NONCE, pid)
                .await
                .unwrap(),
            Some(format!("{WORKER}@{worker_node}"))
        );
        worker.stop().await;
        shutdown.send(()).unwrap();
        lifecycle_task.await.unwrap();
        registration.abort();
        lead_server.abort();
        worker_server.abort();
        return;
    }
    worker_tx
        .send(worker)
        .unwrap_or_else(|_| panic!("no stop receiver"));
    let attempt = tool(&a, "stop", exec(1)).await;
    assert_eq!(
        attempt["status"], "effect_unknown",
        "an uncertain Stop was reported as refused: {attempt}"
    );
    *b.fed_state.dynamic_tls.write().unwrap() = None;
    let confirmed = tool(&a, "stop", exec(1)).await;
    assert_eq!(confirmed["effect"], "confirmed", "{confirmed}");
    assert_eq!(stop_commits.load(Ordering::SeqCst), 1);
    assert_eq!(
        xmsg::client::lookup_executor_launch(&opts, NONCE, pid)
            .await
            .unwrap(),
        None,
        "orphaned Codex claim"
    );
    assert_eq!(tool(&a, "result", exec(1)).await, result);
    let exited = tool(&a, "status", exec(1)).await;
    assert_eq!(exited["state"], "exited", "exact stop cleanup: {exited}");
    switch_lead(&lead_file);
    let other = exchange(
        &mut BufReader::new(UnixStream::connect(&a.agent_sock_path).await.unwrap()),
        json!({"action":"executor_mcp_caller","schema_version":xmsg::surface::MCP_SCHEMA_VERSION}),
    )
    .await;
    assert_eq!(other["address"], format!("{OTHER}@{lead_node}"), "{other}");
    let foreign = tool(&a, "result", exec(1)).await;
    assert_eq!(
        foreign["status"], "refused",
        "cross-lead disclosure: {foreign}"
    );
    assert!(foreign.get("replies").is_none());
    assert_ne!(tool(&a, "status", status).await["status"], "ok");
    assert_ne!(tool(&a, "stop", exec(1)).await["status"], "ok");
    assert_eq!(stop_commits.load(Ordering::SeqCst), 1);
    for task in [lead_server, worker_server] {
        task.abort();
    }
    registration.abort();
    shutdown.send(()).unwrap();
    lifecycle_task.await.unwrap();
}
