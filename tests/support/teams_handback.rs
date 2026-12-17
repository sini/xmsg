use super::*;
use serde_json::json;

const LEAD: &str = "0199cecf-000a-7000-8000-00000000000a";
const WORKER: &str = "0199cecf-000b-7000-8000-00000000000b";

async fn agent(node: &TestNode, request: Value) -> Value {
    let mut stream = UnixStream::connect(&node.agent_sock_path).await.unwrap();
    stream
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    tokio::time::timeout(
        Duration::from_secs(12),
        BufReader::new(stream).read_line(&mut reply),
    )
    .await
    .expect("Teams fixture request deadline")
    .unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[tokio::test]
async fn direct_teams_handback_keeps_the_original_brief_and_generation() {
    let grpc_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = generate_self_signed_ed25519("team-lead").unwrap();
    let cb = generate_self_signed_ed25519("team-worker").unwrap();
    let lead_node = xmsg::node::node_name_from_pin(&ca.2).unwrap();
    let worker_node = xmsg::node::node_name_from_pin(&cb.2).unwrap();
    let peers = |id: &str, pin: &str, grpc: &TcpListener| {
        PeersMap::load_from_json(
            &json!({id:{
                "address":"127.0.0.1:1",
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
    let b = create_test_node_with_map(&worker_node, WORKER, b_peers, None, Some(cb), None).await;
    let lifecycle_path = short_sock::sock_path(&b._tmp_dir.path().join("run"), "executor");
    let lifecycle = UnixListener::bind(&lifecycle_path).unwrap();
    fs::set_permissions(&lifecycle_path, fs::Permissions::from_mode(0o600)).unwrap();
    xmsg::session_launches::init_for_db(
        &b.db,
        xmsg::session_launches::LaunchExecutorConfig {
            lifecycle_socket: lifecycle_path.clone(),
        },
    );
    let launches = Arc::new(AtomicUsize::new(0));
    let stop_commits = Arc::new(AtomicUsize::new(0));
    let dispatches = launches.clone();
    let commits = stop_commits.clone();
    let actor = format!("agent:{LEAD}@{lead_node}");
    let lifecycle_task = tokio::spawn(async move {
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
            } else if request["request"]["verb"] == "dispatch" {
                assert_eq!(request["remote"]["principal"], actor);
                dispatches.fetch_add(1, Ordering::SeqCst);
                let receipt = json!({
                    "dispatch":{"session_id":"worker-execution"},
                    "initial_message_id":request["request"]["args"]["requested"]["initial_message"],
                    "receipt":{"authorization":{"state":"allowed"},"admission":{"generation":4}},
                });
                admitted_dispatch = Some((request["request"]["request_id"].clone(), receipt));
                continue;
            } else if request["request"]["verb"] == "lookup" {
                assert_eq!(request["remote"]["principal"], actor);
                let (original, receipt) = admitted_dispatch.as_ref().unwrap();
                assert_eq!(request["request"]["args"]["request_id"], *original);
                receipt.clone()
            } else if let Some(command) = request["session_control"].get("prepare") {
                assert_eq!(request["remote"]["principal"], actor);
                json!({"prepared":{"command":command,"intent":[1,2,3],"expires_unix_ms":u64::MAX}})
            } else {
                assert_eq!(request["remote"]["principal"], actor);
                let command = &request["session_control"]["commit"]["command"];
                assert_eq!(command["action"]["stop"]["generation"], 4);
                commits.fetch_add(1, Ordering::SeqCst);
                json!({"receipt":{"command":command,"effect":"confirmed"}})
            };
            let response = json!({"status":"ok","result":result});
            connection
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let lead_server = tokio::spawn(xmsg::fed::messaging::serve(grpc_a, a.fed_state.clone()));
    let worker_server = tokio::spawn(xmsg::fed::messaging::serve(grpc_b, b.fed_state.clone()));
    let spawn = json!({
        "action":"remote_teams_spawn",
        "schema_version":xmsg::surface::MCP_SCHEMA_VERSION,
        "target_node":worker_node,
        "operation":"pipeline",
        "template":"codex",
        "brief":"A bounded fixture brief",
    });
    let unsupported = agent(&a, spawn.clone()).await;
    assert_eq!(
        unsupported["code"], "cross_host_teams_unsupported",
        "{unsupported}"
    );
    assert_eq!(launches.load(Ordering::SeqCst), 0);
    xmsg::executor_forward::install(
        &b.db,
        xmsg::executor_forward::Config {
            socket: lifecycle_path,
            approval: None,
            read_retention_secs: 60,
            effect_retention_secs: 60,
        },
    );
    let first = agent(&a, spawn.clone()).await;
    assert_eq!(first["status"], "effect_unknown", "{first}");
    assert_eq!(launches.load(Ordering::SeqCst), 1);
    let admitted = agent(&a, spawn.clone()).await;
    assert_eq!(admitted["status"], "ok", "{admitted}");
    assert_eq!(admitted["initial_message_id"], first["initial_message_id"]);
    assert_eq!(admitted["execution"]["generation"], 4);
    let brief = admitted["initial_message_id"].as_str().unwrap();
    let duplicate = agent(&a, spawn).await;
    assert_eq!(duplicate["initial_message_id"], brief);
    assert_eq!(launches.load(Ordering::SeqCst), 1);

    agent(
        &b,
        json!({"action":"executor_mcp_caller","schema_version":xmsg::surface::MCP_SCHEMA_VERSION}),
    )
    .await;
    {
        let db = b.db.lock().unwrap();
        let mut claim = xmsg::claim::get_active_claims_for_id(&db, WORKER).unwrap();
        let registration = claim.pop().unwrap().reg();
        db.execute(
            "UPDATE executor_initial_briefs SET claim=?1 WHERE message_id=?2",
            rusqlite::params![
                json!({
                    "session":"worker-execution","generation":4,
                    "worker":{"session":WORKER,"harness":"claude","registration":registration},
                })
                .to_string(),
                brief,
            ],
        )
        .unwrap();
    }
    let mut events = a.fed_state.notify_tx.subscribe();
    let ordinary = agent(
        &b,
        json!({
            "action":"reply","message_id":brief,"text":"ordinary reply",
        }),
    )
    .await;
    assert_eq!(ordinary["status"], "error", "{ordinary}");
    let answer = agent(
        &b,
        json!({
            "action":"reply","message_id":brief,"text":"the durable result","completes":true,
        }),
    )
    .await;
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(8), events.recv())
            .await
            .unwrap()
            .unwrap(),
        brief
    );
    let read = |generation, result, stop: Option<&str>| {
        json!({
            "action":"remote_teams_execution",
            "schema_version":xmsg::surface::MCP_SCHEMA_VERSION,
            "target_node":worker_node, "session_id":"worker-execution",
            "generation":generation, "result":result, "stop_operation":stop,
        })
    };
    let result = agent(&a, read(4, true, None)).await;
    assert_eq!(
        result["replies"][0]["reply_id"], answer["reply"]["reply_id"],
        "{result}"
    );
    assert_eq!(result["replies"].as_array().unwrap().len(), 1);
    {
        let db = a.db.lock().unwrap();
        assert_eq!(
            db.execute(
                "UPDATE executor_initial_briefs SET completion=NULL WHERE message_id=?1",
                [brief],
            )
            .unwrap(),
            1
        );
    }
    let recovered = agent(&a, read(4, true, None)).await;
    assert_eq!(recovered["replies"], result["replies"], "{recovered}");

    let stale = agent(&a, read(5, false, Some("stale-stop"))).await;
    assert_eq!(stale["status"], "error", "{stale}");
    assert_eq!(stop_commits.load(Ordering::SeqCst), 0);
    let stopped = agent(&a, read(4, false, Some("exact-stop"))).await;
    assert_eq!(stopped["effect"], "confirmed", "{stopped}");
    assert_eq!(stop_commits.load(Ordering::SeqCst), 1);
    for task in [lead_server, worker_server] {
        task.abort();
    }
    lifecycle_task.abort();
}
