use super::*;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tonic::transport::{Channel, Endpoint};
use tower::ServiceExt;
use xmsg::fed::messaging::{
    serve,
    wire::{
        messaging_client::MessagingClient, submit_request::Principal, Acceptance, Delivery,
        SubmitRequest,
    },
};
use xmsg::fed::{make_tls_connector, FedEnvelope, FedTarget, WIRE_VERSION};

const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const TARGET: &str = "22222222-2222-4222-8222-222222222222";
type Credentials = (Vec<u8>, Vec<u8>, String);

fn config(pin: &str) -> PeerConfig {
    PeerConfig {
        name: "node-a".into(),
        address: "127.0.0.1:1".into(),
        pin: Some(pin.into()),
        ca: None,
        identities: None,
        allow: vec!["send".into()],
        from: None,
        leaf: false,
        principals: vec![],
        targets: None,
        dial: None,
        observe_labels: false,
        observe_transcript: false,
        observe_public: false,
        observe_public_overrides: false,
    }
}

async fn setup() -> (TestNode, SocketAddr, Credentials) {
    let creds = generate_self_signed_ed25519("node-a").unwrap();
    let node = create_test_node("peer-b", TARGET, "worker-b", vec![config(&creds.2)], None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, node.state.fed_state.clone().unwrap()));
    (node, addr, creds)
}

async fn channel(
    addr: SocketAddr,
    creds: &Credentials,
    pin: &str,
) -> Result<Channel, tonic::transport::Error> {
    let connector = make_tls_connector(&creds.0, &creds.1, pin).unwrap();
    let mut config = (**connector.config()).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    Endpoint::from_static("http://peer-b")
        .timeout(RPC_TIMEOUT)
        .connect_with_connector(tower::service_fn(move |_| {
            let tls = tls.clone();
            async move {
                let tcp = TcpStream::connect(addr).await?;
                tls.connect("peer-b".try_into().unwrap(), tcp)
                    .await
                    .map(TokioIo::new)
            }
        }))
        .await
}

fn request(creds: &Credentials, id: &str) -> SubmitRequest {
    SubmitRequest {
        asserted_origin: xmsg::node::node_name_from_pin(&creds.2).unwrap(),
        intent_id: id.into(),
        body: b"sample".to_vec(),
        target: TARGET.into(),
        thread_id: id.into(),
        principal: Some(Principal::InstanceId("sender".into())),
        created_at: storage::now_epoch_secs(),
        ..Default::default()
    }
}

async fn http(node: &TestNode, creds: &Credentials, msg: &SubmitRequest) -> String {
    let connector = make_tls_connector(&creds.0, &creds.1, &node.pin).unwrap();
    let tcp = TcpStream::connect(node.fed_addr).await.unwrap();
    let stream = connector
        .connect("peer-b".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let envelope = FedEnvelope {
        v: WIRE_VERSION,
        id: msg.intent_id.clone(),
        origin: storage::Origin::instance("sender", "node-a", None),
        to: FedTarget {
            r#ref: msg.target.clone(),
            expires_at: None,
        },
        body: String::from_utf8(msg.body.clone()).unwrap(),
        thread_id: msg.thread_id.clone(),
        created_at: msg.created_at,
        forwarded: None,
        attachments: vec![],
    };
    let req = hyper::Request::post("/fed/v2/messages")
        .header("host", "peer-b")
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            serde_json::to_vec(&envelope).unwrap(),
        )))
        .unwrap();
    let response = sender.send_request(req).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    assert_eq!(parts.status, 202, "{body:?}");
    parts.headers["x-xmsg-commit-id"].to_str().unwrap().into()
}

fn counts(node: &TestNode) -> (usize, usize) {
    let db = node.db.lock().unwrap();
    db.query_row(
        "SELECT (SELECT count(*) FROM messages),(SELECT count(*) FROM mail_acceptance)",
        [],
        |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize)),
    )
    .unwrap()
}

#[tokio::test]
async fn cross_carrier_one_commit() {
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let mut msg = request(&creds, "mixed");
    let commit = http(&node, &creds, &msg).await;
    msg.created_at += 1;
    let result = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(result.origin, msg.asserted_origin);
    assert_eq!(result.intent_id, "mixed");
    assert_eq!(result.commit_id, commit);
    assert_eq!(result.acceptance(), Acceptance::Committed);
    assert_eq!(result.delivery(), Delivery::Delivered);
    assert_eq!(counts(&node), (1, 1));
    msg.body = b"change".to_vec();
    assert_eq!(
        client.submit(msg).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let reverse = request(&creds, "reverse");
    let result = client.submit(reverse.clone()).await.unwrap().into_inner();
    assert_eq!(http(&node, &creds, &reverse).await, result.commit_id);
    assert_eq!(counts(&node), (2, 2));
    tokio::time::timeout(Duration::from_secs(3), async {
        while node.inbox_rx.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn lost_receipt_recovers_on_fresh_connection() {
    let (node, addr, creds) = setup().await;
    let transport = channel(addr, &creds, &node.pin).await.unwrap();
    let discard = tower::service_fn(move |req| {
        let channel = transport.clone();
        async move {
            let response = channel.oneshot(req).await.unwrap();
            assert_eq!(response.status(), 200);
            Err::<hyper::Response<tonic::body::Body>, _>(io::Error::other("lost response"))
        }
    });
    let msg = request(&creds, "lost");
    assert!(MessagingClient::new(discard)
        .submit(msg.clone())
        .await
        .is_err());
    let committed: String = node
        .db
        .lock()
        .unwrap()
        .query_row("SELECT commit_id FROM mail_acceptance", [], |r| r.get(0))
        .unwrap();
    let mut fresh = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let recovered = fresh.submit(msg).await.unwrap().into_inner();
    assert_eq!(recovered.commit_id, committed);
    assert_eq!(counts(&node), (1, 1));
}

#[tokio::test]
async fn peer_must_still_be_enrolled() {
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let mut foreign = request(&creds, "foreign");
    foreign.asserted_origin = "node-c".into();
    assert_eq!(
        client.submit(foreign).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    let outsider = generate_self_signed_ed25519("node-c").unwrap();
    if let Ok(ch) = channel(addr, &outsider, &node.pin).await {
        assert!(MessagingClient::new(ch)
            .submit(request(&creds, "stranger"))
            .await
            .is_err());
    }
    node.state
        .fed_state
        .as_ref()
        .unwrap()
        .fixture_replace_initial_peers(Arc::new(PeersMap::default()));
    assert_eq!(
        client
            .submit(request(&creds, "removed"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(counts(&node), (0, 0));
}

#[tokio::test]
async fn commit_is_atomic_and_survives_reopen() {
    let (node, addr, creds) = setup().await;
    let file = node._tmp_dir.path().join("destination.sqlite");
    let reopen = || {
        let db = rusqlite::Connection::open(&file).unwrap();
        storage::init_db(&db).unwrap();
        *node.db.lock().unwrap() = db;
    };
    reopen();
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let msg = request(&creds, "atomic");
    node.db
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_commit BEFORE INSERT ON mail_acceptance
         BEGIN SELECT RAISE(ABORT,'receipt insertion disabled'); END;",
        )
        .unwrap();
    let uncertain = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(uncertain.acceptance(), Acceptance::Unknown);
    assert!(uncertain.commit_id.is_empty());
    assert_eq!(counts(&node), (0, 0));
    assert!(node.inbox_rx.lock().unwrap().is_empty());
    reopen();
    let original = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(original.delivery(), Delivery::Delivered);
    reopen();
    assert_eq!(
        client.submit(msg.clone()).await.unwrap().into_inner(),
        original
    );
    assert_eq!(counts(&node), (1, 1));
    for (outcome, expected) in [
        ("accepted", Delivery::Unknown),
        ("delivery_unknown", Delivery::Unknown),
        ("queued", Delivery::Queued),
        ("delivery_failed", Delivery::Failed),
    ] {
        storage::update_message_outcome(&node.db.lock().unwrap(), "atomic", outcome).unwrap();
        let receipt = client.submit(msg.clone()).await.unwrap().into_inner();
        assert_eq!(receipt.commit_id, original.commit_id);
        assert_eq!(receipt.delivery(), expected);
        assert_eq!(
            storage::get_message(&node.db.lock().unwrap(), "atomic")
                .unwrap()
                .unwrap()
                .outcome,
            outcome
        );
    }
    storage::delete_message(&node.db.lock().unwrap(), "atomic").unwrap();
    let gap = client.submit(msg).await.unwrap().into_inner();
    assert_eq!(gap.commit_id, original.commit_id);
    assert_eq!(gap.delivery(), Delivery::Gap);
    assert_eq!(counts(&node), (0, 1));
    tokio::time::timeout(Duration::from_secs(3), async {
        while node.inbox_rx.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_carriers_and_policy_change() {
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let msg = request(&creds, "race");
    let (id, reply) = tokio::join!(http(&node, &creds, &msg), client.submit(msg.clone()));
    assert_eq!(reply.unwrap().into_inner().commit_id, id);
    assert_eq!(counts(&node), (1, 1));
    let mut policy = config(&creds.2);
    policy.targets = Some(vec!["other".into()]);
    node.state
        .fed_state
        .as_ref()
        .unwrap()
        .fixture_replace_initial_peers(Arc::new(PeersMap::new(HashMap::from([(
            "node-a".into(),
            policy,
        )]))));
    assert_eq!(
        client.submit(msg).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(counts(&node), (1, 1));
}

#[tokio::test]
async fn no_replay_when_legacy_acceptance_cannot_prove_intent() {
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let msg = request(&creds, "old");
    http(&node, &creds, &msg).await;
    node.db
        .lock()
        .unwrap()
        .execute("DELETE FROM mail_acceptance", [])
        .unwrap();
    let gap = client.submit(msg).await.unwrap().into_inner();
    assert_eq!(gap.acceptance(), Acceptance::Gap);
    assert!(gap.commit_id.is_empty());
    assert_eq!(counts(&node), (1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_child() {
    let Some(root) = std::env::var_os("XMSG_FIXTURE_CUSTODY_DIR") else {
        return;
    };
    let root = PathBuf::from(root);
    let pin = fs::read_to_string(root.join("source.pin")).unwrap();
    let node = create_test_node("peer-b", TARGET, "worker-b", vec![config(&pin)], None).await;
    fs::remove_file(
        node.sessions_dir
            .join(format!("{}.json", std::process::id())),
    )
    .unwrap();
    for entry in fs::read_dir(root.join("sessions")).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), node.sessions_dir.join(entry.file_name())).unwrap();
    }
    let db = rusqlite::Connection::open(root.join("custody.sqlite")).unwrap();
    storage::init_db(&db).unwrap();
    *node.db.lock().unwrap() = db;
    if std::env::var_os("XMSG_FIXTURE_RECOVER").is_none() {
        xmsg::fed::MAIL_CUSTODY_CHECKPOINT
            .set(|after_call| {
                if after_call != std::env::var_os("XMSG_FIXTURE_AFTER_CALL").is_some() {
                    return;
                }
                println!("COMMITTED");
                io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            })
            .unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    if std::env::var_os("XMSG_FIXTURE_RECOVER").is_some() {
        xmsg::fed::recover_pending_mail(node.state.fed_state.clone().unwrap())
            .await
            .unwrap();
    }
    println!("BOUND {} {}", listener.local_addr().unwrap(), node.pin);
    io::stdout().flush().unwrap();
    serve(listener, node.state.fed_state.clone().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn killed_after_commit_recovers_only_original_job() {
    crash_case(false, None).await;
}

#[tokio::test]
async fn killed_after_provider_call_does_not_reinvoke() {
    crash_case(true, None).await;
}

#[tokio::test]
async fn restart_cannot_deliver_to_replacement() {
    crash_case(false, Some("replacement")).await;
}

#[tokio::test]
async fn missing_target_releases_pending_payload() {
    crash_case(false, Some("missing")).await;
    crash_case(false, Some("not_found")).await;
}

async fn crash_case(after_call: bool, change: Option<&str>) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use xmsg::fed::recover_pending_mail;
    let (node, addr, creds) = setup().await;
    let root = node._tmp_dir.path();
    fs::write(root.join("source.pin"), &creds.2).unwrap();
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    if after_call {
        command.env("XMSG_FIXTURE_AFTER_CALL", "1");
    }
    let mut child = command
        .args([
            "--exact",
            "direct::custody_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("XMSG_FIXTURE_CUSTODY_DIR", root)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let msg = request(&creds, "crash");
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut sender = None;
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some((_, bound)) = line.split_once("BOUND ") {
                let (socket, pin) = bound.split_once(' ').unwrap();
                let ch = channel(socket.parse().unwrap(), &creds, pin).await.unwrap();
                let original = msg.clone();
                sender = Some(tokio::spawn(async move {
                    MessagingClient::new(ch).submit(original).await
                }));
            }
            if line.contains("COMMITTED") {
                child.kill().await.unwrap();
                assert!(sender.take().unwrap().await.unwrap().is_err());
                return;
            }
        }
        panic!("child exited before custody commit");
    })
    .await
    .unwrap();
    let db = rusqlite::Connection::open(root.join("custody.sqlite")).unwrap();
    storage::init_db(&db).unwrap();
    let (committed, outcome, jobs): (String, String, i64) = db
        .query_row(
            "SELECT a.commit_id,m.outcome,(SELECT count(*) FROM mail_pending)
         FROM mail_acceptance a JOIN messages m ON m.id=a.intent_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(jobs, if after_call { 0 } else { 1 });
    assert_eq!(
        outcome,
        if after_call {
            "delivery_unknown"
        } else {
            "accepted"
        }
    );
    *node.db.lock().unwrap() = db;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let pending = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(pending.commit_id, committed);
    assert_eq!(
        pending.delivery(),
        if after_call {
            Delivery::Unknown
        } else {
            Delivery::Pending
        }
    );
    if !after_call {
        assert!(node.inbox_rx.lock().unwrap().is_empty());
    }
    let state = node.state.fed_state.clone().unwrap();
    if let Some(change) = change {
        let file = node
            .sessions_dir
            .join(format!("{}.json", std::process::id()));
        match change {
            "missing" => fs::remove_file(file).unwrap(),
            "not_found" => {
                storage::update_message_outcome(&node.db.lock().unwrap(), "crash", "not_found")
                    .unwrap();
            }
            _ => {
                let mut target: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
                target["startedAt"] = json!(3000);
                fs::write(file, target.to_string()).unwrap();
            }
        }
        assert_eq!(recover_pending_mail(state).await.unwrap(), 0);
        let jobs: i64 = node
            .db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM mail_pending", [], |r| r.get(0))
            .unwrap();
        assert_eq!(jobs, 0);
        let blocked = client.submit(msg).await.unwrap().into_inner();
        assert_eq!(blocked.delivery(), Delivery::Failed);
        assert_eq!(blocked.commit_id, committed);
        assert!(node.inbox_rx.lock().unwrap().is_empty());
        return;
    }
    assert_eq!(
        recover_pending_mail(state.clone()).await.unwrap(),
        usize::from(!after_call)
    );
    assert_eq!(recover_pending_mail(state).await.unwrap(), 0);
    let replay = client.submit(msg).await.unwrap().into_inner();
    assert_eq!(replay.commit_id, committed);
    assert_eq!(
        replay.delivery(),
        if after_call {
            Delivery::Unknown
        } else {
            Delivery::Delivered
        }
    );
    assert_eq!(counts(&node), (1, 1));
    tokio::time::timeout(Duration::from_secs(3), async {
        while node.inbox_rx.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
}

#[path = "link.rs"]
mod link_tests;

#[path = "cutover_rollback.rs"]
mod cutover_rollback;

#[tokio::test]
async fn typed_owner_reaches_exact_target_and_lookup_never_resubmits() {
    owner_receipts("mission-control").await;
    owner_receipts("independent-client").await;
}

async fn owner_receipts(workload: &str) {
    use sha2::{Digest, Sha256};
    use xmsg::fed::messaging::wire::{
        lookup_request, ExactTarget, LookupRequest, OidcActor, OwnerAttestation,
    };
    let (node, addr, creds) = setup().await;
    let state = node.state.fed_state.as_ref().unwrap();
    let policy = |target: &str| {
        PeersMap::load_from_json(
        &json!({
            "peers":{"node-a":{"address":"127.0.0.1:1","pin":creds.2,"leaf":true,"allow":["send"],"targets":[target],"principals":[workload]}},
            "owner_attested_send":{"accept":{"leaf":creds.2,"workload":workload,"owners":[
                {"issuer":"https://issuer.test","subject":"one"},
                {"issuer":"https://issuer.test","subject":"two"}
            ]}}
        })
        .to_string(),
    )
    .unwrap()
    };
    state.fixture_replace_initial_peers(Arc::new(policy(TARGET)));
    let root = &state.agy_config.proc_root;
    let pid = std::process::id();
    let start: i64 = xmsg::process::starttime(root, pid)
        .unwrap()
        .parse()
        .unwrap();
    let boot = xmsg::process_identity::boot_id_for_proc_root(root).unwrap();
    {
        let db = node.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO session_activity_meta VALUES(1,'proof',1)",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO session_activity(address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at)
          VALUES(?1,'claude',1,?2,?3,?4,'working','[]',1,1)",rusqlite::params![TARGET,pid,start,boot]).unwrap();
    }
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let mut m = request(&creds, "owner-send");
    let user = OidcActor {
        issuer: "https://issuer.test".into(),
        subject: "one".into(),
        display_name: Some("Owner One".into()),
    };
    m.principal = Some(Principal::Service(workload.into()));
    m.exact_target = Some(ExactTarget {
        node: "peer-b".into(),
        endpoint: format!("{TARGET}@peer-b"),
        state_epoch: "proof".into(),
        incarnation: 1,
    });
    m.owner = Some(OwnerAttestation {
        actor: Some(user.clone()),
        message_id: m.intent_id.clone(),
        body_sha256: Sha256::digest(&m.body).to_vec(),
        issued_at: m.created_at,
        expires_at: m.created_at + 300,
    });
    let query = LookupRequest {
        asserted_origin: m.asserted_origin.clone(),
        intent_id: m.intent_id.clone(),
        actor: Some(user.clone()),
        exact_target: m.exact_target.clone(),
        principal: Some(lookup_request::Principal::Service(workload.into())),
    };
    assert_eq!(
        client
            .lookup(query.clone())
            .await
            .unwrap()
            .into_inner()
            .acceptance(),
        Acceptance::Gap
    );
    let mut stale = m.clone();
    stale.exact_target.as_mut().unwrap().incarnation = 2;
    assert_eq!(
        client
            .submit(stale)
            .await
            .unwrap()
            .into_inner()
            .acceptance(),
        Acceptance::Refused
    );
    let mut bad = m.clone();
    bad.body.push(1);
    assert_eq!(
        client.submit(bad).await.unwrap().into_inner().acceptance(),
        Acceptance::Refused
    );
    assert_eq!(counts(&node), (0, 0));
    let first = client.submit(m.clone()).await.unwrap().into_inner();
    assert_eq!(first.delivery(), Delivery::Delivered);
    assert_eq!(first.actor.as_ref(), Some(&user));
    assert_eq!(first.workload.as_deref(), Some(workload));
    let mut other = m.clone();
    other
        .owner
        .as_mut()
        .unwrap()
        .actor
        .as_mut()
        .unwrap()
        .subject = "two".into();
    assert_eq!(
        client.submit(other).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let mut wrong = query.clone();
    wrong.actor.as_mut().unwrap().subject = "two".into();
    let refused = client.lookup(wrong).await.unwrap().into_inner();
    assert_eq!(refused.acceptance(), Acceptance::Gap);
    assert!(refused.commit_id.is_empty());
    let mut wrong = query.clone();
    wrong.exact_target.as_mut().unwrap().incarnation = 2;
    assert_eq!(
        client
            .lookup(wrong)
            .await
            .unwrap()
            .into_inner()
            .acceptance(),
        Acceptance::Gap
    );
    let mut wrong = query.clone();
    wrong.principal = Some(lookup_request::Principal::InstanceId("one".into()));
    assert_eq!(
        client
            .lookup(wrong)
            .await
            .unwrap()
            .into_inner()
            .acceptance(),
        Acceptance::Refused
    );
    let mut fresh = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    for (state, expected) in [
        ("delivered", Delivery::Delivered),
        ("delivery_unknown", Delivery::Unknown),
        ("queued", Delivery::Queued),
        ("delivery_failed", Delivery::Failed),
    ] {
        storage::update_message_outcome(&node.db.lock().unwrap(), &m.intent_id, state).unwrap();
        let got = fresh.lookup(query.clone()).await.unwrap().into_inner();
        assert_eq!(got.commit_id, first.commit_id);
        assert_eq!(got.delivery(), expected);
        assert_eq!(got.actor.unwrap().subject, "one");
    }
    state.fixture_replace_initial_peers(Arc::new(policy("other")));
    let mut missing = query.clone();
    missing.intent_id = "missing".into();
    for key in [query.clone(), missing.clone()] {
        let hidden = fresh.lookup(key).await.unwrap().into_inner();
        assert_eq!(hidden.acceptance(), Acceptance::Refused);
        assert!(hidden.commit_id.is_empty());
    }
    state.fixture_replace_initial_peers(Arc::new(policy(TARGET)));
    let mut foreign = query.clone();
    foreign.actor.as_mut().unwrap().subject = "two".into();
    let mut unknown = foreign.clone();
    unknown.intent_id = "missing".into();
    let absent = fresh.lookup(unknown).await.unwrap().into_inner();
    let mut masked = fresh.lookup(foreign).await.unwrap().into_inner();
    masked.intent_id = absent.intent_id.clone();
    assert_eq!(masked, absent);
    assert_eq!(masked.acceptance(), Acceptance::Gap);
    storage::delete_message(&node.db.lock().unwrap(), &m.intent_id).unwrap();
    let gap = fresh.lookup(query).await.unwrap().into_inner();
    assert_eq!(gap.delivery(), Delivery::Gap);
    assert_eq!(gap.commit_id, first.commit_id);
    let inbox = node.inbox_rx.lock().unwrap();
    assert_eq!(inbox.len(), 1);
    let line: Value = serde_json::from_str(&inbox[0]).unwrap();
    assert!(line["message"]["content"]
        .as_str()
        .unwrap()
        .contains("authority=\"mc-attested-owner\""));
}

#[tokio::test]
async fn mail_acceptance_retains_past_message_ttl_and_returns_gap_after_deadline_prune() {
    use rusqlite::params;
    use xmsg::fed::messaging::wire::{lookup_request, LookupRequest};
    let (node, addr, creds) = setup().await;
    {
        let pid = std::process::id();
        let starttime = xmsg::process::starttime(&node.state.agy_config.proc_root, pid).unwrap();
        node.state.svc_store.write().unwrap().insert(
            "guard".into(),
            xmsg::svc::SvcSessionInfo {
                session_id: "guard".into(),
                name: "guard".into(),
                pid,
                starttime,
                cwd: "/tmp".into(),
                registered_at: 1000,
                token: 1,
                liveness: None,
            },
        );
    }
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let now = storage::now_epoch_secs();

    let mut bounded = request(&creds, "picg-bounded-1");
    bounded.target = "guard".into();
    bounded.service_only = true;
    // Rounding down to epoch seconds must still leave a full RPC budget for admission.
    let deadline = now + RPC_TIMEOUT.as_secs() as i64 + 1;
    bounded.expires_at = Some(deadline);
    let no_deadline = request(&creds, "picg-no-deadline-1");

    let first = client.submit(bounded.clone()).await.unwrap().into_inner();
    assert_eq!(first.acceptance(), Acceptance::Committed);
    let first_nodl = client
        .submit(no_deadline.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first_nodl.acceptance(), Acceptance::Committed);
    assert_eq!(counts(&node), (2, 2));
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
    let svc_queued = |db: &rusqlite::Connection| -> i64 {
        db.query_row("SELECT count(*) FROM svc_pending_messages", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    assert_eq!(svc_queued(&node.db.lock().unwrap()), 1);

    // Within receipt grace window, purging `messages` still lets Submit & Lookup reconcile.
    {
        let db = node.db.lock().unwrap();
        db.execute(
            "UPDATE messages SET created_at = ?1 WHERE id = ?2",
            params![now - 120, &bounded.intent_id],
        )
        .unwrap();
        assert_eq!(storage::purge_messages(&db, 60).unwrap(), 1);
        assert_eq!(storage::purge_mail_acceptance(&db, 60).unwrap(), 0);
    }

    let mut retry_in_window = bounded.clone();
    retry_in_window.created_at = storage::now_epoch_secs();
    let reconciled = client.submit(retry_in_window).await.unwrap().into_inner();
    assert_eq!(reconciled.acceptance(), Acceptance::Committed);
    assert_eq!(reconciled.commit_id, first.commit_id);
    let lookup_in_window = client
        .lookup(LookupRequest {
            asserted_origin: bounded.asserted_origin.clone(),
            intent_id: bounded.intent_id.clone(),
            actor: None,
            exact_target: None,
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lookup_in_window.acceptance(), Acceptance::Committed);
    assert_eq!(lookup_in_window.commit_id, first.commit_id);
    assert_eq!(svc_queued(&node.db.lock().unwrap()), 1);
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    // The deadline is part of the intent digest, so the retry must keep it unchanged.
    tokio::time::timeout(RPC_TIMEOUT + Duration::from_secs(2), async {
        while storage::now_epoch_secs() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("wall clock did not reach the receipt deadline");
    {
        let db = node.db.lock().unwrap();
        assert_eq!(storage::purge_mail_acceptance(&db, 0).unwrap(), 1);
    }

    // After deadline + grace + prune: retry (even with fresh created_at) -> Gap, Lookup -> Gap,
    // no-deadline intent remains retained, and a fresh intent is accepted.
    let mut retry_after_prune = bounded.clone();
    retry_after_prune.created_at = storage::now_epoch_secs();
    let expired_retry = client.submit(retry_after_prune).await.unwrap().into_inner();
    assert_eq!(expired_retry.acceptance(), Acceptance::Gap);
    assert!(expired_retry.commit_id.is_empty());

    let lookup_after_prune = client
        .lookup(LookupRequest {
            asserted_origin: bounded.asserted_origin.clone(),
            intent_id: bounded.intent_id.clone(),
            actor: None,
            exact_target: None,
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lookup_after_prune.acceptance(), Acceptance::Gap);
    assert_eq!(counts(&node), (1, 1));
    assert_eq!(svc_queued(&node.db.lock().unwrap()), 1);
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    let nodl_lookup = client
        .lookup(LookupRequest {
            asserted_origin: no_deadline.asserted_origin.clone(),
            intent_id: no_deadline.intent_id.clone(),
            actor: None,
            exact_target: None,
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(nodl_lookup.acceptance(), Acceptance::Committed);
    assert_eq!(nodl_lookup.commit_id, first_nodl.commit_id);

    let mut fresh = request(&creds, "picg-fresh-1");
    fresh.target = "guard".into();
    fresh.service_only = true;
    fresh.expires_at = Some(storage::now_epoch_secs() + 60);
    let fresh_res = client.submit(fresh).await.unwrap().into_inner();
    assert_eq!(fresh_res.acceptance(), Acceptance::Committed);
    assert_eq!(counts(&node), (2, 2));
    assert_eq!(svc_queued(&node.db.lock().unwrap()), 2);
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
    assert_eq!(
        storage::count_unbounded_mail_acceptance(&node.db.lock().unwrap()).unwrap(),
        1
    );

    // Negative cells: malformed or unauthorized admission with a past deadline stays refused, never Gap.
    let mut malformed = bounded.clone();
    malformed.intent_id = "picg-malformed-past".into();
    malformed.service_only = false;
    malformed.expires_at = Some(storage::now_epoch_secs() - 10);
    assert_eq!(
        client.submit(malformed).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );

    let mut unauthorized = bounded.clone();
    unauthorized.intent_id = "picg-unauthorized-past".into();
    unauthorized.asserted_origin = "unknown-origin".into();
    unauthorized.expires_at = Some(storage::now_epoch_secs() - 10);
    assert_eq!(
        client.submit(unauthorized).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
}
