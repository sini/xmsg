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
            selection: None,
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

async fn watched_call(node: &TestNode, name: &str, arguments: Value) -> Value {
    let config = McpConfig::new(
        vec![node.sessions_dir.clone()],
        format!("http://{}", node.http_addr),
    )
    .with_agent_sock(node.agent_sock_path.clone());
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let output = tokio::task::spawn_blocking(move || {
        let mut out = vec![];
        run_mcp_loop(
            &config,
            io::Cursor::new(format!("{call}\n").into_bytes()),
            &mut out,
        )
        .unwrap();
        out
    })
    .await
    .unwrap();
    serde_json::from_slice::<Value>(&output).unwrap()["result"].clone()
}

fn enable_watched_claude(b: &TestNode) -> xmsg::activity::DbOwnerResolver {
    let resolver = xmsg::activity::DbOwnerResolver {
        sessions_dirs: b.state.sessions_dirs.clone(),
    };
    let (engine, _, _) = xmsg::activity::ActivityEngine::load_or_init(
        &mut b.db.lock().unwrap(),
        true,
        xmsg::activity::ProofFlags::default(),
        &resolver,
        storage::now_epoch_secs(),
        tokio::time::Instant::now(),
    )
    .unwrap();
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    xmsg::activity::register_runtime(
        &b.db,
        xmsg::activity::ActivityRuntime {
            engine: Arc::new(Mutex::new(engine)),
            tx,
        },
    );
    resolver
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watched_direct_requires_capability_and_replays_only_to_original_sender() {
    use xmsg::fed::messaging::wire::{
        awaited_replies_client::AwaitedRepliesClient, AwaitedCursor, AwaitedRelease,
    };
    let (b, addr, creds) = setup().await;
    let sender = "11111111-1111-4111-8111-111111111111";
    let mut back = config(&b.pin);
    back.name = "peer-b".into();
    back.address = b.fed_addr.to_string();
    back.allow.push("reply".into());
    let a = create_test_node("node-a", sender, "lead", vec![back], Some(creds.clone())).await;
    let fs = a.state.fed_state.as_ref().unwrap();
    let install = |grpc: Option<SocketAddr>| {
        let mut peer =
            json!({"address":b.fed_addr.to_string(),"pin":b.pin,"allow":["send","reply"]});
        if let Some(endpoint) = grpc {
            peer["grpc_address"] = json!(endpoint.to_string());
        }
        fs.fixture_replace_initial_peers(Arc::new(
            PeersMap::load_from_json(&json!({"peer-b":peer}).to_string()).unwrap(),
        ));
    };
    let send = json!({"to":format!("{TARGET}@peer-b"),"text":"watched direct","awaits_reply":true});
    install(None);
    let refused = watched_call(&a, "send", send.clone()).await;
    assert!(refused.to_string().contains("unsupported"), "{refused}");
    assert_eq!(counts(&b), (0, 0));
    let no_reply = json!({"peer-b":{"address":b.fed_addr.to_string(),
        "grpc_address":addr.to_string(),"pin":b.pin,"allow":["send"]}});
    fs.fixture_replace_initial_peers(Arc::new(
        PeersMap::load_from_json(&no_reply.to_string()).unwrap(),
    ));
    let denied = watched_call(&a, "send", send.clone()).await;
    assert!(
        denied.to_string().contains("denied"),
        "missing reply grant: {denied}"
    );
    assert_eq!(counts(&b), (0, 0));
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    install(Some(old.local_addr().unwrap()));
    let acceptor = xmsg::fed::make_tls_acceptor(
        &[CertificateDer::from(b.cert_der.clone())],
        &b.key_der,
        b.state.fed_state.as_ref().unwrap().current_peers(),
    )
    .unwrap();
    let mut tls = (**acceptor.config()).clone();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let probes = Arc::new(AtomicUsize::new(0));
    let count = probes.clone();
    let old_peer = tokio::spawn(async move {
        let (stream, _) = old.accept().await.unwrap();
        let socket = acceptor.accept(stream).await.unwrap();
        let service =
            hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                assert_eq!(
                    req.uri().path(),
                    "/xmsg.messaging.v1.Messaging/ProbeAwaited"
                );
                count.fetch_add(1, Ordering::SeqCst);
                async {
                    Ok::<_, std::convert::Infallible>(
                        tonic::Status::unimplemented("old service")
                            .into_http::<tonic::body::Body>(),
                    )
                }
            });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(TokioIo::new(socket), service)
            .await;
    });
    let refused = watched_call(&a, "send", send.clone()).await;
    assert!(refused.to_string().contains("unsupported"), "{refused}");
    assert_eq!(probes.load(Ordering::SeqCst), 1);
    assert_eq!(counts(&b), (0, 0));
    old_peer.abort();
    install(Some(addr));
    let refused = watched_call(&a, "send", send.clone()).await;
    assert!(refused.to_string().contains("unsupported"), "{refused}");
    assert_eq!(counts(&b), (0, 0));
    let resolver = enable_watched_claude(&b);
    // Cut the return path after the mailbox transaction and forward the fresh Lookup.
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    install(Some(proxy.local_addr().unwrap()));
    let database = b.db.clone();
    let pending = a.db.clone();
    let cut = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let (mut downstream, _) = proxy.accept().await.unwrap();
        let mut upstream = TcpStream::connect(addr).await.unwrap();
        let (mut rx, mut tx) = downstream.split();
        let (mut source, mut sink) = upstream.split();
        let intercept = async {
            let mut buf = [0; 8192];
            loop {
                let n = source.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                if database
                    .lock()
                    .unwrap()
                    .query_row("SELECT count(*) FROM awaited_bindings", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap()
                    == 1
                {
                    break;
                }
                tx.write_all(&buf[..n]).await.unwrap();
            }
        };
        tokio::select! {
            _ = tokio::io::copy(&mut rx, &mut sink) => panic!("sender closed before mailbox commit"),
            _ = intercept => {}
        }
        {
            let db = pending.lock().unwrap();
            let id: String = db
                .query_row("SELECT message_id FROM awaited_sender_records", [], |r| {
                    r.get(0)
                })
                .unwrap();
            storage::reserve_idempotency_key(
                &db,
                sender,
                "interrupted",
                "watched direct",
                TARGET,
                "lead",
                &id,
                60,
            )
            .unwrap();
            storage::reconcile_pending_keys(&db, "node-a").unwrap();
            let held = storage::get_idempotency_record(&db, sender, "interrupted", 60)
                .unwrap()
                .unwrap();
            assert_eq!(held.outcome, "delivery_unknown");
            assert_eq!(held.message_id, id);
        }
        drop(downstream);
        drop(upstream);
        let (mut fresh, _) = proxy.accept().await.unwrap();
        let mut lookup = TcpStream::connect(addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut fresh, &mut lookup).await;
    });
    let sent = watched_call(&a, "send", send).await;
    assert_eq!(sent["isError"], false, "{sent}");
    assert!(
        !sent.to_string().contains("delivery_unknown"),
        "lost receipt was not recovered: {sent}"
    );
    tokio::time::timeout(Duration::from_secs(5), cut)
        .await
        .unwrap()
        .unwrap();
    install(Some(addr));
    let id: String =
        b.db.lock()
            .unwrap()
            .query_row(
                "SELECT m.id FROM messages m JOIN awaited_replies w ON w.message_id=m.id
         JOIN awaited_bindings b ON b.message_id=m.id WHERE closed=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(counts(&b), (1, 1));
    let runtime = xmsg::activity::runtime_for_db(&b.db).unwrap();
    let pid = std::process::id();
    let started_at =
        xmsg::process::starttime(std::path::Path::new(xmsg::process::LIVE_PROC_ROOT), pid)
            .unwrap()
            .parse()
            .unwrap();
    let stop = json!({"hook_event_name":"Stop","session_id":TARGET,
        "stop_hook_active":false,"background_tasks":[],"session_crons":[]});
    let frame = xmsg::activity::hook::normalize_hook_payload(
        xmsg::activity::ActivityHarness::Claude,
        stop.to_string().as_bytes(),
        false,
        Some(xmsg::activity::OwnerProof { pid, started_at }),
    )
    .unwrap();
    runtime
        .engine
        .lock()
        .unwrap()
        .ingest(
            &mut b.db.lock().unwrap(),
            &frame,
            &resolver,
            storage::now_epoch_secs(),
            tokio::time::Instant::now(),
        )
        .unwrap();
    let watcher = tokio::spawn(xmsg::awaited_reply::run(b.state.clone(), Duration::ZERO));
    let recovery = tokio::spawn(xmsg::fed::awaited::recover(a.state.clone()));
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if a.db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM local_notice_outbox WHERE status='delivered'",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
                == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("remote stall reached the local inbox");
    watcher.abort();
    let mut client = AwaitedRepliesClient::new(channel(addr, &creds, &b.pin).await.unwrap());
    let principal = format!("i:{sender}");
    let mut release = AwaitedRelease {
        principal: "i:other".into(),
        message_id: id.clone(),
    };
    assert_eq!(
        client
            .release_awaited(release.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    let released = watched_call(&a, "release_awaited", json!({"message_id":id})).await;
    assert_eq!(released["isError"], false, "{released}");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let status: String =
                a.db.lock()
                    .unwrap()
                    .query_row(
                        "SELECT state FROM awaited_sender_records WHERE message_id=?",
                        [&id],
                        |r| r.get(0),
                    )
                    .unwrap();
            if status == "released" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    release.principal = principal.clone();
    for _ in 0..2 {
        assert_eq!(
            client
                .release_awaited(release.clone())
                .await
                .unwrap()
                .into_inner()
                .terminal,
            "released"
        );
    }
    let cursor = AwaitedCursor {
        principal,
        ..Default::default()
    };
    let page = client
        .reconcile_awaited(cursor.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.events.len(), 2);
    assert_eq!(page.events[0].kind, "stall");
    assert_eq!(page.events[1].kind, "released");
    assert_eq!(page.events[0].message_id, id);
    assert_eq!(
        page,
        client.reconcile_awaited(cursor).await.unwrap().into_inner()
    );
    let first_id = id;
    let mut remote = config(&creds.2);
    remote.address = a.fed_addr.to_string();
    remote.allow.push("reply".into());
    b.state
        .fed_state
        .as_ref()
        .unwrap()
        .fixture_replace_initial_peers(Arc::new(PeersMap::new(HashMap::from([(
            remote.name.clone(),
            remote,
        )]))));
    let second = watched_call(
        &a,
        "send",
        json!({"to":format!("{TARGET}@peer-b"),"text":"second assignment","awaits_reply":true}),
    )
    .await;
    assert_eq!(second["isError"], false, "{second}");
    let next: String =
        b.db.lock()
            .unwrap()
            .query_row(
                "SELECT message_id FROM awaited_bindings WHERE message_id<>?",
                [&first_id],
                |r| r.get(0),
            )
            .unwrap();
    for marked in [false, true] {
        let answer = watched_call(
            &b,
            "reply",
            json!({"message_id":next,"text":if marked{"done"}else{"plan"},"completes":marked}),
        )
        .await;
        assert_eq!(answer["isError"], false, "{answer}");
        let closed: bool =
            b.db.lock()
                .unwrap()
                .query_row(
                    "SELECT closed FROM awaited_replies WHERE message_id=?",
                    [&next],
                    |r| r.get(0),
                )
                .unwrap();
        assert_eq!(closed, marked);
    }
    tokio::time::timeout(Duration::from_secs(10),async{
 loop{
 let done:bool=a.db.lock().unwrap().query_row("SELECT state='completed' AND reply_delivered FROM awaited_sender_records WHERE message_id=?",[&next],|r|r.get(0)).unwrap();
 if done{break}
 tokio::time::sleep(Duration::from_millis(100)).await;
 }
 }).await.expect("completion and real reply both arrived");
    recovery.abort();
    xmsg::activity::unregister_runtime(&b.db);
}

#[tokio::test]
async fn label_refusal_is_bound_to_the_original_intent_and_visible_holder() {
    use xmsg::fed::messaging::wire::{
        lookup_request,
        resolution_failure::{Code, SelectorKind},
        LookupRequest, SubmitAwaitedRequest,
    };
    const OTHER: &str = "11111111-1111-4111-8111-111111111111";
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let configure = |list| {
        let mut cfg = config(&creds.2);
        if list {
            cfg.allow.push("list".into());
        }
        node.state
            .fed_state
            .as_ref()
            .unwrap()
            .fixture_replace_initial_peers(Arc::new(PeersMap::new(HashMap::from([(
                "node-a".into(),
                cfg,
            )]))));
    };
    let pid = std::process::id();
    let other = xmsg::pi::PiSessionInfo {
        session_id: OTHER.into(),
        name: Some("worker-b".into()),
        pid,
        starttime: xmsg::process::starttime(&node.state.agy_config.proc_root, pid).unwrap(),
        cwd: "/workspace/worker-b".into(),
        registered_at: storage::now_epoch_secs(),
        reg: "fixture".into(),
    };
    for watched in [false, true] {
        configure(true);
        node.state
            .pi_store
            .write()
            .unwrap()
            .insert(OTHER.into(), other.clone());
        let mut msg = request(
            &creds,
            if watched {
                "label-watch"
            } else {
                "label-plain"
            },
        );
        msg.target = "worker-b".into();
        msg.label = Some("sender-presentation".into());
        let submit = async |client: &mut MessagingClient<Channel>, msg: SubmitRequest| {
            if watched {
                client
                    .submit_awaited(SubmitAwaitedRequest { intent: Some(msg) })
                    .await
            } else {
                client.submit(msg).await
            }
        };
        let receipt = submit(&mut client, msg.clone()).await.unwrap().into_inner();
        assert_eq!(receipt.acceptance(), Acceptance::Refused);
        assert_eq!(receipt.intent_id, msg.intent_id);
        assert_eq!(receipt.origin, msg.asserted_origin);
        assert!(
            receipt.commit_id.is_empty()
                && receipt.watched_recipient.is_empty()
                && receipt.watch_registration.is_empty()
        );
        let detail = receipt.resolution_failure.as_ref().expect("typed refusal");
        assert_eq!(detail.code(), Code::Ambiguous);
        assert_eq!(detail.selector_kind(), SelectorKind::Label);
        assert_eq!(detail.label, msg.target);
        assert!(!detail.disclosure_incomplete);
        assert_eq!(
            detail
                .candidates
                .iter()
                .map(|c| (&c.address, &c.label))
                .collect::<Vec<_>>(),
            [
                (&format!("{OTHER}@peer-b"), &msg.target),
                (&format!("{TARGET}@peer-b"), &msg.target)
            ]
        );
        node.state.pi_store.write().unwrap().remove(OTHER);
        let query = LookupRequest {
            asserted_origin: msg.asserted_origin.clone(),
            intent_id: msg.intent_id.clone(),
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
            ..Default::default()
        };
        assert_eq!(
            client.lookup(query.clone()).await.unwrap().into_inner(),
            receipt
        );
        assert_eq!(
            submit(&mut client, msg.clone()).await.unwrap().into_inner(),
            receipt
        );
        let mut altered = msg.clone();
        altered.body.push(b'!');
        assert_eq!(
            submit(&mut client, altered).await.unwrap_err().code(),
            tonic::Code::AlreadyExists
        );
        let mut wrong = query.clone();
        wrong.principal = Some(lookup_request::Principal::InstanceId("other".into()));
        assert!(client
            .lookup(wrong)
            .await
            .unwrap()
            .into_inner()
            .resolution_failure
            .is_none());
        configure(false);
        for redacted in [
            client.lookup(query).await.unwrap().into_inner(),
            submit(&mut client, msg).await.unwrap().into_inner(),
        ] {
            assert_eq!(redacted.acceptance(), Acceptance::Refused);
            let hidden = redacted.resolution_failure.unwrap();
            assert!(
                hidden.disclosure_incomplete
                    && hidden.candidates.is_empty()
                    && hidden.continuation.is_empty()
            );
        }
    }
    let mut absent = request(&creds, "no-such-label");
    absent.target = "no-such-worker".into();
    let missing = client.submit(absent.clone()).await.unwrap().into_inner();
    assert_eq!(missing.acceptance(), Acceptance::Refused);
    assert!(missing.commit_id.is_empty());
    assert_eq!(missing.resolution_failure.unwrap().code(), Code::NotFound);
    absent.service_only = true;
    assert_eq!(
        client.submit(absent).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let mut malformed = tonic::Request::new(SubmitAwaitedRequest {
        intent: Some(request(&creds, "bad-selection")),
    });
    malformed.metadata_mut().insert_bin(
        "x-xmsg-label-selection-bin",
        tonic::metadata::MetadataValue::from_bytes(b"{"),
    );
    assert_eq!(
        client.submit_awaited(malformed).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(counts(&node), (0, 0));
    assert!(node.inbox_rx.lock().unwrap().is_empty());
    assert_eq!(
        node.db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM awaited_bindings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    enable_watched_claude(&node);
    let capability = client
        .probe_awaited(SubmitAwaitedRequest::default())
        .await
        .unwrap();
    assert_eq!(
        capability.metadata().get("x-xmsg-label-selection").unwrap(),
        "1"
    );
    let registration =
        xmsg::claim::get_active_claims_for_id(&node.db.lock().unwrap(), TARGET).unwrap()[0].reg();
    use sha2::{Digest, Sha256};
    let witness = hex::encode(Sha256::digest(format!("claude\0{TARGET}\0{registration}")));
    let selected = |id: &str, token: &str| {
        let mut msg = request(&creds, id);
        msg.target = "worker-b".into();
        let mut req = tonic::Request::new(SubmitAwaitedRequest { intent: Some(msg) });
        let data = serde_json::to_vec(&json!({"id":TARGET,"witness":token})).unwrap();
        req.metadata_mut().insert_bin(
            "x-xmsg-label-selection-bin",
            tonic::metadata::MetadataValue::from_bytes(&data),
        );
        req
    };
    let stale = client
        .submit_awaited(selected("stale-label", &"0".repeat(64)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        stale.acceptance(),
        Acceptance::Refused,
        "stale witness reached a replacement"
    );
    assert_eq!(
        stale.resolution_failure.as_ref().unwrap().code(),
        Code::Unavailable
    );
    assert_eq!(
        client
            .submit_awaited(selected("stale-label", &witness))
            .await
            .unwrap()
            .into_inner(),
        stale
    );
    assert_eq!(counts(&node), (0, 0));
    let fresh = client
        .submit_awaited(selected("fresh-label", &witness))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(fresh.acceptance(), Acceptance::Committed, "{fresh:?}");
    assert_eq!(fresh.watched_recipient, TARGET);
    assert!(!fresh.watch_registration.is_empty());
    assert_eq!(counts(&node), (1, 1));
    xmsg::activity::unregister_runtime(&node.db);
}

#[tokio::test]
async fn federated_label_send_rename_same_key_retry_returns_same_receipt() {
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let mut msg = request(&creds, "fed-rename-retry-1");
    msg.target = "worker-b".into();
    msg.label = Some("sender-presentation".into());

    let receipt1 = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(receipt1.acceptance(), Acceptance::Committed, "{receipt1:?}");
    assert!(!receipt1.commit_id.is_empty());
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    // Rename the holder from worker-b -> worker-renamed after the first send was committed.
    let sess_path = node.state.sessions_dirs[0].join(format!("{}.json", std::process::id()));
    let raw = fs::read_to_string(&sess_path).unwrap();
    let mut sess_val: serde_json::Value = serde_json::from_str(&raw).unwrap();
    sess_val["name"] = serde_json::json!("worker-renamed");
    sess_val["cwd"] = serde_json::json!("/workspace/worker-renamed");
    sess_val["updatedAt"] = serde_json::json!(storage::now_epoch_secs() + 10);
    fs::write(&sess_path, sess_val.to_string()).unwrap();

    // Retry with the same intent_id: must return the exact same receipt and deliver once total.
    let receipt2 = client.submit(msg).await.unwrap().into_inner();
    assert_eq!(receipt2, receipt1);
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn watched_send_refusal_reports_recovery_and_ordinary_retry_delivers() {
    let (b, b_addr, creds) = setup().await;
    let sender = "11111111-1111-4111-8111-111111111111";
    let mut back = config(&b.pin);
    back.name = "peer-b".into();
    back.address = b.fed_addr.to_string();
    back.allow.push("reply".into());

    let hub_pin = b.pin.clone();
    let a = create_test_node("node-a", sender, "lead", vec![back], Some(creds)).await;
    let fs_a = a.state.fed_state.as_ref().unwrap();

    // Helper to count messages, watches, and mailbox rows on both nodes.
    let table_count = |db: &std::sync::Mutex<rusqlite::Connection>, sql: &str| -> i64 {
        db.lock().unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
    };
    let assert_clean_state = |phase: &str, expected_msgs_a: i64, expected_msgs_b: i64| {
        assert_eq!(
            table_count(&a.db, "SELECT COUNT(*) FROM messages"),
            expected_msgs_a,
            "{phase}: a.messages"
        );
        assert_eq!(
            table_count(&a.db, "SELECT COUNT(*) FROM awaited_sender_records"),
            0,
            "{phase}: a.awaited_sender_records"
        );
        assert_eq!(
            table_count(&a.db, "SELECT COUNT(*) FROM peer_mailbox"),
            0,
            "{phase}: a.peer_mailbox"
        );
        assert_eq!(
            table_count(&b.db, "SELECT COUNT(*) FROM messages"),
            expected_msgs_b,
            "{phase}: b.messages"
        );
        assert_eq!(
            table_count(&b.db, "SELECT COUNT(*) FROM awaited_replies"),
            0,
            "{phase}: b.awaited_replies"
        );
        assert_eq!(
            table_count(&b.db, "SELECT COUNT(*) FROM peer_mailbox"),
            0,
            "{phase}: b.peer_mailbox"
        );
    };

    // Case 1: Node reached through a hub (hub named "secret-hub-name").
    // Also set up `a` -> `b` on HTTP so ordinary send via hub (or direct) works; here we test refusal
    // when `peer-b` is configured with `route: "secret-hub-name"`.
    let hub_peers = json!({
        "secret-hub-name": {
            "address": b.fed_addr.to_string(),
            "grpc_address": b_addr.to_string(),
            "pin": hub_pin,
            "allow": ["send", "reply"],
            "route": {
                "members": ["peer-b"],
                "allow": ["send", "reply"]
            }
        }
    });
    fs_a.fixture_replace_initial_peers(Arc::new(
        PeersMap::load_from_json(&hub_peers.to_string()).unwrap(),
    ));
    let refused_hub = watched_call(
        &a,
        "send",
        json!({"to": format!("{TARGET}@peer-b"), "text": "via hub", "awaits_reply": true}),
    )
    .await;
    assert_eq!(refused_hub["isError"], true, "{refused_hub}");
    let hub_detail = refused_hub["content"][0]["text"].as_str().unwrap();
    assert!(
        hub_detail.contains("unsupported")
            && hub_detail.contains("nothing was sent")
            && hub_detail.contains("without awaits_reply"),
        "unexpected hub refusal detail: {hub_detail}"
    );
    assert!(
        !hub_detail.contains("secret-hub-name"),
        "refusal leaked hub name: {hub_detail}"
    );
    assert_clean_state("hub", 0, 0);

    // Case 2: Outbound-only peer.
    let outbound_peers = json!({
        "peer-b": {
            "address": b.fed_addr.to_string(),
            "grpc_address": b_addr.to_string(),
            "pin": b.pin,
            "dial": "outbound",
            "allow": ["send", "reply"]
        }
    });
    fs_a.fixture_replace_initial_peers(Arc::new(
        PeersMap::load_from_json(&outbound_peers.to_string()).unwrap(),
    ));
    let refused_out = watched_call(
        &a,
        "send",
        json!({"to": format!("{TARGET}@peer-b"), "text": "outbound", "awaits_reply": true}),
    )
    .await;
    assert_eq!(refused_out["isError"], true, "{refused_out}");
    let out_detail = refused_out["content"][0]["text"].as_str().unwrap();
    assert!(
        out_detail.contains("unsupported")
            && out_detail.contains("nothing was sent")
            && out_detail.contains("without awaits_reply"),
        "unexpected outbound refusal detail: {out_detail}"
    );
    assert_clean_state("hub", 0, 0);

    // Case 3: Direct peer with no gRPC address.
    let no_grpc_peers = json!({
        "peer-b": {
            "address": b.fed_addr.to_string(),
            "pin": b.pin,
            "allow": ["send", "reply"]
        }
    });
    fs_a.fixture_replace_initial_peers(Arc::new(
        PeersMap::load_from_json(&no_grpc_peers.to_string()).unwrap(),
    ));
    let refused_nogrpc = watched_call(
        &a,
        "send",
        json!({"to": format!("{TARGET}@peer-b"), "text": "no grpc", "awaits_reply": true}),
    )
    .await;
    assert_eq!(refused_nogrpc["isError"], true, "{refused_nogrpc}");
    let nogrpc_detail = refused_nogrpc["content"][0]["text"].as_str().unwrap();
    assert!(
        nogrpc_detail.contains("unsupported")
            && nogrpc_detail.contains("nothing was sent")
            && nogrpc_detail.contains("without awaits_reply"),
        "unexpected no-grpc refusal detail: {nogrpc_detail}"
    );
    assert_clean_state("hub", 0, 0);

    // Idempotency-key check via agent.sock: a refused watched send with idempotency_key "k-nogrpc"
    // must not make a retry with the same idempotency_key and awaits_reply: false a Conflict.
    let agent_sock_a = a.agent_sock_path.clone();
    let refused_idem = tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &agent_sock_a,
            &json!({
                "action": "send",
                "to": format!("{TARGET}@peer-b"),
                "text": "no grpc",
                "idempotency_key": "k-nogrpc",
                "awaits_reply": true
            }),
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(refused_idem.contains("nothing was sent"), "{refused_idem}");
    assert_clean_state("hub", 0, 0);

    // Ordinary retry with the SAME idempotency_key ("k-nogrpc") and awaits_reply: false delivers once,
    // and the reply still comes back to node-a!
    let mut back_b = config(&a.pin);
    back_b.name = "node-a".into();
    back_b.address = a.fed_addr.to_string();
    back_b.allow.push("reply".into());
    b.state
        .fed_state
        .as_ref()
        .unwrap()
        .fixture_replace_initial_peers(Arc::new(
            PeersMap::load_from_json(&json!({"node-a": {"address": a.fed_addr.to_string(), "pin": a.pin, "allow": ["send", "reply"]}}).to_string()).unwrap(),
        ));

    let agent_sock_a2 = a.agent_sock_path.clone();
    let ordinary_retry = tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &agent_sock_a2,
            &json!({
                "action": "send",
                "to": format!("{TARGET}@peer-b"),
                "text": "no grpc",
                "idempotency_key": "k-nogrpc",
                "awaits_reply": false
            }),
        )
    })
    .await
    .unwrap()
    .expect("ordinary retry with same idempotency key must succeed");
    assert_eq!(ordinary_retry["outcome"], "delivered", "{ordinary_retry}");
    let msg_id = ordinary_retry["message_id"].as_str().unwrap().to_string();
    assert_eq!(b.inbox_rx.lock().unwrap().len(), 1);
    assert_clean_state("ordinary_retry", 1, 1);

    // Reply from peer-b arrives at node-a without awaits_reply.
    let reply_res = watched_call(
        &b,
        "reply",
        json!({"message_id": msg_id, "text": "ordinary reply arrives"}),
    )
    .await;
    assert_eq!(reply_res["isError"], false, "{reply_res}");
    let reply_body: Value =
        serde_json::from_str(reply_res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply_body["outcome"], "pushed", "{reply_body}");
    let reply_text: String =
        a.db.lock()
            .unwrap()
            .query_row(
                "SELECT text FROM replies WHERE message_id=?1",
                [&msg_id],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(reply_text, "ordinary reply arrives");
}

#[tokio::test]
async fn ordinary_keyed_send_refused_by_peer_preserves_idempotency_conflict_and_message_id() {
    let (b, _b_addr, creds) = setup().await;
    let sender = "11111111-1111-4111-8111-111111111111";
    // Node-a is NOT allowed to send to TARGET on peer-b initially -> peer-b returns 403 (OpDenied).
    let mut back = config(&b.pin);
    back.name = "peer-b".into();
    back.address = b.fed_addr.to_string();
    let a = create_test_node("node-a", sender, "lead", vec![back], Some(creds)).await;

    let b_fs = b.state.fed_state.as_ref().unwrap();
    b_fs.fixture_replace_initial_peers(Arc::new(
        PeersMap::load_from_json(
            &json!({"node-a": {"address": a.fed_addr.to_string(), "pin": a.pin, "allow": ["reply"]}})
                .to_string(),
        )
        .unwrap(),
    ));

    let sock1 = a.agent_sock_path.clone();
    let err1 = tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &sock1,
            &json!({
                "action": "send",
                "to": format!("{TARGET}@peer-b"),
                "text": "first body",
                "idempotency_key": "k-ord-deny",
                "awaits_reply": false
            }),
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(err1.contains("denied"), "expected OpDenied, got: {err1}");

    let orig_msg_id: String =
        a.db.lock()
            .unwrap()
            .query_row(
                "SELECT message_id FROM idempotency_keys WHERE key = 'k-ord-deny'",
                [],
                |r| r.get(0),
            )
            .expect("failed ordinary send must keep idempotency row and message_id");

    // (a) Same key with a different body must be Conflict.
    let sock2 = a.agent_sock_path.clone();
    let err2 = tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &sock2,
            &json!({
                "action": "send",
                "to": format!("{TARGET}@peer-b"),
                "text": "different body",
                "idempotency_key": "k-ord-deny",
                "awaits_reply": false
            }),
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(err2.contains("conflict"), "expected Conflict, got: {err2}");

    // (b) Once peer-b allows sends, retrying with the same key and body delivers under the ORIGINAL message_id.
    b_fs.fixture_replace_initial_peers(Arc::new(
        PeersMap::load_from_json(
            &json!({"node-a": {"address": a.fed_addr.to_string(), "pin": a.pin, "allow": ["send", "reply"]}})
                .to_string(),
        )
        .unwrap(),
    ));
    let sock3 = a.agent_sock_path.clone();
    let ok3 = tokio::task::spawn_blocking(move || {
        xmsg::mcp::call_agent_sock(
            &sock3,
            &json!({
                "action": "send",
                "to": format!("{TARGET}@peer-b"),
                "text": "first body",
                "idempotency_key": "k-ord-deny",
                "awaits_reply": false
            }),
        )
    })
    .await
    .unwrap()
    .expect("retry with same key and body must succeed");
    assert_eq!(ok3["outcome"], "delivered", "{ok3}");
    assert_eq!(ok3["message_id"], orig_msg_id);
}
