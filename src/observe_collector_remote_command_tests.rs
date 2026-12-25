use super::*;
use crate::mission_control::executor_wire::{ExecutorPoller, RemoteExecutorConfig};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};

const LIMIT: Duration = Duration::from_secs(5);
const POLL_ISSUER: &str = "https://poll.fixture";
const POLL_SUBJECT: &str = "configured-poller";
const APPROVAL_PROOF: &str = "synthetic-r3c-approval-proof-canary";
const OWNER_SUBJECT: &str = "saved-owner-subject";

async fn exchange(socket: &mut BrowserSocket, id: u32, mut body: Value) -> Value {
    body["id"] = json!(id);
    assert!(!body.to_string().contains(APPROVAL_PROOF));
    tokio::time::timeout(LIMIT, async {
        socket
            .send(Message::Text(body.to_string().into()))
            .await
            .unwrap();
        loop {
            if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
                assert!(!text.contains(APPROVAL_PROOF));
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["re"] == id {
                    return value;
                }
            }
        }
    })
    .await
    .expect("collector did not reply")
}

struct ForwardingFixture {
    node: String,
    peer: String,
    fed: Arc<crate::fed::FedState>,
    net: Arc<Client>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for ForwardingFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl ForwardingFixture {
    async fn start(directory: &tempfile::TempDir, rights: &[&str]) -> Self {
        Self::start_with_database(directory, rights, None).await
    }

    async fn start_with_database(
        directory: &tempfile::TempDir,
        rights: &[&str],
        database: Option<&std::path::Path>,
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
        let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
        let node = crate::node::node_name_from_pin(&server_pin).unwrap();
        let peer = crate::node::node_name_from_pin(&client_pin).unwrap();
        let peers = Arc::new(
            crate::fed::PeersMap::load_from_json(
                &json!({
                    peer.clone(): {"address":"127.0.0.1:1","pin":client_pin,"allow":rights}
                })
                .to_string(),
            )
            .unwrap(),
        );
        let mut fed = crate::executor_forward::tests::state(peers.clone());
        let state = Arc::get_mut(&mut fed).unwrap();
        state.node_name = node.clone();
        if let Some(database) = database {
            let connection = rusqlite::Connection::open(database).unwrap();
            crate::storage::init_db(&connection).unwrap();
            state.db = Arc::new(Mutex::new(connection));
        }
        let acceptor = crate::fed::make_tls_acceptor(
            &[server.cert.der().clone()],
            &server.signing_key.serialize_der(),
            peers,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task_fed = fed.clone();
        let server = tokio::spawn(async move {
            crate::fed::run_fed_listener_with_acceptor(listener, task_fed, acceptor)
                .await
                .unwrap();
        });

        let cert = directory.path().join("client.pem");
        let key = directory.path().join("client.key");
        std::fs::write(&cert, client.cert.pem()).unwrap();
        std::fs::write(&key, client.signing_key.serialize_pem()).unwrap();
        let config: Config = serde_json::from_value(json!({
            "client_cert":cert,"client_key":key,
            "sources":[{"node":node,"address":address,"pin":server_pin}]
        }))
        .unwrap();
        let net = Arc::new(Client::new(&config).unwrap());
        Self {
            node,
            peer,
            fed,
            net,
            server,
        }
    }
}

type BrowserSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn browser(collector: &Fixture, handle: &str, commands: bool) -> BrowserSocket {
    let mut ws = browser_socket(collector, handle).await;
    let hello = exchange(
        &mut ws,
        1,
        json!({
            "v":1,"type":"hello","protocol":1,"capabilities":["observe","commands","executor"]
        }),
    )
    .await;
    assert_eq!(hello["type"], "hello", "{hello}");
    if commands {
        assert!(hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("commands")));
    }

    ws
}

#[tokio::test]
async fn r2c_dispatch_and_stop_over_mutual_tls_use_the_current_browser_owner() {
    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let forwarding =
        ForwardingFixture::start(&directory, &["observe", "executor_observe", "execute"]).await;
    let ForwardingFixture {
        node,
        peer,
        fed,
        net,
        ..
    } = &forwarding;
    let socket_path = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("lifecycle.sock");
    let executor = tokio::net::UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    crate::executor_forward::install(
        &fed.db,
        crate::executor_forward::Config {
            approval: None,
            socket: socket_path,
            read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );
    let task = tokio::spawn(async move {
        let mut child: Option<tokio::process::Child> = None;
        let mut seen = Vec::new();
        for expected in ["list", "dispatch", "list", "stop"] {
            let (stream, _) = executor.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let envelope: Value = serde_json::from_str(&line).unwrap();
            let request = &envelope["request"];
            assert_eq!(request["verb"], expected);
            let mut reply: Value = match expected {
                "list" => {
                    let mut result: Value = serde_json::from_str(include_str!(
                        "../tests/vectors/executor-lifecycle/v1/list_reply.json"
                    ))
                    .unwrap();
                    let observed_at = crate::storage::now_epoch_secs();
                    result["list"]["observed_at"] = json!(observed_at);
                    if child.is_none() {
                        result["list"]["sessions"] = json!([]);
                    } else {
                        let session = &mut result["list"]["sessions"][0];
                        session["status"]["session_id"] = json!("session-2");
                        session["status"]["observed_at"] = json!(observed_at);
                    }
                    json!({"status":"ok","result":result})
                }
                "dispatch" => {
                    child = Some(
                        tokio::process::Command::new("sleep")
                            .arg("60")
                            .kill_on_drop(true)
                            .spawn()
                            .unwrap(),
                    );
                    assert!(child.as_mut().unwrap().try_wait().unwrap().is_none());
                    serde_json::from_str(include_str!(
                        "../tests/vectors/executor-lifecycle/v1/dispatch_admitted_reply.json"
                    ))
                    .unwrap()
                }
                "stop" => {
                    assert_eq!(
                        request["target"],
                        json!({"kind":"execution","session_id":"session-2","generation":1})
                    );
                    let mut process = child.take().unwrap();
                    assert!(process.try_wait().unwrap().is_none());
                    process.kill().await.unwrap();
                    assert!(process.try_wait().unwrap().is_some());
                    serde_json::from_str(include_str!(
                        "../tests/vectors/executor-lifecycle/v1/stop_admitted_reply.json"
                    ))
                    .unwrap()
                }
                _ => unreachable!(),
            };
            reply["result"]["request_id"] = request["request_id"].clone();
            reply["result"]["receipt"]["request_id"] = request["request_id"].clone();
            reply["result"]["receipt"]["target"] = request["target"].clone();
            let mut bytes = serde_json::to_vec(&reply).unwrap();
            bytes.push(b'\n');
            stream.get_mut().write_all(&bytes).await.unwrap();
            seen.push(envelope);
        }
        (seen, executor)
    });

    let remote: RemoteExecutorConfig = serde_json::from_value(json!({
        "node":node,"observe":true,"commands":["dispatch","stop"],
        "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}
    }))
    .unwrap();
    let mut settings = crate::mission_control::tests::config(&oidc.issuer());
    settings.remote_executors.push(remote.clone());
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(net.clone());
    let collector = Fixture::command_fixture(issuer.clone()).await;

    let mut ws = browser(&collector, &owner.handle, true).await;

    let mut poller = ExecutorPoller::new(node.clone(), std::path::PathBuf::new());
    let controls = crate::observe_fed::test_hooks::controls(fed);
    let mut results = Vec::new();
    let mut revoked_id = String::new();
    let dispatch_target = json!({"kind":"team","team_id":"team"});
    for (index, verb, selector, params) in [
        (
            0,
            "dispatch",
            dispatch_target.clone(),
            json!({"harness":"claude","brief":"local fixture"}),
        ),
        (
            1,
            "stop",
            json!({"kind":"execution","session_id":"session-2","generation":1}),
            json!({}),
        ),
        (
            2,
            "dispatch",
            dispatch_target,
            json!({"harness":"claude","brief":"revoked owner"}),
        ),
    ] {
        if index < 2 {
            let mut view = net
                .poll_remote_executor(&mut poller, &remote, chrono::Utc::now().timestamp_millis())
                .await
                .unwrap();
            assert_eq!(
                view.available,
                crate::mission_control::executor_wire::ExecutorAvailability::Ok
            );
            issuer.observe_executor(&mut view);
        }
        let id = format!("{:032x}", index + 1);
        let at = chrono::Utc::now().timestamp_millis() - 321;
        let prepared = exchange(
            &mut ws,
            2 + index * 2,
            json!({
                "v":1,"type":"prepare","request_id":id,"requested_at":at,
                "verb":verb,"target":{"node":node,"selector":selector},"params":params
            }),
        )
        .await;
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        if index == 2 {
            controls.before_handshake.arm(1);
            let pending = exchange(
                &mut ws,
                3 + index * 2,
                json!({
                    "v":1,"type":"commit","request_id":id,
                    "intent":prepared["intent"],"digest":prepared["digest"]
                }),
            )
            .await;
            assert_eq!(pending["outcome"], "effect_unknown", "{pending}");
            tokio::time::timeout(LIMIT, controls.before_handshake.wait_for(1))
                .await
                .expect("remote effect did not reach the mTLS connection");
            authority.revoke(&owner.record.record_id).unwrap();
            controls.before_handshake.release();
            revoked_id = id;
            break;
        }
        let receipt = exchange(
            &mut ws,
            3 + index * 2,
            json!({
                "v":1,"type":"commit","request_id":id,
                "intent":prepared["intent"],"digest":prepared["digest"]
            }),
        )
        .await;
        let receipt = if receipt["outcome"] == "admitted" {
            receipt
        } else {
            tokio::time::timeout(LIMIT, async {
                let mut sequence = 100 * (index + 1);
                loop {
                    let receipt = exchange(
                        &mut ws,
                        sequence,
                        json!({
                            "v":1,"type":"lookup","request_id":id
                        }),
                    )
                    .await;
                    if receipt["outcome"] == "admitted" {
                        break receipt;
                    }
                    assert_eq!(receipt["outcome"], "effect_unknown", "{receipt}");
                    sequence += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("collector effect never settled")
        };
        results.push((
            id,
            at,
            receipt["executor"]["request_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        ));
    }

    let (seen, executor) = tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
    let refusal = tokio::time::timeout(LIMIT, async {
        loop {
            if let Some(row) = authority.audit_records().unwrap().into_iter().find(|row| {
                row.action == "remote_executor_outcome"
                    && row.request_id.as_deref() == Some(revoked_id.as_str())
            }) {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("revoked effect never settled");
    assert_eq!(
        refusal.outcome.as_deref(),
        Some("refused"),
        "revoked owner reached the node"
    );
    assert_eq!(refusal.code.as_deref(), Some("denied"));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), executor.accept())
            .await
            .is_err(),
        "revoked owner reached the executor"
    );

    let owner_actor = format!("remote:{peer}/{}#{OWNER_SUBJECT}", oidc.issuer());
    let poll_actor = format!("remote:{peer}/{POLL_ISSUER}#{POLL_SUBJECT}");
    let audit = authority.audit_records().unwrap();
    let commits: Vec<_> = audit
        .iter()
        .filter(|row| row.action == "command_commit")
        .collect();
    assert_eq!(commits.len(), 3);
    for (connection, (id, at, executor_id)) in [1, 3].into_iter().zip(&results) {
        let row = commits
            .iter()
            .find(|row| row.request_id.as_deref() == Some(id.as_str()))
            .unwrap();
        let envelope = &seen[connection];
        assert_eq!(envelope["remote"]["principal"], owner_actor);
        assert_eq!(envelope["remote"]["peer"], *peer);
        assert_eq!(
            envelope["remote"]["requested_at"], *at,
            "{id} lost the original requested_at"
        );
        assert_eq!(envelope["request"]["request_id"], *executor_id);
        assert_eq!(row.request_id.as_deref(), Some(id.as_str()));
        assert_eq!(
            row.executor_request_id.as_deref(),
            Some(executor_id.as_str())
        );
        assert_eq!(
            row.principal.as_deref(),
            Some(owner.record.principal.as_str())
        );
    }
    for envelope in [&seen[0], &seen[2]] {
        assert_eq!(envelope["remote"]["principal"], poll_actor);
    }
    let db = fed.db.lock().unwrap();
    let mut query = db.prepare(
        "SELECT request_id,actor,phase,outcome FROM executor_forward_audit WHERE class='effect' ORDER BY seq"
    ).unwrap();
    let node_audit = query
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let expected: Vec<_> = results
        .into_iter()
        .flat_map(|(_, _, id)| {
            [
                (id.clone(), owner_actor.clone(), "intent".into(), None),
                (
                    id,
                    owner_actor.clone(),
                    "outcome".into(),
                    Some("forwarded".into()),
                ),
            ]
        })
        .collect();
    assert_eq!(node_audit, expected);
}

#[tokio::test]
async fn r4_remote_live_view_requires_owner_and_ends_on_withdrawal() {
    let source = crate::observe_collector_net::tests::Fixture::new().await;
    let client = Arc::new(Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let mut settings = crate::mission_control::tests::config(&oidc.issuer());
    settings.remote_executors.push(RemoteExecutorConfig {
        approve_identities: Vec::new(),
        node: node.clone(),
        observe: true,
        commands: vec![],
        live_view: true,
        pane: false,
        actor: crate::mission_control::executor_wire::RemoteActorConfig {
            iss: POLL_ISSUER.into(),
            sub: POLL_SUBJECT.into(),
        },
        poll_ms: 5000,
    });
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(client);
    let collector = Fixture::command_fixture(issuer).await;
    let machine = authority
        .mint_machine(
            &owner.record.principal,
            "r4-machine",
            vec![crate::mission_control::authority::Scope::Fleet],
            None,
            60,
        )
        .unwrap();
    let dial = |cookie: bool| {
        let mut req = format!(
            "{}/v1/mission-control/session",
            collector.url.replace("http://", "ws://")
        )
        .into_client_request()
        .unwrap();
        req.headers_mut().insert(
            "sec-websocket-protocol",
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        if cookie {
            req.headers_mut().insert(
                "cookie",
                format!("__Host-mc_session={}", owner.handle)
                    .parse()
                    .unwrap(),
            );
            req.headers_mut()
                .insert("origin", "https://collector.example".parse().unwrap());
        } else {
            req.headers_mut().insert(
                "authorization",
                format!("Bearer {}", machine.handle).parse().unwrap(),
            );
        }
        async {
            tokio::time::timeout(LIMIT, tokio_tungstenite::connect_async(req))
                .await
                .unwrap()
                .unwrap()
                .0
        }
    };
    let hello = json!({"v":1,"type":"hello","protocol":1,"capabilities":["observe","live_view"]});
    let subscription = json!({"v":1,"type":"subscribe","sub":"r4","scope":{
        "kind":"live_view","node":node,"session_id":"session-r4","generation":1
    }});
    let mut machine_ws = dial(false).await;
    let machine_hello = exchange(&mut machine_ws, 1, hello.clone()).await;
    assert_eq!(machine_hello["capabilities"], json!(["observe"]));
    assert_eq!(
        exchange(&mut machine_ws, 2, subscription.clone()).await["code"],
        "not_found_or_denied"
    );
    assert!(source.ledger.lock().unwrap().is_empty());
    drop(machine_ws);

    const FIXTURE_ROW: &str = "synthetic remote-events fixture";
    let allowed = serde_json::to_vec(&json!({"forwarded":true,"reply":{"status":"ok","result":{
        "events":{"session_id":"session-r4","generation":1,"rows":[{"cursor":1,"kind":"message","text":FIXTURE_ROW}],
            "next_after":1,"more":false}
    }}})).unwrap();
    source.set_responses(&[
        ("200 OK", "", &allowed),
        (
            "200 OK",
            "",
            br#"{"forwarded":false,"code":"not_found_or_denied"}"#,
        ),
    ]);
    let mut ws = dial(true).await;
    let owner_hello = exchange(&mut ws, 1, hello).await;
    assert_eq!(owner_hello["capabilities"], json!(["observe", "live_view"]));
    assert_eq!(
        exchange(&mut ws, 2, subscription).await["type"],
        "subscribed"
    );
    let first_read_budget = crate::mission_control::LIVE_VIEW_READ_BOUND + Duration::from_secs(1);
    let withdrawal_budget = crate::mission_control::REMOTE_LIVE_POLL_INTERVAL
        + crate::mission_control::LIVE_VIEW_READ_BOUND
        + Duration::from_secs(1);
    let first = next_r4_update(
        &mut ws,
        first_read_budget,
        "first live view page did not arrive",
    )
    .await;
    assert_eq!(first["type"], "live_rows", "{first}");
    assert_eq!(first["rows"].as_array().unwrap().len(), 1);
    assert_eq!(first["rows"][0]["text"], FIXTURE_ROW);

    let gap = next_r4_update(
        &mut ws,
        withdrawal_budget,
        "withdrawn live view did not end",
    )
    .await;
    assert_eq!(gap["type"], "gap", "{gap}");
    assert_eq!(gap["reason"], "scope_changed");
    assert!(!gap.to_string().contains(FIXTURE_ROW));
}

async fn next_r4_update(ws: &mut BrowserSocket, budget: Duration, stage: &str) -> Value {
    tokio::time::timeout(budget, async {
        loop {
            if let Message::Text(text) = ws.next().await.expect(stage).expect(stage) {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["sub"] == "r4" {
                    return value;
                }
            }
        }
    })
    .await
    .expect(stage)
}

struct GateR4 {
    source: crate::observe_collector_net::tests::Fixture,
    client: Arc<Client>,
    authority: Arc<crate::mission_control::authority::Authority>,
    owner: crate::mission_control::authority::Issued,
    node: String,
    _collector: Fixture,
    _directory: tempfile::TempDir,
    ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
}

fn gate_page(cursor: u64, text: &str, more: bool) -> Vec<u8> {
    serde_json::to_vec(&json!({"forwarded":true,"reply":{"status":"ok","result":{
        "events":{"session_id":"session-r4","generation":1,"rows":[{"cursor":cursor,"kind":"message","text":text}],
            "next_after":cursor,"more":more}
    }}}))
    .unwrap()
}

fn gate_executor_calls(source: &crate::observe_collector_net::tests::Fixture) -> usize {
    source
        .ledger
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.contains("/fed/v2/executor/call"))
        .count()
}

async fn gate_r4_setup(responses: &[Vec<u8>], hold: bool, live_view: bool) -> GateR4 {
    let source = crate::observe_collector_net::tests::Fixture::new().await;
    let client = Arc::new(Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let mut settings = crate::mission_control::tests::config(&oidc.issuer());
    settings.remote_executors.push(RemoteExecutorConfig {
        approve_identities: Vec::new(),
        node: node.clone(),
        observe: true,
        commands: vec![],
        live_view,
        pane: false,
        actor: crate::mission_control::executor_wire::RemoteActorConfig {
            iss: POLL_ISSUER.into(),
            sub: POLL_SUBJECT.into(),
        },
        poll_ms: 5000,
    });
    if !live_view {
        let mut enabled = settings.remote_executors[0].clone();
        enabled.node = "enabled.fixture".into();
        enabled.live_view = true;
        settings.remote_executors.push(enabled);
    }
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(client.clone());
    let collector = Fixture::command_fixture(issuer).await;
    let rs: Vec<(&str, &str, &[u8])> = responses
        .iter()
        .map(|b| ("200 OK", "", b.as_slice()))
        .collect();
    source.set_responses(&rs);
    source.hold.store(hold, Ordering::SeqCst);
    let mut req = format!(
        "{}/v1/mission-control/session",
        collector.url.replace("http://", "ws://")
    )
    .into_client_request()
    .unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    req.headers_mut().insert(
        "cookie",
        format!("__Host-mc_session={}", owner.handle)
            .parse()
            .unwrap(),
    );
    req.headers_mut()
        .insert("origin", "https://collector.example".parse().unwrap());
    let mut ws = tokio::time::timeout(LIMIT, tokio_tungstenite::connect_async(req))
        .await
        .unwrap()
        .unwrap()
        .0;
    let hello = json!({"v":1,"type":"hello","protocol":1,"capabilities":["observe","live_view"]});
    assert_eq!(
        exchange(&mut ws, 1, hello).await["capabilities"],
        json!(["observe", "live_view"])
    );
    let subscription = json!({"v":1,"type":"subscribe","sub":"r4","scope":{
        "kind":"live_view","node":node,"session_id":"session-r4","generation":1
    }});
    ws.send(Message::Text(
        {
            let mut s = subscription;
            s["id"] = json!(2);
            s.to_string()
        }
        .into(),
    ))
    .await
    .unwrap();
    GateR4 {
        source,
        client,
        authority,
        owner,
        node,
        _collector: collector,
        _directory: directory,
        ws,
    }
}

/// Collects frames for `sub` r4 until a gap, the socket closes, or `window` elapses.
async fn gate_collect(
    ws: &mut WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    window: Duration,
) -> Vec<String> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(window, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(text))) => {
                    let done = text.contains("\"type\":\"gap\"");
                    out.push(text.to_string());
                    if done {
                        break;
                    }
                }
                Some(Ok(_)) => {}
                _ => {
                    out.push("<closed>".into());
                    break;
                }
            }
        }
    })
    .await;
    out
}

#[tokio::test]
async fn gate_r4_owner_revoked_while_the_page_is_in_flight_releases_nothing() {
    const HELD: &str = "gate-r4 held row after owner revocation";
    let mut g = gate_r4_setup(&[gate_page(1, HELD, false)], true, true).await;
    tokio::time::timeout(LIMIT, async {
        while gate_executor_calls(&g.source) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first events page never reached the node");
    g.authority.revoke(&g.owner.record.record_id).unwrap();
    g.source.hold.store(false, Ordering::SeqCst);
    let frames = gate_collect(&mut g.ws, LIMIT).await;
    assert!(
        !frames.iter().any(|f| f.contains(HELD)),
        "a page read before revocation reached the browser after it: {frames:?}"
    );
}

#[tokio::test]
async fn gate_r4_masked_node_gets_no_further_post() {
    const FIRST: &str = "gate-r4 first row";
    let mut g = gate_r4_setup(
        &[
            gate_page(1, FIRST, false),
            gate_page(2, "gate-r4 second row", false),
        ],
        false,
        true,
    )
    .await;
    let first = tokio::time::timeout(LIMIT, async {
        loop {
            if let Some(Ok(Message::Text(text))) = g.ws.next().await {
                if text.contains(FIRST) {
                    break;
                }
            }
        }
    })
    .await;
    assert!(first.is_ok(), "first page never shown");
    let before = gate_executor_calls(&g.source);
    g.authority.set_node_masked(&g.node, true).unwrap();
    let frames = gate_collect(&mut g.ws, LIMIT).await;
    let after = gate_executor_calls(&g.source);
    assert!(
        !frames.iter().any(|f| f.contains("gate-r4 second row")),
        "{frames:?}"
    );
    assert_eq!(after, before, "a masked node still received an events POST");
}

#[tokio::test]
async fn gate_r4_executor_grant_withdrawal_ends_the_view() {
    const FIRST: &str = "gate-r4 row before grant withdrawal";
    let denied = br#"{"forwarded":true,"reply":{"status":"error","code":"grant_denied"}}"#.to_vec();
    let mut g = gate_r4_setup(&[gate_page(1, FIRST, false), denied], false, true).await;
    let frames = gate_collect(&mut g.ws, LIMIT).await;
    let gap = frames
        .iter()
        .find(|f| f.contains("\"type\":\"gap\""))
        .expect("view did not end on grant withdrawal");
    assert!(
        gap.contains("scope_changed") && !gap.contains(FIRST),
        "{gap}"
    );
}

#[tokio::test]
async fn gate_r4_disabled_live_view_does_not_post() {
    let mut g = gate_r4_setup(&[gate_page(1, "disabled node", false)], false, false).await;
    let refusal = tokio::time::timeout(LIMIT, async {
        loop {
            if let Message::Text(text) = g.ws.next().await.unwrap().unwrap() {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["re"] == 2 {
                    return value;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(refusal["code"], "not_found_or_denied");
    assert_eq!(gate_executor_calls(&g.source), 0);
}

#[tokio::test]
async fn gate_r4_remote_paces_even_when_more_pages_are_waiting() {
    let pages = [
        gate_page(1, "r4 backlog first page", true),
        gate_page(2, "r4 backlog second page", false),
    ];
    let g = gate_r4_setup(&pages, false, true).await;
    tokio::time::timeout(LIMIT, g.source.wait_for_requests(2))
        .await
        .expect("collector did not fetch the second page");
    let starts = g.source.starts.lock().unwrap();
    assert!(
        starts[1].duration_since(starts[0]) >= Duration::from_millis(1900),
        "remote catch-up burst exceeded one page per two seconds"
    );
}

#[tokio::test]
async fn gate_r4_stop_reaches_node_while_events_page_is_in_flight() {
    let g = gate_r4_setup(&[gate_page(1, "held page", false)], true, true).await;
    tokio::time::timeout(LIMIT, g.source.wait_for_requests(1))
        .await
        .expect("remote Events page did not reach the node");

    let stop = json!({
        "actor": {"iss":"https://issuer.fixture","sub":"subject-1","class":"owner","grant":"execute"},
        "call": {"request":{
            "version":1,"request_id":"stop-during-events",
            "target":{"kind":"execution","session_id":"session-r4","generation":1},
            "verb":"stop","args":{},"deadline":null
        }}
    });
    let effect = g.client.executor_effect(&g.node, &stop, || true);
    tokio::pin!(effect);
    tokio::select! {
        result = &mut effect => panic!("Stop returned before forwarding: {result:?}"),
        forwarded = tokio::time::timeout(Duration::from_secs(2), g.source.wait_for_requests(2)) => {
            forwarded.expect("Stop never reached the node while Events was held");
        }
    }
    g.source.hold.store(false, Ordering::SeqCst);
    assert!(effect.await.is_ok());
    assert_eq!(gate_executor_calls(&g.source), 2);
}

const APPROVAL_ID: &str = "approval-1";
const OPERATION_DIGEST: &str = "278cc0124896a12fed2a3d10f75917d7322a1694e1de39a5d128faebeb2a83dc";

async fn line(stream: &mut BufReader<tokio::net::UnixStream>) -> String {
    let mut line = String::new();
    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    line
}

async fn reply(stream: &mut BufReader<tokio::net::UnixStream>, reply: &Value) {
    stream
        .get_mut()
        .write_all(format!("{reply}\n").as_bytes())
        .await
        .unwrap();
}

fn approval_sockets(
    fed: &crate::fed::FedState,
) -> (
    tempfile::TempDir,
    tokio::net::UnixListener,
    tokio::net::UnixListener,
) {
    let root = private_tempdir();
    let root_dir = root.path().canonicalize().unwrap();
    let socket = root_dir.join("lifecycle.sock");
    let approval = root_dir.join("approval.sock");
    let credential_file = root_dir.join("proof");
    let lifecycle = tokio::net::UnixListener::bind(&socket).unwrap();
    let approvals = tokio::net::UnixListener::bind(&approval).unwrap();
    std::fs::write(&credential_file, APPROVAL_PROOF).unwrap();
    for file in [&socket, &approval, &credential_file] {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    crate::executor_forward::install(
        &fed.db,
        crate::executor_forward::Config {
            approval: Some(crate::executor_forward::ApprovalConfig {
                socket: approval,
                credential_file,
            }),
            socket,
            read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );
    (root, lifecycle, approvals)
}

#[tokio::test]
async fn r3c_remote_approval_over_mutual_tls_uses_only_the_node_proof() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let forwarding =
        ForwardingFixture::start(&directory, &["observe", "executor_observe", "approve"]).await;
    let ForwardingFixture {
        node,
        peer,
        fed,
        net,
        ..
    } = &forwarding;
    let remote: RemoteExecutorConfig = serde_json::from_value(json!({
        "node":node,"observe":true,"commands":["decide"],
        "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}
    }))
    .unwrap();
    remote.validate(true).expect("remote Decide configuration");

    let settings = serde_json::from_value(json!({
        "public_origin":"https://collector.example","issuer":oidc.issuer(),"client_id":"web-client",
        "redirect_uri":"https://collector.example/login/callback","allowlist":["alice@example.org"],
        "native_client_id":"tui-client","remote_executors":[remote],
        "grants":[{
            "name":"reviewer","match":{"email":"reviewer@example.test"},"preset":"approver",
            "scope":[{"kind":"node","node":node}],"expires_at":"never"
        }]
    }))
    .unwrap();
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(net.clone());
    let collector = Fixture::command_fixture(issuer.clone()).await;
    let reviewer = authority
        .login_with_grants(
            &crate::enroll_ca::VerifiedClaims {
                provider: oidc.issuer(),
                iss: oidc.issuer(),
                sub: "scoped-reviewer".into(),
                email: Some("reviewer@example.test".into()),
                email_verified: true,
                hd: None,
                groups: Vec::new(),
                display_name: None,
                preferred_username: None,
            },
            &oidc.issuer(),
            None,
            None,
            &[],
            None,
        )
        .unwrap();

    let (_root, lifecycle, approvals) = approval_sockets(fed);
    let approvals = Arc::new(approvals);
    let expires_at = crate::storage::now_epoch_secs() + 120;
    let list = tokio::spawn(async move {
        let (stream, _) = lifecycle.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let envelope: Value = serde_json::from_str(&line(&mut stream).await).unwrap();
        let request = &envelope["request"];
        assert_eq!(request["verb"], "list");
        let mut result: Value = serde_json::from_str(include_str!(
            "../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();
        result["request_id"] = request["request_id"].clone();
        result["receipt"]["request_id"] = request["request_id"].clone();
        let now = json!(crate::storage::now_epoch_secs());
        result["list"]["observed_at"] = now.clone();
        let status = &mut result["list"]["sessions"][0]["status"];
        status["observed_at"] = now;
        status["turn_id"] = json!("turn-1");
        status["attention"]["state"] = json!("awaiting_approval");
        status["attention"]["pending_approval"] = json!({
            "tool_label":"execute","expires_at":expires_at,"approval_ref":APPROVAL_ID
        });
        reply(&mut stream, &json!({"status":"ok","result":result})).await;
    });
    let actor = format!("remote:{peer}/{}#{OWNER_SUBJECT}", oidc.issuer());
    let carrier = json!({
        "kind":"mission_control","issuer":peer,"subject":format!("{}#{OWNER_SUBJECT}", oidc.issuer()),
        "actor":actor
    });
    let review_carrier = carrier.clone();
    let stale = Arc::new(AtomicBool::new(false));
    let task_stale = stale.clone();
    let task_approvals = approvals.clone();
    let node_local = tokio::spawn(async move {
        for _ in 0..5 {
            let (stream, _) = task_approvals.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            assert_eq!(line(&mut stream).await.trim_end(), APPROVAL_PROOF);
            let pending: Value = serde_json::from_str(&line(&mut stream).await).unwrap();
            assert_eq!(
                pending,
                json!({"operation":"approval_review","session_id":"session-1","generation":1,
                    "approval_id":APPROVAL_ID,"carrier":review_carrier})
            );
            let digest = if task_stale.load(Ordering::Acquire) {
                "378cc0124896a12fed2a3d10f75917d7322a1694e1de39a5d128faebeb2a83dc"
            } else {
                OPERATION_DIGEST
            };
            reply(
                &mut stream,
                &json!({"status":"ok","result":{
                    "approval_id":APPROVAL_ID,
                    "binding":{"identity":{"session_id":"session-1","generation":1}},
                    "turn_id":"turn-1","operation_digest":digest,"policy_revision":7,
                    "expires_at":expires_at,
                    "options":[{"option_id":"once","kind":"allow_once"},
                               {"option_id":"always","kind":"allow_always"}],
                    "raw":{"toolCall":{"kind":"execute","rawInput":APPROVAL_PROOF}}
                }}),
            )
            .await;
        }
        let (stream, _) = task_approvals.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        assert_eq!(line(&mut stream).await.trim_end(), APPROVAL_PROOF);
        let call: Value = serde_json::from_str(&line(&mut stream).await).unwrap();
        let request = &call["request"];
        assert_eq!(request["verb"], "approve");
        let mut result: Value = serde_json::from_str(include_str!(
            "../tests/vectors/executor-lifecycle/v1/stop_admitted_reply.json"
        ))
        .unwrap();
        result["result"]["request_id"] = request["request_id"].clone();
        result["result"]["receipt"]["request_id"] = request["request_id"].clone();
        result["result"]["receipt"]["target"] = request["target"].clone();
        result["result"]["receipt"]["authorization"]["policy_revision"] = json!("7");
        result["result"]["decision"] = request["args"].clone();
        reply(&mut stream, &result).await;
        call
    });

    let mut poller = ExecutorPoller::new(node.clone(), std::path::PathBuf::new());
    let mut view = net
        .poll_remote_executor(&mut poller, &remote, chrono::Utc::now().timestamp_millis())
        .await
        .unwrap();
    assert_eq!(
        view.available,
        crate::mission_control::executor_wire::ExecutorAvailability::Ok
    );
    issuer.observe_executor(&mut view);
    tokio::time::timeout(LIMIT, list).await.unwrap().unwrap();

    let review_probe = json!({
        "actor":{"iss":oidc.issuer(),"sub":OWNER_SUBJECT,"class":"owner","grant":"approve"},
        "call":{"request":{"version":1,"verb":"approval_review","request_id":"peer-review-probe",
            "target":{"kind":"execution","session_id":"session-1","generation":1},
            "args":{"approval_id":APPROVAL_ID}}}
    });
    let wire = net.executor_call(node, &review_probe).await.unwrap();
    assert!(!std::str::from_utf8(&wire).unwrap().contains(APPROVAL_PROOF));
    assert_eq!(
        serde_json::from_slice::<Value>(&wire).unwrap(),
        json!({
            "forwarded":true,"reply":{"status":"ok","result":{
                "approval_id":APPROVAL_ID,"session_id":"session-1","generation":1,"turn_id":"turn-1",
                "operation_digest":OPERATION_DIGEST,"expires_at":expires_at,"tool_label":"execute",
                "allow_once_option_id":"once","reject_once_option_id":null
            }}
        })
    );

    let mut reviewer_ws = browser(&collector, &reviewer.handle, false).await;
    let mut owner_ws = browser(&collector, &owner.handle, true).await;
    let requested_at = chrono::Utc::now().timestamp_millis();
    let prepare = |id: &str| {
        json!({
            "v":1,"type":"prepare","request_id":id,"requested_at":requested_at,
            "verb":"decide","target":{"node":node,"selector":{"kind":"execution","session_id":"session-1","generation":1}},
            "params":{"approval_ref":APPROVAL_ID,"decision":"approve","tool_label":"execute","expires_at":expires_at}
        })
    };
    let review_id = format!("{:032x}", 21);
    let controls = crate::observe_fed::test_hooks::controls(fed);
    controls.before_handshake.arm(1);
    let refused = tokio::select! {
        () = controls.before_handshake.wait_for(1) => panic!("reviewer reached the peer"),
        refused = exchange(&mut reviewer_ws, 2, prepare(&review_id)) => refused,
    };
    controls.before_handshake.release();
    assert_eq!(refused["type"], "error", "{refused}");

    for (seq, index, outcome) in [(2, 22, "refused"), (4, 23, "admitted")] {
        let id = format!("{index:032x}");
        let prepared = exchange(&mut owner_ws, seq, prepare(&id)).await;
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        stale.store(outcome == "refused", Ordering::Release);
        let receipt = exchange(&mut owner_ws, seq + 1, json!({
            "v":1,"type":"commit","request_id":id,"intent":prepared["intent"],"digest":prepared["digest"]
        })).await;
        let receipt = settle_approval(&mut owner_ws, seq * 100, &id, receipt).await;
        assert_eq!(receipt["outcome"], outcome, "{receipt}");
        stale.store(false, Ordering::Release);
    }
    let call = tokio::time::timeout(LIMIT, node_local)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call["carrier"], carrier);
    assert_eq!(
        call["request"]["target"],
        json!({
            "kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-1"
        })
    );
    assert_eq!(
        call["request"]["args"],
        json!({
            "approval_id":APPROVAL_ID,"operation_digest":OPERATION_DIGEST,"policy_revision":"7",
            "expires_at":expires_at,"option_id":"once","decision":"allow_once"
        })
    );
    assert_eq!(call["confirmation"]["confirmed_at"], requested_at / 1_000);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), approvals.accept())
            .await
            .is_err()
    );

    let approved_id = format!("{:032x}", 23);
    let audit = authority.audit_records().unwrap();
    let row = audit
        .iter()
        .find(|row| {
            row.action == "remote_executor_outcome"
                && row.request_id.as_deref() == Some(approved_id.as_str())
        })
        .unwrap();
    assert_eq!(row.outcome.as_deref(), Some("admitted"));
    assert_eq!(
        row.principal.as_deref(),
        Some(owner.record.principal.as_str())
    );
    assert_eq!(
        row.executor_request_id.as_deref(),
        call["request"]["request_id"].as_str()
    );
    assert!(!format!("{audit:?}").contains(APPROVAL_PROOF));

    let db = fed.db.lock().unwrap();
    let mut rows = db.prepare("SELECT json_object(
            'class',class,'peer',peer,'actor',actor,'verb',verb,'target_digest',target_digest,
            'request_id',request_id,'request_digest',request_digest,'phase',phase,'outcome',outcome,'reason',reason)
        FROM executor_forward_audit ORDER BY seq").unwrap();
    let node_audit = rows
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(node_audit.iter().all(|row| !row.contains(APPROVAL_PROOF)));
    let node_audit: Vec<Value> = node_audit
        .iter()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect();
    let approvals: Vec<_> = node_audit
        .iter()
        .filter(|row| row["verb"] == "approve" && row["phase"] == "outcome")
        .collect();
    assert_eq!(approvals.len(), 2);
    assert_eq!(approvals[0]["outcome"], "refused");
    assert_eq!(approvals[0]["reason"], "approval_stale");
    assert_eq!(approvals[1]["outcome"], "forwarded");
    assert_eq!(approvals[1]["actor"], actor);
    let request_id = &call["request"]["request_id"];
    let request = json!({
        "version":1,"request_id":request_id,"verb":"approve","target":call["request"]["target"],
        "args":{"approval_id":APPROVAL_ID,"operation_digest":OPERATION_DIGEST,"option_id":"once"}
    });
    use sha2::{Digest, Sha256};
    let digest = |request: &Value| hex::encode(Sha256::digest(request.to_string()));
    assert_eq!(approvals[1]["request_id"], *request_id);
    assert_eq!(approvals[1]["request_digest"], digest(&request));

    let reviews: Vec<_> = node_audit
        .iter()
        .filter(|row| row["verb"] == "approval_review" && row["phase"] == "outcome")
        .collect();
    assert_eq!(reviews.len(), 3);
    for row in reviews {
        let mut request = review_probe["call"]["request"].clone();
        request["request_id"] = row["request_id"].clone();
        assert_eq!(row["actor"], actor);
        assert_eq!(row["request_digest"], digest(&request));
        assert_eq!(row["outcome"], "forwarded");
    }
}

async fn settle_approval(
    ws: &mut BrowserSocket,
    mut seq: u32,
    id: &str,
    mut receipt: Value,
) -> Value {
    tokio::time::timeout(LIMIT, async {
        while receipt["outcome"] == "effect_unknown" {
            tokio::time::sleep(Duration::from_millis(10)).await;
            receipt = exchange(ws, seq, json!({"v":1,"type":"lookup","request_id":id})).await;
            seq += 1;
        }
        receipt
    })
    .await
    .expect("approval effect never settled")
}

struct RemoteApprovalFixture {
    forwarding: ForwardingFixture,
    authority: Arc<crate::mission_control::authority::Authority>,
    issuer: Arc<crate::mission_control::Issuer>,
    browser: BrowserSocket,
    expires_at: i64,
    native_decisions: tokio::sync::mpsc::UnboundedReceiver<Value>,
    socket_task: tokio::task::JoinHandle<()>,
    browser_record: String,
    _collector: Fixture,
    _directory: tempfile::TempDir,
    _node_directory: tempfile::TempDir,
    _lifecycle: tokio::net::UnixListener,
}

impl Drop for RemoteApprovalFixture {
    fn drop(&mut self) {
        self.socket_task.abort();
    }
}

struct HumanFixture {
    subject: &'static str,
    opted_in: bool,
    in_scope: bool,
    preset: &'static str,
    session_endpoint: Option<&'static str>,
}

impl RemoteApprovalFixture {
    async fn start(reject_once: bool, cut_decision_reply: bool) -> Self {
        Self::start_with_human(reject_once, cut_decision_reply, None).await
    }

    async fn start_with_human(
        reject_once: bool,
        cut_decision_reply: bool,
        named: Option<HumanFixture>,
    ) -> Self {
        let directory = private_tempdir();
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let forwarding =
            ForwardingFixture::start(&directory, &["observe", "executor_observe", "approve"]).await;
        let ForwardingFixture {
            node,
            peer,
            fed,
            net,
            ..
        } = &forwarding;
        let mut settings = json!({
            "public_origin":"https://collector.example", "issuer":oidc.issuer(), "client_id":"web-client",
            "redirect_uri":"https://collector.example/login/callback", "allowlist":["alice@example.org"],
            "native_client_id":"tui-client"
        });
        let identity = |subject: &str| json!({"iss":oidc.issuer(),"sub":subject});
        let approve_identities = match &named {
            Some(fixture) if fixture.opted_in => vec![identity(fixture.subject)],
            Some(fixture) => vec![
                identity("unrelated-subject"),
                json!({"iss":"https://other-issuer.example","sub":fixture.subject}),
            ],
            None => vec![],
        };
        settings["remote_executors"] = json!([{
            "node":node,"observe":true,"commands":["decide"],
            "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT},
            "approve_identities":approve_identities
        }]);
        if let Some(fixture) = &named {
            let scope = if let Some(prefix) = fixture.session_endpoint {
                json!({"kind":"session","node":node,"endpoint":format!("{prefix}@{node}")})
            } else if fixture.in_scope {
                json!({"kind":"node","node":node})
            } else {
                json!({"kind":"session","node":node,"endpoint":format!("outside@{node}")})
            };
            settings["grants"] = json!([{
                "name":"named-approver", "match":{"subject":identity(fixture.subject)},
                "preset":fixture.preset, "expires_at":"never",
                "scope":[scope]
            }]);
        }
        let settings = serde_json::from_value(settings).unwrap();
        let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
            &oidc,
            &directory,
            settings,
            node,
            OWNER_SUBJECT,
        )
        .await;
        let chosen = named
            .as_ref()
            .map(|fixture| {
                authority
                    .login_with_grants(
                        &crate::enroll_ca::VerifiedClaims {
                            provider: oidc.issuer(),
                            iss: oidc.issuer(),
                            sub: fixture.subject.into(),
                            email: None,
                            email_verified: false,
                            hd: None,
                            groups: vec![],
                            display_name: None,
                            preferred_username: None,
                        },
                        &oidc.issuer(),
                        None,
                        None,
                        &[],
                        None,
                    )
                    .unwrap()
            })
            .unwrap_or(owner);
        let actor_subject = named
            .as_ref()
            .map_or(OWNER_SUBJECT, |fixture| fixture.subject);
        issuer.set_remote_executor_client(net.clone());
        let collector = Fixture::command_fixture(issuer.clone()).await;
        let (node_directory, lifecycle, approvals) = approval_sockets(fed);
        let expires_at = crate::storage::now_epoch_secs() + 120;
        let carrier = json!({
            "kind":"mission_control","issuer":peer,"subject":format!("{}#{actor_subject}", oidc.issuer()),
            "actor":format!("remote:{peer}/{}#{actor_subject}", oidc.issuer())
        });
        let (decisions, native_decisions) = tokio::sync::mpsc::unbounded_channel();
        let socket_task = tokio::spawn(async move {
            loop {
                let (stream, _) = approvals.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                assert_eq!(line(&mut stream).await.trim_end(), APPROVAL_PROOF);
                let body: Value = serde_json::from_str(&line(&mut stream).await).unwrap();
                if body["operation"] == "approval_review" {
                    assert_eq!(
                        body,
                        json!({
                            "operation":"approval_review","session_id":"session-1","generation":1,
                            "approval_id":APPROVAL_ID,"carrier":carrier
                        })
                    );
                    let mut options = vec![json!({"option_id":"once","kind":"allow_once"})];
                    if reject_once {
                        options.push(json!({"option_id":"no","kind":"reject_once"}));
                    }
                    reply(&mut stream, &json!({"status":"ok","result":{
                        "approval_id":APPROVAL_ID,
                        "binding":{"identity":{"session_id":"session-1","generation":1}},
                        "turn_id":"turn-1","operation_digest":OPERATION_DIGEST,"policy_revision":7,
                        "expires_at":expires_at,"options":options,"raw":{"toolCall":{"kind":"execute"}}
                    }})).await;
                    continue;
                }

                let request = &body["request"];
                assert_eq!(request["verb"], "approve");
                assert_eq!(body["carrier"], carrier);
                decisions.send(body.clone()).unwrap();
                if !cut_decision_reply {
                    let mut result: Value = serde_json::from_str(include_str!(
                        "../tests/vectors/executor-lifecycle/v1/stop_admitted_reply.json"
                    ))
                    .unwrap();
                    result["result"]["request_id"] = request["request_id"].clone();
                    result["result"]["receipt"]["request_id"] = request["request_id"].clone();
                    result["result"]["receipt"]["target"] = request["target"].clone();
                    result["result"]["receipt"]["authorization"]["policy_revision"] = json!("7");
                    result["result"]["decision"] = request["args"].clone();
                    reply(&mut stream, &result).await;
                }
            }
        });
        if named
            .as_ref()
            .is_some_and(|fixture| fixture.session_endpoint.is_some())
        {
            let mut view = gate548_view(node);
            issuer.observe_executor(&mut view);
        }
        let browser = browser(
            &collector,
            &chosen.handle,
            named.as_ref().is_none_or(|fixture| {
                fixture.opted_in
                    && fixture.in_scope
                    && fixture.preset == "approver"
                    && fixture.session_endpoint.is_none()
            }),
        )
        .await;
        Self {
            forwarding,
            authority,
            issuer,
            browser,
            expires_at,
            native_decisions,
            socket_task,
            browser_record: chosen.record.record_id,
            _collector: collector,
            _directory: directory,
            _node_directory: node_directory,
            _lifecycle: lifecycle,
        }
    }

    async fn prepare_reply(&mut self, id: &str, decision: &str) -> Value {
        exchange(&mut self.browser, 2, json!({
            "v":1,"type":"prepare","request_id":id,"requested_at":chrono::Utc::now().timestamp_millis(),
            "verb":"decide","target":{"node":self.forwarding.node,"selector":{"kind":"execution","session_id":"session-1","generation":1}},
            "params":{"approval_ref":APPROVAL_ID,"decision":decision,"tool_label":"execute","expires_at":self.expires_at}
        })).await
    }

    async fn prepare(&mut self, id: &str, decision: &str) -> Value {
        let prepared = self.prepare_reply(id, decision).await;
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        json!({"v":1,"type":"commit","request_id":id,"intent":prepared["intent"],"digest":prepared["digest"]})
    }

    async fn outcome(&self, id: &str) -> crate::mission_control::authority::Audit {
        tokio::time::timeout(LIMIT, async {
            loop {
                if let Some(row) = self
                    .authority
                    .audit_records()
                    .unwrap()
                    .into_iter()
                    .find(|row| {
                        row.action == "remote_executor_outcome"
                            && row.request_id.as_deref() == Some(id)
                    })
                {
                    return row;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("remote decision did not settle")
    }

    fn node_decisions(&self) -> Vec<(String, Option<String>)> {
        let db = self.forwarding.fed.db.lock().unwrap();
        let mut query = db
            .prepare(
                "SELECT phase, outcome FROM executor_forward_audit
            WHERE verb='approve' ORDER BY seq",
            )
            .unwrap();
        query
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    async fn native_decision(&mut self) -> Value {
        tokio::time::timeout(LIMIT, self.native_decisions.recv())
            .await
            .expect("native decision did not arrive")
            .unwrap()
    }

    async fn assert_no_more_native_decisions(&mut self) {
        assert!(
            tokio::time::timeout(Duration::from_millis(150), self.native_decisions.recv())
                .await
                .is_err(),
            "unexpected native decision or stopped approval fixture"
        );
    }
}

async fn check_remote_deny(reject_once: bool, option_id: &str) {
    let mut fixture = RemoteApprovalFixture::start(reject_once, false).await;
    let id = "00000000000000000000000000000031";
    let commit = fixture.prepare(id, "deny").await;
    let receipt = exchange(&mut fixture.browser, 3, commit).await;
    let receipt = settle_approval(&mut fixture.browser, 10, id, receipt).await;
    assert_eq!(receipt["outcome"], "admitted", "{receipt}");
    let call = fixture.native_decision().await;
    assert_eq!(
        call["request"]["args"],
        json!({
            "approval_id":APPROVAL_ID,"operation_digest":OPERATION_DIGEST,"policy_revision":"7",
            "expires_at":fixture.expires_at,"option_id":option_id,"decision":"deny"
        })
    );
    fixture.assert_no_more_native_decisions().await;
}

#[tokio::test]
async fn r3c_gate_remote_deny_uses_reject_once_when_offered() {
    check_remote_deny(true, "no").await;
}

#[tokio::test]
async fn r3c_gate_remote_deny_cancels_without_reject_once() {
    check_remote_deny(false, "@cancel").await;
}

#[tokio::test]
async fn r3c_gate_owner_revoked_before_first_write_never_reaches_node() {
    let mut fixture = RemoteApprovalFixture::start(false, false).await;
    let id = "00000000000000000000000000000032";
    let commit = fixture.prepare(id, "approve").await;
    let controls = crate::observe_fed::test_hooks::controls(&fixture.forwarding.fed);
    controls.before_handshake.arm(1);
    let receipt = exchange(&mut fixture.browser, 3, commit).await;
    assert_eq!(receipt["outcome"], "effect_unknown", "{receipt}");
    tokio::time::timeout(LIMIT, controls.before_handshake.wait_for(1))
        .await
        .expect("effect did not reach the TLS handshake");
    fixture.authority.revoke(&fixture.browser_record).unwrap();
    controls.before_handshake.release();

    let row = fixture.outcome(id).await;
    assert_eq!(row.outcome.as_deref(), Some("refused"), "{row:?}");
    assert_eq!(row.code.as_deref(), Some("denied"));
    assert!(
        fixture.node_decisions().is_empty(),
        "revoked owner's request reached the node route"
    );
    fixture.assert_no_more_native_decisions().await;
}

#[tokio::test]
async fn r3c_gate_missing_native_reply_remains_unknown_without_redrive() {
    let mut fixture = RemoteApprovalFixture::start(false, true).await;
    let id = "00000000000000000000000000000033";
    let commit = fixture.prepare(id, "approve").await;
    let receipt = exchange(&mut fixture.browser, 3, commit.clone()).await;
    let decision = fixture.native_decision().await;
    let row = fixture.outcome(id).await;
    assert_eq!(row.outcome.as_deref(), Some("effect_unknown"), "{row:?}");
    assert_eq!(
        row.executor_request_id.as_deref(),
        decision["request"]["request_id"].as_str()
    );
    let lookup = json!({"v":1,"type":"lookup","request_id":id});
    let settled = exchange(&mut fixture.browser, 4, lookup.clone()).await;
    fixture.issuer.recover_commands().unwrap();
    let retried = exchange(&mut fixture.browser, 5, commit).await;
    let recovered = exchange(&mut fixture.browser, 6, lookup).await;
    for current in [&settled, &retried, &recovered] {
        assert_eq!(current["outcome"], "effect_unknown", "{current}");
        assert_eq!(current["receipt_id"], receipt["receipt_id"], "{current}");
    }
    fixture.assert_no_more_native_decisions().await;
    assert_eq!(
        fixture.node_decisions(),
        [
            ("intent".into(), None),
            ("outcome".into(), Some("effect_unknown".into())),
        ]
    );
}

async fn browser_socket(collector: &Fixture, handle: &str) -> BrowserSocket {
    let mut request = format!(
        "{}/v1/mission-control/session",
        collector.url.replace("http://", "ws://")
    )
    .into_client_request()
    .unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    request.headers_mut().insert(
        "cookie",
        format!("__Host-mc_session={}", handle).parse().unwrap(),
    );
    request
        .headers_mut()
        .insert("origin", "https://collector.example".parse().unwrap());
    let (ws, _) = tokio::time::timeout(LIMIT, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    ws
}

#[tokio::test]
async fn r5_owner_reads_one_remote_pane_over_mutual_tls_without_retention() {
    const CANARY: &str = "synthetic-pane-fixture-6f2d";
    let node_dir = private_tempdir();
    let database = node_dir.path().join("xmsg.db");
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let forwarding = ForwardingFixture::start_with_database(
        &node_dir,
        &["observe", "pane", "executor_observe"],
        Some(&database),
    )
    .await;
    let ForwardingFixture {
        fed,
        net,
        peer,
        node,
        ..
    } = &forwarding;
    let socket_path = node_dir
        .path()
        .canonicalize()
        .unwrap()
        .join("lifecycle.sock");
    let executor = tokio::net::UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    crate::executor_forward::install(
        &fed.db,
        crate::executor_forward::Config {
            approval: None,
            socket: socket_path,
            read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );

    let capture = json!({
        "v":1,"type":"pane_view","node":node,"session_id":"fixture-pane","generation":4
    });
    let greeting = json!({"v":1,"type":"hello","protocol":1,"capabilities":["pane_view"]});
    let settings = |pane: bool| {
        let mut remote = json!({
            "node":node,"observe":true,
            "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}
        });
        if pane {
            remote["pane"] = json!(true);
        }
        serde_json::from_value::<crate::mission_control::Config>(json!({
            "public_origin":"https://collector.example",
            "issuer":oidc.issuer(),
            "client_id":"web-client",
            "native_client_id":"tui-client",
            "redirect_uri":"https://collector.example/login/callback",
            "allowlist":["alice@example.org"],
            "viewer_allowlist":[{
                "email":"viewer@example.org",
                "scope":[{"kind":"node","node":node}],
                "expires_at":crate::storage::now_epoch_secs() + 300
            }],
            "remote_executors":[remote]
        }))
        .unwrap()
    };

    let disabled_dir = private_tempdir();
    let (issuer, _, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &disabled_dir,
        settings(false),
        node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(net.clone());
    let disabled = Fixture::command_fixture(issuer).await;
    let mut ws = browser_socket(&disabled, &owner.handle).await;
    let hello = exchange(&mut ws, 1, greeting.clone()).await;
    assert_eq!(hello["capabilities"], json!([]), "{hello}");
    let denied = exchange(&mut ws, 2, capture.clone()).await;
    assert_eq!(denied["code"], "not_found_or_denied", "{denied}");

    let settings = settings(true);
    settings.remote_executors[0].validate(true).unwrap();
    let collector_dir = private_tempdir();
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &collector_dir,
        settings,
        node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(net.clone());
    let collector = Fixture::command_fixture(issuer).await;
    let viewer = authority
        .login_verified(
            &crate::enroll_ca::VerifiedClaims {
                provider: oidc.issuer(),
                iss: oidc.issuer(),
                sub: "viewer-subject".into(),
                email: Some("viewer@example.org".into()),
                email_verified: true,
                hd: None,
                groups: vec![],
                display_name: None,
                preferred_username: None,
            },
            &oidc.issuer(),
            None,
            None,
        )
        .unwrap();
    let shell = reqwest::Client::new()
        .get(format!("{}/", collector.url))
        .header("cookie", format!("__Host-mc_session={}", viewer.handle))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(shell.status(), reqwest::StatusCode::OK);
    let shell = shell.text().await.unwrap();
    assert!(shell.contains("data-viewer=\"true\""));
    assert!(!shell.contains("data-public-override-owner"));
    let mut ws = browser_socket(&collector, &viewer.handle).await;
    let hello = exchange(&mut ws, 1, greeting.clone()).await;
    assert_eq!(hello["capabilities"], json!([]), "{hello}");
    let denied = exchange(&mut ws, 2, capture.clone()).await;
    assert_eq!(denied["code"], "forbidden", "{denied}");
    assert!(
        tokio::time::timeout(Duration::from_millis(150), executor.accept())
            .await
            .is_err(),
        "disabled pane or viewer reached the executor"
    );

    let mut ws = browser_socket(&collector, &owner.handle).await;
    let hello = exchange(&mut ws, 1, greeting).await;
    assert_eq!(hello["capabilities"], json!(["pane_view"]), "{hello}");
    let earliest = chrono::Utc::now().timestamp_millis();
    let serve_pane = async {
        let (stream, _) = executor.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let reply = json!({"status":"ok","result":{"text":CANARY,"truncated":false}});
        stream
            .get_mut()
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    };
    let (response, request) = tokio::join!(
        exchange(&mut ws, 2, capture),
        tokio::time::timeout(LIMIT, serve_pane)
    );
    assert_eq!(
        response,
        json!({"v":1,"type":"pane_view","re":2,"node":node,
            "session_id":"fixture-pane","generation":4,"text":CANARY,"truncated":false})
    );
    let request = request.expect("node did not contact the executor");
    let actor = format!("remote:{peer}/{}#{OWNER_SUBJECT}", oidc.issuer());
    let request_id = request["request_id"].as_str().unwrap();
    assert!(!request_id.is_empty());
    let requested_at = request["remote"]["requested_at"].as_i64().unwrap();
    assert!((earliest..=chrono::Utc::now().timestamp_millis()).contains(&requested_at));
    assert_eq!(
        request,
        json!({"pane_view":{"session_id":"fixture-pane","generation":4},
            "remote":{"principal":actor,"peer":peer,"requested_at":requested_at},
            "request_id":request_id})
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), executor.accept())
            .await
            .is_err(),
        "one pane request made multiple executor connections"
    );

    let db = fed.db.lock().unwrap();
    let mut statement = db
        .prepare(
            "SELECT phase,outcome,peer,actor,request_id,target_digest,request_digest
         FROM executor_forward_audit WHERE class='read' AND verb='pane' ORDER BY seq",
        )
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    let mut digests = Vec::new();
    for (phase, outcome) in [("intent", None), ("outcome", Some("forwarded"))] {
        let row = rows.next().unwrap().unwrap();
        assert_eq!(row.get::<_, String>(0).unwrap(), phase);
        assert_eq!(row.get::<_, Option<String>>(1).unwrap().as_deref(), outcome);
        assert_eq!(row.get::<_, String>(2).unwrap(), *peer);
        assert_eq!(row.get::<_, String>(3).unwrap(), actor);
        assert_eq!(row.get::<_, String>(4).unwrap(), request_id);
        digests.push((
            row.get::<_, String>(5).unwrap(),
            row.get::<_, String>(6).unwrap(),
        ));
    }
    assert!(rows.next().unwrap().is_none());
    assert!(!digests[0].0.is_empty() && !digests[0].1.is_empty());
    assert_eq!(digests[0], digests[1]);

    fn contains(file: &std::path::Path, needle: &[u8]) -> bool {
        let kind = std::fs::symlink_metadata(file).unwrap().file_type();
        if kind.is_dir() {
            std::fs::read_dir(file)
                .unwrap()
                .any(|entry| contains(&entry.unwrap().path(), needle))
        } else {
            kind.is_file()
                && std::fs::read(file)
                    .unwrap()
                    .windows(needle.len())
                    .any(|window| window == needle)
        }
    }
    let control = private_tempdir();
    std::fs::write(control.path().join("planted-control"), CANARY).unwrap();
    assert!(contains(control.path(), CANARY.as_bytes()));
    assert!(database.is_file());
    assert!(collector_dir.path().join("authority.sqlite").is_file());
    for source in [
        node_dir.path(),
        disabled_dir.path(),
        collector_dir.path(),
        collector.files_path(),
    ] {
        assert!(
            !contains(source, CANARY.as_bytes()),
            "pane bytes persisted: {source:?}"
        );
    }
}

#[tokio::test]
async fn remote_pane_release_rechecks_authority_and_requires_audit() {
    let canary = format!(
        "gate-r5-{}",
        ulid::Ulid::new().to_string().to_ascii_lowercase()
    );
    let node_dir = private_tempdir();
    let database = node_dir.path().join("xmsg.db");
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let forwarding = ForwardingFixture::start_with_database(
        &node_dir,
        &["observe", "pane", "executor_observe"],
        Some(&database),
    )
    .await;
    let ForwardingFixture { fed, net, node, .. } = &forwarding;
    let node = node.clone();
    let socket_path = node_dir
        .path()
        .canonicalize()
        .unwrap()
        .join("lifecycle.sock");
    let executor = tokio::net::UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    crate::executor_forward::install(
        &fed.db,
        crate::executor_forward::Config {
            approval: None,
            socket: socket_path,
            read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );
    let settings: crate::mission_control::Config = serde_json::from_value(json!({
        "public_origin":"https://collector.example",
        "issuer":oidc.issuer(),
        "client_id":"web-client",
        "native_client_id":"tui-client",
        "redirect_uri":"https://collector.example/login/callback",
        "allowlist":["alice@example.org"],
        "remote_executors":[{"node":node,"observe":true,"pane":true,
            "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}}]
    }))
    .unwrap();
    let collector_dir = private_tempdir();
    let (issuer, authority, _owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &collector_dir,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(net.clone());
    let collector = Fixture::command_fixture(issuer).await;

    // The fake executor counts connections and, when armed, runs a hook before replying.
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    type BeforeReply = Box<dyn FnOnce() + Send>;
    let hook: Arc<std::sync::Mutex<Option<BeforeReply>>> = Arc::default();
    let (served, hooked, text) = (connections.clone(), hook.clone(), canary.clone());
    let executor_task = tokio::spawn(async move {
        loop {
            let (stream, _) = executor.accept().await.unwrap();
            served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if let Some(run) = hooked.lock().unwrap().take() {
                run();
            }
            let reply = json!({"status":"ok","result":{"text":text,"truncated":false}});
            let _ = stream
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await;
        }
    });
    let capture =
        json!({"v":1,"type":"pane_view","node":node,"session_id":"fixture-pane","generation":4});
    let greeting = json!({"v":1,"type":"hello","protocol":1,"capabilities":["pane_view"]});
    let count = || connections.load(std::sync::atomic::Ordering::SeqCst);
    let authority_db = collector_dir.path().join("authority.sqlite");
    let trigger = |action: &str, raise: &str| {
        rusqlite::Connection::open(&authority_db)
            .unwrap()
            .execute_batch(&format!(
                "DROP TRIGGER IF EXISTS gate_fault;
                 CREATE TRIGGER gate_fault BEFORE INSERT ON audit WHEN NEW.action='{action}'
                 BEGIN SELECT RAISE({raise}); END;"
            ))
            .unwrap();
    };
    let clear = || {
        rusqlite::Connection::open(&authority_db)
            .unwrap()
            .execute_batch("DROP TRIGGER IF EXISTS gate_fault;")
            .unwrap();
    };
    // A fresh owner record per case: the per-record 5 s budget never refuses a case.
    let login = |n: usize| {
        authority
            .login("alice@example.org", &oidc.issuer(), OWNER_SUBJECT, None)
            .unwrap_or_else(|e| panic!("login {n}: {e:?}"))
    };
    let mut cases = Vec::new();
    for (n, case) in [
        "control",
        "intent_ignore",
        "intent_abort",
        "complete_ignore",
        "complete_abort",
        "mask_mid_read",
        "revoke_mid_read",
        "stale_socket_revoked",
    ]
    .into_iter()
    .enumerate()
    {
        let owner = login(n);
        let mut ws = browser_socket(&collector, &owner.handle).await;
        let hello = exchange(&mut ws, 1, greeting.clone()).await;
        assert_eq!(
            hello["capabilities"],
            json!(["pane_view"]),
            "{case}: {hello}"
        );
        let before = count();
        match case {
            "intent_ignore" => trigger("pane_view_intent", "IGNORE"),
            "intent_abort" => trigger("pane_view_intent", "ABORT, 'gate'"),
            "complete_ignore" => trigger("pane_view_complete", "IGNORE"),
            "complete_abort" => trigger("pane_view_complete", "ABORT, 'gate'"),
            "mask_mid_read" => {
                let (authority, node) = (authority.clone(), node.clone());
                *hook.lock().unwrap() = Some(Box::new(move || {
                    authority.set_node_masked(&node, true).unwrap()
                }));
            }
            "revoke_mid_read" => {
                let (authority, id) = (authority.clone(), owner.record.record_id.clone());
                *hook.lock().unwrap() = Some(Box::new(move || authority.revoke(&id).unwrap()));
            }
            "stale_socket_revoked" => authority.revoke(&owner.record.record_id).unwrap(),
            _ => {}
        }
        let mut body = capture.clone();
        body["id"] = json!(2);
        ws.send(Message::Text(body.to_string().into()))
            .await
            .unwrap();
        let mut frames = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Ok(message)) = ws.next().await {
                match message {
                    Message::Text(text) => {
                        let done = serde_json::from_str::<Value>(&text).is_ok_and(|v| v["re"] == 2);
                        frames.push(text.to_string());
                        if done {
                            break;
                        }
                    }
                    Message::Close(frame) => {
                        frames.push(format!("<close {frame:?}>"));
                        break;
                    }
                    _ => {}
                }
            }
        })
        .await;
        clear();
        authority.set_node_masked(&node, false).unwrap();
        let leaked = frames.iter().any(|f| f.contains(&canary));
        let reached = count() - before;
        cases.push((case, leaked, reached));
    }
    executor_task.abort();
    let expected = [
        ("control", true, 1),
        ("intent_ignore", false, 0),
        ("intent_abort", false, 0),
        ("complete_ignore", false, 1),
        ("complete_abort", false, 1),
        ("mask_mid_read", false, 1),
        ("revoke_mid_read", false, 1),
        ("stale_socket_revoked", false, 0),
    ];
    assert_eq!(cases, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_mc_public_override_oracle_and_boundaries() {
    use crate::public_selection as ps;
    let directory = tempfile::tempdir().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
    let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
    let node = crate::node::node_name_from_pin(&server_pin).unwrap();
    let peer = crate::node::node_name_from_pin(&client_pin).unwrap();

    // Start with observe_public_overrides: false (N-7 default off).
    let peers_off = Arc::new(
        crate::fed::PeersMap::load_from_json(
            &json!({
                peer.clone(): {"address":"127.0.0.1:1","pin":client_pin,"allow":["observe"]}
            })
            .to_string(),
        )
        .unwrap(),
    );
    let mut fed = crate::executor_forward::tests::state(peers_off.clone());
    Arc::get_mut(&mut fed).unwrap().node_name = node.clone();
    let acceptor = crate::fed::make_tls_acceptor(
        &[server.cert.der().clone()],
        &server.signing_key.serialize_der(),
        peers_off,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task_fed = fed.clone();
    let server_task = tokio::spawn(async move {
        crate::fed::run_fed_listener_with_acceptor(listener, task_fed, acceptor)
            .await
            .unwrap();
    });

    let cert = directory.path().join("client.pem");
    let key = directory.path().join("client.key");
    std::fs::write(&cert, client.cert.pem()).unwrap();
    std::fs::write(&key, client.signing_key.serialize_pem()).unwrap();
    let net_config: Config = serde_json::from_value(json!({
        "client_cert": cert, "client_key": key,
        "sources": [
            {"node": node, "address": address, "pin": server_pin},
            {"node": "relayed.leaf", "outbound_only": true, "relay": {"hub": format!("sha256:{}", crate::fed::normalize_pin(&server_pin)), "leaf": "spiffe://fleet/ns/fleet/sa/leaf", "address": address}}
        ]
    }))
    .unwrap();
    let net = Arc::new(Client::new(&net_config).unwrap());

    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let settings = crate::mission_control::tests::config(&oidc.issuer());
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    let collector = Fixture::command_fixture(issuer.clone()).await;
    collector
        .command_read_hub()
        .set_harness_transcript_client(net);

    let owner_csrf = crate::mission_control::csrf(&owner.handle);
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let post =
        |cookie: Option<&str>, origin: Option<&str>, sec_fetch: Option<&str>, body: Value| {
            let mut req = http
                .post(format!("{}/public-override", collector.url))
                .json(&body);
            if let Some(c) = cookie {
                req = req.header("cookie", format!("__Host-mc_session={c}"));
            }
            if let Some(o) = origin {
                req = req.header("origin", o);
            }
            if let Some(s) = sec_fetch {
                req = req.header("sec-fetch-site", s);
            }
            req.send()
        };

    // Record one generation (s-1, g-1) outside cli_override_boundary.
    let pub_dir = directory.path().join("pub");
    let pub_clear = pub_dir.join("clear");
    std::fs::create_dir_all(&pub_clear).unwrap();
    let pub_dir = pub_dir.canonicalize().unwrap();
    let pub_clear = pub_clear.canonicalize().unwrap();
    let ps_cfg: ps::Config = serde_json::from_value(json!({
        "rules": ["repo"],
        "public_roots": [pub_dir],
        "private_roots": ["/priv"],
        "cli_override_boundary": { "roots": ["/cli-only"], "launch_profiles": [] }
    }))
    .unwrap();
    let key1 = ps::Key::new("s-1", "g-1");
    {
        let mut db = fed.db.lock().unwrap();
        ps::reconcile(
            &mut db,
            &ps_cfg,
            &[ps::Observation {
                key: key1.clone(),
                harness: ps::Harness::Claude,
                tuple: "t1".into(),
                cwd: std::path::PathBuf::from("/priv/repo"),
                name: "s-1".into(),
                ancestors: vec![],
                position: Some(0),
                pid: None,
                proc_start: None,
                boot_id: None,
            }],
            100,
        )
        .unwrap();
    }

    let valid_body = json!({
        "node": node,
        "session_id": "s-1",
        "generation": "g-1",
        "action": "public",
        "activation": "backfill",
        "csrf": owner_csrf
    });

    // N-6: Non-owner Class::Browser operator and Bearer are refused (Community census is in community_tests.rs).
    authority
        .apply_login_policy(
            crate::mission_control::authority::ViewerPolicy::default(),
            Some(crate::mission_control::authority::GrantPolicy {
                entries: serde_json::from_value(json!([
                    {
                        "name": "owner",
                        "selector": {"subject": {"iss": oidc.issuer(), "sub": OWNER_SUBJECT}},
                        "preset": "owner",
                        "scope": [{"kind": "fleet"}],
                        "expires_at": crate::storage::now_epoch_secs() + 300,
                        "legacy_viewer": false
                    },
                    {
                        "name": "operator-narrow",
                        "selector": {"subject": {"iss": oidc.issuer(), "sub": "operator-sub"}},
                        "permissions": ["observe", "observe_full", "send"],
                        "scope": [{"kind": "node", "node": node}],
                        "expires_at": crate::storage::now_epoch_secs() + 300,
                        "legacy_viewer": false
                    }
                ]))
                .unwrap(),
                groups_claim: "groups".into(),
            }),
        )
        .unwrap();
    let operator = authority
        .login_with_grants(
            &crate::enroll_ca::VerifiedClaims {
                provider: oidc.issuer(),
                iss: oidc.issuer(),
                sub: "operator-sub".into(),
                email: Some("operator@example.org".into()),
                email_verified: true,
                hd: None,
                groups: vec![],
                display_name: None,
                preferred_username: None,
            },
            &oidc.issuer(),
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(
        operator.record.class,
        crate::mission_control::authority::Class::Browser
    );
    assert_ne!(
        operator.record.grants,
        crate::mission_control::authority::Grants::Owner
    );

    for (role, record, marker) in [("owner", &owner, true), ("operator", &operator, false)] {
        let response = http
            .get(format!("{}/", collector.url))
            .header("cookie", format!("__Host-mc_session={}", record.handle))
            .header("sec-fetch-site", "same-origin")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let shell = response.text().await.unwrap();
        assert!(
            shell.contains("id=\"mc-live\""),
            "{role} did not receive the authenticated shell"
        );
        assert!(
            !shell.contains("data-viewer"),
            "{role} must exercise the full shell"
        );
        assert_eq!(
            shell.contains("data-public-override-owner=\"true\""),
            marker,
            "{role} shell owner marker"
        );
    }
    let refused_status = http
        .post(format!("{}/public-override-status", collector.url))
        .header("cookie", format!("__Host-mc_session={}", operator.handle))
        .header("origin", "https://collector.example")
        .json(&json!({
            "node": node, "session_id": "s-1",
            "csrf": crate::mission_control::csrf(&operator.handle)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused_status.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(!refused_status.text().await.unwrap().contains("g-1"));
    let operator_resp = post(
        Some(&operator.handle),
        Some("https://collector.example"),
        None,
        json!({
            "node": node,
            "session_id": "s-1",
            "generation": "g-1",
            "action": "public",
            "csrf": crate::mission_control::csrf(&operator.handle)
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        operator_resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "non-owner browser"
    );
    assert!(
        authority
            .audit_records()
            .unwrap()
            .iter()
            .all(|a| a.action != "public_override"),
        "refused non-owner browser request must write zero collector override audits"
    );
    let bearer_resp = http
        .post(format!("{}/public-override", collector.url))
        .header("authorization", format!("Bearer {}", owner.handle))
        .header("origin", "https://collector.example")
        .json(&valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // N-10: Cross-site origin, missing origin, null origin without sec-fetch-site, wrong/missing csrf.
    for (label, origin, sec_fetch, csrf) in [
        (
            "foreign_origin",
            Some("https://evil.example"),
            None,
            owner_csrf.as_str(),
        ),
        ("missing_origin", None, None, owner_csrf.as_str()),
        ("null_without_sfs", Some("null"), None, owner_csrf.as_str()),
        (
            "wrong_csrf",
            Some("https://collector.example"),
            None,
            "wrong-csrf",
        ),
        ("missing_csrf", Some("https://collector.example"), None, ""),
    ] {
        let resp = post(
            Some(&owner.handle),
            origin,
            sec_fetch,
            json!({
                "node": node,
                "session_id": "s-1",
                "generation": "g-1",
                "action": "public",
                "csrf": csrf
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN, "{label}");
    }
    assert!(
        authority
            .audit_records()
            .unwrap()
            .iter()
            .all(|a| a.action != "public_override"),
        "refused N-6/N-10 requests must write zero collector override audits"
    );

    // N-7: Node with observe_public_overrides: false refuses and audits `denied`.
    let resp = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        valid_body.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "refused");
    assert_eq!(body["code"], "denied");
    {
        let db = fed.db.lock().unwrap();
        let outcome: String = db
            .query_row(
                "SELECT outcome FROM public_override_audit ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outcome, "denied");
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM public_overrides", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    // N-7: Reload peers with observe_public_overrides: true, targets: ["other-session"] -> denied_target.
    let peers_narrow = Arc::new(
        crate::fed::PeersMap::load_from_json(
            &json!({
                peer.clone(): {
                    "address": "127.0.0.1:1",
                    "pin": client_pin,
                    "allow": ["observe"],
                    "observe_public_overrides": true,
                    "targets": ["other-session"]
                }
            })
            .to_string(),
        )
        .unwrap(),
    );
    fed.fixture_replace_initial_peers(peers_narrow);
    let resp = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        valid_body.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    {
        let db = fed.db.lock().unwrap();
        let outcome: String = db
            .query_row(
                "SELECT outcome FROM public_override_audit ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outcome, "denied_target");
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM public_overrides", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    // Relayed leaf is refused locally without crossing observe_relay.
    let relayed_resp = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        json!({
            "node": "relayed.leaf",
            "session_id": "s-1",
            "generation": "g-1",
            "action": "public",
            "csrf": owner_csrf
        }),
    )
    .await
    .unwrap();
    assert_eq!(relayed_resp.status(), reqwest::StatusCode::BAD_GATEWAY);

    // Reload peers with observe_public_overrides: true and targets: ["s-1"].
    let peers_ok = Arc::new(
        crate::fed::PeersMap::load_from_json(
            &json!({
                peer.clone(): {
                    "address": "127.0.0.1:1",
                    "pin": client_pin,
                    "allow": ["observe"],
                    "observe_public_overrides": true,
                    "targets": ["s-1", "s-clear"]
                }
            })
            .to_string(),
        )
        .unwrap(),
    );
    fed.fixture_replace_initial_peers(peers_ok);

    // N-9 / N-3b: Unrecorded (s-1, g-missing) is refused 404 unrecorded.
    let unrec = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        json!({
            "node": node,
            "session_id": "s-1",
            "generation": "g-missing",
            "action": "public",
            "csrf": owner_csrf
        }),
    )
    .await
    .unwrap();
    assert_eq!(unrec.status(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(unrec.json::<Value>().await.unwrap()["code"], "unrecorded");

    // N-10 Safari path + N-9: Origin: null + Sec-Fetch-Site: same-origin + csrf succeeds;
    // MC backfill on cli_override_boundary-excluded generation is honoured.
    let ok_resp = post(
        Some(&owner.handle),
        Some("null"),
        Some("same-origin"),
        valid_body.clone(),
    )
    .await
    .unwrap();
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    let ok_json: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_json["status"], "ok");
    {
        let db = fed.db.lock().unwrap();
        let v = ps::verdict(&db, &ps_cfg, &key1).unwrap();
        assert_eq!(v, ps::Verdict::Public(ps::Activation::Backfill));
        let (audit_peer, audit_principal, audit_outcome): (String, String, String) = db
            .query_row(
                "SELECT peer, principal, outcome FROM public_override_audit ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(audit_peer, peer);
        assert_eq!(audit_principal, owner.record.principal);
        assert_eq!(audit_outcome, "ok");
    }
    assert!(authority.audit_records().unwrap().iter().any(|a| {
        a.action == "public_override"
            && a.node.as_deref() == Some(node.as_str())
            && a.request_id.as_deref() == Some("s-1:g-1")
            && a.outcome.as_deref() == Some("requested")
    }));

    // N-9: On a public-root generation (where clearing all overrides falls back to Public),
    // MC public -> CLI force-private -> MC clear leaves CLI force-private intact;
    // then CLI clear restores Public; then MC force-private wins.
    let key_clear = ps::Key::new("s-clear", "g-clear");
    {
        let mut db = fed.db.lock().unwrap();
        ps::reconcile(
            &mut db,
            &ps_cfg,
            &[ps::Observation {
                key: key_clear.clone(),
                harness: ps::Harness::Claude,
                tuple: "t-clear".into(),
                cwd: pub_clear,
                name: "s-clear".into(),
                ancestors: vec![],
                position: Some(1),
                pid: None,
                proc_start: None,
                boot_id: None,
            }],
            100,
        )
        .unwrap();
        assert!(ps::verdict(&db, &ps_cfg, &key_clear).unwrap().is_public());
    }
    let mc_pub = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        json!({
            "node": node,
            "session_id": "s-clear",
            "generation": "g-clear",
            "action": "public",
            "csrf": owner_csrf
        }),
    )
    .await
    .unwrap();
    assert_eq!(mc_pub.status(), reqwest::StatusCode::OK);
    {
        let mut db = fed.db.lock().unwrap();
        ps::write_override(
            &mut db,
            &key_clear,
            ps::Source::Cli,
            ps::Action::Private,
            ps::Activation::Forward,
            "uid=1000",
            101,
        )
        .unwrap();
        assert!(!ps::verdict(&db, &ps_cfg, &key_clear).unwrap().is_public());
    }
    let mc_clear = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        json!({
            "node": node,
            "session_id": "s-clear",
            "generation": "g-clear",
            "action": "clear",
            "csrf": owner_csrf
        }),
    )
    .await
    .unwrap();
    assert_eq!(mc_clear.status(), reqwest::StatusCode::OK);
    {
        let mut db = fed.db.lock().unwrap();
        assert!(
            !ps::verdict(&db, &ps_cfg, &key_clear).unwrap().is_public(),
            "MC clear must leave CLI force-private intact"
        );
        ps::write_override(
            &mut db,
            &key_clear,
            ps::Source::Cli,
            ps::Action::Clear,
            ps::Activation::Forward,
            "uid=1000",
            102,
        )
        .unwrap();
        assert!(
            ps::verdict(&db, &ps_cfg, &key_clear).unwrap().is_public(),
            "CLI clear after MC clear must fall back to public root"
        );
    }
    let mc_priv = post(
        Some(&owner.handle),
        Some("https://collector.example"),
        None,
        json!({
            "node": node,
            "session_id": "s-clear",
            "generation": "g-clear",
            "action": "private",
            "csrf": owner_csrf
        }),
    )
    .await
    .unwrap();
    assert_eq!(mc_priv.status(), reqwest::StatusCode::OK);
    {
        let db = fed.db.lock().unwrap();
        assert!(
            !ps::verdict(&db, &ps_cfg, &key_clear).unwrap().is_public(),
            "MC force-private must override public root"
        );
    }

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_post_write_connection_drop_reports_effect_unknown() {
    use tokio::io::AsyncReadExt;
    let directory = tempfile::tempdir().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
    let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
    let node = crate::node::node_name_from_pin(&server_pin).unwrap();
    let peer = crate::node::node_name_from_pin(&client_pin).unwrap();

    let peers = Arc::new(
        crate::fed::PeersMap::load_from_json(
            &json!({
                peer: {"address":"127.0.0.1:1","pin":client_pin,"allow":["observe"],"observe_public_overrides":true}
            })
            .to_string(),
        )
        .unwrap(),
    );
    let acceptor = crate::fed::make_tls_acceptor(
        &[server.cert.der().clone()],
        &server.signing_key.serialize_der(),
        peers,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted_count = accepted.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            accepted_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                }
            });
        }
    });

    let cert = directory.path().join("client.pem");
    let key = directory.path().join("client.key");
    std::fs::write(&cert, client.cert.pem()).unwrap();
    std::fs::write(&key, client.signing_key.serialize_pem()).unwrap();
    let net_config: Config = serde_json::from_value(json!({
        "client_cert": cert, "client_key": key,
        "sources": [{"node": node, "address": address, "pin": server_pin}]
    }))
    .unwrap();
    let net = Arc::new(Client::new(&net_config).unwrap());

    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let settings = crate::mission_control::tests::config(&oidc.issuer());
    let (issuer, _authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    let collector = Fixture::command_fixture(issuer.clone()).await;
    collector
        .command_read_hub()
        .set_harness_transcript_client(net);

    let owner_csrf = crate::mission_control::csrf(&owner.handle);
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = http
        .post(format!("{}/public-override", collector.url))
        .header("cookie", format!("__Host-mc_session={}", owner.handle))
        .header("origin", "https://collector.example")
        .json(&json!({
            "node": node,
            "session_id": "s-1",
            "generation": "g-1",
            "action": "public",
            "csrf": owner_csrf
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["outcome"].as_str().or(body["status"].as_str()),
        Some("effect_unknown")
    );
    assert_eq!(body["code"], "effect_unknown");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "post-write drop must never re-drive the override"
    );

    server_task.abort();
}

struct U2mProbeFixture {
    _dir: tempfile::TempDir,
    collector: Fixture,
    owner: crate::mission_control::authority::Issued,
    fed: Arc<crate::fed::FedState>,
    node: String,
    peer: String,
    _server: tokio::task::JoinHandle<()>,
}

async fn u2m_probe_fixture(
    peer_entry: impl Fn(&str, &str) -> Value,
    extra_sources: Vec<Value>,
) -> U2mProbeFixture {
    let directory = tempfile::tempdir().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
    let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
    let node = crate::node::node_name_from_pin(&server_pin).unwrap();
    let peer = crate::node::node_name_from_pin(&client_pin).unwrap();
    let mut peers_json = serde_json::Map::new();
    peers_json.insert(peer.clone(), peer_entry(&client_pin, &node));
    let peers = Arc::new(
        crate::fed::PeersMap::load_from_json(&Value::Object(peers_json).to_string()).unwrap(),
    );
    let mut fed = crate::executor_forward::tests::state(peers.clone());
    Arc::get_mut(&mut fed).unwrap().node_name = node.clone();
    let acceptor = crate::fed::make_tls_acceptor(
        &[server.cert.der().clone()],
        &server.signing_key.serialize_der(),
        peers,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task_fed = fed.clone();
    let server_task = tokio::spawn(async move {
        crate::fed::run_fed_listener_with_acceptor(listener, task_fed, acceptor)
            .await
            .unwrap();
    });
    let cert = directory.path().join("client.pem");
    let key = directory.path().join("client.key");
    std::fs::write(&cert, client.cert.pem()).unwrap();
    std::fs::write(&key, client.signing_key.serialize_pem()).unwrap();
    let mut sources = vec![json!({"node": node, "address": address, "pin": server_pin})];
    sources.extend(extra_sources);
    let net_config: Config = serde_json::from_value(json!({
        "client_cert": cert, "client_key": key, "sources": sources
    }))
    .unwrap();
    let net = Arc::new(Client::new(&net_config).unwrap());
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let settings = crate::mission_control::tests::config(&oidc.issuer());
    let (issuer, _authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    let collector = Fixture::command_fixture(issuer.clone()).await;
    collector
        .command_read_hub()
        .set_harness_transcript_client(net);
    U2mProbeFixture {
        _dir: directory,
        collector,
        owner,
        fed,
        node,
        peer,
        _server: server_task,
    }
}

async fn u2m_probe_post(g: &U2mProbeFixture, body: Value) -> (reqwest::StatusCode, Value) {
    let mut body = body;
    body["csrf"] = json!(crate::mission_control::csrf(&g.owner.handle));
    let resp = reqwest::Client::new()
        .post(format!("{}/public-override", g.collector.url))
        .header("cookie", format!("__Host-mc_session={}", g.owner.handle))
        .header("origin", "https://collector.example")
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let v: Value = resp.json().await.unwrap_or(Value::Null);
    (status, v)
}

fn u2m_probe_record(g: &U2mProbeFixture, session: &str, generation: &str) {
    use crate::public_selection as ps;
    let cfg: ps::Config =
        serde_json::from_value(json!({"rules": ["repo"], "public_roots": ["/pub"]})).unwrap();
    let mut db = g.fed.db.lock().unwrap();
    ps::reconcile(
        &mut db,
        &cfg,
        &[ps::Observation {
            key: ps::Key::new(session, generation),
            harness: ps::Harness::Claude,
            tuple: "t".into(),
            cwd: std::path::PathBuf::from("/elsewhere"),
            name: session.into(),
            ancestors: vec![],
            position: Some(0),
            pid: None,
            proc_start: None,
            boot_id: None,
        }],
        100,
    )
    .unwrap();
}

fn u2m_probe_mc_rows(g: &U2mProbeFixture) -> i64 {
    let db = g.fed.db.lock().unwrap();
    db.query_row(
        "SELECT COUNT(*) FROM public_overrides WHERE source='mc'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_targets_grammar_matches_read_scope() {
    const UUID: &str = "0b3c2f4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f";
    for (label, canonical) in [("canonical", true), ("bare", false)] {
        let g = u2m_probe_fixture(
            |pin, node| {
                let target = if canonical {
                    format!("{UUID}@{node}")
                } else {
                    UUID.to_string()
                };
                json!({
                    "address": "127.0.0.1:1",
                    "pin": pin,
                    "allow": ["observe"],
                    "observe_public_overrides": true,
                    "targets": [target]
                })
            },
            vec![],
        )
        .await;
        u2m_probe_record(&g, UUID, "g-1");
        let target = if canonical {
            format!("{UUID}@{}", g.node)
        } else {
            UUID.to_string()
        };
        let scope =
            crate::observe_export::Scope::new(&g.node, &g.peer, Some(&[target]), false).unwrap();
        assert!(scope.allows(UUID), "{label}: read scope must allow {UUID}");
        let (status, body) = u2m_probe_post(
            &g,
            json!({"node": g.node, "session_id": UUID, "generation": "g-1", "action": "public"}),
        )
        .await;
        assert_eq!(
            status,
            reqwest::StatusCode::OK,
            "{label}: canonical target must be accepted: {body}"
        );
        assert_eq!(
            u2m_probe_mc_rows(&g),
            1,
            "{label}: override row must be written"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_relayed_leaf_opens_no_connection() {
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_address = relay_listener.local_addr().unwrap();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepts.clone();
    let relay_task = tokio::spawn(async move {
        loop {
            let Ok((_tcp, _)) = relay_listener.accept().await else {
                break;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let _ = rustls::crypto::ring::default_provider().install_default();
    let hub = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let hub_pin = crate::fed::spki_sha256_from_der(hub.cert.der()).unwrap();
    let g = u2m_probe_fixture(
        |pin, _| {
            json!({"address": "127.0.0.1:1", "pin": pin, "allow": ["observe"], "observe_public_overrides": true})
        },
        vec![json!({
            "node": "relayed.leaf",
            "outbound_only": true,
            "relay": {
                "hub": format!("sha256:{}", crate::fed::normalize_pin(&hub_pin)),
                "leaf": "spiffe://fleet/ns/fleet/sa/leaf",
                "address": relay_address
            }
        })],
    )
    .await;
    let (status, _body) = u2m_probe_post(
        &g,
        json!({"node": "relayed.leaf", "session_id": "s", "generation": "g", "action": "public"}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        accepts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "relayed leaf override must never open a connection to the relay hub"
    );
    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_node_audit_failure_rolls_back_override() {
    let g = u2m_probe_fixture(
        |pin, _| {
            json!({"address": "127.0.0.1:1", "pin": pin, "allow": ["observe"], "observe_public_overrides": true})
        },
        vec![],
    )
    .await;
    u2m_probe_record(&g, "s-1", "g-1");
    {
        let db = g.fed.db.lock().unwrap();
        db.execute_batch(
            "CREATE TRIGGER u2m_fail_audit BEFORE INSERT ON public_override_audit WHEN NEW.outcome='ok'
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
        )
        .unwrap();
    }
    let (status, body) = u2m_probe_post(
        &g,
        json!({"node": g.node, "session_id": "s-1", "generation": "g-1", "action": "public"}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        u2m_probe_mc_rows(&g),
        0,
        "audit failure must roll back the override in the same transaction"
    );
    let ok_audits: i64 = g
        .fed
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM public_override_audit WHERE outcome='ok'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ok_audits, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_hub_rule_controls_public_override_opt_in() {
    async fn run_case(opt_in: bool) -> reqwest::StatusCode {
        let directory = tempfile::tempdir().unwrap();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);
        let ca_file = directory.path().join("ca.pem");
        std::fs::write(&ca_file, ca_cert.pem()).unwrap();

        let mut srv_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        srv_params.subject_alt_names.push(rcgen::SanType::URI(
            "spiffe://fleet/ns/node/sa/n".try_into().unwrap(),
        ));
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let mut cli_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        cli_params.subject_alt_names.push(rcgen::SanType::URI(
            "spiffe://fleet/ns/mc/sa/collector".try_into().unwrap(),
        ));
        let cli_key = rcgen::KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let server_pin = crate::fed::spki_sha256_from_der(srv_cert.der()).unwrap();
        let node = crate::node::node_name_from_pin(&server_pin).unwrap();

        let peers = Arc::new(
            crate::fed::PeersMap::load_from_json(
                &json!({
                    "peers": {
                        "hub.hub": {
                            "address": "127.0.0.1:1",
                            "ca": ca_file.display().to_string(),
                            "identities": ["spiffe://fleet/ns/hub/sa/hub"],
                            "allow": ["send"]
                        }
                    },
                    "hub": {
                        "patterns": ["spiffe://fleet/ns/mc/sa/collector"],
                        "rules": [{
                            "pattern": "spiffe://fleet/ns/mc/sa/collector",
                            "allow": ["observe"],
                            "observe_public_overrides": opt_in
                        }]
                    }
                })
                .to_string(),
            )
            .unwrap(),
        );
        let mut fed = crate::executor_forward::tests::state(peers.clone());
        Arc::get_mut(&mut fed).unwrap().node_name = node.clone();
        let acceptor = crate::fed::make_tls_acceptor(
            &[srv_cert.der().clone()],
            &srv_key.serialize_der(),
            peers,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task_fed = fed.clone();
        let server_task = tokio::spawn(async move {
            crate::fed::run_fed_listener_with_acceptor(listener, task_fed, acceptor)
                .await
                .unwrap();
        });

        let cert_path = directory.path().join("client.pem");
        let key_path = directory.path().join("client.key");
        std::fs::write(&cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&key_path, cli_key.serialize_pem()).unwrap();
        let net_config: Config = serde_json::from_value(json!({
            "client_cert": cert_path,
            "client_key": key_path,
            "sources": [{"node": node, "address": address, "pin": server_pin}]
        }))
        .unwrap();
        let net = Arc::new(Client::new(&net_config).unwrap());
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let settings = crate::mission_control::tests::config(&oidc.issuer());
        let (issuer, _authority, owner) = crate::mission_control::tests::remote_command_fixture(
            &oidc,
            &directory,
            settings,
            &node,
            OWNER_SUBJECT,
        )
        .await;
        let collector = Fixture::command_fixture(issuer.clone()).await;
        collector
            .command_read_hub()
            .set_harness_transcript_client(net);

        {
            use crate::public_selection as ps;
            let cfg: ps::Config =
                serde_json::from_value(json!({"rules": ["repo"], "public_roots": ["/pub"]}))
                    .unwrap();
            let mut db = fed.db.lock().unwrap();
            ps::reconcile(
                &mut db,
                &cfg,
                &[ps::Observation {
                    key: ps::Key::new("s-1", "g-1"),
                    harness: ps::Harness::Claude,
                    tuple: "t".into(),
                    cwd: std::path::PathBuf::from("/elsewhere"),
                    name: "s-1".into(),
                    ancestors: vec![],
                    position: Some(0),
                    pid: None,
                    proc_start: None,
                    boot_id: None,
                }],
                100,
            )
            .unwrap();
        }

        let resp = reqwest::Client::new()
            .post(format!("{}/public-override", collector.url))
            .header("cookie", format!("__Host-mc_session={}", owner.handle))
            .header("origin", "https://collector.example")
            .json(&json!({
                "node": node,
                "session_id": "s-1",
                "generation": "g-1",
                "action": "public",
                "csrf": crate::mission_control::csrf(&owner.handle)
            }))
            .send()
            .await
            .unwrap();
        server_task.abort();
        resp.status()
    }

    assert_eq!(
        run_case(false).await,
        reqwest::StatusCode::FORBIDDEN,
        "hub rule with observe_public_overrides: false must refuse"
    );
    assert_eq!(
        run_case(true).await,
        reqwest::StatusCode::OK,
        "hub rule with observe_public_overrides: true must admit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u2m_status_over_mutual_tls_requires_opt_in_and_target() {
    const ALLOWED: &str = "0b3c2f4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f";
    const OTHER: &str = "0b3c2f4e-1a2b-4c3d-8e9f-0a1b2c3d4e60";
    const MISSING: &str = "0b3c2f4e-1a2b-4c3d-8e9f-0a1b2c3d4e61";
    for enabled in [false, true] {
        let g = u2m_probe_fixture(
            |pin, node| {
                json!({
                    "address": "127.0.0.1:1", "pin":pin, "allow":["observe"],
                    "observe_public_overrides": enabled,
                    "targets": [format!("{ALLOWED}@{node}"), format!("{MISSING}@{node}")]
                })
            },
            vec![],
        )
        .await;
        u2m_probe_record(&g, ALLOWED, "recorded-1");
        u2m_probe_record(&g, OTHER, "ungranted-2");
        let http = reqwest::Client::new();
        let lookup = |session: &str| {
            http.post(format!("{}/public-override-status", g.collector.url))
                .header("cookie", format!("__Host-mc_session={}", g.owner.handle))
                .header("origin", "https://collector.example")
                .json(&json!({
                    "node":g.node,"session_id":session,
                    "csrf":crate::mission_control::csrf(&g.owner.handle)
                }))
                .send()
        };
        let answer = lookup(ALLOWED).await.unwrap();
        if enabled {
            assert_eq!(answer.status(), reqwest::StatusCode::OK);
            assert_eq!(
                answer.json::<Value>().await.unwrap(),
                json!({
                    "key":{"session_id":ALLOWED,"generation":"recorded-1"},
                    "verdict":{"verdict":"private","detail":"no_rule"}, "source":"node_policy"
                })
            );
            let exact_origin = "https://collector.example";
            let csrf = crate::mission_control::csrf(&g.owner.handle);
            let body = json!({"node":g.node,"session_id":ALLOWED,"csrf":csrf});
            let mut bad_csrf = body.clone();
            bad_csrf["csrf"] = json!("wrong");
            let mut missing_csrf = body.clone();
            missing_csrf.as_object_mut().unwrap().remove("csrf");
            let mut unknown_field = body.clone();
            unknown_field["generation"] = json!("recorded-1");
            let cases = [
                (
                    "exact origin",
                    Some(exact_origin),
                    None,
                    true,
                    false,
                    body.clone(),
                    200,
                ),
                (
                    "null same-origin",
                    Some("null"),
                    Some("same-origin"),
                    true,
                    false,
                    body.clone(),
                    200,
                ),
                ("no origin", None, None, true, false, body.clone(), 403),
                (
                    "foreign origin",
                    Some("https://other.example"),
                    None,
                    true,
                    false,
                    body.clone(),
                    403,
                ),
                (
                    "null cross-site",
                    Some("null"),
                    Some("cross-site"),
                    true,
                    false,
                    body.clone(),
                    403,
                ),
                (
                    "null without fetch metadata",
                    Some("null"),
                    None,
                    true,
                    false,
                    body.clone(),
                    403,
                ),
                (
                    "bad csrf",
                    Some(exact_origin),
                    None,
                    true,
                    false,
                    bad_csrf,
                    403,
                ),
                (
                    "missing csrf",
                    Some(exact_origin),
                    None,
                    true,
                    false,
                    missing_csrf,
                    403,
                ),
                (
                    "unknown field",
                    Some(exact_origin),
                    None,
                    true,
                    false,
                    unknown_field,
                    403,
                ),
                (
                    "bearer and cookie",
                    Some(exact_origin),
                    None,
                    true,
                    true,
                    body.clone(),
                    403,
                ),
                (
                    "bearer only",
                    Some(exact_origin),
                    None,
                    false,
                    true,
                    body.clone(),
                    403,
                ),
                (
                    "no cookie",
                    Some(exact_origin),
                    None,
                    false,
                    false,
                    body,
                    403,
                ),
            ];
            for (case, origin, fetch_site, cookie, bearer, body, expected) in cases {
                let mut request = http
                    .post(format!("{}/public-override-status", g.collector.url))
                    .json(&body);
                if let Some(origin) = origin {
                    request = request.header("origin", origin);
                }
                if let Some(site) = fetch_site {
                    request = request.header("sec-fetch-site", site);
                }
                if cookie {
                    request =
                        request.header("cookie", format!("__Host-mc_session={}", g.owner.handle));
                }
                if bearer {
                    request = request.bearer_auth(&g.owner.handle);
                }
                let response = request.send().await.unwrap();
                assert_eq!(response.status().as_u16(), expected, "{case}");
                let text = response.text().await.unwrap();
                assert_eq!(
                    text.contains("recorded-1"),
                    expected == 200,
                    "{case}: {text}"
                );
            }
            assert_eq!(u2m_probe_mc_rows(&g), 0);
        } else {
            assert_eq!(answer.status(), reqwest::StatusCode::NOT_FOUND);
        }
        for rejected in [OTHER, MISSING] {
            let answer = lookup(rejected).await.unwrap();
            assert_eq!(answer.status(), reqwest::StatusCode::NOT_FOUND);
            assert_eq!(
                answer.json::<Value>().await.unwrap(),
                json!({
                    "status":"refused","code":"not_found_or_denied"
                })
            );
        }
        let lookups: i64 = g
            .fed
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM public_override_audit WHERE action='lookup'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(lookups, if enabled { 3 } else { 0 });
    }
}

#[tokio::test]
async fn reviewer_invite_management_requires_an_owner_session() {
    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let config = serde_json::from_value(json!({
        "public_origin":"https://collector.example","issuer":oidc.issuer(),
        "client_id":"web-client","redirect_uri":"https://collector.example/login/callback",
        "allowlist":["alice@example.org"],"native_client_id":"tui-client",
        "grants":[
        {"name":"invite-owner","match":{"reviewer":"review-owner"},"preset":"owner","expires_at":crate::storage::now_epoch_secs()+900},
        {"name":"invite-operator","match":{"reviewer":"review-operator"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":crate::storage::now_epoch_secs()+900},
        {"name":"invite-approver","match":{"reviewer":"review-approver"},"preset":"approver","scope":[{"kind":"fleet"}],"expires_at":crate::storage::now_epoch_secs()+900},
        {"name":"invite-viewer","match":{"reviewer":"review-viewer"},"preset":"viewer","scope":[{"kind":"fleet"}],"expires_at":crate::storage::now_epoch_secs()+900}
        ]
    })).unwrap();
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        config,
        "fixture.node",
        OWNER_SUBJECT,
    )
    .await;
    let collector = Fixture::command_fixture(issuer).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut status = Vec::new();
    for (route, cookie, expected) in [
        ("/invites", Some(owner.handle.as_str()), 200),
        ("/invites", None, 403),
        ("/invite?t=unknown", None, 401),
    ] {
        let mut req = http.get(format!("{}{route}", collector.url));
        if let Some(cookie) = cookie {
            req = req.header("cookie", format!("__Host-mc_session={cookie}"));
        }
        status.push((route, req.send().await.unwrap().status().as_u16(), expected));
    }
    for route in [
        "/invites",
        "/invites/revoke",
        "/reviewers/revoke",
        "/invite/redeem",
    ] {
        let reply = http
            .post(format!("{}{route}", collector.url))
            .header("origin", "https://collector.example")
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=unknown")
            .send()
            .await
            .unwrap();
        status.push((
            route,
            reply.status().as_u16(),
            if route == "/invite/redeem" { 401 } else { 403 },
        ));
    }
    assert!(
        status
            .iter()
            .all(|(_, actual, expected)| actual == expected),
        "{status:?}"
    );
    let origin = "https://collector.example";
    let encode = |fields: &[(&str, &str)]| {
        let mut form = openidconnect::url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields);
        form.finish()
    };
    let owner_csrf = crate::mission_control::csrf(&owner.handle);
    let mint_body = encode(&[("csrf", &owner_csrf), ("grant", "invite-owner")]);
    let owner_cookie = format!("__Host-mc_session={}", owner.handle);
    for (case, supplied_origin, body) in [
        ("absent origin", None, mint_body.clone()),
        (
            "foreign origin",
            Some("https://untrusted.example"),
            mint_body.clone(),
        ),
        (
            "bad csrf",
            Some(origin),
            encode(&[("csrf", "wrong"), ("grant", "invite-owner")]),
        ),
    ] {
        let mut request = http
            .post(format!("{}/invites", collector.url))
            .header("cookie", &owner_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        if let Some(origin) = supplied_origin {
            request = request.header("origin", origin);
        }
        assert_eq!(
            request.send().await.unwrap().status(),
            reqwest::StatusCode::FORBIDDEN,
            "{case}"
        );
    }
    for grant in [
        "invite-owner",
        "invite-operator",
        "invite-approver",
        "invite-viewer",
    ] {
        let minted = http
            .post(format!("{}/invites", collector.url))
            .header("cookie", &owner_cookie)
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(encode(&[("csrf", &owner_csrf), ("grant", grant)]))
            .send()
            .await
            .unwrap();
        assert_eq!(minted.status(), reqwest::StatusCode::OK);
        let html = minted.text().await.unwrap();
        let token = html
            .split_once("/invite?t=")
            .unwrap()
            .1
            .split('<')
            .next()
            .unwrap();
        let redeemed = http
            .post(format!("{}/invite/redeem", collector.url))
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(encode(&[("token", token)]))
            .send()
            .await
            .unwrap();
        assert_eq!(redeemed.status(), reqwest::StatusCode::OK);
        let handoff = redeemed
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with("__Host-mc_handoff="))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let finished = http
            .get(format!("{}/login/finish", collector.url))
            .header("cookie", handoff)
            .send()
            .await
            .unwrap();
        let session = finished
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with("__Host-mc_session="))
            .unwrap();
        assert!(session.contains("SameSite=Strict"));
        let cookie = session.split(';').next().unwrap();
        let (_, handle) = cookie.split_once('=').unwrap();
        let csrf = crate::mission_control::csrf(handle);
        assert_eq!(
            http.get(format!("{}/invites", collector.url))
                .header("cookie", cookie)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        for (route, field, target) in [
            ("/invites", "grant", "invite-owner"),
            ("/invites/revoke", "invite_id", "missing"),
            (
                "/reviewers/revoke",
                "record_id",
                owner.record.record_id.as_str(),
            ),
        ] {
            let reply = http
                .post(format!("{}{route}", collector.url))
                .header("cookie", cookie)
                .header("origin", origin)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(encode(&[("csrf", &csrf), (field, target)]))
                .send()
                .await
                .unwrap();
            assert_eq!(
                reply.status(),
                reqwest::StatusCode::FORBIDDEN,
                "{grant}: {route}"
            );
        }
    }
    let rows = authority.audit_records().unwrap();
    assert!(rows
        .iter()
        .any(|row| row.action == "invite_mint_refused" && row.outcome.as_deref() == Some("csrf")));
}

#[tokio::test]
async fn reviewer_redeem_refuses_cross_site_and_preserves_the_invite() {
    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let config = serde_json::from_value(json!({
        "public_origin":"https://collector.example","issuer":oidc.issuer(),
        "client_id":"web-client","redirect_uri":"https://collector.example/login/callback",
        "allowlist":["alice@example.org"],"native_client_id":"tui-client",
        "grants":[
        {"name":"invite-owner","match":{"reviewer":"review-owner"},"preset":"owner","expires_at":crate::storage::now_epoch_secs()+900}
        ]
    })).unwrap();
    let (issuer, _, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        config,
        "fixture.node",
        OWNER_SUBJECT,
    )
    .await;
    let collector = Fixture::command_fixture(issuer).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let csrf = crate::mission_control::csrf(&owner.handle);
    let html = http
        .post(format!("{}/invites", collector.url))
        .header("cookie", format!("__Host-mc_session={}", owner.handle))
        .header("origin", "https://collector.example")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("csrf={csrf}&grant=invite-owner"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let token = html
        .split_once("/invite?t=")
        .unwrap()
        .1
        .split('<')
        .next()
        .unwrap()
        .to_owned();
    let body = format!("token={token}");
    let mut seen = Vec::new();
    for (case, origin, site) in [
        ("foreign", Some("https://evil.example"), None),
        ("absent", None, None),
        ("null cross-site", Some("null"), Some("cross-site")),
    ] {
        let mut req = http
            .post(format!("{}/invite/redeem", collector.url))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body.clone());
        if let Some(origin) = origin {
            req = req.header("origin", origin);
        }
        if let Some(site) = site {
            req = req.header("sec-fetch-site", site);
        }
        seen.push((case, req.send().await.unwrap().status().as_u16()));
    }
    let ok = http
        .post(format!("{}/invite/redeem", collector.url))
        .header("origin", "https://collector.example")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body.clone())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert!(seen.iter().all(|(_, s)| *s == 401), "{seen:?}");
    assert_eq!(
        ok, 200,
        "token spent by a refused cross-site redeem: {seen:?}"
    );
}

#[tokio::test]
async fn s9_named_humans_review_and_decide_over_mtls_only_when_opted_in_and_scoped() {
    for (subject, decision, option) in [
        ("synthetic-reviewer-two", "approve", "once"),
        ("synthetic-reviewer-three", "deny", "no"),
    ] {
        let mut fixture = RemoteApprovalFixture::start_with_human(
            true,
            false,
            Some(HumanFixture {
                subject,
                opted_in: true,
                in_scope: true,
                preset: "approver",
                session_endpoint: None,
            }),
        )
        .await;
        let id = "00000000000000000000000000000051";
        let commit = fixture.prepare(id, decision).await;
        let receipt = exchange(&mut fixture.browser, 3, commit).await;
        let receipt = settle_approval(&mut fixture.browser, 10, id, receipt).await;
        assert_eq!(receipt["outcome"], "admitted", "{receipt}");
        let call = fixture.native_decision().await;
        assert_eq!(call["request"]["args"]["option_id"], option);
        assert!(call["carrier"]["actor"]
            .as_str()
            .unwrap()
            .ends_with(&format!("#{subject}")));
        fixture.assert_no_more_native_decisions().await;
    }

    for (opted_in, in_scope) in [(false, true), (true, false)] {
        let mut fixture = RemoteApprovalFixture::start_with_human(
            true,
            false,
            Some(HumanFixture {
                subject: "synthetic-reviewer-two",
                opted_in,
                in_scope,
                preset: "approver",
                session_endpoint: (!in_scope).then_some("s2"),
            }),
        )
        .await;
        let id = "00000000000000000000000000000052";
        let result = fixture.prepare_reply(id, "approve").await;
        assert_ne!(result["type"], "prepared", "{result}");
        assert!(fixture.forwarding.fed.db.lock().unwrap().query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM executor_forward_audit WHERE verb IN ('approve','approval_review'))",
            [], |row| row.get::<_, bool>(0),
        ).unwrap());
        fixture.assert_no_more_native_decisions().await;
    }
}

#[tokio::test]
async fn s9_named_human_revoked_before_first_write_never_reaches_node() {
    let mut fixture = RemoteApprovalFixture::start_with_human(
        false,
        false,
        Some(HumanFixture {
            subject: "synthetic-reviewer-two",
            opted_in: true,
            in_scope: true,
            preset: "approver",
            session_endpoint: None,
        }),
    )
    .await;
    let id = "00000000000000000000000000000053";
    let commit = fixture.prepare(id, "approve").await;
    let controls = crate::observe_fed::test_hooks::controls(&fixture.forwarding.fed);
    controls.before_handshake.arm(1);
    let receipt = exchange(&mut fixture.browser, 3, commit).await;
    assert_eq!(receipt["outcome"], "effect_unknown", "{receipt}");
    tokio::time::timeout(LIMIT, controls.before_handshake.wait_for(1))
        .await
        .unwrap();
    fixture.authority.revoke(&fixture.browser_record).unwrap();
    controls.before_handshake.release();
    let audit = fixture.outcome(id).await;
    assert_eq!(audit.outcome.as_deref(), Some("refused"));
    assert!(fixture.node_decisions().is_empty());
    fixture.assert_no_more_native_decisions().await;
}

// Gate #548 probes (opus). P1: the Approve permission is load-bearing for a named human.
// P2: a session-scoped grant pins the target session; the s1 arm is the positive control.
#[tokio::test]
async fn gate548_probe_named_human_without_approve_permission_is_refused() {
    let mut fixture = RemoteApprovalFixture::start_with_human(
        true,
        false,
        Some(HumanFixture {
            subject: "synthetic-reviewer-two",
            opted_in: true,
            in_scope: true,
            preset: "operator",
            session_endpoint: None,
        }),
    )
    .await;
    let result = fixture
        .prepare_reply("00000000000000000000000000000061", "approve")
        .await;
    assert_ne!(result["type"], "prepared", "{result}");
    assert!(fixture.forwarding.fed.db.lock().unwrap().query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM executor_forward_audit WHERE verb IN ('approve','approval_review'))",
        [], |row| row.get::<_, bool>(0),
    ).unwrap());
    fixture.assert_no_more_native_decisions().await;
}

fn gate548_view(node: &str) -> crate::mission_control::executor_wire::ExecutorView {
    let now = chrono::Utc::now().timestamp_millis();
    let session = |id: &str, address: String| {
        json!({
            "backend":"tmux","session_id":id,"generation":1,"team_id":"team-a",
            "harness":"codex","repo_identity":"approved-repo","base_revision":"a".repeat(40),
            "state":"unknown","attention":{"state":"unknown","stop_reason":null,"not_supported":[],"refused_permissions":0},
            "ready":false,"address":address,"observed_at":now
        })
    };
    serde_json::from_value(json!({
        "node":node,"delivery":"delayed","observed_at":now,
        "available":{"state":"ok"},"truncated":false,
        "sessions":[session("session-1", format!("s1@{node}")), session("session-2", format!("s2@{node}"))],
        "templates":[]
    }))
    .unwrap()
}

#[tokio::test]
async fn gate548_probe_session_scope_pins_the_target_session() {
    for (prefix, expect_prepared) in [("s1", true), ("s2", false)] {
        let mut fixture = RemoteApprovalFixture::start_with_human(
            true,
            false,
            Some(HumanFixture {
                subject: "synthetic-reviewer-two",
                opted_in: true,
                in_scope: true,
                preset: "approver",
                session_endpoint: Some(prefix),
            }),
        )
        .await;
        let result = fixture
            .prepare_reply("00000000000000000000000000000062", "approve")
            .await;
        if expect_prepared {
            assert_eq!(
                result["type"], "prepared",
                "positive control {prefix}: {result}"
            );
        } else {
            assert_ne!(result["type"], "prepared", "{prefix}: {result}");
            assert!(fixture.forwarding.fed.db.lock().unwrap().query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM executor_forward_audit WHERE verb IN ('approve','approval_review'))",
                [], |row| row.get::<_, bool>(0),
            ).unwrap());
            fixture.assert_no_more_native_decisions().await;
        }
    }
}

// P3: approve_identities load-time refusals; the exact-identity row is the positive control.
#[test]
fn gate548_probe_approve_identities_refuses_reviewer_wildcard_and_decide_less() {
    let entry = |commands: Value, identities: Value| -> RemoteExecutorConfig {
        serde_json::from_value(json!({
            "node":"probe.node","observe":true,"commands":commands,
            "actor":{"iss":"https://id.example","sub":"poller"},
            "approve_identities":identities
        }))
        .unwrap()
    };
    let exact = json!([{"iss":"https://id.example","sub":"human-two"}]);
    assert!(entry(json!(["decide"]), exact.clone())
        .validate(true)
        .is_ok());
    for (commands, identities) in [
        (json!(["stop"]), exact.clone()),
        (
            json!(["decide"]),
            json!([{"iss":"urn:xmsg:mission-control:reviewer","sub":"reviewer-probe"}]),
        ),
        (json!(["decide"]), json!([{"iss":"*","sub":"human-two"}])),
        (
            json!(["decide"]),
            json!([{"iss":"https://id.example","sub":"*"}]),
        ),
        (
            json!(["decide"]),
            json!([{"iss":"https://id.example#x","sub":"human-two"}]),
        ),
        (
            json!(["decide"]),
            json!([{"iss":"https://id.example","sub":"human-two"},{"iss":"https://id.example","sub":"human-two"}]),
        ),
    ] {
        assert!(
            entry(commands.clone(), identities.clone())
                .validate(true)
                .is_err(),
            "{commands} {identities}"
        );
    }
}

// Remote interrupt and restart: R6 (outcomes over mTLS), R7 (MC revalidation), R8 (attribution).

const ACTIVE_LIST: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/list_reply_active_turn.json");
const INTERRUPTED_LIST: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/list_reply_interrupted.json");
const INTERRUPT_ADMITTED: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/interrupt_admitted_reply.json");
const REPLACE_ADMITTED: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/replace_admitted_reply.json");
const DENIED: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/interrupt_stale_turn_reply.json");

fn turn_selector(turn: &str) -> Value {
    json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":turn})
}
fn execution_selector() -> Value {
    json!({"kind":"execution","session_id":"session-1","generation":1})
}
/// A list vector and, when given, the turn its active session moved to.
struct List(&'static str, Option<&'static str>);
/// The list reply for poll `request_id`, observed now.
fn list_answer(List(vector, turn): List, request_id: &str) -> Value {
    let mut result: Value = serde_json::from_str(vector).unwrap();
    result["request_id"] = json!(request_id);
    result["receipt"]["request_id"] = json!(request_id);
    let at = crate::storage::now_epoch_secs();
    result["list"]["observed_at"] = json!(at);
    for session in result["list"]["sessions"].as_array_mut().unwrap() {
        session["status"]["observed_at"] = json!(at);
        if let Some(turn) = turn {
            session["status"]["turn_id"] = json!(turn);
        }
    }
    json!({"status":"ok","result":result})
}
/// The executor's receipt `vector` rebound to `request`; `denied` replaces the denial code.
fn executor_reply(vector: &str, request: &Value, denied: Option<&str>) -> Value {
    let mut reply: Value = serde_json::from_str(vector).unwrap();
    reply["result"]["request_id"] = request["request_id"].clone();
    reply["result"]["receipt"]["request_id"] = request["request_id"].clone();
    reply["result"]["receipt"]["target"] = request["target"].clone();
    if let Some(code) = denied {
        reply["result"]["receipt"]["authorization"]["code"] = json!(code);
    }
    reply
}
/// Accepts one executor connection and returns its envelope. `reply` answers the request, or
/// `None` closes the socket after reading it (the executor never answers).
async fn answer(
    executor: &tokio::net::UnixListener,
    reply: impl FnOnce(&Value) -> Option<Value>,
) -> Value {
    let (stream, _) = tokio::time::timeout(LIMIT, executor.accept())
        .await
        .expect("no executor connection")
        .unwrap();
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let envelope: Value = serde_json::from_str(&line).unwrap();
    if let Some(reply) = reply(&envelope["request"]) {
        let mut bytes = serde_json::to_vec(&reply).unwrap();
        bytes.push(b'\n');
        stream.get_mut().write_all(&bytes).await.unwrap();
    }
    envelope
}
async fn no_executor_connection(executor: &tokio::net::UnixListener) -> bool {
    tokio::time::timeout(Duration::from_millis(150), executor.accept())
        .await
        .is_err()
}
/// The MC `remote_executor_outcome` row for `id`, once it settles.
async fn settled(
    authority: &crate::mission_control::authority::Authority,
    id: &str,
) -> crate::mission_control::authority::Audit {
    tokio::time::timeout(LIMIT, async {
        loop {
            if let Some(row) = authority.audit_records().unwrap().into_iter().find(|row| {
                row.action == "remote_executor_outcome" && row.request_id.as_deref() == Some(id)
            }) {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("remote effect never settled")
}

/// Mission Control with remote `interrupt` and `replace` on one node reached over mTLS, and the
/// owner's browser. The node is the real executor route in front of a fake executor socket, or
/// (`stub`) a stub node whose answers the test scripts.
struct RemoteLifecycle {
    node: String,
    net: Arc<Client>,
    forwarding: Option<ForwardingFixture>,
    executor: Option<tokio::net::UnixListener>,
    stub: Option<crate::observe_collector_net::tests::Fixture>,
    remote: RemoteExecutorConfig,
    issuer: Arc<crate::mission_control::Issuer>,
    authority: Arc<crate::mission_control::authority::Authority>,
    owner: crate::mission_control::authority::Issued,
    poller: ExecutorPoller,
    ws: BrowserSocket,
    sequence: u32,
    polls: u32,
    _collector: Fixture,
    oidc: crate::enroll_oidc::signed_fixture::Fixture,
    _directory: tempfile::TempDir,
}

impl RemoteLifecycle {
    async fn real(rights: &[&str]) -> Self {
        let directory = private_tempdir();
        let forwarding = ForwardingFixture::start(&directory, rights).await;
        let socket_path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("lifecycle.sock");
        let executor = tokio::net::UnixListener::bind(&socket_path).unwrap();
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        crate::executor_forward::install(
            &forwarding.fed.db,
            crate::executor_forward::Config {
                approval: None,
                socket: socket_path,
                read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
                effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
            },
        );
        let (node, net) = (forwarding.node.clone(), forwarding.net.clone());
        Self::start(directory, node, net, Some(forwarding), Some(executor), None).await
    }

    async fn stub() -> Self {
        let stub = crate::observe_collector_net::tests::Fixture::new().await;
        let net = Arc::new(Client::new(&stub.load().unwrap()).unwrap());
        let node = net.sources[0].node.clone();
        Self::start(private_tempdir(), node, net, None, None, Some(stub)).await
    }

    async fn start(
        directory: tempfile::TempDir,
        node: String,
        net: Arc<Client>,
        forwarding: Option<ForwardingFixture>,
        executor: Option<tokio::net::UnixListener>,
        stub: Option<crate::observe_collector_net::tests::Fixture>,
    ) -> Self {
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let remote: RemoteExecutorConfig = serde_json::from_value(json!({
            "node":node,"observe":true,"commands":["interrupt","replace"],
            "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}
        }))
        .unwrap();
        // As the collector's load does: a switch that refuses the verbs refuses the whole node.
        assert_eq!(remote.validate(true), Ok(()));
        let mut settings = crate::mission_control::tests::config(&oidc.issuer());
        settings.remote_executors.push(remote.clone());
        let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
            &oidc,
            &directory,
            settings,
            &node,
            OWNER_SUBJECT,
        )
        .await;
        issuer.set_remote_executor_client(net.clone());
        let collector = Fixture::command_fixture(issuer.clone()).await;
        let ws = browser(&collector, &owner.handle, true).await;
        Self {
            poller: ExecutorPoller::new(node.clone(), std::path::PathBuf::new()),
            node,
            net,
            forwarding,
            executor,
            stub,
            remote,
            issuer,
            authority,
            owner,
            ws,
            sequence: 10,
            polls: 0,
            _collector: collector,
            oidc,
            _directory: directory,
        }
    }

    /// One poll of the node, answered with `list`; Mission Control observes the view.
    async fn observe(&mut self, list: List) {
        self.polls += 1;
        let request_id = format!("mc-poll-{}", self.polls);
        let poll = self.net.poll_remote_executor(
            &mut self.poller,
            &self.remote,
            chrono::Utc::now().timestamp_millis(),
        );
        let view = if let Some(executor) = &self.executor {
            let (view, envelope) = tokio::join!(
                poll,
                answer(executor, |_| Some(list_answer(list, &request_id)))
            );
            assert_eq!(envelope["request"]["request_id"], request_id.as_str());
            view
        } else {
            let body = json!({"forwarded":true,"reply":list_answer(list, &request_id)}).to_string();
            self.stub
                .as_ref()
                .unwrap()
                .set_response("200 OK", "", body.as_bytes());
            poll.await
        };
        let mut view = view.unwrap();
        assert_eq!(
            view.available,
            crate::mission_control::executor_wire::ExecutorAvailability::Ok
        );
        self.issuer.observe_executor(&mut view);
    }

    async fn send(&mut self, body: Value) -> Value {
        self.sequence += 1;
        exchange(&mut self.ws, self.sequence, body).await
    }

    async fn prepare(&mut self, id: &str, verb: &str, selector: Value) -> Value {
        let params = if verb == "replace" {
            json!({"reason":"interrupted"})
        } else {
            json!({})
        };
        let node = self.node.clone();
        self.send(json!({
            "v":1,"type":"prepare","request_id":id,"requested_at":chrono::Utc::now().timestamp_millis(),
            "verb":verb,"target":{"node":node,"selector":selector},"params":params
        }))
        .await
    }

    async fn commit(&mut self, id: &str, prepared: &Value) -> Value {
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        self.send(json!({
            "v":1,"type":"commit","request_id":id,
            "intent":prepared["intent"],"digest":prepared["digest"]
        }))
        .await
    }

    async fn lookup(&mut self, id: &str) -> Value {
        self.send(json!({"v":1,"type":"lookup","request_id":id}))
            .await
    }

    /// Prepares `verb`, commits it, lets the executor answer with `reply`, and returns the
    /// settled MC outcome row and the browser's receipt.
    async fn run(
        &mut self,
        id: &str,
        verb: &str,
        selector: Value,
        reply: impl FnOnce(&Value) -> Option<Value>,
    ) -> (
        crate::mission_control::authority::Audit,
        Value,
        Option<Value>,
    ) {
        let prepared = self.prepare(id, verb, selector).await;
        let executor = self.executor.take();
        let envelope = {
            let commit = async {
                self.commit(id, &prepared).await;
                settled(&self.authority, id).await
            };
            match &executor {
                Some(executor) => {
                    let (row, envelope) = tokio::join!(commit, answer(executor, reply));
                    (row, Some(envelope))
                }
                None => (commit.await, None),
            }
        };
        self.executor = executor;
        let (row, envelope) = envelope;
        let receipt = self.lookup(id).await;
        (row, receipt, envelope)
    }

    fn node_effect_rows(&self) -> Vec<(String, String, String, Option<String>)> {
        let db = self.forwarding.as_ref().unwrap().fed.db.lock().unwrap();
        let mut query = db
            .prepare(
                "SELECT request_id,actor,phase,outcome FROM executor_forward_audit WHERE class='effect' ORDER BY seq",
            )
            .unwrap();
        query
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
}

// R6 (real node route): the executor's own verdicts over mTLS keep the shared executor table,
// a peer without `execute` is a definite refusal with 0 executor bytes, a refused connection is
// unreachable, and an executor that never answers stays effect-unknown.
#[tokio::test]
async fn r6_remote_interrupt_and_restart_outcomes_over_mutual_tls() {
    let mut fixture = RemoteLifecycle::real(&["observe", "executor_observe", "execute"]).await;
    for (id, verb, denial, outcome) in [
        (
            "00000000000000000000000000000061",
            "interrupt",
            Some("stale_turn"),
            "target_changed",
        ),
        (
            "00000000000000000000000000000062",
            "replace",
            Some("stale_generation"),
            "target_changed",
        ),
        (
            "00000000000000000000000000000063",
            "interrupt",
            Some("grant_denied"),
            "executor_refused",
        ),
        (
            "00000000000000000000000000000064",
            "interrupt",
            None,
            "effect_unknown",
        ),
    ] {
        let (list, selector) = if verb == "replace" {
            (INTERRUPTED_LIST, execution_selector())
        } else {
            (ACTIVE_LIST, turn_selector("turn-2"))
        };
        fixture.observe(List(list, None)).await;
        let (row, receipt, envelope) = fixture
            .run(id, verb, selector, |request| {
                denial.map(|code| executor_reply(DENIED, request, Some(code)))
            })
            .await;
        assert_eq!(envelope.unwrap()["request"]["verb"], verb);
        if outcome == "effect_unknown" {
            assert_eq!(row.outcome.as_deref(), Some("effect_unknown"), "{id}");
            assert_eq!(receipt["outcome"], "effect_unknown", "{id}: {receipt}");
            continue;
        }
        assert_eq!(receipt["outcome"], "refused", "{id}: {receipt}");
        assert_eq!(row.outcome.as_deref(), Some("refused"), "{id}");
        assert_eq!(row.code.as_deref(), Some(outcome), "{id}");
        let executor_code = (outcome == "executor_refused").then_some(denial).flatten();
        assert_eq!(
            receipt["executor"]["code"].as_str(),
            executor_code,
            "{id}: {receipt}"
        );
    }

    // A refused connection to the node: nothing written, definite.
    fixture.observe(List(ACTIVE_LIST, None)).await;
    fixture.forwarding.as_ref().unwrap().server.abort();
    let id = "00000000000000000000000000000065";
    let prepared = fixture
        .prepare(id, "interrupt", turn_selector("turn-2"))
        .await;
    fixture.commit(id, &prepared).await;
    let row = settled(&fixture.authority, id).await;
    assert_eq!(row.outcome.as_deref(), Some("refused"));
    assert_eq!(row.code.as_deref(), Some("executor_unreachable"));

    // A peer without `execute` (it holds `executor_observe`): refused at the node, 0 bytes.
    let mut fixture = RemoteLifecycle::real(&["observe", "executor_observe"]).await;
    fixture.observe(List(ACTIVE_LIST, None)).await;
    let id = "00000000000000000000000000000066";
    let prepared = fixture
        .prepare(id, "interrupt", turn_selector("turn-2"))
        .await;
    fixture.commit(id, &prepared).await;
    let row = settled(&fixture.authority, id).await;
    assert_eq!(row.outcome.as_deref(), Some("refused"));
    assert_eq!(row.code.as_deref(), Some("executor_refused"));
    let receipt = fixture.lookup(id).await;
    assert_eq!(
        receipt["executor"]["code"], "not_found_or_denied",
        "{receipt}"
    );
    assert!(no_executor_connection(fixture.executor.as_ref().unwrap()).await);
}

// R6 (stubbed node answers, which the real route cannot produce for these verbs): every
// `forwarded:false` code is a definite refusal carrying the node's code, a node-side
// `stale_turn` included; a cut after the body was written stays effect-unknown.
#[tokio::test]
async fn r6_stub_node_refusals_are_definite_and_a_post_write_cut_is_unknown() {
    let mut fixture = RemoteLifecycle::stub().await;
    for (index, code) in ["rate_limited", "future_code", "stale_turn"]
        .into_iter()
        .enumerate()
    {
        fixture.observe(List(ACTIVE_LIST, None)).await;
        let id = format!("{:032x}", 0x70 + index);
        let prepared = fixture
            .prepare(&id, "interrupt", turn_selector("turn-2"))
            .await;
        let body = json!({"forwarded":false,"code":code}).to_string();
        fixture
            .stub
            .as_ref()
            .unwrap()
            .set_response("200 OK", "", body.as_bytes());
        fixture.commit(&id, &prepared).await;
        let row = settled(&fixture.authority, &id).await;
        assert_eq!(row.outcome.as_deref(), Some("refused"), "{code}");
        assert_eq!(row.code.as_deref(), Some("executor_refused"), "{code}");
        let receipt = fixture.lookup(&id).await;
        assert_eq!(receipt["executor"]["code"], code, "{receipt}");
    }
    fixture.observe(List(ACTIVE_LIST, None)).await;
    let id = "0000000000000000000000000000007f";
    let prepared = fixture
        .prepare(id, "interrupt", turn_selector("turn-2"))
        .await;
    fixture.stub.as_ref().unwrap().cut_after_headers();
    fixture.commit(id, &prepared).await;
    let row = settled(&fixture.authority, id).await;
    assert_eq!(row.outcome.as_deref(), Some("effect_unknown"));
}

// R7: Mission Control revalidates a remote interrupt at commit and at the first byte, and offers
// no Restart on a healthy remote row.
#[tokio::test]
async fn r7_remote_interrupt_is_revalidated_before_any_post() {
    let mut fixture = RemoteLifecycle::real(&["observe", "executor_observe", "execute"]).await;
    fixture.observe(List(ACTIVE_LIST, None)).await;
    let restart = fixture
        .prepare(
            "00000000000000000000000000000081",
            "replace",
            execution_selector(),
        )
        .await;
    assert_eq!(
        restart["type"], "error",
        "a healthy row offered Restart: {restart}"
    );
    assert_eq!(restart["code"], "not_found_or_denied", "{restart}");

    let id = "00000000000000000000000000000082";
    let prepared = fixture
        .prepare(id, "interrupt", turn_selector("turn-2"))
        .await;
    assert_eq!(prepared["type"], "prepared", "{prepared}");
    fixture.observe(List(ACTIVE_LIST, Some("turn-3"))).await;
    let moved = fixture.commit(id, &prepared).await;
    assert_eq!(moved["outcome"], "refused", "{moved}");
    assert_eq!(moved["code"], "target_changed", "{moved}");

    // Revoked, or the node masked, between commit and the first byte: denied, nothing posted.
    for (index, masked) in [false, true].into_iter().enumerate() {
        let mut fixture = RemoteLifecycle::real(&["observe", "executor_observe", "execute"]).await;
        fixture.observe(List(ACTIVE_LIST, None)).await;
        let id = format!("{:032x}", 0x83 + index);
        let prepared = fixture
            .prepare(&id, "interrupt", turn_selector("turn-2"))
            .await;
        let controls =
            crate::observe_fed::test_hooks::controls(&fixture.forwarding.as_ref().unwrap().fed);
        controls.before_handshake.arm(1);
        fixture.commit(&id, &prepared).await;
        tokio::time::timeout(LIMIT, controls.before_handshake.wait_for(1))
            .await
            .expect("remote effect did not reach the mTLS connection");
        if masked {
            fixture
                .authority
                .set_node_masked(&fixture.node, true)
                .unwrap();
        } else {
            fixture
                .authority
                .revoke(&fixture.owner.record.record_id)
                .unwrap();
        }
        controls.before_handshake.release();
        let row = settled(&fixture.authority, &id).await;
        assert_eq!(row.outcome.as_deref(), Some("refused"), "masked={masked}");
        assert_eq!(row.code.as_deref(), Some("denied"), "masked={masked}");
        assert!(no_executor_connection(fixture.executor.as_ref().unwrap()).await);
        assert!(fixture.node_effect_rows().is_empty(), "masked={masked}");
    }
    assert!(no_executor_connection(fixture.executor.as_ref().unwrap()).await);
    assert!(fixture.node_effect_rows().is_empty());
}

// R8: one remote interrupt and one restart carry the committing owner, never the poll identity,
// at all three hops, joined by the executor request id.
#[tokio::test]
async fn r8_remote_interrupt_and_restart_are_attributed_to_the_committing_owner() {
    let mut fixture = RemoteLifecycle::real(&["observe", "executor_observe", "execute"]).await;
    let peer = fixture.forwarding.as_ref().unwrap().peer.clone();
    let owner_actor = format!("remote:{peer}/{}#{OWNER_SUBJECT}", fixture.oidc.issuer());
    let poll_actor = format!("remote:{peer}/{POLL_ISSUER}#{POLL_SUBJECT}");
    let mut executor_ids = Vec::new();
    for (id, verb, list, selector, vector) in [
        (
            "00000000000000000000000000000091",
            "interrupt",
            ACTIVE_LIST,
            turn_selector("turn-2"),
            INTERRUPT_ADMITTED,
        ),
        (
            "00000000000000000000000000000092",
            "replace",
            INTERRUPTED_LIST,
            execution_selector(),
            REPLACE_ADMITTED,
        ),
    ] {
        fixture.observe(List(list, None)).await;
        let (row, receipt, envelope) = fixture
            .run(id, verb, selector, |request| {
                Some(executor_reply(vector, request, None))
            })
            .await;
        let envelope = envelope.unwrap();
        assert_eq!(
            row.outcome.as_deref(),
            Some("admitted"),
            "{verb}: {receipt}"
        );
        assert_eq!(envelope["request"]["verb"], verb);
        assert_eq!(envelope["remote"]["principal"], owner_actor, "{verb}");
        assert_ne!(envelope["remote"]["principal"], poll_actor);
        let executor_id = envelope["request"]["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(receipt["executor"]["request_id"], executor_id);
        let audit = fixture.authority.audit_records().unwrap();
        for action in ["remote_executor_intent", "remote_executor_outcome"] {
            let mc = audit
                .iter()
                .find(|row| row.action == action && row.request_id.as_deref() == Some(id))
                .unwrap_or_else(|| panic!("{verb}: no {action}"));
            assert_eq!(mc.verb.as_deref(), Some(verb), "{action}");
            assert_eq!(
                mc.executor_request_id.as_deref(),
                Some(executor_id.as_str()),
                "{action}"
            );
            assert_eq!(
                mc.principal.as_deref(),
                Some(fixture.owner.record.principal.as_str())
            );
        }
        executor_ids.push(executor_id);
    }
    let expected: Vec<_> = executor_ids
        .into_iter()
        .flat_map(|id| {
            [
                (id.clone(), owner_actor.clone(), "intent".to_owned(), None),
                (
                    id,
                    owner_actor.clone(),
                    "outcome".to_owned(),
                    Some("forwarded".to_owned()),
                ),
            ]
        })
        .collect();
    assert_eq!(fixture.node_effect_rows(), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn label_edit_rechecks_owner_scope_and_registration_over_mutual_tls() {
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    let directory = tempfile::tempdir().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
    let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
    let node = crate::node::node_name_from_pin(&server_pin).unwrap();
    let peer = crate::node::node_name_from_pin(&client_pin).unwrap();

    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let policy = |subject: &str, scope: Vec<&str>| {
        Arc::new(crate::fed::PeersMap::load_from_json(&json!({
      "peers":{peer.clone():{"address":"127.0.0.1:1","pin":client_pin,"allow":["observe"],"observe_labels":true,"targets":scope}},
      "owner_attested_send":{"accept":{"leaf":client_pin,"owners":[{"issuer":oidc.issuer(),"subject":subject}]}}
    }).to_string()).unwrap())
    };
    let peers_off = policy(OWNER_SUBJECT, vec![ID]);
    let mut fed = crate::executor_forward::tests::state(peers_off.clone());
    Arc::get_mut(&mut fed).unwrap().node_name = node.clone();
    Arc::get_mut(&mut fed).unwrap().agy_config.proc_root = crate::process::LIVE_PROC_ROOT.into();
    let acceptor = crate::fed::make_tls_acceptor(
        &[server.cert.der().clone()],
        &server.signing_key.serialize_der(),
        peers_off,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task_fed = fed.clone();
    let server_task = tokio::spawn(async move {
        crate::fed::run_fed_listener_with_acceptor(listener, task_fed, acceptor)
            .await
            .unwrap();
    });

    let cert = directory.path().join("client.pem");
    let key = directory.path().join("client.key");
    std::fs::write(&cert, client.cert.pem()).unwrap();
    std::fs::write(&key, client.signing_key.serialize_pem()).unwrap();
    let net_config: Config = serde_json::from_value(json!({
        "client_cert": cert, "client_key": key,
        "sources": [
            {"node": node, "address": address, "pin": server_pin,"labels":true},
            {"node": "relayed.leaf", "outbound_only": true, "relay": {"hub": format!("sha256:{}", crate::fed::normalize_pin(&server_pin)), "leaf": "spiffe://fleet/ns/fleet/sa/leaf", "address": address}}
        ]
    }))
    .unwrap();
    let net = Arc::new(Client::new(&net_config).unwrap());

    let settings = crate::mission_control::tests::config(&oidc.issuer());
    let (issuer, authority, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        OWNER_SUBJECT,
    )
    .await;
    issuer.set_remote_executor_client(net.clone());
    let collector = Fixture::command_fixture(issuer.clone()).await;
    collector
        .command_read_hub()
        .set_harness_transcript_client(net.clone());

    let pid = std::process::id();
    let start = crate::process::starttime(&fed.agy_config.proc_root, pid).unwrap();
    let install = |reg: &str| {
        let db = fed.db.lock().unwrap();
        crate::labels::register(&db, "pi", ID, reg, None, Some("/work/old")).unwrap();
        fed.pi_store.write().unwrap().insert(
            ID.into(),
            crate::pi::PiSessionInfo {
                session_id: ID.into(),
                pid,
                name: crate::labels::effective(&db, "pi", ID).unwrap(),
                starttime: start.clone(),
                registered_at: crate::storage::now_epoch_secs(),
                cwd: "/work/old".into(),
                reg: reg.into(),
            },
        );
    };
    install("pi:first");
    let mut socket = browser_socket(&collector, &owner.handle).await;
    let hello=exchange(&mut socket,1,json!({"v":1,"type":"hello","protocol":1,"capabilities":["observe","commands","label_manage_v2"]})).await;
    assert!(
        hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("label_manage_v2")),
        "{hello}"
    );
    let request = |seq: u32, expected: u64| json!({"v":1,"type":"label_set","id":seq,"request_id":format!("{seq:032x}"),"node":node,"endpoint":format!("{ID}@{node}"),"witness":crate::mesh::witness("pi",ID,"pi:first"),"expected_revision":expected,"label":"review"});
    async fn edit(ws: &mut BrowserSocket, value: Value) -> Value {
        ws.send(Message::Text(value.to_string().into()))
            .await
            .unwrap();
        tokio::time::timeout(LIMIT, async {
            loop {
                if let Message::Text(text) = ws.next().await.unwrap().unwrap() {
                    let r: Value = serde_json::from_str(&text).unwrap();
                    if r["type"] == "error" || r["type"] == "label_result" {
                        return r;
                    }
                }
            }
        })
        .await
        .unwrap()
    }
    let reply = edit(&mut socket, request(2, 1)).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["revision"], 2);
    assert_eq!(
        reply["actor"],
        format!("{OWNER_SUBJECT} via Mission Control")
    );
    assert_eq!(reply, edit(&mut socket, request(2, 1)).await);
    assert_eq!(
        edit(&mut socket, request(3, 1)).await["error"],
        "revision_conflict"
    );
    fed.fixture_replace_initial_peers(policy("different", vec![ID]));
    assert_eq!(edit(&mut socket, request(4, 2)).await["error"], "denied");
    fed.fixture_replace_initial_peers(policy(OWNER_SUBJECT, vec![ID]));
    install("pi:next");
    let stale = edit(&mut socket, request(6, 2)).await;
    assert_eq!(stale["error"], "stale_registration", "{stale}");
    let mut forged = request(7, 2);
    forged["actor"] = json!("forged");
    assert_eq!(edit(&mut socket, forged).await["type"], "error");
    let limited = edit(&mut socket, request(8, 2)).await;
    assert_eq!(limited["code"], "rate_limited", "{limited}");
    let management = crate::labels::management::Request {
        issued_at: crate::storage::now_epoch_secs(),
        actor: crate::owner_attested_send::Actor {
            issuer: oidc.issuer(),
            subject: "manager".into(),
            display_name: Some("Editor".into()),
        },
        edit: crate::labels::management::Edit {
            node: node.clone(),
            endpoint: format!("{ID}@{node}"),
            request_id: format!("{:032x}", 9),
            expected_revision: 2,
            label: "second".into(),
            witness: crate::mesh::witness("pi", ID, "pi:next"),
        },
    };
    fed.fixture_replace_initial_peers(policy("manager", vec!["another"]));
    let narrow = net.set_owner_label(&management, || true).await.unwrap();
    assert_eq!(narrow["error"], "denied", "{narrow}");
    let delegated=Arc::new(crate::fed::PeersMap::load_from_json(&json!({
      "peers":{peer.clone():{"address":"127.0.0.1:1","pin":client_pin,"allow":["observe"],"observe_labels":true}},
      "owner_attested_send":{"accept":{"leaf":client_pin,"owners":[{"issuer":oidc.issuer(),"subject":"other"}],
          "label_managers":[{"issuer":oidc.issuer(),"subject":"manager"}]}}
    }).to_string()).unwrap());
    fed.fixture_replace_initial_peers(delegated);
    let allowed = net.set_owner_label(&management, || true).await.unwrap();
    assert_eq!(allowed["actor"], "Editor via Mission Control", "{allowed}");
    assert_eq!(allowed["status"], "ok", "{allowed}");
    assert_eq!(allowed["revision"], 3);
    authority.set_node_masked(&node, true).unwrap();
    let db = fed.db.lock().unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM label_receipts", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        crate::labels::effective(&db, "pi", ID).unwrap().as_deref(),
        Some("second")
    );
    server_task.abort();
}
