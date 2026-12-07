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
    let mut rows = 0;
    let gap = tokio::time::timeout(LIMIT, async {
        loop {
            if let Message::Text(text) = ws.next().await.unwrap().unwrap() {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["type"] == "live_rows" && value["sub"] == "r4" {
                    assert_eq!(value["rows"][0]["text"], FIXTURE_ROW);
                    rows += 1;
                } else if value["type"] == "gap" && value["sub"] == "r4" {
                    assert!(!text.contains(FIXTURE_ROW));
                    break value;
                }
            }
        }
    })
    .await
    .expect("withdrawn live view did not end");
    assert_eq!(gap["reason"], "scope_changed");
    assert_eq!(rows, 1);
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
    owner_record: String,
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

impl RemoteApprovalFixture {
    async fn start(reject_once: bool, cut_decision_reply: bool) -> Self {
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
        let mut settings = crate::mission_control::tests::config(&oidc.issuer());
        settings.remote_executors.push(
            serde_json::from_value(json!({
                "node":node,"observe":true,"commands":["decide"],
                "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}
            }))
            .unwrap(),
        );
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
        let (node_directory, lifecycle, approvals) = approval_sockets(fed);
        let expires_at = crate::storage::now_epoch_secs() + 120;
        let carrier = json!({
            "kind":"mission_control","issuer":peer,"subject":format!("{}#{OWNER_SUBJECT}", oidc.issuer()),
            "actor":format!("remote:{peer}/{}#{OWNER_SUBJECT}", oidc.issuer())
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
        let browser = browser(&collector, &owner.handle, true).await;
        Self {
            forwarding,
            authority,
            issuer,
            browser,
            expires_at,
            native_decisions,
            socket_task,
            owner_record: owner.record.record_id,
            _collector: collector,
            _directory: directory,
            _node_directory: node_directory,
            _lifecycle: lifecycle,
        }
    }

    async fn prepare(&mut self, id: &str, decision: &str) -> Value {
        let prepared = exchange(&mut self.browser, 2, json!({
            "v":1,"type":"prepare","request_id":id,"requested_at":chrono::Utc::now().timestamp_millis(),
            "verb":"decide","target":{"node":self.forwarding.node,"selector":{"kind":"execution","session_id":"session-1","generation":1}},
            "params":{"approval_ref":APPROVAL_ID,"decision":decision,"tool_label":"execute","expires_at":self.expires_at}
        })).await;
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
    fixture.authority.revoke(&fixture.owner_record).unwrap();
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
                preferred_username: None,
            },
            &oidc.issuer(),
            None,
            None,
        )
        .unwrap();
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
