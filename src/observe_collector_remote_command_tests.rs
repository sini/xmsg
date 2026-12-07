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
const OWNER_SUBJECT: &str = "saved-owner-subject";

async fn exchange(
    socket: &mut WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    id: u32,
    mut body: Value,
) -> Value {
    body["id"] = json!(id);
    tokio::time::timeout(LIMIT, async {
        socket
            .send(Message::Text(body.to_string().into()))
            .await
            .unwrap();
        loop {
            if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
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

#[tokio::test]
async fn r2c_dispatch_and_stop_over_mutual_tls_use_the_current_browser_owner() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let directory = private_tempdir();
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
    let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
    let node = crate::node::node_name_from_pin(&server_pin).unwrap();
    let peer = crate::node::node_name_from_pin(&client_pin).unwrap();
    let peers = Arc::new(crate::fed::PeersMap::load_from_json(&json!({
        peer.clone(): {"address":"127.0.0.1:1","pin":client_pin,"allow":["observe","executor_observe","execute"]}
    }).to_string()).unwrap());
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
    let server = tokio::spawn(async move {
        crate::fed::run_fed_listener_with_acceptor(listener, task_fed, acceptor)
            .await
            .unwrap();
    });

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

    let cert = directory.path().join("client.pem");
    let key = directory.path().join("client.key");
    std::fs::write(&cert, client.cert.pem()).unwrap();
    std::fs::write(&key, client.signing_key.serialize_pem()).unwrap();
    let remote: RemoteExecutorConfig = serde_json::from_value(json!({
        "node":node,"observe":true,"commands":["dispatch","stop"],
        "actor":{"iss":POLL_ISSUER,"sub":POLL_SUBJECT}
    }))
    .unwrap();
    let mut settings = crate::mission_control::tests::config(&oidc.issuer());
    settings.remote_executors.push(remote.clone());
    let config: Config = serde_json::from_value(json!({
        "client_cert":cert,"client_key":key,
        "sources":[{"node":node,"address":address,"pin":server_pin}]
    }))
    .unwrap();
    let net = Arc::new(Client::new(&config).unwrap());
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
        format!("__Host-mc_session={}", owner.handle)
            .parse()
            .unwrap(),
    );
    request
        .headers_mut()
        .insert("origin", "https://collector.example".parse().unwrap());
    let (mut ws, _) = tokio::time::timeout(LIMIT, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let hello = exchange(
        &mut ws,
        1,
        json!({
            "v":1,"type":"hello","protocol":1,"capabilities":["observe","commands","executor"]
        }),
    )
    .await;
    assert_eq!(hello["type"], "hello", "{hello}");
    assert!(hello["capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("commands")));

    let mut poller = ExecutorPoller::new(node.clone(), std::path::PathBuf::new());
    let controls = crate::observe_fed::test_hooks::controls(&fed);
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
    server.abort();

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
        assert_eq!(envelope["remote"]["peer"], peer);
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
