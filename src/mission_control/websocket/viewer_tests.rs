use super::*;
use crate::enroll_ca::VerifiedClaims;
use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::mission_control::{authority, tests, SESSION_COOKIE};
use crate::observe_collector::tests::Fixture;
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest, MaybeTlsStream};

type ClientSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(fixture: &Fixture, cookie: &str) -> Result<ClientSocket, Error> {
    let mut url = reqwest::Url::parse(&fixture.url).unwrap();
    url.set_scheme("ws").unwrap();
    url.set_path(PATH);
    let mut request = url.as_str().into_client_request().unwrap();
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    request
        .headers_mut()
        .insert(header::ORIGIN, "https://collector.example".parse().unwrap());
    request
        .headers_mut()
        .insert(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse().unwrap());
    tokio::time::timeout(Duration::from_secs(5), connect_async(request))
        .await
        .unwrap()
        .map(|(socket, _)| socket)
}

async fn receive_text(socket: &mut ClientSocket) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Text(text) => {
                    let frame: Value = serde_json::from_str(&text).unwrap();
                    if frame["type"] != "tick" {
                        return text.to_string();
                    }
                }
                Message::Ping(payload) => socket.send(Message::Pong(payload)).await.unwrap(),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    })
    .await
    .unwrap()
}

async fn receive(socket: &mut ClientSocket) -> Value {
    serde_json::from_str(&receive_text(socket).await).unwrap()
}

async fn send_json(socket: &mut ClientSocket, value: Value) {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn hello(socket: &mut ClientSocket) {
    send_json(
        socket,
        json!({"v":1,"id":1,"type":"hello","protocol":1,"capabilities":["observe","activity"]}),
    )
    .await;
    assert_eq!(receive(socket).await["type"], "hello");
}

async fn subscribe(socket: &mut ClientSocket, cursor: Option<&str>) -> Value {
    let mut request = json!({
        "v":1,"id":2,"type":"subscribe","sub":"fleet","scope":{"kind":"fleet"}
    });
    if let Some(cursor) = cursor {
        request["cursor"] = json!(cursor);
    }
    send_json(socket, request).await;
    let reply = receive(socket).await;
    assert_eq!(reply["type"], "subscribed");
    reply
}

async fn snapshot_cursor(socket: &mut ClientSocket) -> String {
    loop {
        let frame = receive(socket).await;
        assert_eq!(frame["type"], "snapshot");
        if frame["final"] == true {
            return frame["cursor"].as_str().unwrap().into();
        }
    }
}

#[tokio::test]
async fn vr3_viewer_shell_and_socket_share_the_scoped_projection() {
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, cookie) = tests::viewer_fixture(&oidc, &directory).await;
    let fixture = Fixture::command_fixture(issuer).await;
    let hub = fixture.command_read_hub();
    let node = |name: &str, revision: u64| {
        serde_json::from_value(json!({
            "node": name, "status":"healthy", "delivery":"live", "history_hidden":false,
            "endpoints_truncated":true, "via_hub":"private-hub",
            "endpoints":[{
                "descriptor":{
                    "id": format!("runner@{name}"), "node":name, "kind":"instance",
                    "harness":"claude", "state":"registered", "label":"private-label",
                    "context":{"worktree":"/private/worktree","generation":1,
                        "updated_at":1,"stale":false}
                },
                "activity":{
                    "state":"working","reason":"contradictory",
                    "state_epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "incarnation":7,"revision":revision,"changed_at":revision,"fresh_at":revision
                }
            }],
            "exchanges":[],
            "source_gaps":[]
        }))
        .unwrap()
    };
    let safe = |text: &str| {
        for canary in [
            "outside.node",
            "private-hub",
            "private-label",
            "/private/",
            "contradictory",
        ] {
            assert!(!text.contains(canary), "out-of-projection data: {canary}");
        }
    };
    hub.seed_nodes_for_test(vec![node("outside.node", 1), node("fixture.node", 1)]);
    let page = reqwest::Client::new()
        .get(&fixture.url)
        .header(header::COOKIE, &cookie)
        .header("Sec-Fetch-Site", "same-origin")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = page.text().await.unwrap();
    assert!(html.contains("runner@fixture.node"));
    safe(&html);

    let mut socket = connect(&fixture, &cookie).await.unwrap();
    hello(&mut socket).await;
    let mut errors = Vec::new();
    for name in ["outside.node", "missing.node"] {
        send_json(
            &mut socket,
            json!({"v":1,"id":5,"type":"subscribe","sub":"denied",
                "scope":{"kind":"node","node":name}}),
        )
        .await;
        errors.push(receive_text(&mut socket).await);
    }
    assert_eq!(errors[0], errors[1]);
    assert_eq!(
        serde_json::from_str::<Value>(&errors[0]).unwrap()["code"],
        "not_found_or_denied"
    );
    assert_eq!(subscribe(&mut socket, None).await["mode"], "snapshot");
    let mut visible = 0;
    let cursor = loop {
        let frame = receive(&mut socket).await;
        assert_eq!(frame["type"], "snapshot");
        safe(&frame.to_string());
        visible += frame["nodes"].as_array().unwrap().len();
        if frame["final"] == true {
            break frame["cursor"].as_str().unwrap().to_owned();
        }
    };
    assert_eq!(visible, 1);
    socket.close(None).await.unwrap();

    hub.seed_nodes_for_test(vec![node("outside.node", 2), node("fixture.node", 2)]);
    let mut socket = connect(&fixture, &cookie).await.unwrap();
    hello(&mut socket).await;
    assert_eq!(
        subscribe(&mut socket, Some(&cursor)).await["mode"],
        "resume"
    );
    let replayed = receive(&mut socket).await;
    assert_eq!(replayed["type"], "event");
    assert_eq!(replayed["seq"], 1);
    assert_eq!(replayed["replayed"], true);
    assert_eq!(replayed["delta"]["descriptor"]["id"], "runner@fixture.node");
    safe(&replayed.to_string());

    hub.seed_nodes_for_test(vec![node("outside.node", 3), node("fixture.node", 3)]);
    let live = receive(&mut socket).await;
    assert_eq!(live["type"], "event");
    assert_eq!(live["seq"], 2);
    assert!(live.get("replayed").is_none());
    assert_eq!(live["delta"]["descriptor"]["id"], "runner@fixture.node");
    safe(&live.to_string());
}

#[tokio::test]
async fn vr4_viewer_shrink_and_removal_close_transport_and_refuse_old_replay() {
    for shrink in [true, false] {
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let (issuer, cookie) = tests::viewer_fixture(&oidc, &directory).await;
        let expires_at = crate::storage::now_epoch_secs() + 300;
        let retained_policy: authority::ViewerPolicy =
            serde_json::from_value(json!({"viewer_allowlist":[{
                "email":"bob@example.org",
                "scope":[{"kind":"node","node":"fixture.node"}],
                "expires_at":expires_at
            }]}))
            .unwrap();
        let mut initial_policy = retained_policy.clone();
        initial_policy
            .viewer_allowlist
            .extend(issuer.config.viewer_allowlist.iter().cloned());
        issuer
            .authority
            .apply_viewer_policy(initial_policy)
            .unwrap();
        let iss = &issuer.config.issuer;
        let retained = issuer
            .authority
            .login_verified(
                &VerifiedClaims {
                    provider: iss.clone(),
                    iss: iss.clone(),
                    sub: "independent-viewer".into(),
                    email: Some("bob@example.org".into()),
                    email_verified: true,
                    hd: None,
                    groups: vec![],
                    preferred_username: None,
                },
                iss,
                None,
                None,
            )
            .unwrap();
        let retained_cookie = format!("{SESSION_COOKIE}={}", retained.handle);
        let fixture = Fixture::command_fixture(issuer.clone()).await;
        let mut retained_socket = connect(&fixture, &retained_cookie).await.unwrap();
        hello(&mut retained_socket).await;
        assert_eq!(
            subscribe(&mut retained_socket, None).await["mode"],
            "snapshot"
        );
        let retained_cursor = snapshot_cursor(&mut retained_socket).await;
        let mut socket = connect(&fixture, &cookie).await.unwrap();
        hello(&mut socket).await;
        assert_eq!(subscribe(&mut socket, None).await["mode"], "snapshot");
        let old_cursor = snapshot_cursor(&mut socket).await;

        // Positive control: the same cursor works before applying policy.
        let mut control = connect(&fixture, &cookie).await.unwrap();
        hello(&mut control).await;
        assert_eq!(
            subscribe(&mut control, Some(&old_cursor)).await["mode"],
            "resume"
        );
        control.close(None).await.unwrap();

        let mut next_policy = retained_policy;
        if shrink {
            let narrowed: authority::ViewerPolicy = serde_json::from_value(json!({"viewer_allowlist":[{
                "email":"alice@example.org",
                "scope":[{"kind":"session","node":"fixture.node","endpoint":"runner@fixture.node"}],
                "expires_at":expires_at
            }]}))
            .unwrap();
            next_policy
                .viewer_allowlist
                .extend(narrowed.viewer_allowlist);
        }
        issuer.authority.apply_viewer_policy(next_policy).unwrap();
        let close = tokio::time::timeout(
            Duration::from_millis(issuer.config.revocation_slo_ms),
            async {
                loop {
                    match socket.next().await.unwrap().unwrap() {
                        Message::Close(Some(close)) => break close,
                        Message::Text(frame) => {
                            let frame: Value = serde_json::from_str(&frame).unwrap();
                            assert_ne!(
                                frame["type"], "event",
                                "event after applying viewer policy"
                            );
                        }
                        other => panic!("unexpected frame during viewer invalidation: {other:?}"),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(u16::from(close.code), 4403);
        assert!(matches!(
            connect(&fixture, &cookie).await,
            Err(Error::Http(response)) if response.status() == StatusCode::UNAUTHORIZED
        ));
        send_json(
            &mut retained_socket,
            json!({"v":1,"id":6,"type":"unsubscribe","sub":"fleet"}),
        )
        .await;
        assert_eq!(receive(&mut retained_socket).await["type"], "unsubscribed");
        assert_eq!(
            subscribe(&mut retained_socket, Some(&retained_cursor)).await["mode"],
            "resume"
        );

        let callback = tests::login(&issuer, &oidc).await;
        if !shrink {
            assert_eq!(callback.status(), StatusCode::UNAUTHORIZED);
            continue;
        }
        assert_eq!(callback.status(), StatusCode::OK);
        let narrow_cookie = callback
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .find_map(|header| {
                let first = header.to_str().ok()?.split(';').next()?;
                first.starts_with(SESSION_COOKIE).then_some(first)
            })
            .unwrap();
        let mut socket = connect(&fixture, narrow_cookie).await.unwrap();
        hello(&mut socket).await;
        assert_eq!(
            subscribe(&mut socket, Some(&old_cursor)).await["mode"],
            "snapshot"
        );
        let gap = receive(&mut socket).await;
        assert_eq!(gap["type"], "gap");
        assert_eq!(gap["reason"], "cursor_invalid");
        snapshot_cursor(&mut socket).await;
    }
}
