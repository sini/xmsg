use super::*;
use crate::enroll_ca::VerifiedClaims;
use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::mission_control::{authority, tests, SESSION_COOKIE};
use crate::observe_collector::tests::Fixture;
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest, MaybeTlsStream};

pub(super) type ClientSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

pub(super) async fn connect(fixture: &Fixture, cookie: &str) -> Result<ClientSocket, Error> {
    connect_with_credential(fixture, header::COOKIE, cookie).await
}

async fn connect_with_credential(
    fixture: &Fixture,
    header: header::HeaderName,
    credential: &str,
) -> Result<ClientSocket, Error> {
    let mut url = reqwest::Url::parse(&fixture.url).unwrap();
    url.set_scheme("ws").unwrap();
    url.set_path(PATH);
    let mut request = url.as_str().into_client_request().unwrap();
    request
        .headers_mut()
        .insert(header.clone(), credential.parse().unwrap());
    if header == header::COOKIE {
        request
            .headers_mut()
            .insert(header::ORIGIN, "https://collector.example".parse().unwrap());
    }
    request
        .headers_mut()
        .insert(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse().unwrap());
    tokio::time::timeout(Duration::from_secs(5), connect_async(request))
        .await
        .unwrap()
        .map(|(socket, _)| socket)
}

pub(super) async fn receive_text(socket: &mut ClientSocket) -> String {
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

pub(super) async fn receive(socket: &mut ClientSocket) -> Value {
    serde_json::from_str(&receive_text(socket).await).unwrap()
}

pub(super) async fn send_json(socket: &mut ClientSocket, value: Value) {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

pub(super) async fn hello(socket: &mut ClientSocket) {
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
    assert_viewer_projection(tests::ViewerEntry::Legacy).await;
}

#[tokio::test]
async fn grants_viewer_shell_and_socket_share_the_scoped_projection() {
    assert_viewer_projection(tests::ViewerEntry::Grant).await;
}

async fn assert_viewer_projection(entry: tests::ViewerEntry) {
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, cookie) = tests::viewer_fixture(&oidc, &directory, entry).await;
    let fixture = Fixture::command_fixture(issuer.clone()).await;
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
    assert!(html.contains("data-viewer=\"true\""));
    assert!(!html.contains("href=\"/device\""));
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

    if matches!(entry, tests::ViewerEntry::Grant) {
        let rows = issuer.authority.audit_records().unwrap();
        assert!(rows.iter().any(|row| row.action == "grant_login"
            && row.grant_name.as_deref() == Some("alice@example.org")));
        assert!(rows.iter().any(|row| row.action == "grant_subscribe"
            && row.grant_name.as_deref() == Some("alice@example.org")
            && row.read_scope.as_deref() == Some(&[authority::Scope::Fleet])));
    }
}

#[tokio::test]
async fn vr4_viewer_shrink_and_removal_close_transport_and_refuse_old_replay() {
    assert_viewer_policy_revokes_scoped_replay(tests::ViewerEntry::Legacy).await;
}

#[tokio::test]
async fn grants_viewer_shrink_and_removal_close_transport_and_refuse_old_replay() {
    assert_viewer_policy_revokes_scoped_replay(tests::ViewerEntry::Grant).await;
}

async fn assert_viewer_policy_revokes_scoped_replay(entry: tests::ViewerEntry) {
    for shrink in [true, false] {
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let (issuer, cookie) = tests::viewer_fixture(&oidc, &directory, entry).await;
        let expires_at = crate::storage::now_epoch_secs() + 300;
        let retained = json!({
            "email":"bob@example.org",
            "scope":[{"kind":"node","node":"fixture.node"}],
            "expires_at":expires_at,
        });
        // Merely adding an unrelated viewer leaves Alice's effective grant unchanged.
        let initial_expiry = issuer.authority.list().unwrap()[0].absolute_expires_at;
        apply_viewer_entries(
            &issuer,
            entry,
            vec![
                retained.clone(),
                json!({
                    "email":"alice@example.org",
                    "scope":[{"kind":"node","node":"fixture.node"}],
                    "expires_at":initial_expiry,
                }),
            ],
        );
        let iss = &issuer.config.issuer;
        let claims = VerifiedClaims {
            provider: iss.clone(),
            iss: iss.clone(),
            sub: "independent-viewer".into(),
            email: Some("bob@example.org".into()),
            email_verified: true,
            hd: None,
            groups: vec![],
            display_name: None,
            preferred_username: None,
        };
        let retained_grant = issuer
            .authority
            .login_with_grants(&claims, iss, None, None, &[], None)
            .unwrap();
        let retained_cookie = format!("{SESSION_COOKIE}={}", retained_grant.handle);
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

        let mut next_policy = vec![retained];
        if shrink {
            next_policy.push(json!({
                "email":"alice@example.org",
                "scope":[{"kind":"session","node":"fixture.node","endpoint":"runner@fixture.node"}],
                "expires_at":initial_expiry,
            }));
        }
        apply_viewer_entries(&issuer, entry, next_policy);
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

fn apply_viewer_entries(issuer: &Issuer, spelling: tests::ViewerEntry, entries: Vec<Value>) {
    match spelling {
        tests::ViewerEntry::Legacy => {
            let policy = serde_json::from_value(json!({"viewer_allowlist": entries})).unwrap();
            issuer.authority.apply_viewer_policy(policy).unwrap();
        }
        tests::ViewerEntry::Grant => {
            let entries = entries
                .iter()
                .map(|entry| {
                    tests::viewer_grant_entry(
                        entry["email"].as_str().unwrap(),
                        entry["scope"][0].clone(),
                        entry["expires_at"].as_i64().unwrap(),
                    )
                })
                .collect::<Vec<_>>();
            let grants = authority::GrantPolicy::new(
                serde_json::from_value(json!(entries)).unwrap(),
                "groups".into(),
                &["fixture.node".into()],
            )
            .unwrap();
            issuer
                .authority
                .apply_login_policy(authority::ViewerPolicy::default(), Some(grants))
                .unwrap();
        }
    }
}

#[tokio::test]
async fn g8_added_narrowing_grant_closes_operator_and_preserves_owner_replay() {
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let broad = json!({"name":"operators","match":{"group":"operators"},"preset":"operator",
        "scope":[{"kind":"fleet"}],"expires_at":"never"});
    let config = serde_json::from_value(json!({
        "public_origin":"https://collector.example",
        "issuer":oidc.issuer(),
        "client_id":"web-client",
        "redirect_uri":"https://collector.example/login/callback",
        "allowlist":["alice@example.org"],
        "native_client_id":"tui-client",
        "grants":[broad.clone()]
    }))
    .unwrap();
    let (issuer, _) =
        tests::exact_command_transport_fixture_with_config(&oidc, &directory, config).await;
    let owner = issuer
        .authority
        .login("alice@example.org", &oidc.issuer(), "owner", None)
        .unwrap();
    let operator_claims = VerifiedClaims {
        provider: oidc.issuer(),
        iss: oidc.issuer(),
        sub: "operator".into(),
        email: Some("operator@example.test".into()),
        email_verified: true,
        hd: None,
        groups: vec![],
        display_name: None,
        preferred_username: None,
    };
    let operator = issuer
        .authority
        .login_with_grants(
            &operator_claims,
            &oidc.issuer(),
            None,
            Some("groups"),
            &["operators".into()],
            None,
        )
        .unwrap();
    let native = issuer
        .authority
        .issue_native(&operator.record.record_id)
        .unwrap();
    let native_bearer = format!("Bearer {}", native.handle);
    let owner_cookie = format!("{SESSION_COOKIE}={}", owner.handle);
    let operator_cookie = format!("{SESSION_COOKIE}={}", operator.handle);
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut owner_socket = connect(&fixture, &owner_cookie).await.unwrap();
    hello(&mut owner_socket).await;
    assert_eq!(subscribe(&mut owner_socket, None).await["mode"], "snapshot");
    let owner_cursor = snapshot_cursor(&mut owner_socket).await;
    let mut operator_socket = connect(&fixture, &operator_cookie).await.unwrap();
    hello(&mut operator_socket).await;
    assert_eq!(
        subscribe(&mut operator_socket, None).await["mode"],
        "snapshot"
    );
    let operator_cursor = snapshot_cursor(&mut operator_socket).await;

    let mut native_socket =
        connect_with_credential(&fixture, header::AUTHORIZATION, &native_bearer)
            .await
            .unwrap();
    hello(&mut native_socket).await;
    assert_eq!(
        subscribe(&mut native_socket, None).await["mode"],
        "snapshot"
    );
    snapshot_cursor(&mut native_socket).await;

    let grants = authority::GrantPolicy::new(
        serde_json::from_value(json!([broad, {
            "name":"narrow","match":{"email":"operator@example.test"},"preset":"viewer",
            "scope":[{"kind":"node","node":"fixture.node"}],"expires_at":"never"
        }]))
        .unwrap(),
        "groups".into(),
        &["fixture.node".into()],
    )
    .unwrap();
    issuer
        .authority
        .apply_login_policy(authority::ViewerPolicy::default(), Some(grants))
        .unwrap();
    async fn policy_close(socket: &mut ClientSocket) -> u16 {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Close(Some(close)) => return u16::from(close.code),
                Message::Text(frame) => {
                    let frame: Value = serde_json::from_str(&frame).unwrap();
                    assert_ne!(frame["type"], "event");
                }
                other => panic!("unexpected invalidation frame {other:?}"),
            }
        }
    }
    let close_codes = tokio::time::timeout(
        Duration::from_millis(issuer.config.revocation_slo_ms),
        async {
            tokio::join!(
                policy_close(&mut operator_socket),
                policy_close(&mut native_socket)
            )
        },
    )
    .await
    .unwrap();
    assert_eq!(close_codes, (4403, 4403));
    assert!(matches!(
        connect_with_credential(&fixture, header::AUTHORIZATION, &native_bearer).await,
        Err(Error::Http(response)) if response.status() == StatusCode::UNAUTHORIZED
    ));
    assert!(
        matches!(connect(&fixture, &operator_cookie).await, Err(Error::Http(response))
        if response.status() == StatusCode::UNAUTHORIZED)
    );
    send_json(
        &mut owner_socket,
        json!({"v":1,"id":6,"type":"unsubscribe","sub":"fleet"}),
    )
    .await;
    assert_eq!(receive(&mut owner_socket).await["type"], "unsubscribed");
    assert_eq!(
        subscribe(&mut owner_socket, Some(&owner_cursor)).await["mode"],
        "resume"
    );

    let viewer = issuer
        .authority
        .login_with_grants(
            &operator_claims,
            &oidc.issuer(),
            None,
            Some("groups"),
            &["operators".into()],
            None,
        )
        .unwrap();
    let viewer_cookie = format!("{SESSION_COOKIE}={}", viewer.handle);
    let mut viewer_socket = connect(&fixture, &viewer_cookie).await.unwrap();
    hello(&mut viewer_socket).await;
    let reply = subscribe(&mut viewer_socket, Some(&operator_cursor)).await;
    assert_eq!(reply["mode"], "snapshot");
    let gap = receive(&mut viewer_socket).await;
    assert_eq!(gap["type"], "gap");
    assert_eq!(gap["reason"], "cursor_invalid");
}

#[tokio::test]
async fn g7b_parent_admin_revoke_closes_native_live_socket() {
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let iss = oidc.issuer();
    let config = serde_json::from_value(json!({
        "public_origin":"https://collector.example",
        "issuer":iss,
        "client_id":"web-client",
        "redirect_uri":"https://collector.example/login/callback",
        "native_client_id":"tui-client",
        "grants":[{
            "name":"operator",
            "match":{"email":"operator@example.test"},
            "preset":"operator",
            "scope":[{"kind":"fleet"}],
            "expires_at":"never"
        }]
    }))
    .unwrap();
    let (issuer, _) =
        tests::exact_command_transport_fixture_with_config(&oidc, &directory, config).await;
    let parent = issuer
        .authority
        .login_with_grants(
            &VerifiedClaims {
                provider: iss.clone(),
                iss: iss.clone(),
                sub: "operator".into(),
                email: Some("operator@example.test".into()),
                email_verified: true,
                hd: None,
                groups: vec![],
                display_name: None,
                preferred_username: None,
            },
            &iss,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    let native = issuer
        .authority
        .issue_native(&parent.record.record_id)
        .unwrap();
    let bearer = format!("Bearer {}", native.handle);
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut socket = connect_with_credential(&fixture, header::AUTHORIZATION, &bearer)
        .await
        .unwrap();
    hello(&mut socket).await;
    assert_eq!(subscribe(&mut socket, None).await["mode"], "snapshot");
    snapshot_cursor(&mut socket).await;

    let listener = super::super::admin::bind(directory.path(), &issuer.authority).unwrap();
    let admin = tokio::spawn(super::super::admin::serve(
        listener,
        issuer.authority.clone(),
        None,
    ));
    super::super::admin::revoke_fixture(directory.path(), &parent.record.record_id).await;
    admin.abort();
    let close = tokio::time::timeout(
        Duration::from_millis(issuer.config.revocation_slo_ms),
        async {
            loop {
                match socket.next().await.unwrap().unwrap() {
                    Message::Close(Some(close)) => return close,
                    Message::Ping(payload) => socket.send(Message::Pong(payload)).await.unwrap(),
                    Message::Text(frame) => {
                        let frame: Value = serde_json::from_str(&frame).unwrap();
                        assert_eq!(frame["type"], "tick");
                    }
                    other => {
                        panic!("unexpected frame while waiting for native revocation: {other:?}")
                    }
                }
            }
        },
    )
    .await
    .expect("admin revoke must close the native's live socket");
    assert_eq!(u16::from(close.code), 4403);
    assert_eq!(close.reason, "revoked");
}
