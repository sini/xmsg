//! A-4 on the wire: revoking a community identity closes its open socket with 4403 within the
//! revocation SLO, and the same cookie cannot reconnect. Synthetic identities only.

use super::viewer_tests::{connect, hello};
use super::*;
use crate::enroll_ca::VerifiedClaims;
use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::mission_control::{tests, SESSION_COOKIE};
use crate::observe_collector::tests::Fixture;
use std::collections::HashMap;

#[tokio::test]
async fn a4_community_revocation_closes_the_socket_with_4403() {
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = tests::config(&oidc.issuer());
    settings.community.enable = true;
    let issuer = tests::issuer_with_config(&oidc, &directory, false, settings).await;
    issuer
        .authority
        .apply_community_providers(HashMap::from([("fixture".into(), "digest-1".into())]))
        .unwrap();
    let claims = VerifiedClaims {
        provider: "https://community.fixture.test".into(),
        iss: "https://community.fixture.test".into(),
        sub: "member".into(),
        email: None,
        email_verified: false,
        hd: None,
        groups: Vec::new(),
        preferred_username: None,
    };
    let issued = issuer
        .authority
        .login_community("fixture", "digest-1", &claims)
        .unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", issued.handle);
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut socket = connect(&fixture, &cookie).await.unwrap();
    hello(&mut socket).await;

    issuer
        .authority
        .community_revoke("fixture", "https://community.fixture.test", "member")
        .unwrap();
    let close = tokio::time::timeout(
        Duration::from_millis(issuer.config.revocation_slo_ms),
        async {
            loop {
                match socket.next().await.unwrap().unwrap() {
                    Message::Close(Some(close)) => break close,
                    Message::Text(_) | Message::Ping(_) => {}
                    other => panic!("unexpected frame during revocation: {other:?}"),
                }
            }
        },
    )
    .await
    .expect("the socket must close within the revocation SLO");
    assert_eq!(u16::from(close.code), 4403);
    assert!(matches!(
        connect(&fixture, &cookie).await,
        Err(Error::Http(response)) if response.status() == StatusCode::UNAUTHORIZED
    ));
}

/// O-3: removing a provider ends the records it minted with 4403; the other provider's stay.
#[tokio::test]
async fn o3_removing_a_provider_closes_its_sockets_with_4403() {
    use crate::mission_control::community_provider::tests as provider;
    let harness = provider::harness(|_| {}).await;
    let issuer = harness.issuer.clone();
    let (_, a) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let (_, b) = provider::sign_in(&issuer, "b", &harness.b, &[]).await;
    let (a, b) = (
        format!("{SESSION_COOKIE}={}", a.unwrap()),
        format!("{SESSION_COOKIE}={}", b.unwrap()),
    );
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut socket_a = connect(&fixture, &a).await.unwrap();
    hello(&mut socket_a).await;
    let mut socket_b = connect(&fixture, &b).await.unwrap();
    hello(&mut socket_b).await;

    harness
        .replace(
            vec![provider::entry_json("a", &harness.a.issuer())],
            &[&harness.a],
        )
        .await;
    let close = tokio::time::timeout(
        Duration::from_millis(issuer.config.revocation_slo_ms),
        async {
            loop {
                match socket_b.next().await.unwrap().unwrap() {
                    Message::Close(Some(close)) => break close,
                    Message::Text(_) | Message::Ping(_) => {}
                    other => panic!("unexpected frame during removal: {other:?}"),
                }
            }
        },
    )
    .await
    .expect("o3-stream: the removed provider's socket must close within the revocation SLO");
    assert_eq!(u16::from(close.code), 4403);
    let refused = match connect(&fixture, &b).await {
        Err(Error::Http(response)) => response.status(),
        other => panic!("o3-reconnect: the removed provider's cookie reconnected: {other:?}"),
    };
    assert!(refused.is_client_error(), "o3-reconnect: {refused}");
    let quiet = tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            if let Message::Close(_) = socket_a.next().await.unwrap().unwrap() {
                panic!("o3-other: the remaining provider's socket closed");
            }
        }
    })
    .await;
    assert!(quiet.is_err(), "the remaining provider's socket stays open");
    assert!(connect(&fixture, &a).await.is_ok());
}

#[tokio::test]
async fn u3_community_negotiates_only_the_public_roster() {
    use crate::mission_control::community_provider::tests as provider;
    let harness = provider::harness(|_| {}).await;
    let issuer = harness.issuer.clone();
    let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut socket = connect(&fixture, &format!("{SESSION_COOKIE}={}", member.unwrap()))
        .await
        .unwrap();
    socket
        .send(Message::Text(
            json!({"v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":["public_roster","observe","commands","live_view"]})
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let Message::Text(reply) = socket.next().await.unwrap().unwrap() else {
        panic!("expected hello");
    };
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["capabilities"], json!(["public_roster"]));

    use super::viewer_tests::{receive, send_json};
    let owner = issuer
        .authority
        .login("alice@example.org", &harness.owner.issuer(), "owner", None)
        .unwrap();
    let mut owner_socket = connect(&fixture, &format!("{SESSION_COOKIE}={}", owner.handle))
        .await
        .unwrap();
    send_json(
        &mut owner_socket,
        json!({"v":1,"type":"hello","id":1,"protocol":1,
        "capabilities":["public_roster","observe"]}),
    )
    .await;
    assert_eq!(
        receive(&mut owner_socket).await["capabilities"],
        json!(["observe"])
    );
}

#[tokio::test]
async fn u3_roster_evicts_a_withdrawn_generation_on_the_next_export_poll() {
    use super::viewer_tests::{receive, send_json};
    use crate::mission_control::community_provider::tests as provider;
    use crate::mission_control::public_projection::{tests::source, Poll, PrivateCounterparty};
    let harness = provider::harness(|settings| {
        settings.community.private_counterparty = PrivateCounterparty::Masked;
    })
    .await;
    let issuer = harness.issuer.clone();
    let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let hub = fixture.command_read_hub();
    let mut socket = connect(&fixture, &cookie).await.unwrap();
    send_json(&mut socket, json!({"v":1,"type":"hello","id":1,"protocol":1,
        "capabilities":["public_roster","history","harness_transcript","message_body","pane_view","live_view"]})).await;
    assert_eq!(
        receive(&mut socket).await["capabilities"],
        json!(["public_roster", "harness_transcript"])
    );
    let request = json!({"v":1,"type":"subscribe","id":2,"sub":"public","scope":{"kind":"fleet"}});
    send_json(&mut socket, request.clone()).await;
    assert_eq!(
        receive(&mut socket).await["roster"],
        json!({"nodes":[],"events":[]})
    );

    hub.public_poll.send_replace(Arc::new(Poll {
        nodes: vec![source("first.fixture"), source("second.fixture")],
    }));
    let initial = receive(&mut socket).await;
    assert_eq!(initial["type"], "public_roster_changed");
    assert_eq!(initial["roster"]["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(initial["roster"]["events"][0]["to"], "Private");
    assert!(!initial.to_string().contains("worktree-canary"));

    let mut withdrawn = source("first.fixture");
    withdrawn.endpoints[0].verdict =
        crate::public_selection::Verdict::Private(crate::public_selection::Why::ForcePrivate);
    let mut private = source("private.fixture");
    private.endpoints[0].verdict =
        crate::public_selection::Verdict::Private(crate::public_selection::Why::NoRule);
    hub.public_poll.send_replace(Arc::new(Poll {
        nodes: vec![withdrawn, source("second.fixture"), private],
    }));
    let change = receive(&mut socket).await;
    assert_eq!(change["type"], "public_roster_changed");
    assert_eq!(
        change["removed"],
        json!([{"node":"first.fixture","name":"public-session"}])
    );
    assert_eq!(change["roster"]["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(change["roster"]["nodes"][0]["name"], "second.fixture");
    assert_eq!(change["roster"]["events"].as_array().unwrap().len(), 1);

    let mut reconnect = connect(&fixture, &cookie).await.unwrap();
    send_json(
        &mut reconnect,
        json!({"v":1,"type":"hello","id":1,"protocol":1,
        "capabilities":["public_roster"]}),
    )
    .await;
    let _ = receive(&mut reconnect).await;
    send_json(&mut reconnect, request).await;
    assert!(!receive(&mut reconnect)
        .await
        .to_string()
        .contains("first.fixture"));

    let mut refusals = Vec::new();
    for node in ["first.fixture", "never.fixture", "private.fixture"] {
        send_json(
            &mut socket,
            json!({"v":1,"type":"transcript","id":3,
            "node":node,"message_id":"synthetic-id"}),
        )
        .await;
        let refusal = super::viewer_tests::receive_text(&mut socket).await;
        assert_eq!(
            serde_json::from_str::<Value>(&refusal).unwrap()["code"],
            "not_found_or_denied"
        );
        refusals.push(refusal);
    }
    assert!(refusals.windows(2).all(|pair| pair[0] == pair[1]));
    for node in ["first.fixture", "never.fixture", "private.fixture"] {
        for scope in [
            json!({"kind":"live_view","node":node,"session_id":"synthetic-session","generation":1}),
            json!({"kind":"session","node":node,"endpoint":format!("svc-synthetic@{node}")}),
            json!({"kind":"node","node":node}),
        ] {
            send_json(
                &mut socket,
                json!({"v":1,"type":"subscribe","id":3,"sub":"refused","scope":scope}),
            )
            .await;
            assert_eq!(
                super::viewer_tests::receive_text(&mut socket).await,
                refusals[0]
            );
        }
    }

    for request in [
        json!({"v":1,"type":"history","id":3,"scope":{"kind":"fleet"}}),
        json!({"v":1,"type":"message_body","id":3,"node":"second.fixture","message_id":"synthetic-id"}),
        json!({"v":1,"type":"harness_transcript","id":3,"node":"second.fixture",
            "session":"00000000-0000-0000-0000-000000000001"}),
    ] {
        send_json(&mut socket, request).await;
        assert_eq!(
            super::viewer_tests::receive_text(&mut socket).await,
            refusals[0]
        );
    }
}

#[tokio::test]
async fn u3_rechecks_the_poll_after_projection_before_handoff() {
    use super::viewer_tests::{receive, send_json};
    use crate::mission_control::community_provider::tests as provider;
    use crate::mission_control::public_projection::{tests::source, Poll};
    let harness = provider::harness(|_| {}).await;
    let issuer = harness.issuer.clone();
    let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let hub = fixture.command_read_hub();
    hub.public_poll.send_replace(Arc::new(Poll {
        nodes: vec![source("stale-canary.fixture")],
    }));
    let gate = issuer.authority.arm_projection_gate(true);
    let mut socket = connect(&fixture, &format!("{SESSION_COOKIE}={}", member.unwrap()))
        .await
        .unwrap();
    send_json(
        &mut socket,
        json!({"v":1,"type":"hello","id":1,"protocol":1,
        "capabilities":["public_roster"]}),
    )
    .await;
    let _ = receive(&mut socket).await;
    let subscribe =
        json!({"v":1,"type":"subscribe","id":2,"sub":"public","scope":{"kind":"fleet"}});
    send_json(&mut socket, subscribe.clone()).await;
    tokio::time::timeout(Duration::from_secs(5), gate.ready.notified())
        .await
        .expect("roster did not reach the projection barrier");
    hub.public_poll.send_replace(Arc::new(Poll::default()));
    gate.release.notify_one();
    let refusal = receive(&mut socket).await;
    assert_eq!(
        refusal["code"], "not_found_or_denied",
        "the stale poll crossed handoff: {refusal}"
    );
    send_json(&mut socket, subscribe).await;
    assert_eq!(
        receive(&mut socket).await["roster"],
        json!({"nodes":[],"events":[]})
    );
}

#[tokio::test]
async fn u4a_community_ws_transcript_and_message_body_refusal() {
    use super::viewer_tests::{receive, send_json};
    use crate::mission_control::community_provider::tests as provider;

    struct StubPublicFetcher;
    impl crate::mission_control::upstream::TranscriptFetcher for StubPublicFetcher {
        fn fetch_message_body<'a>(
            &'a self,
            _node: &'a str,
            _message_id: &'a str,
        ) -> crate::mission_control::upstream::MessageBodyFuture<'a> {
            Box::pin(async { Err(crate::observe_collector_net::Error::Denied) })
        }

        fn fetch_replies<'a>(
            &'a self,
            _node: &'a str,
            _message_id: &'a str,
            _after: Option<i64>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            crate::observe_export::ExportRepliesResponse,
                            crate::observe_collector_net::Error,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err(crate::observe_collector_net::Error::Denied) })
        }

        fn fetch_public_replies<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
            _after: Option<i64>,
            private_counterparty: crate::mission_control::public_projection::PrivateCounterparty,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            crate::observe_export::PublicRepliesResponse,
                            crate::observe_collector_net::Error,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let replier = match private_counterparty {
                crate::mission_control::public_projection::PrivateCounterparty::Label => {
                    "secret-label".to_owned()
                }
                crate::mission_control::public_projection::PrivateCounterparty::Masked => {
                    "Private".to_owned()
                }
            };
            Box::pin(async move {
                Ok(crate::observe_export::PublicRepliesResponse {
                    v: 2,
                    node: node.to_owned(),
                    message_id: message_id.to_owned(),
                    replies: vec![crate::observe_export::PublicReplyItem {
                        seq: 1,
                        created_at: 1700000000,
                        replier,
                        text: "public-reply".to_owned(),
                        truncated: false,
                    }],
                    has_more: false,
                })
            })
        }
    }

    let harness = provider::harness(|settings| {
        settings.community.capabilities = vec![
            crate::mission_control::authority::CommunityCapability::PublicRoster,
            crate::mission_control::authority::CommunityCapability::PublicMessages,
        ];
        settings.community.private_counterparty =
            crate::mission_control::public_projection::PrivateCounterparty::Masked;
    })
    .await;
    let issuer = harness.issuer.clone();
    let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let hub = fixture.command_read_hub();
    hub.set_transcript_fetcher(Arc::new(StubPublicFetcher));
    hub.public_poll
        .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
            nodes: vec![crate::mission_control::public_projection::tests::source(
                "node-a",
            )],
        }));

    let mut socket = connect(&fixture, &cookie).await.unwrap();
    send_json(
        &mut socket,
        json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
    )
    .await;
    let _ = receive(&mut socket).await;

    // 1. Public X7 transcript succeeds and carries only community fields.
    send_json(
        &mut socket,
        json!({"v":1,"type":"transcript","id":2,"node":"node-a","message_id":"m1"}),
    )
    .await;
    let ok = receive(&mut socket).await;
    assert_eq!(ok["type"], "transcript");
    assert_eq!(ok["replies"][0]["replier"], "Private");
    assert_eq!(ok["replies"][0]["text"], "public-reply");
    assert!(ok["replies"][0].get("replier_session_id").is_none());
    assert!(ok.get("endpoints").is_none());

    // 2. MessageBody stays refused for Community even though it shares the X7 branch.
    send_json(
        &mut socket,
        json!({"v":1,"type":"message_body","id":3,"node":"node-a","message_id":"m1"}),
    )
    .await;
    let denied_body = receive(&mut socket).await;
    assert_eq!(denied_body["code"], "not_found_or_denied");

    // 3. HarnessTranscript stays refused for Community when PublicTranscripts is not enabled.
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":4,"node":"node-a","session":"s1"}),
    )
    .await;
    let denied_harness = receive(&mut socket).await;
    assert_eq!(denied_harness["code"], "not_found_or_denied");
}

#[tokio::test]
async fn u4b_community_ws_harness_transcript_negotiation_and_refusal() {
    use super::viewer_tests::{receive, send_json};
    use crate::mission_control::authority::CommunityCapability;
    use crate::mission_control::community_provider::tests as provider;

    let harness = provider::harness(|settings| {
        settings.community.capabilities = vec![
            CommunityCapability::PublicRoster,
            CommunityCapability::PublicMessages,
            CommunityCapability::PublicTranscripts,
        ];
    })
    .await;
    let issuer = harness.issuer.clone();
    let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut socket = connect(&fixture, &cookie).await.unwrap();

    send_json(
        &mut socket,
        json!({
            "v": 1,
            "type": "hello",
            "id": 1,
            "protocol": 1,
            "capabilities": ["public_roster", "transcript", "harness_transcript"]
        }),
    )
    .await;
    let hello = receive(&mut socket).await;
    assert_eq!(hello["type"], "hello");
    let caps = hello["capabilities"].as_array().unwrap();
    assert!(caps.iter().any(|c| c == "harness_transcript"), "{hello}");

    // Requesting a non-public / unknown session returns opaque not_found_or_denied.
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":2,"node":"node-a","session":"11111111-1111-4111-8111-111111111111"}),
    )
    .await;
    let denied = receive(&mut socket).await;
    assert_eq!(denied["code"], "not_found_or_denied");

    // Without PublicTranscripts capability, harness_transcript is NOT negotiated even when offered.
    let harness_no_cap = provider::harness(|settings| {
        settings.community.capabilities = vec![CommunityCapability::PublicRoster];
    })
    .await;
    let (_, member_no_cap) =
        provider::sign_in(&harness_no_cap.issuer, "a", &harness_no_cap.a, &[]).await;
    let cookie_no_cap = format!("{SESSION_COOKIE}={}", member_no_cap.unwrap());
    let fixture_no_cap = Fixture::command_fixture(harness_no_cap.issuer.clone()).await;
    let mut socket_no_cap = connect(&fixture_no_cap, &cookie_no_cap).await.unwrap();
    send_json(
        &mut socket_no_cap,
        json!({
            "v": 1,
            "type": "hello",
            "id": 1,
            "protocol": 1,
            "capabilities": ["public_roster", "harness_transcript"]
        }),
    )
    .await;
    let hello_no_cap = receive(&mut socket_no_cap).await;
    let caps_no_cap = hello_no_cap["capabilities"].as_array().unwrap();
    assert!(
        !caps_no_cap.iter().any(|c| c == "harness_transcript"),
        "{hello_no_cap}"
    );
}

#[tokio::test]
async fn u4b_community_ws_e2e_collector_read_and_handoff_refusal() {
    use super::viewer_tests::{receive, send_json};
    use crate::mission_control::authority::CommunityCapability;
    use crate::mission_control::community_provider::tests as provider;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::os::unix::fs::MetadataExt;
    use tower::ServiceExt;

    const CODEX_SESS: &str = "11111111-1111-4111-8111-111111111111";

    // 1. Real node with real-layout Codex rollout (sessions/YYYY/MM/DD/rollout-<ts>-<id>.jsonl)
    //    and NO hand-injected positions: public_selection::observe(&fed) produces the cut.
    let dir = tempfile::tempdir().unwrap();
    let conn = rusqlite::Connection::open(dir.path().join("xmsg.db")).unwrap();
    crate::storage::init_db(&conn).unwrap();
    let mut peers = crate::fed::PeersMap::empty();
    peers
        .insert(crate::fed::PeerConfig {
            name: "collector".to_owned(),
            address: String::new(),
            pin: Some("pin-collector".to_owned()),
            ca: None,
            identities: None,
            allow: vec!["observe".to_owned()],
            observe_labels: true,
            observe_transcript: true,
            observe_public: true,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        })
        .unwrap();
    let fed = Arc::new(crate::fed::FedState {
        discovery: Default::default(),
        node_name: "node-a".to_owned(),
        peers: Arc::new(peers).into(),
        cert_der: vec![],
        cert_chain_der: vec![],
        key_der: vec![],
        rate_limiter: Arc::new(crate::fed::RateLimiter::new(600, 200)),
        db: Arc::new(std::sync::Mutex::new(conn)),
        sessions_dirs: vec![dir.path().join("sessions")],
        agy_config: crate::agy::AgyConfig {
            presence_dir: dir.path().join("presence"),
            brain_dir: dir.path().join("brain"),
            proc_root: dir.path().join("proc"),
            ..Default::default()
        },
        agy_store: crate::agy::new_agy_store(),
        pi_store: crate::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: crate::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 1024 * 1024,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(60),
        list_queries: Default::default(),
    });
    let codex_home = dir.path().join("codex-home");
    let nested = codex_home.join("sessions/2026/11/04");
    std::fs::create_dir_all(&nested).unwrap();
    let codex_home = codex_home.canonicalize().unwrap();
    let rollout = nested.join(format!("rollout-2026-11-04T17-12-20-{CODEX_SESS}.jsonl"));
    let codex_cwd = dir.path().join("pub/codex");
    std::fs::create_dir_all(&codex_cwd).unwrap();
    let codex_cwd = codex_cwd.canonicalize().unwrap();
    let header = json!({"type":"session_meta","payload":{"id":CODEX_SESS,"session_id":CODEX_SESS}})
        .to_string()
        + "\n";
    let pre = json!({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"u4b-ws-pre-secret"}]}}).to_string() + "\n";
    let post = json!({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"u4b-ws-post-public"}]}}).to_string() + "\n";
    std::fs::write(&rollout, format!("{header}{pre}")).unwrap();
    let codex_exe = dir.path().join("bin/codex");
    std::fs::create_dir_all(codex_exe.parent().unwrap()).unwrap();
    std::fs::write(&codex_exe, b"").unwrap();
    let codex_exe = codex_exe.canonicalize().unwrap();
    let lock_dir = codex_home.join("thread-writer-locks");
    std::fs::create_dir_all(&lock_dir).unwrap();
    let lock_path = lock_dir.join(format!("{CODEX_SESS}.lock"));
    std::fs::write(&lock_path, b"").unwrap();
    let lock_meta = std::fs::metadata(&lock_path).unwrap();
    let proc_41 = fed.agy_config.proc_root.join("41");
    std::fs::create_dir_all(&proc_41).unwrap();
    std::fs::write(
        proc_41.join("stat"),
        format!("41 (codex) S {} 111", ["0"; 18].join(" ")),
    )
    .unwrap();
    std::os::unix::fs::symlink(&codex_cwd, proc_41.join("cwd")).unwrap();
    std::os::unix::fs::symlink(&codex_exe, proc_41.join("exe")).unwrap();
    std::fs::create_dir_all(proc_41.join("fd")).unwrap();
    std::fs::create_dir_all(proc_41.join("fdinfo")).unwrap();
    std::os::unix::fs::symlink(&lock_path, proc_41.join("fd/3")).unwrap();
    std::fs::write(
        proc_41.join("fdinfo/3"),
        format!(
            "pos:\t0\nflags:\t02100002\nino:\t{}\nlock:\t1: FLOCK  ADVISORY  WRITE 41 {:02x}:{:02x}:{} 0 EOF\n",
            lock_meta.ino(),
            crate::agy::dev_major(lock_meta.dev()),
            crate::agy::dev_minor(lock_meta.dev()),
            lock_meta.ino(),
        ),
    )
    .unwrap();
    let rt = crate::codex::init_for_db(
        &fed.db,
        crate::codex::CodexConfig {
            trusted_codex_exes: vec![codex_exe],
            codex_homes: vec![codex_home],
            proc_root: fed.agy_config.proc_root.clone(),
            ..Default::default()
        },
    );
    {
        let mut guard = rt.lock().unwrap();
        let cfg_codex = guard.config.clone();
        guard
            .store
            .register_fresh_root(
                &cfg_codex,
                crate::codex::FreshRootRegistration {
                    owner_pid: 41,
                    owner_starttime: "111",
                    root_id: CODEX_SESS,
                    cwd_hint: Some(codex_cwd.to_str().unwrap()),
                    label_override: Some("codex-ws"),
                    allow_candidate: false,
                },
            )
            .unwrap();
        let db = fed.db.lock().unwrap();
        let snap = guard
            .store
            .live_roots(&cfg_codex)
            .into_iter()
            .next()
            .unwrap();
        crate::storage::upsert_codex_root(&db, &snap).unwrap();
    }
    crate::harness_transcript::install(
        &fed.db,
        crate::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    let sel_cfg = crate::public_selection::Config {
        public_roots: vec![dir.path().join("pub")],
        private_roots: vec![dir.path().join("priv")],
        rules: std::collections::BTreeSet::from([crate::public_selection::Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
    };
    let obs = crate::public_selection::observe(&fed);
    {
        let mut db = fed.db.lock().unwrap();
        crate::public_selection::reconcile(&mut db, &sel_cfg, &obs, 100).unwrap();
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&rollout)
        .unwrap();
    std::io::Write::write_all(&mut f, post.as_bytes()).unwrap();
    let app = crate::fed::build_fed_router(fed.clone());
    let peers_map = fed.current_peers();
    let peer_cfg = peers_map.get_peer_config("collector").unwrap();
    let mut req = HttpRequest::builder()
        .method("POST")
        .uri("/fed/v2/observe/harness-transcript")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "session": CODEX_SESS,
                "scope": "0123456789abcdef0123456789abcdef",
                "cursor": null,
                "page": 1,
                "audience": "public"
            }))
            .unwrap(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(Arc::new(crate::fed::AuthenticatedPeer {
            leaf_authority: crate::fed::LeafAuthority {
                pin: "pin-collector".to_owned(),
                uris: Vec::new(),
                not_after: i64::MAX,
                mode: crate::fed::AdmissionMode::Pin,
            },
            name: "collector".to_owned(),
            pin: "pin-collector".to_owned(),
            uri: None,
            certificate_has_uri: false,
            user: String::new(),
            remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        }));
    req.extensions_mut()
        .insert(crate::observe_fed::TlsAdmission {
            peers: peers_map,
            config: peer_cfg,
        });
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let node_body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();

    // 2. Wire real collector net Fixture + Community WS with PublicTranscripts.
    let net = crate::observe_collector_net::tests::Fixture::new().await;
    let client = Arc::new(crate::observe_collector_net::Client::new(&net.load().unwrap()).unwrap());
    let node_name = client.sources[0].node.clone();
    let held_page = serde_json::to_vec(&json!({
        "events": [{"kind": "message", "role": "user", "content": {"text": "HELD-U6-PAGE", "truncated": false}}],
        "ignored_records": 0,
        "oversized_records": 0,
        "malformed_records": 0,
        "earlier_window_omitted": false,
        "incomplete_tail": false
    }))
    .unwrap();
    net.set_responses(&[
        ("200 OK", "Content-Type: application/json\r\n", &node_body),
        ("404 Not Found", "", b""),
        ("200 OK", "Content-Type: application/json\r\n", &held_page),
    ]);

    let harness = provider::harness(|settings| {
        settings.community.capabilities = vec![
            CommunityCapability::PublicRoster,
            CommunityCapability::PublicMessages,
            CommunityCapability::PublicTranscripts,
        ];
    })
    .await;
    let issuer = harness.issuer.clone();
    let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
    let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let hub = fixture.command_read_hub();
    hub.set_harness_transcript_client(client);
    let mut src = crate::mission_control::public_projection::tests::source(&node_name);
    src.endpoints[0].key.session_id = CODEX_SESS.to_owned();
    hub.public_poll
        .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
            nodes: vec![src],
        }));

    let mut socket = connect(&fixture, &cookie).await.unwrap();
    send_json(
        &mut socket,
        json!({
            "v": 1,
            "type": "hello",
            "id": 1,
            "protocol": 1,
            "capabilities": ["public_roster", "transcript", "harness_transcript"]
        }),
    )
    .await;
    let hello = receive(&mut socket).await;
    assert_eq!(hello["type"], "hello");

    // End-to-end community read succeeds (C1/C2/C3 fixed) and serves only post-activation text.
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":2,"node":node_name,"session":CODEX_SESS}),
    )
    .await;
    let ok = receive(&mut socket).await;
    assert_eq!(ok["type"], "harness_transcript", "{ok}");
    let ok_str = ok.to_string();
    assert!(ok_str.contains("u4b-ws-post-public"), "{ok_str}");
    assert!(!ok_str.contains("u4b-ws-pre-secret"), "{ok_str}");

    // C6: node 404 maps to opaque not_found_or_denied (not unavailable).
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":3,"node":node_name,"session":CODEX_SESS}),
    )
    .await;
    let node_404 = receive(&mut socket).await;
    assert_eq!(node_404["code"], "not_found_or_denied", "{node_404}");

    // Mid-flight withdrawal between capture_public precheck and complete_public handoff
    // must refuse and never release HELD-U6-PAGE (kills M14/M15/M19).
    net.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    let req_before = net.requests.load(std::sync::atomic::Ordering::SeqCst);
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":4,"node":node_name,"session":CODEX_SESS}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while net.requests.load(std::sync::atomic::Ordering::SeqCst) == req_before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("collector request reached net fixture");
    hub.public_poll
        .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
            nodes: vec![],
        }));
    net.hold.store(false, std::sync::atomic::Ordering::SeqCst);
    let frame = receive(&mut socket).await;
    assert_eq!(frame["code"], "not_found_or_denied", "{frame}");
    assert!(!frame.to_string().contains("HELD-U6-PAGE"), "{frame}");
}

// ---- community WS handoff and refusal tests ----
mod u4a_handoff_and_refusal_tests {
    use super::super::viewer_tests::{receive, send_json};
    use super::*;
    use crate::mission_control::community_provider::tests as provider;
    use crate::observe_export::{PublicRepliesResponse, PublicReplyItem};

    #[derive(Clone)]
    struct Gated {
        go: Arc<tokio::sync::Notify>,
        entered: Arc<tokio::sync::Notify>,
        err: bool,
    }
    type RepFut<'a, T> = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<T, crate::observe_collector_net::Error>>
                + Send
                + 'a,
        >,
    >;
    impl crate::mission_control::upstream::TranscriptFetcher for Gated {
        fn fetch_message_body<'a>(
            &'a self,
            _n: &'a str,
            _m: &'a str,
        ) -> crate::mission_control::upstream::MessageBodyFuture<'a> {
            Box::pin(async { Err(crate::observe_collector_net::Error::Denied) })
        }
        fn fetch_replies<'a>(
            &'a self,
            _n: &'a str,
            _m: &'a str,
            _a: Option<i64>,
        ) -> RepFut<'a, crate::observe_export::ExportRepliesResponse> {
            Box::pin(async { Err(crate::observe_collector_net::Error::Denied) })
        }
        fn fetch_public_replies<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
            _a: Option<i64>,
            _m: crate::mission_control::public_projection::PrivateCounterparty,
        ) -> RepFut<'a, PublicRepliesResponse> {
            let me = self.clone();
            Box::pin(async move {
                me.entered.notify_one();
                me.go.notified().await;
                if me.err {
                    return Err(crate::observe_collector_net::Error::EndpointNotFound);
                }
                Ok(PublicRepliesResponse {
                    v: 2,
                    node: node.to_owned(),
                    message_id: message_id.to_owned(),
                    replies: vec![PublicReplyItem {
                        seq: 1,
                        created_at: 1,
                        replier: "Private".into(),
                        text: "HELD-PAGE".into(),
                        truncated: false,
                    }],
                    has_more: false,
                })
            })
        }
    }

    async fn setup(err: bool) -> (provider::Harness, Fixture, Gated, String) {
        let harness = provider::harness(|_| {}).await;
        let issuer = harness.issuer.clone();
        let (_, member) =
            provider::sign_in(&issuer, "a", &harness.a, &[("sub", json!("sub-a"))]).await;
        let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
        let fixture = Fixture::command_fixture(issuer.clone()).await;
        let g = Gated {
            go: Arc::new(tokio::sync::Notify::new()),
            entered: Arc::new(tokio::sync::Notify::new()),
            err,
        };
        fixture
            .command_read_hub()
            .set_transcript_fetcher(Arc::new(g.clone()));
        fixture
            .command_read_hub()
            .public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![crate::mission_control::public_projection::tests::source(
                    "node-a",
                )],
            }));
        (harness, fixture, g, cookie)
    }

    async fn outcome(
        socket: &mut (impl futures_util::StreamExt<
            Item = Result<Message, tokio_tungstenite::tungstenite::Error>,
        > + Unpin),
    ) -> String {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), socket.next()).await {
                Ok(Some(Ok(Message::Text(t)))) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["re"] == 2 || v["id"] == 2 || v["type"] == "error" {
                        return v.to_string();
                    }
                }
                Ok(Some(Ok(Message::Close(c)))) => return format!("close {c:?}"),
                Ok(Some(Ok(_))) => {}
                other => return format!("end {other:?}"),
            }
        }
    }

    async fn held(arm: u8) -> String {
        let (h, fixture, g, cookie) = setup(false).await;
        let hub = fixture.command_read_hub();
        let mut socket = connect(&fixture, &cookie).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        if arm == 2 {
            hub.public_poll.send_replace(Arc::new(
                crate::mission_control::public_projection::Poll { nodes: vec![] },
            ));
        }
        send_json(
            &mut socket,
            json!({"v":1,"type":"transcript","id":2,"node":"node-a","message_id":"m1"}),
        )
        .await;
        if arm != 2 {
            g.entered.notified().await;
            match arm {
                0 => {
                    hub.public_poll.send_replace(Arc::new(
                        crate::mission_control::public_projection::Poll { nodes: vec![] },
                    ));
                }
                1 => {
                    h.issuer
                        .authority
                        .community_revoke("a", &h.a.issuer(), "sub-a")
                        .unwrap();
                }
                _ => {}
            }
            g.go.notify_one();
        }
        let out = outcome(&mut socket).await;
        eprintln!("PROBE-HANDOFF arm={arm}: {out}");
        out
    }

    /// CHECK (7) collector arm, finding: a held page across a source withdrawal the collector saw.
    #[tokio::test]
    async fn probe_handoff_withdrawal_finding() {
        assert!(
            !held(0).await.contains("HELD-PAGE"),
            "held page released after the collector saw the source withdrawal"
        );
    }
    /// Control: revoke between fetch and handoff is refused (the builder's recheck).
    #[tokio::test]
    async fn probe_handoff_revoke_control() {
        assert!(!held(1).await.contains("HELD-PAGE"));
    }
    /// Control: the collector precheck refuses a node absent from the public feed.
    #[tokio::test]
    async fn probe_handoff_precheck_control() {
        let o = held(2).await;
        assert!(o.contains("not_found_or_denied"), "{o}");
    }
    /// Control: the plain release (arm 3: nothing changes) delivers the page, so the arms discriminate.
    #[tokio::test]
    async fn probe_handoff_plain_control() {
        assert!(held(3).await.contains("HELD-PAGE"));
    }

    /// CHECK (4) collector arm: the refusal code for an item the node refuses (absent, private or
    /// withdrawn: node 404) versus the collector's own refusal.
    #[tokio::test]
    async fn probe_refusal_codes() {
        let (_h, fixture, g, cookie) = setup(true).await;
        let mut socket = connect(&fixture, &cookie).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        send_json(
            &mut socket,
            json!({"v":1,"type":"transcript","id":2,"node":"node-a","message_id":"m-private"}),
        )
        .await;
        g.entered.notified().await;
        g.go.notify_one();
        let node_refused = outcome(&mut socket).await;
        send_json(
            &mut socket,
            json!({"v":1,"type":"transcript","id":2,"node":"node-x","message_id":"m-private"}),
        )
        .await;
        let collector_refused = outcome(&mut socket).await;
        eprintln!(
            "PROBE-P3 node-404 item: {node_refused}\nPROBE-P3 non-public node: {collector_refused}"
        );
        assert!(
            node_refused.contains("not_found_or_denied"),
            "spec §2.4: private item refusal is not_found_or_denied"
        );
    }
}

mod u5a_budgets {
    use super::viewer_tests::{connect, hello};
    use super::*;
    use crate::mission_control::authority;
    use crate::mission_control::budgets::{Budgets, Mode};
    use crate::mission_control::community_login::{LoginBudget, Refused as LoginRefused};
    use crate::mission_control::limits::ReadLimits;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    fn owner_claims(iss: &str) -> VerifiedClaims {
        VerifiedClaims {
            provider: iss.to_owned(),
            iss: iss.to_owned(),
            sub: "alice-owner".into(),
            email: Some("alice@example.org".into()),
            email_verified: true,
            hd: None,
            groups: Vec::new(),
            preferred_username: None,
        }
    }

    async fn setup_ws_fixture(
        connections_global: usize,
        community_cfg: authority::CommunityConfig,
    ) -> (
        Oidc,
        tempfile::TempDir,
        Arc<Issuer>,
        Fixture,
        Vec<String>,
        String,
    ) {
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = tests::config(&oidc.issuer());
        settings.session_limits.connections_global = connections_global;
        settings.community = community_cfg;
        let issuer = tests::issuer_with_config(&oidc, &directory, false, settings).await;
        issuer
            .authority
            .apply_community_providers(HashMap::from([("fixture".into(), "digest-1".into())]))
            .unwrap();
        let claims = VerifiedClaims {
            provider: "https://community.fixture.test".into(),
            iss: "https://community.fixture.test".into(),
            sub: "u5-member".into(),
            email: None,
            email_verified: false,
            hd: None,
            groups: Vec::new(),
            preferred_username: None,
        };
        let mut cookies = Vec::new();
        for _ in 0..4 {
            let issued = issuer
                .authority
                .login_community("fixture", "digest-1", &claims)
                .unwrap();
            cookies.push(format!("{SESSION_COOKIE}={}", issued.handle));
        }
        let owner_issued = issuer
            .authority
            .login_with_grants(
                &owner_claims(&oidc.issuer()),
                &oidc.issuer(),
                None,
                None,
                &[],
                None,
            )
            .unwrap();
        let owner_cookie = format!("{SESSION_COOKIE}={}", owner_issued.handle);
        let fixture = Fixture::command_fixture(issuer.clone()).await;
        (oidc, directory, issuer, fixture, cookies, owner_cookie)
    }

    #[tokio::test]
    async fn l1_owner_reserve_across_login_content_and_node() {
        // 1. Login pool reserve: saturate community handshakes (8/4 = 2) and rate (30/min);
        //    owner share remains untouched.
        let cfg = authority::CommunityConfig {
            enable: true,
            ..Default::default()
        };
        let login = LoginBudget::new(cfg.clone(), 8);
        let h1 = login.handshake().unwrap();
        let h2 = login.handshake().unwrap();
        assert!(matches!(login.handshake(), Err(LoginRefused::Handshakes)));
        let now = Instant::now();
        let mut flows = Vec::new();
        for i in 0..30 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i / 8) as u8, (i % 8 + 1) as u8));
            flows.push(login.begin(ip, now).unwrap());
        }
        assert!(matches!(
            login.begin(IpAddr::V4(Ipv4Addr::new(10, 0, 9, 1)), now),
            Err(LoginRefused::Rate)
        ));
        drop((h1, h2, flows));

        // 2. Content WS connection reserve: connections_global = 8 -> community cap = 2;
        //    saturate community WS connections, owner still connects and reads.
        let (_oidc, _dir, issuer, fixture, cookies, owner_cookie) =
            setup_ws_fixture(8, cfg.clone()).await;
        let claims_b = VerifiedClaims {
            provider: "https://community.fixture.test".into(),
            iss: "https://community.fixture.test".into(),
            sub: "u5-member-2".into(),
            email: None,
            email_verified: false,
            hd: None,
            groups: Vec::new(),
            preferred_username: None,
        };
        let cookie_b = format!(
            "{SESSION_COOKIE}={}",
            issuer
                .authority
                .login_community("fixture", "digest-1", &claims_b)
                .unwrap()
                .handle
        );
        let mut s1 = connect(&fixture, &cookies[0]).await.unwrap();
        let mut s2 = connect(&fixture, &cookies[1]).await.unwrap();
        assert!(
            connect(&fixture, &cookie_b).await.is_err(),
            "community connections must be capped at connections_global / 4"
        );
        let mut owner_ws = connect(&fixture, &owner_cookie).await.unwrap();
        hello(&mut owner_ws).await;
        drop((s1.close(None).await, s2.close(None).await));

        // 3. Node public_read_slots reserve: saturate public_read_slots, owner read_slots stays open.
        let pub_pool = crate::observe_fed::PublicReadSlots::new();
        let owner_pool = Arc::new(tokio::sync::Semaphore::new(crate::observe_fed::MAX_READS));
        let mut pub_permits = Vec::new();
        for _ in 0..8 {
            pub_permits.push(pub_pool.try_acquire().unwrap());
        }
        assert!(pub_pool.try_acquire().is_none());
        let mut owner_permits = Vec::new();
        for _ in 0..crate::observe_fed::MAX_READS {
            owner_permits.push(owner_pool.clone().try_acquire_owned().unwrap());
        }
        drop((pub_permits, owner_permits));
    }

    #[tokio::test]
    async fn l2_per_person_keyed_by_principal_and_four_records() {
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = tests::config(&oidc.issuer());
        settings.community.enable = true;
        settings.community.content_reads_per_principal_per_min = 10;
        settings.community.content_page_max_bytes = 512;
        settings.community.content_bytes_per_principal_per_min = 1024;
        let issuer = tests::issuer_with_config(&oidc, &directory, false, settings).await;
        issuer
            .authority
            .apply_community_providers(HashMap::from([("fixture".into(), "digest-1".into())]))
            .unwrap();
        let claims = VerifiedClaims {
            provider: "https://community.fixture.test".into(),
            iss: "https://community.fixture.test".into(),
            sub: "l2-person".into(),
            email: None,
            email_verified: false,
            hd: None,
            groups: Vec::new(),
            preferred_username: None,
        };
        let mut issued_list = Vec::new();
        for _ in 0..10 {
            let issued = issuer
                .authority
                .login_community("fixture", "digest-1", &claims)
                .unwrap();
            issued_list.push(issued);
        }
        let live: Vec<_> = issued_list
            .iter()
            .filter(|i| {
                issuer
                    .authority
                    .admit(&i.handle, authority::Carrier::Cookie)
                    .is_ok()
            })
            .map(|i| &i.record)
            .collect();
        assert_eq!(live.len(), 4, "at most 4 live records per principal");

        let budgets = Budgets::default();
        // Spread 10 reads across all 4 live records: the 11th on any record must be refused.
        for i in 0..10 {
            let rec = live[i % 4];
            budgets
                .take_community_read(rec, &issuer.config.community)
                .unwrap();
        }
        assert!(
            budgets
                .take_community_read(live[3], &issuer.config.community)
                .is_err(),
            "11th read across the same principal's records must be refused"
        );
        // Byte budget shared across records + per-page cap enforced.
        assert!(
            budgets
                .charge_community_bytes(live[0], 513, &issuer.config.community)
                .is_err(),
            "page above content_page_max_bytes must be refused"
        );
        budgets
            .charge_community_bytes(live[0], 512, &issuer.config.community)
            .unwrap();
        budgets
            .charge_community_bytes(live[1], 512, &issuer.config.community)
            .unwrap();
        assert!(
            budgets
                .charge_community_bytes(live[2], 1, &issuer.config.community)
                .is_err(),
            "per-principal minute byte budget must be shared across records"
        );
    }

    #[test]
    fn l3_per_ip_source_ignores_spoofed_forwarded_for_by_default() {
        let mut cfg = authority::CommunityConfig {
            flows_per_ip: 2,
            ..Default::default()
        };
        let untrusted = LoginBudget::new(cfg.clone(), 16);
        let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let now = Instant::now();
        let mut h1 = hyper::HeaderMap::new();
        h1.insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
        let mut h2 = hyper::HeaderMap::new();
        h2.insert("x-forwarded-for", "198.51.100.2".parse().unwrap());
        let mut h3 = hyper::HeaderMap::new();
        h3.insert("x-forwarded-for", "198.51.100.3".parse().unwrap());
        let _f1 = untrusted
            .begin(untrusted.source(proxy_peer, &h1), now)
            .unwrap();
        let _f2 = untrusted
            .begin(untrusted.source(proxy_peer, &h2), now)
            .unwrap();
        assert!(
            matches!(
                untrusted.begin(untrusted.source(proxy_peer, &h3), now),
                Err(LoginRefused::PerSource)
            ),
            "spoofed X-Forwarded-For must be ignored when trusted_proxy_header is unset"
        );

        cfg.trusted_proxy_header = Some("x-forwarded-for".into());
        let trusted = LoginBudget::new(cfg, 16);
        let _t1 = trusted.begin(trusted.source(proxy_peer, &h1), now).unwrap();
        let _t2 = trusted.begin(trusted.source(proxy_peer, &h2), now).unwrap();
        assert!(trusted.begin(trusted.source(proxy_peer, &h3), now).is_ok());
    }

    #[tokio::test]
    async fn u5a_synthetic_load_measurement() {
        let cfg = authority::CommunityConfig {
            enable: true,
            ..Default::default()
        };
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = tests::config(&oidc.issuer());
        settings.community = cfg.clone();
        let issuer = tests::issuer_with_config(&oidc, &directory, false, settings).await;
        issuer
            .authority
            .apply_community_providers(HashMap::from([("fixture".into(), "digest-1".into())]))
            .unwrap();
        let budgets = Arc::new(Budgets::default());

        // Login saturation: 300 flow attempts across 40 IPs.
        let login = LoginBudget::new(cfg.clone(), issuer.config.pending_handshakes_global);
        let now = Instant::now();
        let mut flows = Vec::new();
        let mut flows_refused_full = 0usize;
        let mut flows_refused_per_ip = 0usize;
        let mut flows_refused_rate = 0usize;
        for i in 0..300usize {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 1, (i / 40) as u8, (i % 40 + 1) as u8));
            match login.begin(ip, now) {
                Ok(p) => flows.push(p),
                Err(LoginRefused::FlowsFull) => flows_refused_full += 1,
                Err(LoginRefused::PerSource) => flows_refused_per_ip += 1,
                Err(LoginRefused::Rate) => flows_refused_rate += 1,
                Err(_) => {}
            }
        }
        let flows_live_peak = flows.len();

        // Content saturation: 20 community principals, 200 read attempts, 4 KiB pages.
        let mut comm_records = Vec::new();
        for p in 0..20usize {
            let claims = VerifiedClaims {
                provider: "https://community.fixture.test".into(),
                iss: "https://community.fixture.test".into(),
                sub: format!("synth-{p}"),
                email: None,
                email_verified: false,
                hd: None,
                groups: Vec::new(),
                preferred_username: None,
            };
            comm_records.push(
                issuer
                    .authority
                    .login_community("fixture", "digest-1", &claims)
                    .unwrap()
                    .record,
            );
        }
        let mut comm_conns = Vec::new();
        let mut comm_conns_refused = 0usize;
        for rec in &comm_records {
            match budgets.take(rec, Mode::Upgrade, &issuer.config.session_limits) {
                Ok(slot) => comm_conns.push(slot),
                Err(_) => comm_conns_refused += 1,
            }
        }
        let mut comm_reads_ok = 0usize;
        let mut comm_reads_refused = 0usize;
        let mut comm_bytes_released = 0usize;
        for i in 0..200usize {
            let rec = &comm_records[i % comm_records.len()];
            if budgets.take_community_read(rec, &cfg).is_ok()
                && budgets.charge_community_bytes(rec, 4096, &cfg).is_ok()
            {
                comm_reads_ok += 1;
                comm_bytes_released += 4096;
            } else {
                comm_reads_refused += 1;
            }
        }

        // Node public_read_slots saturation: 100 attempts.
        let pub_pool = crate::observe_fed::PublicReadSlots::new();
        let owner_pool = Arc::new(tokio::sync::Semaphore::new(crate::observe_fed::MAX_READS));
        let mut node_pub_ok = 0usize;
        let mut node_pub_refused = 0usize;
        for _ in 0..100 {
            if let Some(_p) = pub_pool.try_acquire() {
                node_pub_ok += 1;
            } else {
                node_pub_refused += 1;
            }
        }

        // Owner control under saturation: 25 upgrades + transcript reads + node read_slots
        // (within owner's own 30/min upgrades_per_principal_per_min).
        let owner_rec = issuer
            .authority
            .login_with_grants(
                &owner_claims(&oidc.issuer()),
                &oidc.issuer(),
                None,
                None,
                &[],
                None,
            )
            .unwrap()
            .record;
        let mut owner_latencies_us = Vec::with_capacity(25);
        let mut owner_ok = 0usize;
        for _ in 0..25 {
            let t0 = Instant::now();
            let _ws = budgets
                .take(&owner_rec, Mode::Upgrade, &issuer.config.session_limits)
                .unwrap();
            let _tr = budgets
                .take(&owner_rec, Mode::Transcript, &ReadLimits::default())
                .unwrap();
            let _node = owner_pool.clone().try_acquire_owned().unwrap();
            owner_latencies_us.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
            owner_ok += 1;
        }
        owner_latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p50_us = owner_latencies_us[owner_latencies_us.len() / 2];
        let p99_us = owner_latencies_us[(owner_latencies_us.len() * 99) / 100];

        assert_eq!(owner_ok, 25);
        assert_eq!(comm_conns.len(), 16);
        assert_eq!(comm_conns_refused, 4);
        assert_eq!(comm_reads_ok, 120);
        assert_eq!(comm_reads_refused, 80);
        assert_eq!(node_pub_ok, 60);
        assert_eq!(node_pub_refused, 40);

        eprintln!(
            "U5A_MEASUREMENT_JSON={}",
            json!({
                "flows_live_peak": flows_live_peak,
                "flows_refused_full": flows_refused_full,
                "flows_refused_per_ip": flows_refused_per_ip,
                "flows_refused_rate": flows_refused_rate,
                "community_conns_peak": comm_conns.len(),
                "community_conns_refused": comm_conns_refused,
                "community_reads_ok": comm_reads_ok,
                "community_reads_refused": comm_reads_refused,
                "community_bytes_released": comm_bytes_released,
                "node_public_reads_ok": node_pub_ok,
                "node_public_reads_refused": node_pub_refused,
                "owner_ops_ok": owner_ok,
                "owner_p50_us": p50_us,
                "owner_p99_us": p99_us,
            })
        );
    }
}
