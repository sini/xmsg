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
        json!(["public_roster"])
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

    // 3. HarnessTranscript stays refused for Community in U4a.
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":4,"node":"node-a","session":"s1"}),
    )
    .await;
    let denied_harness = receive(&mut socket).await;
    assert_eq!(denied_harness["code"], "not_found_or_denied");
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
