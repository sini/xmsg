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
        display_name: None,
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
        json!(["public_roster", "harness_transcript", "message_body"])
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
async fn community_ws_projects_transcript_and_body() {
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

        fn fetch_public_message_body<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
        ) -> crate::mission_control::upstream::PublicMessageBodyFuture<'a> {
            Box::pin(async move {
                use crate::message_body::{ExportMessageBody, PublicMessageBodyResponse};
                use crate::public_selection::Key;
                let session = match message_id {
                    "m1" | "g576-node-mismatch" | "g576-not-party" => "internal-public-id",
                    "wrong-generation" => "private-id-canary",
                    "g576-unavailable" => {
                        return Err(crate::observe_collector_net::Error::Unavailable)
                    }
                    "g576-malformed" => return Err(crate::observe_collector_net::Error::Malformed),
                    _ => return Err(crate::observe_collector_net::Error::Denied),
                };
                let node = if message_id == "g576-node-mismatch" {
                    "node-b"
                } else {
                    node
                };
                let endpoints = if message_id == "g576-not-party" {
                    ("someone-else".to_owned(), "private-id-canary".to_owned())
                } else {
                    (session.to_owned(), "private-id-canary".to_owned())
                };
                Ok(PublicMessageBodyResponse {
                    v: 2,
                    node: node.into(),
                    message_id: message_id.into(),
                    body: ExportMessageBody {
                        created_at: 1700000000,
                        text: "<b>public-body-canary</b>".into(),
                        truncated: false,
                    },
                    witness: Key::new(session, "internal-generation"),
                    consent_epoch: 1,
                    endpoints,
                })
            })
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
        settings.community.content_reads_per_principal_per_min = 20;
        settings.community.content_reads_per_minute = 1000;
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
        json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster","message_body"]}),
    )
    .await;
    let hello = receive(&mut socket).await;
    assert!(hello["capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("message_body")));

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

    let request = |message_id| json!({"v":1,"type":"message_body","id":3,"node":"node-a","message_id":message_id});
    send_json(&mut socket, request("m1")).await;
    assert_eq!(
        receive(&mut socket).await,
        json!({
            "v":1,"type":"message_body","re":3,"node":"node-a","message_id":"m1",
            "body":{"created_at":1700000000,"text":"<b>public-body-canary</b>","truncated":false}
        })
    );

    send_json(&mut socket, request("wrong-generation")).await;
    let denied = super::viewer_tests::receive_text(&mut socket).await;
    assert_eq!(
        serde_json::from_str::<Value>(&denied).unwrap()["code"],
        "not_found_or_denied"
    );
    send_json(&mut socket, request("missing")).await;
    assert_eq!(super::viewer_tests::receive_text(&mut socket).await, denied);

    {
        let state = issuer.authority.locked().unwrap();
        let (count, bytes): (i64, i64) = state
            .conn
            .query_row(
                "SELECT count,bytes FROM community_reads WHERE path = 'message_body'
             AND node = 'node-a' AND target = 'm1' AND outcome = 'ok'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert!(bytes > 0);
        state
            .conn
            .execute_batch(
                "CREATE TRIGGER body_audit_failure BEFORE INSERT ON community_reads
             BEGIN SELECT RAISE(ABORT, 'fault'); END;
             CREATE TRIGGER body_audit_update_failure BEFORE UPDATE ON community_reads
             BEGIN SELECT RAISE(ABORT, 'fault'); END;",
            )
            .unwrap();
    }
    send_json(&mut socket, request("m1")).await;
    assert_eq!(super::viewer_tests::receive_text(&mut socket).await, denied);
    issuer
        .authority
        .locked()
        .unwrap()
        .conn
        .execute_batch("DROP TRIGGER body_audit_failure; DROP TRIGGER body_audit_update_failure;")
        .unwrap();

    let gate = issuer.authority.arm_projection_gate(true);
    let mut socket = connect(&fixture, &cookie).await.unwrap();
    send_json(
        &mut socket,
        json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["message_body"]}),
    )
    .await;
    let _ = receive(&mut socket).await;
    send_json(&mut socket, request("m1")).await;
    tokio::time::timeout(Duration::from_secs(5), gate.ready.notified())
        .await
        .unwrap();
    hub.public_poll.send_replace(Arc::new(
        crate::mission_control::public_projection::Poll::default(),
    ));
    gate.release.notify_one();
    assert_eq!(super::viewer_tests::receive_text(&mut socket).await, denied);

    {
        let state = issuer.authority.locked().unwrap();
        let counts: (i64, i64) = state
            .conn
            .query_row(
                "SELECT coalesce(sum(CASE WHEN outcome = 'ok' THEN count END), 0),
                    coalesce(sum(CASE WHEN outcome = 'not_found_or_denied' THEN count END), 0)
             FROM community_reads WHERE path = 'message_body' AND target = 'm1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            counts,
            (1, 1),
            "a stale poll records a refusal, not another release"
        );
    }

    // Refusal byte identity across classes, mask, canary, and revocation in flight.
    {
        hub.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![crate::mission_control::public_projection::tests::source(
                    "node-a",
                )],
            }));
        let mut socket = connect(&fixture, &cookie).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["message_body"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        let mut refusals = Vec::new();
        for id in [
            "missing",
            "wrong-generation",
            "g576-node-mismatch",
            "g576-not-party",
            "g576-unavailable",
            "g576-malformed",
        ] {
            send_json(&mut socket, request(id)).await;
            refusals.push((id, super::viewer_tests::receive_text(&mut socket).await));
        }
        let maskable = issuer.authority.set_node_masked("node-a", true).is_ok();
        eprintln!("G576 mask arm available: {maskable}");
        if maskable {
            send_json(&mut socket, request("m1")).await;
            refusals.push((
                "masked",
                super::viewer_tests::receive_text(&mut socket).await,
            ));
            issuer.authority.set_node_masked("node-a", false).unwrap();
        }
        send_json(&mut socket, request("m1")).await;
        let control = super::viewer_tests::receive_text(&mut socket).await;
        assert!(
            control.contains("public-body-canary"),
            "G576 control read must release: {control}"
        );
        let mut released = 0;
        let mut refused = None;
        for _ in 0..30 {
            send_json(&mut socket, request("m1")).await;
            let t = super::viewer_tests::receive_text(&mut socket).await;
            if t.contains("public-body-canary") {
                released += 1;
            } else {
                refused = Some(t);
                break;
            }
        }
        eprintln!("G576 budget: released {released} before refusal {refused:?}");
        assert_eq!(
            refused.as_deref(),
            Some(denied.as_str()),
            "G576 per-principal read budget must refuse opaquely"
        );
        for (id, text) in &refusals {
            eprintln!("G576 collector refusal {id} len={} {}", text.len(), text);
            assert_eq!(text, &denied, "G576 refusal for {id} differs");
        }
        let state = issuer.authority.locked().unwrap();
        let mut stmt = state.conn.prepare("SELECT * FROM community_reads").unwrap();
        let cols = stmt.column_count();
        let mut dump = String::new();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..cols {
                let v: rusqlite::types::Value = row.get(i).unwrap();
                dump.push_str(&format!("{v:?}|"));
            }
            dump.push('\n');
        }
        eprintln!("G576 community_reads rows:\n{dump}");
        assert_eq!(
            dump.matches("public-body-canary").count(),
            0,
            "G576 canary in collector audit"
        );
        assert!(
            dump.matches("\"m1\"").count() >= 1,
            "G576 control: audit row for m1 present"
        );
    }
    // 3. HarnessTranscript stays refused for Community when PublicTranscripts is not enabled.
    send_json(
        &mut socket,
        json!({"v":1,"type":"harness_transcript","id":4,"node":"node-a","session":"s1"}),
    )
    .await;
    let denied_harness = receive(&mut socket).await;
    assert_eq!(denied_harness["code"], "not_found_or_denied");
    for revoke in [false, true] {
        // Revoke between fetch and handoff: no body frame (revoke=false is the positive control).
        let (_, m2) =
            provider::sign_in(&issuer, "a", &harness.a, &[("sub", json!("g576-sub"))]).await;
        let cookie2 = format!("{SESSION_COOKIE}={}", m2.unwrap());
        let gate = issuer.authority.arm_projection_gate(true);
        let mut socket = connect(&fixture, &cookie2).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["message_body"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        send_json(&mut socket, request("m1")).await;
        tokio::time::timeout(Duration::from_secs(5), gate.ready.notified())
            .await
            .unwrap();
        if revoke {
            issuer
                .authority
                .community_revoke("a", &harness.a.issuer(), "g576-sub")
                .unwrap();
        }
        gate.release.notify_one();
        let mut seen = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Ok(frame)) = socket.next().await {
                match frame {
                    Message::Text(t) => {
                        seen.push_str(t.as_str());
                        if seen.contains("\"re\":3") {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        })
        .await;
        eprintln!("G576 revoke={revoke} frames: {seen}");
        assert_eq!(
            seen.matches("public-body-canary").count(),
            usize::from(!revoke),
            "G576 revoke={revoke}"
        );
    }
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
        plugin_snapshot_cache: Default::default(),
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
        public_read_slots: crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: crate::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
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
    use super::viewer_tests::{connect, hello, receive, send_json};
    use super::*;
    use crate::mission_control::authority;
    use crate::mission_control::budgets::{Budgets, Mode};
    use crate::mission_control::community_login::{LoginBudget, Refused as LoginRefused};
    use crate::mission_control::limits::ReadLimits;
    use crate::mission_control::public_projection::{Poll, PrivateCounterparty};
    use crate::mission_control::upstream::TranscriptFetcher;
    use axum::body::Body;
    use axum::http::{Request as HttpRequest, StatusCode as HttpStatusCode};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};
    use tower::ServiceExt;

    fn make_fed_node(
        dir: &tempfile::TempDir,
        rate_burst: u32,
    ) -> (Arc<crate::fed::FedState>, Vec<u8>, String, String, String) {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        conn.execute_batch(crate::public_selection::SCHEMA).unwrap();
        let hub_uri = "spiffe://xmsg.test/host/hub/user/owner";
        let leaf_uri = "spiffe://xmsg.test/host/u5-node/user/owner";
        let relayed_uri = "spiffe://xmsg.test/host/relayed/user/owner";
        let make_uri_cert = |uri: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            params
                .subject_alt_names
                .push(rcgen::SanType::URI(uri.try_into().unwrap()));
            params.self_signed(&key).unwrap().der().to_vec()
        };
        let hub_cert_der = make_uri_cert(hub_uri);
        let leaf_cert_der = make_uri_cert(leaf_uri);
        let collector_cert = rcgen::generate_simple_self_signed(vec!["collector".into()]).unwrap();
        let collector_pin = crate::fed::spki_sha256_from_der(collector_cert.cert.der()).unwrap();
        let mut peers = crate::fed::PeersMap::default();
        let relayed_name = crate::node::node_name_from_uri(relayed_uri).unwrap();
        for (name, pin, identities, leaf) in [
            ("collector", Some(collector_pin), None, false),
            ("hub", None, Some(vec![hub_uri.to_owned()]), true),
            (
                relayed_name.as_str(),
                None,
                Some(vec![relayed_uri.to_owned()]),
                false,
            ),
        ] {
            peers
                .insert(crate::fed::PeerConfig {
                    name: name.into(),
                    address: "127.0.0.1:1".into(),
                    pin,
                    ca: None,
                    identities,
                    allow: vec!["observe".into()],
                    observe_labels: false,
                    observe_transcript: true,
                    observe_public: true,
                    observe_public_overrides: false,
                    from: None,
                    leaf,
                    principals: Vec::new(),
                    targets: None,
                    dial: None,
                })
                .unwrap();
        }
        peers.reverse_observe.leaf_enabled = true;
        peers
            .reverse_observe
            .routes
            .push(crate::observe_relay::Route {
                hub: hub_uri.to_owned(),
                leaf: leaf_uri.to_owned(),
                collector: relayed_uri.to_owned(),
            });
        let fed = Arc::new(crate::fed::FedState {
            discovery: Default::default(),
            node_name: "u5-node".into(),
            peers: Arc::new(peers).into(),
            cert_der: leaf_cert_der.clone(),
            cert_chain_der: vec![leaf_cert_der],
            key_der: vec![],
            rate_limiter: Arc::new(crate::fed::RateLimiter::new(rate_burst, 60)),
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
            plugin_snapshot_cache: Default::default(),
        });
        (
            fed,
            hub_cert_der,
            hub_uri.to_owned(),
            leaf_uri.to_owned(),
            relayed_uri.to_owned(),
        )
    }

    async fn fed_request(
        fed: &Arc<crate::fed::FedState>,
        method: &str,
        uri: &str,
        body: Option<Vec<u8>>,
    ) -> HttpStatusCode {
        let app = crate::fed::build_fed_router(fed.clone());
        let peers = fed.current_peers();
        let peer = peers.get_peer_config("collector").unwrap();
        let mut req = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, Body::from))
            .unwrap();
        let pin = peer.pin.clone().unwrap();
        req.extensions_mut()
            .insert(Arc::new(crate::fed::AuthenticatedPeer {
                leaf_authority: crate::fed::LeafAuthority {
                    pin: pin.clone(),
                    uris: Vec::new(),
                    not_after: i64::MAX,
                    mode: crate::fed::AdmissionMode::Pin,
                },
                name: "collector".to_owned(),
                pin,
                uri: None,
                certificate_has_uri: false,
                user: String::new(),
                remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            }));
        req.extensions_mut()
            .insert(crate::observe_fed::TlsAdmission {
                peers,
                config: peer,
            });
        app.oneshot(req).await.unwrap().status()
    }

    pub(super) fn owner_claims(iss: &str) -> VerifiedClaims {
        VerifiedClaims {
            provider: iss.to_owned(),
            iss: iss.to_owned(),
            sub: "alice-owner".into(),
            email: Some("alice@example.org".into()),
            email_verified: true,
            hd: None,
            groups: Vec::new(),
            display_name: None,
            preferred_username: None,
        }
    }

    pub(super) async fn setup_ws_fixture(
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
            display_name: None,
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
            display_name: None,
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
        // M9: closing community WS connections releases their cap so they can reconnect.
        let _ = s1.close(None).await;
        let _ = s2.close(None).await;
        drop((s1, s2));
        let mut reopened_ok = false;
        for _ in 0..20 {
            if let Ok(mut s3) = connect(&fixture, &cookies[2]).await {
                let _ = s3.close(None).await;
                reopened_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            reopened_ok,
            "M9: closing community WS connections must release their ¼ cap"
        );

        // 3. Real node reserve (F1, F2, F3, M6, M7):
        //    Hold all 8 owner read_slots(&fed); direct and relayed public reply AND
        //    harness-transcript reads still pass slot admission (not 429).
        let fed_dir = tempfile::tempdir().unwrap();
        let (fed, hub_cert, hub_id, leaf_id, collector_id) = make_fed_node(&fed_dir, 60);
        let owner_pool = crate::observe_fed::read_slots(&fed);
        let mut owner_permits = Vec::new();
        for _ in 0..crate::observe_fed::MAX_READS {
            owner_permits.push(owner_pool.clone().try_acquire_owned().unwrap());
        }
        let direct_reply = fed_request(
            &fed,
            "GET",
            "/fed/v2/observe/reply?v=2&message_id=m-missing&audience=public",
            None,
        )
        .await;
        assert_ne!(
            direct_reply,
            HttpStatusCode::TOO_MANY_REQUESTS,
            "M6: direct public reply must not use saturated owner read_slots"
        );
        let harness_body = serde_json::to_vec(&json!({
            "session": "01234567-89ab-cdef-0123-456789abcdef",
            "scope": "0123456789abcdef0123456789abcdef",
            "page": 1,
            "audience": "public",
        }))
        .unwrap();
        let direct_harness = fed_request(
            &fed,
            "POST",
            "/fed/v2/observe/harness-transcript",
            Some(harness_body),
        )
        .await;
        assert_ne!(
            direct_harness,
            HttpStatusCode::TOO_MANY_REQUESTS,
            "F3: direct public harness-transcript must not use saturated owner read_slots"
        );

        // Relayed public reply and harness-transcript via observe_relay::test_hooks::project_control (M7, F3):
        let relay_controls = crate::observe_fed::test_hooks::controls(&fed);
        let relay_reply = crate::observe_relay::Control {
            id: "ctrl-reply".into(),
            hub: hub_id.clone(),
            leaf: leaf_id.clone(),
            collector: collector_id.clone(),
            read: crate::observe_relay::Kind::Reply,
            query: "v=2&message_id=m-missing&audience=public".into(),
            remaining_ms: 4000,
            collector_spki: None,
        };
        let r1 = crate::observe_relay::test_hooks::project_control(
            &fed,
            "hub",
            &hub_cert,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &relay_reply,
        )
        .await;
        let relay_harness = crate::observe_relay::Control {
            id: "ctrl-harness".into(),
            hub: hub_id.clone(),
            leaf: leaf_id.clone(),
            collector: collector_id.clone(),
            read: crate::observe_relay::Kind::HarnessTranscript,
            query: serde_json::to_string(&json!({
                "session": "01234567-89ab-cdef-0123-456789abcdef",
                "scope": "0123456789abcdef0123456789abcdef",
                "page": 1,
                "audience": "public",
            }))
            .unwrap(),
            remaining_ms: 4000,
            collector_spki: None,
        };
        let r2 = crate::observe_relay::test_hooks::project_control(
            &fed,
            "hub",
            &hub_cert,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &relay_harness,
        )
        .await;
        assert_ne!(r1, Err(429), "M7: relayed public reply must not hit 429");
        assert_ne!(
            r2,
            Err(429),
            "M7/F3: relayed public harness-transcript must not hit 429"
        );
        // F7: RS1a push_inner public read must also bypass saturated owner slots.
        let push_app = crate::fed::build_fed_router(fed.clone());
        let push_peers = fed.current_peers();
        let hub_peer = push_peers.get_peer_config("hub").unwrap();
        let hub_pin = crate::fed::spki_sha256_from_der(&hub_cert).unwrap();
        let push_body = serde_json::to_vec(&json!({
            "control": {
                "id": "ctrl-push",
                "hub": hub_id.clone(),
                "leaf": leaf_id,
                "collector": collector_id,
                "read": "reply",
                "query": "v=2&message_id=m-missing&audience=public",
                "remaining_ms": 4000,
            }
        }))
        .unwrap();
        let mut push_req = HttpRequest::builder()
            .method("POST")
            .uri("/fed/v2/observe/relay/push")
            .header("content-type", "application/json")
            .body(Body::from(push_body))
            .unwrap();
        push_req
            .extensions_mut()
            .insert(Arc::new(crate::fed::AuthenticatedPeer {
                leaf_authority: crate::fed::LeafAuthority {
                    pin: hub_pin.clone(),
                    uris: vec![hub_id.clone()],
                    not_after: i64::MAX,
                    mode: crate::fed::AdmissionMode::Ca,
                },
                name: "hub".to_owned(),
                pin: hub_pin,
                uri: Some(hub_id),
                certificate_has_uri: true,
                user: String::new(),
                remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            }));
        push_req
            .extensions_mut()
            .insert(crate::observe_fed::TlsAdmission {
                peers: push_peers,
                config: hub_peer,
            });
        let push_status = push_app.oneshot(push_req).await.unwrap().status();
        assert_ne!(
            push_status,
            HttpStatusCode::TOO_MANY_REQUESTS,
            "F7: RS1a push_inner public read must not use saturated owner read_slots"
        );
        assert_eq!(
            relay_controls
                .read_admissions
                .load(std::sync::atomic::Ordering::Relaxed),
            3,
            "M7/F3/F7: relayed and pushed public reads must bypass saturated owner slots (r1={r1:?}, r2={r2:?}, push={push_status})"
        );
        drop(owner_permits);

        // F1 + F2: 60 public reads through build_fed_router hit 429 on #61 (strong registry),
        // and owner snapshot/reply still get 200 (separate observe-public:<peer> bucket).
        let (fed_rate, _, _, _, _) = make_fed_node(&fed_dir, 60);
        for i in 0..60 {
            let st = fed_request(
                &fed_rate,
                "GET",
                &format!("/fed/v2/observe/reply?v=2&message_id=m-{i}&audience=public"),
                None,
            )
            .await;
            assert_ne!(
                st,
                HttpStatusCode::TOO_MANY_REQUESTS,
                "public read #{i} should pass before 60/min"
            );
        }
        let over = fed_request(
            &fed_rate,
            "GET",
            "/fed/v2/observe/reply?v=2&message_id=m-61&audience=public",
            None,
        )
        .await;
        assert_eq!(
            over,
            HttpStatusCode::TOO_MANY_REQUESTS,
            "F1: 61st public read through build_fed_router must return 429"
        );
        assert_eq!(
            fed_request(&fed_rate, "GET", "/fed/v2/observe/snapshot?v=2", None).await,
            HttpStatusCode::OK,
            "F2: owner snapshot must stay 200 after 60 public reads"
        );
        assert_eq!(
            fed_request(
                &fed_rate,
                "GET",
                "/fed/v2/observe/reply?v=2&message_id=m-own",
                None
            )
            .await,
            HttpStatusCode::OK,
            "F2: owner reply must stay 200 after 60 public reads"
        );
    }

    #[tokio::test]
    async fn l2_per_person_keyed_by_principal_and_four_records() {
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = tests::config(&oidc.issuer());
        settings.community.enable = true;
        settings.community.content_reads_per_principal_per_min = 10;
        settings.community.content_page_max_bytes = crate::transcript::WIRE_PAGE_BYTES;
        settings.community.content_bytes_per_principal_per_min =
            2 * crate::transcript::WIRE_PAGE_BYTES;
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
            display_name: None,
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
        let page = crate::transcript::WIRE_PAGE_BYTES;
        assert!(
            budgets
                .charge_community_bytes(live[0], page + 1, &issuer.config.community)
                .is_err(),
            "page above content_page_max_bytes must be refused"
        );
        budgets
            .charge_community_bytes(live[0], page, &issuer.config.community)
            .unwrap();
        budgets
            .charge_community_bytes(live[1], page, &issuer.config.community)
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
        let mut cfg = crate::mission_control::authority::CommunityConfig {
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

    struct SizedPublicFetcher(usize);

    impl TranscriptFetcher for SizedPublicFetcher {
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
            _private_counterparty: PrivateCounterparty,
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
            let text = "x".repeat(self.0);
            Box::pin(async move {
                Ok(crate::observe_export::PublicRepliesResponse {
                    v: 2,
                    node: node.to_owned(),
                    message_id: message_id.to_owned(),
                    replies: vec![crate::observe_export::PublicReplyItem {
                        seq: 1,
                        created_at: 100,
                        text,
                        truncated: false,
                        replier: "pub-agent".into(),
                    }],
                    has_more: false,
                })
            })
        }
    }

    #[tokio::test]
    async fn u5a_ws_x7_and_harness_transcript_real_budgets() {
        // P4: CommunityConfig::valid() enforces content_page_max_bytes >= WIRE_PAGE_BYTES.
        let too_small = authority::CommunityConfig {
            content_page_max_bytes: crate::transcript::WIRE_PAGE_BYTES - 1,
            ..Default::default()
        };
        assert!(
            !too_small.valid(),
            "P4: content_page_max_bytes < WIRE_PAGE_BYTES must be rejected"
        );

        // M8: startup validation refuses connections_global < 4 when community providers exist.
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let mut bad_cfg = tests::config(&oidc.issuer());
        bad_cfg.community.enable = true;
        bad_cfg.session_limits.connections_global = 3;
        bad_cfg.community_providers = vec![serde_json::from_value(json!({
            "id": "fixture",
            "kind": "oidc",
            "label": "Fixture",
            "mints": ["community"],
            "issuer": "https://community.fixture.test",
            "client_id": "c",
            "client_secret_file": "/dev/null",
            "redirect_uri": "https://collector.example/community/fixture/callback"
        }))
        .unwrap()];
        assert!(
            bad_cfg.validate().is_err(),
            "M8: connections_global < 4 with community providers must be refused at startup"
        );

        // Real WS X7 read rate (M5) + byte charge (M4, M11):
        let cfg = authority::CommunityConfig {
            enable: true,
            content_reads_per_principal_per_min: 10,
            content_page_max_bytes: crate::transcript::WIRE_PAGE_BYTES,
            content_bytes_per_principal_per_min: crate::transcript::WIRE_PAGE_BYTES,
            ..Default::default()
        };
        let (_oidc, _dir, _issuer, fixture, cookies, _owner) = setup_ws_fixture(8, cfg).await;
        let hub = fixture.command_read_hub();
        hub.public_poll.send_replace(Arc::new(Poll {
            nodes: vec![crate::mission_control::public_projection::tests::source(
                "node-a",
            )],
        }));
        // First test byte charging (20 KiB reply -> 1st ok, 2nd exceeds 32 KiB/min -> rate_limited):
        hub.set_transcript_fetcher(Arc::new(SizedPublicFetcher(20 * 1024)));
        let mut ws = connect(&fixture, &cookies[0]).await.unwrap();
        send_json(
            &mut ws,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut ws).await;
        send_json(
            &mut ws,
            json!({"v":1,"type":"transcript","id":2,"node":"node-a","message_id":"m-b1"}),
        )
        .await;
        assert_eq!(receive(&mut ws).await["type"], "transcript");
        send_json(
            &mut ws,
            json!({"v":1,"type":"transcript","id":3,"node":"node-a","message_id":"m-b2"}),
        )
        .await;
        let byte_refused = receive(&mut ws).await;
        assert_eq!(
            byte_refused["type"], "error",
            "M4/M11: exceeding per-principal minute byte budget must refuse with error: {byte_refused}"
        );
        assert_eq!(byte_refused["code"], "rate_limited");

        // Next test 10/min read cap on WS X7 (M5) with small replies and a fresh principal:
        let mut cfg_reads = authority::CommunityConfig {
            enable: true,
            content_reads_per_principal_per_min: 10,
            ..Default::default()
        };
        cfg_reads.content_bytes_per_principal_per_min = 4 * 1024 * 1024;
        let (_oidc2, _dir2, _issuer2, fixture2, cookies2, _owner2) =
            setup_ws_fixture(8, cfg_reads).await;
        let hub2 = fixture2.command_read_hub();
        hub2.public_poll.send_replace(Arc::new(Poll {
            nodes: vec![crate::mission_control::public_projection::tests::source(
                "node-a",
            )],
        }));
        hub2.set_transcript_fetcher(Arc::new(SizedPublicFetcher(16)));
        let mut ws2 = connect(&fixture2, &cookies2[0]).await.unwrap();
        send_json(
            &mut ws2,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut ws2).await;
        for id in 2..=11u32 {
            send_json(
                &mut ws2,
                json!({"v":1,"type":"transcript","id":id,"node":"node-a","message_id":"m-r"}),
            )
            .await;
            assert_eq!(receive(&mut ws2).await["type"], "transcript");
        }
        send_json(
            &mut ws2,
            json!({"v":1,"type":"transcript","id":12,"node":"node-a","message_id":"m-r"}),
        )
        .await;
        let read_refused = receive(&mut ws2).await;
        assert_eq!(
            read_refused["type"], "error",
            "M5: 11th WS X7 read for same principal must be refused: {read_refused}"
        );
        assert_eq!(read_refused["code"], "rate_limited");

        // F5: node project_public_replies bounds public X7 pages to WIRE_PAGE_BYTES (32 KiB).
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        db.execute_batch(crate::public_selection::SCHEMA).unwrap();
        let sel_dir = tempfile::tempdir().unwrap();
        let sel_root = sel_dir.path().canonicalize().unwrap();
        let pub_cwd = sel_root.join("pub/s");
        std::fs::create_dir_all(&pub_cwd).unwrap();
        let sel_cfg = crate::public_selection::Config {
            public_roots: vec![sel_root.join("pub")],
            private_roots: Vec::new(),
            rules: std::collections::BTreeSet::from([crate::public_selection::Rule::Repo]),
            label_boundary: Default::default(),
            name_patterns: Vec::new(),
            cli_override_boundary: None,
            launch_journal: None,
            public_read_slots: crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
            public_reads_per_minute: crate::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
        };
        let key = crate::public_selection::Key::new("pub-s", "g1");
        crate::public_selection::reconcile(
            &mut db,
            &sel_cfg,
            &[crate::public_selection::Observation {
                harness: crate::public_selection::Harness::Codex,
                key: key.clone(),
                tuple: "t".into(),
                name: "pub-s".into(),
                ancestors: Vec::new(),
                cwd: pub_cwd,
                position: Some(0),
                pid: None,
                proc_start: None,
                boot_id: None,
            }],
            100,
        )
        .unwrap();
        for seq in 1..=6i64 {
            crate::public_selection::stamp(
                &db,
                &format!("reply:{seq}"),
                std::slice::from_ref(&key),
            )
            .unwrap();
        }
        let scope = crate::observe_export::Scope::new("n", "collector", None, false).unwrap();
        let big_text = "a".repeat(16 * 1024);
        let records: Vec<_> = (1..=6i64)
            .map(|seq| crate::storage::ReplyRecord {
                attachments: Vec::new(),
                seq,
                message_id: "m-big".into(),
                created_at: 100 + seq,
                replier_session_id: "pub-s".into(),
                text: big_text.clone(),
                push_outcome: None,
                pushed_message_id: None,
                push_error: None,
                replier: None,
            })
            .collect();
        let (resp, held) = crate::observe_export::project_public_replies(
            &db,
            &sel_cfg,
            &scope,
            "m-big",
            Some(&("pub-s".into(), "pub-s".into())),
            records,
            PrivateCounterparty::Label,
        )
        .unwrap_or_else(|| {
            panic!("should project");
        });
        assert!(
            resp.has_more,
            "F5: 6 x 16 KiB replies must paginate at 32 KiB"
        );
        assert!(held.len() < 6);
        let wire_len = serde_json::to_vec(&resp).unwrap().len();
        assert!(
            wire_len <= crate::transcript::WIRE_PAGE_BYTES + 1024,
            "F5: public X7 page ({wire_len} B) must fit inside 64 KiB collector budget"
        );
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
                display_name: None,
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

        // Node saturation through real build_fed_router: 100 public reply requests.
        let fed_dir = tempfile::tempdir().unwrap();
        let (fed, _, _, _, _) = make_fed_node(&fed_dir, 60);
        let mut node_pub_ok = 0usize;
        let mut node_pub_refused = 0usize;
        for i in 0..100 {
            let st = fed_request(
                &fed,
                "GET",
                &format!("/fed/v2/observe/reply?v=2&message_id=m-load-{i}&audience=public"),
                None,
            )
            .await;
            if st == HttpStatusCode::TOO_MANY_REQUESTS {
                node_pub_refused += 1;
            } else {
                node_pub_ok += 1;
            }
        }

        // Owner control under saturation: 25 real build_fed_router snapshot + reply requests
        // + WS/Transcript budget checks.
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
        for i in 0..25 {
            let t0 = Instant::now();
            let _ws = budgets
                .take(&owner_rec, Mode::Upgrade, &issuer.config.session_limits)
                .unwrap();
            let _tr = budgets
                .take(&owner_rec, Mode::Transcript, &ReadLimits::default())
                .unwrap();
            assert_eq!(
                fed_request(&fed, "GET", "/fed/v2/observe/snapshot?v=2", None).await,
                HttpStatusCode::OK
            );
            assert_eq!(
                fed_request(
                    &fed,
                    "GET",
                    &format!("/fed/v2/observe/reply?v=2&message_id=m-own-{i}"),
                    None
                )
                .await,
                HttpStatusCode::OK
            );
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

    #[tokio::test]
    async fn d1_d3_m22_public_reply_escaped_truncation_config_bound_and_pool_lifetime() {
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use tower::ServiceExt;

        // D3: public_read_slots > DEFAULT_PUBLIC_READ_SLOTS must be rejected at validation.
        let over_cfg = crate::public_selection::Config {
            public_roots: Vec::new(),
            private_roots: Vec::new(),
            rules: std::collections::BTreeSet::new(),
            label_boundary: Default::default(),
            name_patterns: Vec::new(),
            cli_override_boundary: None,
            launch_journal: None,
            public_read_slots: crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS + 1,
            public_reads_per_minute: crate::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
        };
        assert!(
            over_cfg.validate().is_err(),
            "D3: public_read_slots > DEFAULT_PUBLIC_READ_SLOTS must be rejected"
        );

        // D1: 16 KiB of quotes or ANSI escapes serializes past 32 KiB before truncation;
        // project_public_replies must truncate by serialized size so both return 200 with
        // truncated=true and the follow-up reply stays reachable via `after`.
        for (label, text) in [
            ("quotes16k", "\"".repeat(16 * 1024)),
            ("ansi16k", "\u{1b}[0m".repeat(16 * 1024 / 4)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (fed, _, _, _, _) = make_fed_node(&dir, 600);
            let sel_dir = tempfile::tempdir().unwrap();
            let sel_root = sel_dir.path().canonicalize().unwrap();
            let pub_cwd = sel_root.join("pub/s");
            std::fs::create_dir_all(&pub_cwd).unwrap();
            let sel_cfg = crate::public_selection::Config {
                public_roots: vec![sel_root.join("pub")],
                private_roots: Vec::new(),
                rules: std::collections::BTreeSet::from([crate::public_selection::Rule::Repo]),
                label_boundary: Default::default(),
                name_patterns: Vec::new(),
                cli_override_boundary: None,
                launch_journal: None,
                public_read_slots: crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
                public_reads_per_minute: crate::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
            };
            let key = crate::public_selection::Key::new("pub-esc", "g1");
            {
                let mut db = fed.db.lock().unwrap();
                crate::public_selection::reconcile(
                    &mut db,
                    &sel_cfg,
                    &[crate::public_selection::Observation {
                        harness: crate::public_selection::Harness::Codex,
                        key: key.clone(),
                        tuple: "t".into(),
                        name: "pub-esc".into(),
                        ancestors: Vec::new(),
                        cwd: pub_cwd,
                        position: Some(0),
                        pid: None,
                        proc_start: None,
                        boot_id: None,
                    }],
                    100,
                )
                .unwrap();
                crate::storage::insert_message(
                    &db,
                    &crate::storage::MessageRecord {
                        id: "m-esc".into(),
                        created_at: 100,
                        session_id: "priv-esc@u5-node".into(),
                        from_name: "pub-esc@u5-node".into(),
                        bytes: 5,
                        outcome: "delivered".into(),
                        recipient_harness: "codex".into(),
                        return_harness: Some("codex".into()),
                        return_session_id: Some("pub-esc@u5-node".into()),
                        thread_id: "t-esc".into(),
                        return_host: None,
                    },
                )
                .unwrap();
                let r1 = crate::storage::insert_reply(
                    &db,
                    "m-esc",
                    "priv-esc@u5-node",
                    &text,
                    None,
                    None,
                )
                .unwrap();
                let r2 = crate::storage::insert_reply(
                    &db,
                    "m-esc",
                    "priv-esc@u5-node",
                    "later reply",
                    None,
                    None,
                )
                .unwrap();
                crate::public_selection::stamp(
                    &db,
                    &format!("reply:{}", r1.seq),
                    std::slice::from_ref(&key),
                )
                .unwrap();
                crate::public_selection::stamp(
                    &db,
                    &format!("reply:{}", r2.seq),
                    std::slice::from_ref(&key),
                )
                .unwrap();
            }

            let app = crate::fed::build_fed_router(fed.clone());
            let peers = fed.current_peers();
            let peer = peers.get_peer_config("collector").unwrap();
            let pin = peer.pin.clone().unwrap();
            let mk_req = |uri: &str| {
                let mut req = HttpRequest::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut()
                    .insert(Arc::new(crate::fed::AuthenticatedPeer {
                        leaf_authority: crate::fed::LeafAuthority {
                            pin: pin.clone(),
                            uris: Vec::new(),
                            not_after: i64::MAX,
                            mode: crate::fed::AdmissionMode::Pin,
                        },
                        name: "collector".to_owned(),
                        pin: pin.clone(),
                        uri: None,
                        certificate_has_uri: false,
                        user: String::new(),
                        remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    }));
                req.extensions_mut()
                    .insert(crate::observe_fed::TlsAdmission {
                        peers: peers.clone(),
                        config: peer.clone(),
                    });
                req
            };
            let resp1 = app
                .clone()
                .oneshot(mk_req(
                    "/fed/v2/observe/reply?v=2&message_id=m-esc&audience=public",
                ))
                .await
                .unwrap();
            assert_eq!(
                resp1.status(),
                HttpStatusCode::OK,
                "D1 ({label}): must return 200"
            );
            let body1 = axum::body::to_bytes(resp1.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let parsed1: Value = serde_json::from_slice(&body1).unwrap();
            assert_eq!(
                parsed1["replies"].as_array().unwrap().len(),
                1,
                "D1 ({label})"
            );
            assert_eq!(parsed1["replies"][0]["truncated"], true, "D1 ({label})");
            assert_eq!(parsed1["has_more"], true, "D1 ({label})");

            let after_seq = parsed1["replies"][0]["seq"].as_i64().unwrap();
            let resp2 = app
                .oneshot(mk_req(&format!(
                    "/fed/v2/observe/reply?v=2&message_id=m-esc&audience=public&after={after_seq}"
                )))
                .await
                .unwrap();
            assert_eq!(
                resp2.status(),
                HttpStatusCode::OK,
                "D1 ({label}): follow-up after must return 200"
            );
            let body2 = axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let parsed2: Value = serde_json::from_slice(&body2).unwrap();
            assert_eq!(parsed2["replies"][0]["text"], "later reply", "D1 ({label})");
        }

        // M22: without holding public_read_slots in the test, 61 direct public reads
        // through build_fed_router hit 429 on #61 (pool registered on ExportState).
        let dir = tempfile::tempdir().unwrap();
        let (fed, _, _, _, _) = make_fed_node(&dir, 600);
        for i in 0..60 {
            let st = fed_request(
                &fed,
                "GET",
                "/fed/v2/observe/reply?v=2&message_id=m-missing&audience=public",
                None,
            )
            .await;
            assert_ne!(
                st,
                HttpStatusCode::TOO_MANY_REQUESTS,
                "M22 read #{i} must not hit 429"
            );
        }
        let st61 = fed_request(
            &fed,
            "GET",
            "/fed/v2/observe/reply?v=2&message_id=m-missing&audience=public",
            None,
        )
        .await;
        assert_eq!(
            st61,
            HttpStatusCode::TOO_MANY_REQUESTS,
            "M22: 61st direct public read must hit 429"
        );
    }

    #[tokio::test]
    async fn d2_m15_m16_ws_harness_principal_and_byte_budgets() {
        use super::viewer_tests::{receive, send_json};
        use crate::mission_control::authority::CommunityCapability;
        use crate::mission_control::community_provider::tests as provider;
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use std::os::unix::fs::MetadataExt;
        use tower::ServiceExt;

        const CODEX_SESS: &str = "11111111-1111-4111-8111-111111111111";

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
            plugin_snapshot_cache: Default::default(),
        });
        let codex_home = dir.path().join("codex-home");
        let nested = codex_home.join("sessions/2026/11/04");
        std::fs::create_dir_all(&nested).unwrap();
        let codex_home = codex_home.canonicalize().unwrap();
        let rollout = nested.join(format!("rollout-2026-11-04T17-12-20-{CODEX_SESS}.jsonl"));
        let codex_cwd = dir.path().join("pub/codex");
        std::fs::create_dir_all(&codex_cwd).unwrap();
        let codex_cwd = codex_cwd.canonicalize().unwrap();
        let header =
            json!({"type":"session_meta","payload":{"id":CODEX_SESS,"session_id":CODEX_SESS}})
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
            public_read_slots: crate::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
            public_reads_per_minute: crate::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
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
                remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            }));
        req.extensions_mut()
            .insert(crate::observe_fed::TlsAdmission {
                peers: peers_map,
                config: peer_cfg,
            });
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatusCode::OK);
        let node_body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec();

        // M15: 11th harness_transcript read by same principal hits rate_limited.
        let net = crate::observe_collector_net::tests::Fixture::new().await;
        let client =
            Arc::new(crate::observe_collector_net::Client::new(&net.load().unwrap()).unwrap());
        let node_name = client.sources[0].node.clone();
        let responses: Vec<(&str, &str, &[u8])> = (0..12)
            .map(|_| {
                (
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    node_body.as_slice(),
                )
            })
            .collect();
        net.set_responses(&responses);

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
        for id in 2..=11u32 {
            send_json(
                &mut socket,
                json!({"v":1,"type":"harness_transcript","id":id,"node":node_name,"session":CODEX_SESS}),
            )
            .await;
            let frame = receive(&mut socket).await;
            assert_eq!(
                frame["type"], "harness_transcript",
                "M15 read #{id} must succeed: {frame}"
            );
        }
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":12,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let frame12 = receive(&mut socket).await;
        assert_eq!(frame12["type"], "error");
        assert_eq!(
            frame12["code"], "rate_limited",
            "M15: 11th harness read must hit rate_limited"
        );

        // M16 & Q3: exceeding per-principal minute byte budget on harness_transcript refuses with rate_limited.
        let mut big_val: Value = serde_json::from_slice(&node_body).unwrap();
        let ev_template = big_val["events"][0].clone();
        let mut big_events = Vec::new();
        for _ in 0..12 {
            let mut ev = ev_template.clone();
            ev["content"]["text"] = json!("x".repeat(1_500));
            big_events.push(ev);
        }
        big_val["events"] = Value::Array(big_events);
        let big_page = serde_json::to_vec(&big_val).unwrap();
        crate::transcript::decode_wire_page(&big_page)
            .expect("big_page must pass decode_wire_page");
        let net2 = crate::observe_collector_net::tests::Fixture::new().await;
        let client2 =
            Arc::new(crate::observe_collector_net::Client::new(&net2.load().unwrap()).unwrap());
        let node2 = client2.sources[0].node.clone();
        net2.set_responses(&[
            (
                "200 OK",
                "Content-Type: application/json\r\n",
                big_page.as_slice(),
            ),
            (
                "200 OK",
                "Content-Type: application/json\r\n",
                big_page.as_slice(),
            ),
        ]);
        let harness2 = provider::harness(|settings| {
            settings.community.capabilities = vec![
                CommunityCapability::PublicRoster,
                CommunityCapability::PublicMessages,
                CommunityCapability::PublicTranscripts,
            ];
            settings.community.content_page_max_bytes = crate::transcript::WIRE_PAGE_BYTES;
            settings.community.content_bytes_per_principal_per_min =
                crate::transcript::WIRE_PAGE_BYTES;
        })
        .await;
        let issuer2 = harness2.issuer.clone();
        let (_, member2) = provider::sign_in(&issuer2, "a", &harness2.a, &[]).await;
        let cookie2 = format!("{SESSION_COOKIE}={}", member2.unwrap());
        let fixture2 = Fixture::command_fixture(issuer2.clone()).await;
        let hub2 = fixture2.command_read_hub();
        hub2.set_harness_transcript_client(client2);
        let mut src2 = crate::mission_control::public_projection::tests::source(&node2);
        src2.endpoints[0].key.session_id = CODEX_SESS.to_owned();
        hub2.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![src2],
            }));
        let mut sock2 = connect(&fixture2, &cookie2).await.unwrap();
        send_json(
            &mut sock2,
            json!({
                "v": 1,
                "type": "hello",
                "id": 1,
                "protocol": 1,
                "capabilities": ["public_roster", "transcript", "harness_transcript"]
            }),
        )
        .await;
        let _ = receive(&mut sock2).await;
        send_json(
            &mut sock2,
            json!({"v":1,"type":"harness_transcript","id":2,"node":node2,"session":CODEX_SESS}),
        )
        .await;
        let f1 = receive(&mut sock2).await;
        assert_eq!(
            f1["type"], "harness_transcript",
            "M16 first 20 KiB page must succeed: {f1}"
        );
        send_json(
            &mut sock2,
            json!({"v":1,"type":"harness_transcript","id":3,"node":node2,"session":CODEX_SESS}),
        )
        .await;
        let f2 = receive(&mut sock2).await;
        assert_eq!(
            f2["type"], "error",
            "M16: second 20 KiB page must exceed 32 KiB byte budget"
        );
        assert_eq!(
            f2["code"], "rate_limited",
            "Q3: harness byte refusal must read rate_limited"
        );
    }
}

mod u5b_audit {
    use super::viewer_tests::{connect, receive, send_json};
    use super::*;
    use crate::mission_control::public_projection::{Poll, PrivateCounterparty};
    use crate::mission_control::upstream::TranscriptFetcher;

    struct StaticPublicSource;

    impl TranscriptFetcher for StaticPublicSource {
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
            _private_counterparty: PrivateCounterparty,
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
            Box::pin(async move {
                Ok(crate::observe_export::PublicRepliesResponse {
                    v: 2,
                    node: node.to_owned(),
                    message_id: message_id.to_owned(),
                    replies: vec![crate::observe_export::PublicReplyItem {
                        seq: 1,
                        created_at: 100,
                        text: "D1-CANARY-REPLY".into(),
                        truncated: false,
                        replier: "pub-agent".into(),
                    }],
                    has_more: false,
                })
            })
        }
    }

    #[tokio::test]
    async fn d1_collector_community_reads_before_release_coalesce_and_prune() {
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
            sub: "d1-member".into(),
            email: None,
            email_verified: false,
            hd: None,
            groups: Vec::new(),
            display_name: None,
            preferred_username: None,
        };
        let issued = issuer
            .authority
            .login_community("fixture", "digest-1", &claims)
            .unwrap();
        let cookie = format!("{SESSION_COOKIE}={}", issued.handle);
        let fixture = Fixture::command_fixture(issuer.clone()).await;
        let hub = fixture.command_read_hub();
        hub.public_poll.send_replace(Arc::new(Poll {
            nodes: vec![crate::mission_control::public_projection::tests::source(
                "node-a",
            )],
        }));
        hub.set_transcript_fetcher(Arc::new(StaticPublicSource));

        let mut socket = connect(&fixture, &cookie).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut socket).await;

        // Two reads in the same minute coalesce into one row in community_reads.
        let base_now = crate::storage::now_epoch_secs().div_euclid(60) * 60 + 10;
        issuer.authority.set_epoch_secs_for_test(Some(base_now));
        for id in [2u32, 3u32] {
            send_json(
                &mut socket,
                json!({"v":1,"type":"transcript","id":id,"node":"node-a","message_id":"m-d1"}),
            )
            .await;
            let frame = receive(&mut socket).await;
            assert_eq!(frame["type"], "transcript", "{frame}");
            assert!(frame.to_string().contains("D1-CANARY-REPLY"));
        }

        {
            let state = issuer.authority.locked().unwrap();
            let (rows, count, bytes): (i64, i64, i64) = state
                .conn
                .query_row(
                    "SELECT COUNT(*), SUM(count), SUM(bytes) FROM community_reads
                     WHERE principal=?1 AND path='transcript' AND node='node-a' AND target='m-d1' AND outcome='ok'",
                    [&issued.record.principal],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(rows, 1, "reads in the same minute must coalesce");
            assert_eq!(count, 2);
            assert!(bytes > 0);
        }
        issuer
            .authority
            .set_epoch_secs_for_test(Some(1_700_000_100));
        send_json(
            &mut socket,
            json!({"v":1,"type":"transcript","id":4u32,"node":"node-a","message_id":"m-d1"}),
        )
        .await;
        let frame4 = receive(&mut socket).await;
        assert_eq!(frame4["type"], "transcript", "{frame4}");
        {
            let state = issuer.authority.locked().unwrap();
            let (rows_next, count_next): (i64, i64) = state
                .conn
                .query_row(
                    "SELECT COUNT(*), SUM(count) FROM community_reads
                     WHERE principal=?1 AND path='transcript' AND node='node-a' AND target='m-d1' AND outcome='ok'",
                    [&issued.record.principal],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(rows_next, 2, "next-minute read must create a new row");
            assert_eq!(count_next, 3);
            let owner_audit_rows: i64 = state
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM audit WHERE principal=?1 AND action='transcript_fetch'",
                    [&issued.record.principal],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                owner_audit_rows, 0,
                "community reads must not pollute owner audit"
            );
        }

        // D-1 fault: fault community_reads -> zero bytes released!
        {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .execute_batch(
                    "CREATE TRIGGER fault_community_reads BEFORE UPDATE ON community_reads
                     BEGIN SELECT RAISE(ABORT, 'fault'); END;
                     CREATE TRIGGER fault_community_reads_ins BEFORE INSERT ON community_reads
                     BEGIN SELECT RAISE(ABORT, 'fault'); END;",
                )
                .unwrap();
        }
        send_json(
            &mut socket,
            json!({"v":1,"type":"transcript","id":4,"node":"node-a","message_id":"m-d1"}),
        )
        .await;
        let faulted = receive(&mut socket).await;
        assert_eq!(faulted["type"], "error", "{faulted}");
        assert!(
            !faulted.to_string().contains("D1-CANARY-REPLY"),
            "D-1: zero bytes may be released when community_reads faults: {faulted}"
        );

        // Cleanup trigger and test 30-day retention + oldest-first cap + prune counter + withdrawal audit.
        {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .execute_batch(
                    "DROP TRIGGER fault_community_reads;
                     DROP TRIGGER fault_community_reads_ins;
                     DELETE FROM community_reads;",
                )
                .unwrap();
            let now = crate::storage::now_epoch_secs();
            for (target, at) in [
                ("old-31d", now - 31 * 86_400),
                ("recent-1", now - 300),
                ("recent-2", now - 200),
                ("recent-3", now - 100),
            ] {
                state
                    .conn
                    .execute(
                        "INSERT INTO community_reads(principal,path,node,target,minute,outcome,count,bytes,last_at)
                         VALUES (?1,'transcript','node-a',?2,?3,'ok',1,100,?4)",
                        rusqlite::params![&issued.record.principal, target, at / 60, at],
                    )
                    .unwrap();
            }
        }
        let mut prune_cfg = issuer.config.community.clone();
        prune_cfg.audit_retention_days = 30;
        prune_cfg.audit_max_rows = 2;
        let pruned = issuer
            .authority
            .prune_community_reads(&prune_cfg, crate::storage::now_epoch_secs())
            .unwrap();
        assert_eq!(pruned, 2, "must prune 31-day row + oldest excess row");
        assert_eq!(issuer.authority.community_reads_pruned().unwrap(), 2);

        issuer
            .authority
            .audit_public_withdrawal("node-a", "sess-a", "g1")
            .unwrap();
        let state = issuer.authority.locked().unwrap();
        let remaining: Vec<String> = {
            let mut stmt = state
                .conn
                .prepare("SELECT target FROM community_reads ORDER BY last_at ASC")
                .unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(remaining, vec!["recent-2", "recent-3"]);
        let withdrawn_count: i64 = state
            .conn
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE action='public_withdrawn' AND node='node-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(withdrawn_count, 1);
    }

    #[test]
    fn d1_node_public_read_audit_coalesce_prune_and_fault() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(crate::public_selection::SCHEMA).unwrap();
        let now = 1_700_000_000i64;
        crate::public_selection::record_public_read(
            &db,
            "collector-a",
            "sess-1",
            "gen-1",
            "ok",
            128,
            now,
        )
        .unwrap();
        crate::public_selection::record_public_read(
            &db,
            "collector-a",
            "sess-1",
            "gen-1",
            "ok",
            256,
            now + 5,
        )
        .unwrap();
        let (rows, count, bytes): (i64, i64, i64) = db
            .query_row(
                "SELECT COUNT(*), SUM(count), SUM(bytes) FROM public_read_audit",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(rows, 1);
        assert_eq!(count, 2);
        assert_eq!(bytes, 384);

        // Oldest-first + 30-day retention + prune counter
        crate::public_selection::record_public_read(
            &db,
            "collector-a",
            "sess-old",
            "gen-old",
            "ok",
            64,
            now - 31 * 86_400,
        )
        .unwrap();
        crate::public_selection::record_public_read(
            &db,
            "collector-a",
            "sess-2",
            "gen-2",
            "ok",
            64,
            now + 60,
        )
        .unwrap();
        crate::public_selection::record_public_read(
            &db,
            "collector-a",
            "sess-3",
            "gen-3",
            "ok",
            64,
            now + 120,
        )
        .unwrap();
        let pruned =
            crate::public_selection::prune_public_read_audit(&mut db, 30, 2, now + 120).unwrap();
        assert_eq!(pruned, 2);
        assert_eq!(
            crate::public_selection::public_read_audit_pruned(&db).unwrap(),
            2
        );
    }

    #[tokio::test]
    async fn u5b_collector_harness_audit_before_release() {
        use super::viewer_tests::{connect, receive, receive_text, send_json};
        use crate::mission_control::authority::CommunityCapability;
        use crate::mission_control::community_provider::tests as provider;

        const CODEX_SESS: &str = "11111111-1111-4111-8111-111111111111";
        let canary = {
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            format!("CNY{:x}{:x}", n, std::process::id())
        };
        let page = serde_json::to_vec(&json!({
            "events": [{"kind": "message", "role": "user", "content": {"text": canary, "truncated": true}}],
            "ignored_records": 0, "oversized_records": 0, "malformed_records": 0,
            "earlier_window_omitted": false, "incomplete_tail": false
        }))
        .unwrap();
        let net = crate::observe_collector_net::tests::Fixture::new().await;
        let client =
            Arc::new(crate::observe_collector_net::Client::new(&net.load().unwrap()).unwrap());
        let node_name = client.sources[0].node.clone();
        net.set_responses(&[
            ("200 OK", "Content-Type: application/json\r\n", &page),
            ("404 Not Found", "", b""),
            ("200 OK", "Content-Type: application/json\r\n", &page),
            ("200 OK", "Content-Type: application/json\r\n", &page),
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
            json!({"v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":["public_roster","transcript","harness_transcript"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        let rows = || -> Vec<(String, String, String, String, i64, i64)> {
            let state = issuer.authority.locked().unwrap();
            let mut stmt = state
                .conn
                .prepare("SELECT path,node,target,outcome,count,bytes FROM community_reads ORDER BY outcome")
                .unwrap();
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":2,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let ok = receive_text(&mut socket).await;
        let r1 = rows();
        assert_eq!(ok.matches(canary.as_str()).count(), 1);
        assert_eq!(r1.len(), 1);
        assert_eq!((r1[0].3.as_str(), r1[0].5), ("ok", ok.len() as i64));

        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":3,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let _refused = receive_text(&mut socket).await;
        let r2 = rows();
        assert!(
            r2.iter().any(|r| r.3 == "not_found_or_denied" && r.5 == 0),
            "C8: node 404 harness refusal must write 0-byte refusal row: {r2:?}"
        );

        {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .execute_batch(
                    "CREATE TRIGGER u5b_ci BEFORE INSERT ON community_reads BEGIN SELECT RAISE(ABORT,'u5b'); END;
                     CREATE TRIGGER u5b_cu BEFORE UPDATE ON community_reads BEGIN SELECT RAISE(ABORT,'u5b'); END;",
                )
                .unwrap();
        }
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":4,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let faulted = receive_text(&mut socket).await;
        {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .execute_batch("DROP TRIGGER u5b_ci; DROP TRIGGER u5b_cu;")
                .unwrap();
        }
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":5,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let again = receive_text(&mut socket).await;
        assert_eq!(
            faulted.matches(canary.as_str()).count(),
            0,
            "M2: harness released with community_reads faulted"
        );
        assert_eq!(
            again.matches(canary.as_str()).count(),
            1,
            "recovery control"
        );
    }

    #[tokio::test]
    async fn u5b_collector_harness_budget_and_handoff_refusals_audited() {
        use super::viewer_tests::{connect, receive, send_json};
        use crate::mission_control::authority::CommunityCapability;
        use crate::mission_control::community_provider::tests as provider;

        const CODEX_SESS: &str = "22222222-2222-4222-8222-222222222222";
        let chunk = "x".repeat(1500);
        let events: Vec<_> = (0..10)
            .map(|_| json!({"kind": "message", "role": "user", "content": {"text": chunk, "truncated": true}}))
            .collect();
        let page = serde_json::to_vec(&json!({
            "events": events,
            "ignored_records": 0, "oversized_records": 0, "malformed_records": 0,
            "earlier_window_omitted": false, "incomplete_tail": false
        }))
        .unwrap();
        let net = crate::observe_collector_net::tests::Fixture::new().await;
        let client =
            Arc::new(crate::observe_collector_net::Client::new(&net.load().unwrap()).unwrap());
        let node_name = client.sources[0].node.clone();
        net.set_responses(&[
            ("200 OK", "Content-Type: application/json\r\n", &page),
            ("200 OK", "Content-Type: application/json\r\n", &page),
            ("200 OK", "Content-Type: application/json\r\n", &page),
            ("200 OK", "Content-Type: application/json\r\n", &page),
            ("200 OK", "Content-Type: application/json\r\n", &page),
        ]);
        let harness = provider::harness(|settings| {
            settings.community.capabilities = vec![
                CommunityCapability::PublicRoster,
                CommunityCapability::PublicMessages,
                CommunityCapability::PublicTranscripts,
            ];
            settings.community.content_reads_per_principal_per_min = 5;
            settings.community.content_bytes_per_principal_per_min = 64 * 1024;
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
            json!({"v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":["public_roster","transcript","harness_transcript"]}),
        )
        .await;
        let _ = receive(&mut socket).await;

        // 4 reads of ~15 KiB = ~60 KiB <= 64 KiB (all ok)
        for req_id in 2..=5 {
            send_json(
                &mut socket,
                json!({"v":1,"type":"harness_transcript","id":req_id,"node":node_name,"session":CODEX_SESS}),
            )
            .await;
            let resp = receive(&mut socket).await;
            assert_eq!(resp["type"], "harness_transcript", "{resp}");
        }

        // 5th read: complete_public byte-budget refusal (~75 KiB > 64 KiB)
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":6,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let byte_ref = receive(&mut socket).await;
        assert_eq!(byte_ref["code"], "rate_limited");

        // 6th read: take_community_read count-budget refusal (limit 5 already consumed)
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":7,"node":node_name,"session":CODEX_SESS}),
        )
        .await;
        let count_ref = receive(&mut socket).await;
        assert_eq!(count_ref["code"], "rate_limited");

        // 7th read: pre-fetch entitlement refusal (wrong node not in public_poll)
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":8,"node":"missing-node","session":CODEX_SESS}),
        )
        .await;
        let ent_ref = receive(&mut socket).await;
        assert_eq!(ent_ref["code"], "not_found_or_denied");

        let state = issuer.authority.locked().unwrap();
        let rl_count: i64 = state
            .conn
            .query_row(
                "SELECT count FROM community_reads WHERE path='harness_transcript' AND outcome='rate_limited'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            rl_count, 2,
            "C8: both byte-budget and read-budget refusals must audit"
        );
        let nfd_count: i64 = state
            .conn
            .query_row(
                "SELECT count FROM community_reads WHERE path='harness_transcript' AND node='missing-node' AND outcome='not_found_or_denied'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(nfd_count, 1, "C8: entitlement refusal must audit");
    }

    #[tokio::test]
    async fn u5b_collector_roster_audit_and_fail_closed() {
        use super::viewer_tests::{connect, receive, receive_text, send_json};
        use crate::mission_control::authority::CommunityCapability;
        use crate::mission_control::community_provider::tests as provider;

        let harness = provider::harness(|settings| {
            settings.community.capabilities = vec![CommunityCapability::PublicRoster];
        })
        .await;
        let issuer = harness.issuer.clone();
        let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
        let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
        let fixture = Fixture::command_fixture(issuer.clone()).await;
        let hub = fixture.command_read_hub();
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
        send_json(
            &mut socket,
            json!({"v":1,"type":"subscribe","id":2,"sub":"pub-r","scope":{"kind":"fleet"}}),
        )
        .await;
        let roster_frame = receive_text(&mut socket).await;
        assert!(roster_frame.contains("\"type\":\"public_roster\""));
        let (count, bytes): (i64, i64) = {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .query_row(
                    "SELECT count, bytes FROM community_reads WHERE path='roster' AND outcome='ok'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap()
        };
        assert_eq!(count, 1);
        assert_eq!(bytes, roster_frame.len() as i64);

        // Fault community_reads and verify public_roster_changed fails closed (does not release).
        {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .execute_batch(
                    "CREATE TRIGGER u5b_r_ci BEFORE INSERT ON community_reads BEGIN SELECT RAISE(ABORT,'u5b'); END;
                     CREATE TRIGGER u5b_r_cu BEFORE UPDATE ON community_reads BEGIN SELECT RAISE(ABORT,'u5b'); END;",
                )
                .unwrap();
        }
        hub.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![crate::mission_control::public_projection::tests::source(
                    "node-b",
                )],
            }));
        let next = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            receive_text(&mut socket),
        )
        .await;
        assert!(
            next.is_err(),
            "C5: public_roster_changed must not send when community_reads is faulted"
        );
    }

    #[tokio::test]
    async fn u5b_collector_refusal_folding_coalesce_retention_watchdog_health_and_withdrawal() {
        let cfg = crate::mission_control::authority::CommunityConfig {
            enable: true,
            audit_retention_days: 30,
            audit_max_rows: 100,
            ..Default::default()
        };
        let (oidc, _dir, issuer, fixture, cookies, owner_cookie) =
            super::u5a_budgets::setup_ws_fixture(1, cfg).await;
        let cookie = &cookies[0];
        let comm_claims = crate::enroll_ca::VerifiedClaims {
            provider: "fixture".into(),
            iss: oidc.issuer(),
            sub: "comm-0".into(),
            email: Some("comm0@example.org".into()),
            email_verified: true,
            hd: None,
            groups: Vec::new(),
            display_name: None,
            preferred_username: None,
        };
        let record = issuer
            .authority
            .login_community("fixture", "digest-1", &comm_claims)
            .unwrap()
            .record;

        // M6 + M14: two `ok` reads in the same minute coalesce and sum bytes; minute = last_at / 60 (not seconds).
        let base_now = crate::storage::now_epoch_secs().div_euclid(60) * 60 + 10;
        issuer.authority.set_epoch_secs_for_test(Some(base_now));
        issuer
            .authority
            .audit_community_read(&record, "transcript", "node-a", "m-coal", 111, "ok")
            .unwrap();
        issuer
            .authority
            .audit_community_read(&record, "transcript", "node-a", "m-coal", 222, "ok")
            .unwrap();
        let (cnt, sum_bytes, stored_min, last_at): (i64, i64, i64, i64) = {
            let state = issuer.authority.locked().unwrap();
            state
                .conn
                .query_row(
                    "SELECT count, bytes, minute, last_at FROM community_reads WHERE target='m-coal' AND outcome='ok'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap()
        };
        assert_eq!((cnt, sum_bytes, stored_min), (2, 333, last_at / 60));

        // C4: 20 distinct refusal targets in one minute fold beyond 8 into `*` (9 rows total).
        for i in 0..20 {
            issuer
                .authority
                .audit_community_read(
                    &record,
                    "transcript",
                    "node-a",
                    &format!("m-ref-{i}"),
                    0,
                    "rate_limited",
                )
                .unwrap();
        }
        {
            let state = issuer.authority.locked().unwrap();
            let refusal_rows: i64 = state
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM community_reads WHERE path='transcript' AND outcome='rate_limited' AND minute=?1",
                    [stored_min],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(refusal_rows, 7, "C4: 6 distinct targets + 1 folded '*' row");
            let folded_count: i64 = state
                .conn
                .query_row(
                    "SELECT count FROM community_reads WHERE path='transcript' AND target='*' AND outcome='rate_limited'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(folded_count, 14);

            // M10: insert an expired row (>30d old) with audit_max_rows=100 (total rows << 100 so cap does not fire).
            let expired_at = crate::storage::now_epoch_secs() - 31 * 86_400;
            state
                .conn
                .execute(
                    "INSERT INTO community_reads(principal,path,node,target,minute,outcome,count,bytes,last_at)
                     VALUES (?1,'transcript','node-a','expired-target',?2,'ok',1,50,?3)",
                    rusqlite::params![&record.principal, expired_at / 60, expired_at],
                )
                .unwrap();
        }

        // C3: watchdog prunes expired row without any login!
        let wd_issuer = issuer.clone();
        let wd = tokio::spawn(async move {
            let _ = wd_issuer.authority.clone().watchdog().await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        wd.abort();
        assert_eq!(
            issuer.authority.community_reads_pruned().unwrap(),
            1,
            "C3/M10: watchdog must prune expired row without login"
        );

        // C2: owner GET /mission-control/health returns community_reads_pruned; community cookie gets 403.
        let client = reqwest::Client::new();
        let comm_resp = client
            .get(format!("{}/mission-control/health", fixture.url))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(comm_resp.status(), 403);
        let owner_resp = client
            .get(format!("{}/mission-control/health", fixture.url))
            .header("cookie", &owner_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(owner_resp.status(), 200);
        let health_json: serde_json::Value = owner_resp.json().await.unwrap();
        assert_eq!(health_json["community_reads_pruned"], 1);

        // C6: hub.update_public_poll records public_withdrawn in audit when a source is evicted.
        let hub = fixture.command_read_hub();
        hub.update_public_poll(
            &issuer.authority,
            Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![crate::mission_control::public_projection::tests::source(
                    "node-evict",
                )],
            }),
        );
        hub.update_public_poll(
            &issuer.authority,
            Arc::new(crate::mission_control::public_projection::Poll::default()),
        );
        let state = issuer.authority.locked().unwrap();
        let evicted: i64 = state
            .conn
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE action='public_withdrawn' AND node='node-evict'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            evicted, 1,
            "C6: update_public_poll eviction must audit public_withdrawn"
        );
    }

    #[tokio::test]
    async fn u5b_burst_distinct_nodes_bounded() {
        use super::viewer_tests::{connect, receive, send_json};
        use crate::mission_control::authority::CommunityCapability;

        let cfg = crate::mission_control::authority::CommunityConfig {
            enable: true,
            capabilities: vec![
                CommunityCapability::PublicRoster,
                CommunityCapability::PublicMessages,
            ],
            ..Default::default()
        };
        let (_oidc, _dir, issuer, fixture, cookies, _owner) =
            super::u5a_budgets::setup_ws_fixture(8, cfg).await;
        let hub = fixture.command_read_hub();
        hub.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![crate::mission_control::public_projection::tests::source(
                    "node-a",
                )],
            }));
        let mut socket = connect(&fixture, &cookies[0]).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        let base_now = crate::storage::now_epoch_secs().div_euclid(60) * 60 + 10;
        issuer.authority.set_epoch_secs_for_test(Some(base_now));
        for i in 0..30 {
            send_json(
                &mut socket,
                json!({"v":1,"type":"transcript","id":10+i as u32,"node":format!("node-{i}"),"message_id":format!("burst-{i}")}),
            )
            .await;
            let _ = receive(&mut socket).await;
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        }
        let state = issuer.authority.locked().unwrap();
        let refusal_rows: i64 = state
            .conn
            .query_row(
                "SELECT COUNT(*) FROM community_reads WHERE outcome != 'ok'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            refusal_rows <= 9,
            "D1: fold must bound refusal rows when node varies (got {refusal_rows})"
        );
        let folded: i64 = state
            .conn
            .query_row(
                "SELECT SUM(count) FROM community_reads WHERE node='*' AND target='*' AND outcome != 'ok'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(folded, 24);
    }

    #[tokio::test]
    async fn u5b_harness_pre_spawn_refusals_audited() {
        use super::viewer_tests::{connect, receive, send_json};
        use crate::mission_control::authority::CommunityCapability;

        const SESS_NOCAP: &str = "33333333-3333-4333-8333-333333333333";
        const SESS_INFLIGHT: &str = "44444444-4444-4444-8444-444444444444";

        // 1. Capability not negotiated (`harness_transcript` omitted from hello capabilities)
        let cfg = crate::mission_control::authority::CommunityConfig {
            enable: true,
            capabilities: vec![
                CommunityCapability::PublicRoster,
                CommunityCapability::PublicTranscripts,
            ],
            ..Default::default()
        };
        let (_oidc, _dir, issuer, fixture, cookies, _owner) =
            super::u5a_budgets::setup_ws_fixture(8, cfg).await;
        let mut socket = connect(&fixture, &cookies[0]).await.unwrap();
        send_json(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster"]}),
        )
        .await;
        let _ = receive(&mut socket).await;
        send_json(
            &mut socket,
            json!({"v":1,"type":"harness_transcript","id":2,"node":"node-nocap","session":SESS_NOCAP}),
        )
        .await;
        let err1 = receive(&mut socket).await;
        assert_eq!(err1["code"], "not_found_or_denied");
        let nocap_count: i64 = issuer
            .authority
            .locked()
            .unwrap()
            .conn
            .query_row(
                "SELECT count FROM community_reads WHERE path='harness_transcript' AND node='node-nocap' AND target=?1 AND outcome='not_found_or_denied'",
                [SESS_NOCAP],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            nocap_count, 1,
            "D3: unnegotiated harness_transcript refusal must be audited"
        );

        // 2. Read already in flight (`!harness_reads.is_empty()` -> rate_limited)
        let page = serde_json::to_vec(&json!({
            "events": [],
            "ignored_records": 0, "oversized_records": 0, "malformed_records": 0,
            "earlier_window_omitted": false, "incomplete_tail": false
        }))
        .unwrap();
        let net = crate::observe_collector_net::tests::Fixture::new().await;
        net.set_responses(&[("200 OK", "Content-Type: application/json\r\n", &page)]);
        let client =
            Arc::new(crate::observe_collector_net::Client::new(&net.load().unwrap()).unwrap());
        let node_name = client.sources[0].node.clone();
        let hub = fixture.command_read_hub();
        hub.set_harness_transcript_client(client);
        let mut src = crate::mission_control::public_projection::tests::source(&node_name);
        src.endpoints[0].key.session_id = SESS_INFLIGHT.to_owned();
        hub.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![src],
            }));
        let mut socket2 = connect(&fixture, &cookies[0]).await.unwrap();
        send_json(
            &mut socket2,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster","harness_transcript"]}),
        )
        .await;
        let _ = receive(&mut socket2).await;
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        socket2
            .feed(Message::Text(
                json!({"v":1,"type":"harness_transcript","id":2,"node":node_name,"session":SESS_INFLIGHT}).to_string().into(),
            ))
            .await
            .unwrap();
        socket2
            .feed(Message::Text(
                json!({"v":1,"type":"harness_transcript","id":3,"node":node_name,"session":SESS_INFLIGHT}).to_string().into(),
            ))
            .await
            .unwrap();
        socket2.flush().await.unwrap();
        let f1 = receive(&mut socket2).await;
        let f2 = receive(&mut socket2).await;
        assert!(
            f1["code"] == "rate_limited" || f2["code"] == "rate_limited",
            "expected in-flight rate_limited refusal: f1={f1}, f2={f2}"
        );
        let inflight_count: i64 = issuer
            .authority
            .locked()
            .unwrap()
            .conn
            .query_row(
                "SELECT count FROM community_reads WHERE path='harness_transcript' AND target=?1 AND outcome='rate_limited'",
                [SESS_INFLIGHT],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            inflight_count, 1,
            "D3: in-flight harness_transcript rate_limited refusal must be audited"
        );
    }

    #[tokio::test]
    async fn community_ws_transcript_fences_poll_withdrawal_during_audit() {
        use crate::mission_control::community_provider::tests as provider;
        struct StubPublicTranscriptFetcher;
        impl crate::mission_control::upstream::TranscriptFetcher for StubPublicTranscriptFetcher {
            fn fetch_message_body<'a>(
                &'a self,
                _node: &'a str,
                _message_id: &'a str,
            ) -> crate::mission_control::upstream::MessageBodyFuture<'a> {
                Box::pin(async { Err(crate::observe_collector_net::Error::Unavailable) })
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
                Box::pin(async { Err(crate::observe_collector_net::Error::Unavailable) })
            }

            fn fetch_public_replies<'a>(
                &'a self,
                node: &'a str,
                message_id: &'a str,
                _after: Option<i64>,
                _private_counterparty: crate::mission_control::public_projection::PrivateCounterparty,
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
                let node = node.to_string();
                let message_id = message_id.to_string();
                Box::pin(async move {
                    Ok(crate::observe_export::PublicRepliesResponse {
                        v: 2,
                        node,
                        message_id,
                        replies: vec![crate::observe_export::PublicReplyItem {
                            seq: 1,
                            created_at: 1700000001,
                            replier: "Private".into(),
                            text: "public-reply".into(),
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
            settings.community.content_reads_per_principal_per_min = 20;
            settings.community.content_reads_per_minute = 1000;
        })
        .await;
        let issuer = harness.issuer.clone();
        let (_, member) = provider::sign_in(&issuer, "a", &harness.a, &[]).await;
        let cookie = format!("{SESSION_COOKIE}={}", member.unwrap());
        let fixture = Fixture::command_fixture(issuer.clone()).await;
        let hub = fixture.command_read_hub();
        hub.set_transcript_fetcher(Arc::new(StubPublicTranscriptFetcher));
        hub.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![crate::mission_control::public_projection::tests::source(
                    "node-a",
                )],
            }));

        // 1. Positive control: entitled Community user receives the transcript.
        let mut ok_socket = connect(&fixture, &cookie).await.unwrap();
        send_json(
            &mut ok_socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster","message_body"]}),
        )
        .await;
        let _hello = receive(&mut ok_socket).await;
        send_json(
            &mut ok_socket,
            json!({"v":1,"type":"transcript","id":2,"node":"node-a","message_id":"m1"}),
        )
        .await;
        let ok = receive(&mut ok_socket).await;
        assert_eq!(ok["type"], "transcript", "{ok}");

        // 2. Withdrawn-publication control: poll changes during the held audit -> no transcript frame.
        let gate = crate::mission_control::tests::arm_projection(&issuer, true);
        let mut fenced_socket = connect(&fixture, &cookie).await.unwrap();
        send_json(
            &mut fenced_socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["public_roster","message_body"]}),
        )
        .await;
        let _hello2 = receive(&mut fenced_socket).await;

        send_json(
            &mut fenced_socket,
            json!({"v":1,"type":"transcript","id":3,"node":"node-a","message_id":"m1"}),
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(2), gate.ready.notified())
            .await
            .unwrap();

        hub.public_poll
            .send_replace(Arc::new(crate::mission_control::public_projection::Poll {
                nodes: vec![],
            }));
        gate.release.notify_one();

        let denied = receive(&mut fenced_socket).await;
        assert_eq!(denied["type"], "error", "{denied}");
        assert_eq!(denied["code"], "not_found_or_denied", "{denied}");
    }
}
