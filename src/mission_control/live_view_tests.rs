//! NV cells for the owner-only live view, end to end through the collector's WebSocket session
//! against a fake executor lifecycle socket.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::observe_collector::tests::Fixture;

use super::authority::{DelegatedGrant, Scope, Target as GrantTarget};
use super::live_view::{fake::FakeExecutor, LiveViewConfig};
use super::tests::{
    live_view_transport_fixture, transport_owner_records, viewer_fixture_with_live,
};
use super::Issuer;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const WAIT: Duration = Duration::from_secs(5);

fn token() -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).unwrap();
    format!("nv{}", hex::encode(bytes))
}

fn live(fake: &FakeExecutor) -> Option<LiveViewConfig> {
    Some(LiveViewConfig {
        lifecycle_socket: fake.socket.clone(),
        node: "fixture.node".into(),
        poll_ms: 250,
    })
}

fn scope(generation: u64) -> Value {
    json!({"kind":"live_view","node":"fixture.node","session_id":"session-7","generation":generation})
}

struct Session {
    socket: Socket,
    seen: Vec<String>,
    capabilities: Value,
}

impl Session {
    /// A browser-carrier session (cookie and origin), as the viewer shell opens it.
    async fn open_cookie(collector: &Fixture, cookie: &str) -> Self {
        let mut url = reqwest::Url::parse(&collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut request = url.as_str().into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("xmsg.mission-control.v1"),
        );
        headers.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://collector.example"),
        );
        let (socket, _) = timeout(WAIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let mut session = Self {
            socket,
            seen: Vec::new(),
            capabilities: Value::Null,
        };
        session
            .send(json!({"v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":["observe","activity","live_view"]}))
            .await;
        let hello = session.next().await.unwrap();
        assert_eq!(hello["type"], "hello");
        session.capabilities = hello["capabilities"].clone();
        session
    }

    async fn open(collector: &Fixture, handle: &str) -> Self {
        Self::try_open(collector, handle)
            .await
            .expect("upgrade refused")
    }

    /// `None` when the collector refuses the upgrade itself.
    async fn try_open(collector: &Fixture, handle: &str) -> Option<Self> {
        Self::with_capabilities(
            collector,
            handle,
            json!([
                "observe",
                "activity",
                "commands",
                "live_view",
                "input",
                "terminal"
            ]),
        )
        .await
    }

    async fn with_capabilities(
        collector: &Fixture,
        handle: &str,
        capabilities: Value,
    ) -> Option<Self> {
        let mut url = reqwest::Url::parse(&collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("xmsg.mission-control.v1"),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {handle}")).unwrap(),
        );
        let (socket, _) = timeout(WAIT, connect_async(request)).await.unwrap().ok()?;
        let mut session = Self {
            socket,
            seen: Vec::new(),
            capabilities: Value::Null,
        };
        session
            .send(json!({"v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":capabilities}))
            .await;
        let hello = session.next().await.unwrap();
        assert_eq!(hello["type"], "hello");
        session.capabilities = hello["capabilities"].clone();
        Some(session)
    }

    async fn send(&mut self, value: Value) {
        self.socket
            .send(Message::Text(value.to_string().into()))
            .await
            .unwrap();
    }

    /// The next non-tick JSON message; `None` when the socket closed.
    async fn next(&mut self) -> Option<Value> {
        timeout(WAIT, async {
            loop {
                match self.socket.next().await {
                    Some(Ok(Message::Text(text))) => {
                        self.seen.push(text.to_string());
                        let value: Value = serde_json::from_str(text.as_str()).unwrap();
                        if value["type"] != "tick" {
                            return Some(value);
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        self.seen
                            .push(format!("close {:?}", frame.map(|f| u16::from(f.code))));
                        return None;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return None,
                }
            }
        })
        .await
        .expect("collector went silent")
    }

    async fn subscribe(&mut self, sub: &str, scope: Value) -> Value {
        self.send(json!({"v":1,"type":"subscribe","id":2,"sub":sub,"scope":scope}))
            .await;
        self.next().await.unwrap()
    }

    fn count(&self, needle: &str) -> usize {
        self.seen
            .iter()
            .map(|frame| frame.matches(needle).count())
            .sum()
    }
}

async fn owner(issuer: &Arc<Issuer>, oidc: &Oidc) -> (Fixture, String, String) {
    let (_, native, _) = transport_owner_records(issuer, &oidc.issuer());
    let collector = Fixture::command_fixture(issuer.clone()).await;
    (collector, native.handle, native.record.record_id)
}

/// NV-1 and NV-7: the owner sees each per-run token in cursor order, the snapshot and then
/// later rows within the poll bound, a token never emitted reads 0, and the path sends the
/// executor nothing but `events` reads.
#[tokio::test(flavor = "multi_thread")]
async fn nv1_owner_live_view_forwards_rows_in_cursor_order() {
    let (seen, never) = (token(), token());
    let fake = FakeExecutor::start();
    fake.push(1, "message", &format!("{seen} first"));
    fake.push(2, "tool", &format!("Run {seen} · completed"));
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, _) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    assert_eq!(
        session.capabilities,
        json!(["observe", "activity", "live_view"]),
        "the owner must be offered live_view and no input capability"
    );
    let subscribed = session.subscribe("live", scope(1)).await;
    assert_eq!(subscribed["type"], "subscribed");
    let snapshot = session.next().await.unwrap();
    assert_eq!(snapshot["type"], "live_rows");
    assert_eq!(
        snapshot["rows"],
        json!([
            {"cursor":1,"kind":"message","text":format!("{seen} first")},
            {"cursor":2,"kind":"tool","text":format!("Run {seen} · completed")},
        ])
    );
    fake.push(3, "message", &format!("{seen} later"));
    let event = session.next().await.unwrap();
    assert_eq!(
        (event["type"].as_str(), event["cursor"].as_u64()),
        (Some("live_rows"), Some(3))
    );
    assert_eq!(event["rows"][0]["text"], format!("{seen} later"));
    assert_eq!(session.count(&seen), 3);
    assert_eq!(session.count(&never), 0);
    assert_eq!(
        fake.writes.load(Ordering::SeqCst),
        0,
        "live view sent a write"
    );
    assert!(fake.reads.load(Ordering::SeqCst) >= 2);
}

/// NV-3: machine (Fleet scope) and delegated records are never offered `live_view`, a
/// subscription without it is refused with zero executor reads, and no mint can carry the scope.
#[tokio::test(flavor = "multi_thread")]
async fn nv3_machine_and_delegated_records_get_no_live_view() {
    let fake = FakeExecutor::start();
    fake.push(1, "message", "machine-must-not-see");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (browser, _, delegated) = transport_owner_records(&issuer, &oidc.issuer());
    let machine = issuer
        .authority
        .mint_machine(
            &browser.record.principal,
            "fleet-reader",
            vec![Scope::Fleet],
            None,
            60,
        )
        .unwrap();
    let collector = Fixture::command_fixture(issuer.clone()).await;
    // Production never admits a delegated record to a session; the synthetic marker lets this
    // one in, so the delegated arm is measured at the hello and subscribe it would reach.
    super::tests::synthetic_transport_record(&issuer, &delegated.handle);
    let mut sessions = 0;
    for handle in [machine.handle, delegated.handle] {
        let Some(mut session) = Session::try_open(&collector, &handle).await else {
            continue;
        };
        sessions += 1;
        assert!(
            !session
                .capabilities
                .as_array()
                .unwrap()
                .contains(&json!("live_view")),
            "a non-owner record was offered live_view"
        );
        let refused = session.subscribe("live", scope(1)).await;
        assert_eq!(
            (refused["type"].as_str(), refused["code"].as_str()),
            (Some("error"), Some("not_found_or_denied"))
        );
    }
    assert_eq!(
        sessions, 2,
        "both the machine and the delegated record must reach a session"
    );
    assert_eq!(fake.reads.load(Ordering::SeqCst), 0);
    let live_scope = Scope::LiveView {
        node: "fixture.node".into(),
        session_id: "session-7".into(),
        generation: 1,
    };
    assert!(issuer
        .authority
        .mint_machine(
            &browser.record.principal,
            "live-reader",
            vec![live_scope.clone()],
            None,
            60
        )
        .is_err());
    assert!(issuer
        .authority
        .mint_delegated(
            &browser.record.principal,
            DelegatedGrant {
                holder: "live-holder".into(),
                verbs: vec!["send".into()],
                targets: vec![GrantTarget {
                    node: "fixture.node".into(),
                    endpoint: "worker@fixture.node".into(),
                }],
                presenter: None,
                expires_at: crate::storage::now_epoch_secs() + 60,
                rate: 1,
                read_scope: Some(vec![live_scope]),
                confirm_verbs: Vec::new(),
            },
        )
        .is_err());
}

/// NV-3 (viewers): a viewer on a node with the switch on is never offered `live_view` and
/// its subscription causes zero executor reads.
#[tokio::test(flavor = "multi_thread")]
async fn nv3_viewers_get_no_live_view() {
    let fake = FakeExecutor::start();
    fake.push(1, "message", "viewer-must-not-see");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, cookie) = viewer_fixture_with_live(
        &oidc,
        &directory,
        super::tests::ViewerEntry::Legacy,
        live(&fake),
    )
    .await;
    let collector = Fixture::command_fixture(issuer.clone()).await;
    let mut session = Session::open_cookie(&collector, &cookie).await;
    assert!(
        !session
            .capabilities
            .as_array()
            .unwrap()
            .contains(&json!("live_view")),
        "a viewer was offered live_view: {}",
        session.capabilities
    );
    let refused = session.subscribe("live", scope(1)).await;
    assert_eq!(
        (refused["type"].as_str(), refused["code"].as_str()),
        (Some("error"), Some("not_found_or_denied"))
    );
    assert_eq!(fake.reads.load(Ordering::SeqCst), 0);
    assert_eq!(session.count("viewer-must-not-see"), 0);
}

/// NV-4: with the node switch absent the owner gets no capability and causes no read; with it
/// on, after a session, no collector or authority file holds a byte of the forwarded rows.
#[tokio::test(flavor = "multi_thread")]
async fn nv4_off_by_default_and_nothing_stored() {
    let stored = token();
    let fake = FakeExecutor::start();
    fake.push(1, "message", &stored);
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let off_dir = tempfile::tempdir().unwrap();
    let off = live_view_transport_fixture(&oidc, &off_dir, None).await;
    let (collector, handle, _) = owner(&off, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    assert_eq!(session.capabilities, json!(["observe", "activity"]));
    let refused = session.subscribe("live", scope(1)).await;
    assert_eq!(refused["code"], "not_found_or_denied");
    assert_eq!(fake.reads.load(Ordering::SeqCst), 0);

    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, _) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    session.subscribe("live", scope(1)).await;
    session.next().await.unwrap();
    assert_eq!(
        session.count(&stored),
        1,
        "positive control: the row was forwarded"
    );
    drop(session);
    let mut files = 0;
    let mut holding = Vec::new();
    // The collector's whole state: its authority and collector files, and the directory of the
    // lifecycle socket it reads.
    for root in [
        directory.path(),
        collector.files_path(),
        fake.socket.parent().unwrap(),
    ] {
        for entry in walk(root) {
            files += 1;
            let bytes = std::fs::read(&entry).unwrap_or_default();
            if bytes.windows(stored.len()).any(|w| w == stored.as_bytes()) {
                holding.push(entry);
            }
        }
    }
    assert!(files > 0, "the store scan read no file");
    assert!(holding.is_empty(), "rows were stored in {holding:?}");
}

fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(walk(&path));
        } else if path.is_file() {
            found.push(path);
        }
    }
    found
}

/// NV-6: a new generation ends the stream with `gap{reset}`; no row of the new generation is
/// ever sent under the old subscription.
#[tokio::test(flavor = "multi_thread")]
async fn nv6_new_generation_ends_the_stream_with_a_reset_gap() {
    let next = token();
    let fake = FakeExecutor::start();
    fake.push(1, "message", "generation one");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, _) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    session.subscribe("live", scope(1)).await;
    assert_eq!(session.next().await.unwrap()["type"], "live_rows");
    fake.generation.store(2, Ordering::SeqCst);
    fake.push(2, "message", &next);
    let gap = session.next().await.unwrap();
    assert_eq!(
        gap,
        json!({"v":1,"type":"gap","sub":"live","reason":"generation_changed","unknown_loss":false,"reset":true})
    );
    let reads = fake.reads.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        fake.reads.load(Ordering::SeqCst),
        reads,
        "the ended subscription kept reading"
    );
    assert_eq!(session.count(&next), 0);
}

/// Revoking the owner's record closes the live stream.
#[tokio::test(flavor = "multi_thread")]
async fn live_view_closes_on_revoke() {
    let fake = FakeExecutor::start();
    fake.push(1, "message", "before revoke");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, record_id) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    session.subscribe("live", scope(1)).await;
    session.next().await.unwrap();
    issuer.authority.revoke(&record_id).unwrap();
    let after = token();
    fake.push(2, "message", &after);
    while session.next().await.is_some() {}
    assert_eq!(session.count(&after), 0, "a row was sent after revoke");
    assert!(
        session.seen.last().is_some_and(|f| f.contains("4403")),
        "expected a revoked close, saw {:?}",
        session.seen.last()
    );
}

/// NV-4/M8: a live view names the collector's configured node and no other; a scope naming
/// another node is refused with zero executor reads.
#[tokio::test(flavor = "multi_thread")]
async fn live_view_refuses_a_node_other_than_the_configured_one() {
    let fake = FakeExecutor::start();
    fake.push(1, "message", "other-node-must-not-read");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, _) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    let refused = session
        .subscribe(
            "live",
            json!({"kind":"live_view","node":"other.node","session_id":"session-7","generation":1}),
        )
        .await;
    assert_eq!(refused["code"], "not_found_or_denied");
    assert_eq!(fake.reads.load(Ordering::SeqCst), 0);
    issuer
        .authority
        .set_node_masked("fixture.node", true)
        .unwrap();
    let masked = session.subscribe("live2", scope(1)).await;
    assert_eq!(masked["code"], "not_found_or_denied");
    assert_eq!(fake.reads.load(Ordering::SeqCst), 0);
}

/// NV-4/M6: masking the node mid-view ends the view with a content-free reset gap, and no row
/// read after the mask is sent.
#[tokio::test(flavor = "multi_thread")]
async fn masking_the_node_mid_view_ends_it_without_sending_rows() {
    let after = token();
    let fake = FakeExecutor::start();
    fake.push(1, "message", "before the mask");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, _) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    session.subscribe("live", scope(1)).await;
    assert_eq!(session.next().await.unwrap()["type"], "live_rows");
    issuer
        .authority
        .set_node_masked("fixture.node", true)
        .unwrap();
    fake.push(2, "message", &after);
    let mut ended = None;
    while let Some(frame) = session.next().await {
        if frame["type"] == "gap" {
            ended = Some(frame);
            break;
        }
    }
    assert_eq!(
        ended.map(|f| (f["reason"].clone(), f["reset"].clone())),
        Some((json!("scope_changed"), json!(true)))
    );
    assert_eq!(session.count(&after), 0, "a row was sent for a masked node");
}

/// G1 seam: withdrawing live_view from an open owner session closes it through the same
/// invalidation a policy change uses, not only at the next hello.
#[tokio::test(flavor = "multi_thread")]
async fn withdrawing_live_view_closes_the_open_view() {
    let after = token();
    let fake = FakeExecutor::start();
    fake.push(1, "message", "before withdrawal");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, live(&fake)).await;
    let (collector, handle, record_id) = owner(&issuer, &oidc).await;
    let mut session = Session::open(&collector, &handle).await;
    session.subscribe("live", scope(1)).await;
    session.next().await.unwrap();
    issuer
        .authority
        .withdraw_live_view(&std::collections::HashSet::from([record_id]))
        .unwrap();
    fake.push(2, "message", &after);
    while session.next().await.is_some() {}
    assert_eq!(session.count(&after), 0, "a row was sent after withdrawal");
    assert!(
        session.seen.last().is_some_and(|f| f.contains("4403")),
        "expected a policy_changed close, saw {:?}",
        session.seen.last()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_remote_live_pages_do_not_stall_local_updates() {
    use crate::observe_collector_net::{tests::Fixture as Source, Client};

    let source = Source::new().await;
    let client = Arc::new(Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let fake = FakeExecutor::start();
    fake.push(1, "message", "local snapshot");
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = super::tests::config(&oidc.issuer());
    settings.live_view = live(&fake);
    settings
        .remote_executors
        .push(super::executor_wire::RemoteExecutorConfig {
            approve_identities: Vec::new(),
            node: node.clone(),
            observe: true,
            commands: vec![],
            live_view: true,
            pane: false,
            actor: super::executor_wire::RemoteActorConfig {
                iss: "https://poll.fixture".into(),
                sub: "poller".into(),
            },
            poll_ms: 5000,
        });
    let (issuer, authority, owner) =
        super::tests::remote_command_fixture(&oidc, &directory, settings, &node, "fixture-owner")
            .await;
    issuer.set_remote_executor_client(client);
    let collector = Fixture::command_fixture(issuer).await;
    let page = |cursor, text| {
        serde_json::to_vec(&json!({"forwarded":true,"reply":{"status":"ok","result":{
            "events":{"session_id":"remote-session","generation":1,"rows":[
                {"cursor":cursor,"kind":"message","text":text}
            ],"next_after":cursor,"more":false}
        }}}))
        .unwrap()
    };
    let first = page(1, "remote snapshot");
    let second = page(2, "remote update");
    source.set_responses(&[("200 OK", "", &first), ("200 OK", "", &second)]);
    let mut session =
        Session::open_cookie(&collector, &format!("__Host-mc_session={}", owner.handle)).await;
    assert_eq!(
        session.subscribe("local", scope(1)).await["type"],
        "subscribed"
    );
    assert_eq!(session.next().await.unwrap()["cursor"], 1);

    source.hold.store(true, Ordering::SeqCst);
    let mut subscribe = json!({"v":1,"type":"subscribe","id":3,"sub":"remote","scope":{
        "kind":"live_view","node":node,"session_id":"remote-session","generation":1
    }});
    session.send(subscribe.clone()).await;
    assert_eq!(session.next().await.unwrap()["type"], "subscribed");
    for (request, remote_text) in [(1, "remote snapshot"), (2, "remote update")] {
        timeout(WAIT, source.wait_for_requests(request))
            .await
            .unwrap();
        let local_cursor = request + 1;
        fake.push(
            local_cursor as u64,
            "message",
            "local update during remote read",
        );
        let local = session.next().await.unwrap();
        source.hold.store(false, Ordering::SeqCst);
        assert_eq!(
            local["sub"], "local",
            "remote page stalled local updates: {local}"
        );
        assert_eq!(local["cursor"], local_cursor);
        let remote = session.next().await.unwrap();
        source.hold.store(true, Ordering::SeqCst);
        assert_eq!(remote["sub"], "remote");
        assert_eq!(remote["cursor"], request);
        assert_eq!(remote["rows"][0]["text"], remote_text);
    }
    timeout(WAIT, source.wait_for_requests(3)).await.unwrap();
    let intent = authority
        .audit_records()
        .unwrap()
        .into_iter()
        .find(|row| row.action == "remote_executor_intent" && row.verb.as_deref() == Some("events"))
        .expect("held Events request has no audit intent");
    session
        .send(json!({"v":1,"type":"unsubscribe","id":4,"sub":"remote"}))
        .await;
    assert_eq!(session.next().await.unwrap()["type"], "unsubscribed");
    subscribe["id"] = json!(5);
    session.send(subscribe).await;
    assert_eq!(session.next().await.unwrap()["type"], "subscribed");
    let outcome = timeout(WAIT, async {
        loop {
            if let Some(row) = authority.audit_records().unwrap().into_iter().find(|row| {
                row.action == "remote_executor_outcome" && row.request_id == intent.request_id
            }) {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancelled read left an unsettled audit intent");
    assert_eq!(outcome.outcome.as_deref(), Some("cancelled"));
    timeout(WAIT, source.wait_for_requests(4)).await.unwrap();
    source.set_response("200 OK", "", &page(1, "replacement snapshot"));
    source.hold.store(false, Ordering::SeqCst);
    let replacement = session.next().await.unwrap();
    assert_eq!(replacement["sub"], "remote");
    assert_eq!(replacement["cursor"], 1);
    assert_eq!(replacement["rows"][0]["text"], "replacement snapshot");
}

struct IdentityProbe {
    source: crate::observe_collector_net::tests::Fixture,
    authority: Arc<super::authority::Authority>,
    owner: super::authority::Issued,
    node: String,
    session: Session,
    gate: Option<Arc<super::writer::ProjectionGate>>,
    _collector: Fixture,
    _directory: tempfile::TempDir,
}

async fn identity_probe(hold_handoff: bool) -> IdentityProbe {
    use crate::observe_collector_net::{tests::Fixture as Source, Client};

    let source = Source::new().await;
    let client = Arc::new(Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = super::tests::config(&oidc.issuer());
    settings
        .remote_executors
        .push(super::executor_wire::RemoteExecutorConfig {
            approve_identities: Vec::new(),
            node: node.clone(),
            observe: true,
            commands: Vec::new(),
            live_view: true,
            pane: false,
            actor: super::executor_wire::RemoteActorConfig {
                iss: "https://poll.fixture".into(),
                sub: "poller".into(),
            },
            poll_ms: 5000,
        });
    let (issuer, authority, owner) =
        super::tests::remote_command_fixture(&oidc, &directory, settings, &node, "fixture-owner")
            .await;
    issuer.set_remote_executor_client(client);
    let gate = hold_handoff.then(|| authority.arm_projection_gate(true));
    let collector = Fixture::command_fixture(issuer).await;
    let body = serde_json::to_vec(&json!({
        "forwarded":true,"reply":{"status":"ok","result":{"events":{
            "session_id":"remote-session","generation":1,"rows":[
                {"cursor":1,"kind":"message","text":"identity-probe-row"}
            ],"next_after":1,"more":false
        }}}
    }))
    .unwrap();
    source.set_responses(&[("200 OK", "", &body)]);
    let session =
        Session::open_cookie(&collector, &format!("__Host-mc_session={}", owner.handle)).await;
    IdentityProbe {
        source,
        authority,
        owner,
        node,
        session,
        gate,
        _collector: collector,
        _directory: directory,
    }
}

impl IdentityProbe {
    async fn start(&mut self) {
        self.source.hold.store(true, Ordering::SeqCst);
        self.session.send(json!({
            "v":1,"type":"subscribe","id":2,"sub":"remote",
            "scope":{"kind":"live_view","node":self.node,"session_id":"remote-session","generation":1}
        })).await;
        assert_eq!(self.session.next().await.unwrap()["type"], "subscribed");
        timeout(WAIT, self.source.wait_for_requests(1))
            .await
            .unwrap();
    }

    fn change_identity(&self) {
        let state = self.authority.locked().unwrap();
        assert_eq!(
            state
                .conn
                .execute(
                    "UPDATE owners SET subject='someone-else' WHERE principal=?1",
                    [&self.owner.record.principal],
                )
                .unwrap(),
            1
        );
    }

    fn saw_audit_outcome(&self, value: &str) -> bool {
        self.authority.audit_records().unwrap().iter().any(|event| {
            event.action == "remote_executor_outcome" && event.outcome.as_deref() == Some(value)
        })
    }

    async fn assert_no_page(&mut self) {
        let frame = self.session.next().await.unwrap();
        assert_eq!(frame["type"], "gap", "{frame}");
        assert_eq!(frame["reason"], "scope_changed", "{frame}");
        assert!(!frame.to_string().contains("identity-probe-row"), "{frame}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_control_row_delivered() {
    let mut fixture = identity_probe(false).await;
    fixture.start().await;
    fixture.source.hold.store(false, Ordering::SeqCst);
    let frame = fixture.session.next().await.unwrap();
    assert_eq!(frame["rows"][0]["text"], "identity-probe-row", "{frame}");
    assert!(fixture.saw_audit_outcome("ok"));
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_identity_change_in_flight_delivers_nothing() {
    let mut fixture = identity_probe(false).await;
    fixture.start().await;
    fixture.change_identity();
    fixture.source.hold.store(false, Ordering::SeqCst);
    fixture.assert_no_page().await;
    assert!(
        fixture.saw_audit_outcome("denied"),
        "the task must discard the page before it queues a result"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_identity_change_at_handoff_delivers_nothing() {
    let mut fixture = identity_probe(true).await;
    let gate = fixture.gate.take().unwrap();
    fixture.start().await;
    fixture.source.hold.store(false, Ordering::SeqCst);
    timeout(WAIT, gate.ready.notified())
        .await
        .expect("the page did not reach handoff");
    assert!(
        fixture.saw_audit_outcome("ok"),
        "the page was authorized and queued before the identity changed"
    );
    fixture.change_identity();
    gate.release.notify_one();
    fixture.assert_no_page().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_live_views_share_the_node_and_pace_repeated_reads() {
    use crate::observe_collector_net::{tests::Fixture as Source, Client};

    let source = Source::new().await;
    let client = Arc::new(Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = super::tests::config(&oidc.issuer());
    settings
        .remote_executors
        .push(super::executor_wire::RemoteExecutorConfig {
            approve_identities: Vec::new(),
            node: node.clone(),
            observe: true,
            commands: vec![],
            live_view: true,
            pane: false,
            actor: super::executor_wire::RemoteActorConfig {
                iss: "https://poll.fixture".into(),
                sub: "poller".into(),
            },
            poll_ms: 5000,
        });
    let (issuer, _, owner) =
        super::tests::remote_command_fixture(&oidc, &directory, settings, &node, "fixture-owner")
            .await;
    issuer.set_remote_executor_client(client);
    let collector = Fixture::command_fixture(issuer).await;
    let page = serde_json::to_vec(&json!({"forwarded":true,"reply":{"status":"ok","result":{
        "events":{"session_id":"remote-session","generation":1,"rows":[
            {"cursor":1,"kind":"message","text":"paced snapshot"}
        ],"next_after":1,"more":false}
    }}}))
    .unwrap();
    source.set_response("200 OK", "", &page);
    let mut session =
        Session::open_cookie(&collector, &format!("__Host-mc_session={}", owner.handle)).await;

    source.pre_start_delay_ms.store(300, Ordering::SeqCst);
    source.hold.store(true, Ordering::SeqCst);
    let subscriptions = ["a", "b", "c"];
    for (index, sub) in subscriptions.iter().enumerate() {
        let id = index + 2;
        session
            .send(json!({"v":1,"type":"subscribe","id":id,"sub":sub,"scope":{
                "kind":"live_view","node":node,"session_id":"remote-session","generation":1
            }}))
            .await;
        let ack = session.next().await.unwrap();
        assert_eq!(ack["type"], "subscribed");
        assert_eq!(ack["sub"], *sub);
    }
    timeout(WAIT, source.wait_for_requests(1)).await.unwrap();
    let overlapping = timeout(Duration::from_millis(700), source.wait_for_requests(2)).await;
    source.hold.store(false, Ordering::SeqCst);
    assert!(
        overlapping.is_err(),
        "two Events requests reached the same node while the first was held"
    );

    timeout(WAIT, source.wait_for_requests(subscriptions.len() + 1))
        .await
        .unwrap();
    let elapsed = {
        let starts = source.starts.lock().unwrap();
        starts[subscriptions.len()].duration_since(starts[0])
    };
    assert!(
        elapsed >= Duration::from_millis(1900),
        "three subscriptions sent a fourth Events request after {elapsed:?}",
    );

    let mut snapshots = std::collections::BTreeSet::new();
    for _ in subscriptions {
        let snapshot = session.next().await.unwrap();
        assert_eq!(snapshot["type"], "live_rows");
        assert_eq!(snapshot["rows"][0]["text"], "paced snapshot");
        snapshots.insert(snapshot["sub"].as_str().unwrap().to_owned());
    }
    assert_eq!(snapshots, subscriptions.map(str::to_owned).into());
}

#[tokio::test(flavor = "multi_thread")]
async fn attention_hello_gates_snapshot_and_changes() {
    use crate::observe_collector_store::{CachedSnapshot, NodeStatus, NodeView};
    use crate::observe_export::{ExportSnapshot, NoListenerAlert, SnapshotAvailability};
    let now = crate::storage::now_epoch_secs();
    let oidc = Oidc::new_at(now).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = live_view_transport_fixture(&oidc, &directory, None).await;
    let (collector, handle, _) = owner(&issuer, &oidc).await;
    let publish = |alert: bool, truncated: bool| {
        let node = "fixture.node".to_owned();
        let view = NodeView {
            node: node.clone(),
            status: NodeStatus::Healthy,
            failure: None,
            origin_hub: None,
            history_hidden: false,
            has_stored_history: false,
            events: vec![],
            latest_snapshot: Some(CachedSnapshot {
                origin_hub: None,
                received_at: now,
                source_age_seconds: 0,
                receipt_age_seconds: 0,
                snapshot: ExportSnapshot {
                    v: 2,
                    node,
                    scope: "0".repeat(64),
                    observed_at: now,
                    endpoints: vec![],
                    truncated,
                    available: SnapshotAvailability::Available,
                    activity: crate::activity::SnapshotActivity {
                        status: crate::activity::ActivityStatus::Disabled,
                        complete: true,
                    },
                    no_listener_alerts: if alert {
                        vec![NoListenerAlert {
                            label: "worker".into(),
                            message_id: "m-1".into(),
                            sender: "lead".into(),
                            created_at: now,
                        }]
                    } else {
                        vec![]
                    },
                },
            }),
            cursor: None,
            gaps: vec![],
            truncated: false,
            backfill: false,
            last_activity: None,
        };
        collector
            .command_read_hub()
            .accept_poll(view, Some(now), false, now)
            .unwrap();
    };
    publish(true, true);
    let mut old = Session::with_capabilities(&collector, &handle, json!(["observe", "activity"]))
        .await
        .unwrap();
    let mut new = Session::with_capabilities(
        &collector,
        &handle,
        json!(["observe", "activity", "attention_no_listener"]),
    )
    .await
    .unwrap();
    for session in [&mut old, &mut new] {
        assert_eq!(
            session
                .subscribe("attention", json!({"kind":"attention"}))
                .await["mode"],
            "snapshot"
        );
    }
    let legacy = old.next().await.unwrap();
    let modern = new.next().await.unwrap();
    let rows = modern["attention"].as_array().unwrap();
    let alert = rows.iter().find(|r| r["kind"] == "no_listener").unwrap();
    let gap = rows.iter().find(|r| r["kind"] == "coverage_gap").unwrap();
    assert_eq!(legacy["attention"], json!([gap]));
    let original: super::protocol::Attention = serde_json::from_value(gap.clone()).unwrap();
    let bytes = serde_json::to_string(&original).unwrap();
    for session in [&old, &new] {
        assert!(session.seen.last().unwrap().contains(&bytes));
    }
    assert!(new
        .capabilities
        .as_array()
        .unwrap()
        .contains(&json!("attention_no_listener")));
    publish(false, true);
    assert_eq!(new.next().await.unwrap()["delta"]["id"], alert["id"]);
    publish(true, true);
    assert_eq!(new.next().await.unwrap()["delta"]["item"], *alert);
    publish(true, false);
    let cleared = new.next().await.unwrap();
    assert_eq!(cleared["delta"]["id"], gap["id"]);
    assert_eq!(old.next().await.unwrap()["delta"], cleared["delta"]);
    assert_eq!(old.count("no_listener"), 0);
    let resume = json!({"v":1,"type":"subscribe","id":4,"sub":"again",
        "scope":{"kind":"attention"},"cursor":legacy["cursor"]});
    for session in [&mut old, &mut new] {
        session
            .send(json!({"v":1,"type":"unsubscribe","id":3,"sub":"attention"}))
            .await;
        assert_eq!(session.next().await.unwrap()["type"], "unsubscribed");
    }
    old.send(resume.clone()).await;
    assert_eq!(old.next().await.unwrap()["mode"], "resume");
    assert_eq!(old.next().await.unwrap()["delta"], cleared["delta"]);
    new.send(resume).await;
    assert_eq!(new.next().await.unwrap()["mode"], "snapshot");
    assert_eq!(new.next().await.unwrap()["type"], "gap");
    assert_eq!(new.next().await.unwrap()["attention"], json!([alert]));
}
