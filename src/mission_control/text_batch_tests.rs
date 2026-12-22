//! `text_batch` acceptance cells: wire requests per origin, an offline origin that delays only its
//! own rows and no control, the in-memory cache (warm reload, expiry, revocation, grant change,
//! another principal) and the per-batch origin cap.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use super::authority::{Issued, Permission, Scope};
use super::upstream::{MessageBodyFuture, ReadHub, TextsFuture, TranscriptFetcher};
use super::{protocol, Issuer};
use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::observe_collector::tests::Fixture as Collector;
use crate::observe_texts::{TextQuery, TextResult, TextStatus};
use crate::storage::now_epoch_secs;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const WAIT: Duration = Duration::from_secs(30);

struct Harness {
    _oidc: Oidc,
    _directory: tempfile::TempDir,
    issuer: Arc<Issuer>,
    collector: Collector,
    hub: Arc<ReadHub>,
    native: Issued,
}

fn node(name: &str) -> protocol::Node {
    protocol::Node {
        node: name.to_owned(),
        status: protocol::Status::Healthy,
        delivery: protocol::Delivery::Delayed,
        last_success_at: Some(1000),
        last_source_at: Some(1000),
        via_hub: None,
        history_hidden: false,
        last_activity_at: None,
        activity_authority: Some(protocol::ActivityAuthority::Disabled),
        endpoints: Vec::new(),
        endpoints_truncated: false,
        exchanges: Vec::new(),
        source_gaps: Vec::new(),
        no_listener_alerts: vec![],
    }
}

/// A Mission Control with `nodes` in its hub, `fetcher` as the text source, and the `dispatch`
/// command on `fixture.node`, so an active control can run beside a batch.
async fn harness(nodes: &[&str], fetcher: Arc<dyn TranscriptFetcher>) -> Harness {
    use super::command::{tests::attested_view, Commands};
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut all = vec!["fixture.node"];
    all.extend(nodes.iter().copied().filter(|n| *n != "fixture.node"));
    let (mut issuer, _) =
        super::tests::transport_with_settings(&oidc, &directory, 900, None, None, &all).await;
    Arc::get_mut(&mut issuer).unwrap().commands =
        Commands::configured(Some(super::executor_wire::ExecutorConfig {
            lifecycle_socket: directory.path().join("executor.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
    issuer.observe_executor(&mut attested_view());
    let owner = issuer
        .authority
        .login("alice@example.org", &oidc.issuer(), "transport-owner", None)
        .unwrap();
    let native = issuer
        .authority
        .issue_native(&owner.record.record_id)
        .unwrap();
    let collector = Collector::command_fixture(issuer.clone()).await;
    let hub = collector.command_read_hub().clone();
    hub.seed_nodes_for_test(all.iter().map(|n| node(n)).collect());
    hub.set_transcript_fetcher(fetcher);
    Harness {
        _oidc: oidc,
        _directory: directory,
        issuer,
        collector,
        hub,
        native,
    }
}

impl Harness {
    async fn connect(&self, handle: &str) -> (Socket, Value) {
        connect_text(&self.collector, handle, false).await
    }
}

async fn connect_text(collector: &Collector, handle: &str, browser: bool) -> (Socket, Value) {
    let mut url = reqwest::Url::parse(&collector.url).unwrap();
    url.set_scheme("ws").unwrap();
    url.set_path("/v1/mission-control/session");
    let mut request = url.as_str().into_client_request().unwrap();
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static("xmsg.mission-control.v1"),
    );
    let (name, value) = if browser {
        request.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("https://collector.example"),
        );
        (
            header::COOKIE,
            format!("{}={handle}", super::SESSION_COOKIE),
        )
    } else {
        (header::AUTHORIZATION, format!("Bearer {handle}"))
    };
    request
        .headers_mut()
        .insert(name, HeaderValue::from_str(&value).unwrap());
    let (mut socket, _) = timeout(WAIT, connect_async(request))
        .await
        .unwrap()
        .unwrap();
    send(
            &mut socket,
            json!({"v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":["observe","transcript","message_body","text_batch","commands","recipient_body"]}),
        )
        .await;
    let hello = next(&mut socket).await;
    assert_eq!(hello["type"], "hello", "{hello}");
    (socket, hello)
}

async fn send(socket: &mut Socket, value: Value) {
    socket
        .send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn next(socket: &mut Socket) -> Value {
    timeout(WAIT, async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Text(text))) => {
                    let value: Value = serde_json::from_str(text.as_str()).unwrap();
                    if value["type"] != "tick" {
                        return value;
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(frame))) => {
                    return json!({"type":"closed","frame":format!("{frame:?}")})
                }
                other => return json!({"type":"closed","frame":format!("{other:?}")}),
            }
        }
    })
    .await
    .expect("a frame within the wait")
}

fn batch(id: u32, items: &[(&str, &str, Option<i64>)]) -> Value {
    let items: Vec<Value> = items
        .iter()
        .map(|(node, message_id, seq)| match seq {
            Some(seq) => json!({"node":node,"message_id":message_id,"seq":seq}),
            None => json!({"node":node,"message_id":message_id}),
        })
        .collect();
    json!({"v":1,"type":"text_batch","id":id,"items":items})
}

/// Sends a batch and collects its `text_item` frames up to `text_batch_done`.
async fn read_batch(
    socket: &mut Socket,
    id: u32,
    items: &[(&str, &str, Option<i64>)],
) -> Vec<Value> {
    send(socket, batch(id, items)).await;
    let mut out = Vec::new();
    loop {
        let frame = next(socket).await;
        match frame["type"].as_str() {
            Some("text_item") if frame["re"] == id => out.push(frame),
            Some("text_batch_done") if frame["re"] == id => return out,
            _ => panic!("unexpected frame {frame}"),
        }
    }
}

fn has_text(frame: &Value) -> bool {
    frame["body"]["text"].is_string() || frame["reply"]["text"].is_string()
}

/// A text source that answers every item with text, after `delay`, counting batch requests,
/// single-id reads and the most batch requests in flight at once.
#[derive(Default)]
struct Stub {
    batches: Mutex<Vec<(String, usize)>>,
    singles: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    delay: Duration,
    defer_tail: bool,
    interrupt_once: AtomicBool,
    pause: Mutex<Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>>,
}

impl Stub {
    fn batches(&self) -> usize {
        self.batches.lock().unwrap().len()
    }
}

impl TranscriptFetcher for Stub {
    fn fetch_texts<'a>(&'a self, node: &'a str, items: &'a [TextQuery]) -> TextsFuture<'a> {
        self.batches
            .lock()
            .unwrap()
            .push((node.to_owned(), items.len()));
        Box::pin(async move {
            let pause = self.pause.lock().unwrap().take();
            if let Some(pause) = pause {
                pause.0.notify_one();
                pause.1.notified().await;
            }
            if self.interrupt_once.swap(false, Ordering::SeqCst) {
                return Err(crate::observe_collector_net::Error::ReadInterrupted);
            }
            let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(items
                .iter()
                .enumerate()
                .map(|(index, q)| {
                    if self.defer_tail && index > 0 {
                        TextResult::status(q, TextStatus::Deferred)
                    } else {
                        answer(node, q)
                    }
                })
                .collect())
        })
    }

    fn fetch_message_body<'a>(&'a self, _: &'a str, _: &'a str) -> MessageBodyFuture<'a> {
        self.singles.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(crate::observe_collector_net::Error::Unavailable) })
    }

    fn fetch_replies<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Option<i64>,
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
        self.singles.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(crate::observe_collector_net::Error::Unavailable) })
    }
}

fn answer(node: &str, query: &TextQuery) -> TextResult {
    let text = format!("text {node} {} {:?}", query.message_id, query.seq);
    TextResult {
        body: query
            .seq
            .is_none()
            .then(|| crate::message_body::ExportMessageBody {
                created_at: 1,
                text: text.clone(),
                truncated: false,
            }),
        reply: query.seq.map(|seq| crate::observe_export::ExportReplyItem {
            seq,
            message_id: query.message_id.clone(),
            created_at: 1,
            replier_session_id: "replier".into(),
            text,
            truncated: false,
        }),
        endpoints: query
            .receipt
            .as_ref()
            .map(|receipt| (receipt.sender.clone(), receipt.recipient.clone())),
        ..TextResult::status(query, TextStatus::Ok)
    }
}

/// A 100-row page: 50 rows on a live origin (25 bodies, 25 replies), 50 on an origin that
/// accepts TCP and never answers. Counted on the wire: one batch request to each origin. The live
/// rows' text and an active control both complete while the offline origin is still timing out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_page_one_request_per_origin_and_offline_origin_delays_only_its_rows() {
    let mut live = crate::observe_collector_net::tests::Fixture::new().await;
    let live_node = live.config["sources"][0]["node"]
        .as_str()
        .unwrap()
        .to_owned();
    // The offline origin: TCP connects, the TLS handshake never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(Mutex::new(Vec::new()));
    let silent_task = tokio::spawn({
        let (accepted, held) = (accepted.clone(), held.clone());
        async move {
            loop {
                let (tcp, _) = silent.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::SeqCst);
                held.lock().unwrap().push(tcp);
            }
        }
    });
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other_pin = crate::fed::spki_sha256_from_der(other.cert.der()).unwrap();
    let offline = crate::node::node_name_from_pin(&other_pin).unwrap();
    live.config["sources"]
        .as_array_mut()
        .unwrap()
        .push(json!({"node":offline,"address":silent_address.to_string(),"pin":other_pin}));
    let mut items: Vec<(String, String, Option<i64>)> = Vec::new();
    for i in 0..50 {
        let (node, seq) = (live_node.clone(), (i % 2 == 1).then_some(i64::from(i) + 1));
        items.push((node, format!("m-live-{i}"), seq));
        items.push((offline.clone(), format!("m-off-{i}"), seq));
    }
    let live_queries: Vec<TextQuery> = items
        .iter()
        .filter(|(n, _, _)| *n == live_node)
        .map(|(_, m, seq)| TextQuery {
            receipt: None,
            message_id: m.clone(),
            seq: *seq,
        })
        .collect();
    let response = crate::observe_texts::TextsResponse {
        v: 2,
        node: live_node.clone(),
        items: live_queries.iter().map(|q| answer(&live_node, q)).collect(),
    };
    live.set_response(
        "200 OK",
        "Content-Type: application/json\r\n",
        &serde_json::to_vec(&response).unwrap(),
    );
    let client =
        Arc::new(crate::observe_collector_net::Client::new(&live.load().unwrap()).unwrap());
    let h = harness(&[&live_node, &offline], client).await;
    let (mut socket, hello) = h.connect(&h.native.handle).await;
    assert!(hello["capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("text_batch")));
    let page: Vec<(&str, &str, Option<i64>)> = items
        .iter()
        .map(|(n, m, s)| (n.as_str(), m.as_str(), *s))
        .collect();

    let started = Instant::now();
    send(&mut socket, batch(2, &page)).await;
    // The active control: a dispatch prepare on fixture.node, sent right behind the batch.
    send(
        &mut socket,
        json!({"v":1,"type":"prepare","id":3,"verb":"dispatch",
            "request_id":"6f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "requested_at":now_epoch_secs() * 1_000,
            "target":{"node":"fixture.node","selector":{"kind":"team","team_id":"team-a"}},
            "params":{"harness":"codex","brief":"review"}}),
    )
    .await;
    let (mut first_text, mut control, mut first_offline, mut done) = (None, None, None, None);
    let mut frames = Vec::new();
    while done.is_none() {
        let frame = next(&mut socket).await;
        let at = started.elapsed();
        match frame["type"].as_str() {
            Some("text_item") => {
                if has_text(&frame) && first_text.is_none() {
                    first_text = Some(at);
                }
                if frame["node"] == offline.as_str() && first_offline.is_none() {
                    first_offline = Some(at);
                }
                frames.push(frame);
            }
            Some("text_batch_done") => done = Some(at),
            _ if frame["re"] == 3 => control = Some((at, frame)),
            _ => panic!("unexpected frame {frame}"),
        }
    }
    let ledger = live.ledger.lock().unwrap().clone();
    eprintln!(
        "CELL cold: items=100 live_wire_requests={} offline_wire_connections={} \
         first_text={first_text:?} control={:?} offline_rows={first_offline:?} done={done:?}",
        ledger.len(),
        accepted.load(Ordering::SeqCst),
        control
            .as_ref()
            .map(|(at, frame)| (at, frame["type"].clone())),
    );
    let (first_text, (control_at, control_frame), first_offline) = (
        first_text.unwrap(),
        control.unwrap(),
        first_offline.unwrap(),
    );
    assert_eq!(ledger.len(), 1, "one batch request to the live origin");
    assert!(ledger[0].starts_with("POST /fed/v2/observe/texts "));
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "one request to the offline origin"
    );
    assert_eq!(control_frame["type"], "prepared", "{control_frame}");
    assert_eq!(frames.len(), 100);
    let live_text = frames
        .iter()
        .filter(|f| f["node"] == live_node.as_str() && has_text(f))
        .count();
    let offline_unavailable = frames
        .iter()
        .filter(|f| f["node"] == offline.as_str() && f["code"] == "unavailable")
        .count();
    assert_eq!((live_text, offline_unavailable), (50, 50));
    // The offline origin was still inside its 5 s timeout when text and the control completed.
    assert!(first_offline >= Duration::from_secs(4), "{first_offline:?}");
    assert!(first_text < Duration::from_secs(1), "{first_text:?}");
    assert!(control_at < Duration::from_secs(1), "{control_at:?}");
    silent_task.abort();
}

#[tokio::test]
async fn old_hub_reports_unsupported_and_preserves_single_reads() {
    use crate::observe_collector_net::{tests::Fixture, Client};

    let mut old = Fixture::new().await;
    old.use_old_relay_routes();
    let node = old.config["sources"][0]["node"].as_str().unwrap();
    old.set_response(
        "200 OK",
        "Content-Type: application/json\r\n",
        &serde_json::to_vec(&json!({
            "v": 2, "node": node, "message_id": "m-old", "body": {
                "created_at": 1, "text": "old node text", "truncated": false
            }
        }))
        .unwrap(),
    );
    let client = Arc::new(Client::new(&old.load().unwrap()).unwrap());
    let h = harness(&[node], client).await;
    let (mut socket, _) = h.connect(&h.native.handle).await;

    let batch_rows = read_batch(&mut socket, 2, &[(node, "m-old", None)]).await;
    assert_eq!(batch_rows[0]["code"], "unsupported", "{batch_rows:?}");
    assert_eq!(old.requests.load(Ordering::SeqCst), 1);
    let again = read_batch(&mut socket, 3, &[(node, "m-old", None)]).await;
    assert_eq!(again[0]["code"], "unsupported", "{again:?}");
    assert_eq!(old.requests.load(Ordering::SeqCst), 1);

    send(
        &mut socket,
        json!({"v":1,"type":"message_body","id":4,"node":node,"message_id":"m-old"}),
    )
    .await;
    let single = next(&mut socket).await;
    assert_eq!(single["body"]["text"], "old node text", "{single}");
    let ledger = old.ledger.lock().unwrap();
    assert_eq!(ledger.len(), 2);
    assert!(ledger[0].starts_with(&format!("POST /fed/v2/observe/texts/relay/{node} ")));
    assert!(ledger[1].starts_with(&format!("GET /fed/v2/observe/relay/{node}/message?")));
}

#[tokio::test]
async fn node_rate_limit_stays_rate_limited_for_batch_and_legacy_reads() {
    let live = crate::observe_collector_net::tests::Fixture::new().await;
    let node = live.config["sources"][0]["node"].as_str().unwrap();
    live.set_response("429 Too Many Requests", "Retry-After: 2\r\n", &[]);
    let client =
        Arc::new(crate::observe_collector_net::Client::new(&live.load().unwrap()).unwrap());
    let h = harness(&[node], client).await;
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let rows = read_batch(
        &mut socket,
        2,
        &[(node, "m-body", None), (node, "m-reply", Some(2))],
    )
    .await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().all(|row| row["code"] == "rate_limited"),
        "{rows:?}"
    );
    for (round, (status, expected)) in [
        ("429 Too Many Requests", "rate_limited"),
        ("403 Forbidden", "not_found_or_denied"),
        ("404 Not Found", "not_found_or_denied"),
    ]
    .into_iter()
    .enumerate()
    {
        live.set_response(status, "", &[]);
        for (offset, kind) in ["message_body", "transcript"].into_iter().enumerate() {
            let id = 3 + round * 2 + offset;
            send(
                &mut socket,
                json!({"v":1,"type":kind,"id":id,"node":node,"message_id":"m-legacy"}),
            )
            .await;
            let frame = next(&mut socket).await;
            assert_eq!(frame["re"], id, "{frame}");
            assert_eq!(frame["code"], expected, "{status}: {frame}");
        }
    }
}

/// A reload inside the TTL is answered from memory: no request reaches the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_reload_is_served_from_memory() {
    let stub = Arc::new(Stub::default());
    let h = harness(&["a.node", "b.node"], stub.clone()).await;
    let ids: Vec<String> = (0..10).map(|i| format!("m-{i}")).collect();
    let mut page: Vec<(&str, &str, Option<i64>)> = Vec::new();
    for id in &ids {
        page.push(("a.node", id, None));
        page.push(("a.node", id, Some(1)));
        page.push(("b.node", id, None));
    }
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let cold = read_batch(&mut socket, 2, &page).await;
    assert_eq!(cold.len(), 30);
    assert!(cold.iter().all(has_text));
    let cold_requests = stub.batches();
    drop(socket);
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let warm = read_batch(&mut socket, 2, &page).await;
    eprintln!(
        "CELL warm: cold_requests={cold_requests} warm_requests={} singles={}",
        stub.batches() - cold_requests,
        stub.singles.load(Ordering::SeqCst)
    );
    assert_eq!(cold_requests, 2, "one request per origin for 30 rows");
    assert!(warm.iter().all(has_text));
    assert_eq!(
        stub.batches(),
        cold_requests,
        "warm reload made a node request"
    );
    assert_eq!(stub.singles.load(Ordering::SeqCst), 0);
}

/// Past the TTL the text is read from the node again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_text_is_read_again() {
    let stub = Arc::new(Stub::default());
    let h = harness(&["a.node"], stub.clone()).await;
    h.hub
        .text_cache
        .set_ttl_for_test(Duration::from_millis(300));
    let page = [("a.node", "m-1", None)];
    let (mut socket, _) = h.connect(&h.native.handle).await;
    read_batch(&mut socket, 2, &page).await;
    read_batch(&mut socket, 3, &page).await;
    let within = stub.batches();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = read_batch(&mut socket, 4, &page).await;
    eprintln!(
        "CELL expiry: requests_within_ttl={within} requests_after_ttl={}",
        stub.batches()
    );
    assert_eq!(within, 1, "a read inside the TTL is served from memory");
    assert_eq!(stub.batches(), 2, "an expired read must go to the node");
    assert!(after.iter().all(has_text));
}

/// Revocation and grant change: a revoked session's reads are dropped, and a record whose grant
/// epoch moved (or that the authority now holds revoked) is never answered from memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_and_grant_change_are_never_served_from_memory() {
    let stub = Arc::new(Stub::default());
    let h = harness(&["a.node"], stub.clone()).await;
    let page = [("a.node", "m-1", Some(1))];
    let record = h.native.record.record_id.clone();
    let (mut socket, _) = h.connect(&h.native.handle).await;
    read_batch(&mut socket, 2, &page).await;
    read_batch(&mut socket, 3, &page).await;
    assert_eq!(stub.batches(), 1, "positive control: served from memory");

    // A grant change: the policy generation moves; the same sign-in reconnects.
    drop(socket);
    h.issuer
        .authority
        .change_without_register_invalidation(&record, false);
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let changed = read_batch(&mut socket, 2, &page).await;
    let after_grant_change = stub.batches();
    eprintln!(
        "CELL grant-change: requests_before=1 requests_after_grant_change={after_grant_change}"
    );
    assert!(changed.iter().all(has_text));
    assert_eq!(after_grant_change, 2, "served across a grant change");
    drop(socket);

    // An announced revocation drops the record's reads from memory.
    let fresh = h
        .issuer
        .authority
        .issue_native(
            &h.issuer
                .authority
                .login(
                    "alice@example.org",
                    &h._oidc.issuer(),
                    "transport-owner",
                    None,
                )
                .unwrap()
                .record
                .record_id,
        )
        .unwrap();
    let (mut socket, _) = h.connect(&fresh.handle).await;
    read_batch(&mut socket, 2, &page).await;
    let cached = h.hub.text_cache.len_for_test(&fresh.record.record_id);
    h.issuer.authority.revoke(&fresh.record.record_id).unwrap();
    let closed = next(&mut socket).await;
    let left = h.hub.text_cache.len_for_test(&fresh.record.record_id);
    eprintln!(
        "CELL revoke: cached_before_revoke={cached} cached_after_revoke={left} close={closed}"
    );
    assert_eq!(cached, 1, "positive control: the read was cached");
    assert_eq!(left, 0, "a revoked record's reads survived in memory");
}

/// Another principal never receives a cached read: it goes to the node itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_principal_is_never_served_from_memory() {
    let stub = Arc::new(Stub::default());
    let h = harness(&["a.node"], stub.clone()).await;
    let reader = h
        .issuer
        .authority
        .mint_machine_with_permissions(
            &h.native.record.principal,
            "second-reader",
            vec![Scope::Fleet],
            None,
            60,
            Some(vec![Permission::ObserveFull, Permission::Transcript]),
        )
        .unwrap();
    assert_ne!(reader.record.principal, h.native.record.principal);
    let page = [("a.node", "m-1", Some(1))];
    let (mut socket, _) = h.connect(&h.native.handle).await;
    read_batch(&mut socket, 2, &page).await;
    read_batch(&mut socket, 3, &page).await;
    let first = stub.batches();
    let (mut other, _) = h.connect(&reader.handle).await;
    let frames = read_batch(&mut other, 2, &page).await;
    eprintln!(
        "CELL cross-principal: owner_requests={first} other_principal_requests={}",
        stub.batches() - first
    );
    assert_eq!(
        first, 1,
        "positive control: the owner's repeat was served from memory"
    );
    assert!(frames.iter().all(has_text));
    assert_eq!(
        stub.batches(),
        2,
        "another principal was served the owner's read"
    );
}

/// Twenty origins in one batch: at most `ORIGINS_AT_ONCE` requests are in flight at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn origin_concurrency_is_capped() {
    let stub = Arc::new(Stub {
        delay: Duration::from_millis(200),
        ..Stub::default()
    });
    let names: Vec<String> = (0..20).map(|i| format!("n{i}.node")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let h = harness(&refs, stub.clone()).await;
    let page: Vec<(&str, &str, Option<i64>)> = refs.iter().map(|n| (*n, "m-1", None)).collect();
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let frames = read_batch(&mut socket, 2, &page).await;
    let peak = stub.peak.load(Ordering::SeqCst);
    eprintln!(
        "CELL concurrency: origins=20 requests={} peak_in_flight={peak} cap={}",
        stub.batches(),
        super::text_batch::ORIGINS_AT_ONCE
    );
    assert_eq!(frames.len(), 20);
    assert_eq!(stub.batches(), 20, "one request per origin");
    assert!(peak > 1, "positive control: origins are read concurrently");
    assert!(peak <= super::text_batch::ORIGINS_AT_ONCE, "peak {peak}");
}

/// A legacy endpoint gets one automatic batch probe and no implicit single reads.
#[tokio::test]
async fn legacy_batch_endpoint_does_not_fall_back_to_single_reads() {
    let source = crate::observe_collector_net::tests::Fixture::new().await;
    let client = crate::observe_collector_net::Client::new(&source.load().unwrap()).unwrap();
    let node = client.sources[0].node.clone();
    source.set_responses(&[("404 Not Found", "", b"")]);
    let items = [
        TextQuery {
            receipt: None,
            message_id: "m-1".into(),
            seq: None,
        },
        TextQuery {
            receipt: None,
            message_id: "m-2".into(),
            seq: Some(3),
        },
    ];
    let error = TranscriptFetcher::fetch_texts(&client, &node, &items)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::observe_collector_net::Error::EndpointNotFound
    ));
    let ledger = source.ledger.lock().unwrap().clone();
    assert_eq!(ledger.len(), 1, "{ledger:?}");
    assert!(ledger[0].starts_with("POST /fed/v2/observe/texts "));
    assert!(matches!(
        TranscriptFetcher::fetch_texts(&client, &node, &items).await,
        Err(crate::observe_collector_net::Error::Unsupported)
    ));
    assert_eq!(source.ledger.lock().unwrap().len(), 1);
    let reply = json!({"v":2,"node":node,"message_id":"m-1",
        "body":{"created_at":1,"text":"legacy","truncated":false}});
    source.set_responses(&[("200 OK", "", reply.to_string().as_bytes())]);
    let body = client.message_body(&node, "m-1").await.unwrap();
    assert_eq!(body.body.unwrap().text, "legacy");
    assert_eq!(source.ledger.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn oversized_origin_page_releases_partial_results_without_draining_the_tail() {
    let stub = Arc::new(Stub {
        defer_tail: true,
        ..Stub::default()
    });
    let h = harness(&["large.node"], stub.clone()).await;
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let frames = read_batch(
        &mut socket,
        2,
        &[("large.node", "m-1", None), ("large.node", "m-2", None)],
    )
    .await;
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["body"]["text"], "text large.node m-1 None");
    assert_eq!(frames[1]["code"], "deferred");
    assert_eq!(stub.batches(), 1);
    let next = read_batch(&mut socket, 3, &[("large.node", "m-2", None)]).await;
    assert_eq!(next[0]["body"]["text"], "text large.node m-2 None");
    assert_eq!(stub.batches(), 2);
}

#[tokio::test]
async fn recipient_copy_reads_only_the_authorized_receiver_with_an_exact_witness() {
    use crate::observe_collector_net::{tests::Fixture, Client};
    let upstream = Fixture::new().await;
    let config = upstream.load().unwrap();
    let receiver = &config.sources[0].node;
    let stub = Arc::new(Stub::default());
    let h = harness(&[receiver], stub.clone()).await;
    h.hub
        .set_harness_transcript_client(Arc::new(Client::new(&config).unwrap()));
    let receipt = crate::recipient_body::Receipt {
        sender: "origin@gateway.node".into(),
        recipient: format!("worker@{receiver}"),
        state_epoch: "a".repeat(32),
        incarnation: 1,
    };
    let mut view = node(receiver);
    view.endpoints.push(
        serde_json::from_value(json!({
            "descriptor": {"node": receiver, "id": receipt.recipient, "kind":"instance",
                "harness":"codex","state":"registered"},
            "activity":{"state_epoch":receipt.state_epoch,"incarnation":1,"revision":1,
                "state":"idle","changed_at":1,"fresh_at":1},
            "activity_stale":false
        }))
        .unwrap(),
    );
    view.exchanges.push(
        serde_json::from_value(json!({"event":{
            "sequence":1,"observed_at":1,"persisted_at":1,"kind":"arrival",
            "message_id":"m-receipt","from":receipt.sender,"to":receipt.recipient,
            "available":"not_recorded","recipient_receipt":receipt
        }}))
        .unwrap(),
    );
    h.hub.seed_nodes_for_test(vec![view.clone()]);
    let (mut socket, _) = h.connect(&h.native.handle).await;
    let request = |id, message_id| {
        json!({"v":1,"type":"text_batch","id":id,
        "items":[{"node":receiver,"message_id":message_id,"receipt":receipt}]})
    };
    send(&mut socket, request(2, "m-receipt")).await;
    let positive = next(&mut socket).await;
    assert!(has_text(&positive), "{positive}");
    assert_eq!(next(&mut socket).await["type"], "text_batch_done");
    assert_eq!(*stub.batches.lock().unwrap(), vec![(receiver.clone(), 1)]);

    let restricted = h
        .issuer
        .authority
        .mint_machine_with_permissions(
            &h.native.record.principal,
            "receipt-reader",
            vec![Scope::Fleet],
            None,
            60,
            Some(vec![Permission::ObserveFull, Permission::Transcript]),
        )
        .unwrap();
    let (mut restricted_socket, _) = h.connect(&restricted.handle).await;
    send(&mut restricted_socket, request(2, "m-receipt")).await;
    let refused = next(&mut restricted_socket).await;
    assert_eq!(refused["code"], "forbidden", "{refused}");
    assert!(!has_text(&refused));
    assert_eq!(stub.batches(), 1);

    send(&mut socket, request(3, "m-no-witness")).await;
    assert_eq!(next(&mut socket).await["code"], "not_found_or_denied");
    assert_eq!(next(&mut socket).await["type"], "text_batch_done");

    let mut replacement = view.clone();
    replacement.endpoints[0]
        .activity
        .as_mut()
        .unwrap()
        .incarnation += 1;
    h.hub.seed_nodes_for_test(vec![replacement.clone()]);
    send(&mut socket, request(4, "m-receipt")).await;
    assert_eq!(next(&mut socket).await["code"], "not_found_or_denied");
    assert_eq!(next(&mut socket).await["type"], "text_batch_done");
    assert_eq!(
        stub.batches(),
        1,
        "invalid witnesses must not reach the receiver"
    );

    h.hub.seed_nodes_for_test(vec![view]);
    let mut stale = receipt.clone();
    stale.incarnation += 1;
    let item = |receipt: &crate::recipient_body::Receipt| json!({"node":receiver,"message_id":"m-receipt","receipt":receipt});
    for (id, ordered) in [
        (6, [&receipt, &stale, &receipt]),
        (7, [&stale, &receipt, &stale]),
    ] {
        send(
            &mut socket,
            json!({
                "v":1,"type":"text_batch","id":id,"items":ordered.map(item)
            }),
        )
        .await;
        let mut replies = Vec::new();
        loop {
            let frame = next(&mut socket).await;
            assert_eq!(frame["re"], id, "{frame}");
            if frame["type"] == "text_batch_done" {
                break;
            }
            assert_eq!(frame["type"], "text_item", "{frame}");
            replies.push(frame);
        }
        assert_eq!(replies.len(), 2, "{replies:?}");
        let fresh = replies
            .iter()
            .find(|reply| reply["receipt"] == json!(receipt))
            .unwrap();
        assert!(has_text(fresh), "{fresh}");
        let stale = replies
            .iter()
            .find(|reply| reply["receipt"] == json!(stale))
            .unwrap();
        assert_eq!(stale["code"], "not_found_or_denied", "{stale}");
        assert!(!has_text(stale), "{stale}");
    }
    assert_eq!(
        *stub.batches.lock().unwrap(),
        vec![(receiver.clone(), 1); 3]
    );

    let pause: Arc<(tokio::sync::Notify, tokio::sync::Notify)> = Arc::default();
    *stub.pause.lock().unwrap() = Some(pause.clone());
    send(&mut socket, request(5, "m-receipt")).await;
    timeout(WAIT, pause.0.notified())
        .await
        .expect("a warm repeat must recheck at the receiver");
    h.hub.seed_nodes_for_test(vec![replacement]);
    pause.1.notify_one();
    let refused = next(&mut socket).await;
    assert!(!has_text(&refused), "{refused}");
    assert_eq!(refused["code"], "not_found_or_denied");
    assert_eq!(stub.batches(), 4);
}

struct ScopedBodySource {
    conn: Mutex<rusqlite::Connection>,
    reads: AtomicUsize,
    pause: Mutex<Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>>,
}

impl ScopedBodySource {
    fn new() -> Self {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        crate::message_body::install(&conn, Some(3600)).unwrap();
        let now = now_epoch_secs();
        for (id, sender, recipient, at) in [
            ("live", "sender", "receiver", now),
            ("other-sender", "outside", "receiver", now),
            ("other-recipient", "sender", "outside", now),
            ("expired", "sender", "receiver", now - 7200),
        ] {
            conn.execute(
                "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES(?1,?2,?3,?4,1,'queued')",
                rusqlite::params![id, at, recipient, format!("fixture · {sender}@fixture.node")],
            ).unwrap();
            crate::message_body::capture(&conn, id, &format!("private-{id}"), at).unwrap();
        }
        Self {
            conn: Mutex::new(conn),
            reads: AtomicUsize::new(0),
            pause: Mutex::new(None),
        }
    }

    async fn read(
        &self,
        node: &str,
        message_id: &str,
    ) -> crate::message_body::ExportMessageBodyResponse {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let pause = self.pause.lock().unwrap().take();
        if let Some(pause) = pause {
            pause.0.notify_one();
            pause.1.notified().await;
        }
        let targets = ["sender".into(), "receiver".into()];
        let scope =
            crate::observe_export::Scope::new(node, "collector", Some(&targets), false).unwrap();
        crate::message_body::export(
            &self.conn.lock().unwrap(),
            &scope,
            "collector",
            "direct",
            message_id,
        )
        .unwrap()
    }
}

impl TranscriptFetcher for ScopedBodySource {
    fn fetch_message_body<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
    ) -> MessageBodyFuture<'a> {
        Box::pin(async move { Ok(self.read(node, message_id).await) })
    }

    fn fetch_texts<'a>(&'a self, node: &'a str, items: &'a [TextQuery]) -> TextsFuture<'a> {
        Box::pin(async move {
            let mut replies = Vec::new();
            for item in items {
                assert!(item.seq.is_none() && item.receipt.is_none());
                let answer = self.read(node, &item.message_id).await;
                replies.push(TextResult {
                    body: answer.body,
                    endpoints: answer.endpoints,
                    ..TextResult::status(item, TextStatus::Ok)
                });
            }
            Ok(replies)
        })
    }

    fn fetch_replies<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Option<i64>,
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
}

fn single_body(id: u32, node: &str, message_id: &str) -> Value {
    json!({"v":1,"type":"message_body","id":id,"node":node,"message_id":message_id})
}

async fn response_for(socket: &mut Socket, id: u32) -> Value {
    timeout(WAIT, async {
        loop {
            let value = next(socket).await;
            if value["re"] == id || value["type"] == "closed" {
                return value;
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn verified_node_owner_reads_the_same_scoped_bodies_on_both_paths() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut config = super::tests::config(&oidc.issuer());
    config.grants = serde_json::from_value(json!([
        {"name":"local-owner","match":{"subject":{"iss":oidc.issuer(),"sub":"local-owner"}},
         "preset":"owner","scope":[{"kind":"node","node":"fixture.node"}],"expires_at":"never"}
    ]))
    .unwrap();
    let issuer = super::tests::issuer_with_config(&oidc, &directory, false, config).await;
    let collector = Collector::command_fixture(issuer.clone()).await;
    let source = Arc::new(ScopedBodySource::new());
    let hub = collector.command_read_hub();
    hub.seed_nodes_for_test(vec![node("fixture.node"), node("other.node")]);
    hub.set_transcript_fetcher(source.clone());
    let login = || {
        issuer
            .authority
            .login_with_grants(
                &crate::enroll_ca::VerifiedClaims {
                    provider: oidc.issuer(),
                    iss: oidc.issuer(),
                    sub: "local-owner".into(),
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
    };
    let scoped = login();
    assert!(matches!(
        scoped.record.grants,
        super::authority::Grants::Granted { .. }
    ));
    let (mut socket, hello) = connect_text(&collector, &scoped.handle, true).await;
    assert!(
        hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("message_body")),
        "{hello}"
    );

    for (i, mid) in ["live", "other-sender", "other-recipient", "expired"]
        .into_iter()
        .enumerate()
    {
        let id = 2 + i as u32;
        send(&mut socket, single_body(id, "fixture.node", mid)).await;
        let single = response_for(&mut socket, id).await;
        assert_eq!(single["type"], "message_body", "{single}");
        let results = read_batch(&mut socket, 8 + i as u32, &[("fixture.node", mid, None)]).await;
        assert_eq!(results.len(), 1);
        assert_eq!(has_text(&single), mid == "live", "{single}");
        assert_eq!(single["body"], results[0]["body"], "{results:?}");
    }
    let before = source.reads.load(Ordering::SeqCst);
    send(&mut socket, single_body(15, "other.node", "live")).await;
    assert_eq!(response_for(&mut socket, 15).await["code"], "forbidden");
    let denied = read_batch(&mut socket, 16, &[("other.node", "live", None)]).await;
    assert_eq!(denied[0]["code"], "forbidden");
    assert_eq!(source.reads.load(Ordering::SeqCst), before);

    for request in [
        single_body(2, "fixture.node", "live"),
        batch(2, &[("fixture.node", "live", None)]),
    ] {
        let scoped = login();
        let (mut connection, _) = connect_text(&collector, &scoped.handle, true).await;
        let pause: Arc<(tokio::sync::Notify, tokio::sync::Notify)> = Arc::default();
        *source.pause.lock().unwrap() = Some(pause.clone());
        send(&mut connection, request).await;
        timeout(WAIT, pause.0.notified())
            .await
            .expect("the source started reading");
        issuer.authority.revoke(&scoped.record.record_id).unwrap();
        pause.1.notify_one();
        let response = response_for(&mut connection, 2).await;
        assert!(!has_text(&response), "{response}");
        assert!(
            response["type"] == "closed" || response["code"] == "not_found_or_denied",
            "{response}"
        );
    }
}

#[tokio::test]
async fn mask_applied_during_body_fetch_prevents_both_writer_releases() {
    let source = Arc::new(ScopedBodySource::new());
    let h = harness(&["fixture.node"], source.clone()).await;
    for request in [
        single_body(2, "fixture.node", "live"),
        batch(2, &[("fixture.node", "live", None)]),
    ] {
        let (mut socket, _) = h.connect(&h.native.handle).await;
        let pause: Arc<(tokio::sync::Notify, tokio::sync::Notify)> = Arc::default();
        *source.pause.lock().unwrap() = Some(pause.clone());
        send(&mut socket, request).await;
        timeout(WAIT, pause.0.notified())
            .await
            .expect("the source started reading");
        h.issuer
            .authority
            .set_node_masked("fixture.node", true)
            .unwrap();
        pause.1.notify_one();
        let response = response_for(&mut socket, 2).await;
        assert!(!has_text(&response), "{response}");
        assert_eq!(response["code"], "not_found_or_denied", "{response}");
        h.issuer
            .authority
            .set_node_masked("fixture.node", false)
            .unwrap();
    }
}

#[tokio::test]
async fn interrupted_text_batch_retries_only_with_the_current_grant() {
    let source = Arc::new(Stub::default());
    let h = harness(&["fixture.node"], source.clone()).await;
    let (mut socket, _) = h.connect(&h.native.handle).await;
    source.interrupt_once.store(true, Ordering::SeqCst);
    send(&mut socket, batch(2, &[("fixture.node", "recover", None)])).await;
    let response = response_for(&mut socket, 2).await;
    assert!(has_text(&response), "{response}");
    assert_eq!(source.batches(), 2);

    let (mut socket, _) = h.connect(&h.native.handle).await;
    let pause: Arc<(tokio::sync::Notify, tokio::sync::Notify)> = Arc::default();
    *source.pause.lock().unwrap() = Some(pause.clone());
    source.interrupt_once.store(true, Ordering::SeqCst);
    send(
        &mut socket,
        batch(2, &[("fixture.node", "withdrawn", None)]),
    )
    .await;
    timeout(WAIT, pause.0.notified())
        .await
        .expect("initial read started");
    h.issuer
        .authority
        .set_node_masked("fixture.node", true)
        .unwrap();
    pause.1.notify_one();
    let response = response_for(&mut socket, 2).await;
    assert_eq!(response["code"], "not_found_or_denied", "{response}");
    assert!(!has_text(&response), "{response}");
    assert_eq!(source.batches(), 3, "revoked origin read was sent again");
}

#[tokio::test]
async fn local_leaf_sender_readback_enforces_owner_revocation_expiry_and_no_mixed_cache() {
    let source = Arc::new(Stub::default());
    let h = harness(&["fixture.node"], source).await;
    let leaf_dir = tempfile::tempdir().unwrap();
    let leaf_db = leaf_dir.path().join("xmsg.db");
    let now = now_epoch_secs();

    let owner_a_issuer = h._oidc.issuer();
    let owner_a_subject = "transport-owner".to_owned();
    let owner_a = h
        .issuer
        .authority
        .login("alice@example.org", &owner_a_issuer, &owner_a_subject, None)
        .unwrap();

    let author_a = crate::owner_attested_send::Author {
        actor: crate::owner_attested_send::Actor {
            issuer: owner_a_issuer.clone(),
            subject: owner_a_subject.clone(),
            display_name: Some("Owner A".to_owned()),
        },
        node: "fixture.node".to_owned(),
        endpoint: "11111111-1111-4111-8111-111111111111@fixture.node".to_owned(),
        state_epoch: "e".repeat(32),
        incarnation: 1,
    };
    let author_b = crate::owner_attested_send::Author {
        actor: crate::owner_attested_send::Actor {
            issuer: owner_a_issuer.clone(),
            subject: "other-owner-sub".to_owned(),
            display_name: Some("Owner B".to_owned()),
        },
        ..author_a.clone()
    };
    {
        let db = rusqlite::Connection::open(&leaf_db).unwrap();
        crate::storage::init_db(&db).unwrap();
        crate::message_body::install_with_scope(
            &db,
            Some((60, crate::message_body::CaptureScope::OwnerAttestedOutbound)),
        )
        .unwrap();
        crate::message_body::store_sender_body_for_test(
            &db,
            "leaf-own",
            "LEAF_OWNER_BODY",
            now,
            &author_a,
        )
        .unwrap();
        crate::message_body::store_sender_body_for_test(
            &db,
            "leaf-other-owner",
            "LEAF_OTHER_OWNER_BODY",
            now,
            &author_b,
        )
        .unwrap();
        crate::message_body::store_sender_body_for_test(
            &db,
            "leaf-expired",
            "LEAF_EXPIRED_BODY",
            now - 120,
            &author_a,
        )
        .unwrap();
    }
    h.hub
        .set_local_leaf("leaf.node".to_owned(), leaf_db.clone());

    // 1. Owner A reads own body in both single and batch; expired body is hidden.
    let (mut sock_a, _) = connect_text(&h.collector, &owner_a.handle, true).await;
    send(&mut sock_a, single_body(1, "leaf.node", "leaf-own")).await;
    let single = response_for(&mut sock_a, 1).await;
    assert_eq!(single["body"]["text"], "LEAF_OWNER_BODY", "{single}");
    let batch_own = read_batch(&mut sock_a, 2, &[("leaf.node", "leaf-own", None)]).await;
    assert_eq!(
        batch_own[0]["body"]["text"], "LEAF_OWNER_BODY",
        "{batch_own:?}"
    );

    send(&mut sock_a, single_body(3, "leaf.node", "leaf-expired")).await;
    let single_exp = response_for(&mut sock_a, 3).await;
    assert!(!has_text(&single_exp), "{single_exp}");
    let batch_exp = read_batch(&mut sock_a, 4, &[("leaf.node", "leaf-expired", None)]).await;
    assert!(!has_text(&batch_exp[0]), "{batch_exp:?}");

    // 2. Destination restart (node state update on fixture.node) does NOT erase source-side sender
    //    history.
    h.hub.apply_node(node("fixture.node"), now);
    send(&mut sock_a, single_body(5, "leaf.node", "leaf-own")).await;
    let after_restart = response_for(&mut sock_a, 5).await;
    assert_eq!(
        after_restart["body"]["text"], "LEAF_OWNER_BODY",
        "{after_restart}"
    );
    let after_restart_batch = read_batch(&mut sock_a, 15, &[("leaf.node", "leaf-own", None)]).await;
    assert_eq!(
        after_restart_batch[0]["body"]["text"], "LEAF_OWNER_BODY",
        "{after_restart_batch:?}"
    );

    // 3. Cross-owner (Owner A reading Owner B's message) gets empty body in single and batch.
    send(&mut sock_a, single_body(6, "leaf.node", "leaf-other-owner")).await;
    let cross_single = response_for(&mut sock_a, 6).await;
    assert!(!has_text(&cross_single), "{cross_single}");
    let cross_batch = read_batch(&mut sock_a, 7, &[("leaf.node", "leaf-other-owner", None)]).await;
    assert!(!has_text(&cross_batch[0]), "{cross_batch:?}");

    // 4. Non-OIDC-owner session (native token without Browser OIDC actor) is refused in both
    //    single and batch.
    let (mut sock_v, _) = h.connect(&h.native.handle).await;
    send(&mut sock_v, single_body(8, "leaf.node", "leaf-own")).await;
    let v_single = response_for(&mut sock_v, 8).await;
    assert_eq!(v_single["code"], "forbidden", "{v_single}");
    let v_batch = read_batch(&mut sock_v, 9, &[("leaf.node", "leaf-own", None)]).await;
    assert_eq!(v_batch[0]["code"], "forbidden", "{v_batch:?}");

    // 5. Revocation of Owner A takes effect immediately on both single and batch (no stale
    //    TextCache).
    let (mut sock_a_batch, _) = connect_text(&h.collector, &owner_a.handle, true).await;
    h.issuer
        .authority
        .revoke(&owner_a.record.record_id)
        .unwrap();
    send(&mut sock_a, single_body(10, "leaf.node", "leaf-own")).await;
    let rev_single = response_for(&mut sock_a, 10).await;
    assert!(!has_text(&rev_single), "{rev_single}");
    send(
        &mut sock_a_batch,
        batch(16, &[("leaf.node", "leaf-own", None)]),
    )
    .await;
    let rev_batch = response_for(&mut sock_a_batch, 16).await;
    assert!(!has_text(&rev_batch), "{rev_batch}");

    // 6. Disabling retention at the source leaf returns `capture_disabled` for a live Owner.
    let owner_a2 = h
        .issuer
        .authority
        .login("alice@example.org", &owner_a_issuer, &owner_a_subject, None)
        .unwrap();
    {
        let db = rusqlite::Connection::open(&leaf_db).unwrap();
        crate::message_body::install_with_scope(&db, None).unwrap();
    }
    let (mut sock_a2, _) = connect_text(&h.collector, &owner_a2.handle, true).await;
    send(&mut sock_a2, single_body(11, "leaf.node", "leaf-own")).await;
    let dis_single = response_for(&mut sock_a2, 11).await;
    assert_eq!(dis_single["code"], "not_found_or_denied", "{dis_single}");
    assert!(!has_text(&dis_single), "{dis_single}");
    let dis_batch = read_batch(&mut sock_a2, 12, &[("leaf.node", "leaf-own", None)]).await;
    assert_eq!(dis_batch[0]["code"], "not_found_or_denied", "{dis_batch:?}");
    assert!(!has_text(&dis_batch[0]), "{dis_batch:?}");
}
