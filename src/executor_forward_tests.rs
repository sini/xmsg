//! `POST /fed/v2/executor/call` with synthetic peers and a fake executor socket: admission and
//! the right before any byte, the recheck immediately before the write, the remote principal
//! on the executor leg, and the node audit.
use crate::fed::{AuthenticatedPeer, FedState, PeersMap, RateLimiter};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const ROUTE_VECTOR: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/remote_list_call.json");
const ENVELOPE_VECTOR: &str =
    include_str!("../tests/vectors/executor-lifecycle/v1/remote_list_envelope.json");
const PRINCIPAL: &str = "remote:collector/https://issuer.fixture#subject-1";

fn peers(entry: Value) -> Arc<PeersMap> {
    let mut entry = entry;
    entry["address"] = json!("127.0.0.1:1");
    entry["pin"] = json!(format!("sha256:{}", "a".repeat(64)));
    Arc::new(PeersMap::load_from_json(&json!({ "collector": entry }).to_string()).unwrap())
}

pub(crate) fn state(peers: Arc<PeersMap>) -> Arc<FedState> {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    crate::storage::init_db(&connection).unwrap();
    Arc::new(FedState {
        discovery: Default::default(),
        node_name: "forward.node".into(),
        peers: peers.into(),
        cert_der: Vec::new(),
        cert_chain_der: Vec::new(),
        key_der: Vec::new(),
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(connection)),
        sessions_dirs: Vec::new(),
        agy_config: crate::agy::AgyConfig {
            presence_dir: "/synthetic-unused/presence".into(),
            proc_locks_path: "/synthetic-unused/locks".into(),
            proc_root: "/synthetic-unused/proc".into(),
            agy_bin: "unused".into(),
            trusted_agy_exes: Vec::new(),
            brain_dir: "/synthetic-unused/brain".into(),
            ..Default::default()
        },
        agy_store: crate::agy::new_agy_store(),
        pi_store: crate::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: crate::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 8 * 1024 * 1024,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(7 * 86400),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    })
}

/// A fake executor on a private socket: it counts connections, records each line, runs
/// `on_line`, then sends `reply` if present.
struct FakeExecutor {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    connections: Arc<AtomicUsize>,
    lines: Arc<Mutex<Vec<Value>>>,
}

impl FakeExecutor {
    fn start(reply: Option<Value>, on_line: Box<dyn Fn() + Send>) -> Self {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("lifecycle.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (count, seen) = (connections.clone(), lines.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                count.fetch_add(1, Ordering::SeqCst);
                let mut line = String::new();
                if BufReader::new(&stream).read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                seen.lock()
                    .unwrap()
                    .push(serde_json::from_str(&line).unwrap_or(Value::Null));
                on_line();
                if let Some(reply) = &reply {
                    let mut body = serde_json::to_vec(reply).unwrap();
                    body.push(b'\n');
                    let _ = stream.write_all(&body);
                }
            }
        });
        Self {
            _dir: dir,
            socket,
            connections,
            lines,
        }
    }
}

struct Node {
    fed: Arc<FedState>,
    router: axum::Router,
    executor: FakeExecutor,
}

impl Node {
    fn new(entry: Value) -> Self {
        Self::with_executor(entry, |_| Box::new(|| {}))
    }

    fn with_executor(
        entry: Value,
        on_line: impl FnOnce(Arc<FedState>) -> Box<dyn Fn() + Send>,
    ) -> Self {
        Self::with_reply(
            entry,
            Some(json!({"status":"ok","result":{"fixture":"executor reply"}})),
            on_line,
        )
    }

    fn with_reply(
        entry: Value,
        reply: Option<Value>,
        on_line: impl FnOnce(Arc<FedState>) -> Box<dyn Fn() + Send>,
    ) -> Self {
        let fed = state(peers(entry));
        let executor = FakeExecutor::start(reply, on_line(fed.clone()));
        crate::executor_forward::install(
            &fed.db,
            crate::executor_forward::Config {
                approval: None,
                socket: executor.socket.clone(),
                read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
                effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
            },
        );
        Self {
            router: crate::observe_fed::router(fed.clone()),
            fed,
            executor,
        }
    }

    fn audit(&self) -> Vec<(String, Option<String>, Option<String>, String)> {
        let db = self.fed.db.lock().unwrap();
        let mut query = db
            .prepare("SELECT phase,outcome,reason,actor FROM executor_forward_audit ORDER BY seq")
            .unwrap();
        query
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn connections(&self) -> usize {
        self.executor.connections.load(Ordering::SeqCst)
    }
}

/// One POST as the synthetic `collector` peer, admitted against the peers current now.
async fn post(fed: &Arc<FedState>, router: &axum::Router, body: &Value) -> Value {
    let peers = fed.current_peers();
    let config = peers.get_peer_config("collector").unwrap();
    let peer = Arc::new(AuthenticatedPeer {
        leaf_authority: crate::fed::LeafAuthority {
            pin: config.pin.clone().unwrap(),
            uris: vec![],
            not_after: i64::MAX,
            mode: crate::fed::AdmissionMode::Pin,
        },
        name: config.name.clone(),
        pin: config.pin.clone().unwrap(),
        uri: None,
        certificate_has_uri: false,
        user: "fixture".into(),
        remote_ip: "127.0.0.1".parse().unwrap(),
    });
    let request = Request::post("/fed/v2/executor/call")
        .header("content-type", "application/json")
        .extension(peer)
        .extension(crate::observe_fed::TlsAdmission { peers, config })
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let bytes = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn observer() -> Value {
    json!({"allow":["observe","executor_observe"]})
}
fn actor() -> Value {
    json!({"iss":"https://issuer.fixture","sub":"subject-1","class":"owner","grant":"fixture-grant"})
}
fn call(request: Value) -> Value {
    json!({"actor": actor(), "call": {"request": request}})
}
fn list() -> Value {
    json!({"version":1,"request_id":"mc-poll-1","target":null,"verb":"list","args":{"max_sessions":64},"deadline":null})
}
fn status(session: &str) -> Value {
    json!({"version":1,"request_id":"status-1","target":{"kind":"execution","session_id":session,"generation":1},
        "verb":"status","args":{"max_events":8,"max_text_bytes":1024},"deadline":null})
}
fn refused() -> Value {
    json!({"forwarded":false,"code":"not_found_or_denied"})
}

// The route body and the executor leg, pinned by shared vectors; the executor reads the same
// envelope vector and runs it as the remote principal.
#[tokio::test]
async fn forwarded_list_reaches_the_executor_as_the_remote_principal() {
    let node = Node::new(observer());
    let body: Value = serde_json::from_str(ROUTE_VECTOR).unwrap();
    let answer = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        answer,
        json!({"forwarded":true,"reply":{"status":"ok","result":{"fixture":"executor reply"}}})
    );
    let lines = node.executor.lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    let mut leg = lines[0].clone();
    assert!(leg["remote"]["requested_at"].as_i64().unwrap() > 1_600_000_000_000);
    leg["remote"]["requested_at"] = json!(1);
    let mut expected: Value = serde_json::from_str(ENVELOPE_VECTOR).unwrap();
    expected["remote"]["requested_at"] = json!(1);
    assert_eq!(leg, expected);
    assert_eq!(leg["remote"]["principal"], PRINCIPAL);
    assert_eq!(
        node.audit(),
        vec![
            ("intent".into(), None, None, PRINCIPAL.into()),
            (
                "outcome".into(),
                Some("forwarded".into()),
                None,
                PRINCIPAL.into()
            ),
        ]
    );
}

// FS-2: no right, or a target outside `targets`, is refused before any byte; the executor
// socket accepts no connection.
#[tokio::test]
async fn without_the_right_or_outside_targets_nothing_reaches_the_executor() {
    for (entry, request, reason) in [
        (json!({"allow":["observe"]}), list(), "no_right"),
        (
            json!({"allow":["executor_observe","observe"], "targets":["session-9"]}),
            status("session-1"),
            "outside_targets",
        ),
        (
            json!({"allow":["executor_observe","observe"], "targets":["session-1"]}),
            status("session-10"),
            "outside_targets",
        ),
        (
            json!({"allow":["executor_observe","observe"], "targets":["session-1"]}),
            list(),
            "outside_targets",
        ),
    ] {
        let node = Node::new(entry.clone());
        assert_eq!(
            post(&node.fed, &node.router, &call(request)).await,
            refused(),
            "{entry}"
        );
        assert_eq!(node.connections(), 0, "{entry}");
        let audit = node.audit();
        assert_eq!(audit.len(), 2, "{entry}");
        assert_eq!(audit[1].2.as_deref(), Some(reason), "{entry}");
    }
    // Control: in scope, the same status is forwarded.
    let node = Node::new(json!({"allow":["executor_observe","observe"], "targets":["session-1"]}));
    assert_eq!(
        post(&node.fed, &node.router, &call(status("session-1"))).await["forwarded"],
        true
    );
    assert_eq!(node.connections(), 1);
}

// Effects reserved for later units are refused and audited.
#[tokio::test]
async fn effect_verbs_are_refused_and_audited() {
    let node = Node::new(
        json!({"allow":["observe","executor_observe","execute","approve","live_view","pane"]}),
    );
    let execution = json!({"kind":"execution","session_id":"session-1","generation":1});
    for verb in ["send", "steer", "resume"] {
        let request = json!({"version":1,"request_id":format!("{verb}-1"),"target":execution,
            "verb":verb,"args":{},"deadline":null});
        assert_eq!(
            post(&node.fed, &node.router, &call(request)).await,
            refused(),
            "{verb}"
        );
        assert_eq!(node.connections(), 0, "{verb}");
        let audit = node.audit();
        assert_eq!(
            audit.last().unwrap().2.as_deref(),
            Some("verb_not_forwarded"),
            "{verb}"
        );
    }
}

// FS-2: a peers file swapped after admission and before the forward refuses, 0 bytes written.
#[tokio::test]
async fn peers_swapped_before_the_forward_refuse_with_no_byte_written() {
    let node = Node::new(observer());
    let controls = crate::observe_fed::test_hooks::controls(&node.fed);
    controls.before_forward.arm(1);
    let pending = {
        let (fed, router) = (node.fed.clone(), node.router.clone());
        tokio::spawn(async move { post(&fed, &router, &call(list())).await })
    };
    // Bounded, so a forward that never reaches its recheck fails here instead of hanging.
    tokio::time::timeout(Duration::from_secs(10), controls.before_forward.wait_for(1))
        .await
        .expect("the forward never reached its pre-write recheck");
    node.fed.fixture_replace_initial_peers(peers(observer()));
    controls.before_forward.release();
    assert_eq!(pending.await.unwrap(), refused());
    assert!(node.executor.lines.lock().unwrap().is_empty());
    assert_eq!(node.audit()[1].2.as_deref(), Some("peers_changed"));
}

// FS-2: a swap after the executor received the bytes never turns into a refusal.
#[tokio::test]
async fn peers_swapped_after_the_executor_received_bytes_still_answer_forwarded() {
    let node = Node::with_executor(observer(), |fed| {
        Box::new(move || fed.fixture_replace_initial_peers(peers(observer())))
    });
    let before = node.fed.current_peers();
    let answer = post(&node.fed, &node.router, &call(list())).await;
    assert_eq!(answer["forwarded"], true, "{answer}");
    assert_eq!(answer["reply"]["status"], "ok", "{answer}");
    assert!(!Arc::ptr_eq(&before, &node.fed.current_peers()));
}

// FS-5: the collector cannot name a principal or attribution on the call; nothing forwards.
#[tokio::test]
async fn attribution_fields_on_the_call_are_refused_with_no_forward() {
    let node = Node::new(observer());
    let context = json!({"kind":"codex","session_id":"s","thread_id":"t","turn_id":null});
    let bodies = [
        json!({"actor": actor(), "call": {"request": list(), "caller_context": context}}),
        json!({"actor": actor(), "call": {"request": list(),
            "remote": {"principal":"owner","peer":"collector","requested_at":1}}}),
        json!({"actor": actor(), "call": {"request": list(), "principal": "owner"}}),
        json!({"actor": {"iss":"i","sub":"s","class":"owner","grant":"g","principal":"owner"},
            "call": {"request": list()}}),
        json!({"actor": actor(), "call": {"request": {"principal":"owner","version":1,
            "request_id":"x","target":null,"verb":"list","args":{"max_sessions":1},"deadline":null}}}),
        json!({"actor": actor(), "principal": "owner", "call": {"request": list()}}),
        json!({"actor": {"iss":"i#owner","sub":"s","class":"owner","grant":"g"},
            "call": {"request": list()}}),
    ];
    for body in bodies {
        assert_eq!(
            post(&node.fed, &node.router, &body).await,
            refused(),
            "{body}"
        );
    }
    assert_eq!(node.connections(), 0);
    // Control: the same node forwards a clean call.
    assert_eq!(
        post(&node.fed, &node.router, &call(list())).await["forwarded"],
        true
    );
}

// FS-9: a faulted intent write forwards nothing.
#[tokio::test]
async fn a_failed_intent_row_forwards_nothing() {
    let node = Node::new(observer());
    node.fed
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TABLE executor_forward_audit")
        .unwrap();
    assert_eq!(
        post(&node.fed, &node.router, &call(list())).await,
        refused()
    );
    assert_eq!(node.connections(), 0);
}

// Off unless the daemon names an executor socket.
#[tokio::test]
async fn forwarding_is_off_without_an_executor_socket() {
    let fed = state(peers(observer()));
    let router = crate::observe_fed::router(fed.clone());
    assert_eq!(post(&fed, &router, &call(list())).await, refused());
    let reason: String = fed
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT reason FROM executor_forward_audit WHERE phase='outcome'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reason, "forwarding_off");
}

// node→executor connect refused: `forwarded:false, executor_unreachable`, nothing written.
#[tokio::test]
async fn an_unreachable_executor_is_reported_before_any_byte() {
    let node = Node::new(json!({"allow":["observe","executor_observe","execute"]}));
    let socket = &node.executor.socket;
    std::fs::remove_file(socket).unwrap();
    drop(UnixListener::bind(socket).unwrap());
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    for body in [call(list()), effect("dispatch")] {
        assert_eq!(
            post(&node.fed, &node.router, &body).await,
            json!({"forwarded":false,"code":"executor_unreachable"})
        );
        let audit = node.audit();
        let (_, outcome, reason, _) = audit.last().unwrap();
        assert_eq!(outcome.as_deref(), Some("refused"));
        assert_eq!(reason.as_deref(), Some("executor_unreachable"));
    }
    assert_eq!(node.connections(), 0);
}

const REQUESTED_AT: i64 = 1_765_000_000_001;

fn executor() -> Value {
    json!({"allow":["observe","execute"]})
}

fn effect(verb: &str) -> Value {
    let target = if verb == "dispatch" {
        json!({"kind":"team","team_id":"team"})
    } else {
        json!({"kind":"execution","session_id":"session-1","generation":7})
    };
    let mut body = call(
        json!({"version":1,"request_id":format!("{verb}-1"),"target":target,
        "verb":verb,"args":{},"deadline":null}),
    );
    body["requested_at"] = json!(REQUESTED_AT);
    body
}

#[tokio::test]
async fn effects_require_execute_and_forward_the_immutable_collector_time() {
    for verb in ["dispatch", "stop"] {
        let body = effect(verb);
        let denied = Node::new(observer());
        assert_eq!(post(&denied.fed, &denied.router, &body).await, refused());
        assert_eq!(denied.connections(), 0);
        assert_eq!(denied.audit()[1].2.as_deref(), Some("no_right"));

        let node = Node::new(executor());
        let mut missing_time = body.clone();
        missing_time.as_object_mut().unwrap().remove("requested_at");
        assert_eq!(
            post(&node.fed, &node.router, &missing_time).await,
            refused()
        );
        assert_eq!(node.connections(), 0);
        assert_eq!(node.audit()[1].2.as_deref(), Some("missing_requested_at"));
        for invalid in [Value::Null, json!("1765000000001"), json!(1.5)] {
            missing_time["requested_at"] = invalid;
            assert_eq!(
                post(&node.fed, &node.router, &missing_time).await,
                refused()
            );
        }
        assert_eq!(node.connections(), 0);

        for _ in 0..2 {
            let answer = post(&node.fed, &node.router, &body).await;
            assert_eq!(answer["forwarded"], true, "{verb}: {answer}");
        }
        let expected = json!({"request":body["call"]["request"], "remote": {
            "principal":PRINCIPAL, "peer":"collector", "requested_at":REQUESTED_AT
        }});
        assert_eq!(
            *node.executor.lines.lock().unwrap(),
            [expected.clone(), expected]
        );
    }
}

#[tokio::test]
async fn effect_socket_cut_after_write_reports_and_audits_effect_unknown() {
    let node = Node::with_reply(executor(), None, |_| Box::new(|| {}));
    let answer = post(&node.fed, &node.router, &effect("dispatch")).await;
    assert_effect_unknown(&node, answer);
}

#[test]
fn partial_executor_socket_write_is_ambiguous() {
    use crate::mission_control::executor_wire::{exchange_line, ExchangeError};
    use std::io::Read;

    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.join("lifecycle.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        drop(stream);
        sent.send(byte).unwrap();
    });

    let mut payload = vec![b'x'; 16 * 1024 * 1024];
    payload.push(b'\n');
    let mut full_write = false;
    let result = exchange_line(
        &socket,
        &payload,
        crate::executor_forward::MAX_REPLY_BYTES,
        Duration::from_secs(5),
        || true,
        || full_write = true,
    );
    assert_eq!(
        received.recv_timeout(Duration::from_secs(5)).unwrap(),
        [b'x']
    );
    assert!(!full_write, "the complete frame fit in the socket buffer");
    assert!(
        matches!(result, Err(ExchangeError::Ambiguous)),
        "{result:?}"
    );
}

#[tokio::test]
async fn effect_budget_expiry_after_write_reports_and_audits_effect_unknown() {
    let (received, line) = tokio::sync::oneshot::channel();
    let received = Mutex::new(Some(received));
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    let node = Node::with_reply(executor(), None, |fed| {
        Box::new(move || {
            let _db = fed.db.lock().unwrap();
            received.lock().unwrap().take().unwrap().send(()).unwrap();
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(12));
        })
    });
    let mut pending = {
        let (fed, router) = (node.fed.clone(), node.router.clone());
        tokio::spawn(async move { post(&fed, &router, &effect("stop")).await })
    };
    tokio::time::timeout(Duration::from_secs(5), line)
        .await
        .expect("the executor received no bytes")
        .unwrap();
    // Hold the outcome write past the route deadline to detect an outer timeout independently
    // of which thread is scheduled first at the deadline.
    let early = tokio::time::timeout(Duration::from_secs(6), &mut pending).await;
    release.send(()).unwrap();
    assert!(
        early.is_err(),
        "the route returned before the outcome audit: {early:?}"
    );
    let answer = tokio::time::timeout(Duration::from_secs(3), pending)
        .await
        .expect("the outcome was never returned")
        .unwrap();
    assert_effect_unknown(&node, answer);
}

fn assert_effect_unknown(node: &Node, answer: Value) {
    assert_eq!(node.executor.lines.lock().unwrap().len(), 1);
    assert_eq!(answer, json!({"forwarded":true,"outcome":"effect_unknown"}));
    assert_eq!(
        node.audit(),
        vec![
            ("intent".into(), None, None, PRINCIPAL.into()),
            (
                "outcome".into(),
                Some("effect_unknown".into()),
                None,
                PRINCIPAL.into()
            ),
        ]
    );
}

// FS-9: read rows are pruned after 7 days; effect rows are kept until 365.
#[test]
fn prune_drops_old_read_rows_and_keeps_effect_rows() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    crate::storage::init_db(&conn).unwrap();
    let now = 1_000 * 86_400;
    for (class, age_days) in [("read", 8), ("read", 6), ("effect", 8), ("effect", 366)] {
        conn.execute(
            "INSERT INTO executor_forward_audit(at,class,peer,actor,verb,target_digest,request_id,request_digest,phase)
             VALUES(?1,?2,'p','a','v','t','r','d','intent')",
            rusqlite::params![now - age_days * 86_400, class],
        )
        .unwrap();
    }
    let deleted = crate::executor_forward::prune(
        &conn,
        now,
        crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
        crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
    )
    .unwrap();
    assert_eq!(deleted, 2);
    let mut left: Vec<(String, i64)> = conn
        .prepare("SELECT class, (?1 - at) / 86400 FROM executor_forward_audit")
        .unwrap()
        .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    left.sort();
    assert_eq!(left, vec![("effect".into(), 8), ("read".into(), 6)]);
}

// End to end over real mTLS: the collector's client and `list` poll, the node's federation
// listener and route, and an executor answering the shared list vector. The view the collector
// builds holds the node's session, as the remote principal saw it.
#[tokio::test]
async fn collector_sees_remote_sessions_over_mtls_through_the_route() {
    use crate::mission_control::executor_wire::{
        remote_reply, ExecutorAvailability, ExecutorPoller, RemoteActorConfig, RemoteExecutorConfig,
    };
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
    let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
    let node = crate::node::node_name_from_pin(&server_pin).unwrap();
    let collector = crate::node::node_name_from_pin(&client_pin).unwrap();

    let mut reply: Value = serde_json::from_str(include_str!(
        "../tests/vectors/executor-lifecycle/v1/list_reply.json"
    ))
    .unwrap();
    reply["request_id"] = json!("mc-poll-1");
    reply["receipt"]["request_id"] = json!("mc-poll-1");
    let executor =
        FakeExecutor::start(Some(json!({"status":"ok","result":reply})), Box::new(|| {}));

    let run = |allow: Value| {
        let peers = Arc::new(
            PeersMap::load_from_json(
                &json!({collector.clone(): {"address":"127.0.0.1:1","pin":client_pin,"allow":allow}})
                    .to_string(),
            )
            .unwrap(),
        );
        let fed = state(peers);
        let fed = Arc::new(FedState {
            node_name: node.clone(),
            cert_der: server.cert.der().to_vec(),
            key_der: server.signing_key.serialize_der(),
            ..Arc::try_unwrap(fed).ok().unwrap()
        });
        crate::executor_forward::install(
            &fed.db,
            crate::executor_forward::Config {
                approval: None,
                socket: executor.socket.clone(),
                read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
                effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
            },
        );
        fed
    };
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("client.pem"), client.cert.pem()).unwrap();
    std::fs::write(
        files.path().join("client.key"),
        client.signing_key.serialize_pem(),
    )
    .unwrap();
    let remote = RemoteExecutorConfig {
        approve_identities: Vec::new(),
        node: node.clone(),
        observe: true,
        commands: vec![],
        live_view: false,
        pane: false,
        poll_ms: 5000,
        actor: RemoteActorConfig {
            iss: "https://issuer.fixture".into(),
            sub: "subject-1".into(),
        },
    };
    let mut views = Vec::new();
    for allow in [json!(["observe", "executor_observe"]), json!(["observe"])] {
        let fed = run(allow);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_task = tokio::spawn(crate::fed::run_fed_listener(listener, fed.clone()));
        let config_file = files.path().join("config.json");
        std::fs::write(
            &config_file,
            json!({"client_cert":"client.pem","client_key":"client.key","auth":{
                "issuer":"https://idp.invalid/issuer","introspection_url":"https://idp.invalid/introspect",
                "subjects":["owner"],"audience":"collector","hosted_client":"browser"},
                "sources":[{"node":node,"address":address.to_string(),"pin":server_pin}]})
            .to_string(),
        )
        .unwrap();
        let client = crate::observe_collector_net::Client::new(
            &crate::observe_collector_net::Config::load(&config_file).unwrap(),
        )
        .unwrap();
        let mut poller = ExecutorPoller::new(node.clone(), std::path::PathBuf::new());
        let request_id = poller.next_request_id();
        let body = remote.call_body(ExecutorPoller::list_request(&request_id));
        let answer = client.executor_call(&node, &body).await.map_err(|_| ());
        views.push(poller.view(&request_id, remote_reply(answer), 1_000));
        server_task.abort();
    }
    assert_eq!(
        views[0].available,
        ExecutorAvailability::Ok,
        "{:?}",
        views[0].available
    );
    assert_eq!(views[0].sessions.len(), 1);
    assert_eq!(views[0].sessions[0].session_id, "session-1");
    assert_eq!(views[0].node, node);
    // Control: without the right the same poll is refused uniformly and shows nothing.
    assert_eq!(
        views[1].available,
        ExecutorAvailability::Refused {
            code: "not_found_or_denied".into()
        }
    );
    assert!(views[1].sessions.is_empty());
    let lines = executor.lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert_eq!(
        lines[0]["remote"]["principal"],
        format!("remote:{collector}/https://issuer.fixture#subject-1")
    );
}

fn mission_control(remote: Value, executor: Option<Value>) -> crate::mission_control::Config {
    let mut config = json!({
        "public_origin":"https://collector.example","issuer":"https://issuer.fixture",
        "client_id":"web-client","redirect_uri":"https://collector.example/login/callback",
        "native_client_id":"tui-client","remote_executors": remote,
    });
    if let Some(executor) = executor {
        config["executor"] = executor;
    }
    serde_json::from_value(config).unwrap()
}
fn remote_entry() -> Value {
    json!({"node":"cortex.node","observe":true,"actor":{"iss":"https://issuer.fixture","sub":"s"}})
}

// Remote commands are explicit and require an observed direct source.
#[test]
fn remote_executor_configuration_allows_only_staged_commands_on_observed_direct_sources() {
    let direct = |node: &str| node == "cortex.node";
    assert_eq!(
        mission_control(json!([remote_entry()]), None).validate_remote_executors(direct),
        Ok(())
    );
    let mut enabled = remote_entry();
    enabled["commands"] = json!(["dispatch", "stop", "decide"]);
    assert_eq!(
        mission_control(json!([enabled.clone()]), None).validate_remote_executors(direct),
        Ok(())
    );
    enabled["observe"] = json!(false);
    assert!(mission_control(json!([enabled]), None)
        .validate_remote_executors(direct)
        .unwrap_err()
        .contains("commands require observe"));
    for (field, value) in [
        ("approval_socket", json!("/run/a.sock")),
        ("approval_credential_file", json!("/run/a-proof")),
        ("lifecycle_socket", json!("/run/l.sock")),
    ] {
        let mut entry = remote_entry();
        entry[field] = value;
        let parsed: Result<crate::mission_control::Config, _> = serde_json::from_value(json!({
            "public_origin":"https://collector.example","issuer":"https://issuer.fixture",
            "client_id":"web-client","redirect_uri":"https://collector.example/login/callback",
            "native_client_id":"tui-client","remote_executors":[entry],
        }));
        assert!(parsed.is_err(), "{field}");
    }
    let refused = |entries: Value, executor: Option<Value>| {
        mission_control(entries, executor)
            .validate_remote_executors(direct)
            .unwrap_err()
    };
    let mut live = remote_entry();
    live["live_view"] = json!(true);
    assert_eq!(
        mission_control(json!([live.clone()]), None).validate_remote_executors(direct),
        Ok(())
    );
    let mut relayed = live;
    relayed["node"] = json!("leaf.node");
    assert!(refused(json!([relayed]), None).contains("direct source"));
    for (field, value) in [
        ("commands", json!(["resume"])),
        ("commands", json!(["approve"])),
        ("poll_ms", json!(0)),
    ] {
        let mut entry = remote_entry();
        entry[field] = value;
        refused(json!([entry]), None);
    }
    assert!(refused(json!([remote_entry(), remote_entry()]), None).contains("twice"));
    let local = json!({"lifecycle_socket":"/run/l.sock","node":"cortex.node","observe":true});
    assert!(refused(json!([remote_entry()]), Some(local)).contains("twice"));
    let mut hashed = remote_entry();
    hashed["actor"]["iss"] = json!("https://issuer#owner");
    refused(json!([hashed]), None);
}

// The node's answers map onto the local transport's outcomes.
#[test]
fn route_answers_map_onto_the_local_outcomes() {
    use crate::mission_control::executor_wire::{remote_reply, ExchangeError, WireReply};
    let answer = |value: Value| remote_reply(Ok(serde_json::to_vec(&value).unwrap()));
    assert!(matches!(
        remote_reply(Err(())),
        Err(ExchangeError::Unreachable)
    ));
    assert!(matches!(
        answer(json!({"forwarded":false,"code":"executor_unreachable"})),
        Err(ExchangeError::Unreachable)
    ));
    assert!(matches!(
        answer(refused()),
        Ok(WireReply::Error { code }) if code == "not_found_or_denied"
    ));
    assert!(matches!(
        answer(json!({"forwarded":true,"outcome":"effect_unknown"})),
        Err(ExchangeError::Ambiguous)
    ));
    assert!(matches!(
        answer(json!({"forwarded":true,"reply":{"status":"error","code":"grant_denied"}})),
        Ok(WireReply::Error { code }) if code == "grant_denied"
    ));
    for odd in [
        json!({"forwarded":false,"code":"other"}),
        json!({"forwarded":true}),
        json!({"forwarded":"yes"}),
        json!({"forwarded":true,"reply":{"status":"weird"}}),
    ] {
        assert!(
            matches!(answer(odd.clone()), Err(ExchangeError::Ambiguous)),
            "{odd}"
        );
    }
    assert!(matches!(
        remote_reply(Ok(b"not json".to_vec())),
        Err(ExchangeError::Ambiguous)
    ));
}

const APPROVAL_PROOF: &str = "synthetic-approval-proof-canary";

fn approval_node() -> (Node, tempfile::TempDir, UnixListener) {
    let node = Node::new(json!({"allow":["observe","approve"],"targets":["session-1"]}));
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.join("approval.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let credential_file = root.join("proof");
    std::fs::write(&credential_file, APPROVAL_PROOF).unwrap();
    std::fs::set_permissions(&credential_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    crate::executor_forward::install(
        &node.fed.db,
        crate::executor_forward::Config {
            approval: Some(crate::executor_forward::ApprovalConfig {
                socket,
                credential_file,
            }),
            socket: node.executor.socket.clone(),
            read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );
    (node, dir, listener)
}

fn approve(requested_at: i64) -> Value {
    let mut body = call(json!({"version":1,"request_id":"mc-approve-1",
        "target":{"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-1"},
        "verb":"approve","args":{"approval_id":"approval-1","operation_digest":"digest-1","option_id":"once"}}));
    body["requested_at"] = json!(requested_at);
    body
}

fn pending_approval(expires_at: i64) -> Value {
    json!({"status":"ok","result":{
        "approval_id":"approval-1","binding":{"identity":{"session_id":"session-1","generation":1}},
        "turn_id":"turn-1","operation_digest":"digest-1","policy_revision":7,
        "expires_at":expires_at,"options":[{"option_id":"once","kind":"allow_once"}]
    }})
}

fn reply_to_approval_call(listener: &UnixListener, reply: &Value) -> Value {
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let mut proof = String::new();
    let mut body = String::new();
    reader.read_line(&mut proof).unwrap();
    reader.read_line(&mut body).unwrap();
    assert_eq!(proof.trim_end(), APPROVAL_PROOF);
    writeln!(&mut stream, "{reply}").unwrap();
    serde_json::from_str(&body).unwrap()
}

fn assert_no_approval_connection(listener: &UnixListener) {
    listener.set_nonblocking(true).unwrap();
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "unexpected approval socket connection"
    );
}

#[tokio::test]
async fn remote_approve_matches_pending_on_node_and_never_forwards_the_proof() {
    let (node, _dir, listener) = approval_node();
    let now = chrono::Utc::now();
    let expires = now.timestamp() + 60;
    let handoffs = std::thread::spawn(move || {
        [
            reply_to_approval_call(&listener, &pending_approval(expires)),
            reply_to_approval_call(&listener, &json!({"status":"error","code":"grant_denied"})),
        ]
    });
    let body = approve(now.timestamp_millis() + 2_000);
    let response = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        response,
        json!({"forwarded":true,"reply":{"status":"error","code":"grant_denied"}})
    );
    let calls = handoffs.join().unwrap();
    assert_eq!(
        calls[0],
        json!({"operation":"approval_review","session_id":"session-1","generation":1,
            "approval_id":"approval-1","carrier":{"kind":"mission_control","issuer":"collector",
                "subject":"https://issuer.fixture#subject-1","actor":PRINCIPAL}})
    );
    assert_eq!(calls[1]["carrier"]["actor"], PRINCIPAL);
    assert_eq!(calls[1]["request"]["args"]["policy_revision"], "7");
    assert_eq!(calls[1]["request"]["args"]["expires_at"], expires);
    let confirmed_at = calls[1]["confirmation"]["confirmed_at"].as_i64().unwrap();
    let node_time = now.timestamp()..=chrono::Utc::now().timestamp();
    assert!(
        node_time.contains(&confirmed_at),
        "confirmed_at {confirmed_at} is outside the node clock interval {node_time:?}"
    );
    assert_eq!(node.connections(), 0);
    assert!(format!("{APPROVAL_PROOF} {response}").contains(APPROVAL_PROOF));
    assert!(!format!("{body} {response} {:?}", node.audit()).contains(APPROVAL_PROOF));
}

#[tokio::test]
async fn remote_approve_refuses_member_before_connecting() {
    let (node, _dir, listener) = approval_node();
    let mut body = approve(chrono::Utc::now().timestamp_millis());
    body["actor"]["class"] = json!("member");
    let response = post(&node.fed, &node.router, &body).await;
    assert_no_approval_connection(&listener);
    assert_eq!(response, refused());
    assert_eq!(
        node.audit().last().unwrap().2.as_deref(),
        Some("approval_owner_required")
    );
}

#[tokio::test]
async fn remote_approve_rechecks_peers_after_pending_before_decide_write() {
    let (node, _dir, listener) = approval_node();
    let controls = crate::observe_fed::test_hooks::controls(&node.fed);
    controls.before_forward.arm(1);
    let now = chrono::Utc::now();
    let handoff = std::thread::spawn(move || {
        let call = reply_to_approval_call(&listener, &pending_approval(now.timestamp() + 60));
        (listener, call)
    });
    let request = {
        let (fed, router) = (node.fed.clone(), node.router.clone());
        tokio::spawn(async move { post(&fed, &router, &approve(now.timestamp_millis())).await })
    };
    tokio::time::timeout(Duration::from_secs(5), controls.before_forward.wait_for(1))
        .await
        .expect("the approval never reached the decide recheck");
    node.fed.fixture_replace_initial_peers(peers(observer()));
    controls.before_forward.release();

    let response = request.await.unwrap();
    let (listener, call) = handoff.join().unwrap();
    assert_eq!(
        call,
        json!({"operation":"approval_review","session_id":"session-1","generation":1,
            "approval_id":"approval-1","carrier":{"kind":"mission_control","issuer":"collector",
                "subject":"https://issuer.fixture#subject-1","actor":PRINCIPAL}})
    );
    listener.set_nonblocking(true).unwrap();
    match listener.accept() {
        Ok((mut stream, _)) => {
            stream.set_nonblocking(false).unwrap();
            // Darwin returns EINVAL from setsockopt once the peer has closed; the read below then
            // returns any buffered bytes, or 0, without blocking.
            match stream.set_read_timeout(Some(Duration::from_secs(2))) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
                Err(error) => panic!("set_read_timeout failed: {error}"),
            }
            assert_eq!(
                stream.read(&mut [0]).unwrap(),
                0,
                "decide wrote to the approval socket"
            );
        }
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
    }
    assert_no_approval_connection(&listener);
    assert_eq!(response, refused());
    assert_eq!(
        node.audit().last().unwrap().2.as_deref(),
        Some("peers_changed")
    );
}

#[tokio::test]
async fn remote_approve_requires_approve_peer_right() {
    let node = Node::new(json!({"allow":["observe","execute","executor_observe"]}));
    let mut body = call(json!({"version":1,"request_id":"mc-approve-without-right",
        "target":{"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-1"},
        "verb":"approve","args":{"approval_id":"approval-1","operation_digest":"digest-1","option_id":"once"}}));
    body["requested_at"] = json!(chrono::Utc::now().timestamp_millis());
    assert_eq!(post(&node.fed, &node.router, &body).await, refused());
    assert_eq!(node.audit().last().unwrap().2.as_deref(), Some("no_right"));
    assert_eq!(node.connections(), 0);
}

fn events_call() -> Value {
    let mut body: Value = serde_json::from_str(ROUTE_VECTOR).unwrap();
    body["call"]["request"]["verb"] = json!("events");
    body["call"]["request"]["target"] =
        json!({"kind":"execution","session_id":"session-1","generation":1});
    body["call"]["request"]["args"] = json!({"after":0,"max_events":32,"max_text_bytes":16384});
    body
}

#[tokio::test]
async fn r4_events_require_the_live_view_right_and_bound_every_page() {
    let denied = Node::new(observer());
    let body = events_call();
    assert_eq!(
        post(&denied.fed, &denied.router, &body).await["forwarded"],
        false
    );
    assert_eq!(denied.connections(), 0);

    let allowed = Node::new(json!({"allow":["observe","live_view"],"targets":["session-1"]}));
    let mut poll_actor = body.clone();
    poll_actor["actor"]["class"] = json!("collector");
    assert_eq!(
        post(&allowed.fed, &allowed.router, &poll_actor).await["forwarded"],
        false,
        "a non-owner actor reached the executor's Events handler"
    );
    assert_eq!(allowed.connections(), 0);
    let mut outside = body.clone();
    outside["call"]["request"]["target"]["session_id"] = json!("session-2");
    assert_eq!(
        post(&allowed.fed, &allowed.router, &outside).await["forwarded"],
        false
    );
    assert_eq!(allowed.connections(), 0);
    let mut oversized = body.clone();
    oversized["call"]["request"]["args"]["max_events"] = json!(33);
    assert_eq!(
        post(&allowed.fed, &allowed.router, &oversized).await["forwarded"],
        false
    );
    assert_eq!(allowed.connections(), 0);

    for _ in 0..60 {
        assert_eq!(
            post(&allowed.fed, &allowed.router, &body).await["forwarded"],
            true
        );
    }
    assert_eq!(
        post(&allowed.fed, &allowed.router, &body).await["code"],
        "rate_limited"
    );
    assert_eq!(allowed.connections(), 60);
    assert_eq!(
        allowed.executor.lines.lock().unwrap()[0]["remote"]["principal"],
        PRINCIPAL
    );
}

#[tokio::test]
async fn r4_events_discard_a_page_if_the_peer_is_withdrawn_during_the_read() {
    let node = Node::with_reply(
        json!({"allow":["observe","live_view"]}),
        Some(json!({"status":"ok","result":{"fixture":"synthetic R4 withheld row"}})),
        |fed| Box::new(move || fed.fixture_replace_initial_peers(peers(observer()))),
    );
    let answer = post(&node.fed, &node.router, &events_call()).await;
    assert_eq!(answer["forwarded"], true);
    assert_eq!(answer["reply"]["code"], "grant_denied");
    assert!(!answer.to_string().contains("synthetic R4 withheld row"));
    assert_eq!(
        post(&node.fed, &node.router, &events_call()).await,
        refused()
    );
    assert_eq!(node.connections(), 1);
}

#[tokio::test]
async fn r4_events_limit_in_flight_reads_at_the_node() {
    let node = Node::new(json!({"allow":["observe","live_view"]}));
    let controls = crate::observe_fed::test_hooks::controls(&node.fed);
    controls.before_forward.arm(2);
    let request = || {
        let (fed, router) = (node.fed.clone(), node.router.clone());
        tokio::spawn(async move { post(&fed, &router, &events_call()).await })
    };
    let pending = [request(), request()];
    tokio::time::timeout(Duration::from_secs(3), controls.before_forward.wait_for(2))
        .await
        .expect("two event reads should hold the node slots");
    let denied = post(&node.fed, &node.router, &events_call()).await;
    controls.before_forward.release();
    assert_eq!(denied["code"], "rate_limited");
    for call in pending {
        assert_eq!(call.await.unwrap()["forwarded"], true);
    }
    assert_eq!(node.connections(), 2);
}

fn approval_review() -> Value {
    let mut body = call(json!({"version":1,"request_id":"mc-review-1",
        "target":{"kind":"execution","session_id":"session-1","generation":1},
        "verb":"approval_review","args":{"approval_id":"approval-1"}}));
    body["actor"]["grant"] = json!("approve");
    body
}

#[tokio::test]
async fn remote_approval_review_refuses_before_connecting() {
    let (node, _dir, listener) = approval_node();
    for (field, value, reason) in [
        ("class", json!("member"), "approval_owner_required"),
        ("grant", json!("observe"), "approval_owner_required"),
    ] {
        let mut body = approval_review();
        body["actor"][field] = value;
        assert_eq!(post(&node.fed, &node.router, &body).await, refused());
        assert_eq!(node.audit().last().unwrap().2.as_deref(), Some(reason));
    }
    for (allow, targets, reason) in [
        (json!(["observe"]), json!(["session-1"]), "no_right"),
        (
            json!(["observe", "approve"]),
            json!(["another"]),
            "outside_targets",
        ),
    ] {
        let node = Node::new(json!({"allow":allow,"targets":targets}));
        assert_eq!(
            post(&node.fed, &node.router, &approval_review()).await,
            refused()
        );
        assert_eq!(node.audit().last().unwrap().2.as_deref(), Some(reason));
    }
    let unobserved = Node::new(json!({"allow":["send"]}));
    assert_eq!(
        post(&unobserved.fed, &unobserved.router, &approval_review()).await,
        refused()
    );
    assert!(unobserved.audit().is_empty());
    assert_no_approval_connection(&listener);
}

#[tokio::test]
async fn remote_approval_review_carries_the_action_computed_on_the_node() {
    let (node, _dir, listener) = approval_node();
    let expires = chrono::Utc::now().timestamp() + 60;
    let mut pending = pending_approval(expires);
    pending["result"]["raw"] = json!({"toolCall":{"kind":"execute","title":"private-title",
        "rawInput":{"command":"curl -H private-header https://h.example/"}}});
    let mut withheld = pending.clone();
    withheld["result"]["raw"] = json!({"toolCall":{"kind":"fetch",
        "rawInput":{"url":"https://ghp_private.example/"}}});
    let handoff = std::thread::spawn(move || {
        [
            reply_to_approval_call(&listener, &pending),
            reply_to_approval_call(&listener, &withheld),
        ]
    });
    let body = approval_review();
    let response = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        response["reply"]["result"]["action"],
        json!({"subject":"curl","more":3}),
        "{response}"
    );
    let response = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        response["reply"]["result"]["action"],
        json!({"more":0,"withheld":true}),
        "{response}"
    );
    assert!(!response.to_string().contains("private"));
    handoff.join().unwrap();
}

#[tokio::test]
async fn remote_approval_review_projects_only_safe_fields_and_checks_binding() {
    let (node, _dir, listener) = approval_node();
    let expires = chrono::Utc::now().timestamp() + 60;
    let mut pending = pending_approval(expires);
    pending["result"]["raw"] =
        json!({"toolCall":{"kind":"execute","title":"private-title","rawInput":"private-input"}});
    pending["result"]["options"] = json!([
        {"option_id":"once","kind":"allow_once"},
        {"option_id":"forever","kind":"allow_always"},
        {"option_id":"reject","kind":"reject_once"}
    ]);
    let mut wrong = pending.clone();
    wrong["result"]["approval_id"] = json!("another-approval");
    let handoff = std::thread::spawn(move || {
        [
            reply_to_approval_call(&listener, &pending),
            reply_to_approval_call(&listener, &pending_approval(expires)),
            reply_to_approval_call(&listener, &wrong),
            reply_to_approval_call(&listener, &json!({"status":"ok","result":null})),
        ]
    });
    let body = approval_review();
    let response = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        response,
        json!({"forwarded":true,"reply":{"status":"ok","result":{
            "approval_id":"approval-1","session_id":"session-1","generation":1,"turn_id":"turn-1",
            "operation_digest":"digest-1","expires_at":expires,"tool_label":"execute",
            "allow_once_option_id":"once","reject_once_option_id":"reject"
        }}})
    );
    let response = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        response["reply"]["result"].get("reject_once_option_id"),
        Some(&Value::Null)
    );
    assert_eq!(post(&node.fed, &node.router, &body).await, refused());
    assert_eq!(
        post(&node.fed, &node.router, &body).await,
        json!({"forwarded":true,"reply":{"status":"ok","result":null}})
    );
    for call in handoff.join().unwrap() {
        assert_eq!(
            call,
            json!({"operation":"approval_review","session_id":"session-1",
            "generation":1,"approval_id":"approval-1","carrier":{
                "kind":"mission_control","issuer":"collector",
                "subject":"https://issuer.fixture#subject-1","actor":PRINCIPAL
            }})
        );
    }
    assert_eq!(node.connections(), 0);
    let journal = node.fed.db.lock().unwrap();
    let classes: i64 = journal
        .query_row(
            "SELECT COUNT(*) FROM executor_forward_audit WHERE class='read'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(classes, 8);
}

#[tokio::test]
async fn remote_approve_deny_requires_cancel_and_exact_digest() {
    let (node, _dir, listener) = approval_node();
    let now = chrono::Utc::now();
    let expires = now.timestamp() + 60;
    let handoffs = std::thread::spawn(move || {
        for _ in 0..3 {
            reply_to_approval_call(&listener, &pending_approval(expires));
        }
        reply_to_approval_call(&listener, &json!({"status":"error","code":"grant_denied"}))
    });

    let mut body = approve(now.timestamp_millis());
    body["call"]["request"]["args"]["decision"] = json!("deny");
    assert_eq!(post(&node.fed, &node.router, &body).await, refused());

    body["call"]["request"]["args"]["option_id"] = json!("@cancel");
    body["call"]["request"]["args"]["operation_digest"] = json!("digest-other");
    assert_eq!(post(&node.fed, &node.router, &body).await, refused());

    body["call"]["request"]["args"]["operation_digest"] = json!("digest-1");
    assert_eq!(
        post(&node.fed, &node.router, &body).await,
        json!({"forwarded":true,"reply":{"status":"error","code":"grant_denied"}})
    );
    let call = handoffs.join().unwrap();
    assert_eq!(call["request"]["args"]["decision"], "deny");
    assert_eq!(call["request"]["args"]["option_id"], "@cancel");
    assert_eq!(call["request"]["args"]["operation_digest"], "digest-1");
    assert_eq!(call["request"]["target"]["turn_id"], "turn-1");
    assert_eq!(call["carrier"]["actor"], PRINCIPAL);
}

#[tokio::test]
async fn remote_approve_deny_requires_the_current_reject_once_when_offered() {
    let (node, _dir, listener) = approval_node();
    let now = chrono::Utc::now();
    let mut pending = pending_approval(now.timestamp() + 60);
    pending["result"]["options"] = json!([
        {"option_id":"once","kind":"allow_once"},
        {"option_id":"reject","kind":"reject_once"},
        {"option_id":"persistently-reject","kind":"reject_always"},
    ]);
    let handoff = std::thread::spawn(move || {
        for _ in 0..4 {
            let call = reply_to_approval_call(&listener, &pending);
            assert_eq!(call["operation"], "approval_review");
        }
        reply_to_approval_call(&listener, &json!({"status":"error","code":"grant_denied"}))
    });

    let mut body = approve(now.timestamp_millis());
    body["call"]["request"]["args"]["decision"] = json!("deny");
    for bad_option in ["persistently-reject", "stale-reject", "@cancel"] {
        body["call"]["request"]["args"]["option_id"] = json!(bad_option);
        assert_eq!(post(&node.fed, &node.router, &body).await, refused());
        assert_eq!(
            node.audit().last().unwrap().2.as_deref(),
            Some("approval_stale")
        );
    }

    body["call"]["request"]["args"]["option_id"] = json!("reject");
    let result = post(&node.fed, &node.router, &body).await;
    assert_eq!(
        result,
        json!({"forwarded":true,"reply":{"status":"error","code":"grant_denied"}})
    );
    let call = handoff.join().unwrap();
    assert_eq!(call["request"]["args"]["decision"], "deny");
    assert_eq!(call["request"]["args"]["option_id"], "reject");
    assert_eq!(call["request"]["args"]["operation_digest"], "digest-1");
    assert_eq!(call["request"]["target"]["turn_id"], "turn-1");
    assert_eq!(call["carrier"]["actor"], PRINCIPAL);
}

fn pane() -> Value {
    let mut body = call(json!({
        "version":1,"request_id":"pane-1","verb":"pane",
        "target":{"kind":"execution","session_id":"session-42","generation":4},
        "args":{},"deadline":null
    }));
    body["actor"]["grant"] = json!("pane");
    body
}

fn pane_right() -> Value {
    json!({"allow":["observe","pane"],"targets":["session-42"]})
}

const PANE_CANARY: &str = "synthetic-pane-Nm8Kx";

#[tokio::test]
async fn pane_route_authority_wire_audit_and_prune() {
    let node = Node::with_reply(
        pane_right(),
        Some(json!({"status":"ok","result":{"text":PANE_CANARY,"truncated":false}})),
        |_| Box::new(|| {}),
    );
    let expected = json!({"forwarded":true,"reply":{"status":"ok","result":{
        "text":PANE_CANARY,"truncated":false
    }}});
    assert_eq!(
        post(&node.fed, &node.router, &pane()).await,
        expected,
        "pane positive control"
    );
    let lines = node.executor.lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    let at = lines[0]["remote"]["requested_at"].as_i64().unwrap();
    assert!(at > 0);
    assert_eq!(
        lines[0],
        json!({
            "pane_view":{"session_id":"session-42","generation":4},
            "request_id":"pane-1","remote":{"principal":PRINCIPAL,"peer":"collector","requested_at":at}
        })
    );
    for (field, value) in [("class", json!("member")), ("grant", json!("wrong"))] {
        let mut denied = pane();
        denied["actor"][field] = value;
        assert_eq!(
            post(&node.fed, &node.router, &denied).await["forwarded"],
            false
        );
    }
    let mut denied = pane();
    denied["call"]["request"]["target"]["session_id"] = json!("other");
    assert_eq!(
        post(&node.fed, &node.router, &denied).await["forwarded"],
        false
    );
    assert_eq!(node.connections(), 1);
    let db = node.fed.db.lock().unwrap();
    let (class, reason): (String, String) = db
        .query_row(
            "SELECT class,reason FROM executor_forward_audit WHERE outcome='forwarded'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(class, "read");
    assert_eq!(
        reason,
        format!("pane_bytes={};generation=4", PANE_CANARY.len())
    );
    let containing = |needle: &str| {
        db.query_row(
            "SELECT count(*) FROM executor_forward_audit WHERE instr(
         actor||verb||target_digest||request_id||request_digest||coalesce(reason,''), ?1)>0",
            [needle],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(containing("pane-1"), 8);
    assert_eq!(containing(PANE_CANARY), 0);
    let now = crate::storage::now_epoch_secs();
    db.execute("UPDATE executor_forward_audit SET at=?1", [now - 8 * 86400])
        .unwrap();
    assert_eq!(super::prune(&db, now, 7 * 86400, 365 * 86400).unwrap(), 8);
}

#[tokio::test]
async fn pane_route_requires_exact_request_shape_and_peer_right() {
    let node = Node::new(pane_right());
    for (pointer, value) in [
        ("/call/request/version", json!(2)),
        ("/call/request/deadline", json!(5)),
        ("/call/request/args", json!({"pane":"%9"})),
        ("/call/request/target/kind", json!("turn")),
        ("/call/request/target/generation", json!(0)),
        ("/call/request/target/generation", json!(-1)),
    ] {
        let mut body = pane();
        *body.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            post(&node.fed, &node.router, &body).await,
            refused(),
            "{pointer}"
        );
    }
    let mut body = pane();
    body["requested_at"] = Value::Null;
    assert_eq!(post(&node.fed, &node.router, &body).await, refused());
    body.as_object_mut().unwrap().remove("requested_at");
    body["call"]["request"]
        .as_object_mut()
        .unwrap()
        .remove("deadline");
    assert_eq!(post(&node.fed, &node.router, &body).await, refused());
    assert_eq!(node.connections(), 0);

    let node = Node::new(observer());
    assert_eq!(post(&node.fed, &node.router, &pane()).await, refused());
    assert_eq!(node.connections(), 0);
}

#[tokio::test]
async fn pane_route_withdrawal_and_failed_audit_keep_capture_private() {
    let reply = || Some(json!({"status":"ok","result":{"text":PANE_CANARY,"truncated":false}}));
    let withdrawn = Node::with_reply(pane_right(), reply(), |fed| {
        Box::new(move || fed.fixture_replace_initial_peers(peers(observer())))
    });
    let answer = post(&withdrawn.fed, &withdrawn.router, &pane()).await;
    assert_eq!(withdrawn.connections(), 1);
    assert!(
        !answer.to_string().contains(PANE_CANARY),
        "post-capture withdrawal leaks pane"
    );
    assert_eq!(
        withdrawn.audit().last().unwrap().2.as_deref(),
        Some("peers_changed_after_capture")
    );

    for (phase, failure) in [
        ("intent", "FAIL, 'synthetic audit fault'"),
        ("outcome", "FAIL, 'synthetic audit fault'"),
        ("intent", "IGNORE"),
        ("outcome", "IGNORE"),
    ] {
        let node = Node::with_reply(pane_right(), reply(), |_| Box::new(|| {}));
        node.fed
            .db
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER audit_failure BEFORE INSERT ON executor_forward_audit
             WHEN NEW.phase='{phase}'
             BEGIN SELECT RAISE({failure}); END;"
            ))
            .unwrap();
        let answer = post(&node.fed, &node.router, &pane()).await;
        assert_eq!(node.connections(), usize::from(phase == "outcome"));
        assert!(
            !answer.to_string().contains(PANE_CANARY),
            "failed {phase} leaks pane"
        );
    }
}

#[tokio::test]
async fn pane_route_caps_entire_federated_reply() {
    let text = |n| format!("{PANE_CANARY}{}", "a".repeat(n));
    let reply = |n| json!({"status":"ok","result":{"text":text(n),"truncated":false}});
    let overhead = json!({"forwarded":true,"reply":reply(0)}).to_string().len();
    let exact = super::MAX_PANE_REPLY_BYTES - overhead;
    for (size, release) in [(exact, true), (exact + 1, false)] {
        let node = Node::with_reply(pane_right(), Some(reply(size)), |_| Box::new(|| {}));
        let result = post(&node.fed, &node.router, &pane()).await;
        assert_eq!(
            result.to_string().contains(PANE_CANARY),
            release,
            "full federated reply cap"
        );
        assert!(result.to_string().len() <= super::MAX_PANE_REPLY_BYTES);
        assert_eq!(node.connections(), 1);
    }
}

#[tokio::test]
async fn pane_route_has_two_slots_and_sixty_attempts_per_node() {
    let node = Node::with_reply(
        json!({"allow":["observe","pane","executor_observe"]}),
        Some(json!({"status":"ok","result":{"text":PANE_CANARY,"truncated":false}})),
        |_| Box::new(|| {}),
    );
    let controls = crate::observe_fed::test_hooks::controls(&node.fed);
    controls.before_forward.arm(2);
    let start = || {
        let (fed, router) = (node.fed.clone(), node.router.clone());
        tokio::spawn(async move { post(&fed, &router, &pane()).await })
    };
    let (first, second) = (start(), start());
    tokio::time::timeout(Duration::from_secs(5), controls.before_forward.wait_for(2))
        .await
        .unwrap();
    let third = tokio::time::timeout(
        Duration::from_secs(1),
        post(&node.fed, &node.router, &pane()),
    )
    .await;
    controls.before_forward.release();
    assert_eq!(
        third.unwrap()["code"],
        "rate_limited",
        "third in-flight pane must refuse"
    );
    assert!(first.await.unwrap().to_string().contains(PANE_CANARY));
    assert!(second.await.unwrap().to_string().contains(PANE_CANARY));

    for _ in 2..60 {
        assert!(post(&node.fed, &node.router, &pane())
            .await
            .to_string()
            .contains(PANE_CANARY));
    }
    assert_eq!(
        post(&node.fed, &node.router, &pane()).await["code"],
        "rate_limited",
        "61st pane must refuse"
    );
    assert_eq!(node.connections(), 60);
    assert_eq!(
        post(&node.fed, &node.router, &call(list())).await["forwarded"],
        true
    );
}

#[tokio::test]
async fn events_and_pane_budgets_are_independent() {
    let reply = Some(json!({"status":"ok","result":{"text":PANE_CANARY,"truncated":false}}));
    let not_limited =
        |answer: &Value| answer.get("code").and_then(Value::as_str) != Some("rate_limited");
    for pane_first in [false, true] {
        let node = Node::with_reply(
            json!({"allow":["observe","live_view","pane"]}),
            reply.clone(),
            |_| Box::new(|| {}),
        );
        type PaneOrEventsCall = fn() -> Value;
        let (held, other): (PaneOrEventsCall, PaneOrEventsCall) = if pane_first {
            (pane, events_call)
        } else {
            (events_call, pane)
        };
        let controls = crate::observe_fed::test_hooks::controls(&node.fed);
        controls.before_forward.arm(3);
        let start = || {
            let (fed, router) = (node.fed.clone(), node.router.clone());
            tokio::spawn(async move { post(&fed, &router, &held()).await })
        };
        let pending = [start(), start()];
        tokio::time::timeout(Duration::from_secs(5), controls.before_forward.wait_for(2))
            .await
            .unwrap();
        let third_held = post(&node.fed, &node.router, &held()).await;
        let mut cross = {
            let (fed, router) = (node.fed.clone(), node.router.clone());
            tokio::spawn(async move { post(&fed, &router, &other()).await })
        };
        let reached = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                () = controls.before_forward.wait_for(3) => true,
                result = &mut cross => {
                    result.unwrap();
                    false
                }
            }
        })
        .await;
        controls.before_forward.release();
        if matches!(reached, Ok(true)) {
            assert!(not_limited(&cross.await.unwrap()));
        }
        assert!(
            matches!(reached, Ok(true)),
            "cross-verb read did not reach forwarding"
        );
        for call in pending {
            call.await.unwrap();
        }
        assert!(
            !not_limited(&third_held),
            "control: the held verb's third call refuses"
        );
        for _ in 2..60 {
            // the refused third used no per-minute attempt
            post(&node.fed, &node.router, &held()).await;
        }
        let sixty_first = post(&node.fed, &node.router, &held()).await;
        let cross = post(&node.fed, &node.router, &other()).await;
        assert!(
            !not_limited(&sixty_first),
            "control: the held verb's 61st call refuses"
        );
        assert!(
            not_limited(&cross),
            "per-minute allowance shared across verbs"
        );
    }
}

#[tokio::test]
async fn pane_route_releases_only_inert_text_within_row_cap() {
    for (text, forwarded) in [
        ("first\nsecond <literal>".to_owned(), true),
        ("first\x1b[31msecond".to_owned(), false),
        ("row\n".repeat(51), false),
    ] {
        let reply = json!({"status":"ok","result":{"text":text,"truncated":false}});
        let node = Node::with_reply(pane_right(), Some(reply.clone()), |_| Box::new(|| {}));
        let response = post(&node.fed, &node.router, &pane()).await;
        assert_eq!(node.connections(), 1);
        if forwarded {
            assert_eq!(response, json!({"forwarded":true,"reply":reply}));
        } else {
            assert_eq!(
                response,
                json!({"forwarded":true,"outcome":"effect_unknown"})
            );
            let db = node.fed.db.lock().unwrap();
            let reason: String = db
                .query_row(
                    "SELECT reason FROM executor_forward_audit WHERE phase='outcome'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(reason, "pane_reply_invalid");
        }
    }
}

#[test]
fn s9_scoped_human_actor_can_only_forward_approval_with_the_peer_right() {
    let peers = |rights: &[&str]| -> crate::fed::PeerConfig {
        serde_json::from_value(json!({"allow":rights})).unwrap()
    };
    let allowed = peers(&["observe", "executor_observe", "execute", "approve"]);
    let lacking_approve = peers(&["observe", "executor_observe", "execute"]);
    let decode = |mut body: Value, asserted_grant: &str| {
        body["actor"]["class"] = json!("scoped_human");
        body["actor"]["grant"] = json!(asserted_grant);
        crate::executor_forward::decode(&serde_json::to_vec(&body).unwrap()).unwrap()
    };
    for body in [call(list()), call(status("session-1"))] {
        assert_eq!(
            crate::executor_forward::permitted(&allowed, &decode(body, "approve")),
            Err("no_right")
        );
    }
    let review = call(json!({
        "version":1, "request_id":"s9-review",
        "target":{"kind":"execution","session_id":"session-1","generation":1},
        "verb":"approval_review", "args":{"approval_id":"approval-1"}
    }));
    for body in [review, approve(1)] {
        assert_eq!(
            crate::executor_forward::permitted(&allowed, &decode(body.clone(), "approve")),
            Ok(())
        );
        assert_eq!(
            crate::executor_forward::permitted(&lacking_approve, &decode(body.clone(), "approve")),
            Err("no_right")
        );
        assert_eq!(
            crate::executor_forward::permitted(&allowed, &decode(body, "execute")),
            Err("no_right")
        );
    }
}

#[test]
fn rs1b_validate_remote_executors_relay_rules() {
    let relay_only = |_node: &str| (false, true);
    let mut valid = remote_entry();
    valid["observe"] = json!(true);
    valid["commands"] = json!([]);
    valid["live_view"] = json!(false);
    valid["pane"] = json!(false);
    assert!(mission_control(json!([valid.clone()]), None)
        .validate_remote_executors_sources(relay_only)
        .is_ok());
    let mut with_cmd = valid.clone();
    with_cmd["commands"] = json!(["dispatch"]);
    let err_cmd = mission_control(json!([with_cmd]), None)
        .validate_remote_executors_sources(relay_only)
        .unwrap_err();
    assert!(err_cmd.contains("cortex.node"), "{err_cmd}");
    let mut with_live = valid.clone();
    with_live["live_view"] = json!(true);
    assert!(mission_control(json!([with_live]), None)
        .validate_remote_executors_sources(relay_only)
        .is_err());
    let mut with_pane = valid.clone();
    with_pane["pane"] = json!(true);
    assert!(mission_control(json!([with_pane]), None)
        .validate_remote_executors_sources(relay_only)
        .is_err());
    let mut no_obs = valid;
    no_obs["observe"] = json!(false);
    assert!(mission_control(json!([no_obs]), None)
        .validate_remote_executors_sources(relay_only)
        .is_err());
}

fn lifecycle_effect(verb: &str) -> Value {
    let (target, args) = if verb == "interrupt" {
        (
            json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-2"}),
            json!({}),
        )
    } else {
        (
            json!({"kind":"execution","session_id":"session-1","generation":1}),
            json!({"reason":"interrupted"}),
        )
    };
    let mut body = call(
        json!({"version":1,"request_id":format!("mc-{verb}-1"),"target":target,
        "verb":verb,"args":args,"deadline":null}),
    );
    body["requested_at"] = json!(REQUESTED_AT);
    body
}

// R2: interrupt and replace are effects under the `execute` right. An observe-only peer, even with
// `executor_observe`, and a call without `requested_at` are refused with 0 executor bytes.
#[tokio::test]
async fn r2_interrupt_and_replace_need_execute_and_requested_at() {
    for verb in ["interrupt", "replace"] {
        let body = lifecycle_effect(verb);
        let denied = Node::new(observer());
        assert_eq!(
            post(&denied.fed, &denied.router, &body).await,
            refused(),
            "{verb}"
        );
        assert_eq!(denied.connections(), 0, "{verb}");
        assert_eq!(denied.audit()[1].2.as_deref(), Some("no_right"), "{verb}");

        let node = Node::new(executor());
        let mut missing_time = body.clone();
        missing_time.as_object_mut().unwrap().remove("requested_at");
        assert_eq!(
            post(&node.fed, &node.router, &missing_time).await,
            refused()
        );
        assert_eq!(node.connections(), 0, "{verb}");
        assert_eq!(
            node.audit()[1].2.as_deref(),
            Some("missing_requested_at"),
            "{verb}"
        );

        let answer = post(&node.fed, &node.router, &body).await;
        assert_eq!(answer["forwarded"], true, "{verb}: {answer}");
        assert_eq!(node.connections(), 1, "{verb}");
        assert_eq!(
            *node.executor.lines.lock().unwrap(),
            [json!({"request":body["call"]["request"], "remote": {
                "principal":PRINCIPAL, "peer":"collector", "requested_at":REQUESTED_AT
            }})]
        );
        let db = node.fed.db.lock().unwrap();
        let class: String = db
            .query_row(
                "SELECT class FROM executor_forward_audit ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(class, "effect", "{verb}");
    }
}

#[tokio::test]
async fn scoped_human_execute_forwards_exact_actor_and_requires_peer_execute() {
    for verb in ["dispatch", "stop", "interrupt"] {
        let mut body = lifecycle_effect(verb);
        body["actor"] = json!({
            "iss": "https://issuer.fixture", "sub": "scoped-operator",
            "class": "scoped_human", "grant": "execute"
        });
        body["call"]["request"]["args"] = json!({});
        if verb == "dispatch" {
            body["call"]["request"]["target"] = json!({"kind":"team","team_id":"team-1"});
            body["call"]["request"]["args"] = json!({"brief":"fixture","requested":{}});
        }
        let denied = Node::new(observer());
        assert_eq!(post(&denied.fed, &denied.router, &body).await, refused());
        assert_eq!(denied.connections(), 0);
        let node = Node::new(executor());
        let answer = post(&node.fed, &node.router, &body).await;
        assert_eq!(answer["forwarded"], true, "{verb}: {answer}");
        assert_eq!(
            *node.executor.lines.lock().unwrap(),
            [json!({"request":body["call"]["request"], "remote": {
                "principal":"remote:collector/https://issuer.fixture#scoped-operator",
                "peer":"collector", "requested_at":REQUESTED_AT
            }})]
        );
    }
    let mut replace = lifecycle_effect("replace");
    replace["actor"]["class"] = json!("scoped_human");
    let node = Node::new(executor());
    assert_eq!(post(&node.fed, &node.router, &replace).await, refused());
    assert_eq!(node.connections(), 0);
}
