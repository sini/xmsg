use super::*;
use serde_json::json;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

pub(crate) struct Fixture {
    _directory: tempfile::TempDir,
    config_file: PathBuf,
    pub(crate) config: serde_json::Value,
    task: tokio::task::JoinHandle<()>,
    acceptor: Arc<Mutex<tokio_rustls::TlsAcceptor>>,
    auth_peers: Arc<PeersMap>,
    pub(crate) requests: Arc<AtomicUsize>,
    reply: Arc<Mutex<VecDeque<Vec<u8>>>>,
    old_relay_routes: Arc<AtomicBool>,
    request_started: Arc<Notify>,
    pub(crate) hold: Arc<AtomicBool>,
    pub(crate) ledger: Arc<Mutex<Vec<String>>>,
    closed: Arc<AtomicUsize>,
    cut_response: Arc<AtomicBool>,
    empty_requests: Arc<AtomicUsize>,
    pub(crate) starts: Arc<Mutex<Vec<tokio::time::Instant>>>,
    pub(crate) pre_start_delay_ms: Arc<std::sync::atomic::AtomicU64>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    pub(crate) async fn new() -> Self {
        Self::with_server(rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap())
            .await
    }
    async fn with_server(server: rcgen::CertifiedKey<rcgen::KeyPair>) -> Self {
        Self::with_server_key(server, None).await
    }
    async fn with_server_key(
        server: rcgen::CertifiedKey<rcgen::KeyPair>,
        client_key: Option<rcgen::KeyPair>,
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let directory = tempfile::tempdir().unwrap();
        let client = match client_key {
            Some(signing_key) => rcgen::CertifiedKey {
                cert: rcgen::CertificateParams::new(vec!["localhost".into()])
                    .unwrap()
                    .self_signed(&signing_key)
                    .unwrap(),
                signing_key,
            },
            None => rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap(),
        };
        let server_pin = crate::fed::spki_sha256_from_der(server.cert.der()).unwrap();
        let client_pin = crate::fed::spki_sha256_from_der(client.cert.der()).unwrap();
        let server_name = crate::node::node_name_from_pin(&server_pin).unwrap();
        let client_name = crate::node::node_name_from_pin(&client_pin).unwrap();
        std::fs::write(directory.path().join("client.pem"), client.cert.pem()).unwrap();
        std::fs::write(
            directory.path().join("client.key"),
            client.signing_key.serialize_pem(),
        )
        .unwrap();
        let peer_json = json!({client_name.clone():{"address":"127.0.0.1:1","pin":client_pin,"allow":["observe"]}});
        let peers = Arc::new(PeersMap::load_from_json(&peer_json.to_string()).unwrap());
        let acceptor = crate::fed::make_tls_acceptor(
            &[server.cert.der().clone()],
            &server.signing_key.serialize_der(),
            peers.clone(),
        )
        .unwrap();
        let acceptor = Arc::new(Mutex::new(acceptor));
        let active_acceptor = acceptor.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        let scope =
            crate::observe_export::Scope::new(&server_name, &client_name, None, false).unwrap();
        let snapshot = crate::observe_export::project_snapshot(
            &scope,
            Vec::new(),
            crate::storage::now_epoch_secs(),
            true,
        )
        .unwrap();
        let body = serde_json::to_vec(&snapshot).unwrap();
        let reply = Arc::new(Mutex::new(VecDeque::from([response_bytes(
            "200 OK", "", &body,
        )])));
        let old_relay_routes = Arc::new(AtomicBool::new(false));
        let relay_routes = old_relay_routes.clone();
        let request_started = Arc::new(Notify::new());
        let request_notify = request_started.clone();
        let hold = Arc::new(AtomicBool::new(false));
        let ledger = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicUsize::new(0));
        let cut_response = Arc::new(AtomicBool::new(false));
        let should_cut = cut_response.clone();
        let empty_requests = Arc::new(AtomicUsize::new(0));
        let empty = empty_requests.clone();
        let starts = Arc::new(Mutex::new(Vec::new()));
        let request_starts = starts.clone();
        let pre_start_delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let delay_ms = pre_start_delay_ms.clone();
        let (responses, held, paths, disconnects) =
            (reply.clone(), hold.clone(), ledger.clone(), closed.clone());
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = active_acceptor.lock().unwrap().clone();
                let relay_routes = relay_routes.clone();
                let observed = observed.clone();
                let starts = request_starts.clone();
                let delay_ms = delay_ms.clone();
                let request_notify = request_notify.clone();
                let should_cut = should_cut.clone();
                let empty = empty.clone();
                let (reply, hold, ledger, closed) = (
                    responses.clone(),
                    held.clone(),
                    paths.clone(),
                    disconnects.clone(),
                );
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut buf = [0; 1024];
                        match tls.read(&mut buf).await {
                            Ok(size) if size > 0 => request.extend_from_slice(&buf[..size]),
                            _ => {
                                if request.is_empty() {
                                    empty.fetch_add(1, Ordering::SeqCst);
                                }
                                return;
                            }
                        }
                    }
                    let request = String::from_utf8(request).unwrap();
                    let request_line = request.lines().next().unwrap_or_default();
                    let old_hub_status = if relay_routes.load(Ordering::SeqCst)
                        && request_line.starts_with("POST /fed/v2/observe/")
                    {
                        if request_line.starts_with("POST /fed/v2/observe/texts/relay/") {
                            Some("404 Not Found")
                        } else if request_line.starts_with("POST /fed/v2/observe/relay/")
                            && request_line.contains("/texts ")
                        {
                            Some("400 Bad Request")
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    ledger.lock().unwrap().push(request);
                    let delay = delay_ms.swap(0, Ordering::SeqCst);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    starts.lock().unwrap().push(tokio::time::Instant::now());
                    observed.fetch_add(1, Ordering::SeqCst);
                    request_notify.notify_one();
                    while hold.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let response = if let Some(status) = old_hub_status {
                        response_bytes(status, "", &[])
                    } else {
                        let mut reply = reply.lock().unwrap();
                        if reply.len() > 1 {
                            reply.pop_front().unwrap()
                        } else {
                            reply[0].clone()
                        }
                    };
                    if response.is_empty() {
                        return;
                    }
                    let _ = tls.write_all(&response).await;
                    if should_cut.swap(false, Ordering::SeqCst) {
                        return;
                    }
                    let mut byte = [0];
                    let _ = tls.read(&mut byte).await;
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        let config = json!({"client_cert":"client.pem","client_key":"client.key","auth":{
            "issuer":"https://idp.invalid/issuer","introspection_url":"https://idp.invalid/introspect","subjects":["owner"],"audience":"collector","hosted_client":"browser"
        },"sources":[{"node":server_name,"address":address.to_string(),"pin":server_pin}]});
        Self {
            config_file: directory.path().join("config.json"),
            _directory: directory,
            config,
            task,
            acceptor,
            auth_peers: peers,
            requests,
            reply,
            old_relay_routes,
            request_started,
            hold,
            ledger,
            closed,
            cut_response,
            empty_requests,
            starts,
            pre_start_delay_ms,
        }
    }
    fn replace_server(&self, server: rcgen::CertifiedKey<rcgen::KeyPair>) {
        *self.acceptor.lock().unwrap() = crate::fed::make_tls_acceptor(
            &[server.cert.der().clone()],
            &server.signing_key.serialize_der(),
            self.auth_peers.clone(),
        )
        .unwrap();
    }

    pub(crate) fn use_old_relay_routes(&mut self) {
        use_relay(self);
        self.old_relay_routes.store(true, Ordering::SeqCst);
    }

    pub(crate) fn set_raw_responses(&self, responses: Vec<Vec<u8>>) {
        assert!(!responses.is_empty());
        *self.reply.lock().unwrap() = responses.into();
    }

    pub(crate) fn set_response(&self, status: &str, headers: &str, body: &[u8]) {
        self.set_responses(&[(status, headers, body)]);
    }

    pub(crate) fn set_responses(&self, responses: &[(&str, &str, &[u8])]) {
        assert!(!responses.is_empty());
        *self.reply.lock().unwrap() = responses
            .iter()
            .map(|(status, headers, body)| response_bytes(status, headers, body))
            .collect();
    }

    /// The next request is read up to its headers, then the connection closes with no answer.
    pub(crate) fn cut_after_headers(&self) {
        *self.reply.lock().unwrap() = VecDeque::from([Vec::new()]);
    }

    pub(crate) async fn wait_for_requests(&self, count: usize) {
        while self.requests.load(Ordering::SeqCst) < count {
            self.request_started.notified().await;
        }
    }

    pub(crate) fn load(&self) -> Result<Config, Error> {
        std::fs::write(&self.config_file, self.config.to_string()).unwrap();
        Config::load(&self.config_file)
    }
}

fn response_bytes(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

#[test]
fn collector_config_rejects_auth_with_mission_control() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("collector.json");
    let mut config = json!({
        "client_cert": "client.pem",
        "client_key": "client.key",
        "auth": {
            "issuer": "https://idp.example.test",
            "introspection_url": "https://idp.example.test/introspect",
            "subjects": ["owner"],
            "audience": "observer",
            "hosted_client": "observer"
        }
    });
    std::fs::write(&file, config.to_string()).unwrap();
    assert!(Config::load(&file).is_ok(), "standalone auth refused");

    config["mission_control"] = json!({
        "public_origin": "https://observer.example.test",
        "issuer": "https://idp.example.test",
        "client_id": "observer",
        "redirect_uri": "https://observer.example.test/auth/callback",
        "native_client_id": "observer-cli",
        "allowlist": ["owner@example.test"]
    });
    std::fs::write(&file, config.to_string()).unwrap();
    let error = Config::load(&file)
        .err()
        .expect("auth was accepted with mission_control");
    assert_eq!(error, Error::ConflictingAuth);
    assert!(error.to_string().contains("auth"));
    assert!(error.to_string().contains("mission_control"));

    config.as_object_mut().unwrap().remove("auth");
    std::fs::write(&file, config.to_string()).unwrap();
    assert!(
        Config::load(&file).is_ok(),
        "standalone mission_control refused"
    );
}

#[test]
fn collector_config_names_replacements_for_retired_approval_settings() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("collector.json");
    for (old, new) in [
        ("human_socket", "approval_socket"),
        ("human_credential_file", "approval_credential_file"),
    ] {
        let mut executor = json!({"lifecycle_socket":"/tmp/lifecycle.sock", "node":"local"});
        executor[old] = json!("/tmp/fixture");
        std::fs::write(
            &file,
            json!({"mission_control":{"executor":executor}}).to_string(),
        )
        .unwrap();
        let error = Config::load(&file)
            .err()
            .expect("retired setting was accepted");
        assert_eq!(error, Error::ApprovalSettingRenamed(old, new));
        assert!(error.to_string().contains(new));
    }
}

#[tokio::test]
async fn configured_pin_collects_without_any_bus_state_and_enforces_spacing() {
    let fixture = Fixture::new().await;
    let config = fixture.load().unwrap();
    let client = Client::new(&config).unwrap();
    let snapshot = client.snapshot(0).await.unwrap();
    assert_eq!(snapshot.node, config.sources[0].node);
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Pending)),
        "minimum node spacing bypassed"
    );
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn outbound_only_inventory_never_opens_a_connection() {
    let mut fixture = Fixture::new().await;
    fixture.config["sources"][0]["outbound_only"] = json!(true);
    let config = fixture.load().unwrap();
    let client = Client::new(&config).unwrap();
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Unsupported)),
        "outbound leaf became directly observable"
    );
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn inventory_is_bounded_literal_and_unique() {
    let mut fixture = Fixture::new().await;
    assert!(fixture.load().is_ok());
    let entry = fixture.config["sources"][0].clone();
    fixture.config["sources"] = json!([entry.clone(), entry.clone()]);
    assert!(fixture.load().is_err(), "duplicate inventory node accepted");
    fixture.config["sources"] = json!((0..64)
        .map(|n| json!({"node":format!("node{n}"),"outbound_only":true}))
        .collect::<Vec<_>>());
    assert!(fixture.load().is_ok(), "exact inventory boundary refused");
    fixture.config["sources"]
        .as_array_mut()
        .unwrap()
        .push(json!({"node":"node64","outbound_only":true}));
    assert!(fixture.load().is_err(), "oversized inventory accepted");
    fixture.config["sources"] = json!([{"node":"owner.collector","address":"127.0.0.1:1","ca":"ca.pem","identity":"spiffe://xmsg/host/*/user/owner"}]);
    assert!(
        fixture.load().is_err(),
        "wildcard collector trust identity accepted"
    );
    fixture.config["sources"][0]["identity"] = json!("spiffe://xmsg/host/other/user/owner");
    assert!(
        fixture.load().is_err(),
        "foreign inventory identity accepted"
    );
    fixture.config["sources"] = json!([entry]);
    fixture.config["browser_address"] = json!("127.0.0.1:9");
    assert!(
        fixture.load().is_err(),
        "unrecognized configuration authority accepted"
    );
}

fn reset_spacing(client: &Client) {
    for source in &client.sources {
        *source.last_start.lock().unwrap() = None;
        *source.projection_cooldown.lock().unwrap() = None;
    }
}
async fn observed(fixture: &Fixture, count: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.requests.load(Ordering::SeqCst) < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn node_and_global_reservations_survive_forced_races() {
    let fixture = Fixture::new().await;
    fixture.hold.store(true, Ordering::SeqCst);
    let config = fixture.load().unwrap();
    let mut client = Client::new(&config).unwrap();
    for _ in 1..9 {
        let source = &client.sources[0];
        client.sources.push(Source {
            relay: None,
            server_name: source.server_name.clone(),
            node: source.node.clone(),
            labels: source.labels,
            supported: source.supported,
            peer: source.peer.clone(),
            connector: source.connector.clone(),
            ca_anchor_sha256: source.ca_anchor_sha256,
            slot: Arc::new(Semaphore::new(1)),
            effect_slot: Arc::new(Semaphore::new(1)),
            harness_live_slot: Arc::new(Semaphore::new(1)),
            event_stream_slot: Arc::new(Semaphore::new(1)),
            event_stream_supported: AtomicBool::new(false),
            last_start: Mutex::new(None),
            text_unsupported_at: Mutex::new(None),
            projection_cooldown: Mutex::new(None),
        });
    }
    let client = Arc::new(client);
    let mut requests = tokio::task::JoinSet::new();
    for index in 0..8 {
        let client = client.clone();
        requests.spawn(async move { client.snapshot(index).await });
    }
    observed(&fixture, 8).await;
    assert_eq!(
        client.slots.available_permits(),
        0,
        "global request reservation exceeded eight"
    );
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Pending)),
        "per-node request reservation bypassed"
    );
    assert!(
        matches!(client.snapshot(8).await, Err(Error::Pending)),
        "global request reservation exceeded eight"
    );
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 8);
    fixture.hold.store(false, Ordering::SeqCst);
    while let Some(reply) = requests.join_next().await {
        reply.unwrap().unwrap();
    }
    reset_spacing(&client);
    client.snapshot(8).await.unwrap();
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 9);
}
#[tokio::test]
async fn streamed_cap_encoding_status_and_closed_driver_are_independent() {
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let path = "/fed/v2/observe/snapshot".to_owned();
    fixture.set_response("200 OK", "", &vec![b' '; 256 * 1024]);
    assert_eq!(client.get(0, path.clone()).await.unwrap().len(), 256 * 1024);
    reset_spacing(&client);
    fixture.set_response("200 OK", "", &vec![b' '; 256 * 1024 + 1]);
    assert!(
        matches!(client.get(0, path.clone()).await, Err(Error::Malformed)),
        "stream byte cap bypassed"
    );
    reset_spacing(&client);
    *fixture.reply.lock().unwrap() = VecDeque::from([format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        256 * 1024 + 1,
        " ".repeat(256 * 1024 + 1)
    )
    .into_bytes()]);
    assert!(
        matches!(client.get(0, path.clone()).await, Err(Error::Malformed)),
        "chunked byte cap bypassed"
    );
    reset_spacing(&client);
    fixture.set_response("200 OK", "Content-Encoding: gzip\r\n", b"{}");
    assert!(
        matches!(client.get(0, path.clone()).await, Err(Error::Malformed)),
        "compressed exporter response accepted"
    );
    reset_spacing(&client);
    fixture.set_response("403 Forbidden", "", b"do not expose producer errors");
    assert!(
        matches!(client.get(0, path.clone()).await, Err(Error::Denied)),
        "observe denial became unavailable"
    );
    reset_spacing(&client);
    fixture.set_response("429 Too Many Requests", "Retry-After: 999\r\n", b"");
    assert_eq!(
        client.get(0, path.clone()).await,
        Err(Error::RateLimited(60)),
        "rate limit upper bound bypassed"
    );
    reset_spacing(&client);
    fixture.set_response("429 Too Many Requests", "Retry-After: 0\r\n", b"");
    assert_eq!(
        client.get(0, path.clone()).await,
        Err(Error::RateLimited(2)),
        "rate limit lower bound bypassed"
    );
    reset_spacing(&client);
    fixture.set_response("302 Found", "Location: https://attacker.invalid/\r\n", b"");
    assert!(
        matches!(client.get(0, path).await, Err(Error::Unavailable)),
        "exporter redirect accepted"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.closed.load(Ordering::SeqCst) < 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(fixture
        .ledger
        .lock()
        .unwrap()
        .iter()
        .all(|request| request.starts_with("GET /fed/v2/observe/snapshot ")));
}
#[tokio::test]
async fn whole_rpc_deadline_aborts_header_and_body_drivers() {
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    fixture.hold.store(true, Ordering::SeqCst);
    let started = Instant::now();
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Timeout)),
        "whole exporter RPC deadline bypassed"
    );
    assert!(
        started.elapsed() < Duration::from_millis(5700),
        "whole exporter request exceeded five-second deadline"
    );
    fixture.hold.store(false, Ordering::SeqCst);
    reset_spacing(&client);
    *fixture.reply.lock().unwrap() =
        VecDeque::from([b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{".to_vec()]);
    let started = Instant::now();
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Timeout)),
        "exporter body escaped whole RPC deadline"
    );
    assert!(
        started.elapsed() < Duration::from_millis(5700),
        "whole exporter request exceeded five-second deadline"
    );
    reset_spacing(&client);
    fixture.set_response("200 OK", "", b"{}");
    assert!(matches!(client.snapshot(0).await, Err(Error::Malformed)));
    assert_eq!(
        client.slots.available_permits(),
        8,
        "timeout leaked exporter leases"
    );
}
#[tokio::test]
async fn wire_schema_and_fixed_paths_preserve_explicit_backfill() {
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    fixture.set_response("200 OK","",br#"{"v":2,"node":"fixture.node","scope":"x","observed_at":100,"endpoints":[],"truncated":false,"available":"available","body":"synthetic-body-canary"}"#);
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Malformed)),
        "unknown exporter field accepted"
    );
    reset_spacing(&client);
    fixture.set_response("200 OK", "", br#"{}"#);
    let _ = client.events(0, None, None, 0).await;
    fixture.set_response("200 OK", "", br#"{}"#);
    let _ = client
        .reply_text(&client.sources[0].node, "m-1", Some(5))
        .await;
    fixture.set_response("200 OK", "", br#"{}"#);
    let _ = client.message_body(&client.sources[0].node, "m-1").await;
    let ledger = fixture.ledger.lock().unwrap();
    assert!(ledger[2].starts_with("GET /fed/v2/observe/reply?v=2&message_id=m-1&after=5 "));
    assert!(ledger[3].starts_with("GET /fed/v2/observe/message?v=2&message_id=m-1 "));
    assert!(ledger[0].starts_with("GET /fed/v2/observe/snapshot?v=2&labels=false "));
    assert!(
        ledger[1].starts_with("GET /fed/v2/observe/events?v=2&after=0&limit=200&labels=false "),
        "initial history did not use explicit zero cursor"
    );
    assert!(
        !ledger.iter().any(|r| touches_bus_state(r)),
        "collector fetched bus state"
    );
    // The predicate itself: a host header that spells a bus word is not a bus request.
    assert!(!touches_bus_state(
        "GET /fed/v2/observe/snapshot HTTP/1.1\r\nhost: qhackzv2ab7mlnte\r\n\r\n"
    ));
    for target in [
        "/fed/v2/inbox?wait=0",
        "/fed/v2/inbox/m1/ack",
        "/fed/v2/messages",
    ] {
        assert!(touches_bus_state(&format!("GET {target} HTTP/1.1\r\n\r\n")));
    }
}

/// Whether a recorded request head targets a bus-state endpoint (`/fed/v2/inbox`,
/// `.../ack`, `/fed/v2/messages`). Only the request-line path is read: the head also
/// carries a `host` header holding a random base32 node name, which can spell `ack`.
fn touches_bus_state(request: &str) -> bool {
    let line = request.lines().next().unwrap_or_default();
    let target = line.split(' ').nth(1).expect("request line has a target");
    let route = target.split('?').next().unwrap_or_default();
    route.split('/').any(|segment| {
        ["inbox", "ack", "messages"]
            .iter()
            .any(|bus| segment.starts_with(bus))
    })
}

#[tokio::test]
async fn resolver_keeps_node_and_global_leases_after_cancellation() {
    let global = Arc::new(Semaphore::new(1));
    let node = Arc::new(Semaphore::new(1));
    let leases = Leases {
        _global: global.clone().try_acquire_owned().unwrap(),
        _node: node.clone().try_acquire_owned().unwrap(),
    };
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let task = tokio::spawn(resolve_with_leases(leases, move || {
        started_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        Ok(vec!["127.0.0.1:1".parse().unwrap()])
    }));
    started_rx.await.unwrap();
    task.abort();
    let _ = task.await;
    assert_eq!(
        global.available_permits(),
        0,
        "cancelled resolver released global permit early"
    );
    assert_eq!(
        node.available_permits(),
        0,
        "cancelled resolver released node permit early"
    );
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let _global = global.acquire().await.unwrap();
        let _node = node.acquire().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connection_driver_is_aborted_on_owner_drop() {
    async fn scheduled() -> (
        Driver,
        Arc<tokio::sync::Notify>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let notify = Arc::new(tokio::sync::Notify::new());
        let task_notify = notify.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            task_notify.notified().await;
            let _ = done_tx.send(());
        });
        started_rx.await.unwrap();
        (Driver(task), notify, done_rx)
    }
    let (driver, notify, done) = scheduled().await;
    notify.notify_one();
    assert!(
        done.await.is_ok(),
        "driver completion positive control failed"
    );
    drop(driver);
    let (driver, notify, done) = scheduled().await;
    drop(driver);
    notify.notify_one();
    assert!(
        done.await.is_err(),
        "connection driver continued after its owner ended"
    );
}

#[tokio::test]
async fn one_node_reservation_is_independent_of_global_capacity() {
    let fixture = Fixture::new().await;
    let client = Arc::new(Client::new(&fixture.load().unwrap()).unwrap());
    fixture.hold.store(true, Ordering::SeqCst);
    let first_client = client.clone();
    let first = tokio::spawn(async move { first_client.snapshot(0).await });
    observed(&fixture, 1).await;
    assert_eq!(client.slots.available_permits(), 7);
    reset_spacing(&client);
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Pending)),
        "per-node reservation bypassed with global capacity available"
    );
    fixture.hold.store(false, Ordering::SeqCst);
    first.await.unwrap().unwrap();
}

struct CaFixture {
    net: Fixture,
    ca_file: PathBuf,
    wrong_ca_file: PathBuf,
    ca: rcgen::CertificateParams,
    ca_key: rcgen::KeyPair,
}
impl CaFixture {
    async fn new(uris: &[&str], kind: &str) -> Self {
        Self::with_client_key(uris, kind, None).await
    }
    async fn with_client_key(
        uris: &[&str],
        kind: &str,
        client_key: Option<rcgen::KeyPair>,
    ) -> Self {
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let wrong_pem = ca
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .pem();
        let leaf = Self::leaf(&ca, &ca_key, uris, kind);
        let net = Fixture::with_server_key(leaf, client_key).await;
        let ca_file = net._directory.path().join("ca.pem");
        let wrong_ca_file = net._directory.path().join("wrong-ca.pem");
        std::fs::write(&ca_file, ca_pem).unwrap();
        std::fs::write(&wrong_ca_file, wrong_pem).unwrap();
        Self {
            net,
            ca_file,
            wrong_ca_file,
            ca,
            ca_key,
        }
    }
    fn leaf(
        ca: &rcgen::CertificateParams,
        ca_key: &rcgen::KeyPair,
        uris: &[&str],
        kind: &str,
    ) -> rcgen::CertifiedKey<rcgen::KeyPair> {
        let mut leaf = rcgen::CertificateParams::default();
        leaf.subject_alt_names = uris
            .iter()
            .map(|uri| rcgen::SanType::URI((*uri).try_into().unwrap()))
            .collect();
        leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![if kind == "client-only" {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        match kind {
            "expired" => {
                leaf.not_before = rcgen::date_time_ymd(2020, 1, 1);
                leaf.not_after = rcgen::date_time_ymd(2021, 1, 1);
            }
            "future" => {
                leaf.not_before = rcgen::date_time_ymd(2040, 1, 1);
                leaf.not_after = rcgen::date_time_ymd(2041, 1, 1);
            }
            _ => {}
        }
        let signing_key = rcgen::KeyPair::generate().unwrap();
        let cert = leaf
            .signed_by(&signing_key, &rcgen::Issuer::from_params(ca, ca_key))
            .unwrap();
        rcgen::CertifiedKey { cert, signing_key }
    }
    fn source(&self, identity: &str, foreign_ca: bool) -> serde_json::Value {
        json!({"node":crate::node::node_name_from_uri(identity).unwrap(),"address":self.net.config["sources"][0]["address"],"ca":if foreign_ca {&self.wrong_ca_file} else {&self.ca_file},"identity":identity})
    }
    fn ca_client(&self, identity: &str, foreign_ca: bool) -> Client {
        let mut config = self.net.config.clone();
        config["sources"] = json!([self.source(identity, foreign_ca)]);
        std::fs::write(&self.net.config_file, config.to_string()).unwrap();
        Client::new(&Config::load(&self.net.config_file).unwrap()).unwrap()
    }
}
const SERVER_IDENTITY: &str = "spiffe://xmsg/host/node/user/owner";
async fn trusted_ca_positive() {
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    fixture
        .ca_client(SERVER_IDENTITY, false)
        .get(0, "/fed/v2/observe/snapshot".into())
        .await
        .unwrap();
}
#[tokio::test]
async fn scoped_origin_binds_direct_mtls_to_one_anchor_and_exact_uri() {
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    let wrong_uri = "spiffe://different/host/node/user/owner";
    let node = crate::node::node_name_from_uri(SERVER_IDENTITY).unwrap();
    let client = fixture.ca_client(SERVER_IDENTITY, false);
    let origin = client
        .harness_origin(&node)
        .expect("single direct CA origin");
    let endpoint = "/fed/v2/observe/snapshot";
    client
        .get_with_gate(0, endpoint.into(), false, None)
        .await
        .unwrap();

    let rotated = CaFixture::leaf(&fixture.ca, &fixture.ca_key, &[SERVER_IDENTITY], "valid");
    let rotated_pin = crate::fed::spki_sha256_from_der(rotated.cert.der()).unwrap();
    assert_ne!(json!(rotated_pin), fixture.net.config["sources"][0]["pin"]);
    fixture.net.replace_server(rotated);
    let renewed = fixture.ca_client(SERVER_IDENTITY, false);
    assert_eq!(
        renewed.harness_origin(&node).as_deref(),
        Some(origin.as_str())
    );
    renewed
        .get_with_gate(0, endpoint.into(), false, None)
        .await
        .unwrap();

    fixture.net.replace_server(CaFixture::leaf(
        &fixture.ca,
        &fixture.ca_key,
        &[wrong_uri],
        "valid",
    ));
    assert!(matches!(
        client.get_with_gate(0, endpoint.into(), false, None).await,
        Err(Error::Unavailable)
    ));
    let matching_wrong_uri = fixture.ca_client(wrong_uri, false);
    matching_wrong_uri
        .get_with_gate(0, endpoint.into(), false, None)
        .await
        .unwrap();
    assert_ne!(
        matching_wrong_uri.harness_origin(&node).as_deref(),
        Some(origin.as_str())
    );

    // An otherwise valid leaf with the same URI must authenticate under the pinned CA.
    let other_key = rcgen::KeyPair::generate().unwrap();
    fixture.net.replace_server(CaFixture::leaf(
        &fixture.ca,
        &other_key,
        &[SERVER_IDENTITY],
        "valid",
    ));
    assert!(matches!(
        client.get_with_gate(0, endpoint.into(), false, None).await,
        Err(Error::Unavailable)
    ));
    let foreign = fixture.ca_client(SERVER_IDENTITY, true);
    assert_ne!(
        foreign.harness_origin(&node).as_deref(),
        Some(origin.as_str())
    );

    let mut anchors = std::fs::read(&fixture.ca_file).unwrap();
    anchors.extend(std::fs::read(&fixture.wrong_ca_file).unwrap());
    std::fs::write(&fixture.ca_file, anchors).unwrap();
    let ambiguous = fixture.ca_client(SERVER_IDENTITY, false);
    fixture.net.replace_server(CaFixture::leaf(
        &fixture.ca,
        &fixture.ca_key,
        &[SERVER_IDENTITY],
        "valid",
    ));
    ambiguous
        .get_with_gate(0, endpoint.into(), false, None)
        .await
        .unwrap();
    assert!(ambiguous.harness_origin(&node).is_none());
    assert_eq!(
        client.harness_origin(&node).as_deref(),
        Some(origin.as_str())
    );

    let mut pinned = Fixture::new().await;
    let config = pinned.load().unwrap();
    let node = &config.sources[0].node;
    let direct = Client::new(&config).unwrap();
    let route = direct.harness_route(node).unwrap();
    let pin = crate::fed::normalize_pin(config.sources[0].pin.as_deref().unwrap());
    use sha2::Digest;
    let expected = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&(node, route, pin)).unwrap(),
    ));
    assert_eq!(
        direct.harness_origin(node).as_deref(),
        Some(expected.as_str())
    );
    direct
        .get_with_gate(0, endpoint.into(), false, None)
        .await
        .unwrap();

    use_relay(&mut pinned);
    let config = pinned.load().unwrap();
    let relay = Client::new(&config).unwrap();
    let relay_node = &config.sources[0].node;
    assert!(relay
        .harness_route(relay_node)
        .unwrap()
        .starts_with("relay:"));
    assert!(relay.harness_origin(relay_node).is_none());
}

#[tokio::test]
async fn wrong_pin_refuses_after_valid_pin_control() {
    let mut fixture = Fixture::new().await;
    Client::new(&fixture.load().unwrap())
        .unwrap()
        .snapshot(0)
        .await
        .unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pin = crate::fed::spki_sha256_from_der(other.cert.der()).unwrap();
    fixture.config["sources"][0]["node"] = json!(crate::node::node_name_from_pin(&pin).unwrap());
    fixture.config["sources"][0]["pin"] = json!(pin);
    let result = Client::new(&fixture.load().unwrap())
        .unwrap()
        .snapshot(0)
        .await;
    assert!(
        matches!(result, Err(Error::Unavailable)),
        "foreign pinned exporter was admitted"
    );
}
#[tokio::test]
async fn foreign_ca_refuses_after_trusted_chain_control() {
    trusted_ca_positive().await;
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    let result = fixture.ca_client(SERVER_IDENTITY, true).snapshot(0).await;
    assert!(
        matches!(result, Err(Error::Unavailable)),
        "foreign CA exporter was admitted"
    );
}
#[tokio::test]
async fn invalid_ca_validity_and_eku_refuse() {
    trusted_ca_positive().await;
    for kind in ["expired", "future", "client-only"] {
        let fixture = CaFixture::new(&[SERVER_IDENTITY], kind).await;
        assert!(
            matches!(
                fixture.ca_client(SERVER_IDENTITY, false).snapshot(0).await,
                Err(Error::Unavailable)
            ),
            "invalid CA validity or server EKU admitted: {kind}"
        );
    }
}
#[tokio::test]
async fn ca_uri_cardinality_refuses_zero_and_multiple() {
    trusted_ca_positive().await;
    for uris in [
        vec![],
        vec![SERVER_IDENTITY, "spiffe://xmsg/host/other/user/owner"],
    ] {
        let fixture = CaFixture::new(&uris, "valid").await;
        assert!(
            matches!(
                fixture.ca_client(SERVER_IDENTITY, false).snapshot(0).await,
                Err(Error::Unavailable)
            ),
            "CA exporter with wrong URI cardinality was admitted"
        );
    }
}
#[tokio::test]
async fn ca_uri_match_is_literal() {
    trusted_ca_positive().await;
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    assert!(
        matches!(
            fixture
                .ca_client("spiffe://xmsg/host/other/user/owner", false)
                .snapshot(0)
                .await,
            Err(Error::Unavailable)
        ),
        "CA exporter with unlisted literal URI was admitted"
    );
}
async fn ambiguity(pin_first: bool) {
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    let pin = fixture.net.config["sources"][0].clone();
    let ca = fixture.source(SERVER_IDENTITY, false);
    Client::new(&fixture.net.load().unwrap())
        .unwrap()
        .snapshot(0)
        .await
        .unwrap();
    fixture
        .ca_client(SERVER_IDENTITY, false)
        .snapshot(0)
        .await
        .unwrap();
    let mut config = fixture.net.config.clone();
    config["sources"] = if pin_first {
        json!([pin, ca])
    } else {
        json!([ca, pin])
    };
    std::fs::write(&fixture.net.config_file, config.to_string()).unwrap();
    let result = Client::new(&Config::load(&fixture.net.config_file).unwrap())
        .unwrap()
        .snapshot(0)
        .await;
    assert!(
        matches!(result, Err(Error::Unavailable)),
        "outgoing collector pin/CA ambiguity was admitted"
    );
}
#[tokio::test]
async fn pinned_collector_dial_refuses_ca_membership() {
    ambiguity(true).await;
}
#[tokio::test]
async fn ca_collector_dial_refuses_pinned_membership() {
    ambiguity(false).await;
}

async fn closed_wire_object(which: &str) {
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let node = fixture.config["sources"][0]["node"].as_str().unwrap();
    let mut snapshot = json!({"v":2,"node":node,"scope":"a".repeat(64),"observed_at":1000,"endpoints":[{"id":format!("fixture@{node}"),"node":node,"kind":"service","harness":"unknown","state":"registered"}],"truncated":false,"available":"available","activity":{"status":"disabled","complete":true}});
    let mut page = json!({"v":2,"node":node,"epoch":"fixture-epoch","scope":"a".repeat(64),"events":[{"sequence":1,"observed_at":1000,"persisted_at":1000,"kind":"message_recorded","available":"not_recorded"}],"next":1,"has_more":false,"gaps":[{"reason":"queue_loss","unknown_loss":true}],"available":true});
    let is_snapshot = matches!(which, "snapshot" | "endpoint");
    let positive = if is_snapshot { &snapshot } else { &page };
    fixture.set_response("200 OK", "", &serde_json::to_vec(positive).unwrap());
    if is_snapshot {
        client.snapshot(0).await.unwrap();
    } else {
        client.events(0, None, None, 0).await.unwrap();
    }
    match which {
        "event" => page["events"][0]["unexpected"] = json!("synthetic-wire-extra"),
        "gap" => page["gaps"][0]["unexpected"] = json!("synthetic-wire-extra"),
        "page" => page["unexpected"] = json!("synthetic-wire-extra"),
        "endpoint" => snapshot["endpoints"][0]["unexpected"] = json!("synthetic-wire-extra"),
        "snapshot" => snapshot["unexpected"] = json!("synthetic-wire-extra"),
        _ => panic!("unknown fixture object"),
    }
    reset_spacing(&client);
    fixture.set_response(
        "200 OK",
        "",
        &serde_json::to_vec(if is_snapshot { &snapshot } else { &page }).unwrap(),
    );
    let refused = if is_snapshot {
        matches!(client.snapshot(0).await, Err(Error::Malformed))
    } else {
        matches!(client.events(0, None, None, 0).await, Err(Error::Malformed))
    };
    assert!(refused, "incoming unknown field was accepted: {which}");
}
#[tokio::test]
async fn incoming_unknown_event_refuses() {
    closed_wire_object("event").await;
}
#[tokio::test]
async fn incoming_unknown_gap_refuses() {
    closed_wire_object("gap").await;
}
#[tokio::test]
async fn incoming_unknown_page_refuses() {
    closed_wire_object("page").await;
}
#[tokio::test]
async fn incoming_unknown_endpoint_refuses() {
    closed_wire_object("endpoint").await;
}
#[tokio::test]
async fn incoming_unknown_snapshot_refuses() {
    closed_wire_object("snapshot").await;
}
#[tokio::test]
async fn unknown_event_kinds_preserve_other_enum_refusals() {
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let mut page = json!({"v":2,"node":fixture.config["sources"][0]["node"],"epoch":"fixture-epoch","scope":"a".repeat(64),"events":[],"next":0,"has_more":false,"gaps":[],"available":true});
    fixture.set_response("200 OK", "", &serde_json::to_vec(&page).unwrap());
    client.events(0, None, None, 0).await.unwrap();
    page["events"] = json!([{"sequence":1,"observed_at":1000,"persisted_at":1000,"kind":"agent_read_completed","available":"not_recorded"}]);
    reset_spacing(&client);
    fixture.set_response("200 OK", "", &serde_json::to_vec(&page).unwrap());
    let decoded = client.events(0, None, None, 0).await.unwrap();
    assert_eq!(
        decoded.events[0].kind,
        crate::observe_export::EventKind::Unknown
    );
    page["events"][0]["outcome"] = json!("future_outcome");
    reset_spacing(&client);
    fixture.set_response("200 OK", "", &serde_json::to_vec(&page).unwrap());
    assert!(matches!(
        client.events(0, None, None, 0).await,
        Err(Error::Malformed)
    ));
}

fn use_relay(fixture: &mut Fixture) {
    let source = fixture.config["sources"][0].clone();
    fixture.config["sources"][0] = json!({"node":"leaf.fleet", "outbound_only":true,
        "relay":{"hub": format!("sha256:{}", crate::fed::normalize_pin(source["pin"].as_str().unwrap())),
        "leaf":"spiffe://fleet/ns/fleet/sa/leaf", "address":source["address"]}});
}
#[tokio::test]
async fn relay_config_closed_full_identity_and_no_mixed_mode() {
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    assert!(
        fixture.load().is_ok(),
        "canonical pinned relay configuration positive refused"
    );
    let valid = fixture.config.clone();
    for field in ["address", "pin", "ca", "identity"] {
        fixture.config = valid.clone();
        fixture.config["sources"][0][field] = json!("forbidden");
        assert!(
            fixture.load().is_err(),
            "mixed relay/direct {field} accepted"
        );
    }
    for field in ["hub", "leaf"] {
        for value in [
            "hub.node",
            "sha256:ABC",
            "spiffe://fleet/ns/*/sa/leaf",
            "sha256:00",
        ] {
            fixture.config = valid.clone();
            fixture.config["sources"][0]["relay"][field] = json!(value);
            assert!(
                fixture.load().is_err(),
                "noncanonical identity accepted: {field} {value}"
            );
        }
    }
    fixture.config = valid.clone();
    fixture.config["sources"][0]["relay"]["leaf"] = json!("spiffe://fleet/ns/other/sa/leaf");
    assert!(
        fixture.load().is_err(),
        "configured leaf was not bound to public node"
    );
    fixture.config = valid.clone();
    fixture.config["sources"][0]["relay"]["extra"] = json!(true);
    assert!(fixture.load().is_err(), "relay unknown field accepted");
    fixture.config = valid.clone();
    fixture.config["sources"][0]["relay"]["leaf"] =
        fixture.config["sources"][0]["relay"]["hub"].clone();
    fixture.config["sources"][0]["node"] = json!(crate::node::node_name_from_pin(
        fixture.config["sources"][0]["relay"]["hub"]
            .as_str()
            .unwrap()
    )
    .unwrap());
    assert!(
        fixture.load().is_err(),
        "relay identical full hub and leaf identities accepted"
    );
    fixture.config = valid.clone();
    fixture.config["sources"][0]["relay"]["address"] = json!("");
    assert!(fixture.load().is_err(), "relay empty address accepted");
    fixture.config = valid.clone();
    fixture.config["sources"][0]["relay"]["ca"] = json!("unexpected-ca.pem");
    assert!(
        fixture.load().is_err(),
        "relay canonical SPKI hub with unexpected CA accepted"
    );
    fixture.config = valid;
    assert!(
        fixture.load().is_ok(),
        "canonical pinned relay neighbor positive refused after CA refusal"
    );
    fixture.config["sources"][0]["relay"]["hub"] = json!("spiffe://fleet/host/hub/user/owner");
    assert!(fixture.load().is_err(), "URI hub without CA accepted");
}
#[tokio::test]
async fn relay_transport_fixed_status_path_and_no_bearer() {
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    for (status, expected) in [
        ("501 Not Implemented", Error::Unsupported),
        ("503 Service Unavailable", Error::Unavailable),
        ("400 Bad Request", Error::Malformed),
        ("403 Forbidden", Error::Denied),
        ("429 Too Many Requests", Error::RateLimited(2)),
    ] {
        fixture.set_response(status, "", b"");
        let client = Client::new(&fixture.load().unwrap()).unwrap();
        assert!(
            matches!(client.snapshot(0).await, Err(actual) if actual == expected),
            "relay HTTP status misclassified: {status}"
        );
        let ledger = fixture.ledger.lock().unwrap();
        let request = ledger.last().unwrap();
        assert!(
            request.starts_with("GET /fed/v2/observe/relay/leaf.fleet/snapshot?v=2&labels=false "),
            "relay request did not use configured leaf snapshot path: {status}"
        );
        assert!(
            !request.to_ascii_lowercase().contains("authorization:"),
            "human bearer crossed relay polling wire: {status}"
        );
        assert!(
            !request.to_ascii_lowercase().contains("origin"),
            "caller origin header crossed relay polling wire: {status}"
        );
    }
    let calls = fixture.requests.load(Ordering::SeqCst);
    assert_eq!(calls, 5, "relay failure triggered direct/custody fallback");
}
#[tokio::test]
async fn relay_snapshot_and_event_share_source_admission() {
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    fixture.set_response("503 Service Unavailable", "", b"");
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    assert!(
        matches!(client.snapshot(0).await, Err(Error::Unavailable)),
        "configured relay source unexpectedly unsupported"
    );
    assert!(
        matches!(client.events(0, None, None, 0).await, Err(Error::Pending)),
        "relay snapshot/event spacing bypassed"
    );
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        1,
        "source spacing refusal reached relay exporter"
    );
}

#[tokio::test]
async fn relay_equal_display_hubs_keep_independent_full_identity_bindings() {
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    let mut config = fixture.net.config.clone();
    let route = |leaf: &str, hub: &str| {
        json!({"node":format!("{leaf}.fleet"),"relay":{
        "hub":hub,"leaf":format!("spiffe://fleet/ns/fleet/sa/{leaf}"),
        "address":fixture.net.config["sources"][0]["address"],"ca":fixture.ca_file}})
    };
    config["sources"] = json!([
        route("one", SERVER_IDENTITY),
        route("two", "spiffe://other/host/node/user/owner")
    ]);
    std::fs::write(&fixture.net.config_file, config.to_string()).unwrap();
    let client = Client::new(&Config::load(&fixture.net.config_file).unwrap()).unwrap();
    assert_eq!(
        client.sources[0].server_name, client.sources[1].server_name,
        "equal-display hub fixture did not share derived display name"
    );
    assert!(
        client
            .get(0, "/fed/v2/observe/snapshot".into())
            .await
            .is_ok(),
        "second hub overwrote first full identity"
    );
    assert!(
        matches!(
            client.get(1, "/fed/v2/observe/snapshot".into()).await,
            Err(Error::Unavailable)
        ),
        "wrong full hub identity accepted"
    );
}
#[tokio::test]
async fn mixed_direct_and_relay_share_global_admission() {
    let mut direct = Fixture::new().await;
    let original = direct.config["sources"][0].clone();
    use_relay(&mut direct);
    let relay = direct.config["sources"][0].clone();
    direct.config["sources"] = json!([original, relay]);
    let mut client = Client::new(&direct.load().unwrap()).unwrap();
    for i in 2..9 {
        let source = &client.sources[i % 2];
        client.sources.push(Source {
            node: source.node.clone(),
            relay: source.relay.clone(),
            server_name: source.server_name.clone(),
            labels: false,
            supported: true,
            peer: source.peer.clone(),
            connector: source.connector.clone(),
            ca_anchor_sha256: source.ca_anchor_sha256,
            slot: Arc::new(Semaphore::new(1)),
            effect_slot: Arc::new(Semaphore::new(1)),
            harness_live_slot: Arc::new(Semaphore::new(1)),
            event_stream_slot: Arc::new(Semaphore::new(1)),
            event_stream_supported: AtomicBool::new(false),
            last_start: Mutex::new(None),
            text_unsupported_at: Mutex::new(None),
            projection_cooldown: Mutex::new(None),
        });
    }
    direct.hold.store(true, Ordering::SeqCst);
    let client = Arc::new(client);
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..8 {
        let client = client.clone();
        tasks.spawn(async move { client.get(i, "/fed/v2/observe/snapshot".into()).await });
    }
    observed(&direct, 8).await;
    assert!(
        matches!(client.snapshot(8).await, Err(Error::Pending)),
        "mixed direct/relay global admission exceeded eight"
    );
    assert_eq!(
        direct.requests.load(Ordering::SeqCst),
        8,
        "ninth mixed-mode request reached exporter while global admission was full"
    );
    direct.hold.store(false, Ordering::SeqCst);
    while let Some(result) = tasks.join_next().await {
        assert!(
            result.unwrap().is_ok(),
            "admitted mixed direct/relay positive request failed"
        );
    }
}

#[tokio::test]
async fn relay_configured_pin_refuses_other_spki() {
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    let good = Client::new(&fixture.load().unwrap()).unwrap();
    assert!(
        good.get(0, "/fed/v2/observe/snapshot".into()).await.is_ok(),
        "configured relay SPKI positive refused before wrong-SPKI control"
    );
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fixture.config["sources"][0]["relay"]["hub"] = json!(format!(
        "sha256:{}",
        crate::fed::spki_sha256_from_der(other.cert.der()).unwrap()
    ));
    let wrong = Client::new(&fixture.load().unwrap()).unwrap();
    let result = wrong.snapshot(0).await;
    assert!(result.is_err(), "relay wrong configured SPKI was accepted");
    assert!(
        matches!(result, Err(Error::Unavailable)),
        "relay wrong-SPKI refusal classification changed"
    );
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        1,
        "wrong hub pin reached exporter"
    );
}
#[tokio::test]
async fn relay_dto_binding_and_future_kind_persist_configured_origin() {
    use crate::observe_collector_store::{NodePolicy, Store, StoreError};
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let node = "leaf.fleet";
    let origin = client.sources[0].relay.clone().unwrap();
    let store = Store::open(
        &fixture._directory.path().join("relay-state"),
        vec![NodePolicy {
            node: node.into(),
            relay: Some(origin.clone()),
            labels: false,
            supported: true,
        }],
        Arc::new(|| 1000),
    )
    .unwrap();
    let snapshot = json!({"v":2,"node":node,"scope":"a".repeat(64),"observed_at":1000,"endpoints":[],"truncated":false,"available":"available","activity":{"status":"disabled","complete":true}});
    fixture.set_response("200 OK", "", &serde_json::to_vec(&snapshot).unwrap());
    store
        .ingest_snapshot(node, client.snapshot(0).await.unwrap())
        .unwrap();
    let page = json!({"v":2,"node":node,"epoch":"relay-fixture","scope":"a".repeat(64),"events":[{"sequence":1,"observed_at":1000,"persisted_at":1000,"kind":"future_relay_fixture","available":"not_recorded"}],"next":1,"has_more":false,"gaps":[],"available":true});
    fixture.set_response("200 OK", "", &serde_json::to_vec(&page).unwrap());
    reset_spacing(&client);
    store
        .ingest_decoded_page(
            node,
            &store.cursor(node).unwrap(),
            client.events_decoded(0, None, None, 0).await.unwrap(),
        )
        .unwrap();
    let view = store.view(Some(node), 200).unwrap().pop().unwrap();
    assert_eq!(
        view.events[0].event.kind,
        crate::observe_export::EventKind::Unknown,
        "relay future event kind did not use fixed unknown enum"
    );
    assert_eq!(
        view.events[0].origin_hub.as_deref(),
        Some(origin.hub.as_str()),
        "relay event lost configured hub origin"
    );
    assert_eq!(
        view.latest_snapshot.as_ref().unwrap().origin_hub.as_deref(),
        Some(origin.hub.as_str()),
        "relay snapshot lost configured hub origin"
    );
    for actual in ["other.fleet", &client.sources[0].server_name] {
        let mut forged = snapshot.clone();
        forged["node"] = json!(actual);
        fixture.set_response("200 OK", "", &serde_json::to_vec(&forged).unwrap());
        reset_spacing(&client);
        assert!(
            matches!(
                store.ingest_snapshot(node, client.snapshot(0).await.unwrap()),
                Err(StoreError::Invalid)
            ),
            "snapshot DTO node substitution accepted"
        );
        let mut forged = page.clone();
        forged["node"] = json!(actual);
        fixture.set_response("200 OK", "", &serde_json::to_vec(&forged).unwrap());
        reset_spacing(&client);
        assert!(
            matches!(
                store.ingest_decoded_page(
                    node,
                    &store.cursor(node).unwrap(),
                    client.events_decoded(0, None, None, 1).await.unwrap()
                ),
                Err(StoreError::Invalid)
            ),
            "events DTO node substitution accepted"
        );
    }
    let mut extra = page.clone();
    extra["events"][0]["body"] = json!("synthetic-not-metadata");
    fixture.set_response("200 OK", "", &serde_json::to_vec(&extra).unwrap());
    reset_spacing(&client);
    assert!(
        client.events_decoded(0, None, None, 1).await.is_err(),
        "relay unknown kind admitted body field"
    );
    assert_eq!(
        store.cursor(node).unwrap().next,
        1,
        "relay refused DTO changed committed cursor"
    );
    assert_eq!(
        store.view(Some(node), 200).unwrap()[0].events.len(),
        1,
        "relay refused DTO changed retained event rows"
    );
    store
        .unavailable(
            node,
            crate::observe_collector_store::UnavailableKind::Timeout,
        )
        .unwrap();
    let stale = store.view(Some(node), 200).unwrap().pop().unwrap();
    assert_eq!(
        stale.status,
        crate::observe_collector_store::NodeStatus::Stale,
        "relay timeout invented healthy state instead of validated stale history"
    );
    assert_eq!(
        stale.events[0].origin_hub.as_deref(),
        Some(origin.hub.as_str()),
        "relay stale event lost configured hub origin"
    );
    let html = crate::observe_collector_web::render(
        std::slice::from_ref(&stale),
        Some(&stale),
        crate::observe_collector_web::Filter {
            node: Some(0),
            page: 0,
        },
    );
    assert!(
        html.contains(&format!("via {} (hub-attested)", origin.hub)),
        "relay stale view omitted configured via-hub attestation"
    );
    assert!(
        html.contains("unknown event kind (newer node)"),
        "relay future kind omitted fixed unknown caption"
    );
    assert!(
        !html.contains("future_relay_fixture"),
        "relay future wire kind leaked into owner caption"
    );
}

#[tokio::test]
async fn relay_response_body_bound_has_exact_control() {
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    fixture.set_response("200 OK", "", &vec![b'x'; 256 * 1024]);
    let exact = client.get(0, "/fed/v2/observe/snapshot".into()).await;
    assert!(exact.is_ok(), "relay exact body boundary refused");
    assert_eq!(
        exact.unwrap().len(),
        256 * 1024,
        "relay exact body response was truncated"
    );
    fixture.set_response("200 OK", "", &vec![b'x'; 256 * 1024 + 1]);
    reset_spacing(&client);
    let oversized = client.get(0, "/fed/v2/observe/snapshot".into()).await;
    assert!(oversized.is_err(), "relay oversized body accepted");
    assert!(
        matches!(oversized, Err(Error::Malformed)),
        "relay oversized body refusal classification changed"
    );
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        2,
        "relay body-bound controls did not each reach exporter once"
    );
}

#[tokio::test]
async fn relay_equal_display_hubs_at_distinct_addresses_both_succeed() {
    let identities = [SERVER_IDENTITY, "spiffe://other/host/node/user/owner"];
    let first = CaFixture::new(&[identities[0]], "valid").await;
    let key = rcgen::KeyPair::from_pem(
        &std::fs::read_to_string(first.net._directory.path().join("client.key")).unwrap(),
    )
    .unwrap();
    let second = CaFixture::with_client_key(&[identities[1]], "valid", Some(key)).await;
    let fixtures = [&first, &second];
    let mut config = first.net.config.clone();
    let mut sources = Vec::new();
    for (index, fixture) in fixtures.iter().enumerate() {
        let leaf = format!("leaf{index}.fleet");
        sources.push(json!({"node":leaf,"relay":{"hub":identities[index],"leaf":format!("spiffe://fleet/ns/fleet/sa/leaf{index}"),"address":fixture.net.config["sources"][0]["address"],"ca":fixture.ca_file}}));
        fixture.net.set_response("200 OK","",&serde_json::to_vec(&json!({"v":2,"node":leaf,"scope":"a".repeat(64),"observed_at":1000,"endpoints":[],"truncated":false,"available":"available","activity":{"status":"disabled","complete":true}})).unwrap());
    }
    assert_ne!(
        sources[0]["relay"]["address"], sources[1]["relay"]["address"],
        "distinct-address hub fixture accidentally reused one endpoint"
    );
    config["sources"] = json!(sources);
    std::fs::write(&first.net.config_file, config.to_string()).unwrap();
    let client = Client::new(&Config::load(&first.net.config_file).unwrap()).unwrap();
    assert_eq!(
        client.sources[0].server_name, client.sources[1].server_name,
        "equal-display hub fixture did not share derived display name"
    );
    for (index, fixture) in fixtures.iter().enumerate() {
        let response = client.snapshot(index).await;
        assert!(
            response.is_ok(),
            "configured distinct relay hub address TLS positive refused: hub {index}"
        );
        assert_eq!(
            response.unwrap().node,
            format!("leaf{index}.fleet"),
            "configured hub destination was overwritten"
        );
        assert_eq!(
            fixture.net.requests.load(Ordering::SeqCst),
            1,
            "configured distinct hub destination was not contacted exactly once: hub {index}"
        );
        assert!(
            fixture.net.ledger.lock().unwrap()[0].starts_with(&format!(
                "GET /fed/v2/observe/relay/leaf{index}.fleet/snapshot?v=2&labels=false "
            )),
            "distinct hub destination received wrong configured leaf path: hub {index}"
        );
    }
    config["sources"][0]["relay"]["hub"] = json!(identities[1]);
    std::fs::write(&first.net.config_file, config.to_string()).unwrap();
    let crossed = Client::new(&Config::load(&first.net.config_file).unwrap()).unwrap();
    assert!(
        matches!(crossed.snapshot(0).await, Err(Error::Unavailable)),
        "crossed full hub URI accepted at first address"
    );
    assert_eq!(
        first.net.requests.load(Ordering::SeqCst),
        1,
        "crossed hub URI reached exporter"
    );
    assert_eq!(
        second.net.requests.load(Ordering::SeqCst),
        1,
        "crossed URI control contacted the second hub unexpectedly"
    );
}

#[tokio::test]
async fn direct_400_and_501_remain_unavailable() {
    let fixture = Fixture::new().await;
    for status in ["400 Bad Request", "501 Not Implemented"] {
        fixture.set_response(status, "", b"");
        let client = Client::new(&fixture.load().unwrap()).unwrap();
        assert!(
            matches!(client.snapshot(0).await, Err(Error::Unavailable)),
            "direct HTTP status behavior changed: {status}"
        );
    }
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        2,
        "direct status controls did not each reach exporter once"
    );
}

#[tokio::test]
async fn ca_relay_source_yields_leaf_descriptor() {
    use crate::observe_collector_store::{NodePolicy, RelayOrigin, Store};
    let fixture = CaFixture::new(&[SERVER_IDENTITY], "valid").await;
    let leaf_node = "xmsg-gateway.leaves";
    let leaf_identity = "spiffe://example.org/ns/leaves/sa/xmsg-gateway";
    let mut config = fixture.net.config.clone();
    config["sources"] = json!([{
        "node": leaf_node,
        "outbound_only": true,
        "relay": {
            "hub": SERVER_IDENTITY,
            "leaf": leaf_identity,
            "address": fixture.net.config["sources"][0]["address"],
            "ca": fixture.ca_file
        }
    }]);
    std::fs::write(&fixture.net.config_file, config.to_string()).unwrap();
    let loaded = Config::load(&fixture.net.config_file).unwrap();
    let client = Client::new(&loaded).unwrap();
    assert_eq!(client.sources.len(), 1);
    assert_eq!(client.sources[0].node, leaf_node);
    assert!(client.sources[0].supported);
    assert_eq!(
        client.sources[0].relay,
        Some(RelayOrigin {
            hub: SERVER_IDENTITY.to_string(),
            leaf: leaf_identity.to_string(),
        })
    );

    let snapshot = json!({
        "v": 2,
        "node": leaf_node,
        "scope": "a".repeat(64),
        "observed_at": 1000,
        "endpoints": [],
        "truncated": false,
        "available": "available",
        "activity": { "status": "disabled", "complete": true }
    });
    fixture
        .net
        .set_response("200 OK", "", &serde_json::to_vec(&snapshot).unwrap());
    let store = Store::open(
        &fixture.net._directory.path().join("ca-relay-state"),
        vec![NodePolicy {
            node: leaf_node.into(),
            relay: client.sources[0].relay.clone(),
            labels: false,
            supported: true,
        }],
        Arc::new(|| 1000),
    )
    .unwrap();
    let fetched = client.snapshot(0).await.unwrap();
    assert_eq!(fetched.node, leaf_node);
    store.ingest_snapshot(leaf_node, fetched).unwrap();
    let view = store.view(Some(leaf_node), 200).unwrap().pop().unwrap();
    assert_eq!(view.node, leaf_node);
    assert_eq!(view.origin_hub.as_deref(), Some(SERVER_IDENTITY));
}

#[tokio::test]
async fn gate431_reply_text_exempt_from_poll_gate() {
    let client = Client {
        #[cfg(feature = "mc-contracts")]
        origin: None,
        projection_clock: None,
        observe_poll_interval: Duration::from_secs(2),
        snapshot_interval: Duration::from_secs(30),
        sources: vec![Source {
            node: "n1".into(),
            labels: false,
            supported: true,
            server_name: "n1".into(),
            relay: None,
            peer: None,
            connector: None,
            ca_anchor_sha256: None,
            slot: Arc::new(Semaphore::new(1)),
            effect_slot: Arc::new(Semaphore::new(1)),
            harness_live_slot: Arc::new(Semaphore::new(1)),
            event_stream_slot: Arc::new(Semaphore::new(1)),
            event_stream_supported: AtomicBool::new(false),
            last_start: Mutex::new(None),
            text_unsupported_at: Mutex::new(None),
            projection_cooldown: Mutex::new(None),
        }],
        slots: Arc::new(Semaphore::new(8)),
        harness_live_slots: Arc::new(Semaphore::new(4)),
        event_stream_slots: Arc::new(Semaphore::new(1)),
    };

    // 1. reply_text must not populate last_start.
    let err = client.reply_text("n1", "m-1", None).await.unwrap_err();
    assert!(matches!(err, Error::Configuration));
    assert!(client.sources[0].last_start.lock().unwrap().is_none());

    // 2. When poll gate is active, events_decoded returns Pending, while reply_text bypasses it.
    *client.sources[0].last_start.lock().unwrap() = Some(Instant::now());
    let Err(poll_err) = client.events_decoded(0, None, None, 0).await else {
        panic!("expected Pending from 2s poll gate");
    };
    assert!(matches!(poll_err, Error::Pending));
    let reply_err = client.reply_text("n1", "m-1", None).await.unwrap_err();
    assert!(matches!(reply_err, Error::Configuration));
    let body_err = client.message_body("n1", "m-1").await.unwrap_err();
    assert!(matches!(body_err, Error::Configuration));
}

#[tokio::test]
async fn msgbody_collector_client_never_logs_a_fetched_body() {
    #[derive(Clone)]
    struct Logs(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = Logs(Arc::new(Mutex::new(Vec::new())));
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let canary = format!(
        "MSGBODY_COLLECTOR_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let node = client.sources[0].node.clone();
    let body = json!({
        "v": 2, "node": node, "message_id": "m-1",
        "body": {"created_at": 1, "text": canary, "truncated": false}
    })
    .to_string();
    fixture.set_response("200 OK", "", body.as_bytes());
    let fetched = client.message_body(&node, "m-1").await.unwrap();
    assert_eq!(
        fetched.body.unwrap().text,
        canary,
        "the real client fetched the body"
    );
    let leaked = |logs: &Logs| {
        let bytes = logs.0.lock().unwrap();
        bytes.windows(canary.len()).any(|w| w == canary.as_bytes())
    };
    assert!(!leaked(&logs), "the collector's client logged a body");
    tracing::trace!("collector log control {canary}");
    assert!(leaked(&logs), "log scanner control did not fire");
}

#[tokio::test]
async fn remote_executor_poll_floor_is_enforced_on_startup() {
    let mut fixture = Fixture::new().await;
    let node = fixture.config["sources"][0]["node"].clone();
    fixture.config.as_object_mut().unwrap().remove("auth");
    fixture.config["mission_control"] = json!({
        "public_origin":"https://collector.example",
        "issuer":"https://owner.invalid",
        "client_id":"web-client",
        "redirect_uri":"https://collector.example/login/callback",
        "native_client_id":"tui-client",
        "remote_executors":[{"node":node,"observe":true,"poll_ms":999,
            "actor":{"iss":"https://owner.invalid","sub":"owner"}}],
    });
    assert_eq!(
        fixture.load().err(),
        Some(Error::Configuration),
        "startup accepted a 999 ms poll"
    );
    fixture.config["mission_control"]["remote_executors"][0]["poll_ms"] = json!(1000);
    assert!(fixture.load().is_ok(), "startup refused the 1000 ms floor");
}

#[tokio::test]
async fn remote_executor_poll_publishes_unreachable_after_five_busy_cycles() {
    use crate::mission_control::executor_wire::{
        ExecutorAvailability, ExecutorPoller, RemoteActorConfig, RemoteExecutorConfig,
    };
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let node = client.sources[0].node.clone();
    let mut reply: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/vectors/executor-lifecycle/v1/list_reply.json"
    ))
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
            sub: "s".into(),
        },
    };
    let mut poller = ExecutorPoller::new(node, std::path::PathBuf::new());
    let held = client.sources[0].slot.clone().try_acquire_owned().unwrap();
    assert!(
        client
            .poll_remote_executor(&mut poller, &remote, 1_000)
            .await
            .is_none(),
        "a busy slot published an executor view"
    );
    drop(held);
    // Control: the slot free, the next poll (request mc-poll-2) reaches the node.
    reply["request_id"] = json!("mc-poll-2");
    reply["receipt"]["request_id"] = json!("mc-poll-2");
    let answer = json!({"forwarded":true,"reply":{"status":"ok","result":reply}}).to_string();
    fixture.set_response("200 OK", "", answer.as_bytes());
    let view = client
        .poll_remote_executor(&mut poller, &remote, 1_000)
        .await
        .expect("a free slot polls");
    assert_eq!(
        view.available,
        ExecutorAvailability::Ok,
        "{:?}",
        view.available
    );
    assert_eq!(view.sessions.len(), 1);

    let last_observed = view.observed_at;
    let held = client.sources[0].slot.clone().try_acquire_owned().unwrap();
    for cycle in 1..5 {
        let skipped = client
            .poll_remote_executor(&mut poller, &remote, last_observed + cycle * 1000)
            .await;
        assert!(skipped.is_none(), "busy cycle {cycle} published too early");
    }
    let unavailable = client
        .poll_remote_executor(&mut poller, &remote, last_observed + 5000)
        .await
        .expect("the fifth busy cycle did not publish an executor view");
    assert_eq!(unavailable.available, ExecutorAvailability::Unreachable);
    assert_eq!(unavailable.observed_at, last_observed);
    assert_eq!(unavailable.sessions, view.sessions);
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);
    drop(held);

    reply["request_id"] = json!("mc-poll-8");
    reply["receipt"]["request_id"] = json!("mc-poll-8");
    reply["list"]["observed_at"] = json!(last_observed / 1000 + 6);
    let answer = json!({"forwarded":true,"reply":{"status":"ok","result":reply}}).to_string();
    fixture.set_response("200 OK", "", answer.as_bytes());
    let recovered = client
        .poll_remote_executor(&mut poller, &remote, last_observed + 6000)
        .await
        .expect("the recovered source did not publish");
    assert_eq!(recovered.available, ExecutorAvailability::Ok);
    assert_eq!(recovered.observed_at, last_observed + 6000);
    let _held = client.sources[0].slot.clone().try_acquire_owned().unwrap();
    assert!(client
        .poll_remote_executor(&mut poller, &remote, last_observed + 7000)
        .await
        .is_none());
}

#[tokio::test]
async fn executor_stop_reaches_node_while_observation_poll_is_in_flight() {
    use crate::mission_control::executor_wire::ExchangeError;

    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let node = &client.sources[0].node;
    let body = json!({
        "actor": {"iss":"https://issuer.fixture","sub":"subject-1","class":"owner","grant":"execute"},
        "requested_at": 1,
        "call": {"request": {
            "version": 1,
            "request_id": "vec-stop-ok",
            "target": {"kind":"execution","session_id":"session-1","generation":1},
            "verb": "stop",
            "args": {},
            "deadline": null
        }}
    });
    let reply = include_str!("../tests/vectors/executor-lifecycle/v1/stop_admitted_reply.json");
    let answer = format!(r#"{{"forwarded":true,"reply":{reply}}}"#);
    fixture.set_response("200 OK", "", answer.as_bytes());
    fixture.hold.store(true, Ordering::SeqCst);
    let poll = client.snapshot(0);
    tokio::pin!(poll);
    tokio::select! {
        result = &mut poll => panic!("observation poll returned early: {result:?}"),
        started = tokio::time::timeout(Duration::from_secs(2), fixture.wait_for_requests(1)) => {
            started.expect("observation poll never reached the node");
        }
    }

    let stop = client.executor_effect(node, &body, || true);
    tokio::pin!(stop);
    tokio::select! {
        result = &mut stop => panic!("Stop returned before forwarding: {result:?}"),
        forwarded = tokio::time::timeout(Duration::from_secs(2), fixture.wait_for_requests(2)) => {
            forwarded.expect("Stop never reached the node while the poll was held");
        }
    }
    assert!(matches!(
        client
            .executor_effect(node, &body, || panic!("second effect attempted a write"))
            .await,
        Err(ExchangeError::Unreachable)
    ));
    fixture.hold.store(false, Ordering::SeqCst);
    assert_eq!(stop.await.unwrap(), answer.as_bytes());
    let ledger = fixture.ledger.lock().unwrap();
    assert_eq!(ledger.len(), 2);
    assert!(ledger[0].starts_with("GET /fed/v2/observe/snapshot?v=2&labels=false "));
    assert!(ledger[1].starts_with("POST /fed/v2/executor/call "));
}

#[tokio::test]
async fn executor_effect_connect_refused_and_mtls_post_write_cut() {
    use crate::mission_control::executor_wire::ExchangeError;

    let mut fixture = Fixture::new().await;
    let node = fixture.config["sources"][0]["node"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = json!({"request": "probe"});
    let address = fixture.config["sources"][0]["address"].clone();
    fixture.set_response("200 OK", "", b"completed");
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    assert!(matches!(
        client.executor_effect(&node, &body, || true).await,
        Ok(answer) if answer == b"completed"
    ));

    *fixture.reply.lock().unwrap() = VecDeque::from([Vec::new()]);
    use crate::mission_control::executor_wire::TransportPhase;
    let (phase, progress) = tokio::sync::watch::channel(TransportPhase::Connecting);
    let cut = client
        .executor_effect_tracked(&node, &body, phase, || true)
        .await;
    assert_eq!(*progress.borrow(), TransportPhase::Sent);
    assert!(
        matches!(cut, Err(ExchangeError::Ambiguous)),
        "FS-8: collector-node post-write cut must be ambiguous"
    );
    {
        let ledger = fixture.ledger.lock().unwrap();
        assert_eq!(ledger.len(), 2);
        assert!(ledger
            .iter()
            .all(|request| request.starts_with("POST /fed/v2/executor/call ")));
    }

    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    fixture.config["sources"][0]["address"] = json!(closed.local_addr().unwrap());
    assert_ne!(fixture.config["sources"][0]["address"], address);
    let unreachable = Client::new(&fixture.load().unwrap()).unwrap();
    let (phase, progress) = tokio::sync::watch::channel(TransportPhase::Connecting);
    assert!(matches!(
        unreachable
            .executor_effect_tracked(&node, &body, phase, || panic!("no write may be attempted"))
            .await,
        Err(ExchangeError::Unreachable)
    ));
    assert_eq!(*progress.borrow(), TransportPhase::Connecting);
}

#[tokio::test]
async fn executor_effect_withdrawal_after_mtls_writes_zero_request_bytes() {
    use crate::mission_control::executor_wire::ExchangeError;

    let fixture = Fixture::new().await;
    let node = fixture.config["sources"][0]["node"].as_str().unwrap();
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    assert!(
        matches!(
            client.executor_effect(node, &json!({}), || false).await,
            Err(ExchangeError::Withdrawn)
        ),
        "withdrawn effect must stop at the first request write"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.empty_requests.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("mTLS peer did not observe an empty request");
    assert!(fixture.ledger.lock().unwrap().is_empty());
}

#[tokio::test]
async fn executor_effect_refuses_relay_before_connect() {
    use crate::mission_control::executor_wire::ExchangeError;

    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    let node = fixture.config["sources"][0]["node"].as_str().unwrap();
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    assert!(
        matches!(
            client
                .executor_effect(node, &json!({}), || panic!(
                    "relay must be rejected before writing"
                ))
                .await,
            Err(ExchangeError::Unreachable)
        ),
        "FS-11: an executor effect must never use a relay source"
    );
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rs1b_collector_relay_source_routes_list_only_and_refuses_effects() {
    let mut fixture = Fixture::new().await;
    use_relay(&mut fixture);
    let node = fixture.config["sources"][0]["node"]
        .as_str()
        .unwrap()
        .to_owned();
    let client = Client::new(&fixture.load().unwrap()).unwrap();

    // Non-list verb is refused locally with 0 requests sent.
    let dispatch_body = json!({
        "actor": {"iss": "https://mc", "sub": "alice", "class": "collector", "grant": "executor_observe"},
        "call": {"request": {"verb": "dispatch", "request_id": "r1"}}
    });
    assert!(matches!(
        client.executor_call(&node, &dispatch_body).await,
        Err(Error::Configuration)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);

    // list verb routes to /fed/v2/observe/relay/{node}/executor-list.
    fixture.set_response(
        "200 OK",
        "Content-Type: application/json\r\n",
        br#"{"forwarded":true,"reply":{"status":"ok","sessions":[]}}"#,
    );
    let list_body = json!({
        "actor": {"iss": "https://mc", "sub": "alice", "class": "collector", "grant": "executor_observe"},
        "call": {"request": {"verb": "list", "request_id": "r2"}}
    });
    let resp = client.executor_call(&node, &list_body).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&resp).unwrap(),
        json!({"forwarded": true, "reply": {"status": "ok", "sessions": []}})
    );
    {
        let reqs = fixture.ledger.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with(&format!("POST /fed/v2/observe/relay/{node}/executor-list ")),
            "{}",
            reqs[0]
        );
    }

    // P1: Config::load with a relay source + observe-only remote_executors loads,
    // while adding commands (or live_view/pane/observe=false) refuses.
    fixture.config.as_object_mut().unwrap().remove("auth");
    fixture.config["mission_control"] = json!({
        "public_origin": "https://collector.example",
        "issuer": "https://owner.invalid",
        "client_id": "web-client",
        "redirect_uri": "https://collector.example/login/callback",
        "native_client_id": "tui-client",
        "remote_executors": [{
            "node": node,
            "observe": true,
            "commands": [],
            "live_view": false,
            "pane": false,
            "actor": {"iss": "https://mc", "sub": "alice"},
            "poll_ms": 5000
        }]
    });
    assert!(fixture.load().is_ok());

    fixture.config["mission_control"]["remote_executors"][0]["commands"] = json!(["dispatch"]);
    assert_eq!(fixture.load().err(), Some(Error::Configuration));
}

#[tokio::test]
async fn projection_polls_share_upstream_retry_after() {
    let fixture = Fixture::new().await;
    let config = fixture.load().unwrap();
    let client = Client::new(&config).unwrap();
    let node = &config.sources[0].node;
    let list = json!({"call":{"request":{"verb":"list"}}});
    fixture.set_responses(&[
        ("429 Too Many Requests", "Retry-After: 3\r\n", b""),
        ("200 OK", "Retry-After: 2\r\n", b"{}"),
        ("200 OK", "", b"{}"),
    ]);
    assert!(matches!(
        client.snapshot(0).await,
        Err(Error::RateLimited(3))
    ));
    for _ in 0..3 {
        assert_eq!(client.executor_call(node, &list).await, Err(Error::Pending));
    }
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);
    let cooldown = &client.sources[0].projection_cooldown;
    *cooldown.lock().unwrap() = Some(Instant::now());
    assert_eq!(
        client.executor_call(node, &list).await,
        Err(Error::RateLimited(2))
    );
    assert!(matches!(client.snapshot(0).await, Err(Error::Pending)));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 2);
    *cooldown.lock().unwrap() = Some(Instant::now());
    assert_eq!(client.executor_call(node, &list).await.unwrap(), b"{}");
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn harness_tail_negotiates_legacy_only_on_first_page() {
    let fixture = Fixture::new().await;
    let config = fixture.load().unwrap();
    let node = config.sources[0].node.clone();
    let client = Client::new(&config).unwrap();
    let legacy = br#"{"events":[],"ignored_records":0,"oversized_records":0,"malformed_records":0,"earlier_window_omitted":false,"incomplete_tail":false}"#;
    fixture.set_responses(&[("400 Bad Request", "", b""), ("200 OK", "", legacy)]);
    let mut query = crate::harness_transcript::Query {
        session: "33333333-3333-4333-8333-333333333333".into(),
        scope: "b".repeat(32),
        cursor: None,
        page: 1,
        newest_first: true,
        live_before: None,
        expected: None,
        audience: crate::observe_export::Audience::Owner,
    };
    let page = client
        .harness_transcript(&node, &query, || Ok(()))
        .await
        .unwrap();
    assert!(!page.newest_first);
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 2);

    fixture.set_response("403 Forbidden", "", b"");
    assert!(matches!(
        client.harness_transcript(&node, &query, || Ok(())).await,
        Err(Error::Denied)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 3);

    fixture.set_response("400 Bad Request", "", b"");
    query.page = 2;
    query.cursor = Some("c".repeat(32));
    assert!(matches!(
        client.harness_transcript(&node, &query, || Ok(())).await,
        Err(Error::LegacyHarnessTranscript)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn text_read_waits_for_a_held_slot_without_sending_twice() {
    let fixture = Fixture::new().await;
    let client = Client::new(&fixture.load().unwrap()).unwrap();
    let source = &client.sources[0];
    let permit = source.slot.clone().try_acquire_owned().unwrap();
    let items = [crate::observe_texts::TextQuery {
        message_id: "held-text".into(),
        seq: None,
        receipt: None,
    }];
    fixture.set_response(
        "200 OK",
        "",
        &serde_json::to_vec(&json!({
            "v":2,"node":source.node,"items":[{"message_id":"held-text","status":"ok"}]
        }))
        .unwrap(),
    );
    let read = client.texts(&source.node, &items);
    tokio::pin!(read);
    let first_poll = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(read.as_mut(), cx))
    })
    .await;
    assert!(first_poll.is_pending());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let after_wait = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(read.as_mut(), cx))
    })
    .await;
    assert!(after_wait.is_pending(), "{after_wait:?}");
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);
    drop(permit);
    assert_eq!(read.await.unwrap().items.len(), 1);
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn harness_page_recovers_the_same_cursor_after_a_partial_response() {
    let fixture = Fixture::new().await;
    let config = fixture.load().unwrap();
    let node = &config.sources[0].node;
    let client = Client::new(&config).unwrap();
    let query = crate::harness_transcript::Query {
        session: "33333333-3333-4333-8333-333333333333".into(),
        scope: "b".repeat(32),
        cursor: Some("c".repeat(32)),
        page: 2,
        newest_first: false,
        live_before: None,
        expected: None,
        audience: crate::observe_export::Audience::Owner,
    };
    let page = br#"{"events":[],"ignored_records":0,"oversized_records":0,"malformed_records":0,"earlier_window_omitted":false,"incomplete_tail":false}"#;
    let truncated = response_bytes("200 OK", "", page);
    let cut_then = |reply| {
        fixture.set_raw_responses(vec![truncated[..truncated.len() - 5].to_vec(), reply]);
        fixture.cut_response.store(true, Ordering::SeqCst);
    };
    cut_then(response_bytes("200 OK", "", page));
    let response = client.harness_transcript(node, &query, || Ok(())).await;
    assert!(
        response.is_ok(),
        "interrupted page should recover: {response:?}"
    );
    {
        let ledger = fixture.ledger.lock().unwrap();
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger[0], ledger[1], "retry changed the request");
    }

    cut_then(response_bytes("409 Conflict", "", b""));
    assert!(matches!(
        client.harness_transcript(node, &query, || Ok(())).await,
        Err(Error::StaleCursor)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 4);

    cut_then(response_bytes("200 OK", "", page));
    assert!(matches!(
        client
            .harness_transcript(node, &query, || Err(Error::Denied))
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        5,
        "revoked while retrying"
    );

    fixture.set_response("403 Forbidden", "", b"");
    assert!(matches!(
        client
            .harness_transcript(node, &query, || panic!("retries after denial"))
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn harness_live_distinguishes_connect_failure_from_source_response() {
    use crate::observe::harness_live::{ActivityWitness, Harness, Query, Selection};

    let fixture = Fixture::new().await;
    let config = fixture.load().unwrap();
    let client = Client::new(&config).unwrap();
    let node = &config.sources[0].node;
    let query = Query {
        selection: Selection {
            session: "33333333-3333-4333-8333-333333333333".into(),
            checkpoint: None,
            timestamps: false,
        },
        activity: ActivityWitness {
            state_epoch: "a".repeat(32),
            incarnation: 1,
        },
    };

    fixture.set_response("503 Service Unavailable", "", b"");
    assert!(matches!(
        client
            .harness_live(node, Harness::Claude, query.clone())
            .await,
        Err(Error::LiveSourceResponse)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);

    fixture.replace_server(rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap());
    assert!(matches!(
        client.harness_live(node, Harness::Claude, query).await,
        Err(Error::LiveConnect)
    ));
    assert_eq!(fixture.requests.load(Ordering::SeqCst), 1);
}
