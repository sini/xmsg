#[path = "support/spawn.rs"]
mod spawn;
use rustls::pki_types::CertificateDer;
use serde_json::Value;
use std::collections::HashMap;
use std::os::unix::{fs::PermissionsExt, net::UnixListener};
use std::path::Path;
use std::process::Output;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};
use xmsg::fed::{FedState, PeerConfig, PeersMap, RateLimiter};
use xmsg::http::{bind_ucred_unix_listener, build_router, build_unix_router, AppState, HttpPeer};

const NODE: &str = "doctor.example";

struct Identity {
    cert: Vec<u8>,
    key: Vec<u8>,
    pin: String,
}

impl Identity {
    fn new(name: &str, before_hours: i64, after_hours: i64) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(before_hours);
        params.not_after = now + time::Duration::hours(after_hours);
        let cert = params.self_signed(&key).unwrap().der().to_vec();
        Self {
            pin: xmsg::fed::spki_sha256_from_der(&cert).unwrap(),
            cert,
            key: key.serialize_der(),
        }
    }
}

#[derive(Clone, Copy)]
enum Date {
    Present(i64),
    Missing,
}

struct Peer {
    config: PeerConfig,
    requests: Arc<Mutex<Vec<String>>>,
    accepted: Arc<AtomicUsize>,
    hold_durations: Arc<Mutex<Vec<Duration>>>,
    task: JoinHandle<()>,
}

impl Peer {
    async fn tls(name: &str, identity: Identity, client_pin: &str, date: Date) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let allowed = PeerConfig {
            name: NODE.into(),
            pin: Some(client_pin.into()),
            allow: vec!["send".into()],
            ..Default::default()
        };
        let peers = Arc::new(PeersMap::new(HashMap::from([(NODE.into(), allowed)])));
        let acceptor = xmsg::fed::make_tls_acceptor(
            &[CertificateDer::from(identity.cert)],
            &identity.key,
            peers,
        )
        .unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let received = requests.clone();
        let accepted = Arc::new(AtomicUsize::new(0));
        let connections = accepted.clone();
        let task = tokio::spawn(async move {
            let mut handlers = JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept() => {
                        let (socket, _) = connection.unwrap();
                        connections.fetch_add(1, Ordering::SeqCst);
                        let acceptor = acceptor.clone();
                        let received = received.clone();
                        handlers.spawn(async move {
                            let mut tls = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(socket)).await.unwrap().unwrap();
                            assert_eq!(tls.get_ref().1.peer_certificates().unwrap().len(), 1, "probe did not present the held node identity");
                            let mut request = String::new();
                            {
                                let mut reader = BufReader::new(&mut tls);
                                loop {
                                    let mut line = String::new();
                                    let bytes = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)).await.unwrap().unwrap();
                                    assert!(bytes > 0, "probe closed before HTTP headers");
                                    request.push_str(&line);
                                    if line == "\r\n" { break; }
                                    assert!(request.len() < 8192, "unbounded fixture request");
                                }
                            }
                            received.lock().unwrap().push(request);
                            let date = match date {
                                Date::Present(offset) => format!("Date: {}\r\n", (chrono::Utc::now() + chrono::Duration::seconds(offset)).format("%a, %d %b %Y %H:%M:%S GMT")),
                                Date::Missing => String::new(),
                            };
                            tls.write_all(format!("HTTP/1.1 404 Not Found\r\n{date}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                            let _ = tls.shutdown().await;
                        });
                    }
                    Some(result) = handlers.join_next(), if !handlers.is_empty() => result.unwrap(),
                }
            }
        });
        Self {
            config: PeerConfig {
                name: name.into(),
                address,
                pin: Some(identity.pin),
                allow: vec!["send".into()],
                ..Default::default()
            },
            requests,
            accepted,
            hold_durations: Arc::new(Mutex::new(Vec::new())),
            task,
        }
    }

    async fn blackhole(name: &str) -> Self {
        let identity = Identity::new(name, 1, 2);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));
        let connections = accepted.clone();
        let hold_durations = Arc::new(Mutex::new(Vec::new()));
        let recorded = hold_durations.clone();
        let task = tokio::spawn(async move {
            let mut holders = JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let accepted_at = Instant::now();
                connections.fetch_add(1, Ordering::SeqCst);
                let recorded = recorded.clone();
                holders.spawn(async move {
                    let mut buf = [0u8; 256];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    recorded.lock().unwrap().push(accepted_at.elapsed());
                });
            }
        });
        Self {
            config: PeerConfig {
                name: name.into(),
                address,
                pin: Some(identity.pin),
                allow: vec!["send".into()],
                ..Default::default()
            },
            accepted,
            hold_durations,
            requests: Default::default(),
            task,
        }
    }

    fn assert_head_only(&self, minimum: usize) {
        let requests = self.requests.lock().unwrap();
        assert!(requests.len() >= minimum, "TLS fixture was never probed");
        for request in requests.iter() {
            assert_eq!(request.lines().next(), Some("HEAD / HTTP/1.1"), "{request}");
            assert!(
                request
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case(&format!(
                        "user-agent: xmsg-doctor/{}",
                        env!("CARGO_PKG_VERSION")
                    ))),
                "unrecognisable doctor probe: {request}"
            );
            assert!(
                !request.contains("/fed/") && !request.contains("/v1/"),
                "probe entered a mutating/rate-limited application endpoint"
            );
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Fixture {
    root: TempDir,
    state: Arc<AppState>,
    server: JoinHandle<()>,
    _sockets: Vec<UnixListener>,
}

impl Fixture {
    async fn new(identity: Identity, peers: Vec<PeerConfig>) -> Self {
        Self::with_ca_config(identity, peers, None).await
    }

    async fn with_ca_config(
        identity: Identity,
        peers: Vec<PeerConfig>,
        config: Option<xmsg::ca_health::Config>,
    ) -> Self {
        let peers = PeersMap::new(
            peers
                .into_iter()
                .map(|peer| (peer.name.clone(), peer))
                .collect(),
        );
        Self::with_map(identity, peers, config, false).await
    }

    async fn with_map(
        identity: Identity,
        peers: PeersMap,
        config: Option<xmsg::ca_health::Config>,
        legacy: bool,
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let run = root.path().join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(root.path().join("sessions")).unwrap();
        let db_path = root.path().join("primary.sqlite");
        let connection = rusqlite::Connection::open(&db_path).unwrap();
        xmsg::storage::init_db(&connection).unwrap();
        std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let db = Arc::new(Mutex::new(connection));
        let fed = Arc::new(FedState {
            discovery: Default::default(),
            node_name: NODE.into(),
            peers: Arc::new(peers).into(),
            cert_der: identity.cert,
            cert_chain_der: vec![],
            key_der: identity.key,
            rate_limiter: Arc::new(RateLimiter::new(60, 20)),
            db: db.clone(),
            sessions_dirs: vec![root.path().join("sessions")],
            agy_config: xmsg::agy::AgyConfig {
                presence_dir: root.path().join("presence"),
                brain_dir: root.path().join("brain"),
                ..Default::default()
            },
            agy_store: xmsg::agy::new_agy_store(),
            pi_store: xmsg::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: xmsg::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            max_body: 65536,
            max_attachment_bytes: 8 * 1024 * 1024,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: Duration::from_secs(3600),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });
        let state = Arc::new(AppState {
            sessions_dirs: fed.sessions_dirs.clone(),
            agy_config: fed.agy_config.clone(),
            agy_store: fed.agy_store.clone(),
            pi_store: fed.pi_store.clone(),
            pi_notify_tx: fed.pi_notify_tx.clone(),
            svc_store: fed.svc_store.clone(),
            svc_notify_tx: fed.svc_notify_tx.clone(),
            node_name: NODE.into(),
            max_body: 65536,
            max_attachment_bytes: 8 * 1024 * 1024,
            request_counter: AtomicU64::new(0),
            db,
            notify_tx: fed.notify_tx.clone(),
            reply_ttl: Duration::from_secs(3600),
            idempotency_ttl: Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
            fed_state: Some(fed),
        });
        xmsg::codex::init_for_state(&state, xmsg::codex::CodexConfig::default());
        let mut sockets = Vec::new();
        for name in ["agent.sock", "register.sock"] {
            let socket = UnixListener::bind(run.join(name)).unwrap();
            std::fs::set_permissions(run.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
            sockets.push(socket);
        }
        let listener =
            bind_ucred_unix_listener(&run.join("http.sock"), xmsg::agent::current_uid(), None)
                .unwrap();
        let router = match config {
            Some(config) => xmsg::http::build_unix_router_with_enrollment(state.clone(), config),
            None => build_unix_router(state.clone()),
        };
        let router = if legacy {
            router.layer(axum::middleware::from_fn(legacy_federation_response))
        } else {
            router
        };
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<HttpPeer>(),
            )
            .await
            .unwrap();
        });
        Self {
            root,
            state,
            server,
            _sockets: sockets,
        }
    }

    async fn diagnostics(&self) -> Value {
        let response = reqwest::Client::builder()
            .unix_socket(self.root.path().join("run/http.sock"))
            .no_proxy()
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap()
            .get("http://localhost/v1/diagnostics/federation")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }

    async fn doctor(&self) -> (Output, Value) {
        self.doctor_with_ca(None).await
    }

    async fn doctor_with_ca(&self, ca: Option<std::path::PathBuf>) -> (Output, Value) {
        let root = self.root.path().to_owned();
        let output = tokio::task::spawn_blocking(move || {
            let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
            command
                .env_remove("XMSG_PEERS_FILE")
                .env_remove("XMSG_FED_CERT")
                .env("HOME", root.join("home"))
                .env("XDG_STATE_HOME", root.join("state"))
                .env("XDG_RUNTIME_DIR", root.join("run"))
                .args(["doctor", "--json", "--http-sock"])
                .arg(root.join("run/http.sock"))
                .arg("--agent-sock")
                .arg(root.join("run/agent.sock"))
                .arg("--register-sock")
                .arg(root.join("run/register.sock"))
                .arg("--db-path")
                .arg(root.join("primary.sqlite"));
            if let Some(ca) = ca {
                command.arg("--enroll-ca-dir").arg(ca);
            }
            command.output().unwrap()
        })
        .await
        .unwrap();
        let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "invalid doctor JSON: {error}; stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output, value)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn peer<'a>(value: &'a Value, name: &str) -> &'a Value {
    value["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == name)
        .unwrap_or_else(|| panic!("missing peer {name}: {value}"))
}

fn has_check(value: &Value, id: &str) -> bool {
    value["checks"]
        .as_array()
        .is_some_and(|checks| checks.iter().any(|row| row["id"] == id))
}

fn check<'a>(value: &'a Value, id: &str) -> &'a Value {
    value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id}: {value}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_identity_probes_report_expiry_and_clock_offset_using_only_head() {
    let own = Identity::new(NODE, 1, 2);
    let valid = Peer::tls(
        "valid.example",
        Identity::new("valid.example", 1, 2),
        &own.pin,
        Date::Present(0),
    )
    .await;
    let expiring = Peer::tls(
        "expiring.example",
        Identity::new("expiring.example", 8, 1),
        &own.pin,
        Date::Present(0),
    )
    .await;
    let skewed = Peer::tls(
        "skewed.example",
        Identity::new("skewed.example", 1, 2),
        &own.pin,
        Date::Present(600),
    )
    .await;
    let missing = Peer::tls(
        "missing-date.example",
        Identity::new("missing-date.example", 1, 2),
        &own.pin,
        Date::Missing,
    )
    .await;
    let fixture = Fixture::new(
        own,
        vec![
            valid.config.clone(),
            expiring.config.clone(),
            skewed.config.clone(),
            missing.config.clone(),
        ],
    )
    .await;
    let before = std::fs::read(fixture.root.path().join("primary.sqlite")).unwrap();
    let changes = fixture.state.db.lock().unwrap().total_changes();
    let result = fixture.diagnostics().await;
    assert_eq!(result["available"], true);
    assert_eq!(result["own_expiry"], "valid");
    for name in [
        "valid.example",
        "expiring.example",
        "skewed.example",
        "missing-date.example",
    ] {
        assert_eq!(peer(&result, name)["reachability"], "reachable", "{result}");
    }
    assert_eq!(
        peer(&result, "valid.example")["expiry"],
        "valid",
        "short lifetime must use its one-third threshold"
    );
    assert_eq!(peer(&result, "expiring.example")["expiry"], "expiring");
    assert_eq!(
        peer(&result, "valid.example")["offset_state"],
        "within_tolerance"
    );
    assert_eq!(
        peer(&result, "skewed.example")["offset_state"],
        "beyond_tolerance"
    );
    assert!(
        peer(&result, "skewed.example")["observed_offset_seconds"]
            .as_f64()
            .unwrap()
            > 590.0
    );
    assert_eq!(
        peer(&result, "missing-date.example")["offset_state"],
        "unknown"
    );
    let (output, doctor) = fixture.doctor().await;
    assert!(output.status.success(), "{doctor}");
    assert_eq!(
        check(&doctor, "peer.federation.valid.example")["status"],
        "pass"
    );
    for name in ["expiring.example", "skewed.example", "missing-date.example"] {
        assert_eq!(
            check(&doctor, &format!("peer.federation.{name}"))["status"],
            "warn",
            "{doctor}"
        );
    }
    assert_eq!(
        fixture.state.db.lock().unwrap().total_changes(),
        changes,
        "federation probe wrote to the primary store"
    );
    assert_eq!(
        std::fs::read(fixture.root.path().join("primary.sqlite")).unwrap(),
        before
    );
    for server in [&valid, &expiring, &skewed, &missing] {
        server.assert_head_only(2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tcp_peer_that_never_starts_tls_times_out_at_the_per_peer_bound() {
    let blackhole = Peer::blackhole("blackhole.example").await;
    let fixture = Fixture::new(Identity::new(NODE, 1, 2), vec![blackhole.config.clone()]).await;
    // Overall diagnostics is bounded by TOTAL_TIMEOUT (8 s) plus 2 s for harness/client setup;
    // the per-peer 2 s bound (PEER_TIMEOUT) is asserted directly on the blackhole wire duration.
    let result = tokio::time::timeout(Duration::from_secs(10), fixture.diagnostics())
        .await
        .expect("overall diagnostics exceeded TOTAL_TIMEOUT (8 s) + 2 s margin");
    assert_eq!(result["budget_exhausted"], false, "{result}");
    let row = peer(&result, "blackhole.example");
    assert_eq!(row["reachability"], "unreachable", "{row}");
    assert_eq!(row["reason"], "peer_timeout", "{row}");
    assert!(
        blackhole.accepted.load(Ordering::SeqCst) > 0,
        "blackhole fixture was not reached"
    );
    assert!(blackhole.requests.lock().unwrap().is_empty());

    let deadline = Instant::now() + Duration::from_millis(500);
    let durations = loop {
        let recorded = blackhole.hold_durations.lock().unwrap().clone();
        if !recorded.is_empty() || Instant::now() >= deadline {
            break recorded;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        !durations.is_empty(),
        "blackhole connection was never closed after probe timeout"
    );
    for elapsed in durations {
        assert!(
            elapsed >= Duration::from_millis(1900) && elapsed <= Duration::from_millis(2500),
            "per-peer TLS blackhole duration {elapsed:?} outside PEER_TIMEOUT (2 s) + 500 ms margin"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_own_leaf_is_reported_and_new_diagnostic_route_is_unix_only() {
    use tower::ServiceExt;
    let fixture = Fixture::new(Identity::new(NODE, 2, -1), vec![]).await;
    let result = fixture.diagnostics().await;
    assert_eq!(result["own_expiry"], "expired");
    let (output, doctor) = fixture.doctor().await;
    assert_eq!(output.status.code(), Some(1), "{doctor}");
    assert_eq!(
        check(&doctor, "federation.local_certificate")["status"],
        "fail"
    );
    let response = build_router(fixture.state.clone())
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/diagnostics/federation")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 404, "diagnostic route exposed on TCP");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn addressless_peers_are_unknown_and_the_peer_inventory_is_bounded() {
    let identity = Identity::new(NODE, 1, 2);
    let peers = (0..33)
        .map(|i| PeerConfig {
            name: format!("peer-{i:02}.example"),
            pin: Some(identity.pin.clone()),
            allow: vec!["send".into()],
            ..Default::default()
        })
        .collect();
    let fixture = Fixture::new(identity, peers).await;
    let result = fixture.diagnostics().await;
    assert_eq!(result["peers"].as_array().unwrap().len(), 32);
    assert_eq!(result["truncated"], true);
    assert_eq!(result["partial"], true);
    assert!(result["peers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|peer| peer["reachability"] == "unknown"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ca_diagnostics_is_unix_only_and_distinguishes_disabled_from_unknown() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    for enabled in [Some(false), Some(true), None] {
        let fixture = Fixture::with_ca_config(
            Identity::new(NODE, 24, 48),
            vec![],
            Some(xmsg::ca_health::Config {
                enabled,
                ca_dir: None,
            }),
        )
        .await;
        let client = reqwest::Client::builder()
            .unix_socket(fixture.root.path().join("run/http.sock"))
            .no_proxy()
            .build()
            .unwrap();
        let response = client
            .get("http://localhost/v1/diagnostics/enrollment")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let value: Value = response.json().await.unwrap();
        assert_eq!(value["enabled"], serde_json::to_value(enabled).unwrap());
        assert_eq!(value["pending_approvals"], Value::Null);
        if enabled == Some(false) {
            assert_eq!(value["checks"].as_array().unwrap().len(), 1);
            assert_eq!(value["checks"][0]["status"], "pass");
        } else {
            assert_eq!(check(&value, "ca.root_expiry")["status"], "warn");
        }
        let (_, report) = fixture
            .doctor_with_ca(Some(fixture.root.path().join("unused-installed-ca")))
            .await;
        assert!(
            report["checked_paths"].get("enrollment_ca").is_none(),
            "unused installed fallback path was reported as checked"
        );
        assert!(check(&report, "ca.source")["message"]
            .as_str()
            .unwrap()
            .contains("runtime"));
        let request = || {
            Request::builder()
                .uri("/v1/diagnostics/enrollment")
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            build_router(fixture.state.clone())
                .oneshot(request())
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            build_unix_router(fixture.state.clone())
                .oneshot(request())
                .await
                .unwrap()
                .status(),
            403
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_outbound_only_leaves_are_not_probed_or_partial() {
    let own = Identity::new(NODE, 1, 2);
    let peers = (0..2)
        .map(|index| PeerConfig {
            name: format!("outbound-{index}.example"),
            leaf: true,
            pin: Some(own.pin.clone()),
            allow: vec!["send".into()],
            ..Default::default()
        })
        .collect();
    let fixture = Fixture::new(own, peers).await;
    let result = tokio::time::timeout(Duration::from_secs(1), fixture.diagnostics())
        .await
        .expect("outbound-only catalogue entered the network budget");
    assert_eq!(result["partial"], false, "{result}");
    assert_eq!(result["budget_exhausted"], false);
    for row in result["peers"].as_array().unwrap() {
        assert_eq!(row["reason"], "outbound_only");
        assert_eq!(row["reachability"], "unknown");
        assert_eq!(row["leaf"], Value::Null);
        assert_eq!(row["expiry"], "unknown");
        assert_eq!(row["offset_state"], "unknown");
        assert_eq!(row["observed_offset_seconds"], Value::Null);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observe_only_peer_is_not_probed_while_normal_peer_at_same_address_is_probed() {
    let own = Identity::new(NODE, 1, 2);
    let target = Peer::tls(
        "b-normal.example",
        Identity::new("normal.node", 1, 2),
        &own.pin,
        Date::Present(0),
    )
    .await;
    let mut observe = target.config.clone();
    observe.name = "a-observe.example".into();
    observe.allow = vec!["observe".into()];
    let mut normal = target.config.clone();
    normal.allow = vec!["send".into()];

    let fixture = Fixture::new(own, vec![observe, normal]).await;
    let diag = fixture.diagnostics().await;
    assert_eq!(diag["partial"], false, "{diag}");
    assert_eq!(target.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    let rows = diag["peers"].as_array().unwrap();
    let obs_row = rows
        .iter()
        .find(|r| r["name"] == "a-observe.example")
        .unwrap();
    let norm_row = rows
        .iter()
        .find(|r| r["name"] == "b-normal.example")
        .unwrap();
    assert_eq!(obs_row["reason"], "observe_only");
    assert_eq!(obs_row["reachability"], "unknown");
    assert_eq!(norm_row["reason"], "authenticated_tls");
    assert_eq!(norm_row["reachability"], "reachable");

    let (output, report) = fixture.doctor().await;
    assert!(output.status.success(), "{report}");
    let checks = report["checks"].as_array().unwrap();
    let obs_check = checks
        .iter()
        .find(|c| c["id"] == "peer.federation.a-observe.example")
        .unwrap();
    let norm_check = checks
        .iter()
        .find(|c| c["id"] == "peer.federation.b-normal.example")
        .unwrap();
    assert_eq!(obs_check["status"], "info");
    assert_eq!(obs_check["message"], "observe-only, not dialled");
    assert_eq!(norm_check["status"], "pass");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbound_only_leaf_stays_informational_after_network_budget_exhaustion() {
    let blackhole = Peer::blackhole("blackhole.example").await;
    let mut peers: Vec<_> = (0..17)
        .map(|index| {
            let mut config = blackhole.config.clone();
            config.name = format!("a-{index:02}.example");
            config
        })
        .collect();
    peers.push(PeerConfig {
        name: "z-outbound.example".into(),
        leaf: true,
        pin: Some(blackhole.config.pin.clone().unwrap()),
        allow: vec!["send".into()],
        ..Default::default()
    });
    let fixture = Fixture::new(Identity::new(NODE, 1, 2), peers).await;
    let result = tokio::time::timeout(Duration::from_secs(10), fixture.diagnostics())
        .await
        .expect("total diagnostic budget was not bounded");
    assert_eq!(result["budget_exhausted"], true, "{result}");
    assert_eq!(result["partial"], true);
    assert_eq!(
        peer(&result, "z-outbound.example")["reason"],
        "outbound_only"
    );
    assert_eq!(peer(&result, "z-outbound.example")["leaf"], Value::Null);
    assert!(
        blackhole.accepted.load(Ordering::SeqCst) > 0,
        "budget fixture was not probed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn addressless_nonleaf_and_addressed_leaf_remain_unknown() {
    let blackhole = Peer::blackhole("addressed-leaf.example").await;
    let mut addressed_leaf = blackhole.config.clone();
    addressed_leaf.leaf = true;
    let fixture = Fixture::new(
        Identity::new(NODE, 1, 2),
        vec![
            addressed_leaf,
            PeerConfig {
                name: "addressless-nonleaf.example".into(),
                pin: blackhole.config.pin.clone(),
                allow: vec!["send".into()],
                ..Default::default()
            },
        ],
    )
    .await;
    let result = fixture.diagnostics().await;
    assert_eq!(result["partial"], true);
    for name in ["addressed-leaf.example", "addressless-nonleaf.example"] {
        assert_eq!(peer(&result, name)["reason"], "not_dialable");
        assert_eq!(peer(&result, name)["reachability"], "unknown");
    }
    assert_eq!(
        blackhole.accepted.load(Ordering::SeqCst),
        0,
        "a configured leaf was dialled"
    );
}

async fn legacy_federation_response(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let federation = request.uri().path() == "/v1/diagnostics/federation";
    let response = next.run(request).await;
    if !federation {
        return response;
    }
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .unwrap();
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    value.as_object_mut().unwrap().remove("ambiguous_aliases");
    (status, axum::Json(value)).into_response()
}

fn ambiguity_config(root: &Path, literal: bool, concrete: bool) -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca = root.join("ambiguity-ca.pem");
    std::fs::write(&ca, params.self_signed(&key).unwrap().pem()).unwrap();
    let host = if literal {
        "spiffe://example.invalid/*/pods/*/guard"
    } else {
        "spiffe://example.invalid/host/*/user/*"
    };
    let pod = if literal {
        "spiffe://example.invalid/host/pods/*/guard"
    } else {
        "spiffe://example.invalid/ns/pods/sa/*"
    };
    let peers = if concrete {
        serde_json::json!({"guard.pods": {"ca":ca,"identities":["spiffe://example.invalid/ns/pods/sa/guard"],"leaf":true,"allow":["send"]}})
    } else {
        serde_json::json!({})
    };
    serde_json::json!({"peers":peers,"hub":{"patterns":[{"pattern":host,"ca":ca},{"pattern":pod,"ca":ca}],"rules":[{"pattern":host,"allow":["send"]},{"pattern":pod,"allow":["send"]}]}}).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loaded_ambiguous_aliases_are_visible_without_store_writes_or_uri_export() {
    let configuration = TempDir::new().unwrap();
    let text = ambiguity_config(configuration.path(), false, false);
    let fixture = Fixture::with_map(
        Identity::new(NODE, 1, 2),
        PeersMap::load_from_json(&text).unwrap(),
        None,
        false,
    )
    .await;
    let before = std::fs::read(fixture.root.path().join("primary.sqlite")).unwrap();
    let changes = fixture.state.db.lock().unwrap().total_changes();
    let diagnostics = fixture.diagnostics().await;
    assert_eq!(
        diagnostics["ambiguous_aliases"], true,
        "grt4 doctor omitted loaded ambiguity flag"
    );
    assert!(
        !diagnostics.to_string().contains("spiffe://"),
        "grt4 diagnostics exported full URI witnesses"
    );
    let (_, report) = fixture.doctor().await;
    assert!(
        has_check(&report, "federation.aliases"),
        "grt4 loaded ambiguity produced no doctor assessment"
    );
    let row = check(&report, "federation.aliases");
    assert_eq!(
        row["status"], "warn",
        "grt4 ambiguous aliases were not a doctor warning"
    );
    assert_eq!(
        row["message"], "pattern admits ambiguous aliases; give pods concrete CA leaf entries",
        "grt4 doctor ambiguity message changed"
    );
    assert_eq!(
        check(&report, "federation.local_certificate")["status"],
        "pass"
    );
    assert_eq!(
        fixture.state.db.lock().unwrap().total_changes(),
        changes,
        "grt4 ambiguity assessment wrote primary state"
    );
    assert_eq!(
        std::fs::read(fixture.root.path().join("primary.sqlite")).unwrap(),
        before
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concrete_names_suppress_literal_alias_warning_without_leaf_probe_noise() {
    let configuration = TempDir::new().unwrap();
    let text = ambiguity_config(configuration.path(), true, true);
    let fixture = Fixture::with_map(
        Identity::new(NODE, 1, 2),
        PeersMap::load_from_json(&text).unwrap(),
        None,
        false,
    )
    .await;
    let diagnostics = fixture.diagnostics().await;
    assert_eq!(
        diagnostics["ambiguous_aliases"], false,
        "grt4 concrete reservation left a literal ambiguity warning"
    );
    assert_eq!(
        diagnostics["partial"], false,
        "grt4 ambiguity flag changed addressless-leaf coverage"
    );
    let (_, report) = fixture.doctor().await;
    assert!(
        has_check(&report, "federation.aliases"),
        "grt4 concrete reservation produced no doctor assessment"
    );
    assert_eq!(
        check(&report, "federation.aliases")["status"],
        "pass",
        "grt4 concrete-only ownership was not assessed as clear"
    );
    assert_eq!(
        check(&report, "peer.federation.guard.pods")["status"],
        "info",
        "grt4 restored addressless leaf warning noise"
    );
    assert_eq!(check(&report, "federation.probe")["status"], "pass");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_daemon_alias_assessment_is_unknown_without_discarding_peer_health() {
    let fixture = Fixture::with_map(Identity::new(NODE, 1, 2), PeersMap::empty(), None, true).await;
    let (_, report) = fixture.doctor().await;
    assert!(
        has_check(&report, "federation.aliases"),
        "grt4 legacy daemon produced no alias assessment"
    );
    assert_eq!(
        check(&report, "federation.aliases")["status"],
        "warn",
        "grt4 missing legacy ambiguity flag was treated as clear"
    );
    assert!(check(&report, "federation.aliases")["message"]
        .as_str()
        .unwrap()
        .contains("unknown"));
    assert_eq!(
        check(&report, "federation.local_certificate")["status"],
        "pass",
        "grt4 missing alias assessment suppressed certificate health"
    );
    assert_eq!(
        check(&report, "federation.probe")["status"],
        "pass",
        "grt4 missing alias assessment suppressed probe coverage"
    );
}

fn fixture_pem(label: &str, bytes: &[u8]) -> String {
    use base64::Engine;
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reloaded_alias_assessment_uses_the_new_loaded_configuration() {
    let configuration = TempDir::new().unwrap();
    let peers_path = configuration.path().join("peers.json");
    let text = ambiguity_config(configuration.path(), false, false);
    std::fs::write(&peers_path, &text).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::URI(
        "spiffe://example.invalid/host/example/user/doctor"
            .try_into()
            .unwrap(),
    )];
    let cert = params.self_signed(&key).unwrap().der().to_vec();
    let identity = Identity {
        pin: xmsg::fed::spki_sha256_from_der(&cert).unwrap(),
        cert: cert.clone(),
        key: key.serialize_der(),
    };
    let cert_path = configuration.path().join("node.pem");
    let key_path = configuration.path().join("node-key.pem");
    std::fs::write(&cert_path, fixture_pem("CERTIFICATE", &cert)).unwrap();
    std::fs::write(&key_path, fixture_pem("PRIVATE KEY", &identity.key)).unwrap();
    let fixture = Fixture::with_map(
        identity,
        PeersMap::load_from_json(&text).unwrap(),
        None,
        false,
    )
    .await;
    let fed = fixture.state.fed_state.as_ref().unwrap().clone();
    let reloader = xmsg::fed::CredentialReloader::new_full(
        cert_path,
        key_path,
        Some(peers_path.clone()),
        None,
        fed.current_peers(),
        Some(fed),
        Default::default(),
    )
    .unwrap();
    assert_eq!(fixture.diagnostics().await["ambiguous_aliases"], true);
    std::fs::write(&peers_path, r#"{"peers":{}}"#).unwrap();
    reloader.force_reload().unwrap();
    assert_eq!(
        fixture.diagnostics().await["ambiguous_aliases"],
        false,
        "grt4 reload retained stale ambiguity assessment"
    );
    let (_, report) = fixture.doctor().await;
    assert!(
        has_check(&report, "federation.aliases"),
        "grt4 reloaded daemon produced no alias assessment"
    );
    assert_eq!(
        check(&report, "federation.aliases")["status"],
        "pass",
        "grt4 doctor ignored reloaded alias ownership"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concrete_only_configuration_has_no_alias_warning() {
    let peer = Identity::new("outbound-leaf.example", 1, 2);
    let text = serde_json::json!({"peers":{"leaf":{"pin":peer.pin,"leaf":true,"allow":["send"]}}})
        .to_string();
    let fixture = Fixture::with_map(
        Identity::new(NODE, 1, 2),
        PeersMap::load_from_json(&text).unwrap(),
        None,
        false,
    )
    .await;
    assert_eq!(
        fixture.diagnostics().await["ambiguous_aliases"],
        false,
        "grt4 concrete-only config reported ambiguous aliases"
    );
    let (_, report) = fixture.doctor().await;
    assert!(
        has_check(&report, "federation.aliases"),
        "grt4 concrete-only daemon produced no alias assessment"
    );
    assert_eq!(
        check(&report, "federation.aliases")["status"],
        "pass",
        "grt4 concrete-only doctor produced an alias warning"
    );
    assert_eq!(check(&report, "peer.federation.leaf")["status"], "info");
    assert_eq!(check(&report, "federation.probe")["status"], "pass");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_invalid_leaf_addresses_are_outbound_only() {
    let own = Identity::new(NODE, 1, 2);
    let peers = [
        "",
        "leaf.invalid:443",
        "leaf.INVALID:8443",
        "invalid:123",
        "leaf.invalid.:443",
        "leaf.invalid",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, address)| PeerConfig {
        name: format!("placeholder-{index}.example"),
        address: address.into(),
        leaf: true,
        pin: Some(own.pin.clone()),
        allow: vec!["send".into()],
        ..Default::default()
    })
    .collect();
    let fixture = Fixture::new(own, peers).await;
    let result = tokio::time::timeout(Duration::from_secs(1), fixture.diagnostics())
        .await
        .expect("placeholder leaves entered the network budget");
    assert_eq!(result["partial"], false, "{result}");
    for row in result["peers"].as_array().unwrap() {
        assert_eq!(row["reason"], "outbound_only");
        assert_eq!(row["reachability"], "unknown");
        assert_eq!(row["leaf"], Value::Null);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_suffix_boundaries_and_malformed_leaf_addresses_remain_unknown() {
    let own = Identity::new(NODE, 1, 2);
    let peers = [
        "notinvalid:443",
        "leaf.invalid.example:443",
        "127.0.0.1:9",
        "[::1]:9",
        "leaf.invalid:bogus",
        "leaf.invalid:65536",
        "leaf.invalid:",
        "leaf.invalid..:443",
        "https://leaf.invalid:443",
        "user@leaf.invalid:443",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, address)| PeerConfig {
        name: format!("boundary-{index}.example"),
        address: address.into(),
        leaf: true,
        pin: Some(own.pin.clone()),
        allow: vec!["send".into()],
        ..Default::default()
    })
    .collect();
    let fixture = Fixture::new(own, peers).await;
    let result = fixture.diagnostics().await;
    assert_eq!(result["partial"], true);
    for row in result["peers"].as_array().unwrap() {
        assert_eq!(row["reason"], "not_dialable");
        assert_eq!(row["reachability"], "unknown");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_only_placeholders_are_informational_in_list_and_doctor() {
    let own = Identity::new(NODE, 1, 2);
    let configured = |name: &str, address: &str, rights: &[&str]| PeerConfig {
        name: name.into(),
        address: address.into(),
        allow: rights.iter().map(|v| v.to_string()).collect(),
        pin: Some(Identity::new(name, 1, 2).pin),
        ..Default::default()
    };
    let mixed = configured(
        "mixed.collector",
        "mixed.collector.INVALID.:7788",
        &["observe", "list"],
    );
    let pure = configured(
        "pure.collector",
        "pure.collector.invalid:7788",
        &["observe"],
    );
    let fixture = Fixture::new(own, vec![mixed, pure]).await;
    let list = |fixture: &Fixture, args: &[&str]| {
        let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .args(["list", "--http-sock"])
            .arg(fixture.root.path().join("run/http.sock"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let listing = list(&fixture, &["--tag", "sample"]);
    for name in ["mixed.collector", "pure.collector"] {
        assert!(
            listing.contains(&format!("{name}\tinbound-only (not dialed)")),
            "{listing}"
        );
    }
    assert!(!listing.contains("coverage incomplete"), "{listing}");
    for (selector, count) in [("pure.collector", 1), ("collector", 2)] {
        let scoped: Value = serde_json::from_str(&list(
            &fixture,
            &["--node", selector, "--tag", "sample", "--json"],
        ))
        .unwrap();
        assert_eq!(scoped["coverage"]["complete"], true, "{scoped}");
        let nodes = scoped["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), count);
        assert!(nodes.iter().all(|row| row["status"] == "inbound-only"));
    }
    let diag = fixture.diagnostics().await;
    assert_eq!(diag["partial"], false);
    assert_eq!(peer(&diag, "pure.collector")["reason"], "observe_only");
    let mixed = peer(&diag, "mixed.collector");
    assert_eq!(mixed["reason"], "inbound_only");
    assert_eq!(mixed["reachability"], "unknown");
    assert_eq!(mixed["leaf"], Value::Null);
    let (_, report) = fixture.doctor().await;
    assert!(report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == "peer.federation.mixed.collector"
            && check["status"] == "info"
            && check["message"] == "inbound-only (not dialed)"));

    // Bind, capture the port, and close the listener so both Linux and Darwin refuse connects immediately
    // (a bound-but-not-listening TCP socket stalls until timeout on Darwin).
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed.local_addr().unwrap().to_string();
    drop(closed);
    let failed = configured("down.example", &closed_addr, &["observe", "list"]);
    let offline = Fixture::new(Identity::new(NODE, 1, 2), vec![failed]).await;
    let listing = list(&offline, &["--tag", "sample"]);
    assert!(
        listing.contains("down.example\tunreachable") && listing.contains("coverage incomplete"),
        "{listing}"
    );
    assert_eq!(
        peer(&offline.diagnostics().await, "down.example")["reachability"],
        "unreachable"
    );

    // Deliberate timeout control: a listener that accepts TCP connections but never replies must report
    // `timeout` (distinct from `unreachable`) while preserving `coverage incomplete`.
    let slow = Peer::blackhole("slow.example").await;
    let timed_out = Fixture::new(Identity::new(NODE, 1, 2), vec![slow.config.clone()]).await;
    let slow_listing = list(&timed_out, &["--tag", "sample"]);
    assert!(
        slow_listing.contains("slow.example\ttimeout")
            && slow_listing.contains("coverage incomplete"),
        "{slow_listing}"
    );
    assert!(
        slow.accepted.load(Ordering::SeqCst) > 0,
        "timeout control listener never accepted a connection"
    );
    let slow_diag = timed_out.diagnostics().await;
    let slow_row = peer(&slow_diag, "slow.example");
    assert_eq!(slow_row["reachability"], "unreachable", "{slow_row}");
    assert_eq!(slow_row["reason"], "peer_timeout", "{slow_row}");
    slow.task.abort();
}
