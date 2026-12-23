#[path = "support/harness_transcript.rs"]
mod harness_transcript_fixture;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use xmsg::fed::{FedState, PeersMap, RateLimiter};
use xmsg::observe::{Config, Observation, Observer};

const BODY_CANARY: &str = "DTXJ_BODY_CANARY_NOT_METADATA";
const PATH_CANARY: &str = "/synthetic/dtxj/private/path";
const LABEL_CANARY: &str = "DTXJ_LABEL_CANARY";
const CLAUDE_LABEL_CANARY: &str = "DTXJ_CLAUDE_LABEL_CANARY";
const CLAUDE_ID: &str = "11111111-1111-4111-8111-111111111111";

struct Fixture {
    task: tokio::task::JoinHandle<()>,
    controls: Arc<xmsg::observe_fed::test_hooks::Controls>,
    observer: Arc<Observer>,
    state: Arc<FedState>,
    address: SocketAddr,
    client_cert: Vec<u8>,
    client_key: Vec<u8>,
    server_pin: String,
    client_name: String,
    directory: TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn new(rights: &[&str]) -> Self {
        Self::with_rate(rights, 60).await
    }

    async fn with_rate(rights: &[&str], rate: u32) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_cert = server.cert.der().to_vec();
        let client_cert = client.cert.der().to_vec();
        let server_pin = xmsg::fed::spki_sha256_from_der(&server_cert).unwrap();
        let client_pin = xmsg::fed::spki_sha256_from_der(&client_cert).unwrap();
        let server_name = xmsg::node::node_name_from_pin(&server_pin).unwrap();
        let client_name = xmsg::node::node_name_from_pin(&client_pin).unwrap();
        let config = json!({client_name.clone(): {
            "address": "127.0.0.1:1", "pin": client_pin, "allow": rights
        }});
        let peers = PeersMap::load_from_json(&config.to_string()).unwrap();
        let connection =
            rusqlite::Connection::open(directory.path().join("primary.sqlite")).unwrap();
        xmsg::storage::init_db(&connection).unwrap();
        connection.execute("INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('message-canary',?1,'receiver','sender',1,'queued')",[xmsg::storage::now_epoch_secs()]).unwrap();
        xmsg::storage::insert_reply(
            &connection,
            "message-canary",
            "sender",
            BODY_CANARY,
            Some("stored"),
            None,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO instance_seen(id,harness,last_live) VALUES(?1,'claude',?2)",
                rusqlite::params![CLAUDE_ID, xmsg::storage::now_epoch_secs()],
            )
            .unwrap();
        connection.execute("INSERT INTO instance_claims(id,pid,proc_start,suffix,created_at) VALUES(?1,4242,'777',1,1)",[CLAUDE_ID]).unwrap();
        let sessions = directory.path().join("sessions");
        std::fs::create_dir(&sessions).unwrap();
        std::fs::write(
            sessions.join("4242.json"),
            json!({
                "pid": 4242, "sessionId": CLAUDE_ID, "name": CLAUDE_LABEL_CANARY, "nameSource": "user",
                "cwd": PATH_CANARY, "status": "idle", "kind": "interactive",
                "startedAt": 1_796_765_656_110_u64, "updatedAt": 1_796_765_656_110_u64,
                "procStart": "777", "messagingSocketPath": "/synthetic/claude/4242.sock",
            })
            .to_string(),
        )
        .unwrap();
        xmsg::claim::sync_claims_db(
            &connection,
            &directory.path().join("proc"),
            &sessions,
            &server_name,
        )
        .unwrap();
        connection.execute("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at) VALUES('22222222-2222-4222-8222-222222222222',?1,0,'synthetic',1,?2,?1,?3)",rusqlite::params![PATH_CANARY,LABEL_CANARY,xmsg::storage::now_epoch_secs()]).unwrap();
        let state = Arc::new(FedState {
            discovery: Default::default(),
            node_name: server_name.clone(),
            peers: Arc::new(peers).into(),
            cert_der: server_cert.clone(),
            cert_chain_der: vec![server_cert],
            key_der: server.signing_key.serialize_der(),
            rate_limiter: Arc::new(RateLimiter::new(rate, 20)),
            db: Arc::new(Mutex::new(connection)),
            sessions_dirs: vec![directory.path().join("must-not-scan"), sessions],
            agy_config: xmsg::agy::AgyConfig {
                presence_dir: directory.path().join("presence"),
                proc_locks_path: directory.path().join("locks"),
                proc_root: directory.path().join("proc"),
                agy_bin: "synthetic-agy".into(),
                trusted_agy_exes: Vec::new(),
                brain_dir: directory.path().join("brain"),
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
            reply_ttl: Duration::from_secs(7 * 86400),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });
        let observer = Observer::start(
            &state.db,
            &directory.path().join("journal.sqlite"),
            &server_name,
            Config::default(),
        );
        let now = xmsg::storage::now_epoch_secs();
        observer.publish(vec![Observation {
            source_at: Some(now),
            kind: "message_recorded".into(),
            from: Some(format!("sender@{server_name}")),
            to: Some(format!("receiver@{server_name}")),
            message_id: Some("message-canary".into()),
            thread_id: Some("thread-canary".into()),
            outcome: Some("queued".into()),
            reason: Some(PATH_CANARY.into()),
            body_availability: "not_recorded".into(),
            ..Default::default()
        }]);
        assert!(
            observer.flush_for_test(Duration::from_secs(3)),
            "journal fixture did not initialize"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let controls = xmsg::observe_fed::test_hooks::controls(&state);
        let server_state = state.clone();
        let task = tokio::spawn(async move {
            xmsg::fed::run_fed_listener(listener, server_state)
                .await
                .unwrap();
        });
        Self {
            task,
            controls,
            observer,
            state,
            address,
            client_cert,
            client_key: client.signing_key.serialize_der(),
            server_pin,
            client_name,
            directory,
        }
    }

    async fn connect(
        &self,
    ) -> (
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        tokio::task::JoinHandle<()>,
    ) {
        self.connect_as(&self.client_cert, &self.client_key).await
    }

    async fn connect_as(
        &self,
        cert: &[u8],
        key: &[u8],
    ) -> (
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        tokio::task::JoinHandle<()>,
    ) {
        let connector = xmsg::fed::make_tls_connector(cert, key, &self.server_pin).unwrap();
        let tcp = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        (sender, connection)
    }

    async fn exchange(
        sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        uri: &str,
        content: &'static str,
    ) -> (u16, Value) {
        Self::exchange_with_encoding(sender, uri, content, false).await
    }

    async fn exchange_with_encoding(
        sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        uri: &str,
        content: &'static str,
        chunked: bool,
    ) -> (u16, Value) {
        tokio::time::timeout(Duration::from_secs(8), sender.ready())
            .await
            .unwrap()
            .unwrap();
        let mut request = hyper::Request::get(uri).header("host", "localhost");
        if chunked {
            request = request.header("transfer-encoding", "chunked");
        }
        let request = request
            .body(Full::new(Bytes::from_static(content.as_bytes())))
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(8), sender.send_request(request))
            .await
            .unwrap()
            .unwrap();
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(8), body.frame())
            .await
            .unwrap()
        {
            if let Ok(data) = frame.unwrap().into_data() {
                bytes.extend_from_slice(&data);
            }
            assert!(
                bytes.len() <= 1024 * 1024,
                "fixture response exceeded safety bound"
            );
        }
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn request(&self, uri: &str) -> (u16, Value) {
        let (mut sender, connection) = self.connect().await;
        let response = Self::exchange(&mut sender, uri, "").await;
        connection.abort();
        response
    }

    fn configure(&self, edit: impl FnOnce(&mut Value)) {
        let mut config = serde_json::to_value(
            self.state
                .current_peers()
                .get_peer_config(&self.client_name)
                .unwrap(),
        )
        .unwrap();
        edit(&mut config);
        self.replace_peers(json!({self.client_name.clone():config}));
    }

    fn replace_peers(&self, configs: Value) {
        let mut peers = PeersMap::load_from_json(&configs.to_string()).unwrap();
        peers.admitted_clients = self.state.current_peers().admitted_clients.clone();
        let peers = Arc::new(peers);
        let cert_chain = self.state.cert_chain();
        let key_der = self.state.key_der();
        let acceptor = xmsg::fed::make_tls_acceptor(&cert_chain, &key_der, peers.clone()).unwrap();
        *self.state.dynamic_tls.write().unwrap() = Some(xmsg::fed::DynamicTls {
            cert_der: self.state.cert_der.clone(),
            cert_chain_der: self.state.cert_chain_der.clone(),
            key_der,
            peers,
            ca_anchors: HashMap::new(),
            acceptor,
        });
    }

    fn ca_identity(&mut self) -> std::path::PathBuf {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_file = self.directory.path().join("synthetic-ca.pem");
        std::fs::write(&ca_file, ca.pem()).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            "spiffe://xmsg/host/collector/user/owner"
                .try_into()
                .unwrap(),
        )];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params
            .signed_by(&key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
            .unwrap();
        self.client_name = "owner.collector".into();
        self.client_cert = cert.der().to_vec();
        self.client_key = key.serialize_der();
        ca_file
    }

    fn primary_state(&self) -> (u64, i64, String, i64) {
        let connection = self.state.db.lock().unwrap();
        (
            connection.total_changes(),
            connection
                .query_row("SELECT active FROM codex_roots", [], |r| r.get(0))
                .unwrap(),
            connection
                .query_row("SELECT text FROM replies", [], |r| r.get(0))
                .unwrap(),
            connection
                .query_row(
                    "SELECT count(*) FROM sqlite_temp_schema WHERE type='table'",
                    [],
                    |r| r.get(0),
                )
                .unwrap(),
        )
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observe_right_is_explicit_and_exports_only_metadata() {
    let denied = Fixture::new(&["list", "send", "reply"]).await;
    let (status, _) = denied.request("/fed/v2/observe/events?after=0&v=2").await;
    assert_eq!(
        status, 403,
        "peer without explicit observe right must be denied"
    );
    let granted = Fixture::new(&["observe"]).await;
    let (status, page) = granted.request("/fed/v2/observe/events?after=0&v=2").await;
    assert_eq!(
        status, 200,
        "explicit observe peer must read journal metadata"
    );
    assert_eq!(
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["message_id"] == "message-canary")
            .count(),
        1,
        "recorded event absent or duplicated"
    );
    let wire = page.to_string();
    assert!(
        !wire.contains(BODY_CANARY),
        "reply body crossed metadata export"
    );
    assert!(
        !wire.contains(PATH_CANARY),
        "raw reason/path crossed metadata export"
    );
    assert!(
        page.get("head").is_none() && page.get("floor").is_none() && page.get("losses").is_none(),
        "raw journal counters crossed dedicated export schema"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_is_cached_scoped_and_labels_need_both_opt_ins() {
    let fixture = Fixture::new(&["observe"]).await;
    let before = fixture.primary_state();
    let (status, snapshot) = fixture
        .request("/fed/v2/observe/snapshot?labels=true&v=2")
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        snapshot["available"], "available",
        "a complete cached scan must report its coverage"
    );
    assert!(
        snapshot["endpoints"].as_array().unwrap().len() >= 2,
        "stored registration metadata missing"
    );
    assert!(
        !snapshot.to_string().contains(LABEL_CANARY)
            && !snapshot.to_string().contains(CLAUDE_LABEL_CANARY),
        "labels leaked without peer opt-in"
    );
    fixture.configure(|config| {
        config["observe_labels"] = json!(true);
    });
    let (status, snapshot) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    assert_eq!(status, 200);
    assert!(
        !snapshot.to_string().contains(LABEL_CANARY)
            && !snapshot.to_string().contains(CLAUDE_LABEL_CANARY),
        "labels leaked without request opt-in"
    );
    let (status, snapshot) = fixture
        .request("/fed/v2/observe/snapshot?labels=true&v=2")
        .await;
    assert_eq!(status, 200);
    assert!(
        snapshot.to_string().contains(LABEL_CANARY),
        "explicit label opt-ins lost label"
    );
    let claude = snapshot["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|endpoint| {
            endpoint["id"]
                .as_str()
                .is_some_and(|id| id.starts_with(CLAUDE_ID))
        })
        .expect("claude endpoint missing");
    assert_eq!(
        claude["label"], CLAUDE_LABEL_CANARY,
        "the Claude session name, which `xmsg list` shows, was not exported"
    );
    assert!(
        !snapshot.to_string().contains(PATH_CANARY),
        "snapshot copied a private path"
    );
    assert!(
        !snapshot.to_string().contains(BODY_CANARY),
        "snapshot copied a reply body"
    );
    assert_eq!(
        fixture.primary_state(),
        before,
        "snapshot initialized or changed primary state"
    );
    assert!(!fixture.directory.path().join("must-not-scan").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn target_scope_omission_and_empty_are_distinct() {
    let fixture = Fixture::new(&["observe"]).await;
    fixture.configure(|config| {
        config["targets"] = json!(["sender"]);
    });
    let (_, page) = fixture.request("/fed/v2/observe/events?after=0&v=2").await;
    assert!(
        page["events"].as_array().unwrap().is_empty(),
        "excluded destination leaked through a correlation"
    );
    assert!(!page.to_string().contains("message-canary"));
    fixture.configure(|config| {
        config["targets"] = json!(["receiver"]);
    });
    let (_, page) = fixture.request("/fed/v2/observe/events?after=0&v=2").await;
    assert!(
        page["events"].as_array().unwrap().is_empty(),
        "excluded sender leaked through a correlation"
    );
    fixture.configure(|config| {
        config["targets"] = json!([]);
    });
    let (_, snapshot) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    assert!(
        snapshot["endpoints"].as_array().unwrap().is_empty(),
        "empty targets widened to all registrations"
    );
    fixture.configure(|config| {
        config.as_object_mut().unwrap().remove("targets");
    });
    let (_, page) = fixture.request("/fed/v2/observe/events?after=0&v=2").await;
    assert!(page["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["message_id"] == "message-canary"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_precedes_query_parsing_and_queries_are_bounded() {
    let denied = Fixture::new(&["list"]).await;
    assert_eq!(
        denied
            .request("/fed/v2/observe/events?after=not-a-number&v=2")
            .await
            .0,
        403,
        "query validation bypassed observe admission"
    );
    let fixture = Fixture::new(&["observe"]).await;
    for query in [
        "",
        "v=1",
        "after=-1",
        "after=1",
        "limit=0",
        "limit=201",
        "unexpected=1",
        "epoch=",
    ] {
        assert_eq!(
            fixture
                .request(&format!("/fed/v2/observe/events?{query}"))
                .await
                .0,
            400,
            "invalid cursor query accepted: {query}"
        );
    }
    let zeroes = "0".repeat(1100);
    assert_eq!(
        zeroes.parse::<i64>().unwrap(),
        0,
        "oversize query fixture must remain numerically valid"
    );
    assert_eq!(
        fixture
            .request(&format!("/fed/v2/observe/events?after={zeroes}&v=2"))
            .await
            .0,
        400,
        "oversized raw query accepted"
    );
    let version = format!("{zeroes}2");
    assert_eq!(
        version.parse::<u8>().unwrap(),
        2,
        "oversize snapshot fixture must remain a valid version"
    );
    assert_eq!(
        fixture
            .request(&format!("/fed/v2/observe/snapshot?v={version}"))
            .await
            .0,
        400,
        "oversized snapshot query accepted"
    );
    assert_eq!(
        fixture
            .request("/fed/v2/observe/snapshot?after=0&v=2")
            .await
            .0,
        400,
        "snapshot accepted a cursor field"
    );
    assert_eq!(
        fixture
            .request("/fed/v2/observe/events?after=0&v=2")
            .await
            .0,
        200
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_time_filter_does_not_depend_on_journal_maintenance() {
    let fixture = Fixture::new(&["observe"]).await;
    let old = xmsg::storage::now_epoch_secs() - 8 * 86400;
    fixture.observer.set_time_for_test(old);
    fixture.observer.publish(vec![Observation {
        kind: "message_recorded".into(),
        message_id: Some("expired-canary".into()),
        from: Some("sender".into()),
        to: Some("receiver".into()),
        body_availability: "not_recorded".into(),
        ..Default::default()
    }]);
    assert!(fixture.observer.flush_for_test(Duration::from_secs(3)));
    assert!(
        fixture
            .observer
            .page(xmsg::observe::Query {
                after: Some(0),
                ..Default::default()
            })
            .unwrap()
            .events
            .iter()
            .any(|v| v.observation.message_id.as_deref() == Some("expired-canary")),
        "expiry fixture was deleted before the export predicate"
    );
    let (_, page) = fixture.request("/fed/v2/observe/events?after=0&v=2").await;
    assert!(
        !page.to_string().contains("expired-canary"),
        "export leaked expired metadata before maintenance"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_invalidates_old_tls_but_fresh_handshake_succeeds() {
    let fixture = Fixture::new(&["observe"]).await;
    let (mut sender, connection) = fixture.connect().await;
    assert_eq!(
        Fixture::exchange(&mut sender, "/fed/v2/observe/events?v=2", "")
            .await
            .0,
        200
    );
    fixture.configure(|_| {});
    assert_eq!(
        Fixture::exchange(&mut sender, "/fed/v2/observe/events?v=2", "")
            .await
            .0,
        503,
        "old TLS policy survived reload"
    );
    assert_eq!(
        fixture.request("/fed/v2/observe/events?v=2").await.0,
        200,
        "fresh TLS did not recover after policy reload"
    );
    connection.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_during_prepared_response_refuses_events_and_snapshot() {
    let fixture = Fixture::new(&["observe"]).await;
    for uri in ["/fed/v2/observe/events?v=2", "/fed/v2/observe/snapshot?v=2"] {
        fixture.controls.before_emit.arm(1);
        let request = fixture.request(uri);
        let reload = async {
            tokio::time::timeout(
                Duration::from_secs(3),
                fixture.controls.before_emit.wait_for(1),
            )
            .await
            .unwrap();
            fixture.configure(|config| {
                config["allow"] = json!(["list"]);
            });
            fixture.controls.before_emit.release();
        };
        let ((status, page), ()) = tokio::join!(request, reload);
        assert_eq!(
            status, 403,
            "prepared metadata response survived policy revocation"
        );
        assert!(
            page.get("events").is_none() && page.get("endpoints").is_none(),
            "refusal contained prepared metadata"
        );
        fixture.configure(|config| {
            config["allow"] = json!(["observe"]);
        });
        assert_eq!(fixture.request(uri).await.0, 200);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_read_expires_inside_the_server_budget() {
    let fixture = Fixture::new(&["observe"]).await;
    for uri in ["/fed/v2/observe/events?v=2", "/fed/v2/observe/snapshot?v=2"] {
        fixture.controls.before_read.arm(1);
        let request = fixture.request(uri);
        let release = async {
            fixture.controls.before_read.wait_for(1).await;
            tokio::time::sleep(Duration::from_secs(6)).await;
            fixture.controls.before_read.release();
        };
        let ((status, _), ()) = tokio::join!(request, release);
        assert_eq!(
            status, 503,
            "held read bypassed the five-second server deadline"
        );
        assert_eq!(
            fixture.request(uri).await.0,
            200,
            "timed-out read leaked its permit"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn primary_lock_contention_returns_partial_without_waiting() {
    let fixture = Fixture::new(&["observe"]).await;
    let db = fixture.state.db.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = tokio::task::spawn_blocking(move || {
        let _guard = db.lock().unwrap();
        ready_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(7)).unwrap();
    });
    ready_rx.await.unwrap();
    let (status, page) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    release_tx.send(()).unwrap();
    holder.await.unwrap();
    assert_eq!(status, 200, "snapshot waited on primary bus lock");
    assert_eq!(page["available"], "partial");
    assert_eq!(fixture.request("/fed/v2/observe/snapshot?v=2").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_body_and_disallowed_source_are_refused() {
    let fixture = Fixture::new(&["observe"]).await;
    for uri in ["/fed/v2/observe/events?v=2", "/fed/v2/observe/snapshot?v=2"] {
        let (mut sender, connection) = fixture.connect().await;
        assert_eq!(
            Fixture::exchange(&mut sender, uri, "nonempty").await.0,
            400,
            "GET body accepted by metadata exporter"
        );
        assert_eq!(
            Fixture::exchange_with_encoding(&mut sender, uri, "nonempty", true)
                .await
                .0,
            400,
            "chunked GET body accepted by metadata exporter"
        );
        connection.abort();
    }
    fixture.configure(|config| {
        config["from"] = json!(["192.0.2.0/24"]);
    });
    assert_eq!(
        fixture.request("/fed/v2/observe/events?v=2").await.0,
        403,
        "observe ignored peer source policy"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observe_rate_bucket_is_separate_and_shared_by_both_export_routes() {
    let fixture = Fixture::with_rate(&["observe"], 1).await;
    assert!(fixture
        .state
        .rate_limiter
        .check_and_consume(&fixture.client_name, None));
    assert_eq!(
        fixture.request("/fed/v2/observe/events?v=2").await.0,
        200,
        "normal federation bucket throttled observation"
    );
    assert_eq!(
        fixture.request("/fed/v2/observe/events?v=2").await.0,
        429,
        "observation peer rate limit bypassed"
    );
    assert_eq!(
        fixture.request("/fed/v2/observe/snapshot?v=2").await.0,
        429,
        "snapshot bypassed shared observation bucket"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_slots_are_bounded_globally_across_peers_and_routes() {
    slot_bound_control(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_out_blocking_reads_keep_their_slots_until_io_finishes() {
    slot_bound_control(true).await;
}

async fn slot_bound_control(wait_for_timeout: bool) {
    let fixture = Arc::new(Fixture::new(&["observe"]).await);
    let second = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let second_cert = second.cert.der().to_vec();
    let second_pin = xmsg::fed::spki_sha256_from_der(&second_cert).unwrap();
    let second_name = xmsg::node::node_name_from_pin(&second_pin).unwrap();
    let first = serde_json::to_value(
        fixture
            .state
            .current_peers()
            .get_peer_config(&fixture.client_name)
            .unwrap(),
    )
    .unwrap();
    fixture.replace_peers(json!({fixture.client_name.clone():first,second_name:{"address":"127.0.0.1:1","pin":second_pin,"allow":["observe"]}}));
    fixture.controls.before_io.arm(8);
    let mut reads = Vec::new();
    for index in 0..8 {
        let fixture = fixture.clone();
        reads.push(tokio::spawn(async move {
            fixture
                .request(if index % 2 == 0 {
                    "/fed/v2/observe/events?v=2"
                } else {
                    "/fed/v2/observe/snapshot?v=2"
                })
                .await
                .0
        }));
    }
    tokio::time::timeout(
        Duration::from_secs(3),
        fixture.controls.before_io.wait_for(8),
    )
    .await
    .expect("eight baseline reads did not reach the forced gate");
    if wait_for_timeout {
        for read in reads.drain(..) {
            assert_eq!(
                read.await.unwrap(),
                503,
                "held blocking read did not reach its handler deadline"
            );
        }
    }
    let (mut sender, connection) = fixture
        .connect_as(&second_cert, &second.signing_key.serialize_der())
        .await;
    let ninth = Fixture::exchange(&mut sender, "/fed/v2/observe/events?v=2", "")
        .await
        .0;
    fixture.controls.before_io.release();
    tokio::time::timeout(
        Duration::from_secs(3),
        fixture.controls.workers_done.wait_for(8),
    )
    .await
    .expect("released blocking workers did not finish");
    for read in reads {
        assert_eq!(
            read.await.unwrap(),
            200,
            "admitted bounded read did not complete"
        );
    }
    assert_eq!(
        ninth, 429,
        "ninth cross-peer read bypassed the global eight-slot cap"
    );
    assert_eq!(
        Fixture::exchange(&mut sender, "/fed/v2/observe/snapshot?v=2", "")
            .await
            .0,
        200,
        "released read slots did not recover"
    );
    connection.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn literal_ca_identity_needs_its_own_observe_grant() {
    let mut fixture = Fixture::new(&["observe"]).await;
    let ca_file = fixture.ca_identity();
    fixture.replace_peers(json!({"owner.collector":{
        "address":"127.0.0.1:1","ca":ca_file,"identities":["spiffe://xmsg/host/collector/user/owner"],"allow":["list"]
    }}));
    assert_eq!(
        fixture
            .request("/fed/v2/observe/events?after=invalid&v=2")
            .await
            .0,
        403,
        "CA admission implied observation authority"
    );
    fixture.configure(|config| {
        config["allow"] = json!(["observe"]);
    });
    assert_eq!(
        fixture
            .request("/fed/v2/observe/events?v=2&after=0&limit=100")
            .await
            .0,
        200,
        "explicit literal CA observer did not export metadata"
    );
    assert_eq!(
        fixture
            .request("/fed/v2/observe/snapshot?v=2&labels=false")
            .await
            .0,
        200
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_spanning_reload_does_not_acquire_the_new_policy_witness() {
    let fixture = Fixture::new(&["observe"]).await;
    fixture.controls.before_handshake.arm(1);
    let request = fixture.request("/fed/v2/observe/events?v=2");
    let reload = async {
        tokio::time::timeout(
            Duration::from_secs(2),
            fixture.controls.before_handshake.wait_for(1),
        )
        .await
        .unwrap();
        fixture.configure(|_| {});
        fixture.controls.before_handshake.release();
    };
    let ((status, _), ()) = tokio::join!(request, reload);
    assert_eq!(
        status, 503,
        "handshake spanning reload must require fresh authentication"
    );
    assert_eq!(fixture.request("/fed/v2/observe/events?v=2").await.0, 200);
}

async fn held_dispatcher_readiness_control() {
    let (client, server) = tokio::io::duplex(4096);
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(client))
            .await
            .unwrap();
    let requests = Arc::new(AtomicU64::new(0));
    let observed = requests.clone();
    let server = tokio::spawn(async move {
        let service =
            hyper::service::service_fn(move |_request: hyper::Request<hyper::body::Incoming>| {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                        Bytes::from_static(b"{}"),
                    )))
                }
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .await;
    });
    let first = sender.send_request(
        hyper::Request::get("/first")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );
    assert!(
        !sender.is_ready(),
        "forced control did not consume the buffered slot"
    );
    let second = Fixture::exchange(&mut sender, "/second", "");
    tokio::pin!(second);
    let initial = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(second.as_mut(), cx))
    })
    .await;
    assert!(
        initial.is_pending(),
        "fixture sent before the paused dispatcher was released"
    );
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let response = tokio::time::timeout(Duration::from_secs(8), first)
        .await
        .unwrap()
        .unwrap();
    response.into_body().collect().await.unwrap();
    assert_eq!(second.await.0, 200);
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "fixture retried or replaced a request"
    );
    driver.abort();
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_hub_resolver_cannot_restore_revoked_observe_authority() {
    held_dispatcher_readiness_control().await;
    let mut fixture = Fixture::new(&["observe"]).await;
    let ca_file = fixture.ca_identity();
    let hub = |rights: Vec<&str>| {
        json!({"peers":{},"hub":{
            "patterns":[{"pattern":"spiffe://xmsg/host/*/user/*","ca":ca_file}],
            "rules":[{"pattern":"spiffe://xmsg/host/collector/user/owner","allow":rights}]
        }})
    };
    fixture.replace_peers(hub(vec!["observe"]));
    assert_eq!(fixture.request("/fed/v2/observe/events?v=2").await.0, 200);
    let old = fixture.state.current_peers();
    fixture.replace_peers(hub(vec!["list"]));
    let (mut sender, connection) = fixture.connect().await;
    assert_eq!(
        Fixture::exchange(&mut sender, "/fed/v2/observe/events?v=2", "")
            .await
            .0,
        403
    );
    old.resolve_incoming_peer(
        &rustls::pki_types::CertificateDer::from(fixture.client_cert.clone()),
        &[],
    )
    .unwrap();
    let current = fixture.state.current_peers();
    let uri = xmsg::fed::extract_uri_sans(&fixture.client_cert)
        .unwrap()
        .remove(0);
    assert!(
        current
            .admitted_clients
            .read()
            .unwrap()
            .get(&uri)
            .unwrap()
            .config
            .allow
            .iter()
            .any(|right| right == "observe"),
        "forced old resolver did not overwrite the shared cache"
    );
    assert!(
        !current
            .get_peer_config(&fixture.client_name)
            .unwrap()
            .allow
            .iter()
            .any(|right| right == "observe"),
        "current rule lookup restored a stale observe grant"
    );
    assert_eq!(
        Fixture::exchange(&mut sender, "/fed/v2/observe/events?v=2", "")
            .await
            .0,
        403,
        "old shared hub cache restored revoked observe authority"
    );
    assert_eq!(
        Fixture::exchange(&mut sender, "/fed/v2/observe/snapshot?v=2", "")
            .await
            .0,
        403
    );
    connection.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_database_lock_cannot_stall_the_primary_bus_mutex() {
    let fixture = Fixture::new(&["observe"]).await;
    let writer =
        rusqlite::Connection::open(fixture.directory.path().join("primary.sqlite")).unwrap();
    assert_eq!(
        writer
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "delete",
        "external lock control needs rollback-journal locking"
    );
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let (status, page) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    let primary_available = fixture
        .state
        .db
        .try_lock()
        .map(|connection| {
            connection
                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .unwrap()
                == 1
        })
        .unwrap_or(false);
    writer.execute_batch("ROLLBACK").unwrap();
    assert!(
        primary_available,
        "snapshot SQL retained the primary bus mutex while externally busy"
    );
    assert_eq!(
        status, 200,
        "snapshot did not return partial promptly under an external database lock"
    );
    assert_eq!(page["available"], "partial");
    assert_eq!(fixture.request("/fed/v2/observe/snapshot?v=2").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_bounds_source_work_before_projecting_the_catalog() {
    let fixture = Fixture::new(&["observe"]).await;
    {
        let connection = fixture.state.db.lock().unwrap();
        for index in 0..300 {
            let instance = format!("{index:08x}-aaaa-4111-8111-111111111111");
            let codex = format!("{index:08x}-bbbb-4111-8111-111111111111");
            connection
                .execute(
                    "INSERT INTO instance_seen(id,harness,last_live) VALUES(?1,'claude',?2)",
                    rusqlite::params![instance, xmsg::storage::now_epoch_secs()],
                )
                .unwrap();
            connection.execute("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at) VALUES(?1,'/synthetic',0,'synthetic',1,'synthetic',?2)",rusqlite::params![codex,xmsg::storage::now_epoch_secs()]).unwrap();
            // Live claims and plugin sessions sort after the seen rows, so the 200-endpoint page holds only stored metadata.
            let claim = format!("f{index:07x}-cccc-4111-8111-111111111111");
            connection
                .execute(
                    "INSERT INTO instance_claims(id,pid,proc_start,suffix,created_at) VALUES(?1,?2,'synthetic',1,?3)",
                    rusqlite::params![claim, 10_000 + index, xmsg::storage::now_epoch_secs()],
                )
                .unwrap();
            let plugin = format!("f{index:07x}-dddd-4111-8111-111111111111");
            connection
                .execute(
                    "INSERT INTO plugin_sessions(address,conn,harness,session,registered_at,pid,reg) VALUES(?1,?2,'hermes','synthetic',?3,?4,'')",
                    rusqlite::params![plugin, format!("c-{index}"), xmsg::storage::now_epoch_secs(), 20_000 + index],
                )
                .unwrap();
        }
    }
    let (status, page) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    assert_eq!(status, 200);
    assert_eq!(page["endpoints"].as_array().unwrap().len(), 200);
    assert_eq!(page["truncated"], true);
    assert_eq!(
        fixture
            .controls
            .snapshot_candidates
            .load(std::sync::atomic::Ordering::SeqCst),
        804,
        "snapshot exceeded bounded metadata-source work"
    );
    assert!(
        page["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .all(|record| record["state"] == "seen"),
        "stored registration metadata was promoted to current liveness"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_node_opt_in_off_refuses_on_returns() {
    let fixture = Fixture::new(&["observe"]).await;
    let (status_off, _) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-canary")
        .await;
    assert_eq!(
        status_off, 403,
        "reply export must refuse when observe_transcript is off"
    );
    fixture.configure(|c| {
        c["observe_transcript"] = json!(true);
    });
    let (status_on, body_on) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-canary")
        .await;
    assert_eq!(status_on, 200);
    let replies = body_on["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["text"], BODY_CANARY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_targets_hide_event_but_reply_text_leaks() {
    let fixture = Fixture::new(&["observe"]).await;
    fixture.configure(|c| {
        c["observe_transcript"] = json!(true);
        c["targets"] = json!(["sender"]);
    });
    let (ev_status, ev_body) = fixture.request("/fed/v2/observe/events?v=2").await;
    assert_eq!(ev_status, 200);
    assert!(
        !ev_body["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["message_id"] == "message-canary"),
        "event view hides message-canary when receiver is not in targets"
    );
    let (rep_status, rep_body) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-canary")
        .await;
    assert_eq!(rep_status, 200);
    assert!(
        rep_body["replies"].as_array().unwrap().is_empty(),
        "reply export must also hide replies when original message endpoint is outside targets"
    );
    assert!(!rep_body.to_string().contains(BODY_CANARY));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_reply_response_total_bytes_vs_collector_cap() {
    let fixture = Fixture::new(&["observe"]).await;
    fixture.configure(|c| {
        c["observe_transcript"] = json!(true);
    });
    {
        let connection = fixture.state.db.lock().unwrap();
        connection
            .execute(
                "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('message-bulk',?1,'receiver','sender',1,'queued')",
                [xmsg::storage::now_epoch_secs()],
            )
            .unwrap();
        let big = "x".repeat(16 * 1024);
        for _ in 0..21 {
            xmsg::storage::insert_reply(
                &connection,
                "message-bulk",
                "sender",
                &big,
                Some("stored"),
                None,
            )
            .unwrap();
        }
    }
    let (status, body) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-bulk")
        .await;
    assert_eq!(status, 200);
    let encoded = serde_json::to_vec(&body).unwrap();
    assert!(
        encoded.len() <= 192 * 1024,
        "encoded reply response {} exceeded 192 KiB cap",
        encoded.len()
    );
    assert_eq!(body["has_more"], true);
    let first_page = body["replies"].as_array().unwrap();
    assert!(first_page.len() < 21);
    let last_seq = first_page.last().unwrap()["seq"].as_i64().unwrap();
    let (p2_status, p2_body) = fixture
        .request(&format!(
            "/fed/v2/observe/reply?v=2&message_id=message-bulk&after={last_seq}"
        ))
        .await;
    assert_eq!(p2_status, 200);
    let p2_replies = p2_body["replies"].as_array().unwrap();
    assert!(!p2_replies.is_empty());
    assert!(p2_replies
        .iter()
        .all(|r| r["seq"].as_i64().unwrap() > last_seq));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_labeled_from_name_is_allowed_by_targets() {
    let fixture = Fixture::new(&["observe"]).await;
    let labeled_from = format!("alice · sender@{}", fixture.state.node_name);
    {
        let connection = fixture.state.db.lock().unwrap();
        connection
            .execute(
                "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('message-labeled',?1,'receiver',?2,1,'queued')",
                rusqlite::params![xmsg::storage::now_epoch_secs(), labeled_from],
            )
            .unwrap();
        xmsg::storage::insert_reply(
            &connection,
            "message-labeled",
            "receiver",
            "labeled-reply-ok",
            Some("stored"),
            None,
        )
        .unwrap();
    }
    fixture.configure(|c| {
        c["observe_transcript"] = json!(true);
        c["targets"] = json!(["sender", "receiver"]);
    });
    let (status, body) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-labeled")
        .await;
    assert_eq!(status, 200);
    let replies = body["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["text"], "labeled-reply-ok");
}

fn observation_logs() -> &'static Arc<Mutex<Vec<u8>>> {
    use std::io::{self, Write};

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    static LOGS: std::sync::OnceLock<Arc<Mutex<Vec<u8>>>> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs.0
    })
}

#[tokio::test]
async fn gate431_cursor_is_scoped_to_message() {
    let logs = observation_logs();
    assert_cursor_and_log_requests().await;

    let logs = logs.lock().unwrap();
    let captured = String::from_utf8_lossy(&logs);
    assert!(
        captured.contains("observe transcript reply read"),
        "node log was not captured"
    );
    assert!(
        captured.contains("message-other"),
        "successful read missing from the log"
    );
    assert!(
        !captured.contains("PROBE_OTHER_MESSAGE_TEXT"),
        "node logged the reply text"
    );
    assert!(
        !captured.contains("invalid-log-id"),
        "node logged an unvalidated id"
    );
}

async fn assert_cursor_and_log_requests() {
    let fixture = Fixture::new(&["observe"]).await;
    fixture.configure(|c| {
        c["observe_transcript"] = json!(true);
    });
    {
        let connection = fixture.state.db.lock().unwrap();
        connection.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('message-other',?1,'receiver','sender',1,'queued')",
            [xmsg::storage::now_epoch_secs()],
        ).unwrap();
        xmsg::storage::insert_reply(
            &connection,
            "message-other",
            "sender",
            "PROBE_OTHER_MESSAGE_TEXT",
            Some("stored"),
            None,
        )
        .unwrap();
    }
    let (s0, b0) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-other")
        .await;
    assert_eq!(s0, 200);
    assert!(
        b0.to_string().contains("PROBE_OTHER_MESSAGE_TEXT"),
        "positive control"
    );
    let (s1, b1) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=message-canary&after=0")
        .await;
    assert_eq!(s1, 200);
    assert!(
        !b1.to_string().contains("PROBE_OTHER_MESSAGE_TEXT"),
        "cursor crossed into another message"
    );
    let (status, _) = fixture
        .request("/fed/v2/observe/reply?v=2&message_id=invalid-log-id%20")
        .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn u6_node_authenticates_binds_pages_and_requires_durable_audit() {
    use harness_transcript_fixture::{SESSION, TEXT};
    let fixture = Fixture::new(&["observe"]).await;
    harness_transcript_fixture::install(&fixture.state, fixture.directory.path());

    let scope = "0".repeat(32);
    let first = json!({"session":SESSION, "scope":scope, "page":1});
    assert_eq!(fetch_harness_page(&fixture, first.clone()).await.0, 403);
    fixture.configure(|peer| {
        peer["observe_transcript"] = json!(true);
        peer["targets"] = json!(["55555555-5555-4555-8555-555555555555"]);
    });
    let (outside, body) = fetch_harness_page(&fixture, first.clone()).await;
    assert_eq!(outside, 403);
    assert!(!body.to_string().contains(TEXT));
    fixture.configure(|peer| peer["targets"] = json!([SESSION]));
    {
        let db = fixture.state.db.lock().unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM harness_transcript_audit", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
        db.execute_batch(
            "CREATE TRIGGER fail_u6_intent BEFORE INSERT ON harness_transcript_audit
            WHEN NEW.disposition='started' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
    }
    let (status, body) = fetch_harness_page(&fixture, first.clone()).await;
    assert_eq!(status, 503);
    assert!(!body.to_string().contains(TEXT));
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_u6_intent")
        .unwrap();
    let (status, page) = fetch_harness_page(&fixture, first.clone()).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["events"].as_array().unwrap().len(), 64);
    assert_eq!(page["events"][0]["content"]["text"], TEXT);
    assert!(!page.to_string().contains("u6-excluded-field-canary"));
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = json!({"session":SESSION, "scope":scope, "page":2, "cursor":cursor});
    let mut wrong = next.clone();
    wrong["scope"] = json!("1".repeat(32));
    assert_eq!(fetch_harness_page(&fixture, wrong).await.0, 409);
    let (status, page) = fetch_harness_page(&fixture, next.clone()).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["events"].as_array().unwrap().len(), 6);
    assert_eq!(fetch_harness_page(&fixture, next).await.0, 409);

    let count: i64 = fixture.state.db.lock().unwrap().query_row(
        "SELECT count(*) FROM harness_transcript_audit WHERE disposition='released' AND response_bytes > 0",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(count, 2);
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_u6_audit BEFORE INSERT ON harness_transcript_audit
         WHEN NEW.disposition='released' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
    let (status, body) = fetch_harness_page(&fixture, first).await;
    assert_eq!(status, 503);
    assert!(!body.to_string().contains(TEXT));
}

async fn fetch_harness_page(fixture: &Fixture, query: Value) -> (u16, Value) {
    let (mut sender, task) = fixture.connect().await;
    let response = sender
        .send_request(
            hyper::Request::post("/fed/v2/observe/harness-transcript")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(query.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    task.abort();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn u6_node_exports_a_registered_codex_rollout_over_tls() {
    use harness_transcript_fixture::{SESSION, TEXT};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
    use xmsg::codex::{CodexConfig, FreshRootRegistration};

    let fixture = Fixture::new(&["observe"]).await;
    let root = fixture.directory.path().canonicalize().unwrap();
    let home = root.join("codex");
    let sessions = home.join("sessions");
    let locks = home.join("thread-writer-locks");
    let proc_root = root.join("codex-proc");
    let process = proc_root.join("42");
    for directory in [
        &sessions,
        &locks,
        &process.join("fd"),
        &process.join("fdinfo"),
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    std::fs::write(
        process.join("stat"),
        format!("42 (fixture) S {} 123", ["0"; 18].join(" ")),
    )
    .unwrap();
    let lock_path = locks.join(format!("{SESSION}.lock"));
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let meta = lock.metadata().unwrap();
    symlink(&lock_path, process.join("fd/4")).unwrap();
    std::fs::write(
        process.join("fdinfo/4"),
        format!(
            "lock: 1: FLOCK ADVISORY WRITE 42 {:02x}:{:02x}:{} 0 EOF\n",
            xmsg::agy::dev_major(meta.dev()),
            xmsg::agy::dev_minor(meta.dev()),
            meta.ino(),
        ),
    )
    .unwrap();
    let path = sessions.join(format!("rollout-{SESSION}.jsonl"));
    let header = json!({"type": "session_meta", "payload": {"id": SESSION, "session_id": SESSION}});
    let event = json!({"type": "response_item", "payload": {
        "type": "message", "role": "user", "env": "u6-codex-excluded",
        "content": [{"type": "input_text", "text": TEXT}]
    }});
    let canaries = [
        "u6-codex-base",
        "u6-codex-turn-path",
        "u6-codex-developer",
        "u6-codex-encrypted",
        "u6-codex-token",
        "u6-codex-system",
        "u6-codex-rate",
        "u6-codex-injected-environment",
        "u6-codex-injected-agents",
        "u6-codex-injected-user-instructions",
    ];
    let user = |text: String| {
        json!({"type":"response_item","payload":{"type":"message","role":"user","content":[
            {"type":"input_text","text":text}
        ]}})
    };
    let rows = [
        json!({"type": "session_meta", "payload": {"id": SESSION, "session_id": SESSION, "base_instructions": {"text": canaries[0]}}}),
        json!({"type":"turn_context","payload":{"type":"turn_context","cwd":canaries[1]}}),
        json!({"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":canaries[2]}]}}),
        json!({"type":"response_item","payload":{"type":"reasoning","encrypted_content":canaries[3]}}),
        json!({"type":"event_msg","payload":{"type":"token_count","info":{"note":canaries[4]},"rate_limits":{"note":canaries[6]}}}),
        json!({"type":"response_item","payload":{"type":"message","role":"system","content":[{"type":"input_text","text":canaries[5]}]}}),
        user(format!(
            "<environment_context>\n<cwd>{}</cwd>\n</environment_context>",
            canaries[7]
        )),
        user(format!(
            "# AGENTS.md instructions for fixture\n{}",
            canaries[8]
        )),
        user(format!(
            "<user_instructions>\n{}\n</user_instructions>",
            canaries[9]
        )),
        event.clone(),
    ];
    let rollout: String = rows.iter().map(|row| format!("{row}\n")).collect();
    std::fs::write(&path, rollout).unwrap();
    let runtime = xmsg::codex::init_for_db(
        &fixture.state.db,
        CodexConfig {
            proc_root,
            codex_homes: vec![home],
            ..Default::default()
        },
    );
    let admitted = {
        let mut runtime = runtime.lock().unwrap();
        let config = runtime.config.clone();
        runtime
            .store
            .register_fresh_root(
                &config,
                FreshRootRegistration {
                    owner_pid: 42,
                    owner_starttime: "123",
                    root_id: SESSION,
                    cwd_hint: None,
                    label_override: None,
                    allow_candidate: false,
                },
            )
            .unwrap()
            .unwrap()
    };
    const HISTORY: &str = "44444444-4444-4444-8444-444444444444";
    let generation = admitted.generation;
    {
        let db = fixture.state.db.lock().unwrap();
        xmsg::storage::upsert_codex_root(&db, &admitted).unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at,active)
             SELECT ?1,codex_home,owner_pid,owner_starttime,generation,'historical',registered_at,0
             FROM codex_roots WHERE root_id=?2",
            [HISTORY, SESSION],
        ).unwrap();
    }
    let epoch = "a".repeat(32);
    let mut activity = xmsg::activity::ActivityEngine::disabled();
    activity.enabled = true;
    activity.state_epoch = epoch.clone();
    let now = xmsg::storage::now_epoch_secs();
    activity.rows.insert(
        SESSION.into(),
        xmsg::activity::store::StoredActivityRow {
            address: SESSION.into(),
            harness: xmsg::activity::ActivityHarness::Codex,
            incarnation: generation,
            owner: Some(xmsg::activity::OwnerProof {
                pid: 42,
                started_at: 123,
            }),
            owner_boot_id: None,
            state: xmsg::activity::ActivityState::Idle,
            block: None,
            reason: None,
            open_correlations: Vec::new(),
            last_native_seq: None,
            last_event_id: None,
            last_payload_digest: None,
            changed_at: now,
            fresh_at: now,
            ended_at: None,
            revision: 1,
            stop_failed: false,
        },
    );
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    xmsg::activity::register_runtime(
        &fixture.state.db,
        xmsg::activity::ActivityRuntime {
            engine: Arc::new(Mutex::new(activity)),
            tx,
        },
    );
    let witness = json!({"state_epoch":epoch,"incarnation":generation});
    xmsg::harness_transcript::install(
        &fixture.state.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    let snapshot_entry = |page: &Value, id: &str| {
        page["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == format!("{id}@{}", fixture.state.node_name))
            .unwrap()
            .clone()
    };
    let (status, snapshot) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    assert_eq!(status, 200);
    let idle = snapshot_entry(&snapshot, SESSION);
    assert_eq!(idle["state"], "registered");
    assert_eq!(idle["activity"]["state"], "idle");
    assert_eq!(idle["activity"]["incarnation"], generation);
    assert_eq!(snapshot_entry(&snapshot, HISTORY)["state"], "seen");

    {
        let activity = xmsg::activity::runtime_for_db(&fixture.state.db).unwrap();
        let mut engine = activity.engine.lock().unwrap();
        let row = engine.rows.get_mut(SESSION).unwrap();
        row.state = xmsg::activity::ActivityState::Working;
        row.revision += 1;
    }
    xmsg::storage::mark_live(&fixture.state.db.lock().unwrap(), SESSION, "codex", now).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (status, snapshot) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
            assert_eq!(status, 200);
            let working = snapshot_entry(&snapshot, SESSION);
            assert_eq!(working["state"], "registered");
            if working["activity"]["state"] == "working" {
                assert_eq!(working["activity"]["incarnation"], generation);
                break;
            }
            tokio::time::sleep(Duration::from_millis(750)).await;
        }
    })
    .await
    .expect("working live root was not observed");

    fixture.configure(|peer| peer["observe_transcript"] = json!(true));
    let query = json!({"session":SESSION, "scope":"0".repeat(32), "page":1});
    fixture.configure(|peer| peer["observe_transcript"] = json!(false));
    assert_eq!(fetch_harness_page(&fixture, query.clone()).await.0, 403);
    fixture.configure(|peer| {
        peer["observe_transcript"] = json!(true);
        peer["targets"] = json!([HISTORY]);
    });
    assert_eq!(fetch_harness_page(&fixture, query.clone()).await.0, 403);
    fixture.configure(|peer| {
        peer.as_object_mut().unwrap().remove("targets");
    });
    let mut history = query.clone();
    history["session"] = json!(HISTORY);
    let (historical_status, historical_page) = fetch_harness_page(&fixture, history).await;
    assert_ne!(historical_status, 200);
    assert!(!historical_page.to_string().contains(TEXT));

    let (status, page) = fetch_harness_page(&fixture, query.clone()).await;
    assert_eq!(status, 200, "{page}");
    assert!(!page.to_string().contains("u6-codex-excluded"));
    let text = page.to_string();
    let exposed: Vec<_> = canaries
        .iter()
        .enumerate()
        .filter_map(|(i, value)| text.contains(value).then_some(i))
        .collect();
    assert!(
        exposed.is_empty(),
        "projected forbidden Codex canaries at indices {exposed:?}"
    );
    assert_eq!(page["events"][0]["content"]["text"], TEXT);
    assert_eq!(page["ignored_records"], 9);

    async fn open_live(
        fixture: &Fixture,
        checkpoint: Value,
        witness: &Value,
    ) -> (hyper::body::Incoming, tokio::task::JoinHandle<()>) {
        let (mut sender, task) = fixture.connect().await;
        let request = hyper::Request::post("/fed/v2/observe/harness-live")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                json!({"selection":{"session": SESSION, "checkpoint": checkpoint},"activity":witness}).to_string(),
            )))
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        (response.into_body(), task)
    }

    async fn live_frame(stream: &mut hyper::body::Incoming) -> Option<Value> {
        let frame = tokio::time::timeout(Duration::from_secs(5), stream.frame())
            .await
            .unwrap()?;
        Some(serde_json::from_slice(frame.unwrap().data_ref().unwrap()).unwrap())
    }

    let (mut live, task) = open_live(&fixture, Value::Null, &witness).await;
    let latest = live_frame(&mut live).await.unwrap();
    assert_eq!(latest["snapshot"], true);
    assert_eq!(latest["page"]["watermark"], 1);
    assert_eq!(
        latest["page"]["rows"][0]["display"]["content"]["text"],
        TEXT
    );
    for canary in canaries {
        assert!(!latest.to_string().contains(canary));
    }
    let first_checkpoint = json!({"incarnation":latest["page"]["incarnation"],"offset":1});

    use std::io::Write;
    let mut rollout = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    let later = user("next complete record".into()).to_string();
    rollout.write_all(later.as_bytes()).unwrap();
    let incomplete = live_frame(&mut live).await.unwrap();
    assert_eq!(incomplete["page"]["watermark"], 1);
    assert_eq!(incomplete["page"]["rows"], json!([]));
    rollout.write_all(b"\n").unwrap();
    let next = live_frame(&mut live).await.unwrap();
    assert_eq!(next["snapshot"], false);
    assert_eq!(next["page"]["rows"][0]["offset"], 2);
    assert_eq!(
        next["page"]["rows"][0]["display"]["content"]["text"],
        "next complete record"
    );
    let archived = json!({
        "session": SESSION, "scope": "3".repeat(32), "page": 1, "tail_v1": true,
        "live_before": {
            "before": {"incarnation": next["page"]["incarnation"], "offset": 2},
            "activity": witness,
        },
    });
    let (archived_status, archive_page) = fetch_harness_page(&fixture, archived.clone()).await;
    assert_eq!(archived_status, 200, "{archive_page}");
    assert_eq!(archive_page["events"][0]["content"]["text"], TEXT);
    assert!(!archive_page.to_string().contains("next complete record"));
    let mut wrong = archived;
    wrong["live_before"]["before"]["incarnation"] = json!(ulid::Ulid::new().to_string());
    assert_eq!(fetch_harness_page(&fixture, wrong).await.0, 409);
    let registration = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(format!("codex:{generation}").as_bytes()))
    };
    let pinned = json!({
        "session": SESSION, "scope": "4".repeat(32), "page": 1, "tail_v1": true,
        "expected": {"activity": witness, "registration": registration},
    });
    assert_eq!(fetch_harness_page(&fixture, pinned.clone()).await.0, 200);
    let mut wrong_registration = pinned.clone();
    wrong_registration["expected"]["registration"] = json!("f".repeat(64));
    assert_eq!(
        fetch_harness_page(&fixture, wrong_registration).await.0,
        409
    );
    let mut old_activity = pinned;
    old_activity["expected"]["activity"]["state_epoch"] = json!("f".repeat(32));
    assert_eq!(fetch_harness_page(&fixture, old_activity).await.0, 409);
    drop(live);
    task.abort();

    let (mut again, task) = open_live(&fixture, first_checkpoint.clone(), &witness).await;
    assert_eq!(live_frame(&mut again).await.unwrap(), next);
    assert_eq!(
        live_frame(&mut again).await.unwrap()["page"]["rows"],
        json!([])
    );

    drop(again);
    task.abort();
    let _ = task.await;
    let pad = json!({"type":"ignored","data":"x".repeat(8192)});
    writeln!(rollout, "{}", user("first unseen".into())).unwrap();
    for _ in 0..140 {
        writeln!(rollout, "{pad}").unwrap();
    }
    let resume = json!({"incarnation":next["page"]["incarnation"],"offset":2});
    let (mut resumed, task) = open_live(&fixture, resume, &witness).await;
    let exact = live_frame(&mut resumed).await.unwrap();
    assert_eq!(exact["snapshot"], false);
    assert_eq!(exact["page"]["rows"][0]["offset"], 3);
    assert_eq!(
        exact["page"]["rows"][0]["display"]["content"]["text"],
        "first unseen"
    );
    drop(resumed);
    task.abort();
    let _ = task.await;

    writeln!(rollout, "{}", user("stale middle".into())).unwrap();
    for _ in 0..140 {
        writeln!(rollout, "{pad}").unwrap();
    }
    for i in 0..40 {
        writeln!(rollout, "{}", user(format!("latest {i}"))).unwrap();
    }
    let (mut again, task) = open_live(&fixture, Value::Null, &witness).await;
    let fresh = live_frame(&mut again).await.unwrap();
    let rows = fresh["page"]["rows"].as_array().unwrap();
    assert_eq!(fresh["snapshot"], true);
    assert_eq!(
        rows.last().unwrap()["display"]["content"]["text"],
        "latest 39"
    );
    assert_eq!(rows.len(), 32);
    assert_eq!(rows[0]["display"]["content"]["text"], "latest 8");
    for _ in 0..2 {
        let poll = live_frame(&mut again).await.unwrap();
        assert_eq!(poll["page"]["rows"], json!([]));
        assert_eq!(poll["page"]["watermark"], fresh["page"]["watermark"]);
    }

    fixture.configure(|peer| peer["observe_transcript"] = json!(false));
    writeln!(rollout, "{}", user("revoked before release".into())).unwrap();
    assert!(live_frame(&mut again).await.is_none());
    task.abort();
    fixture.configure(|peer| peer["observe_transcript"] = json!(true));

    let replacement = format!("{header}\n{}\n", user("rewritten in place".into()));
    std::fs::write(&path, &replacement).unwrap();
    let (mut reset, task) = open_live(&fixture, first_checkpoint, &witness).await;
    let gap = live_frame(&mut reset).await.unwrap();
    assert_eq!(gap["page"]["gap"], true);
    assert_eq!(gap["page"]["rows"], json!([]));
    assert_ne!(gap["page"]["incarnation"], next["page"]["incarnation"]);
    task.abort();

    let (mut audit_stream, task) = open_live(&fixture, Value::Null, &witness).await;
    assert!(live_frame(&mut audit_stream).await.is_some());
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_live_release BEFORE INSERT ON harness_transcript_audit
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
        )
        .unwrap();
    writeln!(rollout, "{}", user("after ledger failure".into())).unwrap();
    assert!(
        live_frame(&mut audit_stream).await.is_none(),
        "node released after ledger failure"
    );
    task.abort();
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_live_release")
        .unwrap();

    let activity = xmsg::activity::runtime_for_db(&fixture.state.db).unwrap();
    activity.engine.lock().unwrap().state_epoch = "b".repeat(32);
    let (mut stale, task) = fixture.connect().await;
    let request = hyper::Request::post("/fed/v2/observe/harness-live")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            json!({
                "selection":{"session":SESSION,"checkpoint":null},"activity":witness
            })
            .to_string(),
        )))
        .unwrap();
    let response = stale.send_request(request).await.unwrap();
    assert_ne!(
        response.status(),
        200,
        "stale activity epoch opened a new stream"
    );
    task.abort();
    activity.engine.lock().unwrap().state_epoch = "a".repeat(32);

    std::fs::rename(&path, sessions.join("detached")).unwrap();
    std::fs::write(path, format!("{header}\n{event}\n")).unwrap();
    let (status, refused) = fetch_harness_page(&fixture, query).await;
    assert_ne!(status, 200);
    assert!(!refused.to_string().contains(TEXT));
    xmsg::activity::unregister_runtime(&fixture.state.db);
}

#[tokio::test]
async fn u6_node_exports_a_registered_agy_sqlite_conversation_over_tls() {
    use harness_transcript_fixture::{SESSION, TEXT};
    use xmsg::agy::{AgyCredentials, AgySessionInfo};

    const TRAJECTORY: &str = "44444444-4444-4444-8444-444444444444";
    let fixture = Fixture::new(&["observe"]).await;
    let root = fixture
        .directory
        .path()
        .canonicalize()
        .unwrap()
        .join("conversations");
    let process = fixture.state.agy_config.proc_root.join("42");
    for directory in [&root, &process] {
        std::fs::create_dir_all(directory).unwrap();
    }
    std::fs::write(
        process.join("stat"),
        format!("42 (fixture) S {} 123", ["0"; 18].join(" ")),
    )
    .unwrap();
    fixture.state.agy_store.write().unwrap().insert(
        SESSION.into(),
        AgySessionInfo::new_with_credentials(
            SESSION.into(),
            42,
            "123".into(),
            AgyCredentials {
                ls_address: String::new(),
                csrf_token: String::new(),
                is_stale: false,
            },
        ),
    );
    let db = rusqlite::Connection::open(root.join(format!("{SESSION}.db"))).unwrap();
    db.execute_batch(
        "CREATE TABLE trajectory_meta (trajectory_id TEXT, cascade_id TEXT);
         CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, step_format INTEGER, step_payload BLOB);",
    ).unwrap();
    db.execute(
        "INSERT INTO trajectory_meta VALUES (?1, ?2)",
        [TRAJECTORY, SESSION],
    )
    .unwrap();
    // Format-0 step 14 with field 19 carrying user_response (field 2).
    let mut fields = vec![0x12, TEXT.len() as u8];
    fields.extend_from_slice(TEXT.as_bytes());
    fields.extend_from_slice(b"\x0a\x0fu6-agy-excluded");
    let mut payload = vec![0x08, 14, 0x9a, 0x01, fields.len() as u8];
    payload.extend(fields);
    db.execute("INSERT INTO steps VALUES (1, 14, 0, ?1)", [payload])
        .unwrap();
    xmsg::harness_transcript::install(
        &fixture.state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(root),
        },
    );
    fixture.configure(|peer| peer["observe_transcript"] = json!(true));
    let query = json!({"session":SESSION, "scope":"0".repeat(32), "page":1});
    let (status, page) = fetch_harness_page(&fixture, query.clone()).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["events"][0]["content"]["text"], TEXT);
    assert!(!page.to_string().contains("u6-agy-excluded"));

    db.execute("UPDATE trajectory_meta SET cascade_id = ?1", [TRAJECTORY])
        .unwrap();
    let (status, refused) = fetch_harness_page(&fixture, query).await;
    assert_ne!(status, 200);
    assert!(!refused.to_string().contains(TEXT));
}

#[tokio::test]
async fn u6_node_does_not_log_or_persist_projected_pages() {
    use harness_transcript_fixture::SESSION;

    let logs = observation_logs();
    let fixture = Fixture::new(&["observe"]).await;
    let root = fixture.directory.path();
    harness_transcript_fixture::install(&fixture.state, root);
    fixture.configure(|peer| peer["observe_transcript"] = json!(true));
    let canary = "u6-node-transient-projection";
    let project = root.join("project");
    let row = json!({"type":"user","sessionId":SESSION,"message":{"role":"user","content":canary}});
    std::fs::write(
        project.join(format!("{SESSION}.jsonl")),
        format!("{row}\n").repeat(70),
    )
    .unwrap();
    let scope = "0".repeat(32);
    let (status, page) = fetch_harness_page(
        &fixture,
        json!({"session":SESSION, "scope":scope, "page":1}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(page.to_string().contains(canary));
    let next = json!({"session":SESSION, "scope":scope, "page":2,"cursor":page["next_cursor"]});
    assert_eq!(fetch_harness_page(&fixture, next.clone()).await.0, 200);
    let (status, body) = fetch_harness_page(&fixture, next).await;
    assert_eq!(status, 409);
    assert!(!body.to_string().contains(canary));
    tracing::info!("u6 source log scanner control");
    let captured = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    assert!(captured.contains("u6 source log scanner control"));
    assert!(!captured.contains(canary), "the node logged projected text");

    let scan = || {
        let mut pending = vec![root.to_owned()];
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() && entry.path() != project {
                    pending.push(entry.path());
                } else if kind.is_file()
                    && std::fs::read(entry.path())
                        .unwrap()
                        .windows(canary.len())
                        .any(|candidate| candidate == canary.as_bytes())
                {
                    return true;
                }
            }
        }
        false
    };
    assert!(
        !scan(),
        "the node persisted projected text outside the fixture transcript"
    );
    let control = root.join("u6-node-scan-control");
    std::fs::write(&control, canary).unwrap();
    assert!(scan(), "source disk scanner positive control did not fire");
    std::fs::remove_file(control).unwrap();
}

#[tokio::test]
async fn msgbody_node_message_body_needs_peer_and_capture_opt_ins_targets_audit_and_no_log() {
    let logs = observation_logs();
    let canary = format!(
        "MSGBODY_NODE_BODY_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let fixture = Fixture::new(&["observe"]).await;
    let uri = "/fed/v2/observe/message?v=2&message_id=message-canary";
    let stored = || -> i64 {
        fixture
            .state
            .db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM message_bodies", [], |r| r.get(0))
            .unwrap()
    };
    let capture = || {
        let db = fixture.state.db.lock().unwrap();
        xmsg::message_body::capture(
            &db,
            "message-canary",
            &canary,
            xmsg::storage::now_epoch_secs(),
        )
        .unwrap();
    };

    // Capture off (the default): a send stores nothing, and the peer opt-in alone exports nothing.
    capture();
    assert_eq!(stored(), 0, "capture off stored a body");
    assert_eq!(
        fixture.request(uri).await.0,
        403,
        "peer without observe_transcript"
    );
    fixture.configure(|c| c["observe_transcript"] = json!(true));
    let (status, body) = fixture.request(uri).await;
    assert_eq!(status, 403, "capture off still exported");
    assert_eq!(body["error"], "capture_disabled");
    assert!(!body.to_string().contains(&canary));

    // Capture on and the peer opt-in: the body is exported.
    xmsg::message_body::install(&fixture.state.db.lock().unwrap(), Some(3600)).unwrap();
    capture();
    assert_eq!(stored(), 1);
    let (status, body) = fixture.request(uri).await;
    assert_eq!(status, 200);
    assert_eq!(body["body"]["text"], canary.as_str());
    assert_eq!(body["body"]["truncated"], false);

    // Peer opt-in withdrawn while capture stays on: refused.
    fixture.configure(|c| c["observe_transcript"] = json!(false));
    assert_eq!(fixture.request(uri).await.0, 403);

    // Targets naming one endpoint hide the body; naming both show it.
    fixture.configure(|c| {
        c["observe_transcript"] = json!(true);
        c["targets"] = json!(["sender"]);
    });
    let (status, body) = fixture.request(uri).await;
    assert_eq!(status, 200);
    assert!(
        body["body"].is_null(),
        "either-endpoint targets released the body"
    );
    assert!(!body.to_string().contains(&canary));
    fixture.configure(|c| c["targets"] = json!(["sender", "receiver"]));
    let (status, body) = fixture.request(uri).await;
    assert_eq!(status, 200);
    assert_eq!(body["body"]["text"], canary.as_str());

    // Every read wrote a durable node audit row before release.
    let dispositions: Vec<String> = {
        let db = fixture.state.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT disposition FROM message_body_audit ORDER BY sequence")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        dispositions,
        vec!["disabled", "released", "empty", "released"]
    );

    // A node audit that cannot be written releases nothing.
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute_batch("ALTER TABLE message_body_audit RENAME TO message_body_audit_gone")
        .unwrap();
    let (status, body) = fixture.request(uri).await;
    assert_eq!(status, 503, "audit failure still answered");
    assert!(!body.to_string().contains(&canary));
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute_batch("ALTER TABLE message_body_audit_gone RENAME TO message_body_audit")
        .unwrap();

    assert_audit_holds_no_body(&fixture.state.db.lock().unwrap(), &canary);

    // Turning capture off deletes what was stored and refuses again.
    assert_eq!(
        xmsg::message_body::install(&fixture.state.db.lock().unwrap(), None).unwrap(),
        1
    );
    assert_eq!(stored(), 0);
    assert_eq!(fixture.request(uri).await.0, 403);

    // The node logged its reads but never the text.
    let captured = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    assert!(
        captured.contains("observe message body read"),
        "node read log was not captured"
    );
    assert!(
        !captured.contains(&canary),
        "the node logged a message body"
    );
    tracing::info!("msgbody node log control {canary}");
    assert!(String::from_utf8_lossy(&logs.lock().unwrap()).contains(&canary));
}

/// Rows of `message_body_audit` with `needle` in any column, every column read as text.
fn audit_rows_holding(db: &rusqlite::Connection, needle: &str) -> usize {
    let mut stmt = db.prepare("SELECT * FROM message_body_audit").unwrap();
    let columns = stmt.column_count();
    assert!(columns >= 7, "audit columns: {columns}");
    let mut rows = stmt.query([]).unwrap();
    let mut hits = 0;
    while let Some(row) = rows.next().unwrap() {
        if (0..columns).any(|i| {
            let text = match row.get_ref(i).unwrap() {
                rusqlite::types::ValueRef::Null => String::new(),
                rusqlite::types::ValueRef::Integer(v) => v.to_string(),
                rusqlite::types::ValueRef::Real(v) => v.to_string(),
                rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                    String::from_utf8_lossy(t).into_owned()
                }
            };
            text.contains(needle)
        }) {
            hits += 1;
        }
    }
    hits
}

/// G13 arm: the audit table never holds the body; a planted row proves the scan reads it.
fn assert_audit_holds_no_body(db: &rusqlite::Connection, canary: &str) {
    assert!(
        audit_rows_holding(db, "released") > 0,
        "no released audit row to scan"
    );
    assert_eq!(
        audit_rows_holding(db, canary),
        0,
        "an audit column holds the body"
    );
    db.execute(
        "INSERT INTO message_body_audit(at, peer, route, message_id, disposition, response_bytes) VALUES (0, 'control', 'control', 'control', ?1, 0)",
        [canary],
    )
    .unwrap();
    assert_eq!(
        audit_rows_holding(db, canary),
        1,
        "audit scanner control did not fire"
    );
    db.execute("DELETE FROM message_body_audit WHERE peer = 'control'", [])
        .unwrap();
}

async fn open_projection_stream(
    fixture: &Fixture,
    suffix: &str,
) -> (ProjectionFrames, tokio::task::JoinHandle<()>) {
    let (mut sender, task) = fixture.connect().await;
    let request = hyper::Request::get(format!("/fed/v2/observe/events/stream?v=2&limit=2{suffix}"))
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
    (
        ProjectionFrames {
            body: response.into_body(),
            pending: Vec::new(),
        },
        task,
    )
}

struct ProjectionFrames {
    body: hyper::body::Incoming,
    pending: Vec<u8>,
}

async fn stream_frame(stream: &mut ProjectionFrames) -> Value {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(end) = stream.pending.iter().position(|byte| *byte == b'\n') {
                let frame: Vec<_> = stream.pending.drain(..=end).collect();
                return serde_json::from_slice(&frame).unwrap();
            }
            let frame = stream
                .body
                .frame()
                .await
                .expect("stream ended before its next frame")
                .unwrap();
            stream.pending.extend_from_slice(frame.data_ref().unwrap());
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn projection_stream_drains_coalesced_commits_and_resumes_without_a_blind_window() {
    let fixture = Fixture::new(&["observe"]).await;
    let (mut body, task) = open_projection_stream(&fixture, "").await;
    let first = stream_frame(&mut body).await;
    let cursor = &first["page"];
    let suffix = format!(
        "&epoch={}&scope={}&after={}",
        cursor["epoch"].as_str().unwrap(),
        cursor["scope"].as_str().unwrap(),
        cursor["next"].as_i64().unwrap()
    );
    let last = cursor["next"].as_i64().unwrap();
    fixture.observer.publish(
        (1..=5)
            .map(|i| Observation {
                kind: "message_recorded".into(),
                from: Some(format!("sender@{}", fixture.state.node_name)),
                to: Some(format!("receiver@{}", fixture.state.node_name)),
                message_id: Some(format!("burst-{i}")),
                body_availability: "not_recorded".into(),
                ..Default::default()
            })
            .collect(),
    );
    assert!(fixture.observer.flush_for_test(Duration::from_secs(3)));
    let sent = stream_frame(&mut body).await;
    assert_eq!(sent["page"]["next"], last + 2);
    drop(body);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());

    fixture.controls.before_emit.arm(1);
    let commit_past_ceiling = async {
        tokio::time::timeout(
            Duration::from_secs(5),
            fixture.controls.before_emit.wait_for(1),
        )
        .await
        .unwrap();
        fixture.observer.publish(vec![Observation {
            kind: "message_recorded".into(),
            from: Some(format!("sender@{}", fixture.state.node_name)),
            to: Some(format!("receiver@{}", fixture.state.node_name)),
            message_id: Some("after-replay-ceiling".into()),
            body_availability: "not_recorded".into(),
            ..Default::default()
        }]);
        assert!(fixture.observer.flush_for_test(Duration::from_secs(3)));
        fixture.controls.before_emit.release();
    };
    let ((mut resumed, task), ()) = tokio::join!(
        open_projection_stream(&fixture, &suffix),
        commit_past_ceiling
    );
    let mut offsets = Vec::new();
    for _ in 0..3 {
        let frame = stream_frame(&mut resumed).await;
        assert_eq!(frame["type"], "page");
        assert_eq!(
            frame["page"]["has_more"], true,
            "still behind the committed head: {frame}"
        );
        offsets.extend(
            frame["page"]["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["sequence"].as_i64().unwrap()),
        );
    }
    assert_eq!(offsets, (last + 1..=last + 5).collect::<Vec<_>>());
    let next = tokio::time::timeout(Duration::from_secs(2), stream_frame(&mut resumed))
        .await
        .expect("commit past the replay ceiling waited for another hint");
    assert_eq!(next["type"], "page");
    assert_eq!(next["page"]["events"][0]["sequence"], last + 6);
    assert_eq!(next["page"]["has_more"], false);
    let heartbeat = stream_frame(&mut resumed).await;
    assert_eq!(heartbeat["type"], "heartbeat");
    assert_eq!(heartbeat["next"], last + 6);
    task.abort();
}

#[tokio::test]
async fn unrelated_reload_keeps_projection_stream_and_collector_history() {
    use xmsg::observe_collector_store::{Cursor, NodePolicy, Store};
    let fixture = Fixture::new(&["observe"]).await;
    let node = &fixture.state.node_name;
    let store = Store::open(
        &fixture.directory.path().join("collector"),
        vec![NodePolicy {
            node: node.clone(),
            labels: false,
            supported: true,
            relay: None,
        }],
        Arc::new(xmsg::storage::now_epoch_secs),
    )
    .unwrap();
    let (mut body, task) = open_projection_stream(&fixture, "").await;
    let before = stream_frame(&mut body).await;
    store
        .ingest_page(
            node,
            &Cursor::default(),
            serde_json::from_value(before["page"].clone()).unwrap(),
        )
        .unwrap();
    let retained = store.view(Some(node), 200).unwrap()[0].events.len();
    assert!(retained > 0);
    for id in ["after-no-op", "after-unrelated-peer"] {
        if id == "after-no-op" {
            fixture.configure(|_| {});
        } else {
            let config = fixture
                .state
                .current_peers()
                .get_peer_config(&fixture.client_name)
                .unwrap();
            let (_, _, other_pin) =
                xmsg::fed::generate_self_signed_ed25519_pem("unrelated").unwrap();
            fixture.replace_peers(json!({fixture.client_name.clone():config,
                "unrelated":{"address":"127.0.0.1:1","pin":other_pin,"allow":["list"]}}));
        }
        fixture.observer.publish(vec![Observation {
            kind: "message_recorded".into(),
            from: Some(format!("sender@{node}")),
            to: Some(format!("receiver@{node}")),
            message_id: Some(id.into()),
            body_availability: "not_recorded".into(),
            ..Default::default()
        }]);
        assert!(fixture.observer.flush_for_test(Duration::from_secs(3)));
        let frame = stream_frame(&mut body).await;
        if frame["type"] == "denied" {
            store.deny(node).unwrap();
        } else {
            let cursor = store.cursor(node).unwrap();
            store
                .ingest_page(
                    node,
                    &cursor,
                    serde_json::from_value(frame["page"].clone()).unwrap(),
                )
                .unwrap();
        }
        let view = store.view(Some(node), 200).unwrap();
        assert!(
            view[0].events.len() > retained,
            "reload lost retained history: {frame}"
        );
        assert!(view[0]
            .events
            .iter()
            .any(|row| row.event.message_id.as_deref() == Some(id)));
    }
    task.abort();
}

#[tokio::test]
async fn projection_stream_rechecks_authority_before_release() {
    let fixture = Fixture::new(&["observe"]).await;
    let (mut body, task) = open_projection_stream(&fixture, "").await;
    assert_eq!(stream_frame(&mut body).await["type"], "page");
    fixture.controls.before_emit.arm(1);
    fixture.observer.publish(vec![Observation {
        kind: "message_recorded".into(),
        from: Some(format!("sender@{}", fixture.state.node_name)),
        to: Some(format!("receiver@{}", fixture.state.node_name)),
        message_id: Some("after-withdrawal".into()),
        ..Default::default()
    }]);
    assert!(fixture.observer.flush_for_test(Duration::from_secs(3)));
    let revoke = async {
        tokio::time::timeout(
            Duration::from_secs(5),
            fixture.controls.before_emit.wait_for(1),
        )
        .await
        .unwrap();
        fixture.configure(|peer| peer["targets"] = json!(["only-this-address"]));
        fixture.controls.before_emit.release();
    };
    let (denied, ()) = tokio::join!(stream_frame(&mut body), revoke);
    assert_eq!(denied, json!({"type":"denied"}));
    task.abort();

    let (mut widened, widened_task) = open_projection_stream(&fixture, "").await;
    assert_eq!(stream_frame(&mut widened).await["type"], "page");
    fixture.controls.before_emit.arm(1);
    fixture.observer.publish(vec![Observation {
        kind: "message_recorded".into(),
        from: Some(format!("sender@{}", fixture.state.node_name)),
        to: Some(format!("receiver@{}", fixture.state.node_name)),
        message_id: Some("after-widening".into()),
        body_availability: "not_recorded".into(),
        ..Default::default()
    }]);
    assert!(fixture.observer.flush_for_test(Duration::from_secs(3)));
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.controls.before_emit.wait_for(1),
    )
    .await
    .unwrap();
    fixture.configure(|peer| {
        peer.as_object_mut().unwrap().remove("targets");
    });
    fixture.controls.before_emit.release();
    let frame = tokio::time::timeout(Duration::from_secs(8), widened.body.frame())
        .await
        .expect("widening must ask for a new connection");
    assert!(
        frame.as_ref().is_none_or(|frame| frame.as_ref().is_err()),
        "widening must reconnect without a denial: {frame:?}"
    );
    widened_task.abort();
}

#[tokio::test]
async fn projection_stream_regrants_from_a_purged_cursor_over_retained_pages() {
    use xmsg::observe_collector_store::{Cursor, NodePolicy, Store};
    let fixture = Fixture::new(&["observe"]).await;
    let node = &fixture.state.node_name;
    let store = Store::open(
        &fixture.directory.path().join("collector"),
        vec![NodePolicy {
            node: node.clone(),
            labels: false,
            supported: true,
            relay: None,
        }],
        Arc::new(xmsg::storage::now_epoch_secs),
    )
    .unwrap();

    let (mut stream, task) = open_projection_stream(&fixture, "").await;
    let initial = stream_frame(&mut stream).await;
    store
        .ingest_page(
            node,
            &Cursor::default(),
            serde_json::from_value(initial["page"].clone()).unwrap(),
        )
        .unwrap();
    assert!(!store.view(Some(node), 200).unwrap()[0].events.is_empty());

    fixture.configure(|peer| peer["allow"] = json!([]));
    assert_eq!(stream_frame(&mut stream).await, json!({"type":"denied"}));
    store.deny(node).unwrap();
    let denied = store.view(Some(node), 200).unwrap();
    assert!(denied[0].events.is_empty() && denied[0].latest_snapshot.is_none());
    let purged = store.cursor(node).unwrap();
    assert!(purged.epoch.is_none() && purged.scope.is_none() && purged.next == 0);
    drop(stream);
    task.abort();

    fixture.observer.publish(
        (0..205)
            .map(|i| Observation {
                kind: "message_recorded".into(),
                from: Some(format!("new-sender@{node}")),
                to: Some(format!("new-receiver@{node}")),
                message_id: Some(format!("regranted-{i}")),
                body_availability: "not_recorded".into(),
                ..Default::default()
            })
            .collect(),
    );
    fixture.observer.publish(vec![Observation::default()]);
    assert!(fixture.observer.wait_flushed_for_test());
    fixture.configure(|peer| {
        peer["allow"] = json!(["observe"]);
        peer["targets"] = json!(["new-sender", "new-receiver"]);
    });
    let (status, inventory) = fixture.request("/fed/v2/observe/snapshot?v=2").await;
    assert_eq!(status, 200, "{inventory}");
    store
        .ingest_snapshot(node, serde_json::from_value(inventory.clone()).unwrap())
        .unwrap();

    let (mut regranted, task) = open_projection_stream(&fixture, "&after=0").await;
    let mut visible = 0;
    for _ in 0..105 {
        let frame = stream_frame(&mut regranted).await;
        assert_eq!(frame["type"], "page");
        assert_eq!(frame["page"]["scope"], inventory["scope"]);
        let page: xmsg::observe_export::ExportPage =
            serde_json::from_value(frame["page"].clone()).unwrap();
        visible += page.events.len();
        assert!(page.events.iter().all(|event| event
            .message_id
            .as_deref()
            .is_some_and(|id| id.starts_with("regranted-"))));
        let more = page.has_more;
        store
            .ingest_page(node, &store.cursor(node).unwrap(), page)
            .unwrap();
        if !more {
            break;
        }
    }
    assert_eq!(visible, 205);
    let head = store.cursor(node).unwrap().next;
    let heartbeat = stream_frame(&mut regranted).await;
    assert_eq!(heartbeat["type"], "heartbeat");
    assert_eq!(heartbeat["next"], head);
    fixture.observer.publish(vec![Observation::default()]);
    assert!(fixture.observer.wait_flushed_for_test());
    let new_loss = stream_frame(&mut regranted).await;
    assert_eq!(new_loss["type"], "page");
    assert_eq!(new_loss["page"]["next"], head);
    assert!(new_loss["page"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|gap| gap["reason"] == "queue_loss"));
    task.abort();
    assert!(store.cursor(node).unwrap().next > 200);
}

#[tokio::test]
async fn inventory_scan_is_shared_and_keeps_controls_responsive() {
    let fixture = Fixture::new(&["observe"]).await;
    fixture.configure(|peer| peer["leaf"] = json!(true));
    let control = "/fed/v2/inbox?control=true&wait=0";
    assert_eq!(fixture.request(control).await.0, 200);
    fixture.controls.before_inventory_scan.arm(1);
    let snapshots = async {
        tokio::join!(
            fixture.request("/fed/v2/observe/snapshot?v=2"),
            fixture.request("/fed/v2/observe/snapshot?v=2&labels=true"),
        )
    };
    let control_during_scan = async {
        tokio::time::timeout(
            Duration::from_secs(3),
            fixture.controls.before_inventory_scan.wait_for(1),
        )
        .await
        .expect("shared scanner did not reach its gate");
        let control_result =
            tokio::time::timeout(Duration::from_secs(2), fixture.request(control)).await;
        fixture.controls.before_inventory_scan.release();
        assert_eq!(control_result.expect("control waited for inventory").0, 200);
    };
    let ((first, second), ()) = tokio::join!(snapshots, control_during_scan);
    assert_eq!((first.0, second.0), (200, 200));
    assert_eq!(
        fixture
            .controls
            .inventory_scans
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn claude_live_replays_only_the_attested_file_and_reports_gaps() {
    use harness_transcript_fixture::{SESSION, TEXT};
    use std::io::Write;
    use xmsg::activity::store::StoredActivityRow;

    let f = Fixture::new(&["observe"]).await;
    harness_transcript_fixture::install(&f.state, f.directory.path());
    f.configure(|peer| peer["observe_transcript"] = json!(true));
    let path = f
        .directory
        .path()
        .join("project")
        .join(format!("{SESSION}.jsonl"));
    let boot_file = f
        .state
        .agy_config
        .proc_root
        .join("sys/kernel/random/boot_id");
    std::fs::create_dir_all(boot_file.parent().unwrap()).unwrap();
    std::fs::write(boot_file, "fixture-boot\n").unwrap();
    let epoch = "b".repeat(32);
    let now = xmsg::storage::now_epoch_secs();
    let mut activity = xmsg::activity::ActivityEngine::disabled();
    activity.enabled = true;
    activity.state_epoch = epoch.clone();
    let row = StoredActivityRow {
        address: SESSION.into(),
        harness: xmsg::activity::ActivityHarness::Claude,
        incarnation: 17,
        owner: Some(xmsg::activity::OwnerProof {
            pid: 42,
            started_at: 123,
        }),
        owner_boot_id: Some("fixture-boot".into()),
        state: xmsg::activity::ActivityState::Idle,
        block: None,
        reason: None,
        open_correlations: Vec::new(),
        last_native_seq: None,
        last_event_id: None,
        last_payload_digest: None,
        changed_at: now,
        fresh_at: now,
        ended_at: None,
        revision: 1,
        stop_failed: false,
    };
    activity.rows.insert(SESSION.into(), row);
    {
        let db = f.state.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO session_activity_meta VALUES(1,?1,1)",
            [&epoch],
        )
        .unwrap();
        db.execute("INSERT INTO session_activity
            (address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at)
            VALUES(?1,'claude',17,42,123,'fixture-boot','idle','[]',?2,?2)", rusqlite::params![SESSION, now]).unwrap();
    }
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    xmsg::activity::register_runtime(
        &f.state.db,
        xmsg::activity::ActivityRuntime {
            engine: Arc::new(Mutex::new(activity)),
            tx,
        },
    );
    let witness = json!({"state_epoch":epoch,"incarnation":17});
    let open_with_witness =
        |checkpoint: Value, timestamps: bool, witness: Value| {
            let fixture = &f;
            async move {
                let (mut sender, task) = fixture.connect().await;
                let request = hyper::Request::post("/fed/v2/observe/harness-live/claude")
                .header("host", "localhost").header("content-type", "application/json")
                .header("x-xmsg-harness-timestamps", if timestamps { "1" } else { "0" })
                .body(Full::new(Bytes::from(json!({
                    "selection":{"session":SESSION,"checkpoint":checkpoint},"activity":witness
                }).to_string()))).unwrap();
                let response =
                    tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
                        .await
                        .unwrap()
                        .unwrap();
                (response, task)
            }
        };
    async fn frame(body: &mut hyper::body::Incoming) -> Option<Value> {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .unwrap()?;
        Some(serde_json::from_slice(frame.unwrap().data_ref().unwrap()).unwrap())
    }

    for _ in 0..2 {
        let (response, task) = open_with_witness(
            Value::Null,
            false,
            json!({"state_epoch":"a".repeat(32),"incarnation":17}),
        )
        .await;
        assert_eq!(response.status(), 409);
        assert_eq!(
            response.headers()["x-xmsg-harness-open-refusal"],
            "stale-witness"
        );
        task.abort();
    }
    let (replacement, task) = open_with_witness(
        Value::Null,
        false,
        json!({"state_epoch":epoch,"incarnation":16}),
    )
    .await;
    assert_eq!(replacement.status(), 409);
    assert_eq!(
        replacement.headers()["x-xmsg-harness-open-refusal"],
        "replacement"
    );
    task.abort();
    {
        let db = f.state.db.lock().unwrap();
        let count: i64 = db.query_row(
            "SELECT COUNT(*) FROM harness_transcript_audit WHERE session=?1 AND disposition='live_refused_epoch'",
            [SESSION], |row| row.get(0),
        ).unwrap();
        assert_eq!(
            count, 1,
            "repeat stale refusals should coalesce in the audit"
        );
    }
    let open = |checkpoint, timestamps| open_with_witness(checkpoint, timestamps, witness.clone());

    let (response, first_task) = open(Value::Null, true).await;
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let first = frame(&mut body).await.unwrap();
    let page = &first["page"];
    assert_eq!(first["snapshot"], true);
    assert_eq!(page["rows"].as_array().unwrap().len(), 32);
    assert_eq!(page["rows"][0]["display"]["content"]["text"], TEXT);
    assert!(!first.to_string().contains("u6-excluded-field-canary"));
    let incarnation = page["incarnation"].clone();
    let checkpoint = json!({"incarnation":incarnation,"offset":page["watermark"]});
    let mut history = json!({"session":SESSION,"scope":"0".repeat(32),"page":1,"tail_v1":true,
        "live_before":{"activity":witness,"before":{"incarnation":incarnation,"offset":page["rows"][0]["offset"]}}});
    let (status, earlier) = fetch_harness_page(&f, history.clone()).await;
    assert_eq!(status, 200, "{earlier}");
    assert!(!earlier["events"].as_array().unwrap().is_empty());
    let message = |text| {
        json!({"type":"assistant","sessionId":SESSION,"timestamp":"2026-01-01T00:00:00Z","message":{
        "role":"assistant","content":[{"type":"thinking","thinking":"excluded-thinking"},
          {"type":"tool_use","name":"Bash","input":{"command":"excluded-tool"}},{"type":"text","text":text}]}})
    };

    let mut output = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    write!(output, "{}", message("new delta")).unwrap();
    assert!(frame(&mut body).await.unwrap()["page"]["rows"]
        .as_array()
        .unwrap()
        .is_empty());
    writeln!(output).unwrap();
    let delta = frame(&mut body).await.unwrap();
    assert_eq!(delta["page"]["rows"].as_array().unwrap().len(), 1);
    assert_eq!(
        delta["page"]["rows"][0]["display"]["content"]["text"],
        "new delta"
    );
    assert_eq!(
        delta["page"]["rows"][0]["timestamp"],
        "2026-01-01T00:00:00Z"
    );
    assert!(!delta.to_string().contains("excluded-"));
    drop(body);
    first_task.abort();

    let (response, replay_task) = open(checkpoint.clone(), true).await;
    assert_eq!(response.status(), 200);
    let mut replay = response.into_body();
    let replay_frame = frame(&mut replay).await.unwrap();
    assert_eq!(replay_frame["snapshot"], false);
    assert_eq!(replay_frame["page"]["rows"], delta["page"]["rows"]);
    let (response, legacy_task) = open(checkpoint.clone(), false).await;
    assert_eq!(response.status(), 200);
    let legacy_frame = frame(&mut response.into_body()).await.unwrap();
    let legacy_row = &legacy_frame["page"]["rows"][0];
    assert_eq!(legacy_row["display"], delta["page"]["rows"][0]["display"]);
    assert!(legacy_row.get("timestamp").is_none());
    legacy_task.abort();
    for _ in 0..140 {
        writeln!(output, "{}", message("retained new row")).unwrap();
    }
    drop(replay);
    replay_task.abort();
    let (response, gap_task) = open(checkpoint, true).await;
    assert_eq!(response.status(), 200);
    let gap = frame(&mut response.into_body()).await.unwrap();
    assert_eq!(gap["page"]["gap"], true);
    assert_eq!(gap["page"]["incarnation"], incarnation);
    assert_eq!(gap["page"]["rows"], json!([]));
    gap_task.abort();
    history["live_before"]["before"]["offset"] = gap["page"]["watermark"].clone();
    let (status, earlier) = fetch_harness_page(&f, history.clone()).await;
    assert_eq!(status, 200, "{earlier}");

    f.controls.before_emit.arm(1);
    let rotate = async {
        tokio::time::timeout(Duration::from_secs(5), f.controls.before_emit.wait_for(1))
            .await
            .unwrap();
        // A byte-identical replacement must still invalidate the page already built.
        std::fs::copy(&path, path.with_extension("new")).unwrap();
        std::fs::rename(path.with_extension("new"), &path).unwrap();
        f.controls.before_emit.release();
    };
    let ((status, refused), ()) = tokio::join!(fetch_harness_page(&f, history), rotate);
    assert_ne!(
        status, 200,
        "archive released an old page after Claude file rotation"
    );
    assert!(refused.get("events").is_none());
    let (response, rotated_task) = open(
        json!({"incarnation":incarnation,"offset":gap["page"]["watermark"]}),
        true,
    )
    .await;
    assert_eq!(response.status(), 200);
    let rotated = frame(&mut response.into_body()).await.unwrap();
    assert_eq!(rotated["page"]["gap"], true);
    assert_ne!(rotated["page"]["incarnation"], incarnation);
    rotated_task.abort();

    let mut replacement = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(replacement, "{}", message("stale middle")).unwrap();
    let pad = json!({"type":"file-history-snapshot","data":"x".repeat(8192)});
    for _ in 0..140 {
        writeln!(replacement, "{pad}").unwrap();
    }
    writeln!(replacement, "{}", message("latest Claude")).unwrap();
    let (response, task) = open(Value::Null, true).await;
    let mut live = response.into_body();
    let fresh = frame(&mut live).await.unwrap();
    assert_eq!(fresh["snapshot"], true);
    assert_eq!(
        fresh["page"]["rows"][0]["display"]["content"]["text"],
        "latest Claude"
    );
    assert_eq!(frame(&mut live).await.unwrap()["page"]["rows"], json!([]));
    f.configure(|peer| peer["observe_transcript"] = json!(false));
    assert!(
        frame(&mut live).await.is_none(),
        "withdrawn peer received another frame"
    );
    task.abort();
}
