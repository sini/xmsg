#[path = "support/harness_transcript.rs"]
mod harness_transcript_fixture;

use xmsg::fed::PeersMap;

#[test]
fn reverse_routes_are_explicit_closed_and_exact() {
    let valid = r#"{"peers":{},"reverse_observe":{"hub_enabled":true,"leaf_enabled":false,"routes":[{"hub":"spiffe://test/host/hub/user/owner","leaf":"spiffe://test/ns/leaves/sa/leaf","collector":"spiffe://test/ns/observers/sa/collector"}]}}"#;
    assert!(
        PeersMap::load_from_json(valid).is_ok(),
        "exact reverse route is admitted"
    );
    for refused in [
        valid.replace("spiffe://test/host/hub/user/owner", "spiffe://test/ns/leaves/sa/*"),
        valid.replace("\"hub_enabled\":true", "\"hub_enabled\":true,\"hub_enabled\":false"),
        valid.replace("\"leaf\":\"spiffe://test/ns/leaves/sa/leaf\"", "\"leaf\":\"spiffe://test/ns/leaves/sa/leaf\",\"leaf\":\"other.test\""),
        valid.replace("\"collector\":", "\"unknown\":false,\"collector\":"),
        valid.replace("\"routes\":", "\"unknown\":false,\"routes\":"),
        valid.replace("}]", "},{\"hub\":\"spiffe://test/host/hub/user/owner\",\"leaf\":\"spiffe://test/ns/leaves/sa/leaf\",\"collector\":\"spiffe://test/ns/observers/sa/collector\"}]"),
    ] {
        assert!(PeersMap::load_from_json(&refused).is_err(), "invalid route must refuse: {refused}");
    }
}

fn literal_route_config() -> serde_json::Value {
    serde_json::json!({"peers":{},"reverse_observe":{"routes":[{"hub":"spiffe://test/host/hub/user/owner","leaf":"spiffe://test/ns/leaves/sa/leaf","collector":"spiffe://test/ns/observers/sa/collector"}]}})
}
#[test]
fn reverse_config_absent_fields_default_independently_off_and_empty() {
    let empty = PeersMap::load_from_json(r#"{"peers":{}}"#).unwrap();
    assert!(!empty.reverse_observe.hub_enabled);
    assert!(!empty.reverse_observe.leaf_enabled);
    assert!(empty.reverse_observe.routes.is_empty());
    let base = literal_route_config();
    let peers = PeersMap::load_from_json(&base.to_string()).unwrap();
    assert!(
        !peers.reverse_observe.hub_enabled,
        "missing hub flag defaults off"
    );
    assert!(
        !peers.reverse_observe.leaf_enabled,
        "missing leaf flag defaults off"
    );
    assert_eq!(
        peers.reverse_observe.routes.len(),
        1,
        "matching explicit route survives default-off flags"
    );
    let mut leaf_only = base.clone();
    leaf_only["reverse_observe"]["leaf_enabled"] = serde_json::json!(true);
    let peers = PeersMap::load_from_json(&leaf_only.to_string()).unwrap();
    assert!(peers.reverse_observe.leaf_enabled);
    assert!(
        !peers.reverse_observe.hub_enabled,
        "leaf opt-in never supplies absent hub opt-in"
    );
    let mut hub_only = base;
    hub_only["reverse_observe"]["hub_enabled"] = serde_json::json!(true);
    let peers = PeersMap::load_from_json(&hub_only.to_string()).unwrap();
    assert!(peers.reverse_observe.hub_enabled);
    assert!(
        !peers.reverse_observe.leaf_enabled,
        "hub opt-in never supplies absent leaf opt-in"
    );
    let peers = PeersMap::load_from_json(
        r#"{"peers":{},"reverse_observe":{"hub_enabled":true,"leaf_enabled":true}}"#,
    )
    .unwrap();
    assert!(peers.reverse_observe.hub_enabled && peers.reverse_observe.leaf_enabled);
    assert!(
        peers.reverse_observe.routes.is_empty(),
        "both opt-ins never supply absent routes"
    );
}
#[test]
fn each_route_identity_refuses_an_otherwise_valid_spiffe_wildcard() {
    for (field, wildcard) in [
        ("hub", "spiffe://test/host/*/user/owner"),
        ("leaf", "spiffe://test/ns/*/sa/leaf"),
        ("collector", "spiffe://test/ns/observers/sa/*"),
    ] {
        let mut config = literal_route_config();
        assert!(
            PeersMap::load_from_json(&config.to_string()).is_ok(),
            "literal {field} positive"
        );
        config["reverse_observe"]["routes"][0][field] = serde_json::json!(wildcard);
        assert!(
            PeersMap::load_from_json(&config.to_string()).is_err(),
            "wildcard {field} identity must refuse independently of URI grammar"
        );
    }
}

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use serde_json::{json, Value};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xmsg::fed::{FedState, RateLimiter};

#[derive(Clone)]
struct Identity {
    cert: Vec<u8>,
    key: Vec<u8>,
    pin: String,
    node: String,
    ca_identity: Option<(String, std::path::PathBuf)>,
}
impl Identity {
    fn new() -> Self {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = key.cert.der().to_vec();
        let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
        Self {
            node: xmsg::node::node_name_from_pin(&pin).unwrap(),
            cert,
            key: key.signing_key.serialize_der(),
            pin,
            ca_identity: None,
        }
    }
    fn full(&self) -> String {
        self.ca_identity.as_ref().map_or_else(
            || format!("sha256:{}", self.pin),
            |(identity, _)| identity.clone(),
        )
    }
    fn peer(&self, address: &str, rights: &[&str], leaf: bool) -> Value {
        if let Some((identity, ca)) = &self.ca_identity {
            json!({"address":address,"ca":ca,"identities":[identity],"allow":rights,"leaf":leaf})
        } else {
            json!({"address":address,"pin":self.pin,"allow":rights,"leaf":leaf})
        }
    }
}
struct RelayFixture {
    _dir: tempfile::TempDir,
    hub: Identity,
    leaf: Identity,
    collector: Identity,
    state: Arc<FedState>,
    leaf_state: Arc<FedState>,
    _observer: Arc<xmsg::observe::Observer>,
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for RelayFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn state(identity: &Identity, peers: PeersMap, database: &std::path::Path) -> Arc<FedState> {
    let db = rusqlite::Connection::open(database).unwrap();
    xmsg::storage::init_db(&db).unwrap();
    Arc::new(FedState {
        discovery: Default::default(),
        node_name: identity.node.clone(),
        peers: Arc::new(peers).into(),
        cert_der: identity.cert.clone(),
        cert_chain_der: vec![identity.cert.clone()],
        key_der: identity.key.clone(),
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(db)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: database.parent().unwrap().join("presence"),
            brain_dir: database.parent().unwrap().join("brain"),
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
    })
}
impl RelayFixture {
    async fn new() -> Self {
        Self::with_hub(Identity::new()).await
    }
    async fn with_hub(hub: Identity) -> Self {
        Self::with_nodes(hub, Identity::new()).await
    }
    async fn with_nodes(hub: Identity, leaf: Identity) -> Self {
        Self::with_identities(hub, leaf, Identity::new()).await
    }
    async fn with_identities(hub: Identity, leaf: Identity, collector: Identity) -> Self {
        Self::with_transcript(hub, leaf, collector, false).await
    }
    async fn with_transcript(
        hub: Identity,
        leaf: Identity,
        collector: Identity,
        transcript: bool,
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let route = json!({"hub":hub.full(),"leaf":leaf.full(),"collector":collector.full()});
        let hub_peers = PeersMap::load_from_json(
            &json!({"peers":{
            leaf.node.clone():leaf.peer("127.0.0.1:1",&["list"],true),
            collector.node.clone():collector.peer("127.0.0.1:1",&["observe"],false)
        },"reverse_observe":{"hub_enabled":true,"routes":[route.clone()]}})
            .to_string(),
        )
        .unwrap();
        let mut hp = hub.peer(&address.to_string(), &["list"], false);
        hp["dial"] = json!("outbound");
        let leaf_peers = PeersMap::load_from_json(
            &json!({"peers":{
            hub.node.clone():hp,
            collector.node.clone():collector.peer("127.0.0.1:1",&["observe"],false)
        },"reverse_observe":{"leaf_enabled":true,"routes":[route]}})
            .to_string(),
        )
        .unwrap();
        let state = state(&hub, hub_peers, &dir.path().join("hub.sqlite"));
        let mut leaf_state = self::state(&leaf, leaf_peers, &dir.path().join("leaf.sqlite"));
        if transcript {
            let source = Arc::get_mut(&mut leaf_state).unwrap();
            source.sessions_dirs = vec![dir.path().join("sessions")];
            source.agy_config.proc_root = dir.path().join("proc");
            harness_transcript_fixture::install(source, dir.path());
        }
        let observer = xmsg::observe::Observer::start(
            &leaf_state.db,
            &dir.path().join("journal.sqlite"),
            &leaf.node,
            Default::default(),
        );
        observer.publish(vec![xmsg::observe::Observation {
            kind: "message_recorded".into(),
            from: Some(format!("sender@{}", leaf.node)),
            to: Some(format!("receiver@{}", leaf.node)),
            message_id: Some("synthetic-message".into()),
            reason: Some("/synthetic/private/PLANTED_TOKEN".into()),
            body_availability: "not_recorded".into(),
            ..Default::default()
        }]);
        leaf_state.db.lock().unwrap().execute("INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at) VALUES('22222222-2222-4222-8222-222222222222','/synthetic/private',0,'synthetic',1,'PRIVATE_LABEL','/synthetic/private',?1)",[xmsg::storage::now_epoch_secs()]).unwrap();
        assert!(observer.flush_for_test(Duration::from_secs(3)));
        let server = state.clone();
        let task = tokio::spawn(async move {
            xmsg::fed::run_fed_listener(listener, server).await.unwrap();
        });
        Self {
            _dir: dir,
            hub,
            leaf,
            collector,
            state,
            leaf_state,
            _observer: observer,
            address,
            task,
        }
    }
    async fn request(
        &self,
        caller: &Identity,
        method: &str,
        uri: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> (u16, Vec<u8>) {
        request_to(self.address, &self.hub, caller, method, uri, body, headers).await
    }
    fn texts_uri(&self) -> String {
        format!("/fed/v2/observe/texts/relay/{}", self.leaf.node)
    }
    fn uri(&self, kind: &str) -> String {
        format!("/fed/v2/observe/relay/{}/{kind}", self.leaf.node)
    }
}
async fn request_to(
    address: std::net::SocketAddr,
    server: &Identity,
    caller: &Identity,
    method: &str,
    uri: &str,
    body: Vec<u8>,
    headers: &[(&str, &str)],
) -> (u16, Vec<u8>) {
    let connector = xmsg::fed::make_tls_connector(&caller.cert, &caller.key, &server.pin).unwrap();
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    let task = AbortTask(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = tokio::time::timeout(
        Duration::from_secs(8),
        sender.send_request(request.body(Full::new(Bytes::from(body))).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status().as_u16();
    let bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    task.0.abort();
    (status, bytes)
}

#[tokio::test]
async fn hub_relays_exact_raw_snapshot_only_via_advertising_control_poll() {
    let f = RelayFixture::new().await;
    let uri = format!("{}?v=2", f.uri("snapshot"));
    let collector = f.request(
        &f.collector,
        "GET",
        &uri,
        vec![],
        &[
            ("xmsg-origin", "forged-collector"),
            ("authorization", "Bearer SYNTHETIC_OWNER_CREDENTIAL"),
        ],
    );
    let leaf = async {
        let (status, body) = f
            .request(
                &f.leaf,
                "GET",
                "/fed/v2/inbox?control=true&wait=2&observe_relay=1",
                vec![],
                &[],
            )
            .await;
        assert_eq!(status, 200);
        let control: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            !String::from_utf8_lossy(&body).contains("SYNTHETIC_OWNER_CREDENTIAL"),
            "human bearer never crosses relay control wire"
        );
        assert_eq!(
            control["kind"], "observe",
            "only an advertising control poll receives Observe"
        );
        let request = &control["request"];
        assert_eq!(
            request["collector"],
            f.collector.full(),
            "attestation uses actual TLS collector"
        );
        let body=format!("{{ \"v\":2,\"node\":\"{}\",\"scope\":\"{}\",\"observed_at\":1,\"endpoints\":[],\"truncated\":false,\"available\":\"available\",\"activity\":{{\"status\":\"disabled\",\"complete\":true}} }}",f.leaf.node,"a".repeat(64)).into_bytes();
        let (status, _) = f
            .request(
                &f.leaf,
                "POST",
                &format!(
                    "/fed/v2/observe/relay/answer/{}",
                    request["id"].as_str().unwrap()
                ),
                body.clone(),
                &[
                    ("xmsg-observe-kind", "snapshot"),
                    ("xmsg-observe-status", "ok"),
                ],
            )
            .await;
        assert_eq!(status, 200, "expected leaf answer admitted");
        body
    };
    let ((status, body), expected) = tokio::join!(collector, leaf);
    assert_eq!(status, 200);
    assert_eq!(body, expected, "hub preserves exact DTO bytes");
}

#[tokio::test]
async fn production_leaf_exports_events_and_snapshot_without_listener_or_custody() {
    let f = RelayFixture::new().await;
    struct FixtureOwner;
    impl xmsg::activity::OwnerResolver for FixtureOwner {
        fn resolve(
            &self,
            _: &rusqlite::Connection,
            frame: &xmsg::activity::ActivityFrame,
        ) -> xmsg::activity::BindingOutcome {
            xmsg::activity::BindingOutcome::Verified {
                address: frame.session.clone(),
                incarnation: 1,
                owner: frame.owner.unwrap(),
                has_pending_wake: false,
            }
        }

        fn is_owner_live(&self, _: xmsg::activity::OwnerProof) -> bool {
            true
        }
    }
    let id = "22222222-2222-4222-8222-222222222222";
    let endpoint = format!("{id}@{}", f.leaf.node);
    let now = xmsg::storage::now_epoch_secs();
    let mono = tokio::time::Instant::now();
    let frame = xmsg::activity::hook::normalize_hook_payload(
        xmsg::activity::ActivityHarness::Claude,
        br#"{"hook_event_name":"UserPromptSubmit","session_id":"22222222-2222-4222-8222-222222222222"}"#,
        false,
        Some(xmsg::activity::OwnerProof { pid: 1001, started_at: 500 }),
    )
    .unwrap();
    let engine = {
        let mut db = f.leaf_state.db.lock().unwrap();
        let (mut engine, _, _) = xmsg::activity::ActivityEngine::load_or_init(
            &mut db,
            true,
            Default::default(),
            &FixtureOwner,
            now,
            mono,
        )
        .unwrap();
        let transition = engine
            .ingest(&mut db, &frame, &FixtureOwner, now, mono)
            .unwrap()
            .unwrap();
        f._observer.publish(vec![xmsg::observe::Observation {
            kind: "activity_changed".into(),
            from: Some(endpoint.clone()),
            body_availability: "not_recorded".into(),
            activity: Some(transition.descriptor),
            ..Default::default()
        }]);
        engine
    };
    assert!(f._observer.flush_for_test(Duration::from_secs(3)));
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let runtime = xmsg::activity::ActivityRuntime {
        engine: Arc::new(Mutex::new(engine)),
        tx,
    };
    xmsg::activity::register_runtime(&f.leaf_state.db, runtime.clone());
    let primary_before = [
        f.state.db.lock().unwrap().total_changes(),
        f.leaf_state.db.lock().unwrap().total_changes(),
    ];
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let mut reconciler = xmsg::activity::reconcile::CollectorActivityReconciler::default();
    for kind in ["events", "snapshot"] {
        let (status, body) = f
            .request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri(kind)),
                vec![],
                &[],
            )
            .await;
        assert_eq!(status, 200, "production leaf exports {kind}");
        let dto: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(dto["node"], f.leaf.node, "DTO comes from the outbound leaf");
        assert_eq!(dto["v"], 2);
        if kind == "events" {
            assert!(
                dto.get("events").is_some(),
                "events request returns an event page"
            );
            assert!(dto["events"].as_array().unwrap().iter().any(|event| {
                event["kind"] == "activity_changed"
                    && event["from"] == endpoint
                    && event.get("to").is_none()
                    && event["activity"]["state"] == "working"
            }));
            assert!(
                dto.get("endpoints").is_none(),
                "events request never becomes a snapshot"
            );
        } else {
            assert_eq!(
                dto["activity"]["status"], "enabled",
                "relay preserves leaf activity status"
            );
            let snapshot: xmsg::observe_export::ExportSnapshot =
                serde_json::from_value(dto.clone()).unwrap();
            reconciler.apply_snapshot(&snapshot, now);
            assert_eq!(
                reconciler.nodes[&f.leaf.node].endpoints[&endpoint]
                    .descriptor
                    .state,
                xmsg::activity::ActivityState::Working
            );
            assert!(
                dto.get("endpoints").is_some(),
                "snapshot request returns an endpoint snapshot"
            );
            assert!(
                dto.get("events").is_none(),
                "snapshot request never becomes an event page"
            );
        }
        assert!(!String::from_utf8_lossy(&body).contains("bearer"));
        for canary in ["PLANTED_TOKEN", "/synthetic/private", "PRIVATE_LABEL"] {
            assert!(
                !String::from_utf8_lossy(&body).contains(canary),
                "minimized metadata excludes {canary}"
            );
        }
    }
    let hub = xmsg::observe_relay::test_hooks::controls(&f.state);
    let leaf = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    use std::sync::atomic::Ordering::Relaxed;
    assert_eq!(
        hub.listeners.load(Relaxed),
        1,
        "positive listener census sees hub"
    );
    assert_eq!(
        leaf.listeners.load(Relaxed),
        0,
        "reverse leaf never opens listener"
    );
    assert!(
        hub.control_polls.load(Relaxed) >= 2,
        "positive control-only poll census"
    );
    for c in [&hub, &leaf] {
        assert_eq!(c.custody_polls.load(Relaxed), 0, "no consuming inbox poll");
        assert_eq!(c.acks.load(Relaxed), 0, "no ACK wire activity");
        assert_eq!(
            c.delivery_posts.load(Relaxed),
            0,
            "no message/reply wire activity"
        );
    }
    for (index, fs) in [&f.state, &f.leaf_state].into_iter().enumerate() {
        let db = fs.db.lock().unwrap();
        assert_eq!(
            db.total_changes(),
            primary_before[index],
            "reverse observation never mutates bus primary storage"
        );
        let rows: i64 = db
            .query_row("SELECT count(*) FROM peer_mailbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "observation has no mailbox custody");
    }

    {
        let db = f.leaf_state.db.lock().unwrap();
        for n in 0..200 {
            db.execute(
                "INSERT INTO instance_seen(id,harness,last_live) VALUES (?1,'codex',?2)",
                rusqlite::params![format!("00000000-0000-4000-8000-{n:012}"), now],
            )
            .unwrap();
        }
    }
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    let truncated: xmsg::observe_export::ExportSnapshot = serde_json::from_slice(&body).unwrap();
    assert!(truncated.truncated);
    assert!(!truncated.endpoints.iter().any(|entry| entry.id == endpoint));
    reconciler.apply_snapshot(&truncated, now);
    let retained = &reconciler.nodes[&f.leaf.node].endpoints[&endpoint];
    assert!(retained.stale);
    assert_eq!(
        retained.descriptor.state,
        xmsg::activity::ActivityState::Working
    );

    xmsg::activity::unregister_runtime(&f.leaf_state.db);
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    let disabled: xmsg::observe_export::ExportSnapshot = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        disabled.activity.status,
        xmsg::activity::ActivityStatus::Disabled
    );
    assert!(!disabled.endpoints.is_empty());
    assert!(disabled
        .endpoints
        .iter()
        .all(|entry| entry.activity.is_none()));
    reconciler.apply_snapshot(&disabled, now);
    assert!(reconciler.nodes[&f.leaf.node].endpoints.is_empty());
    xmsg::activity::register_runtime(&f.leaf_state.db, runtime);

    drop(_worker);
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!([])
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    for kind in ["events", "snapshot"] {
        let (status, body) = f
            .request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri(kind)),
                vec![],
                &[],
            )
            .await;
        assert_eq!(status, 200);
        let dto: Value = serde_json::from_slice(&body).unwrap();
        if kind == "events" {
            assert!(dto["events"].as_array().unwrap().is_empty());
        } else {
            let snapshot: xmsg::observe_export::ExportSnapshot =
                serde_json::from_value(dto).unwrap();
            assert!(snapshot.endpoints.is_empty());
            reconciler.apply_snapshot(&snapshot, now);
            assert!(reconciler.nodes[&f.leaf.node].endpoints.is_empty());
        }
    }
    xmsg::activity::unregister_runtime(&f.leaf_state.db);
}

fn current_config(fs: &Arc<FedState>) -> Value {
    let peers = fs.current_peers();
    let entries = peers
        .iter()
        .map(|(key, config)| (key.clone(), serde_json::to_value(config).unwrap()))
        .collect::<serde_json::Map<_, _>>();
    json!({"peers":entries,"reverse_observe":{"hub_enabled":peers.reverse_observe.hub_enabled,"leaf_enabled":peers.reverse_observe.leaf_enabled,"routes":peers.reverse_observe.routes}})
}
fn reload(fs: &Arc<FedState>, edit: impl FnOnce(&mut Value)) {
    let mut config = current_config(fs);
    edit(&mut config);
    let peers = Arc::new(PeersMap::load_from_json(&config.to_string()).unwrap());
    let certs = fs.cert_chain();
    let key = fs.key_der();
    let acceptor = xmsg::fed::make_tls_acceptor(&certs, &key, peers.clone()).unwrap();
    *fs.dynamic_tls.write().unwrap() = Some(xmsg::fed::DynamicTls {
        cert_der: fs.cert_der.clone(),
        cert_chain_der: fs.cert_chain_der.clone(),
        key_der: key,
        peers,
        ca_anchors: Default::default(),
        acceptor,
    });
}
async fn refusal(hub: bool, edit: impl FnOnce(&RelayFixture, &mut Value), query: &str) {
    let f = RelayFixture::new().await;
    reload(if hub { &f.state } else { &f.leaf_state }, |c| edit(&f, c));
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &if query.is_empty() {
                format!("{}?v=2", f.uri("snapshot"))
            } else {
                format!(
                    "{}?v=2&{}",
                    f.uri("snapshot"),
                    query.trim_start_matches('?')
                )
            },
            vec![],
            &[("xmsg-origin", "forged"), ("x-forwarded-for", "127.0.0.1")],
        )
        .await;
    assert_eq!(
        status,
        403,
        "independent policy refusal: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "denied"
    );
}
#[tokio::test]
async fn hub_switch_is_required() {
    refusal(
        true,
        |_, c| c["reverse_observe"]["hub_enabled"] = json!(false),
        "",
    )
    .await;
}
#[tokio::test]
async fn hub_exact_route_is_required() {
    refusal(true, |_, c| c["reverse_observe"]["routes"] = json!([]), "").await;
    refusal(
        true,
        |_, c| {
            c["reverse_observe"]["routes"][0]["collector"] =
                json!(format!("sha256:{}", "a".repeat(64)))
        },
        "",
    )
    .await;
}
#[tokio::test]
async fn hub_observe_right_is_not_implied_by_list() {
    refusal(
        true,
        |f, c| c["peers"][&f.collector.node]["allow"] = json!(["list"]),
        "",
    )
    .await;
}
#[tokio::test]
async fn hub_checks_actual_collector_ip_not_forwarded_ip() {
    refusal(
        true,
        |f, c| c["peers"][&f.collector.node]["from"] = json!(["192.0.2.0/24"]),
        "",
    )
    .await;
}
#[tokio::test]
async fn hub_labels_require_policy_before_dispatch() {
    refusal(true, |_, _| {}, "?labels=true").await;
}
#[tokio::test]
async fn leaf_exact_route_is_required() {
    refusal(false, |_, c| c["reverse_observe"]["routes"] = json!([]), "").await;
}
#[tokio::test]
async fn leaf_observe_right_is_not_implied_by_list() {
    refusal(
        false,
        |f, c| c["peers"][&f.collector.node]["allow"] = json!(["list"]),
        "",
    )
    .await;
}
#[tokio::test]
async fn leaf_refuses_unwitnessed_collector_ip() {
    refusal(
        false,
        |f, c| c["peers"][&f.collector.node]["from"] = json!(["127.0.0.1/32"]),
        "",
    )
    .await;
}
#[tokio::test]
async fn leaf_checks_actual_hub_ip() {
    refusal(
        false,
        |f, c| c["peers"][&f.hub.node]["from"] = json!(["192.0.2.0/24"]),
        "",
    )
    .await;
}

#[tokio::test]
async fn hub_target_exclusion_refuses_whole_leaf_dto() {
    let f = RelayFixture::new().await;
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!([])
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, _) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(
        status, 403,
        "excluded returned endpoints refuse the complete DTO"
    );
}
#[tokio::test]
async fn both_label_opt_ins_and_leaf_target_projection_apply() {
    let f = RelayFixture::new().await;
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["observe_labels"] = json!(true)
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2&labels=true", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    assert!(
        !String::from_utf8_lossy(&body).contains("PRIVATE_LABEL"),
        "leaf policy conjunction suppresses labels"
    );
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_labels"] = json!(true)
    });
    // A poll already open at reload is refused; a fresh worker starts with current policy.
    drop(_worker);
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2&labels=true", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    assert!(
        String::from_utf8_lossy(&body).contains("PRIVATE_LABEL"),
        "both label opt-ins expose synthetic label"
    );
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    assert!(
        !String::from_utf8_lossy(&body).contains("PRIVATE_LABEL"),
        "request opt-in remains required"
    );
    drop(_worker);
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!([])
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["endpoints"],
        json!([]),
        "leaf narrows targets before export"
    );
}

async fn control(f: &RelayFixture) -> Value {
    let (status, body) = f
        .request(
            &f.leaf,
            "GET",
            "/fed/v2/inbox?control=true&wait=2&observe_relay=1",
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["kind"], "observe");
    value["request"].clone()
}
fn empty_snapshot(f: &RelayFixture) -> Vec<u8> {
    format!("{{\"v\":2,\"node\":\"{}\",\"scope\":\"{}\",\"observed_at\":1,\"endpoints\":[],\"truncated\":false,\"available\":\"available\",\"activity\":{{\"status\":\"disabled\",\"complete\":true}}}}",f.leaf.node,"a".repeat(64)).into_bytes()
}
async fn submit(f: &RelayFixture, request: &Value, body: Vec<u8>) -> (u16, Vec<u8>) {
    f.request(
        &f.leaf,
        "POST",
        &format!(
            "/fed/v2/observe/relay/answer/{}",
            request["id"].as_str().unwrap()
        ),
        body,
        &[
            ("xmsg-observe-kind", request["read"].as_str().unwrap()),
            ("xmsg-observe-status", "ok"),
        ],
    )
    .await
}
#[tokio::test]
async fn pair_reservation_lasts_through_final_forward_check() {
    let f = RelayFixture::new().await;
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_forward.arm(1);
    let first = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let race = async {
        let request = control(&f).await;
        let (status, _) = submit(&f, &request, empty_snapshot(&f)).await;
        assert_eq!(status, 200);
        gates.before_forward.wait_for(1).await;
        let (status, _) = f
            .request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await;
        gates.before_forward.release();
        assert_eq!(
            status, 429,
            "same pair stays reserved while a completed DTO awaits forwarding"
        );
    };
    let (response, ()) = tokio::join!(first, race);
    assert_eq!(response.0, 200);
}
#[tokio::test]
async fn leaf_policy_revocation_after_projection_blocks_successful_post() {
    for at_send in [false, true] {
        let f = RelayFixture::new().await;
        let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
        let gate = if at_send {
            &gates.before_send
        } else {
            &gates.before_post
        };
        gate.arm(1);
        let _worker =
            xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
        let request = async {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        };
        let revoke = async {
            gate.wait_for(1).await;
            reload(&f.leaf_state, |c| {
                c["reverse_observe"]["leaf_enabled"] = json!(false)
            });
            gate.release();
        };
        let ((status, _), ()) = tokio::join!(request, revoke);
        assert_eq!(
            status, 403,
            "old projection must never be admitted under a new policy at send={at_send}"
        );
    }
}

#[tokio::test]
async fn live_waiter_is_bound_to_expected_leaf_kind_and_id_and_consumed_once() {
    let f = RelayFixture::new().await;
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let leaf = async {
        let request = control(&f).await;
        let id = request["id"].as_str().unwrap();
        let uri = format!("/fed/v2/observe/relay/answer/{id}");
        let headers = [
            ("xmsg-observe-kind", "snapshot"),
            ("xmsg-observe-status", "ok"),
        ];
        assert_eq!(
            f.request(&f.collector, "POST", &uri, empty_snapshot(&f), &headers)
                .await
                .0,
            400,
            "authenticated wrong leaf refuses without consuming live waiter"
        );
        assert_eq!(
            f.request(
                &f.leaf,
                "POST",
                &uri,
                empty_snapshot(&f),
                &[
                    ("xmsg-observe-kind", "events"),
                    ("xmsg-observe-status", "ok")
                ]
            )
            .await
            .0,
            400,
            "wrong read kind refuses without consuming waiter"
        );
        assert_eq!(
            f.request(
                &f.leaf,
                "POST",
                "/fed/v2/observe/relay/answer/not-a-live-id",
                empty_snapshot(&f),
                &headers
            )
            .await
            .0,
            400,
            "unknown id refuses"
        );
        assert_eq!(
            submit(&f, &request, empty_snapshot(&f)).await.0,
            200,
            "valid expected leaf succeeds"
        );
        assert_eq!(
            submit(&f, &request, empty_snapshot(&f)).await.0,
            400,
            "duplicate answer refuses"
        );
    };
    let (response, ()) = tokio::join!(caller, leaf);
    assert_eq!(response.0, 200);
    assert_eq!(
        xmsg::observe_relay::test_hooks::pending(&f.state),
        0,
        "consumed waiter is removed"
    );
}
async fn raw_answer(
    mut body: Vec<u8>,
    kind: &str,
    headers: Vec<(String, String)>,
) -> ((u16, Vec<u8>), u16) {
    let f = RelayFixture::new().await;
    let text = String::from_utf8(body)
        .unwrap()
        .replace("LEAF_NODE", &f.leaf.node);
    body = text.into_bytes();
    let uri = if kind == "events" {
        format!("{}?v=2&limit=200", f.uri(kind))
    } else {
        format!("{}?v=2", f.uri(kind))
    };
    let caller = async { f.request(&f.collector, "GET", &uri, vec![], &[]).await };
    let leaf = async {
        let request = control(&f).await;
        let mut all = vec![("xmsg-observe-kind", kind), ("xmsg-observe-status", "ok")];
        all.extend(headers.iter().map(|(a, b)| (a.as_str(), b.as_str())));
        f.request(
            &f.leaf,
            "POST",
            &format!(
                "/fed/v2/observe/relay/answer/{}",
                request["id"].as_str().unwrap()
            ),
            body,
            &all,
        )
        .await
        .0
    };
    tokio::join!(caller, leaf)
}
fn future_page() -> Vec<u8> {
    format!("{{ \"v\":2,\"node\":\"LEAF_NODE\",\"epoch\":\"epoch\",\"scope\":\"{}\",\"events\":[{{\"sequence\":1,\"observed_at\":1,\"persisted_at\":1,\"kind\":\"future_delivery\",\"available\":\"not_recorded\"}}],\"next\":1,\"has_more\":false,\"gaps\":[],\"available\":true }}","a".repeat(64)).into_bytes()
}
#[tokio::test]
async fn hub_preserves_future_kind_event_bytes_and_refuses_nonmetadata_fields() {
    let expected = future_page();
    let (response, status) = raw_answer(expected.clone(), "events", vec![]).await;
    assert_eq!(
        status, 200,
        "valid bounded future-kind page is accepted from the expected leaf"
    );
    assert_eq!(
        response.0, 200,
        "valid bounded future-kind page reaches the collector unchanged"
    );
    let normalized = String::from_utf8(response.1).unwrap();
    assert!(
        normalized.contains("\"kind\":\"future_delivery\""),
        "future kind survives unchanged"
    );
    assert!(
        normalized.starts_with("{ \"v\""),
        "raw whitespace remains unchanged"
    );
    for (name, changed) in [
        (
            "65-byte future kind",
            String::from_utf8(expected.clone())
                .unwrap()
                .replace("future_delivery", &"a".repeat(65)),
        ),
        (
            "malformed future kind",
            String::from_utf8(expected.clone())
                .unwrap()
                .replace("future_delivery", "Future_delivery"),
        ),
        (
            "body extra field",
            String::from_utf8(expected.clone()).unwrap().replace(
                "\"sequence\":1",
                "\"body\":\"PLANTED_TOKEN\",\"sequence\":1",
            ),
        ),
        (
            "path extra field",
            String::from_utf8(expected.clone()).unwrap().replace(
                "\"sequence\":1",
                "\"cwd\":\"/synthetic/private\",\"sequence\":1",
            ),
        ),
        (
            "unknown outcome",
            String::from_utf8(expected.clone()).unwrap().replace(
                "\"sequence\":1",
                "\"outcome\":\"future_outcome\",\"sequence\":1",
            ),
        ),
        (
            "duplicate field",
            String::from_utf8(expected.clone())
                .unwrap()
                .replace("\"sequence\":1", "\"sequence\":1,\"sequence\":2"),
        ),
        (
            "wrong node",
            String::from_utf8(expected.clone())
                .unwrap()
                .replace("LEAF_NODE", "unrelated.node"),
        ),
    ] {
        let (response, answer) = raw_answer(changed.into_bytes(), "events", vec![]).await;
        assert_eq!(answer, 400, "invalid {name} refuses at answer hop");
        assert_eq!(response.0, 400, "invalid {name} refuses whole caller DTO");
    }
}
fn snapshot_page(count: usize) -> Value {
    json!({"v":2,"node":"LEAF_NODE","scope":"a".repeat(64),"observed_at":1,"endpoints":(0..count).map(|index|json!({"id":format!("endpoint-{index}@LEAF_NODE"),"node":"LEAF_NODE","kind":"service","harness":"unknown","state":"registered"})).collect::<Vec<_>>(),"truncated":false,"available":"available","activity":{"status":"disabled","complete":true}})
}
async fn assert_raw_dto_status(body: Vec<u8>, kind: &str, status: u16, name: &str) -> Value {
    assert!(
        body.len() < 64 * 1024,
        "{name} fixture remains well below the256KiB transport limit"
    );
    let (response, answer) = raw_answer(body, kind, vec![]).await;
    assert_eq!(answer, status, "{name} DTO answer-hop result");
    assert_eq!(response.0, status, "{name} DTO collector result");
    serde_json::from_slice(&response.1).unwrap()
}
#[tokio::test]
async fn snapshot_dto_node_version_count_and_closed_schema_are_independent() {
    let valid = snapshot_page(200);
    let response = assert_raw_dto_status(
        serde_json::to_vec(&valid).unwrap(),
        "snapshot",
        200,
        "valid200-endpoint snapshot",
    )
    .await;
    assert_eq!(
        response["endpoints"].as_array().unwrap().len(),
        200,
        "snapshot exact endpoint-limit neighbor retains all200 valid endpoints"
    );
    let mut wrong_node = valid.clone();
    wrong_node["node"] = json!("unrelated.node");
    let mut wrong_version = valid.clone();
    wrong_version["v"] = json!(1);
    let mut body_field = valid.clone();
    body_field["body"] = json!("SYNTHETIC_BODY_NOT_METADATA");
    let mut cwd_field = valid.clone();
    cwd_field["cwd"] = json!("/synthetic/private");
    let mut endpoint_cwd = valid.clone();
    endpoint_cwd["endpoints"][0]["cwd"] = json!("/synthetic/private");
    for (name, body) in [
        ("snapshot wrong node", wrong_node),
        ("snapshot version2", wrong_version),
        ("snapshot201 endpoints", snapshot_page(201)),
        ("snapshot body extra field", body_field),
        ("snapshot cwd extra field", cwd_field),
        ("snapshot endpoint cwd extra field", endpoint_cwd),
    ] {
        assert_raw_dto_status(serde_json::to_vec(&body).unwrap(), "snapshot", 400, name).await;
    }
    let duplicate =
        serde_json::to_string(&valid)
            .unwrap()
            .replacen("\"v\":2", "\"v\":2,\"v\":2", 1);
    assert_raw_dto_status(
        duplicate.into_bytes(),
        "snapshot",
        400,
        "snapshot duplicate known version field",
    )
    .await;
}
fn event_page(count: usize) -> Value {
    let mut page: Value = serde_json::from_slice(&future_page()).unwrap();
    let event = page["events"][0].clone();
    page["events"] = Value::Array(
        (1..=count)
            .map(|sequence| {
                let mut event = event.clone();
                event["sequence"] = json!(sequence);
                event
            })
            .collect(),
    );
    page["next"] = json!(count);
    page
}
#[tokio::test]
async fn events_dto_version_and_count_are_independent_of_transport_bounds() {
    let valid = event_page(200);
    let response = assert_raw_dto_status(
        serde_json::to_vec(&valid).unwrap(),
        "events",
        200,
        "valid200-event future-kind page",
    )
    .await;
    assert_eq!(
        response["events"].as_array().unwrap().len(),
        200,
        "event exact-count neighbor retains all200 sequenced events"
    );
    assert_eq!(
        response["next"], 200,
        "valid200-event neighbor preserves cursor"
    );
    let mut wrong_version = valid;
    wrong_version["v"] = json!(1);
    assert_raw_dto_status(
        serde_json::to_vec(&wrong_version).unwrap(),
        "events",
        400,
        "events version2",
    )
    .await;
    assert_raw_dto_status(
        serde_json::to_vec(&event_page(201)).unwrap(),
        "events",
        400,
        "events201 sequenced events",
    )
    .await;
    for (field, value) in [
        ("body", "SYNTHETIC_BODY_NOT_METADATA"),
        ("cwd", "/synthetic/private"),
    ] {
        let mut forbidden = event_page(1);
        forbidden[field] = json!(value);
        assert_raw_dto_status(
            serde_json::to_vec(&forbidden).unwrap(),
            "events",
            400,
            &format!("events root {field} extra field"),
        )
        .await;
    }
}
#[tokio::test]
async fn exact_query_bound_and_closed_query_fields_apply_before_dispatch() {
    let f = RelayFixture::new().await;
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let valid = format!("v={}2", "0".repeat(1021));
    assert_eq!(valid.len(), 1024);
    assert_eq!(
        f.request(
            &f.collector,
            "GET",
            &format!("{}?{valid}", f.uri("snapshot")),
            vec![],
            &[]
        )
        .await
        .0,
        200,
        "1024-byte query passes"
    );
    for invalid in [
        format!("v={}2", "0".repeat(1022)),
        "v=1&v=2".into(),
        "v=1&url=http://elsewhere".into(),
        "v=1&unknown=1".into(),
    ] {
        assert_eq!(
            f.request(
                &f.collector,
                "GET",
                &format!("{}?{invalid}", f.uri("snapshot")),
                vec![],
                &[]
            )
            .await
            .0,
            400,
            "oversized/duplicate/unknown query refuses"
        );
    }
}
#[tokio::test]
async fn declared_and_streaming_dto_bounds_allow_exact_limit_and_refuse_one_over() {
    for chunked in [false, true] {
        let f = RelayFixture::new().await;
        for size in [256 * 1024, 256 * 1024 + 1] {
            let measurements = xmsg::observe_relay::test_hooks::controls(&f.state);
            measurements
                .max_buffered_answer
                .store(0, std::sync::atomic::Ordering::Relaxed);
            measurements
                .answer_read_attempts
                .store(0, std::sync::atomic::Ordering::Relaxed);
            let caller = async {
                f.request(
                    &f.collector,
                    "GET",
                    &format!("{}?v=2", f.uri("snapshot")),
                    vec![],
                    &[],
                )
                .await
            };
            let leaf = async {
                let request = control(&f).await;
                let mut body = empty_snapshot(&f);
                body.resize(size, b' ');
                let mut headers = vec![
                    ("xmsg-observe-kind", "snapshot"),
                    ("xmsg-observe-status", "ok"),
                ];
                if chunked {
                    headers.push(("transfer-encoding", "chunked"));
                }
                f.request(
                    &f.leaf,
                    "POST",
                    &format!(
                        "/fed/v2/observe/relay/answer/{}",
                        request["id"].as_str().unwrap()
                    ),
                    body,
                    &headers,
                )
                .await
                .0
            };
            let (response, answer) = tokio::join!(caller, leaf);
            assert!(measurements.max_buffered_answer.load(std::sync::atomic::Ordering::Relaxed)<=256*1024,"streaming reader never buffers an oversized answer even if semantic decoder refuses it");
            if size > 256 * 1024 && !chunked {
                assert_eq!(
                    measurements
                        .answer_read_attempts
                        .load(std::sync::atomic::Ordering::Relaxed),
                    0,
                    "declared oversize refuses before invoking body reader"
                );
            }
            if size == 256 * 1024 {
                assert_eq!(answer, 200, "exact body limit chunked={chunked}");
                assert_eq!(response.0, 200);
                assert_eq!(response.1.len(), size, "raw body bound unchanged");
            } else {
                assert_eq!(answer, 400, "one-over body limit chunked={chunked}");
                assert_ne!(response.0, 200, "oversized answer never reaches caller");
            }
        }
    }
}
#[tokio::test]
async fn concurrent_legacy_poll_cannot_take_observe_and_capability_is_not_cached() {
    let f = RelayFixture::new().await;
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let old = async {
        let r = f
            .request(
                &f.leaf,
                "GET",
                "/fed/v2/inbox?control=true&wait=1",
                vec![],
                &[],
            )
            .await;
        assert_eq!(r.0, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&r.1).unwrap(),
            Value::Null,
            "legacy poll never gets new variant"
        );
    };
    let capable = async {
        let request = control(&f).await;
        assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
    };
    let (response, (), ()) = tokio::join!(caller, old, capable);
    assert_eq!(response.0, 200);
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let old = async {
        let r = f
            .request(
                &f.leaf,
                "GET",
                "/fed/v2/inbox?control=true&wait=1&observe_relay=0",
                vec![],
                &[],
            )
            .await;
        assert_eq!(serde_json::from_slice::<Value>(&r.1).unwrap(), Value::Null);
    };
    let (response, ()) = tokio::join!(caller, old);
    assert_eq!(
        response.0, 503,
        "completed capability does not authorize a later legacy poll"
    );
}
#[tokio::test]
async fn explicit_unsupported_is_distinct_from_no_capable_poll() {
    let f = RelayFixture::new().await;
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let leaf = async {
        let request = control(&f).await;
        let r = f
            .request(
                &f.leaf,
                "POST",
                &format!(
                    "/fed/v2/observe/relay/answer/{}",
                    request["id"].as_str().unwrap()
                ),
                vec![],
                &[
                    ("xmsg-observe-kind", "snapshot"),
                    ("xmsg-observe-status", "unsupported"),
                ],
            )
            .await;
        assert_eq!(r.0, 501);
    };
    let (response, ()) = tokio::join!(caller, leaf);
    assert_eq!(response.0, 501);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.1).unwrap()["error"],
        "unsupported"
    );
    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
}

#[tokio::test]
async fn ordinary_pinned_polling_keeps_accepting_non_spiffe_and_multiple_uri_certs() {
    for uris in [
        vec!["urn:synthetic:ordinary"],
        vec![
            "spiffe://test/host/one/user/u",
            "spiffe://test/host/two/user/u",
        ],
    ] {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        for uri in uris {
            params
                .subject_alt_names
                .push(rcgen::SanType::URI(uri.try_into().unwrap()));
        }
        let cert = params.self_signed(&key).unwrap().der().to_vec();
        let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
        let hub = Identity {
            node: xmsg::node::node_name_from_pin(&pin).unwrap(),
            cert,
            key: key.serialize_der(),
            pin,
            ca_identity: None,
        };
        let f = RelayFixture::with_hub(hub).await;
        reload(&f.leaf_state, |c| {
            c["reverse_observe"]["leaf_enabled"] = json!(false)
        });
        let result = xmsg::fed::get_federated_inbox(&f.leaf_state, &f.hub.node, 0).await;
        assert!(matches!(result,Ok(None)),"reverse-disabled ordinary pinned polling retains existing certificate acceptance: {result:?}");
    }
}
struct AbortTask(tokio::task::JoinHandle<()>);
impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn leaf_listener(f: &RelayFixture) -> (std::net::SocketAddr, AbortTask) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fs = f.leaf_state.clone();
    (
        address,
        AbortTask(tokio::spawn(async move {
            xmsg::fed::run_fed_listener(listener, fs).await.unwrap();
        })),
    )
}
#[tokio::test]
async fn slow_busy_answer_does_not_block_list_or_attachment_controls() {
    {
        let f = RelayFixture::new().await;
        let occupied = xmsg::observe_relay::test_hooks::occupy_reads(&f.leaf_state, 8);
        let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
        let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
        gates.before_post.arm(1);
        let delivery = xmsg::observe_relay::test_hooks::deliver_control(
            &f.leaf_state,
            &f.hub.node,
            &f.hub.cert,
            "127.0.0.1".parse().unwrap(),
            policy_control(&f),
        );
        tokio::pin!(delivery);
        let ready = std::future::poll_fn(|context| {
            std::task::Poll::Ready(std::future::Future::poll(delivery.as_mut(), context).is_ready())
        })
        .await;
        if !ready {
            gates.before_post.release();
        }
        assert!(
            ready,
            "refusal scheduling must return without polling answer network I/O"
        );
        assert_eq!(
            reads
                .read_decisions
                .load(std::sync::atomic::Ordering::Acquire),
            1,
            "valid control reaches the actual saturated read budget"
        );
        assert_eq!(
            reads
                .read_admissions
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "saturated current-policy control is a real Busy refusal"
        );
        assert_eq!(
            gates
                .refusal_spawned
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "one bounded refusal task is scheduled before network polling"
        );
        gates.before_post.wait_for(1).await;
        gates.before_post.release();
        drop(occupied);
    }
    let f = RelayFixture::new().await;
    let (address, _listener) = leaf_listener(&f).await;
    let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
    reads.before_read.arm(8);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    gates.before_send.arm(1);
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let direct = async {
        // Poll all requests concurrently without adding a runtime dependency.
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let state = f.leaf_state.clone();
            let server = f.leaf.clone();
            let caller = f.collector.clone();
            tasks.push(tokio::spawn(async move {
                let _ = state;
                request_to(
                    address,
                    &server,
                    &caller,
                    "GET",
                    "/fed/v2/observe/snapshot?v=2",
                    vec![],
                    &[],
                )
                .await
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().0, 200);
        }
    };
    let pressure = async {
        reads.before_read.wait_for(8).await;
        let reverse = async {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        };
        let controls = async {
            assert_shared_read_bound(&reads).await;
            gates.before_send.wait_for(1).await;
            wait_for_control_poll(&f.state).await;
            let list = xmsg::fed::list_peer(&f.state, &f.leaf.node);
            let attachment = xmsg::fed::fetch_attachment_chunk(
                &f.state,
                &f.leaf.node,
                "missing-synthetic-item",
                0,
                0,
                16,
            );
            let progressed = tokio::time::timeout(Duration::from_secs(1), async {
                tokio::join!(list, attachment)
            })
            .await;
            gates.before_send.release();
            reads.before_read.release();
            let (list, attachment) = progressed
                .expect("slow observation Busy POST must leave both existing controls progressing");
            assert_eq!(
                list.1.status, "ok",
                "List progresses under observation saturation"
            );
            assert!(
                matches!(attachment, Err(xmsg::error::AppError::NotFoundDetail(_))),
                "Attachment reached leaf and returned its real missing-row result"
            );
        };
        let (response, ()) = tokio::join!(reverse, controls);
        assert_eq!(
            response.0, 429,
            "shared direct+relay budget refuses the ninth read as busy"
        );
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(direct, pressure)
    })
    .await
    .unwrap();
}

async fn assert_shared_read_bound(reads: &xmsg::observe_fed::test_hooks::Controls) {
    let decided = tokio::time::timeout(Duration::from_secs(2), async {
        while reads
            .read_decisions
            .load(std::sync::atomic::Ordering::Acquire)
            < 9
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        decided.is_ok(),
        "ninth shared-budget permit decision must complete without waiting for projection or POST"
    );
    assert_eq!(
        reads
            .read_admissions
            .load(std::sync::atomic::Ordering::Relaxed),
        8,
        "full shared direct+relay budget must not admit a ninth metadata read"
    );
}

async fn wait_pending(fs: &Arc<FedState>, expected: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while xmsg::observe_relay::test_hooks::pending(fs) != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("pending state reached expected bounded count");
}
fn collectors(f: &RelayFixture, count: usize) -> Vec<Identity> {
    let mut identities = vec![f.collector.clone()];
    identities.extend((1..count).map(|_| Identity::new()));
    for fs in [&f.state, &f.leaf_state] {
        reload(fs, |c| {
            for identity in identities.iter().skip(1) {
                c["peers"][&identity.node] = identity.peer("127.0.0.1:1", &["observe"], false);
                c["reverse_observe"]["routes"].as_array_mut().unwrap().push(
                    json!({"hub":f.hub.full(),"leaf":f.leaf.full(),"collector":identity.full()}),
                );
            }
        });
    }
    identities
}
#[tokio::test]
async fn hub_last_slot_and_same_pair_races_reserve_atomically_and_cancel_cleanly() {
    let f = Arc::new(RelayFixture::new().await);
    let identities = collectors(&f, 9);
    let mut held = Vec::new();
    for identity in identities.iter().take(7) {
        let f = f.clone();
        let caller = identity.clone();
        held.push(tokio::spawn(async move {
            f.request(
                &caller,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        }));
    }
    wait_pending(&f.state, 7).await;
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_admission.arm(2);
    let mut race = Vec::new();
    for identity in identities.iter().skip(7) {
        let f = f.clone();
        let caller = identity.clone();
        race.push(tokio::spawn(async move {
            f.request(
                &caller,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        }));
    }
    gates.before_admission.wait_for(2).await;
    gates.before_admission.release();
    let mut right = race.pop().unwrap();
    let mut left = race.pop().unwrap();
    let busy = tokio::select! {r=&mut left=>{held.push(right);r.unwrap()},r=&mut right=>{held.push(left);r.unwrap()}};
    assert_eq!(busy.0, 429, "only one contender gets the eighth waiter");
    wait_pending(&f.state, 8).await;
    assert_eq!(
        f.request(
            &identities[0],
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[]
        )
        .await
        .0,
        429,
        "a second live request for the same pair refuses"
    );
    for task in held {
        task.abort();
        let _ = task.await;
    }
    wait_pending(&f.state, 0).await;
    assert_eq!(
        xmsg::observe_relay::test_hooks::pending(&f.state),
        0,
        "cancelled clients leave no pending waiters"
    );
}
#[tokio::test]
async fn answer_routing_header_limit_and_id_shape_are_enforced() {
    let f = RelayFixture::new().await;
    for over in [false, true] {
        let caller = async {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        };
        let leaf = async {
            let request = control(&f).await;
            let body = empty_snapshot(&f);
            let base = "host".len()
                + "localhost".len()
                + "content-length".len()
                + body.len().to_string().len()
                + "xmsg-observe-kind".len()
                + "snapshot".len()
                + "xmsg-observe-status".len()
                + "ok".len()
                + "x-padding".len();
            let padding = "x".repeat(1024 - base + usize::from(over));
            let response = f
                .request(
                    &f.leaf,
                    "POST",
                    &format!(
                        "/fed/v2/observe/relay/answer/{}",
                        request["id"].as_str().unwrap()
                    ),
                    body,
                    &[
                        ("xmsg-observe-kind", "snapshot"),
                        ("xmsg-observe-status", "ok"),
                        ("x-padding", &padding),
                    ],
                )
                .await;
            assert_eq!(
                response.0,
                if over { 400 } else { 200 },
                "exact routing-header limit over={over}"
            );
            if over {
                assert_eq!(
                    submit(&f, &request, empty_snapshot(&f)).await.0,
                    200,
                    "bad headers did not consume valid waiter"
                );
            }
        };
        let (response, ()) = tokio::join!(caller, leaf);
        assert_eq!(response.0, 200);
    }
    for id in [
        "a".repeat(65),
        "invalid%20id".into(),
        "nonascii%C3%A9".into(),
    ] {
        assert_eq!(
            f.request(
                &f.leaf,
                "POST",
                &format!("/fed/v2/observe/relay/answer/{id}"),
                vec![],
                &[
                    ("xmsg-observe-kind", "snapshot"),
                    ("xmsg-observe-status", "ok")
                ]
            )
            .await
            .0,
            400,
            "invalid routing ID shape refuses"
        );
    }
}
#[tokio::test]
async fn hub_rechecks_original_policy_at_admission_dispatch_and_forward() {
    for stage in ["admission", "dispatch", "forward"] {
        let f = RelayFixture::new().await;
        let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
        let gate = match stage {
            "admission" => &gates.before_admission,
            "dispatch" => &gates.before_dispatch,
            _ => &gates.before_forward,
        };
        gate.arm(1);
        let caller = async {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        };
        let revoke = async {
            if stage == "forward" {
                let request = control(&f).await;
                assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
            }
            if stage == "dispatch" {
                let poll = async {
                    f.request(
                        &f.leaf,
                        "GET",
                        "/fed/v2/inbox?control=true&wait=1&observe_relay=1",
                        vec![],
                        &[],
                    )
                    .await
                };
                let change = async {
                    gate.wait_for(1).await;
                    reload(&f.state, |c| {
                        c["reverse_observe"]["hub_enabled"] = json!(false)
                    });
                    gate.release();
                };
                let (response, ()) = tokio::join!(poll, change);
                assert_eq!(
                    serde_json::from_slice::<Value>(&response.1).unwrap(),
                    Value::Null,
                    "revoked request never dispatched"
                );
            } else {
                gate.wait_for(1).await;
                reload(&f.state, |c| {
                    c["reverse_observe"]["hub_enabled"] = json!(false)
                });
                gate.release();
            }
        };
        let (response, ()) = tokio::join!(caller, revoke);
        assert_eq!(response.0, 403, "current hub policy at {stage}");
    }
}
#[tokio::test]
async fn injected_deadline_rejects_prepared_response_and_removes_pending() {
    let f = RelayFixture::new().await;
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_forward.arm(1);
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let leaf = async {
        let request = control(&f).await;
        assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
        gates.before_forward.wait_for(1).await;
        gates
            .clock_offset_ms
            .store(5001, std::sync::atomic::Ordering::Relaxed);
        gates.before_forward.release();
    };
    let (response, ()) = tokio::join!(caller, leaf);
    assert_eq!(
        response.0, 503,
        "expired prepared response is unreachable, never empty success"
    );
    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
}
#[tokio::test]
async fn returned_labels_and_targets_are_independently_refused() {
    for allow_labels in [false, true] {
        let f = RelayFixture::new().await;
        if allow_labels {
            reload(&f.state, |c| {
                c["peers"][&f.collector.node]["observe_labels"] = json!(true)
            });
        }
        let caller = async {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        };
        let leaf = async {
            let request = control(&f).await;
            let mut dto: Value = serde_json::from_slice(&empty_snapshot(&f)).unwrap();
            dto["endpoints"] = json!([{"id":format!("receiver@{}",f.leaf.node),"node":f.leaf.node,"kind":"service","harness":"unknown","state":"registered","label":"PRIVATE_LABEL"}]);
            assert_eq!(
                submit(&f, &request, serde_json::to_vec(&dto).unwrap())
                    .await
                    .0,
                403,
                "label-bearing DTO must satisfy policy and request opt-in separately"
            );
        };
        let (response, ()) = tokio::join!(caller, leaf);
        assert_eq!(response.0, 403, "whole DTO refused, no rewriting labels");
    }
}

async fn wait_for_control_poll(state: &std::sync::Arc<xmsg::fed::FedState>) {
    use std::sync::atomic::Ordering::Relaxed;
    let hub = xmsg::observe_relay::test_hooks::controls(state);
    tokio::time::timeout(Duration::from_secs(10), async {
        while hub.control_polls.load(Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("outbound worker completed initial TLS handshake and control poll");
}

#[tokio::test]
async fn reverse_enable_for_another_route_preserves_unrouted_ordinary_control() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::URI(
        "urn:synthetic:ordinary".try_into().unwrap(),
    ));
    let cert = params.self_signed(&key).unwrap().der().to_vec();
    let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
    let hub = Identity {
        node: xmsg::node::node_name_from_pin(&pin).unwrap(),
        cert,
        key: key.serialize_der(),
        pin,
        ca_identity: None,
    };
    let f = RelayFixture::with_hub(hub).await;
    let routed_hub = Identity::new();
    reload(&f.leaf_state, |c| {
        c["reverse_observe"]["routes"][0]["hub"] = json!(routed_hub.full())
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    wait_for_control_poll(&f.state).await;
    let (_, status) = tokio::time::timeout(
        Duration::from_secs(1),
        xmsg::fed::list_peer(&f.state, &f.leaf.node),
    )
    .await
    .expect("unrouted pinned control still progresses with reverse enabled elsewhere");
    assert_eq!(status.status, "ok");
}

#[tokio::test]
async fn reverse_enable_for_another_route_survives_slow_worker_startup() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::URI(
        "urn:synthetic:ordinary".try_into().unwrap(),
    ));
    let cert = params.self_signed(&key).unwrap().der().to_vec();
    let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
    let hub = Identity {
        node: xmsg::node::node_name_from_pin(&pin).unwrap(),
        cert,
        key: key.serialize_der(),
        pin,
        ca_identity: None,
    };
    let f = RelayFixture::with_hub(hub).await;
    let routed_hub = Identity::new();
    reload(&f.leaf_state, |c| {
        c["reverse_observe"]["routes"][0]["hub"] = json!(routed_hub.full())
    });
    // Delay worker startup past the old fixture timeout before testing the actual list.
    let leaf_state = f.leaf_state.clone();
    let hub_node = f.hub.node.clone();
    let delayed_worker = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        xmsg::observe_relay::test_hooks::start_worker(leaf_state, hub_node)
    });
    wait_for_control_poll(&f.state).await;
    let (_, status) = xmsg::fed::list_peer(&f.state, &f.leaf.node).await;
    assert_eq!(status.status, "ok");
    let _worker = delayed_worker.await.unwrap();
}

#[tokio::test]
async fn pinned_leaf_with_uri_san_is_explicitly_unsupported_but_ordinary_control_works() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::URI(
        "spiffe://test/ns/leaves/sa/leaf".try_into().unwrap(),
    ));
    let cert = params.self_signed(&key).unwrap().der().to_vec();
    let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
    let leaf = Identity {
        node: xmsg::node::node_name_from_pin(&pin).unwrap(),
        cert,
        key: key.serialize_der(),
        pin,
        ca_identity: None,
    };
    let f = RelayFixture::with_nodes(Identity::new(), leaf).await;
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(
        status, 501,
        "pinned leaf with any URI SAN is unsupported v1"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "unsupported"
    );
    let (_, status) = xmsg::fed::list_peer(&f.state, &f.leaf.node).await;
    assert_eq!(status.status, "ok", "ordinary pinned control is unchanged");
}

async fn poll_control_body(
    f: &mut RelayFixture,
    body: Vec<u8>,
    chunked: bool,
) -> Result<Option<xmsg::fed::FedInboxItem>, xmsg::error::AppError> {
    f.task.abort();
    let _ = (&mut f.task).await;
    let listener = tokio::net::TcpListener::bind(f.address).await.unwrap();
    let acceptor = xmsg::fed::make_tls_acceptor(
        &f.state.cert_chain(),
        &f.state.key_der(),
        f.state.current_peers(),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                assert_eq!(request.uri().path(), "/fed/v2/inbox");
                assert!(
                    request
                        .uri()
                        .query()
                        .unwrap()
                        .contains("control=true&observe_relay=1"),
                    "wire poll advertises current capability"
                );
                let mut response = hyper::Response::builder().status(200);
                if chunked {
                    response = response.header("transfer-encoding", "chunked");
                }
                let response = response.body(Full::new(Bytes::from(body.clone()))).unwrap();
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
            .await;
    });
    let result = xmsg::observe_relay::test_hooks::poll(&f.leaf_state, &f.hub.node, true).await;
    server.await.unwrap();
    result
}
#[tokio::test]
async fn control_envelope_declared_and_streaming_bounds_are_independent_of_json_shape() {
    for chunked in [false, true] {
        for size in [8192, 8193] {
            let mut f = RelayFixture::new().await;
            let mut body=serde_json::to_vec(&json!({"kind":"observe","request":{"id":"opaque123","hub":f.hub.full(),"leaf":f.leaf.full(),"collector":f.collector.full(),"read":"snapshot","query":"v=2","remaining_ms":5000}})).unwrap();
            body.resize(size, b' ');
            let metrics = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
            let result = poll_control_body(&mut f, body, chunked).await;
            if size == 8192 {
                assert!(
                    matches!(result, Ok(Some(xmsg::fed::FedInboxItem::Observe { .. }))),
                    "valid envelope at exact raw-byte boundary"
                );
            } else {
                assert!(result.is_err(), "one-over control envelope refuses");
            }
            assert!(
                metrics
                    .max_buffered_control
                    .load(std::sync::atomic::Ordering::Relaxed)
                    <= 8192,
                "raw control read never collects over8KiB before semantic validation"
            );
            if size > 8192 && !chunked {
                assert_eq!(
                    metrics
                        .control_read_attempts
                        .load(std::sync::atomic::Ordering::Relaxed),
                    0,
                    "declared control oversize never invokes body reader"
                );
            }
        }
    }
}

#[tokio::test]
async fn authenticated_hub_control_id_grammar_refuses_before_leaf_work() {
    for (id, valid) in [
        ("a".repeat(64), true),
        ("a".repeat(65), false),
        ("é".into(), false),
        ("abc/def".into(), false),
        ("../other".into(), false),
        (String::new(), false),
    ] {
        let mut f = RelayFixture::new().await;
        let mut request = policy_control(&f);
        request.id = id;
        let body = serde_json::to_vec(&json!({"kind":"observe","request":request})).unwrap();
        let metadata = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
        let relay = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
        let result = poll_control_body(&mut f, body, false).await;
        if valid {
            assert!(
                matches!(result, Ok(Some(xmsg::fed::FedInboxItem::Observe { .. }))),
                "valid64-ASCII-id matching control passes real authenticated poll parser"
            );
        } else {
            assert!(
                result.is_err(),
                "invalid hub control id {:?} refuses before leaf admission",
                request.id
            );
        }
        assert_eq!(
            metadata
                .snapshot_candidates
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "control parser refuses without metadata read"
        );
        assert_eq!(
            relay
                .controls_received
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "invalid control never enters answer scheduler"
        );
        assert_eq!(
            relay
                .post_entries
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "invalid control never starts answer POST"
        );
    }
}
#[tokio::test]
async fn authenticated_hub_control_schema_is_closed_and_duplicate_free_before_leaf_work() {
    for case in [
        "valid",
        "outer unknown",
        "nested unknown",
        "outer duplicate",
        "nested duplicate",
    ] {
        let mut f = RelayFixture::new().await;
        let request = policy_control(&f);
        let mut envelope = json!({"kind":"observe","request":request});
        match case {
            "outer unknown" => envelope["body"] = json!("SYNTHETIC_BODY_NOT_METADATA"),
            "nested unknown" => envelope["request"]["cwd"] = json!("/synthetic/private"),
            _ => {}
        }
        let raw = serde_json::to_string(&envelope).unwrap();
        let raw = match case {
            "outer duplicate" => raw.replacen(
                "\"kind\":\"observe\"",
                "\"kind\":\"observe\",\"kind\":\"observe\"",
                1,
            ),
            "nested duplicate" => raw.replacen(
                "\"id\":\"policy-probe\"",
                "\"id\":\"policy-probe\",\"id\":\"policy-probe\"",
                1,
            ),
            _ => raw,
        };
        assert!(
            raw.len() < 8192,
            "{case} control fixture stays below envelope bound"
        );
        let metadata = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
        let relay = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
        let result = poll_control_body(&mut f, raw.into_bytes(), false).await;
        if case == "valid" {
            assert!(
                matches!(result, Ok(Some(xmsg::fed::FedInboxItem::Observe { .. }))),
                "valid closed control matching neighbor passes authenticated TLS parser"
            );
        } else {
            assert!(
                result.is_err(),
                "{case} control schema refuses before leaf admission"
            );
        }
        assert_eq!(
            metadata
                .snapshot_candidates
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "{case} control validation performs no metadata read"
        );
        assert_eq!(
            relay
                .controls_received
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "{case} control validation never starts answer scheduler"
        );
        assert_eq!(
            relay
                .post_entries
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "{case} control validation never starts answer POST"
        );
    }
}

#[tokio::test]
async fn witnessed_matching_source_cidrs_allow_actual_connections() {
    let f = RelayFixture::new().await;
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["from"] = json!(["127.0.0.1/32"])
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.hub.node]["from"] = json!(["127.0.0.1/32"])
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    assert_eq!(
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[]
        )
        .await
        .0,
        200,
        "both witnessed matching source CIDRs pass"
    );
}

#[tokio::test]
async fn leaf_scope_only_narrowing_after_projection_cannot_send_old_bytes() {
    for labels in [false, true] {
        let f = RelayFixture::new().await;
        reload(&f.state, |c| {
            c["peers"][&f.collector.node]["observe_labels"] = json!(true)
        });
        reload(&f.leaf_state, |c| {
            c["peers"][&f.collector.node]["observe_labels"] = json!(true)
        });
        let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
        gates.before_post.arm(1);
        let _worker =
            xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
        let caller = async {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2&labels=true", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        };
        let narrow = async {
            gates.before_post.wait_for(1).await;
            reload(&f.leaf_state, |c| {
                if labels {
                    c["peers"][&f.collector.node]["observe_labels"] = json!(false)
                } else {
                    c["peers"][&f.collector.node]["targets"] = json!([])
                }
            });
            gates.before_post.release();
        };
        let (response, ()) = tokio::join!(caller, narrow);
        assert_eq!(
            response.0, 403,
            "original generation blocks stale scope-only narrowing labels={labels}"
        );
    }
}

#[tokio::test]
async fn hub_scope_only_change_invalidates_prepared_even_empty_dto() {
    let f = RelayFixture::new().await;
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_forward.arm(1);
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let narrow = async {
        let request = control(&f).await;
        assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
        gates.before_forward.wait_for(1).await;
        reload(&f.state, |c| {
            c["peers"][&f.collector.node]["targets"] = json!([])
        });
        gates.before_forward.release();
    };
    let (response, ()) = tokio::join!(caller, narrow);
    assert_eq!(
        response.0, 403,
        "generation fence invalidates old scope even when fresh empty target validation would pass"
    );
}

#[tokio::test]
async fn relay_reads_fill_the_same_leaf_budget_seen_by_direct_export() {
    let f = Arc::new(RelayFixture::new().await);
    let identities = collectors(&f, 8);
    let (address, _listener) = leaf_listener(&f).await;
    let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
    reads.before_read.arm(8);
    let posts = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    posts.before_send.arm(1);
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let mut tasks = Vec::new();
    for (index, identity) in identities.into_iter().enumerate() {
        let f = f.clone();
        tasks.push(tokio::spawn(async move {
            f.request(
                &identity,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        }));
        tokio::time::timeout(
            Duration::from_secs(2),
            reads.before_read.wait_for(index + 1),
        )
        .await
        .expect("sequential TLS admissions reach shared-budget read gate");
    }
    reads.before_read.wait_for(8).await;
    let response = async {
        request_to(
            address,
            &f.leaf,
            &f.collector,
            "GET",
            "/fed/v2/observe/snapshot?v=2",
            vec![],
            &[],
        )
        .await
    };
    let (response, ()) = tokio::join!(response, assert_shared_read_bound(&reads));
    reads.before_read.release();
    assert_eq!(
        response.0, 429,
        "eight admitted relay reads leave no separate direct allowance"
    );
    posts.before_send.wait_for(1).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while posts
            .post_entries
            .load(std::sync::atomic::Ordering::Relaxed)
            < 8
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        posts.post_peak.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "all eight admitted answers queue behind exactly one observed POST connection"
    );
    posts.before_send.release();
    for task in tasks {
        assert_eq!(task.await.unwrap().0, 200);
    }
}

#[tokio::test]
async fn old_tls_poll_cannot_take_new_generation_observe_work() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_dispatch.arm(1);
    let old = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.leaf,
                "GET",
                "/fed/v2/inbox?control=true&wait=1&observe_relay=1",
                vec![],
                &[],
            )
            .await
        })
    };
    gates.before_dispatch.wait_for(1).await;
    reload(&f.state, |_| {});
    let caller = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        })
    };
    wait_pending(&f.state, 1).await;
    gates.before_dispatch.release();
    let old = old.await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&old.1).unwrap(),
        Value::Null,
        "old TLS poll never receives new-generation collector attestation"
    );
    let request = control(&f).await;
    assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
    assert_eq!(
        caller.await.unwrap().0,
        200,
        "fresh current TLS poll completes the same waiting request"
    );
}

fn ca_identity(
    uri: &str,
    bundle: &std::path::Path,
    issuer: &rcgen::Issuer<'_, &rcgen::KeyPair>,
) -> Identity {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params
        .subject_alt_names
        .push(rcgen::SanType::URI(uri.try_into().unwrap()));
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let cert = params.signed_by(&key, issuer).unwrap().der().to_vec();
    let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
    Identity {
        cert,
        key: key.serialize_der(),
        pin,
        node: xmsg::node::node_name_from_uri(uri).unwrap(),
        ca_identity: Some((uri.into(), bundle.to_owned())),
    }
}
async fn uri_fixture() -> (tempfile::TempDir, RelayFixture) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let directory = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let certificate = params.self_signed(&key).unwrap();
    let bundle = directory.path().join("synthetic-ca.pem");
    std::fs::write(&bundle, certificate.pem()).unwrap();
    let issuer = rcgen::Issuer::from_params(&params, &key);
    let hub = ca_identity("spiffe://realm-one/host/hub/user/owner", &bundle, &issuer);
    let leaf = ca_identity("spiffe://realm-one/ns/leaves/sa/leaf", &bundle, &issuer);
    let collector = ca_identity(
        "spiffe://realm-one/host/collector/user/owner",
        &bundle,
        &issuer,
    );
    let f = RelayFixture::with_identities(hub, leaf, collector).await;
    (directory, f)
}
#[tokio::test]
async fn literal_ca_uri_routes_export_and_same_node_foreign_authority_refuses() {
    let (_directory, f) = uri_fixture().await;
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    for kind in ["events", "snapshot"] {
        let (status, body) = f
            .request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri(kind)),
                vec![],
                &[],
            )
            .await;
        assert_eq!(status, 200, "real CA/URI reverse {kind}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["node"],
            "leaf.leaves"
        );
    }
    drop(worker);
    reload(&f.state, |c| {
        c["reverse_observe"]["routes"][0]["leaf"] = json!("spiffe://realm-two/ns/leaves/sa/leaf")
    });
    assert_eq!(
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[]
        )
        .await
        .0,
        403,
        "same-derived-node foreign authority cannot substitute configured leaf"
    );
}

#[tokio::test]
async fn refusal_budget_survives_worker_restart_and_full_lane_keeps_controls_progressing() {
    let f = Arc::new(RelayFixture::new().await);
    let identities = collectors(&f, 9);
    let occupied = xmsg::observe_relay::test_hooks::occupy_reads(&f.leaf_state, 8);
    let metrics = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    metrics.before_post.arm(8);
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let mut callers = Vec::new();
    for (index, identity) in identities.iter().take(8).enumerate() {
        let f = f.clone();
        let identity = identity.clone();
        callers.push(tokio::spawn(async move {
            f.request(
                &identity,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        }));
        tokio::time::timeout(
            Duration::from_secs(2),
            metrics.before_post.wait_for(index + 1),
        )
        .await
        .expect("empty refusal reached pre-POST barrier");
    }
    use std::sync::atomic::Ordering::Relaxed;
    assert_eq!(
        metrics.refusal_active.load(Relaxed),
        8,
        "eight empty refusal tasks occupy the per-node lane"
    );
    wait_for_control_poll(&f.state).await;
    let (list, attachment) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            xmsg::fed::list_peer(&f.state, &f.leaf.node),
            xmsg::fed::fetch_attachment_chunk(
                &f.state,
                &f.leaf.node,
                "missing-synthetic-item",
                0,
                0,
                16
            )
        )
    })
    .await
    .expect("full stalled refusal lane leaves both ordinary controls progressing");
    assert_eq!(list.1.status, "ok");
    assert!(matches!(
        attachment,
        Err(xmsg::error::AppError::NotFoundDetail(_))
    ));
    xmsg::fed::queue_leaf_mailbox_message(
        &f.state,
        &f.leaf.node,
        "demo",
        &xmsg::fed::FedEnvelope {
            v: 2,
            id: "ordinary-positive".into(),
            origin: xmsg::storage::Origin::service("source", &f.hub.node),
            to: xmsg::fed::FedTarget {
                selection: None,
                expires_at: None,
                r#ref: "demo".into(),
            },
            body: "ordinary-positive-body".into(),
            thread_id: "ordinary-positive".into(),
            created_at: xmsg::storage::now_epoch_secs(),
            forwarded: None,
            attachments: vec![],
        },
        &format!("source@{}", f.hub.node),
    )
    .unwrap();
    let ordinary = f
        .request(
            &f.leaf,
            "GET",
            "/fed/v2/inbox?wait=0&control=false",
            vec![],
            &[],
        )
        .await;
    assert_eq!(ordinary.0, 200);
    let ordinary: Value = serde_json::from_slice(&ordinary.1).unwrap();
    assert_eq!(ordinary["kind"], "message");
    assert_eq!(
        ordinary["body"], "ordinary-positive-body",
        "ordinary delivery progresses with all refusal tasks stalled"
    );
    assert_eq!(
        f.request(
            &f.leaf,
            "POST",
            "/fed/v2/inbox/ordinary-positive/ack",
            vec![],
            &[]
        )
        .await
        .0,
        200,
        "ordinary ACK progresses outside observation lane"
    );
    drop(worker);
    for caller in callers {
        caller.abort();
        let _ = caller.await;
    }
    wait_pending(&f.state, 0).await;
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let last = {
        let f = f.clone();
        let identity = identities[8].clone();
        tokio::spawn(async move {
            f.request(
                &identity,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.controls_received.load(Relaxed) < 9 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        metrics.refusal_spawned.load(Relaxed),
        8,
        "worker restart cannot create a ninth refusal task before the original eight finish"
    );
    assert_eq!(
        metrics.refusal_peak.load(Relaxed),
        8,
        "per-node refusal bound applies across worker generations"
    );
    metrics.before_post.release();
    drop(occupied);
    assert_eq!(last.await.unwrap().0,503,"full refusal lane gives truthful hub deadline, never fabricated Busy delivery or empty success");
    wait_pending(&f.state, 0).await;
}

#[tokio::test]
async fn control_scheduler_is_fair_with_observe_backlog_and_preserves_query_bindings() {
    let f = Arc::new(RelayFixture::new().await);
    // The hub asks only a leaf that is polling it: the leaf polls once, with nothing queued.
    let (status, _) = f
        .request(
            &f.leaf,
            "GET",
            "/fed/v2/inbox?control=true&wait=0&observe_relay=1",
            vec![],
            &[],
        )
        .await;
    assert_eq!(status, 200);
    let identities = collectors(&f, 3);
    let mut callers = Vec::new();
    for (index, identity) in identities.iter().enumerate() {
        let f = f.clone();
        let identity = identity.clone();
        callers.push(tokio::spawn(async move {
            f.request(
                &identity,
                "GET",
                &format!("{}?v=2&limit={}", f.uri("events"), index + 1),
                vec![],
                &[],
            )
            .await
        }));
    }
    wait_pending(&f.state, 3).await;
    let list = xmsg::fed::list_peer(&f.state, &f.leaf.node);
    let attachment =
        xmsg::fed::fetch_attachment_chunk(&f.state, &f.leaf.node, "synthetic-file", 0, 0, 16);
    let manual = async {
        let mut first = Vec::new();
        let mut observes = 0;
        for index in 0..5 {
            let (status, body) = f
                .request(
                    &f.leaf,
                    "GET",
                    "/fed/v2/inbox?control=true&wait=1&observe_relay=1",
                    vec![],
                    &[],
                )
                .await;
            assert_eq!(status, 200);
            let item: Value = serde_json::from_slice(&body).unwrap();
            let kind = item["kind"].as_str().unwrap();
            if index < 3 {
                first.push(kind.to_owned());
            }
            match kind {
                "observe" => {
                    observes += 1;
                    let request = &item["request"];
                    let collector = request["collector"].as_str().unwrap();
                    let index = identities
                        .iter()
                        .position(|i| i.full() == collector)
                        .unwrap();
                    assert_eq!(
                        request["query"],
                        format!("v=2&limit={}", index + 1),
                        "each actual collector retains its bound query and route"
                    );
                    let body = String::from_utf8(future_page())
                        .unwrap()
                        .replace("LEAF_NODE", &f.leaf.node)
                        .into_bytes();
                    assert_eq!(submit(&f, request, body).await.0, 200);
                }
                "list" => {
                    assert_eq!(
                        f.request(
                            &f.leaf,
                            "POST",
                            &format!("/fed/v2/list/{}", item["query"].as_str().unwrap()),
                            br#"{"status":"ok","entries":[]}"#.to_vec(),
                            &[("content-type", "application/json")]
                        )
                        .await
                        .0,
                        200
                    );
                }
                "attachment" => {
                    assert_eq!(
                        f.request(
                            &f.leaf,
                            "POST",
                            &format!("/fed/v2/attachment/{}", item["query"].as_str().unwrap()),
                            b"abc".to_vec(),
                            &[("content-type", "application/octet-stream")]
                        )
                        .await
                        .0,
                        200
                    );
                }
                _ => panic!("unexpected consuming control variant"),
            }
        }
        first.sort();
        assert_eq!(
            first,
            vec!["attachment", "list", "observe"],
            "all existing control classes progress within three dispatches despite observe backlog"
        );
        assert_eq!(observes, 3);
    };
    let (list, attachment, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(list, attachment, manual)
    })
    .await
    .unwrap();
    assert_eq!(list.1.status, "ok");
    assert_eq!(attachment.unwrap(), b"abc");
    for caller in callers {
        assert_eq!(caller.await.unwrap().0, 200);
    }
}

struct ChunkBody(tokio::sync::mpsc::Receiver<Bytes>);
impl hyper::body::Body for ChunkBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(context)
            .map(|chunk| chunk.map(|chunk| Ok(hyper::body::Frame::data(chunk))))
    }
}
fn streamed_answer(
    f: Arc<RelayFixture>,
    request: Value,
    receiver: tokio::sync::mpsc::Receiver<Bytes>,
) -> tokio::task::JoinHandle<(u16, Vec<u8>)> {
    tokio::spawn(async move {
        let connector =
            xmsg::fed::make_tls_connector(&f.leaf.cert, &f.leaf.key, &f.hub.pin).unwrap();
        let tcp = tokio::net::TcpStream::connect(f.address).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        let _connection = AbortTask(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let response = sender
            .send_request(
                hyper::Request::post(format!(
                    "/fed/v2/observe/relay/answer/{}",
                    request["id"].as_str().unwrap()
                ))
                .header("host", "localhost")
                .header("xmsg-observe-kind", request["read"].as_str().unwrap())
                .header("xmsg-observe-status", "ok")
                .body(ChunkBody(receiver))
                .unwrap(),
            )
            .await
            .unwrap();
        (
            response.status().as_u16(),
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    })
}
async fn wait_reservations(fs: &Arc<FedState>, expected: (usize, usize)) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while xmsg::observe_relay::test_hooks::reservations(fs) != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bounded reader resource occupancy reached expected state");
}
async fn fresh_snapshot(f: &Arc<RelayFixture>) -> Vec<u8> {
    let caller = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        })
    };
    let request = control(f).await;
    let expected = empty_snapshot(f);
    assert_eq!(
        submit(f, &request, expected.clone()).await.0,
        200,
        "fresh expected-leaf answer succeeds"
    );
    let (status, body) = caller.await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, expected, "fresh caller receives its exact DTO");
    wait_reservations(&f.state, (0, 0)).await;
    body
}

#[tokio::test]
async fn actual_streamed_answer_obeys_deadline_after_its_first_chunk() {
    for late in [false, true] {
        let f = Arc::new(RelayFixture::new().await);
        let before = f.state.db.lock().unwrap().total_changes();
        let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
        gates.after_answer_chunk.arm(1);
        let caller = {
            let f = f.clone();
            tokio::spawn(async move {
                f.request(
                    &f.collector,
                    "GET",
                    &format!("{}?v=2", f.uri("snapshot")),
                    vec![],
                    &[],
                )
                .await
            })
        };
        let request = control(&f).await;
        let body = empty_snapshot(&f);
        let middle = body.len() / 2;
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        let answer = streamed_answer(f.clone(), request, receiver);
        sender
            .send(Bytes::copy_from_slice(&body[..middle]))
            .await
            .unwrap();
        gates.after_answer_chunk.wait_for(1).await;
        assert_eq!(
            xmsg::observe_relay::test_hooks::reservations(&f.state),
            (1, 512 * 1024),
            "first streamed chunk holds original bounded reservations"
        );
        assert_eq!(
            gates
                .max_buffered_answer
                .load(std::sync::atomic::Ordering::Relaxed),
            middle,
            "actual partial DTO reached the production reader"
        );
        if late {
            gates
                .clock_offset_ms
                .store(5001, std::sync::atomic::Ordering::Relaxed);
        }
        gates.after_answer_chunk.release();
        sender
            .send(Bytes::copy_from_slice(&body[middle..]))
            .await
            .unwrap();
        drop(sender);
        let answer = answer.await.unwrap();
        let response = caller.await.unwrap();
        if late {
            assert_eq!(
                answer.0, 400,
                "completed late stream is refused at the answer hop"
            );
            assert_eq!(response.0, 400, "late DTO never satisfies collector");
        } else {
            assert_eq!(answer.0, 200, "on-time neighboring stream succeeds");
            assert_eq!(response, (200, body), "on-time raw DTO remains unchanged");
        }
        assert_eq!(
            f.state.db.lock().unwrap().total_changes(),
            before,
            "late/on-time streaming never writes bus primary"
        );
        wait_pending(&f.state, 0).await;
        wait_reservations(&f.state, (0, 0)).await;
        gates
            .clock_offset_ms
            .store(0, std::sync::atomic::Ordering::Relaxed);
        fresh_snapshot(&f).await;
    }
}

#[tokio::test]
async fn stalled_partial_answer_terminates_at_original_five_second_deadline() {
    let f = Arc::new(RelayFixture::new().await);
    fresh_snapshot(&f).await;
    let before = f.state.db.lock().unwrap().total_changes();
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates
        .max_buffered_answer
        .store(0, std::sync::atomic::Ordering::Relaxed);
    gates.after_answer_chunk.arm(1);
    let caller = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        })
    };
    let request = control(&f).await;
    let body = empty_snapshot(&f);
    let middle = body.len() / 2;
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    let wire_answer = streamed_answer(f.clone(), request, receiver);
    let (wire_ready, wire_observed) = tokio::sync::oneshot::channel();
    let (response_release, response_wait) = tokio::sync::oneshot::channel();
    let answer = tokio::spawn(async move {
        let response = wire_answer.await.unwrap();
        let _ = wire_ready.send(());
        let _ = response_wait.await;
        response
    });
    sender
        .send(Bytes::copy_from_slice(&body[..middle]))
        .await
        .unwrap();
    gates.after_answer_chunk.wait_for(1).await;
    assert_eq!(
        xmsg::observe_relay::test_hooks::reservations(&f.state),
        (1, 512 * 1024),
        "stalled partial reader owns its original slot and buffers"
    );
    tokio::time::pause();
    gates.after_answer_chunk.release();
    tokio::time::sleep(Duration::from_millis(4900)).await;
    assert_eq!(
        xmsg::observe_relay::test_hooks::reservations(&f.state),
        (1, 512 * 1024),
        "stalled partial reader must still hold its original slot shortly before the 5s deadline"
    );
    tokio::time::timeout(Duration::from_millis(2100), async {
        while xmsg::observe_relay::test_hooks::reservations(&f.state) != (0, 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("production read deadline releases original slot and buffers without producer EOF or client abort");
    assert_eq!(
        xmsg::observe_relay::test_hooks::pending(&f.state),
        0,
        "expired stalled answer leaves no pending waiter"
    );
    assert_eq!(
        gates
            .max_buffered_answer
            .load(std::sync::atomic::Ordering::Relaxed),
        middle,
        "producer supplied exactly one partial DTO chunk"
    );
    assert_eq!(
        gates
            .clock_offset_ms
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "deadline uses the production Tokio timer without an injected state-clock offset"
    );
    assert!(
        !answer.is_finished(),
        "server deadline does not depend on delayed client response completion"
    );
    tokio::time::resume();
    wire_observed.await.unwrap();
    assert!(!answer.is_finished(),"forced response-delay control keeps the old client-readiness predicate false after server cleanup");
    println!("FORCED_RESPONSE_DELAY server_slots=0 server_bytes=0 pending=0 wire_ready=true client_wrapper_ready=false");
    let _ = response_release.send(());
    let answer = answer.await.unwrap();
    assert_ne!(answer.0, 200, "partial stalled answer never succeeds");
    drop(sender);
    let response = caller.await.unwrap();
    assert_ne!(
        response.0, 200,
        "collector receives a fixed refusal, never a partial success"
    );
    assert_eq!(
        f.state.db.lock().unwrap().total_changes(),
        before,
        "stalled read never mutates bus primary"
    );
}

#[tokio::test]
async fn cancellation_during_answer_read_retains_reservations_until_stream_drops() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.after_answer_chunk.arm(1);
    let caller = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        })
    };
    let request = control(&f).await;
    let body = empty_snapshot(&f);
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    let answer = streamed_answer(f.clone(), request.clone(), receiver);
    sender
        .send(Bytes::copy_from_slice(&body[..body.len() / 2]))
        .await
        .unwrap();
    gates.after_answer_chunk.wait_for(1).await;
    let cleanup_before = gates
        .waiter_cleanup_attempts
        .load(std::sync::atomic::Ordering::Acquire);
    caller.abort();
    let _ = caller.await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while gates
            .waiter_cleanup_attempts
            .load(std::sync::atomic::Ordering::Acquire)
            == cleanup_before
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("real waiter cleanup attempt was not acknowledged");
    assert_eq!(
        xmsg::observe_relay::test_hooks::pending(&f.state),
        0,
        "cancelled collector cleanup must remove its pending waiter"
    );
    assert_eq!(
        xmsg::observe_relay::test_hooks::reservations(&f.state),
        (1, 512 * 1024),
        "cancelled collector cannot release resources still owned by its live answer read"
    );
    gates.after_answer_chunk.release();
    answer.abort();
    let _ = answer.await;
    drop(sender);
    wait_reservations(&f.state, (0, 0)).await;
    assert_eq!(
        submit(&f, &request, body).await.0,
        400,
        "cancelled id remains dead after answer stream drops"
    );
    fresh_snapshot(&f).await;
}

#[tokio::test]
async fn old_answer_after_worker_restart_cannot_satisfy_fresh_waiter() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    gates.before_post.arm(2);
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let caller = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("events")),
                vec![],
                &[],
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), gates.before_post.wait_for(1))
        .await
        .unwrap();
    let old =
        serde_json::to_value(gates.received_control.lock().unwrap().clone().unwrap()).unwrap();
    caller.abort();
    let _ = caller.await;
    wait_pending(&f.state, 0).await;
    wait_reservations(&f.state, (0, 0)).await;
    tokio::time::timeout(Duration::from_secs(2), worker.stop())
        .await
        .unwrap();
    f._observer.publish(vec![xmsg::observe::Observation {
        kind: "message_recorded".into(),
        from: Some(format!("sender@{}", f.leaf.node)),
        to: Some(format!("receiver@{}", f.leaf.node)),
        message_id: Some("after-worker-restart".into()),
        body_availability: "not_recorded".into(),
        ..Default::default()
    }]);
    assert!(f._observer.flush_for_test(Duration::from_secs(3)));
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let fresh = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("events")),
                vec![],
                &[],
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), gates.before_post.wait_for(2))
        .await
        .unwrap();
    let current =
        serde_json::to_value(gates.received_control.lock().unwrap().clone().unwrap()).unwrap();
    assert_ne!(
        current["id"], old["id"],
        "fresh waiter gets a fresh opaque id"
    );
    assert_eq!(
        submit(
            &f,
            &old,
            String::from_utf8(future_page())
                .unwrap()
                .replace("LEAF_NODE", &f.leaf.node)
                .into_bytes()
        )
        .await
        .0,
        400,
        "old answer after worker/waiter restart is unsolicited"
    );
    assert!(
        !fresh.is_finished(),
        "old id cannot satisfy the fresh collector waiter"
    );
    assert_eq!(
        xmsg::observe_relay::test_hooks::pending(&f.state),
        1,
        "fresh waiter remains live after old answer refusal"
    );
    gates.before_post.release();
    let (status, body) = fresh.await.unwrap();
    assert_eq!(
        status, 200,
        "fresh production worker still completes its own bound answer"
    );
    let page: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["message_id"] == "after-worker-restart"),
        "fresh caller receives new projection rather than the old worker's already-prepared bytes"
    );
    wait_pending(&f.state, 0).await;
    wait_reservations(&f.state, (0, 0)).await;
}

#[tokio::test]
async fn leaf_default_off_refuses_current_direct_admission_before_any_metadata_read() {
    for enabled in [false, true] {
        let f = Arc::new(RelayFixture::new().await);
        reload(&f.leaf_state, |config| {
            config["reverse_observe"]["leaf_enabled"] = json!(enabled)
        });
        let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
        assert_eq!(
            reads
                .snapshot_candidates
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let caller = {
            let f = f.clone();
            tokio::spawn(async move {
                f.request(
                    &f.collector,
                    "GET",
                    &format!("{}?v=2", f.uri("snapshot")),
                    vec![],
                    &[],
                )
                .await
            })
        };
        let request = control(&f).await;
        xmsg::observe_relay::test_hooks::deliver_control(
            &f.leaf_state,
            &f.hub.node,
            &f.hub.cert,
            "127.0.0.1".parse().unwrap(),
            serde_json::from_value(request).unwrap(),
        )
        .await;
        let (status, _) = caller.await.unwrap();
        assert_eq!(status,if enabled {200} else {403},"current-snapshot leaf enable guard is independent of poll capability and generation enabled={enabled}");
        let candidates = reads
            .snapshot_candidates
            .load(std::sync::atomic::Ordering::Relaxed);
        if enabled {
            assert!(
                candidates > 0,
                "enabled neighbor actually invokes production metadata projection"
            );
        } else {
            assert_eq!(
                candidates, 0,
                "disabled leaf never reads metadata before refusing"
            );
        }
        wait_pending(&f.state, 0).await;
        wait_reservations(&f.state, (0, 0)).await;
    }
}

fn policy_control(f: &RelayFixture) -> xmsg::observe_relay::Control {
    xmsg::observe_relay::Control {
        id: "policy-probe".into(),
        hub: f.hub.full(),
        leaf: f.leaf.full(),
        collector: f.collector.full(),
        collector_spki: None,
        read: xmsg::observe_relay::Kind::Snapshot,
        query: "v=2".into(),
        remaining_ms: 5000,
    }
}
#[tokio::test]
async fn leaf_request_label_opt_in_is_applied_before_any_hub_filter() {
    let f = RelayFixture::new().await;
    reload(&f.leaf_state, |config| {
        config["peers"][&f.collector.node]["observe_labels"] = json!(true)
    });
    let mut control = policy_control(&f);
    for (query, labels) in [
        ("v=2", false),
        ("v=2&labels=false", false),
        ("v=2&labels=true", true),
    ] {
        control.query = query.into();
        let bytes = xmsg::observe_relay::test_hooks::project_control(
            &f.leaf_state,
            &f.hub.node,
            &f.hub.cert,
            "127.0.0.1".parse().unwrap(),
            &control,
        )
        .await
        .expect("matching production leaf projection succeeds");
        let dto: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            !dto["endpoints"].as_array().unwrap().is_empty(),
            "projection probe actually reads planted registration"
        );
        assert_eq!(String::from_utf8_lossy(&bytes).contains("PRIVATE_LABEL"),labels,"leaf request-label suppression is measured before a hub can reject or rewrite it query={query}");
    }
}
#[tokio::test]
async fn leaf_current_admission_binds_full_collector_hub_and_self_before_reads() {
    for case in [
        "foreign collector authority",
        "wrong attested hub",
        "wrong leaf self",
        "unknown collector",
    ] {
        let (_directory, f) = uri_fixture().await;
        let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
        let mut control = policy_control(&f);
        let ip = "127.0.0.1".parse().unwrap();
        assert_eq!(
            xmsg::observe_relay::test_hooks::admit_control(
                &f.leaf_state,
                &f.hub.node,
                &f.hub.cert,
                ip,
                &control
            ),
            200,
            "matching current-snapshot admission positive"
        );
        assert!(xmsg::observe_relay::test_hooks::project_control(
            &f.leaf_state,
            &f.hub.node,
            &f.hub.cert,
            ip,
            &control
        )
        .await
        .is_ok());
        assert!(
            reads
                .snapshot_candidates
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0,
            "matching projection proves metadata read counter"
        );
        reads
            .snapshot_candidates
            .store(0, std::sync::atomic::Ordering::Relaxed);
        reads
            .read_decisions
            .store(0, std::sync::atomic::Ordering::Relaxed);
        reads
            .read_admissions
            .store(0, std::sync::atomic::Ordering::Relaxed);
        match case {
            "foreign collector authority" => {
                control.collector = "spiffe://realm-two/host/collector/user/owner".into()
            }
            "wrong attested hub" => control.hub = "spiffe://realm-two/host/hub/user/owner".into(),
            "wrong leaf self" => control.leaf = "spiffe://realm-one/ns/leaves/sa/another".into(),
            _ => control.collector = "spiffe://realm-one/host/unconfigured/user/stranger".into(),
        }
        reload(&f.leaf_state, |config| {
            config["reverse_observe"]["routes"] =
                json!([{"hub":control.hub,"leaf":control.leaf,"collector":control.collector}])
        });
        assert_eq!(
            xmsg::observe_relay::test_hooks::admit_control(
                &f.leaf_state,
                &f.hub.node,
                &f.hub.cert,
                ip,
                &control
            ),
            403,
            "current valid route/grant must not erase {case} binding"
        );
        assert_eq!(
            reads
                .read_decisions
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "refused {case} never reserves a production read"
        );
        assert_eq!(
            reads
                .snapshot_candidates
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "refused {case} reads no metadata"
        );
    }
}
async fn hub_forward_generation_change(change: impl FnOnce(&RelayFixture, &mut Value)) {
    let f = RelayFixture::new().await;
    reload(&f.state, |config| {
        config["peers"][&f.collector.node]["observe_labels"] = json!(true)
    });
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_forward.arm(1);
    let caller = async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
    };
    let narrow = async {
        let request = control(&f).await;
        assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
        gates.before_forward.wait_for(1).await;
        reload(&f.state, |config| change(&f, config));
        gates.before_forward.release();
    };
    let (response, ()) = tokio::join!(caller, narrow);
    assert_eq!(response.0,403,"original generation must invalidate prepared response even when fresh grant and empty DTO would permit it");
}
#[tokio::test]
async fn hub_route_removal_before_forward_is_enforced_by_original_generation() {
    hub_forward_generation_change(|_, config| config["reverse_observe"]["routes"] = json!([]))
        .await;
}
#[tokio::test]
async fn hub_labels_only_change_with_unlabeled_request_invalidates_original_generation() {
    hub_forward_generation_change(|f, config| {
        config["peers"][&f.collector.node]["observe_labels"] = json!(false)
    })
    .await;
}
#[tokio::test]
async fn authorized_collector_with_spoofed_origin_still_attests_actual_tls_identity() {
    let f = Arc::new(RelayFixture::new().await);
    let identities = collectors(&f, 2);
    let spoof = identities[1].full();
    for headers in [vec![], vec![("xmsg-origin", spoof.as_str())]] {
        let leaf_state = f.clone();
        let expected = identities[0].full();
        let other = spoof.clone();
        let leaf = tokio::spawn(async move {
            let request = control(&leaf_state).await;
            assert_eq!(
                request["collector"], expected,
                "origin header cannot substitute another valid authorized identity"
            );
            assert_ne!(request["collector"], other);
            assert_eq!(
                submit(&leaf_state, &request, empty_snapshot(&leaf_state))
                    .await
                    .0,
                200
            );
        });
        let response = f
            .request(
                &identities[0],
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &headers,
            )
            .await;
        if response.0 != 200 {
            leaf.abort();
        }
        assert_eq!(
            response.0, 200,
            "spoofed origin must not falsely refuse an actual authorized collector"
        );
        leaf.await.unwrap();
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_pair_race_refuses_duplicate_with_global_slots_available() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_admission.arm(2);
    let mut callers = Vec::new();
    for _ in 0..2 {
        let f = f.clone();
        callers.push(tokio::spawn(async move {
            f.request(
                &f.collector,
                "GET",
                &format!("{}?v=2", f.uri("snapshot")),
                vec![],
                &[],
            )
            .await
        }));
    }
    gates.before_admission.wait_for(2).await;
    gates.before_admission.release();
    let mut right = callers.pop().unwrap();
    let mut left = callers.pop().unwrap();
    let (response, waiting) = tokio::select! {response=&mut left=>(response.unwrap(),right),response=&mut right=>(response.unwrap(),left)};
    assert_eq!(
        response.0, 429,
        "same-pair duplicate refuses independently of the global eight-slot cap"
    );
    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 1);
    assert_eq!(
        xmsg::observe_relay::test_hooks::reservations(&f.state),
        (1, 512 * 1024),
        "seven global slots remain available after pair refusal"
    );
    let request = control(&f).await;
    assert_eq!(submit(&f, &request, empty_snapshot(&f)).await.0, 200);
    assert_eq!(
        waiting.await.unwrap().0,
        200,
        "sole admitted pair still progresses"
    );
}

async fn persistent_caller(
    f: &RelayFixture,
    caller: &Identity,
) -> (
    hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    AbortTask,
) {
    let connector = xmsg::fed::make_tls_connector(&caller.cert, &caller.key, &f.hub.pin).unwrap();
    let tcp = tokio::net::TcpStream::connect(f.address).await.unwrap();
    let tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    (
        sender,
        AbortTask(tokio::spawn(async move {
            let _ = connection.await;
        })),
    )
}

async fn persistent_request(
    sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    uri: &str,
) -> (u16, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(12), async {
        let response = sender
            .send_request(
                hyper::Request::get(uri)
                    .header("host", "localhost")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        (
            response.status().as_u16(),
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    })
    .await
    .expect("bounded persistent request")
}

#[tokio::test]
async fn deny_reload_refuses_request_two_on_the_same_pinned_connection() {
    let f = RelayFixture::new().await;
    let (mut sender, _driver) = persistent_caller(&f, &f.leaf).await;
    assert_eq!(
        persistent_request(&mut sender, "/fed/v2/inbox?wait=0")
            .await
            .0,
        200
    );
    reload(&f.state, |config| {
        config["deny"] = json!({"spkis":[f.leaf.pin]})
    });
    let response = persistent_request(&mut sender, "/fed/v2/inbox?wait=0").await;
    assert_eq!(
        response.0, 403,
        "keep-alive request two must use current global deny"
    );
    assert!(String::from_utf8_lossy(&response.1).contains("denied"));
}

#[tokio::test]
async fn deny_reload_withholds_a_poll_already_parked_after_admission() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_dispatch.arm(1);
    let poll = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(&f.leaf, "GET", "/fed/v2/inbox?wait=10", vec![], &[])
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), gates.before_dispatch.wait_for(1))
        .await
        .expect("poll subscribed before deny");
    reload(&f.state, |config| {
        config["deny"] = json!({"spkis":[f.leaf.pin]})
    });
    f.state.notify_tx.send(f.leaf.node.clone()).unwrap();
    gates.before_dispatch.release();
    let response = poll.await.unwrap();
    assert_eq!(
        response.0, 403,
        "a request admitted before deny must not publish its parked answer"
    );
    assert!(String::from_utf8_lossy(&response.1).contains("denied"));
}

#[tokio::test]
async fn deny_mid_upload_refuses_the_next_frame_before_buffering_or_progress() {
    for denied in [false, true] {
        let f = Arc::new(RelayFixture::new().await);
        let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
        gates.after_answer_chunk.arm(1);
        let caller = {
            let f = f.clone();
            tokio::spawn(async move {
                f.request(
                    &f.collector,
                    "GET",
                    &format!("{}?v=2", f.uri("snapshot")),
                    vec![],
                    &[],
                )
                .await
            })
        };
        let request = control(&f).await;
        let body = empty_snapshot(&f);
        let middle = body.len() / 2;
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        let answer = streamed_answer(f.clone(), request, receiver);
        sender
            .send(Bytes::copy_from_slice(&body[..middle]))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), gates.after_answer_chunk.wait_for(1))
            .await
            .expect("first frame actually appended");
        assert_eq!(
            gates
                .max_buffered_answer
                .load(std::sync::atomic::Ordering::Relaxed),
            middle
        );
        if denied {
            reload(&f.state, |config| {
                config["deny"] = json!({"spkis":[f.leaf.pin]})
            });
        }
        sender
            .send(Bytes::copy_from_slice(&body[middle..]))
            .await
            .unwrap();
        drop(sender);
        gates.after_answer_chunk.release();
        let answer = answer.await.unwrap();
        let response = caller.await.unwrap();
        if denied {
            assert_eq!(
                gates
                    .max_buffered_answer
                    .load(std::sync::atomic::Ordering::Relaxed),
                middle,
                "denied post-await frame must not append or advance the progress witness"
            );
            assert_ne!(answer.0, 200);
            assert_ne!(response.0, 200, "denied uploaded answer is withheld");
        } else {
            assert_eq!(answer.0, 200);
            assert_eq!(response, (200, body));
        }
    }
}

#[tokio::test]
async fn connector_uses_one_current_entry_for_stale_caller_trust_and_mode() {
    let f = RelayFixture::new().await;
    let mut stale = f
        .leaf_state
        .current_peers()
        .get(&f.hub.node)
        .unwrap()
        .clone();
    stale.pin = None;
    stale.ca = Some("obsolete-ca.pem".into());
    let connector = xmsg::fed::make_tls_connector_for_peer(&f.leaf_state, &stale)
        .expect("current configured pin must replace stale caller CA trust");
    let tcp = tokio::net::TcpStream::connect(f.address).await.unwrap();
    let tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .expect("selected current verifier must authenticate the actual pinned server");
    let actual = tls.get_ref().1.peer_certificates().unwrap();
    assert_eq!(
        xmsg::fed::spki_sha256_from_der(actual[0].as_ref()).unwrap(),
        f.hub.pin
    );
}

#[tokio::test]
async fn expired_explicit_pin_still_authorizes_on_a_real_connection() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.not_after = time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let cert = params.self_signed(&key).unwrap().der().to_vec();
    let pin = xmsg::fed::spki_sha256_from_der(&cert).unwrap();
    let caller = Identity {
        node: xmsg::node::node_name_from_pin(&pin).unwrap(),
        cert,
        key: key.serialize_der(),
        pin,
        ca_identity: None,
    };
    let f = RelayFixture::with_nodes(Identity::new(), caller).await;
    assert_eq!(
        f.request(&f.leaf, "GET", "/fed/v2/inbox?wait=0", vec![], &[])
            .await
            .0,
        200,
        "explicit pin remains date-independent at both handshake and request checks"
    );
}

#[tokio::test]
async fn actual_ca_leaf_expiry_refuses_keepalive_and_parked_poll_publication() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let directory = tempfile::tempdir().unwrap();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let bundle = directory.path().join("ca.pem");
    std::fs::write(&bundle, ca_params.self_signed(&ca_key).unwrap().pem()).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let uri = "spiffe://realm-one/ns/leaves/sa/leaf";
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().unwrap())];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let deadline = time::OffsetDateTime::now_utc().unix_timestamp() + 8;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(deadline).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap().der().to_vec();
    let leaf = Identity {
        pin: xmsg::fed::spki_sha256_from_der(&cert).unwrap(),
        node: xmsg::node::node_name_from_uri(uri).unwrap(),
        cert,
        key: key.serialize_der(),
        ca_identity: Some((uri.into(), bundle.clone())),
    };
    let hub = ca_identity("spiffe://realm-one/host/hub/user/owner", &bundle, &issuer);
    let collector = ca_identity(
        "spiffe://realm-one/host/collector/user/owner",
        &bundle,
        &issuer,
    );
    let f = Arc::new(RelayFixture::with_identities(hub, leaf, collector).await);
    reload(&f.state, |config| {
        config["peers"]
            .as_object_mut()
            .unwrap()
            .remove(&f.leaf.node);
        config["hub"] = json!({
            "patterns":[{"pattern":uri,"ca":bundle}],
            "rules":[{"pattern":uri,"allow":["list"],"leaf":true}]
        });
    });
    let (mut persistent, _driver) = persistent_caller(&f, &f.leaf).await;
    assert_eq!(
        persistent_request(&mut persistent, "/fed/v2/inbox?wait=0")
            .await
            .0,
        200
    );
    let gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    gates.before_dispatch.arm(1);
    let poll = {
        let f = f.clone();
        tokio::spawn(async move {
            f.request(&f.leaf, "GET", "/fed/v2/inbox?wait=10", vec![], &[])
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), gates.before_dispatch.wait_for(1))
        .await
        .expect("actual admitted CA poll reached the causal barrier before expiry");
    let renewed = ca_identity(uri, &bundle, &issuer);
    let renewed_cert = rustls::pki_types::CertificateDer::from(renewed.cert.clone());
    f.state
        .current_peers()
        .resolve_incoming_peer(&renewed_cert, &[])
        .unwrap();
    assert_eq!(
        f.state
            .current_peers()
            .admitted_clients
            .read()
            .unwrap()
            .get(uri)
            .unwrap()
            .pin,
        renewed.pin,
        "new actual CA leaf replaced the hub cache before the old socket expired"
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while time::OffsetDateTime::now_utc().unix_timestamp() < deadline {
            if time::OffsetDateTime::now_utc().unix_timestamp() < deadline - 1 {
                assert_eq!(
                    persistent_request(&mut persistent, "/fed/v2/inbox?wait=0")
                        .await
                        .0,
                    200,
                    "same admitted socket remains active before its actual deadline"
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("real certificate notAfter elapsed");
    f.state.notify_tx.send(f.leaf.node.clone()).unwrap();
    gates.before_dispatch.release();
    let parked = poll.await.unwrap();
    assert_eq!(
        parked.0, 403,
        "CA poll crossing its actual leaf expiry must not publish"
    );
    assert!(String::from_utf8_lossy(&parked.1).contains("expired"));
    let second = persistent_request(&mut persistent, "/fed/v2/inbox?wait=0").await;
    assert_eq!(
        second.0, 403,
        "keepalive does not renew the old socket's actual expiry"
    );
    assert!(String::from_utf8_lossy(&second.1).contains("expired"));
}

#[tokio::test]
async fn outbound_denied_after_tls_cannot_send_the_request() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    gates.before_outbound_send.arm(1);
    let hub_gates = xmsg::observe_relay::test_hooks::controls(&f.state);
    let read = {
        let f = f.clone();
        tokio::spawn(
            async move { xmsg::fed::get_federated_inbox(&f.leaf_state, &f.hub.node, 0).await },
        )
    };
    tokio::time::timeout(
        Duration::from_secs(2),
        gates.before_outbound_send.wait_for(1),
    )
    .await
    .expect("outbound TLS finished before send");
    reload(&f.leaf_state, |config| {
        config["deny"] = json!({"spkis":[f.hub.pin]})
    });
    gates.before_outbound_send.release();
    let result = read.await.unwrap();
    assert!(
        result.is_err(),
        "denied server must not receive the outbound request after TLS"
    );
    assert_eq!(
        hub_gates
            .custody_polls
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "pre-send refusal must precede the actual server request effect"
    );
}

#[tokio::test]
async fn outbound_denied_after_headers_cannot_publish_or_parse_response_body() {
    let f = Arc::new(RelayFixture::new().await);
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    gates.after_outbound_headers.arm(1);
    let read = {
        let f = f.clone();
        tokio::spawn(
            async move { xmsg::fed::get_federated_inbox(&f.leaf_state, &f.hub.node, 0).await },
        )
    };
    tokio::time::timeout(
        Duration::from_secs(2),
        gates.after_outbound_headers.wait_for(1),
    )
    .await
    .expect("actual authenticated HTTP response headers reached client");
    reload(&f.leaf_state, |config| {
        config["deny"] = json!({"spkis":[f.hub.pin]})
    });
    gates.after_outbound_headers.release();
    let result = read.await.unwrap();
    assert!(
        result.is_err(),
        "denied post-header bytes must not parse as a successful inbox result"
    );
}

#[tokio::test]
async fn header_only_list_answer_rechecks_deny_after_server_headers_arrive() {
    for denied in [false, true] {
        let f = Arc::new(RelayFixture::new().await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        reload(&f.leaf_state, |config| {
            config["peers"][&f.hub.node]["address"] = json!(address.to_string())
        });
        let acceptor = xmsg::fed::make_tls_acceptor(
            &f.state.cert_chain(),
            &f.state.key_der(),
            f.state.current_peers(),
        )
        .unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let seen_tx = Arc::new(Mutex::new(Some(seen_tx)));
        let release = Arc::new(tokio::sync::Notify::new());
        let server_release = release.clone();
        let _server = AbortTask(tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
                    let seen_tx = seen_tx.clone();
                    let release = server_release.clone();
                    async move {
                        assert_eq!(request.uri().path(), "/fed/v2/list/header-check");
                        seen_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                        release.notified().await;
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::new(),
                        )))
                    }
                },
            );
            hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                .await
                .unwrap();
        }));
        let controls = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
        let answer = {
            let f = f.clone();
            tokio::spawn(async move {
                xmsg::fed::answer_list_query(&f.leaf_state, &f.hub.node, "header-check", true).await
            })
        };
        tokio::time::timeout(Duration::from_secs(2), seen_rx)
            .await
            .expect("real header-only POST reached server before reload")
            .unwrap();
        if denied {
            reload(&f.leaf_state, |config| {
                config["deny"] = json!({"spkis":[f.hub.pin]})
            });
        }
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), answer)
            .await
            .expect("server released actual response headers")
            .unwrap();
        assert_eq!(
            controls
                .list_answer_successes
                .load(std::sync::atomic::Ordering::Relaxed),
            usize::from(!denied),
            "denied header-only response must not mark the list answer successful"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_hub_relay_requires_observe_transcript_on_both_hub_and_leaf() {
    let f = RelayFixture::new().await;
    {
        let db = f.leaf_state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('relay-msg',?1,'receiver','sender',1,'queued')",
            [xmsg::storage::now_epoch_secs()],
        )
        .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "relay-msg",
            "sender",
            "RELAY_REPLY_SECRET",
            Some("stored"),
            None,
        )
        .unwrap();
    }

    // 1. Leaf has observe_transcript: true, hub has observe_transcript: false -> hub refuses (403).
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let uri = format!("{}?v=2&message_id=relay-msg", f.uri("reply"));
    let (status_off, _) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status_off, 403,
        "hub must refuse relayed reply when hub's observe_transcript is false"
    );

    // 2. Hub enables observe_transcript: true -> 200 and returns the reply.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status_on, body_on) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(status_on, 200, "{}", String::from_utf8_lossy(&body_on));
    let parsed: Value = serde_json::from_slice(&body_on).unwrap();
    assert_eq!(parsed["replies"][0]["text"], "RELAY_REPLY_SECRET");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_hub_relay_targets_checks_both_original_message_endpoints() {
    let f = RelayFixture::new().await;
    {
        let db = f.leaf_state.db.lock().unwrap();
        let labeled_from = format!("alice · sender@{}", f.leaf.node);
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('relay-tgt-msg',?1,'receiver',?2,1,'queued')",
            rusqlite::params![xmsg::storage::now_epoch_secs(), labeled_from],
        )
        .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "relay-tgt-msg",
            "sender",
            "RELAY_TARGETS_SECRET",
            Some("stored"),
            None,
        )
        .unwrap();
    }
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    // Hub narrows targets to ["sender"], hiding "receiver" (the original message's session_id).
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
        c["peers"][&f.collector.node]["targets"] = json!(["sender"]);
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let uri = format!("{}?v=2&message_id=relay-tgt-msg", f.uri("reply"));
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status, 403,
        "hub validate_dto must refuse reply when original message endpoint is outside hub targets: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(!String::from_utf8_lossy(&body).contains("RELAY_TARGETS_SECRET"));

    // Positive hub-targets case: when hub targets include BOTH endpoints, the reply passes.
    drop(_worker);
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["sender", "receiver"]);
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status,
        200,
        "hub validate_dto must allow reply when both endpoints are in hub targets: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(String::from_utf8_lossy(&body).contains("RELAY_TARGETS_SECRET"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_hub_relay_honours_after_cursor() {
    let f = RelayFixture::new().await;
    {
        let db = f.leaf_state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('probe-after-msg',?1,'receiver','sender',1,'queued')",
            rusqlite::params![xmsg::storage::now_epoch_secs()],
        )
        .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "probe-after-msg",
            "sender",
            "PROBE_AFTER_SECRET",
            Some("stored"),
            None,
        )
        .unwrap();
    }
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    // positive control: no cursor returns the reply
    let uri0 = format!("{}?v=2&message_id=probe-after-msg", f.uri("reply"));
    let (s0, b0) = f.request(&f.collector, "GET", &uri0, vec![], &[]).await;
    assert_eq!(s0, 200);
    assert!(String::from_utf8_lossy(&b0).contains("PROBE_AFTER_SECRET"));
    // arm under test: a cursor past every seq must return no replies
    let uri1 = format!(
        "{}?v=2&message_id=probe-after-msg&after=999999",
        f.uri("reply")
    );
    let (s1, b1) = f.request(&f.collector, "GET", &uri1, vec![], &[]).await;
    assert_eq!(s1, 200);
    assert!(
        !String::from_utf8_lossy(&b1).contains("PROBE_AFTER_SECRET"),
        "relay ignored the after cursor"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u6_relay_requires_both_opt_ins_and_resets_the_cursor_after_hub_reload() {
    use harness_transcript_fixture::{SESSION, TEXT};
    let fixture =
        RelayFixture::with_transcript(Identity::new(), Identity::new(), Identity::new(), true)
            .await;
    let path = fixture.uri("harness-transcript");
    let request = |page: Value| {
        fixture.request(
            &fixture.collector,
            "POST",
            &path,
            page.to_string().into_bytes(),
            &[("content-type", "application/json")],
        )
    };
    let scope = "0".repeat(32);
    let first = json!({"session": SESSION, "scope": scope, "page": 1});
    assert_eq!(request(first.clone()).await.0, 403);
    reload(&fixture.state, |config| {
        config["peers"][&fixture.collector.node]["observe_transcript"] = json!(true);
    });
    let worker = xmsg::observe_relay::test_hooks::start_worker(
        fixture.leaf_state.clone(),
        fixture.hub.node.clone(),
    );
    assert_eq!(request(first.clone()).await.0, 403);
    worker.stop().await;
    reload(&fixture.leaf_state, |config| {
        config["peers"][&fixture.collector.node]["observe_transcript"] = json!(true);
    });
    let worker = xmsg::observe_relay::test_hooks::start_worker(
        fixture.leaf_state.clone(),
        fixture.hub.node.clone(),
    );
    let (status, bytes) = request(first).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let page: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["events"][0]["content"]["text"], TEXT);
    let next =
        json!({"session": SESSION, "scope": scope, "page": 2, "cursor": page["next_cursor"]});
    let tail = json!({"session": SESSION, "scope": scope, "page": 1, "tail_v1": true});
    let (status, bytes) = request(tail).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let page: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["newest_first"], true);
    assert_eq!(page["events"].as_array().unwrap().len(), 64);
    let earlier = json!({
        "session": SESSION, "scope": scope, "page": 2, "tail_v1": true,
        "cursor": page["next_cursor"],
    });
    let (status, bytes) = request(earlier).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let page: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["events"].as_array().unwrap().len(), 6);
    assert_eq!(page["newest_first"], true);
    assert!(page.get("next_cursor").is_none());
    worker.stop().await;
    reload(&fixture.state, |config| {
        config["peers"][&fixture.collector.node]["observe_transcript"] = json!(false);
    });
    assert_eq!(request(next.clone()).await.0, 403);
    reload(&fixture.state, |config| {
        config["peers"][&fixture.collector.node]["observe_transcript"] = json!(true);
    });
    let _worker = xmsg::observe_relay::test_hooks::start_worker(
        fixture.leaf_state.clone(),
        fixture.hub.node.clone(),
    );
    let (status, bytes) = request(next).await;
    assert_eq!(status, 409, "{}", String::from_utf8_lossy(&bytes));
    assert!(!String::from_utf8_lossy(&bytes).contains(TEXT));

    let controls = xmsg::observe_relay::test_hooks::controls(&fixture.state);
    controls.before_forward.arm(1);
    let first = json!({"session": SESSION, "scope": scope, "page": 1});
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_forward.wait_for(1))
            .await
            .expect("node produced a page before hub opt-in was withdrawn");
        reload(&fixture.state, |config| {
            config["peers"][&fixture.collector.node]["observe_transcript"] = json!(false);
        });
        controls.before_forward.release();
    };
    let ((status, bytes), ()) = tokio::join!(request(first), revoke);
    assert_eq!(status, 403);
    assert!(!String::from_utf8_lossy(&bytes).contains(TEXT));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u6_relay_leaf_rechecks_authority_after_projection() {
    use harness_transcript_fixture::{SESSION, TEXT};
    let fixture =
        RelayFixture::with_transcript(Identity::new(), Identity::new(), Identity::new(), true)
            .await;
    for state in [&fixture.state, &fixture.leaf_state] {
        reload(state, |config| {
            config["peers"][&fixture.collector.node]["observe_transcript"] = json!(true);
        });
    }
    let _worker = xmsg::observe_relay::test_hooks::start_worker(
        fixture.leaf_state.clone(),
        fixture.hub.node.clone(),
    );
    let controls = xmsg::observe_fed::test_hooks::controls(&fixture.leaf_state);
    controls.before_emit.arm(1);
    let uri = fixture.uri("harness-transcript");
    let body = json!({"session": SESSION, "scope": "1".repeat(32), "page": 1}).to_string();
    let request = fixture.request(&fixture.collector, "POST", &uri, body.into_bytes(), &[]);
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .expect("leaf produced a page before opt-in was withdrawn");
        reload(&fixture.leaf_state, |config| {
            config["peers"][&fixture.collector.node]["observe_transcript"] = json!(false);
        });
        controls.before_emit.release();
    };
    let ((status, body), ()) = tokio::join!(request, revoke);
    assert_ne!(status, 200);
    assert!(!String::from_utf8_lossy(&body).contains(TEXT));
    let db = fixture.leaf_state.db.lock().unwrap();
    let released: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM harness_transcript_audit WHERE disposition='released'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        released, 0,
        "leaf authorized release after consent was withdrawn"
    );
}

fn msgbody_logs() -> &'static Arc<Mutex<Vec<u8>>> {
    #[derive(Clone, Default)]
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
    static LOGS: std::sync::OnceLock<Arc<Mutex<Vec<u8>>>> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs.0
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn msgbody_hub_relay_message_body_needs_both_flags_capture_and_targets_and_keeps_nothing() {
    let logs = msgbody_logs();
    let canary = format!(
        "MSGBODY_RELAY_BODY_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let f = RelayFixture::new().await;
    {
        let db = f.leaf_state.db.lock().unwrap();
        let labeled_from = format!("alice · sender@{}", f.leaf.node);
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('relay-body-msg',?1,'receiver',?2,1,'queued')",
            rusqlite::params![xmsg::storage::now_epoch_secs(), labeled_from],
        )
        .unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        xmsg::message_body::capture(
            &db,
            "relay-body-msg",
            &canary,
            xmsg::storage::now_epoch_secs(),
        )
        .unwrap();
    }
    let uri = format!("{}?v=2&message_id=relay-body-msg", f.uri("message"));

    // Leaf consents, hub does not: the hub refuses before any leaf read.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(status, 403, "hub without observe_transcript relayed a body");
    assert!(!String::from_utf8_lossy(&body).contains(&canary));

    // Hub consents, leaf does not: the leaf refuses.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(false);
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status, 403,
        "leaf without observe_transcript released a body"
    );
    assert!(!String::from_utf8_lossy(&body).contains(&canary));
    worker.stop().await;

    // Both consent: the body is relayed.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["body"]["text"], canary.as_str());
    worker.stop().await;

    // The hub's own targets hide the receiver: the hub refuses the leaf's answer.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["sender"]);
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status,
        403,
        "hub targets did not hide the body: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(!String::from_utf8_lossy(&body).contains(&canary));
    worker.stop().await;
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["sender", "receiver"]);
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status,
        200,
        "hub targets over both endpoints refused: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(String::from_utf8_lossy(&body).contains(&canary));
    worker.stop().await;

    assert_audit_holds_no_body(&f.leaf_state.db.lock().unwrap(), &canary);

    // The leaf turns capture off: the store is emptied and the read is refused.
    {
        let db = f.leaf_state.db.lock().unwrap();
        assert_eq!(xmsg::message_body::install(&db, None).unwrap(), 1);
    }
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(
        status,
        403,
        "capture off still exported: {}",
        String::from_utf8_lossy(&body)
    );

    // Nothing kept on the hub: neither its database nor any log line holds the body.
    let contains = |name: &str| {
        std::fs::read_dir(f._dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(name))
            .any(|p| {
                std::fs::read(&p)
                    .unwrap()
                    .windows(canary.len())
                    .any(|w| w == canary.as_bytes())
            })
    };
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        xmsg::message_body::capture(&db, "control", &canary, xmsg::storage::now_epoch_secs())
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(FULL)").unwrap();
    }
    assert!(
        contains("leaf.sqlite"),
        "disk scanner positive control did not fire"
    );
    {
        let db = f.state.db.lock().unwrap();
        let _ = db.execute_batch("PRAGMA wal_checkpoint(FULL)");
    }
    assert!(!contains("hub.sqlite"), "the hub persisted a relayed body");
    let captured = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    assert!(
        captured.contains("observe message body read via relay"),
        "relay read log was not captured"
    );
    assert!(
        !captured.contains(&canary),
        "a relayed body reached the logs"
    );
    tracing::info!("msgbody log control {canary}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate431_hub_relay_reply_never_logs_reply_text() {
    let logs = msgbody_logs();
    let canary = format!(
        "REPLY_RELAY_CANARY_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let f = RelayFixture::new().await;
    {
        let db = f.leaf_state.db.lock().unwrap();
        let labeled_from = format!("alice · sender@{}", f.leaf.node);
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('relay-canary-msg',?1,'receiver',?2,1,'queued')",
            rusqlite::params![xmsg::storage::now_epoch_secs(), labeled_from],
        )
        .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "relay-canary-msg",
            "sender",
            &canary,
            Some("stored"),
            None,
        )
        .unwrap();
    }
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let uri = format!("{}?v=2&message_id=relay-canary-msg", f.uri("reply"));
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["replies"][0]["text"], canary.as_str());
    worker.stop().await;

    let captured = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    assert!(
        captured.contains("observe transcript reply read via relay"),
        "relay reply read log was not captured"
    );
    assert!(
        !captured.contains(&canary),
        "a relayed reply reached the logs"
    );
    tracing::info!("reply relay log control {canary}");
    assert!(String::from_utf8_lossy(&logs.lock().unwrap()).contains(&canary));
}

#[tokio::test]
async fn ualw_leaf_relay_enforces_deny_revocation_and_ca_expiry() {
    let f = RelayFixture::new().await;
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());

    // Control: allowed collector reads through hub.
    let snap_uri = format!("{}?v=2", f.uri("snapshot"));
    let (status_ok, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    assert_eq!(status_ok, 200, "control: allowed collector must read 200");

    // 1. Denied collector URI on leaf (hub has not denied it) -> refused 403.
    worker.stop().await;
    reload(&f.leaf_state, |c| {
        c["deny"] = json!({"uris": [f.collector.full()]});
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status_denied, body_denied) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    assert_eq!(
        status_denied,
        403,
        "denied collector reading through hub must be refused (body={})",
        String::from_utf8_lossy(&body_denied)
    );

    // Clear deny and verify control recovers before testing pending revocation mark.
    worker.stop().await;
    reload(&f.leaf_state, |c| {
        c.as_object_mut().unwrap().remove("deny");
    });
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status_recovered, body_recovered) =
        f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    assert_eq!(
        status_recovered,
        200,
        "recovered collector must read 200 (denied_body={}, recovered_body={})",
        String::from_utf8_lossy(&body_denied),
        String::from_utf8_lossy(&body_recovered)
    );

    // 2. Pending revocation mark on collector's device_id -> refused 403.
    let collector_dev = xmsg::pairing::auth::device_id_from_pin(&f.collector.pin).unwrap();
    let revocations = xmsg::pairing::store::revocations_for_db(&f.leaf_state.db);
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::pairing::store::block_device_with_marks(
            &db,
            &collector_dev,
            xmsg::storage::now_epoch_secs(),
            Some(&revocations),
        )
        .unwrap();
    }
    let (status_revoked, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    assert_eq!(
        status_revoked, 403,
        "revoked collector reading through hub must be refused"
    );
    worker.stop().await;

    // 3. Expired CA-admitted hub certificate -> leaf_admit refuses 403.
    let f_ca = RelayFixture::new().await;
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    let kp = rcgen::KeyPair::generate().unwrap();
    let hub_spiffe = format!("spiffe://test/ns/nodes/sa/{}", f_ca.hub.node);
    let hub_ca_key = format!("{}.nodes", f_ca.hub.node);
    let mut expired_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    expired_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    expired_params
        .subject_alt_names
        .push(rcgen::SanType::URI(hub_spiffe.clone().try_into().unwrap()));
    expired_params.not_before = time::OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
    expired_params.not_after = time::OffsetDateTime::from_unix_timestamp(1_000_001_000).unwrap();
    let expired_cert = expired_params.self_signed(&kp).unwrap();
    std::fs::write(&ca_file, expired_cert.pem()).unwrap();
    reload(&f_ca.leaf_state, |c| {
        let mut hub_entry = c["peers"]
            .as_object_mut()
            .unwrap()
            .remove(&f_ca.hub.node)
            .unwrap();
        let obj = hub_entry.as_object_mut().unwrap();
        obj.remove("pin");
        obj.insert("name".into(), json!(hub_ca_key));
        obj.insert("ca".into(), json!(ca_file.display().to_string()));
        obj.insert("identities".into(), json!([hub_spiffe]));
        c["peers"]
            .as_object_mut()
            .unwrap()
            .insert(hub_ca_key.clone(), hub_entry);
        c["reverse_observe"]["routes"][0]["hub"] = json!(hub_spiffe);
    });
    let mut ctrl = policy_control(&f_ca);
    ctrl.id = "ualw-expired-ca".into();
    ctrl.hub = hub_spiffe;
    let status_expired = xmsg::observe_relay::test_hooks::admit_control(
        &f_ca.leaf_state,
        &hub_ca_key,
        expired_cert.der().as_ref(),
        "127.0.0.1".parse().unwrap(),
        &ctrl,
    );
    assert_eq!(
        status_expired, 403,
        "expired CA certificate on leaf relay must be refused"
    );
}

async fn ualw_read(f: &RelayFixture) -> u16 {
    f.request(
        &f.collector,
        "GET",
        &format!("{}?v=2", f.uri("snapshot")),
        vec![],
        &[],
    )
    .await
    .0
}

async fn ualw_after_leaf(f: &RelayFixture, edit: impl FnOnce(&mut Value)) -> u16 {
    reload(&f.leaf_state, edit);
    let w = xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let s = ualw_read(f).await;
    w.stop().await;
    s
}

async fn ualw_spki_deny_and_revocation(f: &RelayFixture, label: &str) {
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    let s0 = ualw_after_leaf(f, |_| {}).await;
    let got = gates
        .received_control
        .lock()
        .unwrap()
        .clone()
        .map(|c| c.collector_spki);
    assert_eq!(s0, 200, "{label}: positive control");
    assert_eq!(
        got,
        Some(Some(f.collector.pin.clone())),
        "{label}: hub sends the presented SPKI"
    );
    let pin = f.collector.pin.clone();
    let s1 = ualw_after_leaf(f, |c| c["deny"] = json!({"spkis": [pin]})).await;
    assert_eq!(s1, 403, "{label}: leaf SPKI deny refuses");
    let s2 = ualw_after_leaf(f, |c| {
        c.as_object_mut().unwrap().remove("deny");
    })
    .await;
    assert_eq!(s2, 200, "{label}: recovery");
    let dev = xmsg::pairing::auth::device_id_from_pin(&f.collector.pin).unwrap();
    let revocations = xmsg::pairing::store::revocations_for_db(&f.leaf_state.db);
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::pairing::store::block_device_with_marks(
            &db,
            &dev,
            xmsg::storage::now_epoch_secs(),
            Some(&revocations),
        )
        .unwrap();
    }
    let s3 = ualw_after_leaf(f, |_| {}).await;
    assert_eq!(s3, 403, "{label}: pending revocation refuses");
}

#[tokio::test]
async fn ualw_ca_collector_spki_deny_and_revocation() {
    let (_d, f) = uri_fixture().await;
    ualw_spki_deny_and_revocation(&f, "ca").await;
}

#[tokio::test]
async fn ualw_pin_mismatch_guard() {
    let f = RelayFixture::new().await;
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let other = Identity::new().pin;
    let mut out = Vec::new();
    for (name, spki) in [
        ("none", None),
        ("same", Some(f.collector.pin.clone())),
        ("same_upper", Some(f.collector.pin.to_ascii_uppercase())),
        ("other", Some(other)),
    ] {
        let mut c = policy_control(&f);
        c.id = format!("ualw-mismatch-{name}").replace('_', "-");
        c.collector_spki = spki;
        let s = xmsg::observe_relay::test_hooks::admit_control(
            &f.leaf_state,
            &f.hub.node,
            &f.hub.cert,
            ip,
            &c,
        );
        out.push((name, s));
    }
    assert_eq!(
        out,
        vec![
            ("none", 200),
            ("same", 200),
            ("same_upper", 200),
            ("other", 403)
        ]
    );
}

async fn ualw_ca_hub(expired: bool) -> u16 {
    let f_ca = RelayFixture::new().await;
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    let kp = rcgen::KeyPair::generate().unwrap();
    let hub_spiffe = format!("spiffe://test/ns/nodes/sa/{}", f_ca.hub.node);
    let hub_ca_key = format!("{}.nodes", f_ca.hub.node);
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .subject_alt_names
        .push(rcgen::SanType::URI(hub_spiffe.clone().try_into().unwrap()));
    if expired {
        params.not_before = time::OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(1_000_001_000).unwrap();
    } else {
        params.not_before = time::OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(4_000_000_000).unwrap();
    }
    let cert = params.self_signed(&kp).unwrap();
    std::fs::write(&ca_file, cert.pem()).unwrap();
    reload(&f_ca.leaf_state, |c| {
        let mut hub_entry = c["peers"]
            .as_object_mut()
            .unwrap()
            .remove(&f_ca.hub.node)
            .unwrap();
        let obj = hub_entry.as_object_mut().unwrap();
        obj.remove("pin");
        obj.insert("name".into(), json!(hub_ca_key));
        obj.insert("ca".into(), json!(ca_file.display().to_string()));
        obj.insert("identities".into(), json!([hub_spiffe]));
        c["peers"]
            .as_object_mut()
            .unwrap()
            .insert(hub_ca_key.clone(), hub_entry);
        c["reverse_observe"]["routes"][0]["hub"] = json!(hub_spiffe);
    });
    let mut ctrl = policy_control(&f_ca);
    ctrl.id = "ualw-ca-hub".into();
    ctrl.hub = hub_spiffe;
    xmsg::observe_relay::test_hooks::admit_control(
        &f_ca.leaf_state,
        &hub_ca_key,
        cert.der().as_ref(),
        "127.0.0.1".parse().unwrap(),
        &ctrl,
    )
}

#[tokio::test]
async fn ualw_ca_hub_expiry_two_arms() {
    let live = ualw_ca_hub(false).await;
    let dead = ualw_ca_hub(true).await;
    assert_eq!((live, dead), (200, 403));
}

#[tokio::test]
async fn ualw_leaf_current_refuses_mid_read_revocation_mark() {
    let f = Arc::new(RelayFixture::new().await);
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
    reads.before_read.arm(1);
    let f_req = f.clone();
    let req_task = tokio::spawn(async move { ualw_read(&f_req).await });
    reads.before_read.wait_for(1).await;
    let dev = xmsg::pairing::auth::device_id_from_pin(&f.collector.pin).unwrap();
    let revocations = xmsg::pairing::store::revocations_for_db(&f.leaf_state.db);
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::pairing::store::block_device_with_marks(
            &db,
            &dev,
            xmsg::storage::now_epoch_secs(),
            Some(&revocations),
        )
        .unwrap();
    }
    reads.before_read.release();
    let status = req_task.await.unwrap();
    assert_eq!(
        status, 403,
        "leaf_current must refuse a revocation mark placed after leaf_admit"
    );
}

#[tokio::test]
async fn ualw_control_validate_rejects_non_hex_collector_spki() {
    let f = RelayFixture::new().await;
    let mut ctrl = policy_control(&f);
    ctrl.collector_spki = None;
    assert!(xmsg::observe_relay::test_hooks::validate_control(&ctrl));
    ctrl.collector_spki = Some("a".repeat(64));
    assert!(xmsg::observe_relay::test_hooks::validate_control(&ctrl));
    ctrl.collector_spki = Some("z".repeat(64));
    assert!(!xmsg::observe_relay::test_hooks::validate_control(&ctrl));
    ctrl.collector_spki = Some("ab".into());
    assert!(!xmsg::observe_relay::test_hooks::validate_control(&ctrl));
}

async fn push_fixture(transcript: bool) -> (RelayFixture, std::net::SocketAddr, AbortTask) {
    let f = RelayFixture::with_transcript(
        Identity::new(),
        Identity::new(),
        Identity::new(),
        transcript,
    )
    .await;
    let (address, listener) = leaf_listener(&f).await;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["leaf"] = json!(false);
        c["peers"][&f.leaf.node]["address"] = json!(address.to_string());
        c["peers"][&f.collector.node]["observe_labels"] = json!(true);
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
        c["peers"][&f.collector.node]["observe_public"] = json!(true);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_labels"] = json!(true);
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
        c["peers"][&f.collector.node]["observe_public"] = json!(true);
    });
    (f, address, listener)
}

async fn send_push_raw(
    address: std::net::SocketAddr,
    client: &Identity,
    server: &Identity,
    body: &[u8],
) -> (u16, Vec<u8>) {
    request_to(
        address,
        server,
        client,
        "POST",
        "/fed/v2/observe/relay/push",
        body.to_vec(),
        &[("content-type", "application/json")],
    )
    .await
}

#[tokio::test]
async fn rs1a_non_leaf_push_serves_reads_and_keeps_pending_zero() {
    let (f, address, _listener) = push_fixture(true).await;
    {
        let db = f.leaf_state.db.lock().unwrap();
        let labeled_from = format!("alice · sender@{}", f.leaf.node);
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('rs1a-msg',?1,'receiver',?2,1,'queued')",
            rusqlite::params![xmsg::storage::now_epoch_secs(), labeled_from],
        )
        .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "rs1a-msg",
            "sender",
            "RS1A_REPLY",
            Some("stored"),
            None,
        )
        .unwrap();
    }
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    // No worker is started on f.leaf_state: only push can serve these reads.
    let (s_snap, b_snap) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(s_snap, 200);
    let direct_snap = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        "/fed/v2/observe/snapshot?v=2",
        vec![],
        &[],
    )
    .await;
    assert_eq!(direct_snap.0, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_snap).unwrap()["endpoints"],
        serde_json::from_slice::<Value>(&direct_snap.1).unwrap()["endpoints"]
    );

    let (s_ev, b_ev) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("events")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(s_ev, 200);
    let direct_ev = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        "/fed/v2/observe/events?v=2",
        vec![],
        &[],
    )
    .await;
    assert_eq!(direct_ev.0, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_ev).unwrap()["events"],
        serde_json::from_slice::<Value>(&direct_ev.1).unwrap()["events"]
    );

    let (s_rep, b_rep) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2&message_id=rs1a-msg", f.uri("reply")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(s_rep, 200);
    assert!(String::from_utf8_lossy(&b_rep).contains("RS1A_REPLY"));

    let hq = serde_json::to_vec(&json!({
        "session": harness_transcript_fixture::SESSION,
        "scope": "1".repeat(32),
        "page": 1
    }))
    .unwrap();
    let (s_ht, _) = f
        .request(&f.collector, "POST", &f.uri("harness-transcript"), hq, &[])
        .await;
    assert_eq!(s_ht, 200);

    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
    assert_eq!(
        gates
            .controls_received
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn rs1a_node_admission_and_bounds() {
    let (f, address, _listener) = push_fixture(false).await;
    let valid_push = || {
        let mut ctrl = policy_control(&f);
        ctrl.id = format!("rs1a-{}", ulid::Ulid::new());
        ctrl.collector_spki = Some(f.collector.pin.clone());
        serde_json::to_vec(&json!({
            "control": ctrl,
            "hub_targets": null,
            "collector_spki": f.collector.pin,
            "executor": null
        }))
        .unwrap()
    };

    // Positive control.
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &valid_push())
            .await
            .0,
        200
    );

    // executor non-null on non-list kind -> 400 Invalid.
    let mut ctrl = policy_control(&f);
    ctrl.id = "rs1a-exec".into();
    let bad_exec = serde_json::to_vec(&json!({
        "control": ctrl,
        "hub_targets": null,
        "collector_spki": f.collector.pin,
        "executor": {"actor": {}}
    }))
    .unwrap();
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &bad_exec).await.0,
        400
    );

    // Hub IP outside `from` -> 403.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.hub.node]["from"] = json!(["10.0.0.0/8"]);
    });
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &valid_push())
            .await
            .0,
        403
    );
    reload(&f.leaf_state, |c| {
        c["peers"][&f.hub.node]
            .as_object_mut()
            .unwrap()
            .remove("from");
    });

    // Authenticated peer P pushing a control naming hub H != P -> 403.
    let other_hub = Identity::new();
    reload(&f.leaf_state, |c| {
        c["peers"][&other_hub.node] = other_hub.peer("127.0.0.1:1", &["list"], false);
    });
    assert_eq!(
        send_push_raw(address, &other_hub, &f.leaf, &valid_push())
            .await
            .0,
        403
    );

    // deny.spkis on collector_spki -> 403.
    let pin = f.collector.pin.clone();
    reload(&f.leaf_state, |c| c["deny"] = json!({"spkis": [pin]}));
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &valid_push())
            .await
            .0,
        403
    );
    reload(&f.leaf_state, |c| {
        c.as_object_mut().unwrap().remove("deny");
    });
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &valid_push())
            .await
            .0,
        200,
        "P3: positive control between deny and revocation"
    );

    // Pending revocation mark on collector -> 403.
    let dev = xmsg::pairing::auth::device_id_from_pin(&f.collector.pin).unwrap();
    let revocations = xmsg::pairing::store::revocations_for_db(&f.leaf_state.db);
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::pairing::store::block_device_with_marks(
            &db,
            &dev,
            xmsg::storage::now_epoch_secs(),
            Some(&revocations),
        )
        .unwrap();
    }
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &valid_push())
            .await
            .0,
        403
    );
}

#[tokio::test]
async fn rs1a_targets_on_both_hops_and_validate_dto_transport_arms() {
    // Queue transport arm: validate_dto keeps fail-closed refusal when scope.has_targets() (OQ-3).
    let public_dto = serde_json::to_vec(&json!({
        "v": 2,
        "node": "leaf",
        "scope": "00",
        "observed_at": 1,
        "replies": [],
        "has_more": false,
        "next_after": 0
    }))
    .unwrap();
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_reply_dto_with_targets(
            &public_dto,
            "v=2&audience=public&message_id=m1",
            true,
            Some(vec!["s1".to_owned()]),
        ),
        Err("denied"),
        "queue transport must keep fail-closed public refusal under hub targets"
    );

    // Push transport arm: hub targets ["s1"] and node canonical ["s1@<node>"] serve public reply.
    let (f, address, _listener) = push_fixture(false).await;
    {
        let pub_dir = f._dir.path().join("pub");
        std::fs::create_dir_all(&pub_dir).unwrap();
        let pub_dir = pub_dir.canonicalize().unwrap();
        let cfg = xmsg::public_selection::Config {
            public_roots: vec![pub_dir.clone()],
            private_roots: Vec::new(),
            rules: std::collections::BTreeSet::from([xmsg::public_selection::Rule::Repo]),
            label_boundary: Default::default(),
            name_patterns: Vec::new(),
            cli_override_boundary: None,
            launch_journal: None,
            public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
            public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
        };
        let pid = std::process::id();
        let live = std::path::Path::new(xmsg::process::LIVE_PROC_ROOT);
        let mk_obs = |sid: &str, gen: &str| xmsg::public_selection::Observation {
            harness: xmsg::public_selection::Harness::Codex,
            key: xmsg::public_selection::Key::new(sid, gen),
            tuple: format!("[\"{sid}\",\"{gen}\"]"),
            name: sid.to_owned(),
            ancestors: Vec::new(),
            cwd: pub_dir.clone(),
            position: Some(1),
            pid: Some(pid),
            proc_start: xmsg::process::starttime(live, pid).ok(),
            boot_id: xmsg::process_identity::launch_boot_id(),
        };
        let mut db = f.leaf_state.db.lock().unwrap();
        let now = xmsg::storage::now_epoch_secs();
        xmsg::public_selection::reconcile(
            &mut db,
            &cfg,
            &[mk_obs("s1", "g1"), mk_obs("s2", "g2")],
            now,
        )
        .unwrap();
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('m-pub',?1,'s1','s2',1,'queued')",
            [now],
        )
        .unwrap();
        drop(db);
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::public_selection::stamp_record_for_sessions(&db, "m-pub", &["s1", "s2"]).unwrap();
        xmsg::storage::insert_reply(&db, "m-pub", "s1", "PUB_IN_TARGET", Some("stored"), None)
            .unwrap();
    }

    // Hub ["s1"], node None: s2 is outside ["s1"] -> node refuses 403.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"]);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });
    let pub_uri = format!("{}?v=2&audience=public&message_id=m-pub", f.uri("reply"));
    let (s_hub_only, _) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    assert_eq!(
        s_hub_only, 403,
        "hub-only target must refuse outside counterparty at node"
    );

    // Hub ["s1"], node ["s1@<node>"]: s2 is outside ["s1"] -> node refuses 403.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!([format!("s1@{}", f.leaf.node)]);
    });
    let (s_outside, _) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    assert_eq!(s_outside, 403, "counterparty s2 outside s1 must refuse");

    // Hub ["s1", "s2"], node ["s1@<node>", "s2@<node>"]: both endpoints in canonical intersection -> 200.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1", "s2"]);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] =
            json!([format!("s1@{}", f.leaf.node), format!("s2@{}", f.leaf.node)]);
    });
    let (s_ok, b_ok) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    assert_eq!(s_ok, 200);
    assert!(String::from_utf8_lossy(&b_ok).contains("PUB_IN_TARGET"));

    // Parity with direct read under the same targets.
    let direct = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        "/fed/v2/observe/reply?v=2&audience=public&message_id=m-pub",
        vec![],
        &[],
    )
    .await;
    assert_eq!(direct.0, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_ok).unwrap()["replies"],
        serde_json::from_slice::<Value>(&direct.1).unwrap()["replies"]
    );
}

#[tokio::test]
async fn rs1a_hub_failure_mapping_and_slot_release() {
    let (f, _address, listener) = push_fixture(false).await;
    // Drop node listener -> 503 Unreachable, reservations released.
    drop(listener);
    let (s_closed, _) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(s_closed, 503);
    assert_eq!(
        xmsg::observe_relay::test_hooks::reservations(&f.state),
        (0, 0)
    );

    // Hub targets over MAX_PUSH_BODY -> 400 Invalid, reservations released.
    let huge_targets: Vec<String> = (0..500).map(|i| format!("session-{i:040}")).collect();
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(huge_targets);
    });
    let (s_huge, _) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    assert_eq!(s_huge, 400);
    assert_eq!(
        xmsg::observe_relay::test_hooks::reservations(&f.state),
        (0, 0)
    );
}

async fn rs1a_push_ca_hub(expired: bool) -> u16 {
    let (f_ca, _address, _listener) = push_fixture(false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    let kp = rcgen::KeyPair::generate().unwrap();
    let hub_spiffe = format!("spiffe://test/ns/nodes/sa/{}", f_ca.hub.node);
    let hub_ca_key = format!("{}.nodes", f_ca.hub.node);
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .subject_alt_names
        .push(rcgen::SanType::URI(hub_spiffe.clone().try_into().unwrap()));
    if expired {
        params.not_before = time::OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(1_000_001_000).unwrap();
    } else {
        params.not_before = time::OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(4_000_000_000).unwrap();
    }
    let cert = params.self_signed(&kp).unwrap();
    std::fs::write(&ca_file, cert.pem()).unwrap();
    reload(&f_ca.leaf_state, |c| {
        let mut hub_entry = c["peers"]
            .as_object_mut()
            .unwrap()
            .remove(&f_ca.hub.node)
            .unwrap();
        let obj = hub_entry.as_object_mut().unwrap();
        obj.remove("pin");
        obj.insert("name".into(), json!(hub_ca_key));
        obj.insert("ca".into(), json!(ca_file.display().to_string()));
        obj.insert("identities".into(), json!([hub_spiffe]));
        c["peers"]
            .as_object_mut()
            .unwrap()
            .insert(hub_ca_key.clone(), hub_entry);
        c["reverse_observe"]["routes"][0]["hub"] = json!(hub_spiffe);
    });
    let mut ctrl = policy_control(&f_ca);
    ctrl.id = "rs1a-ca-hub".into();
    ctrl.hub = hub_spiffe;
    xmsg::observe_relay::test_hooks::admit_control(
        &f_ca.leaf_state,
        &hub_ca_key,
        cert.der().as_ref(),
        "127.0.0.1".parse().unwrap(),
        &ctrl,
    )
}

#[tokio::test]
async fn rs1a_hub_admission_parity_and_expired_ca_hub_on_push() {
    let (f, _address, _listener) = push_fixture(false).await;
    let original = current_config(&f.state);
    let restore = |f: &RelayFixture| {
        let o = original.clone();
        reload(&f.state, move |c| *c = o);
    };
    let read_snap = || async {
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await
        .0
    };

    let reads_before = g538_reads(&f);
    assert_eq!(read_snap().await, 200);
    let reads_after_pos = g538_reads(&f);
    assert_eq!(reads_after_pos, reads_before + 1);

    // 1) hub_enabled off -> 403, 0 dials to leaf
    reload(&f.state, |c| {
        c["reverse_observe"]["hub_enabled"] = json!(false)
    });
    assert_eq!(read_snap().await, 403);
    restore(&f);

    // 2) routes empty (route absent) -> 403, 0 dials to leaf
    reload(&f.state, |c| c["reverse_observe"]["routes"] = json!([]));
    assert_eq!(read_snap().await, 403);
    restore(&f);

    // 3) collector missing observe -> 403, 0 dials to leaf
    reload(&f.state, |c| {
        let obj = c["peers"][&f.collector.node].as_object_mut().unwrap();
        obj.insert("allow".into(), json!(["list"]));
        obj.remove("observe_labels");
        obj.remove("observe_transcript");
        obj.remove("observe_public");
    });
    assert_eq!(read_snap().await, 403);
    restore(&f);

    // 4) collector from mismatch -> 403, 0 dials to leaf
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["from"] = json!(["192.0.2.1/32"]);
    });
    assert_eq!(read_snap().await, 403);
    restore(&f);

    let reads_after_refusals = g538_reads(&f);
    assert_eq!(
        reads_after_refusals, reads_after_pos,
        "hub refusals must not dial the non-leaf node"
    );
    assert_eq!(read_snap().await, 200);

    // Expired CA hub vs valid CA hub on push route.
    let live = rs1a_push_ca_hub(false).await;
    let dead = rs1a_push_ca_hub(true).await;
    assert_eq!((live, dead), (200, 403));
}

fn g538_token() -> String {
    format!("CANARY{}", ulid::Ulid::new())
}

fn g538_reads(f: &RelayFixture) -> usize {
    xmsg::observe_fed::test_hooks::controls(&f.leaf_state)
        .read_decisions
        .load(std::sync::atomic::Ordering::SeqCst)
}

fn g538_body(
    f: &RelayFixture,
    hub: &Identity,
    read: xmsg::observe_relay::Kind,
    query: &str,
    hub_targets: Value,
) -> Vec<u8> {
    let mut ctrl = policy_control(f);
    ctrl.hub = hub.full();
    ctrl.id = format!("g538{}", ulid::Ulid::new());
    ctrl.read = read;
    ctrl.query = query.into();
    serde_json::to_vec(&json!({
        "control": ctrl,
        "hub_targets": hub_targets,
        "collector_spki": f.collector.pin,
        "executor": null
    }))
    .unwrap()
}

fn g538_snap(f: &RelayFixture, hub: &Identity) -> Vec<u8> {
    g538_body(
        f,
        hub,
        xmsg::observe_relay::Kind::Snapshot,
        "v=2",
        Value::Null,
    )
}

/// Seeds the public-reply fixture used by the PR's own test: sessions s1 and s2 are public,
/// message m-pub runs s1 -> s2, and s1 replies with `token`.
fn g538_seed_public(f: &RelayFixture, token: &str) -> xmsg::public_selection::Config {
    let pub_dir = f._dir.path().join("pub");
    std::fs::create_dir_all(&pub_dir).unwrap();
    let pub_dir = pub_dir.canonicalize().unwrap();
    let cfg = xmsg::public_selection::Config {
        public_roots: vec![pub_dir.clone()],
        private_roots: Vec::new(),
        rules: std::collections::BTreeSet::from([xmsg::public_selection::Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    let mut db = f.leaf_state.db.lock().unwrap();
    let now = xmsg::storage::now_epoch_secs();
    xmsg::public_selection::reconcile(
        &mut db,
        &cfg,
        &[
            g538_obs(&pub_dir, "s1", "g1"),
            g538_obs(&pub_dir, "s2", "g2"),
        ],
        now,
    )
    .unwrap();
    db.execute(
        "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('m-pub',?1,'s1','s2',1,'queued')",
        [now],
    )
    .unwrap();
    xmsg::public_selection::stamp_record_for_sessions(&db, "m-pub", &["s1", "s2"]).unwrap();
    xmsg::storage::insert_reply(&db, "m-pub", "s1", token, Some("stored"), None).unwrap();
    cfg
}

fn g538_obs(dir: &std::path::Path, sid: &str, gen: &str) -> xmsg::public_selection::Observation {
    let pid = std::process::id();
    let live = std::path::Path::new(xmsg::process::LIVE_PROC_ROOT);
    xmsg::public_selection::Observation {
        harness: xmsg::public_selection::Harness::Codex,
        key: xmsg::public_selection::Key::new(sid, gen),
        tuple: format!("[\"{sid}\",\"{gen}\"]"),
        name: sid.to_owned(),
        ancestors: Vec::new(),
        cwd: dir.to_path_buf(),
        position: Some(1),
        pid: Some(pid),
        proc_start: xmsg::process::starttime(live, pid).ok(),
        boot_id: xmsg::process_identity::launch_boot_id(),
    }
}

fn g538_count(hay: &[u8], needle: &str) -> usize {
    String::from_utf8_lossy(hay).matches(needle).count()
}

/// Q1: node admission on the push route, every arm alone, each with a positive control
/// before and after, and the node's read-decision counter unchanged on every refusal.
#[tokio::test]
async fn g538_node_admission_each_arm() {
    let (f, address, _listener) = push_fixture(false).await;
    let original = current_config(&f.leaf_state);
    let restore = |f: &RelayFixture| {
        let o = original.clone();
        reload(&f.leaf_state, move |c| *c = o);
    };
    let other = Identity::new();
    let mut table = Vec::new();
    type Arm = (&'static str, Box<dyn Fn(&RelayFixture, &mut Value)>);
    let arms: Vec<Arm> = vec![
        (
            "leaf_enabled off",
            Box::new(|_, c| c["reverse_observe"]["leaf_enabled"] = json!(false)),
        ),
        (
            "route triple absent",
            Box::new(|_, c| c["reverse_observe"]["routes"] = json!([])),
        ),
        (
            "triple names another collector",
            Box::new(|_, c| {
                c["reverse_observe"]["routes"][0]["collector"] = json!(Identity::new().full())
            }),
        ),
        (
            "triple names another hub",
            Box::new(|_, c| {
                c["reverse_observe"]["routes"][0]["hub"] = json!(Identity::new().full())
            }),
        ),
        (
            "collector entry without observe",
            Box::new(|f, c| {
                let e = c["peers"][&f.collector.node].as_object_mut().unwrap();
                e.insert("allow".into(), json!(["list"]));
                for k in ["observe_labels", "observe_transcript", "observe_public"] {
                    e.remove(k);
                }
            }),
        ),
        (
            "collector entry with from",
            Box::new(|f, c| c["peers"][&f.collector.node]["from"] = json!(["127.0.0.1/32"])),
        ),
        (
            "collector entry absent",
            Box::new(|f, c| {
                c["peers"]
                    .as_object_mut()
                    .unwrap()
                    .remove(&f.collector.node);
            }),
        ),
        (
            "hub entry absent on node",
            Box::new(|f, c| {
                c["peers"].as_object_mut().unwrap().remove(&f.hub.node);
                // keep the TLS layer from refusing first: a different peer takes the address
            }),
        ),
        (
            "deny.spkis holds the pin collector",
            Box::new(|f, c| c["deny"] = json!({"spkis": [f.collector.pin.clone()]})),
        ),
    ];
    for (name, edit) in arms {
        let before = send_push_raw(address, &f.hub, &f.leaf, &g538_snap(&f, &f.hub))
            .await
            .0;
        let reads0 = g538_reads(&f);
        reload(&f.leaf_state, |c| edit(&f, c));
        let refused = tokio::spawn({
            let body = g538_snap(&f, &f.hub);
            let (hub, leaf) = (f.hub.clone(), f.leaf.clone());
            async move { send_push_raw(address, &hub, &leaf, &body).await.0 }
        })
        .await
        .map_err(|_| "handshake refused (panic in request_to)");
        let reads1 = g538_reads(&f);
        restore(&f);
        let after = send_push_raw(address, &f.hub, &f.leaf, &g538_snap(&f, &f.hub))
            .await
            .0;
        table.push(format!(
            "{name}: before={before} refused={refused:?} reads_delta={} after={after}",
            reads1 - reads0
        ));
        assert_eq!(before, 200, "{name}: positive control before");
        assert!(
            matches!(refused, Ok(403) | Err(_)),
            "{name}: expected 403 or handshake refusal, got {refused:?}"
        );
        assert_eq!(
            reads1, reads0,
            "{name}: a refused push reached the read decision"
        );
        assert_eq!(after, 200, "{name}: positive control after");
    }

    // An authenticated peer P with a valid node entry, pushing a control that names hub H != P.
    reload(&f.leaf_state, |c| {
        c["peers"][&other.node] = other.peer("127.0.0.1:1", &["list"], false);
    });
    let reads0 = g538_reads(&f);
    let p_names_h = send_push_raw(address, &other, &f.leaf, &g538_snap(&f, &f.hub))
        .await
        .0;
    let p_names_p_no_route = send_push_raw(address, &other, &f.leaf, &g538_snap(&f, &other))
        .await
        .0;
    assert_eq!(g538_reads(&f), reads0);
    // Positive control for the P arm: give P its own triple; P naming P is now served, and P
    // naming H is still refused.
    let route_p =
        json!({"hub": other.full(), "leaf": f.leaf.full(), "collector": f.collector.full()});
    reload(&f.leaf_state, |c| {
        c["reverse_observe"]["routes"]
            .as_array_mut()
            .unwrap()
            .push(route_p.clone())
    });
    let p_names_p_routed = send_push_raw(address, &other, &f.leaf, &g538_snap(&f, &other))
        .await
        .0;
    let p_names_h_routed = send_push_raw(address, &other, &f.leaf, &g538_snap(&f, &f.hub))
        .await
        .0;
    table.push(format!(
        "P!=H: p_names_h={p_names_h} p_names_p_no_route={p_names_p_no_route} p_names_p_routed={p_names_p_routed} p_names_h_routed={p_names_h_routed}"
    ));
    assert_eq!((p_names_h, p_names_p_no_route), (403, 403));
    assert_eq!((p_names_p_routed, p_names_h_routed), (200, 403));
    restore(&f);

    // collector_spki in the body disagrees with control.collector_spki -> 403.
    let mut ctrl = policy_control(&f);
    ctrl.id = "g538-spki".into();
    ctrl.collector_spki = Some("ab".repeat(32));
    let body = serde_json::to_vec(&json!({
        "control": ctrl, "hub_targets": null, "collector_spki": f.collector.pin, "executor": null
    }))
    .unwrap();
    let spki_mismatch = send_push_raw(address, &f.hub, &f.leaf, &body).await.0;
    table.push(format!("spki body/control mismatch: {spki_mismatch}"));
    assert_eq!(spki_mismatch, 403);

    // Pending revocation mark on the collector, last because it is not reverted.
    let dev = xmsg::pairing::auth::device_id_from_pin(&f.collector.pin).unwrap();
    let revocations = xmsg::pairing::store::revocations_for_db(&f.leaf_state.db);
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::pairing::store::block_device_with_marks(
            &db,
            &dev,
            xmsg::storage::now_epoch_secs(),
            Some(&revocations),
        )
        .unwrap();
    }
    let reads0 = g538_reads(&f);
    let revoked = send_push_raw(address, &f.hub, &f.leaf, &g538_snap(&f, &f.hub))
        .await
        .0;
    table.push(format!(
        "revocation mark: {revoked} reads_delta={}",
        g538_reads(&f) - reads0
    ));
    assert_eq!(revoked, 403);
    assert_eq!(g538_reads(&f), reads0);
    eprintln!("G538-ADMISSION\n{}", table.join("\n"));
}

/// Q4: the body cap is exact and admission precedes the body.
#[tokio::test]
async fn g538_body_cap_exact_and_admission_first() {
    let (f, address, _listener) = push_fixture(false).await;
    let cap = 8192 + 16 * 1024;
    let mut at_cap = g538_snap(&f, &f.hub);
    at_cap.resize(cap, b' ');
    let mut over = at_cap.clone();
    over.push(b' ');
    let s_at = send_push_raw(address, &f.hub, &f.leaf, &at_cap).await.0;
    let s_over = send_push_raw(address, &f.hub, &f.leaf, &over).await.0;
    // Huge body from an authenticated peer that is no hub of any route on this node.
    let huge = vec![b' '; 4 * 1024 * 1024];
    let s_collector_huge = send_push_raw(address, &f.collector, &f.leaf, &huge).await.0;
    // Unknown client certificate.
    let stranger = Identity::new();
    let s_stranger = tokio::spawn({
        let leaf = f.leaf.clone();
        let huge = huge.clone();
        async move { send_push_raw(address, &stranger, &leaf, &huge).await.0 }
    })
    .await
    .map_err(|_| "handshake refused");
    eprintln!(
        "G538-CAP at_cap={s_at} over={s_over} collector_huge={s_collector_huge} stranger_huge={s_stranger:?}"
    );
    assert_eq!(s_at, 200, "a body of exactly the cap must be served");
    assert_eq!(s_over, 400, "one byte over the cap must be refused");
    assert!(matches!(s_stranger, Ok(403) | Err(_)));
}

/// Q2 and Q3: targets narrow on both hops, every canonical form, a non-canonical form, the
/// deviation (a) parity, and the liveness release parity.
#[tokio::test]
async fn g538_targets_canonical_forms_and_public_parity() {
    let (f, address, _listener) = push_fixture(false).await;
    let token = g538_token();
    let cfg = g538_seed_public(&f, &token);
    let node = f.leaf.node.clone();
    let q = "v=2&audience=public&message_id=m-pub";
    let kind = xmsg::observe_relay::Kind::Reply;
    let mut table = Vec::new();
    let mut leaked = 0;
    let node_targets = |f: &RelayFixture, t: Value| {
        reload(&f.leaf_state, |c| {
            if t.is_null() {
                c["peers"][&f.collector.node]
                    .as_object_mut()
                    .unwrap()
                    .remove("targets");
            } else {
                c["peers"][&f.collector.node]["targets"] = t;
            }
        })
    };
    // (hub_targets in the push body, node targets, expected status)
    let cases: Vec<(Value, Value, u16)> = vec![
        (Value::Null, Value::Null, 200),
        (json!(["s1", "s2"]), Value::Null, 200),
        (
            json!([format!("s1@{node}"), format!("svc:s2@{node}")]),
            Value::Null,
            200,
        ),
        (
            json!([format!("svc:s1@{node}"), "s2"]),
            json!([format!("s1@{node}"), "s2"]),
            200,
        ),
        (json!(["s1"]), Value::Null, 403),
        (
            json!(["s1"]),
            json!([format!("s1@{node}"), format!("s2@{node}")]),
            403,
        ),
        (json!(["s2"]), json!(["s1", "s2"]), 403),
        (json!([]), Value::Null, 403),
        (json!(["s1", "s2"]), json!([]), 403),
        (json!(["s1@other-node", "s2@other-node"]), Value::Null, 403),
        (json!(["bad target/with space"]), Value::Null, 400),
        (json!(["s1", "x@"]), Value::Null, 400),
        (json!(["s1", ""]), Value::Null, 400),
    ];
    for (hub_targets, nt, want) in cases {
        node_targets(&f, nt.clone());
        let (status, body) = send_push_raw(
            address,
            &f.hub,
            &f.leaf,
            &g538_body(&f, &f.hub, kind, q, hub_targets.clone()),
        )
        .await;
        let hits = g538_count(&body, &token);
        table.push(format!(
            "hub={hub_targets} node={nt}: {status} token={hits}"
        ));
        assert_eq!(status, want, "hub={hub_targets} node={nt}");
        if want != 200 {
            leaked += hits;
        } else {
            assert_eq!(hits, 1, "positive arm must carry the token");
        }
    }
    assert_eq!(leaked, 0);

    // End to end through the hub: hub targets ["s1","s2"], node none. On the queue transport
    // this refused (deviation a); on push it must equal the direct read under the same targets.
    node_targets(&f, Value::Null);
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1", "s2"])
    });
    let pub_uri = format!("{}?{q}", f.uri("reply"));
    let (relayed, relayed_body) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    node_targets(&f, json!(["s1", "s2"]));
    let direct = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        &format!("/fed/v2/observe/reply?{q}"),
        vec![],
        &[],
    )
    .await;
    table.push(format!(
        "e2e hub[s1,s2] node-none: relayed={relayed} direct(node[s1,s2])={}",
        direct.0
    ));
    assert_eq!((relayed, direct.0), (200, 200));
    assert_eq!(
        serde_json::from_slice::<Value>(&relayed_body).unwrap()["replies"],
        serde_json::from_slice::<Value>(&direct.1).unwrap()["replies"]
    );
    // e2e, hub ["s1"]: refused at the node (the node's read decision runs, the hub forwards nothing)
    node_targets(&f, Value::Null);
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"])
    });
    let reads0 = g538_reads(&f);
    let (s_e2e, b_e2e) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    table.push(format!(
        "e2e hub[s1]: {s_e2e} node_reads_delta={} token={}",
        g538_reads(&f) - reads0,
        g538_count(&b_e2e, &token)
    ));
    assert_eq!(s_e2e, 403);
    assert_eq!(
        g538_reads(&f) - reads0,
        1,
        "the refusal must come from the node's read"
    );
    assert_eq!(g538_count(&b_e2e, &token), 0);

    // Q3 liveness/release parity: s1's generation ends (reconcile without s1). Direct and
    // relayed both refuse, neither carries the token.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });
    {
        let mut db = f.leaf_state.db.lock().unwrap();
        let pub_dir = f._dir.path().join("pub").canonicalize().unwrap();
        xmsg::public_selection::reconcile(
            &mut db,
            &cfg,
            &[g538_obs(&pub_dir, "s2", "g2")],
            xmsg::storage::now_epoch_secs(),
        )
        .unwrap();
    }
    let (s_rel_end, b_rel_end) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    let direct_end = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        &format!("/fed/v2/observe/reply?{q}"),
        vec![],
        &[],
    )
    .await;
    table.push(format!(
        "after s1 generation ends: relayed={s_rel_end} token={} direct={} token={}",
        g538_count(&b_rel_end, &token),
        direct_end.0,
        g538_count(&direct_end.1, &token)
    ));
    eprintln!("G538-TARGETS\n{}", table.join("\n"));
    assert_eq!(
        s_rel_end == 200,
        direct_end.0 == 200,
        "relayed and direct disagree after the generation ends"
    );
    assert_eq!(
        g538_count(&b_rel_end, &token),
        g538_count(&direct_end.1, &token)
    );
    // Both generations end: nothing is releasable. Direct and relayed both refuse.
    {
        let mut db = f.leaf_state.db.lock().unwrap();
        xmsg::public_selection::reconcile(&mut db, &cfg, &[], xmsg::storage::now_epoch_secs())
            .unwrap();
    }
    let (s_rel_none, b_rel_none) = f.request(&f.collector, "GET", &pub_uri, vec![], &[]).await;
    let direct_none = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        &format!("/fed/v2/observe/reply?{q}"),
        vec![],
        &[],
    )
    .await;
    eprintln!(
        "G538-RELEASE both ended: relayed={s_rel_none} token={} direct={} token={}",
        g538_count(&b_rel_none, &token),
        direct_none.0,
        g538_count(&direct_none.1, &token)
    );
    assert_eq!(s_rel_none == 200, direct_none.0 == 200);
    assert_eq!(
        g538_count(&b_rel_none, &token),
        g538_count(&direct_none.1, &token)
    );
    // An unstamped record (capture refused, e.g. #531's dead-process check): both refuse.
    let t_unstamped = g538_token();
    {
        let db = f.leaf_state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('m-unstamped',?1,'s1','s2',1,'queued')",
            [xmsg::storage::now_epoch_secs()],
        )
        .unwrap();
        xmsg::storage::insert_reply(&db, "m-unstamped", "s1", &t_unstamped, Some("stored"), None)
            .unwrap();
    }
    let uq = "v=2&audience=public&message_id=m-unstamped";
    let (s_rel_un, b_rel_un) = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?{uq}", f.uri("reply")),
            vec![],
            &[],
        )
        .await;
    let direct_un = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        &format!("/fed/v2/observe/reply?{uq}"),
        vec![],
        &[],
    )
    .await;
    eprintln!(
        "G538-UNSTAMPED relayed={s_rel_un} token={} direct={} token={}",
        g538_count(&b_rel_un, &t_unstamped),
        direct_un.0,
        g538_count(&direct_un.1, &t_unstamped)
    );
    assert_ne!(s_rel_un, 200);
    assert_ne!(direct_un.0, 200);
    assert_eq!(
        g538_count(&b_rel_un, &t_unstamped) + g538_count(&direct_un.1, &t_unstamped),
        0
    );
}

async fn g538_fake_node(
    tls_identity: &Identity,
    peers: Arc<PeersMap>,
    status: u16,
    body: Vec<u8>,
    stall: bool,
) -> (
    std::net::SocketAddr,
    AbortTask,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = xmsg::fed::make_tls_acceptor(
        &[rustls::pki_types::CertificateDer::from(
            tls_identity.cert.clone(),
        )],
        &tls_identity.key,
        peers,
    )
    .unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let body = body.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let body = body.clone();
                        let counter = counter.clone();
                        async move {
                            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let _ = req.into_body().collect().await;
                            if stall {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (address, AbortTask(task), hits)
}

/// Q4/Q5/RS-4/RS-6: the hub's status mapping, the forging node, an oversize answer, a stalled
/// node, and a node answering with the wrong certificate. Hub reservations and pending stay 0.
#[tokio::test]
async fn g538_hub_mapping_forging_stall_and_identity() {
    let (f, address, _listener) = push_fixture(false).await;
    let set_node = |f: &RelayFixture, a: std::net::SocketAddr| {
        reload(&f.state, |c| {
            c["peers"][&f.leaf.node]["address"] = json!(a.to_string())
        })
    };
    let snap_uri = format!("{}?v=2", f.uri("snapshot"));
    let events_uri = format!("{}?v=2", f.uri("events"));
    let mut table = Vec::new();
    for (status, want) in [
        (404u16, 501u16),
        (405, 501),
        (501, 501),
        (403, 403),
        (429, 429),
        (409, 409),
        (400, 400),
        (503, 503),
        (500, 503),
        (418, 503),
    ] {
        let (a, _task, hits) = g538_fake_node(
            &f.leaf,
            f.leaf_state.current_peers(),
            status,
            b"{}".to_vec(),
            false,
        )
        .await;
        set_node(&f, a);
        let (got, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
        table.push(format!(
            "node {status} -> hub {got} (dials={})",
            hits.load(std::sync::atomic::Ordering::SeqCst)
        ));
        assert_eq!(got, want, "node status {status}");
        assert_eq!(
            xmsg::observe_relay::test_hooks::reservations(&f.state),
            (0, 0)
        );
        assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
    }
    // Hub-side check_peer_source on the dial: the hub's entry for the node restricts `from`.
    set_node(&f, address);
    let (src_ok, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["from"] = json!(["10.0.0.0/8"])
    });
    let reads0 = g538_reads(&f);
    let (src_refused, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    let src_reads = g538_reads(&f) - reads0;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]
            .as_object_mut()
            .unwrap()
            .remove("from");
    });
    table.push(format!(
        "hub dial source check: ok={src_ok} refused={src_refused} node_reads={src_reads}"
    ));
    assert_eq!((src_ok, src_refused, src_reads), (200, 403, 0));
    // Forging node: the real node's unfiltered events page, replayed while the hub targets s1.
    let direct_events = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        "/fed/v2/observe/events?v=2",
        vec![],
        &[],
    )
    .await;
    assert_eq!(direct_events.0, 200);
    assert!(
        g538_count(&direct_events.1, "receiver@") > 0,
        "fixture event must name receiver"
    );
    let (a, _forger, _) = g538_fake_node(
        &f.leaf,
        f.leaf_state.current_peers(),
        200,
        direct_events.1.clone(),
        false,
    )
    .await;
    set_node(&f, a);
    let (forged_open, _) = f
        .request(&f.collector, "GET", &events_uri, vec![], &[])
        .await;
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"])
    });
    let (forged_scoped, forged_body) = f
        .request(&f.collector, "GET", &events_uri, vec![], &[])
        .await;
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });
    // Node mismatch: the page claims another node.
    let mut other_node: Value = serde_json::from_slice(&direct_events.1).unwrap();
    other_node["node"] = json!("forged-node");
    let (a2, _forger2, _) = g538_fake_node(
        &f.leaf,
        f.leaf_state.current_peers(),
        200,
        serde_json::to_vec(&other_node).unwrap(),
        false,
    )
    .await;
    set_node(&f, a2);
    let (forged_node, forged_node_body) = f
        .request(&f.collector, "GET", &events_uri, vec![], &[])
        .await;
    table.push(format!(
        "forging: open={forged_open} scoped={forged_scoped} (receiver bytes={}) node_mismatch={forged_node} (forged-node bytes={})",
        g538_count(&forged_body, "receiver@"), g538_count(&forged_node_body, "forged-node")
    ));
    assert_eq!(
        forged_open, 200,
        "positive control: the replayed page is otherwise valid"
    );
    assert_eq!(forged_scoped, 403);
    assert_eq!(g538_count(&forged_body, "receiver@"), 0);
    assert_eq!(forged_node, 400);
    assert_eq!(g538_count(&forged_node_body, "forged-node"), 0);
    // Oversize answer.
    let (a3, _big, _) = g538_fake_node(
        &f.leaf,
        f.leaf_state.current_peers(),
        200,
        vec![b' '; 256 * 1024 + 1],
        false,
    )
    .await;
    set_node(&f, a3);
    let (big, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    table.push(format!("oversize answer -> {big}"));
    assert_eq!(big, 400);
    // Wrong certificate at the node's address: refused, and no request is written.
    let impostor = Identity::new();
    let (a4, _imp, imp_hits) = g538_fake_node(
        &impostor,
        f.leaf_state.current_peers(),
        200,
        b"{}".to_vec(),
        false,
    )
    .await;
    set_node(&f, a4);
    let (imp, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    table.push(format!(
        "impostor -> {imp} requests_written={}",
        imp_hits.load(std::sync::atomic::Ordering::SeqCst)
    ));
    assert_ne!(imp, 200);
    assert_eq!(imp_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    // Stalled node: 503 within the budget, slot and pair released (a repeat is 503, not 429).
    let (a5, _stall, stall_hits) = g538_fake_node(
        &f.leaf,
        f.leaf_state.current_peers(),
        200,
        b"{}".to_vec(),
        true,
    )
    .await;
    set_node(&f, a5);
    let metrics = xmsg::observe_relay::test_hooks::controls(&f.state);
    let expired = || {
        metrics
            .deadline_expiries
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let before_stall = expired();
    assert_eq!(before_stall, 0);
    let started = std::time::Instant::now();
    let (stalled, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    let elapsed = started.elapsed();
    let res = xmsg::observe_relay::test_hooks::reservations(&f.state);
    let (again, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    table.push(format!(
        "stall -> {stalled} in {elapsed:?}, reservations={res:?}, repeat={again}, dials={}",
        stall_hits.load(std::sync::atomic::Ordering::SeqCst)
    ));
    assert_eq!(stalled, 503);
    assert!(elapsed < Duration::from_millis(6500), "{elapsed:?}");
    assert_eq!(res, (0, 0));
    assert_eq!(again, 503);
    assert_eq!(expired(), before_stall + 2);
    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
    eprintln!("G538-MAPPING\n{}", table.join("\n"));
}

/// Q4: the push shares the node's eight read slots with direct reads; the hub's pair guard
/// is single-flight on push; a node stalled inside the read gives 503 and frees its slot.
#[tokio::test]
async fn g538_slots_pair_and_node_stall() {
    let (f, address, _listener) = push_fixture(false).await;
    let snap_uri = format!("{}?v=2", f.uri("snapshot"));
    let occupied = xmsg::observe_relay::test_hooks::occupy_reads(&f.leaf_state, 8);
    let (busy, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    let direct_busy = request_to(
        address,
        &f.leaf,
        &f.collector,
        "GET",
        "/fed/v2/observe/snapshot?v=2",
        vec![],
        &[],
    )
    .await
    .0;
    drop(occupied);
    let (free, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    eprintln!(
        "G538-SLOTS node slots full: relayed={busy} direct={direct_busy}; freed: relayed={free}"
    );
    assert_eq!((busy, direct_busy, free), (429, 429, 200));

    // Pair single-flight: hold the first push inside the node's read.
    let reads = xmsg::observe_fed::test_hooks::controls(&f.leaf_state);
    reads.before_read.arm(1);
    let first = tokio::spawn({
        let (hub, collector, uri, a) = (
            f.hub.clone(),
            f.collector.clone(),
            snap_uri.clone(),
            f.address,
        );
        async move {
            request_to(a, &hub, &collector, "GET", &uri, vec![], &[])
                .await
                .0
        }
    });
    reads.before_read.wait_for(1).await;
    let (second, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    let held = xmsg::observe_relay::test_hooks::reservations(&f.state);
    reads.before_read.release();
    let first = first.await.unwrap();
    eprintln!("G538-PAIR second={second} held={held:?} first={first}");
    assert_eq!(second, 429);
    assert_eq!(held.0, 1);
    assert_eq!(first, 200);

    // Node stalled inside the read past the budget: hub 503, everything released.
    reads.before_read.arm(1);
    let started = std::time::Instant::now();
    let (stalled, _) = f.request(&f.collector, "GET", &snap_uri, vec![], &[]).await;
    let elapsed = started.elapsed();
    reads.before_read.release();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let hub_res = xmsg::observe_relay::test_hooks::reservations(&f.state);
    let node_free = xmsg::observe_relay::test_hooks::occupy_reads(&f.leaf_state, 8).len();
    eprintln!(
        "G538-NODESTALL {stalled} in {elapsed:?} hub_res={hub_res:?} node_slots_free={node_free}"
    );
    assert_eq!(stalled, 503);
    assert!(elapsed < Duration::from_millis(6500));
    assert_eq!(hub_res, (0, 0));
    assert_eq!(node_free, 8);
}

/// Q6 canaries: transcript content, roster labels and a denied session. A per-run token is
/// planted in each; it must appear only on the arm that is entitled to it.
#[tokio::test]
async fn g538_canaries_transcript_roster_denied_session() {
    let (f, _address, _listener) = push_fixture(true).await;
    let t_transcript = g538_token();
    let t_label = g538_token();
    let t_denied = g538_token();
    // Transcript: rewrite the fixture's transcript text with the token.
    let project = f._dir.path().canonicalize().unwrap().join("project");
    let file = project.join(format!("{}.jsonl", harness_transcript_fixture::SESSION));
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains(harness_transcript_fixture::TEXT));
    std::fs::write(
        &file,
        text.replace(harness_transcript_fixture::TEXT, &t_transcript),
    )
    .unwrap();
    // Roster: a codex root labelled with the token.
    f.leaf_state.db.lock().unwrap().execute(
        "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at) VALUES('44444444-4444-4444-8444-444444444444','/synthetic/other',0,'synthetic',1,?1,'/synthetic/other',?2)",
        rusqlite::params![t_label, xmsg::storage::now_epoch_secs()],
    ).unwrap();
    // Denied session: a message in s9 with a reply carrying the token.
    {
        let db = f.leaf_state.db.lock().unwrap();
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('m-s9',?1,'s9','s9',1,'queued')",
            [xmsg::storage::now_epoch_secs()],
        )
        .unwrap();
        xmsg::storage::insert_reply(&db, "m-s9", "s9", &t_denied, Some("stored"), None).unwrap();
    }
    let hq = serde_json::to_vec(&json!({
        "session": harness_transcript_fixture::SESSION, "scope": "1".repeat(32), "page": 1
    }))
    .unwrap();
    let mut all = Vec::<u8>::new();
    let mut table = Vec::new();
    let mut go = |name: &str, r: (u16, Vec<u8>), tokens: &[&str]| {
        let counts: Vec<usize> = tokens.iter().map(|t| g538_count(&r.1, t)).collect();
        table.push(format!("{name}: {} counts={counts:?}", r.0));
        (r.0, counts)
    };
    // Positive arms (entitled).
    let p_tr = go(
        "transcript open",
        f.request(
            &f.collector,
            "POST",
            &f.uri("harness-transcript"),
            hq.clone(),
            &[],
        )
        .await,
        &[&t_transcript],
    );
    let p_lab = go(
        "snapshot labels=true open",
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2&labels=true", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await,
        &[&t_label],
    );
    let p_den = go(
        "reply s9 open",
        f.request(
            &f.collector,
            "GET",
            &format!("{}?v=2&message_id=m-s9", f.uri("reply")),
            vec![],
            &[],
        )
        .await,
        &[&t_denied],
    );
    // Negative arms.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_labels"] = json!(false)
    });
    let mut negatives = Vec::new();
    let r = f
        .request(
            &f.collector,
            "GET",
            &format!("{}?v=2&labels=true", f.uri("snapshot")),
            vec![],
            &[],
        )
        .await;
    all.extend_from_slice(&r.1);
    negatives.push(go("snapshot labels=true, node labels off", r, &[&t_label]));
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_labels"] = json!(true)
    });
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"])
    });
    for (name, method, uri, body) in [
        (
            "transcript, hub targets s1",
            "POST",
            f.uri("harness-transcript"),
            hq.clone(),
        ),
        (
            "reply s9, hub targets s1",
            "GET",
            format!("{}?v=2&message_id=m-s9", f.uri("reply")),
            vec![],
        ),
        (
            "snapshot, hub targets s1",
            "GET",
            format!("{}?v=2&labels=true", f.uri("snapshot")),
            vec![],
        ),
        (
            "events, hub targets s1",
            "GET",
            format!("{}?v=2", f.uri("events")),
            vec![],
        ),
    ] {
        let r = f.request(&f.collector, method, &uri, body, &[]).await;
        all.extend_from_slice(&r.1);
        negatives.push(go(name, r, &[&t_transcript, &t_denied]));
    }
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"])
    });
    for (name, method, uri, body) in [
        (
            "transcript, node targets s1",
            "POST",
            f.uri("harness-transcript"),
            hq.clone(),
        ),
        (
            "reply s9, node targets s1",
            "GET",
            format!("{}?v=2&message_id=m-s9", f.uri("reply")),
            vec![],
        ),
    ] {
        let r = f.request(&f.collector, method, &uri, body, &[]).await;
        all.extend_from_slice(&r.1);
        negatives.push(go(name, r, &[&t_transcript, &t_denied]));
    }
    // Denied collector (deny list) on the node: every kind refused, nothing leaks.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
        c["deny"] = json!({"spkis": [f.collector.pin.clone()]});
    });
    for (name, method, uri, body) in [
        (
            "transcript, collector denied",
            "POST",
            f.uri("harness-transcript"),
            hq.clone(),
        ),
        (
            "reply s9, collector denied",
            "GET",
            format!("{}?v=2&message_id=m-s9", f.uri("reply")),
            vec![],
        ),
        (
            "snapshot, collector denied",
            "GET",
            format!("{}?v=2&labels=true", f.uri("snapshot")),
            vec![],
        ),
    ] {
        let r = f.request(&f.collector, method, &uri, body, &[]).await;
        all.extend_from_slice(&r.1);
        negatives.push(go(name, r, &[&t_transcript, &t_denied, &t_label]));
    }
    let excluded = g538_count(&all, "u6-excluded-field-canary");
    eprintln!(
        "G538-CANARY\n{}\nexcluded-field canary in negatives: {excluded}",
        table.join("\n")
    );
    assert!(
        p_tr.0 == 200 && p_tr.1[0] >= 1,
        "transcript positive control"
    );
    assert!(p_lab.0 == 200 && p_lab.1[0] >= 1, "label positive control");
    assert!(
        p_den.0 == 200 && p_den.1[0] >= 1,
        "denied-session positive control"
    );
    for (status, counts) in negatives {
        assert!(
            counts.iter().all(|c| *c == 0),
            "leak: {counts:?} at {status}"
        );
    }
    assert_eq!(
        g538_count(&all, &t_transcript) + g538_count(&all, &t_denied) + g538_count(&all, &t_label),
        0
    );
}

#[tokio::test]
async fn u5a_leaf_and_hub_public_bucket_split() {
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // M18: leaf rate_limiter splits observe-public:<peer> from observe:<peer>.
    let f = RelayFixture::new().await;
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
        c["peers"][&f.collector.node]["observe_public"] = json!(true);
    });
    let mut public = policy_control(&f);
    public.read = xmsg::observe_relay::Kind::Reply;
    public.query = "v=2&message_id=m1&audience=public&private_counterparty=masked".into();
    let owner = policy_control(&f);
    for _ in 0..600 {
        let _ = xmsg::observe_relay::test_hooks::admit_control(
            &f.leaf_state,
            &f.hub.node,
            &f.hub.cert,
            ip,
            &public,
        );
    }
    let owner_after_public = xmsg::observe_relay::test_hooks::admit_control(
        &f.leaf_state,
        &f.hub.node,
        &f.hub.cert,
        ip,
        &owner,
    );
    assert_eq!(
        owner_after_public, 200,
        "M18: public reads must not drain the owner bucket at the leaf"
    );

    // M19: hub rate_limiter splits observe-public:<peer> from observe:<peer>.
    let (hub_f, _addr, listener) = push_fixture(true).await;
    drop(listener);
    // Pre-drain 590 of the 600-token bucket so the HTTP loop exhausts it before
    // token refill (10/s) can outpace sequential TLS requests on slow runners.
    let hub_pub_key = format!("observe-public:{}", hub_f.collector.node);
    for _ in 0..590 {
        assert!(hub_f
            .state
            .rate_limiter
            .check_and_consume(&hub_pub_key, None));
    }
    let pub_uri = format!("{}?v=2&message_id=m1&audience=public", hub_f.uri("reply"));
    let mut pub_limited = false;
    for _ in 0..30 {
        let (st, _) = hub_f
            .request(&hub_f.collector, "GET", &pub_uri, vec![], &[])
            .await;
        if st == 429 {
            pub_limited = true;
            break;
        }
        assert_eq!(
            st, 503,
            "M19: hub public read before limit must reach leaf dial (503)"
        );
    }
    assert!(pub_limited, "M19: hub public bucket must exhaust");
    let owner_snap_uri = format!("{}?v=2", hub_f.uri("snapshot"));
    let (st, _) = hub_f
        .request(&hub_f.collector, "GET", &owner_snap_uri, vec![], &[])
        .await;
    assert_eq!(
        st, 503,
        "M19: hub public reads must not drain the owner bucket (expected 503, got {st})"
    );
}

#[tokio::test]
async fn rs1b_relayed_executor_list_parity_audit_targets_and_d2_d7() {
    let (f, address, _listener) = push_fixture(false).await;
    let exec_sock = f._dir.path().canonicalize().unwrap().join("exec.sock");
    let exec_listener = std::os::unix::net::UnixListener::bind(&exec_sock).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exec_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let seen_lines: Arc<std::sync::Mutex<Vec<Value>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_bg = seen_lines.clone();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        for stream in exec_listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            if reader.read_line(&mut line).is_ok() && !line.is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                    seen_bg.lock().unwrap().push(val);
                }
                let _ = stream.write_all(br#"{"status":"ok","result":{"sessions":[]}}"#);
                let _ = stream.write_all(b"\n");
            }
        }
    });

    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    let list_body = serde_json::to_vec(&json!({
        "actor": {"iss": "https://mc", "sub": "alice", "class": "collector", "grant": "executor_observe"},
        "call": {"request": {"version": 1, "verb": "list", "request_id": "rs1b-1", "args": {}}}
    }))
    .unwrap();

    // Forwarding off -> 501 Unsupported.
    let (s_off, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list_body.clone(),
            &[],
        )
        .await;
    assert_eq!(s_off, 501);

    xmsg::executor_forward::install(
        &f.leaf_state.db,
        xmsg::executor_forward::Config {
            approval: None,
            socket: exec_sock.clone(),
            read_retention_secs: xmsg::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: xmsg::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );

    // Control: relayed list equals direct list, uses collector principal + via:<hub> audit reason.
    let (s_relayed, b_relayed) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list_body.clone(),
            &[],
        )
        .await;
    assert_eq!(s_relayed, 200);
    let direct = request_to(
        address,
        &f.leaf,
        &f.collector,
        "POST",
        "/fed/v2/executor/call",
        list_body.clone(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(direct.0, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_relayed).unwrap(),
        serde_json::from_slice::<Value>(&direct.1).unwrap()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&b_relayed).unwrap()["forwarded"],
        true,
        "b_relayed={}",
        String::from_utf8_lossy(&b_relayed)
    );
    let expected_principal = format!("remote:{}/https://mc#alice", f.collector.node);
    {
        let lines = seen_lines.lock().unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["remote"]["principal"], expected_principal);
        let db = f.leaf_state.db.lock().unwrap();
        let (actor, reason): (String, Option<String>) = db
            .query_row(
                "SELECT actor, reason FROM executor_forward_audit WHERE phase='intent' ORDER BY seq ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(actor, expected_principal);
        assert_eq!(
            reason.as_deref(),
            Some(format!("via:{}", f.hub.full()).as_str())
        );
    }

    // Node targets Some -> outside_targets.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"]);
    });
    let (s_ntgt, b_ntgt) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list_body.clone(),
            &[],
        )
        .await;
    assert_eq!(s_ntgt, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_ntgt).unwrap(),
        json!({"forwarded": false, "code": "not_found_or_denied"})
    );
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });

    // Hub targets Some -> outside_targets.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"]);
    });
    let (s_htgt, b_htgt) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list_body.clone(),
            &[],
        )
        .await;
    assert_eq!(s_htgt, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_htgt).unwrap(),
        json!({"forwarded": false, "code": "not_found_or_denied"})
    );
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });

    // Delta v1 D7: push with executor-list and executor: null -> 400.
    let mut ctrl = policy_control(&f);
    ctrl.id = "rs1b-no-exec".into();
    ctrl.read = xmsg::observe_relay::Kind::ExecutorList;
    ctrl.query = String::new();
    ctrl.collector_spki = Some(f.collector.pin.clone());
    let no_exec = serde_json::to_vec(&json!({
        "control": ctrl,
        "hub_targets": null,
        "collector_spki": f.collector.pin,
        "executor": null
    }))
    .unwrap();
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &no_exec).await.0,
        400
    );

    // Non-list verb (dispatch) in push body -> 400 before audit, 0 executor socket writes.
    let exec_count_before = seen_lines.lock().unwrap().len();
    ctrl.id = "rs1b-dispatch".into();
    let bad_verb = serde_json::to_vec(&json!({
        "control": ctrl,
        "hub_targets": null,
        "collector_spki": f.collector.pin,
        "executor": {
            "actor": {"iss": "https://mc", "sub": "alice", "class": "collector", "grant": "executor_observe"},
            "call": {"request": {"version": 1, "verb": "dispatch", "request_id": "bad-1", "args": {}}}
        }
    }))
    .unwrap();
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, &bad_verb).await.0,
        400
    );
    assert_eq!(seen_lines.lock().unwrap().len(), exec_count_before);

    // Missing executor_observe on hub -> 403.
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe"]);
    });
    let (s_no_hub_right, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list_body.clone(),
            &[],
        )
        .await;
    assert_eq!(s_no_hub_right, 403);
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });

    // Delta v1 D2: leaf target (leaf: true) refuses executor-list with 501 Unsupported,
    // pending == 0 throughout, and leaf controls_received == 0.
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["leaf"] = json!(true);
    });
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    let before_ctrl = gates
        .controls_received
        .load(std::sync::atomic::Ordering::Relaxed);
    let (s_leaf, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list_body,
            &[],
        )
        .await;
    assert_eq!(s_leaf, 501);
    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
    assert_eq!(
        gates
            .controls_received
            .load(std::sync::atomic::Ordering::Relaxed),
        before_ctrl
    );
}
// ---------------- g543 gate probes (gen-gate, PR #543 RS1b) ----------------

struct G543Exec {
    lines: Arc<Mutex<Vec<Value>>>,
    via_rows_at_receipt: Arc<Mutex<Vec<i64>>>,
    big: Arc<AtomicU64>,
}

fn g543_exec(f: &RelayFixture, canary: String) -> G543Exec {
    let sock = f._dir.path().canonicalize().unwrap().join("g543-exec.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let lines: Arc<Mutex<Vec<Value>>> = Arc::default();
    let via: Arc<Mutex<Vec<i64>>> = Arc::default();
    let big = Arc::new(AtomicU64::new(0));
    let (l2, v2, b2) = (lines.clone(), via.clone(), big.clone());
    let db = f.leaf_state.db.clone();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            if reader.read_line(&mut line).is_err() || line.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            let n: i64 = db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM executor_forward_audit WHERE phase='intent' AND reason LIKE 'via:%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(-1);
            v2.lock().unwrap().push(n);
            let alice = val["remote"]["principal"]
                .as_str()
                .is_some_and(|p| p.ends_with("#alice"));
            l2.lock().unwrap().push(val);
            let sessions = if alice {
                json!([{ "session_id": canary.clone() }])
            } else {
                json!([])
            };
            let mut reply =
                serde_json::to_string(&json!({"status":"ok","result":{"sessions":sessions}}))
                    .unwrap();
            let want = b2.load(std::sync::atomic::Ordering::SeqCst) as usize;
            if want > reply.len() + 10 {
                let base = r#"{"status":"ok","result":{"sessions":[],"pad":""}}"#;
                let pad = "x".repeat(want - base.len());
                reply = format!(r#"{{"status":"ok","result":{{"sessions":[],"pad":"{pad}"}}}}"#);
                assert_eq!(reply.len(), want);
            }
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(b"\n");
        }
    });
    xmsg::executor_forward::install(
        &f.leaf_state.db,
        xmsg::executor_forward::Config {
            approval: None,
            socket: sock,
            read_retention_secs: xmsg::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: xmsg::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );
    G543Exec {
        lines,
        via_rows_at_receipt: via,
        big,
    }
}

async fn g543_proxy(
    target: std::net::SocketAddr,
) -> (std::net::SocketAddr, Arc<AtomicU64>, AbortTask) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicU64::new(0));
    let c2 = count.clone();
    (
        address,
        count,
        AbortTask(tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    break;
                };
                c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut out) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                    }
                });
            }
        })),
    )
}

fn g543_body(sub: &str, request: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "actor": {"iss": "https://mc", "sub": sub, "class": "collector", "grant": "executor_observe"},
        "call": {"request": request}
    }))
    .unwrap()
}
fn g543_req(verb: &str) -> Value {
    json!({"version": 1, "verb": verb, "request_id": format!("g543-{verb}"), "args": {}})
}
fn g543_push(
    f: &RelayFixture,
    id: &str,
    read: xmsg::observe_relay::Kind,
    query: &str,
    hub_targets: Value,
    executor: Value,
) -> Vec<u8> {
    let mut ctrl = policy_control(f);
    ctrl.id = id.into();
    ctrl.read = read;
    ctrl.query = query.into();
    ctrl.collector_spki = Some(f.collector.pin.clone());
    serde_json::to_vec(&json!({
        "control": ctrl,
        "hub_targets": hub_targets,
        "collector_spki": f.collector.pin,
        "executor": executor
    }))
    .unwrap()
}
fn g543_audit(f: &RelayFixture, sql: &str) -> i64 {
    f.leaf_state
        .db
        .lock()
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}
fn g543_has(body: &[u8], token: &str) -> usize {
    String::from_utf8_lossy(body).matches(token).count()
}

#[tokio::test]
async fn g543_effects_never_reach_the_executor() {
    use std::sync::atomic::Ordering::SeqCst;
    use xmsg::observe_relay::Kind;
    let (f, address, _listener) = push_fixture(false).await;
    let canary = format!("CANARY{}", ulid::Ulid::new());
    let exec = g543_exec(&f, canary.clone());
    let (proxy, dials, _p) = g543_proxy(address).await;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["address"] = json!(proxy.to_string());
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    // The node grants every executor right, so only the relay's verb gate stands between an
    // effect and the socket.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!([
            "observe",
            "executor_observe",
            "execute",
            "approve",
            "live_view",
            "pane"
        ]);
    });
    let lines = || exec.lines.lock().unwrap().len();
    // Positive control: list crosses, one dial, one executor line.
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            g543_body("alice", g543_req("list")),
            &[],
        )
        .await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&b));
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["forwarded"],
        true
    );
    assert_eq!((lines(), dials.load(SeqCst)), (1, 1));
    // Encoded `list` is still list (positive): the escape is decoded, not compared raw.
    let escaped = br#"{"actor":{"iss":"https://mc","sub":"alice","class":"collector","grant":"executor_observe"},"call":{"request":{"version":1,"verb":"list","request_id":"g543-esc","args":{}}}}"#;
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            escaped.to_vec(),
            &[],
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!((lines(), dials.load(SeqCst)), (2, 2));

    let effects = [
        "dispatch",
        "stop",
        "approve",
        "approval_review",
        "events",
        "pane",
        "send",
        "steer",
        "interrupt",
        "resume",
        "replace",
        "status",
        "result",
        "LIST",
        "List",
        "list ",
        "Dispatch",
        "DISPATCH",
        "",
    ];
    let mut refused = 0;
    for verb in effects {
        let mut req = g543_req(verb);
        if verb == "pane" {
            req = json!({"version":1,"verb":"pane","request_id":"g543-pane","target":{"kind":"execution","session_id":"s1","generation":1},"args":{},"deadline":null});
        }
        if verb == "events" {
            req["args"] = json!({"max_events": 1, "max_text_bytes": 1});
        }
        // Through the hub.
        let (s, _) = f
            .request(
                &f.collector,
                "POST",
                &f.uri("executor-list"),
                g543_body("alice", req.clone()),
                &[],
            )
            .await;
        assert_eq!(s, 400, "hub verb {verb:?}");
        // Straight at the node, as a forging hub would.
        let push = g543_push(
            &f,
            &format!("g543-{verb}"),
            Kind::ExecutorList,
            "",
            Value::Null,
            serde_json::from_slice(&g543_body("alice", req)).unwrap(),
        );
        let (s, _) = send_push_raw(address, &f.hub, &f.leaf, &push).await;
        assert_eq!(s, 400, "node verb {verb:?}");
        refused += 2;
    }
    // A list with a target.
    let mut t = g543_req("list");
    t["target"] = json!({"session_id": "s1"});
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            g543_body("alice", t.clone()),
            &[],
        )
        .await;
    assert_eq!(s, 400);
    let push = g543_push(
        &f,
        "g543-tgt",
        Kind::ExecutorList,
        "",
        Value::Null,
        serde_json::from_slice(&g543_body("alice", t)).unwrap(),
    );
    assert_eq!(send_push_raw(address, &f.hub, &f.leaf, &push).await.0, 400);
    // Duplicate verb keys at the hub, both orders.
    for dup in [
        r#""verb":"list","verb":"dispatch""#,
        r#""verb":"dispatch","verb":"list""#,
    ] {
        let raw = format!(
            r#"{{"actor":{{"iss":"https://mc","sub":"alice","class":"collector","grant":"executor_observe"}},"call":{{"request":{{"version":1,{dup},"request_id":"g543-dup","args":{{}}}}}}}}"#
        );
        let (s, _) = f
            .request(
                &f.collector,
                "POST",
                &f.uri("executor-list"),
                raw.into_bytes(),
                &[],
            )
            .await;
        assert_eq!(s, 400, "hub dup {dup}");
    }
    // Duplicate verb keys in a forged push: serde_json::Value keeps the last.
    let actor =
        r#"{"iss":"https://mc","sub":"alice","class":"collector","grant":"executor_observe"}"#;
    let ctrl_json = {
        let mut c = policy_control(&f);
        c.id = "g543-pdup".into();
        c.read = Kind::ExecutorList;
        c.query = String::new();
        c.collector_spki = Some(f.collector.pin.clone());
        serde_json::to_string(&c).unwrap()
    };
    let forged = format!(
        r#"{{"control":{ctrl_json},"hub_targets":null,"collector_spki":"{}","executor":{{"actor":{actor},"call":{{"request":{{"version":1,"verb":"list","request_id":"x","args":{{}},"verb":"dispatch"}}}}}}}}"#,
        f.collector.pin
    );
    assert_eq!(
        send_push_raw(address, &f.hub, &f.leaf, forged.as_bytes())
            .await
            .0,
        400
    );
    let before = lines();
    let forged = format!(
        r#"{{"control":{ctrl_json},"hub_targets":null,"collector_spki":"{}","executor":{{"actor":{actor},"call":{{"request":{{"version":1,"verb":"dispatch","request_id":"x","args":{{}},"verb":"list"}}}}}}}}"#,
        f.collector.pin
    );
    let (s, _) = send_push_raw(address, &f.hub, &f.leaf, forged.as_bytes()).await;
    assert_eq!(s, 200);
    assert_eq!(lines(), before + 1);
    {
        let l = exec.lines.lock().unwrap();
        let wire = serde_json::to_string(&l[l.len() - 1]).unwrap();
        assert!(!wire.contains("dispatch"), "{wire}");
    }
    // Smuggled principal or extra fields.
    for extra in [
        json!({"actor": serde_json::from_str::<Value>(actor).unwrap(), "call": {"request": g543_req("list")}, "remote": {"principal": "owner"}}),
        json!({"actor": serde_json::from_str::<Value>(actor).unwrap(), "call": {"request": g543_req("list"), "caller_context": {}}}),
        json!({"actor": serde_json::from_str::<Value>(actor).unwrap(), "call": {"request": {"version":1,"verb":"list","request_id":"r","args":{},"remote":{}}}}),
    ] {
        let (s, _) = f
            .request(
                &f.collector,
                "POST",
                &f.uri("executor-list"),
                serde_json::to_vec(&extra).unwrap(),
                &[],
            )
            .await;
        assert_eq!(s, 400);
        let push = g543_push(&f, "g543-extra", Kind::ExecutorList, "", Value::Null, extra);
        assert_eq!(send_push_raw(address, &f.hub, &f.leaf, &push).await.0, 400);
    }
    // executor on a non-list kind, and a list kind with a query.
    let push = g543_push(
        &f,
        "g543-nonlist",
        Kind::Snapshot,
        "v=2",
        Value::Null,
        serde_json::from_slice(&g543_body("alice", g543_req("list"))).unwrap(),
    );
    assert_eq!(send_push_raw(address, &f.hub, &f.leaf, &push).await.0, 400);
    let push = g543_push(
        &f,
        "g543-q",
        Kind::ExecutorList,
        "v=2",
        Value::Null,
        serde_json::from_slice(&g543_body("alice", g543_req("list"))).unwrap(),
    );
    assert_eq!(send_push_raw(address, &f.hub, &f.leaf, &push).await.0, 400);
    // Other effect kinds and methods at the hub.
    for (m, k) in [
        ("POST", "public-override"),
        ("POST", "executor-call"),
        ("POST", "executor"),
        ("GET", "executor-list"),
        ("POST", "Executor-List"),
        ("POST", "public-override-status"),
    ] {
        let (s, _) = f
            .request(
                &f.collector,
                m,
                &f.uri(k),
                g543_body("alice", g543_req("list")),
                &[],
            )
            .await;
        assert_eq!(s, 400, "{m} {k}");
    }
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &format!("{}?x=1", f.uri("executor-list")),
            g543_body("alice", g543_req("list")),
            &[],
        )
        .await;
    assert_eq!(s, 400);
    // Totals: only the three lists reached the executor; the hub dialled only for them.
    assert_eq!(lines(), 3, "executor lines");
    assert_eq!(dials.load(SeqCst), 2, "hub dials");
    for l in exec.lines.lock().unwrap().iter() {
        assert_eq!(l["request"]["verb"], "list");
    }
    assert_eq!(
        g543_audit(
            &f,
            "SELECT count(*) FROM executor_forward_audit WHERE verb <> 'list'"
        ),
        0
    );
    assert!(refused > 30);
}

#[tokio::test]
async fn g543_targets_grants_audit_and_canary() {
    use std::sync::atomic::Ordering::SeqCst;
    use xmsg::observe_relay::Kind;
    let (f, address, _listener) = push_fixture(false).await;
    let canary = format!("CANARY{}", ulid::Ulid::new());
    let exec = g543_exec(&f, canary.clone());
    let (proxy, dials, _p) = g543_proxy(address).await;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["address"] = json!(proxy.to_string());
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    let lines = || exec.lines.lock().unwrap().len();
    let list = |sub: &str| g543_body(sub, g543_req("list"));
    let mut leaked = 0usize;
    // Positive control: alice sees the canary, relayed equals direct, principal is the collector's.
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("alice"),
            &[],
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(
        g543_has(&b, &canary),
        1,
        "positive control: canary visible to alice"
    );
    let direct = request_to(
        address,
        &f.leaf,
        &f.collector,
        "POST",
        "/fed/v2/executor/call",
        list("alice"),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap(),
        serde_json::from_slice::<Value>(&direct.1).unwrap()
    );
    {
        let l = exec.lines.lock().unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(
            l[0]["remote"]["principal"],
            format!("remote:{}/https://mc#alice", f.collector.node)
        );
        assert_eq!(l[0]["remote"]["peer"], l[1]["remote"]["peer"]);
        assert_eq!(l[0]["remote"]["principal"], l[1]["remote"]["principal"]);
        assert_eq!(l[0]["request"], l[1]["request"]);
        assert!(!serde_json::to_string(&l[0]).unwrap().contains(&f.hub.node));
    }
    // The via row exists when the executor receives the bytes (intent before forward).
    assert_eq!(exec.via_rows_at_receipt.lock().unwrap()[0], 1);
    assert_eq!(g543_audit(&f, &format!("SELECT count(*) FROM executor_forward_audit WHERE phase='intent' AND reason='via:{}'", f.hub.full())), 1);
    // D7 second arm: bob, an actor the executor grants nothing, sees nothing; the hub forwards bob.
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("bob"),
            &[],
        )
        .await;
    assert_eq!(s, 200);
    leaked += g543_has(&b, &canary);
    assert!(
        exec.lines.lock().unwrap().last().unwrap()["remote"]["principal"]
            .as_str()
            .unwrap()
            .ends_with("#bob")
    );
    let n_lines = lines();
    // Node targets, hub targets (incl. empty), and a forged widening push: refused, nothing written.
    let refused = json!({"forwarded": false, "code": "not_found_or_denied"});
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["targets"] = json!(["s1"])
    });
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("alice"),
            &[],
        )
        .await;
    assert_eq!(
        (s, serde_json::from_slice::<Value>(&b).unwrap()),
        (200, refused.clone())
    );
    leaked += g543_has(&b, &canary);
    let push = g543_push(
        &f,
        "g543-widen",
        Kind::ExecutorList,
        "",
        Value::Null,
        serde_json::from_slice(&list("alice")).unwrap(),
    );
    let (s, b) = send_push_raw(address, &f.hub, &f.leaf, &push).await;
    assert_eq!(
        (s, serde_json::from_slice::<Value>(&b).unwrap()),
        (200, refused.clone())
    );
    leaked += g543_has(&b, &canary);
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });
    for t in [json!(["s1"]), json!([])] {
        reload(&f.state, |c| {
            c["peers"][&f.collector.node]["targets"] = t.clone()
        });
        let (s, b) = f
            .request(
                &f.collector,
                "POST",
                &f.uri("executor-list"),
                list("alice"),
                &[],
            )
            .await;
        assert_eq!(
            (s, serde_json::from_slice::<Value>(&b).unwrap()),
            (200, refused.clone()),
            "hub targets {t}"
        );
        leaked += g543_has(&b, &canary);
    }
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]
            .as_object_mut()
            .unwrap()
            .remove("targets");
    });
    assert_eq!(lines(), n_lines, "targets arms wrote to the executor");
    // Node entry without executor_observe: refused, nothing written.
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe"])
    });
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("alice"),
            &[],
        )
        .await;
    assert_eq!(
        (s, serde_json::from_slice::<Value>(&b).unwrap()),
        (200, refused.clone())
    );
    leaked += g543_has(&b, &canary);
    // (Node entry without observe: refused by the peers loader, "executor_observe requires observe".)
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"])
    });
    assert_eq!(lines(), n_lines);
    // Hub entry without executor_observe: 403, zero dials.
    let d0 = dials.load(SeqCst);
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe"])
    });
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("alice"),
            &[],
        )
        .await;
    assert_eq!(s, 403);
    assert_eq!(
        dials.load(SeqCst),
        d0,
        "hub dialled without executor_observe"
    );
    reload(&f.state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"])
    });
    // A failed intent row is fail-closed: nothing written.
    f.leaf_state.db.lock().unwrap().execute_batch(
        "CREATE TEMP TRIGGER g543_fail BEFORE INSERT ON executor_forward_audit WHEN NEW.phase='intent' BEGIN SELECT RAISE(ABORT,'g543'); END;").unwrap();
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("alice"),
            &[],
        )
        .await;
    assert_eq!(
        (s, serde_json::from_slice::<Value>(&b).unwrap()),
        (200, refused.clone())
    );
    leaked += g543_has(&b, &canary);
    assert_eq!(lines(), n_lines, "failed audit still forwarded");
    f.leaf_state
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER g543_fail;")
        .unwrap();
    // Positive control again after the arms: alice sees the canary.
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            list("alice"),
            &[],
        )
        .await;
    assert_eq!(
        g543_has(&b, &canary),
        1,
        "final control {s} {}",
        String::from_utf8_lossy(&b)
    );
    assert_eq!(leaked, 0, "canary leaked");
}

#[tokio::test]
async fn g543_bounds_and_leaf_refusal() {
    use std::sync::atomic::Ordering::SeqCst;
    let (f, address, _listener) = push_fixture(false).await;
    let exec = g543_exec(&f, format!("CANARY{}", ulid::Ulid::new()));
    let (proxy, dials, _p) = g543_proxy(address).await;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["address"] = json!(proxy.to_string());
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    reload(&f.leaf_state, |c| {
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    // 8 KiB request bound: exactly 8192 crosses, 8193 does not and is never dialled.
    let sized = |n: usize| {
        let base = g543_body(
            "alice",
            json!({"version":1,"verb":"list","request_id":"r","args":{"p":""}}),
        );
        let pad = "x".repeat(n - base.len());
        let b = g543_body(
            "alice",
            json!({"version":1,"verb":"list","request_id":"r","args":{"p":pad}}),
        );
        assert_eq!(b.len(), n);
        b
    };
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            sized(8192),
            &[],
        )
        .await;
    assert_eq!(s, 200);
    let d0 = dials.load(SeqCst);
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            sized(8193),
            &[],
        )
        .await;
    assert_eq!(s, 400);
    assert_eq!(dials.load(SeqCst), d0);
    // Reply bound: an executor reply at the node's cap crosses the hub intact.
    let max = xmsg::executor_forward::MAX_REPLY_BYTES;
    exec.big.store(max as u64, SeqCst);
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            g543_body("alice", g543_req("list")),
            &[],
        )
        .await;
    assert_eq!(s, 200);
    assert!(
        b.len() > 256 * 1024,
        "reply at MAX_REPLY_BYTES must exceed MAX_BYTES: {}",
        b.len()
    );
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["forwarded"], true);
    // One byte over at the executor: never forwarded as a reply.
    exec.big.store(max as u64 + 1, SeqCst);
    let (s, b) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            g543_body("alice", g543_req("list")),
            &[],
        )
        .await;
    assert_eq!(s, 200);
    assert!(b.len() < 1024, "{}", b.len());
    exec.big.store(0, SeqCst);
    // D2: a leaf target refuses executor-list, pending == 0 sampled throughout, no control received.
    reload(&f.state, |c| c["peers"][&f.leaf.node]["leaf"] = json!(true));
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    let before = gates
        .controls_received
        .load(std::sync::atomic::Ordering::Relaxed);
    let d0 = dials.load(SeqCst);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let samples = Arc::new(AtomicU64::new(0));
    let sampler = {
        let (stop, peak, samples, hub) =
            (stop.clone(), peak.clone(), samples.clone(), f.state.clone());
        tokio::spawn(async move {
            while !stop.load(SeqCst) {
                peak.fetch_max(
                    xmsg::observe_relay::test_hooks::pending(&hub) as u64,
                    SeqCst,
                );
                samples.fetch_add(1, SeqCst);
                tokio::task::yield_now().await;
            }
        })
    };
    let (s, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            g543_body("alice", g543_req("list")),
            &[],
        )
        .await;
    stop.store(true, SeqCst);
    sampler.await.unwrap();
    assert_eq!(s, 501);
    assert!(samples.load(SeqCst) > 0);
    assert_eq!(peak.load(SeqCst), 0, "pending rose during the leaf request");
    assert_eq!(
        gates
            .controls_received
            .load(std::sync::atomic::Ordering::Relaxed),
        before
    );
    assert_eq!(dials.load(SeqCst), d0);
}

#[tokio::test]
async fn rs1b_forging_node_executor_list_and_relay_recheck() {
    // P2a (M16): a forging node returning an invalid body on executor-list push is refused 400.
    let f = RelayFixture::new().await;
    let (fake_addr, _fake_task, _) = g538_fake_node(
        &f.leaf,
        f.leaf_state.current_peers(),
        200,
        br#"{"unexpected":true}"#.to_vec(),
        false,
    )
    .await;
    reload(&f.state, |c| {
        c["peers"][&f.leaf.node]["leaf"] = json!(false);
        c["peers"][&f.leaf.node]["address"] = json!(fake_addr.to_string());
        c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
    });
    let (s_forge, _) = f
        .request(
            &f.collector,
            "POST",
            &f.uri("executor-list"),
            g543_body("alice", g543_req("list")),
            &[],
        )
        .await;
    assert_eq!(s_forge, 400);

    // P2b (M15): peers reloaded between admission and executor forward refires leaf_current and writes 0 lines.
    let (f, _addr, _listener) = push_fixture(false).await;
    let exec = g543_exec(&f, "can-p2".into());
    for s in [&f.state, &f.leaf_state] {
        reload(s, |c| {
            c["peers"][&f.collector.node]["allow"] = json!(["observe", "executor_observe"]);
        });
    }
    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    gates.before_executor_forward.arm(1);
    let uri = f.uri("executor-list");
    let req_fut = f.request(
        &f.collector,
        "POST",
        &uri,
        g543_body("alice", g543_req("list")),
        &[],
    );
    let race_fut = async {
        gates.before_executor_forward.wait_for(1).await;
        reload(&f.leaf_state, |c| {
            c["peers"][&f.collector.node]["allow"] = json!(["observe"]);
        });
        gates.before_executor_forward.release();
    };
    let ((s_recheck, b_recheck), ()) = tokio::join!(req_fut, race_fut);
    assert_eq!(s_recheck, 200);
    let v: Value = serde_json::from_slice(&b_recheck).unwrap();
    assert_eq!(v["forwarded"], false);
    assert_eq!(v["code"], "not_found_or_denied");
    assert!(exec.lines.lock().unwrap().is_empty());
}

#[tokio::test]
async fn public_body_queue_rechecks_consent_before_posting() {
    use xmsg::public_selection::{self, Action, Activation, Key, Source};

    let f = RelayFixture::new().await;
    let cfg = g538_seed_public(&f, "synthetic reply");
    for state in [&f.state, &f.leaf_state] {
        reload(state, |c| {
            c["peers"][&f.collector.node]["observe_transcript"] = json!(true);
            c["peers"][&f.collector.node]["observe_public"] = json!(true);
        });
    }
    let key = Key::new("s1", "g1");
    let now = xmsg::storage::now_epoch_secs();
    let canary = "synthetic-public-body-at-queue-post";
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        xmsg::message_body::capture(&db, "m-pub", canary, now).unwrap();
        assert_eq!(
            public_selection::stamp(&db, "body:m-pub", std::slice::from_ref(&key)).unwrap(),
            1
        );
    }
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let uri = format!("{}?v=2&message_id=m-pub&audience=public", f.uri("message"));
    let read = || f.request(&f.collector, "GET", &uri, vec![], &[]);
    let (status, bytes) = read().await;
    assert_eq!(status, 200);
    assert_eq!(g538_count(&bytes, canary), 1);

    let gates = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    gates.before_send.arm(1);
    let withdraw = async {
        tokio::time::timeout(Duration::from_secs(4), gates.before_send.wait_for(1))
            .await
            .expect("queue answer reached the transport barrier");
        {
            let mut db = f.leaf_state.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &key,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "owner",
                now,
            )
            .unwrap();
            let root = &cfg.public_roots[0];
            public_selection::reconcile(
                &mut db,
                &cfg,
                &[g538_obs(root, "s1", "g1"), g538_obs(root, "s2", "g2")],
                now,
            )
            .unwrap();
        }
        gates.before_send.release();
    };
    let ((status, bytes), ()) = tokio::join!(read(), withdraw);
    assert_eq!(
        status, 403,
        "withdrawal must refuse the queued answer before posting"
    );
    assert_eq!(g538_count(&bytes, canary), 0);
    worker.stop().await;
}

#[tokio::test]
async fn history_relay_keeps_origin_thread_and_frozen_cursor() {
    use xmsg::observe_export::{HistoryExport, HistoryQuery};

    let f = RelayFixture::new().await;
    let seed = |index: u8, thread: &str| {
        f._observer.publish(vec![xmsg::observe::Observation {
            kind: "message_recorded".into(),
            from: Some(format!("sender@{}", f.leaf.node)),
            to: Some(format!("receiver@{}", f.leaf.node)),
            thread_id: Some(thread.into()),
            message_id: Some(format!("record-{index}")),
            body_availability: "not_recorded".into(),
            ..Default::default()
        }]);
        assert!(f._observer.flush_for_test(Duration::from_secs(3)));
    };
    seed(1, "history-thread");
    seed(2, "history-thread");
    seed(3, "other-thread");
    let worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let request_uri = |cursor: Option<&str>| {
        let mut url = reqwest::Url::parse(&format!(
            "https://fixture.invalid/{}",
            f.uri("history").trim_start_matches('/')
        ))
        .unwrap();
        {
            let mut p = url.query_pairs_mut();
            p.append_pair("v", "1")
                .append_pair("thread", "history-thread")
                .append_pair("limit", "1");
            if let Some(cursor) = cursor {
                p.append_pair("before", cursor);
            }
        }
        format!("{}?{}", url.path(), url.query().unwrap())
    };
    let get = async |uri: String| {
        let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice::<HistoryExport>(&body).unwrap()
    };
    let tail = get(request_uri(None)).await;
    assert_eq!(tail.node, f.leaf.node);
    assert_eq!(tail.v, 1);
    assert!(!tail.end_of_available_history);
    assert_eq!(tail.events[0].message_id.as_deref(), Some("record-2"));
    let query = HistoryQuery {
        v: 1,
        thread: "history-thread".into(),
        limit: 1,
        before: None,
    };
    assert!(tail.validate(&f.hub.node, &query).is_err());
    let older_uri = request_uri(tail.before.as_deref());
    let dropped = get(older_uri.clone()).await;
    seed(4, "history-thread");
    let back = get(older_uri.clone()).await;
    assert_eq!(
        serde_json::to_value(dropped).unwrap(),
        serde_json::to_value(&back).unwrap()
    );
    assert_eq!(back.watermark, tail.watermark);
    assert_eq!(back.events[0].message_id.as_deref(), Some("record-1"));
    assert!(back.before.is_none());
    assert!(back.end_of_available_history);
    let mut token: Value = serde_json::from_str(tail.before.as_deref().unwrap()).unwrap();
    token["cursor"]["epoch"] = json!("prior-registration");
    let reset = get(request_uri(Some(&token.to_string()))).await;
    assert!(reset.gap);
    assert!(!reset.end_of_available_history);
    assert!(reset.events.is_empty());

    seed(8, "expired-thread");
    let day_eight = xmsg::storage::now_epoch_secs() - 8 * 86_400;
    {
        let journal = rusqlite::Connection::open(f._dir.path().join("journal.sqlite")).unwrap();
        assert_eq!(
            journal
                .execute(
                    "UPDATE observer_events SET payload=json_set(payload,'$.observed_at',?1)
                 WHERE json_extract(payload,'$.thread_id')='expired-thread'",
                    [day_eight],
                )
                .unwrap(),
            1
        );
        let db = f.leaf_state.db.lock().unwrap();
        db.execute(
            "INSERT INTO message_bodies VALUES ('record-8',?1,'retained body',0)",
            [day_eight],
        )
        .unwrap();
        assert_eq!(
            xmsg::message_body::install(&db, Some(30 * 86_400)).unwrap(),
            0
        );
    }
    let expired = get(request_uri(None).replace("history-thread", "expired-thread")).await;
    assert!(expired.events.is_empty());
    assert!(expired.before.is_none());
    assert!(!expired.gap);
    assert!(expired.end_of_available_history);

    drop(worker);
    reload(&f.leaf_state, |config| {
        config["peers"][&f.collector.node]["targets"] = json!([format!("sender@{}", f.leaf.node)]);
    });
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let (status, _) = f
        .request(&f.collector, "GET", &older_uri, vec![], &[])
        .await;
    assert!(
        matches!(status, 400 | 403),
        "scope change must refuse the old cursor, got {status}"
    );
}

#[tokio::test]
async fn history_relay_distinguishes_unavailable_and_explicit_legacy() {
    let f = RelayFixture::new().await;
    let uri = format!("{}?v=1&thread=example&limit=1", f.uri("history"));
    let response = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(response.0, 503);
    let caller = f.request(&f.collector, "GET", &uri, vec![], &[]);
    let leaf = async {
        let request = control(&f).await;
        let answer = f
            .request(
                &f.leaf,
                "POST",
                &format!(
                    "/fed/v2/observe/relay/answer/{}",
                    request["id"].as_str().unwrap()
                ),
                vec![],
                &[
                    ("xmsg-observe-kind", "history"),
                    ("xmsg-observe-status", "unsupported"),
                ],
            )
            .await;
        assert_eq!(answer.0, 501);
    };
    let (response, ()) = tokio::join!(caller, leaf);
    assert_eq!(response.0, 501);
}

#[tokio::test]
async fn text_batch_uses_one_control_for_a_capable_leaf() {
    use std::sync::atomic::Ordering;
    let f = RelayFixture::new().await;
    for state in [&f.state, &f.leaf_state] {
        reload(state, |config| {
            config["peers"][&f.collector.node]["observe_transcript"] = json!(true);
        });
    }
    {
        let db = f.leaf_state.db.lock().unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        for id in ["m-one", "m-two"] {
            db.execute(
                "INSERT INTO message_bodies VALUES (?1,?2,?3,0)",
                rusqlite::params![id, xmsg::storage::now_epoch_secs(), id],
            )
            .unwrap();
        }
    }
    let _worker =
        xmsg::observe_relay::test_hooks::start_worker(f.leaf_state.clone(), f.hub.node.clone());
    let controls = xmsg::observe_relay::test_hooks::controls(&f.leaf_state);
    let before = controls.controls_received.load(Ordering::Acquire);
    let body =
        serde_json::to_vec(&json!({"v":2,"items":[{"message_id":"m-one"},{"message_id":"m-two"}]}))
            .unwrap();
    let (status, bytes) = f
        .request(&f.collector, "POST", &f.texts_uri(), body, &[])
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["node"], f.leaf.node);
    assert_eq!(result["items"][0]["body"]["text"], "m-one");
    assert_eq!(result["items"][1]["body"]["text"], "m-two");
    assert_eq!(
        controls.controls_received.load(Ordering::Acquire) - before,
        1
    );
    xmsg::message_body::install(&f.leaf_state.db.lock().unwrap(), None).unwrap();
    let (status, bytes) = f
        .request(
            &f.collector,
            "POST",
            &f.texts_uri(),
            serde_json::to_vec(&json!({"v":2,"items":[{"message_id":"m-one"}]})).unwrap(),
            &[],
        )
        .await;
    assert_eq!(status, 200);
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["items"][0]["status"], "capture_disabled");
    assert!(result["items"][0].get("body").is_none());
    let uri = format!("{}?v=2&message_id=m-one", f.uri("message"));
    let (status, body) = f.request(&f.collector, "GET", &uri, vec![], &[]).await;
    assert_eq!(status, 403);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "capture_disabled"
    );
}

#[tokio::test]
async fn legacy_leaf_can_refuse_the_batch_as_one_control() {
    let f = RelayFixture::new().await;
    reload(&f.state, |config| {
        config["peers"][&f.collector.node]["observe_transcript"] = json!(true);
    });
    let uri = f.texts_uri();
    let body =
        serde_json::to_vec(&json!({"v":2,"items":[{"message_id":"m-one"},{"message_id":"m-two"}]}))
            .unwrap();
    let caller = f.request(&f.collector, "POST", &uri, body, &[]);
    let old_leaf = async {
        let query = control(&f).await;
        assert_eq!(query["read"], "texts");
        let (status, _) = f
            .request(
                &f.leaf,
                "POST",
                &format!(
                    "/fed/v2/observe/relay/answer/{}",
                    query["id"].as_str().unwrap()
                ),
                vec![],
                &[
                    ("xmsg-observe-kind", "texts"),
                    ("xmsg-observe-status", "unsupported"),
                ],
            )
            .await;
        assert_eq!(status, 501);
    };
    let (answer, ()) = tokio::join!(caller, old_leaf);
    assert_eq!(answer.0, 501);
    assert_eq!(xmsg::observe_relay::test_hooks::pending(&f.state), 0);
}

#[derive(Default)]
struct TextAuditCommitState {
    attempts: std::sync::atomic::AtomicUsize,
    release: Mutex<bool>,
    wake: std::sync::Condvar,
    hold_at: Option<usize>,
    reject: bool,
}

struct TextAuditCommitProbe<'a> {
    db: &'a Mutex<rusqlite::Connection>,
    state: Box<TextAuditCommitState>,
}

impl<'a> TextAuditCommitProbe<'a> {
    fn install(f: &'a RelayFixture, hold_at: Option<usize>, reject: bool) -> Self {
        let probe = Self {
            db: &f.leaf_state.db,
            state: Box::new(TextAuditCommitState {
                hold_at,
                reject,
                ..Default::default()
            }),
        };
        let db = probe.db.lock().unwrap();
        // The boxed callback state stays alive and the hook is removed under the same DB guard.
        unsafe {
            rusqlite::ffi::sqlite3_commit_hook(
                db.handle(),
                Some(probe_text_audit_commit),
                std::ptr::from_ref(probe.state.as_ref()).cast_mut().cast(),
            );
        }
        probe
    }

    fn attempts(&self) -> usize {
        self.state
            .attempts
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

unsafe extern "C" fn probe_text_audit_commit(context: *mut std::ffi::c_void) -> std::ffi::c_int {
    let state = unsafe { &*context.cast::<TextAuditCommitState>() };
    let attempt = state
        .attempts
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1;
    if state.hold_at == Some(attempt) {
        let released = state.release.lock().unwrap();
        let _wait = state
            .wake
            .wait_timeout_while(released, Duration::from_secs(10), |released| !*released);
    }
    i32::from(state.reject)
}

impl Drop for TextAuditCommitProbe<'_> {
    fn drop(&mut self) {
        *self.state.release.lock().unwrap() = true;
        self.state.wake.notify_all();
        let db = self.db.lock().unwrap();
        unsafe {
            rusqlite::ffi::sqlite3_commit_hook(db.handle(), None, std::ptr::null_mut());
        }
    }
}

async fn request_text_batch(f: &RelayFixture, query: Vec<u8>) -> (u16, Vec<u8>) {
    tokio::time::timeout(
        Duration::from_secs(8),
        f.request(&f.collector, "POST", &f.texts_uri(), query, &[]),
    )
    .await
    .expect("text batch did not return within the fixture bound")
}

fn seed_text_audit_body(f: &RelayFixture) {
    let db = f.leaf_state.db.lock().unwrap();
    xmsg::message_body::install(&db, Some(3600)).unwrap();
    db.execute(
        "INSERT INTO message_bodies VALUES ('m-one', ?1, 'kept inside the leaf', 0)",
        [xmsg::storage::now_epoch_secs()],
    )
    .unwrap();
}

#[tokio::test]
async fn text_batch_audit_commit_failure_never_releases_items() {
    let (f, _, _listener) = push_fixture(false).await;
    seed_text_audit_body(&f);
    let query = br#"{"v":2,"items":[{"message_id":"m-one"}]}"#.to_vec();
    {
        let probe = TextAuditCommitProbe::install(&f, None, true);
        let (status, response) = request_text_batch(&f, query.clone()).await;
        assert_eq!(probe.attempts(), 1);
        assert_eq!(status, 503);
        assert_eq!(
            serde_json::from_slice::<Value>(&response).unwrap(),
            json!({"error":"unreachable"})
        );
    }
    {
        let db = f.leaf_state.db.lock().unwrap();
        let rows: i64 = db
            .query_row("SELECT count(*) FROM message_body_audit", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }
    let (status, bytes) = request_text_batch(&f, query).await;
    assert_eq!(status, 200);
    let page: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["items"][0]["body"]["text"], "kept inside the leaf");
}

#[tokio::test]
async fn text_batch_stalled_audit_commit_releases_hub_slot() {
    let (f, _, _listener) = push_fixture(false).await;
    seed_text_audit_body(&f);
    let query = br#"{"v":2,"items":[{"message_id":"m-one"}]}"#.to_vec();
    let metrics = xmsg::observe_relay::test_hooks::controls(&f.state);
    {
        let probe = TextAuditCommitProbe::install(&f, Some(1), false);
        let (status, bytes) = request_text_batch(&f, query.clone()).await;
        assert_eq!(probe.attempts(), 1);
        assert_eq!(status, 503);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error":"unreachable"})
        );
        assert_eq!(
            metrics
                .deadline_expiries
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            xmsg::observe_relay::test_hooks::reservations(&f.state),
            (0, 0)
        );
    }
    assert_eq!(request_text_batch(&f, query).await.0, 200);
}

#[tokio::test]
async fn text_batch_above_legacy_push_cap_uses_its_own_ingress() {
    let (f, address, _listener) = push_fixture(false).await;
    let items: Vec<_> = (0..100)
        .map(|i| {
            json!({
                "message_id": format!("m-{i:03}-{}", "x".repeat(240)),
            })
        })
        .collect();
    let query = json!({"v":2,"items":items}).to_string();
    let raw = g538_body(
        &f,
        &f.hub,
        xmsg::observe_relay::Kind::Texts,
        &query,
        Value::Null,
    );
    assert!(raw.len() > 8192 + 16 * 1024);
    assert_eq!(send_push_raw(address, &f.hub, &f.leaf, &raw).await.0, 400);

    let metrics = xmsg::observe_relay::test_hooks::controls(&f.state);
    let probe = TextAuditCommitProbe::install(&f, Some(2), false);
    let started = std::time::Instant::now();
    let (status, bytes) = request_text_batch(&f, query.into_bytes()).await;
    let commits = probe.attempts();
    drop(probe);
    assert_eq!(
        status,
        200,
        "elapsed={:?}; hub deadline expired={}; response={}",
        started.elapsed(),
        metrics
            .deadline_expiries
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0,
        String::from_utf8_lossy(&bytes)
    );
    assert_eq!(commits, 1);
    let page: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["node"], f.leaf.node);
    assert_eq!(page["items"].as_array().unwrap().len(), 100);
    let db = f.leaf_state.db.lock().unwrap();
    let mut statement = db
        .prepare(
            "SELECT peer, route, message_id, disposition, response_bytes
         FROM message_body_audit ORDER BY sequence",
        )
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    for item in &items {
        let row = rows.next().unwrap().expect("one audit row per text item");
        assert_eq!(row.get::<_, String>(0).unwrap(), f.collector.node);
        assert_eq!(
            row.get::<_, String>(1).unwrap(),
            format!("relay:{}", f.hub.full())
        );
        assert_eq!(
            row.get::<_, String>(2).unwrap(),
            item["message_id"].as_str().unwrap()
        );
        assert_eq!(row.get::<_, String>(3).unwrap(), "disabled");
        assert_eq!(row.get::<_, i64>(4).unwrap(), 0);
    }
    assert!(rows.next().unwrap().is_none());
}
