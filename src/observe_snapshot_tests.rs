use crate::fed::{AuthenticatedPeer, FedState, PeersMap, RateLimiter};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::Duration;
use tower::ServiceExt;

#[derive(Clone, Copy)]
enum Cache {
    Svc,
    Agy,
    Pi,
}

impl Cache {
    fn name(self) -> &'static str {
        match self {
            Self::Svc => "svc",
            Self::Agy => "agy",
            Self::Pi => "pi",
        }
    }
}

struct PostAuthFixture {
    state: Arc<FedState>,
    router: axum::Router,
    controls: Arc<crate::observe_fed::test_hooks::Controls>,
}

pub(crate) fn inventory_fixture(connection: rusqlite::Connection) -> Arc<FedState> {
    PostAuthFixture::with_connection(connection).state
}

impl PostAuthFixture {
    fn new() -> Self {
        Self::with_connection(rusqlite::Connection::open_in_memory().unwrap())
    }

    fn with_connection(connection: rusqlite::Connection) -> Self {
        Self::with_options(connection, Vec::new(), false)
    }

    fn with_options(
        connection: rusqlite::Connection,
        sessions_dirs: Vec<std::path::PathBuf>,
        observe_labels: bool,
    ) -> Self {
        let pin = format!("sha256:{}", "a".repeat(64));
        let peers = Arc::new(
            PeersMap::load_from_json(
                &json!({"collector": {
                    "address":"127.0.0.1:1", "pin":pin, "allow":["observe"],
                    "observe_labels": observe_labels
                }})
                .to_string(),
            )
            .unwrap(),
        );
        crate::storage::init_db(&connection).unwrap();
        let state = Arc::new(FedState {
            discovery: Default::default(),
            node_name: "post-auth.node".into(),
            peers: peers.into(),
            cert_der: Vec::new(),
            cert_chain_der: Vec::new(),
            key_der: Vec::new(),
            rate_limiter: Arc::new(RateLimiter::new(60, 20)),
            db: Arc::new(Mutex::new(connection)),
            sessions_dirs,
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
        });
        let router = crate::observe_fed::router(state.clone());
        let controls = crate::observe_fed::test_hooks::controls(&state);
        Self {
            state,
            router,
            controls,
        }
    }

    async fn snapshot(&self, query: &str) -> (u16, Value) {
        self.snapshot_labels(query, false).await
    }

    async fn snapshot_labels(&self, query: &str, details: bool) -> (u16, Value) {
        let peers = self.state.current_peers();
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
        let mut request = Request::builder();
        if details {
            request = request.header(crate::observe_export::LABEL_HEADER, "1");
        }
        let request = request
            .uri(format!("/fed/v2/observe/snapshot{query}"))
            .extension(peer)
            .extension(crate::observe_fed::TlsAdmission { peers, config })
            .body(Body::empty())
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn populate(&self, cache: Cache) {
        let now = crate::storage::now_epoch_secs();
        match cache {
            Cache::Svc => {
                let mut store = self.state.svc_store.write().unwrap();
                for index in 0..300 {
                    let name = format!("service{index}");
                    store.insert(
                        name.clone(),
                        crate::svc::SvcSessionInfo {
                            session_id: name.clone(),
                            name,
                            pid: 0,
                            starttime: "fixture".into(),
                            cwd: String::new(),
                            registered_at: now,
                            token: 0,
                            liveness: None,
                        },
                    );
                }
            }
            Cache::Agy => {
                let mut store = self.state.agy_store.write().unwrap();
                for index in 0..300 {
                    let id = format!("{index:08x}-aaaa-4111-8111-111111111111");
                    store.insert(
                        id.clone(),
                        crate::agy::AgySessionInfo::new(id, 0, "fixture".into(), None),
                    );
                }
            }
            Cache::Pi => {
                let mut store = self.state.pi_store.write().unwrap();
                for index in 0..300 {
                    let id = format!("{index:08x}-bbbb-4111-8111-111111111111");
                    store.insert(
                        id.clone(),
                        crate::pi::PiSessionInfo {
                            session_id: id,
                            name: Some("fixture".into()),
                            pid: 0,
                            starttime: "fixture".into(),
                            cwd: String::new(),
                            registered_at: now,
                            reg: String::new(),
                        },
                    );
                }
            }
        }
    }
}

fn hold_writer<T>(
    store: &RwLock<T>,
    ready: tokio::sync::oneshot::Sender<()>,
    release: mpsc::Receiver<()>,
) {
    let _guard = store.write().unwrap();
    ready.send(()).unwrap();
    release
        .recv_timeout(Duration::from_secs(7))
        .expect("fixture cache writer was not released");
}

async fn source_bound(cache: Cache) {
    let fixture = PostAuthFixture::new();
    fixture.populate(cache);
    let (status, page) = fixture.snapshot("?v=2").await;
    assert_eq!(
        status,
        200,
        "{} cache positive snapshot was refused",
        cache.name()
    );
    assert_eq!(page["available"], "partial");
    assert_eq!(page["endpoints"].as_array().unwrap().len(), 200);
    assert_eq!(page["truncated"], true);
    assert_eq!(
        fixture.controls.snapshot_candidates.load(Ordering::SeqCst),
        201,
        "{} cache source work exceeded 201 rows",
        cache.name()
    );
}

async fn nonblocking_cache(cache: Cache) {
    let fixture = PostAuthFixture::new();
    let state = fixture.state.clone();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder = tokio::task::spawn_blocking(move || match cache {
        Cache::Svc => hold_writer(&state.svc_store, ready_tx, release_rx),
        Cache::Agy => hold_writer(&state.agy_store.sessions, ready_tx, release_rx),
        Cache::Pi => hold_writer(&state.pi_store, ready_tx, release_rx),
    });
    tokio::time::timeout(Duration::from_secs(2), ready_rx)
        .await
        .expect("fixture cache writer did not acquire its lock")
        .unwrap();
    let (status, page) = fixture.snapshot("?v=2").await;
    release_tx.send(()).unwrap();
    holder.await.unwrap();
    assert_eq!(
        status,
        200,
        "snapshot waited on {} cache write lock",
        cache.name()
    );
    assert_eq!(page["available"], "partial");
    assert_eq!(
        fixture.snapshot("?v=2").await.0,
        200,
        "released cache lock did not recover"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_rejects_unsupported_versions_after_auth() {
    let fixture = PostAuthFixture::new();
    let (status, page) = fixture.snapshot("?v=2").await;
    assert_eq!(status, 200);
    assert_eq!(page["v"], 2);
    assert_eq!(page["available"], "partial");
    assert_eq!(
        fixture.snapshot("?v=1").await.0,
        400,
        "snapshot accepted v=1 after authentication"
    );
    assert_eq!(
        fixture.snapshot("").await.0,
        400,
        "snapshot accepted omitted v after authentication"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn svc_cache_source_work_is_bounded() {
    source_bound(Cache::Svc).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_cache_source_work_is_bounded() {
    source_bound(Cache::Agy).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_cache_source_work_is_bounded() {
    source_bound(Cache::Pi).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn svc_cache_read_is_nonblocking() {
    nonblocking_cache(Cache::Svc).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_cache_read_is_nonblocking() {
    nonblocking_cache(Cache::Agy).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_cache_read_is_nonblocking() {
    nonblocking_cache(Cache::Pi).await;
}

#[tokio::test]
async fn observe_snapshot_publishes_and_masks_live_session_context() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = PostAuthFixture::with_connection(
        rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap(),
    );
    let id = "00000000-bbbb-4111-8111-111111111111";
    fixture.populate(Cache::Pi);
    {
        let db = fixture.state.db.lock().unwrap();
        crate::storage::mark_live(&db, id, "pi", crate::storage::now_epoch_secs()).unwrap();
        db.execute(
            "INSERT INTO session_context VALUES (?1,'pi',?1,?2,?3,1)",
            rusqlite::params![
                id,
                crate::storage::now_epoch_secs(),
                json!({"task": "example", "branch": "public-feature"}).to_string()
            ],
        )
        .unwrap();
    }
    let endpoint = |page: Value| {
        page["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|endpoint| endpoint["id"] == format!("{id}@post-auth.node"))
            .unwrap()
            .clone()
    };
    let (status, page) = fixture.snapshot("?v=2").await;
    assert_eq!(status, 200);
    assert_eq!(endpoint(page)["context"]["task"], "example");
    {
        let db = fixture.state.db.lock().unwrap();
        db.execute(
            "INSERT INTO session_context_mask VALUES ('observe','task')",
            [],
        )
        .unwrap();
    }
    let (_, page) = fixture.snapshot("?v=2").await;
    let masked = endpoint(page);
    assert!(masked["context"].get("task").is_none());
    assert_eq!(masked["context"]["branch"], "public-feature");
    {
        let db = fixture.state.db.lock().unwrap();
        db.execute(
            "INSERT INTO session_context_mask VALUES ('observe','*')",
            [],
        )
        .unwrap();
    }
    let (_, page) = fixture.snapshot("?v=2").await;
    assert!(endpoint(page).get("context").is_none());
}

const LIVE_CLAUDE: &str = "00000000-cccc-4111-8111-111111111111";

/// A Claude session with a live claim and a named session file, on a fixture whose collector
/// grant does or does not carry `observe_labels`.
fn live_claude_fixture(
    temp: &tempfile::TempDir,
    released: bool,
    observe_labels: bool,
    name_source: Option<&str>,
) -> PostAuthFixture {
    let sessions = temp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let mut entry = json!({
        "pid": 4242, "sessionId": LIVE_CLAUDE, "name": "synthetic-live",
        "cwd": "/synthetic", "status": "busy", "kind": "interactive",
        "startedAt": 1, "updatedAt": 1, "procStart": "fixture-start",
        "messagingSocketPath": temp.path().join("msg").join("4242.sock")
    });
    if name_source != Some("user") {
        entry["name"] =
            json!("Synthetic first instruction: compare the long checklist with the draft.");
    }
    if let Some(name_source) = name_source {
        entry["nameSource"] = json!(name_source);
    }
    std::fs::write(sessions.join("4242.json"), entry.to_string()).unwrap();
    let fixture = PostAuthFixture::with_options(
        rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap(),
        vec![sessions],
        observe_labels,
    );
    {
        let db = fixture.state.db.lock().unwrap();
        let now = crate::storage::now_epoch_secs();
        db.execute(
            "INSERT INTO instance_claims VALUES (?1,4242,'fixture-start',1,?2,?3)",
            rusqlite::params![LIVE_CLAUDE, released as i64, now],
        )
        .unwrap();
        if released {
            crate::storage::mark_live(&db, LIVE_CLAUDE, "claude", now).unwrap();
        } else {
            crate::claim::sync_claims_db(
                &db,
                &fixture.state.agy_config.proc_root,
                &fixture.state.sessions_dirs,
                "post-auth.node",
            )
            .unwrap();
        }
    }
    fixture
}

fn endpoint(page: &Value, id: &str) -> Option<Value> {
    page["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|endpoint| endpoint["id"] == format!("{id}@post-auth.node"))
        .cloned()
}

#[tokio::test]
async fn live_claude_claim_exports_registered_and_labelled() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, true, Some("user"));
    let (status, page) = fixture.snapshot("?v=2&labels=true").await;
    assert_eq!(status, 200);
    let row = endpoint(&page, LIVE_CLAUDE).expect("live claim missing from snapshot");
    assert_eq!(row["state"], "registered");
    assert_eq!(row["harness"], "claude");
    assert_eq!(row["label"], "synthetic");
}

#[tokio::test]
async fn live_claude_file_name_is_not_a_label() {
    for source in [
        None,
        Some("generated"),
        Some("peer"),
        Some(""),
        Some("user"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let fixture = live_claude_fixture(&temp, false, true, source);
        let (status, page) = fixture.snapshot("?v=2&labels=true").await;
        assert_eq!(status, 200);
        let row = endpoint(&page, LIVE_CLAUDE).expect("live claim missing from snapshot");
        assert_eq!(row["state"], "registered");
        assert_eq!(
            row["label"], "synthetic",
            "registry name from {source:?} became a label"
        );
    }
}

#[tokio::test]
async fn live_claude_label_needs_observe_labels() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, false, Some("user"));
    for query in ["?v=2&labels=true", "?v=2"] {
        let (status, page) = fixture.snapshot(query).await;
        assert_eq!(status, 200);
        let row = endpoint(&page, LIVE_CLAUDE).expect("live claim missing from snapshot");
        assert_eq!(row["state"], "registered");
        assert!(
            row.get("label").is_none(),
            "label leaked without observe_labels"
        );
    }
}

#[tokio::test]
async fn released_claude_claim_exports_seen() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, true, true, Some("user"));
    let (status, page) = fixture.snapshot("?v=2&labels=true").await;
    assert_eq!(status, 200);
    let row = endpoint(&page, LIVE_CLAUDE).expect("released session missing from snapshot");
    assert_eq!(row["state"], "seen");
    assert_eq!(row["harness"], "claude");
    assert!(
        row.get("label").is_none(),
        "released claim supplied a label"
    );
}

#[tokio::test]
async fn live_agy_row_keeps_state_and_label() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = PostAuthFixture::with_options(
        rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap(),
        Vec::new(),
        true,
    );
    let id = "00000000-dddd-4111-8111-111111111111";
    fixture.state.agy_store.write().unwrap().insert(
        id.into(),
        crate::agy::AgySessionInfo::new(id.into(), 0, "fixture".into(), None)
            .with_label(Some("synthetic-agy")),
    );
    {
        let db = fixture.state.db.lock().unwrap();
        crate::storage::mark_live(&db, id, "agy", crate::storage::now_epoch_secs()).unwrap();
    }
    let (status, page) = fixture.snapshot("?v=2&labels=true").await;
    assert_eq!(status, 200);
    let row = endpoint(&page, id).expect("agy row missing from snapshot");
    assert_eq!(row["state"], "registered");
    assert_eq!(row["harness"], "agy");
    assert_eq!(row["label"], "synthetic-agy");
}

const LIVE_PLUGIN: &str = "00000000-eeee-4111-8111-111111111111";

fn live_plugin_fixture(
    temp: &tempfile::TempDir,
    with_seen: bool,
    observe_labels: bool,
) -> PostAuthFixture {
    let fixture = PostAuthFixture::with_options(
        rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap(),
        Vec::new(),
        observe_labels,
    );
    {
        let db = fixture.state.db.lock().unwrap();
        let now = crate::storage::now_epoch_secs();
        db.execute(
            "INSERT INTO plugin_sessions (address, conn, harness, session, registered_at, pid, reg) VALUES (?1, 'conn-1', 'hermes', 'synthetic-plugin', ?2, 4243, '')",
            rusqlite::params![LIVE_PLUGIN, now],
        )
        .unwrap();
        if with_seen {
            crate::storage::mark_live(&db, LIVE_PLUGIN, "hermes", now).unwrap();
        }
    }
    fixture
}

#[tokio::test]
async fn live_plugin_session_exports_registered_and_labelled() {
    for with_seen in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let fixture = live_plugin_fixture(&temp, with_seen, true);
        let (status, page) = fixture.snapshot("?v=2&labels=true").await;
        assert_eq!(status, 200);
        let row = endpoint(&page, LIVE_PLUGIN).expect("live plugin session missing from snapshot");
        assert_eq!(row["state"], "registered");
        assert_eq!(row["harness"], "hermes");
        assert_eq!(row["label"], "synthetic-plugin");
    }
}

#[tokio::test]
async fn live_plugin_label_needs_observe_labels() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_plugin_fixture(&temp, false, false);
    for query in ["?v=2&labels=true", "?v=2"] {
        let (status, page) = fixture.snapshot(query).await;
        assert_eq!(status, 200);
        let row = endpoint(&page, LIVE_PLUGIN).expect("live plugin session missing from snapshot");
        assert_eq!(row["state"], "registered");
        assert!(
            row.get("label").is_none(),
            "label leaked without observe_labels"
        );
    }
}

#[tokio::test]
async fn live_plugin_contention_reuses_fresh_cache() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_plugin_fixture(&temp, false, true);
    let (records, _) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        records.iter().any(|record| record.id == LIVE_PLUGIN),
        "initial snapshot missing live plugin session"
    );
    let _guard = fixture.state.db.lock().unwrap();
    let (records, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(partial);
    assert!(
        records.iter().any(|record| record.id == LIVE_PLUGIN),
        "contended snapshot dropped fresh cached plugin session"
    );
}

#[tokio::test]
async fn live_plugin_contention_drops_expired_cache() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_plugin_fixture(&temp, false, true);
    let now = std::time::Instant::now();
    let (records, _) = crate::observe_snapshot::collect_at(&fixture.state, now);
    assert!(
        records.iter().any(|record| record.id == LIVE_PLUGIN),
        "initial snapshot missing live plugin session"
    );
    let _guard = fixture.state.db.lock().unwrap();
    let after =
        now + crate::observe_snapshot::PLUGIN_CACHE_MAX_AGE + std::time::Duration::from_millis(1);
    let (records, partial) = crate::observe_snapshot::collect_at(&fixture.state, after);
    assert!(partial);
    assert!(
        !records.iter().any(|record| record.id == LIVE_PLUGIN),
        "contended snapshot kept expired cached plugin session"
    );
}

#[tokio::test]
async fn live_plugin_unregistered_disappears_on_next_good_read() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_plugin_fixture(&temp, false, true);
    let now = std::time::Instant::now();
    let (records, _) = crate::observe_snapshot::collect_at(&fixture.state, now);
    assert!(
        records.iter().any(|record| record.id == LIVE_PLUGIN),
        "initial snapshot missing live plugin session"
    );
    {
        let db = fixture.state.db.lock().unwrap();
        db.execute(
            "DELETE FROM plugin_sessions WHERE address = ?1",
            rusqlite::params![LIVE_PLUGIN],
        )
        .unwrap();
    }
    let next = now + std::time::Duration::from_secs(1);
    let (records, _) = crate::observe_snapshot::collect_at(&fixture.state, next);
    assert!(
        !records.iter().any(|record| record.id == LIVE_PLUGIN),
        "unregistered plugin session remained after next successful read"
    );
    let _guard = fixture.state.db.lock().unwrap();
    let (records, _) = crate::observe_snapshot::collect_at(
        &fixture.state,
        next + std::time::Duration::from_secs(1),
    );
    assert!(
        !records.iter().any(|record| record.id == LIVE_PLUGIN),
        "unregistered plugin session reappeared from stale cache on contention"
    );
}

#[tokio::test]
async fn inventory_dirty_and_lost_hint_both_refresh_without_journal_traffic() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_plugin_fixture(&temp, false, true);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let observer = crate::observe::Observer::start(
        &fixture.state.db,
        &temp.path().join("journal.sqlite"),
        &fixture.state.node_name,
        Default::default(),
    );
    assert!(observer.flush_for_test(Duration::from_secs(3)));
    let head = observer.page(Default::default()).unwrap().head;
    let inventory = crate::observe_snapshot::Inventory::start(
        &fixture.state,
        observer.inventory_changes(),
        Duration::from_millis(1200),
    );
    let first = inventory.read().await.unwrap();
    assert!(first.records.iter().any(|row| row.id == LIVE_PLUGIN));
    fixture.state.db.lock().unwrap().execute(
        "UPDATE plugin_sessions SET session='changed without a journal commit' WHERE address=?1",
        [LIVE_PLUGIN],
    ).unwrap();
    crate::storage::mark_live(
        &fixture.state.db.lock().unwrap(),
        LIVE_PLUGIN,
        "hermes",
        crate::storage::now_epoch_secs(),
    )
    .unwrap();
    let changed = tokio::time::timeout(
        Duration::from_millis(750),
        inventory.wait_after(first.revision),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(changed
        .records
        .iter()
        .any(|row| row.label.as_deref() == Some("changed without a journal commit")));
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM plugin_sessions WHERE address=?1",
            [LIVE_PLUGIN],
        )
        .unwrap();
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute("DELETE FROM instance_seen WHERE id=?1", [LIVE_PLUGIN])
        .unwrap();
    let reconciled = tokio::time::timeout(
        Duration::from_secs(2),
        inventory.wait_after(changed.revision),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!reconciled.records.iter().any(|row| row.id == LIVE_PLUGIN));
    assert!(!reconciled.partial);
    assert_eq!(observer.page(Default::default()).unwrap().head, head);
}

#[tokio::test]
async fn inventory_bounds_its_file_walk_and_keeps_partial_coverage() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("sessions");
    std::fs::create_dir(&dir).unwrap();
    for index in 0..4097 {
        std::fs::write(dir.join(format!("{index}.key")), []).unwrap();
    }
    let fixture = PostAuthFixture::with_options(
        rusqlite::Connection::open(temp.path().join("primary.sqlite")).unwrap(),
        vec![dir],
        false,
    );
    let (_dirty, changes) = tokio::sync::watch::channel(0_u64);
    let inventory =
        crate::observe_snapshot::Inventory::start(&fixture.state, changes, Duration::from_secs(1));
    let page = inventory.read().await.unwrap();
    assert!(page.partial);
    assert!(page.records.is_empty());
}

#[tokio::test]
async fn partial_inventory_omission_does_not_certify_removal() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = PostAuthFixture::with_options(
        rusqlite::Connection::open(temp.path().join("primary.sqlite")).unwrap(),
        Vec::new(),
        false,
    );
    let last = "zz-last-service";
    fixture.state.svc_store.write().unwrap().insert(
        last.into(),
        crate::svc::SvcSessionInfo {
            session_id: last.into(),
            name: last.into(),
            pid: 0,
            starttime: "fixture".into(),
            cwd: String::new(),
            registered_at: crate::storage::now_epoch_secs(),
            token: 0,
            liveness: None,
        },
    );
    let (dirty, changes) = tokio::sync::watch::channel(0_u64);
    let inventory =
        crate::observe_snapshot::Inventory::start(&fixture.state, changes, Duration::from_secs(1));
    let complete = inventory.read().await.unwrap();
    assert!(complete.records.iter().any(|row| row.id == last));
    assert!(!complete.partial);

    fixture.populate(Cache::Svc);
    dirty.send_modify(|rev| *rev += 1);
    let partial = inventory.wait_after(complete.revision).await.unwrap();
    let scope =
        crate::observe_export::Scope::new(&fixture.state.node_name, "collector", None, false)
            .unwrap();
    let projected = crate::observe_export::project_snapshot_with_activity(
        &scope,
        partial.records.clone(),
        partial.observed_at,
        partial.partial,
        partial.activity,
    )
    .unwrap();
    assert!(!projected
        .endpoints
        .iter()
        .any(|row| row.id.starts_with(last)));
    assert!(partial.partial && projected.truncated);

    fixture.state.svc_store.write().unwrap().clear();
    dirty.send_modify(|rev| *rev += 1);
    let removal = inventory.wait_after(partial.revision).await.unwrap();
    assert!(removal.records.is_empty() && !removal.partial);
}

#[tokio::test]
async fn activity_inventory_hints_cover_same_state_reincarnation_and_incomplete_coverage() {
    use crate::activity::{
        ActivityEngine, ActivityFrame, ActivityHarness, BindingOutcome, OwnerProof, OwnerResolver,
    };
    use std::os::unix::fs::PermissionsExt;

    struct Resolver;
    impl OwnerResolver for Resolver {
        fn resolve(&self, _: &rusqlite::Connection, frame: &ActivityFrame) -> BindingOutcome {
            let owner = frame.owner.unwrap();
            BindingOutcome::Verified {
                address: frame.session.clone(),
                incarnation: owner.started_at,
                owner,
                has_pending_wake: false,
            }
        }
        fn is_owner_live(&self, _: OwnerProof) -> bool {
            true
        }
    }

    let f = PostAuthFixture::new();
    let temp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let observer = crate::observe::Observer::start(
        &f.state.db,
        &temp.path().join("journal.sqlite"),
        &f.state.node_name,
        Default::default(),
    );
    assert!(observer.flush_for_test(Duration::from_secs(3)));
    let head = observer.page(Default::default()).unwrap().head;
    let mut dirty = observer.inventory_changes();
    let now = crate::storage::now_epoch_secs();
    let mono = tokio::time::Instant::now();
    let mut db = f.state.db.lock().unwrap();
    let (mut engine, _, _) =
        ActivityEngine::load_or_init(&mut db, true, Default::default(), &Resolver, now, mono)
            .unwrap();
    let frame = |id, started_at| {
        crate::activity::hook::normalize_hook_payload(
        ActivityHarness::Claude,
        json!({"hook_event_name":"UserPromptSubmit","session_id":format!("{id:08x}-aaaa-4111-8111-111111111111")}).to_string().as_bytes(),
        false,
        Some(OwnerProof { pid: 1001, started_at }),
    ).unwrap()
    };
    assert!(engine
        .ingest(&mut db, &frame(0, 50), &Resolver, now, mono)
        .unwrap()
        .is_some());
    dirty.borrow_and_update();
    assert!(engine
        .ingest(&mut db, &frame(0, 51), &Resolver, now, mono)
        .unwrap()
        .is_none());
    assert!(
        dirty.has_changed().unwrap(),
        "same-state reincarnation missed inventory invalidation"
    );

    for id in 1..crate::activity::model::ACTIVITY_MAX_ENDPOINTS {
        assert!(engine
            .ingest(&mut db, &frame(id, 50), &Resolver, now, mono)
            .unwrap()
            .is_some());
    }
    dirty.borrow_and_update();
    assert!(engine.snapshot_activity().complete);
    assert!(engine
        .ingest(
            &mut db,
            &frame(crate::activity::model::ACTIVITY_MAX_ENDPOINTS, 50),
            &Resolver,
            now,
            mono
        )
        .unwrap()
        .is_none());
    assert!(!engine.snapshot_activity().complete);
    assert!(
        dirty.has_changed().unwrap(),
        "completeness loss missed inventory invalidation"
    );
    assert_eq!(observer.page(Default::default()).unwrap().head, head);
}

#[test]
fn busy_codex_registration_omits_only_unverified_rows_in_large_history() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = PostAuthFixture::with_connection(
        rusqlite::Connection::open(dir.path().join("primary.sqlite")).unwrap(),
    );
    let state = &fixture.state;
    let runtime = crate::codex::init_for_db(&state.db, crate::codex::CodexConfig::default());
    let current_id = "ffffffff-ffff-4fff-8fff-ffffffffffff";
    {
        let db = state.db.lock().unwrap();
        for id in (0..199)
            .map(|index| format!("00000000-0000-4000-8000-{index:012}"))
            .chain(std::iter::once(current_id.to_owned()))
        {
            db.execute(
                "INSERT INTO codex_roots (root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at,active)
                 VALUES (?1,'/unused',1,'fixture',1,'fixture',1,?2)",
                rusqlite::params![id, id == current_id],
            ).unwrap();
        }
        crate::storage::mark_live(&db, current_id, "codex", 1).unwrap();
    }
    let held = runtime.lock().unwrap();
    let scanner_state = state.clone();
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let scanner = std::thread::spawn(move || {
        let _ = send.send(crate::observe_snapshot::scan_at(
            &scanner_state,
            std::time::Instant::now(),
        ));
    });
    let result = receive.recv_timeout(Duration::from_secs(2));
    drop(held);
    scanner.join().unwrap();
    let (records, partial) = result.expect("inventory blocked on the Codex runtime");
    assert!(partial);
    assert!(
        !records.iter().any(|record| record.id == current_id),
        "busy proof demoted a current root to historical Seen"
    );
    assert_eq!(
        records
            .iter()
            .filter(|row| row.harness == crate::observe_export::Harness::Codex)
            .count(),
        199
    );
}

#[test]
fn primary_mutex_contention_preserves_database_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let primary = rusqlite::Connection::open(dir.path().join("primary.sqlite")).unwrap();
    let fixture = PostAuthFixture::with_connection(primary);
    let state = &fixture.state;
    let _observer = crate::observe::Observer::start(
        &state.db,
        &dir.path().join("observe.sqlite"),
        &state.node_name,
        crate::observe::Config::default(),
    );
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    let held = state.db.lock().unwrap();
    held.execute(
        "INSERT INTO instance_claims (id,pid,proc_start,suffix,created_at) VALUES (?1,1,'fixture',1,0)",
        [ID],
    )
    .unwrap();
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let scanner_state = state.clone();
    let scanner = std::thread::spawn(move || {
        let result = crate::observe_snapshot::collect(&scanner_state);
        let _ = send.send(result);
    });
    let result = receive.recv_timeout(std::time::Duration::from_secs(2));
    drop(held);
    scanner.join().unwrap();
    let (records, partial) = result.expect("exporter blocked on the primary mutex");
    assert!(partial);
    assert!(
        records.iter().any(|record| record.id == ID),
        "primary mutex contention dropped the database inventory"
    );
}

#[tokio::test]
async fn declared_poll_activity_follows_the_live_registration() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    async fn frame(socket: &mut BufReader<UnixStream>, input: Value) -> Value {
        socket
            .get_mut()
            .write_all(format!("{input}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    struct RuntimeRegistration(Arc<Mutex<rusqlite::Connection>>);
    impl Drop for RuntimeRegistration {
        fn drop(&mut self) {
            crate::activity::unregister_runtime(&self.0);
        }
    }

    let fixture = PostAuthFixture::new();
    let fed = &fixture.state;
    let temp = tempfile::tempdir().unwrap();
    let descriptors = temp.path().join("harnesses.json");
    std::fs::write(
        &descriptors,
        r#"{"harnesses":{"example-poll":{"delivery_mode":"poll"}}}"#,
    )
    .unwrap();
    let app = Arc::new(crate::http::AppState {
        sessions_dirs: vec![],
        agy_config: crate::agy::AgyConfig::default(),
        agy_store: fed.agy_store.clone(),
        pi_store: fed.pi_store.clone(),
        pi_notify_tx: fed.pi_notify_tx.clone(),
        svc_store: fed.svc_store.clone(),
        svc_notify_tx: fed.svc_notify_tx.clone(),
        node_name: fed.node_name.clone(),
        max_body: fed.max_body,
        max_attachment_bytes: fed.max_attachment_bytes,
        request_counter: AtomicU64::new(0),
        db: fed.db.clone(),
        notify_tx: fed.notify_tx.clone(),
        reply_ttl: fed.reply_ttl,
        idempotency_ttl: fed.reply_ttl,
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: Some(fed.clone()),
    });
    crate::harnesses::init_for_state(
        &app,
        crate::harnesses::HarnessRegistry::load_file(descriptors).unwrap(),
    );
    let (engine, _, _) = crate::activity::ActivityEngine::load_or_init(
        &mut fed.db.lock().unwrap(),
        true,
        Default::default(),
        &crate::activity::DbOwnerResolver {
            sessions_dirs: vec![],
        },
        crate::storage::now_epoch_secs(),
        tokio::time::Instant::now(),
    )
    .unwrap();
    crate::activity::register_runtime(
        &fed.db,
        crate::activity::ActivityRuntime {
            engine: Arc::new(Mutex::new(engine)),
            tx: tokio::sync::mpsc::channel(1).0,
        },
    );

    let _runtime = RuntimeRegistration(fed.db.clone());
    let path = temp.path().join("register.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = tokio::spawn(crate::agy::run_register_server_with_listener(
        listener,
        app,
        unsafe { libc::geteuid() },
        Default::default(),
    ));
    let mut socket = BufReader::new(UnixStream::connect(&path).await.unwrap());
    assert_eq!(
        frame(&mut socket, json!({"harness":"example-poll"})).await["status"],
        "ok"
    );
    let register = json!({"action":"register","request_id":"register","session":"thread"});
    let initial = frame(&mut socket, register.clone()).await;
    assert_eq!(initial["status"], "ok", "{initial}");
    let address = initial["address"].as_str().unwrap();
    let report = |address: &str, state| json!({"action":"activity","request_id":"activity","session":"thread","address":address,"state":state});
    let endpoint = |snapshot: Value, address: &str| {
        snapshot["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == address)
            .cloned()
            .expect("declared endpoint in snapshot")
    };

    let (status, snapshot) = fixture.snapshot("?v=2").await;
    assert_eq!(status, 200, "{snapshot}");
    let initial_row = endpoint(snapshot, address);
    assert_eq!(initial_row["harness"], "example-poll");
    assert!(initial_row["activity"].is_null());
    assert_eq!(
        frame(&mut socket, report(address, "blocked")).await["error"],
        "bad_request"
    );

    let working = frame(&mut socket, report(address, "working")).await;
    assert_eq!(working["status"], "ok", "{working}");
    let cutoff = crate::activity::model::ACTIVITY_STALE_WORKING_SECS as i64;
    let address_id = address.split_once('@').unwrap().0;
    fed.db
        .lock()
        .unwrap()
        .execute(
            "UPDATE plugin_sessions SET activity = json_set(activity,
            '$.descriptor.fresh_at', json_extract(activity, '$.descriptor.fresh_at') - ?1,
            '$.descriptor.changed_at', json_extract(activity, '$.descriptor.changed_at') - ?1
        ) WHERE address = ?2",
            rusqlite::params![cutoff, address_id],
        )
        .unwrap();
    let (_, snapshot) = fixture.snapshot("?v=2").await;
    let active = endpoint(snapshot.clone(), address)["activity"].clone();
    assert_eq!(active["state"], "working", "{active}");
    assert!(active["fresh_at"].as_i64().is_some_and(|at| at > 0));

    let active_snapshot = serde_json::from_value(snapshot).unwrap();
    let unrelated = frame(
        &mut socket,
        json!({"action":"register","request_id":"unrelated","session":"other-thread"}),
    )
    .await;
    let unrelated = unrelated["address"].as_str().unwrap();
    let mut unrelated_update = report(unrelated, "idle");
    unrelated_update["session"] = json!("other-thread");
    assert_eq!(frame(&mut socket, unrelated_update).await["status"], "ok");
    let (_, snapshot) = fixture.snapshot("?v=2").await;
    let unrelated_revision = endpoint(snapshot.clone(), unrelated)["activity"]["revision"]
        .as_u64()
        .unwrap();
    let later_snapshot = serde_json::from_value(snapshot).unwrap();

    fed.db
        .lock()
        .unwrap()
        .execute(
            "UPDATE plugin_sessions SET activity = json_set(activity,
            '$.reported_ms', json_extract(activity, '$.reported_ms') - ?1
        ) WHERE address = ?2",
            rusqlite::params![cutoff * 1000, address_id],
        )
        .unwrap();
    let (records, partial) = crate::observe_snapshot::scan_at(fed, std::time::Instant::now());
    let silent = records
        .iter()
        .find(|record| format!("{}@{}", record.id, fed.node_name) == address)
        .expect("silent registration remains addressable")
        .activity
        .as_ref()
        .expect("aged activity reports unknown");
    assert_eq!(silent.state, crate::activity::ActivityState::Unknown);
    assert_eq!(silent.reason, Some(crate::activity::ActivityReason::Aged));
    assert!(silent.revision > active["revision"].as_u64().unwrap());

    assert_eq!(silent.fresh_at, active["fresh_at"].as_i64().unwrap());

    assert!(silent.revision < unrelated_revision);
    let aged_revision = silent.revision;
    let scope =
        crate::observe_export::Scope::new(&fed.node_name, "collector", None, false).unwrap();
    let aged_snapshot = crate::observe_export::project_snapshot_with_activity(
        &scope,
        records,
        crate::storage::now_epoch_secs(),
        partial,
        crate::activity::runtime_snapshot_activity(&fed.db),
    )
    .unwrap();
    check_poll_activity_watch(
        [active_snapshot, later_snapshot, aged_snapshot],
        address,
        unrelated,
    )
    .await;

    assert_eq!(
        frame(&mut socket, report(address, "working")).await["status"],
        "ok"
    );
    let (_, snapshot) = fixture.snapshot("?v=2").await;
    let fresh = endpoint(snapshot, address)["activity"].clone();
    assert_eq!(fresh["state"], "working");
    assert!(fresh["reason"].is_null());
    assert!(fresh["revision"].as_u64().unwrap() > aged_revision);
    assert!(fresh["fresh_at"].as_i64().unwrap() > active["fresh_at"].as_i64().unwrap());

    let idle = frame(&mut socket, report(address, "idle")).await;
    assert_eq!(idle["status"], "ok", "{idle}");
    let (_, snapshot) = fixture.snapshot("?v=2").await;
    let idle = endpoint(snapshot, address)["activity"].clone();
    assert_eq!(idle["state"], "idle", "{idle}");
    assert_eq!(idle["incarnation"], active["incarnation"]);
    assert_eq!(idle["state_epoch"], active["state_epoch"]);
    assert!(idle["revision"].as_u64().unwrap() > fresh["revision"].as_u64().unwrap());

    assert_eq!(
        frame(
            &mut socket,
            json!({"action":"release","request_id":"release","session":"thread"})
        )
        .await["status"],
        "ok"
    );
    assert_eq!(
        frame(&mut socket, report(address, "working")).await["error"],
        "denied"
    );
    let replacement = frame(&mut socket, register).await;
    let next_address = replacement["address"].as_str().unwrap();
    assert_ne!(address, next_address);
    assert_eq!(
        frame(&mut socket, report(address, "working")).await["error"],
        "denied"
    );

    let mut other = BufReader::new(UnixStream::connect(&path).await.unwrap());
    assert_eq!(
        frame(&mut other, json!({"harness":"example-poll"})).await["status"],
        "ok"
    );
    assert_eq!(
        frame(&mut other, report(next_address, "working")).await["error"],
        "denied"
    );
    let (_, snapshot) = fixture.snapshot("?v=2").await;
    assert!(endpoint(snapshot, next_address)["activity"].is_null());

    server.abort();
}

async fn check_poll_activity_watch(
    [active, later, aged]: [crate::observe_export::ExportSnapshot; 3],
    address: &str,
    unrelated: &str,
) {
    use crate::observe_collector_store::{CachedSnapshot, NodeStatus, NodeView};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    let now = crate::storage::now_epoch_secs();
    let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(now).await;
    let directory = tempfile::tempdir().unwrap();
    let node = active.node.clone();
    let settings = crate::mission_control::tests::config(&oidc.issuer());
    let (issuer, _, owner) = crate::mission_control::tests::remote_command_fixture(
        &oidc,
        &directory,
        settings,
        &node,
        "poll-owner",
    )
    .await;
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    let hub = collector.command_read_hub();
    let publish = |snapshot, at| {
        hub.accept_poll(
            NodeView {
                failure: None,
                origin_hub: None,
                history_hidden: false,
                has_stored_history: false,
                node: node.clone(),
                status: NodeStatus::Healthy,
                events: vec![],
                latest_snapshot: Some(CachedSnapshot {
                    origin_hub: None,
                    snapshot,
                    received_at: at,
                    source_age_seconds: 0,
                    receipt_age_seconds: 0,
                }),
                cursor: None,
                gaps: vec![],
                truncated: false,
                backfill: false,
                last_activity: None,
            },
            Some(at),
            false,
            at,
        )
        .unwrap();
    };

    let connect = async |cursor: Option<String>| {
        let mut upgrade = format!(
            "{}/v1/mission-control/session",
            collector.url.replacen("http", "ws", 1)
        )
        .into_client_request()
        .unwrap();
        let headers = upgrade.headers_mut();
        headers.insert("origin", issuer.config().public_origin.parse().unwrap());
        headers.insert(
            "sec-websocket-protocol",
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        headers.insert(
            "cookie",
            format!("__Host-mc_session={}", owner.handle)
                .parse()
                .unwrap(),
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
        let mut subscribe =
            json!({"v":1,"type":"subscribe","id":2,"sub":"watch","scope":{"kind":"fleet"}});
        if let Some(cursor) = cursor {
            subscribe["cursor"] = json!(cursor);
        }
        for body in [
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["observe","activity"]}),
            subscribe,
        ] {
            socket
                .send(Message::Text(body.to_string().into()))
                .await
                .unwrap();
        }
        socket
    };
    async fn read(
        socket: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        found: impl Fn(&Value) -> bool,
    ) -> Value {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
                    let frame: Value = serde_json::from_str(&text).unwrap();
                    assert_ne!(frame["type"], "error", "{frame}");
                    if found(&frame) {
                        return frame;
                    }
                }
            }
        })
        .await
        .expect("expected observation frame")
    }
    let changed = |endpoint: &str| {
        let endpoint = endpoint.to_owned();
        move |frame: &Value| {
            frame["type"] == "event" && frame["delta"]["descriptor"]["id"] == endpoint
        }
    };
    let page = |frame: &Value| frame["type"] == "snapshot" && frame["nodes"][0]["node"] == node;
    let page_state = |frame: &Value| {
        frame["nodes"][0]["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|endpoint| endpoint["descriptor"]["id"] == address)
            .unwrap_or_else(|| panic!("endpoint missing from {frame}"))["activity"]["state"]
            .clone()
    };

    publish(active, now);
    let mut watching = connect(None).await;
    assert_eq!(page_state(&read(&mut watching, page).await), "working");
    publish(later, now + 1);
    let later_event = read(&mut watching, changed(unrelated)).await;
    let cursor = later_event["cursor"].as_str().unwrap().to_owned();
    publish(aged, now + 2);
    let aged_event = read(&mut watching, changed(address)).await;
    assert_eq!(aged_event["delta"]["activity"]["state"], "unknown");
    assert_eq!(aged_event["delta"]["activity"]["reason"], "aged");
    assert!(
        aged_event["delta"]["activity"]["revision"]
            .as_u64()
            .unwrap()
            < later_event["delta"]["activity"]["revision"]
                .as_u64()
                .unwrap()
    );
    drop(watching);

    let mut reconnect = connect(Some(cursor)).await;
    let mode = read(&mut reconnect, |frame| frame["type"] == "subscribed").await;
    assert_eq!(mode["mode"], "resume");
    let replay = read(&mut reconnect, changed(address)).await;
    assert_eq!(replay["delta"]["activity"], aged_event["delta"]["activity"]);

    let mut fresh_page = connect(None).await;
    assert_eq!(page_state(&read(&mut fresh_page, page).await), "unknown");
}

#[tokio::test]
async fn claude_index_titles_and_summary_grant_gating_without_transcript_reads() {
    let temp = tempfile::tempdir().unwrap();
    let sessions = temp.path().join("sessions");
    let cwd = temp.path().join("repo-dir");
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::create_dir_all(&cwd).unwrap();
    let encoded: String = cwd
        .to_str()
        .unwrap()
        .encode_utf16()
        .map(|u| match char::from_u32(u.into()) {
            Some(c) if c.is_ascii_alphanumeric() => c,
            _ => '-',
        })
        .collect();
    let project_dir = temp.path().join("projects").join(encoded);
    std::fs::create_dir_all(&project_dir).unwrap();
    // Plant a .jsonl transcript file with invalid UTF-8 / sentinel; observe_snapshot must never read it.
    std::fs::write(
        project_dir.join(format!("{LIVE_CLAUDE}.jsonl")),
        b"\xff\xfeSECRET_BODY\n",
    )
    .unwrap();
    std::fs::write(
        project_dir.join("sessions-index.json"),
        json!({
            "version": 1,
            "entries": [{
                "sessionId": LIVE_CLAUDE,
                "customTitle": "Initial Custom Title",
                "summary": "Auto Summary From Conversation"
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        sessions.join("4242.json"),
        json!({
            "pid": 4242, "sessionId": LIVE_CLAUDE,
            "name": "route-name", "nameSource": "user",
            "cwd": cwd.to_str().unwrap(),
            "status": "busy", "kind": "interactive",
            "startedAt": 1700000000000u64, "updatedAt": 1700000050000u64,
            "procStart": "fixture-start",
            "env": { "kind": "herdr", "ref": "pane-1" },
            "messagingSocketPath": temp.path().join("msg").join("4242.sock")
        })
        .to_string(),
    )
    .unwrap();
    let db = rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap();
    let fixture = PostAuthFixture::with_options(db, vec![sessions], true);
    {
        let db = fixture.state.db.lock().unwrap();
        let now = crate::storage::now_epoch_secs();
        db.execute(
            "INSERT INTO instance_claims VALUES (?1,4242,'fixture-start',1,0,?2)",
            rusqlite::params![LIVE_CLAUDE, now],
        )
        .unwrap();
        crate::session_context::record_metadata(
            &db,
            LIVE_CLAUDE,
            &crate::session_context::SessionMetadata {
                model: Some("claude-sonnet-4-6".into()),
                effort: Some("medium".into()),
                terminal: None,
                started_at: None,
                last_active_at: None,
            },
        )
        .unwrap();
    }
    let list_label = || async {
        crate::surface::listing_live(&fixture.state.local(), fixture.state.reply_ttl, "fixture")
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.id == LIVE_CLAUDE)
            .unwrap()
            .label
    };
    assert_eq!(list_label().await.as_deref(), Some("repo-dir"));
    let file = fixture.state.sessions_dirs[0].join("4242.json");
    let mut resumed: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    resumed["nameSource"] = json!("auto");
    resumed["name"] = json!("unrelated-title");
    std::fs::write(file, resumed.to_string()).unwrap();
    let bus = list_label().await;
    assert_eq!(bus.as_deref(), Some("repo-dir"));
    let scope_no_tr = crate::observe_export::Scope::new("post-auth.node", "peer", None, true)
        .unwrap()
        .with_session_metadata(true);
    let scope_no_tr = scope_no_tr.with_custom_title(true);
    let (records, _) = crate::observe_snapshot::collect(&fixture.state);
    let snap_no_tr = crate::observe_export::project_snapshot(
        &scope_no_tr,
        records.clone(),
        crate::storage::now_epoch_secs(),
        false,
    )
    .unwrap();
    let ep_no_tr = snap_no_tr
        .endpoints
        .iter()
        .find(|e| e.id == format!("{LIVE_CLAUDE}@post-auth.node"))
        .unwrap();
    assert_eq!(
        ep_no_tr.label, bus,
        "MC and list labels differ after resume"
    );
    assert_eq!(
        ep_no_tr.custom_title.as_deref(),
        Some("Initial Custom Title")
    );
    assert!(
        ep_no_tr.summary_title.is_none(),
        "observer without transcript grant must never receive summary_title"
    );
    assert_eq!(ep_no_tr.terminal.as_deref(), Some("herdr"));
    assert_eq!(ep_no_tr.model.as_deref(), Some("claude-sonnet-4-6"));
    assert_eq!(ep_no_tr.effort.as_deref(), Some("medium"));
    assert_eq!(ep_no_tr.started_at, Some(1700000000));

    let scope_with_tr = crate::observe_export::Scope::new("post-auth.node", "peer", None, true)
        .unwrap()
        .with_reply_transport_ids(true, true)
        .with_session_metadata(true);
    let snap_with_tr = crate::observe_export::project_snapshot(
        &scope_with_tr,
        records,
        crate::storage::now_epoch_secs(),
        false,
    )
    .unwrap();
    let ep_with_tr = snap_with_tr
        .endpoints
        .iter()
        .find(|e| e.id == format!("{LIVE_CLAUDE}@post-auth.node"))
        .unwrap();
    assert_eq!(
        ep_with_tr.summary_title.as_deref(),
        Some("Auto Summary From Conversation")
    );

    // Title change propagates within one refresh.
    std::fs::write(
        project_dir.join("sessions-index.json"),
        json!({
            "version": 1,
            "entries": [{
                "sessionId": LIVE_CLAUDE,
                "customTitle": "Renamed Title",
                "summary": "Updated Summary"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(ep_with_tr.custom_title.is_none());
    let scope_with_tr = scope_with_tr.with_custom_title(true);
    let (records2, _) = crate::observe_snapshot::collect(&fixture.state);
    let snap2 = crate::observe_export::project_snapshot(
        &scope_with_tr,
        records2,
        crate::storage::now_epoch_secs(),
        false,
    )
    .unwrap();
    let ep2 = snap2
        .endpoints
        .iter()
        .find(|e| e.id == format!("{LIVE_CLAUDE}@post-auth.node"))
        .unwrap();
    assert_eq!(ep2.label, bus);
    assert_eq!(ep2.custom_title.as_deref(), Some("Renamed Title"));
    assert_eq!(ep2.summary_title.as_deref(), Some("Updated Summary"));
}

#[tokio::test]
async fn label_details_require_negotiated_labels_and_follow_the_current_pin() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&dir, false, true, Some("user"));
    let (_, legacy) = fixture.snapshot("?v=2&labels=true").await;
    assert!(endpoint(&legacy, LIVE_CLAUDE)
        .unwrap()
        .get("label_witness")
        .is_none());
    let (_, private) = fixture.snapshot_labels("?v=2&labels=false", true).await;
    let row = endpoint(&private, LIVE_CLAUDE).unwrap();
    for key in [
        "label",
        "label_source",
        "label_revision",
        "label_witness",
        "label_shadowed",
    ] {
        assert!(row.get(key).is_none(), "{key}");
    }
    fixture.state.svc_store.write().unwrap().insert(
        "synthetic".into(),
        crate::svc::SvcSessionInfo {
            session_id: "synthetic".into(),
            name: "synthetic".into(),
            pid: 0,
            starttime: "fixture".into(),
            cwd: String::new(),
            registered_at: crate::storage::now_epoch_secs(),
            token: 1,
            liveness: None,
        },
    );
    let (_, page) = fixture.snapshot_labels("?v=2&labels=true", true).await;
    let row = endpoint(&page, LIVE_CLAUDE).unwrap();
    assert_eq!(row["label_source"], "cwd", "{row}");
    assert_eq!(row["label_revision"], 1);
    assert_eq!(row["label_shadowed"], true);
    assert_eq!(row["label_witness"].as_str().unwrap().len(), 64);
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE label_pins SET source='inherited',label='review',revision=2 WHERE id=?",
            [LIVE_CLAUDE],
        )
        .unwrap();
    let (_, page) = fixture.snapshot_labels("?v=2&labels=true", true).await;
    let updated = endpoint(&page, LIVE_CLAUDE).unwrap();
    assert_eq!(updated["label"], "review");
    assert_eq!(updated["label_source"], "copy");
    assert_eq!(updated["label_revision"], 2);
    assert_eq!(updated["label_shadowed"], false);
    assert_eq!(row["label_witness"], updated["label_witness"]);
}
