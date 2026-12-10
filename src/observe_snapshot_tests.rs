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
        let request = Request::builder()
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
) -> PostAuthFixture {
    let sessions = temp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    std::fs::write(
        sessions.join("4242.json"),
        json!({
            "pid": 4242, "sessionId": LIVE_CLAUDE, "name": "synthetic-live",
            "cwd": "/synthetic", "status": "busy", "kind": "interactive",
            "startedAt": 1, "updatedAt": 1, "procStart": "fixture-start",
            "messagingSocketPath": temp.path().join("msg").join("4242.sock")
        })
        .to_string(),
    )
    .unwrap();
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
    let fixture = live_claude_fixture(&temp, false, true);
    let (status, page) = fixture.snapshot("?v=2&labels=true").await;
    assert_eq!(status, 200);
    let row = endpoint(&page, LIVE_CLAUDE).expect("live claim missing from snapshot");
    assert_eq!(row["state"], "registered");
    assert_eq!(row["harness"], "claude");
    assert_eq!(row["label"], "synthetic-live");
}

#[tokio::test]
async fn live_claude_label_needs_observe_labels() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, false);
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
    let fixture = live_claude_fixture(&temp, true, true);
    let (status, page) = fixture.snapshot("?v=2&labels=true").await;
    assert_eq!(status, 200);
    let row = endpoint(&page, LIVE_CLAUDE).expect("released session missing from snapshot");
    assert_eq!(row["state"], "seen");
    assert_eq!(row["harness"], "claude");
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
    assert!(
        records.iter().any(|record| record.id == LIVE_PLUGIN),
        "contended snapshot dropped fresh cached plugin session"
    );
    // A8: rows served from a fresh cache of the last good read leave the snapshot available.
    assert!(
        !partial,
        "a fresh cache under contention was reported partial"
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
    // A8: an expired cache under contention leaves the plugin rows and the database unread.
    assert!(
        partial,
        "an expired cache under contention was reported complete"
    );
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

// ---- Snapshot availability: `available` only when every inventory source was read whole ----
//
// These cells use a file database: the in-memory fixture has no path, so it is `partial` before
// any other term is consulted and cannot tell whether a later term fired.

fn file_fixture(temp: &tempfile::TempDir, sessions: Vec<std::path::PathBuf>) -> PostAuthFixture {
    PostAuthFixture::with_options(
        rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap(),
        sessions,
        true,
    )
}

/// `collect` on another thread, so a lock this thread holds is busy for it.
fn collect_elsewhere(state: &Arc<FedState>) -> (usize, bool) {
    let state = state.clone();
    let (records, partial) = std::thread::spawn(move || crate::observe_snapshot::collect(&state))
        .join()
        .unwrap();
    (records.len(), partial)
}

#[tokio::test]
async fn sa1_every_source_read_exports_available() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, true);
    let (status, page) = fixture.snapshot("?v=2").await;
    assert_eq!(status, 200);
    assert!(
        endpoint(&page, LIVE_CLAUDE).is_some(),
        "control: live claim present"
    );
    assert_eq!(
        page["available"], "available",
        "complete read exported as {}",
        page["available"]
    );
}

#[tokio::test]
async fn sa2_unclaimed_session_file_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, true);
    fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute("DELETE FROM instance_claims", [])
        .unwrap();
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        partial,
        "a session file with no claim was reported complete"
    );
}

#[tokio::test]
async fn sa2b_released_claim_session_file_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, true);
    let changed = fixture
        .state
        .db
        .lock()
        .unwrap()
        .execute("UPDATE instance_claims SET released=1", [])
        .unwrap();
    assert_eq!(changed, 1, "control: the claim was released");
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        partial,
        "a session file whose claim is released was reported complete"
    );
}

#[tokio::test]
async fn sa3_source_cap_hit_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = file_fixture(&temp, Vec::new());
    {
        let db = fixture.state.db.lock().unwrap();
        for index in 0..250 {
            let id = format!("{index:08x}-eeee-4111-8111-111111111111");
            crate::storage::mark_live(&db, &id, "claude", 1).unwrap();
        }
    }
    let (records, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert_eq!(records.len(), 201, "control: source read up to its cap");
    assert!(partial, "a capped source was reported complete");
}

#[tokio::test]
async fn sa3_plugin_sessions_cap_hit_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = file_fixture(&temp, Vec::new());
    {
        let db = fixture.state.db.lock().unwrap();
        for index in 0..250 {
            db.execute(
                "INSERT INTO plugin_sessions (address, conn, harness, session, registered_at, pid, reg) VALUES (?1, 'conn-1', 'hermes', ?2, ?3, 4243, '')",
                rusqlite::params![
                    format!("{index:08x}-ffff-4111-8111-111111111111"),
                    format!("synthetic-plugin-{index}"),
                    index
                ],
            )
            .unwrap();
        }
    }
    let (records, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert_eq!(
        records.len(),
        201,
        "control: plugin source read up to its cap"
    );
    assert!(partial, "a capped plugin source was reported complete");
}

#[tokio::test]
async fn sa4_primary_lock_busy_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = file_fixture(&temp, Vec::new());
    let _guard = fixture.state.db.lock().unwrap();
    let (_, partial) = collect_elsewhere(&fixture.state);
    assert!(partial, "a busy primary lock was reported complete");
}

#[tokio::test]
async fn sa4b_database_without_path_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = PostAuthFixture::with_options(
        rusqlite::Connection::open_in_memory().unwrap(),
        vec![temp.path().join("absent-sessions")],
        true,
    );
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(partial, "a database without a path was reported complete");
}

#[tokio::test]
async fn sa5_empty_node_is_available() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = file_fixture(&temp, vec![temp.path().join("absent-sessions")]);
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(!partial, "an empty, fully read node was reported partial");
}

#[tokio::test]
async fn sa6_unreadable_sessions_dir_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let not_a_dir = temp.path().join("sessions-file");
    std::fs::write(&not_a_dir, "x").unwrap();
    let fixture = file_fixture(&temp, vec![not_a_dir]);
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        partial,
        "an unreadable sessions directory was reported complete"
    );
}

#[tokio::test]
async fn sa7_busy_store_is_partial_per_store() {
    for cache in [Cache::Svc, Cache::Agy, Cache::Pi] {
        let temp = tempfile::tempdir().unwrap();
        let fixture = file_fixture(&temp, Vec::new());
        let (_, control) = collect_elsewhere(&fixture.state);
        assert!(
            !control,
            "control: the {} fixture reads complete when idle",
            cache.name()
        );
        let partial = match cache {
            Cache::Svc => {
                let _guard = fixture.state.svc_store.write().unwrap();
                collect_elsewhere(&fixture.state).1
            }
            Cache::Agy => {
                let _guard = fixture.state.agy_store.sessions.write().unwrap();
                collect_elsewhere(&fixture.state).1
            }
            Cache::Pi => {
                let _guard = fixture.state.pi_store.write().unwrap();
                collect_elsewhere(&fixture.state).1
            }
        };
        assert!(
            partial,
            "a busy {} store was reported complete",
            cache.name()
        );
    }
}

#[tokio::test]
async fn sa8_store_cap_hit_is_partial_per_store() {
    for cache in [Cache::Svc, Cache::Agy, Cache::Pi] {
        let temp = tempfile::tempdir().unwrap();
        let fixture = file_fixture(&temp, Vec::new());
        fixture.populate(cache);
        let (records, partial) = crate::observe_snapshot::collect(&fixture.state);
        assert_eq!(
            records.len(),
            201,
            "control: {} store read up to its cap",
            cache.name()
        );
        assert!(
            partial,
            "a capped {} store was reported complete",
            cache.name()
        );
    }
}

#[tokio::test]
async fn sa9_unreadable_session_file_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, true);
    // `read_to_string` fails on a directory (EISDIR) after the listing has named it.
    std::fs::create_dir(temp.path().join("sessions").join("4343.json")).unwrap();
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        partial,
        "a session file that could not be read was reported complete"
    );
}

#[tokio::test]
async fn sa9b_non_xmsg_session_file_stays_available() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = live_claude_fixture(&temp, false, true);
    // A plain Claude session (no messaging socket) is outside xmsg, not an omission.
    std::fs::write(
        temp.path().join("sessions").join("4343.json"),
        json!({"pid": 4343, "sessionId": "00000000-9999-4111-8111-111111111111"}).to_string(),
    )
    .unwrap();
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        !partial,
        "a session file outside xmsg was counted as an omission"
    );
}

#[tokio::test]
async fn sa10_sql_source_error_is_partial() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = file_fixture(&temp, Vec::new());
    let (_, control) = crate::observe_snapshot::collect(&fixture.state);
    assert!(
        !control,
        "control: the fixture reads complete when the database is free"
    );
    // An exclusive lock held by another connection makes the read-only SQL sources fail after
    // their short busy timeout, while the primary mutex stays free.
    let writer = rusqlite::Connection::open(temp.path().join("observe.sqlite")).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let (_, partial) = crate::observe_snapshot::collect(&fixture.state);
    writer.execute_batch("ROLLBACK").unwrap();
    assert!(partial, "a failed SQL source was reported complete");
}
