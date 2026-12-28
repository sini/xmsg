use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use rusqlite::Connection;
use tempfile::TempDir;
use tower::ServiceExt;
use xmsg::fed::{AuthenticatedPeer, FedState, LeafAuthority, PeerConfig, PeersMap, RateLimiter};
use xmsg::mission_control::public_projection::PrivateCounterparty;
use xmsg::observe_export::{PublicRepliesResponse, Scope};
use xmsg::public_selection::{
    self, Action, Activation, Config, Harness, Held, Key, Observation, Rule, Source,
};

fn setup_node(node: &str, peer_cfg: PeerConfig) -> (TempDir, Arc<FedState>, Config) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("xmsg.db");
    let conn = Connection::open(&db_path).unwrap();
    xmsg::storage::init_db(&conn).unwrap();

    let mut peers = PeersMap::empty();
    peers.insert(peer_cfg).unwrap();

    let fed = Arc::new(FedState {
        discovery: Default::default(),
        node_name: node.to_owned(),
        peers: Arc::new(peers).into(),
        cert_der: vec![],
        cert_chain_der: vec![],
        key_der: vec![],
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir.path().join("presence"),
            brain_dir: dir.path().join("brain"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 1024 * 1024,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(60),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });

    let cfg = Config {
        public_roots: vec![dir.path().join("pub")],
        private_roots: vec![dir.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    (dir, fed, cfg)
}

fn collector_peer(observe_public: bool, targets: Option<Vec<String>>) -> PeerConfig {
    PeerConfig {
        name: "collector".to_owned(),
        address: String::new(),
        pin: Some("pin-collector".to_owned()),
        ca: None,
        identities: None,
        allow: vec!["observe".to_owned()],
        observe_labels: true,
        observe_transcript: true,
        observe_public,
        observe_public_overrides: false,
        from: None,
        leaf: false,
        principals: Vec::new(),
        targets,
        dial: None,
    }
}

fn obs(dir: &TempDir, session_id: &str, gen: &str, rel_cwd: &str) -> Observation {
    let cwd = dir.path().join(rel_cwd);
    std::fs::create_dir_all(&cwd).unwrap();
    // An observation carries the live process's canonical cwd; Darwin's temp dir is under the
    // /var -> /private/var symlink.
    let cwd = std::fs::canonicalize(cwd).unwrap();
    let pid = std::process::id();
    let live = std::path::Path::new(xmsg::process::LIVE_PROC_ROOT);
    Observation {
        harness: Harness::Codex,
        key: Key::new(session_id, gen),
        tuple: format!("[\"{session_id}\",\"{gen}\"]"),
        name: session_id.to_owned(),
        ancestors: Vec::new(),
        cwd,
        position: Some(1),
        pid: Some(pid),
        proc_start: xmsg::process::starttime(live, pid).ok(),
        boot_id: xmsg::process_identity::launch_boot_id(),
    }
}

fn record_msg(conn: &Connection, id: &str, from: &str, to: &str, thread_id: &str) {
    let msg = xmsg::storage::MessageRecord {
        id: id.to_owned(),
        created_at: 1700000000,
        session_id: to.to_owned(),
        from_name: from.to_owned(),
        bytes: 5,
        outcome: "delivered".to_owned(),
        recipient_harness: "codex".to_owned(),
        return_harness: Some("codex".to_owned()),
        return_session_id: Some(from.to_owned()),
        thread_id: thread_id.to_owned(),
        return_host: None,
    };
    xmsg::storage::insert_message(conn, &msg).unwrap();
}

async fn get_reply(
    fed: &Arc<FedState>,
    message_id: &str,
    audience: &str,
    mode: &str,
) -> (StatusCode, Vec<u8>) {
    get_export(
        fed,
        format!("/fed/v2/observe/reply?v=2&message_id={message_id}&audience={audience}&private_counterparty={mode}"),
    ).await
}

async fn get_export(fed: &Arc<FedState>, uri: String) -> (StatusCode, Vec<u8>) {
    let app = xmsg::fed::build_fed_router(fed.clone());
    let peers = fed.current_peers();
    let peer = peers.get_peer_config("collector").unwrap();
    let mut req = Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(Arc::new(AuthenticatedPeer {
        leaf_authority: LeafAuthority {
            pin: "pin-collector".to_owned(),
            uris: Vec::new(),
            not_after: i64::MAX,
            mode: xmsg::fed::AdmissionMode::Pin,
        },
        name: "collector".to_owned(),
        pin: "pin-collector".to_owned(),
        uri: None,
        certificate_has_uri: false,
        user: String::new(),
        remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }));
    req.extensions_mut()
        .insert(xmsg::observe_fed::TlsAdmission {
            peers,
            config: peer,
        });
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u6p_public_body_requires_its_own_consent_and_source_audit() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let public = obs(&dir, "public-sender", "g1", "pub/proj");
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&public), 100).unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        let now = xmsg::storage::now_epoch_secs();
        for id in ["eligible", "owner-only"] {
            record_msg(
                &db,
                id,
                "public-sender@node-a",
                "private@node-a",
                "shared-thread",
            );
            xmsg::message_body::capture(&db, id, "SYNTHETIC_BODY", now).unwrap();
        }
        public_selection::stamp(&db, "body:eligible", std::slice::from_ref(&public.key)).unwrap();
    }
    async fn body(fed: &Arc<FedState>, id: &str) -> (StatusCode, Vec<u8>) {
        get_export(
            fed,
            format!("/fed/v2/observe/message?v=2&message_id={id}&audience=public"),
        )
        .await
    }
    let (status, bytes) = body(&fed, "eligible").await;
    assert_eq!(status, StatusCode::OK);
    let frame: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(frame["body"]["text"], "SYNTHETIC_BODY");
    assert_eq!(frame["witness"]["generation"], "g1");
    let denied = body(&fed, "owner-only").await;
    assert_eq!(denied.0, StatusCode::NOT_FOUND);
    assert_eq!(denied, body(&fed, "missing").await);
    {
        let db = fed.db.lock().unwrap();
        let audited: u32 = db.query_row(
            "SELECT count FROM public_read_audit WHERE session_id='public-sender' AND generation='g1'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(audited, 1);
        db.execute_batch(
            "CREATE TRIGGER block_public_body_audit BEFORE INSERT ON public_read_audit
             BEGIN SELECT RAISE(ABORT,'audit refused'); END;",
        )
        .unwrap();
    }
    assert_eq!(body(&fed, "eligible").await, denied);
    fed.db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER block_public_body_audit")
        .unwrap();

    let controls = xmsg::observe_fed::test_hooks::controls(&fed);
    controls.before_emit.arm(1);
    let peer_reload = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .expect("source reached release barrier before peer reload");
        fed.fixture_replace_initial_peers(Arc::new(PeersMap::empty()));
        controls.before_emit.release();
    };
    let peers = fed.current_peers();
    let (after_reload, ()) = tokio::join!(body(&fed, "eligible"), peer_reload);
    assert_eq!(
        after_reload, denied,
        "peer reload invalidates captured body"
    );
    fed.fixture_replace_initial_peers(peers);

    controls.before_emit.arm(1);
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .unwrap();
        {
            let mut db = fed.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &public.key,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "op",
                200,
            )
            .unwrap();
            public_selection::reconcile(&mut db, &cfg, &[public], 201).unwrap();
        }
        controls.before_emit.release();
    };
    let (withdrawn, ()) = tokio::join!(body(&fed, "eligible"), revoke);
    assert_eq!(withdrawn, denied);
    let (owner_status, owner_bytes) = get_export(
        &fed,
        "/fed/v2/observe/message?v=2&message_id=eligible".into(),
    )
    .await;
    assert_eq!(owner_status, StatusCode::OK);
    assert_eq!(count_bytes(&owner_bytes, "SYNTHETIC_BODY"), 1);
}

#[tokio::test]
async fn u4a_n7_p1b_p2_p3_opt_in_projection_and_opaque_refusals() {
    // N-7: observe_public: false refuses public reads opaquely even when generation is public.
    let (dir, fed_off, cfg) = setup_node("node-a", collector_peer(false, None));
    {
        let mut db = fed_off.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/proj")], 100)
            .unwrap();
        record_msg(&db, "m1", "pub-1@node-a", "priv-1@node-a", "t1");
        xmsg::storage::insert_reply(&db, "m1", "priv-1@node-a", "hello", None, None).unwrap();
    }
    let (st_off, body_off) = get_reply(&fed_off, "m1", "public", "label").await;
    assert_eq!(st_off, StatusCode::NOT_FOUND);

    // P-3: nonexistent and private return identical status and byte size.
    let (st_none, body_none) = get_reply(&fed_off, "no-such-msg", "public", "label").await;
    assert_eq!(st_none, st_off);
    assert_eq!(body_none.len(), body_off.len());

    // Now enable observe_public: true.
    let (dir2, fed_on, cfg2) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed_on.db.lock().unwrap();
        let mut priv_obs = obs(&dir2, "priv-1", "g-priv", "priv/secret");
        priv_obs.name = "secret-label".to_owned();
        public_selection::reconcile(
            &mut db,
            &cfg2,
            &[obs(&dir2, "pub-1", "g1", "pub/proj"), priv_obs],
            100,
        )
        .unwrap();
        record_msg(&db, "m1", "pub-1@node-a", "priv-1@node-a", "t1");
        xmsg::storage::insert_reply(&db, "m1", "priv-1@node-a", "reply text", None, None).unwrap();
        record_msg(&db, "m-priv", "priv-1@node-a", "priv-2@node-a", "t2");
        xmsg::storage::insert_reply(&db, "m-priv", "priv-2@node-a", "secret", None, None).unwrap();
    }

    // P-1b & P-2a (label mode): only closed X7 fields, real label without address/node.
    let (st_label, body_label) = get_reply(&fed_on, "m1", "public", "label").await;
    assert_eq!(
        st_label,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body_label)
    );
    let raw_str = std::str::from_utf8(&body_label).unwrap();
    assert!(!raw_str.contains("endpoints"));
    assert!(!raw_str.contains("replier_session_id"));
    assert!(!raw_str.contains("@node-a"));
    let parsed: PublicRepliesResponse = serde_json::from_slice(&body_label).unwrap();
    assert_eq!(parsed.replies.len(), 1);
    assert_eq!(parsed.replies[0].replier, "secret-label");
    assert_eq!(parsed.replies[0].text, "reply text");

    // P-2b (masked mode): private replier rendered as "Private".
    let (st_masked, body_masked) = get_reply(&fed_on, "m1", "public", "masked").await;
    assert_eq!(st_masked, StatusCode::OK);
    let parsed_masked: PublicRepliesResponse = serde_json::from_slice(&body_masked).unwrap();
    assert_eq!(parsed_masked.replies[0].replier, "Private");

    // P-3: private message returns identical status and size as nonexistent.
    let (st_priv, body_priv) = get_reply(&fed_on, "m-priv", "public", "label").await;
    let (st_missing, body_missing) = get_reply(&fed_on, "missing", "public", "label").await;
    assert_eq!(st_priv, StatusCode::NOT_FOUND);
    assert_eq!(st_priv, st_missing);
    assert_eq!(body_priv.len(), body_missing.len());
}

#[tokio::test]
async fn u4a_s1_s2_s3_intervals_backfill_repub_and_release_recheck() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let k_pub = Key::new("pub-d", "g1");

    // S-3: record before public interval opens is unstamped -> private.
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-d", "g1", "priv/pre")], 100)
            .unwrap();
        record_msg(&db, "m-pre", "pub-d@node-a", "priv-p@node-a", "thread-1");
        xmsg::storage::insert_reply(&db, "m-pre", "priv-p@node-a", "pre-public", None, None)
            .unwrap();
    }
    let (st_pre, _) = get_reply(&fed, "m-pre", "public", "label").await;
    assert_eq!(st_pre, StatusCode::NOT_FOUND);

    // Open interval 1 (public via forward override).
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Mc,
            Action::Public,
            Activation::Forward,
            "op",
            104,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-d", "g1", "priv/pre")], 105)
            .unwrap();
        // S-1: public D -> private P, reply from P -> public.
        record_msg(&db, "m-int1", "pub-d@node-a", "priv-p@node-a", "thread-1");
        xmsg::storage::insert_reply(&db, "m-int1", "priv-p@node-a", "int1-reply", None, None)
            .unwrap();
        // S-2: mixed thread — P -> Q on same thread_id is private.
        record_msg(&db, "m-pq", "priv-p@node-a", "priv-q@node-a", "thread-1");
        xmsg::storage::insert_reply(&db, "m-pq", "priv-q@node-a", "pq-secret", None, None).unwrap();
    }
    assert_eq!(
        get_reply(&fed, "m-int1", "public", "label").await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_reply(&fed, "m-pq", "public", "label").await.0,
        StatusCode::NOT_FOUND
    );

    // S-3d: unrelated config edit keeps interval 1 open.
    let mut cfg_edit = cfg.clone();
    cfg_edit.public_roots.push(dir.path().join("pub2"));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_edit,
            &[obs(&dir, "pub-d", "g1", "priv/pre")],
            110,
        )
        .unwrap();
    }
    assert_eq!(
        get_reply(&fed, "m-int1", "public", "label").await.0,
        StatusCode::OK
    );

    // S-3e: Held::fetch in interval 1, then force-private before release -> release returns false.
    let held = {
        let mut db = fed.db.lock().unwrap();
        let reply_seq: i64 = db
            .query_row(
                "SELECT seq FROM replies WHERE message_id='m-int1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let rec = format!("reply:{reply_seq}");
        let h = Held::fetch(&db, &cfg_edit, &rec, std::slice::from_ref(&k_pub))
            .unwrap()
            .unwrap();
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Mc,
            Action::Private,
            Activation::Forward,
            "op",
            115,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_edit,
            &[obs(&dir, "pub-d", "g1", "priv/pre")],
            116,
        )
        .unwrap();
        h
    };
    {
        let db = fed.db.lock().unwrap();
        assert!(!held.release(&db, &cfg_edit).unwrap());
    }
    assert_eq!(
        get_reply(&fed, "m-int1", "public", "label").await.0,
        StatusCode::NOT_FOUND
    );

    // S-3c: re-publish -> interval 2 opens; interval 1 stays private, interval 2 is public.
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Mc,
            Action::Public,
            Activation::Forward,
            "op",
            120,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_edit,
            &[obs(&dir, "pub-d", "g1", "priv/pre")],
            121,
        )
        .unwrap();
        record_msg(&db, "m-int2", "pub-d@node-a", "priv-p@node-a", "thread-1");
        xmsg::storage::insert_reply(&db, "m-int2", "priv-p@node-a", "int2-reply", None, None)
            .unwrap();
    }
    assert_eq!(
        get_reply(&fed, "m-int1", "public", "label").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_reply(&fed, "m-int2", "public", "label").await.0,
        StatusCode::OK
    );

    // S-3b: backfill override serves pre-interval m-pre and closed m-int1, still refuses m-pq.
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Mc,
            Action::Public,
            Activation::Backfill,
            "op",
            125,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_edit,
            &[obs(&dir, "pub-d", "g1", "priv/pre")],
            126,
        )
        .unwrap();
    }
    assert_eq!(
        get_reply(&fed, "m-pre", "public", "label").await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_reply(&fed, "m-int1", "public", "label").await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_reply(&fed, "m-pq", "public", "label").await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn u4a_s5_targets_and_s6_remote_copy() {
    // S-5: targets excludes public party -> refused opaquely.
    let (dir, fed_targeted, cfg) = setup_node(
        "node-a",
        collector_peer(true, Some(vec!["other-agent".to_owned()])),
    );
    {
        let mut db = fed_targeted.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/proj")], 100)
            .unwrap();
        record_msg(&db, "m1", "pub-1@node-a", "other-agent@node-a", "t1");
        xmsg::storage::insert_reply(
            &db,
            "m1",
            "other-agent@node-a",
            "blocked-by-targets",
            None,
            None,
        )
        .unwrap();
    }
    assert_eq!(
        get_reply(&fed_targeted, "m1", "public", "label").await.0,
        StatusCode::NOT_FOUND
    );

    // S-6: remote copy on node-b with pub-1@node-a is refused on node-b even if node-b has pub-1 locally.
    let (dir_b, fed_b, cfg_b) = setup_node("node-b", collector_peer(true, None));
    {
        let mut db = fed_b.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_b,
            &[obs(&dir_b, "pub-1", "g1", "pub/proj")],
            100,
        )
        .unwrap();
        record_msg(&db, "m-remote", "pub-1@node-a", "priv-2@node-b", "t-rem");
        xmsg::storage::insert_reply(&db, "m-remote", "priv-2@node-b", "remote-copy", None, None)
            .unwrap();
    }
    let scope_b = Scope::new("node-b", "collector", None, false).unwrap();
    let db_b = fed_b.db.lock().unwrap();
    let recs = xmsg::storage::get_replies_after(&db_b, "m-remote", 0).unwrap();
    let endpoints = xmsg::storage::get_message_endpoints(&db_b, "m-remote").unwrap();
    assert!(xmsg::observe_export::project_public_replies(
        &db_b,
        &cfg_b,
        &scope_b,
        "m-remote",
        endpoints.as_ref(),
        recs,
        PrivateCounterparty::Label,
    )
    .is_none());
}

#[test]
fn u4a_r1_relay_validate_dto_enforces_public_schema_and_opt_in() {
    let node = xmsg::node::node_name_from_uri("spiffe://test/ns/leaves/sa/leaf").unwrap();
    let valid = serde_json::to_vec(&PublicRepliesResponse {
        v: 2,
        node: node.clone(),
        message_id: "m1".to_owned(),
        replies: vec![xmsg::observe_export::PublicReplyItem {
            seq: 1,
            created_at: 1700000000,
            replier: "Private".to_owned(),
            text: "ok".to_owned(),
            truncated: false,
        }],
        has_more: false,
    })
    .unwrap();
    let q = "v=2&message_id=m1&audience=public&private_counterparty=masked";

    // observe_public: false -> denied on relay validate_dto.
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_reply_dto(&valid, q, false),
        Err("denied")
    );
    // observe_public: true + valid closed PublicRepliesResponse -> Ok.
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_reply_dto(&valid, q, true),
        Ok(())
    );
    // Compromised leaf returning owner DTO with `endpoints` / `replier_session_id` -> invalid.
    let leaked = serde_json::to_vec(&serde_json::json!({
        "v": 2,
        "node": node,
        "message_id": "m1",
        "replies": [{
            "seq": 1,
            "message_id": "m1",
            "created_at": 1700000000,
            "replier_session_id": "raw-id",
            "text": "ok",
            "truncated": false
        }],
        "has_more": false,
        "endpoints": ["a", "b"]
    }))
    .unwrap();
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_reply_dto(&leaked, q, true),
        Err("invalid")
    );
}

fn canary_token(tag: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    );
    format!("{tag}{:016x}", h.finish())
}

fn count_bytes(hay: &[u8], needle: &str) -> usize {
    let n = needle.as_bytes();
    hay.windows(n.len()).filter(|w| *w == n).count()
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn get_reply_after(
    fed: &Arc<FedState>,
    message_id: &str,
    mode: &str,
    after: Option<i64>,
) -> (StatusCode, Vec<u8>) {
    match after {
        None => get_reply(fed, message_id, "public", mode).await,
        Some(a) => get_reply(fed, &format!("{message_id}&after={a}"), "public", mode).await,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u4a_canary_sweep_node() {
    let logs = LogBuf::default();
    let lw = logs.clone();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || lw.clone())
        .try_init();
    let t_priv_text = canary_token("CPRIVTEXT");
    let t_priv_id = canary_token("CPRIVID");
    let t_priv_name = canary_token("CPRIVNAME");
    let t_cwd = canary_token("COWNERCWD");
    let t_gap = canary_token("CGAPTEXT");
    let t_pos = canary_token("CPOSTEXT");
    let t_pos_in = canary_token("CPOSIN");
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let priv_id = format!("priv-{t_priv_id}");
    let k_pub = Key::new("pub-1", "g1");
    {
        let mut db = fed.db.lock().unwrap();
        let mut p = obs(&dir, &priv_id, "gp", "priv/x");
        p.name = format!("pn-{t_priv_name}");
        let pubo = obs(&dir, "pub-1", "g1", &format!("pub/{t_cwd}"));
        public_selection::reconcile(&mut db, &cfg, &[pubo.clone(), p.clone()], 100).unwrap();
        record_msg(
            &db,
            "m-priv",
            &format!("{priv_id}@node-a"),
            "priv-2@node-a",
            "t1",
        );
        xmsg::storage::insert_reply(&db, "m-priv", "priv-2@node-a", &t_priv_text, None, None)
            .unwrap();
        // private gap
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Cli,
            Action::Private,
            Activation::Forward,
            "op",
            101,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[pubo.clone(), p.clone()], 102).unwrap();
        record_msg(
            &db,
            "m-gap",
            "pub-1@node-a",
            &format!("{priv_id}@node-a"),
            "t1",
        );
        xmsg::storage::insert_reply(
            &db,
            "m-gap",
            &format!("{priv_id}@node-a"),
            &t_gap,
            None,
            None,
        )
        .unwrap();
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Cli,
            Action::Clear,
            Activation::Forward,
            "op",
            103,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[pubo, p], 104).unwrap();
        record_msg(
            &db,
            "m1",
            "pub-1@node-a",
            &format!("{priv_id}@node-a"),
            "t1",
        );
        xmsg::storage::insert_reply(&db, "m1", &format!("{priv_id}@node-a"), &t_pos, None, None)
            .unwrap();
        record_msg(
            &db,
            "m-in",
            &format!("{priv_id}@node-a"),
            "pub-1@node-a",
            "t1",
        );
        xmsg::storage::insert_reply(&db, "m-in", "pub-1@node-a", &t_pos_in, None, None).unwrap();
    }
    let masked = get_reply(&fed, "m1", "public", "masked").await.1;
    let label = get_reply(&fed, "m1", "public", "label").await.1;
    let mut all = Vec::new();
    for mid in ["m1", "m-in", "m-priv", "m-gap", "missing"] {
        for mode in ["label", "masked"] {
            for after in [None, Some(0)] {
                let (_, body) = get_reply_after(&fed, mid, mode, after).await;
                all.extend_from_slice(&body);
                all.push(b'\n');
            }
        }
    }
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(
            &mut db,
            &k_pub,
            Source::Mc,
            Action::Private,
            Activation::Forward,
            "op",
            200,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[
                obs(&dir, "pub-1", "g1", &format!("pub/{t_cwd}")),
                obs(&dir, &priv_id, "gp", "priv/x"),
            ],
            201,
        )
        .unwrap();
    }
    for after in [None, Some(0)] {
        let (_, body) = get_reply_after(&fed, "m1", "label", after).await;
        all.extend_from_slice(&body);
    }
    let log = logs.0.lock().unwrap().clone();
    assert!(count_bytes(&all, &t_pos) > 0 && count_bytes(&all, &t_pos_in) > 0);
    assert!(count_bytes(&label, &t_priv_name) > 0);
    for t in [&t_priv_text, &t_priv_id, &t_cwd, &t_gap] {
        assert_eq!(count_bytes(&all, t) + count_bytes(&log, t), 0);
    }
    assert_eq!(count_bytes(&masked, &t_priv_name), 0);
}

#[tokio::test]
async fn u4a_c4_label_mode_never_falls_back_to_raw_session_id() {
    let t_raw = canary_token("RAWSID");
    let t_remote = canary_token("REMSID");
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/p")], 100)
            .unwrap();
        record_msg(&db, "m-raw", "pub-1@node-a", &t_raw, "t");
        xmsg::storage::insert_reply(&db, "m-raw", &t_raw, "hi", None, None).unwrap();
        record_msg(
            &db,
            "m-rem",
            "pub-1@node-a",
            &format!("{t_remote}@node-b"),
            "t",
        );
        xmsg::storage::insert_reply(
            &db,
            "m-rem",
            &format!("{t_remote}@node-b"),
            "hi",
            None,
            None,
        )
        .unwrap();
    }
    let (s1, b1) = get_reply(&fed, "m-raw", "public", "label").await;
    let (s2, b2) = get_reply(&fed, "m-rem", "public", "label").await;
    let (s3, b3) = get_reply(&fed, "m-raw", "public", "masked").await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(count_bytes(&b3, &t_raw), 0);
    assert_eq!(count_bytes(&b1, &t_raw) + count_bytes(&b2, &t_remote), 0);
}

#[tokio::test]
async fn u4a_c2_backfill_does_not_cross_generations() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g1", "priv/x")], 100).unwrap();
        record_msg(&db, "m-g1", "s@node-a", "q@node-a", "t");
        xmsg::storage::insert_reply(&db, "m-g1", "q@node-a", "G1-PRIVATE", None, None).unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g2", "priv/x")], 200).unwrap();
        record_msg(&db, "m-g2", "s@node-a", "q@node-a", "t");
        xmsg::storage::insert_reply(&db, "m-g2", "q@node-a", "G2-OWN", None, None).unwrap();
        public_selection::write_override(
            &mut db,
            &Key::new("s", "g2"),
            Source::Mc,
            Action::Public,
            Activation::Backfill,
            "op",
            300,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g2", "priv/x")], 301).unwrap();
    }
    let (s2, _) = get_reply(&fed, "m-g2", "public", "label").await;
    let (s1, _) = get_reply(&fed, "m-g1", "public", "label").await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(s1, StatusCode::NOT_FOUND);
}

#[test]
fn u4a_c3_relay_public_dto_enforces_hub_targets() {
    let node = xmsg::node::node_name_from_uri("spiffe://test/ns/leaves/sa/leaf").unwrap();
    let public = serde_json::to_vec(&PublicRepliesResponse {
        v: 2,
        node: node.clone(),
        message_id: "m1".to_owned(),
        replies: vec![xmsg::observe_export::PublicReplyItem {
            seq: 1,
            created_at: 1,
            replier: "Private".into(),
            text: "t".into(),
            truncated: false,
        }],
        has_more: false,
    })
    .unwrap();
    let owner = serde_json::to_vec(&serde_json::json!({
        "v": 2, "node": node, "message_id": "m1",
        "replies": [{"seq": 1, "message_id": "m1", "created_at": 1, "replier_session_id": format!("pub-1@{node}"), "text": "t", "truncated": false}],
        "has_more": false, "endpoints": [format!("pub-1@{node}"), format!("q@{node}")]
    }))
    .unwrap();
    let targets = Some(vec!["only-this-one".to_owned()]);
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_reply_dto_with_targets(
            &owner,
            "v=2&message_id=m1",
            true,
            targets.clone(),
        ),
        Err("denied")
    );
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_reply_dto_with_targets(
            &public,
            "v=2&message_id=m1&audience=public&private_counterparty=masked",
            true,
            targets,
        ),
        Err("denied")
    );
}

#[tokio::test]
async fn u4a_c1_force_private_live_generation_withdraws_its_records() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g1", "pub/p")], 100).unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g2", "pub/p")], 200).unwrap();
        record_msg(&db, "m2", "s@node-a", "q@node-a", "t");
        let seq = xmsg::storage::insert_reply(&db, "m2", "q@node-a", "G2-RECORD", None, None)
            .unwrap()
            .seq;
        let stamps: Vec<(String, String)> = db
            .prepare("SELECT session_id, generation FROM public_stamps WHERE record=?1")
            .unwrap()
            .query_map([format!("reply:{seq}")], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(stamps, vec![("s".to_owned(), "g2".to_owned())]);
    }
    let (before, _) = get_reply(&fed, "m2", "public", "label").await;
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(
            &mut db,
            &Key::new("s", "g2"),
            Source::Mc,
            Action::Private,
            Activation::Forward,
            "op",
            300,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g2", "pub/p")], 301).unwrap();
    }
    let (after, _) = get_reply(&fed, "m2", "public", "label").await;
    assert_eq!(before, StatusCode::OK);
    assert_eq!(after, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn u4a_m03_per_reply_replier_targets_check() {
    let (dir, fed, cfg) = setup_node(
        "node-a",
        collector_peer(true, Some(vec!["pub-1".to_owned(), "priv-1".to_owned()])),
    );
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/p")], 100)
            .unwrap();
        record_msg(&db, "m1", "pub-1@node-a", "priv-1@node-a", "t1");
        xmsg::storage::insert_reply(&db, "m1", "priv-1@node-a", "allowed-reply", None, None)
            .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "m1",
            "excluded-replier@node-a",
            "blocked-reply",
            None,
            None,
        )
        .unwrap();
    }
    let (st, body) = get_reply(&fed, "m1", "public", "masked").await;
    assert_eq!(st, StatusCode::OK);
    let parsed: PublicRepliesResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.replies.len(), 1);
    assert_eq!(parsed.replies[0].text, "allowed-reply");
}

#[tokio::test]
async fn u4a_m12_leaf_observe_public_opt_in_and_m13_no_config_refusal() {
    let dir_leaf = tempfile::tempdir().unwrap();
    let conn_leaf = Connection::open(dir_leaf.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn_leaf).unwrap();
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut cert_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let leaf_uri = "spiffe://test/ns/leaves/sa/leaf";
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    cert_params
        .subject_alt_names
        .push(rcgen::SanType::URI(leaf_uri.try_into().unwrap()));
    let cert_der = cert_params.self_signed(&kp).unwrap().der().to_vec();
    let mut leaf_peers = PeersMap::empty();
    let mut coll_cfg = collector_peer(true, None);
    coll_cfg.pin = None;
    coll_cfg.identities = Some(vec![coll_uri.to_owned()]);
    leaf_peers.insert(coll_cfg).unwrap();
    leaf_peers
        .insert(PeerConfig {
            name: "hub".to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf_uri.to_owned()]),
            allow: vec!["observe".to_owned()],
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        })
        .unwrap();
    leaf_peers.reverse_observe.leaf_enabled = true;
    leaf_peers
        .reverse_observe
        .routes
        .push(xmsg::observe_relay::Route {
            hub: hub_uri.to_owned(),
            leaf: leaf_uri.to_owned(),
            collector: coll_uri.to_owned(),
        });
    let fed_leaf = Arc::new(FedState {
        discovery: Default::default(),
        node_name: xmsg::node::node_name_from_uri(leaf_uri).unwrap(),
        peers: Arc::new(leaf_peers).into(),
        cert_der,
        cert_chain_der: vec![],
        key_der: vec![],
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn_leaf)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir_leaf.path().join("presence"),
            brain_dir: dir_leaf.path().join("brain"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 1024 * 1024,
        is_leaf: true,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(60),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });
    let cfg_leaf = Config {
        public_roots: vec![dir_leaf.path().join("pub")],
        private_roots: vec![dir_leaf.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    {
        let mut db = fed_leaf.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_leaf,
            &[obs(&dir_leaf, "pub-1", "g1", "pub/p")],
            100,
        )
        .unwrap();
        let leaf_node = fed_leaf.node_name.clone();
        record_msg(
            &db,
            "m1",
            &format!("pub-1@{leaf_node}"),
            &format!("priv-1@{leaf_node}"),
            "t1",
        );
        xmsg::storage::insert_reply(
            &db,
            "m1",
            &format!("priv-1@{leaf_node}"),
            "leaf-ok",
            None,
            None,
        )
        .unwrap();
    }
    let q = "v=2&message_id=m1&audience=public&private_counterparty=masked";
    assert_eq!(
        xmsg::observe_relay::test_hooks::leaf_read_public_reply(
            fed_leaf.clone(),
            "hub",
            hub_uri,
            coll_uri,
            q,
            false
        )
        .await,
        Err("denied")
    );
    let leaf_ok = xmsg::observe_relay::test_hooks::leaf_read_public_reply(
        fed_leaf.clone(),
        "hub",
        hub_uri,
        coll_uri,
        q,
        true,
    )
    .await;
    assert!(leaf_ok.is_ok(), "{leaf_ok:?}");
    // M13: no selection config loaded returns identical 404 status and byte length as missing/private.
    let (_dir, fed, _cfg) = setup_node("node-a", collector_peer(true, None));
    let (st_nocfg, body_nocfg) = get_reply(&fed, "m1", "public", "label").await;
    let (_dir2, fed2, cfg2) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed2.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg2, &[obs(&_dir2, "pub-1", "g1", "pub/p")], 100)
            .unwrap();
    }
    let (st_missing, body_missing) = get_reply(&fed2, "missing", "public", "label").await;
    assert_eq!(st_nocfg, StatusCode::NOT_FOUND);
    assert_eq!(st_nocfg, st_missing);
    assert_eq!(body_nocfg.len(), body_missing.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u4a_m15_wired_reply_inner_release_recheck() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let k_pub = Key::new("pub-1", "g1");
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/p")], 100)
            .unwrap();
        record_msg(&db, "m1", "pub-1@node-a", "priv-1@node-a", "t1");
        xmsg::storage::insert_reply(&db, "m1", "priv-1@node-a", "held-reply", None, None).unwrap();
    }
    let controls = xmsg::observe_fed::test_hooks::controls(&fed);
    controls.before_emit.arm(1);
    let req = get_reply(&fed, "m1", "public", "masked");
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .expect("before_emit reached");
        {
            let mut db = fed.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &k_pub,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "op",
                200,
            )
            .unwrap();
            public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/p")], 201)
                .unwrap();
        }
        controls.before_emit.release();
    };
    let ((st, body), ()) = tokio::join!(req, revoke);
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(count_bytes(&body, "held-reply"), 0);
}

#[tokio::test]
async fn u4a_f1_attestation_window_does_not_attribute_to_ended_generation() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g1", "pub/p")], 100).unwrap();
        // g1 ends; g2 has started but is not yet attested.
        public_selection::reconcile(&mut db, &cfg, &[], 105).unwrap();
        record_msg(&db, "m-win", "s@node-a", "q@node-a", "t");
        xmsg::storage::insert_reply(&db, "m-win", "q@node-a", "WINDOW-RECORD", None, None).unwrap();
        // g2 attested later under a private root.
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "s", "g2", "priv/x")], 110).unwrap();
    }
    let (st, body) = get_reply(&fed, "m-win", "public", "label").await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "body={}",
        String::from_utf8_lossy(&body)
    );
}

#[tokio::test]
async fn u4a_m23_upsert_redelivery_does_not_restamp() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "priv/p")], 100)
            .unwrap();
        let msg = xmsg::storage::MessageRecord {
            id: "m-upsert".to_owned(),
            created_at: 1700000000,
            session_id: "priv-1@node-a".to_owned(),
            from_name: "pub-1@node-a".to_owned(),
            bytes: 5,
            outcome: "delivered".to_owned(),
            recipient_harness: "codex".to_owned(),
            return_harness: Some("codex".to_owned()),
            return_session_id: Some("pub-1@node-a".to_owned()),
            thread_id: "t1".to_owned(),
            return_host: None,
        };
        xmsg::storage::insert_message(&db, &msg).unwrap();
        // Open public interval for pub-1, then redeliver via upsert_message.
        public_selection::write_override(
            &mut db,
            &Key::new("pub-1", "g1"),
            Source::Mc,
            Action::Public,
            Activation::Forward,
            "op",
            105,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "priv/p")], 106)
            .unwrap();
        xmsg::storage::upsert_message(&db, &msg).unwrap();
        let stamps: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM public_stamps WHERE record='msg:m-upsert'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stamps, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u4a_m24_has_more_false_when_release_withdraws_items() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let k_pub2 = Key::new("pub-2", "g2");
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[
                obs(&dir, "pub-1", "g1", "pub/p1"),
                obs(&dir, "pub-2", "g2", "pub/p2"),
            ],
            100,
        )
        .unwrap();
        record_msg(&db, "m-more", "priv-1@node-a", "priv-2@node-a", "t1");
        for i in 0..63 {
            xmsg::storage::insert_reply(
                &db,
                "m-more",
                "pub-1@node-a",
                &format!("r-{i}"),
                None,
                None,
            )
            .unwrap();
        }
        // 64th and 65th replies come from pub-2, triggering has_more=true before release.
        xmsg::storage::insert_reply(&db, "m-more", "pub-2@node-a", "r-63", None, None).unwrap();
        xmsg::storage::insert_reply(&db, "m-more", "pub-2@node-a", "r-64", None, None).unwrap();
    }
    let controls = xmsg::observe_fed::test_hooks::controls(&fed);
    controls.before_emit.arm(1);
    let req = get_reply(&fed, "m-more", "public", "masked");
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .expect("before_emit reached");
        {
            let mut db = fed.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &k_pub2,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "op",
                200,
            )
            .unwrap();
            public_selection::reconcile(
                &mut db,
                &cfg,
                &[
                    obs(&dir, "pub-1", "g1", "pub/p1"),
                    obs(&dir, "pub-2", "g2", "pub/p2"),
                ],
                201,
            )
            .unwrap();
        }
        controls.before_emit.release();
    };
    let ((st, body), ()) = tokio::join!(req, revoke);
    assert_eq!(st, StatusCode::OK);
    let parsed: PublicRepliesResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.replies.len(), 63);
    assert!(!parsed.has_more);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u4a_relay_public_read_clears_has_more_when_release_withdraws_items() {
    let dir_leaf = tempfile::tempdir().unwrap();
    let conn_leaf = Connection::open(dir_leaf.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn_leaf).unwrap();
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut cert_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let leaf_uri = "spiffe://test/ns/leaves/sa/leaf";
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    cert_params
        .subject_alt_names
        .push(rcgen::SanType::URI(leaf_uri.try_into().unwrap()));
    let cert_der = cert_params.self_signed(&kp).unwrap().der().to_vec();
    let mut leaf_peers = PeersMap::empty();
    let mut coll_cfg = collector_peer(true, None);
    coll_cfg.pin = None;
    coll_cfg.identities = Some(vec![coll_uri.to_owned()]);
    leaf_peers.insert(coll_cfg).unwrap();
    leaf_peers
        .insert(PeerConfig {
            name: "hub".to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf_uri.to_owned()]),
            allow: vec!["observe".to_owned()],
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        })
        .unwrap();
    leaf_peers.reverse_observe.leaf_enabled = true;
    leaf_peers
        .reverse_observe
        .routes
        .push(xmsg::observe_relay::Route {
            hub: hub_uri.to_owned(),
            leaf: leaf_uri.to_owned(),
            collector: coll_uri.to_owned(),
        });
    let fed_leaf = Arc::new(FedState {
        discovery: Default::default(),
        node_name: xmsg::node::node_name_from_uri(leaf_uri).unwrap(),
        peers: Arc::new(leaf_peers).into(),
        cert_der,
        cert_chain_der: vec![],
        key_der: vec![],
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn_leaf)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir_leaf.path().join("presence"),
            brain_dir: dir_leaf.path().join("brain"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 1024 * 1024,
        is_leaf: true,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(60),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });
    let cfg_leaf = Config {
        public_roots: vec![dir_leaf.path().join("pub")],
        private_roots: vec![dir_leaf.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    let k_pub2 = Key::new("pub-2", "g2");
    {
        let mut db = fed_leaf.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_leaf,
            &[
                obs(&dir_leaf, "pub-1", "g1", "pub/p1"),
                obs(&dir_leaf, "pub-2", "g2", "pub/p2"),
            ],
            100,
        )
        .unwrap();
        let leaf_node = fed_leaf.node_name.clone();
        record_msg(
            &db,
            "m-more",
            &format!("priv-1@{leaf_node}"),
            &format!("priv-2@{leaf_node}"),
            "t1",
        );
        for i in 0..63 {
            xmsg::storage::insert_reply(
                &db,
                "m-more",
                &format!("pub-1@{leaf_node}"),
                &format!("r-{i}"),
                None,
                None,
            )
            .unwrap();
        }
        // 64th and 65th replies come from pub-2, triggering has_more=true before release.
        xmsg::storage::insert_reply(
            &db,
            "m-more",
            &format!("pub-2@{leaf_node}"),
            "r-63",
            None,
            None,
        )
        .unwrap();
        xmsg::storage::insert_reply(
            &db,
            "m-more",
            &format!("pub-2@{leaf_node}"),
            "r-64",
            None,
            None,
        )
        .unwrap();
    }
    let controls = xmsg::observe_fed::test_hooks::controls(&fed_leaf);
    controls.before_emit.arm(1);
    let q = "v=2&message_id=m-more&audience=public&private_counterparty=masked";
    let req = xmsg::observe_relay::test_hooks::leaf_read_public_reply(
        fed_leaf.clone(),
        "hub",
        hub_uri,
        coll_uri,
        q,
        true,
    );
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .expect("before_emit reached");
        {
            let mut db = fed_leaf.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &k_pub2,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "op",
                200,
            )
            .unwrap();
            public_selection::reconcile(
                &mut db,
                &cfg_leaf,
                &[
                    obs(&dir_leaf, "pub-1", "g1", "pub/p1"),
                    obs(&dir_leaf, "pub-2", "g2", "pub/p2"),
                ],
                201,
            )
            .unwrap();
        }
        controls.before_emit.release();
    };
    let (res, ()) = tokio::join!(req, revoke);
    let body = res.expect("relay public read succeeds");
    let parsed: PublicRepliesResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.replies.len(), 63);
    assert!(!parsed.has_more);
}

#[test]
fn u4a_b_dead_process_before_reconcile_does_not_stamp() {
    let dir = TempDir::new().unwrap();
    let conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let mut conn = conn;
    let cfg = Config {
        public_roots: vec![dir.path().join("pub")],
        private_roots: vec![dir.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let mut observation = obs(&dir, "pub-live", "g1", "pub/p");
    let live = std::path::Path::new(xmsg::process::LIVE_PROC_ROOT);
    observation.pid = Some(child.id());
    observation.proc_start = Some(xmsg::process::starttime(live, child.id()).unwrap());
    observation.boot_id = Some(xmsg::process_identity::launch_boot_id().unwrap());
    public_selection::reconcile(&mut conn, &cfg, &[observation], 100).unwrap();

    let stamped_live =
        public_selection::stamp_record_for_sessions(&conn, "msg:while-alive", &["pub-live"])
            .unwrap();
    assert_eq!(stamped_live, 1);

    let _ = child.kill();
    let _ = child.wait();

    // Without running reconcile again, capture must still refuse to stamp the exited generation.
    let stamped_dead =
        public_selection::stamp_record_for_sessions(&conn, "msg:after-exit", &["pub-live"])
            .unwrap();
    assert_eq!(
        stamped_dead, 0,
        "exited process before next reconcile must not stamp"
    );
    let party_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM public_party_generations WHERE record='msg:after-exit'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(party_rows, 0);

    // Missing pid/proc_start/boot_id must also fail closed (no production fallback).
    let mut no_pid_obs = obs(&dir, "pub-no-pid", "g1", "pub/p");
    no_pid_obs.pid = None;
    no_pid_obs.proc_start = None;
    no_pid_obs.boot_id = None;
    public_selection::reconcile(&mut conn, &cfg, &[no_pid_obs], 101).unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions(&conn, "msg:no-pid", &["pub-no-pid"]).unwrap(),
        0,
        "missing pid/proc_start/boot_id must fail closed"
    );
}

#[test]
fn u4a_b_after_reboot_boot_id_mismatch_does_not_stamp() {
    let dir = TempDir::new().unwrap();
    let proc_root = dir.path().join("proc");
    std::fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
    std::fs::create_dir_all(proc_root.join("4242")).unwrap();
    std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot-1\n").unwrap();
    // /proc/<pid>/stat: "(comm) S ..." with field 22 (index 19 after ')') = 12345.
    let stat_fields = vec!["0"; 20].join(" ");
    std::fs::write(
        proc_root.join("4242/stat"),
        format!("4242 (sleep) S {stat_fields}").replace(" 0 0 0", " 0 0 12345"),
    )
    .unwrap();
    // Put 12345 cleanly at index 19 after ')'.
    let mut fields = vec!["0"; 22];
    fields[19] = "12345";
    std::fs::write(
        proc_root.join("4242/stat"),
        format!("4242 (sleep) S {}", fields.join(" ")),
    )
    .unwrap();

    let mut conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let cfg = Config {
        public_roots: vec![dir.path().join("pub")],
        private_roots: vec![dir.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    let mut observation = obs(&dir, "pub-boot", "g1", "pub/p");
    observation.pid = Some(4242);
    observation.proc_start = Some(xmsg::process::starttime(&proc_root, 4242).unwrap());
    observation.boot_id = Some("boot-1".into());
    public_selection::reconcile(&mut conn, &cfg, &[observation], 100).unwrap();

    assert_eq!(
        public_selection::stamp_record_for_sessions_with_proc_root(
            &conn,
            &proc_root,
            "msg:boot1",
            &["pub-boot"],
        )
        .unwrap(),
        1
    );

    // Simulate reboot with identical pid (4242) and proc_start (12345), but new boot_id.
    std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot-2\n").unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions_with_proc_root(
            &conn,
            &proc_root,
            "msg:boot2",
            &["pub-boot"],
        )
        .unwrap(),
        0,
        "after-reboot collision on pid and proc_start with different boot_id must not stamp"
    );
    let party_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM public_party_generations WHERE record='msg:boot2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(party_rows, 0);
}

fn gate531_cfg(dir: &TempDir) -> Config {
    Config {
        public_roots: vec![dir.path().join("pub")],
        private_roots: vec![dir.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    }
}

#[test]
fn gate531_pid_reuse_same_boot_different_start_does_not_stamp() {
    let dir = TempDir::new().unwrap();
    let mut conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let cfg = gate531_cfg(&dir);
    // control arm: true start of a live pid stamps
    let ctl = obs(&dir, "ctl", "g1", "pub/p");
    // probe arm: same live pid, a different recorded start (the pid was reused)
    let mut reused = obs(&dir, "reused", "g1", "pub/p");
    let real = reused.proc_start.clone().unwrap();
    reused.proc_start = Some(format!("{}9", real));
    public_selection::reconcile(&mut conn, &cfg, &[ctl, reused], 100).unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions(&conn, "m:ctl", &["ctl"]).unwrap(),
        1,
        "control"
    );
    assert_eq!(
        public_selection::stamp_record_for_sessions(&conn, "m:reused", &["reused"]).unwrap(),
        0,
        "pid reuse"
    );
}

#[test]
fn gate531_unreadable_boot_id_at_capture_does_not_stamp() {
    let dir = TempDir::new().unwrap();
    let proc_root = dir.path().join("proc");
    std::fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
    std::fs::create_dir_all(proc_root.join("4242")).unwrap();
    std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot-1\n").unwrap();
    let mut fields = vec!["0"; 22];
    fields[19] = "12345";
    std::fs::write(
        proc_root.join("4242/stat"),
        format!("4242 (sleep) S {}", fields.join(" ")),
    )
    .unwrap();
    let mut conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let cfg = gate531_cfg(&dir);
    let mut o = obs(&dir, "pb", "g1", "pub/p");
    o.pid = Some(4242);
    o.proc_start = Some(xmsg::process::starttime(&proc_root, 4242).unwrap());
    o.boot_id = Some("boot-1".into());
    public_selection::reconcile(&mut conn, &cfg, &[o], 100).unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions_with_proc_root(
            &conn,
            &proc_root,
            "m:1",
            &["pb"]
        )
        .unwrap(),
        1,
        "control"
    );
    std::fs::remove_file(proc_root.join("sys/kernel/random/boot_id")).unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions_with_proc_root(
            &conn,
            &proc_root,
            "m:2",
            &["pb"]
        )
        .unwrap(),
        0,
        "no boot_id"
    );
}

#[test]
fn gate531_zombie_does_not_stamp() {
    let dir = TempDir::new().unwrap();
    let proc_root = dir.path().join("proc");
    std::fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
    std::fs::create_dir_all(proc_root.join("4242")).unwrap();
    std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot-1\n").unwrap();
    let mut fields = vec!["0"; 22];
    fields[19] = "12345";
    std::fs::write(
        proc_root.join("4242/stat"),
        format!("4242 (sleep) S {}", fields.join(" ")),
    )
    .unwrap();
    let mut conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let cfg = gate531_cfg(&dir);
    let mut o = obs(&dir, "z", "g1", "pub/p");
    o.pid = Some(4242);
    o.proc_start = Some(xmsg::process::starttime(&proc_root, 4242).unwrap());
    o.boot_id = Some("boot-1".into());
    public_selection::reconcile(&mut conn, &cfg, &[o], 100).unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions_with_proc_root(
            &conn,
            &proc_root,
            "m:alive",
            &["z"]
        )
        .unwrap(),
        1,
        "alive control must stamp"
    );
    std::fs::write(
        proc_root.join("4242/stat"),
        format!("4242 (sleep) Z {}", fields.join(" ")),
    )
    .unwrap();
    assert_eq!(
        public_selection::stamp_record_for_sessions_with_proc_root(
            &conn,
            &proc_root,
            "m:zombie",
            &["z"]
        )
        .unwrap(),
        0,
        "zombie (state Z) must not stamp"
    );
}

fn u5b_canary() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("CNY{:x}{:x}", n, std::process::id())
}

fn u5b_count(hay: &[u8], needle: &str) -> usize {
    hay.windows(needle.len())
        .filter(|w| *w == needle.as_bytes())
        .count()
}

fn u5b_fault(fed: &Arc<FedState>) {
    fed.db
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER u5b_fi BEFORE INSERT ON public_read_audit BEGIN SELECT RAISE(ABORT,'u5b'); END;
             CREATE TRIGGER u5b_fu BEFORE UPDATE ON public_read_audit BEGIN SELECT RAISE(ABORT,'u5b'); END;",
        )
        .unwrap();
}

fn u5b_unfault(fed: &Arc<FedState>) {
    fed.db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER u5b_fi; DROP TRIGGER u5b_fu;")
        .unwrap();
}

fn u5b_rows(fed: &Arc<FedState>) -> Vec<(String, String, String, String, i64, i64)> {
    let db = fed.db.lock().unwrap();
    let mut stmt = db
        .prepare("SELECT peer, session_id, generation, outcome, count, bytes FROM public_read_audit ORDER BY session_id")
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
}

fn u5b_dump(fed: &Arc<FedState>) -> Vec<u8> {
    let db = fed.db.lock().unwrap();
    let mut out = Vec::new();
    for table in [
        "public_read_audit",
        "public_read_audit_meta",
        "public_override_audit",
    ] {
        let mut stmt = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let cols = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..cols {
                let v: rusqlite::types::Value = row.get(i).unwrap();
                out.extend_from_slice(format!("{v:?}|").as_bytes());
            }
            out.push(b'\n');
        }
    }
    out
}

#[tokio::test]
async fn u5b_direct_reply_audit_before_release() {
    let canary = u5b_canary();
    let (dir2, fed_on, cfg2) = setup_node("node-a", collector_peer(true, None));
    {
        let mut db = fed_on.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg2,
            &[
                obs(&dir2, "pub-1", "g1", "pub/proj"),
                obs(&dir2, "priv-1", "g-priv", "priv/secret"),
            ],
            100,
        )
        .unwrap();
        record_msg(&db, "m1", "pub-1@node-a", "priv-1@node-a", "t1");
        xmsg::storage::insert_reply(&db, "m1", "priv-1@node-a", &canary, None, None).unwrap();
    }
    fed_on.set_epoch_secs_for_test(Some(1_700_000_040));
    let (st, body) = get_reply(&fed_on, "m1", "public", "label").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(u5b_count(&body, &canary), 1);
    let rows = u5b_rows(&fed_on);
    assert!(
        !rows.is_empty(),
        "no public_read_audit row after an ok public read"
    );
    for r in &rows {
        assert_eq!(
            (r.3.as_str(), r.4, r.5),
            ("ok", 1, body.len() as i64),
            "{r:?}"
        );
    }
    fed_on.set_epoch_secs_for_test(Some(1_700_000_040));
    let (st2, body2) = get_reply(&fed_on, "m1", "public", "label").await;
    assert_eq!(st2, StatusCode::OK);
    let rows2 = u5b_rows(&fed_on);
    assert_eq!(rows2.len(), rows.len(), "same-minute reads must coalesce");
    for r in &rows2 {
        assert_eq!((r.4, r.5), (2, (body.len() + body2.len()) as i64), "{r:?}");
    }
    fed_on.set_epoch_secs_for_test(Some(1_700_000_100));
    let (st3, body3) = get_reply(&fed_on, "m1", "public", "label").await;
    assert_eq!(st3, StatusCode::OK);
    let rows3 = u5b_rows(&fed_on);
    assert_eq!(
        rows3.len(),
        rows.len() * 2,
        "next-minute read must create a new row"
    );
    let total_count: i64 = rows3.iter().map(|r| r.4).sum();
    let total_bytes: i64 = rows3.iter().map(|r| r.5).sum();
    assert_eq!(
        (total_count, total_bytes),
        (
            3 * rows.len() as i64,
            (body.len() + body2.len() + body3.len()) as i64 * rows.len() as i64
        )
    );
    let dump = u5b_dump(&fed_on);
    assert_eq!(u5b_count(&dump, &canary), 0);
    assert!(u5b_count(&dump, "pub-1") > 0, "scan instrument control");

    u5b_fault(&fed_on);
    let (st_f, body_f) = get_reply(&fed_on, "m1", "public", "label").await;
    u5b_unfault(&fed_on);
    assert_ne!(st_f, StatusCode::OK);
    assert_eq!(u5b_count(&body_f, &canary), 0);

    fed_on
        .db
        .lock()
        .unwrap()
        .execute_batch("PRAGMA query_only=ON;")
        .unwrap();
    let (st_r, body_r) = get_reply(&fed_on, "m1", "public", "label").await;
    fed_on
        .db
        .lock()
        .unwrap()
        .execute_batch("PRAGMA query_only=OFF;")
        .unwrap();
    assert_ne!(st_r, StatusCode::OK);
    assert_eq!(u5b_count(&body_r, &canary), 0);

    let (st_c, body_c) = get_reply(&fed_on, "m1", "public", "label").await;
    assert_eq!(st_c, StatusCode::OK);
    assert_eq!(u5b_count(&body_c, &canary), 1);
}

#[tokio::test]
async fn u5b_relay_reply_audit_before_release() {
    let canary = u5b_canary();
    let dir_leaf = tempfile::tempdir().unwrap();
    let leaf_root = dir_leaf.path().canonicalize().unwrap();
    let conn_leaf = Connection::open(leaf_root.join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn_leaf).unwrap();
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut cert_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let leaf_uri = "spiffe://test/ns/leaves/sa/leaf";
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    cert_params
        .subject_alt_names
        .push(rcgen::SanType::URI(leaf_uri.try_into().unwrap()));
    let cert_der = cert_params.self_signed(&kp).unwrap().der().to_vec();
    let mut leaf_peers = PeersMap::empty();
    let mut coll_cfg = collector_peer(true, None);
    coll_cfg.pin = None;
    coll_cfg.identities = Some(vec![coll_uri.to_owned()]);
    leaf_peers.insert(coll_cfg).unwrap();
    leaf_peers
        .insert(PeerConfig {
            name: "hub".to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf_uri.to_owned()]),
            allow: vec!["observe".to_owned()],
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        })
        .unwrap();
    leaf_peers.reverse_observe.leaf_enabled = true;
    leaf_peers
        .reverse_observe
        .routes
        .push(xmsg::observe_relay::Route {
            hub: hub_uri.to_owned(),
            leaf: leaf_uri.to_owned(),
            collector: coll_uri.to_owned(),
        });
    let fed_leaf = Arc::new(FedState {
        discovery: Default::default(),
        node_name: xmsg::node::node_name_from_uri(leaf_uri).unwrap(),
        peers: Arc::new(leaf_peers).into(),
        cert_der,
        cert_chain_der: vec![],
        key_der: vec![],
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn_leaf)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: leaf_root.join("presence"),
            brain_dir: leaf_root.join("brain"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 1024 * 1024,
        is_leaf: true,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(60),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });
    let cfg_leaf = Config {
        public_roots: vec![leaf_root.join("pub")],
        private_roots: vec![leaf_root.join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    {
        let mut db = fed_leaf.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_leaf,
            &[obs(&dir_leaf, "pub-1", "g1", "pub/p")],
            100,
        )
        .unwrap();
        let leaf_node = fed_leaf.node_name.clone();
        record_msg(
            &db,
            "m1",
            &format!("pub-1@{leaf_node}"),
            &format!("priv-1@{leaf_node}"),
            "t1",
        );
        xmsg::storage::insert_reply(
            &db,
            "m1",
            &format!("priv-1@{leaf_node}"),
            &canary,
            None,
            None,
        )
        .unwrap();
    }
    let q = "v=2&message_id=m1&audience=public&private_counterparty=masked";
    let ok = xmsg::observe_relay::test_hooks::leaf_read_public_reply(
        fed_leaf.clone(),
        "hub",
        hub_uri,
        coll_uri,
        q,
        true,
    )
    .await
    .unwrap();
    assert_eq!(u5b_count(&ok, &canary), 1);
    let rows = u5b_rows(&fed_leaf);
    assert!(!rows.is_empty());
    for r in &rows {
        assert_eq!(
            (r.3.as_str(), r.4, r.5),
            ("ok", 1, ok.len() as i64),
            "{r:?}"
        );
    }
    let dump = u5b_dump(&fed_leaf);
    assert_eq!(u5b_count(&dump, &canary), 0);
    u5b_fault(&fed_leaf);
    let faulted = xmsg::observe_relay::test_hooks::leaf_read_public_reply(
        fed_leaf.clone(),
        "hub",
        hub_uri,
        coll_uri,
        q,
        true,
    )
    .await;
    u5b_unfault(&fed_leaf);
    assert!(
        faulted.is_err(),
        "relay public reply released with the audit faulted"
    );
    fed_leaf
        .db
        .lock()
        .unwrap()
        .execute_batch("PRAGMA query_only=ON;")
        .unwrap();
    let ro = xmsg::observe_relay::test_hooks::leaf_read_public_reply(
        fed_leaf.clone(),
        "hub",
        hub_uri,
        coll_uri,
        q,
        true,
    )
    .await;
    fed_leaf
        .db
        .lock()
        .unwrap()
        .execute_batch("PRAGMA query_only=OFF;")
        .unwrap();
    assert!(ro.is_err());
}

#[tokio::test]
async fn u5b_node_run_tick_prunes_and_withdrawn_audit() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let old_at = 100i64;
    let now = old_at + (public_selection::DEFAULT_AUDIT_RETENTION_DAYS as i64 + 2) * 86_400;
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &[obs(&dir, "pub-1", "g1", "pub/proj")], 100)
            .unwrap();
        public_selection::record_public_read(&db, "collector", "pub-1", "g1", "ok", 120, old_at)
            .unwrap();
        // Withdraw the session via reconcile (moving to private root) and verify `withdrawn` row in public_override_audit (C6/M13).
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(&dir, "pub-1", "g1", "priv/secret")],
            200,
        )
        .unwrap();
        let withdrawn_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM public_override_audit WHERE session_id='pub-1' AND generation='g1' AND action='withdrawn'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            withdrawn_count, 1,
            "C6/M13: reconcile close must write a withdrawn row in public_override_audit"
        );
    }

    // C1: production tick must prune old public_read_audit rows and update public_read_audit_pruned.
    public_selection::run_tick(&fed, &cfg, now).unwrap();
    {
        let db = fed.db.lock().unwrap();
        let remaining: i64 = db
            .query_row("SELECT COUNT(*) FROM public_read_audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 0, "C1: run_tick must prune expired rows");
        assert_eq!(
            public_selection::public_read_audit_pruned(&db).unwrap(),
            1,
            "C1/C2: public_read_audit_pruned must increment after run_tick prune"
        );

        // M9: verify oldest-first cap pruning keeps the newer row.
        public_selection::record_public_read(&db, "collector", "s-old", "g1", "ok", 10, now - 120)
            .unwrap();
        public_selection::record_public_read(&db, "collector", "s-new", "g1", "ok", 20, now - 60)
            .unwrap();
    }
    {
        let mut db = fed.db.lock().unwrap();
        let pruned = public_selection::prune_public_read_audit(&mut db, 30, 1, now).unwrap();
        assert_eq!(pruned, 1);
        let kept: String = db
            .query_row("SELECT session_id FROM public_read_audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, "s-new", "M9: cap prune must delete oldest-first");
    }
}

async fn get_public_body(fed: &Arc<FedState>, id: &str) -> (StatusCode, Vec<u8>) {
    get_export(
        fed,
        format!("/fed/v2/observe/message?v=2&message_id={id}&audience=public"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_body_requires_record_consent_and_has_opaque_refusals() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let g1 = obs(&dir, "public-sender", "g1", "pub/proj");
    let now = xmsg::storage::now_epoch_secs();
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&g1), 100).unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        let mk = |id: &str, from: &str, to: &str, at: i64, stamp: bool| {
            record_msg(&db, id, from, to, "t");
            xmsg::message_body::capture(&db, id, &format!("G576_TEXT_{id}"), at).unwrap();
            if stamp {
                public_selection::stamp(&db, &format!("body:{id}"), std::slice::from_ref(&g1.key))
                    .unwrap();
            }
        };
        mk("fwd", "public-sender@node-a", "private@node-a", now, true);
        mk(
            "unstamped",
            "public-sender@node-a",
            "private@node-a",
            now,
            false,
        );
        mk(
            "expired",
            "public-sender@node-a",
            "private@node-a",
            now - 7200,
            true,
        );
        mk("bystander", "other@node-a", "private@node-a", now, true);
        mk(
            "remote",
            "public-sender@node-b",
            "private@node-a",
            now,
            true,
        );
        mk(
            "failed",
            "public-sender@node-a",
            "private@node-a",
            now,
            true,
        );
        db.execute("UPDATE messages SET outcome='failed' WHERE id='failed'", [])
            .unwrap();
        // private gap: party row only, as U6p-a records for a private-at-capture attested party.
        mk("gap", "public-sender@node-a", "private@node-a", now, false);
        db.execute(
            "INSERT INTO public_party_generations(record,session_id,generation) VALUES ('body:gap','public-sender','g1')",
            [],
        )
        .unwrap();
        let stored: i64 = db
            .query_row("SELECT count(*) FROM message_bodies", [], |r| r.get(0))
            .unwrap();
        eprintln!("G576 stored bodies: {stored}");
        assert_eq!(
            stored, 7,
            "control: every fixture body is stored, expired included"
        );
    }
    let ok = get_public_body(&fed, "fwd").await;
    assert_eq!(ok.0, StatusCode::OK, "control");
    let missing = get_public_body(&fed, "missing").await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    for id in [
        "unstamped",
        "expired",
        "bystander",
        "remote",
        "failed",
        "gap",
    ] {
        let r = get_public_body(&fed, id).await;
        eprintln!(
            "G576 node refusal {id}: {} len={} {:?}",
            r.0,
            r.1.len(),
            String::from_utf8_lossy(&r.1)
        );
        assert_eq!(r, missing, "G576 {id} must be refused like missing");
    }
    // Peer without observe_public, and a node with capture off: identical bytes.
    let (dir2, fed2, cfg2) = setup_node("node-a", collector_peer(false, None));
    {
        let mut db = fed2.db.lock().unwrap();
        let p = obs(&dir2, "public-sender", "g1", "pub/proj");
        public_selection::reconcile(&mut db, &cfg2, std::slice::from_ref(&p), 100).unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        record_msg(&db, "fwd", "public-sender@node-a", "private@node-a", "t");
        xmsg::message_body::capture(&db, "fwd", "G576_TEXT_fwd", now).unwrap();
        public_selection::stamp(&db, "body:fwd", std::slice::from_ref(&p.key)).unwrap();
    }
    let r = get_public_body(&fed2, "fwd").await;
    eprintln!(
        "G576 node refusal no-observe_public: {} len={}",
        r.0,
        r.1.len()
    );
    assert_eq!(r, missing, "G576 observe_public=false");
    // Re-registration: a new generation g2 (forward public) does not carry g1's stamp.
    {
        let mut db = fed.db.lock().unwrap();
        let g2 = obs(&dir, "public-sender", "g2", "pub/proj");
        public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&g2), 300).unwrap();
    }
    let r = get_public_body(&fed, "fwd").await;
    eprintln!(
        "G576 after re-registration g2 (g1 ended, interval open): {}",
        r.0
    );
    assert_eq!(
        r.0,
        StatusCode::OK,
        "U4: an ended generation's own stamped record stays served"
    );
    let intervals = |fed: &Arc<FedState>| -> Vec<(String, String, i64, Option<i64>)> {
        let db = fed.db.lock().unwrap();
        let mut st = db.prepare("SELECT session_id,generation,interval_id,closed_at FROM public_intervals ORDER BY interval_id").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let ovr = |key: Key, action: Action, act: Activation, at: i64| {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(&mut db, &key, Source::Mc, action, act, "op", at).unwrap();
    };
    let k2 = Key::new("public-sender", "g2");
    ovr(g1.key.clone(), Action::Private, Activation::Forward, 305);
    assert_eq!(
        get_public_body(&fed, "fwd").await,
        missing,
        "G576 force-private g1 (g2 public)"
    );
    ovr(k2.clone(), Action::Public, Activation::Backfill, 310);
    assert_eq!(
        get_public_body(&fed, "fwd").await,
        missing,
        "G576 backfill on g2 must not release g1 body"
    );
    assert_eq!(
        get_public_body(&fed, "gap").await,
        missing,
        "G576 backfill on g2 must not release g1 gap body"
    );
    ovr(g1.key.clone(), Action::Public, Activation::Forward, 315);
    let repub = get_public_body(&fed, "fwd").await;
    eprintln!(
        "G576 g1 republished forward: fwd={} intervals={:?}",
        repub.0,
        intervals(&fed)
    );
    assert_eq!(
        get_public_body(&fed, "gap").await,
        missing,
        "G576 forward republication never releases the gap"
    );
    ovr(g1.key.clone(), Action::Public, Activation::Backfill, 320);
    let fwd_bf = get_public_body(&fed, "fwd").await;
    let gap_bf = get_public_body(&fed, "gap").await;
    eprintln!("G576 backfill g1: fwd={} gap={}", fwd_bf.0, gap_bf.0);
    for id in ["unstamped", "bystander", "remote", "failed", "expired"] {
        assert_eq!(
            get_public_body(&fed, id).await,
            missing,
            "G576 backfill g1 must not release {id}"
        );
    }
    ovr(g1.key.clone(), Action::Private, Activation::Forward, 330);
    assert_eq!(
        get_public_body(&fed, "fwd").await,
        missing,
        "G576 force-private g1"
    );
    assert_eq!(
        get_public_body(&fed, "gap").await,
        missing,
        "G576 force-private g1 gap"
    );
    assert_eq!(
        fwd_bf.0,
        StatusCode::OK,
        "G576 backfill g1 releases its own stamped record"
    );
    assert_eq!(
        repub, missing,
        "G576 forward republication must not resurrect interval-1 body"
    );
    eprintln!("G576 NOTE gap-under-backfill status {}", gap_bf.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_body_node_pool_is_bounded() {
    let (dir, fed, mut cfg) = setup_node("node-a", collector_peer(true, None));
    cfg.public_reads_per_minute = 2;
    let p = obs(&dir, "public-sender", "g1", "pub/proj");
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&p), 100).unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        record_msg(&db, "fwd", "public-sender@node-a", "private@node-a", "t");
        xmsg::message_body::capture(&db, "fwd", "G576_POOL", xmsg::storage::now_epoch_secs())
            .unwrap();
        public_selection::stamp(&db, "body:fwd", std::slice::from_ref(&p.key)).unwrap();
    }
    let mut statuses = Vec::new();
    for _ in 0..4 {
        statuses.push(get_public_body(&fed, "fwd").await.0);
    }
    eprintln!("G576 pool statuses {statuses:?}");
    assert_eq!(statuses[0], StatusCode::OK);
    assert_eq!(statuses[1], StatusCode::OK);
    assert_eq!(statuses[2], StatusCode::TOO_MANY_REQUESTS);
    // owner reads never take a public slot
    let owner = get_export(&fed, "/fed/v2/observe/message?v=2&message_id=fwd".into()).await;
    assert_eq!(
        owner.0,
        StatusCode::OK,
        "owner read after public pool exhausted"
    );
}

fn public_body_leaf_fixture() -> (TempDir, Arc<FedState>, Config) {
    let dir_leaf = tempfile::tempdir().unwrap();
    let conn_leaf = Connection::open(dir_leaf.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn_leaf).unwrap();
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut cert_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let leaf_uri = "spiffe://test/ns/leaves/sa/leaf";
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    cert_params
        .subject_alt_names
        .push(rcgen::SanType::URI(leaf_uri.try_into().unwrap()));
    let cert_der = cert_params.self_signed(&kp).unwrap().der().to_vec();
    let mut leaf_peers = PeersMap::empty();
    let mut coll_cfg = collector_peer(true, None);
    coll_cfg.pin = None;
    coll_cfg.identities = Some(vec![coll_uri.to_owned()]);
    leaf_peers.insert(coll_cfg).unwrap();
    leaf_peers
        .insert(PeerConfig {
            name: "hub".to_owned(),
            address: String::new(),
            pin: None,
            ca: None,
            identities: Some(vec![leaf_uri.to_owned()]),
            allow: vec!["observe".to_owned()],
            observe_labels: false,
            observe_transcript: false,
            observe_public: false,
            observe_public_overrides: false,
            from: None,
            leaf: false,
            principals: Vec::new(),
            targets: None,
            dial: None,
        })
        .unwrap();
    leaf_peers.reverse_observe.leaf_enabled = true;
    leaf_peers
        .reverse_observe
        .routes
        .push(xmsg::observe_relay::Route {
            hub: hub_uri.to_owned(),
            leaf: leaf_uri.to_owned(),
            collector: coll_uri.to_owned(),
        });
    let fed_leaf = Arc::new(FedState {
        discovery: Default::default(),
        node_name: xmsg::node::node_name_from_uri(leaf_uri).unwrap(),
        peers: Arc::new(leaf_peers).into(),
        cert_der,
        cert_chain_der: vec![],
        key_der: vec![],
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn_leaf)),
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir_leaf.path().join("presence"),
            brain_dir: dir_leaf.path().join("brain"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 1024 * 1024,
        is_leaf: true,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: Duration::from_secs(60),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    });
    let cfg_leaf = Config {
        public_roots: vec![dir_leaf.path().join("pub")],
        private_roots: vec![dir_leaf.path().join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    (dir_leaf, fed_leaf, cfg_leaf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_body_relay_leaf_release_and_hub_validation() {
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    let (dir, fed_leaf, cfg) = public_body_leaf_fixture();
    let node = fed_leaf.node_name.clone();
    assert_eq!(
        node,
        xmsg::observe_relay::test_hooks::message_body_fixture_node()
    );
    let p = obs(&dir, "pub-1", "g1", "pub/p");
    let now = xmsg::storage::now_epoch_secs();
    {
        let mut db = fed_leaf.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&p), 100).unwrap();
        xmsg::message_body::install(&db, Some(3600)).unwrap();
        for (id, stamp) in [("m1", true), ("priv", false)] {
            record_msg(
                &db,
                id,
                &format!("pub-1@{node}"),
                &format!("priv-1@{node}"),
                "t1",
            );
            xmsg::message_body::capture(&db, id, &format!("G576_LEAF_{id}"), now).unwrap();
            if stamp {
                public_selection::stamp(&db, &format!("body:{id}"), std::slice::from_ref(&p.key))
                    .unwrap();
            }
        }
    }
    let q = |id: &str| format!("v=2&message_id={id}&audience=public");
    let read = |id: String, public: bool| {
        let fs = fed_leaf.clone();
        async move {
            xmsg::observe_relay::test_hooks::leaf_read_message(
                fs, "hub", hub_uri, coll_uri, &id, public,
            )
            .await
        }
    };
    let mut limited = cfg.clone();
    limited.public_reads_per_minute = 1;
    {
        let mut db = fed_leaf.db.lock().unwrap();
        public_selection::reconcile(&mut db, &limited, std::slice::from_ref(&p), 101).unwrap();
    }
    assert!(read(q("m1"), true).await.is_ok(), "first public relay read");
    assert_eq!(
        read(q("m1"), true).await,
        Err("busy"),
        "public relay pool exhausted"
    );
    assert!(
        read("v=2&message_id=m1".into(), true).await.is_ok(),
        "owner relay read has a separate pool"
    );
    {
        let mut db = fed_leaf.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&p), 102).unwrap();
    }
    assert_eq!(
        read(q("m1"), false).await,
        Err("denied"),
        "observe_public off at the leaf"
    );
    let ok = read(q("m1"), true)
        .await
        .expect("leaf releases a consented body");
    let v: serde_json::Value = serde_json::from_slice(&ok).unwrap();
    eprintln!("G576 leaf ok: {v}");
    assert_eq!(v["node"], node.as_str());
    assert_eq!(v["witness"]["generation"], "g1");
    let priv_r = read(q("priv"), true).await;
    let missing_r = read(q("missing"), true).await;
    eprintln!("G576 leaf refusals priv={priv_r:?} missing={missing_r:?}");
    assert_eq!(priv_r, Err("denied"));
    assert_eq!(priv_r, missing_r);
    {
        let db = fed_leaf.db.lock().unwrap();
        let n: i64 = db
            .query_row("SELECT coalesce(sum(count),0) FROM public_read_audit WHERE outcome='message_body_ok'", [], |r| r.get(0))
            .unwrap();
        eprintln!("G576 leaf source audit rows: {n}");
        assert_eq!(n, 2, "only the two successful public reads were audited");
        db.execute_batch("CREATE TRIGGER g576_fault BEFORE INSERT ON public_read_audit BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
    }
    assert_eq!(
        read(q("m1"), true).await,
        Err("denied"),
        "leaf audit fault releases nothing"
    );
    fed_leaf
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER g576_fault")
        .unwrap();
    // Withdrawal at the leaf mid-release (between capture and release).
    let controls = xmsg::observe_fed::test_hooks::controls(&fed_leaf);
    controls.before_emit.arm(1);
    let withdraw = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .unwrap();
        {
            let mut db = fed_leaf.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &p.key,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "op",
                200,
            )
            .unwrap();
        }
        controls.before_emit.release();
    };
    let (withdrawn, ()) = tokio::join!(read(q("m1"), true), withdraw);
    eprintln!("G576 leaf mid-release withdrawal: {withdrawn:?}");
    assert_eq!(withdrawn, Err("denied"));

    // Hub-side DTO validation.
    let qm1 = q("m1");
    let val = |body: &[u8], public: bool, targets: Option<Vec<String>>| {
        xmsg::observe_relay::test_hooks::validate_message_dto(body, &qm1, public, targets)
    };
    assert_eq!(val(&ok, true, None), Ok(()));
    assert_eq!(val(&ok, false, None), Err("denied"));
    assert_eq!(
        val(&ok, true, Some(vec!["pub-1".into()])),
        Err("denied"),
        "targets bound both endpoints"
    );
    let mut forged = v.clone();
    forged["witness"]["session_id"] = "bystander".into();
    assert_eq!(
        val(&serde_json::to_vec(&forged).unwrap(), true, None),
        Err("invalid"),
        "witness must be a party"
    );
    let mut forged = v.clone();
    forged["node"] = "other-node".into();
    assert_eq!(
        val(&serde_json::to_vec(&forged).unwrap(), true, None),
        Err("invalid"),
        "node bound"
    );
    let mut forged = v.clone();
    forged["message_id"] = "priv".into();
    assert_eq!(
        val(&serde_json::to_vec(&forged).unwrap(), true, None),
        Err("invalid"),
        "message bound"
    );
    let mut forged = v.clone();
    forged["extra"] = "x".into();
    assert_eq!(
        val(&serde_json::to_vec(&forged).unwrap(), true, None),
        Err("invalid"),
        "closed schema"
    );
    // A fabricated answer naming the public party passes hub validation: the witness is a
    // consistency check, not a source authenticator (measured, not asserted as a defect).
    let mut fabricated = v.clone();
    fabricated["body"]["text"] = "G576_FABRICATED".into();
    eprintln!(
        "G576 fabricated answer at hub validate_dto: {:?}",
        val(&serde_json::to_vec(&fabricated).unwrap(), true, None)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_body_node_targets_require_both_endpoints() {
    for (targets, expect_ok) in [
        (vec!["public-sender".to_owned(), "private".to_owned()], true),
        (vec!["public-sender".to_owned()], false),
    ] {
        let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, Some(targets.clone())));
        let p = obs(&dir, "public-sender", "g1", "pub/proj");
        {
            let mut db = fed.db.lock().unwrap();
            public_selection::reconcile(&mut db, &cfg, std::slice::from_ref(&p), 100).unwrap();
            xmsg::message_body::install(&db, Some(3600)).unwrap();
            record_msg(&db, "fwd", "public-sender@node-a", "private@node-a", "t");
            xmsg::message_body::capture(
                &db,
                "fwd",
                "G576_TARGETS",
                xmsg::storage::now_epoch_secs(),
            )
            .unwrap();
            public_selection::stamp(&db, "body:fwd", std::slice::from_ref(&p.key)).unwrap();
        }
        let (status, _) = get_public_body(&fed, "fwd").await;
        eprintln!("G576 targets {targets:?}: {status}");
        assert_eq!(
            status == StatusCode::OK,
            expect_ok,
            "G576 targets {targets:?}"
        );
    }
}
