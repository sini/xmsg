use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;
use tower::ServiceExt;
use xmsg::codex::transcript::Page;
use xmsg::fed::{AuthenticatedPeer, FedState, LeafAuthority, PeerConfig, PeersMap, RateLimiter};
use xmsg::public_selection::{
    self, Action, Activation, Config, Harness, Key, Observation, Rule, Source,
};

const CODEX_SESS: &str = "11111111-1111-4111-8111-111111111111";
const AGY_SESS: &str = "22222222-2222-4222-8222-222222222222";
const CLAUDE_SESS: &str = "33333333-3333-4333-8333-333333333333";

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
        sessions_dirs: vec![dir.path().join("sessions")],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir.path().join("presence"),
            brain_dir: dir.path().join("brain"),
            proc_root: dir.path().join("proc"),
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

fn obs(
    dir: &TempDir,
    harness: Harness,
    session_id: &str,
    gen: &str,
    tuple: String,
    rel_cwd: &str,
    position: Option<u64>,
) -> Observation {
    let cwd = dir.path().join(rel_cwd);
    std::fs::create_dir_all(&cwd).unwrap();
    let cwd = cwd.canonicalize().unwrap();
    Observation {
        harness,
        key: Key::new(session_id, gen),
        tuple,
        name: session_id.to_owned(),
        ancestors: Vec::new(),
        cwd,
        position,
        pid: None,
        proc_start: None,
        boot_id: None,
    }
}

fn codex_msg_line(text: &str) -> String {
    format!(
        "{}\n",
        json!({
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": text,
            }
        })
    )
}

fn codex_header(root_id: &str) -> String {
    format!(
        "{}\n",
        json!({"type": "session_meta", "payload": {"id": root_id, "session_id": root_id}})
    )
}

fn setup_codex_rollout(
    base: &Path,
    root_id: &str,
    content: &str,
) -> (std::path::PathBuf, u64, u64) {
    let codex_home = base.join("codex-home").canonicalize().unwrap_or_else(|_| {
        std::fs::create_dir_all(base.join("codex-home")).unwrap();
        base.join("codex-home").canonicalize().unwrap()
    });
    let sessions = codex_home.join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let rollout = sessions.join(format!("rollout-{root_id}.jsonl"));
    let header = codex_header(root_id);
    std::fs::write(&rollout, format!("{header}{content}")).unwrap();
    let meta = std::fs::metadata(&rollout).unwrap();
    (codex_home, meta.dev(), meta.ino())
}

fn agy_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        out.push(if v == 0 { b } else { b | 0x80 });
        if v == 0 {
            break;
        }
    }
}

fn agy_message(fields: &[(u64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, val) in fields {
        agy_varint(&mut out, (tag << 3) | 2);
        agy_varint(&mut out, val.len() as u64);
        out.extend_from_slice(val);
    }
    out
}

fn agy_user_step(text: &str) -> Vec<u8> {
    let mut out = vec![8];
    agy_varint(&mut out, 14);
    out.extend(agy_message(&[(19, &agy_message(&[(2, text.as_bytes())]))]));
    out
}

fn setup_agy_db(conversations: &Path, cascade: &str, steps: &[(i64, &str)]) {
    std::fs::create_dir_all(conversations).unwrap();
    let db_path = conversations.join(format!("{cascade}.db"));
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS trajectory_meta (trajectory_id TEXT, cascade_id TEXT);
         CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_type INTEGER, step_format INTEGER, step_payload BLOB);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO trajectory_meta(trajectory_id, cascade_id) VALUES (?1, ?1)",
        [cascade],
    )
    .unwrap();
    for (idx, text) in steps {
        conn.execute(
            "INSERT INTO steps(idx, step_type, step_format, step_payload) VALUES (?1, 14, 0, ?2)",
            rusqlite::params![idx, agy_user_step(text)],
        )
        .unwrap();
    }
}

async fn post_harness_transcript(
    fed: &Arc<FedState>,
    session: &str,
    audience: &str,
) -> (StatusCode, Vec<u8>) {
    post_harness_transcript_with_cursor(fed, session, audience, None).await
}

async fn post_harness_transcript_with_cursor(
    fed: &Arc<FedState>,
    session: &str,
    audience: &str,
    cursor: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let app = xmsg::fed::build_fed_router(fed.clone());
    let peers = fed.current_peers();
    let peer = peers.get_peer_config("collector").unwrap();
    let body = serde_json::to_vec(&json!({
        "session": session,
        "scope": "0123456789abcdef0123456789abcdef",
        "cursor": cursor,
        "page": if cursor.is_some() { 2 } else { 1 },
        "audience": audience,
    }))
    .unwrap();
    let mut req = Request::builder()
        .method("POST")
        .uri("/fed/v2/observe/harness-transcript")
        .header("content-type", "application/json")
        .body(Body::from(body))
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
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn u4b_forward_cut_and_none_position_refusal() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let pre = codex_msg_line("pre-activation secret");
    let post = codex_msg_line("post-activation public");
    let cut_byte = (codex_header(CODEX_SESS).len() + pre.len()) as u64;
    let (codex_home, dev, ino) =
        setup_codex_rollout(dir.path(), CODEX_SESS, &format!("{pre}{post}"));

    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(dir.path().join("agy-conv").canonicalize().unwrap_or_else(
                |_| {
                    std::fs::create_dir_all(dir.path().join("agy-conv")).unwrap();
                    dir.path().join("agy-conv").canonicalize().unwrap()
                },
            )),
        },
    );

    // Insert codex_roots active=0 (or ended) with start_position=0, then open forward interval at cut_byte.
    {
        let mut db = fed.db.lock().unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at,rollout_dev,rollout_ino,active,revoked)
             VALUES (?1,?2,0,'s1',1,'codex-1',?2,100,?3,?4,0,0)",
            rusqlite::params![CODEX_SESS, codex_home.to_str().unwrap(), dev as i64, ino as i64],
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                Some(cut_byte),
            )],
            105,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                Some(cut_byte + post.len() as u64),
            )],
            106,
        )
        .unwrap();
    }

    let (st, body) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    assert_eq!(
        st,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body)
    );
    let page: Page = serde_json::from_slice(&body).unwrap();
    let rendered = serde_json::to_string(&page).unwrap();
    assert!(!rendered.contains("pre-activation secret"), "{rendered}");
    assert!(rendered.contains("post-activation public"), "{rendered}");

    // None position on forward interval -> refused opaquely (no forward transcript).
    let (dir2, fed2, cfg2) = setup_node("node-a", collector_peer(true, None));
    let (codex_home2, dev2, ino2) = setup_codex_rollout(dir2.path(), CODEX_SESS, &post);
    xmsg::harness_transcript::install(
        &fed2.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    {
        let mut db = fed2.db.lock().unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at,rollout_dev,rollout_ino,active,revoked)
             VALUES (?1,?2,0,'s1',1,'codex-1',?2,100,?3,?4,0,0)",
            rusqlite::params![CODEX_SESS, codex_home2.to_str().unwrap(), dev2 as i64, ino2 as i64],
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg2,
            &[obs(
                &dir2,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                None,
            )],
            105,
        )
        .unwrap();
    }
    let (st_none, _) = post_harness_transcript(&fed2, CODEX_SESS, "public").await;
    assert_eq!(st_none, StatusCode::NOT_FOUND);

    // P-d1: Live generation with a None activation position is refused (kills M02).
    let (dir3, fed3, cfg3) = setup_node("node-a", collector_peer(true, None));
    let agy_conv3 = dir3.path().join("agy-conv");
    std::fs::create_dir_all(&agy_conv3).unwrap();
    let agy_conv3 = agy_conv3.canonicalize().unwrap();
    let agy_cwd3 = dir3.path().join("pub/agy");
    std::fs::create_dir_all(&agy_cwd3).unwrap();
    setup_agy_db(&agy_conv3, AGY_SESS, &[(1, "live-none-pos-secret")]);
    setup_fake_proc(&fed3.agy_config.proc_root, 45, "555", &agy_cwd3);
    fed3.agy_store.write().unwrap().insert(
        AGY_SESS.to_owned(),
        xmsg::agy::AgySessionInfo {
            session_key: AGY_SESS.to_owned(),
            conversation_id: AGY_SESS.to_owned(),
            pid: 45,
            starttime: "555".to_owned(),
            credentials: Some(xmsg::agy::AgyCredentials {
                ls_address: "127.0.0.1:1".to_owned(),
                csrf_token: "t".to_owned(),
                is_stale: false,
            }),
            registered_at: 100,
            label: Some("agy-live-none".to_owned()),
            reg: "reg-live-none".to_owned(),
        },
    );
    xmsg::harness_transcript::install(
        &fed3.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv3),
        },
    );
    {
        let mut db = fed3.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg3,
            &[obs(
                &dir3,
                Harness::Agy,
                AGY_SESS,
                "reg-live-none",
                json!([AGY_SESS, "reg-live-none"]).to_string(),
                "pub/agy",
                None,
            )],
            105,
        )
        .unwrap();
    }
    let (st_live_owner, _) = post_harness_transcript(&fed3, AGY_SESS, "owner").await;
    assert_eq!(st_live_owner, StatusCode::OK);
    let (st_live_none, _) = post_harness_transcript(&fed3, AGY_SESS, "public").await;
    assert_eq!(st_live_none, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn u4b_backfill_cuts_at_generation_start_and_refuses_claude() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let gen1_text = codex_msg_line("gen1-private-text");
    let gen2_text = codex_msg_line("gen2-public-text");
    let gen2_start = (codex_header(CODEX_SESS).len() + gen1_text.len()) as u64;
    let (codex_home, dev, ino) =
        setup_codex_rollout(dir.path(), CODEX_SESS, &format!("{gen1_text}{gen2_text}"));

    let agy_conv = dir.path().join("agy-conv");
    std::fs::create_dir_all(&agy_conv).unwrap();
    std::fs::create_dir_all(dir.path().join("pub/agy")).unwrap();
    let agy_conv = agy_conv.canonicalize().unwrap();
    setup_agy_db(&agy_conv, AGY_SESS, &[(1, "agy-gen1"), (2, "agy-gen2")]);

    let claude_proj = dir.path().join("claude-proj");
    let claude_cwd = dir.path().join("pub/claude-proj");
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&claude_cwd).unwrap();
    let claude_proj = claude_proj.canonicalize().unwrap();
    let claude_cwd = claude_cwd.canonicalize().unwrap();
    let claude_proc = fed.agy_config.proc_root.join("42");
    std::fs::create_dir_all(&claude_proc).unwrap();
    std::fs::create_dir_all(&fed.sessions_dirs[0]).unwrap();
    std::fs::write(
        claude_proc.join("stat"),
        format!("42 (claude) S {} 123", ["0"; 18].join(" ")),
    )
    .unwrap();
    std::os::unix::fs::symlink(&claude_cwd, claude_proc.join("cwd")).unwrap();
    std::fs::write(
        fed.sessions_dirs[0].join("42.json"),
        json!({
            "sessionId": CLAUDE_SESS, "pid": 42, "cwd": claude_cwd,
            "status": "working", "kind": "cli", "startedAt": 1, "updatedAt": 1,
            "procStart": "123", "messagingSocketPath": "/tmp/xmsg-u4b.sock"
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        claude_proj.join(format!("{CLAUDE_SESS}.jsonl")),
        format!(
            "{}\n",
            json!({"type": "user", "sessionId": CLAUDE_SESS, "message": {"role": "user", "content": "claude-secret"}})
        ),
    )
    .unwrap();

    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: [(claude_cwd.clone(), claude_proj)].into(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv),
        },
    );

    {
        let mut db = fed.db.lock().unwrap();
        db.execute(
            "INSERT INTO instance_claims(id,pid,proc_start,suffix,released,created_at) VALUES (?1,42,'123',1,0,1)",
            [CLAUDE_SESS],
        )
        .unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at,rollout_dev,rollout_ino,active,revoked)
             VALUES (?1,?2,0,'s2',2,'codex-2',?2,100,?3,?4,0,0)",
            rusqlite::params![CODEX_SESS, codex_home.to_str().unwrap(), dev as i64, ino as i64],
        )
        .unwrap();

        // Attest Codex gen 2 at gen2_start (single rollout holding gen1 + gen2), Agy gen 2 at step 2, Claude at 0.
        let k_codex = Key::new(CODEX_SESS, "2");
        let k_agy = Key::new(AGY_SESS, "reg-2");
        let k_claude = Key::new(CLAUDE_SESS, "claude:42:123:1");
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[
                obs(
                    &dir,
                    Harness::Codex,
                    CODEX_SESS,
                    "2",
                    json!([CODEX_SESS, 2]).to_string(),
                    "priv/codex",
                    Some(gen2_start),
                ),
                obs(
                    &dir,
                    Harness::Agy,
                    AGY_SESS,
                    "reg-2",
                    json!([AGY_SESS, "reg-2"]).to_string(),
                    "priv/agy",
                    Some(2),
                ),
                Observation {
                    harness: Harness::Claude,
                    key: k_claude.clone(),
                    tuple: json!([CLAUDE_SESS, 42, "123"]).to_string(),
                    name: "claude-1".to_owned(),
                    ancestors: Vec::new(),
                    cwd: claude_cwd,
                    position: Some(0),
                    pid: None,
                    proc_start: None,
                    boot_id: None,
                },
            ],
            100,
        )
        .unwrap();
        for k in [&k_codex, &k_agy, &k_claude] {
            public_selection::write_override(
                &mut db,
                k,
                Source::Mc,
                Action::Public,
                Activation::Backfill,
                "op",
                105,
            )
            .unwrap();
        }
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[
                obs(
                    &dir,
                    Harness::Codex,
                    CODEX_SESS,
                    "2",
                    json!([CODEX_SESS, 2]).to_string(),
                    "priv/codex",
                    Some(gen2_start + gen2_text.len() as u64),
                ),
                obs(
                    &dir,
                    Harness::Agy,
                    AGY_SESS,
                    "reg-2",
                    json!([AGY_SESS, "reg-2"]).to_string(),
                    "priv/agy",
                    Some(3),
                ),
            ],
            106,
        )
        .unwrap();
        assert_eq!(
            public_selection::generation_start_position(&db, &k_codex).unwrap(),
            Some(gen2_start)
        );
    }

    // Codex backfill on gen 2 releases gen2_text and NEVER gen1_text.
    let (st_c, body_c) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    assert_eq!(
        st_c,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body_c)
    );
    let txt_c = String::from_utf8_lossy(&body_c);
    assert!(!txt_c.contains("gen1-private-text"), "{txt_c}");
    assert!(txt_c.contains("gen2-public-text"), "{txt_c}");

    // Agy backfill on gen 2 cuts at step 2 and NEVER step 1.
    let (st_a, body_a) = post_harness_transcript(&fed, AGY_SESS, "public").await;
    assert_eq!(
        st_a,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&body_a)
    );
    let txt_a = String::from_utf8_lossy(&body_a);
    assert!(!txt_a.contains("agy-gen1"), "{txt_a}");
    assert!(txt_a.contains("agy-gen2"), "{txt_a}");

    // Claude backfill disabled until P9 measurement -> refused opaquely (while owner read still works).
    let (st_cl_owner, body_cl_owner) = post_harness_transcript(&fed, CLAUDE_SESS, "owner").await;
    assert_eq!(
        st_cl_owner,
        StatusCode::OK,
        "owner body={}",
        String::from_utf8_lossy(&body_cl_owner)
    );
    let (st_cl, _) = post_harness_transcript(&fed, CLAUDE_SESS, "public").await;
    assert_eq!(st_cl, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn u4b_s8_ended_codex_agy_force_private_and_ended_claude_refused() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let agy_conv = dir.path().join("agy-conv");
    std::fs::create_dir_all(&agy_conv).unwrap();
    std::fs::create_dir_all(dir.path().join("pub/agy")).unwrap();
    let agy_conv = agy_conv.canonicalize().unwrap();
    setup_agy_db(&agy_conv, AGY_SESS, &[(1, "agy-ended-ok")]);

    let claude_proj = dir.path().join("claude-proj");
    let claude_cwd = dir.path().join("pub/claude");
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&claude_cwd).unwrap();
    let claude_proj = claude_proj.canonicalize().unwrap();
    let claude_cwd = claude_cwd.canonicalize().unwrap();

    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: [(claude_cwd.clone(), claude_proj)].into(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv),
        },
    );

    let k_agy = Key::new(AGY_SESS, "reg-ended");
    let k_claude = Key::new(CLAUDE_SESS, "99:dead:1");
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[
                obs(
                    &dir,
                    Harness::Agy,
                    AGY_SESS,
                    "reg-ended",
                    json!([AGY_SESS, "reg-ended"]).to_string(),
                    "pub/agy",
                    Some(1),
                ),
                Observation {
                    harness: Harness::Claude,
                    key: k_claude.clone(),
                    tuple: json!([CLAUDE_SESS, 99, "dead"]).to_string(),
                    name: "claude-ended".to_owned(),
                    ancestors: Vec::new(),
                    cwd: claude_cwd,
                    position: Some(0),
                    pid: None,
                    proc_start: None,
                    boot_id: None,
                },
            ],
            100,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Agy,
                AGY_SESS,
                "reg-ended",
                json!([AGY_SESS, "reg-ended"]).to_string(),
                "pub/agy",
                Some(2),
            )],
            101,
        )
        .unwrap();
    }

    // Ended agy session still serves forward interval (S-8).
    let (st_agy, body_agy) = post_harness_transcript(&fed, AGY_SESS, "public").await;
    assert_eq!(st_agy, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body_agy).contains("agy-ended-ok"));

    // Ended Claude session waits on U4e -> refused.
    let (st_cl, _) = post_harness_transcript(&fed, CLAUDE_SESS, "public").await;
    assert_eq!(st_cl, StatusCode::NOT_FOUND);

    // Force-private closes interval -> ended agy session is refused.
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::write_override(
            &mut db,
            &k_agy,
            Source::Mc,
            Action::Private,
            Activation::Forward,
            "op",
            110,
        )
        .unwrap();
        public_selection::reconcile(&mut db, &cfg, &[], 111).unwrap();
    }
    let (st_priv, _) = post_harness_transcript(&fed, AGY_SESS, "public").await;
    assert_eq!(st_priv, StatusCode::NOT_FOUND);

    // Peer without observe_public cannot read public harness transcripts (opaque 404).
    let (dir_np, fed_np, cfg_np) = setup_node("node-np", collector_peer(false, None));
    let agy_np = dir_np.path().join("agy-conv");
    std::fs::create_dir_all(&agy_np).unwrap();
    let agy_np = agy_np.canonicalize().unwrap();
    setup_agy_db(&agy_np, AGY_SESS, &[(1, "agy-np-ok")]);
    xmsg::harness_transcript::install(
        &fed_np.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_np),
        },
    );
    {
        let mut db = fed_np.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg_np,
            &[obs(
                &dir_np,
                Harness::Agy,
                AGY_SESS,
                "reg-np",
                json!([AGY_SESS, "reg-np"]).to_string(),
                "pub/agy",
                Some(1),
            )],
            100,
        )
        .unwrap();
    }
    let (st_np, _) = post_harness_transcript(&fed_np, AGY_SESS, "public").await;
    assert_eq!(st_np, StatusCode::NOT_FOUND);
}

#[test]
fn u4b_r1_relay_validate_dto_for_u6() {
    let valid = serde_json::to_vec(&json!({
        "events": [],
        "ignored_records": 0,
        "oversized_records": 0,
        "malformed_records": 0,
        "earlier_window_omitted": false,
        "incomplete_tail": false
    }))
    .unwrap();
    let q_pub = serde_json::to_string(&json!({
        "session": CODEX_SESS,
        "scope": "0123456789abcdef0123456789abcdef",
        "cursor": null,
        "page": 1,
        "audience": "public"
    }))
    .unwrap();

    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_harness_dto(&valid, &q_pub, false),
        Err("denied")
    );
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_harness_dto(&valid, &q_pub, true),
        Ok(())
    );
    let invalid = serde_json::to_vec(&json!({"events": [], "extra": 1})).unwrap();
    assert_eq!(
        xmsg::observe_relay::test_hooks::validate_public_harness_dto(&invalid, &q_pub, true),
        Err("invalid")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u4b_release_recheck_refuses_mid_read_force_private() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let agy_conv = dir.path().join("agy-conv");
    std::fs::create_dir_all(&agy_conv).unwrap();
    std::fs::create_dir_all(dir.path().join("pub/agy")).unwrap();
    let agy_conv = agy_conv.canonicalize().unwrap();
    setup_agy_db(&agy_conv, AGY_SESS, &[(1, "mid-read-secret")]);
    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv),
        },
    );
    let k_agy = Key::new(AGY_SESS, "reg-mid");
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Agy,
                AGY_SESS,
                "reg-mid",
                json!([AGY_SESS, "reg-mid"]).to_string(),
                "pub/agy",
                Some(1),
            )],
            100,
        )
        .unwrap();
    }

    let controls = xmsg::observe_fed::test_hooks::controls(&fed);
    controls.before_emit.arm(1);
    let req = post_harness_transcript(&fed, AGY_SESS, "public");
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(4), controls.before_emit.wait_for(1))
            .await
            .expect("before_emit reached");
        {
            let mut db = fed.db.lock().unwrap();
            public_selection::write_override(
                &mut db,
                &k_agy,
                Source::Mc,
                Action::Private,
                Activation::Forward,
                "op",
                110,
            )
            .unwrap();
            public_selection::reconcile(&mut db, &cfg, &[], 111).unwrap();
        }
        controls.before_emit.release();
    };
    let ((st, body), ()) = tokio::join!(req, revoke);
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(!String::from_utf8_lossy(&body).contains("mid-read-secret"));
}

fn setup_fake_proc(proc_root: &Path, pid: u32, starttime: &str, cwd: &Path) {
    let p = proc_root.join(pid.to_string());
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(
        p.join("stat"),
        format!("{pid} (harness) S {} {starttime}", ["0"; 18].join(" ")),
    )
    .unwrap();
    let _ = std::fs::remove_file(p.join("cwd"));
    std::os::unix::fs::symlink(cwd, p.join("cwd")).unwrap();
}

fn setup_codex_writer_lock(proc_root: &Path, pid: u32, rollout_path: &Path) {
    let p = proc_root.join(pid.to_string());
    std::fs::create_dir_all(p.join("fd")).unwrap();
    std::fs::create_dir_all(p.join("fdinfo")).unwrap();
    let _ = std::fs::remove_file(p.join("fd/3"));
    std::os::unix::fs::symlink(rollout_path, p.join("fd/3")).unwrap();
    let meta = std::fs::metadata(rollout_path).unwrap();
    let content = format!(
        "pos:\t0\nflags:\t02100002\nino:\t{}\nlock:\t1: FLOCK  ADVISORY  WRITE {pid} {:02x}:{:02x}:{} 0 EOF\n",
        meta.ino(),
        xmsg::agy::dev_major(meta.dev()),
        xmsg::agy::dev_minor(meta.dev()),
        meta.ino(),
    );
    std::fs::write(p.join("fdinfo/3"), content).unwrap();
}

#[tokio::test]
async fn u4b_observe_produces_real_positions_and_c5_caps_ended_reads() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));

    // 1. Real-layout Codex rollout: sessions/2026/11/04/rollout-2026-11-04T17-12-20-<uuid>.jsonl
    let codex_home = dir.path().join("codex-home");
    let nested = codex_home.join("sessions/2026/11/04");
    std::fs::create_dir_all(&nested).unwrap();
    let codex_home = codex_home.canonicalize().unwrap();
    let rollout_path = nested.join(format!("rollout-2026-11-04T17-12-20-{CODEX_SESS}.jsonl"));
    let codex_cwd = dir.path().join("pub/codex");
    std::fs::create_dir_all(&codex_cwd).unwrap();
    let codex_cwd = codex_cwd.canonicalize().unwrap();
    let codex_pre = format!(
        "{}{}",
        codex_header(CODEX_SESS),
        codex_msg_line("codex-pre-secret")
    );
    std::fs::write(&rollout_path, &codex_pre).unwrap();
    let meta = std::fs::metadata(&rollout_path).unwrap();
    let codex_pre_len = meta.len();
    let codex_exe = dir.path().join("bin/codex");
    std::fs::create_dir_all(codex_exe.parent().unwrap()).unwrap();
    std::fs::write(&codex_exe, b"").unwrap();
    let codex_exe = codex_exe.canonicalize().unwrap();
    let lock_dir = codex_home.join("thread-writer-locks");
    std::fs::create_dir_all(&lock_dir).unwrap();
    let lock_path = lock_dir.join(format!("{CODEX_SESS}.lock"));
    std::fs::write(&lock_path, b"").unwrap();
    setup_fake_proc(&fed.agy_config.proc_root, 41, "111", &codex_cwd);
    std::os::unix::fs::symlink(&codex_exe, fed.agy_config.proc_root.join("41/exe")).unwrap();
    setup_codex_writer_lock(&fed.agy_config.proc_root, 41, &lock_path);
    let rt = xmsg::codex::init_for_db(
        &fed.db,
        xmsg::codex::CodexConfig {
            trusted_codex_exes: vec![codex_exe],
            codex_homes: vec![codex_home.clone()],
            proc_root: fed.agy_config.proc_root.clone(),
            ..Default::default()
        },
    );
    {
        let mut guard = rt.lock().unwrap();
        let cfg_codex = guard.config.clone();
        guard
            .store
            .register_fresh_root(
                &cfg_codex,
                xmsg::codex::FreshRootRegistration {
                    owner_pid: 41,
                    owner_starttime: "111",
                    root_id: CODEX_SESS,
                    cwd_hint: Some(codex_cwd.to_str().unwrap()),
                    label_override: Some("codex-live"),
                    allow_candidate: false,
                },
            )
            .unwrap();
        let db = fed.db.lock().unwrap();
        let snap = guard
            .store
            .live_roots(&cfg_codex)
            .into_iter()
            .next()
            .unwrap();
        xmsg::storage::upsert_codex_root(&db, &snap).unwrap();
    }

    // 2. Live Agy session with step 1.
    let agy_conv = dir.path().join("agy-conv");
    std::fs::create_dir_all(&agy_conv).unwrap();
    std::fs::create_dir_all(dir.path().join("pub/agy")).unwrap();
    let agy_conv = agy_conv.canonicalize().unwrap();
    let agy_cwd = dir.path().join("pub/agy");
    std::fs::create_dir_all(&agy_cwd).unwrap();
    let agy_cwd = agy_cwd.canonicalize().unwrap();
    setup_agy_db(&agy_conv, AGY_SESS, &[(1, "agy-pre-secret")]);
    setup_fake_proc(&fed.agy_config.proc_root, 42, "222", &agy_cwd);
    {
        let mut store = fed.agy_store.write().unwrap();
        store.insert(
            AGY_SESS.to_owned(),
            xmsg::agy::AgySessionInfo {
                session_key: AGY_SESS.to_owned(),
                conversation_id: AGY_SESS.to_owned(),
                pid: 42,
                starttime: "222".to_owned(),
                credentials: Some(xmsg::agy::AgyCredentials {
                    ls_address: "127.0.0.1:1".to_owned(),
                    csrf_token: "t".to_owned(),
                    is_stale: false,
                }),
                registered_at: 100,
                label: Some("agy-live".to_owned()),
                reg: "reg-live".to_owned(),
            },
        );
    }

    // 3. Live Claude session.
    let claude_proj = dir.path().join("claude-proj");
    let claude_cwd = dir.path().join("pub/claude");
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&claude_cwd).unwrap();
    let claude_proj = claude_proj.canonicalize().unwrap();
    let claude_cwd = claude_cwd.canonicalize().unwrap();
    setup_fake_proc(&fed.agy_config.proc_root, 43, "333", &claude_cwd);
    std::fs::create_dir_all(&fed.sessions_dirs[0]).unwrap();
    std::fs::write(
        fed.sessions_dirs[0].join("43.json"),
        json!({
            "sessionId": CLAUDE_SESS, "pid": 43, "cwd": claude_cwd,
            "status": "working", "kind": "cli", "startedAt": 1, "updatedAt": 1,
            "procStart": "333", "messagingSocketPath": "/tmp/xmsg-u4b-obs.sock"
        })
        .to_string(),
    )
    .unwrap();
    let claude_jsonl = claude_proj.join(format!("{CLAUDE_SESS}.jsonl"));
    let claude_pre = format!(
        "{}\n",
        json!({"type": "user", "sessionId": CLAUDE_SESS, "timestamp": "2026-12-05T00:00:00Z", "message": {"role": "user", "content": "claude-pre-secret"}})
    );
    std::fs::write(&claude_jsonl, &claude_pre).unwrap();
    let claude_pre_len = std::fs::metadata(&claude_jsonl).unwrap().len();
    {
        let db = fed.db.lock().unwrap();
        db.execute(
            "INSERT INTO instance_claims(id,pid,proc_start,suffix,released,created_at) VALUES (?1,43,'333',1,0,1)",
            [CLAUDE_SESS],
        )
        .unwrap();
    }

    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: [(claude_cwd.clone(), claude_proj)].into(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv.clone()),
        },
    );

    // C4: observe(&fed) produces real positions for Codex, Agy, and Claude with no hand-injected positions.
    let obs1 = public_selection::observe(&fed);
    let pos_of = |h: Harness| {
        obs1.iter()
            .find(|o| o.harness == h)
            .and_then(|o| o.position)
    };
    assert_eq!(pos_of(Harness::Codex), Some(codex_pre_len));
    assert_eq!(pos_of(Harness::Agy), Some(2));
    assert_eq!(pos_of(Harness::Claude), Some(claude_pre_len));
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &obs1, 100).unwrap();
    }

    // Append post-activation events while live, then observe+reconcile again (persists end_position).
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&rollout_path)
        .unwrap();
    std::io::Write::write_all(&mut f, codex_msg_line("codex-post-public").as_bytes()).unwrap();
    {
        let conn = Connection::open(agy_conv.join(format!("{AGY_SESS}.db"))).unwrap();
        conn.execute(
            "INSERT INTO steps(idx, step_type, step_format, step_payload) VALUES (2, 14, 0, ?1)",
            [agy_user_step("agy-post-public")],
        )
        .unwrap();
    }
    let mut cf = std::fs::OpenOptions::new()
        .append(true)
        .open(&claude_jsonl)
        .unwrap();
    std::io::Write::write_all(
        &mut cf,
        format!(
            "{}\n",
            json!({"type": "user", "sessionId": CLAUDE_SESS, "timestamp": "2026-12-05T00:00:01Z", "message": {"role": "user", "content": "claude-post-public"}})
        )
        .as_bytes(),
    )
    .unwrap();

    let obs2 = public_selection::observe(&fed);
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(&mut db, &cfg, &obs2, 105).unwrap();
    }

    // Live forward reads see post-activation only.
    for (sess, post_tok, pre_tok) in [
        (CODEX_SESS, "codex-post-public", "codex-pre-secret"),
        (AGY_SESS, "agy-post-public", "agy-pre-secret"),
        (CLAUDE_SESS, "claude-post-public", "claude-pre-secret"),
    ] {
        let (st, body) = post_harness_transcript(&fed, sess, "public").await;
        assert_eq!(
            st,
            StatusCode::OK,
            "sess={sess} body={}",
            String::from_utf8_lossy(&body)
        );
        let txt = String::from_utf8_lossy(&body);
        assert!(txt.contains(post_tok), "sess={sess} {txt}");
        assert!(!txt.contains(pre_tok), "sess={sess} {txt}");
    }

    // C5: End Agy and Codex, then append extra lines/steps AFTER they ended.
    fed.agy_store.write().unwrap().remove(AGY_SESS);
    {
        let conn = Connection::open(agy_conv.join(format!("{AGY_SESS}.db"))).unwrap();
        conn.execute(
            "INSERT INTO steps(idx, step_type, step_format, step_payload) VALUES (3, 14, 0, ?1)",
            [agy_user_step("agy-after-end-leak")],
        )
        .unwrap();
    }
    let (st_agy_end, body_agy_end) = post_harness_transcript(&fed, AGY_SESS, "public").await;
    assert_eq!(st_agy_end, StatusCode::OK);
    let txt_agy_end = String::from_utf8_lossy(&body_agy_end);
    assert!(txt_agy_end.contains("agy-post-public"), "{txt_agy_end}");
    assert!(!txt_agy_end.contains("agy-after-end-leak"), "{txt_agy_end}");

    // For Codex ended: park codex_roots + fresh FedState without live codex runtime.
    let (_dir_end, mut fed_end, _) = setup_node("node-a", collector_peer(true, None));
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&rollout_path)
            .unwrap();
        std::io::Write::write_all(&mut f, codex_msg_line("codex-after-end-leak").as_bytes())
            .unwrap();
    }
    // Share the same SQLite DB by copying fed's DB into fed_end's path.
    let db_bytes = std::fs::read(dir.path().join("xmsg.db")).unwrap();
    let end_db_path = _dir_end.path().join("xmsg.db");
    std::fs::write(&end_db_path, db_bytes).unwrap();
    {
        let conn = Connection::open(&end_db_path).unwrap();
        conn.execute("UPDATE codex_roots SET active = 0", [])
            .unwrap();
        *fed_end.db.lock().unwrap() = conn;
    }
    let _ = &mut fed_end;
    xmsg::harness_transcript::install(
        &fed_end.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    let (st_codex_end, body_codex_end) =
        post_harness_transcript(&fed_end, CODEX_SESS, "public").await;
    assert_eq!(st_codex_end, StatusCode::OK);
    let txt_codex_end = String::from_utf8_lossy(&body_codex_end);
    assert!(
        txt_codex_end.contains("codex-post-public"),
        "{txt_codex_end}"
    );
    assert!(
        !txt_codex_end.contains("codex-after-end-leak"),
        "{txt_codex_end}"
    );
}

#[tokio::test]
async fn u4b_m17_cursor_isolation() {
    // M17: Owner cursor cannot be replayed on a public read.
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let claude_proj = dir.path().join("claude-proj");
    let claude_cwd = dir.path().join("pub/claude");
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::fs::create_dir_all(&claude_cwd).unwrap();
    let claude_proj = claude_proj.canonicalize().unwrap();
    let claude_cwd = claude_cwd.canonicalize().unwrap();
    setup_fake_proc(&fed.agy_config.proc_root, 44, "444", &claude_cwd);
    std::fs::create_dir_all(&fed.sessions_dirs[0]).unwrap();
    std::fs::write(
        fed.sessions_dirs[0].join("44.json"),
        json!({
            "sessionId": CLAUDE_SESS, "pid": 44, "cwd": claude_cwd,
            "status": "working", "kind": "cli", "startedAt": 1, "updatedAt": 1,
            "procStart": "444", "messagingSocketPath": "/tmp/xmsg-u4b-m17.sock"
        })
        .to_string(),
    )
    .unwrap();
    let mut jsonl = String::new();
    for i in 1..=70 {
        jsonl.push_str(&format!(
            "{}\n",
            json!({"type": "user", "sessionId": CLAUDE_SESS, "message": {"role": "user", "content": format!("step-{i}")}})
        ));
    }
    std::fs::write(claude_proj.join(format!("{CLAUDE_SESS}.jsonl")), jsonl).unwrap();
    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: [(claude_cwd.clone(), claude_proj)].into(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    {
        let mut db = fed.db.lock().unwrap();
        db.execute(
            "INSERT INTO instance_claims(id,pid,proc_start,suffix,released,created_at) VALUES (?1,44,'444',1,0,1)",
            [CLAUDE_SESS],
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[Observation {
                harness: Harness::Claude,
                key: Key::new(CLAUDE_SESS, "claude:44:444:1"),
                tuple: json!([CLAUDE_SESS, 44, "444", 1]).to_string(),
                name: "claude-m17".to_owned(),
                ancestors: Vec::new(),
                cwd: claude_cwd,
                position: Some(0),
                pid: None,
                proc_start: None,
                boot_id: None,
            }],
            100,
        )
        .unwrap();
    }
    let (st_owner, body_owner) =
        post_harness_transcript_with_cursor(&fed, CLAUDE_SESS, "owner", None).await;
    assert_eq!(st_owner, StatusCode::OK);
    let page_owner: Page = serde_json::from_slice(&body_owner).unwrap();
    let owner_cursor = page_owner.next_cursor.expect("multi-page owner cursor");

    let (st_cross, _) =
        post_harness_transcript_with_cursor(&fed, CLAUDE_SESS, "public", Some(&owner_cursor)).await;
    assert_eq!(st_cross, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn u4b_m16_ended_codex_revoked_root_refused() {
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let line = codex_msg_line("codex-revoked-secret");
    let (codex_home, dev, ino) = setup_codex_rollout(dir.path(), CODEX_SESS, &line);
    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        },
    );
    {
        let mut db = fed.db.lock().unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at,rollout_dev,rollout_ino,active,revoked)
             VALUES (?1,?2,0,'s1',1,'codex-1',?2,100,?3,?4,0,0)",
            rusqlite::params![CODEX_SESS, codex_home.to_str().unwrap(), dev as i64, ino as i64],
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                Some(codex_header(CODEX_SESS).len() as u64),
            )],
            100,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                Some((codex_header(CODEX_SESS).len() + line.len()) as u64),
            )],
            101,
        )
        .unwrap();
    }
    let (st_ok, _) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    assert_eq!(st_ok, StatusCode::OK);

    // M16: revoking the codex_roots row must refuse ended reads.
    {
        let db = fed.db.lock().unwrap();
        db.execute(
            "UPDATE codex_roots SET revoked = 1 WHERE root_id = ?1",
            [CODEX_SESS],
        )
        .unwrap();
    }
    let (st_revoked, _) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    assert_eq!(st_revoked, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn u4b_m12_relay_leaf_read_observe_public_and_c6_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let leaf_uri = "spiffe://test/ns/leaves/sa/leaf";
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::URI(leaf_uri.try_into().unwrap()));
    let cert_der = leaf_params.self_signed(&leaf_key).unwrap().der().to_vec();
    let mut peers = PeersMap::empty();
    let mut coll_cfg = collector_peer(true, None);
    coll_cfg.pin = None;
    coll_cfg.identities = Some(vec![coll_uri.to_owned()]);
    peers.insert(coll_cfg).unwrap();
    peers.reverse_observe.leaf_enabled = true;
    peers
        .reverse_observe
        .routes
        .push(xmsg::observe_relay::Route {
            hub: hub_uri.to_owned(),
            leaf: leaf_uri.to_owned(),
            collector: coll_uri.to_owned(),
        });
    peers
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
    let fed = Arc::new(FedState {
        discovery: Default::default(),
        node_name: xmsg::node::node_name_from_uri(leaf_uri).unwrap(),
        peers: Arc::new(peers).into(),
        cert_der: cert_der.clone(),
        cert_chain_der: vec![cert_der],
        key_der: leaf_key.serialize_der(),
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn)),
        sessions_dirs: vec![dir.path().join("sessions")],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: dir.path().join("presence"),
            brain_dir: dir.path().join("brain"),
            proc_root: dir.path().join("proc"),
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
    let agy_conv = dir.path().join("agy-conv");
    std::fs::create_dir_all(&agy_conv).unwrap();
    std::fs::create_dir_all(dir.path().join("pub/agy")).unwrap();
    let agy_conv = agy_conv.canonicalize().unwrap();
    setup_agy_db(&agy_conv, AGY_SESS, &[(1, "relay-public-text")]);
    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv),
        },
    );
    {
        let mut db = fed.db.lock().unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Agy,
                AGY_SESS,
                "reg-relay",
                json!([AGY_SESS, "reg-relay"]).to_string(),
                "pub/agy",
                Some(1),
            )],
            100,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Agy,
                AGY_SESS,
                "reg-relay",
                json!([AGY_SESS, "reg-relay"]).to_string(),
                "pub/agy",
                Some(2),
            )],
            101,
        )
        .unwrap();
    }
    let query = serde_json::to_string(&json!({
        "session": AGY_SESS,
        "scope": "0123456789abcdef0123456789abcdef",
        "cursor": null,
        "page": 1,
        "audience": "public"
    }))
    .unwrap();

    // M12: observe_public=false -> denied.
    let res_no_pub = xmsg::observe_relay::test_hooks::leaf_read_public_harness(
        fed.clone(),
        "hub",
        "spiffe://test/host/hub/user/owner",
        "spiffe://test/ns/observers/sa/collector",
        &query,
        false,
    )
    .await;
    assert_eq!(res_no_pub, Err("denied"));

    // C6: observe_public=true with missing/private session -> "denied" (not "unreachable").
    let missing_q = serde_json::to_string(&json!({
        "session": CODEX_SESS,
        "scope": "0123456789abcdef0123456789abcdef",
        "cursor": null,
        "page": 1,
        "audience": "public"
    }))
    .unwrap();
    let res_missing = xmsg::observe_relay::test_hooks::leaf_read_public_harness(
        fed.clone(),
        "hub",
        "spiffe://test/host/hub/user/owner",
        "spiffe://test/ns/observers/sa/collector",
        &missing_q,
        true,
    )
    .await;
    assert_eq!(res_missing, Err("denied"));

    // observe_public=true with public session -> Ok(page).
    let res_ok = xmsg::observe_relay::test_hooks::leaf_read_public_harness(
        fed,
        "hub",
        "spiffe://test/host/hub/user/owner",
        "spiffe://test/ns/observers/sa/collector",
        &query,
        true,
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&res_ok).contains("relay-public-text"));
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
async fn u5b_direct_harness_audit_before_release() {
    let canary = u5b_canary();
    let (dir, fed, cfg) = setup_node("node-a", collector_peer(true, None));
    let pre = codex_msg_line("pre-activation secret");
    let post = codex_msg_line(&canary);
    let cut_byte = (codex_header(CODEX_SESS).len() + pre.len()) as u64;
    let (codex_home, dev, ino) =
        setup_codex_rollout(dir.path(), CODEX_SESS, &format!("{pre}{post}"));

    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: true,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(dir.path().join("agy-conv").canonicalize().unwrap_or_else(
                |_| {
                    std::fs::create_dir_all(dir.path().join("agy-conv")).unwrap();
                    dir.path().join("agy-conv").canonicalize().unwrap()
                },
            )),
        },
    );

    {
        let mut db = fed.db.lock().unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at,rollout_dev,rollout_ino,active,revoked)
             VALUES (?1,?2,0,'s1',1,'codex-1',?2,100,?3,?4,0,0)",
            rusqlite::params![CODEX_SESS, codex_home.to_str().unwrap(), dev as i64, ino as i64],
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                Some(cut_byte),
            )],
            105,
        )
        .unwrap();
        public_selection::reconcile(
            &mut db,
            &cfg,
            &[obs(
                &dir,
                Harness::Codex,
                CODEX_SESS,
                "1",
                json!([CODEX_SESS, 1]).to_string(),
                "pub/proj",
                Some(cut_byte + post.len() as u64),
            )],
            106,
        )
        .unwrap();
    }

    let (st, body) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    assert_eq!(st, StatusCode::OK);
    assert!(u5b_count(&body, &canary) >= 1);
    let rows = u5b_rows(&fed);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].3.as_str(), rows[0].4, rows[0].5),
        ("ok", 1, body.len() as i64)
    );
    let dump = u5b_dump(&fed);
    assert_eq!(u5b_count(&dump, &canary), 0);
    assert!(u5b_count(&dump, CODEX_SESS) > 0);
    u5b_fault(&fed);
    let (st_f, body_f) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    u5b_unfault(&fed);
    assert_ne!(st_f, StatusCode::OK);
    assert_eq!(u5b_count(&body_f, &canary), 0);
    let (st_c, body_c) = post_harness_transcript(&fed, CODEX_SESS, "public").await;
    assert_eq!(st_c, StatusCode::OK, "recovery control");
    assert!(u5b_count(&body_c, &canary) >= 1);
}

#[tokio::test]
async fn u5b_relay_harness_audit_before_release() {
    let canary = u5b_canary();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let conn = Connection::open(root.join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let leaf_uri = "spiffe://test/ns/leaves/sa/leaf";
    let hub_uri = "spiffe://test/host/hub/user/owner";
    let coll_uri = "spiffe://test/ns/observers/sa/collector";
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::URI(leaf_uri.try_into().unwrap()));
    let cert_der = leaf_params.self_signed(&leaf_key).unwrap().der().to_vec();
    let mut peers = PeersMap::empty();
    let mut coll_cfg = collector_peer(true, None);
    coll_cfg.pin = None;
    coll_cfg.identities = Some(vec![coll_uri.to_owned()]);
    peers.insert(coll_cfg).unwrap();
    peers.reverse_observe.leaf_enabled = true;
    peers
        .reverse_observe
        .routes
        .push(xmsg::observe_relay::Route {
            hub: hub_uri.to_owned(),
            leaf: leaf_uri.to_owned(),
            collector: coll_uri.to_owned(),
        });
    peers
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
    let fed = Arc::new(FedState {
        discovery: Default::default(),
        node_name: xmsg::node::node_name_from_uri(leaf_uri).unwrap(),
        peers: Arc::new(peers).into(),
        cert_der: cert_der.clone(),
        cert_chain_der: vec![cert_der],
        key_der: leaf_key.serialize_der(),
        rate_limiter: Arc::new(RateLimiter::new(600, 200)),
        db: Arc::new(Mutex::new(conn)),
        sessions_dirs: vec![root.join("sessions")],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: root.join("presence"),
            brain_dir: root.join("brain"),
            proc_root: root.join("proc"),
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
    let cfg = Config {
        public_roots: vec![root.join("pub")],
        private_roots: vec![root.join("priv")],
        rules: std::collections::BTreeSet::from([Rule::Repo]),
        label_boundary: Default::default(),
        name_patterns: Vec::new(),
        cli_override_boundary: None,
        launch_journal: None,
        public_read_slots: xmsg::public_selection::DEFAULT_PUBLIC_READ_SLOTS,
        public_reads_per_minute: xmsg::public_selection::DEFAULT_PUBLIC_READS_PER_MINUTE,
    };
    let agy_conv = root.join("agy-conv");
    std::fs::create_dir_all(&agy_conv).unwrap();
    let pub_cwd = root.join("pub/agy");
    std::fs::create_dir_all(&pub_cwd).unwrap();
    setup_agy_db(&agy_conv, AGY_SESS, &[(1, canary.as_str())]);
    xmsg::harness_transcript::install(
        &fed.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(agy_conv),
        },
    );
    {
        let mut db = fed.db.lock().unwrap();
        let make_obs = |pos| public_selection::Observation {
            harness: Harness::Agy,
            key: public_selection::Key::new(AGY_SESS, "reg-relay"),
            tuple: json!([AGY_SESS, "reg-relay"]).to_string(),
            name: "agy-1".into(),
            ancestors: Vec::new(),
            cwd: pub_cwd.clone(),
            position: Some(pos),
            pid: None,
            proc_start: None,
            boot_id: None,
        };
        public_selection::reconcile(&mut db, &cfg, &[make_obs(1)], 100).unwrap();
        public_selection::reconcile(&mut db, &cfg, &[make_obs(2)], 101).unwrap();
    }
    let query = serde_json::to_string(&json!({
        "session": AGY_SESS,
        "scope": "0123456789abcdef0123456789abcdef",
        "cursor": null,
        "page": 1,
        "audience": "public"
    }))
    .unwrap();

    let ok = xmsg::observe_relay::test_hooks::leaf_read_public_harness(
        fed.clone(),
        "hub",
        "spiffe://test/host/hub/user/owner",
        "spiffe://test/ns/observers/sa/collector",
        &query,
        true,
    )
    .await
    .unwrap();
    assert!(u5b_count(&ok, &canary) >= 1);
    let rows = u5b_rows(&fed);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].5, ok.len() as i64);
    u5b_fault(&fed);
    let faulted = xmsg::observe_relay::test_hooks::leaf_read_public_harness(
        fed.clone(),
        "hub",
        "spiffe://test/host/hub/user/owner",
        "spiffe://test/ns/observers/sa/collector",
        &query,
        true,
    )
    .await;
    u5b_unfault(&fed);
    assert!(faulted.is_err());
}
