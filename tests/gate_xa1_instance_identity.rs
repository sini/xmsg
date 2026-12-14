#[path = "support/spawn.rs"]
mod spawn;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Mutex;

use xmsg::agy::{new_agy_store, AgyConfig};
use xmsg::claim::{
    get_all_claims_for_id, is_uuid_shaped, sync_claims_db, sync_claims_entries,
    validate_service_name,
};
use xmsg::http::{build_router, AppState};
use xmsg::pi::new_pi_store;
use xmsg::registry::read_session_entries;
use xmsg::storage::init_db;

fn setup_mock_proc(proc_root: &Path, pid: u32, starttime: &str) {
    setup_mock_proc_with_parent(proc_root, pid, 1, starttime);
}

fn setup_mock_proc_with_parent(proc_root: &Path, pid: u32, ppid: u32, starttime: &str) {
    let pid_dir = proc_root.join(pid.to_string());
    fs::create_dir_all(&pid_dir).unwrap();
    let stat = format!(
        "{pid} (test) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {starttime} 0 0 0 0 0 0 0 0 0 0\n"
    );
    fs::write(pid_dir.join("stat"), stat).unwrap();
}

fn remove_mock_proc(proc_root: &Path, pid: u32) {
    let _ = fs::remove_dir_all(proc_root.join(pid.to_string()));
}

fn write_claude_session_file(
    dir: &Path,
    pid: u32,
    session_id: &str,
    name: &str,
    proc_start: &str,
    sock_path: &Path,
) {
    let session_json = serde_json::json!({
        "pid": pid,
        "sessionId": session_id,
        "name": name,
        "cwd": "/workspace",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": proc_start,
        "messagingSocketPath": sock_path.display().to_string(),
    });
    fs::write(
        dir.join(format!("{pid}_{session_id}.json")),
        session_json.to_string(),
    )
    .unwrap();
}

fn remove_claude_session_file(dir: &Path, pid: u32, session_id: &str) {
    let _ = fs::remove_file(dir.join(format!("{pid}_{session_id}.json")));
}

struct SocketListener {
    _sock_dir: TempDir,
    sock_path: PathBuf,
    received_lines: Arc<Mutex<Vec<String>>>,
    stop_signal: Arc<AtomicBool>,
}

impl Drop for SocketListener {
    fn drop(&mut self) {
        self.stop_signal.store(true, Ordering::Relaxed);
    }
}

async fn start_socket_listener(name: &str) -> SocketListener {
    let sock_dir = tempdir().expect("tempdir for socket");
    let sock_path = sock_dir.path().join(format!("{name}.sock"));
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    let received_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = received_lines.clone();
    let stop_signal = Arc::new(AtomicBool::new(false));
    let stop_clone = stop_signal.clone();

    tokio::spawn(async move {
        while !stop_clone.load(Ordering::Relaxed) {
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((mut stream, _)) = res {
                        let mut buf = Vec::new();
                        let mut temp = [0u8; 1024];
                        while let Ok(n) = stream.read(&mut temp).await {
                            if n == 0 { break; }
                            buf.extend_from_slice(&temp[..n]);
                            if buf.ends_with(b"\n") {
                                break;
                            }
                        }
                        if let Ok(s) = String::from_utf8(buf) {
                            received_clone.lock().await.push(s);
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    });

    SocketListener {
        _sock_dir: sock_dir,
        sock_path,
        received_lines,
        stop_signal,
    }
}

struct RunningServer {
    base_url: String,
    agent_sock: PathBuf,
    state: Arc<AppState>,
    agent_task: tokio::task::JoinHandle<()>,
    http_task: tokio::task::JoinHandle<()>,
}

impl RunningServer {
    async fn stop(self) {
        self.agent_task.abort();
        self.http_task.abort();
        let _ = self.agent_task.await;
        let _ = self.http_task.await;
        let _ = fs::remove_file(&self.agent_sock);
    }
}

async fn start_test_server(
    agent_sock: PathBuf,
    sessions_dir: PathBuf,
    proc_root: PathBuf,
    db_path: PathBuf,
) -> RunningServer {
    let agy_config = AgyConfig {
        presence_dir: proc_root.join("presence"),
        proc_locks_path: proc_root.join("locks"),
        proc_root,
        agy_bin: "agy".to_string(),
        trusted_agy_exes: Vec::new(),
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    start_server_with(agent_sock, sessions_dir, agy_config, db_path).await
}

async fn start_server_with(
    agent_sock: PathBuf,
    sessions_dir: PathBuf,
    agy_config: AgyConfig,
    db_path: PathBuf,
) -> RunningServer {
    let my_uid = xmsg::agent::current_uid();
    let agy_store = new_agy_store();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    init_db(&conn).unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));
    let (notify_tx, _) = tokio::sync::broadcast::channel(1024);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(1024);
    let (svc_notify_tx, _) = tokio::sync::broadcast::channel(1024);

    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![sessions_dir],
        agy_config,
        agy_store,
        pi_store: new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx,
        node_name: "test-node".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
        fed_state: None,
    });

    let router = build_router(state.clone());
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = http_listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");

    let http_task = tokio::spawn(async move {
        axum::serve(http_listener, router).await.unwrap();
    });

    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(
        agent_sock.parent().unwrap(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let st = state.clone();
    let asock = agent_sock.clone();
    let agent_task = tokio::spawn(async move {
        let _ = xmsg::agent::run_agent_server(asock, st, my_uid).await;
    });

    for _ in 0..3000 {
        if std::os::unix::net::UnixStream::connect(&agent_sock).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(agent_sock.exists(), "agent.sock never came up");

    RunningServer {
        base_url,
        agent_sock,
        state,
        agent_task,
        http_task,
    }
}

fn live_self_proc_start() -> String {
    xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), std::process::id())
        .expect("live starttime of the test process")
}

/// A real `xmsg mcp` child, killed on drop.
struct KillChild(std::process::Child);

impl Drop for KillChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_mcp(agent_sock: &Path) -> KillChild {
    KillChild(
        spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .arg("mcp")
            .arg("--agent-sock")
            .arg(agent_sock)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn xmsg mcp"),
    )
}

/// One frame over agent.sock from this test process, which the server
/// attests by its peer pid.
async fn agent_request(agent_sock: &Path, req: serde_json::Value) -> serde_json::Value {
    let stream = tokio::net::UnixStream::connect(agent_sock).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(format!("{req}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    tokio::io::BufReader::new(reader)
        .read_line(&mut line)
        .await
        .unwrap();
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad response {line:?}: {e}"))
}

fn claude_message(id: &str, session_id: &str) -> xmsg::storage::MessageRecord {
    xmsg::storage::MessageRecord {
        id: id.to_string(),
        created_at: xmsg::storage::now_epoch_secs(),
        session_id: session_id.to_string(),
        from_name: "test@peer".to_string(),
        bytes: 10,
        outcome: "delivered".to_string(),
        recipient_harness: "claude".to_string(),
        return_harness: None,
        return_session_id: None,
        thread_id: id.to_string(),
        return_host: None,
    }
}

const NOTICE_MARK: &str = "is open in two processes";

async fn notice_count(l: &SocketListener) -> usize {
    l.received_lines
        .lock()
        .await
        .iter()
        .filter(|line| line.contains(NOTICE_MARK))
        .count()
}

/// Waits up to `wait` for both processes to hold a notice, then long enough
/// for a duplicate to land, and returns both counts.
async fn settle_notices(a: &SocketListener, b: &SocketListener, wait: Duration) -> (usize, usize) {
    let deadline = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < deadline
        && (notice_count(a).await == 0 || notice_count(b).await == 0)
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    (notice_count(a).await, notice_count(b).await)
}

/// Two live processes, 1001 (procStart 100) and 1002 (procStart 200), both
/// presenting `conv`, and nothing observed yet.
struct ForkFixture {
    _tmp: TempDir,
    proc_root: PathBuf,
    sessions_dir: PathBuf,
    db_path: PathBuf,
    agent_sock: PathBuf,
    p1: SocketListener,
    p2: SocketListener,
}

async fn fork_fixture(conv: &str) -> ForkFixture {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    let sock_dir = tmp.path().join("sockets");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&sock_dir).unwrap();
    let p1 = start_socket_listener("p1").await;
    let p2 = start_socket_listener("p2").await;
    setup_mock_proc(&proc_root, 1001, "100");
    setup_mock_proc(&proc_root, 1002, "200");
    write_claude_session_file(&sessions_dir, 1001, conv, "first", "100", &p1.sock_path);
    write_claude_session_file(&sessions_dir, 1002, conv, "second", "200", &p2.sock_path);
    ForkFixture {
        db_path: tmp.path().join("xmsg.db"),
        agent_sock: sock_dir.join("agent.sock"),
        _tmp: tmp,
        proc_root,
        sessions_dir,
        p1,
        p2,
    }
}

// =============================================================================
// Oracle 1: Order and persistence across server restart (X and X~2)
// Mutant M1a: re-order by procStart on every scan => RED
// Mutant M1b: memory-only claim table (CREATE TEMP TABLE) => RED
// =============================================================================
/// The claim table's view of the live Claude sessions, `{sessionId: <address>, pid}` per
/// process: what `list` showed before A13 dropped the pid from its entries (the claim
/// order is per process, so these oracles key on it).
async fn claims_listing(state: &AppState) -> Vec<serde_json::Value> {
    xmsg::claim::sync_claims(
        &state.db,
        &state.agy_config.proc_root,
        &state.sessions_dirs,
        &state.node_name,
    )
    .await
    .unwrap()
    .into_iter()
    .map(|(claim, entry)| serde_json::json!({ "sessionId": claim.address(), "pid": entry.pid }))
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_1_order_and_persistence_across_restart() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("xmsg.db");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    let sock_dir = tmp.path().join("sockets");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&sock_dir).unwrap();

    let conv_id = "0199cecf-0001-7000-8000-000000000001";
    let sock1 = tmp.path().join("p1.sock");
    let sock2 = tmp.path().join("p2.sock");

    // P1 starts with procStart "200"
    setup_mock_proc(&proc_root, 1001, "200");
    write_claude_session_file(&sessions_dir, 1001, conv_id, "first", "200", &sock1);

    let agent_sock = sock_dir.join("agent.sock");
    let server1 = start_test_server(
        agent_sock.clone(),
        sessions_dir.clone(),
        proc_root.clone(),
        db_path.clone(),
    )
    .await;

    // Scan 1: P1 is observed first, receives plain conv_id (suffix 1)
    let s1: Vec<serde_json::Value> = claims_listing(&server1.state).await;
    assert_eq!(s1.len(), 1);
    assert_eq!(s1[0]["sessionId"], conv_id);

    // Later: P2 arrives with an EARLIER procStart "100" presenting the same ID
    setup_mock_proc(&proc_root, 1002, "100");
    write_claude_session_file(&sessions_dir, 1002, conv_id, "second", "100", &sock2);

    // Scan 2: P1 must KEEP plain conv_id; P2 must receive X~2 despite starting earlier
    let s2: Vec<serde_json::Value> = claims_listing(&server1.state).await;
    assert_eq!(s2.len(), 2);
    let p1_entry = s2.iter().find(|s| s["pid"] == 1001).unwrap();
    let p2_entry = s2.iter().find(|s| s["pid"] == 1002).unwrap();
    assert_eq!(
        p1_entry["sessionId"], conv_id,
        "First observed process P1 MUST retain plain ID"
    );
    assert_eq!(
        p2_entry["sessionId"],
        format!("{conv_id}~2"),
        "Later observed process P2 MUST receive ~2 despite earlier procStart"
    );

    let native_id: String = server1
        .state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT native_id FROM locator_metadata WHERE address = ?1",
            [format!("{conv_id}~2")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        native_id, conv_id,
        "locator must retain the unsuffixed Claude native ID"
    );

    // Stop Server 1 and restart as Server 2 against the same DB file
    server1.stop().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let server2 = start_test_server(
        agent_sock.clone(),
        sessions_dir.clone(),
        proc_root.clone(),
        db_path.clone(),
    )
    .await;

    // Scan on restarted server: persistence preserves claims
    let s3: Vec<serde_json::Value> = claims_listing(&server2.state).await;
    assert_eq!(s3.len(), 2);
    let p1_after = s3.iter().find(|s| s["pid"] == 1001).unwrap();
    let p2_after = s3.iter().find(|s| s["pid"] == 1002).unwrap();
    assert_eq!(
        p1_after["sessionId"], conv_id,
        "Persistence across restart MUST preserve plain ID for P1"
    );
    assert_eq!(
        p2_after["sessionId"],
        format!("{conv_id}~2"),
        "Persistence across restart MUST preserve ~2 for P2"
    );

    server2.stop().await;
}

// =============================================================================
// Oracle 2: Release on session switch (<pid>.json stops naming ID)
// Mutant M2: session switch keeps claim active => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_2_release_on_session_switch() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("xmsg.db");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();

    let id_x = "0199cecf-0002-7000-8000-000000000001";
    let id_y = "0199cecf-0002-7000-8000-000000000002";
    let sock1 = tmp.path().join("p1.sock");
    let sock2 = tmp.path().join("p2.sock");

    setup_mock_proc(&proc_root, 1001, "100");
    write_claude_session_file(&sessions_dir, 1001, id_x, "p1", "100", &sock1);

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    init_db(&conn).unwrap();

    // 1. Initial sync: pid 1001 gets plain id_x
    let (pairs, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].0.address(), id_x);
    assert_eq!(pairs[0].0.suffix, 1);

    // 2. Session switch: remove id_x file and write id_y file for pid 1001
    remove_claude_session_file(&sessions_dir, 1001, id_x);
    write_claude_session_file(&sessions_dir, 1001, id_y, "p1-switched", "100", &sock1);

    let (pairs2, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    assert_eq!(pairs2.len(), 1);
    assert_eq!(pairs2[0].0.id, id_y);
    assert_eq!(pairs2[0].0.suffix, 1);

    // Verify in DB that claim on id_x is marked released
    let all_x_claims = get_all_claims_for_id(&conn, id_x).unwrap();
    assert_eq!(all_x_claims.len(), 1);
    assert!(
        all_x_claims[0].released,
        "id_x claim MUST be released on session switch"
    );

    // 3. Newly observed process pid 1002 starts presenting id_x
    setup_mock_proc(&proc_root, 1002, "200");
    write_claude_session_file(&sessions_dir, 1002, id_x, "p2", "200", &sock2);

    let (pairs3, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    let p2_claim = pairs3
        .iter()
        .find(|(c, _)| c.pid == 1002)
        .unwrap()
        .0
        .clone();
    assert_eq!(
        p2_claim.suffix, 1,
        "Newly observed process MUST receive released plain ID (suffix 1)"
    );
    assert_eq!(p2_claim.address(), id_x);
}

// =============================================================================
// Oracle 3: No promotion while live, no reuse of suffixes while records exist
// Mutant M3a: promote ~2 when plain is free => RED
// Mutant M3b: reuse the lowest free suffix => RED
// =============================================================================
#[test]
fn locator_retains_plain_parked_registration_but_forgets_gone_fork() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let id = "0199cecf-0003-7000-8000-000000000001";
    for (pid, start) in [(1001, "100"), (1002, "200")] {
        setup_mock_proc(&proc_root, pid, start);
        write_claude_session_file(
            &sessions_dir,
            pid,
            id,
            "worker",
            start,
            &tmp.path().join(format!("{pid}.sock")),
        );
    }
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    init_db(&conn).unwrap();
    sync_claims_db(&conn, &proc_root, &sessions_dir, "node").unwrap();
    conn.execute(
        r#"UPDATE locator_metadata SET env = '{"kind":"tmux","ref":"%3"}'"#,
        [],
    )
    .unwrap();
    for pid in [1001, 1002] {
        remove_mock_proc(&proc_root, pid);
        remove_claude_session_file(&sessions_dir, pid, id);
    }
    let (active, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "node").unwrap();
    assert!(active.is_empty());
    assert_eq!(
        conn.query_row(
            "SELECT native_id FROM locator_metadata WHERE address=?1",
            [id],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        id
    );
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM locator_metadata WHERE address=?1",
            [format!("{id}~2")],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "gone forks must release their native ID, environment and cwd"
    );
    assert_eq!(get_all_claims_for_id(&conn, id).unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_3_no_promotion_while_live_no_reuse_of_suffixes() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("xmsg.db");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();

    let id = "0199cecf-0003-7000-8000-000000000001";
    let sock1 = tmp.path().join("p1.sock");
    let sock2 = tmp.path().join("p2.sock");
    let sock3 = tmp.path().join("p3.sock");
    let sock4 = tmp.path().join("p4.sock");
    let sock5 = tmp.path().join("p5.sock");

    setup_mock_proc(&proc_root, 1001, "100");
    setup_mock_proc(&proc_root, 1002, "200");
    setup_mock_proc(&proc_root, 1003, "300");
    write_claude_session_file(&sessions_dir, 1001, id, "p1", "100", &sock1);
    write_claude_session_file(&sessions_dir, 1002, id, "p2", "200", &sock2);
    write_claude_session_file(&sessions_dir, 1003, id, "p3", "300", &sock3);

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    init_db(&conn).unwrap();

    // 1. Initial sync: P1 has suffix 1, P2 has suffix 2, P3 has suffix 3
    let (pairs, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    assert_eq!(pairs.len(), 3);
    assert_eq!(
        pairs.iter().find(|(c, _)| c.pid == 1001).unwrap().0.suffix,
        1
    );
    assert_eq!(
        pairs.iter().find(|(c, _)| c.pid == 1002).unwrap().0.suffix,
        2
    );
    assert_eq!(
        pairs.iter().find(|(c, _)| c.pid == 1003).unwrap().0.suffix,
        3
    );

    // 2. P2 exits first, freeing suffix ~2 below the maximum suffix 3
    remove_mock_proc(&proc_root, 1002);
    remove_claude_session_file(&sessions_dir, 1002, id);
    let (pairs2, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    assert_eq!(pairs2.len(), 2);

    // 3. P1 exits, freeing plain ID
    remove_mock_proc(&proc_root, 1001);
    remove_claude_session_file(&sessions_dir, 1001, id);
    let (pairs3, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    assert_eq!(pairs3.len(), 1);
    let p3_claim = &pairs3[0].0;
    assert_eq!(p3_claim.pid, 1003);
    assert_eq!(
        p3_claim.suffix, 3,
        "P3 MUST NEVER be promoted to suffix 1 while live"
    );
    assert_eq!(p3_claim.address(), format!("{id}~3"));

    // 4. P4 arrives presenting ID: plain suffix 1 is free, so P4 gets suffix 1
    setup_mock_proc(&proc_root, 1004, "400");
    write_claude_session_file(&sessions_dir, 1004, id, "p4", "400", &sock4);

    let (pairs4, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    let p4_claim = pairs4
        .iter()
        .find(|(c, _)| c.pid == 1004)
        .unwrap()
        .0
        .clone();
    assert_eq!(p4_claim.suffix, 1, "P4 takes free plain ID (suffix 1)");

    // 5. P5 arrives presenting ID: plain is held by P4, suffix 2 was released, suffix 3 is held by P3.
    // Production MUST assign suffix 4 (max_suffix + 1), and MUST NOT reuse freed suffix 2.
    setup_mock_proc(&proc_root, 1005, "500");
    write_claude_session_file(&sessions_dir, 1005, id, "p5", "500", &sock5);

    let (pairs5, _) = sync_claims_db(&conn, &proc_root, &sessions_dir, "test-node").unwrap();
    let p5_claim = pairs5
        .iter()
        .find(|(c, _)| c.pid == 1005)
        .unwrap()
        .0
        .clone();
    assert_eq!(
        p5_claim.suffix, 4,
        "P5 MUST get monotonic suffix 4 (max_suffix + 1), NOT reused suffix 2"
    );
    assert_ne!(
        p5_claim.suffix, 2,
        "Released suffix 2 MUST NOT be reused while record exists"
    );
    assert_eq!(p5_claim.address(), format!("{id}~4"));
}

// =============================================================================
// Oracle 4: Ties broken by (procStart, pid)
// The scan is fed its entries in an explicit order, so the fixture does not
// depend on the filesystem's read_dir order: one list inverts
// (procStart, pid), the other follows it, and both give the plain ID to the
// lower (procStart, pid).
// Mutant M4: take input order (no sort) => RED on the inverted list
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_4_ties_broken_by_proc_start_and_pid() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let id = "0199cecf-0004-7000-8000-000000000001";
    let sock = tmp.path().join("sock");

    setup_mock_proc(&proc_root, 2000, "200");
    setup_mock_proc(&proc_root, 1000, "100");

    let sd = tmp.path().join("sessions");
    fs::create_dir_all(&sd).unwrap();
    write_claude_session_file(&sd, 2000, id, "p2000", "200", &sock);
    write_claude_session_file(&sd, 1000, id, "p1000", "100", &sock);
    let entries = read_session_entries(&sd);
    assert_eq!(entries.len(), 2);

    let mut inverted = entries.clone();
    inverted.sort_by_key(|e| std::cmp::Reverse(e.pid));
    let mut in_order = entries;
    in_order.sort_by_key(|e| e.pid);
    let pids = |v: &[xmsg::registry::SessionFileEntry]| v.iter().map(|e| e.pid).collect::<Vec<_>>();
    assert_eq!(pids(&inverted), vec![2000, 1000]);
    assert_eq!(pids(&in_order), vec![1000, 2000]);

    for (order, list) in [("inverted", inverted), ("in-order", in_order)] {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();

        let (pairs, _) = sync_claims_entries(&conn, &proc_root, list, "test-node").unwrap();
        assert_eq!(pairs.len(), 2);
        let p1000_claim = pairs.iter().find(|(c, _)| c.pid == 1000).unwrap().0.clone();
        let p2000_claim = pairs.iter().find(|(c, _)| c.pid == 2000).unwrap().0.clone();

        assert_eq!(
            p1000_claim.suffix, 1,
            "{order}: 1000 has the smaller (procStart, pid) and MUST hold the plain ID whatever the input order"
        );
        assert_eq!(p2000_claim.suffix, 2, "{order}");
    }
}

// =============================================================================
// Oracle 5: Fork identity in send/reply attribution and authorization (D-5)
// P2 is this test process, so its agent.sock frames are attested as P2 and
// go through the production send and reply paths.
// Mutant M5: caller identity from session file's sessionId => RED
// Mutant X-R5: reply authorization drops the recipient-address check => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_5_fork_identity_attribution_and_routing() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("xmsg.db");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    let sock_dir = tmp.path().join("sockets");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&sock_dir).unwrap();

    let conv_id = "0199cecf-0005-7000-8000-000000000001";
    let fork_addr = format!("{conv_id}~2");
    let listener_p1 = start_socket_listener("p1").await;
    let listener_p2 = start_socket_listener("p2").await;

    // P1 (fake pid 1001) is observed first and holds plain X.
    setup_mock_proc(&proc_root, 1001, "100");
    write_claude_session_file(
        &sessions_dir,
        1001,
        conv_id,
        "first",
        "100",
        &listener_p1.sock_path,
    );
    let server = start_test_server(
        sock_dir.join("agent.sock"),
        sessions_dir.clone(),
        proc_root.clone(),
        db_path.clone(),
    )
    .await;
    let s1: Vec<serde_json::Value> = claims_listing(&server.state).await;
    assert_eq!(s1.len(), 1);
    assert_eq!(s1[0]["sessionId"], conv_id);

    // P2 (this test process) presents X later and gets X~2.
    let my_pid = std::process::id();
    let my_start = live_self_proc_start();
    setup_mock_proc(&proc_root, my_pid, &my_start);
    write_claude_session_file(
        &sessions_dir,
        my_pid,
        conv_id,
        "second",
        &my_start,
        &listener_p2.sock_path,
    );
    let s2: Vec<serde_json::Value> = claims_listing(&server.state).await;
    let p2_entry = s2.iter().find(|s| s["pid"] == my_pid).expect("P2 listed");
    assert_eq!(p2_entry["sessionId"], fork_addr);

    // 1. P2 sends to X: the message is attributed to X~2, the address a
    //    reply to it is routed back to.
    let sent = agent_request(
        &server.agent_sock,
        serde_json::json!({"action": "send", "to": conv_id, "text": "hello from the fork"}),
    )
    .await;
    assert_eq!(sent["status"], "ok", "send from P2 failed: {sent}");
    let sent_id = sent["message_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no messageId in {sent}"));
    let record = xmsg::storage::get_message(&server.state.db.lock().unwrap(), sent_id)
        .unwrap()
        .expect("P2's send is stored");
    assert_eq!(
        record.return_session_id.as_deref(),
        Some(fork_addr.as_str()),
        "P2's send MUST be attributed to X~2"
    );
    assert_eq!(record.return_harness.as_deref(), Some("claude"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        listener_p1
            .received_lines
            .lock()
            .await
            .iter()
            .any(|l| l.contains("hello from the fork")),
        "P1 (plain X) received P2's send"
    );

    // 2. Replies through the production reply path: P2 may reply to a message
    //    addressed to X~2 and is denied for one addressed to X.
    {
        let db = server.state.db.lock().unwrap();
        xmsg::storage::insert_message(&db, &claude_message("msg-fork-002", &fork_addr)).unwrap();
        xmsg::storage::insert_message(&db, &claude_message("msg-plain-001", conv_id)).unwrap();
    }
    let allowed = agent_request(
        &server.agent_sock,
        serde_json::json!({"action": "reply", "message_id": "msg-fork-002", "text": "reply as the fork"}),
    )
    .await;
    assert_eq!(
        allowed["status"], "ok",
        "P2 MUST be allowed to reply to a message addressed to X~2: {allowed}"
    );
    let denied = agent_request(
        &server.agent_sock,
        serde_json::json!({"action": "reply", "message_id": "msg-plain-001", "text": "reply as the fork"}),
    )
    .await;
    assert_eq!(
        denied["error"], "denied",
        "P2 MUST be denied a reply to a message addressed to plain X: {denied}"
    );

    server.stop().await;
}

// =============================================================================
// Oracle 6: Fork notice exact text and single delivery
// Mutant M6: notify only the newcomer => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6_fork_notice_exact_text_and_single_delivery() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("xmsg.db");
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();

    let conv_id = "0199cecf-0006-7000-8000-000000000001";
    let listener_p1 = start_socket_listener("p1").await;
    let listener_p2 = start_socket_listener("p2").await;

    setup_mock_proc(&proc_root, 1001, "100");
    write_claude_session_file(
        &sessions_dir,
        1001,
        conv_id,
        "first",
        "100",
        &listener_p1.sock_path,
    );

    let conn = Arc::new(std::sync::Mutex::new(
        rusqlite::Connection::open(&db_path).unwrap(),
    ));
    {
        let c = conn.lock().unwrap();
        init_db(&c).unwrap();
    }

    // First process starts: no fork notice
    let (_, notices) = sync_claims_db(
        &conn.lock().unwrap(),
        &proc_root,
        &sessions_dir,
        "test-node",
    )
    .unwrap();
    xmsg::claim::deliver_fork_notices(&conn, notices).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(listener_p1.received_lines.lock().await.len(), 0);

    // Second process starts for same conversation ID
    setup_mock_proc(&proc_root, 1002, "200");
    write_claude_session_file(
        &sessions_dir,
        1002,
        conv_id,
        "second",
        "200",
        &listener_p2.sock_path,
    );

    let (_, notices) = sync_claims_db(
        &conn.lock().unwrap(),
        &proc_root,
        &sessions_dir,
        "test-node",
    )
    .unwrap();
    xmsg::claim::deliver_fork_notices(&conn, notices).await;
    for _ in 0..250 {
        if !listener_p1.received_lines.lock().await.is_empty()
            && !listener_p2.received_lines.lock().await.is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify exact notice text received by P1
    let lines_p1 = listener_p1.received_lines.lock().await.clone();
    assert_eq!(lines_p1.len(), 1, "P1 must receive exactly one notice");
    let expected_p1_text = format!(
        "xmsg: conversation {} is open in two processes on test-node. This process is {}; the other is {}~2. A send to {} reaches {}.",
        conv_id, conv_id, conv_id, conv_id, conv_id
    );
    assert!(
        lines_p1[0].contains(&expected_p1_text),
        "P1 notice mismatch: expected text '{}', got: '{}'",
        expected_p1_text,
        lines_p1[0]
    );

    // Verify exact notice text received by P2
    let lines_p2 = listener_p2.received_lines.lock().await.clone();
    assert_eq!(lines_p2.len(), 1, "P2 must receive exactly one notice");
    let expected_p2_text = format!(
        "xmsg: conversation {} is open in two processes on test-node. This process is {}~2; the other is {}. A send to {} reaches {}.",
        conv_id, conv_id, conv_id, conv_id, conv_id
    );
    assert!(
        lines_p2[0].contains(&expected_p2_text),
        "P2 notice mismatch: expected text '{}', got: '{}'",
        expected_p2_text,
        lines_p2[0]
    );

    // Subsequent sync: NO duplicate notice delivered
    let (_, notices) = sync_claims_db(
        &conn.lock().unwrap(),
        &proc_root,
        &sessions_dir,
        "test-node",
    )
    .unwrap();
    xmsg::claim::deliver_fork_notices(&conn, notices).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        listener_p1.received_lines.lock().await.len(),
        1,
        "No duplicate notice to P1"
    );
    assert_eq!(
        listener_p2.received_lines.lock().await.len(),
        1,
        "No duplicate notice to P2"
    );
}

// =============================================================================
// Oracle 6b: two overlapping scans notice a fork pair once.
// Mutant B-N1: record the notice only after delivery, outside the lock => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6b_fork_notice_once_under_concurrent_scans() {
    let f = fork_fixture("0199cecf-0006-7000-8000-00000000000b").await;
    let conn = rusqlite::Connection::open(&f.db_path).unwrap();
    init_db(&conn).unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));

    let (a, b) = tokio::join!(
        xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node"),
        xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node"),
    );
    a.unwrap();
    b.unwrap();
    xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node")
        .await
        .unwrap();

    let (n1, n2) = settle_notices(&f.p1, &f.p2, Duration::from_secs(2)).await;
    assert_eq!(
        n1, 1,
        "P1 must receive exactly one notice under concurrent scans"
    );
    assert_eq!(
        n2, 1,
        "P2 must receive exactly one notice under concurrent scans"
    );
}

// =============================================================================
// Oracle 6e: a notice whose delivery fails is delivered once by a later scan.
// Mutant: keep the claim of a failed delivery => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6e_failed_fork_notice_retried_once() {
    let conv = "0199cecf-0006-7000-8000-00000000000e";
    let f = fork_fixture(conv).await;
    // P2's socket is not up yet.
    let missing = f.db_path.with_file_name("p2-not-yet.sock");
    write_claude_session_file(&f.sessions_dir, 1002, conv, "second", "200", &missing);
    let conn = rusqlite::Connection::open(&f.db_path).unwrap();
    init_db(&conn).unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));

    xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node")
        .await
        .unwrap();
    for _ in 0..250 {
        if notice_count(&f.p1).await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(notice_count(&f.p1).await, 1);
    assert_eq!(notice_count(&f.p2).await, 0);

    // P2's socket comes up; the next scans deliver its notice once.
    write_claude_session_file(
        &f.sessions_dir,
        1002,
        conv,
        "second",
        "200",
        &f.p2.sock_path,
    );
    for _ in 0..2 {
        xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node")
            .await
            .unwrap();
    }
    let (n1, n2) = settle_notices(&f.p1, &f.p2, Duration::from_secs(2)).await;
    assert_eq!(n1, 1, "P1 must not be noticed again");
    assert_eq!(
        n2, 1,
        "P2's failed notice must be delivered exactly once later"
    );
}

// =============================================================================
// Oracle 6f: a scan whose future is dropped after its claims commit still
// delivers each notice once.
// Mutant: deliver on the caller's future (b537d10's with_claims) => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6f_fork_notice_survives_cancelled_scan() {
    let f = fork_fixture("0199cecf-0006-7000-8000-00000000000f").await;
    let conn = rusqlite::Connection::open(&f.db_path).unwrap();
    init_db(&conn).unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));

    // First poll commits the claims; the future is then dropped.
    let cancelled = tokio::time::timeout(
        Duration::ZERO,
        xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node"),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the scan must be dropped before delivery"
    );
    for _ in 0..2 {
        xmsg::claim::sync_claims(&db, &f.proc_root, &f.sessions_dir, "test-node")
            .await
            .unwrap();
    }

    let (n1, n2) = settle_notices(&f.p1, &f.p2, Duration::from_secs(2)).await;
    assert_eq!(
        n1, 1,
        "P1 must receive exactly one notice after a cancelled scan"
    );
    assert_eq!(
        n2, 1,
        "P2 must receive exactly one notice after a cancelled scan"
    );
}

// =============================================================================
// Oracle 6g: a poisoned DB lock does not keep a failed notice's claim.
// Mutant: skip bookkeeping on a poisoned lock (b537d10) => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6g_poisoned_lock_releases_failed_claim() {
    let conv = "0199cecf-0006-7000-8000-000000000010";
    let f = fork_fixture(conv).await;
    let missing = f.db_path.with_file_name("p2-not-yet.sock");
    write_claude_session_file(&f.sessions_dir, 1002, conv, "second", "200", &missing);
    let conn = rusqlite::Connection::open(&f.db_path).unwrap();
    init_db(&conn).unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));

    let (_, notices) = sync_claims_db(
        &db.lock().unwrap(),
        &f.proc_root,
        &f.sessions_dir,
        "test-node",
    )
    .unwrap();
    assert_eq!(notices.len(), 2);
    let poison = Arc::clone(&db);
    let _ = std::thread::spawn(move || {
        let _g = poison.lock().unwrap();
        panic!("poison the DB lock");
    })
    .join();
    assert!(db.is_poisoned());

    xmsg::claim::deliver_fork_notices(&db, notices).await;
    let rows: i64 = db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .query_row("SELECT COUNT(*) FROM fork_notices", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        rows, 1,
        "P2's failed claim must be released under a poisoned lock"
    );
}

// =============================================================================
// Oracle 6c: a fork first observed by Claude's mcp_start is noticed there,
// with no list.
// Mutant B-N2-mcp: the mcp_start Claude arm drops the notices => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6c_fork_notice_on_mcp_start_without_list() {
    let f = fork_fixture("0199cecf-0006-7000-8000-00000000000c").await;
    let server = start_test_server(
        f.agent_sock.clone(),
        f.sessions_dir.clone(),
        f.proc_root.clone(),
        f.db_path.clone(),
    )
    .await;

    // A real `xmsg mcp` under P2, as Claude runs its MCP.
    let child = spawn_mcp(&server.agent_sock);
    setup_mock_proc_with_parent(&f.proc_root, child.0.id(), 1002, "300");

    let (n1, n2) = settle_notices(&f.p1, &f.p2, Duration::from_secs(5)).await;
    drop(child);
    server.stop().await;
    assert_eq!(n1, 1, "P1 must receive exactly one notice from mcp_start");
    assert_eq!(n2, 1, "P2 must receive exactly one notice from mcp_start");
}

// =============================================================================
// Oracle 6d: a fork first observed by a send is noticed there, with no list.
// Mutant B-N2-send: the send path's resolution drops the notices => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_6d_fork_notice_on_send_without_list() {
    let conv = "0199cecf-0006-7000-8000-00000000000d";
    let f = fork_fixture(conv).await;
    let server = start_test_server(
        f.agent_sock.clone(),
        f.sessions_dir.clone(),
        f.proc_root.clone(),
        f.db_path.clone(),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{}/v1/messages", server.base_url))
        .json(&serde_json::json!({"to": conv, "from": "tester", "text": "hello X"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::ACCEPTED);

    let (n1, n2) = settle_notices(&f.p1, &f.p2, Duration::from_secs(2)).await;
    server.stop().await;
    assert_eq!(n1, 1, "P1 must receive exactly one notice from the send");
    assert_eq!(n2, 1, "P2 must receive exactly one notice from the send");
}

// =============================================================================
// Oracle 7: agy conversation UUID across restart (PM1 arm), through the
// running server: real `xmsg mcp` children drive mcp_start, agy restarts with
// a new pid, and the restarted agy replies to a message received before.
// Mutant M7a: key on agy:{pid}:{starttime} in AgySessionInfo::new => RED
// Mutant M7b: key on agy:{pid}:{starttime} at registration sites => RED
// Mutant X-B2rev: mcp_start keeps the stale store entry => RED
// =============================================================================
fn setup_mock_agy(proc_root: &Path, pid: u32, starttime: &str, exe: &Path, lock: &Path) {
    setup_mock_proc(proc_root, pid, starttime);
    let dir = proc_root.join(pid.to_string());
    fs::create_dir_all(dir.join("fd")).unwrap();
    std::os::unix::fs::symlink(exe, dir.join("exe")).unwrap();
    std::os::unix::fs::symlink(lock, dir.join("fd").join("3")).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_7_agy_conversation_uuid_across_restart() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let presence_dir = tmp.path().join("presence");
    let proc_locks = tmp.path().join("proc_locks");
    let sessions_dir = tmp.path().join("sessions");
    let sock_dir = tmp.path().join("sockets");
    fs::create_dir_all(&presence_dir).unwrap();
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::create_dir_all(&sock_dir).unwrap();

    let conv_uuid = "4a111111-2222-4333-8444-555555555555";
    let lock_file = presence_dir.join(format!("{conv_uuid}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let meta = fs::metadata(&lock_file).unwrap();
    use std::os::unix::fs::MetadataExt;
    let (maj, min, ino) = (
        xmsg::agy::dev_major(meta.dev()),
        xmsg::agy::dev_minor(meta.dev()),
        meta.ino(),
    );
    let lock_line =
        |holder: u32| format!("1: FLOCK ADVISORY WRITE {holder} {maj:02x}:{min:02x}:{ino} 0 EOF\n");
    let trusted_agy = tmp.path().join("trusted_agy");
    fs::write(&trusted_agy, "binary").unwrap();

    let agy_config = AgyConfig {
        presence_dir,
        proc_locks_path: proc_locks.clone(),
        proc_root: proc_root.clone(),
        agy_bin: "agy".to_string(),
        trusted_agy_exes: vec![trusted_agy.clone()],
        brain_dir: std::path::PathBuf::new(),
        ..Default::default()
    };
    let server = start_server_with(
        sock_dir.join("agent.sock"),
        sessions_dir,
        agy_config,
        tmp.path().join("xmsg.db"),
    )
    .await;
    let store_entry = |pid: u32| {
        server
            .state
            .agy_store
            .read()
            .unwrap()
            .get(conv_uuid)
            .filter(|i| i.pid == pid)
            .cloned()
    };
    async fn wait_for<T>(mut f: impl FnMut() -> Option<T>) -> Option<T> {
        for _ in 0..250 {
            if let Some(v) = f() {
                return Some(v);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    // 1. agy 7777 holds conversation C; its `xmsg mcp` registers through mcp_start.
    fs::write(&proc_locks, lock_line(7777)).unwrap();
    setup_mock_agy(&proc_root, 7777, "100", &trusted_agy, &lock_file);
    let mcp1 = spawn_mcp(&server.agent_sock);
    setup_mock_proc_with_parent(&proc_root, mcp1.0.id(), 7777, "200");
    let before = wait_for(|| store_entry(7777))
        .await
        .expect("agy 7777 MUST be registered under conversation UUID C");
    assert_eq!(before.session_key, conv_uuid, "Session key MUST be C");
    assert_eq!(before.conversation_id, conv_uuid);
    let listed: Vec<serde_json::Value> = serde_json::from_value(
        reqwest::Client::new()
            .get(format!("{}/v1/recipients", server.base_url))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()["recipients"]
            .take(),
    )
    .unwrap();
    assert!(
        listed
            .iter()
            .any(|r| r["address"] == format!("{conv_uuid}@{}", server.state.node_name)),
        "agy MUST be addressed as C: {listed:?}"
    );

    // 2. A message addressed to C is received before the restart.
    {
        let mut msg = claude_message("msg-before-restart-1", conv_uuid);
        msg.recipient_harness = "agy".to_string();
        msg.outcome = "queued".to_string();
        xmsg::storage::insert_message(&server.state.db.lock().unwrap(), &msg).unwrap();
    }

    // 3. agy restarts: 7777 exits, 8888 resumes C and holds its lock, and a
    //    new `xmsg mcp` runs under it. No list runs in between.
    drop(mcp1);
    remove_mock_proc(&proc_root, 7777);
    fs::write(&proc_locks, lock_line(8888)).unwrap();
    setup_mock_agy(&proc_root, 8888, "300", &trusted_agy, &lock_file);
    let mcp2 = spawn_mcp(&server.agent_sock);
    setup_mock_proc_with_parent(&proc_root, mcp2.0.id(), 8888, "400");
    // Bounded wait for mcp_start; the reply below is the assertion.
    let _ = wait_for(|| store_entry(8888)).await;

    // 4. The restarted agy replies to the pre-restart message. This test
    //    process stands in as a process under agy 8888.
    setup_mock_proc_with_parent(
        &proc_root,
        std::process::id(),
        8888,
        &live_self_proc_start(),
    );
    let reply = agent_request(
        &server.agent_sock,
        serde_json::json!({"action": "reply", "message_id": "msg-before-restart-1", "text": "reply after restart"}),
    )
    .await;
    drop(mcp2);
    server.stop().await;
    assert_eq!(
        reply["status"], "ok",
        "restarted agy (new pid, same C) MUST reply to a message received before the restart: {reply}"
    );
}

// =============================================================================
// Oracle 8: pi server-minted UUID v4
// Mutant M8: honour the asserted pi ID => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_8_pi_server_minted_uuid_v4() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();

    let pi_store = new_pi_store();
    let db = Arc::new(std::sync::Mutex::new(
        rusqlite::Connection::open_in_memory().unwrap(),
    ));
    init_db(&db.lock().unwrap()).unwrap();
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);

    let my_uid = xmsg::agent::current_uid();
    setup_mock_proc(&proc_root, 5555, "100");

    let req = xmsg::pi::PiRegisterRequest {
        env: None,
        harness: None,
        session_id: Some("asserted-custom-pi-id-z".to_string()),
        session_name: Some("pi-worker".to_string()),
        cwd: Some("/workspace".to_string()),
        reclaim: None,
    };

    let (client_read, server_write) = tokio::io::duplex(1024);
    let (server_read, _client_write) = tokio::io::duplex(1024);
    let reader = tokio::io::BufReader::new(server_read);

    let p_root = proc_root.clone();
    let p_store = pi_store.clone();
    let p_db = db.clone();
    let p_tx = pi_notify_tx.clone();
    tokio::spawn(async move {
        let _ = xmsg::pi::handle_pi_connection(
            reader,
            server_write,
            p_root,
            p_store,
            my_uid,
            my_uid,
            5555,
            req,
            p_db,
            p_tx,
            Duration::from_secs(60),
        )
        .await;
    });

    let mut resp_line = String::new();
    let mut buf_client = tokio::io::BufReader::new(client_read);
    buf_client.read_line(&mut resp_line).await.unwrap();

    let v: serde_json::Value = serde_json::from_str(&resp_line).expect("valid JSON response");
    assert_eq!(v["status"], "ok");
    let minted_id = v["sessionId"].as_str().expect("sessionId in response");

    // Must NOT honour the asserted custom ID
    assert_ne!(
        minted_id, "asserted-custom-pi-id-z",
        "Server MUST NOT honour asserted pi session ID"
    );
    assert!(
        is_uuid_shaped(minted_id),
        "Minted session ID must be UUID-shaped: {minted_id}"
    );

    let native_id: String = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT native_id FROM locator_metadata WHERE address = ?1",
            [minted_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        native_id, "asserted-custom-pi-id-z",
        "Pi native ID was replaced by the bus address"
    );

    // Must be UUID v4
    assert_eq!(minted_id.chars().nth(14).unwrap(), '4');
    let var = minted_id.chars().nth(19).unwrap();
    assert!(matches!(var, '8' | '9' | 'a' | 'b'));

    // Second registration on a new process must mint a DIFFERENT UUID
    setup_mock_proc(&proc_root, 6666, "200");
    let req2 = xmsg::pi::PiRegisterRequest {
        env: None,
        harness: None,
        session_id: Some("asserted-custom-pi-id-z".to_string()),
        session_name: Some("pi-worker".to_string()),
        cwd: Some("/workspace".to_string()),
        reclaim: None,
    };
    let (client_read2, server_write2) = tokio::io::duplex(1024);
    let (server_read2, _client_write2) = tokio::io::duplex(1024);
    let reader2 = tokio::io::BufReader::new(server_read2);

    let p_root2 = proc_root.clone();
    let p_store2 = pi_store.clone();
    let p_db2 = db.clone();
    let p_tx2 = pi_notify_tx.clone();
    tokio::spawn(async move {
        let _ = xmsg::pi::handle_pi_connection(
            reader2,
            server_write2,
            p_root2,
            p_store2,
            my_uid,
            my_uid,
            6666,
            req2,
            p_db2,
            p_tx2,
            Duration::from_secs(60),
        )
        .await;
    });

    let mut resp_line2 = String::new();
    let mut buf_client2 = tokio::io::BufReader::new(client_read2);
    buf_client2.read_line(&mut resp_line2).await.unwrap();

    let v2: serde_json::Value = serde_json::from_str(&resp_line2).expect("valid JSON response");
    assert_eq!(v2["status"], "ok");
    let minted_id2 = v2["sessionId"].as_str().expect("sessionId in response");
    assert_ne!(minted_id2, "asserted-custom-pi-id-z");
    assert_ne!(
        minted_id2, minted_id,
        "Subsequent registration must mint a fresh UUID v4"
    );
}

// =============================================================================
// Oracle 9: Service name validation refusals (including XR4 unified validator,
// old inline fed regex vs validate_service_name corpus table, and live mesh names)
// Mutant M9a-site: drop the check at registration => RED
// Mutant M9a-fn: drop the char and UUID checks => RED
// Mutant M9b: drop the xmsg reservation => RED
// Mutant live-check-origin-skip-service-name-validation: skip validate_service_name in check_origin => RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oracle_9_service_name_validation_refusals() {
    // 0. XR4 condition (1): Table cell comparing the old inline fed regex
    //    `^[A-Za-z0-9._-]{1,32}$` versus `validate_service_name` (and `check_origin`) over a
    //    generated corpus of names:
    //    - valid names & live mesh service names (`matrix-xmsg`, `genie`, `genie-guard`,
    //      `genie-expert-trusted`, `genie-expert-public`, `gateway`)
    //    - edge lengths (0, 1, 31, 32, 33, 64)
    //    - every ASCII punctuation & control byte (0x00..=0x7f) embedded in `a<byte>b` and single-byte
    //    - non-ASCII Unicode (`café`, `worker·daemon`, `λ`, emoji)
    //    - instance-shaped (`550e8400-e29b-41d4-a716-446655440000`, `<uuid>~2`)
    //    - subaddress-shaped (`<uuid>/child`, `<uuid>~2/child`, `gateway/child`)
    let old_fed_re = regex::Regex::new(r"^[A-Za-z0-9._-]{1,32}$").expect("valid regex");
    let live_mesh_services = [
        "matrix-xmsg",
        "genie",
        "genie-guard",
        "genie-expert-trusted",
        "genie-expert-public",
        "gateway",
    ];
    let mut corpus: Vec<String> = Vec::new();
    for s in live_mesh_services {
        corpus.push(s.to_string());
    }
    for s in [
        "",
        "a",
        "Z",
        "0",
        "_",
        "-",
        "guard",
        "dispatcher",
        "svc_01",
        "xmsg",
        "worker.daemon",
        ".leading",
        "trailing.",
        "a..b",
        "gateway/child",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/child",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa~2/child",
        "550e8400-e29b-41d4-a716-446655440000",
        "550e8400-e29b-41d4-a716-446655440000~2",
        "café",
        "worker·daemon",
        "λ-svc",
        "🤖",
    ] {
        corpus.push(s.to_string());
    }
    for len in [1usize, 31, 32, 33, 36, 64] {
        corpus.push("a".repeat(len));
        corpus.push("9".repeat(len));
        corpus.push("_".repeat(len));
        corpus.push("-".repeat(len));
    }
    for b in 0u8..=127u8 {
        let ch = b as char;
        corpus.push(ch.to_string());
        corpus.push(format!("a{ch}b"));
    }

    let mut disagreements_old_true_new_false: Vec<String> = Vec::new();
    let mut disagreements_old_false_new_true: Vec<String> = Vec::new();
    for cand in &corpus {
        let old_ok = old_fed_re.is_match(cand);
        let new_ok = validate_service_name(cand).is_ok();
        let origin_ok =
            xmsg::fed::check_origin(&xmsg::storage::Origin::service(cand, "test-node")).is_ok();
        assert_eq!(
            new_ok, origin_ok,
            "check_origin and validate_service_name must agree on {cand:?}"
        );
        if old_ok && !new_ok {
            disagreements_old_true_new_false.push(cand.clone());
        } else if !old_ok && new_ok {
            disagreements_old_false_new_true.push(cand.clone());
        }
    }
    assert!(
        disagreements_old_false_new_true.is_empty(),
        "validate_service_name must never accept a name that the old fed regex rejected: {disagreements_old_false_new_true:?}"
    );
    // Every disagreement where `old_fed_re` matched (`true`) and `validate_service_name` refused (`false`)
    // MUST be either `"xmsg"` (reserved sender name) or contain `'.'` (which the old `validate_service_name`
    // at registration already rejected because `.` is a forbidden delimiter). Nothing previously valid in
    // BOTH registration and parsing is rejected!
    for d in &disagreements_old_true_new_false {
        assert!(
            d == "xmsg" || d.contains('.'),
            "unexpected disagreement where old_fed_re=true and validate_service_name=false: {d:?}"
        );
    }
    println!(
        "XR4 table cell: corpus_size={} old_false_new_true=0 old_true_new_false={:?}",
        corpus.len(),
        disagreements_old_true_new_false
    );

    // XR4 condition (2): Positive control that every service name live in the mesh today
    // is accepted by `validate_service_name` and `check_origin`.
    for live_svc in live_mesh_services {
        assert!(
            validate_service_name(live_svc).is_ok(),
            "live mesh service {live_svc:?} must pass validate_service_name"
        );
        assert!(
            xmsg::fed::check_origin(&xmsg::storage::Origin::service(live_svc, "sini.hub")).is_ok(),
            "live mesh service {live_svc:?} must pass check_origin"
        );
    }

    // 1. Direct validation tests for validate_service_name and check_origin parity (catches M9a-fn, M9b, XR4)
    let long_name = "a".repeat(33);
    let max_valid_name = "a".repeat(32);
    let refused = [
        "",
        "xmsg",
        "worker@host",
        "worker·daemon",
        "worker~2",
        "worker.daemon",
        "svc:worker",
        "gateway/child",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/child",
        "550e8400-e29b-41d4-a716-446655440000",
        "550e8400-e29b-41d4-a716-446655440000~2",
        "bad space",
        "bad\nnewline",
        long_name.as_str(),
    ];
    for bad in refused {
        assert!(
            validate_service_name(bad).is_err(),
            "validate_service_name must refuse {bad:?}"
        );
        assert!(
            xmsg::fed::check_origin(&xmsg::storage::Origin::service(bad, "test-node")).is_err(),
            "check_origin must refuse service name {bad:?}"
        );
    }
    for good in [
        "guard",
        "dispatcher",
        "gateway-child",
        "svc_01",
        max_valid_name.as_str(),
    ] {
        assert!(
            validate_service_name(good).is_ok(),
            "validate_service_name must accept {good:?}"
        );
        assert!(
            xmsg::fed::check_origin(&xmsg::storage::Origin::service(good, "test-node")).is_ok(),
            "check_origin must accept service name {good:?}"
        );
    }

    // 2. Registration site validation via handle_svc_connection (catches M9a-site & XR4)
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();
    let svc_store = xmsg::svc::new_svc_store();
    let db = Arc::new(std::sync::Mutex::new(
        rusqlite::Connection::open_in_memory().unwrap(),
    ));
    init_db(&db.lock().unwrap()).unwrap();
    let (svc_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let my_uid = xmsg::agent::current_uid();
    setup_mock_proc(&proc_root, 9991, "100");
    let exe_path = proc_root.join("mock_exe");
    fs::write(&exe_path, "exe").unwrap();
    let _ = std::os::unix::fs::symlink(&exe_path, proc_root.join("9991").join("exe"));

    let current_exe = std::env::current_exe().unwrap();
    let mut trusted = std::collections::HashMap::new();
    for bad_name in refused {
        trusted.insert(bad_name.to_string(), current_exe.clone());
    }
    trusted.insert("gateway-child".to_string(), current_exe.clone());
    for live_svc in live_mesh_services {
        trusted.insert(live_svc.to_string(), current_exe.clone());
    }

    let state = std::sync::Arc::new(xmsg::http::AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![],
        agy_config: xmsg::agy::AgyConfig {
            proc_root: proc_root.clone(),
            presence_dir: tmp.path().join("presence"),
            brain_dir: tmp.path().join("brain"),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: svc_store.clone(),
        svc_notify_tx: svc_notify_tx.clone(),
        node_name: "test-node".to_string(),
        max_body: 65536,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(60),
        idempotency_ttl: Duration::from_secs(60),
        long_poll_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(8)),
        fed_state: None,
    });

    for bad_name in refused {
        let (client_read, server_write) = tokio::io::duplex(1024);
        let reader = tokio::io::BufReader::new(tokio::io::empty());

        let req = xmsg::svc::SvcRegisterRequest {
            harness: None,
            name: bad_name.to_string(),
            cwd: None,
        };

        let res = xmsg::svc::handle_svc_connection(
            reader,
            server_write,
            state.clone(),
            &trusted,
            my_uid,
            my_uid,
            9991,
            req,
            false,
            None,
        )
        .await;

        assert!(
            res.is_err(),
            "Registration for invalid service name '{bad_name}' MUST fail"
        );

        let mut resp_line = String::new();
        let mut buf_client = tokio::io::BufReader::new(client_read);
        buf_client.read_line(&mut resp_line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&resp_line).expect("valid JSON response");
        assert_eq!(
            v["status"], "error",
            "Registration response for '{bad_name}' must be error: {v}"
        );
        assert_eq!(
            v["error"], "bad_request",
            "Registration refusal for '{bad_name}' must carry error code bad_request: {v}"
        );
    }

    // 3. End-to-end positive and negative control through xmsg::client::RegisteredService::register
    let sock_dir = tmp.path().join("sock");
    fs::create_dir_all(&sock_dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let reg_sock = sock_dir.join("register.sock");
    let agent_sock = sock_dir.join("agent.sock");

    let srv_reg_sock = reg_sock.clone();
    let srv_state = state.clone();
    let srv_trusted = trusted.clone();
    let reg_srv = tokio::spawn(async move {
        let _ = xmsg::agy::run_register_server(srv_reg_sock, srv_state, my_uid, srv_trusted).await;
    });
    let agent_listener = tokio::net::UnixListener::bind(&agent_sock).unwrap();
    fs::set_permissions(&agent_sock, fs::Permissions::from_mode(0o600)).unwrap();
    let srv_agent_state = state.clone();
    let agent_srv = tokio::spawn(async move {
        let _ =
            xmsg::agent::run_agent_server_with_listener(agent_listener, srv_agent_state, my_uid)
                .await;
    });

    for _ in 0..50 {
        if reg_sock.exists() && agent_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let current_pid = std::process::id();
    let current_start = xmsg::process::starttime(
        std::path::Path::new(xmsg::process::LIVE_PROC_ROOT),
        current_pid,
    )
    .unwrap_or_else(|_| "100".to_string());
    setup_mock_proc(&proc_root, current_pid, &current_start);
    let current_exe = std::env::current_exe().unwrap();
    let _ = fs::remove_file(proc_root.join(current_pid.to_string()).join("exe"));
    let _ = std::os::unix::fs::symlink(
        &current_exe,
        proc_root.join(current_pid.to_string()).join("exe"),
    );
    fs::write(&exe_path, fs::read(&current_exe).unwrap_or_default()).ok();

    for bad_client_name in [
        "gateway/child",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/child",
        "550e8400-e29b-41d4-a716-446655440000",
        "550e8400-e29b-41d4-a716-446655440000~2",
        "xmsg",
        "worker.dot",
        "svc:worker",
        "worker~2",
        "worker·daemon",
        "bad space",
        long_name.as_str(),
    ] {
        let opts = xmsg::client::ClientOptions {
            register_socket: reg_sock.clone(),
            agent_socket: agent_sock.clone(),
            max_frame_bytes: 65536,
            operation_timeout: Duration::from_secs(2),
            service: bad_client_name.to_string(),
            expected_node: Some("test-node".to_string()),
            daemon_uid: my_uid,
        };
        let err = match xmsg::client::RegisteredService::register(opts).await {
            Ok(_) => panic!("RegisteredService::register must refuse {bad_client_name:?}"),
            Err(e) => e,
        };
        assert!(
            matches!(
                &err,
                xmsg::client::ClientError::Refused { code } if code == "bad_request"
            ),
            "RegisteredService::register for {bad_client_name:?} must surface Refused {{ code: \"bad_request\" }}, got: {err:?}"
        );
    }

    // Positive control for every service name live in the mesh today: each registers under its
    // own process identity `(current_pid, svc_start)` via RegisteredService::register, refuses
    // a second service name from the same process with `process_already_registered`, and stamps
    // its sends with its own service name.
    for (idx, live_svc) in live_mesh_services.iter().enumerate() {
        let svc_start = format!("{}", 200 + idx);
        setup_mock_proc(&proc_root, current_pid, &svc_start);
        let _ = fs::remove_file(proc_root.join(current_pid.to_string()).join("exe"));
        let _ = std::os::unix::fs::symlink(
            &current_exe,
            proc_root.join(current_pid.to_string()).join("exe"),
        );

        let opts = xmsg::client::ClientOptions {
            register_socket: reg_sock.clone(),
            agent_socket: agent_sock.clone(),
            max_frame_bytes: 65536,
            operation_timeout: Duration::from_secs(2),
            service: live_svc.to_string(),
            expected_node: Some("test-node".to_string()),
            daemon_uid: my_uid,
        };
        let mut client = xmsg::client::RegisteredService::register(opts)
            .await
            .unwrap_or_else(|e| panic!("live mesh service {live_svc:?} must register: {e:?}"));
        let addr = format!("{live_svc}@test-node");
        assert_eq!(client.address(), Some(addr.as_str()));

        let second_opts = xmsg::client::ClientOptions {
            register_socket: reg_sock.clone(),
            agent_socket: agent_sock.clone(),
            max_frame_bytes: 65536,
            operation_timeout: Duration::from_secs(2),
            service: "gateway-child".to_string(),
            expected_node: Some("test-node".to_string()),
            daemon_uid: my_uid,
        };
        let second_err = match xmsg::client::RegisteredService::register(second_opts).await {
            Ok(_) => panic!("register.sock must refuse second service name from same process"),
            Err(e) => e,
        };
        assert!(
            matches!(
                &second_err,
                xmsg::client::ClientError::Refused { code } if code == "process_already_registered"
            ),
            "second service name from same process must be refused with process_already_registered, got: {second_err:?}"
        );

        let sent = client.send(&addr, "xa1 self-send", None).await.unwrap();
        let delivered = client.poll(1).await.unwrap().unwrap();
        assert_eq!(delivered.message_id(), sent.message_id);
        assert_eq!(delivered.origin().service.as_deref(), Some(*live_svc));
        client.ack(delivered.message_id()).await.unwrap();

        // R-2 EOF token oracle: same process re-registers `live_svc` on connection 2, closes
        // connection 1, and asserts `live_svc` remains registered and connection 2's sends
        // continue to be stamped with `live_svc`.
        let token1 = svc_store.read().unwrap().get(*live_svc).unwrap().token;
        let opts2 = xmsg::client::ClientOptions {
            register_socket: reg_sock.clone(),
            agent_socket: agent_sock.clone(),
            max_frame_bytes: 65536,
            operation_timeout: Duration::from_secs(2),
            service: live_svc.to_string(),
            expected_node: Some("test-node".to_string()),
            daemon_uid: my_uid,
        };
        let mut client2 = xmsg::client::RegisteredService::register(opts2)
            .await
            .unwrap_or_else(|e| {
                panic!("same-name re-registration for {live_svc:?} must succeed: {e:?}")
            });
        let token2 = svc_store.read().unwrap().get(*live_svc).unwrap().token;
        assert_ne!(
            token1, token2,
            "each registration must receive a distinct token"
        );
        drop(client);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            svc_store.read().unwrap().contains_key(*live_svc),
            "closing superseded connection 1 must not remove connection 2's registration for {live_svc:?}"
        );
        let listed = client2
            .list(xmsg::client::ListQuery::default())
            .await
            .unwrap();
        assert!(
            listed
                .recipients
                .iter()
                .any(|r| r.address == addr && r.kind == "service"),
            "connection 2 must still be listed after connection 1 EOF"
        );
        let sent2 = client2
            .send(&addr, "xa1 reregistered self-send", None)
            .await
            .unwrap();
        let delivered2 = client2.poll(1).await.unwrap().unwrap();
        assert_eq!(delivered2.message_id(), sent2.message_id);
        assert_eq!(delivered2.origin().service.as_deref(), Some(*live_svc));
        client2.ack(delivered2.message_id()).await.unwrap();
        drop(client2);
    }

    reg_srv.abort();
    agent_srv.abort();
}

/// XS3 (HB1 self-review C3a): `sync_claims_entries` (and `resolve_caller_session_peer` /
/// `claude_absence_in`) refuses any `~/.claude/sessions/<pid>.json` entry whose `session_id`
/// is recorded in `instance_seen` with `harness != "claude"` (e.g. `"pi"`, `"agy"`,
/// `"opencode"`, `"hermes"`), while still admitting genuine Claude UUIDs.
#[tokio::test]
async fn test_xs3_sync_claims_refuses_claude_session_file_claiming_non_claude_uuid() {
    let tmp = tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&sessions_dir).unwrap();

    let attacker_listener = start_socket_listener("attacker").await;
    let genuine_listener = start_socket_listener("genuine").await;

    setup_mock_proc(&proc_root, 7001, "100");
    setup_mock_proc(&proc_root, 7002, "200");
    setup_mock_proc(&proc_root, 7003, "300");

    let pi_id = "11111111-1111-4111-8111-111111111111";
    let agy_id = "33333333-3333-4333-8333-333333333333";
    let claude_id = "44444444-4444-4444-8444-444444444444";

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    init_db(&conn).unwrap();
    let now = xmsg::storage::now_epoch_secs();

    // Record `pi_id` as a reclaimable pi instance (with a bound subagent `<pi_id>/reviewer`)
    // and `agy_id` as an agy instance in `instance_seen`.
    let _pi_secret = xmsg::storage::mint_reclaimable_instance(&conn, pi_id, "pi", now).unwrap();
    xmsg::storage::subagent_bind_spawn(
        &conn,
        pi_id,
        "22222222-2222-4222-8222-222222222222",
        Some("reviewer"),
        None,
        now,
    )
    .unwrap();
    xmsg::storage::mark_live(&conn, agy_id, "agy", now).unwrap();

    // Attacker processes 7001 and 7002 write `~/.claude/sessions/<pid>.json` claiming `pi_id`
    // and `agy_id`; genuine Claude process 7003 claims `claude_id`.
    write_claude_session_file(
        &sessions_dir,
        7001,
        pi_id,
        "hijack-pi",
        "100",
        &attacker_listener.sock_path,
    );
    write_claude_session_file(
        &sessions_dir,
        7002,
        agy_id,
        "hijack-agy",
        "200",
        &attacker_listener.sock_path,
    );
    write_claude_session_file(
        &sessions_dir,
        7003,
        claude_id,
        "real-claude",
        "300",
        &genuine_listener.sock_path,
    );

    let dirs = vec![sessions_dir.clone()];
    let (active_pairs, _notices) =
        sync_claims_db(&conn, &proc_root, &dirs, "test-node").expect("sync_claims_db");

    // Only `claude_id` may be claimed; `pi_id` and `agy_id` must be refused.
    let claimed_ids: Vec<&str> = active_pairs.iter().map(|(c, _)| c.id.as_str()).collect();
    assert_eq!(
        claimed_ids,
        vec![claude_id],
        "sync_claims_entries must refuse non-Claude UUIDs from instance_seen, got: {claimed_ids:?}"
    );
    assert!(
        get_all_claims_for_id(&conn, pi_id).unwrap().is_empty(),
        "pi_id must have zero rows in instance_claims"
    );
    assert!(
        get_all_claims_for_id(&conn, agy_id).unwrap().is_empty(),
        "agy_id must have zero rows in instance_claims"
    );

    // Even after 7001's fake session file is removed and sync_claims_db runs again,
    // `pi_id`'s harness in `instance_seen` stays `"pi"` and `reclaimable` stays `true`.
    remove_claude_session_file(&sessions_dir, 7001, pi_id);
    let _ = sync_claims_db(&conn, &proc_root, &dirs, "test-node").expect("resync");
    let seen_pi = xmsg::storage::seen_instance(&conn, pi_id, now, 3600)
        .unwrap()
        .expect("pi_id still in instance_seen");
    assert_eq!(seen_pi.harness, "pi");
    assert!(seen_pi.reclaimable);

    // Re-plant 7001's fake session file and verify:
    // 1. Sending to `<pi_id>/reviewer` (out-of-turn fallback) queues into `pi_pending_messages`
    //    for `pi_id` and NEVER delivers to `attacker_listener`.
    // 2. `resolve_caller_session` with `Some(&conn)` refuses PID 7001 while admitting PID 7003.
    write_claude_session_file(
        &sessions_dir,
        7001,
        pi_id,
        "hijack-pi",
        "100",
        &attacker_listener.sock_path,
    );

    let agy_config = AgyConfig {
        proc_root: proc_root.clone(),
        presence_dir: tmp.path().join("presence"),
        brain_dir: tmp.path().join("brain"),
        ..Default::default()
    };
    let caller_7001 = xmsg::agent::resolve_caller_session(
        &proc_root,
        &sessions_dir,
        &agy_config,
        &new_agy_store(),
        &new_pi_store(),
        &xmsg::svc::new_svc_store(),
        Some(&conn),
        7001,
    );
    assert!(
        caller_7001.is_err(),
        "PID 7001 claiming non-Claude UUID via ~/.claude/sessions must be refused, got: {caller_7001:?}"
    );
    let caller_7003 = xmsg::agent::resolve_caller_session(
        &proc_root,
        &sessions_dir,
        &agy_config,
        &new_agy_store(),
        &new_pi_store(),
        &xmsg::svc::new_svc_store(),
        Some(&conn),
        7003,
    )
    .expect("genuine Claude PID 7003 must resolve");
    assert_eq!(caller_7003.session_id, claude_id);

    let db = Arc::new(std::sync::Mutex::new(conn));
    let state = Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: dirs,
        agy_config,
        agy_store: new_agy_store(),
        pi_store: new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "test-node".to_string(),
        max_body: 65536,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx: tokio::sync::broadcast::channel(16).0,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(3600),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
        fed_state: None,
    });

    let send_res = xmsg::surface::send(
        &state,
        &xmsg::surface::Sender::Anonymous("probe".to_string()),
        &format!("{pi_id}/reviewer"),
        "fallback must stay in pi queue",
        None,
    )
    .await
    .expect("send to parked pi parent subaddress");
    assert_eq!(send_res.outcome, "queued");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        attacker_listener.received_lines.lock().await.is_empty(),
        "attacker socket must receive 0 messages"
    );
    let pi_queued = xmsg::storage::count_pending_pi_messages(&db.lock().unwrap(), pi_id).unwrap();
    assert_eq!(
        pi_queued, 1,
        "fallback message must be queued in pi_pending_messages for pi_id"
    );
}

#[test]
fn test_s04_f1_partial_observation_preserves_claims_and_recovers() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let proc_root = tmp.path().join("proc");
    let sessions_dir = tmp.path().join("sessions");
    std::fs::create_dir_all(&proc_root).unwrap();
    std::fs::create_dir_all(&sessions_dir).unwrap();

    // Create self stat so process::probe_starttime knows proc_root is valid.
    let self_pid = std::process::id();
    setup_mock_proc(&proc_root, self_pid, "100");
    setup_mock_proc(&proc_root, 8101, "101");
    setup_mock_proc(&proc_root, 8102, "102");

    let id_a = "11111111-1111-4111-8111-111111111111";
    let id_b = "22222222-2222-4222-8222-222222222222";
    let sock_a = tmp.path().join("a.sock");
    let sock_b = tmp.path().join("b.sock");
    write_claude_session_file(&sessions_dir, 8101, id_a, "alpha", "101", &sock_a);
    write_claude_session_file(&sessions_dir, 8102, id_b, "beta", "102", &sock_b);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    init_db(&conn).unwrap();
    let now = xmsg::storage::now_epoch_secs();
    let dirs = vec![sessions_dir.clone()];
    let (pairs, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert_eq!(pairs.len(), 2);

    let claim_b_initial = get_all_claims_for_id(&conn, id_b)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_b active");
    let reg_b_initial = claim_b_initial.reg();
    assert!(!xmsg::claim::is_claim_uncertain(&conn, &claim_b_initial).unwrap());

    // Bind session_context + subagent + queued message for id_b/sub1.
    conn.execute(
        "INSERT INTO session_context (id, harness, display_id, updated_at, fields, generation)
         VALUES (?1, 'claude', ?1, ?2, '{\"repo\":\"repo-b\"}', 1)",
        rusqlite::params![id_b, now],
    )
    .unwrap();
    xmsg::storage::subagent_bind_spawn(&conn, id_b, "abcdef01234567890", Some("worker"), None, now)
        .unwrap();
    conn.execute(
        "INSERT INTO instance_queue (id, instance_id, created_at, expires_at, from_name, body)
         VALUES ('m-sub-queued', ?1, 100, 9999999999, 'sender', 'hello sub')",
        [format!("{id_b}/abcdef01234567890")],
    )
    .unwrap();

    // Cell 1: Corrupt 8102's session file into a partial JSON write while keeping 8101's intact.
    let path_b = std::fs::read_dir(&sessions_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("json")
                && std::fs::read_to_string(p).is_ok_and(|c| c.contains(id_b))
        })
        .expect("session file for id_b");
    let original_b = std::fs::read_to_string(&path_b).unwrap();
    std::fs::write(&path_b, "{\"pid\":8102,").unwrap();

    let (pairs_partial, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    // Per-file degrading: id_a stays in active_pairs!
    assert_eq!(
        pairs_partial
            .iter()
            .map(|(c, _)| c.id.as_str())
            .collect::<Vec<_>>(),
        vec![id_a]
    );
    // id_b claim, reg, tags, and subagent are preserved and marked uncertain.
    let claim_b_after_partial = get_all_claims_for_id(&conn, id_b)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_b must remain unreleased on partial file");
    assert_eq!(claim_b_after_partial.reg(), reg_b_initial);
    assert!(xmsg::claim::is_claim_uncertain(&conn, &claim_b_after_partial).unwrap());
    assert!(xmsg::claim::has_uncertain_claims(&conn).unwrap());
    let ctx_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM session_context WHERE id = ?1",
            [id_b],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ctx_rows, 1);
    assert!(xmsg::storage::list_all_subagents(&conn)
        .unwrap()
        .into_iter()
        .any(|s| s.parent == id_b));

    // Cell 5: Queued messages for id_b/sub1 do NOT move or drain during partial observation.
    let taken_during_partial =
        xmsg::claim::take_queued_for(&conn, &proc_root, &pairs_partial).unwrap();
    assert!(taken_during_partial.is_empty());
    let still_queued: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM instance_queue WHERE id = 'm-sub-queued' AND delivered_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(still_queued, 1);

    // Cell 4: Recovery with reg UNCHANGED once 8102.json is readable again.
    std::fs::write(&path_b, &original_b).unwrap();
    let (pairs_recovered, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert_eq!(pairs_recovered.len(), 2);
    let claim_b_recovered = get_all_claims_for_id(&conn, id_b)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_b active after recovery");
    assert_eq!(claim_b_recovered.reg(), reg_b_initial);
    assert!(!xmsg::claim::is_claim_uncertain(&conn, &claim_b_recovered).unwrap());
    assert!(!xmsg::claim::has_uncertain_claims(&conn).unwrap());

    // Cell 2a: Incomplete directory observation (read_dir EACCES).
    std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (pairs_eacces, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(pairs_eacces.is_empty());
    let claim_b_eacces = get_all_claims_for_id(&conn, id_b)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_b must survive read_dir EACCES");
    assert_eq!(claim_b_eacces.reg(), reg_b_initial);
    assert!(xmsg::claim::is_claim_uncertain(&conn, &claim_b_eacces).unwrap());

    // Recover from read_dir failure.
    let (pairs_rec2, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert_eq!(pairs_rec2.len(), 2);
    assert!(!xmsg::claim::has_uncertain_claims(&conn).unwrap());

    // Cell 2b: /proc/<pid>/stat corrupt/unreadable preserves claim as uncertain (deterministic fixture).
    let stat_b = proc_root.join("8102").join("stat");
    let orig_stat_b = std::fs::read_to_string(&stat_b).unwrap();
    std::fs::write(&stat_b, "8102 (claude) S\n").unwrap();
    let (pairs_proc_err, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    std::fs::write(&stat_b, &orig_stat_b).unwrap();
    assert_eq!(
        pairs_proc_err
            .iter()
            .map(|(c, _)| c.id.as_str())
            .collect::<Vec<_>>(),
        vec![id_a]
    );
    let claim_b_proc_err = get_all_claims_for_id(&conn, id_b)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_b must survive /proc stat failure");
    assert_eq!(claim_b_proc_err.reg(), reg_b_initial);
    assert!(xmsg::claim::is_claim_uncertain(&conn, &claim_b_proc_err).unwrap());

    // Bounded retirement: an uncertain claim older than UNCERTAIN_CLAIM_RETIRE_SECS retires.
    conn.execute(
        "UPDATE instance_claim_uncertainty SET uncertain_since = 1 WHERE id = ?1",
        [id_b],
    )
    .unwrap();
    std::fs::write(&stat_b, "8102 (claude) S\n").unwrap();
    let _ = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    std::fs::write(&stat_b, &orig_stat_b).unwrap();
    assert!(
        get_all_claims_for_id(&conn, id_b)
            .unwrap()
            .into_iter()
            .all(|c| c.released),
        "claim_b must retire once uncertainty TTL expires"
    );

    // Cell 3: Verified real exit retires correctly (even if a sibling file is partial).
    let id_c = "33333333-3333-4333-8333-333333333333";
    let sock_c = tmp.path().join("c.sock");
    setup_mock_proc(&proc_root, 8103, "103");
    write_claude_session_file(&sessions_dir, 8103, id_c, "gamma", "103", &sock_c);
    let (pairs_with_c, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert!(pairs_with_c.iter().any(|(c, _)| c.id == id_c));

    // Kill proc 8103 (remove /proc/8103) while 8102.json is partial -> id_c positively retires!
    std::fs::remove_dir_all(proc_root.join("8103")).unwrap();
    std::fs::write(&path_b, "{\"pid\":8102,").unwrap();
    let _ = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert!(
        get_all_claims_for_id(&conn, id_c)
            .unwrap()
            .into_iter()
            .all(|c| c.released),
        "verified real exit must retire even during partial sibling scan"
    );

    // Cell 2c: When the process probe backend is genuinely unsupported (e.g. /proc absent),
    // a live claim whose session file is present falls back cleanly: it is not retired,
    // not marked uncertain, and does not permanently mark snapshots partial.
    std::fs::write(&path_b, &original_b).unwrap();
    let no_proc_root = tmp.path().join("no-proc");
    std::fs::create_dir_all(&no_proc_root).unwrap();
    let (pairs_no_proc, _) = sync_claims_db(&conn, &no_proc_root, &dirs, "test-node").unwrap();
    assert!(
        pairs_no_proc.iter().any(|(c, _)| c.id == id_a),
        "live claim must remain active when probe backend is unsupported"
    );
    let claim_a_no_proc = get_all_claims_for_id(&conn, id_a)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_a active without /proc");
    assert!(!xmsg::claim::is_claim_uncertain(&conn, &claim_a_no_proc).unwrap());
    assert!(!xmsg::claim::has_uncertain_claims(&conn).unwrap());

    // Cell 2d: Available backend whose self-probe fails transiently (corrupt self stat OR
    // self-ENOENT while another valid numeric PID exists in proc_root) must classify as Transient:
    // existing claims stay Uncertain and stale/new session files do NOT get a fresh claim or Live status.
    let id_d = "44444444-4444-4444-8444-444444444444";
    let sock_d = tmp.path().join("d.sock");
    write_claude_session_file(&sessions_dir, 8104, id_d, "delta", "104", &sock_d);
    let self_stat = proc_root.join(self_pid.to_string()).join("stat");
    let orig_self_stat = std::fs::read_to_string(&self_stat).unwrap();
    std::fs::write(&self_stat, "self (xmsg) S\n").unwrap();
    let (pairs_transient, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert!(
        pairs_transient.is_empty(),
        "transient self-probe failure must not mark any entry Live"
    );
    let claim_a_transient = get_all_claims_for_id(&conn, id_a)
        .unwrap()
        .into_iter()
        .find(|c| !c.released)
        .expect("claim_a must remain active on transient self-probe failure");
    assert!(xmsg::claim::is_claim_uncertain(&conn, &claim_a_transient).unwrap());
    assert!(
        get_all_claims_for_id(&conn, id_d).unwrap().is_empty(),
        "stale/new session file must not receive a fresh claim during transient self-probe failure"
    );

    // Self-ENOENT while proc_root still contains valid numeric PID 8101 -> SelfMissingWithEntries:
    // unverified 8104 (missing from proc_root) does NOT get a fresh claim or Live status.
    std::fs::remove_dir_all(proc_root.join(self_pid.to_string())).unwrap();
    let (pairs_enoent, _) = sync_claims_db(&conn, &proc_root, &dirs, "test-node").unwrap();
    assert!(!pairs_enoent.iter().any(|(c, _)| c.id == id_d));
    assert!(get_all_claims_for_id(&conn, id_d).unwrap().is_empty());

    // Cell 2e: 64-entry cap reached with only non-numeric entries + self-ENOENT ->
    // Inconclusive -> Transient/Uncertain (not Unsupported/Live).
    let capped_proc_root = tmp.path().join("capped-proc");
    std::fs::create_dir_all(&capped_proc_root).unwrap();
    for i in 0..64 {
        std::fs::write(capped_proc_root.join(format!("non_pid_{i}")), b"").unwrap();
    }
    let (pairs_capped, _) = sync_claims_db(&conn, &capped_proc_root, &dirs, "test-node").unwrap();
    assert!(
        pairs_capped.is_empty(),
        "capped non-numeric proc_root must be Inconclusive/Transient, not Unsupported/Live"
    );
    assert!(get_all_claims_for_id(&conn, id_d).unwrap().is_empty());
    let _ = orig_self_stat;
}
