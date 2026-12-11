//! Acceptance cells for session control. Every process signalled here is a scratch child this
//! test spawned; no real session is ever a target.

use super::*;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command};

const NODE: &str = "node-a";
const KEY: &str = "11111111-1111-4111-8111-111111111111";

struct Fx {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
}

impl Fx {
    fn new() -> Self {
        Self::with_proc_root(PathBuf::from(crate::process::LIVE_PROC_ROOT))
    }

    fn with_proc_root(proc_root: PathBuf) -> Self {
        // Short, so the fake app-server socket fits macOS's 104-byte sun_path.
        let dir = tempfile::Builder::new()
            .prefix("sc")
            .tempdir_in("/tmp")
            .unwrap();
        let sessions = dir.path().join("sessions");
        let presence = dir.path().join("presence");
        std::fs::create_dir_all(&sessions).unwrap();
        std::fs::create_dir_all(&presence).unwrap();
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&connection).unwrap();
        let agy_config = crate::agy::AgyConfig {
            presence_dir: presence,
            proc_locks_path: dir.path().join("locks"),
            proc_root,
            ..Default::default()
        };
        let state = Arc::new(AppState {
            sessions_dirs: vec![sessions],
            agy_config,
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: NODE.into(),
            max_body: 65536,
            max_attachment_bytes: 65536,
            request_counter: std::sync::atomic::AtomicU64::new(1),
            db: Arc::new(Mutex::new(connection)),
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: Duration::from_secs(60),
            idempotency_ttl: Duration::from_secs(60),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        });
        Self { dir, state }
    }

    fn ctx(&self, seams: Seams) -> Context {
        Context {
            state: self.state.clone(),
            seams,
        }
    }

    fn register_claude(&self, pid: u32, proc_start: &str) {
        let entry = json!({
            "pid": pid, "sessionId": KEY, "cwd": "/tmp", "status": "idle", "kind": "interactive",
            "startedAt": 1, "updatedAt": 1, "procStart": proc_start,
            "messagingSocketPath": self.dir.path().join("claude.sock"),
        });
        std::fs::write(
            self.state.sessions_dirs[0].join(format!("{pid}.json")),
            entry.to_string(),
        )
        .unwrap();
    }

    fn register_codex(&self, pid: u32, start: &str, generation: i64, home: &Path) {
        let db = self.state.db.lock().unwrap();
        db.execute(
            "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at)
             VALUES(?1,?2,?3,?4,?5,'codex',1)",
            params![KEY, home.to_string_lossy(), pid, start, generation],
        )
        .unwrap();
    }

    fn rows(&self) -> i64 {
        let db = self.state.db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM session_control", [], |r| r.get(0))
            .unwrap()
    }

    fn row(&self, request_id: &str) -> (String, Option<String>) {
        let db = self.state.db.lock().unwrap();
        db.query_row(
            "SELECT state, final_state FROM session_control WHERE request_id=?1",
            params![request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }

    async fn wait_final(&self, request_id: &str) -> (String, Option<String>) {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let row = self.row(request_id);
            if row.0 != "escalating" || Instant::now() > until {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn spawn(script: &str) -> Child {
    let child = Command::new("sh").arg("-c").arg(script).spawn().unwrap();
    // Let the shell install its traps before anything signals it.
    std::thread::sleep(Duration::from_millis(200));
    child
}

/// A child that counts every SIGTERM in `file` and keeps running.
fn term_counter(file: &Path) -> Child {
    spawn(&format!(
        "trap 'echo t >> {}' TERM; while :; do sleep 0.05; done",
        file.display()
    ))
}

fn terms(file: &Path) -> usize {
    std::thread::sleep(Duration::from_millis(300));
    std::fs::read_to_string(file)
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

fn start_of(pid: u32) -> String {
    crate::process::starttime(Path::new(crate::process::LIVE_PROC_ROOT), pid).unwrap()
}

fn alive(pid: u32) -> bool {
    crate::process::starttime(Path::new(crate::process::LIVE_PROC_ROOT), pid).is_ok()
}

/// The signal that ended `child`, reaping it.
fn ended_by(child: &mut Child) -> Option<i32> {
    child.wait().unwrap().signal()
}

fn request(verb: &str, harness: &str, incarnation: u64, revision: Option<u64>, id: &str) -> String {
    let mut target =
        json!({"address": format!("{KEY}@{NODE}"), "harness": harness, "incarnation": incarnation});
    if let Some(revision) = revision {
        target["revision"] = json!(revision);
    }
    json!({"version": 1, "request_id": id, "verb": verb, "target": target, "args": {}}).to_string()
}

fn stop_claude(incarnation: u64, id: &str) -> String {
    request("session_stop", "claude", incarnation, None, id)
}

fn caller() -> Caller {
    Caller {
        entry: "local",
        caller: "local:test".into(),
        actor: "owner".into(),
    }
}

fn code(receipt: &Value) -> &str {
    receipt["code"].as_str().unwrap_or("")
}

#[cfg(target_os = "linux")]
fn fallback() -> Seams {
    Seams {
        pidfd_errno: Some(libc::ENOSYS),
        ..Seams::default()
    }
}

#[cfg(not(target_os = "linux"))]
fn fallback() -> Seams {
    Seams::default()
}

// X1: a registration that does not match the live process, or a missing one, is target_changed
// and nothing is signalled.
#[tokio::test]
async fn x1_resolve_refuses_a_mismatched_or_missing_registration() {
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    let real: u64 = start.parse().unwrap();

    let missing = run(
        &fx.ctx(Seams::default()),
        &stop_claude(real, "x1-missing"),
        &caller(),
    )
    .await;
    assert_eq!(code(&missing), "target_changed", "{missing}");

    fx.register_claude(pid, &start);
    let receipt = run(
        &fx.ctx(Seams::default()),
        &stop_claude(real + 1, "x1-claude"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    assert!(alive(pid), "the claude child was signalled");

    let agy = crate::agy::AgySessionInfo::new(KEY.into(), pid, "123".into(), None);
    fx.state.agy_store.write().unwrap().insert(KEY.into(), agy);
    let receipt = run(
        &fx.ctx(Seams::default()),
        &request("session_stop", "agy", real, None, "x1-agy-start"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    let agy = crate::agy::AgySessionInfo::new(KEY.into(), pid, start.clone(), None);
    fx.state.agy_store.write().unwrap().insert(KEY.into(), agy);
    let receipt = run(
        &fx.ctx(Seams::default()),
        &request("session_stop", "agy", real, None, "x1-agy-lock"),
        &caller(),
    )
    .await;
    assert_eq!(
        code(&receipt),
        "target_changed",
        "no presence lock is held: {receipt}"
    );

    let home = fx.dir.path().join("codex-home");
    fx.register_codex(pid, &start, 5, &home);
    let seams = Seams {
        codex_lease: Some(true),
        ..Seams::default()
    };
    fx.state.db.lock().unwrap().execute(
        "INSERT INTO session_activity(address,harness,incarnation,revision,state,open_correlations,changed_at,fresh_at)
         VALUES(?1,'codex',6,3,'working','[]',1,1)",
        params![KEY],
    ).unwrap();
    let receipt = run(
        &fx.ctx(seams),
        &request("session_interrupt", "codex", 6, Some(3), "x1-codex"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    assert!(alive(pid), "a refused request signalled the child");
    child.kill().unwrap();
    child.wait().unwrap();
}

// X2: the start compare after pidfd_open carries the safety; an fdinfo that cannot pin (no
// file, or no Pid: line) does not refuse a stop the compare proves.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn x2_pidfd_start_compare_carries_the_safety() {
    // The pid was reused between resolve and pidfd_open: the registration says S', the live
    // process started at S.
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    fx.register_claude(pid, "1");
    let seams = Seams {
        resolve_start: Some("1".into()),
        ..Seams::default()
    };
    let receipt = run(&fx.ctx(seams), &stop_claude(1, "x2-reused"), &caller()).await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    assert!(alive(pid), "the reused pid was signalled");
    child.kill().unwrap();
    child.wait().unwrap();

    let empty = tempfile::NamedTempFile::new().unwrap();
    let arms = [
        ("x2-matching", None),
        (
            "x2-unreadable",
            Some(PathBuf::from("/nonexistent/fdinfo/7")),
        ),
        ("x2-no-pid-line", Some(empty.path().to_path_buf())),
    ];
    for (id, fdinfo) in arms {
        let fx = Fx::new();
        let mut child = spawn("exec sleep 600");
        let pid = child.id();
        let start = start_of(pid);
        fx.register_claude(pid, &start);
        let seams = Seams {
            fdinfo,
            ..Seams::default()
        };
        let receipt = run(
            &fx.ctx(seams),
            &stop_claude(start.parse().unwrap(), id),
            &caller(),
        )
        .await;
        assert_eq!(receipt["effect"], "done", "{id}: {receipt}");
        assert_eq!(receipt["exited"], true, "{id}: {receipt}");
        assert_eq!(receipt["signal"], "term", "{id}: {receipt}");
        assert_eq!(ended_by(&mut child), Some(libc::SIGTERM), "{id}");
    }
}

async fn x3_arms(seams: Seams, label: &str) {
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    fx.register_claude(pid, &start);
    let receipt = run(
        &fx.ctx(seams.clone()),
        &stop_claude(start.parse().unwrap(), "x3-exits"),
        &caller(),
    )
    .await;
    assert_eq!(
        (receipt["exited"].clone(), receipt["signal"].clone()),
        (json!(true), json!("term")),
        "{label}: {receipt}"
    );
    assert_eq!(
        ended_by(&mut child),
        Some(libc::SIGTERM),
        "{label}: an exiting child got KILL"
    );

    let fx = Fx::new();
    let mut child = spawn("trap '' TERM; exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    fx.register_claude(pid, &start);
    let seams = Seams {
        grace: Some(Duration::from_secs(1)),
        ..seams
    };
    let began = Instant::now();
    let receipt = run(
        &fx.ctx(seams),
        &stop_claude(start.parse().unwrap(), "x3-ignores"),
        &caller(),
    )
    .await;
    assert!(
        began.elapsed() < WINDOW + Duration::from_secs(1),
        "{label}: answered late"
    );
    assert_eq!(receipt["exited"], false, "{label}: {receipt}");
    assert_eq!(receipt["escalation"], "pending", "{label}: {receipt}");
    assert_eq!(receipt["force_after_s"], 1, "{label}: {receipt}");
    let (state, final_state) = fx.wait_final("x3-ignores").await;
    assert_eq!(
        (state.as_str(), final_state.as_deref()),
        ("final", Some("exited_kill")),
        "{label}"
    );
    assert_eq!(ended_by(&mut child), Some(libc::SIGKILL), "{label}");
}

// X3: TERM, a 3 s answer, and SIGKILL after the grace for a child that ignores TERM.
#[tokio::test]
async fn x3_escalation_kills_a_term_ignoring_child_after_the_grace() {
    x3_arms(Seams::default(), "native").await;
}

// X4: the kill(2) fallback: the same outcomes, no KILL after the start changed, and an
// unreaped exited child (a zombie) reads as exited.
#[tokio::test]
async fn x4_fallback_rechecks_the_exact_token_and_sees_a_zombie_as_exited() {
    x3_arms(fallback(), "fallback").await;

    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    fx.register_claude(pid, "1");
    let seams = Seams {
        resolve_start: Some("1".into()),
        ..fallback()
    };
    let receipt = run(&fx.ctx(seams), &stop_claude(1, "x4-reused"), &caller()).await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    assert!(alive(pid));
    child.kill().unwrap();
    child.wait().unwrap();

    let fx = Fx::new();
    let mut child = spawn("trap '' TERM; exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    fx.register_claude(pid, &start);
    let seams = Seams {
        grace: Some(Duration::from_secs(1)),
        pre_kill_start: Some("changed".into()),
        ..fallback()
    };
    let receipt = run(
        &fx.ctx(seams),
        &stop_claude(start.parse().unwrap(), "x4-changed"),
        &caller(),
    )
    .await;
    assert_eq!(receipt["escalation"], "pending", "{receipt}");
    let (_, final_state) = fx.wait_final("x4-changed").await;
    assert_eq!(final_state.as_deref(), Some("exited_term"));
    assert!(alive(pid), "KILL was sent after the start changed");
    child.kill().unwrap();
    child.wait().unwrap();

    // Not reaped until the end: the exited child stays a zombie throughout.
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    fx.register_claude(pid, &start);
    let receipt = run(
        &fx.ctx(fallback()),
        &stop_claude(start.parse().unwrap(), "x4-zombie"),
        &caller(),
    )
    .await;
    assert_eq!(
        (receipt["exited"].clone(), receipt["signal"].clone()),
        (json!(true), json!("term")),
        "{receipt}"
    );
    assert_eq!(
        ended_by(&mut child),
        Some(libc::SIGTERM),
        "the zombie got KILL"
    );
}

fn write_fake_proc(root: &Path, pid: u32, start: &str, uid: u32) {
    let dir = root.join(pid.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let tail: Vec<String> = (0..17).map(|i| i.to_string()).collect();
    std::fs::write(
        dir.join("stat"),
        format!("{pid} (claude) S 1 {} {start} 0 0", tail.join(" ")),
    )
    .unwrap();
    std::fs::write(
        dir.join("status"),
        format!("Name:\tclaude\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    // Read back through the same reader resolve uses, so a fixture typo fails here.
    assert_eq!(crate::process::starttime(root, pid).unwrap(), start);
}

// X5: pid 1, the daemon itself and another user's process are never signalled; Codex has no stop.
#[tokio::test]
async fn x5_guards_refuse_before_any_signal() {
    let fx = Fx::new();
    let init_start = start_of(1);
    fx.register_claude(1, &init_start);
    let receipt = run(
        &fx.ctx(Seams::default()),
        &stop_claude(init_start.parse().unwrap(), "x5-init"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "bad_target", "{receipt}");

    let fx = Fx::new();
    let me = std::process::id();
    let my_start = start_of(me);
    fx.register_claude(me, &my_start);
    let receipt = run(
        &fx.ctx(Seams::default()),
        &stop_claude(my_start.parse().unwrap(), "x5-self"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "bad_target", "{receipt}");

    let proc_root = tempfile::tempdir().unwrap();
    // SAFETY: geteuid has no preconditions.
    let foreign = unsafe { libc::geteuid() } + 1;
    write_fake_proc(proc_root.path(), 4_000_000, "777", foreign);
    let fx = Fx::with_proc_root(proc_root.path().to_path_buf());
    fx.register_claude(4_000_000, "777");
    let receipt = run(
        &fx.ctx(Seams::default()),
        &stop_claude(777, "x5-foreign"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "foreign_uid", "{receipt}");

    let fx = Fx::new();
    let mut owner = spawn("exec sleep 600");
    let pid = owner.id();
    let start = start_of(pid);
    fx.register_codex(pid, &start, 1, &fx.dir.path().join("codex-home"));
    let seams = Seams {
        codex_lease: Some(true),
        ..Seams::default()
    };
    let receipt = run(
        &fx.ctx(seams),
        &request("session_stop", "codex", 1, None, "x5-codex"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "not_supported", "{receipt}");
    assert_eq!(receipt["detail"], "shared_app_server", "{receipt}");
    assert!(alive(pid), "the codex owner was signalled");
    owner.kill().unwrap();
    owner.wait().unwrap();
}

// X6: the closed pairings: bad_request, no effect and no audit row.
#[tokio::test]
async fn x6_pairings_are_closed() {
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    let real: u64 = start.parse().unwrap();
    fx.register_claude(pid, &start);
    let mut with_args: Value = serde_json::from_str(&stop_claude(real, "x6-args")).unwrap();
    with_args["args"] = json!({"force": true});
    let mut with_deadline: Value = serde_json::from_str(&stop_claude(real, "x6-deadline")).unwrap();
    with_deadline["deadline"] = json!(1);
    for (label, body) in [
        (
            "interrupt+claude",
            request("session_interrupt", "claude", real, Some(1), "x6-1"),
        ),
        (
            "interrupt+agy",
            request("session_interrupt", "agy", real, Some(1), "x6-2"),
        ),
        (
            "interrupt without revision",
            request("session_interrupt", "codex", 1, None, "x6-3"),
        ),
        (
            "stop with revision",
            request("session_stop", "claude", real, Some(1), "x6-4"),
        ),
        ("non-empty args", with_args.to_string()),
        ("deadline", with_deadline.to_string()),
    ] {
        let receipt = run(&fx.ctx(Seams::default()), &body, &caller()).await;
        assert_eq!(code(&receipt), "bad_request", "{label}: {receipt}");
    }
    assert_eq!(fx.rows(), 0, "a refused pairing wrote an audit intent");
    assert!(alive(pid));
    child.kill().unwrap();
    child.wait().unwrap();
}

// X8: one request id acts once.
#[tokio::test]
async fn x8_replay_never_acts_twice() {
    let fx = Fx::new();
    let count = fx.dir.path().join("terms");
    let mut child = term_counter(&count);
    let pid = child.id();
    let start = start_of(pid);
    let real: u64 = start.parse().unwrap();
    fx.register_claude(pid, &start);
    let seams = Seams {
        grace: Some(Duration::from_secs(600)),
        ..Seams::default()
    };
    let body = stop_claude(real, "x8-once");
    let first = run(&fx.ctx(seams.clone()), &body, &caller()).await;
    assert_eq!(first["escalation"], "pending", "{first}");
    let second = run(&fx.ctx(seams.clone()), &body, &caller()).await;
    assert_eq!(second["replayed"], true, "{second}");
    assert_eq!(second["escalation"], "pending", "{second}");
    assert_eq!(terms(&count), 1, "a replay signalled again");

    let other = run(
        &fx.ctx(seams.clone()),
        &stop_claude(real + 1, "x8-once"),
        &caller(),
    )
    .await;
    assert_eq!(code(&other), "request_conflict", "{other}");

    let left = stop_claude(real, "x8-intent");
    fx.state.db.lock().unwrap().execute(
        "INSERT INTO session_control(request_id,at,entry,caller,actor,verb,address,harness,incarnation,body_digest,state,effect)
         VALUES('x8-intent',1,'local','c','a','session_stop','a','claude',1,?1,'intent','unknown')",
        params![hex::encode(Sha256::digest(left.as_bytes()))],
    ).unwrap();
    let crashed = run(&fx.ctx(seams), &left, &caller()).await;
    assert_eq!(crashed["effect"], "unknown", "{crashed}");
    assert_eq!(terms(&count), 1, "an intent row was redriven");
    child.kill().unwrap();
    child.wait().unwrap();
}

// X9: the intent row is committed before the signal, and no signal without it.
#[tokio::test]
async fn x9_intent_precedes_the_signal() {
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    fx.register_claude(pid, &start);
    let seams = Seams {
        crash_after_signal: true,
        ..Seams::default()
    };
    run(
        &fx.ctx(seams),
        &stop_claude(start.parse().unwrap(), "x9-crash"),
        &caller(),
    )
    .await;
    assert_eq!(ended_by(&mut child), Some(libc::SIGTERM));
    assert_eq!(fx.rows(), 1, "the signal was sent with no audit row");
    assert_eq!(fx.row("x9-crash").0, "intent");

    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    fx.register_claude(pid, &start);
    let seams = Seams {
        fail_intent: true,
        ..Seams::default()
    };
    let receipt = run(
        &fx.ctx(seams),
        &stop_claude(start.parse().unwrap(), "x9-audit"),
        &caller(),
    )
    .await;
    assert_eq!(code(&receipt), "audit_unavailable", "{receipt}");
    assert!(alive(pid));
    child.kill().unwrap();
    child.wait().unwrap();
}

// X11: a daemon restart abandons an escalation and sends nothing.
#[tokio::test]
async fn x11_restart_abandons_escalation_without_a_signal() {
    let fx = Fx::new();
    let mut child = spawn("exec sleep 600");
    let pid = child.id();
    let start = start_of(pid);
    {
        let db = fx.state.db.lock().unwrap();
        db.execute(
            "INSERT INTO session_control(request_id,at,entry,caller,actor,verb,address,harness,incarnation,pid,start,body_digest,state,effect)
             VALUES('x11',1,'local','c','a','session_stop','a','claude',1,?1,?2,'d','escalating','done')",
            params![pid, start],
        ).unwrap();
        assert_eq!(recover(&db).unwrap(), 1);
    }
    assert_eq!(fx.row("x11").0, "abandoned");
    std::thread::sleep(Duration::from_millis(300));
    assert!(alive(pid), "restart recovery signalled the process");
    child.kill().unwrap();
    child.wait().unwrap();
}

// X12 (gate D1): a second Stop while the first escalates joins it and sends no second TERM.
#[tokio::test]
async fn x12_second_stop_joins_the_pending_escalation() {
    let fx = Fx::new();
    let count = fx.dir.path().join("terms");
    let mut child = term_counter(&count);
    let pid = child.id();
    let start = start_of(pid);
    let real: u64 = start.parse().unwrap();
    fx.register_claude(pid, &start);
    let seams = Seams {
        grace: Some(Duration::from_secs(600)),
        ..Seams::default()
    };
    let first = run(
        &fx.ctx(seams.clone()),
        &stop_claude(real, "x12-a"),
        &caller(),
    )
    .await;
    assert_eq!(first["escalation"], "pending", "{first}");
    let second = run(&fx.ctx(seams), &stop_claude(real, "x12-b"), &caller()).await;
    assert_eq!(second["joined"], "x12-a", "{second}");
    assert_eq!(second["escalation"], "pending", "{second}");
    assert_eq!(terms(&count), 1, "the second Stop sent another TERM");
    child.kill().unwrap();
    child.wait().unwrap();
}

// X10: the route is unix-socket only, and only for a positively identified non-plugin caller.
#[tokio::test]
async fn x10_route_authority() {
    use tower::ServiceExt;
    let fx = Fx::new();
    let post =
        |cred: Option<crate::process::PeerCred>| {
            let mut request = axum::http::Request::post("/v1/session-control")
                .body(axum::body::Body::from("{}"))
                .unwrap();
            if let Some(cred) = cred {
                request.extensions_mut().insert(axum::extract::ConnectInfo(
                    crate::http::HttpPeer { peer: Some(cred) },
                ));
            }
            request
        };
    let answer = |response: axum::response::Response| async move {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    let tcp = crate::http::build_router(fx.state.clone())
        .oneshot(post(None))
        .await
        .unwrap();
    assert_eq!(tcp.status(), axum::http::StatusCode::NOT_FOUND);

    let unix = || crate::http::build_unix_router(fx.state.clone());
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let me = std::process::id();
    let (status, body) = answer(
        unix()
            .oneshot(post(Some(crate::process::PeerCred::unpinned(euid, me))))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "positive control: {body}"
    );
    assert!(body.contains("bad_request"), "{body}");

    let (status, body) = answer(
        unix()
            .oneshot(post(Some(crate::process::PeerCred::unpinned(euid + 1, me))))
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "a foreign uid was admitted: {body}"
    );

    let (status, body) = answer(
        unix()
            .oneshot(post(Some(crate::process::PeerCred::unpinned(
                euid, 4_000_000,
            ))))
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "an unreadable caller start was admitted: {body}"
    );

    fx.state
        .db
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO plugin_procs(conn,pid,starttime) VALUES('plugin-1',?1,?2)",
            params![me, start_of(me)],
        )
        .unwrap();
    let (status, body) = answer(
        unix()
            .oneshot(post(Some(crate::process::PeerCred::unpinned(euid, me))))
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(
        status,
        axum::http::StatusCode::OK,
        "a plugin process was admitted: {body}"
    );
}

// --- X7: the Codex interrupt against a fake app-server ------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Reply {
    Result,
    Error,
    Close,
}

struct FakeServer {
    frames: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn codex_home(root: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let home = root.join("codex-home");
    let ctrl = home.join("app-server-control");
    std::fs::create_dir_all(&ctrl).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ctrl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = ctrl.join("app-server-control.sock");
    (std::fs::canonicalize(&home).unwrap(), sock)
}

async fn read_frame(stream: &mut tokio::net::UnixStream) -> Option<Value> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.ok()?;
    let mut len = usize::from(header[1] & 0x7f);
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = usize::from(u16::from_be_bytes(ext));
    }
    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask).await.ok()?;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    serde_json::from_slice(&payload).ok()
}

async fn write_frame(stream: &mut tokio::net::UnixStream, value: &Value) {
    use tokio::io::AsyncWriteExt;
    let payload = value.to_string().into_bytes();
    let mut frame = vec![0x81];
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await.unwrap();
}

fn fake_app_server(sock: &Path, turn: Value, reply: Reply) -> FakeServer {
    use std::os::unix::fs::PermissionsExt;
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let seen = frames.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read_exact(&mut byte).await.is_err() {
                    break;
                }
                head.push(byte[0]);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await;
            while let Some(frame) = read_frame(&mut stream).await {
                seen.lock().unwrap().push(frame.clone());
                let id = frame["id"].clone();
                let answer = match frame["method"].as_str() {
                    Some("initialize") => {
                        json!({"id": id, "result": {"userAgent": "fake/0.174.0"}})
                    }
                    Some("thread/loaded/list") => json!({"id": id, "result": {"data": [KEY]}}),
                    Some("thread/turns/list") => {
                        json!({"id": id, "result": {"data": [turn.clone()]}})
                    }
                    Some("turn/interrupt") => match reply {
                        Reply::Result => json!({"id": id, "result": {}}),
                        Reply::Error => {
                            json!({"id": id, "error": {"code": -32600, "message": "no active turn to interrupt"}})
                        }
                        Reply::Close => return,
                    },
                    _ => continue,
                };
                write_frame(&mut stream, &answer).await;
            }
        }
    });
    FakeServer { frames, task }
}

fn interrupts(server: &FakeServer) -> Vec<Value> {
    server
        .frames
        .lock()
        .unwrap()
        .iter()
        .filter(|frame| frame["method"] == "turn/interrupt")
        .cloned()
        .collect()
}

/// A Codex root whose owner app-server is this test process, bound at revision 3, changed at
/// `changed_at`.
fn codex_fixture(changed_at: i64) -> (Fx, PathBuf) {
    let fx = Fx::new();
    let (home, sock) = codex_home(fx.dir.path());
    let me = std::process::id();
    fx.register_codex(me, &start_of(me), 7, &home);
    fx.state.db.lock().unwrap().execute(
        "INSERT INTO session_activity(address,harness,incarnation,revision,state,open_correlations,changed_at,fresh_at)
         VALUES(?1,'codex',7,3,'working','[]',?2,?2)",
        params![KEY, changed_at],
    ).unwrap();
    (fx, sock)
}

fn lease() -> Seams {
    Seams {
        codex_lease: Some(true),
        ..Seams::default()
    }
}

#[tokio::test]
async fn x7_interrupt_binds_the_exact_turn() {
    let changed_at = 1_800_000_000;
    let turn = |started: i64, status: &str| json!({"id": "turn-T", "status": status, "startedAt": started, "items": []});
    let interrupt =
        |revision, id: &str| request("session_interrupt", "codex", 7, Some(revision), id);

    let (fx, sock) = codex_fixture(changed_at);
    let server = fake_app_server(&sock, turn(changed_at, "inProgress"), Reply::Result);
    let receipt = run(&fx.ctx(lease()), &interrupt(3, "x7-done"), &caller()).await;
    assert_eq!(receipt["effect"], "done", "{receipt}");
    assert_eq!(receipt["turn_id"], "turn-T", "{receipt}");
    let sent = interrupts(&server);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        sent[0]["params"],
        json!({"threadId": KEY, "turnId": "turn-T"})
    );

    let (fx, sock) = codex_fixture(changed_at);
    let server = fake_app_server(&sock, turn(changed_at, "inProgress"), Reply::Result);
    let receipt = run(&fx.ctx(lease()), &interrupt(4, "x7-revision"), &caller()).await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    assert!(interrupts(&server).is_empty());

    let (fx, sock) = codex_fixture(changed_at);
    let server = fake_app_server(&sock, turn(changed_at + 5, "inProgress"), Reply::Result);
    let receipt = run(&fx.ctx(lease()), &interrupt(3, "x7-later-turn"), &caller()).await;
    assert_eq!(code(&receipt), "target_changed", "{receipt}");
    assert!(
        interrupts(&server).is_empty(),
        "a turn started after the bound transition was interrupted"
    );

    let (fx, sock) = codex_fixture(changed_at);
    let _server = fake_app_server(&sock, turn(changed_at, "completed"), Reply::Result);
    let receipt = run(&fx.ctx(lease()), &interrupt(3, "x7-idle"), &caller()).await;
    assert_eq!(code(&receipt), "no_active_turn", "{receipt}");

    let (fx, sock) = codex_fixture(changed_at);
    let _server = fake_app_server(&sock, turn(changed_at, "inProgress"), Reply::Error);
    let receipt = run(&fx.ctx(lease()), &interrupt(3, "x7-error"), &caller()).await;
    assert_eq!(
        (receipt["effect"].as_str(), code(&receipt)),
        (Some("none"), "upstream_refused"),
        "{receipt}"
    );

    let (fx, sock) = codex_fixture(changed_at);
    let _server = fake_app_server(&sock, turn(changed_at, "inProgress"), Reply::Close);
    let receipt = run(&fx.ctx(lease()), &interrupt(3, "x7-close"), &caller()).await;
    assert_eq!(receipt["effect"], "unknown", "{receipt}");
}

// --- R1: the node forwarder's session verbs ----------------------------------------------

fn forward_body(request: &str, class: &str, requested_at: Option<i64>) -> Vec<u8> {
    let mut body = json!({
        "actor": {"iss": "https://issuer.fixture", "sub": "subject-1", "class": class, "grant": "owner"},
        "call": {"request": serde_json::from_str::<Value>(request).unwrap()},
    });
    if let Some(at) = requested_at {
        body["requested_at"] = json!(at);
    }
    serde_json::to_vec(&body).unwrap()
}

fn peer(allow: &[&str], targets: Option<&[&str]>) -> crate::fed::PeerConfig {
    let mut config = json!({"allow": allow});
    if let Some(targets) = targets {
        config["targets"] = json!(targets);
    }
    serde_json::from_value(config).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1_forwarder_session_verbs() {
    use crate::executor_forward::{decode, permitted};
    let now = chrono::Utc::now().timestamp_millis();
    let stop = stop_claude(1, "r1-stop");
    let decoded = decode(&forward_body(&stop, "owner", Some(now))).expect("Inner-shaped request");
    assert_eq!(decoded.verb, "session_stop");
    let execute = peer(&["observe", "execute"], None);
    assert_eq!(permitted(&execute, &decoded), Ok(()));
    assert_eq!(
        permitted(&peer(&["observe", "executor_observe"], None), &decoded),
        Err("no_right")
    );
    let scoped = decode(&forward_body(&stop, "scoped_human", Some(now))).unwrap();
    assert_eq!(permitted(&execute, &scoped), Err("no_right"));
    assert_eq!(
        permitted(&peer(&["observe", "execute"], Some(&[KEY])), &decoded),
        Ok(())
    );
    assert_eq!(
        permitted(
            &peer(&["observe", "execute"], Some(&["another-key"])),
            &decoded
        ),
        Err("outside_targets")
    );

    let fx = Fx::new();
    install(&fx.state);
    crate::executor_forward::install(
        &fx.state.db,
        crate::executor_forward::Config {
            socket: fx.dir.path().join("executor.sock"),
            approval: None,
            read_retention_secs: crate::executor_forward::DEFAULT_READ_RETENTION_SECS,
            effect_retention_secs: crate::executor_forward::DEFAULT_EFFECT_RETENTION_SECS,
        },
    );
    let forward = |body: Vec<u8>, config: crate::fed::PeerConfig| {
        let db = fx.state.db.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let call = decode(&body).unwrap();
                crate::executor_forward::forward(
                    &db,
                    "collector",
                    &config,
                    &call,
                    std::time::Instant::now() + Duration::from_secs(5),
                    || true,
                )
                .body()
            })
            .await
            .unwrap()
        }
    };
    let ran = forward(forward_body(&stop, "owner", Some(now)), execute.clone()).await;
    assert_eq!(ran["forwarded"], true, "{ran}");
    assert_eq!(
        ran["reply"]["code"], "target_changed",
        "session_control ran: {ran}"
    );
    let other_node = stop.replace(&format!("@{NODE}"), "@node-b");
    let ran = forward(
        forward_body(&other_node, "owner", Some(now)),
        execute.clone(),
    )
    .await;
    assert_eq!(ran["reply"]["code"], "target_shape", "{ran}");
    for (label, body) in [
        ("missing requested_at", forward_body(&stop, "owner", None)),
        (
            "121 s old",
            forward_body(&stop, "owner", Some(now - 121_000)),
        ),
    ] {
        let refused = forward(body, execute.clone()).await;
        assert_eq!(refused["forwarded"], false, "{label}: {refused}");
    }
    let reasons: Vec<String> = {
        let db = fx.state.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT reason FROM executor_forward_audit WHERE phase='outcome' AND reason IS NOT NULL ORDER BY seq")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(reasons, ["missing_requested_at", "deadline_expired"]);
}
