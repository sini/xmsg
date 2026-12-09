//! Activity owner binding through the real resolver, against the session file Claude Code
//! writes (`startedAt` in epoch milliseconds, `procStart` the process start token) and the
//! owner a codex hook is admitted under.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use tempfile::TempDir;
use tokio::time::Instant;

use xmsg::activity::hook::normalize_hook_payload;
use xmsg::activity::model::{
    ActivityFrame, ActivityHarness, ActivityState, BackgroundPresence, OwnerProof,
};
use xmsg::activity::reducer::{ActivityEngine, BindingOutcome, OwnerResolver, ProofFlags};
use xmsg::activity::DbOwnerResolver;

const SESSION: &str = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn live_start(pid: u32) -> String {
    xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), pid).unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A session file in Claude Code's own shape.
fn write_claude_session(dir: &Path, pid: u32, proc_start: &str) {
    let started_ms = now_ms();
    let body = serde_json::json!({
        "pid": pid,
        "sessionId": SESSION,
        "name": "binding-probe",
        "cwd": "/synthetic/cwd",
        "status": "idle",
        "kind": "interactive",
        "entrypoint": "cli",
        "version": "2.1.0",
        "startedAt": started_ms,
        "updatedAt": started_ms,
        "procStart": proc_start,
        "messagingSocketPath": format!("/synthetic/claude/{pid}.sock"),
    });
    std::fs::write(dir.join(format!("{pid}.json")), body.to_string()).unwrap();
}

fn setup_db() -> (TempDir, Connection) {
    let dir = TempDir::new().unwrap();
    let conn = Connection::open(dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    (dir, conn)
}

fn ingest_state(
    conn: &mut Connection,
    resolver: &dyn OwnerResolver,
    frame: &ActivityFrame,
    address: &str,
) -> Option<ActivityState> {
    let t0 = Instant::now();
    let (mut engine, _, _) =
        ActivityEngine::load_or_init(conn, true, ProofFlags::default(), resolver, 1000, t0)
            .unwrap();
    let transition = engine.ingest(conn, frame, resolver, 1001, t0).unwrap();
    assert_eq!(
        transition.as_ref().map(|t| t.descriptor.state),
        engine.descriptor_for(address).map(|d| d.state),
        "the transition and the exported descriptor disagree"
    );
    transition.map(|t| t.descriptor.state)
}

#[test]
fn claude_frame_binds_against_a_claude_format_session_file() {
    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let claude = Kill(Command::new("sleep").arg("120").spawn().unwrap());
    let pid = claude.0.id();
    let start = live_start(pid);
    write_claude_session(&sessions, pid, &start);
    let owner = OwnerProof {
        pid,
        started_at: start.parse().unwrap(),
    };
    let frame = normalize_hook_payload(
        ActivityHarness::Claude,
        format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#).as_bytes(),
        false,
        Some(owner),
    )
    .unwrap();
    let resolver = DbOwnerResolver {
        sessions_dirs: vec![sessions],
    };
    let (_db, mut conn) = setup_db();
    assert!(
        matches!(resolver.resolve(&conn, &frame), BindingOutcome::Verified { ref address, .. } if address == SESSION),
        "a Claude-format session file must bind its live owner"
    );
    assert_eq!(
        ingest_state(&mut conn, &resolver, &frame, SESSION),
        Some(ActivityState::Working),
        "a bound UserPromptSubmit must record working"
    );
}

#[test]
fn claude_hook_owner_is_the_session_ancestor_past_a_non_exec_shell() {
    let tmp = TempDir::new().unwrap();
    let sessions = tmp.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    // This test process stands in for Claude Code; the hook runs under a shell that stays.
    let me = std::process::id();
    write_claude_session(&sessions, me, &live_start(me));
    let sock = tmp.path().join("agent.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut hook = Kill(
        Command::new("sh")
            .arg("-c")
            .arg(r#""$0" activity hook claude --sock "$1"; true"#)
            .arg(env!("CARGO_BIN_EXE_xmsg"))
            .arg(&sock)
            .env("XMSG_SESSIONS_DIRS", &sessions)
            .env("HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    hook.0
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!(r#"{{"hook_event_name":"UserPromptSubmit","session_id":"{SESSION}"}}"#)
                .as_bytes(),
        )
        .unwrap();
    let deadline = StdInstant::now() + Duration::from_secs(20);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(StdInstant::now() < deadline, "the hook sent no frame");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    // Darwin refuses setsockopt (EINVAL) once the hook has exited and closed its end, so the
    // read is bounded by polling a non-blocking stream rather than by SO_RCVTIMEO.
    stream.set_nonblocking(true).unwrap();
    let deadline = StdInstant::now() + Duration::from_secs(10);
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    while !line.ends_with(b"\n") {
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    StdInstant::now() < deadline,
                    "the hook sent no complete frame"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("read: {e}"),
        }
    }
    let frame: ActivityFrame = serde_json::from_slice(&line).unwrap();
    let owner = frame.owner.expect("the hook sent no owner");
    assert_eq!(
        owner.pid, me,
        "the hook's owner must be the Claude session process, not the intermediate shell"
    );
    let resolver = DbOwnerResolver {
        sessions_dirs: vec![sessions],
    };
    let (_db, conn) = setup_db();
    assert!(
        matches!(
            resolver.resolve(&conn, &frame),
            BindingOutcome::Verified { .. }
        ),
        "the hook's own frame must bind"
    );
}

#[test]
fn codex_hook_frame_binds_to_the_trusted_owner() {
    let codex = Kill(Command::new("sleep").arg("120").spawn().unwrap());
    let pid = codex.0.id();
    let start = live_start(pid);
    let (_db, mut conn) = setup_db();
    conn.execute(
        "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at,active,revoked)
         VALUES(?1,'/synthetic/codex',?2,?3,1,'codex-probe',1,1,0)",
        rusqlite::params![SESSION, pid, start],
    )
    .unwrap();
    let frame = xmsg::agent::codex_activity_frame(
        "UserPromptSubmit",
        SESSION,
        &(pid, start),
        BackgroundPresence::None,
    )
    .unwrap();
    let resolver = DbOwnerResolver {
        sessions_dirs: Vec::new(),
    };
    assert!(
        matches!(resolver.resolve(&conn, &frame), BindingOutcome::Verified { ref address, .. } if address == SESSION),
        "a codex frame must carry its root owner's real start time"
    );
    assert_eq!(
        ingest_state(&mut conn, &resolver, &frame, SESSION),
        Some(ActivityState::Working)
    );
    assert!(xmsg::agent::codex_activity_frame(
        "Unmapped",
        SESSION,
        &(pid, String::new()),
        BackgroundPresence::None
    )
    .is_none());
}
