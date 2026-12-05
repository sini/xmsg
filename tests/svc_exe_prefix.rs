//! A `--svc-exe PREFIX_*=PATH` entry admits registration of `PREFIX_<teammate id>` from that
//! executable only. It claims no other name, never overrides an exact entry, adopts no live
//! registration and keeps none past its connection.
#[path = "support/spawn.rs"]
mod spawn;
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWrite, BufReader};
use xmsg::http::AppState;
use xmsg::process::{self, PeerCred};
use xmsg::svc::{self, SvcRegisterRequest};

/// A canonical teammate id: 16 bytes of lowercase base32, last character with clear low bits.
const ID: &str = "6fmsnohqyhvyzchsfefczvlg7m";

fn state() -> Arc<AppState> {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (svc_notify_tx, _) = tokio::sync::broadcast::channel(16);
    Arc::new(AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        db: Arc::new(Mutex::new(conn)),
        sessions_dirs: vec![],
        max_body: 65536,
        node_name: "fixture".into(),
        request_counter: AtomicU64::new(0),
        notify_tx,
        agy_config: xmsg::agy::AgyConfig {
            trusted_agy_exes: vec![],
            presence_dir: PathBuf::new(),
            brain_dir: PathBuf::new(),
            proc_locks_path: PathBuf::from("/nonexistent/locks"),
            proc_root: PathBuf::from(process::LIVE_PROC_ROOT),
            agy_bin: "agy".into(),
            ..Default::default()
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: svc::new_svc_store(),
        svc_notify_tx,
        reply_ttl: Duration::from_secs(3600),
        idempotency_ttl: Duration::from_secs(3600),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
        fed_state: None,
    })
}

#[derive(Clone)]
struct RecordingWriter(Arc<Mutex<Vec<u8>>>);
impl AsyncWrite for RecordingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn this_exe() -> PathBuf {
    std::env::current_exe().unwrap()
}
fn trust(entries: &[(&str, PathBuf)]) -> HashMap<String, PathBuf> {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}
fn me() -> PeerCred {
    PeerCred::unpinned(unsafe { libc::geteuid() }, std::process::id())
}

/// Registers `name` on a connection the test holds open; returns the reply frames so far, the
/// task and the client end (drop it to close the connection).
async fn register(
    state: Arc<AppState>,
    trusted: HashMap<String, PathBuf>,
    peer: PeerCred,
    name: &str,
) -> (
    String,
    tokio::task::JoinHandle<bool>,
    tokio::io::DuplexStream,
) {
    let (read, connection) = tokio::io::duplex(64);
    let output = Arc::new(Mutex::new(Vec::new()));
    let captured = output.clone();
    let name = name.to_string();
    let task = tokio::spawn(async move {
        svc::handle_svc_connection_peer(
            BufReader::new(read),
            RecordingWriter(captured),
            state,
            &trusted,
            unsafe { libc::geteuid() },
            peer,
            SvcRegisterRequest {
                harness: None,
                name,
                cwd: None,
            },
            false,
            None,
        )
        .await
        .is_ok()
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while output.lock().unwrap().is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let frames = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    (frames, task, connection)
}

#[tokio::test]
async fn a_prefix_admits_a_teammate_name_from_the_pinned_executable() {
    let state = state();
    let name = format!("team_{ID}");
    let (frames, _task, _connection) =
        register(state.clone(), trust(&[("team_*", this_exe())]), me(), &name).await;
    assert!(frames.contains("\"status\":\"ok\""), "{frames}");
    assert!(state.svc_store.read().unwrap().contains_key(&name));
}

#[tokio::test]
async fn a_prefix_refuses_the_name_from_another_executable() {
    let state = state();
    let (frames, task, _connection) = register(
        state.clone(),
        trust(&[("team_*", PathBuf::from("/bin/sh"))]),
        me(),
        &format!("team_{ID}"),
    )
    .await;
    assert!(
        frames.contains("does not match trusted executable"),
        "{frames}"
    );
    assert!(!task.await.unwrap());
    assert!(state.svc_store.read().unwrap().is_empty());
}

#[tokio::test]
async fn a_prefix_claims_no_name_outside_its_teammate_ids() {
    let upper = ID.to_uppercase();
    let unrelated = [
        format!("other_{ID}"),
        format!("teamx{ID}"),
        format!("team_{}", &ID[..25]),
        format!("team_{ID}a"),
        format!("team_{upper}"),
        // Same length and alphabet, but the last character carries stray low bits.
        format!("team_{}n", &ID[..25]),
        format!("team_{}1", &ID[..25]),
        "team_".to_string(),
        "worker".to_string(),
    ];
    for name in unrelated {
        let state = state();
        let (frames, task, _connection) =
            register(state.clone(), trust(&[("team_*", this_exe())]), me(), &name).await;
        assert!(!frames.contains("\"status\":\"ok\""), "{name}: {frames}");
        assert!(!task.await.unwrap(), "{name} was registered");
        assert!(state.svc_store.read().unwrap().is_empty(), "{name}");
    }
}

#[tokio::test]
async fn no_prefix_but_team_is_ever_consulted() {
    let state = state();
    let (frames, task, _connection) = register(
        state.clone(),
        trust(&[("w_*", this_exe())]),
        me(),
        &format!("w_{ID}"),
    )
    .await;
    assert!(
        frames.contains("no trusted executable configured"),
        "a prefix other than team_* admitted a registration: {frames}"
    );
    assert!(!task.await.unwrap());
    assert!(state.svc_store.read().unwrap().is_empty());
}

/// `xmsg serve` with these `--svc-exe` keys: `None` once it is serving, else its exit code.
fn serve_with(key: &str) -> Option<i32> {
    let home = tempfile::tempdir().unwrap();
    let run = home.path().join("run");
    std::fs::create_dir(&run).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let register = run.join("register.sock");
    let mut child = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_RUNTIME_DIR", &run)
        .args(["serve", "--db-path"])
        .arg(home.path().join("bus.db"))
        .arg("--sessions-dir")
        .arg(home.path().join("sessions"))
        .arg("--http-sock")
        .arg(run.join("http.sock"))
        .arg("--register-sock")
        .arg(&register)
        .arg("--agent-sock")
        .arg(run.join("agent.sock"))
        .arg("--svc-exe")
        .arg(format!("{key}={}", this_exe().display()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(home.path().join("stderr")).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            eprintln!(
                "serve with {key} exited: {}",
                std::fs::read_to_string(home.path().join("stderr")).unwrap_or_default()
            );
            return Some(status.code().unwrap_or(-1));
        }
        if std::os::unix::net::UnixStream::connect(&register).is_ok() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        assert!(
            Instant::now() < deadline,
            "serve neither started nor exited"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn serve_refuses_any_prefix_but_team() {
    assert_eq!(
        serve_with("team_*"),
        None,
        "serve refused team_* (positive control)"
    );
    assert_eq!(
        serve_with("worker_*"),
        Some(2),
        "serve started with worker_*"
    );
}

#[tokio::test]
async fn an_exact_entry_is_never_widened_to_the_prefix() {
    let state = state();
    let name = format!("team_{ID}");
    let (frames, task, _connection) = register(
        state.clone(),
        trust(&[
            (name.as_str(), PathBuf::from("/bin/sh")),
            ("team_*", this_exe()),
        ]),
        me(),
        &name,
    )
    .await;
    assert!(
        frames.contains("does not match trusted executable"),
        "an exact entry that refused the executable fell back to the prefix: {frames}"
    );
    assert!(!task.await.unwrap());
    assert!(state.svc_store.read().unwrap().is_empty());
}

#[test]
fn svc_prefix_child_connect_helper() {
    let Some(socket) = std::env::var_os("XMSG_SVC_PREFIX_TEST_SOCKET") else {
        return;
    };
    let _stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    println!("READY");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).unwrap();
}

/// A second live process running the same executable: same trust, a different peer.
async fn another_live_peer() -> (std::process::Child, PeerCred, tempfile::TempDir) {
    let temp = tempfile::Builder::new()
        .prefix("svc-prefix-")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = temp.path().join("peer.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let child = spawn::command(this_exe())
        .args(["svc_prefix_child_connect_helper", "--exact", "--nocapture"])
        .env("XMSG_SVC_PREFIX_TEST_SOCKET", &socket)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let native = process::peer_cred(&stream).unwrap();
    assert_eq!(native.pid_or_zero(), child.id(), "peer positive control");
    (
        child,
        PeerCred::unpinned(native.uid, native.pid_or_zero()),
        temp,
    )
}

#[tokio::test]
async fn a_live_teammate_registration_is_not_adopted_by_another_process() {
    let state = state();
    let name = format!("team_{ID}");
    let trusted = trust(&[("team_*", this_exe())]);
    let (first, _task, _connection) = register(state.clone(), trusted.clone(), me(), &name).await;
    assert!(first.contains("\"status\":\"ok\""), "{first}");
    let (mut child, other, _temp) = another_live_peer().await;
    let (second, task, _second_connection) = register(state.clone(), trusted, other, &name).await;
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        second.contains("already has an active registration"),
        "a second process took over a live teammate name: {second}"
    );
    assert!(!task.await.unwrap());
    assert_eq!(
        state.svc_store.read().unwrap().get(&name).unwrap().pid,
        std::process::id(),
        "the registration changed hands"
    );
}

#[tokio::test]
async fn a_teammate_registration_ends_with_its_connection() {
    let state = state();
    let name = format!("team_{ID}");
    let (frames, task, connection) =
        register(state.clone(), trust(&[("team_*", this_exe())]), me(), &name).await;
    assert!(frames.contains("\"status\":\"ok\""), "{frames}");
    assert!(state.svc_store.read().unwrap().contains_key(&name));
    drop(connection);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the registration outlived its connection")
        .unwrap();
    assert!(
        state.svc_store.read().unwrap().is_empty(),
        "a closed teammate registration was retained"
    );
}

#[test]
fn prefix_entries_are_validated() {
    assert_eq!(svc::validate_svc_exe_key("team_*"), Ok(()));
    assert_eq!(svc::validate_svc_exe_key("agent-quota"), Ok(()));
    for bad in [
        "*", "team*", "te*am_*", "team_*_*", "xmsg_*", "_*", "worker_*", "teams_*", "Team_*",
    ] {
        assert!(svc::validate_svc_exe_key(bad).is_err(), "{bad} accepted");
    }
    assert!(svc::is_teammate_id(ID));
    assert!(!svc::is_teammate_id(&ID[..25]));
}
