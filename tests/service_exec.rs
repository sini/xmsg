#[path = "support/spawn.rs"]
mod spawn;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};

mod agy_env;
mod http_child;
mod write_exe;
use agy_env::ScrubAgyEnv;

#[test]
fn http_child_entry() {
    http_child::serve_if_child();
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Node {
    dir: TempDir,
    http: PathBuf,
    register: PathBuf,
    agent: PathBuf,
    _daemon: Process,
}

fn isolated(cmd: &mut Command, dir: &Path) {
    cmd.scrub_agy_env()
        .env("HOME", dir)
        .env("CODEX_HOME", dir.join("codex"))
        .env_remove("XMSG_CODEX_HOME")
        .env_remove("XMSG_HOST_LABEL")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
}

impl Node {
    fn start() -> Self {
        let dir = tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["run", "sessions", "codex"] {
            let p = dir.path().join(name);
            fs::create_dir(&p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let run = dir.path().join("run");
        let http = run.join("http.sock");
        let register = run.join("register.sock");
        let agent = run.join("agent.sock");
        let mut cmd = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
        isolated(&mut cmd, dir.path());
        cmd.env("XDG_RUNTIME_DIR", &run)
            .args(["serve", "--db-path"])
            .arg(dir.path().join("messages.db"))
            .arg("--sessions-dir")
            .arg(dir.path().join("sessions"))
            .arg("--codex-home")
            .arg(dir.path().join("codex"))
            .arg("--http-sock")
            .arg(&http)
            .arg("--agent-sock")
            .arg(&agent)
            .arg("--register-sock")
            .arg(&register)
            .arg("--svc-exe")
            .arg(format!("producer={}", env!("CARGO_BIN_EXE_xmsg")));
        let mut daemon = Process(cmd.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(20);
        while std::os::unix::net::UnixStream::connect(&register).is_err()
            || std::os::unix::net::UnixStream::connect(&http).is_err()
        {
            assert!(daemon.0.try_wait().unwrap().is_none(), "daemon exited");
            assert!(Instant::now() < deadline, "daemon readiness timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
        Self {
            dir,
            http,
            register,
            agent,
            _daemon: daemon,
        }
    }

    fn script(&self, body: &str) -> PathBuf {
        let script = self.dir.path().join("producer.sh");
        write_exe::write_exe(&script, format!("#!/bin/sh\n{body}\n"));
        script
    }

    fn service(&self, program: &Path, args: &[&str], timeout: u64, cap: usize) -> Process {
        Process(
            self.service_command(program, args, timeout, cap)
                .spawn()
                .unwrap(),
        )
    }

    fn service_command(&self, program: &Path, args: &[&str], timeout: u64, cap: usize) -> Command {
        let mut cmd = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
        isolated(&mut cmd, self.dir.path());
        cmd.current_dir(self.dir.path())
            .env("SYNTHETIC_SECRET", "ENV_CANARY_NOT_FOR_REPLY")
            .args(["service", "exec", "--name", "producer", "--register-sock"])
            .arg(&self.register)
            .arg("--agent-sock")
            .arg(&self.agent)
            .arg("--timeout-ms")
            .arg(timeout.to_string())
            .arg("--max-output-bytes")
            .arg(cap.to_string())
            .arg("--")
            .arg(program)
            .args(args);
        cmd
    }

    async fn request(&self, method: &str, route: &str, body: Option<&Value>) -> (u16, Value) {
        let (status, text) = http_child::request_detached(
            "http_child_entry",
            &http_child::Via::Unix(self.http.clone()),
            method,
            route,
            body,
        )
        .await;
        (
            status,
            serde_json::from_str(&text).unwrap_or_else(|_| panic!("HTTP {status}: {text}")),
        )
    }

    async fn send(&self, service: &mut Process, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(35);
        loop {
            assert!(service.0.try_wait().unwrap().is_none(), "service exited");
            let (status, body) = self
                .request(
                    "POST",
                    "/v1/messages",
                    Some(&json!({
                        "to":"producer", "from":"test", "text":text,
                        "idempotency_key":"service-exec-request"
                    })),
                )
                .await;
            if status == 200 || status == 202 {
                return body["message_id"].as_str().unwrap().to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "service registration: {status} {body}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    async fn replies(&self, id: &str) -> Vec<Value> {
        let (status, body) = self
            .request("GET", &format!("/v1/messages/{id}/replies"), None)
            .await;
        assert_eq!(status, 200, "{body}");
        body.as_array()
            .or_else(|| body["replies"].as_array())
            .unwrap()
            .clone()
    }

    async fn settled_reply(&self, id: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(35);
        loop {
            let replies = self.replies(id).await;
            let (_, message) = self
                .request("GET", &format!("/v1/messages/{id}"), None)
                .await;
            if !replies.is_empty() && message["outcome"] == "delivered" {
                assert_eq!(replies.len(), 1, "exactly one reply: {replies:?}");
                tokio::time::sleep(Duration::from_millis(150)).await;
                assert_eq!(
                    self.replies(id).await.len(),
                    1,
                    "no duplicate reply after ACK"
                );
                return replies[0]["text"].as_str().unwrap().to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "reply/ACK timed out: {message} {replies:?}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_stdout_ignores_request_and_keeps_canaries_private() {
    let node = Node::start();
    fs::write(
        node.dir.path().join("fake-token"),
        "FILE_CANARY_NOT_FOR_REPLY",
    )
    .unwrap();
    let output = " {\"status\":\"unknown\",\"age_seconds\":123,\"extra\":true} \n";
    let script = node.script("printf x >> invocations\nprintf '%s\\n' STDERR_CANARY_NOT_FOR_REPLY >&2\n[ \"$#\" -eq 1 ] || exit 9\n[ \"$1\" = 'literal;$(false)' ] || exit 9\nif read -r request; then exit 9; fi\nprintf ' {\"status\":\"unknown\",\"age_seconds\":123,\"extra\":true} \\n'");
    let mut service = node.service(&script, &["literal;$(false)"], 30000, 65536);
    let marker = node.dir.path().join("injected");
    let request = format!(
        "$(touch {}) ; cat fake-token; echo $SYNTHETIC_SECRET",
        marker.display()
    );
    let id = node.send(&mut service, &request).await;
    assert_eq!(node.settled_reply(&id).await, output);
    assert!(
        !marker.exists(),
        "request was interpreted as a shell command"
    );
    assert_eq!(node.send(&mut service, &request).await, id);
    assert_eq!(node.settled_reply(&id).await, output);
    assert_eq!(fs::read(node.dir.path().join("invocations")).unwrap(), b"x");
}

async fn failure(body: &str, error: &str, timeout: u64, cap: usize) {
    let node = Node::start();
    let script = node.script(body);
    let mut service = node.service(&script, &[], timeout, cap);
    let id = node.send(&mut service, "ignored").await;
    let reply = node.settled_reply(&id).await;
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        json!({"status":"unknown", "error":error})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdout_overflow_is_a_single_typed_failure() {
    let node = Node::start();
    let pidfile = node.dir.path().join("command.pid");
    let script = node.script(
        "printf '%s' \"$$\" > \"$1\"\nwhile :; do printf '01234567890123456789012345678901'; done",
    );
    let mut service = node.service(&script, &[pidfile.to_str().unwrap()], 30000, 64);
    let id = node.send(&mut service, "ignored").await;
    assert_eq!(
        serde_json::from_str::<Value>(&node.settled_reply(&id).await).unwrap(),
        json!({"status":"unknown", "error":"output_limit"})
    );
    let pid: i32 = fs::read_to_string(pidfile).unwrap().parse().unwrap();
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        -1,
        "owned command still exists after overflow reply"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

/// Live and zombie children of `parent`.
#[cfg(target_os = "macos")]
fn children(parent: u32) -> Vec<i32> {
    let mut pids = vec![0i32; 256];
    let n = unsafe {
        libc::proc_listchildpids(
            parent as i32,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    assert!(
        n >= 0,
        "proc_listchildpids: {}",
        std::io::Error::last_os_error()
    );
    pids.truncate(n as usize);
    pids
}

/// Live and zombie children of `parent`.
#[cfg(not(target_os = "macos"))]
fn children(parent: u32) -> Vec<i32> {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| {
            let pid: i32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let ppid: u32 = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()?;
            (ppid == parent).then_some(pid)
        })
        .collect()
}

#[test]
fn children_lists_a_live_child() {
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    let listed = children(std::process::id());
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        listed.contains(&(child.id() as i32)),
        "children() missed {}: {listed:?}",
        child.id()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_reaps_the_owned_command() {
    let node = Node::start();
    let script = node.script("exec sleep 30");
    let mut service = node.service(&script, &[], 200, 65536);
    let id = node.send(&mut service, "ignored").await;
    let reply = node.settled_reply(&id).await;
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        json!({"status":"unknown", "error":"timeout"})
    );
    assert!(service.0.try_wait().unwrap().is_none(), "service exited");
    // Any child left (live or zombie) is the unreaped command; a pidfile would race the timeout.
    assert_eq!(
        children(service.0.id()),
        Vec::<i32>::new(),
        "owned command still exists after timeout reply"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_empty_and_failed_commands_have_static_errors() {
    failure("exit 0", "empty_output", 30000, 65536).await;
    failure("printf '\\377'", "invalid_utf8", 30000, 65536).await;
    failure(
        "printf 'SYNTHETIC_PRIVATE_DIAGNOSTIC'; exit 7",
        "command_failed",
        30000,
        65536,
    )
    .await;
    let node = Node::start();
    let mut service = node.service(&node.dir.path().join("missing-program"), &[], 30000, 65536);
    let id = node.send(&mut service, "ignored").await;
    assert_eq!(
        serde_json::from_str::<Value>(&node.settled_reply(&id).await).unwrap(),
        json!({"status":"unknown", "error":"command_failed"})
    );
}

/// Plants an inheritable (non-CLOEXEC) descriptor at `PLANTED_FD` in the spawned process.
#[cfg(target_os = "macos")]
fn plant_inheritable_fd(cmd: &mut Command, file: &fs::File) {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let src = file.as_raw_fd();
    // SAFETY: dup2 and fcntl are async-signal-safe and the closure captures one integer.
    unsafe {
        cmd.pre_exec(move || {
            // dup2 onto itself keeps CLOEXEC, so clear it explicitly.
            if libc::dup2(src, PLANTED_FD) < 0 || libc::fcntl(PLANTED_FD, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(target_os = "macos")]
const PLANTED_FD: i32 = 50;

/// Descriptors above stdio in a `/bin/ls /dev/fd` listing.
#[cfg(target_os = "macos")]
fn fds_above_stdio(listing: &str) -> Vec<i32> {
    listing
        .split_whitespace()
        .map(|fd| fd.parse().unwrap())
        .filter(|fd| *fd > 2)
        .collect()
}

// A descriptor left inheritable in the service process is what a socket or pipe caught in the
// Apple create-then-CLOEXEC window looks like to a concurrent spawn; planting one makes it certain.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_command_inherits_no_fds_above_stdio() {
    let node = Node::start();
    let planted = fs::File::open(node.dir.path().join("messages.db")).unwrap();

    // Positive control: the detector sees the planted fd in a directly spawned lister.
    let mut direct = Command::new("/bin/ls");
    direct.arg("/dev/fd");
    plant_inheritable_fd(&mut direct, &planted);
    let control = String::from_utf8(direct.output().unwrap().stdout).unwrap();
    assert!(
        fds_above_stdio(&control).contains(&PLANTED_FD),
        "detector missed the planted fd: {control:?}"
    );

    let mut cmd = node.service_command(Path::new("/bin/ls"), &["/dev/fd"], 30000, 65536);
    plant_inheritable_fd(&mut cmd, &planted);
    let mut service = Process(cmd.spawn().unwrap());
    drop(planted);
    let id = node.send(&mut service, "ignored").await;
    let listing = node.settled_reply(&id).await;
    // ls lists two descriptors of its own (3 and 4) on a quiet macOS host.
    let above = fds_above_stdio(&listing);
    assert!(
        above.len() <= 2 && !above.contains(&PLANTED_FD),
        "configured command inherited fds: {listing:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_is_absent_without_explicit_runner() {
    let node = Node::start();
    let (status, body) = node
        .request(
            "POST",
            "/v1/messages",
            Some(&json!({"to":"producer", "from":"test", "text":"ordinary request"})),
        )
        .await;
    assert!(
        status >= 400,
        "unstarted command service unexpectedly exists: {status} {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_ack_response_reconnects_without_repeating_reply_or_command() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    async fn read(stream: &mut BufReader<UnixStream>) -> Value {
        let mut line = String::new();
        assert!(stream.read_line(&mut line).await.unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    }
    async fn write(stream: &mut BufReader<UnixStream>, frame: Value) {
        stream
            .get_mut()
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
    }

    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let register_path = temp.path().join("register.sock");
    let agent_path = temp.path().join("agent.sock");
    let register = UnixListener::bind(&register_path).unwrap();
    let agent = UnixListener::bind(&agent_path).unwrap();
    let script = temp.path().join("producer.sh");
    write_exe::write_exe(
        &script,
        "#!/bin/sh\nprintf x >> invocations\nprintf 'retained response\\n'\n",
    );
    let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
    isolated(&mut command, temp.path());
    command
        .current_dir(temp.path())
        .args(["service", "exec", "--name", "producer", "--register-sock"])
        .arg(&register_path)
        .arg("--agent-sock")
        .arg(&agent_path)
        .arg("--")
        .arg(&script);
    let mut service = Process(command.spawn().unwrap());

    tokio::time::timeout(Duration::from_secs(10), async {
        let registration = json!({"status":"ok", "address":"producer@fixture", "node":"fixture"});
        let mut first = BufReader::new(register.accept().await.unwrap().0);
        assert_eq!(read(&mut first).await["name"], "producer");
        write(&mut first, registration.clone()).await;
        assert_eq!(read(&mut first).await["action"], "poll");
        write(&mut first, json!({"action":"deliver", "messageId":"retained-request", "fromName":"sender@fixture", "text":"ignored", "envelope":"ignored", "origin":{"service":"sender", "node":"fixture"}})).await;

        let mut reply = BufReader::new(agent.accept().await.unwrap().0);
        assert_eq!(read(&mut reply).await, json!({"action":"reply", "schema_version":2, "message_id":"retained-request", "text":"retained response\n", "idempotency_key":"service-exec:producer:retained-request"}));
        write(&mut reply, json!({"status":"ok", "reply":{"seq":1,"messageId":"retained-request","createdAt":1,"replierSessionId":"producer","text":"retained response\n","pushOutcome":"stored"}})).await;
        drop(reply);
        let ack = json!({"action":"ack", "messageId":"retained-request"});
        assert_eq!(read(&mut first).await, ack);
        drop(first);

        let mut second = BufReader::new(register.accept().await.unwrap().0);
        assert_eq!(read(&mut second).await["name"], "producer");
        write(&mut second, registration).await;
        assert_eq!(read(&mut second).await, ack, "retry ACK before polling another request");
        write(&mut second, json!({"status":"ok"})).await;
        assert_eq!(read(&mut second).await["action"], "poll");
        assert!(tokio::time::timeout(Duration::from_millis(150), agent.accept()).await.is_err(), "reply repeated after reconnect");
        assert_eq!(fs::read(temp.path().join("invocations")).unwrap(), b"x", "command repeated after reconnect");
        assert!(service.0.try_wait().unwrap().is_none());
    }).await.expect("reconnect fault cell exceeded 10 seconds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_reaps_the_running_command() {
    let node = Node::start();
    let pidfile = node.dir.path().join("command.pid");
    let script = node.script("printf '%s' \"$$\" > \"$1\"\nexec sleep 30");
    let mut service = node.service(&script, &[pidfile.to_str().unwrap()], 60000, 65536);
    node.send(&mut service, "ignored").await;
    tokio::time::timeout(Duration::from_secs(10), async {
        let command_pid: i32 = loop {
            if let Ok(text) = fs::read_to_string(&pidfile) {
                if let Ok(pid) = text.parse() {
                    break pid;
                }
            }
            assert!(service.0.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            unsafe { libc::kill(service.0.id() as i32, libc::SIGTERM) },
            0
        );
        let status = loop {
            if let Some(status) = service.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert!(status.success(), "service termination: {status}");
        assert_eq!(
            unsafe { libc::kill(command_pid, 0) },
            -1,
            "owned command still exists after service termination"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    })
    .await
    .expect("service termination exceeded 10 seconds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permanent_reply_refusal_exits_without_retrying() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let register_path = temp.path().join("register.sock");
    let agent_path = temp.path().join("agent.sock");
    let register = UnixListener::bind(&register_path).unwrap();
    let agent = UnixListener::bind(&agent_path).unwrap();
    let script = temp.path().join("producer.sh");
    write_exe::write_exe(
        &script,
        "#!/bin/sh\nprintf x >> invocations\nprintf 'response'\n",
    );
    let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
    isolated(&mut command, temp.path());
    command
        .current_dir(temp.path())
        .args(["service", "exec", "--name", "producer", "--register-sock"])
        .arg(&register_path)
        .arg("--agent-sock")
        .arg(&agent_path)
        .arg("--")
        .arg(&script)
        .stderr(Stdio::piped());
    let mut service = Process(command.spawn().unwrap());
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut connection = BufReader::new(register.accept().await.unwrap().0);
        let mut line = String::new();
        connection.read_line(&mut line).await.unwrap();
        connection.get_mut().write_all(b"{\"status\":\"ok\",\"address\":\"producer@fixture\",\"node\":\"fixture\"}\n").await.unwrap();
        line.clear();
        connection.read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["action"], "poll");
        connection.get_mut().write_all(format!("{}\n", json!({"action":"deliver", "messageId":"purged-request", "fromName":"sender@fixture", "text":"ignored", "envelope":"ignored", "origin":{"service":"sender", "node":"fixture"}})).as_bytes()).await.unwrap();
        let mut reply = BufReader::new(agent.accept().await.unwrap().0);
        line.clear();
        reply.read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["action"], "reply");
        reply.get_mut().write_all(b"{\"status\":\"error\",\"error\":\"not_found\",\"detail\":\"SYNTHETIC_PRIVATE_SERVER_DETAIL\"}\n").await.unwrap();
        drop(reply);
        let status = loop {
            if let Some(status) = service.0.try_wait().unwrap() {
                break status;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(10)) => {},
                retry = register.accept() => panic!("permanent reply refusal retried registration: {}", retry.is_ok()),
            }
        };
        assert!(!status.success(), "permanent reply refusal must stop the runner");
        assert_eq!(fs::read(temp.path().join("invocations")).unwrap(), b"x");
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut service.0.stderr.take().unwrap(), &mut stderr).unwrap();
        assert!(!stderr.contains("SYNTHETIC_PRIVATE_SERVER_DETAIL"), "server detail leaked to diagnostic");
        assert!(!stderr.trim().is_empty(), "failure should have a static diagnostic");
    }).await.expect("permanent refusal did not stop the runner within 10 seconds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_full_reply_retains_stdout_key_and_ack_order_until_recovery() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    async fn read(stream: &mut BufReader<UnixStream>) -> Value {
        let mut line = String::new();
        assert!(stream.read_line(&mut line).await.unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    }
    async fn write(stream: &mut BufReader<UnixStream>, frame: Value) {
        stream
            .get_mut()
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
    }

    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let register_path = temp.path().join("register.sock");
    let agent_path = temp.path().join("agent.sock");
    let register = UnixListener::bind(&register_path).unwrap();
    let agent = UnixListener::bind(&agent_path).unwrap();
    let script = temp.path().join("producer.sh");
    write_exe::write_exe(
        &script,
        "#!/bin/sh\nprintf x >> invocations\nprintf 'retained after capacity refusal\\n'\n",
    );
    let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
    isolated(&mut command, temp.path());
    command
        .current_dir(temp.path())
        .args(["service", "exec", "--name", "producer", "--register-sock"])
        .arg(&register_path)
        .arg("--agent-sock")
        .arg(&agent_path)
        .arg("--")
        .arg(&script);
    let mut service = Process(command.spawn().unwrap());

    tokio::time::timeout(Duration::from_secs(10), async {
        let registration = json!({"status":"ok", "address":"producer@fixture", "node":"fixture"});
        let mut first = BufReader::new(register.accept().await.unwrap().0);
        assert_eq!(read(&mut first).await["name"], "producer");
        write(&mut first, registration.clone()).await;
        assert_eq!(read(&mut first).await["action"], "poll");
        write(&mut first, json!({"action":"deliver", "messageId":"capacity-request", "fromName":"sender@fixture", "text":"ignored", "envelope":"ignored", "origin":{"service":"sender", "node":"fixture"}})).await;
        let expected = json!({"action":"reply", "schema_version":2, "message_id":"capacity-request", "text":"retained after capacity refusal\n", "idempotency_key":"service-exec:producer:capacity-request"});
        let mut initial_reply = BufReader::new(agent.accept().await.unwrap().0);
        assert_eq!(read(&mut initial_reply).await, expected);
        write(&mut initial_reply, json!({"status":"error", "error":"peer_mailbox_full", "detail":"temporary capacity refusal"})).await;
        drop(initial_reply);
        let mut premature_ack = String::new();
        assert_eq!(first.read_line(&mut premature_ack).await.unwrap(), 0, "capacity-refused reply was ACKed");
        drop(first);

        let connection = loop {
            tokio::select! {
                result = register.accept() => break result.unwrap().0,
                _ = tokio::time::sleep(Duration::from_millis(10)) => {
                    assert!(service.0.try_wait().unwrap().is_none(), "peer_mailbox_full stopped the runner instead of retaining its pending reply");
                }
            }
        };
        let mut second = BufReader::new(connection);
        assert_eq!(read(&mut second).await["name"], "producer");
        write(&mut second, registration).await;
        let mut retry = BufReader::new(agent.accept().await.unwrap().0);
        assert_eq!(read(&mut retry).await, expected, "capacity retry changed stdout or reply key");
        assert_eq!(fs::read(temp.path().join("invocations")).unwrap(), b"x", "capacity retry re-executed producer");
        let mut line = String::new();
        assert!(tokio::time::timeout(Duration::from_millis(150), second.read_line(&mut line)).await.is_err(), "runner polled or ACKed before reply acceptance");
        write(&mut retry, json!({"status":"ok", "reply":{"seq":1,"messageId":"capacity-request","createdAt":1,"replierSessionId":"producer","text":"retained after capacity refusal\n","pushOutcome":"stored"}})).await;
        assert_eq!(read(&mut second).await, json!({"action":"ack", "messageId":"capacity-request"}));
        write(&mut second, json!({"status":"ok"})).await;
        assert_eq!(read(&mut second).await["action"], "poll");
        assert_eq!(fs::read(temp.path().join("invocations")).unwrap(), b"x");
        assert!(service.0.try_wait().unwrap().is_none());
    }).await.expect("capacity refusal recovery cell exceeded 10 seconds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_starts_before_daemon_and_registers_when_daemon_starts() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    for stale_socket in [false, true] {
        let temp = tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let run_dir = temp.path().join("run");
        fs::create_dir(&run_dir).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let register_path = run_dir.join("register.sock");
        let agent_path = run_dir.join("agent.sock");
        if stale_socket {
            let stale = std::os::unix::net::UnixListener::bind(&register_path).unwrap();
            drop(stale);
            assert!(register_path.exists());
        }

        let script = temp.path().join("producer.sh");
        write_exe::write_exe(&script, "#!/bin/sh\nprintf 'ready-after-wait\\n'\n");

        let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
        isolated(&mut command, temp.path());
        command
            .current_dir(temp.path())
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env_remove("XMSG_AGENT_SOCK")
            .env_remove("XMSG_REGISTER_SOCK")
            .args(["service", "exec", "--name", "producer", "--register-sock"])
            .arg(&register_path)
            .arg("--agent-sock")
            .arg(&agent_path)
            .arg("--")
            .arg(&script)
            .stderr(Stdio::piped());
        let mut service = Process(command.spawn().unwrap());
        let stderr = service.0.stderr.take().unwrap();
        let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut reader = std::io::BufReader::new(stderr);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let _ = line_tx.send(std::mem::take(&mut line));
            }
        });

        let wait_line = tokio::time::timeout(Duration::from_secs(30), line_rx.recv())
            .await
            .expect("timed out waiting for stderr waiting message")
            .unwrap_or_else(|| {
                let status = service.0.try_wait().unwrap();
                panic!("service exited before printing wait message (stale={stale_socket}, status={status:?})");
            });
        let reg_str = register_path.display().to_string();
        assert!(
            wait_line.contains("waiting") && wait_line.contains(&reg_str),
            "unexpected waiting stderr: {wait_line:?}"
        );
        assert!(
            service.0.try_wait().unwrap().is_none(),
            "service exited while waiting (stale={stale_socket})"
        );

        if stale_socket {
            let _ = fs::remove_file(&register_path);
        }
        let register = UnixListener::bind(&register_path).unwrap();
        let agent = UnixListener::bind(&agent_path).unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            let mut conn = BufReader::new(register.accept().await.unwrap().0);
            let mut line = String::new();
            conn.read_line(&mut line).await.unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["name"], "producer");
            conn.get_mut()
                .write_all(b"{\"status\":\"ok\",\"address\":\"producer@fixture\",\"node\":\"fixture\"}\n")
                .await
                .unwrap();

            let reg_line = line_rx
                .recv()
                .await
                .expect("expected registered stderr line after waiting");
            assert!(
                reg_line.contains("registered") && reg_line.contains(&reg_str),
                "unexpected registered stderr: {reg_line:?}"
            );

            line.clear();
            conn.read_line(&mut line).await.unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["action"], "poll");
            conn.get_mut()
                .write_all(
                    format!(
                        "{}\n",
                        json!({"action":"deliver", "messageId":"wait-req-1", "fromName":"sender@fixture", "text":"ignored", "envelope":"ignored", "origin":{"service":"sender", "node":"fixture"}})
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let mut reply = BufReader::new(agent.accept().await.unwrap().0);
            line.clear();
            reply.read_line(&mut line).await.unwrap();
            let reply_json: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(reply_json["text"], "ready-after-wait\n");
            reply
                .get_mut()
                .write_all(b"{\"status\":\"ok\",\"reply\":{\"seq\":1,\"messageId\":\"wait-req-1\",\"createdAt\":1,\"replierSessionId\":\"producer\",\"text\":\"ready-after-wait\\n\",\"pushOutcome\":\"stored\"}}\n")
                .await
                .unwrap();
        })
        .await
        .expect("daemon handshake after wait timed out");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permanent_refusal_on_first_registration_exits_at_once() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let run_dir = temp.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let register_path = run_dir.join("register.sock");
    let agent_path = run_dir.join("agent.sock");
    let register = UnixListener::bind(&register_path).unwrap();
    let _agent = UnixListener::bind(&agent_path).unwrap();

    let script = temp.path().join("producer.sh");
    write_exe::write_exe(&script, "#!/bin/sh\nprintf 'ok\\n'\n");

    let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
    isolated(&mut command, temp.path());
    command
        .current_dir(temp.path())
        .env("XDG_RUNTIME_DIR", &run_dir)
        .env_remove("XMSG_AGENT_SOCK")
        .env_remove("XMSG_REGISTER_SOCK")
        .args(["service", "exec", "--name", "producer", "--register-sock"])
        .arg(&register_path)
        .arg("--agent-sock")
        .arg(&agent_path)
        .arg("--")
        .arg(&script)
        .stderr(Stdio::piped());
    let mut service = Process(command.spawn().unwrap());

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut conn = BufReader::new(register.accept().await.unwrap().0);
        let mut line = String::new();
        conn.read_line(&mut line).await.unwrap();
        conn.get_mut()
            .write_all(b"{\"status\":\"error\",\"error\":\"invalid_service\",\"detail\":\"bad\"}\n")
            .await
            .unwrap();
        drop(conn);

        let status = loop {
            if let Some(status) = service.0.try_wait().unwrap() {
                break status;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(10)) => {},
                retry = register.accept() => panic!("permanent refusal retried registration: {}", retry.is_ok()),
            }
        };
        assert!(!status.success(), "permanent refusal must exit non-zero");
    })
    .await
    .expect("permanent refusal did not exit promptly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_while_waiting_for_daemon_exits_zero_at_once() {
    let temp = tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let run_dir = temp.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let register_path = run_dir.join("register.sock");
    let agent_path = run_dir.join("agent.sock");

    let script = temp.path().join("producer.sh");
    write_exe::write_exe(&script, "#!/bin/sh\nprintf 'ok\\n'\n");

    let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
    isolated(&mut command, temp.path());
    command
        .current_dir(temp.path())
        .env("XDG_RUNTIME_DIR", &run_dir)
        .env_remove("XMSG_AGENT_SOCK")
        .env_remove("XMSG_REGISTER_SOCK")
        .args(["service", "exec", "--name", "producer", "--register-sock"])
        .arg(&register_path)
        .arg("--agent-sock")
        .arg(&agent_path)
        .arg("--")
        .arg(&script)
        .stderr(Stdio::piped());
    let mut service = Process(command.spawn().unwrap());
    let stderr = service.0.stderr.take().unwrap();
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = line_tx.send(std::mem::take(&mut line));
        }
    });

    let wait_line = tokio::time::timeout(Duration::from_secs(30), line_rx.recv())
        .await
        .expect("timed out waiting for stderr waiting message")
        .expect("service exited before printing wait message");
    assert!(wait_line.contains("waiting"));

    assert_eq!(
        unsafe { libc::kill(service.0.id() as i32, libc::SIGTERM) },
        0
    );
    let status = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(status) = service.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("SIGTERM while waiting did not exit within 3 seconds");
    assert!(
        status.success(),
        "SIGTERM while waiting must exit 0: {status}"
    );
}
