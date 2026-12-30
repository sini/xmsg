mod agy_env;
#[path = "support/spawn.rs"]
mod spawn;
#[cfg(target_os = "linux")]
mod write_exe;

use agy_env::ScrubAgyEnv;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

const XMSG_BIN: &str = env!("CARGO_BIN_EXE_xmsg");

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private_dir(p: &Path) {
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
}

fn wait_for_socket(sock: &Path, child: &mut Child, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("{name} exited early: {st}; stderr: {err}");
        }
        if sock.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {name} socket {}", sock.display());
}

#[test]
fn executor_forward_socket_relative_without_federation_starts_daemon() {
    let dir = tempfile::Builder::new()
        .prefix("xm-fwd-only-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = dir.path().canonicalize().unwrap();
    let home = root.join("home");
    let xdg_state = root.join("state");
    let xdg_rt = root.join("rt");
    let xdg_cfg = root.join("cfg");
    let sessions_dir = xdg_state.join("xmsg/sessions");
    for d in [&home, &xdg_state, &xdg_rt, &xdg_cfg, &sessions_dir] {
        private_dir(d);
    }

    // Without federation or approval flags, --executor-forward-socket (even relative) is ignored
    // and the daemon starts cleanly.
    let http_sock = xdg_rt.join("http.sock");
    let reg_sock = xdg_rt.join("register.sock");
    let daemon_db = xdg_state.join("xmsg/xmsg.db");
    private_dir(daemon_db.parent().unwrap());
    let mut daemon_child = spawn::command(XMSG_BIN)
        .scrub_agy_env()
        .args([
            "serve",
            "--register-sock",
            reg_sock.to_str().unwrap(),
            "--db-path",
            daemon_db.to_str().unwrap(),
            "--http-sock",
            http_sock.to_str().unwrap(),
            "--sessions-dir",
            sessions_dir.to_str().unwrap(),
            "--executor-forward-socket",
            "relative-fwd.sock",
        ])
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_socket(&http_sock, &mut daemon_child, "xmsgd");
    let _guard = ChildGuard(daemon_child);
}

#[test]
fn executor_forward_socket_relative_with_federation_refuses_startup() {
    let dir = tempfile::Builder::new()
        .prefix("xm-fwd-fed-rel-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = dir.path().canonicalize().unwrap();
    let home = root.join("home");
    let xdg_state = root.join("state");
    let xdg_rt = root.join("rt");
    let xdg_cfg = root.join("cfg");
    let sessions_dir = xdg_state.join("xmsg/sessions");
    for d in [&home, &xdg_state, &xdg_rt, &xdg_cfg, &sessions_dir] {
        private_dir(d);
    }

    let peers_file = xdg_cfg.join("peers.json");
    fs::write(&peers_file, b"{}").unwrap();
    let http_sock = xdg_rt.join("http.sock");
    let reg_sock = xdg_rt.join("register.sock");
    let daemon_db = xdg_state.join("xmsg/xmsg.db");
    private_dir(daemon_db.parent().unwrap());
    let out = spawn::command(XMSG_BIN)
        .scrub_agy_env()
        .args([
            "serve",
            "--register-sock",
            reg_sock.to_str().unwrap(),
            "--db-path",
            daemon_db.to_str().unwrap(),
            "--http-sock",
            http_sock.to_str().unwrap(),
            "--sessions-dir",
            sessions_dir.to_str().unwrap(),
            "--peers-file",
            peers_file.to_str().unwrap(),
            "--fed-listen",
            "127.0.0.1:0",
            "--executor-forward-socket",
            "relative-fwd.sock",
        ])
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "relative --executor-forward-socket with federation must exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("must be absolute"),
        "expected 'must be absolute' in stderr, got: {stderr}"
    );
}

#[cfg(target_os = "linux")]
mod linux_only {
    use super::write_exe::write_exe;
    use super::{private_dir, spawn, wait_for_socket, ChildGuard, ScrubAgyEnv, XMSG_BIN};
    use serde_json::{json, Value};
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    struct RuntimePidGuard(PathBuf, PathBuf);
    impl Drop for RuntimePidGuard {
        fn drop(&mut self) {
            if let Ok(raw) = fs::read_to_string(&self.0) {
                if let Ok(pid) = raw.trim().parse::<libc::pid_t>() {
                    if pid > 0 {
                        if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) {
                            let needle = self.1.to_string_lossy();
                            if cmdline
                                .windows(needle.len())
                                .any(|w| w == needle.as_bytes())
                            {
                                unsafe {
                                    libc::kill(pid, libc::SIGKILL);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn find_on_path(program: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|dir| dir.join(program))
            .find(|cand| cand.is_file())
    }

    #[cfg(target_os = "linux")]
    fn find_executor_bin() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("XMSG_EXECUTOR_BIN") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("xmsg-executor");
                if sibling.is_file() {
                    return Some(sibling);
                }
                if let Some(parent) = dir.parent() {
                    let debug_bin = parent.join("xmsg-executor");
                    if debug_bin.is_file() {
                        return Some(debug_bin);
                    }
                }
            }
        }
        let fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("extensions/executor/target/debug/xmsg-executor");
        if fallback.is_file() {
            return Some(fallback);
        }
        if std::env::var_os("XMSG_REQUIRE_EXECUTOR").as_deref() == Some(OsStr::new("1")) {
            panic!("XMSG_REQUIRE_EXECUTOR=1 set but xmsg-executor binary was not found");
        }
        None
    }

    fn write_private(p: &Path, bytes: &[u8]) {
        if let Some(parent) = p.parent() {
            private_dir(parent);
        }
        fs::write(p, bytes).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn sha256_file(p: &Path) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(fs::read(p).unwrap()))
    }

    /// The interpreter that really runs: `python3` on PATH may be a wrapper that starts another binary.
    fn running_python() -> Option<PathBuf> {
        let out = Command::new(find_on_path("python3")?)
            .args(["-c", "import os; print(os.path.realpath('/proc/self/exe'))"])
            .output()
            .ok()?;
        assert!(out.status.success(), "python3 does not run: {out:?}");
        Some(PathBuf::from(String::from_utf8(out.stdout).ok()?.trim()))
    }

    /// Runs `python3` as a real child process that posts JSON to `agent.sock` over HTTP/1.1 Unix socket,
    /// so `resolve_caller_session_peer` sees that child's distinct PID and `/proc/<pid>/stat` start time.
    fn unix_post_from_child(
        python: &Path,
        sock: &Path,
        path: &str,
        body: &Value,
        register_claude_dir: Option<(&Path, &str, &str)>,
    ) -> (u16, Value) {
        let script = r#"
import json, os, socket, sys
sock_path, req_path, body_str = sys.argv[1], sys.argv[2], sys.argv[3]
reg_dir = sys.argv[4] if len(sys.argv) > 4 else ""
sess_id = sys.argv[5] if len(sys.argv) > 5 else ""
kind = sys.argv[6] if len(sys.argv) > 6 else "instance"
if reg_dir:
    os.makedirs(reg_dir, mode=0o700, exist_ok=True)
    p = os.path.join(reg_dir, f"{os.getpid()}.json")
    raw_stat = open(f"/proc/{os.getpid()}/stat").read()
    proc_start = raw_stat.rsplit(") ", 1)[1].split()[19]
    with open(p, "w") as f:
        json.dump({
            "sessionId": sess_id,
            "pid": os.getpid(),
            "cwd": "/tmp",
            "status": "idle",
            "startedAt": 1700000000000,
            "updatedAt": 1700000000000,
            "procStart": proc_start,
            "messagingSocketPath": os.path.join(os.path.dirname(sock_path), f"sess-{os.getpid()}.sock"),
            "kind": kind,
            "entrypoint": "cli"
        }, f)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
raw_body = body_str.encode()
req = (
    f"POST {req_path} HTTP/1.1\r\n"
    f"Host: localhost\r\n"
    f"Content-Type: application/json\r\n"
    f"Content-Length: {len(raw_body)}\r\n"
    f"Connection: close\r\n\r\n"
).encode() + raw_body
s.sendall(req)
chunks = []
while True:
    d = s.recv(4096)
    if not d:
        break
    chunks.append(d)
s.close()
if reg_dir:
    try:
        os.unlink(os.path.join(reg_dir, f"{os.getpid()}.json"))
    except OSError:
        pass
resp = b"".join(chunks).decode("utf-8", errors="replace")
head, _, bdy = resp.partition("\r\n\r\n")
status = int(head.splitlines()[0].split()[1])
try:
    val = json.loads(bdy)
except Exception:
    val = {"raw": bdy}
print(json.dumps({"status": status, "body": val}))
"#;
        let mut cmd = Command::new(python);
        cmd.arg("-c")
            .arg(script)
            .arg(sock)
            .arg(path)
            .arg(body.to_string());
        if let Some((reg_dir, sess_id, kind)) = register_claude_dir {
            cmd.arg(reg_dir).arg(sess_id).arg(kind);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "python caller failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        (
            parsed["status"].as_u64().unwrap() as u16,
            parsed["body"].clone(),
        )
    }

    #[test]
    fn real_daemon_and_executor_approver_role_e2e() {
        let Some(python) = running_python() else {
            if std::env::var_os("XMSG_REQUIRE_EXECUTOR").as_deref() == Some(OsStr::new("1")) {
                panic!("python3 required");
            }
            eprintln!("skipped: python3 not on PATH");
            return;
        };
        let Some(executor) = find_executor_bin().and_then(|p| p.canonicalize().ok()) else {
            eprintln!("skipped: xmsg-executor binary not found");
            return;
        };

        let dir = tempfile::Builder::new()
            .prefix("xm-role-e2e-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        let xdg_state = root.join("state");
        let xdg_rt = root.join("rt");
        let xdg_cfg = root.join("cfg");
        let sessions_dir = home.join(".claude/sessions");
        for p in [&home, &xdg_state, &xdg_rt, &xdg_cfg, &sessions_dir] {
            private_dir(p);
        }

        // 1. Configure and start real xmsg-executor with owner_trust + role "orchestrator".
        let exec_dir = root.join("exec");
        private_dir(&exec_dir);
        let owner_cred = exec_dir.join("owner.cred");
        let approval_cred = exec_dir.join("approval.cred");
        write_private(&owner_cred, &[b'o'; 40]);
        write_private(&approval_cred, &[b'a'; 40]);
        let owner_sock = exec_dir.join("owner.sock");
        let lifecycle_sock = exec_dir.join("lifecycle.sock");
        let approval_sock = exec_dir.join("approval.sock");
        let journal_path = exec_dir.join("journal.db");
        let exec_ws = exec_dir.join("ws");
        private_dir(&exec_ws);
        let worktrees = exec_dir.join("worktrees");
        private_dir(&worktrees);
        let runtime_root = exec_dir.join("runtime");
        private_dir(&runtime_root);
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(&exec_ws)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "--allow-empty",
                "-m",
                "init",
                "-q"
            ])
            .current_dir(&exec_ws)
            .status()
            .unwrap()
            .success());
        let base_rev = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&exec_ws)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_owned();
        let git_bin = find_on_path("git").unwrap().canonicalize().unwrap();
        let harness_sh = exec_dir.join("harness.sh");
        let acp_py = exec_dir.join("acp.py");
        let runtime_pid_file = exec_dir.join("runtime.pid");
        let _runtime_pid_guard = RuntimePidGuard(runtime_pid_file.clone(), acp_py.clone());
        write_private(
        &acp_py,
        br#"import json, os, sys
if len(sys.argv) > 1:
    with open(sys.argv[1], "w") as pf:
        pf.write(str(os.getpid()))
pending = None
for raw in sys.stdin:
    msg = json.loads(raw)
    mid = msg.get("id")
    m = msg.get("method")
    p = msg.get("params") or {}
    if m == "initialize":
        res = {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}
    elif m == "session/new":
        res = {"sessionId": "s1"}
    elif m == "session/set_mode":
        res = {}
    elif m == "session/set_config_option":
        res = {"configOptions": [{"id": "model", "type": "select", "currentValue": "fixture-native-model"}, {"id": "mode", "type": "select", "currentValue": "default"}]}
    elif m == "session/prompt":
        if "/compact" in json.dumps(p):
            res = {"stopReason": "end_turn"}
        else:
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "s1",
                    "update": {
                        "sessionUpdate": "available_commands_update",
                        "availableCommands": [{"name": "compact"}]
                    }
                }
            }) + "\n")
            sys.stdout.flush()
            pending = mid
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": "perm-1",
                "method": "session/request_permission",
                "params": {
                    "sessionId": "s1",
                    "toolCall": {"toolCallId": "tc-1", "title": "Test action", "kind": "other"},
                    "options": [
                        {"optionId": "once", "name": "Allow once", "kind": "allow_once"},
                        {"optionId": "reject", "name": "Reject once", "kind": "reject_once"}
                    ]
                }
            }) + "\n")
            sys.stdout.flush()
            continue
    elif m is None and mid == "perm-1" and pending is not None:
        pid = pending
        pending = None
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": pid, "result": {"stopReason": "end_turn"}}) + "\n")
        sys.stdout.flush()
        continue
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
    );
        write_exe(
            &harness_sh,
            format!(
                "#!/bin/sh\nexec {} -u {} {}\n",
                python.display(),
                acp_py.display(),
                runtime_pid_file.display()
            ),
        );
        let harness_sha = sha256_file(&harness_sh);

        let exec_cfg = json!({
            "version": 1,
            "owner_trust": true,
            "paths": {
                "owner_socket": owner_sock,
                "lifecycle_socket": lifecycle_sock,
                "approval_socket": approval_sock,
                "attribution_socket": exec_dir.join("attribution.sock"),
                "journal": journal_path,
                "runtime_root": runtime_root,
                "owner_credential_file": owner_cred,
                "approval_credential_file": approval_cred
            },
            "control": {
                "revision": 1,
                "local_host": "cortex",
                "compact_claude_enabled": true,
                "approval": {
                    "approvers": [{ "kind": "role", "name": "orchestrator" }],
                    "notify": []
                },
                "profiles": [{
                    "id": "safe",
                    "revision": "1",
                    "project": "project",
                    "harness": "claude",
                    "environment": "headless",
                    "mode": "safe",
                    "enabled": true,
                    "owner_selected": false,
                    "typed_choices": false,
                    "claude_auto_without_bypass": false,
                    "claude_session_mcp": false
                }],
                "defaults": [{
                    "team_id": "team-1",
                    "profile_id": "safe",
                    "resolved": {
                        "harness": "claude",
                        "model": { "provider": "fixture", "name": "no-model" },
                        "environment": {
                            "id": "headless",
                            "executor": "local",
                            "host": "cortex",
                            "backend": "headless",
                            "project": "project",
                            "profile": "safe"
                        },
                        "profile": {
                            "mode": "safe",
                            "owner_selection_required": false,
                            "protections": {
                                "hard_denials": { "state": "unknown", "reason": "fixture" },
                                "approval_checkpoints": { "state": "unknown", "reason": "fixture" }
                            }
                        },
                        "qualification": {
                            "pin_id": "claude-acp-v1",
                            "adapter_version": "0.108.0",
                            "runtime_version": "2.1.327",
                            "protocol_version": 1,
                            "profile": "safe",
                            "native_mode": "default",
                            "review_mode": "approval_channel_only",
                            "protocol_schema": "fixture-schema",
                            "model": { "provider": "fixture", "name": "no-model" },
                            "effective_config_digest": "a".repeat(64)
                        },
                        "workspace": {
                            "repo_identity": "repo",
                            "base_revision": base_rev,
                            "destination_selector": "owned",
                            "context_refs": [],
                            "patch_ref": null
                        },
                        "required_capabilities": [],
                        "budget": {
                            "worker_slots": 1,
                            "reviewer_slots": 0,
                            "max_wall_ms": 600000,
                            "max_content_bytes": 65536,
                            "max_prompt_turns": 10
                        }
                    },
                    "lifecycle_verbs": ["send", "steer", "interrupt", "resume", "stop", "status"]
                }],
                "grants": [
                    {
                        "principal": "owner",
                        "verb": "dispatch",
                        "target": { "kind": "team", "team_id": "team-1" }
                    },
                    {
                        "principal": "owner",
                        "verb": "compact",
                        "target": { "kind": "session", "session_id": "session-1", "generation": 1 }
                    }
                ]
            },
            "programs": [{
                "pin_id": "claude-acp-v1",
                "adapter": { "path": harness_sh, "sha256": harness_sha },
                "native": { "path": harness_sh, "sha256": harness_sha },
                "arguments": [],
                "native_mode": "default",
                "model": { "provider": "fixture", "name": "no-model" },
                "native_model_id": "fixture-native-model"
            }],
            "workspaces": [{
                "repo_id": "repo",
                "repository": exec_ws,
                "approved_root": worktrees,
                "base_revision": base_rev,
                "destination_selector": "owned"
            }],
            "launch_environment": {
                "search_path": [git_bin.parent().unwrap(), harness_sh.parent().unwrap()]
            },
            "multiplexers": []
        });
        let exec_cfg_path = exec_dir.join("config.json");
        write_private(&exec_cfg_path, exec_cfg.to_string().as_bytes());

        if !Command::new(&executor)
            .args(["check-config", "--config"])
            .arg(&exec_cfg_path)
            .status()
            .unwrap()
            .success()
        {
            let out = Command::new(&executor)
                .args(["check-config", "--config"])
                .arg(&exec_cfg_path)
                .output()
                .unwrap();
            panic!(
                "check-config failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let mut exec_child = Command::new(&executor)
            .args(["serve", "--config"])
            .arg(&exec_cfg_path)
            .scrub_agy_env()
            .env("HOME", &home)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_socket(&approval_sock, &mut exec_child, "xmsg-executor");
        let _exec_guard = ChildGuard(exec_child);

        // 2. Start real xmsg daemon wired to the executor's approval channel.
        let http_sock = xdg_rt.join("http.sock");
        let reg_sock = xdg_rt.join("register.sock");
        let daemon_db = xdg_state.join("xmsg/xmsg.db");
        private_dir(daemon_db.parent().unwrap());
        let svc_exe_arg = format!("worker={}", python.display());
        let mut daemon_child = spawn::command(XMSG_BIN)
            .scrub_agy_env()
            .args([
                "serve",
                "--svc-exe",
                &svc_exe_arg,
                "--register-sock",
                reg_sock.to_str().unwrap(),
                "--db-path",
                daemon_db.to_str().unwrap(),
                "--http-sock",
                http_sock.to_str().unwrap(),
                "--sessions-dir",
                sessions_dir.to_str().unwrap(),
                "--executor-forward-socket",
                lifecycle_sock.to_str().unwrap(),
                "--approval-socket",
                approval_sock.to_str().unwrap(),
                "--approval-credential-file",
                approval_cred.to_str().unwrap(),
            ])
            .env("HOME", &home)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_rt)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_socket(&http_sock, &mut daemon_child, "xmsg serve");
        let _daemon_guard = ChildGuard(daemon_child);

        // Discover the daemon's own node name from /v1/recipients.
        let node_name = {
            let script = r#"
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b"GET /v1/recipients HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
chunks = []
while True:
    d = s.recv(4096)
    if not d: break
    chunks.append(d)
s.close()
_, _, bdy = b"".join(chunks).decode().partition("\r\n\r\n")
print(json.loads(bdy)["nodes"][0]["node"])
"#;
            let out = Command::new(&python)
                .arg("-c")
                .arg(script)
                .arg(&http_sock)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let orch1_id = "0199cecf-0001-7000-8000-000000000001";
        let orch2_id = "0199cecf-0002-7000-8000-000000000002";
        let orch3_id = "0199cecf-0003-7000-8000-000000000003";
        let third_id = "0199cecf-0004-7000-8000-000000000004";
        let orch1_addr = format!("{orch1_id}@{node_name}");
        let orch2_addr = format!("{orch2_id}@{node_name}");
        let orch3_addr = format!("{orch3_id}@{node_name}");

        // 3. Refusals before holder is set:
        // (a) Unknown caller (not registered in sessions_dir) -> refused.
        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/accept",
            &json!({"role": "orchestrator"}),
            None,
        );
        assert!(
            matches!(st, 403 | 404),
            "unknown caller must be refused: {st}"
        );

        // (b) Caller-supplied carrier field on agent.sock -> refused (400 BadRequest).
        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": "s1",
                "generation": 1,
                "turn_id": "t1",
                "approval_id": "a1",
                "operation_digest": "d1",
                "option_id": "once",
                "carrier": {"kind": "session", "address": format!("forged@{node_name}"), "pid": 1, "start_time": "1"}
            }),
            Some((&sessions_dir, orch1_id, "interactive")),
        );
        assert_eq!(st, 400, "caller-supplied carrier must be refused");

        // (c) Caller asking for operator decision on agent.sock -> refused (400 BadRequest).
        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": "s1",
                "generation": 1,
                "turn_id": "t1",
                "approval_id": "a1",
                "operation_digest": "d1",
                "option_id": "once",
                "operator": true
            }),
            Some((&sessions_dir, orch1_id, "interactive")),
        );
        assert_eq!(st, 400, "operator field on agent.sock must be refused");

        // (d) Subagent caller -> refused (403).
        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/accept",
            &json!({"role": "orchestrator"}),
            Some((&sessions_dir, orch1_id, "subagent")),
        );
        assert_eq!(st, 403, "subagent caller must be refused");

        // (e) No holder set yet -> handover refused (403).
        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/handover",
            &json!({"role": "orchestrator", "successor": orch2_addr}),
            Some((&sessions_dir, orch1_id, "interactive")),
        );
        assert_eq!(st, 403, "handover without holder must be refused");

        // 4. Owner sets first holder via xmsg-executor set-role-holder.
        let set_out = Command::new(&executor)
            .args([
                "set-role-holder",
                "--config",
                exec_cfg_path.to_str().unwrap(),
                "--expected-revision",
                "1",
                "--role",
                "orchestrator",
                "--session",
                &orch1_addr,
            ])
            .output()
            .unwrap();
        assert!(
            set_out.status.success(),
            "set-role-holder failed: {}",
            String::from_utf8_lossy(&set_out.stderr)
        );

        // 5. Handover via real agent.sock:
        // orch-1 names orch-2 -> third session cannot accept -> orch-2 accepts -> orch-1 loses role.
        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/handover",
            &json!({"role": "orchestrator", "successor": orch2_addr}),
            Some((&sessions_dir, orch1_id, "interactive")),
        );
        assert_eq!(st, 200, "handover failed: {body}");
        assert_eq!(body["result"]["state"], "pending");

        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/accept",
            &json!({"role": "orchestrator"}),
            Some((&sessions_dir, third_id, "interactive")),
        );
        assert_eq!(st, 403, "third session must not accept role");

        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/accept",
            &json!({"role": "orchestrator"}),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert_eq!(st, 200, "successor accept failed: {body}");
        assert_eq!(body["result"]["holder"], orch2_addr);
        assert_eq!(body["result"]["epoch"], 2);

        let (st, _) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/handover",
            &json!({"role": "orchestrator", "successor": orch3_addr}),
            Some((&sessions_dir, orch1_id, "interactive")),
        );
        assert_eq!(st, 403, "old holder must no longer hold role");

        // 6. Real approval review + decide via agent.sock + xmsg-executor.
        let lifecycle_call = |payload: &Value| -> Value {
            use std::io::{BufRead, BufReader, Write};
            use std::os::unix::net::UnixStream;
            let mut stream = UnixStream::connect(&lifecycle_sock).unwrap();
            let mut line = serde_json::to_vec(payload).unwrap();
            line.push(b'\n');
            stream.write_all(&line).unwrap();
            stream.flush().unwrap();
            let mut resp = String::new();
            BufReader::new(stream).read_line(&mut resp).unwrap();
            serde_json::from_str(&resp).unwrap()
        };

        let disp = lifecycle_call(&json!({
            "request": {
                "version": 1,
                "request_id": "req-dispatch-1",
                "verb": "dispatch",
                "target": { "kind": "team", "team_id": "team-1" },
                "args": {
                    "brief": "test role approval"
                }
            }
        }));
        assert_eq!(disp["status"], "ok", "dispatch failed: {disp}");
        let exec_session_id = disp["result"]["dispatch"]["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing session_id in {disp}"))
            .to_owned();
        let exec_generation = disp["result"]["receipt"]["admission"]["generation"]
            .as_u64()
            .unwrap_or(1);

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut poll_idx = 0_u64;
        let pending_status = loop {
            poll_idx += 1;
            let st_reply = lifecycle_call(&json!({
                "request": {
                    "version": 1,
                    "request_id": format!("req-status-poll-{poll_idx}"),
                    "verb": "status",
                    "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                    "args": { "max_events": 32, "max_text_bytes": 65536 }
                }
            }));
            assert_eq!(st_reply["status"], "ok", "status failed: {st_reply}");
            let pending = &st_reply["result"]["status"]["attention"]["pending_approval"];
            if pending.is_object() && pending["approval_ref"].is_string() {
                break pending.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for pending approval in status: {st_reply}"
            );
            std::thread::sleep(Duration::from_millis(50));
        };

        let approval_id = pending_status["approval_ref"].as_str().unwrap();

        let (st, review_body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/review",
            &json!({
                "session_id": exec_session_id,
                "generation": exec_generation,
                "approval_id": approval_id
            }),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert_eq!(st, 200, "review failed: {review_body}");
        let turn_id = review_body["result"]["turn_id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing turn_id in {review_body}"));
        let op_digest = review_body["result"]["operation_digest"]
            .as_str()
            .unwrap_or_else(|| panic!("missing operation_digest in {review_body}"));

        // Old holder (orch-1) cannot decide.
        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": exec_session_id,
                "generation": exec_generation,
                "turn_id": turn_id,
                "approval_id": approval_id,
                "operation_digest": op_digest,
                "option_id": "once"
            }),
            Some((&sessions_dir, orch1_id, "interactive")),
        );
        assert!(
            st == 400 || st == 403,
            "old holder must not decide approval: {st} {body}"
        );

        // Subagent of the current holder (orch-2) must not decide.
        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": exec_session_id,
                "generation": exec_generation,
                "turn_id": turn_id,
                "approval_id": approval_id,
                "operation_digest": op_digest,
                "option_id": "once"
            }),
            Some((&sessions_dir, orch2_id, "subagent")),
        );
        assert_eq!(
            st, 403,
            "subagent of current holder must not decide approval: {st} {body}"
        );

        // Parked session itself and its child must not decide approval.
        for kind in ["interactive", "subagent"] {
            let (st, body) = unix_post_from_child(
                &python,
                &http_sock,
                "/v1/executor/approval/decide",
                &json!({
                    "session_id": exec_session_id,
                    "generation": exec_generation,
                    "turn_id": turn_id,
                    "approval_id": approval_id,
                    "operation_digest": op_digest,
                    "option_id": "once"
                }),
                Some((&sessions_dir, &exec_session_id, kind)),
            );
            assert_eq!(
                st, 403,
                "parked session ({kind}) must not decide approval: {st} {body}"
            );
        }

        // Background main session (`kind: "bg"`) of supported harness is allowed on http.sock.
        let (st, bg_review) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/review",
            &json!({
                "session_id": exec_session_id,
                "generation": exec_generation,
                "approval_id": approval_id
            }),
            Some((&sessions_dir, orch2_id, "bg")),
        );
        assert_eq!(
            st, 200,
            "bg main session review must be allowed: {bg_review}"
        );

        // Changed operation_digest on decide -> refused.
        let (st, bad_dig) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": exec_session_id,
                "generation": exec_generation,
                "turn_id": turn_id,
                "approval_id": approval_id,
                "operation_digest": "0".repeat(64),
                "option_id": "once"
            }),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert!(
            st == 400 || st == 403 || st == 409,
            "changed digest must be refused: {st} {bad_dig}"
        );

        // Current holder (orch-2) decides via agent.sock.
        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": exec_session_id,
                "generation": exec_generation,
                "turn_id": turn_id,
                "approval_id": approval_id,
                "operation_digest": op_digest,
                "option_id": "once"
            }),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert_eq!(st, 200, "current holder decide failed: {body}");

        // Verify status reports LastDecisionSummary with decider == "role:orchestrator".
        let st_reply = lifecycle_call(&json!({
            "request": {
                "version": 1,
                "request_id": "req-status-1",
                "verb": "status",
                "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                "args": { "max_events": 32, "max_text_bytes": 65536 }
            }
        }));
        assert_eq!(st_reply["status"], "ok", "status failed: {st_reply}");
        let last_dec = &st_reply["result"]["status"]["attention"]["last_decision"];
        assert_eq!(
            last_dec["decider"],
            json!({
                "kind": "role",
                "door": "approval_channel",
                "role": "orchestrator",
                "session": orch2_addr,
                "epoch": 2
            })
        );

        // 7. CLI smoke check: xmsg approval subcommands exist and --yes is rejected.
        let help_out = Command::new(XMSG_BIN)
            .args(["approval", "--help"])
            .output()
            .unwrap();
        assert!(help_out.status.success());
        let help_txt = String::from_utf8_lossy(&help_out.stdout);
        for sub in ["review", "decide", "handover", "withdraw", "accept"] {
            assert!(help_txt.contains(sub), "missing subcommand {sub}");
        }
        let yes_out = Command::new(XMSG_BIN)
            .args(["approval", "decide", "--yes"])
            .output()
            .unwrap();
        assert!(!yes_out.status.success(), "--yes must not be accepted");

        // 8. Registered service (daemon/svc) cannot hold or use the role on http.sock, even with a pending handover.
        let (st, svc_ho) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/handover",
            &json!({"role": "orchestrator", "successor": format!("worker@{node_name}")}),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert_eq!(st, 200, "handover to service address failed: {svc_ho}");
        let svc_script = r#"
import json, socket, sys, urllib.request
reg_sock, http_sock = sys.argv[1], sys.argv[2]
rs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
rs.connect(reg_sock)
rs.sendall(b'{"harness":"svc","name":"worker"}\n')
buf = b""
while b"\n" not in buf:
    buf += rs.recv(4096)
reg = json.loads(buf.split(b"\n", 1)[0])
assert reg.get("status") == "ok", reg
body = b'{"role":"orchestrator"}'
hs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
hs.connect(http_sock)
hs.sendall(
    b"POST /v1/executor/role/accept HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: "
    + str(len(body)).encode()
    + b"\r\nConnection: close\r\n\r\n"
    + body
)
chunks = []
while True:
    c = hs.recv(4096)
    if not c: break
    chunks.append(c)
raw = b"".join(chunks).decode()
status = int(raw.split(" ", 2)[1])
print(json.dumps({"status": status, "body": raw}))
"#;
        let svc_out = Command::new(&python)
            .args(["-c", svc_script])
            .arg(&reg_sock)
            .arg(&http_sock)
            .output()
            .unwrap();
        assert!(
            svc_out.status.success(),
            "svc probe failed: {}",
            String::from_utf8_lossy(&svc_out.stderr)
        );
        let svc_val: Value = serde_json::from_slice(&svc_out.stdout).unwrap();
        assert_eq!(
            svc_val["status"], 403,
            "registered service must be refused: {svc_val}"
        );

        // 9. Cleanly stop execution and wait for supervisor/harness to exit.
        // First test role-decided compaction and expired request on this live execution.
        // Wait until the decided turn ends so compaction can prepare.
        let turn_deadline = Instant::now() + Duration::from_secs(10);
        let mut turn_poll = 0_u64;
        loop {
            turn_poll += 1;
            let st_reply = lifecycle_call(&json!({
                "request": {
                    "version": 1,
                    "request_id": format!("req-turn-poll-{turn_poll}"),
                    "verb": "status",
                    "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                    "args": { "max_events": 16, "max_text_bytes": 4096 }
                }
            }));
            let state = st_reply["result"]["status"]["state"].as_str().unwrap_or("");
            if matches!(state, "background" | "ended" | "idle") {
                break;
            }
            assert!(
                Instant::now() < turn_deadline,
                "timed out waiting for turn end before compaction: {st_reply}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        // 9a. Role-decided compaction through real binaries.
        {
            use xmsg::client::session_controls::{
                Command as ScCommand, CommandAction, CompactCommandArgs, ExecutionRef,
                SessionControlFrame, SessionControlOp,
            };
            let prep_frame = SessionControlFrame {
                session_control: SessionControlOp::Prepare(ScCommand {
                    operation_id: "op-compact-role-1".into(),
                    action: CommandAction::Compact(Box::new(CompactCommandArgs {
                        execution: ExecutionRef {
                            node: "cortex".into(),
                            session_id: exec_session_id.clone(),
                            generation: exec_generation,
                            turn_id: None,
                        },
                        expected_context_epoch: 1,
                        capability_revision: 1u64.to_le_bytes().to_vec(),
                        reason: "operator".into(),
                    })),
                }),
                caller_context: None,
                remote: None,
            };
            let prep_reply = lifecycle_call(&serde_json::to_value(&prep_frame).unwrap());
            let prep = prep_reply
                .get("result")
                .and_then(|r| r.get("prepared"))
                .unwrap_or_else(|| panic!("compaction prepare failed: {prep_reply}"));
            let st_c = lifecycle_call(&json!({
                "request": {
                    "version": 1,
                    "request_id": "req-status-compact-1",
                    "verb": "status",
                    "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                    "args": { "max_events": 16, "max_text_bytes": 4096 }
                }
            }));
            let compact_approval_id = st_c["result"]["status"]["attention"]["pending_approval"]
                ["approval_ref"]
                .as_str()
                .unwrap_or_else(|| panic!("missing compaction pending_approval in {st_c}"));

            let (st, c_rev) = unix_post_from_child(
                &python,
                &http_sock,
                "/v1/executor/approval/review",
                &json!({
                    "session_id": exec_session_id,
                    "generation": exec_generation,
                    "approval_id": compact_approval_id
                }),
                Some((&sessions_dir, orch2_id, "interactive")),
            );
            assert_eq!(st, 200, "role compaction review failed: {c_rev}");
            let c_turn = c_rev["result"]["turn_id"]
            .as_str()
            .unwrap_or_else(|| panic!("missing turn_id in compaction review: {c_rev}; compact_approval_id={compact_approval_id}; prep={prep}"));
            let c_dig = c_rev["result"]["operation_digest"]
                .as_str()
                .unwrap_or_else(|| {
                    panic!("missing operation_digest in compaction review: {c_rev}")
                });

            let (st, c_dec) = unix_post_from_child(
                &python,
                &http_sock,
                "/v1/executor/approval/decide",
                &json!({
                    "session_id": exec_session_id,
                    "generation": exec_generation,
                    "turn_id": c_turn,
                    "approval_id": compact_approval_id,
                    "operation_digest": c_dig,
                    "option_id": "allow_once"
                }),
                Some((&sessions_dir, orch2_id, "interactive")),
            );
            assert_eq!(st, 200, "role compaction decide failed: {c_dec}");

            let commit_frame = json!({
                "session_control": {
                    "commit": prep
                }
            });
            let commit_reply = lifecycle_call(&commit_frame);
            assert!(
                commit_reply.get("result").is_some(),
                "role-decided compaction commit failed: {commit_reply}"
            );
        }

        // 9b. Expired request through real binaries.
        {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let exp_send = lifecycle_call(&json!({
                "request": {
                    "version": 1,
                    "request_id": "req-send-expire-1",
                    "verb": "send",
                    "target": { "kind": "session", "session_id": exec_session_id },
                    "args": { "text": "expire approval" },
                    "deadline": now_secs + 2
                }
            }));
            assert_eq!(exp_send["status"], "ok", "expire send failed: {exp_send}");

            let exp_deadline = Instant::now() + Duration::from_secs(10);
            let mut exp_poll = 0_u64;
            let exp_pending = loop {
                exp_poll += 1;
                let st_reply = lifecycle_call(&json!({
                    "request": {
                        "version": 1,
                        "request_id": format!("req-exp-poll-{exp_poll}"),
                        "verb": "status",
                        "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                        "args": { "max_events": 16, "max_text_bytes": 4096 }
                    }
                }));
                let pending = &st_reply["result"]["status"]["attention"]["pending_approval"];
                if pending.is_object()
                    && pending["approval_ref"]
                        .as_str()
                        .is_some_and(|r| r != approval_id)
                {
                    break pending.clone();
                }
                assert!(
                    Instant::now() < exp_deadline,
                    "timed out waiting for expiring approval: {st_reply}"
                );
                std::thread::sleep(Duration::from_millis(50));
            };
            let exp_id = exp_pending["approval_ref"].as_str().unwrap();
            let (st, exp_rev) = unix_post_from_child(
                &python,
                &http_sock,
                "/v1/executor/approval/review",
                &json!({
                    "session_id": exec_session_id,
                    "generation": exec_generation,
                    "approval_id": exp_id
                }),
                Some((&sessions_dir, orch2_id, "interactive")),
            );
            assert_eq!(st, 200, "expiring review failed: {exp_rev}");
            let exp_turn = exp_rev["result"]["turn_id"].as_str().unwrap();
            let exp_dig = exp_rev["result"]["operation_digest"].as_str().unwrap();

            std::thread::sleep(Duration::from_secs(3));
            let (st, exp_dec) = unix_post_from_child(
                &python,
                &http_sock,
                "/v1/executor/approval/decide",
                &json!({
                    "session_id": exec_session_id,
                    "generation": exec_generation,
                    "turn_id": exp_turn,
                    "approval_id": exp_id,
                    "operation_digest": exp_dig,
                    "option_id": "once"
                }),
                Some((&sessions_dir, orch2_id, "interactive")),
            );
            assert!(
                st == 400 || st == 403 || st == 409 || st == 410,
                "expired request must be refused: {st} {exp_dec}"
            );
        }

        // 10. Cleanly stop execution and wait for supervisor/harness to exit.
        let _ = lifecycle_call(&json!({
            "request": {
                "version": 1,
                "request_id": "req-stop-1",
                "verb": "stop",
                "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                "args": {}
            }
        }));
        let stop_deadline = Instant::now() + Duration::from_secs(10);
        let mut stop_poll = 0_u64;
        loop {
            stop_poll += 1;
            let st_reply = lifecycle_call(&json!({
                "request": {
                    "version": 1,
                    "request_id": format!("req-stop-poll-{stop_poll}"),
                    "verb": "status",
                    "target": { "kind": "execution", "session_id": exec_session_id, "generation": exec_generation },
                    "args": { "max_events": 16, "max_text_bytes": 4096 }
                }
            }));
            let state = st_reply["result"]["status"]["state"].as_str().unwrap_or("");
            if matches!(state, "stopped" | "ended") {
                break;
            }
            assert!(
                Instant::now() < stop_deadline,
                "timed out waiting for execution stop: {st_reply}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        // 11. Role removed from the policy file with a restart (and re-added on next restart).
        drop(_exec_guard);
        for s in [&approval_sock, &lifecycle_sock, &owner_sock] {
            let _ = std::fs::remove_file(s);
        }
        let mut cfg_drop = exec_cfg.clone();
        cfg_drop["control"]["revision"] = json!(2);
        cfg_drop["control"]["approval"]["approvers"] = json!([{"kind": "operator"}]);
        write_private(&exec_cfg_path, cfg_drop.to_string().as_bytes());
        let mut exec_child2 = Command::new(&executor)
            .args(["serve", "--config"])
            .arg(&exec_cfg_path)
            .scrub_agy_env()
            .env("HOME", &home)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_socket(&approval_sock, &mut exec_child2, "xmsg-executor-rev2");
        let _exec_guard2 = ChildGuard(exec_child2);

        let (st, drop_body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/handover",
            &json!({"role": "orchestrator", "successor": orch3_addr}),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert_eq!(
            st, 403,
            "role removed from policy file must refuse handover: {drop_body}"
        );

        drop(_exec_guard2);
        for s in [&approval_sock, &lifecycle_sock, &owner_sock] {
            let _ = std::fs::remove_file(s);
        }
        let mut cfg_readd = exec_cfg.clone();
        cfg_readd["control"]["revision"] = json!(3);
        write_private(&exec_cfg_path, cfg_readd.to_string().as_bytes());
        let mut exec_child3 = Command::new(&executor)
            .args(["serve", "--config"])
            .arg(&exec_cfg_path)
            .scrub_agy_env()
            .env("HOME", &home)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_socket(&approval_sock, &mut exec_child3, "xmsg-executor-rev3");
        let _exec_guard3 = ChildGuard(exec_child3);

        let (st, readd_body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/handover",
            &json!({"role": "orchestrator", "successor": orch3_addr}),
            Some((&sessions_dir, orch2_id, "interactive")),
        );
        assert_eq!(
            st, 403,
            "re-adding role after policy file dropped it must not restore old holder: {readd_body}"
        );
    }

    #[test]
    fn approver_role_forward_lost_reply_and_refusal() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let Some(python) = find_on_path("python3") else {
            return;
        };
        let dir = tempfile::Builder::new()
            .prefix("xm-role-err-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        let xdg_state = root.join("state");
        let xdg_rt = root.join("rt");
        let xdg_cfg = root.join("cfg");
        let sessions_dir = home.join(".claude/sessions");
        for p in [&home, &xdg_state, &xdg_rt, &xdg_cfg, &sessions_dir] {
            private_dir(p);
        }
        let approval_cred = root.join("approval.cred");
        write_private(&approval_cred, &[b'a'; 40]);
        let approval_sock = root.join("approval.sock");
        let listener = UnixListener::bind(&approval_sock).unwrap();
        fs::set_permissions(&approval_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let mode = Arc::new(AtomicUsize::new(0)); // 0=lost reply, 1=grant_denied
        let mode_srv = mode.clone();
        std::thread::spawn(move || {
            let pend = json!({
                "approval_id": "a1",
                "binding": { "identity": { "session_id": "s1", "generation": 1 } },
                "turn_id": "t1",
                "operation_digest": "d1",
                "policy_revision": 1,
                "expires_at": 2_000_000_000_i64,
                "options": [{ "option_id": "once", "kind": "allow_once" }]
            });
            for stream in listener.incoming().flatten() {
                let mut r = BufReader::new(stream);
                let mut _proof = String::new();
                let mut body = String::new();
                if r.read_line(&mut _proof).is_err() || r.read_line(&mut body).is_err() {
                    continue;
                }
                let Ok(q) = serde_json::from_str::<Value>(&body) else {
                    continue;
                };
                let mut stream = r.into_inner();
                if q.get("operation").and_then(|v| v.as_str()) == Some("approval_review") {
                    let _ = writeln!(stream, "{}", json!({"status":"ok","result":pend}));
                } else if mode_srv.load(Ordering::SeqCst) == 1 {
                    let _ = writeln!(stream, r#"{{"status":"error","code":"grant_denied"}}"#);
                }
                // mode 0: close without replying (lost reply after frame sent)
            }
        });

        let http_sock = xdg_rt.join("http.sock");
        let daemon_db = xdg_state.join("xmsg/xmsg.db");
        private_dir(daemon_db.parent().unwrap());
        let mut daemon_child = spawn::command(XMSG_BIN)
            .scrub_agy_env()
            .args([
                "serve",
                "--db-path",
                daemon_db.to_str().unwrap(),
                "--http-sock",
                http_sock.to_str().unwrap(),
                "--sessions-dir",
                sessions_dir.to_str().unwrap(),
                "--executor-forward-socket",
                root.join("lifecycle.sock").to_str().unwrap(),
                "--approval-socket",
                approval_sock.to_str().unwrap(),
                "--approval-credential-file",
                approval_cred.to_str().unwrap(),
            ])
            .env("HOME", &home)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_rt)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_socket(&http_sock, &mut daemon_child, "xmsg serve");
        let _daemon_guard = ChildGuard(daemon_child);

        let caller_id = "0199cecf-0009-7000-8000-000000000009";
        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": "s1",
                "generation": 1,
                "turn_id": "t1",
                "approval_id": "a1",
                "operation_digest": "d1",
                "option_id": "once"
            }),
            Some((&sessions_dir, caller_id, "interactive")),
        );
        assert_eq!(
            st, 504,
            "lost reply on decide must be 504 effect_unknown: {body}"
        );
        assert_eq!(body["error"], "effect_unknown");

        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/role/accept",
            &json!({ "role": "orchestrator" }),
            Some((&sessions_dir, caller_id, "interactive")),
        );
        assert_eq!(
            st, 504,
            "lost reply on accept must be 504 effect_unknown: {body}"
        );
        assert_eq!(body["error"], "effect_unknown");

        mode.store(1, Ordering::SeqCst);
        let (st, body) = unix_post_from_child(
            &python,
            &http_sock,
            "/v1/executor/approval/decide",
            &json!({
                "session_id": "s1",
                "generation": 1,
                "turn_id": "t1",
                "approval_id": "a1",
                "operation_digest": "d1",
                "option_id": "once"
            }),
            Some((&sessions_dir, caller_id, "interactive")),
        );
        assert_eq!(st, 403, "executor refusal must be 403, not 502: {body}");
        assert_eq!(body["error"], "grant_denied");
    }
}
