use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

const XMSG_BIN: &str = env!("CARGO_BIN_EXE_xmsg");

fn find_on_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|cand| cand.is_file())
}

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

#[test]
fn claude_compact_two_terminal_pty_e2e() {
    let Some(python) = find_on_path("python3").and_then(|p| p.canonicalize().ok()) else {
        if std::env::var_os("XMSG_REQUIRE_EXECUTOR").as_deref() == Some(OsStr::new("1")) {
            panic!("python3 is required here (XMSG_REQUIRE_EXECUTOR=1) but is not on PATH");
        }
        eprintln!("skipped: python3 is not on PATH");
        return;
    };
    let Some(executor) = find_executor_bin().and_then(|p| p.canonicalize().ok()) else {
        eprintln!("skipped: xmsg-executor binary was not found");
        return;
    };

    let dir = tempfile::Builder::new()
        .prefix("xmsg-claude-compact-e2e-")
        .tempdir()
        .expect("tempdir");
    let root = dir.path().canonicalize().expect("canonicalize");
    let driver = root.join("e2e_driver.py");
    std::fs::write(&driver, E2E_DRIVER_PY).expect("write driver");

    let out = Command::new(&python)
        .arg(&driver)
        .env("HOME", &root)
        .env("XMSG_BIN", XMSG_BIN)
        .env("XMSG_EXECUTOR_BIN", &executor)
        .env("PYTHON_BIN", &python)
        .env("ROOT_DIR", &root)
        .output()
        .expect("run claude e2e_driver.py");

    assert!(
        out.status.success(),
        "claude_compact_two_terminal_pty_e2e failed (rc={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const E2E_DRIVER_PY: &str = r##"import fcntl, hashlib, json, os, pty, pwd, re, select, socket, subprocess, sys, termios, time
from pathlib import Path

ROOT = Path(os.environ["ROOT_DIR"])
XMSG_BIN = os.environ["XMSG_BIN"]
EXEC_BIN = os.environ["XMSG_EXECUTOR_BIN"]
PYTHON_BIN = os.environ["PYTHON_BIN"]

os.environ["HOME"] = str(ROOT)
os.environ["XDG_STATE_HOME"] = str(ROOT / "state")
os.environ["XDG_CONFIG_HOME"] = str(ROOT / "config")
os.environ["XDG_DATA_HOME"] = str(ROOT / "data")
os.environ["XDG_RUNTIME_DIR"] = str(ROOT / "xdg-run")
for d in [ROOT / "bin", ROOT / "repo", ROOT / "worktrees", ROOT / "journal", ROOT / "runtime", ROOT / "state", ROOT / "config", ROOT / "data", ROOT / "xdg-run"]:
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
os.chmod(ROOT, 0o700)

subprocess.run(["git", "-C", str(ROOT / "repo"), "init", "-q"], check=True)
subprocess.run(["git", "-C", str(ROOT / "repo"), "config", "user.email", "test@example.com"], check=True)
subprocess.run(["git", "-C", str(ROOT / "repo"), "config", "user.name", "Test"], check=True)
(ROOT / "repo" / "README").write_text("seed\n")
subprocess.run(["git", "-C", str(ROOT / "repo"), "add", "README"], check=True)
subprocess.run(["git", "-C", str(ROOT / "repo"), "commit", "-q", "-m", "seed"], check=True)
base_rev = subprocess.check_output(["git", "-C", str(ROOT / "repo"), "rev-parse", "HEAD"], text=True).strip()

def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

for name, val in [("owner-proof", b"owner-secret-fixture-000000000000"), ("approval-proof", b"approval-secret-fixture-00000000")]:
    p = ROOT / name
    p.write_bytes(val.ljust(32, b"x")[:32])
    os.chmod(p, 0o600)

# Mock claude-agent-acp binary speaking ACP JSON-RPC over stdio
fake_adapter = ROOT / "bin" / "claude-acp-fixture"
compact_count_file = ROOT / "compact_prompts.txt"
compact_count_file.write_text("0")

fake_adapter.write_text(f"""#!{PYTHON_BIN}
import json, sys, time
from pathlib import Path

COMPACT_FILE = Path({str(compact_count_file)!r})

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        send({{
            "jsonrpc": "2.0",
            "id": rid,
            "result": {{
                "protocolVersion": 1,
                "agentCapabilities": {{"loadSession": True, "promptCapabilities": {{"embeddedContext": True, "image": True}}}}
            }}
        }})
    elif method == "session/new":
        send({{
            "jsonrpc": "2.0",
            "id": rid,
            "result": {{
                "sessionId": "thread-claude-1",
                "modes": {{"currentModeId": "default", "availableModes": [{{"id": "default", "name": "Manual"}}]}},
                "configOptions": [{{
                    "id": "model",
                    "type": "select",
                    "currentValue": "claude-sonnet-4-6",
                    "options": [{{"value": "claude-sonnet-4-6", "name": "Sonnet"}}]
                }}]
            }}
        }})
        send({{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": "thread-claude-1",
                "update": {{
                    "sessionUpdate": "available_commands_update",
                    "availableCommands": [
                        {{"name": "help", "description": "Help"}},
                        {{"name": "compact", "description": "Compact conversation history"}}
                    ]
                }}
            }}
        }})
    elif method == "session/set_mode":
        mode_id = req["params"]["modeId"]
        send({{"jsonrpc": "2.0", "id": rid, "result": {{}}}})
        send({{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": "thread-claude-1",
                "update": {{"sessionUpdate": "current_mode_update", "currentModeId": mode_id}}
            }}
        }})
    elif method == "session/set_config_option":
        send({{
            "jsonrpc": "2.0",
            "id": rid,
            "result": {{
                "configOptions": [{{
                    "id": "model",
                    "type": "select",
                    "currentValue": req["params"]["value"],
                    "options": [{{"value": "claude-sonnet-4-6", "name": "Sonnet"}}]
                }}]
            }}
        }})
    elif method == "session/prompt":
        prompt = req["params"]["prompt"]
        text = prompt[0]["text"]
        if text == "/compact":
            cnt = int(COMPACT_FILE.read_text().strip()) + 1
            COMPACT_FILE.write_text(str(cnt))
            now_ms = int(time.time() * 1000)
            send({{
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {{
                    "sessionId": "thread-claude-1",
                    "update": {{
                        "sessionUpdate": "tool_call",
                        "toolCallId": "compact-boundary-e2e-1",
                        "title": "Compacting conversation",
                        "kind": "other",
                        "status": "completed",
                        "_meta": {{"claudeCode": {{"toolName": "compact_boundary", "timestamp": now_ms, "postTokens": 4200}}}}
                    }}
                }}
            }})
            send({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}})
        else:
            send({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}})
    elif method == "session/close":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{}}}})
        break
""")
os.chmod(fake_adapter, 0o700)

native_dummy = ROOT / "bin" / "native-dummy"
native_dummy.write_text("#!/bin/sh\nexit 0\n")
os.chmod(native_dummy, 0o700)

resolved = {
    "harness": "claude",
    "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"},
    "environment": {
        "id": "claude-headless",
        "executor": "local",
        "host": "cortex",
        "project": "proj",
        "profile": "safe-acp",
        "backend": "headless",
    },
    "profile": {
        "mode": "safe",
        "owner_selection_required": False,
        "protections": {
            "hard_denials": {"state": "unknown", "reason": "e2e"},
            "approval_checkpoints": {"state": "unknown", "reason": "e2e"},
        },
    },
    "qualification": {
        "pin_id": "claude-acp-v1",
        "adapter_version": "0.108.0",
        "runtime_version": "2.1.327",
        "protocol_version": 1,
        "profile": "safe",
        "native_mode": "default",
        "review_mode": "approval_channel_only",
        "protocol_schema": "acp-v1",
        "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"},
        "effective_config_digest": "0" * 64,
    },
    "workspace": {
        "repo_identity": "repo",
        "base_revision": base_rev,
        "destination_selector": "owned",
        "context_refs": [],
        "patch_ref": None,
    },
    "required_capabilities": [],
    "budget": {
        "worker_slots": 1,
        "reviewer_slots": 0,
        "max_wall_ms": 60000,
        "max_content_bytes": 1048576,
        "max_prompt_turns": 4,
    },
}

lifecycle_sock = ROOT / "lifecycle.sock"
approval_sock = ROOT / "approval.sock"

cfg = {
    "version": 1,
    "owner_trust": True,
    "control": {
        "revision": 2,
        "local_host": "cortex",
        "compact_codex_enabled": False,
        "compact_claude_enabled": True,
        "grants": [
            {"principal": "owner", "verb": "dispatch", "target": {"kind": "team", "team_id": "team-claude-acp"}},
            {"principal": "owner", "verb": "status", "target": {"kind": "node_sessions"}},
            {"principal": "owner", "verb": "stop", "target": {"kind": "node_sessions"}},
            {"principal": "owner", "verb": "compact", "target": {"kind": "team", "team_id": "team-claude-acp"}},
            {"principal": "owner", "verb": "approve", "target": {"kind": "node_sessions"}},
        ],
        "profiles": [
            {
                "id": "safe-acp",
                "revision": "1",
                "project": "proj",
                "harness": "claude",
                "environment": "claude-headless",
                "mode": "safe",
                "enabled": True,
                "owner_selected": False,
            }
        ],
        "defaults": [
            {
                "team_id": "team-claude-acp",
                "profile_id": "safe-acp",
                "lifecycle_verbs": ["stop", "status", "compact"],
                "resolved": resolved,
            }
        ],
        "approval": {
            "approvers": [{"kind": "operator"}],
            "notify": [],
        },
    },
    "programs": [
        {
            "pin_id": "claude-acp-v1",
            "adapter": {"path": str(fake_adapter), "sha256": sha256_file(fake_adapter)},
            "native": {"path": str(native_dummy), "sha256": sha256_file(native_dummy)},
            "arguments": [],
            "native_mode": "default",
            "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"},
            "native_model_id": "claude-sonnet-4-6",
            "terminal": None,
        }
    ],
    "bus": {
        "node": "cortex",
        "register_socket": str(ROOT / "bus-register.sock"),
        "agent_socket": str(ROOT / "bus-agent.sock"),
    },
    "workspaces": [
        {
            "repo_id": "repo",
            "repository": str(ROOT / "repo"),
            "approved_root": str(ROOT / "worktrees"),
            "base_revision": base_rev,
            "destination_selector": "owned",
        }
    ],
    "launch_environment": {
        "search_path": [p for p in os.environ.get("PATH", "/usr/bin:/bin").split(":") if os.path.isabs(p) and os.path.isdir(p)][:32],
        "account_home": pwd.getpwuid(os.getuid()).pw_dir,
        "pass_env": ["LANG"],
    },
    "multiplexers": [],
    "paths": {
        "journal": str(ROOT / "journal" / "executor.sqlite"),
        "runtime_root": str(ROOT / "runtime"),
        "lifecycle_socket": str(lifecycle_sock),
        "owner_socket": str(ROOT / "owner.sock"),
        "approval_socket": str(approval_sock),
        "attribution_socket": str(ROOT / "attribution.sock"),
        "owner_credential_file": str(ROOT / "owner-proof"),
        "approval_credential_file": str(ROOT / "approval-proof"),
    },
}

cfg_path = ROOT / "config.json"
cfg_path.write_text(json.dumps(cfg, indent=2))
os.chmod(cfg_path, 0o600)

srv_log = (ROOT / "executor.log").open("w")
srv = subprocess.Popen([EXEC_BIN, "serve", "--config", str(cfg_path)], stdout=srv_log, stderr=subprocess.STDOUT)

def call_lifecycle(req_obj):
    frame = {"request": req_obj}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(str(lifecycle_sock))
        s.sendall((json.dumps(frame) + "\n").encode())
        s.shutdown(socket.SHUT_WR)
        buf = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
        return json.loads(buf.decode())

def attach_ctty(slave_fd):
    os.setsid()
    fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

def run_pty(cmd, interact_fn, timeout=15):
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        cmd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        preexec_fn=lambda: attach_ctty(slave),
    )
    os.close(slave)
    buf = b""
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                interact_fn(master, buf)
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=5)
        return rc, buf.decode(errors="replace")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)

session_id = None
try:
    for _ in range(100):
        if lifecycle_sock.exists() and approval_sock.exists():
            break
        if srv.poll() is not None:
            raise AssertionError(f"executor exited early: rc={srv.returncode} log={(ROOT / 'executor.log').read_text()}")
        time.sleep(0.05)

    disp = call_lifecycle(
        {
            "version": 1,
            "request_id": "req-dispatch-claude-e2e",
            "verb": "dispatch",
            "target": {"kind": "team", "team_id": "team-claude-acp"},
            "args": {"brief": "rehearsal seed"},
        }
    )
    assert disp["status"] == "ok", disp
    assert disp["result"]["receipt"]["authorization"]["state"] == "allowed", disp
    session_id = disp["result"]["dispatch"]["session_id"]

    # Wait until xmsg session status reports supported and Idle
    deadline = time.time() + 15
    pre_out = ""
    while time.time() < deadline:
        st = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
        pre_out = st.stdout.strip()
        if st.returncode == 0 and "compact supported (Idle)" in pre_out:
            break
        time.sleep(0.1)
    st_json = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock), "--json"], capture_output=True, text=True).stdout
    assert "compact supported (Idle)" in pre_out, f"unexpected pre-status: {pre_out!r} json={st_json}"

    # Terminal A: xmsg session compact
    state_a = {"digest": None, "yes_sent": False}
    def interact_a(master, buf):
        txt = buf.decode(errors="replace")
        if state_a["digest"] is None:
            m = re.search(r"Approve ([0-9a-f]{64}) through", txt)
            if m:
                state_a["digest"] = m.group(1)

    master_a, slave_a = pty.openpty()
    proc_a = subprocess.Popen(
        [XMSG_BIN, "session", "compact", f"{session_id}@1", "--socket", str(lifecycle_sock)],
        stdin=slave_a,
        stdout=slave_a,
        stderr=slave_a,
        close_fds=True,
        preexec_fn=lambda: attach_ctty(slave_a),
    )
    os.close(slave_a)
    buf_a = b""
    deadline = time.time() + 10
    while time.time() < deadline and state_a["digest"] is None:
        r, _, _ = select.select([master_a], [], [], 0.05)
        if r:
            buf_a += os.read(master_a, 4096)
            interact_a(master_a, buf_a)
    assert state_a["digest"], f"Terminal A never printed digest: {buf_a.decode(errors='replace')}"
    digest = state_a["digest"]

    # Terminal B: xmsg-executor approval
    state_b = {"confirmed": False}
    def interact_b(master, buf):
        txt = buf.decode(errors="replace")
        if not state_b["confirmed"] and "1: AllowOnce" in txt:
            os.write(master, f"confirm {digest} 1\n".encode())
            state_b["confirmed"] = True

    rc_b, out_b = run_pty([EXEC_BIN, "approval", "--config", str(cfg_path), "--session", session_id, "--generation", "1"], interact_b)
    assert rc_b == 0, f"Terminal B failed rc={rc_b}: {out_b}"
    assert "decision recorded" in out_b, out_b

    # Back in Terminal A: type yes
    os.write(master_a, b"yes\n")
    while proc_a.poll() is None:
        r, _, _ = select.select([master_a], [], [], 0.1)
        if r:
            try:
                buf_a += os.read(master_a, 4096)
            except OSError:
                break
    rc_a = proc_a.wait(timeout=5)
    os.close(master_a)
    out_a = buf_a.decode(errors="replace")
    assert rc_a == 0, f"Terminal A failed rc={rc_a}: {out_a}"
    assert ("compaction submitted" in out_a) or ("context compacted (epoch 2)" in out_a), out_a

    # Poll status until epoch 2 and 1 marker
    deadline = time.time() + 10
    post_out = ""
    while time.time() < deadline:
        st2 = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
        post_out = st2.stdout.strip()
        if st2.returncode == 0 and "context epoch 2" in post_out and "markers 1" in post_out:
            break
        time.sleep(0.05)
    assert "context epoch 2" in post_out and "markers 1" in post_out, f"unexpected post-status: {post_out!r}"
    assert compact_count_file.read_text().strip() == "1", f"expected 1 /compact prompt on wire, got {compact_count_file.read_text()!r}"
finally:
    if session_id:
        try:
            call_lifecycle({"version": 1, "request_id": "req-stop-e2e", "verb": "stop", "target": {"kind": "execution", "session_id": session_id, "generation": 1}, "args": {}})
        except Exception:
            pass
    srv.terminate()
    try:
        srv.wait(timeout=5)
    except subprocess.TimeoutExpired:
        srv.kill()
        srv.wait(timeout=5)
"##;
