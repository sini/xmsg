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

fn run_scenario(scenario: &str) {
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
        // Short base: socket paths stay inside the sun_path budget.
        .tempdir_in("/tmp")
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
        .env("SCENARIO", scenario)
        .output()
        .expect("run claude e2e_driver.py");

    assert!(
        out.status.success(),
        "claude_compact scenario={scenario} failed (rc={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn claude_compact_two_terminal_pty_e2e() {
    run_scenario("manual_boundary");
}

#[test]
fn claude_compact_noop_success_e2e() {
    run_scenario("noop_success");
}

#[test]
fn claude_compact_auto_boundary_e2e() {
    run_scenario("auto_boundary");
}

#[test]
fn claude_compact_other_session_boundary_e2e() {
    run_scenario("other_session_boundary");
}

#[test]
fn claude_compact_process_exit_and_restart_e2e() {
    run_scenario("process_exit_and_restart");
}

#[test]
fn claude_compact_withdrawn_between_prepare_and_commit_e2e() {
    run_scenario("withdrawn");
}

#[test]
fn claude_compact_queued_message_arrives_after_e2e() {
    run_scenario("queued_message");
}

#[test]
fn claude_compact_version_mismatch_leaves_session_usable_e2e() {
    run_scenario("version_mismatch");
}

const E2E_DRIVER_PY: &str = r##"import fcntl, hashlib, json, os, pty, re, select, socket, subprocess, sys, termios, time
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
prompt_log_file = ROOT / "prompt_texts.log"
queued_flag_file = ROOT / "queued_sent.flag"
SCENARIO = os.environ.get("SCENARIO", "manual_boundary")

fake_adapter.write_text(f"""#!{PYTHON_BIN}
import json, os, sys, time
from pathlib import Path

COMPACT_FILE = Path({str(compact_count_file)!r})
SEEN_FILE = Path({str(ROOT / "adapter_seen.log")!r})
PROMPT_LOG = Path({str(prompt_log_file)!r})
QUEUED_FLAG = Path({str(queued_flag_file)!r})
SCENARIO = {SCENARIO!r}

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    with SEEN_FILE.open("a") as f:
        f.write(line + "\\n")
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        ver = "0.0.1-mismatch" if SCENARIO == "version_mismatch" else "0.108.0"
        send({{
            "jsonrpc": "2.0",
            "id": rid,
            "result": {{
                "protocolVersion": 1,
                "agentInfo": {{"name": "claude-agent-acp", "version": ver}},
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
        with PROMPT_LOG.open("a") as pf:
            pf.write(text + "\\n")
        if text == "/compact":
            cnt = int(COMPACT_FILE.read_text().strip()) + 1
            COMPACT_FILE.write_text(str(cnt))
            now_ms = int(time.time() * 1000)
            if SCENARIO == "process_exit_and_restart":
                sys.exit(0)
            if SCENARIO == "queued_message":
                for _ in range(100):
                    if QUEUED_FLAG.exists():
                        break
                    time.sleep(0.05)
            if SCENARIO in ("manual_boundary", "queued_message"):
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
                            "rawOutput": {{"trigger": "manual", "postTokens": 4200}},
                            "_meta": {{"claudeCode": {{"toolName": "compact", "timestamp": now_ms}}}}
                        }}
                    }}
                }})
            elif SCENARIO == "auto_boundary":
                send({{
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {{
                        "sessionId": "thread-claude-1",
                        "update": {{
                            "sessionUpdate": "tool_call",
                            "toolCallId": "compact-boundary-auto-1",
                            "title": "Compacting conversation",
                            "kind": "other",
                            "status": "completed",
                            "rawOutput": {{"trigger": "auto", "postTokens": 4200}},
                            "_meta": {{"claudeCode": {{"toolName": "compact", "timestamp": now_ms}}}}
                        }}
                    }}
                }})
            elif SCENARIO == "other_session_boundary":
                send({{
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {{
                        "sessionId": "other-session",
                        "update": {{
                            "sessionUpdate": "tool_call",
                            "toolCallId": "compact-boundary-other-1",
                            "title": "Compacting conversation",
                            "kind": "other",
                            "status": "completed",
                            "rawOutput": {{"trigger": "manual", "postTokens": 4200}},
                            "_meta": {{"claudeCode": {{"toolName": "compact", "timestamp": now_ms}}}}
                        }}
                    }}
                }})
            send({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}})
        elif text == "withdraw-compact":
            send({{
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {{
                    "sessionId": "thread-claude-1",
                    "update": {{
                        "sessionUpdate": "available_commands_update",
                        "availableCommands": [{{"name": "help", "description": "Help"}}]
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
            {"principal": "owner", "verb": "send", "target": {"kind": "team", "team_id": "team-claude-acp"}},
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
                "lifecycle_verbs": ["stop", "status", "compact", "send"],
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

    if SCENARIO == "version_mismatch":
        deadline = time.time() + 15
        pre_out = ""
        while time.time() < deadline:
            st = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
            pre_out = st.stdout.strip()
            if st.returncode == 0 and "method_not_advertised" in pre_out:
                break
            time.sleep(0.1)
        assert "method_not_advertised" in pre_out, f"expected unsupported on version mismatch: {pre_out!r}"
        s_ok = call_lifecycle({"version": 1, "request_id": "req-mismatch-send", "verb": "send", "target": {"kind": "execution", "session_id": session_id, "generation": 1}, "args": {"text": "still-alive"}})
        assert s_ok["status"] == "ok" and s_ok["result"]["receipt"]["authorization"]["state"] == "allowed", s_ok
        deadline = time.time() + 10
        while time.time() < deadline:
            if prompt_log_file.exists() and "still-alive" in prompt_log_file.read_text():
                break
            time.sleep(0.05)
        assert prompt_log_file.exists() and "still-alive" in prompt_log_file.read_text(), "session refused on version mismatch"
        raise SystemExit(0)

    # A new session is Idle for a moment before its seed turn starts. The turn is marked active
    # before the prompt is sent, so an Idle seen after the prompt means the seed turn is over.
    deadline = time.time() + 15
    while time.time() < deadline:
        if prompt_log_file.exists() and "rehearsal seed" in prompt_log_file.read_text():
            break
        time.sleep(0.02)
    assert prompt_log_file.exists() and "rehearsal seed" in prompt_log_file.read_text(), "the seed prompt never arrived"

    # Wait until xmsg session status reports supported and Idle
    deadline = time.time() + 15
    pre_out = ""
    while time.time() < deadline:
        st = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
        pre_out = st.stdout.strip()
        if st.returncode == 0 and "compact supported (Idle)" in pre_out:
            break
        time.sleep(0.1)
    seen_log = (ROOT / "adapter_seen.log").read_text() if (ROOT / "adapter_seen.log").exists() else ""
    assert "compact supported (Idle)" in pre_out, f"unexpected pre-status: {pre_out!r} seen={seen_log!r}"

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
            try:
                buf_a += os.read(master_a, 4096)
            except OSError:
                break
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

    if SCENARIO == "withdrawn":
        w = call_lifecycle({"version": 1, "request_id": "req-withdraw", "verb": "send", "target": {"kind": "execution", "session_id": session_id, "generation": 1}, "args": {"text": "withdraw-compact"}})
        assert w["status"] == "ok", w
        deadline = time.time() + 10
        st_w_out = ""
        while time.time() < deadline:
            st_w = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
            st_w_out = st_w.stdout.strip()
            if "method_not_advertised" in st_w_out:
                break
            time.sleep(0.05)
        assert "method_not_advertised" in st_w_out, f"compact not withdrawn before commit: {st_w_out!r} w={w!r} log={(ROOT / 'executor.log').read_text()}"

    # Back in Terminal A: type yes
    os.write(master_a, b"yes\n")
    if SCENARIO == "queued_message":
        deadline = time.time() + 10
        while time.time() < deadline:
            if compact_count_file.read_text().strip() == "1":
                break
            time.sleep(0.02)
        assert compact_count_file.read_text().strip() == "1", "expected /compact in flight"
        q = call_lifecycle({"version": 1, "request_id": "req-queued", "verb": "send", "target": {"kind": "execution", "session_id": session_id, "generation": 1}, "args": {"text": "queued-during-compact"}})
        assert q["status"] == "ok", q
        queued_flag_file.write_text("1")

    while proc_a.poll() is None:
        r, _, _ = select.select([master_a], [], [], 0.1)
        if r:
            try:
                buf_a += os.read(master_a, 4096)
            except OSError:
                break
    rc_a = proc_a.wait(timeout=5)
    while True:
        r, _, _ = select.select([master_a], [], [], 0.05)
        if not r:
            break
        try:
            chunk = os.read(master_a, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf_a += chunk
    os.close(master_a)
    out_a = buf_a.decode(errors="replace")

    if SCENARIO == "withdrawn":
        assert rc_a != 0, f"expected refusal when withdrawn, got rc=0: {out_a}"
        assert compact_count_file.read_text().strip() == "0", f"expected 0 /compact prompts when withdrawn, got {compact_count_file.read_text()!r}"
    elif SCENARIO == "process_exit_and_restart":
        assert ("compaction submitted (completion unknown)" in out_a) or ("outcome unknown" in out_a), f"expected unknown on exit, got rc={rc_a}: {out_a}"
        assert compact_count_file.read_text().strip() == "1", compact_count_file.read_text()
        srv.terminate()
        srv.wait(timeout=5)
        srv = subprocess.Popen([EXEC_BIN, "serve", "--config", str(cfg_path)], stdout=srv_log, stderr=subprocess.STDOUT)
        for _ in range(100):
            if lifecycle_sock.exists() and approval_sock.exists():
                break
            time.sleep(0.05)
        st_r = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
        assert "context epoch 2" not in st_r.stdout, f"unexpected epoch 2 after exit/restart: {st_r.stdout!r}"
        assert compact_count_file.read_text().strip() == "1", f"must not resend on restart: {compact_count_file.read_text()!r}"
    elif SCENARIO in ("noop_success", "auto_boundary", "other_session_boundary"):
        assert rc_a == 0 and "compaction submitted (completion unknown)" in out_a, f"expected submitted/unknown for {SCENARIO}, got rc={rc_a}: {out_a}"
        assert compact_count_file.read_text().strip() == "1", compact_count_file.read_text()
        st_u = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
        assert "context epoch 1" in st_u.stdout and "compact supported (Idle)" in st_u.stdout, f"session must stay usable at epoch 1: {st_u.stdout!r}"
        followup = call_lifecycle({"version": 1, "request_id": "req-followup", "verb": "send", "target": {"kind": "execution", "session_id": session_id, "generation": 1}, "args": {"text": "after-unknown"}})
        assert followup["status"] == "ok", followup
        deadline = time.time() + 10
        while time.time() < deadline:
            if "after-unknown" in prompt_log_file.read_text():
                break
            time.sleep(0.05)
        assert "after-unknown" in prompt_log_file.read_text(), f"session not usable after unknown compact: followup={followup!r} log={(ROOT / 'executor.log').read_text()}"
    else:
        assert rc_a == 0, f"Terminal A failed rc={rc_a}: {out_a}"
        assert ("compaction submitted" in out_a) or ("context compacted (epoch 2)" in out_a), out_a
        deadline = time.time() + 10
        post_out = ""
        while time.time() < deadline:
            st2 = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
            post_out = st2.stdout.strip()
            if st2.returncode == 0 and "context epoch 2" in post_out and "compact supported (Idle)" in post_out:
                break
            time.sleep(0.05)
        assert "context epoch 2" in post_out and "compact supported (Idle)" in post_out, f"unexpected post-status: {post_out!r}"
        assert compact_count_file.read_text().strip() == "1", f"expected 1 /compact prompt on wire, got {compact_count_file.read_text()!r}"
        if SCENARIO == "queued_message":
            deadline = time.time() + 10
            while time.time() < deadline:
                if "queued-during-compact" in prompt_log_file.read_text():
                    break
                time.sleep(0.05)
            lines = [ln for ln in prompt_log_file.read_text().splitlines() if ln]
            assert lines == ["rehearsal seed", "/compact", "queued-during-compact"], f"unexpected prompt order: {lines!r} q={q!r} log={(ROOT / 'executor.log').read_text()}"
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
