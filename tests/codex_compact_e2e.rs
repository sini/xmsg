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
fn codex_compact_two_terminal_pty_e2e() {
    run_e2e_scenario("normal");
}

#[test]
fn codex_compact_reconnect_loses_socket_e2e() {
    run_e2e_scenario("reconnect_live_complete");
}

#[test]
fn codex_compact_oversized_recovery_keeps_live_ws_e2e() {
    run_e2e_scenario("oversized_recovery");
}

#[test]
fn codex_compact_missed_event_reads_the_turn_back_e2e() {
    run_e2e_scenario("missed_event");
}

fn run_e2e_scenario(scenario: &str) {
    let Some(tmux) = find_on_path("tmux").and_then(|p| p.canonicalize().ok()) else {
        if std::env::var_os("XMSG_EXECUTOR_REQUIRE_TMUX").as_deref() == Some(OsStr::new("1")) {
            panic!("tmux is required here (XMSG_EXECUTOR_REQUIRE_TMUX=1) but is not on PATH");
        }
        eprintln!("skipped: tmux is not on PATH");
        return;
    };
    let Some(python) = find_on_path("python3").and_then(|p| p.canonicalize().ok()) else {
        if std::env::var_os("XMSG_REQUIRE_EXECUTOR").as_deref() == Some(OsStr::new("1"))
            || std::env::var_os("XMSG_EXECUTOR_REQUIRE_TMUX").as_deref() == Some(OsStr::new("1"))
        {
            panic!("python3 is required here but is not on PATH");
        }
        eprintln!("skipped: python3 is not on PATH");
        return;
    };
    let Some(executor) = find_executor_bin().and_then(|p| p.canonicalize().ok()) else {
        eprintln!("skipped: xmsg-executor binary was not found");
        return;
    };

    let dir = tempfile::Builder::new()
        .prefix("xmsg-compact-e2e-")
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
        .env("TMUX_BIN", &tmux)
        .env("PYTHON_BIN", &python)
        .env("E2E_ROOT", &root)
        .env("E2E_SCENARIO", scenario)
        .output()
        .expect("run python e2e driver");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "codex_compact e2e ({scenario}) failed (rc={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout,
        stderr
    );
}

const E2E_DRIVER_PY: &str = r####"import fcntl
import hashlib
import json
import os
import pty
import re
import select
import socket
import subprocess
import sys
import termios
import time
from pathlib import Path

ROOT = Path(os.environ["E2E_ROOT"])
os.chmod(ROOT, 0o700)
XMSG_BIN = os.environ["XMSG_BIN"]
EXEC_BIN = os.environ["XMSG_EXECUTOR_BIN"]
TMUX_BIN = os.environ["TMUX_BIN"]
PYTHON_BIN = os.environ["PYTHON_BIN"]

for sub in ["runtime", "bin", "codex-home", "repo", "worktrees"]:
    (ROOT / sub).mkdir(mode=0o700, exist_ok=True)
(ROOT / "journal").mkdir(mode=0o700, exist_ok=True)

repo_dir = ROOT / "repo"
subprocess.run(["git", "-C", str(repo_dir), "init"], check=True, capture_output=True)
subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True, capture_output=True)
subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
subprocess.run(["git", "-C", str(repo_dir), "commit", "--allow-empty", "-m", "init"], check=True, capture_output=True)
base_rev = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

for cred, val in [
    ("owner-proof", b"owner-0123456789abcdef0123456789"),
    ("approval-proof", b"approv-0123456789abcdef012345678"),
]:
    p = ROOT / cred
    p.write_bytes(val.ljust(32, b"x")[:32])
    os.chmod(p, 0o600)

# Mock codex binary: app-server (WebSocket) + --remote TUI
fake_codex = ROOT / "bin" / "codex-fixture"
compact_count_file = ROOT / "compact_starts.txt"
compact_count_file.write_text("0")
turns_list_log = ROOT / "turns_list.log"
turns_list_log.write_text("")
SCENARIO = os.environ.get("E2E_SCENARIO", "normal")

fake_codex.write_text(f"""#!{PYTHON_BIN}
import base64, hashlib, json, os, socket, struct, sys, threading, time
from pathlib import Path

COMPACT_FILE = Path({str(compact_count_file)!r})
TURNS_LIST_LOG = Path({str(turns_list_log)!r})
SCENARIO = {SCENARIO!r}
STATE_LOCK = threading.Lock()
STATE = {{"compact_started": False, "oversized_sent": False, "completion_sent": False, "turn_completed": False}}

def read_ws_text(conn):
    hdr = b""
    while len(hdr) < 2:
        c = conn.recv(2 - len(hdr))
        if not c:
            return None
        hdr += c
    b0, b1 = hdr[0], hdr[1]
    masked = (b1 & 0x80) != 0
    ln = b1 & 0x7f
    if ln == 126:
        ext = b""
        while len(ext) < 2:
            ext += conn.recv(2 - len(ext))
        ln = struct.unpack("!H", ext)[0]
    elif ln == 127:
        ext = b""
        while len(ext) < 8:
            ext += conn.recv(8 - len(ext))
        ln = struct.unpack("!Q", ext)[0]
    mask = b""
    if masked:
        while len(mask) < 4:
            mask += conn.recv(4 - len(mask))
    payload = b""
    while len(payload) < ln:
        c = conn.recv(ln - len(payload))
        if not c:
            return None
        payload += c
    if masked:
        payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    if (b0 & 0x0f) == 0x8:
        return None
    return json.loads(payload.decode())

def write_ws_text(conn, obj):
    data = json.dumps(obj).encode()
    hdr = bytearray([0x81])
    if len(data) < 126:
        hdr.append(len(data))
    elif len(data) < 65536:
        hdr.append(126)
        hdr.extend(struct.pack("!H", len(data)))
    else:
        hdr.append(127)
        hdr.extend(struct.pack("!Q", len(data)))
    conn.sendall(bytes(hdr) + data)

args = sys.argv[1:]
if args[0] == "app-server":
    endpoint = args[2].removeprefix("unix://")
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(endpoint)
    os.chmod(endpoint, 0o600)
    srv.listen()
    def emit_completion(conn):
        now_ms = int(time.time() * 1000)
        write_ws_text(conn, {{"method": "turn/started", "params": {{"threadId": "thr-e2e-1", "turn": {{"id": "turn-c-1", "items": [], "itemsView": "notLoaded", "status": "inProgress"}}}}}})
        # A real compaction takes seconds; the executor reads events many times within it.
        time.sleep(0.25)
        if SCENARIO != "missed_event":
            write_ws_text(conn, {{"method": "item/started", "params": {{"threadId": "thr-e2e-1", "turnId": "turn-c-1", "startedAtMs": now_ms, "item": {{"id": "cc-1", "type": "contextCompaction", "startedAtMs": now_ms, "completedAtMs": None}}}}}})
        time.sleep(0.25)
        write_ws_text(conn, {{"method": "item/completed", "params": {{"threadId": "thr-e2e-1", "turnId": "turn-c-1", "completedAtMs": now_ms + 1, "item": {{"id": "cc-1", "type": "contextCompaction", "startedAtMs": now_ms, "completedAtMs": now_ms + 1}}}}}})
        time.sleep(0.25)
        with STATE_LOCK:
            STATE["turn_completed"] = True
        write_ws_text(conn, {{"method": "turn/completed", "params": {{"threadId": "thr-e2e-1", "turn": {{"id": "turn-c-1", "items": [], "itemsView": "notLoaded", "status": "completed"}}}}}})
        # The missed event is read back first, so the usage after it belongs to the new context.
        time.sleep(1.0 if SCENARIO == "missed_event" else 0.2)
        write_ws_text(conn, {{
            "method": "thread/tokenUsage/updated",
            "params": {{
                "threadId": "thr-e2e-1",
                "turnId": "turn-post",
                "tokenUsage": {{"last": {{"totalTokens": 5000}}, "modelContextWindow": 200000}}
            }}
        }})

    def handle_conn(conn):
        with conn:
            req = b""
            while b"\\r\\n\\r\\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                req += chunk
            key = ""
            for line in req.decode().splitlines():
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            conn.sendall(f"HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: {{accept}}\\r\\n\\r\\n".encode())
            attached = False
            while True:
                msg = read_ws_text(conn)
                if msg is None:
                    break
                method = msg.get("method")
                if method == "initialize":
                    write_ws_text(conn, {{"jsonrpc": "2.0", "id": msg["id"], "result": {{"userAgent": "fake-codex"}}}})
                elif method == "initialized":
                    write_ws_text(conn, {{"method": "thread/started", "params": {{"thread": {{"id": "thr-e2e-1"}}}}}})
                elif method == "thread/resume":
                    if msg.get("params", {{}}).get("threadId") == "thr-e2e-1":
                        attached = True
                    write_ws_text(conn, {{"jsonrpc": "2.0", "id": msg["id"], "result": {{"thread": {{"id": "thr-e2e-1", "turns": []}}}}}})
                    if attached:
                        write_ws_text(conn, {{
                            "method": "thread/tokenUsage/updated",
                            "params": {{
                                "threadId": "thr-e2e-1",
                                "turnId": "turn-pre",
                                "tokenUsage": {{"last": {{"totalTokens": 20000}}, "modelContextWindow": 200000}}
                            }}
                        }})
                        with STATE_LOCK:
                            should_complete_reconnect = (
                                SCENARIO == "reconnect_live_complete"
                                and STATE["compact_started"]
                                and not STATE["completion_sent"]
                            )
                            if should_complete_reconnect:
                                STATE["completion_sent"] = True
                        if should_complete_reconnect:
                            time.sleep(0.1)
                            emit_completion(conn)
                        elif SCENARIO == "oversized_recovery":
                            def wait_oversized_then_complete():
                                deadline_w = time.time() + 5.0
                                while time.time() < deadline_w:
                                    with STATE_LOCK:
                                        if STATE["oversized_sent"] and not STATE["completion_sent"]:
                                            STATE["completion_sent"] = True
                                            break
                                    time.sleep(0.05)
                                else:
                                    return
                                time.sleep(0.1)
                                emit_completion(conn)
                            with STATE_LOCK:
                                st_started = STATE["compact_started"]
                            if st_started:
                                threading.Thread(target=wait_oversized_then_complete, daemon=True).start()
                elif method == "thread/list":
                    write_ws_text(conn, {{"jsonrpc": "2.0", "id": msg["id"], "result": {{"data": [{{"id": "thr-e2e-1"}}], "nextCursor": None}}}})
                elif method == "thread/turns/list":
                    params = msg.get("params", {{}})
                    with STATE_LOCK:
                        with open(TURNS_LIST_LOG, "a") as lf:
                            lf.write(json.dumps({{"limit": params.get("limit"), "cursor": params.get("cursor")}}) + "\\n")
                        send_oversized = (
                            SCENARIO == "oversized_recovery"
                            and STATE["compact_started"]
                            and params.get("limit") != 1
                            and not STATE["oversized_sent"]
                        )
                        if send_oversized:
                            STATE["oversized_sent"] = True
                    if send_oversized:
                        over_len = (16 * 1024 * 1024) + 1
                        hdr = bytearray([0x81, 127])
                        hdr.extend(over_len.to_bytes(8, "big"))
                        conn.sendall(bytes(hdr))
                        break
                    with STATE_LOCK:
                        turns = [{{
                            "id": "turn-c-1",
                            "status": "completed",
                            "items": [{{"id": "cc-1", "type": "contextCompaction"}}],
                        }}] if STATE["turn_completed"] else []
                    write_ws_text(conn, {{"jsonrpc": "2.0", "id": msg["id"], "result": {{"data": turns, "nextCursor": None}}}})
                elif method == "mcpServerStatus/list":
                    write_ws_text(conn, {{
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {{
                            "data": [{{"name": "xmsg", "tools": {{"send": {{"name": "send", "inputSchema": {{"type": "object"}}}}}}}}],
                            "nextCursor": None,
                        }},
                    }})
                elif method == "thread/compact/start":
                    cnt = int(COMPACT_FILE.read_text().strip()) + 1
                    COMPACT_FILE.write_text(str(cnt))
                    with STATE_LOCK:
                        STATE["compact_started"] = True
                    write_ws_text(conn, {{"jsonrpc": "2.0", "id": msg["id"], "result": {{}}}})
                    if SCENARIO in ("reconnect_live_complete", "oversized_recovery"):
                        # Drop the live WS connection right after compact/start ack.
                        break
                    if attached:
                        time.sleep(0.05)
                        emit_completion(conn)

    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
else:
    # --remote TUI prints Codex composer banner for starter detection, then stays alive until stop
    print("› Ask Codex to do anything", flush=True)
    print("? for shortcuts", flush=True)
    while True:
        time.sleep(0.2)
""")
os.chmod(fake_codex, 0o700)

adapter_dummy = ROOT / "bin" / "adapter"
adapter_dummy.write_text("#!/bin/sh\nexit 0\n")
os.chmod(adapter_dummy, 0o755)

resolved = {
    "program_mode": "tmux",
    "harness": "codex",
    "model": {"provider": "openai", "name": "gpt-5.4"},
    "environment": {
        "id": "team-codex-tmux",
        "executor": "local",
        "host": "cortex",
        "backend": {"multiplexer": {"adapter": "tmux"}},
        "project": "proj",
        "profile": "safe-tmux",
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
        "pin_id": "codex-acp-v1",
        "adapter_version": "2.7.0",
        "runtime_version": "0.169.1",
        "protocol_version": 1,
        "profile": "safe",
        "native_mode": "workspace-write",
        "review_mode": "approval_channel_only",
        "protocol_schema": "acp-v1",
        "model": {"provider": "openai", "name": "gpt-5.4"},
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

tmux_sock = ROOT / "tmux.sock"
lifecycle_sock = ROOT / "lifecycle.sock"
approval_sock = ROOT / "approval.sock"

cfg = {
    "version": 1,
    "owner_trust": True,
    "control": {
        "revision": 2,
        "local_host": "cortex",
        "compact_codex_enabled": True,
        "compact_claude_enabled": False,
        "grants": [
            {"principal": "owner", "verb": "dispatch", "target": {"kind": "team", "team_id": "team-codex-tmux"}},
            {"principal": "agent:lead@cortex", "verb": "dispatch", "target": {"kind": "team", "team_id": "team-codex-tmux"}},
            {"principal": "owner", "verb": "status", "target": {"kind": "node_sessions"}},
            {"principal": "owner", "verb": "stop", "target": {"kind": "node_sessions"}},
            {"principal": "owner", "verb": "compact", "target": {"kind": "team", "team_id": "team-codex-tmux"}},
            {"principal": "owner", "verb": "approve", "target": {"kind": "node_sessions"}},
        ],
        "profiles": [
            {
                "id": "safe-tmux",
                "revision": "1",
                "project": "proj",
                "harness": "codex",
                "environment": "team-codex-tmux",
                "mode": "safe",
                "enabled": True,
                "owner_selected": False,
            }
        ],
        "defaults": [
            {
                "team_id": "team-codex-tmux",
                "profile_id": "safe-tmux",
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
            "pin_id": "codex-acp-v1",
            "adapter": {"path": str(adapter_dummy), "sha256": sha256_file(adapter_dummy)},
            "native": {"path": str(fake_codex), "sha256": sha256_file(fake_codex)},
            "arguments": [],
            "native_mode": "workspace-write",
            "model": {"provider": "openai", "name": "gpt-5.4"},
            "native_model_id": "gpt-5.4",
            "modes": {
                "tmux": {
                    "native_mode": "workspace-write",
                    "profile": "safe",
                    "terminal": {
                        "arguments": [],
                        "quit_keys": ["C-c", "C-c"],
                        "starter": True,
                    },
                }
            },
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
    "multiplexers": [
        {
            "adapter": "tmux",
            "executable": {"path": TMUX_BIN, "sha256": sha256_file(Path(TMUX_BIN))},
            "socket": str(tmux_sock),
        }
    ],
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

def call_lifecycle(req_obj, extra=None):
    frame = {"request": req_obj}
    if extra:
        frame.update(extra)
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
            "request_id": "req-dispatch-e2e",
            "verb": "dispatch",
            "target": {"kind": "team", "team_id": "team-codex-tmux"},
            "args": {
                "brief": "rehearsal seed",
                "requested": {
                    "initial_message": "team-brief-" + ("0" * 32),
                    "replyable_brief_required": True,
                },
            },
        },
        extra={"lead_address": "lead@cortex"},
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
    logs = {str(p): p.read_text(errors="replace") for p in (ROOT / "runtime").rglob("*") if p.is_file()}
    srv_log_text = (ROOT / "executor.log").read_text(errors="replace")
    assert "compact supported (Idle)" in pre_out, (
        f"status never became supported (Idle): {pre_out} | "
        f"raw={call_lifecycle({'version': 1, 'request_id': 'req-dbg', 'verb': 'status', 'target': {'kind': 'execution', 'session_id': session_id, 'generation': 1}, 'args': {'max_events': 10, 'max_text_bytes': 1024}})} | "
        f"logs={logs} | srv_log={srv_log_text}"
    )
    assert "context unknown" not in pre_out and "10%" in pre_out, (
        f"expected pre-compaction occupancy (10%): {pre_out}"
    )

    # 1. Approved run: Terminal A + Terminal B -> Submitted/Completed, epoch 1 -> 2, 1 start
    state_a = {"sent_yes": False, "digest": None}
    master_a, slave_a = pty.openpty()
    proc_a = subprocess.Popen(
        [XMSG_BIN, "session", "compact", f"{session_id}@1", "--socket", str(lifecycle_sock)],
        stdin=slave_a, stdout=slave_a, stderr=slave_a, close_fds=True,
        preexec_fn=lambda: attach_ctty(slave_a),
    )
    os.close(slave_a)
    buf_a = b""
    deadline = time.time() + 15
    while time.time() < deadline:
        r, _, _ = select.select([master_a], [], [], 0.1)
        if r:
            try:
                chunk = os.read(master_a, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf_a += chunk
            text_a = buf_a.decode(errors="replace")
            if b"then type yes to commit:" in buf_a:
                m = re.search(r"Approve ([0-9a-f]{64}) through the approval channel", text_a)
                assert m, f"missing digest in Terminal A prompt: {text_a}"
                state_a["digest"] = m.group(1)
                break
    assert state_a["digest"], f"Terminal A never printed digest: {buf_a.decode(errors='replace')}"

    digest = state_a["digest"]
    sent_b = {"done": False, "eof": False}
    def interact_b(master, b):
        if not sent_b["done"] and b"AllowOnce" in b:
            os.write(master, f"confirm {digest} 1\n".encode())
            sent_b["done"] = True
        elif sent_b["done"] and not sent_b["eof"] and b"native decision" in b:
            os.write(master, b"\x04")
            sent_b["eof"] = True
    rc_b, out_b = run_pty([EXEC_BIN, "approval", "--config", str(cfg_path), "--session", session_id, "--generation", "1"], interact_b)
    assert rc_b == 0, f"Terminal B failed rc={rc_b}: {out_b}"

    os.write(master_a, b"yes\n")
    deadline = time.time() + 15
    while time.time() < deadline:
        r, _, _ = select.select([master_a], [], [], 0.1)
        if r:
            try:
                chunk = os.read(master_a, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf_a += chunk
        elif proc_a.poll() is not None:
            break
    rc_a = proc_a.wait(timeout=5)
    os.close(master_a)
    out_a = buf_a.decode(errors="replace")
    assert rc_a == 0, f"Terminal A failed rc={rc_a}: {out_a}"
    assert ("compaction submitted" in out_a) or ("context compacted (epoch 2)" in out_a), f"unexpected Terminal A output: {out_a}"

    # Poll status until epoch 2
    post_out = ""
    deadline = time.time() + 10
    while time.time() < deadline:
        st2 = subprocess.run([XMSG_BIN, "session", "status", f"{session_id}@1", "--socket", str(lifecycle_sock)], capture_output=True, text=True)
        post_out = st2.stdout.strip()
        if "context epoch 2" in post_out and "context unknown" not in post_out:
            break
        time.sleep(0.1)
    tele = {str(p): p.read_text(errors="replace") for p in (ROOT / "runtime").rglob("*telemetry*") if p.is_file()}
    assert "context epoch 2" in post_out, (
        f"epoch did not advance to 2: {post_out} | out_a={out_a!r} | starts={compact_count_file.read_text()} | tele={tele}"
    )
    assert "context unknown" not in post_out and ("2%" in post_out or "3%" in post_out), (
        f"expected post-compaction occupancy (~2-3%): {post_out}"
    )
    assert int(compact_count_file.read_text().strip()) == 1, f"expected 1 compact start, got {compact_count_file.read_text()}"
    turns_calls = [json.loads(line) for line in turns_list_log.read_text().splitlines() if line.strip()]
    if SCENARIO == "normal":
        assert turns_calls == [{"limit": 1, "cursor": None}], (
            f"normal compaction must make zero recovery reads (only baseline limit=1), got {turns_calls}"
        )
    else:
        print(f"E2E_{SCENARIO.upper()}_OK")
        sys.exit(0)

    # 2. Denied run: Terminal B rejects -> Terminal A says commit refused, still 1 start
    master_a2, slave_a2 = pty.openpty()
    proc_a2 = subprocess.Popen(
        [XMSG_BIN, "session", "compact", f"{session_id}@1", "--socket", str(lifecycle_sock)],
        stdin=slave_a2, stdout=slave_a2, stderr=slave_a2, close_fds=True,
        preexec_fn=lambda: attach_ctty(slave_a2),
    )
    os.close(slave_a2)
    buf_a2 = b""
    digest2 = None
    deadline = time.time() + 15
    while time.time() < deadline:
        r, _, _ = select.select([master_a2], [], [], 0.1)
        if r:
            chunk = os.read(master_a2, 4096)
            if not chunk:
                break
            buf_a2 += chunk
            if b"then type yes to commit:" in buf_a2:
                m = re.search(r"Approve ([0-9a-f]{64}) through the approval channel", buf_a2.decode(errors="replace"))
                assert m
                digest2 = m.group(1)
                break
    assert digest2
    sent_b2 = {"done": False, "eof": False}
    def interact_b2(master, b):
        if not sent_b2["done"] and b"RejectOnce" in b:
            os.write(master, f"confirm {digest2} 2\n".encode())
            sent_b2["done"] = True
        elif sent_b2["done"] and not sent_b2["eof"] and b"native decision" in b:
            os.write(master, b"\x04")
            sent_b2["eof"] = True
    rc_b2, out_b2 = run_pty([EXEC_BIN, "approval", "--config", str(cfg_path), "--session", session_id, "--generation", "1"], interact_b2)
    assert rc_b2 == 0, f"Terminal B deny failed: {out_b2}"
    os.write(master_a2, b"yes\n")
    while True:
        r, _, _ = select.select([master_a2], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master_a2, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf_a2 += chunk
        elif proc_a2.poll() is not None:
            break
    rc_a2 = proc_a2.wait(timeout=5)
    os.close(master_a2)
    out_a2 = buf_a2.decode(errors="replace")
    assert rc_a2 != 0 and "commit refused" in out_a2, f"denied run unexpected: rc={rc_a2} out={out_a2}"
    assert int(compact_count_file.read_text().strip()) == 1

    # 3. Unapproved run: skip Terminal B, type yes -> not submitted, still 1 start
    sent_a3 = {"done": False}
    def interact_a3(master, b):
        if not sent_a3["done"] and b"then type yes to commit:" in b:
            os.write(master, b"yes\n")
            sent_a3["done"] = True
    rc_a3, out_a3 = run_pty([XMSG_BIN, "session", "compact", f"{session_id}@1", "--socket", str(lifecycle_sock)], interact_a3)
    assert rc_a3 != 0 and "not submitted" in out_a3, f"unapproved run unexpected: rc={rc_a3} out={out_a3}"
    assert int(compact_count_file.read_text().strip()) == 1
    print("E2E_PTY_REHEARSAL_OK")
finally:
    if session_id:
        try:
            call_lifecycle({
                "version": 1,
                "request_id": "req-stop-e2e",
                "verb": "stop",
                "target": {"kind": "execution", "session_id": session_id, "generation": 1},
                "args": {},
            })
        except Exception:
            pass
    if srv.poll() is None:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait(timeout=5)
    srv_log.close()
    subprocess.run([TMUX_BIN, "-S", str(tmux_sock), "kill-server"], capture_output=True)
"####;
