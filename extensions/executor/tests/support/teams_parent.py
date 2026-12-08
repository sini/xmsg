"""Act as a synthetic harness parent with the real registration and MCP sockets."""
import fcntl
import json
from pathlib import Path
import socket
import subprocess
import sys

harness, session, home, daemon, agent, executor = sys.argv[1:]
home = Path(home)
if harness == "codex":
    lock_dir = home / ".codex" / "thread-writer-locks"
    rollout_dir = home / ".codex" / "sessions" / "2026" / "11" / "04"
    rollout_dir.mkdir(parents=True, exist_ok=True)
    rollout = {"type": "session_meta", "payload": {
        "id": session, "session_id": session, "cwd": str(home),
    }}
    (rollout_dir / f"rollout-2026-11-04T12-00-00-{session}.jsonl").write_text(
        json.dumps(rollout) + "\n"
    )
else:
    lock_dir = home / "presence"
lock_dir.mkdir(parents=True, exist_ok=True)
lock = (lock_dir / f"{session}.lock").open("w")


def agent_request(frame):
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(5)
        peer.connect(agent)
        peer.sendall((json.dumps(frame) + "\n").encode())
        with peer.makefile() as stream:
            return json.loads(stream.readline())


for line in sys.stdin:
    request = json.loads(line)
    action = request["action"]
    if action == "register":
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if action == "register" and harness == "codex":
        response = agent_request({
            "action": "codex_hook", "schema_version": 2, "event": "SessionStart",
            "payload": {"session_id": session, "source": "startup", "cwd": str(home)},
        })
    elif action in ("register", "tag"):
        frame = {"action": "mcp_start", "schema_version": 2}
        if action == "tag":
            frame["executor_launch"] = "0123456789abcdef0123456789abcdef"
        response = agent_request(frame)
    elif action == "identity":
        frame = {"action": "executor_mcp_caller", "schema_version": 2}
        if harness == "codex":
            frame.update({"codex_session": session, "codex_thread": session})
        response = agent_request(frame)
    else:
        params = {"name": request["tool"], "arguments": request["args"]}
        if harness == "codex" and request.get("metadata", "valid") != "missing":
            params["_meta"] = {"sessionId": session, "threadId": request.get("thread", session)}
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        output = subprocess.run(
            [daemon, "mcp", "--agent-sock", agent, "--executor-lifecycle-socket", executor],
            input=json.dumps(call) + "\n", text=True, capture_output=True, timeout=15, check=True,
        )
        response = json.loads(output.stdout)["result"]["structuredContent"]
    print(json.dumps(response), flush=True)
