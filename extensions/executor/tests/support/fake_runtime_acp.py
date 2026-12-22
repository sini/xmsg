"""Test-only ACP peer: deterministic wire responses, without a provider or tools."""
import json
import os
import resource
import socket
import stat
import subprocess
import sys
import time

trace = sys.argv[1]
base = os.path.splitext(trace)[0]
with open(base + ".fd-expected", encoding="utf-8") as source:
    expected = json.load(source)
with open(base + ".native-env", "w", encoding="utf-8") as output:
    keys = ["CODEX_PATH", "CLAUDE_CODE_EXECUTABLE", "XMSG_EXECUTOR_LAUNCH"]
    if "pass-env" in sys.argv[3:]:
        keys += ["XDG_RUNTIME_DIR", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS",
                 "G3_UNLISTED", "G3_UNSET", "XMSG_EXECUTOR_G3_FIXTURE"]
    json.dump({key: os.environ.get(key) for key in keys}, output)
inherited = []
matching = []
limit = min(resource.getrlimit(resource.RLIMIT_NOFILE)[0], 65536)
if expected["fd"] >= limit:
    sys.exit(3)
for descriptor in range(limit):
    try:
        metadata = os.fstat(descriptor)
    except OSError:
        continue
    if stat.S_ISSOCK(metadata.st_mode):
        identity = {"dev": metadata.st_dev, "ino": metadata.st_ino,
                    "kind": stat.S_IFMT(metadata.st_mode), "fd": descriptor}
        inherited.append(identity)
        if all(identity[key] == expected[key] for key in ("dev", "ino", "kind")):
            matching.append(identity)
with open(base + ".fd-proof", "w", encoding="utf-8") as output:
    json.dump({"matching_startup_sockets": matching, "inherited_sockets": inherited,
               "scanned": limit, "expected": expected, "pid": os.getpid()}, output)
import time
if len(sys.argv) > 4 and sys.argv[3] == "slow-start":
    # A cold native start: nothing on the wire until the adapter is ready.
    time.sleep(float(sys.argv[4]))
if len(sys.argv) > 3 and sys.argv[3] == "stderr-flood":
    # 1 MiB of stderr: more than the log keeps and the pipe holds, so only a drained pipe lets it exit.
    for _ in range(1024):
        sys.stderr.write("x" * 1023 + "\n")
    sys.stderr.flush()
    sys.exit(7)
if len(sys.argv) > 3 and sys.argv[3] == "stderr-die":
    sys.stderr.write("fake adapter: refusing to start\n")
    sys.stderr.flush()
    sys.exit(7)
session = "fake-native-session"
model = "fake-model"
mode = "default"
fairness = len(sys.argv) > 3 and sys.argv[3] == "fairness"
unsupported = len(sys.argv) > 3 and sys.argv[3] == "unsupported"
notified = len(sys.argv) > 3 and sys.argv[3] == "notified"
permission = len(sys.argv) > 3 and sys.argv[3] in ("permission", "notified")
autocancel = len(sys.argv) > 3 and sys.argv[3] == "autocancel"
close_self = len(sys.argv) > 3 and sys.argv[3] == "close-self"
close_advertised = len(sys.argv) > 3 and sys.argv[3] == "close-advertised"
ignore_eof = len(sys.argv) > 3 and sys.argv[3] == "close-ignore-eof"
idle_notify = len(sys.argv) > 3 and sys.argv[3] == "idlenotify"
content_flood = len(sys.argv) > 3 and sys.argv[3] == "content-flood"
prompt_id = None
awaiting_cancel = False

def handback(server, prompt):
    message_id = prompt.split()[2]
    calls = []
    for index, (key, marked, text) in enumerate([
        ("ordinary", False, "ordinary"),
        ("answer", True, "synthetic result"),
        ("answer", True, "synthetic result"),
        ("changed", True, "different result"),
    ]):
        arguments = {"message_id": message_id, "text": text, "request_id": key}
        if marked:
            arguments["completes"] = True
        calls.append(json.dumps({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                                 "params": {"name": "reply", "arguments": arguments}}))
    # The libtest runtime advertises its own executable, so enter its production CLI through the fixture role.
    output = subprocess.run(
        [server["command"], "--exact", "supervisor::tests::fixture_process_entrypoint",
         "--include-ignored", "--nocapture", "--quiet"],
        env={"XMSG_EXECUTOR_FIXTURE_ROLE": "content-mcp",
             "XMSG_FIXTURE_MCP_ARGS": json.dumps(server["args"])},
        input="\n".join(calls) + "\n", capture_output=True, text=True, timeout=20, check=True,
    )
    return [json.loads(line) for line in output.stdout.splitlines() if line.startswith("{")]


def configuration():
    return {"configOptions": [
        {"id": "model", "type": "select", "currentValue": model},
        {"id": "mode", "type": "select", "currentValue": mode},
    ]}

for raw in sys.stdin:
    frame = json.loads(raw)
    method = frame.get("method")
    with open(trace, "a", encoding="utf-8") as output:
        output.write(json.dumps(frame) + "\n")
        output.flush()
    if unsupported and frame.get("id") == 900 and "error" in frame:
        with socket.socket(socket.AF_UNIX) as receipt:
            receipt.connect(sys.argv[4])
            receipt.sendall(b"D")
        print(json.dumps({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}), flush=True)
        continue
    if permission and frame.get("id") == 901 and "result" in frame:
        with socket.socket(socket.AF_UNIX) as receipt:
            receipt.connect(sys.argv[4])
            receipt.sendall(b"D")
        print(json.dumps({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}), flush=True)
        continue
    if autocancel and frame.get("id") == 902 and "result" in frame:
        with socket.socket(socket.AF_UNIX) as receipt:
            receipt.connect(sys.argv[4])
            receipt.sendall(b"D")
        continue
    if method == "initialize":
        result = {"protocolVersion": 1, "agentCapabilities": {}, "_meta": {"steering": {"supported": True}}}
        if close_advertised:
            result["agentCapabilities"]["sessionCapabilities"] = {"close": {}}
    elif method == "session/new":
        servers = frame["params"]["mcpServers"]
        result = {"sessionId": session}
    elif method == "session/set_mode":
        mode = frame["params"]["modeId"]
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": session, "update": {"sessionUpdate": "config_option_update",
            "configOptions": configuration()["configOptions"]}}}), flush=True)
        result = {}
    elif method == "session/set_config_option":
        model = frame["params"]["value"]
        result = configuration()
    elif method == "session/prompt":
        prompt_id = frame["id"]
        if content_flood:
            # An unchanged 73 KB command list announced 20 times, then content over the budget.
            commands = [{"name": "skill-%d" % i, "description": "d" * 80} for i in range(600)]
            for _ in range(20):
                print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                    "sessionId": session, "update": {"sessionUpdate": "available_commands_update",
                    "availableCommands": commands}}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "x" * 70000}}}}), flush=True)
        if len(sys.argv) > 2:
            with socket.socket(socket.AF_UNIX) as barrier:
                barrier.connect(sys.argv[2])
                barrier.sendall(b"P")
                instruction = barrier.recv(1)
                if instruction == b"H":
                    server = next(s for s in servers if s["name"] == "xmsg")
                    replies = handback(server, frame["params"]["prompt"][0]["text"])
                    barrier.sendall((json.dumps(replies) + "\n").encode())
                    instruction = barrier.recv(1)
                if instruction == b"I":
                    awaiting_cancel = True
                    continue
                if instruction != b"R":
                    sys.exit(2)
        if close_self:
            with socket.socket(socket.AF_UNIX) as lifecycle:
                lifecycle.settimeout(5)
                lifecycle.connect(sys.argv[4])
                lifecycle.sendall((json.dumps({
                    "version": 1, "request_id": "self-close",
                    "target": {"kind": "execution", "session_id": "session-1", "generation": 1},
                    "verb": "stop", "args": {"mode": "graceful", "timeout_ms": 5000},
                    "deadline": None,
                }) + "\n").encode())
                while True:
                    chunk = lifecycle.recv(4096)
                    if not chunk or b"\n" in chunk:
                        break
        if unsupported:
            print(json.dumps({"jsonrpc": "2.0", "id": 900, "method": "_session/tool_error", "params": {
                "sessionId": session, "toolCall": {"toolCallId": "failed-tool", "status": "failed", "title": "denied"},
                "options": [{"optionId": "once", "name": "untrusted retry", "kind": "allow_once"}]}}), flush=True)
            continue
        if autocancel:
            # A cancelled stop leaves the turn unknown, so a late request is auto-cancelled.
            print(json.dumps({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "cancelled"}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "id": 902, "method": "session/request_permission", "params": {
                "sessionId": session, "toolCall": {"toolCallId": "late-tool", "title": "late request"},
                "options": [{"optionId": "once", "name": "Once", "kind": "allow_once"}]}}), flush=True)
            continue
        if permission:
            request = json.dumps({"jsonrpc": "2.0", "id": 901, "method": "session/request_permission", "params": {
                "sessionId": session, "toolCall": {"toolCallId": "refused-tool", "title": "write outside the sandbox"},
                "options": [{"optionId": "once", "name": "Once", "kind": "allow_once"}]}})
            # A notified run sends the same request again: it must not be announced twice.
            for _ in range(2 if notified else 1):
                print(request, flush=True)
            if notified:
                # Frames are handled in order: once this is recorded, both requests have been.
                print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                    "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "notified-requests-sent"}}}}), flush=True)
            continue
        if fairness:
            frames = []
            for index in range(8):
                frames.append(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                    "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk", "content": {
                        "type": "text", "text": "batch-end" if index == 7 else "x" * 80}}}}) + "\n")
            batch = "".join(frames).encode()
            if len(batch) > 4096 or os.write(sys.stdout.fileno(), batch) != len(batch):
                sys.exit(4)
            continue
        result = {"stopReason": "end_turn"}
    elif method == "session/cancel" and awaiting_cancel:
        awaiting_cancel = False
        print(json.dumps({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "cancelled"}}), flush=True)
        continue
    elif method == "session/close" and close_advertised:
        if frame["params"] != {"sessionId": session}:
            sys.exit(5)
        result = {}
    elif method == "_session/steering":
        if fairness:
            with socket.socket(socket.AF_UNIX) as receipt:
                receipt.connect(sys.argv[4])
                receipt.sendall(b"S")
        result = {"outcome": "injected"}
    else:
        if "id" in frame:
            print(json.dumps({"jsonrpc": "2.0", "id": frame["id"], "error": {
                "code": -32601, "message": "unsupported fake method"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": frame["id"], "result": result}), flush=True)
    if idle_notify and method == "session/prompt":
        # The turn has ended; once the test holds the journal, emit an idle notification.
        with socket.socket(socket.AF_UNIX) as gate:
            gate.connect(sys.argv[4])
            gate.sendall(b"I")
            if gate.recv(1) != b"G":
                sys.exit(2)
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": session, "update": {"sessionUpdate": "available_commands_update",
            "availableCommands": []}}}), flush=True)

if len(sys.argv) > 3 and sys.argv[3].startswith("close-"):
    with open(base + ".close-eof", "w", encoding="utf-8") as output:
        output.write("eof\n")
    if ignore_eof:
        while True:
            time.sleep(1)
