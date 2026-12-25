"""Exercise the optional backend with synthetic local identities on Linux.

Run with Playwright, Chromium and OpenSSL using
python tests/browser_run.py tests/mc_contract_browser.py target/debug/xmsg
after building xmsg with --features mc-contracts. Optional trailing arguments
select individual outcomes. Only the delivered case observes unmodified status.
The delivered case also exercises live transcript recovery and a pending choice.
Other recovery cases set a synthetic outcome after a real handoff to isolate
the lookup and rendering contract. Refusal uses a different allowed target.
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

import mc_choice_fixture
import tmjs_wr8b_live_acceptance as t
from mc_live_fixture import LiveTranscript
from playwright.sync_api import sync_playwright

UUID = "22222222-2222-4222-8222-222222222222"
MESSAGE = "Synthetic approved Next delivery"
t.HOSTILE_LABEL = "signed-in fixture"


def pin(path):
    data = subprocess.check_output(
        ["openssl", "x509", "-in", str(path), "-pubkey", "-noout"]
    )
    return hashlib.sha256(
        subprocess.check_output(
            ["openssl", "pkey", "-pubin", "-outform", "DER"], input=data
        )
    ).hexdigest()


def run(root, outcome):
    transcript = None
    sockets = []
    children = []
    servers = []
    try:
        p = t.openssl_gen_pki(root)
        node = base64.b32encode(bytes.fromhex(p["node_pin"])[:10]).decode().lower()
        EID = UUID + "@" + node

        def events(parsed, now):
            total = source.total
            after = int(urllib.parse.parse_qs(parsed.query).get("after", ["0"])[0])
            return [
                {
                    "sequence": i,
                    "source_at": now - 100 + i,
                    "observed_at": now - 100 + i,
                    "persisted_at": now - 100 + i,
                    "kind": "message_recorded",
                    "from": "bot@" + node,
                    "to": EID,
                    "message_id": f"proof-{i}",
                    "outcome": "delivered",
                    "thread_id": f"proof-{i}",
                    "available": "not_recorded",
                }
                for i in range(after + 1, total + 1)
            ], total

        source = t.SourceNodeState()
        source.total = 4
        if outcome == "delivered":
            transcript = LiveTranscript(node, UUID)
        srcsrv, srcport = t.start_source_node(
            p, source, node=node, endpoint=EID, events=events, transcript=transcript
        )
        servers.append(srcsrv)
        hits = []
        oidc = t.start_oidc_idp(p, "https://localhost", 0, hits)
        issuer = f"https://localhost:{oidc.server_address[1]}"
        proxy = t.start_reverse_proxy(p, 0, None, "", upgrades=sockets)
        servers.extend([oidc, proxy])
        origin = f"https://127.0.0.1:{proxy.server_address[1]}"
        for d in ["s", "r", "state", "chrome", "home"]:
            (root / d).mkdir(mode=0o700)
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(root / "r/inbox.sock"))
        sock.listen()
        deliveries = []

        def accept():
            while True:
                c, _ = sock.accept()
                with c:
                    deliveries.append(c.makefile("rb").read())

        threading.Thread(target=accept, daemon=True).start()
        pid = os.getpid()
        (root / "s" / f"{pid}.json").write_text(
            json.dumps(
                dict(
                    pid=pid,
                    sessionId=UUID,
                    name="worker",
                    cwd=str(root),
                    status="idle",
                    kind="interactive",
                    startedAt=1000,
                    updatedAt=2000,
                    procStart=Path(f"/proc/{pid}/stat").read_text().split()[21],
                    messagingSocketPath=str(root / "r/inbox.sock"),
                )
            )
        )
        (root / "peers.json").write_text(
            json.dumps(
                {
                    "peers": {
                        "collector": {
                            "pin": pin(p["client_crt"]),
                            "address": "127.0.0.1:1",
                            "leaf": True,
                            "allow": ["send"],
                            "principals": ["mission-control"],
                            "targets": ["another" if outcome == "refused" else UUID],
                        }
                    },
                    "owner_attested_send": {
                        "accept": {
                            "leaf": pin(p["client_crt"]),
                            "owners": [{"issuer": issuer, "subject": "owner-sub-1"}],
                        }
                    },
                }
            )
        )
        env = dict(
            os.environ,
            HOME=str(root / "home"),
            XDG_RUNTIME_DIR=str(root / "r"),
            SSL_CERT_FILE=str(p["ca_crt"]),
            RUST_LOG="warn",
            NO_PROXY="*",
        )
        for name in list(env):
            if name.startswith(("XMSG_", "CLAUDE_", "CODEX_", "AGY_")):
                env.pop(name)

        def launch(name, argv):
            child = subprocess.Popen(
                [sys.argv[1], *map(str, argv)],
                env=env,
                stdout=(root / name).open("wb"),
                stderr=subprocess.STDOUT,
            )
            children.append(child)
            return child

        def bound_port(name, prefix):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                assert all(c.poll() is None for c in children), f"{name} startup failed"
                for line in (root / name).read_text().splitlines(keepends=True):
                    if not line.endswith("\n"):
                        continue
                    host, _, port = line.rstrip().partition(":")
                    if (
                        host == prefix + "127.0.0.1"
                        and port.isdecimal()
                        and 0 < int(port) <= 65535
                    ):
                        return int(port)
                time.sleep(0.1)
            raise RuntimeError(f"{name} did not report {prefix or 'web'} listener")

        launch(
            "daemon",
            [
                "serve",
                "--messaging-grpc-listen",
                "127.0.0.1:0",
                "--db-path",
                root / "daemon.db",
                "--sessions-dir",
                root / "s",
                "--http-sock",
                root / "r/http.sock",
                "--agent-sock",
                root / "r/agent.sock",
                "--register-sock",
                root / "r/reg.sock",
                "--fed-cert",
                p["node_crt"],
                "--fed-key",
                p["node_key"],
                "--peers-file",
                root / "peers.json",
                "--fed-listen",
                "127.0.0.1:0",
            ],
        )
        mail = bound_port("daemon", "messaging-grpc ")
        secret = root / "secret"
        secret.write_text("synthetic-oidc-only\n")
        secret.chmod(0o600)
        executor = {}
        if transcript:
            server, config, choice = mc_choice_fixture.start(root, node, EID)
            servers.append(server)
            executor["executor"] = config
        (root / "config.json").write_text(
            json.dumps(
                {
                    "client_cert": str(p["client_crt"]),
                    "client_key": str(p["client_key"]),
                    "sources": [
                        {
                            "node": node,
                            "address": f"127.0.0.1:{srcport}",
                            "pin": p["node_pin"],
                            "labels": True,
                        }
                    ],
                    "mission_control": {
                        **executor,
                        "preview_next": True,
                        "public_origin": origin,
                        "issuer": issuer,
                        "accepted_iss": [issuer],
                        "client_id": "mc-web-client",
                        "client_secret_file": str(secret),
                        "redirect_uri": origin + "/login/callback",
                        "allowlist": ["owner@example.org"],
                        "native_client_id": "xmsg-tui",
                        "send": {"contracts": {node: f"127.0.0.1:{mail}"}},
                    },
                }
            )
        )
        launch(
            "collector",
            [
                "observe-collector",
                "--config",
                root / "config.json",
                "--state-dir",
                root / "state",
                "--listen",
                "127.0.0.1:0",
                "--read-grpc-listen",
                "127.0.0.1:0",
            ],
        )
        proxy.backend_port = bound_port("collector", "")
        bound_port("collector", "read-grpc ")
        for _ in range(160):
            assert all(c.poll() is None for c in children), "child failed"
            if (
                source.snapshot_hits
                and source.events_hits
                and (root / "r/http.sock").exists()
            ):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("collector not ready")
        with sqlite3.connect(root / "daemon.db") as db:
            db.execute(
                "INSERT OR REPLACE INTO session_activity_meta VALUES(1,?,1)",
                ("0" * 32,),
            )
            db.execute(
                "INSERT OR REPLACE INTO session_activity(address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at) VALUES(?,'claude',1,?,?,?,'working','[]',?,?)",
                (
                    UUID,
                    pid,
                    int(Path(f"/proc/{pid}/stat").read_text().split()[21]),
                    Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    int(time.time()),
                    int(time.time()),
                ),
            )
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path=shutil.which("chromium"),
                headless=True,
                args=["--ignore-certificate-errors", "--disable-background-networking"],
            )
            ctx = browser.new_context(ignore_https_errors=True)

            def after_commit():
                if outcome != "delivered":
                    with sqlite3.connect(root / "daemon.db") as db:
                        assert (
                            db.execute(
                                "update messages set outcome=?", (outcome,)
                            ).rowcount
                            == 1
                        )

            ctx.expose_function("afterCommit", after_commit)
            ctx.add_init_script("""{
              const WS = window.WebSocket;
              window.WebSocket = class extends WS {
                send(data) {
                  const frame = JSON.parse(data);
                  if (frame.type === "history") frame.limit = 2;
                  return super.send(JSON.stringify(frame));
                }
                constructor(...args) {
                  super(...args);
                  this.addEventListener('message', e => {
                    const m = JSON.parse(e.data);
                    if (m.type === 'harness_live' && m.frame.page.rows[0]?.offset === 20 && !window.droppedLive) {
                      window.droppedLive = true;
                      e.stopImmediatePropagation();
                      this.close(4000, 'lost live rows');
                    }
                    if (m.type === 'receipt' && m.message?.commit_id && !window.dropped) {
                      window.dropped = true;
                      e.stopImmediatePropagation();
                      window.afterCommit().then(() => this.close(4000, 'lost receipt'));
                    }
                  });
                }
              };
            }""")
            page = ctx.new_page()
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            messages = []

            def track(ws):
                def record(direction, payload):
                    data = json.loads(payload)
                    messages.append((direction, data))

                ws.on("framesent", lambda payload: record("out", payload))
                ws.on("framereceived", lambda payload: record("in", payload))

            try:
                page.goto(origin + "/", wait_until="domcontentloaded")
                page.locator("a[href='/login']").click()
                page.wait_for_selector("[data-connection-badge='Live']")
                page.on("websocket", track)
                page.goto(
                    origin
                    + "/next/#/c/"
                    + node
                    + "/"
                    + urllib.parse.quote(EID, safe="")
                    + "/1",
                    wait_until="domcontentloaded",
                )
                page.locator("[data-draft]").wait_for()
                page.locator('[data-item="msg:proof-4:"]').filter(
                    has_text="proof-4"
                ).wait_for()
                assert page.locator('[data-item="msg:proof-1:"]').count() == 0
                print("PASS latest visible in signed-in Next")
                before = len(messages)
                prior = [
                    m
                    for way, m in messages
                    if way == "in"
                    and m["type"] == "hello"
                    and "observe" in m["capabilities"]
                ][0]
                ctx.set_offline(True)
                for transport in list(sockets):
                    with contextlib.suppress(OSError):
                        transport.shutdown(socket.SHUT_RDWR)
                hits_before = source.events_hits
                source.total = 5
                for _ in range(170):
                    page.wait_for_timeout(100)
                    if source.events_hits >= hits_before + 2:
                        break
                assert source.events_hits >= hits_before + 2
                ctx.set_offline(False)
                for _ in range(160):
                    page.wait_for_timeout(100)
                    if any(
                        m["type"] == "continuity_ready" for _, m in messages[before:]
                    ):
                        break
                newer = messages[before:]
                assert any(m["type"] == "continuity_ready" for _, m in newer)

                assert any(
                    m["type"] == "subscribed"
                    and m["sub"] == "fleet"
                    and m["mode"] == "snapshot"
                    for way, m in newer
                    if way == "in"
                )
                assert any(
                    m["type"] == "hello"
                    and m["connection"] != prior["connection"]
                    and m["actor"]["principal"] == prior["actor"]["principal"]
                    and m["actor"].get("send_scope") == prior["actor"].get("send_scope")
                    for way, m in newer
                    if way == "in"
                )
                page.locator('[data-item="msg:proof-5:"]').wait_for()
                for _ in range(80):
                    if any(
                        m.get("update") for way, m in messages[before:] if way == "in"
                    ):
                        break
                    page.wait_for_timeout(75)
                newer = messages[before:]
                assert not any(
                    m.get("type") == "event"
                    and m.get("delta", {}).get("kind") == "exchange"
                    for _, m in newer
                )
                assert any(
                    m.get("resume")
                    for way, m in newer
                    if way == "out" and m.get("type") == "history"
                )
                assert any(
                    m.get("update")
                    and m["items"][0]["event"]["message_id"] == "proof-5"
                    for way, m in newer
                    if way == "in"
                )
                print(
                    "PASS fresh connection same actor/scope, forced WS snapshot, event 5 from History.Watch"
                )
                button = page.locator("[data-session-details-toggle]")
                if button.get_attribute("aria-expanded") != "true":
                    button.click()
                page.locator("[data-coverage] summary").click()
                page.get_by_role("button", name="Load older history").click()
                button.click()
                page.locator('[data-item="msg:proof-1:"]').wait_for()
                print("PASS older DOM")
                page.locator("[data-draft]").fill(MESSAGE)
                page.keyboard.press("Enter")
                if outcome == "refused":
                    page.locator('[data-send-state="refused"]').wait_for()
                    assert not deliveries
                    with sqlite3.connect(root / "daemon.db") as db:
                        assert db.execute(
                            "select count(*) from mail_acceptance"
                        ).fetchone() == (0,)
                    assert any(
                        m.get("outcome") == "refused"
                        for way, m in messages
                        if way == "in"
                    )
                    print("PASS destination refuses target, no commit or handoff")
                    return
                expected = {
                    "delivered": "Sent.",
                    "queued": "Queued.",
                    "delivery_failed": "Delivery failed.",
                    "delivery_unknown": "Delivery unknown.",
                    "delivery_gap": "Delivery record unavailable.",
                    # A claimed job without a pending record is unresolved.
                    "accepted": "Delivery unknown.",
                }[outcome]
                page.locator("[data-send-state]").filter(has_text=expected).wait_for(
                    timeout=20000
                )
                mid = page.locator("[data-send-state]").get_attribute("data-message-id")
                receipt = page.locator("[data-send-state]").inner_text()
                assert mid and mid in receipt
                for _ in range(50):
                    if deliveries:
                        break
                    page.wait_for_timeout(50)
                page.wait_for_timeout(500)
                assert len(deliveries) == 1 and MESSAGE.encode() in deliveries[0]
                issued = [m for direction, m in messages if direction == "out"]
                assert sum(m["type"] == "commit" for m in issued) == 1
                commit = next(m for m in issued if m["type"] == "commit")
                lookup = [m for m in issued if m["type"] == "lookup"]
                assert lookup and all(
                    q["request_id"] == commit["request_id"] for q in lookup
                )
                if outcome == "delivered":
                    assert len(lookup) == 1
                assert any(
                    m["type"] == "receipt"
                    and m.get("re") == lookup[0]["id"]
                    and m.get("outcome") == "admitted"
                    for direction, m in messages
                    if direction == "in"
                )
                assert any(m["type"] == "history" and m.get("before") for m in issued)
                assert sum(m["type"] == "prepare" for m in issued) == 1
                assert page.evaluate("window.dropped") is True
                assert {"destination_receipts", "history_watch"} <= set(
                    prior["capabilities"]
                )
                with sqlite3.connect(root / "daemon.db") as db:
                    rows = db.execute(
                        "select a.intent_id,a.commit_id,m.return_session_id,m.outcome from mail_acceptance a join messages m on a.intent_id=m.id"
                    ).fetchall()
                assert (
                    len(rows) == 1
                    and rows[0][0] == mid
                    and rows[0][2:] == ("mission-control", outcome)
                )
                assert rows[0][1] in receipt and rows[0][1] != mid
                assert (
                    'authority="mc-attested-owner"'
                    in json.loads(deliveries[0])["message"]["content"]
                )
                print(
                    "PASS one actor, one durable commit, one handoff, lookup", expected
                )
                if transcript:
                    transcript.exercise(page, MESSAGE)
                    choice.exercise(page, origin)
                assert not errors, errors
            except Exception:
                print(
                    "UI",
                    page.locator("body").inner_text()[:1100],
                    errors[:3],
                    page.locator("[data-item]").evaluate_all(
                        "a=>a.map(n=>n.dataset.item).slice(0,12)"
                    ),
                )
                raise
            finally:
                browser.close()
    finally:
        if transcript:
            transcript.done.set()
        for c in children:
            if c.poll() is None:
                c.terminate()
            try:
                c.wait(4)
            except subprocess.TimeoutExpired:
                c.kill()
                c.wait()
        for server in servers:
            server.shutdown()
            server.server_close()
        for name in ("collector", "daemon"):
            if (root / name).exists():
                for line in (root / name).read_text().splitlines():
                    if "panicked" in line or (
                        len(line) < 190
                        and any(
                            s in line.lower()
                            for s in ("error", "invalid", "failed", "refused")
                        )
                    ):
                        print(
                            name, re.sub("actor=\\S+", "actor=<synthetic>", line)[:190]
                        )


if __name__ == "__main__":
    for outcome in sys.argv[2:] or [
        "delivered",
        "queued",
        "delivery_failed",
        "delivery_unknown",
        "delivery_gap",
        "accepted",
        "refused",
    ]:
        with tempfile.TemporaryDirectory(prefix="mc-contract-") as root:
            run(Path(root), outcome)
