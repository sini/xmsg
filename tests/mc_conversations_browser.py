#!/usr/bin/env python3
"""Mission Control Conversations view: browser cells over a redacted synthetic fleet.

Every name, id and message here is synthetic. With --screenshots DIR it also writes the
preview at tablet portrait, tablet landscape and desktop, and a frame sequence of a message
arriving, its delivery confirming and its reply.
"""

import argparse
import base64
import hashlib
import http.server
import json
import re
import sys
import threading
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tmjs_web_roster_browser import CANONICAL_CSP, WS_GUID, ws_recv_frame, ws_send_text  # noqa: E402

NOW_MS = 1795000000000
NOW = NOW_MS // 1000
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

WS1, BOX, LAP, VAULT = "alice.workstation", "alice.buildbox", "alice.laptop", "alice.vault"
ORCH = f"7f3c2a10-5b1e-4c2d-9a41-0b5d2e7f9c13@{WS1}"
REVIEW = f"1d2e3f40-1111-4c2d-8a41-0b5d2e7f9c14@{WS1}"
QUIET = f"5a6b7c80-2222-4c2d-8a41-0b5d2e7f9c15@{WS1}"
BUILD = f"9e41b7d2-5c3a-4f08-b6e1-3d7a0c9f2e58@{BOX}"
OPS = f"2c3d4e50-3333-4f08-b6e1-3d7a0c9f2e59@{BOX}"
TRAVEL = f"8a9b0c10-4444-4f08-b6e1-3d7a0c9f2e60@{LAP}"
NOLABEL = f"3b4c5d60-5555-4f08-b6e1-3d7a0c9f2e61@{LAP}"


def act(state, at, **extra):
    return {"state": state, "state_epoch": "e1", "incarnation": 1, "revision": 1,
            "changed_at": at, "fresh_at": at, **extra}


def endpoint(eid, node, harness, label, activity, context=None):
    d = {"id": eid, "node": node, "kind": "instance", "harness": harness, "state": "registered"}
    if label:
        d["label"] = label
    if context:
        d["context"] = {"updated_at": NOW - 60, "generation": 1, "stale": False, **context}
    return {"descriptor": d, "activity": activity}


def nodes():
    return [
        {"node": WS1, "status": "healthy", "delivery": "live", "last_source_at": NOW_MS - 2000,
         "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
         "exchanges": [], "source_gaps": [], "endpoints": [
             endpoint(ORCH, WS1, "claude", "xmsg-design-2a", act("working", NOW - 30),
                      {"repo": "example/xmsg", "branch": "mc/conversations", "task": "Conversations preview"}),
             endpoint(REVIEW, WS1, "codex", "docs-review-c1", act("idle", NOW - 300)),
             endpoint(QUIET, WS1, "claude", "release-notes-d4", act("idle", NOW - 900)),
         ]},
        {"node": BOX, "status": "healthy", "delivery": "live", "last_source_at": NOW_MS - 4000,
         "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
         "exchanges": [], "source_gaps": [], "endpoints": [
             endpoint(BUILD, BOX, "codex", "nix-config-b5", act("working", NOW - 20, reason="background")),
             endpoint(OPS, BOX, "claude", "fleet-ops-e2", act("blocked", NOW - 120, block="permission")),
         ]},
        {"node": LAP, "status": "stale", "delivery": "delayed", "last_source_at": NOW_MS - 2_400_000,
         "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
         "exchanges": [], "source_gaps": [], "endpoints": [
             endpoint(TRAVEL, LAP, "claude", "travel-notes-f9", act("idle", NOW - 2400)),
             endpoint(NOLABEL, LAP, "agy", None, act("idle", NOW - 2400)),
         ]},
        {"node": VAULT, "status": "healthy", "delivery": "live", "last_source_at": NOW_MS - 3000,
         "history_hidden": True, "endpoints_truncated": False, "exchanges": [], "source_gaps": [], "endpoints": []},
    ]


def event(seq, at, kind, frm, to, mid, available, **extra):
    return {"sequence": seq, "source_at": at, "observed_at": at, "persisted_at": at, "kind": kind,
            "from": frm, "to": to, "message_id": mid, "available": available, **extra}


HISTORY = [
    (WS1, event(1, NOW - 600, "message_recorded", ORCH, BUILD, "m-fed", "retained_at_capture", thread_id="t-fed", outcome="accepted")),
    (BOX, event(2, NOW - 598, "arrival", ORCH, BUILD, "m-fed", "retained_at_capture", thread_id="t-fed", outcome="delivered")),
    (BOX, event(3, NOW - 420, "reply_recorded", BUILD, ORCH, "m-fed", "retained_at_capture", thread_id="t-fed", reply_id=1, outcome="pushed")),
    (WS1, event(4, NOW - 300, "message_recorded", ORCH, REVIEW, "m-docs", "not_recorded", thread_id="t-docs", outcome="delivered")),
    (LAP, event(5, NOW - 2500, "message_recorded", TRAVEL, ORCH, "m-travel", "not_recorded", outcome="queued")),
]

EXECUTOR = {
    "node": BOX, "delivery": "live", "observed_at": NOW_MS - 1000, "available": {"state": "ok"}, "truncated": False,
    "commands": ["stop"], "templates": [],
    "sessions": [{
        "session_id": "build-session", "generation": 3, "team_id": "builders", "harness": "codex",
        "repo_identity": "example/nix-config", "base_revision": "a" * 40, "state": "background",
        "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
        "ready": True, "address": BUILD, "observed_at": NOW_MS - 1000, "backend": "tmux",
    }],
}


CHOICE_FORM = {
    "choice_id": "choice-live", "expires_at": NOW + 600, "message": "Which branch should the build use?",
    "selects": [
        {"name": "question_0", "title": "Branch", "multi": False, "required": True,
         "options": [{"value": "main", "title": "main"}, {"value": "train", "title": "train"}]},
        {"name": "question_1", "title": "Extras", "multi": True, "required": False,
         "options": [{"value": "docs", "title": "Docs"}, {"value": "bench", "title": "Bench"}]},
    ],
}


class Fixture:
    def __init__(self, assets: Path):
        self.assets = assets
        self.js = next(p.name for p in assets.iterdir() if p.name.endswith(".js"))
        self.css = next(p.name for p in assets.iterdir() if p.name.endswith(".css"))
        self.conns = []
        self.frames = []
        self.seq = 100
        self.cond = threading.Condition()
        # Browser send: None offers no `send`; "admit" and "refuse" answer a commit that way.
        self.send_mode = None
        self.viewer = False
        # False: the hello withholds `transcript` and `message_body`, as for a grant without them.
        self.body_caps = True
        self.prepared = {}

    def shell(self) -> bytes:
        return (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>Mission Control</title><link rel=\"stylesheet\" href=\"/assets/{self.css}\">"
            f"<script defer src=\"/assets/{self.js}\"></script></head><body><main>"
            "<header class=\"mc-shell-bar\"><h1>Mission Control</h1><nav class=\"mc-shell-actions\">"
            "<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"tok\">"
            "<button class=\"mc-btn\" type=\"submit\">Sign out</button></form></nav></header>"
            f"<div id=\"mc-live\"{' data-viewer=\"true\"' if self.viewer else ''}></div><div id=\"mc-ssr\"></div></main></body></html>"
        ).encode()

    def push(self, node, ev):
        self.seq += 1
        ws_send_text(self.conns[-1], json.dumps({
            "v": 1, "type": "event", "sub": "fleet", "seq": self.seq, "cursor": f"c{self.seq}",
            "at": NOW_MS, "delta": {"kind": "exchange", "node": node, "event": ev}}))

    def reply(self, conn, msg):
        t = msg.get("type")
        if t == "hello":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "hello", "re": msg["id"], "protocol": 1,
                "capabilities": ["observe", "activity", "executor", "commands"]
                + (["transcript", "message_body"] if self.body_caps else [])
                + (["send"] if self.send_mode else []),
                "connection": "c_1", "actor": {"principal": "p_1", "display": "owner", "class": "browser"},
                "lease_expires_at": NOW_MS + 600000, "server_at": NOW_MS,
                "limits": {"max_client_message_bytes": 16384, "max_server_message_bytes": 262144,
                           "max_json_depth": 16, "subscriptions_per_connection": 16, "tick_interval_ms": 15000}}))
        elif t == "history":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "history_page", "re": msg["id"], "retained_from": NOW_MS - 86_400_000, "truncated": False,
                "items": [{"kind": "exchange", "node": n, "event": e} for n, e in HISTORY]}))
        elif t == "message_body":
            text = {"m-fed": "Run the federation tests on this branch. Reply with any failures.",
                    "m-live": "Rebuild the buildbox closure and report the store path.",
                    "m-docs": "Review the docs draft before the release notes.",
                    "m-anon": "Check the release checklist."}.get(msg["message_id"])
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "message_body", "re": msg["id"], "node": msg["node"], "message_id": msg["message_id"],
                "body": {"created_at": NOW - 600, "text": text, "truncated": False} if text else None}))
        elif t == "transcript":
            replies = [{"seq": 1, "message_id": "m-fed", "created_at": NOW - 420, "replier_session_id": "build-session",
                        "text": "Federation tests pass on this branch.", "truncated": False}]
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "transcript", "re": msg["id"], "node": msg["node"], "message_id": msg["message_id"],
                "replies": replies if msg["message_id"] == "m-fed" else [], "has_more": False}))
        elif t == "prepare" and msg["verb"] == "send":
            target = msg["target"]
            self.prepared[msg["request_id"]] = target["endpoint"]
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_s", "digest": "sha256:" + "c" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": "send", "node": target["node"], "endpoint": target["endpoint"],
                                 "incarnation": target["incarnation"], "state_epoch": target["state_epoch"],
                                 "params": [{"name": "text", "value": msg["params"]["text"]}]}}))
        elif t == "commit" and msg["request_id"] in self.prepared:
            endpoint = self.prepared[msg["request_id"]]
            receipt = {"v": 1, "type": "receipt", "request_id": msg["request_id"], "receipt_id": "r_send", "at": NOW_MS}
            ws_send_text(conn, json.dumps({**receipt, "re": msg["id"], "outcome": "effect_unknown"}))

            def settle():
                if self.send_mode == "refuse":
                    ws_send_text(conn, json.dumps({**receipt, "outcome": "refused", "code": "not_found_or_denied"}))
                    return
                ws_send_text(conn, json.dumps({**receipt, "outcome": "admitted",
                                               "message": {"id": "m-mc", "address": endpoint}}))
                time.sleep(0.6)
                node = endpoint.rsplit("@", 1)[1]
                # The sender is an anonymous label, so the export names no `from` (or `to`, for the reply).
                sent = event(20, NOW - 1, "message_recorded", None, endpoint, "m-mc", "not_recorded", outcome="delivered")
                self.push(node, {k: v for k, v in sent.items() if v is not None})
                time.sleep(0.6)
                reply = event(21, NOW, "reply_recorded", endpoint, None, "m-mc", "not_recorded", reply_id=1, outcome="pushed")
                self.push(node, {k: v for k, v in reply.items() if v is not None})
            threading.Timer(0.8, settle).start()
        elif t == "choice_view":
            # The executor's `choice` read: a form for `choice-live`, nothing for any other.
            reply = {"v": 1, "type": "choice_view", "re": msg["id"], **{k: msg[k] for k in (
                "node", "session_id", "generation", "turn_id", "choice_id")}}
            if msg["choice_id"] == "choice-live":
                reply.update(outcome="pending", choice=CHOICE_FORM)
            else:
                reply.update(outcome="unavailable")
            ws_send_text(conn, json.dumps(reply))
        elif t == "prepare" and msg["verb"] == "choose":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_c", "digest": "sha256:" + "d" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": "choose", "node": msg["target"]["node"], "selector": msg["target"]["selector"],
                                 "params": [{"name": k, "value": v} for k, v in msg["params"]["answers"].items()],
                                 "expires_at": NOW + 600}}))
        elif t == "prepare":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_1", "digest": "sha256:" + "b" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": msg["verb"], "node": msg["target"]["node"],
                                 "selector": msg["target"]["selector"],
                                 "params": [{"name": "reason", "value": msg["params"]["reason"]}] if msg["verb"] == "replace" else []}}))
        elif t == "subscribe":
            kind = msg["scope"]["kind"]
            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"], "sub": msg["sub"],
                                           "mode": "snapshot", "stream_epoch": "e1"}))
            snap = {"v": 1, "type": "snapshot", "sub": msg["sub"], "part": 0, "final": True, "stream_epoch": "e1",
                    "cursor": f"{msg['sub']}_c1", "server_at": NOW_MS + 100, "truncated": False, "nodes": []}
            if kind == "fleet":
                snap["nodes"] = nodes()
            elif kind == "node":
                snap["nodes"] = [n for n in nodes() if n["node"] == msg["scope"]["node"]]
            elif kind == "attention":
                snap["attention"] = [
                    {"id": "att-ops", "kind": "blocked_permission", "node": BOX, "endpoint": OPS,
                     "since": NOW_MS - 120000, "detail": {"delivery": "live"}},
                    {"id": "att-lap", "kind": "node_stale", "node": LAP, "since": NOW_MS - 2_400_000,
                     "detail": {"delivery": "delayed"}},
                ]
            elif kind == "executor":
                node = msg["scope"]["node"]
                snap["executor"] = EXECUTOR if node == BOX else {**EXECUTOR, "node": node, "sessions": [], "commands": []}
            ws_send_text(conn, json.dumps(snap))


def make_handler(fx: Fixture):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            if self.headers.get("Upgrade", "").lower() == "websocket":
                key = self.headers.get("Sec-WebSocket-Key", "")
                accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
                self.send_response(101, "Switching Protocols")
                for k, v in (("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", accept),
                             ("Sec-WebSocket-Protocol", "xmsg.mission-control.v1")):
                    self.send_header(k, v)
                self.end_headers()
                conn = self.connection
                conn.settimeout(30.0)
                with fx.cond:
                    fx.conns.append(conn)
                    fx.cond.notify_all()
                try:
                    while True:
                        op, data = ws_recv_frame(conn)
                        if op is None or op == 0x8:
                            break
                        if op == 0x1:
                            msg = json.loads(data)
                            fx.frames.append(msg)
                            fx.reply(conn, msg)
                except OSError:
                    pass
                return
            if path == "/":
                self._send(200, "text/html; charset=utf-8", fx.shell())
            elif path in (f"/assets/{fx.js}", f"/assets/{fx.css}"):
                ctype = "application/javascript" if path.endswith(".js") else "text/css"
                self._send(200, f"{ctype}; charset=utf-8", (fx.assets / path.rsplit("/", 1)[1]).read_bytes())
            else:
                self._send(404, "text/plain", b"not found")

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CANONICAL_CSP)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    return Handler


def open_page(browser, origin, fx, hash_="", **ctx):
    context = browser.new_context(**ctx)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{origin}/{hash_}", wait_until="domcontentloaded")
    page.wait_for_selector("[data-mc-conversations] [data-thread]", timeout=8000)
    page.errors = errors
    return context, page


def agent_button(page, name):
    return page.locator(".mc-convo-rail [data-agent]").filter(has_text=name)


def cell_names(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        rail = page.locator(".mc-convo-rail")
        for name in ("xmsg-design-2a", "nix-config-b5", "fleet-ops-e2", "travel-notes-f9"):
            expect(rail).to_contain_text(name)
        expect(rail).to_contain_text("label unavailable from this node")
        agent_button(page, "xmsg-design-2a").click()
        expect(page.locator("[data-agent-detail]")).to_be_visible()
        for sel in (".mc-convo-rail", ".mc-convo-main", ".mc-convo-detail", ".mc-banner"):
            text = page.locator(sel).inner_text()
            assert not UUID_RE.search(text), f"UUID visible in {sel}: {text[:400]}"
        page.locator(".mc-diagnostics summary").click()
        expect(page.locator(".mc-diagnostics")).to_contain_text(ORCH)
        assert not page.errors, page.errors
    finally:
        context.close()


def rail_current(page, key):
    """Exactly one rail entry is current, it is the routed selection, and it holds focus."""
    want = json.dumps(key, separators=(",", ":"))
    current = page.locator(".mc-convo-rail [aria-current='true']")
    expect(current).to_have_count(1)
    expect(current).to_have_attribute("data-rail-key", want)
    # Polled: the page re-renders every second, and a probe can land between two renders.
    try:
        page.wait_for_function(
            "() => { const c = document.querySelector(\".mc-convo-rail [aria-current='true']\");"
            " return c !== null && c === document.activeElement; }", timeout=2000)
    except Exception:
        active = page.evaluate("(document.activeElement && document.activeElement.outerHTML || '').slice(0, 160)")
        raise AssertionError(f"focus is not on the selected rail entry: {active}") from None


def cell_selection(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        def check(kind, *key):
            want = json.dumps([kind, *key], separators=(",", ":"))
            expect(page.locator(".mc-convo-main")).to_have_attribute("data-timeline-for", want)
            expect(page.locator(".mc-convo-detail")).to_have_attribute("data-detail-for", want)
        agent_button(page, "nix-config-b5").click()
        check("agent", BOX, BUILD)
        expect(page.locator(".mc-diagnostics dd").nth(1)).to_have_text(BOX)
        # A participant on another node: timeline and detail move together, never a mixed node.
        page.locator(f".mc-bubble [data-participant='{json.dumps([WS1, ORCH], separators=(',', ':'))}']").first.click()
        check("agent", WS1, ORCH)
        expect(page.locator(".mc-diagnostics dd").nth(1)).to_have_text(WS1)
        assert "/agent/alice.workstation/" in page.url, page.url
        rail_current(page, ["agent", WS1, ORCH])
        page.locator("[data-thread='t:t-fed']").click()
        check("thread", "t:t-fed")
        rail_current(page, ["thread", "t:t-fed"])
        # The URL is the shared selection: a reload restores it, and the Fleet view reads the same one.
        page.reload(wait_until="domcontentloaded")
        check("thread", "t:t-fed")
        agent_button(page, "fleet-ops-e2").click()
        page.locator("[data-mc-view='roster']").click()
        expect(page.locator("[data-session-panel='endpoint'] h2")).to_have_text("fleet-ops-e2")
        assert "#/fleet/agent/alice.buildbox/" in page.url, page.url
        page.locator("[data-mc-view='conversations']").click()
        check("agent", BOX, OPS)
    finally:
        context.close()


def cell_signals(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        banner = page.locator(".mc-banner")
        for key, label in (("feed", "Live feed"), ("nodes", "Node reports"), ("sessions", "Sessions")):
            expect(banner.locator(f"[data-signal='{key}'] .mc-signal-label")).to_have_text(label, ignore_case=True)
        expect(banner.locator("[data-signal='feed']")).to_have_attribute("data-signal-state", "connected")
        expect(banner.locator("[data-signal='nodes']")).to_have_attribute("data-signal-state", "delayed")
        expect(banner.locator("[data-signal='nodes']")).to_have_text(re.compile("3 of 4 on time"))
        expect(banner.locator("[data-signal-detail='nodes']")).to_be_hidden()
        banner.locator(".mc-signals-line").click()
        page.wait_for_timeout(1200)  # the drilldown stays open across the once-a-second re-render
        expect(banner.locator("[data-signal-detail='feed']")).to_contain_text("last server message")
        expect(banner.locator("[data-signal-detail='nodes']")).to_contain_text("alice.laptop (stale, last report 40m ago)")
        text = banner.inner_text()
        assert not re.search(r"\bDelayed\b", text), text
        needs = page.locator(".mc-convo-rail [data-agent] .mc-dot-needs_human").count()
        stale = page.locator(".mc-convo-rail [data-agent] .mc-dot-offline").count()
        expect(banner.locator("[data-signal='sessions']")).to_contain_text(f"{needs} of 7 needs a human")
        expect(banner.locator("[data-signal-detail='sessions']")).to_contain_text(f"{needs} needs a human")
        expect(banner.locator("[data-signal-detail='sessions']")).to_contain_text(f"{stale} offline or stale")
        assert needs == 1 and stale == 2, (needs, stale)
    finally:
        context.close()


def cell_empty_states(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        expect(page.locator("[data-empty-state='retention']")).to_contain_text(
            "Mission Control keeps history from 2026-11-17 ")
        expect(page.locator("[data-empty-state='retention']")).to_contain_text("Each node also keeps its own window")
        agent_button(page, "release-notes-d4").click()
        expect(page.locator(".mc-timeline [data-empty-state='none']")).to_contain_text("No messages yet")
        page.locator("[data-thread='t:t-docs']").click()
        # The node marks every send not_recorded; an owner who can fetch text is offered it, not "Metadata only".
        expect(page.locator(".mc-timeline").get_by_role("button", name="Show text")).to_have_count(1)
        expect(page.locator("[data-metadata-only]")).to_have_count(0)
        agent_button(page, "travel-notes-f9").click()
        expect(page.locator("[data-empty-state='stale']")).to_contain_text("stale since")
        page.goto(f"{origin}/#/conversations/agent/{VAULT}/secret%40{VAULT}", wait_until="domcontentloaded")
        expect(page.locator("[data-empty-state='hidden']")).to_contain_text("Not visible to you")
        assert page.locator(".mc-convo-rail").inner_text().count("alice.vault") == 0
    finally:
        context.close()


def cell_actions(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "xmsg-design-2a").click()
        expect(page.locator("[data-composer]")).to_have_text("Read-only: sending from Mission Control is not available yet.")
        expect(page.locator("textarea, [data-action='Send a message']")).to_have_count(0)
        stop = page.locator("[data-action='Stop session']")
        expect(stop).to_be_disabled()
        expect(page.locator("#" + stop.get_attribute("aria-describedby"))).to_contain_text("Not executor-managed")
        expect(page.locator("[data-capability='terminal_input']")).to_have_attribute("data-available", "false")
        agent_button(page, "nix-config-b5").click()
        expect(page.locator("[data-action='Stop session']")).to_be_enabled()
        expect(page.locator("[data-capability='terminal_view']")).to_contain_text("not granted")
        before = len(fx.frames)
        page.locator("[data-action='Stop session']").click()
        expect(page.get_by_role("button", name="Confirm stop")).to_be_visible()
        prepared = [f for f in fx.frames[before:] if f.get("type") == "prepare"]
        assert prepared and prepared[0]["verb"] == "stop" and prepared[0]["target"]["selector"]["session_id"] == "build-session"
    finally:
        context.close()


def cell_interrupt(browser, origin, fx):
    saved = (EXECUTOR["commands"], EXECUTOR["sessions"])
    EXECUTOR["commands"] = ["stop", "interrupt"]
    EXECUTOR["sessions"] = saved[1] + [{
        "session_id": "ops-session", "generation": 2, "team_id": "ops", "harness": "claude",
        "repo_identity": "example/fleet", "base_revision": "b" * 40, "state": "working",
        "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
        "ready": True, "address": OPS, "observed_at": NOW_MS - 1000, "turn_id": "turn-7",
    }]
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "nix-config-b5").click()
        interrupt = page.locator("[data-action='Interrupt turn']")
        expect(interrupt).to_be_disabled()
        expect(page.locator("#" + interrupt.get_attribute("aria-describedby"))).to_contain_text("Terminal-backed session")
        resume = page.locator("[data-action='Resume']")
        expect(resume).to_be_disabled()
        expect(page.locator("#" + resume.get_attribute("aria-describedby"))).to_have_text("Not supported by the executor.")
        agent_button(page, "fleet-ops-e2").click()
        expect(page.locator("[data-work-readiness]")).to_have_text("Not ready for work")
        expect(interrupt).to_be_enabled()
        before = len(fx.frames)
        interrupt.click()
        expect(page.get_by_role("button", name="Confirm interrupt")).to_be_visible()
        sent = fx.frames[before:]
        prepared = [f for f in sent if f.get("type") == "prepare"]
        assert prepared and prepared[0]["verb"] == "interrupt", sent
        assert prepared[0]["target"]["selector"] == {
            "kind": "turn", "session_id": "ops-session", "generation": 2, "turn_id": "turn-7"}, prepared[0]
        assert not [f for f in sent if f.get("type") == "commit"], "an interrupt committed before its confirmation"
        assert not page.errors, page.errors
    finally:
        context.close()
        EXECUTOR["commands"], EXECUTOR["sessions"] = saved


def cell_restart(browser, origin, fx):
    saved = (EXECUTOR["commands"], EXECUTOR["sessions"])
    EXECUTOR["commands"] = ["stop", "interrupt", "replace"]
    base_row = {
        "session_id": "ops-session", "generation": 2, "turn_id": "turn-7", "team_id": "ops",
        "harness": "claude", "repo_identity": "example/fleet", "base_revision": "b" * 40, "state": "working",
        "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
        "ready": True, "address": OPS, "observed_at": NOW_MS - 1000,
    }
    EXECUTOR["sessions"] = saved[1] + [base_row]
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "fleet-ops-e2").click()
        restart = page.locator("[data-action='Restart']")
        expect(restart).to_be_disabled()
        expect(page.locator("#" + restart.get_attribute("aria-describedby"))).to_contain_text("offered only after an interrupt")

        EXECUTOR["sessions"] = saved[1] + [{
            **base_row,
            "interrupt": {"turn_id": "turn-7", "state": "protocol_cancelled"},
            "ready_for_work": False,
        }]
        page.reload(wait_until="domcontentloaded")
        agent_button(page, "fleet-ops-e2").click()
        expect(restart).to_be_enabled()
        expect(page.locator("#" + restart.get_attribute("aria-describedby"))).to_have_text(
            "starts a new generation; the conversation does not resume")
        before = len(fx.frames)
        restart.click()
        expect(page.get_by_role("button", name="Confirm restart")).to_be_visible()
        sent = fx.frames[before:]
        prepared = [f for f in sent if f.get("type") == "prepare"]
        assert prepared and prepared[0]["verb"] == "replace", sent
        assert prepared[0]["target"]["selector"] == {
            "kind": "execution", "session_id": "ops-session", "generation": 2}, prepared[0]
        assert prepared[0]["params"] == {"reason": "interrupted"}, prepared[0]
        assert not [f for f in sent if f.get("type") == "commit"], "a restart committed before its confirmation"
        assert not page.errors, page.errors
    finally:
        context.close()
        EXECUTOR["commands"], EXECUTOR["sessions"] = saved


def cell_choose(browser, origin, fx):
    """Requests renders a parked choice from the read only: a radio and a checkbox group and no
    free-text input; Submit waits for the required select; the prepare carries the picks and no
    commit is sent before the confirm click. A choice whose form cannot be read stays pending with
    Answer disabled and no form."""
    saved = (EXECUTOR["commands"], EXECUTOR["sessions"])
    EXECUTOR["commands"] = ["stop", "choose"]
    row = {
        "team_id": "ops", "harness": "claude", "repo_identity": "example/fleet", "base_revision": "b" * 40,
        "state": "working", "ready": True, "address": OPS, "observed_at": NOW_MS - 1000,
        "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
    }
    EXECUTOR["sessions"] = saved[1] + [
        {**row, "session_id": "ops-session", "generation": 2, "turn_id": "turn-7",
         "pending_choice": {"choice_id": "choice-live", "expires_at": NOW + 600, "selects": 2}},
        {**row, "session_id": "gone-session", "generation": 1, "turn_id": "turn-1",
         "pending_choice": {"choice_id": "choice-gone", "expires_at": NOW + 600, "selects": 1}},
        {**row, "session_id": "closing-session", "generation": 4, "turn_id": "turn-4",
         "pending_choice": {"choice_id": "choice-live", "expires_at": NOW + 600, "selects": 2}},
    ]
    context, page = open_page(browser, origin, fx)
    try:
        page.get_by_role("button", name="Requests", exact=True).click()
        live = page.locator("[data-executor-choice*='ops-session']")
        expect(live).to_contain_text("needs a choice (2 questions)")
        before = len(fx.frames)
        live.locator("[data-choice-action='answer']").click()
        form = live.locator("form[data-choice-form]")
        expect(form).to_contain_text("Which branch should the build use?")
        expect(form.locator("input[type='radio']")).to_have_count(2)
        expect(form.locator("input[type='checkbox']")).to_have_count(2)
        expect(form.locator("input[type='text'], textarea, input:not([type])")).to_have_count(0)
        submit = form.locator("[data-choice-action='submit']")
        expect(submit).to_be_disabled()
        form.get_by_label("Docs").check()
        expect(submit).to_be_disabled()
        form.get_by_label("train").check()
        expect(submit).to_be_enabled()
        submit.click()
        expect(live.locator("[data-choice-review]")).to_contain_text("Branch: train")
        confirm = live.locator("[data-choice-action='confirm']")
        expect(confirm).to_be_visible()
        sent = fx.frames[before:]
        assert [f["type"] for f in sent if f.get("type") in ("choice_view", "prepare", "commit")] == [
            "choice_view", "prepare"], sent
        prepared = [f for f in sent if f.get("type") == "prepare"][0]
        assert prepared["verb"] == "choose", prepared
        assert prepared["target"]["selector"] == {
            "kind": "turn", "session_id": "ops-session", "generation": 2, "turn_id": "turn-7"}, prepared
        assert prepared["params"] == {"choice_id": "choice-live",
                                      "answers": {"question_0": ["train"], "question_1": ["docs"]}}, prepared
        assert not [f for f in sent if f.get("type") == "commit"], "an answer committed before its confirmation"
        confirm.click()
        deadline = time.time() + 5
        while not [f for f in fx.frames[before:] if f.get("type") == "commit"] and time.time() < deadline:
            time.sleep(0.05)
        assert [f for f in fx.frames[before:] if f.get("type") == "commit"], "the confirm click sent no commit"

        # A form read while the choice was pending is not answerable once the choice closes.
        closing = page.locator("[data-executor-choice*='closing-session']")
        closing.locator("[data-choice-action='answer']").click()
        expect(closing.locator("form[data-choice-form]")).to_have_count(1)
        sub = [f for f in fx.frames if f.get("type") == "subscribe" and f["scope"].get("kind") == "executor"
               and f["scope"].get("node") == BOX][-1]["sub"]
        closed = [dict(r) for r in EXECUTOR["sessions"]]
        for r in closed:
            if r["session_id"] == "closing-session":
                r.pop("pending_choice")
                r["last_choice"] = {"choice_id": "choice-live", "state": "response_submitted"}
        fx.seq += 1
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "event", "sub": sub, "seq": fx.seq, "cursor": f"{sub}_c{fx.seq}", "at": NOW_MS,
            "delta": {"kind": "executor_changed", **{**EXECUTOR, "sessions": closed}}}))
        expect(closing).to_contain_text("No longer pending")
        expect(closing.locator("form, [data-choice-action='submit']")).to_have_count(0)

        gone = page.locator("[data-executor-choice*='gone-session']")
        gone.locator("[data-choice-action='answer']").click()
        expect(gone).to_contain_text("pending · Answer in the session")
        expect(gone.locator("[data-choice-action='answer']")).to_be_disabled()
        expect(gone.locator("form")).to_have_count(0)
        assert not page.errors, page.errors
    finally:
        context.close()
        EXECUTOR["commands"], EXECUTOR["sessions"] = saved


def cell_chronology(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        for route in ("", "#/conversations/thread/t%3At-fed"):
            if route:
                page.goto(f"{origin}/{route}", wait_until="domcontentloaded")
            expect(page.locator(".mc-bubble").first).to_be_visible()
            times = page.locator(".mc-bubble time").evaluate_all("ts => ts.map(t => Date.parse(t.dateTime))")
            assert times == sorted(times) and len(times) >= 2, times
            cutoff = page.locator("[data-cutoff]")
            if not route:
                expect(cutoff).to_have_count(1)
                assert int(cutoff.get_attribute("data-cutoff")) <= times[0], (cutoff.get_attribute("data-cutoff"), times[0])
                # The full timeline is one chronological column.
                expect(page.locator("ol.mc-bubbles-single")).to_have_count(1)
            else:
                expect(cutoff).to_have_count(0)
    finally:
        context.close()


def cell_drawer_touch(browser, origin, fx):
    context, page = open_page(browser, origin, fx, viewport={"width": 820, "height": 1180}, has_touch=True)
    try:
        heights = page.locator(".mc-convo-rail [data-rail-key]").evaluate_all(
            "bs => bs.map(b => b.getBoundingClientRect().height)")
        assert min(heights) >= 44, heights
        expect(page.locator(".mc-convo-detail")).to_have_count(0)
        agent_button(page, "nix-config-b5").tap()
        drawer = page.locator(".mc-convo-detail")
        expect(drawer).to_have_count(0)
        page.locator("[data-drawer-open]").tap()
        expect(drawer).to_have_attribute("data-detail-for", json.dumps(["agent", BOX, BUILD], separators=(",", ":")))
        position = drawer.evaluate("e => getComputedStyle(e).position + ' ' + innerWidth")
        assert position.startswith("fixed "), position
        page.locator("[data-drawer-close]").tap()
        expect(drawer).to_have_count(0)
        expect(page.locator(".mc-convo-main")).to_have_attribute(
            "data-timeline-for", json.dumps(["agent", BOX, BUILD], separators=(",", ":")))
        page.locator("[data-drawer-open]").tap()
        expect(drawer).to_have_count(1)
    finally:
        context.close()


def cell_tablet_chat_first(browser, origin, fx):
    """Tablet: a deep-linked thread shows the chat, the drawer opens only on Details and closes on
    Escape with focus back on its trigger; lanes follow the timeline's width, not the viewport's."""
    for width, height in ((820, 1180), (1180, 820)):
        context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed",
                                  viewport={"width": width, "height": height})
        try:
            timeline_for = json.dumps(["thread", "t:t-fed"], separators=(",", ":"))
            main = page.locator(".mc-convo-main")
            expect(main).to_have_attribute("data-timeline-for", timeline_for)
            expect(page.locator(".mc-bubble")).to_have_count(2)
            page.wait_for_timeout(1200)  # still chat-first after a re-render
            expect(page.locator(".mc-convo-detail")).to_have_count(0)
            pane = main.evaluate("e => e.clientWidth")
            lefts = page.locator(".mc-bubble").evaluate_all("bs => bs.map(b => Math.round(b.getBoundingClientRect().left))")
            single = len(set(lefts)) == 1 or max(lefts) - min(lefts) <= 24
            assert single == (pane < 576), (width, pane, lefts)
            trigger = page.locator("[data-drawer-open]")
            trigger.click()
            expect(page.locator(".mc-convo-detail")).to_have_attribute("data-detail-for", timeline_for)
            assert page.evaluate("document.activeElement.dataset.drawerClose !== undefined")
            page.keyboard.press("Escape")
            expect(page.locator(".mc-convo-detail")).to_have_count(0)
            expect(main).to_have_attribute("data-timeline-for", timeline_for)
            assert "/thread/" in page.url, page.url
            assert page.evaluate("document.activeElement.dataset.drawerOpen !== undefined"), "focus did not return to Details"
        finally:
            context.close()


def cell_keyboard(browser, origin, fx):
    context, page = open_page(browser, origin, fx)
    try:
        page.locator(".mc-convo-filter").focus()
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.dataset.railKey") == "all"
        page.keyboard.press("ArrowDown")
        page.keyboard.press("Enter")
        first = page.locator(".mc-convo-rail [data-agent]").first.get_attribute("data-rail-key")
        rail_current(page, json.loads(first))
        page.wait_for_timeout(1200)  # focus survives the once-a-second re-render
        rail_current(page, json.loads(first))
        for _ in range(page.locator(".mc-convo-rail [data-agent]").count()):
            page.keyboard.press("ArrowDown")
        page.keyboard.press(" ")
        key = json.loads(page.evaluate("document.activeElement.dataset.railKey"))
        assert key[0] == "thread", key
        rail_current(page, key)
        expect(page.locator(".mc-convo-detail")).to_have_attribute("data-detail-for", json.dumps(key, separators=(",", ":")))
    finally:
        context.close()


def cell_light(browser, origin, fx):
    context, page = open_page(browser, origin, fx, color_scheme="light")
    try:
        assert page.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(252, 250, 247)"
        assert page.locator(".mc-rail-name").first.evaluate("e => getComputedStyle(e).color") == "rgb(30, 26, 22)"
        assert page.locator(".mc-bubble").first.evaluate("e => getComputedStyle(e).backgroundColor") == "rgb(252, 250, 247)"
    finally:
        context.close()


def live_exchange(fx):
    """A new message, its delivery, then its reply: three truthful events."""
    yield lambda: fx.push(WS1, event(10, NOW - 5, "message_recorded", ORCH, BUILD, "m-live", "retained_at_capture",
                                     thread_id="t-fed", outcome="accepted"))
    yield lambda: fx.push(BOX, event(11, NOW - 4, "arrival", ORCH, BUILD, "m-live", "retained_at_capture",
                                     thread_id="t-fed", outcome="delivered"))
    yield lambda: fx.push(BOX, event(12, NOW - 2, "reply_recorded", BUILD, ORCH, "m-live", "retained_at_capture",
                                     thread_id="t-fed", reply_id=1, outcome="pushed"))


def cell_motion(browser, origin, fx):
    for reduce in (False, True):
        context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed",
                                  reduced_motion="reduce" if reduce else "no-preference")
        try:
            expect(page.locator(".mc-bubble")).to_have_count(2)
            assert page.locator(".mc-arrive").count() == 0, "the first paint animated history"
            send = next(live_exchange(fx))
            send()
            row = page.locator(".mc-bubble[data-message='msg:m-live:']")
            expect(row).to_have_class(re.compile(r"\bmc-arrive\b"), timeout=2000)
            running = row.evaluate("e => e.getAnimations({ subtree: true }).length")
            assert (running == 0) if reduce else (running > 0), (reduce, running)
        finally:
            context.close()


def screenshots(browser, origin, fx, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    shots = [(f"{scheme}-{name}", size, scheme) for scheme in ("dark", "light")
             for name, size in (("tablet-portrait-820x1180", (820, 1180)), ("tablet-landscape-1180x820", (1180, 820)),
                                ("desktop-1440x900", (1440, 900)))]
    for name, size, scheme in shots:
        context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed",
                                  viewport={"width": size[0], "height": size[1]}, color_scheme=scheme)
        try:
            page.locator(".mc-bubble").first.get_by_role("button", name="Show text").click()
            expect(page.locator(".mc-body").first).to_contain_text("federation tests")
            page.locator("[data-participant]").first.click()
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(out / f"{name}-agent.png"))
            page.locator("[data-thread='t:t-fed']").click()
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(out / f"{name}-thread.png"))
            page.locator(".mc-convo-rail button", has_text="All conversations").click()
            page.screenshot(path=str(out / f"{name}-all.png"), full_page=True)
        finally:
            context.close()
    frames = out / "frames"
    frames.mkdir(exist_ok=True)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed",
                              viewport={"width": 1440, "height": 1100}, color_scheme="dark")
    try:
        page.locator(".mc-bubble").first.get_by_role("button", name="Show text").click()
        page.evaluate("window.scrollTo(0, 0)")
        n = 0
        for step, send in enumerate(live_exchange(fx)):
            send()
            t0 = time.monotonic()
            for _ in range(6):
                page.screenshot(path=str(frames / f"frame-{n:03}-step{step}.png"))
                n += 1
                page.wait_for_timeout(max(0, 90 - int((time.monotonic() - t0) * 1000) % 90))
            page.wait_for_timeout(500)
            page.screenshot(path=str(frames / f"frame-{n:03}-step{step}-settled.png"))
            n += 1
    finally:
        context.close()


def cell_send_owner(browser, origin, fx):
    """An owner sends; the composer shows sending, then the receipt, then the reply."""
    fx.send_mode = "admit"
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "xmsg-design-2a").click()
        replies_before = page.locator(".mc-bubble .mc-kind").count()
        composer = page.locator("form[data-composer='send']")
        expect(composer).to_contain_text("Message to this conversation")
        page.get_by_label("Message to this conversation").fill("Status of the conversations preview?")
        before = len(fx.frames)
        page.locator("[data-action='Send message']").click()
        status = composer.locator("[data-send-state]")
        expect(status).to_have_attribute("data-send-state", "sending")
        expect(status).to_have_attribute("data-send-state", "admitted", timeout=4000)
        expect(status).to_have_attribute("data-message-id", "m-mc")
        expect(status).to_have_attribute("data-send-state", "replied", timeout=4000)
        expect(page.locator(".mc-bubble .mc-kind")).to_have_count(replies_before + 1)
        sent = [f for f in fx.frames[before:] if f.get("type") in ("prepare", "commit")]
        assert [f["type"] for f in sent] == ["prepare", "commit"], sent
        assert sent[0]["verb"] == "send" and sent[0]["target"]["endpoint"] == ORCH, sent[0]
        assert "selector" not in sent[0]["target"], sent[0]
        assert not page.errors, page.errors
    finally:
        fx.send_mode = None
        context.close()


def cell_send_refused(browser, origin, fx):
    fx.send_mode = "refuse"
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "release-notes-d4").click()
        page.get_by_label("Message to this conversation").fill("Please review.")
        page.locator("[data-action='Send message']").click()
        status = page.locator("form[data-composer='send'] [data-send-state]")
        expect(status).to_have_attribute("data-send-state", "refused", timeout=4000)
        expect(status).to_have_text("Not sent: not found or denied.")
    finally:
        fx.send_mode = None
        context.close()


def cell_send_viewer(browser, origin, fx):
    """A viewer gets no composer, even from a server that offers send, and even at a routed agent."""
    fx.send_mode, fx.viewer = "admit", True
    before = len(fx.frames)
    context = browser.new_context()
    page = context.new_page()
    try:
        page.goto(f"{origin}/#/conversations/agent/{WS1}/{ORCH}", wait_until="domcontentloaded")
        page.wait_for_selector(".mc-banner [data-signal='feed'][data-signal-state='connected']", timeout=8000)
        page.wait_for_timeout(1500)
        expect(page.locator("form[data-composer='send'], textarea, [data-action='Send message']")).to_have_count(0)
        assert not [f for f in fx.frames[before:] if f.get("type") == "prepare" and f.get("verb") == "send"]
    finally:
        fx.send_mode, fx.viewer = None, False
        context.close()


def cell_send_not_offered(browser, origin, fx):
    """Without the server's `send`, an owner keeps the read-only note; agy and Codex are never targets."""
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "xmsg-design-2a").click()
        expect(page.locator("[data-composer]")).to_have_text("Read-only: sending from Mission Control is not available yet.")
    finally:
        context.close()
    fx.send_mode = "admit"
    context, page = open_page(browser, origin, fx)
    try:
        page.locator(".mc-convo-rail [data-agent]").filter(has_text="agy session").click()
        expect(page.locator("form[data-composer='send']")).to_have_count(0)
        agent_button(page, "docs-review-c1").click()
        expect(page.locator("[data-composer]")).to_have_text("Read-only: sending from Mission Control is not available yet.")
    finally:
        fx.send_mode = None
        context.close()


def cell_text_owner(browser, origin, fx):
    """An owner reads a send's text from the sender's node (even one marked not_recorded) and a reply's text."""
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        send = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        before = len(fx.frames)
        send.get_by_role("button", name="Show text").click()
        expect(send.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.")
        asked = [(f["node"], f["message_id"]) for f in fx.frames[before:] if f.get("type") == "message_body"]
        assert asked == [(WS1, "m-docs")], asked
        page.locator("[data-thread='t:t-fed']").click()
        reply = page.locator(".mc-bubble[data-message='msg:m-fed:1']")
        before = len(fx.frames)
        reply.get_by_role("button", name="Show reply").click()
        expect(reply.locator(".mc-body")).to_have_text("Federation tests pass on this branch.")
        asked = [(f["node"], f["message_id"]) for f in fx.frames[before:] if f.get("type") == "transcript"]
        assert asked == [(BOX, "m-fed")], asked
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_text_sender_node(browser, origin, fx):
    """With no resolvable sender, the text comes from the node that recorded the send, not the first stage's node."""
    context, page = open_page(browser, origin, fx)
    try:
        # The arrival reaches the receiving node first, so stages[0] is not the sender's node.
        fx.push(BOX, {k: v for k, v in event(30, NOW - 3, "arrival", None, BUILD, "m-anon", "not_recorded",
                                             outcome="delivered").items() if v is not None})
        fx.push(WS1, {k: v for k, v in event(31, NOW - 4, "message_recorded", None, BUILD, "m-anon", "not_recorded",
                                             outcome="accepted").items() if v is not None})
        send = page.locator(".mc-bubble[data-message='msg:m-anon:']")
        before = len(fx.frames)
        send.get_by_role("button", name="Show text").click()
        expect(send.locator(".mc-body")).to_have_text("Check the release checklist.")
        asked = [(f["node"], f["message_id"]) for f in fx.frames[before:] if f.get("type") == "message_body"]
        assert asked == [(WS1, "m-anon")], asked
    finally:
        context.close()


def cell_text_withheld(browser, origin, fx):
    """Without `message_body` and `transcript` in the hello, no text is offered and no text request is sent."""
    fx.body_caps = False
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        expect(page.locator(".mc-bubble[data-message='msg:m-docs:'] [data-metadata-only]")).to_have_count(1)
        page.locator("[data-thread='t:t-fed']").click()
        expect(page.locator(".mc-bubble[data-message='msg:m-fed:1']")).to_contain_text("Text retained at its node")
        expect(page.get_by_role("button", name=re.compile("^Show (text|reply)$"))).to_have_count(0)
        assert not [f for f in fx.frames[before:] if f.get("type") in ("message_body", "transcript")]
    finally:
        fx.body_caps = True
        context.close()


def cell_text_viewer(browser, origin, fx):
    """A viewer is offered neither text, even at a routed thread from a server that offers both capabilities."""
    fx.viewer = True
    before = len(fx.frames)
    context = browser.new_context()
    page = context.new_page()
    try:
        page.goto(f"{origin}/#/conversations/thread/t%3At-fed", wait_until="domcontentloaded")
        page.wait_for_selector(".mc-banner [data-signal='feed'][data-signal-state='connected']", timeout=8000)
        page.wait_for_timeout(1500)
        expect(page.get_by_role("button", name=re.compile("^Show (text|reply|message)$"))).to_have_count(0)
        assert not [f for f in fx.frames[before:] if f.get("type") in ("message_body", "transcript")]
    finally:
        fx.viewer = False
        context.close()


CELLS = [
    ("names render instead of UUIDs", cell_names),
    ("detail follows the selection (no mixed node)", cell_selection),
    ("three status signals are distinct and consistent", cell_signals),
    ("each empty state has its explanation", cell_empty_states),
    ("disabled actions show a reason", cell_actions),
    ("interrupt: offered only on a headless turn, prepared without a commit, resume unsupported", cell_interrupt),
    ("restart: offered only after an interrupt, labelled a restart, prepared without a commit", cell_restart),
    ("choose: Requests renders the read form, waits for required picks and the confirm click", cell_choose),
    ("reduced motion disables animation", cell_motion),
    ("messages are in order and the history cutoff agrees with them", cell_chronology),
    ("tablet touch: the detail is a drawer that opens and closes", cell_drawer_touch),
    ("tablet: chat first, drawer on request, lanes by pane width", cell_tablet_chat_first),
    ("keyboard: arrow keys move, Enter selects, focus stays on the selection", cell_keyboard),
    ("light theme uses the light tokens", cell_light),
    ("send: an owner sees sending, the receipt, then the reply", cell_send_owner),
    ("send: a refusal is rendered", cell_send_refused),
    ("send: a viewer gets no composer", cell_send_viewer),
    ("send: no server capability, or not a conversation, keeps it read-only", cell_send_not_offered),
    ("text: an owner reads a send's text and a reply's text", cell_text_owner),
    ("text: a send's text comes from the recording node", cell_text_sender_node),
    ("text: without the capabilities, none is offered", cell_text_withheld),
    ("text: a viewer is offered none", cell_text_viewer),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", required=True)
    parser.add_argument("--assets-dir", type=Path, required=True)
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    fx = Fixture(args.assets_dir)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fx))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{srv.server_port}"
    failed = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=args.chromium,
                                        args=["--no-sandbox", "--no-zygote", "--disable-dev-shm-usage", "--disable-gpu"])
            try:
                for name, cell in CELLS:
                    try:
                        cell(browser, origin, fx)
                        print(f"PASS {name}")
                    except Exception as err:  # each cell reports on its own, so a RED run names every failure
                        failed.append(name)
                        print(f"FAIL {name}: {(str(err) or repr(err)).splitlines()[0][:300]}")
                if args.screenshots and not failed:
                    screenshots(browser, origin, fx, args.screenshots)
                    print(f"screenshots written to {args.screenshots}")
            finally:
                browser.close()
    finally:
        srv.shutdown()
    if failed:
        sys.exit(f"{len(failed)} Conversations cell(s) failed")
    print("Mission Control Conversations cells PASS")


if __name__ == "__main__":
    main()
