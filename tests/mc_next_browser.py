#!/usr/bin/env python3
"""Mission Control preview client (/next/): browser cells over a synthetic fleet.

Every name, id and message here is synthetic. The fixture speaks the existing Mission Control
WebSocket protocol; it can deny a grant, lose contact with a node, answer a body late, revoke the
grant and readmit under a replacement grant.

  --engine chromium   every cell at desktop 1440x900
  --engine webkit     the place cells at the iPad portrait approximation (WebKit, 1032x1376)
  --mutants           build each mutant of web/mc-next and expect its cell to fail
  --screenshots DIR   desktop and iPad portrait, light and dark
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tmjs_web_roster_browser import CANONICAL_CSP, WS_GUID, ws_recv_frame, ws_send_close, ws_send_text  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
NOW_MS = 1795000000000
NOW = NOW_MS // 1000
DESKTOP = {"width": 1440, "height": 900}
IPAD_PORTRAIT = {"width": 1032, "height": 1376}  # WebKit approximation of an iPad portrait window

WS1, BOX, LAP = "alice.workstation", "alice.buildbox", "alice.laptop"
LEAD = f"7f3c2a10-5b1e-4c2d-9a41-0b5d2e7f9c13@{WS1}"
LEAD2 = f"0a1b2c30-6666-4c2d-9a41-0b5d2e7f9c99@{WS1}"
QUIET = f"5a6b7c80-2222-4c2d-8a41-0b5d2e7f9c15@{WS1}"
BUILD = f"9e41b7d2-5c3a-4f08-b6e1-3d7a0c9f2e58@{BOX}"
AUDIT = f"2c3d4e50-3333-4f08-b6e1-3d7a0c9f2e59@{BOX}"
TRAVEL = f"8a9b0c10-4444-4f08-b6e1-3d7a0c9f2e60@{LAP}"
LEGACY = f"4d5e6f70-7777-4c2d-9a41-0b5d2e7f9c77@{WS1}"
PAIRS = 12


def send_text(i):
    return f"Synthetic request {i}: rebuild module {i} on the buildbox and report the closure size."


def reply_text(i):
    return f"Synthetic reply {i}: module {i} built cleanly; the closure is {100 + i} MiB."


AUDIT_TEXT = "Synthetic audit note: this text must never reach the page."
TRAVEL_TEXT = "Synthetic travel note: booked the train for Tuesday."
LATE_TEXT = "Synthetic late answer: this body arrives after the reader switched away."
GEN1_TEXT = "Synthetic generation-one message: belongs to the replaced session."
GEN2_TEXT = "Synthetic generation-two message: belongs to the new session."
LEGACY_TEXT = "Synthetic legacy note: this session reports no generation."


def act(state, at, rev=1, incarnation=1):
    return {"state": state, "state_epoch": "e1", "incarnation": incarnation, "revision": rev,
            "changed_at": at, "fresh_at": at}


def endpoint(eid, node, harness, label, activity):
    return {"descriptor": {"id": eid, "node": node, "kind": "instance", "harness": harness,
                           "state": "registered", "label": label}, "activity": activity}


def event(seq, at, kind, frm, to, mid, available, **extra):
    d = {"sequence": seq, "source_at": at, "observed_at": at, "persisted_at": at, "kind": kind,
         "message_id": mid, "available": available, **extra}
    if frm:
        d["from"] = frm
    if to:
        d["to"] = to
    return d


def history():
    items, seq = [], 0
    for i in range(PAIRS):
        at = NOW - (PAIRS - i) * 120
        mid = f"m-{i}"
        seq += 1
        # Nodes label captured sends `not_recorded`; only the body read can say whether text exists.
        items.append((WS1, event(seq, at, "message_recorded", LEAD, BUILD, mid, "not_recorded", outcome="delivered")))
        seq += 1
        items.append((BOX, event(seq, at + 1, "arrival", LEAD, BUILD, mid, "not_recorded", outcome="delivered")))
        seq += 1
        items.append((BOX, event(seq, at + 60, "reply_recorded", BUILD, LEAD, mid, "retained_at_capture",
                                 reply_id=1, thread_id=mid, outcome="pushed")))
    items.append((WS1, event(seq + 50, NOW - 1500, "message_recorded", LEGACY, BUILD, "m-legacy", "not_recorded")))
    for j in range(3):
        seq += 1
        items.append((BOX, event(seq, NOW - 900 + j * 30, "message_recorded", AUDIT, BUILD, f"m-audit-{j}", "not_recorded")))
    seq += 1
    items.append((LAP, event(seq, NOW - 2500, "message_recorded", TRAVEL, LEAD, "m-travel", "not_recorded")))
    return [{"kind": "exchange", "node": n, "event": e} for n, e in items]


BODIES = {f"m-{i}": send_text(i) for i in range(PAIRS)}
BODIES["m-travel"] = TRAVEL_TEXT
BODIES["m-late"] = LATE_TEXT
BODIES["m-g1"] = GEN1_TEXT
BODIES["m-g2"] = GEN2_TEXT
BODIES["m-legacy"] = LEGACY_TEXT
REPLIES = {f"m-{i}": reply_text(i) for i in range(PAIRS)}


class Fixture:
    def __init__(self, assets: Path):
        self.assets = assets
        self.js = next(p.name for p in assets.iterdir() if p.name.endswith(".js"))
        self.css = next(p.name for p in assets.iterdir() if p.name.endswith(".css"))
        self.cond = threading.Condition()
        self.reset()

    def reset(self):
        self.conns = []
        self.frames = []
        self.seq = 100
        self.rev = 1
        self.bodies = True          # the grant includes message_body and transcript
        self.replaced = False       # the lead session was replaced by LEAD2 (same label)
        self.refuse_upgrade = False
        self.box_stale = False
        self.delay = {}             # message_id -> seconds before its body answer
        self.deny = False           # every node now denies body and reply reads
        self.rate_limit_once = set()  # message_ids whose first body read is refused rate_limited
        self.revoke_at_read = 0     # answer the Nth body read with a correlated fatal `revoked`
        self.body_reads = 0
        self.legacy = False         # add a session that reports no activity, so no generation
        self.principal = "p_1"
        self.extra_history = []

    def caps(self):
        base = ["observe", "activity"]
        return base + (["transcript", "message_body"] if self.bodies else [])

    def nodes(self):
        lead = LEAD2 if self.replaced else LEAD
        return [
            {"node": WS1, "status": "healthy", "delivery": "live", "last_source_at": NOW_MS - 2000,
             "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
             "exchanges": [], "source_gaps": [], "endpoints": [
                 endpoint(lead, WS1, "claude", "design-lead", act("working", NOW - 30, self.rev)),
                 endpoint(QUIET, WS1, "claude", "release-notes", act("idle", NOW - 900)),
             ] + ([{"descriptor": {"id": LEGACY, "node": WS1, "kind": "instance", "harness": "claude",
                                   "state": "registered", "label": "legacy-agent"}}] if self.legacy else [])},
            {"node": BOX, "status": "stale" if self.box_stale else "healthy", "delivery": "live",
             "last_source_at": NOW_MS - 4000, "history_hidden": False, "activity_authority": "complete",
             "endpoints_truncated": False, "exchanges": [], "source_gaps": [], "endpoints": [
                 endpoint(BUILD, BOX, "codex", "nix-builder", act("working", NOW - 20, self.rev)),
                 endpoint(AUDIT, BOX, "claude", "ops-audit", act("idle", NOW - 120)),
             ]},
            {"node": LAP, "status": "stale", "delivery": "delayed", "last_source_at": NOW_MS - 2_400_000,
             "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
             "exchanges": [], "source_gaps": [], "endpoints": [
                 endpoint(TRAVEL, LAP, "claude", "travel-notes", act("idle", NOW - 2400)),
             ]},
        ]

    def shell(self) -> bytes:
        return (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>Mission Control (preview)</title><link rel=\"stylesheet\" href=\"/assets/{self.css}\">"
            f"<script defer src=\"/assets/{self.js}\"></script></head><body><div id=\"mc-next\"></div></body></html>"
        ).encode()

    def send(self, obj):
        conn = self.conns[-1]
        ws_send_text(conn, json.dumps(obj))

    def push(self, delta):
        self.seq += 1
        self.send({"v": 1, "type": "event", "sub": "fleet", "seq": self.seq, "cursor": f"c{self.seq}",
                   "at": NOW_MS, "delta": delta})

    def heartbeat(self):
        """What a live fleet sends constantly: a tick, fresh activity readings and node status."""
        self.rev += 1
        self.send({"v": 1, "type": "tick", "server_at": NOW_MS + self.rev * 1000})
        for node, eid, harness, label in ((WS1, LEAD2 if self.replaced else LEAD, "claude", "design-lead"),
                                          (BOX, BUILD, "codex", "nix-builder")):
            ep = endpoint(eid, node, harness, label, act("working", NOW + self.rev, self.rev))
            self.push({"kind": "endpoint_upserted", "node": node, **ep})
        self.push({"kind": "node_status", "node": WS1, "status": "healthy", "delivery": "live",
                   "history_hidden": False, "last_source_at": NOW_MS + self.rev * 1000})

    def append_message(self, mid, text):
        BODIES[mid] = text
        self.push({"kind": "exchange", "node": WS1,
                   "event": event(900 + self.rev, NOW + self.rev, "message_recorded", LEAD, BUILD, mid, "not_recorded")})

    def reply(self, conn, msg):
        t = msg.get("type")
        if t == "hello":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "hello", "re": msg["id"], "protocol": 1, "capabilities": self.caps(),
                "connection": "c_1", "actor": {"principal": self.principal, "display": "owner", "class": "browser"},
                "lease_expires_at": NOW_MS + 600000, "server_at": NOW_MS,
                "limits": {"max_client_message_bytes": 16384, "max_server_message_bytes": 262144,
                           "max_json_depth": 16, "subscriptions_per_connection": 16, "tick_interval_ms": 15000}}))
        elif t == "history":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "history_page", "re": msg["id"], "retained_from": NOW_MS - 86_400_000,
                "truncated": False, "items": history() + self.extra_history}))
        elif t == "message_body":
            mid = msg["message_id"]
            self.body_reads += 1
            if self.revoke_at_read and self.body_reads == self.revoke_at_read:
                self.refuse_upgrade = True
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": "revoked", "fatal": True}))

                def stale_frames():
                    # What the old connection might still carry: a fresh-looking snapshot, history and text.
                    frames = [
                        {"v": 1, "type": "snapshot", "sub": "fleet", "part": 0, "final": True, "stream_epoch": "e9",
                         "cursor": "fleet_c9", "server_at": NOW_MS + 900, "truncated": False, "nodes": self.nodes()},
                        {"v": 1, "type": "history_page", "re": 2, "retained_from": NOW_MS - 86_400_000,
                         "truncated": False, "items": history()},
                        {"v": 1, "type": "message_body", "re": msg["id"] + 2, "node": WS1, "message_id": "m-11",
                         "body": {"created_at": NOW - 600, "text": send_text(PAIRS - 1), "truncated": False}},
                    ]
                    for f in frames:
                        try:
                            ws_send_text(conn, json.dumps(f))
                        except OSError:
                            return
                threading.Timer(0.05, stale_frames).start()
                return

            def answer():
                if mid in self.rate_limit_once:
                    self.rate_limit_once.discard(mid)
                    out = {"v": 1, "type": "error", "re": msg["id"], "code": "rate_limited", "fatal": False}
                elif "audit" in mid or self.deny:
                    out = {"v": 1, "type": "error", "re": msg["id"], "code": "not_found_or_denied", "fatal": False}
                else:
                    text = BODIES.get(mid)
                    out = {"v": 1, "type": "message_body", "re": msg["id"], "node": msg["node"], "message_id": mid,
                           "body": {"created_at": NOW - 600, "text": text, "truncated": False} if text else None}
                try:
                    ws_send_text(conn, json.dumps(out))
                except OSError:
                    pass
            if mid in self.delay:
                threading.Timer(self.delay[mid], answer).start()
            else:
                answer()
        elif t == "transcript":
            mid = msg["message_id"]
            if self.deny:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "code": "not_found_or_denied", "fatal": False}))
                return
            replies = [{"seq": 1, "message_id": mid, "created_at": NOW - 500, "replier_session_id": "s-build",
                        "text": REPLIES[mid], "truncated": False}] if mid in REPLIES else []
            ws_send_text(conn, json.dumps({"v": 1, "type": "transcript", "re": msg["id"], "node": msg["node"],
                                           "message_id": mid, "replies": replies, "has_more": False}))
        elif t == "subscribe":
            kind = msg["scope"]["kind"]
            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"], "sub": msg["sub"],
                                           "mode": "snapshot", "stream_epoch": "e1"}))
            snap = {"v": 1, "type": "snapshot", "sub": msg["sub"], "part": 0, "final": True, "stream_epoch": "e1",
                    "cursor": f"{msg['sub']}_c1", "server_at": NOW_MS + 100, "truncated": False, "nodes": []}
            if kind == "fleet":
                snap["nodes"] = self.nodes()
            elif kind == "attention":
                snap["attention"] = []
            ws_send_text(conn, json.dumps(snap))


def make_handler(fx: Fixture):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            if self.headers.get("Upgrade", "").lower() == "websocket":
                if fx.refuse_upgrade:
                    self._send(403, "text/plain", b"request refused\n")
                    return
                key = self.headers.get("Sec-WebSocket-Key", "")
                accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
                # WebKit (Safari's engine) rejects a 101 on an HTTP/1.0 status line, the handler's default.
                self.protocol_version = "HTTP/1.1"
                self.send_response(101, "Switching Protocols")
                for k, v in (("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", accept),
                             ("Sec-WebSocket-Protocol", "xmsg.mission-control.v1")):
                    self.send_header(k, v)
                self.end_headers()
                conn = self.connection
                conn.settimeout(60.0)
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
            if path in ("/next/", "/"):
                self._send(200, "text/html; charset=utf-8", fx.shell())
            elif path in (f"/assets/{fx.js}", f"/assets/{fx.css}"):
                ctype = "application/javascript" if path.endswith(".js") else "text/css"
                self._send(200, f"{ctype}; charset=utf-8", (fx.assets / path.rsplit("/", 1)[1]).read_bytes())
            else:
                self._send(404, "text/plain", b"not found")

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CANONICAL_CSP)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    return Handler


def conv_hash(node, eid, gen=1):
    from urllib.parse import quote
    return f"#/c/{quote(node, safe='')}/{quote(eid, safe='')}/{gen}"


def conv_key(node, eid, gen=1):
    return json.dumps([node, eid, gen], separators=(",", ":"))


class Run:
    def __init__(self, browser, origin, fx, viewport):
        self.browser, self.origin, self.fx, self.viewport = browser, origin, fx, viewport

    def page(self, hash_="", context=None, color_scheme="light"):
        context = context or self.browser.new_context(viewport=self.viewport, color_scheme=color_scheme)
        page = context.new_page()
        page.errors = []
        page.on("pageerror", lambda e: page.errors.append(str(e)))
        page.goto(f"{self.origin}/next/{hash_}", wait_until="domcontentloaded")
        page.wait_for_selector("[data-mc-next] .mc-session", timeout=8000)
        return context, page


def open_lead(run, **kw):
    context, page = run.page(conv_hash(WS1, LEAD), **kw)
    expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible()
    expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible(timeout=8000)
    return context, page


def stream_text(page):
    return page.locator("[data-stream]").inner_text()


def wait_quiet(page, ms=400):
    page.wait_for_timeout(ms)


# ----- cells -----------------------------------------------------------------------------------

def cell_bodies(run):
    """Real text for sends (message_body on the sender's node) and replies (transcript), no placeholders."""
    context, page = open_lead(run)
    try:
        text = stream_text(page)
        assert send_text(PAIRS - 1) in text and reply_text(PAIRS - 1) in text, text[-400:]
        whole = page.locator("body").inner_text()
        for bad in ("retained at its node", "not shown here", "Show text", "Metadata only"):
            assert bad not in whole, f"placeholder text {bad!r} on the page"
        bodies = [f for f in run.fx.frames if f["type"] == "message_body"]
        sender = {"m-travel": LAP}
        assert bodies and all(f["node"] == sender.get(f["message_id"], WS1) for f in bodies), bodies[:3]
        tx = [f for f in run.fx.frames if f["type"] == "transcript"]
        assert tx and all(f["node"] == BOX for f in tx), tx[:3]
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_rate_limited(run):
    """A rate-limited read waits and retries; it never reads as "text unavailable"."""
    run.fx.rate_limit_once = {f"m-{PAIRS - 1}"}
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible(timeout=8000)
        wait_quiet(page, 1000)
        expect(page.locator("[data-fold]")).to_have_count(0)
        expect(page.locator(".mc-text").filter(has_text=send_text(PAIRS - 1))).to_be_visible(timeout=25000)
    finally:
        context.close()


def heartbeats(fx, n, gap_ms, page):
    for _ in range(n):
        fx.heartbeat()
        page.wait_for_timeout(gap_ms)


def cell_drag_select(run):
    """A heartbeat during a drag-select keeps the selection and the text nodes under it."""
    context, page = open_lead(run)
    try:
        a = page.locator(".mc-text").filter(has_text=send_text(PAIRS - 2))
        b = page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 2))
        a.evaluate("el => { el.__probe = 'kept'; }")
        ab, bb = a.bounding_box(), b.bounding_box()
        page.mouse.move(ab["x"] + 3, ab["y"] + ab["height"] / 2)
        page.mouse.down()
        page.mouse.move(ab["x"] + ab["width"] / 2, ab["y"] + ab["height"] / 2, steps=4)
        heartbeats(run.fx, 3, 350, page)
        page.mouse.move(bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2, steps=6)
        heartbeats(run.fx, 2, 350, page)
        page.mouse.up()
        heartbeats(run.fx, 2, 350, page)
        sel = page.evaluate("getSelection().toString()")
        assert "module 10 on the buildbox" in sel and "Synthetic reply 10" in sel, f"selection lost: {sel!r}"
        assert a.evaluate("el => el.__probe") == "kept", "the message text element was rebuilt"
    finally:
        context.close()


def cell_draft_focus(run):
    """Typing in the draft during heartbeats keeps focus and every character."""
    context, page = open_lead(run)
    try:
        draft = page.locator("[data-draft]")
        draft.click()
        for chunk in ("Please re", "run the closure ", "check on module 11."):
            page.keyboard.type(chunk, delay=20)
            heartbeats(run.fx, 2, 200, page)
        assert page.evaluate("document.activeElement && document.activeElement.hasAttribute('data-draft')"), \
            "focus left the draft"
        expect(draft).to_have_value("Please rerun the closure check on module 11.")
    finally:
        context.close()


def cell_scroll_stable(run):
    """Scrolled up, the reader's rows stay put through heartbeats, a late text and a new message."""
    context, page = open_lead(run)
    try:
        stream = page.locator("[data-stream]")
        stream.evaluate("el => { el.scrollTop = Math.floor((el.scrollHeight - el.clientHeight) / 2); }")
        wait_quiet(page, 1500)  # bodies for the rows now in view arrive and settle
        probe = """el => { const top = el.getBoundingClientRect().top;
            const r = [...el.querySelectorAll('[data-item]')].find(x => x.getBoundingClientRect().bottom > top + 20);
            return r ? [r.dataset.item, r.getBoundingClientRect().top] : null; }"""
        before = stream.evaluate(probe)
        assert before, "no row in view"
        heartbeats(run.fx, 3, 250, page)
        run.fx.append_message("m-new", "Synthetic new request: anything new arrives below the reader.")
        heartbeats(run.fx, 2, 250, page)
        wait_quiet(page, 800)
        row_top = page.locator(f"[data-item='{before[0]}']").evaluate("el => el.getBoundingClientRect().top")
        assert abs(row_top - before[1]) <= 2, f"scroll jumped: row {before[0]} moved {before[1]} -> {row_top}"
        # The new row is in the stream; its text loads when it scrolls into view, not before.
        expect(page.locator("[data-item='msg:m-new:']")).to_have_count(1)
    finally:
        context.close()


def cell_revoke(run):
    """A revoked grant clears protected content at once, and a refused readmit leaves nothing behind."""
    context, page = open_lead(run)
    try:
        page.locator("[data-draft]").fill("Synthetic draft quoting module 11")
        wait_quiet(page, 400)
        run.fx.refuse_upgrade = True
        ws_send_close(run.fx.conns[-1], 4403, "revoked")
        expect(page.locator("[data-state='revoked']")).to_be_visible(timeout=5000)
        expect(page.locator("[data-connection='Signed out']")).to_be_visible(timeout=5000)
        whole = page.locator("body").inner_text()
        for secret in (send_text(PAIRS - 1), reply_text(PAIRS - 1), "design-lead", "nix-builder", "module 11"):
            assert secret not in whole, f"protected content {secret!r} still shown after revoke"
        kept = page.evaluate("Object.keys(localStorage).filter(k => k.startsWith('mc.next.'))")
        assert kept == [], f"places kept after revoke: {kept}"
        # inner_text skips textarea values: the draft is checked on its own.
        drafts = page.locator("[data-draft]")
        assert drafts.count() == 0 or drafts.input_value() == "", "a draft survived the revoke"
        assert "#/c/" not in page.url, f"the conversation id stayed in the address: {page.url}"
    finally:
        context.close()


def cell_replacement(run):
    """#622 cases: a replaced session is never followed, and a replacement grant never shows old text."""
    context, page = open_lead(run)
    main_conn = run.fx.conns[-1]
    try:
        # Session replacement: the lead re-registers under a new address with the same label.
        run.fx.replaced = True
        run.fx.push({"kind": "endpoint_removed", "node": WS1, "id": LEAD})
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(LEAD2, WS1, "claude", "design-lead", act("working", NOW, 1))})
        expect(page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD2)}']")).to_be_visible(timeout=5000)
        expect(page.locator("[data-state='not-available']")).to_be_visible()
        _, again = run.page(context=context)
        expect(again.locator("[data-state='none-selected']")).to_be_visible()
        assert "#/c/" not in again.url, f"the remembered conversation followed its replacement: {again.url}"
        expect(again.locator(".mc-session[aria-current='true']")).to_have_count(0)
        again.close()
        # Grant replacement: revoked, readmitted under a grant whose nodes now deny every text read.
        run.fx.deny = True
        run.fx.conns.append(main_conn)
        ws_send_close(main_conn, 4403, "policy_changed")
        page.wait_for_timeout(300)
        page.goto(f"{run.origin}/next/{conv_hash(BOX, BUILD)}")
        expect(page.locator("[data-state='bodies-unavailable']")).to_contain_text("not found or denied", timeout=8000)
        whole = page.locator("body").inner_text()
        assert send_text(PAIRS - 1) not in whole and reply_text(PAIRS - 1) not in whole, \
            "text read under the old grant came back under the replacement"
    finally:
        context.close()


def cell_return_exact(run):
    """Switch host/session and come back, then reopen the bare preview: the same place, exactly."""
    context, page = open_lead(run)
    try:
        stream = page.locator("[data-stream]")
        stream.evaluate("el => { el.scrollTop = Math.floor((el.scrollHeight - el.clientHeight) / 3); }")
        wait_quiet(page, 1500)
        target = page.locator(".mc-text").filter(has_text=send_text(6))
        target.scroll_into_view_if_needed()
        wait_quiet(page, 600)
        page.locator("[data-draft]").fill("Synthetic draft for the lead")
        target.evaluate("""el => { const t = el.firstChild; const r = document.createRange();
            r.setStart(t, 10); r.setEnd(t, 30); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }""")
        wait_quiet(page, 500)
        probe = """el => { const top = el.getBoundingClientRect().top;
            const r = [...el.querySelectorAll('[data-item]')].find(x => x.getBoundingClientRect().bottom > top);
            return [r.dataset.item, Math.round(r.getBoundingClientRect().top - top)]; }"""
        place = stream.evaluate(probe)
        selected = page.evaluate("getSelection().toString()")
        assert selected == send_text(6)[10:30], selected

        def check(p, when, in_tab):
            expect(p.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible()
            expect(p.locator(".mc-text").filter(has_text=send_text(6))).to_be_visible(timeout=8000)
            if in_tab:
                p.wait_for_function("() => getSelection().toString().length > 0", timeout=8000)
            else:
                p.wait_for_timeout(1500)
            got = p.locator("[data-stream]").evaluate(probe)
            assert got[0] == place[0] and abs(got[1] - place[1]) <= 2, f"{when}: place moved: {place} -> {got}"
            got_sel = p.evaluate("getSelection().toString()")
            # Selection and draft are tab state; a new tab gets the position only.
            want_sel, want_draft = (selected, "Synthetic draft for the lead") if in_tab else ("", "")
            assert got_sel == want_sel, f"{when}: selection {want_sel!r} came back as {got_sel!r}"
            expect(p.locator("[data-draft]")).to_have_value(want_draft)

        page.select_option("[data-host-select]", label="buildbox")
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        expect(page.locator(f"[data-conversation='{conv_key(BOX, BUILD)}']")).to_be_visible()
        page.select_option("[data-host-select]", label="workstation")
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        check(page, "after the switch back", True)
        page.close()
        _, again = run.page(context=context)
        check(again, "after reopening", False)
        assert again.url.endswith(conv_hash(WS1, LEAD)), again.url
    finally:
        context.close()


def cell_draft_tab_only(run):
    """Draft text lives in the tab: it survives a switch, never reaches localStorage, and a new tab has none."""
    seed = run.page()
    seed[1].evaluate("""k => localStorage.setItem('mc.next.place:' + k,
        JSON.stringify({anchor: null, selection: null, draft: 'Synthetic obsolete draft'}))""", conv_key(WS1, LEAD))
    seed[0].close()
    context, page = open_lead(run)
    try:
        page.locator("[data-draft]").fill("Synthetic tab-only draft text")
        page.wait_for_timeout(400)
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        expect(page.locator("[data-draft]")).to_have_value("Synthetic tab-only draft text")
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        page.wait_for_timeout(400)
        stored = page.evaluate("JSON.stringify(Object.entries(localStorage))")
        assert "draft text" not in stored and "obsolete draft" not in stored, f"draft text in localStorage: {stored[:300]}"
        _, again = run.page(conv_hash(WS1, LEAD), context=context)
        expect(again.locator("[data-draft]")).to_have_value("")
    finally:
        context.close()


def cell_authority_first(run):
    """An authority error answering an in-flight read clears everything and sends no further read."""
    run.fx.revoke_at_read = 4
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    try:
        expect(page.locator("[data-state='revoked']")).to_be_visible(timeout=8000)
        at = run.fx.body_reads
        page.wait_for_timeout(1500)
        # The old connection's later snapshot, history and text never repopulate the page.
        expect(page.locator("[data-state='revoked']")).to_be_visible()
        expect(page.locator(".mc-session")).to_have_count(0)
        expect(page.locator("[data-connection='Signed out']")).to_be_visible(timeout=5000)
        reads = [f for f in run.fx.frames if f["type"] in ("message_body", "transcript")]
        assert run.fx.body_reads == at, f"{run.fx.body_reads - at} more body reads after the authority error"
        whole = page.locator("body").inner_text()
        for secret in (send_text(PAIRS - 1), reply_text(PAIRS - 1), "design-lead"):
            assert secret not in whole, f"protected {secret!r} still shown after a correlated authority error"
        n = len(reads)
        page.wait_for_timeout(800)
        assert len([f for f in run.fx.frames if f["type"] in ("message_body", "transcript")]) == n
    finally:
        context.close()


def live(run, mid, frm, to, seq):
    run.fx.push({"kind": "exchange", "node": WS1,
                 "event": event(seq, NOW + seq, "message_recorded", frm, to, mid, "not_recorded")})


def cell_same_address_replacement(run):
    """A new generation at the same address shows the old one's messages only as labelled history."""
    context, page = open_lead(run)
    try:
        live(run, "m-g1", LEAD, BUILD, 901)
        expect(page.locator("[data-scope='bound'] .mc-text").filter(has_text=GEN1_TEXT)).to_be_visible(timeout=5000)
        page.locator("[data-draft]").fill("Synthetic generation-one draft")
        page.wait_for_timeout(400)
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(LEAD, WS1, "claude", "design-lead", act("working", NOW + 5, 1, incarnation=2))})
        expect(page.locator("[data-state='generation-changed']")).to_be_visible(timeout=5000)
        link = page.locator("[data-state='generation-changed'] a")
        expect(link).to_have_attribute("href", conv_hash(WS1, LEAD, 2))
        # Followed as a same-document hash change (what the link does), not a click: WebKit under the
        # Nix sandbox once reported this inline link "not visible" for 30 s; the click is not under test.
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD, 2))
        expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD, 2)}']")).to_be_visible()
        expect(page.locator("[data-scope='bound']")).to_have_count(0)
        expect(page.locator("[data-scope='history'] .mc-text").filter(has_text=GEN1_TEXT)).to_be_visible()
        expect(page.locator("[data-section='history']")).to_contain_text("earlier generation 1")
        expect(page.locator("[data-draft]")).to_have_value("")
        live(run, "m-g2", LEAD, BUILD, 902)
        expect(page.locator("[data-scope='bound'] .mc-text").filter(has_text=GEN2_TEXT)).to_be_visible(timeout=5000)
        expect(page.locator("[data-scope='bound'] .mc-text")).to_have_count(1)
    finally:
        context.close()


def cell_unknown_generation(run):
    """A session with no generation resumes nothing: history only, no draft, not remembered."""
    run.fx.legacy = True
    context, page = run.page(conv_hash(WS1, LEGACY, 0))
    try:
        expect(page.locator("[data-scope='history'] .mc-text").filter(has_text=LEGACY_TEXT)).to_be_visible(timeout=8000)
        live(run, "m-late", LEGACY, BUILD, 903)
        page.wait_for_timeout(1000)
        expect(page.locator("[data-scope='bound']")).to_have_count(0)
        expect(page.locator("[data-draft]")).to_have_count(0)
        expect(page.locator("[data-no-draft]")).to_be_visible()
        last = page.evaluate("localStorage.getItem('mc.next.last')")
        assert last != conv_key(WS1, LEGACY, 0), "a session with no generation was remembered"
        stored = page.evaluate("Object.keys(localStorage)")
        assert not any(conv_key(WS1, LEGACY, 0) in k for k in stored), stored
    finally:
        context.close()


def cell_other_principal(run):
    """Places kept in a closed tab are never restored to a different sign-in on the same browser."""
    context, page = open_lead(run)
    try:
        page.locator("[data-stream]").evaluate("el => { el.scrollTop = 300; }")
        page.locator("[data-draft]").fill("Synthetic draft from the first principal")
        page.wait_for_timeout(600)
        page.close()
        run.fx.principal = "p_OTHER"
        _, again = run.page(context=context)
        expect(again.locator("[data-state='none-selected']")).to_be_visible()
        kept = again.evaluate("Object.keys(localStorage).filter(k => k.startsWith('mc.next.pos:') || k === 'mc.next.last')")
        assert kept == [], f"the first principal's places survived another principal's hello: {kept}"
        again.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}")
        expect(again.locator("[data-draft]")).to_have_value("")
    finally:
        context.close()


def cell_scope_reset(run):
    """A node masked and unmasked: no cached text returns without a fresh read."""
    context, page = open_lead(run)
    try:
        run.fx.deny = True
        run.fx.send({"v": 1, "type": "gap", "sub": "fleet", "reason": "scope_changed", "unknown_loss": False, "reset": True})
        run.fx.send({"v": 1, "type": "snapshot", "sub": "fleet", "part": 0, "final": True, "stream_epoch": "e2",
                     "cursor": "fleet_c2", "server_at": NOW_MS + 200, "truncated": False, "nodes": run.fx.nodes()})
        expect(page.locator("[data-fold]").filter(has_text="not found or denied").first).to_be_attached(timeout=8000)
        page.wait_for_timeout(800)
        whole = page.locator("body").inner_text()
        assert send_text(PAIRS - 1) not in whole and reply_text(PAIRS - 1) not in whole, \
            "text cached before the scope change came back without a fresh read"
    finally:
        context.close()


def cell_host_switch(run):
    """Switching host keeps the open conversation and its URL; the list shows the other host."""
    context, page = open_lead(run)
    try:
        url = page.url
        page.locator("[data-host-select]").focus()
        page.select_option("[data-host-select]", label="buildbox")
        wait_quiet(page, 300)
        expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible()
        assert page.url == url, (url, page.url)
        expect(page.locator(".mc-session")).to_have_count(2)
        expect(page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']")).to_be_visible()
        page.select_option("[data-host-select]", value="")
        expect(page.locator(".mc-session[aria-current='true']")).to_have_attribute("data-session", conv_key(WS1, LEAD))
    finally:
        context.close()


def cell_async_after_switch(run):
    """A body answered after the reader switched away lands in its own conversation, not the open one."""
    run.fx.delay["m-late"] = 1.2
    run.fx.extra_history = [{"kind": "exchange", "node": WS1, "event": event(
        800, NOW - 5, "message_recorded", LEAD, BUILD, "m-late", "not_recorded")}]
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        page.wait_for_function(
            "() => [...document.querySelectorAll('[data-pending]')].some(e => e.dataset.item === 'msg:m-late:')",
            timeout=8000)
        wait_quiet(page, 200)
        page.locator(f".mc-session[data-session='{conv_key(WS1, QUIET)}']").click()
        expect(page.locator(f"[data-conversation='{conv_key(WS1, QUIET)}']")).to_be_visible()
        page.locator("[data-draft]").click()
        page.keyboard.type("Synthetic note typed while a late answer lands", delay=40)
        wait_quiet(page, 1200)
        assert LATE_TEXT not in page.locator("body").inner_text(), "a late body landed in the wrong conversation"
        expect(page.locator("[data-state='no-messages']")).to_be_visible()
        assert page.evaluate("document.activeElement && document.activeElement.hasAttribute('data-draft')"), \
            "the late answer moved focus"
        expect(page.locator("[data-draft]")).to_have_value("Synthetic note typed while a late answer lands")
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        expect(page.locator(".mc-text").filter(has_text=LATE_TEXT)).to_be_visible(timeout=5000)
        asked = [f for f in run.fx.frames if f["type"] == "message_body" and f["message_id"] == "m-late"]
        assert len(asked) == 1, f"the late answer was lost and fetched again ({len(asked)} requests)"
    finally:
        context.close()


def cell_grant_denied(run):
    """Denied bodies fold into one line out of the reading stream; a denied conversation reveals nothing."""
    context, page = run.page(conv_hash(BOX, AUDIT))
    try:
        fold = page.locator("[data-fold]")
        expect(fold).to_have_count(1, timeout=8000)
        expect(fold.locator("summary")).to_contain_text("3 messages without text")
        expect(page.locator(".mc-msg")).to_have_count(0)
        fold.locator("summary").click()
        expect(fold).to_contain_text("not found or denied")
        heartbeats(run.fx, 3, 200, page)
        assert fold.locator("details").evaluate("d => d.open"), "the fold closed on an update"
        assert AUDIT_TEXT not in page.locator("body").inner_text()
        _, other = run.page(conv_hash(BOX, "deadbeef-0000-4000-8000-000000000000@alice.buildbox"), context=context)
        expect(other.locator("[data-state='not-available']")).to_be_visible()
    finally:
        context.close()


def cell_lost_contact(run):
    """Lost contact is said plainly in the status line; retained messages keep their text."""
    context, page = run.page(conv_hash(LAP, TRAVEL))
    try:
        expect(page.locator("[data-session-status]")).to_contain_text("Lost contact")
        expect(page.locator(".mc-text").filter(has_text=TRAVEL_TEXT)).to_be_visible(timeout=8000)
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        expect(page.locator("[data-session-status]")).not_to_contain_text("Lost contact")
        run.fx.push({"kind": "node_status", "node": BOX, "status": "stale", "delivery": "delayed",
                     "history_hidden": False, "last_source_at": NOW_MS - 600_000})
        expect(page.locator("[data-session-status]")).to_contain_text("Lost contact", timeout=5000)
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible()
    finally:
        context.close()


def cell_empty_vs_unavailable(run):
    """"No messages" and "text unavailable" are different states, each said once."""
    context, page = run.page(conv_hash(WS1, QUIET))
    try:
        expect(page.locator("[data-state='no-messages']")).to_be_visible(timeout=8000)
    finally:
        context.close()
    run.fx.bodies = False
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.locator("[data-state='bodies-unavailable']")).to_contain_text(f"all {2 * PAIRS + 1} messages")
        expect(page.locator("[data-state='no-messages']")).to_have_count(0)
        expect(page.locator("[data-fold]")).to_have_count(1)
        expect(page.locator(".mc-msg")).to_have_count(0)
    finally:
        context.close()


CELLS = {
    "bodies": cell_bodies,
    "rate-limited": cell_rate_limited,
    "drag-select": cell_drag_select,
    "draft-focus": cell_draft_focus,
    "scroll-stable": cell_scroll_stable,
    "revoke": cell_revoke,
    "replacement": cell_replacement,
    "return-exact": cell_return_exact,
    "draft-tab-only": cell_draft_tab_only,
    "authority-first": cell_authority_first,
    "same-address-replacement": cell_same_address_replacement,
    "unknown-generation": cell_unknown_generation,
    "other-principal": cell_other_principal,
    "scope-reset": cell_scope_reset,
    "host-switch": cell_host_switch,
    "async-after-switch": cell_async_after_switch,
    "grant-denied": cell_grant_denied,
    "lost-contact": cell_lost_contact,
    "empty-vs-unavailable": cell_empty_vs_unavailable,
}
WEBKIT_CELLS = ("bodies", "return-exact", "host-switch", "draft-focus", "scroll-stable", "draft-tab-only",
                "same-address-replacement")

# (mutant, cell it must fail, file under web/mc-next/src, exact text, replacement)
MUTANTS = [
    ("trust-not-recorded", "bodies", "model.ts",
     '  if (!access.body) return { kind: "none", why: "this sign-in has no message_body grant" };',
     '  if (!access.body || row.available === "not_recorded") return { kind: "none", why: "not recorded" };'),
    ("rate-limit-as-unavailable", "rate-limited", "client.ts",
     '      if (msg.code === "rate_limited") {', '      if (msg.code === "rate_limited_never") {'),
    ("remount-on-heartbeat", "drag-select", "app.tsx",
     "<MessageList items={items}", "<MessageList key={Date.now()} items={items}"),
    ("composer-remount", "draft-focus", "app.tsx",
     "<Composer place={place}", "<Composer key={Date.now()} place={place}"),
    ("stick-to-bottom", "scroll-stable", "app.tsx",
     "    else this.scrollToAnchor(anchor);", "    else this.scrollToAnchor(null);"),
    ("revoke-as-reconnect", "revoke", "client.ts",
     "      } else if (ev.code === 4401 || ev.code === 4403) {", "      } else if (ev.code === 4401) {"),
    ("revoke-keeps-bodies", "replacement", "client.ts",
     "    this.store.messageBodies.clear();\n    this.store.transcripts.clear();\n    this.bindings.clear();\n    this.emit(\"data\");",
     "    this.bindings.clear();\n    this.emit(\"data\");"),
    ("restore-unchecked", "replacement", "app.tsx",
     "    if (hit && route !== r) setRoute(r);", "    if (route !== r) setRoute(r);"),
    ("no-place-restore", "return-exact", "model.ts",
     "    const raw = storage()?.getItem(POS_PREFIX + key);", "    const raw = null;"),
    ("draft-in-localstorage", "draft-tab-only", "model.ts",
     "JSON.stringify({ anchor: place.anchor })", "JSON.stringify(place)"),
    ("settle-before-authority", "authority-first", "client.ts",
     "        // Authority first: a lost grant answering an in-flight read is not a row error.\n",
     "        if (this.settleFetch(msg)) return;\n"),
    ("accept-invalidated-connection", "authority-first", "client.ts",
     "          this.ws = null;\n          this.store.wsOpen = false;\n          ws.close(4000, \"authority lost\");\n          this.readmit();\n",
     ""),
    ("bind-by-address", "same-address-replacement", "model.ts",
     "bindings.get(row.key)?.get(conv.id) === conv.generation", "bindings.get(row.key)?.has(conv.id)"),
    ("unknown-generation-resumes", "unknown-generation", "app.tsx",
     "  const unknown = conv.generation === 0;", "  const unknown = false;"),
    ("skip-principal-check", "other-principal", "model.ts",
     "  if (kept !== principal) forgetPlaces();\n", ""),
    ("scope-change-keeps-text", "scope-reset", "client.ts",
     '        if (msg.type === "gap" && msg.sub === "fleet" && msg.reset && msg.reason === "scope_changed") this.resetScope();\n', ""),
    ("host-switch-drops-selection", "host-switch", "app.tsx",
     "host={host} onHost={setHost} />", "host={host} onHost={(v) => { setHost(v); window.location.hash = \"\"; }} />"),
    ("drop-after-switch", "async-after-switch", "app.tsx",
     "  useEffect(() => () => { if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place); }, []);",
     "  useEffect(() => () => { if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place); client.epoch++; }, []);"),
    ("no-fold", "grant-denied", "app.tsx",
     '    if (last?.kind === "fold") last.rows.push', '    if (false) last.rows.push'),
    ("lost-contact-hidden", "lost-contact", "app.tsx",
     "  const stale = nodeIsStale(store, nv);", "  const stale = false;"),
    ("unavailable-as-empty", "empty-vs-unavailable", "app.tsx",
     "  else if (rows.length === 0) state =", "  else if (withText === 0) state ="),
]


def serve(assets):
    fx = Fixture(assets)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fx))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return fx, server, f"http://127.0.0.1:{server.server_address[1]}"


def launch(p, engine, chromium):
    if engine == "webkit":
        return p.webkit.launch()
    return p.chromium.launch(executable_path=chromium, args=["--no-sandbox"])


def run_cells(p, args, assets, names, viewport):
    fx, server, origin = serve(assets)
    browser = launch(p, args.engine, args.chromium)
    failed = []
    try:
        for name in names:
            fx.reset()
            try:
                CELLS[name](Run(browser, origin, fx, viewport))
                print(f"PASS {name} [{args.engine} {viewport['width']}x{viewport['height']}]", flush=True)
            except Exception as e:  # noqa: BLE001
                failed.append(name)
                print(f"FAIL {name}: {type(e).__name__}: {str(e)[:600]}", flush=True)
                if not args.mutants:
                    traceback.print_exc()
    finally:
        browser.close()
        server.shutdown()
    return failed


def screenshots(p, args, assets, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    fx, server, origin = serve(assets)
    browser = launch(p, args.engine, args.chromium)
    try:
        viewport = DESKTOP if args.engine == "chromium" else IPAD_PORTRAIT
        label = "desktop-1440x900" if args.engine == "chromium" else "ipad-portrait-webkit-approx-1032x1376"
        for scheme in ("light", "dark"):
            fx.reset()
            fx.extra_history = [{"kind": "exchange", "node": BOX, "event": event(
                700 + j, NOW - 40 + j, "message_recorded", AUDIT, LEAD, f"m-audit-x{j}", "not_recorded")} for j in range(2)]
            context = browser.new_context(viewport=viewport, color_scheme=scheme)
            run = Run(browser, origin, fx, viewport)
            context, page = open_lead(run, context=context)
            live(run, "m-g2", LEAD, BUILD, 950)
            page.locator(".mc-text").filter(has_text=GEN2_TEXT).wait_for(timeout=5000)
            page.locator("[data-fold] summary").first.click()
            page.locator("[data-draft]").fill("Synthetic draft: rerun module 11 with the new closure check.")
            page.wait_for_timeout(600)
            path = out / f"mc-next-{label}-{scheme}.png"
            page.screenshot(path=str(path))
            print(f"screenshot {path}", flush=True)
            context.close()
    finally:
        browser.close()
        server.shutdown()


def build_mutant(name, fname, find, replace, workdir: Path) -> Path:
    # copyfile, not copy2: under Nix the source is a read-only store path.
    shutil.copytree(REPO / "web", workdir / "web", copy_function=shutil.copyfile)
    target = workdir / "web/mc-next/src" / fname
    src = target.read_text()
    if src.count(find) != 1:
        raise SystemExit(f"mutant {name}: anchor found {src.count(find)} times in {fname}")
    target.write_text(src.replace(find, replace))
    out = workdir / "assets"
    subprocess.run(["node", str(workdir / "web/mc-next/build.mjs"), "--out-dir", str(out)], check=True,
                   stdout=subprocess.DEVNULL)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--assets-dir", type=Path, default=REPO / "assets/mc-next")
    parser.add_argument("--chromium", help="Chromium executable; required for --engine chromium")
    parser.add_argument("--engine", choices=("chromium", "webkit"), default="chromium")
    parser.add_argument("--cells", help="comma-separated subset")
    parser.add_argument("--mutants", action="store_true")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if args.engine == "chromium" and not args.chromium:
        parser.error("--chromium is required with --engine chromium")
    with sync_playwright() as p:
        if args.mutants:
            survived = []
            for name, cell, fname, find, replace in MUTANTS:
                with tempfile.TemporaryDirectory() as tmp:
                    assets = build_mutant(name, fname, find, replace, Path(tmp))
                    failed = run_cells(p, args, assets, [cell], DESKTOP)
                print(f"MUTANT {name} -> {cell}: {'RED' if failed else 'SURVIVED'}", flush=True)
                if not failed:
                    survived.append(name)
            print(f"mutants: {len(MUTANTS) - len(survived)}/{len(MUTANTS)} red", flush=True)
            sys.exit(1 if survived else 0)
        if args.screenshots:
            screenshots(p, args, args.assets_dir, args.screenshots)
            return
        names = args.cells.split(",") if args.cells else (
            list(CELLS) if args.engine == "chromium" else list(WEBKIT_CELLS))
        viewport = DESKTOP if args.engine == "chromium" else IPAD_PORTRAIT
        failed = run_cells(p, args, args.assets_dir, names, viewport)
        print(f"{len(names) - len(failed)}/{len(names)} cells passed [{args.engine}]", flush=True)
        sys.exit(1 if failed else 0)


if __name__ == "__main__":
    os.environ.setdefault("PLAYWRIGHT_SKIP_BROWSER_GC", "1")
    main()
