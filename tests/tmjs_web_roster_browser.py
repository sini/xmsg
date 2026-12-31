#!/usr/bin/env python3
"""Playwright/Chromium browser gate for xmsg-tmjs.9 Mission Control web roster (WR-1..WR-8a)."""

import argparse
import base64
import hashlib
import http.server
import json
import os
import secrets
import socket
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

CANONICAL_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; frame-src 'none'; frame-ancestors 'none'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'"
)

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_recv_frame(sock):
    hdr = sock.recv(2)
    if len(hdr) < 2:
        return None, None
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", sock.recv(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", sock.recv(8))[0]
    mask = sock.recv(4) if masked else b""
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            break
        data.extend(chunk)
    if masked:
        for i in range(len(data)):
            data[i] ^= mask[i % 4]
    return opcode, bytes(data)


def ws_send_text(sock, text: str):
    payload = text.encode("utf-8")
    n = len(payload)
    if n < 126:
        hdr = bytes([0x81, n])
    elif n < 65536:
        hdr = struct.pack("!BBH", 0x81, 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x81, 127, n)
    sock.sendall(hdr + payload)


def ws_send_close(sock, code: int, reason: str = ""):
    payload = struct.pack("!H", code) + reason.encode("utf-8")
    hdr = bytes([0x88, len(payload)])
    try:
        sock.sendall(hdr + payload)
    except OSError:
        pass


def graph_history_page(request):
    start = int(request.get("before", "0"))
    end = min(start + 200, 2001)
    return {
        "v": 1, "type": "history_page", "re": request["id"],
        **({"before": str(end)} if end < 2001 else {}),
        "truncated": end < 2001,
        "items": [{
            "kind": "exchange", "node": "laptop-a",
            "event": {
                "sequence": i, "observed_at": 1795000000, "persisted_at": 1795000000,
                "kind": "message_recorded", "from": "agent-0@laptop-a",
                "to": "agent-1@laptop-a", "message_id": f"big-{i}", "available": "not_recorded",
            },
        } for i in range(start, end)],
    }


class FixtureState:
    def __init__(self, assets_dir: Path, js_name: str, css_name: str):
        self.assets_dir = assets_dir
        self.js_name = js_name
        self.css_name = css_name
        self.scenario = "normal"
        self.ws_attempts = 0
        self.probe_count = 0
        self.probe_status = 200
        self.ws_upgrade_status = 101
        self.client_hellos = []
        self.client_frames = []
        self.ws_conns = []
        self.ws_cond = threading.Condition()
        self.login_hits = 0
        self.records = {}  # cookie -> {"revoked": bool}
        self.idp_auto_approve = False
        self.live_rows = []
        self.idp_origin = ""
        self.app_origin = ""
        self.grant_executor = False
        self.executor_only_node = None
        self.session_panel = False
        self.public_override_owner = False
        self.public_override_requests = []
        self.public_override_verdict = ("private", "force_private", "cli")
        self.grant_commands = False
        self.prepared_commands = {}
        self.grant_live_view = False
        self.live_view_plan = []
        self.pane_view_node = None
        self.pane_view_nodes = []
        self.graph_extended = False
        self.hold_latest_history = False
        self.held_latest_history = None
        self.harness_transcript = False
        self.harness_tail = False
        self.transcript_harness = "claude"
        self.grant_harness_transcript = True
        self.next_decide_refusal = None
        self.expected_decide_approval = ("appr-u2-1", "execute", 1795000060)
        self.tamper_decide_echo = False
        self.next_launch_session = None
        self.next_stop_connecting = False
        self.executor_view = None
        self.exact_navigation = False
        self.withhold_caps = set()
        self.hold_message_body = False
        self.held_message_bodies = []

    def wait_for_ws_conns(self, expected: int, timeout: float = 5.0) -> None:
        with self.ws_cond:
            self.ws_cond.wait_for(lambda: len(self.ws_conns) >= expected, timeout=timeout)

    def ssr_html(self, signed_in: bool, cross_site: bool = False) -> str:
        if not signed_in:
            return (
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                "<title>Mission Control</title>"
                f"<link rel=\"stylesheet\" href=\"/assets/{self.css_name}\">"
                "</head><body><main><header class=\"mc-shell-bar\"><h1>Mission Control</h1>"
                "<nav class=\"mc-shell-actions\"><a class=\"mc-btn\" href=\"/login\">Sign in</a></nav>"
                "</header><p class=\"mc-muted\">Sign in to inspect this fleet.</p></main></body></html>"
            )
        if cross_site:
            return (
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                "<title>Mission Control</title>"
                f"<link rel=\"stylesheet\" href=\"/assets/{self.css_name}\">"
                "</head><body><main><header class=\"mc-shell-bar\"><h1>Mission Control</h1>"
                "<nav class=\"mc-shell-actions\"><a class=\"mc-btn\" href=\"/\">Open Mission Control</a></nav>"
                "</header><p class=\"mc-muted\">Open Mission Control directly.</p></main></body></html>"
            )
        viewer = self.scenario == "requests_viewer"
        device = '' if viewer else '<a class="mc-btn" href="/device">Connect a device</a>'
        role = ' data-viewer="true"' if viewer else ''
        if self.public_override_owner:
            role += ' data-public-override-owner="true"'
        return (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<title>Mission Control</title>"
            f"<link rel=\"stylesheet\" href=\"/assets/{self.css_name}\">"
            f"<script defer src=\"/assets/{self.js_name}\"></script>"
            "</head><body><main>"
            "<header class=\"mc-shell-bar\"><h1>Mission Control</h1>"
            f'<nav class="mc-shell-actions">{device}'
            "<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"tok\">"
            "<button class=\"mc-btn\" type=\"submit\">Sign out</button></form></nav></header>"
            f'<div id="mc-live"{role}></div>'
            "<div id=\"mc-ssr\"><section class=\"mc-node\" data-ssr-node=\"sentinel-node\">"
            "<h2>sentinel-node</h2><p>SSR sentinel row</p></section></div>"
            "</main></body></html>"
        )


def make_idp_handler(state: FixtureState):
    class IdpHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/authorize":
                qs = urllib.parse.parse_qs(parsed.query)
                redir = qs.get("redirect_uri", [f"{state.app_origin}/login/callback"])[0]
                if state.idp_auto_approve:
                    self.send_response(302)
                    self.send_header("Location", f"{redir}?code=c_auto&state=s1")
                    self.end_headers()
                    return
                body = (
                    "<!doctype html><html><body><h1>Fixture IdP</h1>"
                    f"<a id=\"approve\" href=\"{redir}?code=c_manual&state=s1\">Approve</a>"
                    "</body></html>"
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_):
            pass

    return IdpHandler


def navigation_nodes():
    nodes = ["laptop-a", "desktop-b"] + [f"load-{i:02}" for i in range(28)]
    return [{
        "node": node, "status": "healthy", "delivery": "live", "history_hidden": False,
        "endpoints": [{"descriptor": {
            "id": f"agent@{node}", "node": node, "kind": "instance",
            "harness": "codex", "state": "registered", "label": "Shared label",
        }}] if index < 2 else [],
        "endpoints_truncated": False, "exchanges": [], "source_gaps": [],
    } for index, node in enumerate(nodes)]


def message_body_frame(request) -> str:
    return json.dumps({
        "v": 1, "type": "message_body", "re": request["id"],
        "node": request["node"], "message_id": request["message_id"],
        "body": {
            "created_at": 1794990000,
            "text": "body-ok <img src=x onerror=window.__pwn=1>",
            "truncated": True,
        },
    })


def check_grant_scoped_caches(browser, origin, page, state):
    """G5T2: text read under a grant never renders after that grant drops (4403, 4401, a narrower hello,
    an authority error with a read in flight). Each cell records its verdict so one run shows every cell."""
    verdicts = {}
    body = page.locator("[data-message-body='true']")
    reply = page.locator("[data-transcript-body='true']")
    row = page.locator("[data-channel-message='msg-hist-0']")

    def absent(locator, ms=1500):
        try:
            expect(locator).to_have_count(0, timeout=ms)
            return True
        except AssertionError:
            return False

    def read_body():
        # Positive control for the next cell: the text renders under the grant it was read under.
        state.hold_message_body = False
        row.wait_for(timeout=5000)
        if body.count() == 0:
            row.locator("[data-message-body-load='true']").click()
        expect(body).to_contain_text("body-ok", timeout=5000)

    def reads_since(start):
        return [m for m in state.client_frames[start:] if m.get("type") in ("message_body", "transcript")]

    def wait_channel_settled():
        # Wait for either the older history row or the load-older control before branching,
        # so an in-flight DOM replacement cannot trick a non-waiting row.count() == 0 into
        # clicking a non-existent [data-history-load='true'].
        history_load = page.locator("[data-history-load='true']")
        row.or_(history_load).first.wait_for(timeout=5000)
        if row.count() == 0:
            history_load.click()
        row.wait_for(timeout=5000)

    def readmit(code, withhold):
        conns = len(state.ws_conns)
        state.withhold_caps = set(withhold)
        start = len(state.client_frames)
        reason = "lease_expired" if code == 4401 else "grant narrowed"
        ws_send_close(state.ws_conns[-1], code, reason)
        state.wait_for_ws_conns(conns + 1)
        # A 4403 drops the channel; the re-admit reloads the newest page, and msg-hist-0 sits one page older.
        page.locator("[data-channel-message='msg-hist-1']").wait_for(timeout=5000)
        wait_channel_settled()
        return start

    page.locator("button[data-mc-view='channel']").click()
    page.wait_for_selector("[data-mc-channel='true']", timeout=5000)
    expect(body).to_contain_text("body-ok", timeout=5000)
    expect(reply).to_contain_text("reply-ok", timeout=5000)

    # (a) 4403 with a narrower re-admit: the text and the reply are gone and are not fetched again.
    start = readmit(4403, {"activity"})
    gone = absent(body) and absent(reply)
    verdicts["a-4403"] = gone and row.locator("[data-message-body-load='true']").count() == 1 and not reads_since(start)

    # (a') 4401: the same content is dropped before the cursor-resuming re-admit renders.
    read_body()
    start = readmit(4401, {"activity"})
    verdicts["a-4401"] = absent(body) and not reads_since(start)

    # Deterministic cell for the non-waiting row.count() race: if msg-hist-0 is momentarily
    # absent from the DOM until the next tick re-renders it, wait_channel_settled waits for
    # the re-render instead of branching into clicking a missing [data-history-load='true'].
    page.evaluate("() => document.querySelector(\"[data-channel-message='msg-hist-0']\")?.remove()")
    ws_send_text(state.ws_conns[-1], json.dumps({
        "v": 1, "type": "tick", "server_at": 1795000001000,
    }))
    wait_channel_settled()

    # (a'') 4403 re-admitting the same capability names: the policy change may narrow what they reach.
    read_body()
    start = readmit(4403, {"activity"})
    verdicts["a-4403-same"] = absent(body) and not reads_since(start)

    # (b) no navigation: a hello on the open connection granting less clears the caches,
    # and the channel's exchange metadata is reloaded under the new grant.
    read_body()
    meta = page.locator("[data-channel-message='msg-g5t2-meta']")
    ws_send_text(state.ws_conns[-1], json.dumps({
        "v": 1, "type": "event", "sub": "fleet", "seq": 90, "replayed": False,
        "cursor": "c-g5t2-90", "at": 1795000900000,
        "delta": {
            "kind": "exchange", "node": "laptop-a",
            "event": {
                "sequence": 9, "source_at": 1794990009, "observed_at": 1794990009,
                "persisted_at": 1794990009, "kind": "message_recorded", "from": "a@laptop-a",
                "to": "g5t2-peer", "message_id": "msg-g5t2-meta", "thread_id": "t-g5t2",
                "available": "not_recorded",
            },
        },
    }))
    expect(meta).to_have_count(1, timeout=5000)
    ws_send_text(state.ws_conns[-1], json.dumps({
        "v": 1, "type": "hello", "re": 1, "protocol": 1, "capabilities": ["observe", "message_body"],
        "connection": "c_narrow", "actor": {"principal": "p_1", "display": "owner", "class": "browser"},
        "lease_expires_at": 1795000010000, "server_at": 1795000000000,
        "limits": {"max_client_message_bytes": 16384, "max_server_message_bytes": 262144, "max_json_depth": 16,
                   "subscriptions_per_connection": 16, "tick_interval_ms": 15000},
    }))
    verdicts["b-channel"] = absent(meta)
    page.locator("[data-channel-message='msg-hist-1']").wait_for(timeout=5000)
    wait_channel_settled()
    verdicts["b-hello"] = absent(body)

    # (c) a body read in flight when an authority error arrives: its late result never renders.
    # A fresh client, so the cell starts from an empty cache whatever the cells above found.
    state.withhold_caps = set()
    ctx = browser.new_context()
    page = ctx.new_page()
    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
    page.locator("button[data-mc-view='channel']").click()
    page.locator("[data-channel-message='msg-hist-1']").wait_for(timeout=5000)
    page.locator("[data-history-load='true']").click()
    body = page.locator("[data-message-body='true']")
    row = page.locator("[data-channel-message='msg-hist-0']")
    row.wait_for(timeout=5000)
    state.hold_message_body = True
    state.held_message_bodies = []
    row.locator("[data-message-body-load='true']").click()
    deadline = time.monotonic() + 5
    while not state.held_message_bodies and time.monotonic() < deadline:
        time.sleep(0.05)
    assert len(state.held_message_bodies) == 1, state.held_message_bodies
    ws = state.ws_conns[-1]
    ws_send_text(ws, json.dumps({"v": 1, "type": "error", "code": "policy_changed", "fatal": False}))
    ws_send_text(ws, message_body_frame(state.held_message_bodies[0]))
    # The body is absent before the late frame too, so give the client time to apply it first.
    # shortcut: a fixed wait on a local socket; replace with a frame barrier if this ever flakes.
    page.wait_for_timeout(1000)
    verdicts["c-inflight"] = body.count() == 0
    state.hold_message_body = False
    ctx.close()

    for name, ok in verdicts.items():
        print(f"G5T2 cell {name}: {'PASS' if ok else 'FAIL'}")
    assert all(verdicts.values()), verdicts
    state.withhold_caps = set()


def make_handler(state: FixtureState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _has_valid_cookie(self) -> str | None:
            raw = self.headers.get("Cookie", "")
            for part in raw.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "__Host-mc_session" and v in state.records and not state.records[v]["revoked"]:
                    return v
            return None

        def do_POST(self):
            path = self.path.split("?")[0]
            if path in ("/public-override-status", "/public-override"):
                length = int(self.headers["Content-Length"])
                request = json.loads(self.rfile.read(length))
                state.public_override_requests.append((path, request))
                if not self._has_valid_cookie() or not state.public_override_owner or request.get("csrf") != "tok":
                    status, body = 403, {"status": "refused"}
                elif path == "/public-override-status":
                    verdict, detail, source = state.public_override_verdict
                    status, body = 200, {
                        "key": {"session_id": "claude-1", "generation": "registration-97"},
                        "verdict": {"verdict": verdict, "detail": detail},
                        "source": source,
                    }
                elif request["activation"] == "backfill":
                    status, body = 502, {"status": "effect_unknown", "code": "effect_unknown"}
                else:
                    status, body = 200, {"status": "ok", "seq": 3}
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())
                return
            if path == "/logout":
                tok = self._has_valid_cookie()
                if tok:
                    state.records[tok]["revoked"] = True
                self.send_response(303)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", "__Host-mc_session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            self.send_response(405)
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?")[0]
            if self.headers.get("Upgrade", "").lower() == "websocket" and path == "/v1/mission-control/session":
                state.ws_attempts += 1
                if state.ws_upgrade_status != 101:
                    self.send_response(state.ws_upgrade_status)
                    if state.ws_upgrade_status == 302:
                        self.send_header("Location", "/login")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return
                key = self.headers.get("Sec-WebSocket-Key", "")
                accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
                self.protocol_version = "HTTP/1.1"  # WebKit rejects an HTTP/1.0 upgrade.
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.send_header("Sec-WebSocket-Protocol", "xmsg.mission-control.v1")
                self.end_headers()
                conn = self.connection
                with state.ws_cond:
                    state.ws_conns.append(conn)
                    state.ws_cond.notify_all()
                self._serve_ws(conn)
                return

            if path == f"/assets/{state.js_name}":
                self._send(200, "application/javascript; charset=utf-8", (state.assets_dir / state.js_name).read_bytes())
            elif path == f"/assets/{state.css_name}":
                self._send(200, "text/css; charset=utf-8", (state.assets_dir / state.css_name).read_bytes())
            elif path == "/favicon.ico":
                self._send(204, "image/x-icon", b"")
            elif path == "/login":
                state.login_hits += 1
                self.send_response(302)
                self.send_header("Location", f"{state.idp_origin}/authorize?redirect_uri={state.app_origin}/login/callback")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
            elif path == "/login/callback":
                tok = secrets.token_hex(16)
                state.records[tok] = {"revoked": False}
                body = b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url=/login/finish\"><title>Signing in</title></head><body><main><p>Signed in. <a href=\"/login/finish\">Continue</a></p></main></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", CANONICAL_CSP)
                self.send_header("Set-Cookie", f"__Host-mc_handoff={tok}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=60")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/login/finish":
                handoff = None
                for part in self.headers.get("Cookie", "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "__Host-mc_handoff" and v in state.records:
                        handoff = v
                self.send_response(303)
                # These cells exercise the Fleet view; the real server lands on "/" (Conversations).
                self.send_header("Location", "/#/fleet")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Set-Cookie", "__Host-mc_handoff=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0")
                if handoff:
                    self.send_header("Set-Cookie", f"__Host-mc_session={handoff}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=3600")
                self.end_headers()
            elif path == "/v1/mission-control/snapshot/attention":
                state.probe_count += 1
                if state.probe_status == 302:
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return
                self._send(state.probe_status, "application/json", b"{}")
            elif path == "/dom-positive":
                self._send(200, "text/html; charset=utf-8", b"<html><body><img src='/resource-positive'><script>window.__domPos=1</script></body></html>")
            elif path == "/network-positive":
                self._send(200, "text/html; charset=utf-8", b"<html><body><img src='https://attacker.invalid/positive'></body></html>")
            elif path == "/ws-positive":
                self._send(200, "text/html; charset=utf-8", b"<html><body><script>try{new WebSocket('wss://attacker.invalid/ws')}catch(e){}</script></body></html>")
            elif path == "/":
                if state.scenario != "normal":
                    self._send(200, "text/html; charset=utf-8", state.ssr_html(True, False).encode())
                    return
                tok = self._has_valid_cookie()
                sfs = self.headers.get("Sec-Fetch-Site", "")
                if tok is None:
                    self._send(200, "text/html; charset=utf-8", state.ssr_html(False).encode())
                elif sfs in ("same-origin", "none"):
                    self._send(200, "text/html; charset=utf-8", state.ssr_html(True, False).encode())
                else:
                    self._send(200, "text/html; charset=utf-8", state.ssr_html(True, True).encode())
            else:
                self._send(404, "text/plain", b"not found")

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CANONICAL_CSP)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _serve_ws(self, conn):
            conn.settimeout(60.0 if state.scenario == "graph-big" else 10.0)
            try:
                while True:
                    op, data = ws_recv_frame(conn)
                    if op is None or op == 0x8:
                        break
                    if op == 0x1:
                        msg = json.loads(data.decode("utf-8"))
                        state.client_frames.append(msg)
                        if msg.get("type") == "hello":
                            state.client_hellos.append(msg)
                            caps = ["observe", "activity"]
                            if "attention_no_listener" in msg["capabilities"]:
                                caps.append("attention_no_listener")
                            if "attention_tools_denied" in msg["capabilities"]:
                                caps.append("attention_tools_denied")
                            if state.harness_transcript and state.grant_harness_transcript and "harness_transcript" in msg["capabilities"]:
                                caps.append("harness_transcript")
                                if state.harness_tail and "harness_transcript_tail" in msg["capabilities"]:
                                    caps.append("harness_transcript_tail")
                            if "transcript" in msg["capabilities"]:
                                caps.append("transcript")
                            if "message_body" in msg["capabilities"]:
                                caps.append("message_body")
                            if state.grant_executor:
                                caps.append("executor")
                            if state.grant_commands:
                                caps.append("commands")
                            if state.grant_live_view and "live_view" in msg["capabilities"]:
                                caps.append("live_view")
                            caps = [c for c in caps if c not in state.withhold_caps]
                            pane_capability = {}
                            if (state.pane_view_node or state.pane_view_nodes) and "pane_view" in msg["capabilities"]:
                                caps.append("pane_view")
                                if state.pane_view_node:
                                    pane_capability["pane_view_node"] = state.pane_view_node
                                if state.pane_view_nodes:
                                    pane_capability["pane_view_nodes"] = state.pane_view_nodes
                            ws_send_text(
                                conn,
                                json.dumps({
                                    "v": 1,
                                    "type": "hello",
                                    "re": msg["id"],
                                    "protocol": 1,
                                    "capabilities": caps,
                                    **pane_capability,
                                    "connection": f"c_{state.ws_attempts}",
                                    "actor": {"principal": "p_1", "display": "owner", "class": "browser"},
                                    "lease_expires_at": 1795000010000,
                                    "server_at": 1795000000000,
                                    "limits": {
                                        "max_client_message_bytes": 16384,
                                        "max_server_message_bytes": 262144,
                                        "max_json_depth": 16,
                                        "subscriptions_per_connection": 16,
                                        "tick_interval_ms": 15000,
                                    },
                                }),
                            )
                        elif msg.get("type") == "prepare" and state.grant_commands:
                            request_id = msg["request_id"]
                            state.prepared_commands[request_id] = msg
                            if msg["verb"] == "decide":
                                assert (msg["params"]["approval_ref"], msg["params"]["tool_label"],
                                        msg["params"]["expires_at"]) == state.expected_decide_approval, msg["params"]
                                review = {
                                    "verb": msg["verb"], "node": msg["target"]["node"],
                                    "selector": msg["target"]["selector"],
                                    "params": [
                                        {"name": "decision", "value": msg["params"]["decision"]},
                                        {"name": "tool_label", "value": msg["params"]["tool_label"]},
                                        {"name": "expires_at", "value": msg["params"]["expires_at"]},
                                        {"name": "approval_ref", "value": "other-approval" if state.tamper_decide_echo else msg["params"]["approval_ref"]},
                                    ],
                                }
                            else:
                                launch = msg["verb"] == "dispatch"
                                review = {
                                    "verb": msg["verb"], "node": msg["target"]["node"],
                                    "selector": msg["target"]["selector"],
                                    "params": [
                                        {"name": "brief", "value": msg["params"]["brief"]},
                                        {"name": "base", "value": msg["params"].get("base_revision", "configured base")},
                                    ] if launch else [],
                                }
                                if launch:
                                    team_id = msg["target"]["selector"]["team_id"]
                                    review["template"] = next(t for t in state.executor_view["templates"] if t["team_id"] == team_id)
                                else:
                                    session_id = msg["target"]["selector"]["session_id"]
                                    if any(row["session_id"] == session_id and row.get("backend") == "tmux"
                                           for row in state.executor_view["sessions"]):
                                        review["params"] = [{"name": "mode", "value": "graceful"}]
                                    review["attention"] = {"state": "unknown"}
                            ws_send_text(conn, json.dumps({
                                "v": 1, "type": "prepared", "re": msg["id"], "request_id": request_id,
                                "intent": "intent_" + request_id, "digest": "sha256:" + "b" * 64,
                                "expires_at": 1795000060000, "presentation": review,
                            }))
                        elif msg.get("type") == "commit" and state.grant_commands:
                            request_id = msg["request_id"]
                            prepare = state.prepared_commands[request_id]
                            assert msg["intent"] == "intent_" + request_id
                            assert msg["digest"] == "sha256:" + "b" * 64
                            receipt = {
                                "v": 1, "type": "receipt", "request_id": request_id,
                                "receipt_id": "receipt_" + request_id, "at": 1795000000400,
                            }
                            connecting = prepare["verb"] == "stop" and state.next_stop_connecting
                            ws_send_text(conn, json.dumps({
                                **receipt, "re": msg["id"], "outcome": "effect_unknown",
                                **({"transport_phase": "connecting"} if connecting else {}),
                            }))
                            if connecting:
                                state.next_stop_connecting = False
                            elif prepare["verb"] == "decide":
                                refusal = state.next_decide_refusal
                                state.next_decide_refusal = None
                                settled = {
                                    **receipt,
                                    "outcome": "refused" if refusal else "admitted",
                                }
                                if refusal:
                                    settled["code"] = refusal
                                ws_send_text(conn, json.dumps(settled))
                            else:
                                executor = {"receipt": {"authorization": "allowed", "admission": "durable",
                                    "submission": "not_attempted"}}
                                if prepare["verb"] == "dispatch":
                                    if state.next_launch_session is None:
                                        executor["session_id"] = "new-session"
                                    else:
                                        session_id, generation = state.next_launch_session
                                        state.next_launch_session = None
                                        executor["session_id"] = session_id
                                        executor["receipt"] = {
                                            "request_id": request_id,
                                            "target": prepare["target"]["selector"],
                                            "authorization": {"state": "allowed", "policy_revision": "7"},
                                            "admission": {"state": "durable", "admission_id": "admission_" + request_id,
                                                          "generation": generation},
                                            "submission": "not_attempted",
                                            "observed_effect": {"state": "not_observed"},
                                        }
                                ws_send_text(conn, json.dumps({
                                    **receipt, "outcome": "admitted", "executor": executor,
                                }))
                        elif msg.get("type") == "history":
                            before = msg.get("before")
                            if before is None and state.hold_latest_history:
                                with state.ws_cond:
                                    state.held_latest_history = (conn, msg)
                                ws_send_text(conn, json.dumps({
                                    "v": 1, "type": "tick", "server_at": 1795000000000 + msg["id"],
                                }))
                                continue
                            if state.scenario == "graph-big":
                                ws_send_text(conn, json.dumps(graph_history_page(msg)))
                            elif before is None:
                                ws_send_text(conn, json.dumps({
                                    "v": 1, "type": "history_page", "re": msg["id"],
                                    "before": "hist-cur-1", "retained_from": 1794990000000, "truncated": True,
                                    "items": [
                                        {
                                            "kind": "exchange", "node": "laptop-a",
                                            "event": {
                                                "sequence": 1, "source_at": 1794996400, "observed_at": 1794996400,
                                                "persisted_at": 1794996400, "kind": "message_recorded",
                                                "from": "a@laptop-a", "to": "c@desktop-b",
                                                "message_id": "msg-hist-1", "reply_id": 1, "thread_id": "t-hist",
                                                "outcome": "delivered", "available": "retained_at_capture",
                                            },
                                        },
                                    ],
                                }))
                            else:
                                ws_send_text(conn, json.dumps({
                                    "v": 1, "type": "history_page", "re": msg["id"],
                                    "retained_from": 1794990000000, "truncated": False,
                                    "items": [
                                        {
                                            "kind": "exchange", "node": "laptop-a",
                                            "event": {
                                                "sequence": 0, "source_at": 1794990000, "observed_at": 1794990000,
                                                "persisted_at": 1794990000, "kind": "message_recorded",
                                                "from": "a@laptop-a", "to": "other node",
                                                "message_id": "msg-hist-0", "thread_id": "t-hist",
                                                "available": "not_recorded",
                                            },
                                        },
                                    ],
                                }))
                        elif msg.get("type") == "message_body":
                            if state.hold_message_body:
                                state.held_message_bodies.append(msg)
                            else:
                                ws_send_text(conn, message_body_frame(msg))
                        elif msg.get("type") == "transcript":
                            ws_send_text(conn, json.dumps({
                                "v": 1, "type": "transcript", "re": msg["id"],
                                "node": msg["node"], "message_id": msg["message_id"],
                                "replies": [{
                                    "seq": 1, "message_id": msg["message_id"],
                                    "created_at": 1794996401, "replier_session_id": "c",
                                    "text": "reply-ok <script>window.__pwn=1</script>",
                                    "truncated": False,
                                }],
                                "has_more": False,
                            }))
                        elif msg.get("type") == "subscribe" and msg["scope"]["kind"] == "live_view":
                            action = state.live_view_plan.pop(0) if state.live_view_plan else {"kind": "ok"}
                            if action["kind"] == "error":
                                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                             "code": action["code"], "fatal": False}))
                                continue
                            if action["kind"] == "silent":
                                continue
                            rows = action["rows"] if action["kind"] == "rows" else state.live_rows
                            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"], "sub": msg["sub"], "mode": "snapshot", "stream_epoch": "live"}))
                            ws_send_text(conn, json.dumps({"v": 1, "type": "live_rows", "sub": msg["sub"], "generation": msg["scope"]["generation"],
                                                           "cursor": rows[-1]["cursor"] if rows else 0, "available": "ok", "rows": rows}))
                        elif msg.get("type") == "subscribe":
                            sub = msg["sub"]
                            kind = msg["scope"]["kind"]
                            if kind == "executor" and state.executor_only_node and msg["scope"]["node"] != state.executor_only_node:
                                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                             "code": "not_found_or_denied", "fatal": False}))
                                continue
                            has_cursor = "cursor" in msg
                            ws_send_text(
                                conn,
                                json.dumps({
                                    "v": 1,
                                    "type": "subscribed",
                                    "re": msg["id"],
                                    "sub": sub,
                                    "mode": "resume" if has_cursor else "snapshot",
                                    "stream_epoch": "e1",
                                }),
                            )
                            if not has_cursor:
                                self._send_initial_snapshot(conn, sub, kind, msg["scope"].get("node"))
            except OSError:
                pass

        def _send_initial_snapshot(self, conn, sub, kind, node_name):
            if kind == "attention":
                state.last_att_sub = (conn, sub)
                items = [{"id": "att_1", "kind": "node_unreachable", "node": "laptop-stale",
                          "since": 1794999990000, "detail": {"delivery": "delayed"}}]
                if state.scenario == "no_listener":
                    items.extend([
                        {"id": "att_nl_snap", "kind": "no_listener", "node": "laptop-a",
                         "since": 1794999990001,
                         "detail": {"delivery": "live", "label": "worker",
                                    "message_id": "m-snap-1", "sender": "alice"}},
                        {"id": "att_unknown_1", "kind": "future_attention_kind", "node": "laptop-a",
                         "since": 1794999990002,
                         "detail": {"delivery": "live", "future_field": 42}},
                    ])
                if state.scenario in ("requests_owner", "requests_viewer"):
                    permission_detail = {"delivery": "delayed"}
                    if state.scenario == "requests_owner":
                        permission_detail["reason"] = "contradictory"
                    items.extend([
                        {"id": "att_permission", "kind": "blocked_permission", "node": "laptop-a",
                         "endpoint": "<img src=x>@laptop-a", "since": 1794999990002,
                         "detail": permission_detail},
                        {"id": "att_input", "kind": "blocked_input", "node": "laptop-a",
                         "endpoint": "b-input@laptop-a", "since": 1794999990001,
                         "detail": {"delivery": "delayed"}},
                    ])
                if state.exact_navigation:
                    items.append({"id": "nav_request", "kind": "blocked_input", "node": "desktop-b",
                                  "endpoint": "agent@desktop-b", "since": 1794999990000, "detail": {"delivery": "live"}})
                if state.session_panel:
                    items.append({"id": "att_session", "kind": "blocked_permission", "node": "laptop-a",
                                  "endpoint": "claude-1@laptop-a", "since": 1794999990000,
                                  "detail": {"delivery": "delayed"}})
                ws_send_text(
                    conn,
                    json.dumps({
                        "v": 1, "type": "snapshot", "sub": sub, "part": 0, "final": True,
                        "stream_epoch": "e1", "cursor": "att_c1", "server_at": 1795000000100,
                        "truncated": False, "nodes": [],
                        "attention": items,
                    }),
                )
                return

            if kind == "executor":
                executor = state.executor_view
                if state.exact_navigation and node_name != executor["node"]:
                    executor = {**executor, "node": node_name, "sessions": []}
                ws_send_text(
                    conn,
                    json.dumps({
                        "v": 1, "type": "snapshot", "sub": sub, "part": 0, "final": True,
                        "stream_epoch": "e1", "cursor": f"exec_{node_name}_c1", "server_at": 1795000000100,
                        "truncated": False, "nodes": [],
                        "executor": executor,
                    }),
                )
                return

            transcript_session = "33333333-3333-4333-8333-333333333333"
            transcript_endpoint = {"descriptor": {
                "id": f"{transcript_session}@laptop-a", "node": "laptop-a",
                "kind": "instance", "harness": state.transcript_harness, "state": "registered", "label": "Harness transcript fixture",
            }}
            if state.exact_navigation and kind in ("node", "fleet"):
                matching = [node for node in navigation_nodes() if kind == "fleet" or node["node"] == node_name]
                ws_send_text(conn, json.dumps({
                    "v": 1, "type": "snapshot", "sub": sub, "part": 0, "final": True,
                    "stream_epoch": "e1", "cursor": f"{kind}_{node_name}_nav", "server_at": 1795000000100,
                    "truncated": False, "nodes": matching,
                }))
                return
            if kind == "node":
                exchanges = []
                if state.session_panel:
                    for seq, sender, recipient in [
                        (1, f"claude-1@{node_name}", "matching-peer@remote"),
                        (2, "elsewhere@remote", "unrelated-peer@remote"),
                        (3, f"claude-1@{node_name}", "another-peer@remote"),
                    ]:
                        exchanges.append({"event": {"sequence": seq, "observed_at": 1795000000000,
                            "persisted_at": 1795000000000, "kind": "message_recorded", "from": sender,
                            "to": recipient, "available": "not_recorded"}})
                ws_send_text(
                    conn,
                    json.dumps({
                        "v": 1, "type": "snapshot", "sub": sub, "part": 0, "final": True,
                        "stream_epoch": "e1", "cursor": f"node_{node_name}_c1", "server_at": 1795000000100,
                        "truncated": False,
                        "nodes": [{
                            "node": node_name, "status": "healthy", "delivery": "delayed", "last_source_at": 1794999998000,
                            "history_hidden": False, "activity_authority": "complete",
                            "endpoints": [transcript_endpoint] if state.harness_transcript else [{
                                "descriptor": {
                                    "id": f"claude-1@{node_name}", "node": node_name, "kind": "instance", "harness": "claude",
                                    "state": "released" if state.scenario == "requests_viewer" else "seen",
                                    "label": "<script>window.__pwn=1</script>agent",
                                    "context": {"repo": "<img src=x onerror=\"window.__pwn=2\">", "branch": "javascript:alert(1)", "updated_at": 1794999990, "generation": 1, "stale": False},
                                },
                                "activity": {"state": "unknown", "reason": "restarted", "state_epoch": "0a1b", "incarnation": 1, "revision": 2, "changed_at": 1794999900, "fresh_at": 1794999990},
                            }],
                            "endpoints_truncated": False, "exchanges": exchanges, "source_gaps": [],
                        }],
                    }),
                )
                return

            if state.scenario == "empty":
                nodes = []
            elif state.scenario == "all-loading":
                nodes = [{"node": "load-1", "status": "loading", "delivery": "live", "history_hidden": False, "endpoints": [], "endpoints_truncated": False, "exchanges": [], "source_gaps": []}]
            elif state.scenario == "all-loading-delayed":
                nodes = [{"node": "load-1", "status": "loading", "delivery": "delayed", "history_hidden": False, "endpoints": [], "endpoints_truncated": False, "exchanges": [], "source_gaps": []}]
            else:
                nodes = [
                    {
                        "node": "laptop-a", "status": "healthy", "delivery": "delayed", "last_source_at": 1794999998000,
                        "via_hub": "<script>window.__pwn=3</script>hub-1", "history_hidden": False, "activity_authority": "complete",
                        "endpoints": [
                            {"descriptor": {"id": "z-idle@laptop-a", "node": "laptop-a", "kind": "instance", "harness": "pi", "state": "seen"},
                             "activity": {"state": "idle", "reason": "scheduled_wake", "state_epoch": "0a1b", "incarnation": 1, "revision": 1, "changed_at": 1794999995, "fresh_at": 1794999995}},
                            {"descriptor": {"id": "a-perm@laptop-a", "node": "laptop-a", "kind": "instance", "harness": "claude", "state": "seen", "label": "<script>window.__pwn=1</script>perm"},
                             "activity": {"state": "blocked", "block": "permission", "state_epoch": "0a1b", "incarnation": 1, "revision": 1, "changed_at": 1794999990, "fresh_at": 1794999990}},
                            {"descriptor": {"id": "b-input@laptop-a", "node": "laptop-a", "kind": "instance", "harness": "claude", "state": "seen", "label": "input"},
                             "activity": {"state": "blocked", "block": "input", "state_epoch": "0a1b", "incarnation": 1, "revision": 1, "changed_at": 1794999900, "fresh_at": 1794999990}},
                        ],
                        "endpoints_truncated": False, "exchanges": [], "source_gaps": [],
                    },
                    {
                        "node": "laptop-stale", "status": "stale", "delivery": "live", "history_hidden": False,
                        "endpoints": [{"descriptor": {"id": "s-blocked@laptop-stale", "node": "laptop-stale", "kind": "instance", "harness": "codex", "state": "seen"},
                                       "activity": {"state": "blocked", "block": "input", "state_epoch": "0a1b", "incarnation": 1, "revision": 1, "changed_at": 1794999900, "fresh_at": 1794999900}}],
                        "endpoints_truncated": False, "exchanges": [], "source_gaps": [],
                    },
                    {
                        "node": "old-retained", "status": "removed_retained", "delivery": "delayed", "last_activity_at": 1794990000000,
                        "history_hidden": False, "endpoints": [], "endpoints_truncated": False, "exchanges": [], "source_gaps": [],
                    },
                ]
            if state.graph_extended:
                nodes.append({
                    "node": "desktop-b", "status": "healthy", "delivery": "live",
                    "history_hidden": False, "endpoints": [], "endpoints_truncated": False,
                    "exchanges": [], "source_gaps": [],
                })
            if state.scenario == "graph-big":
                nodes = nodes[:1]
                nodes[0]["endpoints"] = [{"descriptor": {
                    "id": f"agent-{i}@laptop-a", "node": "laptop-a",
                    "kind": "instance", "harness": "codex", "state": "registered",
                }} for i in range(500)]
            if state.harness_transcript:
                nodes[0]["endpoints"].append(transcript_endpoint)
            if state.scenario == "multipart":
                ws_send_text(conn, json.dumps({"v": 1, "type": "snapshot", "sub": sub, "part": 0, "final": False, "stream_epoch": "e1", "server_at": 1795000000100, "nodes": nodes[:1]}))
                return
            ws_send_text(
                conn,
                json.dumps({"v": 1, "type": "snapshot", "sub": sub, "part": 0, "final": True, "stream_epoch": "e1", "cursor": "fleet_c1", "server_at": 1795000000100, "truncated": False, "nodes": nodes}),
            )

        def log_message(self, *_):
            pass

    return Handler


def check_positive_controls(browser, origin):
    for pos_path in ("/dom-positive", "/network-positive", "/ws-positive"):
        ctx = browser.new_context(bypass_csp=True)
        page = ctx.new_page()
        reqs, ws_urls = [], []
        page.on("request", lambda r: reqs.append(r.url))
        page.on("websocket", lambda w: ws_urls.append(w.url))
        page.goto(f"{origin}{pos_path}", wait_until="domcontentloaded")
        page.wait_for_timeout(150)
        caught = (
            (pos_path == "/dom-positive" and (page.locator("img").count() > 0 or page.evaluate("window.__domPos === 1")))
            or (pos_path == "/network-positive" and any("attacker.invalid" in u for u in reqs))
            or (pos_path == "/ws-positive" and any("attacker.invalid" in u for u in ws_urls))
        )
        ctx.close()
        assert caught, f"positive control {pos_path} was NOT caught under bypass_csp=True"


def check_requests(browser, origin, state):
    for viewer in (False, True):
        state.scenario = "requests_viewer" if viewer else "requests_owner"
        ctx = browser.new_context()
        try:
            page = ctx.new_page()
            page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
            page.get_by_role("button", name="Requests", exact=True).click(timeout=5000)
            requests = page.locator("[data-request-id]")
            expect(requests).to_have_count(2)
            expect(page.locator("[data-coverage-id]")).to_have_count(1)
            expect(requests.nth(0)).to_contain_text("needs input")
            expect(requests.nth(1)).to_contain_text("needs approval")
            expect(requests.nth(1)).to_contain_text("<img src=x>@laptop-a")
            expect(page.locator("img")).to_have_count(0)
            decide = page.get_by_role("button", name="Decisions: not yet available")
            expect(decide).to_have_count(0 if viewer else 2)
            if not viewer:
                expect(decide.first).to_be_disabled()
                expect(requests.nth(1)).to_contain_text("contradictory")
            else:
                expect(page.get_by_text("contradictory", exact=True)).to_have_count(0)
                expect(page.locator('a[href="/device"]')).to_have_count(0)
            requests.first.get_by_role("button", name="Node detail").click()
            expect(page.locator("[data-detail-node='laptop-a']")).to_be_visible()
            expect(page.get_by_role("button", name="Manage", exact=True)).to_have_count(0)
            if viewer:
                expect(page.locator("[data-detail-node='laptop-a']")).to_contain_text("Executor controls require an owner session.")
            if viewer:
                expect(page.locator("[data-detail-node='laptop-a']")).to_contain_text("ended")
            expect(page.get_by_role("button", name="Terminal", exact=True)).to_have_count(0)
        finally:
            ctx.close()
    print("VR-6 Requests browser gate PASS")


def check_no_listener_snapshot_and_delta(browser, origin, state):
    state.scenario = "no_listener"
    state.last_att_sub = None
    ctx = browser.new_context()
    try:
        page = ctx.new_page()
        page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
        page.get_by_role("button", name="Requests", exact=True).click(timeout=5000)
        snap_row = page.locator('[data-attention-id="att_nl_snap"]')
        expect(snap_row).to_be_visible(timeout=5000)
        assert "attention_no_listener" in state.client_hellos[-1]["capabilities"]
        expect(snap_row).to_contain_text("no listener for worker: message m-snap-1 from alice")
        unknown_row = page.locator('[data-coverage-id="att_unknown_1"]')
        expect(unknown_row).to_be_visible(timeout=5000)
        expect(unknown_row).to_contain_text("unsupported (future_attention_kind)")

        assert state.last_att_sub is not None
        conn, sub = state.last_att_sub
        ws_send_text(conn, json.dumps({
            "v": 1, "type": "event", "sub": sub, "seq": 1, "cursor": "att_c2",
            "at": 1795000000200,
            "delta": {
                "kind": "attention_upserted",
                "item": {
                    "id": "att_nl_delta",
                    "kind": "no_listener",
                    "node": "laptop-a",
                    "since": 1795000000200,
                    "detail": {
                        "delivery": "delayed",
                        "label": "reviewer",
                        "message_id": "m-delta-2",
                        "sender": "bob",
                    },
                },
            },
        }))
        delta_row = page.locator('[data-attention-id="att_nl_delta"]')
        expect(delta_row).to_be_visible(timeout=5000)
        expect(delta_row).to_contain_text("no listener for reviewer: message m-delta-2 from bob")

        ws_send_text(conn, json.dumps({
            "v": 1, "type": "event", "sub": sub, "seq": 2, "cursor": "att_c3",
            "at": 1795000000300,
            "delta": {
                "kind": "attention_cleared",
                "id": "att_nl_snap",
                "cleared_at": 1795000000300,
            },
        }))
        expect(snap_row).to_have_count(0, timeout=5000)
        expect(delta_row).to_be_visible(timeout=5000)
    finally:
        ctx.close()
    print("VR-6b no_listener snapshot+delta browser gate PASS")


def check_exact_navigation(browser, origin, state):
    state.scenario = "auth_ssr_fixture"
    state.exact_navigation = True
    state.grant_executor = True
    session = {
        "session_id": "nav-work", "generation": 1, "team_id": "first-generation",
        "harness": "codex", "repo_identity": "repo", "base_revision": "a" * 40,
        "state": "working", "ready": True, "address": "agent@laptop-a", "observed_at": 1795000000000,
        "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0,
                      "stall": {"reason": "provider_refusal", "last_activity": 1795000000}},
    }
    state.executor_view = {
        "node": "laptop-a", "delivery": "live", "observed_at": 1795000000000,
        "available": {"state": "ok"}, "truncated": False, "sessions": [session], "templates": [],
    }
    owner = browser.new_context()
    page = owner.new_page()
    start = len(state.client_frames)
    connection = len(state.ws_conns)
    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
    state.wait_for_ws_conns(connection + 1)
    expect(page.get_by_role("tree").locator("[aria-level='2']")).to_have_count(30)
    page.get_by_role("button", name="Channel", exact=True).click()
    ws = state.ws_conns[connection]
    event = {"sequence": 10, "observed_at": 1795000000, "persisted_at": 1795000000,
             "kind": "message_recorded", "from": "agent@laptop-a", "to": "agent@desktop-b",
             "message_id": "nav-message", "available": "not_recorded"}
    ws_send_text(ws, json.dumps({
        "v": 1, "type": "event", "sub": "fleet", "seq": 10, "cursor": "nav-exchange",
        "at": 1795000000000, "delta": {"kind": "exchange", "node": "laptop-a", "event": event},
    }))
    row = page.locator("[data-channel-message='nav-message']")
    for node in ("laptop-a", "desktop-b"):
        participant = row.get_by_role("button", name=f"Shared label (agent@{node})", exact=True)
        participant.focus()
        page.keyboard.press("Enter")
        expect(page.locator("[data-session-panel='endpoint']")).to_contain_text(f"agent@{node}")
        expect(participant).to_be_focused()
    updated = dict(event, sequence=11, kind="arrival", observed_at=1795000001)
    ws_send_text(ws, json.dumps({
        "v": 1, "type": "event", "sub": "fleet", "seq": 11, "cursor": "nav-arrival",
        "at": 1795000001000, "delta": {"kind": "exchange", "node": "desktop-b", "event": updated},
    }))
    expect(row).to_contain_text("desktop-b:arrival")
    expect(participant).to_be_focused()
    expect(page.locator("[data-session-source='live']")).to_contain_text("No executor execution")
    expect(page.get_by_role("button", name="Watch live")).to_have_count(0)
    # A tab switch keeps the selected session. Requests polls the fixed set of executor slots.
    page.get_by_role("button", name="Requests", exact=True).click()
    expect(page.locator("[data-session-panel='endpoint']")).to_contain_text("agent@desktop-b")
    stall = page.locator("[data-executor-stall='laptop-a:nav-work:1']")
    stall.get_by_role("button", name="Session detail").click()
    panel = page.locator("[data-session-panel='executor']")
    expect(panel).to_contain_text("nav-work#1")
    sub = next(frame["sub"] for frame in state.client_frames[start:]
               if frame.get("scope") == {"kind": "executor", "node": "laptop-a"})
    replacement = {**state.executor_view, "sessions": [{**session, "generation": 2, "team_id": "NEW-GENERATION"}]}
    ws_send_text(ws, json.dumps({
        "v": 1, "type": "event", "sub": sub, "seq": 1, "cursor": "nav-replacement",
        "at": 1795000001000, "delta": {"kind": "executor_changed", **replacement},
    }))
    expect(panel.get_by_role("heading", name="Session unavailable")).to_be_visible()
    expect(panel).not_to_contain_text("NEW-GENERATION")
    active = set()
    for frame in state.client_frames[start:]:
        if frame.get("type") == "subscribe":
            active.add(frame["sub"])
            assert len(active) <= 16, frame
        elif frame.get("type") == "unsubscribe":
            active.discard(frame["sub"])
    assert len(active) == 16, active
    owner.close()

    state.scenario = "requests_viewer"
    viewer = browser.new_context()
    page = viewer.new_page()
    start = len(state.client_frames)
    page.goto(f"{origin}/#live/laptop-a/nav-work/2", wait_until="domcontentloaded")
    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
    page.get_by_role("button", name="Requests", exact=True).click()
    page.locator("[data-request-id='nav_request']").get_by_role("button", name="Session detail").click()
    expect(page.locator("[data-session-panel='endpoint']")).to_contain_text("agent@desktop-b")
    expect(page.locator("[data-session-panel='executor'], [data-executor-stall]")).to_have_count(0)
    assert not [frame for frame in state.client_frames[start:]
                if frame.get("scope", {}).get("kind") in {"executor", "live_view"}]
    viewer.close()
    state.scenario = "normal"
    state.exact_navigation = False
    state.grant_executor = False
    state.executor_view = None
    print("Exact session navigation, replacement fence, keyboard focus and subscription cap PASS")


def check_control_states(browser, origin, state):
    state.scenario = "auth_ssr_fixture"
    state.grant_commands = state.grant_executor = True
    state.executor_only_node = "laptop-a"
    state.executor_view = {
        "node": "laptop-a", "delivery": "delayed", "observed_at": 1795000000000,
        "available": {"state": "ok"}, "truncated": False, "commands": ["dispatch", "stop"],
        "sessions": [{
            "session_id": "control-fixture", "generation": 1, "team_id": "fixture", "harness": "codex",
            "repo_identity": "repo", "base_revision": "a" * 40, "state": "awaiting_approval",
            "attention": {"state": "awaiting_approval", "stop_reason": None, "not_supported": [],
                          "refused_permissions": 0,
                          "stall": {"reason": "awaiting_approval", "last_activity": 1795000000}},
            "ready": True, "address": "svc:control@laptop-a", "observed_at": 1795000000000,
        }],
        "templates": [{
            "team_id": "fixture", "harness": "codex", "model": {"provider": "fixture", "name": "model"},
            "repo_identity": "repo", "base_revision": "a" * 40, "profile_mode": "manual",
        }],
    }
    state.executor_view["sessions"].append({
        **state.executor_view["sessions"][0], "session_id": "refusal-fixture", "state": "background",
        "attention": {"state": "turn_ended", "stop_reason": "refusal", "not_supported": [],
                      "refused_permissions": 0,
                      "stall": {"reason": "provider_refusal", "last_activity": 1795000000,
                                "notice_registration_refused": True, "notice_exhausted": True}},
    })
    failed = []
    for case in ("roster guidance", "reuse Requests subscription", "no executor stays inspectable"):
        ctx = browser.new_context()
        try:
            page = ctx.new_page()
            frame_start = len(state.client_frames)
            page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
            page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
            if case == "roster guidance":
                assert page.get_by_text("Disabled: inspect-only rollout").count() == 0
                page.locator("[data-node='laptop-a']").get_by_role("button", name="Node detail").click()
                expect(page.locator("[data-detail-node='laptop-a']")).to_contain_text("not executor-managed")
            elif case == "reuse Requests subscription":
                page.get_by_role("button", name="Requests", exact=True).click()
                request = page.locator("[data-executor-request='laptop-a:control-fixture:1']")
                request.wait_for(timeout=5000)
                expect(request).to_contain_text("last activity")
                stall = page.locator("[data-executor-stall='laptop-a:refusal-fixture:1']")
                expect(stall).to_contain_text("provider refusal")
                expect(stall).to_contain_text("last activity")
                expect(page.get_by_text("lead notice registration refused")).to_be_visible()
                expect(page.get_by_text("lead notice retries exhausted")).to_be_visible()
                frames = lambda: [f for f in state.client_frames[frame_start:] if
                                  f.get("scope") == {"kind": "executor", "node": "laptop-a"}]
                original = frames()[0]["sub"]
                request.get_by_role("button", name="Node detail").click()
                expect(page.get_by_role("form", name="Prepare launch")).to_be_visible()
                expect(page.get_by_role("button", name="Stop control-fixture generation 1")).to_be_visible()
                assert [f["sub"] for f in frames()] == [original], "Requests executor subscription was replaced"
            else:
                page.locator("[data-node='laptop-stale']").get_by_role("button", name="Node detail").click()
                detail = page.locator("[data-detail-node='laptop-stale']")
                expect(detail).to_contain_text("No executor on this node", timeout=3000)
                expect(detail.get_by_role("form", name="Prepare launch")).to_have_count(0)
            print(f"MC control states: {case} PASS")
        except Exception as exc:
            print(f"MC control states: {case} FAIL: {exc}")
            failed.append(case)
        finally:
            ctx.close()
    state.grant_commands = state.grant_executor = False
    state.executor_only_node = None
    assert not failed, failed


def check_pane_watch(browser, state, origin, *, allowed=True):
    frame_start = len(state.client_frames)
    with browser.new_context() as context:
        page = context.new_page()
        page.clock.install()
        requests = []
        page.on("request", lambda request: requests.append(request.url))
        page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
        page.locator("a[href='/login']").click()
        tree = page.get_by_role("tree", name="Fleet")
        node = tree.locator("[aria-level='2'][aria-label^='laptop-a,']")
        node.focus()
        page.keyboard.press("ArrowRight")
        watch = page.get_by_role("button", name="Watch pane")
        leaf = lambda generation: tree.locator(
            f"""[data-tree-key='["executor","laptop-a","s-6",{generation}]']"""
        )
        leaf(1).click()
        expect(leaf(1)).to_have_attribute("aria-selected", "true")
        pane_source = page.locator("[data-session-source='pane']")
        if not allowed:
            expect(pane_source).to_contain_text("Pane access is not advertised for this node.")
            expect(watch).to_have_count(0)
            assert not any(msg["type"] == "pane_view" for msg in state.client_frames[frame_start:])
            print("R5_UNADVERTISED_NODE PASS")
            return
        expect(pane_source).to_contain_text("Read-only view of the selected tmux pane.")
        expect(watch, "R5_REMOTE_HELLO: advertised node offers pane viewing").to_be_visible()
        page.evaluate("""() => {
            navigator.clipboard.writeText = () => { window.__paneClipboard = true; };
            window.__setPaneVisibility = (visibilityState) => {
                Object.defineProperty(document, "visibilityState", {configurable: true, value: visibilityState});
                document.dispatchEvent(new Event("visibilitychange"));
            };
        }""")
        pane = page.locator(".mc-pane")
        close = page.get_by_role("button", name="Close pane")
        frames = lambda: [msg for msg in state.client_frames[frame_start:] if msg["type"] == "pane_view"]
        conn = state.ws_conns[-1]

        def sent(count, generation):
            deadline = time.monotonic() + 5
            while len(frames()) < count:
                assert time.monotonic() < deadline, f"Pane request {count} missing"
                time.sleep(0.01)
            msg = frames()[-1]
            assert msg == {
                "v": 1, "type": "pane_view", "id": msg["id"], "node": "laptop-a",
                "session_id": "s-6", "generation": generation,
            }
            return msg

        def reply(request, text, **overrides):
            response = dict(
                v=1, type="pane_view", re=request["id"], node=request["node"],
                session_id=request["session_id"], generation=request["generation"],
                text=text, truncated=False,
            )
            ws_send_text(conn, json.dumps(dict(response, **overrides)))

        assert not frames()
        watch.click()
        expect(
            page.get_by_text("Refreshes about every 5 seconds while open."),
            "R5_CADENCE_TEXT: open pane explains its refresh cadence",
        ).to_be_visible()
        first = sent(1, 1)
        reply(first, "Wrong correlation", re=first["id"] + 1000)
        expect(page.get_by_text("Loading pane…")).to_be_visible()
        canary = (
            '<img src="/pane-leak" onerror="window.__paneImage = true">'
            '<a href="/pane-leak">literal link</a>\n'
            '\x1b]8;;/pane-leak\x1b\\link\x1b]8;;\x07'
            '\x1b]52;c;Y2FuYXJ5\x07\x1bPdevice\x1b\\\x1b[broken é🦊'
        )
        reply(first, canary, truncated=True)
        expect(page.get_by_text("Pane snapshot truncated.")).to_be_visible()
        assert pane.text_content() == canary
        assert pane.locator("*").count() == 0
        assert "monospace" in pane.evaluate("(el) => getComputedStyle(el).fontFamily")
        assert not any(url.endswith("/pane-leak") for url in requests)
        assert page.evaluate("() => [window.__paneImage, window.__paneClipboard]") == [None, None]
        assert "pane-leak" not in page.evaluate("""() => Object.entries(localStorage)
            .concat(Object.entries(sessionStorage)).flat().join()""")

        page.clock.run_for(3_500)
        assert len(frames()) == 1
        page.clock.run_for(3_000)
        second = sent(2, 1)
        reply(second, "updated")
        expect(pane).to_have_text("updated")
        page.clock.run_for(6_000)
        third = sent(3, 1)
        page.clock.run_for(6_000)
        assert len(frames()) == 3, "R5_PENDING_OVERLAP: refresh sent while a pane request was pending"
        page.evaluate("window.__setPaneVisibility('hidden')")
        expect(pane).to_have_count(0)
        reply(third, "late hidden")
        page.clock.run_for(6_000)
        assert len(frames()) == 3
        expect(pane).to_have_count(0)

        page.evaluate("window.__setPaneVisibility('visible')")
        watch.click()
        fourth = sent(4, 1)
        leaf(2).click()
        watch.click()
        assert len(frames()) == 4
        reply(fourth, "late old generation")
        fifth = sent(5, 2)
        reply(fifth, "Wrong generation", generation=1)
        expect(pane).to_have_count(0)
        page.clock.run_for(6_000)
        sixth = sent(6, 2)
        expect(pane).to_have_count(0)
        reply(sixth, "current generation")
        expect(pane).to_have_text("current generation")
        page.clock.run_for(6_000)
        seventh = sent(7, 2)
        close.click()
        expect(pane).to_have_count(0)
        reply(seventh, "late closed")
        page.clock.run_for(6_000)
        assert len(frames()) == 7
        expect(pane).to_have_count(0)

        watch.click()
        eighth = sent(8, 2)
        reply(eighth, "before consent changed")
        expect(pane).to_have_text("before consent changed")
        page.clock.run_for(6_000)
        ninth = sent(9, 2)
        ws_send_text(conn, json.dumps({
            "v": 1, "type": "error", "re": ninth["id"], "code": "not_found_or_denied", "fatal": False,
        }))
        expect(page.get_by_text("Pane unavailable.")).to_be_visible()
        expect(pane).to_have_count(0)
        page.clock.run_for(6_000)
        assert len(frames()) == 9
        close.click()
        watch.click()
        tenth = sent(10, 2)
        reply(tenth, "before disconnect")
        expect(pane).to_have_text("before disconnect")
        ws_send_close(conn, 4403)
        expect(pane).to_have_count(0)
    print("Watch pane requires explicit open and keeps exact-generation snapshots inert and transient PASS")


def check_harness_transcript(browser, state, origin, harness, *, enabled=True, tail=False):
    state.harness_transcript = True
    state.harness_tail = tail
    state.transcript_harness = harness
    state.grant_harness_transcript = enabled
    frame_start = len(state.client_frames)
    session = "33333333-3333-4333-8333-333333333333"
    cursor = "a" * 32
    canary = '<img src="/u6-network-canary" onerror="window.__u6=1">\n\x1b[31mfixture'
    try:
        with browser.new_context() as context:
            page = context.new_page()
            requests = []
            page.on("request", lambda request: requests.append(request.url))
            page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
            page.locator("a[href='/login']").click()
            tree = page.get_by_role("tree", name="Fleet")
            node = tree.locator("[aria-level='2'][aria-label^='laptop-a,']")
            node.focus()
            page.keyboard.press("ArrowRight")
            tree.locator("[aria-level='2'][aria-label^='laptop-a,']").locator(
                "[aria-level='3'][aria-label*='Harness transcript fixture']"
            ).click()
            section = page.locator("[data-harness-transcript]")
            toggle = section.get_by_role("button", name="Open transcript")
            frames = lambda: [msg for msg in state.client_frames[frame_start:]
                              if msg.get("type") == "harness_transcript"]

            def sent(count):
                deadline = time.monotonic() + 5
                while len(frames()) < count:
                    assert time.monotonic() < deadline, "missing harness transcript request"
                    time.sleep(0.01)
                msg = frames()[-1]
                assert set(msg.keys()) <= {"v", "type", "id", "node", "session", "cursor", "tail_v1"}, (
                    f"unexpected keys in harness_transcript: {msg!r}"
                )
                assert msg["session"] == session and msg["node"] == "laptop-a"
                return msg

            def send(request, text, next_cursor=None):
                data = {
                    "events": [
                        {"kind": "message", "role": "user", "content": {"text": text, "truncated": True}},
                        {"kind": "tool_call", "name": "fixture_tool", "arguments": {"text": "fixture argument", "truncated": False}},
                    ],
                    "ignored_records": 1, "oversized_records": 0, "malformed_records": 0,
                    "incomplete_tail": False, "earlier_window_omitted": True,
                }
                if tail:
                    assert request.get("tail_v1") is True
                    data["newest_first"] = True
                    if next_cursor:
                        data["events"] *= 20
                if next_cursor:
                    data["next_cursor"] = next_cursor
                ws_send_text(state.ws_conns[-1], json.dumps({
                    "v": 1, "type": "harness_transcript", "re": request["id"],
                    "node": request["node"], "session": request["session"], "page": data,
                }))

            source = page.locator("[data-session-source='transcript']")
            assert not frames()
            if not enabled:
                expect(source).to_contain_text("Transcript access is not advertised for this connection.")
                expect(toggle).to_have_count(0)
                assert not frames()
                print("Transcript capability opt-out produces no fetch PASS")
                return
            expect(source).to_contain_text("Recorded transcript. Each page is requested from its node.")
            expect(toggle).to_be_visible()
            toggle.click()
            first = sent(1)
            assert "cursor" not in first
            send(first, canary, cursor)
            body = section.locator(".mc-transcript-box")
            if tail:
                anchor = body.locator('[data-harness-row="-40"]')
                expect(anchor).to_be_attached()
                assert body.evaluate("(el) => el.scrollHeight - el.clientHeight - el.scrollTop") <= 1
                old = body.evaluate("""el => {
                    el.scrollTop = 12;
                    return el.querySelector('[data-harness-row="-40"]').getBoundingClientRect().top;
                }""")
                second = sent(2)
                assert second["cursor"] == cursor
                ws_send_text(state.ws_conns[-1], json.dumps({
                    "v": 1, "type": "error", "re": second["id"], "code": "unavailable", "fatal": False,
                }))
                expect(section.get_by_role("button", name="Try again")).to_be_attached()
                expect(body.locator("[data-harness-row]")).to_have_count(40)
                assert abs(anchor.evaluate("(el) => el.getBoundingClientRect().top") - old) <= 1
                body.evaluate("(el) => el.querySelector('[data-harness-retry]').click()")
                retried = sent(3)
                assert retried["cursor"] == cursor
                send(retried, "older synthetic row")
                expect(body.locator("[data-harness-row]").first).to_contain_text("older synthetic row")
                expect(body.locator("[data-harness-row]")).to_have_count(42)
                now = anchor.evaluate("(el) => el.getBoundingClientRect().top")
                assert abs(now - old) <= 1, (old, now)
                print("Roster transcript pins the anchor while prepending PASS")
                return
            expect(body).to_contain_text("This node pages oldest-first.")
            expect(body.get_by_text("1 records omitted.")).to_be_visible()
            assert body.locator("pre").first.text_content() == canary
            assert body.locator("img").count() == 0
            assert not body.locator("details").evaluate("(details) => details.open")
            assert page.evaluate("() => window.__u6") is None
            assert not any(url.endswith("/u6-network-canary") for url in requests)
            assert "u6-network-canary" not in page.evaluate(
                "() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])"
            )
            section.get_by_role("button", name="Load more").click()
            second = sent(2)
            assert second["cursor"] == cursor
            section.get_by_role("button", name="Close transcript").click()
            send(second, "stale-page-canary")
            expect(toggle).to_be_visible()
            expect(section.get_by_text("stale-page-canary")).to_have_count(0)

            toggle.click()
            denied = sent(3)
            ws_send_text(state.ws_conns[-1], json.dumps({
                "v": 1, "type": "error", "re": denied["id"], "code": "not_found_or_denied", "fatal": False,
            }))
            expect(source).to_contain_text("Transcript unavailable.")
            expect(body).to_have_count(0)
            section.get_by_role("button", name="Close transcript").click()
            toggle.click()
            selected = sent(4)
            tree.locator("[aria-level='2'][aria-label^='laptop-stale,']").click()
            expect(section).to_have_count(0)
            send(selected, "late-selection-canary")
            tree.locator("[aria-level='2'][aria-label^='laptop-a,']").locator(
                "[aria-level='3'][aria-label*='Harness transcript fixture']"
            ).click()
            expect(toggle).to_be_visible()
            expect(page.get_by_text("late-selection-canary")).to_have_count(0)

            toggle.click()
            current = sent(5)
            send(current, "before-revoke")
            expect(body).to_contain_text("before-revoke")
            ws_send_close(state.ws_conns[-1], 4403)
            expect(body).to_have_count(0)
            print(f"U6 {harness} transcript source status, paging, selection and revocation PASS")
    finally:
        state.harness_transcript = False
        state.harness_tail = False
        state.transcript_harness = "claude"
        state.grant_harness_transcript = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", required=True)
    parser.add_argument("--assets-dir", type=Path, required=True)
    args = parser.parse_args()

    js_files = [p.name for p in args.assets_dir.iterdir() if p.name.endswith(".js")]
    css_files = [p.name for p in args.assets_dir.iterdir() if p.name.endswith(".css")]
    assert len(js_files) == 1 and len(css_files) == 1
    js_name, css_name = js_files[0], css_files[0]

    state = FixtureState(args.assets_dir, js_name, css_name)
    app_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    idp_srv = http.server.ThreadingHTTPServer(("localhost", 0), make_idp_handler(state))
    state.app_origin = f"http://127.0.0.1:{app_srv.server_port}"
    state.idp_origin = f"http://localhost:{idp_srv.server_port}"
    threading.Thread(target=app_srv.serve_forever, daemon=True).start()
    threading.Thread(target=idp_srv.serve_forever, daemon=True).start()
    origin = state.app_origin

    sub_allowlist = {
        f"{origin}/",
        f"{origin}/assets/{js_name}",
        f"{origin}/assets/{css_name}",
        f"{origin}/favicon.ico",
        f"{origin}/v1/mission-control/session",
        f"{origin}/v1/mission-control/snapshot/attention",
    }
    ws_allowlist = {f"ws://127.0.0.1:{app_srv.server_port}/v1/mission-control/session"}

    try:
      with tempfile.TemporaryDirectory(prefix="mc-browser-diag-") as diag_tmp:
        diag_dir = Path(diag_tmp)
        stderr_log = diag_dir / "chromium-stderr.log"
        exit_log = diag_dir / "chromium-exit.log"
        wrapper = diag_dir / "chromium-wrap.sh"
        wrapper.write_text(
            f"#!/bin/sh\n"
            f"\"{args.chromium}\" \"$@\" 2>\"{stderr_log}\"\n"
            f"rc=$?\n"
            f"echo \"chromium exit=$rc\" > \"{exit_log}\"\n"
            f"exit $rc\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        launch_env = os.environ.copy()
        launch_env.setdefault("XDG_CONFIG_HOME", str(diag_dir / "xdg-config"))
        launch_env.setdefault("XDG_CACHE_HOME", str(diag_dir / "xdg-cache"))
        Path(launch_env["XDG_CONFIG_HOME"]).mkdir(parents=True, exist_ok=True)
        Path(launch_env["XDG_CACHE_HOME"]).mkdir(parents=True, exist_ok=True)
        lifecycle_events = []

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    executable_path=str(wrapper),
                    env=launch_env,
                    args=[
                        "--no-sandbox",
                        "--no-zygote",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                    ],
                )
                browser.on("disconnected", lambda: lifecycle_events.append("browser:disconnected"))
                try:
                    # WR-1 positive controls
                    check_positive_controls(browser, origin)

                    check_control_states(browser, origin, state)
                    check_requests(browser, origin, state)
                    check_no_listener_snapshot_and_delta(browser, origin, state)
                    check_exact_navigation(browser, origin, state)

                    # WR-1, WR-2, WR-6, WR-7 under bypass_csp=False and True
                    state.scenario = "auth_ssr_fixture"
                    for bypass in (False, True):
                        ctx = browser.new_context(bypass_csp=bypass)
                        try:
                            page = ctx.new_page()
                            page.on("crash", lambda: lifecycle_events.append(f"page:crash(bypass={bypass})"))
                            reqs, ws_urls, page_errors = [], [], []
                            page.on("request", lambda r: reqs.append(r.url))
                            page.on("websocket", lambda w: ws_urls.append(w.url))
                            page.on("pageerror", lambda e: page_errors.append(str(e)))
                            resp = page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                            assert resp.status == 200
                            assert resp.headers.get("content-security-policy") == CANONICAL_CSP
                            page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                            assert page.evaluate("window.__pwn === undefined")
                            assert page.locator("iframe, object, embed, img").count() == 0
                            assert not page_errors
                            for u in reqs:
                                assert u in sub_allowlist, f"off-allowlist request: {u}"
                            for u in ws_urls:
                                assert u in ws_allowlist, f"off-allowlist ws: {u}"
                            hello = state.client_hellos[-1]
                            assert hello["capabilities"] == ["observe", "activity", "executor", "commands", "decision_decider_v1", "send", "transcript", "harness_transcript", "harness_transcript_tail", "endpoint_transcript_page", "endpoint_session_metadata", "endpoint_custom_title", "label_manage_v2", "message_body", "text_batch", "body_capture_reasons", "recipient_body", "read_continuity", "live_view", "pane_view", "attention_no_listener", "attention_tools_denied"]
                            assert hello["require"] == ["observe"]
                            rows = page.locator("[data-node='laptop-a'] tbody tr")
                            assert rows.nth(0).get_attribute("data-endpoint") == "b-input@laptop-a"
                            assert rows.nth(1).get_attribute("data-endpoint") == "a-perm@laptop-a"
                            assert rows.nth(2).get_attribute("data-endpoint") == "z-idle@laptop-a"
                            # node_unreachable arrives on the separate attention subscription, so it can
                            # land after the fleet snapshot that drew the badge: wait for it.
                            expect(page.locator("[data-node='laptop-stale'] .mc-status-unreachable")).to_have_count(1, timeout=5000)
                            assert page.locator("[data-node='old-retained'] button", has_text="Node detail").count() == 0
                            # WR-6: history_hidden immediate deletion + detail teardown
                            page.locator("[data-node='laptop-a'] button", has_text="Node detail").click()
                            page.wait_for_selector("[data-detail-node='laptop-a']", timeout=5000)
                            detail = page.locator("[data-detail-node='laptop-a']")
                            expect(detail.get_by_role("button", name="Manage", exact=True)).to_have_count(0)
                            expect(detail).to_contain_text("No executor on this node")
                            ws_send_text(
                                state.ws_conns[-1],
                                json.dumps({"v": 1, "type": "event", "sub": "fleet", "seq": 100, "cursor": "c_mask", "at": 1795000002000,
                                            "delta": {"kind": "node_status", "node": "laptop-a", "status": "healthy", "delivery": "delayed", "history_hidden": True}}),
                            )
                            page.wait_for_timeout(150)
                            assert page.locator("[data-detail-node='laptop-a']").count() == 0, "detail panel not torn down on mask"
                            assert page.locator("[data-node='laptop-a'] tbody tr").count() == 0, "masked rows not deleted"
                        finally:
                            ctx.close()

                    # WR-4(a) No-JS SSR + WR-4(b) multipart atomic commit
                    ctx = browser.new_context(java_script_enabled=False)
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    assert page.locator("[data-ssr-node='sentinel-node']").count() == 1
                    ctx.close()

                    state.scenario = "multipart"
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_timeout(200)
                    assert page.locator("[data-ssr-node='sentinel-node']").count() == 1, "partial part:0 overwrote SSR"
                    assert page.locator("[data-connection-badge='Unknown']").count() == 1
                    ctx.close()

                    # WR-5(a): empty, all-loading, all-loading-delayed
                    for scen, expected_badge in [("empty", "Unknown"), ("all-loading", "Unknown"), ("all-loading-delayed", "Delayed")]:
                        state.scenario = scen
                        ctx = browser.new_context()
                        page = ctx.new_page()
                        page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                        if scen == "empty":
                            page.wait_for_selector(".mc-empty", state="attached", timeout=5000)
                            expect(page.locator(f"[data-connection-badge='{expected_badge}']")).to_have_count(1, timeout=5000)
                        else:
                            page.wait_for_selector("[data-node='load-1']", timeout=5000)
                            expect(page.locator(f"[data-connection-badge='{expected_badge}']")).to_have_count(1, timeout=5000)
                            expect(page.locator(".mc-banner")).to_contain_text("coverage: empty", timeout=5000)
                        ctx.close()

                    # WR-5(b),(c),(d),(e),(g): fake clock, 1006 resume+stale, 4401, 4403, 4409, and 302/401/403/503 probes
                    state.scenario = "auth_ssr_fixture"
                    state.ws_upgrade_status = 101
                    state.probe_status = 200
                    state.ws_attempts = 0
                    state.client_frames.clear()
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.clock.install()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)

                    # WR-5(b): resume after a transport drop and again after a missing heartbeat.
                    state.client_frames.clear()
                    conns_before = len(state.ws_conns)
                    state.ws_conns[-1].shutdown(socket.SHUT_RDWR)
                    state.ws_conns[-1].close()
                    page.wait_for_selector("[data-connection-badge='Reconnecting']", timeout=5000)
                    page.clock.run_for(2500)
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    assert len(state.ws_conns) == conns_before + 1
                    fleet_resumes = [f for f in state.client_frames if f.get("type") == "subscribe" and f.get("sub") == "fleet"]
                    assert fleet_resumes and fleet_resumes[-1].get("cursor") == "fleet_c1", f"expected cursor resume, got {fleet_resumes}"
                    # A tick keeps the socket alive without refreshing the source. Silence then triggers recovery.
                    ws_send_text(state.ws_conns[-1], json.dumps({"v": 1, "type": "tick", "server_at": 1795000030000}))
                    page.clock.run_for(15000)
                    node_hdr = page.locator("[data-node='laptop-a'] .mc-node-header").text_content() or ""
                    assert "source 0s ago" not in node_hdr, f"tick reset source age: {node_hdr}"
                    page.clock.run_for(16000)
                    page.wait_for_selector("[data-connection-badge='Unknown']", timeout=5000)
                    state.client_frames.clear()
                    conns_before = len(state.ws_conns)
                    page.clock.run_for(17500)
                    state.wait_for_ws_conns(conns_before + 1)
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    fleet_resumes = [f for f in state.client_frames if f.get("type") == "subscribe" and f.get("sub") == "fleet"]
                    assert fleet_resumes[-1].get("cursor") == "fleet_c1", fleet_resumes

                    # Refresh live state before 4401/4403/4409
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({"v": 1, "type": "event", "sub": "fleet", "seq": 2, "cursor": "c_live", "at": 1795000062000,
                                    "delta": {"kind": "node_status", "node": "laptop-a", "status": "healthy", "delivery": "delayed", "history_hidden": False}}),
                    )
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)

                    # WR-5(c): two rapid lease rotations each re-admit via backoff and resume the cursor.
                    for _ in range(2):
                        state.client_frames.clear()
                        conns_before = len(state.ws_conns)
                        ws_send_close(state.ws_conns[-1], 4401, "lease_expired")
                        page.clock.run_for(1200)
                        state.wait_for_ws_conns(conns_before + 1)
                        page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                        assert len(state.ws_conns) == conns_before + 1
                        fleet_4401 = [f for f in state.client_frames if f.get("type") == "subscribe" and f.get("sub") == "fleet"]
                        assert fleet_4401 and fleet_4401[-1].get("cursor") == "c_live", f"4401 must resume cursor, got {fleet_4401}"

                    # WR-5(d): 4403 -> state cleared, one re-admit (no cursor), then refused re-admit stops at re-authenticate
                    state.client_frames.clear()
                    conns_before = len(state.ws_conns)
                    ws_send_close(state.ws_conns[-1], 4403, "policy changed")
                    state.wait_for_ws_conns(conns_before + 1)
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    assert len(state.ws_conns) == conns_before + 1
                    subs_4403 = [f for f in state.client_frames if f.get("type") == "subscribe"]
                    assert len(subs_4403) >= 2 and all("cursor" not in f for f in subs_4403), f"4403 must clear all cursors, got {subs_4403}"

                    # A refused re-admission probe stops after a failed WebSocket upgrade.
                    state.ws_upgrade_status = 403
                    state.probe_status = 403
                    attempts_before = state.ws_attempts
                    ws_send_close(state.ws_conns[-1], 4403, "policy revoked")
                    page.wait_for_selector("a[href='/login']", timeout=5000)
                    page.clock.run_for(5000)
                    assert page.locator("[data-node='laptop-a']").count() == 0
                    assert state.ws_attempts == attempts_before + 1
                    ctx.close()
                    state.ws_upgrade_status = 101
                    state.probe_status = 200

                    # WR-5(e): 4409 -> client incompatible, 0 retries
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.clock.install()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    prev_attempts = state.ws_attempts
                    ws_send_close(state.ws_conns[-1], 4409, "version mismatch")
                    page.wait_for_selector(".mc-error", state="attached", timeout=5000)
                    page.clock.run_for(5000)
                    assert "client incompatible" in (page.locator(".mc-banner").text_content() or "")
                    assert state.ws_attempts == prev_attempts
                    ctx.close()

                    # WR-5(f): 4400 malformed frame after admission -> reload required, 0 retries, context kept
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.clock.install()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    prev_attempts = state.ws_attempts
                    ws_send_text(state.ws_conns[-1], "{not-json")
                    page.wait_for_selector("[data-reload-required='true']", timeout=5000)
                    page.clock.run_for(5000)
                    assert "Reload required" in (page.locator(".mc-banner").text_content() or "")
                    assert page.locator("[data-node='laptop-a']").count() >= 1
                    assert state.ws_attempts == prev_attempts
                    ctx.close()

                    # WR-5(c2): non-lease 4401 (invalid credentials) -> terminal sign-in state, 0 retries
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.clock.install()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    prev_attempts = state.ws_attempts
                    ws_send_close(state.ws_conns[-1], 4401, "invalid credentials")
                    page.wait_for_selector("[data-signed-out='true']", timeout=5000)
                    page.clock.run_for(5000)
                    assert state.ws_attempts == prev_attempts
                    ctx.close()

                    # WR-5(g): 302, 401, 403 probes stop & clear sentinel; 503 probe resumes backoff
                    for probe_code in (302, 401, 403):
                        state.ws_upgrade_status = probe_code
                        state.probe_status = probe_code
                        state.probe_count = 0
                        state.ws_attempts = 0
                        ctx = browser.new_context()
                        page = ctx.new_page()
                        page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                        page.wait_for_selector("a[href='/login']", timeout=5000)
                        assert state.probe_count == 1, f"probe {probe_code} count={state.probe_count}"
                        assert state.ws_attempts == 1
                        assert page.locator("[data-ssr-node='sentinel-node']").count() == 0
                        ctx.close()

                    state.ws_upgrade_status = 503
                    state.probe_status = 503
                    state.probe_count = 0
                    state.ws_attempts = 0
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.clock.install()
                    page.add_init_script("""(() => {
                        const realFetch = window.fetch.bind(window);
                        let probes = 0;
                        window.probeAttempts = 0;
                        Math.random = () => 0.99;
                        window.fetch = async (...args) => {
                            if (args[0] !== "/v1/mission-control/snapshot/attention") return realFetch(...args);
                            // Force the upgrade and completed-probe counts to diverge.
                            if (++window.probeAttempts === 2) throw new TypeError("fixture network loss");
                            const response = await realFetch(...args);
                            if (++probes === 10) {
                                await new Promise(resolve => { window.releaseProbe = resolve; });
                            }
                            return response;
                        };
                    })()""")

                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-connection-badge='Reconnecting']", timeout=5000)
                    # Only a completed fetch can install the late-response barrier.
                    for _ in range(40):
                        page.clock.run_for(31000)
                        if page.evaluate("() => typeof window.releaseProbe === 'function'"):
                            break
                        page.wait_for_timeout(100)
                    else:
                        raise AssertionError(f"no held tenth response after {state.ws_attempts} upgrades and {state.probe_count} probes")
                    assert state.ws_attempts >= 11 and state.probe_count >= 10
                    state.ws_upgrade_status = 101
                    state.probe_status = 200
                    # Deliver the held 503 after the original recovery clock advance.
                    page.clock.run_for(31000)
                    page.evaluate("() => { window.releaseProbe(); }")
                    node = page.locator("[data-node='laptop-a']")
                    for _ in range(35):
                        if node.is_visible():
                            break
                        page.clock.run_for(1000)
                    expect(node).to_be_visible(timeout=5000)
                    ctx.close()
                    state.ws_upgrade_status = 101
                    state.probe_status = 200

                    # WR-8a: real cross-site OIDC login/callback/logout with auto-approving IdP
                    state.scenario = "normal"
                    state.idp_auto_approve = True
                    state.login_hits = 0
                    state.records.clear()
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    assert page.locator("a[href='/login']").count() == 1
                    assert page.locator("form[action='/logout']").count() == 0
                    assert state.login_hits == 0
                    page.locator("a[href='/login']").click()
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    assert state.login_hits == 1, f"expected 1 /login hit, got {state.login_hits}"
                    assert len(state.records) == 1, f"expected 1 record, got {len(state.records)}"
                    # Logout must hold even against auto-approving IdP
                    page.locator("form[action='/logout'] button").click()
                    page.wait_for_selector("a[href='/login']", timeout=5000)
                    assert state.login_hits == 1, "logout re-triggered /login!"
                    assert len(state.records) == 1
                    assert all(r["revoked"] for r in state.records.values())
                    ctx.close()

                    # Stale sessions: a back-forward-cache restore re-bootstraps, and a revoked
                    # session ends at a Signed out state offering Sign in, never a dead Sign out.
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.locator("a[href='/login']").click()
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    persisted = "(p) => { window.__stale = 1; window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: p })); }"
                    page.evaluate(persisted, False)
                    page.wait_for_timeout(300)
                    assert page.evaluate("() => window.__stale") == 1, "a non-persisted pageshow must not reload"
                    with page.expect_navigation(timeout=5000):
                        page.evaluate(persisted, True)
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    assert page.evaluate("() => window.__stale") is None, "a bfcache restore must reload the shell"
                    for record in state.records.values():
                        record["revoked"] = True
                    state.ws_upgrade_status = 401
                    state.probe_status = 401
                    ws_send_close(state.ws_conns[-1], 4401, "session revoked")
                    page.wait_for_selector("[data-signed-out='true']", timeout=5000)
                    banner = page.locator(".mc-banner").text_content() or ""
                    assert "Signed out" in banner, banner
                    assert "request refused" not in (page.locator("body").text_content() or "")
                    sign_in = page.locator(".mc-banner a[href='/login']")
                    assert sign_in.count() == 1 and sign_in.text_content() == "Sign in"
                    assert not page.locator("form[action='/logout']").is_visible(), "a dead session must not offer Sign out"
                    state.ws_upgrade_status = 101
                    state.probe_status = 200
                    sign_in.click()
                    page.wait_for_selector("[data-connection-badge='Delayed']", timeout=5000)
                    assert page.locator("form[action='/logout']").is_visible()
                    ctx.close()

                    # LC-11: Executor sessions table (6 attention states, ready+address, hostile strings, unreachable stale, refused cleared)
                    state.session_panel = True
                    state.public_override_owner = True
                    state.idp_auto_approve = True
                    state.grant_executor = True
                    base_sessions = [
                        {
                            "session_id": "s-1", "generation": 1, "team_id": "<img src=x onerror=alert(1)>",
                            "harness": "claude", "repo_identity": "<script>repo</script>", "base_revision": "a" * 40,
                            "state": "awaiting_approval",
                            "attention": {"state": "awaiting_approval", "stop_reason": None, "not_supported": ["awaiting_answer"], "refused_permissions": 0},
                            "ready": True, "address": "<b onfocus=alert(1)>svc:w@laptop-a", "observed_at": 1795000000000,
                        },
                        {
                            "session_id": "s-2", "generation": 1, "team_id": "t2",
                            "harness": "codex", "repo_identity": "repo2", "base_revision": "b" * 40,
                            "state": "working",
                            "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
                            "ready": True, "address": "svc:w2@laptop-a", "observed_at": 1795000000000,
                        },
                        {
                            "session_id": "s-3", "generation": 1, "team_id": "t3",
                            "harness": "claude", "repo_identity": "repo3", "base_revision": "c" * 40,
                            "state": "background",
                            "attention": {"state": "turn_ended", "stop_reason": "<svg onload=alert(1)>", "not_supported": [], "refused_permissions": 0},
                            "ready": False, "address": None, "observed_at": 1795000000000,
                        },
                        {
                            "session_id": "s-4", "generation": 1, "team_id": "t4",
                            "harness": "claude", "repo_identity": "repo4", "base_revision": "d" * 40,
                            "state": "stopped",
                            "attention": {"state": "context_exhausted", "stop_reason": "max_tokens", "not_supported": [], "refused_permissions": 0},
                            "ready": False, "address": None, "observed_at": 1795000000000,
                        },
                        {
                            "session_id": "s-5", "generation": 1, "team_id": "t5",
                            "harness": "claude", "repo_identity": "repo5", "base_revision": "e" * 40,
                            "state": "stopped",
                            "attention": {"state": "ended", "stop_reason": "end_turn", "not_supported": [], "refused_permissions": 0},
                            "ready": False, "address": None, "observed_at": 1795000000000,
                        },
                        {
                            "session_id": "s-6", "generation": 1, "team_id": "t6",
                            "harness": "claude", "repo_identity": "repo6", "base_revision": "f" * 40,
                            "state": "unknown",
                            "attention": {"state": "unknown", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
                            "ready": False, "address": None, "observed_at": 1795000000000,
                        },
                    ]
                    attach_command = "tmux -S '/run/user/1000/<img src=x onerror=alert(1)>' attach -t test-session"
                    base_sessions[5] = {**base_sessions[5], "state": "working", "backend": "tmux", "attach_command": attach_command}
                    state.executor_view = {
                        "node": "laptop-a", "delivery": "delayed", "observed_at": 1795000000000,
                        "available": {"state": "ok"}, "truncated": False, "sessions": base_sessions, "templates": [],
                    }
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    frame_start = len(state.client_frames)
                    page.locator("a[href='/login']").click()
                    tree = page.get_by_role("tree", name="Fleet")
                    node_item = tree.locator("[aria-level='2'][aria-label^='laptop-a,']")
                    node_item.wait_for(timeout=5000)
                    assert node_item.get_attribute("aria-expanded") == "false"
                    assert not any(frame.get("scope", {}).get("kind") == "executor"
                                   for frame in state.client_frames[frame_start:])
                    node_item.focus()
                    page.keyboard.press("ArrowRight")
                    leaf = tree.locator("[aria-level='3'][aria-label^='s-6,']")
                    leaf.wait_for(timeout=5000)
                    leaf.focus()
                    page.keyboard.press("ArrowUp")
                    page.keyboard.press("ArrowDown")
                    assert leaf.evaluate("(el) => el === document.activeElement")
                    page.keyboard.press("Enter")
                    selection = page.locator("[data-session-panel='executor']")
                    expect(selection.get_by_role("heading", name="s-6", exact=True)).to_be_visible()
                    expect(selection.get_by_role("heading", name="Attach to tmux")).to_be_visible()
                    expect(selection.locator("pre")).to_have_text(attach_command)
                    expect(selection.locator("img")).to_have_count(0)
                    page.evaluate("""() => {
                        navigator.clipboard.writeText = (text) => { window.__copiedAttach = text; return Promise.resolve(); };
                    }""")
                    selection.get_by_role("button", name="Copy attach command").click()
                    expect(selection.get_by_role("status")).to_have_text("Copied")
                    assert page.evaluate("() => window.__copiedAttach") == attach_command
                    print("tmux detail copies the exact owner command as inert text PASS")
                    expect(selection.get_by_role("button", name="Watch pane")).to_have_count(0)
                    expect(selection.get_by_role("button", name="Watch live")).to_have_count(0)
                    expect(selection.get_by_role("button", name="Approve")).to_have_count(0)
                    sub = next(frame["sub"] for frame in state.client_frames[frame_start:]
                               if frame.get("scope", {}).get("kind") == "executor")
                    node_item.focus()
                    page.keyboard.press("ArrowLeft")
                    leaf.wait_for(state="detached")
                    deadline = time.monotonic() + 5
                    while not any(frame.get("type") == "unsubscribe" and frame.get("sub") == sub
                                  for frame in state.client_frames[frame_start:]):
                        assert time.monotonic() < deadline, "collapsed node kept its executor subscription"
                        time.sleep(0.01)
                    node_item.focus()
                    page.keyboard.press("ArrowRight")
                    leaf.wait_for(timeout=5000)
                    endpoint = tree.locator("[aria-level='3'][aria-label*='</script>agent']")
                    endpoint.click()
                    panel = page.locator("[data-session-panel='endpoint']")
                    expect(panel).to_contain_text("matching-peer@remote")
                    expect(panel.locator('.mc-exchanges [data-keep^="ex:1:"]')).to_have_count(1)
                    expect(panel.locator('.mc-exchanges [data-keep^="ex:3:"]')).to_have_count(1)
                    expect(panel).not_to_contain_text("unrelated-peer@remote")
                    expect(panel).to_contain_text("javascript:alert(1)")
                    expect(panel).to_contain_text("Needs approval")
                    assert page.evaluate("() => window.__pwn") is None
                    public = panel.locator("[data-public-override]")
                    expect(public).to_contain_text("Private")
                    expect(public).to_contain_text("Node CLI")
                    for action in ("Share", "Unshare", "Backfill"):
                        expect(public.get_by_role("button", name=action, exact=True)).to_be_visible()

                    public.get_by_role("button", name="Share", exact=True).click()
                    expect(public).to_contain_text("registration-97")
                    assert not any(path == "/public-override" for path, _ in state.public_override_requests)
                    public.get_by_role("button", name="Confirm share", exact=True).click()
                    expect(public).to_contain_text("Share recorded")

                    public.get_by_role("button", name="Unshare", exact=True).click()
                    public.get_by_role("button", name="Confirm unshare", exact=True).click()
                    expect(public).to_contain_text("Unshare recorded")

                    public.get_by_role("button", name="Backfill", exact=True).click()
                    public.get_by_role("button", name="Continue to backfill confirmation").click()
                    expect(public).to_contain_text("retained messages, replies and transcript history")
                    assert len([path for path, _ in state.public_override_requests if path == "/public-override"]) == 2
                    public.get_by_role("button", name="Confirm backfill", exact=True).click()
                    expect(public).to_contain_text("Backfill may have run")
                    assert [request for path, request in state.public_override_requests if path == "/public-override"] == [
                        {"node": "laptop-a", "session_id": "claude-1", "generation": "registration-97",
                         "action": action, "activation": activation, "csrf": "tok"}
                        for action, activation in (("public", "forward"), ("private", "forward"), ("public", "backfill"))
                    ]

                    reviews = [
                        (("public", "backfill", "cli"), "The node CLI’s backfill stays in effect."),
                        (("public", "backfill", "mc"), "This replaces Mission Control’s backfill with forward sharing."),
                        (("public", "backfill", "both"), "The node CLI’s backfill stays in effect."),
                        (("private", "force_private", "cli"), "A force-private override from Node CLI keeps this generation private."),
                        (("private", "force_private", "both"), "The node CLI’s force-private override keeps this generation private."),
                        (("private", "force_private", "mc"), "This replaces Mission Control’s force-private override with forward sharing."),
                    ]
                    missing = []
                    for verdict, expected in reviews:
                        panel.get_by_role("button", name="Close session panel").click()
                        state.public_override_verdict = verdict
                        endpoint.click()
                        public.get_by_role("button", name="Share", exact=True).click()
                        expect(public.get_by_role("button", name="Confirm share")).to_be_visible()
                        if expected not in public.inner_text():
                            missing.append((verdict, public.inner_text()))
                        public.get_by_role("button", name="Cancel review").click()
                    assert not missing, f"incorrect Share reviews: {missing}"
                    assert len([path for path, _ in state.public_override_requests if path == "/public-override"]) == 3
                    print("U2M_UI Share review explains existing public overrides PASS")

                    panel.get_by_role("button", name="Close session panel").click()
                    page.locator("[data-node='laptop-a'] button:has-text('Node detail')").click()
                    page.wait_for_selector("[data-executor-sessions='laptop-a']", timeout=5000)
                    print("X2 endpoint panel scopes exchanges, context and requests PASS")
                    resumed = next(frame["sub"] for frame in reversed(state.client_frames[frame_start:])
                                   if frame.get("scope", {}).get("kind") == "executor")
                    assert resumed != sub
                    print("X1 tree expands, navigates, selects, unsubscribes and reopens PASS")
                    assert page.get_by_role("form", name="Prepare launch").count() == 0
                    assert page.get_by_role("button", name="Stop s-6 generation 1").count() == 0
                    tbl_text = page.locator("[data-executor-sessions='laptop-a']").text_content() or ""
                    for expected_lbl in [
                        "awaiting approval ▲ (review on executor approval channel)",
                        "working ▶",
                        "turn ended (unverified)",
                        "context exhausted",
                        "ended",
                        "unknown ?",
                        "connected (<b onfocus=alert(1)>svc:w@laptop-a)",
                        "<img src=x onerror=alert(1)>",
                        "<script>repo</script>",
                        "<svg onload=alert(1)>",
                        "not_supported: awaiting_answer",
                    ]:
                        assert expected_lbl in tbl_text, f"missing {expected_lbl!r} in {tbl_text!r}"
                    # Unreachable keeps stale rows
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": resumed, "seq": 1, "cursor": "ex_c2", "at": 1795000005000,
                            "delta": {
                                "kind": "executor_changed", "node": "laptop-a", "delivery": "delayed",
                                "observed_at": 1795000000000, "available": {"state": "unreachable"},
                                "truncated": False, "sessions": base_sessions, "templates": [],
                            },
                        }),
                    )
                    page.wait_for_selector("text=Executor unreachable (showing stale rows).", timeout=5000)
                    assert page.locator("[data-executor-sessions='laptop-a'] tbody tr").count() == 6
                    # Refused clears cached rows
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": resumed, "seq": 2, "cursor": "ex_c3", "at": 1795000006000,
                            "delta": {
                                "kind": "executor_changed", "node": "laptop-a", "delivery": "delayed",
                                "observed_at": 1795000006000, "available": {"state": "refused", "code": "peer_uid"},
                                "truncated": False, "sessions": [], "templates": [],
                            },
                        }),
                    )
                    page.wait_for_selector("text=Executor refused: peer_uid", timeout=5000)
                    assert page.locator("[data-executor-sessions='laptop-a']").count() == 0
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": resumed, "seq": 3, "cursor": "ex_c4", "at": 1795000007000,
                            "delta": {
                                "kind": "executor_changed", "node": "laptop-a", "delivery": "delayed",
                                "observed_at": 1795000007000, "available": {"state": "refused", "code": "malformed_frame"},
                                "truncated": False, "sessions": [], "templates": [],
                            },
                        }),
                    )
                    page.wait_for_selector("text=Executor not in owner-trust or bridge mode.", timeout=5000)
                    member_storage = ctx.storage_state()
                    ctx.close()

                    state.public_override_owner = False
                    member_ctx = browser.new_context(storage_state=member_storage)
                    member_page = member_ctx.new_page()
                    requests_before = len(state.public_override_requests)
                    member_page.goto(f"{origin}/#/fleet")
                    member_tree = member_page.get_by_role("tree")
                    member_tree.locator("[aria-level='2'][aria-label*='laptop-a']").click()
                    member_tree.locator("[aria-level='3'][aria-label*='</script>agent']").click()
                    expect(member_page.locator("[data-session-panel='endpoint']")).to_be_visible()
                    expect(member_page.locator("[data-public-override]")).to_have_count(0)
                    assert len(state.public_override_requests) == requests_before
                    member_ctx.close()
                    print("U2M_UI owner override gestures and non-owner refusal PASS")

                    state.pane_view_node = "laptop-a"
                    state.executor_view = dict(state.executor_view, sessions=[
                        *base_sessions,
                        dict(base_sessions[5], generation=2),
                    ])
                    check_pane_watch(browser, state, origin)
                    for harness in ("codex", "claude", "agy"):
                        check_harness_transcript(browser, state, origin, harness)
                    check_harness_transcript(browser, state, origin, "codex", enabled=False)
                    check_harness_transcript(browser, state, origin, "agy", tail=True)
                    state.pane_view_node = "home"
                    state.pane_view_nodes = ["laptop-a"]
                    check_pane_watch(browser, state, origin)
                    state.pane_view_nodes = ["another-remote"]
                    check_pane_watch(browser, state, origin, allowed=False)
                    state.pane_view_nodes = []
                    state.pane_view_node = None
                    state.executor_view = dict(state.executor_view, sessions=base_sessions)

                    # LC-11 + Watch live: hidden without live_view, visible & clickable for owner with live_view, hidden for viewer.
                    state.grant_live_view = False
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.locator("a[href='/login']").click()
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("[data-node='laptop-a'] button:has-text('Detail')").click()
                    page.wait_for_selector("[data-executor-sessions='laptop-a']", timeout=5000)
                    assert page.locator("[data-executor-sessions='laptop-a'] [data-watch-live]").count() == 0
                    ctx.close()

                    state.grant_live_view = True
                    state.live_rows = [{"cursor": 1, "kind": "message", "text": "watch-live-row"}]
                    state.client_frames.clear()
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.locator("a[href='/login']").click()
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("[data-node='laptop-a'] button:has-text('Detail')").click()
                    page.wait_for_selector("[data-executor-sessions='laptop-a'] [data-watch-live]", timeout=5000)
                    watch_btns = page.locator("[data-executor-sessions='laptop-a'] [data-watch-live]")
                    assert watch_btns.count() == 6
                    assert watch_btns.first.text_content() == "Watch live"
                    page.locator("[data-watch-live='s-1#1']").click()
                    expect(page.locator("[data-live-session='s-1'] .mc-live-row")).to_have_count(1, timeout=5000)
                    assert page.url.endswith("#live/laptop-a/s-1/1"), page.url
                    assert page.locator("[data-live-session='s-1'] .mc-live-text").text_content() == "watch-live-row"
                    live_subs = [f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"]
                    assert [f["scope"] for f in live_subs] == [{"kind": "live_view", "node": "laptop-a", "session_id": "s-1", "generation": 1}]
                    ctx.close()

                    # Viewer never sees Watch live even when grant_live_view is True.
                    # A viewer never loads executor rows, so wait for the executor section itself.
                    state.scenario = "requests_viewer"
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("[data-node='laptop-a'] button:has-text('Detail')").click()
                    page.wait_for_selector(".mc-executor-section", timeout=5000)
                    assert page.locator("[data-executor-sessions='laptop-a'] [data-watch-live]").count() == 0
                    assert page.get_by_role("button", name="Copy attach command").count() == 0
                    assert attach_command not in page.locator("body").text_content()
                    ctx.close()
                    # Restore the owner scenario the command gesture below starts from.
                    state.scenario = "normal"
                    state.grant_live_view = False
                    # LC-11 command gesture. The ungranted context above exposed only the table.
                    state.session_panel = False
                    state.grant_commands = True
                    state.executor_view = {
                        "node": "laptop-a", "delivery": "delayed", "observed_at": 1795000000000,
                        "available": {"state": "ok"}, "truncated": False, "commands": ["dispatch", "stop"],
                        "sessions": [
                            *base_sessions,
                            {**base_sessions[5], "session_id": "never-launched", "pre_launch_failure": "invalid_configuration"},
                        ],
                        "templates": [{
                            "team_id": "<b>team</b>", "harness": "codex",
                            "model": {"provider": "fixture", "name": "review-model"},
                            "repo_identity": "<script>template</script>", "base_revision": "a" * 40,
                            "profile_mode": "safe", "profile_id": "approval-profile",
                            "policy_revision": "7", "template_identity": "f" * 64,
                            "backend": "tmux",
                        }, {
                            "team_id": "headless-team", "harness": "codex",
                            "model": {"provider": "fixture", "name": "review-model"},
                            "repo_identity": "repo", "base_revision": "a" * 40,
                            "profile_mode": "safe", "profile_id": "approval-profile",
                            "policy_revision": "7", "template_identity": "e" * 64,
                        }],
                    }
                    tmux = state.executor_view["templates"][0]
                    state.executor_view["templates"] = [
                        {**tmux, "team_id": f"{harness}-tmux-full", "harness": harness, "profile_mode": "unsafe"}
                        for harness in ("codex", "claude", "agy")
                    ] + state.executor_view["templates"] + [
                        {**tmux, "team_id": f"{harness}-tmux", "harness": harness}
                        for harness in ("claude", "agy")
                    ]
                    state.executor_view["templates"].append({
                        **tmux, "team_id": "unknown-mode", "profile_mode": "full_access",
                    })
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.locator("a[href='/login']").click()
                    remote_node = page.locator("[data-node='laptop-a']")
                    expect(remote_node).to_contain_text("hub-1")
                    remote_node.get_by_role("button", name="Node detail").click()
                    form = page.get_by_role("form", name="Prepare launch")
                    expect(form).to_be_visible()
                    assert page.get_by_role("button", name="Stop never-launched generation 1").count() == 0
                    assert page.get_by_role("button", name="Stop s-4 generation 1").count() == 0
                    expect(page.get_by_role("button", name="Stop s-6 generation 1")).to_be_visible()
                    picker = form.get_by_label("Template")
                    warning = form.get_by_text("Full access runs without approval prompts.")
                    expect(picker).to_have_value("<b>team</b>")
                    expect(warning).to_have_count(0)
                    for harness, label in (("codex", "Codex"), ("claude", "Claude"), ("agy", "Antigravity")):
                        group = picker.locator(f"optgroup[label='{label}']")
                        expect(group.locator(f"option[value='{harness}-tmux-full']")).to_contain_text(f"{label} · Full access · tmux")
                        expect(group.get_by_text(f"{label} · Prompting · tmux", exact=False)).to_have_count(1)
                    expect(picker.locator("option[value='headless-team']")).to_contain_text("Codex · Prompting · headless")
                    full_option = picker.locator("option[value='agy-tmux-full']")
                    expect(full_option).to_have_js_property("disabled", True)
                    expect(picker.locator("option[value='unknown-mode']")).to_have_js_property("disabled", True)
                    expect(form.get_by_text("Full-access templates require the launch_unsafe permission.")).to_be_visible()
                    expect(picker.locator("option[value='<b>team</b>']")).to_have_js_property("disabled", False)
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": "n2", "seq": 1, "cursor": "launch_unsafe_c1",
                            "at": 1795000001000,
                            "delta": {"kind": "executor_changed", **state.executor_view, "allow_unsafe_launch": True},
                        }),
                    )
                    expect(full_option).to_have_js_property("disabled", False)
                    expect(form.get_by_text("Full-access templates require the launch_unsafe permission.")).to_have_count(0)
                    picker.select_option("agy-tmux-full")
                    expect(warning).to_be_visible()
                    picker.select_option("<b>team</b>")
                    expect(warning).to_have_count(0)
                    print("Launch picker groups harnesses, defaults to prompting and enforces full-access eligibility PASS")
                    form.get_by_label("Base revision (optional)").fill("d" * 40)
                    form.get_by_label("Brief").fill("<script>hostile brief</script>\u202e full\nnext line")
                    frame_start = len(state.client_frames)
                    form.get_by_role("button", name="Review launch").click()
                    review = page.get_by_role("region", name="Launch command")
                    expect(review.get_by_role("button", name="Confirm launch")).to_be_enabled()
                    review_text = review.locator("pre").text_content() or ""
                    assert "<script>hostile brief</script>" in review_text and "full" in review_text and "next line" in review_text
                    assert r"\u{202e}" in review_text and "\u202e" not in review_text
                    assert "<script>template</script>" in review_text and "review-model" in review_text
                    assert "approval-profile" in review_text and '"policy_revision": "7"' in review_text
                    assert '"backend": "tmux"' in review_text
                    assert review.locator("script").count() == 0
                    assert not any(f["type"] == "commit" for f in state.client_frames[frame_start:])
                    review.get_by_role("button", name="Cancel review").click()
                    form.get_by_role("button", name="Review launch").click()
                    expect(review.get_by_role("button", name="Confirm launch")).to_be_enabled()
                    assert not any(f["type"] == "commit" for f in state.client_frames[frame_start:])
                    review.get_by_role("button", name="Confirm launch").click()
                    expect(review).to_contain_text("new-session")
                    expect(review).to_contain_text("admitted")
                    launch_frames = [f for f in state.client_frames[frame_start:] if f["type"] in ("prepare", "commit")]
                    assert [f["type"] for f in launch_frames] == ["prepare", "prepare", "commit"]
                    assert launch_frames[-1]["request_id"] == launch_frames[1]["request_id"]
                    assert launch_frames[1]["target"] == {
                        "node": "laptop-a", "selector": {"kind": "team", "team_id": "<b>team</b>"},
                    }
                    assert launch_frames[1]["params"]["base_revision"] == "d" * 40
                    review.get_by_role("button", name="Dismiss command").click()

                    stop_start = len(state.client_frames)
                    tmux_stop = page.get_by_role("button", name="Stop s-6 generation 1")
                    expect(tmux_stop).to_have_attribute("title", "Ask the TUI to quit, then stop it if it does not exit.")
                    tmux_stop.click()
                    stop_review = page.get_by_role("region", name="Stop command")
                    expect(stop_review).to_contain_text("s-6")
                    expect(stop_review).to_contain_text("unknown")
                    expect(stop_review).to_contain_text("graceful")
                    assert not any(f["type"] == "commit" for f in state.client_frames[stop_start:])
                    stop_review.get_by_role("button", name="Confirm stop").click()
                    expect(stop_review).to_contain_text("admitted")
                    stop_frames = [f for f in state.client_frames[stop_start:] if f["type"] in ("prepare", "commit")]
                    assert [f["type"] for f in stop_frames] == ["prepare", "commit"]
                    assert stop_frames[0]["target"] == {
                        "node": "laptop-a", "selector": {"kind": "execution", "session_id": "s-6", "generation": 1},
                    }
                    assert stop_frames[0]["params"] == {}
                    stop_review.get_by_role("button", name="Dismiss command").click()

                    for seq, outcome in enumerate(("refused", "effect_unknown"), start=2):
                        state.next_stop_connecting = True
                        remote_stop_start = len(state.client_frames)
                        tmux_stop.click()
                        stop_review.get_by_role("button", name="Confirm stop").click()
                        expect(stop_review).to_contain_text("Waiting for the executor", timeout=5000)
                        expect(stop_review.get_by_role("alert")).to_have_count(0)
                        expect(stop_review.get_by_role("button", name="Confirm stop")).to_have_count(0)
                        commit = next(f for f in state.client_frames[remote_stop_start:] if f["type"] == "commit")
                        request_id = commit["request_id"]
                        conn = state.ws_conns[-1]
                        receipt = {
                            "v": 1, "type": "receipt", "request_id": request_id,
                            "receipt_id": "receipt_" + request_id, "at": 1795000000400,
                            "outcome": "effect_unknown",
                        }
                        ws_send_text(conn, json.dumps({**receipt, "transport_phase": "sent"}))
                        unknown_warning = f"Stop outcome is unknown (executor didn't confirm); request {request_id}."
                        expect(stop_review.get_by_role("alert")).to_have_text(unknown_warning)
                        page.evaluate("""() => {
                            window.revertedToConnecting = false;
                            const watch = new MutationObserver(() => {
                                if (document.querySelector(".mc-command")?.textContent.includes("Waiting for the executor")) {
                                    window.revertedToConnecting = true;
                                }
                            });
                            watch.observe(document.body, { childList: true, subtree: true });
                        }""")
                        stale = {**receipt, "transport_phase": "connecting"}
                        ws_send_text(conn, json.dumps(stale))
                        final = {**receipt, "outcome": outcome, "at": receipt["at"] + 1}
                        if outcome == "refused":
                            final["code"] = "executor_refused"
                        ws_send_text(conn, json.dumps(final))
                        ws_send_text(conn, json.dumps(stale))
                        # The sentinel follows both stale frames on the same socket.
                        ws_send_text(conn, json.dumps({
                            "v": 1, "type": "event", "sub": "n2", "seq": seq,
                            "cursor": "commands_" + outcome, "at": 1795000005000,
                            "delta": {"kind": "executor_changed", **state.executor_view,
                                      "commands": ["stop"] if outcome == "refused" else ["dispatch", "stop"]},
                        }))
                        expect(form).to_have_count(0 if outcome == "refused" else 1)
                        expect(stop_review).to_contain_text("1795000000401")
                        if outcome == "refused":
                            expect(stop_review).to_contain_text("executor_refused")
                            expect(stop_review.get_by_role("alert")).to_have_count(0)
                        else:
                            unknown_warning = f"Stop outcome is unknown (executor didn't confirm); request {request_id}."
                            expect(stop_review.get_by_role("alert")).to_have_text(unknown_warning)
                        assert not page.evaluate("() => window.revertedToConnecting"), "stale receipt reverted to connecting"
                        remote_stop_frames = [f for f in state.client_frames[remote_stop_start:]
                                              if f["type"] in ("prepare", "commit")]
                        assert [f["type"] for f in remote_stop_frames] == ["prepare", "commit"]
                        assert remote_stop_frames[0]["target"] == stop_frames[0]["target"]
                        assert remote_stop_frames[0]["request_id"] == request_id
                        stop_review.get_by_role("button", name="Dismiss command").click()
                    print("R2C remote Launch and Stop with connecting, sent, and settled receipts PASS")
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": "n2", "seq": 4, "cursor": "commands_c2",
                            "at": 1795000005000,
                            "delta": {"kind": "executor_changed", **state.executor_view, "commands": ["stop"]},
                        }),
                    )
                    expect(form).to_have_count(0)
                    expect(page.get_by_role("button", name="Stop s-6 generation 1")).to_be_visible()
                    ctx.close()

                    # A Launch follows the exact admitted execution while the owner waits to attach.
                    launch_view = dict(state.executor_view, sessions=[])
                    command = "tmux -S /run/user/1000/xmsg-tmux attach -t launch-ready"

                    def begin_following_launch(session_id, generation):
                        state.next_launch_session = (session_id, generation)
                        state.executor_view = launch_view
                        launch_ctx = browser.new_context()
                        launch_page = launch_ctx.new_page()
                        frame_start = len(state.client_frames)
                        launch_page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                        launch_page.locator("a[href='/login']").click()
                        launch_page.locator("[data-node='laptop-a'] button:has-text('Detail')").click()
                        launch_form = launch_page.get_by_role("form", name="Prepare launch")
                        launch_form.get_by_label("Template").select_option("<b>team</b>")
                        launch_form.get_by_label("Base revision (optional)").fill("a" * 40)
                        launch_form.get_by_label("Brief").fill("Launch and follow this teammate")
                        launch_form.get_by_role("button", name="Review launch").click()
                        launch_page.get_by_role("button", name="Confirm launch").click()
                        session_panel = launch_page.locator("[data-session-panel='executor']")
                        expect(launch_page.get_by_role("region", name="Launch command")).to_contain_text(session_id)
                        expect(session_panel).to_have_count(0)
                        executor_sub = next(frame["sub"] for frame in state.client_frames[frame_start:]
                                            if frame.get("type") == "subscribe"
                                            and frame.get("scope", {}).get("kind") == "executor"
                                            and frame["scope"]["node"] == "laptop-a")
                        ws = state.ws_conns[-1]

                        def publish(seq, *rows):
                            ws_send_text(ws, json.dumps({
                                "v": 1, "type": "event", "sub": executor_sub, "seq": seq,
                                "cursor": f"launch-row-{seq}", "at": 1795000001000 + seq,
                                "delta": dict(launch_view, kind="executor_changed", sessions=list(rows)),
                            }))

                        return launch_ctx, launch_page, session_panel, publish

                    launch_ctx, launch_page, session_panel, publish = begin_following_launch("launch-ready", 3)
                    launching = {
                        **base_sessions[5], "session_id": "launch-ready", "generation": 3,
                        "team_id": "<b>team</b>", "state": "starting", "backend": "tmux",
                        "ready": False, "address": None,
                    }
                    launching.pop("attach_command", None)
                    wrong_session = {**launching, "session_id": "same-team-decoy", "state": "working",
                                     "ready": True, "address": "wrong-session@laptop-a"}
                    wrong_generation = {**launching, "generation": 2, "state": "working",
                                        "ready": True, "address": "wrong-generation@laptop-a"}
                    publish(1, wrong_session, wrong_generation)
                    tree = launch_page.get_by_role("tree", name="Fleet")
                    for session_id, generation in [("same-team-decoy", 3), ("launch-ready", 2)]:
                        tree_key = json.dumps(["executor", "laptop-a", session_id, generation], separators=(",", ":"))
                        expect(tree.locator(f"[data-tree-key='{tree_key}']")).to_be_visible()
                    expect(session_panel).to_have_count(0)
                    expect(launch_page.get_by_role("region", name="Launch command")).to_contain_text("launch-ready")

                    publish(2, wrong_session, wrong_generation, launching)
                    expect(session_panel.get_by_role("heading", name="launch-ready", exact=True)).to_be_visible()
                    expect(session_panel.get_by_text("Starting", exact=True)).to_be_visible()
                    expect(session_panel.get_by_role("button", name="Copy attach command")).to_have_count(0)

                    ready = {**launching, "state": "working", "ready": True,
                             "address": "launched@laptop-a", "attach_command": command}
                    publish(3, wrong_session, wrong_generation, ready)
                    expect(session_panel.get_by_text("Connected to the bus", exact=True)).to_be_visible()
                    expect(session_panel).to_contain_text("launched@laptop-a")
                    expect(session_panel).not_to_contain_text("wrong-generation@laptop-a")
                    launch_page.evaluate("""() => {
                        navigator.clipboard.writeText = (text) => { window.__copiedLaunch = text; return Promise.resolve(); };
                    }""")
                    session_panel.get_by_role("button", name="Copy attach command").click()
                    assert launch_page.evaluate("() => window.__copiedLaunch") == command
                    launch_ctx.close()

                    launch_ctx, _, session_panel, publish = begin_following_launch("launch-dead", 2)
                    failed = {
                        **launching, "session_id": "launch-dead", "generation": 2, "state": "failed",
                        "startup_failure": {"code": "startup_timeout", "phase": "terminal_composer",
                                            "exit_status": None},
                    }
                    publish(1, failed)
                    expect(session_panel.get_by_role("heading", name="launch-dead", exact=True)).to_be_visible()
                    expect(session_panel.get_by_text("Startup timed out", exact=True)).to_be_visible()
                    expect(session_panel.get_by_text("Phase: waiting for terminal composer", exact=True)).to_be_visible()
                    expect(session_panel.get_by_role("button", name="Copy attach command")).to_have_count(0)
                    launch_ctx.close()
                    state.grant_commands = False
                    print("Launch follows the exact execution through readiness or startup failure PASS")

                    # U2: Owner Requests tab shows awaiting_approval from executor scope (coarse tool_label + expiry, disabled Decide),
                    # clears when state leaves awaiting_approval, and viewer sees 0 executor request rows.
                    state.scenario = "auth_ssr_fixture"
                    state.grant_executor = True
                    u2_session = {
                        "session_id": "s-u2", "generation": 2, "team_id": "team-a",
                        "harness": "claude", "repo_identity": "repo-a", "base_revision": "a" * 40,
                        "state": "awaiting_approval",
                        "attention": {
                            "state": "awaiting_approval", "stop_reason": None,
                            "not_supported": ["awaiting_answer"], "refused_permissions": 0,
                            "pending_approval": {"tool_label": "execute", "expires_at": 1795000060, "approval_ref": "appr-u2-1"},
                        },
                        "ready": True, "address": "svc:w@laptop-a", "observed_at": 1795000000000,
                    }
                    state.executor_view = {
                        "node": "laptop-a", "delivery": "delayed", "observed_at": 1795000000000,
                        "available": {"state": "ok"}, "truncated": False, "sessions": [u2_session], "templates": [],
                    }
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("button[data-mc-view='requests']").click()
                    req_row = page.locator("[data-executor-request='laptop-a:s-u2:2']")
                    expect(req_row).to_have_count(1, timeout=5000)
                    req_text = req_row.text_content() or ""
                    assert "laptop-a · s-u2#2 · needs approval (execute) · " in req_text, req_text
                    assert "expires in " in req_text or "expired" in req_text, req_text
                    expect(req_row.get_by_role("button", name="Decisions: not yet available")).to_be_disabled()
                    # Transition away from awaiting_approval -> row disappears.
                    cleared_session = dict(u2_session)
                    cleared_session["state"] = "working"
                    cleared_session["attention"] = {
                        "state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0,
                    }
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": "n2", "seq": 1, "cursor": "ex_u2_2", "at": 1795000005000,
                            "delta": {
                                "kind": "executor_changed", "node": "laptop-a", "delivery": "delayed",
                                "observed_at": 1795000005000, "available": {"state": "ok"},
                                "truncated": False, "sessions": [cleared_session], "templates": [],
                            },
                        }),
                    )
                    expect(req_row).to_have_count(0, timeout=5000)
                    ctx.close()

                    # Owner onboarding blocker renders in roster, session detail, and node detail row, and clears on delta.
                    onb_session = {
                        "session_id": "s-onb", "generation": 1, "team_id": "team-a",
                        "harness": "agy", "repo_identity": "repo-a", "base_revision": "a" * 40,
                        "state": "starting",
                        "attention": {
                            "state": "unknown", "stop_reason": None,
                            "not_supported": [], "refused_permissions": 0,
                            "blocked": {"reason": "owner_onboarding_required", "screen": "terms"},
                        },
                        "ready": False, "address": None, "observed_at": 1795000000000,
                    }
                    state.executor_view = {
                        "node": "laptop-a", "delivery": "delayed", "observed_at": 1795000000000,
                        "available": {"state": "ok"}, "truncated": False, "sessions": [onb_session], "templates": [],
                    }
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    node_tree_row = page.locator("[data-tree-key='[\"node\",\"laptop-a\"]']")
                    if node_tree_row.get_attribute("aria-expanded") != "true":
                        node_tree_row.locator(".mc-tree-toggle").click()
                    sess_tree_row = page.locator("[data-tree-key='[\"executor\",\"laptop-a\",\"s-onb\",1]']")
                    expect(sess_tree_row).to_contain_text("Needs owner: agy terms screen", timeout=5000)
                    sess_tree_row.click()
                    expect(page.get_by_role("complementary")).to_contain_text("Needs owner: agy terms screen", timeout=5000)
                    page.get_by_role("button", name="Close session panel").click()
                    page.locator("[data-node='laptop-a'] button:has-text('Node detail')").click()
                    page.wait_for_selector("[data-executor-sessions='laptop-a']", timeout=5000)
                    expect(page.locator("[data-executor-sessions='laptop-a']")).to_contain_text("Needs owner: agy terms screen", timeout=5000)
                    cleared_onb = dict(onb_session)
                    cleared_onb["state"] = "working"
                    cleared_onb["attention"] = {
                        "state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0,
                    }
                    ws_send_text(
                        state.ws_conns[-1],
                        json.dumps({
                            "v": 1, "type": "event", "sub": "n2", "seq": 1, "cursor": "ex_onb_2", "at": 1795000005000,
                            "delta": {
                                "kind": "executor_changed", "node": "laptop-a", "delivery": "delayed",
                                "observed_at": 1795000005000, "available": {"state": "ok"},
                                "truncated": False, "sessions": [cleared_onb], "templates": [],
                            },
                        }),
                    )
                    expect(page.locator("[data-executor-sessions='laptop-a']")).not_to_contain_text("Needs owner: agy terms screen", timeout=5000)
                    expect(sess_tree_row).not_to_contain_text("Needs owner: agy terms screen", timeout=5000)
                    ctx.close()

                    # Viewer never sees executor approvals in Requests or the Channel tab (OQ-2).
                    state.scenario = "requests_viewer"
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    assert page.locator("button[data-mc-view='channel']").count() == 0
                    expect(page.locator("button[data-mc-view='graph']")).to_have_count(0)
                    assert page.locator("button[data-mc-view='graph']").count() == 0
                    page.locator("button[data-mc-view='requests']").click()
                    page.wait_for_selector(".mc-requests", timeout=5000)
                    assert page.locator("[data-executor-request]").count() == 0
                    ctx.close()

                    state.grant_executor = False
                    state.grant_live_view = True

                    # NV-1, NV-5, NV-6, NV-7: the owner live view renders rows literally, in cursor order.
                    seen_token, never_token = secrets.token_hex(12), secrets.token_hex(12)
                    hostile = [
                        "<script>window.__pwn=9</script>",
                        "<img src=x onerror=\"window.__pwn=10\">",
                        "\x1b]52;c;" + base64.b64encode(b"clipboard-attack").decode() + "\x07",
                        "\x1b]8;;https://attacker.invalid/\x07click\x1b]8;;\x07",
                        "\x1b]0;PWNED-TITLE\x07",
                    ]
                    state.scenario = "auth_ssr_fixture"
                    state.client_frames.clear()
                    state.live_rows = [{"cursor": 1, "kind": "message", "text": f"{seen_token} first"},
                                       {"cursor": 2, "kind": "tool", "text": "execute · completed"}] + [
                        {"cursor": 3 + i, "kind": "message", "text": text} for i, text in enumerate(hostile)]
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.add_init_script("""window.__clip = 0;
                        try { navigator.clipboard.writeText = () => { window.__clip++; return Promise.resolve(); }; } catch (e) {}
                        document.addEventListener('copy', () => { window.__clip++; }, true);""")
                    page_errors = []
                    page.on("pageerror", lambda e: page_errors.append(str(e)))
                    resp = page.goto(f"{origin}/#live/laptop-a/session-7/1", wait_until="domcontentloaded")
                    assert resp.headers.get("content-security-policy") == CANONICAL_CSP
                    live_rows = page.locator("[data-live-session='session-7'] .mc-live-row")
                    expect(live_rows).to_have_count(len(state.live_rows), timeout=5000)
                    hello = state.client_hellos[-1]
                    assert hello["capabilities"] == ["observe", "activity", "executor", "commands", "decision_decider_v1", "send", "transcript", "harness_transcript", "harness_transcript_tail", "endpoint_transcript_page", "endpoint_session_metadata", "endpoint_custom_title", "label_manage_v2", "message_body", "text_batch", "body_capture_reasons", "recipient_body", "read_continuity", "live_view", "pane_view", "attention_no_listener", "attention_tools_denied"], hello
                    cursors = [int(live_rows.nth(i).get_attribute("data-cursor")) for i in range(live_rows.count())]
                    assert cursors == sorted(cursors) == list(range(1, len(state.live_rows) + 1)), cursors
                    panel = page.locator("[data-live-session='session-7']")
                    texts = [live_rows.nth(i).locator(".mc-live-text").text_content() for i in range(live_rows.count())]
                    assert texts == [row["text"] for row in state.live_rows], texts
                    panel_text = panel.text_content() or ""
                    assert panel_text.count(seen_token) == 1, panel_text
                    assert (page.content()).count(never_token) == 0
                    assert panel.locator("script, img, a, iframe, object, embed, input, textarea, select, form").count() == 0
                    assert panel.locator("*").count() == 1 + 2 + 1 + 3 * len(state.live_rows), panel.locator("*").count()
                    assert page.evaluate("window.__pwn === undefined")
                    assert page.evaluate("document.title") == "Mission Control"
                    assert page.evaluate("window.__clip") == 0
                    assert not page_errors, page_errors
                    sent = {f.get("type") for f in state.client_frames}
                    assert sent <= {"hello", "history", "subscribe", "unsubscribe"}, sent
                    live_subs = [f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"]
                    assert [f["scope"] for f in live_subs] == [{"kind": "live_view", "node": "laptop-a", "session_id": "session-7", "generation": 1}]
                    live_sub = live_subs[0]["sub"]
                    assert live_sub.startswith("live-") and live_sub != "live", live_sub
                    # NV-6: a new generation ends the view; later rows under the old subscription never render.
                    ws_send_text(state.ws_conns[-1], json.dumps({"v": 1, "type": "gap", "sub": live_sub, "reason": "generation_changed", "unknown_loss": False, "reset": True}))
                    expect(panel.locator(".mc-warn")).to_have_text("ended: the session moved to a new generation", timeout=5000)
                    ws_send_text(state.ws_conns[-1], json.dumps({"v": 1, "type": "live_rows", "sub": live_sub, "generation": 2, "cursor": 99, "available": "ok",
                                                                 "rows": [{"cursor": 99, "kind": "message", "text": never_token}]}))
                    page.wait_for_timeout(300)
                    assert (page.content()).count(never_token) == 0, "a row arrived after the generation fence"
                    assert live_rows.count() == len(state.live_rows)
                    ctx.close()

                    # Classic live_view recovery: transient error + missed-rows gap + 8s silence retry,
                    # leaving #live cancels retry, and refusal stays final with 1 subscribe.
                    state.live_rows = [{"cursor": 5, "kind": "message", "text": "Old cursor 5 row"}]
                    state.live_view_plan = [{"kind": "error", "code": "unavailable"}]
                    ctx = browser.new_context(viewport={"width": 1280, "height": 800})
                    page = ctx.new_page()
                    page.on("pageerror", lambda e: page_errors.append(str(e)))
                    page.goto(f"{origin}/#live/laptop-a/session-7/1", wait_until="domcontentloaded")
                    panel = page.locator("[data-live-session='session-7']")
                    expect(panel.locator(".mc-warn")).to_have_text("unavailable; retrying…", timeout=5000)
                    expect(panel.get_by_text("Old cursor 5 row")).to_be_visible(timeout=6000)
                    live_subs = [f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"]
                    state.live_view_plan = [{"kind": "rows", "rows": [
                        {"cursor": 1, "kind": "message", "text": "Replayed cursor 1 row"},
                        {"cursor": 2, "kind": "message", "text": "Replayed cursor 2 row"},
                    ]}]
                    ws_send_text(state.ws_conns[-1], json.dumps({"v": 1, "type": "gap", "sub": live_subs[-1]["sub"], "reason": "cursor_expired", "unknown_loss": True, "reset": True}))
                    expect(panel.locator(".mc-warn")).to_have_text("missed rows (cursor_expired); retrying…", timeout=5000)
                    expect(panel.get_by_text("Old cursor 5 row")).to_be_visible()
                    expect(panel.get_by_text("Replayed cursor 1 row")).to_be_visible(timeout=6000)
                    expect(panel.get_by_text("Replayed cursor 2 row")).to_be_visible()
                    expect(panel.get_by_text("Old cursor 5 row")).to_have_count(0)
                    # Leaving #live during backoff cancels retry and unsubscribes.
                    state.live_view_plan = [{"kind": "error", "code": "unavailable"}]
                    live_subs = [f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"]
                    ws_send_text(state.ws_conns[-1], json.dumps({"v": 1, "type": "gap", "sub": live_subs[-1]["sub"], "reason": "cursor_expired", "unknown_loss": True, "reset": True}))
                    expect(panel.locator(".mc-warn")).to_have_text("missed rows (cursor_expired); retrying…", timeout=5000)
                    page.evaluate("() => { location.hash = '#/roster'; }")
                    page.wait_for_timeout(1200)
                    after_leave = [f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"]
                    assert len(after_leave) == len(live_subs), (len(after_leave), len(live_subs))
                    # Refusal stays final with 1 subscribe and no retry.
                    state.live_view_plan = [{"kind": "error", "code": "not_found_or_denied"}]
                    before_refusal = len([f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"])
                    page.evaluate("() => { location.hash = '#live/laptop-a/session-7/1'; }")
                    expect(panel.locator(".mc-warn")).to_have_text("ended: not_found_or_denied", timeout=5000)
                    page.wait_for_timeout(1500)
                    after_refusal = len([f for f in state.client_frames if f.get("type") == "subscribe" and f["scope"]["kind"] == "live_view"])
                    assert after_refusal == before_refusal + 1, (before_refusal, after_refusal)
                    ctx.close()
                    state.live_rows = []
                    state.grant_live_view = False

                    # X4: Owner Channel tab merges both ends by message_id, groups by thread_id,
                    # marks cross-node gap, and filters by agent/node.
                    state.graph_extended = True
                    state.scenario = "auth_ssr_fixture"
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("button[data-mc-view='channel']").click()
                    page.wait_for_selector("[data-mc-channel='true']", timeout=5000)
                    expect(page.locator("[data-channel-notice='cross-node']")).to_contain_text("Cross-node participants are shown when your grant covers their node; otherwise they appear as 'other node'.")
                    ws = state.ws_conns[-1]
                    for seq, node, kind, msg_id, frm, to, thread in [
                        (10, "laptop-a", "message_recorded", "msg-x4-1", "a@laptop-a", "c@desktop-b", "t-alpha"),
                        (11, "desktop-b", "arrival", "msg-x4-1", "a@laptop-a", "c@desktop-b", "t-alpha"),
                        (12, "laptop-a", "message_recorded", "msg-x4-2", "b@laptop-a", "a@laptop-a", "t-alpha"),
                    ]:
                        ws_send_text(ws, json.dumps({
                            "v": 1, "type": "event", "sub": "fleet", "seq": seq,
                            "cursor": f"c-x4-{seq}", "at": 1795000010000 + seq * 1000,
                            "delta": {
                                "kind": "exchange", "node": node,
                                "event": {
                                    "sequence": seq, "source_at": 1795000010 + seq,
                                    "observed_at": 1795000010 + seq,
                                    "persisted_at": 1795000010 + seq,
                                    "kind": kind, "from": frm, "to": to,
                                    "message_id": msg_id, "thread_id": thread,
                                    "outcome": "delivered", "available": "not_recorded",
                                },
                            },
                        }))
                    ws_send_text(ws, json.dumps({
                        "v": 1, "type": "event", "sub": "fleet", "seq": 13,
                        "cursor": "c-x4-13", "at": 1795000023000,
                        "delta": {
                            "kind": "source_gap", "node": "laptop-a",
                            "gap": {"reason": "sequence_gap", "unknown_loss": True},
                        },
                    }))
                    expect(page.locator("[data-channel-message='msg-x4-1']")).to_have_count(1, timeout=5000)
                    expect(page.locator("[data-channel-message='msg-x4-1']")).to_contain_text("laptop-a:message_recorded")
                    expect(page.locator("[data-channel-message='msg-x4-1']")).to_contain_text("desktop-b:arrival")
                    row = page.locator("[data-channel-message='msg-x4-1']")
                    expect(row.locator("[data-channel-stage]")).to_have_count(2)
                    expect(page.locator("[data-channel-thread='t-alpha'] [data-channel-message]")).to_have_count(2, timeout=5000)
                    expect(page.locator("[data-channel-gap='laptop-a']")).to_contain_text("traffic not reported from laptop-a (sequence_gap)")
                    page.locator("[data-channel-filter='agent']").fill("b@laptop-a")
                    expect(page.locator("[data-channel-message]")).to_have_count(1, timeout=5000)
                    expect(page.locator("[data-channel-message='msg-x4-2']")).to_have_count(1, timeout=5000)
                    expect(page.locator("[data-channel-gap='laptop-a']")).to_be_visible()

                    page.emulate_media(reduced_motion="reduce")
                    ws_send_text(ws, json.dumps({"v": 1, "type": "tick", "server_at": 1795000030000}))
                    page.locator("button[data-mc-view='graph']").click()
                    graph = page.locator("[data-mc-graph='true']")
                    expect(graph.get_by_role("img", name="Fleet traffic diagram")).to_be_visible()
                    edges = graph.get_by_role("table", name="Reported traffic edges")
                    cross_node = edges.get_by_role("row", name="a@laptop-a c@desktop-b 1")
                    expect(cross_node).to_have_count(1)
                    expect(graph.locator("svg .mc-traffic-edge title").filter(has_text="arrival: 1")).to_have_count(1)
                    expect(graph.locator("svg .mc-traffic-hub")).not_to_have_count(0)
                    expect(graph.get_by_text("Traffic coverage is incomplete.")).to_be_visible()
                    ws_send_text(ws, json.dumps({
                        "v": 1, "type": "event", "sub": "fleet", "seq": 14, "cursor": "x5-new",
                        "at": 1795000030000,
                        "delta": {"kind": "exchange", "node": "laptop-a", "event": {
                            "sequence": 14, "observed_at": 1795000029, "persisted_at": 1795000029,
                            "kind": "message_recorded", "from": "a@laptop-a", "to": "c@desktop-b",
                            "message_id": "msg-x5-new", "available": "not_recorded",
                        }},
                    }))
                    expect(edges.get_by_role("row", name="a@laptop-a c@desktop-b 2")).to_have_count(1)
                    expect(graph.locator(".mc-traffic-pulse")).to_have_count(0)
                    expect(graph.locator("[style]")).to_have_count(0)
                    page.emulate_media(reduced_motion="no-preference")
                    page.evaluate("""() => {
                        const observer = new MutationObserver(() => {
                            if (document.querySelector(".mc-traffic-pulse")) {
                                document.body.dataset.graphPulseSeen = "true";
                                observer.disconnect();
                            }
                        });
                        observer.observe(document.body, {childList: true, subtree: true});
                    }""")
                    ws_send_text(ws, json.dumps({
                        "v": 1, "type": "event", "sub": "fleet", "seq": 15, "cursor": "x5-motion",
                        "at": 1795000031000,
                        "delta": {"kind": "exchange", "node": "laptop-a", "event": {
                            "sequence": 15, "observed_at": 1795000030, "persisted_at": 1795000030,
                            "kind": "message_recorded", "from": "a@laptop-a", "to": "c@desktop-b",
                            "message_id": "msg-x5-motion", "available": "not_recorded",
                        }},
                    }))
                    expect(edges.get_by_role("row", name="a@laptop-a c@desktop-b 3")).to_have_count(1)
                    expect(page.locator("body")).to_have_attribute("data-graph-pulse-seen", "true")
                    cross_node = edges.get_by_role("row", name="a@laptop-a c@desktop-b 3")
                    cross_node.get_by_role("button", name="Open in Channel").click(timeout=5000)
                    channel = page.locator("[data-mc-channel]")
                    expect(channel.locator("[data-channel-message]")).to_have_count(3)
                    expect(channel.locator("[data-channel-message='msg-hist-1']")).to_have_count(0)
                    page.locator("[data-mc-view='graph']").click()
                    page.locator("[data-graph-window='6h']").click()
                    pair = graph.get_by_role("table", name="Reported node pairs").get_by_role(
                        "row", name="laptop-a desktop-b 4")
                    pair.get_by_role("button", name="Open in Channel").click()
                    expect(channel.locator("[data-channel-message]")).to_have_count(4)
                    expect(channel.locator("[data-channel-message='msg-hist-1']")).to_have_count(1)
                    page.locator("[data-mc-view='graph']").click()
                    graph.locator("svg .mc-traffic-edge").filter(has_text="a@laptop-a → c@desktop-b:").dispatch_event("click")
                    expect(channel.locator("[data-channel-message]")).to_have_count(4)
                    ws_send_text(ws, json.dumps({
                        "v": 1, "type": "event", "sub": "fleet", "seq": 16, "cursor": "x5-mask",
                        "at": 1795000032000,
                        "delta": {"kind": "node_status", "node": "desktop-b", "status": "healthy",
                                  "delivery": "live", "history_hidden": True},
                    }))
                    expect(channel.locator("[data-channel-message]")).to_have_count(0)
                    expect(channel).not_to_contain_text("c@desktop-b")
                    page.locator("[data-mc-view='graph']").click()
                    expect(graph).not_to_contain_text("c@desktop-b")
                    assert page.evaluate("() => window.__pwn === undefined")
                    page.locator("[data-mc-view='roster']").click()
                    node_item = page.get_by_role("tree", name="Fleet").locator("[aria-level='2'][aria-label^='laptop-a,']")
                    node_item.click()
                    expect(page.locator("[data-detail-node='laptop-a']")).to_be_visible()
                    print("X5 deterministic traffic graph and reduced-motion browser gate PASS")
                    ctx.close()

                    state.graph_extended = False
                    state.scenario = "graph-big"
                    ctx = browser.new_context(reduced_motion="reduce")
                    page = ctx.new_page()
                    with page.expect_websocket() as opened_channel:
                        page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    channel_socket = opened_channel.value
                    page.locator("[data-mc-view='graph']").click()
                    graph = page.locator("[data-mc-graph]")
                    edge = graph.get_by_role("table", name="Reported traffic edges").get_by_role(
                        "row", name="agent-0@laptop-a agent-1@laptop-a")
                    for page_index in range(1, 11):
                        expect(edge.locator("td").nth(2)).to_have_text(str(page_index * 200))
                        graph.get_by_role("button", name="Load older").click()
                    expect(edge.locator("td").nth(2)).to_have_text("2000")
                    expect(graph.locator("[data-history-load]")).to_have_count(0)
                    expect(graph.locator(".mc-traffic-endpoint")).to_have_count(24)
                    expect(graph.locator(".mc-traffic-edge")).to_have_count(1)
                    expect(graph).to_contain_text("Diagram limited for readability")
                    expect(graph).to_contain_text("Traffic coverage is incomplete")
                    page.locator("[data-mc-view='channel']").click()
                    channel = page.locator("[data-mc-channel]")
                    rows = channel.locator("[data-channel-message]")
                    anchor_selector = "[data-channel-message='big-1000']"
                    anchor = channel.locator(anchor_selector)
                    expect(anchor).to_be_attached()

                    def anchor_position(place=False):
                        # Find the current row and measure it in one browser task.
                        return page.evaluate("""([selector, place]) => {
                            const row = document.querySelector(selector);
                            if (place) {
                                row.scrollIntoView({block: "start"});
                                window.scrollBy(0, -24);
                            }
                            return row.getBoundingClientRect().top;
                        }""", [anchor_selector, place])

                    anchor_top = anchor_position(place=True)
                    assert anchor_top > 2, anchor_top
                    state.hold_latest_history = True

                    def latest_request(payload):
                        request = json.loads(payload)
                        return request.get("type") == "history" and "before" not in request

                    def request_latest(label):
                        # The fixture tick is sent only after it records the held request.
                        is_tick = lambda payload: json.loads(payload).get("type") == "tick"
                        with channel_socket.expect_event("framereceived", predicate=is_tick) as acknowledged:
                            with channel_socket.expect_event("framesent", predicate=latest_request) as sent:
                                # Resolve and click in the same task to avoid a replaced button
                                # and keep the offscreen control from moving the scroll anchor.
                                page.wait_for_function("""label => {
                                    const button = Array.from(document.querySelectorAll("[data-mc-channel] button"))
                                        .find(button => button.textContent === label && !button.disabled);
                                    if (!button) return false;
                                    button.click();
                                    return true;
                                }""", arg=label)
                        request_id = json.loads(sent.value)["id"]
                        assert json.loads(acknowledged.value)["server_at"] == 1795000000000 + request_id
                        with state.ws_cond:
                            held_conn, held = state.held_latest_history
                        assert held["id"] == request_id, held
                        return held_conn, held

                    conn, held = request_latest("Jump to latest")
                    expect(channel.get_by_role("button", name="Jump to latest", exact=True)).to_be_disabled()
                    expect(rows).to_have_count(2000)
                    current_top = anchor_position()
                    assert abs(current_top - anchor_top) <= 2, (anchor_top, current_top)
                    ws_send_text(conn, json.dumps({
                        "v": 1, "type": "error", "re": held["id"], "code": "unavailable", "fatal": False,
                    }))
                    retry = channel.get_by_role("button", name="Retry jump to latest")
                    expect(retry).to_be_enabled()
                    expect(rows).to_have_count(2000)
                    current_top = anchor_position()
                    assert abs(current_top - anchor_top) <= 2, (anchor_top, current_top)
                    retry_conn, retry_request = request_latest("Retry jump to latest")
                    assert retry_conn is conn, "fixture reconnected during latest-page retry"
                    assert retry_request["id"] != held["id"] and "before" not in retry_request
                    state.hold_latest_history = False
                    def retry_page(payload):
                        reply = json.loads(payload)
                        return reply.get("type") == "history_page" and reply.get("re") == retry_request["id"]

                    with channel_socket.expect_event("framereceived", predicate=retry_page):
                        ws_send_text(conn, json.dumps(graph_history_page(retry_request)))
                    expect(rows).to_have_count(200)
                    expect(anchor).to_have_count(0)
                    expect(retry).to_have_count(0)
                    print("X6 delayed and failed latest history preserves the roster window and anchor PASS")
                    ctx.close()
                    state.scenario = "auth_ssr_fixture"

                    # U5 / R3c: a routed approval uses the existing Decide gesture and receipt UI.
                    state.scenario = "auth_ssr_fixture"
                    state.grant_executor = True
                    state.grant_commands = True
                    state.executor_view = {
                        "node": "laptop-a",
                        "delivery": "delayed",
                        "available": {"state": "ok"},
                        "sessions": [u2_session],
                        "templates": [],
                        "commands": ["decide"],
                        "truncated": False,
                        "observed_at": 1795000000000,
                    }
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    expect(page.locator("[data-node='laptop-a']")).to_contain_text("hub-1")
                    page.locator("button[data-mc-view='requests']").click()
                    req_row = page.locator("[data-executor-request='laptop-a:s-u2:2']")
                    expect(req_row).to_have_count(1, timeout=5000)
                    expect(req_row.locator("[data-decide-action='approve']")).to_be_enabled()
                    expect(req_row.locator("[data-decide-action='deny']")).to_be_enabled()

                    # G3: an observer with command capability loses Decide for a row
                    # as soon as its server-projected approval reference disappears.
                    old_approve = req_row.locator("[data-decide-action='approve']").element_handle()
                    unapproved_row = dict(u2_session)
                    unapproved_row["attention"] = dict(u2_session["attention"])
                    unapproved_row["attention"]["pending_approval"] = {
                        "tool_label": "execute", "expires_at": 1795000060,
                    }
                    def update_approval_row(row, seq):
                        pending = row["attention"]["pending_approval"]
                        state.expected_decide_approval = (pending.get("approval_ref"), pending["tool_label"], pending["expires_at"])
                        ws_send_text(
                            state.ws_conns[-1],
                            json.dumps({
                                "v": 1, "type": "event", "sub": "n2", "seq": seq,
                                "cursor": f"g3-row-{seq}", "at": 1795000005000 + seq,
                                "delta": dict(state.executor_view, kind="executor_changed", sessions=[row]),
                            }),
                        )
                    update_approval_row(unapproved_row, 1)
                    expect(req_row).to_contain_text("needs approval (execute)")
                    expect(req_row.locator("[data-decide-action]")).to_have_count(0)
                    sent_types = old_approve.evaluate("""button => {
                        const types = [];
                        const send = WebSocket.prototype.send;
                        try {
                            WebSocket.prototype.send = payload => types.push(JSON.parse(payload).type);
                            button.click();
                        } finally {
                            WebSocket.prototype.send = send;
                        }
                        return types;
                    }""")
                    assert "prepare" not in sent_types, "stale Decide click sent a prepare after the approval reference was withdrawn"
                    update_approval_row(u2_session, 2)
                    expect(req_row.locator("[data-decide-action='approve']")).to_be_enabled()

                    state.tamper_decide_echo = True
                    start = len(state.client_frames)
                    req_row.locator("[data-decide-action='approve']").click()
                    expect(req_row.get_by_text("Refused: the prepared decision did not match the displayed approval")).to_be_visible()
                    frames = [f for f in state.client_frames[start:] if f["type"] in ("prepare", "commit")]
                    assert [f["type"] for f in frames] == ["prepare"], frames
                    assert 1795000000000 <= frames[0]["requested_at"] < 1795000060000, frames
                    state.tamper_decide_echo = False

                    # 1. Expired refusal surfaces clearly.
                    state.next_decide_refusal = "expired"
                    req_row.locator("[data-decide-action='deny']").click()
                    expect(req_row.locator("[data-decide-status='refused']")).to_contain_text("Refused: expired", timeout=5000)

                    # 2. Already-decided refusal surfaces clearly.
                    state.next_decide_refusal = "already_decided"
                    req_row.locator("[data-decide-action='approve']").click()
                    expect(req_row.locator("[data-decide-status='refused']")).to_contain_text("Refused: already decided", timeout=5000)

                    # One approval sends one prepare and its correlated commit.
                    decide_start = len(state.client_frames)
                    approve = req_row.locator("[data-decide-action='approve']")
                    retired_control = approve.element_handle()
                    approve.click()
                    expect(req_row.locator("[data-decide-status='admitted']")).to_have_text("Decision recorded", timeout=5000)
                    expect(approve).to_be_disabled()
                    expect(req_row.locator("[data-decide-action='deny']")).to_be_disabled()
                    decide_frames = [f for f in state.client_frames[decide_start:]
                                     if f["type"] in ("prepare", "commit")]
                    assert [f["type"] for f in decide_frames] == ["prepare", "commit"], decide_frames
                    prepare, commit = decide_frames
                    assert prepare["verb"] == "decide"
                    assert prepare["target"] == {
                        "node": "laptop-a", "selector": {"kind": "execution", "session_id": "s-u2", "generation": 2},
                    }
                    assert prepare["params"] == {
                        "decision": "approve", "tool_label": "execute", "expires_at": 1795000060,
                        "approval_ref": "appr-u2-1",
                    }
                    # The browser command digest binds the intent; executor review material stays off these frames.
                    assert set(prepare) == {"v", "type", "id", "request_id", "requested_at", "verb", "target", "params"}
                    assert set(commit) == {"v", "type", "id", "request_id", "intent", "digest"}
                    assert commit["request_id"] == prepare["request_id"]
                    assert commit["intent"] == "intent_" + prepare["request_id"]
                    assert commit["digest"] == "sha256:" + "b" * 64

                    # A new approval on the same generation does not inherit the settled first request.
                    next_row = dict(u2_session)
                    next_row["attention"] = dict(u2_session["attention"])
                    next_row["attention"]["pending_approval"] = dict(
                        u2_session["attention"]["pending_approval"], approval_ref="appr-u2-2")
                    update_approval_row(next_row, 3)
                    expect(approve).to_be_enabled()
                    expect(req_row.locator("[data-decide-status]")).to_have_count(0)

                    # A stale control cannot prepare a decision for the newly displayed approval.
                    stale_frames = retired_control.evaluate("""button => {
                        const types = [];
                        const send = WebSocket.prototype.send;
                        try {
                            WebSocket.prototype.send = payload => types.push(JSON.parse(payload).type);
                            button.disabled = false;
                            button.click();
                        } finally {
                            WebSocket.prototype.send = send;
                        }
                        return types;
                    }""")
                    assert "prepare" not in stale_frames, stale_frames
                    ws_send_text(state.ws_conns[-1], json.dumps({
                        "v":1, "type":"receipt", "request_id":prepare["request_id"],
                        "receipt_id":"replayed-first-approval", "outcome":"admitted", "at":1795000005004,
                    }))
                    # The changed label confirms the old receipt has already been processed.
                    next_row["attention"]["pending_approval"]["tool_label"] = "review"
                    update_approval_row(next_row, 4)
                    expect(req_row).to_contain_text("needs approval (review)")
                    expect(approve).to_be_enabled()
                    expect(req_row.locator("[data-decide-status]")).to_have_count(0)
                    next_start = len(state.client_frames)
                    approve.click()
                    expect(req_row.locator("[data-decide-status='admitted']")).to_have_text("Decision recorded")
                    next_frames = [f for f in state.client_frames[next_start:] if f["type"] in ("prepare", "commit")]
                    assert [f["type"] for f in next_frames] == ["prepare", "commit"], next_frames
                    next_prepare, next_commit = next_frames
                    assert next_prepare["target"] == prepare["target"]
                    assert next_prepare["params"]["approval_ref"] == "appr-u2-2"
                    assert next_prepare["request_id"] != prepare["request_id"]
                    assert next_commit["request_id"] == next_prepare["request_id"]
                    ctx.close()

                    # 4. Viewer never gets commands or decide controls.
                    state.scenario = "requests_viewer"
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("button[data-mc-view='requests']").click()
                    page.wait_for_selector(".mc-requests", timeout=5000)
                    assert page.locator("[data-executor-request]").count() == 0
                    assert page.locator("[data-decide-action]").count() == 0
                    ctx.close()
                    state.grant_commands = False
                    state.grant_executor = False

                    print("R3C routed Approve and redacted projection browser gate PASS")
                    print("G3 withdrawn approval reference blocks stale Decide control PASS")
                    print("WR-1..WR-8a + LC-11 + U2 + NV + X4 + U5 browser gate PASS")

                    # X6: History backfill on load, Load older paging, retained_from notice, and Graph window selector.
                    state.scenario = "auth_ssr_fixture"
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    page.goto(f"{origin}/#/fleet", wait_until="domcontentloaded")
                    page.wait_for_selector("[data-node='laptop-a']", timeout=5000)
                    page.locator("button[data-mc-view='channel']").click()
                    page.wait_for_selector("[data-mc-channel='true']", timeout=5000)
                    expect(page.locator("[data-channel-message='msg-hist-1']")).to_have_count(1, timeout=5000)
                    page.locator("[data-transcript-load='true']").click()
                    expect(page.locator("[data-transcript-body='true']")).to_contain_text("reply-ok <script>window.__pwn=1</script>", timeout=5000)
                    assert page.evaluate("() => window.__pwn === undefined")
                    anchor = page.locator("[data-channel-message='msg-hist-1']")
                    page.evaluate("""() => {
                        document.documentElement.style.overflowAnchor = "none";
                        document.body.style.paddingBottom = "100vh";
                    }""")
                    anchor.evaluate("(row) => window.scrollBy(0, row.getBoundingClientRect().top - 150)")
                    top_before = anchor.evaluate("(row) => row.getBoundingClientRect().top")
                    thread_button = anchor.get_by_role("button", name="#t-hist")
                    thread_button.focus()
                    page.locator("[data-history-load='true']").evaluate("(button) => button.click()")
                    expect(page.locator("[data-channel-message='msg-hist-0']")).to_have_count(1, timeout=5000)
                    expect(thread_button).to_be_focused()
                    top_after = anchor.evaluate("(row) => row.getBoundingClientRect().top")
                    assert abs(top_after - top_before) <= 2, (top_before, top_after)
                    masked = page.locator("[data-channel-message='msg-hist-0']")
                    expect(masked).to_contain_text("other node")
                    expect(masked).to_contain_text("body: not_recorded")
                    expect(masked.locator("[data-message-body]")).to_have_count(0)
                    assert not any(m.get("type") == "message_body" for m in state.client_frames)
                    ws = state.ws_conns[-1]
                    cross_node_report = {
                        "kind": "exchange", "node": "desktop-b",
                        "event": {
                            "sequence": 3, "source_at": 1794990001, "observed_at": 1794990001,
                            "persisted_at": 1794990001, "kind": "arrival", "from": "a@laptop-a",
                            "to": "other node", "message_id": "msg-hist-0", "thread_id": "t-hist",
                            "available": "not_recorded",
                        },
                    }
                    for seq, replayed in ((80, False), (81, True)):
                        ws_send_text(ws, json.dumps({
                            "v": 1, "type": "event", "sub": "fleet", "seq": seq, "replayed": replayed,
                            "cursor": f"c-x6-{seq}", "at": 1795000800000, "delta": cross_node_report,
                        }))
                    expect(masked).to_have_count(1)
                    expect(masked.locator("[data-channel-stage]")).to_have_count(2)
                    expect(masked).to_contain_text("other node")
                    expect(masked.get_by_role("button", name="other node")).to_have_count(0)
                    expect(masked.locator("[data-message-body]")).to_have_count(0)
                    assert not any(m.get("type") == "message_body" for m in state.client_frames)
                    # Show message: only on message rows (msg-hist-1 is a reply row), fetched from the
                    # sender's node, rendered as text with its disclosure and truncation mark.
                    expect(page.locator("[data-channel-message='msg-hist-1'] [data-message-body-load='true']")).to_have_count(0)
                    show = page.locator("[data-channel-message='msg-hist-0'] [data-message-body-load='true']")
                    expect(show).to_have_text("Show message")
                    assert "audited" in (show.get_attribute("title") or "")
                    show.click()
                    body_box = page.locator("[data-message-body='true']")
                    expect(body_box).to_contain_text("body-ok <img src=x onerror=window.__pwn=1>", timeout=5000)
                    expect(body_box).to_contain_text("not stored by Mission Control")
                    expect(body_box).to_contain_text("(truncated)")
                    assert body_box.locator("img").count() == 0
                    assert page.evaluate("() => window.__pwn === undefined")
                    body_requests = [m for m in state.client_frames if m.get("type") == "message_body"]
                    assert [(m["node"], m["message_id"]) for m in body_requests] == [("laptop-a", "msg-hist-0")], body_requests
                    expect(page.locator("[data-history-retained='true']")).to_contain_text("is not retained", timeout=5000)
                    page.locator("button[data-mc-view='graph']").click()
                    page.wait_for_selector("[data-mc-graph='true']", timeout=5000)
                    page.locator("[data-graph-window='24h']").click()
                    expect(page.get_by_role("table", name="Reported traffic edges").get_by_role("row", name="a@laptop-a c@desktop-b 1")).to_have_count(1, timeout=5000)
                    print("WR-1..WR-8a + LC-11 + U2 + NV + X4 + X5 + X6 browser gate PASS")

                    check_grant_scoped_caches(browser, origin, page, state)
                    ctx.close()
                    print("G5T2 grant-scoped caches cleared on authority drop browser gate PASS")
                finally:
                    browser.close()
        except Exception:
            print("=== Chromium diagnostic dump ===", file=sys.stderr)
            print("lifecycle_events:", lifecycle_events, file=sys.stderr)
            if exit_log.exists():
                print(exit_log.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
            if stderr_log.exists():
                print("--- chromium stderr ---", file=sys.stderr)
                print(stderr_log.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
            raise
    finally:
        app_srv.shutdown()
        idp_srv.shutdown()


if __name__ == "__main__":
    main()
