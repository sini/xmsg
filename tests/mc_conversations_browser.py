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
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tmjs_web_roster_browser import CANONICAL_CSP, WS_GUID, ws_recv_frame, ws_send_close, ws_send_text  # noqa: E402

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


def body_text(mid):
    return {"m-fed": "Run the federation tests on this branch. Reply with any failures.",
            "m-live": "Rebuild the buildbox closure and report the store path.",
            "m-docs": "Review the docs draft before the release notes.",
            "m-anon": "Check the release checklist."}.get(mid) or (f"Synthetic text {mid}." if mid.startswith(("m-x", "m-down")) else None)


def version_replies(mid):
    return [{"seq": seq, "message_id": mid, "created_at": NOW, "replier_session_id": "build-session",
             "text": name, "truncated": False} for seq, name in [(3, "Wrong reply"), (2, "Selected reply")]]


class Fixture:
    def __init__(self, assets: Path):
        self.tick_interval_ms = 15_000
        self.assets = assets
        self.js = next(p.name for p in assets.iterdir() if p.name.endswith(".js"))
        self.css = next(p.name for p in assets.iterdir() if p.name.endswith(".css"))
        self.conns = []
        self.frames = []
        self.executor_errors = {}
        self.pushed_endpoints = {}
        self.seq = 100
        self.cond = threading.Condition()
        self.send_lock = threading.Lock()
        self.closed_conns = set()
        self.conn_events = {}
        self.conn_timers = {}
        # Browser send: None offers no `send`; "admit" and "refuse" answer a commit that way.
        self.body_overrides = {}
        self.send_mode = None
        self.hold_send_commit = False
        self.read_scope = None
        self.continuity_scope = None
        self.hold_continuity = False
        self.held_continuity = None
        self.principal = "p_1"
        self.viewer = False
        # False: the hello withholds `transcript` and `message_body`, as for a grant without them.
        self.body_caps = True
        # True: the hello offers `text_batch`, and a page of rows is read in one request.
        self.batch_caps = False
        self.drop_text_batch_once = False
        self.reachable_laptop = False
        self.prepared = {}
        self.hold_request_commit = False
        self.held_requests = set()
        self.committed_requests = set()
        self.looked_up_requests = set()
        self.requests_stay_pending = False
        # Text reads: extra history rows, held answers, a code to answer instead, and one rate limit per id.
        self.extra_history = []
        self.hold_text = False
        self.held = []
        self.text_errors = {}
        self.rate_limit_once = set()
        # Attention items served after the fixture's own, e.g. a request held by an unavailable agent.
        self.extra_attention = []

    def reset_text(self):
        self.extra_history, self.hold_text, self.held, self.text_errors, self.rate_limit_once = [], False, [], {}, set()

    def release(self, n=None):
        """Answer the first n held text reads (all when n is None), in the order they were asked."""
        with self.cond:
            take = self.held[:n] if n is not None else list(self.held)
            del self.held[:len(take)]
        for conn, msg in take:
            self.answer_text(conn, msg)

    def answer_text(self, conn, msg):
        mid = msg["message_id"]
        if mid.startswith("m-version-"):
            out = {"v": 1, "re": msg["id"]}
            if mid == "m-version-denied":
                out.update(type="error", code="not_found_or_denied", fatal=False)
            else:
                out.update(type="transcript", node=msg["node"], message_id=mid, has_more=False,
                           replies=version_replies(mid))
            ws_send_text(conn, json.dumps(out))
            return
        if mid in self.rate_limit_once or mid in self.text_errors:
            code = "rate_limited" if mid in self.rate_limit_once else self.text_errors[mid]
            self.rate_limit_once.discard(mid)
            ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": code, "fatal": False}))
        elif msg["type"] == "message_body":
            text = self.body_overrides.get(mid, body_text(mid))
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "message_body", "re": msg["id"], "node": msg["node"], "message_id": mid,
                "body": {"created_at": NOW - 600, "text": text, "truncated": False} if text else None}))
        else:
            replies = [{"seq": 1, "message_id": "m-fed", "created_at": NOW - 420, "replier_session_id": "build-session",
                        "text": "Federation tests pass on this branch.", "truncated": False}]
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "transcript", "re": msg["id"], "node": msg["node"], "message_id": mid,
                "replies": replies if mid == "m-fed" else [], "has_more": False}))

    def answer_batch(self, conn, msg):
        """One text_item per row, then text_batch_done: bodies by id, replies by exact seq."""
        if self.drop_text_batch_once:
            self.drop_text_batch_once = False
            return
        for item in msg["items"]:
            mid, seq = item["message_id"], item.get("seq")
            out = {"v": 1, "type": "text_item", "re": msg["id"], "node": item["node"], "message_id": mid}
            if seq is not None:
                out["seq"] = seq
            if mid == "m-version-relay":
                out["reply"] = version_replies(mid)[-1]
            elif mid == "m-version-expired":
                out["reply"] = None
            elif mid.startswith("m-version-"):
                out["code"] = "unsupported"
            elif mid == "m-mixed" and seq is not None:
                if seq == 1:
                    out["code"] = "unavailable"
                else:
                    out["reply"] = {"seq": seq, "message_id": mid, "created_at": NOW,
                                    "replier_session_id": "build-session", "text": f"Mixed reply {seq}", "truncated": False}
            elif mid in self.rate_limit_once or mid in self.text_errors:
                out["code"] = "rate_limited" if mid in self.rate_limit_once else self.text_errors[mid]
                self.rate_limit_once.discard(mid)
            elif seq is None:
                text = self.body_overrides.get(mid, body_text(mid))
                out["body"] = {"created_at": NOW - 600, "text": text, "truncated": False} if text else None
            else:
                out["reply"] = ({"seq": 1, "message_id": "m-fed", "created_at": NOW - 420, "replier_session_id": "build-session",
                                 "text": "Federation tests pass on this branch.", "truncated": False}
                                if (mid, seq) == ("m-fed", 1) else None)
            ws_send_text(conn, json.dumps(out))
        ws_send_text(conn, json.dumps({"v": 1, "type": "text_batch_done", "re": msg["id"]}))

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

    def register_conn(self, conn):
        ev = threading.Event()
        with self.cond:
            self.conns.append(conn)
            self.conn_events[conn] = ev
            self.conn_timers[conn] = []
            self.cond.notify_all()
        return ev

    def close_conn(self, conn):
        with self.cond:
            self.closed_conns.add(conn)
            ev = self.conn_events.get(conn)
            if ev is not None:
                ev.set()
            timers = self.conn_timers.pop(conn, [])
        for timer in timers:
            timer.cancel()
        # Drain any in-flight send_ws(conn, ...) before Handler.do_GET returns and closes the socket.
        with self.send_lock:
            pass

    def send_ws(self, conn, text: str) -> bool:
        with self.send_lock:
            with self.cond:
                if conn in self.closed_conns:
                    return False
            ws_send_text(conn, text)
            return True

    def push(self, node, ev, conn=None):
        self.seq += 1
        target = conn if conn is not None else self.conns[-1]
        return self.send_ws(target, json.dumps({
            "v": 1, "type": "event", "sub": "fleet", "seq": self.seq, "cursor": f"c{self.seq}",
            "at": NOW_MS, "delta": {"kind": "exchange", "node": node, "event": ev}}))

    def reply(self, conn, msg):
        t = msg.get("type")
        if t == "subscribe" and msg["scope"]["kind"] == "executor":
            errors = self.executor_errors.get(msg["scope"]["node"], [])
            if errors:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "fatal": False, "code": errors.pop(0)}))
                return
        if t == "hello":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "hello", "re": msg["id"], "protocol": 1,
                "capabilities": ["observe", "activity", "executor", "commands"]
                + (["transcript", "message_body"] if self.body_caps else [])
                + (["text_batch"] if self.batch_caps else [])
                + (["read_continuity"] if self.read_scope is not None else [])
                + (["send"] if self.send_mode else []),
                "connection": "c_1", "actor": {
                    "principal": self.principal, "display": "owner", "class": "browser",
                    **({"read_scope": self.read_scope} if self.read_scope is not None else {}),
                },
                "lease_expires_at": NOW_MS + 600000, "server_at": NOW_MS,
                "limits": {"max_client_message_bytes": 16384, "max_server_message_bytes": 262144,
                           "max_json_depth": 16, "subscriptions_per_connection": 16, "tick_interval_ms": self.tick_interval_ms}}))
        elif t == "history":
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "history_page", "re": msg["id"], "retained_from": NOW_MS - 86_400_000, "truncated": False,
                "items": [{"kind": "exchange", "node": n, "event": e} for n, e in HISTORY + self.extra_history]}))
        elif t == "text_batch":
            self.answer_batch(conn, msg)
        elif t in ("message_body", "transcript"):
            with self.cond:
                if self.hold_text:
                    self.held.append((conn, msg))
                    return
            self.answer_text(conn, msg)
        elif t == "prepare" and msg["verb"] == "send":
            target = msg["target"]
            self.prepared[msg["request_id"]] = target["endpoint"]
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_s", "digest": "sha256:" + "c" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": "send", "node": target["node"], "endpoint": target["endpoint"],
                                 "incarnation": target["incarnation"], "state_epoch": target["state_epoch"],
                                 "params": [{"name": "text", "value": msg["params"]["text"]}]}}))
        elif t == "commit" and msg["request_id"] == getattr(self, "unwritten_request", None):
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "receipt", "re": msg["id"], "request_id": msg["request_id"],
                "receipt_id": "r_unwritten", "at": NOW_MS, "outcome": "admitted",
                "executor": {"receipt": {"submission": "not_written"}},
            }))
        elif t == "commit" and msg["request_id"] in self.held_requests:
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "receipt", "re": msg["id"], "request_id": msg["request_id"],
                "receipt_id": "r_reconnected", "at": NOW_MS, "outcome": "effect_unknown", "code": "pending",
            }))
            self.committed_requests.add(msg["request_id"])
        elif t == "lookup" and msg["request_id"] in self.committed_requests:
            request = msg["request_id"]
            pending = self.requests_stay_pending or request not in self.looked_up_requests
            self.looked_up_requests.add(request)
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "receipt", "re": msg["id"], "request_id": request,
                "receipt_id": "r_reconnected", "at": NOW_MS, "lookup": True,
                "outcome": "effect_unknown" if pending else "admitted",
                **({"code": "pending"} if pending else {}),
            }))
        elif t == "lookup" and self.send_mode == "lookup-denied" and msg["request_id"] in self.prepared:
            ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                           "code": "not_found_or_denied", "fatal": False}))
        elif t == "commit" and msg["request_id"] in self.prepared:
            endpoint = self.prepared[msg["request_id"]]
            receipt = {"v": 1, "type": "receipt", "request_id": msg["request_id"], "receipt_id": "r_send", "at": NOW_MS}
            ws_send_text(conn, json.dumps({**receipt, "re": msg["id"], "outcome": "effect_unknown", "code": "pending"}))
            if self.hold_send_commit:
                return
            if self.send_mode == "slow":
                for _ in range(12):
                    ws_send_text(conn, json.dumps({**receipt, "outcome": "effect_unknown", "code": "pending"}))

            def settle():
                with self.cond:
                    ev = self.conn_events.get(conn)
                if ev is None or ev.is_set():
                    return
                if self.send_mode == "refuse":
                    self.send_ws(conn, json.dumps({**receipt, "outcome": "refused", "code": "not_found_or_denied"}))
                    return
                if not self.send_ws(conn, json.dumps({**receipt, "outcome": "admitted",
                                                      "message": {"id": "m-mc", "address": endpoint}})):
                    return
                if ev.wait(0.6):
                    return
                node = endpoint.rsplit("@", 1)[1]
                # The sender is an anonymous label, so the export names no `from` (or `to`, for the reply).
                sent = event(20, NOW - 1, "message_recorded", None, endpoint, "m-mc", "not_recorded", outcome="delivered")
                if not self.push(node, {k: v for k, v in sent.items() if v is not None}, conn=conn):
                    return
                if ev.wait(0.6):
                    return
                reply = event(21, NOW, "reply_recorded", endpoint, None, "m-mc", "not_recorded", reply_id=1, outcome="pushed")
                self.push(node, {k: v for k, v in reply.items() if v is not None}, conn=conn)
            if self.send_mode != "lookup-denied":
                timer = threading.Timer(0.8, settle)
                with self.cond:
                    if conn in self.closed_conns:
                        return
                    self.conn_timers.setdefault(conn, []).append(timer)
                timer.start()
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
            if self.hold_request_commit:
                self.held_requests.add(msg["request_id"])
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_c", "digest": "sha256:" + "d" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": "choose", "node": msg["target"]["node"], "selector": msg["target"]["selector"],
                                 "params": [{"name": k, "value": v} for k, v in msg["params"]["answers"].items()],
                                 "expires_at": NOW + 600}}))
        elif t == "prepare":
            if self.hold_request_commit and msg["verb"] == "decide":
                self.held_requests.add(msg["request_id"])
            if msg["verb"] == "decide":
                params = [{"name": key, "value": msg["params"][key]}
                          for key in ("decision", "tool_label", "expires_at", "approval_ref")]
            elif msg["verb"] == "replace":
                params = [{"name": "reason", "value": msg["params"]["reason"]}]
            else:
                params = []
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_1", "digest": "sha256:" + "b" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": msg["verb"], "node": msg["target"]["node"],
                                 "selector": msg["target"]["selector"],
                                 "params": params}}))
        elif t == "subscribe":
            kind = msg["scope"]["kind"]
            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"], "sub": msg["sub"],
                                           "mode": "snapshot", "stream_epoch": "e1"}))
            snap = {"v": 1, "type": "snapshot", "sub": msg["sub"], "part": 0, "final": True, "stream_epoch": "e1",
                    "cursor": f"{msg['sub']}_c1", "server_at": NOW_MS + 100, "truncated": False, "nodes": []}
            if kind == "fleet":
                if not msg.get("cursor"):
                    self.pushed_endpoints.clear()
                snap["nodes"] = nodes()
                if self.reachable_laptop:
                    for node in snap["nodes"]:
                        if node["node"] == LAP:
                            node.update(status="healthy", delivery="live", last_source_at=NOW_MS - 2000)
            elif kind == "node":
                snap["nodes"] = [n for n in nodes() if n["node"] == msg["scope"]["node"]]
            if kind in ("fleet", "node") and self.pushed_endpoints:
                for node in snap["nodes"]:
                    extra = self.pushed_endpoints.get(node["node"])
                    if extra:
                        by_id = {ep["descriptor"]["id"]: ep for ep in node["endpoints"]}
                        by_id.update(extra)
                        node["endpoints"] = list(by_id.values())
            elif kind == "attention":
                snap["attention"] = [
                    {"id": "att-ops", "kind": "blocked_permission", "node": BOX, "endpoint": OPS,
                     "since": NOW_MS - 120000, "detail": {"delivery": "live"}},
                    {"id": "att-lap", "kind": "node_stale", "node": LAP, "since": NOW_MS - 2_400_000,
                     "detail": {"delivery": "delayed"}},
                ] + self.extra_attention
            elif kind == "executor":
                node = msg["scope"]["node"]
                snap["executor"] = EXECUTOR if node == BOX else {**EXECUTOR, "node": node, "sessions": [], "commands": []}
            ws_send_text(conn, json.dumps(snap))
            if kind == "fleet" and self.read_scope is not None:
                if self.hold_continuity:
                    self.held_continuity = (conn, msg["sub"])
                else:
                    scope = self.continuity_scope if self.continuity_scope is not None else self.read_scope
                    ws_send_text(conn, json.dumps({
                        "v": 1, "type": "continuity_ready", "sub": msg["sub"], "read_scope": scope,
                    }))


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
                fx.register_conn(conn)
                closing = False
                try:
                    while True:
                        op, data = ws_recv_frame(conn)
                        if op is None or op == 0x8:
                            break
                        if op == 0x1 and not closing:
                            msg = json.loads(data)
                            if msg.get("type") == "fixture_close":
                                ws_send_close(conn, 1000, "idle")
                                closing = True
                                continue
                            fx.frames.append(msg)
                            fx.reply(conn, msg)
                except OSError:
                    pass
                finally:
                    fx.close_conn(conn)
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


SHOW_UNAVAILABLE = "sessionStorage.setItem('mc-show-unavailable', '1')"


def open_page(browser, origin, fx, hash_="", unavailable=False, test_clock=False, **ctx):
    """unavailable=True opens the tab with unavailable agents expanded, as a reader who chose to show them."""
    context = browser.new_context(**ctx)
    if unavailable:
        context.add_init_script(SHOW_UNAVAILABLE)
    page = context.new_page()
    if test_clock:
        page.clock.install()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{origin}/{hash_}", wait_until="domcontentloaded")
    page.wait_for_selector("[data-mc-conversations] [data-thread]", timeout=8000)
    page.wait_for_selector(".mc-banner [data-signal='feed'][data-signal-state='connected']", timeout=8000)
    page.errors = errors
    return context, page


def agent_button(page, name):
    return page.locator(".mc-convo-rail [data-agent]").filter(has_text=name)


def select_agent(page, name):
    btn = agent_button(page, name)
    for _ in range(3):
        btn.click()
        if btn.get_attribute("aria-current") == "true":
            return btn
    expect(btn).to_have_attribute("aria-current", "true")
    return btn


def endpoint_button(page, node, endpoint):
    key = json.dumps([node, endpoint], separators=(",", ":"))
    return page.locator(f".mc-convo-rail [data-agent='{key}']")


def cell_names(browser, origin, fx):
    context, page = open_page(browser, origin, fx, unavailable=True)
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
    context, page = open_page(browser, origin, fx, unavailable=True)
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
    context, page = open_page(browser, origin, fx, unavailable=True)
    try:
        expect(page.locator("[data-empty-state='retention']")).to_contain_text(
            "Mission Control keeps history from 2026-11-17 ")
        expect(page.locator("[data-empty-state='retention']")).to_contain_text("Each node also keeps its own window")
        agent_button(page, "release-notes-d4").click()
        expect(page.locator(".mc-timeline [data-empty-state='none']")).to_contain_text("No messages yet")
        page.locator("[data-thread='t:t-docs']").click()
        # The node marks every send not_recorded; an owner who can read text sees it, not "Metadata only".
        expect(page.locator(".mc-timeline .mc-body").first).to_have_text("Review the docs draft before the release notes.")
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
        fx.unwritten_request = prepared[0]["request_id"]
        page.get_by_role("button", name="Confirm interrupt").click()
        expect(page.get_by_text("Nothing was sent", exact=False)).to_be_visible()
        expect(page.get_by_text("Cancel requested", exact=True)).to_have_count(0)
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


def cell_executor_subscription_retry(browser, origin, fx):
    fx.executor_errors = {BOX: ["rate_limited"], WS1: ["forbidden"]}
    start = len(fx.frames)
    context, page = open_page(browser, origin, fx)
    try:
        page.get_by_role("button", name="Requests", exact=True).click()
        def requests(node):
            return [f for f in fx.frames[start:] if f["type"] == "subscribe" and
                    f["scope"] == {"kind": "executor", "node": node}]
        wait_for(lambda: len(requests(BOX)) >= 2, ms=6000, what="executor subscription retry")
        assert len(requests(BOX)) == 2
        assert len(requests(WS1)) == 1
    finally:
        context.close()
        fx.executor_errors.clear()


def reconnect_request(fx, start):
    wait_for(lambda: any(f["type"] == "commit" for f in fx.frames[start:]), what="the original commit")
    commit = next(f for f in fx.frames[start:] if f["type"] == "commit")
    wait_for(lambda: commit["request_id"] in fx.committed_requests, what="the recorded request")
    ws_send_close(fx.conns[-1], 1012, "test reconnect")
    wait_for(lambda: sum(f["type"] == "lookup" for f in fx.frames[start:]) >= 2, ms=15000,
             what="the same-ID lookup and its pending retry")
    commands = [f for f in fx.frames[start:] if f["type"] in ("prepare", "commit", "lookup")]
    assert [f["type"] for f in commands] == ["prepare", "commit", "lookup", "lookup"], commands
    assert all(f["request_id"] == commit["request_id"] for f in commands), commands


def reconnect_approval_row():
    return {
        "session_id": "approval-session", "generation": 1, "team_id": "ops", "harness": "claude",
        "repo_identity": "example/fleet", "base_revision": "b" * 40, "state": "awaiting_approval",
        "ready": True, "address": OPS, "observed_at": NOW_MS - 1000,
        "attention": {"state": "awaiting_approval", "stop_reason": None, "not_supported": [],
                      "refused_permissions": 0, "pending_approval": {
                          "tool_label": "fixture command", "expires_at": NOW + 600, "approval_ref": "approval-1",
                      }},
    }


def cell_decision_reconnect(browser, origin, fx):
    saved = (EXECUTOR["commands"], EXECUTOR["sessions"])
    EXECUTOR["commands"] = ["decide"]
    EXECUTOR["sessions"] = [reconnect_approval_row()]
    fx.hold_request_commit = True
    context, page = open_page(browser, origin, fx)
    try:
        page.get_by_role("button", name="Requests", exact=True).click()
        start = len(fx.frames)
        page.locator("[data-decide-action='approve']").click()
        reconnect_request(fx, start)
        expect(page.get_by_text("Decision recorded", exact=True)).to_be_visible(timeout=10000)

        context.close()
        context, page = open_page(browser, origin, fx)
        page.get_by_role("button", name="Requests", exact=True).click()
        start = len(fx.frames)
        approve = page.locator("[data-decide-action='approve']")
        approve.click()
        wait_for(lambda: any(f["type"] == "commit" and f["request_id"] in fx.committed_requests
                             for f in fx.frames[start:]), what="the recorded request under the first principal")
        fx.principal = "p_2"
        conns = len(fx.conns)
        ws_send_close(fx.conns[-1], 1012, "test principal change")
        wait_for(lambda: len(fx.conns) > conns, ms=15000, what="a fresh connection for the second principal")
        expect(approve).to_be_enabled(timeout=10000)
        assert not [f for f in fx.frames[start:] if f["type"] == "lookup"], "request ID survived a principal change"
    finally:
        context.close()
        EXECUTOR["commands"], EXECUTOR["sessions"] = saved
        fx.hold_request_commit = False
        fx.principal = "p_1"
        fx.held_requests.clear()
        fx.committed_requests.clear()
        fx.looked_up_requests.clear()


def cell_request_lookup_budget(browser, origin, fx):
    saved = (EXECUTOR["commands"], EXECUTOR["sessions"])
    approval = reconnect_approval_row()
    choice = {**approval, "session_id": "budget-choice", "generation": 2, "state": "working", "turn_id": "turn-7",
              "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
              "pending_choice": {"choice_id": "choice-live", "expires_at": NOW + 600, "selects": 2}}
    EXECUTOR["commands"], EXECUTOR["sessions"] = ["choose", "decide"], [approval, choice]
    fx.hold_request_commit = True
    fx.requests_stay_pending = True
    fx.tick_interval_ms = 60_000
    context = browser.new_context()
    page = context.new_page()
    page.clock.install(time=NOW_MS)
    page.clock.pause_at(NOW_MS + 30_000)
    decision_selector = "[data-executor-request*='approval-session']"
    choice_selector = "[data-executor-choice*='budget-choice']"

    def activate(selector, label=None):
        control = page.locator(selector).filter(has_text=label) if label else page.locator(selector)
        expect(control).to_be_enabled()
        assert page.evaluate("""([selector, label]) => {
            const control = Array.from(document.querySelectorAll(selector))
                .find(node => !node.disabled && (!label || node.textContent === label));
            if (!control) return false;
            control.click();
            return true;
        }""", [selector, label]), (selector, label)

    def reconnect(socket, reason):
        with socket.expect_event("close"):
            ws_send_close(fx.conns[-1], 1012, reason)
        with page.expect_websocket() as replacement:
            page.clock.run_for(2_000)
        return replacement.value

    try:
        with page.expect_websocket() as opened:
            page.goto(f"{origin}/#/conversations", wait_until="domcontentloaded")
        socket = opened.value
        activate("button[data-mc-view='requests']")
        decision_row = page.locator(decision_selector)
        choice_row = page.locator(choice_selector)
        start = len(fx.frames)
        activate(f"{decision_selector} [data-decide-action='approve']")
        activate(f"{choice_selector} [data-choice-action='answer']")
        activate(f"{choice_selector} form[data-choice-form] input[value='train']")
        activate(f"{choice_selector} [data-choice-action='submit']")
        activate(f"{choice_selector} [data-choice-action='confirm']")
        wait_for(lambda: len(fx.committed_requests) == 2, what="both recorded requests")
        page.clock.fast_forward(90_000)
        socket = reconnect(socket, "test reconnect")
        wait_for(lambda: fx.looked_up_requests == fx.committed_requests, ms=15000, what="both reconnected lookups")
        expect(decision_row.get_by_text("Decision pending", exact=True)).to_be_visible()
        expect(choice_row.get_by_text("Answer pending", exact=True)).to_be_visible()

        page.clock.fast_forward(31_000)
        expect(decision_row.get_by_text("Decision outcome unknown", exact=True)).to_be_visible()
        expect(choice_row.get_by_text("Answer outcome unknown. Check the session.", exact=True)).to_be_visible()
        expect(decision_row.locator("[data-decide-action='approve']")).to_be_disabled()
        expect(choice_row.locator("[data-choice-action='answer']")).to_have_count(0)
        expired = len(fx.frames)
        page.clock.fast_forward(120_000)
        reconnect(socket, "reconnect after the budget")
        expect(decision_row.get_by_text("Decision outcome unknown", exact=True)).to_be_visible()
        expect(choice_row.get_by_text("Answer outcome unknown. Check the session.", exact=True)).to_be_visible()
        expect(decision_row.get_by_role("button", name="Check status", exact=True)).to_be_enabled()
        expect(choice_row.get_by_role("button", name="Check status", exact=True)).to_be_enabled()
        assert not [f for f in fx.frames[expired:] if f["type"] == "lookup"], "automatic lookup ran after expiry"

        expected = {f["verb"]: f["request_id"] for f in fx.frames[start:] if f["type"] == "prepare"}
        activate(f"{decision_selector} button", "Check status")
        wait_for(lambda: any(f["type"] == "lookup" for f in fx.frames[expired:]), what="the explicit decision lookup")
        activate(f"{choice_selector} button", "Check status")
        wait_for(lambda: sum(f["type"] == "lookup" for f in fx.frames[expired:]) >= 2, what="the explicit choice lookup")
        manual = [f for f in fx.frames[expired:] if f["type"] == "lookup"]
        assert [f["request_id"] for f in manual] == [expected["decide"], expected["choose"]], manual
        commands = [f for f in fx.frames[start:] if f["type"] in ("prepare", "commit")]
        assert len(commands) == 4 and sum(f["type"] == "commit" for f in commands) == 2, commands
        for request_id in fx.committed_requests:
            ws_send_text(fx.conns[-1], json.dumps({
                "v": 1, "type": "receipt", "request_id": request_id,
                "receipt_id": "r_late", "at": NOW_MS, "outcome": "admitted",
            }))
        expect(decision_row.get_by_text("Decision recorded", exact=True)).to_be_visible()
        expect(choice_row.get_by_text("Answer recorded, not yet delivered", exact=True)).to_be_visible()
    finally:
        context.close()
        EXECUTOR["commands"], EXECUTOR["sessions"] = saved
        fx.hold_request_commit = False
        fx.requests_stay_pending = False
        fx.tick_interval_ms = 15_000
        fx.held_requests.clear()
        fx.committed_requests.clear()
        fx.looked_up_requests.clear()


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
    fx.hold_request_commit = True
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
        expect(live.locator('[data-choice-status="receipt"]')).to_have_text("Submitting…")
        reconnect_request(fx, before)
        expect(live.get_by_text("Answer recorded, not yet delivered")).to_be_visible(timeout=10000)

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
        fx.hold_request_commit = False
        fx.held_requests.clear()
        fx.committed_requests.clear()
        fx.looked_up_requests.clear()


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


def wait_rail_laid_out(page):
    page.wait_for_function(
        "() => { const bs = document.querySelectorAll('.mc-convo-rail [data-rail-key]'); "
        "return bs.length > 0 && Array.from(bs).every(b => b.getBoundingClientRect().height > 0); }",
        timeout=8000,
    )


def cell_drawer_touch(browser, origin, fx):
    context, page = open_page(browser, origin, fx, viewport={"width": 820, "height": 1180}, has_touch=True)
    try:
        wait_rail_laid_out(page)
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


def cell_drawer_touch_delayed_layout(browser, origin, fx):
    """Deterministic control: rail is not laid out yet when open_page returns; wait before measuring."""
    context, page = open_page(browser, origin, fx, viewport={"width": 820, "height": 1180}, has_touch=True)
    try:
        page.evaluate(
            "document.body.hidden = true;"
            "setTimeout(() => { document.body.hidden = false; }, 150);"
        )
        wait_rail_laid_out(page)
        heights = page.locator(".mc-convo-rail [data-rail-key]").evaluate_all(
            "bs => bs.map(b => b.getBoundingClientRect().height)")
        assert min(heights) >= 44, heights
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
        # Past every agent row and the unavailable line, onto the first conversation.
        for _ in range(page.locator(".mc-convo-rail [data-agent], .mc-convo-rail [data-unavailable-toggle]").count()):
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
        # Query and read in one call: a re-render between a locator's resolve and its evaluate detaches the
        # element, and a detached element's computed style is empty.
        style = "([sel, prop]) => getComputedStyle(document.querySelector(sel))[prop]"
        assert page.evaluate(style, [".mc-rail-name", "color"]) == "rgb(30, 26, 22)"
        assert page.evaluate(style, [".mc-bubble", "backgroundColor"]) == "rgb(252, 250, 247)"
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
        expect(page.locator(".mc-body").first).to_contain_text("federation tests")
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


def cell_live_textarea(browser, origin, fx):
    fx.send_mode = "admit"
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "xmsg-design-2a").click()
        draft = page.locator("form[data-composer='send'] textarea")
        draft.fill("Keep this draft")
        draft.evaluate("""el => {
            el.focus();
            el.setSelectionRange(2, 6);
            window.originalDraft = el;
            window.originalBanner = document.querySelector(".mc-banner");
        }""")
        page.wait_for_function("() => window.originalBanner !== document.querySelector('.mc-banner')")
        assert draft.evaluate("el => el === window.originalDraft && el === document.activeElement")
        assert draft.evaluate("el => [el.selectionStart, el.selectionEnd]") == [2, 6]
        expect(draft).to_have_value("Keep this draft")
    finally:
        context.close()
        fx.send_mode = None


def cell_send_owner(browser, origin, fx):
    """An owner sends; the composer shows sending, then the receipt, then the reply."""
    fx.send_mode = "slow"
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "xmsg-design-2a").click()
        replies_before = page.locator(".mc-bubble .mc-kind").count()
        composer = page.locator("form[data-composer='send']")
        expect(composer).to_contain_text("Message to this conversation")
        draft = page.get_by_label("Message to this conversation")
        draft.fill("Status of the conversations preview?")
        draft.press("Shift+Enter")
        expect(draft).to_have_value("Status of the conversations preview?\n")
        before = len(fx.frames)
        for shortcut in ({"isComposing": True}, {"keyCode": 229}, {"ctrlKey": True},
                         {"altKey": True}, {"metaKey": True}):
            allowed = draft.evaluate("""(input, init) => {
                const event = new KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true, ...init});
                if (init.keyCode) Object.defineProperty(event, 'keyCode', {value: init.keyCode});
                return input.dispatchEvent(event);
            }""", shortcut)
            assert allowed, f"Composer intercepted {shortcut}"
        draft.dispatch_event("keydown", {"key": "Enter", "repeat": True, "bubbles": True})
        page.evaluate("""() => {
            document.body.dataset.sawUnknown = "false";
            new MutationObserver(() => {
                if (document.querySelector('[data-send-state="unknown"]')) document.body.dataset.sawUnknown = "true";
            }).observe(document.body, {childList: true, subtree: true, attributes: true, attributeFilter: ["data-send-state"]});
        }""")
        assert not any(f.get("verb") == "send" for f in fx.frames[before:]), "IME Enter or a shortcut sent the draft"
        draft.press("Enter")
        status = composer.locator("[data-send-state]")
        expect(status).to_have_attribute("data-send-state", "sending")
        draft.press("Enter")
        expect(status).to_have_attribute("data-send-state", "admitted", timeout=4000)
        expect(status).to_have_attribute("data-message-id", "m-mc")
        assert page.locator("body").get_attribute("data-saw-unknown") == "false"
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


def cell_send_lookup_denied(browser, origin, fx):
    fx.send_mode = "lookup-denied"
    context, page = open_page(browser, origin, fx)
    try:
        agent_button(page, "xmsg-design-2a").click()
        page.get_by_label("Message to this conversation").fill("Synthetic message with an unavailable receipt")
        before = len(fx.frames)
        page.locator("[data-action='Send message']").click()
        expect(page.locator("form[data-composer='send'] [data-send-state]")).to_have_attribute("data-send-state", "unknown")
        sent = [f for f in fx.frames[before:] if f.get("type") in ("prepare", "commit", "lookup")]
        assert [f["type"] for f in sent] == ["prepare", "commit", "lookup"], sent
        assert len({f["request_id"] for f in sent}) == 1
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
    """Without the server's `send`, an owner keeps the read-only note; non-sendable targets stay read-only."""
    context, page = open_page(browser, origin, fx)
    try:
        select_agent(page, "xmsg-design-2a")
        expect(page.locator("[data-composer]")).to_have_text("Read-only: sending from Mission Control is not available yet.")
    finally:
        context.close()
    fx.send_mode = "admit"
    context, page = open_page(browser, origin, fx, unavailable=True)
    try:
        pi_id = f"00000000-0000-4000-8000-000000000099@{WS1}"
        push_endpoint(fx, WS1, pi_id, "pi", "pi-helper", act("idle", NOW - 300))
        select_agent(page, "pi-helper")
        expect(page.locator("form[data-composer='send']")).to_have_count(0)
        expect(page.locator("[data-composer]")).to_have_text("Read-only: sending from Mission Control is not available yet.")
    finally:
        fx.send_mode = None
        context.close()


def cell_send_codex_and_agy(browser, origin, fx):
    """Codex and agy sessions with a delivery path can send via the composer; without one they stay read-only."""
    fx.send_mode = "admit"
    context, page = open_page(browser, origin, fx, unavailable=True)
    try:
        for select_fn, target_id, msg_text in (
            (lambda: agent_button(page, "docs-review-c1").click(), REVIEW, "Send to Codex session"),
            (lambda: endpoint_button(page, LAP, NOLABEL).click(), NOLABEL, "Send to agy session"),
        ):
            select_fn()
            composer = page.locator("form[data-composer='send']")
            expect(composer).to_be_visible()
            draft = page.get_by_label("Message to this conversation")
            before = len(fx.frames)
            draft.fill(msg_text)
            draft.press("Enter")
            status = composer.locator("[data-send-state]")
            expect(status).to_have_attribute("data-send-state", "replied", timeout=4000)
            sent = [f for f in fx.frames[before:] if f.get("type") in ("prepare", "commit")]
            assert [f["type"] for f in sent] == ["prepare", "commit"], sent
            assert sent[0]["target"]["endpoint"] == target_id, sent[0]
        # Codex target with unverified/lost delivery path is refused by the UI before prepare.
        stale_codex = "00000000-0000-4000-8000-000000000098"
        push_endpoint(fx, WS1, stale_codex, "codex", "stale-codex", act("unknown", NOW - 300, reason="unverified"))
        agent_button(page, "stale-codex").click()
        expect(page.locator("form[data-composer='send']")).to_have_count(0)
        assert not page.errors, page.errors
    finally:
        fx.send_mode = None
        context.close()


def reads(fx, start=0, kind=("message_body", "transcript")):
    return [(f["type"], f["node"], f["message_id"]) for f in fx.frames[start:] if f.get("type") in kind]


def wait_for(pred, ms=5000, what="condition"):
    deadline = time.monotonic() + ms / 1000
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


def cell_message_links(browser, origin, fx):
    url = "https://example.test/path?q=one"
    message = (f"See {url}. https://user@example.test/ https://:fixture@example.test/"
               " javascript:alert(1) data:text/plain,(https://inert.test) <img src=x onerror=alert(1)>")
    fx.body_overrides["m-docs"] = message
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        context.route(url, lambda route: route.fulfill(body="Synthetic link target"))
        body = page.locator(".mc-bubble[data-message='msg:m-docs:'] .mc-body")
        expect(body).to_have_text(message)
        expect(body.locator("img")).to_have_count(0)
        expect(body.locator("a")).to_have_count(1)
        link = body.get_by_role("link", name=url)
        expect(link).to_have_attribute("href", url)
        expect(link).to_have_attribute("target", "_blank")
        expect(link).to_have_attribute("rel", "noopener noreferrer")
        with page.expect_popup() as popup:
            link.click()
        expect(popup.value.get_by_text("Synthetic link target")).to_be_visible()
        assert popup.value.evaluate("window.opener === null")
    finally:
        context.close()
        fx.body_overrides.pop("m-docs", None)


def cell_text_owner(browser, origin, fx):
    """An owner sees a send's text and a reply's text without a click, each read once from the right node."""
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        send = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        expect(send.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.")
        page.locator("[data-thread='t:t-fed']").click()
        reply = page.locator(".mc-bubble[data-message='msg:m-fed:1']")
        expect(reply.locator(".mc-body")).to_have_text("Federation tests pass on this branch.")
        expect(page.get_by_role("button", name=re.compile("^(Show (text|reply)|Retry)$"))).to_have_count(0)
        asked = reads(fx, before)
        assert ("message_body", WS1, "m-docs") in asked and ("transcript", BOX, "m-fed") in asked, asked
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_text_sender_node(browser, origin, fx):
    """With no resolvable sender, the text comes from the node that recorded the send, not the first stage's node."""
    context, page = open_page(browser, origin, fx, f"#/conversations/agent/{BOX}/{BUILD}")
    try:
        # The arrival reaches the receiving node first, so stages[0] is not the sender's node: nothing is read yet.
        before = len(fx.frames)
        fx.push(BOX, {k: v for k, v in event(30, NOW - 3, "arrival", None, BUILD, "m-anon", "not_recorded",
                                             outcome="delivered").items() if v is not None})
        send = page.locator(".mc-bubble[data-message='msg:m-anon:']")
        expect(send.locator("[data-text-failure]")).to_have_attribute("data-text-failure", "sender's node not reported")
        page.wait_for_timeout(1500)
        assert not [r for r in reads(fx, before) if r[2] == "m-anon"], reads(fx, before)
        fx.push(WS1, {k: v for k, v in event(31, NOW - 4, "message_recorded", None, BUILD, "m-anon", "not_recorded",
                                             outcome="accepted").items() if v is not None})
        expect(send.locator(".mc-body")).to_have_text("Check the release checklist.")
        asked = [r for r in reads(fx, before) if r[2] == "m-anon"]
        assert asked == [("message_body", WS1, "m-anon")], asked
    finally:
        context.close()


def cell_text_concurrency(browser, origin, fx):
    """At most three reads are in flight, the newest rows on screen go first, and an answer frees one slot."""
    fx.extra_history = [(WS1, event(40 + i, NOW - 60 + i, "message_recorded", ORCH, REVIEW, f"m-x{i}", "not_recorded",
                                    thread_id="t-x", outcome="delivered")) for i in range(1, 7)]
    fx.hold_text = True
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, viewport={"width": 1440, "height": 2400})
    try:
        wait_for(lambda: len(fx.held) >= 3, what="three held reads")
        page.wait_for_timeout(2500)  # two re-renders: no fourth read while three are held
        asked = reads(fx, before)
        assert len(asked) == 3, asked
        assert [r[2] for r in asked] == ["m-x6", "m-x5", "m-x4"], asked
        fx.release(1)
        wait_for(lambda: len(reads(fx, before)) == 4, what="a fourth read after one answer")
        page.wait_for_timeout(1500)
        asked = reads(fx, before)
        assert len(asked) == 4 and asked[3][2] == "m-x3", asked
        fx.hold_text = False
        fx.release()
        expect(page.locator(".mc-bubble[data-message='msg:m-x1:'] .mc-body")).to_have_text("Synthetic text m-x1.", timeout=8000)
    finally:
        fx.reset_text()
        context.close()


def cell_text_cached(browser, origin, fx):
    """A row is read once: re-renders and moving between conversations reuse the cache."""
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        body = page.locator(".mc-bubble[data-message='msg:m-docs:'] .mc-body")
        expect(body).to_have_text("Review the docs draft before the release notes.")
        page.wait_for_timeout(2500)
        assert reads(fx, before) == [("message_body", WS1, "m-docs")], f"re-read across re-renders: {reads(fx, before)[:6]}"
        page.locator("[data-thread='t:t-fed']").click()
        expect(page.locator(".mc-bubble[data-message='msg:m-fed:1'] .mc-body")).to_have_text("Federation tests pass on this branch.")
        page.locator("[data-thread='t:t-docs']").click()
        expect(body).to_have_text("Review the docs draft before the release notes.")
        page.wait_for_timeout(2500)
        asked = reads(fx, before)
        for r in set(asked):
            assert asked.count(r) == 1, f"{r} read {asked.count(r)} times: {asked}"
    finally:
        context.close()


def cell_text_rate_limited(browser, origin, fx):
    """A rate-limited read waits without a failure line, every read backs off, then the text arrives."""
    fx.rate_limit_once = {"m-docs"}
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        send = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        wait_for(lambda: [r for r in reads(fx, before) if r[2] == "m-docs"], what="the first read")
        page.wait_for_timeout(3000)
        expect(send).to_have_attribute("data-text-state", "waiting")
        expect(send.locator("[data-text-failure]")).to_have_count(0)
        assert "rate" not in send.inner_text(), send.inner_text()
        assert len([r for r in reads(fx, before) if r[2] == "m-docs"]) == 1, reads(fx, before)
        expect(send.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=20000)
    finally:
        fx.reset_text()
        context.close()


def cell_control_recovery(browser, origin, fx, mode):
    context = browser.new_context()
    page = context.new_page()
    page.clock.install()
    page.add_init_script("""(() => {
        window.controlCloseCodes = [];
        window.WebSocket = class extends WebSocket {
            constructor(...args) {
                super(...args);
                window.controlSocket ??= this;
                this.addEventListener("message", event => {
                    if (this === window.controlSocket && window.controlSilence) event.stopImmediatePropagation();
                });
                this.addEventListener("close", event => window.controlCloseCodes.push(event.code));
            }
        };
    })()""")
    try:
        with page.expect_websocket() as opened:
            page.goto(f"{origin}/#/conversations/thread/t%3At-docs", wait_until="domcontentloaded")
        expect(page.locator(".mc-bubble").first).to_be_attached()
        conn = fx.conns[-1]
        before = len(fx.conns)
        frame_start = len(fx.frames)
        if mode == "quiet":
            for i in range(4):
                page.clock.fast_forward(15_000)
                with opened.value.expect_event("framereceived", predicate=lambda data: '"tick"' in data):
                    ws_send_text(conn, json.dumps({"v": 1, "type": "tick", "server_at": NOW_MS + i * 15_000}))
            assert len(fx.conns) == before
            assert not opened.value.is_closed()
            return
        with page.expect_websocket(timeout=7000):
            if mode == "clean":
                page.evaluate("""() => window.controlSocket.send(JSON.stringify({type: "fixture_close"}))""")
                page.wait_for_function("() => window.controlCloseCodes[0] === 1000")
            elif mode == "drop":
                conn.shutdown(2)
                page.wait_for_function("() => window.controlCloseCodes[0] === 1006")
            elif mode == "silent":
                page.evaluate("() => { window.controlSilence = true; window.controlSocket.close = () => {}; }")
                page.clock.fast_forward(46_000)
            page.clock.run_for(2_000)
        expect(page.locator(".mc-bubble").first).to_be_attached()
        assert len(fx.conns) == before + 1
        def fleet_subscriptions():
            return [frame for frame in fx.frames[frame_start:]
                    if frame["type"] == "subscribe" and frame["scope"]["kind"] == "fleet"]

        wait_for(fleet_subscriptions, what="the reconnected fleet subscription")
        assert fleet_subscriptions()[0].get("cursor") == "fleet_c1", fleet_subscriptions()
    finally:
        context.close()


def cell_text_reconnect(browser, origin, fx):
    fx.hold_text = True
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        wait_for(lambda: any(msg["message_id"] == "m-docs" for _, msg in fx.held), what="the original read")
        conn = fx.conns[-1]
        fx.hold_text = False
        ws_send_close(conn, 1012, "test reconnect")
        body = page.locator(".mc-bubble[data-message='msg:m-docs:'] .mc-body")
        expect(body).to_have_text("Review the docs draft before the release notes.", timeout=15000)
        assert reads(fx, before).count(("message_body", WS1, "m-docs")) == 2
    finally:
        fx.reset_text()
        context.close()


def cell_text_grant_change(browser, origin, fx):
    """A revocation clears the text and reads nothing on that connection; a scope change drops a read in flight."""
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        send = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        expect(send.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.")
        before = len(fx.frames)
        ws_send_text(fx.conns[-1], json.dumps({"v": 1, "type": "error", "code": "revoked", "fatal": False}))
        expect(send.locator(".mc-body")).not_to_have_text("Review the docs draft before the release notes.")
        page.wait_for_timeout(2500)
        assert not reads(fx, before), reads(fx, before)
        # Positive arm: a new connection whose hello admits the grant reads the text again.
        conns = len(fx.conns)
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: len(fx.conns) > conns, ms=15000, what="a reconnect")
        expect(send.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=15000)
    finally:
        context.close()
    fx.hold_text = True
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-docs")
    try:
        wait_for(lambda: any(m["message_id"] == "m-docs" for _, m in fx.held), what="a held read")
        conns = len(fx.conns)
        ws_send_text(fx.conns[-1], json.dumps({"v": 1, "type": "gap", "sub": "fleet", "reset": True,
                                               "reason": "scope_changed", "unknown_loss": False}))
        fx.hold_text = False
        fx.release()  # the late answer belongs to the old scope
        page.wait_for_timeout(800)
        assert len(fx.conns) == conns and not page.errors, "the gap did not apply on the open connection"
        after_gap = len(fx.frames)
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "snapshot", "sub": "fleet", "part": 0, "final": True, "stream_epoch": "e2",
            "cursor": "fleet_c2", "server_at": NOW_MS + 200, "truncated": False, "nodes": nodes()}))
        send = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        expect(send.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=8000)
        again = [r for r in reads(fx, after_gap) if r[2] == "m-docs"]
        assert again == [("message_body", WS1, "m-docs")], f"no fresh read after the scope change: {reads(fx, before)}"
    finally:
        fx.reset_text()
        context.close()


def cell_4401_lease_continuity(browser, origin, fx):
    """4401 lease_expired keeps rows, draft, and a settling Send when readmitted with the same grant; narrower drops uncovered."""
    full_scope = {
        "epoch": "e1",
        "sources": [
            {"node": WS1, "via_hub": None, "origin": WS1},
            {"node": BOX, "via_hub": None, "origin": BOX},
        ],
        "witnesses": [
            {"endpoint": OPS, "state_epoch": "e1", "incarnation": 1},
            {"endpoint": REVIEW, "state_epoch": "e1", "incarnation": 1},
            {"endpoint": QUIET, "state_epoch": "e1", "incarnation": 1},
        ],
        "observe": [{"kind": "fleet"}],
        "body": [{"kind": "fleet"}],
        "reply": [{"kind": "fleet"}],
    }
    narrow_scope = {
        "epoch": "e1",
        "sources": [
            {"node": WS1, "via_hub": None, "origin": WS1},
        ],
        "witnesses": [
            {"endpoint": REVIEW, "state_epoch": "e1", "incarnation": 1},
            {"endpoint": QUIET, "state_epoch": "e1", "incarnation": 1},
        ],
        "observe": [{"kind": "node", "node": WS1}],
        "body": [{"kind": "node", "node": WS1}],
        "reply": [{"kind": "node", "node": WS1}],
    }
    # Part 1: no-prior-proof + missing-new-proof discards cached text on 4401 readmission.
    fx.read_scope = None
    context, page = open_page(browser, origin, fx, f"#/conversations/agent/{WS1}/{REVIEW.replace('@', '%40')}")
    try:
        send_row = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        expect(send_row.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=8000)
        fx.hold_text = True
        conns = len(fx.conns)
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: len(fx.conns) > conns, ms=15000, what="4401 unproved reconnect")
        expect(send_row).not_to_contain_text("Review the docs draft before the release notes.", timeout=5000)
    finally:
        fx.reset_text()
        context.close()

    # Part 2: same-principal consistent hello, held continuity_ready intermediate render, narrower final proof, principal replacement.
    fx.send_mode = "ok"
    fx.hold_send_commit = True
    fx.read_scope = full_scope
    fx.continuity_scope = None
    fx.hold_continuity = False
    fx.held_continuity = None
    fx.principal = "p_1"
    context, page = open_page(browser, origin, fx, f"#/conversations/agent/{BOX}/{OPS.replace('@', '%40')}")
    try:
        box = page.get_by_label("Message to this conversation")
        box.fill("Settling send across 4401")
        page.locator("[data-action='Send message']").click()
        expect(page.locator("form[data-composer='send'] [data-send-state]")).to_have_attribute("data-send-state", "sending", timeout=5000)

        agent_button(page, "docs-review-c1").click()
        send_row = page.locator(".mc-bubble[data-message='msg:m-docs:']")
        expect(send_row.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=8000)

        agent_button(page, "release-notes-d4").click()
        draft = page.get_by_label("Message to this conversation")
        draft.fill("Keep this draft across 4401")

        # Readmit with the SAME principal and SAME read_scope after 4401 lease_expired.
        conns = len(fx.conns)
        before_4401 = len(fx.frames)
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: len(fx.conns) > conns, ms=15000, what="4401 lease_expired reconnect")
        wait_for(lambda: any(m.get("type") == "lookup" for m in fx.frames[before_4401:]), ms=15000, what="send lookup reconcile")
        expect(draft).to_have_value("Keep this draft across 4401")
        replayed = [m for m in fx.frames[before_4401:] if m.get("type") in ("prepare", "commit")]
        assert not replayed, f"settling Send must not replay across 4401: {replayed}"
        agent_button(page, "docs-review-c1").click()
        expect(send_row.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=5000)
        assert not [r for r in reads(fx, before_4401) if r[2] == "m-docs"], f"m-docs re-read across 4401: {reads(fx, before_4401)}"
        agent_button(page, "fleet-ops-e2").click()
        expect(page.locator("form[data-composer='send'] [data-send-state]")).to_have_attribute("data-send-state", "sending", timeout=5000)

        # Classic surface (Channel / legacy row renderer): load m-fed reply, hold continuity_ready, assert
        # intermediate render hides cached transcript, then release continuity_ready (same-scope WS1+BOX).
        page.locator("button[data-mc-view='channel']").click()
        page.wait_for_selector("[data-mc-channel='true']", timeout=5000)
        fed_btn = page.locator("[data-transcript-load='true'][data-transcript-message='m-fed']").first
        fed_btn.click()
        expect(page.locator("[data-mc-channel='true']")).to_contain_text("Federation tests pass on this branch.", timeout=5000)
        fx.hold_continuity = True
        fx.continuity_scope = None
        fx.held_continuity = None
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: fx.held_continuity is not None, ms=15000, what="4401 classic intermediate snapshot")
        expect(page.locator("[data-mc-channel='true']")).not_to_contain_text("Federation tests pass on this branch.", timeout=5000)
        conn_ch, sub_ch = fx.held_continuity
        fx.hold_continuity = False
        ws_send_text(conn_ch, json.dumps({
            "v": 1, "type": "continuity_ready", "sub": sub_ch, "read_scope": full_scope,
        }))
        expect(page.locator("[data-mc-channel='true']")).to_contain_text("Federation tests pass on this branch.", timeout=5000)
        page.locator("button[data-mc-view='conversations']").click()

        # Hold continuity_ready after a consistent hello (full_scope), assert intermediate render hides protected text
        # and defers lookup, then narrow final continuity_ready to narrow_scope (BOX/OPS dropped, WS1/REVIEW+QUIET kept).
        agent_button(page, "docs-review-c1").click()
        expect(send_row.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=5000)
        conns = len(fx.conns)
        before_narrow = len(fx.frames)
        fx.hold_continuity = True
        fx.continuity_scope = narrow_scope
        fx.held_continuity = None
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: fx.held_continuity is not None, ms=15000, what="4401 intermediate snapshot before continuity_ready")
        expect(send_row).not_to_contain_text("Review the docs draft before the release notes.", timeout=5000)
        assert not any(m.get("type") == "lookup" for m in fx.frames[before_narrow:]), "lookup ran before continuity_ready"
        assert not [r for r in reads(fx, before_narrow) if r[2] == "m-docs"], "read sent before continuity_ready"

        conn_c, sub_c = fx.held_continuity
        fx.hold_continuity = False
        ws_send_text(conn_c, json.dumps({
            "v": 1, "type": "continuity_ready", "sub": sub_c, "read_scope": narrow_scope,
        }))
        expect(agent_button(page, "fleet-ops-e2")).to_have_count(0, timeout=5000)
        expect(send_row.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=5000)
        assert not [r for r in reads(fx, before_narrow) if r[2] == "m-docs"], f"m-docs re-read across narrower 4401: {reads(fx, before_narrow)}"
        agent_button(page, "release-notes-d4").click()
        expect(draft).to_have_value("Keep this draft across 4401")

        # Missing/null final continuity_ready proof drops unproved caches and resumes fresh reads.
        conns = len(fx.conns)
        before_null_final = len(fx.frames)
        fx.hold_continuity = True
        fx.held_continuity = None
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: fx.held_continuity is not None, ms=15000, what="4401 before null final proof")
        conn_nf, sub_nf = fx.held_continuity
        fx.hold_continuity = False
        ws_send_text(conn_nf, json.dumps({
            "v": 1, "type": "continuity_ready", "sub": sub_nf, "read_scope": None,
        }))
        agent_button(page, "docs-review-c1").click()
        expect(send_row.locator(".mc-body")).to_have_text("Review the docs draft before the release notes.", timeout=5000)
        assert [r for r in reads(fx, before_null_final) if r[2] == "m-docs"] == [("message_body", WS1, "m-docs")], \
            f"expected fresh body read after null final proof: {reads(fx, before_null_final)}"

        # Principal replacement clears drafts.
        conns = len(fx.conns)
        fx.principal = "p_2"
        fx.continuity_scope = None
        ws_send_close(fx.conns[-1], 4401, "lease_expired")
        wait_for(lambda: len(fx.conns) > conns, ms=15000, what="principal replacement reconnect")
        agent_button(page, "release-notes-d4").click()
        expect(draft).to_have_value("", timeout=5000)
    finally:
        fx.send_mode = None
        fx.hold_send_commit = False
        fx.read_scope = None
        fx.continuity_scope = None
        fx.hold_continuity = False
        fx.held_continuity = None
        fx.principal = "p_1"
        context.close()


def cell_text_reasons(browser, origin, fx):
    """Unreadable text says why on one muted line; only a transient failure offers Retry."""
    fx.extra_history = [
        (WS1, event(50, NOW - 50, "message_recorded", ORCH, REVIEW, "m-gone", "not_recorded", thread_id="t-r", outcome="delivered")),
        (WS1, event(51, NOW - 49, "message_recorded", ORCH, REVIEW, "m-deny", "not_recorded", thread_id="t-r", outcome="delivered")),
        (WS1, event(52, NOW - 48, "message_recorded", ORCH, REVIEW, "m-down", "not_recorded", thread_id="t-r", outcome="delivered")),
    ]
    fx.text_errors = {"m-deny": "forbidden", "m-down": "unavailable"}
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-r", unavailable=True)
    try:
        row = lambda mid: page.locator(f".mc-bubble[data-message='msg:{mid}:']")  # noqa: E731
        for mid, why, retry in (("m-gone", "text not retained", 0), ("m-deny", "not permitted", 0),
                                ("m-down", "node unreachable", 1)):
            line = row(mid).locator("[data-text-failure]")
            expect(line).to_have_attribute("data-text-failure", why)
            expect(line).to_have_class(re.compile(r"\bmc-body-meta\b"))
            expect(row(mid).locator("[data-text-retry]")).to_have_count(retry)
        # A stale node is not read until asked; Retry reads it.
        page.locator(".mc-convo-rail [data-agent]").filter(has_text="travel-notes-f9").click()
        travel = page.locator(".mc-bubble[data-message='msg:m-travel:']")
        expect(travel.locator("[data-text-failure]")).to_have_attribute("data-text-failure", "node unreachable")
        assert not [r for r in reads(fx) if r[2] == "m-travel"], "a stale node was read without Retry"
        fx.text_errors = {}
        travel.locator("[data-text-retry]").click()
        expect(travel.locator("[data-text-failure]")).to_have_attribute("data-text-failure", "text not retained")
        page.locator("[data-thread='t:t-r']").click()
        row("m-down").locator("[data-text-retry]").click()
        expect(row("m-down").locator(".mc-body")).to_have_text("Synthetic text m-down.")
    finally:
        fx.reset_text()
        context.close()


def cell_text_selection(browser, origin, fx):
    """Loaded text keeps its place and the reader's selection through the once-a-second re-render."""
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed", test_clock=True, viewport={"width": 1440, "height": 1100})
    try:
        body = page.locator(".mc-bubble[data-message='msg:m-fed:'] .mc-body")
        reply = page.locator(".mc-bubble[data-message='msg:m-fed:1'] .mc-body")
        expect(body).to_contain_text("federation tests")
        expect(reply).to_contain_text("Federation tests pass")
        box = body.bounding_box()
        page.evaluate("""() => {
          const t = document.querySelector(".mc-bubble[data-message='msg:m-fed:'] .mc-body").firstChild;
          getSelection().setBaseAndExtent(t, 4, t, 27);
        }""")
        page.clock.run_for(2500)
        assert page.evaluate("getSelection().toString()") == "the federation tests on", page.evaluate("getSelection().toString()")
        assert body.bounding_box() == box, (box, body.bounding_box())
        # A drag-select spans ticks: while a button is held the tick does not rebuild the DOM, and it resumes
        # on release. The cell counts the rebuilds; a dragged selection read back proved host-dependent.
        page.evaluate("""() => {
          window.__renders = 0;
          const observer = new MutationObserver(() => window.__renders++);
          observer.observe(document.getElementById("mc-live"), { childList: true });
          window.addEventListener("pointerdown", () => {
            observer.takeRecords();
            window.__renders = 0;
          }, { capture: true, once: true });
        }""")
        page.clock.run_for(1000)
        assert page.evaluate("window.__renders") > 0, "the pre-press tick must be observed"
        page.mouse.move(box["x"] + 2, box["y"] + box["height"] / 2)
        page.mouse.down()
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, steps=4)
        page.clock.run_for(2500)
        held = page.evaluate("window.__renders")
        page.mouse.up()
        page.clock.run_for(1500)
        assert held == 0, f"{held} re-renders while the button was held"
        assert page.evaluate("window.__renders") > 0, "the tick did not resume after the release"
    finally:
        context.close()


def cell_text_reply_exact(browser, origin, fx):
    """A reply row shows only its own reply: a seq missing from the loaded page reads as a placeholder."""
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed")
    try:
        expect(page.locator(".mc-bubble[data-message='msg:m-fed:1'] .mc-body")).to_have_text("Federation tests pass on this branch.")
        # A second reply whose seq the node's page (seq 1 only) does not hold.
        fx.push(BOX, event(13, NOW - 1, "reply_recorded", BUILD, ORCH, "m-fed", "retained_at_capture",
                           thread_id="t-fed", reply_id=2, outcome="pushed"))
        other = page.locator(".mc-bubble[data-message='msg:m-fed:2']")
        expect(other.locator("[data-text-failure]")).to_have_attribute("data-text-failure", "This reply is not on the loaded page")
        expect(other).not_to_contain_text("Federation tests pass on this branch.")
        expect(other.locator("[data-text-retry]")).to_have_count(0)
    finally:
        context.close()


def cell_text_batch(browser, origin, fx):
    """With `text_batch`, the rows of a page are read in one request: no per-row read, each row's own text,
    a reply by its exact seq, and a seq the node does not retain as its own reason."""
    fx.batch_caps = True
    fx.extra_history = [(WS1, event(40 + i, NOW - 60 + i, "message_recorded", ORCH, REVIEW, f"m-x{i}", "not_recorded",
                                    thread_id="t-x", outcome="delivered")) for i in range(1, 7)]
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed", viewport={"width": 1440, "height": 2400})
    try:
        expect(page.locator(".mc-bubble[data-message='msg:m-fed:1'] .mc-body")).to_have_text("Federation tests pass on this branch.")
        expect(page.locator(".mc-bubble[data-message='msg:m-fed:'] .mc-body")).to_have_text(
            "Run the federation tests on this branch. Reply with any failures.")
        page.wait_for_timeout(1500)
        batches = [f for f in fx.frames[before:] if f.get("type") == "text_batch"]
        assert reads(fx, before) == [], f"per-row reads beside text_batch: {reads(fx, before)}"
        assert len(batches) == 1, f"one page, one request: {len(batches)} text_batch frames"
        items = batches[0]["items"]
        assert {"node": BOX, "message_id": "m-fed", "seq": 1} in items, items
        assert {"node": WS1, "message_id": "m-fed"} in items, items
        fx.push(BOX, event(13, NOW - 1, "reply_recorded", BUILD, ORCH, "m-fed", "retained_at_capture",
                           thread_id="t-fed", reply_id=2, outcome="pushed"))
        other = page.locator(".mc-bubble[data-message='msg:m-fed:2']")
        expect(other.locator("[data-text-failure]")).to_have_attribute(
            "data-text-failure", "Reply text purged or not retained at its node")
        expect(other).not_to_contain_text("Federation tests pass on this branch.")
        late = [f for f in fx.frames[before:] if f.get("type") == "text_batch"][1:]
        assert [i for f in late for i in f["items"]] == [{"node": BOX, "message_id": "m-fed", "seq": 2}], late
        assert not page.errors, page.errors
    finally:
        fx.batch_caps = False
        fx.reset_text()
        context.close()


def cell_text_watchdog(browser, origin, fx):
    """A lost batch response retries the visible rows exactly once."""
    fx.batch_caps = True
    fx.drop_text_batch_once = True
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed")
    try:
        expect(page.locator(".mc-bubble[data-message='msg:m-fed:1'] .mc-body")).to_have_text(
            "Federation tests pass on this branch.", timeout=22000)
        batches = [f for f in fx.frames[before:] if f.get("type") == "text_batch"]
        assert len(batches) == 2, batches
        assert batches[0]["id"] != batches[1]["id"]
        assert batches[0]["items"] == batches[1]["items"]
        assert not page.errors, page.errors
    finally:
        fx.batch_caps = False
        fx.drop_text_batch_once = False
        fx.reset_text()
        context.close()



def assert_mixed_version_rows(page, fx, before, row, direct_mid):
    expect(row("relay")).to_contain_text("Selected reply")
    expect(row("old")).to_contain_text("does not support batched text")
    expect(row("expired")).to_be_visible()
    expect(row("expired").get_by_role("button", name="Load text")).to_have_count(0)
    batches = [item for f in fx.frames[before:] if f.get("type") == "text_batch" for item in f["items"]]
    assert any(i["node"] == WS1 and i["message_id"] == direct_mid and "seq" not in i for i in batches), batches
    assert {"node": BOX, "message_id": "m-version-relay", "seq": 2} in batches
    def legacy():
        return [{k: v for k, v in f.items() if k not in ("v", "id")} for f in fx.frames[before:]
                if f.get("type") in ("message_body", "transcript")]
    assert not legacy(), legacy()
    row("old").get_by_role("button", name="Load text").click()
    expect(row("old")).to_contain_text("Selected reply")
    expect(row("old")).not_to_contain_text("Wrong reply")
    row("denied").get_by_role("button", name="Load text").click()
    expect(row("denied").get_by_role("button", name="Load text")).to_have_count(0)
    page.wait_for_timeout(200)
    expect(row("denied").get_by_role("button", name="Load text")).to_have_count(0)
    assert legacy() == [{"type": "transcript", "node": LAP, "message_id": f"m-version-{name}", "after": 1}
                        for name in ("old", "denied")], legacy()


def cell_text_mixed_versions(browser, origin, fx):
    fx.batch_caps = True
    fx.reachable_laptop = True
    fx.extra_history = [(BOX if name == "relay" else LAP, event(910 + i, NOW - 8 + i, "reply_recorded",
                         BUILD if name == "relay" else TRAVEL, ORCH,
                         "m-version-" + name, "retained_at_capture", thread_id="t-fed", reply_id=2,
                         outcome="pushed")) for i, name in enumerate(("relay", "old", "denied", "expired"))]
    before = len(fx.frames)
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed",
                              viewport={"width": 1440, "height": 2400})
    try:
        def row(name):
            return page.locator(f"[data-message='msg:m-version-{name}:2']")
        assert_mixed_version_rows(page, fx, before, row, "m-fed")
    finally:
        context.close()
        fx.batch_caps = False
        fx.reachable_laptop = False
        fx.reset_text()


def cell_text_mixed_sequences(browser, origin, fx):
    fx.batch_caps = True
    def reply(seq):
        return event(850 + seq, NOW - 5 + seq, "reply_recorded", BUILD, ORCH, "m-mixed",
                     "retained_at_capture", thread_id="t-fed", reply_id=seq, outcome="pushed")
    fx.extra_history = [(BOX, reply(1)), (BOX, reply(2))]
    context, page = open_page(browser, origin, fx, "#/conversations/thread/t%3At-fed",
                              viewport={"width": 1440, "height": 2400})
    try:
        target = lambda seq: page.locator(f".mc-bubble[data-message='msg:m-mixed:{seq}']")
        expect(target(1).locator("[data-text-failure]")).to_have_attribute("data-text-failure", "node unreachable")
        expect(target(2)).to_contain_text("Mixed reply 2")
        before = len(fx.frames)
        fx.push(BOX, reply(3))
        page.evaluate("""document.querySelector("[data-message='msg:m-mixed:3']")?.scrollIntoView()""")
        expect(target(3)).to_contain_text("Mixed reply 3")
        queries = [i for frame in fx.frames[before:] if frame.get("type") == "text_batch" for i in frame["items"]]
        assert queries == [{"node": BOX, "message_id": "m-mixed", "seq": 3}], queries
        expect(target(1).locator("[data-text-failure]")).to_have_count(1)
        expect(target(2).locator("[data-text-failure]")).to_have_count(0)
        expect(target(3).locator("[data-text-failure]")).to_have_count(0)
    finally:
        context.close()
        fx.batch_caps = False
        fx.reset_text()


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


MARK = "sel => { const es = [...document.querySelectorAll(sel)]; es.forEach(e => { e.mcMark = true; }); return es.length; }"
# How many of the elements now matching sel carry the mark, and how many match.
MARKED = "sel => { const es = [...document.querySelectorAll(sel)]; return [es.filter(e => e.mcMark).length, es.length]; }"
RAIL_ROWS = ".mc-convo-rail li[data-keep]"
WS_ROWS = ".mc-ws-rail li[data-keep]"


def push_endpoint(fx, node, eid, harness, label, activity):
    desc = {"id": eid, "node": node, "kind": "instance", "harness": harness,
            "state": "registered", "label": label}
    fx.pushed_endpoints.setdefault(node, {})[eid] = {"descriptor": desc, "activity": activity}
    fx.seq += 1
    ws_send_text(fx.conns[-1], json.dumps({
        "v": 1, "type": "event", "sub": "fleet", "seq": fx.seq, "cursor": f"c{fx.seq}", "at": NOW_MS,
        "delta": {"kind": "endpoint_upserted", "node": node, "activity": activity,
                  "descriptor": desc}}))


def cell_stable_rows(browser, origin, fx):
    """Five ticks with unchanged data keep every agent row's node; the banner, unkeyed, is rebuilt (the
    control that the ticks ran), and a relative time updates its own text node in place."""
    context, page = open_page(browser, origin, fx)
    try:
        page.wait_for_timeout(1200)
        rows = page.evaluate(MARK, RAIL_ROWS)
        assert rows >= 5, rows
        page.evaluate(MARK, ".mc-banner")
        page.wait_for_timeout(5500)
        assert page.evaluate(MARKED, RAIL_ROWS) == [rows, rows], page.evaluate(MARKED, RAIL_ROWS)
        assert page.evaluate(MARKED, ".mc-banner") == [0, 1], "no tick ran: the banner was never rebuilt"
        page.locator("[data-mc-view='workspace']").click()
        page.wait_for_selector(WS_ROWS)
        page.wait_for_timeout(1200)
        rows = page.evaluate(MARK, WS_ROWS)
        # A seconds-granular age, so five ticks must change it.
        live = "[...document.querySelectorAll('.mc-ws-rail [data-ws-agent] [data-live]')].find(e => /\\d+s$/.test(e.textContent)).firstChild"
        before = page.evaluate(f"() => {{ const t = {live}; t.mcMark = true; return t.data; }}")
        page.wait_for_timeout(5500)
        assert page.evaluate(MARKED, WS_ROWS) == [rows, rows], page.evaluate(MARKED, WS_ROWS)
        after = page.evaluate("() => { const e = [...document.querySelectorAll('.mc-ws-rail [data-ws-agent] [data-live]')]"
                              ".map(e => e.firstChild).find(t => t.mcMark); return e ? [true, e.data] : [false, null]; }")
        assert after[0] and after[1] != before, ("the relative time did not update in place", before, after)
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_stable_one_row(browser, origin, fx):
    """One agent's state changes: that row alone is replaced; every other row keeps its node."""
    context, page = open_page(browser, origin, fx)
    try:
        page.wait_for_timeout(1200)
        rows = page.evaluate(MARK, RAIL_ROWS)
        key = json.dumps(["agent", WS1, REVIEW], separators=(",", ":"))
        push_endpoint(fx, WS1, REVIEW, "codex", "docs-review-c1", act("idle", NOW - 300, reason="scheduled_wake"))
        expect(agent_button(page, "docs-review-c1")).to_contain_text("idle, scheduled wake")
        page.wait_for_timeout(2200)
        marks = page.evaluate("""([sel, key]) => [...document.querySelectorAll(sel)]
            .map(e => [e.dataset.keep, e.mcMark === true])""", [RAIL_ROWS, key])
        assert len(marks) == rows, marks
        assert [k for k, m in marks if not m] == [key], marks
    finally:
        context.close()


def cell_stable_focus_scroll(browser, origin, fx):
    """A focused agent row and the page's scroll position survive the ticks."""
    context, page = open_page(browser, origin, fx, viewport={"width": 1180, "height": 420})
    try:
        page.wait_for_timeout(1200)
        b = agent_button(page, "nix-config-b5")
        b.evaluate("e => { e.mcMark = true; e.focus(); }")
        page.evaluate("window.scrollTo(0, 120)")
        y = page.evaluate("scrollY")
        assert y > 0, "the page does not scroll at this size"
        page.wait_for_timeout(3500)
        assert page.evaluate("document.activeElement.mcMark === true"), "focus moved to another node"
        assert page.evaluate("scrollY") == y, (y, page.evaluate("scrollY"))
    finally:
        context.close()


TREE_ITEMS = ".mc-tree-item[data-keep]"
TREE_LINES = ".mc-tree-line[data-keep]"


def open_fleet_with_session(browser, origin, fx, **kw):
    context, page = open_page(browser, origin, fx, **kw)
    page.locator("[data-mc-view='roster']").click()
    page.wait_for_selector(TREE_ITEMS)
    # Expand workstation node if collapsed so endpoint rows are visible, then select an endpoint.
    node_key = json.dumps(["node", WS1], separators=(",", ":"))
    node_row = page.locator(f".mc-tree-item[data-tree-key='{node_key}']")
    if node_row.get_attribute("aria-expanded") == "false":
        node_row.locator("> .mc-tree-line").click()
    ep_key = json.dumps(["endpoint", WS1, ORCH], separators=(",", ":"))
    page.locator(f".mc-tree-item[data-tree-key='{ep_key}'] > .mc-tree-line").click()
    expect(page.locator("[data-session-panel='endpoint']")).to_be_visible()
    return context, page


def cell_fleet_stable_rows(browser, origin, fx):
    """Five ticks with unchanged data keep Fleet tree rows and session panel nodes; relative times update in place."""
    context, page = open_fleet_with_session(browser, origin, fx)
    try:
        page.wait_for_timeout(1200)
        items = page.evaluate(MARK, TREE_ITEMS)
        lines = page.evaluate(MARK, TREE_LINES)
        assert items >= 4 and lines == items, (items, lines)
        panel_parts = page.evaluate(MARK, "[data-session-panel='endpoint'], [data-session-panel='endpoint'] [data-keep='act']")
        assert panel_parts == 2, panel_parts
        page.evaluate(MARK, ".mc-banner")
        before = page.evaluate("""() => {
            const t = document.querySelector("[data-session-panel='endpoint'] [data-keep='act'] [data-live]")?.firstChild;
            if (!t) return null;
            t.mcMark = true;
            return t.data;
        }""")
        assert before is not None
        page.wait_for_timeout(5500)
        assert page.evaluate(MARKED, TREE_ITEMS) == [items, items], page.evaluate(MARKED, TREE_ITEMS)
        assert page.evaluate(MARKED, TREE_LINES) == [lines, lines], page.evaluate(MARKED, TREE_LINES)
        assert page.evaluate(MARKED, "[data-session-panel='endpoint'], [data-session-panel='endpoint'] [data-keep='act']") == [2, 2]
        assert page.evaluate(MARKED, ".mc-banner") == [0, 1], "no tick ran: the banner was never rebuilt"
        after = page.evaluate("""() => {
            const t = document.querySelector("[data-session-panel='endpoint'] [data-keep='act'] [data-live]")?.firstChild;
            return t ? [t.mcMark === true, t.data] : [false, null];
        }""")
        assert after[0] and after[1] != before, ("session panel relative time did not update in place", before, after)
    finally:
        context.close()


def cell_fleet_stable_one_row(browser, origin, fx):
    """One endpoint changes in Fleet view: only its tree line is replaced; every other row keeps its node."""
    context, page = open_fleet_with_session(browser, origin, fx)
    try:
        page.wait_for_timeout(1200)
        lines = page.evaluate(MARK, TREE_LINES)
        ep_key = json.dumps(["endpoint", WS1, REVIEW], separators=(",", ":"))
        line_keep = f"line:{ep_key}"
        push_endpoint(fx, WS1, REVIEW, "codex", "docs-review-c1", act("idle", NOW - 300, reason="scheduled_wake"))
        expect(page.locator(f".mc-tree-item[data-tree-key='{ep_key}']")).to_contain_text("idle")
        page.wait_for_timeout(2200)
        marks = page.evaluate("""sel => [...document.querySelectorAll(sel)]
            .map(e => [e.dataset.keep, e.mcMark === true])""", TREE_LINES)
        assert len(marks) == lines, marks
        assert [k for k, m in marks if not m] == [line_keep], marks
    finally:
        context.close()


def cell_fleet_stable_focus_scroll(browser, origin, fx):
    """Focused Fleet tree row and page scroll position survive ticks."""
    context, page = open_fleet_with_session(browser, origin, fx, viewport={"width": 1180, "height": 420})
    try:
        page.wait_for_timeout(1200)
        ep_key = json.dumps(["endpoint", WS1, ORCH], separators=(",", ":"))
        row = page.locator(f".mc-tree-item[data-tree-key='{ep_key}']")
        row.evaluate("e => { e.mcMark = true; e.focus(); }")
        page.evaluate("window.scrollTo(0, 120)")
        y = page.evaluate("scrollY")
        assert y > 0, "the page does not scroll at this size"
        page.wait_for_timeout(3500)
        assert page.evaluate("document.activeElement.mcMark === true"), "focus moved to another node"
        assert page.evaluate("scrollY") == y, (y, page.evaluate("scrollY"))

        # Insert a sibling into the open WS1 branch, arrow to it before the next tick, and verify it is the only tabindex=0.
        new_ep = f"8a9b0c10-9999-4c2d-8a41-0b5d2e7f9c99@{WS1}"
        new_key = json.dumps(["endpoint", WS1, new_ep], separators=(",", ":"))
        quiet_key = json.dumps(["endpoint", WS1, QUIET], separators=(",", ":"))
        quiet_row = page.locator(f".mc-tree-item[data-tree-key='{quiet_key}']")
        quiet_row.focus()
        push_endpoint(fx, WS1, new_ep, "claude", "new-sibling-e3", act("idle", NOW - 10))
        new_row = page.locator(f".mc-tree-item[data-tree-key='{new_key}']")
        new_row.wait_for(timeout=5000)
        page.keyboard.press("ArrowDown")
        snap = page.evaluate("""() => {
            const tree = document.querySelector("[role='tree'][aria-label='Fleet']");
            const tabs = [...tree.querySelectorAll("[data-tree-key][tabindex='0']")].map(e => e.dataset.treeKey);
            return [document.activeElement?.dataset?.treeKey ?? null, tabs];
        }""")
        assert snap == [new_key, [new_key]], snap
    finally:
        context.close()


def cell_unavailable_hidden(browser, origin, fx):
    """Ended, stale and unreachable agents are hidden by default, behind one line that says how many."""
    context, page = open_page(browser, origin, fx)
    try:
        rail = page.locator(".mc-convo-rail")
        expect(rail).to_contain_text("xmsg-design-2a")
        toggle = rail.locator("[data-unavailable-toggle]")
        expect(toggle).to_have_attribute("data-unavailable-toggle", "2")
        expect(toggle).to_have_text("2 unavailable (show)")
        expect(toggle).to_have_attribute("aria-expanded", "false")
        expect(rail.locator("[data-agent]")).to_have_count(5)
        expect(endpoint_button(page, LAP, TRAVEL)).to_have_count(0)
        expect(endpoint_button(page, LAP, NOLABEL)).to_have_count(0)
        page.locator("[data-mc-view='workspace']").click()
        expect(page.locator(".mc-ws-rail [data-unavailable-toggle]")).to_have_text("2 unavailable (show)")
        expect(page.locator("[data-fleet-freshness]")).to_contain_text("Showing 5 of 7 sessions")
    finally:
        context.close()


def cell_unavailable_toggle(browser, origin, fx):
    """The line expands in place, and the tab, not the browser, remembers it."""
    context, page = open_page(browser, origin, fx)
    try:
        rail = page.locator(".mc-convo-rail")
        rail.locator("[data-unavailable-toggle]").click()
        expect(rail.locator("[data-unavailable-toggle]")).to_have_text("2 unavailable (hide)")
        expect(rail.locator("[data-unavailable-toggle]")).to_have_attribute("aria-expanded", "true")
        expect(agent_button(page, "travel-notes-f9")).to_be_visible()
        expect(rail.locator("[data-agent]")).to_have_count(7)
        assert page.evaluate("document.activeElement.dataset.unavailableToggle") == "2", "focus left the toggle"
        page.reload(wait_until="domcontentloaded")
        expect(agent_button(page, "travel-notes-f9")).to_be_visible()
    finally:
        context.close()
    context, page = open_page(browser, origin, fx)
    try:
        expect(page.locator(".mc-convo-rail [data-unavailable-toggle]")).to_have_text("2 unavailable (show)")
        expect(agent_button(page, "travel-notes-f9")).to_have_count(0)
    finally:
        context.close()


def cell_unavailable_blocked_session_storage(browser, origin, fx):
    """Blocked sessionStorage does not crash rendering or clicking the unavailable toggle."""
    context = browser.new_context()
    context.add_init_script(
        "Object.defineProperty(window, 'sessionStorage', { get() { throw new DOMException('blocked', 'SecurityError'); } });"
    )
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    try:
        page.goto(f"{origin}/", wait_until="domcontentloaded")
        page.wait_for_selector("[data-mc-conversations] [data-thread]", timeout=8000)
        rail = page.locator(".mc-convo-rail")
        expect(rail.locator("[data-unavailable-toggle]")).to_have_text("2 unavailable (show)")
        rail.locator("[data-unavailable-toggle]").click()
        expect(rail.locator("[data-unavailable-toggle]")).to_have_text("2 unavailable (show)")
        assert not errors, f"unexpected pageerrors with blocked sessionStorage: {errors}"
    finally:
        context.close()


def cell_unavailable_held(browser, origin, fx):
    """An unavailable agent that holds a pending request is never hidden."""
    fx.extra_attention = [{"id": "att-travel", "kind": "blocked_input", "node": LAP, "endpoint": TRAVEL,
                           "since": NOW_MS - 60000, "detail": {"delivery": "delayed"}}]
    context, page = open_page(browser, origin, fx)
    try:
        expect(page.locator(".mc-convo-rail ul[data-keep='agents']")).to_contain_text("travel-notes-f9")
        expect(page.locator(".mc-convo-rail [data-unavailable-toggle]")).to_have_text("1 unavailable (show)")
    finally:
        fx.extra_attention = []
        context.close()


def cell_unavailable_order(browser, origin, fx):
    """Active sessions list a session needing a person first, then by most recent activity."""
    context, page = open_page(browser, origin, fx)
    try:
        order = lambda: [json.loads(k)[1] for k in page.locator(".mc-convo-rail ul[data-keep='agents'] [data-agent]")
                         .evaluate_all("bs => bs.map(b => b.dataset.agent)")]
        assert order() == [OPS, BUILD, ORCH, REVIEW, QUIET], order()
        push_endpoint(fx, WS1, QUIET, "claude", "release-notes-d4", act("idle", NOW - 1))
        expect(agent_button(page, "release-notes-d4")).to_contain_text("idle")
        page.wait_for_function("() => document.querySelector(\".mc-convo-rail ul[data-keep='agents'] li:nth-child(2)\")"
                               "?.textContent.includes('release-notes-d4')", timeout=4000)
        assert order() == [OPS, QUIET, BUILD, ORCH, REVIEW], order()
    finally:
        context.close()


def cell_unavailable_host(browser, origin, fx):
    """In Workspace, a host filter narrows the listed sessions and the unavailable line alike."""
    context, page = open_page(browser, origin, fx)
    try:
        page.locator("[data-mc-view='workspace']").click()
        toggle = page.locator(".mc-ws-rail [data-unavailable-toggle]")
        expect(toggle).to_have_attribute("data-unavailable-toggle", "2")
        page.locator(".mc-ws-host[data-workspace='workstation']").click()
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(3)
        expect(toggle).to_have_count(0)
        page.locator(".mc-ws-host[data-workspace='laptop']").click()
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(0)
        expect(toggle).to_have_attribute("data-unavailable-toggle", "2")
        toggle.click()
        expect(page.locator(".mc-ws-unavailable [data-ws-agent]")).to_have_count(2)
    finally:
        context.close()


def cell_session_card_classic(browser, origin, fx):
    """Classic rail renders 3-line session card with title, repo·branch, PR, harness·model·terminal·age, and activity badge."""
    context, page = open_page(browser, origin, fx)
    try:
        ep = {
            "descriptor": {
                "id": f"00000000-0000-4000-8000-000000000001@{WS1}",
                "node": WS1,
                "kind": "instance",
                "harness": "claude",
                "state": "registered",
                "summary_title": "Classic Card Title",
                "model": "claude-sonnet-4-6",
                "effort": "high",
                "terminal": "herdr",
                "last_active_at": NOW - 30,
                "context": {
                    "repo": "id:xmsg-design", "branch": "feat/cards", "pr": "873",
                    "updated_at": NOW, "generation": 1, "stale": False,
                },
            },
            "activity": {"state": "working", "state_epoch": "e" * 32, "incarnation": 1, "revision": 1, "changed_at": NOW, "fresh_at": NOW},
        }
        fx.seq += 1
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "event", "sub": "fleet", "seq": fx.seq, "cursor": f"c{fx.seq}", "at": NOW_MS,
            "delta": {
                "kind": "endpoint_upserted",
                "node": WS1,
                "descriptor": ep["descriptor"],
                "activity": ep["activity"],
            },
        }))
        btn = page.locator(".mc-rail-item", has_text="Classic Card Title")
        expect(btn).to_be_visible(timeout=5000)
        expect(btn.locator(".mc-rail-badge")).to_have_text("running")
        expect(btn.locator("[data-session-context]")).to_contain_text("xmsg-design · feat/cards")
        expect(btn.locator("[data-session-context]")).to_contain_text("PR #873")
        expect(btn.locator("[data-session-meta]")).to_contain_text("claude · claude-sonnet-4-6 (high) · herdr")
        expect(btn.locator(".mc-rail-note")).to_have_count(0)

        fallback_id = f"00000000-0000-4000-8000-000000000002@{WS1}"
        fx.seq += 1
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "event", "sub": "fleet", "seq": fx.seq, "cursor": f"c{fx.seq}", "at": NOW_MS,
            "delta": {
                "kind": "endpoint_upserted",
                "node": WS1,
                "descriptor": {
                    "id": fallback_id, "node": WS1, "kind": "instance", "harness": "claude", "state": "registered",
                },
                "activity": {"state": "idle", "state_epoch": "e" * 32, "incarnation": 1, "revision": 1, "changed_at": NOW, "fresh_at": NOW},
            },
        }))
        fb_btn = page.locator(".mc-rail-item", has_text="claude · 00000000")
        expect(fb_btn).to_be_visible(timeout=5000)
        expect(fb_btn.locator(".mc-rail-note")).to_have_text("label unavailable from this node")
    finally:
        context.close()


CELLS = [
    ("card: classic 3-line session card renders title, repo·branch, PR and metadata", cell_session_card_classic),
    ("names render instead of UUIDs", cell_names),
    ("detail follows the selection (no mixed node)", cell_selection),
    ("three status signals are distinct and consistent", cell_signals),
    ("each empty state has its explanation", cell_empty_states),
    ("disabled actions show a reason", cell_actions),
    ("interrupt: headless turn, explicit confirmation, unwritten receipt, resume unsupported", cell_interrupt),
    ("restart: offered only after an interrupt, labelled a restart, prepared without a commit", cell_restart),
    ("reconnect: a submitted decision looks up its original request", cell_decision_reconnect),
    ("reconnect: pending answers and decisions stop auto-checking at the original deadline", cell_request_lookup_budget),
    ("control recovery clean", lambda b, o, f: cell_control_recovery(b, o, f, "clean")),
    ("control recovery drop", lambda b, o, f: cell_control_recovery(b, o, f, "drop")),
    ("control recovery silent", lambda b, o, f: cell_control_recovery(b, o, f, "silent")),
    ("control recovery quiet", lambda b, o, f: cell_control_recovery(b, o, f, "quiet")),
    ("reconnect: an interrupted text read restarts after admission", cell_text_reconnect),
    ("executor subscriptions retry transient refusals", cell_executor_subscription_retry),
    ("choose: Requests renders the read form, waits for required picks and the confirm click", cell_choose),
    ("reduced motion disables animation", cell_motion),
    ("messages are in order and the history cutoff agrees with them", cell_chronology),
    ("tablet touch: the detail is a drawer that opens and closes", cell_drawer_touch),
    ("tablet touch delayed layout: waits for rail rows before measuring", cell_drawer_touch_delayed_layout),
    ("tablet: chat first, drawer on request, lanes by pane width", cell_tablet_chat_first),
    ("keyboard: arrow keys move, Enter selects, focus stays on the selection", cell_keyboard),
    ("light theme uses the light tokens", cell_light),
    ("send: live textarea survives a tick", cell_live_textarea),
    ("send: an owner sees sending, the receipt, then the reply", cell_send_owner),
    ("send: a refusal is rendered", cell_send_refused),
    ("send: an unavailable receipt is unknown", cell_send_lookup_denied),
    ("send: a viewer gets no composer", cell_send_viewer),
    ("send: no server capability, or not a conversation, keeps it read-only", cell_send_not_offered),
    ("send: Codex and agy sessions with a delivery path can send", cell_send_codex_and_agy),
    ("text: safe message links", cell_message_links),
    ("text: an owner sees a send's text and a reply's text without a click", cell_text_owner),
    ("text: a send's text comes from the recording node", cell_text_sender_node),
    ("text: at most three reads in flight, newest on screen first", cell_text_concurrency),
    ("text: a cached row is not read again", cell_text_cached),
    ("text: a rate-limited read backs off and waits, never a failure", cell_text_rate_limited),
    ("text: a grant change clears text and reads nothing until admitted", cell_text_grant_change),
    ("lease: 4401 lease_expired keeps covered rows, draft and settling send; narrower readmit drops uncovered", cell_4401_lease_continuity),
    ("text: unreadable text gives its reason; Retry only when transient", cell_text_reasons),
    ("text: a reply row shows only its own reply", cell_text_reply_exact),
    ("text: loaded text keeps its place and the selection across re-renders", cell_text_selection),
    ("text: text_batch reads a page in one request, each reply by its seq", cell_text_batch),
    ("text: a lost batch reply retries once", cell_text_watchdog),
    ("text: mixed reply results leave a later sequence readable", cell_text_mixed_sequences),
    ("text: legacy reads require a click on the exact row", cell_text_mixed_versions),
    ("text: without the capabilities, none is offered", cell_text_withheld),
    ("text: a viewer is offered none", cell_text_viewer),
    ("stable: agent rows keep their nodes across five ticks", cell_stable_rows),
    ("stable: one changed agent replaces only its row", cell_stable_one_row),
    ("stable: focus and scroll persist across ticks", cell_stable_focus_scroll),
    ("stable: fleet tree rows and session panel keep nodes across five ticks", cell_fleet_stable_rows),
    ("stable: fleet one changed endpoint replaces only its row", cell_fleet_stable_one_row),
    ("stable: fleet focus and scroll persist across ticks", cell_fleet_stable_focus_scroll),
    ("unavailable: hidden by default and counted", cell_unavailable_hidden),
    ("unavailable: the toggle shows them, for this tab", cell_unavailable_toggle),
    ("unavailable: blocked sessionStorage does not crash render or toggle", cell_unavailable_blocked_session_storage),
    ("unavailable: one with a pending request stays visible", cell_unavailable_held),
    ("unavailable: active sessions first, most recent activity first", cell_unavailable_order),
    ("unavailable: the host filter narrows both groups", cell_unavailable_host),
]


REPO = Path(__file__).resolve().parent.parent

# (mutant, cell it must fail, file relative to web/mc-roster/src, exact text, replacement)
MUTANTS = [
    ("control-terminal-clean-close", "control recovery clean", "main.ts",
     "    this.scheduleBackoff();\n  }\n\n  private stopForReauth", "    if (code !== 1000) this.scheduleBackoff();\n  }\n\n  private stopForReauth"),
    ("control-no-liveness", "control recovery silent", "socket-retry.ts",
     'timeout("heartbeat timeout")', 'void socket'),
    ("reconnect-extends-receipt-budget", "reconnect: pending answers and decisions stop auto-checking at the original deadline", "main.ts",
     "const REQUEST_OUTCOME_BUDGET_MS = 120_000;", "const REQUEST_OUTCOME_BUDGET_MS = 3_600_000;"),
    ("reconnect-reuses-old-receipts", "reconnect: a submitted decision looks up its original request", "main.ts",
     "    this.pendingCommands.clear();\n    this.pendingByRequestId.clear();\n    this.store.executorDecisions.clear();",
     "    this.pendingCommands.clear();"),
    ("replace-composer-on-tick", "send: live textarea survives a tick", "conversations.ts",
     '    keepContainer(main, `convo-main:${selKey}`);', ''),
    ('legacy-auto-fallback', 'text: legacy reads require a click on the exact row', 'conversations.ts', '      line.append(" ", btn);', '      line.append(" ", btn);\n      if (st?.error === "unsupported") queueMicrotask(retry);'),
    ('legacy-retry-denied', 'text: legacy reads require a click on the exact row', 'projection.ts', '    if (msg.type === "error") item.code = msg.code;', '    if (msg.type === "error") item.code = "unsupported";'),
    ('legacy-wrong-reply', 'text: legacy reads require a click on the exact row', 'projection.ts', 'item.reply = msg.replies.find((reply) => reply.message_id === messageId && reply.seq === seq);', 'item.reply = msg.replies.length ? { ...msg.replies[0], seq } : undefined;'),
    ("click-to-load", "text: an owner sees a send's text and a reply's text without a click", "conversations.ts",
     "      if (!st) Object.assign(li.dataset, { textWant: kind, textNode: node, textMessage: messageId, ...(receipt ? { textReceipt: JSON.stringify(receipt) } : {}), ...(seq !== undefined ? { textSeq: String(seq) } : {}) });\n", ""),
    ("no-concurrency-cap", "text: at most three reads in flight, newest on screen first", "main.ts",
     "const TEXT_IN_FLIGHT = 3;", "const TEXT_IN_FLIGHT = 99;"),
    ("oldest-first", "text: at most three reads in flight, newest on screen first", "main.ts",
     "querySelectorAll<HTMLElement>(\"[data-text-want]\")).reverse();", "querySelectorAll<HTMLElement>(\"[data-text-want]\"));"),
    ("refetch-cached", "text: a cached row is not read again", "conversations.ts",
     "    if (texts.length) {\n",
     "    if (texts.length) {\n      Object.assign(li.dataset, { textWant: kind, textNode: node, textMessage: messageId });\n"),
    ("rate-limit-as-failure", "text: a rate-limited read backs off and waits, never a failure", "main.ts",
     "            // A rate-limited read is not a failure: the row waits, and every read waits for the backoff.\n"
     "            if (msg.code === \"rate_limited\") {",
     "            if (msg.code === \"rate_limited_never\") {"),
    ("no-backoff", "text: a rate-limited read backs off and waits, never a failure", "main.ts",
     "const TEXT_BACKOFF_MS = 15_000;", "const TEXT_BACKOFF_MS = 0;"),
    ("revoke-refetches", "text: a grant change clears text and reads nothing until admitted", "main.ts",
     "  private suspendGrantScopedReads(): void {\n    this.textHalted = true;\n", "  private suspendGrantScopedReads(): void {\n"),
    ("drop-on-4401-lease", "lease: 4401 lease_expired keeps covered rows, draft and settling send; narrower readmit drops uncovered", "main.ts",
     "      if (reason === \"lease_expired\" && this.sendPrincipal !== undefined && this.confirmedReadScope !== undefined) {\n"
     "        this.suspendGrantScopedReads();\n"
     "      } else {\n"
     "        this.dropGrantScoped(true, this.sendPrincipal !== undefined);\n"
     "      }",
     "      this.dropGrantScoped(true);"),
    ("intermediate-shows-cached-text", "lease: 4401 lease_expired keeps covered rows, draft and settling send; narrower readmit drops uncovered", "main.ts",
     "      hideProtectedText: this.continuityPending || this.textHalted,",
     "      hideProtectedText: false,"),
    ("scope-keeps-late-read", "text: a grant change clears text and reads nothing until admitted", "main.ts",
     "          // The store dropped the text read under the old scope; reads in flight are abandoned with it.\n"
     "          this.pendingMessageBodies.clear();\n", ""),
    ("vague-reason", "text: unreadable text gives its reason; Retry only when transient", "conversations.ts",
     "    return { why: \"not permitted\", transient: false };", "    return { why: \"text unavailable\", transient: true };"),
    ("read-stale-node", "text: unreadable text gives its reason; Retry only when transient", "conversations.ts",
     "    const unreachable = !st && nv !== undefined && nodeIsStale(store, nv);",
     "    const unreachable = false;"),
    ("selection-dropped", "text: loaded text keeps its place and the selection across re-renders", "render.ts",
     "    textSelection?.();\n", ""),
    ("tick-during-drag", "text: loaded text keeps its place and the selection across re-renders", "main.ts",
     "      if (!this.pointerDown) this.renderNow();", "      this.renderNow();"),
    ("reply-list-fallback", "text: a reply row shows only its own reply", "conversations.ts",
     "    if (!mine.length && st && !st.loading && !st.error && (exact || st.replies?.length)) {",
     "    if (!mine.length && st?.replies?.length) {\n"
     "      for (const r of st.replies) li.appendChild(el(\"p\", \"mc-body\", r.text));\n      return;\n    }\n    if (false) {"),
    ("per-row-fanout", "text: text_batch reads a page in one request, each reply by its seq", "main.ts",
     "    if (this.store.capabilities.includes(\"text_batch\")) {\n      this.readTextBatch(order);",
     "    if (false) {\n      this.readTextBatch(order);"),
    ("batch-reply-page", "text: text_batch reads a page in one request, each reply by its seq", "conversations.ts",
     'const st = exact ? store.exactReplies.get(exactReplyKey(node, messageId, seq))',
     'const st = false ? store.exactReplies.get(exactReplyKey(node, messageId, seq))'),
    ("whole-key-reply-error", "text: mixed reply results leave a later sequence readable", "conversations.ts",
     'const st = exact ? store.exactReplies.get(exactReplyKey(node, messageId, seq))',
     'const st = exact ? (store.exactReplies.get(exactReplyKey(node, messageId, seq)) ?? store.exactReplies.get(exactReplyKey(node, messageId, 1)))'),
    ("read-guessed-node", "text: a send's text comes from the recording node", "conversations.ts",
     "(!st && !unreachable && !guessed)", "(!st && !unreachable)"),
    ("full-rebuild", "stable: agent rows keep their nodes across five ticks", "render.ts",
     "    patchChildren(this.liveRoot, frag);\n", "    this.liveRoot.replaceChildren(frag);\n"),
    ("full-rebuild", "stable: one changed agent replaces only its row", "render.ts",
     "    patchChildren(this.liveRoot, frag);\n", "    this.liveRoot.replaceChildren(frag);\n"),
    ("full-rebuild", "stable: focus and scroll persist across ticks", "render.ts",
     "    patchChildren(this.liveRoot, frag);\n", "    this.liveRoot.replaceChildren(frag);\n"),
    ("full-rebuild", "stable: fleet tree rows and session panel keep nodes across five ticks", "render.ts",
     "    patchChildren(this.liveRoot, frag);\n", "    this.liveRoot.replaceChildren(frag);\n"),
    ("full-rebuild", "stable: fleet one changed endpoint replaces only its row", "render.ts",
     "    patchChildren(this.liveRoot, frag);\n", "    this.liveRoot.replaceChildren(frag);\n"),
    ("full-rebuild", "stable: fleet focus and scroll persist across ticks", "render.ts",
     "    patchChildren(this.liveRoot, frag);\n", "    this.liveRoot.replaceChildren(frag);\n"),
    ("unavailable-shown", "unavailable: hidden by default and counted", "conversations.ts",
     "  return sessionStorage.getItem(SHOW_UNAVAILABLE) === \"1\";", "  return sessionStorage.getItem(SHOW_UNAVAILABLE) !== \"0\";"),
    ("held-hidden", "unavailable: one with a pending request stays visible", "conversations.ts",
     "(!a.live && !held(a) ? hidden : shown)", "(!a.live ? hidden : shown)"),
    ("no-active-sort", "unavailable: active sessions first, most recent activity first", "conversations.ts",
     "  shown.sort(", "  void ("),
    ("fold-ignores-host", "unavailable: the host filter narrows both groups", "workspace.ts",
     "hidden.filter((a) => this.workspace === null || a.host === this.workspace)", "hidden"),
]


def build_mutant(name, fname, find, replace, workdir: Path) -> Path:
    # copyfile, not copy2: under Nix the source is a read-only store path.
    shutil.copytree(REPO / "web/mc-roster/src", workdir / "src", copy_function=shutil.copyfile)
    target = workdir / "src" / fname
    src = target.read_text()
    if src.count(find) != 1:
        raise SystemExit(f"mutant {name}: anchor found {src.count(find)} times in {fname}")
    target.write_text(src.replace(find, replace))
    out = workdir / "assets"
    out.mkdir()
    subprocess.run(["esbuild", str(workdir / "src/main.ts"), "--bundle", "--format=esm", "--target=es2022",
                    "--minify", f"--outfile={out / 'mc-roster.mutant.js'}"], check=True, stderr=subprocess.DEVNULL)
    shutil.copyfile(next((REPO / "assets/mc-roster").glob("*.css")), out / "mc-roster.mutant.css")
    return out


def install_thread_excepthook():
    """Record uncaught background-thread exceptions so fixture races fail the test."""
    errors = []
    lock = threading.Lock()
    prev_hook = threading.excepthook

    def hook(args):
        with lock:
            errors.append(f"{args.thread.name}: {args.exc_type.__name__}: {args.exc_value}")
        prev_hook(args)

    threading.excepthook = hook
    return errors, lock, prev_hook


def drain_thread_errors(errors, lock):
    with lock:
        if not errors:
            return []
        drained = list(errors)
        errors.clear()
        return drained


def run_cells(browser, assets, names):
    fx = Fixture(assets)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fx))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{srv.server_port}"
    failed = []
    thread_errors, thread_lock, prev_hook = install_thread_excepthook()
    try:
        for name, cell in CELLS:
            if names is not None and name not in names:
                continue
            try:
                cell(browser, origin, fx)
            except Exception as err:  # each cell reports on its own, so a RED run names every failure
                drain_thread_errors(thread_errors, thread_lock)
                failed.append(name)
                print(f"FAIL {name}: {(str(err) or repr(err)).splitlines()[0][:300]}", flush=True)
                continue
            bg = drain_thread_errors(thread_errors, thread_lock)
            if bg:
                failed.append(name)
                print(f"FAIL {name}: background thread exception: {bg[0][:300]}", flush=True)
            else:
                print(f"PASS {name}", flush=True)
    finally:
        srv.shutdown()
        bg = drain_thread_errors(thread_errors, thread_lock)
        if bg:
            failed.append("<background-thread>")
            print(f"FAIL <background-thread>: {bg[0][:300]}", flush=True)
        threading.excepthook = prev_hook
    return failed, fx, origin


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", required=True)
    parser.add_argument("--assets-dir", type=Path, required=True)
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument("--mutants", action="store_true", help="build each mutant of web/mc-roster and expect its cell to fail")
    parser.add_argument("--cells", help="comma-separated cell-name prefixes")
    args = parser.parse_args()
    if args.mutants:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=args.chromium,
                                        args=["--no-sandbox", "--no-zygote", "--disable-dev-shm-usage", "--disable-gpu"])
            survived = []
            try:
                for name, cell, fname, find, replace in MUTANTS:
                    with tempfile.TemporaryDirectory() as tmp:
                        failed, _, _ = run_cells(browser, build_mutant(name, fname, find, replace, Path(tmp)), {cell})
                    print(f"MUTANT {name} -> {cell}: {'RED' if failed else 'SURVIVED'}", flush=True)
                    if not failed:
                        survived.append(name)
            finally:
                browser.close()
        print(f"mutants: {len(MUTANTS) - len(survived)}/{len(MUTANTS)} red", flush=True)
        sys.exit(1 if survived else 0)
    fx = Fixture(args.assets_dir)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fx))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{srv.server_port}"
    failed = []
    thread_errors, thread_lock, prev_hook = install_thread_excepthook()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=args.chromium,
                                        args=["--no-sandbox", "--no-zygote", "--disable-dev-shm-usage", "--disable-gpu"])
            try:
                for name, cell in CELLS:
                    if args.cells and not any(name.startswith(c) for c in args.cells.split(",")):
                        continue
                    try:
                        cell(browser, origin, fx)
                    except Exception as err:  # each cell reports on its own, so a RED run names every failure
                        drain_thread_errors(thread_errors, thread_lock)
                        failed.append(name)
                        print(f"FAIL {name}: {(str(err) or repr(err)).splitlines()[0][:300]}")
                        continue
                    bg = drain_thread_errors(thread_errors, thread_lock)
                    if bg:
                        failed.append(name)
                        print(f"FAIL {name}: background thread exception: {bg[0][:300]}")
                    else:
                        print(f"PASS {name}")
                if args.screenshots and not failed:
                    screenshots(browser, origin, fx, args.screenshots)
                    print(f"screenshots written to {args.screenshots}")
            finally:
                browser.close()
    finally:
        srv.shutdown()
        bg = drain_thread_errors(thread_errors, thread_lock)
        if bg:
            failed.append("<background-thread>")
            print(f"FAIL <background-thread>: {bg[0][:300]}")
        threading.excepthook = prev_hook
    if failed:
        sys.exit(f"{len(failed)} Conversations cell(s) failed")
    print("Mission Control Conversations cells PASS")


if __name__ == "__main__":
    main()
