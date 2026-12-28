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
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from urllib.parse import quote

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
OLD = f"6c7d8e90-5555-4c2d-9a41-0b5d2e7f9c55@{WS1}"
TX_USER = "Synthetic prompt: tidy the release notes for module 4."
TX_ASSISTANT = "Synthetic answer: the release notes now list module 4 first."
TX_PAGE2 = "Synthetic second page: the notes were committed."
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
APPROVAL_REF = "ar-synthetic-1"
# The real server's prepared `decide` presentation, shared with the Rust test
# decide_presentation_matches_the_shared_golden (src/mission_control/command.rs).
DECIDE_GOLDEN = json.loads((REPO / "tests/fixtures/mc-decide-presentation.json").read_text())
# The real server's prepared browser `send` presentation, shared with the Rust test
# send_presentation_matches_the_shared_golden (src/mission_control/command.rs).
SEND_GOLDEN = json.loads((REPO / "tests/fixtures/mc-send-presentation.json").read_text())
SENT_MID = "m-sent-1"
# The address a browser send is observed from (Mission Control's own sender on the lead's node).
SENDER = f"mission-control@{WS1}"


def decide_presentation(msg, action=None, omit_ref=False, tool=None, other_action=None, binding=None):
    """The server's prepared `decide` presentation: the golden's fields and params, in its order. The
    server echoes approval_ref, the live approval's `action` (when it has one) and the frozen row's
    attested `binding` (when it has one). `omit_ref` models a server that does not name the approval;
    `tool` and `other_action` a presentation of another action."""
    p = dict(msg["params"], **({"tool_label": tool} if tool else {}))
    p["action"] = other_action or action
    p["binding"] = binding
    names = [q["name"] for q in DECIDE_GOLDEN["params"]]
    for extra in ("action", "binding"):
        if extra not in names:
            names.append(extra)
    return {"verb": msg["verb"], "node": msg["target"]["node"], "selector": msg["target"]["selector"],
            "params": [{"name": n, "value": p[n]} for n in names
                       if not (n == "approval_ref" and omit_ref) and p.get(n) is not None]}


def send_presentation(msg, text=None):
    """The server's prepared browser `send` presentation: the golden's fields, in its order. A golden
    that gains a field the request does not carry fails here, loudly. `text` models a server that
    prepared other text than the request's."""
    t = msg["target"]
    values = {"verb": "send", "node": t["node"], "endpoint": t["endpoint"], "incarnation": t["incarnation"],
              "state_epoch": t["state_epoch"], "params": [{"name": "text", "value": text or msg["params"]["text"]}]}
    return {k: values[k] for k in SEND_GOLDEN}


def exec_row(session_id, generation, address, approval=None, binding=None):
    """One executor session; `approval` is a pending_approval object (awaiting approval) or None (working);
    `binding` the conversation the executor attests the row to, if any."""
    waiting = approval is not None
    attention = {"state": "awaiting_approval" if waiting else "working", "stop_reason": None, "not_supported": [],
                 "refused_permissions": 0}
    if approval:
        attention["pending_approval"] = approval
    return {"session_id": session_id, "generation": generation, "team_id": "synthetic", "harness": "claude",
            "repo_identity": "example/synthetic", "base_revision": "a" * 40,
            "state": "awaiting_approval" if waiting else "working", "attention": attention, "ready": True,
            "address": address, "observed_at": NOW_MS - 1000, "backend": "tmux",
            **({"binding": binding} if binding else {})}


def bound(endpoint_id, incarnation=1, state_epoch="e1"):
    """An executor row's attested binding to one conversation."""
    return {"endpoint": endpoint_id, "state_epoch": state_epoch, "incarnation": incarnation}


ACTION = {"subject": "git", "more": 3}


def approval(ref=APPROVAL_REF, tool="Bash", expires=NOW + 300, action=ACTION):
    return {"tool_label": tool, "expires_at": expires, **({"approval_ref": ref} if ref else {}),
            **({"action": action} if action else {})}


def exec_view(node, rows, available=None, commands=("stop", "decide")):
    return {"node": node, "delivery": "live", "observed_at": NOW_MS - 1000,
            "available": available or {"state": "ok"}, "truncated": False, "commands": list(commands),
            "templates": [], "sessions": rows}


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


def version_replies(mid):
    return [{"seq": seq, "message_id": mid, "created_at": NOW, "replier_session_id": "s-build",
             "text": name, "truncated": False} for seq, name in [(3, "Wrong reply"), (2, "Selected reply")]]


class Fixture:
    def __init__(self, assets: Path, roster: Path = REPO / "assets/mc-roster"):
        self.assets = assets
        self.js = next(p.name for p in assets.glob("mc-next.*.js"))
        self.graph = next(p.name for p in assets.glob("mc-next-graph.*.js"))
        self.css = next(p.name for p in assets.iterdir() if p.name.endswith(".css"))
        # The current client (web/mc-roster), served at "/" so "Open in Requests" can be followed.
        self.roster = roster
        self.roster_js = next(p.name for p in roster.iterdir() if p.name.endswith(".js"))
        self.roster_css = next(p.name for p in roster.iterdir() if p.name.endswith(".css"))
        self.cond = threading.Condition()
        self.reset()

    def reset(self):
        self.conns = []
        self.closed_conns = []
        self.frames = []
        self.frames_by_conn = {}
        self.executor_errors = {}
        self.drop_sub_acks = {}
        self.drop_sub_snapshots = {}
        self.held_sub_acks = []
        self.seq = 100
        self.rev = 1
        self.bodies = True          # the grant includes message_body and transcript
        self.batch = False          # the hello offers text_batch: a page of rows in one request
        self.drop_text_batch_once = False
        self.replaced = False       # the lead session was replaced by LEAD2 (same label)
        self.refuse_upgrade = False
        self.probe_status = None
        self.probe_count = 0
        self.hold_hello = False
        self.box_stale = False
        self.reachable_laptop = False
        self.delay = {}             # message_id -> seconds before its body answer
        self.body_gates = {}        # message_id -> (request arrived, allow response)
        self.deny = False           # every node now denies body and reply reads
        self.body_attempts = {}
        self.rate_limit_once = set()  # message_ids whose first body read is refused rate_limited
        self.rate_limit_sent_at = {}  # message_id -> monotonic timestamp of rate_limited error
        self.revoke_at_read = 0     # answer the Nth body read with a correlated fatal `revoked`
        self.body_reads = 0
        self.legacy = False         # add a session that reports no activity, so no generation
        self.principal = "p_1"
        self.actor_display = "owner"
        self.label_mode = None
        self.launch_allowed = {"p_1"}
        self.launch_declared = True
        self.launch_drop = False
        self.launch_effects = {}
        self.launch_prepares = set()
        self.account_fixture = False
        self.account_signed_in = True
        self.account_role = "owner"
        self.account_posts = []
        self.account_gets = []
        self.workspace_live = False
        self.workspace_pane = False
        self.workspace_pane_node = None
        self.workspace_pane_nodes = []
        self.workspace_pane_held = []
        self.restart_allowed = {"p_1"}
        self.restart_prepares = {}
        self.restart_receipts = {}
        self.restart_replies = []
        self.restart_effects = 0
        self.restart_bad_echo = False
        self.restart_drop = False
        self.extra_history = []
        self.viewer = False
        self.activity = {}          # endpoint id -> activity override
        self.lead_incarnation = 1
        self.ended = False          # add an ended (released) session on the workstation, active a moment ago
        self.endpoint_page_connections = set()
        self.endpoint_page_overrides = {}
        self.harness_tail = False
        self.harness_tail_legacy = False
        self.harness_tail_short = False
        self.harness_error = None   # answer harness_transcript reads with this error code
        self.hold_earlier_transcript = False
        self.attest = False         # set_approval rows carry an exact binding to their address's current generation
        self.harness_live = False
        self.harness_live_history = False
        self.harness_live_timestamps = False
        self.earlier_transcript_timestamp = None
        self.earlier_history = []
        self.harness_live_claude = False
        self.harness_live_unsupported = False
        self.history_before = None
        self.history_pages = None
        self.session_history_pages = None
        self.decision_history_handler = None
        self.recipient_body_cap = False
        self.reply_id_cap = False
        self.reply_id_connections = set()
        self.exact_reply_texts = {}
        self.hold_latest_history = False
        self.defer_session_pages = False
        self.deferred_session_pages = {}
        self.hold_older_history = False
        self.read_continuity = True
        # Executor views by node; LAP's executor is unreachable, so the fleet is not fully read.
        self.exec = {WS1: exec_view(WS1, [exec_row("lead-session", 1, LEAD)]),
                     BOX: exec_view(BOX, [exec_row("build-session", 3, BUILD)]),
                     LAP: exec_view(LAP, [], available={"state": "unreachable"})}
        self.exec_subs = {}
        self.attention = []
        # How a decide is answered: admit, hold (the settled receipt waits for release()),
        # refuse:<code>, unknown, prepare-error:<code>.
        self.decide_mode = "admit"
        self.review_details = False
        self.furnish_review = False
        self.held = []
        self.held_prepared = []
        self.lookup_outcome = "effect_unknown"  # how a `lookup` of a decide's receipt is answered, or "error"
        # Browser send: whether the hello grants `send`, and how a send is answered: admit, hold (the
        # settled receipt waits for release()), refuse:<code>, prepare-error:<code>, tamper.
        self.send_cap = True
        self.send_attribution = False
        self.send_scope = "1" * 32
        self.read_scope = None
        self.visible_nodes = None
        self.masked_nodes = set()
        self.continuity_sockets = set()
        self.resume_fleet = False
        self.hold_continuity_ready = False
        self.held_continuity = []
        self.send_lookup_admitted = False
        self.send_lookup_denied = False
        self.send_mode = "admit"
        self.send_requests = set()
        self.transcript_events = None

    def caps(self):
        base = ["observe", "activity"]
        if self.viewer:
            return base
        if self.harness_tail:
            base.append("harness_transcript_tail")
        text_caps = ["transcript", "harness_transcript", "message_body"] if self.bodies else []
        if self.bodies and self.read_scope is not None and not self.read_scope["reply"]:
            text_caps.remove("transcript")
        return (base + text_caps + ["executor", "commands"]
                + (["approval_review_detail_v1"] if self.review_details else [])
                + (["harness_live_lane"] if self.harness_live else [])
                + (["harness_live_history"] if self.harness_live_history else [])
                + (["harness_live_timestamps"] if self.harness_live_timestamps else [])
                + (["harness_live_claude"] if self.harness_live_claude else [])
                + (["text_batch"] if self.batch and self.bodies else []) + (
            ["send"] if self.send_cap else []))

    def roster_shell(self) -> bytes:
        return (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<title>Mission Control</title><link rel=\"stylesheet\" href=\"/assets/{self.roster_css}\">"
            f"<script defer src=\"/assets/{self.roster_js}\"></script></head><body><main>"
            "<div id=\"mc-live\"></div><div id=\"mc-ssr\"></div></main></body></html>"
        ).encode()

    def push_exec(self, node):
        """An executor_changed event carrying the node's whole executor view."""
        self.seq += 1
        self.send({"v": 1, "type": "event", "sub": self.exec_subs[node], "seq": self.seq, "cursor": f"x{self.seq}",
                   "at": NOW_MS, "delta": {"kind": "executor_changed", **self.exec[node]}})

    def set_approval(self, node, session_id, generation, address, appr, push=True, binding=None):
        rows = [r for r in self.exec[node]["sessions"] if r["session_id"] != session_id or r["generation"] != generation]
        if binding is None and self.attest:
            binding = bound(address, self.lead_incarnation if address == LEAD else 1)
        self.exec[node]["sessions"] = rows + [exec_row(session_id, generation, address, appr, binding)]
        if push:
            self.push_exec(node)

    def live_row(self, msg):
        sel = msg["target"]["selector"]
        for r in self.exec.get(msg["target"]["node"], {}).get("sessions", []):
            if r["session_id"] == sel["session_id"] and r["generation"] == sel["generation"]:
                return r
        return None

    def live_action(self, msg):
        """The current approval's action for a prepare's target, as the server reads it at prepare."""
        r = self.live_row(msg)
        return r["attention"].get("pending_approval", {}).get("action") if r else None

    def live_binding(self, msg):
        """The frozen row's binding, as the server echoes it: only while that row shows the approval."""
        r = self.live_row(msg)
        pa = r["attention"].get("pending_approval", {}) if r else {}
        return r.get("binding") if r and pa.get("approval_ref") == msg["params"].get("approval_ref") else None

    def release(self):
        """Sends the held settled receipts on the current connection."""
        held, self.held = self.held, []
        for receipt in held:
            self.send(receipt)

    def release_prepared(self):
        held, self.held_prepared = self.held_prepared, []
        for prepared in held:
            self.send(prepared)

    def nodes(self):
        reachable_laptop = self.reachable_laptop
        lead = LEAD2 if self.replaced else LEAD
        return [
            {"node": WS1, "status": "healthy", "delivery": "live", "last_source_at": NOW_MS - 2000,
             "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
             "exchanges": [], "source_gaps": [], "endpoints": [
                 endpoint(lead, WS1, "claude", "design-lead", self.activity.get(
                     lead, act("working", NOW - 30, self.rev, incarnation=self.lead_incarnation))),
                 endpoint(QUIET, WS1, "claude", "release-notes", act("idle", NOW - 900)),
             ] + ([{"descriptor": {"id": LEGACY, "node": WS1, "kind": "instance", "harness": "claude",
                                   "state": "registered", "label": "legacy-agent"}}] if self.legacy else [])
               + ([{"descriptor": {"id": OLD, "node": WS1, "kind": "instance", "harness": "codex", "state": "released",
                                   "label": "old-run"}, "activity": act("idle", NOW - 100)}] if self.ended else [])},
            {"node": BOX, "status": "stale" if self.box_stale else "healthy", "delivery": "live",
             "last_source_at": NOW_MS - 4000, "history_hidden": False, "activity_authority": "complete",
             "endpoints_truncated": False, "exchanges": [], "source_gaps": [], "endpoints": [
                 endpoint(BUILD, BOX, "codex", "nix-builder", self.activity.get(BUILD, act("working", NOW - 20, self.rev))),
                 endpoint(AUDIT, BOX, "claude", "ops-audit", act("idle", NOW - 120)),
             ]},
            {"node": LAP, "status": "healthy" if reachable_laptop else "stale",
             "delivery": "live" if reachable_laptop else "delayed",
             "last_source_at": NOW_MS - (2000 if reachable_laptop else 2_400_000),
             "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
             "exchanges": [], "source_gaps": [], "endpoints": [
                 endpoint(TRAVEL, LAP, "claude", "travel-notes", self.activity.get(TRAVEL, act("idle", NOW - 2400))),
             ]},
        ]

    def shell(self) -> bytes:
        role = ' data-viewer="true"' if self.viewer else ""
        account = (
            '<template id="mc-account"><details class="mc-account"><summary class="mc-btn">Account</summary>'
            '<template><nav aria-label="Account"><a href="/device">Connect a device</a><a href="/invites">Reviewer invites</a>'
            '<a class="mc-account-classic" href="/">Current view</a>'
            '<form method="post" action="/logout"><input type="hidden" name="csrf" value="fixture-csrf">'
            '<button class="mc-btn" type="submit">Sign out</button></form></nav></template></details></template>'
        ) if self.account_fixture else ""
        return (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>Mission Control (preview)</title><link rel=\"stylesheet\" href=\"/assets/{self.css}\">"
            f"<script defer src=\"/assets/{self.js}\"></script></head><body><div id=\"mc-next\""
            f"{role}></div>{account}</body></html>"
        ).encode()

    def send(self, obj):
        conn = self.conns[-1]
        ws_send_text(conn, json.dumps(obj))

    def push(self, delta, replayed=False):
        self.seq += 1
        self.send({"v": 1, "type": "event", "sub": "fleet", "seq": self.seq, "cursor": f"c{self.seq}",
                   "at": NOW_MS, "delta": delta, **({"replayed": True} if replayed else {})})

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

    def observe_send(self, mid, text, seq=960, outgoing=None, replayed=False):
        """The sent message as Mission Control observes it: an exchange on the lead's node."""
        BODIES[mid] = text
        self.push({"kind": "exchange", "node": WS1,
                   "event": event(seq, NOW + seq, "message_recorded", SENDER, LEAD, mid, "retained_at_capture"),
                   **({"outgoing": outgoing} if outgoing is not None else {})}, replayed=replayed)

    def reply_send(self, conn, msg):
        """A browser send, answered as the server answers it: prepared, then the commit's in-flight
        receipt, then the settled receipt pushed with the daemon's message id."""
        mode = self.send_mode
        if msg["type"] == "prepare":
            if mode == "ambiguous":
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": "ambiguous",
                    "fatal": False, "resolution_failure": {"code": "ambiguous", "label": "review", "selector_kind": "label",
                    "disclosure_incomplete": True, "candidates": [{"address": a, "label": "review"} for a in sorted([BUILD, LEAD])]}}))
                return
            if mode.startswith("prepare-error:"):
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": mode.split(":", 1)[1],
                                               "fatal": False}))
                return
            if mode == "prepare-refusal-receipt":
                ws_send_text(conn, json.dumps({"v": 1, "type": "receipt", "re": msg["id"],
                    "request_id": msg["request_id"], "receipt_id": "refused_" + msg["request_id"],
                    "at": NOW_MS + 400, "outcome": "refused", "code": "target_changed"}))
                return
            self.send_requests.add(msg["request_id"])
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_" + msg["request_id"], "digest": "sha256:" + "c" * 64, "expires_at": NOW_MS + 60000,
                "presentation": send_presentation(msg, "Synthetic other text" if mode == "tamper" else None)}))
            return
        rid = msg["request_id"]
        receipt = {"v": 1, "type": "receipt", "request_id": rid, "receipt_id": "receipt_" + rid, "at": NOW_MS + 400}
        ws_send_text(conn, json.dumps({**receipt, "re": msg["id"], "outcome": "effect_unknown", "transport_phase": "sent"}))
        if mode.startswith("refuse:"):
            settled = {**receipt, "outcome": "refused", "code": mode.split(":", 1)[1]}
        else:
            settled = {**receipt, "outcome": "admitted", "message": {"id": SENT_MID, "address": LEAD}}
        if mode == "hold":
            self.held.append(settled)
        else:
            ws_send_text(conn, json.dumps(settled))

    def append_message(self, mid, text):
        BODIES[mid] = text
        self.push({"kind": "exchange", "node": WS1,
                   "event": event(900 + self.rev, NOW + self.rev, "message_recorded", LEAD, BUILD, mid, "not_recorded")})

    def read_proof(self):
        nodes = [node for node in self.nodes()
                 if not node.get("history_hidden") and node["node"] not in self.masked_nodes and
                 (self.visible_nodes is None or node["node"] in self.visible_nodes)]
        scopes = self.read_scope or {kind: [{"kind": "fleet"}] for kind in ("observe", "body", "reply")}
        return {"epoch": "e1", **scopes,
                "sources": [{"node": node["node"], "origin": f"source:{node['node']}", "via_hub": None} for node in nodes],
                "witnesses": [{"endpoint": entry["descriptor"]["id"], "state_epoch": entry["activity"]["state_epoch"],
                               "incarnation": entry["activity"]["incarnation"]}
                              for node in nodes for entry in node["endpoints"] if entry.get("activity")]}

    def reply(self, conn, msg):
        t = msg.get("type")
        if t == "label_set" and self.label_mode:
            result = {"v": 1, "type": "label_result", "id": msg["id"], "request_id": msg["request_id"]}
            if self.label_mode == "refuse":
                result.update(status="error", error="revision_conflict")
            else:
                result.update(status="ok", address=msg["endpoint"], source="owner", label=msg["label"],
                              changed=True, revision=msg["expected_revision"] + 1, actor="Ada via Mission Control")
            ws_send_text(conn, json.dumps(result))
            return
        if t == "decision_history" and self.decision_history_handler is not None:
            sources = self.decision_history_handler(msg)
            if sources is None:
                ws_send_close(conn, 1001, "restart")
                return
            ws_send_text(conn, json.dumps({"v": 1, "type": "decision_history_page", "re": msg["id"],
                                           "sources": sources}))
            return
        if t == "subscribe" and msg["scope"]["kind"] == "executor":
            errors = self.executor_errors.get(msg["scope"]["node"], [])
            if errors:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "fatal": False, "code": errors.pop(0)}))
                return
        if t == "subscribe" and msg["scope"]["kind"] == "live_view":
            assert self.workspace_live
            scope = msg["scope"]
            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"],
                "sub": msg["sub"], "mode": "snapshot", "stream_epoch": "live"}))
            ws_send_text(conn, json.dumps({"v": 1, "type": "live_rows", "sub": msg["sub"],
                "generation": scope["generation"], "cursor": 1, "available": "ok",
                "rows": [{"cursor": 1, "kind": "turn", "text": "Adapter started a turn"}]}))
            return
        if t == "pane_view":
            if not self.workspace_pane or (msg["node"] != self.workspace_pane_node
                                           and msg["node"] not in self.workspace_pane_nodes):
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                    "code": "not_found_or_denied", "fatal": False}))
            else:
                frame = {"v": 1, "type": "pane_view", "re": msg["id"],
                         **{k: msg[k] for k in ("node", "session_id", "generation")},
                         "text": 'Build finished\n<img src=x onerror="alert(1)">', "truncated": True}
                if self.workspace_pane_held is not None:
                    with self.cond:
                        self.workspace_pane_held.append((conn, frame))
                        self.cond.notify_all()
                else:
                    ws_send_text(conn, json.dumps(frame))
            return
        if t == "hello":
            offered = msg.get("capabilities")
            caps = (["harness_live"] + (["harness_live_errors"] if "harness_live_errors" in offered else [])
                    if self.harness_live else []) if "harness_live" in offered else self.caps()
            if "harness_live_timestamps" not in (offered or []):
                caps = [cap for cap in caps if cap != "harness_live_timestamps"]
            if not self.viewer and self.session_history_pages is not None and "session_history_v1" in offered:
                caps.append("session_history_v1")
            if not self.viewer and self.decision_history_handler is not None and "decision_history_v1" in (offered or []):
                caps.append("decision_history_v1")
            if not self.viewer and self.label_mode and "label_manage_v2" in offered:
                caps.append("label_manage_v2")
            if self.recipient_body_cap and "recipient_body" in offered:
                caps.append("recipient_body")
            if self.reply_id_cap and "transcript" in caps and "reply_transport_ids" in offered:
                caps.append("reply_transport_ids")
                self.reply_id_connections.add(conn)
            if not self.viewer and "endpoint_transcript_page" in (offered or []):
                caps.append("endpoint_transcript_page")
                self.endpoint_page_connections.add(conn)
            if not self.viewer and "send_attribution" in (offered or []):
                caps.append("send_attribution")
            if not self.viewer and self.read_continuity and "read_continuity" in (offered or []):
                caps.append("read_continuity")
                self.continuity_sockets.add(conn)
            if self.workspace_live and "live_view" in offered:
                caps.append("live_view")
            if "attention_no_listener" in offered:
                caps.append("attention_no_listener")
            if "attention_tools_denied" in offered:
                caps.append("attention_tools_denied")
            pane_advertisement = {}
            if self.workspace_pane and "pane_view" in offered:
                caps.append("pane_view")
                if self.workspace_pane_node:
                    pane_advertisement["pane_view_node"] = self.workspace_pane_node
                if self.workspace_pane_nodes:
                    pane_advertisement["pane_view_nodes"] = self.workspace_pane_nodes
            ws_send_text(conn, json.dumps({
                "v": 1, "type": "hello", "re": msg["id"], "protocol": 1, "capabilities": caps,
                **pane_advertisement,
                "connection": "c_1", "actor": {"principal": self.principal, "display": self.actor_display, "class": "browser",
                    **({"send_scope": self.send_scope} if "send_attribution" in caps else {}),
                    **({"send_alias": "Ada"} if self.send_attribution else {}),
                    **({"read_scope": self.read_proof()} if "read_continuity" in caps else {})},
                "lease_expires_at": NOW_MS + 600000, "server_at": NOW_MS,
                "limits": {"max_client_message_bytes": 16384, "max_server_message_bytes": 262144,
                           "max_json_depth": 16, "subscriptions_per_connection": 16, "tick_interval_ms": 15000}}))
        elif t == "history":
            before = msg.get("before")
            if before is None and self.hold_latest_history:
                return
            if before is not None and self.hold_older_history:
                return
            if msg["scope"]["kind"] == "session" and self.session_history_pages is not None:
                items, next_before = self.session_history_pages[before]
            elif self.history_pages is not None:
                items, next_before = self.history_pages[before]
            else:
                items = history() + self.extra_history + (self.earlier_history if before else [])
                next_before = self.history_before if before is None else None
            if msg["scope"]["kind"] == "node":
                items = [item for item in items if item["node"] == msg["scope"]["node"]]
            items = [item for item in items if item["node"] not in self.masked_nodes and
                     (self.visible_nodes is None or item["node"] in self.visible_nodes)]
            if conn not in self.reply_id_connections:
                items = [{**item, "event": {key: value for key, value in item["event"].items() if key != "pushed_id"}}
                         for item in items]
            reply = {
                "v": 1, "type": "history_page", "re": msg["id"], "retained_from": NOW_MS - 86_400_000,
                "truncated": False, "items": items,
                **({"before": next_before} if next_before else {})}
            if self.defer_session_pages and msg["scope"]["kind"] == "session":
                with self.cond:
                    self.deferred_session_pages[before] = (conn, reply)
                    self.cond.notify_all()
            else:
                ws_send_text(conn, json.dumps(reply))
        elif t == "message_body":
            mid = msg["message_id"]
            self.body_attempts.setdefault(mid, []).append(time.monotonic())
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
                if mid.startswith("m-code-"):
                    out = {"v": 1, "type": "error", "re": msg["id"], "code": mid[len("m-code-"):], "fatal": False}
                elif mid.startswith("m-null-"):
                    out = {"v": 1, "type": "message_body", "re": msg["id"], "node": msg["node"], "message_id": mid, "body": None}
                elif mid in self.rate_limit_once:
                    self.rate_limit_once.discard(mid)
                    with self.cond:
                        self.rate_limit_sent_at[mid] = time.monotonic()
                        self.cond.notify_all()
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
            if mid in self.body_gates:
                arrived, allow = self.body_gates[mid]

                def answer_when_released():
                    arrived.set()
                    if allow.wait(15):
                        answer()

                threading.Thread(target=answer_when_released, daemon=True).start()
            elif mid in self.delay:
                threading.Timer(self.delay[mid], answer).start()
            else:
                answer()
        elif t == "text_batch":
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
                elif (mid, seq) in self.exact_reply_texts:
                    out["reply"] = {"seq": seq, "message_id": mid, "created_at": NOW,
                                    "replier_session_id": "s-build", "text": self.exact_reply_texts[mid, seq],
                                    "truncated": False}
                elif mid == "m-mixed" and seq is not None:
                    if seq == 1:
                        out["code"] = "unavailable"
                    else:
                        out["reply"] = {"seq": seq, "message_id": mid, "created_at": NOW,
                                        "replier_session_id": "s-build", "text": f"Mixed reply {seq}", "truncated": False}
                elif mid in self.rate_limit_once:
                    self.rate_limit_once.discard(mid)
                    out["code"] = "rate_limited"
                elif "audit" in mid or self.deny:
                    out["code"] = "not_found_or_denied"
                elif seq is None:
                    text = BODIES.get(mid)
                    out["body"] = {"created_at": NOW - 600, "text": text, "truncated": False} if text else None
                else:
                    out["reply"] = ({"seq": 1, "message_id": mid, "created_at": NOW - 500, "replier_session_id": "s-build",
                                     "text": REPLIES[mid], "truncated": False} if mid in REPLIES and seq == 1 else None)
                ws_send_text(conn, json.dumps(out))
            ws_send_text(conn, json.dumps({"v": 1, "type": "text_batch_done", "re": msg["id"]}))
        elif t == "transcript":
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
            if self.deny:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "code": "not_found_or_denied", "fatal": False}))
                return
            replies = [{"seq": 1, "message_id": mid, "created_at": NOW - 500, "replier_session_id": "s-build",
                        "text": REPLIES[mid], "truncated": False}] if mid in REPLIES else []
            ws_send_text(conn, json.dumps({"v": 1, "type": "transcript", "re": msg["id"], "node": msg["node"],
                                           "message_id": mid, "replies": replies, "has_more": False}))
        elif (t == "prepare" and msg.get("verb") == "send") or (t == "commit" and msg.get("request_id") in self.send_requests):
            self.reply_send(conn, msg)
        elif t == "harness_live":
            if self.harness_live_unsupported:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "code": "unsupported", "fatal": False}))
        elif t == "harness_transcript":
            if self.hold_earlier_transcript and "cursor" in msg:
                return
            if self.harness_error:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": self.harness_error,
                                               "fatal": False}))
                return
            empty = {"ignored_records": 0, "oversized_records": 0, "malformed_records": 0,
                     "earlier_window_omitted": False, "incomplete_tail": False}
            if msg.get("cursor"):
                page = {"events": [{"kind": "message", "role": "assistant", "content": {"text": TX_PAGE2, "truncated": False}}],
                        **empty}
            elif self.transcript_events is not None:
                page = {"events": self.transcript_events, **empty}
            else:
                page = {"events": [
                    {"kind": "turn_started"},
                    {"kind": "message", "role": "user", "content": {"text": TX_USER, "truncated": False}},
                    {"kind": "tool_call", "name": "Bash", "arguments": {"text": "git status --short", "truncated": False}},
                    {"kind": "tool_result", "output": {"text": " M notes.md", "truncated": False}},
                    {"kind": "message", "role": "assistant", "content": {"text": TX_ASSISTANT, "truncated": False}},
                    {"kind": "turn_completed"}], **empty, "next_cursor": "a" * 32}
            if self.harness_tail and not self.harness_tail_legacy:
                assert msg.get("tail_v1") is True
                page["newest_first"] = True
                if not msg.get("cursor"):
                    page["events"][-1]["error"] = True
                    page["events"] = [dict(kind="message", role="assistant", content=dict(text=f"Tail row {i}", truncated=False))
                                      for i in range(0 if self.harness_tail_short else 36)] + page["events"]
            if self.harness_live_history and msg.get("live_before"):
                page = {"events": [{"kind": "message", "role": "assistant",
                                    "content": {"text": "Before the live snapshot", "truncated": False},
                                    **({"timestamp": self.earlier_transcript_timestamp} if self.earlier_transcript_timestamp else {})}],
                        **empty, "newest_first": True}
            ws_send_text(conn, json.dumps({"v": 1, "type": "harness_transcript", "re": msg["id"], "node": msg["node"],
                                           "session": msg["session"], "page": page}))
        elif t == "choice_view":
            ws_send_text(conn, json.dumps({"v": 1, "type": "choice_view", "re": msg["id"],
                **{k: msg[k] for k in ("node", "session_id", "generation", "turn_id", "choice_id")},
                "outcome": "pending", "choice": {"choice_id": msg["choice_id"], "expires_at": NOW + 300,
                    "message": "Select a rollout option.", "selects": [{"name": "option", "title": "Option",
                        "multi": False, "required": True, "options": [{"value": "continue", "title": "Continue"},
                            {"value": "cancel", "title": "Decline rollout"}]}]}}))
        elif t == "prepare" and msg.get("verb") == "replace":
            rid = msg["request_id"]
            target = msg["target"]
            selector = dict(target["selector"])
            if self.principal not in self.restart_allowed:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                    "code": "not_found_or_denied", "fatal": False}))
                return
            self.restart_prepares[rid] = target
            if self.restart_bad_echo:
                selector["generation"] += 1
            ws_send_text(conn, json.dumps({"v": 1, "type": "prepared", "re": msg["id"], "request_id": rid,
                "intent": "restart_" + rid, "digest": "sha256:" + "b" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": "replace", "node": target["node"], "selector": selector,
                    "params": [{"name": "reason", "value": "interrupted"}]}}))
        elif t == "commit" and msg.get("intent", "").startswith("restart_"):
            rid = msg.get("request_id")
            target = self.restart_prepares.get(rid)
            if not target or msg["intent"] != "restart_" + rid:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                    "code": "not_found_or_denied", "fatal": False}))
                return
            if rid not in self.restart_receipts:
                row = self.exec[target["node"]]["sessions"][0]
                receipt = {"v": 1, "type": "receipt", "request_id": rid,
                    "receipt_id": "restart-receipt-" + rid, "outcome": "admitted", "at": NOW_MS}
                if row["generation"] != target["selector"]["generation"]:
                    receipt.update(outcome="refused", code="target_changed")
                else:
                    self.restart_effects += 1
                    row["generation"] += 1
                    row.pop("interrupt", None)
                self.restart_receipts[rid] = receipt
            receipt = self.restart_receipts[rid]
            self.restart_replies.append(receipt["receipt_id"])
            if self.restart_drop:
                self.restart_drop = False
                ws_send_close(conn, 1001, "restart")
            else:
                ws_send_text(conn, json.dumps({**receipt, "re": msg["id"]}))
        elif t == "lookup" and msg.get("request_id") in self.restart_receipts:
            receipt = self.restart_receipts[msg["request_id"]]
            ws_send_text(conn, json.dumps({**receipt, "lookup": True, "re": msg["id"]}))
        elif t == "prepare" and msg.get("verb") == "dispatch":
            rid = msg["request_id"]
            if self.principal not in self.launch_allowed or not self.launch_declared:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                    "code": "not_found_or_denied", "fatal": False}))
                return
            template = self.exec[msg["target"]["node"]]["templates"][0]
            self.launch_prepares.add(rid)
            ws_send_text(conn, json.dumps({"v": 1, "type": "prepared", "re": msg["id"], "request_id": rid,
                "intent": "launch_" + rid, "digest": "sha256:" + "b" * 64, "expires_at": NOW_MS + 60000,
                "presentation": {"verb": "dispatch", "node": msg["target"]["node"], "selector": msg["target"]["selector"],
                    "template": template, "params": [{"name": "brief", "value": msg["params"]["brief"]},
                        {"name": "base", "value": msg["params"].get("base_revision", template["base_revision"])}]}}))
        elif t == "commit" and msg.get("intent", "").startswith("launch_"):
            rid = msg.get("request_id")
            if rid not in self.launch_prepares or msg["intent"] != "launch_" + rid:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                    "code": "not_found_or_denied", "fatal": False}))
                return
            receipt = self.launch_effects.setdefault(rid, {"v": 1, "type": "receipt", "request_id": rid,
                "receipt_id": "launch-receipt-" + rid, "outcome": "admitted", "at": NOW_MS})
            if self.launch_drop:
                self.launch_drop = False
                ws_send_close(conn, 1001, "restart")
            else:
                ws_send_text(conn, json.dumps({**receipt, "re": msg["id"]}))
        elif t == "lookup" and self.launch_effects:
            receipt = self.launch_effects.get(msg.get("request_id"))
            if receipt:
                ws_send_text(conn, json.dumps({**receipt, "lookup": True, "re": msg["id"]}))
            else:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                    "code": "not_found_or_denied", "fatal": False}))
        elif t == "prepare" and msg.get("verb") == "choose":
            ws_send_text(conn, json.dumps({"v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_" + msg["request_id"], "digest": "sha256:" + "b" * 64,
                "expires_at": NOW_MS + 60000, "presentation": {"verb": "choose", "node": msg["target"]["node"],
                    "selector": msg["target"]["selector"], "params": [
                        {"name": name, "value": values} for name, values in msg["params"]["answers"].items()]}}))
        elif t == "prepare" and msg.get("verb") in ("stop", "interrupt", "compact"):
            selector = dict(msg["target"]["selector"])
            if self.decide_mode == "wrong-stop-generation":
                selector["generation"] += 1
            prepared = {"v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                        "intent": "intent_" + msg["request_id"], "digest": "sha256:" + "b" * 64,
                        "expires_at": NOW_MS + 60000, "presentation": {
                        "node": msg["target"]["node"], "verb": msg["verb"], "selector": selector,
                        "params": [{"name": k, "value": v} for k, v in msg["params"].items()]}}
            ws_send_text(conn, json.dumps(prepared))
        elif t == "prepare":
            mode = self.decide_mode
            if mode.startswith("prepare-error:"):
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": mode.split(":", 1)[1],
                                               "fatal": False}))
                return
            prepared = {
                "v": 1, "type": "prepared", "re": msg["id"], "request_id": msg["request_id"],
                "intent": "intent_" + msg["request_id"], "digest": "sha256:" + "b" * 64, "expires_at": NOW_MS + 60000,
                # tamper: the server presents another action than the one shown
                "presentation": decide_presentation(
                    msg, self.live_action(msg), omit_ref=mode == "omit-ref", tool="Write" if mode == "tamper" else None,
                    other_action={"subject": "rm -rf /tmp/synthetic", "more": 0} if mode == "tamper-action" else None,
                    binding=None if mode == "omit-binding" else
                    bound(LEAD, 2) if mode == "tamper-binding" else self.live_binding(msg))}
            if self.furnish_review and msg["params"].get("review_detail"):
                prepared["review_detail"] = {
                    "action": "read", "items": [{"kind": "location", "withholding": "redacted"}],
                    "counts": {"total_items": 2, "omitted_items": 1},
                }
            if mode in ("omit-action", "empty-action"):
                params = prepared["presentation"]["params"]
                if mode == "omit-action":
                    prepared["presentation"]["params"] = [p for p in params if p["name"] != "action"]
                else:
                    next(p for p in params if p["name"] == "action")["value"] = {"subject": "", "more": 0}
            if mode == "tamper-ref":
                next(p for p in prepared["presentation"]["params"] if p["name"] == "approval_ref")["value"] = "wrong-ref"
            if mode == "hold-prepared":
                self.held_prepared.append(prepared)
            else:
                ws_send_text(conn, json.dumps(prepared))
        elif t == "commit":
            rid = msg["request_id"]
            receipt = {"v": 1, "type": "receipt", "request_id": rid, "receipt_id": "receipt_" + rid, "at": NOW_MS + 400}
            mode = self.decide_mode
            if mode == "mismatch":
                # Correlated to this commit but naming another request: it settles nothing.
                ws_send_text(conn, json.dumps({**receipt, "re": msg["id"], "request_id": "f" * 32, "outcome": "admitted"}))
                self.held.append({**receipt, "outcome": "admitted"})
                return
            ws_send_text(conn, json.dumps({**receipt, "re": msg["id"], "outcome": "effect_unknown"}))
            if mode == "hold":
                self.held.append({**receipt, "outcome": "admitted"})
            elif mode == "unknown":
                ws_send_text(conn, json.dumps({**receipt, "outcome": "effect_unknown"}))
            elif mode == "not_written":
                ws_send_text(conn, json.dumps({**receipt, "outcome": "admitted",
                    "executor": {"receipt": {"submission": "not_written"}}}))
            elif mode.startswith("refuse:"):
                ws_send_text(conn, json.dumps({**receipt, "outcome": "refused", "code": mode.split(":", 1)[1]}))
            else:
                ws_send_text(conn, json.dumps({**receipt, "outcome": "admitted"}))
        elif t == "lookup":
            if self.send_lookup_denied and msg.get("request_id") in self.send_requests:
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "code": "not_found_or_denied", "fatal": False}))
            elif self.send_lookup_admitted and msg.get("request_id") in self.send_requests:
                rid = msg["request_id"]
                ws_send_text(conn, json.dumps({"v": 1, "type": "receipt", "re": msg["id"], "request_id": rid,
                    "receipt_id": "receipt_" + rid, "at": NOW_MS + 500, "lookup": True,
                    "outcome": "admitted", "message": {"id": SENT_MID, "address": LEAD}}))
            elif self.lookup_outcome == "error":
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": "not_found", "fatal": False}))
            elif self.lookup_outcome == "unavailable":
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"], "code": "unavailable", "fatal": False}))
            else:
                ws_send_text(conn, json.dumps({"v": 1, "type": "receipt", "re": msg["id"], "request_id": msg["request_id"],
                                               "receipt_id": "receipt_" + msg["request_id"], "at": NOW_MS + 500,
                                               "outcome": self.lookup_outcome, "lookup": True}))
        elif t == "subscribe" and msg["scope"]["kind"] == "executor":
            node = msg["scope"]["node"]
            drop_key = f"executor:{node}"
            if self.drop_sub_acks.get(drop_key, 0) > 0:
                self.drop_sub_acks[drop_key] -= 1
                self.held_sub_acks.append((conn, msg))
                return
            self.exec_subs[node] = msg["sub"]
            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"], "sub": msg["sub"],
                                           "mode": "snapshot", "stream_epoch": "e1"}))
            if self.drop_sub_snapshots.get(drop_key, 0) > 0:
                self.drop_sub_snapshots[drop_key] -= 1
                return
            ws_send_text(conn, json.dumps({"v": 1, "type": "snapshot", "sub": msg["sub"], "part": 0, "final": True,
                                           "stream_epoch": "e1", "cursor": f"x_{node}_c1", "server_at": NOW_MS + 100,
                                           "truncated": False, "nodes": [], "executor": self.exec[node]}))
        elif t == "subscribe":
            kind = msg["scope"]["kind"]
            if kind == "attention" and self.drop_sub_acks.get("attention", 0) > 0:
                self.drop_sub_acks["attention"] -= 1
                self.held_sub_acks.append((conn, msg))
                return
            resume = kind == "fleet" and self.resume_fleet and "cursor" in msg
            ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"], "sub": msg["sub"],
                                           "mode": "resume" if resume else "snapshot", "stream_epoch": "e1"}))
            if not resume:
                snap = {"v": 1, "type": "snapshot", "sub": msg["sub"], "part": 0, "final": True,
                        "stream_epoch": "e1", "cursor": f"{msg['sub']}_c1", "server_at": NOW_MS + 100, "truncated": False, "nodes": []}
                if kind == "fleet":
                    snap["nodes"] = [node for node in self.nodes() if node["node"] not in self.masked_nodes and
                                     (self.visible_nodes is None or node["node"] in self.visible_nodes)]
                    if conn in self.endpoint_page_connections:
                        for node in snap["nodes"]:
                            for entry in node["endpoints"]:
                                descriptor = entry["descriptor"]
                                page = self.endpoint_page_overrides.get(descriptor["id"],
                                    "page_v1" if descriptor["harness"] in ("codex", "claude", "agy") else "unavailable")
                                if page is not None:
                                    descriptor["transcript_page"] = page
                elif kind == "attention":
                    snap["attention"] = self.attention
                ws_send_text(conn, json.dumps(snap))
            if kind == "fleet" and conn in self.continuity_sockets:
                ready = {"v": 1, "type": "continuity_ready", "sub": msg["sub"], "read_scope": self.read_proof()}
                if self.hold_continuity_ready:
                    self.held_continuity.append((conn, ready))
                else:
                    ws_send_text(conn, json.dumps(ready))


def make_handler(fx: Fixture):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            if self.path == "/v1/mission-control/snapshot/fleet":
                with fx.cond:
                    fx.probe_count += 1
                    fx.cond.notify_all()
                self.send_response(fx.probe_status or (403 if fx.refuse_upgrade else 200))
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_error(404)

        def do_POST(self):
            if not fx.account_fixture or self.path != "/logout":
                self.send_error(404)
                return
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            fx.account_posts.append((body, self.headers.get("Origin")))
            if body != "csrf=fixture-csrf" or self.headers.get("Origin") != f"http://{self.headers['Host']}":
                self._send(403, "text/plain", b"Sign-out refused")
                return
            fx.account_signed_in = False
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?")[0]
            if self.headers.get("Upgrade", "").lower() == "websocket":
                if fx.refuse_upgrade or not fx.account_signed_in:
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
                    fx.frames_by_conn[conn] = connection_frames = []
                    fx.cond.notify_all()
                closing = False
                try:
                    while True:
                        op, data = ws_recv_frame(conn)
                        if op is None or op == 0x8:
                            break
                        if op == 0x1 and not closing:
                            msg = json.loads(data)
                            if msg.get("type") == "fixture_close":
                                closing = True
                                if msg.get("auth_reason") in ("invalid credentials", "lease_expired"):
                                    ws_send_close(conn, 4401, msg["auth_reason"])
                                else:
                                    ws_send_close(conn, 1000, "idle")
                                continue
                            with fx.cond:
                                fx.frames.append(msg)
                                connection_frames.append(msg)
                                held = fx.hold_hello and msg["type"] == "hello"
                                fx.cond.notify_all()
                            if not held:
                                fx.reply(conn, msg)
                except OSError:
                    pass
                finally:
                    with fx.cond:
                        fx.closed_conns.append(conn)
                        fx.cond.notify_all()
                return
            if fx.account_fixture:
                if path == "/login":
                    fx.account_signed_in = True
                    self.send_response(303)
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                if path in ("/device", "/invites"):
                    fx.account_gets.append((path, fx.account_role))
                    if fx.account_role != "owner":
                        self._send(403, "text/plain", b"Access refused by the server")
                    else:
                        self._send(200, "text/html", f"<h1>{path} account settings</h1>".encode())
                    return
                if path in ("/", "/next/") and not fx.account_signed_in:
                    body = (f'<a href="/login" data-next-signin>Sign in</a>'
                            f'<script type="module" src="/assets/{fx.graph}"></script>') if path == "/next/" else '<a href="/login">Sign in</a>'
                    self._send(200, "text/html", body.encode())
                    return
            if path == "/next/":
                self._send(200, "text/html; charset=utf-8", fx.shell())
            elif path == "/":
                self._send(200, "text/html; charset=utf-8", fx.roster_shell())
            elif path in (f"/assets/{fx.js}", f"/assets/{fx.graph}", f"/assets/{fx.css}", f"/assets/{fx.roster_js}", f"/assets/{fx.roster_css}"):
                ctype = "application/javascript" if path.endswith(".js") else "text/css"
                name = path.rsplit("/", 1)[1]
                base = fx.roster if name.startswith("mc-roster.") else fx.assets
                self._send(200, f"{ctype}; charset=utf-8", (base / name).read_bytes())
            else:
                self._send(404, "text/plain", b"not found")

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "same-origin")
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
        page.set_default_timeout(15000)
        page.errors = []
        page.on("pageerror", lambda e: page.errors.append(str(e)))
        page.goto(f"{self.origin}/next/{hash_}", wait_until="domcontentloaded")
        page.wait_for_selector("[data-mc-next] .mc-session", state="attached", timeout=8000)
        return context, page


def open_session_menu(page, kind):
    menu = page.locator(f"[data-session-disclosure='{kind}']")
    if menu.get_attribute("open") is None:
        menu.locator(":scope > summary").click()
    return menu


def open_session_details(page):
    toggle = page.locator("[data-session-details-toggle]")
    if toggle.get_attribute("aria-expanded") != "true":
        toggle.click()
    return toggle


def click_session_option(page, target):
    if target.is_visible():
        target.click()
        return
    filters = page.locator(".mc-filters-toggle")
    if filters.is_visible():
        filters.click()
        if target.is_visible():
            target.click()
            if filters.get_attribute("aria-expanded") == "true":
                filters.click()
            return
        filters.click()
    details = open_session_details(page)
    if not target.is_visible():
        page.locator(".mc-prefs summary").click()
    target.click()
    details.click()


def open_review(page):
    review = page.locator(".mc-req-review").first
    if review.get_attribute("open") is None:
        review.locator("summary").click()

def cell_executor_subscription_retry(run):
    run.fx.executor_errors = {WS1: ["rate_limited"], BOX: ["forbidden"]}
    context, page = open_lead(run)
    try:
        def requests(node):
            return [f for f in run.fx.frames if f["type"] == "subscribe" and
                    f["scope"] == {"kind": "executor", "node": node}]
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: len(requests(WS1)) >= 2, timeout=6)
        assert len(requests(WS1)) == 2
        assert len(requests(BOX)) == 1
    finally:
        context.close()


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


def cell_text_batch(run):
    """With text_batch, the rows on screen are read as a page, never one read per row; a rate-limited row
    waits and is read again; a denied row keeps its own reason."""
    run.fx.batch = True
    run.fx.rate_limit_once = {f"m-{PAIRS - 2}"}
    context = run.browser.new_context(viewport={**run.viewport, "height": 2400})
    context, page = open_lead(run, context=context)
    try:
        expect(page.locator(".mc-text").filter(has_text=send_text(PAIRS - 1))).to_be_visible(timeout=8000)
        # m-10's first answer is rate limited (its reply row, the first item naming m-10): it waits, then is read again.
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 2))).to_be_visible(timeout=25000)
        for text in (send_text(0), reply_text(0), TRAVEL_TEXT):
            expect(page.locator(".mc-text").filter(has_text=text)).to_be_attached()

        singles = [f for f in run.fx.frames if f["type"] in ("message_body", "transcript")]
        assert not singles, f"per-row reads beside text_batch: {singles[:3]}"
        batches = [f["items"] for f in run.fx.frames if f["type"] == "text_batch"]
        sizes = [len(batch) for batch in batches]
        print(f"  text_batch requests: {len(batches)}, rows each: {sizes}", flush=True)
        assert batches and all(1 <= size <= 100 for size in sizes), sizes
        assert any(size > 1 for size in sizes), f"every batch named one row: {sizes}"

        rows = [(item["node"], item["message_id"], item.get("seq")) for batch in batches for item in batch]
        expected = {(WS1, f"m-{i}", None) for i in range(PAIRS)}
        expected.update((BOX, f"m-{i}", 1) for i in range(PAIRS))
        expected.add((LAP, "m-travel", None))
        assert set(rows) == expected, (expected - set(rows), set(rows) - expected)
        retried = (BOX, f"m-{PAIRS - 2}", 1)
        assert rows.count(retried) >= 2, rows
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_text_watchdog(run):
    """A lost batch response is retried once without dropping the authenticated socket."""
    run.fx.batch = True
    run.fx.drop_text_batch_once = True
    before = len(run.fx.frames)
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.locator(".mc-text").filter(has_text=send_text(PAIRS - 1))).to_be_visible(timeout=22000)
        batches = [f for f in run.fx.frames[before:] if f.get("type") == "text_batch"]
        assert len(batches) == 2, batches
        assert batches[0]["id"] != batches[1]["id"]
        assert batches[0]["items"] == batches[1]["items"]
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_batch_text_limits(run):
    """One oversized body cannot disconnect the client or discard the rest of its batch."""
    run.fx.batch = True
    mid = f"m-{PAIRS - 1}"
    original = BODIES[mid]
    BODIES[mid] = "Large body " + "é" * 8192
    try:
        context, page = open_lead(run)
        try:
            row = page.locator(f"[data-item='msg:{mid}:']")
            expect(row).to_contain_text("Large body ")
            expect(row).to_contain_text("truncated at the text limit")
            expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_have_count(1)
            assert len(frames_of(run.fx, "hello")) == 1
        finally:
            context.close()
    finally:
        BODIES[mid] = original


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


def cell_text_mixed_versions(run):
    run.fx.batch = True
    run.fx.reachable_laptop = True
    run.fx.extra_history = [{"kind": "exchange", "node": BOX if name == "relay" else LAP, "event": event(
        910 + i, NOW - 8 + i, "reply_recorded", BUILD if name == "relay" else TRAVEL, LEAD, "m-version-" + name,
        "retained_at_capture", reply_id=2, outcome="pushed")}
        for i, name in enumerate(("relay", "old", "denied", "expired"))]
    before = len(run.fx.frames)
    context, page = open_lead(run)
    try:
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        def row(name):
            if name == "expired":
                return page.locator("[data-fold='fold:history:msg:m-version-expired:2']")
            if name == "denied" and not page.locator("[data-item='msg:m-version-denied:2']").count():
                return page.locator("[data-fold='fold:history:msg:m-version-denied:2']")
            return page.locator(f"[data-item='msg:m-version-{name}:2']")
        assert_mixed_version_rows(page, run.fx, before, row, f"m-{PAIRS - 1}")
    finally:
        context.close()


def cell_text_mixed_sequences(run):
    run.fx.batch = True
    def reply(seq):
        return {"kind": "exchange", "node": BOX, "event": event(
            850 + seq, NOW - 5 + seq, "reply_recorded", BUILD, LEAD, "m-mixed",
            "retained_at_capture", reply_id=seq, outcome="pushed")}
    run.fx.extra_history = [reply(1), reply(2)]
    context, page = open_lead(run)
    try:
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(page.locator("[data-text='msg:m-mixed:2']")).to_have_text("Mixed reply 2")
        bad = page.locator("[data-fold='fold:history:msg:m-mixed:1']")
        expect(bad).to_have_count(1)
        before = len(run.fx.frames)
        run.fx.push(reply(3))
        page.evaluate("document.querySelector('[data-stream]').scrollTop = 1e9")
        expect(page.locator("[data-text='msg:m-mixed:3']")).to_have_text("Mixed reply 3")
        queries = [i for frame in run.fx.frames[before:] if frame.get("type") == "text_batch" for i in frame["items"]]
        assert queries == [{"node": BOX, "message_id": "m-mixed", "seq": 3}], queries
        expect(bad).to_have_count(1)
    finally:
        context.close()


def cell_rate_limited(run):
    """A rate-limited read waits and retries; it never reads as "text unavailable"."""
    mid = f"m-{PAIRS - 1}"
    run.fx.rate_limit_once = {mid}
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible(timeout=8000)
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: mid in run.fx.rate_limit_sent_at, timeout=8), \
                f"{mid} was never rate-limited"
        # Force an IntersectionObserver re-entry while rate-limited: a mutant that skips
        # TextReadRetry.retry leaves no backoffUntil and immediately re-queues via want().
        stream = page.locator("[data-stream]")
        stream.evaluate("el => { el.scrollTop = 0; }")
        wait_quiet(page, 200)
        stream.evaluate("el => { el.scrollTop = el.scrollHeight; }")
        wait_quiet(page, 1000)
        expect(page.locator("[data-fold]")).to_have_count(0)
        expect(page.locator(".mc-text").filter(has_text=send_text(PAIRS - 1))).to_be_visible(timeout=25000)
        attempts = run.fx.body_attempts[f"m-{PAIRS - 1}"]
        assert len(attempts) == 2 and attempts[1] - attempts[0] >= 14.9, attempts
        elapsed = time.monotonic() - run.fx.rate_limit_sent_at[mid]
        assert elapsed >= 10.0, f"rate-limited retry bypassed 15s backoff ({elapsed:.2f}s)"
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
        expect(page.locator("[data-tx-kind]").first).to_be_attached(timeout=5000)
        expect(page.locator(".mc-text").filter(has_text=send_text(PAIRS - 3))).to_be_visible(timeout=5000)
        wait_quiet(page, 250)
        a = page.locator(".mc-text").filter(has_text=send_text(PAIRS - 2))
        b = page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 2))
        a.evaluate("el => { el.__probe = 'kept'; el.scrollIntoView({ block: 'center' }); }")
        wait_quiet(page, 150)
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
        run.fx.probe_status = 503
        ws_send_close(run.fx.conns[-1], 4403, "revoked")
        expect(page.locator("[data-state='revoked']")).to_be_visible(timeout=5000)
        whole = page.locator("body").inner_text()
        for secret in (send_text(PAIRS - 1), reply_text(PAIRS - 1), "design-lead", "nix-builder", "module 11"):
            assert secret not in whole, f"protected content {secret!r} still shown after revoke"
        run.fx.probe_status = 403
        expect(page.locator("[data-connection='Signed out']")).to_be_visible(timeout=5000)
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
        expect(page.locator("[data-missing-body]").last).to_contain_text("not found or denied")
        # Visit every row under the replacement grant before checking the all-missing summary.
        for row in page.locator("[data-stream] .mc-msg").all():
            row.scroll_into_view_if_needed()
            expect(row.locator("[data-missing-body]")).to_contain_text("not found or denied")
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
            jump = p.get_by_role("button", name="Jump to last read")
            expect(jump).to_be_visible(timeout=8000)
            assert p.locator("[data-stream]").evaluate("el => el.scrollHeight - el.clientHeight - el.scrollTop < 4")
            jump.click()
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


def cell_return_exact_delayed(run):
    exercise_return_exact_delayed(run)


def cell_return_exact_reflow(run):
    exercise_return_exact_delayed(run, reflow=True)


def exercise_return_exact_delayed(run, *, reflow=False):
    """Deterministic control: a message above the viewport settles after restore; anchor stays pinned,
    and after a deliberate user scroll a second late message does not snap back to the old anchor."""
    held_reads = {}
    context, page = open_lead(run)
    try:
        stream = page.locator("[data-stream]")
        target = page.locator("[data-item='msg:m-1:']")
        target.evaluate("el => el.scrollIntoView({ block: 'start' })")
        expect(target.locator("[data-text]")).to_be_visible(timeout=8000)
        target.evaluate("el => { el.scrollIntoView({ block: 'start' }); el.closest('[data-stream]').scrollTop += 12; }")
        wait_quiet(page, 600)
        probe = """el => { const top = el.getBoundingClientRect().top;
            const r = [...el.querySelectorAll('[data-item]')].find(x => x.getBoundingClientRect().bottom > top);
            return [r.dataset.item, Math.round(r.getBoundingClientRect().top - top)]; }"""
        place = stream.evaluate(probe)
        page.close()
        context.add_init_script("""
            window.ResizeObserver = class extends ResizeObserver {
                constructor(callback) {
                    super((entries, observer) => {
                        for (const entry of entries) window.resizeWitness?.add(entry.target);
                        callback.call(observer, entries, observer);
                    });
                }
            };
        """)
        held_reads = {mid: (threading.Event(), threading.Event()) for mid in ("m-0", "m-1")}
        run.fx.body_gates = held_reads
        _, again = run.page(context=context)
        expect(again.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible()
        again.get_by_role("button", name="Jump to last read").click()
        expect(again.locator(".mc-text").filter(has_text=send_text(4))).to_be_visible(timeout=8000)
        expect(again.locator("[data-item='msg:m-2:'] [data-text]")).to_be_visible(timeout=8000)
        # Pre-arrival: m-1 is still pending and the restored anchor already matches `place`.
        expect(again.locator("[data-item='msg:m-1:']")).to_have_attribute("data-pending", "")
        expect(again.locator("[data-item='msg:m-1:'] [data-text]")).to_have_count(0)
        saved = again.locator(f"[data-item='{place[0]}']")
        measure = "row => row.getBoundingClientRect().top - row.closest('[data-stream]').getBoundingClientRect().top"
        expect(saved).to_be_attached()
        if reflow:
            again.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        before_notice = saved.evaluate(measure)
        assert abs(before_notice - place[1]) <= 2, (place, before_notice)
        if reflow:
            # Late row reflow may redistribute height without resizing the list.
            heights = saved.evaluate("""row => {
                const list = row.closest('.mc-items');
                const previous = row.previousElementSibling;
                const later = list.querySelector("[data-item='msg:m-5:']");
                const height = list.getBoundingClientRect().height;
                const adjust = (element, delta) => {
                    const padding = parseFloat(getComputedStyle(element).paddingBottom);
                    element.style.paddingBottom = (padding + delta) + 'px';
                };
                adjust(previous, 4.609375);
                adjust(later, -4.609375);
                return [height, list.getBoundingClientRect().height];
            }""")
            assert abs(heights[1] - heights[0]) < 0.1, heights
            again.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
            after_reflow = saved.evaluate(measure)
            print(f"REFLOW_ANCHOR {place[0]} before={before_notice:.6f} after={after_reflow:.6f} "
                  f"list={heights[0]:.6f}→{heights[1]:.6f}", flush=True)
            assert abs(after_reflow - before_notice) <= 2, (place, before_notice, after_reflow)
            return
        growth = again.locator("[data-timeline-coverage]").evaluate("""el => {
            window.resizeWitness = new Set();
            const previous = el.getBoundingClientRect().height;
            const notice = document.createElement("p");
            notice.textContent = "Synthetic detail for an unavailable source. ".repeat(45);
            el.append(notice);
            // A concurrent items resize can restore the offset even without notice observation.
            const spacer = document.createElement("li");
            spacer.style.height = "50px";
            el.closest("[data-stream]").querySelector(".mc-items").append(spacer);
            return el.getBoundingClientRect().height - previous;
        }""")
        assert growth > 50, growth
        again.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        after_notice = saved.evaluate(measure)
        assert abs(after_notice - place[1]) <= 2, (place, after_notice)
        for selector in (".mc-items", "[data-stream-notices]"):
            assert again.locator("[data-stream] " + selector).evaluate(
                "el => window.resizeWitness.has(el)"
            ), f"missing resize notification for {selector}"
        assert held_reads["m-1"][0].wait(5)
        held_reads["m-1"][1].set()
        expect(again.locator("[data-item='msg:m-1:'] [data-text]")).to_have_text(send_text(1), timeout=5000)
        post = saved.evaluate(measure)
        assert abs(post - place[1]) <= 2, (place, post)
        # Deliberately scroll to a new position, then wait for a second delayed row (m-0) to arrive;
        # the view must hold the new position and not snap back to `place`.
        # Real reader input releases the restore pin before a resize can undo the scroll.
        again.locator("[data-stream]").hover()
        older = again.locator("[data-item='msg:m-0:']")
        again.mouse.wheel(0, round(older.evaluate(measure)) - 12)
        expect(older).to_be_in_viewport()
        assert held_reads["m-0"][0].wait(5)
        again.mouse.wheel(0, 340)
        wait_quiet(again, 300)
        moved = again.locator("[data-stream]").evaluate(probe)
        assert moved != place, f"scroll did not move anchor: {place}"
        # Force a notice resize in the same turn that m-0's arrival triggers scrollToAnchor,
        # so an unguarded async scroll event would overwrite the anchor with the shifted DOM.
        again.evaluate("""() => {
            const target = document.querySelector("[data-item='msg:m-0:']");
            const notices = document.querySelector("[data-stream-notices]");
            const mo = new MutationObserver(() => {
                if (!target.querySelector("[data-text]")) return;
                mo.disconnect();
                const detail = document.createElement("div");
                detail.style.height = "80px";
                notices.append(detail);
            });
            mo.observe(target, { childList: true, subtree: true });
        }""")
        held_reads["m-0"][1].set()
        expect(again.locator("[data-item='msg:m-0:'] [data-text]")).to_have_text(send_text(0), timeout=6000)
        again.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        final = again.locator("[data-stream]").evaluate(probe)
        assert final[0] == moved[0] and abs(final[1] - moved[1]) <= 2, f"notice/late row moved reader: {moved} -> {final}"
    finally:
        context.close()
        for _, release in held_reads.values():
            release.set()


def cell_stuck_running_decays(run):
    """A working session whose fresh_at aged past the bounded window decays to unknown (not green)."""
    run.fx.activity[BUILD] = act("working", NOW - 1900)
    context, page = open_lead(run)
    try:
        row = page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']")
        expect(row).to_be_visible()
        expect(row.locator(".mc-dot-unknown")).to_have_count(1)
        expect(row.locator(".mc-dot-running, .mc-dot-background")).to_have_count(0)
        row.click()
        expect(page.locator("[data-session-status]")).to_have_attribute("data-session-status", "unknown")
    finally:
        context.close()


def cell_periodic_running_stays_green(run):
    """A genuinely running session stays green under periodic activity updates within the window."""
    run.fx.activity[BUILD] = act("working", NOW - 1850, rev=1)
    context, page = open_lead(run)
    try:
        row = page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']")
        expect(row).to_be_visible()
        expect(row.locator(".mc-dot-unknown")).to_have_count(1)
        run.fx.push({"kind": "endpoint_upserted", "node": BOX, **endpoint(BUILD, BOX, "codex", "nix-builder", act("working", NOW - 10, rev=2))})
        expect(row.locator(".mc-dot-running")).to_have_count(1, timeout=5000)
        row.click()
        expect(page.locator("[data-session-status]")).to_have_attribute("data-session-status", "running")
    finally:
        context.close()


def cell_dot_tooltip(run):
    """Each session dot carries a title and aria-label with the status and verification time or reason."""
    run.fx.legacy = True
    run.fx.activity[LEAD] = act("working", NOW - 30)
    run.fx.activity[BUILD] = {**act("blocked", NOW - 15), "block": "permission"}
    context, page = open_lead(run)
    try:
        for sid, prefix in (
            (LEAD, "Running · verified "),
            (AUDIT, "Idle · verified "),
            (BUILD, "Needs permission · verified "),
        ):
            dot = page.locator(f".mc-session[data-session='{conv_key(WS1 if sid == LEAD else BOX, sid)}'] .mc-dot")
            expect(dot).to_have_attribute("title", re.compile(rf"^{re.escape(prefix)}.+ago$"))
            expect(dot).to_have_attribute("aria-label", re.compile(rf"^{re.escape(prefix)}.+ago$"))
        # Stale working decays to unknown with aged-out detail; legacy without activity reports unavailable.
        run.fx.push({"kind": "endpoint_upserted", "node": BOX, **endpoint(BUILD, BOX, "codex", "nix-builder", act("working", NOW - 1900, rev=2))})
        stale_dot = page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}'] .mc-dot")
        expect(stale_dot).to_have_attribute("title", "Activity stale · activity report aged out", timeout=5000)
        expect(stale_dot).to_have_attribute("aria-label", "Activity stale · activity report aged out")
        legacy_dot = page.locator(f".mc-session[data-session='{conv_key(WS1, LEGACY, 0)}'] .mc-dot")
        expect(legacy_dot).to_have_attribute("title", re.compile(r"^Activity unavailable · "))
        expect(legacy_dot).to_have_attribute("aria-label", re.compile(r"^Activity unavailable · "))
    finally:
        context.close()


def cell_status_legend_toggles(run):
    """The ? button in the picker header toggles a four-line status dot legend."""
    context, page = open_lead(run)
    try:
        toggle = page.locator("[data-legend-toggle]")
        legend = page.locator("[data-status-legend]")
        expect(toggle).to_have_attribute("aria-expanded", "false")
        expect(legend).to_have_count(0)
        toggle.click()
        expect(toggle).to_have_attribute("aria-expanded", "true")
        expect(legend).to_be_visible()
        expect(legend.locator("li")).to_have_count(4)
        toggle.click()
        expect(toggle).to_have_attribute("aria-expanded", "false")
        expect(legend).to_have_count(0)
    finally:
        context.close()


def cell_idle_vs_unknown_dot(run):
    """Reported idle (muted solid) and unknown / no activity (dashed ring) render distinctly."""
    run.fx.legacy = True
    run.fx.activity[BUILD] = act("idle", NOW - 60)
    context, page = open_lead(run)
    try:
        idle_dot = page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}'] .mc-dot-idle")
        unknown_dot = page.locator(f".mc-session[data-session='{conv_key(WS1, LEGACY, 0)}'] .mc-dot-unknown")
        expect(idle_dot).to_have_count(1)
        expect(unknown_dot).to_have_count(1)
        idle_style = idle_dot.evaluate("el => ({ bg: getComputedStyle(el).backgroundColor, border: getComputedStyle(el).borderTopStyle })")
        unknown_style = unknown_dot.evaluate("el => ({ bg: getComputedStyle(el).backgroundColor, border: getComputedStyle(el).borderTopStyle })")
        assert idle_style["bg"] != unknown_style["bg"], f"idle and unknown dot backgrounds must differ: {idle_style} vs {unknown_style}"
        assert unknown_style["border"] == "dashed", f"unknown dot must use dashed border, got {unknown_style}"
        assert idle_style["border"] == "none", f"idle dot must not use dashed border, got {idle_style}"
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
    run.fx.hold_latest_history = True
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    received = []
    page.on("websocket", lambda ws: ws.on("framereceived", lambda data: received.append(json.loads(data))))
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    try:
        # The transcript can fill the viewport before the fourth message body is visible.
        expect(page.locator("[data-harness-row]").first).to_be_attached()
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: frames_of(run.fx, "history"), timeout=5)
        run.fx.hold_latest_history = False
        run.fx.reply(run.fx.conns[0], frames_of(run.fx, "history")[0])
        page.wait_for_function("""selector => {
            if (document.querySelector("[data-state='revoked']")) return true;
            const row = document.querySelector(selector);
            if (!row) return false;
            row.scrollIntoView({block: "center"});
            return true;
        }""", arg=f"[data-item='msg:m-{PAIRS - run.fx.revoke_at_read}:']", timeout=5000)
        expect(page.locator("[data-state='revoked']")).to_be_visible(timeout=8000)
        at = run.fx.body_reads
        assert at == run.fx.revoke_at_read
        fourth = frames_of(run.fx, "message_body")[at - 1]
        assert {"v": 1, "type": "error", "re": fourth["id"], "code": "revoked", "fatal": True} in received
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
        expect(page.locator("[data-section='history']")).to_contain_text("no verified conversation generation")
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
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        run.fx.deny = True
        run.fx.send({"v": 1, "type": "gap", "sub": "fleet", "reason": "scope_changed", "unknown_loss": False, "reset": True})
        run.fx.send({"v": 1, "type": "snapshot", "sub": "fleet", "part": 0, "final": True, "stream_epoch": "e2",
                     "cursor": "fleet_c2", "server_at": NOW_MS + 200, "truncated": False, "nodes": run.fx.nodes()})
        run.fx.send({"v": 1, "type": "continuity_ready", "sub": "fleet",
                     "read_scope": {**run.fx.read_proof(), "epoch": "e2"}})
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
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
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
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(page.locator("[data-state='bodies-unavailable']")).to_contain_text(f"all {2 * PAIRS + 1} messages")
        expect(page.locator("[data-state='no-messages']")).to_have_count(0)
        expect(page.locator("[data-fold]")).to_have_count(1)
        expect(page.locator(".mc-msg")).to_have_count(0)
    finally:
        context.close()


# ----- the picker, the empty and fold states, the transcript ------------------------------------

def sessions(page, group):
    return page.locator(f"[data-{group}-sessions] .mc-session").evaluate_all("els => els.map(e => e.dataset.session)")


def cell_picker_active_first(run):
    """Hosts and active sessions within each host follow recency. Inactive rows stay folded per tab."""
    run.fx.ended = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        assert page.locator(".mc-host-title").all_text_contents() == [BOX, WS1]
        want = [conv_key(BOX, BUILD), conv_key(BOX, AUDIT), conv_key(WS1, LEAD), conv_key(WS1, QUIET)]
        assert sessions(page, "active") == want, sessions(page, "active")
        toggle = page.locator("[data-inactive-toggle]")
        expect(toggle).to_have_text("2 inactive (show)")
        expect(page.locator("[data-inactive-sessions]")).to_have_count(0)
        toggle.click()
        expect(toggle).to_have_text("2 inactive (hide)")
        # The ended session was active a moment ago: recency does not make an ended session active.
        assert sessions(page, "inactive") == [conv_key(WS1, OLD), conv_key(LAP, TRAVEL)], sessions(page, "inactive")
        expect(page.locator(f".mc-session[data-session='{conv_key(WS1, OLD)}']")).to_contain_text("ended")
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        expect(page.locator(f"[data-conversation='{conv_key(BOX, BUILD)}']")).to_be_visible()
        expect(toggle).to_have_text("2 inactive (hide)")
        kept = page.evaluate("Object.keys(localStorage).filter(k => !k.startsWith('mc.next.pos:') && "
                             "!['mc.next.last', 'mc.next.principal'].includes(k))")
        assert kept == [], f"the inactive line's state left the tab: {kept}"
        _, again = run.page(conv_hash(WS1, LEAD), context=context)
        expect(again.locator("[data-inactive-toggle]")).to_have_text("2 inactive (show)")
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_picker_attention(run):
    """A session named by an attention item stays in view, however inactive."""
    run.fx.ended = True
    run.fx.attention = [{"id": "att-travel", "kind": "blocked_input", "node": LAP, "endpoint": TRAVEL, "since": NOW - 60,
                         "detail": {"delivery": "delayed"}}]
    context, page = run.page()
    try:
        expect(page.locator(f"[data-inactive-sessions] .mc-session[data-session='{conv_key(LAP, TRAVEL)}']")).to_be_visible()
        expect(page.locator("[data-inactive-toggle]")).to_have_text("2 inactive (show)")
    finally:
        context.close()


def cell_picker_host_filter(run):
    """The host filter applies to both groups, and each count is the filtered count."""
    run.fx.ended = True
    context, page = run.page()
    try:
        page.select_option("[data-host-select]", label="laptop")
        expect(page.locator("[data-no-active]")).to_be_visible()
        expect(page.locator("[data-inactive-toggle]")).to_have_text("1 inactive (show)")
        page.locator("[data-inactive-toggle]").click()
        assert sessions(page, "inactive") == [conv_key(LAP, TRAVEL)], sessions(page, "inactive")
        page.select_option("[data-host-select]", label="workstation")
        expect(page.locator("[data-inactive-toggle]")).to_have_text("1 inactive (hide)")
        assert sessions(page, "inactive") == [conv_key(WS1, OLD)], sessions(page, "inactive")
        assert sessions(page, "active") == [conv_key(WS1, LEAD), conv_key(WS1, QUIET)], sessions(page, "active")
    finally:
        context.close()


def cell_advertised_transcript_page(run):
    caps = run.fx.caps
    nodes = run.fx.nodes
    def declared_nodes():
        current = nodes()
        for node in current:
            for entry in node["endpoints"]:
                if entry["descriptor"]["id"] == LEAD:
                    entry["descriptor"]["harness"] = "declared-fixture"
        return current
    run.fx.nodes = declared_nodes
    try:
        for cap, denied, reason in (("page_v1", False, None),
                                    (None, False, None),
                                    ("unavailable", False, "page_unavailable"),
                                    ("page_v1", True, "no_transcript_grant")):
            run.fx.endpoint_page_overrides[LEAD] = cap
            run.fx.caps = (lambda: [c for c in caps() if c != "harness_transcript"]) if denied else caps
            start = len(run.fx.frames)
            context, page = run.page(conv_hash(WS1, LEAD))
            try:
                if reason:
                    expect(page.locator(f"[data-source-transcript-status='{reason}']")).to_be_visible()
                    assert not [frame for frame in run.fx.frames[start:] if frame["type"] == "harness_transcript"]
                else:
                    expect(page.locator("[data-transcript-pane]")).to_contain_text(TX_USER)
                    if cap is None:
                        expect(page.locator("[data-transcript-page-support='unknown']")).to_be_visible()
                    requests = [frame for frame in run.fx.frames[start:] if frame["type"] == "harness_transcript"]
                    assert [(frame["node"], frame["session"]) for frame in requests] == [(WS1, LEAD.split("@")[0])]
            finally:
                context.close()
    finally:
        run.fx.caps = caps
        run.fx.nodes = nodes


def cell_empty_opens_transcript(run):
    """The merged view shows harness entries even when the xmsg lane is empty."""
    context, page = run.page(conv_hash(WS1, QUIET))
    try:
        expect(page.locator("[data-state='no-messages']")).to_contain_text("No xmsg messages with this session yet.")
        expect(page.locator("[data-source-tab='both']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-transcript-pane]")).to_contain_text(TX_USER, timeout=8000)
        reads = frames_of(run.fx, "harness_transcript")
        assert len(reads) == 1 and reads[0]["node"] == WS1 and f"{reads[0]['session']}@{WS1}" == QUIET, reads
        assert set(reads[0]) == {"v", "type", "id", "node", "session"}, reads[0]
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible(timeout=8000)
        expect(page.locator("[data-source-tab='both']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-transcript-pane]")).to_contain_text(TX_USER, timeout=8000)
        assert len(frames_of(run.fx, "harness_transcript")) == 2, frames_of(run.fx, "harness_transcript")
    finally:
        context.close()


def wait_live_open(fx, count):
    with fx.cond:
        assert fx.cond.wait_for(lambda: len(frames_of(fx, "harness_live")) >= count, timeout=8),             f"harness_live open {count} missing"
        return frames_of(fx, "harness_live")[count - 1]


def live_frame(fx, request, incarnation, entries, watermark, snapshot=False, gap=False, node=BOX, times=None):
    rows = [{"offset": offset, "display": {"kind": "message", "role": "assistant",
             "content": {"text": text, "truncated": False}}} for offset, text in entries]
    for row in rows:
        if times and row["offset"] in times:
            row["timestamp"] = times[row["offset"]]
    ws_send_text(fx.conns[-1], json.dumps({"v": 1, "type": "harness_live",
        "re": request["id"], "sub": request["sub"], "frame": {
            "v": 1, "node": node, "session": request["query"]["session"], "snapshot": snapshot,
            "page": {"incarnation": incarnation, "watermark": watermark, "rows": rows, "gap": gap}}}))


def exercise_transcript_live(run, node, endpoint_id):
    def send_frame(request, incarnation, rows, watermark, *, source=node, **flags):
        live_frame(run.fx, request, incarnation, rows, watermark, node=source, **flags)

    run.fx.harness_live = True
    run.fx.history_before = "older"
    context, page = run.page(conv_hash(node, endpoint_id))
    try:
        first = wait_live_open(run.fx, 1)
        assert first["query"] == {"session": endpoint_id.split("@")[0], "checkpoint": None}, first
        open_session_details(page)
        page.locator("[data-coverage] summary").click()
        page.get_by_role("button", name="Load older history").click()
        expect(page.get_by_role("button", name="Load older history")).to_have_count(0)
        assert frames_of(run.fx, "history")[-1]["before"] == "older"
        page.locator("[data-session-details-toggle]").click()
        pane = page.locator("[data-transcript-pane]")
        first_epoch = "01J00000000000000000000001"
        send_frame(first, first_epoch, [(4, "Snapshot text")], 4, snapshot=True)
        expect(pane.get_by_text("Snapshot text")).to_have_count(1)
        send_frame(first, first_epoch, [(5, "Wrong source")], 5, source=LAP)
        send_frame(first, first_epoch, [(5, "Live text")], 5)
        expect(pane.get_by_text("Wrong source")).to_have_count(0)
        expect(pane.get_by_text("Live text")).to_have_count(1)
        assert len(frames_of(run.fx, "harness_live")) == 1
        assert not frames_of(run.fx, "harness_transcript")

        ws_send_close(run.fx.conns[-1], 1011, "source disconnected")
        expect(pane.locator("[data-live-transcript-state='reconnecting']")).to_contain_text("Live stream disconnected; reconnecting automatically")
        second = wait_live_open(run.fx, 2)
        assert second["query"]["checkpoint"] == {"incarnation": first_epoch, "offset": 5}, second
        send_frame(second, first_epoch, [(5, "Live text"), (6, "Replayed text")], 6)
        expect(pane.get_by_text("Replayed text")).to_have_count(1)
        expect(pane.get_by_text("Live text")).to_have_count(1)

        ws_send_close(run.fx.conns[-1], 1011, "source disconnected")
        third = wait_live_open(run.fx, 3)
        assert third["query"]["checkpoint"]["offset"] == 6, third
        new_epoch = "01J00000000000000000000002"
        send_frame(third, new_epoch, [], 4, gap=True)
        expect(pane.locator("[data-live-transcript-state='gap']")).to_contain_text("Harness transcript gap.")
        pane.get_by_role("button", name="Load latest transcript").click()
        fourth = wait_live_open(run.fx, 4)
        assert fourth["query"]["checkpoint"] is None
        send_frame(fourth, new_epoch, [(4, "New incarnation")], 4, snapshot=True)
        expect(pane.get_by_text("New incarnation")).to_have_count(1)
        expect(pane.get_by_text("Replayed text")).to_have_count(0)
        click_session_option(page, page.locator("[data-source-tab='xmsg']"))
        expect(pane).to_have_count(0)
        for k in ("txUser", "txAssistant", "txToolCall", "txToolResult", "txTurn"):
            click_session_option(page, page.locator(f"[data-filter='{k}']"))
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: any(f["sub"] == fourth["sub"]
                for f in frames_of(run.fx, "unsubscribe")), timeout=5)
    finally:
        context.close()


def cell_transcript_live(run):
    exercise_transcript_live(run, BOX, BUILD)


def cell_claude_live(run):
    run.fx.harness_live_claude = True
    exercise_transcript_live(run, WS1, LEAD)


def cell_live_error_reason(run):
    run.fx.harness_live = True
    run.fx.harness_live_claude = True
    for attempt, (code, text) in enumerate((
        ("live_connect", "Mission Control could not connect to the transcript source"),
        ("live_stale_witness", "the source could not confirm the current session after refresh"),
        ("live_audit_unavailable", "Mission Control could not record transcript access"),
    ), 1):
        context, page = run.page(conv_hash(WS1, LEAD))
        try:
            request = wait_live_open(run.fx, attempt)
            hello = next(f for f in reversed(frames_of(run.fx, "hello")) if "harness_live" in f["capabilities"])
            detailed = "harness_live_errors" in hello["capabilities"]
            run.fx.send({"v": 1, "type": "error", "re": request["id"],
                         "code": code if detailed else "unavailable", "fatal": False})
            expect(page.locator("[data-live-transcript-state='error']")).to_contain_text(
                text if detailed else "the transcript source is unavailable")
            assert not page.errors, page.errors
        finally:
            context.close()


def cell_transcript_live_history(run):
    run.fx.harness_live = True
    run.fx.harness_tail = True
    run.fx.harness_live_history = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        request = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        entries = [(i, f"Live history row {i}. " + "Long displayable text. " * 18) for i in range(20, 36)]
        live_frame(run.fx, request, epoch, entries, 35, snapshot=True)
        region = page.locator(".mc-live-transcript")
        expect(region.locator("[data-harness-row]")).to_have_count(16)
        anchor = region.locator('[data-harness-row="20"]')
        base_top = region.evaluate("""el => {
            el.dispatchEvent(new WheelEvent("wheel", {deltaY: -100}));
            el.scrollTop = 12;
            el.dispatchEvent(new Event("scroll"));
            return el.querySelector('[data-harness-row="20"]').getBoundingClientRect().top;
        }""")
        expect(region.get_by_text("Before the live snapshot")).to_have_count(1)
        read = frames_of(run.fx, "harness_transcript")[0]
        assert read["live_before"] == {"incarnation": epoch, "offset": 20}, read
        assert abs(anchor.evaluate("(el) => el.getBoundingClientRect().top") - base_top) <= 1
        live_frame(run.fx, request, epoch, [(36, "Next live entry")], 36)
        expect(region.locator("[data-harness-row]")).to_have_count(18)
        expect(region.get_by_text("Next live entry")).to_have_count(1)
        assert abs(anchor.evaluate("(el) => el.getBoundingClientRect().top") - base_top) <= 1
        assert len(frames_of(run.fx, "harness_live")) == 1
        assert len(frames_of(run.fx, "harness_transcript")) == 1
    finally:
        context.close()


def cell_long_follow(run):
    run.fx.harness_live = True
    run.fx.harness_tail = True
    run.fx.harness_live_history = True
    run.fx.harness_live_claude = True
    run.fx.harness_live_timestamps = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        request = wait_live_open(run.fx, 1)
        region = page.locator("[data-stream]")
        jump = page.get_by_role("button", name=re.compile("^Jump to live"))

        def append(start, n=1):
            start += 10000
            rows = [(i, f"Long row {i}. " + "Long displayable text. " * (10 + i % 40))
                    for i in range(start, start + n)]
            live_frame(run.fx, request, "01J00000000000000000000001", rows, start + n - 1,
                       snapshot=start == 10001, node=WS1, times={i: iso_at(NOW + i) for i, _ in rows})
            expect(region.locator(f'[data-harness-row="{start + n - 1}"]')).to_have_count(1)

        def following():
            gap = region.evaluate("""async el => {
                await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                return el.scrollHeight - el.clientHeight - el.scrollTop;
            }""")
            assert abs(gap) < 4, f"live tail gap {gap}px, {jump.all_text_contents()}"
            expect(jump).to_have_count(0)

        def late_resize():
            region.evaluate("""el => new Promise(resolve => {
                const items = el.querySelector('.mc-items');
                const observer = new ResizeObserver(() => {
                    observer.disconnect();
                    const row = items.lastElementChild;
                    row.style.minHeight = (row.offsetHeight + 120) + 'px';
                    resolve();
                });
                observer.observe(items);
            })""")
            following()

        # Force a font swap after the follow write but before its queued scroll event.
        region.evaluate("""el => {
            const observer = new MutationObserver(() => {
                if (!el.querySelector('[data-harness-row="10032"]')) return;
                observer.disconnect();
                el.style.fontSize = '1.3rem';
            });
            observer.observe(el, {childList:true, subtree:true});
        }""")
        append(1, 32)
        following()
        late_resize()
        for start in range(33, 321, 32):
            append(start, 32)
            following()
        expect(region.locator("[data-harness-row]")).to_have_count(256)
        assert [r["query"]["checkpoint"] for r in frames_of(run.fx, "harness_live")] == [None]
        assert not frames_of(run.fx, "harness_transcript")
        region.evaluate("el => { el.scrollTop -= 1500; }")
        expect(jump).to_have_text("Jump to live")
        append(321, 2)
        expect(jump).to_have_text("Jump to live · 2 new")
        assert region.evaluate("el => el.scrollHeight - el.clientHeight - el.scrollTop") > 500
        region.evaluate("""el => {
            const observer = new MutationObserver(() => {
                if (el.querySelector('.mc-btn-go')) return;
                observer.disconnect();
                el.style.fontSize = '1.6rem';
            });
            observer.observe(el, {childList:true, subtree:true});
        }""")
        jump.click()
        following()
        late_resize()
        for start in range(323, 331):
            append(start)
            following()
        assert not frames_of(run.fx, "harness_transcript")
    finally:
        context.close()


def cell_transcript_live_follow(run):
    run.fx.harness_live = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        request = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        entries = [(i, f"Transcript entry {i}. " + "Long displayable text. " * 18) for i in range(1, 17)]
        live_frame(run.fx, request, epoch, entries, 16, snapshot=True)
        region = page.locator(".mc-live-transcript")
        expect(region.get_by_text("Transcript entry 16.", exact=False)).to_have_count(1)
        page.wait_for_function("""() => {
            const box = document.querySelector(".mc-live-transcript");
            return box.scrollTop > 0 && box.scrollHeight - box.clientHeight - box.scrollTop < 8;
        }""")
        region.evaluate("""el => { el.scrollTop = 0; el.dispatchEvent(new Event("scroll")); }""")
        expect(page.get_by_role("button", name="Jump to live", exact=True)).to_be_visible()
        live_frame(run.fx, request, epoch, [(17, "New text while reading earlier entries")], 17)
        expect(page.get_by_role("button", name="Jump to live · 1 new")).to_be_visible()
        jump = page.get_by_role("button", name=re.compile("^Jump to live"))
        expect(jump).to_be_visible()
        assert region.evaluate("el => el.scrollTop") < 8
        jump.click()
        expect(jump).to_have_count(0)
        live_frame(run.fx, request, epoch, [(18, "New text at the tail")], 18)
        expect(region.get_by_text("New text at the tail")).to_have_count(1)
        expect(jump).to_have_count(0)
        assert region.evaluate("el => el.scrollHeight - el.clientHeight - el.scrollTop") < 8
    finally:
        context.close()


def exercise_transcript_lane_revocation(run, lane):
    run.fx.harness_live = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        request = wait_live_open(run.fx, 1)
        live_frame(run.fx, request, "01J00000000000000000000001", [(4, "Protected live text")], 4, snapshot=True)
        expect(page.locator("[data-transcript-pane]").get_by_text("Protected live text")).to_have_count(1)
        assert len(run.fx.conns) == 2
        lanes = tuple(run.fx.conns)
        run.fx.refuse_upgrade = True
        ws_send_text(lanes[lane], json.dumps({
            "v": 1, "type": "error", "code": "revoked", "fatal": True
        }))
        expect(page.get_by_text("Protected live text")).to_have_count(0)
        expect(page.locator("[data-state='revoked']")).to_be_visible()
        assert len(frames_of(run.fx, "harness_live")) == 1
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: all(conn in run.fx.closed_conns for conn in lanes), timeout=5)
    finally:
        context.close()


def cell_transcript_live_revoked(run):
    exercise_transcript_lane_revocation(run, 1)


def cell_transcript_control_revoked(run):
    exercise_transcript_lane_revocation(run, 0)


def cell_transcript_live_legacy(run):
    run.fx.harness_live = True
    run.fx.harness_live_unsupported = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        wait_live_open(run.fx, 1)
        expect(page.locator("[data-transcript-pane]")).to_contain_text(TX_ASSISTANT, timeout=8000)
        assert len(frames_of(run.fx, "harness_live")) == 1
        assert len(frames_of(run.fx, "harness_transcript")) == 1
    finally:
        context.close()


def cell_transcript_readonly(run):
    """The transcript is labelled as its own source, offers nothing to type or send, and pages forward."""
    context, page = open_lead(run)
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        pane = page.locator("[data-transcript-pane]")
        expect(pane.locator("[data-transcript-label]")).to_contain_text(
            "Harness transcript · read-only")
        expect(pane).to_contain_text(TX_ASSISTANT, timeout=8000)
        expect(pane.locator("textarea, input, select, [contenteditable]")).to_have_count(0)
        group = pane.locator("[data-tool-block] > details > summary").first
        expect(group).to_have_text("1 tool call · Bash")
        group.click()
        expect(pane.locator("[data-tx-kind='txToolCall'] summary")).to_have_text("Harness · Tool call: Bash")
        expect(page.locator("[data-xmsg-pane]")).to_be_hidden()
        before = len(run.fx.frames)
        pane.get_by_role("button", name="Load more").click()
        expect(pane).to_contain_text(TX_PAGE2, timeout=5000)
        sent = [f for f in run.fx.frames[before:] if f["type"] not in ("message_body", "transcript")]
        assert [f["type"] for f in sent] == ["harness_transcript"] and sent[0].get("cursor") == "a" * 32, sent
        run.fx.harness_error = "unavailable"
        page.locator(f".mc-session[data-session='{conv_key(WS1, QUIET)}']").click()
        expect(page.locator("[data-transcript-state='error']")).to_contain_text(
            "Harness transcript unavailable: the transcript source is unavailable.", timeout=5000)
    finally:
        context.close()


def cell_transcript_tail_anchor(run):
    run.fx.harness_tail = True
    run.fx.hold_earlier_transcript = True
    ipad = run.browser.new_context(viewport={"width": 1032, "height": 1376})
    context, page = run.page(conv_hash(WS1, LEAD), context=ipad)
    try:
        latest = page.get_by_text(TX_ASSISTANT, exact=True)
        expect(latest).to_be_visible(timeout=2_000)
        expect(latest).to_be_in_viewport()
        first_content_ms = page.evaluate("() => Math.round(performance.now())")
        print(f"  iPad archive fixture: first visible content {first_content_ms} ms, one transcript request", flush=True)
        assert first_content_ms < 2_000, first_content_ms
        first_read = frames_of(run.fx, "harness_transcript")
        assert len(first_read) == 1 and "cursor" not in first_read[0] and first_read[0]["tail_v1"], first_read
        expect(page.locator("[data-transcript-timing]")).to_contain_text("1 request · source tail: yes")
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        pane = page.locator("[data-transcript-pane]")
        rows = pane.locator("[data-transcript-events] li[data-lane='harness']")
        expect(rows).to_have_count(42)
        expect(rows.last).to_contain_text("turn ended with an error")
        assert pane.locator("[data-stream]").evaluate("(el) => el.scrollHeight - el.clientHeight - el.scrollTop") <= 1
        anchor = pane.locator('[data-harness-row="-32"]')
        stream = pane.locator("[data-stream]")
        # End the restoration pin before measuring an active reader's anchor.
        old_top = stream.evaluate("""async el => {
            await document.fonts.ready;
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
            el.dispatchEvent(new WheelEvent("wheel", {deltaY: -100}));
            const row = el.querySelector('[data-harness-row="-32"]');
            el.scrollTop += row.getBoundingClientRect().top - el.getBoundingClientRect().top;
            el.dispatchEvent(new Event("scroll"));
            return row.getBoundingClientRect().top;
        }""")
        expect(anchor).to_be_in_viewport()
        assert stream.evaluate("el => el.scrollTop") > 32
        assert stream.evaluate("el => el.scrollTop < el.clientHeight")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: len(frames_of(run.fx, "harness_transcript")) == 2, timeout=5)
        reads = frames_of(run.fx, "harness_transcript")
        assert reads[1]["cursor"] == "a" * 32
        expect(rows).to_have_count(42)
        assert abs(anchor.evaluate("(el) => el.getBoundingClientRect().top") - old_top) <= 1
        run.fx.hold_earlier_transcript = False
        run.fx.reply(run.fx.conns[-1], reads[1])
        expect(rows.first).to_contain_text(TX_PAGE2)
        expect(rows).to_have_count(43)
        new_top = anchor.evaluate("(el) => el.getBoundingClientRect().top")
        assert abs(new_top - old_top) <= 2, (old_top, new_top)
        assert len(frames_of(run.fx, "harness_transcript")) == 2
    finally:
        context.close()


def cell_transcript_tail_retry(run):
    run.fx.harness_tail = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        pane = page.locator("[data-transcript-pane]")
        rows = pane.locator("[data-transcript-events] li[data-lane='harness']")
        expect(rows).to_have_count(42)
        anchor = pane.locator('[data-harness-row="-42"]')
        run.fx.harness_error = "rate_limited"
        old_top = pane.locator("[data-stream]").evaluate("""el => {
            el.dispatchEvent(new WheelEvent("wheel", {deltaY: -100}));
            el.scrollTop = 12;
            el.dispatchEvent(new Event("scroll"));
            return el.querySelector('[data-harness-row="-42"]').getBoundingClientRect().top - el.getBoundingClientRect().top;
        }""")
        retry = pane.get_by_role("button", name="Try again")
        expect(retry).to_be_attached()
        notice = page.locator("[data-source-transcript-status='older_page_failed']")
        expect(notice).to_contain_text("Transcript: older history unavailable")
        expect(rows).to_have_count(42)
        assert abs(anchor.evaluate("(el) => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top") - old_top) <= 2
        run.fx.harness_error = None
        pane.evaluate("(el) => el.querySelector('[data-harness-retry]').click()")
        expect(rows.first).to_contain_text(TX_PAGE2)
        expect(rows).to_have_count(43)
        expect(notice).to_have_count(0)
        assert abs(anchor.evaluate("(el) => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top") - old_top) <= 2
        reads = frames_of(run.fx, "harness_transcript")
        assert len(reads) == 3 and reads[1]["cursor"] == reads[2]["cursor"] == "a" * 32
    finally:
        context.close()


def cell_transcript_tail_legacy(run):
    run.fx.harness_tail = True
    run.fx.harness_tail_legacy = True
    context, page = open_lead(run)
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        expect(page.locator("[data-transcript-pane]")).to_contain_text("This node pages oldest-first. Opening at the newest transcript entry needs an updated node.")
        expect(page.get_by_role("button", name="Load more")).to_be_visible()
        expect(page.get_by_role("button", name="Load earlier")).to_have_count(0)
        pane = page.locator("[data-stream]")
        pane.evaluate("el => { el.scrollTop = 0; el.dispatchEvent(new Event('scroll')); }")
        pane.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        reads = frames_of(run.fx, "harness_transcript")
        assert len(reads) == 1 and reads[0].get("tail_v1") is True, reads
    finally:
        context.close()


def cell_reply_page_overlap(run):
    original = f"m-{PAIRS - 1}"
    other = "m-same-text-distinct-id"
    page_reply = next(entry for entry in history() if entry["event"]["message_id"] == original
                      and entry["event"]["kind"] == "reply_recorded")
    REPLIES[other] = REPLIES[original]
    context, page = open_lead(run)
    try:
        run.fx.push(page_reply)
        run.fx.push({**page_reply, "event": {**page_reply["event"], "message_id": other, "sequence": 9001}})
        stream = page.locator("[data-stream]")
        expect(stream.locator(f"[data-item='msg:{other}:1']")).to_have_count(1)
        expect(stream.locator(f"[data-item='msg:{original}:1']")).to_have_count(1)
    finally:
        REPLIES.pop(other, None)
        context.close()


def cell_source_reason_touch(run):
    run.fx.harness_error = "forbidden"
    run.fx.harness_tail = True
    for width, height in ((390, 844), (1032, 1376)):
        context = run.browser.new_context(viewport={"width": width, "height": height}, has_touch=True)
        context, page = open_lead(run, context=context)
        try:
            notice = page.locator("[data-source-transcript-status='read_failed']")
            expect(notice).to_contain_text(
                "Harness transcript unavailable: this sign-in's grant does not allow this read.")
            expect(notice).to_be_visible()
            geometry = notice.evaluate("""el => {
                const range = document.createRange();
                range.selectNodeContents(el);
                const box = el.getBoundingClientRect();
                return [...range.getClientRects()].every(rect =>
                    rect.left >= Math.max(0, box.left) - 1 && rect.right <= Math.min(innerWidth, box.right) + 1 &&
                    rect.top >= -1 && rect.bottom <= innerHeight + 1);
            }""")
            assert geometry, f"Source reason clipped at {width}×{height}"
            expect(page.locator(".mc-filters-toggle")).to_have_attribute("aria-expanded", "false")
        finally:
            context.close()


def cell_both_source_status(run):
    run.fx.harness_tail = True
    ipad = {"width": 1032, "height": 1376}
    for error in ("unavailable", None):
        run.fx.harness_error = error
        context, page = open_lead(run, context=run.browser.new_context(viewport=ipad))
        try:
            expect(page.locator("[data-source-tab='both']")).to_have_attribute("aria-pressed", "true")
            expect(page.locator("[data-stream] [data-lane='xmsg']").first).to_be_attached()
            notice = page.locator("[data-source-transcript-status]")
            if error:
                expect(notice).to_contain_text("Harness transcript unavailable")
            else:
                expect(page.locator("[data-stream] [data-lane='harness']").first).to_be_attached()
                expect(notice).to_have_count(0)
        finally:
            context.close()

    original_nodes = run.fx.nodes

    def unregistered_nodes():
        nodes = original_nodes()
        for node in nodes:
            for endpoint in node["endpoints"]:
                if endpoint["descriptor"]["id"] == LEAD:
                    endpoint["descriptor"]["state"] = "seen"
        return nodes

    before = len(frames_of(run.fx, "harness_transcript"))
    run.fx.nodes = unregistered_nodes
    context, page = open_lead(run, context=run.browser.new_context(viewport=ipad))
    try:
        expect(page.locator("[data-stream] [data-lane='xmsg']").first).to_be_attached()
        expect(page.locator("[data-source-transcript-status='session_not_registered']")).to_contain_text(
            "Transcript unavailable: The session is not registered.")
        assert len(frames_of(run.fx, "harness_transcript")) == before
    finally:
        run.fx.nodes = original_nodes
        context.close()


def cell_viewport_bodies(run):
    fx = run.fx
    fx.batch = fx.harness_tail = fx.harness_tail_short = True
    rows = [{"kind": "exchange", "node": WS1, "event": event(
        i, NOW - 201 + i, "message_recorded", LEAD, BUILD, f"missing-{i}", "not_recorded")}
        for i in range(1, 201)]
    fx.history_pages = {None: (rows, "fleet-older")}
    fx.session_history_pages = {None: (rows, "session-older")}
    # Force the short transcript to occupy its space before the first body scan.
    reply = fx.reply
    history_requests, first_batch = [], []

    def hold(conn, msg):
        if msg["type"] in ("history", "text_batch"):
            with fx.cond:
                (history_requests if msg["type"] == "history" else first_batch).append((conn, msg))
                fx.cond.notify_all()
            return
        reply(conn, msg)

    def observe_layout():
        region.evaluate("""el => new Promise(resolve => {
            const observer = new IntersectionObserver(() => {
                observer.disconnect();
                requestAnimationFrame(() => resolve(true));
            });
            observer.observe(el);
        })""")

    def asked():
        return [item["message_id"] for batch in frames_of(fx, "text_batch") for item in batch["items"]]

    context = run.browser.new_context(viewport=run.viewport)
    sockets = []
    context.on("page", lambda page: page.on("websocket", lambda socket: sockets.append(socket)))
    fx.reply = hold
    try:
        _, page = run.page(conv_hash(WS1, LEAD), context=context)
        region = page.locator("[data-stream]")
        expect(region.locator("[data-harness-row]").first).to_be_attached()
        with fx.cond:
            assert fx.cond.wait_for(lambda: len(history_requests) == 2, timeout=5)
        for conn, request in history_requests:
            reply(conn, request)
        with fx.cond:
            assert fx.cond.wait_for(lambda: first_batch, timeout=5)
        fx.reply = reply
        first = asked()
        height = region.evaluate("el => el.scrollHeight")
        capacity = region.evaluate("""el => {
            const heights = [...el.querySelectorAll('.mc-msg')].map(row => row.offsetHeight);
            return Math.ceil(el.clientHeight / Math.min(...heights)) + 2;
        }""")
        assert 0 < len(first) <= capacity < 100, (len(first), capacity)
        assert "missing-200" in first and "missing-1" not in first
        reply(*first_batch[0])
        page.wait_for_function("""ids => ids.every(id =>
            document.querySelector(`[data-stream] [data-item="msg:${id}:"] [data-missing-body]`))""", arg=first)
        for _ in range(3):
            with sockets[-1].expect_event("framereceived", predicate=lambda data:
                    json.loads(data).get("delta", {}).get("kind") == "node_status"):
                fx.heartbeat()
            observe_layout()
        assert asked() == first, ("settled rows exposed older bodies", asked()[len(first):])
        assert region.evaluate("el => el.scrollHeight") >= height, "missing reasons collapsed the stream"
        reads = frames_of(fx, "history")
        assert sorted(r["scope"]["kind"] for r in reads) == ["fleet", "session"]
        assert all("before" not in r and "resume" not in r for r in reads)
        archive = frames_of(fx, "harness_transcript")
        assert len(archive) == 1 and archive[0]["tail_v1"] and "cursor" not in archive[0]
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        fold = region.locator("[data-fold] summary")
        expect(fold).to_have_count(1)
        observe_layout()
        assert asked() == first, "closed fold requested bodies"
        fold.click()
        page.wait_for_function("() => document.querySelector('[data-fold] details').open")
        with fx.cond:
            assert fx.cond.wait_for(lambda: len(asked()) > len(first), timeout=5)
        observe_layout()
        assert len(first) < len(asked()) < 200, "expanded fold must read only visible bodies"
    finally:
        fx.reply = reply
        context.close()


def cell_transcript_tail_underfill(run):
    run.fx.harness_tail = True
    run.fx.harness_tail_short = True
    ipad = run.browser.new_context(viewport={"width": 1032, "height": 1376})
    context, page = run.page(conv_hash(WS1, LEAD), context=ipad)
    try:
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        earlier = page.get_by_role("button", name="Load earlier", exact=True)
        expect(earlier).to_be_visible()
        wait_quiet(page)
        assert [r.get("cursor") for r in frames_of(run.fx, "harness_transcript")] == [None]
        earlier.click()
        expect(page.get_by_text(TX_PAGE2, exact=True)).to_be_visible()
        reads = frames_of(run.fx, "harness_transcript")
        assert [read.get("cursor") for read in reads] == [None, "a" * 32], reads
        expect(page.get_by_text(TX_PAGE2, exact=True)).to_have_count(1)
    finally:
        context.close()


def cell_fold_reason_inline(run):
    """The fold line carries its reason; the per-row list stays behind the click."""
    context, page = run.page(conv_hash(BOX, AUDIT))
    try:
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        summary = page.locator("[data-fold] summary")
        expect(summary).to_contain_text("3 messages without text: not found or denied for this sign-in ·", timeout=8000)
        assert "why?" not in summary.inner_text()
        expect(page.locator("[data-fold] .mc-fold-rows")).to_be_hidden()
    finally:
        context.close()


# Each body answer the server can give and the words it must read as.
CODE_SENTENCES = {
    "m-code-forbidden": "this sign-in's grant does not allow this read",
    "m-code-unavailable": "its node did not answer, or refused the read",
    "m-code-capture_disabled": "the sender’s node does not keep message text",
    "m-code-capability_unavailable": "this server does not offer this read",
    "m-code-internal": "Mission Control failed to read it",
    "m-code-bad_message": "Mission Control refused the read as malformed",
    "m-null-nr": "recorded before text capture was enabled at its node, or since purged",
    "m-null-rac": "captured at its node, since purged there",
}


def cell_availability_words(run):
    """Every body answer reads as its own true sentence; mixed reasons are listed inline with counts."""
    run.fx.extra_history = [{"kind": "exchange", "node": BOX, "event": event(
        600 + j, NOW - 600 + j, "message_recorded", AUDIT, BUILD, mid,
        "retained_at_capture" if mid == "m-null-rac" else "not_recorded")} for j, mid in enumerate(CODE_SENTENCES)]
    metadata = event(690, NOW - 590, "arrival", AUDIT, BUILD, "fixture-metadata-only", "not_recorded")
    metadata.pop("message_id", None)
    run.fx.extra_history.append({"kind": "exchange", "node": BOX, "event": metadata})
    context, page = run.page(conv_hash(BOX, AUDIT))
    try:
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        summary = page.locator("[data-fold] summary")
        expect(summary).to_contain_text("not found or denied for this sign-in (3)")
        for mid, words in CODE_SENTENCES.items():
            expect(summary).to_contain_text(f"{words} (1)")
        text = summary.inner_text()
        assert text.startswith(f"{3 + len(CODE_SENTENCES)} messages without text:"), text
        assert "_" not in text and "server answered" not in text, text
    finally:
        context.close()


def cell_availability_words_delayed_read(run):
    """A late-settling body read in the middle of textless rows must never split the fold."""
    run.fx.extra_history = [{"kind": "exchange", "node": BOX, "event": event(
        600 + j, NOW - 600 + j, "message_recorded", AUDIT, BUILD, mid,
        "retained_at_capture" if mid == "m-null-rac" else "not_recorded")} for j, mid in enumerate(CODE_SENTENCES)]
    arrived, allow = threading.Event(), threading.Event()
    run.fx.body_gates["m-code-internal"] = (arrived, allow)
    context, page = run.page(conv_hash(BOX, AUDIT))
    try:
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        assert arrived.wait(8), "the middle body read never reached the fixture"
        summary = page.locator("[data-fold] summary")
        expect(summary).to_have_count(1)
        expect(summary).to_contain_text("(pending ")
        expect(page.locator("[data-item='msg:m-code-internal:']")).to_have_count(0)
        allow.set()
        expect(summary).to_contain_text(f"{3 + len(CODE_SENTENCES)} messages without text:", timeout=8000)
        expect(summary).to_contain_text("not found or denied for this sign-in (3)")
        for mid, words in CODE_SENTENCES.items():
            expect(summary).to_contain_text(f"{words} (1)")
    finally:
        allow.set()
        context.close()


# ----- slice 2: requests in context ------------------------------------------------------------

def card(page, kind=None):
    sel = "[data-requests-pane] [data-request]" + (f"[data-request-kind='{kind}']" if kind else "")
    return page.locator(sel)


def marker(page, node, eid, gen=1):
    return page.locator(f".mc-session[data-session='{conv_key(node, eid, gen)}'] [data-needs-you]")


def at_address(page, node, eid, gen=1):
    return page.locator(f".mc-session[data-session='{conv_key(node, eid, gen)}'] [data-at-address]")


def frames_of(fx, kind):
    return [f for f in fx.frames if f["type"] == kind]


def cell_presentation_golden(run):
    """The fixture's decide presentation is the real server's, field for field: the Rust test
    decide_presentation_matches_the_shared_golden checks the same golden against the server's prepare."""
    msg = {"verb": "decide", "target": {"node": "laptop-a",
                                        "selector": {"kind": "execution", "session_id": "session-1", "generation": 1}},
           "params": {"decision": "approve", "tool_label": "execute", "expires_at": 1795000060,
                      "approval_ref": "appr-u5-1"}}
    want = json.loads(json.dumps(DECIDE_GOLDEN).replace('"EXPIRES_AT"', "1795000060"))
    action = next((q["value"] for q in want["params"] if q["name"] == "action"), None)
    got = decide_presentation(msg, action)
    assert got == want, (got, want)


def cell_flag_omit_ref(run):
    """A prepared presentation that does not name the approval is never committed: it hands off."""
    run.fx.decide_mode = "omit-ref"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-code", "local_unverifiable", timeout=5000)
        expect(status_of(page)).to_contain_text("Not sent")
        expect(card(page).locator("[data-open-in-requests]")).to_have_attribute(
            "href", re.compile(r"^/next/#/requests/"))
        page.wait_for_timeout(400)
        assert not frames_of(run.fx, "commit"), "committed a decision the presentation does not tie to the approval"
    finally:
        context.close()


def open_live_approval(run, appr=None, kind="decide"):
    """Opens the lead, then the approval arrives live (an executor event), as this tab watches."""
    context, page = run.page(conv_hash(WS1, LEAD))
    expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible()
    page.wait_for_function("() => document.querySelector('[data-requests]')", timeout=8000)
    page.wait_for_timeout(300)
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, appr or approval())
    expect(card(page, kind)).to_be_visible(timeout=8000)
    return context, page


def cell_request_handoff(run):
    """Default build: a verified approval, even one that arrives live, is a card and a marker that hand
    off to the current Requests row; no inline action, and the hello asks for commands only to send."""
    context, page = open_live_approval(run, kind="handoff")
    try:
        c = card(page, "handoff")
        expect(c).to_contain_text("Request at this address: approval for the Bash tool")
        expect(c.locator("[data-action]")).to_have_text("Action: git · additional details omitted")
        expect(c.locator("[data-unattested]")).to_contain_text("by its address only")
        expect(c.locator("[data-open-in-requests]")).to_have_attribute(
            "href", re.compile(r"^/next/#/requests/"))
        expect(page.locator("[data-decide]")).to_have_count(0)
        # An address-only match is not "needs you": its own marker and count.
        expect(marker(page, WS1, LEAD)).to_have_count(0)
        expect(at_address(page, WS1, LEAD)).to_have_text("request at this address")
        expect(page.locator("[data-requests='waiting']")).to_have_count(0)
        expect(page.locator("[data-requests='at-address']")).to_contain_text("1 session with a request at this address")
        hello = frames_of(run.fx, "hello")[0]
        assert "send" in hello["capabilities"] and "executor" in hello["capabilities"], hello
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, None)
        expect(card(page)).to_have_count(0, timeout=5000)
        expect(at_address(page, WS1, LEAD)).to_have_count(0)
        assert not frames_of(run.fx, "prepare") and not page.errors, page.errors
    finally:
        context.close()


def cell_request_sanitized(run):
    """The tool label and the action summary are escaped and capped: control and format characters never
    reach the card raw. A withheld action says so."""
    hostile = {"subject": "curl x\u202e\u0007" + "y" * 300, "more": 1}
    context, page = open_live_approval(run, approval(tool="Ba\u202esh\u0007" + "x" * 200, action=hostile), kind="handoff")
    try:
        text = card(page, "handoff").inner_text()
        assert "\u202e" not in text and "\u0007" not in text, repr(text[:160])
        assert text.count("\\u{202e}") == 2 and "…" in text, repr(text[:400])
        expect(card(page, "handoff").locator("[data-action]")).to_contain_text("additional details omitted")
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref="ar-synthetic-2", action={"withheld": True, "more": 0}))
        expect(card(page, "handoff").locator("[data-action]")).to_have_text("Action: details withheld by the executor", timeout=5000)
    finally:
        context.close()


def cell_request_not_decidable(run):
    """An approval without an approval_ref is still open, answered in the session."""
    run.fx.set_approval(BOX, "build-session", 3, BUILD, approval(ref=None), push=False)
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        c = card(page, "answer")
        expect(c).to_be_visible(timeout=8000)
        expect(c).to_contain_text("Request at this address: approval for the Bash tool")
        expect(c.locator("[data-answer-in-session]")).to_contain_text("Answer in the session (still open)")
        expect(page.locator("[data-decide], [data-open-in-requests]")).to_have_count(0)
        expect(at_address(page, BOX, BUILD)).to_be_visible()
        expect(marker(page, BOX, BUILD)).to_have_count(0)
    finally:
        context.close()


def cell_request_expired(run):
    """An expired approval is shown as expired: no action, and it does not count as needing you."""
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(expires=NOW - 60), push=False)
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(card(page, "expired")).to_be_visible(timeout=8000)
        expect(card(page, "expired").locator("[data-expired]")).to_contain_text("not decidable here")
        expect(page.locator("[data-decide], [data-open-in-requests]")).to_have_count(0)
        expect(marker(page, WS1, LEAD)).to_have_count(0)
        expect(page.locator("[data-requests='waiting']")).to_have_count(0)
    finally:
        context.close()


def cell_request_not_counted(run):
    """Background, lost-contact and unreported sessions never count as needing you, even with an approval."""
    run.fx.legacy = True
    run.fx.activity[BUILD] = {**act("working", NOW - 20), "reason": "background"}
    run.fx.exec[LAP] = exec_view(LAP, [])
    run.fx.set_approval(BOX, "build-session", 3, BUILD, approval(), push=False)
    run.fx.set_approval(LAP, "travel-session", 1, TRAVEL, approval(), push=False)
    run.fx.set_approval(WS1, "legacy-session", 1, LEGACY, approval(), push=False)
    context, page = run.page()
    try:
        page.wait_for_timeout(1000)
        expect(page.locator("[data-needs-you]")).to_have_count(0)
        expect(page.locator("[data-requests='waiting']")).to_have_count(0)
        for node, eid, gen in ((BOX, BUILD, 1), (LAP, TRAVEL, 1), (WS1, LEGACY, 0)):
            page.evaluate("h => { window.location.hash = h; }", conv_hash(node, eid, gen))
            expect(page.locator(f"[data-conversation='{conv_key(node, eid, gen)}']")).to_be_visible()
            page.wait_for_timeout(300)
            expect(card(page)).to_have_count(0)
    finally:
        context.close()


def cell_inline_unattested(run):
    """Without an attested binding, every request still hands off. A live approval,
    a fresh tab's snapshot, and the same address re-registered as generation 2 (where the old approval
    still shows, matched by address only, and says so); a replacement at a new address shows none."""
    context, page = open_live_approval(run, kind="handoff")
    try:
        expect(page.locator("[data-decide]")).to_have_count(0)
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(LEAD, WS1, "claude", "design-lead", act("working", NOW + 5, 1, incarnation=2))})
        expect(page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD, 2)}']")).to_be_visible(timeout=5000)
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD, 2))
        expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD, 2)}']")).to_be_visible()
        expect(card(page, "handoff").locator("[data-unattested]")).to_be_visible(timeout=5000)
        expect(page.locator("[data-decide]")).to_have_count(0)
    finally:
        context.close()
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(card(page, "handoff")).to_be_visible(timeout=8000)
        expect(page.locator("[data-decide]")).to_have_count(0)
    finally:
        context.close()
    run.fx.replaced = True
    context, page = run.page(conv_hash(WS1, LEAD2))
    try:
        expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD2)}']")).to_be_visible()
        page.wait_for_timeout(800)
        expect(card(page)).to_have_count(0)
    finally:
        context.close()


def cell_inline_attested(run):
    """C6. A request is decided inline only in the conversation its row is
    attested to, exactly: endpoint, state_epoch and incarnation. Attested to I1, the I1 conversation shows
    Decide with its action; once the address re-registers as I2, a fresh tab shows no Decide in I2; the
    same incarnation under another state_epoch shows none; an address-only row (no binding) shows none."""
    run.fx.attest = True
    context, page = open_live_approval(run)
    try:
        expect(card(page, "decide").locator("[data-action]")).to_have_text("Action: git · additional details omitted")
        expect(card(page, "decide").locator("[data-unattested]")).to_have_count(0)
        expect(marker(page, WS1, LEAD)).to_be_visible()
    finally:
        context.close()
    # The same address re-registered as incarnation 2; the row stays attested to 1. A fresh tab in I2.
    run.fx.lead_incarnation = 2
    context, page = run.page(conv_hash(WS1, LEAD, 2))
    try:
        expect(card(page, "handoff").locator("[data-unattested]")).to_be_visible(timeout=8000)
        expect(page.locator("[data-decide]")).to_have_count(0)
        expect(marker(page, WS1, LEAD, 2)).to_have_count(0)
    finally:
        context.close()
    # The same incarnation under another state_epoch (the daemon's activity store was reset).
    run.fx.lead_incarnation = 1
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), push=False, binding=bound(LEAD, 1, state_epoch="e0"))
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(card(page, "handoff").locator("[data-unattested]")).to_be_visible(timeout=8000)
        expect(page.locator("[data-decide]")).to_have_count(0)
    finally:
        context.close()
    # Address only: the seam never attests by address.
    run.fx.attest = False
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), push=False)
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(card(page, "handoff").locator("[data-unattested]")).to_be_visible(timeout=8000)
        expect(page.locator("[data-decide]")).to_have_count(0)
    finally:
        context.close()


def cell_request_attested_handoff(run):
    """An exact binding still hands off when the executor grants no Decide permission."""
    run.fx.attest = True
    run.fx.exec[WS1]["commands"] = ["stop"]
    context, page = open_live_approval(run, kind="handoff")
    try:
        c = card(page, "handoff")
        expect(c.locator("[data-unattested]")).to_have_count(0)
        expect(c.locator("[data-open-in-requests]")).to_have_attribute(
            "href", re.compile(r"^/next/#/requests/"))
        expect(page.locator("[data-decide]")).to_have_count(0)
        expect(marker(page, WS1, LEAD)).to_be_visible()
        expect(at_address(page, WS1, LEAD)).to_have_count(0)
    finally:
        context.close()


def cell_flag_binding_echo(run):
    """A prepared presentation whose binding is not the conversation's, or that names none, commits nothing."""
    for mode in ("tamper-binding", "omit-binding", "tamper-ref", "tamper-action"):
        run.fx.reset()
        run.fx.attest = True
        run.fx.decide_mode = mode
        context, page = open_live_approval(run)
        try:
            open_review(page)
            card(page, "decide").locator("[data-decide='approve']").click()
            expect(status_of(page)).to_have_attribute("data-decide-code", "local_mismatch", timeout=5000)
            page.wait_for_timeout(300)
            assert not frames_of(run.fx, "commit"), f"{mode}: committed under another binding"
        finally:
            context.close()


def cell_flag_epoch_replaced(run):
    """A new activity epoch cannot inherit a prepared decision, even with the same incarnation."""
    run.fx.decide_mode = "hold-prepared"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "preparing", timeout=5000)
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(LEAD, WS1, "claude", "design-lead",
                                {**act("working", NOW + 5, 2), "state_epoch": "e2"})})
        expect(card(page, "handoff").locator("[data-unattested]")).to_be_visible(timeout=5000)
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), binding=bound(LEAD, state_epoch="e2"))
        expect(card(page, "decide")).to_be_visible(timeout=5000)
        run.fx.release_prepared()
        expect(status_of(page)).to_have_attribute("data-decide-code", "local_changed", timeout=5000)
        assert not frames_of(run.fx, "commit")
    finally:
        context.close()


def cell_flag_no_summary(run):
    """Inline decisions require a displayed summary throughout prepare and commit."""
    context, page = open_live_approval(run, approval(action=None), kind="handoff")
    try:
        for index, action in enumerate((None, {"subject": " ", "more": 0}, {"withheld": True, "more": 1})):
            ref = f"no-summary-{index}"
            run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref=ref, action=action))
            row = page.locator("[data-request]").filter(has=page.locator("[data-open-in-requests]"))
            expect(row).to_have_attribute("data-request", re.compile(ref), timeout=5000)
            expect(page.locator("[data-decide]")).to_have_count(0)
        assert not frames_of(run.fx, "prepare")
        for mode in ("omit-action", "empty-action"):
            run.fx.decide_mode = mode
            run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref=mode))
            expect(card(page, "decide")).to_have_attribute("data-request", re.compile(mode))
            open_review(page)
            card(page, "decide").locator("[data-decide='approve']").click()
            expect(status_of(page)).to_have_attribute("data-decide-code", "local_mismatch", timeout=5000)
            assert not frames_of(run.fx, "commit"), mode
    finally:
        context.close()


def cell_classic_request_open_target(run):
    """"Open in Requests" names one exact executor session generation. Followed while it is pending, the
    current view selects that row; followed after a newer generation superseded it, it says so and selects
    no other row, never the live one that replaced it."""
    run.fx.set_approval(BOX, "build-session", 3, BUILD, approval(), push=False)
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        href = f"/#/requests/session/{BOX}/build-session/3"
        page.goto(f"{run.origin}{href}")
        row3 = page.locator(f"[data-executor-request='{BOX}:build-session:3']")
        expect(row3).to_have_class(__import__("re").compile(r"\bmc-request-selected\b"), timeout=10000)
        expect(page.locator("[data-request-gone]")).to_have_count(0)
        # The executor replaces generation 3 with generation 4, also awaiting approval.
        run.fx.exec[BOX]["sessions"] = [exec_row("build-session", 4, BUILD, approval(ref="ar-build-4"))]
        page.goto(f"{run.origin}/next/")
        page.goto(f"{run.origin}{href}")
        row4 = page.locator(f"[data-executor-request='{BOX}:build-session:4']")
        expect(row4).to_be_visible(timeout=10000)
        expect(page.locator("[data-request-gone]")).to_contain_text("build-session#3")
        expect(page.locator("[data-request-gone]")).to_contain_text("superseded")
        expect(page.locator(".mc-request-selected")).to_have_count(0)
        assert "/build-session/3" in page.url, f"the link was retargeted: {page.url}"
    finally:
        context.close()


def cell_request_open_target(run):
    run.fx.set_approval(BOX, "build-session", 3, BUILD, approval(), push=False)
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        link = card(page, "handoff").locator("[data-open-in-requests]")
        expect(link).to_have_attribute("href", re.compile(r"^/next/#/requests/"))
        href = link.get_attribute("href")
        page.goto(f"{run.origin}{href}")
        inbox = page.locator("[data-next-requests]")
        expect(inbox.locator("[aria-current='page']")).to_have_count(1)
        run.fx.exec[BOX]["sessions"] = [exec_row("build-session", 4, BUILD, approval(ref="ar-build-4"))]
        page.reload()
        expect(inbox.get_by_role("link", name=re.compile(r"approval for the Bash"))).to_be_visible()
        expect(inbox).to_contain_text("This exact request is no longer pending or available.")
        expect(inbox.locator("[aria-current='page']")).to_have_count(0)
        assert page.url.endswith(href)
    finally:
        context.close()


def requests_choice_row(generation, choice_id="ch-1"):
    return {**exec_row("build-session", generation, BUILD), "turn_id": "turn-1",
            "pending_choice": {"choice_id": choice_id, "expires_at": NOW + 300, "selects": 1}}


def cell_request_choice(run):
    """A selected choice stays in Next, and an earlier generation cannot answer its successor."""
    row = requests_choice_row
    run.fx.exec[BOX] = exec_view(BOX, [row(3)], commands=("choose", "decide"))
    context = run.browser.new_context(viewport=run.viewport)
    context.add_init_script("""(() => {
        window.WebSocket = class extends WebSocket {
            constructor(...args) {
                super(...args);
                window.choiceTestSocket ??= this;
            }
        };
    })()""")
    context, page = run.page(conv_hash(BOX, BUILD), context=context)
    try:
        c = card(page, "handoff")
        expect(c).to_contain_text("a question with choices")
        link = c.locator("[data-open-in-requests]")
        expect(link).to_have_attribute("href", re.compile(r"^/next/#/requests/"))
        href = link.get_attribute("href")
        page.goto(f"{run.origin}{href}")
        inbox = page.locator("[data-next-requests]")
        expect(inbox.get_by_text("Select a rollout option.")).to_be_visible()
        expect(inbox.get_by_role("heading", name="Needs you")).to_have_count(0)
        inbox.get_by_role("radio", name="Decline rollout").check()
        inbox.get_by_role("button", name="Review answer").click()
        expect(inbox.get_by_role("region", name="Review answer")).to_contain_text("Decline rollout")
        inbox.get_by_role("button", name="Confirm answer").click()
        expect(inbox).to_contain_text("Answer recorded")
        prepare = frames_of(run.fx, "prepare")
        commits = frames_of(run.fx, "commit")
        assert len(prepare) == len(commits) == 1, (prepare, commits)
        assert prepare[0]["verb"] == "choose", prepare
        assert prepare[0]["target"] == {"node": BOX, "selector": {
            "kind": "turn", "session_id": "build-session", "generation": 3, "turn_id": "turn-1"}}
        assert prepare[0]["params"] == {"choice_id": "ch-1", "answers": {"option": ["cancel"]}}
        assert prepare[0]["request_id"] == commits[0]["request_id"]
        run.fx.exec[BOX]["sessions"] = [row(4)]
        page.reload()
        expect(inbox).to_contain_text("This exact request is no longer pending or available.")
        expect(inbox.get_by_role("radio")).to_have_count(0)
        assert len(frames_of(run.fx, "commit")) == 1

        inbox.get_by_role("link", name=re.compile(r"Question with choices")).click()
        expect(inbox.get_by_text("Select a rollout option.")).to_be_visible()
        inbox.get_by_role("radio", name="Continue").check()
        inbox.get_by_role("button", name="Review answer").click()
        expect(inbox.get_by_role("button", name="Confirm answer")).to_be_visible()
        page.evaluate("""() => {
            window.choiceTestSocket.addEventListener("message", function clickStale(event) {
                const frame = JSON.parse(event.data);
                if (frame.delta?.kind !== "executor_changed" || !frame.delta.sessions.some(row => row.pending_choice?.choice_id === "ch-2")) return;
                this.removeEventListener("message", clickStale);
                window.choiceStaleClick = Boolean(document.querySelector("[data-confirm-choice]"));
                document.querySelector("[data-confirm-choice]")?.click();
            });
        }""")
        run.fx.exec[BOX]["sessions"] = [row(4, "ch-2")]
        run.fx.push_exec(BOX)
        expect(inbox.get_by_role("button", name="Confirm answer")).to_have_count(0)
        assert page.evaluate("window.choiceStaleClick")
        assert len(frames_of(run.fx, "commit")) == 1
        inbox.get_by_role("link", name=re.compile(r"Question with choices")).click()
        expect(inbox.get_by_text("Select a rollout option.")).to_be_visible()
        inbox.get_by_role("radio", name="Continue").check()
        review = inbox.get_by_role("button", name="Review answer")
        expect(review).to_be_enabled()
        review.evaluate("""review => {
            window.choiceTestSocket.addEventListener("message", function clickStale(event) {
                const frame = JSON.parse(event.data);
                if (frame.delta?.kind !== "executor_changed" || !frame.delta.sessions.some(row => row.pending_choice?.choice_id === "ch-3")) return;
                this.removeEventListener("message", clickStale);
                window.choiceStalePrepare = !review.disabled;
                review.click();
            });
        }""")
        run.fx.exec[BOX]["sessions"] = [row(4, "ch-3")]
        run.fx.push_exec(BOX)
        expect(inbox).to_contain_text("This exact request is no longer pending or available.")
        assert page.evaluate("window.choiceStalePrepare")
        assert len(frames_of(run.fx, "prepare")) == 2
        inbox.get_by_role("link", name=re.compile(r"Question with choices")).click()
        expect(inbox.get_by_text("Select a rollout option.")).to_be_visible()
        inbox.get_by_role("radio", name="Continue").check()
        inbox.get_by_role("button", name="Review answer").click()
        inbox.get_by_role("button", name="Confirm answer").click()
        expect(inbox).to_contain_text("Answer recorded")
        prepare = frames_of(run.fx, "prepare")
        commits = frames_of(run.fx, "commit")
        assert [frame["params"]["choice_id"] for frame in prepare] == ["ch-1", "ch-1", "ch-3"]
        assert [frame["request_id"] for frame in commits] == [prepare[0]["request_id"], prepare[2]["request_id"]]
    finally:
        context.close()


def cell_request_choice_reconnect(run):
    run.fx.exec[BOX] = exec_view(BOX, [requests_choice_row(3)], commands=("choose",))
    run.fx.decide_mode = "hold"
    run.fx.lookup_outcome = "admitted"
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        href = card(page, "handoff").locator("[data-open-in-requests]")
        expect(href).to_be_visible()
        page.goto(run.origin + href.get_attribute("href"))
        inbox = page.locator("[data-next-requests]")
        inbox.get_by_role("radio", name="Continue").check()
        inbox.get_by_role("button", name="Review answer").click()
        inbox.get_by_role("button", name="Confirm answer").click()
        expect(inbox).to_contain_text("Outcome unknown")
        request_id = frames_of(run.fx, "commit")[-1]["request_id"]
        run.fx.conns[-1].shutdown(2)
        expect(inbox).to_contain_text("Answer recorded", timeout=10000)
        assert [frame["request_id"] for frame in frames_of(run.fx, "lookup")] == [request_id]
        assert len(frames_of(run.fx, "prepare")) == 1
        assert len(frames_of(run.fx, "commit")) == 1
    finally:
        context.close()


def cell_decision_history_reconnect(run):
    calls = []

    def handler(msg):
        calls.append(msg)
        if len(calls) == 1:
            return None
        return [{"source_id": "src-a", "status": "complete", "facts": []}]

    run.fx.decision_history_handler = handler
    context, page = run.page("#/requests")
    try:
        source = page.locator("[data-decision-source='src-a'][data-coverage='complete']")
        expect(source).to_contain_text("Complete", timeout=10000)
        assert len(calls) == 2
    finally:
        context.close()


def cell_decision_history_fanout(run):
    calls = []

    def handler(msg):
        calls.append(msg)
        cursors = msg.get("cursors") or {}
        sources = msg.get("sources")
        fact_a1 = {
            "event_id": "aa" * 16, "kind": 1, "outcome": 1, "settled_unix_ms": 1_700_000_020_000,
            "target": {"execution": {"node": WS1, "session_id": "lead-session", "generation": 1}},
        }
        fact_a2 = {
            "event_id": "bb" * 16, "kind": 2, "outcome": 3, "settled_unix_ms": 1_700_000_010_000,
            "target": {"execution": {"node": WS1, "session_id": "lead-session", "generation": 1}},
        }
        fact_b1 = {
            "event_id": "cc" * 16, "kind": 3, "outcome": 4, "settled_unix_ms": 1_700_000_015_000,
            "target": {"endpoint": {"node": BOX, "endpoint": "box-1@box", "state_epoch": "e1", "incarnation": 1}},
        }
        fact_d1 = {
            "event_id": "dd" * 16, "kind": 1, "outcome": 2, "settled_unix_ms": 1_700_000_005_000,
            "target": {"execution": {"node": "src-d", "session_id": "s-d", "generation": 2}},
        }
        if sources == ["src-a"] and cursors.get("src-a") == "cur-a1":
            return [{"source_id": "src-a", "status": "complete", "facts": [fact_a2], "retained_from_unix_ms": 1_700_000_000_000}]
        if sources == ["src-b"] and cursors.get("src-b") == "cur-b1":
            return [{"source_id": "src-b", "status": "retention_floor", "facts": [fact_b1], "retained_from_unix_ms": 1_700_000_012_000}]
        if sources == ["src-d"] and not cursors:
            return [{"source_id": "src-d", "status": "complete", "facts": [fact_d1]}]
        return [
            {"source_id": "src-a", "status": "more", "facts": [fact_a1], "next_cursor": "cur-a1", "retained_from_unix_ms": 1_700_000_000_000},
            {"source_id": "src-b", "status": "unavailable", "facts": [], "next_cursor": "cur-b1"},
            {"source_id": "src-c", "status": "gap", "facts": [], "retained_from_unix_ms": 1_700_000_008_000},
            {"source_id": "src-d", "status": "reset_required", "facts": []},
            {"source_id": "src-e", "status": "denied", "facts": []},
        ]

    run.fx.decision_history_handler = handler
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        page.goto(f"{run.origin}/next/#/requests")
        dh = page.locator("[data-decision-history]")
        expect(dh).to_be_visible()
        expect(dh.locator("[data-decision-source='src-a'][data-coverage='more']")).to_contain_text("Permission · Allowed once")
        expect(dh.locator("[data-decision-source='src-b'][data-coverage='unavailable']")).to_contain_text("Unavailable")
        expect(dh.locator("[data-decision-source='src-c'][data-coverage='gap']")).to_contain_text("Gap")
        expect(dh.locator("[data-decision-source='src-d'][data-coverage='reset_required']")).to_contain_text("Reset required")
        expect(dh.locator("[data-decision-source='src-e'][data-coverage='denied']")).to_contain_text("Denied")
        assert "review_detail" not in dh.inner_text().lower()

        dh.locator("[data-decision-source='src-a']").get_by_role("button", name="Load older").click()
        expect(dh.locator("[data-decision-source='src-a'][data-coverage='complete']")).to_contain_text("Choice · Selected")
        expect(dh.locator("[data-decision-source='src-a']")).to_contain_text("Permission · Allowed once")

        dh.locator("[data-decision-source='src-b']").get_by_role("button", name="Retry").click()
        expect(dh.locator("[data-decision-source='src-b'][data-coverage='retention_floor']")).to_contain_text("Held send · Declined")
        expect(dh.locator("[data-decision-source='src-b']")).to_contain_text("Retention floor")

        dh.locator("[data-decision-source='src-d']").get_by_role("button", name="Reload").click()
        expect(dh.locator("[data-decision-source='src-d'][data-coverage='complete']")).to_contain_text("Permission · Denied")
    finally:
        context.close()


def cell_request_inbox_approval(run):
    run.fx.attest = True
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), push=False)
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        page.goto(f"{run.origin}/next/#/requests")
        inbox = page.locator("[data-next-requests]")
        inbox.get_by_role("link", name=re.compile(r"design-lead.*approval for the Bash")).click()
        inbox.get_by_text("Review", exact=True).click()
        inbox.get_by_role("button", name="Deny", exact=True).click()
        expect(inbox.locator("[data-decide-status='admitted']")).to_be_visible()
        assert [frame["params"]["decision"] for frame in frames_of(run.fx, "prepare")] == ["deny"]
        assert len(frames_of(run.fx, "commit")) == 1
    finally:
        context.close()


def cell_request_viewer(run):
    """An observer sees who is waiting, with no action, and never asks for executor state or commands."""
    run.fx.viewer = True
    run.fx.activity[LEAD] = {**act("blocked", NOW - 30), "block": "permission"}
    run.fx.attention = [{"id": "att-1", "kind": "blocked_permission", "node": WS1, "endpoint": LEAD, "since": NOW - 30,
                         "detail": {"delivery": "live"}}]
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), push=False)
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        c = card(page, "waiting")
        expect(c).to_be_visible(timeout=8000)
        expect(c).to_contain_text("Waiting on a person: a permission request")
        expect(c.locator("[data-no-action]")).to_be_visible()
        expect(page.locator("[data-decide], [data-answer-in-session], [data-open-in-requests]")).to_have_count(0)
        expect(marker(page, WS1, LEAD)).to_have_text("waiting")
        hello = frames_of(run.fx, "hello")[0]
        assert "executor" not in hello["capabilities"] and "commands" not in hello["capabilities"], hello
        assert not [f for f in run.fx.frames if f["type"] == "subscribe" and f["scope"]["kind"] == "executor"]
    finally:
        context.close()


def cell_request_coverage(run):
    """"No verified requests" while a host's executor is unread; "nobody is waiting" only once every host is read."""
    context, page = run.page()
    try:
        summary = page.locator("[data-requests]")
        expect(summary).to_have_attribute("data-requests", "incomplete", timeout=8000)
        expect(summary).to_contain_text("No verified requests")
        assert "Nobody is waiting" not in page.locator("body").inner_text()
        summary.locator("summary").click()
        expect(summary).to_contain_text(f"{LAP} (unreachable)")
        run.fx.exec[LAP] = exec_view(LAP, [])
        run.fx.push_exec(LAP)
        expect(summary).to_have_attribute("data-requests", "none", timeout=5000)
        expect(summary).to_contain_text("Nobody is waiting on you.")
    finally:
        context.close()


def cell_request_heartbeat_focus(run):
    """Heartbeats never take focus from an open request, and a request arriving never takes it from the draft."""
    context, page = open_live_approval(run, kind="handoff")
    try:
        link = card(page, "handoff").locator("[data-open-in-requests]")
        link.focus()
        card(page, "handoff").evaluate("el => { el.__probe = 'kept'; }")
        for _ in range(3):
            heartbeats(run.fx, 1, 200, page)
            run.fx.push_exec(WS1)
            page.wait_for_timeout(200)
        assert page.evaluate("document.activeElement && document.activeElement.hasAttribute('data-open-in-requests')"), \
            "a heartbeat took focus from the open request"
        assert card(page, "handoff").evaluate("el => el.__probe") == "kept", "the request card was rebuilt"
        run.fx.append_message("m-request-focus-update", "A timeline update while a request is focused.")
        expect(page.locator("[data-item='msg:m-request-focus-update:']")).to_be_attached()
        expect(link).to_be_focused()
        assert card(page, "handoff").evaluate("el => el.__probe") == "kept", "a timeline update rebuilt the request card"
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, None)
        expect(card(page)).to_have_count(0, timeout=5000)
        draft = page.locator("[data-draft]")
        draft.click()
        page.keyboard.type("Synthetic note typed while ", delay=20)
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref="ar-synthetic-2", tool="Edit"))
        page.keyboard.type("a request arrives", delay=20)
        expect(card(page, "handoff")).to_contain_text("approval for the Edit tool", timeout=5000)
        assert page.evaluate("document.activeElement && document.activeElement.hasAttribute('data-draft')"), \
            "the arriving request took focus from the draft"
        expect(draft).to_have_value("Synthetic note typed while a request arrives")
    finally:
        BODIES.pop("m-request-focus-update", None)
        context.close()


# --- with INLINE_DECIDE on ---------------------------------------------------------------------

def status_of(page):
    return card(page).locator("[data-decide-status]")


def cell_flag_decide(run):
    """A live approval decided inline: prepare, commit, and only the receipt settles it."""
    run.fx.decide_mode = "hold"
    context, page = open_live_approval(run)
    try:
        c = card(page, "decide")
        open_review(page)
        expect(c.locator("[data-review-target]")).to_have_text(f"{WS1} · lead-session · generation 1")
        expect(c).to_contain_text("Only a summary is available. Approval covers the full tool request.")
        expect(c.locator("[data-decide='approve']")).to_have_text("Approve request")
        assert not frames_of(run.fx, "prepare") and not frames_of(run.fx, "commit")
        c.locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing", timeout=5000)
        expect(status_of(page)).to_contain_text("Not settled")
        page.wait_for_timeout(500)
        assert "Receipt" not in c.inner_text(), "a prepared decision was shown as settled"
        expect(c.locator("[data-decide='approve']")).to_be_disabled()
        pr = frames_of(run.fx, "prepare")
        assert len(pr) == 1 and pr[0]["verb"] == "decide" and pr[0]["target"] == {
            "node": WS1, "selector": {"kind": "execution", "session_id": "lead-session", "generation": 1}}, pr
        assert pr[0]["params"] == {"decision": "approve", "tool_label": "Bash", "expires_at": NOW + 300,
                                   "approval_ref": APPROVAL_REF}, pr[0]["params"]
        cm = frames_of(run.fx, "commit")
        assert len(cm) == 1 and cm[0]["request_id"] == pr[0]["request_id"], cm
        run.fx.release()
        expect(status_of(page)).to_have_attribute("data-decide-status", "admitted", timeout=5000)
        expect(status_of(page)).to_contain_text("Receipt: the executor admitted your approve")
    finally:
        context.close()



def cell_flag_review_details(run, furnish):
    run.fx.review_details = True
    run.fx.furnish_review = furnish
    context, page = open_live_approval(run, approval(tool="Read", action={"subject": "README.md", "more": 1}))
    try:
        c = card(page, "decide")
        open_review(page)
        c.locator("[data-decide='approve']").click()
        expect(c.get_by_role("heading", name="Review details")).to_be_visible()
        if furnish:
            expect(c).to_contain_text("The executor supplied a partial summary")
            expect(c).to_contain_text("location · redacted")
            expect(c).to_contain_text("2 items · 1 omitted")
        else:
            expect(c).to_contain_text("The executor furnished no detail")
        assert not frames_of(run.fx, "commit"), "permission committed before confirmation"

        if not furnish:
            run.fx.set_approval(WS1, "lead-session", 1, LEAD,
                                {**approval(), "approval_ref": "replacement-approval"})
            expect(page.get_by_role("button", name="Allow once", exact=True)).to_have_count(0)
            assert not frames_of(run.fx, "commit")
            return
        c.get_by_role("button", name="Allow once", exact=True).click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "admitted")
        assert len(frames_of(run.fx, "prepare")) == 1
        commit = frames_of(run.fx, "commit")
        assert len(commit) == 1 and set(commit[0]) == {"v", "type", "id", "request_id", "intent", "digest"}
        expect(c.get_by_role("heading", name="Review details")).to_have_count(0)
    finally:
        context.close()


def cell_flag_changed_before_commit(run):
    """Revalidated before commit: a replacement between prepare and commit, or a prepared presentation of
    another action, commits nothing."""
    run.fx.decide_mode = "hold-prepared"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        page.wait_for_function("() => true")
        expect(status_of(page)).to_have_attribute("data-decide-status", "preparing", timeout=5000)
        # The executor replaces the session's approval while the prepare is in flight.
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref="ar-synthetic-2"))
        page.wait_for_timeout(300)
        run.fx.release_prepared()
        page.wait_for_timeout(800)
        assert not frames_of(run.fx, "commit"), "committed a decision for a request that changed"
        # The new approval is fresh: nothing carried over.
        expect(card(page, "decide").locator("[data-decide-status]")).to_have_count(0)
        run.fx.decide_mode = "tamper"
        open_review(page)
        card(page, "decide").locator("[data-decide='deny']").click()
        expect(status_of(page)).to_have_attribute("data-decide-code", "local_mismatch", timeout=5000)
        expect(status_of(page)).to_contain_text("Not sent")
        assert not frames_of(run.fx, "commit"), "committed against a presentation of another tool"
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref="ar-synthetic-3"))
        expect(card(page, "decide").locator("[data-decide-status]")).to_have_count(0, timeout=5000)
        run.fx.decide_mode = "tamper-action"
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-code", "local_mismatch", timeout=5000)
        assert not frames_of(run.fx, "commit"), "committed against a presentation of another action"
    finally:
        context.close()


def cell_flag_mismatched_receipt(run):
    """A receipt correlated to the commit but naming another request settles nothing."""
    run.fx.decide_mode = "mismatch"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing", timeout=5000)
        page.wait_for_timeout(600)
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing")
        run.fx.release()
        expect(status_of(page)).to_have_attribute("data-decide-status", "admitted", timeout=5000)
    finally:
        context.close()


def cell_flag_next_approval(run):
    """A successive approval in the same executor generation never inherits the last one's decision."""
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "admitted", timeout=5000)
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref="ar-synthetic-2", tool="Edit"))
        expect(card(page, "decide")).to_contain_text("approval for the Edit tool", timeout=5000)
        expect(card(page).locator("[data-decide-status]")).to_have_count(0)
        expect(card(page, "decide").locator("[data-decide='approve']")).to_be_enabled()
    finally:
        context.close()


def cell_flag_drop_unknown(run):
    """Committed, then the connection drops: unknown, no new-request retry; the original receipt is looked
    up, and if it does not settle it the card says to answer in the session. A lookup that settles it is shown."""
    run.fx.decide_mode = "hold"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing", timeout=5000)
        rid = frames_of(run.fx, "prepare")[0]["request_id"]
        run.fx.held = []
        ws_send_close(run.fx.conns[-1], 1011, "server restart")
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD))
        expect(status_of(page)).to_contain_text("Answer in the session; do not decide again here", timeout=10000)
        expect(status_of(page)).to_have_attribute("data-decide-status", "effect_unknown")
        lookups = frames_of(run.fx, "lookup")
        assert len(lookups) == 1 and lookups[0]["request_id"] == rid, lookups
        expect(card(page, "decide").locator("[data-decide='approve']")).to_be_disabled()
        expect(card(page, "decide").locator("[data-decide='deny']")).to_be_disabled()
        assert len(frames_of(run.fx, "prepare")) == 1, "an unsettled decision was retried as a new request"
        # The next approval: this time the lookup finds the original receipt admitted.
        run.fx.lookup_outcome = "admitted"
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(ref="ar-synthetic-2"))
        expect(card(page).locator("[data-decide-status]")).to_have_count(0, timeout=5000)
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing", timeout=5000)
        run.fx.held = []
        ws_send_close(run.fx.conns[-1], 1011, "server restart")
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD))
        expect(status_of(page)).to_have_attribute("data-decide-status", "admitted", timeout=10000)
    finally:
        context.close()


def cell_flag_outcomes(run):
    """Refused (target_changed) and a refused prepare are shown exactly; a pushed unknown blocks retry."""
    context, page = open_live_approval(run)
    try:
        c = card(page, "decide")
        for mode, button, code, words in (
            ("refuse:target_changed", "approve", "target_changed", "Not applied: the session changed since this request was shown"),
            ("prepare-error:forbidden", "deny", "forbidden", "Not applied: this sign-in may not decide it"),
        ):
            run.fx.decide_mode = mode
            open_review(page)
            c.locator(f"[data-decide='{button}']").click()
            expect(status_of(page)).to_have_attribute("data-decide-code", code, timeout=5000)
            expect(status_of(page)).to_have_attribute("data-decide-status", "refused")
            expect(status_of(page)).to_contain_text(words)
            assert code not in status_of(page).inner_text()
        run.fx.decide_mode = "unknown"
        open_review(page)
        c.locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "effect_unknown", timeout=5000)
        expect(status_of(page)).to_contain_text("do not decide again here")
        expect(c.locator("[data-decide='approve']")).to_be_disabled()
    finally:
        context.close()


def cell_flag_revoke(run):
    """Revoked during an open decision: the card and the decision in flight are cleared; a late receipt
    revives nothing; a refused readmit leaves nothing behind."""
    run.fx.decide_mode = "hold"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing", timeout=5000)
        ws_send_close(run.fx.conns[-1], 4403, "revoked")
        expect(page.locator("[data-state='none-selected']")).to_be_visible(timeout=8000)
        expect(card(page)).to_have_count(0)
        expect(marker(page, WS1, LEAD)).to_be_visible(timeout=8000)
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD))
        # Re-read after readmission: no decision state carried over.
        expect(card(page, "decide")).to_be_visible(timeout=8000)
        expect(card(page).locator("[data-decide-status]")).to_have_count(0)
        run.fx.release()
        page.wait_for_timeout(600)
        expect(card(page).locator("[data-decide-status]")).to_have_count(0)
        run.fx.refuse_upgrade = True
        ws_send_close(run.fx.conns[-1], 4403, "revoked")
        expect(page.locator("[data-state='revoked']")).to_be_visible(timeout=5000)
        expect(page.locator("[data-connection='Signed out']")).to_be_visible(timeout=5000)
        expect(page.locator("[data-request]")).to_have_count(0)
        whole = page.locator("body").inner_text()
        for secret in ("Bash tool", "design-lead", "needs you"):
            assert secret not in whole, f"{secret!r} still shown after revoke"
    finally:
        context.close()

# ----- slice 3: send from the conversation --------------------------------------------------------

def send_state(page):
    return page.locator("[data-send-state]")


def type_draft(page, text):
    page.locator("[data-draft]").click()
    page.keyboard.type(text, delay=5)
    page.wait_for_timeout(200)


def cell_send_codex_and_agy(run):
    """Codex and agy sessions with a delivery path can send in Next; without one they stay read-only."""
    run.fx.send_mode = "admit"
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        agy_id = f"00000000-0000-4000-8000-0000000000a1@{WS1}"
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(agy_id, WS1, "agy", "agy-helper", act("working", NOW - 10, 1))})
        for target_node, target_id, msg_text in (
            (BOX, BUILD, "Synthetic Next send to Codex"),
            (WS1, agy_id, "Synthetic Next send to agy"),
        ):
            if target_id == agy_id:
                page.locator(f".mc-session[data-session='{conv_key(WS1, agy_id)}']").click()
                expect(page.locator("[data-draft]")).to_be_visible(timeout=5000)
            before_p = len(frames_of(run.fx, "prepare"))
            before_c = len(frames_of(run.fx, "commit"))
            type_draft(page, msg_text)
            page.keyboard.press("Enter")
            expect(send_state(page)).to_have_attribute("data-send-state", "committing", timeout=5000)
            pr = frames_of(run.fx, "prepare")[before_p:]
            cm = frames_of(run.fx, "commit")[before_c:]
            assert len(pr) == 1 and pr[0]["verb"] == "send" and pr[0]["target"]["endpoint"] == target_id and \
                pr[0]["target"]["node"] == target_node and pr[0]["params"] == {"text": msg_text}, pr
            assert len(cm) == 1 and cm[0]["request_id"] == pr[0]["request_id"], cm
        # Target with no delivery path (activity_stale=True) is blocked by target check.
        stale_codex = f"00000000-0000-4000-8000-0000000000c2@{WS1}"
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(stale_codex, WS1, "codex", "stale-codex", act("idle", NOW - 10, 1)),
                     "activity_stale": True})
        page.locator(f".mc-session[data-session='{conv_key(WS1, stale_codex)}']").click()
        expect(page.locator("[data-send-blocked='target']")).to_contain_text("no browser send for this session", timeout=8000)
        expect(page.locator("[data-send]")).to_be_disabled()
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_send_golden(run):
    """The fixture's send presentation is the real server's, field for field: the Rust test
    send_presentation_matches_the_shared_golden checks the same golden against the server's prepare."""
    g = SEND_GOLDEN
    msg = {"verb": "send", "target": {"node": g["node"], "endpoint": g["endpoint"], "incarnation": g["incarnation"],
                                      "state_epoch": g["state_epoch"]}, "params": {"text": g["params"][0]["value"]}}
    assert send_presentation(msg) == g, (send_presentation(msg), g)


def cell_message_links(run):
    url = "https://example.test/path?q=one"
    message = (f"See {url}. https://user@example.test/ https://:fixture@example.test/"
               " javascript:alert(1) data:text/plain,(https://inert.test) <img src=x onerror=alert(1)>")
    mid = f"m-{PAIRS - 1}"
    original, BODIES[mid] = BODIES[mid], message
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        context.route(url, lambda route: route.fulfill(body="Synthetic link target"))
        body = page.locator(f"[data-text='msg:{mid}:']")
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
        BODIES[mid] = original


def cell_send_receipt(run):
    """Send through the existing path: prepare, commit, and only the receipt settles it, naming the message.
    Shift+Enter inserts a newline, and Enter sends only outside composition."""
    run.fx.send_mode = "hold"
    context, page = open_lead(run)
    try:
        draft = page.locator("[data-draft]")
        type_draft(page, "Synthetic send: rerun module 11")
        page.keyboard.press("Shift+Enter")
        page.keyboard.type("and report the closure size.", delay=5)
        text = "Synthetic send: rerun module 11\nand report the closure size."
        for shortcut in ({"isComposing": True}, {"keyCode": 229}, {"ctrlKey": True},
                         {"altKey": True}, {"metaKey": True}):
            allowed = draft.evaluate("""(input, init) => {
                const event = new KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true, ...init});
                if (init.keyCode) Object.defineProperty(event, 'keyCode', {value: init.keyCode});
                return input.dispatchEvent(event);
            }""", shortcut)
            assert allowed, f"Composer intercepted {shortcut}"
        draft.dispatch_event("keydown", {"key": "Enter", "repeat": True, "bubbles": True})
        page.wait_for_timeout(300)
        assert not frames_of(run.fx, "prepare"), "newline, IME Enter, or a shortcut sent the draft"
        expect(draft).to_have_value(text)
        page.keyboard.press("Enter")
        expect(send_state(page)).to_have_attribute("data-send-state", "committing", timeout=5000)
        expect(send_state(page)).to_contain_text("Not settled")
        expect(page.locator("[data-send]")).to_be_disabled()
        page.keyboard.press("Enter")
        expect(draft).to_have_value(text)
        pr = frames_of(run.fx, "prepare")
        assert len(pr) == 1 and pr[0]["verb"] == "send" and pr[0]["target"] == {
            "node": WS1, "endpoint": LEAD, "state_epoch": "e1", "incarnation": 1} and pr[0]["params"] == {"text": text}, pr
        cm = frames_of(run.fx, "commit")
        assert len(cm) == 1 and cm[0]["request_id"] == pr[0]["request_id"] and \
            cm[0]["intent"] == "intent_" + pr[0]["request_id"], cm
        for _ in range(12):
            run.fx.send({"v": 1, "type": "receipt", "request_id": pr[0]["request_id"],
                         "receipt_id": "receipt_" + pr[0]["request_id"], "at": NOW_MS + 500,
                         "outcome": "effect_unknown", "code": "pending"})
        run.fx.append_message("m-send-pending-marker", "Synthetic pending-order marker")
        expect(page.locator("[data-item='msg:m-send-pending-marker:']")).to_be_attached()
        expect(send_state(page)).to_have_attribute("data-send-state", "committing")
        expect(page.locator("[data-send]")).to_be_disabled()
        run.fx.release()
        expect(send_state(page)).to_have_attribute("data-send-state", "sent", timeout=5000)
        expect(send_state(page)).to_have_attribute("data-message-id", SENT_MID)
        expect(send_state(page)).to_contain_text(f"Sent: receipt for message {SENT_MID}")
        expect(page.locator("[data-outgoing-send=sent]")).to_contain_text(text)
        expect(draft).to_have_value("")
        assert not page.errors, page.errors
    finally:
        context.close()



def cell_scoped_send_reply(run):
    """An exact reply follows the receipted send, including on overlap and readmission."""
    fx = run.fx
    fx.principal = "scoped-owner"
    fx.visible_nodes = {WS1}
    scope = [{"kind": "node", "node": WS1}]
    fx.read_scope = {kind: scope for kind in ("observe", "body", "reply")}
    fx.send_mode = "admit"
    fx.batch = True
    fx.history_before = "send-reply-overlap"
    context, page = run.page(conv_hash(WS1, LEAD))
    mid = SENT_MID
    text = "Status of the scoped task?"
    answer = "The scoped task is complete."
    resumed = "m-send-reply-resumed"
    marker_id = "m-overlap-marker"
    try:
        send = page.locator("[data-send]")
        expect(send).to_be_enabled()
        expect(page.locator("[data-send-unconfirmed]")).to_have_count(0)
        fx.push({"kind": "node_status", "node": WS1, "status": "stale", "delivery": "live",
                 "history_hidden": False, "last_source_at": NOW_MS})
        expect(page.locator("[data-send-unconfirmed]")).to_contain_text("Delivery unconfirmed")
        expect(send).to_be_enabled()
        type_draft(page, text)
        send.click()
        expect(send_state(page)).to_have_attribute("data-message-id", SENT_MID)
        mid = send_state(page).get_attribute("data-message-id")
        expect(send_state(page)).to_have_attribute("data-send-state", "sent")

        sent = {"kind": "exchange", "node": WS1,
                "event": event(960, NOW + 1, "message_recorded", SENDER, LEAD, mid, "retained_at_capture")}
        reply = {"kind": "exchange", "node": WS1,
                 "event": event(961, NOW + 2, "reply_recorded", LEAD, SENDER, mid,
                                "retained_at_capture", reply_id=7, thread_id=mid)}
        BODIES[mid] = text
        fx.exact_reply_texts[mid, 7] = answer
        fx.push(sent)
        fx.push(reply)

        stream = page.locator("[data-stream]")
        outbound = stream.locator(f"[data-item='msg:{mid}:']")
        inbound = stream.locator(f"[data-item='msg:{mid}:7']")
        expect(outbound).to_contain_text(text)
        expect(inbound).to_contain_text(answer)
        expect(inbound).to_contain_text("design-lead")
        inbound.get_by_role("button", name="Jump to original message").click()
        expect(outbound).to_be_focused()

        BODIES[marker_id] = "Earlier page with overlapping send and reply"
        marker = {"kind": "exchange", "node": WS1,
                  "event": event(962, NOW - 7200, "message_recorded", LEAD, SENDER, marker_id, "retained_at_capture")}
        fx.earlier_history = [sent, reply, marker]
        open_session_details(page)
        page.locator("[data-coverage] summary").click()
        page.get_by_role("button", name="Load older history").click()
        overlap = stream.locator(f"[data-item='msg:{marker_id}:']")
        overlap.scroll_into_view_if_needed()
        expect(overlap).to_contain_text(BODIES[marker_id])
        expect(overlap).to_have_count(1)
        expect(outbound).to_have_count(1)
        expect(inbound).to_have_count(1)

        fx.extra_history = [sent, reply]
        conns_before = len(fx.conns)
        subs_before = len(frames_of(fx, "subscribe"))
        with page.expect_event("websocket", timeout=8000):
            ws_send_close(fx.conns[-1], 4401, "lease_expired")
        with fx.cond:
            assert fx.cond.wait_for(
                lambda: len(fx.conns) > conns_before and len(frames_of(fx, "subscribe")) > subs_before,
                timeout=8,
            )
        expect(send).to_be_enabled()
        fx.push(sent, replayed=True)
        fx.push(reply, replayed=True)
        fx.append_message(resumed, "Synthetic reconnect marker")
        expect(stream.locator(f"[data-item='msg:{resumed}:']")).to_be_attached()
        expect(outbound).to_contain_text(text)
        expect(inbound).to_contain_text(answer)
        expect(outbound).to_have_count(1)
        expect(inbound).to_have_count(1)

        reply_read = {"node": WS1, "message_id": mid, "seq": 7}
        assert any(reply_read in frame["items"] for frame in frames_of(fx, "text_batch"))
        fx.read_scope = {**fx.read_scope, "reply": []}
        withheld = len(fx.frames)
        conns_before = len(fx.conns)
        subs_before = len(frames_of(fx, "subscribe"))
        with page.expect_event("websocket", timeout=8000):
            ws_send_close(fx.conns[-1], 4401, "lease_expired")
        with fx.cond:
            assert fx.cond.wait_for(
                lambda: len(fx.conns) > conns_before and len(frames_of(fx, "subscribe")) > subs_before,
                timeout=8,
            )
        expect(send).to_be_enabled()
        expect(outbound).to_contain_text(text)
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(stream.locator("[data-fold-reason]").filter(has_text="no transcript grant for replies")).to_have_count(1)
        expect(stream.get_by_text(answer, exact=True)).to_have_count(0)
        expect(outbound).to_have_count(1)
        assert not any(reply_read in frame["items"] for frame in fx.frames[withheld:] if frame["type"] == "text_batch")
        prepares, commits = frames_of(fx, "prepare"), frames_of(fx, "commit")
        assert len(prepares) == len(commits) == 1
        assert prepares[0]["target"] == {"node": WS1, "endpoint": LEAD, "state_epoch": "e1", "incarnation": 1}
        assert commits[0]["request_id"] == prepares[0]["request_id"]
    finally:
        context.close()
        BODIES.pop(mid, None)
        BODIES.pop(resumed, None)
        BODIES.pop(marker_id, None)


def label_endpoint(run, address, node, revision=3, label="review", source="self"):
    ep = endpoint(address, node, "claude" if address == LEAD else "codex", label, act("working", NOW, revision))
    ep["descriptor"].update(label_source=source, label_revision=revision, label_shadowed=True,
                            label_witness="registration-v1", custom_title="Independent title")
    run.fx.push({"kind": "endpoint_upserted", "node": node, **ep})


def cell_owner_label(run):
    run.fx.label_mode = "ok"
    context, page = open_lead(run)
    try:
        type_draft(page, "Keep my draft")
        label_endpoint(run, LEAD, WS1)
        open_session_details(page)
        detail = page.locator("#mc-session-details")
        expect(detail).to_contain_text("Label: review · self · Shadowed by service")
        expect(detail).to_contain_text(LEAD)
        expect(page.locator(".mc-session-identity h2")).to_have_text("Independent title")
        menu = open_session_menu(page, "actions")
        menu.get_by_role("button", name="Edit label").click()
        editor = menu.get_by_role("region", name="Owner label")
        expect(editor).to_contain_text(LEAD)
        expect(editor).to_contain_text("owner (p_1)")
        editor.get_by_label("Session label").fill("release")
        editor.get_by_role("button", name="Save label").click()
        expect(editor).to_contain_text("release · revision 4 · Ada via Mission Control")
        writes = frames_of(run.fx, "label_set")
        assert len(writes) == 1
        write = writes[0]
        assert re.fullmatch("[0-9a-f]{32}", write["request_id"])
        assert write == {"v": 1, "type": "label_set", "id": write["id"], "request_id": write["request_id"],
                         "node": WS1, "endpoint": LEAD, "witness": "registration-v1",
                         "expected_revision": 3, "label": "release"}, write
        label_endpoint(run, LEAD, WS1, 4, "release", "owner")
        expect(detail).to_contain_text("Label: release · owner")
        expect(page.locator("[data-draft]")).to_have_value("Keep my draft")
        menu.get_by_role("button", name="Edit label").click()
        label_endpoint(run, LEAD, WS1, 5, "newer", "owner")
        expect(editor.get_by_role("button", name="Save label")).to_be_disabled()
        editor.get_by_role("button", name="Cancel").click()
        run.fx.label_mode = "refuse"
        menu.get_by_role("button", name="Edit label").click()
        editor.get_by_label("Session label").fill("blocked")
        editor.get_by_role("button", name="Save label").click()
        expect(editor).to_contain_text("revision_conflict")
        assert len(frames_of(run.fx, "label_set")) == 2
        assert not frames_of(run.fx, "prepare") and not frames_of(run.fx, "commit")
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_classic_label(run):
    run.fx.label_mode = "ok"
    run.fx.send_mode = "ambiguous"
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    page.set_default_timeout(8000)
    from urllib.parse import quote
    try:
        page.goto(f"{run.origin}/#/conversations/agent/{WS1}/{quote(LEAD, safe='')}")
        detail = page.locator("[data-agent-detail]")
        expect(detail).to_contain_text("design-lead")
        label_endpoint(run, LEAD, WS1)
        label_endpoint(run, BUILD, BOX)
        expect(detail).to_contain_text("Label: review · self · Shadowed by service")
        expect(detail).to_contain_text(LEAD)
        draft = page.locator("form[data-composer='send'] textarea")
        draft.fill("Classic draft stays here")
        page.locator("[data-action='Send message']").click()
        choice = page.get_by_role("button", name=f"{BUILD} · review")
        expect(choice).to_be_visible()
        expect(draft).to_have_value("Classic draft stays here")
        choice.click()
        expect(detail).to_contain_text(BUILD)
        expect(draft).to_have_value("")
        lead_key = json.dumps([WS1, LEAD], separators=(",", ":"))
        page.locator(f".mc-convo-rail [data-agent='{lead_key}']").click()
        expect(detail).to_contain_text(LEAD)
        expect(draft).to_have_value("Classic draft stays here")
        assert len(frames_of(run.fx, "prepare")) == 1 and not frames_of(run.fx, "commit")
        detail.get_by_role("button", name="Edit label in Next").click()
        expect(page).to_have_url(run.origin + "/next/" + conv_hash(WS1, LEAD) + "/e1")
        assert not frames_of(run.fx, "label_set")
    finally:
        context.close()


def cell_label_ambiguity(run):
    run.fx.send_mode = "ambiguous"
    context, page = open_lead(run)
    try:
        label_endpoint(run, LEAD, WS1)
        label_endpoint(run, BUILD, BOX)
        menu = open_session_menu(page, "actions")
        expect(menu.get_by_role("button", name="Review stop")).to_be_visible()
        expect(menu.get_by_role("button", name="Edit label")).to_have_count(0)
        type_draft(page, "Do not move this draft")
        page.locator("[data-send]").click()
        choices = page.get_by_role("region", name="Matching addresses")
        expect(choices).to_contain_text("Some addresses are withheld.")
        expect(choices.get_by_role("link")).to_have_count(2)
        other = choices.get_by_role("link", name=f"{BUILD} · review")
        expect(other).to_have_attribute("href", conv_hash(BOX, BUILD) + "/e1")
        other.click()
        expect(page.locator(f"[data-conversation='{conv_key(BOX, BUILD)}']")).to_be_visible()
        expect(page.locator("[data-draft]")).to_have_value("")
        page.go_back()
        expect(page.locator("[data-draft]")).to_have_value("Do not move this draft")
        assert len(frames_of(run.fx, "prepare")) == 1 and not frames_of(run.fx, "commit")
        assert not frames_of(run.fx, "label_set") and not page.errors
    finally:
        context.close()


def cell_send_refused(run):
    """A refused send shows its code exactly: a settled refusal and a refused prepare."""
    context, page = open_lead(run)
    try:
        type_draft(page, "Synthetic send that the server refuses.")
        for mode, code, words in (("refuse:target_changed", "target_changed", "Not sent: the session changed since this conversation was shown"),
                                  ("prepare-error:forbidden", "forbidden", "Not sent: this sign-in's grant may not send here"),
                                  ("prepare-refusal-receipt", "target_changed", "Not sent: the session changed since this conversation was shown")):
            run.fx.send_mode = mode
            button = page.locator("[data-send]")
            y = button.bounding_box()["y"]
            button.focus()
            assert abs(button.bounding_box()["y"] - y) <= 1, "focus moved the Send target"
            button.evaluate("el => el.blur()")
            button.click()
            expect(send_state(page)).to_have_attribute("data-send-code", code, timeout=5000)
            expect(send_state(page)).to_have_attribute("data-send-state", "refused")
            expect(send_state(page)).to_contain_text(words)
            assert code not in send_state(page).inner_text()
        assert len(frames_of(run.fx, "prepare")) == 3 and len(frames_of(run.fx, "commit")) == 1
    finally:
        context.close()


def cell_send_refused_keeps_draft(run):
    """A refusal never clears the draft: it stays, exactly, to edit or send again."""
    run.fx.send_mode = "refuse:not_found_or_denied"
    context, page = open_lead(run)
    try:
        type_draft(page, "Synthetic draft kept through a refusal.")
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "refused", timeout=5000)
        page.wait_for_timeout(300)
        expect(page.locator("[data-draft]")).to_have_value("Synthetic draft kept through a refusal.")
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        expect(page.locator("[data-draft]")).to_have_value("Synthetic draft kept through a refusal.")
        expect(page.locator("[data-send]")).to_be_enabled()
    finally:
        context.close()


def cell_send_drop_unknown(run):
    """A disconnect keeps a committed send pending until a durable ambiguous result arrives."""
    run.fx.send_mode = "hold"
    context, page = open_lead(run)
    try:
        text = "Synthetic send lost with its connection."
        type_draft(page, text)
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "committing", timeout=5000)
        rid = frames_of(run.fx, "prepare")[-1]["request_id"]
        run.fx.held = []
        ws_send_close(run.fx.conns[-1], 1011, "server restart")
        expect(send_state(page)).to_have_attribute("data-send-state", "committing")
        expect(page.locator("[data-send]")).to_be_disabled()
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: any(f["request_id"] == rid for f in frames_of(run.fx, "lookup")), timeout=8)
        run.fx.send({"v": 1, "type": "receipt", "request_id": rid, "receipt_id": "receipt_" + rid,
                     "at": NOW_MS + 600, "outcome": "effect_unknown", "code": "outcome_unknown"})
        expect(send_state(page)).to_have_attribute("data-send-state", "unknown", timeout=5000)
        expect(page.locator("[data-outgoing-send=unknown]")).to_contain_text(text)
        assert len(frames_of(run.fx, "prepare")) == 1 and len(frames_of(run.fx, "commit")) == 1
        expect(page.locator("[data-draft]")).to_have_value(text)
        expect(page.locator("[data-send]")).to_be_disabled()
        type_draft(page, "A distinct message")
        expect(page.locator("[data-send]")).to_be_enabled()
    finally:
        context.close()


def cell_send_lookup_denied(run):
    run.fx.send_mode = "hold"
    run.fx.send_lookup_denied = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        text = "Synthetic send with an unavailable receipt"
        type_draft(page, text)
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "unknown")
        rid = frames_of(run.fx, "prepare")[-1]["request_id"]
        assert [f["request_id"] for f in frames_of(run.fx, "lookup")] == [rid]
        assert len(frames_of(run.fx, "commit")) == 1
        expect(page.locator("[data-draft]")).to_have_value(text)
        expect(page.locator("[data-send]")).to_be_disabled()
    finally:
        context.close()


def cell_send_draft_survives(run):
    """A new draft survives the previous send's receipt, heartbeats, session switches and Back."""
    run.fx.send_mode = "hold"
    context, page = open_lead(run)
    try:
        type_draft(page, "Synthetic first message.")
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "committing")
        draft = page.locator("[data-draft]")
        draft.fill("Synthetic next draft, ")
        draft.press("End")
        run.fx.release()
        expect(send_state(page)).to_have_attribute("data-send-state", "sent", timeout=5000)
        heartbeats(run.fx, 2, 200, page)
        page.keyboard.type("typed through heartbeats.", delay=5)
        heartbeats(run.fx, 2, 200, page)
        want = "Synthetic next draft, typed through heartbeats."
        expect(page.locator("[data-draft]")).to_have_value(want)
        page.select_option("[data-host-select]", label="buildbox")
        page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD)}']").click()
        expect(page.locator(f"[data-conversation='{conv_key(BOX, BUILD)}']")).to_be_visible()
        heartbeats(run.fx, 2, 200, page)
        page.select_option("[data-host-select]", label="workstation")
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        expect(page.locator("[data-draft]")).to_have_value(want)
        page.go_back()
        expect(page.locator(f"[data-conversation='{conv_key(BOX, BUILD)}']")).to_be_visible()
        page.go_back()
        expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible()
        heartbeats(run.fx, 2, 200, page)
        expect(page.locator("[data-draft]")).to_have_value(want)
    finally:
        context.close()


def cell_send_no_capability(run):
    """Without `send` in the hello nothing is sent, even on a forced submit; the composer says why and keeps
    the draft. A session the current client cannot send to says so too."""
    run.fx.send_cap = False
    context, page = open_lead(run)
    try:
        assert "send" in frames_of(run.fx, "hello")[0]["capabilities"]
        type_draft(page, "Synthetic draft with no send grant.")
        page.locator("[data-composer]").evaluate("f => f.requestSubmit()")
        page.wait_for_timeout(500)
        assert not frames_of(run.fx, "prepare"), "a send was prepared without the send capability"
        expect(page.locator("[data-send-blocked='unavailable']")).to_be_visible()
        expect(page.locator("[data-send]")).to_be_disabled()
        expect(page.locator("[data-draft]")).to_have_value("Synthetic draft with no send grant.")
        expect(send_state(page)).to_have_count(0)
        run.fx.send_cap = True
        pi_id = "00000000-0000-4000-8000-000000000099"
        _, other = run.page(conv_hash(WS1, LEAD), context=context)
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(pi_id, WS1, "pi", "pi-helper", act("idle", NOW - 10, 1))})
        other.locator(f".mc-session[data-session='{conv_key(WS1, pi_id)}']").click()
        expect(other.locator("[data-send-blocked='target']")).to_contain_text("no browser send for this session", timeout=8000)
        expect(other.locator("[data-send]")).to_be_disabled()
    finally:
        context.close()


def cell_send_unavailable(run):
    """Send not configured on this Mission Control: the hello omits `send` and a prepare is refused
    `unavailable`. Both read as "Sending isn't available on this Mission Control"."""
    run.fx.send_cap = False
    context, page = open_lead(run)
    try:
        expect(page.locator("[data-send-blocked]")).to_contain_text("Sending isn't available on this Mission Control")
    finally:
        context.close()
    run.fx.send_cap = True
    run.fx.send_mode = "prepare-error:unavailable"
    context, page = open_lead(run)
    try:
        type_draft(page, "Synthetic send to a dark Mission Control.")
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-code", "unavailable", timeout=5000)
        expect(send_state(page)).to_contain_text("Sending isn't available on this Mission Control right now")
        expect(page.locator("[data-draft]")).to_have_value("Synthetic send to a dark Mission Control.")
    finally:
        context.close()


def cell_send_revoke(run):
    """Revoked mid-send: the in-flight send is cleared, its late receipt applies nothing, and the typed
    draft stays in this tab for the readmitted conversation."""
    run.fx.send_mode = "hold"
    context, page = open_lead(run)
    try:
        type_draft(page, "Synthetic draft sent as the grant is revoked.")
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "committing", timeout=5000)
        ws_send_close(run.fx.conns[-1], 4403, "revoked")
        expect(page.locator("[data-state='none-selected']")).to_be_visible(timeout=8000)
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD))
        expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible(timeout=8000)
        expect(send_state(page)).to_have_count(0)
        expect(page.locator("[data-outgoing-send]")).to_have_count(0)
        expect(page.locator("[data-draft]")).to_have_value("Synthetic draft sent as the grant is revoked.")
        run.fx.release()
        page.wait_for_timeout(600)
        expect(send_state(page)).to_have_count(0)
        assert len(frames_of(run.fx, "prepare")) == 1, "the send was resent after readmission"
        stored = page.evaluate("JSON.stringify(Object.entries(localStorage))")
        assert "grant is revoked" not in stored, stored[:300]
    finally:
        context.close()


def check_send_timeline(run, *, attributed_first):
    run.fx.send_mode = "hold"
    run.fx.send_attribution = True
    context = run.browser.new_context(viewport={"width": 390, "height": 844})
    page = context.new_page()
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    try:
        text = "Synthetic message shown while sending."
        type_draft(page, text)
        page.locator("[data-send]").click()
        outgoing = page.locator("[data-outgoing-send]")
        expect(outgoing).to_contain_text("Sending")
        expect(outgoing).to_contain_text("You · Ada")
        expect(outgoing.get_by_text(text, exact=True)).to_be_in_viewport()
        request = frames_of(run.fx, "prepare")[-1]["request_id"]
        actor = {"mine": True, "actor": {"key": "1" * 32, "name": "Ada"},
                 "request_id": request, "state_epoch": "e1", "incarnation": 1}
        run.fx.observe_send(SENT_MID, text, outgoing=actor if attributed_first else None)
        run.fx.append_message("m-mc-order-marker", "Synthetic wire ordering marker")
        expect(page.locator("[data-item='msg:m-mc-order-marker:']")).to_be_attached()
        observed = page.locator(f"[data-item='msg:{SENT_MID}:']")
        expect(outgoing).to_contain_text("Sending")
        expect(observed).to_have_count(0)
        run.fx.release()
        expect(send_state(page)).to_have_attribute("data-send-state", "sent")
        expect(page.locator("[data-stream]").get_by_text(text, exact=True)).to_have_count(1)
        expect(observed).to_contain_text("You · Ada")
        expect(observed).to_have_count(1)
        expect(outgoing).to_have_count(0)
        if not attributed_first:
            run.fx.observe_send(SENT_MID, text, outgoing=actor, replayed=True)
        expect(observed).to_have_attribute("data-outgoing-actor", "1" * 32)
        expect(observed).to_have_count(1)
        _assert_no_horizontal_scroll(page)
    finally:
        context.close()

    return text, actor["actor"]


def cell_send_timeline(run):
    """A phone reconciles an already attributed exchange with the exact receipt."""
    check_send_timeline(run, attributed_first=True)


def cell_send_timeline_raw_first(run):
    """A phone preserves its alias before attribution corrects the row on both views."""
    text, actor = check_send_timeline(run, attributed_first=False)
    observer_context, observer = run.page(conv_hash(WS1, LEAD))
    try:
        run.fx.observe_send(SENT_MID, text)
        observed = observer.locator(f"[data-item='msg:{SENT_MID}:']")
        expect(observed).to_contain_text("via Mission Control")
        other = {"actor": actor, "mine": False}
        run.fx.observe_send(SENT_MID, text, outgoing=other, replayed=True)
        expect(observed).to_have_attribute("data-outgoing-actor", "1" * 32)
        expect(observed).to_contain_text("Ada")
        expect(observed).to_have_count(1)
    finally:
        observer_context.close()


def cell_send_reconnect_lookup(run):
    """A dropped receipt is looked up without resending or trusting a later unknown result."""
    run.fx.send_mode = "hold"
    run.fx.send_attribution = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        text = "Synthetic send with a dropped receipt"
        type_draft(page, text)
        page.locator("[data-send]").click()
        pending = page.locator("[data-outgoing-send]")
        expect(pending).to_contain_text("Sending")
        expect(send_state(page)).to_have_attribute("data-send-state", "committing")
        rid = frames_of(run.fx, "prepare")[-1]["request_id"]
        run.fx.held = []
        run.fx.send_lookup_admitted = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        expect(send_state(page)).to_have_attribute("data-send-state", "sent", timeout=8000)
        assert any(f["request_id"] == rid for f in frames_of(run.fx, "lookup"))
        assert len(frames_of(run.fx, "prepare")) == len(frames_of(run.fx, "commit")) == 1
        run.fx.send({"v": 1, "type": "receipt", "request_id": rid, "receipt_id": "receipt_" + rid,
                     "at": NOW_MS + 600, "outcome": "effect_unknown"})
        run.fx.observe_send(SENT_MID, text)
        expect(page.locator("[data-stream]").get_by_text(text, exact=True)).to_have_count(1)
        expect(pending).to_have_count(0)
        expect(send_state(page)).to_have_attribute("data-send-state", "sent")
    finally:
        context.close()


def cell_send_attribution_history(run):
    """Approved names survive a reload and two authors with the same name stay distinct."""
    run.fx.send_attribution = True
    for index, (mid, actor) in enumerate((
        ("m-mc-own", {"mine": True, "actor": {"key": "1" * 32, "name": "Ada"}}),
        ("m-mc-other", {"mine": False, "actor": {"key": "2" * 32, "name": "Ada"}}),
        ("m-mc-legacy", None),
    )):
        BODIES[mid] = f"Synthetic historical MC send {index}"
        run.fx.extra_history.append({"kind": "exchange", "node": WS1,
            "event": event(960 + index, NOW + index, "message_recorded", SENDER, LEAD, mid, "retained_at_capture"),
            **({"outgoing": actor} if actor else {})})
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        labels = {
            "m-mc-own": ("You · Ada", "1" * 32),
            "m-mc-other": ("Ada", "2" * 32),
            "m-mc-legacy": ("via Mission Control", None),
        }
        for reload in (False, True):
            if reload:
                page.reload(wait_until="domcontentloaded")
            for mid, (name, actor) in labels.items():
                row = page.locator(f"[data-item='msg:{mid}:']")
                expect(row.get_by_text(name, exact=True)).to_have_count(1)
                assert row.get_attribute("data-outgoing-actor") == actor
    finally:
        context.close()
        for mid in ("m-mc-own", "m-mc-other", "m-mc-legacy"):
            BODIES.pop(mid, None)


def iso_at(sec):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(sec))


def cell_stream_filter_defaults(run):
    """Metadata-only starts off and groups missing bodies when enabled."""
    context, page = run.page(conv_hash(BOX, AUDIT))
    try:
        for k in ("txUser", "txAssistant", "txToolCall", "txToolResult", "txTurn", "xmsgSend", "xmsgReply"):
            expect(page.locator(f"[data-filter='{k}']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-filter='txThinking']")).to_have_count(0)
        expect(page.locator("[data-filter='xmsgMeta']")).to_have_attribute("aria-pressed", "false")
        expect(page.locator("[data-fold]")).to_have_count(0)
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(page.locator("[data-filter='xmsgMeta']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-fold]")).to_have_count(1, timeout=8000)
    finally:
        context.close()


def cell_stream_filter_kinds(run):
    """Each toggle hides and restores its kind; dated xmsg and transcript interleave chronologically."""
    base_ts = NOW + 15
    run.fx.transcript_events = [
        {"kind": "turn_started", "timestamp": iso_at(base_ts)},
        {"kind": "message", "role": "user", "content": {"text": TX_USER, "truncated": False}, "timestamp": iso_at(base_ts + 5)},
        {"kind": "tool_call", "name": "Bash", "arguments": {"text": "git status --short", "truncated": False}, "timestamp": iso_at(base_ts + 10)},
        {"kind": "tool_result", "output": {"text": " M notes.md", "truncated": False}, "timestamp": iso_at(base_ts + 15)},
        {"kind": "message", "role": "assistant", "content": {"text": TX_ASSISTANT, "truncated": False}, "timestamp": iso_at(base_ts + 20)},
        {"kind": "turn_completed", "timestamp": iso_at(base_ts + 25)},
    ]
    run.fx.extra_history = [{"kind": "exchange", "node": BOX, "event": event(
        901, NOW - 150, "message_recorded", LEAD, BUILD, "m-meta-filter", "not_recorded")}]
    context, page = open_lead(run)
    try:
        live(run, "m-g1", LEAD, BUILD, 10)
        live(run, "m-g2", LEAD, BUILD, 45)
        expect(page.locator("[data-item='msg:m-g2:']")).to_be_attached(timeout=8000)
        expect(page.locator("[data-tx-kind]").first).to_be_attached(timeout=8000)
        expect(page.locator("[data-filter='txThinking']")).to_have_count(0)
        # Check chronological interleaving in the bound section: m-g1 -> TX_USER -> m-g2
        keys = page.locator("[data-stream] [data-item]").evaluate_all("els => els.map(e => e.dataset.item)")
        idx_live1 = keys.index("msg:m-g1:")
        idx_tx_user = keys.index("tx:archive:1")
        idx_live2 = keys.index("msg:m-g2:")
        assert idx_live1 < idx_tx_user < idx_live2, (idx_live1, idx_tx_user, idx_live2, keys)

        checks = [
            ("txUser", "[data-stream] [data-tx-kind='txUser']", 1),
            ("txAssistant", "[data-stream] [data-tx-kind='txAssistant']", 1),
            ("txToolCall", "[data-stream] [data-tx-kind='txToolCall']", 1),
            ("txToolResult", "[data-stream] [data-tx-kind='txToolResult']", 1),
            ("txTurn", "[data-stream] [data-tx-kind='txTurn']", 2),
            ("xmsgSend", "[data-stream] .mc-msg:not(.mc-reply)", PAIRS + 4),
            ("xmsgReply", "[data-stream] .mc-msg.mc-reply", PAIRS),
        ]
        for filt, sel, count in checks:
            expect(page.locator(sel)).to_have_count(count)
            click_session_option(page, page.locator(f"[data-filter='{filt}']"))
            expect(page.locator(sel)).to_have_count(0)
            click_session_option(page, page.locator(f"[data-filter='{filt}']"))
            expect(page.locator(sel)).to_have_count(count)

        # Metadata-only folds settled placeholders on demand.
        expect(page.locator("[data-fold]")).to_have_count(0)
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(page.locator("[data-fold]")).to_have_count(1)
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(page.locator("[data-fold]")).to_have_count(0)

        # Transcript tab also respects transcript filters
        click_session_option(page, page.locator("[data-filter='txToolCall']"))
        click_session_option(page, page.locator("[data-source-tab='transcript']"))
        pane = page.locator("[data-transcript-pane]")
        expect(pane.locator("[data-tx-kind='txToolCall']")).to_have_count(0)
        expect(pane.locator("[data-tx-kind='txUser']")).to_have_count(1)
    finally:
        context.close()


def cell_stream_filter_anchor(run):
    """Hiding a kind keeps the scroll anchor if still visible, or moves to the nearest visible row."""
    run.fx.harness_tail = True  # Keep enough later rows to position the replacement anchor at the top.
    context, page = open_lead(run)
    try:
        expect(page.locator("[data-tx-kind]").first).to_be_attached(timeout=8000)
        anchor_key = "msg:m-6:1"
        page.evaluate("""key => {
            const box = document.querySelector('[data-stream]');
            const el = box.querySelector(`[data-item="${key}"]`);
            box.dispatchEvent(new WheelEvent("wheel", {deltaY:-100}));
            box.scrollTop += el.getBoundingClientRect().top - box.getBoundingClientRect().top + 2;
            box.dispatchEvent(new Event('scroll'));
        }""", anchor_key)
        page.wait_for_timeout(200)
        # Hide an unrelated kind (txToolCall): anchor_key stays at top of viewport
        click_session_option(page, page.locator("[data-filter='txToolCall']"))
        page.wait_for_timeout(150)
        top_after_unrelated = page.evaluate("""key => {
            const box = document.querySelector('[data-stream]');
            const el = box.querySelector(`[data-item="${key}"]`);
            return Math.abs(el.getBoundingClientRect().top - box.getBoundingClientRect().top);
        }""", anchor_key)
        assert top_after_unrelated < 12, f"anchor moved when hiding unrelated kind: {top_after_unrelated}"

        # Now hide anchor's own kind (xmsgReply): nearest visible row (msg:m-7:) snaps to top (offset 0)
        click_session_option(page, page.locator("[data-filter='xmsgReply']"))
        page.wait_for_timeout(150)
        nearest_top = page.evaluate("""() => {
            const box = document.querySelector('[data-stream]');
            const bTop = box.getBoundingClientRect().top;
            const el = box.querySelector('[data-item="msg:m-7:"]');
            return Math.abs(el.getBoundingClientRect().top - bTop);
        }""")
        assert nearest_top < 12, f"did not stay at nearest visible row when hiding anchor kind: {nearest_top}"
    finally:
        context.close()


def cell_stream_filter_persist(run):
    """Filter toggle state persists in localStorage across a page reload."""
    context, page = open_lead(run)
    try:
        expect(page.locator("[data-tx-kind]").first).to_be_attached(timeout=8000)
        click_session_option(page, page.locator("[data-filter='txToolCall']"))
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        expect(page.locator("[data-filter='txToolCall']")).to_have_attribute("aria-pressed", "false")
        expect(page.locator("[data-filter='xmsgMeta']")).to_have_attribute("aria-pressed", "true")
        page.reload()
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible(timeout=8000)
        expect(page.locator("[data-filter='txToolCall']")).to_have_attribute("aria-pressed", "false")
        expect(page.locator("[data-filter='xmsgMeta']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-stream] [data-tx-kind='txToolCall']")).to_have_count(0)
    finally:
        context.close()


def cell_stream_filter_live_and_divider(run):
    """Untimed live rows stay in offset order in their own lane after dated xmsg rows; retained history stays identified and sorted."""
    run.fx.harness_live = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        first = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        live_frame(run.fx, first, epoch, [(1, "Live snapshot row")], 1, snapshot=True)
        expect(page.locator("[data-item='section:tx-untimed']")).to_be_visible(timeout=8000)
        expect(page.locator("[data-stream] [data-item='tx:01J00000000000000000000001:1']")).to_contain_text("Live snapshot row")
        live_frame(run.fx, first, epoch, [(2, "Live appended row")], 2)
        expect(page.locator("[data-stream] [data-item='tx:01J00000000000000000000001:2']")).to_contain_text("Live appended row")

        # Reconnect and replay/append
        ws_send_close(run.fx.conns[-1], 1011, "source disconnected")
        second = wait_live_open(run.fx, 2)
        assert second["query"]["checkpoint"] == {"incarnation": epoch, "offset": 2}, second
        live_frame(run.fx, second, epoch, [(2, "Live appended row"), (3, "Live reconnected row")], 3)
        expect(page.locator("[data-stream] [data-item='tx:01J00000000000000000000001:3']")).to_contain_text("Live reconnected row")
        keys = page.locator("[data-stream] [data-item]").evaluate_all("els => els.map(e => e.dataset.item)")
        idx_msg = keys.index("msg:m-0:")
        idx_lane = keys.index("section:tx-untimed")
        idx_l1, idx_l2, idx_l3 = keys.index("tx:01J00000000000000000000001:1"), keys.index("tx:01J00000000000000000000001:2"), keys.index("tx:01J00000000000000000000001:3")
        assert idx_msg < idx_lane < idx_l1 < idx_l2 < idx_l3, (idx_msg, idx_lane, idx_l1, idx_l2, idx_l3, keys)
    finally:
        context.close()

    # Late retained history still has its own provenance and sorts by timestamp.
    run.fx.reset()
    context, page = open_lead(run)
    arrived, allow = threading.Event(), threading.Event()
    run.fx.body_gates["m-late-history"] = (arrived, allow)
    try:
        live(run, "m-g1", LEAD, BUILD, 10)
        expect(page.locator("[data-item='msg:m-g1:']")).to_be_attached(timeout=8000)
        click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
        run.fx.seq += 1
        run.fx.send({"v": 1, "type": "event", "sub": "fleet", "seq": run.fx.seq, "replayed": True,
                     "cursor": f"c{run.fx.seq}", "at": NOW_MS + 20_000,
                     "delta": {"kind": "exchange", "node": WS1, "event": event(
                         980, NOW + 20, "message_recorded", LEGACY, LEAD, "m-late-history", "not_recorded")}})
        # Hold the no-text answer until the pending replay and live anchor are in view.
        stream = page.locator("[data-stream]")
        replay = stream.locator("[data-item='msg:m-late-history:'][data-pending]")
        replay.evaluate("el => el.scrollIntoView({block: 'nearest'})")
        expect(replay).to_be_in_viewport()
        assert arrived.wait(8), "replay body never requested"
        anchor = stream.locator("[data-item='msg:m-g1:']")
        expect(anchor).to_contain_text(GEN1_TEXT)
        expect(anchor).to_be_in_viewport()
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        before = anchor.evaluate(measure)
        allow.set()
        expect(page.locator("[data-fold='fold:history:msg:m-late-history:']")).to_be_attached(timeout=8000)
        page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        expect(anchor).to_be_in_viewport()
        after = anchor.evaluate(measure)
        assert abs(after - before) <= 2, (before, after)
        keys = page.locator("[data-stream] [data-item]").evaluate_all("els => els.map(e => e.dataset.item)")
        idx_late = keys.index("fold:history:msg:m-late-history:")
        idx_b1 = keys.index("msg:m-g1:")
        assert idx_b1 < idx_late, (idx_late, idx_b1, keys)
    finally:
        allow.set()
        context.close()


def live_msg(run, mid, frm, to, seq):
    BODIES[mid] = f"Synthetic message {mid}."
    run.fx.push({"kind": "exchange", "node": WS1,
                 "event": event(seq, NOW + seq, "message_recorded", frm, to, mid, "retained_at_capture")})


def cell_addr_live_label(run):
    """Live endpoint labels render in message headers instead of 'outside your grant'."""
    context, page = open_lead(run)
    try:
        head = page.locator("[data-item='msg:m-0:1'] .mc-msg-head")
        expect(head).to_contain_text("nix-builder", timeout=8000)
        assert "outside your grant" not in head.inner_text()
    finally:
        context.close()


def cell_addr_historical_label(run):
    """Removed endpoints keep their retained descriptor label for messages in the thread."""
    context, page = open_lead(run)
    try:
        expect(page.locator("[data-item='msg:m-0:1'] .mc-msg-head")).to_contain_text("nix-builder", timeout=8000)
        run.fx.push({"kind": "endpoint_removed", "node": BOX, "id": BUILD})
        live_msg(run, "m-after-remove", BUILD, LEAD, 951)
        head = page.locator("[data-item='msg:m-after-remove:'] .mc-msg-head")
        expect(head).to_contain_text("nix-builder", timeout=8000)
        assert "9e41b7d2" not in head.inner_text()
        assert "outside your grant" not in head.inner_text()
    finally:
        context.close()


def cell_addr_service_name(run):
    """Service addresses show their service name with the full address as tooltip."""
    svc = f"xmsg-gateway@{BOX}"
    context, page = open_lead(run)
    try:
        live_msg(run, "m-svc", svc, LEAD, 952)
        head = page.locator("[data-item='msg:m-svc:'] .mc-msg-head")
        expect(head).to_contain_text("xmsg-gateway", timeout=8000)
        assert "outside your grant" not in head.inner_text()
        expect(head.locator(f"[title='{svc}']")).to_have_count(1)
    finally:
        context.close()


def cell_addr_unknown_short(run):
    """Unknown UUID addresses show <8-char id>…@<node> with the full address as tooltip."""
    unk = f"deadbeef-1111-2222-3333-444455556666@{BOX}"
    context, page = open_lead(run)
    try:
        live_msg(run, "m-unk", unk, LEAD, 953)
        head = page.locator("[data-item='msg:m-unk:'] .mc-msg-head")
        expect(head).to_contain_text(f"deadbeef…@{BOX}", timeout=8000)
        assert "outside your grant" not in head.inner_text()
        expect(head.locator(f"[title='{unk}']")).to_have_count(1)
    finally:
        context.close()


def cell_addr_masked_outside(run):
    """Addresses on a projection-masked node (history_hidden=true) show 'outside your grant'."""
    masked = f"cafebabe-1111-2222-3333-444455556666@{BOX}"
    context, page = open_lead(run)
    try:
        run.fx.push({"kind": "node_status", "node": BOX, "status": "healthy", "delivery": "live",
                     "history_hidden": True, "last_source_at": NOW_MS + 1000})
        live_msg(run, "m-masked", masked, LEAD, 954)
        head = page.locator("[data-item='msg:m-masked:'] .mc-msg-head")
        expect(head).to_contain_text("outside your grant", timeout=8000)
    finally:
        context.close()


def cell_a11y_keyboard_and_roles(run):
    """Interactive controls are keyboard reachable, show focus rings, have accessible names, and expose polite live regions."""
    run.fx.attest = True
    context, page = open_live_approval(run)
    try:
        # Visible focus ring on keyboard Tab navigation.
        page.locator("[data-legend-toggle]").focus()
        page.keyboard.press("Tab")
        focus_info = page.evaluate("""() => {
            const el = document.activeElement;
            if (!el) return null;
            const cs = getComputedStyle(el);
            return { tag: el.tagName, outlineStyle: cs.outlineStyle, outlineWidth: parseFloat(cs.outlineWidth) };
        }""")
        assert focus_info and focus_info["outlineStyle"] != "none" and focus_info["outlineWidth"] >= 2, focus_info

        # Accessible names and roles across roster, filters, tabs, composer, and approval controls.
        expect(page.get_by_role("button", name="Status dot key")).to_be_visible()
        expect(page.get_by_role("combobox", name="Host")).to_be_visible()
        open_session_details(page)
        page.locator(".mc-prefs summary").focus()
        page.keyboard.press("Enter")
        expect(page.get_by_role("toolbar", name="Stream filters")).to_be_visible()
        expect(page.get_by_role("button", name="User", exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="Sends", exact=True)).to_be_visible()
        expect(page.get_by_role("group", name="Visible sources")).to_be_visible()
        expect(page.get_by_role("button", name="All", exact=True)).to_have_attribute("aria-pressed", "true")
        expect(page.get_by_role("button", name="Transcript", exact=True)).to_be_visible()
        expect(page.get_by_role("textbox", name="Message to design-lead")).to_be_visible()
        expect(page.get_by_role("button", name="Send", exact=True)).to_be_visible()
        open_review(page)
        expect(page.get_by_role("button", name="Approve")).to_be_visible()
        expect(page.get_by_role("button", name="Deny")).to_be_visible()

        # Keyboard selection switches visibility without changing the single stream.
        transcript = page.get_by_role("button", name="Transcript", exact=True)
        transcript.focus()
        page.keyboard.press("Enter")
        expect(transcript).to_have_attribute("aria-pressed", "true")
        both = page.get_by_role("button", name="All", exact=True)
        both.focus()
        page.keyboard.press("Enter")
        expect(both).to_have_attribute("aria-pressed", "true")

        # Live regions announce new messages and refusals politely.
        expect(page.locator("ol.mc-items")).to_have_attribute("aria-live", "polite")
        run.fx.decide_mode = "refuse:target_changed"
        page.get_by_role("button", name="Approve").click()
        expect(status_of(page)).to_have_attribute("aria-live", "polite", timeout=5000)
        expect(status_of(page)).to_have_attribute("role", "status")
    finally:
        context.close()

def cell_compact(run):
    row = exec_row("lead-session", 12, LEAD, binding=bound(LEAD))
    row.update(state="background", ready_for_work=True)
    run.fx.exec[WS1] = exec_view(WS1, [row], commands=("compact", "stop"))
    run.fx.decide_mode = "unknown"
    run.fx.lookup_outcome = "admitted"
    marker = {"kind": "message", "role": "assistant", "content": {"text": "legacy fallback", "truncated": False},
              "context_compacted": {"executor": {"node": WS1, "session_id": "lead-session", "generation": 12},
                  "marker_id": "ab" * 16, "previous_context_epoch": 1, "context_epoch": 2,
                  "source_position": 9, "observed_unix_ms": NOW_MS, "cause": "manual"}}
    run.fx.transcript_events = [marker, marker]
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.get_by_text("context compacted (epoch 2)", exact=True)).to_have_count(1)
        expect(page.get_by_text("legacy fallback")).to_have_count(0)
        page.get_by_role("button", name="Transcript", exact=True).click()
        expect(page.get_by_text("context compacted (epoch 2)", exact=True)).to_have_count(1)
        page.get_by_role("button", name="All", exact=True).click()
        open_session_menu(page, "actions")
        expect(page.get_by_role("button", name="Review stop", exact=True)).to_be_visible()
        button = page.get_by_role("button", name="Review compact")
        expect(button).to_have_count(0)
        assert not frames_of(run.fx, "prepare")
        row["compact"] = {"support": "supported", "readiness": "idle", "epoch": 2,
                          "revision": "fixture", "approval_required": True}
        run.fx.push_exec(WS1)
        button.click(timeout=6000)
        review = page.get_by_role("group", name="Confirm compact")
        expect(review).to_contain_text("cost quota")
        req = frames_of(run.fx, "prepare")[-1]
        assert req["target"] == {"node": WS1, "selector": {"kind": "execution", "session_id": "lead-session", "generation": 12}}
        assert req["params"] == {"epoch": 2, "revision": "fixture", "approval_required": True}
        assert not frames_of(run.fx, "commit")
        review.get_by_role("button", name="Confirm compact").click()
        expect(page.locator(".mc-session-action-status")).to_contain_text("outcome is unknown")
        run.fx.conns[-1].shutdown(2)
        expect(page.locator(".mc-session-action-status")).to_contain_text("Compaction admitted", timeout=10000)
        for action in ("prepare", "commit", "lookup"):
            assert [f["request_id"] for f in frames_of(run.fx, action)] == [req["request_id"]], action
    finally:
        context.close()


def cell_stop_confirm(run):
    run.fx.set_approval(WS1, "lead-session", 12, LEAD, None, push=False, binding=bound(LEAD))
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        open_session_menu(page, "actions")
        stop = page.get_by_role("button", name="Review stop")
        expect(stop).to_be_enabled()
        stop.focus()
        page.keyboard.press("Tab")
        page.keyboard.press("Shift+Tab")
        expect(stop).to_be_focused()
        assert stop.evaluate("el => getComputedStyle(el).outlineStyle") == "solid"
        assert stop.evaluate("el => parseFloat(getComputedStyle(el).outlineWidth)") >= 2
        page.keyboard.press("Enter")
        review = page.get_by_role("group", name="Confirm stop")
        expect(review).to_contain_text("execution generation 12")
        assert not frames_of(run.fx, "commit")
        prepare = frames_of(run.fx, "prepare")[0]
        assert prepare["target"] == {"node": WS1,
            "selector": {"kind": "execution", "session_id": "lead-session", "generation": 12}}
        review.get_by_role("button", name="Confirm stop").click()
        outcome = page.locator("[data-stop-state='admitted']")
        expect(outcome).to_be_visible()
        expect(outcome).to_have_attribute("aria-live", "polite")
        expect(outcome).to_have_attribute("aria-atomic", "true")
        commits = frames_of(run.fx, "commit")
        assert len(commits) == 1 and commits[0]["request_id"] == prepare["request_id"]
    finally:
        context.close()


def cell_stop_unavailable(run):
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        open_session_menu(page, "actions")
        button = page.get_by_role("button", name="Review stop")
        expect(page.locator("[data-stop-session]")).to_contain_text("No exact executor binding")
        expect(button).to_be_disabled()
        run.fx.exec[WS1]["commands"] = ["decide"]
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, binding=bound(LEAD))
        expect(page.locator("[data-stop-session]")).to_contain_text("unavailable for this node or sign-in")
        expect(button).to_be_disabled()
        assert not frames_of(run.fx, "prepare")
        run.fx.decide_mode = "wrong-stop-generation"
        run.fx.exec[WS1]["commands"] = ["stop"]
        run.fx.push_exec(WS1)
        button.click()
        expect(page.locator("[data-stop-state='refused']")).to_contain_text("local_mismatch")
        assert not frames_of(run.fx, "commit")
    finally:
        context.close()


def cell_stop_replaced(run):
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, push=False, binding=bound(LEAD))
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        open_session_menu(page, "actions")
        page.get_by_role("button", name="Review stop").click()
        confirm = page.get_by_role("button", name="Confirm stop")
        expect(confirm).to_be_visible()
        region = page.locator("[data-stop-session]")
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(LEAD, WS1, "claude", "design-lead",
                                {**act("working", NOW + 5, 2), "state_epoch": "e2"})})
        expect(region).to_contain_text("No exact executor binding")
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, binding=bound(LEAD, state_epoch="e2"))
        expect(region).not_to_contain_text("No exact executor binding")
        confirm.click()
        expect(page.locator("[data-stop-state='refused']")).to_contain_text("target_changed")
        assert not frames_of(run.fx, "commit")
        page.get_by_role("button", name="Review stop").click()
        expect(confirm).to_be_visible()
        run.fx.exec[WS1]["commands"] = ["decide"]
        run.fx.push_exec(WS1)
        expect(region).to_contain_text("unavailable for this node or sign-in")
        confirm.click()
        expect(page.locator("[data-stop-state='refused']")).to_contain_text("target_changed")
        assert not frames_of(run.fx, "commit")
    finally:
        context.close()


def offer_interrupt(fx, turn, push=False, backend="headless"):
    row = exec_row("lead-session", 12, LEAD, binding=bound(LEAD))
    row["backend"] = backend
    if turn is not None:
        row["turn_id"] = turn
    fx.exec[WS1]["sessions"] = [row]
    fx.exec[WS1]["commands"] = ["stop", "interrupt"]
    if push:
        fx.push_exec(WS1)


def cell_interrupt_confirm(run):
    offer_interrupt(run.fx, "turn-1", backend="tmux")
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        open_session_menu(page, "actions")
        interrupt = page.get_by_role("button", name="Review interrupt")
        expect(page.locator("[data-interrupt-turn]")).to_contain_text("Terminal-backed session")
        expect(interrupt).to_be_disabled()
        assert not frames_of(run.fx, "prepare")

        offer_interrupt(run.fx, "turn-1", push=True)
        interrupt.click()
        review = page.get_by_role("group", name="Confirm interrupt")
        expect(review).to_contain_text("execution generation 12, turn turn-1")
        prepare = frames_of(run.fx, "prepare")[0]
        assert prepare["verb"] == "interrupt"
        assert prepare["target"] == {"node": WS1, "selector": {
            "kind": "turn", "session_id": "lead-session", "generation": 12, "turn_id": "turn-1"}}
        assert not frames_of(run.fx, "commit")
        review.get_by_role("button", name="Confirm interrupt").click()
        state = page.locator("[data-interrupt-state='admitted']")
        expect(state).to_contain_text("Cancel requested")
        expect(state).to_have_attribute("aria-live", "polite")
        expect(page.get_by_role("button", name="Review stop")).to_be_enabled()
        offer_interrupt(run.fx, "turn-2", push=True)
        expect(interrupt).to_be_enabled()
        run.fx.decide_mode = "not_written"
        interrupt.click()
        review.get_by_role("button", name="Confirm interrupt").click()
        expect(page.locator("[data-interrupt-state='not_written']")).to_contain_text("Nothing was sent")
        expect(interrupt).to_be_enabled()
        assert len(frames_of(run.fx, "commit")) == 2
    finally:
        context.close()


def cell_interrupt_turn_replaced(run):
    offer_interrupt(run.fx, "turn-1")
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        open_session_menu(page, "actions")
        page.get_by_role("button", name="Review interrupt").click()
        confirm = page.get_by_role("button", name="Confirm interrupt")
        expect(confirm).to_be_visible()
        offer_interrupt(run.fx, None, push=True)
        region = page.locator("[data-interrupt-turn]")
        expect(region).to_contain_text("No active turn")
        offer_interrupt(run.fx, "turn-2", push=True)
        expect(region).not_to_contain_text("No active turn")
        confirm.click()
        expect(page.locator("[data-interrupt-state='refused']")).to_contain_text("target_changed")
        assert not frames_of(run.fx, "commit")
    finally:
        context.close()


def cell_interrupt_refreshed_to_not_written(run):
    """An admitted interrupt that later settles to unknown then not_written updates in place."""
    offer_interrupt(run.fx, "turn-1")
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        open_session_menu(page, "actions")
        page.get_by_role("button", name="Review interrupt").click()
        review = page.get_by_role("group", name="Confirm interrupt")
        review.get_by_role("button", name="Confirm interrupt").click()
        rid = frames_of(run.fx, "commit")[0]["request_id"]
        expect(page.locator("[data-interrupt-state='admitted']")).to_contain_text("Cancel requested")
        run.fx.send({
            "v": 1, "type": "receipt", "request_id": rid, "receipt_id": "receipt_" + rid,
            "at": NOW_MS + 500, "outcome": "admitted",
            "executor": {"receipt": {"submission": "unknown"}},
        })
        unknown = page.locator("[data-interrupt-state='unknown']")
        expect(unknown).to_contain_text("unknown (executor didn't confirm)")
        expect(unknown).to_contain_text(rid)
        run.fx.send({
            "v": 1, "type": "receipt", "request_id": rid, "receipt_id": "receipt_" + rid,
            "at": NOW_MS + 600, "outcome": "admitted",
            "executor": {"receipt": {"submission": "not_written"}},
        })
        expect(page.locator("[data-interrupt-state='not_written']")).to_contain_text("Nothing was sent")
    finally:
        context.close()


def cell_merged_timeline(run):
    """A delayed harness lane remains provisional while xmsg is visible, then interleaves."""
    run.fx.harness_live = True
    run.fx.harness_live_claude = True
    run.fx.harness_live_timestamps = True
    context, page = open_lead(run)
    try:
        check = page.locator("[data-timeline-coverage]")
        expect(check).to_have_attribute("data-timeline-coverage", "provisional")
        first = wait_live_open(run.fx, 1)
        assert first["query"].get("timestamps") is True
        def xmsg(mid, at):
            run.fx.seq += 1
            ws_send_text(run.fx.conns[0], json.dumps({"v": 1, "type": "event", "sub": "fleet",
                "seq": run.fx.seq, "cursor": f"c{run.fx.seq}", "at": NOW_MS + at * 1000,
                "delta": {"kind": "exchange", "node": WS1,
                    "event": event(at, NOW + at, "message_recorded", LEAD, BUILD, mid, "not_recorded")}}))
        xmsg("m-g1", 10)
        expect(page.locator("[data-item='msg:m-g1:']")).to_be_visible()
        expect(check).to_have_attribute("data-timeline-coverage", "provisional")
        stamp = iso_at(NOW + 10)
        epoch = "01J00000000000000000000001"
        live_frame(run.fx, first, epoch, [(1, "Tied transcript"), (2, "Second tied transcript")], 2,
                   snapshot=True, node=WS1, times={1: stamp, 2: stamp})
        expect(check).to_have_attribute("data-timeline-coverage", "ready")
        xmsg("m-g2", 20)
        live_frame(run.fx, first, epoch, [(3, "Mid-turn transcript")], 3, node=WS1, times={3: iso_at(NOW + 15)})
        expect(page.get_by_text("Mid-turn transcript", exact=True)).to_be_visible()
        expect(page.locator("[data-stream] [data-item='msg:m-g2:']")).to_be_attached()
        keys = page.locator("[data-stream] [data-item]").evaluate_all("els => els.map(el => el.dataset.item)")
        want = [f"tx:{epoch}:1", f"tx:{epoch}:2", "msg:m-g1:", f"tx:{epoch}:3", "msg:m-g2:"]
        assert [k for k in keys if k in want] == want, keys
        expect(page.locator("[data-stream] [data-lane='harness']")).to_have_count(3)
        click_session_option(page, page.locator("[data-filter='txAssistant']"))
        expect(page.locator("[data-stream] [data-lane='harness']")).to_have_count(0)
        expect(page.locator("[data-stream] [data-lane='xmsg']").first).to_be_attached()
        click_session_option(page, page.locator("[data-filter='txAssistant']"))
        expect(page.locator("[data-stream] [data-lane='harness']")).to_have_count(3)
    finally:
        context.close()


def cell_merged_follow_untimed_tail(run):
    """Follow and jump reach dated text even with an untimed group below it."""
    run.fx.harness_live = True
    run.fx.harness_live_claude = True
    run.fx.harness_live_timestamps = True
    context, page = run.page(conv_hash(WS1, LEAD))
    mid = "m-follow-dated"
    BODIES[mid] = "Dated message from the other node"
    try:
        request = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        rows = [(i, f"Untimed row {i}. " + "Long displayable text. " * 18) for i in range(1, 17)]
        live_frame(run.fx, request, epoch, rows, 16, snapshot=True, node=WS1)
        region = page.locator("[data-stream]")
        expect(region.get_by_text("Untimed row 16.", exact=False)).to_be_in_viewport()

        run.fx.seq += 1
        ws_send_text(run.fx.conns[0], json.dumps({"v": 1, "type": "event", "sub": "fleet",
            "seq": run.fx.seq, "cursor": f"c{run.fx.seq}", "at": NOW_MS + 10000,
            "delta": {"kind": "exchange", "node": BOX,
                "event": event(10, NOW + 10, "message_recorded", BUILD, LEAD, mid, "retained_at_capture")}}))
        message = region.locator(f"[data-item='msg:{mid}:']")
        expect(message).to_be_in_viewport()
        expect(message.get_by_text(BODIES[mid], exact=True)).to_be_in_viewport()

        region.evaluate("""el => {
            el.dispatchEvent(new WheelEvent("wheel", {deltaY: -100}));
            el.scrollTop = 0;
            el.dispatchEvent(new Event("scroll"));
        }""")
        expect(message).not_to_be_in_viewport()
        live_frame(run.fx, request, epoch, [(17, "Dated harness reply")], 17, node=WS1,
                   times={17: iso_at(NOW + 20)})
        reply = region.get_by_text("Dated harness reply", exact=True)
        expect(reply).to_be_attached()
        expect(reply).not_to_be_in_viewport()
        assert region.evaluate("el => el.scrollTop") < 8
        jump = page.get_by_role("button", name=re.compile("^Jump to live"))
        expect(jump).to_be_visible()
        jump.click()
        expect(reply).to_be_in_viewport()
        expect(jump).to_have_count(0)
    finally:
        del BODIES[mid]
        context.close()


def exercise_both_transport_identity(run, verified):
    run.fx.reply_id_cap = True
    run.fx.batch = True
    distinct_reply = "A second reply to the same parent."
    sending = "Synthetic outbound projected once as a send and once as a reply."
    receiving = "Synthetic inbound projected as a send, a reply and a harness row."
    repeated = "Synthetic text deliberately sent twice."
    lookalike = "User text only: clientUserMessageId=pushed-in"
    pairs = [
        ("pushed-out", "parent-out", LEAD, BUILD, sending),
        ("pushed-in", "parent-in", BUILD, LEAD, receiving),
    ]
    entries = []
    for seq, (pushed, parent, sender, receiver, body) in enumerate(pairs):
        BODIES[pushed] = body
        REPLIES[parent] = body
        entries.extend([
            {"kind": "exchange", "node": BOX, "event": event(
                seq * 2 + 1, NOW, "message_recorded", sender, receiver, pushed, "retained_at_capture")},
            {"kind": "exchange", "node": BOX, "event": event(
                seq * 2 + 2, NOW, "reply_recorded", sender, receiver, parent, "retained_at_capture", reply_id=1,
                **({"pushed_id": pushed} if verified else {}))},
        ])
    for seq, message in enumerate(("real-send-one", "real-send-two"), 10):
        BODIES[message] = repeated
        entries.append({"kind": "exchange", "node": BOX, "event": event(
            seq, NOW, "message_recorded", BUILD, LEAD, message, "retained_at_capture")})
    run.fx.exact_reply_texts["parent-in", 2] = distinct_reply
    entries.append({"kind": "exchange", "node": BOX, "event": event(
        20, NOW, "reply_recorded", BUILD, LEAD, "parent-in", "retained_at_capture", reply_id=2)})
    plain = [entry for entry in entries if entry["event"]["kind"] == "message_recorded"]
    replies = [entry for entry in entries if entry["event"]["kind"] == "reply_recorded"]
    run.fx.history_pages = {None: (plain, "reply-projections"), "reply-projections": (replies, None)}
    harness_text = (receiving, repeated, lookalike)
    run.fx.transcript_events = [
        {"kind": "message", "role": "user", "content": {"text": text, "truncated": False}}
        for text in harness_text
    ]
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        stream = page.locator("[data-stream]")
        messages = stream.locator("[data-lane='xmsg']")
        harness = stream.locator("[data-lane='harness']")
        expect(messages.get_by_text(sending, exact=True)).to_have_count(1)
        expect(messages.get_by_text(receiving, exact=True)).to_have_count(1)
        stream.get_by_role("button", name=re.compile(r"^Load (earlier|more)$")).click(timeout=5000)
        history_count = 1 if verified else 2
        for _ in range(2):
            expect(stream.get_by_role("button", name=re.compile(r"^Load (earlier|more)$"))).to_have_count(0)
            expect(messages.get_by_text(sending, exact=True)).to_have_count(history_count)
            expect(messages.get_by_text(receiving, exact=True)).to_have_count(history_count)
            expect(messages.get_by_text(repeated, exact=True)).to_have_count(2)
            expect(messages.get_by_text(distinct_reply, exact=True)).to_have_count(1)
            for text in harness_text:
                expect(harness.get_by_text(text, exact=True)).to_have_count(1)
            if len(frames_of(run.fx,"hello")) == 1:
                run.fx.conns[-1].shutdown(2)
                with run.fx.cond:
                    assert run.fx.cond.wait_for(lambda: len(frames_of(run.fx,"hello")) == 2, timeout=8)
                expect(page.locator("[data-send]")).to_be_enabled()
        assert [frame.get("before") for frame in frames_of(run.fx,"history")] == [None, "reply-projections"]
        if verified:
            expect(stream.locator("[data-item='msg:pushed-out:'] .mc-jump")).to_have_count(1)
            expect(stream.locator("[data-item='msg:pushed-in:'] .mc-jump")).to_have_count(1)
            page.get_by_role("button", name="Show individual tool calls").click()
            expect(messages.get_by_text(sending, exact=True)).to_have_count(2)
            expect(messages.get_by_text(receiving, exact=True)).to_have_count(2)
        click_session_option(page, page.get_by_role("button", name="Transcript", exact=True))
        expect(messages).to_have_count(0)
        for text in harness_text:
            expect(harness.get_by_text(text, exact=True)).to_have_count(1)
    finally:
        context.close()
        for message in ("pushed-out", "pushed-in", "real-send-one", "real-send-two"):
            BODIES.pop(message, None)
        for parent in ("parent-out", "parent-in"):
            REPLIES.pop(parent, None)



def cell_both_transport_identity_requires_transcript_grant(run):
    caps = run.fx.caps
    run.fx.caps = lambda: [cap for cap in caps() if cap not in ("transcript", "harness_transcript")]
    run.fx.reply_id_cap = True
    mid = "pushed-private-reply"
    BODIES[mid] = "Synthetic authorized plain message."
    run.fx.history_pages = {None: ([
        {"kind": "exchange", "node": BOX, "event": event(
            31, NOW, "message_recorded", BUILD, LEAD, mid, "retained_at_capture")},
        {"kind": "exchange", "node": BOX, "event": event(
            32, NOW, "reply_recorded", BUILD, LEAD, "parent-private-reply", "retained_at_capture",
            reply_id=1, pushed_id=mid)},
    ], None)}
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        row = page.locator(f"[data-item='msg:{mid}:']")
        expect(row).to_contain_text(BODIES[mid])
        expect(row.locator(".mc-tag").get_by_text("reply", exact=True)).to_have_count(0)
        expect(page.locator("[data-lane='harness']")).to_have_count(0)
        assert not run.fx.reply_id_connections
        assert not frames_of(run.fx, "harness_transcript")
        assert not frames_of(run.fx, "transcript")
    finally:
        context.close()
        run.fx.caps = caps
        BODIES.pop(mid, None)


def cell_both_mixed_generation_transport_identity(run):
    run.fx.reply_id_cap = True
    ids = ("pushed-history", "pushed-live", "parent-history", "parent-live")
    pushed_history, pushed_live, parent_history, parent_live = ids
    for mid in (pushed_history, pushed_live):
        BODIES[mid] = f"Synthetic plain {mid}"
    for mid in (parent_history, parent_live):
        REPLIES[mid] = f"Synthetic reply {mid}"

    def stage(seq, kind, mid, **fields):
        return {"kind": "exchange", "node": BOX, "event": event(
            seq, NOW, kind, BUILD, LEAD, mid, "retained_at_capture", **fields)}

    run.fx.history_pages = {None: ([
        stage(1, "message_recorded", pushed_history),
        stage(2, "reply_recorded", parent_history, reply_id=1, pushed_id=pushed_live),
    ], None)}
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        stream = page.locator("[data-stream]")
        expect(stream.locator(f"[data-item='msg:{pushed_history}:']")).to_have_attribute("data-scope", "history")
        expect(stream.locator(f"[data-item='msg:{parent_history}:1']")).to_have_attribute("data-scope", "history")
        run.fx.push(stage(3, "reply_recorded", parent_live, reply_id=1, pushed_id=pushed_history))
        run.fx.push(stage(4, "message_recorded", pushed_live))
        expect(stream.locator(f"[data-item='msg:{parent_live}:1']")).to_have_attribute("data-scope", "bound")
        expect(stream.locator(f"[data-item='msg:{pushed_live}:']")).to_have_attribute("data-scope", "bound")
        expect(stream.locator(f"[data-item='msg:{pushed_history}:']")).to_have_attribute("data-scope", "history")
        expect(stream.locator(f"[data-item='msg:{parent_history}:1']")).to_have_attribute("data-scope", "history")
    finally:
        context.close()
        for mid in (pushed_history, pushed_live):
            BODIES.pop(mid, None)
        for mid in (parent_history, parent_live):
            REPLIES.pop(mid, None)


def cell_cross_source_reply_transport_identity(run):
    run.fx.reply_id_cap = True
    run.fx.batch = True
    pushed = "cross-source-pushed"
    distinct = "cross-source-distinct"
    parent = "cross-source-parent"
    body = "Synthetic reply observed by two sources."
    BODIES.update({pushed: body, distinct: body})
    run.fx.exact_reply_texts.update({(parent, seq): body for seq in (1, 2, 3)})
    items = [
        {"kind": "exchange", "node": BOX, "event": event(
            1, NOW, "message_recorded", BUILD, LEAD, pushed, "retained_at_capture")},
        {"kind": "exchange", "node": BOX, "event": event(
            2, NOW, "reply_recorded", BUILD, LEAD, parent, "retained_at_capture",
            reply_id=1, pushed_id=pushed)},
        {"kind": "exchange", "node": WS1, "event": event(
            1, NOW, "reply_recorded", BUILD, LEAD, parent, "retained_at_capture",
            reply_id=2, pushed_id=pushed)},
        {"kind": "exchange", "node": BOX, "event": event(
            3, NOW, "message_recorded", BUILD, LEAD, distinct, "retained_at_capture")},
        {"kind": "exchange", "node": BOX, "event": event(
            4, NOW, "reply_recorded", BUILD, LEAD, parent, "retained_at_capture",
            reply_id=3, pushed_id=distinct)},
    ]
    try:
        for entries in (items, [items[0], items[2], items[1], *items[3:]]):
            run.fx.history_pages = {None: (entries, None)}
            context, page = run.page(conv_hash(WS1, LEAD))
            try:
                messages = page.locator("[data-stream] [data-lane='xmsg']")
                expected = {f"msg:{pushed}:", f"msg:{distinct}:"}
                for source in ("All", "Messages"):
                    if source == "Messages":
                        click_session_option(page, page.get_by_role("button", name=source, exact=True))
                    expect(messages.get_by_text(body, exact=True)).to_have_count(2)
                    keys = messages.evaluate_all("rows => rows.map(row => row.getAttribute('data-item'))")
                    assert set(keys) == expected, (source, keys)
                assert run.fx.reply_id_connections
            finally:
                context.close()
    finally:
        for mid in (pushed, distinct):
            BODIES.pop(mid, None)


def cell_both_verified_transport_identity(run):
    exercise_both_transport_identity(run, True)


def cell_both_legacy_transport_identity(run):
    exercise_both_transport_identity(run, False)


def cell_both_codex_user_transport_identity(run):
    """Exact transport_id join suppresses injected Codex user duplicates in Both while preserving lookalikes, repeats, and older Codex."""
    mids = {
        "codex-inj-1": "Injected message one.",
        "codex-dup-1": "Repeated injected text.",
        "codex-dup-2": "Repeated injected text.",
        "codex-legacy-1": "Older Codex without client_id.",
    }
    BODIES.update(mids)
    run.fx.history_pages = {
        None: ([
            {"kind": "exchange", "node": BOX, "event": event(
                seq, NOW + seq, "message_recorded", BUILD, LEAD, mid, "retained_at_capture")}
            for seq, mid in enumerate(mids, 1)
        ], None)
    }
    run.fx.transcript_events = [
        {"kind": "message", "role": "user", "transport_id": "codex-inj-1",
         "content": {"text": "Injected message one.", "truncated": False}},
        {"kind": "message", "role": "user", "transport_id": "codex-dup-1",
         "content": {"text": "Repeated injected text.", "truncated": False}},
        {"kind": "message", "role": "user", "transport_id": "codex-dup-2",
         "content": {"text": "Repeated injected text.", "truncated": False}},
        {"kind": "message", "role": "user",
         "content": {"text": "Injected message one.", "truncated": False}},
        {"kind": "message", "role": "user",
         "content": {"text": "Older Codex without client_id.", "truncated": False}},
    ]
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        stream = page.locator("[data-stream]")
        xmsg_lane = stream.locator("[data-lane='xmsg']")
        tx_lane = stream.locator("[data-lane='harness']")
        # Oracle 1 & 3: one xmsg row for injected + one harness row for native lookalike
        expect(xmsg_lane.get_by_text("Injected message one.", exact=True)).to_have_count(1)
        expect(tx_lane.get_by_text("Injected message one.", exact=True)).to_have_count(1)
        # Oracle 2: same text sent twice -> two xmsg rows, zero duplicate harness rows
        expect(xmsg_lane.get_by_text("Repeated injected text.", exact=True)).to_have_count(2)
        expect(tx_lane.get_by_text("Repeated injected text.", exact=True)).to_have_count(0)
        # Oracle 4: older Codex without client_id -> separate xmsg and harness rows
        expect(xmsg_lane.get_by_text("Older Codex without client_id.", exact=True)).to_have_count(1)
        expect(tx_lane.get_by_text("Older Codex without client_id.", exact=True)).to_have_count(1)
        # Transcript-only view still shows all native harness rows including injected ones
        click_session_option(page, page.get_by_role("button", name="Transcript", exact=True))
        expect(xmsg_lane).to_have_count(0)
        expect(tx_lane.get_by_text("Injected message one.", exact=True)).to_have_count(2)
        expect(tx_lane.get_by_text("Repeated injected text.", exact=True)).to_have_count(2)
    finally:
        context.close()
        for mid in mids:
            BODIES.pop(mid, None)


def cell_selected_session_history(run):
    selected = "quiet-retained-cross-origin"
    BODIES[selected] = "Synthetic old message from another recording node."
    actor = {"mine": False, "actor": {"key": "3" * 32, "name": "Robin"}}
    run.fx.send_attribution = True
    run.fx.batch = True
    run.fx.exact_reply_texts = {(selected, seq): f"Synthetic scoped reply {seq}" for seq in (1, 2)}
    run.fx.history_pages = {None: ([
        {"kind": "exchange", "node": BOX, "event": event(seq, NOW - seq, "message_recorded",
            BUILD, AUDIT, f"busy-{seq}", "not_recorded")}
        for seq in range(1, 201)
    ], "fleet-older")}
    run.fx.session_history_pages = {
        None: ([{"kind": "exchange", "node": BOX, "event": event(
            1001, NOW - 1001, "message_recorded", SENDER, LEAD, selected, "retained_at_capture"),
            "outgoing": actor}], None)
    }
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.locator(f"[data-item='msg:{selected}:']")).to_contain_text(BODIES[selected])
        reads = frames_of(run.fx, "history")
        assert len(reads) == 2 and not any("before" in frame for frame in reads), reads
        assert {json.dumps(frame["scope"], sort_keys=True) for frame in reads} == {
            json.dumps({"kind": "fleet"}, sort_keys=True),
            json.dumps({"kind": "session", "node": WS1, "endpoint": LEAD}, sort_keys=True),
        }, reads
        assert all(frame["limit"] == 200 for frame in reads), reads

        row = page.locator(f"[data-item='msg:{selected}:']")
        expect(row.get_by_text("Robin", exact=True)).to_be_visible()
        # On reload the fleet page supplies the same logical row without attribution.
        items, cursor = run.fx.history_pages[None]
        run.fx.history_pages[None] = ([*items[1:], {"kind": "exchange", "node": BOX, "event": event(
            1002, NOW - 1000, "message_recorded", SENDER, LEAD, selected, "not_recorded")}], cursor)
        scoped, cursor = run.fx.session_history_pages[None]
        replies = [{"kind": "exchange", "node": BOX, "event": event(
            1002 + seq, NOW - 999 + seq, "reply_recorded", LEAD, SENDER, selected,
            "retained_at_capture", reply_id=seq, thread_id=selected)} for seq in (1, 2)]
        run.fx.session_history_pages[None] = (scoped + replies, cursor)
        page.reload(wait_until="domcontentloaded")
        expect(row).to_have_count(1)
        expect(row.get_by_text("Robin", exact=True)).to_be_visible()
        expect(row).to_contain_text(BODIES[selected])
        for seq in (1, 2):
            reply = page.locator(f"[data-item='msg:{selected}:{seq}']")
            expect(reply).to_have_count(1)
            expect(reply).to_contain_text(f"Synthetic scoped reply {seq}")
    finally:
        BODIES.pop(selected, None)
        context.close()


def cell_selected_session_reconnect(run):
    def item(index):
        return {"kind": "exchange", "node": BOX, "event": event(
            index, NOW - 500 + index, "message_recorded", BUILD, LEAD,
            f"scoped-reconnect-{index}", "retained_at_capture")}

    for index in range(1, 43):
        BODIES[f"scoped-reconnect-{index}"] = f"Synthetic reconnect entry {index}"
    retained = [item(index) for index in range(1, 42)]
    run.fx.batch = True
    run.fx.history_pages = {None: ([], "unrelated-fleet-cursor")}
    run.fx.session_history_pages = {None: (retained, "scope-older"), "scope-older": ([], None)}
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        region = page.locator("[data-stream]")
        anchor = region.locator("[data-item='msg:scoped-reconnect-8:']")
        missed = region.locator("[data-item='msg:scoped-reconnect-42:']")
        click_session_option(page, page.get_by_role("button", name="Messages", exact=True))
        expect(anchor).to_be_attached()
        anchor.evaluate("""el => {
            const stream = el.closest('[data-stream]');
            stream.dispatchEvent(new WheelEvent('wheel', {deltaY: -1}));
            stream.scrollTop += el.getBoundingClientRect().top - stream.getBoundingClientRect().top - 2;
            stream.dispatchEvent(new Event('scroll'));
        }""")
        expect(anchor).to_be_in_viewport()
        expect(anchor).to_contain_text(BODIES["scoped-reconnect-8"])
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        assert region.evaluate("s => s.scrollHeight - s.scrollTop - s.clientHeight > 4"), "reader still at live edge"
        before = anchor.evaluate(measure)
        initial = len(frames_of(run.fx, "history"))
        run.fx.session_history_pages[None] = (retained + [item(42)], "refresh-tail")
        run.fx.hold_continuity_ready = True
        run.fx.conns[-1].shutdown(2)
        expect(anchor).to_be_attached()
        page.wait_for_function("() => !!document.querySelector('[data-send]')?.disabled")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=5)
        expect(anchor).to_contain_text(BODIES["scoped-reconnect-8"])
        expect(missed).to_have_count(0)
        assert abs(anchor.evaluate(measure) - before) <= 2
        assert len(frames_of(run.fx, "history")) == initial
        conn, ready = run.fx.held_continuity.pop()
        ws_send_text(conn, json.dumps(ready))
        expect(missed).to_have_count(1)
        assert abs(anchor.evaluate(measure) - before) <= 2, (before, anchor.evaluate(measure))
        expect(anchor).to_be_in_viewport()
        refreshes = frames_of(run.fx, "history")[initial:]
        assert len(refreshes) == 1, refreshes
        assert refreshes[0]["scope"] == {"kind": "session", "node": WS1, "endpoint": LEAD}
        assert "before" not in refreshes[0]
    finally:
        context.close()
        for index in range(1, 43):
            BODIES.pop(f"scoped-reconnect-{index}", None)


def cell_empty_session_history(run):
    matched = "hidden-session-message"
    BODIES[matched] = "Synthetic retained message after the busy fleet page."
    caps = run.fx.caps
    run.fx.caps = lambda: [cap for cap in caps() if cap not in ("executor", "commands")]
    def busy(start):
        return [{"kind": "exchange", "node": BOX, "event": event(
            seq, NOW - seq, "message_recorded", BUILD, AUDIT, f"busy-fleet-{seq}", "not_recorded")}
            for seq in range(start, start + 200)]
    try:
        for found in (True, False):
            selected = [{"kind": "exchange", "node": WS1, "event": event(
                801, NOW - 801, "message_recorded", LEAD, BUILD, matched, "retained_at_capture")}]
            run.fx.history_pages = {
                None: (busy(1), "older-1"),
                "older-1": (selected if found else busy(201), None if found else "older-2"),
                "older-2": (busy(401), "older-3"),
            }
            start = len(run.fx.frames)
            context, page = run.page(conv_hash(WS1, LEAD))
            try:
                click_session_option(page, page.locator("[data-source-tab='xmsg']"))
                more = page.get_by_role("button", name=re.compile(r"^Load (earlier|more)$"))
                expect(page.locator("[data-state='history-incomplete']")).to_be_visible()
                wait_quiet(page)
                assert [f.get("before") for f in run.fx.frames[start:] if f["type"] == "history"] == [None]
                more.evaluate("button => button.click()")
                if not found:
                    expect(page.locator("[data-state='history-incomplete']")).to_contain_text("No messages for this session")
                    more.evaluate("button => button.click()")
                if found:
                    expect(page.locator(f"[data-item='msg:{matched}:']")).to_contain_text(BODIES[matched])
                else:
                    with run.fx.cond:
                        assert run.fx.cond.wait_for(lambda: sum(f["type"] == "history"
                                                                for f in run.fx.frames[start:]) >= 3, timeout=5)
                    expect(page.locator("[data-state='history-incomplete']")).to_contain_text(
                        "No messages for this session in the pages loaded so far.")
                    expect(page.get_by_role("button", name=re.compile(r"^Load (earlier|more)$"))).to_be_enabled()
                assert not page.get_by_text("No xmsg messages with this session yet.", exact=False).count()
                archive_reads = [f for f in run.fx.frames[start:] if f["type"] == "harness_transcript"]
                assert len(archive_reads) == 1 and "cursor" not in archive_reads[0], archive_reads
                requests = [frame for frame in run.fx.frames[start:] if frame["type"] == "history"]
                assert [frame.get("before") for frame in requests] == (
                    [None, "older-1"] if found else [None, "older-1", "older-2"])
                assert all(frame["scope"] == {"kind": "fleet"} and frame["limit"] == 200 for frame in requests)
            finally:
                context.close()
        run.fx.caps = caps
        run.fx.history_pages = {None: ([*busy(1)[:-1], *selected], "older-1"), "older-1": ([], None)}
        start = len(run.fx.frames)
        run.fx.hold_latest_history = True
        context, page = run.page(conv_hash(WS1, LEAD))
        try:
            expect(page.locator("[data-state='loading']")).to_be_visible()
            with run.fx.cond:
                assert run.fx.cond.wait_for(
                    lambda: any(frame["type"] == "history" for frame in run.fx.frames[start:]), timeout=5)
            history_request = next(frame for frame in run.fx.frames[start:] if frame["type"] == "history")
            run.fx.hold_latest_history = False
            run.fx.reply(run.fx.conns[-1], history_request)
            expect(page.locator(f"[data-item='msg:{matched}:']")).to_contain_text(BODIES[matched])
            expect(page.locator("[data-state='history-incomplete']")).to_have_count(0)
            requests = [frame for frame in run.fx.frames[start:] if frame["type"] == "history"]
            assert [frame.get("before") for frame in requests] == [None], requests
            assert requests[0]["scope"] == {"kind": "fleet"} and requests[0]["limit"] == 200
        finally:
            run.fx.hold_latest_history = False
            context.close()
        run.fx.history_pages = {None: ([], None)}
        start = len(run.fx.frames)
        context, page = run.page(conv_hash(WS1, LEAD))
        try:
            expect(page.locator("[data-state='no-messages']")).to_contain_text("No xmsg messages with this session yet.")
            expect(page.locator("[data-state='history-incomplete']")).to_have_count(0)
            requests = [frame for frame in run.fx.frames[start:] if frame["type"] == "history"]
            assert len(requests) == 1 and "before" not in requests[0], requests
        finally:
            context.close()
    finally:
        run.fx.caps = caps
        BODIES.pop(matched, None)


def cell_anchored_history_window(run, scoped=False):
    """At capacity, continue paging to the start while the live tail advances."""
    def item(n):
        mid = f"window-{n}"
        BODIES[mid] = f"History entry {n}"
        return {"kind": "exchange", "node": WS1, "event": event(
            n, NOW - 3000 + n, "message_recorded", LEAD, BUILD, mid, "retained_at_capture")}
    pages = {
        None if last == 2600 else str(last): (
            [item(n) for n in range(last - 199, last + 1)],
            str(last - 200) if last > 200 else None,
        )
        for last in range(2600, 0, -200)
    }
    if scoped:
        run.fx.history_pages = {None: ([], None)}
        run.fx.session_history_pages = pages
    else:
        run.fx.history_pages = pages
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        click_session_option(page, page.get_by_role("button", name="Messages", exact=True))
        region = page.locator("[data-stream]")
        row = lambda n: region.locator(f"[data-item='msg:window-{n}:']")
        earlier = region.get_by_role("button", name=re.compile(r"^Load (earlier|more)$"))
        jump = page.get_by_role("button", name="Jump to latest")
        expect(row(2600)).to_be_attached()
        for last in range(2400, 0, -200):
            # Place a row near the older edge at the viewport top before requesting the prepend.
            anchor = row(last + 21)
            anchor.evaluate("""el => {
                const stream = el.closest('[data-stream]');
                stream.dispatchEvent(new WheelEvent('wheel', {deltaY: -1}));
                stream.scrollTop += el.getBoundingClientRect().top - stream.getBoundingClientRect().top;
            }""")
            expect(anchor).to_be_in_viewport()
            # The scroll can request this page before the manual affordance is used.
            region.evaluate("""stream => {
                const button = [...stream.querySelectorAll("button")].find(
                    candidate => /^(Load earlier|Load more)$/.test(candidate.textContent.trim()));
                if (button && !button.disabled) button.click();
            }""")
            expect(row(last - 199)).to_be_attached()
            requests = [frame for frame in frames_of(run.fx, "history") if frame.get("before") == str(last)]
            assert len(requests) == 1, (last, requests)
            assert requests[0]["scope"]["kind"] == ("session" if scoped else "fleet")
            expect(anchor).to_be_in_viewport()
            if last <= 600:
                run.fx.push(item(3000 - last // 200))
                expect(jump).to_be_visible()
                expect(row(3000 - last // 200)).to_have_count(0)
        expect(earlier).to_have_count(0)
        expect(row(1)).to_be_attached()
        expect(row(2000)).to_be_attached()
        expect(row(2001)).to_have_count(0)
        # Measure the actual first visible row once its neighbours have their final text height.
        page.wait_for_function("""() => {
            const stream = document.querySelector('[data-stream]');
            const bounds = stream.getBoundingClientRect();
            return [...stream.querySelectorAll('[data-pending]')].every(row => {
                const rect = row.getBoundingClientRect();
                return rect.bottom <= bounds.top || rect.top >= bounds.bottom;
            });
        }""", timeout=15000)
        key = region.evaluate("""el => {
            const top = el.getBoundingClientRect().top;
            return [...el.querySelectorAll('[data-item]:not([data-section])')]
                .find(row => row.getBoundingClientRect().bottom > top).dataset.item;
        }""")
        anchor = region.locator(f'[data-item="{key}"]')
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        before = anchor.evaluate(measure)
        run.fx.hold_latest_history = True
        requests = len(frames_of(run.fx, "history"))
        jump.click()
        expect(jump).to_be_disabled()
        expect(anchor).to_be_in_viewport()
        assert abs(anchor.evaluate(measure) - before) <= 2, (key, before, anchor.evaluate(measure))
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: len(frames_of(run.fx, "history")) > requests, timeout=5)
        held = frames_of(run.fx, "history")[-1]
        assert "before" not in held
        assert held["scope"]["kind"] == ("session" if scoped else "fleet")
        run.fx.send({"v": 1, "type": "error", "re": held["id"], "code": "unavailable", "fatal": False})
        retry = page.get_by_role("button", name="Retry jump to latest")
        expect(retry).to_be_enabled()
        expect(anchor).to_be_in_viewport()
        assert abs(anchor.evaluate(measure) - before) <= 2

        run.fx.hold_latest_history = False
        retry.click()
        expect(row(2600)).to_be_in_viewport()
        expect(row(1)).to_have_count(0)
        expect(retry).to_have_count(0)
    finally:
        context.close()
        for n in range(1, 3001):
            BODIES.pop(f"window-{n}", None)


def cell_control_recovery(run, mode):
    browser, origin, fx = run.browser, run.origin, run.fx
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
            page.goto(f"{origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
        expect(page.locator("[data-stream] [data-item]").first).to_be_attached()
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
        expect(page.locator("[data-stream] [data-item]").first).to_be_attached()
        assert len(fx.conns) == before + 1
        def fleet_subscriptions():
            return [frame for frame in fx.frames[frame_start:]
                    if frame["type"] == "subscribe" and frame["scope"]["kind"] == "fleet"]

        with fx.cond:
            assert fx.cond.wait_for(fleet_subscriptions, timeout=5)
        assert fleet_subscriptions()[0].get("cursor") == "fleet_c1", fleet_subscriptions()
    finally:
        context.close()


def cell_mobile_continuity(run, width=390, height=844):
    """An archive plus conversation stays anchored across network loss and lease rotation."""
    run.fx.harness_tail = True
    run.fx.send_attribution = True
    run.fx.history_before = "older"
    context = run.browser.new_context(viewport={"width": width, "height": height})
    page = context.new_page()
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    try:
        region = page.locator("[data-stream]")
        tx = region.locator("[data-lane='harness'][data-item]")
        xmsg = region.locator("[data-lane='xmsg'][data-item]")
        expect(tx).to_have_count(42)
        expect(xmsg.nth(12)).to_be_attached()
        anchor = region.locator('[data-harness-row="-20"]')
        region.dispatch_event("mousedown")
        anchor.evaluate("el => el.scrollIntoView({block:'start', behavior:'instant'})")
        expect(anchor).to_be_in_viewport()
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        before = anchor.evaluate(measure)
        assert abs(before) <= 2, f"fixture did not put the reading row at the top: {before}"
        positions = []
        page.evaluate("""() => {
            window.continuityLostRows = false;
            const check = () => {
                if (!document.querySelector('[data-harness-row="-20"]')) window.continuityLostRows = true;
            };
            new MutationObserver(check).observe(document.body, {childList:true, subtree:true});
        }""")
        for attempt, code in enumerate((1006, 4401, 4401), 2):
            with run.fx.cond:
                run.fx.hold_hello = True
                previous = run.fx.conns[-1]
            if code == 1006:
                previous.shutdown(2)
            else:
                ws_send_close(previous, code, "lease_expired")
            with run.fx.cond:
                assert run.fx.cond.wait_for(
                    lambda: len(run.fx.conns) >= attempt and run.fx.frames_by_conn[run.fx.conns[attempt - 1]],
                    timeout=8,
                ), f"no first frame on replacement {attempt} after {code}, connections={len(run.fx.conns)}"
                replacement = run.fx.conns[attempt - 1]
            expect(region.get_by_text("Reconnecting. Showing retained entries.")).to_be_attached()
            expect(page.locator("[data-send]")).to_be_disabled()
            positions.append((f"{code} #{attempt - 1} offline", anchor.evaluate(measure)))
            # The prior socket can still deliver queued subscriptions during the new handshake.
            with run.fx.cond:
                assert len(run.fx.conns) == attempt, f"unexpected reconnect during handshake {attempt}"
                pending = run.fx.frames_by_conn[replacement]
                kinds = [frame["type"] for frame in pending]
                assert kinds == ["hello"], f"replacement {attempt} before admission: {kinds}"
                run.fx.hold_hello = False
                run.fx.reply(replacement, pending[0])
            expect(page.locator("[data-send]")).to_be_enabled()
            expect(anchor).to_be_attached()
            expect(tx).to_have_count(42)
            assert not page.evaluate("window.continuityLostRows")
            positions.append((f"{code} #{attempt - 1} ready", anchor.evaluate(measure)))
        assert len(frames_of(run.fx, "harness_transcript")) == 1
        assert len(frames_of(run.fx, "history")) == 1
        region.get_by_role("button", name="Load earlier").evaluate("button => button.click()")
        expect(tx).to_have_count(43)
        keys = region.locator("[data-item]").evaluate_all("rows => rows.map(row => row.dataset.item)")
        assert len(keys) == len(set(keys))
        positions.append(("older page", anchor.evaluate(measure)))
        print(f"CONTINUITY_ANCHOR {width}x{height} initial={before:.3f} " +
              " ".join(f"{step}={value:.3f} (delta {value - before:+.3f})" for step, value in positions))
        cycle = anchor.evaluate("""async row => {
            const stream = row.closest("[data-stream]");
            const notices = stream.querySelector("[data-stream-notices]");
            const spacer = document.createElement("div");
            const measure = () => row.getBoundingClientRect().top - stream.getBoundingClientRect().top;
            const settle = () => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)));
            const start = measure();
            const offsets = [];
            let largestSpacer = 0;
            notices.append(spacer);
            for (let i = 0; i < 10; i++) {
                spacer.style.height = `${19 + i + (i % 4 + 1) / 8}px`;
                largestSpacer = Math.max(largestSpacer, spacer.getBoundingClientRect().height);
                await settle();
                offsets.push(measure());
                spacer.style.height = "0";
                await settle();
                offsets.push(measure());
            }
            spacer.remove();
            return {start, largestSpacer, offsets};
        }""")
        drift = max(abs(value - cycle["start"]) for value in cycle["offsets"])
        print(f"CONTINUITY_NOTICE_CYCLES {width}x{height} cycles=10 max_drift={drift:.3f}")
        assert cycle["largestSpacer"] > 20, cycle
        assert all(abs(value - before) <= 2 for _, value in positions), (before, positions)
        assert drift <= 1, cycle
    finally:
        context.close()


def cell_mobile_admission_refusal(run):
    run.fx.refuse_upgrade = True
    run.fx.probe_status = 503
    context = run.browser.new_context(viewport={"width": 390, "height": 844})
    page = context.new_page()
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    try:
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: run.fx.probe_count >= 1, timeout=5)
        expect(page.get_by_role("link", name="Sign in again")).to_have_count(0)
        run.fx.probe_status = 401
        expect(page.get_by_role("link", name="Sign in again")).to_be_visible(timeout=8000)
        expect(page.locator("[data-conversation]")).to_have_count(0)
    finally:
        context.close()


def cell_mobile_live_lane_continuity(run):
    run.fx.harness_live = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        stream = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        live_frame(run.fx, stream, epoch, [(1, "Before temporary stream loss")], 1, snapshot=True, node=BOX)
        text = page.get_by_text("Before temporary stream loss", exact=True)
        expect(text).to_be_visible()
        ws_send_close(run.fx.conns[-1], 1000, "idle")
        resumed = wait_live_open(run.fx, 2)
        assert resumed["query"]["checkpoint"] == {"incarnation":epoch, "offset":1}
        expect(text).to_have_count(1)
        ws_send_text(run.fx.conns[-1], json.dumps({"v":1, "type":"error", "re":resumed["id"],
            "code":"not_found_or_denied", "fatal":False}))
        again = wait_live_open(run.fx, 3)
        assert again["query"]["checkpoint"] == {"incarnation":epoch, "offset":1}
        expect(text).to_have_count(1)
        live_frame(run.fx, again, epoch, [(1, "Before temporary stream loss"), (2, "After inventory recovery")], 2, node=BOX)
        expect(page.get_by_text("After inventory recovery", exact=True)).to_be_visible()
        expect(text).to_have_count(1)
    finally:
        context.close()


def exercise_mobile_masked_scope(run, resume):
    """The authenticated mask is checked even if the signed-in actor and Send scope did not move."""
    run.fx.harness_tail = True
    mid = "m-mobile-retained"
    BODIES[mid] = "Still allowed after the other node was masked"
    run.fx.extra_history.append({"kind":"exchange","node":WS1,
        "event":event(977,NOW,"message_recorded",QUIET,LEAD,mid,"retained_at_capture")})
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        region = page.locator("[data-stream]")
        keep = region.locator(f"[data-item='msg:{mid}:']")
        body = region.locator(f"[data-item='msg:m-{PAIRS - 1}:']")
        reply = region.locator(f"[data-item='msg:m-{PAIRS - 1}:1']")
        for row, value in [(keep, BODIES[mid]), (body, send_text(PAIRS - 1)), (reply, reply_text(PAIRS - 1))]:
            row.evaluate("el => el.scrollIntoView({block:'center'})")
            expect(row).to_contain_text(value, timeout=8000)
        anchor = region.locator('[data-harness-row="-20"]')
        anchor.evaluate("""el => {
            const box = el.closest("[data-stream]");
            box.dispatchEvent(new WheelEvent("wheel", {deltaY: -100}));
            el.scrollIntoView({block:"start"});
            box.scrollTop += 2;
        }""")
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        before = anchor.evaluate(measure)
        expect(page.locator("[data-send]")).to_be_enabled()
        start = len(run.fx.frames)
        run.fx.masked_nodes = {BOX}
        run.fx.resume_fleet = resume
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        expect(body).to_have_count(0)
        expect(reply).to_have_count(0)
        expect(keep).to_contain_text(BODIES[mid])
        expect(page.locator("[data-send]")).to_be_disabled()
        assert abs(anchor.evaluate(measure) - before) <= 2, (before, anchor.evaluate(measure))
        for _ in range(60):
            if run.fx.held_continuity:
                break
            page.wait_for_timeout(50)
        assert len(run.fx.held_continuity) == 1
        if resume:
            run.fx.seq += 1
            ws_send_text(run.fx.conns[-1], json.dumps({"v":1,"type":"event","sub":"fleet","seq":run.fx.seq,
                "cursor":f"c{run.fx.seq}","at":NOW_MS + 1000,"replayed":True,
                "delta":{"kind":"exchange","node":WS1,
                    "event":event(990,NOW,"message_recorded",QUIET,LEAD,"m-resume-marker","not_recorded")}}))
            expect(region.locator("[data-item='msg:m-resume-marker:']")).to_be_attached()
            expect(page.locator("[data-send]")).to_be_disabled()
        outgoing = run.fx.frames[start:]
        assert not [f for f in outgoing if f["type"] in
                    {"message_body","text_batch","transcript","harness_transcript","prepare","commit","lookup"}], outgoing
        conn, ready = run.fx.held_continuity.pop()
        ws_send_text(conn, json.dumps(ready))
        expect(page.locator("[data-send]")).to_be_enabled()
        assert abs(anchor.evaluate(measure) - before) <= 2, (before, anchor.evaluate(measure))
    finally:
        BODIES.pop(mid, None)
        context.close()


def cell_mobile_mask_snapshot(run):
    exercise_mobile_masked_scope(run, False)


def cell_mobile_mask_resume(run):
    exercise_mobile_masked_scope(run, True)


def cell_mobile_masked_transcript(run):
    run.fx.harness_tail = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        expect(page.locator('[data-harness-row="-20"]')).to_be_attached()
        run.fx.masked_nodes = {WS1}
        run.fx.resume_fleet = True
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        expect(page.locator('[data-harness-row="-20"]')).to_have_count(0)
        expect(page.locator(f".mc-session[data-session='{conv_key(BOX, BUILD, 1)}']")).to_have_count(1)
        expect(page.locator("[data-send]")).to_have_count(0)
    finally:
        context.close()


def cell_mobile_unproven_outgoing(run):
    run.fx.send_mode = "hold"
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        original = "Synthetic pending send without a final witness"
        type_draft(page, original)
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "committing")
        retained = page.locator("[data-stream]").get_by_text(original, exact=True)
        expect(retained).to_have_count(1)
        previous = frames_of(run.fx, "prepare")[-1]["request_id"]
        run.fx.held = []
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        for _ in range(60):
            if run.fx.held_continuity:
                break
            page.wait_for_timeout(50)
        assert len(run.fx.held_continuity) == 1
        conn, ready = run.fx.held_continuity.pop()
        ws_send_text(conn, json.dumps({**ready, "read_scope": None}))
        expect(page.locator("[data-stream]")).not_to_contain_text(original)
        expect(page.locator("[data-draft]")).to_have_value(original)
        expect(page.locator("[data-send]")).to_be_disabled()
        run.fx.send_mode = "admit"
        # No protected state survives, but a distinct draft can still be submitted.
        type_draft(page, "Synthetic fresh authorized send")
        expect(page.locator("[data-send]")).to_be_enabled()
        page.locator("[data-send]").click()
        expect(send_state(page)).to_have_attribute("data-send-state", "sent")
        assert not [f for f in frames_of(run.fx, "lookup") if f["request_id"] == previous]
        assert len(frames_of(run.fx, "commit")) == 2
    finally:
        context.close()


def control_close_context(run):
    context = run.browser.new_context(viewport=run.viewport)
    context.add_init_script("""(() => {
        window.WebSocket = class extends WebSocket {
            constructor(...args) {
                super(...args);
                if (window.controlSocket) return;
                window.controlSocket = this;
                this.addEventListener("close", event => {
                    window.controlClose = [event.code, event.reason];
                });
            }
        };
    })()""")
    return context


def close_control_with_queued_read(page, reason):
    # Close on the connection's writer so a queued read cannot emit data after Close.
    page.evaluate("""reason => {
        const socket = window.controlSocket;
        socket.send(JSON.stringify({type: "fixture_close", auth_reason: reason}));
        socket.send(JSON.stringify({v: 1, type: "history", id: 999, scope: {kind: "fleet"}}));
    }""", reason)
    page.wait_for_function("() => window.controlClose !== undefined", timeout=5000)
    assert page.evaluate("window.controlClose") == [4401, reason]


def cell_mobile_nonlease_expiry(run):
    run.fx.harness_tail = True
    context = control_close_context(run)
    context, page = run.page(conv_hash(WS1, LEAD), context=context)
    try:
        expect(page.locator('[data-harness-row="-20"]')).to_be_attached()
        close_control_with_queued_read(page, "invalid credentials")
        expect(page.locator('[data-harness-row="-20"]')).to_have_count(0)
        expect(page.get_by_role("link", name="Sign in again")).to_be_visible()
        assert len(frames_of(run.fx, "hello")) == 1
    finally:
        context.close()


def cell_mobile_scope_narrows(run):
    run.fx.harness_tail = True
    run.fx.send_attribution = True
    keep_mid, drop_mid = "m-scope-keep", "m-scope-drop"
    BODIES[keep_mid], BODIES[drop_mid] = "Still authorized", "Newly outside scope"
    run.fx.extra_history = [
        {"kind":"exchange","node":WS1,"event":event(971,NOW,"message_recorded",QUIET,LEAD,keep_mid,"retained_at_capture")},
        {"kind":"exchange","node":BOX,"event":event(972,NOW,"message_recorded",BUILD,LEAD,drop_mid,"retained_at_capture")},
    ]
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        region = page.locator("[data-stream]")
        keep = region.locator(f"[data-item='msg:{keep_mid}:']")
        drop = region.locator(f"[data-item='msg:{drop_mid}:']")
        expect(keep).to_be_attached()
        keep.evaluate("el => el.scrollIntoView({block:'center'})")
        expect(keep).to_contain_text(BODIES[keep_mid], timeout=8000)
        drop.evaluate("el => el.scrollIntoView({block:'center'})")
        expect(drop).to_contain_text(BODIES[drop_mid], timeout=8000)
        run.fx.visible_nodes = {WS1}
        run.fx.send_scope = "2" * 32
        run.fx.read_scope = {kind: [{"kind": "node", "node": WS1}] for kind in ("observe", "body", "reply")}
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        expect(drop).to_have_count(0)
        expect(keep).to_contain_text(BODIES[keep_mid])
        expect(region.locator("[data-lane='harness']")).to_have_count(42)
        assert len([f for f in frames_of(run.fx, "message_body") if f["message_id"] == keep_mid]) == 1
    finally:
        BODIES.pop(keep_mid, None)
        BODIES.pop(drop_mid, None)
        context.close()


def cell_merged_pages(run):
    """One older action sends both independent cursors, preserving the current row's screen position."""
    run.fx.harness_live = True
    run.fx.harness_live_claude = True
    run.fx.harness_live_timestamps = True
    run.fx.harness_live_history = True
    run.fx.harness_tail = True
    run.fx.history_before = "older"
    run.fx.earlier_transcript_timestamp = iso_at(NOW - 2500)
    context, page = open_lead(run)
    try:
        request = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        entries = [(i, f"Timeline anchor row {i}. " + "Long displayable text. " * 18) for i in range(20, 36)]
        live_frame(run.fx, request, epoch, entries, 35, snapshot=True, node=WS1,
                   times={i: iso_at(NOW + i) for i in range(20, 36)})
        region = page.locator("[data-stream]")
        anchor = region.locator(f'[data-item="tx:{epoch}:20"]')
        expect(anchor).to_be_attached()
        anchor.evaluate("el => el.scrollIntoView({block:'start'})")
        before = anchor.evaluate("el => el.getBoundingClientRect().top")
        # Invoke the older control without Playwright scrolling it into view first.
        region.get_by_role("button", name="Load earlier", exact=True).evaluate("button => button.click()")
        expect(region.get_by_text("Before the live snapshot")).to_have_count(1)
        assert frames_of(run.fx, "history")[-1]["before"] == "older"
        assert frames_of(run.fx, "harness_transcript")[-1]["live_before"] == {"incarnation": epoch, "offset": 20}
        assert abs(anchor.evaluate("el => el.getBoundingClientRect().top") - before) <= 2
    finally:
        context.close()

def _open_phone(run, width, height):
    run.fx.attest = True
    context = run.browser.new_context(viewport={"width": width, "height": height}, has_touch=True)
    page = context.new_page()
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    expect(page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")).to_be_visible(timeout=8000)
    page.wait_for_function("() => document.querySelector('[data-requests]')", timeout=8000)
    page.wait_for_timeout(300)
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval())
    expect(card(page, "decide")).to_be_visible(timeout=8000)
    return context, page


def _assert_no_horizontal_scroll(page):
    dims = page.evaluate("() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth })")
    assert dims["sw"] <= dims["cw"], f"horizontal scroll detected: {dims}"


def cell_phone_portrait(run):
    """Portrait 390x844: drawer collapses, tabs/Approve/Deny/Send fit with 44px targets and keyboard stays visible."""
    context, page = _open_phone(run, 390, 844)
    try:
        _assert_no_horizontal_scroll(page)
        expect(page.locator("nav.mc-picker")).not_to_be_visible()
        toggle = page.locator("[data-drawer-toggle]")
        expect(toggle).to_be_visible()
        toggle.click()
        expect(page.locator("nav.mc-picker")).to_be_visible()
        _assert_no_horizontal_scroll(page)
        toggle.click()
        expect(page.locator("nav.mc-picker")).not_to_be_visible()

        # Source buttons fit and switch without horizontal scroll.
        click_session_option(page, page.get_by_role("button", name="Transcript", exact=True))
        expect(page.locator("[data-transcript-label]")).to_be_visible(timeout=8000)
        _assert_no_horizontal_scroll(page)
        click_session_option(page, page.get_by_role("button", name="All", exact=True))

        open_review(page)
        expect(page.locator("[data-decide='approve']")).to_be_in_viewport(ratio=0.98)
        # The menu and review buttons meet the touch target without taking fixed space.
        for sel in ("[data-decide='approve']", "[data-decide='deny']", "[data-send]", "[data-session-disclosure=actions] > summary"):
            box = page.locator(sel).first.bounding_box()
            assert box and box["height"] >= 44 and box["x"] + box["width"] <= 391 and box["y"] + box["height"] <= 845, (sel, box)

        # Simulated on-screen keyboard: viewport height shrinks, input & Send stay visible without horizontal scroll.
        page.set_viewport_size({"width": 390, "height": 420})
        draft = page.locator("[data-draft]")
        draft.focus()
        page.wait_for_timeout(150)
        _assert_no_horizontal_scroll(page)
        dbox = draft.bounding_box()
        sbox = page.locator("[data-send]").bounding_box()
        assert dbox and dbox["y"] >= 0 and dbox["y"] + dbox["height"] <= 421, dbox
        assert sbox and sbox["y"] >= 0 and sbox["y"] + sbox["height"] <= 421, sbox
    finally:
        context.close()


def cell_phone_landscape(run):
    """Landscape 844x390: drawer collapses, composer & Approve/Deny stay reachable with no horizontal scroll."""
    context, page = _open_phone(run, 844, 390)
    try:
        _assert_no_horizontal_scroll(page)
        expect(page.locator("nav.mc-picker")).not_to_be_visible()
        expect(page.locator("[data-drawer-toggle]")).to_be_visible()
        expect(page.get_by_role("button", name="Transcript", exact=True)).to_be_visible()
        open_review(page)
        expect(page.locator("[data-decide='approve']")).to_be_in_viewport(ratio=0.98)
        for sel in ("[data-decide='approve']", "[data-decide='deny']", "[data-draft]", "[data-send]"):
            box = page.locator(sel).bounding_box()
            assert box and box["y"] >= 0 and box["y"] + box["height"] <= 391, (sel, box)
        for sel in ("[data-decide='approve']", "[data-decide='deny']", "[data-send]"):
            box = page.locator(sel).bounding_box()
            assert box and box["height"] >= 44, (sel, box)
    finally:
        context.close()


def cell_perf_150_sessions(run):
    """150-session, 4-host fixture: measure first roster paint, session open, and 50-delta burst."""
    GPU = "alice.gpuhost"
    orig_nodes = run.fx.nodes
    extra_eps = []
    def nodes_150():
        base = orig_nodes()
        # Distribute 150 total endpoints across 4 hosts (38, 38, 37, 37), keeping LEAD on WS1.
        hosts = [WS1, BOX, LAP, GPU]
        counts = [38, 38, 37, 37]
        by_node = {n["node"]: n for n in base}
        by_node[GPU] = {
            "node": GPU, "status": "healthy", "delivery": "live", "last_source_at": NOW_MS - 2000,
            "history_hidden": False, "activity_authority": "complete", "endpoints_truncated": False,
            "exchanges": [], "source_gaps": [], "endpoints": [],
        }
        extra_eps.clear()
        idx = 0
        for host, target in zip(hosts, counts):
            node = by_node[host]
            while len(node["endpoints"]) < target:
                idx += 1
                eid = f"00000000-0000-4000-8000-{idx:012x}@{host}"
                is_inactive = (idx % 5 == 0)  # 30 inactive, 120 active
                st = act("idle", NOW - (7200 if is_inactive else 30), 1)
                ep = endpoint(eid, host, "claude" if idx % 2 == 0 else "codex", f"worker-{idx:03d}", st)
                if is_inactive:
                    ep["descriptor"]["state"] = "released"
                node["endpoints"].append(ep)
                if not is_inactive and len(extra_eps) < 50:
                    extra_eps.append((host, ep))
        return [by_node[h] for h in hosts]

    run.fx.exec[GPU] = exec_view(GPU, [])
    run.fx.nodes = nodes_150
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        t0 = time.monotonic()
        page.goto(f"{run.origin}/next/", wait_until="domcontentloaded")
        expect(page.locator(".mc-session").first).to_be_visible(timeout=15000)
        t_roster_ms = (time.monotonic() - t0) * 1000.0

        t1 = time.monotonic()
        page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']").click()
        expect(page.locator(".mc-text").filter(has_text=reply_text(PAIRS - 1))).to_be_visible(timeout=15000)
        t_open_ms = (time.monotonic() - t1) * 1000.0

        r0 = int(page.locator("[data-mc-next]").get_attribute("data-renders") or "0")
        t2 = time.monotonic()
        for i, (host, ep) in enumerate(extra_eps):
            label = "worker-burst-final" if i == len(extra_eps) - 1 else f"worker-burst-{i:02d}"
            ep_delta = {**ep, "descriptor": {**ep["descriptor"], "label": label}}
            run.fx.push({"kind": "endpoint_upserted", "node": host, **ep_delta})
        expect(page.locator("[data-active-sessions]")).to_contain_text("worker-burst-final", timeout=5000)
        page.wait_for_timeout(150)
        t_burst_ms = (time.monotonic() - t2) * 1000.0
        r1 = int(page.locator("[data-mc-next]").get_attribute("data-renders") or "0")
        burst_renders = r1 - r0
        active_dom = page.locator("[data-active-sessions] .mc-session").count()
        host_options = page.locator("[data-host-select] option").count()
        js_bytes = next(p.stat().st_size for p in (REPO / "assets/mc-next").glob("mc-next.*.js"))
        css_bytes = next(p.stat().st_size for p in (REPO / "assets/mc-next").iterdir() if p.name.endswith(".css"))
        print(
            f"PERF_150 js_bytes={js_bytes} css_bytes={css_bytes} roster_ms={t_roster_ms:.1f} "
            f"open_ms={t_open_ms:.1f} burst50_ms={t_burst_ms:.1f} burst50_renders={burst_renders} "
            f"active_dom={active_dom} hosts={host_options - 1}",
            flush=True,
        )
        # Next Requests, older-page reconnect recovery, and no_listener/unsupported attention share this bundle.
        assert js_bytes <= 212 * 1024, f"JS bundle too large: {js_bytes}"
        assert css_bytes <= 21 * 1024, f"CSS bundle too large: {css_bytes}"
        assert host_options == 5, f"expected All hosts + 4 hosts, got {host_options}"
        assert active_dom >= 90, active_dom
        assert 1 <= burst_renders <= 10, f"expected coalesced renders in [1, 10] for 50 deltas, got {burst_renders}"
    finally:
        run.fx.nodes = orig_nodes
        context.close()


def catch_up_fixture(fx, count, history_rows=0):
    """A known source order, with one dated xmsg reply between two tool runs."""
    split = {0: 0, 6: 4, 30: 18}[count]
    fx.send_attribution = True
    recorded = NOW + 10
    def message(role, text, at):
        return {"kind": "message", "role": role, "content": {"text": text, "truncated": False},
                "timestamp": iso_at(at)}
    events = [message("assistant", f"Earlier fixture entry {i}", recorded - 1200 + i)
              for i in range(history_rows)]
    for n in range(count):
        at = recorded + n + 2 + (n >= split)
        if n % 2:
            events.append({"kind": "tool_result", "output": {"text": f"Result {n}", "truncated": False},
                           "timestamp": iso_at(at)})
        else:
            events.append({"kind": "tool_call", "name": "Bash", "arguments": {"text": f"Call {n}", "truncated": False},
                           "timestamp": iso_at(at)})
    events.append(message("assistant", "The candidate is ready for review.", recorded + count + 5))
    fx.transcript_events = events
    owner, reply = "catch-up-owner", "catch-up-reply"
    BODIES[owner] = "Hold the release until I review the candidate."
    BODIES[reply] = "The fixture passed on the candidate."
    fx.extra_history = [
        {"kind": "exchange", "node": WS1,
         "event": event(501, recorded, "message_recorded", SENDER, LEAD, owner, "retained_at_capture"),
         "outgoing": {"mine": False, "actor": {"key": "a" * 32, "name": "Morgan"}}},
        {"kind": "exchange", "node": BOX,
         "event": event(502, recorded + split + 2, "message_recorded", BUILD, LEAD, reply, "retained_at_capture")},
    ]
    return owner, reply


def cell_catch_up_order(run):
    for count, groups in ((0, []), (6, [4, 2]), (30, [18, 12])):
        run.fx.reset()
        owner, reply = catch_up_fixture(run.fx, count)
        context, page = run.page(conv_hash(WS1, LEAD))
        try:
            stream = page.locator("[data-stream]")
            decision = stream.get_by_text("The candidate is ready for review.", exact=True)
            expect(decision).to_be_in_viewport()
            expect(stream.get_by_text("Morgan", exact=True)).to_be_in_viewport()
            expect(stream.get_by_text("The fixture passed on the candidate.", exact=True)).to_be_in_viewport()
            summaries = stream.locator("[data-tool-block] > details > summary")
            expect(summaries).to_have_count(len(groups))
            if groups:
                expect(summaries.first).to_have_text(f"{groups[0] // 2} tool calls · Bash")
                first = stream.locator("[data-tool-block]").first
                summaries.first.click()
                assert first.locator("ol > li").count() == groups[0]
                assert first.locator("ol > li").evaluate_all(
                    "rows => rows.map(row => row.dataset.txKind)") == ["txToolCall", "txToolResult"] * (groups[0] // 2)
                assert stream.locator("[data-tool-block]").evaluate_all(
                    """rows => rows[0].nextElementSibling.textContent.includes('The fixture passed') &&
                    rows[0].nextElementSibling.nextElementSibling === rows[1]""")
                click_session_option(page, page.get_by_role("button", name="Show individual tool calls", exact=True))
                expect(summaries).to_have_count(0)
                expect(stream.locator("[data-tx-kind='txToolCall']")).to_have_count(count // 2)
        finally:
            context.close()
            BODIES.pop(owner, None)
            BODIES.pop(reply, None)


def cell_catch_up_request(run):
    run.fx.attest = True
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, push=False, binding=bound(LEAD))
    context, page = open_lead(run)
    try:
        expect(page.locator("[data-requests-pane]")).to_have_count(0)
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), binding=bound(LEAD))
        request = card(page, "decide")
        expect(request.get_by_text("Needs your decision:", exact=True)).to_be_in_viewport()
        expect(request.locator("[data-action]")).not_to_have_text("No action summary reported.")
        expect(request.locator("[data-decide='approve']")).not_to_be_visible()
        open_review(page)
        expect(request.get_by_role("button", name="Approve")).to_be_visible()
        assert not frames_of(run.fx, "prepare"), "Review sent a command"
    finally:
        context.close()


def cell_catch_up_request_backscrolled(run):
    run.fx.attest = True
    owner, reply = catch_up_fixture(run.fx, 30, history_rows=30)
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, push=False, binding=bound(LEAD))
    context = run.browser.new_context(viewport={"width":390,"height":844}, has_touch=True)
    context, page = run.page(conv_hash(WS1, LEAD), context=context)
    try:
        expect(page.locator("nav.mc-picker")).not_to_be_visible()
        anchor = page.get_by_text("Earlier fixture entry 12", exact=True)
        expect(anchor).to_be_attached()
        anchor.evaluate("""row => {
            const box = row.closest('[data-stream]');
            box.dispatchEvent(new WheelEvent('wheel', {deltaY:-100}));
            box.scrollTop += row.getBoundingClientRect().top-box.getBoundingClientRect().top;
            box.dispatchEvent(new Event("scroll"));
        }""")
        expect(anchor).to_be_in_viewport()
        wait_quiet(page)
        position = "el => el.getBoundingClientRect().top"
        top = anchor.evaluate(position)
        shortcut = page.get_by_role("button", name="Review request", exact=True)
        expect(shortcut).to_have_count(0)

        page.clock.install()
        run.fx.set_approval(WS1, "lead-session", 1, LEAD,
                            approval(ref="short-request", expires=NOW + 10), binding=bound(LEAD))
        expect(shortcut).to_be_in_viewport()
        assert abs(anchor.evaluate(position) - top) <= 2
        expect(page.get_by_role("button", name="Jump to live", exact=True)).to_be_visible()
        page.clock.fast_forward(12000)
        expect(shortcut).to_have_count(0)
        assert abs(anchor.evaluate(position) - top) <= 2

        run.fx.set_approval(WS1, "lead-session", 1, LEAD,
                            approval(ref="resolved-request"), binding=bound(LEAD))
        expect(shortcut).to_be_in_viewport()
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, binding=bound(LEAD))
        expect(shortcut).to_have_count(0)
        assert abs(anchor.evaluate(position) - top) <= 2

        run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), binding=bound(LEAD))
        expect(shortcut).to_be_in_viewport()
        assert abs(anchor.evaluate(position) - top) <= 2
        shortcut.click()
        request = card(page, "decide")
        expect(request.get_by_role("button", name="Approve request", exact=True)).to_be_in_viewport()
        expect(request.locator(".mc-req-review > summary")).to_be_focused()
        expect(shortcut).to_have_count(0)
        assert not frames_of(run.fx, "prepare"), "revealing the card sent a command"
        run.fx.set_approval(WS1, "lead-session", 1, LEAD, None, binding=bound(LEAD))
        expect(request).to_have_count(0)
        expect(shortcut).to_have_count(0)
    finally:
        context.close()
        for mid in (owner, reply):
            BODIES.pop(mid, None)


def cell_catch_up_header(run):
    sizes = ((1536,1152,True,None),(1032,1376,True,None),(1440,900,False,None),
             (390,844,True,None),(1440,900,False,540))
    for width, height, touch, pane in sizes:
        context = run.browser.new_context(viewport={"width":width,"height":height}, has_touch=touch)
        context, page = open_lead(run, context=context)
        try:
            if pane:
                page.locator(".mc-conv").evaluate("(el, px) => { el.style.maxWidth = px + 'px'; }", pane)
            bars = page.locator(".mc-session-row").evaluate_all("nodes => nodes.map(n => n.offsetHeight)")
            assert len(bars) == 2 and max(bars) <= (44 if touch else 36) + 2, (width, bars)
            assert page.locator("[data-stream]").evaluate("el => el.clientHeight") >= height * .7
            _assert_no_horizontal_scroll(page)

            filters = page.locator(".mc-filters-toggle")
            compact = width == 390 or pane is not None
            assert filters.is_visible() == compact, (width, pane)
            if compact:
                expect(filters).to_have_text("Filters")
                filters.focus()
                page.keyboard.press("Enter")
            group = page.get_by_role("group", name="Visible sources")
            expect(group.get_by_role("button", name="All", exact=True)).to_have_attribute("aria-pressed", "true")
            group.get_by_role("button", name="Transcript", exact=True).click()
            if compact:
                expect(filters).to_have_attribute("aria-expanded", "false")
                expect(filters).to_have_text("Filters (1)")
                expect(filters).to_be_focused()
                filters.click()
            else:
                expect(page.locator(".mc-context-filter")).to_have_text("Assistant")

            tool = page.get_by_role("button", name="Show individual tool calls")
            expect(tool).to_be_in_viewport()
            tool.focus()
            page.keyboard.press("Space")
            expect(tool).to_have_attribute("aria-pressed", "true")
            if compact:
                page.keyboard.press("Escape")
                expect(filters).to_be_focused()
                expect(filters).to_have_attribute("aria-expanded", "false")

            details = open_session_details(page)
            expect(details).to_have_attribute("aria-expanded", "true")
            page.wait_for_function("""async () => {
                const selectors = ["[data-generation]", "[data-coverage]"];
                const measure = selector => {
                    const item = document.querySelector("#mc-session-details " + selector);
                    if (!item || getComputedStyle(item).visibility !== "visible") return null;
                    const {x, y, width, height} = item.getBoundingClientRect();
                    return width > 0 && height > 0 ? [x, y, width, height].join(",") : null;
                };
                const before = selectors.map(measure);
                await new Promise(requestAnimationFrame);
                return before.every((box, index) => box !== null && box === measure(selectors[index]));
            }""", timeout=5000)
            page.locator(".mc-prefs summary").click()
            page.get_by_role("button", name="Tool calls", exact=True).focus()
            page.keyboard.press("Escape")
            expect(details).to_be_focused()
            expect(details).to_have_attribute("aria-expanded", "false")
        finally:
            context.close()
            run.fx.reset()


def cell_backfill_not_live(run):
    mid = "older-unseen"
    run.fx.history_before = "before-same-generation"
    run.fx.earlier_history = [{"kind": "exchange", "node": WS1, "event":
        event(710, NOW - 7200, "message_recorded", LEAD, BUILD, mid, "not_recorded")}]
    BODIES[mid] = "Earlier, previously unseen"
    context, page = open_lead(run)
    try:
        open_session_details(page)
        page.locator("[data-coverage] summary").click()
        stream = page.locator("[data-stream]")
        anchor = stream.locator('[data-item="msg:m-7:"]')
        anchor.evaluate("el => el.scrollIntoView({block:'center'})")
        jump = page.get_by_role("button", name=re.compile("^Jump to live"))
        expect(jump).to_have_text("Jump to live")
        wait_quiet(page)
        y = anchor.bounding_box()["y"]
        page.get_by_role("button", name="Load older history").click()
        expect(stream.locator('[data-item="msg:older-unseen:"]')).to_be_attached()
        wait_quiet(page)
        assert abs(anchor.bounding_box()["y"] - y) <= 2
        expect(jump).to_have_text("Jump to live")
        run.fx.append_message("after-backfill", "One new live message")
        expect(jump).to_have_text("Jump to live · 1 new")
        assert abs(anchor.bounding_box()["y"] - y) <= 2
    finally:
        context.close()
        BODIES.pop(mid, None)
        BODIES.pop("after-backfill", None)


def cell_catch_up_anchor(run):
    owner, reply = catch_up_fixture(run.fx, 30, history_rows=28)
    context = run.browser.new_context(viewport={"width":390,"height":844}, has_touch=True)
    context, page = run.page(conv_hash(WS1, LEAD), context=context)
    try:
        stream = page.locator("[data-stream]")
        summary = stream.locator("[data-tool-block] > details > summary").first
        expect(summary).to_be_attached()
        summary.evaluate("el => el.click()")
        summary.evaluate("""el => {
            const box = el.closest('[data-stream]');
            box.dispatchEvent(new WheelEvent('wheel', {deltaY:-100}));
            box.scrollTop += el.getBoundingClientRect().top-box.getBoundingClientRect().top-24;
            box.dispatchEvent(new Event('scroll'));
        }""")
        measure = "el => el.getBoundingClientRect().top-el.closest('[data-stream]').getBoundingClientRect().top"
        wait_quiet(page)
        anchor_key = stream.evaluate("""el => {
            const top = el.getBoundingClientRect().top;
            return [...el.querySelectorAll('[data-item]:not([data-section])')]
              .find(row => row.getBoundingClientRect().bottom > top)?.dataset.item;
        }""")
        anchor = stream.locator(f'[data-item="{anchor_key}"]')
        top = anchor.evaluate(measure)
        run.fx.rev = 100
        run.fx.append_message("catch-up-late", "The new check is green.")
        jump = page.get_by_role("button", name=re.compile("^Jump to live"))
        expect(jump).to_be_visible()
        assert abs(anchor.evaluate(measure) - top) <= 2, (anchor_key, top, anchor.evaluate(measure))
        draft = page.locator("[data-draft]")
        draft.fill("Keep the draft during review.")
        page.set_viewport_size({"width":390,"height":540})
        expect(draft).to_be_in_viewport()
        page.set_viewport_size({"width":390,"height":844})
        expect(draft).to_have_value("Keep the draft during review.")
        assert abs(anchor.evaluate(measure) - top) <= 2, (anchor_key, top, anchor.evaluate(measure))
        jump.click()
        expect(stream.get_by_text("The new check is green.", exact=True)).to_be_in_viewport()
    finally:
        context.close()
        for mid in (owner, reply, "catch-up-late"):
            BODIES.pop(mid, None)


def cell_older_page_reconnect_reissue(run):
    """In-flight older xmsg/session history and archive transcript pages reissue after same-scope continuity_ready."""
    run.fx.harness_tail = True
    older_item = {"kind": "exchange", "node": WS1, "event": event(1, NOW - 1200, "message_recorded", LEAD, QUIET, "m-next-older", "not_recorded", thread_id="t-old", outcome="delivered")}
    run.fx.history_pages = {
        None: (history(), "older"),
        "older": (history() + [older_item], "older-2"),
        "older-2": (history() + [older_item], None),
    }
    context = run.browser.new_context(viewport={"width": 390, "height": 844})
    page = context.new_page()
    page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
    try:
        region = page.locator("[data-stream]")
        tx = region.locator("[data-lane='harness'][data-item]")
        expect(tx).to_have_count(42)
        anchor = region.locator('[data-harness-row="-20"]')
        anchor.evaluate("el => el.scrollIntoView({block:'start'})")
        page.wait_for_function("() => Object.keys(localStorage).some(k => k.startsWith('mc.next.pos:') && JSON.parse(localStorage[k]).anchor)")
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        before_pos = anchor.evaluate(measure)

        # 1. Hold both an older archive transcript page AND an older xmsg history page across 4401.
        run.fx.hold_earlier_transcript = True
        run.fx.hold_older_history = True
        region.get_by_role("button", name="Load earlier").evaluate("button => button.click()")
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "harness_transcript" and f.get("cursor") == "a" * 32 for f in run.fx.frames)
                and any(f.get("type") == "history" and f.get("before") == "older" for f in run.fx.frames),
                timeout=5,
            )

        reconn_start = len(run.fx.frames)
        run.fx.hold_earlier_transcript = False
        run.fx.hold_older_history = False
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)

        # No paging allowed before continuity_ready confirms final read_scope.
        assert not any(
            f.get("type") == "harness_transcript" and f.get("cursor") == "a" * 32
            for f in run.fx.frames[reconn_start:]
        ), f"archive cursor reissued before continuity_ready: {run.fx.frames[reconn_start:]}"
        assert not any(
            f.get("type") == "history" and f.get("before") == "older"
            for f in run.fx.frames[reconn_start:]
        ), f"history cursor reissued before continuity_ready: {run.fx.frames[reconn_start:]}"

        conn, ready = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        ws_send_text(conn, json.dumps(ready))
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "harness_transcript" and f.get("cursor") == "a" * 32 for f in run.fx.frames[reconn_start:])
                and any(f.get("type") == "history" and f.get("before") == "older" for f in run.fx.frames[reconn_start:]),
                timeout=5,
            )
        expect(tx).to_have_count(43)
        expect(region.locator("[data-item='msg:m-next-older:']")).to_have_count(1)
        assert abs(anchor.evaluate(measure) - before_pos) <= 2

        # 2. Scope loss (read_scope: None) while a fresh older read is actually in flight never reissues it.
        run.fx.hold_older_history = True
        region.get_by_role("button", name="Load earlier").evaluate("button => button.click()")
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "history" and f.get("before") == "older-2" for f in run.fx.frames),
                timeout=5,
            )
        loss_start = len(run.fx.frames)
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)
        conn_l, ready_l = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        run.fx.hold_older_history = False
        ws_send_text(conn_l, json.dumps({**ready_l, "read_scope": None}))
        page.wait_for_timeout(300)
        assert not any(
            f.get("type") == "history" and f.get("before") == "older-2"
            for f in run.fx.frames[loss_start:]
        ), f"stale older-2 cursor replayed after read_scope loss: {run.fx.frames[loss_start:]}"
    finally:
        context.close()


def cell_older_page_session_legacy_reconnect(run):
    """Session-scoped older-page reissue, missing/removed node guard, and legacy (!read_continuity) no-replay."""
    run.fx.harness_tail = True
    base = [item for item in history() if item["node"] == WS1]
    older_1 = {"kind": "exchange", "node": WS1, "event": event(1, NOW - 1200, "message_recorded", LEAD, QUIET, "m-sess-older-1", "not_recorded", thread_id="t-s1", outcome="delivered")}
    older_2 = {"kind": "exchange", "node": WS1, "event": event(1, NOW - 1300, "message_recorded", LEAD, QUIET, "m-sess-older-2", "not_recorded", thread_id="t-s2", outcome="delivered")}
    run.fx.session_history_pages = {
        None: (base, "sess-older-1"),
        "sess-older-1": (base + [older_1], "sess-older-2"),
        "sess-older-2": (base + [older_1, older_2], None),
    }
    context = run.browser.new_context(viewport={"width": 390, "height": 844})
    BODIES["m-sess-older-1"] = "Earlier session message"
    page = context.new_page()
    try:
        page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
        region = page.locator("[data-stream]")
        expect(region.locator("[data-item='msg:m-0:']")).to_have_count(1)

        # 1. Session-scoped history positive same-scope reissue.
        load_earlier = region.get_by_role("button", name="Load earlier")
        expect(load_earlier).to_be_enabled()
        transcript = region.locator("[data-harness-row]")
        expect(transcript).to_have_count(42)
        run.fx.hold_earlier_transcript = True
        run.fx.hold_older_history = True
        load_earlier.evaluate("button => button.click()")
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "history" and f.get("scope", {}).get("kind") == "session" and f.get("before") == "sess-older-1" for f in run.fx.frames)
                and any(f.get("type") == "harness_transcript" and f.get("cursor") for f in run.fx.frames),
                timeout=5,
            )
        reconn_start = len(run.fx.frames)
        run.fx.hold_older_history = False
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)
        assert not any(
            f.get("type") == "history" and f.get("before") == "sess-older-1"
            for f in run.fx.frames[reconn_start:]
        ), f"session history cursor reissued before continuity_ready: {run.fx.frames[reconn_start:]}"
        conn, ready = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        def release_page(cursor):
            with run.fx.cond:
                assert run.fx.cond.wait_for(lambda: cursor in run.fx.deferred_session_pages, timeout=5)
                channel, reply = run.fx.deferred_session_pages.pop(cursor)
            ws_send_text(channel, json.dumps(reply))

        run.fx.defer_session_pages = True
        ws_send_text(conn, json.dumps(ready))
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: "sess-older-1" in run.fx.deferred_session_pages, timeout=5)
        expect(load_earlier).to_be_disabled()
        page.evaluate("""() => {
            const observer = new MutationObserver(() => {
                const stream = document.querySelector("[data-stream]");
                if (!stream?.querySelector("[data-item='msg:m-sess-older-1:']")) return;
                const button = [...stream.querySelectorAll("button")].find(b => b.textContent.trim() === "Load earlier");
                if (!button || button.disabled) return;
                observer.disconnect();
                window.earlierClicked = true;
                button.click();
            });
            observer.observe(document.body, { childList: true, attributes: true, subtree: true });
        }""")
        # Deliver page one after the subscriptions and their pending render effects.
        wait_quiet(page, 500)
        release_page("sess-older-1")
        anchor = region.locator("[data-item='msg:m-sess-older-1:']")
        expect(anchor).to_have_count(1)
        expect(region.get_by_role("button", name="Loading history…")).to_be_disabled()
        assert not page.evaluate("window.earlierClicked")
        measure = "el => el.getBoundingClientRect().top - el.closest('[data-stream]').getBoundingClientRect().top"
        # Resolve the body before pinning the row, then force the archive reply after measurement.
        anchor.scroll_into_view_if_needed()
        expect(anchor).to_contain_text("Earlier session message")
        anchor.evaluate("el => el.scrollIntoView({block: 'start'})")
        expect(anchor).to_be_in_viewport()
        before = anchor.evaluate(measure)
        archive = [f for f in run.fx.frames_by_conn[conn] if f.get("type") == "harness_transcript" and f.get("cursor")]
        assert len(archive) == 1, archive
        run.fx.hold_earlier_transcript = False
        run.fx.reply(conn, archive[0])
        expect(transcript).to_have_count(43)
        assert abs(anchor.evaluate(measure) - before) <= 2
        release_page(None)
        page.wait_for_function("() => window.earlierClicked === true")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: "sess-older-2" in run.fx.deferred_session_pages, timeout=5)
        cursors = [f.get("before") for f in run.fx.frames[reconn_start:]
                   if f.get("type") == "history" and f.get("scope", {}).get("kind") == "session"]
        assert cursors == ["sess-older-1", None, "sess-older-2"], cursors
        assert abs(anchor.evaluate(measure) - before) <= 2
        run.fx.defer_session_pages = False
        # 2. Missing/removed session node across reconnect must not replay sess-older-2.
        removed_start = len(run.fx.frames)
        run.fx.visible_nodes = {BOX, LAP}
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)
        conn_r, ready_r = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        run.fx.hold_older_history = False
        ws_send_text(conn_r, json.dumps(ready_r))
        page.wait_for_timeout(300)
        assert not any(
            f.get("type") == "history" and f.get("before") == "sess-older-2"
            for f in run.fx.frames[removed_start:]
        ), f"stale session cursor replayed after node removal: {run.fx.frames[removed_start:]}"
    finally:
        context.close()
        del BODIES["m-sess-older-1"]

    # 3. Legacy server (!read_continuity) never reissues an interrupted older-page cursor after reconnect.
    run.fx.visible_nodes = None
    run.fx.read_continuity = False
    run.fx.session_history_pages = None
    run.fx.history_pages = {
        None: (history(), "legacy-older"),
        "legacy-older": (history() + [older_1], None),
    }
    legacy_ctx = run.browser.new_context(viewport={"width": 390, "height": 844})
    legacy_page = legacy_ctx.new_page()
    try:
        legacy_page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}", wait_until="domcontentloaded")
        legacy_region = legacy_page.locator("[data-stream]")
        expect(legacy_region.locator("[data-item='msg:m-0:']")).to_have_count(1)
        legacy_earlier = legacy_region.get_by_role("button", name="Load earlier")
        expect(legacy_earlier).to_be_enabled()
        run.fx.hold_older_history = True
        legacy_earlier.evaluate("button => button.click()")
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "history" and f.get("before") == "legacy-older" for f in run.fx.frames),
                timeout=5,
            )
        legacy_start = len(run.fx.frames)
        run.fx.hold_older_history = False
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "hello" for f in run.fx.frames[legacy_start:])
                and any(f.get("type") == "history" and "before" not in f for f in run.fx.frames[legacy_start:]),
                timeout=8,
            )
        legacy_page.wait_for_timeout(300)
        assert not any(
            f.get("type") == "history" and f.get("before") == "legacy-older"
            for f in run.fx.frames[legacy_start:]
        ), f"legacy server replayed older cursor without read_continuity: {run.fx.frames[legacy_start:]}"
    finally:
        legacy_ctx.close()


def cell_exact_exchange(run):
    from urllib.parse import quote
    old_nodes, old_caps = run.fx.nodes, run.fx.caps
    def nodes():
        values = old_nodes()
        values[0]["endpoints"][0]["activity_stale"] = False
        return values
    run.fx.nodes = nodes
    run.fx.caps = lambda: [*old_caps(), "recipient_body"]
    receipt = dict(sender=BUILD, recipient=LEAD, state_epoch="e1", incarnation=1)
    mid = "proof-exchange"
    BODIES[mid] = "Exact exchange message"
    run.fx.extra_history = [{"kind":"exchange","node":WS1,"event":event(
        901, NOW - 700, "arrival", BUILD, LEAD, mid, "retained_at_capture", recipient_receipt=receipt)}]
    target = conv_hash(WS1, LEAD) + "/e1?exchange=" + quote("msg:" + mid + ":", safe="")
    context, page = run.page()
    try:
        page.goto(run.origin + "/next/" + target)
        row = page.locator('[data-item="msg:proof-exchange:"]')
        expect(row).to_be_in_viewport()
        expect(row).to_be_focused()
        expect(row).to_contain_text("arrival · Recipient text unavailable")
        assert row.get_attribute("aria-busy") is None
        expect(page.locator('[data-item="msg:m-0:"]')).to_be_attached()
        page.go_back()
        expect(page.locator("[data-conversation]")).to_have_count(0)
        for wrong in (target.replace("proof-exchange", "absent"), target.replace("/e1?", "/e2?"),
                      target.replace("/e1?", "?")):
            page.goto(run.origin + "/next/" + wrong)
            expect(page.locator("[data-exchange-unavailable]")).to_be_visible()
            expect(page.locator("[data-composer]")).to_have_count(0)
        page.goto(run.origin + "/next/" + target)
        expect(row).to_be_focused()
        run.fx.lead_incarnation = 2
        run.fx.heartbeat()
        expect(page.locator("[data-exchange-unavailable]")).to_be_visible()
        expect(page.locator("[data-composer]")).to_have_count(0)
    finally:
        context.close()
        run.fx.nodes, run.fx.caps = old_nodes, old_caps
        BODIES.pop(mid, None)


def cell_node_view(run):
    run.fx.attest = True
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), push=False)
    run.fx.exec[WS1]["sessions"].append(exec_row("unattested", 1, QUIET, approval(ref="ar-other")))
    nodes = run.fx.nodes

    def node_fixture():
        rows = nodes()
        node = rows[0]
        node["endpoints"][0]["descriptor"]["context"] = {
            "task": "Validating a release", "generation": 1, "updated_at": NOW, "stale": False}
        node.update(via_hub="relay.fixture", delivery="delayed", endpoints_truncated=True)
        node["endpoints"].append({"descriptor": {"id": f"service@{WS1}", "node": WS1,
            "kind": "service", "harness": "service", "state": "registered", "label": "Build service"}})
        return rows

    run.fx.nodes = node_fixture
    receipt = {"kind": "exchange", "node": WS1, "event": event(
        900, NOW - 1200, "message_recorded", f"older@{WS1}", LEAD, "node-history-older", "not_recorded")}
    run.fx.earlier_history = [receipt, {"kind": "exchange", "node": WS1, "event": event(
        901, NOW - 1260, "message_recorded", f"older@{WS1}", LEAD, "node-history-same-route", "not_recorded")}]
    run.fx.history_before = "node-older"
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    url = f"{run.origin}/next/#/node/{WS1}"
    try:
        page.goto(url)
        view = page.locator("[data-node-view]")
        if run.viewport["width"] <= 1120:
            view.get_by_role("button", name="Details", exact=True).click()
        expect(view).to_contain_text("Via relay.fixture")
        expect(view).to_contain_text("Delayed")
        expect(view).to_contain_text("Coverage incomplete.")
        expect(view).to_contain_text("Build service · Service")
        expect(view).not_to_contain_text("Validating a release")
        run.fx.push({"kind": "node_status", "node": WS1, "status": "healthy", "delivery": "live",
                     "history_hidden": False, "last_source_at": NOW_MS})
        expect(view).to_contain_text("Validating a release")
        expect(view).to_contain_text("unattested · awaiting approval")
        session = view.get_by_role("link", name="design-lead", exact=True)
        expect(session).to_have_attribute("href", re.compile(r"/1/e1$"))
        transcript = session.get_attribute("href")
        review = view.get_by_role("link", name="Review request")
        expect(review).to_have_count(1)
        action = review.get_attribute("href")
        assert action.endswith(f"?{transcript}")
        scope = {"kind": "node", "node": WS1}
        load = view.get_by_role("button", name="Load earlier")
        expect(load).to_be_enabled()
        assert [f["scope"] for f in frames_of(run.fx, "history")] == [scope]
        run.fx.exec[WS1]["commands"] = []
        run.fx.push_exec(WS1)
        expect(review).to_have_count(0)
        run.fx.exec[WS1]["commands"] = ["stop", "decide"]
        run.fx.push_exec(WS1)
        expect(review).to_have_count(1)
        run.fx.hold_older_history = True
        load.click()
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: any(f.get("scope") == scope and f.get("before") == "node-older"
                for f in run.fx.frames), timeout=5)
        run.fx.hold_older_history = False
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        older = view.get_by_text(re.compile(r"older →"))
        expect(older).to_have_count(1, timeout=12000)
        expect(older).to_contain_text("10:46 UTC · 2 observed")
        assert len([f for f in frames_of(run.fx, "history") if f["scope"] == scope and f.get("before") == "node-older"]) == 2

        page.goto(f"{run.origin}{action}")
        expect(page.locator("[data-next-requests]").get_by_text("Review", exact=True)).to_be_visible()
        original_binding = run.fx.exec[WS1]["sessions"][0]["binding"]
        run.fx.exec[WS1]["sessions"][0]["binding"] = bound(QUIET)
        run.fx.push_exec(WS1)
        expect(page.get_by_text("This exact request is no longer pending or available.")).to_be_visible()
        run.fx.exec[WS1]["sessions"][0]["binding"] = original_binding
        run.fx.push_exec(WS1)
        page.goto(url)
        expect(view.get_by_role("link", name="Review request")).to_have_count(1)

        run.fx.activity[LEAD] = {**act("working", NOW, rev=9), "state_epoch": "e2"}
        run.fx.push({"kind": "endpoint_upserted", "node": WS1,
                     **endpoint(LEAD, WS1, "claude", "design-lead", run.fx.activity[LEAD])})
        expect(view.get_by_role("link", name="design-lead", exact=True)).to_have_attribute("href", re.compile("/1/e2$"))
        expect(view.get_by_role("link", name="Review request")).to_have_count(0)
        page.goto(f"{run.origin}/next/{transcript}")
        expect(page.locator("[data-state='not-available']")).to_be_visible()
        page.goto(f"{run.origin}{action}")
        expect(page.get_by_text("This exact request is no longer pending or available.")).to_be_visible()

        page.goto(url)
        expect(view.get_by_text("Sessions and services")).to_be_visible()
        run.fx.push({"kind": "node_status", "node": WS1, "status": "healthy", "delivery": "live",
                     "history_hidden": True})
        expect(view).to_have_text("Node history is masked.")
        run.fx.push({"kind": "node_status", "node": WS1, "status": "denied", "delivery": "delayed",
                     "history_hidden": False})
        expect(view).to_have_text("Node access denied.")
        run.fx.push({"kind": "node_status", "node": WS1, "status": "removed_retained", "delivery": "delayed",
                     "history_hidden": True})
        expect(view).to_have_text("Node removed.")
        page.goto(f"{run.origin}/next/#/node/not-visible")
        expect(view).to_have_text("Node unavailable to this sign-in.")
        assert not frames_of(run.fx, "prepare")
    finally:
        run.fx.nodes = nodes
        context.close()


def cell_traffic_graph(run):
    run.fx.reply_id_cap = True
    run.fx.recipient_body_cap = True
    old_nodes = run.fx.nodes

    def nodes():
        values = old_nodes()
        values[1]["endpoints"][0]["activity_stale"] = False
        return values

    run.fx.nodes = nodes
    BODIES["graph-first"] = "Exact graph exchange"
    secret = "hidden@not-in-projection"
    items = [
        {"kind": "exchange", "node": BOX if mid == "graph-first" else WS1, "event": event(
            100 + seq, NOW - ago, kind, sender, recipient, mid, "retained_at_capture" if mid == "graph-first" else "not_recorded", **extra)}
        for seq, (ago, kind, sender, recipient, mid, extra) in enumerate([
            (30, "arrival", LEAD, BUILD, "graph-first", {"recipient_receipt": {"sender": LEAD, "recipient": BUILD, "state_epoch": "e1", "incarnation": 1}}),
            (30, "message_recorded", LEAD, BUILD, "graph-second", {}),
            (30, "reply_recorded", LEAD, BUILD, "graph-parent", {"reply_id": 1, "pushed_id": "graph-first"}),
            (25, "message_recorded", BUILD, LEAD, "graph-reverse", {}),
            (600, "message_recorded", LEAD, BUILD, "graph-older", {}),
            (20, "message_recorded", LEAD, secret, "graph-withheld", {}),
        ])
    ]
    run.fx.history_pages = {None: (items, None)}
    context, page = run.page()
    loaded = []
    page.on("request", lambda request: loaded.append(request.url) if "mc-next-graph." in request.url else None)
    try:
        page.reload()
        expect(page.locator(".mc-session").first).to_be_visible()
        assert not loaded, loaded
        page.get_by_role("link", name="Graph", exact=True).click()
        traffic = page.locator("[data-traffic='graph']")
        expect(traffic.get_by_role("link", name="4 observed rows")).to_be_visible()
        assert len(loaded) == 1, loaded
        expect(traffic).to_contain_text("Logical total unknown")
        route_table = traffic.get_by_role("table", name="Observed routes")
        expect(route_table).to_be_visible()
        traffic.get_by_role("button", name="Configured nodes").click()
        expect(traffic.locator("[data-map-edge]")).to_have_count(0)
        expect(route_table).to_have_count(0)
        traffic.get_by_role("button", name="Observed traffic").click()
        expect(traffic.locator("[data-map-edge]")).to_have_count(2)
        route_table.get_by_role("button", name="nix-builder → design-lead").click()
        inspect = traffic.get_by_role("complementary", name="Exchange details")
        expect(inspect).to_contain_text("nix-builder → design-lead")
        expect(traffic.locator(".mc-map-selected")).to_have_count(1)
        traffic.get_by_role("button", name="Isolate route").click()
        expect(traffic.locator("[data-map-edge]")).to_have_count(1)
        traffic.get_by_role("button", name="Isolate route").click()
        expect(traffic.locator("[data-map-edge]")).to_have_count(2)
        route_table.get_by_role("button", name="design-lead → nix-builder").click()
        expect(traffic).to_contain_text("Some reports are delayed.")
        run.fx.push({"kind": "node_status", "node": LAP, "status": "unsupported_transport", "delivery": "delayed",
                     "history_hidden": False})
        expect(traffic).to_contain_text("Some sources are unavailable.")
        run.fx.push({"kind": "source_gap", "node": WS1, "gap": {"reason": "cursor_evicted", "unknown_loss": True}})
        expect(traffic.locator("p").filter(has_text="Logical total unknown")).to_contain_text("Some sources are unavailable. Traffic has reported gaps.")
        expect(traffic).to_contain_text("Verified projection joins: 1")
        expect(traffic).not_to_contain_text("not-in-projection")
        traffic.get_by_label("Window").select_option("5")
        traffic.get_by_label("Node", exact=True).select_option(BOX)
        traffic.get_by_label("Direction").select_option("out")
        expect(traffic.get_by_role("link", name="1 observed rows")).to_be_visible()
        traffic.get_by_label("Direction").select_option("in")
        edge = traffic.get_by_role("link", name="3 observed rows")
        expect(edge).to_be_visible()
        route_table.get_by_role("button", name="design-lead → nix-builder").click()
        expect(inspect).to_contain_text("2 without an exact witness")
        inspect.get_by_role("link", name="Open exchange").click()
        anchored = page.locator('[data-item="msg:graph-first:"]')
        expect(anchored).to_be_focused()
        expect(page.locator("[data-conversation]")).to_be_visible()
        page.go_back()
        expect(traffic.get_by_label("Window")).to_have_value("5")
        expect(traffic.get_by_label("Direction")).to_have_value("in")
        expect(traffic.locator(".mc-map-selected")).to_have_count(1)
        channel_href = edge.get_attribute("href")
        assert "minutes=5" in channel_href and "end=" in channel_href and "edge=" in channel_href
        if run.viewport["width"] <= 1120 and inspect.is_visible():
            inspect.get_by_role("button", name="Close exchange details").click()
        edge.click()
        channel = page.locator("[data-traffic='channel']")
        expect(channel.locator("[data-traffic-row]")).to_have_count(3)
        assert set(channel.locator("[data-traffic-row]").evaluate_all(
            "rows => rows.map(row => row.dataset.trafficRow)"
        )) == {"msg:graph-first:", "msg:graph-second:", "msg:graph-parent:1"}
        exchange = channel.locator("[data-traffic-row]").get_by_role("link", name="Open exchange")
        expect(exchange).to_have_count(1)
        expect(exchange).to_have_attribute("href", re.compile(r"/1/e1\?exchange=msg%3Agraph-first%3A$"))
        channel.get_by_role("link", name="Back to graph").click()
        expect(traffic.get_by_label("Window")).to_have_value("5")
        expect(traffic.get_by_label("Direction")).to_have_value("in")
        if run.viewport["width"] <= 1120 and inspect.is_visible():
            inspect.get_by_role("button", name="Close exchange details").click()
        traffic.get_by_role("link", name="3 observed rows").click()
        channel.locator(".mc-canvas").get_by_role("link", name=BOX, exact=True).click()
        expect(page.locator("[data-node-view]")).to_contain_text(BOX)
        page.goto(f"{run.origin}/next/{channel_href}")
        expect(channel.locator("[data-traffic-row]")).to_have_count(3)

        run.fx.activity[BUILD] = {**act("working", NOW, rev=9), "state_epoch": "e2"}
        run.fx.push({"kind": "endpoint_upserted", "node": BOX,
                     **endpoint(BUILD, BOX, "codex", "nix-builder", run.fx.activity[BUILD]), "activity_stale": False})
        expect(channel.locator("[data-traffic-row]").get_by_role("link", name="Open exchange")).to_have_count(0)
        run.fx.visible_nodes = {WS1, LAP}
        run.fx.hold_continuity_ready = True
        ws_send_close(run.fx.conns[-1], 4401, "lease_expired")
        expect(page.get_by_text("Reconnecting to traffic.")).to_be_visible()
        expect(channel.locator("[data-traffic-row]")).to_have_count(0)
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)
        conn, ready = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        ws_send_text(conn, json.dumps(ready))
        expect(channel.get_by_text("No matching authorized observations.")).to_be_visible()
        expect(channel).not_to_contain_text(BOX)
        expect(channel.locator("[data-traffic-row]")).to_have_count(0)
        channel.get_by_role("link", name="Back to graph").click()
        expect(traffic.get_by_label("Node", exact=True)).to_be_visible()
        expect(traffic.locator("option").filter(has_text=BOX)).to_have_count(0)
        expect(traffic).not_to_contain_text(BOX)
        expect(traffic).not_to_contain_text("not-in-projection")
    finally:
        run.fx.nodes = old_nodes
        BODIES.pop("graph-first", None)
        context.close()


def cell_next_launch(run):
    launch_template = {"team_id": "approved", "harness": "claude",
                       "model": {"provider": "fixture", "name": "model"}, "repo_identity": "fixture/repo",
                       "base_revision": "a" * 40, "profile_mode": "safe", "profile_id": "safe",
                       "policy_revision": "1", "template_identity": "b" * 64}
    run.fx.exec[BOX]["templates"] = [launch_template]
    run.fx.exec[BOX]["commands"] = ["dispatch", "stop"]
    run.fx.actor_display = "Verified operator"
    context = run.browser.new_context(viewport=run.viewport)
    context.add_init_script("""(() => {
        window.WebSocket = class extends WebSocket {
            constructor(...args) { super(...args); window.launchSocket = this; }
        };
    })()""")
    page = context.new_page()
    url = f"{run.origin}/next/#/node/{BOX}"

    def open_launch(target):
        target.goto(url)
        target.locator("[data-node-view]").get_by_role("button", name="Launch", exact=True).click()
        panel = target.locator("[data-next-launch]")
        panel.get_by_label("Template").select_option("approved")
        panel.get_by_label("Brief").fill("Check the release notes.")
        return panel

    try:
        panel = open_launch(page)
        expect(panel).to_contain_text("Verified operator")
        expect(panel).to_contain_text("Principal p_1")
        panel.get_by_role("button", name="Review launch").click()
        review = panel.get_by_role("region", name="Review launch")
        expect(review).to_contain_text("approved · claude")
        run.fx.launch_drop = True
        run.fx.hold_continuity_ready = True
        review.get_by_role("button", name="Confirm launch").click()
        expect(panel.get_by_text("Launch outcome unknown.")).to_be_visible(timeout=8000)
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)
        conn, ready = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        ws_send_text(conn, json.dumps(ready))
        expect(panel.get_by_text("Launch admitted.")).to_be_visible(timeout=8000)
        prepares = [m for m in frames_of(run.fx, "prepare") if m.get("verb") == "dispatch"]
        commits = [m for m in frames_of(run.fx, "commit") if m.get("intent", "").startswith("launch_")]
        assert len(prepares) == len(commits) == 1
        key = prepares[0]["request_id"]
        assert commits[0]["request_id"] == key
        assert [m["request_id"] for m in frames_of(run.fx, "lookup")] == [key]
        receipt_id = run.fx.launch_effects[key]["receipt_id"]
        expect(panel).to_contain_text(receipt_id)

        # A deliberate retransmit by the fixture uses the wire key, not a new UI launch.
        page.evaluate("frame => window.launchSocket.send(JSON.stringify(frame))", {**commits[0], "id": 90000})
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: any(f.get("id") == 90000 for f in run.fx.frames), timeout=5)
        assert list(run.fx.launch_effects) == [key]
        assert run.fx.launch_effects[key]["receipt_id"] == receipt_id
    finally:
        context.close()

    run.fx.principal = "p_limited"
    run.fx.actor_display = "Scoped reviewer"
    run.fx.exec[BOX]["commands"] = ["stop"]
    denied_context = run.browser.new_context(viewport=run.viewport)
    try:
        denied = open_launch(denied_context.new_page())
        expect(denied).to_contain_text("Scoped reviewer")
        expect(denied).not_to_contain_text("Verified operator")
        denied.get_by_role("button", name="Review launch").click()
        expect(denied).to_contain_text("Launch refused · Template unavailable or not permitted for this sign-in.")
        assert len(frames_of(run.fx, "prepare")) == 2
        denied.get_by_role("button", name="Close receipt").click()
        run.fx.launch_allowed.add("p_limited")
        run.fx.launch_declared = False
        denied.get_by_role("button", name="Review launch").click()
        expect(denied).to_contain_text("Launch refused · Template unavailable or not permitted for this sign-in.")
        assert len(frames_of(run.fx, "prepare")) == 3
        assert len(run.fx.launch_effects) == 1
    finally:
        denied_context.close()


def cell_next_restart(run):
    row = exec_row("build-session", 7, BUILD)
    row["backend"] = "headless"
    row["interrupt"] = {"turn_id": "turn-7", "state": "protocol_cancelled"}
    run.fx.exec[BOX]["sessions"] = [row]
    run.fx.exec[BOX]["commands"] = ["replace", "stop"]
    run.fx.actor_display = "Verified operator"
    context = run.browser.new_context(viewport=run.viewport)
    context.add_init_script("""(() => {
        window.WebSocket = class extends WebSocket {
            constructor(...args) { super(...args); window.restartSocket = this; }
        };
    })()""")
    page = context.new_page()
    url = f"{run.origin}/next/#/node/{BOX}"

    def open_restart(target):
        target.goto(url)
        target.locator("[data-node-view]").get_by_role("button", name="Restart", exact=True).click()
        panel = target.locator("[data-next-restart]")
        panel.get_by_role("button", name="Review restart").click()
        return panel

    try:
        panel = open_restart(page)
        expect(panel).to_contain_text("Verified operator")
        review = panel.get_by_role("region", name="Review restart")
        expect(review).to_contain_text("build-session · Generation 7")
        run.fx.restart_drop = True
        run.fx.hold_continuity_ready = True
        review.get_by_role("button", name="Confirm restart").click()
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(frames_of(run.fx, "commit")), timeout=5)
        prepared_key = next(iter(run.fx.restart_prepares))
        assert frames_of(run.fx, "commit")[0].get("request_id") == prepared_key, "Restart lost the prepared request ID"
        expect(panel.get_by_text("Restart outcome unknown.")).to_be_visible(timeout=8000)
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.held_continuity), timeout=8)
        conn, ready = run.fx.held_continuity.pop()
        run.fx.hold_continuity_ready = False
        ws_send_text(conn, json.dumps(ready))
        expect(panel.get_by_text("Restart admitted.")).to_be_visible(timeout=8000)
        assert row["generation"] == 8 and run.fx.restart_effects == 1
        commits = [m for m in frames_of(run.fx, "commit") if m.get("intent", "").startswith("restart_")]
        assert len(commits) == 1
        key = commits[0]["request_id"]
        assert [m["request_id"] for m in frames_of(run.fx, "lookup")] == [key]
        receipt = run.fx.restart_receipts[key]["receipt_id"]
        expect(panel).to_contain_text(receipt)

        page.evaluate("frame => window.restartSocket.send(JSON.stringify(frame))", {**commits[0], "id": 90001})
        deadline = time.monotonic() + 5
        while len(run.fx.restart_replies) < 2 and time.monotonic() < deadline:
            page.wait_for_timeout(20)
        assert run.fx.restart_replies == [receipt, receipt]
        assert run.fx.restart_effects == 1 and row["generation"] == 8

        panel.get_by_role("button", name="Close receipt").click()
        panel.get_by_role("button", name="Back to node").click()
        row["interrupt"] = {"turn_id": "turn-8", "state": "protocol_cancelled"}
        run.fx.push_exec(BOX)
        panel = open_restart(page)
        review = panel.get_by_role("region", name="Review restart")
        expect(review).to_contain_text("Generation 8")
        row["generation"] = 9
        run.fx.push_exec(BOX)
        review.get_by_role("button", name="Confirm restart").click()
        expect(panel).to_contain_text("Restart refused · The execution generation changed.")
        assert run.fx.restart_effects == 1 and row["generation"] == 9

        panel.get_by_role("button", name="Close receipt").click()
        panel.get_by_role("button", name="Back to node").click()
        run.fx.restart_bad_echo = True
        panel = open_restart(page)
        expect(panel).to_contain_text("The prepared restart did not match the selected generation.")
        expect(panel.get_by_role("button", name="Confirm restart")).to_have_count(0)
    finally:
        context.close()

    run.fx.restart_bad_echo = False
    run.fx.principal = "p_limited"
    run.fx.actor_display = "Scoped reviewer"
    run.fx.exec[BOX]["commands"] = ["stop"]
    denied_context = run.browser.new_context(viewport=run.viewport)
    try:
        denied_page = denied_context.new_page()
        panel = open_restart(denied_page)
        expect(panel).to_contain_text("Scoped reviewer")
        expect(panel).to_contain_text("Restart refused · Execution unavailable or not permitted for this sign-in.")
        assert run.fx.restart_effects == 1 and row["generation"] == 9
    finally:
        denied_context.close()



def cell_next_workspace(run):
    row = exec_row("build-session", 7, BUILD, binding=bound(BUILD))
    run.fx.exec[BOX]["sessions"] = [row]
    run.fx.workspace_live = True
    run.fx.workspace_pane = True
    run.fx.workspace_pane_node = BOX
    run.fx.workspace_pane_held = None
    page = run.browser.new_page(viewport=run.viewport)
    path = f"{run.origin}/next/#live/{BOX}/build-session/7"
    try:
        page.goto(path)
        workspace = page.locator("[data-next-workspace]")
        expect(workspace).to_contain_text("Generation 7")
        expect(workspace.get_by_text("Adapter started a turn", exact=False)).to_be_visible()
        expect(workspace.get_by_role("link", name="Open conversation and transcript")).to_be_visible()
        expect(page.get_by_text("alice.buildbox", exact=True).first).to_be_visible()
        workspace.get_by_role("button", name="Watch pane").click()
        expect(workspace.locator("pre")).to_contain_text('Build finished')
        expect(workspace.locator("pre")).to_contain_text('<img src=x onerror="alert(1)">')
        expect(workspace.locator("pre img")).to_have_count(0)
        expect(workspace.get_by_text("Pane snapshot truncated.")).to_be_visible()
        assert len(frames_of(run.fx, "pane_view")) == 1

        run.fx.workspace_pane_held = []
        old_sub = next(m for m in frames_of(run.fx, "subscribe") if m["scope"]["kind"] == "live_view")
        with run.fx.cond:
            socket = run.fx.conns[-1]
        ws_send_close(socket, 1001, "reconnect")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: bool(run.fx.workspace_pane_held), timeout=10)
            conn, frame = run.fx.workspace_pane_held.pop(0)
        expect(workspace.locator("pre")).to_have_count(0)
        live = [m for m in frames_of(run.fx, "subscribe") if m["scope"]["kind"] == "live_view"]
        assert len(live) == 2 and live[-1]["sub"] != old_sub["sub"] and "cursor" not in live[-1]
        frame["text"] = "Fresh pane after reconnect"
        ws_send_text(conn, json.dumps(frame))
        expect(workspace.get_by_text("Fresh pane after reconnect")).to_be_visible()
        requests = frames_of(run.fx, "pane_view")
        assert len(requests) == 2
        assert {tuple(m[k] for k in ("node", "session_id", "generation")) for m in requests} == {
            (BOX, "build-session", 7)}
        assert not any(m["type"] in {"command", "pane_input", "live_input", "commit"} for m in run.fx.frames)
        expect(workspace.get_by_text("Adapter started a turn", exact=False)).to_have_count(1)

        row["generation"] = 8
        row["backend"] = "headless"
        run.fx.push_exec(BOX)
        expect(workspace.get_by_text("This execution moved to a new generation.")).to_be_visible()
        expect(workspace.locator("pre")).to_have_count(0)
        assert page.url == path

        run.fx.workspace_pane = False
        with page.expect_event("websocket"):
            ws_send_close(run.fx.conns[-1], 1001, "pane grant changed")
        page.evaluate("hash => location.hash = hash", f"#/workspace/session/{BOX}/build-session/8")
        expect(workspace.get_by_text("Pane unavailable for this execution or sign-in.", exact=False)).to_be_visible()
        page.evaluate("hash => location.hash = hash", f"#/workspace/agent/{BOX}/{quote(BUILD, safe='')}")
        workspace.get_by_role("link", name="Open conversation and transcript").click()
        timeline = page.locator("[data-conversation]")
        expect(timeline.locator('[data-lane="harness"]').get_by_text(TX_ASSISTANT)).to_be_visible()
        expect(timeline.locator('[data-lane="xmsg"] [data-text="msg:m-11:"]')).to_be_visible()
    finally:
        page.close()


def cell_workspace_live_recovery(run):
    fx = run.fx
    row = exec_row("build-session", 7, BUILD, binding=bound(BUILD))
    row8 = exec_row("build-session", 8, BUILD, binding=bound(BUILD))
    fx.exec[BOX]["sessions"] = [row]
    fx.workspace_live = True
    fx.workspace_pane = True
    fx.workspace_pane_node = BOX
    fx.workspace_pane_held = None
    live_plan = [{"kind": "error", "code": "unavailable"}]
    orig_reply = fx.reply

    def custom_reply(conn, msg):
        if msg.get("type") == "subscribe" and msg.get("scope", {}).get("kind") == "live_view":
            action = live_plan.pop(0) if live_plan else {"kind": "ok"}
            if action["kind"] == "error":
                ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": msg["id"],
                                               "code": action["code"], "fatal": False}))
                return
            if action["kind"] == "silent":
                return
            if action["kind"] == "rows":
                ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": msg["id"],
                    "sub": msg["sub"], "mode": "snapshot", "stream_epoch": "live"}))
                ws_send_text(conn, json.dumps({"v": 1, "type": "live_rows", "sub": msg["sub"],
                    "generation": msg["scope"]["generation"], "cursor": action["rows"][-1]["cursor"],
                    "available": "ok", "rows": action["rows"]}))
                return
        return orig_reply(conn, msg)

    fx.reply = custom_reply
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        # 1. Transient error ('unavailable') retries, ignores late frames for old sub, and recovers.
        page.goto(f"{run.origin}/next/#live/{BOX}/build-session/7")
        workspace = page.locator("[data-next-workspace]")
        expect(workspace.get_by_text("Live details temporarily unavailable. Retrying…")).to_be_visible(timeout=5000)
        first_sub = next(m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view")
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "live_rows", "sub": first_sub["sub"], "generation": 7,
            "cursor": 99, "available": "ok", "rows": [{"cursor": 99, "kind": "turn", "text": "Late stale row"}],
        }))
        expect(workspace.get_by_text("Adapter activity")).to_be_visible(timeout=6000)
        expect(workspace.get_by_text("Late stale row")).to_have_count(0)
        live_subs = [m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view"]
        assert len(live_subs) == 2
        assert any(m.get("sub") == first_sub["sub"] for m in frames_of(fx, "unsubscribe"))

        # 2. Missed-rows gap ('cursor_expired') unsubscribes and retries, then recovers.
        # Also verify resubscribe with restarted cursors (old up to 5 -> transient error -> replay 1, 2)
        # keeps old rows while retrying, then replaces them with the new replay.
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "live_rows", "sub": live_subs[-1]["sub"], "generation": 7,
            "cursor": 5, "available": "ok",
            "rows": [{"cursor": 5, "kind": "turn", "text": "Old cursor 5 row"}],
        }))
        expect(workspace.get_by_text("Old cursor 5 row")).to_be_visible(timeout=5000)
        live_plan.append({"kind": "rows", "rows": [
            {"cursor": 1, "kind": "turn", "text": "Replayed cursor 1 row"},
            {"cursor": 2, "kind": "turn", "text": "Replayed cursor 2 row"},
        ]})
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "gap", "sub": live_subs[-1]["sub"],
            "reason": "cursor_expired", "unknown_loss": True, "reset": True,
        }))
        expect(workspace.get_by_text("Live details missed rows. Retrying…")).to_be_visible(timeout=5000)
        expect(workspace.get_by_text("Old cursor 5 row")).to_be_visible()
        expect(workspace.get_by_text("Replayed cursor 1 row")).to_be_visible(timeout=6000)
        expect(workspace.get_by_text("Replayed cursor 2 row")).to_be_visible()
        expect(workspace.get_by_text("Old cursor 5 row")).to_have_count(0)
        live_subs = [m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view"]
        assert len(live_subs) == 3

        # 3. 8s silence retries and recovers (or cancels cleanly on generation change during backoff).
        live_plan.append({"kind": "silent"})
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "error", "re": live_subs[-1]["id"],
            "code": "unavailable", "fatal": False,
        }))
        expect(workspace.get_by_text("Live details did not answer. Retrying…")).to_be_visible(timeout=12000)
        expect(workspace.get_by_text("Adapter activity")).to_be_visible(timeout=6000)

        # 4. Generation change during backoff cancels retry and leaves no open subscription.
        live_plan.append({"kind": "error", "code": "unavailable"})
        live_subs = [m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view"]
        ws_send_text(fx.conns[-1], json.dumps({
            "v": 1, "type": "gap", "sub": live_subs[-1]["sub"],
            "reason": "cursor_expired", "unknown_loss": True, "reset": True,
        }))
        expect(workspace.get_by_text("Live details missed rows. Retrying…")).to_be_visible(timeout=5000)
        fx.exec[BOX]["sessions"] = [row8]
        fx.push_exec(BOX)
        page.evaluate("h => location.hash = h", f"#live/{BOX}/build-session/8")
        expect(workspace).to_contain_text("Generation 8", timeout=5000)
        expect(workspace.get_by_text("Adapter activity")).to_be_visible(timeout=5000)
        gen7_subs = [m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view" and m["scope"]["generation"] == 7]
        gen7_unsubs = {m["sub"] for m in frames_of(fx, "unsubscribe")}
        assert all(m["sub"] in gen7_unsubs for m in gen7_subs), (gen7_subs, gen7_unsubs)

        # 5. Terminal refusal sends exactly one subscribe and no retries.
        live_plan.append({"kind": "error", "code": "not_found_or_denied"})
        page.goto(f"{run.origin}/next/#live/{BOX}/build-session/7")
        fx.exec[BOX]["sessions"] = [row]
        fx.push_exec(BOX)
        expect(workspace.get_by_text("Live details unavailable.")).to_be_visible(timeout=5000)
        before_count = len([m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view"])
        page.wait_for_timeout(1600)
        after_count = len([m for m in frames_of(fx, "subscribe") if m["scope"]["kind"] == "live_view"])
        assert before_count == after_count, (before_count, after_count)
    finally:
        context.close()


def cell_flag_lookup_transient_recovers(run):
    run.fx.decide_mode = "hold"
    run.fx.lookup_outcome = "unavailable"
    context, page = open_live_approval(run)
    try:
        open_review(page)
        card(page, "decide").locator("[data-decide='approve']").click()
        expect(status_of(page)).to_have_attribute("data-decide-status", "committing", timeout=5000)
        rid = frames_of(run.fx, "prepare")[0]["request_id"]
        assert len(frames_of(run.fx, "commit")) == 1
        run.fx.held = []
        ws_send_close(run.fx.conns[-1], 1011, "server restart")
        page.evaluate("h => { window.location.hash = h; }", conv_hash(WS1, LEAD))
        expect(status_of(page)).to_have_attribute("data-decide-status", "effect_unknown", timeout=10000)
        # Transient lookup error must NOT mark the decision reconciled; it stays eligible for retry.
        expect(status_of(page)).to_contain_text("checking its original receipt", timeout=5000)
        run.fx.lookup_outcome = "admitted"
        expect(status_of(page)).to_have_attribute("data-decide-status", "admitted", timeout=6000)
        lookups = frames_of(run.fx, "lookup")
        assert len(lookups) >= 2 and all(f["request_id"] == rid for f in lookups), lookups
        assert len(frames_of(run.fx, "prepare")) == 1
        assert len(frames_of(run.fx, "commit")) == 1
    finally:
        context.close()

def cell_workspace_pane_access(run):
    fx = run.fx
    row = exec_row("build-session", 7, BUILD, binding=bound(BUILD))
    fx.exec[BOX]["sessions"] = [row]
    fx.workspace_pane = True
    fx.workspace_pane_held = None
    fx.workspace_pane_nodes = [WS1]
    context, page = run.page("#live/" + BOX + "/build-session/7")
    try:
        workspace = page.locator("[data-next-workspace]")
        watch = workspace.get_by_role("button", name="Watch pane")
        unavailable = workspace.get_by_text("Pane unavailable for this execution or sign-in.", exact=False)
        expect(workspace).to_contain_text("Generation 7")
        expect(watch).to_have_count(0)
        expect(unavailable).to_be_visible()
        assert not frames_of(fx, "pane_view")

        # A new hello can authorize a different source without browser adapter knowledge.
        row["backend"] = "headless"
        fx.workspace_pane_nodes = [BOX]
        with page.expect_event("websocket"):
            ws_send_close(fx.conns[-1], 1001, "pane grant changed")
        watch.click()
        expect(workspace.locator("pre")).to_contain_text("Build finished")
        assert len(frames_of(fx, "pane_view")) == 1

        # The same record can reconnect without the previous connection's advertisement.
        row["backend"] = "tmux"
        fx.workspace_pane = False
        with page.expect_event("websocket"):
            ws_send_close(fx.conns[-1], 1001, "pane grant removed")
        expect(workspace).to_contain_text("Generation 7")
        expect(watch).to_have_count(0)
        expect(unavailable).to_be_visible()
        expect(workspace.locator("pre")).to_have_count(0)
        assert len(frames_of(fx, "pane_view")) == 1
    finally:
        context.close()

    fx.principal = "p_limited"
    context, page = run.page("#live/" + BOX + "/build-session/7")
    try:
        workspace = page.locator("[data-next-workspace]")
        expect(workspace).to_contain_text("Generation 7")
        expect(workspace.get_by_role("button", name="Watch pane")).to_have_count(0)
        expect(workspace.get_by_text("Pane unavailable for this execution or sign-in.", exact=False)).to_be_visible()
        assert len(frames_of(fx, "pane_view")) == 1
    finally:
        context.close()


def cell_workspace_pane_visibility(run):
    fx = run.fx
    fx.exec[BOX]["sessions"] = [exec_row("build-session", 7, BUILD, binding=bound(BUILD))]
    fx.workspace_pane = True
    fx.workspace_pane_nodes = [BOX]
    fx.workspace_pane_held = []
    context = run.browser.new_context(viewport=run.viewport)
    context.add_init_script("""(() => {
        let hidden = false;
        Object.defineProperty(document, 'hidden', { get: () => hidden });
        Object.defineProperty(document, 'visibilityState', { get: () => hidden ? 'hidden' : 'visible' });
        window.setPaneTabHidden = value => {
            hidden = value;
            document.dispatchEvent(new Event('visibilitychange'));
        };
        const send = WebSocket.prototype.send;
        window.paneRequests = 0;
        WebSocket.prototype.send = function (frame) {
            if (JSON.parse(frame).type === 'pane_view') window.paneRequests++;
            return send.call(this, frame);
        };
    })()""")
    page = context.new_page()
    page.clock.install()

    def hide(hidden):
        page.evaluate("hidden => window.setPaneTabHidden(hidden)", hidden)

    def held_pane():
        with fx.cond:
            assert fx.cond.wait_for(lambda: bool(fx.workspace_pane_held), timeout=8)
            return fx.workspace_pane_held.pop(0)

    try:
        page.goto(f"{run.origin}/next/#live/{BOX}/build-session/7")
        workspace = page.locator("[data-next-workspace]")
        expect(workspace).to_contain_text("Generation 7")
        hide(True)
        workspace.get_by_role("button", name="Watch pane").click()
        page.clock.run_for(6000)
        assert page.evaluate("window.paneRequests") == 0, "hidden tab issued pane reads"

        hide(False)
        conn, first = held_pane()
        hide(True)
        first["text"] = "Obsolete pane reply while hidden"
        ws_send_text(conn, json.dumps(first))
        page.clock.run_for(9000)
        assert page.evaluate("window.paneRequests") == 1, "hidden tab retried a pane read"
        expect(workspace.get_by_text(first["text"], exact=True)).to_have_count(0)

        hide(False)
        conn, fresh = held_pane()
        fresh["text"] = "Fresh pane reply when visible"
        ws_send_text(conn, json.dumps(fresh))
        expect(workspace.locator("pre")).to_have_text(fresh["text"])
        hide(True)
        page.clock.run_for(6000)
        assert page.evaluate("window.paneRequests") == 2, "hidden tab ran a scheduled pane poll"
        assert {(frame["node"], frame["session_id"], frame["generation"])
                for frame in frames_of(fx, "pane_view")} == {(BOX, "build-session", 7)}
    finally:
        context.close()


def cell_workspace_pane_retry(run):
    fx = run.fx
    fx.exec[BOX]["sessions"] = [exec_row("build-session", 7, BUILD, binding=bound(BUILD))]
    fx.workspace_pane = True
    fx.workspace_pane_nodes = [BOX]
    fx.workspace_pane_held = []
    context = run.browser.new_context(viewport=run.viewport)
    context.add_init_script("""(() => {
        let hidden = false;
        Object.defineProperty(document, 'hidden', { get: () => hidden });
        Object.defineProperty(document, 'visibilityState', { get: () => hidden ? 'hidden' : 'visible' });
        window.setPaneTabHidden = value => {
            hidden = value;
            document.dispatchEvent(new Event('visibilitychange'));
        };
        const send = WebSocket.prototype.send;
        window.paneRequests = 0;
        WebSocket.prototype.send = function (frame) {
            if (JSON.parse(frame).type === 'pane_view') window.paneRequests++;
            return send.call(this, frame);
        };
    })()""")
    page = context.new_page()
    page.clock.install()

    def hide(hidden):
        page.evaluate("hidden => window.setPaneTabHidden(hidden)", hidden)

    def held_pane():
        with fx.cond:
            assert fx.cond.wait_for(lambda: bool(fx.workspace_pane_held), timeout=8)
            return fx.workspace_pane_held.pop(0)

    def send_err(conn, req_id, code):
        ws_send_text(conn, json.dumps({"v": 1, "type": "error", "re": req_id, "code": code, "fatal": False}))

    try:
        page.goto(f"{run.origin}/next/#live/{BOX}/build-session/7")
        workspace = page.locator("[data-next-workspace]")
        expect(workspace).to_contain_text("Generation 7")
        workspace.get_by_role("button", name="Watch pane").click()

        # Oracle 1: good read, then unavailable (clears stale snapshot, says retrying), then good read without clicking.
        conn, f1 = held_pane()
        f1["text"] = "Initial pane text"
        ws_send_text(conn, json.dumps(f1))
        expect(workspace.locator("pre")).to_have_text("Initial pane text")

        page.clock.run_for(5000)
        conn, f2 = held_pane()
        send_err(conn, f2["re"], "unavailable")
        expect(workspace.locator("pre")).to_have_count(0)
        expect(workspace.get_by_text("Pane read temporarily unavailable. Retrying", exact=False)).to_be_visible()

        page.clock.run_for(1200)
        conn, f3 = held_pane()
        assert not fx.workspace_pane_held, "overlapping pane_view requests"
        f3["text"] = "Recovered pane text"
        ws_send_text(conn, json.dumps(f3))
        expect(workspace.locator("pre")).to_have_text("Recovered pane text")

        # Oracle 3: repeated unavailable + rate_limited -> growing gaps, capped <= 30_000 ms, no overlap.
        page.clock.run_for(5000)
        gaps = []
        for idx, code in enumerate(["unavailable", "rate_limited", "unavailable", "unavailable", "unavailable", "unavailable"]):
            conn, fn = held_pane()
            assert not fx.workspace_pane_held, "overlapping pane_view requests"
            send_err(conn, fn["re"], code)
            max_wait = min(30_000, 1000 * (2 ** idx))
            step = 100
            waited = 0
            before = page.evaluate("window.paneRequests")
            while waited < max_wait + 200:
                page.clock.run_for(step)
                waited += step
                if page.evaluate("window.paneRequests") > before:
                    break
            assert page.evaluate("window.paneRequests") == before + 1, f"expected 1 retry within {max_wait} ms, got {page.evaluate('window.paneRequests') - before}"
            gaps.append(waited)
        assert gaps[0] <= 1100 and gaps[-1] <= 30_200 and gaps[3] > gaps[0], f"unexpected backoff gaps: {gaps}"

        # Oracle 4: hidden tab during backoff -> no request until visible again.
        conn, fh = held_pane()
        send_err(conn, fh["re"], "unavailable")
        hide(True)
        before_hidden = page.evaluate("window.paneRequests")
        page.clock.run_for(35_000)
        assert page.evaluate("window.paneRequests") == before_hidden, "hidden tab retried during backoff"
        hide(False)
        conn, fg = held_pane()
        fg["text"] = "Visible again"
        ws_send_text(conn, json.dumps(fg))
        expect(workspace.locator("pre")).to_have_text("Visible again")

        # Oracle 2: not_found_or_denied -> exactly 1 request and none after longest backoff.
        page.clock.run_for(5000)
        conn, fd = held_pane()
        before_denied = page.evaluate("window.paneRequests")
        send_err(conn, fd["re"], "not_found_or_denied")
        expect(workspace.get_by_text("Pane unavailable for this execution or sign-in.", exact=False)).to_be_visible()
        page.clock.run_for(35_000)
        assert page.evaluate("window.paneRequests") == before_denied, "retried after not_found_or_denied"
    finally:
        context.close()



def cell_next_account(run):
    run.fx.account_fixture = True
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    destination = f"{run.origin}/next/{conv_hash(BOX, BUILD)}"
    try:
        for name, route in (("Connect a device", "/device"), ("Reviewer invites", "/invites")):
            page.goto(destination)
            page.get_by_text("Account", exact=True).click()
            with page.expect_navigation() as nav:
                page.get_by_role("link", name=name).click()
            assert nav.value.status == 200
            assert page.url == run.origin + route
        assert run.fx.account_gets == [("/device", "owner"), ("/invites", "owner")]

        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(destination)
        account = page.get_by_text("Account", exact=True)
        account.click()
        expect(page.get_by_role("navigation", name="Account").get_by_role("link", name="Current view")).to_be_visible()
        account.click()
        expect(page.get_by_role("navigation", name="Account")).not_to_be_visible()
        page.set_viewport_size(run.viewport)

        run.fx.account_role = "reviewer"
        run.fx.viewer = True
        run.fx.principal = "p_reviewer"
        page.reload()
        expect(page.locator("#mc-next")).to_have_attribute("data-viewer", "true")
        account = page.get_by_text("Account", exact=True)
        expect(account).to_be_visible()
        account.click()
        with page.expect_navigation() as refused:
            page.get_by_role("link", name="Reviewer invites").click()
        assert refused.value.status == 403
        assert run.fx.account_gets[-1] == ("/invites", "reviewer")
        expect(page.get_by_text("Access refused by the server")).to_be_visible()

        run.fx.account_role = "owner"
        run.fx.viewer = False
        run.fx.principal = "p_1"
        page.goto(destination)
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_be_visible()
        editor = page.locator("[data-composer] textarea")
        editor.fill("Draft before intentional sign-out")
        other = context.new_page()
        other.goto(destination)
        expect(other.get_by_text(TX_ASSISTANT, exact=True)).to_be_visible()
        classic = context.new_page()
        classic.goto(run.origin + "/")
        expect(classic.get_by_text("design-lead", exact=True).first).to_be_visible(timeout=8000)
        page.get_by_text("Account", exact=True).click()
        with page.expect_navigation():
            page.get_by_role("button", name="Sign out").click()
        assert run.fx.account_posts == [("csrf=fixture-csrf", run.origin)]
        expect(other.get_by_text(TX_ASSISTANT, exact=True)).to_have_count(0)
        expect(other.get_by_role("link", name="Sign in again")).to_be_visible()
        expect(classic.get_by_text("design-lead", exact=True)).to_have_count(0)
        page.go_back()
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_have_count(0)
        expect(page.get_by_role("link", name="Sign in", exact=True)).to_be_visible()
        page.get_by_role("link", name="Sign in", exact=True).click()
        expect(page).to_have_url(destination)
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_be_visible()
        expect(editor).to_have_value("")

        page.get_by_text("Account", exact=True).click()
        with page.expect_navigation():
            page.get_by_role("button", name="Sign out").click()
        run.fx.principal = "p_reviewer"
        page.go_back(wait_until="load")
        page.get_by_role("link", name="Sign in", exact=True).click()
        expect(page).to_have_url(run.origin + "/next/")
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_have_count(0)
    finally:
        context.close()



def cell_lazy_workspace_cold_link(run):
    run.fx.exec[BOX]["sessions"] = [
        exec_row("build-session", 7, BUILD, binding=bound(BUILD)),
    ]
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    held = []

    def hold_workspace_module(request_route):
        held.append(request_route)
        page.locator("html").evaluate("(root) => { root.dataset.fixtureWorkspaceHeld = ''; }")

    page.route("**/mc-next-graph.*.js", hold_workspace_module)
    try:
        page.goto(f"{run.origin}/next/#live/{BOX}/build-session/7", wait_until="domcontentloaded")
        expect(page.get_by_text("Loading workspace…", exact=True)).to_be_visible()
        page.locator("html[data-fixture-workspace-held]").wait_for(state="attached")
        assert frames_of(run.fx, "hello"), "cold link delayed connection until after the lazy chunk"
        assert len(held) == 1, len(held)
        held.pop().continue_()
        expect(page.locator("[data-next-workspace]")).to_contain_text("Generation 7")
        expect(page.get_by_role("link", name="Open conversation and transcript")).to_be_visible()
        assert page.url.endswith(f"#live/{BOX}/build-session/7")
    finally:
        for request_route in held:
            request_route.abort()
        context.close()



def cell_legacy_forms(run, view):
    run.fx.exec[BOX]["sessions"] = [exec_row("build-session", 7, BUILD, binding=bound(BUILD))]
    general = view in {"conversations", "fleet", "workspace"}
    bare = {
        "conversations": "[data-state='none-selected']",
        "fleet": "[data-legacy-fleet]",
        "workspace": "[data-legacy-unavailable]",
        "graph": "[data-traffic='graph']",
        "channel": "[data-traffic='channel']",
        "requests": "[data-next-requests]",
    }[view]
    for suffix, locator in (
        ("", bare),
        (f"/agent/{BOX}/{quote(BUILD, safe='')}", "[data-legacy-agent]" if general else "[data-legacy-unavailable]"),
        (f"/session/{BOX}/build-session/7", "[data-next-workspace]" if general else "[data-legacy-unavailable]"),
        ("/thread/old-thread", "[data-legacy-unavailable]"),
    ):
        page = run.browser.new_page(viewport=run.viewport)
        try:
            url = f"{run.origin}/next/#/{view}{suffix}"
            page.goto(url)
            result = page.locator(locator)
            expect(result).to_be_visible()
            expect(page).to_have_url(url)
            if general and suffix.startswith("/session"):
                expect(result).to_contain_text("Generation 7")
                expect(result.get_by_role("link", name="Open conversation and transcript")).to_be_visible()
            if general and suffix.startswith("/agent"):
                expect(result).to_contain_text("generation 1")
                expect(page.locator("[data-conversation]")).to_have_count(0)
        finally:
            page.close()


def cell_legacy_bookmark_login(run):
    run.fx.account_fixture = True
    run.fx.account_signed_in = False
    run.fx.principal = "p_new"
    run.fx.exec[BOX]["sessions"] = [exec_row("build-session", 7, BUILD, binding=bound(BUILD))]
    page = run.browser.new_page(viewport=run.viewport)
    try:
        url = f"{run.origin}/next/#/fleet/session/{BOX}/build-session/7"
        page.goto(url, wait_until="load")
        expect(page.locator("[data-next-workspace]")).to_have_count(0)
        assert not frames_of(run.fx, "hello")
        page.get_by_role("link", name="Sign in").click()
        expect(page).to_have_url(url)
        expect(page.locator("[data-next-workspace]")).to_contain_text("Generation 7")
        expect(page.get_by_role("link", name="Open conversation and transcript")).to_be_visible()
    finally:
        page.close()


def cell_legacy_back_forward(run):
    url = f"{run.origin}/next/#/conversations/agent/{BOX}/{quote(BUILD, safe='')}"
    page = run.browser.new_page(viewport=run.viewport)
    try:
        page.goto(url)
        link = page.get_by_role("link", name="Open conversation and transcript")
        expect(link).to_be_visible()
        exact = link.get_attribute("href")
        link.click()
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_be_visible()
        page.reload()
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_be_visible()
        expect(page).to_have_url(f"{run.origin}/next/{exact}")
        page.go_back()
        expect(page).to_have_url(url)
        expect(link).to_be_visible()
        run.fx.activity[BUILD] = act("working", NOW + 10, rev=2, incarnation=2)
        run.fx.push({"kind": "endpoint_upserted", "node": BOX, **endpoint(
            BUILD, BOX, "codex", "nix-builder", run.fx.activity[BUILD])})
        expect(page.locator("[data-legacy-agent]")).to_contain_text("generation 2")
        page.go_forward()
        expect(page).to_have_url(f"{run.origin}/next/{exact}")
        expect(page.locator("[data-state='not-available']")).to_be_visible()
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_have_count(0)
    finally:
        page.close()


def cell_legacy_revoked(run):
    run.fx.exec[BOX]["sessions"] = [exec_row("build-session", 7, BUILD, binding=bound(BUILD))]
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        url = f"{run.origin}/next/#/fleet/session/{BOX}/build-session/7"
        page.goto(url)
        page.get_by_role("link", name="Open conversation and transcript").click()
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_be_visible()
        run.fx.refuse_upgrade = True
        run.fx.probe_status = 403
        ws_send_close(run.fx.conns[-1], 4403, "revoked")
        expect(page.locator("[data-state='revoked']")).to_be_visible()
        expect(page.get_by_text(TX_ASSISTANT, exact=True)).to_have_count(0)
        page.go_back()
        expect(page.locator("[data-next-workspace]")).to_have_count(0)
        expect(page.get_by_role("link", name="Open conversation and transcript")).to_have_count(0)
        expect(page.locator("[data-state='revoked']")).to_be_visible()
    finally:
        context.close()


LEGACY_VIEWS = ("conversations", "fleet", "workspace", "graph", "channel", "requests")
LEGACY_CELLS = tuple(f"legacy-{view}" for view in LEGACY_VIEWS)

def cell_claude_session_titles(run):
    marker = "[tool_call] Synthetic prompt that looks like a tool activity marker"
    nodes = run.fx.nodes

    def titled_nodes():
        rows = nodes()
        for node in rows:
            for entry in node["endpoints"]:
                if entry["descriptor"]["id"] == LEAD:
                    entry["descriptor"].pop("label")
                if entry["descriptor"]["id"] == QUIET:
                    entry["descriptor"]["label"] = "  Maintainer review  "
        return rows

    run.fx.nodes = titled_nodes
    try:
        run.fx.transcript_events = [
            {"kind": "message", "role": "user", "content": {"text": marker, "truncated": False}},
            {"kind": "tool_call", "name": "Bash", "arguments": {"text": "fixture", "truncated": False}},
        ]
        title = f"claude · {LEAD[:8]}"
        page = run.browser.new_page(viewport=run.viewport)
        try:
            page.goto(f"{run.origin}/next/{conv_hash(WS1, LEAD)}")
            expect(page.locator(f"[data-session='{conv_key(WS1, LEAD)}'] .mc-session-name")).to_have_text(title)
            expect(page.locator(f"[data-session='{conv_key(WS1, QUIET)}'] .mc-session-name")).to_have_text("Maintainer review")
            expect(page.locator(".mc-session-identity h2")).to_have_text(title)
            expect(page.get_by_text(marker, exact=True)).to_be_visible()
            summaries = page.locator("[data-tool-block] > details > summary")
            expect(summaries).to_have_count(1)
            expect(summaries).to_have_text("1 tool call · Bash")
            assert all(marker not in text for text in page.locator(".mc-session-name").all_text_contents())
        finally:
            page.close()

        classic = run.browser.new_page(viewport=run.viewport)
        try:
            classic.goto(f"{run.origin}/#/conversations/agent/{WS1}/{quote(LEAD, safe='')}")
            expect(classic.get_by_role("heading", name=title, exact=True, level=2)).to_be_visible()
            expect(classic.locator(f"[data-agent='{json.dumps([WS1, LEAD], separators=(',', ':'))}']")).to_contain_text(title)
            expect(classic.locator(f"[data-agent='{json.dumps([WS1, QUIET], separators=(',', ':'))}']")).to_contain_text("Maintainer review")
        finally:
            classic.close()
    finally:
        run.fx.nodes = nodes


def cell_live_transient_refusal_recovers(run: Run):
    run.fx.harness_live = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        first = wait_live_open(run.fx, 1)
        run.fx.send({"v": 1, "type": "error", "re": first["id"], "code": "unavailable", "fatal": False})
        pane = page.locator("[data-transcript-pane]")
        expect(pane.locator("[data-live-transcript-state='reconnecting']")).to_be_visible(timeout=5000)
        second = wait_live_open(run.fx, 2)
        assert second["query"]["checkpoint"] is None, second
        epoch = "01J00000000000000000000001"
        live_frame(run.fx, second, epoch, [(1, "Recovered live text")], 1, snapshot=True)
        expect(pane.get_by_text("Recovered live text")).to_have_count(1, timeout=5000)
    finally:
        context.close()


def cell_live_stalled_watchdog_and_session_switch(run: Run):
    run.fx.harness_live = True
    run.fx.harness_live_claude = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        first = wait_live_open(run.fx, 1)
        epoch = "01J00000000000000000000001"
        live_frame(run.fx, first, epoch, [(4, "Snap row")], 4, snapshot=True)
        pane = page.locator("[data-transcript-pane]")
        expect(pane.get_by_text("Snap row")).to_have_count(1)
        # Stall on a healthy socket: watchdog must re-subscribe from checkpoint with no duplicates.
        second = wait_live_open(run.fx, 2)
        assert second["query"]["checkpoint"] == {"incarnation": epoch, "offset": 4}, second
        live_frame(run.fx, second, epoch, [(4, "Snap row"), (5, "After stall")], 5)
        expect(pane.get_by_text("Snap row")).to_have_count(1)
        expect(pane.get_by_text("After stall")).to_have_count(1)

        # Put BOX/BUILD mid-backoff, then switch to WS1/LEAD in-app: new lane starts fresh & old lane's frames are ignored.
        run.fx.send({"v": 1, "type": "error", "re": second["id"], "code": "unavailable", "fatal": False})
        expect(pane.locator("[data-live-transcript-state='reconnecting']")).to_be_visible(timeout=5000)
        drawer = page.locator("[data-drawer-toggle]")
        if drawer.is_visible() and drawer.get_attribute("aria-expanded") == "false":
            drawer.click()
        picker = page.get_by_role("navigation", name="Sessions")
        lead = picker.get_by_role("link", name=re.compile(r"design-lead"))
        inactive = picker.locator("[data-inactive-toggle][aria-expanded='false']")
        if not lead.is_visible() and inactive.is_visible():
            inactive.click()
        lead.click()
        third = wait_live_open(run.fx, 3)
        assert third["query"]["session"] == LEAD.split("@")[0], third
        live_frame(run.fx, second, epoch, [(6, "Stale old lane text")], 6, node=BOX)
        live_frame(run.fx, third, epoch, [(1, "New lane fresh text")], 1, snapshot=True, node=WS1)
        expect(pane.get_by_text("New lane fresh text")).to_have_count(1, timeout=5000)
        expect(pane.get_by_text("Stale old lane text")).to_have_count(0)
    finally:
        context.close()


def cell_live_forbidden_terminal_no_retry(run: Run):
    run.fx.harness_live = True
    context, page = run.page(conv_hash(BOX, BUILD))
    try:
        first = wait_live_open(run.fx, 1)
        run.fx.send({"v": 1, "type": "error", "re": first["id"], "code": "forbidden", "fatal": False})
        pane = page.locator("[data-transcript-pane]")
        expect(pane.locator("[data-live-transcript-state='error']")).to_be_visible(timeout=5000)
        page.wait_for_timeout(3500)
        assert len(frames_of(run.fx, "harness_live")) == 1, "forbidden must stay terminal"
    finally:
        context.close()


def cell_sub_ack_dropped_recovers(run: Run):
    offer_interrupt(run.fx, "turn-1")
    run.fx.drop_sub_acks[f"executor:{WS1}"] = 1
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: len([f for f in run.fx.frames if f["type"] == "subscribe"
                             and f["scope"]["kind"] == "executor" and f["scope"]["node"] == WS1]) >= 2,
                timeout=8,
            )
        open_session_menu(page, "actions")
        expect(page.get_by_role("button", name="Review interrupt")).to_be_enabled(timeout=5000)
    finally:
        context.close()


def cell_sub_late_ack_ignored(run: Run):
    offer_interrupt(run.fx, "turn-1")
    run.fx.drop_sub_acks[f"executor:{WS1}"] = 1
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: len([f for f in run.fx.frames if f["type"] == "subscribe"
                             and f["scope"]["kind"] == "executor" and f["scope"]["node"] == WS1]) >= 2
                and len(run.fx.held_sub_acks) >= 1,
                timeout=8,
            )
        open_session_menu(page, "actions")
        expect(page.get_by_role("button", name="Review interrupt")).to_be_enabled(timeout=5000)
        conn, retired = run.fx.held_sub_acks.pop(0)
        ws_send_text(conn, json.dumps({"v": 1, "type": "subscribed", "re": retired["id"], "sub": retired["sub"],
                                       "mode": "snapshot", "stream_epoch": "e1"}))
        ws_send_text(conn, json.dumps({"v": 1, "type": "snapshot", "sub": retired["sub"], "part": 0, "final": True,
                                       "stream_epoch": "e1", "cursor": f"x_{WS1}_stale", "server_at": NOW_MS + 50,
                                       "truncated": False, "nodes": [], "executor": run.fx.exec[WS1]}))
        page.wait_for_timeout(300)
        expect(page.get_by_role("button", name="Review interrupt")).to_have_count(1)
    finally:
        context.close()


def cell_sub_terminal_refusal_no_retry(run: Run):
    run.fx.executor_errors[WS1] = ["not_found_or_denied"]
    context, page = open_lead(run)
    try:
        page.wait_for_timeout(3500)
        subs = [f for f in run.fx.frames if f["type"] == "subscribe"
                and f["scope"]["kind"] == "executor" and f["scope"]["node"] == WS1]
        assert len(subs) == 1, f"terminal refusal must not retry, got {len(subs)} subscribes"
    finally:
        context.close()


def cell_sub_attention_dropped_recovers(run: Run):
    run.fx.attest = True
    run.fx.set_approval(WS1, "lead-session", 1, LEAD, approval(), push=False)
    run.fx.drop_sub_acks["attention"] = 1
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        page.goto(f"{run.origin}/next/#/requests")
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: len([f for f in run.fx.frames if f["type"] == "subscribe"
                             and f["scope"]["kind"] == "attention"]) >= 2,
                timeout=8,
            )
        expect(page.locator("[data-next-requests]").get_by_role(
            "link", name=re.compile(r"design-lead.*approval for the Bash"))).to_be_visible(timeout=5000)
    finally:
        context.close()


def cell_attention_no_listener_snapshot_and_delta(run: Run):
    run.fx.attention = [
        {
            "id": "att_nl_snap",
            "kind": "no_listener",
            "node": WS1,
            "since": NOW_MS - 5000,
            "detail": {
                "delivery": "live",
                "label": "worker",
                "message_id": "m-snap-1",
                "sender": "alice",
            },
        },
        {
            "id": "att_unknown_1",
            "kind": "future_attention_kind",
            "node": WS1,
            "since": NOW_MS - 4000,
            "detail": {"delivery": "live", "future_field": 42},
        },
    ]
    context = run.browser.new_context(viewport=run.viewport)
    page = context.new_page()
    try:
        page.goto(f"{run.origin}/next/#/requests")
        snap_row = page.locator('[data-attention-id="att_nl_snap"]')
        expect(snap_row).to_be_visible(timeout=5000)
        assert "attention_no_listener" in frames_of(run.fx, "hello")[0]["capabilities"]
        expect(snap_row).to_contain_text("no listener for worker: message m-snap-1 from alice")
        unknown_row = page.locator('[data-attention-id="att_unknown_1"][data-attention-unsupported="future_attention_kind"]')
        expect(unknown_row).to_be_visible(timeout=5000)
        expect(unknown_row).to_contain_text("unsupported item (future_attention_kind)")
        expect(page.locator('[data-reload-required="true"]')).to_have_count(0)

        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: any(f["type"] == "subscribe" and f["scope"]["kind"] == "attention" for f in run.fx.frames),
                timeout=8,
            )
            att_sub = next(
                f["sub"] for f in reversed(run.fx.frames)
                if f["type"] == "subscribe" and f["scope"]["kind"] == "attention"
            )
            conn = run.fx.conns[-1]

        ws_send_text(conn, json.dumps({
            "v": 1, "type": "event", "sub": att_sub, "seq": 1, "cursor": f"{att_sub}_c2",
            "at": NOW_MS + 200,
            "delta": {
                "kind": "attention_upserted",
                "item": {
                    "id": "att_nl_delta",
                    "kind": "no_listener",
                    "node": WS1,
                    "since": NOW_MS + 200,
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

        # Reconnect preserves snapshot-backed no_listener and unsupported items.
        conns_before = len(run.fx.conns)
        frames_before = len(run.fx.frames)
        conn.shutdown(2)
        with run.fx.cond:
            assert run.fx.cond.wait_for(
                lambda: len(run.fx.conns) > conns_before and any(
                    f.get("type") == "subscribe" and f.get("scope", {}).get("kind") == "attention"
                    for f in run.fx.frames[frames_before:]
                ),
                timeout=8,
            )
            new_att_sub = next(
                f["sub"] for f in reversed(run.fx.frames[frames_before:])
                if f.get("type") == "subscribe" and f.get("scope", {}).get("kind") == "attention"
            )
            new_conn = run.fx.conns[-1]
        expect(snap_row).to_be_visible(timeout=5000)
        assert "attention_no_listener" in frames_of(run.fx, "hello")[-1]["capabilities"]
        expect(unknown_row).to_be_visible(timeout=5000)

        ws_send_text(new_conn, json.dumps({
            "v": 1, "type": "event", "sub": new_att_sub, "seq": 1, "cursor": f"{new_att_sub}_c2",
            "at": NOW_MS + 300,
            "delta": {
                "kind": "attention_cleared",
                "id": "att_nl_snap",
                "cleared_at": NOW_MS + 300,
            },
        }))
        expect(snap_row).to_have_count(0, timeout=5000)
        expect(unknown_row).to_be_visible(timeout=5000)
    finally:
        context.close()


def cell_close_classification(run):
    """4400 -> reload required (context/draft kept, 0 retries); non-lease 4401 -> sign-in (0 retries); lease 4401 & 1006 -> reconnect + cursor resume."""
    # 1. Malformed frame after admission -> 4400 reload required, 0 retries, context & draft kept
    context, page = open_lead(run)
    try:
        type_draft(page, "Draft kept across 4400")
        conns_before = len(run.fx.conns)
        ws_send_text(run.fx.conns[-1], "{not-json")
        expect(page.locator('[data-connection="Reload required"]')).to_be_visible(timeout=5000)
        expect(page.locator('[data-reload-required="true"]')).to_be_visible(timeout=5000)
        page.wait_for_timeout(1500)
        assert len(run.fx.conns) == conns_before, f"4400 must not reconnect: {len(run.fx.conns)} != {conns_before}"
        expect(page.locator("[data-draft]")).to_have_value("Draft kept across 4400")
        expect(page.locator("[data-stream]")).to_be_visible()
    finally:
        context.close()

    # 2. 4401 invalid credentials -> sign-in state, 0 retries
    run.fx.reset()
    context, page = open_lead(run, context=control_close_context(run))
    try:
        conns_before = len(run.fx.conns)
        close_control_with_queued_read(page, "invalid credentials")
        expect(page.get_by_role("link", name="Sign in again")).to_be_visible(timeout=5000)
        page.wait_for_timeout(1500)
        assert len(run.fx.conns) == conns_before, f"non-lease 4401 must not reconnect: {len(run.fx.conns)} != {conns_before}"
    finally:
        context.close()

    # 3. 4401 lease_expired -> reconnects with cursor resume
    run.fx.reset()
    context, page = open_lead(run, context=control_close_context(run))
    try:
        conns_before = len(run.fx.conns)
        frames_before = len(run.fx.frames)
        close_control_with_queued_read(page, "lease_expired")
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: len(run.fx.conns) > conns_before, timeout=5), "lease 4401 reconnect"
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "subscribe" and f.get("sub") == "fleet" and f.get("cursor") for f in run.fx.frames[frames_before:]),
                timeout=5,
            ), "lease 4401 cursor resume"
    finally:
        context.close()

    # 4. Network drop -> reconnects with cursor resume
    run.fx.reset()
    context, page = open_lead(run)
    try:
        conns_before = len(run.fx.conns)
        frames_before = len(run.fx.frames)
        run.fx.conns[-1].shutdown(2)
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: len(run.fx.conns) > conns_before, timeout=5), "network drop reconnect"
            assert run.fx.cond.wait_for(
                lambda: any(f.get("type") == "subscribe" and f.get("sub") == "fleet" and f.get("cursor") for f in run.fx.frames[frames_before:]),
                timeout=5,
            ), "network drop cursor resume"
    finally:
        context.close()


def cell_session_card_metadata(run):
    """3-line session card in Next picker, conversation header, and node view."""
    nodes = run.fx.nodes

    def card_nodes():
        rows = nodes()
        for node in rows:
            for entry in node["endpoints"]:
                if entry["descriptor"]["id"] == LEAD:
                    entry["descriptor"].pop("label", None)
                    entry["descriptor"]["summary_title"] = "Session Card Title"
                    entry["descriptor"]["model"] = "claude-sonnet-4-6"
                    entry["descriptor"]["effort"] = "high"
                    entry["descriptor"]["terminal"] = "herdr"
                    entry["descriptor"]["last_active_at"] = NOW - 30
                    entry["descriptor"]["context"] = {
                        "repo": "id:xmsg-design", "branch": "feat/cards", "pr": "873",
                        "updated_at": NOW, "generation": 1, "stale": False,
                    }
        return rows

    run.fx.nodes = card_nodes
    context, page = open_lead(run)
    try:
        row = page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']")
        expect(row.locator(".mc-session-name")).to_have_text("Session Card Title", timeout=5000)
        expect(row.locator("[data-session-context]")).to_contain_text("xmsg-design · feat/cards")
        expect(row.locator("[data-session-context]")).to_contain_text("PR #873")
        expect(row.locator("[data-session-meta]")).to_contain_text("claude · claude-sonnet-4-6 (high) · herdr")
        expect(page.locator(".mc-conv-head h2")).to_have_text("Session Card Title")
        expect(page.locator(".mc-session-origin")).to_contain_text("xmsg-design · feat/cards")
    finally:
        run.fx.nodes = nodes
        context.close()


def cell_real_descriptor_activity_and_cards(run):
    """Next picker, header, and node view render 3-line cards + hook-driven activity from a real collector descriptor shape."""
    nodes = run.fx.nodes

    def real_nodes():
        rows = nodes()
        for node in rows:
            for entry in node["endpoints"]:
                if entry["descriptor"]["id"] == LEAD:
                    entry["descriptor"] = {
                        "id": LEAD,
                        "node": WS1,
                        "kind": "instance",
                        "harness": "claude",
                        "state": "registered",
                        "transcript_page": "page_v1",
                        "source_at": NOW - 60,
                        "summary_title": "Orchestrator Real Descriptor",
                        "model": "claude-opus-4-7",
                        "effort": "high",
                        "terminal": "herdr",
                        "started_at": NOW - 300,
                        "last_active_at": NOW - 15,
                        "context": {
                            "repo": "id:xmsg-design",
                            "branch": "main",
                            "pr": "875",
                            "updated_at": NOW - 15,
                            "generation": 1,
                            "stale": False,
                        },
                        "activity": act("working", NOW, rev=1),
                    }
                    entry["activity"] = act("working", NOW, rev=1)
        return rows

    run.fx.nodes = real_nodes
    context, page = open_lead(run)
    try:
        row = page.locator(f".mc-session[data-session='{conv_key(WS1, LEAD)}']")
        expect(row.locator(".mc-session-name")).to_have_text("Orchestrator Real Descriptor", timeout=5000)
        expect(row.locator("[data-activity-badge]")).to_have_text("running")
        expect(row.locator("[data-session-context]")).to_contain_text("xmsg-design · main")
        expect(row.locator("[data-session-context]")).to_contain_text("PR #875")
        expect(row.locator("[data-session-meta]")).to_contain_text("claude · claude-opus-4-7 (high) · herdr")

        def real_ep(activity):
            return {
                "descriptor": {
                    "id": LEAD,
                    "node": WS1,
                    "kind": "instance",
                    "harness": "claude",
                    "state": "registered",
                    "transcript_page": "page_v1",
                    "source_at": NOW - 60,
                    "summary_title": "Orchestrator Real Descriptor",
                    "model": "claude-opus-4-7",
                    "effort": "high",
                    "terminal": "herdr",
                    "started_at": NOW - 300,
                    "last_active_at": NOW - 15,
                    "context": {
                        "repo": "id:xmsg-design",
                        "branch": "main",
                        "pr": "875",
                        "updated_at": NOW - 15,
                        "generation": 1,
                        "stale": False,
                    },
                    "activity": activity,
                },
                "activity": activity,
            }

        # Hook transitions: working -> idle -> blocked permission -> stale working
        run.fx.push({"kind": "endpoint_upserted", "node": WS1, **real_ep(act("idle", NOW + 1, rev=2))})
        expect(row.locator("[data-activity-badge]")).to_have_text("idle", timeout=5000)
        expect(page.locator(".mc-conv-head [data-session-status]")).to_have_text("idle")

        run.fx.push({"kind": "endpoint_upserted", "node": WS1, **real_ep({**act("blocked", NOW + 2, rev=3), "block": "permission"})})
        expect(row.locator("[data-activity-badge]")).to_have_text("needs permission", timeout=5000)
        expect(page.locator(".mc-conv-head [data-session-status]")).to_have_text("needs permission")

        stale_act = {"state": "working", "state_epoch": "e1", "incarnation": 1, "revision": 4, "changed_at": NOW - 2400, "fresh_at": NOW - 2400}
        run.fx.push({"kind": "endpoint_upserted", "node": WS1, **real_ep(stale_act)})
        expect(row.locator("[data-activity-badge]")).to_have_text("activity stale", timeout=5000)

        page.get_by_role("link", name="Nodes").click()
        expect(page.locator("[data-node-view]")).to_be_visible(timeout=5000)
        node_item = page.locator("[data-node-view] .mc-node-session", has_text="Orchestrator Real Descriptor")
        expect(node_item.locator("[data-session-context]")).to_contain_text("xmsg-design · main")
        expect(node_item.locator("[data-session-meta]")).to_contain_text("claude · claude-opus-4-7 (high) · herdr")
    finally:
        run.fx.nodes = nodes
        context.close()


def cell_context_occupancy(run: Run):
    """Context occupancy shows raw advertised % first, native % second, stale hatched, and unknown '—' (never 0%)."""
    run.fx.attest = True
    context, page = run.page(conv_hash(WS1, LEAD))
    try:
        conv = page.locator(f"[data-conversation='{conv_key(WS1, LEAD)}']")
        expect(conv).to_be_visible()
        with run.fx.cond:
            assert run.fx.cond.wait_for(lambda: WS1 in run.fx.exec_subs, timeout=8)
        # 1. UnavailableYet / absent -> '—', never 0% bar.
        row = exec_row("lead-session", 1, LEAD, None, bound(LEAD, run.fx.lead_incarnation))
        row["context_occupancy"] = {
            "basis": "unknown", "source": "none", "support": "unavailable_yet", "stale": False,
        }
        run.fx.exec[WS1]["sessions"] = [row]
        run.fx.push_exec(WS1)
        expect(conv.locator('[data-context-occupancy="unknown"]')).to_have_text("—", timeout=5000)

        # 2. Supported -> raw first (26%), native second (21%) in detail, 26% in list.
        row["context_occupancy"] = {
            "used_tokens": 52000, "window_tokens": 200000, "used_ratio": 0.26,
            "basis": "advertised", "source": "codex_token_usage", "support": "supported",
            "observed_at": NOW_MS, "received_at": NOW_MS, "stale": False,
            "native_used_ratio": 40000.0 / 188000.0, "native_basis": "codex_native_baseline",
        }
        run.fx.push_exec(WS1)
        detail_occ = conv.locator('[data-context-occupancy="supported"]')
        expect(detail_occ).to_be_visible(timeout=5000)
        expect(detail_occ).to_contain_text("26% · native 21%")
        row_occ = page.locator(f"[data-session='{conv_key(WS1, LEAD)}'] [data-context-occupancy='supported']")
        expect(row_occ).to_contain_text("26%")

        # 3. Stale -> marked stale.
        row["context_occupancy"]["stale"] = True
        run.fx.push_exec(WS1)
        expect(conv.locator('[data-context-occupancy="stale"]')).to_be_visible(timeout=5000)
    finally:
        context.close()


CELLS = {
    "close-classification": cell_close_classification,
    "real-descriptor-activity-and-cards": cell_real_descriptor_activity_and_cards,
    "session-card-metadata": cell_session_card_metadata,
    "claude-session-titles": cell_claude_session_titles,
    **{f"legacy-{view}": (lambda run, view=view: cell_legacy_forms(run, view)) for view in LEGACY_VIEWS},
    "legacy-bookmark-login": cell_legacy_bookmark_login,
    "legacy-back-forward": cell_legacy_back_forward,
    "legacy-revoked": cell_legacy_revoked,
    "lazy-workspace-cold-link": cell_lazy_workspace_cold_link,
    "next-account": cell_next_account,
    "next-workspace": cell_next_workspace,
    "workspace-live-recovery": cell_workspace_live_recovery,
    "workspace-pane-access": cell_workspace_pane_access,
    "workspace-pane-visibility": cell_workspace_pane_visibility,
    "workspace-pane-retry": cell_workspace_pane_retry,
    "next-restart": cell_next_restart,
    "next-launch": cell_next_launch,
    "live-transient-refusal-recovers": cell_live_transient_refusal_recovers,
    "live-stalled-watchdog-and-session-switch": cell_live_stalled_watchdog_and_session_switch,
    "live-forbidden-terminal-no-retry": cell_live_forbidden_terminal_no_retry,
    "sub-ack-dropped-recovers": cell_sub_ack_dropped_recovers,
    "sub-late-ack-ignored": cell_sub_late_ack_ignored,
    "sub-terminal-refusal-no-retry": cell_sub_terminal_refusal_no_retry,
    "sub-attention-dropped-recovers": cell_sub_attention_dropped_recovers,
    "traffic-graph": cell_traffic_graph,
    "exact-exchange": cell_exact_exchange,
    "node-view": cell_node_view,
    "older-page-reconnect-reissue": cell_older_page_reconnect_reissue,
    "older-page-session-legacy-reconnect": cell_older_page_session_legacy_reconnect,
    "catch-up-order": cell_catch_up_order,
    "catch-up-request": cell_catch_up_request,
    "catch-up-request-backscrolled": cell_catch_up_request_backscrolled,
    "catch-up-header": cell_catch_up_header,
    "catch-up-anchor": cell_catch_up_anchor,
    "backfill-not-live": cell_backfill_not_live,

    "executor-subscription-retry": cell_executor_subscription_retry,
    "compact": cell_compact,
    "interrupt-confirm": cell_interrupt_confirm,
    "interrupt-turn-replaced": cell_interrupt_turn_replaced,
    "merged-timeline": cell_merged_timeline,
    "merged-pages": cell_merged_pages,
    "anchored-history-window": cell_anchored_history_window,
    "selected-session-window": lambda run: cell_anchored_history_window(run, scoped=True),
    "empty-session-history": cell_empty_session_history,
    "selected-session-history": cell_selected_session_history,
    "cross-source-reply-transport-identity": cell_cross_source_reply_transport_identity,
    "both-verified-transport-identity": cell_both_verified_transport_identity,
    "both-codex-user-transport-identity": cell_both_codex_user_transport_identity,
    "both-mixed-generation-transport-identity": cell_both_mixed_generation_transport_identity,
    "both-legacy-transport-identity": cell_both_legacy_transport_identity,
    "both-transport-identity-no-transcript": cell_both_transport_identity_requires_transcript_grant,
    "selected-session-reconnect": cell_selected_session_reconnect,
    "control-recovery-clean": lambda run: cell_control_recovery(run, "clean"),
    "control-recovery-drop": lambda run: cell_control_recovery(run, "drop"),
    "control-recovery-silent": lambda run: cell_control_recovery(run, "silent"),
    "control-recovery-quiet": lambda run: cell_control_recovery(run, "quiet"),
    "mobile-continuity": cell_mobile_continuity,
    "mobile-continuity-ipad": lambda run: cell_mobile_continuity(run, 1536, 1152),
    "mobile-scope-narrows": cell_mobile_scope_narrows,
    "mobile-mask-snapshot": cell_mobile_mask_snapshot,
    "mobile-mask-resume": cell_mobile_mask_resume,
    "mobile-masked-transcript": cell_mobile_masked_transcript,
    "mobile-nonlease-expiry": cell_mobile_nonlease_expiry,
    "mobile-unproven-outgoing": cell_mobile_unproven_outgoing,
    "mobile-admission-refusal": cell_mobile_admission_refusal,
    "mobile-live-lane-continuity": cell_mobile_live_lane_continuity,
    "merged-follow-untimed-tail": cell_merged_follow_untimed_tail,
    "stop-confirm": cell_stop_confirm,
    "stop-unavailable": cell_stop_unavailable,
    "stop-replaced": cell_stop_replaced,
    "bodies": cell_bodies,
    "rate-limited": cell_rate_limited,
    "text-batch": cell_text_batch,
    "text-watchdog": cell_text_watchdog,
    "batch-text-limits": cell_batch_text_limits,
    "text-mixed-seqs": cell_text_mixed_sequences,
    "text-mixed-versions": cell_text_mixed_versions,
    "drag-select": cell_drag_select,
    "draft-focus": cell_draft_focus,
    "scroll-stable": cell_scroll_stable,
    "revoke": cell_revoke,
    "replacement": cell_replacement,
    "return-exact": cell_return_exact,
    "return-exact-delayed": cell_return_exact_delayed,
    "return-exact-reflow": cell_return_exact_reflow,
    "stuck-running-decays": cell_stuck_running_decays,
    "periodic-running-stays-green": cell_periodic_running_stays_green,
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
    "picker-active-first": cell_picker_active_first,
    "picker-attention": cell_picker_attention,
    "picker-host-filter": cell_picker_host_filter,
    "empty-opens-transcript": cell_empty_opens_transcript,
    "advertised-transcript-page": cell_advertised_transcript_page,
    "transcript-readonly": cell_transcript_readonly,
    "transcript-tail-anchor": cell_transcript_tail_anchor,
    "transcript-tail-retry": cell_transcript_tail_retry,
    "transcript-tail-legacy": cell_transcript_tail_legacy,
    "viewport-bodies": cell_viewport_bodies,
    "transcript-tail-underfill": cell_transcript_tail_underfill,
    "both-source-status": cell_both_source_status,
    "source-reason-touch": cell_source_reason_touch,
    "reply-page-overlap": cell_reply_page_overlap,
    "transcript-live": cell_transcript_live,
    "claude-live": cell_claude_live,
    "long-follow": cell_long_follow,
    "transcript-live-follow": cell_transcript_live_follow,
    "transcript-live-history": cell_transcript_live_history,
    "live-error-reason": cell_live_error_reason,
    "transcript-live-revoked": cell_transcript_live_revoked,
    "transcript-control-revoked": cell_transcript_control_revoked,
    "transcript-live-legacy": cell_transcript_live_legacy,
    "fold-reason-inline": cell_fold_reason_inline,
    "availability-words": cell_availability_words,
    "availability-words-delayed-read": cell_availability_words_delayed_read,
    "request-handoff": cell_request_handoff,
    "request-sanitized": cell_request_sanitized,
    "request-not-decidable": cell_request_not_decidable,
    "request-expired": cell_request_expired,
    "request-not-counted": cell_request_not_counted,
    "request-choice": cell_request_choice,
    "request-choice-reconnect": cell_request_choice_reconnect,
    "request-inbox-approval": cell_request_inbox_approval,
    "request-open-target": cell_request_open_target,
    "classic-request-open-target": cell_classic_request_open_target,
    "inline-unattested": cell_inline_unattested,
    "inline-attested": cell_inline_attested,
    "request-attested-handoff": cell_request_attested_handoff,
    "request-viewer": cell_request_viewer,
    "request-coverage": cell_request_coverage,
    "request-heartbeat-focus": cell_request_heartbeat_focus,
    "presentation-golden": cell_presentation_golden,
    "flag-omit-ref": cell_flag_omit_ref,
    "flag-decide": cell_flag_decide,
    "flag-review-details": lambda run: cell_flag_review_details(run, True),
    "flag-review-withdrawn": lambda run: cell_flag_review_details(run, False),
    "flag-changed-before-commit": cell_flag_changed_before_commit,
    "flag-mismatched-receipt": cell_flag_mismatched_receipt,
    "flag-next-approval": cell_flag_next_approval,
    "flag-drop-unknown": cell_flag_drop_unknown,
    "flag-lookup-transient-recovers": cell_flag_lookup_transient_recovers,
    "flag-outcomes": cell_flag_outcomes,
    "flag-revoke": cell_flag_revoke,
    "classic-label": cell_classic_label,
    "owner-label": cell_owner_label,
    "label-ambiguity": cell_label_ambiguity,
    "send-golden": cell_send_golden,
    "send-codex-agy": cell_send_codex_and_agy,
    "send-receipt": cell_send_receipt,
    "scoped-send-reply": cell_scoped_send_reply,
    "message-links": cell_message_links,
    "send-refused": cell_send_refused,
    "send-refused-keeps-draft": cell_send_refused_keeps_draft,
    "send-drop-unknown": cell_send_drop_unknown,
    "send-lookup-denied": cell_send_lookup_denied,
    "send-draft-survives": cell_send_draft_survives,
    "send-no-capability": cell_send_no_capability,
    "send-unavailable": cell_send_unavailable,
    "send-revoke": cell_send_revoke,
    "send-timeline": cell_send_timeline,
    "send-timeline-raw-first": cell_send_timeline_raw_first,
    "send-attribution-history": cell_send_attribution_history,
    "send-reconnect-lookup": cell_send_reconnect_lookup,
    "flag-binding-echo": cell_flag_binding_echo,
    "flag-epoch-replaced": cell_flag_epoch_replaced,
    "flag-no-summary": cell_flag_no_summary,
    "stream-filter-defaults": cell_stream_filter_defaults,
    "stream-filter-kinds": cell_stream_filter_kinds,
    "stream-filter-anchor": cell_stream_filter_anchor,
    "stream-filter-persist": cell_stream_filter_persist,
    "stream-filter-live-and-divider": cell_stream_filter_live_and_divider,
    "dot-tooltip": cell_dot_tooltip,
    "status-legend-toggles": cell_status_legend_toggles,
    "idle-vs-unknown-dot": cell_idle_vs_unknown_dot,
    "addr-live-label": cell_addr_live_label,
    "addr-historical-label": cell_addr_historical_label,
    "addr-service-name": cell_addr_service_name,
    "addr-unknown-short": cell_addr_unknown_short,
    "addr-masked-outside": cell_addr_masked_outside,
    "interrupt-refreshed-to-not-written": cell_interrupt_refreshed_to_not_written,
    "a11y-keyboard-and-roles": cell_a11y_keyboard_and_roles,
    "phone-portrait": cell_phone_portrait,
    "phone-landscape": cell_phone_landscape,
    "perf-150-sessions": cell_perf_150_sessions,
    "decision-history-reconnect": cell_decision_history_reconnect,
    "decision-history-fanout": cell_decision_history_fanout,
    "attention-no-listener": cell_attention_no_listener_snapshot_and_delta,
    "context-occupancy": cell_context_occupancy,
}
WEBKIT_CELLS = ("compact", "context-occupancy", "viewport-bodies", "stream-filter-live-and-divider", "transcript-tail-underfill", "long-follow", "close-classification", "real-descriptor-activity-and-cards", "session-card-metadata", "flag-review-details", "flag-review-withdrawn", "cross-source-reply-transport-identity", "claude-session-titles", *LEGACY_CELLS, "legacy-bookmark-login", "legacy-back-forward", "legacy-revoked", "lazy-workspace-cold-link", "next-account", "next-workspace", "workspace-pane-access", "workspace-pane-visibility", "next-restart", "next-launch", "mobile-continuity", "mobile-continuity-ipad", "traffic-graph", "node-view", "request-choice", "request-open-target", "request-inbox-approval", "decision-history-fanout", "older-page-reconnect-reissue", "older-page-session-legacy-reconnect", "catch-up-order", "catch-up-request", "catch-up-request-backscrolled", "catch-up-header", "catch-up-anchor", "transcript-live", "transcript-live-follow", "bodies", "return-exact", "return-exact-delayed", "return-exact-reflow", "host-switch", "draft-focus", "scroll-stable", "draft-tab-only",
                "same-address-replacement", "request-handoff", "request-not-decidable", "request-heartbeat-focus",
                "send-receipt", "scoped-send-reply", "send-draft-survives", "phone-portrait", "phone-landscape",
                "sub-ack-dropped-recovers", "sub-late-ack-ignored", "sub-terminal-refusal-no-retry", "sub-attention-dropped-recovers", "attention-no-listener",
                "live-transient-refusal-recovers", "live-stalled-watchdog-and-session-switch", "live-forbidden-terminal-no-retry")
# (mutant, cell it must fail, file relative to web/mc-next/src, exact text, replacement)
MUTANTS = [
    ("compact-filter", "compact", "app.tsx",
     "const shownTx = showHarness", "const shownTx = showXmsg && showHarness"),
    ("compact-marker", "compact", "../../mc-roster/src/harness-pages.ts",
     "if (markers.has(ev.marker.id)) return false;", ""),
    ("compact-capability", "compact", "reviews.tsx",
     'if (verb === "compact" && reasons.compact && pendingVerb !== verb) return null;', ""),
    ("compact-lookup", "compact", "client.ts",
     'if (op.target.command.verb === "compact" &&', 'if (false &&'),
    ("occupancy-hides-native", "context-occupancy", "app.tsx",
     "!compact && nativePct !== undefined", "false"),
    ("missing-body-shrinks", "viewport-bodies", "mc-next.css",
     ".mc-pending, .mc-msg:has([data-missing-body])", ".mc-pending"),
    ("close-4400-non-terminal", "close-classification", "client.ts",
     '        if (code === 4400) {\n          this.halted = true;\n          this.stopped = "reload";\n          this.store.reconnecting = false;',
     '        if (false && code === 4400) {\n          this.halted = true;\n          this.stopped = "reload";\n          this.store.reconnecting = false;'),
    ("close-non-lease-4401-retries", "close-classification", "client.ts",
     '          if (hadAdmission && reason === "lease_expired") {',
     '          if (hadAdmission) {'),
    ("session-card-ignores-summary-title", "session-card-metadata", "../../mc-roster/src/conversations.ts",
     '  const summary = descriptor.summary_title?.trim();\n  if (summary) return summary;',
     '  const summary = undefined;'),
    ("stale-working-shows-unknown", "real-descriptor-activity-and-cards", "../../mc-roster/src/status.ts",
     'return { status: "unknown", label: "activity stale", verifiedAt, detail: "activity report aged out" };',
     'return { status: "unknown", label: "unknown", verifiedAt, detail: "activity report aged out" };'),
    ("account-hides-reviewer-entry", "next-account", "app.tsx",
     'if (menu && target) target.replaceChildren', 'if (menu && target && !document.querySelector("[data-viewer]")) target.replaceChildren'),
    ("workspace-guesses-pane-from-backend", "workspace-pane-access", "workspace.tsx",
     "const canPane = !!row && client.canWatchPane(node);", 'const canPane = row?.backend === "tmux";'),
    ("workspace-follows-successor", "next-workspace", "workspace.tsx",
     'r.session_id === selection.session && r.generation === selection.generation',
     'r.session_id === selection.session'),
    ("restart-drops-receipt-key", "next-restart", "lifecycle-review.tsx",
     'type: "commit", request_id: op.key,', 'type: "commit",'),
    ("restart-accepts-a-different-generation", "next-restart", "lifecycle-review.tsx",
     'msg.request_id === op.key && reviewMatches(op.request, msg)',
     'msg.request_id === op.key && (op.request.verb === "replace" || reviewMatches(op.request, msg))'),
    ("launch-drops-receipt-key", "next-launch", "lifecycle-review.tsx",
     'type: "commit", request_id: op.key,', 'type: "commit",'),
    ("launch-filters-before-server", "next-launch", "lifecycle-review.tsx",
     'if (op || !actor || !online || !form.reportValidity()) return;',
     'if (!view?.commands?.includes("dispatch") || op || !actor || !online || !form.reportValidity()) return;'),
    ("live-transient-goes-terminal", "live-transient-refusal-recovers", "client.ts",
     'const retryable = TRANSIENT_LIVE.has(msg.code) || (msg.code === "not_found_or_denied" && stillAuthorized);',
     'const retryable = msg.code === "rate_limited" || (msg.code === "not_found_or_denied" && view.checkpoint !== undefined);'),
    ("sub-deadline-removed", "sub-ack-dropped-recovers", "client.ts",
     "this.executorRetry.track(node, id, () => {", "if (false) this.executorRetry.track(node, id, () => {"),
    ("graph-infers-hidden-endpoints", "traffic-graph", "traffic.tsx",
 "endpoints.has(r.from) && endpoints.has(r.to)", "true"),
    ("graph-channel-ignores-edge", "traffic-graph", "traffic.tsx",
     'channel\n      ? { kind: addressNode(from) && addressNode(to) ? "endpoint" : "node", from, to } : undefined', "undefined"),
    ("graph-exchange-follows-new-source-epoch", "traffic-graph", "traffic.tsx",
     'selectReceiptBody(client.store, row, row.to)?.kind !== "recipient" ||', ""),
    ("graph-configured-shows-observed-edges", "traffic-graph", "traffic.tsx",
     "const drawn = configured ? [] : routes.filter", "const drawn = routes.filter"),
    ("node-link-follows-replacement", "node-view", "app.tsx",
     " && (!exactRoute || exactConversationHash(c) === sectionHash)", ""),
    ("node-review-ignores-grant", "node-view", "node.tsx",
     ' && client.canDecide(c.node)', ""),
    ("node-review-follows-rebound-execution", "node-view", "routes.tsx",
     "nodeRequestKey(props.client, witnessed, row, props.now) === props.selectedKey", "true"),
    ("node-history-widens", "node-view", "client.ts",
     ' : { kind: "node", node },',
     ' : { kind: "fleet" },'),
    ("choice-prepare-ignores-current-request", "request-choice", "client.ts",
     'if (ui?.stage !== "form" || !this.choiceCurrent(ui) || !choiceSubmitReady(ui.form, ui.picks)) return;',
     'if (ui?.stage !== "form" || !choiceSubmitReady(ui.form, ui.picks)) return;'),
    ("choice-commit-ignores-current-turn", "request-choice", "client.ts",
     'if (!this.choiceCurrent(ui) || this.store.nowServerMs(Date.now()) >= ui.prepared.expires_at)',
     'if (this.store.nowServerMs(Date.now()) >= ui.prepared.expires_at)'),
    ("transcript-page-refuse-unknown", "advertised-transcript-page", "../../mc-roster/src/harness-pages.ts",
     '  if (d.transcript_page === "unavailable") return "page_unavailable";',
     '  if (!d.transcript_page || d.transcript_page === "unavailable") return "page_unavailable";'),
    ("transcript-page-hardcoded-harness", "advertised-transcript-page", "model.ts",
     "    const page = transcriptPageTarget(d, c.node);",
     '    const page = ["codex", "claude", "agy"].includes(d.harness) ? transcriptPageTarget(d, c.node) : "page_unavailable";'),
    ("cross-source-reply-as-ambiguous", "cross-source-reply-transport-identity", "app.tsx",
     "if (!group || !parent) return row;", "if (!group || !parent || group.length > 1) return row;"),
    ("both-ignore-verified-transport", "both-verified-transport-identity", "app.tsx",
     'client.has("reply_transport_ids")', 'client.has("reply_transport_ids_disabled")'),
    ("older-page-drop-on-suspend", "older-page-reconnect-reissue", "client.ts",
     "        retryPending: true,", "        retryPending: false,"),
    ("catch-up-miss-offscreen-request", "catch-up-request-backscrolled", "app.tsx",
 "else outside.add(key);", "else outside.delete(key);"),
    ("catch-up-tools-ungrouped", "catch-up-order", "app.tsx",
     "(rawTrace ? items : groupToolRows(items)).map", "items.map"),

    ("control-terminal-clean-close", "control-recovery-clean", "client.ts",
     "        } else {\n          if (hadAdmission) this.reconnectSoon();",
     "        } else if (code !== 1000) {\n          if (hadAdmission) this.reconnectSoon();"),
    ("control-no-liveness", "control-recovery-silent", "../../mc-roster/src/socket-retry.ts",
     'timeout("heartbeat timeout")', 'void socket'),
    ("mobile-keep-unproven-outgoing", "mobile-unproven-outgoing", "client.ts",
     "private hideUnprovenReads(): void {\n    this.sessionHistory = null;\n    this.clearSends();",
     "private hideUnprovenReads(): void {\n    this.sessionHistory = null;"),
    ("mobile-premature-subscribe", "mobile-continuity", "client.ts",
     '        this.emit("status");\n      },\n      onBinaryFrame:',
     '        if (this.nextId > 2) this.send({v: 1, type: "subscribe", id: this.nextId++, sub: "early", scope: {kind: "fleet"}});\n'
     '        this.emit("status");\n      },\n      onBinaryFrame:'),
    ("mobile-clear-archive-on-close", "mobile-continuity", "client.ts",
     "      this.suspendReads();", "      this.suspendReads();\n      this.harness = null;"),
    ("mobile-clear-on-lease-rotation", "mobile-continuity", "client.ts",
     '          if (hadAdmission && reason === "lease_expired") {\n            this.reconnectSoon();',
     '          if (hadAdmission && reason === "lease_expired") {\n            this.dropProtected("lease_expired");\n            this.reconnectSoon();'),
    ("mobile-ignore-narrowed-scope", "mobile-scope-narrows", "client.ts",
     "    this.store.restrictRetainedReads(proof, visible, textSourceCurrent, recipientCurrent, scopedRows);", ""),
    ("mobile-ignore-mask-proof", "mobile-mask-snapshot", "client.ts",
     "      const source = sources.get(node);", "      const source = sources.get(node) ?? oldSources.get(node);"),
    ("mobile-ready-before-replay", "mobile-mask-resume", "client.ts",
     "const complete = confirmed || legacySnapshot;",
     'const complete = confirmed || legacySnapshot || (msg.type === "subscribed" && msg.sub === "fleet" && msg.mode === "resume");'),
    ("mobile-retain-invalid-credentials", "mobile-nonlease-expiry", "client.ts",
     'if (hadAdmission && reason === "lease_expired")', 'if (hadAdmission)'),
    ("mobile-treat-partial-inventory-as-terminal", "mobile-live-lane-continuity", "client.ts",
     'TRANSIENT_LIVE.has(msg.code) || (msg.code === "not_found_or_denied" && stillAuthorized)',
     "TRANSIENT_LIVE.has(msg.code)"),
    ("mobile-ignore-admission-denial", "mobile-admission-refusal", "client.ts",
     'if ((await probeUpgradeAuth("/v1/mission-control/snapshot/fleet", true)) && !this.ws)', "if (false)"),
    ("long-text-as-identifier", "batch-text-limits", "../../mc-roster/src/protocol.ts",
     "const parsed = parseBoundedJson(raw, longTextOwners);", "const parsed = parseStrictJson(raw);"),
    ("interrupt-ignore-terminal-backend", "interrupt-confirm", "../../mc-roster/src/commands.ts",
     '  if (row.backend === "tmux") return "Terminal-backed session: interrupt is not supported.";\n', ""),
    ("interrupt-ignore-turn-review", "interrupt-turn-replaced", "../../mc-roster/src/commands.ts",
     '(request.verb !== "interrupt" || selector.turn_id === request.target.selector.turn_id)', "true"),
    ("phone-drawer-always-open", "phone-portrait", "mc-next.css",
     "  .mc-picker[data-drawer-closed] { display: none; }", "  .mc-picker[data-drawer-closed] { display: block; }"),
    ("phone-small-tap-targets", "phone-portrait", "mc-next.css",
     "  .mc-req-actions .mc-btn, .mc-send .mc-btn, [data-stop-session] .mc-btn, [data-interrupt-turn] .mc-btn { min-height: 2.75rem; min-width: 4.5rem; }",
     "  .mc-req-actions .mc-btn, .mc-send .mc-btn, [data-stop-session] .mc-btn, [data-interrupt-turn] .mc-btn { min-height: 1rem; min-width: 1rem; }"),
    ("phone-landscape-hides-composer", "phone-landscape", "mc-next.css",
     "@media (max-width: 47.99rem), (max-height: 30rem) {", "@media (max-width: 47.99rem) {"),
    ("perf-uncoalesced-data-emit", "perf-150-sessions", "client.ts",
     "    if (this.dataTimer !== null) return;", "    if (false && this.dataTimer !== null) return;"),
    ("a11y-no-focus-ring", "a11y-keyboard-and-roles", "mc-next.css",
 "  outline: 2px solid var(--accent);", "  outline: none;"),
    ('a11y-source-not-pressed', 'a11y-keyboard-and-roles', 'app.tsx', 'aria-pressed={filter === source}', 'aria-pressed={false}'),
    ('a11y-stream-no-live', 'a11y-keyboard-and-roles', 'app.tsx', 'class="mc-items" aria-live="polite" aria-relevant="additions"', 'class="mc-items"'),
    ("stop-without-binding-recheck", "stop-replaced", "client.ts",
     ' || !sameBinding(target.binding, state.target.binding)', ""),
    ("stop-without-grant", "stop-unavailable", "reviews.tsx",
     ' || !view?.commands?.includes(verb)', ""),
    ("stop-with-wrong-review", "stop-unavailable", "client.ts",
     "reviewMatches(state.target.command, msg)\n", "true\n"),
    ("claude-live-disabled", "claude-live", "model.ts",
 '(d.harness === "claude" && client.has("harness_live_claude"))', "false"),

    ("addr-live-skips-live-label", "addr-live-label", "../../mc-roster/src/projection.ts",
     "  if (live) return { text: live };", '  if (live) return { text: "outside your grant" };'),
    ("addr-historical-skips-retained", "addr-historical-label", "../../mc-roster/src/projection.ts",
     "  if (retained?.label?.trim()) {", "  if (false && retained?.label?.trim()) {"),
    ("addr-service-falls-back-short", "addr-service-name", "../../mc-roster/src/projection.ts",
     '  if (retained?.kind === "service" || (at >= 0 && local && !UUID_ADDR_PREFIX.test(local))) {',
     "  if (false) {"),
    ("addr-unknown-shows-outside", "addr-unknown-short", "../../mc-roster/src/projection.ts",
     "  return { text: at >= 0 ? `${shortLocal}@${node}` : shortLocal, title: address };",
     '  return { text: "outside your grant", title: address };'),
    ("addr-masked-ignores-hidden", "addr-masked-outside", "../../mc-roster/src/projection.ts",
     "  if (node && store.nodes.get(node)?.history_hidden === true) {", "  if (false) {"),
    ("older-retry-discards-rows", "transcript-tail-retry", "client.ts",
     "page: retryableHarnessPageError(msg.code) ? h.page : undefined", "page: undefined"),
    ('live-history-uses-tail-offset', 'transcript-live-history', 'app.tsx', 'offset: live.rows[0].offset', 'offset: live.checkpoint.offset'),
    ('tail-drop-scroll-anchor', 'transcript-tail-anchor', 'app.tsx',
     '    if (!anchor) {\n      box.scrollTop = this.followTop(box);',
     '    if (!anchor || (anchor.row.startsWith("tx:") && box.querySelector(`[data-harness-row="-43"]`))) {\n      box.scrollTop = this.followTop(box);'),
    ('tail-hide-legacy-label', 'transcript-tail-legacy', 'app.tsx', '<span> This node pages oldest-first. Opening at the newest transcript entry needs an updated node.</span>', 'null'),
    ("live-only-revoke", "transcript-live-revoked", "client.ts",
     'if (msg.code === "lease_expired") ws.close(4401, "lease_expired");\n          else this.loseAuthority(msg.code);',
     'if (msg.code === "lease_expired") ws.close(4401, "lease_expired");\n          else ws.close(1000, "transcript revoked");'),
    ('live-omit-checkpoint', 'transcript-live', 'client.ts', 'query: { session, checkpoint: view.checkpoint ?? null,', 'query: { session, checkpoint: null,'),
    ('live-ignore-source', 'transcript-live', 'client.ts', '    if (f.node !== view.node || f.session !== view.session) return;', '    if (false) return;'),
    ('live-reapply-replay', 'transcript-live', 'client.ts', 'const fresh = previous ? p.rows.filter((row) => row.offset > previous.offset) : p.rows;', 'const fresh = p.rows;'),
    ("live-follow-offscreen", "transcript-live-follow", "app.tsx",
     "    if (!box) return null;\n    if (box.scrollHeight",
     "    if (!box || this.props.live) return null;\n    if (box.scrollHeight"),
    ('legacy-auto-fallback', 'text-mixed-versions', 'model.ts', '    if (t.error === "unsupported") return { kind: "unsupported", job: { ...job, legacy: true } };', '    if (t.error === "unsupported") return { kind: "pending", job: { ...job, legacy: true } };'),
    ('legacy-retry-denied', 'text-mixed-versions', '../../mc-roster/src/projection.ts', '    if (msg.type === "error") item.code = msg.code;', '    if (msg.type === "error") item.code = "unsupported";'),
    ('legacy-wrong-reply', 'text-mixed-versions', '../../mc-roster/src/projection.ts', 'item.reply = msg.replies.find((reply) => reply.message_id === messageId && reply.seq === seq);', 'item.reply = msg.replies.length ? { ...msg.replies[0], seq } : undefined;'),
    ("trust-not-recorded", "bodies", "model.ts",
     '  if (!access.body) return { kind: "none", why: "this sign-in has no message_body grant" };',
     '  if (!access.body || row.available === "not_recorded") return { kind: "none", why: "not recorded" };'),
    ("batch-fanout", "text-batch", "client.ts",
     '    if (this.has("text_batch") && this.pumpBatch()) return;', '    if (false && this.pumpBatch()) return;'),
    ("whole-key-reply-error", "text-mixed-seqs", "model.ts",
     'const t = batch ? store.exactReplies.get(exactReplyKey(stage.node, row.message_id, row.reply_id))',
     'const t = batch ? (store.exactReplies.get(exactReplyKey(stage.node, row.message_id, row.reply_id)) ?? store.exactReplies.get(exactReplyKey(stage.node, row.message_id, 1)))'),
    ("capture-disabled-as-denied", "availability-words", "app.tsx",
     'capture_disabled: "the sender’s node does not keep message text",',
     'capture_disabled: "not found or denied for this sign-in",'),
    ("count-no-message", "availability-words", "model.ts",
     'row.rowKind === "message" && row.message_id && (row.from === id || row.to === id)',
     'row.rowKind === "message" && (row.from === id || row.to === id)'),
    ("batch-one-row", "text-batch", "client.ts", "const BATCH_ROWS = 100;", "const BATCH_ROWS = 1;"),
    ("rate-limit-as-unavailable", "rate-limited", "client.ts",
     '      if (this.textReads.retry(jobKey(f.job), msg.code)) {',
     '      if (msg.code !== "rate_limited" && this.textReads.retry(jobKey(f.job), msg.code)) {'),
    ("remount-on-heartbeat", "drag-select", "app.tsx",
     "<MessageList key={historyView.current} items={items}", "<MessageList key={Date.now()} items={items}"),
    ("composer-remount", "draft-focus", "app.tsx",
     "<Composer place={place}", "<Composer key={Date.now()} place={place}"),
    ("stick-to-bottom", "scroll-stable", "app.tsx",
     "      } else {\n        this.scrollToAnchor(anchor);\n      }",
     "      } else {\n        this.scrollToAnchor(null);\n      }"),
    ("revoke-as-reconnect", "revoke", "client.ts",
     "      } else if (code === 4403) {", "      } else if (false) {"),
    ("revoke-keeps-bodies", "scope-reset", "../../mc-roster/src/projection.ts",
     "    this.clearGrantScoped();\n    this.nodes.clear();\n", "    this.nodes.clear();\n"),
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
     "    this.ws = null;\n    this.store.wsOpen = false;\n    control?.close(4000, \"authority lost\");\n    this.readmit();\n",
     ""),
    ("bind-by-address", "same-address-replacement", "model.ts",
     "bindings.get(row.key)?.get(conv.id) === conv.generation", "bindings.get(row.key)?.has(conv.id)"),
    ("unknown-generation-resumes", "unknown-generation", "app.tsx",
     "  const unknown = conv.generation === 0;", "  const unknown = false;"),
    ("skip-principal-check", "other-principal", "model.ts",
     "  if (kept !== principal) forgetPlaces(tabPrincipal === principal);\n", ""),
    ("scope-change-keeps-text", "scope-reset", "../../mc-roster/src/projection.ts",
     "    this.clearGrantScoped();\n    this.nodes.clear();\n", "    this.nodes.clear();\n"),
    ("host-switch-drops-selection", "host-switch", "app.tsx",
     "host={host} onHost={setHost} />", "host={host} onHost={(v) => { setHost(v); window.location.hash = \"\"; }} />"),
    ("drop-after-switch", "async-after-switch", "app.tsx",
     "      store.channelReadingEarlier = false;\n      if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place);",
     "      store.channelReadingEarlier = false;\n      if (!unknown && client.epoch === epoch.current) savePlace(conv.key, place); client.epoch++;"),
    ("no-fold", "grant-denied", "app.tsx",
     '    if (!run.some((r) => r.text.kind === "none")) {', '    if (true) {'),
    ("fold-split-on-pending", "availability-words-delayed-read", "app.tsx",
     '    if (text.kind !== "pending") {\n      flush();\n      items.push({ kind: "msg", scope, row, text });',
     '    if (true) {\n      flush();\n      items.push({ kind: "msg", scope, row, text });'),
    ("ignore-notice-resize", "return-exact-delayed", "app.tsx",
     "      if (notices) this.resizeObserver.observe(notices);", ""),
    ("ignore-pinned-row-reflow", "return-exact-reflow", "app.tsx",
     '      if (!this.pinnedRows.has(row)) observer.observe(row, { box: "border-box" });', ""),
    ("snap-back-after-drag", "return-exact-delayed", "app.tsx",
     "  private onReaderInput = () => { this.adjusting = false; this.restoring = false; this.pinAnchor = false; this.pendingSendPin = null; this.syncPinnedRows(); };",
     "  private onReaderInput = () => { this.adjusting = false; this.restoring = false; this.pendingSendPin = null; };"),
    ("unguarded-scroll-to-anchor", "return-exact-delayed", "app.tsx",
     "    if (pixels) {\n"
     "      this.adjusting = true;\n"
     "      cancelAnimationFrame(this.adjustingFrame);\n"
     "      box.scrollTop += pixels;\n"
     "      this.adjustingTop = box.scrollTop;\n"
     "      this.adjustingFrame = requestAnimationFrame(() => { this.adjusting = false; this.adjustingTop = null; });\n"
     "    }",
     "    if (pixels) box.scrollTop += pixels;"),
    ("lost-contact-hidden", "lost-contact", "app.tsx",
 "  const stale = nodeIsStale(store, nv);", "  const stale = false;"),
    ("stale-running-stays-green", "stuck-running-decays", "../../mc-roster/src/status.ts",
     "    if (nowSecs !== undefined && nowSecs - act.fresh_at >= STALE_WORKING_SECS) {",
     "    if (false && nowSecs !== undefined && nowSecs - act.fresh_at >= STALE_WORKING_SECS) {"),
    ("working-always-decays", "periodic-running-stays-green", "../../mc-roster/src/status.ts",
     "    if (nowSecs !== undefined && nowSecs - act.fresh_at >= STALE_WORKING_SECS) {",
     "    if (true) {"),
    ("no-dot-tooltip", "dot-tooltip", "app.tsx",
     '        <span class={`mc-dot mc-dot-${c.status.status}`} role="img" aria-label={tip} title={tip} />',
     '        <span class={`mc-dot mc-dot-${c.status.status}`} aria-hidden="true" />'),
    ("legend-toggle-noop", "status-legend-toggles", "app.tsx",
     "          onClick={() => setShowLegend(!showLegend)}",
     "          onClick={() => {}}"),
    ("idle-same-as-unknown", "idle-vs-unknown-dot", "mc-next.css",
     ".mc-dot-unknown { background: transparent; border: 1.5px dashed var(--muted); }",
     ".mc-dot-unknown { background: var(--muted); }"),
    ("unavailable-as-empty", "empty-vs-unavailable", "app.tsx",
     "  else if (rows.length === 0) state =", "  else if (withText === 0) state ="),
    # the picker, the empty and fold states, the transcript
    ("everything-active", "picker-active-first", "model.ts",
     '(c.live ? active : inactive)', '(true ? active : inactive)'),
    ("picker-by-name", "picker-active-first", "model.ts",
     "last.get(b.key)! - last.get(a.key)! || a.name.localeCompare(b.name)", "a.name.localeCompare(b.name)"),
    ("attention-not-pinned", "picker-attention", "app.tsx",
     ", ...all.filter((c) => hasAttention(store, c)).map((c) => c.key)]", "]"),
    ("inactive-ignores-host", "picker-host-filter", "app.tsx",
     "  const { active, inactive } = pickerGroups(client.store, shown);",
     "  const { active } = pickerGroups(client.store, shown);\n"
     "  const { inactive } = pickerGroups(client.store, conversations);"),
    ('empty-stays-on-xmsg', 'empty-opens-transcript', 'app.tsx', 'const showHarness = filter !== "xmsg"', 'const showHarness = filter === "transcript"'),
    ('transcript-unlabelled', 'transcript-readonly', 'app.tsx', '"Harness transcript · read-only"', '"Transcript"'),
    ("reason-behind-click", "fold-reason-inline", "app.tsx",
     ' without text: {reason}{pending > 0 ? ` (pending ${pending})` : ""} · {first', " without text · {first"),
    ("code-word-missing", "availability-words", "app.tsx",
     '  internal: "Mission Control failed to read it",\n', ""),
    ("null-body-generic", "availability-words", "model.ts",
     '? "body:purged" : "body:not_recorded"', '? "body:not_recorded" : "body:not_recorded"'),
    # slice 2: requests in context
    ("address-match-counts", "request-handoff", "model.ts",
     "  return requests.some((r) => r.kind !== \"expired\" && !r.unattested);", "  return requests.some((r) => r.kind !== \"expired\");"),
    ("open-retargets-by-session", "classic-request-open-target", "../../mc-roster/src/render.ts",
     " &&\n              routed.generation === sess.generation) row.classList.add", ") row.classList.add"),
    ("no-gone-notice", "classic-request-open-target", "../../mc-roster/src/render.ts",
     "        panel.appendChild(gone);\n", ""),
    ("inline-summary-optional", "flag-no-summary", "model.ts",
     " && hasUsableAction(pa.action)", ""),
    ("inline-disabled", "inline-attested", "model.ts",
     "export const INLINE_DECIDE = true;", "export const INLINE_DECIDE = false;"),
    ("decide-permission-unchecked", "request-attested-handoff", "client.ts",
     'this.store.executors.get(node)?.commands?.includes("decide") === true', "true"),
    ("approval-ref-echo-unchecked", "flag-binding-echo", "client.ts",
     ' || param("approval_ref") !== d.target.approvalRef', ""),
    ("prepared-binding-replaced", "flag-epoch-replaced", "client.ts",
     "      sameBinding(row.binding, t.binding) && entry !== undefined &&", "      entry !== undefined &&"),
    ("no-needs-you-marker", "request-viewer", "app.tsx",
     "        {waiting.has(c.key)", "        {false && waiting.has(c.key)"),
    ("raw-action", "request-sanitized", "model.ts",
     "  return `${sanitize(action.subject, 160)}", "  return `${action.subject}"),
    ("choice-ignored", "request-choice", "model.ts",
     "      if (choice && r.turn_id && choice.expires_at * 1000 > serverNow) {", "      if (false) {"),
    ("attest-by-address", "inline-unattested", "model.ts",
     "  const b = row.binding;\n", "  if (row.address === entry.descriptor.id) return generationOf(entry);\n  const b = row.binding;\n"),
    ("attest-by-address-c6", "inline-attested", "model.ts",
     "  const b = row.binding;\n", "  if (row.address === entry.descriptor.id) return generationOf(entry);\n  const b = row.binding;\n"),
    ("any-executor-generation", "inline-attested", "model.ts",
     "  if (b.incarnation !== a.incarnation) return undefined;\n  return b.incarnation;\n", "  return a.incarnation;\n"),
    ("ignore-state-epoch", "inline-attested", "model.ts",
     "  if (b.state_epoch !== a.state_epoch) return undefined;\n", ""),
    ("first-seen-binding", "inline-attested", "model.ts",
     "  if (!b || !a || b.endpoint !== entry.descriptor.id) return undefined;\n",
     "  if (!a || (b?.endpoint ?? row.address) !== entry.descriptor.id) return undefined;\n"
     "  const seen = `${row.session_id}/${row.generation}`;\n"
     "  if (!FIRST_SEEN.has(seen)) FIRST_SEEN.set(seen, a.incarnation);\n"
     "  return FIRST_SEEN.get(seen) === a.incarnation ? a.incarnation : undefined;\n"
     "}\nconst FIRST_SEEN = new Map<string, number>();\nfunction unusedSeam(b: any, a: any): number | undefined {\n"),
    ("binding-echo-unchecked", "flag-binding-echo", "client.ts",
     "          !sameBinding(param(\"binding\"), d.target.binding) ||\n", ""),
    ("action-unchecked", "flag-changed-before-commit", "client.ts",
     " || !sameActionFields(action, d.target.action);", ";"),
    ("revoke-keeps-decision", "flag-revoke", "../../mc-roster/src/projection.ts",
     "    this.executorDecisions.clear();\n    this.selectedNode = null;\n", "    this.selectedNode = null;\n"),
    ("raw-tool-label", "request-sanitized", "model.ts",
     "`approval for the ${sanitize(pa.tool_label)} tool`", "`approval for the ${pa.tool_label} tool`"),
    ("handoff-without-ref", "request-not-decidable", "model.ts",
     "      else if (!pa?.approval_ref) out.push(", "      else if (false) out.push("),
    ("expired-counts", "request-expired", "model.ts",
     "      if (expiresAt !== undefined && expiresAt <= serverNow)", "      if (false)"),
    ("count-background-lost-unknown", "request-not-counted", "model.ts",
     '  if (status === "offline" || status === "unknown" || status === "background") return [];\n', ""),
    ("viewer-gets-actions", "request-viewer", "model.ts",
     'kind: client.viewer ? "waiting" : "answer",', 'kind: "answer",'),
    ("coverage-ignores-unread", "request-coverage", "model.ts",
     "  return { complete: unread.length === 0, unread };", "  return { complete: true, unread };"),
    ("request-card-remount", "request-heartbeat-focus", "app.tsx",
     'after={reviews ? <reviews.RequestCards client={client}',
     'after={reviews ? <reviews.RequestCards key={Date.now()} client={client}'),
    ("presentation-ref-optional", "flag-omit-ref", "client.ts",
     '      const unverifiable = param("approval_ref") === undefined;',
     '      const unverifiable = false;'),
    ("prepared-as-settled", "flag-decide", "client.ts",
     '    const id = this.controlSession.sendCommit(msg.request_id, msg.intent, msg.digest);\n'
     '    this.decideById.set(id, d);\n'
     '    this.decideByRequest.set(d.requestId, d);\n'
     '    this.store.executorDecisions.set(d.key, { state: "committing", choice: d.choice, requestId: d.requestId });\n',
     '    this.store.executorDecisions.set(d.key, { state: "admitted", choice: d.choice, requestId: d.requestId });\n'),
    ("approval-review-auto-commit", "flag-review-details", "client.ts",
     '} else if (this.has("approval_review_detail_v1")) {', '} else if (false) {'),
    ("commit-without-revalidate", "flag-changed-before-commit", "client.ts",
     "      const changed = !mismatch && !this.stillCurrent(d.target);", "      const changed = false;"),
    ("presentation-tool-unchecked", "flag-changed-before-commit", "client.ts",
     ' ||\n          param("tool_label") !== d.target.toolLabel', ""),
    ("receipt-id-unchecked", "flag-mismatched-receipt", "client.ts",
     "      if (byId && msg.request_id !== byId.requestId) return true;\n", ""),
    ("decision-per-generation", "flag-next-approval", "model.ts",
     "  return JSON.stringify([node, session, generation, approvalRef]);", "  return JSON.stringify([node, session, generation]);"),
    ("unknown-allows-retry", "flag-drop-unknown", "client.ts",
     ' || state === "admitted" || state === "effect_unknown";', ' || state === "admitted";'),
    ("no-reconcile", "flag-drop-unknown", "client.ts",
     "          this.reconcile();\n          this.reconcileSends();", "          this.reconcileSends();"),
    ("refused-as-unknown", "flag-outcomes", "client.ts",
     '      } else if (msg.outcome === "refused") {\n        this.decideByRequest.delete(msg.request_id);',
     '      } else if (msg.outcome === "refused_never") {\n        this.decideByRequest.delete(msg.request_id);'),
    # slice 3: send from the conversation
    ("reply-loses-receipted-parent", "scoped-send-reply", "app.tsx",
     'const parent = row.parent ?? (row.reply_id !== undefined ? row.message_id : undefined);',
     'const parent: string | undefined = undefined;'),
    ("send-prepared-as-sent", "send-receipt", "client.ts",
     '        this.setSend({ ...state, stage: "committing" });\n'
     '        this.controlSession.sendCommit(msg.request_id, msg.intent, msg.digest, undefined, commit);\n',
     '        this.setSend({ ...state, stage: "sent" });\n'),
    ("send-refused-as-unknown", "send-refused", "client.ts",
     '          this.setSend({ ...state, stage: "refused", resolution: msg.resolution_failure, code: msg.code ?? "denied" });',
     '          this.setSend({ ...state, stage: "unknown", resolution: msg.resolution_failure, code: msg.code ?? "denied" });'),
    ("send-clear-on-submit", "send-refused-keeps-draft", "app.tsx",
     "    if (text) this.props.client.sendMessage(this.props.conv, text);",
     '    if (text) { this.props.client.sendMessage(this.props.conv, text); this.box!.value = ""; this.props.place.draft = ""; }'),
    ("send-drop-as-not-sent", "send-drop-unknown", "client.ts",
     'if (state.stage === "preparing") this.setSend({ ...state, stage: "refused", code: "local_connection_lost" });',
     'if (state.stage === "preparing" || state.stage === "committing") this.setSend({ ...state, stage: "refused", code: "local_connection_lost" });'),
    ("send-clear-any-draft", "send-draft-survives", "app.tsx",
     '    if (el && el.value.trim() === state.text) {\n      el.value = "";\n      resizeDraft(el);\n    }\n'
     '    if (place.draft.trim() === state.text) place.draft = "";',
     '    if (el) { el.value = ""; resizeDraft(el); }\n    place.draft = "";'),
    ("send-ignore-capability", "send-no-capability", "client.ts",
     '    if (!this.has("send") || !this.has("commands")) return "unavailable";\n', ""),
    ("send-unavailable-generic", "send-unavailable", "app.tsx",
     "  unavailable: `${UNAVAILABLE} right now; try again shortly`,\n", ""),
    ("send-revoke-keeps-send", "send-revoke", "client.ts",
     '    this.sends.clear();\n    this.outgoing.clear();', '    /* retain protected outgoing sends */'),    ("send-revoke-drops-draft", "send-revoke", "app.tsx",
     "        forgetPlaces(true);", "        forgetPlaces();"),
    ("send-outgoing-hidden", "send-timeline", "app.tsx",
     "outgoing.filter((send) => !observed.has(send))", "outgoing.filter((send) => false)"),
    ("send-outgoing-duplicate", "send-timeline", "app.tsx",
     "outgoing.filter((send) => !observed.has(send))", "outgoing"),
    ("send-early-observation-duplicates", "send-timeline", "app.tsx",
     "if (pending && !pending.messageId && sendBusy(pending.stage)) return [];",
     "if (false) return [];"),
    ("send-raw-row-loses-label", "send-timeline-raw-first", "app.tsx",
     "localSendAlias: send.alias", "localSendAlias: undefined"),
    ("send-actor-key-by-name", "send-attribution-history", "app.tsx",
     "data-outgoing-actor={actor?.key}", "data-outgoing-actor={actor?.name}"),
    ("send-skip-reconnect-lookup", "send-reconnect-lookup", "client.ts",
     '  private reconcileSends(): void {',
     '  private reconcileSends(): void { return;'),
    ("send-pending-as-unknown", "send-receipt", "client.ts",
     'msg.code === "outcome_unknown"', 'msg.code === "outcome_unknown" || msg.code === "pending"'),
    ("filter-meta-on-by-default", "stream-filter-defaults", "model.ts",
     "  xmsgMeta: false,", "  xmsgMeta: true,"),
    ('filter-tx-ignored', 'stream-filter-kinds', 'app.tsx', 'showHarness && filters[transcriptFilterKey(ev)]', 'showHarness'),
    ("filter-xmsg-ignored", "stream-filter-kinds", "app.tsx",
     "    const want = row.reply_id !== undefined ? filters.xmsgReply : filters.xmsgSend;", "    const want = true;"),
    ("timeline-follow-dom-bottom", "merged-follow-untimed-tail", "app.tsx",
     'if (!row || !outgoingText && row === row.parentElement?.lastElementChild) return limit;', 'return limit;'),
    ("timeline-jump-dom-bottom", "merged-follow-untimed-tail", "app.tsx",
     "this.followKey = this.state.newEntry;", "this.followKey = null;"),
    ('timeline-sort-by-lane', 'merged-timeline', 'app.tsx', 'compareDisplay(displayKey(a), displayKey(b)));', 'a.kind.localeCompare(b.kind) || compareDisplay(displayKey(a), displayKey(b)));'),
    ('filter-untimed-jumps-ahead', 'stream-filter-live-and-divider', 'app.tsx', 'Number.isFinite(ms) ? ms : Infinity', 'Number.isFinite(ms) ? ms : 0'),
    ('timeline-advance-past-pending-lane', 'merged-timeline', 'app.tsx', 'const provisional = store.reconnecting || xmsgUnresolved || harnessUnresolved;', 'const provisional = xmsgUnresolved;'),
    ("filter-no-persist", "stream-filter-persist", "model.ts",
     "    localStorage.setItem(FILTER_KEY, JSON.stringify(filters));", ""),
    ("filter-anchor-no-fallback", "stream-filter-anchor", "app.tsx",
     "      ? [...all.slice(idx + 1), ...all.slice(0, idx).reverse()]", "      ? []"),
]


def serve(assets, roster=REPO / "assets/mc-roster"):
    fx = Fixture(assets, roster)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fx))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return fx, server, f"http://127.0.0.1:{server.server_address[1]}"


def fatal(reason, code=70):
    # A dead dispatcher can spin forever in context.close(), even during exception unwinding.
    os.write(2, f"FATAL mc-next: {reason}\n".encode())
    os._exit(code)


def disconnected(_browser):
    fatal("browser disconnected")


def launch(p, engine, chromium):
    if engine == "webkit":
        browser = p.webkit.launch(timeout=30000)
    else:
        browser = p.chromium.launch(executable_path=chromium, args=["--no-sandbox"], timeout=30000)
    browser.on("disconnected", disconnected)
    return browser


def close_browser(browser, server):
    browser.remove_listener("disconnected", disconnected)
    if not browser.is_connected():
        fatal("browser disconnected")
    browser.close()
    server.shutdown()
    server.server_close()
    signal.alarm(0)


def arm_deadline(engine, phase):
    signal.signal(signal.SIGALRM, lambda *_: fatal(f"{engine} {phase} exceeded 90s", 124))
    signal.alarm(90)


def run_cells(p, args, assets, names, viewport, roster=REPO / "assets/mc-roster"):
    arm_deadline(args.engine, "startup")
    fx, server, origin = serve(assets, roster)
    browser = launch(p, args.engine, args.chromium)
    failed = []
    try:
        for name in names:
            arm_deadline(args.engine, f"cell {name}")
            fx.reset()
            fx.attest = name.startswith("flag-")
            try:
                CELLS[name](Run(browser, origin, fx, viewport))
                print(f"PASS {name} [{args.engine} {viewport['width']}x{viewport['height']}]", flush=True)
            except Exception as e:  # noqa: BLE001
                failed.append(name)
                print(f"FAIL {name}: {type(e).__name__}: {str(e)[:600]}", flush=True)
                if not args.mutants:
                    traceback.print_exc()
    finally:
        close_browser(browser, server)
    return failed


def screenshots(p, args, assets, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    signal.alarm(90)
    fx, server, origin = serve(assets)
    browser = launch(p, args.engine, args.chromium)
    try:
        viewport = DESKTOP if args.engine == "chromium" else IPAD_PORTRAIT
        label = "desktop-1440x900" if args.engine == "chromium" else "ipad-portrait-webkit-approx-1032x1376"
        for scheme in ("light", "dark"):
            signal.alarm(90)
            fx.reset()
            fx.extra_history = [{"kind": "exchange", "node": BOX, "event": event(
                700 + j, NOW - 40 + j, "message_recorded", AUDIT, LEAD, f"m-audit-x{j}", "not_recorded")} for j in range(2)]
            context = browser.new_context(viewport=viewport, color_scheme=scheme)
            run = Run(browser, origin, fx, viewport)
            context, page = open_lead(run, context=context)
            live(run, "m-g2", LEAD, BUILD, 950)
            page.locator(".mc-text").filter(has_text=GEN2_TEXT).wait_for(timeout=5000)
            click_session_option(page, page.locator("[data-filter='xmsgMeta']"))
            page.locator("[data-fold] summary").first.click()
            page.locator("[data-draft]").fill("Synthetic draft: rerun module 11 with the new closure check.")
            page.wait_for_timeout(600)
            path = out / f"mc-next-{label}-{scheme}.png"
            page.screenshot(path=str(path))
            print(f"screenshot {path}", flush=True)
            context.close()
    finally:
        close_browser(browser, server)


def build_mutant(name, edits, workdir: Path) -> Path:
    """Builds web/mc-next with each (file, exact text, replacement) edit applied in order."""
    # copyfile, not copy2: under Nix the source is a read-only store path.
    shutil.copytree(REPO / "web", workdir / "web", copy_function=shutil.copyfile)
    for fname, find, replace in edits:
        target = workdir / "web/mc-next/src" / fname
        src = target.read_text()
        if src.count(find) != 1:
            raise SystemExit(f"mutant {name}: anchor found {src.count(find)} times in {fname}")
        target.write_text(src.replace(find, replace))
    out = workdir / "assets"
    subprocess.run(["node", str(workdir / "web/mc-next/build.mjs"), "--out-dir", str(out)], check=True,
                   stdout=subprocess.DEVNULL, timeout=60)
    if any(fname.startswith("../../mc-roster/") for fname, _, _ in edits):
        # The current client too, built in the copy (its build writes assets/ and src/ under its root).
        (workdir / "src/mission_control").mkdir(parents=True, exist_ok=True)
        subprocess.run(["node", str(workdir / "web/mc-roster/build.mjs")], check=True, stdout=subprocess.DEVNULL, timeout=60)
    return out


def roster_of(assets: Path) -> Path:
    built = assets.parent / "assets/mc-roster"
    return built if built.is_dir() else REPO / "assets/mc-roster"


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
    signal.signal(signal.SIGALRM, lambda *_: fatal("cell or cleanup deadline exceeded", 124))
    with sync_playwright() as p:
        # Playwright has a browser event but no public driver-pipe EOF event.
        transport = p._impl_obj._connection._transport
        transport.on_error_future.add_done_callback(lambda _: fatal("Playwright connection closed"))
        if args.mutants:
            for name, _, fname, find, _ in MUTANTS:
                hits = (REPO / "web/mc-next/src" / fname).read_text().count(find)
                if hits != 1:
                    raise SystemExit(f"mutant {name}: anchor found {hits} times in {fname}")
            survived = []
            for name, cell, fname, find, replace in MUTANTS:
                edits = [(fname, find, replace)]
                with tempfile.TemporaryDirectory() as tmp:
                    assets = build_mutant(name, edits, Path(tmp))
                    failed = run_cells(p, args, assets, [cell], DESKTOP, roster_of(assets))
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
    from browser_run import supervise

    if sys.argv[1:2] == ["--supervised"]:
        del sys.argv[1]
        main()
    else:
        sys.exit(supervise([sys.executable, __file__, "--supervised", *sys.argv[1:]]))
