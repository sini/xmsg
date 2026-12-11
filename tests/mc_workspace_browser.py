#!/usr/bin/env python3
"""Mission Control Workspace view: browser cells over the Conversations view's synthetic fleet.

Every name, id and message here is synthetic. With --screenshots DIR it also writes the preview
at phone, tablet portrait, tablet landscape and desktop, dark and light, for an owner and a viewer.
"""

import argparse
import http.server
import json
import re
import sys
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mc_conversations_browser as convo  # noqa: E402
from mc_conversations_browser import (  # noqa: E402
    BOX, BUILD, LAP, NOLABEL, NOW, NOW_MS, OPS, ORCH, QUIET, REVIEW, TRAVEL, UUID_RE, WS1, Fixture, act, endpoint,
    make_handler,
)

# One session whose node reports no activity for it: the view must say unknown, not guess.
SILENT = f"6c7d8e90-6666-4c2d-8a41-0b5d2e7f9c16@{WS1}"
_base_nodes = convo.nodes
# "default": one blocker, a stale laptop, one unreported session. "quiet": no blocker, the same gaps.
# "healthy": no blocker and every session reporting.
MODE = {"fleet": "default"}


def nodes():
    out = _base_nodes()
    silent = endpoint(SILENT, WS1, "claude", "scratch-notes-g7", None)
    del silent["activity"]
    out[0]["endpoints"].append(silent)
    # The stale laptop's last report was a blocked session: stale is never shown as attention.
    out[2]["endpoints"][0]["activity"] = act("blocked", NOW - 2400, block="input")
    if MODE["fleet"] != "default":
        out[1]["endpoints"][1]["activity"] = act("idle", NOW - 120)
    if MODE["fleet"] == "replaced":
        # fleet-ops-e2's execution was replaced: a new generation registered under a new address, same label.
        out[1]["endpoints"][1] = endpoint(OPS_NEXT, BOX, "claude", "fleet-ops-e2", act("idle", NOW - 30))
    if MODE["fleet"] == "revoked":
        del out[1]["endpoints"][1]
    if MODE["fleet"] == "healthy":
        silent["activity"] = act("idle", NOW - 60)
        out[2].update(status="healthy", delivery="live", last_source_at=NOW_MS - 3000)
        for ep in out[2]["endpoints"]:
            ep["activity"] = act("idle", NOW - 60)
    return out


class fleet:
    """Serve another synthetic fleet shape for the length of a `with` block."""

    def __init__(self, mode):
        self.mode = mode

    def __enter__(self):
        MODE["fleet"] = self.mode

    def __exit__(self, *_):
        MODE["fleet"] = "default"


convo.nodes = nodes


def with_approval(ref):
    """The buildbox executor holding an approval for fleet-ops-e2: decidable here only with a reference."""
    pending = {"tool_label": "Bash", "expires_at": NOW + 300, **({"approval_ref": ref} if ref else {})}
    return {**convo.EXECUTOR, "sessions": [*convo.EXECUTOR["sessions"], {
        "session_id": "ops-session", "generation": 1, "team_id": "ops", "harness": "claude",
        "repo_identity": "example/ops", "base_revision": "b" * 40, "state": "awaiting_approval",
        "attention": {"state": "awaiting_approval", "stop_reason": None, "not_supported": [], "refused_permissions": 0,
                      "pending_approval": pending},
        "ready": True, "address": OPS, "observed_at": NOW_MS - 1000, "backend": "tmux",
    }]}


DECIDABLE = with_approval("ar-1")
OPS_NEXT = f"4d5e6f70-7777-4f08-b6e1-3d7a0c9f2e62@{BOX}"
REPLACED = {**convo.EXECUTOR, "sessions": [*convo.EXECUTOR["sessions"], {
    "session_id": "ops-session", "generation": 2, "team_id": "ops", "harness": "claude",
    "repo_identity": "example/ops", "base_revision": "b" * 40, "state": "working",
    "attention": {"state": "working", "stop_reason": None, "not_supported": [], "refused_permissions": 0},
    "ready": True, "address": OPS_NEXT, "observed_at": NOW_MS - 1000, "backend": "tmux",
}]}
UNAVAILABLE = with_approval(None)
OPS_DECISION = f"{BOX}:ops-session:1"


class WorkspaceFixture(Fixture):
    def __init__(self, assets):
        super().__init__(assets)
        self.extra_caps = []

    def reply(self, conn, msg):
        if not self.extra_caps and MODE["fleet"] == "default":
            return super().reply(conn, msg)
        send = convo.ws_send_text

        def adjusted(c, text):
            frame = json.loads(text)
            if frame.get("type") == "hello":
                frame["capabilities"] += self.extra_caps
            if "attention" in frame and MODE["fleet"] != "default":
                frame["attention"] = [a for a in frame["attention"] if a.get("endpoint") != OPS and
                                      (MODE["fleet"] != "healthy" or a["kind"] != "node_stale")]
            send(c, json.dumps(frame))
        convo.ws_send_text = adjusted
        try:
            super().reply(conn, msg)
        finally:
            convo.ws_send_text = send


class executor:
    """Serve a different synthetic executor snapshot for the length of a `with` block."""

    def __init__(self, snapshot):
        self.snapshot = snapshot

    def __enter__(self):
        self.saved, convo.EXECUTOR = convo.EXECUTOR, self.snapshot

    def __exit__(self, *_):
        convo.EXECUTOR = self.saved


def key(node, eid):
    return json.dumps([node, eid], separators=(",", ":"))


def pane_for(node, eid):
    return json.dumps(["agent", node, eid], separators=(",", ":"))


def open_page(browser, origin, hash_="#/workspace", **ctx):
    context = browser.new_context(**ctx)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{origin}/{hash_}", wait_until="domcontentloaded")
    page.wait_for_selector("[data-mc-workspace] [data-ws-agent]", state="attached", timeout=8000)
    page.errors = errors
    return context, page


def agent(page, node, eid):
    return page.locator(f".mc-ws-rail [data-ws-agent='{key(node, eid)}']")


def box(page, selector):
    """Measure in one DOM read: the page re-renders every second, so a located element can detach."""
    return page.evaluate("""s => { const e = document.querySelector(s); if (!e) return null;
        const r = e.getBoundingClientRect(); return { x: r.x, y: r.y, width: r.width, height: r.height }; }""", selector)


def pane_is(page, node, eid):
    expect(page.locator(".mc-ws-pane")).to_have_attribute("data-pane-for", pane_for(node, eid))


def cell_shared_selection(browser, origin, fx):
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{BUILD}")
    try:
        pane_is(page, BOX, BUILD)
        expect(page.locator(".mc-ws-thread")).to_have_attribute("data-timeline-for", pane_for(BOX, BUILD))
        agent(page, WS1, ORCH).click()
        pane_is(page, WS1, ORCH)
        assert f"#/workspace/agent/{WS1}/" in page.url, page.url
        page.locator("[data-mc-view='conversations']").click()
        expect(page.locator(".mc-convo-main")).to_have_attribute("data-timeline-for", pane_for(WS1, ORCH))
        assert f"#/conversations/agent/{WS1}/" in page.url, page.url
        page.locator(".mc-convo-rail [data-agent]").filter(has_text="fleet-ops-e2").click()
        page.locator("[data-mc-view='workspace']").click()
        pane_is(page, BOX, OPS)
        page.reload(wait_until="domcontentloaded")
        pane_is(page, BOX, OPS)
        page.goto(f"{origin}/#/fleet/agent/{BOX}/{BUILD}", wait_until="domcontentloaded")
        expect(page.locator("[data-session-panel='endpoint'] h2")).to_have_text("nix-config-b5")
        page.locator("[data-mc-view='workspace']").click()
        pane_is(page, BOX, BUILD)
        for sel in (".mc-ws-rail", ".mc-ws-tabs", ".mc-ws-pane-head"):
            text = page.locator(sel).inner_text()
            assert not UUID_RE.search(text), f"UUID visible in {sel}: {text[:400]}"
        assert not page.errors, page.errors
    finally:
        context.close()


def cell_host_kept(browser, origin, fx):
    """The host workspace and the session survive a round trip through another view."""
    context, page = open_page(browser, origin)
    try:
        page.locator(".mc-ws-host[data-workspace='buildbox']").click()
        agent(page, BOX, BUILD).click()
        page.locator("[data-mc-view='conversations']").click()
        expect(page.locator(".mc-convo-main")).to_have_attribute("data-timeline-for", pane_for(BOX, BUILD))
        page.locator("[data-mc-view='workspace']").click()
        expect(page.locator(".mc-ws-host[data-workspace='buildbox']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(2)
        pane_is(page, BOX, BUILD)
    finally:
        context.close()


def cell_needs_in_list(browser, origin, fx):
    """Each row says what the session needs, in plain words, with how fresh that is."""
    context, page = open_page(browser, origin)
    try:
        want = {
            (WS1, ORCH): ("working", "Working"),
            (BOX, BUILD): ("background", "Waiting on background work"),
            (WS1, REVIEW): ("idle", "Idle"),
            (BOX, OPS): ("answer", "Still open: permission request"),
            (LAP, TRAVEL): ("lost", "Lost contact"),
            (WS1, SILENT): ("unknown", "No activity reported"),
        }
        for (node, eid), (need, text) in want.items():
            row = agent(page, node, eid)
            expect(row).to_have_attribute("data-need", need)
            expect(row.locator(".mc-ws-need")).to_have_text(re.compile("^" + re.escape(text) + r"( · \d+[smh])?$"))
        expect(page.locator("[data-fleet-freshness]")).to_have_text(
            re.compile(r"^8 sessions on 3 hosts · newest report \d+s ago · 2 lost contact · 1 not reporting activity$"))
    finally:
        context.close()


def cell_states(browser, origin, fx):
    context, page = open_page(browser, origin)
    try:
        want = {
            (WS1, ORCH): ("running", r"^running, verified 3\ds ago$"),
            (BOX, BUILD): ("background", r"^awaiting background work, verified 2\ds ago$"),
            (WS1, REVIEW): ("idle", r"^idle, verified 5m ago$"),
            (BOX, OPS): ("needs_human", r"^needs permission, verified 2m ago$"),
            (LAP, TRAVEL): ("offline", r"^stale since \d\d:\d\d UTC \(40m ago\)$"),
            (WS1, SILENT): ("unknown", r"^activity unavailable \(this node has not reported activity\)$"),
        }
        for (node, eid), (state, text) in want.items():
            item = agent(page, node, eid)
            expect(item).to_have_attribute("data-session-status", state)
            item.click()
            line = page.locator(".mc-ws-pane-head [data-session-status]")
            expect(line).to_have_attribute("data-session-status", state)
            expect(line).to_have_text(re.compile(text))
            verified = line.get_attribute("data-verified-at")
            assert (verified is None) == (state == "unknown"), (state, verified)
        work = page.locator("[data-background-work]")
        expect(work).to_have_attribute("data-background-work", "1")
        expect(work).to_have_text("1 running · 1 awaiting background work")
        agent(page, WS1, ORCH).click()
        expect(page.locator("[data-task]")).to_have_text("Task: Conversations preview")
        agent(page, WS1, REVIEW).click()
        expect(page.locator("[data-task]")).to_have_attribute("data-task", "unknown")
    finally:
        context.close()


def cell_not_blockers(browser, origin, fx):
    """Idle, background work and lost contact are never blockers; a stale session's last report is shown apart."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{LAP}/{TRAVEL}")
    try:
        pane_is(page, LAP, TRAVEL)
        expect(page.locator("[data-needs-jump]")).to_have_attribute("data-needs-jump", "1")
        expect(page.locator(".mc-ws-row-blocked")).to_have_count(1)
        expect(page.locator(".mc-ws-pane [data-request-card]")).to_have_count(0)
        expect(page.locator("[data-last-observed]")).to_have_text("last observed needs input")
        for node, eid in ((BOX, BUILD), (WS1, REVIEW), (WS1, ORCH), (WS1, SILENT)):
            agent(page, node, eid).click()
            expect(page.locator(".mc-ws-pane [data-request-card]")).to_have_count(0)
    finally:
        context.close()


def cell_needs_jump(browser, origin, fx):
    """The needs-a-human count is a focusable jump: it filters the list, opens the session, focuses its card."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
    try:
        jump = page.locator("[data-needs-jump]")
        jump.focus()
        page.keyboard.press("Enter")
        expect(jump).to_have_attribute("aria-pressed", "true")
        pane_is(page, BOX, OPS)
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(1)
        expect(page.locator("[data-others]")).to_be_hidden()  # strict filter above phone width
        expect(page.locator("[data-fleet-freshness]")).to_contain_text("Showing 1 of 8 sessions")
        page.wait_for_timeout(1200)  # focus survives the once-a-second re-render
        assert page.evaluate("document.activeElement.dataset.requestCard") == "", "focus is not on the request card"
        page.locator("[data-needs-jump]").click()
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(8)
    finally:
        context.close()


def cell_decide_one_click(browser, origin, fx):
    """An approval this browser can decide is one click from the list into its Requests row."""
    with executor(DECIDABLE):
        context, page = open_page(browser, origin)
        try:
            expect(agent(page, BOX, OPS)).to_have_attribute("data-need", "decide")
            expect(agent(page, BOX, OPS).locator(".mc-ws-need")).to_contain_text("Needs your decision: approval for Bash")
            decide = page.locator(f"[data-row-decide='{key(BOX, OPS)}']")
            decide.focus()
            page.keyboard.press("Enter")
            expect(page.locator("[data-mc-view='requests']")).to_have_attribute("aria-pressed", "true")
            row = page.locator(f"[data-executor-request='{OPS_DECISION}']")
            expect(row).to_have_class(re.compile(r"\bmc-request-selected\b"))
            page.wait_for_timeout(1200)  # focus survives the once-a-second re-render
            assert page.evaluate("document.activeElement.dataset.decideAction") == "approve", "focus is not on Approve"
            # Back in the Workspace, the executor selection still names the same session.
            page.locator("[data-mc-view='workspace']").click()
            pane_is(page, BOX, OPS)
            expect(page.locator(".mc-ws-pane [data-request-cta]")).to_have_attribute("data-request-cta", "decide")
        finally:
            context.close()


def cell_answer_in_session(browser, origin, fx):
    """With no decision surface, the row and card say the request is still open and is answered in the session."""
    for snapshot in (convo.EXECUTOR, UNAVAILABLE):
        with executor(snapshot):
            context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}")
            try:
                expect(page.locator(f"[data-row-decide='{key(BOX, OPS)}']")).to_have_count(0)
                expect(page.locator(f"[data-row-answer='{key(BOX, OPS)}']")).to_have_text("Answer in the session (still open)")
                card = page.locator(".mc-ws-pane [data-request-card]")
                expect(card).to_have_count(1)
                expect(card.locator("[data-request-cta]")).to_have_text(
                    "Still open. Mission Control cannot answer this request: answer it in the session.")
                expect(card).to_contain_text(re.compile(r"verified \d+[sm] ago"))
                expect(page.locator(".mc-ws-thread .mc-request-banner")).to_have_count(0)
            finally:
                context.close()


def cell_sources(browser, origin, fx):
    """The live transcript and the xmsg conversation are labelled as separate sources."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
    try:
        transcript = page.locator(".mc-ws-pane [data-source='transcript']")
        expect(transcript.locator(".mc-ws-source")).to_have_text("Live transcript")
        expect(transcript.locator("[data-attachment-fallback]")).to_have_attribute("data-attachment-fallback", "read-only")
        expect(transcript.locator("[data-attachment-fallback]")).to_have_text(
            "Not available for this session: transcript access is not granted to this browser.")
        xmsg = page.locator(".mc-ws-pane [data-source='xmsg']")
        expect(xmsg.locator(".mc-ws-source")).to_contain_text("xmsg conversation")
        expect(xmsg.locator(".mc-bubble").first).to_be_visible()
        expect(page.locator(".mc-ws-pane pre, .mc-ws-pane .mc-pane")).to_have_count(0)
        expect(page.locator(".mc-ws-pane [data-capability='terminal_input']")).to_have_attribute("data-available", "false")
    finally:
        context.close()
    fx.extra_caps = ["harness_transcript"]
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
    try:
        expect(page.locator("[data-source='transcript'] [data-attachment-fallback]")).to_have_attribute(
            "data-attachment-fallback", "fleet")
    finally:
        fx.extra_caps = []
        context.close()


def cell_empty_thread(browser, origin, fx):
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{QUIET}")
    try:
        expect(page.locator(".mc-ws-thread [data-empty-state='none']")).to_have_text(
            "No messages visible to you for release-notes-d4. New ones appear here as they arrive.")
    finally:
        context.close()


def cell_composer_owner_claude(browser, origin, fx):
    """The #597 composer, same gate: an owner at a Claude session with the server's `send`."""
    fx.send_mode = "admit"
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
    try:
        composer = page.locator(".mc-ws-pane form[data-composer='send']")
        expect(composer).to_have_count(1)
        page.get_by_label("Message xmsg-design-2a").fill("Status of the workspace preview?")
        before = len(fx.frames)
        page.locator("[data-action='Send message']").click()
        expect(composer.locator("[data-send-state]")).to_have_attribute("data-send-state", "replied", timeout=6000)
        sent = [f for f in fx.frames[before:] if f.get("type") in ("prepare", "commit")]
        assert [f["type"] for f in sent] == ["prepare", "commit"], sent
        assert sent[0]["verb"] == "send" and sent[0]["target"]["endpoint"] == ORCH, sent[0]
        for node, eid in ((WS1, REVIEW), (LAP, NOLABEL)):
            agent(page, node, eid).click()
            expect(page.locator(".mc-ws-pane form[data-composer='send'], .mc-ws-pane textarea")).to_have_count(0)
            expect(page.locator(".mc-ws-pane [data-composer]")).to_have_text(
                "Read-only: sending from Mission Control is not available yet.")
        assert not page.errors, page.errors
    finally:
        fx.send_mode = None
        context.close()


def cell_composer_viewer(browser, origin, fx):
    fx.send_mode, fx.viewer = "admit", True
    before = len(fx.frames)
    try:
        with executor(DECIDABLE):
            context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
            try:
                pane_is(page, WS1, ORCH)
                page.wait_for_timeout(1200)
                expect(page.locator(".mc-ws-pane [data-composer], .mc-ws-pane textarea")).to_have_count(0)
                expect(page.locator(".mc-ws-thread [data-empty-state='hidden']")).to_contain_text("observers do not receive")
                expect(page.locator("[data-task]")).to_have_attribute("data-task", "hidden")
                # A viewer sees who is waiting, never a decision or an instruction to answer.
                expect(agent(page, BOX, OPS)).to_have_attribute("data-need", "waiting")
                expect(page.locator("[data-row-decide], [data-row-answer]")).to_have_count(0)
                assert not [f for f in fx.frames[before:] if f.get("verb") == "send"]
            finally:
                context.close()
    finally:
        fx.send_mode, fx.viewer = None, False


def cell_keyboard(browser, origin, fx):
    context, page = open_page(browser, origin)
    try:
        agent(page, WS1, ORCH).focus()
        page.keyboard.press("ArrowDown")
        page.keyboard.press("Enter")
        first = json.loads(page.evaluate("document.activeElement.dataset.wsAgent"))
        pane_is(page, *first)
        agent(page, BOX, BUILD).click()
        tabs = page.locator("[role='tab']")
        expect(tabs).to_have_count(2)
        page.locator("[role='tab'][aria-selected='true']").focus()
        page.keyboard.press("ArrowLeft")
        pane_is(page, *first)
        page.wait_for_timeout(1200)  # focus survives the once-a-second re-render
        assert page.evaluate("document.activeElement.getAttribute('role')") == "tab"
        page.keyboard.press("Delete")
        expect(tabs).to_have_count(1)
        pane_is(page, BOX, BUILD)
    finally:
        context.close()


def cell_portrait(browser, origin, fx):
    """Portrait tablet: no rail, a 44px picker, a full-width pane; the tab strip keeps the current tab whole."""
    context, page = open_page(browser, origin, viewport={"width": 820, "height": 1180}, has_touch=True)
    try:
        expect(page.locator(".mc-ws-rail")).to_be_hidden()
        picker = page.locator("[data-ws-picker]")
        expect(picker).to_be_visible()
        for name in (REVIEW, QUIET, SILENT, ORCH):
            picker.tap()
            expect(page.locator(".mc-ws-rail")).to_be_visible()
            agent(page, WS1, name).tap()
            pane_is(page, WS1, name)
            expect(page.locator(".mc-ws-rail")).to_be_hidden()
        expect(page.locator("[data-ws-back]")).to_be_hidden()
        heights = page.locator("[data-ws-picker], [role='tab'], .mc-ws-host, [data-needs-jump]").evaluate_all(
            "bs => bs.map(b => b.getBoundingClientRect().height)")
        assert min(heights) >= 44, heights
        pane = box(page, ".mc-ws-pane")
        assert pane["width"] >= 820 - 2 * 24 - 2, pane
        page.wait_for_timeout(300)
        strip, cur = page.evaluate("""() => {
            const s = document.querySelector('.mc-ws-tabs').getBoundingClientRect();
            const c = document.querySelector('.mc-ws-tabwrap-current').getBoundingClientRect();
            return [[s.left, s.right], [c.left, c.right]];
        }""")
        assert strip[0] - 1 <= cur[0] and cur[1] <= strip[1] + 1, (strip, cur)
        assert page.evaluate("document.querySelector('.mc-ws-tabs').scrollWidth > document.querySelector('.mc-ws-tabs').clientWidth")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "horizontal page scroll"
        # Filtered, the picker still lists every other session one tap away, as on a phone.
        page.locator("[data-needs-jump]").tap()
        pane_is(page, BOX, OPS)
        picker.tap()
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(1)
        expect(page.locator("[data-others]")).to_be_visible()
        agent(page, WS1, REVIEW).tap()
        pane_is(page, WS1, REVIEW)
    finally:
        context.close()


def cell_phone(browser, origin, fx):
    """Phone: one pane at a time, with a clear way back to every session."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}",
                              viewport={"width": 390, "height": 844}, has_touch=True)
    try:
        pane_is(page, BOX, OPS)
        expect(page.locator(".mc-ws-pane")).to_be_visible()
        expect(page.locator(".mc-ws-rail")).to_be_hidden()
        expect(page.locator(".mc-ws-bar")).to_be_hidden()
        expect(page.locator("[data-ws-picker]")).to_be_hidden()
        back = page.locator("[data-ws-back]")
        expect(back).to_have_text("← Back to sessions")
        assert box(page, "[data-ws-back]")["height"] >= 44
        back.tap()
        expect(page.locator(".mc-ws-rail")).to_be_visible()
        expect(page.locator(".mc-ws-pane")).to_be_hidden()
        rail = box(page, ".mc-ws-rail")
        assert rail["width"] >= 390 - 2 * 10 - 2, rail
        agent(page, WS1, REVIEW).tap()
        pane_is(page, WS1, REVIEW)
        expect(page.locator(".mc-ws-rail")).to_be_hidden()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "horizontal page scroll at 390"
        # Sessions opened by link (one hash change renders twice) still bring their tab into view.
        for target in (f"{BOX}/{BUILD}", f"{WS1}/{ORCH}"):
            page.goto(f"{origin}/#/workspace/agent/{target}")
        pane_is(page, WS1, ORCH)
        page.wait_for_timeout(300)
        strip, cur = page.evaluate("""() => {
            const s = document.querySelector('.mc-ws-tabs').getBoundingClientRect();
            const c = document.querySelector('.mc-ws-tabwrap-current').getBoundingClientRect();
            return [[s.left, s.right], [c.left, c.right]];
        }""")
        assert strip[0] - 1 <= cur[0] and cur[1] <= strip[1] + 1, ("current tab clipped", strip, cur)
    finally:
        context.close()


def cell_phone_back_keeps_filters(browser, origin, fx):
    """Phone: Back keeps the filter and the selection, Clear filters is one tap, and any session is one tap away."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}",
                              viewport={"width": 390, "height": 844}, has_touch=True)
    try:
        page.locator("[data-ws-back]").tap()
        jump = page.locator("[data-needs-jump]")
        jump.tap()
        pane_is(page, BOX, OPS)
        page.locator("[data-ws-back]").tap()
        expect(jump).to_have_attribute("aria-pressed", "true")
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(1)
        expect(page.locator("[data-clear-filters]")).to_be_visible()
        # A session the filter hides is still one tap away.
        agent(page, WS1, REVIEW).tap()
        pane_is(page, WS1, REVIEW)
        page.locator("[data-ws-back]").tap()
        jump.tap()  # filter off
        expect(page.locator("[data-clear-filters]")).to_have_count(0)
        # The same with a host selected.
        page.locator(".mc-ws-host[data-workspace='buildbox']").tap()
        agent(page, BOX, BUILD).tap()
        pane_is(page, BOX, BUILD)
        page.locator("[data-ws-back]").tap()
        expect(page.locator(".mc-ws-host[data-workspace='buildbox']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(2)
        agent(page, WS1, QUIET).tap()
        pane_is(page, WS1, QUIET)
        page.locator("[data-ws-back]").tap()
        clear = page.locator("[data-clear-filters]")
        expect(clear).to_be_visible()
        assert box(page, "[data-clear-filters]")["height"] >= 44
        clear.tap()
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(8)
        expect(page.locator("[data-clear-filters]")).to_have_count(0)
        # Back never dropped the selection: a wider screen shows the same session.
        assert f"#/workspace/agent/{WS1}/" in page.url, page.url
        page.set_viewport_size({"width": 1180, "height": 820})
        pane_is(page, WS1, QUIET)
        expect(page.locator(".mc-ws-pane")).to_be_visible()
    finally:
        context.close()


def cell_honest_emptiness(browser, origin, fx):
    """No verified request is not "nobody is waiting" while a session is lost or unknown; no flag is invented."""
    with fleet("quiet"):
        context, page = open_page(browser, origin, f"#/workspace/agent/{LAP}/{TRAVEL}")
        try:
            none = page.locator("[data-needs-jump]")
            expect(none).to_have_attribute("data-needs-jump", "0")
            expect(none).to_have_attribute("data-visibility", "incomplete")
            expect(none).to_have_text("No verified requests")
            expect(page.locator("[data-visibility-hint]")).to_have_text(
                "3 sessions are not reporting, so a request there would not show")
            expect(page.locator(".mc-ws-row-blocked, [data-request-card], [data-row-decide], [data-row-answer]")).to_have_count(0)
            expect(agent(page, LAP, TRAVEL)).to_have_attribute("data-need", "lost")
            expect(agent(page, WS1, SILENT)).to_have_attribute("data-need", "unknown")
            # The shared banner follows the same rule.
            sessions = page.locator(".mc-banner [data-signal='sessions']")
            expect(sessions).to_have_attribute("data-signal-state", "incomplete")
            expect(sessions).to_contain_text("8, no verified requests")
            expect(page.locator(".mc-banner [data-signal-detail='sessions']")).to_contain_text(
                "3 not reporting, so a request there would not show")
        finally:
            context.close()
    with fleet("healthy"):
        context, page = open_page(browser, origin)
        try:
            none = page.locator("[data-needs-jump]")
            expect(none).to_have_attribute("data-visibility", "complete")
            expect(none).to_have_text("No one is waiting on a person")
            expect(page.locator("[data-visibility-hint]")).to_have_count(0)
            expect(page.locator("[data-fleet-freshness]")).to_have_text(re.compile(r"^8 sessions on 3 hosts · newest report \d+s ago$"))
            sessions = page.locator(".mc-banner [data-signal='sessions']")
            expect(sessions).to_have_attribute("data-signal-state", "ok")
            expect(sessions).to_contain_text("8, none need a human")
        finally:
            context.close()


def cell_keyboard_focus_visible(browser, origin, fx):
    """Keyboard selection leaves focus on a control that is on screen, now and after the next render."""
    where = """() => { const e = document.activeElement;
        if (!e || e === document.body) return null;
        return { keys: Object.keys(e.dataset), visible: e.offsetParent !== null }; }"""

    def focus_on(page, attr):
        for moment in ("immediately", "after a render"):
            got = page.evaluate(where)
            assert got and got["visible"] and attr in got["keys"], (moment, got)
            page.wait_for_timeout(1300)

    # Tablet portrait: open the picker from the keyboard, Tab to a session, Enter.
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}", viewport={"width": 820, "height": 1180})
    try:
        page.locator("[data-ws-picker]").focus()
        page.keyboard.press("Enter")
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.dataset.wsAgent") is not None
        page.keyboard.press("Enter")
        expect(page.locator(".mc-ws-rail")).to_be_hidden()
        focus_on(page, "wsPicker")
    finally:
        context.close()
    # Phone: select from the list, then go back.
    context, page = open_page(browser, origin, "#/workspace", viewport={"width": 390, "height": 844})
    try:
        agent(page, BOX, BUILD).focus()
        page.keyboard.press("Enter")
        pane_is(page, BOX, BUILD)
        focus_on(page, "wsBack")
        page.keyboard.press("Enter")
        expect(page.locator(".mc-ws-rail")).to_be_visible()
        focus_on(page, "wsAgent")
    finally:
        context.close()
    # Wide: focus stays on the selected rail row.
    context, page = open_page(browser, origin, "#/workspace", viewport={"width": 1440, "height": 900})
    try:
        agent(page, BOX, BUILD).focus()
        page.keyboard.press("Enter")
        pane_is(page, BOX, BUILD)
        focus_on(page, "wsAgent")
        assert page.evaluate("document.activeElement.dataset.wsAgent") == key(BOX, BUILD)
    finally:
        context.close()
def cell_return_point(browser, origin, fx):
    """Landing with no link returns an owner to the conversation they last had open, on desktop and phone."""
    for viewport in ({"width": 1440, "height": 900}, {"width": 390, "height": 844}):
        context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{BUILD}", viewport=viewport)
        try:
            pane_is(page, BOX, BUILD)
            page.goto(f"{origin}/", wait_until="domcontentloaded")
            pane_is(page, BOX, BUILD)
            expect(page.locator("[data-mc-view='workspace']")).to_have_attribute("aria-pressed", "true")
            expect(page.locator(".mc-ws-pane [data-source='xmsg']")).to_be_visible()
            assert f"#/workspace/agent/{BOX}/" in page.url, page.url
        finally:
            context.close()
    # A browser with no memory keeps the default view; a remembered session the grant no longer shows is not opened.
    context = browser.new_context()
    page = context.new_page()
    try:
        page.goto(f"{origin}/", wait_until="domcontentloaded")
        page.wait_for_selector("[data-mc-conversations]", timeout=8000)
        page.evaluate(f"localStorage.setItem('mc.workspace.lastSession', '#/workspace/agent/{BOX}/gone%40{BOX}')")
        page.goto(f"{origin}/?again", wait_until="domcontentloaded")
        expect(page.locator("[data-mc-view='workspace']")).to_have_attribute("aria-pressed", "true")
        expect(page.locator(".mc-ws-pane [data-empty-state]")).to_have_attribute("data-empty-state", "none")
    finally:
        context.close()


def cell_return_after_request(browser, origin, fx):
    """The remembered conversation is the one opened last, also from Requests, and never its replacement."""
    saved = "localStorage.getItem('mc.workspace.lastSession')"
    context = browser.new_context()
    page = context.new_page()
    try:
        with executor(DECIDABLE):
            page.goto(f"{origin}/#/workspace/agent/{WS1}/{REVIEW}", wait_until="domcontentloaded")
            pane_is(page, WS1, REVIEW)
            page.goto(f"{origin}/#/requests", wait_until="domcontentloaded")
            page.locator(f"[data-executor-request='{OPS_DECISION}'] [data-open-conversation]").click()
            pane_is(page, BOX, OPS)
            expect(page.locator(".mc-ws-pane")).to_be_visible()
            page.goto(f"{origin}/?again", wait_until="domcontentloaded")
            pane_is(page, BOX, OPS)
            assert page.evaluate(saved) == f"#/workspace/agent/{BOX}/{OPS.replace('@', '%40')}", page.evaluate(saved)
        # The execution was replaced (new generation, new address, same label): the memory does not follow it.
        with fleet("replaced"), executor(REPLACED):
            page.goto(f"{origin}/?replaced", wait_until="domcontentloaded")
            expect(page.locator("[data-mc-view='workspace']")).to_have_attribute("aria-pressed", "true")
            expect(agent(page, BOX, OPS_NEXT)).to_have_count(1)  # the replacement is on screen, not selected
            expect(agent(page, BOX, OPS_NEXT)).to_have_attribute("aria-current", "false")
            expect(page.locator(".mc-ws-pane [data-empty-state]")).to_have_attribute("data-empty-state", "none")
            assert "/agent/" not in page.url, page.url
        # The session is gone from the grant: the memory opens nothing and reveals nothing.
        page.evaluate(f"localStorage.setItem('mc.workspace.lastSession', '#/workspace/agent/{BOX}/{OPS.replace('@', '%40')}')")
        with fleet("revoked"):
            page.goto(f"{origin}/?revoked", wait_until="domcontentloaded")
            expect(page.locator("[data-mc-view='workspace']")).to_have_attribute("aria-pressed", "true")
            expect(page.locator(".mc-ws-pane [data-empty-state]")).to_have_attribute("data-empty-state", "none")
            expect(agent(page, BOX, OPS)).to_have_count(0)
    finally:
        context.close()


def cell_host_switch_keeps_selection(browser, origin, fx):
    """Switching host never drops the selected session, from the keyboard or on a phone."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}")
    try:
        host = page.locator(".mc-ws-host[data-workspace='workstation']")
        host.focus()
        page.keyboard.press("Enter")
        expect(host).to_have_attribute("aria-pressed", "true")
        expect(page.locator(".mc-ws-groups [data-ws-agent]")).to_have_count(4)
        pane_is(page, BOX, OPS)
        page.locator("[data-mc-view='conversations']").click()
        page.locator("[data-mc-view='workspace']").click()
        pane_is(page, BOX, OPS)
        expect(host).to_have_attribute("aria-pressed", "true")
    finally:
        context.close()
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}", viewport={"width": 390, "height": 844}, has_touch=True)
    try:
        page.locator("[data-ws-back]").tap()
        page.locator(".mc-ws-host[data-workspace='workstation']").tap()
        assert f"#/workspace/agent/{BOX}/" in page.url, page.url
        # The selected session stays one tap away under Other sessions, still marked current.
        current = page.locator(f"[data-others] [data-ws-agent='{key(BOX, OPS)}']")
        expect(current).to_have_attribute("aria-current", "true")
        current.tap()
        pane_is(page, BOX, OPS)
    finally:
        context.close()


def cell_request_one_hop(browser, origin, fx):
    """A verified request opens in its session's conversation in one hop, and is decided through Requests."""
    with executor(DECIDABLE):
        context = browser.new_context()
        page = context.new_page()
        try:
            page.goto(f"{origin}/#/requests", wait_until="domcontentloaded")
            row = page.locator(f"[data-executor-request='{OPS_DECISION}']")
            expect(row).to_be_visible(timeout=8000)
            row.locator("[data-open-conversation]").click()
            expect(page.locator("[data-mc-view='workspace']")).to_have_attribute("aria-pressed", "true")
            pane_is(page, BOX, OPS)
            expect(page.locator(".mc-ws-pane [data-source='xmsg']")).to_be_visible()
            cta = page.locator(".mc-ws-pane [data-request-cta='decide']")
            cta.focus()
            page.keyboard.press("Enter")
            expect(row).to_have_class(re.compile(r"\bmc-request-selected\b"))
            page.wait_for_timeout(1200)
            assert page.evaluate("document.activeElement.dataset.decideAction") == "approve"
            before = len(fx.frames)
            page.keyboard.press("Enter")
            page.wait_for_timeout(500)
            decided = [f for f in fx.frames[before:] if f.get("type") == "prepare" and f.get("verb") == "decide"]
            assert decided and "ops-session" in json.dumps(decided[0]), fx.frames[before:]
            # A blocked session reported by attention opens the same way.
            page.goto(f"{origin}/#/requests", wait_until="domcontentloaded")
            page.locator("[data-request-id='att-ops'] [data-open-conversation]").click()
            pane_is(page, BOX, OPS)
        finally:
            context.close()
        context = browser.new_context(viewport={"width": 390, "height": 844})
        page = context.new_page()
        try:
            page.goto(f"{origin}/#/requests", wait_until="domcontentloaded")
            page.locator(f"[data-executor-request='{OPS_DECISION}'] [data-open-conversation]").click()
            pane_is(page, BOX, OPS)
            expect(page.locator(".mc-ws-pane")).to_be_visible()
            expect(page.locator("[data-ws-back]")).to_be_visible()
        finally:
            context.close()


# 13-inch iPad in CSS pixels. WebKit at this viewport with touch approximates Safari on the iPad; it is not the device.
IPAD_PORTRAIT = {"width": 1032, "height": 1376}
IPAD_LANDSCAPE = {"width": 1376, "height": 1032}


def cell_ipad_portrait(browser, origin, fx):
    """iPad portrait, approximated by WebKit at the 13-inch viewport with touch (not hardware).

    A verified request opens its exact conversation and is decided through Requests (this proves the
    existing decide prepare is sent, not that the decision settles); hosts switch and come back; the
    device rotates and back; a reopen returns to the conversation; keyboard focus stays visible.
    """
    with executor(DECIDABLE):
        context = browser.new_context(viewport=IPAD_PORTRAIT, has_touch=True)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        try:
            page.goto(f"{origin}/#/requests", wait_until="domcontentloaded")
            row = page.locator(f"[data-executor-request='{OPS_DECISION}']")
            expect(row).to_be_visible(timeout=10000)
            row.locator("[data-open-conversation]").tap()
            pane_is(page, BOX, OPS)
            expect(page.locator(".mc-ws-pane [data-source='xmsg']")).to_be_visible()
            expect(page.locator(".mc-ws-rail")).to_be_visible()  # portrait iPad keeps the host rail
            page.locator(".mc-ws-pane [data-request-cta='decide']").tap()
            expect(row).to_have_class(re.compile(r"\bmc-request-selected\b"))
            before = len(fx.frames)
            row.locator("[data-decide-action='approve']").tap()
            page.wait_for_timeout(600)
            decided = [f for f in fx.frames[before:] if f.get("type") == "prepare" and f.get("verb") == "decide"]
            assert decided and "ops-session" in json.dumps(decided[0]), fx.frames[before:]
            # Switch hosts and come back: the conversation stays selected.
            page.locator("[data-mc-view='workspace']").tap()
            pane_is(page, BOX, OPS)
            page.locator(".mc-ws-host[data-workspace='workstation']").tap()
            pane_is(page, BOX, OPS)
            page.locator(".mc-ws-host[data-workspace='']").tap()
            expect(agent(page, BOX, OPS)).to_have_attribute("aria-current", "true")
            if getattr(fx, "shots", None):
                page.evaluate("window.scrollTo(0, 0)")
                page.screenshot(path=str(fx.shots / "ipad-webkit-approx-portrait-1032x1376.png"), full_page=True)
            # Rotate to landscape and back.
            page.set_viewport_size(IPAD_LANDSCAPE)
            pane_is(page, BOX, OPS)
            expect(page.locator(".mc-ws-rail")).to_be_visible()
            if getattr(fx, "shots", None):
                page.evaluate("window.scrollTo(0, 0)")
                page.screenshot(path=str(fx.shots / "ipad-webkit-approx-landscape-1376x1032.png"), full_page=True)
            page.set_viewport_size(IPAD_PORTRAIT)
            pane_is(page, BOX, OPS)
            # Reopen with no link: the same conversation.
            page.goto(f"{origin}/?reopen", wait_until="domcontentloaded")
            pane_is(page, BOX, OPS)
            # Keyboard (a hardware keyboard on the iPad): the jump moves focus to the visible request card.
            page.locator("[data-needs-jump]").focus()
            page.keyboard.press("Enter")
            for moment in ("immediately", "after a render"):
                got = page.evaluate("""() => { const e = document.activeElement;
                    return e && e !== document.body ? { card: e.dataset.requestCard !== undefined, visible: e.offsetParent !== null } : null; }""")
                assert got and got["card"] and got["visible"], (moment, got)
                page.wait_for_timeout(1300)
            assert not errors, errors
        finally:
            context.close()


def cell_first_message(browser, origin, fx):
    """Tablet landscape: the status and context blocks leave the first message high on the screen."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}", viewport={"width": 1180, "height": 820})
    try:
        first = page.locator(".mc-ws-thread .mc-bubble").first
        expect(first).to_be_visible()
        top = box(page, ".mc-ws-thread .mc-bubble")["y"]
        assert top < 520, f"first message at y={top}"
        print(f"    first message at y={top:.0f}")
        # Wide screens keep the rail; the picker and the back button are for narrow ones.
        expect(page.locator(".mc-ws-rail")).to_be_visible()
        expect(page.locator("[data-ws-picker]")).to_be_hidden()
        expect(page.locator("[data-ws-back]")).to_be_hidden()
    finally:
        context.close()


SIZES = (("phone-390x844", (390, 844)), ("tablet-portrait-820x1180", (820, 1180)),
         ("tablet-landscape-1180x820", (1180, 820)), ("desktop-1440x900", (1440, 900)))


def screenshots(browser, origin, fx, out: Path, prefix: str):
    """Owner (idle, a blocker it can decide, one it cannot) and viewer, every size, both themes."""
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob(f"{prefix}*.png"):
        old.unlink()
    shot = lambda page, name: page.screenshot(path=str(out / f"{prefix}{name}.png"), full_page=True)  # noqa: E731
    for scheme in ("dark", "light"):
        for size, (w, h) in SIZES:
            ctx = {"viewport": {"width": w, "height": h}, "color_scheme": scheme, "reduced_motion": "reduce"}
            fx.send_mode = "admit"
            context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{REVIEW}", **ctx)
            try:
                page.goto(f"{origin}/#/workspace/agent/{BOX}/{BUILD}")
                page.wait_for_timeout(300)
                page.goto(f"{origin}/#/workspace/agent/{WS1}/{ORCH}")
                thread = page.locator(".mc-ws-thread")
                thread.get_by_role("button", name="Show text").first.click()
                expect(thread).to_contain_text("federation tests")
                page.evaluate("window.scrollTo(0, 0)")
                shot(page, f"owner-{scheme}-{size}-working")
                if w <= 480:
                    page.locator("[data-ws-back]").click()
                    page.evaluate("window.scrollTo(0, 0)")
                    shot(page, f"owner-{scheme}-{size}-list")
                    page.goto(f"{origin}/#/workspace/agent/{WS1}/{ORCH}")
                page.goto(f"{origin}/#/workspace/agent/{WS1}/{REVIEW}")
                pane_is(page, WS1, REVIEW)
                shot(page, f"owner-{scheme}-{size}-idle")
            finally:
                context.close()
            for label, snapshot in (("decide", DECIDABLE), ("answer-in-session", convo.EXECUTOR)):
                with executor(snapshot):
                    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}", **ctx)
                    try:
                        expect(page.locator(".mc-ws-pane [data-request-card]")).to_have_count(1)
                        page.evaluate("window.scrollTo(0, 0)")
                        shot(page, f"owner-{scheme}-{size}-blocker-{label}")
                    finally:
                        context.close()
            for mode in ("quiet", "healthy"):
                with fleet(mode):
                    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{REVIEW}", **ctx)
                    try:
                        expect(page.locator("[data-needs-jump]")).to_have_attribute("data-needs-jump", "0")
                        if w <= 480:
                            page.locator("[data-ws-back]").click()
                        shot(page, f"owner-{scheme}-{size}-empty-{mode}")
                    finally:
                        context.close()
            if 480 < w <= 820:
                context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}", **ctx)
                try:
                    page.locator("[data-needs-jump]").click()
                    pane_is(page, BOX, OPS)
                    page.locator("[data-ws-picker]").click()
                    expect(page.locator("[data-others]")).to_be_visible()
                    shot(page, f"owner-{scheme}-{size}-picker-filtered")
                finally:
                    context.close()
            if w <= 480:
                context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}", **ctx)
                try:
                    page.locator("[data-ws-back]").click()
                    page.locator("[data-needs-jump]").click()
                    page.locator("[data-ws-back]").click()
                    expect(page.locator("[data-clear-filters]")).to_be_visible()
                    shot(page, f"owner-{scheme}-{size}-back-filtered")
                finally:
                    context.close()
            fx.viewer = True
            with executor(DECIDABLE):
                context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}", **ctx)
                try:
                    pane_is(page, BOX, OPS)
                    shot(page, f"viewer-{scheme}-{size}-blocker")
                finally:
                    fx.viewer = False
                    context.close()
    fx.send_mode = None


CELLS = [
    ("selection is shared with Conversations and Fleet through the URL", cell_shared_selection),
    ("host workspace and session are kept across views", cell_host_kept),
    ("the list says what each session needs, in plain words, with freshness", cell_needs_in_list),
    ("each state renders with its last verified time, and background work is counted", cell_states),
    ("idle, background and lost contact are never blockers", cell_not_blockers),
    ("needs-a-human jump: filters, opens and focuses the request", cell_needs_jump),
    ("a decidable approval is one click from the list into Requests", cell_decide_one_click),
    ("no decision surface: answer in the session, still open", cell_answer_in_session),
    ("live transcript and xmsg conversation are labelled sources", cell_sources),
    ("empty thread: no messages visible to you", cell_empty_thread),
    ("composer: owner at a Claude session only, labelled with the session", cell_composer_owner_claude),
    ("composer: a viewer gets none, and no decision", cell_composer_viewer),
    ("keyboard: rail arrows, tab arrows switch sessions, Delete closes a tab", cell_keyboard),
    ("portrait: picker instead of the rail, full-width pane, whole current tab", cell_portrait),
    ("phone: one pane with a way back to every session", cell_phone),
    ("phone back: keeps filters and selection, clear in one tap", cell_phone_back_keeps_filters),
    ("honest emptiness: no verified requests vs nobody waiting", cell_honest_emptiness),
    ("keyboard selection leaves focus on a visible control", cell_keyboard_focus_visible),
    ("return point: landing opens the last conversation", cell_return_point),
    ("return point after Requests: the opened conversation, never its replacement", cell_return_after_request),
    ("host switching keeps the selected session", cell_host_switch_keeps_selection),
    ("a verified request opens in its conversation in one hop", cell_request_one_hop),
    ("tablet landscape: the first message is high on screen", cell_first_message),
    ("iPad portrait (WebKit viewport approximation, not hardware)", cell_ipad_portrait),
]


WEBKIT_ONLY = {cell_ipad_portrait}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", help="Chromium executable; required for --engine chromium")
    parser.add_argument("--engine", choices=("chromium", "webkit"), default="chromium",
                        help="webkit runs the WebKit-only cells (the iPad approximation); chromium runs the rest")
    parser.add_argument("--assets-dir", type=Path, required=True)
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument("--prefix", default="", help="file name prefix for --screenshots")
    parser.add_argument("--only", help="run the cells whose name contains this text")
    args = parser.parse_args()
    if args.engine == "chromium" and not args.chromium:
        parser.error("--chromium is required with --engine chromium")
    fx = WorkspaceFixture(args.assets_dir)
    fx.shots = args.screenshots if args.engine == "webkit" else None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fx))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{srv.server_port}"
    failed = []
    try:
        with sync_playwright() as p:
            browser = p.webkit.launch() if args.engine == "webkit" else p.chromium.launch(
                executable_path=args.chromium, args=["--no-sandbox", "--no-zygote", "--disable-dev-shm-usage", "--disable-gpu"])
            try:
                for name, cell in CELLS:
                    if args.only and args.only not in name:
                        continue
                    if (cell in WEBKIT_ONLY) != (args.engine == "webkit"):
                        continue
                    try:
                        cell(browser, origin, fx)
                        print(f"PASS {name}")
                    except Exception as err:  # each cell reports on its own, so a RED run names every failure
                        failed.append(name)
                        print(f"FAIL {name}: {(str(err) or repr(err)).splitlines()[0][:300]}")
                if args.screenshots and not failed and args.engine == "chromium":
                    screenshots(browser, origin, fx, args.screenshots, args.prefix)
                    print(f"screenshots written to {args.screenshots}")
            finally:
                browser.close()
    finally:
        srv.shutdown()
    if failed:
        sys.exit(f"{len(failed)} Workspace cell(s) failed")
    print("Mission Control Workspace cells PASS")


if __name__ == "__main__":
    main()
