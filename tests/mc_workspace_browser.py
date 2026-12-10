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


def nodes():
    out = _base_nodes()
    silent = endpoint(SILENT, WS1, "claude", "scratch-notes-g7", None)
    del silent["activity"]
    out[0]["endpoints"].append(silent)
    # The stale laptop's last report was a blocked session: stale is never shown as attention.
    out[2]["endpoints"][0]["activity"] = act("blocked", NOW - 2400, block="input")
    return out


convo.nodes = nodes

# An approval Mission Control can decide: the executor on the buildbox holds one for fleet-ops-e2.
DECIDABLE = {**convo.EXECUTOR, "sessions": [*convo.EXECUTOR["sessions"], {
    "session_id": "ops-session", "generation": 1, "team_id": "ops", "harness": "claude",
    "repo_identity": "example/ops", "base_revision": "b" * 40, "state": "awaiting_approval",
    "attention": {"state": "awaiting_approval", "stop_reason": None, "not_supported": [], "refused_permissions": 0,
                  "pending_approval": {"tool_label": "Bash", "expires_at": NOW + 300, "approval_ref": "ar-1"}},
    "ready": True, "address": OPS, "observed_at": NOW_MS - 1000, "backend": "tmux",
}]}


class WorkspaceFixture(Fixture):
    def __init__(self, assets):
        super().__init__(assets)
        self.extra_caps = []

    def reply(self, conn, msg):
        if msg.get("type") != "hello" or not self.extra_caps:
            return super().reply(conn, msg)
        send = convo.ws_send_text

        def with_caps(c, text):
            frame = json.loads(text)
            frame["capabilities"] += self.extra_caps
            send(c, json.dumps(frame))
        convo.ws_send_text = with_caps
        try:
            super().reply(conn, msg)
        finally:
            convo.ws_send_text = send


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
        # Switching view keeps the selection, both ways, and a reload restores it.
        page.locator("[data-mc-view='conversations']").click()
        expect(page.locator(".mc-convo-main")).to_have_attribute("data-timeline-for", pane_for(WS1, ORCH))
        assert f"#/conversations/agent/{WS1}/" in page.url, page.url
        page.locator(".mc-convo-rail [data-agent]").filter(has_text="fleet-ops-e2").click()
        page.locator("[data-mc-view='workspace']").click()
        pane_is(page, BOX, OPS)
        page.reload(wait_until="domcontentloaded")
        pane_is(page, BOX, OPS)
        # Existing deep links keep working.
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
        # Task context is shown when reported and called unknown when not, never inferred.
        agent(page, WS1, ORCH).click()
        expect(page.locator("[data-task]")).to_have_text("Task: Conversations preview")
        agent(page, WS1, REVIEW).click()
        expect(page.locator("[data-task]")).to_have_attribute("data-task", "unknown")
    finally:
        context.close()


def cell_stale_never_attention(browser, origin, fx):
    """A stale session whose last report was blocked is not attention; its last report is shown apart."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{LAP}/{TRAVEL}")
    try:
        pane_is(page, LAP, TRAVEL)
        expect(page.locator("[data-needs-jump]")).to_have_attribute("data-needs-jump", "1")
        expect(agent(page, LAP, TRAVEL)).to_have_attribute("data-session-status", "offline")
        expect(page.locator(".mc-ws-pane [data-request-card]")).to_have_count(0)
        expect(page.locator("[data-last-observed]")).to_have_text("last observed needs input")
        # Background work is not attention either.
        agent(page, BOX, BUILD).click()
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
        expect(page.locator(".mc-ws-rail [data-ws-agent]")).to_have_count(1)
        page.wait_for_timeout(1200)  # focus survives the once-a-second re-render
        assert page.evaluate("document.activeElement.dataset.requestCard") == "", "focus is not on the request card"
        page.locator("[data-needs-jump]").click()
        expect(page.locator(".mc-ws-rail [data-ws-agent]")).to_have_count(8)
    finally:
        context.close()


def cell_request_card(browser, origin, fx):
    """One amber card; it offers Requests only when Mission Control can decide the item."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}")
    try:
        card = page.locator(".mc-ws-pane [data-request-card]")
        expect(card).to_have_count(1)
        expect(card).to_contain_text("Needs permission")
        expect(card).to_contain_text(re.compile(r"since \d\d:\d\d UTC \(2m ago\) · verified 2m ago"))
        expect(card.locator("[data-request-cta]")).to_have_attribute("data-request-cta", "none")
        expect(page.locator(".mc-ws-thread .mc-request-banner")).to_have_count(0)
        agent(page, WS1, ORCH).click()
        expect(page.locator(".mc-ws-pane [data-request-card]")).to_have_count(0)
        expect(page.locator(".mc-ws-pane")).not_to_contain_text("Waiting on a person")
    finally:
        context.close()
    convo.EXECUTOR, saved = DECIDABLE, convo.EXECUTOR
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}")
    try:
        cta = page.locator(".mc-ws-pane [data-request-cta='requests']")
        expect(cta).to_have_text("Open Requests")
        cta.focus()
        page.keyboard.press("Enter")
        expect(page.locator("[data-mc-view='requests']")).to_have_attribute("aria-pressed", "true")
    finally:
        convo.EXECUTOR = saved
        context.close()


def cell_read_only_fallback(browser, origin, fx):
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
    try:
        for node, eid in ((WS1, ORCH), (BOX, BUILD)):
            agent(page, node, eid).click()
            note = page.locator(".mc-ws-pane [data-attachment-fallback]")
            expect(note).to_have_attribute("data-attachment-fallback", "read-only")
            expect(note).to_have_text("No live transcript · xmsg messages only")
            expect(page.locator(".mc-ws-pane pre, .mc-ws-pane .mc-pane")).to_have_count(0)
        expect(page.locator(".mc-ws-pane [data-capability='terminal_input']")).to_have_attribute("data-available", "false")
    finally:
        context.close()
    # Positive control: with a transcript capability, the same pane points at it instead.
    fx.extra_caps = ["harness_transcript"]
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
    try:
        expect(page.locator(".mc-ws-pane [data-attachment-fallback]")).to_have_attribute("data-attachment-fallback", "fleet")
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
        context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}")
        try:
            pane_is(page, WS1, ORCH)
            page.wait_for_timeout(1200)
            expect(page.locator(".mc-ws-pane [data-composer], .mc-ws-pane textarea")).to_have_count(0)
            expect(page.locator(".mc-ws-thread [data-empty-state='hidden']")).to_contain_text("observers do not receive")
            expect(page.locator("[data-task]")).to_have_attribute("data-task", "hidden")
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
    """Portrait: no rail, a 44px picker, a full-width pane; the tab strip keeps the current tab whole."""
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
        heights = page.locator("[data-ws-picker], [role='tab'], .mc-ws-host, [data-needs-jump]").evaluate_all(
            "bs => bs.map(b => b.getBoundingClientRect().height)")
        assert min(heights) >= 44, heights
        pane = page.locator(".mc-ws-pane").bounding_box()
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
    finally:
        context.close()
    context, page = open_page(browser, origin, f"#/workspace/agent/{BOX}/{OPS}", viewport={"width": 390, "height": 844})
    try:
        expect(page.locator(".mc-ws-rail")).to_be_hidden()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "horizontal page scroll at 390"
    finally:
        context.close()


def cell_first_message(browser, origin, fx):
    """Tablet landscape: the status and context blocks leave the first message high on the screen."""
    context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}", viewport={"width": 1180, "height": 820})
    try:
        first = page.locator(".mc-ws-thread .mc-bubble").first
        expect(first).to_be_visible()
        top = first.bounding_box()["y"]
        assert top < 480, f"first message at y={top}"
        print(f"    first message at y={top:.0f}")
        # Wide screens keep the rail; the picker is for portrait only.
        expect(page.locator(".mc-ws-rail")).to_be_visible()
        expect(page.locator("[data-ws-picker]")).to_be_hidden()
    finally:
        context.close()


SIZES = (("phone-390x844", (390, 844)), ("tablet-portrait-820x1180", (820, 1180)),
         ("tablet-landscape-1180x820", (1180, 820)), ("desktop-1440x900", (1440, 900)))


def screenshots(browser, origin, fx, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.png"):
        old.unlink()
    for scheme in ("dark", "light"):
        for name, (w, h) in SIZES:
            fx.send_mode = "admit"  # an owner's view: the composer shows at the Claude session
            context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{REVIEW}",
                                      viewport={"width": w, "height": h}, color_scheme=scheme, reduced_motion="reduce")
            try:
                for target in (BUILD, ORCH):
                    page.goto(f"{origin}/#/workspace/agent/{BOX if target == BUILD else WS1}/{target}")
                    page.wait_for_timeout(300)
                thread = page.locator(".mc-ws-thread")
                thread.get_by_role("button", name="Show text").first.click()
                expect(thread).to_contain_text("federation tests")
                page.evaluate("window.scrollTo(0, 0)")
                page.screenshot(path=str(out / f"owner-{scheme}-{name}-focused.png"), full_page=True)
                page.locator("[data-needs-jump]").click()
                pane_is(page, BOX, OPS)
                page.evaluate("window.scrollTo(0, 0)")
                page.screenshot(path=str(out / f"owner-{scheme}-{name}-needs-human.png"), full_page=True)
            finally:
                context.close()
            fx.send_mode, fx.viewer = "admit", True
            context, page = open_page(browser, origin, f"#/workspace/agent/{WS1}/{ORCH}",
                                      viewport={"width": w, "height": h}, color_scheme=scheme, reduced_motion="reduce")
            try:
                pane_is(page, WS1, ORCH)
                page.screenshot(path=str(out / f"viewer-{scheme}-{name}-focused.png"), full_page=True)
            finally:
                fx.viewer = False
                context.close()
    fx.send_mode = None


CELLS = [
    ("selection is shared with Conversations and Fleet through the URL", cell_shared_selection),
    ("each state renders with its last verified time, and background work is counted", cell_states),
    ("stale is never attention, and the last observed state is shown apart", cell_stale_never_attention),
    ("needs-a-human jump: filters, opens and focuses the request", cell_needs_jump),
    ("one request card; Requests offered only when decidable", cell_request_card),
    ("no transcript or terminal: an honest fallback", cell_read_only_fallback),
    ("empty thread: no messages visible to you", cell_empty_thread),
    ("composer: owner at a Claude session only, labelled with the session", cell_composer_owner_claude),
    ("composer: a viewer gets none", cell_composer_viewer),
    ("keyboard: rail arrows, tab arrows switch sessions, Delete closes a tab", cell_keyboard),
    ("portrait: picker instead of the rail, full-width pane, whole current tab", cell_portrait),
    ("tablet landscape: the first message is high on screen", cell_first_message),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chromium", required=True)
    parser.add_argument("--assets-dir", type=Path, required=True)
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument("--only", help="run the cells whose name contains this text")
    args = parser.parse_args()
    fx = WorkspaceFixture(args.assets_dir)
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
                    if args.only and args.only not in name:
                        continue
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
        sys.exit(f"{len(failed)} Workspace cell(s) failed")
    print("Mission Control Workspace cells PASS")


if __name__ == "__main__":
    main()
