"""Synthetic mTLS transcript source for the signed-in collector acceptance."""

import json
import threading

from playwright.sync_api import expect

EPOCH = "01J00000000000000000000001"


def message(offset):
    return {
        "kind": "message",
        "role": "user" if offset % 2 else "assistant",
        "content": {"text": f"Transcript marker {offset}", "truncated": False},
    }


class LiveTranscript:
    def __init__(self, node, session):
        self.node = node
        self.session = session
        self.checkpoints = []
        self.fences = []
        self.advance = threading.Event()
        self.cut = threading.Event()
        self.done = threading.Event()

    def post(self, handler):
        live = handler.path == "/fed/v2/observe/harness-live/claude"
        if not live and handler.path != "/fed/v2/observe/harness-transcript":
            return False
        query = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))
        handler.send_response(200)
        if live:
            handler.send_header("Content-Type", "application/x-ndjson")
            handler.end_headers()
            try:
                self.stream(handler.wfile, query["selection"])
            except OSError:
                pass
        else:
            self.fences.append(query["live_before"]["before"])
            body = json.dumps(
                dict(
                    events=[message(1), message(2)],
                    newest_first=True,
                    ignored_records=0,
                    oversized_records=0,
                    malformed_records=0,
                    earlier_window_omitted=False,
                    incomplete_tail=False,
                )
            ).encode()
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        return True

    def stream(self, out, selection):
        assert selection["session"] == self.session
        checkpoint = selection["checkpoint"]
        self.checkpoints.append(checkpoint)
        offset = checkpoint["offset"] if checkpoint else 2
        snapshot = checkpoint is None
        while not self.done.is_set():
            if snapshot or not self.advance.is_set():
                end = 18
            elif self.cut.is_set():
                end = 22
            else:
                end = 19
            rows = [
                dict(offset=i, display=message(i)) for i in range(offset + 1, end + 1)
            ]
            page = dict(
                incarnation=EPOCH,
                watermark=22 if end == 19 else end,
                rows=rows,
                gap=False,
            )
            frame = dict(
                v=1, node=self.node, session=self.session, snapshot=snapshot, page=page
            )
            out.write(json.dumps(frame).encode() + b"\n")
            out.flush()
            snapshot = False
            offset = end
            if end == 19:
                if not self.cut.wait(5):
                    return
            else:
                self.done.wait(0.5)

    def exercise(self, page, text):
        stream = page.locator("[data-stream]")
        markers = stream.locator("[data-harness-row] .mc-tx-text")
        expect(stream.get_by_text("Transcript marker 18", exact=True)).to_have_count(1)
        if not self.fences:
            stream.get_by_role("button", name="Load earlier").evaluate("b => b.click()")
        expect(markers).to_have_count(18)
        assert self.fences and all(
            fence == dict(incarnation=EPOCH, offset=3) for fence in self.fences
        )
        outgoing = stream.locator("[data-outgoing-send='sent']").filter(has_text=text)
        expect(outgoing).to_have_count(1)
        actor = outgoing.locator("strong").inner_text()
        assert actor.startswith("You · ")
        self.advance.set()
        expect(markers).to_have_count(19)
        before = len(self.checkpoints)
        self.cut.set()
        expect(markers).to_have_count(22, timeout=20000)
        assert page.evaluate("window.droppedLive")
        assert self.checkpoints[before:] == [dict(incarnation=EPOCH, offset=19)]
        assert markers.all_text_contents() == [
            message(i)["content"]["text"] for i in range(1, 23)
        ]
        assert stream.locator("[data-harness-row] strong").all_text_contents() == [
            "Harness · " + message(i)["role"].title() for i in range(1, 23)
        ]
        expect(stream.get_by_text(text, exact=True)).to_have_count(1)
        expect(outgoing.locator("strong")).to_have_text(actor)
        keys = stream.locator("[data-item]").evaluate_all(
            "els => els.map(e => e.dataset.item)"
        )
        assert len(keys) == len(set(keys))
        print(
            "PASS archive before 3, live resume at applied 19 below watermark 22, ordered attributed rows"
        )
