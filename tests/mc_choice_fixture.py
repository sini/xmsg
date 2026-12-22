"""A disposable local lifecycle socket for the signed-in Next browser test."""

import json
import re
import socketserver
import threading
import time
from pathlib import Path

from playwright.sync_api import expect


VECTORS = Path(__file__).parent / "vectors/executor-lifecycle/v1"


def _vector(name):
    return json.loads((VECTORS / f"{name}.json").read_text())


class ChoiceFixture:
    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.calls = []
        self.submitted = threading.Event()
        self.expires = int(time.time()) + 600
        self.admitted = _vector("choose_admitted_reply")["result"]
        self.target = self.admitted["receipt"]["target"]
        self.pending = _vector("list_reply_pending_choice")["list"]["sessions"][0][
            "status"
        ]["attention"]["pending_choice"]

    def reply(self, request):
        verb = request["verb"]
        request_id = request["request_id"]
        if verb == "choose":
            self.calls.append(request)
        if verb == "list":
            name = "choice_answered" if self.submitted.is_set() else "pending_choice"
            result = _vector("list_reply_" + name)
            status = result["list"]["sessions"][0]["status"]
            status["address"] = self.endpoint
            status["observed_at"] = result["list"]["observed_at"] = int(time.time())
            if pending := status["attention"].get("pending_choice"):
                pending["expires_at"] = self.expires
        elif request["target"] != self.target:
            return {"status": "error", "code": "stale_turn"}
        elif verb == "choice" and request["args"] == {
            "choice_id": self.pending["choice_id"]
        }:
            if self.calls:
                return {"status": "error", "code": "already_consumed"}
            shape = self.pending["selects"][0]
            result = {
                "choice": {
                    "choice_id": self.pending["choice_id"],
                    "expires_at": self.expires,
                    "message": "Select a fixture option.",
                    "selects": [
                        {
                            **shape,
                            "title": "Option",
                            "options": [
                                {"value": option, "title": option}
                                for option in ("Alpha 1", "Beta 1", "Gamma 1")
                            ],
                        }
                    ],
                }
            }
        elif verb == "choose":
            if len(self.calls) > 1:
                return {"status": "error", "code": "already_consumed"}
            result = self.admitted
        else:
            return {"status": "error", "code": "not_found"}
        result["request_id"] = request_id
        if "receipt" in result:
            result["receipt"]["request_id"] = request_id
        return {"status": "ok", "result": result}

    def exercise(self, page, origin):
        page.goto(origin + "/next/#/requests")
        inbox = page.locator("[data-next-requests]")
        link = inbox.get_by_role("link", name=re.compile("Question with choices"))
        link.click()
        expect(inbox).to_contain_text("Select a fixture option.")
        inbox.get_by_role("radio", name="Alpha 1").check()
        inbox.get_by_role("button", name="Review answer").click()
        expect(inbox.get_by_role("region", name="Review answer")).to_contain_text(
            "Alpha 1"
        )
        assert not self.calls, "review submitted an answer"
        inbox.get_by_role("button", name="Confirm answer").click()
        expect(inbox).to_contain_text("Answer recorded, not yet delivered")
        assert len(self.calls) == 1
        assert self.calls[0]["target"] == self.target
        assert self.calls[0]["args"] == {
            "choice_id": self.pending["choice_id"],
            "request_digest": self.pending["request_digest"],
            "policy_revision": self.pending["policy_revision"],
            "expires_at": self.expires,
            "answers": {"question_0": ["Alpha 1"]},
        }
        self.submitted.set()
        expect(inbox).to_contain_text("Answered")
        expect(link).to_have_count(0)
        assert len(self.calls) == 1
        print(
            "PASS Next Requests reviewed a choice, committed once and showed submission"
        )


def start(root: Path, node: str, endpoint: str):
    fixture = ChoiceFixture(endpoint)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            request = json.loads(self.rfile.readline())["request"]
            reply = fixture.reply(request)
            self.wfile.write(json.dumps(reply).encode() + b"\n")

    socket = root.resolve() / "choice.sock"
    server = socketserver.UnixStreamServer(str(socket), Handler)
    socket.chmod(0o600)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    config = {
        "lifecycle_socket": str(socket),
        "node": node,
        "observe": True,
        "commands": ["choose"],
        "poll_ms": 1000,
    }
    return server, config, fixture
