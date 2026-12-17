"""Drive the generated decline exercise over Mission Control's command carrier."""

import json
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen

import grpc

from decisions import check_page, exercise_decline
from xmsg.sessions.v1.control_pb2 import Command, CommandResult
from xmsg.sessions.v1.decision_history_pb2 import (
    DECISION_OUTCOME_DECLINED,
    DECISION_PAGE_STATUS_COMPLETE,
    DecisionPageRequest,
)
from xmsg.sessions.v1.decision_history_pb2_grpc import DecisionHistoryStub


class CommandCarrier:
    def __init__(self, base, handle):
        self.base = base
        self.handle = handle

    def call(self, route, payload, timeout):
        headers = {
            "Authorization": f"Bearer {self.handle}",
            "Accept": "application/x-protobuf",
        }
        if payload is not None:
            headers["Content-Type"] = "application/x-protobuf"
        request = Request(self.base + route, data=payload, headers=headers)
        with urlopen(request, timeout=timeout) as response:
            assert response.headers.get_content_type() == "application/x-protobuf"
            body = response.read(65_537)
        assert len(body) <= 65_536
        return CommandResult.FromString(body)

    def Prepare(self, command, timeout):
        return self.call(
            "/v1/mission-control/commands/prepare", command.SerializeToString(), timeout
        )

    def Commit(self, response, timeout):
        return self.call(
            "/v1/mission-control/commands/commit", response.SerializeToString(), timeout
        )

    def Lookup(self, key, timeout):
        return self.call("/v1/receipts/" + quote(key.operation_id, safe=""), None, timeout)


if __name__ == "__main__":
    fixture = json.load(sys.stdin)
    command = Command.FromString(bytes.fromhex(fixture["command"]))
    receipt = exercise_decline(CommandCarrier(sys.argv[1], fixture["handle"]), command)
    with grpc.insecure_channel(fixture["read_address"]) as channel:
        reader = DecisionHistoryStub(channel)
        request = DecisionPageRequest(source_id=fixture["source"], page_size=1)
        page = reader.Page(
            request, timeout=5, metadata=(("authorization", "Bearer " + fixture["handle"]),)
        )
        check_page(request, page)
        assert page.status == DECISION_PAGE_STATUS_COMPLETE
        assert len(page.facts) == 1 and page.facts[0].outcome == DECISION_OUTCOME_DECLINED
    print(receipt.SerializeToString().hex())
