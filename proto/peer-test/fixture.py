"""Fixture-only outcome checks for the collector's current JSON payload convention."""

import json
import sys

from client import exercise


def witness(payload, intent, first):
    event = json.loads(payload)
    return event.get("message_id") == intent and (
        first or event.get("outcome") == "delivered"
    )


if __name__ == "__main__":
    intent, second, commit, bodies = exercise(json.load(sys.stdin), witness)
    events = [json.loads(body) for body in bodies]
    assert [e["message_id"] for e in events if e["kind"] == "message_recorded"] == [
        intent,
        second,
    ]
    assert [e["message_id"] for e in events if e.get("outcome") == "delivered"] == [
        intent,
        second,
    ]
    first = next(i for i, e in enumerate(events) if e.get("message_id") == intent)
    assert all(e["kind"] != "gap" for e in events[first:])
    print(json.dumps({"intent": intent, "commit": commit}))
