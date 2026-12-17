"""Public generated stubs only. The fixture supplies temporary connection settings on stdin."""

from contextlib import closing
import sqlite3
import sys
import time
import uuid
from pathlib import Path

import grpc
from xmsg.history.v1 import history_pb2 as h
from xmsg.history.v1.history_pb2_grpc import HistoryStub
from xmsg.messaging.v1 import messaging_pb2 as m
from xmsg.messaging.v1.messaging_pb2_grpc import MessagingStub


def send(cfg, credentials, marker, lose=False):
    intent = str(uuid.uuid4())
    fields = dict(asserted_origin=cfg["origin"], intent_id=intent, service="fixture")
    request = m.SubmitRequest(
        **fields,
        body=marker.encode(),
        target=cfg["target"],
        thread_id=intent,
        created_at=int(time.time()),
    )
    with grpc.secure_channel(cfg["mail"], credentials) as channel:
        call = MessagingStub(channel).Submit.future(request, timeout=8)
        if lose:
            # Discard before handing any receipt to the application.
            assert call.code() == grpc.StatusCode.OK
            del call
        else:
            assert call.result().acceptance == m.ACCEPTANCE_COMMITTED
            return intent, None
    commits = []
    for _ in range(2):
        with grpc.secure_channel(cfg["mail"], credentials) as channel:
            receipt = MessagingStub(channel).Lookup(
                m.LookupRequest(**fields), timeout=8
            )
            assert receipt.origin == cfg["origin"] and receipt.intent_id == intent
            assert receipt.acceptance == m.ACCEPTANCE_COMMITTED and receipt.commit_id
            commits.append(receipt.commit_id)
    assert commits[0] == commits[1]
    print(
        "PASS mTLS Submit response discarded, two fresh Lookup channels agree",
        file=sys.stderr,
    )
    return intent, commits[0]


def page(stub, source, auth):
    events = []
    position = h.Resume(source=source)
    for _ in range(32):
        end = None
        for frame in stub.Page(
            h.PageRequest(position=position, limit=16), metadata=auth, timeout=6
        ):
            assert end is None
            if frame.HasField("end"):
                end = frame.end
            else:
                assert frame.HasField("event") and frame.event.event_id, (
                    frame.WhichOneof("result")
                )
                events.append(frame.event)
        assert end and end.after
        if not end.has_more:
            return events, end.after
        assert position.after != end.after
        position.after = end.after
    raise AssertionError("page bound exceeded")


def watch(cfg, source, auth, credentials, witness, second=None):
    first = second is None
    with (
        grpc.insecure_channel(cfg["history"]) as channel,
        closing(sqlite3.connect("view.db")) as db,
    ):
        stub = HistoryStub(channel)
        if first:
            db.executescript(
                "CREATE TABLE applied(id BLOB PRIMARY KEY, body BLOB); CREATE TABLE progress(cursor BLOB NOT NULL)"
            )
            deadline = time.monotonic() + 15
            while True:
                try:
                    ops = stub.Describe(source, metadata=auth, timeout=4).supported
                    assert h.OPERATION_WATCH in ops and h.OPERATION_PAGE in ops
                    rows, token = page(stub, source, auth)
                    break
                except grpc.RpcError as e:
                    if time.monotonic() >= deadline or e.code() not in (
                        grpc.StatusCode.UNAVAILABLE,
                        grpc.StatusCode.PERMISSION_DENIED,
                    ):
                        raise
                    time.sleep(0.25)
            with db:
                db.executemany(
                    "INSERT INTO applied VALUES (?, ?)",
                    [(e.event_id, e.body) for e in rows],
                )
                db.execute("INSERT INTO progress VALUES (?)", (token,))
        (token,) = db.execute("SELECT cursor FROM progress").fetchone()
        stream = stub.Watch(
            h.Resume(source=source, after=token), metadata=auth, timeout=25
        )
        if first:
            ready = next(stream)
            assert ready.HasField("ready") and ready.ready == token
            intent, commit = send(cfg, credentials, "proof-one", lose=True)
        else:
            intent, commit = second, None
        for frame in stream:
            if frame.HasField("ready"):
                assert frame.ready == token
                continue
            assert frame.HasField("event"), frame.WhichOneof("result")
            event = frame.event
            assert event.after and event.event_id
            with db:
                db.execute(
                    "INSERT INTO applied VALUES (?, ?)", (event.event_id, event.body)
                )
                saved = db.execute(
                    "UPDATE progress SET cursor=? WHERE cursor=?",
                    (event.after, token),
                )
                assert saved.rowcount == 1
            token = event.after
            if witness(event.body, intent, first):
                stream.cancel()
                print(
                    "PASS Watch applied",
                    "first" if first else "second",
                    "intent",
                    file=sys.stderr,
                )
                return intent, commit
        raise AssertionError("unexpected end")


def exercise(cfg, witness):
    credentials = grpc.ssl_channel_credentials(
        *(Path(cfg[k]).read_bytes() for k in ("root", "key", "cert"))
    )
    source = h.Source(source_id=cfg["source"], scope_id="node")
    auth = (("authorization", "Bearer " + cfg["bearer"]),)
    intent, commit = watch(cfg, source, auth, credentials, witness)
    second, _ = send(cfg, credentials, "proof-two")
    # Prove the second delivery is already journaled while Watch is disconnected.
    with grpc.insecure_channel(cfg["history"]) as channel:
        stub = HistoryStub(channel)
        deadline = time.monotonic() + 15
        while True:
            rows, _ = page(stub, source, auth)
            if any(witness(e.body, second, False) for e in rows):
                break
            if time.monotonic() > deadline:
                raise AssertionError("offline delivery never reached History")
            time.sleep(0.25)
    watch(cfg, source, auth, credentials, witness, second)
    with (
        grpc.insecure_channel(cfg["history"]) as channel,
        closing(sqlite3.connect("view.db")) as db,
    ):
        rows, _ = page(HistoryStub(channel), source, auth)
        actual = db.execute("SELECT id,body FROM applied ORDER BY rowid").fetchall()
        assert actual == [(e.event_id, e.body) for e in rows]
        print(
            f"PASS reopened checkpoint matches all {len(rows)} fresh Page events in order with unique IDs",
            file=sys.stderr,
        )
        return intent, second, commit, [e.body for e in rows]
