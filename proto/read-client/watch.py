"""Resume the public Page reader's SQLite checkpoint on a new gRPC channel."""

import sqlite3
import sys

import grpc
from xmsg.history.v1 import history_pb2 as pb
from xmsg.history.v1.history_pb2_grpc import HistoryStub


def watch(address, db):
    source = pb.Source(source_id="journal", scope_id="public")
    key = source.source_id, source.scope_id
    cursor, = db.execute("SELECT cursor FROM checkpoint WHERE source=? AND scope=?", key).fetchone()
    with grpc.insecure_channel(address) as channel:
        stub = HistoryStub(channel)
        if pb.OPERATION_WATCH not in stub.Describe(source, timeout=5).supported:
            print("UNSUPPORTED Watch", flush=True)
            return 69
        for frame in stub.Watch(pb.Resume(source=source, after=cursor), timeout=30):
            kind = frame.WhichOneof("result")
            if kind == "gap":
                print(pb.Gap.Name(frame.gap), flush=True)
                return 76
            if kind == "ready" and frame.ready == cursor:
                print("READY", flush=True)
                continue
            if kind != "event" or not frame.event.event_id or not frame.event.after:
                raise ValueError("unexpected history frame")
            event = frame.event
            with db:
                db.execute("INSERT INTO events VALUES (?, ?)", (event.event_id, event.body))
                saved = db.execute("UPDATE checkpoint SET cursor=? WHERE source=? AND scope=? AND cursor=?",
                                   (event.after, *key, cursor))
                if saved.rowcount != 1:
                    raise ValueError("another reader advanced this checkpoint")
            cursor = event.after
            print("APPLIED", event.event_id.hex(), flush=True)
    raise ValueError("watch ended without an explicit gap")


if __name__ == "__main__":
    try:
        sys.exit(watch(sys.argv[1], sqlite3.connect(sys.argv[2])))
    except grpc.RpcError as exc:
        if exc.code() != grpc.StatusCode.UNAVAILABLE:
            raise
        print("INTERRUPTED", flush=True)
        sys.exit(75)
