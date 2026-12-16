"""One independent history reader. Only the generated API crosses the wire."""

import sqlite3
import sys

import grpc
from xmsg.history.v1 import history_pb2 as pb
from xmsg.history.v1.history_pb2_grpc import HistoryStub


def read(target, db):
    source = pb.Source(source_id="journal", scope_id="public")
    db.execute("CREATE TABLE IF NOT EXISTS events (id BLOB PRIMARY KEY, body BLOB)")
    db.execute("CREATE TABLE IF NOT EXISTS checkpoint (source TEXT, scope TEXT, cursor BLOB, PRIMARY KEY(source,scope))")
    key = (source.source_id, source.scope_id)

    def save(token):
        db.execute("INSERT OR REPLACE INTO checkpoint VALUES (?, ?, ?)", (*key, token))

    last = db.execute("SELECT cursor FROM checkpoint WHERE source=? AND scope=?", key).fetchone()
    cursor = last[0] if last else b""
    with grpc.insecure_channel(target) as channel:
        stub = HistoryStub(channel)
        supported = stub.Describe(source, timeout=5).supported
        if pb.OPERATION_WATCH not in supported:
            print("UNSUPPORTED Watch")
        if pb.OPERATION_PAGE not in supported:
            raise RuntimeError("UNSUPPORTED Page")
        while True:
            request = pb.PageRequest(position=pb.Resume(source=source, after=cursor), limit=2)
            end = None
            for frame in stub.Page(request, timeout=10):
                if end is not None:
                    raise ValueError("frame after page end")
                kind = frame.WhichOneof("result")
                if kind == "gap":
                    raise ValueError(f"continuity gap {frame.gap}")
                if kind == "end":
                    end = frame.end
                elif kind == "event" and frame.event.after and frame.event.event_id:
                    event = frame.event
                    with db:
                        db.execute("INSERT INTO events VALUES (?, ?)", (event.event_id, event.body))
                        save(event.after)
                    cursor = event.after
                    print("APPLIED", event.event_id.hex(), flush=True)
                else:
                    raise ValueError("invalid frame")
            if end is None or not end.after:
                raise ValueError("incomplete page")
            with db:
                save(end.after)
            print("PAGE END", flush=True)
            if not end.has_more:
                return
            if end.after == request.position.after:
                raise ValueError("no progress")
            cursor = end.after


if __name__ == "__main__":
    try:
        read(sys.argv[1], sqlite3.connect(sys.argv[2]))
    except grpc.RpcError as exc:
        if exc.code() != grpc.StatusCode.UNAVAILABLE:
            raise
        print("INTERRUPTED", flush=True)
        sys.exit(75)
