"""Inject a disposable MC bearer at the gRPC host boundary only."""

import json
import runpy
import sqlite3
import sys
from pathlib import Path

import grpc
from xmsg.history.v1 import history_pb2 as h
from xmsg.history.v1.history_pb2_grpc import HistoryStub
from xmsg.directory.v1 import directory_pb2 as d
from xmsg.directory.v1.directory_pb2_grpc import DirectoryStub


class Host(grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor):
    def intercept_unary_unary(self, continuation, details, message):
        return continuation(details._replace(metadata=(("authorization", "Bearer " + bearer),)), message)

    intercept_unary_stream = intercept_unary_unary


mode, address, database = sys.argv[1:]
bearer = sys.stdin.readline().strip()
plain = grpc.insecure_channel
options = []
if mode == "directory":
    # Avoid a stalled completion worker at channel close. If this option goes away, use grpc.aio here.
    from grpc.experimental import ChannelOptions
    options = [(ChannelOptions.SingleThreadedUnaryStream, 1)]

    # Reproduce a starved completion worker after it releases the replacement to the reader.
    import threading
    import grpc._channel as grpc_channel
    closed = threading.Event()
    stalled = threading.Event()
    original_handler = grpc_channel._event_handler

    def scheduled_handler(state, deserialize):
        replacement = False

        def decode(data):
            nonlocal replacement
            frame = deserialize(data)
            replacement = (isinstance(frame, d.Update) and frame.HasField("replacement")
                           and any(e.label == "live-update" for e in frame.replacement.endpoints))
            return frame

        handle = original_handler(state, decode if deserialize else None)

        def deliver(event):
            done = handle(event)
            if replacement and not done and threading.current_thread() is not threading.main_thread():
                if not closed.wait(1):
                    stalled.set()
            return done

        return deliver

    grpc_channel._event_handler = scheduled_handler

grpc.insecure_channel = lambda target: grpc.intercept_channel(plain(target, options=options), Host())
root = Path(__file__).resolve().parents[1]
if mode in ("page", "watch"):
    sys.argv = [mode, address, database]
    try:
        runpy.run_path(str(root / ("client/read.py" if mode == "page" else "read-client/watch.py")), run_name="__main__")
    except grpc.RpcError as exc:
        if exc.code() not in (grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.UNAUTHENTICATED):
            raise
        sys.exit(77)
else:
    with grpc.insecure_channel(address) as channel:
        stub = HistoryStub(channel)
        catalog = DirectoryStub(channel)
        source = h.Source(source_id="journal", scope_id="public")
        selection = d.Selection(source_id="journal", scope_id="public")
        if mode == "denied":
            for call in (lambda: list(stub.Page(h.PageRequest(position=h.Resume(source=source), limit=2), timeout=5)),
                         lambda: catalog.Snapshot(selection, timeout=5)):
                try:
                    call()
                except grpc.RpcError as exc:
                    assert exc.code() == grpc.StatusCode.PERMISSION_DENIED, exc.code()
                else:
                    raise AssertionError("unexpected grant")
            print("DENIED")
        elif mode == "scoped":
            snapshot = catalog.Snapshot(selection, timeout=5)
            assert len(snapshot.endpoints) == 1
            assert snapshot.endpoints[0].id == "5a1e0c2d-0000-4000-8000-0000000000a1@journal"
            page = list(stub.Page(h.PageRequest(position=h.Resume(source=source), limit=2), timeout=5))
            assert len(page) == 1 and page[0].HasField("end") and page[0].end.after
            print("SCOPED")
        elif mode == "revoked":
            try:
                stub.Describe(source, timeout=5)
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNAUTHENTICATED
            else:
                raise AssertionError("revoked reader was admitted")
            print("REVOKED")
        elif mode == "other":
            token, = sqlite3.connect(database).execute("SELECT cursor FROM checkpoint").fetchone()
            assert list(stub.Watch(h.Resume(source=source, after=token), timeout=5)) == [h.Frame(gap=h.GAP_RESET_REQUIRED)]
            print("RESET")
        elif mode == "directory":
            initial = catalog.Snapshot(selection, timeout=5)
            assert len(initial.endpoints) == 200 and initial.after
            assert initial.coverage == d.Inventory.COVERAGE_PARTIAL
            print("SNAPSHOT",len(initial.endpoints),flush=True)
            stream = catalog.Watch(d.Resume(selection=selection,after=initial.after), timeout=60)
            try:
                for frame in stream:
                    if frame.WhichOneof("result") == "ready":
                        print("READY", flush=True)
                    if frame.WhichOneof("result") == "replacement" and any(e.label == "live-update" for e in frame.replacement.endpoints):
                        print("REPLACED",flush=True)
                        break
                else:
                    raise AssertionError("missing directory update")
            finally:
                stream.cancel()
            assert not stream.is_active()
        elif mode == "verify":
            rows = sqlite3.connect(database).execute("SELECT id,body FROM events ORDER BY rowid").fetchall()
            assert [json.loads(body)["message_id"] for _, body in rows] == ["event-1","event-2","event-3"], len(rows)
            assert len({key for key, _ in rows}) == 3
            print("EXACT")

    if mode == "directory":
        closed.set()
        assert not stalled.is_set(), "directory channel close waited on the stalled completion worker"
