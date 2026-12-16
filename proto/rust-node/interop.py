"""Run the unmodified public reader against a fresh Rust process at each step."""

import json
import signal
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

import grpc
from xmsg.history.v1 import history_pb2 as pb
from xmsg.history.v1.history_pb2_grpc import HistoryStub


@contextmanager
def child(*args):
    process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


def page(stub, token, source="journal", scope="public"):
    position = pb.Resume(source=pb.Source(source_id=source, scope_id=scope), after=token)
    return list(stub.Page(pb.PageRequest(position=position, limit=10), timeout=5))


def deadline(*_):
    raise TimeoutError("interop stalled")


signal.signal(signal.SIGALRM, deadline)
signal.alarm(45)
with tempfile.TemporaryDirectory() as root:
    reader = [sys.executable, Path(__file__).resolve().parents[1] / "client/read.py"]
    db = Path(root) / "reader.sqlite"
    with child(sys.argv[1], root, "stall") as node:
        with child(*reader, node.stdout.readline().strip(), db) as client:
            assert client.stdout.readline().strip() == "UNSUPPORTED Watch"
            first = client.stdout.readline().strip()
            assert first.startswith("APPLIED "), first
            node.kill()
            node.wait(timeout=5)
            assert client.stdout.readline().strip() == "INTERRUPTED"
            assert client.wait(timeout=5) == 75
    with sqlite3.connect(db) as conn:
        token, = conn.execute("SELECT cursor FROM checkpoint").fetchone()
        assert len(token) == 32
        assert conn.execute("SELECT count(*) FROM events").fetchone() == (1,)
    print("PASS Rust node killed after first durable event, Python saw UNAVAILABLE")

    with child(sys.argv[1], root, "late") as node:
        addr = node.stdout.readline().strip()
        result = subprocess.run([*reader, addr, db], text=True, capture_output=True, timeout=15, check=True)
        assert result.stdout.count("PAGE END") == 3 and result.stdout.count("APPLIED ") == 5, result
        with sqlite3.connect(db) as conn:
            rows = conn.execute("SELECT id, body FROM events ORDER BY rowid").fetchall()
            assert [json.loads(body)["message_id"] for _, body in rows] == [f"m-{i}" for i in range(1, 7)]
            assert len(set(key for key, _ in rows)) == 6
            last, = conn.execute("SELECT cursor FROM checkpoint").fetchone()
        with grpc.insecure_channel(addr) as channel:
            stub = HistoryStub(channel)
            replay = page(stub, b"")
            assert [f.event.event_id for f in replay[:-1]] == [key for key, _ in rows]
            assert replay[-1].HasField("end") and not replay[-1].end.has_more
            for frames in (page(stub, token, scope="other"), page(stub, token, source="other"),
                           page(stub, b"unknown")):
                assert frames == [pb.Frame(gap=pb.GAP_RESET_REQUIRED)]
            try:
                list(stub.Watch(pb.Resume(), timeout=5))
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED
            else:
                raise AssertionError("Watch must be unsupported")
    print("PASS +1h restart, m-1..m-6 exactly once including two late arrivals, stable IDs")
    print("PASS unknown, wrong source and wrong scope tokens reset, Watch UNIMPLEMENTED")

    with child(sys.argv[1], root, "expire") as node:
        with grpc.insecure_channel(node.stdout.readline().strip()) as channel:
            stub = HistoryStub(channel)
            assert page(stub, token) == [pb.Frame(gap=pb.GAP_RETENTION)]
            retained = page(stub, last)
            assert len(retained) == 2 and json.loads(retained[0].event.body)["message_id"] == "m-7"
            assert retained[1].HasField("end")
            with sqlite3.connect(Path(root) / "collector/collector.sqlite") as store:
                assert store.execute("SELECT sequence FROM events").fetchall() == [(7,)]
    print("PASS +9d real collector retention left only 7, after 1 gaps, after 6 reads 7")
    with child(sys.argv[1], root, "rotate") as node:
        with grpc.insecure_channel(node.stdout.readline().strip()) as channel:
            assert page(HistoryStub(channel), last) == [pb.Frame(gap=pb.GAP_EPOCH_CHANGED)]
    print("PASS source epoch change explicit")
