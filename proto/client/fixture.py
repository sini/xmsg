"""Drop the node only after the independent client has committed event 01."""

from contextlib import contextmanager
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile

import grpc
from xmsg.history.v1 import history_pb2 as pb
from xmsg.history.v1.history_pb2_grpc import HistoryStub


@contextmanager
def process(script, *args):
    child = subprocess.Popen([sys.executable, Path(__file__).with_name(script), *args],
                             stdout=subprocess.PIPE, text=True)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)


def deadline(*_):
    raise TimeoutError("history fixture stalled")


signal.signal(signal.SIGALRM, deadline)
signal.alarm(40)
with tempfile.TemporaryDirectory() as tmp:
    db = str(Path(tmp) / "events.db")
    with process("node.py", "stall") as node:
        with process("read.py", node.stdout.readline().strip(), db) as reader:
            assert reader.stdout.readline().strip() == "UNSUPPORTED Watch"
            assert reader.stdout.readline().strip() == "APPLIED 01"
            node.kill()
            node.wait(timeout=5)
            assert reader.stdout.readline().strip() == "INTERRUPTED"
            assert reader.wait(timeout=5) == 75
            print("PASS node killed mid-page after committed 01, reader observed UNAVAILABLE")
    with process("node.py", "serve") as node:
        target = node.stdout.readline().strip()
        with process("read.py", target, db) as reader:
            output, _ = reader.communicate(timeout=15)
            assert reader.returncode == 0 and output.splitlines() == [
                "UNSUPPORTED Watch", "APPLIED 02", "APPLIED 03", "PAGE END", "APPLIED 04", "PAGE END"
            ], output
        rows = sqlite3.connect(db).execute("SELECT hex(id) FROM events ORDER BY rowid").fetchall()
        assert rows == [("01",), ("02",), ("03",), ("04",)], rows
        print("PASS fresh reader resumed on new connection, exact pages [02,03] [04], no duplicates")
        with grpc.insecure_channel(target) as channel:
            stub = HistoryStub(channel)
            stale = pb.Resume(source=pb.Source(source_id="journal", scope_id="changed"), after=b"elm")
            assert list(stub.Page(pb.PageRequest(position=stale, limit=1), timeout=5)) == [
                pb.Frame(gap=pb.GAP_RESET_REQUIRED)
            ]
            try:
                list(stub.Watch(stale, timeout=5))
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED
            else:
                raise AssertionError("unadvertised Watch succeeded")
            print("PASS scope reset explicit, Watch omitted and UNIMPLEMENTED")
