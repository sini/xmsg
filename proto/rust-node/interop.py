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
import labels_v1_pb2 as legacy
from xmsg.directory.v1 import directory_pb2 as d
from xmsg.directory.v1.directory_pb2_grpc import DirectoryStub
from xmsg.history.v1 import history_pb2 as pb
from xmsg.history.v1.history_pb2_grpc import HistoryStub


@contextmanager
def child(*args):
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


def source():
    return pb.Source(source_id="journal", scope_id="public")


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
            assert pb.OPERATION_WATCH in stub.Describe(source(), timeout=5).supported
    print("PASS unknown, wrong source and wrong scope tokens reset, Watch advertised")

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


def expect(process, prefix):
    line = process.stdout.readline().strip()
    assert line.startswith(prefix), (prefix, line)
    return line


def advance(node, seq, operation="append"):
    node.stdin.write(operation + "\n")
    node.stdin.flush()
    assert expect(node, "APPLIED ") == f"APPLIED {seq}"


def checkpoint(file):
    with sqlite3.connect(file) as connection:
        return connection.execute("SELECT cursor FROM checkpoint").fetchone()[0]


def committed(file, count):
    with sqlite3.connect(file) as connection:
        rows = connection.execute("SELECT id,body FROM events ORDER BY rowid").fetchall()
        assert len({key for key, _ in rows}) == count
        assert [json.loads(body)["sequence"] for _, body in rows] == list(range(1, count + 1))


def check_directory(data, seq, capability):
    endpoint, service = data.endpoints
    assert endpoint.harness == "papertrail" and endpoint.registration == d.REGISTRATION_REGISTERED
    assert endpoint.HasField("transcript_page") == (capability is not None)
    if capability is not None:
        assert endpoint.transcript_page == capability
    assert endpoint.activity.revision == seq and endpoint.activity.incarnation == 1
    assert endpoint.activity.state == (d.Activity.STATE_IDLE if seq % 2 else d.Activity.STATE_WORKING)
    assert data.activity_complete == (seq % 2 == 0)
    assert data.coverage == (d.Inventory.COVERAGE_PARTIAL if seq % 2 else d.Inventory.COVERAGE_COMPLETE)
    assert service.kind == d.KIND_SERVICE and not service.HasField("activity")
    assert not service.HasField("transcript_page")



signal.alarm(60)
with tempfile.TemporaryDirectory() as root:
    db = Path(root) / "reader.sqlite"
    watcher = [sys.executable, Path(__file__).resolve().parents[1] / "read-client/watch.py"]
    selection = d.Selection(source_id="journal", scope_id="public")
    with child(sys.argv[1], root, "live") as node:
        addr = node.stdout.readline().strip()
        subprocess.run([*reader, addr, db], check=True, capture_output=True, timeout=10)
        committed(db, 4)
        old = checkpoint(db)
        with grpc.insecure_channel(addr) as channel:
            directory = DirectoryStub(channel)
            initial = directory.Snapshot(selection, timeout=5)
            check_directory(initial, 4, None)
            v1_selection = legacy.Selection(source_id="journal", scope_id="public")
            v1_snapshot = channel.unary_unary(
                "/xmsg.directory.v1.Directory/Snapshot",
                request_serializer=legacy.Selection.SerializeToString,
                response_deserializer=legacy.Inventory.FromString,
            )
            v1_watch = channel.unary_stream(
                "/xmsg.directory.v1.Directory/Watch",
                request_serializer=legacy.Resume.SerializeToString,
                response_deserializer=legacy.Update.FromString,
            )
            prior = v1_snapshot(v1_selection, timeout=5)
            assert prior.after == initial.after
            assert [e.id for e in prior.endpoints] == [e.id for e in initial.endpoints]
            try:
                directory.SetSelfLabel(d.SetSelfLabelRequest(operation_id="off", label="review"), timeout=5)
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNIMPLEMENTED
            else:
                raise AssertionError("read-only node accepted SetSelfLabel")
            assert directory.Snapshot(selection, timeout=5) == initial
            advance(node, 5)
            updates = directory.Watch(d.Resume(selection=selection, after=initial.after), timeout=15)
            changed = next(updates).replacement
            check_directory(changed, 5, d.TRANSCRIPT_PAGE_V1)
            stream = v1_watch(legacy.Resume(selection=v1_selection, after=prior.after), timeout=5)
            assert next(stream).replacement.after == changed.after
            assert next(stream).ready == changed.after
            stream.cancel()
            print("PASS frozen Directory Snapshot/Watch and disabled SetSelfLabel")
            assert changed.observed_at == initial.observed_at and changed.after != initial.after
            assert next(updates).ready == changed.after
            with child(*watcher, addr, db) as client:
                expect(client, "APPLIED ")
                expect(client, "READY")
                committed(db, 5)
                advance(node, 6)
                expect(client, "APPLIED ")
                fresh = next(updates).replacement
                check_directory(fresh, 6, d.TRANSCRIPT_PAGE_UNAVAILABLE)
                committed(db, 6)
                node.kill()
                node.wait(timeout=5)
                expect(client, "INTERRUPTED")
                assert client.wait(timeout=5) == 75
    print("PASS Page(4) → append 5 → Watch(5) → live 6 → kill, durable 1..6 exactly once")
    print("PASS declared provider activity + absent, PageV1, unavailable; coverage and inbox-only preserved")

    with child(sys.argv[1], root, "resume") as node:
        addr = node.stdout.readline().strip()
        advance(node, 7)
        with grpc.insecure_channel(addr) as channel:
            history = HistoryStub(channel)
            directory = DirectoryStub(channel)
            for resume in (pb.Resume(source=source(), after=fresh.after),
                           pb.Resume(source=pb.Source(source_id="journal", scope_id="other"), after=old),
                           pb.Resume(source=pb.Source(source_id="other", scope_id="public"), after=old),
                           pb.Resume(source=source())):
                assert list(history.Watch(resume, timeout=5)) == [pb.Frame(gap=pb.GAP_RESET_REQUIRED)]
            for resume in (d.Resume(selection=selection, after=old),
                           d.Resume(selection=d.Selection(source_id="journal", scope_id="other"), after=fresh.after)):
                assert list(directory.Watch(resume, timeout=5)) == [d.Update(gap=d.Update.GAP_RESET_REQUIRED)]
            updates = directory.Watch(d.Resume(selection=selection, after=fresh.after), timeout=15)
            latest = next(updates).replacement
            check_directory(latest, 7, None)
            assert next(updates).ready == latest.after
            with child(*watcher, addr, db) as client:
                expect(client, "APPLIED ")
                expect(client, "READY")
                advance(node, 8)
                expect(client, "APPLIED ")
                check_directory(next(updates).replacement, 8, d.TRANSCRIPT_PAGE_V1)
                committed(db, 8)
                before_lag = checkpoint(db)
                advance(node, 16, "burst")
                expect(client, "GAP_LAGGED")
                assert client.wait(timeout=5) == 76
                assert next(updates).gap == d.Update.GAP_LAGGED
                assert list(updates) == []
                assert checkpoint(db) == before_lag
            with child(*watcher, addr, db) as client:
                for _ in range(8):
                    expect(client, "APPLIED ")
                expect(client, "READY")
                committed(db, 16)
    print("PASS new channels resume after 6, wrong scope/source/family reset, burst over 4 slots → LAGGED")
    print("PASS rejected lag cursor advance; fresh Watch resumed 9..16 without duplicates")

    with child(sys.argv[1], root, "expire") as node:
        with grpc.insecure_channel(node.stdout.readline().strip()) as channel:
            stub = HistoryStub(channel)
            assert list(stub.Watch(pb.Resume(source=source(), after=old), timeout=5)) == [
                pb.Frame(gap=pb.GAP_RETENTION)]
    with child(sys.argv[1], root, "rotate") as node:
        with grpc.insecure_channel(node.stdout.readline().strip()) as channel:
            assert list(HistoryStub(channel).Watch(pb.Resume(source=source(), after=old), timeout=5)) == [
                pb.Frame(gap=pb.GAP_EPOCH_CHANGED)]
            assert list(DirectoryStub(channel).Watch(d.Resume(selection=selection, after=fresh.after), timeout=5)) == [
                d.Update(gap=d.Update.GAP_EPOCH_CHANGED)]
    print("PASS Watch late retention and epoch changes explicit; Directory invalidates previous epoch")
