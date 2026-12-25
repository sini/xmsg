"""Independent generated client and loopback bridge to the executor's test-only journal."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
import signal
import subprocess
import sys

import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from xmsg.history.v1 import history_pb2 as h, history_pb2_grpc as history
from xmsg.sessions.v1 import control_pb2 as c, control_pb2_grpc as controls
from xmsg.sessions.v1 import session_pb2 as s, session_pb2_grpc as sessions

EXEC = s.ExecutionRef(session=s.SessionRef(node="host-a", session_id="s"), generation=1)
SOURCE = h.Source(source_id="host-a", scope_id="session/s@host-a")
AFTER = h.TranscriptCheckpoint(incarnation="s-1", offset=1)


def event(row):
    source = row["execution"]
    marker = h.ContextCompacted(
        executor=h.ContextCompacted.ExecutorSource(
            node=source["node"], session_id=source["session_id"], generation=source["generation"]),
        marker_id=bytes(row["marker_id"]), previous_context_epoch=row["before"],
        context_epoch=row["after"], source_position=row["position"], observed_unix_ms=row["at_ms"],
        cause={"Manual": h.ContextCompacted.CAUSE_MANUAL, "Automatic": h.ContextCompacted.CAUSE_AUTOMATIC}[row["cause"]])
    return h.TranscriptEvent(kind=h.TRANSCRIPT_EVENT_KIND_MESSAGE, role=h.TRANSCRIPT_ROLE_ASSISTANT,
        content=h.TranscriptText(text=f"context compacted (epoch {marker.context_epoch})"),
        context_compacted=marker)


def legacy_reader(current):
    # Pin the actual predecessor descriptor so dropping another field cannot pass.
    schema = descriptor_pb2.FileDescriptorProto.FromString(h.DESCRIPTOR.serialized_pb)
    schema.message_type.remove(next(m for m in schema.message_type if m.name == "ContextCompacted"))
    fields = next(m for m in schema.message_type if m.name == "TranscriptEvent").field
    fields.remove(next(f for f in fields if f.name == "context_compacted"))
    assert sha256(schema.SerializeToString()).hexdigest() == (
        "61c96b6519b64a1b1df4f660a10488e2a7d7a5e70ceef805941fea7d3bcd76ab")
    old = descriptor_pool.DescriptorPool().Add(schema).message_types_by_name["TranscriptEvent"]
    fallback = message_factory.GetMessageClass(old).FromString(current.SerializeToString())
    assert fallback.kind == h.TRANSCRIPT_EVENT_KIND_MESSAGE
    assert fallback.content.text == "context compacted (epoch 2)"


class Bridge(controls.ControlsServicer, sessions.SessionsServicer, history.HistoryServicer):
    """Translate only the fixed test selection. Rust owns decisions, state and native writes."""

    def __init__(self, child):
        self.child = child
        self.approval = None

    def call(self, method, **args):
        print(json.dumps(dict(method=method, **args)), file=self.child.stdin, flush=True)
        for line in self.child.stdout:
            if line.startswith("COMPACT "):
                return json.loads(line[8:])
        raise RuntimeError("fixture exited")

    def GetExecution(self, request, context):
        assert request == EXEC
        state = self.call("status")
        status = s.ContextStatus(context_epoch=state["epoch"], compact=s.CompactCapability(
            support=s.CompactCapability.SUPPORT_SUPPORTED, readiness=s.CompactCapability.READINESS_IDLE,
            approval_required=True, capability_revision=b"\x01"))
        if state["marker_id"]:
            status.last_marker.CopyFrom(s.ContextMarkerRef(execution=EXEC, marker_id=bytes(state["marker_id"])))
        return s.ExecutionResult(status=s.ExecutionStatus(
            execution=EXEC, state=s.EXECUTION_STATE_RUNNING, context=status))

    def Prepare(self, cmd, context):
        assert cmd.compact == c.CompactArgs(execution=EXEC, expected_context_epoch=1,
            capability_revision=b"\x01", reason=c.CompactArgs.REASON_OPERATOR)
        r = self.call("prepare", id=cmd.key.operation_id)
        self.approval = c.Approval(command=cmd, intent=bytes.fromhex(r["intent"]), expires_unix_ms=r["expires"])
        return c.CommandResult(prepared=self.approval, compaction=c.CompactionDetail(
            key=cmd.key, execution=EXEC, expected_context_epoch=1, receipt_revision=1,
            prepared=c.CompactPrepared(expires_unix_ms=r["expires"], decision_id=r["intent"])))

    def Commit(self, approval, context):
        if approval != self.approval:
            return c.CommandResult(failure=c.COMMAND_FAILURE_CONFLICT)
        result = self.call("commit", id=approval.command.key.operation_id, intent=approval.intent.hex())
        if result == "pending":
            return c.CommandResult(failure=c.COMMAND_FAILURE_DENIED)
        assert result == "lost"
        context.abort(grpc.StatusCode.UNAVAILABLE, "fixture lost reply after journal restart")

    def Lookup(self, key, context):
        assert key == self.approval.command.key
        r = self.call("lookup", id=key.operation_id)
        assert r["writes"] == 1
        return c.CommandResult(receipt=c.CommandReceipt(command=self.approval.command, effect=c.EFFECT_CONFIRMED),
            compaction=c.CompactionDetail(key=key, execution=EXEC, expected_context_epoch=1, receipt_revision=3,
                completed=c.CompactCompleted(previous_context_epoch=r["before"], context_epoch=r["after"],
                    marker=s.ContextMarkerRef(execution=EXEC, marker_id=bytes(r["marker_id"])),
                    observed_unix_ms=r["time"])))

    def TranscriptPage(self, req, context):
        assert req.source == SOURCE and req.limit == 1
        return h.TranscriptPageResponse(source_id=SOURCE.source_id, status=h.TRANSCRIPT_STATUS_OK,
                                        events=[event(self.call("page"))], has_more=True, next_cursor=b"prior")

    def WatchTranscript(self, req, context):
        assert req.source == SOURCE and req.after == AFTER
        row = event(self.call("watch"))
        yield h.TranscriptFrame(row=h.TranscriptRow(event=row, checkpoint=h.TranscriptCheckpoint(
            incarnation=AFTER.incarnation, offset=row.context_compacted.source_position)))


def exercise(address, human):
    with grpc.insecure_channel(address) as channel:
        client = controls.ControlsStub(channel)
        status = sessions.SessionsStub(channel).GetExecution(EXEC, timeout=5).status
        assert status.execution == EXEC and status.context.context_epoch == 1
        key = c.OperationKey(operation_id="compact-fixture")
        command = c.Command(key=key, compact=c.CompactArgs(execution=EXEC,
            expected_context_epoch=status.context.context_epoch,
            capability_revision=status.context.compact.capability_revision, reason=c.CompactArgs.REASON_OPERATOR))
        result = client.Prepare(command, timeout=5)
        approval = result.prepared
        assert approval.command == command and approval.intent and result.compaction.key == key
        assert client.Prepare(command, timeout=5) == result
        assert client.Commit(approval, timeout=5).failure == c.COMMAND_FAILURE_DENIED
        human(result.compaction.prepared.decision_id)
        try:
            client.Commit(approval, timeout=5)
        except grpc.RpcError as err:
            assert err.code() == grpc.StatusCode.UNAVAILABLE
        else:
            raise AssertionError("expected lost Commit reply")
    with grpc.insecure_channel(address) as channel:
        client = controls.ControlsStub(channel)
        result = client.Lookup(key, timeout=5)
        assert result.receipt.command == command and result.receipt.effect == c.EFFECT_CONFIRMED
        assert result == client.Lookup(key, timeout=5)
        status = sessions.SessionsStub(channel).GetExecution(EXEC, timeout=5).status
        done = result.compaction.completed
        assert done.marker == status.context.last_marker and done.marker.execution == EXEC
        reader = history.HistoryStub(channel)
        page = reader.TranscriptPage(h.TranscriptPageRequest(source=SOURCE, limit=1), timeout=5)
        frames = list(reader.WatchTranscript(h.WatchTranscriptRequest(source=SOURCE, after=AFTER), timeout=5))
        assert len(frames) == len(page.events) == 1 and frames[0].row.event == page.events[0]
        marker = page.events[0].context_compacted
        assert marker.executor.node == EXEC.session.node and marker.executor.session_id == EXEC.session.session_id
        assert marker.executor.generation == EXEC.generation and marker.marker_id == done.marker.marker_id
        assert marker.source_position == frames[0].row.checkpoint.offset == 2
        assert marker.context_epoch == status.context.context_epoch == done.context_epoch == 2
        legacy_reader(page.events[0])


if __name__ == "__main__":
    if sys.argv[1:] == ["--wire-only"]:
        legacy_reader(event(dict(execution=dict(node="host-a", session_id="s", generation=1),
            marker_id=[1]*16, before=1, after=2, position=2, at_ms=100001, cause="Manual")))
        print("PASS predecessor History reader displays one fallback message")
    else:
        signal.signal(signal.SIGALRM, lambda *_: sys.exit("compaction fixture timeout"))
        signal.alarm(45)
        with subprocess.Popen([sys.argv[1], "--ignored", "--exact", "supervisor::tests::fixture_process_entrypoint",
                               "--nocapture"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                               env=dict(os.environ, XMSG_EXECUTOR_FIXTURE_ROLE="compact-controls")) as child:
            bridge = Bridge(child)
            server = grpc.server(ThreadPoolExecutor(max_workers=1))
            controls.add_ControlsServicer_to_server(bridge, server)
            sessions.add_SessionsServicer_to_server(bridge, server)
            history.add_HistoryServicer_to_server(bridge, server)
            port = server.add_insecure_port("127.0.0.1:0")
            server.start()
            try:
                exercise(f"127.0.0.1:{port}", lambda d: bridge.call("human", intent=d))
            finally:
                server.stop(0).wait()
                child.stdin.close()
                if child.wait(timeout=5):
                    raise RuntimeError("executor fixture failed")
        print("PASS generated client, human decision, lost reply, journal restart, one write and one marker")
