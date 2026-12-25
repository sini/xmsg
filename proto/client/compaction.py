"""Cross-version session controls on synthetic loopback services only."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import grpc
from pre_compact import bindings
from controls import Owner
from xmsg.sessions.v1 import control_pb2 as c
from xmsg.sessions.v1 import control_pb2_grpc as controls
from xmsg.sessions.v1 import session_pb2 as s
from xmsg.sessions.v1.session_pb2_grpc import SessionsStub


@contextmanager
def running(server):
    port = server.add_insecure_port("127.0.0.1:0")
    assert port
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
            yield channel
    finally:
        server.stop(0).wait()


old = bindings()


def old_stop():
    owner = Owner()
    server = grpc.server(ThreadPoolExecutor(max_workers=1))
    controls.add_ControlsServicer_to_server(owner, server)
    with running(server) as channel:
        def call(method, request):
            rpc = channel.unary_unary("/xmsg.sessions.v1.Controls/" + method,
                                      response_deserializer=old.CommandResult.FromString)
            return rpc(request.SerializeToString(), timeout=3)

        intent = old.Command(key=old.OperationKey(operation_id="stop"),
                             stop=old.ExecutionRef(session=old.SessionRef(node="local", session_id="s"),
                                                   generation=1))
        prepared = call("Prepare", intent)
        assert prepared.WhichOneof("result") == "prepared"
        assert prepared.prepared.command == intent
        result = call("Commit", prepared.prepared)
        assert result.WhichOneof("result") == "receipt"
        assert result.receipt.command == intent and result.receipt.effect == 3
        assert call("Lookup", intent.key) == call("Commit", prepared.prepared) == result
        assert len(owner.effects) == 1 and owner.effects[0].WhichOneof("action") == "stop"


def eligible(status, target):
    capability = status.context.compact
    return (status.execution == target and not target.HasField("turn_id")
            and status.state == s.EXECUTION_STATE_RUNNING and status.context.context_epoch > 0
            and capability.support == s.CompactCapability.SUPPORT_SUPPORTED
            and capability.readiness == s.CompactCapability.READINESS_IDLE
            and capability.HasField("approval_required") and bool(capability.capability_revision))


def old_manager():
    server = grpc.server(ThreadPoolExecutor(max_workers=1))
    calls = []

    def get_execution(request, _context):
        calls.append("read")
        return old.ExecutionResult(status=old.ExecutionStatus(execution=request, state=1))

    def prepare(request, _context):
        calls.append(request.WhichOneof("action"))
        return old.CommandResult(failure=6)

    for service, method, handler, request in [
        ("Sessions", "GetExecution", get_execution, old.ExecutionRef),
        ("Controls", "Prepare", prepare, old.Command),
    ]:
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
            "xmsg.sessions.v1." + service, {method: grpc.unary_unary_rpc_method_handler(
                handler, request_deserializer=request.FromString,
                response_serializer=lambda result: result.SerializeToString())}),))
    with running(server) as channel:
        target = s.ExecutionRef(session=s.SessionRef(node="local", session_id="s"), generation=1)
        status = SessionsStub(channel).GetExecution(target, timeout=3).status
        assert status.execution == target and not status.HasField("context")
        assert not eligible(status, target) and calls == ["read"]
        # Direct compatibility probe: an old decoder must not reinterpret tag 7 as Stop.
        cmd = c.Command(key=c.OperationKey(operation_id="compact"),
                        compact=c.CompactArgs(execution=target, expected_context_epoch=12,
                                              capability_revision=b"revision", reason=c.CompactArgs.REASON_OPERATOR))
        assert controls.ControlsStub(channel).Prepare(cmd, timeout=3).failure == c.COMMAND_FAILURE_UNSUPPORTED
        assert calls == ["read", None]
        status.context.context_epoch = 12
        cap = status.context.compact
        cap.readiness = s.CompactCapability.READINESS_IDLE
        cap.capability_revision = b"revision"
        cap.approval_required = False
        for support in (0, s.CompactCapability.SUPPORT_UNSUPPORTED, 999):
            cap.support = support
            assert not eligible(status, target)
        cap.support = s.CompactCapability.SUPPORT_SUPPORTED
        assert eligible(status, target)  # synthetic positive control only


def evidence():
    key = c.OperationKey(operation_id="compact")
    exact = s.ExecutionRef(session=s.SessionRef(node="local", session_id="s"), generation=1)
    marker = s.ContextMarkerRef(execution=exact, marker_id=b"marker")
    status = s.ExecutionStatus(execution=exact, state=s.EXECUTION_STATE_RUNNING,
                               context=s.ContextStatus(context_epoch=13, last_marker=marker))
    legacy = old.ExecutionStatus.FromString(status.SerializeToString())
    assert legacy.execution.generation == 1 and legacy.state == 1
    for name, detail in [
        ("prepared", c.CompactPrepared(expires_unix_ms=10, decision_id="approval")),
        ("admitted", c.CompactAdmitted(phase=c.CompactAdmitted.PHASE_SUBMITTED)),
        ("completed", c.CompactCompleted(previous_context_epoch=12, context_epoch=13,
                                         marker=marker, observed_unix_ms=9)),
        ("unsupported", c.CompactUnsupported(reason=s.COMPACT_UNSUPPORTED_REASON_NO_ADAPTER)),
        ("refused", c.CompactRefused(failure=c.COMMAND_FAILURE_STALE,
                                     reason=c.CompactRefused.REASON_STALE_CONTEXT)),
        ("unknown", key),
    ]:
        payload = c.CompactionDetail(key=key, execution=exact, expected_context_epoch=12,
                                     **{name: detail})
        decoded = c.CompactionDetail.FromString(payload.SerializeToString())
        assert decoded == payload and decoded.WhichOneof("outcome") == name
        if name == "unsupported":
            result = c.CommandResult(failure=c.COMMAND_FAILURE_UNSUPPORTED, compaction=payload)
            assert old.CommandResult.FromString(result.SerializeToString()).failure == 6
            assert not payload.HasField("receipt_revision")
    assert c.Command.DESCRIPTOR.fields_by_name["compact"].number == 7
    assert c.CommandResult.DESCRIPTOR.fields_by_name["compaction"].number == 5
    assert s.ExecutionStatus.DESCRIPTOR.fields_by_name["context"].number == 3


if __name__ == "__main__":
    old_stop()
    old_manager()
    evidence()
    print("PASS legacy Stop, absent and unknown compaction support, typed outcomes and marker")
