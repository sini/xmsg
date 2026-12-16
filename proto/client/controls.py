"""Synthetic session owner and generated gRPC consumer. No runtime or WS adapter."""

from concurrent.futures import ThreadPoolExecutor
from secrets import token_bytes

import grpc
from xmsg.sessions.v1 import control_pb2 as c
from xmsg.sessions.v1 import control_pb2_grpc as rpc
from xmsg.sessions.v1 import session_pb2 as s


def failure(reason):
    return c.CommandResult(failure=reason)


class Owner(rpc.ControlsServicer):
    def __init__(self):
        self.current = s.ExecutionRef(session=s.SessionRef(node="local", session_id="s"),
                                      generation=1, turn_id="turn1")
        self.now = 100
        self.records = {}
        self.effects = []
        self.lose_response = False

    def validate(self, command):
        verb = command.WhichOneof("action")
        if not command.key.operation_id or not verb:
            return c.COMMAND_FAILURE_INVALID
        ref = getattr(command, verb)
        if not ref.session.node or not ref.session.session_id or not ref.generation:
            return c.COMMAND_FAILURE_INVALID
        if verb == "stop" and ref.HasField("turn_id") or verb == "interrupt" and not ref.turn_id:
            return c.COMMAND_FAILURE_INVALID
        if ref.session != self.current.session or ref.generation != self.current.generation:
            return c.COMMAND_FAILURE_STALE
        if verb == "interrupt" and ref.turn_id != self.current.turn_id:
            return c.COMMAND_FAILURE_STALE

    def Prepare(self, command, context):
        key = command.key.operation_id
        if key in self.records:
            approval, result = self.records[key]
            return result if command == approval.command else failure(c.COMMAND_FAILURE_CONFLICT)
        reason = self.validate(command)
        if reason:
            return failure(reason)
        approval = c.Approval(command=command, intent=token_bytes(16), expires_unix_ms=self.now + 30)
        result = c.CommandResult(prepared=approval)
        self.records[key] = (approval, result)
        return result

    def Lookup(self, key, context):
        record = self.records.get(key.operation_id)
        return record[1] if record else failure(c.COMMAND_FAILURE_NOT_FOUND)

    def Commit(self, approval, context):
        key = approval.command.key.operation_id
        if key not in self.records:
            return failure(c.COMMAND_FAILURE_NOT_FOUND)
        original, result = self.records[key]
        if original != approval:
            return failure(c.COMMAND_FAILURE_CONFLICT)
        if not result.HasField("prepared"):
            return result
        reason = self.validate(approval.command)
        if self.now >= original.expires_unix_ms:
            reason = c.COMMAND_FAILURE_EXPIRED
        if reason:
            result = failure(reason)
            self.records[key] = (original, result)
            return result
        result = c.CommandResult(receipt=c.CommandReceipt(command=original.command, effect=c.EFFECT_UNKNOWN))
        self.records[key] = (original, result)
        self.effects.append(original.command)
        if self.lose_response:
            context.abort(grpc.StatusCode.UNAVAILABLE, "response lost after handoff")
        self.confirm(original.command)
        return result

    def confirm(self, command):
        approval, result = self.records[command.key.operation_id]
        if result.HasField("receipt") and approval.command == command:
            result.receipt.effect = c.EFFECT_CONFIRMED


def exercise(owner, target):
    def command(key, verb, ref):
        return c.Command(key=c.OperationKey(operation_id=key), **{verb: ref})

    with grpc.insecure_channel(target) as channel:
        stub = rpc.ControlsStub(channel)
        first = s.ExecutionRef(session=owner.current.session, generation=1)
        assert stub.Prepare(command("bad", "interrupt", first), timeout=3).failure == c.COMMAND_FAILURE_INVALID
        assert stub.Prepare(command("bad", "stop", owner.current), timeout=3).failure == c.COMMAND_FAILURE_INVALID
        stop = stub.Prepare(command("s", "stop", first), timeout=3).prepared
        interrupt = stub.Prepare(command("i", "interrupt", owner.current), timeout=3).prepared
        owner.current.turn_id = "turn2"
        assert stub.Commit(interrupt, timeout=3).failure == c.COMMAND_FAILURE_STALE
        owner.current.generation = 2
        assert stub.Commit(stop, timeout=3).failure == c.COMMAND_FAILURE_STALE
        expired = stub.Prepare(command("e", "interrupt", owner.current), timeout=3).prepared
        owner.now = expired.expires_unix_ms
        assert stub.Commit(expired, timeout=3).failure == c.COMMAND_FAILURE_EXPIRED
        assert not owner.effects
        print("PASS wrong selector, changed turn, replacement generation and expiry caused zero effects")

        valid = command("k", "interrupt", owner.current)
        approval = stub.Prepare(valid, timeout=3).prepared
        assert stub.Prepare(valid, timeout=3).prepared == approval
        changed = command("k", "stop", first)
        assert stub.Prepare(changed, timeout=3).failure == c.COMMAND_FAILURE_CONFLICT
        altered = c.Approval(command=changed, intent=approval.intent, expires_unix_ms=approval.expires_unix_ms)
        assert stub.Commit(altered, timeout=3).failure == c.COMMAND_FAILURE_CONFLICT
        owner.lose_response = True
        try:
            stub.Commit(approval, timeout=3)
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.UNAVAILABLE
        else:
            raise AssertionError("expected response loss")

    with grpc.insecure_channel(target) as channel:
        stub = rpc.ControlsStub(channel)
        owner.current.generation = 3
        owner.confirm(changed)
        assert stub.Lookup(valid.key, timeout=3).receipt.effect == c.EFFECT_UNKNOWN
        assert stub.Commit(approval, timeout=3).receipt.effect == c.EFFECT_UNKNOWN
        owner.confirm(valid)
        receipt = c.CommandReceipt(command=valid, effect=c.EFFECT_CONFIRMED)
        assert stub.Lookup(valid.key, timeout=3).receipt == receipt
        assert stub.Commit(approval, timeout=3).receipt == receipt
        assert owner.effects == [valid]
        print("PASS conflict, lost response, UNKNOWN, matching late confirmation, one interrupt")
        owner.lose_response = False
        latest = s.ExecutionRef(session=first.session, generation=3)
        final = command("new", "stop", latest)
        prepared = stub.Prepare(final, timeout=3).prepared
        assert stub.Commit(prepared, timeout=3).receipt.effect == c.EFFECT_CONFIRMED
        assert owner.effects == [valid, final]
        print("PASS explicit fresh stop reaches only the selected generation")


if __name__ == "__main__":
    owner = Owner()
    server = grpc.server(ThreadPoolExecutor(max_workers=1))
    rpc.add_ControlsServicer_to_server(owner, server)
    target = f"127.0.0.1:{server.add_insecure_port('127.0.0.1:0')}"
    server.start()
    try:
        exercise(owner, target)
    finally:
        server.stop(0).wait()
