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
        self.review_allowed = True
        self.furnish_details = True
        self.pending_ref = "permission-1"

    def validate(self, command):
        verb = command.WhichOneof("action")
        if not command.key.operation_id:
            return c.COMMAND_FAILURE_INVALID
        if verb not in ("stop", "interrupt", "decide_permission"):
            return c.COMMAND_FAILURE_UNSUPPORTED
        ref = getattr(command, verb)
        if verb == "decide_permission":
            if ref.decision not in (c.PERMISSION_DECISION_ALLOW_ONCE, c.PERMISSION_DECISION_DENY):
                return c.COMMAND_FAILURE_INVALID
            if not self.review_allowed:
                return c.COMMAND_FAILURE_DENIED
            if ref.approval_ref != self.pending_ref:
                return c.COMMAND_FAILURE_STALE
            ref = ref.execution
        if not ref.session.node or not ref.session.session_id or not ref.generation:
            return c.COMMAND_FAILURE_INVALID
        if verb == "stop" and ref.HasField("turn_id") or verb == "interrupt" and not ref.turn_id:
            return c.COMMAND_FAILURE_INVALID
        if ref.session != self.current.session or ref.generation != self.current.generation:
            return c.COMMAND_FAILURE_STALE
        if verb in ("interrupt", "decide_permission") and ref.turn_id != self.current.turn_id:
            return c.COMMAND_FAILURE_STALE

    def Prepare(self, command, context):
        key = command.key.operation_id
        if key in self.records:
            approval, result = self.records[key]
            if command != approval.command:
                return failure(c.COMMAND_FAILURE_CONFLICT)
            if command.HasField("decide_permission") and result.HasField("prepared"):
                reason = self.validate(command)
                return failure(reason) if reason else self.prepare_result(result)
            return result
        reason = self.validate(command)
        if reason:
            return failure(reason)
        approval = c.Approval(command=command, intent=token_bytes(16), expires_unix_ms=self.now + 30)
        result = c.CommandResult(prepared=approval)
        self.records[key] = (approval, result)
        return self.prepare_result(result)

    def prepare_result(self, result):
        if not self.furnish_details or not result.prepared.command.HasField("decide_permission"):
            return result
        return c.CommandResult(prepared=result.prepared, review_detail=c.ReviewDetail(
            action=c.REVIEW_ACTION_READ,
            items=[c.ReviewItem(kind=c.REVIEW_ITEM_KIND_LOCATION, withholding=c.REVIEW_WITHHOLDING_REDACTED)],
            counts=c.ReviewCounts(total_items=2, omitted_items=1),
        ))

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
        if original.command.HasField("stop"):
            self.observe_end(original.command.stop)
        return result

    def observe_end(self, execution):
        for approval, result in self.records.values():
            if result.HasField("receipt") and approval.command.HasField("stop") and approval.command.stop == execution:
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
        receipt = c.CommandReceipt(command=valid, effect=c.EFFECT_UNKNOWN)
        assert stub.Lookup(valid.key, timeout=3).receipt == receipt
        assert stub.Commit(approval, timeout=3).receipt == receipt
        assert owner.effects == [valid]
        print("PASS conflict, lost response, UNKNOWN without quiescence, one interrupt")
        owner.lose_response = False
        latest = s.ExecutionRef(session=first.session, generation=3)
        final = command("new", "stop", latest)
        prepared = stub.Prepare(final, timeout=3).prepared
        assert stub.Commit(prepared, timeout=3).receipt.effect == c.EFFECT_CONFIRMED
        assert stub.Lookup(valid.key, timeout=3).receipt == receipt
        assert owner.effects == [valid, final]
        print("PASS explicit fresh stop reaches only the selected generation")
        assert not stub.Prepare(final, timeout=3).HasField("review_detail")

        def decide(key, ref, decision):
            return command(key, "decide_permission", c.DecidePermission(
                execution=owner.current, approval_ref=ref, decision=decision,
            ))

        request = decide("permission", owner.pending_ref, c.PERMISSION_DECISION_ALLOW_ONCE)
        invalid = decide("unknown", owner.pending_ref, 99)
        assert stub.Prepare(invalid, timeout=3).failure == c.COMMAND_FAILURE_INVALID
        assert stub.Prepare(decide("stale", "before", c.PERMISSION_DECISION_DENY), timeout=3).failure == c.COMMAND_FAILURE_STALE
        owner.furnish_details = False
        old = stub.Prepare(request, timeout=3)
        assert old.HasField("prepared") and not old.HasField("review_detail")
        owner.furnish_details = True
        review = stub.Prepare(request, timeout=3)
        assert review.prepared == old.prepared
        assert review.HasField("review_detail")
        assert review.review_detail.counts.total_items == 2
        assert stub.Prepare(request, timeout=3) == review
        assert not stub.Lookup(request.key, timeout=3).HasField("review_detail")
        assert "review_detail" not in c.Approval.DESCRIPTOR.fields_by_name
        assert c.Approval.FromString(review.prepared.SerializeToString()) == review.prepared
        owner.review_allowed = False
        replay = stub.Prepare(request, timeout=3)
        assert replay.failure == c.COMMAND_FAILURE_DENIED and not replay.HasField("review_detail")
        assert stub.Commit(review.prepared, timeout=3).failure == c.COMMAND_FAILURE_DENIED
        owner.review_allowed = True
        fresh = decide("fresh-permission", owner.pending_ref, c.PERMISSION_DECISION_DENY)
        prepared = stub.Prepare(fresh, timeout=3)
        owner.pending_ref = "permission-2"
        stale = stub.Prepare(fresh, timeout=3)
        assert stale.failure == c.COMMAND_FAILURE_STALE and not stale.HasField("review_detail")
        assert stub.Commit(prepared.prepared, timeout=3).failure == c.COMMAND_FAILURE_STALE
        assert owner.effects == [valid, final]
        current = decide("current", owner.pending_ref, c.PERMISSION_DECISION_ALLOW_ONCE)
        review = stub.Prepare(current, timeout=3)
        outcome = stub.Commit(review.prepared, timeout=3)
        assert outcome.HasField("receipt") and not outcome.HasField("review_detail")
        assert stub.Commit(review.prepared, timeout=3) == outcome
        assert stub.Lookup(current.key, timeout=3) == outcome
        assert owner.effects == [valid, final, current]
        print("PASS exact permission binding, Prepare-only detail, replay and revocation")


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
