"""Generated-only classifier conformance. Stdio drives the synthetic adapters."""
import sys

import grpc

from xmsg.sessions.v1 import control_pb2 as c
from xmsg.sessions.v1 import decision_history_pb2 as h
from xmsg.sessions.v1 import requests_pb2 as r
from xmsg.sessions.v1.control_pb2_grpc import ControlsStub
from xmsg.sessions.v1.decision_history_pb2_grpc import DecisionHistoryStub
from xmsg.sessions.v1.requests_pb2_grpc import RequestsStub
from request_policy import classify


def step(action):
    print(action, flush=True)
    assert input() == "ok"


address, token = input().split()
options = dict(timeout=8, metadata=(("x-fixture", token),))
channel = grpc.insecure_channel(address)


def watch(**position):
    return RequestsStub(channel).Watch(
        r.RequestSelection(source_id="node", scope_id="one", **position), **options)


def snapshot():
    stream = watch()
    rows = next(stream).snapshot
    assert not rows.next_before
    cut = next(stream).ready.after
    assert cut
    stream.cancel()
    return {row.request.request_id: row for row in rows.pending}, cut


def prepare(row, op):
    emitted = []
    classify(row.SerializeToString(), emitted.append)
    assert len(emitted) == 1
    cmd = c.Command(key=c.OperationKey(operation_id=op), decide_request=emitted[0])
    reply = ControlsStub(channel).Prepare(cmd, **options)
    assert reply.HasField("prepared") and reply.prepared.command == cmd, reply
    return reply.prepared


def commit(approval):
    return ControlsStub(channel).Commit(approval, **options)


def facts(cursor=b""):
    return DecisionHistoryStub(channel).Page(
        h.DecisionPageRequest(source_id="node", page_size=1, cursor=cursor), **options)


def denied(stream):
    try:
        next(stream)
    except grpc.RpcError as error:
        assert error.code() == grpc.StatusCode.PERMISSION_DENIED
        return
    raise AssertionError("protected page released after revocation")


assert __debug__
if len(sys.argv) == 3 and sys.argv[1] == "claude-hook":
    rows, _ = snapshot()
    approval = prepare(rows[sys.argv[2].encode()], "native-hook")
    submitted = commit(approval)
    assert submitted.receipt.effect == c.EFFECT_UNKNOWN
    assert ControlsStub(channel).Lookup(approval.command.key, **options) == submitted
    assert commit(approval) == submitted
    assert not facts().facts
    assert not snapshot()[0]
    channel.close()
    sys.exit(0)

first = next(watch(page_size=1)).snapshot
assert len(first.pending) == 1 and first.next_before
step("revoked")
denied(watch(before=first.next_before))
step("restore")
first = next(watch(page_size=1)).snapshot
step("hide")
assert next(watch(before=first.next_before)).gap == r.REQUEST_GAP_RESET_REQUIRED
hidden, _ = snapshot()
assert hidden[b"inside"].policy_facts[0].workspace_relation == r.WORKSPACE_RELATION_WITHHELD
step("restore")

# Freeze three rows, insert a fourth between pages. Only replay may introduce it.
first = next(watch(page_size=1)).snapshot
step("publish later")
stream = watch(before=first.next_before)
second = next(stream).snapshot
assert [p.request.request_id for p in [*first.pending, *second.pending]] == [b"observed", b"outside", b"inside"]
cut = next(stream).ready.after
assert cut
channel.close()
channel = grpc.insecure_channel(address)
stream = watch(after=cut)
change = next(stream).change
assert change.upsert.request.request_id == b"later"
assert change.after and next(stream).ready.after == change.after
stream.cancel()
stream = watch(after=change.after)
assert next(stream).ready.after == change.after
step("withdraw later")
withdrawn = next(stream).change
assert withdrawn.decision_withdrawn == change.upsert.request
step("remove later")
assert next(stream).change.removed == change.upsert.request
stream.cancel()
step("retention")
assert next(watch(after=cut)).gap == r.REQUEST_GAP_RETENTION
step("expire")
assert next(watch(after=cut)).gap == r.REQUEST_GAP_RESET_REQUIRED

rows, _ = snapshot()
for row in (hidden[b"inside"], rows[b"observed"]):
    emitted = []
    classify(row.SerializeToString(), emitted.append)
    assert not emitted
assert not rows[b"observed"].allowed
assert rows[b"observed"].capability == r.REQUEST_CAPABILITY_OBSERVE_ONLY

# A changed incarnation cannot redirect a valid choice.
one = prepare(rows[b"inside"], "first")
stale = c.Command.FromString(one.command.SerializeToString())
stale.key.operation_id = "stale"
target = stale.decide_request.request.target
if target.HasField("endpoint"):
    target.endpoint.incarnation += 1
else:
    target.execution.generation += 1
assert ControlsStub(channel).Prepare(stale, **options).failure == c.COMMAND_FAILURE_STALE
other = prepare(rows[b"inside"], "competing")
forged = c.Approval.FromString(one.SerializeToString())
forged.command.decide_request.decision = c.PERMISSION_DECISION_DENY
assert commit(forged).failure == c.COMMAND_FAILURE_CONFLICT
unsupported = c.Command.FromString(one.command.SerializeToString())
unsupported.key.operation_id = "unsupported"
unsupported.decide_request.request.CopyFrom(rows[b"observed"].request)
assert ControlsStub(channel).Prepare(unsupported, **options).failure == c.COMMAND_FAILURE_UNSUPPORTED
lost = ControlsStub(channel).Commit.future(one, **options)
assert lost.code() == grpc.StatusCode.OK
del lost
channel.close()
channel = grpc.insecure_channel(address)
lookup = ControlsStub(channel).Lookup(one.command.key, **options)
assert lookup.receipt.effect == c.EFFECT_CONFIRMED and lookup.receipt.command == one.command
assert commit(one) == lookup
assert commit(other).failure == c.COMMAND_FAILURE_STALE
two = prepare(rows[b"outside"], "second")
assert commit(two).receipt.effect == c.EFFECT_CONFIRMED
latest = facts()
assert latest.status == h.DECISION_PAGE_STATUS_MORE
older = facts(latest.next_cursor)
assert older.status == h.DECISION_PAGE_STATUS_COMPLETE
assert len(latest.facts) == len(older.facts) == 1
for page, approval, outcome in ((older, one, h.DECISION_OUTCOME_ALLOWED_ONCE),
                                (latest, two, h.DECISION_OUTCOME_DENIED)):
    fact = page.facts[0]
    assert fact.outcome == outcome and fact.kind == h.DECISION_KIND_PERMISSION
    assert fact.evidence.request == approval.command.decide_request.request
    assert fact.target == fact.evidence.request.target
    assert fact.evidence.actor_ref == b"classifier" and not fact.HasField("display_actor")
    assert fact.evidence.delegation_ref == b"synthetic-delegation"
assert facts().facts == latest.facts

for operation in ("object", "root", "observe", "revoked", "withdraw", "fallback", "race"):
    name = "defer" if operation == "fallback" else operation
    step("publish " + name)
    rows, _ = snapshot()
    if name == "defer":
        step("fallback defer")
        continue
    approval = prepare(rows[name.encode()], name)
    step(operation + " " + name)
    if operation == "revoked":
        try:
            commit(approval)
        except grpc.RpcError as error:
            assert error.code() == grpc.StatusCode.PERMISSION_DENIED
        else:
            raise AssertionError("revoked delegation accepted")
        step("restore")
        assert commit(approval).failure == c.COMMAND_FAILURE_DENIED
    elif operation == "observe":
        assert commit(approval).failure == c.COMMAND_FAILURE_DENIED
        step("restore")
    elif operation == "race":
        assert commit(approval).receipt.effect == c.EFFECT_REFUSED
    else:
        assert commit(approval).failure in (c.COMMAND_FAILURE_STALE, c.COMMAND_FAILURE_UNSUPPORTED)
channel.close()
print("done", flush=True)
