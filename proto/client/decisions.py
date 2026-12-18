"""Generated-client contract probes. No production policy or storage implementation."""

from hashlib import sha256

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from xmsg.sessions.v1 import control_pb2 as c
from xmsg.sessions.v1 import decision_history_pb2 as h
from xmsg.sessions.v1 import session_pb2 as s
from xmsg.sessions.v1 import requests_pb2 as r

from controls import Owner


def old_command_type(before=5):
    # Reconstruct both pinned predecessors.
    file = descriptor_pb2.FileDescriptorProto()
    c.DESCRIPTOR.CopyToProto(file)
    command = next(m for m in file.message_type if m.name == "Command")
    assert command.field[-1].number == 6 and file.message_type[-1].name == "DecideRequest"
    assert file.dependency[-1] == "xmsg/sessions/v1/decision_history.proto"
    del command.field[-1]
    del file.message_type[-1]
    del file.dependency[-1]
    assert sha256(file.SerializeToString(deterministic=True)).hexdigest() == (
        "6112285b5d4773c4c7c60ff0c8c4692d22e21c6638cea6d8466f51cd357f816d"
    )
    if before == 6:
        return decoder(file)
    assert command.field[-1].number == 5 and file.message_type[-1].name == "DeclineHeldIntent"
    del command.field[-1]
    del file.message_type[-1]
    assert sha256(file.SerializeToString(deterministic=True)).hexdigest() == (
        "4801bd03f2eb4d9c1cbd42152daa5dd0b8fcf305713ef1c1fa595db9725dc4cc"
    )
    return decoder(file)


def decoder(file):
    pool = descriptor_pool.DescriptorPool()
    pool.AddSerializedFile(s.DESCRIPTOR.serialized_pb)
    return message_factory.GetMessageClass(pool.Add(file).message_types_by_name["Command"])


def decline(authority, hold, revision):
    assert 0 < len(authority.encode()) <= 128 and authority.isprintable()
    assert 0 < len(hold) <= 64 and len(revision) == 32
    return c.Command(
        key=c.OperationKey(operation_id="decline-1"),
        decline_held_intent=c.DeclineHeldIntent(
            authority_id=authority, hold_id=hold, hold_revision=revision
        ),
    )


def check_target(target):
    if target.HasField("execution"):
        ref = target.execution
        assert ref.session.node and ref.session.session_id and ref.generation
        assert not ref.HasField("turn_id") or ref.turn_id
    else:
        ref = target.endpoint
        assert ref.node and ref.endpoint and ref.state_epoch and ref.incarnation


def check_page(request, reply):
    """Verify one source response before committing facts and its cursor together."""
    assert 0 < len(request.source_id.encode()) <= 128 and request.source_id.isprintable()
    assert 1 <= request.page_size <= 50 and len(request.cursor) <= 4096
    if request.HasField("filter"):
        check_target(request.filter)
    assert request.HasField("from_unix_ms") == request.HasField("until_unix_ms")
    if request.HasField("until_unix_ms"):
        assert 0 <= request.from_unix_ms < request.until_unix_ms
        assert request.until_unix_ms - request.from_unix_ms <= 30 * 86400000
    assert reply.ByteSize() <= 65536 and len(reply.next_cursor) <= 4096
    assert len(reply.facts) <= request.page_size
    if reply.status in (
        h.DECISION_PAGE_STATUS_DENIED, h.DECISION_PAGE_STATUS_UNSUPPORTED,
        h.DECISION_PAGE_STATUS_INVALID, h.DECISION_PAGE_STATUS_UNAVAILABLE,
        h.DECISION_PAGE_STATUS_RESET_REQUIRED,
    ):
        assert not reply.facts and not reply.next_cursor and not reply.HasField("retained_from_unix_ms")
        if reply.status == h.DECISION_PAGE_STATUS_DENIED:
            assert not reply.source_id
        else:
            assert reply.source_id in ("", request.source_id)
        return
    assert reply.source_id == request.source_id
    assert reply.status in (h.DECISION_PAGE_STATUS_COMPLETE, h.DECISION_PAGE_STATUS_MORE, h.DECISION_PAGE_STATUS_GAP)
    assert reply.retained_from_unix_ms >= 0
    if reply.status == h.DECISION_PAGE_STATUS_MORE:
        assert reply.next_cursor
    if reply.status == h.DECISION_PAGE_STATUS_COMPLETE:
        assert not reply.next_cursor
    assert not reply.next_cursor or reply.next_cursor != request.cursor
    assert len({fact.event_id for fact in reply.facts}) == len(reply.facts)
    for fact in reply.facts:
        assert fact.event_id and fact.settled_unix_ms >= 0
        assert fact.kind in h.DecisionKind.values() and fact.kind
        assert fact.outcome in h.DecisionOutcome.values() and fact.outcome
        check_target(fact.target)
        if request.HasField("filter"):
            assert request.filter == fact.target
        if request.HasField("until_unix_ms"):
            assert request.from_unix_ms <= fact.settled_unix_ms < request.until_unix_ms


def exercise_decline(stub, command):
    """Call with an authorized stub and an outstanding hold from a test authority."""
    prepared = stub.Prepare(command, timeout=3)
    assert prepared.HasField("prepared") and prepared.prepared.command == command
    assert not prepared.HasField("review_detail")
    committed = stub.Commit(prepared.prepared, timeout=3)
    assert committed.receipt.command == command and committed.receipt.effect == c.EFFECT_CONFIRMED
    assert not committed.HasField("review_detail")
    assert stub.Lookup(command.key, timeout=3) == committed
    return committed


def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError("invalid vector accepted")


if __name__ == "__main__":
    assert __debug__
    from request_policy import exercise
    exercise()
    pre6 = old_command_type(before=6)
    bound = c.Command(key=c.OperationKey(operation_id="client-1"), decide_request=c.DecideRequest(
        request=h.RequestRef(source_id="node", request_id=b"id", revision=b"revision",
                             target=h.DecisionTarget(endpoint=h.DecisionEndpoint(
                                 node="node", endpoint="session", state_epoch="epoch", incarnation=7))),
        decision=c.PERMISSION_DECISION_ALLOW_ONCE))
    unknown = pre6.FromString(bound.SerializeToString())
    assert unknown.WhichOneof("action") is None
    assert c.Command.FromString(unknown.SerializeToString()) == bound
    unsupported = Owner()
    for item in (unknown, bound):
        assert unsupported.Prepare(item, None).failure == c.COMMAND_FAILURE_UNSUPPORTED
    assert not unsupported.records and not unsupported.effects
    print("PASS pre-6 decoder cannot reinterpret the bound decision, no effects")
    old = old_command_type()
    hold = b"r_" + b"0" * 32
    cmd = decline("sender", hold, b"x" * 32)
    legacy = old.FromString(cmd.SerializeToString())
    assert legacy.WhichOneof("action") is None
    assert c.Command.FromString(legacy.SerializeToString()) == cmd
    owner = Owner()
    for request in (legacy, cmd):
        assert owner.Prepare(request, None).failure == c.COMMAND_FAILURE_UNSUPPORTED
    assert not owner.records and not owner.effects
    assert old.FromString(c.Command(decide_permission=c.DecidePermission()).SerializeToString()).WhichOneof("action") == "decide_permission"
    reject(decline, "", hold, bytes(32))
    reject(decline, "sender", b"", bytes(32))
    reject(decline, "sender", hold, bytes(31))
    print("PASS pre-5 decoder retained unknown bytes, execution-only consumer returned UNSUPPORTED without effects")
    target = h.DecisionTarget(endpoint=h.DecisionEndpoint(node="n", endpoint="dst", state_epoch="e", incarnation=1))
    fact = h.DecisionFact(event_id=b"1", target=target, kind=h.DECISION_KIND_HELD_SEND,
                          outcome=h.DECISION_OUTCOME_DECLINED, settled_unix_ms=5)
    req = h.DecisionPageRequest(source_id="sender", page_size=2, filter=target)
    more = h.DecisionPage(source_id="sender", status=h.DECISION_PAGE_STATUS_MORE, facts=[fact], next_cursor=b"next")
    check_page(req, more)
    req.cursor = more.next_cursor
    check_page(req, h.DecisionPage(source_id="sender", status=h.DECISION_PAGE_STATUS_COMPLETE))
    check_page(req, h.DecisionPage(source_id="sender", status=h.DECISION_PAGE_STATUS_GAP,
                                   retained_from_unix_ms=4, next_cursor=b"later"))
    for status in (h.DECISION_PAGE_STATUS_DENIED, h.DECISION_PAGE_STATUS_UNAVAILABLE, h.DECISION_PAGE_STATUS_RESET_REQUIRED):
        check_page(req, h.DecisionPage(status=status))
        reject(check_page, req, h.DecisionPage(status=status, next_cursor=b"advance"))
    reject(check_page, req, h.DecisionPage(status=h.DECISION_PAGE_STATUS_DENIED, retained_from_unix_ms=0))
    reject(check_page, req, more)
    req.cursor = b""
    for field, value in (("source_id", "other"), ("status", 0), ("next_cursor", b""), ("next_cursor", bytes(4097))):
        invalid = h.DecisionPage.FromString(more.SerializeToString())
        setattr(invalid, field, value)
        reject(check_page, req, invalid)
    reject(check_page, req, h.DecisionPage(source_id="sender", status=h.DECISION_PAGE_STATUS_COMPLETE, facts=[fact, fact]))
    wrong_target = h.DecisionPage.FromString(more.SerializeToString())
    wrong_target.facts[0].target.endpoint.incarnation += 1
    reject(check_page, req, wrong_target)
    too_large = h.DecisionPage.FromString(more.SerializeToString())
    too_large.facts[0].display_actor = "x" * 65536
    reject(check_page, req, too_large)
    req.from_unix_ms = 0
    req.until_unix_ms = 30 * 86400000 + 1
    reject(check_page, req, more)
    req.until_unix_ms -= 1
    check_page(req, more)
    req.page_size = 51
    reject(check_page, req, more)
    assert set(h.DecisionFact.DESCRIPTOR.fields_by_name) == {
        "event_id", "target", "kind", "outcome", "settled_unix_ms", "display_actor", "evidence"
    }
    assert set(h.DecisionEvidence.DESCRIPTOR.fields_by_name) == {"request", "actor_ref", "delegation_ref"}
    assert not fact.HasField("evidence")
    ref = bound.decide_request.request
    assert ref.target.WhichOneof("selector") == "endpoint"
    pending = r.PendingRequest(request=ref, action=c.REVIEW_ACTION_READ,
                               scope=r.RequestScope(resource=r.RequestScope.RESOURCE_FILE,
                                                    resource_ref=b"resource", extent=r.RequestScope.EXTENT_SINGLE_REQUEST),
                               capability=r.REQUEST_CAPABILITY_DECIDE, allowed=[c.PERMISSION_DECISION_ALLOW_ONCE, c.PERMISSION_DECISION_DENY])
    frames = [
        r.RequestFrame(snapshot=r.RequestSnapshot(pending=[pending], next_before=b"older")),
        r.RequestFrame(ready=r.RequestReady(after=b"cut")),
        r.RequestFrame(change=r.RequestChange(after=b"a", decision_withdrawn=ref)),
        r.RequestFrame(change=r.RequestChange(after=b"b", removed=ref)),
        r.RequestFrame(gap=r.REQUEST_GAP_LAGGED),
    ]
    decoded = [r.RequestFrame.FromString(frame.SerializeToString()) for frame in frames]
    assert decoded == frames
    assert [frame.change.WhichOneof("change") for frame in decoded[2:4]] == ["decision_withdrawn", "removed"]
    audit = h.DecisionFact(target=ref.target, kind=h.DECISION_KIND_PERMISSION,
                           outcome=h.DECISION_OUTCOME_ALLOWED_ONCE, event_id=b"event", settled_unix_ms=1,
                           evidence=h.DecisionEvidence(request=ref, actor_ref=b"classifier", delegation_ref=b"grant"))
    assert h.DecisionFact.FromString(audit.SerializeToString()).evidence.request == ref
    print("PASS request wire shapes: endpoint without turn, withdrawal vs removal, correlated evidence")
    print("PASS per-source decisions, exact filter, completion, gap, reset, refusal, cursor and bounds controls")
