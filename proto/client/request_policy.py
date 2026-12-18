"""Generated-only policy vectors. Synthetic source projections, no live adapters."""

from xmsg.sessions.v1 import control_pb2 as c
from xmsg.sessions.v1 import decision_history_pb2 as h
from xmsg.sessions.v1 import requests_pb2 as r
from xmsg.sessions.v1 import session_pb2 as s


def classify(encoded, send):
    """The fixture's policy, independent of target type and opaque identifiers."""
    row = r.PendingRequest.FromString(encoded)
    if (row.action != c.REVIEW_ACTION_READ or row.scope.resource != r.RequestScope.RESOURCE_FILE
            or row.scope.extent != r.RequestScope.EXTENT_SINGLE_REQUEST
            or row.capability != r.REQUEST_CAPABILITY_DECIDE):
        return
    facts = row.policy_facts
    if len(facts) > 8 or r.PendingRequest(policy_facts=facts).ByteSize() > 256:
        return
    if len(facts) != 1 or facts[0].WhichOneof("fact") != "workspace_relation":
        return
    choice = {
        r.WORKSPACE_RELATION_INSIDE: c.PERMISSION_DECISION_ALLOW_ONCE,
        r.WORKSPACE_RELATION_OUTSIDE: c.PERMISSION_DECISION_DENY,
    }.get(facts[0].workspace_relation)
    if choice is not None and choice in row.allowed:
        send(c.DecideRequest(request=row.request, decision=choice))


def exercise():
    hook = h.DecisionTarget(endpoint=h.DecisionEndpoint(
        node="node", endpoint="session", state_epoch="epoch", incarnation=7))
    managed = h.DecisionTarget(execution=s.ExecutionRef(
        session=s.SessionRef(node="node", session_id="session"), generation=7, turn_id="turn"))
    for target in (hook, managed):
        emitted = []
        for index, relation in enumerate((
            r.WORKSPACE_RELATION_INSIDE, r.WORKSPACE_RELATION_OUTSIDE,
            r.WORKSPACE_RELATION_WITHHELD, r.WORKSPACE_RELATION_UNAVAILABLE,
            r.WORKSPACE_RELATION_UNSPECIFIED, 999,
        )):
            ref = h.RequestRef(source_id="node", target=target, request_id=bytes([index + 1]), revision=b"r1")
            row = r.PendingRequest(
                request=ref, action=c.REVIEW_ACTION_READ,
                scope=r.RequestScope(resource=r.RequestScope.RESOURCE_FILE,
                                     resource_ref=bytes([index + 11]), extent=r.RequestScope.EXTENT_SINGLE_REQUEST),
                capability=r.REQUEST_CAPABILITY_DECIDE,
                allowed=[c.PERMISSION_DECISION_ALLOW_ONCE, c.PERMISSION_DECISION_DENY],
                policy_facts=[r.PolicyFact(workspace_relation=relation)])
            prior = len(emitted)
            classify(row.SerializeToString(), emitted.append)
            if index < 2:
                assert len(emitted) == prior + 1 and emitted[-1].request == ref
            else:
                assert len(emitted) == prior
        assert [cmd.decision for cmd in emitted] == [c.PERMISSION_DECISION_ALLOW_ONCE, c.PERMISSION_DECISION_DENY]
        inside = r.PolicyFact(workspace_relation=r.WORKSPACE_RELATION_INSIDE)
        future = r.PolicyFact.FromString(b"\x10\x01")
        oversized = r.PolicyFact.FromString(inside.SerializeToString() + b"\x12\x80\x02" + bytes(256))
        for invalid in ([], [future], [inside, inside], [inside, future], [inside] * 9, [oversized]):
            row.ClearField("policy_facts")
            row.policy_facts.extend(invalid)
            classify(row.SerializeToString(), emitted.append)
            assert len(emitted) == 2
        row.ClearField("policy_facts")
        row.policy_facts.append(inside)
        row.capability = r.REQUEST_CAPABILITY_OBSERVE_ONLY
        classify(row.SerializeToString(), emitted.append)
        assert len(emitted) == 2
    print("PASS hook and execution wire vectors: same READ/FILE, allow once, deny, abstain on hidden or unknown relation")
