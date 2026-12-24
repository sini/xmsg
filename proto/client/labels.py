"""Wire compatibility against an independent, frozen pre-labels-v2 reader."""

import labels_v1_pb2 as old
from xmsg.directory.v1 import directory_pb2 as d
from xmsg.messaging.v1 import messaging_pb2 as m


def encoded(value):
    return value.SerializeToString(deterministic=True)


before = old.Inventory(endpoints=[
    old.Endpoint(id="one@node", node="node", label="review"),
    old.Endpoint(id="two@node", node="node", label="review"),
    old.Endpoint(id="three@node", node="node"),
], after=b"cursor")
current = d.Inventory.FromString(encoded(before))
assert [row.id for row in current.endpoints] == ["one@node", "two@node", "three@node"]
assert [row.label for row in current.endpoints[:2]] == ["review", "review"]
assert not current.endpoints[2].HasField("label")
assert encoded(current) == encoded(before)
assert old.Update.FromString(encoded(d.Update(replacement=current))).replacement == before
assert old.Update.FromString(encoded(d.Update(ready=current.after))).ready == b"cursor"

request = d.SetSelfLabelRequest(operation_id="op", label="review")
assert set(request.DESCRIPTOR.fields_by_name) == {"operation_id", "label", "expected_revision"}
assert not request.HasField("expected_revision")
request.expected_revision = 0
assert d.SetSelfLabelRequest.FromString(encoded(request)).HasField("expected_revision")
assert d.OPERATION_SET_SELF_LABEL == 4
success = d.LabelResult(receipt=d.LabelReceipt(
    address="one@node", label="review", source=d.LABEL_SOURCE_SELF, revision=1, changed=True))
assert d.LabelResult.FromString(encoded(success)).WhichOneof("result") == "receipt"
assert d.LabelResult().WhichOneof("result") is None
for error in d.LabelError.values()[1:]:
    result = d.LabelResult.FromString(encoded(d.LabelResult(error=error)))
    assert result.WhichOneof("result") == "error" and result.error == error

accepted = old.CommitReceipt(origin="a", intent_id="b", commit_id="c",
    acceptance=old.CommitReceipt.ACCEPTANCE_COMMITTED,
    watched_recipient="one@node", watch_registration="reg")
receipt = m.CommitReceipt.FromString(encoded(accepted))
assert not receipt.HasField("resolution_failure")
assert receipt.acceptance == m.ACCEPTANCE_COMMITTED
assert (receipt.watched_recipient, receipt.watch_registration) == ("one@node", "reg")
assert encoded(receipt) == encoded(accepted)
assert m.SubmitRequest.DESCRIPTOR.fields_by_name["label"].number == 9
assert m.CommitReceipt.DESCRIPTOR.fields_by_name["resolution_failure"].number == 11

failure = m.ResolutionFailure(code=m.ResolutionFailure.CODE_AMBIGUOUS,
    selector_kind=m.ResolutionFailure.SELECTOR_KIND_LABEL, label="review",
    candidates=[m.LabelCandidate(address=row.id, label=row.label) for row in current.endpoints[:2]],
    disclosure_incomplete=True, continuation=b"next")
refused = m.CommitReceipt(origin="a", intent_id="b", acceptance=m.ACCEPTANCE_REFUSED,
                          resolution_failure=failure)
legacy = old.CommitReceipt.FromString(encoded(refused))
assert legacy.acceptance == old.CommitReceipt.ACCEPTANCE_REFUSED and not legacy.commit_id
legacy.DiscardUnknownFields()
assert legacy == old.CommitReceipt(origin="a", intent_id="b", acceptance=old.CommitReceipt.ACCEPTANCE_REFUSED)
assert m.CommitReceipt.FromString(encoded(refused)).resolution_failure == failure
print("labels-v2: legacy inventory/watch, self-label and refusal compatibility passed")
