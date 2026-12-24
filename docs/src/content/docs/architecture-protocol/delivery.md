---
title: Delivery, receipts and replay
description: What can be recovered after a connection or client restarts.
---

## Available now

The [delivery guide](/concepts/replies/) describes current queueing, replies and outcomes. An accepted outbound operation and a recorded response give different evidence. Retention depends on which resource records the event or message.

## Merged, not yet released

The checked-in contract and bindings define `Submit` with an intent identity so an ambiguous result can be checked by `Lookup`. A retry uses the same intent. The resource holding durable acceptance can return the original receipt and commit ID without repeating the effect. Acceptance records durable custody; it does not establish delivery to the recipient.

Acceptance receipts may outlive message bodies. While a receipt is retained, `Lookup` can return the original receipt and commit ID even if the body is unavailable. That missing content is a recovery gap. It leaves the known acceptance intact and says nothing about whether delivery occurred. After the recovery deadline, an otherwise valid request with that expired intent receives an explicit `Gap`. It cannot recreate the operation or replay expired history. A malformed or unauthorized request is still refused.

## Planned

Native internode History (resuming from a checkpoint within retained coverage, with explicit gaps outside that coverage) and moving production traffic between nodes onto the published contract are planned.

Planned label edits use a separate registration-scoped operation ID.
An identical retry returns the original receipt while retained. Reusing
the ID with different input conflicts. A new registration cannot replay
a previous generation's mutation.

A planned label refusal on Submit or SubmitAwaited carries the same intent
identity on Lookup, with no commit ID. Retrying that refusal cannot deliver
to a later survivor. Choosing a returned address starts a new intent.
