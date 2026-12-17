---
title: Delivery, receipts and replay
description: What can be recovered after a connection or client restarts.
---

## Current

The [delivery guide](/concepts/replies/) describes current queueing, replies and outcomes. An accepted outbound operation and a recorded response give different evidence. Retention depends on which resource records the event or message.

## Proposed

Submit carries an intent identity so an ambiguous result can be checked by Lookup. A retry uses the same intent. The resource holding durable acceptance can return the original receipt and commit ID without repeating the effect. Acceptance records durable custody. It does not establish delivery to the recipient.

Acceptance receipts may outlive message bodies. While a receipt is retained, Lookup can return the original receipt and commit ID even if the body is unavailable. That missing content is a recovery gap. It leaves the known acceptance intact and says nothing about whether delivery occurred. After the recovery deadline, an otherwise valid request with that expired intent receives an explicit Gap. It cannot recreate the operation or replay expired history. A malformed or unauthorized request is still refused.

A history reader resumes from its checkpoint within retained coverage. Outside that coverage it receives an explicit gap and can obtain a new baseline.
