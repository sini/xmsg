---
title: Mission Control as a client
description: The operator view over authorized observations and actions.
---

## Current

The [Mission Control guide](/mission-control/) describes signed-in views and controls, including which surfaces are previews. Available actions depend on the configured source and the signed-in grant.

## Proposed

Mission Control is a client of the same scoped read and command interfaces used by other clients. It presents exact targets, review and receipts. The owning service checks authorization and binds the effect to the current resource. The browser can recover after reconnect by looking up the original request and can show an unknown outcome while evidence is incomplete.

Node and traffic views describe observations from permitted sources. A link to an exchange or session carries its exact target. A missing source or changed incarnation is visible to the operator.

## Planned held sends and decision history

A client can offer **Decline** when the original Send authority verifies
that the current owner controls that resource or the caller holds an explicit
scoped decline grant. The request carries the exact hold ID and revision.
If a confirmation response is lost, look up that operation. Declining a
hold never starts a session or sends the message.

The [generated protocol contract](https://github.com/sini/xmsg/blob/main/proto/README.md#planned-per-source-decision-history)
defines a decision page for each source. A client keeps the sources separate
when one has a gap or is unavailable. History omits review detail, command
arguments and message bodies. The schema is staged for independent clients.
