---
title: Mission Control as a client
description: The operator view over authorized observations and actions.
---

## Available now

The [Mission Control guide](/mission-control/) describes signed-in views and controls, including which surfaces are previews. Available actions depend on the configured source and the signed-in grant.

## Merged, not yet released

Earlier Mission Control Next views already serve; the newly merged workflows add Launch from a template, Restart, Workspace/pane views, Account, and legacy links as clients of the same scoped read and command interfaces used by other clients. They present exact targets, review and receipts, and the owning service checks authorization and binds the effect to the current resource. On the exact merged, supported paths (such as Launch and Restart), the browser can recover after reconnect by looking up the original request and can show an unknown outcome while evidence is incomplete.

Node and traffic views describe observations from permitted sources. A link to an exchange or session carries its exact target. A missing source or changed incarnation is visible to the operator.

## In testing

Generic executor same-ID refresh on reconnect in Mission Control Next is currently in testing.

## Planned

Moving production traffic between nodes onto the published contract and retiring the Classic Mission Control interface are planned.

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
