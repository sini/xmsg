---
title: Mission Control as a client
description: The operator view over authorized observations and actions.
---

## Available now

The [Mission Control guide](/mission-control/) describes signed-in views and controls, including which surfaces are previews. Available actions depend on the configured source and the signed-in grant.

## Merged, not yet released

Mission Control Next, the new web interface, acts as a client of the same scoped read and command interfaces used by other clients. It presents exact targets, review and receipts. The owning service checks authorization and binds the effect to the current resource. The browser can recover after reconnect by looking up the original request and can show an unknown outcome while evidence is incomplete.

Node and traffic views describe observations from permitted sources. A link to an exchange or session carries its exact target. A missing source or changed incarnation is visible to the operator.

## Planned

Moving production traffic between nodes onto the published contract and retiring the Classic Mission Control interface are planned.
