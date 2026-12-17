---
title: Trust and federation
description: Peer connectivity, resource authority and scoped observation.
---

## Current

The [trust model](/concepts/trust-model/) and [federation guide](/concepts/federation/) describe peer identity, grants and the routes available today. Observation depends on the source's configured visibility.

## Proposed

Keep the user identity separate from the client or workload identity that carries the request. Authenticate both where the operation requires them and check authority at the resource that owns the effect or data. A relay moves traffic and reports transport outcomes. It grants no rights. In the proposed end-to-end encrypted path, the relay cannot read the protected payload. The destination decides acceptance and the source decides disclosure. A collector can compile permitted observations while retaining their source and freshness information.

A delayed or unavailable source leaves coverage incomplete. Clients should carry that uncertainty into the view, including counts and history.
