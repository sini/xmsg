---
title: Trust and federation
description: Peer connectivity, resource authority and scoped observation.
---

## Available now

The [trust model](/concepts/trust-model/) and [federation guide](/concepts/federation/) describe peer identity, grants and the routes available today. Observation depends on the source's configured visibility.

## Merged, not yet released

The checked-in contract separates user identity from the client or workload identity that carries a request, authenticating both where the operation requires them and checking authority at the resource that owns the effect or data.

## Planned

Moving production traffic between nodes onto the published contract, an end-to-end encrypted relay path where the relay cannot read protected payloads (with the destination deciding acceptance and the source deciding disclosure), and collector observations retaining source, freshness, and incomplete-coverage uncertainty are planned.
