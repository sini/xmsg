---
title: Sessions and providers
description: The boundary between a managed session and the runtime that operates it.
---

## Available now

[Sessions, services and subagents](/concepts/sessions-services-subagents/) describe recipients and their relationships. A bus address says where a message can go. Managed runtime actions depend on the executor and its available controls.

## Merged, not yet released

Direct Launches between peers and the Sessions contract definitions describe runtime identity, the current incarnation, available actions and lifecycle outcomes. Providers perform the runtime-specific work. They advertise capabilities and return outcomes tied to the exact session incarnation, so a stale request cannot operate a replacement.

A provider can offer a transcript or activity feed without offering terminal input or lifecycle actions. Clients show unavailable capabilities and continue to display the data the provider does supply.

## Planned

Moving production traffic between nodes onto the published contract for managed session providers and retiring the Classic Mission Control interface remain planned.

## Planned control compatibility

Generated Controls clients must recognize the command variant before
dispatch. An execution-only provider returns `UNSUPPORTED` for a held Send
decline. The [original Send authority](https://github.com/sini/xmsg/blob/main/proto/README.md#planned-held-send-decline)
resolves the held resource and verifies permission on each call. The
session manager continues to handle execution-scoped actions.
