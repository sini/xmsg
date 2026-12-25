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

A [context compaction](/reference/executor-contracts/#context-compaction)
would summarize the working context in place while preserving the execution
generation. The contract is staged and every current provider reports
unsupported. Clients must leave the session untouched. The Session Manager
exercises admission, confirmation and restart recovery with a fake adapter only.
It records each proven boundary once. Readers resume from the last applied
row and receive a gap if the source can no longer establish continuity.

## Planned control compatibility

Generated Controls clients must recognize the command variant before
dispatch. An execution-only provider returns `UNSUPPORTED` for a held Send
decline. The [original Send authority](https://github.com/sini/xmsg/blob/main/proto/README.md#planned-held-send-decline)
resolves the held resource and verifies permission on each call. The
session manager continues to handle execution-scoped actions.

## Planned public Requests

A generated client can use the proposed [Requests contract](https://github.com/sini/xmsg/blob/main/proto/README.md#planned-public-requests)
to page pending requests newest first, then follow changes from a checkpoint.
A request may remain visible after decision authority is withdrawn.

For example, a delegated classifier can allow one file read inside the
registered workspace and deny a different file read outside it. The source
attests that relation for the exact request revision without sending a path.
When the source withholds the relation or cannot establish it, this classifier
sends no command.
After a lost response it looks up the original operation. Decision history
identifies the classifier and delegation. Deferring leaves the local prompt
alone. Observing a request never grants permission to answer it.

A disposable service exercises the generated client with synthetic hook and
managed-execution adapters. Real native answers and fallback behavior still
require separate verification. No production listener or grant is enabled.
