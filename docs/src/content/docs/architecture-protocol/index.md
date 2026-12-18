---
title: Architecture & Protocol
description: How xmsg works today and the status of the target layered architecture.
---

Build an integration from a published contract without forking the daemon. The interfaces under **Available now** are in the current released build; the target architecture below separates what is merged, in testing, and planned.

## Available now

xmsg is a message bus for agents and services. A node registers recipients, resolves addresses and records messages and replies. Peers connect nodes. Adapters integrate runtimes and clients such as Mission Control read authorized views of the bus.

See the [current architecture](/architecture/) and [operator guide](/mission-control/).

## Target architecture

The target architecture separates messaging and history from managed sessions and optional team coordination. Providers own runtime mechanics. Clients use published contracts to discover capabilities and request effects.

![Target architecture layers. Clients can optionally call the Teams API. Clients and Teams call Sessions and Messaging, and providers sit behind Sessions.](/architecture-protocol/layers.svg)

Arrows show request paths. The labeled Teams API call is optional. Teams calls Sessions for runtime operations, and Mission Control can use Sessions and Messaging directly. Crossing lines do not join.

## Merged, not yet released

- The checked-in generated contract (`proto/` definitions, generated Rust, TypeScript and Python bindings, and the drift check).
- Direct Launches between peers.
- Mission Control Next, the new web interface.

## In testing

- Two-node Teams handback (exercised in a test fixture only).

## Planned

- Native internode History.
- Moving production traffic between nodes onto the published contract.
- Retiring the Classic Mission Control interface.

## Pages

- [Protocol, interoperability and SDKs](/architecture-protocol/interop/)
- [Sessions and providers](/architecture-protocol/sessions/)
- [Delivery, receipts and replay](/architecture-protocol/delivery/)
- [Trust and federation](/architecture-protocol/trust/)
- [Optional Teams](/architecture-protocol/teams/)
- [Mission Control as a client](/architecture-protocol/mission-control/)

<small data-public-bundle="c108d75f5f213fce378be577a085d02647698aff6097cddfe0a591ecf4449aeb">Material revision <code>c108d75f5f21</code></small>
