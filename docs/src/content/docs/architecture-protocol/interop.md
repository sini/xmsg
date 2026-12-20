---
title: Protocol, interoperability and SDKs
description: Current client interfaces and the contract-first gRPC path.
---

## Available now

The [daemon protocol and Rust client reference](/reference/service-client/) documents current wire calls and client behavior. Those interfaces remain the reference for existing integrations.

## Merged, not yet released

The checked-in generated contract publishes versioned Protobuf definitions under `proto/`, checked-in Rust and TypeScript bindings, build-generated Python stubs, and a contract drift check alongside behavioral tests. An SDK handles encoding and transport; it still has to implement the documented behavior for retries, refusal, expiry and recovery. A client written outside this repository can test that behavior against the same contract.

## In testing

### Bounded interoperability proof

In the CI independent two-node proof (`proto/peer-test/check.sh`, run by Linux `checks.tests`), an independently generated Python client used native mTLS Messaging Submit and Lookup against the destination. The client discarded a successful receipt, then recovered the original commit via Lookup, including after reconnect. A separate collector-side History Watch resumed from a saved checkpoint. The fixture checked durable message identity and body without duplicate delivery.

This demonstrates those exercised paths in the fixture. The client deliberately discarded a successful response, and the watch used the collector interface.

## Planned

Native internode History, moving production traffic between nodes onto the published contract, relay routing and transport-loss coverage remain planned outside the current fixture proof.

### Protected Controls over Link (planned, unreleased)

The `Link` service gains two additive RPCs, `AttachControl` and `ForwardControl`, for a typed Controls exchange between two enrolled nodes through a relay. A `ControlCall` carries a versioned route (origin, destination, incarnation, call id, expiry and both key generations) beside one sealed payload: the verified actor, original request time and deadline, and either a Prepare `Command`, a Commit `Approval` or a Lookup `OperationKey`. The `ControlResult` seals the matching `CommandResult` and binds it to the request signature.

- The route names stable endpoints plus per-attempt context. The carrier that delivers an attempt is checked against the expected hop at the transport and is never part of the route, the operation or the receipt, so the same operation gives the same receipt over any allowed carrier.
- The relay forwards ciphertext. It cannot read, alter or re-attribute the actor, and it supplies no authority.
- Keys are the existing endpoint enrollment keys. No new key and no TLS key is reused.
- Both RPCs answer `UNIMPLEMENTED` by default until locally opted in. Peers without them are unaffected, and mail forwarding is unchanged.
- Before any Prepare, Commit or Lookup effect, a sender may issue an effect-free `ControlProbe` (random challenge, version range and bounded expiry, with no actor or journal reservation) over `AttachControl` / `ForwardControl`. An opted-in destination verifies the enrolled origin and hop and returns a signed `ControlCapabilities` bound to the route, request signature, challenge and expiry, advertising only implemented operations (`version = 1` and `supported_actions = ["stop"]`). Exact-generation `Stop` is implemented behind the default-off `serve_with_controls` opt-in (paired with `serve_with_controls_executor` on the destination); other control actions remain `UNIMPLEMENTED`/`Unsupported`. Any `UNIMPLEMENTED`, expired or unverified answer fails closed without fallback to mail, relayed `List`, JSON, direct retry or hub identity.
