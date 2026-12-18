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
