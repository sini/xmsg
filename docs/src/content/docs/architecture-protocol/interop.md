---
title: Protocol, interoperability and SDKs
description: Current client interfaces and the proposed contract-first path.
---

## Current

The [daemon protocol and Rust client reference](/reference/service-client/) documents current wire calls and client behavior. Those interfaces remain the reference for existing integrations.

## Proposed

Publish the interface definitions and behavioral tests together. Generate clients from versioned Protobuf definitions for the proposed native gRPC interfaces. An SDK handles encoding and transport. It still has to implement the documented behavior for retries, refusal, expiry and recovery. A client written outside this repository should be able to test that behavior against the same contract.

### Bounded interoperability proof

In an isolated two-daemon fixture, an independently generated Python client used native mTLS Messaging Submit and Lookup against the destination. The client discarded a successful receipt, then recovered the original commit via Lookup, including after reconnect. A separate collector-side History Watch resumed from a saved checkpoint. The fixture checked durable message identity and body without duplicate delivery.

This demonstrates those exercised paths in the fixture. The client deliberately discarded a successful response, and the watch used the collector interface. Fleet installation, native internode History, relay routing and transport-loss behavior remain outside this result.
