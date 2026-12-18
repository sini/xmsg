---
title: Optional Teams
description: Assignments and handbacks layered on sessions and messaging.
---

## Available now

The [Teams guide](/concepts/teams/) tracks available and planned team workflows. Ordinary messaging and standalone sessions operate without Teams.

## In testing

Two-node Teams handback is currently exercised as a test fixture only. In this model, Teams owns assignment and handback state, requests managed runtime operations through Sessions and uses Messaging for delivery. It is designed to record a result and make it visible without making team membership a prerequisite for registration, messaging or session management.

For example, a lead would assign a brief to an agent using a different harness and receive its result directly, and another orchestrator would implement the same assignment and handback flow through those public interfaces.

## Planned

Moving production traffic between nodes onto the published contract for cross-node Teams handback and retiring the Classic Mission Control interface are planned.
