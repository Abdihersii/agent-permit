# ADR-0001: Use signed, task-scoped permits at the execution boundary

**Status:** Proposed

**Date:** 2026-09-21

**Deciders:** Project maintainers

## Context

An AI agent needs a decision before it calls a consequential tool. A decision that exists only in the agent process is difficult for the tool boundary to verify, and a broad identity token does not express the task, action, arguments, or lifetime that were actually authorized.

The MVP must remain small, local, and framework-neutral while leaving a path toward future remote policy and risk providers.

## Decision

Represent authority as a task containing explicit action grants and argument constraints. After deterministic scope and policy checks pass, issue a short-lived Ed25519-signed permit. Verify the permit locally immediately before execution.

## Options considered

### Option A: Unsigned in-process decision

| Dimension | Assessment |
| --- | --- |
| Complexity | Low |
| Runtime cost | Low |
| Verifiability across a tool boundary | Weak |
| Replay/tamper resistance | None |

**Why not chosen:** it does not give a separate tool adapter evidence that the exact action was authorized.

### Option B: Remote introspection for every tool call

| Dimension | Assessment |
| --- | --- |
| Complexity | High |
| Runtime dependency | Network and service availability required |
| Revocation | Stronger |
| Framework neutrality | Possible, but integration-heavy |

**Why not chosen for v1:** it expands the project into a hosted control plane before the core contract is proven.

### Option C: Short-lived signed permit

| Dimension | Assessment |
| --- | --- |
| Complexity | Moderate |
| Local verification | Strong |
| Runtime dependency | None after issuance |
| Revocation | Limited without additional state |

**Chosen:** it gives the MVP a concrete verifiable artifact while keeping the kernel local and inspectable.

## Consequences

- Tool adapters can verify a bounded claim without a second network request.
- Ed25519 key custody, rotation, revocation, and replay protection become explicit operational responsibilities.
- A signed permit proves integrity and issuer signature, not that the policy was wise or the tool is safe.
- The policy engine stays intentionally deterministic; richer policy languages can be added only after the contract and threat model are stable.

## Follow-up actions

1. Add key identifiers and rotation semantics before a multi-issuer deployment.
2. Add replay/revocation controls for high-consequence actions.
3. Add a provider adapter contract with timeout and outage tests before using a remote risk service.
