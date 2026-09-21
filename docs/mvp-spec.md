# MVP specification

## Problem

AI agents increasingly call tools that can change infrastructure, data, money, or customer state. A generic "agent is authenticated" signal is not enough: execution needs a verifiable, bounded answer to which principal delegated which action to which agent, for which task, with which constraints and lifetime.

The first release should make that boundary concrete without turning into a complete security platform.

## Goals

- Make a task-scoped authorization decision executable from a small TypeScript API.
- Ensure action scope, arguments, expiration, deterministic policy, and contextual risk are evaluated before a side effect.
- Produce a short-lived signed permit that a local tool adapter can verify without calling a remote service.
- Make the failure and abuse paths easy to inspect through focused tests and a runnable demo.

## Non-goals

- No dashboard, hosted control plane, enterprise SSO, tenant management, or billing.
- No MCP, OpenAI, Anthropic, cloud, database, deployment, or queue integration.
- No claim that the mock risk provider is suitable for production or that risk replaces policy.
- No distributed revocation, key rotation service, replay cache, audit warehouse, or approval UI.

## Primary user stories

- As an agent runtime, I want to ask for authorization for one named action so that tool execution is gated before a side effect.
- As a policy author, I want to bound a task to explicit actions and argument conditions so that a broad agent instruction cannot silently expand its authority.
- As a tool adapter, I want to verify a short-lived signed permit locally so that execution does not depend on a second network round trip.
- As a reviewer, I want explicit `DENY` and `REQUIRE_APPROVAL` reasons so that a decision can be audited and tested.

## Must-have acceptance criteria

- Given a task granting `deployment.rollback` only for `environment=staging`, an in-scope request returns `ALLOW`.
- Given the same task, `database.drop_table` returns `DENY` before execution.
- Given an expired task authority, every action returns `DENY`.
- Given a request that violates an argument constraint, the request returns `DENY`.
- Given an allowed request and a configured signer, the result contains a signed permit with a bounded lifetime.
- Given the permit and the issuer public key, local verification succeeds; tampering, wrong subject, and expiry fail.
- Given a high-risk context, the result is `REQUIRE_APPROVAL` and no permit is issued.
- A fresh checkout can install, build, test, and run the demo with Node.js 20+.

## Future considerations

- Provider adapters for a real risk or policy service, with explicit timeouts and fail-closed behavior.
- Key rotation and issuer/key identifiers.
- Replay prevention and revocation for high-consequence actions.
- Structured audit events and an approval workflow.
- Adapters for MCP and common agent frameworks after the core contract stabilizes.

## Success signal for this draft

The project is useful if another engineer can understand the trust boundary from the README, run the demo in under five minutes, and add a new action policy without needing a hosted service or a framework-specific integration.
