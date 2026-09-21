# Architecture sketch

## Design intent

The MVP is a library-level authorization kernel. It sits between an agent loop and a tool adapter. The kernel makes a decision from explicit inputs and returns a signed, short-lived permit only when all bounded checks pass.

```mermaid
flowchart LR
  Agent[Agent runtime] -->|task + action + context| Guard[AuthorizationGuard]
  Guard --> Scope[Task authority\nexpiry + grants]
  Scope --> Constraints[Argument constraints]
  Constraints --> Policy[Deterministic policy engine]
  Policy --> Risk[RiskProvider]
  Risk --> Decision{ALLOW / DENY /\nREQUIRE_APPROVAL}
  Decision -->|ALLOW| Signer[Ed25519 permit signer]
  Signer --> Permit[Short-lived signed permit]
  Permit --> Verify[Local permit verifier]
  Verify --> Tool[Tool adapter / execution boundary]
  Decision -->|DENY or approval| Stop[No automatic execution]
```

## Request flow

1. The caller supplies a `Task`, one `ActionRequest`, and contextual `ActionContext`.
2. The guard rejects expired task authority.
3. The exact action name must match a task grant.
4. Every grant constraint is evaluated against the action arguments. Dot paths are resolved deterministically; constraints fail closed.
5. If a permit is supplied, its signature, lifetime, subject, action, task, and constraints are checked locally.
6. The policy engine evaluates exact-match data rules. Rules are sorted by descending priority, then declaration order. No rule executes code.
7. The risk provider returns a score in `0..1`. A score at or above the configured threshold changes an otherwise allowed request to `REQUIRE_APPROVAL`.
8. Only an `ALLOW` result can receive a permit. Its TTL is the lower of the configured permit TTL and the remaining task authority lifetime.
9. A tool adapter verifies the permit immediately before the side effect. The library does not execute tools itself.

## Core data model

| Type | Meaning |
| --- | --- |
| `Principal` | Human or service that owns the delegation context. |
| `AgentIdentity` | Agent identifier and optional version. |
| `Task` | Human-readable goal plus principal, agent, and authority. |
| `ActionRequest` | Exact tool/action name and JSON arguments. |
| `ActionContext` | Runtime facts such as environment or source. |
| `ActionGrant` | One permitted action name plus argument constraints. |
| `SignedPermit` | Ed25519 signature over immutable, canonicalized claims. |

Epoch milliseconds are used for time values to keep the MVP interoperable with JavaScript runtimes. The verifier treats `expiresAt` as exclusive.

## Trust boundaries

- **Untrusted agent input:** action name, arguments, and context are data supplied to the guard and never execute code.
- **Authorization kernel:** deterministic local logic, policy rules, signer, and verifier. Its configuration is trusted by the host application.
- **Permit execution boundary:** a tool adapter must verify the permit and still enforce its own domain invariants.
- **Private signing key:** the most sensitive asset in this MVP. Key custody is intentionally delegated to the embedding application.

## Deliberate trade-offs

- Exact action matching is less expressive than a policy language, but easier to reason about and test.
- In-memory task state is enough to demonstrate the contract, but does not provide distributed revocation or replay prevention.
- Ed25519 keeps permits compact and fast to verify locally; key rotation and issuer discovery are future work.
- A risk provider is an extension point, not an authority. Policy and scope remain deterministic gates.

## Failure semantics

- Invalid task scope, constraints, permits, or policy denial fail closed with `DENY`.
- A high risk score or an explicit policy approval requirement returns `REQUIRE_APPROVAL` and no permit.
- A malformed risk score is treated as `DENY` rather than guessed or coerced.
- The kernel never retries a provider, invokes a tool, or silently widens authority.
