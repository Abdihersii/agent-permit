# Agent Permit

> Verifiable, task-scoped authorization infrastructure for AI agents.

**Agent Permit** is a small TypeScript library for answering one operational question before an agent performs a consequential action:

> Who authorized this agent to take this exact action, for this task, under these conditions, and is that authorization still valid?

This repository is an intentionally tight MVP. The name is a working name, not a locked brand. Good alternatives for a future naming pass include `permit-core` and `agent-authority`.

## Positioning

This is a primitive layer between an agent runtime and the tools it can call:

1. identify the human or service principal, agent, task, action, and context;
2. enforce task-scoped authority and argument constraints;
3. evaluate deterministic policy rules;
4. ask a pluggable `RiskProvider` for contextual risk;
5. return `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`;
6. issue a short-lived signed permit when the action is allowed;
7. verify that permit locally at the execution boundary.

It is not a dashboard, an enterprise identity product, an MCP integration marketplace, or a claim that a risk score can replace authorization policy.

## What works today

- TypeScript core types for `Principal`, `AgentIdentity`, `Task`, `ActionRequest`, and `ActionContext`.
- `AuthorizationGuard.authorize()` with `ALLOW`, `DENY`, and `REQUIRE_APPROVAL` decisions.
- Task-scoped action grants with expiration.
- Dot-path argument constraints: equality, allow-lists, numeric bounds, and existence checks.
- Deterministic exact-match policy rules with explicit priority ordering.
- `RiskProvider` interface and a local deterministic `MockRiskProvider`.
- Ed25519-signed short-lived permits and local verification.
- Negative-path tests for expiry, tampering, scope escalation, policy denial, high risk, and constraint violations.
- A demo where a release agent can perform `deployment.rollback` in staging but is denied `database.drop_table`.

## Quick start

Requirements: Node.js 20 or newer.

```bash
npm install
npm run check
npm run demo
```

The demo prints an allowed rollback with a locally verified permit and a denied database action:

```json
{
  "rollback": {
    "decision": "ALLOW",
    "permitVerified": true
  },
  "databaseDropTable": {
    "decision": "DENY"
  }
}
```

## Minimal API

```ts
const decision = await guard.authorize({
  task,
  action: {
    name: "deployment.rollback",
    arguments: { environment: "staging", deploymentId: "deploy-123" }
  },
  context: { environment: "staging", reason: "health-check-failed" }
});

if (decision.decision === "ALLOW" && decision.permit) {
  const verified = permitVerifier.verify(decision.permit);
  if (!verified.valid) throw new Error(verified.reason);

  // The tool adapter executes only after this boundary succeeds.
  await deployment.rollback("deploy-123");
}
```

An `ALLOW` decision without a configured signer is an authorization result, not a portable execution credential. Production adapters should configure a signer and verify the returned permit immediately before performing the side effect.

## Repository structure

```text
src/
  canonical.ts   deterministic JSON used for signatures
  constraints.ts task argument constraint evaluation
  guard.ts       authorization orchestration
  permit.ts      Ed25519 signing and local verification
  policy.ts      deterministic policy engine
  risk.ts        RiskProvider interface implementation
  types.ts       public domain types
  demo.ts        runnable end-to-end example
test/            focused unit and abuse-path tests
docs/
  mvp-spec.md
  architecture.md
  threat-model.md
  adr/0001-signed-task-scoped-permits.md
.github/workflows/ci.yml
```

## Security model and limitations

The permit proves that the configured issuer signed a bounded claim. It does not prove that the issuer made a wise decision, that the host running the agent is uncompromised, or that a tool implementation will honor the permit. Private-key protection, policy authoring, tool-side enforcement, audit storage, key rotation, revocation, and distributed replay controls are deliberately outside this first cut.

Read the [architecture sketch](docs/architecture.md) and [threat model](docs/threat-model.md) before treating the MVP as a production security boundary.

## MVP scope

The acceptance criteria and non-goals live in [`docs/mvp-spec.md`](docs/mvp-spec.md). In short, the MVP optimizes for a small, inspectable authorization kernel rather than integration breadth.

## Development

```bash
npm run build       # emit dist/ and declaration files
npm test            # run the focused Vitest suite
npm run demo        # run the local permit flow
npm run check       # build plus tests
```

Pull requests should keep policy semantics explicit and add a negative-path test for every new authorization rule. This project intentionally avoids network calls in the core and in the demo.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
