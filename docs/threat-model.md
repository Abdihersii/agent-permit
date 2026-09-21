# Threat model

## Scope and assumptions

This document covers the TypeScript kernel, task authority, policy evaluation, signed permits, and the local verification step. It assumes the embedding application can protect the issuer private key and that the tool adapter actually calls the verifier before executing a consequential action.

The MVP does **not** claim to protect a fully compromised host, an already-compromised signing key, a malicious tool implementation, or a policy author who intentionally grants unsafe authority.

## Assets

- Principal-to-agent delegation intent.
- Task scope and argument constraints.
- Permit integrity, subject binding, and expiration.
- The issuer private key.
- The decision reason and risk context used for review.

## Trust boundaries

1. Agent-generated action data enters the authorization kernel.
2. The kernel returns a decision and optionally a signed permit.
3. A tool adapter consumes the permit at the side-effect boundary.
4. The issuer private key is held outside the kernel's public data model.

## Threats and mitigations

| Threat | Example | MVP mitigation | Remaining gap |
| --- | --- | --- | --- |
| Confused deputy | Agent uses a trusted tool for an action outside its task | Exact task grants and fail-closed scope check | Tool adapter must verify every call |
| Argument escalation | Allowed rollback is redirected to production | Dot-path constraints are checked before policy and permit issuance | More expressive constraints need review |
| Permit tampering | Attacker changes task or action claims | Ed25519 signature over canonical claims | Private-key compromise is out of scope |
| Permit replay | Old permit is reused later | Short TTL and task/action binding | No nonce store or revocation in MVP |
| Cross-task reuse | Permit from task A is sent with task B | Verifier/guard bind task, principal, and agent identifiers | Key rotation and issuer identity are future work |
| Expired authority | Agent continues after task lifetime | Task expiry and exclusive permit expiry checks | Clock skew policy is not distributed |
| Policy bypass | Broad grant tries to authorize destructive action | Deterministic policy deny can override grants | Policy configuration itself needs governance |
| Risk-provider failure | Provider returns an invalid score | Invalid score fails closed as `DENY` | Timeouts and provider outage semantics are future work |
| Injection through context | User-controlled text tries to alter policy | Policy matching is data-only and exact; no code evaluation | Embedding app must sanitize logs and UX |
| Tool-side bypass | Adapter executes without checking result | Documented execution boundary and local verifier API | Cannot enforce behavior in an uncooperative tool |
| Key leakage | Private key is logged or committed | No key persistence or logging in repo | Production key custody, HSM, and rotation required |

## Security review checklist for adopters

- Keep the private signing key outside source control and outside agent-visible context.
- Use a separate issuer/key for each meaningful trust domain.
- Verify the permit immediately before the side effect, not only when planning the action.
- Keep task TTLs and permit TTLs short for consequential actions.
- Treat `REQUIRE_APPROVAL` as a stop signal until a human or approved workflow creates a new authorization decision.
- Add tool-level validation; a permit is not a substitute for domain invariants.
- Record decision inputs and reasons in an access-controlled audit sink before broad rollout.
