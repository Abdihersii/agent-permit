# Agent Permit

**Task-scoped authorization primitives for AI agent tooling.**

A small, dependency-free experimental Node.js library that issues and verifies short-lived, Ed25519-signed permits. The verifier binds an exact action and resource to the expected issuer, subject, audience and task. It denies malformed, expired or out-of-scope requests.

## Quick start

```sh
npm test
npm run demo
```

The local demo generates a temporary key pair, allows a scoped read and rejects an unapproved write and an expired permit. No server, credentials or external services are required.

## Architecture

```mermaid
flowchart LR
  A[Trusted issuer] --> B[Signed task permit]
  B --> C[Local verifier]
  D[Trusted public key] --> C
  E[Expected request context] --> C
  C --> F[Exact grant or deny]
```

### Contract

`issuePermit(privateKey, claims)` accepts a Node.js Ed25519 private KeyObject. Claims contain `issuer`, `subject`, `audience`, `task`, `id`, `notBefore`, `expiresAt`, and a list of exact `{action, resource}` grants. Lifetime is capped at one hour. `verifyPermit(token, publicKey, request, now)` accepts an independently trusted public KeyObject, the expected issuer/subject/audience/task/action/resource and current Unix seconds. It returns an explicit decision; the integrating application must enforce that decision before acting.

## Security boundaries

- Uses Node's built-in Ed25519 implementation; no custom cryptographic primitive.
- The compact `v1` token is an experimental format, not a standardized JWT, PASETO, OAuth or capability protocol.
- Signature verification is not encryption. Never put secrets in claims.
- This library has no identity authentication, trusted key distribution, revocation, replay protection, durable audit storage, or independent security review. A valid permit can be reused until expiry.
- Exact grants are not wildcard permissions. Resource identifiers must be canonicalized and mapped to actual actions by the caller.
- For production authorization, use a reviewed standards-based system. This is a local engineering demo, not a security guarantee.

## Verification

The tests cover valid and denied decisions, exact grant matching, context binding, expiry, tampering, malformed inputs and wrong keys. Run `npm test` locally.

MIT license.
