# Agent Permit

**Concept repository — not an implemented library.**

Explores verifiable, task-scoped authorization primitives for AI agents. The intended problem is limiting which actions an agent may perform for a specific task and making those boundaries inspectable.

## Status

The repository is initialized but does not yet contain a working implementation, API or security guarantees. Do not use it as an authorization control.

## Intended design questions

- How should a permission describe its task scope and expiration?
- How should a verifier reject unknown, expired or out-of-scope requests?
- What evidence is needed to audit permission decisions?

A future implementation would need threat modeling, negative tests and independent review before security-sensitive use.
