import { describe, expect, it } from "vitest";
import { PermitSigner, PermitVerifier, generatePermitKeyPair } from "../src/permit.js";

describe("signed permits", () => {
  it("verifies an untampered short-lived permit locally", () => {
    let now = 1_700_000_000_000;
    const keys = generatePermitKeyPair();
    const signer = new PermitSigner({ issuer: "test-issuer", privateKeyPem: keys.privateKeyPem, clock: () => now });
    const verifier = new PermitVerifier({ publicKeyPem: keys.publicKeyPem, expectedIssuer: "test-issuer", clock: () => now });
    const permit = signer.issue({
      principalId: "human-1",
      agentId: "agent-1",
      taskId: "task-1",
      action: "deployment.rollback",
      constraints: [{ path: "environment", operator: "equals", value: "staging" }],
      ttlMs: 30_000,
    });

    expect(verifier.verify(permit)).toMatchObject({ valid: true });

    const wrongIssuerVerifier = new PermitVerifier({
      publicKeyPem: keys.publicKeyPem,
      expectedIssuer: "different-issuer",
      clock: () => now,
    });
    expect(wrongIssuerVerifier.verify(permit)).toMatchObject({ valid: false, code: "ISSUER_MISMATCH" });

    const tamperedPermit = { ...permit, body: { ...permit.body, expiresAt: permit.body.expiresAt + 1 } };
    expect(verifier.verify(tamperedPermit)).toMatchObject({ valid: false, code: "BAD_SIGNATURE" });

    now += 30_000;
    expect(verifier.verify({ ...permit, body: { ...permit.body, expiresAt: permit.body.expiresAt - 1 } })).toMatchObject({
      valid: false,
      code: "EXPIRED",
    });
  });

  it("rejects permits that exceed the verifier lifetime", () => {
    let now = 1_700_000_000_000;
    const keys = generatePermitKeyPair();
    const signer = new PermitSigner({
      issuer: "test-issuer",
      privateKeyPem: keys.privateKeyPem,
      clock: () => now,
      maxTtlMs: 10 * 60_000,
    });
    const verifier = new PermitVerifier({ publicKeyPem: keys.publicKeyPem, clock: () => now, maxTtlMs: 60_000 });
    const permit = signer.issue({
      principalId: "human-1",
      agentId: "agent-1",
      taskId: "task-1",
      action: "deployment.rollback",
      constraints: [],
      ttlMs: 2 * 60_000,
    });

    expect(verifier.verify(permit)).toMatchObject({ valid: false, code: "TTL_TOO_LONG" });
  });
});
