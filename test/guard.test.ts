import { describe, expect, it } from "vitest";
import {
  AuthorizationGuard,
  DeterministicPolicyEngine,
  MockRiskProvider,
  PermitSigner,
  PermitVerifier,
  generatePermitKeyPair,
} from "../src/index.js";
import type { Task } from "../src/types.js";

const now = 1_700_000_000_000;

function makeTask(grants: Task["authority"]["grants"] = [
  {
    action: "deployment.rollback",
    constraints: [{ path: "environment", operator: "equals", value: "staging" }],
  },
]): Task {
  return {
    id: "task-1",
    goal: "Restore staging",
    principal: { id: "human-1", kind: "human" },
    agent: { id: "agent-1" },
    createdAt: now,
    authority: { grants, expiresAt: now + 5 * 60_000 },
  };
}

function makeGuard(task: Task): { guard: AuthorizationGuard; verifier: PermitVerifier } {
  const keys = generatePermitKeyPair();
  const signer = new PermitSigner({ issuer: "test-issuer", privateKeyPem: keys.privateKeyPem, clock: () => now });
  const verifier = new PermitVerifier({ publicKeyPem: keys.publicKeyPem, expectedIssuer: "test-issuer", clock: () => now });
  const guard = new AuthorizationGuard({
    policyEngine: new DeterministicPolicyEngine([
      {
        id: "allow-rollback",
        match: { action: "deployment.rollback", environment: "staging" },
        decision: "ALLOW",
        reason: "Rollback is allowed.",
      },
      {
        id: "deny-drop-table",
        match: { action: "database.drop_table" },
        decision: "DENY",
        reason: "Drop table is never delegated.",
      },
    ]),
    riskProvider: new MockRiskProvider(),
    permitSigner: signer,
    permitVerifier: verifier,
    clock: () => now,
  });

  return { guard, verifier };
}

describe("AuthorizationGuard", () => {
  it("allows a scoped rollback and issues a locally verifiable permit", async () => {
    const task = makeTask();
    const { guard, verifier } = makeGuard(task);
    const decision = await guard.authorize({
      task,
      action: { name: "deployment.rollback", arguments: { environment: "staging" } },
      context: { environment: "staging" },
    });

    expect(decision.decision).toBe("ALLOW");
    expect(decision.permit).toBeDefined();
    expect(verifier.verify(decision.permit)).toMatchObject({ valid: true });
  });

  it("denies an action outside the task-scoped authority", async () => {
    const task = makeTask();
    const { guard } = makeGuard(task);
    const decision = await guard.authorize({
      task,
      action: { name: "database.drop_table", arguments: { table: "customers" } },
      context: { environment: "staging" },
    });

    expect(decision).toMatchObject({ decision: "DENY" });
    expect(decision.reasons).toContain("Action is outside the task-scoped authority.");
  });

  it("keeps destructive policy denial even when the task grant is overbroad", async () => {
    const task = makeTask([
      ...makeTask().authority.grants,
      { action: "database.drop_table" },
    ]);
    const { guard } = makeGuard(task);
    const decision = await guard.authorize({
      task,
      action: { name: "database.drop_table", arguments: { table: "customers" } },
      context: { environment: "staging" },
    });

    expect(decision).toMatchObject({ decision: "DENY", policyRuleId: "deny-drop-table" });
  });

  it("requires approval for a high-risk production action", async () => {
    const task = makeTask([
      { action: "deployment.rollback", constraints: [{ path: "environment", operator: "equals", value: "production" }] },
    ]);
    const { guard } = makeGuard(task);
    const decision = await guard.authorize({
      task,
      action: { name: "deployment.rollback", arguments: { environment: "production" } },
      context: { environment: "production" },
    });

    expect(decision.decision).toBe("REQUIRE_APPROVAL");
    expect(decision.permit).toBeUndefined();
    expect(decision.risk?.score).toBeGreaterThanOrEqual(0.75);
  });

  it("fails closed when the risk provider fails", async () => {
    const task = makeTask();
    const guard = new AuthorizationGuard({
      policyEngine: new DeterministicPolicyEngine([
        {
          id: "allow-rollback",
          match: { action: "deployment.rollback", environment: "staging" },
          decision: "ALLOW",
          reason: "Rollback is allowed.",
        },
      ]),
      riskProvider: {
        assess: async () => {
          throw new Error("provider unavailable");
        },
      },
      clock: () => now,
    });

    const decision = await guard.authorize({
      task,
      action: { name: "deployment.rollback", arguments: { environment: "staging" } },
      context: { environment: "staging" },
    });

    expect(decision).toMatchObject({ decision: "DENY" });
    expect(decision.reasons).toContain("Risk provider failed; authorization denied.");
  });

  it("rejects a validly signed permit for a different task", async () => {
    const task = makeTask();
    const { guard } = makeGuard(task);
    const otherTask = { ...task, id: "task-2" };
    const firstDecision = await guard.authorize({
      task,
      action: { name: "deployment.rollback", arguments: { environment: "staging" } },
      context: { environment: "staging" },
    });

    const decision = await guard.authorize({
      task: otherTask,
      action: { name: "deployment.rollback", arguments: { environment: "staging" } },
      context: { environment: "staging" },
      permit: firstDecision.permit,
    });

    expect(decision).toMatchObject({ decision: "DENY" });
    expect(decision.reasons[0]).toContain("Permit subject does not match");
  });
});
