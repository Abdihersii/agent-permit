import { describe, expect, it } from "vitest";
import { DeterministicPolicyEngine } from "../src/policy.js";
import type { PolicyInput } from "../src/types.js";

const input: PolicyInput = {
  task: {
    id: "task-1",
    goal: "Test policy",
    principal: { id: "human-1", kind: "human" },
    agent: { id: "agent-1" },
    createdAt: 1_700_000_000_000,
    authority: { expiresAt: 1_700_000_060_000, grants: [] },
  },
  action: { name: "deployment.rollback", arguments: {} },
  context: { environment: "staging" },
};

describe("DeterministicPolicyEngine", () => {
  it("uses priority to resolve overlapping rules", () => {
    const engine = new DeterministicPolicyEngine([
      { id: "broad-allow", priority: 10, match: { action: "deployment.rollback" }, decision: "ALLOW", reason: "broad" },
      { id: "specific-deny", priority: 20, match: { action: "deployment.rollback", environment: "staging" }, decision: "DENY", reason: "specific" },
    ]);

    expect(engine.evaluate(input)).toEqual({ decision: "DENY", reasons: ["specific"], ruleId: "specific-deny" });
  });

  it("requires approval when no exact rule matches", () => {
    const engine = new DeterministicPolicyEngine([]);

    expect(engine.evaluate(input)).toEqual({
      decision: "REQUIRE_APPROVAL",
      reasons: ["No policy rule matched; explicit approval is required."],
    });
  });
});
