import type { RiskAssessment, RiskInput, RiskProvider } from "./types.js";

/**
 * A local stand-in for a future Jev-like provider. It is intentionally
 * deterministic and makes no network calls.
 */
export class MockRiskProvider implements RiskProvider {
  public async assess(input: RiskInput): Promise<RiskAssessment> {
    let score = 0.1;
    const reasons: string[] = ["Mock provider baseline risk."];

    if (input.context.environment === "production") {
      score += 0.65;
      reasons.push("The action targets production.");
    }

    if (input.action.name === "database.drop_table") {
      score += 0.25;
      reasons.push("The action is destructive and irreversible.");
    }

    const amount = input.action.arguments.amount;
    if (typeof amount === "number" && amount > 1_000) {
      score += 0.1;
      reasons.push("The action amount is unusually high.");
    }

    return {
      score: Math.min(1, score),
      reasons,
      provider: "mock",
    };
  }
}
