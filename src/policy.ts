import type { PolicyInput, PolicyResult, PolicyRule } from "./types.js";

export interface DeterministicPolicyEngineOptions {
  readonly defaultDecision?: PolicyRule["decision"];
}

/**
 * A deliberately boring policy engine. Rules are data, matching is exact,
 * and ties are resolved by priority followed by declaration order.
 */
export class DeterministicPolicyEngine {
  private readonly rules: readonly PolicyRule[];
  private readonly defaultDecision: PolicyRule["decision"];

  public constructor(rules: readonly PolicyRule[], options: DeterministicPolicyEngineOptions = {}) {
    this.rules = rules
      .map((rule, index) => ({ rule, index }))
      .sort((left, right) => {
        const priorityDifference = (right.rule.priority ?? 0) - (left.rule.priority ?? 0);
        return priorityDifference === 0 ? left.index - right.index : priorityDifference;
      })
      .map(({ rule }) => rule);
    this.defaultDecision = options.defaultDecision ?? "REQUIRE_APPROVAL";
  }

  public evaluate(input: PolicyInput): PolicyResult {
    for (const rule of this.rules) {
      if (!matches(rule, input)) {
        continue;
      }

      return {
        decision: rule.decision,
        reasons: [rule.reason],
        ruleId: rule.id,
      };
    }

    return {
      decision: this.defaultDecision,
      reasons: ["No policy rule matched; explicit approval is required."],
    };
  }
}

function matches(rule: PolicyRule, input: PolicyInput): boolean {
  const { match } = rule;

  if (match.action !== undefined && match.action !== input.action.name) {
    return false;
  }

  if (match.principalId !== undefined && match.principalId !== input.task.principal.id) {
    return false;
  }

  if (match.agentId !== undefined && match.agentId !== input.task.agent.id) {
    return false;
  }

  if (match.environment !== undefined && input.context.environment !== match.environment) {
    return false;
  }

  return true;
}
