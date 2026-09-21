import { canonicalize } from "./canonical.js";
import { evaluateConstraints } from "./constraints.js";
import { PermitSigner, PermitVerifier } from "./permit.js";
import { DeterministicPolicyEngine } from "./policy.js";
import type {
  ActionGrant,
  AuthorizationDecision,
  AuthorizationInput,
  RiskProvider,
  SignedPermit,
} from "./types.js";

export interface AuthorizationGuardOptions {
  readonly policyEngine: DeterministicPolicyEngine;
  readonly riskProvider: RiskProvider;
  readonly permitSigner?: PermitSigner;
  readonly permitVerifier?: PermitVerifier;
  readonly permitTtlMs?: number;
  readonly approvalThreshold?: number;
  readonly clock?: () => number;
}

const DEFAULT_APPROVAL_THRESHOLD = 0.75;
const DEFAULT_PERMIT_TTL_MS = 60 * 1_000;

export class AuthorizationGuard {
  private readonly policyEngine: DeterministicPolicyEngine;
  private readonly riskProvider: RiskProvider;
  private readonly permitSigner: PermitSigner | undefined;
  private readonly permitVerifier: PermitVerifier | undefined;
  private readonly permitTtlMs: number;
  private readonly approvalThreshold: number;
  private readonly clock: () => number;

  public constructor(options: AuthorizationGuardOptions) {
    if (options.approvalThreshold !== undefined && (options.approvalThreshold < 0 || options.approvalThreshold > 1)) {
      throw new Error("Approval threshold must be between 0 and 1.");
    }

    if (options.permitTtlMs !== undefined && (!Number.isSafeInteger(options.permitTtlMs) || options.permitTtlMs <= 0)) {
      throw new Error("Permit TTL must be a positive integer.");
    }

    this.policyEngine = options.policyEngine;
    this.riskProvider = options.riskProvider;
    this.permitSigner = options.permitSigner;
    this.permitVerifier = options.permitVerifier;
    this.permitTtlMs = options.permitTtlMs ?? DEFAULT_PERMIT_TTL_MS;
    this.approvalThreshold = options.approvalThreshold ?? DEFAULT_APPROVAL_THRESHOLD;
    this.clock = options.clock ?? Date.now;
  }

  public async authorize(input: AuthorizationInput): Promise<AuthorizationDecision> {
    const now = this.clock();
    const { task, action } = input;

    if (now >= task.authority.expiresAt) {
      return denied(task.id, action.name, ["Task-scoped authority has expired."]);
    }

    const grant = task.authority.grants.find((candidate) => candidate.action === action.name);
    if (grant === undefined) {
      return denied(task.id, action.name, ["Action is outside the task-scoped authority."]);
    }

    const grantCheck = evaluateConstraints(action.arguments, grant.constraints ?? []);
    if (!grantCheck.ok) {
      return denied(task.id, action.name, [grantCheck.reason]);
    }

    if (input.permit !== undefined) {
      const permitCheck = this.checkPermit(input.permit, input, grant);
      if (!permitCheck.ok) {
        return denied(task.id, action.name, [permitCheck.reason]);
      }
    }

    const policyResult = this.policyEngine.evaluate({ task, action, context: input.context });
    if (policyResult.decision === "DENY") {
      return {
        decision: "DENY",
        taskId: task.id,
        action: action.name,
        reasons: policyResult.reasons,
        ...(policyResult.ruleId === undefined ? {} : { policyRuleId: policyResult.ruleId }),
      };
    }

    let risk;
    try {
      risk = await this.riskProvider.assess({ task, action, context: input.context });
    } catch {
      return denied(task.id, action.name, ["Risk provider failed; authorization denied."]);
    }
    if (!Number.isFinite(risk.score) || risk.score < 0 || risk.score > 1) {
      return denied(task.id, action.name, ["Risk provider returned a score outside the range 0..1."]);
    }

    if (policyResult.decision === "REQUIRE_APPROVAL" || risk.score >= this.approvalThreshold) {
      const reasons = [...policyResult.reasons, ...risk.reasons];
      if (risk.score >= this.approvalThreshold) {
        reasons.push(`Risk score ${risk.score.toFixed(2)} meets the approval threshold ${this.approvalThreshold.toFixed(2)}.`);
      }

      return {
        decision: "REQUIRE_APPROVAL",
        taskId: task.id,
        action: action.name,
        reasons,
        risk,
        ...(policyResult.ruleId === undefined ? {} : { policyRuleId: policyResult.ruleId }),
      };
    }

    const decision: AuthorizationDecision = {
      decision: "ALLOW",
      taskId: task.id,
      action: action.name,
      reasons: [...policyResult.reasons, ...risk.reasons],
      risk,
      ...(policyResult.ruleId === undefined ? {} : { policyRuleId: policyResult.ruleId }),
    };

    if (input.permit !== undefined) {
      return { ...decision, permit: input.permit };
    }

    if (this.permitSigner === undefined) {
      return decision;
    }

    const remainingAuthorityMs = task.authority.expiresAt - now;
    const permitTtlMs = Math.floor(Math.min(this.permitTtlMs, remainingAuthorityMs));
    if (permitTtlMs < 1) {
      return denied(task.id, action.name, ["No positive lifetime remains for a signed permit."]);
    }

    const permit = this.permitSigner.issue({
      principalId: task.principal.id,
      agentId: task.agent.id,
      taskId: task.id,
      action: action.name,
      constraints: grant.constraints ?? [],
      ttlMs: permitTtlMs,
    });

    return { ...decision, permit };
  }

  private checkPermit(
    permit: SignedPermit,
    input: AuthorizationInput,
    grant: ActionGrant,
  ): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    if (this.permitVerifier === undefined) {
      return { ok: false, reason: "A permit was supplied but no local permit verifier is configured." };
    }

    const verification = this.permitVerifier.verify(permit);
    if (!verification.valid) {
      return { ok: false, reason: `Permit verification failed: ${verification.reason}` };
    }

    const { body } = permit;
    if (
      body.taskId !== input.task.id ||
      body.action !== input.action.name ||
      body.agentId !== input.task.agent.id ||
      body.principalId !== input.task.principal.id
    ) {
      return { ok: false, reason: "Permit subject does not match the current task and action." };
    }

    const currentConstraints = grant.constraints ?? [];
    if (canonicalize(body.constraints) !== canonicalize(currentConstraints)) {
      return { ok: false, reason: "Permit constraints do not match the current task authority." };
    }

    const permitCheck = evaluateConstraints(input.action.arguments, body.constraints);
    return permitCheck.ok ? { ok: true } : { ok: false, reason: permitCheck.reason };
  }
}

function denied(taskId: string, action: string, reasons: readonly string[]): AuthorizationDecision {
  return { decision: "DENY", taskId, action, reasons } satisfies AuthorizationDecision;
}
