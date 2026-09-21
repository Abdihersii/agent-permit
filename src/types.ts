export type JsonPrimitive = string | number | boolean | null;

export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;

export interface JsonObject {
  readonly [key: string]: JsonValue;
}

export type Decision = "ALLOW" | "DENY" | "REQUIRE_APPROVAL";

export interface Principal {
  readonly id: string;
  readonly kind: "human" | "service";
}

export interface AgentIdentity {
  readonly id: string;
  readonly version?: string;
}

export interface ActionRequest {
  readonly name: string;
  readonly arguments: JsonObject;
}

export type ActionContext = JsonObject;

export type ArgumentConstraint =
  | {
      readonly path: string;
      readonly operator: "equals";
      readonly value: JsonValue;
    }
  | {
      readonly path: string;
      readonly operator: "oneOf";
      readonly values: readonly JsonValue[];
    }
  | {
      readonly path: string;
      readonly operator: "lessThanOrEqual" | "greaterThanOrEqual";
      readonly value: number;
    }
  | {
      readonly path: string;
      readonly operator: "exists";
      readonly value: boolean;
    };

export interface ActionGrant {
  readonly action: string;
  readonly constraints?: readonly ArgumentConstraint[];
}

export interface TaskAuthority {
  readonly grants: readonly ActionGrant[];
  /** Epoch milliseconds. The authority is invalid at or after this time. */
  readonly expiresAt: number;
}

export interface Task {
  readonly id: string;
  readonly goal: string;
  readonly principal: Principal;
  readonly agent: AgentIdentity;
  /** Epoch milliseconds. */
  readonly createdAt: number;
  readonly authority: TaskAuthority;
}

export interface RiskInput {
  readonly task: Task;
  readonly action: ActionRequest;
  readonly context: ActionContext;
}

export interface RiskAssessment {
  readonly score: number;
  readonly reasons: readonly string[];
  readonly provider: string;
}

export interface RiskProvider {
  assess(input: RiskInput): Promise<RiskAssessment>;
}

export interface PolicyMatch {
  readonly action?: string;
  readonly principalId?: string;
  readonly agentId?: string;
  readonly environment?: string;
}

export interface PolicyRule {
  readonly id: string;
  readonly priority?: number;
  readonly match: PolicyMatch;
  readonly decision: Decision;
  readonly reason: string;
}

export interface PolicyInput {
  readonly task: Task;
  readonly action: ActionRequest;
  readonly context: ActionContext;
}

export interface PolicyResult {
  readonly decision: Decision;
  readonly reasons: readonly string[];
  readonly ruleId?: string;
}

export interface PermitBody {
  readonly version: 1;
  readonly permitId: string;
  readonly issuer: string;
  readonly principalId: string;
  readonly agentId: string;
  readonly taskId: string;
  readonly action: string;
  readonly constraints: readonly ArgumentConstraint[];
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export interface SignedPermit {
  readonly body: PermitBody;
  readonly signature: string;
}

export interface AuthorizationInput {
  readonly task: Task;
  readonly action: ActionRequest;
  readonly context: ActionContext;
  /** A previously issued permit can be re-checked at the execution boundary. */
  readonly permit?: SignedPermit;
}

export interface AuthorizationDecision {
  readonly decision: Decision;
  readonly taskId: string;
  readonly action: string;
  readonly reasons: readonly string[];
  readonly risk?: RiskAssessment;
  readonly policyRuleId?: string;
  readonly permit?: SignedPermit;
}
