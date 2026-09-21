import {
  AuthorizationGuard,
  DeterministicPolicyEngine,
  MockRiskProvider,
  PermitSigner,
  PermitVerifier,
  generatePermitKeyPair,
  type Task,
} from "./index.js";

const now = Date.now();
const keys = generatePermitKeyPair();
const signer = new PermitSigner({ issuer: "local-demo-authority", privateKeyPem: keys.privateKeyPem });
const verifier = new PermitVerifier({ publicKeyPem: keys.publicKeyPem });

const policyEngine = new DeterministicPolicyEngine([
  {
    id: "deny-destructive-database-actions",
    priority: 100,
    match: { action: "database.drop_table" },
    decision: "DENY",
    reason: "Destructive database actions are never delegated by this policy.",
  },
  {
    id: "allow-staging-rollbacks",
    priority: 50,
    match: { action: "deployment.rollback", environment: "staging" },
    decision: "ALLOW",
    reason: "Staging rollbacks are allowed when they remain inside the task scope.",
  },
]);

const task: Task = {
  id: "task-demo-001",
  goal: "Restore the staging deployment after a failed health check.",
  principal: { id: "human-operator-001", kind: "human" },
  agent: { id: "release-agent", version: "0.1.0" },
  createdAt: now,
  authority: {
    expiresAt: now + 5 * 60 * 1_000,
    grants: [
      {
        action: "deployment.rollback",
        constraints: [{ path: "environment", operator: "oneOf", values: ["staging"] }],
      },
    ],
  },
};

const guard = new AuthorizationGuard({
  policyEngine,
  riskProvider: new MockRiskProvider(),
  permitSigner: signer,
  permitVerifier: verifier,
});

const rollback = await guard.authorize({
  task,
  action: {
    name: "deployment.rollback",
    arguments: { environment: "staging", deploymentId: "deploy-123" },
  },
  context: { environment: "staging", reason: "health-check-failed" },
});

const dropTable = await guard.authorize({
  task,
  action: {
    name: "database.drop_table",
    arguments: { table: "customers" },
  },
  context: { environment: "staging" },
});

console.log(
  JSON.stringify(
    {
      rollback: {
        decision: rollback.decision,
        risk: rollback.risk?.score,
        permitVerified: rollback.permit === undefined ? false : verifier.verify(rollback.permit).valid,
        reasons: rollback.reasons,
      },
      databaseDropTable: {
        decision: dropTable.decision,
        reasons: dropTable.reasons,
      },
    },
    null,
    2,
  ),
);
