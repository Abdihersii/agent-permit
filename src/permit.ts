import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as signBytes,
  verify as verifySignature,
  type KeyObject,
} from "node:crypto";
import { randomUUID } from "node:crypto";
import { canonicalize } from "./canonical.js";
import type { ArgumentConstraint, JsonValue, PermitBody, SignedPermit } from "./types.js";

export const DEFAULT_MAX_PERMIT_TTL_MS = 5 * 60 * 1_000;

export interface PermitKeyPair {
  readonly privateKeyPem: string;
  readonly publicKeyPem: string;
}

export function generatePermitKeyPair(): PermitKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");

  return {
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
  };
}

export interface PermitIssueInput {
  readonly principalId: string;
  readonly agentId: string;
  readonly taskId: string;
  readonly action: string;
  readonly constraints: readonly ArgumentConstraint[];
  readonly ttlMs: number;
}

export interface PermitSignerOptions {
  readonly issuer: string;
  readonly privateKeyPem: string;
  readonly clock?: () => number;
  readonly idFactory?: () => string;
  readonly maxTtlMs?: number;
}

export class PermitSigner {
  public readonly issuer: string;
  public readonly publicKeyPem: string;

  private readonly privateKey: KeyObject;
  private readonly clock: () => number;
  private readonly idFactory: () => string;
  private readonly maxTtlMs: number;

  public constructor(options: PermitSignerOptions) {
    this.issuer = options.issuer;
    this.privateKey = createPrivateKey(options.privateKeyPem);
    this.publicKeyPem = createPublicKey(this.privateKey).export({ format: "pem", type: "spki" }).toString();
    this.clock = options.clock ?? Date.now;
    this.idFactory = options.idFactory ?? randomUUID;
    this.maxTtlMs = options.maxTtlMs ?? DEFAULT_MAX_PERMIT_TTL_MS;
  }

  public issue(input: PermitIssueInput): SignedPermit {
    if (!Number.isSafeInteger(input.ttlMs) || input.ttlMs <= 0 || input.ttlMs > this.maxTtlMs) {
      throw new Error(`Permit TTL must be a positive integer no greater than ${this.maxTtlMs}ms.`);
    }

    const issuedAt = this.clock();
    const body: PermitBody = {
      version: 1,
      permitId: this.idFactory(),
      issuer: this.issuer,
      principalId: input.principalId,
      agentId: input.agentId,
      taskId: input.taskId,
      action: input.action,
      constraints: [...input.constraints],
      issuedAt,
      expiresAt: issuedAt + input.ttlMs,
    };

    const signature = signBytes(null, Buffer.from(canonicalize(body)), this.privateKey).toString("base64url");

    return { body, signature };
  }
}

export type PermitVerificationCode =
  | "MALFORMED"
  | "BAD_SIGNATURE"
  | "ISSUER_MISMATCH"
  | "NOT_YET_VALID"
  | "EXPIRED"
  | "TTL_TOO_LONG";

export interface PermitVerificationResult {
  readonly valid: boolean;
  readonly reason: string;
  readonly code?: PermitVerificationCode;
}

export interface PermitVerifierOptions {
  readonly publicKeyPem: string;
  readonly expectedIssuer?: string;
  readonly clock?: () => number;
  readonly maxTtlMs?: number;
}

export class PermitVerifier {
  private readonly publicKey: KeyObject;
  private readonly expectedIssuer: string | undefined;
  private readonly clock: () => number;
  private readonly maxTtlMs: number;

  public constructor(options: PermitVerifierOptions) {
    this.publicKey = createPublicKey(options.publicKeyPem);
    this.expectedIssuer = options.expectedIssuer;
    this.clock = options.clock ?? Date.now;
    this.maxTtlMs = options.maxTtlMs ?? DEFAULT_MAX_PERMIT_TTL_MS;
  }

  public verify(candidate: unknown): PermitVerificationResult {
    if (!isSignedPermit(candidate)) {
      return invalid("MALFORMED", "Permit shape is invalid.");
    }

    const { body } = candidate;
    if (
      body.version !== 1 ||
      !Number.isSafeInteger(body.issuedAt) ||
      !Number.isSafeInteger(body.expiresAt) ||
      body.expiresAt <= body.issuedAt
    ) {
      return invalid("MALFORMED", "Permit claims are invalid.");
    }

    if (this.expectedIssuer !== undefined && body.issuer !== this.expectedIssuer) {
      return invalid("ISSUER_MISMATCH", "Permit issuer does not match the verifier trust configuration.");
    }

    if (body.expiresAt - body.issuedAt > this.maxTtlMs) {
      return invalid("TTL_TOO_LONG", "Permit lifetime exceeds the verifier limit.");
    }

    const now = this.clock();
    if (now < body.issuedAt) {
      return invalid("NOT_YET_VALID", "Permit is not valid yet.");
    }

    if (now >= body.expiresAt) {
      return invalid("EXPIRED", "Permit has expired.");
    }

    if (!/^[A-Za-z0-9_-]+$/.test(candidate.signature)) {
      return invalid("MALFORMED", "Permit signature encoding is invalid.");
    }

    const signature = Buffer.from(candidate.signature, "base64url");
    if (signature.length !== 64) {
      return invalid("MALFORMED", "Permit signature length is invalid.");
    }

    const valid = verifySignature(null, Buffer.from(canonicalize(body)), this.publicKey, signature);
    return valid
      ? { valid: true, reason: "Permit signature and lifetime are valid." }
      : invalid("BAD_SIGNATURE", "Permit signature is invalid.");
  }
}

function isSignedPermit(value: unknown): value is SignedPermit {
  if (value === null || typeof value !== "object") {
    return false;
  }

  const candidate = value as { readonly body?: unknown; readonly signature?: unknown };
  if (typeof candidate.signature !== "string" || candidate.body === null || typeof candidate.body !== "object") {
    return false;
  }

  const body = candidate.body as Partial<PermitBody> & { readonly constraints?: unknown };
  return (
    body.version === 1 &&
    typeof body.permitId === "string" &&
    typeof body.issuer === "string" &&
    typeof body.principalId === "string" &&
    typeof body.agentId === "string" &&
    typeof body.taskId === "string" &&
    typeof body.action === "string" &&
    Array.isArray(body.constraints) &&
    body.constraints.every((constraint) => isArgumentConstraint(constraint)) &&
    typeof body.issuedAt === "number" &&
    typeof body.expiresAt === "number"
  );
}

function isArgumentConstraint(value: unknown): value is ArgumentConstraint {
  if (value === null || typeof value !== "object") {
    return false;
  }

  const constraint = value as Record<string, unknown>;
  if (typeof constraint.path !== "string" || typeof constraint.operator !== "string") {
    return false;
  }

  switch (constraint.operator) {
    case "equals":
      return isJsonValue(constraint.value);
    case "oneOf":
      return Array.isArray(constraint.values) && constraint.values.every((item) => isJsonValue(item));
    case "lessThanOrEqual":
    case "greaterThanOrEqual":
      return typeof constraint.value === "number" && Number.isFinite(constraint.value);
    case "exists":
      return typeof constraint.value === "boolean";
    default:
      return false;
  }
}

function isJsonValue(value: unknown, seen = new Set<object>()): value is JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return true;
  }

  if (typeof value === "number") {
    return Number.isFinite(value);
  }

  if (typeof value !== "object" || seen.has(value)) {
    return false;
  }

  seen.add(value);
  const valid = Array.isArray(value)
    ? value.every((item) => isJsonValue(item, seen))
    : Object.values(value).every((item) => isJsonValue(item, seen));
  seen.delete(value);
  return valid;
}

function invalid(code: PermitVerificationCode, reason: string): PermitVerificationResult {
  return { valid: false, code, reason };
}
