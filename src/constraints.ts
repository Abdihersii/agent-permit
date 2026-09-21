import { canonicalize } from "./canonical.js";
import type { ArgumentConstraint, JsonObject, JsonValue } from "./types.js";

export type ConstraintCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

type PathResult = { readonly found: true; readonly value: JsonValue } | { readonly found: false };

export function evaluateConstraints(
  actionArguments: JsonObject,
  constraints: readonly ArgumentConstraint[],
): ConstraintCheck {
  for (const constraint of constraints) {
    if (constraint.path.trim() === "") {
      return { ok: false, reason: "Argument constraint path cannot be empty." };
    }

    const result = readPath(actionArguments, constraint.path);

    if (constraint.operator === "exists") {
      if (result.found !== constraint.value) {
        return {
          ok: false,
          reason: `Argument constraint failed: ${constraint.path} must ${constraint.value ? "exist" : "not exist"}.`,
        };
      }

      continue;
    }

    if (!result.found) {
      return { ok: false, reason: `Argument constraint failed: ${constraint.path} is missing.` };
    }

    if (constraint.operator === "equals" && !sameJsonValue(result.value, constraint.value)) {
      return {
        ok: false,
        reason: `Argument constraint failed: ${constraint.path} must equal ${canonicalize(constraint.value)}.`,
      };
    }

    if (constraint.operator === "oneOf" && !constraint.values.some((value) => sameJsonValue(result.value, value))) {
      return {
        ok: false,
        reason: `Argument constraint failed: ${constraint.path} must be one of ${canonicalize(constraint.values)}.`,
      };
    }

    if (constraint.operator === "lessThanOrEqual" || constraint.operator === "greaterThanOrEqual") {
      if (typeof result.value !== "number" || !Number.isFinite(result.value)) {
        return { ok: false, reason: `Argument constraint failed: ${constraint.path} must be a finite number.` };
      }

      const passed =
        constraint.operator === "lessThanOrEqual"
          ? result.value <= constraint.value
          : result.value >= constraint.value;

      if (!passed) {
        return {
          ok: false,
          reason: `Argument constraint failed: ${constraint.path} must be ${constraint.operator === "lessThanOrEqual" ? "less than or equal to" : "greater than or equal to"} ${constraint.value}.`,
        };
      }
    }
  }

  return { ok: true };
}

function sameJsonValue(left: JsonValue, right: JsonValue): boolean {
  return canonicalize(left) === canonicalize(right);
}

function readPath(value: JsonValue, path: string): PathResult {
  let current: JsonValue = value;

  for (const segment of path.split(".")) {
    if (segment === "" || current === null || typeof current !== "object") {
      return { found: false };
    }

    if (Array.isArray(current)) {
      if (!/^\d+$/.test(segment)) {
        return { found: false };
      }

      const next = current[Number(segment)];
      if (next === undefined) {
        return { found: false };
      }

      current = next;
      continue;
    }

    const next = current[segment];
    if (next === undefined) {
      return { found: false };
    }

    current = next;
  }

  return { found: true, value: current };
}
