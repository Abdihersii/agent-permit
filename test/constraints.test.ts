import { describe, expect, it } from "vitest";
import { evaluateConstraints } from "../src/constraints.js";

describe("evaluateConstraints", () => {
  it("supports nested paths and allowed values", () => {
    const result = evaluateConstraints(
      { target: { environment: "staging" }, attempts: 2 },
      [
        { path: "target.environment", operator: "oneOf", values: ["staging", "development"] },
        { path: "attempts", operator: "lessThanOrEqual", value: 3 },
      ],
    );

    expect(result).toEqual({ ok: true });
  });

  it("rejects missing and out-of-range values", () => {
    expect(evaluateConstraints({ environment: "production" }, [{ path: "region", operator: "exists", value: true }])).toEqual({
      ok: false,
      reason: "Argument constraint failed: region must exist.",
    });

    expect(evaluateConstraints({ amount: 500 }, [{ path: "amount", operator: "greaterThanOrEqual", value: 1_000 }])).toEqual({
      ok: false,
      reason: "Argument constraint failed: amount must be greater than or equal to 1000.",
    });
  });
});
