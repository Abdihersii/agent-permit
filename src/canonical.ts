/**
 * Canonical JSON is intentionally small and deterministic: object keys are
 * sorted recursively while array order is preserved.
 */
export function canonicalize(value: unknown): string {
  const normalized = normalize(value);
  const serialized = JSON.stringify(normalized);

  if (serialized === undefined) {
    throw new Error("Value cannot be represented as JSON.");
  }

  return serialized;
}

function normalize(value: unknown): unknown {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("Non-finite numbers are not supported.");
    }

    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => normalize(item));
  }

  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const normalized: Record<string, unknown> = {};

    for (const key of Object.keys(record).sort()) {
      const item = record[key];

      if (item === undefined) {
        throw new Error(`Undefined value at key ${key} is not supported.`);
      }

      normalized[key] = normalize(item);
    }

    return normalized;
  }

  throw new Error(`Unsupported value type: ${typeof value}.`);
}
