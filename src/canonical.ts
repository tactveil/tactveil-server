import { createHash } from "node:crypto";

export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/**
 * Deterministic JSON: object keys sorted by UTF-16 code unit, no whitespace.
 * Numbers must be safe integers: amounts belong in strings ("250000000"), because
 * float formatting differs across languages and would break digest equality.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isSafeInteger(value)) {
        throw new TypeError("canonicalJson: numbers must be safe integers; encode amounts as strings");
      }
      return String(value);
    case "object": {
      if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
      const entries = Object.keys(value as object)
        .sort()
        .map((k) => {
          const v = (value as Record<string, unknown>)[k];
          if (v === undefined) throw new TypeError(`canonicalJson: undefined value at key "${k}"`);
          return `${JSON.stringify(k)}:${canonicalJson(v)}`;
        });
      return `{${entries.join(",")}}`;
    }
    default:
      throw new TypeError(`canonicalJson: unsupported type ${typeof value}`);
  }
}

const ACTION_RE = /^[a-z][a-z0-9_.:-]{0,63}$/;

export function assertActionName(action: string): void {
  if (!ACTION_RE.test(action)) {
    throw new TypeError("action must match /^[a-z][a-z0-9_.:-]{0,63}$/");
  }
}

/**
 * The action digest binds an authorization to one project, one action and one exact payload.
 * SHA-256 over a domain-separated canonical encoding. Hex output.
 */
export function actionDigest(projectId: string, action: string, payload: JsonValue): string {
  assertActionName(action);
  const body = canonicalJson({ v: 1, project: projectId, action, payload });
  return createHash("sha256").update("tactveil/action-digest/v1\n").update(body).digest("hex");
}
