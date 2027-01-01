import { createHash } from "node:crypto";

export function hash(tag: string, value: unknown) {
  const canonical = JSON.stringify(value, (_, x) => {
    if (typeof x === "number") check(Number.isSafeInteger(x));
    if (!x || typeof x !== "object" || Array.isArray(x)) return x;
    const keys = Object.keys(x).sort();
    return Object.fromEntries(keys.map((k) => [k, x[k]]));
  });
  return createHash("sha256")
    .update(tag + "\0" + canonical)
    .digest("hex");
}

const statuses = {
  INVALID_REQUEST: 400,
  UNAUTHENTICATED: 401,
  FORBIDDEN: 403,
  REVOKED: 403,
  NOT_FOUND: 404,
  INTENT_MISMATCH: 409,
  NOT_RECONCILABLE: 409,
  BINDING_CONFLICT: 409,
  UNSUPPORTED_MEDIA_TYPE: 415,
  PREP_FAILED: 502,
  GUARD_FAILED: 503,
  UNAVAILABLE: 503,
};
export type Code = keyof typeof statuses;
export type Dict = Record<string, unknown>;

export class Fault extends Error {
  constructor(readonly code: Code) {
    super(code);
  }
}

export function check(ok: unknown, code: Code = "INVALID_REQUEST"): asserts ok {
  if (!ok) throw new Fault(code);
}

export function failure(err: unknown, lookup = false) {
  const code = err instanceof Fault ? err.code : "UNAVAILABLE";
  return { status: statuses[code], body: { code, message: code, retryable: lookup && code === "UNAVAILABLE" } };
}

export function object(value: unknown, fields?: string): asserts value is Dict {
  check(value && typeof value === "object" && !Array.isArray(value));
  if (fields !== undefined) {
    const names = fields ? fields.split(" ") : [];
    check(Object.keys(value).length === names.length && names.every((k) => Object.hasOwn(value, k)));
  }
}

export function nonempty(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0 && !v.includes("\0") && v.isWellFormed();
}

// Validate the grammar first, then inspect every original string token, including escaped keys.
export function parse(raw: string | Buffer): unknown {
  try {
    const text = typeof raw === "string" ? raw : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
    const result = JSON.parse(text);
    const stack: Set<string>[] = [];
    for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/g)) {
      if (token === "{") stack.push(new Set());
      else if (token === "}") stack.pop();
      else {
        const key = token.endsWith(":");
        const value: string = JSON.parse(key ? token.slice(0, -1) : token);
        check(!value.includes("\0") && value.isWellFormed());
        if (key) {
          const seen = stack[stack.length - 1];
          check(!seen.has(value));
          seen.add(value);
        }
      }
    }
    return result;
  } catch {
    throw new Fault("INVALID_REQUEST");
  }
}

export function key(v: unknown): asserts v is string {
  check(typeof v === "string" && /^[a-f0-9]{64}$/.test(v));
}

export function reference(input: unknown) {
  object(input);
  if (Object.hasOwn(input, "effect_key")) {
    object(input, "effect_key");
    key(input.effect_key);
    return { column: "effect_key", value: input.effect_key } as const;
  }
  object(input, "action_id");
  const id = input.action_id;
  check(typeof id === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id));
  return { column: "action_id", value: id } as const;
}

export type Content = { sender: string; recipient: string; subject: string; body_text: string };

export function digest({ body_text, recipient, sender, subject }: Content) {
  const json = JSON.stringify({ attachments: [], body_text, recipient, sender, subject });
  return createHash("sha256").update("TL-INTENT/v1\0").update(json).digest("hex");
}

export function intent(input: unknown, box: { sender_address: string; recipient: string }) {
  object(input, "effect_key sender recipient subject body_text attachments intent_sha256");
  const { effect_key, sender, recipient, subject, body_text, attachments, intent_sha256 } = input;
  key(effect_key);
  key(intent_sha256);
  check(typeof sender === "string" && typeof recipient === "string");
  check(typeof subject === "string" && !/[\r\n]/.test(subject) && typeof body_text === "string");
  check(Array.isArray(attachments) && !attachments.length);
  check(sender === box.sender_address && recipient === box.recipient, "FORBIDDEN");
  const frozen = Object.freeze({ sender, recipient, subject, body_text, effect_key, intent_sha256 });
  check(digest(frozen) === intent_sha256, "INTENT_MISMATCH");
  return frozen;
}

export type Rich = ReturnType<typeof import("./rich.js").richIntent>;
export type Intent = ReturnType<typeof intent> & { rich?: Rich["rich"] };
