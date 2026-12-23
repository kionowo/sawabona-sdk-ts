/**
 * Reading the engine's refusal envelope: one rule for every client.
 *
 * The engine answers a refusal as `{error, message, status, reason}`: `message`
 * is the sentence for a person, `reason` the stable machine code, and `error` a
 * generic code such as `"bad_request"`. A body that carries no `message` but a
 * sentence in `error` is still read, `error` being the sentence.
 *
 * So the sentence is `message` first and `error` only as a fallback, and the
 * code is `reason` only, never `error`: that field is either prose or a code
 * too generic to branch on.
 */

function asObject(body: unknown): Record<string, unknown> | undefined {
  return body && typeof body === "object" && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : undefined;
}

/** The human sentence of a parsed refusal body, or `undefined`. */
export function engineSentence(body: unknown): string | undefined {
  const d = asObject(body);
  if (!d) return undefined;
  for (const field of ["message", "error"]) {
    const v = d[field];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return undefined;
}

/** The engine's stable refusal code, or `undefined` when it named none. */
export function engineReason(body: unknown): string | undefined {
  const v = asObject(body)?.reason;
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

/** `JSON.parse`, or `undefined` for a body that is not JSON. */
export function parseBody(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}
