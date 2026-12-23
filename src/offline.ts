/**
 * Verifying an **offline licence token** with no network at all.
 *
 * The engine issues it to `POST /api/v1/licenses/{id}/offline-token` (an
 * operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
 * the plan allows): one JSON envelope, `{schema_version, payload_b64,
 * signature, kid}`, whose `signature` is Ed25519 over the decoded bytes of
 * `payload_b64`. The product owner's registered key signs it, or the engine's
 * catalogue key when the owner registered none; `kid` names which.
 *
 * This module imports no HTTP client and opens no connection. It needs the
 * bytes, the pinned keys and the time. It is synchronous, like
 * {@link verifyEntitlement}: Node's Ed25519 `verify` is.
 *
 * The keys are the caller's, passed in code ({@link TrustedKeys}). Never read
 * them from a file or the environment the holder controls, and never fetch
 * them: on a machine the holder owns, a key the program obtains at run time is
 * no anchor.
 *
 * Every Sawabona SDK runs the same checks in the same order, and all are held
 * to `sawabona/docs/security/offline_token_kat.json`.
 */

import { verify as cryptoVerify } from "node:crypto";

import type { TrustedKeys } from "./entitlement.js";
import { SawabonaError } from "./errors.js";

/** Envelope and payload `schema_version` this SDK reads. */
export const OFFLINE_TOKEN_SCHEMA_VERSION = 1;
/** The payload's `token_type`. */
export const OFFLINE_TOKEN_TYPE = "offline_license_token_v1";
/**
 * How far `now` may be before `issued_at` and still be accepted: a machine
 * clock a few minutes behind the engine's must not refuse a fresh token.
 */
export const OFFLINE_CLOCK_SKEW_SECONDS = 300;
/** The largest envelope read, in bytes. An engine envelope is under 2 KiB. */
export const OFFLINE_TOKEN_MAX_BYTES = 64 * 1024;

/** Every refusal code, in the order the checks run. Never reworded once published. */
export const OFFLINE_REFUSALS = [
  "offline_token_unreadable",
  "offline_token_unknown_key",
  "offline_token_signature_invalid",
  "offline_token_unsupported",
  "offline_token_wrong_product",
  "offline_token_not_yet_valid",
  "offline_token_expired",
] as const;

/** One of {@link OFFLINE_REFUSALS}. */
export type OfflineRefusal = (typeof OFFLINE_REFUSALS)[number];

/** A refused offline token: `reason` to branch on, `message` to show. */
export class OfflineTokenRefused extends SawabonaError {
  readonly reason: OfflineRefusal;

  constructor(reason: OfflineRefusal, message: string) {
    super(message);
    this.name = "OfflineTokenRefused";
    this.reason = reason;
  }
}

/** The verified payload. Times are unix seconds. */
export interface OfflineLicence {
  /** The key that signed it. */
  kid: string;
  licenseId: string;
  /** SHA-256 hex of the licence key, for a product that also holds the key. */
  licenseKeyHash: string;
  tenantId: string;
  productSlug: string;
  planSlug: string;
  tier: string;
  issuedAt: number;
  expiresAt: number;
  /**
   * What of the product the licence covers, in the vendor's words. `null`
   * means all of it; the product decides what a word opens.
   */
  scope: string[] | null;
  /** The vendor's own key/value pairs. Empty when the token carries none. */
  metadata: Record<string, string>;
  /** How many of the product the licence covers (1 or more); `null` when the token says nothing. */
  quantity: number | null;
  /**
   * How many machines the licence may run on: the engine's "Max activations",
   * signed for a licence that counts machines (1 or more). `null` when the
   * token states no ceiling, as every token issued before the field did. The
   * SDK counts nothing against it; the product does.
   */
  maxActivations: number | null;
}

const PAYLOAD_STRINGS = [
  "license_id",
  "license_key_hash",
  "tenant_id",
  "product_slug",
  "plan_slug",
  "tier",
  "issued_at",
  "expires_at",
] as const;

/** The largest `quantity` or `max_activations`: each must fit a signed 32-bit integer. */
const QUANTITY_MAX = 2_147_483_647;

/**
 * A count read one way: absent or null is none, else a whole number from 1 to
 * QUANTITY_MAX written as digits. `written` is the value's text in the
 * payload: `JSON.parse` reads `1.0` and `1e0` as 1, which every other SDK
 * refuses, so the number alone cannot say.
 */
function isCount(value: unknown, written: string | undefined): boolean {
  return (
    value === undefined ||
    value === null ||
    (typeof value === "number" &&
      written !== undefined &&
      /^[0-9]+$/.test(written) &&
      value >= 1 &&
      value <= QUANTITY_MAX)
  );
}

// Standard alphabet, padded. Canonical trailing bits are checked after decoding.
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function refuse(reason: OfflineRefusal, message: string): never {
  throw new OfflineTokenRefused(reason, message);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function has(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * Strict UTF-8 (invalid bytes refuse), a BOM kept (so JSON refuses it), then
 * JSON, then {@link checkStrictJson}.
 */
function parseJson(bytes: Uint8Array): { value: unknown; written: Map<string, string> } {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  const value: unknown = JSON.parse(text);
  const written = checkStrictJson(text);
  return { value, written };
}

const HEX4 = /^[0-9A-Fa-f]{4}$/;

/**
 * Refuse what `JSON.parse` accepts in silence: a key written twice in one
 * object (it keeps the last, so a second `kid` would replace the first), and
 * an escaped lone surrogate (it keeps an unpaired UTF-16 unit). `text` is
 * already known to be valid JSON, so only strings and structure are walked.
 *
 * Returns how each top-level member that is not a string, an object or an
 * array is written (`"quantity" -> "50"`), so a count can be checked as text.
 */
function checkStrictJson(text: string): Map<string, string> {
  // One entry per open container: the keys seen so far, or null for an array.
  const stack: Array<Set<string> | null> = [];
  const written = new Map<string, string>();
  // The top-level key whose value comes next, while it has not come.
  let member: string | null = null;
  let expectKey = false;
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const [str, end] = readString(text, i);
      i = end;
      const keys = stack[stack.length - 1];
      if (expectKey && keys) {
        if (keys.has(str)) throw new Error(`the key ${JSON.stringify(str)} is written twice`);
        keys.add(str);
        expectKey = false;
        member = stack.length === 1 ? str : null;
      } else {
        member = null;
      }
      continue;
    }
    if (c === "{") {
      member = null;
      stack.push(new Set());
      expectKey = true;
    } else if (c === "[") {
      member = null;
      stack.push(null);
    } else if (c === "}" || c === "]") {
      stack.pop();
    } else if (c === ",") {
      expectKey = stack[stack.length - 1] != null;
    } else if (member !== null && c !== ":" && !/\s/.test(c)) {
      let end = i;
      while (end < text.length && !/[\s,}\]]/.test(text[end])) end += 1;
      written.set(member, text.slice(i, end));
      member = null;
      i = end;
      continue;
    }
    i += 1;
  }
  return written;
}

/** Decode the JSON string starting at `start` (its opening quote); return it and the index after it. */
function readString(text: string, start: number): [string, number] {
  let out = "";
  let i = start + 1;
  for (;;) {
    const c = text[i];
    if (c === '"') return [out, i + 1];
    if (c !== "\\") {
      out += c;
      i += 1;
      continue;
    }
    const e = text[i + 1];
    if (e !== "u") {
      out += JSON.parse(`"\\${e}"`) as string;
      i += 2;
      continue;
    }
    const unit = parseInt(text.slice(i + 2, i + 6), 16);
    i += 6;
    if (unit >= 0xdc00 && unit <= 0xdfff) throw new Error("an escaped lone surrogate");
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.slice(i, i + 6);
      const low = next.startsWith("\\u") && HEX4.test(next.slice(2)) ? parseInt(next.slice(2), 16) : -1;
      if (low < 0xdc00 || low > 0xdfff) throw new Error("an escaped lone surrogate");
      out += String.fromCharCode(unit, low);
      i += 6;
      continue;
    }
    out += String.fromCharCode(unit);
  }
}

function decodeBase64(value: string, what: string): Buffer {
  const bytes = Buffer.from(value, "base64");
  if (!BASE64.test(value) || bytes.toString("base64") !== value) {
    refuse("offline_token_unreadable", `${what} is not base64`);
  }
  return bytes;
}

/** `YYYY-MM-DDTHH:MM:SSZ`, the one form the engine writes, to unix seconds. */
function parseUtc(s: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s)) return null;
  const n = (from: number, to: number) => Number(s.slice(from, to));
  const [y, m, d] = [n(0, 4), n(5, 7), n(8, 10)];
  const [hh, mm, ss] = [n(11, 13), n(14, 16), n(17, 19)];
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const monthDays = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (y < 1 || m < 1 || m > 12 || d < 1 || d > monthDays[m - 1] || hh > 23 || mm > 59 || ss > 59) {
    return null;
  }
  // Days from the civil date (Howard Hinnant's algorithm). Not `Date.UTC`,
  // which reads years 0-99 as 1900-1999.
  const [yy, mo] = m <= 2 ? [y - 1, m + 9] : [y, m - 3];
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * mo + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  const days = era * 146_097 + doe - 719_468;
  return days * 86_400 + hh * 3_600 + mm * 60 + ss;
}

function describe(value: unknown): string {
  return value === undefined ? "undefined" : JSON.stringify(value);
}

/**
 * Verify an offline token and return its payload.
 *
 * `envelope` is the file's content. `productSlug` is the product this build
 * is. `nowUnix` is unix seconds, the machine's clock when omitted: the only
 * one an air-gapped site has.
 *
 * The checks run in this order and the first failure is thrown as
 * {@link OfflineTokenRefused}: the envelope is readable, `kid` is pinned, the
 * signature verifies, the versions and type are this SDK's, the payload is
 * complete, the product matches, and `now` is inside
 * `[issued_at - 300 s, expires_at)`.
 */
export function verifyOfflineToken(
  envelope: string | Uint8Array,
  keys: TrustedKeys,
  productSlug: string,
  nowUnix?: number,
): OfflineLicence {
  const unreadable = "offline_token_unreadable";
  const raw = typeof envelope === "string" ? Buffer.from(envelope, "utf-8") : envelope;
  if (raw.length > OFFLINE_TOKEN_MAX_BYTES) {
    refuse(unreadable, `the token is ${raw.length} bytes, over the ${OFFLINE_TOKEN_MAX_BYTES} read`);
  }
  let env: unknown;
  try {
    env = parseJson(raw).value;
  } catch (exc) {
    refuse(unreadable, `not an offline-token envelope: ${(exc as Error).message}`);
  }
  if (
    !isObject(env) ||
    typeof env["schema_version"] !== "number" ||
    !Number.isInteger(env["schema_version"]) ||
    env["schema_version"] < 0 ||
    !["payload_b64", "signature", "kid"].every((f) => typeof env[f] === "string")
  ) {
    refuse(
      unreadable,
      "not an offline-token envelope: schema_version, payload_b64, signature and kid are required",
    );
  }
  const envVersion = env["schema_version"] as number;
  const kid = env["kid"] as string;

  const payloadBytes = decodeBase64(env["payload_b64"] as string, "payload_b64");
  const signature = decodeBase64(env["signature"] as string, "signature");
  if (signature.length !== 64) {
    refuse(unreadable, "signature is not 64 bytes of base64");
  }

  const key = keys.get(kid);
  if (key === undefined) {
    refuse("offline_token_unknown_key", `no pinned key for kid '${kid}'`);
  }
  let ok = false;
  try {
    ok = cryptoVerify(null, payloadBytes, key, signature);
  } catch {
    ok = false;
  }
  if (!ok) {
    refuse("offline_token_signature_invalid", `the signature does not verify with key '${kid}'`);
  }

  let payload: unknown;
  let written = new Map<string, string>();
  try {
    ({ value: payload, written } = parseJson(payloadBytes));
  } catch (exc) {
    refuse(unreadable, `the signed payload is not a token: ${(exc as Error).message}`);
  }
  if (!isObject(payload) || !has(payload, "schema_version") || !has(payload, "token_type")) {
    refuse(unreadable, "the signed payload is not a token");
  }
  const version = payload["schema_version"];
  if (
    envVersion !== OFFLINE_TOKEN_SCHEMA_VERSION ||
    typeof version !== "number" ||
    version !== OFFLINE_TOKEN_SCHEMA_VERSION
  ) {
    refuse(
      "offline_token_unsupported",
      `schema_version ${envVersion} / ${describe(version)} ` +
        `(this SDK reads ${OFFLINE_TOKEN_SCHEMA_VERSION})`,
    );
  }
  if (payload["token_type"] !== OFFLINE_TOKEN_TYPE) {
    refuse(
      "offline_token_unsupported",
      `token_type ${describe(payload["token_type"])} is not ${OFFLINE_TOKEN_TYPE}`,
    );
  }

  const missing: string[] = PAYLOAD_STRINGS.filter((f) => typeof payload[f] !== "string");
  const scope = payload["scope"];
  if (
    scope !== undefined &&
    scope !== null &&
    !(Array.isArray(scope) && scope.every((word) => typeof word === "string"))
  ) {
    missing.push("scope");
  }
  const metadata = payload["metadata"];
  if (
    metadata !== undefined &&
    metadata !== null &&
    !(isObject(metadata) && Object.values(metadata).every((v) => typeof v === "string"))
  ) {
    missing.push("metadata");
  }
  const quantity = payload["quantity"];
  if (!isCount(quantity, written.get("quantity"))) {
    missing.push("quantity");
  }
  const maxActivations = payload["max_activations"];
  if (!isCount(maxActivations, written.get("max_activations"))) {
    missing.push("max_activations");
  }
  if (missing.length > 0) {
    refuse(unreadable, `the signed payload is incomplete: ${missing.join(", ")}`);
  }
  const p = payload as Record<(typeof PAYLOAD_STRINGS)[number], string>;
  const issuedAt = parseUtc(p.issued_at);
  if (issuedAt === null) {
    refuse(unreadable, `issued_at '${p.issued_at}' is not YYYY-MM-DDTHH:MM:SSZ`);
  }
  const expiresAt = parseUtc(p.expires_at);
  if (expiresAt === null) {
    refuse(unreadable, `expires_at '${p.expires_at}' is not YYYY-MM-DDTHH:MM:SSZ`);
  }

  if (p.product_slug !== productSlug) {
    refuse(
      "offline_token_wrong_product",
      `the token is for '${p.product_slug}', this is '${productSlug}'`,
    );
  }
  const now = nowUnix ?? Date.now() / 1000;
  if (now < issuedAt - OFFLINE_CLOCK_SKEW_SECONDS) {
    refuse(
      "offline_token_not_yet_valid",
      `the token is valid from ${p.issued_at}; check this machine's clock`,
    );
  }
  if (now >= expiresAt) {
    refuse("offline_token_expired", `the token expired at ${p.expires_at}`);
  }

  return {
    kid,
    licenseId: p.license_id,
    licenseKeyHash: p.license_key_hash,
    tenantId: p.tenant_id,
    productSlug: p.product_slug,
    planSlug: p.plan_slug,
    tier: p.tier,
    issuedAt,
    expiresAt,
    scope: Array.isArray(scope) ? [...(scope as string[])] : null,
    metadata: isObject(metadata) ? Object.fromEntries(Object.entries(metadata as Record<string, string>)) : {},
    quantity: typeof quantity === "number" ? quantity : null,
    maxActivations: typeof maxActivations === "number" ? maxActivations : null,
  };
}
