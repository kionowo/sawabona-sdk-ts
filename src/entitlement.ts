/**
 * Client-side verification of the Ed25519 **signed entitlement** envelope.
 *
 * The validation response carries two integrity artifacts:
 *
 * - `token` — an HS256 JWT. *Symmetric*: only the server (holding the secret)
 *   can verify it. This client has no secret and must never ship one, so it
 *   cannot cryptographically verify the JWT — online it trusts TLS.
 * - `signed_entitlement` — an **Ed25519**-signed envelope. *Asymmetric*: this
 *   client verifies it against a **build-time-pinned public key**, no secret
 *   required. This is the real integrity anchor.
 *
 * The verifier runs both online AND on cache load — verifying a cached
 * envelope is what closes the forgeable-offline-cache-seal gap.
 *
 * There is deliberately **no `alg` field** on the envelope: the algorithm is
 * fixed Ed25519, which removes the JWT algorithm-confusion attack surface.
 *
 * Uses Node's built-in `crypto` (no external dependency): a raw 32-byte
 * Ed25519 public key is wrapped into SPKI DER so `createPublicKey` accepts it.
 */

import { createPublicKey, verify as cryptoVerify, KeyObject } from "node:crypto";

import { sha256Hex } from "./crypto.js";
import { LicenseInvalidError } from "./errors.js";

export const ENTITLEMENT_SCHEMA_VERSION = 1;
export const ENTITLEMENT_TOKEN_TYPE = "entitlement_v1";

/**
 * Domain separator for {@link licenseKeyDigest}. A separator, and not a bare
 * `sha256(key)`, so the value compared here is not the same string as the
 * `key_hash` the engine stores: the digest sits in an artifact the licence
 * holder keeps on disk and must not double as the stored credential hash.
 */
export const LICENSE_KEY_BINDING_DOMAIN = "sawabona-entitlement-key-binding:v1:";

/**
 * The digest binding a signed entitlement to the licence key presented.
 *
 * Every other identity claim names something the holder can also read off
 * somebody else's envelope. The `license_id` a cached envelope was compared
 * against came out of the cache file beside it, and that file is written
 * locally — so an envelope lifted from another licence's cache, copied with its
 * `license_id` line, verified perfectly and was served. This digest is derived
 * from the key this client is **configured** with, so a transplanted envelope
 * names a key the client does not hold.
 *
 * Every SDK computes the same string: lowercase hex SHA-256 over
 * {@link LICENSE_KEY_BINDING_DOMAIN} concatenated with the licence key.
 */
export function licenseKeyDigest(licenseKey: string): string {
  return sha256Hex(Buffer.from(LICENSE_KEY_BINDING_DOMAIN + licenseKey, "utf-8"));
}

/** The Ed25519-signed envelope as returned by the server / cached offline. */
export interface SignedEntitlement {
  schema_version: number;
  kid: string;
  payload_b64: string;
  signature: string;
}

/** The signed claims, recovered from a verified payload. */
export interface EntitlementClaims {
  schema_version: number;
  token_type: string;
  kid: string;
  license_id: string;
  tenant_id: string;
  product_slug: string;
  features: string[];
  plan?: string;
  /** Commercial level. Absent on envelopes signed before the field existed. */
  tier?: string;
  plan_name?: string;
  entitlements?: unknown;
  device_hash?: string;
  challenge_nonce?: string;
  /** Binds the envelope to the licence KEY, not merely the licence row's id.
   *  Absent only on envelopes signed before the field existed — an offline
   *  envelope without it is refused (it cannot be tied to a key). */
  license_key_digest?: string;
  jti: string;
  iat: number;
  nbf: number;
  exp: number;
}

// Fixed 12-byte SPKI header for an Ed25519 public key; the raw 32-byte key
// follows. Lets Node's `createPublicKey` import a bare Ed25519 public key.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function publicKeyFromRawB64(publicKeyB64: string): KeyObject {
  const raw = Buffer.from(publicKeyB64, "base64");
  if (raw.length !== 32) {
    throw new LicenseInvalidError(
      `pinned Ed25519 key must be 32 bytes, got ${raw.length}`,
    );
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  try {
    return createPublicKey({ key: der, format: "der", type: "spki" });
  } catch (exc) {
    throw new LicenseInvalidError(`invalid pinned Ed25519 key: ${String(exc)}`);
  }
}

/**
 * A set of pinned `{kid -> public key}` trust anchors.
 *
 * Pin the publisher's key(s) at build/init time. Ship more than one so the
 * signer can rotate (add the next kid to clients, wait for adoption, then
 * switch the signer). **Never** fetch the key from the server at runtime —
 * when the adversary is the client operator, a fetched key is no anchor.
 */
export class TrustedKeys {
  private readonly keys = new Map<string, KeyObject>();

  /** Pin one base64 (standard, 32-byte) Ed25519 public key under `kid`. */
  withKey(kid: string, publicKeyB64: string): this {
    this.keys.set(kid, publicKeyFromRawB64(publicKeyB64));
    return this;
  }

  static fromPins(
    pins?: Record<string, string> | ReadonlyArray<readonly [string, string]>,
  ): TrustedKeys {
    const tk = new TrustedKeys();
    if (!pins) return tk;
    const entries = Array.isArray(pins)
      ? (pins as ReadonlyArray<readonly [string, string]>)
      : Object.entries(pins as Record<string, string>);
    for (const [kid, b64] of entries) tk.withKey(kid, b64);
    return tk;
  }

  isEmpty(): boolean {
    return this.keys.size === 0;
  }

  get(kid: string): KeyObject | undefined {
    return this.keys.get(kid);
  }
}

/**
 * Verify a signed-entitlement envelope and return its claims.
 *
 * **Every** failure throws {@link LicenseInvalidError} — an authoritative
 * denial. Callers MUST NOT fall back to the unsigned body or a cached value
 * on error. `nowSeconds` is the current unix time in seconds (injected for
 * testability).
 */
export function verifyEntitlement(
  envelope: unknown,
  keys: TrustedKeys,
  nowSeconds: number,
): EntitlementClaims {
  if (envelope == null || typeof envelope !== "object") {
    throw new LicenseInvalidError("entitlement envelope is not an object");
  }
  const env = envelope as Partial<SignedEntitlement>;

  if (env.schema_version !== ENTITLEMENT_SCHEMA_VERSION) {
    throw new LicenseInvalidError(
      `unsupported entitlement schema_version ${String(env.schema_version)} ` +
        `(this SDK speaks ${ENTITLEMENT_SCHEMA_VERSION})`,
    );
  }

  // Unknown kid -> denial (never "skip the check").
  const vk = typeof env.kid === "string" ? keys.get(env.kid) : undefined;
  if (vk === undefined) {
    throw new LicenseInvalidError(`no pinned public key for kid ${String(env.kid)}`);
  }

  if (typeof env.payload_b64 !== "string" || typeof env.signature !== "string") {
    throw new LicenseInvalidError("malformed entitlement envelope");
  }

  const signature = Buffer.from(env.signature, "base64");
  const payloadBytes = Buffer.from(env.payload_b64, "base64");
  if (signature.length !== 64) {
    throw new LicenseInvalidError(
      `entitlement signature must be 64 bytes, got ${signature.length}`,
    );
  }

  let ok = false;
  try {
    ok = cryptoVerify(null, payloadBytes, vk, signature);
  } catch (exc) {
    throw new LicenseInvalidError(`entitlement verification error: ${String(exc)}`);
  }
  if (!ok) {
    throw new LicenseInvalidError("entitlement signature verification failed");
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(payloadBytes.toString("utf-8")) as Record<string, unknown>;
  } catch (exc) {
    throw new LicenseInvalidError(`entitlement payload is not valid JSON: ${String(exc)}`);
  }

  // The signed copies are authoritative — reject a swapped envelope.
  if (payload["schema_version"] !== env.schema_version) {
    throw new LicenseInvalidError("entitlement schema_version mismatch");
  }
  if (payload["kid"] !== env.kid) {
    throw new LicenseInvalidError(
      "entitlement kid mismatch between envelope and signed payload",
    );
  }
  if (payload["token_type"] !== ENTITLEMENT_TOKEN_TYPE) {
    throw new LicenseInvalidError(
      `unexpected entitlement token_type ${String(payload["token_type"])}`,
    );
  }

  const claims = requireClaims(payload);

  // Authenticity != currency: enforce the temporal window. Reject an expired
  // entitlement even within an offline grace window — the grace window
  // replays a cached token and `exp` is what bounds that replay.
  if (nowSeconds < claims.nbf) {
    throw new LicenseInvalidError(
      `entitlement not yet valid (nbf=${claims.nbf}, now=${Math.floor(nowSeconds)})`,
    );
  }
  if (nowSeconds >= claims.exp) {
    throw new LicenseInvalidError(
      `entitlement expired (exp=${claims.exp}, now=${Math.floor(nowSeconds)})`,
    );
  }

  return claims;
}

/** Claims a verified entitlement cannot do without. */
const IDENTITY_CLAIMS = ["kid", "token_type", "license_id", "tenant_id", "product_slug", "jti"] as const;
const TIME_CLAIMS = ["iat", "nbf", "exp"] as const;

/**
 * Check every mandatory claim's presence and type before the payload is
 * treated as {@link EntitlementClaims}.
 *
 * A valid signature proves who wrote the payload, not what it holds. The
 * payload was cast to the claims type unchecked, so a signed envelope with no
 * `exp` compared `now >= undefined` — false — and never expired; one with no
 * `license_id` was bound to nothing; and a missing `features` list was
 * silently replaced with an empty one. Each is now a denial.
 */
function requireClaims(payload: Record<string, unknown>): EntitlementClaims {
  for (const name of IDENTITY_CLAIMS) {
    const value = payload[name];
    if (typeof value !== "string" || value.length === 0) {
      throw new LicenseInvalidError(`entitlement claim ${name} must be a non-empty string`);
    }
  }
  for (const name of TIME_CLAIMS) {
    const value = payload[name];
    if (typeof value !== "number" || !Number.isInteger(value)) {
      throw new LicenseInvalidError(
        `entitlement claim ${name} must be an integer number of seconds`,
      );
    }
  }
  if ((payload["nbf"] as number) >= (payload["exp"] as number)) {
    throw new LicenseInvalidError("entitlement nbf must be earlier than exp");
  }
  const features = payload["features"];
  if (!Array.isArray(features) || !features.every((f) => typeof f === "string")) {
    throw new LicenseInvalidError("entitlement claim features must be an array of strings");
  }
  return payload as unknown as EntitlementClaims;
}
