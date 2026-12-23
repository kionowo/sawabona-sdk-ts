/**
 * Data types returned by the Sawabona SDK.
 */

/** Result of a license validation call. */
export interface ValidationResult {
  status: string;
  token: string;
  features: string[];
  source: "online" | "cache" | "cache_fallback";
  deviceCount?: number;
  deviceLimit?: number;
  /** Plan SLUG from the verified signed entitlement — the product's plan
   * identity (`app_pro`). Not the level: see {@link tier}. */
  plan?: string;
  /** Commercial LEVEL (`tier0`..`tier3`) from the verified signed entitlement. Every
   * product's plan at a given rank shares one tier, so the level alone cannot
   * identify a plan. Absent means UNKNOWN, never a guess from the slug. */
  tier?: string;
  /** Human-readable plan name from the verified signed entitlement (the Python SDK's `plan_name`). */
  planName?: string;
  error?: string;
}

/** Result of a usage-tracking call. */
export interface UsageTrackingResult {
  status: string;
  message: string;
  currentUsage?: number;
  usageLimit?: number;
}

/**
 * A buffered usage event the engine refused for good during a replay. It has
 * been removed from the offline buffer and will never be sent again. Read them
 * with `LicenseClient.takeDroppedUsage()`.
 */
export interface DroppedUsage {
  eventType: string;
  units: number;
  idempotencyKey: string;
  /** The engine's stable code: `"quota_exhausted"`. */
  reason: string;
  /** RFC 3339 start of the next billing period, when the engine sent one. */
  resetsAt?: string;
}

/**
 * A single buffered offline-usage bucket: accumulated units plus the ONE
 * stable idempotency key generated when the bucket was first created.
 *
 * The key is sent (top-level `idempotency_key`) on every replay POST for this
 * bucket and is preserved VERBATIM across take-and-clear → lost/failed
 * response → re-buffer → license-token refresh, so a server-committed-but-
 * response-lost increment dedupes on retry (`UNIQUE(license_id, idempotency_key)`
 * server-side) instead of double-billing. A brand-new bucket created AFTER a
 * take gets a fresh key.
 */
export interface UsageBucket {
  units: number;
  idempotencyKey: string;
}

/** Internal cached token structure. */
export interface CachedToken {
  token: string;
  features: string[];
  expiresAt: string;
  /**
   * The `license_id` of the VERIFIED envelope this entry was written from.
   * A cached envelope is only served back for the licence it was issued to:
   * without this, an envelope lifted from another licence's cache file
   * verified perfectly — the signature is real — and was served here.
   */
  licenseId?: string;
  permit?: string;
  quota?: number;
  /** Plan slug from the verified signed entitlement. */
  plan?: string;
  /** Commercial level (`tier0`..`tier3`). Absent on caches written before the
   * field existed — an offline client must read that as unknown. */
  tier?: string;
  /** Human-readable plan name from the verified signed entitlement. */
  planName?: string;
  /**
   * Buffered offline usage, keyed by event type → a LIST of independent
   * {units, idempotencyKey} buckets.
   *
   * One event type can hold MULTIPLE buckets when their idempotency keys
   * differ. Units associated with DIFFERENT keys are NEVER merged: if a replay
   * POST for key A commits server-side but its response is lost, new usage of
   * the same event type (key B) must not fold A's already-committed units into
   * B's bucket (which would drop or double-charge them on the next replay).
   * Each bucket is replayed independently under its own key; the server dedupes
   * on UNIQUE(license_id, idempotency_key). Same-key re-buffer accumulates into
   * the matching bucket (safe — same logical event).
   */
  usageDeltas: Record<string, UsageBucket[]>;
  cachedAt: number;
  /**
   * The Ed25519-signed entitlement envelope (verbatim), persisted so it can
   * be re-verified on cache load — re-verification is what closes the
   * forgeable-cache-seal gap. `undefined` for pre-signing servers.
   */
  signedEntitlement?: import("./entitlement.js").SignedEntitlement;
}

/** Return `true` when the license passed validation. */
export function isValid(r: ValidationResult): boolean {
  return r.status === "valid" || r.status === "success";
}

/** Check whether a validation result includes a specific feature. */
export function hasFeature(r: ValidationResult, feature: string): boolean {
  return r.features.includes(feature);
}
