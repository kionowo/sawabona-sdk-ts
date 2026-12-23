/**
 * SAWABONA licensing SDK — TypeScript client.
 *
 * Lightweight SDK for validating Sawabona licenses over HTTP.
 * Drop-in TypeScript equivalent of the Python sawabona-sdk.
 */

export const VERSION = "0.2.0";

export {
  LicenseClient,
  LicenseClientBuilder,
  HOSTED_ENGINE_HOSTS,
  HOSTED_TRUST_ANCHORS,
} from "./client.js";
export type { ValidationResult, UsageTrackingResult, DroppedUsage, CachedToken } from "./types.js";
export { isValid, hasFeature } from "./types.js";
export { SawabonaError, LicenseInvalidError, UsageQuotaExhaustedError } from "./errors.js";
export { TrustedKeys, verifyEntitlement } from "./entitlement.js";
export type { SignedEntitlement, EntitlementClaims } from "./entitlement.js";
export {
  verifyOfflineToken,
  OfflineTokenRefused,
  OFFLINE_REFUSALS,
  OFFLINE_CLOCK_SKEW_SECONDS,
  OFFLINE_TOKEN_MAX_BYTES,
  OFFLINE_TOKEN_SCHEMA_VERSION,
  OFFLINE_TOKEN_TYPE,
} from "./offline.js";
export type { OfflineLicence, OfflineRefusal } from "./offline.js";
