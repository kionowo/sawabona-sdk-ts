/**
 * Exception types for Sawabona SDK.
 */

/** Base exception for all Sawabona SDK errors. */
export class SawabonaError extends Error {
  /**
   * Set when the SDK refused, then failed to remove the cached licence files.
   *
   * The refusal is still what is thrown: a cleanup failure must never replace
   * it, or a revoked licence would surface as a disk error. The client has
   * already dropped the licence from memory and will not read that cache again
   * until an online validation succeeds, so the files left behind grant
   * nothing to this client. They are worth reporting because another process,
   * or the next start, could still find them.
   */
  cacheCleanupError?: Error;

  constructor(message: string) {
    super(message);
    this.name = "SawabonaError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Raised when a Sawabona license fails validation.
 *
 * A subclass of `SawabonaError`, so consumers can catch
 * LicenseInvalidError without catching every bare Error.
 *
 * Semantics: this represents an AUTHORITATIVE server denial (HTTP
 * 400/401/403/404 from the challenge or validate endpoint), or a signed
 * entitlement the SDK refused. Callers MUST treat the
 * license as invalid and MUST NOT fall back to a cached token.
 *
 * A refusal a customer can act on has to say WHICH refusal it is. The engine
 * answers an error envelope carrying `status`, a human `message`, and `reason` —
 * a stable machine code, lowercase with underscores, never reworded once
 * published. Collapsing the three into one opaque string is how "Activation limit
 * reached (3/3). Deactivate a device first." — actionable — reached a customer as
 * "Invalid license key", which is not.
 *
 * `reason` is what a caller branches on; `message` is what it shows. Both are
 * absent when the refusal did not arrive in the envelope, so a caller must
 * tolerate their absence rather than assume them.
 */
export class LicenseInvalidError extends SawabonaError {
  /** HTTP status of the refusal, when it arrived in the engine's envelope. */
  readonly statusCode?: number;
  /** The engine's own sentence, for display. */
  readonly detail?: string;
  /** Stable machine code, for branching. Absent means nobody has named this one. */
  readonly reason?: string;

  constructor(
    message: string,
    opts: { statusCode?: number; detail?: string; reason?: string } = {},
  ) {
    super(message);
    this.name = "LicenseInvalidError";
    this.statusCode = opts.statusCode;
    this.detail = opts.detail;
    this.reason = opts.reason;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * The plan's usage allowance for the current billing period is used up.
 *
 * Thrown by `trackUsage` when the engine answers `429` with
 * `reason: "quota_exhausted"`. Nothing was counted, and the event is NOT
 * buffered: sent again in this period it is refused again, and sent after
 * `resetsAt` it would be charged to a period it was never part of.
 *
 * A `429` without a reason is the engine's request throttle, which is
 * temporary; that one is not this error.
 */
export class UsageQuotaExhaustedError extends SawabonaError {
  readonly statusCode = 429;
  /** The engine's stable code: `"quota_exhausted"`. */
  readonly reason: string;
  /** RFC 3339 start of the next billing period, as the engine sent it. */
  readonly resetsAt?: string;

  constructor(message: string, opts: { reason?: string; resetsAt?: string } = {}) {
    super(message);
    this.name = "UsageQuotaExhaustedError";
    this.reason = opts.reason ?? "quota_exhausted";
    this.resetsAt = opts.resetsAt;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * The engine answered a billing call, and the answer was no.
 *
 * Thrown by `BillingClient` (from `sawabona-sdk/server`) on any non-2xx answer.
 * It is an answer, not an outage: the same call gets the same refusal until
 * something about the subscription changes. A request that never got an answer
 * — DNS, timeout, connection reset — is a plain `SawabonaError`, never this, so
 * a portal can tell "you cannot do that" from "try again in a minute".
 *
 * `reason` is the engine's stable machine code and is what a caller branches
 * on; `message` is the engine's `message` sentence or, when the body was not the
 * engine's envelope, a sentence naming the HTTP status. `reason` is absent when
 * the engine named none.
 */
export class BillingRefusedError extends SawabonaError {
  /** HTTP status of the refusal. */
  readonly status: number;
  /** Stable machine code, for branching. */
  readonly reason?: string;

  constructor(message: string, opts: { status: number; reason?: string }) {
    super(message);
    this.name = "BillingRefusedError";
    this.status = opts.status;
    this.reason = opts.reason;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
