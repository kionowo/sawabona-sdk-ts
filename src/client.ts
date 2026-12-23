/**
 * Pure-TypeScript license client — API-compatible with the Python sawabona-sdk.
 *
 * Implements the same LicenseClientBuilder / LicenseClient surface over
 * `fetch` (`node-fetch` on Node < 18).
 */

import { hostname } from "node:os";
import { randomUUID } from "node:crypto";
import { sha256Hex, computeProof } from "./crypto.js";
import { TokenCache, DEFAULT_CACHE_DIR } from "./cache.js";
import { SawabonaError, LicenseInvalidError, UsageQuotaExhaustedError } from "./errors.js";
import { engineReason, engineSentence, parseBody } from "./envelope.js";
import { isProductionEnv } from "./environment.js";
import { NO_REDIRECT, checkServerUrl, getFetch, timeoutSignal } from "./http.js";
import {
  TrustedKeys,
  licenseKeyDigest,
  verifyEntitlement,
  type EntitlementClaims,
} from "./entitlement.js";
import type {
  ValidationResult,
  UsageTrackingResult,
  DroppedUsage,
  CachedToken,
} from "./types.js";

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_RETRY_ATTEMPTS = 3;
const DEFAULT_OFFLINE_GRACE_HOURS = 72;

/**
 * Decode the payload (claims) from a JWT.
 *
 * ⚠️ SECURITY — NOT cryptographically verified client-side.
 * This function ONLY base64url-decodes the JWT payload segment; it does NOT
 * verify the signature. The validation JWT is signed HS256 (symmetric) with a
 * server-side secret this client does not have and MUST NOT have, so
 * client-side signature verification is impossible. The integrity of these
 * claims rests entirely on TLS to the authoritative Sawabona server. Do not
 * treat a successfully-decoded payload as "verified".
 *
 * We still prefer these claims over the unsigned HTTP response body so a
 * body-only tamper cannot influence entitlement decisions without also forging
 * the TLS-transported token — but that is defence-in-depth, not cryptographic
 * verification.
 *
 * This JWT path is now only a FALLBACK: the client verifies the Ed25519
 * `signed_entitlement` against its trust anchors (the hosted engine's built-in
 * key, or a key pinned with `LicenseClientBuilder.trustedKey`) — see
 * `./entitlement.js` — both online and on cache load. The JWT decode here runs
 * only under the development opt-in
 * `allowUnsignedFallback`.
 *
 * Handles JWT base64url encoding: replaces ``-`` → ``+`` and ``_`` → ``/``
 * before decoding, and adds the necessary ``=`` padding.
 */
function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new SawabonaError(
      `Malformed JWT: expected 3 parts, got ${parts.length}`,
    );
  }
  // base64url → standard base64 + padding
  const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  try {
    return JSON.parse(Buffer.from(padded, "base64").toString("utf-8")) as Record<string, unknown>;
  } catch (exc) {
    throw new SawabonaError(`Failed to decode JWT payload: ${exc}`);
  }
}

/**
 * Check JWT `exp`/`nbf` claims as DEFENSE-IN-DEPTH ONLY.
 *
 * NOT a substitute for signature verification (see `decodeJwtPayload`): an
 * attacker who can forge the unverified payload can also forge `exp`. Its sole
 * purpose is to stop a *stale cached* entitlement (genuinely minted by the
 * server but now past `exp`) from being served as valid during the offline
 * grace window. Returns `true` when the token has no `exp`/`nbf` claims.
 */
function jwtIsTemporallyValid(claims: Record<string, unknown>, leewaySeconds = 60): boolean {
  const now = Date.now() / 1000;
  const exp = claims["exp"];
  if (typeof exp === "number" && now > exp + leewaySeconds) {
    return false;
  }
  const nbf = claims["nbf"];
  if (typeof nbf === "number" && now + leewaySeconds < nbf) {
    return false;
  }
  return true;
}

// The URL guard lives in `http.ts`, shared with the billing client; it is
// still importable from here, where it has always been.
export { checkServerUrl };

/**
 * The engines Sawabona hosts. A client whose server URL names one of these
 * hosts (exact match, case-insensitive, port ignored) trusts
 * {@link HOSTED_TRUST_ANCHORS} without the caller pinning anything.
 * Canonical source: `sawabona/docs/hosted-trust-anchors.json` in the engine
 * repository.
 */
export const HOSTED_ENGINE_HOSTS: readonly string[] = Object.freeze(["api.sawabona.dev"]);

/**
 * The Ed25519 keys the hosted engine signs entitlements with, `{kid:
 * public_key_b64}`. Canonical source: `sawabona/docs/hosted-trust-anchors.json`
 * in the engine repository, which a parity test checks every SDK against.
 * Compiled in on purpose: a licence's adversary is the machine's own user, who
 * can install a CA and intercept https, so a key fetched at run time anchors
 * nothing. Added to the caller's pinned keys for a hosted host only; a
 * self-hosted engine signs with its own key, which its caller pins.
 */
export const HOSTED_TRUST_ANCHORS: Readonly<Record<string, string>> = Object.freeze({
  "ed25519-catalog-1": "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=",
});

/** The embedded keys when `serverUrl` names a hosted engine, else none. */
function hostedTrustAnchors(serverUrl: string): Record<string, string> {
  let host: string;
  try {
    // The WHATWG parser lower-cases the host and keeps the port out of it.
    host = new URL(serverUrl).hostname.toLowerCase();
  } catch {
    return {};
  }
  return HOSTED_ENGINE_HOSTS.includes(host) ? { ...HOSTED_TRUST_ANCHORS } : {};
}

/** Refuse, in production, every development opt-in that was turned on. */
function refuseDevOptInsInProduction(
  production: boolean,
  optIns: Record<string, boolean>,
): void {
  if (!production) return;
  const named = Object.keys(optIns).filter((name) => optIns[name]);
  if (named.length > 0) {
    throw new SawabonaError(
      `${named.join(", ")} is a development-only option and is refused when ` +
        "SAWABONA_ENVIRONMENT is production, prod or staging (or the production " +
        "option is set).",
    );
  }
}

/** Delay helper wrapping setTimeout in a Promise. */
function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** License client for Sawabona. Every network and cache call is async. */
export class LicenseClient {
  /** Which signed limit an event type is measured against. The engine signs
   *  `entitlements.limits`; anything not named here has no signed limit. */
  private static readonly SIGNED_LIMIT_FOR_EVENT: Record<string, string> = {
    api_call: "api_calls_month",
    api_calls: "api_calls_month",
    device: "devices",
    devices: "devices",
  };

  private readonly serverUrl: string;
  private readonly licenseKey: string;
  /** Compared against the envelope's signed `license_key_digest`. */
  private readonly licenseKeyDigest: string;
  private readonly productSlug: string;
  private readonly offlineGraceHours: number;
  private readonly retryAttempts: number;
  private readonly timeoutMs: number;
  private readonly deviceHash: string;
  private readonly cache: TokenCache;
  private readonly trustedKeys: TrustedKeys;
  private readonly allowUnsignedFallback: boolean;
  /**
   * Whether an offline cached token may be served as authoritative: true when
   * there is a trust anchor to re-verify the cached signed entitlement on load.
   * A development client with no anchor (`allowUnsignedFallback`) never serves
   * the offline cache as authoritative.
   */
  private readonly offlineCacheAuthoritative: boolean;

  /**
   * Whether an UNSIGNED offline cache entry may be served — a development-only
   * convenience, off unless asked for by name and refused in production.
   *
   * It used to be implied: the cache counted as authoritative outside
   * production, so a plain `new LicenseClient(...)` with no trust anchor served
   * a cache entry whose only protection is a seal derived from this machine —
   * which whoever runs the machine can recompute. `allowUnsignedFallback` made
   * it worse, not better: it governs the ONLINE path, and it was also letting
   * a pinned-key client fall through to the same unsigned entry.
   */
  private readonly insecureOfflineCacheAllowed: boolean;

  private _token: string | null = null;
  private _features: string[] = [];
  /**
   * Set when this client refused its licence: a server denial, a cached
   * entitlement it would not serve, or `invalidateCache()`. While set, the
   * offline cache is not read at all — not by `validate()`, not by
   * `checkQuota()` — so a file that could not be removed, or one another
   * process wrote after the refusal, cannot bring the licence back. Only a
   * successful online validation clears it.
   */
  private _cacheRejected = false;

  /**
   * The token was dropped because an outage left nothing to serve. Usage
   * tracked in that state is buffered rather than sent without a token (which
   * the keyless endpoint answers with 401). Cleared by the next online success.
   */
  private _awaitingRevalidation = false;
  /**
   * Buffered events the engine refused for good during a replay. Already out
   * of the spool; {@link takeDroppedUsage} hands them to the caller.
   */
  private _droppedUsage: DroppedUsage[] = [];

  constructor(
    serverUrl: string,
    licenseKey: string,
    productSlug: string,
    options?: {
      cacheDir?: string;
      offlineGraceHours?: number;
      retryAttempts?: number;
      timeoutMs?: number;
      /** Pinned `{kid -> base64 Ed25519 public key}` trust anchors, added to
       *  the built-in key of the hosted engine ({@link HOSTED_TRUST_ANCHORS},
       *  for `api.sawabona.dev`; a key pinned under the same kid is kept).
       *  Required for any other host: a self-hosted engine's key, read once
       *  from its `GET /api/v1/catalog/public-key`. */
      trustedKeys?: Record<string, string>;
      /** Development only, refused in production: accept an online answer
       *  that carries no signed entitlement (TLS trust instead of a denial),
       *  and build a client with no trust anchor at all. Never serves an
       *  unsigned offline cache. */
      allowUnsignedFallback?: boolean;
      /** Development only, refused in production: serve an UNSIGNED offline
       *  cache entry. DISTINCT from `allowUnsignedFallback`, which governs the
       *  ONLINE path only and never authorises the cache. A cached token past
       *  its `exp`, or one that cannot be decoded, is still refused. */
      allowInsecureOfflineCache?: boolean;
      /** Treat this deployment as production, whatever the environment says.
       *  Production is this option OR `SAWABONA_ENVIRONMENT` naming
       *  `production`, `prod` or `staging` (see `isProductionEnv`); `false`
       *  does not override the variable. In production every development
       *  opt-in is refused at construction. */
      production?: boolean;
      /** Development only, refused in production: accept an `http://` server
       *  URL, to a loopback address only. Without it an `http://` URL is
       *  refused at construction — the licence key travels in the request
       *  body. */
      allowInsecureHttp?: boolean;
    },
  ) {
    // The explicit option adds to the environment; it never relaxes it.
    const production = options?.production === true || isProductionEnv();
    this.allowUnsignedFallback = options?.allowUnsignedFallback ?? false;
    const allowInsecureOfflineCache = options?.allowInsecureOfflineCache ?? false;
    // The development opt-ins weaken what the client accepts; none of them is
    // honoured in production, whatever URL it names.
    refuseDevOptInsInProduction(production, {
      allowUnsignedFallback: this.allowUnsignedFallback,
      allowInsecureOfflineCache,
      allowInsecureHttp: options?.allowInsecureHttp ?? false,
    });
    // Checked BEFORE the key is stored: it must not be assigned to a client
    // that would send it over a transport that does not protect it.
    this.serverUrl = checkServerUrl(serverUrl, {
      allowInsecureHttp: options?.allowInsecureHttp ?? false,
      production,
    });
    this.licenseKey = licenseKey;
    this.licenseKeyDigest = licenseKeyDigest(licenseKey);
    this.productSlug = productSlug;
    this.offlineGraceHours = options?.offlineGraceHours ?? DEFAULT_OFFLINE_GRACE_HOURS;
    this.retryAttempts = options?.retryAttempts ?? DEFAULT_RETRY_ATTEMPTS;
    this.timeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;

    // Trust anchors: the caller's pinned Ed25519 keys, plus the embedded
    // hosted-engine keys when the URL names a hosted engine. A key the caller
    // pinned under the same kid is kept.
    this.trustedKeys = TrustedKeys.fromPins(options?.trustedKeys);
    for (const [kid, publicKeyB64] of Object.entries(hostedTrustAnchors(this.serverUrl))) {
      if (this.trustedKeys.get(kid) === undefined) {
        this.trustedKeys.withKey(kid, publicKeyB64);
      }
    }

    // Strict by default, everywhere: a client with no trust anchor could never
    // verify an answer. Refuse to build it rather than run on TLS trust, unless
    // the caller opted into that for development.
    if (this.trustedKeys.isEmpty() && !this.allowUnsignedFallback) {
      throw new SawabonaError(
        `LicenseClient has no trust anchor for ${this.serverUrl}: the keys built ` +
          "into this SDK cover the hosted engine " +
          `(${[...HOSTED_ENGINE_HOSTS].sort().join(", ")}) only, and a self-hosted ` +
          "engine signs with its own key. Pin it with trustedKeys: { [kid]: " +
          "publicKeyB64 } (the builder's .trustedKey(kid, publicKeyB64)), from the " +
          "engine's GET /api/v1/catalog/public-key. For development only, " +
          "allowUnsignedFallback: true runs without one (refused in production).",
      );
    }

    // A cached entry is authoritative only when a trust anchor can re-verify
    // the signed entitlement it carries. Being outside production is NOT a
    // reason to trust a forgeable file.
    this.offlineCacheAuthoritative = !this.trustedKeys.isEmpty();
    // Production refused this opt-in above.
    this.insecureOfflineCacheAllowed = allowInsecureOfflineCache;

    this.deviceHash = sha256Hex(Buffer.from(`${productSlug}:${hostname()}`));

    const cacheDir = options?.cacheDir ?? DEFAULT_CACHE_DIR;
    this.cache = new TokenCache(cacheDir, this.deviceHash);
  }

  // ------------------------------------------------------------------
  // Validation
  // ------------------------------------------------------------------

  /**
   * Validate the license.
   *
   * Strategy: online-first, cache-fallback.
   * The server is authoritative — if it rejects the license, that
   * verdict is final regardless of cache state. The cache is ONLY
   * used as a grace-period fallback when the server is unreachable.
   *
   * Rejects with {@link LicenseInvalidError} on a server denial, and with
   * {@link SawabonaError} when the server is unreachable and no cached result
   * can be served. Either way `hasFeature()` answers `false` afterwards. A
   * refusal (server denial, or a cached entitlement the SDK will not serve)
   * also deletes the cache and stops this client reading it until a
   * validation online succeeds; a failed deletion is attached to the thrown
   * error as `cacheCleanupError`.
   */
  async validate(): Promise<ValidationResult> {
    return this._validateOnline();
  }

  /**
   * Verify a signed-entitlement envelope against the trust anchors.
   *
   * Policy:
   * - **No trust anchor** → `null`: only reachable with the development opt-in
   *   `allowUnsignedFallback` (construction refuses it otherwise), so the
   *   caller falls back to TLS-trust.
   * - **Anchor, envelope present** → verify; a bad signature / unknown kid /
   *   expired / device mismatch throws {@link LicenseInvalidError}.
   * - **Anchor, envelope absent** → throws by default: refusing to silently
   *   downgrade to unsigned is the point of a trust anchor. Only the
   *   development opt-in `allowUnsignedFallback` turns this back into `null`.
   *
   * Runs both online and on cache load.
   */
  private verifySigned(
    envelope: unknown,
    expected: {
      challengeNonce?: string;
      expectLicenseId?: string;
      requireKeyBinding?: boolean;
    } = {},
  ): EntitlementClaims | null {
    if (this.trustedKeys.isEmpty()) {
      return null; // no trust anchor → TLS-trust
    }
    if (envelope != null) {
      const claims = verifyEntitlement(envelope, this.trustedKeys, Date.now() / 1000);
      this.assertEntitlementIsOurs(claims, expected);
      return claims;
    }
    // A trust anchor but no signed entitlement — downgrade attempt or an engine
    // not signing. Fail closed unless the development opt-in is set.
    if (this.allowUnsignedFallback) {
      return null;
    }
    throw new LicenseInvalidError(
      "server returned no signed entitlement but this client has a trust anchor — " +
        "refusing to downgrade to unsigned (allowUnsignedFallback is a development-only opt-in)",
    );
  }

  /**
   * Refuse a validly-signed entitlement that is not THIS one.
   *
   * A signature says the engine issued the envelope — not that it issued it to
   * this licence, for this product, to this machine, in answer to the exchange
   * happening now. Only `device_hash` was compared, and only when present, so
   * an envelope signed without one worked on every machine at once and one
   * lifted from another licence's cache file was served here.
   *
   * A claim that is missing is a denial: skipping a comparison that cannot be
   * made accepts exactly the envelope an attacker can supply.
   */
  private assertEntitlementIsOurs(
    claims: EntitlementClaims,
    {
      challengeNonce,
      expectLicenseId,
      requireKeyBinding = false,
    }: { challengeNonce?: string; expectLicenseId?: string; requireKeyBinding?: boolean },
  ): void {
    for (const name of ["license_id", "tenant_id", "product_slug", "jti"] as const) {
      if (!claims[name]) {
        throw new LicenseInvalidError(
          `entitlement carries no ${name} — refusing an entitlement whose identity cannot be checked`,
        );
      }
    }
    if (claims.product_slug !== this.productSlug) {
      throw new LicenseInvalidError(
        `entitlement is for another product (${claims.product_slug}, not ${this.productSlug})`,
      );
    }
    if (!claims.device_hash) {
      throw new LicenseInvalidError("entitlement is not bound to a device");
    }
    if (claims.device_hash !== this.deviceHash) {
      throw new LicenseInvalidError("entitlement is bound to a different device");
    }
    if (challengeNonce != null) {
      // Anti-replay: the engine signs the challenge it consumed, so an
      // entitlement from an earlier exchange cannot answer this one.
      if (!claims.challenge_nonce) {
        throw new LicenseInvalidError("entitlement is not bound to a challenge");
      }
      if (claims.challenge_nonce !== challengeNonce) {
        throw new LicenseInvalidError("entitlement answers a different challenge");
      }
    }
    // Anti-transplant: the entitlement names the licence KEY it was issued for,
    // and the comparison is made every time the claim is there — online and
    // offline alike. Everything above compares the envelope against something
    // the holder can also copy; this compares it against the key THIS client is
    // configured with, which a transplanted envelope cannot name.
    if (claims.license_key_digest != null) {
      if (claims.license_key_digest !== this.licenseKeyDigest) {
        throw new LicenseInvalidError("entitlement was issued for another licence key");
      }
    } else if (requireKeyBinding) {
      // Refused OFFLINE, where the only other anchor is the cache document —
      // written locally, and transplantable whole. Online the engine answered
      // the key we just sent it, so an envelope from an engine that does not
      // sign the field yet is still tolerated there.
      throw new LicenseInvalidError(
        "cached entitlement carries no licence-key binding — refusing an offline " +
          "envelope that cannot be tied to the configured key",
      );
    }
    // Kept as defence in depth, never as the sole identity: this value comes out
    // of the cache document beside the envelope, and that document is local.
    if (expectLicenseId != null && claims.license_id !== expectLicenseId) {
      throw new LicenseInvalidError("cached entitlement belongs to another licence");
    }
  }

  private async _validateOnline(): Promise<ValidationResult> {
    let lastError: Error | null = null;
    for (let attempt = 1; attempt <= this.retryAttempts; attempt++) {
      try {
        return await this._validateOnlineImpl();
      } catch (exc) {
        // Authoritative server denial (HTTP 400/401/403). Never retry,
        // never fall back to cache — invalidate any cached token for
        // this license and surface the denial.
        if (exc instanceof LicenseInvalidError) {
          await this.revoke(exc);
          throw exc;
        }
        lastError = exc instanceof Error ? exc : new Error(String(exc));
        if (attempt < this.retryAttempts) {
          const backoff = Math.min(0.1 * Math.pow(2, attempt - 1), 30);
          await delay(backoff * 1000);
        }
      }
    }

    // All retries exhausted because the server was unreachable / timed
    // out / returned an unparseable response. Only in this case may we
    // fall back to a cached entitlement.
    // A cache this client already refused stays refused until the server
    // says otherwise: the fallback is not even read.
    // Usage is not read here: a validation needs only the token, and must not
    // fail because the usage files are unreadable.
    const cached = this._cacheRejected
      ? null
      : await this.cache
          .loadToken(this.licenseKey, this.offlineGraceHours, { usage: false })
          .catch(() => null);
    // Collects the cleanup failure of a cache refused below, so the refusal
    // thrown at the end can carry it.
    const refusal = new SawabonaError(
      `License validation failed after ${this.retryAttempts} attempts: ${lastError?.message}`,
    );
    if (cached != null) {
      let features = [...cached.features];
      let plan = cached.plan;
      let tier = cached.tier;
      let planName = cached.planName;
      let serve = false;

      if (cached.signedEntitlement != null && !this.trustedKeys.isEmpty()) {
        // Cryptographically RE-VERIFY the cached envelope on load. A forged
        // cache entry no longer carries a valid server signature — this is
        // what closes the forgeable-cache-seal gap. verifyEntitlement
        // also enforces nbf/exp, subsuming the JWT temporal check.
        try {
          const claims = this.verifySigned(cached.signedEntitlement, {
            expectLicenseId: cached.licenseId,
            requireKeyBinding: true,
          });
          if (claims != null) {
            features = [...(claims.features ?? [])];
            plan = claims.plan;
            tier = claims.tier;
            planName = claims.plan_name;
            serve = true;
          }
        } catch {
          // Verification failed → forged/expired cache. Refuse + invalidate.
          await this.revoke(refusal);
        }
      } else if (!this.insecureOfflineCacheAllowed) {
        // The entry carries no signed entitlement, so nothing here can be
        // verified: the seal is derived from this machine and whoever runs it
        // can recompute the file. Refuse and invalidate — whether or not a key
        // is pinned, and whatever `allowUnsignedFallback` says, because that
        // flag governs the ONLINE path and has never had any business
        // authorising the cache. The one way in is the explicit
        // development-only opt-in, which production refuses.
        await this.revoke(refusal);
      } else {
        // No signed entitlement / no pinned key: fall back to the JWT
        // temporal check (defence-in-depth, NOT a signature check). Reject an
        // EXPIRED cached token.
        let temporallyValid = true;
        try {
          temporallyValid = jwtIsTemporallyValid(decodeJwtPayload(cached.token));
        } catch {
          // A token we cannot read cannot be dated: refused, as in the Go,
          // C and C# SDKs.
          temporallyValid = false;
        }
        if (!temporallyValid) {
          await this.revoke(refusal);
        } else {
          serve = true;
        }
      }

      if (serve) {
        this._token = cached.token;
        this._features = features;
        // A token is held again: usage goes back to the server instead of
        // being buffered. `_cacheRejected` is not touched — only the server
        // lifts a refusal.
        this._awaitingRevalidation = false;
        return {
          status: "success",
          token: cached.token,
          features,
          source: "cache_fallback",
          plan,
          tier,
          planName,
        };
      }
    }

    // Neither the server nor a cache this client accepts said yes: no licence
    // now. Too old, missing, unreadable — none of those is a refusal, so the
    // files and the pending usage stay where they are for the next replay; but
    // a previous success must not keep answering `hasFeature()` with yes.
    this._token = null;
    this._features = [];
    this._awaitingRevalidation = true;
    throw refusal;
  }

  /**
   * The one way this client drops its licence.
   *
   * Memory is cleared FIRST, before any filesystem work is awaited: while the
   * files are being removed — or if removing them fails — `hasFeature()` must
   * already answer no. The cache is then marked refused, so whatever the
   * removal leaves behind is never served by this client. A removal failure is
   * attached to `refusal` rather than thrown in its place; with no refusal to
   * carry it (`invalidateCache()`), it is returned for the caller to throw.
   */
  private async revoke(refusal?: SawabonaError): Promise<Error | undefined> {
    this._token = null;
    this._features = [];
    this._cacheRejected = true;
    this._awaitingRevalidation = false;
    try {
      await this.cache.invalidate(this.licenseKey);
      return undefined;
    } catch (exc) {
      const failure = exc instanceof Error ? exc : new Error(String(exc));
      if (refusal != null) {
        refusal.cacheCleanupError = failure;
      }
      return failure;
    }
  }

  private async _validateOnlineImpl(): Promise<ValidationResult> {
    const fetchFn = await getFetch();
    const headers = { "Content-Type": "application/json" };

    // Step 1 — request challenge
    const challengeResp = await fetchFn(
      `${this.serverUrl}/api/v1/geometric-proof/challenge`,
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          license_key: this.licenseKey,
          product_slug: this.productSlug,
          device_hash: this.deviceHash,
        }),
        signal: timeoutSignal(this.timeoutMs),
        redirect: NO_REDIRECT,
      },
    );

    if (!challengeResp.ok) {
      const body = await challengeResp.text().catch(() => "");
      // A challenge-stage 400/401/403/404 is an AUTHORITATIVE license-invalid
      // verdict (unknown/revoked key, wrong product, device rejected): the
      // server is reachable and refusing to even ISSUE a challenge. Classify it
      // as LicenseInvalidError so `_validateOnline` invalidates any cached token
      // IMMEDIATELY and SKIPS both retries and the offline cache fallback — a
      // revoked key must not stay usable off a stale cached entitlement. Other
      // statuses (5xx, 429, …) and transport errors keep the retry + fallback
      // behavior. Mirrors the validate stage's 400/401/403 classification.
      if ([400, 401, 403, 404].includes(challengeResp.status)) {
        // The body read above. A Response body can be read once: reading it
        // again here returned "", so the refusal lost the engine's sentence
        // and its reason code at the one stage that most needs them.
        throw refusal(
          `Challenge request denied: HTTP ${challengeResp.status}`,
          challengeResp.status,
          body,
        );
      }
      throw new SawabonaError(`Challenge request failed: ${challengeResp.status}`);
    }

    let challenge: {
      challenge_id: string;
      seed: string | number;
      ops: object[];
      proof_version?: number;
      // No target_set. The challenge does not carry it: the figure family is
      // derived from the bootstrap secret on both sides, so nothing on the wire
      // names it.
      require_gpv?: boolean;
    };
    try {
      challenge = (await challengeResp.json()) as typeof challenge;
    } catch {
      throw new SawabonaError("Challenge response is not valid JSON");
    }

    if (!challenge.challenge_id || challenge.seed == null || !challenge.ops) {
      throw new SawabonaError("Challenge response missing required fields");
    }

    // Parse seed in a 64-bit-safe way: prefer string-based conversion,
    // guard numeric seeds against precision loss above Number.MAX_SAFE_INTEGER.
    let seedBigInt: bigint;
    if (typeof challenge.seed === "string") {
      seedBigInt = BigInt(challenge.seed);
    } else {
      if (!Number.isSafeInteger(challenge.seed)) {
        throw new SawabonaError(
          `Challenge seed ${challenge.seed} exceeds safe integer range; server should send seed as a string`,
        );
      }
      seedBigInt = BigInt(challenge.seed);
    }

    // Step 2 — compute proof (canonical protocol: descriptor-bound key +
    // seeded GPV when the challenge requires it). Defaults keep older/missing
    // challenge fields working.
    const proofData = computeProof(
      this.licenseKey,
      this.deviceHash,
      challenge.challenge_id,
      seedBigInt,
      challenge.ops,
      challenge.proof_version ?? 1,
      challenge.require_gpv ?? false,
    );

    // Step 3 — submit proof
    const validateResp = await fetchFn(
      `${this.serverUrl}/api/v1/licenses/validate`,
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          license_key: this.licenseKey,
          product_slug: this.productSlug,
          client_id: this.deviceHash,
          // The server binds the challenge to the device hash sent at
          // challenge time and rejects a validate that does not carry the
          // matching fingerprint (anti-replay across devices).
          device_fingerprint: this.deviceHash,
          proof: proofData,
        }),
        signal: timeoutSignal(this.timeoutMs),
        redirect: NO_REDIRECT,
      },
    );

    if (!validateResp.ok) {
      const body = await validateResp.text();
      // 404 included: an unknown licence answers 404 on validate — the engine's own e2e suite asserts it. Classifying it as retryable meant the SDK retried, gave up, and then SERVED THE CACHE: a licence deleted at the engine kept working for the whole offline grace period. The challenge stage already listed 404; only validate did not.
      if ([400, 401, 403, 404].includes(validateResp.status)) {
        throw refusal(`License validation failed: ${body}`, validateResp.status, body);
      }
      throw new SawabonaError(`Server returned status ${validateResp.status}: ${body}`);
    }

    let data: Record<string, unknown>;
    try {
      data = (await validateResp.json()) as Record<string, unknown>;
    } catch {
      throw new SawabonaError("Validation response is not valid JSON");
    }

    const token = data.token as string;
    if (!token) {
      throw new SawabonaError("Validation response missing required field: token");
    }

    // --- Authoritative claims: prefer the Ed25519-signed entitlement ---
    // The signed entitlement is the only artifact this client can
    // cryptographically verify (against a built-in or pinned public key); it
    // supersedes the HS256 JWT (unverifiable client-side) and the unsigned
    // body. Fall back to JWT-decoded claims only under the development opt-in
    // `allowUnsignedFallback`.
    const envelope = data.signed_entitlement;
    const signedClaims = this.verifySigned(envelope, {
      challengeNonce: challenge.challenge_id,
    });

    let features: string[];
    let plan: string | undefined;
    let tier: string | undefined;
    let planName: string | undefined;
    if (signedClaims != null) {
      features = [...(signedClaims.features ?? [])];
      plan = signedClaims.plan;
      tier = signedClaims.tier;
      planName = signedClaims.plan_name;
    } else {
      // Security: features/plan come from the signed JWT, not the unsigned
      // response body which could be tampered with in transit.
      let claims: Record<string, unknown>;
      try {
        claims = decodeJwtPayload(token);
      } catch (exc) {
        throw new SawabonaError(`Failed to decode JWT payload: ${exc}`);
      }
      features = (claims["features"] as string[] | undefined) ?? [];
      plan = claims["plan"] as string | undefined;
      tier = claims["tier"] as string | undefined;
      planName = claims["plan_name"] as string | undefined;
    }

    this._token = token;
    this._features = [...features];
    // The server has just answered yes: a cache refused earlier is usable again.
    this._cacheRejected = false;
    this._awaitingRevalidation = false;

    // Persist to cache, INCLUDING the signed envelope so it can be
    // re-verified on offline cache load.
    const cachedToken: CachedToken = {
      token,
      features,
      expiresAt: (data.expires_at as string) ?? "",
      permit: data.permit as string | undefined,
      quota: data.quota as number | undefined,
      plan,
      tier,
      planName,
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
      signedEntitlement: envelope as CachedToken["signedEntitlement"],
      licenseId: signedClaims?.license_id,
    };
    await this.cache.saveToken(this.licenseKey, cachedToken);

    return {
      status: "success",
      token,
      features,
      source: "online",
      deviceCount: data.device_count as number | undefined,
      deviceLimit: data.device_limit as number | undefined,
      plan,
      tier,
      planName,
    };
  }

  // ------------------------------------------------------------------
  // Feature gating
  // ------------------------------------------------------------------

  /**
   * Check whether the validated license includes a specific feature.
   *
   * `false` before any validation, after a refusal, and after a validation
   * that found neither the server nor a usable cache.
   */
  hasFeature(feature: string): boolean {
    return this._features.includes(feature);
  }

  /** Get a copy of all features from the last validation. */
  getFeatures(): string[] {
    return [...this._features];
  }

  // ------------------------------------------------------------------
  // Usage tracking
  // ------------------------------------------------------------------

  /**
   * Replay usage buffered while offline.
   *
   * Claim, send, acknowledge — never take-and-clear. A bucket's files are
   * removed only once the server has taken it; until then they sit in the
   * in-flight directory ON DISK, so a crash mid-replay loses nothing and the
   * re-send dedupes on the key it already carried. Best-effort: a transport
   * failure, a throttle (`429` with no `reason`) or any other refusal releases
   * the bucket under its own key for the next attempt.
   *
   * The one exception is `429` with `reason: "quota_exhausted"`: the period's
   * allowance cannot hold the event, so it can never be counted where it
   * belongs. The bucket is retired — removed from the spool and recorded for
   * {@link takeDroppedUsage} — instead of being replayed forever, filling the
   * buffer and, after the reset, being charged to a period it was never part of.
   */
  private async replayOfflineUsage(
    fetchFn: typeof globalThis.fetch,
    reqHeaders: Record<string, string>,
  ): Promise<void> {
    const deltas = await this.cache.claimUsageDeltas(this.licenseKey);
    for (const [evt, buckets] of Object.entries(deltas)) {
      // Each event type may hold MULTIPLE independent buckets (distinct
      // idempotency keys). Replay each one on its OWN key so a
      // committed-but-response-lost bucket dedupes independently and its units
      // are never merged into a different key's bucket.
      for (const bucket of buckets) {
        let ok = false;
        try {
          const resp = await fetchFn(
            // Keyless: the licence is derived from the Bearer JWT in
            // reqHeaders — no plaintext key in the URL.
            `${this.serverUrl}/api/v1/licenses/usage`,
            {
              method: "POST",
              headers: reqHeaders,
              // Send the bucket's STABLE idempotency key: if a prior attempt
              // committed server-side but its response was lost, this replay
              // dedupes (UNIQUE(license_id, idempotency_key)) instead of
              // double-billing.
              body: JSON.stringify({
                units: bucket.units,
                event_type: evt,
                idempotency_key: bucket.idempotencyKey,
              }),
              signal: timeoutSignal(this.timeoutMs),
              redirect: NO_REDIRECT,
            },
          );
          ok = resp.ok;
          if (!ok) {
            const quota = await quotaRefusal(resp);
            if (quota) {
              await this.cache.acknowledgeDelta(this.licenseKey, evt, bucket.idempotencyKey);
              this._droppedUsage.push({
                eventType: evt,
                units: bucket.units,
                idempotencyKey: bucket.idempotencyKey,
                reason: quota.reason,
                resetsAt: quota.resetsAt,
              });
              continue;
            }
          }
        } catch {
          ok = false;
        }
        if (!ok) {
          // Released back to the buffer under the SAME key, so the retry
          // dedupes. It lands in (or creates) the bucket carrying that key,
          // NEVER merging into another key's bucket that may have appeared
          // while this replay was in flight.
          await this.cache.releaseDelta(
            this.licenseKey,
            evt,
            bucket.units,
            bucket.idempotencyKey,
          );
          continue;
        }
        // Acknowledged, and only now removed. Everything between the claim and
        // this line is recoverable: the bucket is on disk, in flight, under the
        // key the server deduped on.
        await this.cache.acknowledgeDelta(this.licenseKey, evt, bucket.idempotencyKey);
      }
    }
  }

  /**
   * Return, and forget, the buffered usage events the engine refused for good
   * (`reason: "quota_exhausted"`) during a replay. They are already out of the
   * offline buffer and will never be sent again. Each is returned once.
   */
  takeDroppedUsage(): DroppedUsage[] {
    const dropped = this._droppedUsage;
    this._droppedUsage = [];
    return dropped;
  }

  /**
   * Track a usage event. Falls back to offline caching on transport failure.
   *
   * On a successful server contact, any usage buffered while offline is first
   * replayed to the server then cleared (replay-and-clear) so the server
   * does not permanently undercount and the local buffer stays bounded.
   *
   * After a validation that found neither the server nor a usable cache, the
   * event is stored locally without being sent, and goes out with the first
   * call after a validation succeeds. Throws {@link SawabonaError} when the
   * event can be neither sent nor stored; a `NaN` or `Infinity` quantity is
   * never stored.
   */
  async trackUsage(
    eventType: string,
    quantity: number = 1,
    metadata?: Record<string, string>,
  ): Promise<UsageTrackingResult> {
    // One stable idempotency key for THIS live event, minted BEFORE the POST
    // (and before the try, so the offline fallback in `catch` can re-send it
    // verbatim): if the server commits but the response is lost, the buffered
    // retry dedupes rather than billing twice.
    const liveIdempotencyKey = randomUUID();
    // Token dropped after a validation that found neither the server nor a
    // usable cache: the keyless endpoint would answer 401 and the event would
    // be lost. Keep it locally; the replay after the next successful
    // validation sends it.
    if (this._awaitingRevalidation) {
      return this.bufferUsage(eventType, quantity, liveIdempotencyKey);
    }
    try {
      const fetchFn = await getFetch();
      const reqHeaders: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (this._token) {
        reqHeaders["Authorization"] = `Bearer ${this._token}`;
      }

      // Replay-and-clear buffered offline usage before the live event.
      await this.replayOfflineUsage(fetchFn, reqHeaders);

      // Keyless usage endpoint: the licence is derived from the Bearer JWT
      // (validate-issued token) — the plaintext key never goes in the URL.
      // `metadata` is kept for signature compatibility but is not part
      // of the keyless contract, so it is not sent.
      const resp = await fetchFn(
        `${this.serverUrl}/api/v1/licenses/usage`,
        {
          method: "POST",
          headers: reqHeaders,
          body: JSON.stringify({
            units: quantity,
            event_type: eventType,
            idempotency_key: liveIdempotencyKey,
          }),
          signal: timeoutSignal(this.timeoutMs),
          redirect: NO_REDIRECT,
        },
      );

      if (resp.ok) {
        const data = (await resp.json()) as Record<string, unknown>;
        return {
          status: (data.status as string) ?? "ok",
          message: (data.message as string) ?? "",
          currentUsage: data.current_usage as number | undefined,
          usageLimit: data.usage_limit as number | undefined,
        };
      }

      const quota = await quotaRefusal(resp);
      if (quota) {
        // Nothing was counted, and the event is NOT buffered: it can never be
        // counted in this period.
        throw new UsageQuotaExhaustedError(
          `Usage quota exhausted; the allowance resets at ${quota.resetsAt ?? "an unknown time"}`,
          quota,
        );
      }
      if (resp.status === 401 || resp.status === 403) {
        throw new SawabonaError(
          `Usage tracking authorization failed: ${resp.status}`,
        );
      }
      throw new SawabonaError(`Usage tracking failed: ${resp.status}`);
    } catch (exc) {
      // Only fall back to offline for transport-level failures
      if (exc instanceof SawabonaError) {
        throw exc;
      }
      // Offline fallback — DNS, timeout, connection reset. Buffer under the
      // SAME key this call already put on the wire so that, if the request did
      // reach the server and only the response was lost, the eventual replay
      // dedupes instead of double-billing.
      return this.bufferUsage(eventType, quantity, liveIdempotencyKey);
    }
  }

  private async bufferUsage(
    eventType: string,
    quantity: number,
    idempotencyKey: string,
  ): Promise<UsageTrackingResult> {
    const recorded = await this.cache.updateUsageDelta(
      this.licenseKey,
      eventType,
      quantity,
      idempotencyKey,
    );
    if (!recorded) {
      // "Tracked locally" was returned whatever happened, including when
      // nothing had been written. The caller then dropped an event it
      // believed was safe.
      throw new SawabonaError(
        "Usage could not be tracked: the server is unreachable AND the event " +
          "could not be recorded locally, so it is lost unless you retry it.",
      );
    }
    return {
      status: "offline",
      message: "Usage tracked locally",
    };
  }

  // ------------------------------------------------------------------
  // Quota
  // ------------------------------------------------------------------

  /**
   * Optimistic local pre-check: can `quantity` more units of `eventType` fit
   * under the signed limit, as far as this client knows?
   *
   * **This is not the engine's answer.** It compares the signed monthly limit
   * with the usage this client has buffered offline and not yet sent. It does
   * not know what the engine has already counted this period — usage sent and
   * acknowledged earlier, usage from other devices — nor that the month rolled
   * over. So it can answer `true` to an event the engine will refuse. The
   * engine's `429 quota_exhausted` on `trackUsage` is the decision; use this to
   * skip work that is certainly over the limit, never to prove there is room.
   *
   * **The allowance comes from the signed entitlement, never from the cache
   * file's own `quota`.** That file is sealed with a key derived from this
   * machine, which a local attacker can recompute — so the number that used to
   * decide this was one the person being limited could edit. The envelope is
   * re-verified here exactly as an offline validation re-verifies it, and the
   * limit is read from its `entitlements.limits`.
   *
   * Must be awaited: the returned promise is always truthy.
   *
   * `false` after a refusal, until a validation online succeeds.
   *
   * Fails closed when nothing signed says what this licence may do: no entry,
   * no verifiable envelope, or an event type the signed limits do not name —
   * and when the unacknowledged usage cannot be read in full, because a short
   * count lets through exactly what the quota exists to stop.
   */
  async checkQuota(eventType: string, quantity: number = 1): Promise<boolean> {
    if (this._cacheRejected) {
      return false; // refused by this client; only an online validation lifts it
    }
    let cached: CachedToken | null;
    try {
      cached = await this.cache.loadToken(this.licenseKey, this.offlineGraceHours);
    } catch {
      return false; // pending usage could not be read in full: a short count fails open
    }
    if (cached == null) {
      return false;
    }
    let claims: EntitlementClaims | null;
    try {
      claims = this.verifySigned(cached.signedEntitlement, {
        expectLicenseId: cached.licenseId,
        // A cache read, so the licence-key binding is required here for the
        // same reason it is on the offline validation path.
        requireKeyBinding: true,
      });
    } catch {
      return false;
    }
    if (claims == null) {
      return false; // no trust anchor, or no envelope: nothing signed to read
    }
    const limitName = LicenseClient.SIGNED_LIMIT_FOR_EVENT[eventType];
    const limits = (claims.entitlements as { limits?: Record<string, unknown> } | undefined)?.limits;
    if (limitName == null || limits == null || !(limitName in limits)) {
      return false;
    }
    const limit = limits[limitName];
    if (limit === null) {
      return true; // signed as unlimited
    }
    if (typeof limit !== "number") {
      return false;
    }
    // Sum every buffered bucket of every event type that shares this signed
    // limit (one event type may hold multiple {units, key} buckets).
    // `api_call` and `api_calls` are one allowance: usage buffered under either
    // spelling counts against it. Each bucket keeps its spelling and its key;
    // only the sum reads across them, and the replay is untouched.
    let current = 0;
    for (const [alias, shared] of Object.entries(LicenseClient.SIGNED_LIMIT_FOR_EVENT)) {
      if (shared !== limitName) continue;
      for (const b of cached.usageDeltas?.[alias] ?? []) current += b.units;
    }
    return current + quantity <= limit;
  }

  // ------------------------------------------------------------------
  // Cache management
  // ------------------------------------------------------------------

  /**
   * Invalidate (delete) the cached token and clear in-memory state.
   *
   * The in-memory licence is gone before this awaits anything, and the cache
   * stays unusable to this client until an online validation succeeds. Rejects
   * when the files could not be removed — the licence is dropped either way.
   */
  async invalidateCache(): Promise<void> {
    const failure = await this.revoke();
    if (failure != null) {
      throw failure;
    }
  }
}

/**
 * Builder for `LicenseClient`.
 *
 * API-compatible with the Python `LicenseClientBuilder` so that
 * existing consumer code patterns work unchanged:
 *
 * ```ts
 * const client = new LicenseClientBuilder(url, key, slug)
 *   .cacheDir("/tmp/cache")
 *   .offlineGraceHours(24)
 *   .build();
 * ```
 */
export class LicenseClientBuilder {
  private readonly _serverUrl: string;
  private readonly _licenseKey: string;
  private readonly _productSlug: string;
  private _cacheDir: string = DEFAULT_CACHE_DIR;
  private _offlineGraceHours: number = DEFAULT_OFFLINE_GRACE_HOURS;
  private _retryAttempts: number = DEFAULT_RETRY_ATTEMPTS;
  private _timeoutMs: number = DEFAULT_TIMEOUT_MS;
  private readonly _pinnedKeys: Record<string, string> = {};
  private _allowUnsignedFallback: boolean = false;
  private _allowInsecureOfflineCache: boolean = false;
  private _allowInsecureHttp: boolean = false;
  private _production: boolean | undefined = undefined;

  constructor(serverUrl: string, licenseKey: string, productSlug: string) {
    this._serverUrl = serverUrl;
    this._licenseKey = licenseKey;
    this._productSlug = productSlug;
  }

  cacheDir(cacheDir: string): this {
    this._cacheDir = cacheDir;
    return this;
  }

  offlineGraceHours(hours: number): this {
    this._offlineGraceHours = hours;
    return this;
  }

  retryAttempts(attempts: number): this {
    this._retryAttempts = attempts;
    return this;
  }

  timeoutMs(ms: number): this {
    this._timeoutMs = ms;
    return this;
  }

  /**
   * Pin a publisher Ed25519 **public** key (base64, 32 bytes) under a `kid`
   * so the client can verify the signed entitlement. Call once per trusted
   * key (current + next, for rotation). The hosted engine's keys are built in
   * ({@link HOSTED_TRUST_ANCHORS}); a self-hosted engine's key must be pinned,
   * or `build()` throws.
   */
  trustedKey(kid: string, publicKeyB64: string): this {
    this._pinnedKeys[kid] = publicKeyB64;
    return this;
  }

  /**
   * Development only: accept an online answer that carries **no** signed
   * entitlement (TLS trust instead of a denial), and build a client with no
   * trust anchor at all. **Default off**, and refused by `build()` in
   * production. Never serves an unsigned offline cache.
   */
  allowUnsignedFallback(allow = true): this {
    this._allowUnsignedFallback = allow;
    return this;
  }

  /**
   * Development only: serve an UNSIGNED offline cache entry.
   *
   * **Default off, and refused by `build()` in production.** Distinct from
   * {@link allowUnsignedFallback}, which governs the ONLINE path and never
   * authorises the cache. An unsigned entry is sealed with a key derived from
   * the machine it sits on, so whoever runs that machine can write one; pin an
   * Ed25519 key instead and the cached entitlement is re-verified on load.
   *
   * Even with this on, a cached token past its `exp`, or one that cannot be
   * decoded to read its `exp`, is refused.
   */
  allowInsecureOfflineCache(allow = true): this {
    this._allowInsecureOfflineCache = allow;
    return this;
  }

  /**
   * Development only: accept an `http://` server URL.
   *
   * Loopback addresses only, and refused by `build()` in production. Without
   * it an `http://` URL is refused by `build()`
   * — the licence key travels in the request body, where only TLS protects it.
   */
  allowInsecureHttp(allow = true): this {
    this._allowInsecureHttp = allow;
    return this;
  }

  /**
   * Treat this deployment as production (default: `SAWABONA_ENVIRONMENT`
   * naming `production`, `prod` or `staging`). It can only add strictness:
   * `production(false)` does not override the variable. In production,
   * `build()` refuses every development opt-in.
   */
  production(flag = true): this {
    this._production = flag;
    return this;
  }

  build(): LicenseClient {
    return new LicenseClient(this._serverUrl, this._licenseKey, this._productSlug, {
      cacheDir: this._cacheDir,
      offlineGraceHours: this._offlineGraceHours,
      retryAttempts: this._retryAttempts,
      timeoutMs: this._timeoutMs,
      trustedKeys: this._pinnedKeys,
      allowUnsignedFallback: this._allowUnsignedFallback,
      allowInsecureOfflineCache: this._allowInsecureOfflineCache,
      allowInsecureHttp: this._allowInsecureHttp,
      production: this._production,
    });
  }
}

/**
 * A refusal carrying the engine's own envelope.
 *
 * Read with the shared envelope rule (`envelope.ts`): `detail` is `message`,
 * else the legacy `error` sentence; `reason` is the stable machine code a
 * caller branches on, and `error` (a generic code such as `"bad_request"` on
 * the current envelope) is never taken for either. Collapsing them
 * into one string is how "Activation limit reached (3/3). Deactivate a device
 * first." reached a customer as "Invalid license key". A body that is not the
 * envelope yields the message alone: absent is honest, and a fabricated code
 * would be branched on.
 */
function refusal(message: string, status: number, body: string): LicenseInvalidError {
  // A non-JSON body is not fatal; the status alone still says which refusal.
  const parsed = parseBody(body);
  return new LicenseInvalidError(message, {
    statusCode: status,
    detail: engineSentence(parsed),
    reason: engineReason(parsed),
  });
}

/**
 * The engine's quota refusal, read off a usage response: `429` carrying
 * `reason: "quota_exhausted"`. `undefined` for anything else — notably a `429`
 * without a reason, which is the request throttle and is retried.
 */
async function quotaRefusal(
  resp: Response,
): Promise<{ reason: string; resetsAt?: string } | undefined> {
  if (resp.status !== 429) return undefined;
  let body: unknown;
  try {
    body = await resp.json();
  } catch {
    return undefined;
  }
  if (typeof body !== "object" || body === null) return undefined;
  const rec = body as Record<string, unknown>;
  if (rec.reason !== "quota_exhausted") return undefined;
  return {
    reason: "quota_exhausted",
    resetsAt: typeof rec.resets_at === "string" ? rec.resets_at : undefined,
  };
}
