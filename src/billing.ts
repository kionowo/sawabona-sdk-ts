/**
 * Billing management for an ISV's own backend. Server-side only.
 *
 * Everything else in this package is a licence client: it ships inside the
 * ISV's application, on machines the ISV does not control, and holds nothing
 * more than a licence key. This module is the opposite. It drives a customer's
 * subscription — show it, change the plan, cancel at period end, resume, open
 * the payment provider's portal — with an **engine API key**, and an API key
 * can act on every customer of the account. It must stay on the ISV's server:
 * never in a browser bundle, a desktop build or a mobile app. The customer's
 * portal calls the ISV's backend; the backend calls this.
 *
 * That is why it is exported from `sawabona-sdk/server` and not from the
 * package root, and why the client refuses to construct where a browser is.
 *
 * `provider` is required on every call and has no default. An account can sell
 * through more than one payment provider, and a default would quietly act on
 * the wrong subscription the day a second one is added.
 *
 * Dates are returned as the engine sent them (RFC 3339 strings), as everywhere
 * else in this SDK.
 */

import { engineReason, engineSentence, parseBody } from "./envelope.js";
import { BillingRefusedError, SawabonaError } from "./errors.js";
import { isProductionEnv } from "./environment.js";
import {
  NO_REDIRECT,
  checkServerUrl,
  getFetch,
  isLoopbackHost,
  timeoutSignal,
} from "./http.js";

const DEFAULT_TIMEOUT_MS = 10_000;

// ---------------------------------------------------------------------------
// Response models
// ---------------------------------------------------------------------------

/**
 * What a payment provider can do, so a portal offers only what works.
 *
 * A button the provider cannot honour is a support ticket: read
 * `cancelsAtPeriodEnd` before showing "Cancel", and `billingPortal` before
 * showing "Manage payment method".
 */
export interface PaymentCapabilities {
  hostedCheckout: boolean;
  oneOffCheckout: boolean;
  billingPortal: boolean;
  statesPeriodEnd: boolean;
  mobileMoney: boolean;
  ownsPrices: boolean;
  emailsReceipt: boolean;
  /** What a price id looks like at this provider, for a settings form. */
  priceIdExample: string;
  changesPlanInPlace: boolean;
  metersUsage: boolean;
  billsPlanChangeNow: boolean;
  cancelsAtPeriodEnd: boolean;
  resumesCancellation: boolean;
}

/**
 * The statuses the engine reports today. Open-ended on purpose: a status the
 * engine adds later reaches the caller as a string instead of failing the call.
 * `canceling` means set to stop renewing and still paid for.
 */
export type SubscriptionStatus =
  | "active"
  | "trialing"
  | "past_due"
  | "paused"
  | "incomplete"
  | "unpaid"
  | "canceling"
  | "canceled"
  | (string & {});

/**
 * A tenant's subscription at one provider, and what may be done to it.
 *
 * The `can*` flags are the engine's answer for THIS subscription at THIS
 * provider; a portal shows a button when its flag is true, rather than deriving
 * it from `status`.
 */
export interface Subscription {
  provider: string;
  planSlug: string | null;
  planName: string | null;
  status: SubscriptionStatus;
  renews: boolean;
  /** RFC 3339, or `null` when the provider states no period end. */
  currentPeriodEnd: string | null;
  canCancel: boolean;
  canResume: boolean;
  canChangePlan: boolean;
  /** Whether a plan change is charged now (prorated) rather than at renewal. */
  planChangeBilledNow: boolean;
  billingPortal: boolean;
}

/**
 * The subscription after a cancel or a resume. A cancel answers
 * `status: "canceling"` and `renews: false`: renewals stop, and access is kept
 * until `currentPeriodEnd`. A resume answers `status: "active"`, `renews: true`.
 */
export interface RenewalChange {
  status: SubscriptionStatus;
  renews: boolean;
  currentPeriodEnd: string | null;
}

/**
 * The outcome of a plan change. A portal says which `effective` it was: a
 * customer who downgraded and still sees the old plan needs to be told it
 * changes at renewal.
 */
export interface PlanChange {
  fromPlan: string | null;
  toPlan: string;
  effective: "immediately" | "at_renewal" | (string & {});
  /** RFC 3339. */
  effectiveAt: string | null;
}

export type BillingInterval = "monthly" | "annual";

const BILLING_INTERVALS: readonly string[] = ["monthly", "annual"];

export interface BillingClientOptions {
  /** Per-request timeout (default 10 000 ms). */
  timeoutMs?: number;
  /**
   * Treat this deployment as production, as the licence client's option of the
   * same name does: plain `http://` is then refused even to a loopback address.
   * It can only add strictness — `false` does not override
   * `SAWABONA_ENVIRONMENT` saying production (`production`, `prod` or
   * `staging`; the only variable read, see `isProductionEnv`).
   */
  production?: boolean;
}

// ---------------------------------------------------------------------------
// Reading the engine's answers
//
// A field of the wrong type is the SDK's own error, never a `TypeError` three
// calls later. Unknown fields are ignored: the engine adds fields, and an
// older SDK must keep reading the ones it knows.
// ---------------------------------------------------------------------------

type Doc = Record<string, unknown>;

function bool(doc: Doc, field: string, where: string): boolean {
  const v = doc[field];
  if (typeof v === "boolean") return v;
  throw new SawabonaError(`${where} missing required field: a boolean ${field}`);
}

function str(doc: Doc, field: string, where: string): string {
  const v = doc[field];
  if (typeof v === "string") return v;
  throw new SawabonaError(`${where} missing required field: a string ${field}`);
}

function optStr(doc: Doc, field: string, where: string): string | null {
  const v = doc[field];
  if (v === undefined || v === null) return null;
  if (typeof v === "string") return v;
  throw new SawabonaError(`${where} ${field} is not a string: ${typeof v}`);
}

function required(value: unknown, name: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new SawabonaError(`${name} is required`);
  }
  return value;
}

/**
 * The engine's refusal envelope, or the status alone.
 *
 * Read with the shared envelope rule (`envelope.ts`): the sentence is
 * `message`, else the legacy `error` sentence, and the code is `reason` only.
 * On the engine's current envelope `error` is a generic code such as
 * `"bad_request"`, which is neither shown nor branched on.
 *
 * A body that is not an envelope — a proxy's HTML page, an empty 502 — still
 * yields a refusal that names the status, and no `reason`: a code the engine
 * did not send would be branched on.
 */
async function refusal(resp: Response): Promise<BillingRefusedError> {
  let parsed: unknown;
  try {
    parsed = parseBody(await resp.text());
  } catch {
    // The body could not be read; the status alone is the answer.
  }
  return new BillingRefusedError(
    engineSentence(parsed) ?? `The engine refused the billing call (HTTP ${resp.status})`,
    { status: resp.status, reason: engineReason(parsed) },
  );
}

/**
 * Whether this code is running where a browser is. The API key would then be
 * readable by anyone who opens the developer tools, so the client refuses to
 * exist there at all.
 */
function inBrowser(): boolean {
  return typeof window !== "undefined" && typeof document !== "undefined";
}

/**
 * https, or plain http to this machine only.
 *
 * The API key travels in the `Authorization` header of every call, so the
 * transport is the only thing keeping it secret. Loopback is accepted over http
 * for a local engine during development, and refused in production — the same
 * rule the licence client applies, through the same check.
 */
function checkBaseUrl(baseUrl: string, production: boolean): string {
  if (typeof baseUrl === "string") {
    let parsed: URL | undefined;
    try {
      parsed = new URL(baseUrl.trim());
    } catch {
      parsed = undefined; // checkServerUrl says why
    }
    // Said here, in this client's terms: the shared check would talk about an
    // `allowInsecureHttp` option this client does not have.
    if (parsed && parsed.protocol === "http:") {
      if (!isLoopbackHost(parsed.hostname)) {
        throw new SawabonaError(
          `baseUrl must use https, got ${baseUrl}. The engine API key travels in the ` +
            "Authorization header, so plain HTTP hands it to anyone on the path. Plain " +
            "http is accepted for a loopback address only.",
        );
      }
      if (production) {
        throw new SawabonaError(
          "baseUrl must use https when SAWABONA_ENVIRONMENT is production, prod or staging, got " +
            `${baseUrl}. Plain http to a loopback address is a development-only allowance.`,
        );
      }
    }
  }
  return checkServerUrl(baseUrl, { allowInsecureHttp: true, production });
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/**
 * Server-side client for the engine's billing endpoints.
 *
 * `apiKey` is an engine API key. It can manage the subscription of every tenant
 * on the account, so it belongs on the ISV's server only — never in an
 * application shipped to end users, and never in a browser.
 *
 * Every method rejects with {@link BillingRefusedError} when the engine answers
 * no, and with `SawabonaError` when no answer arrived or the answer could not
 * be read. `billingPortalUrl` resolves to `null` when there is no subscription
 * to manage. Redirects are not followed: a response must not choose where the
 * API key goes next.
 */
export class BillingClient {
  private readonly baseUrl: string;
  /** A true private field, so `console.log(client)` and `JSON.stringify` never
   *  print it: a logged client must not leak the key. */
  readonly #apiKey: string;
  private readonly timeoutMs: number;

  constructor(baseUrl: string, apiKey: string, options: BillingClientOptions = {}) {
    // First, before anything is stored: in a browser the key is already
    // exposed by being in the bundle, and the one useful thing left to do is
    // to fail loudly enough that it never ships that way.
    if (inBrowser()) {
      throw new SawabonaError(
        "BillingClient must not run in a browser. It authenticates with an engine " +
          "API key, which can manage every customer's subscription, and anything a " +
          "browser loads is readable by its user. Keep the key on your server and " +
          "have your front end call your own backend instead.",
      );
    }
    // Checked BEFORE the key is stored, as the licence client does.
    this.baseUrl = checkBaseUrl(baseUrl, options.production === true || isProductionEnv());
    if (typeof apiKey !== "string" || apiKey.trim() === "") {
      throw new SawabonaError("apiKey is required: an engine API key");
    }
    this.#apiKey = apiKey;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  // -------------------------------------------------------------------------
  // Transport
  // -------------------------------------------------------------------------

  private async send(
    method: "GET" | "POST",
    path: string,
    { query, body }: { query?: Record<string, string>; body?: Record<string, string> } = {},
  ): Promise<Response> {
    const url = new URL(`${this.baseUrl}${path}`);
    for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, v);
    const headers: Record<string, string> = {
      Authorization: `ApiKey ${this.#apiKey}`,
      Accept: "application/json",
    };
    if (body) headers["Content-Type"] = "application/json";
    const fetchFn = await getFetch();
    try {
      return await fetchFn(url.toString(), {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: timeoutSignal(this.timeoutMs),
        redirect: NO_REDIRECT,
      });
    } catch (exc) {
      throw new SawabonaError(`Could not reach the engine for ${method} ${path}: ${exc}`);
    }
  }

  private async call(
    method: "GET" | "POST",
    path: string,
    opts: { query?: Record<string, string>; body?: Record<string, string> },
  ): Promise<Doc> {
    const resp = await this.send(method, path, opts);
    if (!resp.ok) throw await refusal(resp);
    return readDocument(resp, path);
  }

  // -------------------------------------------------------------------------
  // Endpoints
  // -------------------------------------------------------------------------

  /** What `provider` can do, for this account or for one `tenant`. */
  async paymentCapabilities(args: {
    provider: string;
    tenant?: string;
  }): Promise<PaymentCapabilities> {
    const query: Record<string, string> = { provider: required(args.provider, "provider") };
    if (args.tenant !== undefined) query.tenant = required(args.tenant, "tenant");
    const w = "payment-capabilities";
    const d = await this.call("GET", "/api/v1/payment-capabilities", { query });
    return {
      hostedCheckout: bool(d, "hosted_checkout", w),
      oneOffCheckout: bool(d, "one_off_checkout", w),
      billingPortal: bool(d, "billing_portal", w),
      statesPeriodEnd: bool(d, "states_period_end", w),
      mobileMoney: bool(d, "mobile_money", w),
      ownsPrices: bool(d, "owns_prices", w),
      emailsReceipt: bool(d, "emails_receipt", w),
      priceIdExample: str(d, "price_id_example", w),
      changesPlanInPlace: bool(d, "changes_plan_in_place", w),
      metersUsage: bool(d, "meters_usage", w),
      billsPlanChangeNow: bool(d, "bills_plan_change_now", w),
      cancelsAtPeriodEnd: bool(d, "cancels_at_period_end", w),
      resumesCancellation: bool(d, "resumes_cancellation", w),
    };
  }

  /** The tenant's subscription at `provider`. */
  async subscription(args: { tenant: string; provider: string }): Promise<Subscription> {
    const query = {
      tenant: required(args.tenant, "tenant"),
      provider: required(args.provider, "provider"),
    };
    const w = "subscription";
    const d = await this.call("GET", "/api/v1/subscription", { query });
    return {
      provider: str(d, "provider", w),
      planSlug: optStr(d, "plan_slug", w),
      planName: optStr(d, "plan_name", w),
      status: str(d, "status", w),
      renews: bool(d, "renews", w),
      currentPeriodEnd: optStr(d, "current_period_end", w),
      canCancel: bool(d, "can_cancel", w),
      canResume: bool(d, "can_resume", w),
      canChangePlan: bool(d, "can_change_plan", w),
      planChangeBilledNow: bool(d, "plan_change_billed_now", w),
      billingPortal: bool(d, "billing_portal", w),
    };
  }

  /**
   * Stop renewals. The customer keeps access until the paid period ends.
   *
   * Nothing is cut off now: this is "cancel at period end", which is what a
   * customer clicking Cancel expects, and `resumeSubscription` undoes it until
   * then.
   */
  cancelSubscription(args: { tenant: string; provider: string }): Promise<RenewalChange> {
    return this.renewal("/api/v1/subscription/cancel", args);
  }

  /** Undo a cancellation that has not taken effect yet. */
  resumeSubscription(args: { tenant: string; provider: string }): Promise<RenewalChange> {
    return this.renewal("/api/v1/subscription/resume", args);
  }

  private async renewal(
    path: string,
    args: { tenant: string; provider: string },
  ): Promise<RenewalChange> {
    const body = {
      tenant: required(args.tenant, "tenant"),
      provider: required(args.provider, "provider"),
    };
    const d = await this.call("POST", path, { body });
    return {
      status: str(d, "status", path),
      renews: bool(d, "renews", path),
      currentPeriodEnd: optStr(d, "current_period_end", path),
    };
  }

  /**
   * Move the tenant to `planSlug`, billed `monthly` or `annual`.
   *
   * Whether it applies now or at renewal is the engine's decision, and the
   * answer says which.
   */
  async changePlan(args: {
    tenant: string;
    planSlug: string;
    billingInterval: BillingInterval;
    provider: string;
  }): Promise<PlanChange> {
    // Checked here so a typo fails before a request, with the accepted values
    // in the sentence. The type already says it; plain JavaScript does not.
    if (!BILLING_INTERVALS.includes(args.billingInterval)) {
      throw new SawabonaError(
        `billingInterval must be one of ${BILLING_INTERVALS.join(", ")}, got ${String(args.billingInterval)}`,
      );
    }
    const body = {
      tenant: required(args.tenant, "tenant"),
      plan_slug: required(args.planSlug, "planSlug"),
      billing_interval: args.billingInterval,
      provider: required(args.provider, "provider"),
    };
    const w = "subscription/plan";
    const d = await this.call("POST", "/api/v1/subscription/plan", { body });
    return {
      fromPlan: optStr(d, "from_plan", w),
      toPlan: str(d, "to_plan", w),
      effective: str(d, "effective", w),
      effectiveAt: optStr(d, "effective_at", w),
    };
  }

  /**
   * A link to the provider's own billing portal, opened for this visit.
   *
   * `null` when the tenant has no subscription to manage there — the engine's
   * 404. That is an ordinary state for a portal (a customer on a free plan), not
   * a failure, so it is a value rather than a rejection. Redirect the customer
   * to the link rather than storing it.
   */
  async billingPortalUrl(args: {
    tenant: string;
    returnUrl: string;
    provider: string;
  }): Promise<string | null> {
    const body = {
      tenant: required(args.tenant, "tenant"),
      return_url: required(args.returnUrl, "returnUrl"),
      provider: required(args.provider, "provider"),
    };
    const path = "/api/v1/billing-portal";
    const resp = await this.send("POST", path, { body });
    if (resp.status === 404) return null;
    if (!resp.ok) throw await refusal(resp);
    return str(await readDocument(resp, path), "portal_url", path);
  }
}

async function readDocument(resp: Response, path: string): Promise<Doc> {
  let doc: unknown;
  try {
    doc = JSON.parse(await resp.text());
  } catch {
    throw new SawabonaError(`${path} answered a body that is not JSON`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new SawabonaError(`${path} answered ${JSON.stringify(doc)}, not an object`);
  }
  return doc as Doc;
}
