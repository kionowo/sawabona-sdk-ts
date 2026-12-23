/**
 * The server-side billing client: every endpoint, its refusals, its guards.
 *
 * The billing client holds an engine API key, which can act on every customer
 * of the account, so the guards matter as much as the happy paths: no client
 * is built in a browser or without a key, and none sends the key over plain
 * HTTP to another machine.
 *
 * Run with:
 *   npx tsx --test test/billing.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";

import { BillingClient, BillingRefusedError, SawabonaError } from "../src/server.js";

const BASE = "https://api.example.com";
const API_KEY = "sk_live_billing_test";
const TENANT = "tenant-42";
const PROVIDER = "paddle";
const PERIOD_END = "2027-01-13T00:00:00Z";

const CAPABILITIES = {
  hosted_checkout: true,
  one_off_checkout: true,
  billing_portal: true,
  states_period_end: true,
  mobile_money: false,
  owns_prices: true,
  emails_receipt: true,
  price_id_example: "pri_01h...",
  changes_plan_in_place: true,
  meters_usage: false,
  bills_plan_change_now: true,
  cancels_at_period_end: true,
  resumes_cancellation: true,
};

const SUBSCRIPTION = {
  provider: PROVIDER,
  plan_slug: "pro_monthly",
  plan_name: "Pro",
  status: "active",
  renews: true,
  current_period_end: PERIOD_END,
  can_cancel: true,
  can_resume: false,
  can_change_plan: true,
  plan_change_billed_now: true,
  billing_portal: true,
};

interface Seen {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/**
 * Run `fn` against a fake engine that answers every request with `answer`,
 * and hand back what was sent.
 */
async function withEngine(
  answer: () => Response | Promise<Response>,
  fn: (client: BillingClient) => Promise<void>,
): Promise<Seen[]> {
  const seen: Seen[] = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    seen.push({
      method: init?.method ?? "GET",
      url: new URL(url),
      headers: { ...(init?.headers as Record<string, string>) },
      body: init?.body === undefined ? undefined : JSON.parse(String(init.body)),
    });
    return answer();
  }) as unknown as typeof fetch;
  try {
    await fn(new BillingClient(BASE, API_KEY, { timeoutMs: 2000 }));
  } finally {
    globalThis.fetch = originalFetch;
  }
  return seen;
}

function assertAuth(seen: Seen[]): void {
  assert.equal(seen.length, 1);
  assert.equal(seen[0].headers.Authorization, `ApiKey ${API_KEY}`);
}

// ---------------------------------------------------------------------------
// Every endpoint: what is sent, and what comes back
// ---------------------------------------------------------------------------

test("paymentCapabilities", async () => {
  const seen = await withEngine(
    // A field this SDK does not know is ignored, not an error.
    () => json(200, { ...CAPABILITIES, added_later: "ignored" }),
    async (client) => {
      const caps = await client.paymentCapabilities({ provider: PROVIDER, tenant: TENANT });
      assert.deepEqual(caps, {
        hostedCheckout: true,
        oneOffCheckout: true,
        billingPortal: true,
        statesPeriodEnd: true,
        mobileMoney: false,
        ownsPrices: true,
        emailsReceipt: true,
        priceIdExample: "pri_01h...",
        changesPlanInPlace: true,
        metersUsage: false,
        billsPlanChangeNow: true,
        cancelsAtPeriodEnd: true,
        resumesCancellation: true,
      });
    },
  );
  assertAuth(seen);
  assert.equal(seen[0].method, "GET");
  assert.equal(seen[0].url.pathname, "/api/v1/payment-capabilities");
  assert.equal(seen[0].url.searchParams.get("provider"), PROVIDER);
  assert.equal(seen[0].url.searchParams.get("tenant"), TENANT);
});

test("paymentCapabilities without a tenant sends none", async () => {
  const seen = await withEngine(
    () => json(200, CAPABILITIES),
    async (client) => {
      await client.paymentCapabilities({ provider: PROVIDER });
    },
  );
  assert.equal(seen[0].url.searchParams.has("tenant"), false);
});

test("subscription", async () => {
  const seen = await withEngine(
    () => json(200, SUBSCRIPTION),
    async (client) => {
      const sub = await client.subscription({ tenant: TENANT, provider: PROVIDER });
      assert.deepEqual(sub, {
        provider: PROVIDER,
        planSlug: "pro_monthly",
        planName: "Pro",
        status: "active",
        renews: true,
        currentPeriodEnd: PERIOD_END,
        canCancel: true,
        canResume: false,
        canChangePlan: true,
        planChangeBilledNow: true,
        billingPortal: true,
      });
    },
  );
  assertAuth(seen);
  assert.equal(seen[0].url.pathname, "/api/v1/subscription");
  assert.equal(seen[0].url.searchParams.get("tenant"), TENANT);
  assert.equal(seen[0].url.searchParams.get("provider"), PROVIDER);
});

test("a subscription with no plan and no period end", async () => {
  await withEngine(
    () =>
      json(200, {
        ...SUBSCRIPTION,
        plan_slug: null,
        plan_name: null,
        status: "canceled",
        renews: false,
        current_period_end: null,
      }),
    async (client) => {
      const sub = await client.subscription({ tenant: TENANT, provider: PROVIDER });
      assert.deepEqual([sub.planSlug, sub.planName, sub.currentPeriodEnd], [null, null, null]);
      assert.equal(sub.status, "canceled");
    },
  );
});

test("cancelSubscription", async () => {
  const seen = await withEngine(
    () => json(200, { status: "canceling", renews: false, current_period_end: PERIOD_END }),
    async (client) => {
      const change = await client.cancelSubscription({ tenant: TENANT, provider: PROVIDER });
      assert.deepEqual(change, {
        status: "canceling",
        renews: false,
        currentPeriodEnd: PERIOD_END,
      });
    },
  );
  assertAuth(seen);
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[0].url.pathname, "/api/v1/subscription/cancel");
  assert.deepEqual(seen[0].body, { tenant: TENANT, provider: PROVIDER });
});

test("resumeSubscription", async () => {
  const seen = await withEngine(
    () => json(200, { status: "active", renews: true, current_period_end: PERIOD_END }),
    async (client) => {
      const change = await client.resumeSubscription({ tenant: TENANT, provider: PROVIDER });
      assert.deepEqual(change, { status: "active", renews: true, currentPeriodEnd: PERIOD_END });
    },
  );
  assertAuth(seen);
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[0].url.pathname, "/api/v1/subscription/resume");
  assert.deepEqual(seen[0].body, { tenant: TENANT, provider: PROVIDER });
});

test("changePlan", async () => {
  const seen = await withEngine(
    () =>
      json(200, {
        from_plan: "pro_monthly",
        to_plan: "team_annual",
        effective: "at_renewal",
        effective_at: PERIOD_END,
      }),
    async (client) => {
      const change = await client.changePlan({
        tenant: TENANT,
        planSlug: "team_annual",
        billingInterval: "annual",
        provider: PROVIDER,
      });
      assert.deepEqual(change, {
        fromPlan: "pro_monthly",
        toPlan: "team_annual",
        effective: "at_renewal",
        effectiveAt: PERIOD_END,
      });
    },
  );
  assertAuth(seen);
  assert.equal(seen[0].url.pathname, "/api/v1/subscription/plan");
  assert.deepEqual(seen[0].body, {
    tenant: TENANT,
    plan_slug: "team_annual",
    billing_interval: "annual",
    provider: PROVIDER,
  });
});

test("a billing interval the engine does not take is refused before a request", async () => {
  const seen = await withEngine(
    () => json(200, {}),
    async (client) => {
      await assert.rejects(
        client.changePlan({
          tenant: TENANT,
          planSlug: "team",
          billingInterval: "yearly" as "annual",
          provider: PROVIDER,
        }),
        /monthly, annual/,
      );
    },
  );
  assert.equal(seen.length, 0);
});

test("billingPortalUrl", async () => {
  const portal = "https://billing.example.com/session/abc";
  const seen = await withEngine(
    () => json(200, { portal_url: portal }),
    async (client) => {
      const url = await client.billingPortalUrl({
        tenant: TENANT,
        returnUrl: "https://app.example.com/account",
        provider: PROVIDER,
      });
      assert.equal(url, portal);
    },
  );
  assertAuth(seen);
  assert.equal(seen[0].url.pathname, "/api/v1/billing-portal");
  assert.deepEqual(seen[0].body, {
    tenant: TENANT,
    return_url: "https://app.example.com/account",
    provider: PROVIDER,
  });
});

test("no subscription to manage is null, not an error", async () => {
  await withEngine(
    () => json(404, { error: "No subscription to manage", reason: "no_subscription" }),
    async (client) => {
      const url = await client.billingPortalUrl({
        tenant: TENANT,
        returnUrl: "https://app.example.com",
        provider: PROVIDER,
      });
      assert.equal(url, null);
    },
  );
});

// ---------------------------------------------------------------------------
// Refusals and failures
// ---------------------------------------------------------------------------

// Both shapes the engine answers: the legacy one, where `error` is the
// sentence, and the current one, where `error` is a generic code and the
// sentence is `message`. The sentence shown is the sentence in both.
const REFUSAL_SHAPES = [
  { error: "Nothing to resume", reason: "not_canceling" },
  { error: "bad_request", message: "Nothing to resume", status: 400, reason: "not_canceling" },
];

test("a refusal carries its status, reason and message", async () => {
  for (const [status, body] of [400, 402, 404, 409, 501, 502, 503].flatMap((s) =>
    REFUSAL_SHAPES.map((b) => [s, b] as const),
  )) {
    await withEngine(
      () => json(status, body),
      async (client) => {
        await assert.rejects(
          client.resumeSubscription({ tenant: TENANT, provider: PROVIDER }),
          (err: unknown) => {
            assert.ok(err instanceof BillingRefusedError, `status ${status}`);
            assert.ok(err instanceof SawabonaError);
            assert.equal(err.status, status);
            assert.equal(err.reason, "not_canceling");
            assert.equal(err.message, "Nothing to resume");
            assert.equal(err.name, "BillingRefusedError");
            return true;
          },
        );
      },
    );
  }
});

test("an authentication refusal reads the engine's sentence", async () => {
  // The engine's auth layer answers {error: code, message: sentence, status}
  // and no reason: the sentence is the message, and no reason is invented.
  await withEngine(
    () =>
      json(401, { error: "unauthorized", message: "Unauthorized: Invalid API key", status: 401 }),
    async (client) => {
      await assert.rejects(
        client.subscription({ tenant: TENANT, provider: PROVIDER }),
        (err: unknown) => {
          assert.ok(err instanceof BillingRefusedError);
          assert.equal(err.status, 401);
          assert.equal(err.reason, undefined);
          assert.equal(err.message, "Unauthorized: Invalid API key");
          return true;
        },
      );
    },
  );
});

test("a refusal outside the envelope names the status", async () => {
  await withEngine(
    () => new Response("<html>Bad gateway</html>", { status: 502 }),
    async (client) => {
      await assert.rejects(
        client.subscription({ tenant: TENANT, provider: PROVIDER }),
        (err: unknown) => {
          assert.ok(err instanceof BillingRefusedError);
          assert.equal(err.status, 502);
          assert.equal(err.reason, undefined);
          assert.match(err.message, /HTTP 502/);
          return true;
        },
      );
    },
  );
});

test("a portal refusal other than 404 is thrown", async () => {
  await withEngine(
    () => json(501, { error: "This provider has no billing portal", reason: "unsupported" }),
    async (client) => {
      await assert.rejects(
        client.billingPortalUrl({
          tenant: TENANT,
          returnUrl: "https://app.example.com",
          provider: PROVIDER,
        }),
        (err: unknown) =>
          err instanceof BillingRefusedError && err.status === 501 && err.reason === "unsupported",
      );
    },
  );
});

test("a transport failure is not a refusal", async () => {
  await withEngine(
    () => {
      throw new TypeError("fetch failed: connection refused");
    },
    async (client) => {
      await assert.rejects(
        client.cancelSubscription({ tenant: TENANT, provider: PROVIDER }),
        (err: unknown) => {
          assert.ok(err instanceof SawabonaError);
          assert.ok(!(err instanceof BillingRefusedError));
          assert.match(err.message, /connection refused/);
          return true;
        },
      );
    },
  );
});

test("an answer of the wrong shape is the SDK's error", async () => {
  await withEngine(
    () => json(200, { ...SUBSCRIPTION, renews: "yes" }),
    async (client) => {
      await assert.rejects(
        client.subscription({ tenant: TENANT, provider: PROVIDER }),
        (err: unknown) => err instanceof SawabonaError && /renews/.test(err.message),
      );
    },
  );
});

test("redirects are not followed", async () => {
  const seen = await withEngine(
    () => new Response(null, { status: 307, headers: { Location: "https://elsewhere.example" } }),
    async (client) => {
      await assert.rejects(
        client.subscription({ tenant: TENANT, provider: PROVIDER }),
        (err: unknown) => err instanceof BillingRefusedError && err.status === 307,
      );
    },
  );
  // The API key is in the header: a response must not choose where it goes.
  assert.equal(seen.length, 1);
});

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------

test("an empty API key is refused", () => {
  for (const key of ["", "   ", undefined as unknown as string]) {
    assert.throws(() => new BillingClient(BASE, key), /apiKey is required/);
  }
});

test("plain http off this machine is refused", () => {
  for (const url of [
    "http://api.example.com",
    "http://192.168.1.10:8080",
    "http://localtest.me:8080",
  ]) {
    assert.throws(() => new BillingClient(url, API_KEY), /must use https/, url);
  }
});

/** Run `fn` with exactly these environment variables set (undefined: unset). */
function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const names = ["SAWABONA_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV"];
  const saved = Object.fromEntries(names.map((n) => [n, process.env[n]]));
  try {
    for (const n of names) {
      const v = vars[n];
      if (v === undefined) delete process.env[n];
      else process.env[n] = v;
    }
    fn();
  } finally {
    for (const n of names) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
  }
}

test("plain http to loopback is accepted", () => {
  withEnv({}, () => {
    for (const url of ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"]) {
      assert.doesNotThrow(() => new BillingClient(url, API_KEY), url);
    }
  });
});

test("loopback http is refused in production and staging", () => {
  for (const env of ["production", "prod", "staging", "Staging", " Production "]) {
    withEnv({ SAWABONA_ENVIRONMENT: env }, () => {
      assert.throws(
        () => new BillingClient("http://127.0.0.1:8080", API_KEY),
        (err: unknown) => err instanceof SawabonaError && /development-only/.test(err.message),
        env,
      );
    });
  }
});

test("ENVIRONMENT and NODE_ENV mean nothing to the billing client", () => {
  const cases = [
    { ENVIRONMENT: "production" },
    { ENVIRONMENT: "staging" },
    { NODE_ENV: "production" },
    { ENVIRONMENT: "production", NODE_ENV: "production" },
  ];
  for (const vars of cases) {
    withEnv(vars, () => {
      assert.doesNotThrow(
        () => new BillingClient("http://localhost:8080", API_KEY),
        JSON.stringify(vars),
      );
    });
  }
});

test("an empty SAWABONA_ENVIRONMENT counts as unset", () => {
  for (const value of ["", "  "]) {
    withEnv({ SAWABONA_ENVIRONMENT: value, ENVIRONMENT: "production", NODE_ENV: "production" }, () => {
      assert.doesNotThrow(() => new BillingClient("http://localhost:8080", API_KEY), JSON.stringify(value));
    });
  }
});

test("the production option refuses loopback http, and cannot relax the environment", () => {
  withEnv({}, () => {
    assert.throws(
      () => new BillingClient("http://127.0.0.1:8080", API_KEY, { production: true }),
      /development-only/,
    );
  });
  withEnv({ SAWABONA_ENVIRONMENT: "production" }, () => {
    assert.throws(
      () => new BillingClient("http://127.0.0.1:8080", API_KEY, { production: false }),
      /development-only/,
    );
  });
});

test("https is accepted in production", () => {
  withEnv({ SAWABONA_ENVIRONMENT: "production" }, () => {
    assert.doesNotThrow(() => new BillingClient(BASE, API_KEY, { production: true }));
  });
});

test("the shared URL checks still apply", () => {
  assert.throws(() => new BillingClient("https://user@api.example.com", API_KEY), /user information/);
});

test("the client refuses to exist in a browser", () => {
  const g = globalThis as Record<string, unknown>;
  g.window = {};
  g.document = {};
  try {
    assert.throws(
      () => new BillingClient(BASE, API_KEY),
      (err: unknown) =>
        err instanceof SawabonaError &&
        /must not run in a browser/.test(err.message) &&
        /server/.test(err.message),
    );
  } finally {
    delete g.window;
    delete g.document;
  }
  // And only there: one of the two alone is not a browser.
  g.window = {};
  try {
    assert.doesNotThrow(() => new BillingClient(BASE, API_KEY));
  } finally {
    delete g.window;
  }
});

test("provider is required", async () => {
  await withEngine(
    () => json(200, SUBSCRIPTION),
    async (client) => {
      await assert.rejects(
        client.subscription({ tenant: TENANT, provider: "" }),
        /provider is required/,
      );
      await assert.rejects(
        client.subscription({ tenant: TENANT } as { tenant: string; provider: string }),
        /provider is required/,
      );
    },
  );
});

test("the key does not appear when the client is logged", () => {
  const client = new BillingClient(BASE, API_KEY);
  assert.ok(!inspect(client, { showHidden: true, depth: 5 }).includes(API_KEY));
  assert.ok(!JSON.stringify(client).includes(API_KEY));
});

test("the package root does not export the billing client", async () => {
  const root = (await import("../src/index.js")) as Record<string, unknown>;
  assert.equal(root.BillingClient, undefined);
});
