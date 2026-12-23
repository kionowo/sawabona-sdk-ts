/**
 * A quota refusal (429, reason "quota_exhausted") retires a buffered event: it
 * can never be counted in its period, and after the reset it would be charged
 * to the wrong one. A 429 with no reason is the request throttle and keeps the
 * event under its key.
 *
 * Run with:
 *   npx tsx --test test/quota_refusal.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";
import { SawabonaError, UsageQuotaExhaustedError } from "../src/errors.js";

const RESETS_AT = "2026-11-01T00:00:00Z";
const KEY = "saw_key";

type Bucket = { units: number; idempotencyKey: string };
interface CacheHandle {
  saveToken: (k: string, t: unknown) => Promise<void>;
  updateUsageDelta: (k: string, e: string, q: number, id?: string) => Promise<boolean>;
  takeUsageDeltas: (k: string) => Promise<Record<string, Bucket[]>>;
}

function cacheOf(client: LicenseClient): CacheHandle {
  return (client as unknown as { cache: CacheHandle }).cache;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** A usage endpoint with an allowance, a period reset and key dedup. */
function makeEngine(allowance: number) {
  const state = {
    down: false,
    allowance,
    used: 0,
    throttleNext: 0,
    seen: new Set<string>(),
    received: [] as string[],
  };
  const fetchImpl = async (url: string, init?: RequestInit) => {
    if (!url.endsWith("/api/v1/licenses/usage")) return new Response("nf", { status: 404 });
    if (state.down) throw new TypeError("fetch failed: offline");
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    const key = String(body.idempotency_key);
    const units = Number(body.units);
    state.received.push(key);
    if (state.throttleNext > 0) {
      state.throttleNext--;
      return json(429, { error: "rate_limited", message: "slow down", status: 429 });
    }
    if (state.seen.has(key)) return json(200, { status: "ok", message: "dup" });
    if (state.used + units > state.allowance) {
      return json(429, {
        error: "rate_limited",
        message: "Usage quota exhausted",
        status: 429,
        reason: "quota_exhausted",
        resets_at: RESETS_AT,
      });
    }
    state.seen.add(key);
    state.used += units;
    return json(200, { status: "ok", message: "tracked" });
  };
  return { state, fetchImpl };
}

async function withClient(
  engine: ReturnType<typeof makeEngine>,
  fn: (client: LicenseClient, cache: CacheHandle) => Promise<void>,
): Promise<void> {
  const cacheDir = mkdtempSync(join(tmpdir(), "sawabona-ts-quota-"));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = engine.fetchImpl as unknown as typeof fetch;
  try {
    const client = devClient("https://license.example.com", KEY, "test-product", {
      cacheDir,
      retryAttempts: 1,
      timeoutMs: 500,
    });
    const cache = cacheOf(client);
    await cache.saveToken(KEY, {
      token: "t",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });
    await fn(client, cache);
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(cacheDir, { recursive: true, force: true });
  }
}

test("a quota refusal retires buffered events; new ones pass after the reset", async () => {
  const engine = makeEngine(0);
  await withClient(engine, async (client, cache) => {
    engine.state.down = true;
    for (let i = 0; i < 3; i++) {
      assert.equal((await client.trackUsage("api_call", 1)).status, "offline");
    }
    engine.state.down = false;

    // Back online, allowance used up: the live event throws, unbuffered.
    await assert.rejects(client.trackUsage("api_call", 1), (err: unknown) => {
      assert.ok(err instanceof UsageQuotaExhaustedError);
      assert.ok(err instanceof SawabonaError);
      assert.equal(err.reason, "quota_exhausted");
      assert.equal(err.resetsAt, RESETS_AT);
      return true;
    });

    const dropped = client.takeDroppedUsage();
    assert.equal(dropped.length, 3);
    for (const d of dropped) {
      assert.deepEqual(
        { e: d.eventType, u: d.units, r: d.reason, at: d.resetsAt },
        { e: "api_call", u: 1, r: "quota_exhausted", at: RESETS_AT },
      );
    }
    const retired = new Set(dropped.map((d) => d.idempotencyKey));
    assert.equal(retired.size, 3);
    assert.deepEqual(client.takeDroppedUsage(), []); // handed over once

    // The period resets: new usage is accepted, nothing retired is resent.
    engine.state.used = 0;
    engine.state.allowance = 10;
    engine.state.received = [];
    assert.equal((await client.trackUsage("api_call", 1)).status, "ok");
    assert.equal(engine.state.received.length, 1);
    assert.ok(!retired.has(engine.state.received[0]));
    assert.equal(engine.state.used, 1);
    assert.deepEqual(await cache.takeUsageDeltas(KEY), {});
  });
});

test("a throttle without a reason keeps the buffered event under its key", async () => {
  const engine = makeEngine(10);
  await withClient(engine, async (client, cache) => {
    await cache.updateUsageDelta(KEY, "api_call", 1);
    engine.state.throttleNext = 1;

    // Replay is throttled; the live event goes through.
    assert.equal((await client.trackUsage("live", 1)).status, "ok");
    assert.deepEqual(client.takeDroppedUsage(), []);
    // Next call: the same key is resent and accepted.
    assert.equal((await client.trackUsage("live", 1)).status, "ok");

    const [first, , second] = engine.state.received;
    assert.equal(first, second);
    assert.ok(engine.state.seen.has(first));
    assert.deepEqual(await cache.takeUsageDeltas(KEY), {});
  });
});

test("a live throttle is not a quota refusal", async () => {
  const engine = makeEngine(10);
  await withClient(engine, async (client) => {
    engine.state.throttleNext = 1;
    await assert.rejects(client.trackUsage("api_call", 1), (err: unknown) => {
      assert.ok(err instanceof SawabonaError);
      assert.ok(!(err instanceof UsageQuotaExhaustedError));
      return true;
    });
  });
});
