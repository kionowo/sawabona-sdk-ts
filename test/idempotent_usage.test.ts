/**
 * Fault-injection tests for idempotent usage tracking.
 *
 * A lost response after a server-side commit must NOT re-bill on retry. Each
 * buffered offline delta carries ONE stable idempotency key, sent top-level on
 * every replay POST; the server dedupes on UNIQUE(license_id, idempotency_key).
 *
 * The mock server here COMMITS on the first /usage POST then DROPS the response
 * (throws), forcing the SDK to re-buffer and retry. The retry re-sends the SAME
 * key, so the mock recognises it and returns the original result WITHOUT
 * committing again — recorded usage must increment EXACTLY once.
 *
 * Run with:
 *   npx tsx --test test/idempotent_usage.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-idem-"));
}

type Bucket = { units: number; idempotencyKey: string };
interface CacheHandle {
  saveToken: (k: string, t: unknown) => Promise<void>;
  updateUsageDelta: (k: string, e: string, q: number, id?: string) => Promise<void>;
  loadToken: (
    k: string,
    h: number,
  ) => Promise<{ usageDeltas?: Record<string, Bucket[]> } | null>;
  takeUsageDeltas: (k: string) => Promise<Record<string, Bucket[]>>;
}

function cacheOf(client: LicenseClient): CacheHandle {
  return (client as unknown as { cache: CacheHandle }).cache;
}

/**
 * Mock server that dedupes on idempotency_key and drops the FIRST response
 * (after committing) to simulate a server-committed-but-response-lost fault.
 */
function makeMockServer() {
  const recorded = new Map<string, number>(); // idempotency_key -> units
  const commitLog: Array<{ key: string; units: number; event_type: string }> = [];
  const bodies: Array<Record<string, unknown>> = [];
  let posts = 0;
  let dropped = false;

  const fetchImpl = async (url: string, init?: RequestInit) => {
    if (!url.endsWith("/api/v1/licenses/usage")) {
      return new Response("not found", { status: 404 });
    }
    posts++;
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    bodies.push(body);
    const key = body.idempotency_key as string | undefined;
    const units = Number(body.units ?? 0);
    const evt = String(body.event_type ?? "");

    if (key != null && recorded.has(key)) {
      // Dedup: return the ORIGINAL result WITHOUT incrementing again.
      return new Response(
        JSON.stringify({ status: "ok", message: "deduped", current_usage: recorded.get(key) }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    // First sighting of this key → COMMIT.
    if (key != null) {
      recorded.set(key, units);
    }
    commitLog.push({ key: key ?? "<none>", units, event_type: evt });

    if (!dropped) {
      // Simulate the fault: the increment is durable, but the caller never
      // sees the response.
      dropped = true;
      throw new TypeError("fetch failed: response dropped after commit");
    }

    return new Response(
      JSON.stringify({ status: "ok", message: "tracked", current_usage: units }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  return { fetchImpl, recorded, commitLog, bodies, get posts() { return posts; } };
}

test("dropped response after commit: buffered usage increments exactly once across retry", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = devClient(
      "https://license.example.com",
      "saw_key",
      "test-product",
      { cacheDir, retryAttempts: 1, timeoutMs: 500 },
    );
    const cache = cacheOf(client);

    await cache.saveToken("saw_key", {
      token: "t",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });
    // 5 units of "api_call" accumulated offline → one bucket with a stable key.
    await cache.updateUsageDelta("saw_key", "api_call", 5);

    const server = makeMockServer();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = server.fetchImpl as unknown as typeof fetch;
    try {
      // Call 1: replay POST commits api_call=5 then the response is DROPPED →
      // the SDK re-buffers under the SAME key. The live event succeeds.
      await client.trackUsage("live_event", 1);
      // Call 2: the re-buffered api_call replays under the same key → the
      // server dedupes (no second increment). Buffer is then clear.
      await client.trackUsage("live_event", 1);
    } finally {
      globalThis.fetch = originalFetch;
    }

    // The api_call bucket was POSTed twice (dropped attempt + retry)...
    const apiBodies = server.bodies.filter((b) => b.event_type === "api_call");
    assert.equal(apiBodies.length, 2);
    // ...both under ONE stable idempotency key...
    const key0 = apiBodies[0].idempotency_key as string;
    assert.equal(typeof key0, "string");
    assert.equal(apiBodies[1].idempotency_key, key0);
    // ...and the server COMMITTED that key exactly once (dedup on the retry).
    const apiCommits = server.commitLog.filter((c) => c.key === key0);
    assert.equal(apiCommits.length, 1);
    assert.equal(apiCommits[0].units, 5);
    // Buffer fully drained.
    assert.deepEqual(await cache.takeUsageDeltas("saw_key"), {});
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("distinct offline deltas replay under distinct idempotency keys", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = devClient(
      "https://license.example.com",
      "saw_key",
      "test-product",
      { cacheDir, retryAttempts: 1, timeoutMs: 500 },
    );
    const cache = cacheOf(client);

    await cache.saveToken("saw_key", {
      token: "t",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });
    await cache.updateUsageDelta("saw_key", "api_call", 3);
    await cache.updateUsageDelta("saw_key", "export", 2);

    const bodies: Array<Record<string, unknown>> = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith("/api/v1/licenses/usage")) {
        bodies.push(JSON.parse(String(init?.body ?? "{}")));
        return new Response(JSON.stringify({ status: "ok", message: "tracked" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    }) as unknown as typeof fetch;
    try {
      await client.trackUsage("live_event", 1);
    } finally {
      globalThis.fetch = originalFetch;
    }

    const keyFor = (evt: string) =>
      bodies.find((b) => b.event_type === evt)?.idempotency_key as string;
    const apiKey = keyFor("api_call");
    const exportKey = keyFor("export");
    const liveKey = keyFor("live_event");
    assert.equal(typeof apiKey, "string");
    assert.equal(typeof exportKey, "string");
    assert.equal(typeof liveKey, "string");
    // Three distinct deltas → three distinct keys.
    assert.equal(new Set([apiKey, exportKey, liveKey]).size, 3);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("license-token refresh preserves the buffered idempotency key", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = devClient(
      "https://license.example.com",
      "saw_key",
      "test-product",
      { cacheDir, retryAttempts: 1, timeoutMs: 500 },
    );
    const cache = cacheOf(client);

    await cache.saveToken("saw_key", {
      token: "t1",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });
    await cache.updateUsageDelta("saw_key", "api_call", 5);

    const before = (await cache.loadToken("saw_key", 72))?.usageDeltas?.api_call;
    assert.equal(before?.length, 1);
    assert.equal(before?.[0].units, 5);
    const keyBefore = before?.[0].idempotencyKey;
    assert.equal(typeof keyBefore, "string");

    // Token refresh = a fresh successful validation re-saving the token with an
    // empty usage buffer (mirrors LicenseClient._validateOnlineImpl).
    await cache.saveToken("saw_key", {
      token: "t2-refreshed",
      features: ["pro"],
      expiresAt: "2099-06-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });

    const after = (await cache.loadToken("saw_key", 72))?.usageDeltas?.api_call;
    // The buffered delta AND its verbatim key survive the refresh.
    assert.equal(after?.length, 1);
    assert.equal(after?.[0].units, 5);
    assert.equal(after?.[0].idempotencyKey, keyBefore);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});
