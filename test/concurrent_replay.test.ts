/**
 * Deterministic tests: a committed-response-loss interleaved with
 * NEW usage of the SAME event_type must not merge units across distinct
 * idempotency keys.
 *
 * The bug: one event_type mapped to ONE {units, key} bucket. On a
 * committed-but-response-lost replay the bucket is re-buffered under key A; if
 * new same-event usage (key B) arrived while that replay was in flight, the
 * re-buffer merged A's already-committed units into B's bucket — so key A was
 * dropped (undercharge) or, on replay, double-charged.
 *
 * Fix: each event_type holds a LIST of independent buckets; buckets with
 * different keys never merge; each replays under its own key.
 *
 * Run with:
 *   npx tsx --test test/concurrent_replay.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-creplay-"));
}

type Bucket = { units: number; idempotencyKey: string };
interface CacheHandle {
  saveToken: (k: string, t: unknown) => Promise<void>;
  updateUsageDelta: (k: string, e: string, q: number, id?: string) => Promise<void>;
  takeUsageDeltas: (k: string) => Promise<Record<string, Bucket[]>>;
}
function cacheOf(client: LicenseClient): CacheHandle {
  return (client as unknown as { cache: CacheHandle }).cache;
}

// Pure cache-level model of the interleaving — this is exactly where the merge
// bug lived. take (clear) → new same-event usage (key B) → re-buffer key A.
test("cache: re-buffer after take never merges into a different key's bucket", async () => {
  const cacheDir = makeCacheDir();
  try {
    const cache = cacheOf(
      devClient("https://x", "saw_key", "p", { cacheDir }),
    );
    await cache.saveToken("saw_key", {
      token: "t",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });

    // Offline usage buffered under key A.
    await cache.updateUsageDelta("saw_key", "api", 5, "A");
    // Reconnect: take-and-clear pulls A out for replay.
    const taken = await cache.takeUsageDeltas("saw_key");
    assert.equal(taken.api?.length, 1);
    assert.equal(taken.api?.[0].units, 5);
    assert.equal(taken.api?.[0].idempotencyKey, "A");

    // INTERLEAVED: new same-event usage arrives (key B) while A's replay is in
    // flight — lands in a fresh bucket (buffer was cleared by the take).
    await cache.updateUsageDelta("saw_key", "api", 3, "B");
    // A's replay failed / response lost → re-buffer A verbatim.
    await cache.updateUsageDelta("saw_key", "api", 5, "A");

    const after = await cacheOf(
      devClient("https://x", "saw_key", "p", { cacheDir }),
    ).takeUsageDeltas("saw_key");
    const byKey = Object.fromEntries(
      (after.api ?? []).map((b) => [b.idempotencyKey, b.units]),
    );
    // Two distinct buckets, no cross-key merge: A=5 (not 8), B=3.
    assert.equal(after.api?.length, 2);
    assert.equal(byKey["A"], 5);
    assert.equal(byKey["B"], 3);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// End-to-end: a server that commits key A then drops the response, WHILE new
// same-event usage (key B) arrives during that in-flight POST. On the next
// flush A must dedupe (charged once) and B must commit once — never 8 units,
// never a double charge.
test("replay: committed-response-loss of A interleaved with new key B — each charged exactly once", async () => {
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
    // Offline usage: 5 units of "api" under a stable key (call it A).
    await cache.updateUsageDelta("saw_key", "api", 5, "A");

    const commitLog: Array<{ key: string; units: number }> = [];
    const recorded = new Map<string, number>(); // key -> committed units
    const bodies: Array<Record<string, unknown>> = [];
    let injectedB = false;

    const fetchImpl = async (url: string, init?: RequestInit) => {
      if (!url.endsWith("/api/v1/licenses/usage")) {
        return new Response("nf", { status: 404 });
      }
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      bodies.push(body);
      const key = String(body.idempotency_key);
      const units = Number(body.units);

      if (recorded.has(key)) {
        // Dedup: original result, no re-commit.
        return new Response(
          JSON.stringify({ status: "ok", current_usage: recorded.get(key) }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      recorded.set(key, units);
      commitLog.push({ key, units });

      // On the FIRST sighting of A: interleave NEW same-event usage (key B)
      // arriving while this POST is in flight, THEN drop the response.
      if (key === "A" && !injectedB) {
        injectedB = true;
        await cache.updateUsageDelta("saw_key", "api", 3, "B");
        throw new TypeError("fetch failed: response dropped after commit");
      }
      return new Response(
        JSON.stringify({ status: "ok", current_usage: units }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const originalFetch = globalThis.fetch;
    globalThis.fetch = fetchImpl as unknown as typeof fetch;
    try {
      // Flush 1: replays A → commits A=5, injects B, drops response → re-buffers
      // A. Buffer now holds two buckets {B:3, A:5}. Live event succeeds.
      await client.trackUsage("live", 1);
      // Flush 2: replays both buckets. A dedupes (no re-commit), B commits once.
      await client.trackUsage("live", 1);
    } finally {
      globalThis.fetch = originalFetch;
    }

    // No POST ever carried the merged total of 8 units.
    assert.equal(bodies.filter((b) => Number(b.units) === 8).length, 0);
    // Key A committed exactly once at 5 units.
    const aCommits = commitLog.filter((c) => c.key === "A");
    assert.equal(aCommits.length, 1);
    assert.equal(aCommits[0].units, 5);
    // Key B committed exactly once at 3 units — a distinct bucket.
    const bCommits = commitLog.filter((c) => c.key === "B");
    assert.equal(bCommits.length, 1);
    assert.equal(bCommits[0].units, 3);
    // Buffer fully drained.
    assert.deepEqual(await cache.takeUsageDeltas("saw_key"), {});
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});
