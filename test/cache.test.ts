/**
 * Tests for the file-based token cache: filesystem permissions,
 * offline usage replay-and-clear + buffer bounding, multi-bucket per
 * idempotency key. All cache I/O is async and lock-free.
 *
 * Run with:
 *   npx tsx --test test/cache.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { TokenCache } from "../src/cache.js";
import type { CachedToken } from "../src/types.js";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-cache-"));
}

function makeToken(overrides: Partial<CachedToken> = {}): CachedToken {
  return {
    token: "tok_abc",
    features: ["pro"],
    expiresAt: "2099-01-01",
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
    ...overrides,
  };
}

const isWindows = process.platform === "win32";

test("cache file is 0600 and dir is 0700 (POSIX)", { skip: isWindows }, async () => {
  const root = makeCacheDir();
  const cacheDir = join(root, "cache");
  try {
    const cache = new TokenCache(cacheDir, "test-device");
    await cache.saveToken("key1", makeToken());

    const dirMode = statSync(cacheDir).mode & 0o777;
    assert.equal(dirMode, 0o700);

    const filePath = (cache as unknown as { cacheFile: (k: string) => string }).cacheFile("key1");
    const fileMode = statSync(filePath).mode & 0o777;
    assert.equal(fileMode, 0o600);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("takeUsageDeltas returns and clears buffered deltas", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    await cache.saveToken("key1", makeToken());
    await cache.updateUsageDelta("key1", "api_call", 3);
    await cache.updateUsageDelta("key1", "export", 1);

    const taken = await cache.takeUsageDeltas("key1");
    // Each event type is a LIST of buckets; one bucket each here.
    assert.equal(taken.api_call?.length, 1);
    assert.equal(taken.export?.length, 1);
    assert.equal(taken.api_call?.[0].units, 3);
    assert.equal(taken.export?.[0].units, 1);
    // Each bucket carries a stable idempotency key; distinct deltas → distinct keys.
    assert.equal(typeof taken.api_call?.[0].idempotencyKey, "string");
    assert.equal(typeof taken.export?.[0].idempotencyKey, "string");
    assert.notEqual(taken.api_call?.[0].idempotencyKey, taken.export?.[0].idempotencyKey);

    // Cleared after take; token still loads.
    assert.deepEqual(await cache.takeUsageDeltas("key1"), {});
    const loaded = await cache.loadToken("key1", 1);
    assert.notEqual(loaded, null);
    assert.deepEqual(loaded?.usageDeltas, {});
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("takeUsageDeltas on missing/empty returns {}", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    assert.deepEqual(await cache.takeUsageDeltas("missing"), {});
    await cache.saveToken("key1", makeToken());
    assert.deepEqual(await cache.takeUsageDeltas("key1"), {});
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("offline usage buffer is bounded", async () => {
  const root = makeCacheDir();
  const prev = process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS;
  process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS = "3";
  try {
    const cache = new TokenCache(root, "test-device");
    await cache.saveToken("key1", makeToken());
    for (let i = 0; i < 10; i++) {
      await cache.updateUsageDelta("key1", `evt_${i}`, 1);
    }
    const loaded = await cache.loadToken("key1", 1);
    assert.equal(Object.keys(loaded?.usageDeltas ?? {}).length, 3);

    // Known event types still accumulate past the cap.
    const first = Object.keys(loaded?.usageDeltas ?? {}).sort()[0];
    assert.equal(loaded?.usageDeltas?.[first]?.length, 1);
    const keyBefore = loaded?.usageDeltas?.[first]?.[0].idempotencyKey as string;

    // Same-key re-buffer accumulates into the existing bucket (still one bucket).
    await cache.updateUsageDelta("key1", first, 5, keyBefore);
    let after = await cache.loadToken("key1", 1);
    assert.equal(after?.usageDeltas?.[first]?.length, 1);
    assert.equal(after?.usageDeltas?.[first]?.[0].units, 6);
    assert.equal(after?.usageDeltas?.[first]?.[0].idempotencyKey, keyBefore);

    // A DIFFERENT key appends a distinct bucket — units are never merged.
    await cache.updateUsageDelta("key1", first, 2, "distinct-key");
    after = await cache.loadToken("key1", 1);
    assert.equal(after?.usageDeltas?.[first]?.length, 2);
    const byKey = Object.fromEntries(
      (after?.usageDeltas?.[first] ?? []).map((b) => [b.idempotencyKey, b.units]),
    );
    assert.equal(byKey[keyBefore], 6);
    assert.equal(byKey["distinct-key"], 2);
  } finally {
    if (prev === undefined) {
      delete process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS;
    } else {
      process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS = prev;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

// Sanity: cache file is actually written.
test("saveToken writes a file", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    await cache.saveToken("key1", makeToken());
    const filePath = (cache as unknown as { cacheFile: (k: string) => string }).cacheFile("key1");
    assert.ok(existsSync(filePath));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
