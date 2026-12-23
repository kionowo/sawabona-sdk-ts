/**
 * Offline usage must be recorded before it is called recorded.
 *
 * `trackUsage` answered "offline — usage tracked locally" whenever the server
 * could not be reached, without looking at whether anything had been written.
 * And the write had ways to do nothing quietly: the buffer lived INSIDE the
 * cached token entry, so a licence that had never validated had nowhere to put
 * an event and `updateUsageDelta` returned; every failure ended in a `catch {}`
 * commented "Silently fail".
 *
 * Run with:
 *   npx tsx --test test/spool.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { TokenCache } from "../src/cache.js";
import type { CachedToken } from "../src/types.js";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-spool-"));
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

test("an event is recorded before any token exists", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    // Nothing has ever validated: this is the case that used to be dropped.
    assert.equal(await cache.updateUsageDelta("never-validated", "api_call", 3), true);

    const taken = await cache.takeUsageDeltas("never-validated");
    assert.equal(taken["api_call"]?.length, 1);
    assert.equal(taken["api_call"][0].units, 3);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a stale entry does not stop an event being recorded", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    await cache.saveToken("key1", makeToken({ cachedAt: Date.now() / 1000 - 7200 }));
    assert.equal(await cache.loadToken("key1", 1), null); // stale

    assert.equal(await cache.updateUsageDelta("key1", "api_call", 2), true);
    const taken = await cache.takeUsageDeltas("key1");
    assert.equal(taken["api_call"][0].units, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("an unwritable cache directory is reported", { skip: isWindows }, async () => {
  // Closing the cache directory proves nothing — the cache recreates it and
  // re-applies 0700 on every lock, and it owns it. The PARENT is closed here,
  // before the cache directory exists, so it cannot be created at all.
  const root = makeCacheDir();
  const parent = join(root, "closed");
  mkdirSync(parent, { mode: 0o500 });
  try {
    const walled = new TokenCache(join(parent, "cache"), "test-device");
    assert.equal(await walled.updateUsageDelta("key1", "api_call", 1), false);
  } finally {
    chmodSync(parent, 0o700);
    rmSync(root, { recursive: true, force: true });
  }
});

test("a full buffer is reported, not silently dropped", async () => {
  const root = makeCacheDir();
  const previous = process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS;
  process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS = "2";
  try {
    const cache = new TokenCache(root, "test-device");
    assert.equal(await cache.updateUsageDelta("key1", "a", 1), true);
    assert.equal(await cache.updateUsageDelta("key1", "b", 1), true);
    // A third event type does not fit, and the caller is told so.
    assert.equal(await cache.updateUsageDelta("key1", "c", 1), false);
  } finally {
    if (previous === undefined) delete process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS;
    else process.env.SAWABONA_OFFLINE_USAGE_MAX_EVENTS = previous;
    rmSync(root, { recursive: true, force: true });
  }
});

test("a quantity that is not a finite number is refused, not stored", async () => {
  // JSON writes NaN and Infinity as null: a bucket no replay could send and no
  // quota could sum, recorded as if it were safe.
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    assert.equal(await cache.updateUsageDelta("key1", "api_call", Number.NaN), false);
    assert.equal(await cache.updateUsageDelta("key1", "api_call", Infinity), false);
    assert.deepEqual(await cache.takeUsageDeltas("key1"), {});
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("deltas an older version left inside the entry are still drained", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    // What an installation upgraded from the previous version looks like.
    await cache.saveToken(
      "key1",
      makeToken({ usageDeltas: { api_call: [{ units: 7, idempotencyKey: "legacy" }] } }),
    );
    assert.equal(await cache.updateUsageDelta("key1", "api_call", 2, "fresh"), true);

    const taken = await cache.takeUsageDeltas("key1");
    const total = (taken["api_call"] ?? []).reduce((n, b) => n + b.units, 0);
    assert.equal(total, 9, "an upgrade stranded buffered units");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("invalidating a licence drops its buffered usage", async () => {
  const root = makeCacheDir();
  try {
    const cache = new TokenCache(root, "test-device");
    await cache.updateUsageDelta("key1", "api_call", 4);
    await cache.invalidate("key1");
    assert.deepEqual(await cache.takeUsageDeltas("key1"), {});
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
