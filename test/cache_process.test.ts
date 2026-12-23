/**
 * Cross-PROCESS cache tests: several real OS processes hammer the
 * SAME on-disk cache, and nothing recorded may be lost, counted twice, or read
 * half-written. The cache holds no lock — every write is a temp file renamed
 * into place and every usage event is a file of its own — so these totals hold
 * because two processes never rewrite the same file.
 *
 * Each worker is a separate `node --import tsx test/support/cache_worker.ts`
 * process. The race against a paused writer and against two replayers is in
 * `test/usage_race.test.ts`.
 *
 * Run with:
 *   npx tsx --test test/cache_process.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { TokenCache } from "../src/cache.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER = join(HERE, "support", "cache_worker.ts");
const DEVICE = "proc-device";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-proc-"));
}

interface WorkerResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

function runWorker(args: string[], env: NodeJS.ProcessEnv = {}): Promise<WorkerResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", WORKER, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += String(d)));
    child.stderr.on("data", (d) => (stderr += String(d)));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

function seed(cacheDir: string, licenseKey: string): Promise<void> {
  const cache = new TokenCache(cacheDir, DEVICE);
  return cache.saveToken(licenseKey, {
    token: "seed",
    features: [],
    expiresAt: "2099-01-01",
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
  });
}

// Give child processes room: node+tsx cold start is ~hundreds of ms each.
const OPTS = { timeout: 60_000 };

test("cross-process delta accumulation loses no update", OPTS, async () => {
  const cacheDir = makeCacheDir();
  const key = "ACCUMULATE-KEY";
  try {
    await seed(cacheDir, key);
    const procs = 3;
    const iters = 40;
    const results = await Promise.all(
      Array.from({ length: procs }, () =>
        runWorker(["accumulate", cacheDir, key, String(iters)]),
      ),
    );
    for (const r of results) {
      assert.equal(r.code, 0, `worker failed: ${r.stderr}`);
    }
    const cache = new TokenCache(cacheDir, DEVICE);
    const loaded = await cache.loadToken(key, 72);
    assert.notEqual(loaded, null, "cache entry vanished after concurrent bumps");
    const buckets = loaded?.usageDeltas?.api_call ?? [];
    const total = buckets.reduce((s, b) => s + b.units, 0);
    // All bumps used one shared key → one bucket, exact total (no lost event).
    assert.equal(buckets.length, 1);
    assert.equal(total, procs * iters);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("cross-process take-and-clear conserves every unit (no loss / no duplication)", OPTS, async () => {
  const cacheDir = makeCacheDir();
  const key = "TAKE-KEY";
  try {
    await seed(cacheDir, key);
    const bumpers = 3;
    const iters = 40;
    const taker = runWorker(["take", cacheDir, key, "60"]);
    const bumps = Array.from({ length: bumpers }, () =>
      runWorker(["accumulate", cacheDir, key, String(iters)]),
    );
    const [takerRes, ...bumpRes] = await Promise.all([taker, ...bumps]);
    for (const r of bumpRes) {
      assert.equal(r.code, 0, `bumper failed: ${r.stderr}`);
    }
    assert.equal(takerRes.code, 0, `taker failed: ${takerRes.stderr}`);

    const taken = (JSON.parse(takerRes.stdout || "{}") as { taken?: number }).taken ?? 0;
    // Whatever the taker did not drain must remain on disk — a final drain
    // collects it. taken + residual == total bumped, with no double count.
    const cache = new TokenCache(cacheDir, DEVICE);
    const residualDeltas = await cache.takeUsageDeltas(key);
    let residual = 0;
    for (const buckets of Object.values(residualDeltas)) {
      for (const b of buckets) residual += b.units;
    }
    assert.equal(taken + residual, bumpers * iters);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("cross-process token refresh preserves buffered deltas (no partial read)", OPTS, async () => {
  const cacheDir = makeCacheDir();
  const key = "REFRESH-KEY";
  try {
    await seed(cacheDir, key);
    const procs = 3;
    const iters = 30;
    const results = await Promise.all(
      Array.from({ length: procs }, () =>
        runWorker(["refresh", cacheDir, key, String(iters)]),
      ),
    );
    for (const r of results) {
      assert.equal(r.code, 0, `worker failed: ${r.stderr}`);
    }
    const cache = new TokenCache(cacheDir, DEVICE);
    const loaded = await cache.loadToken(key, 72);
    // Entry is intact (never a corrupt/partial read → unseal would have nulled
    // it and the deltas would be gone).
    assert.notEqual(loaded, null);
    const buckets = loaded?.usageDeltas?.api_call ?? [];
    const total = buckets.reduce((s, b) => s + b.units, 0);
    // Every bump survived the interleaved token refreshes (usage is not in
    // the token entry, so a refresh cannot erase it). One shared key → one
    // bucket.
    assert.equal(buckets.length, 1);
    assert.equal(total, procs * iters);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("cross-process invalidation stays consistent under concurrent writes", OPTS, async () => {
  const cacheDir = makeCacheDir();
  const key = "INVALIDATE-KEY";
  try {
    await seed(cacheDir, key);
    const results = await Promise.all([
      runWorker(["invalidate", cacheDir, key, "30"]),
      runWorker(["accumulate", cacheDir, key, "40"]),
      runWorker(["accumulate", cacheDir, key, "40"]),
    ]);
    for (const r of results) {
      assert.equal(r.code, 0, `worker failed: ${r.stderr}`);
    }
    // Final state must be CONSISTENT: either the entry is gone (an invalidate
    // won the race) or it is a fully-valid entry (never a partial/torn read).
    const cache = new TokenCache(cacheDir, DEVICE);
    const loaded = await cache.loadToken(key, 72);
    if (loaded != null) {
      assert.equal(typeof loaded.token, "string");
      assert.ok(Array.isArray(loaded.usageDeltas?.api_call ?? []));
    }
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});
