/**
 * Offline usage under real concurrency: several OS processes recording and
 * replaying the same licence's usage at once.
 *
 * The buffer used to be one file guarded by a lock file that was reclaimed when
 * it looked old. A process paused inside it — a GC pause, a suspended laptop, a
 * slow disk — had its lock taken while it was still writing, and its write then
 * erased what the others had recorded meanwhile. There is no lock any more:
 * every event is its own file, published by an atomic rename and claimed by
 * one, so the operating system decides each race and nobody waits on anybody.
 *
 * The test plays the server: it keeps the FIRST units it sees for each
 * idempotency key, as the engine does with UNIQUE(license_id, idempotency_key).
 * A key sent twice is allowed — re-sending in-flight usage is how a crash is
 * survived — but only with the same units every time.
 *
 * Run with:
 *   npx tsx --test test/usage_race.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { TokenCache } from "../src/cache.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER = join(HERE, "support", "cache_worker.ts");
const DEVICE = "proc-device";
const OPTS = { timeout: 90_000 };

/** Seam in `src/cache.ts`: stall between writing an event and publishing it. */
const PAUSE = "SAWABONA_CACHE_TEST_PUBLISH_DELAY_MS";

interface Run {
  stdout: string;
  finishedAt: number;
}

function worker(args: string[], env: NodeJS.ProcessEnv = {}): Promise<Run> {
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
    child.on("close", (code) => {
      if (code !== 0) reject(new Error(`worker ${args[0]} exited ${code}: ${stderr}`));
      else resolve({ stdout, finishedAt: Date.now() });
    });
  });
}

/** What a `record <prefix> <n>` worker writes: key `<prefix>-<i>` carries i+1 units. */
function expected(prefix: string, n: number, into: Map<string, number>): void {
  for (let i = 0; i < n; i++) into.set(`${prefix}-${i}`, i + 1);
}

/** The server: first units per key win; a repeat must carry the same units. */
function serve(sends: Array<[string, number]>, server: Map<string, number>): void {
  for (const [key, units] of sends) {
    const seen = server.get(key);
    if (seen === undefined) server.set(key, units);
    else assert.equal(units, seen, `key ${key} was sent with ${seen} then ${units} units`);
  }
}

async function drain(cache: TokenCache, lic: string): Promise<Array<[string, number]>> {
  const sent: Array<[string, number]> = [];
  const claimed = await cache.claimUsageDeltas(lic);
  for (const [evt, buckets] of Object.entries(claimed)) {
    for (const b of buckets) {
      sent.push([b.idempotencyKey, b.units]);
      await cache.acknowledgeDelta(lic, evt, b.idempotencyKey);
    }
  }
  return sent;
}

test(
  "writers, a writer paused mid-write and two racing replayers lose no unit",
  OPTS,
  async () => {
    const dir = mkdtempSync(join(tmpdir(), "sawabona-ts-usagerace-"));
    const lic = "RACE-LICENCE";
    const stop = join(dir, "stop");
    try {
      const want = new Map<string, number>();
      const writers: Array<Promise<Run>> = [];
      for (const prefix of ["W0", "W1", "W2", "W3"]) {
        expected(prefix, 40, want);
        writers.push(worker(["record", dir, lic, "40", prefix]));
      }
      // Paused far longer than every other process takes to finish.
      expected("PAUSED", 2, want);
      writers.push(worker(["record", dir, lic, "2", "PAUSED"], { [PAUSE]: "2500" }));

      const claimers = [
        worker(["claim", dir, lic, "0", stop]),
        worker(["claim", dir, lic, "0", stop]),
      ];
      await Promise.all(writers);
      writeFileSync(stop, "");
      const replays = await Promise.all(claimers);

      const server = new Map<string, number>();
      for (const r of replays) {
        serve((JSON.parse(r.stdout) as { sent: Array<[string, number]> }).sent, server);
      }
      const cache = new TokenCache(dir, DEVICE);
      serve(await drain(cache, lic), server);

      assert.deepEqual(
        [...want.keys()].filter((k) => !server.has(k)),
        [],
        "recorded usage never reached the server",
      );
      for (const [key, units] of want) assert.equal(server.get(key), units, `units of ${key}`);
      assert.equal(server.size, want.size, "the server received a key nobody recorded");
      assert.deepEqual(await cache.claimUsageDeltas(lic), {}, "usage left behind after the drain");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test("a writer paused mid-write blocks no other process", OPTS, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sawabona-ts-usagerace-"));
  const lic = "PAUSE-LICENCE";
  try {
    const started = Date.now();
    const paused = worker(["record", dir, lic, "1", "SLOW"], { [PAUSE]: "4000" });
    // Let the slow writer get inside its write first.
    await new Promise((r) => setTimeout(r, 1_500));
    const fast = await worker(["record", dir, lic, "20", "FAST"]);
    const slow = await paused;

    assert.ok(
      fast.finishedAt < slow.finishedAt,
      `the fast writer waited for the paused one (${fast.finishedAt - started}ms)`,
    );
    const loaded = await new TokenCache(dir, DEVICE).loadToken(lic, 72);
    // Never validated, so there is no token — the usage is still recorded.
    assert.equal(loaded, null);
    const cache = new TokenCache(dir, DEVICE);
    const server = new Map<string, number>();
    serve(await drain(cache, lic), server);
    const want = new Map<string, number>();
    expected("SLOW", 1, want);
    expected("FAST", 20, want);
    assert.deepEqual(server, want);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
