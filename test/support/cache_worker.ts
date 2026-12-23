/**
 * Child-process worker for the cross-process cache tests. Spawned as a separate
 * OS process by `test/cache_process.test.ts` and `test/usage_race.test.ts`, so
 * several processes hit the SAME on-disk cache at once — the only way to see a
 * unit lost between two processes.
 *
 * argv: <mode> <cacheDir> <licenseKey> <iters> [arg]
 * Prints a JSON result line to stdout for the modes that report one.
 */
import { existsSync } from "node:fs";
import { TokenCache } from "../../src/cache.js";

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function main(): Promise<void> {
  const [, , mode, cacheDir, licenseKey, itersRaw, arg] = process.argv;
  const iters = Number.parseInt(itersRaw ?? "0", 10);
  const cache = new TokenCache(cacheDir, "proc-device");

  switch (mode) {
    case "accumulate": {
      // Every process records under ONE key: the cache must sum them into one
      // bucket, exactly procs*iters units.
      for (let i = 0; i < iters; i++) {
        if (!(await cache.updateUsageDelta(licenseKey, "api_call", 1, "SHARED"))) {
          throw new Error("updateUsageDelta refused an event");
        }
      }
      break;
    }
    case "record": {
      // `iters` events, each under its own key `<arg>-<i>`, with i+1 units, so
      // a unit counted under the wrong key or counted twice shows up.
      for (let i = 0; i < iters; i++) {
        if (!(await cache.updateUsageDelta(licenseKey, "api_call", i + 1, `${arg}-${i}`))) {
          throw new Error("updateUsageDelta refused an event");
        }
      }
      break;
    }
    case "claim": {
      // A replayer: claim, "send" (report), acknowledge — until the stop file
      // `arg` appears. Reports every send as [key, units] so the test can play
      // the server, which dedupes on the key.
      const sent: Array<[string, number]> = [];
      const deadline = Date.now() + 30_000;
      for (;;) {
        const stopping = existsSync(arg) || Date.now() > deadline;
        const claimed = await cache.claimUsageDeltas(licenseKey);
        for (const [evt, buckets] of Object.entries(claimed)) {
          for (const b of buckets) {
            sent.push([b.idempotencyKey, b.units]);
            await cache.acknowledgeDelta(licenseKey, evt, b.idempotencyKey);
          }
        }
        if (stopping) break;
        await sleep(2);
      }
      process.stdout.write(JSON.stringify({ sent }));
      break;
    }
    case "take": {
      // Drain repeatedly, summing everything taken; report the total. Each
      // buffered unit must be taken by exactly one process.
      let taken = 0;
      for (let i = 0; i < iters; i++) {
        const deltas = await cache.takeUsageDeltas(licenseKey);
        for (const buckets of Object.values(deltas)) {
          for (const b of buckets) taken += b.units;
        }
        await sleep(1);
      }
      process.stdout.write(JSON.stringify({ taken }));
      break;
    }
    case "refresh": {
      // Token refreshes interleaved with usage: a refresh must never erase
      // buffered usage, and a reader must never see a half-written file.
      for (let i = 0; i < iters; i++) {
        await cache.saveToken(licenseKey, {
          token: `tok-${process.pid}-${i}`,
          features: ["pro"],
          expiresAt: "2099-01-01",
          usageDeltas: {},
          cachedAt: Date.now() / 1000,
        });
        await cache.updateUsageDelta(licenseKey, "api_call", 1, "SHARED");
      }
      break;
    }
    case "invalidate": {
      for (let i = 0; i < iters; i++) {
        await cache.invalidate(licenseKey);
        await sleep(1);
      }
      break;
    }
    default:
      throw new Error(`unknown worker mode: ${mode}`);
  }
}

main().catch((err) => {
  process.stderr.write(String(err?.stack ?? err));
  process.exit(1);
});
