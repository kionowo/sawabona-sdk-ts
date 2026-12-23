/**
 * Usage written by the previous version is moved into per-event files, and
 * nothing is lost or counted twice on the way.
 *
 * The previous version kept all of a licence's usage in one sealed spool
 * (`license_<hash>.usage.json`: buffered `usageDeltas` and claimed `inFlight`),
 * and a version before that kept it inside the token entry. Both are migrated
 * the first time they are seen: the spool is renamed to a `….migrating` name
 * (one winner), exploded into event files, and removed. A crashed migration
 * leaves that file behind and the next one redoes it; an event's file name is
 * derived from its content, so redoing writes the same files again.
 *
 * Run with:
 *   npx tsx --test test/usage_migration.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { hostname, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { TokenCache } from "../src/cache.js";
import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";
import { sha256Hex } from "../src/crypto.js";
import { licenseKeyDigest } from "../src/entitlement.js";
import { interceptFs } from "./support/fs_seam.js";
import type { UsageBucket } from "../src/types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER = join(HERE, "support", "cache_worker.ts");
const DEVICE = "proc-device";
const LIC = "MIGRATE-LICENCE";

type Deltas = Record<string, UsageBucket[]>;

interface Internals {
  seal(data: object): object;
  spoolFile(k: string): string;
  cacheFile(k: string): string;
}

function internals(cache: TokenCache): Internals {
  return cache as unknown as Internals;
}

/** Write a spool exactly as the previous version did. */
function writeLegacySpool(cache: TokenCache, usageDeltas: Deltas, inFlight: Deltas = {}): string {
  const spool = internals(cache).spoolFile(LIC);
  writeFileSync(spool, JSON.stringify(internals(cache).seal({ usageDeltas, inFlight })));
  return spool;
}

function makeDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-migrate-"));
}

/** Claim and acknowledge everything, as the server would see it: [key, units] per send. */
async function drain(cache: TokenCache): Promise<Array<[string, string, number]>> {
  const sent: Array<[string, string, number]> = [];
  for (const [evt, buckets] of Object.entries(await cache.claimUsageDeltas(LIC))) {
    for (const b of buckets) {
      sent.push([evt, b.idempotencyKey, b.units]);
      await cache.acknowledgeDelta(LIC, evt, b.idempotencyKey);
    }
  }
  return sent.sort();
}

function migratingFiles(dir: string): string[] {
  return readdirSync(dir).filter((n) => n.endsWith(".migrating"));
}

test("a legacy spool is migrated: buffered and in-flight, in-flight first", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    const spool = writeLegacySpool(
      cache,
      { api_call: [{ units: 3, idempotencyKey: "buffered-a" }] },
      { api_call: [{ units: 5, idempotencyKey: "inflight-b" }], export: [{ units: 1, idempotencyKey: "inflight-c" }] },
    );

    const claimed = await cache.claimUsageDeltas(LIC);
    assert.deepEqual(claimed.api_call, [
      { units: 5, idempotencyKey: "inflight-b" },
      { units: 3, idempotencyKey: "buffered-a" },
    ]);
    assert.deepEqual(claimed.export, [{ units: 1, idempotencyKey: "inflight-c" }]);
    assert.equal(existsSync(spool), false, "the legacy spool was left in place");
    assert.deepEqual(migratingFiles(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("migrated usage counts towards the quota before any replay", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    await cache.saveToken(LIC, {
      token: "t",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });
    writeLegacySpool(
      cache,
      { api_call: [{ units: 3, idempotencyKey: "a" }] },
      { api_call: [{ units: 4, idempotencyKey: "b" }] },
    );
    const loaded = await cache.loadToken(LIC, 72);
    const total = (loaded?.usageDeltas.api_call ?? []).reduce((n, b) => n + b.units, 0);
    assert.equal(total, 7);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a migration that crashed before writing anything is redone", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    const spool = writeLegacySpool(cache, { api_call: [{ units: 2, idempotencyKey: "k1" }] }, {
      api_call: [{ units: 6, idempotencyKey: "k2" }],
    });
    // The migrator renamed the spool and died.
    const left = `${spool}.0f0e0d0c-crashed.migrating`;
    writeFileSync(left, readFileSync(spool));
    rmSync(spool);

    assert.deepEqual(await drain(cache), [
      ["api_call", "k1", 2],
      ["api_call", "k2", 6],
    ]);
    assert.deepEqual(migratingFiles(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a migration that crashed after writing its files is redone without counting twice", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    const spool = writeLegacySpool(cache, { api_call: [{ units: 2, idempotencyKey: "k1" }] }, {
      api_call: [{ units: 6, idempotencyKey: "k2" }],
    });
    const original = readFileSync(spool);
    // Migrate fully, then put the claimed spool back: the state a migrator
    // leaves when it dies between writing the event files and removing it.
    await cache.loadToken(LIC, 72);
    assert.equal(existsSync(spool), false);
    writeFileSync(`${spool}.0f0e0d0c-crashed.migrating`, original);

    assert.deepEqual(await drain(cache), [
      ["api_call", "k1", 2],
      ["api_call", "k2", 6],
    ]);
    assert.deepEqual(migratingFiles(dir), []);
    assert.deepEqual(await cache.claimUsageDeltas(LIC), {});
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a spool the previous version writes again after the migration loses nothing", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    writeLegacySpool(cache, { api_call: [{ units: 3, idempotencyKey: "A" }] });
    await cache.loadToken(LIC, 72); // migrated

    // A process on the previous version had read the spool before it was
    // taken; it now writes it back with its own new event added.
    writeLegacySpool(cache, {
      api_call: [
        { units: 3, idempotencyKey: "A" },
        { units: 2, idempotencyKey: "B" },
      ],
    });

    // A is not doubled; B is not lost.
    assert.deepEqual(await drain(cache), [
      ["api_call", "A", 3],
      ["api_call", "B", 2],
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("deltas inside the token entry are moved out and the token kept", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    // What an entry written before the spool existed looks like.
    await cache.saveToken(LIC, {
      token: "legacy-token",
      features: ["pro"],
      expiresAt: "2099-01-01",
      usageDeltas: { api_call: [{ units: 7, idempotencyKey: "in-entry" }] },
      cachedAt: Date.now() / 1000,
    });
    assert.deepEqual(await drain(cache), [["api_call", "in-entry", 7]]);

    const loaded = await cache.loadToken(LIC, 72);
    assert.equal(loaded?.token, "legacy-token");
    assert.deepEqual(loaded?.usageDeltas, {}, "the drained deltas came back");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("several processes migrating one spool at once count each event once", { timeout: 60_000 }, async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    const want = new Map<string, number>();
    const buffered: UsageBucket[] = [];
    for (let i = 0; i < 30; i++) {
      buffered.push({ units: i + 1, idempotencyKey: `legacy-${i}` });
      want.set(`legacy-${i}`, i + 1);
    }
    writeLegacySpool(cache, { api_call: buffered });
    const stop = join(dir, "stop");
    writeFileSync(stop, ""); // one claim round each

    const runs = await Promise.all(
      [0, 1, 2].map(
        () =>
          new Promise<string>((resolve, reject) => {
            const child = spawn(
              process.execPath,
              ["--import", "tsx", WORKER, "claim", dir, LIC, "0", stop],
              { stdio: ["ignore", "pipe", "pipe"] },
            );
            let out = "";
            let err = "";
            child.stdout.on("data", (d) => (out += String(d)));
            child.stderr.on("data", (d) => (err += String(d)));
            child.on("error", reject);
            child.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(err))));
          }),
      ),
    );

    const server = new Map<string, number>();
    const sends = runs.flatMap((r) => (JSON.parse(r) as { sent: Array<[string, number]> }).sent);
    for (const [, key, units] of (await drain(cache)).map(([e, k, u]) => [e, k, u] as const)) {
      sends.push([key, units]);
    }
    for (const [key, units] of sends) {
      const seen = server.get(key);
      if (seen === undefined) server.set(key, units);
      else assert.equal(units, seen, `${key} sent with ${seen} then ${units} units`);
    }
    assert.deepEqual(server, want);
    assert.deepEqual(
      readdirSync(dir).filter((n) => n.startsWith(basename(internals(cache).spoolFile(LIC)))),
      [],
      "a spool or a migration file was left behind",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Migrating deltas out of the token entry never puts an older token back.
//
// The migration read the entry, moved its deltas out, compared the entry with
// what it had read and, when equal, wrote it back without the deltas. The
// compare and the write were two operations: a token another process published
// between them was overwritten by the older one. The entry is now never written
// by the migration at all.
// ---------------------------------------------------------------------------

function legacyEntry(token: string, deltas: Deltas): Parameters<TokenCache["saveToken"]>[1] {
  return {
    token,
    features: ["pro"],
    expiresAt: "2099-01-01",
    usageDeltas: deltas,
    cachedAt: Date.now() / 1000,
  };
}

test("a token saved while the entry is being migrated is not overwritten", async () => {
  const dir = makeDir();
  const cache = new TokenCache(dir, DEVICE);
  const entry = internals(cache).cacheFile(LIC);
  let migrating = false;
  let pausedAtWrite = false;
  // Pause the migrator just before it publishes anything onto the entry —
  // i.e. after its comparison — and let another writer save a newer token.
  const restore = interceptFs("rename", (original) => async (from: string, to: string) => {
    if (migrating && to === entry && !pausedAtWrite) {
      pausedAtWrite = true;
      migrating = false;
      await new TokenCache(dir, DEVICE).saveToken(LIC, legacyEntry("newer", {}));
      migrating = true;
    }
    return original(from, to);
  });
  try {
    await cache.saveToken(LIC, legacyEntry("older", { api_call: [{ units: 7, idempotencyKey: "in-entry" }] }));
    migrating = true;
    const claimed = await cache.claimUsageDeltas(LIC); // migrates first
    migrating = false;
    assert.deepEqual(claimed.api_call, [{ units: 7, idempotencyKey: "in-entry" }]);
    if (!pausedAtWrite) {
      // Nothing to pause: the migration does not write the entry. The newer
      // token arrives after it instead, and must survive the next migration.
      await new TokenCache(dir, DEVICE).saveToken(LIC, legacyEntry("newer", {}));
    }
    assert.equal((await cache.loadToken(LIC, 72))?.token, "newer", "an older token was put back");
    assert.equal(pausedAtWrite, false, "the migration rewrote the token entry");
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("deltas migrated out of the entry are not imported again once acknowledged", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    await cache.saveToken(LIC, legacyEntry("legacy", { api_call: [{ units: 7, idempotencyKey: "in-entry" }] }));
    assert.deepEqual(await drain(cache), [["api_call", "in-entry", 7]]);

    // The entry still carries the deltas (the migration does not rewrite it),
    // and a second process reading it must not import them again.
    const other = new TokenCache(dir, DEVICE);
    assert.deepEqual(await other.claimUsageDeltas(LIC), {});
    assert.deepEqual((await other.loadToken(LIC, 72))?.usageDeltas, {});
    assert.equal((await other.loadToken(LIC, 72))?.token, "legacy");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("events left in the previous version's buffered/inflight directories are migrated, in-flight first", async () => {
  const dir = makeDir();
  try {
    const cache = new TokenCache(dir, DEVICE);
    const priv = cache as unknown as {
      cacheFile(k: string): string;
      seal(d: object): object;
      eventName(e: string, k: string, u: string): string;
    };
    const root = priv.cacheFile(LIC).replace(/\.json$/, ".events");
    const put = (sub: string, key: string, units: number): void => {
      mkdirSync(join(root, sub), { recursive: true });
      writeFileSync(
        join(root, sub, priv.eventName("api_call", key, `u-${key}`)),
        JSON.stringify(priv.seal({ eventType: "api_call", units, idempotencyKey: key })),
      );
    };
    put("buffered", "was-buffered", 2);
    put("inflight", "was-inflight", 5);

    const loaded = await cache.loadToken(LIC, 72); // no token yet: migrates anyway
    assert.equal(loaded, null);
    assert.equal(existsSync(root), false, "the previous layout was left behind");
    assert.deepEqual((await cache.claimUsageDeltas(LIC)).api_call, [
      { units: 5, idempotencyKey: "was-inflight" },
      { units: 2, idempotencyKey: "was-buffered" },
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// A quota check counts usage that is still on its way out of an earlier
// format, instead of refusing.
//
// The quota used to answer "no" whenever a spool, a `….migrating` file or an
// event of the previous layout was on disk after its own migration attempt. So
// it answered "no" for as long as another process was migrating, while an older
// SDK kept writing its spool, and — since migration errors are swallowed —
// forever for a `….migrating` file that kept failing to explode.
//
// Usage only moves forward: spool → `….migrating` → `events/` (and the previous
// layout's `buffered/`/`inflight/` → `events/` by rename, under the same name).
// The count reads the stages in that order and keeps one copy per event name,
// so a bucket in transit is seen at least once and counted at most once.
// ---------------------------------------------------------------------------

const Q_SLUG = "test-product";
const Q_KID = "ed25519-quota-1";
const Q_LICENCE_ID = "44444444-4444-4444-4444-444444444444";
const Q_DEVICE = sha256Hex(Buffer.from(`${Q_SLUG}:${hostname()}`));
const Q_LIMIT = 100;

/** A signed entitlement allowing `Q_LIMIT` api calls, and the key that verifies it. */
function signedLimit(): { envelope: unknown; pubB64: string } {
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(
    JSON.stringify({
      schema_version: 1,
      token_type: "entitlement_v1",
      kid: Q_KID,
      license_id: Q_LICENCE_ID,
      tenant_id: "tenant-abc",
      product_slug: Q_SLUG,
      plan: "pro",
      plan_name: "Pro Plan",
      features: ["pro"],
      jti: "jti-quota",
      iat: now,
      nbf: now,
      exp: now + 3600,
      device_hash: Q_DEVICE,
      challenge_nonce: "ch-quota",
      license_key_digest: licenseKeyDigest(LIC),
      entitlements: { features: ["pro"], limits: { api_calls_month: Q_LIMIT } },
    }),
  );
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  return {
    envelope: {
      schema_version: 1,
      kid: Q_KID,
      payload_b64: payload.toString("base64"),
      signature: edSign(null, payload, privateKey).toString("base64"),
    },
    pubB64: spki.subarray(spki.length - 32).toString("base64"),
  };
}

/** A cached, signed entry for `LIC`, and a client reading it. */
async function quotaSetup(dir: string, inEntry: Deltas = {}): Promise<{ client: LicenseClient; cache: TokenCache }> {
  const { envelope, pubB64 } = signedLimit();
  const cache = new TokenCache(dir, Q_DEVICE);
  await cache.saveToken(LIC, {
    token: "t",
    features: ["pro"],
    expiresAt: "2099-01-01",
    usageDeltas: inEntry,
    cachedAt: Date.now() / 1000,
    signedEntitlement: envelope as never,
    licenseId: Q_LICENCE_ID,
  });
  const client = devClient("https://license.example.com", LIC, Q_SLUG, {
    cacheDir: dir,
    retryAttempts: 1,
    trustedKeys: { [Q_KID]: pubB64 },
  });
  return { client, cache };
}

/** Units `loadToken` reports for api_call. */
async function counted(cache: TokenCache): Promise<number> {
  const loaded = await cache.loadToken(LIC, 72);
  return (loaded?.usageDeltas.api_call ?? []).reduce((n, b) => n + b.units, 0);
}

/** A promise that resolves when `open()` is called. */
function gate(): { wait: Promise<void>; open: () => void } {
  let open = (): void => undefined;
  const wait = new Promise<void>((resolve) => (open = resolve));
  return { wait, open };
}

interface Midway {
  /** What an older SDK puts on disk while the reader is checking. */
  stage: (cache: TokenCache) => void;
  /** Where the migrator stops: after a rename, or before an unlink, matching this. */
  pause?: { after?: (from: string, to: string) => boolean; before?: (target: string) => boolean };
}

/**
 * Run `read` while usage is half-way out of an earlier format.
 *
 * The reader is stopped just after its own migration attempt — when it reads
 * the token entry for the first time, which every version of the cache does
 * after migrating the spool and the previous layout. At that moment an older
 * SDK writes its usage (`stage`) and another process starts migrating it and
 * stops at `pause`. The reader then counts, and only after that does the
 * migrator finish.
 */
async function whileMigrating<T>(
  dir: string,
  midway: Midway,
  read: () => Promise<T>,
): Promise<{ result: T; paused: boolean }> {
  const migrator = new TokenCache(dir, Q_DEVICE);
  const entry = internals(migrator).cacheFile(LIC);
  const reachedPause = gate();
  const release = gate();
  let triggered = false;
  let armed = false;
  let paused = false;
  let migration: Promise<unknown> = Promise.resolve();
  const stop = async (): Promise<void> => {
    armed = false;
    paused = true;
    reachedPause.open();
    await release.wait;
  };

  const restoreRead = interceptFs("readFile", (original) => async (p: string, ...rest: unknown[]) => {
    if (!triggered && p === entry) {
      triggered = true;
      midway.stage(migrator);
      if (midway.pause != null) {
        armed = true;
        // The migrator reads the entry too; `triggered` lets it through.
        migration = migrator.loadToken(LIC, 72, { usage: false });
        await Promise.race([reachedPause.wait, migration]);
      }
    }
    return original(p, ...rest);
  });
  const restoreRename = interceptFs("rename", (original) => async (from: string, to: string) => {
    const out = await original(from, to);
    if (armed && midway.pause?.after?.(String(from), String(to))) await stop();
    return out;
  });
  const restoreUnlink = interceptFs("unlink", (original) => async (target: string) => {
    if (armed && midway.pause?.before?.(String(target))) await stop();
    return original(target);
  });
  try {
    const result = await read();
    release.open();
    await migration;
    return { result, paused };
  } finally {
    release.open();
    restoreRead();
    restoreRename();
    restoreUnlink();
  }
}

/** Every unit an older SDK left: 10, buffered and in flight. */
const LEGACY_BUFFERED: Deltas = {
  api_call: [
    { units: 2, idempotencyKey: "old-a" },
    { units: 3, idempotencyKey: "old-b" },
  ],
};
const LEGACY_INFLIGHT: Deltas = { api_call: [{ units: 5, idempotencyKey: "old-c" }] };
const LEGACY_UNITS = 10;

const isEventFile = (to: string): boolean => /[\\/]events[\\/][0-9a-f]{16}\./.test(to) && !to.includes(".events");

/** Pause points of a spool migration: taken, partly exploded, fully exploded. */
function spoolPauses(): Array<[string, Midway["pause"]]> {
  let written = 0;
  return [
    ["after the spool is renamed", { after: (_f, to) => to.endsWith(".migrating") }],
    ["after one event file is written", { after: (_f, to) => isEventFile(to) && ++written === 1 }],
    ["before the .migrating file is removed", { before: (t) => t.endsWith(".migrating") }],
  ];
}

for (const [label] of spoolPauses()) {
  test(`the quota counts a spool being migrated by another process, ${label}`, async () => {
    for (const reader of ["count", "quota-fits", "quota-over"] as const) {
      const dir = makeDir();
      try {
        const { client, cache } = await quotaSetup(dir);
        const pause = spoolPauses().find(([l]) => l === label)![1];
        const stage = (c: TokenCache): void => void writeLegacySpool(c, LEGACY_BUFFERED, LEGACY_INFLIGHT);
        const read = (): Promise<number | boolean> =>
          reader === "count"
            ? counted(cache)
            : client.checkQuota("api_call", Q_LIMIT - LEGACY_UNITS + (reader === "quota-over" ? 1 : 0));
        const { result, paused } = await whileMigrating(dir, { stage, pause }, read);
        assert.ok(paused, "the migrator never reached its pause");
        if (reader === "count") assert.equal(result, LEGACY_UNITS, "units missed or counted twice");
        if (reader === "quota-fits") assert.equal(result, true, "the quota refused while usage was migrating");
        if (reader === "quota-over") assert.equal(result, false, "units in transit were not counted");
        // Once the migration has finished, the same answer.
        assert.equal(await counted(cache), LEGACY_UNITS);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });
}

test("the quota counts the previous layout's events while they are half moved", async () => {
  for (const after of [1, 2]) {
    const dir = makeDir();
    try {
      const { client, cache } = await quotaSetup(dir);
      const root = internals(cache).cacheFile(LIC).replace(/\.json$/, ".events");
      const priv = cache as unknown as { eventName(e: string, k: string, u: string): string };
      const stage = (c: TokenCache): void => {
        const put = (sub: string, key: string, units: number): void => {
          mkdirSync(join(root, sub), { recursive: true });
          writeFileSync(
            join(root, sub, priv.eventName("api_call", key, `u-${key}`)),
            JSON.stringify(internals(c).seal({ eventType: "api_call", units, idempotencyKey: key })),
          );
        };
        put("inflight", "prev-a", 5);
        put("buffered", "prev-b", 2);
        put("buffered", "prev-c", 3);
      };
      let moved = 0;
      const pause = { after: (from: string, to: string) => from.includes(".events") && isEventFile(to) && ++moved === after };
      const fits = await whileMigrating(dir, { stage, pause }, () => client.checkQuota("api_call", Q_LIMIT - 10));
      assert.ok(fits.paused);
      assert.equal(fits.result, true, `the quota refused with ${after} event(s) moved`);

      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir);
      const again = await quotaSetup(dir);
      moved = 0;
      const sum = await whileMigrating(dir, { stage, pause }, () => counted(again.cache));
      assert.ok(sum.paused);
      assert.equal(sum.result, 10, `units missed or doubled with ${after} event(s) moved`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("a .migrating file that cannot be exploded but can be read still counts", async () => {
  const dir = makeDir();
  const { client, cache } = await quotaSetup(dir);
  writeLegacySpool(cache, LEGACY_BUFFERED, LEGACY_INFLIGHT);
  // No event file can be published: every migration attempt fails, and is
  // retried — and swallowed — on every call.
  const restore = interceptFs("rename", (original) => async (from: string, to: string) => {
    if (isEventFile(String(to))) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
    return original(from, to);
  });
  try {
    assert.equal(await counted(cache), LEGACY_UNITS);
    assert.equal(await client.checkQuota("api_call", Q_LIMIT - LEGACY_UNITS), true);
    assert.equal(await client.checkQuota("api_call", Q_LIMIT - LEGACY_UNITS + 1), false);
    assert.equal(migratingFiles(dir).length, 1, "the staged failure did not hold");
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a .migrating file that cannot be read fails closed", async () => {
  const dir = makeDir();
  const { client, cache } = await quotaSetup(dir);
  const spool = writeLegacySpool(cache, LEGACY_BUFFERED, LEGACY_INFLIGHT);
  writeFileSync(`${spool}.0f0e0d0c-stuck.migrating`, readFileSync(spool));
  rmSync(spool);
  const restore = interceptFs("readFile", (original) => async (p: string, ...rest: unknown[]) => {
    if (String(p).endsWith(".migrating")) throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
    return original(p, ...rest);
  });
  try {
    await assert.rejects(() => cache.loadToken(LIC, 72));
    assert.equal(await client.checkQuota("api_call", 1), false);
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a spool an older SDK writes again after the migration is counted once", async () => {
  const dir = makeDir();
  try {
    const { client, cache } = await quotaSetup(dir);
    writeLegacySpool(cache, { api_call: [{ units: 3, idempotencyKey: "A" }] });
    assert.equal(await counted(cache), 3); // migrated into events/

    // The older process had read the spool before it was taken, and now writes
    // it back with one event of its own — while the reader is counting.
    const stage = (c: TokenCache): void =>
      void writeLegacySpool(c, {
        api_call: [
          { units: 3, idempotencyKey: "A" },
          { units: 2, idempotencyKey: "B" },
        ],
      });
    assert.equal((await whileMigrating(dir, { stage }, () => counted(cache))).result, 5);
    // And once this client migrates it itself: still A once, B once.
    assert.equal(await client.checkQuota("api_call", Q_LIMIT - 5), true);
    assert.equal(await client.checkQuota("api_call", Q_LIMIT - 4), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// The marker recording that in-entry deltas were moved out lives only as long
// as the entry carries them.
// ---------------------------------------------------------------------------

function migratedMarkers(cache: TokenCache): string[] {
  const d = join(internals(cache).cacheFile(LIC).replace(/\.json$/, ".outbox"), "migrated");
  return existsSync(d) ? readdirSync(d).filter((n) => n.endsWith(".done")) : [];
}

test("a migration marker goes once the entry no longer carries those deltas", async () => {
  const dir = makeDir();
  try {
    const inEntry: Deltas = { api_call: [{ units: 7, idempotencyKey: "in-entry" }] };
    const { client, cache } = await quotaSetup(dir, inEntry);

    // Migrated, not yet sent: counted once, from the event file.
    assert.equal(await counted(cache), 7);
    assert.equal(migratedMarkers(cache).length, 1);
    assert.equal(await client.checkQuota("api_call", Q_LIMIT - 7), true);
    assert.equal(await client.checkQuota("api_call", Q_LIMIT - 6), false);

    // Sent and acknowledged: the entry still carries the deltas, so the marker
    // stays and they are not counted again.
    assert.deepEqual(await drain(cache), [["api_call", "in-entry", 7]]);
    assert.equal(await counted(cache), 0);
    assert.equal(migratedMarkers(cache).length, 1, "the marker went while the entry still carries its deltas");

    // A fresh token with no deltas: the marker has nothing left to guard.
    const loaded = await cache.loadToken(LIC, 72, { usage: false });
    await cache.saveToken(LIC, { ...loaded!, usageDeltas: {} });
    assert.deepEqual(migratedMarkers(cache), []);
    assert.equal(await counted(cache), 0);
    assert.equal(await client.checkQuota("api_call", Q_LIMIT), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("deltas an older SDK writes back after their marker is gone are replayed under their own key", async () => {
  const dir = makeDir();
  try {
    const inEntry: Deltas = { api_call: [{ units: 7, idempotencyKey: "in-entry" }] };
    const { cache } = await quotaSetup(dir, inEntry);
    assert.deepEqual(await drain(cache), [["api_call", "in-entry", 7]]);
    const loaded = await cache.loadToken(LIC, 72, { usage: false });
    await cache.saveToken(LIC, { ...loaded!, usageDeltas: {} });
    assert.deepEqual(migratedMarkers(cache), []);

    // The older process rewrites the entry it had read, deltas included.
    await cache.saveToken(LIC, { ...loaded!, usageDeltas: inEntry });
    // Counted again locally (the safe side) and sent again under the SAME key,
    // which the engine dedupes on UNIQUE(license_id, idempotency_key).
    assert.equal(await counted(cache), 7);
    assert.deepEqual(await drain(cache), [["api_call", "in-entry", 7]]);
    assert.equal(await counted(cache), 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
