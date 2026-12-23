/**
 * Tests for offline-grace behaviour:
 *  - an EXPIRED cached JWT is not served during offline grace (exp check)
 *  - buffered offline usage is replayed-and-cleared on reconnect
 *
 * Run with:
 *   npx tsx --test test/client_offline.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";
import { sha256Hex } from "../src/crypto.js";
import { licenseKeyDigest } from "../src/entitlement.js";
import { LicenseInvalidError } from "../src/errors.js";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-offline-"));
}

function b64url(obj: object): string {
  return Buffer.from(JSON.stringify(obj))
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function makeJwt(claims: object): string {
  const header = b64url({ alg: "HS256", typ: "JWT" });
  const payload = b64url(claims);
  const sig = Buffer.from("fake-sig").toString("base64url");
  return `${header}.${payload}.${sig}`;
}

test("expired cached token is not served during offline grace", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = devClient(
      "https://license.example.com",
      "saw_key",
      "test-product",
      { cacheDir, retryAttempts: 1, timeoutMs: 500, offlineGraceHours: 72 },
    );

    const expiredJwt = makeJwt({ sub: "saw_key", features: ["fb"], exp: 1 }); // 1970
    await (client as unknown as {
      cache: { saveToken: (k: string, t: unknown) => Promise<void> };
    }).cache.saveToken("saw_key", {
      token: expiredJwt,
      features: ["fb"],
      expiresAt: "1970-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000, // fresh by age, but JWT exp is past
    });

    const originalFetch = globalThis.fetch;
    // Simulate server unreachable (transport error).
    globalThis.fetch = (async () => {
      throw new TypeError("fetch failed: connection refused");
    }) as unknown as typeof fetch;

    try {
      await assert.rejects(() => client.validate());
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("offline usage is replayed and cleared on reconnect", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = devClient(
      "https://license.example.com",
      "saw_key",
      "test-product",
      { cacheDir, retryAttempts: 1, timeoutMs: 500 },
    );

    const cache = (client as unknown as {
      cache: {
        saveToken: (k: string, t: unknown) => Promise<void>;
        updateUsageDelta: (k: string, e: string, q: number, id?: string) => Promise<void>;
        takeUsageDeltas: (k: string) => Promise<Record<string, unknown>>;
      };
    }).cache;

    await cache.saveToken("saw_key", {
      token: "t",
      features: [],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });
    // Usage accumulated while offline.
    await cache.updateUsageDelta("saw_key", "api_call", 4);
    await cache.updateUsageDelta("saw_key", "export", 2);

    const originalFetch = globalThis.fetch;
    let usageCalls = 0;
    const usageBodies: Array<Record<string, unknown>> = [];
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      // Keyless endpoint: no plaintext key in the URL, licence derived from
      // the Bearer JWT.
      if (url.endsWith("/api/v1/licenses/usage")) {
        usageCalls++;
        usageBodies.push(JSON.parse(String(init?.body ?? "{}")));
        return new Response(JSON.stringify({ status: "ok", message: "tracked" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    }) as unknown as typeof fetch;

    try {
      const result = await client.trackUsage("api_call", 1);
      assert.equal(result.status, "ok");
      // 2 replayed deltas + 1 live call.
      assert.equal(usageCalls, 3);
      // Keyless body contract: exactly { units, event_type, idempotency_key }.
      for (const body of usageBodies) {
        assert.deepEqual(
          Object.keys(body).sort(),
          ["event_type", "idempotency_key", "units"],
        );
        assert.equal(typeof body.units, "number");
        assert.equal(typeof body.event_type, "string");
        // Every POST carries a stable idempotency key (1..255) so a lost
        // response cannot re-bill on retry.
        assert.equal(typeof body.idempotency_key, "string");
        assert.ok(
          (body.idempotency_key as string).length >= 1 &&
            (body.idempotency_key as string).length <= 255,
        );
      }
      // Buffer cleared.
      assert.deepEqual(await cache.takeUsageDeltas("saw_key"), {});
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// The offline cache is served unsigned ONLY on the explicit
// development opt-in. It used to be served whenever the environment did not
// say production, which is most of the time.
test("an unsigned cache needs the development-only opt-in", async () => {
  const cacheDir = makeCacheDir();
  try {
    const seed = async (client: unknown) =>
      (client as { cache: { saveToken: (k: string, t: unknown) => Promise<void> } })
        .cache.saveToken("saw_key", {
          token: makeJwt({ sub: "saw_key", features: ["fb"], exp: 4102444800 }),
          features: ["fb"],
          expiresAt: "2099-01-01",
          usageDeltas: {},
          cachedAt: Date.now() / 1000,
        });

    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      throw new TypeError("fetch failed: connection refused");
    }) as unknown as typeof fetch;
    try {
      const refused = devClient("https://license.example.com", "saw_key", "test-product", {
        cacheDir, retryAttempts: 1, timeoutMs: 500, allowUnsignedFallback: true,
      });
      await seed(refused);
      await assert.rejects(() => refused.validate());

      const permitted = devClient("https://license.example.com", "saw_key", "test-product", {
        cacheDir, retryAttempts: 1, timeoutMs: 500,
        allowUnsignedFallback: true, allowInsecureOfflineCache: true,
      });
      await seed(permitted);
      const v = await permitted.validate();
      assert.equal(v.source, "cache_fallback");

      // Even with the opt-in, a cached token that cannot be read cannot be
      // dated, so it is not served.
      const undated = devClient("https://license.example.com", "saw_key", "test-product", {
        cacheDir, retryAttempts: 1, timeoutMs: 500,
        allowUnsignedFallback: true, allowInsecureOfflineCache: true,
      });
      await (undated as unknown as { cache: { saveToken: (k: string, t: unknown) => Promise<void> } })
        .cache.saveToken("saw_key", {
          token: "unsigned.%%%.sig",
          features: ["fb"],
          expiresAt: "2099-01-01",
          usageDeltas: {},
          cachedAt: Date.now() / 1000,
        });
      await assert.rejects(() => undated.validate());
      assert.equal(undated.hasFeature("fb"), false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// A refusal drops the licence from memory, whatever the disk does.
//
// Every refusal used to remove the cache files FIRST and clear the in-memory
// licence after. A rejected cached entitlement did not clear it at all, so a
// client that had validated once kept answering `hasFeature()` with yes after
// its cache had been refused. And a removal failure either vanished (swallowed)
// or was thrown INSTEAD of the refusal, with the features still granted.
// ---------------------------------------------------------------------------

const SIGNED_KEY = "saw_signed_key";
const SIGNED_SLUG = "test-product";
const SIGNED_KID = "ed25519-offline-1";
const SIGNED_LICENSE_ID = "33333333-3333-3333-3333-333333333333";
const SIGNED_CHALLENGE = "ch-offline-1";
const SIGNED_DEVICE = sha256Hex(Buffer.from(`${SIGNED_SLUG}:${hostname()}`));

/** One publisher key for the whole scenario, so online and cached envelopes share it. */
function publisher(): {
  pubB64: string;
  envelope: (window: { nbf: number; exp: number }) => unknown;
} {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  return {
    pubB64: spki.subarray(spki.length - 32).toString("base64"),
    envelope: ({ nbf, exp }) => {
      const payload = Buffer.from(
        JSON.stringify({
          schema_version: 1,
          token_type: "entitlement_v1",
          kid: SIGNED_KID,
          license_id: SIGNED_LICENSE_ID,
          tenant_id: "tenant-abc",
          product_slug: SIGNED_SLUG,
          plan: "pro",
          plan_name: "Pro Plan",
          features: ["pro"],
          jti: `jti-${nbf}-${exp}`,
          iat: nbf,
          nbf,
          exp,
          device_hash: SIGNED_DEVICE,
          challenge_nonce: SIGNED_CHALLENGE,
          license_key_digest: licenseKeyDigest(SIGNED_KEY),
          entitlements: { features: ["pro"], limits: { max_api_calls: null } },
        }),
      );
      return {
        schema_version: 1,
        kid: SIGNED_KID,
        payload_b64: payload.toString("base64"),
        signature: edSign(null, payload, privateKey).toString("base64"),
      };
    },
  };
}

type Server = "online" | "unreachable" | "denied";

/** A fetch that answers as `state()` says: a valid validation, no route, or a 403. */
function serve(state: () => Server, envelope: unknown): typeof fetch {
  return (async (url: string) => {
    const now = state();
    if (now === "unreachable") {
      throw new TypeError("fetch failed: connection refused");
    }
    if (now === "denied") {
      return new Response(
        JSON.stringify({ error: "license_revoked", message: "Licence revoked", reason: "license_revoked" }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      );
    }
    if (String(url).endsWith("/geometric-proof/challenge")) {
      return new Response(
        JSON.stringify({
          challenge_id: SIGNED_CHALLENGE,
          seed: 42,
          ops: [{ op_type: "translate", params: { x: 10 } }],
          expires_at: "2099-01-01T00:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        token: "a.eyJmZWF0dXJlcyI6W119.c",
        expires_at: "2099-01-01T00:00:00Z",
        signed_entitlement: envelope,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as unknown as typeof fetch;
}

interface CacheInternals {
  saveToken: (k: string, t: unknown) => Promise<void>;
  cacheFile: (k: string) => string;
  spoolFile: (k: string) => string;
}

function internals(client: LicenseClient): CacheInternals {
  return (client as unknown as { cache: CacheInternals }).cache;
}

/** Write a cache entry around `envelope`, as a validation would have. */
function cacheEnvelope(client: LicenseClient, envelope: unknown): Promise<void> {
  return internals(client).saveToken(SIGNED_KEY, {
    token: "a.eyJmZWF0dXJlcyI6W119.c",
    features: ["pro"],
    expiresAt: "2099-01-01T00:00:00Z",
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
    signedEntitlement: envelope,
    licenseId: SIGNED_LICENSE_ID,
  });
}

test("an expired signed fallback drops the features a previous validation granted", async () => {
  const cacheDir = makeCacheDir();
  const originalFetch = globalThis.fetch;
  try {
    const key = publisher();
    const now = Math.floor(Date.now() / 1000);
    const valid = key.envelope({ nbf: now - 60, exp: now + 3600 });
    const expired = key.envelope({ nbf: now - 7200, exp: now - 3600 });
    let server: Server = "online";
    globalThis.fetch = serve(() => server, valid);

    const client = devClient("https://license.example.com", SIGNED_KEY, SIGNED_SLUG, {
      cacheDir,
      retryAttempts: 1,
      trustedKeys: { [SIGNED_KID]: key.pubB64 },
    });
    assert.equal((await client.validate()).source, "online");
    assert.ok(client.hasFeature("pro"));

    // Offline, and the cached entitlement has expired since.
    await cacheEnvelope(client, expired);
    server = "unreachable";
    await assert.rejects(() => client.validate(), /License validation failed/);
    assert.equal(client.hasFeature("pro"), false, "a refused cache left its features granted");
    assert.deepEqual(client.getFeatures(), []);
    assert.equal(existsSync(internals(client).cacheFile(SIGNED_KEY)), false);

    // A valid entry appearing afterwards — another process, a restored backup —
    // does not bring the licence back to THIS client while it is offline.
    await cacheEnvelope(client, valid);
    await assert.rejects(() => client.validate(), /License validation failed/);
    assert.equal(client.hasFeature("pro"), false);
    assert.equal(await client.checkQuota("api_call"), false);

    // Only the server lifts the refusal; after that the cache serves again.
    server = "online";
    assert.equal((await client.validate()).source, "online");
    server = "unreachable";
    assert.equal((await client.validate()).source, "cache_fallback");
    assert.ok(client.hasFeature("pro"));
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("a cache that cannot be removed still loses the licence, and says so", async () => {
  const cacheDir = makeCacheDir();
  const originalFetch = globalThis.fetch;
  try {
    const key = publisher();
    const now = Math.floor(Date.now() / 1000);
    let server: Server = "online";
    globalThis.fetch = serve(() => server, key.envelope({ nbf: now - 60, exp: now + 3600 }));

    const client = devClient("https://license.example.com", SIGNED_KEY, SIGNED_SLUG, {
      cacheDir,
      retryAttempts: 1,
      trustedKeys: { [SIGNED_KID]: key.pubB64 },
    });
    await client.validate();
    assert.ok(client.hasFeature("pro"));

    // A directory where the usage spool belongs: `rm` without `recursive`
    // refuses it, which is a real removal failure, not a simulated one.
    const blocker = internals(client).spoolFile(SIGNED_KEY);
    mkdirSync(blocker);
    writeFileSync(join(blocker, "keep"), "x");

    // invalidateCache(): rejects with the removal failure, licence gone anyway.
    await assert.rejects(() => client.invalidateCache(), (err: NodeJS.ErrnoException) => {
      assert.equal(err.code, "ERR_FS_EISDIR");
      return true;
    });
    assert.equal(client.hasFeature("pro"), false);
    assert.deepEqual(client.getFeatures(), []);

    // An online validation brings it back...
    await client.validate();
    assert.ok(client.hasFeature("pro"));

    // ...and a server denial with the same failing cleanup surfaces the DENIAL,
    // carrying the cleanup failure beside it.
    server = "denied";
    await assert.rejects(() => client.validate(), (err: unknown) => {
      assert.ok(err instanceof LicenseInvalidError, `the refusal was replaced: ${String(err)}`);
      assert.equal(err.reason, "license_revoked");
      assert.equal((err.cacheCleanupError as NodeJS.ErrnoException | undefined)?.code, "ERR_FS_EISDIR");
      return true;
    });
    assert.equal(client.hasFeature("pro"), false);
    assert.equal(await client.checkQuota("api_call"), false);
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// An outage with nothing to fall back on ends the licence in memory too.
//
// A validation that failed because the server was unreachable AND no cache
// could be served threw — and left `hasFeature()` answering with what the
// previous success had granted. Three ways to have nothing to serve: the entry
// is older than `offlineGraceHours`, it is gone, or it cannot be read. None of
// them is a refusal, so pending usage stays on disk for the next replay.
// ---------------------------------------------------------------------------

type NoCache = "expired" | "missing" | "unreadable";

for (const state of ["expired", "missing", "unreadable"] as NoCache[]) {
  test(`an outage with the cache ${state} drops the features a previous validation granted`, async () => {
    const cacheDir = makeCacheDir();
    const originalFetch = globalThis.fetch;
    try {
      const key = publisher();
      const now = Math.floor(Date.now() / 1000);
      const valid = key.envelope({ nbf: now - 60, exp: now + 3600 });
      let server: Server = "online";
      globalThis.fetch = serve(() => server, valid);

      const client = devClient("https://license.example.com", SIGNED_KEY, SIGNED_SLUG, {
        cacheDir,
        retryAttempts: 1,
        offlineGraceHours: 1,
        trustedKeys: { [SIGNED_KID]: key.pubB64 },
      });
      assert.equal((await client.validate()).source, "online");
      assert.ok(client.hasFeature("pro"));

      // Usage recorded during the outage must survive the failed validation.
      server = "unreachable";
      assert.equal((await client.trackUsage("api_call", 3)).status, "offline");

      const entry = internals(client).cacheFile(SIGNED_KEY);
      if (state === "expired") {
        await internals(client).saveToken(SIGNED_KEY, {
          token: "a.eyJmZWF0dXJlcyI6W119.c",
          features: ["pro"],
          expiresAt: "2099-01-01T00:00:00Z",
          usageDeltas: {},
          cachedAt: now - 2 * 3600, // older than offlineGraceHours
          signedEntitlement: valid,
          licenseId: SIGNED_LICENSE_ID,
        });
      } else {
        rmSync(entry, { force: true });
        // A directory where the entry belongs: reading it fails (EISDIR), for
        // root as for anyone, which a chmod would not guarantee.
        if (state === "unreadable") mkdirSync(entry);
      }

      await assert.rejects(() => client.validate(), /License validation failed/);
      assert.equal(client.hasFeature("pro"), false, `with the cache ${state}, the features stayed granted`);
      assert.deepEqual(client.getFeatures(), []);

      const pending = await (client as unknown as {
        cache: { claimUsageDeltas: (k: string) => Promise<Record<string, Array<{ units: number }>>> };
      }).cache.claimUsageDeltas(SIGNED_KEY);
      assert.equal(
        (pending.api_call ?? []).reduce((n, b) => n + b.units, 0),
        3,
        "an outage deleted pending usage",
      );

      // The cache was not refused: once the server answers, all is as before.
      if (state === "unreadable") rmSync(entry, { recursive: true, force: true });
      server = "online";
      assert.equal((await client.validate()).source, "online");
      assert.ok(client.hasFeature("pro"));
    } finally {
      globalThis.fetch = originalFetch;
      rmSync(cacheDir, { recursive: true, force: true });
    }
  });
}

// ---------------------------------------------------------------------------
// Usage after that failed validation is kept, not sent without a token.
//
// The client holds no token once an outage left nothing to serve. A usage
// event sent then would carry no Bearer and the keyless endpoint would answer
// 401 — an error the caller gets, and an event nobody kept. It is buffered
// instead, and the replay after the next successful validation sends it.
// ---------------------------------------------------------------------------

test("usage tracked while no token is held is buffered and sent after the next validation", async () => {
  const cacheDir = makeCacheDir();
  const originalFetch = globalThis.fetch;
  try {
    const key = publisher();
    const now = Math.floor(Date.now() / 1000);
    const valid = key.envelope({ nbf: now - 60, exp: now + 3600 });
    let server: Server = "online";
    const inner = serve(() => server, valid);
    const usage: Array<{ auth: string | null; units: unknown }> = [];
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/api/v1/licenses/usage") && server === "online") {
        const headers = (init?.headers ?? {}) as Record<string, string>;
        usage.push({
          auth: headers["Authorization"] ?? null,
          units: JSON.parse(String(init?.body ?? "{}")).units,
        });
      }
      return inner(url as never, init);
    }) as unknown as typeof fetch;

    const client = devClient("https://license.example.com", SIGNED_KEY, SIGNED_SLUG, {
      cacheDir,
      retryAttempts: 1,
      offlineGraceHours: 1,
      trustedKeys: { [SIGNED_KID]: key.pubB64 },
    });
    assert.equal((await client.validate()).source, "online");

    // An outage with no cache to serve: the licence is dropped in memory.
    server = "unreachable";
    rmSync(internals(client).cacheFile(SIGNED_KEY), { force: true });
    await assert.rejects(() => client.validate(), /License validation failed/);

    // The server is back, but this client has not validated again.
    server = "online";
    const result = await client.trackUsage("api_call", 5);
    assert.equal(result.status, "offline", "an event was sent with no token");
    assert.equal(usage.length, 0, "a usage request went out without a token");

    // The next validation restores the token; the next event replays the kept one.
    assert.equal((await client.validate()).source, "online");
    assert.equal((await client.trackUsage("api_call", 1)).status, "ok");
    assert.deepEqual(usage.map((u) => u.units), [5, 1]);
    assert.ok(usage.every((u) => u.auth?.startsWith("Bearer ")), "a usage request carried no token");
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// A cache fallback that restores the token also ends the no-token buffering.
//
// The fallback put the token back but left the client marked as awaiting
// revalidation, so every later usage event was still buffered — with a valid
// Bearer in hand and the server reachable.
// ---------------------------------------------------------------------------

test("a cache fallback that restores the token sends usage again", async () => {
  const cacheDir = makeCacheDir();
  const originalFetch = globalThis.fetch;
  try {
    const key = publisher();
    const now = Math.floor(Date.now() / 1000);
    const valid = key.envelope({ nbf: now - 60, exp: now + 3600 });
    let server: Server = "online";
    let usageReachable = true;
    const inner = serve(() => server, valid);
    const usage: Array<{ auth: string | null; units: unknown }> = [];
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/api/v1/licenses/usage")) {
        if (!usageReachable) throw new TypeError("fetch failed: connection refused");
        const headers = (init?.headers ?? {}) as Record<string, string>;
        usage.push({
          auth: headers["Authorization"] ?? null,
          units: JSON.parse(String(init?.body ?? "{}")).units,
        });
        return new Response(JSON.stringify({ status: "ok" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return inner(url as never, init);
    }) as unknown as typeof fetch;

    const client = devClient("https://license.example.com", SIGNED_KEY, SIGNED_SLUG, {
      cacheDir,
      retryAttempts: 1,
      offlineGraceHours: 1,
      trustedKeys: { [SIGNED_KID]: key.pubB64 },
    });
    assert.equal((await client.validate()).source, "online");

    // Outage, and the cache is briefly out of reach: nothing to serve.
    server = "unreachable";
    usageReachable = false;
    const entry = internals(client).cacheFile(SIGNED_KEY);
    const aside = `${entry}.aside`;
    renameSync(entry, aside);
    await assert.rejects(() => client.validate(), /License validation failed/);
    assert.equal((await client.trackUsage("api_call", 5)).status, "offline");

    // The signed cache is readable again: still offline, the fallback serves it.
    renameSync(aside, entry);
    assert.equal((await client.validate()).source, "cache_fallback");
    assert.ok(client.hasFeature("pro"));

    // The usage endpoint answers: the kept event and the new one both go out,
    // under the restored token.
    usageReachable = true;
    assert.equal((await client.trackUsage("api_call", 2)).status, "ok", "usage was still buffered");
    assert.deepEqual(usage.map((u) => u.units), [5, 2]);
    assert.ok(usage.every((u) => u.auth?.startsWith("Bearer ")), "a usage request carried no token");
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(cacheDir, { recursive: true, force: true });
  }
});
