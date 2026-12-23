/**
 * A valid signature is not an answer to "is this MY entitlement" (comments 2
 * and 6).
 *
 * The engine signs who the entitlement is for: the licence, the product, the
 * machine, and the challenge it was issued in answer to. Only `device_hash` was
 * compared, and only when present — so an envelope signed without one worked on
 * every machine at once, and one lifted from another licence's cache file
 * verified perfectly and was served.
 *
 * The quota told the same story from the other side: it came from the cache
 * file's own `quota`, and that file is sealed with a key derived from this
 * machine — the person being limited could raise their own limit. It now comes
 * from `entitlements.limits` inside the signed payload.
 *
 * Run with:
 *   npx tsx --test test/identity_binding.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { hostname } from "node:os";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";
import { TokenCache } from "../src/cache.js";
import { sha256Hex } from "../src/crypto.js";
import { licenseKeyDigest } from "../src/entitlement.js";
import { interceptFs } from "./support/fs_seam.js";

const SERVER = "https://license.example.com";
const KEY = "saw_test_key";
const SLUG = "test-product";
const KID = "ed25519-test-1";
const CHALLENGE_ID = "ch-001";
const LICENSE_ID = "22222222-2222-2222-2222-222222222222";
const DEVICE_HASH = sha256Hex(Buffer.from(`${SLUG}:${hostname()}`));

function cacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-identity-"));
}

interface EnvelopeOptions {
  productSlug?: string;
  deviceHash?: string | null;
  challengeNonce?: string | null;
  licenseId?: string;
  /** `null` stages the pre-upgrade envelope that carries no key binding. */
  licenseKey?: string | null;
  limits?: Record<string, number | null> | null;
}

/** Sign an entitlement with an ephemeral key; every identity claim is real. */
function signedEnvelope(opts: EnvelopeOptions = {}): { envelope: unknown; pubB64: string } {
  const now = Math.floor(Date.now() / 1000);
  const payload: Record<string, unknown> = {
    schema_version: 1,
    token_type: "entitlement_v1",
    kid: KID,
    license_id: opts.licenseId ?? LICENSE_ID,
    tenant_id: "tenant-abc",
    product_slug: opts.productSlug ?? SLUG,
    plan: "pro",
    plan_name: "Pro Plan",
    features: ["pro"],
    jti: "jti-test-1",
    iat: now,
    nbf: now,
    exp: now + 3600,
  };
  const device = opts.deviceHash === undefined ? DEVICE_HASH : opts.deviceHash;
  if (device !== null) payload.device_hash = device;
  const nonce = opts.challengeNonce === undefined ? CHALLENGE_ID : opts.challengeNonce;
  if (nonce !== null) payload.challenge_nonce = nonce;
  const licenceKey = opts.licenseKey === undefined ? KEY : opts.licenseKey;
  if (licenceKey !== null) payload.license_key_digest = licenseKeyDigest(licenceKey);
  if (opts.limits != null) payload.entitlements = { features: ["pro"], limits: opts.limits };

  const payloadBytes = Buffer.from(JSON.stringify(payload));
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const signature = edSign(null, payloadBytes, privateKey);
  // The last 32 bytes of the SPKI DER are the raw Ed25519 public key.
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  return {
    envelope: {
      schema_version: 1,
      kid: KID,
      payload_b64: payloadBytes.toString("base64"),
      signature: signature.toString("base64"),
    },
    pubB64: spki.subarray(spki.length - 32).toString("base64"),
  };
}

/** A client whose online validation returns `envelope`. */
function onlineClient(dir: string, envelope: unknown, pubB64: string): LicenseClient {
  const client = devClient(SERVER, KEY, SLUG, {
    cacheDir: dir,
    retryAttempts: 1,
    trustedKeys: { [KID]: pubB64 },
  });
  globalThis.fetch = (async (url: string) => {
    if (String(url).endsWith("/geometric-proof/challenge")) {
      return new Response(
        JSON.stringify({
          challenge_id: CHALLENGE_ID,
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
  return client;
}

async function refuses(dir: string, opts: EnvelopeOptions, message: RegExp): Promise<void> {
  const { envelope, pubB64 } = signedEnvelope(opts);
  const client = onlineClient(dir, envelope, pubB64);
  await assert.rejects(() => client.validate(), message);
}

test("an entitlement for another product is refused", async () => {
  const dir = cacheDir();
  try {
    await refuses(dir, { productSlug: "someone-else" }, /another product/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an entitlement for another machine is refused", async () => {
  const dir = cacheDir();
  try {
    await refuses(dir, { deviceHash: "somebody-elses-machine" }, /different device/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an entitlement bound to no machine is refused", async () => {
  const dir = cacheDir();
  try {
    await refuses(dir, { deviceHash: null }, /not bound to a device/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an entitlement answering an earlier exchange is refused", async () => {
  const dir = cacheDir();
  try {
    await refuses(dir, { challengeNonce: "ch-000-old" }, /different challenge/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a cached entitlement from another licence is not served", async () => {
  const dir = cacheDir();
  try {
    const { envelope, pubB64 } = signedEnvelope({
      licenseId: "99999999-9999-9999-9999-999999999999",
      limits: { api_calls_month: 1000 },
    });
    const cache = new TokenCache(dir, DEVICE_HASH);
    await cache.saveToken(KEY, {
      token: "t",
      features: ["pro"],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
      signedEntitlement: envelope as never,
      licenseId: LICENSE_ID, // the licence this entry was written for
    });
    const client = devClient(SERVER, KEY, SLUG, {
      cacheDir: dir,
      retryAttempts: 1,
      trustedKeys: { [KID]: pubB64 },
    });
    assert.equal(await client.checkQuota("api_call"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Seed a cache entry carrying a signed envelope, and return the client. */
async function quotaClient(
  dir: string,
  limits: Record<string, number | null> | null,
  cachedQuota?: number,
): Promise<LicenseClient> {
  const { envelope, pubB64 } = signedEnvelope({ limits });
  const cache = new TokenCache(dir, DEVICE_HASH);
  await cache.saveToken(KEY, {
    token: "t",
    features: ["pro"],
    expiresAt: "2099-01-01",
    quota: cachedQuota,
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
    signedEntitlement: envelope as never,
    licenseId: LICENSE_ID,
  });
  return devClient(SERVER, KEY, SLUG, {
    cacheDir: dir,
    retryAttempts: 1,
    trustedKeys: { [KID]: pubB64 },
  });
}

test("the quota stands on the signed limit", async () => {
  const dir = cacheDir();
  try {
    const client = await quotaClient(dir, { api_calls_month: 100 });
    assert.equal(await client.checkQuota("api_call", 50), true);
    assert.equal(await client.checkQuota("api_call", 101), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("usage under an alias counts against the shared limit", async () => {
  // `api_call` and `api_calls` are one signed allowance. Usage buffered under
  // one spelling used to be invisible to a check made with the other.
  const dir = cacheDir();
  try {
    const client = await quotaClient(dir, { api_calls_month: 10 });
    const cache = new TokenCache(dir, DEVICE_HASH);
    await cache.updateUsageDelta(KEY, "api_call", 4, "A");
    await cache.updateUsageDelta(KEY, "api_calls", 5, "B");
    for (const spelling of ["api_call", "api_calls"]) {
      assert.equal(await client.checkQuota(spelling, 1), true, spelling);
      assert.equal(await client.checkQuota(spelling, 2), false, spelling);
    }
    // The buckets keep their spelling: the replay sends each as recorded.
    const entry = await cache.loadToken(KEY, 72);
    const byEvent = Object.fromEntries(
      Object.entries(entry!.usageDeltas ?? {}).map(([k, v]) => [k, v.map((b) => b.units).sort()]),
    );
    assert.deepEqual(byEvent, { api_call: [4], api_calls: [5] });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("raising the cached quota changes nothing", async () => {
  const dir = cacheDir();
  try {
    const client = await quotaClient(dir, { api_calls_month: 10 }, 10);
    assert.equal(await client.checkQuota("api_call", 20), false);

    // What a local attacker can do: edit the entry and re-seal it.
    const cache = new TokenCache(dir, DEVICE_HASH);
    const entry = await cache.loadToken(KEY, 72);
    assert.notEqual(entry, null);
    await cache.saveToken(KEY, { ...entry!, quota: 1_000_000 });

    assert.equal(
      await client.checkQuota("api_call", 20),
      false,
      "the cached quota decided the answer — it is not signed",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an event with no signed limit fails closed", async () => {
  const dir = cacheDir();
  try {
    const client = await quotaClient(dir, { api_calls_month: 100 });
    assert.equal(await client.checkQuota("exports"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a cached quota with nothing signed behind it grants nothing", async () => {
  const dir = cacheDir();
  try {
    const client = await quotaClient(dir, null, 1_000_000);
    assert.equal(await client.checkQuota("api_call"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// The entitlement names the licence KEY it was issued for
//
// An envelope taken from another customer's cache and dropped in here carries
// a real signature, this product, this machine, and a licence id copied out of
// the same file. The one thing it cannot carry is a digest of the key THIS
// client is configured with — which is what refuses it.
// ---------------------------------------------------------------------------

const OTHER_KEY = "saw_test_key_of_somebody_else";

/** A cached entry holding `envelope`, read back by a client keyed on `KEY`. */
async function cachedClient(
  dir: string,
  opts: EnvelopeOptions,
): Promise<LicenseClient> {
  const { envelope, pubB64 } = signedEnvelope(opts);
  const cache = new TokenCache(dir, DEVICE_HASH);
  await cache.saveToken(KEY, {
    token: "t",
    features: ["pro"],
    expiresAt: "2099-01-01",
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
    signedEntitlement: envelope as never,
    // Transplanted WITH its licence id, which is what the cache document used
    // to be believed on.
    licenseId: LICENSE_ID,
  });
  return devClient(SERVER, KEY, SLUG, {
    cacheDir: dir,
    retryAttempts: 1,
    trustedKeys: { [KID]: pubB64 },
  });
}

test("offline refuses an envelope issued for another licence key", async () => {
  const dir = cacheDir();
  try {
    const client = await cachedClient(dir, {
      licenseKey: OTHER_KEY,
      limits: { api_calls_month: 100 },
    });
    assert.equal(await client.checkQuota("api_call", 1), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("online refuses an envelope issued for another licence key", async () => {
  const dir = cacheDir();
  try {
    await refuses(dir, { licenseKey: OTHER_KEY }, /another licence key/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("offline refuses an envelope with no licence-key binding", async () => {
  const dir = cacheDir();
  try {
    const client = await cachedClient(dir, {
      licenseKey: null,
      limits: { api_calls_month: 100 },
    });
    assert.equal(await client.checkQuota("api_call", 1), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("online still accepts an envelope with no licence-key binding", async () => {
  const dir = cacheDir();
  try {
    const { envelope, pubB64 } = signedEnvelope({ licenseKey: null });
    const client = onlineClient(dir, envelope, pubB64);
    const result = await client.validate();
    assert.equal(result.status, "success");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the matching licence key is served", async () => {
  const dir = cacheDir();
  try {
    const client = await cachedClient(dir, { limits: { api_calls_month: 100 } });
    assert.equal(await client.checkQuota("api_call", 1), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the digest is domain-separated from the engine's stored hash", () => {
  assert.notEqual(licenseKeyDigest(KEY), sha256Hex(Buffer.from(KEY)));
  assert.notEqual(licenseKeyDigest(KEY), licenseKeyDigest(OTHER_KEY));
});

// ---------------------------------------------------------------------------
// The quota sees every unacknowledged event, or answers no.
//
// Pending usage was read with two directory scans — buffered, then in flight —
// while a replay moved events between the two. An event released back to the
// buffer after the first scan and before the second was in neither, and a
// directory that could not be read was skipped: both counted less than was
// used, and the quota let through what it exists to stop.
// ---------------------------------------------------------------------------

interface UsageInternals {
  updateUsageDelta(k: string, e: string, q: number, id?: string): Promise<boolean>;
  claimUsageDeltas(k: string): Promise<Record<string, unknown>>;
  releaseDelta(k: string, e: string, units: number, id: string): Promise<void>;
}

function usageOf(client: LicenseClient): UsageInternals {
  return (client as unknown as { cache: UsageInternals }).cache;
}

/** True for a path inside a SUBdirectory of the cache directory `dir`: usage, not the entry. */
function under(dir: string, target: unknown): boolean {
  const p = String(target);
  return p.startsWith(`${dir}${sep}`) && p.slice(dir.length + 1).includes(sep);
}

test("an event released between two reads of the usage is still counted", async () => {
  const dir = cacheDir();
  let restore = (): void => undefined;
  try {
    const client = await quotaClient(dir, { api_calls_month: 10 });
    const cache = usageOf(client);
    assert.equal(await cache.updateUsageDelta(KEY, "api_call", 8, "k1"), true);
    await cache.claimUsageDeltas(KEY); // in flight: a replay is sending it
    assert.equal(await client.checkQuota("api_call", 5), false, "8 used + 5 > 10");

    // The replay fails and puts the event back just after the quota's first
    // directory read.
    let fired = false;
    restore = interceptFs("readdir", (original) => async (...args: unknown[]) => {
      const listing = await original(...args);
      if (!fired && under(dir, `${String(args[0])}${sep}x`)) {
        fired = true;
        await cache.releaseDelta(KEY, "api_call", 8, "k1");
      }
      return listing;
    });
    assert.equal(await client.checkQuota("api_call", 5), false, "a moving event was not counted");
    assert.ok(fired, "the release was never staged");
  } finally {
    restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const failing of ["readdir", "readFile"] as const) {
  test(`usage that cannot be read (${failing} fails) grants nothing`, async () => {
    const dir = cacheDir();
    let restore = (): void => undefined;
    try {
      const client = await quotaClient(dir, { api_calls_month: 10 });
      const cache = usageOf(client);
      assert.equal(await cache.updateUsageDelta(KEY, "api_call", 8, "k1"), true);
      assert.equal(await cache.updateUsageDelta(KEY, "api_call", 1, "k2"), true);
      await cache.claimUsageDeltas(KEY);
      await cache.releaseDelta(KEY, "api_call", 1, "k2"); // one buffered, one in flight

      restore = interceptFs(failing, (original) => async (...args: unknown[]) => {
        const target = failing === "readdir" ? `${String(args[0])}${sep}x` : args[0];
        if (under(dir, target) && !String(args[0]).endsWith(".tmp")) {
          throw Object.assign(new Error(`EIO: injected ${failing} failure`), { code: "EIO" });
        }
        return original(...args);
      });
      // 9 used: even 1 more is allowed, but only by a count that saw them.
      assert.equal(await client.checkQuota("api_call", 2), false, "a partial count granted usage");
    } finally {
      restore();
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
