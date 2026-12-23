/**
 * The shared conformance vectors, run against this SDK.
 *
 * Every Sawabona SDK runs the same file — the engine's
 * `tests/conformance/sawabona-sdk/vectors.json`, read and not copied, because a
 * copy passes after the contract moves. `SAWABONA_VECTORS` points at it for a
 * CI job that lays the repositories out differently.
 *
 * Four behaviours, the first three previously checked by scanning this source
 * for a word. A constant defined and never used passes that; so does a field parsed
 * and thrown away. These drive the public `validate()` instead.
 *
 * Run with:
 *   npx tsx --test test/conformance.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, sign as edSign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";
import { TokenCache } from "../src/cache.js";
import { sha256Hex } from "../src/crypto.js";
import { LicenseInvalidError } from "../src/errors.js";
import { licenseKeyDigest } from "../src/entitlement.js";

const VECTORS_PATH =
  process.env.SAWABONA_VECTORS ??
  join(
    import.meta.dirname ?? __dirname,
    "..",
    "..",
    "sawabona",
    "tests",
    "conformance",
    "sawabona-sdk",
    "vectors.json",
  );

interface Vectors {
  trusted_keys: Record<string, string>;
  license_key_binding_domain: string;
  now: number;
  signing_seed_hex: string;
  claims_template: Record<string, Record<string, unknown>>;
  cases: Record<string, any>;
}

/**
 * The vectors, or a failure saying where they were looked for.
 *
 * Not a silent `return`: a conformance test that passes because it could not
 * find its input is the shape this whole file replaces. `SAWABONA_ALLOW_NO_VECTORS`
 * is for a checkout of this SDK on its own, without the sawabona repository beside it —
 * CI sets neither, so CI cannot skip.
 */
function loadVectors(): Vectors {
  try {
    return JSON.parse(readFileSync(VECTORS_PATH, "utf-8")) as Vectors;
  } catch (err) {
    throw new Error(
      `the shared conformance vectors are not at ${VECTORS_PATH}: ${err}. ` +
        "They live in the sawabona repository beside this one; set SAWABONA_VECTORS to point " +
        "at them.",
    );
  }
}

function cacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-conformance-"));
}

/** One string, nine languages: a retyped separator is a digest matching nowhere. */
test("the binding digest is derived the way the vectors say", () => {
  const vectors = loadVectors();
  const accepted = vectors.cases.an_entitlement_for_our_own_key_is_accepted;
  const key: string = accepted.configured_license_key;
  const want = createHash("sha256")
    .update(vectors.license_key_binding_domain + key)
    .digest("hex");
  assert.equal(
    licenseKeyDigest(key),
    want,
    "the domain separator is retyped in every SDK; one character and the digest matches nowhere",
  );
});

/**
 * The challenge says which version of the exchange is running. A client that
 * answers in the version it was built with is refused by the engine and reports
 * a protocol upgrade to the customer as an invalid licence.
 *
 * Two shapes are correct — answer in that version, or refuse BECAUSE of it. The
 * third, answering silently in the version the client was built with, is what
 * this refuses.
 */
test("the advertised proof version reaches the proof, or is why it refused", async () => {
  const vectors = loadVectors();
  const vector = vectors.cases.proof_version_reaches_the_proof;
  const dir = cacheDir();
  const originalFetch = globalThis.fetch;
  let submitted: number | undefined;

  try {
    const client = devClient(
      "https://license.example.com",
      "CONFORMANCE",
      "conformance",
      { cacheDir: dir, retryAttempts: 1, timeoutMs: 1000 },
    );

    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/challenge")) {
        return new Response(JSON.stringify(vector.challenge), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      const body = JSON.parse(String(init?.body ?? "{}"));
      submitted = body?.proof?.proof_version;
      return new Response(
        JSON.stringify({ message: "stop here", reason: "license_expired" }),
        { status: 400, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    let refusal: unknown;
    try {
      await client.validate();
    } catch (err) {
      refusal = err;
    }

    if (submitted !== undefined) {
      assert.equal(
        submitted,
        vector.expect.proof_version_used,
        "the proof was submitted for a version the challenge did not advertise",
      );
    } else {
      assert.ok(refusal, "no proof carried the advertised version and validate() succeeded");
      assert.match(
        String((refusal as Error).message),
        /proof_version|version/i,
        "the client neither answered in the advertised version nor said that is why it refused",
      );
    }
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * license_expired, license_revoked and license_pending_activation share HTTP
 * 400 and call for three different actions. An SDK that drops the code leaves
 * one sentence for all three; one that invents "unknown" gives a client a
 * branch the engine never reaches.
 */
test("every engine refusal code reaches the public error", async () => {
  const vectors = loadVectors();
  const responses = vectors.cases
    .the_engine_refusal_code_reaches_the_public_error.responses as Array<any>;
  assert.ok(responses.length > 0, "the vectors carry no refusal responses");

  for (const response of responses) {
    const dir = cacheDir();
    const originalFetch = globalThis.fetch;
    try {
      const client = devClient(
        "https://license.example.com",
        "CONFORMANCE",
        "conformance",
        { cacheDir: dir, retryAttempts: 1, timeoutMs: 1000 },
      );
      globalThis.fetch = (async (url: string) => {
        if (String(url).endsWith("/challenge")) {
          return new Response(
            JSON.stringify({ challenge_id: "c", seed: "1", ops: [], proof_version: 1 }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(JSON.stringify(response.body), {
          status: response.status,
          headers: { "Content-Type": "application/json" },
        });
      }) as unknown as typeof fetch;

      let caught: unknown;
      try {
        await client.validate();
      } catch (err) {
        caught = err;
      }
      assert.ok(
        caught instanceof LicenseInvalidError,
        `status ${response.status}: got ${caught}, want LicenseInvalidError`,
      );
      assert.equal(
        (caught as LicenseInvalidError).reason ?? null,
        response.expect.reason ?? null,
        `the engine answered reason=${response.body.reason} and the public error carries ${(caught as LicenseInvalidError).reason}`,
      );
    } finally {
      globalThis.fetch = originalFetch;
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

// ---------------------------------------------------------------------------
// The entitlement names the licence key it was issued for
//
// A transplanted envelope carries a genuine signature, this product and this
// machine. Only the key digest names something the thief does not hold — and a
// refusal on it must not fall through to the cache, which would serve a good
// entitlement in answer to a stolen one.
// ---------------------------------------------------------------------------

/** The PKCS#8 DER header for a raw 32-byte Ed25519 seed. */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/** Sorted keys, no spaces: the bytes the engine signs. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const entries = Object.keys(value as object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((value as any)[k])}`);
    return `{${entries.join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * Mint one of the two envelopes, for THIS machine and THIS exchange.
 *
 * The vectors' own envelopes carry neither: a device hash is machine-specific
 * and a challenge nonce belongs to one exchange. This client refuses an online
 * envelope missing either, so without them the device or challenge check fires
 * first and the key case passes for a reason that has nothing to do with the
 * key.
 */
function seal(
  vectors: Vectors,
  which: "our_key" | "their_key",
  extra: { device_hash?: string; challenge_nonce?: string },
): Record<string, unknown> {
  const privateKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(vectors.signing_seed_hex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const claims: Record<string, any> = { ...vectors.claims_template[which], ...extra };
  const payload = Buffer.from(canonical(claims));
  return {
    schema_version: claims.schema_version,
    kid: claims.kid,
    payload_b64: payload.toString("base64"),
    signature: edSign(null, payload, privateKey).toString("base64"),
  };
}

const CONFORMANCE_CHALLENGE_ID = "44444444-4444-4444-4444-444444444444";

/** The engine for one exchange: a challenge, then `envelope` — or no answer. */
function engine(envelope: unknown | null): typeof fetch {
  return (async (url: string) => {
    if (envelope === null) throw new TypeError("fetch failed: engine unreachable");
    if (String(url).endsWith("/geometric-proof/challenge")) {
      return new Response(
        JSON.stringify({
          challenge_id: CONFORMANCE_CHALLENGE_ID,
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

/**
 * A client on the case's configured key, holding a cache that WOULD answer.
 *
 * The cache is primed with our own envelope and then proven through the public
 * `validate()` with the engine unreachable — so a refusal afterwards cannot be
 * mistaken for a client that had nothing to fall back on.
 */
async function primedClient(
  vectors: Vectors,
  key: string,
  dir: string,
): Promise<{ client: LicenseClient; cache: TokenCache; deviceHash: string }> {
  const slug = vectors.claims_template.our_key.product_slug as string;
  // Derived the way the client derives it; identity_binding.test.ts does the same.
  const deviceHash = sha256Hex(Buffer.from(`${slug}:${hostname()}`));
  const cache = new TokenCache(dir, deviceHash);
  await cache.saveToken(key, {
    token: "cached",
    features: ["alpha", "beta"],
    expiresAt: "2099-01-01",
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
    signedEntitlement: seal(vectors, "our_key", { device_hash: deviceHash }) as never,
    licenseId: vectors.claims_template.our_key.license_id as string,
  });
  const client = devClient("https://license.example.com", key, slug, {
    cacheDir: dir,
    retryAttempts: 1,
    timeoutMs: 1000,
    trustedKeys: vectors.trusted_keys,
  });

  globalThis.fetch = engine(null);
  const offline = await client.validate();
  assert.equal(
    offline.source,
    "cache_fallback",
    "the cache was not primed, so a refusal below proves nothing about falling back",
  );
  return { client, cache, deviceHash };
}

/**
 * Run `body` with the clock at the vectors' `now`. The template's `nbf` lies in
 * the future of a real clock in 2026, and "not yet valid" would refuse both
 * cases — the accepted one is what catches that, this is what avoids it.
 */
async function atVectorsNow(vectors: Vectors, body: () => Promise<void>): Promise<void> {
  const realNow = Date.now;
  const originalFetch = globalThis.fetch;
  Date.now = () => vectors.now * 1000;
  try {
    await body();
  } finally {
    Date.now = realNow;
    globalThis.fetch = originalFetch;
  }
}

test("an entitlement for another key is refused, and the cache is not served", async () => {
  const vectors = loadVectors();
  const vector = vectors.cases.an_entitlement_for_another_key_is_refused;
  // Sealed bare, the template is the shared envelope byte for byte — so the
  // one sealed below differs from it only by this machine and this exchange.
  assert.deepEqual(seal(vectors, "their_key", {}), vector.envelope, "seal() does not reproduce the vectors");
  assert.equal(vector.expect.refused, true);
  const dir = cacheDir();
  try {
    await atVectorsNow(vectors, async () => {
      const key: string = vector.configured_license_key;
      const { client, cache, deviceHash } = await primedClient(vectors, key, dir);

      // The engine answers with an envelope issued for another licence key.
      const theirs = seal(vectors, "their_key", {
        device_hash: deviceHash,
        challenge_nonce: CONFORMANCE_CHALLENGE_ID,
      });
      globalThis.fetch = engine(theirs);

      await assert.rejects(
        () => client.validate(),
        (err: unknown) =>
          err instanceof LicenseInvalidError && /another licence key/.test(err.message),
        "a transplanted envelope was served, or refused for a reason other than its key",
      );
      assert.deepEqual(client.getFeatures(), [], "the refusal left the cached features in force");

      // Nor was the refused envelope written down for the next offline start.
      const after = await cache.loadToken(key, 72);
      assert.notDeepEqual(
        after?.signedEntitlement,
        theirs,
        "the refused envelope replaced the cache entry",
      );
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an entitlement for our own key is accepted through the same path", async () => {
  const vectors = loadVectors();
  const vector = vectors.cases.an_entitlement_for_our_own_key_is_accepted;
  // Sealed bare, the template is the shared envelope byte for byte — so the
  // one sealed below differs from it only by this machine and this exchange.
  assert.deepEqual(seal(vectors, "our_key", {}), vector.envelope, "seal() does not reproduce the vectors");
  assert.equal(vector.expect.refused, false);
  const dir = cacheDir();
  try {
    await atVectorsNow(vectors, async () => {
      const key: string = vector.configured_license_key;
      const { client, deviceHash } = await primedClient(vectors, key, dir);

      globalThis.fetch = engine(
        seal(vectors, "our_key", {
          device_hash: deviceHash,
          challenge_nonce: CONFORMANCE_CHALLENGE_ID,
        }),
      );

      const result = await client.validate();
      assert.equal(result.source, "online", "our own envelope was not accepted online");
      assert.deepEqual(result.features, vector.expect.features);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
