/**
 * Regression tests for cache-vs-authoritative-denial semantics.
 *
 * Comment 2: SDKs must NOT return cache-backed success when the server
 * is reachable and authoritatively rejects the license (HTTP 400/401/403).
 *
 * Run with:
 *   npx tsx --test test/client.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { devClient } from "./support/dev.js";
import { LicenseInvalidError } from "../src/errors.js";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-test-"));
}

test("revoked license does not return cache-backed success when server is reachable", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = devClient(
      "https://license.example.com",
      "saw_revoked",
      "test-product",
      { cacheDir, retryAttempts: 2, timeoutMs: 1000 },
    );

    // Pre-populate cache so a faulty fallback path WOULD return success.
    await (client as unknown as {
      cache: { saveToken: (k: string, t: unknown) => Promise<void> };
    }).cache.saveToken("saw_revoked", {
      token: "stale-but-cached",
      features: ["should-not-be-honored"],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });

    // Mock fetch: challenge OK, validate returns 401 (authoritative denial).
    const originalFetch = globalThis.fetch;
    let validateCalls = 0;
    globalThis.fetch = (async (url: string) => {
      if (url.endsWith("/challenge")) {
        return new Response(
          JSON.stringify({
            challenge_id: "ch-1",
            seed: "1",
            ops: [{ op_type: "translate", params: { x: 0 } }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      validateCalls++;
      return new Response("revoked", { status: 401 });
    }) as unknown as typeof fetch;

    try {
      await assert.rejects(() => client.validate(), LicenseInvalidError);
      // Must not retry past the first authoritative denial.
      assert.equal(validateCalls, 1);
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// Comment 1: a challenge-stage denial (400/401/403/404) is authoritative — the
// server refuses to even issue a challenge for a revoked/unknown key. It must
// NOT retry and must NOT fall back to a (still valid) cached entitlement, and
// the cached token must be invalidated. Previously the challenge stage threw a
// plain SawabonaError, which retried and then served the cache.
function validB64UrlJwt(claims: object): string {
  const b64 = (o: object) =>
    Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64({ alg: "HS256", typ: "JWT" })}.${b64(claims)}.${Buffer.from("sig").toString("base64url")}`;
}

for (const status of [400, 401, 403, 404]) {
  test(`challenge-stage ${status} is authoritative: no retry, no cache fallback, cache invalidated`, async () => {
    const cacheDir = makeCacheDir();
    try {
      const client = devClient(
        "https://license.example.com",
        "saw_revoked",
        "test-product",
        { cacheDir, retryAttempts: 3, timeoutMs: 1000 },
      );

      const cache = (client as unknown as {
        cache: {
          saveToken: (k: string, t: unknown) => Promise<void>;
          loadToken: (k: string, h: number) => Promise<unknown | null>;
        };
      }).cache;

      // Seed a VALID, non-expired cached entitlement so a faulty fallback WOULD
      // return success (the token is a well-formed, temporally-valid JWT).
      await cache.saveToken("saw_revoked", {
        token: validB64UrlJwt({ sub: "saw_revoked", features: ["pro"], exp: 4102444800 }),
        features: ["pro"],
        expiresAt: "2099-01-01",
        usageDeltas: {},
        cachedAt: Date.now() / 1000,
      });

      const originalFetch = globalThis.fetch;
      let challengeCalls = 0;
      let validateCalls = 0;
      globalThis.fetch = (async (url: string) => {
        if (url.endsWith("/challenge")) {
          challengeCalls++;
          return new Response("revoked", { status });
        }
        validateCalls++;
        return new Response("{}", { status: 200 });
      }) as unknown as typeof fetch;

      try {
        await assert.rejects(() => client.validate(), LicenseInvalidError);
        // No retry past the authoritative challenge denial; validate never reached.
        assert.equal(challengeCalls, 1);
        assert.equal(validateCalls, 0);
        // Cache was invalidated — it must NOT have been served.
        assert.equal(await cache.loadToken("saw_revoked", 72), null);
      } finally {
        globalThis.fetch = originalFetch;
      }
    } finally {
      rmSync(cacheDir, { recursive: true, force: true });
    }
  });
}

// ---------------------------------------------------------------------------
// A refusal keeps what the engine said: status, sentence and reason code.
// The challenge stage read the body twice and handed refusal() an empty
// string, so its detail and reason were always missing.
// ---------------------------------------------------------------------------

async function refusalFrom(
  respond: (url: string) => Response,
): Promise<LicenseInvalidError> {
  const cacheDir = makeCacheDir();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string) => respond(url)) as unknown as typeof fetch;
  try {
    const client = devClient("https://license.example.com", "saw_x", "test-product", {
      cacheDir,
      retryAttempts: 2,
      timeoutMs: 1000,
    });
    const outcome = await client.validate().then(
      () => undefined,
      (err: unknown) => err,
    );
    if (!(outcome instanceof LicenseInvalidError)) {
      throw new Error(`expected a LicenseInvalidError, got ${String(outcome)}`);
    }
    return outcome;
  } finally {
    globalThis.fetch = originalFetch;
    rmSync(cacheDir, { recursive: true, force: true });
  }
}

const jsonResponse = (body: object, status: number) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

test("a challenge-stage refusal keeps its status, detail and reason", async () => {
  const err = await refusalFrom(() =>
    jsonResponse(
      { error: "forbidden", message: "This licence was revoked.", status: 403, reason: "license_revoked" },
      403,
    ),
  );
  assert.equal(err.statusCode, 403);
  assert.equal(err.detail, "This licence was revoked.");
  assert.equal(err.reason, "license_revoked");
});

for (const [shape, body] of [
  ["legacy", { error: "This licence was revoked.", reason: "license_revoked" }],
  [
    "current",
    { error: "bad_request", message: "This licence was revoked.", status: 400, reason: "license_revoked" },
  ],
] as const) {
  for (const stage of ["challenge", "validate"] as const) {
    test(`a ${stage}-stage refusal in the ${shape} envelope reads the sentence, never the code`, async () => {
      const err = await refusalFrom((url) =>
        stage === "validate" && url.endsWith("/challenge")
          ? jsonResponse(
              { challenge_id: "ch-1", seed: "1", ops: [{ op_type: "translate", params: { x: 0 } }] },
              200,
            )
          : jsonResponse(body, 400),
      );
      assert.equal(err.statusCode, 400);
      assert.equal(err.detail, "This licence was revoked.");
      assert.notEqual(err.detail, "bad_request");
      assert.equal(err.reason, "license_revoked");
    });
  }
}

test("a validate-stage refusal keeps its status, detail and reason", async () => {
  const err = await refusalFrom((url) =>
    url.endsWith("/challenge")
      ? jsonResponse(
          { challenge_id: "ch-1", seed: "1", ops: [{ op_type: "translate", params: { x: 0 } }] },
          200,
        )
      : jsonResponse(
          {
            error: "unauthorized",
            message: "Activation limit reached (3/3). Deactivate a device first.",
            status: 401,
            reason: "activation_limit_reached",
          },
          401,
        ),
  );
  assert.equal(err.statusCode, 401);
  assert.equal(err.detail, "Activation limit reached (3/3). Deactivate a device first.");
  assert.equal(err.reason, "activation_limit_reached");
});
