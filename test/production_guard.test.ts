/**
 * Trust anchors and the production guard.
 *
 *  - The hosted engine (`api.sawabona.dev`) is trusted through the key built
 *    into the SDK; any other host gets nothing, and a key the caller pins is
 *    merged with the built-in one.
 *  - Strict by default, everywhere: a client with no trust anchor is refused at
 *    construction unless it takes the development opt-in `allowUnsignedFallback`.
 *  - Every development opt-in is refused at construction in production, which
 *    is the `production` option OR `SAWABONA_ENVIRONMENT` — the only variable
 *    read. `ENVIRONMENT` and `NODE_ENV` mean nothing.
 *  - The offline cache is served ONLY when it carries a signed entitlement
 *    that verifies, or under the development opt-in `allowInsecureOfflineCache`.
 *
 * Run with:
 *   npx tsx --test test/production_guard.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  HOSTED_ENGINE_HOSTS,
  HOSTED_TRUST_ANCHORS,
  LicenseClient,
  LicenseClientBuilder,
} from "../src/client.js";
import { LicenseInvalidError, SawabonaError } from "../src/errors.js";
import * as root from "../src/index.js";

const KAT_PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
const HOSTED_KID = "ed25519-catalog-1";
const HOSTED_KEY = "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=";

function makeCacheDir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-prod-guard-"));
}

function withCacheDir(fn: (cacheDir: string) => void): void {
  const cacheDir = makeCacheDir();
  try {
    fn(cacheDir);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
}

const ENV_NAMES = ["SAWABONA_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV"];

/** Run `fn` with exactly these environment variables set (undefined: unset). */
function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const saved = Object.fromEntries(ENV_NAMES.map((n) => [n, process.env[n]]));
  try {
    for (const n of ENV_NAMES) {
      const v = vars[n];
      if (v === undefined) delete process.env[n];
      else process.env[n] = v;
    }
    fn();
  } finally {
    for (const n of ENV_NAMES) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
  }
}

/** The raw public key a client trusts under `kid`, base64, or undefined. */
function trustedKey(client: LicenseClient, kid: string): string | undefined {
  const keys = (client as unknown as { trustedKeys: { get(k: string): import("node:crypto").KeyObject | undefined } })
    .trustedKeys;
  const key = keys.get(kid);
  if (key === undefined) return undefined;
  const jwk = key.export({ format: "jwk" }) as { x: string };
  return Buffer.from(jwk.x, "base64url").toString("base64");
}

async function offline<T>(fn: () => Promise<T>): Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new TypeError("fetch failed: connection refused");
  }) as unknown as typeof fetch;
  try {
    return await fn();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

async function seedUnsigned(client: LicenseClient, token = "unsigned-cached"): Promise<void> {
  await (client as unknown as {
    cache: { saveToken: (k: string, t: unknown) => Promise<void> };
  }).cache.saveToken("saw_k", {
    token,
    features: ["fb"],
    expiresAt: "2099-01-01",
    usageDeltas: {},
    cachedAt: Date.now() / 1000,
  });
}

// ---------------------------------------------------------------------------
// The embedded trust anchor
// ---------------------------------------------------------------------------

test("the hosted trust anchor is the one in sawabona/docs/hosted-trust-anchors.json", () => {
  assert.deepEqual([...HOSTED_ENGINE_HOSTS], ["api.sawabona.dev"]);
  assert.deepEqual({ ...HOSTED_TRUST_ANCHORS }, { [HOSTED_KID]: HOSTED_KEY });
  assert.ok(Object.isFrozen(HOSTED_ENGINE_HOSTS));
  assert.ok(Object.isFrozen(HOSTED_TRUST_ANCHORS));
  // Public, from the package root.
  assert.equal(root.HOSTED_ENGINE_HOSTS, HOSTED_ENGINE_HOSTS);
  assert.equal(root.HOSTED_TRUST_ANCHORS, HOSTED_TRUST_ANCHORS);
});

test("a client for the hosted engine needs no pinned key", () => {
  withEnv({}, () => {
    withCacheDir((cacheDir) => {
      for (const url of [
        "https://api.sawabona.dev",
        "https://API.Sawabona.DEV/",
        "https://api.sawabona.dev:443",
        "https://api.sawabona.dev/engine",
      ]) {
        const client = new LicenseClient(url, "saw_k", "test-product", { cacheDir });
        assert.equal(trustedKey(client, HOSTED_KID), HOSTED_KEY, url);
      }
      const built = new LicenseClientBuilder("https://api.sawabona.dev", "saw_k", "test-product")
        .cacheDir(cacheDir)
        .build();
      assert.equal(trustedKey(built, HOSTED_KID), HOSTED_KEY);
    });
  });
});

test("another host gets no built-in key", () => {
  withEnv({}, () => {
    withCacheDir((cacheDir) => {
      for (const url of [
        "https://license.example.com",
        "https://api.sawabona.dev.evil.example",
        "https://evil.api.sawabona.dev",
        "https://sawabona.dev",
      ]) {
        assert.throws(
          () => new LicenseClient(url, "saw_k", "test-product", { cacheDir }),
          /no trust anchor/,
          url,
        );
        // With the development opt-in it builds, and still trusts nothing.
        const dev = new LicenseClient(url, "saw_k", "test-product", {
          cacheDir,
          allowUnsignedFallback: true,
        });
        assert.equal(trustedKey(dev, HOSTED_KID), undefined, url);
      }
    });
  });
});

test("a key pinned for the hosted engine is added to the built-in one", () => {
  withEnv({}, () => {
    withCacheDir((cacheDir) => {
      const client = new LicenseClient("https://api.sawabona.dev", "saw_k", "test-product", {
        cacheDir,
        trustedKeys: { "next-1": KAT_PUBKEY },
      });
      assert.equal(trustedKey(client, HOSTED_KID), HOSTED_KEY);
      assert.equal(trustedKey(client, "next-1"), KAT_PUBKEY);

      // A key the caller pinned under the built-in kid is the one kept.
      const own = new LicenseClient("https://api.sawabona.dev", "saw_k", "test-product", {
        cacheDir,
        trustedKeys: { [HOSTED_KID]: KAT_PUBKEY },
      });
      assert.equal(trustedKey(own, HOSTED_KID), KAT_PUBKEY);
    });
  });
});

test("a pinned key lets a self-hosted client build", () => {
  withEnv({ SAWABONA_ENVIRONMENT: "production" }, () => {
    withCacheDir((cacheDir) => {
      const client = new LicenseClient("https://license.example.com", "saw_k", "test-product", {
        cacheDir,
        trustedKeys: { [HOSTED_KID]: KAT_PUBKEY },
      });
      assert.equal(trustedKey(client, HOSTED_KID), KAT_PUBKEY);
    });
  });
});

test("no trust anchor is refused, and the message names both ways out", () => {
  withEnv({}, () => {
    withCacheDir((cacheDir) => {
      const attempts = [
        () => new LicenseClient("https://license.example.com", "saw_k", "test-product", { cacheDir }),
        () =>
          new LicenseClientBuilder("https://license.example.com", "saw_k", "test-product")
            .cacheDir(cacheDir)
            .build(),
        // The insecure offline cache alone is not a way to build without one.
        () =>
          new LicenseClient("https://license.example.com", "saw_k", "test-product", {
            cacheDir,
            allowInsecureOfflineCache: true,
          }),
      ];
      for (const attempt of attempts) {
        assert.throws(attempt, (err: unknown) => {
          assert.ok(err instanceof SawabonaError);
          assert.match(err.message, /no trust anchor for https:\/\/license\.example\.com/);
          assert.match(err.message, /trustedKey/);
          assert.match(err.message, /GET \/api\/v1\/catalog\/public-key/);
          assert.match(err.message, /allowUnsignedFallback/);
          assert.match(err.message, /refused in production/);
          return true;
        });
      }
    });
  });
});

// ---------------------------------------------------------------------------
// Development opt-ins, and the one variable that refuses them
// ---------------------------------------------------------------------------

type Options = NonNullable<ConstructorParameters<typeof LicenseClient>[3]>;

/** Each development opt-in, alone, on a client that otherwise builds. */
const OPT_INS: Array<{ name: string; url: string; options: Options }> = [
  {
    name: "allowUnsignedFallback",
    url: "https://license.example.com",
    options: { allowUnsignedFallback: true },
  },
  {
    name: "allowInsecureOfflineCache",
    url: "https://license.example.com",
    options: { allowInsecureOfflineCache: true, trustedKeys: { [HOSTED_KID]: KAT_PUBKEY } },
  },
  {
    name: "allowInsecureHttp",
    url: "http://127.0.0.1:8080",
    options: { allowInsecureHttp: true, trustedKeys: { [HOSTED_KID]: KAT_PUBKEY } },
  },
];

function build(url: string, options: Options, cacheDir: string): LicenseClient {
  return new LicenseClient(url, "saw_k", "test-product", { cacheDir, ...options });
}

test("every development opt-in works outside production", () => {
  withCacheDir((cacheDir) => {
    for (const env of [{}, { SAWABONA_ENVIRONMENT: "development" }, { SAWABONA_ENVIRONMENT: "" }, { SAWABONA_ENVIRONMENT: "   " }]) {
      withEnv(env, () => {
        for (const { name, url, options } of OPT_INS) {
          assert.doesNotThrow(() => build(url, options, cacheDir), `${name} ${JSON.stringify(env)}`);
        }
      });
    }
  });
});

test("every development opt-in is refused when SAWABONA_ENVIRONMENT says production", () => {
  withCacheDir((cacheDir) => {
    for (const value of ["production", "prod", "staging", " Production ", "STAGING"]) {
      withEnv({ SAWABONA_ENVIRONMENT: value }, () => {
        for (const { name, url, options } of OPT_INS) {
          assert.throws(
            () => build(url, options, cacheDir),
            (err: unknown) =>
              err instanceof SawabonaError &&
              err.message.includes(name) &&
              /development-only/.test(err.message),
            `${name} ${JSON.stringify(value)}`,
          );
        }
        // Whatever the URL: the hosted engine refuses them too.
        assert.throws(
          () => build("https://api.sawabona.dev", { allowUnsignedFallback: true }, cacheDir),
          /development-only/,
        );
      });
    }
  });
});

test("the production option refuses every opt-in, and cannot relax the variable", () => {
  withCacheDir((cacheDir) => {
    withEnv({}, () => {
      for (const { name, url, options } of OPT_INS) {
        assert.throws(() => build(url, { ...options, production: true }, cacheDir), /development-only/, name);
      }
      assert.throws(
        () =>
          new LicenseClientBuilder("https://license.example.com", "saw_k", "test-product")
            .cacheDir(cacheDir)
            .production(true)
            .allowUnsignedFallback()
            .build(),
        /development-only/,
      );
    });
    withEnv({ SAWABONA_ENVIRONMENT: "production" }, () => {
      for (const { name, url, options } of OPT_INS) {
        assert.throws(() => build(url, { ...options, production: false }, cacheDir), /development-only/, name);
      }
      assert.throws(
        () =>
          new LicenseClientBuilder("https://license.example.com", "saw_k", "test-product")
            .cacheDir(cacheDir)
            .production(false)
            .allowUnsignedFallback()
            .build(),
        /development-only/,
      );
    });
  });
});

test("ENVIRONMENT and NODE_ENV mean nothing to the licence client", () => {
  withCacheDir((cacheDir) => {
    for (const vars of [
      { ENVIRONMENT: "production" },
      { ENVIRONMENT: "staging" },
      { NODE_ENV: "production" },
      { ENVIRONMENT: "production", NODE_ENV: "production" },
      { SAWABONA_ENVIRONMENT: "", ENVIRONMENT: "production", NODE_ENV: "production" },
    ]) {
      withEnv(vars, () => {
        // Not production: every opt-in is accepted.
        for (const { name, url, options } of OPT_INS) {
          assert.doesNotThrow(() => build(url, options, cacheDir), `${name} ${JSON.stringify(vars)}`);
        }
        // And not a relaxation either: no anchor is still refused.
        assert.throws(() => build("https://license.example.com", {}, cacheDir), /no trust anchor/);
      });
    }
  });
});

// ---------------------------------------------------------------------------
// What the hosted client accepts
// ---------------------------------------------------------------------------

test("the hosted client refuses an unsigned online answer", async () => {
  const cacheDir = makeCacheDir();
  const original = globalThis.fetch;
  const seen: string[] = [];
  globalThis.fetch = (async (url: string) => {
    seen.push(url);
    if (url.endsWith("/challenge")) {
      return new Response(
        JSON.stringify({ challenge_id: "ch-1", seed: "1", ops: [{ op_type: "translate", params: { x: 0 } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    const claims = Buffer.from(JSON.stringify({ features: ["pro"], plan: "pro" })).toString("base64url");
    return new Response(
      JSON.stringify({ token: `e30.${claims}.sig`, features: ["pro"], expires_at: "2099-01-01" }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as unknown as typeof fetch;
  try {
    const client = new LicenseClient("https://api.sawabona.dev", "saw_k", "test-product", {
      cacheDir,
      retryAttempts: 1,
      timeoutMs: 1000,
    });
    await assert.rejects(() => client.validate(), LicenseInvalidError);
    assert.equal(client.hasFeature("pro"), false);
    assert.ok(seen.some((u) => u.startsWith("https://api.sawabona.dev/")));
  } finally {
    globalThis.fetch = original;
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// The offline cache
// ---------------------------------------------------------------------------

test("forged unsigned cache entry is rejected (not served) and invalidated when a key is pinned", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = new LicenseClient("https://license.example.com", "saw_k", "test-product", {
      cacheDir,
      retryAttempts: 1,
      timeoutMs: 500,
      trustedKeys: { [HOSTED_KID]: KAT_PUBKEY },
    });

    // A LOCAL FORGERY: the HMAC seal key is locally derivable, so an attacker
    // can write a validly-sealed cache entry with fabricated features but NO
    // signed entitlement. `saveToken` seals it exactly as such a forgery would.
    await seedUnsigned(client, "forged-but-cached");

    // Server unreachable → the only way to "succeed" would be serving the cache.
    await offline(async () => {
      await assert.rejects(() => client.validate());
    });
    const files = existsSync(cacheDir) ? readdirSync(cacheDir) : [];
    assert.deepEqual(
      files.filter((f) => f.startsWith("license_")),
      [],
      "forged cache entry should have been invalidated",
    );
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("the hosted client never serves an unsigned cache", async () => {
  const cacheDir = makeCacheDir();
  try {
    const client = new LicenseClient("https://api.sawabona.dev", "saw_k", "test-product", {
      cacheDir,
      retryAttempts: 1,
      timeoutMs: 500,
    });
    await seedUnsigned(client);
    await offline(async () => {
      await assert.rejects(() => client.validate());
    });
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("allowUnsignedFallback alone never serves an unsigned cache", async () => {
  const cacheDir = makeCacheDir();
  try {
    for (const trustedKeys of [undefined, { [HOSTED_KID]: KAT_PUBKEY }]) {
      const client = new LicenseClient("https://license.example.com", "saw_k", "test-product", {
        cacheDir,
        retryAttempts: 1,
        timeoutMs: 500,
        trustedKeys,
        allowUnsignedFallback: true, // an ONLINE flag: it must not reach the cache
      });
      await seedUnsigned(client);
      await offline(async () => {
        await assert.rejects(() => client.validate());
      });
    }
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("the development-only opt-in is the one way an unsigned cache is served", async () => {
  const cacheDir = makeCacheDir();
  try {
    let served!: LicenseClient;
    withEnv({}, () => {
      served = new LicenseClientBuilder("https://license.example.com", "saw_k", "test-product")
        .cacheDir(cacheDir)
        .allowUnsignedFallback(true)
        .allowInsecureOfflineCache(true)
        .retryAttempts(1)
        .build();
    });
    await seedUnsigned(served, "a.e30.c"); // readable, no exp: the dev path can date it
    const v = await offline(() => served.validate());
    assert.equal(v.source, "cache_fallback");
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});
