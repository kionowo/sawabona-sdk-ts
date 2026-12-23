/**
 * Downgrade protection: a client with a trust anchor refuses a validation
 * response that carries NO signed entitlement (it does not silently fall back
 * to the unsigned JWT). `allowUnsignedFallback` is the development-only opt-out.
 *
 * Run with:
 *   npx tsx --test test/downgrade.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { devClient } from "./support/dev.js";
import { LicenseInvalidError } from "../src/errors.js";

const KAT_PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}
const JWT = `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({
  features: ["pro", "export"],
  plan: "pro",
  plan_name: "Pro",
})}.sig`;

// validate returns 200 with a token but NO signed_entitlement.
function mockUnsignedFetch(): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    if (url.endsWith("/challenge")) {
      return new Response(
        JSON.stringify({ challenge_id: "ch-1", seed: "1", ops: [{ op_type: "translate", params: { x: 0 } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({ token: JWT, features: ["body"], expires_at: "2099-01-01", device_count: 1, device_limit: 5 }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as unknown as typeof fetch;
  return () => { globalThis.fetch = original; };
}

test("pinned key denies an unsigned validation response", async () => {
  const cacheDir = mkdtempSync(join(tmpdir(), "sawabona-dg-"));
  const restore = mockUnsignedFetch();
  try {
    const client = devClient("https://license.example.com", "saw_k", "test-product", {
      cacheDir, retryAttempts: 1, timeoutMs: 1000,
      trustedKeys: { "ed25519-catalog-1": KAT_PUBKEY },
    });
    await assert.rejects(() => client.validate(), LicenseInvalidError);
  } finally {
    restore();
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("allowUnsignedFallback opts a pinned-key client back into TLS-trust", async () => {
  const cacheDir = mkdtempSync(join(tmpdir(), "sawabona-dg-"));
  const restore = mockUnsignedFetch();
  try {
    const client = devClient("https://license.example.com", "saw_k", "test-product", {
      cacheDir, retryAttempts: 1, timeoutMs: 1000,
      trustedKeys: { "ed25519-catalog-1": KAT_PUBKEY },
      allowUnsignedFallback: true,
    });
    const r = await client.validate();
    assert.ok(r.status === "success");
    assert.deepEqual(r.features, ["pro", "export"]); // JWT claims
  } finally {
    restore();
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

test("with the development opt-in, no trust anchor falls back to TLS-trust (no denial)", async () => {
  const cacheDir = mkdtempSync(join(tmpdir(), "sawabona-dg-"));
  const restore = mockUnsignedFetch();
  try {
    const client = devClient("https://license.example.com", "saw_k", "test-product", {
      cacheDir, retryAttempts: 1, timeoutMs: 1000,
    });
    const r = await client.validate();
    assert.ok(r.status === "success");
    assert.deepEqual(r.features, ["pro", "export"]);
  } finally {
    restore();
    rmSync(cacheDir, { recursive: true, force: true });
  }
});

// AllowUnsignedFallback is an ONLINE flag. It opts a pinned-key
// client back into TLS-trust for a RESPONSE; it has never had any business
// authorising a cache entry, which is sealed with a key derived from the
// machine it sits on and is therefore forgeable by whoever runs that machine.
test("allowUnsignedFallback does not extend to the offline cache", async () => {
  const cacheDir = mkdtempSync(join(tmpdir(), "sawabona-downgrade-cache-"));
  try {
    const client = devClient("https://license.example.com", "saw_k", "test-product", {
      cacheDir,
      retryAttempts: 1,
      timeoutMs: 500,
      trustedKeys: { "ed25519-catalog-1": KAT_PUBKEY },
      allowUnsignedFallback: true,
    });

    await (client as unknown as {
      cache: { saveToken: (k: string, t: unknown) => Promise<void> };
    }).cache.saveToken("saw_k", {
      token: JWT,
      features: ["pro"],
      expiresAt: "2099-01-01",
      usageDeltas: {},
      cachedAt: Date.now() / 1000,
    });

    const originalFetch = globalThis.fetch;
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
