/**
 * Checks run against the INSTALLED package, not this repository: copy
 * pack-smoke.mjs, pack-smoke.cjs and this file into a directory where the
 * packed tarball is installed, then run
 *
 *   node pack-smoke.mjs <sawabona>/docs/security/offline_token_kat.json
 *   node pack-smoke.cjs <sawabona>/docs/security/offline_token_kat.json
 *
 * Run from this repository, `sawabona-sdk` would resolve to the checkout
 * itself and prove nothing about the tarball.
 */
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const KERNEL_GOLDEN = "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

async function run({ sdk, server, req, mode }) {
  const katPath = process.argv[2];
  if (!katPath) throw new Error("usage: node pack-smoke.(m|c)js <offline_token_kat.json>");
  const kat = JSON.parse(fs.readFileSync(katPath, "utf-8"));
  let passed = 0;
  const check = (name, ok, detail = "") => {
    if (!ok) throw new Error(`${mode}: ${name} failed ${detail}`);
    passed += 1;
    console.log(`ok   ${name}${detail ? ` (${detail})` : ""}`);
  };

  check("the root exports VERSION 0.x", typeof sdk.VERSION === "string", sdk.VERSION);
  check("sawabona-sdk/server exports BillingClient", typeof server.BillingClient === "function");

  // 1. An offline token, no network: the engine-signed Known-Answer Test.
  const keys = sdk.TrustedKeys.fromPins({ [kat.kid]: kat.pubkey_b64 });
  const valid = kat.accepted.find((c) => c.name === "valid");
  const licence = sdk.verifyOfflineToken(
    Buffer.from(JSON.stringify(valid.envelope)),
    keys,
    valid.product_slug,
    valid.now,
  );
  check("the KAT's valid offline token is accepted", licence.productSlug === valid.product_slug, licence.planSlug);
  const bad = kat.refused[0];
  let reason;
  try {
    const text = bad.envelope_text ?? JSON.stringify(bad.envelope);
    sdk.verifyOfflineToken(Buffer.from(text), keys, bad.product_slug, bad.now);
  } catch (err) {
    reason = err instanceof sdk.OfflineTokenRefused ? err.reason : String(err);
  }
  check("the KAT's first refused token is refused with its reason", reason === bad.reason, reason);

  // 2. The packed WebAssembly kernel against the kernel's golden proof.
  const glue = path.join(path.dirname(req.resolve("sawabona-sdk")), "native", "sawabona_proof.js");
  const kernel = req(glue);
  const out = JSON.parse(
    kernel.computeProof(
      "SAW-KAT-FIXED-KEY",
      "kat-device-hash",
      "chal_kat0000000001",
      7654321n,
      JSON.stringify([{ op_type: "rotate", params: { angle: 180 } }]),
      1,
      true,
    ),
  );
  const gpv = Buffer.from(out.gpv_proof, "base64").toString("hex");
  check("the packed wasm kernel reproduces the golden proof", gpv === KERNEL_GOLDEN, gpv);

  // 3. The public validate() drives the kernel: a proof reaches the engine.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sawabona-pack-smoke-"));
  const realFetch = globalThis.fetch;
  let submitted;
  globalThis.fetch = async (url, init) => {
    const json = (body, status) =>
      new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    if (String(url).endsWith("/challenge")) {
      return json(
        {
          challenge_id: "chal_smoke",
          seed: 42,
          ops: [{ op_type: "translate", params: { x: 10 } }],
          proof_version: 1,
          require_gpv: true,
          expires_at: "2099-01-01T00:00:00Z",
        },
        200,
      );
    }
    submitted = JSON.parse(String(init && init.body)).proof;
    return json({ message: "stop here", reason: "license_expired" }, 400);
  };
  let refusal;
  try {
    const client = new sdk.LicenseClient("https://license.example.com", "SMOKE-KEY", "smoke", {
      cacheDir: dir,
      retryAttempts: 1,
      timeoutMs: 2000,
      trustedKeys: { [kat.kid]: kat.pubkey_b64 },
    });
    await client.validate();
  } catch (err) {
    refusal = err;
  } finally {
    globalThis.fetch = realFetch;
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const bytes = (b64) => (b64 ? Buffer.from(b64, "base64").length : 0);
  check(
    "validate() submitted a proof computed by the kernel",
    !!submitted && bytes(submitted.proof) === 32 && bytes(submitted.gpv_proof) === 32,
  );
  check(
    "the engine's refusal code reaches LicenseInvalidError",
    refusal instanceof sdk.LicenseInvalidError && refusal.reason === "license_expired",
    refusal && refusal.reason,
  );

  console.log(`${mode}: all ${passed} checks passed on Node ${process.version}`);
}

module.exports = { run };
