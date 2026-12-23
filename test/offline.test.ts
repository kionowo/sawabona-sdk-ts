/**
 * The offline-token Known-Answer Test, shared with every SDK and checked
 * against the engine's signer: `sawabona/docs/security/offline_token_kat.json`.
 *
 * Run with:
 *   npx tsx --test test/offline.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OFFLINE_CLOCK_SKEW_SECONDS,
  OFFLINE_REFUSALS,
  OFFLINE_TOKEN_MAX_BYTES,
  OfflineTokenRefused,
  SawabonaError,
  TrustedKeys,
  verifyOfflineToken,
} from "../src/index.js";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const KAT_PATH = resolve(REPO, "..", "sawabona", "docs", "security", "offline_token_kat.json");

interface Case {
  name: string;
  envelope?: Record<string, unknown>;
  envelope_text?: string;
  envelope_b64?: string;
  now: number;
  product_slug: string;
  reason?: string;
  payload?: Record<string, unknown>;
}

interface Kat {
  kid: string;
  pubkey_b64: string;
  clock_skew_seconds: number;
  accepted: Case[];
  refused: Case[];
}

function loadKat(): Kat {
  // Not a skip: a KAT test that passes because it found no KAT tests nothing.
  if (!existsSync(KAT_PATH)) {
    throw new Error(
      `the offline-token KAT is not at ${KAT_PATH}. It is the engine's; ` +
        "check out kionowo/sawabona beside this repository.",
    );
  }
  return JSON.parse(readFileSync(KAT_PATH, "utf-8")) as Kat;
}

const KAT = loadKat();
const KEYS = TrustedKeys.fromPins({ [KAT.kid]: KAT.pubkey_b64 });

function envelopeOf(c: Case): string | Uint8Array {
  if (c.envelope_b64 !== undefined) return new Uint8Array(Buffer.from(c.envelope_b64, "base64"));
  return c.envelope_text !== undefined ? c.envelope_text : JSON.stringify(c.envelope);
}

function utc(value: string): number {
  const seconds = Date.parse(value) / 1000;
  assert.ok(Number.isFinite(seconds), value);
  return seconds;
}

function refusalOf(fn: () => unknown): OfflineTokenRefused {
  try {
    fn();
  } catch (exc) {
    assert.ok(exc instanceof OfflineTokenRefused, `not an OfflineTokenRefused: ${String(exc)}`);
    return exc;
  }
  assert.fail("the token was accepted");
}

test("the KAT carries accepted and refused cases", () => {
  assert.ok(KAT.accepted.length > 0);
  assert.ok(KAT.refused.length > 0);
  assert.equal(KAT.clock_skew_seconds, OFFLINE_CLOCK_SKEW_SECONDS);
});

for (const c of KAT.accepted) {
  test(`accepted: ${c.name} recovers its payload`, () => {
    const licence = verifyOfflineToken(envelopeOf(c), KEYS, c.product_slug, c.now);
    const p = c.payload as Record<string, unknown>;
    assert.equal(licence.kid, KAT.kid);
    assert.equal(licence.licenseId, p["license_id"]);
    assert.equal(licence.licenseKeyHash, p["license_key_hash"]);
    assert.equal(licence.tenantId, p["tenant_id"]);
    assert.equal(licence.productSlug, p["product_slug"]);
    assert.equal(licence.planSlug, p["plan_slug"]);
    assert.equal(licence.tier, p["tier"]);
    assert.equal(licence.issuedAt, utc(p["issued_at"] as string));
    assert.equal(licence.expiresAt, utc(p["expires_at"] as string));
    assert.deepEqual(licence.scope, p["scope"] ?? null);
    assert.deepEqual(licence.metadata, p["metadata"] ?? {});
    assert.equal(licence.quantity, p["quantity"] ?? null);
    assert.equal(licence.maxActivations, p["max_activations"] ?? null);
  });
}

for (const c of KAT.refused) {
  test(`refused: ${c.name} is refused with ${c.reason}`, () => {
    const refused = refusalOf(() => verifyOfflineToken(envelopeOf(c), KEYS, c.product_slug, c.now));
    assert.equal(refused.reason, c.reason);
    assert.ok(refused.message.length > 0);
  });
}

test("the KAT exercises every code", () => {
  const used = new Set(KAT.refused.map((c) => c.reason));
  for (const code of OFFLINE_REFUSALS) assert.ok(used.has(code), code);
});

test("bytes are read as the file is", () => {
  const c = KAT.accepted[0];
  const raw = new TextEncoder().encode(JSON.stringify(c.envelope));
  assert.ok(verifyOfflineToken(raw, KEYS, c.product_slug, c.now).licenseId);
});

test("an envelope over 64 KiB is unreadable", () => {
  const big = " ".repeat(OFFLINE_TOKEN_MAX_BYTES + 1);
  assert.equal(refusalOf(() => verifyOfflineToken(big, KEYS, "kat-product", 0)).reason, "offline_token_unreadable");
});

test("a boolean is not a schema_version", () => {
  const c = KAT.accepted[0];
  const env = JSON.stringify({ ...c.envelope, schema_version: true });
  assert.equal(
    refusalOf(() => verifyOfflineToken(env, KEYS, c.product_slug, c.now)).reason,
    "offline_token_unreadable",
  );
});

test("base64 without its padding is unreadable", () => {
  const c = KAT.accepted[0];
  const env = c.envelope as Record<string, string>;
  const unpadded = JSON.stringify({ ...env, signature: env["signature"].replace(/=+$/, "") });
  assert.equal(
    refusalOf(() => verifyOfflineToken(unpadded, KEYS, c.product_slug, c.now)).reason,
    "offline_token_unreadable",
  );
});

test("with no key pinned every token is refused", () => {
  const c = KAT.accepted[0];
  assert.equal(
    refusalOf(() => verifyOfflineToken(envelopeOf(c), new TrustedKeys(), c.product_slug, c.now)).reason,
    "offline_token_unknown_key",
  );
});

test("a refusal is a SawabonaError", () => {
  const c = KAT.refused[0];
  const refused = refusalOf(() => verifyOfflineToken(envelopeOf(c), KEYS, c.product_slug, c.now));
  assert.ok(refused instanceof SawabonaError);
});

/** Sign a payload with the KAT's key, built from its documented seed. */
function signWithKatKey(
  payload: Record<string, unknown>,
  rewrite: (json: string) => string = (json) => json,
): string {
  const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 7 + 11) % 256));
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pub = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(12);
  assert.equal(pub.toString("base64"), KAT.pubkey_b64, "the seed does not give the KAT's key");
  const bytes = Buffer.from(rewrite(JSON.stringify(payload)), "utf-8");
  return JSON.stringify({
    schema_version: 1,
    payload_b64: bytes.toString("base64"),
    signature: sign(null, bytes, key).toString("base64"),
    kid: KAT.kid,
  });
}

test("a year below 100 is read as written, not as 19xx", () => {
  const c = KAT.accepted[0];
  const payload = { ...(c.payload as Record<string, unknown>), issued_at: "0001-01-01T00:00:00Z", expires_at: "9999-12-31T23:59:59Z" };
  const licence = verifyOfflineToken(signWithKatKey(payload), KEYS, c.product_slug, c.now);
  assert.equal(licence.issuedAt, -62_135_596_800);
  assert.equal(licence.expiresAt, 253_402_300_799);
});

test("a quantity above a signed 32-bit integer is unreadable", () => {
  const c = KAT.accepted[0];
  const payload = { ...(c.payload as Record<string, unknown>), quantity: 2_147_483_648 };
  assert.equal(
    refusalOf(() => verifyOfflineToken(signWithKatKey(payload), KEYS, c.product_slug, c.now)).reason,
    "offline_token_unreadable",
  );
  const atMax = { ...(c.payload as Record<string, unknown>), quantity: 2_147_483_647 };
  assert.equal(verifyOfflineToken(signWithKatKey(atMax), KEYS, c.product_slug, c.now).quantity, 2_147_483_647);
});

test("a machine ceiling above a signed 32-bit integer is unreadable", () => {
  const c = KAT.accepted[0];
  const payload = { ...(c.payload as Record<string, unknown>), max_activations: 2_147_483_648 };
  assert.equal(
    refusalOf(() => verifyOfflineToken(signWithKatKey(payload), KEYS, c.product_slug, c.now)).reason,
    "offline_token_unreadable",
  );
  const atMax = { ...(c.payload as Record<string, unknown>), max_activations: 2_147_483_647 };
  assert.equal(
    verifyOfflineToken(signWithKatKey(atMax), KEYS, c.product_slug, c.now).maxActivations,
    2_147_483_647,
  );
});

test("an escaped surrogate pair is read as the character it writes", () => {
  // The escape is written into the JSON text itself: JSON.stringify would
  // emit the emoji as raw UTF-8 and never exercise the escape.
  const c = KAT.accepted[0];
  const pair = "\\ud83d\\ude00";
  const payload = { ...(c.payload as Record<string, unknown>), metadata: { application: "PAIR" } };
  const signed = signWithKatKey(payload, (json) => json.replace('"PAIR"', `"${pair}"`));
  const text = `{"note":"${pair}",${signed.slice(1)}`;
  const licence = verifyOfflineToken(text, KEYS, c.product_slug, c.now);
  assert.equal(licence.metadata["application"], "\u{1F600}");
});

test("the README publishes every code", () => {
  const readme = readFileSync(resolve(REPO, "README.md"), "utf-8");
  for (const code of OFFLINE_REFUSALS) assert.ok(readme.includes(`\`${code}\``), code);
});
