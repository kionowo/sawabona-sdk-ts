/**
 * Verification tests for the Ed25519 signed entitlement envelope.
 *
 * The KAT (Known-Answer Test) vector is the cross-impl parity anchor — the
 * exact same envelope + public key the engine and every other SDK verify
 * (see ../../sawabona/docs/security/entitlement_kat.json).
 *
 * Run with:
 *   npx tsx --test test/entitlement.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";

import { TrustedKeys, verifyEntitlement, type SignedEntitlement } from "../src/entitlement.js";
import { LicenseInvalidError } from "../src/errors.js";

const KAT_PUBKEY_B64 = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
const KAT_KID = "ed25519-catalog-1";
const KAT_PAYLOAD_B64 =
  "eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoi" +
  "ZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEt" +
  "MTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6Indp" +
  "ZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpb" +
  "Imhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9u" +
  "Y2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5i" +
  "ZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ==";
const KAT_SIGNATURE =
  "DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPE" +
  "Qc8wAxfFBQ==";
const KAT_IAT = 1781258400;
const KAT_EXP = 1781431200;
const KAT_NOW = KAT_IAT + 3600;

function katEnvelope(): SignedEntitlement {
  return {
    schema_version: 1,
    kid: KAT_KID,
    payload_b64: KAT_PAYLOAD_B64,
    signature: KAT_SIGNATURE,
  };
}

function katKeys(): TrustedKeys {
  return TrustedKeys.fromPins({ [KAT_KID]: KAT_PUBKEY_B64 });
}

test("KAT verifies and recovers claims", () => {
  const claims = verifyEntitlement(katEnvelope(), katKeys(), KAT_NOW);
  assert.equal(claims.license_id, "11111111-1111-1111-1111-111111111111");
  assert.equal(claims.tenant_id, "tenant-abc");
  assert.equal(claims.product_slug, "widget");
  assert.equal(claims.plan, "harmony");
  assert.equal(claims.plan_name, "Harmony");
  assert.deepEqual(claims.features, ["harmony"]);
  assert.equal(claims.device_hash, "device-hash-xyz");
  assert.equal(claims.challenge_nonce, "challenge-123");
});

test("tampered payload is denied", () => {
  const env = katEnvelope();
  const p = Buffer.from(env.payload_b64);
  p[10] = p[10] === 0x42 ? 0x41 : 0x42; // flip one char
  env.payload_b64 = p.toString();
  assert.throws(() => verifyEntitlement(env, katKeys(), KAT_NOW), LicenseInvalidError);
});

test("wrong key is denied", () => {
  const keys = TrustedKeys.fromPins({
    [KAT_KID]: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  });
  assert.throws(() => verifyEntitlement(katEnvelope(), keys, KAT_NOW), LicenseInvalidError);
});

test("unknown kid is denied", () => {
  const keys = TrustedKeys.fromPins({ "other-kid": KAT_PUBKEY_B64 });
  assert.throws(() => verifyEntitlement(katEnvelope(), keys, KAT_NOW), LicenseInvalidError);
});

test("empty keyset denies", () => {
  assert.throws(
    () => verifyEntitlement(katEnvelope(), new TrustedKeys(), KAT_NOW),
    LicenseInvalidError,
  );
});

test("envelope kid swap is denied", () => {
  const env = katEnvelope();
  env.kid = "attacker-kid";
  const keys = TrustedKeys.fromPins({ "attacker-kid": KAT_PUBKEY_B64 });
  assert.throws(() => verifyEntitlement(env, keys, KAT_NOW), LicenseInvalidError);
});

test("expired is denied", () => {
  assert.throws(
    () => verifyEntitlement(katEnvelope(), katKeys(), KAT_EXP + 1),
    LicenseInvalidError,
  );
});

test("not yet valid is denied", () => {
  assert.throws(
    () => verifyEntitlement(katEnvelope(), katKeys(), KAT_IAT - 1),
    LicenseInvalidError,
  );
});

test("schema_version mismatch is denied", () => {
  const env = { ...katEnvelope(), schema_version: 2 };
  assert.throws(() => verifyEntitlement(env, katKeys(), KAT_NOW), LicenseInvalidError);
});

test("non-object envelope is denied", () => {
  assert.throws(() => verifyEntitlement("nope", katKeys(), KAT_NOW), LicenseInvalidError);
  assert.throws(() => verifyEntitlement(null, katKeys(), KAT_NOW), LicenseInvalidError);
});

// ---------------------------------------------------------------------------
// Mandatory claims. A signature over a payload that lacks one proves nothing
// about the licence, so each gap is a denial — tested with envelopes signed
// here, one missing or mistyped claim at a time.
// ---------------------------------------------------------------------------

import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";

const FRESH_KID = "fresh-test-key";
const FRESH = generateKeyPairSync("ed25519");
const FRESH_PUB_B64 = (FRESH.publicKey.export({ format: "der", type: "spki" }) as Buffer)
  .subarray(-32)
  .toString("base64");
const FRESH_NOW = 1_800_000_000;

function freshClaims(): Record<string, unknown> {
  return {
    schema_version: 1,
    token_type: "entitlement_v1",
    kid: FRESH_KID,
    license_id: "lic-1",
    tenant_id: "tenant-1",
    product_slug: "widget",
    jti: "jti-1",
    iat: FRESH_NOW - 60,
    nbf: FRESH_NOW - 60,
    exp: FRESH_NOW + 3600,
    features: ["pro"],
  };
}

function signedFresh(payload: Record<string, unknown>): SignedEntitlement {
  const bytes = Buffer.from(JSON.stringify(payload), "utf-8");
  return {
    schema_version: 1,
    kid: FRESH_KID,
    payload_b64: bytes.toString("base64"),
    signature: cryptoSign(null, bytes, FRESH.privateKey).toString("base64"),
  };
}

const freshKeys = () => TrustedKeys.fromPins({ [FRESH_KID]: FRESH_PUB_B64 });

test("a freshly signed complete entitlement verifies", () => {
  const claims = verifyEntitlement(signedFresh(freshClaims()), freshKeys(), FRESH_NOW);
  assert.equal(claims.license_id, "lic-1");
  assert.deepEqual(claims.features, ["pro"]);
});

const DEFECTS: Array<[string, (c: Record<string, unknown>) => void]> = [];
for (const name of ["kid", "token_type", "license_id", "tenant_id", "product_slug", "jti"]) {
  DEFECTS.push([`${name} omitted`, (c) => delete c[name]]);
  DEFECTS.push([`${name} empty`, (c) => (c[name] = "")]);
  DEFECTS.push([`${name} not a string`, (c) => (c[name] = 42)]);
}
for (const name of ["iat", "nbf", "exp"]) {
  DEFECTS.push([`${name} omitted`, (c) => delete c[name]]);
  DEFECTS.push([`${name} a string`, (c) => (c[name] = String(c[name]))]);
  DEFECTS.push([`${name} not an integer`, (c) => (c[name] = (c[name] as number) + 0.5)]);
  DEFECTS.push([`${name} null`, (c) => (c[name] = null)]);
}
DEFECTS.push(["nbf equal to exp", (c) => (c.nbf = c.exp)]);
DEFECTS.push(["nbf after exp", (c) => (c.nbf = (c.exp as number) + 1)]);
DEFECTS.push(["features omitted", (c) => delete c.features]);
DEFECTS.push(["features not an array", (c) => (c.features = "pro")]);
DEFECTS.push(["features holding a non-string", (c) => (c.features = ["pro", 7])]);

for (const [what, mutate] of DEFECTS) {
  test(`denied when ${what}`, () => {
    const claims = freshClaims();
    mutate(claims);
    assert.throws(
      () => verifyEntitlement(signedFresh(claims), freshKeys(), FRESH_NOW),
      LicenseInvalidError,
    );
  });
}
