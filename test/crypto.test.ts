/**
 * Proof tests — the proof is computed by the native sawabona-proof WASM kernel.
 *
 * Run with:
 *   npx tsx --test test/crypto.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";

import { computeProof } from "../src/crypto.js";

test("proof is deterministic", () => {
  const ops = [{ op_type: "translate", params: { x: 10 } }];
  const p1 = computeProof("key", "dev", "ch1", 42n, ops);
  const p2 = computeProof("key", "dev", "ch1", 42n, ops);
  assert.equal(p1.proof, p2.proof);
  assert.equal(p1.challenge_id, "ch1");
  assert.equal(p1.gpv_proof, undefined); // not required by default
});

test("different challenges produce different proofs", () => {
  const p1 = computeProof("key", "dev", "ch1", 1n, []);
  const p2 = computeProof("key", "dev", "ch2", 1n, []);
  assert.notEqual(p1.proof, p2.proof);
});

test("proof is valid base64 (32-byte HMAC)", () => {
  const p = computeProof("key", "dev", "ch", 0n, []);
  assert.equal(Buffer.from(p.proof, "base64").length, 32);
});

test("gpv_proof present when required", () => {
  const ops = [{ op_type: "rotate", params: { angle: 180 } }];
  const p = computeProof("key", "dev", "ch1", 42n, ops, 1, true);
  assert.ok(p.gpv_proof, "gpv_proof must be present");
  assert.equal(Buffer.from(p.gpv_proof!, "base64").length, 32);
});

test("unsupported proof_version is rejected", () => {
  assert.throws(() => computeProof("key", "dev", "ch1", 1n, [], 2, false));
});

test("known-answer vector matches the kernel golden (TS == Rust == Python == server)", () => {
  const ops = [{ op_type: "rotate", params: { angle: 180 } }];
  const p = computeProof(
    "SAW-KAT-FIXED-KEY",
    "kat-device-hash",
    "chal_kat0000000001",
    7654321n,
    ops,
    1,
    true,
  );
  const got = Buffer.from(p.gpv_proof!, "base64").toString("hex");
  assert.equal(got, "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e");
});
