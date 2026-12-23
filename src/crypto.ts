/**
 * Geometric-proof computation, backed by the native `sawabona-proof` WASM kernel.
 *
 * The proof is **not** reimplemented in TypeScript. It is computed by the
 * WebAssembly build of the exact same Rust crate (`sawabona-proof`) the server,
 * the Rust SDK and the Python SDK use — so the proof is byte-identical by
 * construction, including the figure selection, descriptor-bound key and the
 * secret-seeded GPV second factor. There is no cross-language drift to maintain.
 *
 * `sha256Hex` / `hmacSha256` below use Node's built-in crypto and exist ONLY for
 * the SDK's *local* token-cache integrity MAC and device-hash derivation —
 * client-side concerns with no wire/protocol contract. The geometric *proof*
 * always goes through the WASM kernel.
 */

import { createHash, createHmac } from "node:crypto";

import { computeProof as wasmComputeProof } from "./native/sawabona_proof.js";

/** SHA-256 hash returned as lowercase hex string. */
export function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/** HMAC-SHA256, returns raw 32-byte digest (local cache MAC only). */
export function hmacSha256(key: Buffer, data: Buffer): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

/** Result of a proof computation. `gpv_proof` is present only when required. */
export interface ProofData {
  challenge_id: string;
  proof: string;
  gpv_proof?: string;
}

/**
 * Compute the geometric proof for a challenge via the native WASM kernel.
 *
 * Drives the single canonical protocol: derive the bootstrap secret, select the
 * figure, fold its descriptor into the proof key, HMAC the operations, and —
 * when `requireGpv` is set — build the seeded single-figure tile and sign its
 * canonical GPV.
 */
export function computeProof(
  licenseKey: string,
  deviceHash: string,
  challengeId: string,
  seed: bigint,
  ops: object[],
  proofVersion = 1,
  requireGpv = false,
): ProofData {
  const raw = wasmComputeProof(
    licenseKey,
    deviceHash,
    challengeId,
    seed,
    JSON.stringify(ops),
    proofVersion,
    requireGpv,
  );
  const out = JSON.parse(raw) as { proof: string; gpv_proof: string | null };
  const result: ProofData = { challenge_id: challengeId, proof: out.proof };
  if (out.gpv_proof != null) {
    result.gpv_proof = out.gpv_proof;
  }
  return result;
}
