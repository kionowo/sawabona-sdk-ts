/* tslint:disable */
/* eslint-disable */

/**
 * Compute the geometric proof for a challenge, driving the single canonical
 * protocol via the kernel. `ops_json` is the JSON array of `{op_type, params}`
 * operations exactly as returned by the challenge endpoint.
 *
 * Returns a JSON string `{"proof": "<b64>", "gpv_proof": "<b64>"|null}`.
 */
export function computeProof(license_key: string, device_hash: string, challenge_id: string, seed: bigint, ops_json: string, proof_version: number, require_gpv: boolean): string;

/**
 * SHA-256 → hex. Exposed so the JS layer derives the device hash through the
 * same primitive as everything else.
 */
export function sha256Hex(data: Uint8Array | number[]): string;
