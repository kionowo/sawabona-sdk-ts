/**
 * A redirect must not choose where the licence key goes.
 *
 * Every request this SDK makes carries the key — in the body of the challenge
 * and the validate, in the `Authorization` header of the usage call. `fetch`
 * follows up to twenty redirects by default, and HTTP 307 and 308 re-send the
 * body unchanged: a server answering one hands the key to a host that passed
 * none of the checks in `checkServerUrl`, a plain-HTTP one included.
 *
 * Run with:
 *   npx tsx --test test/redirects.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient } from "../src/client.js";
import { devClient } from "./support/dev.js";

const KEY = "REDIRECT-TEST-KEY";
const SLUG = "demo";

/** A server that answers `status` with a Location pointing at `target`. */
function redirector(status: number, target: string): Promise<{ server: Server; url: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      res.writeHead(status, { location: target + (req.url ?? "") });
      res.end();
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

/** A server that records every request it receives and answers a usable body. */
function recorder(): Promise<{ server: Server; url: string; hits: string[] }> {
  const hits: string[] = [];
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      hits.push(`${req.method} ${req.url}`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ challenge_id: "ch", seed: 1, ops: [], status: "ok" }));
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}`, hits });
    });
  });
}

function client(url: string, dir: string): LicenseClient {
  return devClient(url, KEY, SLUG, {
    cacheDir: dir,
    retryAttempts: 1,
    timeoutMs: 3000,
    allowInsecureHttp: true,
    allowUnsignedFallback: true,
  });
}

test("a challenge redirect is not followed, at any status", async () => {
  const elsewhere = await recorder();
  const dir = mkdtempSync(join(tmpdir(), "sawabona-ts-redirect-"));
  try {
    for (const status of [301, 302, 303, 307, 308]) {
      const hop = await redirector(status, elsewhere.url);
      try {
        // The redirect is an unexpected status, so validation fails. The point
        // is that it fails HERE rather than succeeding somewhere else.
        await assert.rejects(() => client(hop.url, dir).validate(), `status ${status}`);
      } finally {
        hop.server.close();
      }
    }
    assert.deepEqual(elsewhere.hits, [], "the licence key reached the redirect target");
  } finally {
    elsewhere.server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a 307/308 does not re-send the body to another host", async () => {
  // 307 and 308 are the ones that matter: they preserve the method AND the
  // body, which is where the licence key is.
  const elsewhere = await recorder();
  const dir = mkdtempSync(join(tmpdir(), "sawabona-ts-redirect-body-"));
  try {
    for (const status of [307, 308]) {
      const hop = await redirector(status, elsewhere.url);
      try {
        await assert.rejects(() => client(hop.url, dir).validate(), `status ${status}`);
      } finally {
        hop.server.close();
      }
    }
    assert.deepEqual(elsewhere.hits, [], "the body carrying the licence key was re-sent");
  } finally {
    elsewhere.server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a usage redirect does not carry the bearer token away", async () => {
  const elsewhere = await recorder();
  const dir = mkdtempSync(join(tmpdir(), "sawabona-ts-redirect-usage-"));
  const hop = await redirector(307, elsewhere.url);
  try {
    await client(hop.url, dir).trackUsage("api_call", 1).catch(() => undefined);
    assert.deepEqual(elsewhere.hits, [], "the bearer token reached the redirect target");
  } finally {
    hop.server.close();
    elsewhere.server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
