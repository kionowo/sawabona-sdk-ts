/**
 * The licence key is not handed to a transport that does not protect it.
 *
 * The key travels in the body of every challenge and validate, so `http://`
 * publishes it to anyone on the path. It was accepted silently. `https://` is
 * now the only scheme a client is built on; a local engine during development
 * is reached through an opt-in that is named, is limited to loopback, and is
 * refused whenever the environment says production or staging.
 *
 * Run with:
 *   npx tsx --test test/server_url.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LicenseClient, LicenseClientBuilder, checkServerUrl } from "../src/client.js";

const KEY = "saw_test_key";
const SLUG = "test-product";

function dir(): string {
  return mkdtempSync(join(tmpdir(), "sawabona-ts-url-"));
}

function withDir(fn: (d: string) => void): void {
  const d = dir();
  try {
    fn(d);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
}

test("plain http is refused", () => {
  withDir((d) => {
    assert.throws(
      () =>
        new LicenseClient("http://license.example.com", KEY, SLUG, {
          cacheDir: d,
          allowUnsignedFallback: true,
        }),
      /must use https/,
    );
  });
});

test("https is accepted", () => {
  withDir((d) => {
    const c = new LicenseClient("https://license.example.com/", KEY, SLUG, {
      cacheDir: d,
      allowUnsignedFallback: true,
    });
    assert.equal((c as unknown as { serverUrl: string }).serverUrl, "https://license.example.com");
  });
});

test("loopback http needs the development opt-in", () => {
  withDir((d) => {
    for (const url of ["http://127.0.0.1:8080/", "http://localhost:8080"]) {
      const c = new LicenseClient(url, KEY, SLUG, {
        cacheDir: d,
        allowUnsignedFallback: true,
        allowInsecureHttp: true,
      });
      assert.equal(
        (c as unknown as { serverUrl: string }).serverUrl,
        url.replace(/\/+$/, ""),
      );
    }
  });
});

test("the opt-in does not reach off the machine", () => {
  withDir((d) => {
    assert.throws(
      () =>
        new LicenseClient("http://192.168.1.10:8080", KEY, SLUG, {
          cacheDir: d,
          allowUnsignedFallback: true,
          allowInsecureHttp: true,
        }),
      /loopback/,
    );
  });
});

test("the opt-in is refused in production", () => {
  withDir((d) => {
    assert.throws(
      () =>
        new LicenseClient("http://127.0.0.1:8080", KEY, SLUG, {
          cacheDir: d,
          allowUnsignedFallback: true,
          allowInsecureHttp: true,
          production: true,
        }),
      /development-only/,
    );
  });
});

test("another scheme is refused", () => {
  withDir((d) => {
    assert.throws(
      () =>
        new LicenseClient("ftp://license.example.com", KEY, SLUG, {
          cacheDir: d,
          allowUnsignedFallback: true,
        }),
      /scheme must be https/,
    );
  });
});

test("a url with no scheme is refused", () => {
  withDir((d) => {
    assert.throws(
      () =>
        new LicenseClient("license.example.com", KEY, SLUG, {
          cacheDir: d,
          allowUnsignedFallback: true,
        }),
      /absolute URL/,
    );
  });
});

test("the builder carries the opt-in", () => {
  withDir((d) => {
    const b = new LicenseClientBuilder("http://127.0.0.1:9/", KEY, SLUG)
      .cacheDir(d)
      .allowUnsignedFallback();
    assert.throws(() => b.build(), /must use https/);
    const c = b.allowInsecureHttp().build();
    assert.equal((c as unknown as { serverUrl: string }).serverUrl, "http://127.0.0.1:9");
  });
});

// ---------------------------------------------------------------------------
// The shapes a hand-written parse reads the wrong half of
// ---------------------------------------------------------------------------

test("user information is refused whatever the scheme", () => {
  // `a@b` is host `b` with user `a`, which is the opposite of how it reads.
  for (const url of [
    "https://127.0.0.1@evil.example/",
    "https://evil.example@127.0.0.1/",
    "http://127.0.0.1@evil.example/",
    "http://evil.example@127.0.0.1/",
    "https://user:password@license.example.com/",
    "https://user@license.example.com/",
  ]) {
    assert.throws(
      () => checkServerUrl(url, { allowInsecureHttp: true }),
      /user information/,
      url,
    );
  }
});

test("a DNS name pointing at loopback is still refused", () => {
  // Accepting one makes the policy depend on a resolver's answer — which the
  // owner of the zone chooses, and can change between this check and the
  // connection.
  for (const url of [
    "http://localtest.me:8080", // a real zone answering 127.0.0.1
    "http://127.0.0.1.nip.io:8080",
    "http://loopback.example:8080",
    "http://localhost.evil.example:8080",
    "http://notlocalhost:8080",
  ]) {
    assert.throws(() => checkServerUrl(url, { allowInsecureHttp: true }), /loopback/, url);
  }
});

test("every loopback address is accepted and nothing else is", () => {
  for (const url of [
    "http://127.0.0.1:1",
    "http://127.9.9.9:1",
    "http://[::1]:1",
    "http://localhost:1",
    "http://LOCALHOST:1",
  ]) {
    assert.doesNotThrow(() => checkServerUrl(url, { allowInsecureHttp: true }), url);
  }
  for (const url of [
    "http://192.168.1.10:1",
    "http://10.0.0.1:1",
    "http://[::2]:1",
    "http://0.0.0.0:1",
  ]) {
    assert.throws(() => checkServerUrl(url, { allowInsecureHttp: true }), url);
  }
});

test("the url kept is the parser's own", () => {
  assert.equal(
    checkServerUrl("https://license.example.com"),
    "https://license.example.com",
  );
  assert.equal(
    checkServerUrl("https://license.example.com/engine/"),
    "https://license.example.com/engine",
  );
});
