# sawabona-sdk 0.1.0

The first release of the Sawabona TypeScript SDK on npm.

```bash
npm install sawabona-sdk
```

## What it does

- **Validate a licence** against a Sawabona engine over HTTPS
  (`LicenseClient`, `LicenseClientBuilder`): the challenge, the geometric
  proof, then `validate()`, retried with backoff. The proof is computed by the
  `sawabona-proof` kernel, the same Rust crate the engine uses, compiled to
  WebAssembly and shipped inside the package.
- **Verify the signed entitlement** (Ed25519), everywhere and by default.
  The hosted engine's key (`api.sawabona.dev`, `ed25519-catalog-1`) is built
  in; a self-hosted engine's key is pinned in your build, and a client with no
  trust anchor is refused when it is built. An entitlement that does not
  verify, or one issued for another product, machine, challenge or licence
  key, is refused, and a response with no entitlement at all is refused too.
  `features`, `plan` and `planName` come from the verified entitlement. The
  development opt-ins (`allowUnsignedFallback`, `allowInsecureOfflineCache`,
  `allowInsecureHttp`) are refused when `SAWABONA_ENVIRONMENT` is
  `production`, `prod` or `staging`, the only variable the SDK reads for this.
- **Work through an outage**: the last validation is cached and served for up
  to `offlineGraceHours` (72 by default), only while its entitlement verifies
  again. Usage tracked offline is kept on disk, one file per event, and
  replayed under its original idempotency key; several processes can share one
  cache directory.
- **Track usage** (`trackUsage`) and pre-check a signed limit (`checkQuota`).
  An allowance used up (`429` `quota_exhausted`) throws
  `UsageQuotaExhaustedError` and the event is not kept; buffered events refused
  that way are returned by `takeDroppedUsage()`.
- **Read an offline licence token with no network** (`verifyOfflineToken`):
  eight checks in a fixed order, each refusal an `OfflineTokenRefused` with a
  stable `reason` code, the payload returned as `OfflineLicence`, including
  `scope`, `metadata`, `quantity` and `maxActivations`.
- **Verify an entitlement without a client** (`verifyEntitlement`,
  `TrustedKeys`).
- **Manage subscriptions from your server** (`BillingClient`, from
  `sawabona-sdk/server` only): read, change plan, cancel at period end,
  resume, payment capabilities and the provider's billing portal; a refusal is
  `BillingRefusedError`. It refuses to construct in a browser.

The SDK checks itself against the engine's shared conformance vectors and its
offline-token Known-Answer Test, like every Sawabona SDK.

## Platforms

Node.js 18 or later, as an ES module (`import`) or CommonJS (`require`), with
TypeScript types for both. Node only: the WebAssembly kernel is loaded from
the package's own directory with `node:fs`, so the SDK does not run in a
browser, and the module uses WebAssembly reference types, which Node 16 cannot
load. No native addon and no install script.

## Licence

Apache-2.0. The embedded `sawabona-proof` kernel is Apache-2.0 too; its NOTICE
is reproduced in this package's NOTICE.
