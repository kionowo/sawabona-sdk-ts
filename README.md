# sawabona-sdk (TypeScript)

TypeScript/Node.js SDK for validating [Sawabona](https://sawabona.dev) licenses over HTTP. It follows the `LicenseClientBuilder` / `LicenseClient` surface of the Python and Rust SDKs.

## Installation

```bash
npm install sawabona-sdk
```

Node.js 18 or later, from an ES module (`import`) or CommonJS (`require`),
with TypeScript types for both. The proof kernel ships inside the package as
WebAssembly; there is no native addon and no install script.

### From a checkout

For contributors. The compiled kernel (`src/native/`) is committed, so
building and testing need no Rust. The tests read the engine's conformance
vectors and Known-Answer Tests from a `sawabona` checkout beside this one:

```bash
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-ts.git
cd sawabona-sdk-ts
npm ci
npm run build
npm test
```

`npm run build:wasm` rebuilds `src/native/` from `wasm/`, which takes the
`sawabona-proof` kernel from crates.io; it needs a Rust toolchain with the
`wasm32-unknown-unknown` target and `wasm-pack`.

## Quick Start

```typescript
import { LicenseClient } from "sawabona-sdk";

const client = new LicenseClient(
  "https://api.sawabona.dev",
  "YOUR_LICENSE_KEY",
  "your-product",
);

const result = await client.validate();
if (result.status === "success") {
  console.log("License valid!", result.features);
}

if (client.hasFeature("premium")) {
  // unlock premium features
}
```

The licence key and the product slug are yours. `https://api.sawabona.dev` is
the engine Sawabona hosts, and its signing key is built into the SDK, so there
is nothing to configure. A self-hosted engine signs with its own key, which you
pin (see [Trust and production](#trust-and-production)).

## Builder Pattern

```typescript
import { LicenseClientBuilder } from "sawabona-sdk";

// A self-hosted engine's public key, from its GET /api/v1/catalog/public-key
// (see below). The hosted engine needs none.
const PUBKEY_B64 = "<public_key_b64>";

const client = new LicenseClientBuilder(
  "https://licence.example.com",
  "YOUR_LICENSE_KEY",
  "your-product",
)
  .cacheDir("/tmp/license-cache")
  .offlineGraceHours(24)
  .retryAttempts(5)
  .timeoutMs(15_000)
  .trustedKey("ed25519-catalog-1", PUBKEY_B64)   // verify entitlements (see below)
  .build();
```

## Trust and production

`validate()` also returns a **signed entitlement** — an Ed25519 envelope the
SDK verifies against a **trust anchor**, a public key compiled into your
program. This is the real client-side integrity check (the `token` JWT is HS256
and can't be verified without the server secret), and it is **re-verified on
cache load**, so a forged offline cache entry is rejected too. Signed
entitlements are required **everywhere by default**, not only in production.
Uses Node's built-in `crypto` — no extra dependency.

- **The hosted engine needs no pinning.** For a URL whose host is
  `api.sawabona.dev` (any case, any port), the SDK trusts the hosted engine's
  key, which it carries as `HOSTED_TRUST_ANCHORS` (exported from the package
  root, with `HOSTED_ENGINE_HOSTS`). It is built in rather than fetched because
  a licence's adversary is the machine's own user, who can install a
  certificate authority and answer in the engine's place: a key the program
  obtains at run time anchors nothing.
- **A self-hosted engine: pin its key.** For any other host nothing is built
  in, and a client with no key is refused when it is built, with a
  `SawabonaError` that says how to fix it. Read the key once from
  `GET https://<engine>/api/v1/catalog/public-key`
  (`{ "public_key_b64": "...", "kid": "..." }`) and embed it as a constant, as
  below. A key you pin for the hosted engine is added to the built-in one.

```typescript
const client = new LicenseClientBuilder(url, key, "your-product")
  .trustedKey("ed25519-catalog-1", PUBKEY_B64)   // pin current + next for rotation
  .build();
// or: new LicenseClient(url, key, slug, { trustedKeys: { "ed25519-catalog-1": PUBKEY_B64 } })
```

- **Verification is fail-closed.** Bad signature / unknown `kid` / expired /
  another product, machine, challenge or licence key — **or a response with no
  signed entitlement at all** (a downgrade attempt) — throws
  `LicenseInvalidError`. The SDK never falls back to the unsigned body or to a
  cache it cannot verify; `features`/`plan` come from the **verified**
  entitlement.
- **Development opt-ins**, set in code, for a local engine that does not sign:
  `allowUnsignedFallback` accepts an unsigned online answer (TLS trust, and it
  lets a client with no trust anchor be built), `allowInsecureOfflineCache`
  serves an unsigned offline cache (a cached token past its `exp`, or one the
  SDK cannot decode, is still refused), `allowInsecureHttp` accepts `http://`
  to a loopback address. **Each is refused when the client is built in
  production.**
- **`SAWABONA_ENVIRONMENT` is the only variable the SDK reads** to learn where
  it runs: `production`, `prod` or `staging` (trimmed, any case) is production;
  unset or empty is not. `ENVIRONMENT` and `NODE_ENV` belong to your
  application and mean nothing to the SDK. The `production: true` option (the
  builder's `.production()`) also says production; `false` does not override
  the variable.

## Engine refusals

A refusal carries the engine's sentence and its stable code separately:
`LicenseInvalidError.detail` / `BillingRefusedError.message` is the engine's
`message`, falling back to `error` for a body that carries the sentence
there, and `reason` is the engine's `reason` only. Branch on `reason`; `error`
is a generic code such as `bad_request` and is never surfaced as either.

## Verifying an offline token (no network)

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
the plan allows). `verifyOfflineToken` reads it with nothing but the bytes,
the pinned keys and the clock. It opens no connection and needs no
`LicenseClient`. It is synchronous, like `verifyEntitlement`.

```typescript
import { readFileSync } from "node:fs";
import { TrustedKeys, verifyOfflineToken, OfflineTokenRefused } from "sawabona-sdk";

// Pinned in the build: the vendor's registered key, or the engine's
// catalogue key (`GET /api/v1/catalog/public-key`). Pin the next one beside
// the current one before a rotation.
const keys = TrustedKeys.fromPins({ "ed25519-catalog-1": PUBKEY_B64 });
try {
  const licence = verifyOfflineToken(readFileSync(path), keys, "my-product");
  console.log(`${licence.planSlug} until ${licence.expiresAt}`);
} catch (err) {
  if (err instanceof OfflineTokenRefused && err.reason === "offline_token_expired") {
    // ask for a new file
  } else throw err;
}
```

The fourth argument, `nowUnix`, is the time in unix seconds; it defaults to
the machine's clock.

The keys are passed in code. Never read them from a file or the environment
the holder controls, and never fetch them: a key the program obtains at run
time is no anchor on a machine its holder owns.

The checks run in this order, and the first failure is thrown as
`OfflineTokenRefused`. Its `reason` is a stable code, never reworded; its
`message` is a sentence to show. `OFFLINE_REFUSALS` lists the codes in this
order.

| Check | `reason` when it fails |
|---|---|
| At most 64 KiB, valid UTF-8, JSON with no key written twice and no lone surrogate escape, the four envelope fields with their types, canonical base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| The payload is JSON with no key written twice and no lone surrogate escape, every field present with its type, `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ`, metadata an object of strings, quantity and max_activations whole numbers of at least 1 | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s (`OFFLINE_CLOCK_SKEW_SECONDS`) before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, `OfflineLicence` carries `kid`, `licenseId`, `licenseKeyHash`,
`tenantId`, `productSlug`, `planSlug`, `tier`, `issuedAt` and `expiresAt`
(unix seconds), `scope`, `metadata`, `quantity` and `maxActivations`. `scope`
`null` means the whole product; an array names what of it the licence covers,
in the vendor's words. `metadata` is the vendor's own string-to-string pairs,
`{}` when the token carries none. `quantity` is how many of the product the
licence covers, a whole number from 1 to 2147483647, or `null` when the token
says nothing. `maxActivations` is how many machines the licence may run on, the
engine's "Max activations" (payload field `max_activations`), with the same
range, or `null` when the token states no ceiling, as tokens issued before the
field do.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `maxActivations` keeps its own count.

Every SDK checks itself against the same Known-Answer Test,
`sawabona/docs/security/offline_token_kat.json`, which the engine re-signs.
`npm test` reads it from a `sawabona` checkout beside this repository and
fails when it is missing.

## Validation

```typescript
const result = await client.validate();

// Result includes:
// - status: "success"
// - token: JWT token string
// - features: string[] of enabled features  ← from the verified entitlement
// - source: "online" | "cache" | "cache_fallback"
// - plan: string | undefined                ← from the verified entitlement
// - planName: string | undefined            ← from the verified entitlement
// - deviceCount / deviceLimit (optional)
```

Validation uses a two-step geometric-proof challenge flow. Results are cached locally with HMAC sealing for **corruption / cross-machine detection only** (see [Security](#security) — the seal is *not* tamper-proof against a local attacker).

### Response contract alignment with Python and Rust SDKs

`features`, `plan`, and `planName` come from the **Ed25519-verified entitlement** (see [Trust and production](#trust-and-production)) — the real client-side integrity anchor. Only under the development opt-in `allowUnsignedFallback` are they decoded from the **JWT payload** (HS256, *not* verifiable client-side), with integrity resting on **TLS to the server**. See [Security](#security).

```typescript
const result = await client.validate();
console.log(result.plan);      // e.g. "pro" — from the verified entitlement
console.log(result.planName);  // e.g. "Pro Plan"
console.log(result.features);  // e.g. ["analytics", "export"]
```

## Feature Gating

```typescript
// After validate()
if (client.hasFeature("advanced-analytics")) {
  // feature is enabled
}

const allFeatures = client.getFeatures();
```

## Usage Tracking

```typescript
const usage = await client.trackUsage("api_call", 1, {
  endpoint: "/v1/data",
});

// If offline, usage is buffered locally and replayed on the next
// successful trackUsage when connectivity returns (replay-and-clear).
if (usage.status === "offline") {
  console.log("Usage tracked locally");
}
```

`metadata` is accepted and not sent. `trackUsage` throws `SawabonaError` when an event can be neither sent nor stored locally. A quantity of `NaN` or `Infinity` is never stored: it cannot be sent later or counted by a quota.

### When the allowance is used up

The engine answers `429` with `reason: "quota_exhausted"` and a `resets_at`
date. That event can never be counted: sent again it is refused again, and sent
after the reset it would be charged to the wrong period. So the SDK does not
keep it:

- a live `trackUsage` throws `UsageQuotaExhaustedError` (a `SawabonaError`)
  with `reason` and `resetsAt`, and does not buffer the event;
- a buffered event refused this way during replay is removed from the buffer
  and never sent again. `client.takeDroppedUsage()` returns it as a
  `DroppedUsage` (`eventType`, `units`, `idempotencyKey`, `reason`,
  `resetsAt`); each is returned once.

```typescript
try {
  await client.trackUsage("api_call", 1);
} catch (err) {
  if (err instanceof UsageQuotaExhaustedError) { /* used up until err.resetsAt */ }
}
for (const d of client.takeDroppedUsage()) console.warn("dropped", d.eventType, d.units);
```

A `429` without a `reason` is the engine's request throttle. A buffered event
it refuses stays in the buffer and is retried later with the same key, as after
a network error.

## Quota Checking

```typescript
if (await client.checkQuota("api_call", 10)) {
  // quota allows 10 more units
}
```

`checkQuota` is an optimistic local pre-check, not the engine's answer: it compares the signed monthly limit with the usage buffered offline and not yet sent, and does not see what the engine already counted this period (usage acknowledged earlier, other devices, the month rolling over). It can say `true` to an event the engine then refuses with `429 quota_exhausted` on `trackUsage`, which is the decision. Use it to skip work that is certainly over the limit.

`checkQuota` returns a promise: without `await`, the `if` is always true. It answers `false` when it cannot be sure — no signed limit for that event, or the usage still waiting to be sent could not be read in full.

## Offline Grace Period

When the license server is unreachable, the SDK falls back to cached validation results for up to 72 hours (configurable via `offlineGraceHours`) — only if the cached signed entitlement verifies again against a trust anchor (signature, expiry, product, machine and licence key). An unsigned cache is never served, except under the development opt-in `allowInsecureOfflineCache`. Usage events are buffered locally and **replayed to the server on the next successful `trackUsage`** (replay-and-clear), so the server does not permanently undercount. The buffer is bounded by `SAWABONA_OFFLINE_USAGE_MAX_EVENTS` (default 256), both in distinct event types and in buffered events per type; offline usage is advisory until reconnect.

If the server is unreachable and no cached result can be used (too old, missing or unreadable), `validate()` rejects with a `SawabonaError` and the client drops its licence: `hasFeature()` answers `false` until a validation succeeds again. Usage waiting to be sent is kept. Usage you track in that state is stored locally instead of sent, and the first `trackUsage` after a successful validation (online, or served from the cache) sends it.

Several processes can share one cache directory (`cacheDir`) safely, on Linux, macOS and Windows, with no native addon. Each offline event is written to a file of its own under `license_<hash>.outbox/` in the cache directory. That file stays in one place until the server has acknowledged it; a replay claims an event by creating a marker file beside it, which only one process can do. So two processes never overwrite each other's usage, none waits for another, and a quota check reads every pending event in one pass. There is no lock file. An event a crashed replay left half-sent is sent again under the same idempotency key, and the server counts it once. Usage buffered by an earlier SDK version is moved to the new layout the first time it is seen; while it moves — another process migrating it, or an older SDK still writing it — a quota check counts it where it is, once. Under heavy concurrency the buffer cap can be exceeded by a few events, one per process recording at that moment.

For a detailed explanation of the offline grace period and delta usage tracking, see the [License Service Guide — Offline Mode](https://docs.sawabona.dev/guides/LICENSE-SERVICE-GUIDE/#offline-mode-client-side).

## Security

### What the SDK does NOT verify (read this)

- **Entitlements are verified with Ed25519** against the built-in hosted key or the key you pin (see [Trust and production](#trust-and-production)) — the real client-side integrity anchor, online **and on cache load**, so a forged offline cache is rejected. Bad signature → authoritative `LicenseInvalidError`.
- **The `token` JWT is HS256 (symmetric)** and is *not* verified client-side (the SDK holds no secret, and must not). It's a fallback/diagnostic. Only under the development opt-in `allowUnsignedFallback` do `features`/`plan`/`planName` come from the JWT payload over **TLS** (defense-in-depth, not a signature check).
- **The cache HMAC "seal" is tamper-EVIDENCE, not tamper-PROOF** (its key is locally-reconstructable; the effective local control is `0600`/`0700` perms). It catches accidental corruption / cross-machine copies; the **Ed25519 re-verification on cache load is the real anti-tamper control**.

## When a licence is refused

A licence is refused when the server denies it (`LicenseInvalidError`), or when the SDK will not serve a cached entitlement (bad signature, expired, or unsigned without the development opt-in). Then:

- the client drops its token and features first, so `hasFeature()` answers `false` at once, even while files are still being deleted;
- it deletes the cached token and the usage buffered for that licence;
- it stops reading the cache — neither `validate()` nor `checkQuota()` uses it — until a validation **online** succeeds. A file that could not be deleted, or one another process writes later, cannot bring the licence back.

If a file could not be deleted, the refusal is still what is thrown. The disk error is attached to it as `cacheCleanupError`:

```typescript
try {
  await client.validate();
} catch (err) {
  if (err instanceof SawabonaError && err.cacheCleanupError) {
    console.warn("cached licence files left on disk:", err.cacheCleanupError);
  }
  throw err;
}
```

## Cache Management

```typescript
// Force re-validation by clearing the cache
await client.invalidateCache();
```

`invalidateCache()` drops the licence in the same way as a refusal: features are gone at once, and the cache stays unused until a validation online succeeds. It rejects when a file could not be deleted; the licence is dropped either way.

## Utility Functions

```typescript
import { isValid, hasFeature } from "sawabona-sdk";

const result = await client.validate();
if (isValid(result)) {
  console.log("Valid!");
}
if (hasFeature(result, "premium")) {
  console.log("Premium enabled!");
}
```

## Billing management (server-side)

**Never in the browser, never in a shipped app.** `BillingClient` authenticates
with an engine **API key**, which can manage the subscription of every customer
on your account. It belongs on your own backend only. It is exported from
`sawabona-sdk/server`, not from the package root, and it refuses to construct
where `window` and `document` exist. Your customer portal calls your backend,
and your backend calls this:

```typescript
import { BillingClient } from "sawabona-sdk/server";

const billing = new BillingClient("https://api.sawabona.dev", process.env.SAWABONA_API_KEY!);

const caps = await billing.paymentCapabilities({ provider: "paddle" });
const sub = await billing.subscription({ tenant: "tenant-42", provider: "paddle" });
if (sub.canCancel && caps.cancelsAtPeriodEnd) {
  const change = await billing.cancelSubscription({ tenant: "tenant-42", provider: "paddle" });
  // change.status === "canceling": access continues until change.currentPeriodEnd
}
const portal = await billing.billingPortalUrl({
  tenant: "tenant-42",
  returnUrl: "https://app.example.com/account",
  provider: "paddle",
});
// null: the tenant has no subscription to manage at this provider
```

| Method | Engine endpoint | Resolves to |
|---|---|---|
| `paymentCapabilities({ provider, tenant? })` | `GET /api/v1/payment-capabilities` | `PaymentCapabilities` |
| `subscription({ tenant, provider })` | `GET /api/v1/subscription` | `Subscription` |
| `cancelSubscription({ tenant, provider })` | `POST /api/v1/subscription/cancel` | `RenewalChange` (`status: "canceling"`) |
| `resumeSubscription({ tenant, provider })` | `POST /api/v1/subscription/resume` | `RenewalChange` (`status: "active"`) |
| `changePlan({ tenant, planSlug, billingInterval, provider })` | `POST /api/v1/subscription/plan` | `PlanChange` (`effective` is `immediately` or `at_renewal`) |
| `billingPortalUrl({ tenant, returnUrl, provider })` | `POST /api/v1/billing-portal` | the portal URL, or `null` |

- `provider` is required on every call and has no default: an account can sell
  through more than one provider.
- Cancelling stops renewals; the customer keeps access until the end of the
  period already paid for, and `resumeSubscription` undoes it until then.
- A refusal rejects with `BillingRefusedError`, carrying `status`, `reason` (the
  engine's stable code, when it sent one) and `message`. A call that got no
  answer rejects with a plain `SawabonaError`, so "you cannot do that" and "try
  again" stay apart. Import both from `sawabona-sdk/server`: it is its own
  bundle, and `instanceof` against the root's copy of a class is false.
- Dates (`currentPeriodEnd`, `effectiveAt`) are RFC 3339 strings, as the engine
  sent them.
- The constructor refuses an empty key, a URL carrying user information
  (`user@host`), and any URL other than `https://` except plain `http://` to a
  loopback address. Even that is refused in production — when
  `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging` (see
  [Trust and production](#trust-and-production)), or when the
  `production: true` option is passed. Redirects are not followed. The `timeoutMs` option sets the
  per-request timeout (default 10 s).

## Requirements

- Node.js >= 18. Node only: the WebAssembly kernel is read from the package's
  own directory with `node:fs`, so the SDK does not run in a browser, and it
  uses WebAssembly reference types, which Node 16 cannot load.
- Uses `node:crypto` for Ed25519, HMAC and SHA-256, and the global `fetch`
  (no native addons)

## Related SDKs

Nine languages share the same kernel and surface; the list is in the engine's
[SDK index](https://docs.sawabona.dev/SDKS/). The Python, Rust and TypeScript
SDKs are on PyPI, crates.io and npm.

## License

Apache-2.0.
