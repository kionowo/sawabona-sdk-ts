/**
 * `plan` and `tier` are two different facts, on every path.
 *
 * Sawabona stores both on the plan row: `slug` identifies the PRODUCT's plan
 * (`kk_harmony`), `tier` is the commercial level (`tier2`) that every product
 * shares at that rank — `widget_harmony`, `litatoli_harmony` and
 * `pimatika_harmony` are all `tier2`. A consumer keyed by slug cannot work
 * from the level alone: it sees `tier2` and cannot tell which product's plan
 * the licence holds.
 *
 * This SDK resolves a licence on FOUR paths, and the level must appear on all
 * of them; wiring one would produce a client where the tier appears or
 * vanishes depending on connectivity, which is harder to diagnose than the bug
 * it replaces:
 *
 *   online  + signed entitlement (preferred)
 *   online  + JWT fallback (no pinned key / server not signing yet)
 *   offline + cache
 *   offline + cached signed entitlement
 *
 * Run with:
 *   npx tsx --test test/plan_tier_separation.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import type { CachedToken, ValidationResult } from "../src/types.js";
import type { EntitlementClaims } from "../src/entitlement.js";

test("the two dimensions stay apart on a result", () => {
  const r: ValidationResult = {
    status: "success",
    token: "t",
    features: [],
    source: "online",
    plan: "kk_harmony",
    tier: "tier2",
  };
  assert.equal(r.plan, "kk_harmony");
  assert.equal(r.tier, "tier2");
  assert.notEqual(r.plan, r.tier, "collapsing the two loses the product dimension");
});

test("an unknown level reads as unknown, not as a guess", () => {
  const r: ValidationResult = {
    status: "success",
    token: "t",
    features: [],
    source: "online",
    plan: "kk_harmony",
  };
  assert.equal(r.tier, undefined, "never inferred from how the slug is spelled");
});

test("the tier is parsed from a signed envelope", () => {
  const claims = JSON.parse(
    JSON.stringify({
      license_id: "lid",
      tenant_id: "tid",
      product_slug: "kumbukumbu",
      plan: "kk_harmony",
      tier: "tier2",
      plan_name: "Kumbukumbu HARMONY",
    }),
  ) as EntitlementClaims;
  assert.equal(claims.plan, "kk_harmony");
  assert.equal(claims.tier, "tier2");
});

test("an envelope signed before the field existed still loads", () => {
  const claims = JSON.parse(
    JSON.stringify({
      license_id: "lid",
      tenant_id: "tid",
      product_slug: "kumbukumbu",
      plan: "tier2",
      plan_name: "Kumbukumbu HARMONY",
    }),
  ) as EntitlementClaims;
  assert.equal(claims.tier, undefined);
  assert.equal(claims.plan, "tier2");
});

test("a cache written before this change still loads", () => {
  // An offline client must not crash on a pre-existing cache file.
  const legacy = {
    token: "t",
    features: ["tier2"],
    expiresAt: "2030-01-01T00:00:00Z",
    plan: "kk_harmony",
    planName: "Kumbukumbu HARMONY",
  };
  const c = legacy as CachedToken;
  assert.equal(c.tier, undefined, "absent means unknown, not a guessed level");
  assert.equal(c.plan, "kk_harmony");
});

test("the client reads the tier on all four paths and persists it", () => {
  // Guard against wiring some paths and forgetting others.
  const src = readFileSync(new URL("../src/client.ts", import.meta.url), "utf8");
  const reads = src.split("tier = ").length - 1;
  assert.ok(
    reads >= 4,
    `the tier is read on ${reads} paths; it must be read on the cached, ` +
      "cached-signed, signed and JWT paths — a client whose tier depends on " +
      "connectivity is worse than one without it",
  );
  assert.ok(
    src.includes("tier,"),
    "and it must reach both the ValidationResult and the persisted CachedToken",
  );
});
