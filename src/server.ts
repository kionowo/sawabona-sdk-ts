/**
 * `sawabona-sdk/server` — what only a server may import.
 *
 * The package root is the licence client that ships inside an application.
 * This entry point holds the billing client, which authenticates with an
 * engine API key and must therefore never reach a browser or an end user's
 * machine. Keeping it out of the root means an application that only validates
 * licences cannot pull it into its bundle by accident.
 *
 * The errors are re-exported here as well. This entry point is built as its
 * own bundle, so catch billing errors with the classes imported from HERE:
 * `instanceof` against the root's `SawabonaError` compares two copies of the
 * class and is false.
 */

export { BillingClient } from "./billing.js";
export type {
  BillingClientOptions,
  BillingInterval,
  PaymentCapabilities,
  PlanChange,
  RenewalChange,
  Subscription,
  SubscriptionStatus,
} from "./billing.js";
export { BillingRefusedError, SawabonaError } from "./errors.js";
