/**
 * Clients for the tests of the TLS-trust (unsigned) paths.
 *
 * A client with no trust anchor is refused at construction unless it takes the
 * development opt-in, and most tests here talk to `https://license.example.com`
 * with unsigned answers, as a developer does against a local engine. These
 * helpers take that opt-in, and only when the test pinned no key: a test that
 * pins one keeps the strict behaviour it is there to check.
 */
import { LicenseClient } from "../../src/client.js";

type Options = NonNullable<ConstructorParameters<typeof LicenseClient>[3]>;

export function devClient(
  serverUrl: string,
  licenseKey: string,
  productSlug: string,
  options: Options = {},
): LicenseClient {
  const pinned = options.trustedKeys && Object.keys(options.trustedKeys).length > 0;
  return new LicenseClient(
    serverUrl,
    licenseKey,
    productSlug,
    pinned ? options : { allowUnsignedFallback: true, ...options },
  );
}
