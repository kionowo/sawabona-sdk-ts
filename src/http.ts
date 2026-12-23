/**
 * The transport rules every client in this package shares: which server URL a
 * credential may be sent to, and how a request is made.
 *
 * Kept apart from `client.ts` so the billing client (`sawabona-sdk/server`)
 * applies the very same checks without loading the licence client, and with
 * it the native proof kernel, which a billing backend has no use for.
 */

import { SawabonaError } from "./errors.js";

/** Hosts an insecure `http://` server URL may name, and only in development. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  if (LOOPBACK_HOSTS.has(h)) return true;
  const parts = h.split(".");
  return (
    parts.length === 4 &&
    parts[0] === "127" &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  );
}

/**
 * Refuse a server URL the licence key must not be sent to.
 *
 * The key travels in the body of every challenge and validate, so the transport
 * is what keeps it secret — and `http://` keeps nothing. It was accepted
 * silently, which also meant a client could be pointed at a plain HTTP proxy
 * and never notice it had stopped verifying anything.
 *
 * `https://` is the only scheme accepted. `allowInsecureHttp` is a
 * development-only opt-in, it reaches loopback addresses ONLY, and it is
 * refused in production (`production`, see `isProductionEnv` in
 * `environment.ts`).
 *
 * Returns the URL with any trailing slashes removed.
 */
export function checkServerUrl(
  serverUrl: string,
  { allowInsecureHttp = false, production = false } = {},
): string {
  if (typeof serverUrl !== "string" || serverUrl.trim() === "") {
    throw new SawabonaError("serverUrl is required");
  }
  const url = serverUrl.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new SawabonaError(
      `serverUrl must be an absolute URL with a scheme and a host, got ${serverUrl}`,
    );
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (!parsed.hostname) {
    throw new SawabonaError(
      `serverUrl must be an absolute URL with a scheme and a host, got ${serverUrl}`,
    );
  }
  // `a@b` is host `b` with user `a`, which is the opposite of how it reads —
  // and credentials in a URL reach logs, proxies and `Referer` headers besides.
  // Nothing here needs them: the licence key is the credential and it travels
  // in the body.
  if (parsed.username !== "" || parsed.password !== "") {
    throw new SawabonaError(
      `serverUrl must not carry user information, and ${serverUrl} does. The part ` +
        "before '@' is the host to a reader and credentials to a parser, so a URL " +
        "written that way reaches a different engine than it appears to.",
    );
  }
  // What is kept is the PARSER's URL, so the address every request is built on
  // is the one these checks were applied to.
  const canonical = parsed.href.replace(/\/+$/, "");
  if (scheme === "https") return canonical;
  if (scheme !== "http") {
    throw new SawabonaError(
      `serverUrl scheme must be https, got ${scheme} — the licence key travels ` +
        "in the request body and only TLS keeps it secret",
    );
  }
  if (!allowInsecureHttp) {
    throw new SawabonaError(
      `serverUrl must use https, got ${url}. The licence key travels in the ` +
        "request body, so plain HTTP hands it to anyone on the path. For a local " +
        "engine during development pass allowInsecureHttp: true.",
    );
  }
  if (production) {
    throw new SawabonaError(
      "allowInsecureHttp is a development-only option and is refused when " +
        "SAWABONA_ENVIRONMENT is production, prod or staging.",
    );
  }
  // Asked of the PARSER's host, and a name is loopback only when it is the
  // literal `localhost`: nothing is resolved, so a name whose zone answers
  // 127.0.0.1 is refused. The policy must not depend on an answer somebody else
  // controls, and can change between this check and the connection.
  if (!isLoopbackHost(parsed.hostname)) {
    throw new SawabonaError(
      `allowInsecureHttp reaches loopback addresses only, not ${parsed.hostname} ` +
        "— anywhere else the licence key crosses a network in the clear. A name " +
        "other than `localhost` is refused whatever it resolves to.",
    );
  }
  return canonical;
}

/**
 * What every request in this client asks for: do not follow a redirect.
 *
 * Every one of them carries the licence key — in the body of the challenge and
 * the validate, in the `Authorization` header of the usage call. `fetch`
 * follows up to twenty redirects by default, and 307/308 re-send the body
 * unchanged: a server answering one would hand the key to a host that passed
 * none of the checks in {@link checkServerUrl}, a plain-HTTP one included.
 *
 * `"manual"` rather than `"error"` so the 3xx comes back as a response and is
 * classified like any other unexpected status, instead of surfacing as a
 * transport failure that the retry loop would read as an outage — and then
 * answer from the cache.
 */
export const NO_REDIRECT = "manual" as const;

/** Create an AbortSignal that times out after `ms` milliseconds. */
export function timeoutSignal(ms: number): AbortSignal {
  // AbortSignal.timeout is available in Node 17.3+
  if (typeof AbortSignal.timeout === "function") {
    return AbortSignal.timeout(ms);
  }
  // Fallback for Node 16
  const controller = new AbortController();
  setTimeout(() => controller.abort(), ms);
  return controller.signal;
}

/**
 * Dynamic fetch: use global `fetch` (Node 18+) or fall back to `node-fetch`.
 */
export async function getFetch(): Promise<typeof globalThis.fetch> {
  if (typeof globalThis.fetch === "function") {
    return globalThis.fetch;
  }
  const mod = await import("node-fetch");
  return mod.default as unknown as typeof globalThis.fetch;
}
