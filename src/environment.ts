/**
 * Where this process runs, read from `SAWABONA_ENVIRONMENT` and nothing else.
 *
 * `ENVIRONMENT` and `NODE_ENV` belong to the host application and mean nothing
 * here: a variable the SDK shares with the application can be set for the
 * application's reasons and silently change what the licence client accepts.
 * One reading for the licence client and the billing client alike, so they
 * cannot disagree about where they are running.
 */

/** Values of `SAWABONA_ENVIRONMENT` that mean "this is not a developer's
 *  machine". Every development opt-in is refused under any of them. */
const PRODUCTION_ENVIRONMENTS = new Set(["production", "prod", "staging"]);

/** `SAWABONA_ENVIRONMENT`, trimmed and lower-cased; `""` when unset or empty. */
export function sawabonaEnvironment(): string {
  return (process.env.SAWABONA_ENVIRONMENT ?? "").trim().toLowerCase();
}

/**
 * Whether `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging` (trimmed,
 * any case; an empty value counts as unset).
 *
 * A client's `production: true` option adds to this; nothing takes it away.
 */
export function isProductionEnv(): boolean {
  return PRODUCTION_ENVIRONMENTS.has(sawabonaEnvironment());
}
