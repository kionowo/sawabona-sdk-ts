/**
 * Intercept one `node:fs/promises` function for the length of a test.
 *
 * The cache imports `node:fs/promises`; replacing a property of the CommonJS
 * module object and calling `syncBuiltinESMExports()` makes every importer —
 * CommonJS or ESM — call the replacement. Nothing in `src/` knows about it, so
 * the same test runs unchanged against any version of the cache, which is what
 * lets a test show a defect in an older layout and its absence in this one.
 *
 * Always restore in a `finally`: the patch is process-wide.
 */
import { createRequire, syncBuiltinESMExports } from "node:module";

type AnyFn = (...args: any[]) => any; // eslint-disable-line @typescript-eslint/no-explicit-any

const fsp = createRequire(import.meta.url)("node:fs/promises") as Record<string, AnyFn>;

/** Replace `fsp[name]` with `wrap(original)`; returns the function that restores it. */
export function interceptFs(name: string, wrap: (original: AnyFn) => AnyFn): () => void {
  const original = fsp[name];
  fsp[name] = wrap(original);
  syncBuiltinESMExports();
  return () => {
    fsp[name] = original;
    syncBuiltinESMExports();
  };
}
