import { defineConfig } from "tsup";

export default defineConfig({
  // `server` is its own entry so the billing client, which holds an engine API
  // key, is never part of what the package root puts in an application.
  entry: ["src/index.ts", "src/server.ts"],
  format: ["cjs", "esm"],
  dts: true,
  splitting: false,
  sourcemap: true,
  clean: true,
  // The native kernel is a wasm-bindgen (nodejs target) module: its JS glue
  // synchronously reads `*_bg.wasm` next to itself via __dirname. It must NOT be
  // bundled — keep it external and ship the generated `native/` dir alongside
  // the bundle so the relative require resolves at runtime.
  external: [/\/native\//],
  // Only the runtime files: the glue, the module, and the package.json that
  // keeps the glue CommonJS whatever the root declares. Never wasm-pack's
  // `.gitignore` (`*`): npm honours a nested .gitignore when it packs, and
  // would leave the whole directory out of the tarball. Emptied first, so a
  // stale `dist/native` cannot turn the copy into `dist/native/native`.
  onSuccess:
    "rm -rf dist/native && mkdir -p dist/native && " +
    "cp src/native/sawabona_proof.js src/native/sawabona_proof_bg.wasm src/native/package.json dist/native/",
});
