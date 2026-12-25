// The installed package through its ES module entries. See pack-smoke-checks.cjs.
import { createRequire } from "node:module";
import * as sdk from "sawabona-sdk";
import * as server from "sawabona-sdk/server";

const req = createRequire(import.meta.url);
await req("./pack-smoke-checks.cjs").run({ sdk, server, req, mode: "ES module" });
