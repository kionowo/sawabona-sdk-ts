// The installed package through its CommonJS entries. See pack-smoke-checks.cjs.
"use strict";

const sdk = require("sawabona-sdk");
const server = require("sawabona-sdk/server");

require("./pack-smoke-checks.cjs")
  .run({ sdk, server, req: require, mode: "CommonJS" })
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
