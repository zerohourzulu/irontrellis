import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const { hooks } = createRequire(import.meta.url)("./pack-hooks.cjs");
const core = fileURLToPath(new URL("../packages/core/", import.meta.url));
const condition = "irontrellis-test";
const checkout = () => ({
  name: "@ramex-labs/irontrellis",
  imports: { "#test-seams": {
    types: "./src/seams-inert.ts", [condition]: "./test/support/seams-live.mjs", default: "./dist/seams-inert.js",
  } },
  exports: {
    "./internal-format1": { [condition]: "./dist/internal-format1.js" },
    "./test-seams": { [condition]: "./test/support/seams-live.mjs" },
  },
});

test("pack refuses the same import targets in a different condition order", () => {
  const pkg = checkout(), map = pkg.imports["#test-seams"];
  pkg.imports["#test-seams"] = { types: map.types, default: map.default, [condition]: map[condition] };
  assert.throws(() => hooks.beforePacking(pkg, core), { message: "Unexpected checkout test import in " + pkg.name });
});

test("pack refuses to discard a public target on either Core checkout export", () => {
  for (const key of ["./internal-format1", "./test-seams"]) {
    const pkg = checkout();
    pkg.exports[key].default = "./dist/public.js";
    assert.throws(() => hooks.beforePacking(pkg, core), { message: "Unexpected checkout export " + key });
  }
});

test("pack refuses a test condition outside the known import and exports", () => {
  const pkg = checkout();
  pkg.imports["#extra"] = { [condition]: "./dist/extra.js" };
  assert.throws(() => hooks.beforePacking(pkg, core), { message: "Unexpected test condition in " + pkg.name });
});
