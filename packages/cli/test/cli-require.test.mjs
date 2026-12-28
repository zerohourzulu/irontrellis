import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

test("the built CLI loads synchronously through its public package name", () => {
  const require = createRequire(import.meta.url);
  assert.equal(typeof require("irontrellis").main, "function");
});
