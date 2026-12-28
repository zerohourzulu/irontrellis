import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("the Gateway CLI reads a data field and leaves an accessor alone", () => {
  // Importing the CLI starts it. Read just the compiled helper, without opening stdin.
  const cli = readFileSync(new URL("../dist/cli.js", import.meta.url), "utf8");
  const helpers = cli.match(/^function ownSeam\([^)]*\) \{[\s\S]*?^\}/gm) ?? [];
  assert.equal(helpers.length, 1);
  // An ordinary accessor alone cannot distinguish an own check from an inherited one.
  assert.match(helpers[0], /Object\.hasOwn\(descriptor, "value"\)/);
  const ownSeam = runInNewContext("(" + helpers[0] + ")");
  let reads = 0;
  const fields = {
    frameTimeoutMs: 250,
    get beforeAnswer() { reads += 1; return () => {}; },
  };
  assert.equal(ownSeam(fields, "frameTimeoutMs"), 250);
  assert.equal(ownSeam(fields, "beforeAnswer"), undefined);
  assert.equal(reads, 0);
});
