// The shared place vectors (packages/core/test/fixtures/place-vectors.json): the gateway host lease's placeMatches gives the verdict
// each case names, as the core lock's does (place-vectors.test.mjs in core). placeMatches is private to operations.ts: it reaches this
// test only through the HOST_LEASE test seam ("exposePlaceMatches"), never a public export.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { HOST_LEASE } from "./support/seams-live.mjs";

const vectors = JSON.parse(readFileSync(new URL("../../core/test/fixtures/place-vectors.json", import.meta.url), "utf8"));
let placeMatches;
HOST_LEASE.exposePlaceMatches = (fn) => { placeMatches = fn; };
await import("../dist/operations.js");

test("P1 (gateway) the shared place vectors: the host lease's placeMatches, through its test seam", () => {
  assert.equal(typeof placeMatches, "function", "the gateway handed its placeMatches to the seam");
  assert.equal(vectors.version, "irontrellis-place-vectors/1");
  for (const c of vectors.cases) assert.equal(placeMatches(c.recorded ?? undefined, c.own), c.expected, c.name);
});
