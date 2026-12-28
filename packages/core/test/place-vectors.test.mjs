// The shared place vectors (test/fixtures/place-vectors.json): the core lock's placeMatches gives the verdict each case names.
// The gateway host lease reads the same file (its placeMatches is private to operations.ts; see the file's note).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const { placeMatches } = await import("../src/process-place.ts");
const vectors = JSON.parse(readFileSync(new URL("./fixtures/place-vectors.json", import.meta.url), "utf8"));

test("P1 the shared place vectors: core placeMatches", () => {
  assert.equal(vectors.version, "irontrellis-place-vectors/1");
  for (const c of vectors.cases) assert.equal(placeMatches(c.recorded ?? undefined, c.own), c.expected, c.name);
});

test("P2 core alone also refuses malformed recorded places (extra keys, a missing key, not an object)", () => {
  const own = vectors.cases[0].own;
  assert.equal(placeMatches({ ...own, extra: "x" }, own), false);
  const { boot: _b, ...missing } = own;
  assert.equal(placeMatches(missing, own), false);
  assert.equal(placeMatches("linux", own), false);
  assert.equal(placeMatches([own], own), false);
});
