// KNOWN-ISSUES 75 (A-28; the coordinator's ruling of 2026-10-24; fuzz finding F7): for format-1 input the closed-schema
// check runs before the limit preflight, as in rc.1, so a field format 1 does not declare is EVENT_DATA_INVALID at any
// length; rc.2 reported INVALID_INPUT for one over 256 bytes. Declared fields keep rc.1's codes (a 256-byte unknown value
// is UNSUPPORTED_VERSION, 257 bytes is INVALID_INPUT), and format 2 keeps the preflight first (SPEC §5).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const core = await import("../src/index.ts");
const genesisOf = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"))[0];
const FORMAT1 = genesisOf("../../../conformance/v1/histories/authority-v1.json");
const FORMAT2 = genesisOf("../../../conformance/v2-regenerated/histories/authority-v2.json");
const withVersion = (genesis, key, length) => { const e = structuredClone(genesis); e.data.versions[key] = "a".repeat(length); return e; };
const outcome = (r) => (r.ok ? "ok" : `${r.code} ${r.reason.split(":")[0]}`);

test("format 1: an undeclared field (format 2's projectionVersion) is EVENT_DATA_INVALID at 256 and 257 bytes, at position 0 and through validateGenesis", () => {
  assert.equal(core.validateEvent(structuredClone(FORMAT1), core.TRELLIS_FORMAT, 0).ok, true, "the seed itself is valid");
  for (const length of [256, 257]) {
    const r = core.validateEvent(withVersion(FORMAT1, "projectionVersion", length), core.TRELLIS_FORMAT, 0);
    assert.equal(outcome(r), "EVENT_DATA_INVALID $.data.versions.projectionVersion", `${length} bytes: ${r.reason}`);
    assert.match(r.reason, /is not a declared field/);
    const g = core.validateGenesis(withVersion(FORMAT1, "projectionVersion", length).data, core.TRELLIS_FORMAT);
    assert.equal(g.ok, false);
    assert.match(g.reason, /projectionVersion: is not a declared field/, `validateGenesis, ${length} bytes`);
  }
});

test("format 1: a declared version field keeps rc.1's codes (256 bytes UNSUPPORTED_VERSION, 257 bytes INVALID_INPUT)", () => {
  for (const key of ["signatureScheme", "receiptSchemaVersion"]) {
    assert.equal(outcome(core.validateEvent(withVersion(FORMAT1, key, 256), core.TRELLIS_FORMAT, 0)), `UNSUPPORTED_VERSION $.data.versions.${key}`);
    const long = core.validateEvent(withVersion(FORMAT1, key, 257), core.TRELLIS_FORMAT, 0);
    assert.equal(outcome(long), `INVALID_INPUT $.data.versions.${key}`);
    assert.match(long.reason, /must be an Identifier/);
  }
});

test("format 2 is unchanged: its own projectionVersion over 256 bytes is INVALID_INPUT (the preflight comes first)", () => {
  assert.equal(core.validateEvent(structuredClone(FORMAT2), core.TRELLIS2_FORMAT, 0).ok, true, "the seed itself is valid");
  const r = core.validateEvent(withVersion(FORMAT2, "projectionVersion", 257), core.TRELLIS2_FORMAT, 0);
  assert.equal(outcome(r), "INVALID_INPUT $.data.versions.projectionVersion");
});
