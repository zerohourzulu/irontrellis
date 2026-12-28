// The gateway prints its own copy of Core's five PROFILE_MISMATCH sentences (data.ts PROFILE_SENTENCES, core owner.ts
// PROFILE_MISMATCHES), chosen by detail.mismatch, so that no caught message is passed on. If one side changes alone, the operator reads
// a sentence Core doesn't give, or a cause without its sentence.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { profileMismatch } from "../../core/src/owner.ts";
import { PROFILE_SENTENCES, PROFILE_STEPS } from "../src/data.ts";

test("the gateway has Core's sentence for every cause of PROFILE_MISMATCH, and no other", () => {
  // Core doesn't export its table: the causes come from its source text, the sentences from the refusal itself.
  const source = readFileSync(new URL("../../core/src/owner.ts", import.meta.url), "utf8");
  const tables = [...source.matchAll(/^const PROFILE_MISMATCHES = Object\.freeze\(\{\n([\s\S]*?)^\}\);$/gm)];
  assert.equal(tables.length, 1, "owner.ts: one table");
  const lines = tables[0][1].trimEnd().split("\n"), causes = lines.map((line) => /^ {2}([A-Z_]+): "/.exec(line)?.[1]);
  assert.ok(causes.length > 0 && !causes.includes(undefined), "owner.ts: one cause on each line");
  const core = {};
  for (const cause of causes) assert.throws(() => profileMismatch(cause), (error) => {
    assert.equal(error.code, "PROFILE_MISMATCH");
    assert.deepEqual(error.detail, { mismatch: cause });
    core[cause] = error.message;
    return true;
  });
  assert.deepEqual({ ...PROFILE_SENTENCES }, core);
  assert.deepEqual(Object.keys(PROFILE_STEPS).filter((cause) => !causes.includes(cause)), [], "every step belongs to a cause");
});
