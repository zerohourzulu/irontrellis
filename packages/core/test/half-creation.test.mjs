// A history that holds only the first record or two of its creation (cut off by a full disk or a kill): the owner is not called wrong,
// and the refusal without a pin says what the file is (the next edition's check, SR-1).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { createLocalDomain, createLocalOwner, openLocalOwner } = await import("../src/index.ts");

test("openLocalOwner on the first one or two records of a creation", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-half-creation-core-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "h.jsonl"), options = { historyFile, domain: createLocalDomain(), owner: "owner", controller: "owner", now: () => Date.now() };
  (await createLocalOwner(options)).close();
  const refusal = (over = {}) => { try { openLocalOwner({ ...options, ...over }).close(); } catch (error) { return error; } return assert.fail("opened"); };
  assert.equal(refusal({ owner: "other" }).detail.mismatch, "OWNER", "a whole history and another owner: as before");
  const lines = readFileSync(historyFile, "utf8").trimEnd().split("\n");
  assert.equal(lines.length, 2);
  rmSync(historyFile + ".head");
  assert.equal(refusal().detail.creationOnly, undefined, "the saved state beside it shows a finished creation: as before");
  for (const name of [".state", ".state.journal"]) rmSync(historyFile + name, { force: true });
  const two = refusal();
  assert.deepEqual([two.code, two.detail.reason, two.detail.creationOnly], ["ROLLBACK_DETECTED", "PIN_MISSING", true]);
  assert.match(two.message, /only the first records of its creation/);
  writeFileSync(historyFile, lines[0] + "\n");
  const one = refusal();
  assert.deepEqual([one.code, one.detail.mismatch], ["PROFILE_MISMATCH", "CREATION"]);
});
