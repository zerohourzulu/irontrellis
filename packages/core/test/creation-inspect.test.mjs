// createLocalOwner({ inspect: true }) wrote a history and gave back an ordinary owner handle (Astra 2's reading of trial-42, 26 December
// 2026): `inspect` is a setting of openLocalOwner. A creation with it is refused before anything is written.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLocalAttemptOwner, createLocalDomain, createLocalOwner } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";

test("a creation with inspect: true is refused and writes nothing; false is as if it were not given", async (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "creation-inspect-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const options = { historyFile: join(dir, "h.jsonl"), domain: createLocalDomain(), owner: "ops", controller: "ops", now: Date.now };
  for (const create of [createLocalOwner, createLocalAttemptOwner]) {
    await assert.rejects(async () => { (await create({ ...options, inspect: true })).close(); }, (error) => error.code === "INVALID_INPUT" && /inspect is a setting of openLocalOwner/.test(error.message));
    assert.deepEqual(readdirSync(dir), [], "nothing was written");
  }
  (await createLocalOwner({ ...options, inspect: false })).close();
});
