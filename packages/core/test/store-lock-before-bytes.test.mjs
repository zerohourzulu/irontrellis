// STORE-5 (check of the edition, 25 December 2026): the writer lock is looked at again right before the bytes are written. A
// reclaimer can move a live lock aside for a moment, and a third writer can take its place; the first writer had looked only
// before it applied and encoded its events, so both could append on the same head.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { setStoreCutHookForTests } from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { LOCK_PID_NAMESPACE } = await import("../src/store.ts");

test("STORE-5: a writer whose lock was taken while it prepared its events writes nothing", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lock-bytes-")));
  t.after(() => { setStoreCutHookForTests(undefined); rmSync(dir, { recursive: true, force: true }); });
  const historyFile = join(dir, "history.jsonl"), lock = historyFile + ".writer-lock";
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false });
  const before = readFileSync(historyFile), pin = readFileSync(historyFile + ".head");
  const other = JSON.stringify({ pid: process.ppid, hostname: hostname(), createdAt: Date.now(), pidNamespace: LOCK_PID_NAMESPACE });
  let taken = 0;
  setStoreCutHookForTests((name) => {
    if (name !== "before-append" || taken > 0) return;
    taken += 1;
    writeFileSync(lock + ".other", other);
    renameSync(lock + ".other", lock); // another writer holds the lock now
  });
  let error;
  try { await owner.createAgent({ id: "bea" }); } catch (e) { error = e; }
  assert.equal(taken, 1, "the lock was replaced after the first look");
  assert.deepEqual(readFileSync(historyFile), before, "nothing was written");
  assert.deepEqual(readFileSync(historyFile + ".head"), pin);
  assert.ok(error !== undefined, "the write is refused");
  assert.match(String(error.code) + " " + String(error.cause?.code), /STORE_BUSY|HISTORY_CONFLICT/, String(error.message));
  assert.equal(readFileSync(lock, "utf8"), other, "the other writer's lock is left alone");
  rmSync(lock); // it has finished
  await owner.createAgent({ id: "bea" });
  assert.equal(core.verifyHistory(historyFile).ok, true);
});
