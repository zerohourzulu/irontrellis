// MR-485 item 7: the two open rows of sweep-483-core.tsv, closed. migrate.ts presentOrRefuse (row :324) and store.ts
// presentOrRefuse (row :4826) both govern writes, and both read stat's ENOENT as "absent", which it also is for a symbolic link
// whose target is missing: something IS at the name. Now lstat decides; a dangling link refuses READ_UNAVAILABLE, named,
// before anything is written. Red at 2112a0b5 (the write goes ahead), green with the fix; contrast arms: a name with nothing
// at it is absent as before. Real dangling symlinks (POSIX; on Windows a named skip when this account cannot create one).
// Temp folders only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner, createLocalDomain } = await import("../src/owner.ts");
const { createHistoryStore, openHistoryStore } = await import("../src/store.ts");
const { ownerKeyPathFor } = await import("../src/signer.ts");
const { migrationPlanPathFor } = await import("../src/migrate.ts");
const { migrateRecorded } = await import("./helpers/migrate-recorded.mjs");

const F1 = { format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true };
const OPEN1 = { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true };
const tempDir = (t) => { const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr485-")))); t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return dir; };
/** A real dangling symlink at \`at\`; undefined (a named skip) when this Windows account cannot make one. */
function danglingLink(t, at) {
  try { fs.symlinkSync(at + ".missing-target", at); } catch (error) {
    if (process.platform === "win32" && (error.code === "EPERM" || error.code === "EACCES")) { t.skip("this Windows account cannot create a symbolic link (" + error.code + ")"); return undefined; }
    throw error;
  }
  assert.ok(fs.lstatSync(at).isSymbolicLink() && !fs.existsSync(at), "premise: a dangling link is at the name");
  return at;
}
const revive = (_k, v) => (v !== null && typeof v === "object" && typeof v["$continuity.bigint"] === "string" ? BigInt(v["$continuity.bigint"]) : v);
const fixture = (name) => JSON.parse(fs.readFileSync(new URL("../../reference-0.2/tests/fixtures/" + name, import.meta.url), "utf8"), revive);

// ---------------------------------------------------------------- store.ts presentOrRefuse (createStore: the owner key beside a new format-1 history)
const format1Genesis = async (t) => {
  const dir = tempDir(t), historyFile = join(dir, "source.jsonl");
  const owner = await createLocalOwner({ ...F1, historyFile, domain: createLocalDomain(F1), owner: "owner", controller: "controller", now: () => 1_000_000 });
  owner.close();
  const store = openHistoryStore(historyFile, { ...OPEN1, inspect: true, witness: false });
  try { return store.state().events.slice(); } finally { store.close(); }
};
test("MR-485 store.ts presentOrRefuse, dangling link: a new history whose owner key name holds a link to nothing refuses before anything is written", async (t) => {
  const events = await format1Genesis(t);
  const dir = tempDir(t), path = join(dir, "history.jsonl");
  const keyPath = danglingLink(t, ownerKeyPathFor(path));
  if (keyPath === undefined) return;
  let store, refusal;
  try { store = createHistoryStore(path, events, { ...OPEN1, witness: false }); } catch (error) { refusal = error; }
  try { store?.close(); } catch { /* closing only */ }
  assert.equal(fs.existsSync(path), false, "no history written: 2112a0b5 read the key name as absent and created the history beside a link it never examined");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
  assert.equal(refusal.message, keyPath + " is a symbolic link whose target is missing; nothing was written");
  assert.ok(fs.lstatSync(keyPath).isSymbolicLink(), "the link is left as it is");
});
test("MR-485 store.ts presentOrRefuse, contrast: nothing at the owner key name, the format-1 history is created", async (t) => {
  const events = await format1Genesis(t);
  const dir = tempDir(t), path = join(dir, "history.jsonl");
  const store = createHistoryStore(path, events, { ...OPEN1, witness: false });
  try { assert.ok(store.state().head.position >= 0); } finally { store.close(); }
  assert.ok(fs.statSync(path).size > 0, "the history is there");
});

// ---------------------------------------------------------------- migrate.ts presentOrRefuse (readPlan: the migration plan's name)
const legacySource = (t) => {
  const dir = tempDir(t), source = join(dir, "mandate.jsonl");
  const store = createHistoryStore(source, fixture("mandate-history.json"), OPEN1);
  store.close?.();
  return { dir, source };
};
test("MR-485 migrate.ts presentOrRefuse, dangling link: a plan name holding a link to nothing refuses before anything is created", async (t) => {
  const { dir, source } = legacySource(t);
  const target = join(dir, "migrated.jsonl");
  const plan = danglingLink(t, migrationPlanPathFor(target));
  if (plan === undefined) return;
  const before = fs.readdirSync(dir).sort();
  let result, refusal;
  try { result = await migrateRecorded({ source, target, now: () => 5000 }); } catch (error) { refusal = error; }
  assert.equal(result, undefined, "no migration: 2112a0b5 read the plan name as \"no plan\", wrote a new plan over the link and migrated (" + JSON.stringify(result && result.phase) + ")");
  assert.deepEqual(fs.readdirSync(dir).sort(), before, "nothing was created, replaced or removed");
  assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
  assert.equal(refusal.message, plan + " is a symbolic link whose target is missing; nothing was created, replaced or removed");
  assert.ok(fs.lstatSync(plan).isSymbolicLink(), "the link is left as it is");
});
test("MR-485 migrate.ts presentOrRefuse, contrast: no plan yet, the migration runs and writes its plan", async (t) => {
  const { dir, source } = legacySource(t);
  const target = join(dir, "migrated.jsonl");
  const result = await migrateRecorded({ source, target, now: () => 5000 });
  assert.equal(result.phase, "FENCED");
  assert.ok(fs.statSync(target).size > 0 && fs.statSync(migrationPlanPathFor(target)).isFile(), "the target and its plan are there");
});
