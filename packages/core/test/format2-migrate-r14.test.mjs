// 1.0.0-rc.3 (G3 R14): a migrate re-run never removes or rewrites a target that is not a partial write of exactly this
// migration. Before R14, a re-run after the migrated history had been used (EXTENDED), or with the plan's unsigned
// migrationId edited, deleted the target and rewrote it from the source: the history's later events were lost.
// The target classes: ABSENT, PREFIX (rewritten), COMPLETE, EXTENDED (untouched; only the fence is finished),
// DIVERGED (refused, TARGET_DIVERGED). A resume asking for another migrationId than the plan's is PLAN_MISMATCH.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const core = await import("../src/index.ts");
const { migrateRecorded: migrateHistory } = await import("./helpers/migrate-recorded.mjs");
const { createHistoryStore: createStrict, openHistoryStore, migratedMarkerPathFor } = await import("../src/store.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
import { fixturesRoot as FIXTURES } from "./reference.mjs";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");

const OWNER_KEY = `0x${"7e".repeat(32)}`;
const owner = () => signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:1", OWNER_KEY));
const revive = (_k, v) => (v !== null && typeof v === "object" && typeof v["$continuity.bigint"] === "string" ? BigInt(v["$continuity.bigint"]) : v);
const load = (name) => JSON.parse(readFileSync(`${FIXTURES}${name}`, "utf8"), revive);
const createHistoryStore = (path, events, options = {}) => createStrict(path, events, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
const ID = `0x${"4d".repeat(32)}`;
const code = (value, reason) => (e) => e.code === value && (reason === undefined || e.detail?.reason === reason);

/** A finished migration (FENCED) of the legacy mandate fixture to a 2.0 target (no dispositions, so no commitment). */
async function migrated(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-r14-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const source = join(dir, "legacy.jsonl");
  createHistoryStore(source, load("mandate-history.json"));
  const target = join(dir, "t2.jsonl");
  const opts = { source, target, now: () => 5000, signer: owner(), nextKey: false, migrationId: ID, versionSet: "2.0" };
  const first = await migrateHistory(opts);
  assert.equal(first.phase, "FENCED");
  return { dir, source, target, opts, first, sourceBytes: readFileSync(source) };
}
/** The owner uses the migrated history: one more event. */
async function use(f) {
  const st = openHistoryStore(f.target, { inspect: true, trust: "FULL_REPLAY" }).state();
  const o = core.openLocalOwner({ historyFile: f.target, domain: st.genesis.domain, owner: st.events[1].data.principalId, controller: "operator", now: () => 6000, witness: false, signer: owner() });
  await o.createAgent({ id: "used-after-migration" });
  return readFileSync(f.target);
}
const events = (target) => openHistoryStore(target, { inspect: true, trust: "FULL_REPLAY" }).readAll();

test("R14 EXTENDED: a re-run after the migrated history was used leaves it byte for byte (its later event kept); FENCED", async (t) => {
  const f = await migrated(t);
  const used = await use(f);
  assert.equal(events(f.target).at(-1).data.agentId, "used-after-migration");
  const again = await migrateHistory(f.opts);
  assert.equal(again.phase, "FENCED");
  assert.ok(readFileSync(f.target).equals(used), "the target is untouched");
  assert.equal(events(f.target).at(-1).data.agentId, "used-after-migration");
  assert.equal(again.eventCount, events(f.target).length);
  assert.ok(readFileSync(f.source).equals(f.sourceBytes), "the source is untouched");
});

test("R14 EXTENDED without its fence: only the fence is written; the target is untouched", async (t) => {
  const f = await migrated(t);
  const used = await use(f);
  unlinkSync(migratedMarkerPathFor(f.source));
  const again = await migrateHistory(f.opts);
  assert.equal(again.phase, "FENCED");
  assert.ok(readFileSync(f.target).equals(used));
  assert.ok(existsSync(migratedMarkerPathFor(f.source)));
  assert.deepEqual(JSON.parse(readFileSync(migratedMarkerPathFor(f.source), "utf8")).targetHead.position, events(f.target).length - 1);
});

test("R14 DIVERGED: the plan's migrationId edited (no dispositions, so unsigned): refused TARGET_DIVERGED; nothing changed", async (t) => {
  const f = await migrated(t);
  const before = readFileSync(f.target);
  const plan = JSON.parse(readFileSync(f.first.plan, "utf8"));
  plan.migrationId = `0x${"ab".repeat(32)}`;
  writeFileSync(f.first.plan, `${JSON.stringify(plan)}\n`);
  const { migrationId: _drop, ...noId } = f.opts;
  await assert.rejects(migrateHistory(noId), code("MIGRATION_UNSUPPORTED", "TARGET_DIVERGED"));
  assert.ok(readFileSync(f.target).equals(before));
  assert.equal(openHistoryStore(f.target, { inspect: true, trust: "FULL_REPLAY" }).state().genesis.migratedFrom.migrationId, ID);
});

test("R14 PLAN_MISMATCH: a resume asking for another migrationId than the plan's is refused before anything is read", async (t) => {
  const f = await migrated(t);
  const before = readFileSync(f.target);
  await assert.rejects(migrateHistory({ ...f.opts, migrationId: `0x${"cd".repeat(32)}` }), (e) => code("MIGRATION_UNSUPPORTED", "PLAN_MISMATCH")(e) && e.detail.planMigrationId === ID);
  assert.ok(readFileSync(f.target).equals(before));
});

test("R14 DIVERGED: another file at the target (garbage; another history) is refused and never removed", async (t) => {
  const f = await migrated(t);
  writeFileSync(f.target, "not a history\n");
  await assert.rejects(migrateHistory(f.opts), code("MIGRATION_UNSUPPORTED", "TARGET_DIVERGED"));
  assert.equal(readFileSync(f.target, "utf8"), "not a history\n");
  const g = await migrated(t);
  const otherHistory = join(g.dir, "other.jsonl");
  createHistoryStore(otherHistory, load("mandate-history.json"));
  writeFileSync(g.target, readFileSync(otherHistory));
  await assert.rejects(migrateHistory(g.opts), code("MIGRATION_UNSUPPORTED", "TARGET_DIVERGED"));
  assert.ok(readFileSync(g.target).equals(readFileSync(otherHistory)));
});

test("R14 PREFIX: a torn first write (the target cut mid-line, or after whole lines) is rewritten to exactly the migration", async (t) => {
  const f = await migrated(t);
  const full = readFileSync(f.target);
  const lines = full.toString().split("\n").filter((l) => l !== "");
  for (const cutAt of [Math.floor(full.length / 2), lines[0].length + 1 + Math.floor(lines[1].length / 3), lines[0].length + 1, 0]) {
    writeFileSync(f.target, full.subarray(0, cutAt));
    unlinkSync(migratedMarkerPathFor(f.source));
    const again = await migrateHistory(f.opts);
    assert.equal(again.phase, "FENCED", `cut at ${cutAt}`);
    assert.ok(readFileSync(f.target).equals(full), `cut at ${cutAt}: rewritten byte for byte`);
  }
});

test("R14 COMPLETE: a plain re-run of a finished, unused migration verifies and changes nothing", async (t) => {
  const f = await migrated(t);
  const before = readFileSync(f.target);
  const again = await migrateHistory(f.opts);
  assert.equal(again.phase, "FENCED");
  assert.ok(readFileSync(f.target).equals(before));
});
