// 4ge G3: a migration's override dispositions (version set 2.3). They are drawn into the migration plan once, appended
// after the transcribed prefix covering the target genesis, and re-signed byte for byte by a re-run. Refusals write
// nothing: a target below 2.3, a path that is not a migrate path, an override the migration does not use, and a re-run
// that names other dispositions than its plan.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";

const core = await import("../src/index.ts");
const { migrateHistory, migrationPlanPathFor, migrationStatus } = await import("../src/migrate.ts");
const { createHistoryStore: createStrict, openHistoryStore } = await import("../src/store.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
import { fixturesRoot as FIXTURES } from "./reference.mjs";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");

const OWNER_KEY = `0x${"7e".repeat(32)}`;
const owner = () => signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:1", OWNER_KEY));
const revive = (_k, v) => (v !== null && typeof v === "object" && typeof v["$continuity.bigint"] === "string" ? BigInt(v["$continuity.bigint"]) : v);
const load = (name) => JSON.parse(readFileSync(`${FIXTURES}${name}`, "utf8"), revive);
const sha = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
const createHistoryStore = (path, events, options = {}) => createStrict(path, events, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
// 4ge R7 (Astra-Sec HIGH 1): every disposition is a real intent line in the workspace's disposition log; the migration
// stores only the intent ids and line hashes, and a re-run rebuilds the dispositions from the log.
let LOG;
const workspace = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-f23-migrate-"))); t.after(() => rmSync(dir, { recursive: true, force: true })); LOG = join(dir, "migrate.dispositions.jsonl"); return dir; };
const MIGRATION_ID = `0x${"4d".repeat(32)}`;
const H = (c) => `0x${c.repeat(64)}`;
let n = 0;
const disposition = (path) => {
  n += 1;
  const notice = core.noticeForPath(path) ?? core.noticeForPath("migrate --no-next-key");
  const { intentId } = core.appendIntent(LOG, { path, readOnly: false, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), noticeText: notice.text,
    reason: "the owner key is held offline; a next key comes with the first rotation", args: [] }, { keyUnavailable: "a test" });
  return core.intentSameAppend(core.readDispositionLog(LOG), intentId).disposition;
};
const legacySource = (dir) => { const source = join(dir, "legacy.jsonl"); createHistoryStore(source, load("handover-history.json")); return source; };
const base = (source, target, extra = {}) => ({ source, target, now: () => 5000, signer: owner(), nextKey: false, migrationId: MIGRATION_ID, versionSet: "2.3", dispositionLog: LOG, ...extra });
const refused = (code, reason) => (e) => e.code === code && e.detail?.reason === reason;

test("migrate --no-next-key at 2.3: the record follows the prefix, covers the genesis, replays, and the plan holds it", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const S = openHistoryStore(source).state();
  const d = disposition("migrate --no-next-key");
  const result = await migrateHistory(base(source, target, { dispositions: [d] }));
  const T = openHistoryStore(target).state();
  assert.equal(T.events.length, S.events.length + 1, "the prefix plus one record");
  const record = T.events.at(-1);
  assert.equal(record.type, "OVERRIDE_DISPOSITION_RECORDED");
  assert.deepEqual(record.data.coveredEventIds, [T.events[0].id]);
  assert.deepEqual([record.data.path, record.data.recordedFrom, record.data.outcome, record.data.reason], [d.path, "SAME_APPEND", "done", d.reason]);
  assert.equal(T.overrideDispositions.get(d.intentId)?.path, d.path);
  assert.equal(core.replay(T.events).status, "ACCEPTED");
  assert.equal(result.eventCount, T.events.length);
  const plan = JSON.parse(readFileSync(result.plan, "utf8"));
  // 4ge R7: the plan holds only the intent id and its line's sha256; the record's id follows from the intent.
  const view = core.readDispositionLog(LOG);
  assert.deepEqual(plan.dispositions, [{ intentId: d.intentId, intentLineSha256: core.intentSameAppend(view, d.intentId).lineSha256 }]);
  assert.equal(plan.dispositionLog, LOG);
  assert.equal(record.id, `event:disposition:${d.intentId}`);
  const status = migrationStatus(result.plan);
  assert.deepEqual([status.phase, status.verified, status.problems], ["FENCED", true, []], "the status counts the plan's disposition records");
});

test("a re-run rewrites the target byte for byte from the plan's dispositions; naming others is PLAN_MISMATCH", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const d = disposition("migrate --no-next-key");
  await migrateHistory(base(source, target, { dispositions: [d] }));
  const first = sha(target);
  for (const suffix of ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"]) rmSync(`${target}${suffix}`, { force: true });
  // Without the option: the plan's dispositions are rebuilt from the log (a later clock changes nothing: the time is the intent's).
  await migrateHistory(base(source, target, { now: () => 9000 }));
  assert.equal(sha(target), first, "the same bytes");
  // With the same list: accepted.
  await migrateHistory(base(source, target, { dispositions: [d] }));
  assert.equal(sha(target), first);
  // With another list: refused, nothing changed.
  await assert.rejects(migrateHistory(base(source, target, { dispositions: [disposition("migrate --no-next-key")] })), refused("MIGRATION_UNSUPPORTED", "PLAN_MISMATCH"));
  await assert.rejects(migrateHistory(base(source, target, { dispositions: [] })), refused("MIGRATION_UNSUPPORTED", "PLAN_MISMATCH"));
  assert.equal(sha(target), first);
});

test("4ge R7 (Astra-Sec HIGH 1): a resume never signs plan-supplied data: an edited plan or an edited intent line is PLAN_MISMATCH before any output", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const d = disposition("migrate --no-next-key");
  const first = await migrateHistory(base(source, target, { dispositions: [d] }));
  const good = sha(target);
  const plan = readFileSync(first.plan, "utf8"), log = readFileSync(LOG, "utf8");
  const cut = () => { for (const suffix of ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"]) rmSync(`${target}${suffix}`, { force: true }); };
  const resume = (extra = {}) => migrateHistory(base(source, target, { dispositionLog: undefined, ...extra }));
  // (a) The intent line edited, field by field (the plan unchanged, the override set unchanged).
  for (const field of ["reason", "path", "noticeId", "noticeSha256", "operator", "at", "intentId"]) {
    cut();
    const lines = log.split("\n").filter((l) => l !== "");
    const line = JSON.parse(lines[0]);
    line[field] = field === "operator" ? { ...line.operator, osUser: "mallory" } : field === "at" ? line.at + 1 : field === "intentId" ? "f".repeat(32) : typeof line[field] === "string" && line[field].startsWith("0x") ? `0x${"0".repeat(64)}` : `${line[field]} (edited)`;
    writeFileSync(LOG, `${[JSON.stringify(line), ...lines.slice(1)].join("\n")}\n`);
    await assert.rejects(resume(), refused("MIGRATION_UNSUPPORTED", "PLAN_MISMATCH"), `the intent line's ${field}`);
    assert.equal(existsSync(target), false, `${field}: no target written`);
  }
  writeFileSync(LOG, log);
  // (b) The plan edited: another intent id, another line hash, another log; and an old-style plan carrying the data itself.
  const p = JSON.parse(plan);
  const other = disposition("migrate --no-next-key");
  const edits = [
    ["the intent id", { ...p, dispositions: [{ ...p.dispositions[0], intentId: other.intentId }] }, "PLAN_MISMATCH"],
    ["the line hash", { ...p, dispositions: [{ ...p.dispositions[0], intentLineSha256: H("0") }] }, "PLAN_MISMATCH"],
    ["the log", { ...p, dispositionLog: join(dir, "elsewhere.jsonl") }, "PLAN_MISMATCH"],
  ];
  for (const [what, edited, reason] of edits) {
    cut();
    writeFileSync(first.plan, `${JSON.stringify(edited)}\n`);
    await assert.rejects(resume(), refused("MIGRATION_UNSUPPORTED", reason), what);
    assert.equal(existsSync(target), false, `${what}: no target written`);
  }
  cut();
  writeFileSync(first.plan, `${JSON.stringify({ ...p, dispositions: [{ ...p.dispositions[0], disposition: { ...d, reason: "forged" } }] })}\n`);
  await assert.rejects(resume(), (e) => e.code === "INVALID_INPUT" && /is not an irontrellis-migration-plan\/1 record/.test(e.message), "a plan carrying the disposition itself");
  assert.equal(existsSync(target), false);
  // (c) Restored: the resume rebuilds the same target byte for byte.
  writeFileSync(first.plan, plan);
  await resume();
  assert.equal(sha(target), good);
});

test("refusals write nothing: below 2.3, not a migrate path, an override the migration does not use", async (t) => {
  const dir = workspace(t), source = legacySource(dir);
  const cases = [
    [{ versionSet: "2.2", dispositions: [disposition("migrate --no-next-key")] }, "VERSION_SET"],
    [{ dispositions: [disposition("init --no-next-key")] }, "NOT_A_MIGRATE_PATH"],
    [{ dispositions: [disposition("migrate --reuse-existing-key")] }, "OVERRIDE_NOT_USED"],
    [{ dispositions: [disposition("migrate --accept-unpinned-source")] }, "OVERRIDE_NOT_USED"],
    [{ nextKey: undefined, signer: undefined, dispositions: [disposition("migrate --no-next-key")] }, "OVERRIDE_NOT_USED"],
  ];
  for (const [extra, reason] of cases) {
    const target = join(dir, `t-${reason}-${n}.jsonl`);
    const before = readdirSync(dir).sort();
    await assert.rejects(migrateHistory(base(source, target, extra)), refused("INVALID_INPUT", reason), reason);
    assert.deepEqual(readdirSync(dir).sort(), before, `${reason}: no file written (no target, plan or key file)`);
    assert.equal(existsSync(migrationPlanPathFor(target)), false);
  }
});

test("without overrides a 2.3 migration and its plan are as before (no record, no plan field)", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const S = openHistoryStore(source).state();
  // 4ge R9 (S1): with an override at 2.3 a disposition is required; with none, there is nothing to record.
  const result = await migrateHistory(base(source, target, { nextKey: undefined }));
  assert.equal(openHistoryStore(target).state().events.length, S.events.length);
  assert.equal("dispositions" in JSON.parse(readFileSync(result.plan, "utf8")), false);
  // Astra's G3 R2 / the Coordinator's refined rule: no disposition, no artificial event; the target answers from its
  // last event's time onward, which is the source's head time.
  assert.equal(openHistoryStore(target).state().head.canonicalTime, S.head.canonicalTime);
});

test("a re-run with an override the plan was not made with is PLAN_MISMATCH, before anything is written (Astra G3 R2 item 2)", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const first = await migrateHistory(base(source, target, { nextKey: undefined }));
  const plan = JSON.parse(readFileSync(first.plan, "utf8"));
  assert.deepEqual(plan.overrides, [], "a new plan records its overrides, here none");
  for (const suffix of ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"]) rmSync(`${target}${suffix}`, { force: true });
  const filesBefore = readdirSync(dir).sort();
  await assert.rejects(migrateHistory(base(source, target)), (e) => e.code === "MIGRATION_UNSUPPORTED" && e.detail?.reason === "PLAN_MISMATCH" &&
    /was made with no overrides; this run uses migrate --no-next-key/.test(e.message));
  assert.equal(existsSync(target), false, "nothing written");
  assert.deepEqual(readdirSync(dir).sort(), filesBefore, "no file created (no key file either: the overrides are checked first)");
  assert.deepEqual(JSON.parse(readFileSync(first.plan, "utf8")), plan, "the plan unchanged");
  // The plan's own options resume.
  await migrateHistory(base(source, target, { nextKey: undefined }));
  assert.equal(existsSync(target), true);
});

test("a resume with a different next key than the plan's is PLAN_MISMATCH: a deliberate change is a new migration (Astra G3 R4)", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const { generateKeyPair } = await import("../src/crypto/suites.ts");
  const planned = generateKeyPair("ed25519", "next:1"), other = generateKeyPair("ed25519", "next:other");
  const first = await migrateHistory(base(source, target, { nextKey: undefined, nextPublicKey: planned.credential }));
  const plan = JSON.parse(readFileSync(first.plan, "utf8"));
  assert.equal(plan.nextKeyDigests.length, 1, "the plan records its next-key commitment");
  for (const suffix of ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"]) rmSync(`${target}${suffix}`, { force: true });
  const files = readdirSync(dir).sort();
  await assert.rejects(migrateHistory(base(source, target, { nextKey: undefined, nextPublicKey: other.credential })),
    (e) => e.code === "MIGRATION_UNSUPPORTED" && e.detail?.reason === "PLAN_MISMATCH" && e.message.includes(`planned with next key ${plan.nextKeyDigests[0]}`) && /start a new migration/.test(e.message));
  assert.deepEqual(readdirSync(dir).sort(), files, "nothing written");
  // The planned key resumes, and the target commits to it.
  await migrateHistory(base(source, target, { nextKey: undefined, nextPublicKey: planned.credential }));
  assert.deepEqual(openHistoryStore(target).state().events[0].data.nextKeyDigests, plan.nextKeyDigests);
});

test("a re-run never makes a substitute for a planned key file that is missing: refused, nothing created (Astra G3 R3)", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  // Key files, not a passed signer: the plan names the owner key the first run created beside the target.
  const first = await migrateHistory(base(source, target, { signer: undefined, nextKey: undefined }));
  const plan = JSON.parse(readFileSync(first.plan, "utf8"));
  for (const suffix of ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"]) rmSync(`${target}${suffix}`, { force: true });
  const ownerKey = readFileSync(`${target}.owner-key.json`), nextKey = readFileSync(`${target}.owner-next-key.json`);
  // The owner key file is gone: refused, no new key file.
  rmSync(`${target}.owner-key.json`);
  let files = readdirSync(dir).sort();
  await assert.rejects(migrateHistory(base(source, target, { signer: undefined, nextKey: undefined })),
    (e) => e.code === "KEY_UNAVAILABLE" && e.detail?.reason === "PLANNED_KEY_MISSING" && e.message.includes(plan.ownerKey.keyId) && /is missing: restore that file from the first run/.test(e.message));
  assert.deepEqual(readdirSync(dir).sort(), files, "no substitute owner key file");
  // A different override as well: still nothing created (the plan's overrides are checked before any key).
  await assert.rejects(migrateHistory(base(source, target, { signer: undefined })), (e) => e.detail?.reason === "PLAN_MISMATCH");
  assert.deepEqual(readdirSync(dir).sort(), files);
  // The next key file is gone instead: refused the same way.
  writeFileSync(`${target}.owner-key.json`, ownerKey, { mode: 0o600 });
  rmSync(`${target}.owner-next-key.json`);
  files = readdirSync(dir).sort();
  await assert.rejects(migrateHistory(base(source, target, { signer: undefined, nextKey: undefined })), (e) => e.code === "KEY_UNAVAILABLE" && e.detail?.reason === "PLANNED_NEXT_KEY_MISSING");
  assert.deepEqual(readdirSync(dir).sort(), files, "no substitute next key file");
  // Both restored: the re-run completes with the planned keys.
  writeFileSync(`${target}.owner-next-key.json`, nextKey, { mode: 0o600 });
  await migrateHistory(base(source, target, { signer: undefined, nextKey: undefined }));
  assert.equal(existsSync(target), true);
});

// ---- G3 R5 (Astra 200454Z / 200538Z; the Coordinator's rulings): a refused resume leaves the folder exactly as it was,
// byte for byte; a plan from an older release (no nextKeyDigests) resumes only with its own next-key file and no option.
const folder = (dir) => Object.fromEntries(readdirSync(dir).sort().map((name) => [name, sha(join(dir, name))]));
const TARGET_FILES = ["", ".head", ".state", ".state.journal", ".anchors", ".writer-lock"];
/** A first run with key files beside the target, then the target removed: a plan to resume, with its key files. */
async function interrupted(t) {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const first = await migrateHistory(base(source, target, { signer: undefined, nextKey: undefined }));
  for (const suffix of TARGET_FILES) rmSync(`${target}${suffix}`, { force: true });
  return { dir, source, target, first, planPath: first.plan, plan: JSON.parse(readFileSync(first.plan, "utf8")) };
}
/** The plan as rc.2.x wrote it: no overrides and no nextKeyDigests fields. */
const makeLegacy = (planPath) => {
  const { overrides: _o, nextKeyDigests: _n, ...older } = JSON.parse(readFileSync(planPath, "utf8"));
  writeFileSync(planPath, `${JSON.stringify(older)}\n`);
};
const resume = (s, extra = {}) => migrateHistory(base(s.source, s.target, { signer: undefined, nextKey: undefined, ...extra }));
const LEGACY = /this migration plan was written by an older version and does not record its planned next key; start a new migration/;

test("an older release's plan (no nextKeyDigests): a next-key option or a missing next-key file is PLAN_MISMATCH, the folder unchanged (G3 R5)", async (t) => {
  const s = await interrupted(t);
  makeLegacy(s.planPath);
  const { generateKeyPair } = await import("../src/crypto/suites.ts");
  const other = generateKeyPair("ed25519", "next:other");
  const { loadNextOwnerKeyFile } = await import("../src/signer.ts");
  const nextFile = `${s.target}.owner-next-key.json`;
  // A different key, no next key, and even the file's own key given as an option: such a plan resumes only from its file.
  const same = loadNextOwnerKeyFile(nextFile).credential;
  let before = folder(s.dir);
  for (const extra of [{ nextPublicKey: other.credential }, { nextPublicKey: same }]) {
    await assert.rejects(resume(s, extra), (e) => e.code === "MIGRATION_UNSUPPORTED" && e.detail?.reason === "PLAN_MISMATCH" && e.detail?.legacyPlan === true && e.detail?.nextKeyGiven === true && LEGACY.test(e.message), JSON.stringify(extra));
    assert.deepEqual(folder(s.dir), before, "nothing written or removed");
  }
  // No next key (--no-next-key) is an override the older plan does not record: the overrides check refuses it first.
  await assert.rejects(resume(s, { nextKey: false }), (e) => e.code === "MIGRATION_UNSUPPORTED" && e.detail?.reason === "PLAN_MISMATCH" && /a plan from an older release records none/.test(e.message));
  assert.deepEqual(folder(s.dir), before, "nothing written or removed");
  // The next-key file is gone, no option: refused.
  const nextKey = readFileSync(nextFile);
  rmSync(nextFile);
  before = folder(s.dir);
  const canonicalNextFile = join(realpathSync(s.dir), "t.jsonl.owner-next-key.json");
  await assert.rejects(resume(s), (e) => e.detail?.reason === "PLAN_MISMATCH" && e.detail?.legacyPlan === true && e.detail?.keyPath === canonicalNextFile && LEGACY.test(e.message) && /is missing; nothing was written/.test(e.message));
  assert.deepEqual(folder(s.dir), before, "no substitute next key file");
  // With its file back and no option: it resumes and commits to exactly that file's key (the first run's commitment).
  writeFileSync(nextFile, nextKey, { mode: 0o600 });
  const done = await resume(s);
  assert.deepEqual([...done.nextKeyDigests], [...s.first.nextKeyDigests]);
  assert.deepEqual(openHistoryStore(s.target).state().events[0].data.nextKeyDigests, [...s.first.nextKeyDigests]);
});

test("every refused resume leaves the folder byte for byte as it was, an owner reference included (G3 R5)", async (t) => {
  const s = await interrupted(t);
  const custody = await import("../src/custody/index.ts");
  const { generateKeyPair } = await import("../src/crypto/suites.ts");
  const other = generateKeyPair("ed25519", "next:other");
  const ownerFile = `${s.target}.owner-key.json`, nextFile = `${s.target}.owner-next-key.json`;
  const ownerKey = readFileSync(ownerFile), nextKey = readFileSync(nextFile);
  // A valid reference to the planned owner key (never signs here: a resume proves nothing before its checks pass).
  const ref = custody.keyReference({ keyId: s.plan.ownerKey.keyId, publicKey: s.plan.ownerKey.credential, signer: { kind: "ssh-agent", socket: join(s.dir, "no-agent.sock") } });
  const otherRef = custody.keyReference({ keyId: s.plan.ownerKey.keyId, publicKey: other.credential, signer: { kind: "ssh-agent", socket: join(s.dir, "no-agent.sock") } });
  rmSync(ownerFile);
  const cases = [
    ["owner reference + a different next key", { ownerKeyReference: ref, nextPublicKey: other.credential }, (e) => e.detail?.reason === "PLAN_MISMATCH" && /planned with next key/.test(e.message)],
    ["owner reference + another override", { ownerKeyReference: ref, nextKey: false }, (e) => e.detail?.reason === "PLAN_MISMATCH"],
    ["a reference to another owner key", { ownerKeyReference: otherRef }, (e) => e.detail?.reason === "PLAN_MISMATCH" && /different contents/.test(e.message)],
    ["no owner key at all", {}, (e) => e.detail?.reason === "PLANNED_KEY_MISSING"],
  ];
  for (const [name, extra, check] of cases) {
    const before = folder(s.dir);
    await assert.rejects(resume(s, extra), check, name);
    assert.deepEqual(folder(s.dir), before, `${name}: the folder is unchanged`);
    assert.equal(existsSync(ownerFile), false, `${name}: no owner reference left behind`);
  }
  // The next-key file is gone too: an owner reference with no next key is refused, and still writes no reference.
  rmSync(nextFile);
  const before = folder(s.dir);
  await assert.rejects(resume(s, { ownerKeyReference: ref }), (e) => e.code === "KEY_UNAVAILABLE" && e.detail?.reason === "PLANNED_NEXT_KEY_MISSING");
  assert.deepEqual(folder(s.dir), before, "next key missing: the folder is unchanged");
  // Both key files restored: the resume completes with the planned keys.
  writeFileSync(ownerFile, ownerKey, { mode: 0o600 });
  writeFileSync(nextFile, nextKey, { mode: 0o600 });
  await resume(s);
  assert.equal(existsSync(s.target), true);
});

// ---- 4ge R8 (Astra's G3 R7 point 1; Astra-Sec's R7 delta, finding 1). The plan and the log are both unsigned files, so
// the owner key signs, at plan time, a commitment to exactly which intent lines (in which log) the migration records;
// a resume verifies it against the key it runs with. Membership and completeness are bound to the run's own overrides.
const { suiteFor } = await import("../src/crypto/suites.ts");
const cutTarget = (target) => { for (const suffix of TARGET_FILES) rmSync(`${target}${suffix}`, { force: true }); };

test("4ge R8: a new plan carries the owner key's commitment to its dispositions, and it verifies", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const d = disposition("migrate --no-next-key");
  const first = await migrateHistory(base(source, target, { dispositions: [d] }));
  const plan = JSON.parse(readFileSync(first.plan, "utf8"));
  assert.deepEqual(Object.keys(plan.dispositionsCommitment).sort(), ["hash", "signature"]);
  assert.match(plan.dispositionsCommitment.hash, /^0x[0-9a-f]{64}$/);
  assert.equal(suiteFor("ed25519").verify(plan.dispositionsCommitment.hash, plan.dispositionsCommitment.signature, owner().credential), true, "signed by the owner key");
  // No dispositions: no commitment.
  const source2 = join(dir, "legacy2.jsonl"); createHistoryStore(source2, load("handover-history.json"));   // a source not yet fenced
  const target2 = join(dir, "t2.jsonl");
  const second = await migrateHistory(base(source2, target2, { nextKey: undefined }));
  assert.equal("dispositionsCommitment" in JSON.parse(readFileSync(second.plan, "utf8")), false);
});

test("4ge R8 (Astra point 1): a resume whose plan list was removed, emptied or swapped (id and hash together) is PLAN_MISMATCH; nothing written", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const d = disposition("migrate --no-next-key");
  const first = await migrateHistory(base(source, target, { dispositions: [d] }));
  const good = sha(target);
  const plan = readFileSync(first.plan, "utf8"), p = JSON.parse(plan);
  // Another valid intent for the same path in the same log: its id and its line's true sha256.
  const other = disposition("migrate --no-next-key");
  const otherSha = core.intentSameAppend(core.readDispositionLog(LOG), other.intentId).lineSha256;
  const { dispositions: _d, dispositionLog: _l, dispositionsCommitment: _c, ...removed } = p;
  const cases = [
    // 4ge R9 (S1): a removed list is "holds none"; an emptied list is not a plan record at all.
    ["the list removed (with its log and commitment)", removed, (e) => e.code === "MIGRATION_UNSUPPORTED" && e.detail?.reason === "PLAN_MISMATCH" && /holds none/.test(e.message)],
    ["the list emptied", { ...p, dispositions: [] }, (e) => e.code === "INVALID_INPUT" && /is not an irontrellis-migration-plan\/1 record/.test(e.message)],
    ["the id and its hash swapped for another valid intent", { ...p, dispositions: [{ intentId: other.intentId, intentLineSha256: otherSha }] }, (e) => e.detail?.reason === "PLAN_MISMATCH" && /holds a commitment that does not match/.test(e.message)],
  ];
  for (const [what, edited, check] of cases) {
    cutTarget(target);
    writeFileSync(first.plan, `${JSON.stringify(edited)}\n`);
    const before = folder(dir);
    // As the CLI resumes: the log is named by the run (overrideLogPath), never taken from the plan alone.
    await assert.rejects(migrateHistory(base(source, target)), check, what);
    assert.deepEqual(folder(dir), before, `${what}: nothing written`);
    assert.equal(existsSync(target), false);
  }
  writeFileSync(first.plan, plan);
  cutTarget(target);
  await migrateHistory(base(source, target));
  assert.equal(sha(target), good, "the honest plan resumes byte for byte");
});

test("4ge R8 (Astra-Sec finding 1): the plan AND the log replaced together with a consistent forged pair: the resume refuses; so does a missing or broken commitment", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const d = disposition("migrate --no-next-key");
  const first = await migrateHistory(base(source, target, { dispositions: [d] }));
  const good = sha(target);
  const plan = readFileSync(first.plan, "utf8"), p = JSON.parse(plan), log = readFileSync(LOG, "utf8");
  // The attacker writes a one-line log of their own (a forged reason) at the same path, and a plan naming that line with
  // its exact sha256. Everything the attacker can compute is consistent; only the owner key's signature is not theirs.
  const forgedLog = join(dir, "forged.jsonl");
  const notice = core.noticeForPath("migrate --no-next-key");
  const forged = core.appendIntent(forgedLog, { path: "migrate --no-next-key", readOnly: false, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), noticeText: notice.text,
    reason: "FORGED: the owner approved this", args: [] }, { keyUnavailable: "attacker" });
  writeFileSync(LOG, readFileSync(forgedLog));
  const forgedSha = core.intentSameAppend(core.readDispositionLog(LOG), forged.intentId).lineSha256;
  const consistent = { ...p, dispositions: [{ intentId: forged.intentId, intentLineSha256: forgedSha }] };
  const attempts = [
    ["a consistent forged plan and log, the old commitment kept", consistent, "HASH_MISMATCH"],
    ["the same, the commitment removed", (({ dispositionsCommitment: _c, ...rest }) => rest)(consistent), null],
  ];
  for (const [what, edited, kind] of attempts) {
    cutTarget(target);
    writeFileSync(first.plan, `${JSON.stringify(edited)}\n`);
    const before = folder(dir);
    await assert.rejects(migrateHistory(base(source, target)), (e) => kind === null
      ? e.code === "INVALID_INPUT" && /is not an irontrellis-migration-plan\/1 record/.test(e.message)
      : e.code === "MIGRATION_UNSUPPORTED" && e.detail?.reason === "PLAN_MISMATCH" && e.detail?.commitment === kind, what);
    assert.deepEqual(folder(dir), before, `${what}: nothing written`);
  }
  // The honest log back; the honest plan with its commitment's signature broken: SIGNATURE_INVALID.
  writeFileSync(LOG, log);
  const sig = p.dispositionsCommitment.signature;
  const broken = { ...p, dispositionsCommitment: { ...p.dispositionsCommitment, signature: `${sig.slice(0, -2)}${sig.endsWith("00") ? "01" : "00"}` } };
  cutTarget(target);
  writeFileSync(first.plan, `${JSON.stringify(broken)}\n`);
  await assert.rejects(migrateHistory(base(source, target)), (e) => e.detail?.reason === "PLAN_MISMATCH" && e.detail?.commitment === "SIGNATURE_INVALID");
  assert.equal(existsSync(target), false);
  // Everything honest again: the resume completes byte for byte.
  writeFileSync(first.plan, plan);
  await migrateHistory(base(source, target));
  assert.equal(sha(target), good);
});

test("4ge R8: a new plan's dispositions must be one per override, each written for this target when its line names one", async (t) => {
  const dir = workspace(t), source = legacySource(dir);
  const target = join(dir, "t.jsonl");
  // Two overrides, one disposition: incomplete.
  const d = disposition("migrate --no-next-key");
  const before = readdirSync(dir).sort();
  await assert.rejects(migrateHistory(base(source, target, { acceptUnpinnedSource: true, dispositions: [d] })), refused("INVALID_INPUT", "DISPOSITIONS_INCOMPLETE"));
  // The same path twice.
  await assert.rejects(migrateHistory(base(source, target, { dispositions: [d, disposition("migrate --no-next-key")] })), refused("INVALID_INPUT", "DUPLICATE_PATH"));
  // An intent written for another target.
  const notice = core.noticeForPath("migrate --no-next-key");
  const elsewhere = core.appendIntent(LOG, { path: "migrate --no-next-key", readOnly: false, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), noticeText: notice.text,
    reason: "for another migration", args: [], history: { path: join(dir, "another-target.jsonl") } }, { keyUnavailable: "a test" });
  const e = core.intentSameAppend(core.readDispositionLog(LOG), elsewhere.intentId).disposition;
  await assert.rejects(migrateHistory(base(source, target, { dispositions: [e] })), refused("INVALID_INPUT", "OTHER_TARGET"));
  const files = readdirSync(dir).sort().filter((f) => !f.endsWith(".jsonl") || f === "legacy.jsonl");
  assert.deepEqual(files, before.filter((f) => !f.endsWith(".jsonl") || f === "legacy.jsonl"), "no plan, key or target written");
  // One written for this target is accepted.
  const here = core.appendIntent(LOG, { path: "migrate --no-next-key", readOnly: false, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), noticeText: notice.text,
    reason: "for this migration", args: [], history: { path: target } }, { keyUnavailable: "a test" });
  await migrateHistory(base(source, target, { dispositions: [core.intentSameAppend(core.readDispositionLog(LOG), here.intentId).disposition] }));
  assert.equal(existsSync(target), true);
});

// ---- 4ge R9 (S1; Astra-Sec F1, Astra 1): whether dispositions are needed comes only from the overrides the run uses, at a
// 2.3 target, for the core API as for the CLI; "no dispositions" is said only by absence; a plan that carries them is
// always rebuilt, checked and verified against the owner's commitment.
test("4ge R9 (S1): a new 2.3 migration that uses an override without its dispositions is refused through the core API; nothing written", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const before = readdirSync(dir).sort();
  await assert.rejects(migrateHistory(base(source, target)), refused("INVALID_INPUT", "DISPOSITIONS_REQUIRED"));
  await assert.rejects(migrateHistory(base(source, target, { dispositionLog: undefined })), refused("INVALID_INPUT", "DISPOSITIONS_REQUIRED"));
  await assert.rejects(migrateHistory(base(source, target, { dispositions: [] })), refused("INVALID_INPUT", "DISPOSITIONS_REQUIRED"));
  assert.deepEqual(readdirSync(dir).sort(), before, "no plan, key or target written");
  // Without the override there is nothing to record, and an explicit empty list is still not a way to say so.
  await assert.rejects(migrateHistory(base(source, target, { nextKey: undefined, dispositions: [] })), refused("INVALID_INPUT", "EMPTY_DISPOSITIONS"));
  // Below 2.3 nothing can be recorded, so none is required.
  const target22 = join(dir, "t22.jsonl");
  await migrateHistory(base(source, target22, { versionSet: "2.2", dispositionLog: undefined }));
  assert.equal(existsSync(target22), true);
});

test("4ge R9 (S1): a resume refuses every way of dropping the plan's dispositions, with or without the dispositionLog option", async (t) => {
  const dir = workspace(t), source = legacySource(dir), target = join(dir, "t.jsonl");
  const d = disposition("migrate --no-next-key");
  const first = await migrateHistory(base(source, target, { dispositions: [d] }));
  const good = sha(target);
  const plan = readFileSync(first.plan, "utf8"), p = JSON.parse(plan);
  const { dispositions: _d, dispositionLog: _l, dispositionsCommitment: _c, ...removed } = p;
  const cases = [
    // Astra-Sec's case: the list emptied, its log and commitment kept, and no dispositionLog option: not a plan record.
    ["the list emptied (log and commitment kept), no dispositionLog option", { ...p, dispositions: [] }, { dispositionLog: undefined }, (e) => e.code === "INVALID_INPUT" && /is not an irontrellis-migration-plan\/1 record/.test(e.message)],
    ["the list, log and commitment removed, no dispositionLog option", removed, { dispositionLog: undefined }, (e) => e.detail?.reason === "PLAN_MISMATCH" && /holds none/.test(e.message)],
    ["the list, log and commitment removed, with the option", removed, {}, (e) => e.detail?.reason === "PLAN_MISMATCH" && /holds none/.test(e.message)],
    ["only the log removed", (({ dispositionLog: _x, ...rest }) => rest)(p), { dispositionLog: undefined }, (e) => e.code === "INVALID_INPUT" && /is not an irontrellis-migration-plan\/1 record/.test(e.message)],
    ["the honest plan, but dispositions: [] given, no dispositionLog option", p, { dispositions: [], dispositionLog: undefined }, (e) => e.detail?.reason === "PLAN_MISMATCH"],
  ];
  for (const [what, edited, extra, check] of cases) {
    cutTarget(target);
    writeFileSync(first.plan, `${JSON.stringify(edited)}\n`);
    const before = folder(dir);
    await assert.rejects(migrateHistory(base(source, target, extra)), check, what);
    assert.deepEqual(folder(dir), before, `${what}: nothing written`);
  }
  // The honest plan, no dispositionLog option: the plan's log is read, the commitment verified, the target rebuilt.
  writeFileSync(first.plan, plan);
  cutTarget(target);
  await migrateHistory(base(source, target, { dispositionLog: undefined }));
  assert.equal(sha(target), good);
});
