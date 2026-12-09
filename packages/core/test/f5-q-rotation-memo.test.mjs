// DESIGN-06 finding 5 follow-up, Q (the Coordinator's ruling 20261122T235436Z): a recorded rotation's base judgement
// (assessPendingRotation's full replay from genesis, rotation-pending.ts) is remembered per process under the exact record
// bytes and the chain hash at r, seeded by the writer for the record it judged on its own base, and forgotten on every
// append, change detection, reload and fence. rotationCounters.baseReplays counts the replays (test seam only).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, realpathSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os"; // realpath: the store names files by the real path (macOS /tmp is a link)
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, copyFixture, OWNER, rotateDisposition } from "./support/f5-fixture.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();

const { openLocalOwner, RotationFault } = await import("../src/owner.ts");
const { openHistoryStore, withRotationPublication, witnessSessionOf } = await import("../src/store.ts");
const { loadOwnerKeyFile, ownerKeyPathFor } = await import("../src/signer.ts");
const { assessPendingRotation, judgePendingRotation, pendingRotationPathFor, readPendingRotation, seedRotationBaseJudgement } = await import("../src/rotation-pending.ts");
const { rotationCounters, setRotationFaultForTests } = await import("#test-seams");

let clock = Date.now();
const now = () => (clock += 1);
const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-")));
const base = await baseHistory(join(root, "base"), 0, { now });
const replays = () => rotationCounters.baseReplays;

/** A witnessed rotation on a fresh copy; "after-append" stops it with the batch appended and the record still on disk. */
async function rotation(t, name, { reset = false, fault, handoff } = {}) {
  const historyFile = copyFixture(join(root, "base"), join(root, name));
  const pending = pendingRotationPathFor(historyFile);
  let seen = false;
  const witness = await startFakeWitness({ name: "f5-q-" + name, seed: 911, afterRoute(method, path, status) {
    if (method === "POST" && path.endsWith("/key-events") && status < 300 && !seen) { seen = true; handoff?.(pending); }
  } });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain: base.domain, now, witness });
  const owner = openLocalOwner({ historyFile, domain: base.domain, ...OWNER, now, witness: policy });
  t.after(() => owner.close());
  await owner.flush();
  const before = replays();
  if (fault) setRotationFaultForTests(fault);
  let error;
  try { await (reset ? owner.withDisposition(rotateDisposition(now()), () => owner.rotateOwnerKey({ resetPolicy: true })) : owner.rotateOwnerKey()); }
  catch (failure) { error = failure; }
  return { historyFile, pending, policy, witnessReplays: replays() - before, error };
}

/** A second process opens the history as a writer would (the guard judges the record) and reads it twice. */
const secondOpener = (historyFile) => new Promise((resolve, reject) => {
  const code = 'const [s, l, h] = process.argv.slice(1); const { openHistoryStore } = await import(s); const { rotationCounters } = await import(l);' +
    ' const store = openHistoryStore(h, { witness: false }); const opened = rotationCounters.baseReplays; store.state(); store.state();' +
    ' console.log(JSON.stringify({ opened, after: rotationCounters.baseReplays })); store.close();';
  const child = spawn(process.execPath, ["--input-type=module", "-e", code, new URL("../src/store.ts", import.meta.url).href,
    new URL("./support/seams-live.mjs", import.meta.url).href, historyFile], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", chunk => { out += chunk; });
  child.stderr.on("data", chunk => { out += chunk; });
  child.once("error", reject);
  child.once("close", code => code === 0 ? resolve(JSON.parse(out.trim().split("\n").at(-1))) : reject(new Error(out)));
});

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
nodeTestHooks.afterEach(() => { setRotationFaultForTests(undefined); });

test("Q count: a witnessed plain rotation and a --reset-policy rotation make no base replay in the writer process", async t => {
  const plain = await rotation(t, "plain");
  assert.equal(plain.error, undefined, String(plain.error?.stack ?? plain.error));
  assert.equal(plain.witnessReplays, 0);
  const reset = await rotation(t, "reset", { reset: true });
  assert.equal(reset.error, undefined, String(reset.error?.stack ?? reset.error));
  assert.equal(reset.witnessReplays, 0);
});

test("Q count: a second process that opens during the window makes one base replay, then none", async t => {
  for (const reset of [false, true]) {
    const r = await rotation(t, "window-" + reset, { reset, fault: "after-append" });
    assert.ok(r.error instanceof RotationFault, String(r.error?.stack ?? r.error));
    assert.equal(r.witnessReplays, 0, "the writer itself replayed nothing up to the fault");
    assert.ok(readPendingRotation(r.pending), "the record is still on disk");
    assert.deepEqual(await secondOpener(r.historyFile), { opened: 1, after: 1 });
  }
});

test("Q stale memo: the history ends inside the batch after a judged call; change detection forces a fresh base replay and the refusal", async t => {
  const r = await rotation(t, "stale", { reset: true, fault: "after-append" });
  assert.ok(r.error instanceof RotationFault);
  const reader = openHistoryStore(r.historyFile, { witness: false });
  t.after(() => reader.close());
  const opened = replays();
  reader.state();
  assert.equal(replays(), opened, "judged once at open, remembered since");
  const lines = readFileSync(r.historyFile).toString().split("\n");
  truncateSync(r.historyFile, Buffer.byteLength(lines.slice(0, -2).join("\n") + "\n")); // drop the disposition: a partial batch
  const before = replays();
  assert.throws(() => reader.state(), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
  assert.equal(replays(), before + 1, "the shrunken file was reloaded and its base judged again");
});

test("Q a different record at the same r misses and gets its own verdict; the judged bytes hit", async t => {
  const r = await rotation(t, "other-record", { reset: true, fault: "after-append" });
  assert.ok(r.error instanceof RotationFault);
  const reader = openHistoryStore(r.historyFile, { witness: false });
  t.after(() => reader.close());
  const state = reader.state(), sealed = readFileSync(r.pending);
  const raw = JSON.parse(sealed.toString());
  raw.seal.signature = raw.seal.signature.slice(0, -2) + (raw.seal.signature.endsWith("00") ? "11" : "00");
  writeFileSync(r.pending, JSON.stringify(raw));
  const before = replays();
  const other = assessPendingRotation(state, readPendingRotation(r.pending));
  assert.equal(other.status, "OBSOLETE");
  assert.match(other.reason, /seal does not verify/);
  assert.equal(replays(), before + 1, "other bytes miss");
  writeFileSync(r.pending, sealed);
  assert.equal(assessPendingRotation(state, readPendingRotation(r.pending)).status, "RECORDED");
  assert.equal(replays(), before + 1, "the judged bytes hit");
});

test("Q a partial rotation is still refused while a seeded entry for its record exists", async t => {
  const r = await rotation(t, "partial", { reset: true, fault: "after-append" });
  assert.ok(r.error instanceof RotationFault);
  const partial = join(root, "partial-copy.jsonl");
  const lines = readFileSync(r.historyFile).toString().split("\n");
  writeFileSync(partial, lines.slice(0, -2).join("\n") + "\n");
  const reader = openHistoryStore(partial, { inspect: true, witness: false, allowUnpinned: true });
  t.after(() => reader.close());
  const state = reader.state(), record = readPendingRotation(r.pending);
  assert.equal(seedRotationBaseJudgement(record, record.head.hash), true);
  const before = replays();
  assert.throws(() => judgePendingRotation(state, record), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
  assert.equal(replays(), before, "the seeded base was used; the observed part still refused");
});

test("Q the memo's key: the same record bytes under another chain hash at r miss (mutation 1's contract)", async t => {
  // In product use the chain part is redundant with record.head.hash, since a lookup happens only when the state's hash at
  // r is record.head.hash; this control kills a key without it at the memo's own contract.
  const r = await rotation(t, "key-chain", { reset: true, fault: "after-append" });
  assert.ok(r.error instanceof RotationFault);
  const copy = join(root, "key-chain-copy.jsonl");
  copyFileSync(r.historyFile, copy);
  const reader = openHistoryStore(copy, { inspect: true, witness: false, allowUnpinned: true }); // its open forgets every entry
  t.after(() => reader.close());
  const state = reader.state(), record = readPendingRotation(r.pending);
  assert.equal(seedRotationBaseJudgement(record, "0x" + "ab".repeat(32)), true);
  const before = replays();
  assert.equal(assessPendingRotation(state, record).status, "RECORDED");
  assert.equal(replays(), before + 1, "a seed under another chain hash is not this one");
});

test("Q a record the writer did not judge is never seeded: a tampered record file on disk is judged each time", async t => {
  // The plain rotation's record is rewritten (its seal broken) while the witness answers; the writer appends the batch it
  // judged in memory, so the bytes on disk are not that record and must not be remembered.
  const r = await rotation(t, "untrusted-bytes", { handoff(pending) {
    const raw = JSON.parse(readFileSync(pending).toString());
    raw.seal.signature = raw.seal.signature.slice(0, -2) + (raw.seal.signature.endsWith("00") ? "11" : "00");
    writeFileSync(pending, JSON.stringify(raw));
  } });
  assert.equal(r.error, undefined, String(r.error?.stack ?? r.error));
  assert.ok(r.witnessReplays >= 1, "the tampered record was judged by replay (" + r.witnessReplays + ")");
});

test("Q a record that fails the writer's base judgement is never seeded, even when it is the record on disk", async t => {
  // A plain rotation stops after the witness accepted it. Its record is then rewritten with a broken seal, and a writer
  // appends the record's own event through the store's API: the seal fails the base judgement, so nothing is remembered.
  const r = await rotation(t, "unjudged", { fault: "after-delivery" });
  assert.ok(r.error instanceof RotationFault, String(r.error?.stack ?? r.error));
  const raw = JSON.parse(readFileSync(r.pending).toString());
  raw.seal.signature = raw.seal.signature.slice(0, -2) + (raw.seal.signature.endsWith("00") ? "11" : "00");
  writeFileSync(r.pending, JSON.stringify(raw));
  const record = readPendingRotation(r.pending);
  const store = openHistoryStore(r.historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(r.historyFile)), witness: r.policy });
  t.after(() => store.close());
  witnessSessionOf(store).allowingPending(() => withRotationPublication(store, record, () => store.appendAtExpectedHead(record.event, record.previousHead)));
  const before = replays();
  store.state();
  assert.equal(replays(), before + 1, "the record was judged by replay, not remembered");
  assert.equal(assessPendingRotation(store.state(), record).status, "OBSOLETE");
});
