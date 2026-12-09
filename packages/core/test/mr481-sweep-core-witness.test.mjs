// MR-481 item 6 (THE SWEEP, core), witness-session.ts: two reads of the witness side file whose answer gates were made
// with #readDoc, whose catch-all fell back to the copy this process had read earlier. (1) #observeRecords (:1201): the head
// refusals another process recorded, read at the start of every round (check(), a write's witness round). (2) verify's
// recorded split view (:2937): a split view another process recorded stays a finding. A side file that could not be read
// was silently the stale copy, which may lack the record. Red at 4206473b; green with the strict read (only ENOENT, and
// ENOTDIR, mean "no records"; anything else refuses WITNESS_UNREADABLE, named, with the file and the code). Contrasts: a
// side file that is simply not there behaves as today. Temp folders only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner: createLocalOwnerDefault, openLocalOwner: openLocalOwnerDefault, createLocalDomain: createLocalDomainDefault, verifyHistoryWithWitnesses } = await import("../src/owner.ts");
const createLocalOwner = (options) => createLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const openLocalOwner = (options) => openLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const createLocalDomain = (options = {}) => createLocalDomainDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const { witnessStatePathFor } = await import("../src/witness-state.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");

let clock = 1_000_000;
const now = () => (clock += 1);
const policyOf = (witnesses, extra = {}) => ({ witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), ...extra });
async function setup(t, witnesses, extra = {}, events = 2) {
  const directory = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-wit-"))));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const historyFile = join(directory, "history.jsonl");
  const domain = createLocalDomain();
  const owner = await createLocalOwner({ historyFile, domain, owner: "owner", controller: "controller", now, witness: policyOf(witnesses, extra) });
  for (let n = 0; n < events; n += 1) await owner.createAgent({ id: "agent:" + n });
  const open = () => openLocalOwner({ historyFile, domain, owner: "owner", controller: "controller", now });
  return { historyFile, owner, open, side: witnessStatePathFor(historyFile) };
}
/** Opening \`path\` for reading (openSync, readFileSync by name) fails with \`code\` while armed; writes go through. */
function readStandIn(t, path, code) {
  const state = { hits: 0, armed: false };
  const realOpen = fs.openSync, realRead = fs.readFileSync;
  const target = resolve(path);
  const readOnly = (flags) => flags === undefined || flags === "r" || (typeof flags === "number" && (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR)) === 0);
  const fail = (p) => Object.assign(new Error(code + ": stand-in for a side file that cannot be read, open '" + p + "'"), { code, errno: -1, syscall: "open", path: p });
  fs.openSync = function (p, flags, ...rest) {
    if (state.armed && typeof p === "string" && resolve(p) === target && readOnly(flags)) { state.hits += 1; throw fail(p); }
    return realOpen.call(this, p, flags, ...rest);
  };
  fs.readFileSync = function (p, ...rest) {
    if (state.armed && typeof p === "string" && resolve(p) === target) { state.hits += 1; throw fail(p); }
    return realRead.call(this, p, ...rest);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; fs.openSync = realOpen; fs.readFileSync = realRead; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
const message = (side, code) => "witness state file " + side + " cannot be read: " + code + ": stand-in for a side file that cannot be read, open '" + side + "'";

// ---------------------------------------------------------------- (1) #observeRecords: a round's read of the head refusals other processes recorded
for (const code of ["EACCES", "EIO"]) {
  test("MR-481 witness-session.ts #observeRecords, " + code + ": a round whose side file cannot be read refuses, never goes on with the copy read before", async (t) => {
    const w = await startFakeWitness();
    t.after(() => w.close());
    resetWitnessViews();
    const h = await setup(t, [w], { mode: "sync" });
    assert.ok(fs.existsSync(h.side), "premise: the side file is there");
    const st = readStandIn(t, h.side, code);
    st.armed = true;
    let view, refusal;
    try { view = await h.owner.checkWitnesses({ force: true }); } catch (error) { refusal = error; }
    st.restore();
    h.owner.close();
    assert.ok(st.hits > 0, "the side file read was refused by the stand-in");
    assert.equal(view, undefined, "no view: 4206473b went on with the copy read before, blind to a head refusal recorded since");
    assert.equal(refusal?.code, "WITNESS_UNREADABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, message(h.side, code));
    assert.equal(refusal.detail?.cause, code);
    assert.equal(refusal.detail?.witnessPath, h.side);
  });
}
test("MR-481 witness-session.ts #observeRecords, contrast: a side file that is not there is no records, and the round goes on", async (t) => {
  const w = await startFakeWitness();
  t.after(() => w.close());
  resetWitnessViews();
  const h = await setup(t, [w], { mode: "sync" });
  fs.rmSync(h.side);
  const view = await h.owner.checkWitnesses({ force: true });
  h.owner.close();
  assert.equal(view.consulted, 1, "the witness was asked: " + JSON.stringify(view));
});

// ---------------------------------------------------------------- (2) verify: a split view another process recorded
const recordSplitView = (side, origin) => {
  const doc = JSON.parse(fs.readFileSync(side, "utf8"));
  doc.witnesses[origin].splitView = { detectedAt: 1_700_000_000_000, message: "split view: two checkpoints of size 4 with different roots" };
  return JSON.stringify(doc);
};
for (const code of ["EACCES", "EIO"]) {
  test("MR-481 witness-session.ts verify, " + code + ": a side file that cannot be read when the recorded split view is looked up refuses, never the copy read before", async (t) => {
    const w = await startFakeWitness();
    t.after(() => w.close());
    resetWitnessViews();
    const h = await setup(t, [w], { mode: "sync" });
    h.owner.close();
    assert.equal((await verifyHistoryWithWitnesses(h.historyFile)).ok, true, "premise: verifies");
    const recorded = recordSplitView(h.side, w.origin);
    const st = readStandIn(t, h.side, code);
    // Once verify has read the side file and asks the witness: another process records a split view, and from then on
    // the side file cannot be read by this process.
    w.onRequest = async () => { fs.writeFileSync(h.side, recorded, { mode: 0o600 }); st.armed = true; };
    let report, refusal;
    try { report = await verifyHistoryWithWitnesses(h.historyFile); } catch (error) { refusal = error; }
    st.restore();
    assert.ok(st.hits > 0, "the side file read was refused by the stand-in");
    assert.equal(report, undefined, "no report: 4206473b answered from the copy read before the split view was recorded (" + JSON.stringify(report && { ok: report.ok, status: report.remoteWitnessStatus }) + ")");
    assert.equal(refusal?.code, "WITNESS_UNREADABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, message(h.side, code));
    assert.equal(refusal.detail?.cause, code);
  });
}
test("MR-481 witness-session.ts verify, contrast: a side file that is not there when looked up is no recorded findings, and verify answers", async (t) => {
  const w = await startFakeWitness();
  t.after(() => w.close());
  resetWitnessViews();
  const h = await setup(t, [w], { mode: "sync" });
  h.owner.close();
  w.onRequest = async () => { fs.rmSync(h.side, { force: true }); };
  const report = await verifyHistoryWithWitnesses(h.historyFile);
  assert.equal(report.ok, true, "verifies: " + JSON.stringify(report.failures));
});

// ---------------------------------------------------------------- (3) the witness client's stored checkpoint (tracker.get, :798)
for (const code of ["EACCES", "EIO"]) {
  test("MR-481 witness-session.ts tracker.get / witness-client.ts #observe, " + code + ": a fresh process whose side file cannot be read refuses, never drops the checkpoint an earlier process saw", async (t) => {
    const w = await startFakeWitness();
    t.after(() => w.close());
    resetWitnessViews();
    const h = await setup(t, [w], { mode: "sync" }); // the earlier process: the side file holds the checkpoint it saw
    h.owner.close();
    assert.ok(JSON.parse(fs.readFileSync(h.side, "utf8")).witnesses[w.origin]?.checkpoint !== undefined, "premise: the stored checkpoint is there");
    w.splitView(); // the witness now shows a log that is not an extension of the one the earlier process saw
    resetWitnessViews(); // a fresh process: nothing in memory
    const owner = h.open();
    const st = readStandIn(t, h.side, code);
    w.onRequest = async () => { st.armed = true; }; // the open and the round's own read are done; the stored checkpoint's is next
    let view, refusal;
    try { view = await owner.checkWitnesses({ force: true }); } catch (error) { refusal = error; }
    st.restore();
    owner.close();
    assert.ok(st.hits > 0, "the side file read was refused by the stand-in");
    assert.equal(view, undefined, "no view: 4206473b dropped the stored checkpoint, so the split view went unseen (" + JSON.stringify(view) + ")");
    assert.equal(refusal?.code, "WITNESS_UNREADABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, message(h.side, code));
    assert.equal(refusal.detail?.cause, code);
  });
}
test("MR-481 tracker.get, the scenario's teeth: with the side file readable the fresh process catches the split view against the stored checkpoint", async (t) => {
  const w = await startFakeWitness();
  t.after(() => w.close());
  resetWitnessViews();
  const h = await setup(t, [w], { mode: "sync" });
  h.owner.close();
  w.splitView();
  resetWitnessViews();
  const owner = h.open();
  let refusal;
  try { await owner.checkWitnesses({ force: true }); } catch (error) { refusal = error; }
  owner.close();
  assert.equal(refusal?.code, "WITNESS_SPLIT_VIEW", "the stored checkpoint caught it: " + String(refusal?.message ?? refusal));
});
test("MR-481 tracker.get, contrast: a fresh process with no side file has no stored checkpoint, and the check goes on as today", async (t) => {
  const w = await startFakeWitness();
  t.after(() => w.close());
  resetWitnessViews();
  const h = await setup(t, [w], { mode: "sync" });
  h.owner.close();
  fs.rmSync(h.side);
  resetWitnessViews();
  const owner = h.open();
  const view = await owner.checkWitnesses({ force: true });
  owner.close();
  assert.equal(view.consulted, 1, "the witness was asked: " + JSON.stringify(view));
});
