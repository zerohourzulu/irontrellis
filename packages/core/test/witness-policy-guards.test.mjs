// RESULT-04 section 4 (Astra 20261213T013806Z section 3): a policy edit whose binding state cannot be read refuses (the bindings are
// never silently dropped), and the accepted-loss forget keeps a witness's entry that carries evidence newer than the staged removal.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { openWitnessSession } = await import("../src/witness-session.ts");
const { readWitnessState, updateWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

async function bound(t) {
  const w = await startFakeWitness({ name: "pg" + Math.random().toString(16).slice(2, 6), seed: 151 });
  t.after(() => w.close());
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wguards-"))));
  const historyFile = join(dir, "history.jsonl");
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now }));
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  owner.close();
  const state = openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  let failState = false;
  const host = { path: historyFile, inspect: false, state: () => { if (failState) throw Object.assign(new Error("EIO: the history could not be read (test)"), { code: "EIO" }); return state; },
    signer: () => undefined, locked: async (critical) => critical(state), completePending: async () => undefined };
  const session = openWitnessSession(host, undefined);
  return { w, historyFile, statePath: witnessStatePathFor(historyFile), session, failState: (v) => { failState = v; } };
}

test("PG1 a policy edit whose binding state cannot be read refuses and leaves the side file as it was", async (t) => {
  const b = await bound(t);
  const before = readFileSync(b.statePath, "utf8");
  b.failState(true);
  let failure;
  try { b.session.updatePolicy((latest) => ({ kind: "set", policy: { ...(latest ?? { witnesses: [], quorum: 1, mode: "async", maxUnwitnessedEvents: 1000, requireOnOpen: false }), cacheMs: 4242 } })); } catch (e) { failure = e; }
  assert.ok(failure !== undefined, "refused: never an edit computed without the history's bindings");
  assert.equal(readFileSync(b.statePath, "utf8"), before, "the side file is unchanged");
});

test("PG2 the accepted-loss forget keeps an entry whose evidence changed after the capture, and forgets the captured one", async (t) => {
  // Astra 20261213T043910Z: the forget matches the captured evidence, not a staged time (PG2 used forgetBefore, now removed).
  const b = await bound(t);
  const staged = Date.now();
  const alarm = (detectedAt) => updateWitnessState(b.statePath, undefined, (doc) => {
    const [origin, e] = Object.entries(doc.witnesses).find(([, x]) => x.verifierKey === b.w.verifierKey);
    return { ...doc, witnesses: { ...doc.witnesses, [origin]: { ...e, splitView: { detectedAt, message: "seen at " + detectedAt } } } };
  });
  let observed = await b.session.observeSideEntries([b.w.verifierKey]);
  alarm(staged + 60_000); // another process saw it after the loss was accepted
  b.session.updatePolicy(() => ({ kind: "keep" }), { forget: [b.w.verifierKey], forgetObserved: observed });
  assert.ok(Object.values(readWitnessState(b.statePath).witnesses).some((e) => e.verifierKey === b.w.verifierKey), "the changed evidence is kept");
  alarm(staged - 60_000);
  observed = await b.session.observeSideEntries([b.w.verifierKey]);
  b.session.updatePolicy(() => ({ kind: "keep" }), { forget: [b.w.verifierKey], forgetObserved: observed });
  assert.equal(Object.values(readWitnessState(b.statePath).witnesses).some((e) => e.verifierKey === b.w.verifierKey), false, "the captured evidence is forgotten");
});

test("PG3 the accepted-loss forget removes only the evidence it observed, unchanged: equal, earlier and later timestamps and a replaced message are all kept", async (t) => {
  const b = await bound(t);
  const at = (doc) => Object.entries(doc.witnesses).find(([, x]) => x.verifierKey === b.w.verifierKey);
  const publish = (splitView) => updateWitnessState(b.statePath, undefined, (doc) => {
    const [origin, e] = at(doc);
    return { ...doc, witnesses: { ...doc.witnesses, [origin]: { ...e, splitView } } };
  });
  const seenAt = Date.now();
  publish({ detectedAt: seenAt, message: "the evidence the operator accepted" });
  const observe = () => { const [origin, entry] = at(readWitnessState(b.statePath)); return [{ origin, entry }]; };
  for (const [label, splitView] of [["equal time", { detectedAt: seenAt, message: "a later publication at the same millisecond" }],
    ["earlier time", { detectedAt: seenAt - 1_000, message: "a later publication, backdated" }],
    ["later time", { detectedAt: seenAt + 1_000, message: "a later publication" }]]) {
    publish({ detectedAt: seenAt, message: "the evidence the operator accepted" });
    const observed = observe();
    publish(splitView); // published after the operator's evidence was captured, before the forget takes the lock
    b.session.updatePolicy(() => ({ kind: "keep" }), { forget: [b.w.verifierKey], forgetObserved: observed });
    const kept = at(readWitnessState(b.statePath));
    assert.deepEqual(kept?.[1]?.splitView, splitView, label + ": the evidence published after the capture is kept");
  }
  // Control: the observed evidence, unchanged, is forgotten.
  publish({ detectedAt: seenAt, message: "the evidence the operator accepted" });
  const observed = observe();
  b.session.updatePolicy(() => ({ kind: "keep" }), { forget: [b.w.verifierKey], forgetObserved: observed });
  assert.equal(at(readWitnessState(b.statePath)), undefined, "the observed, unchanged evidence is forgotten");
});

// Astra 20261213T083824Z: a readable history whose head at r is no longer the rotation (same id and position, another hash), seen
// only by the check under the side file's lock (a synthetic reader: the session's host answers it while the lock is held).
for (const changed of [false, true]) test(`PG5 a rotation write whose history, under the lock, holds ${changed ? "another head at r (readable)" : "the rotation at r (control)"}: ${changed ? "refused, the side file unchanged, attributed to the rotation" : "published"}`, async (t) => {
  const w = await startFakeWitness({ name: "pg5" + (changed ? "c" : "u"), seed: 152 });
  t.after(() => w.close());
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wguards-"))));
  const historyFile = join(dir, "history.jsonl"), statePath = witnessStatePathFor(historyFile);
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now }));
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  await owner.rotateOwnerKey();
  owner.close();
  const state = openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const r = state.head.position;
  assert.equal(state.events[r].type, "OWNER_KEYS_ROTATED", "guard: the rotation is at r");
  const other = Object.freeze({ ...state, eventHistoryHashes: Object.freeze(state.eventHistoryHashes.map((h, i) => (i === r ? "0x" + "cd".repeat(32) : h))) });
  let underLock = 0;
  const host = { path: historyFile, inspect: false,
    state: () => { if (changed && existsSync(statePath + ".lock")) { underLock += 1; return other; } return state; },
    signer: () => undefined, locked: async (critical) => critical(state), completePending: async () => undefined };
  const session = openWitnessSession(host, undefined);
  await session.recordRotation({ rotation: state.events[r], previousHead: { hash: state.eventHistoryHashes[r - 1], position: r - 1 }, rotationHead: { hash: state.eventHistoryHashes[r], position: r }, oldSigner: { keyId: "owner:none" } });
  const before = readFileSync(statePath, "utf8");
  const failure = await session.persistStagedRotations();
  const after = readFileSync(statePath, "utf8");
  const queued = JSON.parse(after).pending.some((p) => p.kind === "rotation" && p.rotationHead.position === r);
  if (!changed) {
    assert.equal(failure, undefined, String(failure?.failure?.message));
    assert.equal(queued, true, "the control publishes the rotation");
    return;
  }
  assert.ok(underLock > 0, "guard: the changed head was read under the lock");
  assert.equal(failure?.failure?.code, "WITNESS_STATE_CONFLICT", String(failure?.failure?.message));
  assert.equal(failure.failure.detail?.reason, "HISTORY_CHANGED");
  assert.equal(failure.eventId, state.events[r].id, "attributed to the rotation");
  assert.equal(failure.position, r);
  assert.equal(after, before, "the side file is unchanged");
});

import { existsSync } from "node:fs";
