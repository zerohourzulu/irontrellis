// The undo of a failed binding and the alarms an authorized edit may clear (Astra 20261213T013806Z section 3): the undo takes
// back only this call's exact delta (a replaced entry is restored, the scalars it set go back, alarms it cleared come back) and
// declines an undo that would weaken a later edit (a raised quorum), saying so on the primary error; the alarms an authorized
// edit may clear are the ones seen when it was staged, before the wait, never a later one.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
core.setWitnessPolicyReader("operator");
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { LOCK_PID_NAMESPACE } = await import("../src/store.ts");
const { readWitnessState, updateWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

async function history(t) {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "wundo-"))));
  const historyFile = join(directory, "history.jsonl");
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now }));
  t.after(() => owner.close());
  await owner.createAgent({ id: "agent:1" });
  return { directory, historyFile, owner, statePath: witnessStatePathFor(historyFile) };
}
/** When addWitness goes to bind (its side-file edit made): `meanwhile` runs (another writer), then the history's writer lock is
    taken by a live writer, so the binding is refused and nothing is committed. */
function refuseBinding(t, h, meanwhile) {
  const writerLock = h.historyFile + ".writer-lock";
  let armed = false;
  const real = fs.openSync;
  fs.openSync = function (p, flags, ...rest) {
    if (!armed && String(p) === writerLock && flags === "wx") {
      armed = true;
      meanwhile();
      writeFileSync(writerLock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), pidNamespace: LOCK_PID_NAMESPACE }));
    }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  const restore = () => { fs.openSync = real; syncBuiltinESMExports(); rmSync(writerLock, { force: true }); };
  t.after(restore);
  return { armed: () => armed, restore };
}
const policyOf = (h) => readWitnessState(h.statePath).policy;

test("U1 an undo that would lower a quorum another writer raised meanwhile is declined, and the primary error says so", async (t) => {
  const a = await startFakeWitness({ name: "ua", seed: 101 }), b = await startFakeWitness({ name: "ub", seed: 102 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await history(t);
  await h.owner.addWitness({ url: a.url, verifierKey: a.verifierKey }, { mode: "sync" });
  const gate = refuseBinding(t, h, () => updateWitnessState(h.statePath, undefined, (doc) => ({ ...doc, policy: { ...doc.policy, quorum: 2 } })));
  let failure;
  try { await h.owner.addWitness({ url: b.url, verifierKey: b.verifierKey }); } catch (e) { failure = e; }
  gate.restore();
  assert.equal(gate.armed(), true, "guard: the other writer raised the quorum while the binding waited");
  assert.ok(failure !== undefined && failure.mayHaveCommitted !== true, String(failure?.message));
  assert.equal(policyOf(h).quorum, 2, "the later quorum is never lowered by the undo: " + JSON.stringify(policyOf(h)));
  assert.ok(policyOf(h).witnesses.some((w) => w.verifierKey === b.verifierKey), "the undo was declined (B stays, as the quorum needs it)");
  assert.match(String(failure.message) + JSON.stringify(failure.detail ?? {}) + String(failure.cleanupFailure?.message ?? ""), /declin|reconcil/i, "the declined undo is said on the primary error");
});

test("U2 a re-added witness whose binding fails gets its prior entry and the scalars this call set back; an unrelated later edit stays", async (t) => {
  const a = await startFakeWitness({ name: "ua2", seed: 103 });
  t.after(() => a.close());
  const h = await history(t);
  await h.owner.addWitness({ url: a.url, verifierKey: a.verifierKey, name: "first" }, { mode: "sync" });
  const prior = policyOf(h);
  const gate = refuseBinding(t, h, () => updateWitnessState(h.statePath, undefined, (doc) => ({ ...doc, policy: { ...doc.policy, cacheMs: 4321 } })));
  let failure;
  try { await h.owner.addWitness({ url: a.url, verifierKey: a.verifierKey, name: "second" }, { maxUnwitnessedEvents: 700 }); } catch (e) { failure = e; }
  gate.restore();
  assert.equal(gate.armed(), true, "guard: the binding was refused");
  assert.ok(failure !== undefined && failure.mayHaveCommitted !== true, String(failure?.message));
  const after = policyOf(h);
  assert.equal(after.cacheMs, 4321, "the unrelated later edit stays");
  assert.equal(after.witnesses.find((w) => w.verifierKey === a.verifierKey)?.name, "first", "the prior entry is back: " + JSON.stringify(after));
  assert.equal(after.maxUnwitnessedEvents, prior.maxUnwitnessedEvents, "the scalar this call set is back");
});

test("U3 the alarms an authorized edit may clear are those seen when it was staged: an alarm raised during authorization stays", async (t) => {
  const a = await startFakeWitness({ name: "ua3", seed: 104 }), b = await startFakeWitness({ name: "ub3", seed: 105 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
  const O1 = keyPairFromPrivateKey("ed25519", "owner:1", seed(0x7201)), O2 = keyPairFromPrivateKey("ed25519", "owner:2", seed(0x7202));
  const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "wundo-"))));
  const historyFile = join(directory, "history.jsonl"), statePath = witnessStatePathFor(historyFile);
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1), coOwnerKeys: [pub(O2)],
    witness: { witnesses: [{ url: a.url, verifierKey: a.verifierKey }], mode: "sync" } });
  t.after(() => owner.close());
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  let failure;
  try {
    await owner.addWitness({ url: b.url, verifierKey: b.verifierKey }, {}, { authorize: async (prepared) => {
      // Meanwhile another process finds B showing a split view and records the alarm (B had none when this add was staged).
      updateWitnessState(statePath, undefined, (doc) => ({ ...doc, witnesses: { ...doc.witnesses, "irontrellis-witness/ub3": { url: b.url, verifierKey: b.verifierKey, registered: false, splitView: { detectedAt: 2_000, message: "an alarm raised during authorization" } } } }));
      return [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];
    } });
  } catch (e) { failure = e; }
  const entry = Object.values(readWitnessState(statePath).witnesses).find((e) => e.verifierKey === b.verifierKey);
  assert.equal(entry?.splitView?.message, "an alarm raised during authorization", "the later alarm stays: " + JSON.stringify(entry ?? null) + " " + String(failure?.message ?? ""));
});

test("U4 a declined undo's reason and observed outcome reach the primary error's detail (what renderers read), not only a hidden property", async (t) => {
  // Astra 20261213T041451Z section C: attachCleanupFailure kept only code and message, in a non-enumerable property.
  const a = await startFakeWitness({ name: "u4a", seed: 103 }), b = await startFakeWitness({ name: "u4b", seed: 104 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await history(t);
  await h.owner.addWitness({ url: a.url, verifierKey: a.verifierKey }, { mode: "sync" });
  const gate = refuseBinding(t, h, () => updateWitnessState(h.statePath, undefined, (doc) => ({ ...doc, policy: { ...doc.policy, quorum: 2 } })));
  let failure;
  try { await h.owner.addWitness({ url: b.url, verifierKey: b.verifierKey }); } catch (e) { failure = e; }
  gate.restore();
  assert.equal(gate.armed(), true, "guard: the other writer raised the quorum while the binding waited");
  const cleanup = failure?.detail?.cleanup;
  assert.equal(cleanup?.code, "WITNESS_STATE_CONFLICT", "the cleanup is in the detail: " + JSON.stringify(failure?.detail));
  assert.equal(cleanup.reason, "UNDO_DECLINED");
  assert.equal(typeof cleanup.sideFile?.publication, "string", "its observed side-file outcome: " + JSON.stringify(cleanup));
  assert.ok(JSON.stringify(failure.detail).includes("UNDO_DECLINED"), "serialized with the detail");
});
