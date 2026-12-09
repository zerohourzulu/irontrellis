// ROTATED-RESUME-01 (9 Nov 2026; the Coordinator's ruling (A)). After a change of owner keys, a reader holding the new key
// rejected every seeding root (addendum A-19.3 accepts only a root that key signed; every earlier root was the old key's),
// so every signer-held open replayed the whole file and rewrote the snapshot. A key change now writes one STATE_CHECKPOINT
// signed by the new key set; A-19.3 and the resume logic are unchanged.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, createLocalDomain, openLocalOwner, verifyHistory } = await import("../src/owner.ts");
const { KEY_CHANGE_TEST_SEAMS } = await import("#test-seams");
const { openHistoryStore } = await import("../src/store.ts"); const { storeCounters } = await import("#test-seams");
const { loadOwnerKeyFile, ownerKeyPathFor, signerFromKeyPair } = await import("../src/signer.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { authorizeControlEvent } = await import("../src/index.ts");
const { ownerKeyDigest } = await import("../src/owner-keys.ts");
const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
const { IronTrellisError } = await import("../src/input.ts");
const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const S = (p) => signerFromKeyPair(p);
const O1 = pair("owner:1", 0xa001), O2 = pair("owner:2", 0xa002), N1 = pair("next:1", 0xa101), N2 = pair("next:2", 0xa102), X1 = pair("x:1", 0xa201);
const byO2 = async (prepared) => [await authorizeControlEvent(S(O2), prepared)];
const checkpointsAfter = (handle, position) => handle.exportHistory().slice(position + 1).filter((e) => e.type === "STATE_CHECKPOINT").length;

async function history(t, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-rotated-resume-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const config = { historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness: false, ...extra };
  const owner = await createLocalOwner(config);
  for (let i = 0; i < 5; i += 1) await owner.createAgent({ id: `agent:${i}` });
  return { historyFile, config, owner };
}
/** A signer-held open (as the hook, the CLI and the daemon open): how it loaded, whether it rebuilt the snapshot, the .state inode. */
const signerOpen = (historyFile, signer = loadOwnerKeyFile(ownerKeyPathFor(historyFile))) => {
  const rebuilds = storeCounters.snapshotRebuilds;
  const store = openHistoryStore(historyFile, { trust: "CHECKPOINT_RESUME", witness: false, signer });
  try {
    return { loadedBy: store.loadedBy(), rebuilt: storeCounters.snapshotRebuilds - rebuilds, head: store.state().head.position, stateIno: statSync(`${historyFile}.state`, { bigint: true }).ino };
  } finally { store.close(); }
};
const settle = (historyFile, signer) => { signerOpen(historyFile, signer); return [signerOpen(historyFile, signer), signerOpen(historyFile, signer)]; };

test("ROTATED-RESUME-01: after rotateOwnerKey a signer-held open resumes; no snapshot rebuild and the same .state inode on every later open", async (t) => {
  const h = await history(t);
  const rotated = await h.owner.rotateOwnerKey({ reason: "test" });
  h.owner.close();
  assert.equal(typeof rotated.checkpointEventId, "string", `the key change wrote its checkpoint: ${JSON.stringify(rotated.checkpoint)}`);
  const [a, b] = settle(h.historyFile);
  // The behavior first: no full replay and no rewrite on every open.
  assert.deepEqual([a.loadedBy, a.rebuilt, b.loadedBy, b.rebuilt], ["CHECKPOINT_RESUME", 0, "CHECKPOINT_RESUME", 0]);
  assert.equal(b.stateIno, a.stateIno, "the snapshot was not rewritten");
  assert.equal(verifyHistory(h.historyFile).ok, true, "the history verifies");
});

test("ROTATED-RESUME-01: two rotations, then a signer-held open resumes", async (t) => {
  const h = await history(t);
  const first = await h.owner.rotateOwnerKey({ reason: "first" });
  await h.owner.createAgent({ id: "agent:between" });
  const second = await h.owner.rotateOwnerKey({ reason: "second" });
  h.owner.close();
  assert.equal(typeof first.checkpointEventId, "string");
  assert.equal(typeof second.checkpointEventId, "string");
  const [a, b] = settle(h.historyFile);
  assert.deepEqual([a.loadedBy, a.rebuilt, b.rebuilt, b.stateIno === a.stateIno], ["CHECKPOINT_RESUME", 0, 0, true]);
});

test("ROTATED-RESUME-01: a snapshot tampered after the rotation is still refused (a full replay, never the tampered state)", async (t) => {
  const h = await history(t);
  await h.owner.rotateOwnerKey({ reason: "test" });
  h.owner.close();
  settle(h.historyFile);
  const good = signerOpen(h.historyFile);
  const bytes = readFileSync(`${h.historyFile}.state`);
  const at = bytes.length >> 1;
  bytes[at] ^= 0x01; // one flipped bit in the middle of the snapshot
  writeFileSync(`${h.historyFile}.state`, bytes);
  const after = signerOpen(h.historyFile);
  assert.equal(after.loadedBy, "FULL_REPLAY", "the tampered snapshot did not seed the state");
  assert.equal(after.head, good.head);
  assert.equal(verifyHistory(h.historyFile).ok, true);
});

test("ROTATED-RESUME-01: the key change's checkpoint fails benignly (another writer holds the lock): the next opens are correct, only slow; irontrellis checkpoint create (owner.checkpoint) is the remedy", async (t) => {
  const h = await history(t);
  // CHECKPOINT-OUTCOME-01: a benign failure (HISTORY_CONFLICT is how the owner API reports STORE_BUSY) is CHECKPOINT_SUPPRESSED.
  KEY_CHANGE_TEST_SEAMS.beforeCheckpoint = () => { throw new IronTrellisError("HISTORY_CONFLICT", false, "another writer holds the writer lock (synthetic)"); };
  t.after(() => { delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint; });
  const rotated = await h.owner.rotateOwnerKey({ reason: "test" });
  delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint;
  h.owner.close();
  assert.equal(rotated.checkpointEventId, undefined);
  assert.deepEqual([rotated.checkpoint?.code, rotated.checkpoint?.reason], ["CHECKPOINT_SUPPRESSED", "STORE_FAILED"], "reported, the rotation still succeeded");
  // Correct but slow until an eligible checkpoint; repeated opens do not rewrite an unusable cache.
  const [a, b] = settle(h.historyFile);
  assert.deepEqual([a.loadedBy, b.loadedBy, a.rebuilt, b.rebuilt], ["FULL_REPLAY", "FULL_REPLAY", 0, 0]);
  assert.equal(verifyHistory(h.historyFile).ok, true, "nothing invalid");
  // The remedy: one owner-signed checkpoint by the new key (what `irontrellis checkpoint create` calls).
  const owner = openLocalOwner(h.config);
  await owner.checkpoint();
  owner.close();
  const [c, d] = settle(h.historyFile);
  assert.deepEqual([c.loadedBy, c.rebuilt, d.loadedBy, d.rebuilt, d.stateIno === c.stateIno], ["CHECKPOINT_RESUME", 0, "CHECKPOINT_RESUME", 0, true]);
});

test("ROTATED-RESUME-01: a rotation recorded by a process that died before settling its key files: the open that settles them writes no checkpoint, the detector names it, and irontrellis checkpoint create clears it", async (t) => {
  const h = await history(t);
  const prepared = await h.owner.prepareOwnerKeyRotation();
  const A = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile));
  h.owner.close();
  const store = openHistoryStore(h.historyFile, { signer: A });
  store.append(structuredClone(JSON.parse(JSON.stringify(prepared.event))));
  store.close();
  const settled = openLocalOwner(h.config); // moves the staged key files into place (crash window 3)
  const missing = settled.ownerKeyStatus().rotationCheckpointMissing;
  assert.equal(missing?.code, "ROTATION_CHECKPOINT_MISSING");
  assert.equal(missing?.keyChangeAt, prepared.head.position);
  assert.match(missing.message, /irontrellis checkpoint create/);
  assert.equal(checkpointsAfter(settled, prepared.head.position), 0, "settling writes nothing");
  settled.close();
  const [a] = settle(h.historyFile);
  assert.deepEqual([a.loadedBy, a.rebuilt], ["FULL_REPLAY", 0], "correct, only slow; no useless rewrite");
  const owner = openLocalOwner(h.config);
  await owner.checkpoint();
  assert.equal(owner.ownerKeyStatus().rotationCheckpointMissing, undefined, "cleared by the checkpoint");
  owner.close();
  const [c, d] = settle(h.historyFile);
  assert.deepEqual([c.loadedBy, c.rebuilt, d.rebuilt, d.stateIno === c.stateIno], ["CHECKPOINT_RESUME", 0, 0, true]);
});

test("ROTATED-RESUME-01: no detector before any key change, and none after a rotation that wrote its checkpoint", async (t) => {
  const h = await history(t);
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing, undefined, "the genesis keys are in force");
  await h.owner.rotateOwnerKey({ reason: "test" });
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing, undefined);
  h.owner.close();
});

/** owner:1 (this handle) and owner:2 (co-signer), committed next keys next:1/next:2 and `policy`. */
async function policyHistory(t, policy, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-rotated-resume-policy-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false, ...extra };
  const handle = await createLocalOwner({ ...config, signer: S(O1), nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(O1), pub(O2)], nextKeyDigests: [ownerKeyDigest(pub(N1)), ownerKeyDigest(pub(N2))], ownerPolicy: policy } });
  await handle.submitControlEvent(prepared, [await authorizeControlEvent(S(O1), prepared)]);
  handle.close();
  return { config, historyFile: config.historyFile };
}

test("ROTATED-RESUME-01, M-of-N: a key change under a policy that needs two signatures for a checkpoint never writes one short (CHECKPOINT_SUPPRESSED NO_SIGNER); the detector stays until a co-signed checkpoint", async (t) => {
  const h = await policyHistory(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" });
  const handle = openLocalOwner({ ...h.config, signer: S(O1) });
  // A mixed key change: owner:1 stays, owner:2 is replaced by the revealed next:1 (M = 1 for the rotation itself).
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] });
  assert.equal(result.checkpointEventId, undefined);
  assert.deepEqual([result.checkpoint?.code, result.checkpoint?.reason], ["CHECKPOINT_SUPPRESSED", "NO_SIGNER"]);
  const at = result.head.position;
  assert.equal(checkpointsAfter(handle, at), 0, "never written short");
  assert.equal(handle.ownerKeyStatus().rotationCheckpointMissing?.keyChangeAt, at);
  await assert.rejects(handle.checkpoint(), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail?.required === 2);
  handle.close();
  // The remedy under the policy: a checkpoint co-signed by the second key in force (the CLI's --cosign-dir).
  const cosigned = openLocalOwner({ ...h.config, signer: S(O1), authorize: async (prepared) => [await authorizeControlEvent(S(N1), prepared)] });
  await cosigned.checkpoint();
  assert.equal(cosigned.ownerKeyStatus().rotationCheckpointMissing, undefined);
  cosigned.close();
  const [a, b] = settle(h.historyFile, S(O1));
  assert.deepEqual([a.loadedBy, a.rebuilt, b.rebuilt], ["CHECKPOINT_RESUME", 0, 0]);
});

test("ROTATED-RESUME-01, M-of-N: the key change's checkpoint never calls the authorizer (an automatic checkpoint, 1.1(b)): held back NO_SIGNER; an explicit co-signed checkpoint then lets the next open resume", async (t) => {
  const h = await policyHistory(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" });
  let asked = 0;
  const authorize = async (prepared) => { asked += 1; return [await authorizeControlEvent(S(N1), prepared)]; };
  const handle = openLocalOwner({ ...h.config, signer: S(O1), authorize });
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] });
  assert.deepEqual([result.checkpointEventId, result.checkpoint?.reason, asked], [undefined, "NO_SIGNER", 0], "the authorizer was not asked for it");
  assert.equal(checkpointsAfter(handle, result.head.position), 0, "never written short");
  await handle.checkpoint(); // explicit: co-signed through the authorizer
  assert.equal(asked, 1);
  const last = handle.exportHistory().at(-1);
  assert.deepEqual([last.type, last.data.additionalControlAuthorizations?.length], ["STATE_CHECKPOINT", 1]);
  assert.equal(handle.ownerKeyStatus().rotationCheckpointMissing, undefined);
  handle.close();
  const [a, b] = settle(h.historyFile, S(O1));
  assert.deepEqual([a.loadedBy, a.rebuilt, b.rebuilt], ["CHECKPOINT_RESUME", 0, 0]);
});

test("ROTATED-RESUME-01: a pure recovery writes its checkpoint signed by the revealed key, and an open holding that key resumes", async (t) => {
  const h = await policyHistory(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  const handle = openLocalOwner(h.config); // no current key: a pure recovery
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  assert.equal(typeof result.checkpointEventId, "string", JSON.stringify(result.checkpoint));
  assert.equal(handle.exportHistory().at(-1).data.controlAuthorization.keyId, "next:1");
  handle.close();
  const [a, b] = settle(h.historyFile, S(N1));
  assert.deepEqual([a.loadedBy, a.rebuilt, b.rebuilt, b.stateIno === a.stateIno], ["CHECKPOINT_RESUME", 0, 0, true]);
});

test("ROTATED-RESUME-01: a checkpoint held back for a witness check (WITNESS_CHECK_PENDING) never fails the rotation; after checkWitnesses, irontrellis checkpoint create clears the detector", { timeout: 120000 }, async (t) => {
  const w = await startFakeWitness({ name: "rotated-resume", seed: 611 });
  t.after(() => w.close());
  const h = await history(t, { witness: undefined });
  await h.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: 0 });
  // A mapping test: the witness gate's own error (witness-session.ts, e.g. the signed binding changed during the check) raised
  // between the rotation and its checkpoint. This handle's checkpoint write does not reach that gate on its own after a
  // successful rotation, so the seam raises it; what is pinned is that the rotation stands and the reason is reported.
  KEY_CHANGE_TEST_SEAMS.beforeCheckpoint = () => { throw new IronTrellisError("WITNESS_UNAVAILABLE", false, "the signed witness binding changed during the witness check", { reason: "NOT_CHECKED" }); };
  t.after(() => { delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint; });
  const rotated = await h.owner.rotateOwnerKey({ reason: "test" });
  delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint;
  assert.ok(rotated.head.position > 0, "the rotation was recorded");
  assert.equal(rotated.checkpointEventId, undefined);
  assert.deepEqual([rotated.checkpoint?.code, rotated.checkpoint?.reason], ["CHECKPOINT_SUPPRESSED", "WITNESS_CHECK_PENDING"], JSON.stringify(rotated));
  assert.match(rotated.checkpoint.message, /checkWitnesses\(\), then irontrellis checkpoint create/);
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing?.keyChangeAt, rotated.head.position);
  await h.owner.checkWitnesses({ force: true });
  await h.owner.checkpoint();
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing, undefined);
  h.owner.close();
});

// ---------------------------------------------------------------- Astra-Sec's STOP-SHIP on rotated-resume-02: roots are per key
// An open holding key K resumes only from a root K signed (A-19.3; the architect's reading: as the primary or as a verified
// additional authorization). The detector uses the same predicates as resume and names each key without a root.

test("mixed recovery preserves the retained reader's cache until a checkpoint covers both readers", async (t) => {
  const h = await policyHistory(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  const handle = openLocalOwner({ ...h.config, signer: S(O1) });
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] });
  const checkpoint = handle.exportHistory().at(-1);
  assert.deepEqual([checkpoint.type, checkpoint.data.controlAuthorization.keyId, checkpoint.id], ["STATE_CHECKPOINT", "owner:1", result.checkpointEventId]);
  // The behavior first: an open holding next:1 replays in full; one holding owner:1 resumes.
  const [n1] = settle(h.historyFile, S(N1)), [o1] = settle(h.historyFile, S(O1));
  assert.deepEqual([n1.loadedBy, o1.loadedBy], ["FULL_REPLAY", "CHECKPOINT_RESUME"]);
  const missing = handle.ownerKeyStatus().rotationCheckpointMissing;
  assert.deepEqual(missing?.keys, ["next:1"], JSON.stringify(missing));
  assert.match(missing.message, /owner key next:1 has no resume root/);
  handle.close();
  // A next:1-only checkpoint exists in history, but cannot displace owner:1's usable shared cache.
  const n1Handle = openLocalOwner({ ...h.config, signer: S(N1) });
  await n1Handle.checkpoint();
  assert.equal(n1Handle.ownerKeyStatus().rotationCheckpointMissing, undefined, "cleared once next:1 has a root");
  const { snapshotReaderCoverage } = await import("../src/cache-coverage.ts");
  const observedCoverage = snapshotReaderCoverage(h.historyFile);
  assert.deepEqual(observedCoverage.readers.map(({keyId,result})=>[keyId,result]), [["owner:1","CHECKPOINT_RESUME"],["next:1","FULL_REPLAY"]], "per-key root existence is not shared-cache coverage");
  const [n1Cold] = settle(h.historyFile, S(N1)), [o1Preserved] = settle(h.historyFile, S(O1));
  assert.deepEqual([n1Cold.loadedBy, o1Preserved.loadedBy], ["FULL_REPLAY", "CHECKPOINT_RESUME"]);
  // The policy must require both signatures before the writer accepts both on one checkpoint.
  await n1Handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" } });
  n1Handle.close();
  const both = openLocalOwner({ ...h.config, signer: S(N1), authorize: async (prepared) => [await authorizeControlEvent(S(O1), prepared)] });
  await both.checkpoint(); both.close();
  const [n1After] = settle(h.historyFile, S(N1));
  const [o1After] = settle(h.historyFile, S(O1));
  assert.deepEqual([n1After.loadedBy, n1After.rebuilt, o1After.loadedBy], ["CHECKPOINT_RESUME", 0, "CHECKPOINT_RESUME"]);
});

test("threshold 2 for a checkpoint with a single-key pin by the new key: the pin is no root (A-111.1), so the detector still names the key; the warning is not cleared by the pin", async (t) => {
  const h = await policyHistory(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" });
  const handle = openLocalOwner({ ...h.config, signer: S(O1) });
  await handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] });
  handle.close();
  // next:1 now writes (and pins, attesting its heads alone): a single-key attestation under a two-signature checkpoint rule.
  const n1Handle = openLocalOwner({ ...h.config, signer: S(N1) });
  await n1Handle.createAgent({ id: "after" });
  await n1Handle.flush();
  const pin = JSON.parse(readFileSync(`${h.historyFile}.head`, "utf8"));
  assert.equal(pin.attestation?.keyId, "next:1", "the pin is attested by next:1 alone");
  const [n1] = settle(h.historyFile, S(N1));
  assert.equal(n1.loadedBy, "FULL_REPLAY", "the behavior: not a root");
  assert.deepEqual(n1Handle.ownerKeyStatus().rotationCheckpointMissing?.keys, ["next:1"]);
  n1Handle.close();
});

test("A-19.3, the architect's reading: a checkpoint with owner:1 primary and next:1 as a verified ADDITIONAL authorization is a root for next:1 (it resumes); a planted additional signature that does not verify is not", async (t) => {
  const h = await policyHistory(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" });
  const handle = openLocalOwner({ ...h.config, signer: S(O1), authorize: async (prepared) => [await authorizeControlEvent(S(N1), prepared)] });
  await handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] });
  await handle.checkpoint(); // explicit: owner:1 primary, next:1 co-signs
  const checkpoint = handle.exportHistory().at(-1);
  assert.deepEqual([checkpoint.data.controlAuthorization.keyId, checkpoint.data.additionalControlAuthorizations?.map((a) => a.keyId)], ["owner:1", ["next:1"]]);
  assert.equal(handle.ownerKeyStatus().rotationCheckpointMissing, undefined, "both keys have a root");
  handle.close();
  const [n1, n1b] = settle(h.historyFile, S(N1));
  assert.deepEqual([n1.loadedBy, n1.rebuilt, n1b.rebuilt], ["CHECKPOINT_RESUME", 0, 0], "next:1 resumes from the checkpoint it co-signed");
  // The predicate itself: a wrong additional signature is never a root.
  const { checkpointSignedFor } = await import("../src/owner-keys.ts");
  const state = openHistoryStore(h.historyFile, { inspect: true, witness: false }).state();
  const at = state.events.length - 1;
  const context = { domain: state.genesis.domain, previousHead: { hash: state.eventHistoryHashes[at - 1], position: at - 1 }, keys: state.ownerKeyEpochs.at(-1).keys, algorithm: state.hashAlgorithm };
  const n1Key = { keyId: N1.keyId, scheme: N1.scheme, credential: N1.credential };
  assert.equal(checkpointSignedFor(state.events[at], context, n1Key), true);
  const forged = structuredClone(state.events[at]);
  forged.data.additionalControlAuthorizations[0].signature = forged.data.controlAuthorization.signature; // owner:1's signature under next:1's name
  assert.equal(checkpointSignedFor(forged, context, n1Key), false);
});

test("ROTATED-RESUME-01 / CHECKPOINT-OUTCOME-01: an unknown failure of the key change's checkpoint is COMMITTED_WITH_FINDING naming the committed rotation, never a failed rotation", async (t) => {
  const h = await history(t);
  KEY_CHANGE_TEST_SEAMS.beforeCheckpoint = () => { throw Object.assign(new Error("synthetic unknown failure before the checkpoint"), { code: "SYNTHETIC" }); };
  t.after(() => { delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint; });
  const before = h.owner.exportHistory().length;
  let caught;
  try { await h.owner.rotateOwnerKey({ reason: "test" }); } catch (error) { caught = error; }
  delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint;
  const events = h.owner.exportHistory();
  // The behavior first: the rotation IS recorded (and nothing after it).
  assert.deepEqual(events.slice(before).map((e) => e.type), ["OWNER_KEYS_ROTATED"]);
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  assert.deepEqual([caught.mayHaveCommitted, caught.detail.committed, caught.detail.eventId, caught.detail.position, caught.detail.finding.code],
    [true, true, events.at(-1).id, before, "Error"]);
  assert.equal(caught.cause?.message, "synthetic unknown failure before the checkpoint");
  assert.match(caught.message, /was committed at position \d+ \(do not retry it/);
  assert.equal(h.owner.ownerKeyStatus().rotationCheckpointMissing?.keyChangeAt, before, "the notice names the remedy");
  h.owner.close();
});

// Astra-Sec, vm-final-01 review (adjacent detector smell): the pin branch must judge every fact of the attestation (signature,
// prefix, and for format 2 the state root and projection head), as resume does, not the signature alone: a validly signed pin
// for a head that is not a prefix of this history must not clear the advisory.
test("detector: a pin validly signed by the new key for a head that is NOT a prefix does not clear ROTATION_CHECKPOINT_MISSING; the real pin does", async (t) => {
  const { rotationCheckpointMissing } = await import("../src/owner.ts");
  const { attestHead } = await import("../src/signer.ts");
  const { rootAt, projectionHeadAt } = await import("../src/state-records.ts");
  const h = await history(t);
  KEY_CHANGE_TEST_SEAMS.beforeCheckpoint = () => { throw new IronTrellisError("HISTORY_CONFLICT", false, "another writer holds the writer lock (synthetic)"); };
  t.after(() => { delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint; });
  const rotated = await h.owner.rotateOwnerKey({ reason: "test" });
  delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint;
  assert.equal(rotated.checkpointEventId, undefined, "no key-change checkpoint: the new key has no checkpoint root");
  await h.owner.createAgent({ id: "agent:after" });
  await h.owner.flush();
  h.owner.close();
  const store = openHistoryStore(h.historyFile, { witness: false });
  t.after(() => store.close());
  const state = store.state(), pin = store.pinnedHead();
  assert.equal(pin?.attestation?.keyId, rotated.keyId, "the pin is attested by the new key");
  assert.equal(rotationCheckpointMissing(state, undefined)?.code, "ROTATION_CHECKPOINT_MISSING", "without a pin: missing");
  assert.equal(rotationCheckpointMissing(state, pin), undefined, "the real pin (a prefix) is the new key's root");
  // The same head position and time, the state's own root and projection, a hash that is not this history's: signed by the new key.
  const K = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile));
  const at = pin.attestation.head.position;
  const forged = await attestHead(K, state.genesis.domain, { hash: `0x${"e".repeat(64)}`, position: at, canonicalTime: pin.attestation.head.canonicalTime }, state.hashAlgorithm,
    { stateRoot: rootAt(state, at), projectionHead: projectionHeadAt(state, at) });
  const missing = rotationCheckpointMissing(state, { ...pin, attestation: forged });
  assert.equal(missing?.code, "ROTATION_CHECKPOINT_MISSING", "a non-prefix pin is no root, however well signed");
  assert.deepEqual(missing.keys, [rotated.keyId]);
});
