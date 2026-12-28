// ROADMAP-RC3 1.1(c), known issue 24: the recovery writer. Committed next keys (recovery: "COMMITTED_NEXT_KEYS") sign
// an OWNER_KEYS_ROTATED for the owner keys in force; a revealed key's one signature is both its control authorization and
// its proof of possession. Scope (the Coordinator's answers to RECOVERY-SCOPING-01, Astra's scope review 01): a mixed
// quorum with or without witnesses, a pure recovery without witnesses; a pure recovery under witnesses is refused before
// anything is signed or sent. This file: no witnesses (the witness cases are in recovery-witness.test.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalOwner, openLocalOwner, createLocalDomain, authorizeControlEvent, verifyRotationEvent } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { ownerKeyDigest } = await import("../src/owner-keys.ts");
const { openHistoryStore } = await import("../src/store.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x9001), O2 = pair("owner:2", 0x9002);
const N1 = pair("next:1", 0x9101), N2 = pair("next:2", 0x9102), N3 = pair("next:3", 0x9103);
const X1 = pair("x:1", 0x9201), X2 = pair("x:2", 0x9202);
const S = (p) => signerFromKeyPair(p);
const code = (c, reason) => (e) => { if (e.code !== c || (reason !== undefined && e.detail?.reason !== reason)) throw e; return true; };

/**
 * Owner keys owner:1 and owner:2 (O1 signs here), then one co-signed (or single) rotation that keeps both keys, commits
 * to `commit` and sets `policy` (recovery on). Returns the config to reopen handles with.
 */
async function recoverable(t, { policy = { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" }, commit = [N1, N2] } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-recovery-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const handle = await createLocalOwner({ ...config, signer: S(O1), nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(O1), pub(O2)], nextKeyDigests: commit.map((p) => ownerKeyDigest(pub(p))), ownerPolicy: policy } });
  await handle.submitControlEvent(prepared, [await authorizeControlEvent(S(O1), prepared)]);
  handle.close?.();
  return { config, dir };
}
const open = (config, signer, extra = {}) => openLocalOwner({ ...config, ...(signer === undefined ? {} : { signer }), ...extra });
const head = (config) => openHistoryStore(config.historyFile, { inspect: true, witness: false }).state().head;
const reloaded = (config) => openHistoryStore(config.historyFile, { inspect: true, witness: false }).state();

test("pure recovery (M = 1, no current key): the revealed key alone recovers; the unused commitment is dropped and reported; replay and verifyRotationEvent say recovery", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const handle = open(config); // no owner key at all: a pure recovery
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(result.recovery.revealed, ["next:1"]);
  assert.deepEqual(result.recovery.kept, []);
  assert.deepEqual(result.recovery.droppedCommitments, [ownerKeyDigest(pub(N2))], "next:2 was committed, not revealed, not listed again: dropped");
  assert.deepEqual(result.ownerKeys.map((k) => k.keyId), ["next:1"]);
  assert.deepEqual(result.nextKeyDigests, [ownerKeyDigest(pub(X1))]);
  assert.deepEqual([...result.retired].sort(), ["owner:1", "owner:2"]);
  const state = reloaded(config);
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.deepEqual([state.events.at(-1).type, state.events.at(-1).id, state.events.at(-1).data.controlAuthorization.keyId], ["STATE_CHECKPOINT", result.checkpointEventId, "next:1"]);
  const event = state.events.at(-2);
  assert.equal(event.type, "OWNER_KEYS_ROTATED");
  assert.equal(event.data.controlAuthorization.keyId, "next:1");
  assert.deepEqual(event.data.nextKeyAuthorizations.map((p) => p.keyId), ["next:1"]);
  assert.equal(event.data.nextKeyAuthorizations[0].signature, event.data.controlAuthorization.signature, "one signature, used for both roles");
  const before = { ...state, events: state.events.slice(0, -2) };
  const position = state.events.length - 2; // the recovery; its checkpoint follows (ROTATED-RESUME-01)
  const verified = verifyRotationEvent(event, { epochs: state.ownerKeyEpochs.slice(0, -1), domain: state.genesis.domain, previousHead: { hash: state.eventHistoryHashes[position - 1], position: position - 1 }, algorithm: state.hashAlgorithm, format: state.format });
  assert.equal(verified.ok, true, verified.reason);
  assert.equal(verified.recovery, true);
  void before;
  // The handle signs on with the revealed key.
  await handle.createAgent({ id: "after-recovery" });
  assert.equal(handle.verify().ok, true);
  const status = open(config, S(N1)).ownerKeyStatus();
  assert.deepEqual(status.ownerKeys.map((k) => k.keyId), ["next:1"]);
  assert.equal(status.lastRecovery?.position, position);
  assert.deepEqual(status.lastRecovery?.revealed, ["next:1"]);
  assert.deepEqual(status.lastRecovery?.droppedCommitments, [ownerKeyDigest(pub(N2))]);
});

test("mixed quorum (M = 2): the surviving current key and a revealed key; only the revealed and explicitly kept keys are in the new set", async (t) => {
  const { config } = await recoverable(t);
  const handle = open(config, S(O1));
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential, X2.credential] });
  assert.deepEqual(result.ownerKeys.map((k) => k.keyId), ["owner:1", "next:1"]);
  assert.deepEqual(result.retired, ["owner:2"], "the stolen key leaves: nothing carries over unless kept");
  assert.equal(result.nextKeyDigests.length, 2);
  const event = reloaded(config).events.at(-1);
  // Revealed first (the ruling on Astra's M = 1 block); the current key fills the quorum.
  assert.equal(event.data.controlAuthorization.keyId, "next:1");
  assert.deepEqual(event.data.additionalControlAuthorizations.map((e) => e.keyId), ["owner:1"]);
  assert.equal(open(config, S(O1)).ownerKeyStatus().lastRecovery.eventId, event.id, "classified as a recovery after a reload");
  assert.deepEqual(reloaded(config).ownerKeyEpochs.at(-1).policy, { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" }, "the policy in force is restated by default");
  assert.equal(open(config, S(O1)).verify().ok, true);
});

test("pure recovery (M = 2): a second committed key signs on another machine; its one signature becomes its control entry AND its proof of possession", async (t) => {
  const { config } = await recoverable(t);
  const handle = open(config);
  const prepared = await handle.prepareOwnerRecovery({ revealed: [S(N1)], revealedElsewhere: [pub(N2)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(prepared.pendingProofs, ["next:2"]);
  assert.deepEqual(prepared.signed, ["next:1"]);
  assert.equal(prepared.required, 2);
  assert.deepEqual(prepared.signers.map((s) => s.keyId).sort(), ["next:1", "next:2", "owner:1", "owner:2"], "adm(e): the keys in force and the revealed committed keys");
  // The other machine signs the challenge it was given (here over a JSON copy, as a file hand-off would).
  const copy = JSON.parse(JSON.stringify(prepared));
  const remote = await authorizeControlEvent(S(N2), copy);
  assert.equal(remote.keyId, "next:2");
  const result = await handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [remote] });
  assert.deepEqual(result.ownerKeys.map((k) => k.keyId), ["next:1", "next:2"]);
  const event = reloaded(config).events.at(-1);
  assert.deepEqual(event.data.nextKeyAuthorizations.map((p) => [p.keyId, p.signature]), [["next:1", event.data.controlAuthorization.signature], ["next:2", remote.signature]]);
  assert.deepEqual(event.data.additionalControlAuthorizations, [remote]);
  assert.deepEqual(result.recovery.droppedCommitments, []);
  assert.equal(open(config, S(N1)).verify().ok, true);
});

test("recoverOwnerKeys with an authorizer: told which revealed keys must sign (mustSign), even when the count is already met", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  let seen;
  const handle = open(config, undefined, { authorize: async (prepared) => { seen = prepared; return [await authorizeControlEvent(S(N2), prepared)]; } });
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], revealedElsewhere: [pub(N2)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(seen.mustSign, ["next:2"]);
  assert.deepEqual(seen.signed, ["next:1"]);
  assert.equal(seen.required, 1, "one counting signature is enough, but next:2 must still prove possession");
  assert.deepEqual(result.ownerKeys.map((k) => k.keyId), ["next:1", "next:2"]);
  // Without an authorizer: refused, nothing written.
  const { config: c2 } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const at = head(c2);
  await assert.rejects(open(c2).recoverOwnerKeys({ revealed: [S(N1)], revealedElsewhere: [pub(N2)], nextPublicKeys: [X1.credential] }), code("CONTROL_AUTHORIZATION_INVALID", "NEEDS_COSIGNERS"));
  assert.deepEqual(head(c2), at);
});

test("commit refusals, each before anything is appended: a missing, duplicate, altered or ineligible signature; a short quorum; a stale head", async (t) => {
  const { config } = await recoverable(t);
  const handle = open(config);
  const fresh = () => handle.prepareOwnerRecovery({ revealed: [S(N1)], revealedElsewhere: [pub(N2)], nextPublicKeys: [X1.credential] });
  const at = head(config);
  let prepared = await fresh();
  await assert.rejects(handle.commitOwnerRecovery(prepared), code("CONTROL_AUTHORIZATION_INVALID", "PROOF_MISSING"), "next:2 never signed");
  prepared = await fresh();
  await assert.rejects(handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [await authorizeControlEvent(S(N1), prepared)] }), code("CONTROL_AUTHORIZATION_INVALID", "DUPLICATE_SIGNER"));
  prepared = await fresh();
  const good = await authorizeControlEvent(S(N2), prepared);
  const altered = { ...good, signature: `${good.signature.slice(0, -2)}${good.signature.endsWith("00") ? "01" : "00"}` };
  await assert.rejects(handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [altered] }), code("CONTROL_AUTHORIZATION_INVALID", "BAD_SIGNATURE"));
  prepared = await fresh();
  await assert.rejects(handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [await authorizeControlEvent(S(N3), prepared)] }), code("CONTROL_AUTHORIZATION_INVALID", "NOT_ELIGIBLE"), "an uncommitted key");
  // A signature by another prepared event's challenge (same key) does not verify here.
  const other = await fresh();
  prepared = await fresh();
  await assert.rejects(handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [await authorizeControlEvent(S(N2), other)] }), code("CONTROL_AUTHORIZATION_INVALID", "BAD_SIGNATURE"));
  // Short quorum: M = 2, only next:1 counts (next:2 not revealed in this one).
  const short = await handle.prepareOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  await assert.rejects(handle.commitOwnerRecovery(short), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2 && e.detail.present === 1);
  await assert.rejects(handle.commitOwnerRecovery(short), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID", "a refused commit leaves the prepared recovery usable (refused again for the same reason, not as unknown)");
  assert.deepEqual(head(config), at, "nothing was appended by any refusal");
  // Stale head: the honest O1 + O2 write meanwhile (the history moves), then the prepared recovery is refused.
  prepared = await fresh();
  const entry = await authorizeControlEvent(S(N2), prepared);
  const mover = open(config, S(O1));
  const control = await mover.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId: "reviewer", principalId: "operations", exclusive: true } });
  await mover.submitControlEvent(control, [await authorizeControlEvent(S(O1), control), await authorizeControlEvent(S(O2), control)]);
  const moved = head(config);
  await assert.rejects(handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [entry] }), code("HISTORY_CONFLICT"));
  assert.deepEqual(head(config), moved);
  // Committed once.
  prepared = await fresh();
  const once = await authorizeControlEvent(S(N2), prepared);
  await handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [once] });
  await assert.rejects(handle.commitOwnerRecovery(prepared, { additionalAuthorizations: [once] }), code("INVALID_INPUT"));
});

test("prepare refusals, before anything is signed: recovery not enabled, an uncommitted key, a key in force, nothing revealed, no new commitment, an unknown kept key, a next key that is not new, a policy invalid for the new set", async (t) => {
  let signed = 0;
  const counting = (p) => { const { signHashSync: _sync, ...s } = S(p); return { ...s, signHash: async (...args) => { signed += 1; return s.signHash(...args); } }; };
  const { config } = await recoverable(t);
  const handle = open(config);
  const reject = (input, c, reason) => assert.rejects(handle.prepareOwnerRecovery({ nextPublicKeys: [X1.credential], ...input }), code(c, reason));
  await reject({ revealed: [counting(N3)] }, "KEY_UNAVAILABLE", "KEY_NOT_COMMITTED");
  await reject({ revealed: [counting(O2)] }, "INVALID_INPUT", "ALREADY_IN_FORCE");
  await reject({}, "INVALID_INPUT", "NOTHING_REVEALED");
  await assert.rejects(handle.prepareOwnerRecovery({ revealed: [counting(N1)] }), code("INVALID_INPUT", "NO_NEW_COMMITMENT"));
  await reject({ revealed: [counting(N1)], keepOwnerKeys: ["owner:9"] }, "INVALID_INPUT", "NOT_IN_FORCE");
  await reject({ revealed: [counting(N1), counting(N1)] }, "INVALID_INPUT", "DUPLICATE_KEY");
  await assert.rejects(handle.prepareOwnerRecovery({ revealed: [counting(N1)], nextPublicKeys: [O2.credential] }), code("INVALID_INPUT", "NEXT_KEY_NOT_NEW"));
  await assert.rejects(handle.prepareOwnerRecovery({ revealed: [counting(N1)], nextPublicKeys: [X1.credential, X1.credential] }), code("INVALID_INPUT", "DUPLICATE_KEY"));
  // Threshold 3 over a one-key set.
  await assert.rejects(handle.prepareOwnerRecovery({ revealed: [counting(N1)], nextPublicKeys: [X1.credential], ownerPolicy: { threshold: 3, recovery: "COMMITTED_NEXT_KEYS" } }), code("INVALID_INPUT"));
  assert.equal(signed, 0, "no signer was asked to sign for a refused recovery");
  // Recovery not enabled.
  const { config: plain } = await recoverable(t, { policy: { threshold: 2 } });
  await assert.rejects(open(plain).prepareOwnerRecovery({ revealed: [counting(N1)], nextPublicKeys: [X1.credential] }), code("TRANSITION_REJECTED", "RECOVERY_NOT_ENABLED"));
  assert.equal(signed, 0);
  // Positive control: the counter counts a signature when the recovery is valid.
  await handle.prepareOwnerRecovery({ revealed: [counting(N1)], nextPublicKeys: [X1.credential], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  assert.equal(signed, 1);
});

test("re-committing an unused committed key only when listed: next:2 listed again stays committed (not dropped)", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const result = await open(config).recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [N2.credential, X1.credential] });
  assert.deepEqual(result.recovery.droppedCommitments, []);
  assert.deepEqual(result.nextKeyDigests, [ownerKeyDigest(pub(N2)), ownerKeyDigest(pub(X1))]);
});

test("the owner key file beside the history is archived when the recovery retires its key (a handle opened beside it signs with that key too, as the key in force)", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-recovery-file-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const handle = await createLocalOwner({ ...config, nextKey: false }); // writes <history>.owner-key.json (owner:1)
  const prepared = await handle.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: handle.ownerKeyStatus().ownerKeys, nextKeyDigests: [ownerKeyDigest(pub(N1))], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
  await handle.submitControlEvent(prepared, [await authorizeControlEvent((await import("../src/signer.ts")).loadOwnerKeyFile(join(dir, "history.jsonl.owner-key.json")), prepared)]);
  // openLocalOwner loads the key file: its key (in force) signs, and the revealed next key proves possession (M = 1: one control entry).
  const result = await openLocalOwner(config).recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(result.retired, ["owner:1"]);
  assert.ok(result.retiredKeyFile !== undefined && readdirSync(dir).some((n) => n.includes("retired")), readdirSync(dir).join(", "));
  assert.equal(readdirSync(dir).includes("history.jsonl.owner-key.json"), false, "the retired key file is moved aside");
});

// ---------------------------------------------------------------- the thief (RECOVERY-SCOPING-01 §1; Astra's scope review, condition 4)

test("thief with t < M (holds owner:1 under M = 2; a power-reducing type at M = 1): its grant makes a prepared recovery stale (HISTORY_CONFLICT); prepared again, it passes; the thief cannot rotate", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 2, byType: { CONTROL_EPOCH_ADVANCED: 1 }, recovery: "COMMITTED_NEXT_KEYS" } });
  const thief = open(config, S(O1));
  const owners = open(config);
  const first = await owners.prepareOwnerRecovery({ revealed: [S(N1), S(N2)], nextPublicKeys: [X1.credential] });
  await thief.advanceEpoch({ agent: "bea", from: 1, to: 2 }); // the thief meets M_eff = 1 for this type and moves the head
  await assert.rejects(owners.commitOwnerRecovery(first), code("HISTORY_CONFLICT"), "the thief moved the head: delay, not a forged or passed recovery");
  // The thief cannot drop recovery or replace the commitment: a rotation needs M = 2.
  await assert.rejects(thief.rotateOwnerPolicy({ ownerPolicy: { threshold: 1 } }), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID");
  const second = await owners.prepareOwnerRecovery({ revealed: [S(N1), S(N2)], nextPublicKeys: [X1.credential] });
  const result = await owners.commitOwnerRecovery(second);
  assert.deepEqual(result.ownerKeys.map((k) => k.keyId), ["next:1", "next:2"]);
  // owner:1 is out of force: the thief's next write is refused.
  const after = open(config, S(O1));
  await assert.rejects(after.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId: "late", principalId: "operations", exclusive: true } }).then(async (p) => after.submitControlEvent(p, [await authorizeControlEvent(S(O1), p)])), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID");
});

test("thief with t >= M (M = 1, holds owner:1): whichever lands first wins; the thief's policy rotation first refuses the recovery, the recovery first puts the thief out of force", async (t) => {
  // Thief first: drops recovery (a rotation it can sign alone under M = 1).
  {
    const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
    const owners = open(config);
    const prepared = await owners.prepareOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
    const thief = open(config, S(O1));
    await thief.rotateOwnerPolicy({ ownerPolicy: { threshold: 1 } });
    await assert.rejects(owners.commitOwnerRecovery(prepared), code("HISTORY_CONFLICT"), "prepared before: stale");
    await assert.rejects(owners.prepareOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] }), code("TRANSITION_REJECTED", "RECOVERY_NOT_ENABLED"), "prepared after: recovery is gone (a property of the policy, Appendix G H2)");
  }
  // Recovery first: the thief's key is out of force.
  {
    const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
    await open(config).recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
    const thief = open(config, S(O1));
    await assert.rejects(thief.rotateOwnerPolicy({ ownerPolicy: { threshold: 1 } }), (e) => e.code === "KEY_UNAVAILABLE" || e.code === "CONTROL_AUTHORIZATION_INVALID");
  }
});

test("a captured recovery cannot be replayed: appended again (same bytes) it is refused", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  await open(config).recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  const state = reloaded(config);
  const event = state.events.at(-1);
  const { withProspectiveEvent } = await import("../src/replay.ts");
  const again = withProspectiveEvent(state, event);
  assert.equal(again.ok, false, "the same event id, a different previous head: refused");
  void readFileSync;
});

test("the operator preview (Astra's condition 5): the plan before any signature equals what is recorded; declining signs and writes nothing", async (t) => {
  const { config } = await recoverable(t);
  const box = { n: 0 };
  const counting = (p) => { const { signHashSync: _sync, ...s } = S(p); return { ...s, signHash: async (...args) => { box.n += 1; return s.signHash(...args); } }; };
  const input = { revealed: [counting(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] };
  const preview = await open(config, S(O1)).previewOwnerRecovery(input);
  assert.deepEqual(preview.ownerKeys.map((k) => k.keyId), ["owner:1", "next:1"]);
  assert.deepEqual(preview.retired, ["owner:2"]);
  assert.deepEqual(preview.droppedCommitments, [ownerKeyDigest(pub(N2))]);
  assert.deepEqual(preview.signHere, ["next:1", "owner:1"]);
  assert.equal(box.n, 0, "a preview signs nothing");
  const at = head(config);
  await assert.rejects(open(config, S(O1)).recoverOwnerKeys({ ...input, confirm: async (plan) => { assert.deepEqual(plan.ownerKeys, preview.ownerKeys); throw new Error("declined"); } }), /declined/);
  assert.equal(box.n, 0, "declined before any signature");
  assert.deepEqual(head(config), at);
  let shown;
  const result = await open(config, S(O1)).recoverOwnerKeys({ ...input, confirm: async (plan) => { shown = plan; } });
  assert.deepEqual(result.ownerKeys, shown.ownerKeys);
  assert.deepEqual(result.nextKeyDigests, shown.nextKeyDigests);
  assert.deepEqual(result.recovery.droppedCommitments, shown.droppedCommitments);
  assert.deepEqual(reloaded(config).ownerKeyEpochs.at(-1).keys, shown.ownerKeys, "the persisted set is the one shown");
  assert.equal(box.n, 1, "positive control: the counter saw the one signature of next:1");
});

test("4ge: an exclusive method called on the same handle from inside a shared operation (the recovery's confirm) is refused, never left waiting", async (t) => {
  const { config } = await recoverable(t);
  const handle = open(config, S(O1));
  const at = head(config);
  let inner;
  // A referenced timer: on the old lock the race ends on it ("still waiting"), not on an empty event loop.
  let timer;
  const timeout = new Promise((done) => { timer = setTimeout(() => done("still waiting after 5 s"), 5000); });
  t.after(() => clearTimeout(timer));
  const outcome = await Promise.race([
    handle.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential], confirm: async () => {
      try { await handle.removeWitness("https://w.example.invalid"); } catch (error) { inner = error; throw error; }
    } }).then(() => "recovered", (e) => `${e.code}: ${e.message}`),
    timeout,
  ]);
  assert.equal(outcome, "INVALID_INPUT: removeWitness cannot run inside another operation on the same handle; call it on its own");
  assert.equal(inner?.code, "INVALID_INPUT");
  assert.deepEqual(head(config), at, "nothing written");
});

// ---------------------------------------------------------------- Astra's M = 1 block on 874a870 (THRESHOLD1-REPRO-01, e0708095); the Coordinator's ruling

test("M = 1 with the current key held: the revealed key alone signs (the current key does not), so replay classifies the event as a recovery; the report and lastRecovery come from that classification, after a reload too", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const box = { n: 0 };
  const own = (() => { const { signHashSync: _sync, ...s } = S(O1); return { ...s, signHash: async (...args) => { box.n += 1; return s.signHash(...args); } }; })();
  const handle = open(config, own);
  const preview = await handle.previewOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(preview.signHere, ["next:1"], "the held current key is not needed for the quorum");
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  const event = reloaded(config).events.find((e) => e.id === result.eventId); // the recovery's checkpoint follows it (ROTATED-RESUME-01)
  assert.equal(event.data.controlAuthorization.keyId, "next:1");
  assert.equal(Object.hasOwn(event.data, "additionalControlAuthorizations"), false, "owner:1 made no control authorization");
  // owner:1 signs only the head pin at the recovery's position: heads up to and including a rotation stay attested by the
  // key in force there (as for every rotation); the next heads are pinned by next:1.
  assert.ok(box.n <= 1, `owner:1 signed ${box.n} times`);
  const { isRecoveryRotation } = await import("../src/owner-keys.ts");
  assert.equal(isRecoveryRotation(reloaded(config).ownerKeyEpochs.at(-2), event), true, "replay's classification");
  assert.deepEqual(result.recovery.revealed, ["next:1"]);
  const status = open(config, S(N1)).ownerKeyStatus();
  assert.equal(status.lastRecovery.eventId, event.id);
  assert.deepEqual(status.lastRecovery.revealed, result.recovery.revealed, "display and audit agree");
});

test("the classification guard: an event that would not be a recovery (the first commit's order, a held current key first under M = 1) is refused before anything is signed", async (t) => {
  const { setRecoveryOrderForTests } = await import("#test-seams");
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const box = { n: 0 };
  const counting = (p) => { const { signHashSync: _sync, ...s } = S(p); return { ...s, signHash: async (...args) => { box.n += 1; return s.signHash(...args); } }; };
  const at = head(config);
  setRecoveryOrderForTests("current-first");
  try {
    await assert.rejects(open(config, counting(O1)).recoverOwnerKeys({ revealed: [counting(N1)], nextPublicKeys: [X1.credential] }), code("TRANSITION_REJECTED", "RECOVERY_NOT_CLASSIFIED"));
    await assert.rejects(open(config, counting(O1)).previewOwnerRecovery({ revealed: [counting(N1)], nextPublicKeys: [X1.credential] }), code("TRANSITION_REJECTED", "RECOVERY_NOT_CLASSIFIED"));
  } finally {
    setRecoveryOrderForTests("revealed-first");
  }
  assert.equal(box.n, 0, "nothing signed");
  assert.deepEqual(head(config), at, "nothing written");
  // M = 2 in the same order: both keys are control entries, the revealed one among them, so it IS a recovery and passes.
  const { config: c2 } = await recoverable(t);
  setRecoveryOrderForTests("current-first");
  try {
    const done = await open(c2, S(O1)).recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:1"], nextPublicKeys: [X1.credential] });
    assert.deepEqual(done.recovery.revealed, ["next:1"]);
  } finally {
    setRecoveryOrderForTests("revealed-first");
  }
});

test("openLocalOwner({ inspect: true }) is read only: a crashed rotation's pending key file stays, no cache is written, the preview works, every write is refused", async (t) => {
  const { createHash } = await import("node:crypto");
  const { createOwnerKeyFile, pendingOwnerKeyPathFor } = await import("../src/signer.ts");
  const { config, dir } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  createOwnerKeyFile(pendingOwnerKeyPathFor(config.historyFile), "owner:9");
  const { statSync } = await import("node:fs");
  const snapshot = () => Object.fromEntries(readdirSync(dir).map((n) => join(dir, n)).filter((f) => statSync(f).isFile()).map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
  const files = snapshot();
  const inspector = open(config, undefined, { inspect: true });
  const plan = await inspector.previewOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(plan.ownerKeys.map((k) => k.keyId), ["next:1"]);
  for (const call of [() => inspector.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential] }), () => inspector.prepareOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] }),
    () => inspector.createAgent({ id: "never" }), () => inspector.flush(), () => inspector.exportKeyEvents()]) {
    await assert.rejects(call(), code("INVALID_INPUT", "INSPECT_ONLY"));
  }
  assert.equal(inspector.ownerKeyStatus().ownerKeys.length, 2, "reads work");
  assert.deepEqual(snapshot(), files, "nothing changed beside the history");
  // A writing open settles the leftover, as before.
  open(config);
  assert.equal(existsSync(pendingOwnerKeyPathFor(config.historyFile)), false);
});

// ---------------------------------------------------------------- Astra's parity block on e1bf19d; the Coordinator's ruling (third round)
/** The verdict of a preview on a fresh handle: "PLAN", or the refusal's code, reason and full detail (the open's own refusal included). */
async function previewVerdict(options, request) {
  let h;
  try { h = openLocalOwner(options); await h.previewOwnerRecovery(request); return { result: "PLAN" }; }
  catch (e) { return { error: e.code, reason: e.detail?.reason, detail: JSON.parse(JSON.stringify(e.detail ?? null)) }; }
  finally { h?.close?.(); }
}
const withMinimumPolicy = (t, file) => {
  const saved = process.env.IRONTRELLIS_WITNESS_POLICY; process.env.IRONTRELLIS_WITNESS_POLICY = file;
  t.after(() => { if (saved === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = saved; });
};

test("Astra's cd5626b9: a malformed minimum witness policy with a surviving current signer: the inspect and normal previews both refuse WITNESS_UNREADABLE (WITNESS_POLICY_UNREADABLE, the same detail)", async (t) => {
  const { writeFileSync } = await import("node:fs");
  const { config, dir } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const file = join(dir, "bad-minimum.json"); writeFileSync(file, "{ invalid JSON", { mode: 0o600 });
  withMinimumPolicy(t, file);
  const request = () => ({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  const inspect = await previewVerdict({ ...config, signer: S(O1), witness: undefined, inspect: true }, request());
  const normal = await previewVerdict({ ...config, signer: S(O1), witness: undefined }, request());
  assert.deepEqual(inspect, normal, "the same verdict in both modes");
  assert.deepEqual([inspect.error, inspect.reason, inspect.detail?.policyPath], ["WITNESS_UNREADABLE", "WITNESS_POLICY_UNREADABLE", file]);
});

test("Astra's 172efeb1: a malformed witness side file with a surviving current signer: the inspect and normal previews both refuse WITNESS_UNREADABLE (WITNESS_STATE_UNREADABLE, the same detail)", async (t) => {
  const { writeFileSync } = await import("node:fs");
  const { witnessStatePathFor } = await import("../src/witness-state.ts");
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  writeFileSync(witnessStatePathFor(config.historyFile), "{ invalid JSON", { mode: 0o600 });
  const request = () => ({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  const inspect = await previewVerdict({ ...config, signer: S(O1), witness: undefined, inspect: true }, request());
  const normal = await previewVerdict({ ...config, signer: S(O1), witness: undefined }, request());
  assert.deepEqual(inspect, normal, "the same verdict in both modes");
  assert.deepEqual([inspect.error, inspect.reason], ["WITNESS_UNREADABLE", "WITNESS_STATE_UNREADABLE"]);
});

test("parity, the pin: a missing or malformed pinned head refuses the inspect preview exactly as the normal one (ROLLBACK_DETECTED, PIN_MISSING / PIN_MALFORMED); nothing re-pinned", async (t) => {
  const { writeFileSync, unlinkSync } = await import("node:fs");
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const pin = `${config.historyFile}.head`;
  const request = () => ({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  const original = readFileSync(pin);
  for (const [damage, reason] of [[() => unlinkSync(pin), "PIN_MISSING"], [() => writeFileSync(pin, "{ not a pin"), "PIN_MALFORMED"]]) {
    damage();
    const after = existsSync(pin) ? readFileSync(pin) : undefined;
    for (const signer of [S(O1), undefined]) {
      const base = { ...config, ...(signer === undefined ? {} : { signer }) };
      const inspect = await previewVerdict({ ...base, inspect: true }, request());
      assert.deepEqual(existsSync(pin) ? readFileSync(pin) : undefined, after, `${reason}: the inspect preview re-pinned nothing`);
      const normal = await previewVerdict(base, request());
      assert.deepEqual(inspect, normal, `${reason}: the same verdict in both modes`);
      assert.deepEqual([inspect.error, inspect.reason], ["ROLLBACK_DETECTED", reason]);
    }
    writeFileSync(pin, original);
  }
  // Restored: both preview.
  assert.deepEqual(await previewVerdict({ ...config, inspect: true }, request()), { result: "PLAN" });
});

test("an unmet disposition quorum refuses before entering the override body", async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" } });
  const handle = open(config);
  t.after(() => handle.close());
  const original = readFileSync(config.historyFile);
  const disposition = { intentId: "1".repeat(32), path: "owner recover", noticeId: "owner.recover/1",
    noticeSha256: `0x${"a".repeat(64)}`, reason: "test the admission check", intentAt: 1000,
    operator: { osUser: "ops", uid: 501, host: "build-1" } };
  let entered = false;
  await assert.rejects(handle.withDisposition(disposition, async () => { entered = true; }),
    error => error.code === "CONTROL_AUTHORIZATION_INVALID" && error.detail?.reason === "DISPOSITION_SIGNATURE_REQUIRED");
  assert.equal(entered, false);
  assert.deepEqual(readFileSync(config.historyFile), original);
});

test("a prospective recovery policy must match the recovery and permits a signed local disposition", async t => {
  const { config } = await recoverable(t, { policy: { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" } });
  const handle = open(config);
  t.after(() => handle.close());
  const before = readFileSync(config.historyFile);
  const d = { intentId: "7".repeat(32), path: "owner recover", noticeId: "owner.recover/1",
    noticeSha256: `0x${"a".repeat(64)}`, reason: "lower the recovered disposition threshold", intentAt: 1000,
    operator: { osUser: "ops", uid: null, host: null } };
  const policy = { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" };
  const request = { revealed: [S(N1), S(N2)], nextPublicKeys: [X1.credential] };
  await assert.rejects(handle.withDisposition(d, () => handle.recoverOwnerKeys(request), { recoveredOwnerPolicy: policy }), /policy declared/);
  assert.deepEqual(readFileSync(config.historyFile), before);
  const accepted = await handle.withDisposition(d, () => handle.recoverOwnerKeys({ ...request, ownerPolicy: policy }), { recoveredOwnerPolicy: policy });
  assert.equal(accepted.recordedIds.length, 1);
  assert.equal(core.replay(reloaded(config).events).status, "ACCEPTED");
});

for (const remoteProof of [false, true]) test(`owner recover inside withDisposition records an atomic disposition (plain authorizer: ${remoteProof})`, async (t) => {
  const { config } = await recoverable(t, { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const requests = [];
  const handle = open(config, undefined, remoteProof ? { authorize: async prepared => {
    requests.push(prepared);
    return [await authorizeControlEvent(S(N2), prepared)];
  } } : {});
  t.after(() => handle.close());
  const before = reloaded(config).events.length;
  const d = { intentId: "0".repeat(31) + "1", path: "owner recover", noticeId: "owner.recover/1", noticeSha256: `0x${"a".repeat(64)}`, reason: "both owner keys were on the stolen laptop",
    intentAt: 1000, operator: { osUser: "ops", uid: 501, host: "build-1" } };
  const { result, recordedIds, coveredEventIds } = await handle.withDisposition(d, () => handle.recoverOwnerKeys({ revealed: [S(N1)], ...(remoteProof ? { revealedElsewhere: [pub(N2)] } : {}), nextPublicKeys: [X1.credential] }));
  if (remoteProof) assert.deepEqual(requests.map(r => r.mustSign), [["next:2"]]);
  const state = reloaded(config);
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.equal(state.events.length, before + 3, "the recovery and its record, then the checkpoint");
  assert.deepEqual([state.events.at(-1).type, state.events.at(-1).id], ["STATE_CHECKPOINT", result.checkpointEventId]);
  const [rotated, record] = state.events.slice(-3, -1);
  assert.deepEqual([rotated.type, rotated.id, record.type], ["OWNER_KEYS_ROTATED", result.eventId, "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.deepEqual([record.data.coveredEventIds, coveredEventIds, recordedIds], [[rotated.id], [rotated.id], [record.id]]);
  assert.equal(record.data.controlAuthorization.keyId, "next:1", "signed by the recovered set");
  assert.equal(state.overrideDispositions.get(d.intentId)?.path, "owner recover");
  assert.equal(core.replay(state.events).status, "ACCEPTED");
});

test("SR-2: a revealed next key whose proposed id another key has taken gets the next free owner:N, as in a rotation; a key that is in force, a key given twice and a taken id given for a key elsewhere are still refused", async (t) => {
  const { config } = await recoverable(t);
  const handle = open(config), as = (p, keyId) => ({ ...S(p), keyId });
  const plan = (input) => handle.previewOwnerRecovery({ nextPublicKeys: [X1.credential], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }, ...input });
  const inForce = handle.ownerKeyStatus().ownerKeys.map((k) => k.keyId), idOf = (made, p) => made.ownerKeys.find((k) => k.credential === p.credential).keyId;
  assert.ok(inForce.includes(O1.keyId));
  const one = await plan({ revealed: [as(N1, O1.keyId)] });
  assert.match(idOf(one, N1), /^owner:[0-9]+$/);
  assert.ok(!inForce.includes(idOf(one, N1)));
  const two = await plan({ revealed: [as(N1, "owner:next"), as(N2, "owner:next")] });
  assert.equal(idOf(two, N1), "owner:next");
  assert.match(idOf(two, N2), /^owner:[0-9]+$/);
  assert.equal(idOf(await plan({ revealed: [S(N1)] }), N1), N1.keyId, "a free proposal is kept");
  await assert.rejects(plan({ revealed: [as(O1, "owner:next")] }), code("INVALID_INPUT", "ALREADY_IN_FORCE"));
  await assert.rejects(plan({ revealed: [as(N1, "a"), as(N1, "b")] }), code("INVALID_INPUT", "DUPLICATE_KEY"));
  await assert.rejects(plan({ revealed: [S(N1)], revealedElsewhere: [{ keyId: O1.keyId, scheme: N2.scheme, credential: N2.credential }] }), code("INVALID_INPUT", "KEY_ID_USED"));
});
