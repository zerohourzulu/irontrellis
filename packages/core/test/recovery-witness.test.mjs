// ROADMAP-RC3 1.1(c), known issue 24: recovery rotations with remote witnesses (Astra's recovery scope review 01,
// conditions 2–4). A witness accepts new owner keys only through a head statement for the recovery's position: signed by a
// key in force there (a mixed quorum: a surviving current key signs with the committed next keys, two-phase like any
// rotation), or, for a pure recovery (no current key here), by the next key it reveals (the witness recovery signer,
// SCOPING-02/-03), extending the owner's current head, which every witness must already hold, with verified evidence of that and a
// witness that advertises recoverySigner, all checked before anything is signed or sent; a partial delivery
// and a lost answer are settled by the pending-rotation record (no remote side effect is rolled back); and a leaked key's
// head at the witness is superseded by the recovery chained from the last good head (it is pre-rotated).
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
// MR-469 (an expectation change): the witness policy's reader is declared per program, process-wide, once at its start; undeclared
// is "agent" (a policy the reading account owns is refused READER_OWNED, POSIX). These tests model the operator's recovery and its minimum witness policy, whose minimum
// policy file is its own, so the program declares itself the operator before any policy is read.
core.setWitnessPolicyReader("operator");
const { createLocalOwner, openLocalOwner, createLocalDomain, authorizeControlEvent, verifyHistoryWithWitnesses } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { ownerKeyDigest } = await import("../src/owner-keys.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { pendingRotationPathFor, readPendingRotation } = await import("../src/rotation-pending.ts");
const tp = await import("../src/transparency/index.ts");
const { KEY_CHANGE_TEST_SEAMS } = await import("#test-seams");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x9301), O2 = pair("owner:2", 0x9302), N1 = pair("next:1", 0x9311), N2 = pair("next:2", 0x9312), X1 = pair("x:1", 0x9321);
const S = (p) => signerFromKeyPair(p);
/** The new set is next:1 alone: its policy says so (the policy in force, threshold 2, is invalid for one key). */
const NEW1 = { ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } };
const code = (c, reason) => (e) => { if (e.code !== c || (reason !== undefined && e.detail?.reason !== reason)) throw e; return true; };
let clock = 1_800_000_000_000;
const now = () => (clock += 1);

/** A transport the test can break: `net.hook(url, init)` may return "drop" (never sent) or "lose" (sent, answer lost); every request is counted. */
function network() {
  const net = { hook: undefined, calls: 0 };
  net.fetch = async (url, init) => {
    net.calls += 1;
    const verdict = net.hook?.(new URL(url), init);
    if (verdict === "drop") throw new TypeError("fetch failed: connection refused (test)");
    const response = await globalThis.fetch(url, init);
    if (verdict === "lose") { await response.text(); throw new TypeError("fetch failed: connection reset (test)"); }
    return response;
  };
  return net;
}
const isKeyEvents = (url, init) => init.method === "POST" && url.pathname.endsWith("/key-events");
/** Every file beside the history (the history, its pin, the pending record, key files, the witness side file), by SHA-256. */
const snapshot = (historyFile) => Object.fromEntries(readdirSync(dirname(historyFile)).map((n) => join(dirname(historyFile), n)).filter((f) => statSync(f).isFile())
  .map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
/** A signer that counts its signatures. */
const counted = (p, box) => { const { signHashSync: _sync, ...s } = S(p); return { ...s, signHash: async (...args) => { box.n += 1; return s.signHash(...args); } }; };

/**
 * Owner keys owner:1 and owner:2, bound to `witnesses` at creation (sync), one agent, then a rotation that keeps both keys,
 * commits to next:1 and next:2 and sets `policy` (recovery on).
 */
async function witnessed(t, witnesses, { policy = { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" }, bind = true } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-recovery-w-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const net = network();
  const witness = { witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", fetch: net.fetch };
  const base = { historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now };
  const handle = await createLocalOwner({ ...base, witness: bind ? witness : false, signer: S(O1), nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(O1), pub(O2)], nextKeyDigests: [ownerKeyDigest(pub(N1)), ownerKeyDigest(pub(N2))], ownerPolicy: policy } });
  await handle.submitControlEvent(prepared, [await authorizeControlEvent(S(O1), prepared)]);
  if (bind) await handle.flush();
  handle.close();
  resetWitnessViews();
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const open = (signer, extra = {}) => openLocalOwner({ ...base, witness, ...(signer === undefined ? {} : { signer }), ...extra });
  return { historyFile, base, witness, net, open, disk, id: disk().eventHistoryHashes[0] };
}

// ---------------------------------------------------------------- the witness recovery signer (SCOPING-02/-03): a pure recovery under witnesses
test("pure recovery under a bound witness (the witness recovery signer): two-phase, the witness records ONE version-2 HEAD carrying the recovery (statement and pending-record seal by the revealed key); the revealed key signs on", async (t) => {
  const w = await startFakeWitness({ name: "rec-pure", seed: 501 });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const before = h.disk().head;
  const handle = h.open();
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1 });
  handle.close();
  assert.equal(result.head.position, before.position + 1);
  assert.deepEqual(result.recovery.revealed, ["next:1"]);
  const v2 = w.entries.filter((entry) => entry.historyId === h.id && entry.version === tp.WITNESS_ENTRY_VERSION_2);
  assert.equal(v2.length, 1, "one version-2 HEAD");
  assert.deepEqual([v2[0].signedStatement.keyId, v2[0].recovery.previousHead], ["next:1", { hash: before.hash, position: before.position }]);
  assert.equal(w.entries.filter((entry) => entry.historyId === h.id && entry.kind === "ROTATED").length, 1, "no ROTATED leaf for the recovery (only the commitment rotation's)");
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  // The witness holds the history's head: that checkpoint, one past the recovery.
  assert.equal(h.disk().events.at(-1).id, result.checkpointEventId);
  assert.equal(h.disk().head.position, result.head.position + 1);
  assert.deepEqual(w.latest(h.id), (({ hash, position, canonicalTime }) => ({ hash, position, canonicalTime }))(h.disk().head));
  assert.equal(existsSync(pendingRotationPathFor(h.historyFile)), false, "the pending record was settled");
  resetWitnessViews();
  const after = h.open(S(N1));
  await after.createAgent({ id: "after-recovery" });
  after.close();
  // + 2: the recovery's checkpoint (ROTATED-RESUME-01), then after-recovery.
  assert.equal(w.latest(h.id).position, result.head.position + 2, "the revealed key, now in force, signs the next head");
});

test("pure recovery under witnesses, refused before any signature: a handle with the witnesses off; no revealed key signing here (revealed elsewhere only); no verified evidence that the witness holds the head (the receipt gone, or edited so it does not verify); the witness last verified at an earlier head (RECOVERY_SUPERSEDE_GAP); each with no key-event request", async (t) => {
  const { writeFileSync, rmSync: rm } = await import("node:fs");
  const w = await startFakeWitness({ name: "rec-pure-refusals", seed: 509 });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const signatures = { n: 0 };
  const keyEvents = () => w.state.keyEventsReceived.length;
  const events = keyEvents(), head = h.disk().head;
  // The witnesses off: the statement could not reach them.
  await assert.rejects(openLocalOwner({ ...h.base, witness: false }).recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES")(e) && /witnesses are off/.test(e.message));
  // Only revealed elsewhere: nobody here can sign the witness statement.
  await assert.rejects(h.open().recoverOwnerKeys({ revealedElsewhere: [pub(N1)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES")(e) && /neither signs in this process/.test(e.message));
  // The side file's receipt gone (no verified evidence): fail closed, with the conditional advice.
  const side = `${h.historyFile}.witness.json`;
  const saved = readFileSync(side);
  rm(side);
  resetWitnessViews();
  await assert.rejects(h.open().recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES")(e) && e.detail.evidence?.[0]?.status === "NONE" && /witness sync first/.test(e.message) && /contact the witness operators/.test(e.message));
  // A receipt that does not verify (edited in the side file): no evidence either.
  const doc = JSON.parse(saved.toString("utf8"));
  const origins = Object.keys(doc.witnesses ?? {}).filter((origin) => doc.witnesses[origin].held !== undefined);
  assert.equal(origins.length, 1, "the side file holds the witness's HEAD receipt");
  doc.witnesses[origins[0]].held.entry.receivedAt += 1;
  writeFileSync(side, JSON.stringify(doc));
  resetWitnessViews();
  await assert.rejects(h.open().recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES")(e) && e.detail.evidence?.[0]?.status === "NONE");
  writeFileSync(side, saved);
  // A local head the witness never received (written with the witnesses off): the witness was last verified before it.
  resetWitnessViews();
  await openLocalOwner({ ...h.base, witness: false, signer: S(O1) }).createAgent({ id: "unwitnessed" });
  resetWitnessViews();
  await assert.rejects(h.open().recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_SUPERSEDE_GAP")(e) && e.detail.evidence?.[0]?.status === "BEHIND" && e.detail.evidence[0].position === head.position);
  assert.equal(signatures.n, 0, "no signer was asked");
  assert.equal(keyEvents(), events, "no key event reached the witness");
});

test("pure recovery under an older witness (no recoverySigner): refused after asking it, before any signature; nothing appended, no key event sent", async (t) => {
  const w = await startFakeWitness({ name: "rec-pure-old", seed: 510, recoverySigner: false });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const signatures = { n: 0 }, events = w.state.keyEventsReceived.length, head = h.disk().head;
  await assert.rejects(h.open().recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES")(e) && e.detail.lacking?.length === 1 && /does not accept one/.test(e.message));
  assert.equal(signatures.n, 0);
  assert.equal(w.state.keyEventsReceived.length, events);
  assert.deepEqual(h.disk().head, head);
});

test("pure recovery with a witness that is only configured (not bound): refused the same way, with the advice to remove it first", async (t) => {
  const w = await startFakeWitness({ name: "rec-conf", seed: 502 });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { bind: false, policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const calls = h.net.calls, signatures = { n: 0 };
  await assert.rejects(h.open().recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential] }),
    (e) => code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES")(e) && e.detail.bound === false && /witness remove/.test(e.message));
  assert.equal(h.net.calls, calls);
  assert.equal(signatures.n, 0);
  // Without the witness configured, the same pure recovery runs.
  let atCheckpoint;
  KEY_CHANGE_TEST_SEAMS.beforeCheckpoint = () => { atCheckpoint = signatures.n; };
  t.after(() => { delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint; });
  const done = await openLocalOwner({ ...h.base, witness: false }).recoverOwnerKeys({ revealed: [counted(N1, signatures)], nextPublicKeys: [X1.credential] });
  delete KEY_CHANGE_TEST_SEAMS.beforeCheckpoint;
  assert.deepEqual(done.ownerKeys.map((k) => k.keyId), ["next:1"]);
  assert.equal(atCheckpoint, 1, "positive control: the counter counts (the recovery itself is one signature)");
  // ROTATED-RESUME-01: the revealed key, the only key in force, then signs the recovery's checkpoint (and its pin).
  assert.equal(typeof done.checkpointEventId, "string");
  assert.equal(signatures.n, 3, "the recovery, its checkpoint and the pin of the checkpoint head");
});

test("mixed quorum with a bound witness: two-phase, the witness records the recovery (statement by the surviving current key) before the local append", async (t) => {
  const w = await startFakeWitness({ name: "rec-mixed", seed: 503 });
  t.after(() => w.close());
  const h = await witnessed(t, [w]);
  const order = [];
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { const body = JSON.parse(String(init.body)); const id = body.rotation?.id ?? body.event?.id; order.push({ id, local: h.disk().events.some((e) => e.id === id) }); }
    return undefined;
  };
  const handle = h.open(S(O2));
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1 });
  assert.equal(result.emergency, false);
  assert.equal(result.witnesses.accepted.length, 1);
  assert.deepEqual(order.filter((o) => o.id === result.eventId), [{ id: result.eventId, local: false }], "witness first");
  assert.deepEqual(result.ownerKeys.map((k) => k.keyId), ["next:1"]);
  assert.deepEqual(w.latest(h.id), (({ hash, position, canonicalTime }) => ({ hash, position, canonicalTime }))(h.disk().head));
  // The handle signs on with the revealed key, and the witness takes its next heads.
  await handle.createAgent({ id: "after" });
  await handle.flush();
  assert.equal(w.latest(h.id).position, h.disk().head.position);
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.witness });
  assert.equal(report.ok, true, report.failures.join("\n"));
});

test("partial delivery to two witnesses: one records it, one is cut off: recorded locally, 'rotation incomplete'; the queue delivers to the other later", async (t) => {
  const a = await startFakeWitness({ name: "rec-a", seed: 504 }), b = await startFakeWitness({ name: "rec-b", seed: 505 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await witnessed(t, [a, b]);
  let cut = true;
  h.net.hook = (url, init) => (cut && isKeyEvents(url, init) && url.origin === new URL(b.url).origin ? "drop" : undefined);
  const handle = h.open(S(O2));
  const result = await handle.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1 });
  assert.equal(result.witnesses.accepted.length, 1);
  assert.equal(result.witnesses.unknown.length + result.witnesses.refused.length, 1);
  assert.equal(result.rotationIncomplete, true);
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.deepEqual(h.disk().events.slice(-2).map((e) => e.id), [result.eventId, result.checkpointEventId]);
  cut = false;
  await handle.createAgent({ id: "after" });
  await handle.flush();
  assert.deepEqual(b.latest(h.id), a.latest(h.id), "the other witness caught up through the queue");
  assert.equal(handle.witnessStatus().rotationIncomplete, false);
});

test("a lost answer: nothing appended locally, the pending record kept (the witness DID record it); writes refuse ROTATION_PENDING; after a restart the next recovery call appends it", async (t) => {
  const w = await startFakeWitness({ name: "rec-lost", seed: 506 });
  t.after(() => w.close());
  const h = await witnessed(t, [w]);
  let delivering = false;
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { delivering = true; return "lose"; }
    return delivering ? "drop" : undefined;
  };
  const before = h.disk().head;
  await assert.rejects(h.open(S(O2)).recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1 }), code("WITNESS_UNAVAILABLE", "ROTATION_OUTCOME_UNKNOWN"));
  assert.deepEqual(h.disk().head, before, "no local append");
  assert.ok(existsSync(pendingRotationPathFor(h.historyFile)));
  const record = readPendingRotation(pendingRotationPathFor(h.historyFile));
  assert.equal(w.latest(h.id).position, record.head.position, "the witness recorded the recovery: a remote side effect that is not rolled back");
  // A fully co-signed write meanwhile (it passes every signature rule) is refused by the pending-rotation guard.
  const meanwhile = h.open(S(O2));
  const control = await meanwhile.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId: "meanwhile", principalId: "operations", exclusive: true } }).catch((e) => e);
  const write = control instanceof Error ? Promise.reject(control) : meanwhile.submitControlEvent(control, [await authorizeControlEvent(S(O2), control), await authorizeControlEvent(S(O1), control)]);
  await assert.rejects(write, (e) => e.detail?.reason === "ROTATION_PENDING");
  assert.deepEqual(h.disk().head, before);
  // Restart (fresh process state) with the network back: the recovery call resolves the record first.
  h.net.hook = undefined;
  resetWitnessViews();
  // The preview only inspects (Astra's block on 874a870; the Coordinator's ruling). Ported from Astra's reproduction
  // preview-pending-repro-01.test.mjs (73184d8f; evidence e684a892), inverted: even with the network back the preview
  // reconciles nothing: refused ROTATION_PENDING, no witness request, every file byte-identical.
  const files = snapshot(h.historyFile), calls = h.net.calls, requests = w.state.requests.length;
  await assert.rejects(h.open(S(O2)).previewOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1 }),
    (e) => code("WITNESS_UNAVAILABLE", "ROTATION_PENDING")(e) && /without --dry-run/.test(e.message));
  assert.deepEqual(snapshot(h.historyFile), files, "head, pin, pending record, key files and witness side file unchanged");
  assert.equal(h.net.calls, calls, "no witness request");
  assert.equal(w.state.requests.length, requests);
  resetWitnessViews();
  const again = h.open(S(O2));
  await assert.rejects(again.prepareOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1 }), code("INVALID_INPUT", "ALREADY_IN_FORCE"), "resolved: next:1 is now in force");
  assert.equal(existsSync(pendingRotationPathFor(h.historyFile)), false);
  assert.equal(h.disk().events.at(-1).id, record.event.id, "the prepared recovery was appended exactly");
  assert.equal(openLocalOwner({ ...h.base, witness: false, signer: S(N1) }).ownerKeyStatus().lastRecovery.eventId, record.event.id);
});

test("the thief at the witness: owner:1 leaked; while the witness is down the owners recover (emergency, owner:2 + next:1); the thief's head pushed there with owner:1 is superseded; verify notes it; the head never counts again", async (t) => {
  const w = await startFakeWitness({ name: "rec-sup", seed: 507 });
  t.after(() => w.close());
  const h = await witnessed(t, [w]);
  w.down = true;
  const owners = h.open(S(O2));
  // The surviving honest key stays in the new set: after the recovery it is still the key in force at r that signs the
  // chain statement from the last good head when the witness is reached again (the supersede's assumption).
  const recovered = await owners.recoverOwnerKeys({ revealed: [S(N1)], keepOwnerKeys: ["owner:2"], nextPublicKeys: [X1.credential], ...NEW1, emergency: true, reason: "owner:1 leaked" });
  assert.equal(recovered.emergency, true);
  owners.close();
  w.down = false;
  const last = w.latest(h.id), state = h.disk();
  const forged = { hash: `0x${"cd".repeat(32)}`, position: recovered.head.position + 2, canonicalTime: last.canonicalTime + 1 };
  const bogus = await tp.signHeadStatement(S(O1), { version: tp.HEAD_STATEMENT_VERSION, historyId: h.id, domain: state.genesis.domain, head: forged, previous: { hash: last.hash, position: last.position } });
  const reply = await fetch(`${w.url}/v1/histories/${h.id}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bogus) });
  assert.equal(reply.status, 201, "the witness has not seen the recovery: owner:1 still counts there");
  resetWitnessViews();
  const after = h.open(S(O2));
  await after.createAgent({ id: "after" });
  await after.flush();
  const superseded = w.entries.filter((e) => e.historyId === h.id).find((e) => e.kind === "SUPERSEDED");
  assert.ok(superseded, "the recovery, chained from the last good head, superseded the thief's head");
  assert.equal(superseded.chain.statement.previous.position, last.position);
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.witness });
  assert.equal(report.ok, true, report.failures.join("\n"));
  assert.ok(report.notes.some((n) => n.startsWith("REMOTE_WITNESS_SUPERSEDED 1")), report.notes.join("\n"));
  const resubmitted = await fetch(`${w.url}/v1/histories/${h.id}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bogus) });
  assert.equal(resubmitted.status === 409 || resubmitted.status === 400, true, `the superseded head is refused (${resubmitted.status})`);
});

test("the supersede by a recovery signer (SCOPING-02 §5 item 8; recovery v1's negative case now passes): the surviving key not kept and no retired key file, the revealed key signs the chain from L = previousHead; the thief's head is superseded; an older witness refuses it, fail closed", async (t) => {
  for (const older of [false, true]) {
    const w = await startFakeWitness({ name: `rec-sup-${older ? "old" : "new"}`, seed: older ? 511 : 508, ...(older ? { recoverySigner: false } : {}) });
    t.after(() => w.close());
    const h = await witnessed(t, [w]);
    w.down = true;
    const owners = h.open(S(O2));
    const recovered = await owners.recoverOwnerKeys({ revealed: [S(N1)], nextPublicKeys: [X1.credential], ...NEW1, emergency: true });
    owners.close();
    w.down = false;
    const last = w.latest(h.id), state = h.disk();
    assert.equal(last.position, recovered.head.position - 1, "the witness's last good head L is the recovery's previousHead");
    // The recovery's checkpoint (ROTATED-RESUME-01) is at recovered + 1 and "after" at + 2: the thief's head stays one ahead of the real next head.
    const forged = { hash: `0x${"ef".repeat(32)}`, position: recovered.head.position + 3, canonicalTime: last.canonicalTime + 1 };
    const bogus = await tp.signHeadStatement(S(O1), { version: tp.HEAD_STATEMENT_VERSION, historyId: h.id, domain: state.genesis.domain, head: forged, previous: { hash: last.hash, position: last.position } });
    assert.equal((await fetch(`${w.url}/v1/histories/${h.id}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bogus) })).status, 201);
    resetWitnessViews();
    if (older) {
      await assert.rejects(h.open(S(N1)).createAgent({ id: "after" }),
        (e) => e.code === "ROLLBACK_DETECTED" && /recoverySigner/.test(e.detail?.supersede ?? e.message));
      assert.equal(w.entries.some((e) => e.historyId === h.id && e.kind === "SUPERSEDED"), false, "nothing was superseded");
      continue;
    }
    const after = h.open(S(N1));
    await after.createAgent({ id: "after" });
    after.close();
    const superseded = w.entries.filter((e) => e.historyId === h.id && e.kind === "SUPERSEDED");
    assert.equal(superseded.length, 1);
    assert.equal(superseded[0].chain.keyId, "next:1", "the chain is signed by the revealed key");
    assert.equal(w.entries.filter((e) => e.historyId === h.id && e.version === tp.WITNESS_ENTRY_VERSION_2).length, 1);
    assert.equal(w.latest(h.id).position, recovered.head.position + 2, "the recovery's checkpoint, then after");
  }
});

// ---------------------------------------------------------------- inspect / normal parity of the witness rule (Astra's block on 0b51474; the Coordinator's ruling)

/** Both previews, an inspect handle and a normal one, on the same input: "PLAN" or the refusal's code and reason. */
async function previews(h, extra, request) {
  const outcome = async (handle) => { try { await handle.previewOwnerRecovery(request); return { result: "PLAN" }; } catch (e) { return { error: e.code, reason: e.detail?.reason }; } finally { handle.close(); } };
  const inspect = await outcome(openLocalOwner({ ...h.base, ...extra, inspect: true }));
  const normal = await outcome(openLocalOwner({ ...h.base, ...extra }));
  return { inspect, normal };
}
const REFUSED = { error: "TRANSITION_REJECTED", reason: "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES" };

test("parity, an explicit witness policy given to open (ported from Astra's inspect-explicit-witness-parity-01, 6631259f): both previews refuse, no request", async (t) => {
  const w = await startFakeWitness({ name: "rec-parity-explicit", seed: 620 });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { bind: false, policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  let calls = 0;
  const witness = { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch: async (...args) => { calls += 1; return globalThis.fetch(...args); } };
  const requests = w.state.requests.length;
  const { inspect, normal } = await previews(h, { witness }, { revealed: [S(N1)], nextPublicKeys: [X1.credential] });
  assert.deepEqual(inspect, REFUSED);
  assert.deepEqual(normal, REFUSED);
  assert.equal(calls, 0, "no request through the given transport");
  assert.equal(w.state.requests.length, requests);
});

test("parity, the operator's minimum witness policy (ported from Astra's minimum-policy reproduction, 7e64bba4, evidence e1f135e3): with no explicit option and with witness: false, both previews refuse; a malformed policy file refuses too, in both modes (fail closed)", async (t) => {
  const { writeFileSync } = await import("node:fs");
  const w = await startFakeWitness({ name: "rec-parity-minimum", seed: 621 });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { bind: false, policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const file = join(dirname(h.historyFile), "minimum-witness.json");
  writeFileSync(file, JSON.stringify({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" }), { mode: 0o600 });
  const saved = process.env.IRONTRELLIS_WITNESS_POLICY;
  t.after(() => { if (saved === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = saved; });
  process.env.IRONTRELLIS_WITNESS_POLICY = file;
  const requests = w.state.requests.length;
  // The inspect preview alone sends nothing.
  const before = w.state.requests.length;
  await assert.rejects(openLocalOwner({ ...h.base, inspect: true }).previewOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] }), code("TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES"));
  assert.equal(w.state.requests.length, before, "the inspect preview made no request");
  // {}: no explicit witness option (Astra's reproduction); { witness: false }: the session off.
  for (const extra of [{}, { witness: false }]) {
    const { inspect, normal } = await previews(h, extra, { revealed: [S(N1)], nextPublicKeys: [X1.credential] });
    assert.deepEqual(inspect, REFUSED, JSON.stringify(extra));
    assert.deepEqual(normal, inspect, `the same verdict in both modes (${JSON.stringify(extra)})`);
  }
  // The inspect previews sent nothing (a normal open with the policy in force may ask the witness when it opens).
  writeFileSync(file, "{ not json", { mode: 0o600 });
  for (const extra of [{ witness: false }]) {
    const malformed = await previews(h, extra, { revealed: [S(N1)], nextPublicKeys: [X1.credential] });
    assert.deepEqual(malformed.inspect, { error: "WITNESS_UNREADABLE", reason: "WITNESS_POLICY_UNREADABLE" }, "a malformed minimum policy refuses with its own error (fail closed)");
    assert.deepEqual(malformed.normal, malformed.inspect, "the same in both modes");
  }
  // With no explicit option a malformed minimum policy already refuses the normal open itself (stores refuse to open
  // without the operator's minimum policy); the inspect preview refuses all the same.
  const inspectDefault = await (async () => { try { await openLocalOwner({ ...h.base, inspect: true }).previewOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] }); return { result: "PLAN" }; } catch (e) { return { error: e.code, reason: e.detail?.reason }; } })();
  assert.notDeepEqual(inspectDefault, { result: "PLAN" }, "never a plan under a malformed minimum policy");
  void requests;
});

test("parity, the side file: absent (no witness anywhere) both give the plan; a configured witness both refuse; a corrupt side file both refuse (fail closed); witness: false does not exempt a configured side file", async (t) => {
  const { writeFileSync } = await import("node:fs");
  const w = await startFakeWitness({ name: "rec-parity-side", seed: 622 });
  t.after(() => w.close());
  const h = await witnessed(t, [w], { bind: false, policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const request = { revealed: [S(N1)], nextPublicKeys: [X1.credential] };
  const side = `${h.historyFile}.witness.json`;
  assert.equal(existsSync(side), false);
  let r = await previews(h, { witness: false }, request);
  assert.deepEqual([r.inspect, r.normal], [{ result: "PLAN" }, { result: "PLAN" }], "no witness from any source: both preview");
  // A configured (side file) witness, written as the side file keeps a policy (no binding event).
  const { updateWitnessState, storedPolicyOf } = await import("../src/witness-state.ts");
  const { normalizeWitnessPolicy } = await import("../src/witness-client.ts");
  updateWitnessState(side, h.id, (doc) => ({ ...doc, historyId: h.id, policy: storedPolicyOf(normalizeWitnessPolicy({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" })) }));
  assert.ok(existsSync(side), "the side file now names the witness");
  r = await previews(h, { witness: false }, request);
  assert.deepEqual([r.inspect, r.normal], [REFUSED, REFUSED], "witness: false does not exempt a side-file witness");
  writeFileSync(side, "{ corrupt", { mode: 0o600 });
  r = await previews(h, { witness: false }, request);
  const unreadable = { error: "WITNESS_UNREADABLE", reason: "WITNESS_STATE_UNREADABLE" };
  assert.deepEqual([r.inspect, r.normal], [unreadable, unreadable], "a corrupt side file refuses with its own error (fail closed), the same in both modes");
});

// ---------------------------------------------------------------- the parity matrix (the Coordinator's ruling on the third parity round)
// An inspect handle runs exactly the open-time reads and validations of a writing handle (store option validateLikeWriter):
// the bindings, an explicit policy, the operator's minimum policy, the side file, the pin and the witness evidence. Only the
// writes are left out. The witness rule reads every source before it looks at who signs.
const MATRIX_ROWS = ["no policy", "valid minimum", "malformed minimum", "malformed side file", "absent-but-expected side file", "explicit policy"];
const MATRIX_SIGNERS = ["surviving current signer", "none"];
/** What each cell must give, in both modes. */
const matrixExpected = (row, signer) => {
  if (row === "malformed minimum") return { error: "WITNESS_UNREADABLE", reason: "WITNESS_POLICY_UNREADABLE" };
  if (row === "malformed side file") return { error: "WITNESS_UNREADABLE", reason: "WITNESS_STATE_UNREADABLE" };
  if (row === "no policy" || signer === "surviving current signer") return "PLAN";
  return { error: "TRANSITION_REJECTED", reason: "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES" };
};
/**
 * One cell's history and open options. `absent-but-expected side file`: the history binds the witness (its binding is in
 * the file) and the side file is gone. `explicit policy`: the policy passed to open (counted transport).
 */
async function matrixRow(t, w, row) {
  const { writeFileSync, unlinkSync } = await import("node:fs");
  const h = await witnessed(t, [w], { bind: row === "absent-but-expected side file", policy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } });
  const box = { calls: 0 }, env = {};
  let extra = {};
  const minimum = join(dirname(h.historyFile), "minimum-witness.json");
  if (row === "valid minimum") { writeFileSync(minimum, JSON.stringify({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", requireOnOpen: false }), { mode: 0o600 }); env.IRONTRELLIS_WITNESS_POLICY = minimum; }
  if (row === "malformed minimum") { writeFileSync(minimum, "{ not json", { mode: 0o600 }); env.IRONTRELLIS_WITNESS_POLICY = minimum; }
  if (row === "malformed side file") writeFileSync(`${h.historyFile}.witness.json`, "{ corrupt", { mode: 0o600 });
  if (row === "absent-but-expected side file") { assert.ok(existsSync(`${h.historyFile}.witness.json`)); unlinkSync(`${h.historyFile}.witness.json`); }
  if (row === "explicit policy") extra = { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch: async (...args) => { box.calls += 1; return globalThis.fetch(...args); } } };
  return { h, extra, env, box };
}
/** The verdict of one preview: the plan, or the refusal's code, reason and full detail. */
async function matrixOutcome(options) {
  let handle;
  try {
    handle = openLocalOwner(options);
    const plan = await handle.previewOwnerRecovery({ revealed: [S(N1)], nextPublicKeys: [X1.credential] });
    return { plan: JSON.parse(JSON.stringify(plan)) };
  } catch (e) {
    return { error: e.code, reason: e.detail?.reason, detail: JSON.parse(JSON.stringify(e.detail ?? null)) };
  } finally {
    handle?.close();
  }
}

test("parity MATRIX, API: {no policy, valid minimum, malformed minimum, malformed side file, absent-but-expected side file, explicit policy} x {surviving current signer, none}: the inspect and normal previews give the identical refusal (code, reason, detail) or the identical plan; the inspect preview sends nothing and writes nothing", async (t) => {
  const w = await startFakeWitness({ name: "rec-parity-matrix", seed: 630 });
  t.after(() => w.close());
  const saved = process.env.IRONTRELLIS_WITNESS_POLICY;
  t.after(() => { if (saved === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = saved; });
  const FIXED = 1_900_000_000_000;
  const cells = [], mismatches = [];
  for (const row of MATRIX_ROWS) {
    for (const who of MATRIX_SIGNERS) {
      const cell = `${row} / ${who}`;
      delete process.env.IRONTRELLIS_WITNESS_POLICY;
      const { h, extra, env, box } = await matrixRow(t, w, row);
      Object.assign(process.env, env);
      resetWitnessViews();
      const options = { ...h.base, now: () => FIXED, ...extra, ...(who === "none" ? {} : { signer: S(O1) }) };
      const files = snapshot(h.historyFile), requests = w.state.requests.length;
      const inspect = await matrixOutcome({ ...options, inspect: true });
      assert.deepEqual(snapshot(h.historyFile), files, `${cell}: the inspect preview wrote nothing`);
      assert.equal(w.state.requests.length, requests, `${cell}: the inspect preview sent nothing`);
      assert.equal(box.calls, 0, `${cell}: the inspect preview used no transport`);
      resetWitnessViews();
      const normal = await matrixOutcome(options);
      // Every cell is judged; the mismatches are listed together.
      const expected = matrixExpected(row, who);
      const verdict = (o) => (o.plan !== undefined ? "PLAN" : { error: o.error, reason: o.reason });
      if (!isDeepStrictEqual(normal, inspect)) mismatches.push(`${cell}: inspect ${JSON.stringify(verdict(inspect))}, normal ${JSON.stringify(verdict(normal))}`);
      else if (!isDeepStrictEqual(verdict(inspect), expected)) mismatches.push(`${cell}: both ${JSON.stringify(verdict(inspect))}, expected ${JSON.stringify(expected)}`);
      cells.push(cell);
    }
  }
  assert.equal(cells.length, 12);
  assert.deepEqual(mismatches, [], "every cell: the same verdict in both modes, the expected one");
});
