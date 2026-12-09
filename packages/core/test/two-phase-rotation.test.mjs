// Closing review finding M2 on the witness side (WITNESS-DESIGN §11.2–§11.4), against the in-test fake witness:
//  - the two-phase rotation (the default with bound witnesses): every bound witness records head r and the rotation
//    before the local append; abort with nothing written when none does; partial acceptance ("rotation incomplete");
//    an unknown outcome keeps the prepared-rotation record, which the next owner command completes or discards;
//  - recovery after a crash at every step (one test per window), including "a witness holds head r, the file does not":
//    completed, never a rollback alarm, and signed by nobody;
//  - an attacker planting or editing the record: never an owner signature, never an event the replay rules reject;
//  - the genesis commitment at the witness, commitment-only rotations and the key-event bundles (commitNextKey,
//    rotation, export, admin import);
//  - supersede: a pre-rotated emergency rotation overrides what a leaked old key pushed onto a witness; a rotation that
//    is not pre-rotated, or an unknown last good head, fails closed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, statSync, renameSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { windowsTestApproval, windowsApprovalEnv } from "./support/windows-test-approval.mjs";

// MR-301 (2): on Windows these rotations need the publication helper approved (test-seams build only).
windowsTestApproval();
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts"); // A-185.3 / A-194: older formats are test tooling

const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner: createLocalOwnerDefault, openLocalOwner: openLocalOwnerDefault, createLocalDomain: createLocalDomainDefault, verifyHistoryWithWitnesses, RotationFault } = await import("../src/owner.ts"); const { setRotationFaultForTests } = await import("#test-seams");
// These tests cover the format-1 (and legacy) owner API; the API writes format 2 by default (SPEC §19), so format 1 is named for every handle and domain made here.
const createLocalOwner = (options) => createLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const openLocalOwner = (options) => openLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const createLocalDomain = (options = {}) => createLocalDomainDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const { openHistoryStore: openHistoryStoreStrict } = await import("../src/store.ts");
// Fixture writes to legacy and format-1 files (SPEC §16.1: those formats open read only by default; format 2 is the wire). These tests cover the earlier store writer, so the fence is off here.
const openHistoryStore = (path, options = {}) => openHistoryStoreStrict(path, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
const { loadOwnerKeyFile, ownerKeyPathFor, pendingOwnerKeyPathFor, pendingNextOwnerKeyPathFor, nextOwnerKeyPathFor, signControlEvent, createOwnerKeyFile } = await import("../src/signer.ts");
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { pendingRotationPathFor, readPendingRotation, pendingRotationBatch, pendingRotationSealHash, writePendingRotation, judgePendingRotation: judgeRotation } = await import("../src/rotation-pending.ts");
const tp = await import("../src/transparency/index.ts");

let clock = 5_000_000;
const now = () => (clock += 1);

/** A transport the test can break: `net.hook(url, init)` may return "drop" (never sent) or "lose" (sent, answer lost). */
function network() {
  const net = { hook: undefined };
  net.fetch = async (url, init) => {
    const verdict = net.hook?.(new URL(url), init);
    if (verdict === "drop") throw new TypeError("fetch failed: connection refused (test)");
    const response = await globalThis.fetch(url, init);
    if (verdict === "lose") { await response.text(); throw new TypeError("fetch failed: connection reset (test)"); }
    return response;
  };
  return net;
}
const policyOf = (witnesses, extra = {}) => ({ witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), ...extra });
const isKeyEvents = (url, init) => init.method === "POST" && url.pathname.endsWith("/key-events");
const isHistoryGet = (url, init) => init.method === "GET" && /^\/v1\/histories\/0x[0-9a-f]{64}$/.test(url.pathname);

async function setup(witnesses, extra = {}, events = 2, options = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "two-phase-")));
  const historyFile = join(directory, "history.jsonl");
  const domain = createLocalDomain();
  const net = network();
  const policy = policyOf(witnesses, { fetch: net.fetch, ...extra });
  const owner = await createLocalOwner({ historyFile, domain, owner: "owner", controller: "controller", now, witness: policy, ...options });
  for (let n = 0; n < events; n += 1) await owner.createAgent({ id: `agent:${n}` });
  await owner.flush();
  const open = (more = {}) => openLocalOwner({ historyFile, domain, owner: "owner", controller: "controller", now, witness: policy, ...more });
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  return { directory, historyFile, domain, owner, open, disk, head: () => disk().head, historyId: () => disk().eventHistoryHashes[0], net, policy };
}
const log = (w, id) => w.entries.filter((e) => e.historyId === id).map((e) =>
  e.kind === "HEAD" ? `HEAD ${e.signedStatement.statement.head.position} ${e.signedStatement.keyId}` : e.kind === "ROTATED" ? `ROTATED ${e.rotationHead.position}` : e.kind);
const pendingFiles = (h) => [pendingRotationPathFor(h.historyFile), pendingOwnerKeyPathFor(h.historyFile), pendingNextOwnerKeyPathFor(h.historyFile)].filter(existsSync);
const pinOf = (h) => JSON.parse(readFileSync(`${h.historyFile}.head`, "utf8"));

// ---------------------------------------------------------------- the normal path

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
nodeTestHooks.afterEach(async () => { const seams = await import("#test-seams"); seams.setRotationFaultForTests(undefined); seams.setStoreCutHookForTests(undefined); });

test("two-phase (§11.2): every bound witness records head r (old key) and the rotation before the local append; the record exists only in between", async (t) => {
  const a = await startFakeWitness({ name: "tp-a", seed: 201 }), b = await startFakeWitness({ name: "tp-b", seed: 202 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await setup([a, b], { mode: "sync" });
  const id = h.historyId();
  const oldKey = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)).keyId;
  const before = h.head();
  const seen = [];
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) {
      // At delivery: the prepared record is on disk, nothing is appended yet, and the rotation travels with its head statement.
      const record = readPendingRotation(pendingRotationPathFor(h.historyFile));
      seen.push({ record: record?.head.position, file: h.head().position, body: JSON.parse(init.body) });
    }
  };
  const rotated = await h.owner.rotateOwnerKey({ reason: "scheduled" });
  h.net.hook = undefined;
  const r = rotated.head.position;
  assert.equal(r, before.position + 1);
  assert.deepEqual(seen.map((s) => [s.record, s.file]), [[r, r - 1], [r, r - 1]]);
  assert.ok(seen.every((s) => s.body.statement.statement.head.position === r && s.body.statement.keyId === oldKey && s.body.statement.statement.previous.position === r - 1));
  assert.deepEqual([...rotated.witnesses.accepted].sort(), [a.url, b.url].sort());
  assert.equal(rotated.emergency, false);
  assert.equal(rotated.rotationIncomplete, false);
  assert.equal(pendingFiles(h).length, 0, "record and staged files are gone");
  for (const w of [a, b]) {
    assert.deepEqual(log(w, id).slice(-2), [`HEAD ${r} ${oldKey}`, `ROTATED ${r}`]);
    assert.deepEqual(w.histories.get(id).epochs.map((e) => e.fromPosition), [0, r + 1]);
    assert.equal(w.histories.get(id).epochs[1].nextKeyDigests.length, 1, "the new epoch's commitment is known to the witness");
  }
  // The bundle is self-authenticating: the statement for r by the old key, previous r - 1.
  const bundle = JSON.parse(readFileSync(rotated.bundle, "utf8"));
  assert.equal(tp.validateKeyEventBundle(bundle), null);
  assert.equal(bundle.statement.keyId, oldKey);
  await h.owner.createAgent({ id: "agent:after" });
  assert.equal(log(a, id).at(-1), `HEAD ${r + 1} ${rotated.keyId}`);
  const report = await verifyHistoryWithWitnesses(h.historyFile);
  assert.equal(report.ok, true, report.failures.join("\n"));
  assert.ok(!report.notes.some((n) => n.startsWith("REMOTE_WITNESS_ROTATION_INCOMPLETE")));
});

test("two-phase: a bound witness not at the head aborts before anything is prepared; --emergency rotates locally first (the previous behaviour)", async (t) => {
  const a = await startFakeWitness({ name: "tp-down-a", seed: 203 }), b = await startFakeWitness({ name: "tp-down-b", seed: 204 });
  t.after(() => Promise.all([a.close(), b.close()]));
  // quorum 2 of 2: a submission round needs n - q + 1 = 1 answer, so the reachable witness is served while the other is down.
  const h = await setup([a, b], { mode: "sync", quorum: 2 });
  const id = h.historyId();
  b.down = true;
  const before = h.head();
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_NEEDS_WITNESSES" &&
    e.message.startsWith("rotation needs every bound witness; retry, or rotate with --emergency") && e.detail.witnesses.includes(b.url));
  assert.deepEqual(h.head(), before);
  assert.equal(pendingFiles(h).length, 0);
  assert.equal(a.state.keyEventsReceived.filter((body) => body.event.type === "OWNER_KEYS_ROTATED").length, 0, "nothing was sent");
  const rotated = await h.owner.rotateOwnerKey({ emergency: true });
  assert.equal(rotated.emergency, true);
  assert.equal(rotated.rotationIncomplete, true);
  assert.deepEqual(a.histories.get(id).epochs.map((e) => e.fromPosition), [0, rotated.head.position + 1], "delivered afterwards to the reachable witness");
  const status = h.owner.witnessStatus();
  assert.equal(status.witnesses.find((w) => w.url === b.url).pendingRotations, 1, "known to lack it");
  assert.equal(status.rotationIncomplete, true);
  b.down = false;
  await h.owner.flush();
  assert.deepEqual(b.histories.get(id).epochs.map((e) => e.fromPosition), [0, rotated.head.position + 1]);
  assert.equal(h.owner.witnessStatus().rotationIncomplete, false);
});

test("two-phase: a witness refuses during delivery → recorded with the other ('rotation incomplete' in status and verify); the queue delivers later", async (t) => {
  const a = await startFakeWitness({ name: "tp-part-a", seed: 205 }), b = await startFakeWitness({ name: "tp-part-b", seed: 206 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await setup([a, b], { mode: "sync" });
  const id = h.historyId();
  let blocked = true;
  h.net.hook = (url, init) => (blocked && url.origin === new URL(b.url).origin && isKeyEvents(url, init) ? "drop" : undefined);
  const rotated = await h.owner.rotateOwnerKey();
  assert.deepEqual(rotated.witnesses.accepted, [a.url]);
  assert.deepEqual(rotated.witnesses.refused.map((r) => r.url), [b.url], "asked again: b still holds r - 1, a definitive no");
  assert.equal(rotated.rotationIncomplete, true);
  assert.equal(h.owner.witnessStatus().rotationIncomplete, true);
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.equal(report.ok, true, report.failures.join("\n"));
  assert.ok(report.notes.some((n) => n.startsWith("REMOTE_WITNESS_ROTATION_INCOMPLETE") && n.includes(b.url)), report.notes.join("\n"));
  assert.deepEqual(report.remoteWitnesses.find((w) => w.url === b.url).pendingRotationPositions, [rotated.head.position]);
  blocked = false;
  await h.owner.flush();
  assert.deepEqual(b.histories.get(id).epochs.map((e) => e.fromPosition), [0, rotated.head.position + 1]);
  assert.equal(h.owner.witnessStatus().rotationIncomplete, false);
});

test("two-phase: no bound witness accepts → abort cleanly: nothing appended, staged files and record removed, WITNESS_UNAVAILABLE", async (t) => {
  const a = await startFakeWitness({ name: "tp-none-a", seed: 207 }), b = await startFakeWitness({ name: "tp-none-b", seed: 208 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await setup([a, b], { mode: "sync" });
  const before = h.head();
  const keyFile = readFileSync(ownerKeyPathFor(h.historyFile));
  const nextFile = readFileSync(nextOwnerKeyPathFor(h.historyFile));
  h.net.hook = (url, init) => (isKeyEvents(url, init) ? "drop" : undefined);
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_ABORTED" &&
    e.message.startsWith("rotation needs every bound witness; retry, or rotate with --emergency"));
  h.net.hook = undefined;
  assert.deepEqual(h.head(), before);
  assert.equal(pendingFiles(h).length, 0);
  assert.deepEqual(readFileSync(ownerKeyPathFor(h.historyFile)), keyFile, "the owner key file is untouched");
  assert.deepEqual(readFileSync(nextOwnerKeyPathFor(h.historyFile)), nextFile, "and so is the next key");
  const again = await h.owner.rotateOwnerKey();
  assert.equal(again.head.position, before.position + 1, "a retry rotates normally");
});

test("two-phase: an unknown outcome keeps the record; writes refuse ROTATION_PENDING; the next owner command discards it (no witness holds r)", async (t) => {
  const w = await startFakeWitness({ name: "tp-unknown", seed: 209 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" });
  const before = h.head();
  let delivering = false;
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { delivering = true; return "drop"; }
    return delivering ? "drop" : undefined; // the witness goes silent: the re-ask gets no answer either
  };
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_OUTCOME_UNKNOWN");
  assert.deepEqual(h.head(), before);
  assert.equal(pendingFiles(h).length, 3, "record and both staged key files are kept while the outcome is unknown");
  // Any writer is refused while the record is outstanding and the witness cannot say whether it holds r.
  await assert.rejects(h.owner.createAgent({ id: "agent:blocked" }), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_PENDING");
  const plain = openHistoryStore(h.historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)) });
  const state = plain.state();
  const event = await signControlEvent(loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)), { id: "event:plain", type: "AGENT_CREATED", timestamp: now(), data: { agentId: "agent:plain", principalId: "owner", controllerId: "controller", initialControlEpoch: 1 } }, h.domain, state.head, "sha256");
  assert.throws(() => plain.append(event), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_PENDING");
  plain.close();
  // A reopened handle (the settle on open) keeps the staged keys of an outstanding record.
  resetWitnessViews();
  h.open().close();
  assert.equal(pendingFiles(h).length, 3);
  // The witness answers again: it does not hold r, so the record is discarded and the write proceeds.
  h.net.hook = undefined;
  delivering = false;
  const next = h.open();
  await next.createAgent({ id: "agent:after" });
  assert.equal(existsSync(pendingRotationPathFor(h.historyFile)), false);
  assert.equal(h.head().position, before.position + 1);
  assert.notEqual(h.disk().events.at(-1).type, "OWNER_KEYS_ROTATED");
  next.close();
  resetWitnessViews();
  const later = h.open();
  assert.equal(pendingFiles(h).length, 0, "the next settle removes the staged keys no epoch declares");
  const rotated = await later.rotateOwnerKey();
  assert.equal(rotated.witnesses.accepted.length, 1);
});

test("two-phase: an unknown outcome where the witness DID record it: the next owner command completes the append (no rollback alarm)", async (t) => {
  const w = await startFakeWitness({ name: "tp-lost", seed: 210 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" });
  const id = h.historyId();
  const before = h.head();
  let delivering = false;
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { delivering = true; return "lose"; }
    return delivering ? "drop" : undefined;
  };
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_OUTCOME_UNKNOWN");
  assert.equal(w.latest(id).position, before.position + 1, "the witness holds head r");
  assert.equal(h.head().position, before.position, "the file does not");
  h.net.hook = undefined;
  resetWitnessViews();
  const next = h.open();
  await next.createAgent({ id: "agent:after" });
  const state = h.disk();
  assert.equal(state.events[before.position + 1].type, "OWNER_KEYS_ROTATED");
  assert.equal(pendingFiles(h).length, 0);
  assert.equal(log(w, id).at(-1).split(" ")[1], String(before.position + 2));
  assert.equal((await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy })).ok, true);
});

// MR-212 (M2): "every bound witness answered since the start" is judged on both clocks. On the wall clock alone, a backward
// step made witness B's earlier answer (without head r) look newer than the start of this round, though B did not answer
// in it, and the prepared rotation B may hold was discarded; the next append would then fork B.
test("MR-212 (M2): a backward wall-clock step never discards a prepared rotation that a silent bound witness may hold", async (t) => {
  const a = await startFakeWitness({ name: "tp-m2-a", seed: 231 }), b = await startFakeWitness({ name: "tp-m2-b", seed: 232 });
  const realNow = Date.now;
  t.after(() => { Date.now = realNow; return Promise.all([a.close(), b.close()]); });
  // Quorum 2 of 2: one answer is enough for the check before a write, so the write reaches the settle with B silent.
  const h = await setup([a, b], { mode: "sync", quorum: 2 });
  const id = h.historyId(), before = h.head(), bOrigin = new URL(b.url).origin;
  let delivering = false;
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { delivering = true; return url.origin === bOrigin ? "lose" : "drop"; }
    return delivering ? "drop" : undefined;
  };
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_OUTCOME_UNKNOWN");
  assert.equal(b.latest(id).position, before.position + 1, "witness B holds the rotation's head r");
  assert.equal(a.latest(id).position, before.position, "witness A does not");
  assert.ok(existsSync(pendingRotationPathFor(h.historyFile)), "the record is kept while the outcome is unknown");
  // B answered (at r - 1) moments ago. The wall clock steps back 60 s; A answers again, B stays silent.
  h.net.hook = (url) => (url.origin === bOrigin ? "drop" : undefined);
  Date.now = () => realNow() - 60_000;
  let error;
  try { await h.owner.createAgent({ id: "agent:after-step" }); } catch (caught) { error = caught; }
  Date.now = realNow;
  assert.equal(existsSync(pendingRotationPathFor(h.historyFile)), true, "the prepared rotation must not be discarded: witness B did not answer in this round and may hold its head");
  assert.equal(h.head().position, before.position, "nothing was appended on top of r - 1");
  assert.equal(error?.code, "WITNESS_UNAVAILABLE", String(error?.stack));
  assert.equal(error.detail?.reason, "ROTATION_PENDING");
  // B answers again: it holds r, so the next owner command completes the rotation (no fork).
  h.net.hook = undefined;
  resetWitnessViews();
  const next = h.open();
  await next.createAgent({ id: "agent:after" });
  assert.equal(h.disk().events[before.position + 1].type, "OWNER_KEYS_ROTATED");
  assert.equal(pendingFiles(h).length, 0);
  next.close();
});

// ---------------------------------------------------------------- crash windows

/**
 * One test per window of the two-phase rotation's crash table (docs/reference/witness-operations.md §7.1): a simulated crash (nothing is
 * cleaned up), then a fresh process. Every window ends in one consistent state, without a rollback alarm.
 */
for (const [window, expectAppended, check] of [
  ["after-stage", false, (h) => assert.equal(existsSync(pendingRotationPathFor(h.historyFile)), false)],
  ["after-record", false, (h, w, id, r) => assert.equal(w.latest(id).position, r - 1, "no witness has it")],
  ["after-delivery", true, (h, w, id, r) => assert.equal(w.latest(id).position, r, "the witness holds head r, the file does not")],
  ["after-append", true, (h) => assert.ok(existsSync(pendingOwnerKeyPathFor(h.historyFile)), "the key files were not swapped")],
  ["after-owner-key-swap", true, (h) => assert.ok(existsSync(pendingNextOwnerKeyPathFor(h.historyFile)), "the next key was not moved")],
]) {
  test(`crash window ${window}: recovered on the next open or owner write`, async (t) => {
    const w = await startFakeWitness({ name: `tp-crash-${window}`, seed: 300 + window.length });
    t.after(() => w.close());
    const h = await setup([w], { mode: "sync" });
    const id = h.historyId();
    const r = h.head().position + 1;
    const oldKey = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile));
    const pinBefore = pinOf(h);
    setRotationFaultForTests(window);
    await assert.rejects(h.owner.rotateOwnerKey({ reason: `crash ${window}` }), (e) => e instanceof RotationFault);
    setRotationFaultForTests(undefined);
    check(h, w, id, r);
    // A fresh process: an owner handle opens (settling what it can locally) and writes.
    resetWitnessViews();
    const next = h.open();
    await next.createAgent({ id: "agent:after-crash" });
    await next.flush();
    const state = h.disk();
    assert.equal(state.events[r].type === "OWNER_KEYS_ROTATED", expectAppended, `rotation ${expectAppended ? "completed" : "discarded"}`);
    assert.equal(pendingFiles(h).length, 0, "no record or staged file is left");
    assert.deepEqual(w.latest(id), { hash: state.head.hash, position: state.head.position, canonicalTime: state.head.canonicalTime });
    const keyNow = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile));
    assert.equal(keyNow.keyId !== oldKey.keyId, expectAppended, "the key file holds the key in force");
    if (window === "after-delivery") {
      // Completed by the recovery, which signs nothing: head r carries no new attestation (the pin carried the older one).
      assert.equal(pinBefore.attestation.head.position, r - 1);
      const heads = w.heads(id).map((s) => `${s.statement.head.position} ${s.keyId}`);
      assert.ok(heads.includes(`${r} ${oldKey.keyId}`) && heads.includes(`${r + 1} ${keyNow.keyId}`), heads.join(", "));
    }
    const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
    assert.equal(report.ok, true, report.failures.join("\n"));
    if (!expectAppended) {
      const rotated = await next.rotateOwnerKey();
      assert.equal(rotated.witnesses.accepted.length, 1, "a new rotation works after the discarded one");
    }
  });
}

test("crash after the witness accepted: verify reports the pending rotation (a note, not a rollback) until an owner command appends it", async (t) => {
  const w = await startFakeWitness({ name: "tp-verify-pending", seed: 311 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" });
  setRotationFaultForTests("after-delivery");
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e instanceof RotationFault);
  resetWitnessViews();
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.equal(report.ok, true, report.failures.join("\n"));
  assert.equal(report.remoteWitnessStatus, "OK");
  assert.ok(report.notes.some((n) => n.startsWith("REMOTE_WITNESS_ROTATION_PENDING")), report.notes.join("\n"));
  // Without the record, the same file IS a rollback at the witness (the recovery rests on the record, nothing else).
  renameSync(pendingRotationPathFor(h.historyFile), `${pendingRotationPathFor(h.historyFile)}.away`);
  resetWitnessViews();
  const without = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.equal(without.remoteWitnessStatus, "ROLLBACK");
  renameSync(`${pendingRotationPathFor(h.historyFile)}.away`, pendingRotationPathFor(h.historyFile));
  resetWitnessViews();
  const owner = h.open();
  await owner.flush();
  assert.equal(h.disk().events.at(-1).type, "OWNER_KEYS_ROTATED");
});

// ---------------------------------------------------------------- an attacker and the record

test("a planted or edited prepared-rotation record never makes the owner sign and never lets a rejected event in", async (t) => {
  const w = await startFakeWitness({ name: "tp-planted", seed: 312 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" });
  const path = pendingRotationPathFor(h.historyFile);
  // 1. Garbage: ignored by the writers, removed by the owner's settle.
  writeFileSync(path, "{ not json", { mode: 0o600 });
  await h.owner.createAgent({ id: "agent:planted-1" });
  resetWitnessViews();
  h.open().close();
  assert.equal(existsSync(path), false);
  // 2. A genuine record from an aborted rotation, replayed: it blocks writes only until the owner asks the witness, which
  //    does not hold its head: discarded, nothing appended, no key file changed, nothing signed for it.
  const head = h.head();
  let capture;
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { capture = readFileSync(path); return "drop"; }
    return undefined;
  };
  const aborted = h.open();
  await assert.rejects(aborted.rotateOwnerKey(), (e) => e.detail?.reason === "ROTATION_ABORTED");
  h.net.hook = undefined;
  const keyFile = readFileSync(ownerKeyPathFor(h.historyFile));
  writeFileSync(path, capture, { mode: 0o600 });
  const statementsBefore = w.state.statements.length;
  resetWitnessViews();
  const owner = h.open();
  await owner.createAgent({ id: "agent:planted-2" });
  assert.equal(existsSync(path), false, "discarded");
  assert.equal(h.head().position, head.position + 1);
  assert.equal(h.disk().events.at(-1).type, "AGENT_CREATED");
  assert.deepEqual(readFileSync(ownerKeyPathFor(h.historyFile)), keyFile);
  assert.ok(w.state.statements.slice(statementsBefore).every((s) => s.statement.head.position !== head.position + 1 || s.statement.head.hash === h.disk().eventHistoryHashes[head.position + 1]),
    "no statement for the replayed rotation's head");
  // 3. An edited record (its event re-signed by a stranger key, its head recomputed to match): the replay rules reject the
  //    event, so the record is OBSOLETE: it blocks nothing and is never appended, even when a witness is made to hold that head.
  const record = JSON.parse(capture.toString());
  const stranger = createOwnerKeyFile(join(h.directory, "stranger.json"), "owner:stranger");
  const state = h.disk();
  const forged = await signControlEvent(stranger, { ...record.event, id: "event:forged", timestamp: now(), data: { ownerKeys: record.event.data.ownerKeys } }, h.domain, state.head, "sha256");
  writeFileSync(path, JSON.stringify({ ...record, event: forged, previousHead: state.head }), { mode: 0o600 });
  resetWitnessViews();
  const third = h.open();
  await third.createAgent({ id: "agent:planted-3" });
  assert.equal(h.disk().events.at(-1).type, "AGENT_CREATED");
  assert.equal(h.disk().events.some((event) => event.id === "event:forged"), false);
  resetWitnessViews();
  h.open().close();
  assert.equal(existsSync(path), false, "an obsolete record is removed by the owner's settle");
});

test("an aborted rotation's record, captured and replayed: an edited seal-covered field makes it obsolete; replayed to a witness at r - 1, it is never completed without its staged keys (a detected alarm, not a rotation to a lost key)", async (t) => {
  const w = await startFakeWitness({ name: "tp-replay", seed: 334 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" });
  const id = h.historyId();
  const path = pendingRotationPathFor(h.historyFile);
  let capture;
  h.net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { capture = readFileSync(path); return "drop"; }
    return undefined;
  };
  await assert.rejects(h.owner.rotateOwnerKey(), (e) => e.detail?.reason === "ROTATION_ABORTED");
  h.net.hook = undefined;
  assert.equal(pendingFiles(h).length, 0, "a clean abort: record and staged keys removed");
  const record = JSON.parse(capture.toString());
  // Editing any sealed field (here: claiming nothing was staged) breaks the seal: the record is obsolete, writes proceed.
  writeFileSync(path, JSON.stringify({ ...record, staged: { ownerKey: false, nextKey: false } }), { mode: 0o600 });
  const { judgePendingRotation } = await import("../src/rotation-pending.ts");
  assert.equal(judgePendingRotation(h.disk(), readPendingRotation(path)).status, "OBSOLETE");
  // The genuine record, replayed: its owner-signed statement and event go to the witness (still at r - 1), and it is planted again.
  writeFileSync(path, capture, { mode: 0o600 });
  const replay = await fetch(`${w.url}/v1/histories/${id}/key-events`, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ event: record.event, previousHead: { hash: record.previousHead.hash, position: record.previousHead.position }, eventHead: { hash: record.head.hash, position: record.head.position }, statement: record.statement }) });
  assert.equal(replay.status, 201, "the witness cannot tell a replayed owner-signed rotation from a live one");
  resetWitnessViews();
  const owner = h.open();
  await assert.rejects(owner.createAgent({ id: "agent:after-replay" }), (e) => e.code === "ROLLBACK_DETECTED" && /staged owner key file .* is gone/.test(e.message));
  assert.notEqual(h.disk().events.at(-1).type, "OWNER_KEYS_ROTATED", "never appended: its new owner key is gone");
});

// ---------------------------------------------------------------- commitments and bundles

test("§11.3: a witness learns the genesis commitment from the registration; commitNextKey is a commitment-only rotation it records like any other; a bundle for each key event", async (t) => {
  const w = await startFakeWitness({ name: "tp-commit", seed: 313 });
  t.after(() => w.close());
  // Creation: the genesis carries the commitment, so registering the history is enough (no key event, no bundle).
  const h = await setup([w], {}, 0);
  const id = h.historyId();
  assert.equal(log(w, id).some((line) => line.startsWith("ROTATED")), false, log(w, id).join(" | "));
  const epoch0 = w.histories.get(id).epochs[0];
  assert.ok(epoch0.nextKeyDigests !== undefined);
  assert.deepEqual(epoch0.nextKeyDigests, h.disk().ownerKeyEpochs[0].nextKeyDigests);
  assert.deepEqual(epoch0.nextKeyDigests, h.disk().events[0].data.nextKeyDigests);
  const info = await (await fetch(`${w.url}/v1/histories/${id}`)).json();
  assert.deepEqual(info.epochs[0].nextKeyDigests, epoch0.nextKeyDigests, "the wire serves the commitment");
  assert.deepEqual(await h.owner.exportKeyEvents(), [], "no owner key event yet");
  // A history without a commitment: commitNextKey records a commitment-only rotation (two-phase: the witness first).
  const bare = await setup([w], { mode: "async" }, 1, { nextKey: false });
  const bareId = bare.historyId();
  assert.equal(w.histories.get(bareId).epochs[0].nextKeyDigests, undefined);
  const committed = await bare.owner.commitNextKey();
  assert.equal(committed.emergency, false);
  assert.deepEqual(committed.witnesses.accepted, [w.url]);
  const epochs = w.histories.get(bareId).epochs;
  assert.equal(epochs.length, 2);
  assert.deepEqual(epochs[1].keys, epochs[0].keys, "the owner keys are unchanged");
  assert.deepEqual(epochs[1].nextKeyDigests, committed.nextKeyDigests);
  assert.equal(epochs[1].fromPosition, committed.head.position + 1);
  const bundle = JSON.parse(readFileSync(committed.bundle, "utf8"));
  assert.equal(bundle.event.type, "OWNER_KEYS_ROTATED");
  assert.equal(tp.validateKeyEventBundle(bundle), null);
  // export-key-events regenerates every bundle (the rotation's too, with the retired key's statement).
  const rotated = await bare.owner.rotateOwnerKey();
  assert.equal(rotated.preRotated, true);
  const exported = await bare.owner.exportKeyEvents();
  assert.deepEqual(exported.map((e) => [e.kind, e.position]), [["ROTATED", committed.head.position], ["ROTATED", rotated.head.position]]);
  assert.ok(exported.every((e) => e.error === undefined && existsSync(e.path)));
  assert.deepEqual((await bare.owner.exportKeyEvents({ since: rotated.head.position })).map((e) => e.position), [rotated.head.position]);
});

test("§11.3: a witness cut off during an emergency rotation takes the bundle through the admin route, then the owner continues", async (t) => {
  const a = await startFakeWitness({ name: "tp-bundle-a", seed: 314 }), b = await startFakeWitness({ name: "tp-bundle-b", seed: 315 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = await setup([a, b], { mode: "sync" });
  const id = h.historyId();
  let cut = true;
  h.net.hook = (url) => (cut && url.origin === new URL(b.url).origin ? "drop" : undefined);
  const rotated = await h.owner.rotateOwnerKey({ emergency: true });
  const bundle = JSON.parse(readFileSync(rotated.bundle, "utf8"));
  const imported = await fetch(`${b.url}/v1/admin/key-events`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bundle) });
  assert.equal(imported.status, 201, await imported.clone().text());
  assert.deepEqual(log(b, id).slice(-2).map((line) => line.split(" ")[0]), ["HEAD", "ROTATED"]);
  const again = await fetch(`${b.url}/v1/admin/key-events`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bundle) });
  assert.equal(again.status, 200, "idempotent");
  cut = false;
  await h.owner.createAgent({ id: "agent:after" });
  await h.owner.flush();
  assert.deepEqual(b.latest(id), a.latest(id));
  assert.equal(h.owner.witnessStatus().rotationIncomplete, false);
});

// ---------------------------------------------------------------- supersede (§11.4)

/** An emergency, pre-rotated rotation while the witness is down, and an attacker with the leaked old key who pushes a head there. */
async function leakedKeyAttack(t, { name, seed, attackerPosition, options = {}, rotation = {} }) {
  const w = await startFakeWitness({ name, seed });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" }, 2, options);
  const id = h.historyId();
  const leaked = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile));
  w.down = true;
  const rotated = await h.owner.rotateOwnerKey({ emergency: true, reason: "the owner key leaked", ...rotation });
  h.owner.close();
  w.down = false;
  const last = w.latest(id);
  const state = h.disk();
  const forgedHead = { hash: `0x${"ab".repeat(32)}`, position: attackerPosition(last, rotated.head.position), canonicalTime: last.canonicalTime + 1 };
  const bogus = await tp.signHeadStatement(leaked, { version: tp.HEAD_STATEMENT_VERSION, historyId: id, domain: state.genesis.domain, head: forgedHead, previous: { hash: last.hash, position: last.position } });
  const reply = await fetch(`${w.url}/v1/histories/${id}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bogus) });
  assert.equal(reply.status, 201, "the witness has not recorded the rotation: the retired key still counts there (M2)");
  return { w, h, id, rotated, last, bogus, forgedHead };
}

for (const [label, attackerPosition] of [["past the rotation", (last, r) => r + 3], ["at a position ≤ r", (last) => last.position + 1]]) {
  test(`§11.4 supersede: a leaked old key's head ${label} is overridden by the owner's pre-rotated rotation; verify notes REMOTE_WITNESS_SUPERSEDED`, async (tc) => {
    const { w, h, id, rotated, last, bogus } = await leakedKeyAttack(tc, { name: `tp-sup-${label.length}`, seed: 320 + label.length, attackerPosition });
    assert.equal(rotated.preRotated, true);
    resetWitnessViews();
    const owner = h.open();
    await owner.createAgent({ id: "agent:after" });
    await owner.flush();
    const entries = w.entries.filter((e) => e.historyId === id);
    const superseded = entries.find((e) => e.kind === "SUPERSEDED");
    assert.ok(superseded, log(w, id).join(" | "));
    assert.equal(superseded.chain.statement.previous.position, last.position, "the chain resumes from the last good head");
    assert.deepEqual([superseded.supersededLatest.position, superseded.supersededCount], [bogus.statement.head.position, 1]);
    assert.deepEqual(w.latest(id), (({ hash, position, canonicalTime }) => ({ hash, position, canonicalTime }))(h.head()));
    assert.equal(w.histories.get(id).supersedes, 1);
    const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
    assert.equal(report.ok, true, report.failures.join("\n"));
    assert.ok(report.notes.some((n) => n.startsWith("REMOTE_WITNESS_SUPERSEDED 1") && n.includes("the old key was probably compromised")), report.notes.join("\n"));
    assert.equal(report.remoteWitnesses[0].supersedes, 1);
    // The superseded head never counts again: resubmitted, it is 409 SUPERSEDED where the old key is still valid (≤ r),
    // SIGNATURE_INVALID past the rotation the witness now records.
    const resubmitted = await fetch(`${w.url}/v1/histories/${id}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(bogus) });
    const answer = await resubmitted.json();
    if (bogus.statement.head.position <= rotated.head.position) assert.deepEqual([resubmitted.status, answer.error.code], [409, "SUPERSEDED"]);
    else assert.deepEqual([resubmitted.status, answer.error.code], [400, "SIGNATURE_INVALID"]);
  });
}

test("§11.4: a rotation that is not pre-rotated cannot supersede: the conflict fails closed (ROLLBACK_DETECTED)", async (tc) => {
  const { h } = await leakedKeyAttack(tc, { name: "tp-sup-plain", seed: 330, attackerPosition: (last, r) => r + 2, options: { nextKey: false } });
  resetWitnessViews();
  const owner = h.open();
  await assert.rejects(owner.createAgent({ id: "agent:after" }), (e) => e.code === "ROLLBACK_DETECTED" && /not pre-rotated/.test(e.message));
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.equal(report.remoteWitnessStatus, "ROLLBACK");
  assert.ok(report.notes.some((n) => n.startsWith("NO_NEXT_KEY_COMMITMENT")) === false, "the new epoch did commit");
});

test("§11.4: without a known last good head (no receipt in the process or the side file) the conflict fails closed", async (tc) => {
  const { h, w } = await leakedKeyAttack(tc, { name: "tp-sup-noL", seed: 331, attackerPosition: (last, r) => r + 2 });
  const path = witnessStatePathFor(h.historyFile);
  const doc = JSON.parse(readFileSync(path, "utf8"));
  for (const entry of Object.values(doc.witnesses)) delete entry.held;
  writeFileSync(path, JSON.stringify(doc), { mode: 0o600 });
  resetWitnessViews();
  const owner = h.open();
  await assert.rejects(owner.createAgent({ id: "agent:after" }), (e) => e.code === "ROLLBACK_DETECTED" && /knows no head the witness held/.test(e.message));
  assert.equal(w.entries.some((e) => e.kind === "SUPERSEDED"), false);
});

test("verify recommends a next-key commitment while the owner keys in force have none (the M2 residual)", async (t) => {
  const w = await startFakeWitness({ name: "tp-nocommit", seed: 332 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" }, 1, { nextKey: false });
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.ok(report.notes.some((n) => n.startsWith("NO_NEXT_KEY_COMMITMENT")), report.notes.join("\n"));
  await h.owner.commitNextKey();
  const after = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.ok(!after.notes.some((n) => n.startsWith("NO_NEXT_KEY_COMMITMENT")));
});

test("readWitnessState keeps the last good head's receipt (held) of each witness", async (t) => {
  const w = await startFakeWitness({ name: "tp-held", seed: 333 });
  t.after(() => w.close());
  const h = await setup([w], { mode: "sync" }, 1);
  const doc = readWitnessState(witnessStatePathFor(h.historyFile));
  const held = doc.witnesses[w.origin].held;
  assert.equal(held.entry.kind, "HEAD");
  assert.equal(held.entry.signedStatement.statement.head.position, h.head().position);
  assert.equal(tp.verifyWitnessReceipt(held, [w.verifierKey]).ok, true);
});

for (const operation of ["rotate-key", "commit-next-key", "recover"]) {
  test(`a witnessed ${operation} resumes the exact sealed batch, including its signed dispositions`, async t => {
    const witness = await startFakeWitness({ name: "sealed-rotation", seed: 601 });
    t.after(() => witness.close());
    const dir = tracked(mkdtempSync(join(tmpdir(), "sealed-rotation-")));
    const historyFile = join(dir, "history.jsonl");
    const options = { historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops", now,
      witness: policyOf([witness], { mode: "sync", fetch: network().fetch }) };
    const recovery = operation === "recover";
    const owner = await createLocalOwnerDefault({ ...options, nextKey: operation !== "commit-next-key",
      ...(recovery ? { ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } : {}) });
    t.after(() => owner.close());
    await owner.flush();
    const base = readFileSync(historyFile);
    const originalSigner = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
    const disposition = { intentId: "a".repeat(32), path: recovery ? "owner recover" : `owner ${operation} --reset-policy`, reason: "scheduled key change",
      noticeId: "fixture/1", noticeSha256: "0x" + "a".repeat(64),
      intentAt: now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
    const ds = [disposition];
    let apply = () => owner.rotateOwnerKey({ resetPolicy: true });
    if (operation === "commit-next-key") apply = () => owner.commitNextKey({ resetPolicy: true });
    if (recovery) {
      const { generateKeyPair, loadNextOwnerKeyFile } = await import("../src/index.ts");
      const revealed = loadNextOwnerKeyFile(nextOwnerKeyPathFor(historyFile));
      const next = generateKeyPair("ed25519", "next:fresh");
      ds.push({ ...disposition, path: "owner recover --reset-policy", intentId: "b".repeat(32) });
      apply = () => owner.recoverOwnerKeys({ revealed: [revealed], nextPublicKeys: [next.credential], resetPolicy: true });
    }
    setRotationFaultForTests("after-delivery");
    await assert.rejects(owner.withDisposition(ds, apply), e => e instanceof RotationFault);
    assert.deepEqual(readFileSync(historyFile), base);
    const record = readPendingRotation(pendingRotationPathFor(historyFile));
    assert.equal(record.version, "irontrellis-pending-rotation/3");
    const physical = statSync(historyFile, { bigint: true });
    assert.deepEqual(record.source, { device: physical.dev.toString(), inode: physical.ino.toString(), birthtimeNs: physical.birthtimeNs.toString(),
      bytes: base.length, sha256: "0x" + createHash("sha256").update(base).digest("hex") });
    assert.deepEqual(record.dispositions.map(e => e.type), ds.map(() => "OVERRIDE_DISPOSITION_RECORDED"));
    assert.deepEqual(record.dispositions[0].data.coveredEventIds, [record.event.id]);
    assert.equal(record.finalHead.position, record.head.position + ds.length);
    assert.equal(record.statement.statement.head.hash, record.head.hash);
    resetWitnessViews();
    const originalFile = openSync(historyFile, "r");
    try {
      const resumed = openLocalOwnerDefault(options);
      t.after(() => resumed.close());
      await resumed.flush();
      assert.ok(readFileSync(originalFile).equals(base), "a reader holding the original file still sees the sealed base");
    } finally {
      closeSync(originalFile);
    }
    const reader = openHistoryStoreStrict(historyFile, { inspect: true, witness: false });
    try {
      const state = reader.state();
      assert.equal(state.eventHistoryHashes[record.finalHead.position], record.finalHead.hash);
      assert.deepEqual(state.events.slice(record.head.position, record.finalHead.position + 1), [record.event, ...record.dispositions]);
      for (const d of ds) assert.equal(state.overrideDispositions.get(d.intentId).path, d.path);
      assert.equal(judgeRotation(state, record).status, "RECORDED");
      for (const [index, head] of record.dispositionHeads.entries()) {
        assert.equal(head.position, record.head.position + index + 1);
        assert.equal(head.hash, state.eventHistoryHashes[head.position]);
      }
      if (operation === "rotate-key") {
        // Read an actual v2 shape with the epoch's genuine fixture signature.
        const { source, publication, dispositionHeads, seal, ...oldFields } = record;
        const oldRecord = { ...oldFields, version: "irontrellis-pending-rotation/2" };
        const oldFile = join(dir, "older-record.json");
        writePendingRotation(oldFile, { ...oldRecord, seal: { keyId: originalSigner.keyId, scheme: originalSigner.scheme,
          signature: await originalSigner.signHash(pendingRotationSealHash(oldRecord)) } });
        const fromDisk = readPendingRotation(oldFile);
        assert.equal(fromDisk.source, undefined);
        assert.equal(judgeRotation(state, fromDisk).status, "RECORDED");
      }
      const otherFile = { ...record, source: { ...record.source, inode: "0" } };
      assert.equal(judgeRotation(state, otherFile).status, "OBSOLETE");
      const missingSignature = { ...record, seal: { ...record.seal, signature: "" } };
      const invalid = judgeRotation(state, missingSignature);
      assert.equal(invalid.status, "OBSOLETE");
      assert.match(invalid.reason, /seal does not verify/);
    } finally { reader.close(); }
  });
}

test("a genuine older pending record on a disposition-capable history stays available for reconciliation", async t => {
  const witness = await startFakeWitness({ name: "legacy-pending", seed: 602 });
  t.after(() => witness.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "legacy-pending-")));
  const historyFile = join(dir, "history.jsonl"), path = pendingRotationPathFor(historyFile);
  const options = { historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops", now,
    witness: policyOf([witness], { mode: "sync", fetch: network().fetch }) };
  const owner = await createLocalOwnerDefault(options);
  t.after(() => owner.close());
  await owner.flush();
  const before = readFileSync(historyFile);
  const signer = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
  setRotationFaultForTests("after-record");
  await assert.rejects(owner.rotateOwnerKey(), e => e instanceof RotationFault);
  // Write the original signed v1 shape using this fixture's owner signer, as the older writer did.
  const { version, seal, finalHead, dispositions, ...fields } = readPendingRotation(path);
  assert.equal(version, "irontrellis-pending-rotation/2");
  const original = { ...fields, version: "irontrellis-pending-rotation/1" };
  writePendingRotation(path, { ...original, seal: { keyId: signer.keyId, scheme: signer.scheme,
    signature: await signer.signHash(pendingRotationSealHash(original)) } });
  const saved = readFileSync(path);
  const reader = openHistoryStoreStrict(historyFile, { inspect: true, witness: false });
  try {
    const record = readPendingRotation(path), state = reader.state();
    assert.equal(judgeRotation(state, record).status, "OUTSTANDING");
    assert.throws(() => pendingRotationBatch(state, record), error => error.detail?.reason === "ROTATION_BATCH_UNKNOWN");
  } finally { reader.close(); }
  resetWitnessViews();
  const resumed = openLocalOwnerDefault(options);
  t.after(() => resumed.close());
  await assert.rejects(resumed.createAgent({ id: "queued" }), e => e.detail?.reason === "ROTATION_PENDING");
  assert.deepEqual(readFileSync(path), saved);
  assert.deepEqual(readFileSync(historyFile), before);
});

test("a witnessed rotation exposes only the original or complete batch when its writer dies", async t => {
  const witness = await startFakeWitness({ name: "atomic-publication", seed: 808 });
  t.after(() => witness.close());
  const worker = fileURLToPath(new URL("./rotation-publication-worker.mjs", import.meta.url));
  const cuts = [["rotation-private-line", 1, false], ["rotation-private-line", 2, false],
    ["rotation-publication-verified", 1, false], ["rotation-publication-armed", 1, false], ["rotation-publication-complete", 1, false],
    ["rotation-publication-replaced", 1, true], ["rotation-publication-synced", 1, true], ["rotation-publication-replayed", 1, true]];
  for (const [cut, occurrence, published] of cuts) {
    await t.test(cut + " " + occurrence, async () => {
      const dir = tracked(mkdtempSync(join(tmpdir(), "atomic-rotation-")));
      const historyFile = join(dir, "history.jsonl");
      const options = { historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops",
        witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } };
      const owner = await createLocalOwnerDefault({ ...options, nextKey: false, now: Date.now });
      try { await owner.flush(); } finally { owner.close(); }
      const base = readFileSync(historyFile), original = openSync(historyFile, "r");
      const reader = openHistoryStoreStrict(historyFile, { witness: false });
      try {
        const prior = reader.head();
        const child = spawn(process.execPath, [worker, JSON.stringify(options), cut, String(occurrence)], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...windowsApprovalEnv(dir) } });
        let output = "";
        child.stdout.on("data", chunk => { output += chunk; });
        child.stderr.on("data", chunk => { output += chunk; });
        const terminal = await new Promise((resolve, reject) => {
          child.on("error", reject);
          child.on("close", (status, signal) => resolve({ status, signal }));
        });
        assert.match(output, new RegExp("CUT " + cut), output);
        assert.ok(terminal.signal === "SIGKILL" || terminal.status === 1, JSON.stringify(terminal));
        assert.deepEqual(readFileSync(original), base, "reader holding the original descriptor always retains all original bytes");
        const onDisk = readFileSync(historyFile);
        const reopened = openHistoryStoreStrict(historyFile, { witness: false });
        try {
          if (published) {
            const record = readPendingRotation(pendingRotationPathFor(historyFile));
            assert.deepEqual(onDisk.subarray(0, base.length), base);
            assert.deepEqual(reader.head(), record.finalHead);
            assert.deepEqual(reopened.head(), record.finalHead);
            assert.deepEqual(reopened.state().events.slice(prior.position + 1), [record.event, ...record.dispositions]);
          } else {
            assert.deepEqual(onDisk, base);
            assert.deepEqual(reader.head(), prior);
            assert.deepEqual(reopened.head(), prior);
            const stage = readdirSync(dir).find(file => file.includes(".rotation.pending.json.publish-"));
            assert.ok(stage);
            assert.throws(() => openHistoryStoreStrict(join(dir, stage), { inspect: true }), error => error.detail?.reason === "ROTATION_PRIVATE_FILE");
            if (cut !== "rotation-publication-complete") assert.equal(readFileSync(join(dir, stage))[0], 0);
          }
        } finally { reopened.close(); }
        if (cut.startsWith("rotation-publication-")) {
          const sealed = readPendingRotation(pendingRotationPathFor(historyFile));
          const submissions = () => witness.state.requests.filter(route => route.startsWith("POST ") && route.endsWith("/key-events")).length;
          const before = submissions();
          const resumed = openLocalOwnerDefault({ ...options, now: Date.now });
          try { await resumed.flush(); } finally { resumed.close(); }
          assert.deepEqual(reader.head(), sealed.finalHead);
          assert.equal(submissions(), before);
          assert.equal(readdirSync(dir).some(file => file.includes(".rotation.pending.json.publish-")), false);
        }
      } finally { closeSync(original); reader.close(); }
    });
  }
});

test("repair resumes the withheld private rotation after interruption and leaves public authority fenced", async t => {
  const { quarantineRotationBatch, repairRotationBatch, withRotationRepairCustody } = await import("../src/store.ts");
  const { rotationPublicationPath } = await import("../src/rotation-pending.ts");
  const witness = await startFakeWitness({ name: "private-repair", seed: 812 });
  t.after(() => witness.close());
  // The real path: the store names the withheld private copy from its canonical pending path (rotationPublicationPath hashes
  // it with the event id; the sealed record carries no path, by design), and macOS /tmp is a link to /private/tmp.
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "private-rotation-repair-")));
  const historyFile = join(dir, "history.jsonl");
  const options = { historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops", nextKey: false,
    witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } };
  const owner = await createLocalOwnerDefault({ ...options, now: Date.now });
  let staleReopen;
  await withRotationRepairCustody(historyFile, async reopen => {
    staleReopen = reopen;
    const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
      noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(),
      operator: { osUser: "ops", uid: 501, host: "fixture" } };
    try {
      await owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync" });
      await owner.flush();
      setRotationFaultForTests("after-delivery");
      await assert.rejects(owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true })), e => e instanceof RotationFault);
    } finally { owner.close(); }
    const base = readFileSync(historyFile);
    const pending = pendingRotationPathFor(historyFile);
    const sealed = readFileSync(pending);
    const record = readPendingRotation(pending);
    const stage = rotationPublicationPath(pending, record.event.id);
    const complete = readFileSync(stage);
    assert.equal(complete[0], 0);
    const held = openHistoryStoreStrict(historyFile, { witness: false });
    t.after(() => held.close());
    const prefix = complete.subarray(0, base.length + 7);
    truncateSync(stage, prefix.length);
    assert.throws(() => repairRotationBatch(historyFile), e => e.detail?.reason === "ROTATION_NOT_QUARANTINED");
    const marker = quarantineRotationBatch(historyFile);
    const fence = readFileSync(marker);
    const requests = witness.state.requests.length;
    renameSync(stage, stage + ".armed");
    try {
      assert.throws(() => repairRotationBatch(historyFile), e => e.detail?.reason === "ROTATION_PRIOR_USE_UNKNOWN");
    } finally { renameSync(stage + ".armed", stage); }
    const divergent = Buffer.from(prefix);
    divergent[divergent.length - 1] ^= 1;
    writeFileSync(stage, divergent);
    assert.throws(() => repairRotationBatch(historyFile), e => e.detail?.reason === "ROTATION_BATCH_BYTES_CHANGED");
    assert.deepEqual(readFileSync(stage), divergent);
    const usable = Buffer.from(prefix);
    usable[0] = base[0];
    writeFileSync(stage, usable);
    assert.throws(() => repairRotationBatch(historyFile), e => e.detail?.reason === "ROTATION_PRIOR_USE_UNKNOWN");
    assert.deepEqual(readFileSync(stage), usable);
    writeFileSync(stage, prefix);
    const worker = fileURLToPath(new URL("./rotation-publication-worker.mjs", import.meta.url));
    const child = spawn(process.execPath, [worker, JSON.stringify({ historyFile }), "rotation-repair-record", "1"], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...windowsApprovalEnv(dirname(historyFile)) } });
    let output = "";
    child.stdout.on("data", chunk => { output += chunk; });
    child.stderr.on("data", chunk => { output += chunk; });
    const exit = await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code, signal) => resolve({ code, signal }));
    });
    assert.match(output, /CUT rotation-repair-record/, output);
    // f24 (Windows, H10 as f21 settled it): a killed process reports no signal there, only a non-zero exit.
    if (process.platform === "win32") assert.ok(exit.signal === "SIGKILL" || (exit.signal === null && exit.code !== 0), JSON.stringify(exit));
    else assert.equal(exit.signal, "SIGKILL");
    const interrupted = readFileSync(stage);
    assert.ok(interrupted.length > prefix.length && interrupted.length < complete.length);
    assert.deepEqual(interrupted, complete.subarray(0, interrupted.length));
    const result = repairRotationBatch(historyFile);
    assert.deepEqual(result, { status: "PRIVATE_COPY_VERIFIED", appendedBytes: complete.length - interrupted.length,
      finalHead: record.finalHead, quarantined: true });
    assert.deepEqual(readFileSync(stage), complete);
    assert.equal(repairRotationBatch(historyFile).appendedBytes, 0);
    assert.deepEqual(readFileSync(historyFile), base);
    assert.deepEqual(readFileSync(pending), sealed);
    assert.deepEqual(readFileSync(marker), fence);
    assert.throws(() => openHistoryStoreStrict(historyFile), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
    assert.equal(witness.state.requests.length, requests);
    await t.test("a new process cannot adopt a repaired private copy and its intact seal", async () => {
      const source = new URL("../src/store.ts", import.meta.url).href;
      const child = spawn(process.execPath, ["--input-type=module", "-e",
        `import { withRotationRepairCustody } from ${JSON.stringify(source)};
         try { await withRotationRepairCustody(process.argv[1], reopen => reopen()); }
         catch (error) { console.log(error.detail?.reason); process.exitCode = 1; }`, historyFile],
        { stdio: ["ignore", "pipe", "pipe"] });
      let output = "";
      child.stdout.on("data", chunk => { output += chunk; });
      child.stderr.on("data", chunk => { output += chunk; });
      const code = await new Promise((resolve, reject) => { child.once("error", reject); child.once("close", resolve); });
      assert.equal(code, 1, output);
      assert.match(output, /ROTATION_PRIOR_USE_UNKNOWN/);
      assert.deepEqual(readFileSync(historyFile), base);
      assert.deepEqual(readFileSync(marker), fence);
      assert.deepEqual(readFileSync(pending), sealed);
    });
    await t.test("a missing fresh witness confirmation leaves the repaired copy quarantined", async () => {
      witness.state.latestNote = "strip";
      try {
        await assert.rejects(reopen(), e => e.detail?.reason === "ROTATION_WITNESS_UNCONFIRMED");
      } finally { witness.state.latestNote = undefined; }
      assert.deepEqual(readFileSync(historyFile), base);
      assert.deepEqual(readFileSync(stage), complete);
      assert.deepEqual(readFileSync(marker), fence);
      assert.deepEqual(readFileSync(pending), sealed);
      assert.throws(() => held.head(), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
    });
    await t.test("explicit reopening publishes the repaired rotation and its verified final pin", async () => {
      const originalFd = openSync(historyFile, "r");
      const writes = () => witness.state.requests.filter(r => r.startsWith("POST ")).length;
      const before = writes();
      try {
        assert.throws(() => held.head(), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
        const { setStoreCutHookForTests } = await import("#test-seams");
        const observed = [];
        setStoreCutHookForTests(point => {
          if (point === "rotation-publication-replayed" || point === "pin-directory-synced") {
            assert.throws(() => held.head(), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
            assert.throws(() => openHistoryStoreStrict(historyFile), e => e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
            observed.push(point);
          }
        });
        let released;
        try { released = await reopen(); }
        finally { setStoreCutHookForTests(undefined); }
        assert.deepEqual(observed, ["rotation-publication-replayed", "pin-directory-synced"]);
        assert.equal(released.status, "REOPENED");
        assert.deepEqual(released.finalHead, record.finalHead);
        assert.deepEqual(readFileSync(originalFd), base);
        const published = Buffer.from(complete);
        published[0] = base[0];
        assert.deepEqual(readFileSync(historyFile), published);
        assert.equal(existsSync(marker), false);
        assert.deepEqual(readFileSync(pending), sealed);
        assert.deepEqual(held.head(), record.finalHead);
        const fresh = openHistoryStoreStrict(historyFile, { witness: false });
        try {
          assert.deepEqual(fresh.head(), record.finalHead);
          assert.ok(fresh.verify().ok);
          assert.equal(fresh.verify().pinnedHeadStatus, "MATCHES");
        } finally { fresh.close(); }
        assert.equal(writes(), before);
        t.diagnostic(JSON.stringify({
          case: "supervised-private-rotation", originalHead: record.previousHead, witnessedHead: record.head,
          dispositionHeads: record.dispositionHeads, finalHead: released.finalHead, pinned: "MATCHES",
          restoredSuffixBytes: result.appendedBytes, pendingSha256: createHash("sha256").update(sealed).digest("hex"),
          publicationSha256: createHash("sha256").update(published).digest("hex"), fencedAt: observed, witnessPosts: writes() - before,
        }));
        const resumed = openLocalOwnerDefault({ ...options, now: Date.now });
        try { await resumed.flush(); } finally { resumed.close(); }
        assert.equal(existsSync(pending), false);
        assert.deepEqual(held.head(), record.finalHead);
      } finally { closeSync(originalFd); }
    });
  });
  await assert.rejects(staleReopen(), e => e.detail?.reason === "ROTATION_PRIOR_USE_UNKNOWN");
  await withRotationRepairCustody(historyFile, async lateReopen => {
    await assert.rejects(lateReopen(), e => e.detail?.reason === "ROTATION_PRIOR_USE_UNKNOWN");
  });
});

test("a post-replacement I/O failure retains the sealed evidence and fences fresh and held readers", async t => {
  const { setStoreCutHookForTests } = await import("#test-seams");
  const witness = await startFakeWitness({ name: "rotation-publish-io", seed: 811 });
  t.after(() => witness.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "rotation-readback-")));
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwnerDefault({ historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops",
    nextKey: false, now: Date.now, witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } });
  t.after(() => owner.close());
  await owner.flush();
  const reader = openHistoryStoreStrict(historyFile, { witness: false });
  t.after(() => reader.close());
  const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
    noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(),
    operator: { osUser: "ops", uid: 501, host: "fixture" } };
  const pending = pendingRotationPathFor(historyFile);
  let sealed;
  setStoreCutHookForTests(point => {
    if (point === "rotation-publication-replaced") {
      sealed = readFileSync(pending);
      throw Object.assign(new Error("simulated post-replacement I/O failure"), { code: "EIO" });
    }
  });
  try {
    await assert.rejects(owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true })), e => e.code === "READ_UNAVAILABLE" && e.detail?.reason === "ROTATION_BATCH_INCOMPLETE");
  } finally { setStoreCutHookForTests(undefined); }
  assert.ok(sealed);
  assert.ok(existsSync(historyFile + ".rotation.incomplete"), "the uncertain publication must be quarantined before returning");
  const fenced = error => error.detail?.reason === "ROTATION_BATCH_INCOMPLETE";
  assert.throws(() => reader.head(), fenced);
  assert.throws(() => openHistoryStoreStrict(historyFile), fenced);
  const { inspectRotationBatch } = await import("../src/store.ts");
  assert.equal(inspectRotationBatch(historyFile).status, "COMPLETE_BATCH");
  assert.deepEqual(readFileSync(pending), sealed);
});

for (const replacement of [false, true]) {
  const kind = replacement ? "owner rotation" : "commitment";
  test(`directory ${kind} reconciles the sealed approvals after witness acceptance and deadline expiry`, async t => {
    const { authorizeControlEvent, noticeForPath, noticeSha256, loadNextOwnerKeyFile, ownerKeyDigest } = await import("../src/index.ts");
    const witness = await startFakeWitness({ name: "directory-commitment", seed: 817 });
    t.after(() => witness.close());
    const dir = tracked(mkdtempSync(join(tmpdir(), "directory-commitment-")));
    const historyFile = join(dir, "history.jsonl"), second = createOwnerKeyFile(join(dir, "second.json"), "owner:2");
    const options = { historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops", now,
      witness: policyOf([witness], { mode: "sync" }) };
    const setupOwner = await createLocalOwnerDefault({ ...options, nextKey: replacement,
      coOwnerKeys: [{ keyId: second.keyId, scheme: second.scheme, credential: second.credential }] });
    await setupOwner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
    await setupOwner.flush();
    setupOwner.close();
    const promoted = replacement ? loadNextOwnerKeyFile(nextOwnerKeyPathFor(historyFile)) : undefined;
    // On Windows the real publication helper's approval reads and checks (each a PowerShell start) come before the fault point,
    // so 2.2 s can pass before it is reached (Windows re-run: 'The co-signing deadline passed'); the deadline is longer there.
    const deadline = Date.now() + (process.platform === "win32" ? 12000 : 2200), requests = [];
    const authorize = Object.assign(async prepared => {
      requests.push(prepared.operation);
      return [await authorizeControlEvent(second, prepared)];
    }, { operationDeadline: deadline });
    const handle = openLocalOwnerDefault({ ...options, authorize });
    t.after(() => handle.close());
    const base = readFileSync(historyFile), path = replacement ? "owner rotate-key --reset-policy" : "owner commit-next-key --reset-policy", notice = noticeForPath(path);
    const disposition = { path, intentId: "c".repeat(32), reason: "Approve the first next key", noticeId: notice.noticeId,
      noticeSha256: noticeSha256(notice.text), intentAt: now(), operator: { osUser: "fixture", uid: null, host: null } };
    setRotationFaultForTests("after-delivery");
    try {
      await assert.rejects(handle.withDisposition(disposition, () => {
        const rotation = { resetPolicy: true, reason: disposition.reason };
        return replacement ? handle.rotateOwnerKey(rotation) : handle.commitNextKey(rotation);
      }), e => e instanceof RotationFault);
    } finally { setRotationFaultForTests(undefined); }
    assert.deepEqual(readFileSync(historyFile), base);
    assert.equal(requests.length, 1);
    const record = readPendingRotation(pendingRotationPathFor(historyFile));
    assert.deepEqual(record.directory, { operationId: requests[0].operationId, deadline, witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] });
    assert.equal(record.head.hash, witness.latest(record.historyId).hash);
    assert.deepEqual(record.dispositions.map(d => d.data.path), [path]);
    const deliveries = () => witness.state.keyEventsReceived.filter(body => body.event.id === record.event.id).length;
    assert.equal(deliveries(), 1);
    await new Promise(resolve => setTimeout(resolve, Math.max(0, deadline - Date.now()) + 5));
    resetWitnessViews();
    const resumed = openLocalOwnerDefault(options);
    try { await resumed.flush(); } finally { resumed.close(); }
    const reader = openHistoryStoreStrict(historyFile, { inspect: true, witness: false });
    try {
      assert.deepEqual(reader.state().events.slice(record.head.position), [record.event, ...record.dispositions]);
      assert.deepEqual(reader.head(), record.finalHead);
      assert.equal(judgeRotation(reader.state(), record).status, "RECORDED");
    } finally { reader.close(); }
    if (promoted) {
      const { loadOwnerKeyFile, ownerKeyPathFor } = await import("../src/index.ts");
      const incoming = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
      assert.equal(incoming.credential, promoted.credential);
      assert.equal(record.event.data.nextKeyAuthorizations[0].keyId, incoming.keyId);
      assert.equal(record.dispositions[0].data.controlAuthorization.keyId, incoming.keyId);
    }
    assert.equal(deliveries(), 1);
    assert.equal(existsSync(pendingRotationPathFor(historyFile)), false);
    assert.deepEqual(record.nextKeyDigests, [ownerKeyDigest(loadNextOwnerKeyFile(nextOwnerKeyPathFor(historyFile)))]);
  });
}

for (const mode of ["local", "additional", "remote proof"]) test(mode === "remote proof" ? "remote possession proof survives witness restart after expiry" : mode === "additional" ? "remote recovery rotation approval survives witness restart after expiry" :
  "recovered disposition approvals survive witness acceptance and local restart after expiry", async t => {
  const { authorizeControlEvent, noticeForPath, noticeSha256, loadNextOwnerKeyFile, generateKeyPair } = await import("../src/index.ts");
  const witness = await startFakeWitness({ name: "recovered-dispositions", seed: 823 });
  t.after(() => witness.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "recovered-dispositions-"))), historyFile = join(dir, "history.jsonl");
  const second = createOwnerKeyFile(join(dir, "second.json"), "owner:2");
  const options = { historyFile, domain: createLocalDomainDefault(), owner: "ops", controller: "ops", now,
    witness: policyOf([witness], { mode: "sync" }) };
  const remoteRotation = mode !== "local";
  const coOwners = [second];
  if (remoteRotation) coOwners.push(createOwnerKeyFile(join(dir, "third.json"), "owner:3"));
  const setup = await createLocalOwnerDefault({ ...options, nextKey: true,
    coOwnerKeys: coOwners.map(({ keyId, scheme, credential }) => ({ keyId, scheme, credential })) });
  await setup.rotateOwnerPolicy({ ownerPolicy: { threshold: remoteRotation ? 3 : 2, recovery: "COMMITTED_NEXT_KEYS" } });
  await setup.flush();
  setup.close();
  const base = readFileSync(historyFile);
  const revealed = { ...loadNextOwnerKeyFile(nextOwnerKeyPathFor(historyFile)), keyId: "recovered:4" };
  const path = "owner recover", notice = noticeForPath(path);
  const disposition = { path, intentId: "d".repeat(32), reason: "Restore ownership", noticeId: notice.noticeId,
    noticeSha256: noticeSha256(notice.text), intentAt: now(), operator: { osUser: "fixture", uid: null, host: null } };
  // MR-444 (as MR-301 for the tests above): on Windows the publication helper's approval reads and checks (each a PowerShell
  // start) run before checkBeforePublication, so 2.5 s can pass first (gate69 R4, itagent: 'The co-signing deadline passed');
  // the deadline is longer there.
  const deadline = Date.now() + (process.platform === "win32" ? 12000 : 2500), requests = [];
  const authorize = Object.assign(async prepared => {
    requests.push(prepared.operation);
    const keys = mode === "remote proof" ? [revealed, second] : [second];
    return Promise.all(keys.map(key => authorizeControlEvent(key, prepared)));
  }, { operationDeadline: deadline });
  const handle = openLocalOwnerDefault({ ...options, authorize });
  setRotationFaultForTests("after-delivery");
  try {
    await assert.rejects(handle.withDisposition(disposition, () => handle.recoverOwnerKeys({ ...(mode === "remote proof" ? { revealedElsewhere: [{ keyId: revealed.keyId, scheme: revealed.scheme, credential: revealed.credential }] } : { revealed: [revealed] }),
      ...(remoteRotation ? { ownerPolicy: { threshold: 2 } } : {}), keepOwnerKeys: [second.keyId], nextPublicKeys: [generateKeyPair("ed25519", "future:1").credential], reason: disposition.reason })),
      error => error instanceof RotationFault);
  } finally { setRotationFaultForTests(undefined); handle.close(); }
  assert.deepEqual(readFileSync(historyFile), base);
  const pending = pendingRotationPathFor(historyFile), record = readPendingRotation(pending);
  assert.deepEqual(requests.map(req => req.ordinal), remoteRotation ? [1, 2] : [2]);
  assert.deepEqual(requests.at(-1).signedPrefix, [record.event]);
  if (remoteRotation) {
    assert.deepEqual(requests[0].effects, requests[1].effects);
    assert.deepEqual(requests[0].initialRecovery, requests[1].initialRecovery);
    assert.equal(requests[0].operationId, requests[1].operationId);
  }
  assert.equal(record.directory.operationId, requests[0].operationId);
  assert.equal(record.directory.deadline, deadline);
  assert.equal(witness.latest(record.historyId).hash, record.head.hash);
  await new Promise(done => setTimeout(done, Math.max(0, deadline - Date.now()) + 10));
  resetWitnessViews();
  const reopened = openLocalOwnerDefault({ ...options, signer: second });
  try { await reopened.flush(); } finally { reopened.close(); }
  const reader = openHistoryStoreStrict(historyFile, { inspect: true, witness: false });
  try {
    assert.deepEqual(reader.state().events.slice(record.head.position), [record.event, ...record.dispositions]);
    assert.deepEqual(reader.head(), record.finalHead);
    assert.deepEqual(record.dispositions[0].data.additionalControlAuthorizations.map(entry => entry.keyId), [second.keyId]);
  } finally { reader.close(); }
  assert.equal(existsSync(pending), false);
  assert.equal(witness.state.keyEventsReceived.filter(body => body.event.id === record.event.id).length, 1);
});
