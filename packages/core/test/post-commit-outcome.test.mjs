// CHECKPOINT-OUTCOME-01 (the Coordinator's ruling, 9 Nov 2026): after an append has COMMITTED, nothing reports the write as
// failed and nothing undoes side files. Benign failures of the steps after it (the owner attestation, witness delivery, the
// automatic or key-change checkpoint, a handover seal) are reported on the result; severe ones (rollback or tamper evidence,
// a witness refusing the committed head, any unknown failure) are raised as COMMITTED_WITH_FINDING {committed, eventId,
// position, finding} with the failure as `cause`, only after every step after the append has run or been attempted.
// Faults are injected with POST_APPEND_TEST_SEAMS (each step), KEY_CHANGE_TEST_SEAMS, or a real failing signer or witness.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalOwner, openLocalOwner, createLocalDomain } = core;
const { benignCheckpointReason } = await import("../src/owner.ts"); const { POST_APPEND_TEST_SEAMS } = await import("#test-seams");
const { IronTrellisError } = await import("../src/input.ts");
const { EngineError } = await import("../src/errors.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const O1 = keyPairFromPrivateKey("ed25519", "owner:1", seed(0xc001));
const clearSeams = () => { delete POST_APPEND_TEST_SEAMS.attestation; delete POST_APPEND_TEST_SEAMS.witness; };
async function history(t, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-post-commit-")));
  t.after(() => { clearSeams(); rmSync(dir, { recursive: true, force: true }); });
  const historyFile = join(dir, "history.jsonl");
  const config = { historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness: false, ...extra };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "agent:0" });
  return { dir, historyFile, config, owner };
}
const caughtOf = async (fn) => { try { await fn(); return undefined; } catch (error) { return error; } };
const steps = () => { const seen = []; return { seen, on: (name, fail) => (committed) => { seen.push(`${name}@${committed.position}`); if (fail !== undefined) { const f = fail; fail = undefined; throw f(); } } }; };

// ---------------------------------------------------------------- each step after the append, benign and severe

test("attestation step, benign (SIGNER_FAILED): the write returns committed with `attestation` ATTESTATION_PENDING; the witness step still ran", async (t) => {
  const h = await history(t);
  const s = steps();
  POST_APPEND_TEST_SEAMS.attestation = s.on("attestation", () => new IronTrellisError("SIGNER_FAILED", false, "synthetic: the signer did not answer"));
  POST_APPEND_TEST_SEAMS.witness = s.on("witness");
  const result = await h.owner.createAgent({ id: "agent:1" });
  clearSeams();
  assert.equal(h.owner.exportHistory().at(-1).id, result.eventId, "committed");
  assert.deepEqual([result.attestation?.code, result.attestation?.reason], ["ATTESTATION_PENDING", "SIGNER_FAILED"]);
  assert.deepEqual(s.seen.map((x) => x.split("@")[0]), ["attestation", "witness", "attestation"], "every step attempted, in order");
});

test("attestation step, severe (an unknown failure): COMMITTED_WITH_FINDING for the committed event, raised only after the witness step and the second attestation ran", async (t) => {
  const h = await history(t);
  const s = steps();
  POST_APPEND_TEST_SEAMS.attestation = s.on("attestation", () => new TypeError("synthetic unknown failure in the attestation step"));
  POST_APPEND_TEST_SEAMS.witness = s.on("witness");
  const before = h.owner.exportHistory().length;
  const caught = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  clearSeams();
  const events = h.owner.exportHistory();
  // The behavior first: the event IS recorded.
  assert.deepEqual(events.slice(before).map((e) => e.type), ["AGENT_CREATED"]);
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  assert.deepEqual([caught.mayHaveCommitted, caught.detail.committed, caught.detail.eventId, caught.detail.position, caught.detail.step, caught.detail.finding.code],
    [true, true, events.at(-1).id, before, "the owner attestation", "TypeError"]);
  assert.ok(caught.cause instanceof TypeError);
  assert.deepEqual(s.seen.map((x) => x.split("@")[0]), ["attestation", "witness", "attestation"], "raised after every step was attempted");
});

test("witness step, benign (unreachable: WITNESS_UNAVAILABLE without a refusal): `witness` WITNESS_DELIVERY_PENDING on the committed result", async (t) => {
  const h = await history(t);
  POST_APPEND_TEST_SEAMS.witness = () => { throw new IronTrellisError("WITNESS_UNAVAILABLE", false, "synthetic: no witness answered"); };
  const result = await h.owner.createAgent({ id: "agent:1" });
  clearSeams();
  assert.equal(h.owner.exportHistory().at(-1).id, result.eventId);
  assert.deepEqual([result.witness?.code, result.witness?.reason], ["WITNESS_DELIVERY_PENDING", "WITNESS_UNAVAILABLE"]);
});

for (const [label, make, finding] of [
  ["rollback evidence (ROLLBACK_DETECTED)", () => new IronTrellisError("ROLLBACK_DETECTED", false, "synthetic: a witness holds a later head"), "ROLLBACK_DETECTED"],
  ["split view (WITNESS_SPLIT_VIEW)", () => new IronTrellisError("WITNESS_SPLIT_VIEW", false, "synthetic: two witnesses disagree"), "WITNESS_SPLIT_VIEW"],
  ["a witness refusing the committed head (WITNESS_UNAVAILABLE, cause WITNESS_REJECTED)", () => new IronTrellisError("WITNESS_UNAVAILABLE", false, "synthetic: refused", { cause: "WITNESS_REJECTED" }), "WITNESS_UNAVAILABLE"],
]) test(`witness step, severe: ${label} is COMMITTED_WITH_FINDING, never silenced; the attestation after it was still attempted`, async (t) => {
  const h = await history(t);
  const s = steps();
  POST_APPEND_TEST_SEAMS.attestation = s.on("attestation");
  POST_APPEND_TEST_SEAMS.witness = s.on("witness", make);
  const before = h.owner.exportHistory().length;
  const caught = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  clearSeams();
  assert.equal(h.owner.exportHistory().length, before + 1, "committed");
  assert.deepEqual([caught?.code, caught?.detail?.step, caught?.detail?.finding?.code], ["COMMITTED_WITH_FINDING", "the witness delivery", finding]);
  assert.deepEqual(s.seen.map((x) => x.split("@")[0]), ["attestation", "witness", "attestation"]);
});

// ---------------------------------------------------------------- the checkpoint after a commit (one helper, one shape)

test("automatic checkpoint, severe: the checkpoint itself committed with a finding → COMMITTED_WITH_FINDING naming the WRITE it follows; the checkpoint's own finding is the cause", async (t) => {
  const h = await history(t, { checkpointPolicy: { everyEvents: 1 } });
  let calls = 0;
  // Only the checkpoint's own attestation step fails (the second append of the write).
  POST_APPEND_TEST_SEAMS.attestation = () => { calls += 1; if (calls === 3) throw new TypeError("synthetic unknown failure after the checkpoint's append"); };
  const before = h.owner.exportHistory().length;
  const caught = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  clearSeams();
  const events = h.owner.exportHistory();
  assert.deepEqual(events.slice(before).map((e) => e.type), ["AGENT_CREATED", "STATE_CHECKPOINT"], "both committed");
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  assert.deepEqual([caught.detail.eventId, caught.detail.step], [events.at(-2).id, "the checkpoint after it"]);
  assert.deepEqual([caught.cause?.code, caught.cause?.detail?.eventId], ["COMMITTED_WITH_FINDING", events.at(-1).id]);
});

test("the benign allow-list: NO_SIGNER, SIGNER_FAILED, WITNESS_CHECK_PENDING and STORE_FAILED (STORE_BUSY/HISTORY_CONFLICT, WRITE_UNCONFIRMED, capacity); everything else is severe", () => {
  const e = (code, detail) => new IronTrellisError(code, false, code, detail);
  assert.deepEqual([
    benignCheckpointReason(e("KEY_UNAVAILABLE")), benignCheckpointReason(e("SIGNER_FAILED")), benignCheckpointReason(e("WITNESS_UNAVAILABLE", { reason: "NOT_CHECKED" })),
    benignCheckpointReason(e("HISTORY_CONFLICT")), benignCheckpointReason(new EngineError("STORE_BUSY", "busy")), benignCheckpointReason(e("WRITE_UNCONFIRMED")),
    benignCheckpointReason(e("CAPACITY_EXCEEDED")), benignCheckpointReason(e("HISTORY_FILE_LIMIT")),
  ], ["NO_SIGNER", "SIGNER_FAILED", "WITNESS_CHECK_PENDING", "STORE_FAILED", "STORE_FAILED", "STORE_FAILED", "STORE_FAILED", "STORE_FAILED"]);
  for (const severe of [e("ROLLBACK_DETECTED"), e("WITNESS_SPLIT_VIEW"), e("INVALID_HISTORY"), e("CHECKPOINT_MISMATCH"), e("READ_UNAVAILABLE"), e("ATTESTED_STATE_ROOT_MISMATCH"), e("ATTESTED_HEAD_COMMITMENT_MISMATCH"),
    e("WITNESS_UNAVAILABLE"), new TypeError("x"), "a string"]) assert.equal(benignCheckpointReason(severe), undefined, String(severe?.code ?? severe));
});

// ---------------------------------------------------------------- an operation with more after its commit (a rotation)

test("rotation tail, severe witness finding after the commit: COMMITTED_WITH_FINDING naming the rotation; the new key is in force and its key files are settled", async (t) => {
  const h = await history(t);
  POST_APPEND_TEST_SEAMS.witness = (committed) => { if (h.owner.exportHistory().find((e) => e.id === committed.eventId)?.type === "OWNER_KEYS_ROTATED") throw new IronTrellisError("ROLLBACK_DETECTED", false, "synthetic"); };
  const keysBefore = h.owner.ownerKeyStatus().ownerKeys.map((k) => k.keyId);
  const caught = await caughtOf(() => h.owner.rotateOwnerKey({ reason: "test" }));
  clearSeams();
  const rotation = h.owner.exportHistory().find((e) => e.type === "OWNER_KEYS_ROTATED");
  assert.ok(rotation !== undefined, "the rotation IS recorded");
  assert.deepEqual([caught?.code, caught?.detail?.eventId, caught?.detail?.finding?.code], ["COMMITTED_WITH_FINDING", rotation.id, "ROLLBACK_DETECTED"]);
  assert.notDeepEqual(h.owner.ownerKeyStatus().ownerKeys.map((k) => k.keyId), keysBefore, "the new key is in force");
});

// ---------------------------------------------------------------- side files are never undone after a commit

test("addWitness: a binding committed with a finding keeps the witness in the side file (no undo after the append); contrast: the old catch removed it", async (t) => {
  const w = await startFakeWitness({ name: "post-commit-bind", seed: 7101 });
  t.after(() => w.close());
  const h = await history(t, { witness: undefined });
  // The binding's position (reads are gated right after a binding, so the seam matches the position, not a read).
  const bindingAt = h.owner.exportHistory().length;
  POST_APPEND_TEST_SEAMS.witness = (committed) => {
    if (committed.position === bindingAt) throw new IronTrellisError("WITNESS_SPLIT_VIEW", false, "synthetic finding after the binding");
  };
  const caught = await caughtOf(() => h.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" }));
  clearSeams();
  // Read as a reader that does not enforce the new witness requirement (the handle's reads are gated until it checks).
  const bound = openHistoryStore(h.historyFile, { inspect: true, witness: false }).state().events.find((e) => e.type === "WITNESSES_BOUND");
  assert.ok(bound !== undefined, "the binding IS recorded");
  // The behavior first: the side file still names the witness the history binds.
  const side = JSON.parse(readFileSync(`${h.historyFile}.witness.json`, "utf8"));
  assert.ok((side.policy?.witnesses ?? []).some((x) => x.verifierKey === w.verifierKey), `the side-file policy still names the witness (not undone): ${JSON.stringify(side.policy)}`);
  assert.deepEqual([caught?.code, caught?.detail?.eventId, caught?.detail?.finding?.code], ["COMMITTED_WITH_FINDING", bound.id, "WITNESS_SPLIT_VIEW"]);
});

// ---------------------------------------------------------------- condition 2: after an attestation failure, the next open is correct

test("condition 2: a real asynchronous signer fails the head attestation; the write returns committed with `attestation`; another handle opens the head past the pin as an extension (no rollback); the next write's attestation catches the pin up", async (t) => {
  let failAttestation = false;
  const inner = signerFromKeyPair(O1);
  const { signHashSync: _sync, ...asyncOnly } = inner;
  const signer = { ...asyncOnly, signHash: async (hash, context) => {
    if (failAttestation && context?.purpose === "head-attestation") throw new Error("synthetic: the signer refused the head attestation");
    return inner.signHash(hash, context);
  } };
  const h = await history(t, { signer });
  await h.owner.flush();
  failAttestation = true;
  const result = await h.owner.createAgent({ id: "agent:1" });
  failAttestation = false;
  assert.deepEqual([result.attestation?.code, result.attestation?.reason], ["ATTESTATION_PENDING", "SIGNER_FAILED"], JSON.stringify(result));
  const pin = JSON.parse(readFileSync(`${h.historyFile}.head`, "utf8"));
  assert.ok(pin.attestation === undefined || pin.attestation.head.position < result.head.position, "the pin carries an earlier attestation");
  // Another handle: a head beyond the pin's attestation is an ordinary unattested extension.
  const reader = openHistoryStore(h.historyFile, { witness: false });
  assert.equal(reader.state().head.position, result.head.position);
  reader.close();
  const other = openLocalOwner({ ...h.config, signer });
  assert.equal(other.exportHistory().at(-1).id, result.eventId);
  other.close();
  // The next write attests its head: the pin catches up.
  await assert.rejects(h.owner.flush(), (e) => e.code === "SIGNER_FAILED", "flush still reports the earlier failure");
  const next = await h.owner.createAgent({ id: "agent:2" });
  assert.equal(next.attestation, undefined);
  await h.owner.flush();
  const caughtUp = JSON.parse(readFileSync(`${h.historyFile}.head`, "utf8"));
  assert.equal(caughtUp.attestation.head.position, next.head.position, "the pin's attestation is at the new head");
});

// ---------------------------------------------------------------- condition 3: after a witness-delivery failure, the gate still applies

test("condition 3: a witness delivery that failed after the commit does not advance witness knowledge; the next write still meets the witness gate (maxUnwitnessedEvents)", { timeout: 120000 }, async (t) => {
  const w = await startFakeWitness({ name: "post-commit-gate", seed: 7102 });
  t.after(() => w.close());
  const h = await history(t, { witness: undefined });
  await h.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync", maxUnwitnessedEvents: 1 });
  await h.owner.flush();
  const id = h.owner.exportHistory().length && openHistoryStore(h.historyFile, { inspect: true, witness: false }).state().eventHistoryHashes[0];
  const known = w.latest(id).position;
  w.down = true;
  const result = await h.owner.createAgent({ id: "agent:1" });
  assert.ok(result.head.position > known, "committed");
  assert.equal(w.latest(id).position, known, "the witness did not learn the new head");
  // The gate: one unwitnessed event is the limit, so the next consequential write is refused while the witness is down.
  const refused = await caughtOf(() => h.owner.createAgent({ id: "agent:2" }));
  assert.equal(refused?.code, "WITNESS_UNAVAILABLE", String(refused));
  assert.equal(h.owner.exportHistory().at(-1).id, result.eventId, "nothing more was written");
  w.down = false;
  await h.owner.createAgent({ id: "agent:3" });
  await h.owner.flush();
  assert.equal(w.latest(id).position, h.owner.exportHistory().length - 1, "the queue delivered once the witness answered");
});

// ---------------------------------------------------------------- anchorHead: the pin's attestation outcome after the anchor commits

/** An owner history with an asynchronous signer whose `fail(n)` makes the n-th next head attestation throw `error()`; then a store handle. */
async function anchorable(t) {
  const inner = signerFromKeyPair(O1);
  const { signHashSync: _sync, ...asyncOnly } = inner;
  let armed; // { left, error }
  const signer = { ...asyncOnly, signHash: async (hash, context) => {
    if (armed !== undefined && context?.purpose === "head-attestation" && (armed.left -= 1) === 0) { const e = armed.error(); armed = undefined; throw e; }
    return inner.signHash(hash, context);
  } };
  const h = await history(t, { signer });
  await h.owner.flush();
  h.owner.close();
  const store = openHistoryStore(h.historyFile, { signer, witness: false });
  t.after(() => store.close());
  return { h, store, signer, fail: (n, error) => { armed = { left: n, error }; } };
}
const anchorEvents = (path) => openHistoryStore(path, { inspect: true, witness: false }).state().events.filter((e) => e.type === "ANCHOR_RECORDED");

test("anchorHead: the pin attested: no `outcome` on the result", async (t) => {
  const a = await anchorable(t);
  const result = await core.anchorHead(a.store, a.signer, undefined, { id: "anchor:ok", anchoredAt: Date.now() });
  assert.equal(result.outcome, undefined, JSON.stringify(result.outcome));
  assert.equal(JSON.parse(readFileSync(`${a.h.historyFile}.head`, "utf8")).attestation.head.position, result.head.position);
});

test("anchorHead: the signer fails the new pin's attestation (benign): committed, `outcome.attestation` ATTESTATION_PENDING/SIGNER_FAILED; the anchor stands", async (t) => {
  const a = await anchorable(t);
  // The first head attestation is the anchored one (before the append); the second is the new pin's (after it).
  a.fail(2, () => new Error("synthetic: the signer refused the pin attestation"));
  const result = await core.anchorHead(a.store, a.signer, undefined, { id: "anchor:pending", anchoredAt: Date.now() });
  assert.deepEqual([result.outcome?.attestation?.code, result.outcome?.attestation?.reason], ["ATTESTATION_PENDING", "SIGNER_FAILED"], JSON.stringify(result.outcome));
  assert.deepEqual(anchorEvents(a.h.historyFile).map((e) => e.id), ["anchor:pending"], "the anchor is recorded");
  const pin = JSON.parse(readFileSync(`${a.h.historyFile}.head`, "utf8"));
  assert.ok(pin.attestation === undefined || pin.attestation.head.position < result.head.position, "the pin carries an earlier attestation");
  await assert.rejects(a.store.flush(), (e) => /refused the pin attestation/.test(e.message), "flush still reports the same failure");
});

test("anchorHead: a severe failure attesting the new pin is COMMITTED_WITH_FINDING for the anchor event (never a refusal); the anchor stands", async (t) => {
  const a = await anchorable(t);
  a.fail(2, () => new EngineError("ROLLBACK_DETECTED", "synthetic: the pin moved behind the history"));
  const caught = await caughtOf(() => core.anchorHead(a.store, a.signer, undefined, { id: "anchor:finding", anchoredAt: Date.now() }));
  const recorded = anchorEvents(a.h.historyFile);
  assert.deepEqual(recorded.map((e) => e.id), ["anchor:finding"], "the anchor IS recorded");
  assert.deepEqual([caught?.code, caught?.detail?.committed, caught?.detail?.eventId, caught?.detail?.finding?.code], ["COMMITTED_WITH_FINDING", true, "anchor:finding", "ROLLBACK_DETECTED"], String(caught));
  assert.equal(caught.cause?.code, "ROLLBACK_DETECTED");
});

test("anchorHead: a failure attesting the anchored head (before the append) is still a refusal: nothing is recorded", async (t) => {
  const a = await anchorable(t);
  a.fail(1, () => new Error("synthetic: the signer refused the anchored attestation"));
  const caught = await caughtOf(() => core.anchorHead(a.store, a.signer, undefined, { id: "anchor:refused", anchoredAt: Date.now() }));
  assert.ok(caught !== undefined && caught.code !== "COMMITTED_WITH_FINDING", String(caught));
  assert.deepEqual(anchorEvents(a.h.historyFile), []);
});

// ---------------------------------------------------------------- Astra-Sec, vm-final-01 review: every finding kept; the bundle reported

test("every severe finding after one append is kept: the attestation step and the witness step both severe → one COMMITTED_WITH_FINDING listing both, in order", async (t) => {
  const h = await history(t);
  POST_APPEND_TEST_SEAMS.attestation = () => { throw new TypeError("synthetic: an unknown attestation failure"); };
  POST_APPEND_TEST_SEAMS.witness = () => { throw new EngineError("ROLLBACK_DETECTED", "synthetic: rollback evidence"); };
  const caught = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  clearSeams();
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  // The attestation step runs twice (before and after delivery): both failures are kept, with the witness finding between.
  assert.deepEqual(caught.detail.findings.map((f) => [f.step, f.code]), [["the owner attestation", "TypeError"], ["the witness delivery", "ROLLBACK_DETECTED"], ["the owner attestation", "TypeError"]]);
  assert.deepEqual([caught.detail.step, caught.detail.finding.code], ["the owner attestation", "TypeError"]);
  assert.equal(caught.causes.length, 3);
});

test("rotation: a key-event bundle that cannot be written is reported on the result (keyEventBundle, with the remedy), never silent; the rotation stands, and the remedy writes it", async (t) => {
  const { mkdirSync, rmdirSync, existsSync } = await import("node:fs");
  const h = await history(t);
  const position = h.owner.exportHistory().length; // the rotation's position (nothing else is appended before it)
  const target = `${h.historyFile}.key-event-${position}.bundle.json`;
  mkdirSync(target); // the bundle's path is taken by a directory: the write fails
  const rotated = await h.owner.rotateOwnerKey({ reason: "test" });
  assert.equal(rotated.head.position, position);
  assert.equal(rotated.bundle, undefined);
  assert.deepEqual([rotated.keyEventBundle?.written, rotated.keyEventBundle?.position, rotated.keyEventBundle?.remedy], [false, position, `irontrellis owner export-key-events --since ${position}`], JSON.stringify(rotated.keyEventBundle));
  assert.equal(typeof rotated.keyEventBundle.code, "string");
  assert.ok(h.owner.exportHistory().some((e) => e.id === rotated.eventId && e.type === "OWNER_KEYS_ROTATED"), "the rotation is recorded");
  rmdirSync(target);
  const exported = await h.owner.exportKeyEvents({ since: position });
  assert.deepEqual(exported.map((x) => [x.position, x.error]), [[position, undefined]], "the remedy writes it");
  assert.ok(existsSync(target));
});

// ---------------------------------------------------------------- B6 item 5: the key-event bundle of a rotation with no witness

// B6-CONFIRM-01 item 5 (the Coordinator's ruling 20261122T050732Z on B6: a docs claim needs a check). rotateOwnerKey on a
// history with no witness (history() above: witness: false, so no bound witness) takes the one-lock route of owner.ts
// rotate(); its afterCommit writes the key-event bundle with no witness condition (writeBundleReported -> writeBundle ->
// writePrivateAtomically, mode 0600). Owner recovery, by contrast, writes one only with an active witness session. The
// contrast row here reuses the setup of the test above: the bundle's path taken by a directory reports written:false.
test("B6 item 5: a rotation with no witness writes the key-event bundle <history>.key-event-<position>.bundle.json, mode 0600, holding the rotation's bundle (version, historyId, the event verbatim, previousHead, eventHead, and the head statement of eventHead over previousHead, signed by an owner key in force there); contrast, the same setup with the path taken: written:false and no file", async (t) => {
  const { existsSync, lstatSync, mkdirSync, realpathSync, statSync } = await import("node:fs");
  const { KEY_EVENT_BUNDLE_VERSION, keyEventBundlePathFor, validateKeyEventBundle, verifySignedHeadStatement, ownerKeysAt } = core;
  // Row 1: no witness, the bundle's path free.
  const h = await history(t);
  assert.equal(h.config.witness, false, "the history has no witness");
  const position = h.owner.exportHistory().length; // the rotation's position (nothing else is appended before it)
  const target = `${h.historyFile}.key-event-${position}.bundle.json`;
  assert.equal(keyEventBundlePathFor(h.historyFile, position), target, "the path the code writes");
  assert.equal(existsSync(target), false, "no bundle before the rotation");
  const rotated = await h.owner.rotateOwnerKey({ reason: "test" });
  assert.equal(rotated.head.position, position);
  assert.equal(rotated.keyEventBundle, undefined, `nothing reported as not written: ${JSON.stringify(rotated.keyEventBundle)}`);
  assert.equal(typeof rotated.bundle, "string", "the result names the bundle it wrote");
  assert.equal(realpathSync(rotated.bundle), realpathSync(target));
  assert.ok(lstatSync(target).isFile(), "a regular file at the path");
  // POSIX modes only: Windows has no 0600 to read back.
  if (process.platform !== "win32") assert.equal((statSync(target).mode & 0o777).toString(8), "600", "mode 0600");
  const bundle = JSON.parse(readFileSync(target, "utf8"));
  assert.equal(validateKeyEventBundle(bundle), null, "a structurally valid key-event bundle");
  assert.deepEqual(Object.keys(bundle).sort(), ["event", "eventHead", "historyId", "previousHead", "statement", "version"], "no chain: no bound witness to chain from");
  const store = openHistoryStore(h.historyFile, { inspect: true, witness: false });
  let state; try { state = store.state(); } finally { store.close(); }
  const events = h.owner.exportHistory();
  assert.equal(bundle.version, KEY_EVENT_BUNDLE_VERSION);
  assert.equal(bundle.historyId, state.eventHistoryHashes[0]);
  assert.deepEqual([bundle.event.type, bundle.event.id], ["OWNER_KEYS_ROTATED", rotated.eventId]);
  assert.deepEqual(bundle.event, JSON.parse(JSON.stringify(events[position])), "the event verbatim");
  assert.deepEqual(bundle.previousHead, { hash: state.eventHistoryHashes[position - 1], position: position - 1 });
  assert.deepEqual(bundle.eventHead, { hash: state.eventHistoryHashes[position], position });
  const stated = bundle.statement.statement;
  assert.deepEqual([stated.historyId, stated.head.hash, stated.head.position, stated.previous], [bundle.historyId, bundle.eventHead.hash, position, bundle.previousHead]);
  assert.deepEqual(verifySignedHeadStatement(bundle.statement, (p) => ownerKeysAt(state, p)), { ok: true }, "signed by an owner key in force at the rotation");
  // Row 2 (contrast; the setup of the test above): the same no-witness history with the path taken by a directory.
  const c = await history(t);
  const cPosition = c.owner.exportHistory().length;
  const cTarget = `${c.historyFile}.key-event-${cPosition}.bundle.json`;
  mkdirSync(cTarget);
  const refused = await c.owner.rotateOwnerKey({ reason: "test" });
  assert.deepEqual([refused.head.position, refused.bundle, refused.keyEventBundle?.written, refused.keyEventBundle?.position], [cPosition, undefined, false, cPosition], JSON.stringify(refused.keyEventBundle));
  assert.ok(lstatSync(cTarget).isDirectory(), "nothing was written over the directory");
});
