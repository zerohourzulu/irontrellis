// CHECKPOINT-OUTCOME-01, corrected per Astra-Sec's STOP-SHIP (vm-final-01 review, 9 Nov 2026): real witness failures after
// a committed append reach the one classifier (post-append.ts benignWitnessDelivery). These use a real fake witness over
// HTTP, no seams: a witness that REFUSES the head statement (422, the client's REJECTED answer) and one that answers it
// MALFORMED (200 with a bad body, WITNESS_INVALID_RESPONSE) are findings: COMMITTED_WITH_FINDING, the event recorded. An
// unreachable witness is the benign control: the write returns with `witness` WITNESS_DELIVERY_PENDING (or, for a binding,
// `submitted: false`). Paths: an ordinary write under a sync policy, a binding under a sync and an async policy, creation.
// Before this correction the sync ordinary write and creation returned plain success when a witness refused the head
// (witness-session afterOwnerWrite swallowed everything but rollback and split view, since rc.2), and a binding returned
// success with only `error` set.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
// MR-469 (an expectation change): the witness policy's reader is declared per program, process-wide, once at its start; undeclared
// is "agent" (a policy the reading account owns is refused READER_OWNED, POSIX). These tests model the operator's own program,
// whose minimum policy file is its own (QR6: "the operator's minimum"), so it declares itself the operator before any policy read.
core.setWitnessPolicyReader("operator");
const { createLocalOwner, createLocalDomain } = core;
const { openHistoryStore } = await import("../src/store.ts");
const { benignWitnessDelivery, committedWithFinding, MAX_LISTED_FINDINGS } = await import("../src/post-append.ts");
const { EngineError } = await import("../src/errors.ts");
const { IronTrellisError } = await import("../src/input.ts");

const caughtOf = async (fn) => { try { await fn(); return undefined; } catch (error) { return error; } };
const ids = (historyFile) => openHistoryStore(historyFile, { inspect: true, witness: false }).state().events.map((e) => e.id);
/** The witness code under a finding: its cause's own code, or the code the owner API translated it from (`detail.cause`). */
const witnessCodeOf = (finding) => { const c = finding?.cause; return c?.detail?.cause ?? c?.code; };
async function dir(t) {
  const d = tracked(mkdtempSync(join(tmpdir(), "irontrellis-post-commit-witness-")));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  return d;
}
async function witnessed(t, mode, name) {
  const w = await startFakeWitness({ name, seed: 7300 + name.length });
  t.after(() => w.close());
  const d = await dir(t);
  const historyFile = join(d, "history.jsonl");
  const config = { historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now };
  const owner = await createLocalOwner({ ...config, witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode, maxUnwitnessedEvents: 1000 } });
  t.after(() => owner.close());
  await owner.createAgent({ id: "agent:0" });
  await owner.flush();
  return { w, owner, historyFile, config };
}

// ---------------------------------------------------------------- the classifier (allow-list)

test("benignWitnessDelivery is an allow-list: only pending delivery is benign", () => {
  const u = (detail) => new EngineError("WITNESS_UNAVAILABLE", "x", detail);
  const benign = [u(undefined), u({ cause: "TypeError" }), u({ reason: "UNREACHABLE", errors: [{ code: "WITNESS_UNAVAILABLE" }] }), u({ reason: "NOT_WITNESSED" }),
    u({ reason: "NO_PROGRESS" }), u({ reason: "ROTATION_PENDING" }), new IronTrellisError("WITNESS_UNAVAILABLE", false, "x", { reason: "NOT_CHECKED" }),
    new IronTrellisError("KEY_UNAVAILABLE", false, "x")];
  const severe = [new EngineError("WITNESS_REJECTED", "x"), new EngineError("WITNESS_INVALID_RESPONSE", "x"), new EngineError("WITNESS_SPLIT_VIEW", "x"), new EngineError("ROLLBACK_DETECTED", "x"),
    new IronTrellisError("WITNESS_UNAVAILABLE", false, "x", { cause: "WITNESS_REJECTED" }), u({ reason: "UNREACHABLE", cause: "WITNESS_INVALID_RESPONSE" }),
    u({ reason: "UNREACHABLE", errors: [{ code: "WITNESS_UNAVAILABLE" }, { code: "WITNESS_REJECTED" }] }), u({ reason: "INVALID_ANSWER" }), u({ reason: "MAX_UNWITNESSED" }),
    u({ reason: "SOMETHING_NEW" }), u({ errors: "not a list" }), new Error("unknown"), new IronTrellisError("READ_UNAVAILABLE", false, "x"), undefined];
  for (const e of benign) assert.equal(benignWitnessDelivery(e), true, `benign: ${e?.code} ${JSON.stringify(e?.detail)}`);
  for (const e of severe) assert.equal(benignWitnessDelivery(e), false, `severe: ${e?.code ?? e} ${JSON.stringify(e?.detail)}`);
});

test("every severe finding is kept: one COMMITTED_WITH_FINDING lists them in order (bounded), the first is `step`/`finding`/`cause`", () => {
  const errors = Array.from({ length: MAX_LISTED_FINDINGS + 3 }, (_, i) => new EngineError(i === 0 ? "WITNESS_REJECTED" : "ROLLBACK_DETECTED", `finding ${i}`));
  const e = committedWithFinding({ eventId: "event:x", position: 4 }, errors.map((error, i) => ({ step: i === 0 ? "the witness delivery" : "the owner attestation", error })));
  assert.deepEqual([e.code, e.detail.committed, e.detail.step, e.detail.finding.code, e.cause], ["COMMITTED_WITH_FINDING", true, "the witness delivery", "WITNESS_REJECTED", errors[0]]);
  assert.equal(e.detail.findings.length, MAX_LISTED_FINDINGS);
  assert.deepEqual(e.detail.findings.slice(0, 2).map((f) => [f.step, f.code, f.message]), [["the witness delivery", "WITNESS_REJECTED", "finding 0"], ["the owner attestation", "ROLLBACK_DETECTED", "finding 1"]]);
  assert.equal(e.detail.moreFindings, 3);
  assert.equal(e.causes.length, errors.length);
  assert.match(e.message, /10 more finding\(s\)/);
});

// ---------------------------------------------------------------- an ordinary write under a sync policy

for (const [knob, set, expected] of [["refuses", (w) => { w.rejectHeads = "HEAD_REFUSED_BY_TEST"; }, "WITNESS_REJECTED"], ["answers malformed", (w) => { w.malformedHeads = true; }, "WITNESS_INVALID_RESPONSE"]]) {
  test(`sync policy, ordinary write: a witness that ${knob} the head → COMMITTED_WITH_FINDING (${expected}); the event is recorded`, { timeout: 60000 }, async (t) => {
    const h = await witnessed(t, "sync", `ordinary-${expected}`);
    set(h.w);
    const caught = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
    assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
    assert.equal(caught.detail.step, "the witness delivery");
    assert.equal(witnessCodeOf(caught), expected, JSON.stringify(caught.detail));
    assert.ok(ids(h.historyFile).includes(caught.detail.eventId), "the event is recorded");
  });
}

test("sync policy, ordinary write: an unreachable witness is benign → committed with `witness` WITNESS_DELIVERY_PENDING", { timeout: 60000 }, async (t) => {
  const h = await witnessed(t, "sync", "ordinary-down");
  h.w.down = true;
  const result = await h.owner.createAgent({ id: "agent:1" });
  assert.equal(result.witness?.code, "WITNESS_DELIVERY_PENDING", JSON.stringify(result));
  assert.ok(ids(h.historyFile).includes(result.eventId));
});

// ---------------------------------------------------------------- a binding (sync and async policy)

for (const mode of ["sync", "async"]) {
  for (const [knob, set, expected] of [["refuses", (w) => { w.rejectHeads = "HEAD_REFUSED_BY_TEST"; }, "WITNESS_REJECTED"], ["answers malformed", (w) => { w.malformedHeads = true; }, "WITNESS_INVALID_RESPONSE"]]) {
    test(`binding under a ${mode} policy: the new witness ${knob} the head → COMMITTED_WITH_FINDING for WITNESSES_BOUND (${expected}); the binding stands`, { timeout: 60000 }, async (t) => {
      const d = await dir(t);
      const historyFile = join(d, "history.jsonl");
      const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now });
      t.after(() => owner.close());
      await owner.createAgent({ id: "agent:0" });
      const w = await startFakeWitness({ name: `bind-${mode}-${expected}`, seed: 7400 + expected.length + mode.length });
      t.after(() => w.close());
      set(w);
      w.acceptHeads = 1; // the current head (brought up before the binding write) is taken; the binding's own head is not
      const caught = await caughtOf(() => owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode }));
      assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
      assert.equal(witnessCodeOf(caught.cause?.code === "COMMITTED_WITH_FINDING" ? caught.cause : caught), expected, JSON.stringify(caught.detail));
      const bound = openHistoryStore(historyFile, { inspect: true, witness: false }).state().events.find((e) => e.type === "WITNESSES_BOUND");
      assert.equal(caught.detail.eventId, bound?.id, "the finding names the binding, which is recorded");
      const side = JSON.parse(readFileSync(`${historyFile}.witness.json`, "utf8"));
      assert.ok((side.policy?.witnesses ?? []).some((x) => x.verifierKey === w.verifierKey), "the side file still names the witness (nothing undone)");
    });
  }
  test(`binding under a ${mode} policy: a witness that refuses the CURRENT head (before the binding) is a refusal: nothing is written, the side file does not name it`, { timeout: 60000 }, async (t) => {
    const d = await dir(t);
    const historyFile = join(d, "history.jsonl");
    const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now });
    t.after(() => owner.close());
    await owner.createAgent({ id: "agent:0" });
    const before = ids(historyFile).length;
    const w = await startFakeWitness({ name: `bind-pre-${mode}`, seed: 7450 + mode.length });
    t.after(() => w.close());
    w.rejectHeads = "HEAD_REFUSED_BY_TEST";
    const caught = await caughtOf(() => owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode }));
    assert.deepEqual([caught?.code, caught?.detail?.reason], ["WITNESS_REJECTED", "HEAD_REFUSED"], String(caught));
    assert.equal(ids(historyFile).length, before, "no binding written");
    const side = JSON.parse(readFileSync(`${historyFile}.witness.json`, "utf8"));
    assert.ok(!(side.policy?.witnesses ?? []).some((x) => x.verifierKey === w.verifierKey), "the side-file policy does not name the refused witness");
    assert.equal((await owner.createAgent({ id: "agent:1" })).eventId !== undefined, true, "later writes are not blocked by a witness that was never added");
  });
  test(`binding under a ${mode} policy: an unreachable witness is benign → the binding returns submitted:false with the error`, { timeout: 60000 }, async (t) => {
    const d = await dir(t);
    const historyFile = join(d, "history.jsonl");
    const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now });
    t.after(() => owner.close());
    await owner.createAgent({ id: "agent:0" });
    const w = await startFakeWitness({ name: `bind-${mode}-down`, seed: 7500 + mode.length });
    t.after(() => w.close());
    // Down from the start, bound offline (allowOffline): the binding commits and only its delivery is pending.
    w.down = true;
    const result = await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode }, { allowOffline: true });
    assert.ok(result.eventId !== undefined && result.bound === true, JSON.stringify({ ...result, status: undefined }));
    assert.ok(result.submitted === false || result.witness?.code === "WITNESS_DELIVERY_PENDING", `a pending delivery is reported: ${JSON.stringify({ ...result, status: undefined })}`);
  });
}

// ---------------------------------------------------------------- creation

for (const [knob, set, expected] of [["refuses", (w) => { w.rejectHeads = "HEAD_REFUSED_BY_TEST"; }, "WITNESS_REJECTED"], ["answers malformed", (w) => { w.malformedHeads = true; }, "WITNESS_INVALID_RESPONSE"]]) {
  test(`creation bound to a sync witness that ${knob} the head → COMMITTED_WITH_FINDING (${expected}); the history exists`, { timeout: 60000 }, async (t) => {
    const w = await startFakeWitness({ name: `create-${expected}`, seed: 7600 + expected.length });
    t.after(() => w.close());
    set(w);
    const d = await dir(t);
    const historyFile = join(d, "history.jsonl");
    const caught = await caughtOf(() => createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } }));
    assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
    assert.equal(witnessCodeOf(caught), expected, JSON.stringify(caught.detail));
    const events = ids(historyFile);
    assert.ok(events.length > 0 && events.includes(caught.detail.eventId), "the history exists and the finding names its last creation event");
  });
}

test("creation bound to a sync witness that is unreachable: benign, the creation returns (the head stays queued)", { timeout: 60000 }, async (t) => {
  const w = await startFakeWitness({ name: "create-down", seed: 7700 });
  t.after(() => w.close());
  const d = await dir(t);
  const historyFile = join(d, "history.jsonl");
  w.down = true;
  const caught = await caughtOf(async () => {
    const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } });
    owner.close();
  });
  assert.notEqual(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
});

// Creation with an asynchronous signer (KMS, ssh-agent, command) attests the first pin with store.flush(), which also submits
// to the witnesses: that path ignored WITNESS_REJECTED / WITNESS_INVALID_RESPONSE before (Astra-Sec's third site).
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const asyncSigner = (n) => { const { signHashSync: _sync, ...asyncOnly } = signerFromKeyPair(keyPairFromPrivateKey("ed25519", `owner:async${n}`, `0x${n.toString(16).padStart(64, "0")}`)); return asyncOnly; };
for (const [knob, set, expected] of [["refuses", (w) => { w.rejectHeads = "HEAD_REFUSED_BY_TEST"; }, "WITNESS_REJECTED"], ["answers malformed", (w) => { w.malformedHeads = true; }, "WITNESS_INVALID_RESPONSE"], ["is unreachable", (w) => { w.down = true; }, undefined]]) {
  test(`creation with an asynchronous signer, bound to a sync witness that ${knob}: ${expected === undefined ? "benign, the creation returns" : `COMMITTED_WITH_FINDING (${expected}); the history exists`}`, { timeout: 60000 }, async (t) => {
    const w = await startFakeWitness({ name: `create-async-${knob.length}`, seed: 7800 + knob.length });
    t.after(() => w.close());
    const d = await dir(t);
    const historyFile = join(d, "history.jsonl");
    const signer = asyncSigner(0xc100 + knob.length);
    // Registration needs the witness up; the knob applies to head statements (or, for "down", to everything after setup).
    if (expected !== undefined) set(w);
    const caught = await caughtOf(async () => {
      if (expected === undefined) set(w);
      const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, signer, nextKey: false,
        witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } });
      owner.close();
    });
    if (expected === undefined) { assert.notEqual(caught?.code, "COMMITTED_WITH_FINDING", String(caught)); return; }
    assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
    assert.equal(witnessCodeOf(caught), expected, JSON.stringify(caught.detail));
    assert.ok(ids(historyFile).includes(caught.detail.eventId), "the history exists");
  });
}

test("creation with an asynchronous signer under an ASYNC witness policy (only the attesting flush submits): a refusing witness → COMMITTED_WITH_FINDING (WITNESS_REJECTED)", { timeout: 60000 }, async (t) => {
  const w = await startFakeWitness({ name: "create-async-policy", seed: 7900 });
  t.after(() => w.close());
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const d = await dir(t);
  const historyFile = join(d, "history.jsonl");
  const caught = await caughtOf(async () => {
    const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, signer: asyncSigner(0xc200), nextKey: false,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } });
    owner.close();
  });
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  assert.equal(witnessCodeOf(caught), "WITNESS_REJECTED", JSON.stringify(caught.detail));
  assert.ok(ids(historyFile).includes(caught.detail.eventId), "the history exists");
});

// ---------------------------------------------------------------- Astra-Sec 071512Z: the refusal is sticky; the next write does not proceed

const { writeFileSync } = await import("node:fs");
const { openLocalOwner } = core;
const headRefusedCode = (e) => [e?.code, e?.detail?.reason];
async function refusedOnce(t) {
  const h = await witnessed(t, "sync", "sticky");
  await h.owner.grant({ id: "grant:g1", to: "agent:0", actions: ["read"], resources: ["doc:1"], expiresAt: Date.now() + 86400000 });
  await h.owner.flush();
  h.w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const first = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  assert.equal(first?.code, "COMMITTED_WITH_FINDING", String(first));
  return h;
}

test("sticky: after a witness refused write 1, write 2 on the same handle is refused BEFORE it is appended (WITNESS_REJECTED / HEAD_REFUSED)", { timeout: 60000 }, async (t) => {
  const h = await refusedOnce(t);
  const before = ids(h.historyFile).length;
  const second = await caughtOf(() => h.owner.createAgent({ id: "agent:2" }));
  assert.deepEqual(headRefusedCode(second), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(second));
  assert.equal(ids(h.historyFile).length, before, "nothing appended");
});

test("sticky across handles: a new handle (as another process) refuses the next write from the side file's record", { timeout: 60000 }, async (t) => {
  const h = await refusedOnce(t);
  h.owner.close();
  const other = openLocalOwner(h.config);
  t.after(() => other.close());
  const before = ids(h.historyFile).length;
  const second = await caughtOf(() => other.createAgent({ id: "agent:2" }));
  assert.deepEqual(headRefusedCode(second), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(second));
  assert.equal(ids(h.historyFile).length, before, "nothing appended");
});

test("sticky in memory: deleting the side-file entry does not unblock the handle that holds the refusal", { timeout: 60000 }, async (t) => {
  const h = await refusedOnce(t);
  const path = `${h.historyFile}.witness.json`;
  const doc = JSON.parse(readFileSync(path, "utf8"));
  assert.ok(Object.values(doc.witnesses).some((e) => e.headRefused !== undefined), "the refusal is recorded in the side file");
  for (const e of Object.values(doc.witnesses)) delete e.headRefused;
  writeFileSync(path, JSON.stringify(doc), { mode: 0o600 });
  const second = await caughtOf(() => h.owner.createAgent({ id: "agent:2" }));
  assert.deepEqual(headRefusedCode(second), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(second));
});

test("sticky: a revocation (power-reducing) still goes through while the refusal stands", { timeout: 60000 }, async (t) => {
  const h = await refusedOnce(t);
  // Its own delivery is refused too (a finding), but the revocation is written.
  const revoked = await caughtOf(() => h.owner.revoke("grant:g1"));
  assert.ok(revoked === undefined || revoked.code === "COMMITTED_WITH_FINDING", String(revoked));
  assert.ok(openHistoryStore(h.historyFile, { inspect: true, witness: false }).state().events.some((e) => e.type === "AUTHORITY_REVOKED"), "the revocation is recorded");
});

test("sticky: an unreachable witness never clears it; a verified acceptance of a later head does, and the next write goes through", { timeout: 60000 }, async (t) => {
  const h = await refusedOnce(t);
  h.w.rejectHeads = undefined;
  h.w.down = true;
  await caughtOf(() => h.owner.flush());
  assert.deepEqual(headRefusedCode(await caughtOf(() => h.owner.createAgent({ id: "agent:2" }))), ["WITNESS_REJECTED", "HEAD_REFUSED"], "still refused after an unreachable round");
  h.w.down = false;
  await h.owner.flush(); // irontrellis witness sync: the witness takes the current head (verified)
  const third = await h.owner.createAgent({ id: "agent:3" });
  assert.equal(third.witness, undefined, JSON.stringify(third));
  const doc = JSON.parse(readFileSync(`${h.historyFile}.witness.json`, "utf8"));
  assert.ok(Object.values(doc.witnesses).every((e) => e.headRefused === undefined), "the record is cleared");
});

// ---------------------------------------------------------------- QUORUM-REFUSAL (Astra-Sec 20261109T112747Z, ruling (ii) refined)
// A witness with an active head refusal record is excluded from every count (its record stays visible in status). A
// consequential write proceeds only when the last verified round shows, for EVERY trust group (policy, bound, minimum),
// among the members without a record: (1) n - q + 1 fresh valid answers and (2) q holding the head at or after the refused
// position. Otherwise WITNESS_REJECTED / HEAD_REFUSED before the append, in a plain message naming the refusing witness(es),
// the failed gate and group, and the next step. A verified rollback, fork or split view from ANY witness stays fatal.
const { writeFileSync: writeFile, chmodSync } = await import("node:fs");
async function quorumOf(t, name, n, quorum, options = {}) {
  const ws = [];
  for (let i = 0; i < n; i += 1) { const w = await startFakeWitness({ name: `${name}-${i}`, seed: 7400 + i + name.length * 7 }); t.after(() => w.close()); ws.push(w); }
  const d = await dir(t);
  const historyFile = join(d, "history.jsonl");
  const listed = options.listed ?? ws;
  const domain = createLocalDomain();
  const owner = await createLocalOwner({ historyFile, domain, owner: "operator", controller: "host", now: Date.now,
    witness: { witnesses: listed.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum, maxUnwitnessedEvents: 1000 } });
  t.after(() => owner.close());
  await owner.createAgent({ id: "agent:0" });
  await owner.flush();
  return { ws, owner, historyFile, d, domain };
}
const grantNo = (k) => ({ id: `grant:${k}`, to: "agent:0", actions: ["read"], resources: [`doc:${k}`], expiresAt: Date.now() + 86400000 });
const statusOf = (h, w) => h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);

for (const [label, spoil, code] of [["refuses the head statement (POST)", (w) => { w.rejectHeads = "HEAD_REFUSED_BY_TEST"; }, "WITNESS_REJECTED"], ["answers the refresh with a tampered receipt (GET)", (w) => { w.tamper = "proof"; }, "WITNESS_INVALID_RESPONSE"]]) {
  test(`QR1 2 of 3, one witness ${label}, two valid and current: the committing write REPORTS it (COMMITTED_WITH_FINDING); the next consequential write is ALLOWED; the bad witness is reported`, { timeout: 60000 }, async (t) => {
    const h = await quorumOf(t, `qr1-${label.split(" ")[0]}`, 3, 2);
    spoil(h.ws[2]);
    const before = ids(h.historyFile).length;
    // QUORUM-REFUSAL-02 (1) (Astra-Sec 20261109T124149Z): the quorum carries the head, and the refusal is still the
    // committing operation's finding (never plain success, never a pending delivery).
    const first = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
    assert.equal(first?.code, "COMMITTED_WITH_FINDING", String(first));
    assert.equal(first.detail.finding.code === code || first.detail.finding.cause === code, true, JSON.stringify(first.detail.finding));
    // QUORUM-REFUSAL-04 (contrast QC3): the finding is THIS round's own refusal (the witness's answer), not only the later
    // report that a record is still active (QR11 covers that report on its own).
    assert.notEqual(first.cause?.detail?.active, true, `the finding is this round's own refusal: ${JSON.stringify(first.cause?.detail)}`);
    assert.equal(ids(h.historyFile).length, before + 1, "write 1 is appended");
    // Both gates pass: the next consequential write is appended (it reports the still-bad witness again).
    // QUORUM-REFUSAL-03: while the record is active every committing write reports it (never plain success).
    const second = await caughtOf(() => h.owner.grant(grantNo(2)));
    assert.equal(second?.code, "COMMITTED_WITH_FINDING", `write 2 is allowed and reports the active refusal: ${second}`);
    assert.equal(ids(h.historyFile).length, before + 2);
    const bad = statusOf(h, h.ws[2]);
    assert.ok(bad.headRefused !== undefined, `the bad witness is reported: ${JSON.stringify(bad)}`);
    assert.ok(bad.lastError !== undefined);
    assert.equal(statusOf(h, h.ws[0]).headRefused, undefined);
  });
}

test("QR2 2 of 3, one bad (tampered refresh) + one unavailable + one valid: the next consequential write is BLOCKED before append; the message names the witness, the gate and the next step", { timeout: 60000 }, async (t) => {
  const h = await quorumOf(t, "qr2", 3, 2);
  h.ws[2].tamper = "proof";
  h.ws[1].down = true;
  const before = ids(h.historyFile).length;
  const first = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  assert.equal(ids(h.historyFile).length, before + 1, `write 1 is appended (${first?.code})`);
  const second = await caughtOf(() => h.owner.grant(grantNo(2)));
  assert.deepEqual(headRefusedCode(second), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(second));
  assert.equal(ids(h.historyFile).length, before + 1, "nothing appended");
  assert.deepEqual(second.detail.refusing, [h.ws[2].url]);
  assert.deepEqual(second.detail.gate, { group: "policy", kind: "coverage", got: 1, need: 2 });
  // The plain refusal (operator usability), pinned.
  assert.equal(second.message, `history ${realpathSync(h.historyFile)}: writes are refused: witness(es) ${h.ws[2].url} (position ${second.detail.position}, ${second.detail.code}) refused or answered invalidly for the head, and the policy group has 1 fresh valid answer(s) from witnesses without a refusal since it was recorded; it needs 2 (n - q + 1). Next step: run irontrellis witness sync (it asks every witness again); fix the refusing witness if it keeps refusing. Revocations and checkpoints still go through`);
});

test("QR3 2 of 5: one bad, two down, two valid → BLOCKED (coverage 2 < 4); the two come back: four fresh valid, two holding the head → ALLOWED", { timeout: 90000 }, async (t) => {
  const h = await quorumOf(t, "qr3", 5, 2);
  h.ws[0].tamper = "proof";
  h.ws[1].down = true; h.ws[2].down = true;
  const before = ids(h.historyFile).length;
  await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  assert.equal(ids(h.historyFile).length, before + 1);
  const blocked = await caughtOf(() => h.owner.grant(grantNo(2)));
  assert.deepEqual(headRefusedCode(blocked), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(blocked));
  assert.deepEqual(blocked.detail.gate, { group: "policy", kind: "coverage", got: 2, need: 4 });
  assert.equal(ids(h.historyFile).length, before + 1);
  h.ws[1].down = false; h.ws[2].down = false;
  await caughtOf(() => h.owner.flush()); // a verified round (the bad witness still answers invalidly)
  const allowed = await caughtOf(() => h.owner.grant(grantNo(3)));
  assert.equal(allowed?.code, "COMMITTED_WITH_FINDING", `four fresh valid answers, two holding the head; the record is still active: ${allowed}`);
  assert.equal(ids(h.historyFile).length, before + 2, "allowed: appended (reporting the still-bad witness)");
  assert.ok(statusOf(h, h.ws[0]).headRefused !== undefined, "the bad witness is still reported");
});

test("QR4 a split view from ONE witness under 2 of 3 is fatal whatever the quorum: the next write is refused (WITNESS_SPLIT_VIEW)", { timeout: 60000 }, async (t) => {
  const h = await quorumOf(t, "qr4", 3, 2);
  h.ws[2].splitView();
  const before = ids(h.historyFile).length;
  await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  const after1 = ids(h.historyFile).length;
  const second = await caughtOf(() => h.owner.grant(grantNo(2)));
  assert.equal(second?.code === "WITNESS_SPLIT_VIEW" || second?.detail?.finding?.code === "WITNESS_SPLIT_VIEW", true, String(second));
  assert.ok(after1 <= before + 1);
  assert.equal(ids(h.historyFile).length, after1, "nothing appended after the alarm");
});

test("QR5 2 of 4, two bad: the one that recovers clears ONLY its own record; then the write is allowed", { timeout: 90000 }, async (t) => {
  const h = await quorumOf(t, "qr5", 4, 2);
  h.ws[2].tamper = "proof"; h.ws[3].tamper = "proof";
  await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  const blocked = await caughtOf(() => h.owner.grant(grantNo(2)));
  assert.deepEqual(headRefusedCode(blocked), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(blocked));
  assert.deepEqual([...blocked.detail.refusing].sort(), [h.ws[2].url, h.ws[3].url].sort());
  h.ws[2].tamper = undefined;
  await caughtOf(() => h.owner.flush());
  assert.equal(statusOf(h, h.ws[2]).headRefused, undefined, "the recovered witness's record is cleared");
  assert.ok(statusOf(h, h.ws[3]).headRefused !== undefined, "the other bad witness's record stays");
  const length = ids(h.historyFile).length;
  const allowed = await caughtOf(() => h.owner.grant(grantNo(3)));
  assert.equal(allowed?.code, "COMMITTED_WITH_FINDING", `w3's record is still active: ${allowed}`);
  assert.equal(ids(h.historyFile).length, length + 1, "allowed: appended (reporting the still-bad witness)");
});

test("QR6 the minimum group is enforced on its own: policy 2 of 4 passes, the operator's minimum (2 of its 2) fails the head gate → BLOCKED naming the minimum group", { timeout: 90000 }, async (t) => {
  const ws = [];
  for (let i = 0; i < 4; i += 1) { const w = await startFakeWitness({ name: `qr6-${i}`, seed: 7600 + i }); t.after(() => w.close()); ws.push(w); }
  const d = await dir(t);
  const policyFile = join(d, "minimum.json");
  writeFile(policyFile, JSON.stringify({ witnesses: [ws[2], ws[3]].map((w) => ({ url: w.url, verifierKey: w.verifierKey })), quorum: 2 }));
  chmodSync(policyFile, 0o600);
  const saved = process.env.IRONTRELLIS_WITNESS_POLICY; process.env.IRONTRELLIS_WITNESS_POLICY = policyFile;
  t.after(() => { if (saved === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = saved; });
  const historyFile = join(d, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now,
    witness: { witnesses: ws.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum: 2, maxUnwitnessedEvents: 1000 } });
  t.after(() => owner.close());
  await owner.createAgent({ id: "agent:0" });
  await owner.flush();
  ws[3].tamper = "proof";
  const before = ids(historyFile).length;
  await caughtOf(() => owner.createAgent({ id: "agent:1" }));
  const blocked = await caughtOf(() => owner.grant(grantNo(2)));
  assert.deepEqual(headRefusedCode(blocked), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(blocked));
  assert.deepEqual(blocked.detail.gate, { group: "minimum", kind: "head", got: 1, need: 2 });
  assert.equal(ids(historyFile).length, before + 1);
});

test("QR7 the bound group is enforced on its own: three witnesses bound with quorum 3, two more only in this process's policy; the policy passes, the bound group fails the head gate → BLOCKED naming the bound group", { timeout: 90000 }, async (t) => {
  const ws = [];
  for (let i = 0; i < 5; i += 1) { const w = await startFakeWitness({ name: `qr7-${i}`, seed: 7700 + i }); t.after(() => w.close()); ws.push(w); }
  const d = await dir(t);
  const historyFile = join(d, "history.jsonl");
  const config = { historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now };
  // Created bound to three witnesses with quorum 3 (creation binds the witnesses it is given).
  const creator = await createLocalOwner({ ...config, witness: { witnesses: ws.slice(0, 3).map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum: 3, maxUnwitnessedEvents: 1000 } });
  await creator.createAgent({ id: "agent:0" });
  await creator.flush();
  creator.close();
  // Reopened with two more witnesses in this process's policy only (an open does not bind them).
  // Its own quorum 2; the policy takes the stricter bound quorum (3 of the 5).
  const owner = openLocalOwner({ ...config, witness: { witnesses: ws.slice(3).map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum: 2, maxUnwitnessedEvents: 1000 } });
  t.after(() => owner.close());
  await owner.flush();
  const status = owner.witnessStatus();
  assert.deepEqual(status.witnesses.map((w) => w.bound).sort(), [false, false, true, true, true], JSON.stringify(status.witnesses.map((w) => [w.url, w.bound])));
  assert.equal(status.policy.quorum, 3);
  ws[2].tamper = "proof";
  const before = ids(historyFile).length;
  await caughtOf(() => owner.createAgent({ id: "agent:1" }));
  const blocked = await caughtOf(() => owner.grant(grantNo(2)));
  assert.deepEqual(headRefusedCode(blocked), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(blocked));
  assert.deepEqual(blocked.detail.gate, { group: "bound", kind: "head", got: 2, need: 3 });
  assert.equal(ids(historyFile).length, before + 1);
});

test("QR8 a signed fork (a restored older copy) under 2 of 3 ALARMS (ROLLBACK_DETECTED), never the refusal cutoff", { timeout: 60000 }, async (t) => {
  const h = await quorumOf(t, "qr8", 3, 2);
  const { copyFileSync: copy, existsSync: exists } = await import("node:fs");
  const saved = join(h.d, "saved");
  const suffixes = ["", ".head", ".anchors", ".state", ".journal", ".witness.json"];
  for (const s of suffixes) if (exists(h.historyFile + s)) copy(h.historyFile + s, saved + s);
  for (let n = 0; n < 2; n += 1) await h.owner.createAgent({ id: `agent:later:${n}` });
  h.owner.close();
  for (const s of suffixes) if (exists(saved + s)) copy(saved + s, h.historyFile + s);
  // The alarm may come at the open (the witnesses' answers are checked there) or at the first write; either way it is the
  // rollback alarm, never the head-refusal cutoff.
  const caught = await caughtOf(async () => {
    const reopened = openLocalOwner({ historyFile: h.historyFile, domain: h.domain, owner: "operator", controller: "host", now: Date.now,
      witness: { witnesses: h.ws.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum: 2, maxUnwitnessedEvents: 1000 } });
    t.after(() => reopened.close());
    await reopened.grant(grantNo(9));
  });
  assert.equal(caught?.code, "ROLLBACK_DETECTED", String(caught));
  assert.notEqual(caught?.detail?.reason, "HEAD_REFUSED");
});

test("QR9 round identity, not the clock (Date.now() constant): a valid round, then an invalid refresh at the IDENTICAL timestamp records the refusal and stays refused; a failed refresh counts toward neither gate", { timeout: 60000 }, async (t) => {
  const h = await quorumOf(t, "qr9", 3, 2);
  const fixed = Date.now();
  t.mock.method(Date, "now", () => fixed);
  await h.owner.createAgent({ id: "agent:clock-1" }); // a valid round at `fixed`
  h.ws[2].tamper = "proof"; // the next refresh of w2 is invalid, at the same millisecond
  const first = await caughtOf(() => h.owner.createAgent({ id: "agent:clock-2" }));
  assert.equal(first?.code, "COMMITTED_WITH_FINDING", String(first));
  assert.ok(statusOf(h, h.ws[2]).headRefused !== undefined, "recorded although its old answer has the same timestamp");
  h.ws[1].down = true; // its refresh fails now: its earlier answer (same millisecond) must not count as fresh
  const before = ids(h.historyFile).length;
  const blocked = await caughtOf(() => h.owner.grant(grantNo(9)));
  assert.deepEqual(headRefusedCode(blocked), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(blocked));
  assert.deepEqual(blocked.detail.gate, { group: "policy", kind: "coverage", got: 1, need: 2 });
  assert.equal(ids(h.historyFile).length, before, "nothing appended");
  assert.ok(statusOf(h, h.ws[2]).headRefused !== undefined, "still refused");
});

// QUORUM-REFUSAL-02 (3): two handles (as two processes) on one history and one side file.
async function twoHandles(t, name) {
  const h = await quorumOf(t, name, 3, 2);
  const config = { historyFile: h.historyFile, domain: h.domain, owner: "operator", controller: "host", now: Date.now };
  const policy = (fetch) => ({ witnesses: h.ws.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum: 2, maxUnwitnessedEvents: 1000, ...(fetch === undefined ? {} : { fetch }) });
  return { ...h, open: (fetch) => { const o = openLocalOwner({ ...config, witness: policy(fetch) }); t.after(() => o.close()); return o; } };
}
const sideRecordOf = (historyFile, w) => Object.values(core.readWitnessState(core.witnessStatePathFor(historyFile)).witnesses).find((e) => e.verifierKey === w.verifierKey)?.headRefused;

test("QR10a two handles: B records a LATER refusal after A's older one; A gates on B's record (its threshold and freshness), neither appends nor erases it", { timeout: 90000 }, async (t) => {
  const h = await twoHandles(t, "qr10a");
  h.ws[2].tamper = "proof";
  await caughtOf(() => h.owner.createAgent({ id: "agent:a-1" })); // A records its refusal at its position
  const a = sideRecordOf(h.historyFile, h.ws[2]);
  assert.ok(a !== undefined);
  const b = h.open();
  await caughtOf(() => b.createAgent({ id: "agent:b-1" })); // B: a later refusal (a higher position)
  await caughtOf(() => b.createAgent({ id: "agent:b-2" }));
  const later = sideRecordOf(h.historyFile, h.ws[2]);
  assert.ok(later.position > a.position, `B's record is later: ${JSON.stringify([a, later])}`);
  h.ws[1].down = true; // A now has one fresh answer at most
  const before = ids(h.historyFile).length;
  const blocked = await caughtOf(() => h.owner.grant(grantNo(10)));
  assert.deepEqual(headRefusedCode(blocked), ["WITNESS_REJECTED", "HEAD_REFUSED"], String(blocked));
  assert.equal(blocked.detail.position, later.position, "A uses B's (newer) record");
  assert.equal(ids(h.historyFile).length, before, "A appends nothing");
  assert.deepEqual(sideRecordOf(h.historyFile, h.ws[2]), later, "B's record is not erased or downgraded");
});

test("QR10b reverse order: A's DELAYED older record is written after B's newer one; B's record stays", { timeout: 90000 }, async (t) => {
  const h = await twoHandles(t, "qr10b");
  const path = core.witnessStatePathFor(h.historyFile);
  h.ws[2].tamper = "proof";
  const a2 = h.open();
  await caughtOf(() => a2.createAgent({ id: "agent:a2-1" })); // records A's refusal; gives the fingerprint
  const fingerprint = sideRecordOf(h.historyFile, h.ws[2])?.config;
  assert.ok(fingerprint !== undefined);
  // B's newer record, written directly (B's process), then A records an OLDER one in its next round.
  const doc = JSON.parse(readFileSync(path, "utf8"));
  const origin = Object.entries(doc.witnesses).find(([, e]) => e.verifierKey === h.ws[2].verifierKey)[0];
  const newer = { code: "WITNESS_INVALID_RESPONSE", message: "B's later refusal", detectedAt: Date.now() + 60_000, position: ids(h.historyFile).length + 5, config: fingerprint };
  doc.witnesses[origin].headRefused = newer;
  writeFileSync(path, JSON.stringify(doc), { mode: 0o600 });
  await caughtOf(() => a2.flush()); // A's round: the tampered refresh again → A records at ITS (lower) position
  assert.deepEqual(sideRecordOf(h.historyFile, h.ws[2]), newer, "A's delayed older record does not replace B's newer one");
  assert.equal(a2.witnessStatus().witnesses.find((w) => w.verifierKey === h.ws[2].verifierKey).headRefused.position, newer.position, "A gates on the newer record");
});

test("QR10c reverse order, clear: a record another process writes DURING A's clearing round is not cleared by that round", { timeout: 90000 }, async (t) => {
  const h = await twoHandles(t, "qr10c");
  const path = core.witnessStatePathFor(h.historyFile);
  h.ws[2].tamper = "proof";
  await caughtOf(() => h.owner.createAgent({ id: "agent:c-1" }));
  const fingerprint = sideRecordOf(h.historyFile, h.ws[2])?.config;
  h.ws[2].tamper = undefined; // w2 answers validly again: A's next round would clear
  let written;
  const writeLater = () => { // B writes a NEW refusal while A's round is on the network
    const doc = JSON.parse(readFileSync(path, "utf8"));
    const origin = Object.entries(doc.witnesses).find(([, e]) => e.verifierKey === h.ws[2].verifierKey)[0];
    written = { code: "WITNESS_INVALID_RESPONSE", message: "B's refusal during A's round", detectedAt: Date.now() + 120_000, position: ids(h.historyFile).length + 9, config: fingerprint };
    doc.witnesses[origin].headRefused = written;
    writeFileSync(path, JSON.stringify(doc), { mode: 0o600 });
  };
  const a = h.open(async (url, init) => { if (written === undefined && String(url).startsWith(h.ws[2].url)) writeLater(); return fetch(url, init); });
  await caughtOf(() => a.flush());
  assert.ok(written !== undefined, "B's record was written during A's round");
  assert.deepEqual(sideRecordOf(h.historyFile, h.ws[2]), written, "a record newer than the authorizing round survives A's clear");
});

test("QR11 2 of 3: W3 refuses (a record), then W3 is merely UNREACHABLE while W1/W2 stay valid: the next write appends and is COMMITTED_WITH_FINDING naming the still-active refusal (never plain success, never pending)", { timeout: 60000 }, async (t) => {
  const h = await quorumOf(t, "qr11", 3, 2);
  h.ws[2].rejectHeads = "HEAD_REFUSED_BY_TEST";
  const first = await caughtOf(() => h.owner.createAgent({ id: "agent:1" }));
  assert.equal(first?.code, "COMMITTED_WITH_FINDING", String(first));
  h.ws[2].rejectHeads = undefined;
  h.ws[2].down = true; // no answer at all now: not a new refusal, and no verified answer to clear the record
  const before = ids(h.historyFile).length;
  const second = await caughtOf(() => h.owner.grant(grantNo(11)));
  assert.equal(ids(h.historyFile).length, before + 1, "appended (both gates pass)");
  assert.equal(second?.code, "COMMITTED_WITH_FINDING", String(second));
  assert.equal(second.detail.finding.code === "WITNESS_REJECTED" || second.detail.finding.cause === "WITNESS_REJECTED", true, JSON.stringify(second.detail.finding));
  assert.ok(statusOf(h, h.ws[2]).headRefused !== undefined, "the record is still active");
});

test("QR12 a persistently bad member keeps the observation map bounded (one current observation per witness configuration)", { timeout: 90000 }, async (t) => {
  const h = await quorumOf(t, "qr12", 3, 2);
  const { witnessSessionOf } = await import("../src/store.ts"), { observedRecordCountOf } = await import("#test-seams");
  const reader = openHistoryStore(h.historyFile, { witness: { witnesses: h.ws.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", quorum: 2, maxUnwitnessedEvents: 1000 } });
  t.after(() => reader.close());
  const session = witnessSessionOf(reader);
  h.ws[2].tamper = "proof";
  for (let n = 0; n < 12; n += 1) {
    await caughtOf(() => h.owner.createAgent({ id: `agent:bad:${n}` })); // each write records a new refusal (a new position)
    await caughtOf(() => session.check({ force: true })); // the reader observes the side file's current record
  }
  // Astra-Sec 20261109T135819Z point 2: the count is read through the test seams only; the session has no such property.
  assert.equal("observedRecordCount" in session, false, "no public observation diagnostic on the session");
  assert.ok(observedRecordCountOf(session) <= h.ws.length, `bounded: ${observedRecordCountOf(session)} observations for ${h.ws.length} witnesses`);
});

// QUORUM-REFUSAL-05 (Astra-Sec 20261109T135819Z): the slot is verifier key + configuration fingerprint (URL, key, token). A
// session whose configuration is replaced again and again, reading a side file full of stale entries (records under
// configurations no current runtime has), keeps exactly its current slots.
test("QR12b repeated configuration replacement (a new token each time) and stale side-file entries never grow the observation map past the current witnesses", { timeout: 120000 }, async (t) => {
  const h = await quorumOf(t, "qr12b", 3, 2);
  const { witnessSessionOf } = await import("../src/store.ts"), { observedRecordCountOf } = await import("#test-seams"), { witnessConfigFingerprint } = await import("../src/witness-state.ts");
  const path = `${h.historyFile}.witness.json`;
  // A reader that takes its policy from the side file, so a policy change there replaces its configurations.
  const reader = openHistoryStore(h.historyFile, {});
  t.after(() => reader.close());
  const session = witnessSessionOf(reader);
  assert.ok(session !== undefined, "the reader has a witness session");
  h.ws[2].tamper = "proof";
  await caughtOf(() => h.owner.createAgent({ id: "agent:bad:0" }));
  const recorded = Object.entries(JSON.parse(readFileSync(path, "utf8")).witnesses).find(([, e]) => e.headRefused !== undefined);
  assert.ok(recorded !== undefined, "a refusal is recorded in the side file");
  const [origin, entry] = recorded;
  const otherConfig = (k, j) => entry.headRefused.config.slice(0, -6) + (k * 16 + j).toString(16).padStart(6, "0");
  let most = 0;
  for (let k = 1; k <= 8; k += 1) {
    // (1) The configuration is replaced: the refusing witness gets a new token, so it is a new slot.
    const doc = JSON.parse(readFileSync(path, "utf8"));
    const policy = { ...doc.policy, witnesses: doc.policy.witnesses.map((w) => (w.verifierKey === h.ws[2].verifierKey ? { ...w, token: `itw_qr12b_token_${k}` } : w)) };
    session.setPolicy(policy);
    // (2) Stale entries: the same record under four configurations no runtime has.
    const stale = JSON.parse(readFileSync(path, "utf8"));
    for (let j = 0; j < 4; j += 1) stale.witnesses[`${origin}#stale-${k}-${j}`] = { ...entry, headRefused: { ...entry.headRefused, detectedAt: entry.headRefused.detectedAt + k, config: otherConfig(k, j) } };
    // ... and one record in the CURRENT slot (the new token's fingerprint), as a writer process would leave it: the reader
    // must observe it, so the test is not vacuous (and, without pruning, the earlier tokens' slots would pile up).
    const current = policy.witnesses.find((w) => w.verifierKey === h.ws[2].verifierKey);
    stale.witnesses[origin] = { ...stale.witnesses[origin], headRefused: { ...entry.headRefused, position: entry.headRefused.position + k, detectedAt: entry.headRefused.detectedAt + 100 + k, config: witnessConfigFingerprint(current) } };
    writeFileSync(path, JSON.stringify(stale), { mode: 0o600 });
    // (3) A round: the refusing witness is refused again under its current token (a record in the current slot).
    await caughtOf(() => session.check({ force: true }));
    most = Math.max(most, observedRecordCountOf(session));
    assert.ok(observedRecordCountOf(session) <= h.ws.length, `round ${k}: ${observedRecordCountOf(session)} observations for ${h.ws.length} current witnesses`);
  }
  assert.ok(most >= 1, "not vacuous: the reader did observe the refusing witness's records");
});
