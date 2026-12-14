// Q3 (Astra 20261213T020553Z): a creation whose follow-on steps found something reports the creation's own receipt (the real
// last creation event and its position, never a placeholder), every independent finding against that same receipt, and leaves
// no background work running for a handle it never returned.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { witnessStatePathFor } = await import("../src/witness-state.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

function place() {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wcreate-"))));
  const historyFile = join(directory, "history.jsonl"), statePath = witnessStatePathFor(historyFile);
  return { directory, historyFile, statePath };
}
/** A writer process holding the side file's lock until released. */
async function holder(h) {
  const go = join(h.directory, "go");
  const spec = { id: "holder", dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.statePath + ".lock", edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", CHILD, JSON.stringify(spec)], { stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(h.directory, "holder.inside"))) { if (Date.now() > end) throw new Error("holder never got in"); await sleep(5); }
  return async () => { writeFileSync(go, ""); await ended; };
}
const lastOf = (historyFile) => { const state = openHistoryStore(historyFile, { inspect: true, witness: false }).state(); return { eventId: state.events.at(-1).id, position: state.head.position }; };
/** An owner signer with no synchronous signing (as an ssh-agent, a command or a KMS signer). */
function asyncSigner() {
  const s = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:async", "0x" + "42".repeat(32)));
  return Object.freeze({ keyId: s.keyId, scheme: s.scheme, credential: s.credential, signHash: (hash, context) => new Promise((resolve) => setTimeout(resolve, 1)).then(() => s.signHash(hash, context)) }); // s.signHash: also with IRONTRELLIS_TEST_ASYNC_SIGNERS=1
}

for (const signing of ["sync", "async"]) test(`Q3a a creation whose side-file policy cannot be written reports the real last creation event and position (${signing} signer)`, async (t) => {
  const w = await startFakeWitness({ name: "q3a" + signing, seed: 91 });
  t.after(() => w.close());
  const h = place();
  const release = await holder(h);
  let owner, failure;
  try {
    owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      ...(signing === "async" ? { signer: asyncSigner() } : {}), witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } }));
  } catch (error) { failure = error; }
  await release();
  owner?.close();
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  const last = lastOf(h.historyFile);
  assert.equal(failure.detail.eventId, last.eventId, "the real last creation event, not a placeholder");
  assert.equal(failure.detail.position, last.position);
});

test("Q3b a side-file policy failure and a witness refusing the head at creation: both findings, against the same real receipt", async (t) => {
  const w = await startFakeWitness({ name: "q3b", seed: 92 });
  t.after(() => w.close());
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const h = place();
  const release = await holder(h);
  let owner, failure;
  try {
    owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } }));
  } catch (error) { failure = error; }
  await release();
  owner?.close();
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  const steps = failure.detail.findings.map((f) => f.step).join(" | ");
  assert.match(steps, /witness delivery/, steps);
  assert.match(steps, /witness policy into the side file/, "the policy failure is not dropped: " + steps);
  assert.deepEqual({ eventId: failure.detail.eventId, position: failure.detail.position }, lastOf(h.historyFile));
});

test("Q3c a creation that ends in a finding leaves no background witness work running (no handle was returned)", async (t) => {
  const w = await startFakeWitness({ name: "q3c", seed: 93 });
  t.after(() => w.close());
  const h = place();
  const release = await holder(h);
  let failure;
  try {
    await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } }));
  } catch (error) { failure = error; }
  await release();
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  const seen = w.state.requests.length;
  await sleep(700);
  assert.equal(w.state.requests.length, seen, "no request after the creation returned its finding");
});

/** An asynchronous owner signer that declines only the pinned head's attestation (Astra 20261213T030808Z item 1). */
function attestationDeclining() {
  const s = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:declines", "0x" + "43".repeat(32)));
  return Object.freeze({ keyId: s.keyId, scheme: s.scheme, credential: s.credential,
    signHash: async (hash, context) => { await new Promise((resolve) => setTimeout(resolve, 1)); if (context?.purpose === "head-attestation") throw new Error("the signer declined the attestation (test)"); return s.signHash(hash, context); } });
}
for (const contended of [false, true]) test(`Q3d a committed creation whose pinned head the signer declines to attest${contended ? ", with the side file's lock held" : ""}: the real receipt, the attestation finding${contended ? " and the policy finding" : ""}, no work left running`, async (t) => {
  const w = await startFakeWitness({ name: "q3d" + contended, seed: 96 + Number(contended) });
  t.after(() => w.close());
  const h = place();
  const release = contended ? await holder(h) : async () => {};
  let owner, failure;
  try {
    owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      signer: attestationDeclining(), witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } }));
  } catch (error) { failure = error; }
  await release();
  owner?.close();
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", "the creation committed: never a plain refusal that looks safe to retry: " + String(failure));
  assert.deepEqual({ eventId: failure.detail.eventId, position: failure.detail.position }, lastOf(h.historyFile), "the real receipt");
  const steps = failure.detail.findings.map((f) => f.step).join(" | ");
  assert.match(steps, /attest/, steps);
  if (contended) assert.match(steps, /witness policy into the side file/, steps);
  const seen = w.state.requests.length;
  await sleep(700);
  assert.equal(w.state.requests.length, seen, "no request after the creation returned its finding: " + JSON.stringify(w.state.requests.slice(seen)));
});

const { updateWitnessState, readWitnessState } = await import("../src/witness-state.ts");
for (const intervening of [true, false]) test(`Q3e the creation's deferred policy write ${intervening ? "keeps an edit another writer committed meanwhile and reports the conflict" : "installs the policy when nothing changed meanwhile (control)"}`, async (t) => {
  const w = await startFakeWitness({ name: "q3e" + intervening, seed: 98 + Number(intervening) });
  t.after(() => w.close());
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const h = place();
  const release = await holder(h);
  // When the creation's head reaches the witness (its policy write already missed the held lock): the holder lets go and, in the
  // intervening case, another writer commits its own policy edit (acknowledged: it returns).
  let edited = false;
  const hook = async (method, url) => {
    if (!/\/heads/.test(url)) { w.onRequest = hook; return; }
    await release();
    if (intervening) { updateWitnessState(h.statePath, undefined, (d) => ({ ...d, policy: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], quorum: 1, mode: "sync", maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 4321 } })); edited = true; }
  };
  w.onRequest = hook;
  let owner, failure;
  try {
    owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", cacheMs: 9876 } }));
  } catch (error) { failure = error; }
  owner?.close();
  assert.equal(edited, intervening, "guard: the other writer's edit ran " + (intervening ? "" : "not ") + "during the creation");
  const policy = readWitnessState(h.statePath).policy;
  if (intervening) {
    assert.deepEqual({ cacheMs: policy?.cacheMs, requireOnOpen: policy?.requireOnOpen }, { cacheMs: 4321, requireOnOpen: true }, "the acknowledged edit stands: " + JSON.stringify(policy));
    const steps = (failure?.detail?.findings ?? []).map((f) => f.step + ":" + f.code + ":" + (f.reason ?? "")).join(" | ");
    assert.match(steps, /witness policy into the side file[^|]*:WITNESS_STATE_CONFLICT:POLICY_CHANGED/, "the conflict is reported on the committed creation: " + steps);
  } else assert.equal(policy?.cacheMs, 9876, "the staged policy is installed: " + JSON.stringify(policy));
});

test("Q3f the creation's deferred policy write never replaces another history's side file that appeared meanwhile, and reports it", async (t) => {
  const w = await startFakeWitness({ name: "q3f", seed: 100 });
  t.after(() => w.close());
  const h = place();
  const release = await holder(h);
  const other = "0x" + "ab".repeat(32);
  let published = false;
  const hook = async (method, url) => {
    if (!/\/heads/.test(url)) { w.onRequest = hook; return; }
    await release();
    // Another writer publishes a side file of a different history (no policy) and lets go before the deferred write runs.
    updateWitnessState(h.statePath, other, (d) => ({ ...d, pending: [] }));
    published = true;
  };
  w.onRequest = hook;
  let owner, failure;
  try {
    owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", cacheMs: 9876 } }));
  } catch (error) { failure = error; }
  owner?.close();
  assert.equal(published, true, "guard: the other history's side file was published during the creation");
  const raw = JSON.parse((await import("node:fs")).readFileSync(h.statePath, "utf8"));
  assert.equal(raw.historyId, other, "the other history's side file is kept: " + JSON.stringify({ historyId: raw.historyId, policy: raw.policy }));
  assert.equal(raw.policy, undefined, "no policy was installed into it");
  const steps = (failure?.detail?.findings ?? []).map((f) => f.step + ":" + f.code + ":" + (f.reason ?? "")).join(" | ");
  assert.match(steps, /witness policy into the side file[^|]*:WITNESS_STATE_CONFLICT/, "the conflict is reported on the committed creation: " + steps);
});

test("AS1 a split view found by verifyWithWitnesses is reported only after its alarm is in the side file", async (t) => {
  const w = await startFakeWitness({ name: "as1", seed: 101 });
  t.after(() => w.close());
  const h = place();
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
    witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } }));
  t.after(() => owner.close());
  w.splitView();
  const release = await holder(h);
  let released = false;
  const timer = setTimeout(() => { released = true; release(); }, 300);
  // The handle refuses after a split view (its state() raises the alarm); the report, or that refusal, comes after the round.
  let report, refusal;
  try { report = await owner.verifyWithWitnesses(); } catch (error) { refusal = error; }
  const alarmed = Object.values(JSON.parse((await import("node:fs")).readFileSync(h.statePath, "utf8")).witnesses).some((e) => e.splitView !== undefined);
  clearTimeout(timer);
  if (!released) await release();
  assert.ok(report?.failures.some((f) => f.startsWith("REMOTE_WITNESS_SPLIT_VIEW")) || refusal?.code === "WITNESS_SPLIT_VIEW", String(report?.failures ?? refusal));
  assert.equal(alarmed, true, "the alarm is in the side file when the finding is reported");
});

test("AS2 a split-view alarm that cannot be written into the side file is said on the finding", async (t) => {
  const w = await startFakeWitness({ name: "as2", seed: 102 });
  t.after(() => w.close());
  const h = place();
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
    witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } }));
  t.after(() => owner.close());
  w.splitView();
  const release = await holder(h);
  let report, refusal;
  try { report = await owner.verifyWithWitnesses(); } catch (error) { refusal = error; } finally { await release(); }
  const finding = report?.failures.find((f) => f.startsWith("REMOTE_WITNESS_SPLIT_VIEW")) ?? (refusal?.code === "WITNESS_SPLIT_VIEW" ? refusal.message : "");
  assert.match(finding, /side file/, "the finding says its alarm was not recorded: " + finding);
});

for (const heldPast of [false, true]) test(`AS3 two overlapping verifyWithWitnesses calls${heldPast ? ", the lock held past the budget" : ""}: neither reports the split view before its alarm is in the side file or said to be unrecorded`, async (t) => {
  // Astra 20261213T073616Z item 2: the second call's settlement took the first call's pending alarm write (splice), so the first
  // call reported the split view with no alarm on disk and no note.
  const a = await startFakeWitness({ name: "as3a", seed: 103 }), b = await startFakeWitness({ name: "as3b", seed: 104 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = place();
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
    witness: { witnesses: [{ url: a.url, verifierKey: a.verifierKey }, { url: b.url, verifierKey: b.verifierKey }], mode: "sync" } }));
  t.after(() => owner.close());
  a.splitView();
  const release = await holder(h);
  let delayed = false, bAnsweredAt;
  const hook = async (method, url) => {
    if (!delayed && method === "GET") { delayed = true; await sleep(300); bAnsweredAt = performance.now(); } // only the first call's first answer from B is late
    b.onRequest = hook;
  };
  b.onRequest = hook;
  const alarmOnDisk = () => Object.values(JSON.parse((fsForAs3).readFileSync(h.statePath, "utf8")).witnesses).some((e) => e.splitView !== undefined);
  const outcome = async (p) => { try { return { report: await p, at: alarmOnDisk() }; } catch (error) { return { error, at: alarmOnDisk() }; } };
  // The lock is released 240 ms after B's delayed answer (300 ms), or only after both calls ended (held past the budget).
  const released = heldPast ? undefined : sleep(540).then(() => release());
  const first = outcome(owner.verifyWithWitnesses());
  await sleep(60);
  const secondStartedAt = performance.now();
  const second = outcome(owner.verifyWithWitnesses());
  const one = await first;
  const two = await second;
  if (heldPast) await release(); else await released;
  const said = (o) => String(o.error?.message ?? "") + (o.report?.failures ?? []).join(" ");
  assert.ok(delayed, "guard: the first call's answer from B was delayed");
  // Astra 20261213T083824Z: the overlap is a signal, not only a timer: the second call started before B's delayed answer came.
  assert.ok(bAnsweredAt !== undefined && secondStartedAt < bAnsweredAt, "guard: the calls overlapped (load did not reorder them)");
  assert.ok(one.at || /side file/.test(said(one)), "the first call reports only after its alarm is recorded, or says it is not: " + said(one));
  assert.ok(two.at || /side file/.test(said(two)), "the second call too: " + said(two));
  if (heldPast) assert.ok(/side file/.test(said(one)) && /side file/.test(said(two)), "held past the budget, both say the alarm is not recorded: " + said(one) + " / " + said(two));
});

import fsForAs3 from "node:fs";

// Astra 20261213T083824Z (the second-endpoint refusal): while A's answer (a split view) is still pending, B's part refuses early
// (WITNESS_UNREADABLE: its strict read of the side file fails EIO). The call must wait for A's part and its alarm write, then pass
// B's refusal on.
import { syncBuiltinESMExports as syncAs4 } from "node:module";
for (const order of ["A then B", "B then A"]) test(`AS4 an overlapping early refusal (${order}): verifyWithWitnesses waits for the pending witness's alarm, then passes the refusal on`, async (t) => {
  const a = await startFakeWitness({ name: "as4a", seed: 105 }), b = await startFakeWitness({ name: "as4b", seed: 106 });
  t.after(() => Promise.all([a.close(), b.close()]));
  const h = place();
  const configs = [{ url: a.url, verifierKey: a.verifierKey }, { url: b.url, verifierKey: b.verifierKey }];
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
    witness: { witnesses: order === "A then B" ? configs : configs.reverse(), mode: "sync" } }));
  t.after(() => owner.close());
  a.splitView();
  const release = await holder(h);
  let aEntered, openA, faulted;
  const aIn = new Promise((r) => { aEntered = r; }), aGate = new Promise((r) => { openA = r; }), fault = new Promise((r) => { faulted = r; });
  let heldA = false;
  const hookA = async () => { if (!heldA) { heldA = true; aEntered(); await aGate; } a.onRequest = hookA; };
  a.onRequest = hookA;
  let armed = false, fired = 0;
  const hookB = async () => { await aIn; armed = true; b.onRequest = hookB; };
  b.onRequest = hookB;
  // B's strict read of the side file (its checkpoint tracker) fails EIO once, right after B answered.
  const realOpen = fsForAs3.openSync;
  fsForAs3.openSync = function (p, flags, ...rest) {
    if (armed && fired === 0 && String(p) === h.statePath && (flags === undefined || flags === "r" || typeof flags === "number")) { fired += 1; armed = false; faulted(); throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" }); }
    return realOpen.call(this, p, flags, ...rest);
  };
  syncAs4();
  t.after(() => { fsForAs3.openSync = realOpen; syncAs4(); });
  const alarmA = () => Object.values(JSON.parse(fsForAs3.readFileSync(h.statePath, "utf8")).witnesses).some((e) => e.verifierKey === a.verifierKey && e.splitView !== undefined);
  let returnedWithAlarm, failure, report;
  const call = owner.verifyWithWitnesses().then((r) => { report = r; returnedWithAlarm = alarmA(); }, (e) => { failure = e; returnedWithAlarm = alarmA(); });
  await fault; // B's part has refused
  openA(); // now A may answer
  await sleep(150);
  await release(); // A's alarm can be written once the lock is free
  await call;
  assert.equal(fired, 1, "guard: B's strict read failed once");
  assert.equal(returnedWithAlarm, true, "the call returned only after A's alarm was in the side file");
  assert.equal(report, undefined, "the refusal is not swallowed");
  assert.equal(failure?.code === "WITNESS_UNREADABLE" || failure?.detail?.cause === "WITNESS_UNREADABLE", true, "B's refusal reaches the caller: " + String(failure?.code) + " " + String(failure?.message));
});
