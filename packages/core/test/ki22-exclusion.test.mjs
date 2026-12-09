// Known issue 22, Astra's review of 2143eab:
// A (181152Z): the witness state a removal needs only for its own write (a set-aside, an accepted loss) is never seen by
//   another call on the same handle: not while this handle's own (async) signer is pending, not while the co-signers
//   are asked, not in the window between the signatures and the submit, and not after a refusal or a cancellation.
// B (181224Z): the unsigned succession preflight is internal; the public applyEvent cannot opt into it and refuses a
//   preflight state.
// C (181337Z): the dry run pre-checks transitions only; a later step refused after an earlier one is committed (a moved
//   head) leaves the succession visible as in progress and resumable.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalOwner, openLocalOwner, createLocalDomain, successionsInProgress } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const replayModule = await import("../src/replay.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x7301), O2 = pair("owner:2", 0x7302), O3 = pair("owner:3", 0x7303);
const byO2 = async (prepared) => [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));
const ROLE = (id) => ({ type: "ROLE_CREATED", data: { roleId: id, principalId: "operations", exclusive: true } });

/** A barrier: `wait()` blocks until `open()`; `reached` resolves when something waits on it. */
function barrier() {
  let open, reached;
  const opened = new Promise((r) => { open = r; }), arrived = new Promise((r) => { reached = r; });
  return { wait: () => { reached(); return opened; }, open: () => open(), reached: arrived };
}
/** owner:1 as an async signer (a hardware key, a person): its control authorizations can be held at a barrier. */
function gatedSigner() {
  const local = signerFromKeyPair(O1);
  const gate = { current: undefined, fail: undefined, anyPurpose: false };
  const signer = Object.freeze({
    keyId: local.keyId, scheme: local.scheme, credential: local.credential,
    signHash: async (hash, context) => {
      if ((gate.anyPurpose || context?.purpose === "control-authorization") && gate.current !== undefined) {
        const b = gate.current; gate.current = undefined;
        await b.wait();
        if (gate.fail !== undefined) { const f = gate.fail; gate.fail = undefined; throw f; }
      }
      return local.signHash(hash, context);
    },
  });
  return { signer, gate };
}

/**
 * A real accepted-loss setting under a 2-of-3 policy: both witnesses hold heads the restored copy lacks, so every owner
 * write through the reopened handle is ROLLBACK_DETECTED until removeWitness accepts the loss.
 */
async function lost(t, signer) {
  const a = await startFakeWitness({ name: "ex-a", seed: 71 }), b = await startFakeWitness({ name: "ex-b", seed: 72 });
  t.after(() => { a.close(); b.close(); });
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22x-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl"), domain = createLocalDomain();
  const common = { historyFile, domain, owner: "operations", controller: "operator", now, signer };
  const witness = { witnesses: [a, b].map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync" };
  const handle = await createLocalOwner({ ...common, coOwnerKeys: [pub(O2), pub(O3)], witness });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const coSigned = async (h, type, data) => {
    const prepared = await h.prepareControlEvent({ type, data });
    return h.submitControlEvent(prepared, [await core.authorizeControlEvent(signerFromKeyPair(O1), prepared), ...(await byO2(prepared))]);
  };
  const SUFFIXES = ["", ".head", ".anchors", ".witness.json"];
  const old = Object.fromEntries(SUFFIXES.map((x) => [x, existsSync(historyFile + x) ? readFileSync(historyFile + x) : undefined]));
  await coSigned(handle, "ROLE_CREATED", { roleId: "lost-1", principalId: "operations", exclusive: true });
  await coSigned(handle, "ROLE_CREATED", { roleId: "lost-2", principalId: "operations", exclusive: true });
  handle.close();
  resetWitnessViews();
  for (const [x, bytes] of Object.entries(old)) { if (bytes === undefined) rmSync(historyFile + x, { force: true }); else writeFileSync(historyFile + x, bytes, { mode: 0o600 }); }
  const owner = openLocalOwner({ ...common, witnessRecovery: true });
  t.after(() => { try { owner.close(); } catch { /* closed */ } });
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  /** What a same-handle call sees: the prepared head position, or its refusal code. */
  const probe = (id) => owner.prepareControlEvent(ROLE(id)).then((p) => ({ ok: true, position: p.previousHead.position }), (e) => ({ ok: false, code: e.code }));
  await assert.rejects(owner.prepareControlEvent(ROLE("before")), (e) => e.code === "ROLLBACK_DETECTED");
  return { a, b, owner, state, probe, coSigned };
}
const REMOVE = (x) => [[x.a.url, x.b.url], { acceptRemoteLoss: true, reason: "restored the last backup" }];
const unboundAt = (x) => x.state().events.findIndex((e) => e.type === "WITNESSES_UNBOUND");

test("KI 22 exclusion (A, Astra 181152Z): while this handle's own async signer is pending, a same-handle call still sees the witnesses' alarms; then the removal completes", async (t) => {
  const { signer, gate } = gatedSigner();
  const x = await lost(t, signer);
  const held = barrier();
  gate.current = held;
  const [names, options] = REMOVE(x);
  const removal = x.owner.removeWitness(names, { ...options, authorize: byO2 });
  await held.reached; // the removal is inside its own signature
  const during = await x.probe("during-own-signature");
  assert.deepEqual(during, { ok: false, code: "ROLLBACK_DETECTED" }, "the accepted loss is not in force for other calls while the own signer is pending");
  held.open();
  const change = await removal;
  assert.equal(change.acceptedLoss?.reason, "restored the last backup");
  const after = await x.probe("after");
  assert.equal(after.ok, true);
  assert.ok(after.position >= unboundAt(x), "prepared after the unbinding");
});

test("KI 22 exclusion (A): calls started at every point from the co-signers' answer through the submit never see the accepted loss before it is recorded (serialised after it, or refused before it)", async (t) => {
  const x = await lost(t, signerFromKeyPair(O1));
  const probes = [];
  const [names, options] = REMOVE(x);
  const change = await x.owner.removeWitness(names, {
    ...options,
    authorize: async (p) => {
      const entries = await byO2(p);
      // A sweep over the window: probes started 0..60 microtask hops and a few event-loop turns after the answer.
      for (let depth = 0; depth <= 60; depth += 1) {
        let chain = Promise.resolve();
        for (let i = 0; i < depth; i += 1) chain = chain.then(() => undefined);
        probes.push(chain.then(() => x.probe(`micro-${depth}`)));
      }
      for (let turn = 0; turn < 5; turn += 1) probes.push(new Promise((r) => setImmediate(r)).then(() => x.probe(`turn-${turn}`)));
      return entries;
    },
  });
  assert.equal(change.acceptedLoss?.reason, "restored the last backup");
  const at = unboundAt(x);
  assert.ok(at > 0);
  const seen = await Promise.all(probes);
  for (const [i, s] of seen.entries()) {
    assert.ok(!s.ok ? s.code === "ROLLBACK_DETECTED" : s.position >= at, `probe ${i}: ${JSON.stringify(s)} (the unbinding is at ${at})`);
  }
});

test("KI 22 exclusion (A): a co-signer that fails, or this handle's own signer that fails (a cancellation), leaves the alarms in force and the handle usable", async (t) => {
  const { signer, gate } = gatedSigner();
  const x = await lost(t, signer);
  const [names, options] = REMOVE(x);
  await assert.rejects(x.owner.removeWitness(names, { ...options, authorize: async () => { throw new Error("co-signer away"); } }), /co-signer away/);
  assert.deepEqual(await x.probe("after-refusal"), { ok: false, code: "ROLLBACK_DETECTED" });
  const held = barrier();
  gate.current = held;
  gate.fail = new Error("cancelled at the key");
  const cancelled = x.owner.removeWitness(names, { ...options, authorize: byO2 });
  await held.reached;
  held.open();
  await assert.rejects(cancelled, (e) => e.code === "SIGNER_FAILED", "a signer's failure is SIGNER_FAILED");
  assert.deepEqual(await x.probe("after-cancel"), { ok: false, code: "ROLLBACK_DETECTED" }, "the loss was put back");
  assert.equal(x.state().events.some((e) => e.type === "WITNESSES_UNBOUND"), false);
  // Not wedged: the removal then completes.
  const change = await x.owner.removeWitness(names, { ...options, authorize: byO2 });
  assert.equal(change.acceptedLoss?.reason, "restored the last backup");
});

test("KI 22 exclusion (A): an unrelated same-handle call made while the removal waits for its co-signers runs at once (the lock is released during the wait)", async (t) => {
  const x = await lost(t, signerFromKeyPair(O1));
  const [names, options] = REMOVE(x);
  let during;
  await x.owner.removeWitness(names, { ...options, authorize: async (p) => { during = await x.probe("during-cosigners"); return byO2(p); } });
  assert.deepEqual(during, { ok: false, code: "ROLLBACK_DETECTED" });
});

// ---------------------------------------------------------------- B: the preflight is internal

test("KI 22 preflight (B, Astra 181224Z): public applyEvent cannot skip the control-authorization check, even given {transitionOnly: true}; the internal preflight still applies; a preflight state is refused by applyEvent", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22p-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const handle = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1), coOwnerKeys: [pub(O2)], witness: false });
  t.after(() => handle.close());
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const prepared = await handle.prepareControlEvent(ROLE("unsigned"));
  const format = openHistoryStore(historyFile, { inspect: true, witness: false }).state().format;
  const fork = () => { const s = core.createReplayState(format); assert.equal(core.replayFrom(s, handle.exportHistory()).status, "ACCEPTED"); return s; };
  const unsigned = prepared.event;
  for (const options of [undefined, {}, { transitionOnly: true }, { transitionOnly: true, deferQuorum: true }]) {
    const result = core.applyEvent(fork(), unsigned, undefined, options);
    assert.equal(result.ok, false, JSON.stringify(options));
    assert.notEqual(result.code, "TRANSITION_INVALID", "refused by the control-authorization check, not later");
  }
  assert.equal("applyUnsignedPreflight" in core, false, "not exported from the package");
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(Object.values(pkg.exports).some((e) => JSON.stringify(e).includes("replay")), false, "no package export reaches replay.ts");
  const trial = fork();
  assert.equal(replayModule.applyUnsignedPreflight(trial, unsigned).ok, true, "the internal preflight applies the transition");
  const next = core.applyEvent(trial, { ...unsigned, id: `${unsigned.id}:2` });
  assert.equal(next.ok, false);
  assert.equal(next.code, "TRANSITION_INVALID");
  assert.match(next.reason, /unsigned preflight/);
  assert.equal(core.applyEvent(fork(), unsigned).ok, false, "a fresh replay state is unaffected");
});

// ---------------------------------------------------------------- C: partial progress is visible and resumable

test("KI 22 handover (C, Astra 181337Z): the head moves while the transfer is co-signed: step 1 stays committed, the transfer is HISTORY_CONFLICT, the succession shows step 1 of 2 and succeed resumes it", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22c-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl"), domain = createLocalDomain();
  const common = { historyFile, domain, owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1) };
  const handle = await createLocalOwner({ ...common, coOwnerKeys: [pub(O2)], witness: false });
  t.after(() => handle.close());
  await handle.createAgent({ id: "bea" });
  await handle.createAgent({ id: "cal" });
  await handle.createRole({ id: "reviewer" });
  await handle.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await handle.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await handle.grant({ id: "access", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: Date.now() + 86_400_000 });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const other = openLocalOwner(common);
  t.after(() => other.close());
  const SUCC = { id: "h:1", rule: "rule:1", fromAgent: "bea", fromTenure: "shift:1", toAgent: "cal", toTenure: "shift:2", role: "reviewer", number: 2 };
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  await assert.rejects(handle.succeed(SUCC, {
    authorize: async (p) => {
      if (p.event.id.endsWith(":transfer")) {
        // Another handle writes a power-reducing event (never held back by the succession) while the transfer is co-signed.
        const revoke = await other.prepareControlEvent({ type: "AUTHORITY_REVOKED", data: { authorityId: "access", revokerId: "operations" } });
        await other.submitControlEvent(revoke, [await core.authorizeControlEvent(signerFromKeyPair(O1), revoke), ...(await byO2(revoke))]);
      }
      return byO2(p);
    },
  }), (e) => e.code === "HISTORY_CONFLICT");
  const ids = state().events.map((e) => e.id);
  assert.ok(ids.includes("handover:h:1:retire"), "step 1 stays committed");
  assert.equal(ids.includes("handover:h:1:transfer"), false);
  assert.deepEqual(successionsInProgress(state()).map((s) => [s.handoverId, s.step, s.steps]), [["h:1", 1, 2]]);
  const resumed = await handle.succeed(SUCC, { authorize: byO2 });
  assert.deepEqual(resumed.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  assert.deepEqual(successionsInProgress(state()), []);
  assert.equal(handle.verify().ok, true);
});

// ---------------------------------------------------------------- A, the set-aside path (Astra 183700Z, item 1)

/**
 * A plain removal (acceptRemoteLoss false) of a bound witness that now denies the registration it signed: removeWitness
 * sets that witness aside (session.setAside) for its own write. Every owner write through the reopened handle is refused
 * (REGISTRATION_DENIED) until the removal is recorded. The other witness stays, so the removal's submit asks it over the
 * network: a real await between the co-signers' answer and the append.
 */
async function denied(t, signer) {
  const w1 = await startFakeWitness({ name: "aside-1", seed: 91 }), w2 = await startFakeWitness({ name: "aside-2", seed: 92 });
  t.after(() => { w1.close(); w2.close(); });
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22s-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl"), domain = createLocalDomain();
  const common = { historyFile, domain, owner: "operations", controller: "operator", now, signer };
  const witness = { witnesses: [w1, w2].map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", cacheMs: 0 };
  const handle = await createLocalOwner({ ...common, coOwnerKeys: [pub(O2), pub(O3)], witness });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  await handle.flush();
  handle.close();
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  w2.histories.delete(state().eventHistoryHashes[0]); // w2 lost the history: it now denies the registration it signed
  resetWitnessViews();
  const owner = openLocalOwner(common);
  t.after(() => { try { owner.close(); } catch { /* closed */ } });
  const probe = (id) => owner.prepareControlEvent(ROLE(id)).then((p) => ({ ok: true, position: p.previousHead.position }), (e) => ({ ok: false, code: e.code, reason: e.detail?.reason }));
  const before = await probe("before");
  assert.equal(before.ok, false);
  assert.equal(before.reason, "REGISTRATION_DENIED");
  return { w1, w2, owner, state, probe, refused: before };
}
const unbound = (x) => x.state().events.findIndex((e) => e.type === "WITNESSES_UNBOUND");

test("KI 22 exclusion (A, set-aside path): while this handle's own async signer is pending, a same-handle call still sees the denied witness; then the plain removal completes", async (t) => {
  const { signer, gate } = gatedSigner();
  const x = await denied(t, signer);
  const held = barrier();
  gate.current = held;
  const removal = x.owner.removeWitness(x.w2.verifierKey, { authorize: byO2 });
  await held.reached;
  assert.deepEqual(await x.probe("during-own-signature"), x.refused, "the set-aside is not in force for other calls while the own signer is pending");
  held.open();
  const change = await removal;
  assert.equal(change.bound, false);
  const after = await x.probe("after");
  assert.equal(after.ok, true, JSON.stringify(after));
  assert.ok(after.position >= unbound(x));
});

test("KI 22 exclusion (A, set-aside path): calls started from the co-signers' answer through the submit (which asks the remaining witness over the network) never see the set-aside before the removal is recorded", async (t) => {
  const x = await denied(t, signerFromKeyPair(O1));
  const probes = [];
  await x.owner.removeWitness(x.w2.verifierKey, {
    authorize: async (p) => {
      const entries = await byO2(p);
      for (let depth = 0; depth <= 60; depth += 1) {
        let chain = Promise.resolve();
        for (let i = 0; i < depth; i += 1) chain = chain.then(() => undefined);
        probes.push(chain.then(() => x.probe(`micro-${depth}`)));
      }
      for (let turn = 0; turn < 5; turn += 1) probes.push(new Promise((r) => setImmediate(r)).then(() => x.probe(`turn-${turn}`)));
      return entries;
    },
  });
  const at = unbound(x);
  assert.ok(at > 0);
  for (const [i, s] of (await Promise.all(probes)).entries()) {
    assert.ok(!s.ok ? s.reason === "REGISTRATION_DENIED" : s.position >= at, `probe ${i}: ${JSON.stringify(s)} (the unbinding is at ${at})`);
  }
});

test("KI 22 exclusion (A, set-aside path): a co-signer that fails, or this handle's own signer that fails, puts the denied witness back in force; the handle stays usable", async (t) => {
  const { signer, gate } = gatedSigner();
  const x = await denied(t, signer);
  await assert.rejects(x.owner.removeWitness(x.w2.verifierKey, { authorize: async () => { throw new Error("co-signer away"); } }), /co-signer away/);
  assert.deepEqual(await x.probe("after-refusal"), x.refused);
  const held = barrier();
  gate.current = held;
  gate.fail = new Error("cancelled at the key");
  const cancelled = x.owner.removeWitness(x.w2.verifierKey, { authorize: byO2 });
  await held.reached;
  held.open();
  await assert.rejects(cancelled, (e) => e.code === "SIGNER_FAILED");
  assert.deepEqual(await x.probe("after-cancel"), x.refused);
  assert.equal(x.state().events.some((e) => e.type === "WITNESSES_UNBOUND"), false);
  const change = await x.owner.removeWitness(x.w2.verifierKey, { authorize: byO2 });
  assert.equal(change.bound, false);
});

// ---------------------------------------------------------------- the lock's scope (Astra 183700Z, item 2)

test("KI 22 lock scope (availability, not a bypass): a single-signature write whose own signer is slow holds the handle's lock; a same-handle removeWitness waits for it, then runs (the co-signature wait releases it: tested above)", async (t) => {
  const { signer, gate } = gatedSigner();
  const w = await startFakeWitness({ name: "scope-1", seed: 95 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22l-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now, signer, coOwnerKeys: [pub(O2)], witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } });
  t.after(() => owner.close());
  // The next signature of any kind is held: the single-key policy rotation signs its own event (no authorizer).
  const held = barrier();
  gate.anyPurpose = true;
  gate.current = held;
  const rotation = owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, labels: { "owner:1": "desk" } } });
  let removed = false;
  const removal = owner.removeWitness(w.verifierKey).then((r) => { removed = true; return r; });
  await held.reached; // the rotation is inside its own signer, holding the handle's lock (shared)
  for (let i = 0; i < 50; i += 1) await new Promise((r) => setImmediate(r));
  assert.equal(removed, false, "the removal waits while the rotation's own signer is pending");
  held.open();
  await rotation;
  await removal;
  assert.equal(removed, true);
  const types = openHistoryStore(historyFile, { inspect: true, witness: false }).state().events.map((e) => e.type);
  assert.ok(types.lastIndexOf("WITNESSES_UNBOUND") > types.lastIndexOf("OWNER_KEYS_ROTATED"), "serialised after the rotation");
});
