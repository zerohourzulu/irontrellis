// Known issue 22 (ROADMAP-RC3 1.1(a)), part 2: the `authorize` option of addWitness, removeWitness, succeed and
// abandonSuccession under a policy that needs two owner signatures (KI22-SCOPING-02): one signing pass by this handle,
// no writer lock while waiting, side state set only after the signatures, a moved head refused before any side state,
// another handle's committed witness change never overwritten, the succession-in-progress rule (power-reducing events
// pass), resume by step id, abandonment, and a process killed while waiting (a real child process, SIGKILL).
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
// MR-469 (an expectation change): the witness policy's reader is declared per program, process-wide, once at its start; undeclared
// is "agent" (a policy the reading account owns is refused READER_OWNED, POSIX). These tests model the operator's authorization flow (the owner co-signing), whose minimum
// policy file is its own, so the program declares itself the operator before any policy is read.
core.setWitnessPolicyReader("operator");
const { createLocalOwner, openLocalOwner, createLocalDomain, successionsInProgress, successionBlockFailure, SUCCESSION_EXEMPT_TYPES } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x7001), O2 = pair("owner:2", 0x7002), O3 = pair("owner:3", 0x7003);
const code = (c, reason) => (e) => e.code === c && (reason === undefined || e.detail?.reason === reason);
const byO2 = async (prepared) => [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];
const SUCC = { id: "h:1", rule: "rule:1", fromAgent: "bea", fromTenure: "shift:1", toAgent: "cal", toTenure: "shift:2", role: "reviewer", number: 2 };
const CHILD = fileURLToPath(new URL("./helpers/ki22-child.mjs", import.meta.url));
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

async function base(t, { witnesses = [], fetch, signer } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22a-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl"), domain = createLocalDomain();
  const common = { historyFile, domain, owner: "operations", controller: "operator", now, signer: signer ?? signerFromKeyPair(O1) };
  const witness = witnesses.length === 0 ? false : { witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", ...(fetch === undefined ? {} : { fetch }) };
  const handle = await createLocalOwner({ ...common, coOwnerKeys: [pub(O2), pub(O3)], witness });
  const open = (extra = {}) => openLocalOwner({ ...common, ...extra });
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const sideFile = () => (existsSync(`${historyFile}.witness.json`) ? readFileSync(`${historyFile}.witness.json`, "utf8") : undefined);
  const sideKeys = () => { const s = sideFile(); return s === undefined ? [] : Object.values(JSON.parse(s).policy?.witnesses ?? []).map((w) => w.verifierKey).sort(); };
  /** The side file's witness policy (the part a binding changes; the witness cache beside it refreshes on every check). */
  const sidePolicy = () => { const s = sideFile(); return s === undefined ? undefined : JSON.parse(s).policy; };
  return { handle, historyFile, domain, open, state, sideFile, sideKeys, sidePolicy, common };
}
/** A co-signed ordinary control event (prepareControlEvent + submitControlEvent), for setup and for the in-progress rule. */
const coSigned = async (handle, type, data) => {
  const prepared = await handle.prepareControlEvent({ type, data });
  return handle.submitControlEvent(prepared, [await core.authorizeControlEvent(signerFromKeyPair(O1), prepared), ...(await byO2(prepared))]);
};
const raise = (handle) => handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });

// ---------------------------------------------------------------- witness binding

test("KI 22 binding: addWitness / removeWitness under threshold 2 are refused alone (side file untouched) and recorded with authorize; prepareControlEvent refuses the binding types", async (t) => {
  const w1 = await startFakeWitness({ seed: 11 }), w2 = await startFakeWitness({ seed: 12 });
  t.after(() => { w1.close(); w2.close(); });
  const h = await base(t, { witnesses: [w1] });
  await raise(h.handle);
  const side = h.sidePolicy();
  await assert.rejects(h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2);
  assert.deepEqual(h.sidePolicy(), side, "a refused binding takes back its side-file change");
  await assert.rejects(h.handle.prepareControlEvent({ type: "WITNESSES_BOUND", data: { witnesses: [], policy: { quorum: 1, requireOnOpen: false, maxUnwitnessedEvents: 1 } } }), code("INVALID_INPUT", "USE_WITNESS_METHODS"));
  let calls = 0;
  const added = await h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async (p) => { calls += 1; assert.ok(Object.isFrozen(p) && Object.isFrozen(p.event.data)); return byO2(p); } });
  assert.equal(calls, 1, "one authorize call per prepared event");
  assert.equal(added.bound, true);
  assert.equal(added.registered, true);
  assert.equal(added.checkpoint?.reason, "WITNESS_CHECK_PENDING", "a committed co-signed binding reports the suppressed checkpoint");
  const bound = h.state().events.at(-1).type === "WITNESSES_BOUND" ? h.state().events.at(-1) : h.state().events.findLast((e) => e.type === "WITNESSES_BOUND");
  assert.equal(bound.data.additionalControlAuthorizations.length, 1);
  assert.ok(h.sideKeys().includes(w2.verifierKey));
  await assert.rejects(h.handle.removeWitness(w2.verifierKey), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID");
  const removed = await h.handle.removeWitness(w2.verifierKey, { authorize: byO2 });
  assert.ok(removed.eventId !== undefined);
  assert.equal(removed.checkpoint?.reason, "WITNESS_CHECK_PENDING", "a committed co-signed unbinding reports the suppressed checkpoint");
  assert.equal(h.state().events.findLast((e) => e.type === "WITNESSES_UNBOUND").data.additionalControlAuthorizations.length, 1);
  assert.throws(() => h.handle.verify(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail?.reason === "NOT_CHECKED");
  await h.handle.checkWitnesses();
  assert.equal(h.handle.verify().ok, true);
});

test("KI 22 binding: a callback that changes the prepared copy, returns another event's signature, or returns garbage writes nothing", async (t) => {
  const w1 = await startFakeWitness({ seed: 21 }), w2 = await startFakeWitness({ seed: 22 });
  t.after(() => { w1.close(); w2.close(); });
  const h = await base(t, { witnesses: [w1] });
  await raise(h.handle);
  const head = h.state().head, side = h.sidePolicy();
  await assert.rejects(h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async (p) => { p.event.data.witnesses = []; return byO2(p); } }), TypeError);
  const other = await h.handle.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId: "x", principalId: "operations", exclusive: true } });
  await assert.rejects(h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async () => byO2(other) }), code("CONTROL_AUTHORIZATION_INVALID"));
  await assert.rejects(h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async () => [{ nonsense: true }] }), code("INVALID_INPUT", "AUTHORIZE_RESULT_INVALID"));
  assert.deepEqual(h.state().head, head, "nothing written");
  assert.deepEqual(h.sidePolicy(), side, "side-file policy as before");
});

test("KI 22 binding (Astra, case 1): while A waits for its co-signer, handle B writes at once (no lock held) and binds another witness; A then gets HISTORY_CONFLICT before touching the side file, and B's change stays", async (t) => {
  const w1 = await startFakeWitness({ seed: 31 }), w2 = await startFakeWitness({ seed: 32 }), w3 = await startFakeWitness({ seed: 33 });
  t.after(() => { w1.close(); w2.close(); w3.close(); });
  const h = await base(t, { witnesses: [w1] });
  await raise(h.handle);
  const b = h.open();
  let release, entered;
  const waiting = new Promise((resolve) => { entered = resolve; });
  const gate = new Promise((resolve) => { release = resolve; });
  const a = h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async (p) => { entered(); await gate; return byO2(p); } });
  await waiting;
  // B is not blocked by A's wait: a co-signed role, then a co-signed binding of w3, both recorded now.
  await coSigned(b, "ROLE_CREATED", { roleId: "auditor", principalId: "operations", exclusive: true });
  await b.addWitness({ url: w3.url, verifierKey: w3.verifierKey }, {}, { authorize: byO2 });
  assert.ok(h.sideKeys().includes(w3.verifierKey));
  release();
  await assert.rejects(a, code("HISTORY_CONFLICT"));
  assert.ok(h.sideKeys().includes(w3.verifierKey), "B's witness kept");
  assert.equal(h.sideKeys().includes(w2.verifierKey), false, "A's witness never written");
  assert.equal(h.state().events.some((e) => e.type === "WITNESSES_BOUND" && e.data.witnesses.some((w) => w.verifierKey === w2.verifierKey)), false);
  // A again, after the conflict: recorded.
  await h.open().addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: byO2 });
  assert.deepEqual(h.sideKeys(), [w1.verifierKey, w2.verifierKey, w3.verifierKey].sort());
  assert.equal(h.open().verify().ok, true);
});

test("KI 22 binding (Astra, case 2): after A's signatures are in, B binds another witness while A brings the witnesses up to date; A's submit is HISTORY_CONFLICT and its undo removes only its own witness", async (t) => {
  const w1 = await startFakeWitness({ seed: 41 }), w2 = await startFakeWitness({ seed: 42 }), w3 = await startFakeWitness({ seed: 43 });
  t.after(() => { w1.close(); w2.close(); w3.close(); });
  let armed = false, b, fired = false, bError, aSideBeforeB, h;
  // A's fetch: once A's co-signatures are in, the first witness request A makes (its side-file change and flush, before
  // the submit) lets B commit first.
  const fetch = async (url, init) => {
    if (armed && !fired) {
      fired = true;
      aSideBeforeB = h.sideKeys().includes(w2.verifierKey);
      try { await b.addWitness({ url: w3.url, verifierKey: w3.verifierKey }, {}, { authorize: byO2 }); } catch (error) { bError = error; }
    }
    return globalThis.fetch(url, init);
  };
  h = await base(t, { witnesses: [w1], fetch });
  await raise(h.handle);
  b = h.open({ witness: { witnesses: [{ url: w1.url, verifierKey: w1.verifierKey }], mode: "sync" } });
  const aResult = await h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async (p) => { const entries = await byO2(p); armed = true; return entries; } }).then((r) => ({ ok: r }), (e) => ({ error: e }));
  assert.equal(fired, true, "A made a witness request between its signatures and its submit");
  assert.equal(aSideBeforeB, true, "A's side-file change was already written when B committed (so the undo is exercised)");
  assert.equal(bError, undefined, `B's binding inside A's flush (${bError?.code}: ${bError?.message})`);
  assert.equal(aResult.error?.code, "HISTORY_CONFLICT", `A must conflict (${aResult.error?.message ?? "A succeeded"})`);
  assert.equal(fired, true, "B ran between A's side-file change and A's submit");
  assert.equal(bError, undefined, `B's binding was recorded (${bError?.code} ${bError?.message})`);
  const keys = h.sideKeys();
  assert.ok(keys.includes(w3.verifierKey), "B's witness kept");
  assert.equal(keys.includes(w2.verifierKey), false, "A's own witness taken back out");
  assert.ok(h.state().events.some((e) => e.type === "WITNESSES_BOUND" && e.data.witnesses.some((w) => w.verifierKey === w3.verifierKey)), "B's binding recorded");
  assert.equal(h.open().verify().ok, true);
});

test("KI 22 binding (Astra, review): while a co-signed unbinding that accepts a loss waits, the same handle's other writes still see the witnesses' alarms; once the entries are in, the unbinding is recorded", async (t) => {
  const a = await startFakeWitness({ name: "loss-a", seed: 61 }), b = await startFakeWitness({ name: "loss-b", seed: 62 });
  t.after(() => { a.close(); b.close(); });
  const h = await base(t, { witnesses: [a, b] });
  await raise(h.handle);
  const SUFFIXES = ["", ".head", ".anchors", ".witness.json"];
  const old = Object.fromEntries(SUFFIXES.map((x) => [x, existsSync(h.historyFile + x) ? readFileSync(h.historyFile + x) : undefined]));
  await coSigned(h.handle, "ROLE_CREATED", { roleId: "lost-1", principalId: "operations", exclusive: true });
  await coSigned(h.handle, "ROLE_CREATED", { roleId: "lost-2", principalId: "operations", exclusive: true });
  h.handle.close?.();
  // A real loss: the surviving copy is the old one; both witnesses hold heads it lacks.
  resetWitnessViews();
  for (const [x, bytes] of Object.entries(old)) { if (bytes === undefined) rmSync(h.historyFile + x, { force: true }); else writeFileSync(h.historyFile + x, bytes, { mode: 0o600 }); }
  const owner = h.open({ witnessRecovery: true });
  const role = (id) => coSigned(owner, "ROLE_CREATED", { roleId: id, principalId: "operations", exclusive: true });
  await assert.rejects(role("before"), code("ROLLBACK_DETECTED"));
  let during;
  const change = await owner.removeWitness([a.url, b.url], {
    acceptRemoteLoss: true, reason: "restored the last backup",
    authorize: async (p) => {
      // The same handle, mid-wait: the accepted loss must not be in force yet.
      during = await role("during").then(() => "WRITTEN", (e) => e.code);
      return byO2(p);
    },
  });
  assert.equal(during, "ROLLBACK_DETECTED", "a write through the same handle during the wait still sees the alarms");
  assert.equal(change.acceptedLoss?.reason, "restored the last backup");
  assert.ok(h.state().events.findLast((e) => e.type === "WITNESSES_UNBOUND").data.additionalControlAuthorizations.length === 1);
  assert.equal(h.state().events.some((e) => e.data?.roleId === "during"), false);
  await role("after");
  assert.equal(owner.verify().ok, true);
});

// ---------------------------------------------------------------- handover

async function handoverBase(t, options = {}) {
  const h = await base(t, options);
  await h.handle.createAgent({ id: "bea" });
  await h.handle.createAgent({ id: "cal" });
  await h.handle.createRole({ id: "reviewer" });
  await h.handle.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await h.handle.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await h.handle.grant({ id: "access", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: Date.now() + 86_400_000 });
  await raise(h.handle);
  return h;
}

test("KI 22 handover: refused alone under threshold 2 (nothing written); with authorize, dry-run then retire, transfer and the seal, each co-signed", async (t) => {
  const h = await handoverBase(t);
  const head = h.state().head;
  await assert.rejects(h.handle.succeed(SUCC), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2);
  assert.deepEqual(h.state().head, head);
  const seen = [];
  const done = await h.handle.succeed(SUCC, { authorize: async (p) => { seen.push(p.event.id); return byO2(p); } });
  assert.equal(done.dryRun, "CHECKED");
  assert.deepEqual(done.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  assert.deepEqual(seen, done.eventIds, "one authorize call per step and the seal, in order");
  for (const id of done.eventIds) assert.equal(h.state().events.find((e) => e.id === id).data.additionalControlAuthorizations.length, 1);
  assert.deepEqual(successionsInProgress(h.state()), []);
  assert.equal(h.handle.verify().ok, true);
});

test("KI 22 handover: with an async-only signer (a hardware key, a person) the dry run still runs, unsigned; an impossible second step writes nothing (Astra 174501Z)", async (t) => {
  const local = signerFromKeyPair(O1);
  const asyncOnly = Object.freeze({ keyId: local.keyId, scheme: local.scheme, credential: local.credential, signHash: async (hash, context) => local.signHash(hash, context) });
  const h = await handoverBase(t, { signer: asyncOnly });
  const head = h.state().head;
  let asked = 0;
  await assert.rejects(h.handle.succeed({ ...SUCC, toAgent: "nobody" }, { authorize: async (p) => { asked += 1; return byO2(p); } }), code("TRANSITION_REJECTED", "SUCCESSION_DRY_RUN"));
  assert.deepEqual(h.state().head, head, "the retirement is not written");
  assert.equal(asked, 0, "no co-signer was asked");
  const done = await h.handle.succeed(SUCC, { authorize: byO2 });
  assert.equal(done.dryRun, "CHECKED");
  assert.deepEqual(done.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
});

test("KI 22 handover: a dry run refuses a succession that cannot complete, before anything is written", async (t) => {
  const h = await handoverBase(t);
  const head = h.state().head;
  await assert.rejects(h.handle.succeed({ ...SUCC, toAgent: "nobody" }, { authorize: byO2 }), code("TRANSITION_REJECTED", "SUCCESSION_DRY_RUN"));
  assert.deepEqual(h.state().head, head);
});

test("KI 22 handover: interrupted after step 1 → in progress (visible); authority-granting control events refused, a revocation passes; resume completes it; then the held-back event is accepted", async (t) => {
  const h = await handoverBase(t);
  await assert.rejects(h.handle.succeed(SUCC, { authorize: async (p) => { if (p.event.id.endsWith(":transfer")) throw new Error("co-signer away"); return byO2(p); } }), /co-signer away/);
  const inProgress = successionsInProgress(h.state());
  assert.deepEqual(inProgress.map((s) => [s.handoverId, s.step, s.steps]), [["h:1", 1, 2]]);
  // Held back: a new agent (AGENT_CREATED grants a principal's authority to a new party), refused at prepare already.
  await assert.rejects(coSigned(h.handle, "AGENT_CREATED", { agentId: "dan", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 }), (e) => e.code === "TRANSITION_REJECTED" && e.detail.reason === "SUCCESSION_IN_PROGRESS" && e.detail.handoverId === "h:1");
  // Never held back: a revocation (power-reducing).
  assert.ok(SUCCESSION_EXEMPT_TYPES.has("AUTHORITY_REVOKED"));
  await coSigned(h.handle, "AUTHORITY_REVOKED", { authorityId: "access", revokerId: "operations" });
  const resumed = await h.handle.succeed(SUCC, { authorize: byO2 });
  assert.deepEqual(resumed.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  assert.deepEqual(successionsInProgress(h.state()), []);
  await coSigned(h.handle, "AGENT_CREATED", { agentId: "dan", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 });
  assert.equal(h.handle.verify().ok, true);
});

test("KI 22 handover: abandonSuccession closes a stuck succession with a co-signed checkpoint at handover:<id>:abandoned; the held-back event is then accepted", async (t) => {
  const h = await handoverBase(t);
  await assert.rejects(h.handle.succeed(SUCC, { authorize: async (p) => { if (p.event.id.endsWith(":transfer")) throw new Error("gone for good"); return byO2(p); } }), /gone for good/);
  await assert.rejects(h.handle.abandonSuccession({ id: "h:9" }, { authorize: byO2 }), code("INVALID_INPUT", "NO_SUCCESSION_IN_PROGRESS"));
  await assert.rejects(h.handle.abandonSuccession({ id: "h:1" }), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID");
  await h.handle.abandonSuccession({ id: "h:1" }, { authorize: byO2 });
  const abandoned = h.state().events.find((e) => e.id === "handover:h:1:abandoned");
  assert.equal(abandoned.type, "STATE_CHECKPOINT");
  assert.equal(abandoned.data.checkpointId, "handover:h:1:abandoned");
  assert.deepEqual(successionsInProgress(h.state()), []);
  await coSigned(h.handle, "AGENT_CREATED", { agentId: "dan", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 });
  assert.equal(h.handle.verify().ok, true);
});

/** A signer that does its part until the seal is asked for, then fails with `failure`. */
const failingAtSeal = (failure) => {
  const local = signerFromKeyPair(O1), state = { fail: false };
  const signer = Object.freeze({ keyId: local.keyId, scheme: local.scheme, credential: local.credential, signHash: async (hash, context) => { if (state.fail) throw failure; return local.signHash(hash, context); } });
  return { signer, state };
};
const coded = (code, message) => Object.assign(new Error(message), { code });
for (const [name, make, reason] of [
  ["the co-signer's deadline passes (the command line's COSIGN_TIMEOUT)", () => ({ seal: () => { throw coded("COSIGN_TIMEOUT", "nobody signed in time"); } }), "NO_SIGNER"],
  ["the co-signer's deadline passes (the owner API's reason)", () => ({ seal: () => { throw new core.IronTrellisError("INVALID_INPUT", false, "nobody signed in time", { reason: "COSIGN_TIMEOUT" }); } }), "NO_SIGNER"],
  ["the co-signer refuses", () => ({ seal: () => { throw new Error("I do not sign this"); } }), "SIGNER_FAILED"],
  ["the co-signer gives no signature", () => ({ seal: () => [] }), "NO_SIGNER"],
  ["this handle's signer breaks off", () => failingAtSeal(new core.EngineError("SIGNER_FAILED", "the agent went away")), "SIGNER_FAILED"],
  ["this handle's key is no longer in the agent", () => failingAtSeal(new core.EngineError("KEY_UNAVAILABLE", "the agent does not list the key")), "NO_SIGNER"],
]) {
  test(`KI 22 handover, the seal is not signed: ${name}: the handover is recorded, the seal is reported as missing, and the same succeed adds it`, async (t) => {
    const { seal, signer, state } = make();
    const h = await handoverBase(t, { signer });
    const done = await h.handle.succeed(SUCC, { authorize: async (p) => {
      if (p.event.id.endsWith(":transfer") && state !== undefined) { const entries = await byO2(p); state.fail = true; return entries; }
      return p.event.type === "STATE_CHECKPOINT" && seal !== undefined ? seal() : byO2(p);
    } });
    assert.equal(done.status, "HANDOVER_RECORDED");
    assert.deepEqual(done.eventIds, ["handover:h:1:retire", "handover:h:1:transfer"]);
    assert.deepEqual([done.checkpoint.code, done.checkpoint.reason], ["CHECKPOINT_SUPPRESSED", reason]);
    assert.equal(h.state().events.at(-1).id, "handover:h:1:transfer", "no seal is written");
    if (state !== undefined) state.fail = false;
    const again = await h.handle.succeed(SUCC, { authorize: byO2 });
    assert.equal(again.checkpoint, undefined);
    assert.equal(h.state().events.at(-1).id, "handover:h:1:checkpoint");
    assert.equal(h.handle.verify().ok, true);
  });
}
for (const [name, seal, cause] of [
  ["an invalid signature that was given (the command line's COSIGN_ENTRY_INVALID)", () => { throw coded("COSIGN_ENTRY_INVALID", "the signature of owner:2 does not verify"); }, "the signature of owner:2 does not verify"],
  ["a rollback the co-signer's side found", () => { throw new core.IronTrellisError("ROLLBACK_DETECTED"); }, "ROLLBACK_DETECTED"],
  ["the history file is cut back meanwhile, and nobody signs", (h) => { const lines = readFileSync(h.historyFile, "utf8").split("\n"); writeFileSync(h.historyFile, `${lines.slice(0, -2).join("\n")}\n`); throw coded("COSIGN_TIMEOUT", "nobody signed in time"); }],
  ["the history file is changed meanwhile, and nobody signs", (h) => { writeFileSync(h.historyFile, readFileSync(h.historyFile, "utf8").replace("operations", "0perations")); throw coded("COSIGN_TIMEOUT", "nobody signed in time"); }],
]) {
  test(`KI 22 handover, a finding at the seal is still a finding: ${name}`, async (t) => {
    const h = await handoverBase(t);
    await assert.rejects(h.handle.succeed(SUCC, { authorize: async (p) => p.event.type === "STATE_CHECKPOINT" ? seal(h) : byO2(p) }), (e) => {
      assert.equal(e.code, "COMMITTED_WITH_FINDING");
      if (cause !== undefined) assert.match(JSON.stringify(e.detail), new RegExp(cause));
      return true;
    });
  });
}

test("KI 22 rotation: a prepared rotation from another handle, or one another call already committed, is INVALID_INPUT, never a TypeError (Astra 174501Z)", async (t) => {
  const w1 = await startFakeWitness({ seed: 71 });
  t.after(() => w1.close());
  const h = await base(t, { witnesses: [w1] });
  await raise(h.handle);
  // The other handle is opened first: opening a handle settles pending key files no epoch declares (by design).
  const other = h.open();
  const prepared = await h.handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 } });
  const entries = await byO2(prepared);
  await assert.rejects(other.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries }), code("INVALID_INPUT"));
  await assert.rejects(other.commitOwnerKeyRotation({ ...prepared }, { additionalAuthorizations: entries }), code("INVALID_INPUT"));
  const results = await Promise.allSettled([h.handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries }), h.handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries })]);
  const shown = results.map((r) => r.status === "fulfilled" ? "fulfilled" : `${r.reason?.constructor?.name} ${r.reason?.code} ${r.reason?.message}`).join(" | ");
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1, `committed once: ${shown}`);
  const refused = results.find((r) => r.status === "rejected");
  assert.ok(!(refused.reason instanceof TypeError), `not a TypeError: ${refused.reason}`);
  assert.equal(refused.reason.code, "INVALID_INPUT");
  assert.equal(h.open().verify().ok, true);
});

// ---------------------------------------------------------------- the guard's own integrity (Astra, KI 22 review 174319Z)

test("KI 22 guard: SUCCESSION_EXEMPT_TYPES cannot be changed from JavaScript, and a mutation attempt leaves the guard as it was", async (t) => {
  assert.equal(typeof SUCCESSION_EXEMPT_TYPES.add, "undefined");
  assert.ok(Object.isFrozen(SUCCESSION_EXEMPT_TYPES));
  assert.throws(() => { "use strict"; SUCCESSION_EXEMPT_TYPES.add = () => {}; }, TypeError);
  try { Set.prototype.add.call(SUCCESSION_EXEMPT_TYPES, "AGENT_CREATED"); } catch { /* not a Set: refused */ }
  assert.equal(SUCCESSION_EXEMPT_TYPES.has("AGENT_CREATED"), false);
  // The real guard, on a real in-progress succession, still holds AGENT_CREATED back.
  const h = await handoverBase(t);
  await assert.rejects(h.handle.succeed(SUCC, { authorize: async (p) => { if (p.event.id.endsWith(":transfer")) throw new Error("away"); return byO2(p); } }), /away/);
  await assert.rejects(coSigned(h.handle, "AGENT_CREATED", { agentId: "dan", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 }), code("TRANSITION_REJECTED", "SUCCESSION_IN_PROGRESS"));
});

/** A state holding just the given events by position (all successionsInProgress / successionBlockFailure read). */
const fakeState = (events) => ({ head: { hash: `0x${String(events.length).padStart(64, "0")}`, position: events.length - 1 }, events, eventPositionsById: new Map(events.map((e, i) => [e.id, i])) });
const RETIRE = { id: "handover:h:1:retire", type: "AGENT_TERMINATED", data: { agentId: "bea", principalId: "operations", successionRuleId: "rule:1", roleId: "reviewer", roleTenureId: "shift:1" } };
const TRANSFER = { id: "handover:h:1:transfer", type: "ROLE_TRANSFERRED", data: { roleId: "reviewer", fromAgentId: "bea", fromRoleTenureId: "shift:1", toAgentId: "cal", toRoleTenureId: "shift:2", toTenureNumber: 2, principalId: "operations", transferKind: "SUCCESSION", successionRuleId: "rule:1" } };

test("KI 22 guard: steps are bound to event type and data, not ids: forged transfer, abandonment and retire ids change nothing", () => {
  const genesis = { id: "event:genesis", type: "PRINCIPAL_CREATED", data: {} };
  // A genuine retire: in progress; the genuine transfer is the only control event let through by id.
  const open = fakeState([genesis, RETIRE]);
  assert.deepEqual(successionsInProgress(open).map((s) => s.handoverId), ["h:1"]);
  assert.equal(successionBlockFailure(open, TRANSFER), undefined, "the succession's own transfer passes");
  // A forged transfer id on another type is held back.
  assert.equal(successionBlockFailure(open, { id: "handover:h:1:transfer", type: "AGENT_CREATED", data: { agentId: "mallory" } })?.handoverId, "h:1");
  // A transfer-typed event under that id but for another role or rule is held back too.
  assert.equal(successionBlockFailure(open, { ...TRANSFER, data: { ...TRANSFER.data, roleId: "admin" } })?.handoverId, "h:1");
  assert.equal(successionBlockFailure(open, { ...TRANSFER, data: { ...TRANSFER.data, transferKind: "DELEGATION" } })?.handoverId, "h:1");
  // A forged :abandoned id on a non-checkpoint does not end the succession; a checkpoint with the wrong checkpointId neither.
  assert.deepEqual(successionsInProgress(fakeState([genesis, RETIRE, { id: "handover:h:1:abandoned", type: "ROLE_CREATED", data: { roleId: "x" } }])).length, 1);
  assert.deepEqual(successionsInProgress(fakeState([genesis, RETIRE, { id: "handover:h:1:abandoned", type: "STATE_CHECKPOINT", data: { checkpointId: "other" } }])).length, 1);
  assert.deepEqual(successionsInProgress(fakeState([genesis, RETIRE, { id: "handover:h:1:abandoned", type: "STATE_CHECKPOINT", data: { checkpointId: "handover:h:1:abandoned" } }])).length, 0);
  // A forged :transfer id on another type does not complete it.
  assert.deepEqual(successionsInProgress(fakeState([genesis, RETIRE, { id: "handover:h:1:transfer", type: "ROLE_CREATED", data: { roleId: "x" } }])).length, 1);
  assert.deepEqual(successionsInProgress(fakeState([genesis, RETIRE, TRANSFER])).length, 0);
  // A forged :retire id on another type, or a termination without a succession rule, starts nothing.
  assert.deepEqual(successionsInProgress(fakeState([genesis, { id: "handover:h:2:retire", type: "AGENT_CREATED", data: { agentId: "bea" } }])), []);
  assert.deepEqual(successionsInProgress(fakeState([genesis, { id: "handover:h:2:retire", type: "AGENT_TERMINATED", data: { agentId: "bea", roleId: "r" } }])), []);
});

// ---------------------------------------------------------------- a process killed while waiting (condition 2)

const runChild = async (t, args, marker) => {
  const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", CHILD, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  let err = "";
  child.stderr.on("data", (c) => { err += c; });
  const exited = new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal })));
  t.after(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } });
  for (let i = 0; i < 300 && !existsSync(marker); i += 1) {
    const early = await Promise.race([exited, new Promise((resolve) => setTimeout(() => resolve(undefined), 100))]);
    if (early !== undefined) throw new Error(`the child exited before waiting: ${JSON.stringify(early)} ${err}`);
  }
  assert.ok(existsSync(marker), `the child reached its authorize wait (${err})`);
  child.kill("SIGKILL");
  assert.deepEqual(await exited, { code: null, signal: "SIGKILL" });
};

test("KI 22 crash: a process killed while waiting for a binding's co-signer leaves the history and side file as they were; the next call records the binding", async (t) => {
  const w1 = await startFakeWitness({ seed: 51 }), w2 = await startFakeWitness({ seed: 52 });
  t.after(() => { w1.close(); w2.close(); });
  const h = await base(t, { witnesses: [w1] });
  await raise(h.handle);
  const head = h.state().head, side = h.sidePolicy(), marker = `${h.historyFile}.child-waiting`;
  await runChild(t, ["bind", h.historyFile, JSON.stringify(h.domain), marker, w2.url, w2.verifierKey], marker);
  assert.deepEqual(h.state().head, head, "nothing appended");
  assert.deepEqual(h.sidePolicy(), side, "side-file policy unchanged");
  const again = await h.open().addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: byO2 });
  assert.equal(again.bound, true);
  assert.equal(h.open().verify().ok, true);
});

test("KI 22 crash: a process killed while waiting on the transfer's co-signer leaves step 1 written; status shows it in progress; succeed resumes and completes it", async (t) => {
  const h = await handoverBase(t);
  const marker = `${h.historyFile}.child-waiting`;
  await runChild(t, ["succeed", h.historyFile, JSON.stringify(h.domain), marker], marker);
  assert.ok(h.state().eventPositionsById.has("handover:h:1:retire"));
  assert.equal(h.state().eventPositionsById.has("handover:h:1:transfer"), false);
  assert.deepEqual(successionsInProgress(h.state()).map((s) => s.handoverId), ["h:1"]);
  const reopened = h.open();
  await assert.rejects(coSigned(reopened, "ROLE_CREATED", { roleId: "auditor", principalId: "operations", exclusive: true }), code("TRANSITION_REJECTED", "SUCCESSION_IN_PROGRESS"));
  const resumed = await reopened.succeed(SUCC, { authorize: byO2 });
  assert.deepEqual(resumed.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  assert.deepEqual(successionsInProgress(h.state()), []);
  assert.equal(reopened.verify().ok, true);
});

for (const change of ["advanced", "unreachable", "required by minimum policy"]) test("co-signed witness loss rechecks the reviewed head when the witness becomes " + change, async t => {
  const w = await startFakeWitness({ name: "binding-recheck", seed: 710 });
  t.after(() => w.close());
  const h = await base(t, { witnesses: [w] });
  t.after(() => h.handle.close());
  await raise(h.handle);
  await h.handle.flush();
  const backup = h.historyFile + ".backup";
  for (const suffix of ["", ".head", ".witness.json", ".anchors"]) {
    if (existsSync(h.historyFile + suffix)) writeFileSync(backup + suffix, readFileSync(h.historyFile + suffix), { mode: 0o600 });
  }
  const advance = id => coSigned(h.handle, "ROLE_CREATED", { roleId: id, principalId: "operations", exclusive: true });
  await advance("first-remote-role");
  await h.handle.flush();
  const before = readFileSync(backup), policy = JSON.parse(readFileSync(backup + ".witness.json")).policy;
  const historyId = h.state().eventHistoryHashes[0], reviewed = w.latest(historyId);
  const recovery = openLocalOwner({ ...h.common, historyFile: backup, witnessRecovery: true });
  t.after(() => recovery.close());
  const oldMinimum = process.env.IRONTRELLIS_WITNESS_POLICY;
  const restoreMinimum = () => {
    if (oldMinimum === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY;
    else process.env.IRONTRELLIS_WITNESS_POLICY = oldMinimum;
  };
  t.after(restoreMinimum);
  let visits = 0;
  await assert.rejects(recovery.removeWitness(w.url, { acceptRemoteLoss: true, reason: "Review backup",
    authorize: async prepared => {
      visits++;
      assert.deepEqual(prepared.event.data.acceptedLoss.heads[0].head, reviewed);
      if (change === "advanced") {
        await advance("second-remote-role");
        await h.handle.flush();
        assert.ok(w.latest(historyId).position > reviewed.position);
      } else if (change === "unreachable") w.state.down = true;
      else {
        const path = backup + ".minimum.json";
        // An explicit 0644: the policy file must not be group-writable, whatever the runner's umask (Ubuntu's default is 002).
        writeFileSync(path, JSON.stringify({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }] }), { mode: 0o644 });
        process.env.IRONTRELLIS_WITNESS_POLICY = path;
      }
      return byO2(prepared);
    } }), error => change === "advanced" ? error.detail?.reason === "WITNESS_LOSS_HEAD_CHANGED" :
      change === "unreachable" ? error.code === "WITNESS_UNAVAILABLE" : error.detail?.reason === "WITNESS_LOSS_SELECTION_CHANGED");
  restoreMinimum();
  assert.equal(visits, 1);
  assert.deepEqual(readFileSync(backup), before);
  assert.deepEqual(JSON.parse(readFileSync(backup + ".witness.json")).policy, policy);
  w.state.down = false;
  await assert.rejects(coSigned(recovery, "ROLE_CREATED", { roleId: "still-protected", principalId: "operations", exclusive: true }),
    error => error.code === "ROLLBACK_DETECTED");
});

// ---------------------------------------------------------------- MR-356: the witness-registration rethrow
// An offline witness addition inside its disposition scope, under a policy that needs two owner signatures, with an
// operation-bound authorizer (operationDeadline) that fails after the registration: owner.ts rethrows the failure with the
// registration evidence. An IronTrellisError keeps its own code and its detail (and so the detail's closed reason); any other
// failure is SIGNER_FAILED with its context and the authorizer's COSIGN_ code. Public API only; no seam.
const H356 = (c) => "0x" + c.repeat(64);
async function offlineAddFailing(t, inner) {
  const w = await startFakeWitness({ name: "mr356", seed: 356 });
  t.after(() => w.close());
  const h = await base(t);
  await raise(h.handle);
  h.handle.close();
  let asked = 0;
  const authorize = Object.assign(async () => { asked += 1; throw inner; }, { operationDeadline: Date.now() + 60_000 });
  const owner = await h.open({ authorize });
  t.after(() => owner.close());
  const disposition = { intentId: "ab".repeat(16), path: "witness add --allow-offline", noticeId: "witness.add.allow-offline/1", noticeSha256: H356("c"),
    reason: "the witness is being moved", intentAt: Date.now() - 1000, operator: { osUser: "ops", uid: 501, host: "build-1" } };
  let thrown;
  try { await owner.withDisposition(disposition, () => owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, {}, { allowOffline: true })); }
  catch (error) { thrown = error; }
  return { thrown, asked, w };
}

test("MR-356: an IronTrellisError INVALID_HISTORY from the authorizer keeps its code and its detail's closed reason and position, beside witnessRegistration", async (t) => {
  const inner = new core.IronTrellisError("INVALID_HISTORY", false, "record 7: record hash chain mismatch", { reason: "HASH_CHAIN", position: 7 });
  const { thrown, asked, w } = await offlineAddFailing(t, inner);
  assert.ok(thrown instanceof core.IronTrellisError, String(thrown?.stack ?? thrown));
  assert.ok(asked >= 1, "the authorizer was asked after the registration");
  assert.equal(w.state.registrations, 1);
  assert.equal(thrown.code, "INVALID_HISTORY");
  assert.equal(thrown.detail.reason, "HASH_CHAIN");
  assert.equal(thrown.detail.position, 7);
  assert.equal(thrown.detail.authorizerCode, undefined);
  assert.equal(thrown.detail.witnessRegistration.url, w.url);
  assert.equal(thrown.detail.witnessRegistration.verifierKey, w.verifierKey);
  assert.deepEqual(Object.keys(thrown.detail), ["reason", "position", "witnessRegistration"], "the inner detail first, then witnessRegistration");
  assert.match(thrown.message, /^record 7: record hash chain mismatch Witness registration at /);
});

test("MR-356: any other failure from the authorizer is SIGNER_FAILED: its context spread, its COSIGN_ code as authorizerCode, and witnessRegistration", async (t) => {
  const inner = Object.assign(new Error("co-signer did not answer"), { code: "COSIGN_TIMEOUT", context: { timeoutReason: "WAITING", waited: 2 } });
  const { thrown, w } = await offlineAddFailing(t, inner);
  assert.ok(thrown instanceof core.IronTrellisError, String(thrown?.stack ?? thrown));
  assert.equal(w.state.registrations, 1);
  assert.equal(thrown.code, "SIGNER_FAILED");
  assert.equal(thrown.detail.timeoutReason, "WAITING");
  assert.equal(thrown.detail.waited, 2);
  assert.equal(thrown.detail.authorizerCode, "COSIGN_TIMEOUT");
  assert.equal(thrown.detail.witnessRegistration.url, w.url);
  assert.deepEqual(Object.keys(thrown.detail), ["timeoutReason", "waited", "authorizerCode", "witnessRegistration"], "the context first, then authorizerCode, then witnessRegistration");
  assert.match(thrown.message, /^co-signer did not answer Witness registration at /);
});
