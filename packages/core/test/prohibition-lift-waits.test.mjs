// Lifting a prohibition gives power back, so it waits like a grant: the writer's exemptions for power-reducing events (the
// limit of unwitnessed events, a remembered head refusal, a handover in progress, the time rule max(now, head)) hold for an
// AUTHORITY_REVOKED only by its effect (prEffective). What only reduces power, and a checkpoint, is never held back.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { MAX_UNWITNESSED_EXEMPT_TYPES } = await import("../src/types.ts");
const { writerExempt } = await import("../src/owner-policy.ts");

const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, `0x${n.toString(16).padStart(64, "0")}`);
const O1 = pair("owner:1", 0x7501), O2 = pair("owner:2", 0x7502);
const END = Date.now() + 86_400_000;
const LIMITS = { actions: ["read"], resources: ["doc:1"], expiresAt: END };
const SUBJECTS = { actorIds: ["bea"], roleIds: null, actions: null, resources: null };

/** Permissions with and without a prohibition under them, a GLOBAL and a ROOT prohibition, a budget and two handover rules. */
async function setup(t, { witness = false, ownerPolicy, coSigner } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lift-")));
  let tick = Date.now(), behind = 0;
  const now = () => (tick = Math.max(tick + 1, Date.now())) - behind;
  const common = { historyFile: join(dir, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1) };
  const created = await core.createLocalOwner({ ...common, coOwnerKeys: [{ keyId: O2.keyId, scheme: O2.scheme, credential: O2.credential }], nextKey: false, witness });
  for (const id of ["bea", "cal", "dan", "eve"]) await created.createAgent({ id });
  for (const [role, from, to] of [["reviewer", "bea", "cal"], ["clerk", "dan", "eve"]]) {
    await created.createRole({ id: role });
    await created.appoint({ agent: from, role, tenure: `${role}:1`, number: 1 });
    await created.declareSuccession({ id: `rule:${role}`, from, to, role });
  }
  await created.grant({ id: "spare", to: "bea", ...LIMITS });
  await created.grant({ id: "access", to: "bea", delegable: 1, ...LIMITS });
  await created.grant({ id: "anchored", to: "cal", delegable: 1, ...LIMITS });
  await created.prohibit({ id: "stop-global", actions: ["read"], resources: ["doc:1"], global: true });
  await created.prohibit({ id: "stop-root", root: "access", ...LIMITS });
  await created.prohibit({ id: "stop-below", root: "anchored", anchor: "anchored", from: "cal", ...LIMITS });
  await created.declareBudget({ budgetId: "month", subjects: SUBJECTS, metric: null, period: { kind: "NONE" }, amountCap: null, countCap: 5, perOperationCap: null, notBefore: null, expiresAt: null });
  if (ownerPolicy !== undefined) await created.rotateOwnerPolicy({ ownerPolicy });
  await created.flush();
  const owner = coSigner === undefined ? created : (created.close(), core.openLocalOwner({ ...common, authorize: coSigner }));
  t.after(() => { try { owner.close(); } catch { /* closed */ } rmSync(dir, { recursive: true, force: true }); });
  const state = () => openHistoryStore(common.historyFile, { inspect: true, witness: false }).state();
  return { owner, common, state, bytes: () => readFileSync(common.historyFile, "utf8"), clockBehind: (ms) => { behind = ms; } };
}
const signed = async (prepared, ...keys) => Promise.all(keys.map((key) => core.authorizeControlEvent(signerFromKeyPair(key), prepared)));
/** The two doors of the owner API: the method, and the prepared event a co-signature request is made of. */
const prepareRevocation = (h, authorityId) => h.owner.prepareControlEvent({ type: "AUTHORITY_REVOKED",
  data: { authorityId, revokerId: authorityId === "stop-global" ? h.state().genesis.globalPolicySourceId : "operations" } });
const submitRevocation = async (h, authorityId, ...keys) => { const prepared = await prepareRevocation(h, authorityId); return h.owner.submitControlEvent(prepared, await signed(prepared, ...keys)); };
/** What gives power: each prohibition, and a permission that an unrevoked prohibition is delegated under. */
const LIFTS = ["stop-global", "stop-root", "anchored"];
const newGrant = (h) => h.owner.grant({ id: "more", to: "bea", ...LIMITS });
/** What only reduces power, and the checkpoint: the owner can always do these. */
const REDUCTIONS = [
  ["withdraw a permission", (h) => h.owner.revoke("spare"), "AUTHORITY_REVOKED"],
  ["advance an epoch", (h) => h.owner.advanceEpoch({ agent: "bea", from: 1, to: 2 }), "CONTROL_EPOCH_ADVANCED"],
  ["end an agent", (h) => h.owner.terminate({ agent: "dan", succession: "rule:clerk", role: "clerk", tenure: "clerk:1" }), "AGENT_TERMINATED"],
  ["close a budget", (h) => h.owner.closeBudget({ budgetId: "month" }), "BUDGET_CLOSED"],
  ["write a checkpoint", (h) => h.owner.checkpoint(), "STATE_CHECKPOINT"],
];
const outcome = async (promise) => { try { await promise; return "recorded"; } catch (error) { return { code: error.code, reason: error.detail?.reason, message: error.message }; } };

test("with the witness away beyond the limit a prohibition is lifted no more than a permission is granted, by either door; reductions and the checkpoint go through; the lift works when the witness is back", async (t) => {
  const w = await startFakeWitness({ seed: 7510 });
  t.after(() => w.close());
  const h = await setup(t, { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async", maxUnwitnessedEvents: 2 } });
  w.down = true;
  for (const id of ["fay", "gil"]) await h.owner.createAgent({ id });
  const before = h.bytes(), asGrant = await outcome(newGrant(h));
  assert.deepEqual([asGrant.code, asGrant.reason], ["WITNESS_UNAVAILABLE", "MAX_UNWITNESSED"]);
  for (const id of LIFTS) {
    assert.deepEqual(await outcome(h.owner.revoke(id)), asGrant, `${id}: the same answer as for a grant`);
    assert.deepEqual(await outcome(submitRevocation(h, id, O1)), asGrant, `${id}: prepared and submitted`);
  }
  assert.equal(h.bytes(), before, "nothing was written");
  for (const [what, write, type] of REDUCTIONS) {
    assert.equal(await outcome(write(h)), "recorded", what);
    assert.equal(h.state().events.at(-1).type, type, what);
  }
  assert.equal((await outcome(h.owner.revoke("stop-root"))).reason, "MAX_UNWITNESSED", "still held back");
  w.down = false;
  await h.owner.flush();
  await h.owner.revoke("stop-root");
  await submitRevocation(h, "stop-global", O1);
  assert.equal(h.owner.verify().ok, true);
});

test("while a witness's head refusal is remembered a prohibition is not lifted, as a permission is not granted; reductions and the checkpoint are recorded", async (t) => {
  const w = await startFakeWitness({ seed: 7520 });
  t.after(() => w.close());
  const h = await setup(t, { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } });
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  assert.equal((await outcome(h.owner.createAgent({ id: "fay" }))).code, "COMMITTED_WITH_FINDING");
  const before = h.bytes();
  for (const write of [() => newGrant(h), ...LIFTS.flatMap((id) => [() => h.owner.revoke(id), () => submitRevocation(h, id, O1)])]) {
    const refused = await outcome(write());
    assert.deepEqual([refused.code, refused.reason], ["WITNESS_REJECTED", "HEAD_REFUSED"]);
  }
  assert.match((await outcome(newGrant(h))).message, /\. Revocations and checkpoints still go through$/);
  assert.match((await outcome(h.owner.revoke("stop-root"))).message, /A revocation that gives power back \(of a prohibition, .*\) waits; other revocations and checkpoints still go through$/);
  assert.equal(h.bytes(), before, "nothing was written");
  for (const [what, write, type] of REDUCTIONS) {
    await outcome(write(h)); // recorded; the witness refuses its head again, which the write reports as a finding
    assert.equal(h.state().events.at(-1).type, type, what);
  }
});

test("during a handover a prohibition is not lifted, by either door and before a co-signer is asked, and the refusal says until when; reductions and the checkpoint go through", async (t) => {
  let away = true;
  const asked = [];
  const coSigner = async (prepared) => {
    asked.push(prepared.event.id);
    if (away && prepared.event.id.endsWith(":transfer")) throw new Error("co-signer away");
    return signed(prepared, O2);
  };
  const h = await setup(t, { ownerPolicy: { threshold: 2 }, coSigner });
  const SUCCESSION = { id: "h:1", rule: "rule:reviewer", fromAgent: "bea", fromTenure: "reviewer:1", toAgent: "cal", toTenure: "reviewer:2", role: "reviewer", number: 2 };
  await assert.rejects(h.owner.succeed(SUCCESSION), /co-signer away/);
  const before = h.bytes(), requests = asked.length;
  for (const write of [newGrant(h), ...LIFTS.map((id) => h.owner.revoke(id)), ...LIFTS.map((id) => prepareRevocation(h, id))]) {
    const refused = await outcome(write);
    assert.deepEqual([refused.code, refused.reason], ["TRANSITION_REJECTED", "SUCCESSION_IN_PROGRESS"]);
    assert.match(refused.message, /authority and waits until it completes\. Finish it with succeed/);
  }
  assert.match((await outcome(h.owner.revoke("stop-root"))).message, /AUTHORITY_REVOKED of a prohibition, or of a permission that a prohibition is delegated under, gives authority/);
  assert.equal(h.bytes(), before, "nothing was written");
  assert.equal(asked.length, requests, "no co-signer was asked");
  for (const [what, write, type] of REDUCTIONS.filter(([, , type]) => type !== "CONTROL_EPOCH_ADVANCED" && type !== "AGENT_TERMINATED")) {
    assert.equal(await outcome(write(h)), "recorded", what);
    assert.equal(h.state().events.at(-1).type, type, what);
  }
  // bea is the retired agent of this handover: the epoch and the termination are shown on dan.
  assert.equal(await outcome(h.owner.advanceEpoch({ agent: "dan", from: 1, to: 2 })), "recorded");
  assert.equal(await outcome(REDUCTIONS.find(([, , type]) => type === "AGENT_TERMINATED")[1](h)), "recorded");
  away = false;
  await h.owner.succeed(SUCCESSION);
  await h.owner.revoke("stop-root");
  await submitRevocation(h, "stop-global", O1, O2);
  assert.equal(h.owner.verify().ok, true);
});

test("with a clock behind the head a lift is refused CLOCK_INVALID as a grant is; withdrawing a permission is written at the head's time", async (t) => {
  const h = await setup(t);
  h.clockBehind(60_000);
  const before = h.bytes();
  for (const write of [() => newGrant(h), ...LIFTS.flatMap((id) => [() => h.owner.revoke(id), () => prepareRevocation(h, id)])]) assert.equal((await outcome(write())).code, "CLOCK_INVALID");
  assert.equal(h.bytes(), before, "nothing was written");
  const { canonicalTime } = h.state().head;
  assert.equal((await prepareRevocation(h, "spare")).event.timestamp, canonicalTime);
  assert.equal((await h.owner.revoke("spare")).clock.code, "CLOCK_BEHIND_HEAD");
  assert.equal(h.state().events.at(-1).timestamp, canonicalTime);
  for (const [what, write] of REDUCTIONS.slice(1, 4)) assert.equal(await outcome(write(h)), "recorded", what);
  h.clockBehind(0);
  await h.owner.revoke("stop-root");
});

test("a batch is exempt from the witness limit only when every event of it is, each on its own preceding state", async (t) => {
  const w = await startFakeWitness({ seed: 7530 });
  t.after(() => w.close());
  const h = await setup(t, { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async", maxUnwitnessedEvents: 2 } });
  w.down = true;
  for (const id of ["fay", "gil"]) await h.owner.createAgent({ id });
  /** Revocations signed one after the other, each over the head the one before it leaves. */
  const batch = async (...ids) => {
    const events = [];
    let { state, head } = { state: h.state(), head: h.state().head };
    for (const [i, authorityId] of ids.entries()) {
      const event = { id: `event:batch-${head.position + 1}-${i}`, type: "AUTHORITY_REVOKED", timestamp: head.canonicalTime, data: { authorityId, revokerId: "operations" } };
      const challengeHash = core.controlAuthorizationHash({ domain: state.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
        previousHead: { hash: head.hash, position: head.position }, effectHash: core.controlEffectHash(event, state.hashAlgorithm) }, state.hashAlgorithm);
      events.push({ ...event, data: { ...event.data, controlAuthorization: await core.authorizeControlEvent(signerFromKeyPair(O1), { challengeHash }) } });
      const after = core.withProspectiveEvent(state, events.at(-1));
      assert.ok(after.ok, after.reason);
      ({ state, head } = after);
    }
    const store = openHistoryStore(h.common.historyFile, { signer: signerFromKeyPair(O1) });
    try { return await outcome((async () => store.appendAllAtExpectedHead(events, store.head()))()); } finally { store.close(); }
  };
  const before = h.bytes();
  // The last one: "anchored" alone reduces power once "stop-below" is lifted, but lifting that is in the same batch.
  for (const ids of [["stop-root"], ["spare", "stop-root"], ["stop-root", "spare"], ["stop-below", "anchored"]]) {
    assert.equal((await batch(...ids)).reason, "MAX_UNWITNESSED", ids.join(", "));
  }
  assert.equal(h.bytes(), before, "nothing was written");
  assert.equal(await batch("spare", "access"), "recorded");
});

test("an effect that is not known is not exempt; the other power-reducing types stay exempt by type", async (t) => {
  const h = await setup(t), state = h.state();
  const exempt = (event, at = state) => writerExempt(MAX_UNWITNESSED_EXEMPT_TYPES, event, at);
  const revocation = (authorityId) => ({ type: "AUTHORITY_REVOKED", data: { authorityId } });
  assert.equal(exempt(revocation("spare")), true);
  for (const event of [...LIFTS.map(revocation), revocation("nothing"), { type: "AUTHORITY_REVOKED" }, { type: "AUTHORITY_REVOKED", data: null }]) assert.equal(exempt(event), false, JSON.stringify(event));
  assert.equal(writerExempt(MAX_UNWITNESSED_EXEMPT_TYPES, revocation("spare"), undefined), false);
  assert.equal(exempt(revocation("access")), true, "stop-root only limits what is delegated from it and ends with it");
  for (const type of MAX_UNWITNESSED_EXEMPT_TYPES) if (type !== "AUTHORITY_REVOKED") assert.equal(exempt({ type }), true, type);
  assert.equal(exempt({ type: "AUTHORITY_GRANTED" }), false);
});
