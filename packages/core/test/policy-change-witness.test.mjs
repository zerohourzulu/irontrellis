// A change of the owner policy (OWNER_KEYS_ROTATED that keeps every key) goes to the witnesses before the call returns, in mode
// "async" too, as a change of keys does. Left to the background worker it was lost with a handle closed at once: a leaver who
// still held a key and the next key could then bring an older copy to the witness first, and the true history was refused.
import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
core.setWitnessPolicyReader("operator"); // the operator's own program, as in post-commit-witness.test.mjs
const { createLocalOwner, openLocalOwner, createLocalDomain, authorizeControlEvent } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair: S } = await import("../src/signer.ts");
const { ownerKeyDigest } = await import("../src/owner-keys.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");

const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, `0x${n.toString(16).padStart(64, "0")}`);
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const ANNA = pair("owner:anna", 0xa501), BEN = pair("owner:ben", 0xa502), CORA = pair("owner:cora", 0xa503), NEXT = pair("next:1", 0xa511), LATER = pair("next:2", 0xa512);
const WITH_RECOVERY = { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" };
const headOf = ({ hash, position }) => ({ hash, position });
const caughtOf = async (fn) => { try { await fn(); return undefined; } catch (error) { return error; } };

/** Three owners, two must sign, recovery on with one committed next key, one bound witness in mode async that holds the head. */
async function company(t, seed) {
  const w = await startFakeWitness({ name: `policy-change-${seed}`, seed });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-policy-change-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const base = { historyFile, domain: createLocalDomain(), owner: "company", controller: "company", now: Date.now };
  const created = await createLocalOwner({ ...base, signer: S(ANNA), nextKey: false, coOwnerKeys: [pub(BEN), pub(CORA)],
    witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } });
  await created.flush();
  const setup = await created.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(ANNA), pub(BEN), pub(CORA)], nextKeyDigests: [ownerKeyDigest(pub(NEXT))], ownerPolicy: WITH_RECOVERY } });
  await created.submitControlEvent(setup, [await authorizeControlEvent(S(ANNA), setup)]);
  await created.flush();
  created.close();
  resetWitnessViews();
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const id = disk().eventHistoryHashes[0];
  assert.deepEqual(headOf(w.latest(id)), headOf(disk().head), "the witness holds the head at the start");
  const open = ({ signer = S(ANNA), ...extra } = {}) => openLocalOwner({ ...base, ...(signer === null ? {} : { signer }), ...extra });
  return { w, dir, base, id, disk, open };
}

const both = async (prepared) => [await authorizeControlEvent(S(ANNA), prepared), await authorizeControlEvent(S(BEN), prepared)];
const POLICY = { ownerPolicy: { threshold: 2 }, reason: "Cora left" }; // recovery off
/** One call on a fresh handle, closed right after it answered. */
const once = async (h, call, extra) => { const o = h.open(extra); try { return await call(o); } finally { o.close(); } };
const WAYS = {
  "rotateOwnerPolicy, co-signed through authorize": (h) => once(h, (o) => o.rotateOwnerPolicy(POLICY), { authorize: both }),
  "prepareOwnerPolicyRotation and submitControlEvent": (h) => once(h, async (o) => { const p = await o.prepareOwnerPolicyRotation(POLICY); return o.submitControlEvent(p, await both(p)); }),
};
const agentThenSync = (h) => once(h, async (o) => { const r = await o.createAgent({ id: "bea" }); await o.flush(); return r; }, { authorize: both });
for (const [n, [name, change]] of Object.entries(WAYS).entries()) {
  test(`async, live witness, handle closed at once: ${name}: the witness holds the new head and the answer reports nothing pending`, { timeout: 60000 }, async (t) => {
    const h = await company(t, 8100 + n);
    const result = await change(h);
    assert.deepEqual(headOf(h.w.latest(h.id)), headOf(result.head));
    assert.equal(result.witness, undefined, JSON.stringify(result.witness));
  });

  test(`async, witness away: ${name}: the change stands, the answer says WITNESS_DELIVERY_PENDING, and the next sync delivers it first`, { timeout: 60000 }, async (t) => {
    const h = await company(t, 8110 + n);
    const before = h.w.latest(h.id).position;
    h.w.down = true;
    const result = await change(h);
    assert.equal(result.witness?.code, "WITNESS_DELIVERY_PENDING", JSON.stringify(result));
    assert.equal(h.disk().events.at(-1).id, result.eventId, "the change stands");
    assert.equal(h.w.latest(h.id).position, before);
    h.w.down = false;
    resetWitnessViews();
    const later = await agentThenSync(h);
    assert.deepEqual(headOf(h.w.latest(h.id)), headOf(later.head));
    assert.equal(h.w.heads(h.id).map((s) => s.statement.head.position).find((p) => p > before), result.head.position, "the change goes first, then the later head");
    assert.equal(h.w.entries.filter((e) => e.kind === "ROTATED" && e.rotation.id === result.eventId).length, 1, "the witness recorded the change itself");
  });
}

test("async, one owner alone (threshold 1): rotateOwnerPolicy signed by the handle, closed at once: the witness holds it", { timeout: 60000 }, async (t) => {
  const w = await startFakeWitness({ name: "policy-change-alone", seed: 8120 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-policy-change-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const owner = await createLocalOwner({ historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "company", controller: "company", now: Date.now, coOwnerKeys: [pub(BEN)],
    witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } });
  await owner.flush();
  const result = await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 }, reason: "two of two" });
  owner.close();
  assert.deepEqual(headOf(w.latest(w.entries[0].historyId)), headOf(result.head));
});

test("async, submitted by a handle that holds no owner key: nothing can be sent, and the answer says so; an owner's sync delivers it", { timeout: 60000 }, async (t) => {
  const h = await company(t, 8160);
  const result = await once(h, async (o) => { const p = await o.prepareOwnerPolicyRotation(POLICY); return o.submitControlEvent(p, await both(p)); }, { signer: null });
  assert.deepEqual([result.witness?.code, result.witness?.reason], ["WITNESS_DELIVERY_PENDING", "KEY_UNAVAILABLE"], JSON.stringify(result));
  assert.match(result.witness.message, /^this handle holds no owner key in force, so it sent no head statement for position \d+; run irontrellis witness sync with an owner key$/);
  resetWitnessViews();
  await once(h, (o) => o.flush());
  assert.deepEqual(headOf(h.w.latest(h.id)), headOf(result.head));
});

test("async, a witness that refuses the change: COMMITTED_WITH_FINDING, as in mode sync; the change stands", { timeout: 60000 }, async (t) => {
  const h = await company(t, 8130);
  // The witness answers every question; only the change itself (POST …/key-events) is refused.
  const refusing = async (url, init) => (init?.method === "POST" && new URL(url).pathname.endsWith("/key-events")
    ? new Response(JSON.stringify({ error: { code: "REFUSED_BY_TEST", message: "refused" } }), { status: 422, headers: { "content-type": "application/json" } }) : globalThis.fetch(url, init));
  const witness = { witnesses: [{ url: h.w.url, verifierKey: h.w.verifierKey }], mode: "async", fetch: refusing };
  const caught = await caughtOf(() => once(h, (o) => o.rotateOwnerPolicy(POLICY), { authorize: both, witness }));
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  assert.equal(caught.detail.step, "the witness delivery");
  assert.match(caught.message, /REFUSED_BY_TEST/);
  assert.equal(h.disk().events.at(-1).id, caught.detail.eventId);
});

test("async, any other event keeps the background worker: no wait and no witness field, with the witness away", { timeout: 60000 }, async (t) => {
  const h = await company(t, 8140);
  h.w.down = true;
  const result = await once(h, (o) => o.createAgent({ id: "bea" }), { authorize: both });
  assert.equal(result.witness, undefined, JSON.stringify(result));
});

test("the leaver: recovery switched off and the handle closed at once; the takeover on an older copy is refused, and the true history goes on", { timeout: 60000 }, async (t) => {
  const h = await company(t, 8150);
  const older = join(h.dir, "older"), olderFile = join(older, "history.jsonl");
  mkdirSync(older, { mode: 0o700 });
  for (const end of ["", ".head", ".witness.json"]) copyFileSync(`${h.base.historyFile}${end}`, `${olderFile}${end}`);
  const change = await WAYS["rotateOwnerPolicy, co-signed through authorize"](h);
  resetWitnessViews();
  const cora = openLocalOwner({ ...h.base, historyFile: olderFile, signer: S(CORA) });
  const caught = await caughtOf(() => cora.recoverOwnerKeys({ revealed: [S(NEXT)], keepOwnerKeys: ["owner:cora"], nextPublicKeys: [LATER.credential], ownerPolicy: { threshold: 1 }, reason: "mine" }));
  cora.close();
  assert.equal(caught?.code, "ROLLBACK_DETECTED", String(caught));
  assert.equal(caught.detail?.reason, "WITNESS_AHEAD", JSON.stringify(caught.detail));
  assert.deepEqual(headOf(h.w.latest(h.id)), headOf(change.head));
  resetWitnessViews();
  const next = await agentThenSync(h);
  assert.deepEqual(headOf(h.w.latest(h.id)), headOf(next.head));
});
