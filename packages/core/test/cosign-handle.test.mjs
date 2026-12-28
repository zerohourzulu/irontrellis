// ROADMAP-RC3 1.1(b), core: a handle-level `authorize` (openLocalOwner / createLocalOwner). Every control write of the
// handle that needs more than its own key collects the rest through it (ordinary owner writes, owner policy rotation,
// key rotation, next-key commitment, an explicit checkpoint); one signature enough (M = 1) never calls it; an
// automatic checkpoint never calls it (it is suppressed, NO_SIGNER, and checkpointDue reports it).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalOwner, openLocalOwner, createLocalDomain, checkpointDue } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x7101), O2 = pair("owner:2", 0x7102), N1 = pair("next:1", 0x7201), N2 = pair("next:2", 0x7202);
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

/** A history created under one signature, its policy then raised to `ownerPolicy`; reopened with a recording authorizer. */
async function history(t, ownerPolicy, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cosign-handle-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const common = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1), witness: false };
  const created = await createLocalOwner({ ...common, coOwnerKeys: [pub(O2)], nextKey: false, ...extra });
  await created.createAgent({ id: "bea" });
  if (ownerPolicy !== undefined) await created.rotateOwnerPolicy({ ownerPolicy });
  await created.flush();
  created.close();
  const asked = [];
  const authorize = async (prepared) => { asked.push(prepared.event.type); return [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)]; };
  const handle = openLocalOwner({ ...common, authorize });
  t.after(() => { try { handle.close(); } catch { /* closed */ } });
  const open = (other) => { const h = openLocalOwner({ ...common, authorize: other }); t.after(() => { try { h.close(); } catch { /* closed */ } }); return h; };
  return { handle, asked, open, authorize, state: () => openHistoryStore(common.historyFile, { inspect: true, witness: false }).state() };
}
const GRANT = (id) => ({ id, to: "bea", actions: ["read"], resources: ["doc:1"], expiresAt: Date.now() + 86_400_000 });

test("1.1(b) core: M = 1 never calls the handle's authorizer (owner writes, explicit checkpoint, next-key commitment, key rotation, policy rotation)", async (t) => {
  const { handle, asked } = await history(t, undefined, { checkpointPolicy: { everyEvents: 1 } });
  await handle.createAgent({ id: "cal" });
  await handle.grant(GRANT("g1"));
  await handle.checkpoint({});
  await handle.commitNextKey({ nextPublicKey: N1.credential });
  await handle.rotateOwnerKey({ nextSigner: signerFromKeyPair(N1), retire: ["owner:1"], newNextPublicKey: N2.credential });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 1 } });
  assert.deepEqual(asked, []);
  assert.equal(handle.verify().ok, true);
});

test("1.1(b) core: under 2 of 2 the handle's authorizer co-signs ordinary owner writes, a policy rotation, a next-key commitment and a key rotation; the history verifies", async (t) => {
  const { handle, asked, state } = await history(t, { threshold: 2 });
  await handle.createAgent({ id: "cal" });
  await handle.grant(GRANT("g1"));
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2, labels: { "owner:2": "desk" } } });
  const committed = await handle.commitNextKey({ nextPublicKey: N1.credential, ownerPolicy: { threshold: 2 } });
  assert.equal(committed.nextKeyDigests.length, 1);
  const rotated = await handle.rotateOwnerKey({ nextSigner: signerFromKeyPair(N1), retire: ["owner:1"], ownerPolicy: { threshold: 2 } });
  assert.equal(rotated.preRotated, true);
  assert.deepEqual(asked, ["AGENT_CREATED", "AUTHORITY_GRANTED", "OWNER_KEYS_ROTATED", "OWNER_KEYS_ROTATED", "OWNER_KEYS_ROTATED"]);
  // ROTATED-RESUME-01: the key change's checkpoint is automatic, so it never calls the authorizer (1.1(b)); under 2 of 2 it
  // is held back (NO_SIGNER, never written short) and ownerKeyStatus names the command that writes it.
  assert.deepEqual([rotated.checkpointEventId, rotated.checkpoint?.code, rotated.checkpoint?.reason], [undefined, "CHECKPOINT_SUPPRESSED", "NO_SIGNER"]);
  assert.match(handle.ownerKeyStatus().rotationCheckpointMissing?.message ?? "", /irontrellis checkpoint create with .* signing \(as the owner key, or as a co-signer with --cosign-dir/);
  assert.deepEqual(handle.ownerKeyStatus().ownerKeys.map((k) => k.keyId), ["owner:2", "next:1"]);
  assert.equal(handle.verify().ok, true);
  assert.equal(state().events.at(-1).type, "OWNER_KEYS_ROTATED");
});

test("1.1(b) core: an automatic checkpoint never calls the authorizer: the write returns, the checkpoint is CHECKPOINT_SUPPRESSED {NO_SIGNER} and checkpointDue reports it; an explicit checkpoint is co-signed and clears it", async (t) => {
  const { handle, asked, state } = await history(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 } }, { checkpointPolicy: { everyEvents: 1 } });
  const result = await handle.createAgent({ id: "cal" });
  assert.equal(result.checkpoint?.code, "CHECKPOINT_SUPPRESSED");
  assert.equal(result.checkpoint?.reason, "NO_SIGNER");
  assert.deepEqual(asked, []);
  const due = checkpointDue(state());
  assert.equal(due.requiredSignatures, 2);
  assert.equal(due.everyEvents, 1);
  assert.ok(due.eventsSinceCheckpoint >= 1);
  await handle.checkpoint({});
  assert.deepEqual(asked, ["STATE_CHECKPOINT"]);
  assert.equal(checkpointDue(state()), undefined);
  assert.equal(handle.verify().ok, true);
});

test("1.1(b) core: a failing authorizer writes nothing of that event (its error is passed on)", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cosign-handle-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const common = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1), witness: false };
  const created = await createLocalOwner({ ...common, coOwnerKeys: [pub(O2)], nextKey: false });
  await created.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  await created.flush();
  created.close();
  const away = Object.assign(new Error("co-signer away"), { code: "COSIGN_TIMEOUT" });
  const handle = openLocalOwner({ ...common, authorize: async () => { throw away; } });
  t.after(() => handle.close());
  const before = openHistoryStore(common.historyFile, { inspect: true, witness: false }).state().events.length;
  await assert.rejects(handle.createAgent({ id: "bea" }), (e) => e === away);
  assert.equal(openHistoryStore(common.historyFile, { inspect: true, witness: false }).state().events.length, before);
});

test("4ge (Astra's G3 R3): rotateCounterparty under 2 of 2 co-signs both events through the handle's authorizer and writes them in ONE append", async (t) => {
  const { handle, asked, open, state } = await history(t, { threshold: 2 });
  const k1 = pair("acme:1", 0x7301), k2 = pair("acme:2", 0x7302);
  await handle.registerCounterparty({ counterpartyId: "acme", keys: [pub(k1)] });
  const before = state().events.length;
  asked.length = 0;
  const result = await handle.rotateCounterparty({ counterpartyId: "acme", keys: [pub(k2)] });
  const events = state().events;
  assert.deepEqual(asked, ["COUNTERPARTY_RETIRED", "COUNTERPARTY_REGISTERED"], "each event co-signed through the same authorizer");
  assert.deepEqual(events.slice(before).map((e) => e.type), ["COUNTERPARTY_RETIRED", "COUNTERPARTY_REGISTERED"]);
  assert.deepEqual([result.retired.eventId, result.registered.eventId], [events.at(-2).id, events.at(-1).id]);
  for (const e of events.slice(before)) assert.equal(e.data.additionalControlAuthorizations.length, 1, "owner:2's signature on each");
  assert.equal(core.replay(events).status, "ACCEPTED");
  // A co-signer that declines the second event: nothing at all is written (not even the retirement).
  const k3 = pair("acme:3", 0x7303), at = state().head;
  const declining = open(async (prepared) => {
    if (prepared.event.type === "COUNTERPARTY_REGISTERED") throw new Error("owner:2 declined the registration");
    return [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];
  });
  await assert.rejects(declining.rotateCounterparty({ counterpartyId: "acme", keys: [pub(k3)] }), /owner:2 declined the registration/);
  assert.deepEqual(state().head, at, "nothing written");
  assert.equal(state().counterparties.get("acme").status, "ACTIVE");
});


function rebindDisposition(verb, intent) {
  const path = `counterparty ${verb} --allow-key-rebind`;
  const notice = core.noticeForPath(path);
  return { path, intentId: intent.toString(16).padStart(32, "0"), noticeId: notice.noticeId,
    noticeSha256: core.noticeSha256(notice.text), reason: "Reviewed the replacement with the counterparty",
    intentAt: Date.now(), operator: { osUser: "fixture", uid: null, host: null } };
}

for (const [label, policy] of [
  ["2-of-2 throughout", { threshold: 2 }],
  ["two signatures for the disposition only", { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }],
  ["one signature for the disposition only", { threshold: 1, byType: { COUNTERPARTY_REGISTERED: 2, COUNTERPARTY_RETIRED: 2 } }],
]) {
  test(`operation-aware counterparty register and rotate commit the entire signed plan under ${label}`, async t => {
    const h = await history(t, policy, { versionSet: "2.3" });
    let base, rounds;
    const deadline = Date.now() + 60_000;
    const owner = h.open(Object.assign(async request => {
      const op = request.operation;
      assert.ok(Object.isFrozen(op.effects));
      assert.deepEqual(op.baseHead, base.head);
      assert.deepEqual(h.state().head, base.head);
      assert.equal(op.deadline, deadline);
      assert.deepEqual(request.event, op.effects[op.ordinal - 1]);
      assert.equal(op.ordinal, op.signedPrefix.length + 1);
      let at = base;
      for (const [i, event] of op.signedPrefix.entries()) {
        assert.deepEqual({ ...event, data: core.controlEffect(event.data) }, op.effects[i]);
        const replay = core.withProspectiveEvent(at, event);
        assert.ok(replay.ok, replay.reason);
        at = replay.state;
      }
      assert.deepEqual(request.previousHead, at.head);
      assert.equal(request.required, core.controlRuleAt(at, request.event, at.head.position + 1).required);
      rounds.push(op);
      return [await core.authorizeControlEvent(signerFromKeyPair(O2), request)];
    }, { operationDeadline: deadline }));
    const ids = new Set();
    for (const [idx, verb] of ["register", "rotate"].entries()) {
      base = h.state(); rounds = [];
      const d = rebindDisposition(verb, idx + 1);
      const args = { counterpartyId: "acme", keys: [pub(pair("acme:1", 0x7500 + idx))], allowKeyRebind: true };
      const result = await owner.withDisposition(d, () => verb === "register" ? owner.registerCounterparty(args) : owner.rotateCounterparty(args));
      const all = h.state().events.slice(base.events.length);
      assert.deepEqual(all.map(e => e.type), [...(verb === "rotate" ? ["COUNTERPARTY_RETIRED"] : []), "COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED"]);
      assert.deepEqual(result.coveredEventIds, all.slice(0, -1).map(e => e.id));
      assert.deepEqual(result.recordedIds, [all.at(-1).id]);
      assert.deepEqual(all.at(-1).data.coveredEventIds, result.coveredEventIds);
      assert.equal(all.at(-1).data.intentId, d.intentId);
      assert.equal(core.replay(h.state().events).status, "ACCEPTED");
      assert.deepEqual(rounds.map(r => r.ordinal), all.flatMap((e, i) => (policy.byType?.[e.type] ?? policy.threshold) > 1 ? [i + 1] : []));
      assert.equal(new Set(rounds.map(r => r.operationId)).size, 1);
      assert.ok(!ids.has(rounds[0].operationId)); ids.add(rounds[0].operationId);
      for (const r of rounds) {
        assert.ok(!ids.has(r.requestId)); ids.add(r.requestId);
        assert.deepEqual(r.effects, all.map(e => ({ ...e, data: core.controlEffect(e.data) })));
      }
    }
  });
}

test("a competing registration on the same handle proceeds during consent and only its event becomes durable", async t => {
  const h = await history(t, { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }, { versionSet: "2.3" });
  const args = id => ({ counterpartyId: id, keys: [pub(pair(id, id === "outer" ? 0x7610 : 0x7611))] });
  let arrived, resume;
  const waiting = new Promise(done => { arrived = done; });
  const release = new Promise(done => { resume = done; });
  const handle = h.open(Object.assign(async p => {
    arrived(); await release;
    return [await core.authorizeControlEvent(signerFromKeyPair(O2), p)];
  }, { operationDeadline: Date.now() + 60_000 }));
  const at = h.state().head;
  const pending = handle.withDisposition(rebindDisposition("register", 3), () => handle.registerCounterparty(args("outer")));
  await waiting;
  try { await handle.registerCounterparty(args("other")); } finally { resume(); }
  await assert.rejects(pending, e => e.code === "HISTORY_CONFLICT");
  assert.deepEqual(h.state().events.slice(at.position + 1).map(e => e.data.counterpartyId), ["other"]);
});

for (const [label, timing, reason] of [
  ["fractional absolute time", () => ({ operationDeadline: Date.now() + 60_000.5 }), "COSIGN_DEADLINE_INVALID"],
  ["unsafe absolute time", () => ({ operationDeadline: Number.MAX_SAFE_INTEGER + 1 }), "COSIGN_DEADLINE_INVALID"],
  ["nonfinite absolute time", () => ({ operationDeadline: NaN }), "COSIGN_DEADLINE_INVALID"],
  ["nonfinite monotonic time", () => ({ operationDeadline: Date.now() + 60_000, operationMonotonicDeadline: Infinity }), "COSIGN_DEADLINE_INVALID"],
  ["an explicit null monotonic time", () => ({ operationDeadline: Date.now() + 60_000, operationMonotonicDeadline: null }), "COSIGN_DEADLINE_INVALID"],
  ["invalid cap and past absolute time", () => ({ operationDeadline: 1, operationMonotonicDeadline: NaN }), "COSIGN_DEADLINE_INVALID"],
  ["elapsed monotonic time", () => ({ operationDeadline: Date.now() + 60_000, operationMonotonicDeadline: 0 }), "COSIGN_TIMEOUT"],
]) {
  test(`an operation with ${label} reports ${reason} before asking for signatures`, async t => {
    const h = await history(t, { threshold: 2 }, { versionSet: "2.3" });
    const owner = h.open(Object.assign(request => h.authorize(request), timing()));
    const at = h.state().head;
    await assert.rejects(owner.withDisposition(rebindDisposition("register", 4), () => owner.registerCounterparty({
      counterpartyId: "acme", keys: [pub(pair("acme:1", 0x7620))],
    })), error => {
      assert.equal(error.code, "INVALID_INPUT");
      assert.equal(error.mayHaveCommitted, false);
      assert.deepEqual(error.detail, { reason });
      return true;
    });
    assert.deepEqual(h.asked, []);
    assert.deepEqual(h.state().head, at);
  });
}

test("fractional monotonic milliseconds are valid for an operation", async t => {
  const h = await history(t, { threshold: 2 }, { versionSet: "2.3" });
  const owner = h.open(Object.assign(request => h.authorize(request), {
    operationDeadline: Date.now() + 60_000, operationMonotonicDeadline: Math.floor(performance.now()) + 60_000.5,
  }));
  await owner.withDisposition(rebindDisposition("register", 4), () => owner.registerCounterparty({
    counterpartyId: "acme", keys: [pub(pair("acme:1", 0x7620))], allowKeyRebind: true,
  }));
  assert.deepEqual(h.asked, ["COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.equal(core.replay(h.state().events).status, "ACCEPTED");
});

test("an expired operation deadline refuses before requesting signatures or writing covered events", async t => {
  const h = await history(t, { threshold: 2 }, { versionSet: "2.3" });
  const owner = h.open(Object.assign(async () => assert.fail("expired request reached the signer"), { operationDeadline: Date.now() - 1 }));
  const at = h.state().head;
  await assert.rejects(owner.withDisposition(rebindDisposition("register", 4), () => owner.registerCounterparty({
    counterpartyId: "acme", keys: [pub(pair("acme:1", 0x7620))],
  })), e => e.detail?.reason === "COSIGN_TIMEOUT");
  assert.deepEqual(h.state().head, at);
});

test("a rebind cannot commit when elapsed time reaches the deadline during collection", async t => {
  const h = await history(t, { threshold: 2 }, { versionSet: "2.3" });
  let elapsed = 10;
  t.mock.method(performance, "now", () => elapsed);
  const owner = h.open(Object.assign(async request => {
    const signature = await core.authorizeControlEvent(signerFromKeyPair(O2), request);
    if (request.operation.ordinal === 2) elapsed = 100;
    return [signature];
  }, { operationDeadline: Date.now() + 60_000, operationMonotonicDeadline: 100 }));
  const at = h.state().head;
  await assert.rejects(owner.withDisposition(rebindDisposition("register", 5), () => owner.registerCounterparty({
    counterpartyId: "acme", keys: [pub(pair("acme:1", 0x7650))],
  })), e => e.detail?.reason === "COSIGN_TIMEOUT");
  assert.deepEqual(h.state().head, at);
});
