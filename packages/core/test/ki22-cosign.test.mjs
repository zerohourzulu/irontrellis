// Known issue 22 (ROADMAP-RC3 1.1(a)): the owner writer paths that were signed by the handle's key alone now have a
// co-signed form. This file: commitNextKey under a rotation threshold of 2 (prepareNextKeyCommitment +
// commitOwnerKeyRotation), and the two-phase (witness-first) commit of a prepared rotation, co-signed or not.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, linkSync, mkdtempSync, renameSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalOwner, createLocalDomain } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair, pendingOwnerKeyPathFor } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x7001), O2 = pair("owner:2", 0x7002), O3 = pair("owner:3", 0x7003), N1 = pair("next:1", 0x7201), N2 = pair("next:2", 0x7202);
const code = (c, reason) => (e) => e.code === c && (reason === undefined || e.detail?.reason === reason);
const cosign = async (prepared, ...pairs) => Promise.all(pairs.map((p) => core.authorizeControlEvent(signerFromKeyPair(p), prepared)));

async function owner(t, options = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), signer: signerFromKeyPair(O1), witness: false, ...options };
  const handle = await createLocalOwner(config);
  return { handle, config, dir };
}
/** Moves the head with a co-signed control event (every owner write needs two signatures under threshold 2). */
const coSignedWrite = async (handle, roleId) => {
  const prepared = await handle.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId, principalId: "operations", exclusive: true } });
  return handle.submitControlEvent(prepared, await cosign(prepared, O1, O2));
};

test("KI 22: commitNextKey under a rotation threshold of 2 is refused alone; prepareNextKeyCommitment + a co-signature records it; a short set and a moved head are refused", async (t) => {
  const { handle } = await owner(t, { nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } }); // signed alone while M = 1
  // The known issue: the single-signer path refuses.
  await assert.rejects(handle.commitNextKey({ nextPublicKey: N1.credential }), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2 && e.detail.present === 1);
  // A moved head: prepared, then the history moves, then committed with a valid co-signature.
  const stale = await handle.prepareNextKeyCommitment({ nextPublicKey: N1.credential });
  assert.equal(stale.required, 2);
  assert.equal(stale.signedBy, "owner:1");
  const staleEntries = await cosign(stale, O2);
  await coSignedWrite(handle, "reviewer");
  await assert.rejects(handle.commitOwnerKeyRotation(stale, { additionalAuthorizations: staleEntries }), code("HISTORY_CONFLICT"));
  // Prepared again: a short set first (the prepared commitment stays committable), then the co-signature.
  const prepared = await handle.prepareNextKeyCommitment({ nextPublicKey: N1.credential });
  await assert.rejects(handle.commitOwnerKeyRotation(prepared), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2 && e.detail.present === 1);
  const before = handle.ownerKeyStatus();
  assert.equal(before.commitment, null);
  const committed = await handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: await cosign(prepared, O2) });
  assert.equal(committed.nextKeyDigests.length, 1);
  const status = handle.ownerKeyStatus();
  assert.deepEqual(status.ownerKeys.map((k) => k.keyId), ["owner:1", "owner:2"], "a commitment keeps every owner key");
  assert.deepEqual(status.ownerPolicy, { threshold: 2 }, "and restates the policy in force");
  assert.equal(status.commitmentRotations, 1);
  const last = handle.exportHistory().at(-1);
  assert.equal(last.type, "OWNER_KEYS_ROTATED");
  assert.equal(last.data.additionalControlAuthorizations.length, 1);
  assert.equal(handle.verify().ok, true);
  // Committed once.
  await assert.rejects(handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: await cosign(prepared, O2) }), code("INVALID_INPUT"));
});

test("a control event the rules refuse is refused with the reason the append gives, before any owner is asked to sign; the public prepare call still leaves that to the append", async (t) => {
  const { handle, config } = await owner(t, { nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  await handle.grant({ id: "g1", to: "bea", actions: ["read"], resources: ["doc:1"], expiresAt: 9_000_000_000_000 });
  await handle.createAgent({ id: "cal" });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  await handle.flush();
  handle.close();
  let asked = 0;
  const h = core.openLocalOwner({ ...config, authorize: async (prepared) => { asked += 1; return cosign(prepared, O2); } });
  t.after(() => h.close());
  const before = h.exportHistory().length;
  for (const [write, reason] of [
    [() => h.grant({ id: "g1", to: "bea", actions: ["read"], resources: ["doc:2"], expiresAt: 9_000_000_000_000 }), /event at position \d+ rejected: ./],
    [() => h.createAgent({ id: "bea" }), /agent cannot be created/],
    [() => h.revoke("nobody"), /event at position \d+ rejected: ./],
    [() => h.advanceEpoch({ agent: "bea", from: 4, to: 5 }), /epoch advance preconditions failed/],
  ]) {
    await assert.rejects(write(), (e) => {
      assert.equal(e.code, "TRANSITION_REJECTED");
      assert.deepEqual([e.mayHaveCommitted, e.detail.position, e.detail.code], [false, before, "TRANSITION_INVALID"]);
      assert.match(e.message, reason);
      return true;
    });
  }
  assert.equal(asked, 0, "no co-signer was asked");
  const prepared = await h.prepareControlEvent({ type: "AGENT_CREATED", data: { agentId: "bea", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 } });
  await assert.rejects(h.submitControlEvent(prepared, await cosign(prepared, O1, O2)), (e) => e.code === "TRANSITION_REJECTED" && /agent cannot be created/.test(e.message));
  assert.equal(h.exportHistory().length, before, "nothing was written");
  await h.grant({ id: "g2", to: "bea", actions: ["read"], resources: ["doc:2"], expiresAt: 9_000_000_000_000 });
  assert.equal(asked, 1, "a permitted event still goes to the co-signer");
  assert.equal(h.verify().ok, true);
});

test("an owner policy with a label or a class for a key that is no owner key is refused with the field and the key id; other policy failures carry no such detail", async (t) => {
  const { handle } = await owner(t, { nextKey: false, coOwnerKeys: [pub(O2)] });
  t.after(() => handle.close());
  const before = handle.exportHistory().length;
  for (const [ownerPolicy, detail] of [
    [{ threshold: 1, labels: { "owner:9": "Cora" } }, { code: "EVENT_DATA_INVALID", reason: "POLICY_NAMES_NO_OWNER_KEY", field: "labels", keyId: "owner:9" }],
    [{ threshold: 1, keyClasses: { "owner:9": "AGENT" } }, { code: "EVENT_DATA_INVALID", reason: "POLICY_NAMES_NO_OWNER_KEY", field: "keyClasses", keyId: "owner:9" }],
    [{ threshold: 3, labels: { "owner:9": "Cora" } }, { code: "EVENT_DATA_INVALID", reason: "POLICY_EXCEEDS_CREDENTIALS", field: "threshold", value: 3, credentials: 2 }],
    [{ threshold: 1, keyClasses: { "owner:1": "AGENT", "owner:2": "AGENT" } }, { code: "EVENT_DATA_INVALID" }],
  ]) await assert.rejects(handle.rotateOwnerPolicy({ ownerPolicy }), (e) => { assert.equal(e.code, "INVALID_INPUT"); assert.deepEqual({ ...e.detail }, detail); return true; });
  assert.equal(handle.exportHistory().length, before);
});

/** A history bound to one fake witness (sync), owner keys owner:1 (this handle) and owner:2, policy threshold 2. */
async function witnessed(t, { threshold = 2 } = {}) {
  const w = await startFakeWitness();
  t.after(() => w.close());
  const localOrder = [], calls = [], during = {}; // during: what else happens at a named moment (ask, seal, deliver)
  let historyFile;
  // Before every key-events POST: is the rotation already in the local file? (It must not be: witness first.)
  const fetch = async (url, init) => {
    calls.push(String(url));
    if (new URL(String(url)).pathname.endsWith("/key-events")) {
      const body = JSON.parse(String(init.body));
      const id = body.rotation?.id ?? body.event?.id;
      const local = openHistoryStore(historyFile, { inspect: true, witness: false }).state().events.some((e) => e.id === id);
      localOrder.push({ id, localBeforeWitness: local });
      during.deliver?.();
    } else during.ask?.();
    return globalThis.fetch(url, init);
  };
  // Without signHashSync, so that every signature goes through signHash with its purpose.
  const { signHash, keyId, scheme, credential } = signerFromKeyPair(O1), signer = { keyId, scheme, credential, signHash: async (hash, context) => { if (context?.purpose === "rotation-seal") during.seal?.(); return signHash(hash, context); } };
  const made = await owner(t, { signer, coOwnerKeys: [pub(O2)], witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch } });
  historyFile = made.config.historyFile;
  await made.handle.createAgent({ id: "bea" });
  if (threshold === 2) await made.handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  return { ...made, w, localOrder, calls, during };
}

test("KI 22: a co-signed rotation with a bound witness is two-phase: the witness takes it (and accepts the co-signed event) before it is appended locally", async (t) => {
  const { handle, config, w, localOrder, calls } = await witnessed(t);
  assert.ok(calls.length > 0, "the witness client goes through the configured fetch");
  // The single-signer two-phase rotation is refused under threshold 2 (the known issue).
  await assert.rejects(handle.rotateOwnerKey({ retire: ["owner:1"], ownerPolicy: { threshold: 2 } }), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2);
  const prepared = await handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 }, newNextPublicKey: N2.credential });
  assert.equal(prepared.required, 2);
  const received = w.state.keyEventsReceived.length;
  // A short set: refused before anything reaches the witness.
  await assert.rejects(handle.commitOwnerKeyRotation(prepared), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2 && e.detail.present === 1);
  assert.equal(w.state.keyEventsReceived.length, received, "nothing delivered for a short set");
  const rotated = await handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: await cosign(prepared, O2) });
  assert.equal(rotated.emergency, false);
  assert.ok(rotated.witnesses?.accepted?.length === 1, "the bound witness accepted the co-signed rotation");
  // (The setup's policy rotation went through submitControlEvent, which delivers after its local append; not this path.)
  assert.deepEqual(localOrder.filter((o) => o.id === prepared.event.id).map((o) => [o.id, o.localBeforeWitness]), [[prepared.event.id, false]], "delivered before the local append");
  const last = handle.exportHistory().at(-1);
  assert.equal(last.id, prepared.event.id);
  assert.equal(last.data.additionalControlAuthorizations.length, 1);
  assert.deepEqual(handle.ownerKeyStatus().ownerKeys.map((k) => k.keyId).sort(), ["owner:2", rotated.keyId].sort());
  assert.equal(existsSync(pendingOwnerKeyPathFor(config.historyFile)), false, "the staged key file moved into place");
  assert.equal(handle.verify().ok, true);
});

test("KI 22: a prepared rotation whose head moved is never handed to a witness (HISTORY_CONFLICT); its staged key file is settled", async (t) => {
  const { handle, config, w } = await witnessed(t);
  const prepared = await handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 }, newNextPublicKey: N2.credential });
  const entries = await cosign(prepared, O2);
  await coSignedWrite(handle, "reviewer");
  const received = w.state.keyEventsReceived.length;
  await assert.rejects(handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries }), code("HISTORY_CONFLICT"));
  assert.equal(w.state.keyEventsReceived.length, received, "nothing delivered");
  assert.equal(existsSync(pendingOwnerKeyPathFor(config.historyFile)), false, "the staged key file was removed");
  assert.equal(handle.exportHistory().some((e) => e.id === prepared.event.id), false);
  assert.equal(handle.verify().ok, true);
});

/** What the bound witness holds as its latest head, and the head of the history file. */
function heads({ config, w }) {
  const state = openHistoryStore(config.historyFile, { inspect: true, witness: false }).state(), latest = w.latest(state.eventHistoryHashes[0]);
  return { witness: { hash: latest.hash, position: latest.position }, history: { hash: state.head.hash, position: state.head.position } };
}
/** Another program opens the history for writing, with the key file beside it, and closes it: an open settles staged key files. */
function anotherProgramOpens({ historyFile, domain, owner, controller }) {
  const code = `const core = await import(${JSON.stringify(new URL("../src/index.ts", import.meta.url).href)}); core.openLocalOwner({ ...${JSON.stringify({ historyFile, domain, owner, controller })}, witness: false, now: Date.now }).close();`;
  const run = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
}
const signedByFile = async (handle, config, roleId) => {
  const prepared = await handle.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId, principalId: "operations", exclusive: true } });
  return handle.submitControlEvent(prepared, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(config.historyFile)), prepared), ...await cosign(prepared, O2)]);
};

for (const moment of ["while the co-signer signs", "during the commit, just before its lock"]) {
  test(`another program opens the history ${moment}: KEY_UNAVAILABLE before the witness hears of the rotation; both hold the same head, the next write and a new rotation succeed`, async (t) => {
    const made = await witnessed(t), { handle, config, w, during } = made;
    const prepared = await handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 } });
    const entries = await cosign(prepared, O2), before = heads(made), received = w.state.keyEventsReceived.length;
    let opened = 0;
    const open = () => { if (opened++ === 0) { assert.equal(existsSync(pendingOwnerKeyPathFor(config.historyFile)), true); anotherProgramOpens(config); } };
    if (moment.startsWith("while")) open(); else during.ask = open;
    await assert.rejects(handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries }), (e) => e.code === "KEY_UNAVAILABLE" && /nothing was recorded/.test(e.message));
    during.ask = undefined;
    assert.ok(opened > 0, "the other program ran");
    assert.equal(w.state.keyEventsReceived.length, received, "nothing delivered: the witness never holds a head whose new key is lost");
    assert.equal(existsSync(core.pendingRotationPathFor(config.historyFile)), false, "no prepared-rotation record");
    const after = heads(made);
    assert.deepEqual(after.witness, after.history);
    assert.deepEqual(after, before);
    await coSignedWrite(handle, "reviewer");
    const written = heads(made);
    assert.deepEqual(written.witness, written.history);
    assert.equal(written.history.position, before.history.position + 1);
    const again = await handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 } });
    assert.equal((await handle.commitOwnerKeyRotation(again, { additionalAuthorizations: await cosign(again, O2) })).witnesses.accepted.length, 1);
    assert.equal(handle.verify().ok, true);
  });
}

for (const moment of ["between the check of the staged keys and the prepared record", "while the witness is being told"]) {
  test(`another program opens the history ${moment}: the lock keeps the staged keys, and the rotation is recorded at both`, async (t) => {
    const made = await witnessed(t), { handle, config, during } = made;
    const prepared = await handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 } });
    const entries = await cosign(prepared, O2), recorded = [];
    during[moment.startsWith("between") ? "seal" : "deliver"] = () => {
      recorded.push(existsSync(core.pendingRotationPathFor(config.historyFile)));
      anotherProgramOpens(config);
      assert.equal(existsSync(pendingOwnerKeyPathFor(config.historyFile)), true, "the staged key is still there");
    };
    assert.equal((await handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries })).witnesses.accepted.length, 1);
    assert.deepEqual(recorded, [!moment.startsWith("between")], "the other program ran once, at that moment");
    during.seal = during.deliver = undefined;
    await signedByFile(handle, config, "reviewer");
    const now = heads(made);
    assert.deepEqual(now.witness, now.history);
    assert.equal(handle.verify().ok, true);
  });
}

test("another program gets the lock for a moment before the prepared record is written and removes the staged keys: KEY_UNAVAILABLE before the witness hears of the rotation, and the next write succeeds", async (t) => {
  // A program that clears a dead writer's lock can move a newer lock aside for a moment (store.ts, #reclaimLock); a third one can take its place then.
  const made = await witnessed(t), { handle, config, w, during } = made, lock = config.historyFile + ".writer-lock";
  const prepared = await handle.prepareOwnerKeyRotation({ retire: ["owner:1"], ownerPolicy: { threshold: 2 } });
  const entries = await cosign(prepared, O2), before = heads(made), received = w.state.keyEventsReceived.length;
  let removed = 0;
  during.seal = () => {
    renameSync(lock, lock + ".aside"); anotherProgramOpens(config); linkSync(lock + ".aside", lock); unlinkSync(lock + ".aside");
    if (!existsSync(pendingOwnerKeyPathFor(config.historyFile))) removed++;
  };
  await assert.rejects(handle.commitOwnerKeyRotation(prepared, { additionalAuthorizations: entries }), (e) => e.code === "KEY_UNAVAILABLE");
  during.seal = undefined;
  assert.equal(removed, 1, "the other program removed the staged key");
  assert.equal(w.state.keyEventsReceived.length, received, "nothing delivered");
  assert.equal(existsSync(core.pendingRotationPathFor(config.historyFile)), false, "no prepared-rotation record is left");
  assert.deepEqual(heads(made), before);
  await coSignedWrite(handle, "reviewer");
  const now = heads(made);
  assert.deepEqual(now.witness, now.history);
});

test("KI 22: with a bound witness, prepare + commit under M = 1 is now two-phase too (as rotateOwnerKey is); emergency stays local-first", async (t) => {
  const { handle, localOrder } = await witnessed(t, { threshold: 1 });
  const prepared = await handle.prepareOwnerKeyRotation({ reason: "scheduled" });
  const rotated = await handle.commitOwnerKeyRotation(prepared);
  assert.equal(rotated.emergency, false);
  assert.deepEqual(localOrder.filter((o) => o.id === prepared.event.id).map((o) => [o.id, o.localBeforeWitness]), [[prepared.event.id, false]]);
  const urgent = await handle.prepareOwnerKeyRotation({ reason: "lost laptop", emergency: true });
  await handle.commitOwnerKeyRotation(urgent);
  assert.equal(localOrder.find((o) => o.id === urgent.event.id)?.localBeforeWitness ?? true, true, "emergency: appended locally first (delivered afterwards, if at all)");
  assert.equal(handle.verify().ok, true);
});
