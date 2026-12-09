// Known issue 22 (ROADMAP-RC3 1.1(a)): the owner writer paths that were signed by the handle's key alone now have a
// co-signed form. This file: commitNextKey under a rotation threshold of 2 (prepareNextKeyCommitment +
// commitOwnerKeyRotation), and the two-phase (witness-first) commit of a prepared rotation, co-signed or not.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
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

/** A history bound to one fake witness (sync), owner keys owner:1 (this handle) and owner:2, policy threshold 2. */
async function witnessed(t, { threshold = 2 } = {}) {
  const w = await startFakeWitness();
  t.after(() => w.close());
  const localOrder = [], calls = [];
  let historyFile;
  // Before every key-events POST: is the rotation already in the local file? (It must not be: witness first.)
  const fetch = async (url, init) => {
    calls.push(String(url));
    if (new URL(String(url)).pathname.endsWith("/key-events")) {
      const body = JSON.parse(String(init.body));
      const id = body.rotation?.id ?? body.event?.id;
      const local = openHistoryStore(historyFile, { inspect: true, witness: false }).state().events.some((e) => e.id === id);
      localOrder.push({ id, localBeforeWitness: local });
    }
    return globalThis.fetch(url, init);
  };
  const made = await owner(t, { coOwnerKeys: [pub(O2)], witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch } });
  historyFile = made.config.historyFile;
  await made.handle.createAgent({ id: "bea" });
  if (threshold === 2) await made.handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  return { ...made, w, localOrder, calls };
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
