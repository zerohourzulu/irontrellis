// Seals are signed OUTSIDE the side file's lock (Astra 20261213T001608Z section 4; 20261213T013806Z section 4): a controlled
// signer records, at every signing, whether this process holds the side file's lock (observations kept outside the signer's
// exception path, since a failed seal is caught). The seal installed under the lock is checked on reopen, a fresher answer
// written meanwhile by another writer is kept, a failing signer leaves the answer unsealed, an asynchronous signer signs outside
// the lock too, and a read-only handle never signs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { createPrivateKey, sign as nodeSign } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { cachedLatestIsSealed, readWitnessState, updateWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

/** Whether this process holds the side file's lock right now (its record names this pid). */
const heldBySelf = (statePath) => { try { return JSON.parse(readFileSync(statePath + ".lock", "utf8")).pid === process.pid; } catch { return existsSync(statePath + ".lock") ? "unreadable" : false; } };
/** A signer that records the lock state at each signing; `during` runs at each signing (a barrier for another writer). */
function observed(statePath, { mode = "sync", fail = false, during } = {}) {
  const pair = keyPairFromPrivateKey("ed25519", "owner:seal", "0x" + "5e".repeat(32));
  // Signing done here (node:crypto), so the synchronous signer stays synchronous under IRONTRELLIS_TEST_ASYNC_SIGNERS=1, which
  // removes signHashSync from signers built by signerFromKeyPair (Astra 20261213T030808Z: S1-S4 failed at setup under it).
  const key = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", d: Buffer.from(pair.privateKey.slice(2), "hex").toString("base64url"), x: Buffer.from(pair.credential.slice(2), "hex").toString("base64url") }, format: "jwk" });
  const base = { keyId: pair.keyId, scheme: pair.scheme, credential: pair.credential, signHashSync: (hash) => `0x${nodeSign(null, Buffer.from(hash.slice(2), "hex"), key).toString("hex")}` };
  const seen = [];
  const sign = (hash, purpose) => { seen.push({ held: heldBySelf(statePath()), purpose }); during?.(purpose); if (fail && purpose === "cache-seal") throw new Error("seal signer failed (test)"); return base.signHashSync(hash); };
  const signer = { keyId: base.keyId, scheme: base.scheme, credential: base.credential,
    signHash: (hash, context) => new Promise((resolve, reject) => setTimeout(() => { try { resolve(sign(hash, context?.purpose)); } catch (e) { reject(e); } }, 1)),
    ...(mode === "sync" ? { signHashSync: (hash) => sign(hash, "sync") } : {}) };
  return { signer: Object.freeze(signer), seen };
}
async function setup(t, options) {
  const w = await startFakeWitness({ name: "seal" + Math.random().toString(16).slice(2, 6), seed: 95 });
  t.after(() => w.close());
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wseal-"))));
  const historyFile = join(dir, "history.jsonl"), statePath = witnessStatePathFor(historyFile);
  const o = observed(() => statePath, options);
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now, signer: o.signer }));
  t.after(() => owner.close());
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  return { w, dir, historyFile, statePath, owner, seen: o.seen };
}
const entryOf = (h) => Object.entries(readWitnessState(h.statePath).witnesses).find(([, e]) => e.verifierKey === h.w.verifierKey);
const sealsOf = (seen) => seen.filter((s) => s.purpose === "sync" || s.purpose === "cache-seal");

test("S1 every seal is signed while this process does not hold the side file's lock, and the installed seal verifies on reopen", async (t) => {
  const h = await setup(t);
  await h.owner.createAgent({ id: "agent:1" });
  await h.owner.flush();
  const seals = sealsOf(h.seen);
  assert.ok(seals.length > 0, "guard: seals were signed");
  assert.deepEqual(seals.filter((s) => s.held !== false), [], "no seal was signed inside this process's tenure");
  const [origin, entry] = entryOf(h);
  assert.ok(entry.latest?.seal, "a seal is installed");
  const state = openHistoryStore(h.historyFile, { inspect: true, witness: false }).state();
  assert.equal(cachedLatestIsSealed(state, { historyId: state.eventHistoryHashes[0], origin, verifierKey: entry.verifierKey, url: entry.url }, entry.latest), true, "the seal verifies on reopen");
});

test("S2 a fresher answer another writer installs while a seal is being signed is kept (never replaced by the older staged one)", async (t) => {
  let armed = false, h;
  h = await setup(t, { during: () => {
    if (!armed) return;
    armed = false;
    // Another writer (the lock is free while signing) installs a fresher answer for the same witness.
    updateWitnessState(h.statePath, undefined, (doc) => {
      const [origin, e] = Object.entries(doc.witnesses).find(([, x]) => x.verifierKey === h.w.verifierKey);
      return { ...doc, witnesses: { ...doc.witnesses, [origin]: { ...e, latest: { head: e.latest.head, fetchedAt: e.latest.fetchedAt + 1_000_000 } } } };
    });
  } });
  await h.owner.createAgent({ id: "agent:1" });
  await h.owner.flush();
  armed = true;
  await h.owner.createAgent({ id: "agent:2" });
  await h.owner.flush();
  assert.equal(armed, false, "guard: the other writer ran during a signing");
  const [, entry] = entryOf(h);
  assert.ok(entry.latest.fetchedAt > Date.now() + 100_000, "the fresher answer stands: " + JSON.stringify(entry.latest));
});

test("S3 a seal signer that fails leaves the answer unsealed and the write succeeds; it was called outside the lock", async (t) => {
  // The asynchronous path names its purpose, so only the seal fails (a failing event signature would fail the write itself).
  const h = await setup(t, { fail: true, mode: "async" });
  await h.owner.createAgent({ id: "agent:1" });
  await h.owner.flush();
  const seals = h.seen.filter((s) => s.purpose === "cache-seal");
  assert.ok(seals.length > 0, "guard: the seal signer was asked");
  assert.deepEqual(seals.filter((s) => s.held !== false), [], "asked outside the lock");
  assert.equal(entryOf(h)[1].latest?.seal, undefined, "no seal installed");
});

test("S4 an asynchronous signer seals outside the lock too; a read-only handle never signs", async (t) => {
  const h = await setup(t, { mode: "async" });
  await h.owner.createAgent({ id: "agent:1" });
  await h.owner.flush();
  const seals = h.seen.filter((s) => s.purpose === "cache-seal");
  assert.ok(seals.length > 0, "guard: the asynchronous signer sealed");
  assert.deepEqual(seals.filter((s) => s.held !== false), [], "no asynchronous seal was signed inside this process's tenure");
  const before = h.seen.length;
  const reader = openHistoryStore(h.historyFile, { inspect: true });
  try { await reader.checkWitnesses?.(); } catch { /* a reader's check may fail; it must not sign */ }
  assert.equal(h.seen.length, before, "a read-only handle never signs");
});

test("S5 an asynchronous seal is not installed on an entry whose witness identity changed while it was signed (same origin, time and answer)", async (t) => {
  let h;
  h = await setup(t, { mode: "async", during: (purpose) => {
    if (purpose !== "cache-seal" || h === undefined) return;
    // While the seal is being signed: another writer replaces this origin's witness (URL and verifier key), keeping its answer.
    updateWitnessState(h.statePath, undefined, (doc) => {
      const [origin, e] = Object.entries(doc.witnesses).find(([, x]) => x.verifierKey === h.w.verifierKey) ?? [];
      if (origin === undefined) return undefined;
      return { ...doc, witnesses: { ...doc.witnesses, [origin]: { ...e, url: "https://replaced.example", verifierKey: "w1.example+16a07cbd+ARERERERERERERERERERERERERERERERERERERERERER" } } };
    });
  } });
  await h.owner.createAgent({ id: "agent:1" });
  await h.owner.flush();
  await h.owner.sealsSettled?.();
  const entry = Object.values(readWitnessState(h.statePath).witnesses).find((e) => e.url === "https://replaced.example");
  assert.ok(entry !== undefined, "guard: the identity was replaced during the signing");
  assert.equal(entry.latest?.seal, undefined, "no seal for the old identity on the replaced entry: " + JSON.stringify(entry.latest));
});
