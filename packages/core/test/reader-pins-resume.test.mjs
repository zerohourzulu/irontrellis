// CHECKPOINT-READER-PINS, the resume side (store.ts; design 01, Astra-Sec conditions 20261110T162921Z items 1-2): a
// cache-held /2 attestation is a resume root for ITS reader only, after every check a pin attestation gets and a
// recomputation of every signed commitment at the exact base. A disagreeing qualified one forces FULL_REPLAY and is
// misuse (ATTESTED_STATE_ROOT_MISMATCH) only after a successful replay disproves it; junk is discarded without a claim; a
// failed replay keeps its own error. A valid signature over a wrong canonical time is ATTESTED_HEAD_COMMITMENT_MISMATCH after the
// same successful replay (Astra-Sec 205535Z (a)). The canonical .head is never written by any of this.
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, createLocalDomain, openLocalOwner, openHistoryStore, signerFromKeyPair, attestHeadSync, keyPairFromPrivateKey, authorizeControlEvent, ownerKeyDigest, rootAt, projectionHeadAt, readSnapshotFiles, addReaderPin, readerPinsPathFor, seed, pair, pub, S, O1, O2, N1, N2, X1, H, twoReaders, open, attestBase, plant } = await import("./helpers/reader-pins-fixture.mjs");

test("same base, independent readers: owner:2 resumes from its own cached /2 root at owner:1's base; owner:1 is unchanged; .head untouched", async (t) => {
  const h = await twoReaders(t);
  assert.deepEqual([open(h.historyFile, S(O1)).loadedBy, open(h.historyFile, S(O2)).loadedBy], ["CHECKPOINT_RESUME", "FULL_REPLAY"], "before: owner:2 has no root");
  const pin = readFileSync(`${h.historyFile}.head`), history = readFileSync(h.historyFile);
  plant(h.historyFile, attestBase(h.historyFile, O2));
  assert.deepEqual([open(h.historyFile, S(O1)).loadedBy, open(h.historyFile, S(O2)).loadedBy], ["CHECKPOINT_RESUME", "CHECKPOINT_RESUME"]);
  assert.deepEqual(readFileSync(`${h.historyFile}.head`), pin, "the canonical pin is never written by the cache");
  assert.deepEqual(readFileSync(h.historyFile), history, "the history is untouched");
});

test("reader-isolated cache loss: deleting, truncating or corrupting the cache costs owner:2 only performance; owner:1 is unaffected", async (t) => {
  const h = await twoReaders(t);
  plant(h.historyFile, attestBase(h.historyFile, O2));
  const cache = readerPinsPathFor(h.historyFile), bytes = readFileSync(cache);
  for (const damage of [() => rmSync(cache), () => writeFileSync(cache, bytes.subarray(0, 40), { mode: 0o600 }), () => writeFileSync(cache, Buffer.from(bytes.toString().replace("owner:2", "owner:9")), { mode: 0o600 })]) {
    writeFileSync(cache, bytes, { mode: 0o600 }); damage();
    assert.deepEqual([open(h.historyFile, S(O2)).loadedBy, open(h.historyFile, S(O1)).loadedBy], ["FULL_REPLAY", "CHECKPOINT_RESUME"]);
  }
});

test("a cached root another key signed is never a root for owner:2, and owner:1's own root is not shared with owner:2", async (t) => {
  const h = await twoReaders(t);
  plant(h.historyFile, attestBase(h.historyFile, O1)); // owner:1 also caches its own /2 of the base
  assert.equal(open(h.historyFile, S(O2)).loadedBy, "FULL_REPLAY");
});

test("a valid owner:2 signature over a wrong stateRoot: FULL_REPLAY, then ATTESTED_STATE_ROOT_MISMATCH (READER_PIN) after the replay disproves it", async (t) => {
  const h = await twoReaders(t);
  plant(h.historyFile, attestBase(h.historyFile, O2, "stateRoot"));
  assert.throws(() => open(h.historyFile, S(O2)), (e) => e.code === "ATTESTED_STATE_ROOT_MISMATCH" && e.detail?.reason === "READER_PIN" && e.detail?.keyId === "owner:2");
  assert.equal(open(h.historyFile, S(O1)).loadedBy, "CHECKPOINT_RESUME", "owner:1 never reads owner:2's entries");
});

test("a wrong root signed by a key that is not an owner key is junk: discarded, FULL_REPLAY, no misuse claim", async (t) => {
  const h = await twoReaders(t);
  const junk = attestBase(h.historyFile, X1, "stateRoot");
  plant(h.historyFile, { ...junk, attestation: { ...junk.attestation, keyId: "owner:2" } }); // claims owner:2, signed by x:1
  assert.equal(open(h.historyFile, S(O2)).loadedBy, "FULL_REPLAY");
});

test("a valid owner:2 signature over a wrong canonical time (roots agree): FULL_REPLAY, then ATTESTED_HEAD_COMMITMENT_MISMATCH (READER_PIN) after the replay (Astra-Sec 205535Z (a))", async (t) => {
  const h = await twoReaders(t);
  const planted = attestBase(h.historyFile, O2, "canonicalTime");
  plant(h.historyFile, planted);
  assert.throws(() => open(h.historyFile, S(O2)), (e) => e.code === "ATTESTED_HEAD_COMMITMENT_MISMATCH" && e.detail?.reason === "READER_PIN" && e.detail?.keyId === "owner:2" &&
    e.detail?.position === planted.base && e.detail?.attestedCanonicalTime === e.detail?.canonicalTime + 1);
  assert.equal(open(h.historyFile, S(O1)).loadedBy, "CHECKPOINT_RESUME", "owner:1 never reads owner:2's entries");
});

test("a wrong canonical time plus a broken chain reports the chain, never the head-commitment misuse", async (t) => {
  const h = await twoReaders(t);
  plant(h.historyFile, attestBase(h.historyFile, O2, "canonicalTime"));
  appendFileSync(h.historyFile, "{\"not\":\"a record\"}\n");
  // f22 step 6 (INVENTORY §5 #20, LAYER-DESIGN-02 §8.5): a positive assertion: the refusal this case must give, not "anything but X".
  assert.throws(() => open(h.historyFile, S(O2)), (e) => e.code === "INVALID_HISTORY" && /^record \d+: record must carry exactly version, previousHash, event and recordHash$/.test(e.message));
});

test("history failure before misuse: a wrong signed root plus a broken chain reports the chain, never misuse", async (t) => {
  const h = await twoReaders(t);
  plant(h.historyFile, attestBase(h.historyFile, O2, "stateRoot"));
  appendFileSync(h.historyFile, "{\"not\":\"a record\"}\n");
  // f22 step 6 (INVENTORY §5 #20, LAYER-DESIGN-02 §8.5): a positive assertion: the refusal this case must give, not "anything but X".
  assert.throws(() => open(h.historyFile, S(O2)), (e) => e.code === "INVALID_HISTORY" && /^record \d+: record must carry exactly version, previousHash, event and recordHash$/.test(e.message));
});

test("a checkpoint threshold of two (M_eff(STATE_CHECKPOINT) = 2) means no single-key cached root seeds a resume", async (t) => {
  const h = await twoReaders(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" });
  if (readSnapshotFiles(h.historyFile) === undefined) open(h.historyFile); // a signer-less open writes the snapshot
  const honest = attestBase(h.historyFile, O2);
  plant(h.historyFile, honest);
  assert.equal(open(h.historyFile, S(O2)).loadedBy, "FULL_REPLAY");
});

// Astra-Sec 20261110T232013Z: the signerless reader is intended. With no owner key it may resume from ANY owner key's
// qualified pin; an owner-key reader uses only its own key's. A session write carries owner:1's attestation forward
// (.head attests 6, history at 7), so owner:2's honest pin at 7 is the highest root on offer.
const { resumeRootOf } = await import("../src/store.ts");
const { openLocalRuntime } = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const rootOf = (historyFile, signer) => { const s = openHistoryStore(historyFile, { trust: "CHECKPOINT_RESUME", witness: false, ...(signer === undefined ? {} : { signer }) }); try { return resumeRootOf(s) ?? null; } finally { s.close(); } };
const attestAt = (historyFile, p, signerPair) => { const s = openHistoryStore(historyFile, { witness: false }); try { const st = s.state(); return { historyId: st.eventHistoryHashes[0], attestation: attestHeadSync(S(signerPair), st.genesis.domain, { hash: st.eventHistoryHashes[p], position: p, canonicalTime: st.events[p].timestamp }, st.hashAlgorithm, { stateRoot: rootAt(st, p), projectionHead: projectionHeadAt(st, p) ?? null }) }; } finally { s.close(); } };
async function carriedHead(t, policy) {
  const h = policy === undefined ? await twoReaders(t) : await twoReaders(t, policy), session = generateKeyPair("ed25519", "pins-carry-session");
  const o1 = openLocalOwner({ ...h.config, signer: S(O1) }); await o1.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: session.credential, expiresAt: 1e12 }); o1.close();
  await openLocalRuntime({ ...h.config, session: "session:1", signHash: signHashWith(session) }).recordRefusal({ refusalId: "refusal:carry", request: { actorId: "bea", action: "denied", resource: "r:1", claimedAt: h.config.now() } });
  return h;
}

test("signerless vs signer-bound: a signerless open resumes from owner:2's honest pin; an owner:1 open does not use it", async (t) => {
  const h = await carriedHead(t);
  plant(h.historyFile, attestAt(h.historyFile, 7, O2));
  assert.deepEqual(rootOf(h.historyFile), { ...rootOf(h.historyFile), source: "READER_PIN", position: 7, keyId: "owner:2" }, "signerless: owner:2's pin");
  assert.deepEqual(rootOf(h.historyFile, S(O1)), { source: "PIN", position: 6 }, "owner:1: its own carried root, never owner:2's pin");
});

test("contrast: under a checkpoint threshold of two the same honest owner:2 pin (inside the snapshot journal) does not seed a signerless open", async (t) => {
  const h = await carriedHead(t, { threshold: 1, byType: { STATE_CHECKPOINT: 2 }, recovery: "COMMITTED_NEXT_KEYS" });
  if (readSnapshotFiles(h.historyFile) === undefined) open(h.historyFile);
  const end = readSnapshotFiles(h.historyFile).journal.at(-1)?.position ?? readSnapshotFiles(h.historyFile).base.position;
  assert.ok(end > readSnapshotFiles(h.historyFile).base.position, "the pin sits inside the resumable range, so only qualification can refuse it");
  plant(h.historyFile, attestAt(h.historyFile, end, O2));
  assert.equal(rootOf(h.historyFile), null);
  assert.equal(open(h.historyFile).loadedBy, "FULL_REPLAY");
});
