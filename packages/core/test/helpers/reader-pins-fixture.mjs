// Shared fixture for the CHECKPOINT-READER-PINS tests (reader-pins-resume, reader-pins-cosign): two owner keys, threshold
// one by default; owner:1 writes a checkpoint, so owner:1 has a root and owner:2 has none. Public, synthetic test seeds.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "../support/tmp.mjs";

const { createLocalOwner, createLocalDomain, openLocalOwner } = await import("../../src/owner.ts");
const { openHistoryStore } = await import("../../src/store.ts");
const { signerFromKeyPair, attestHeadSync } = await import("../../src/signer.ts");
const { keyPairFromPrivateKey } = await import("../../src/crypto/suites.ts");
const { authorizeControlEvent } = await import("../../src/index.ts");
const { ownerKeyDigest } = await import("../../src/owner-keys.ts");
const { rootAt, projectionHeadAt } = await import("../../src/state-records.ts");
const { readSnapshotFiles } = await import("../../src/snapshot.ts");
const { addReaderPin, readerPinsPathFor } = await import("../../src/reader-pins.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const S = (p) => signerFromKeyPair(p);
const O1 = pair("owner:1", 0xa001), O2 = pair("owner:2", 0xa002), N1 = pair("next:1", 0xa101), N2 = pair("next:2", 0xa102), X1 = pair("x:1", 0xa201);
const H = (c) => "0x" + c.repeat(64);

/** Two owner keys, threshold one; owner:1 writes a checkpoint, so owner:1 has a root and owner:2 has none. */
async function twoReaders(t, policy = { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-pins-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const handle = await createLocalOwner({ ...config, signer: S(O1), nextKey: false, coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  const prepared = await handle.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: [pub(O1), pub(O2)], nextKeyDigests: [ownerKeyDigest(pub(N1)), ownerKeyDigest(pub(N2))], ownerPolicy: policy } });
  await handle.submitControlEvent(prepared, [await authorizeControlEvent(S(O1), prepared)]);
  handle.close();
  const o1 = openLocalOwner({ ...config, signer: S(O1) });
  await o1.createAgent({ id: "cid" }); if (policy.byType?.STATE_CHECKPOINT === undefined) await o1.checkpoint(); o1.close();
  open(config.historyFile, S(O1)); // writes the snapshot owner:1 resumes from
  return { config, historyFile: config.historyFile };
}
function open(historyFile, signer) {
  const store = openHistoryStore(historyFile, { trust: "CHECKPOINT_RESUME", witness: false, ...(signer === undefined ? {} : { signer }) });
  try { return { loadedBy: store.loadedBy(), head: store.state().head.position }; } finally { store.close(); }
}
/** The snapshot's base position and an owner-signed /2 attestation of it, honest unless `wrong` names a field to falsify. */
function attestBase(historyFile, pairUsed, wrong) {
  const store = openHistoryStore(historyFile, { witness: false });
  try {
    const state = store.state(), base = readSnapshotFiles(historyFile).base.position;
    const head = { hash: state.eventHistoryHashes[base], position: base, canonicalTime: state.events[base].timestamp };
    const commitment = { stateRoot: rootAt(state, base), projectionHead: projectionHeadAt(state, base) ?? null };
    if (wrong === "stateRoot") commitment.stateRoot = H("e");
    if (wrong === "canonicalTime") head.canonicalTime += 1;
    return { attestation: attestHeadSync(S(pairUsed), state.genesis.domain, head, state.hashAlgorithm, commitment), historyId: state.eventHistoryHashes[0], base };
  } finally { store.close(); }
}
const plant = (historyFile, a) => addReaderPin(readerPinsPathFor(historyFile), a.historyId, a.attestation);

export { createLocalOwner, createLocalDomain, openLocalOwner, openHistoryStore, signerFromKeyPair, attestHeadSync, keyPairFromPrivateKey, authorizeControlEvent, ownerKeyDigest, rootAt, projectionHeadAt, readSnapshotFiles, addReaderPin, readerPinsPathFor, seed, pair, pub, S, O1, O2, N1, N2, X1, H, twoReaders, open, attestBase, plant };
