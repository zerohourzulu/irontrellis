// The owner-key guards of LocalOwner's rotations (src/owner.ts): `prepareRotation` (rotateOwnerKey, commitNextKey)
// and `rotateOwnerPolicy` refuse a caller signer whose key is no longer an owner key in force with KEY_UNAVAILABLE,
// before anything is signed, staged or written.
//
// The case: two handles on one history hold the same caller signer (owner:1). Handle B rotates the owner key (to the
// committed next key); handle A still holds owner:1, which is now retired. A caller signer is never swapped for the
// key file's key (refreshSigner only refreshes key-file signers), so A's rotations meet the guard.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, openLocalOwner, createLocalDomain } = await import("../src/owner.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const O1 = keyPairFromPrivateKey("ed25519", "owner:1", seed(0x7101));

/** A signer for `pair` that counts every signing request. */
function counting(pair) {
  const inner = signerFromKeyPair(pair), calls = { n: 0 };
  return {
    calls,
    signer: Object.freeze({
      keyId: inner.keyId, scheme: inner.scheme, credential: inner.credential,
      signHash: (hash, context) => { calls.n += 1; return inner.signHash(hash, context); },
      signHashSync: (hash) => { calls.n += 1; return inner.signHashSync(hash); },
    }),
  };
}

async function retiredHandle(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-owner-key-guard-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const stale = counting(O1);
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false };
  const a = await createLocalOwner({ ...config, signer: stale.signer });
  await a.createAgent({ id: "bea" });
  const b = await openLocalOwner({ ...config, signer: signerFromKeyPair(O1) });
  const rotated = await b.rotateOwnerKey({});
  assert.notEqual(rotated.keyId, "owner:1", "owner:1 is retired");
  assert.deepEqual(b.ownerKeyStatus().ownerKeys.map((k) => k.keyId), [rotated.keyId]);
  stale.calls.n = 0;
  const snapshot = () => ({ files: readdirSync(dir).sort(), history: readFileSync(config.historyFile, "utf8") });
  // ROTATED-RESUME-01: the rotation is followed by its checkpoint under the new key, so the next position is after that.
  assert.equal(b.exportHistory().at(-1).id, rotated.checkpointEventId);
  return { a, b, stale, before: snapshot(), snapshot, next: rotated.head.position + 2 };
}
const refusedRetired = (next, keyId = true) => (e) => {
  assert.equal(e.code, "KEY_UNAVAILABLE");
  assert.equal(e.mayHaveCommitted, false);
  // MR-493 (batch 13): a key not in force is not named (its key id may be one the history does not record).
  assert.match(e.message, /the owner signer's key is not an owner key in force/);
  assert.doesNotMatch(e.message, /owner:1/);
  if (keyId) {
    assert.match(e.message, new RegExp(`at position ${next}; only a current owner key can rotate the owner keys`));
    assert.equal(e.detail?.keyId, undefined, "MR-493: no key id in the detail either (was { keyId: \"owner:1\" })");
  }
  return true;
};

test("owner-key guard: rotateOwnerKey by a handle whose caller signer was rotated out is KEY_UNAVAILABLE; nothing signed, staged or written", async (t) => {
  const f = await retiredHandle(t);
  await assert.rejects(f.a.rotateOwnerKey({}), refusedRetired(f.next));
  assert.equal(f.stale.calls.n, 0, "the retired key signed nothing");
  assert.deepEqual(f.snapshot(), f.before, "no pending key file, no event");
  assert.equal(f.b.verify().ok, true);
  // The handle with the key in force still rotates.
  const again = await f.b.rotateOwnerKey({});
  assert.equal(again.head.position, f.next);
});

test("owner-key guard: commitNextKey (a commitment-only rotation) by a retired caller signer is refused the same way", async (t) => {
  const f = await retiredHandle(t);
  await assert.rejects(f.a.commitNextKey({}), refusedRetired(f.next));
  assert.equal(f.stale.calls.n, 0);
  assert.deepEqual(f.snapshot(), f.before);
});

test("owner-key guard: rotateOwnerPolicy by a retired caller signer is KEY_UNAVAILABLE before it signs", async (t) => {
  const f = await retiredHandle(t);
  await assert.rejects(f.a.rotateOwnerPolicy({ ownerPolicy: { threshold: 1 } }), refusedRetired(f.next, false));
  assert.equal(f.stale.calls.n, 0, "the retired key signed nothing");
  assert.deepEqual(f.snapshot(), f.before);
  assert.equal(f.b.verify().ok, true);
});
