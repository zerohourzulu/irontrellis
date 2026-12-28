// The witness recovery signer (WITNESS-RECOVERY-SIGNER-SCOPING-02 §2, -03): the version-2 HEAD entry. Its statement must
// name exactly the head the embedded recovery rotation produces after recovery.previousHead (computed, never taken from
// the request); every other entry stays version 1. Structural checks only (signatures and authorization are the
// witness's rules, packages/witness).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";

const t = await import("../src/transparency/index.ts");
const { recordHash } = await import("../src/hash.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const revealed = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "next:1", seed(0x7101)));
const DOMAIN = { protocol: "irontrellis", version: "2", deploymentId: "test" };
const HISTORY = `0x${"ab".repeat(32)}`;
const previousHead = Object.freeze({ hash: `0x${"cd".repeat(32)}`, position: 4 });
/** A stand-in rotation: the entry checks only its shape and its record hash (the witness verifies it). */
const rotation = Object.freeze({ id: "evt-rec", type: "OWNER_KEYS_ROTATED", timestamp: 1_900_000_000_123, data: { ownerKeys: [] } });

const computed = () => ({ hash: recordHash(previousHead.hash, rotation, previousHead.position + 1), position: previousHead.position + 1, canonicalTime: rotation.timestamp });
const signed = (head = computed(), previous = previousHead) => t.signHeadStatement(revealed, { version: t.HEAD_STATEMENT_VERSION, historyId: HISTORY, domain: DOMAIN, head, previous: { hash: previous.hash, position: previous.position } });
const v2 = async (overrides = {}) => ({ version: t.WITNESS_ENTRY_VERSION_2, kind: "HEAD", historyId: HISTORY, signedStatement: await signed(), recovery: { rotation, previousHead }, receivedAt: 1, ...overrides });

test("a version-2 HEAD whose statement names the computed head (recordHash of the rotation after previousHead, its timestamp) validates; recoveryHeadOf computes it", async () => {
  assert.deepEqual(t.recoveryHeadOf(previousHead, rotation), computed());
  assert.equal(t.validateEntry(await v2()), null);
  assert.ok(t.entryLeafHash(await v2()).length === 32);
});

test("a version-2 HEAD is refused when the statement names any other head (another hash, position or time), another previous, or the rotation is not a rotation", async () => {
  const head = computed();
  const other = { hash: `0x${"ef".repeat(32)}`, position: 4 };
  const cases = [
    ["another hash at the same position (a valid, independently signed head)", { signedStatement: await signed({ ...head, hash: `0x${"11".repeat(32)}` }) }, /does not name the head/],
    ["another position", { signedStatement: await signed({ ...head, position: 6 }) }, /does not name the head/],
    ["another canonicalTime", { signedStatement: await signed({ ...head, canonicalTime: head.canonicalTime + 1 }) }, /does not name the head/],
    ["the statement's previous substituted", { signedStatement: await signed(head, other) }, /previous must be recovery.previousHead/],
    ["recovery.previousHead substituted (the statement unchanged)", { recovery: { rotation, previousHead: other } }, /previous must be recovery.previousHead/],
    ["a rotation that is not OWNER_KEYS_ROTATED", { recovery: { rotation: { ...rotation, type: "AGENT_CREATED" }, previousHead } }, /OWNER_KEYS_ROTATED/],
    ["a rotation without a timestamp", { recovery: { rotation: { id: "x", type: "OWNER_KEYS_ROTATED", data: {} }, previousHead } }, /no head/],
    ["an extra field in recovery", { recovery: { rotation, previousHead, extra: 1 } }, /recovery fields/],
  ];
  for (const [name, overrides, reason] of cases) {
    const problem = t.validateEntry(await v2(overrides));
    assert.match(String(problem), reason, name);
  }
});

test("the version is exact: version 2 only for HEAD with recovery; version 1 HEAD unchanged (recovery refused there); an unknown version refused", async () => {
  const entry = await v2();
  const { recovery: _recovery, ...plain } = entry;
  assert.match(String(t.validateEntry(plain)), /version-2 HEAD entry's fields/);
  assert.equal(t.validateEntry({ ...plain, version: t.WITNESS_ENTRY_VERSION }), null, "a version-1 HEAD with the same statement is structurally fine");
  assert.match(String(t.validateEntry({ ...entry, version: t.WITNESS_ENTRY_VERSION })), /HEAD entry fields are/, "recovery is not a version-1 field");
  assert.match(String(t.validateEntry({ version: t.WITNESS_ENTRY_VERSION_2, kind: "ROTATED", historyId: HISTORY, rotation, previousHead, rotationHead: { hash: computed().hash, position: 5 }, receivedAt: 1 })), /only a HEAD entry/);
  assert.match(String(t.validateEntry({ ...entry, version: "irontrellis-witness-entry/3" })), /version must be/);
});
