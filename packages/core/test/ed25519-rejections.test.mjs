// Ed25519 verify rejections (src/crypto/suites.ts ED25519_SUITE.verify, A-32.1): malformed keys, malformed or
// wrong-length signatures, a non-canonical S or R, a small-order key and a signature over another message.
//
// Several of these inputs are also refused by OpenSSL, so a plain `verify` call would still answer false if the
// engine's own pre-check were removed. Inside a speculative replay (crypto/parallel-verify.ts) the OpenSSL call is
// deferred to the pool and answered optimistically, so there the engine's pre-check is the only thing between the
// input and `true`: those cases are asserted inside `speculate` too (answer false, nothing queued).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import * as seamsLive from "#test-seams";
import assert from "node:assert/strict";

const { generateKeyPair, signHashWith, suiteFor } = await import("../src/crypto/suites.ts");
const { ED25519_L, decodePoint, ed25519PointOps: ops, verifyExact } = await import("../src/crypto/ed25519-point.ts");
const pv = await import("../src/crypto/parallel-verify.ts");
const { createHash } = await import("node:crypto");

const ed25519 = suiteFor("ed25519");
const hex = (bytes) => `0x${Buffer.from(bytes).toString("hex")}`;
const raw = (h) => Buffer.from(h.slice(2), "hex");
const sha512 = (data) => new Uint8Array(createHash("sha512").update(data).digest());
const P = (1n << 255n) - 19n;

const pair = generateKeyPair("ed25519", "owner:rejections");
const hash = `0x${"5a".repeat(32)}`;
const otherHash = `0x${"a5".repeat(32)}`;
const signature = await signHashWith(pair)(hash);
const halves = (sig) => { const b = raw(sig); return { R: b.subarray(0, 32), S: b.subarray(32) }; };

/** `verify` inside a speculative run with a one-worker pool: the in-run answer and how many verifications were queued. */
async function speculatively(sig, credential, h = hash) {
  await seamsLive.setVerifyThreadsForTests(1);
  const outcome = pv.speculate(() => ed25519.verify(h, sig, credential));
  assert.equal(outcome.speculated, true, "the pool is running");
  return outcome;
}
test.after(() => seamsLive.setVerifyThreadsForTests(undefined));

test("ed25519 rejections: the control signature verifies, sequentially and inside a speculative run (queued once)", async () => {
  assert.equal(ed25519.verify(hash, signature, pair.credential), true);
  const outcome = await speculatively(signature, pair.credential);
  assert.deepEqual([outcome.value, outcome.queued, outcome.verified], [true, 1, true]);
});

test("ed25519 rejections: a malformed key (no 0x, wrong length, odd length, not hex, not a point) is refused, not thrown", () => {
  const bare = pair.credential.slice(2);
  assert.equal(ed25519.verify(hash, signature, bare), false, "64 hex digits without 0x");
  assert.equal(ed25519.verify(hash, signature, `${pair.credential}00`), false, "33 bytes");
  assert.equal(ed25519.verify(hash, signature, pair.credential.slice(0, -2)), false, "31 bytes");
  assert.equal(ed25519.verify(hash, signature, pair.credential.slice(0, -1)), false, "63 hex digits (odd length)");
  assert.equal(ed25519.verify(hash, signature, `0x${"zz".repeat(32)}`), false, "not hex");
  assert.equal(ed25519.verify(hash, signature, ""), false, "empty");
  // y = 2 is a canonical encoding (y < p, sign bit clear) of no curve point.
  assert.equal(decodePoint(ops.toBytes(2n)), undefined);
  assert.equal(ed25519.verify(hash, signature, hex(ops.toBytes(2n))), false, "canonical but not a point");
  // y ≥ p: a non-canonical key encoding.
  assert.equal(ed25519.verify(hash, signature, hex(ops.toBytes(P + 1n))), false, "y ≥ p");
});

test("ed25519 rejections: a small-order key is refused although OpenSSL's cofactorless check accepts a forgery for it", async () => {
  // A = identity: [S]B − [k]A = [S]B for every message, so R = [S]B with any S "verifies" for any hash under OpenSSL.
  const identity = hex(ops.identity());
  const s = 7n;
  const forged = hex(Buffer.concat([Buffer.from(ops.base(s)), Buffer.from(ops.toBytes(s))]));
  assert.equal(ed25519.verify(hash, forged, identity), false);
  assert.equal(ed25519.verify(otherHash, forged, identity), false);
  // The other small-order point of order 2 (y = −1) too.
  assert.equal(ed25519.verify(hash, forged, hex(ops.toBytes(P - 1n))), false);
  const outcome = await speculatively(forged, identity);
  assert.deepEqual([outcome.value, outcome.queued], [false, 0], "refused before anything reaches the pool");
});

test("ed25519 rejections: a signature of the wrong length or not in lowercase 0x hex is refused, not thrown", () => {
  const body = signature.slice(2);
  assert.equal(ed25519.verify(hash, `${signature}00`, pair.credential), false, "65 bytes");
  assert.equal(ed25519.verify(hash, signature.slice(0, -2), pair.credential), false, "63 bytes");
  assert.equal(ed25519.verify(hash, signature.slice(0, -1), pair.credential), false, "127 hex digits (odd length)");
  assert.equal(ed25519.verify(hash, "0x", pair.credential), false, "empty");
  assert.equal(ed25519.verify(hash, body, pair.credential), false, "no 0x prefix");
  assert.equal(ed25519.verify(hash, `0x${body.toUpperCase()}`, pair.credential), false, "uppercase hex");
});

test("ed25519 rejections: a non-canonical S (S + L, the same scalar mod L) is refused by the engine before OpenSSL", async () => {
  const { R, S } = halves(signature);
  const sPlusL = ops.littleEndian(S) + ED25519_L;
  assert.ok(sPlusL < 1n << 256n, "S + L still fits in 32 bytes");
  const malleated = hex(Buffer.concat([R, Buffer.from(ops.toBytes(sPlusL))]));
  assert.equal(ed25519.verify(hash, malleated, pair.credential), false);
  // S = L exactly (the smallest non-canonical scalar).
  assert.equal(ed25519.verify(hash, hex(Buffer.concat([R, Buffer.from(ops.toBytes(ED25519_L))])), pair.credential), false);
  const outcome = await speculatively(malleated, pair.credential);
  assert.deepEqual([outcome.value, outcome.queued], [false, 0], "refused before anything reaches the pool");
  // The reference equation (same group equation mod L) accepts the original and refuses the malleated one only by S < L.
  assert.equal(verifyExact(raw(hash), raw(signature), raw(pair.credential), sha512), true);
  assert.equal(verifyExact(raw(hash), raw(malleated), raw(pair.credential), sha512), false);
});

test("ed25519 rejections: a non-canonical R encoding (y ≥ p, or the sign bit on x = 0) is refused by the engine before OpenSSL", async () => {
  const { S } = halves(signature);
  for (const [label, R] of [["y = p", ops.toBytes(P)], ["y = p + 3", ops.toBytes(P + 3n)], ["y = 1 with the sign bit", (() => { const b = ops.toBytes(1n); b[31] |= 0x80; return b; })()]]) {
    const sig = hex(Buffer.concat([Buffer.from(R), S]));
    assert.equal(ed25519.verify(hash, sig, pair.credential), false, label);
    const outcome = await speculatively(sig, pair.credential);
    assert.deepEqual([outcome.value, outcome.queued], [false, 0], `${label}: refused before anything reaches the pool`);
  }
});

test("ed25519 rejections: a valid signature over another message, or under another key, is refused (and a speculation over it is discarded)", async () => {
  assert.equal(ed25519.verify(otherHash, signature, pair.credential), false, "other message");
  assert.equal(ed25519.verify(hash, signature, generateKeyPair("ed25519", "other").credential), false, "other key");
  assert.equal(ed25519.verify(otherHash, await signHashWith(pair)(otherHash), pair.credential), true, "its own message still verifies");
  const outcome = await speculatively(signature, pair.credential, otherHash);
  assert.equal(outcome.queued, 1, "well-formed: deferred to the pool");
  assert.equal(outcome.verified, false, "the pool's answer voids the speculation");
  assert.equal(verifyExact(raw(otherHash), raw(signature), raw(pair.credential), sha512), false, "the reference equation agrees");
});
