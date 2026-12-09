// Real bytes from Sigstore staging (h-staging-04, 4 Nov 2026; Coordinator directions for rc3p-40). The test history
// that made entries 6360062 and 6360063 on log2025-alpha3.rekor.sigstage.dev, and three tiles read from that log's
// /api/v2 read API (fixtures/rekor-staging-20261104/SOURCES.md), are checked offline: both receipts verify under the
// pinned staging key, and anchor 2's consistency with anchor 1 (6360063 -> 6360064) verifies from the real tiles,
// which the run itself could not show (it read tiles at the root and got 404). No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, X509Certificate } from "node:crypto";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const anchor = await import("../src/anchor.ts");
const tiles = await import("../src/rekor-tiles.ts");
const trust = await import("../src/sigstore-trust.ts");
const { openHistoryStore } = await import("../src/store.ts");
const FIX = fileURLToPath(new URL("./fixtures/rekor-staging-20261104/", import.meta.url));
const fixture = (name) => readFileSync(join(FIX, name));
/** The real tiles, keyed by the path the proof asks for; partial tiles are the prefix of what was read. */
const realTiles = (flip = undefined) => {
  const files = { "tile/0/x024/843": "tile-0-x024-843.bin", "tile/1/097.p/12": "tile-1-097.p12.bin", "tile/2/000.p/97": "tile-2-000.p97.bin" };
  const asked = [];
  const fetcher = async (level, index, width) => {
    const path = tiles.tilePath(level, index, width);
    asked.push(path);
    const file = files[path];
    if (file === undefined) throw new Error(`no fixture for ${path}`);
    const bytes = Buffer.from(fixture(file)).subarray(0, 32 * width);
    if (flip !== undefined && flip.path === path) bytes[flip.byte] ^= 1;
    return bytes;
  };
  return { fetcher, asked };
};
const stagingState = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-staging-real-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const path = join(dir, "h.jsonl");
  copyFileSync(join(FIX, "history.jsonl"), path);
  const store = openHistoryStore(path, { inspect: true, allowUnpinned: true, witness: false });
  t.after(() => { try { store.close(); } catch { /* cleanup */ } });
  return store.state();
};
const stagingLogs = trust.sigstoreRekorLogs("staging").map((l) => l.log);

test("the staging receipts (entries 6360062, 6360063) verify offline under the pinned staging key", (t) => {
  const state = stagingState(t);
  const checks = anchor.verifyRekorAnchors(state, { logs: stagingLogs });
  assert.deepEqual(checks.map((c) => [c.report.ok, c.report.logIndex, c.report.checkpoint?.size, c.report.log?.origin]),
    [[true, 6360062, 6360063, "log2025-alpha3.rekor.sigstage.dev"], [true, 6360063, 6360064, "log2025-alpha3.rekor.sigstage.dev"]]);
  assert.equal(checks[1].consistency.status, "UNAVAILABLE", "the run could not read the tiles (root paths)");
});

test("anchor 2's consistency with anchor 1 (6360063 -> 6360064) verifies from the real /api/v2 tiles; a flipped hash fails (REKOR_CONSISTENCY_INVALID)", async (t) => {
  const state = stagingState(t);
  const checks = anchor.verifyRekorAnchors(state, { logs: stagingLogs });
  const [first, second] = checks;
  const { fetcher, asked } = realTiles();
  const derived = await tiles.consistencyProofFromTiles(6360063, 6360064, fetcher);
  assert.deepEqual(asked.sort(), ["tile/0/x024/843", "tile/1/097.p/12", "tile/2/000.p/97"]);
  assert.equal(derived.proof.length, 15);
  const roots = [first, second].map((c) => Buffer.from(c.report.checkpoint.rootHash.slice(2), "hex"));
  assert.equal(roots[0].toString("hex").slice(0, 8), "c9e4e7f6");
  assert.equal(roots[1].toString("hex").slice(0, 8), "10a233f6");
  assert.equal(tiles.verifyConsistency(6360063, 6360064, roots[0], roots[1], derived.proof), true);
  // The same judgement anchor verify makes, with the proof in the receipt (the receipt itself is verified first).
  const event = state.events[second.eventPosition];
  const withProof = (proof) => ({ ...event.data.receipt, consistency: { fromLogIndex: 6360062, fromSize: 6360063, fromRootHash: roots[0].toString("base64"), proof: proof.map((h) => Buffer.from(h).toString("base64")) } });
  const input = (receipt) => ({ receipt, anchoredHead: event.data.anchoredHead, domain: anchor.anchorContextOf(state).domain, algorithm: anchor.anchorContextOf(state).algorithm, ownerKeys: anchor.contextKeysAt(anchor.anchorContextOf(state), event.data.anchoredHead.position), logs: stagingLogs });
  assert.deepEqual(anchor.consistencyOf(input(withProof(derived.proof)), [first]), { status: "VERIFIED", fromLogIndex: 6360062, fromSize: 6360063 });
  // One flipped bit in a fixture tile: the derived proof no longer takes 6360063 to 6360064.
  for (const flip of [{ path: "tile/2/000.p/97", byte: 5 }, { path: "tile/0/x024/843", byte: 32 * 255 + 1 }, { path: "tile/1/097.p/12", byte: 7 }]) {
    const bad = await tiles.consistencyProofFromTiles(6360063, 6360064, realTiles(flip).fetcher);
    const judged = anchor.consistencyOf(input(withProof(bad.proof)), [first]);
    assert.equal(judged.status, "FAILED", flip.path);
    assert.match(judged.reason, /^REKOR_CONSISTENCY_INVALID: /, flip.path);
  }
});

test("the live staging TSA certchain (read 4 Nov 2026) is exactly the pinned staging chain 0", () => {
  const pem = fixture("tsa-certchain-staging.pem").toString("utf8");
  const live = (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? []).map((b) => new X509Certificate(b));
  const tr = JSON.parse(readFileSync(fileURLToPath(new URL("../../../conformance/sigstore-trust/staging/trusted_root.json", import.meta.url)), "utf8"));
  const pinned = tr.timestampAuthorities[0].certChain.certificates.map((c) => Buffer.from(c.rawBytes, "base64"));
  assert.equal(live.length, 2);
  assert.deepEqual(live.map((c) => c.raw.toString("hex")), pinned.map((b) => b.toString("hex")));
  assert.deepEqual(live.map((c) => c.publicKey.asymmetricKeyDetails.namedCurve), ["secp384r1", "secp384r1"]);
});

// rc3p-41: a real token from Sigstore's staging TSA (tsa-diag-02, 4 Nov 2026 13:52:14Z, one approved request over
// SHA-256("irontrellis-tsa-diagnostic-01")), checked offline against the pinned staging authorities.
const tsaMod = await import("../src/rfc3161.ts");
const der = await import("../src/der.ts");
const realToken = () => Buffer.from(fixture("tsa-token-diag-02.der"));
const realRequest = Object.fromEntries(fixture("tsa-request-diag-02.txt").toString("utf8").trim().split("\n").map((l) => l.split(" ")));
const realDigest = Buffer.from(realRequest.digest, "hex"), realNonce = BigInt(realRequest.nonce);
const stagingTsas = trust.sigstoreTimestampAuthorities("staging");
const refusesWith = (fn, reason, label) => assert.throws(fn, (e) => { assert.equal(e.code, "TIMESTAMP_INVALID", `${label}: ${e.message}`); assert.equal(e.detail?.reason, reason, `${label}: ${e.message}`); return true; });
/** The byte offset of `node`'s value inside the token (the parsed nodes are views of the same buffer). */
const offsetIn = (root, node) => node.value.byteOffset - root.raw.byteOffset;
/** The parts of the real token: its SignedData signature, its TSTInfo serial number and its ESS certificate hash. */
const partsOf = (token) => {
  const root = der.parseDer(token);
  const signedData = root.children[1].children[0];
  const signer = signedData.children.at(-1).children[0];
  const tst = der.parseDer(signedData.children[2].children[1].children[0].value);
  const tstBase = offsetIn(root, signedData.children[2].children[1].children[0]);
  const ess = signer.children[3].children.find((a) => ["1.2.840.113549.1.9.16.2.47", "1.2.840.113549.1.9.16.2.12"].includes(der.oidOf(a.children[0])));
  const essId = ess.children[1].children[0].children[0].children[0];
  const certHash = essId.children.find((c) => c.tag === der.TAG.OCTET_STRING);
  return {
    signature: offsetIn(root, signer.children[5]) + 20,
    tstSerial: tstBase + (tst.children[3].value.byteOffset - tst.raw.byteOffset) + 2,
    essHash: offsetIn(root, certHash) + 5,
  };
};

test("the real staging token (genTime 2026-11-04T13:52:14Z) verifies offline under pinned staging authority 0; authority 1 refuses it (CERTIFICATE_NOT_PINNED)", () => {
  assert.equal(realDigest.toString("hex"), createHash("sha256").update("irontrellis-tsa-diagnostic-01").digest("hex"));
  const v = tsaMod.verifyTimeStampToken(realToken(), realDigest, realNonce, stagingTsas[0]);
  assert.equal(v.genTime, "2026-11-04T13:52:14Z");
  assert.equal(v.policy, "1.3.6.1.4.1.57264.2");
  assert.equal(v.serialNumber, "1275732457597030582423381103060214019278813658651");
  refusesWith(() => tsaMod.verifyTimeStampToken(realToken(), realDigest, realNonce, stagingTsas[1]), "CERTIFICATE_NOT_PINNED", "authority 1");
});

test("the real staging token refuses another digest (IMPRINT_MISMATCH) and another nonce (NONCE_MISMATCH)", () => {
  refusesWith(() => tsaMod.verifyTimeStampToken(realToken(), createHash("sha256").update("another").digest(), realNonce, stagingTsas[0]), "IMPRINT_MISMATCH", "wrong digest");
  refusesWith(() => tsaMod.verifyTimeStampToken(realToken(), realDigest, realNonce + 1n, stagingTsas[0]), "NONCE_MISMATCH", "wrong nonce");
});

test("one flipped bit in the real token's signature, TSTInfo or ESS certificate hash is refused, each with its own code", () => {
  const at = partsOf(realToken());
  for (const [label, offset, reason] of [["signature", at.signature, "SIGNATURE_INVALID"], ["TSTInfo serial number", at.tstSerial, "ATTRIBUTE_MESSAGE_DIGEST"], ["ESS certificate hash", at.essHash, "ESS_MISMATCH"]]) {
    const t = realToken();
    t[offset] ^= 0x01;
    refusesWith(() => tsaMod.verifyTimeStampToken(t, realDigest, realNonce, stagingTsas[0]), reason, label);
  }
});
