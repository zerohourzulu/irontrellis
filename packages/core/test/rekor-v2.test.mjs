// Rekor v2 anchoring (docs/reference/anchoring-rekor.md), offline: the receipts recorded from local rekor-tiles servers
// (fixtures/rekor-v2-local.json), negative cases against them, the readable older receipt shapes (rc.2.3 TLE, Rekor
// v1 LogEntry), the write guard and the v1-only refusals, and anchorHead → verify() → verifyRekorAnchors end to end
// against an in-process log. Nothing here opens a socket except one loopback server that plays a v1-only endpoint.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fakeRekorV1, fakeRekorV2, fakeWitness, signCheckpoint } from "./helpers/fake-rekor.mjs";
import { fakeTsa } from "./helpers/fake-tsa.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const rekor = await import("../src/rekor.ts");
const anchor = await import("../src/anchor.ts");
const signer = await import("../src/signer.ts");
const suites = await import("../src/crypto/suites.ts");
const events = await import("../src/events.ts");
const editions = await import("../src/adapter-editions.ts");
const core = await import("../src/index.ts");
const { createHistoryStore: createStrict } = await import("../src/store.ts");

const fixture = JSON.parse(readFileSync(new URL("./fixtures/rekor-v2-local.json", import.meta.url), "utf8"));
const clone = (v) => JSON.parse(JSON.stringify(v));
const pinned = (c) => rekor.rekorLogKey(c.log.origin, c.log.publicKeyPem);
const inputOf = (c, receipt = c.receipt, extra = {}) => ({ receipt, anchoredHead: c.anchoredHead, domain: c.domain, algorithm: fixture.algorithm, ownerKeys: fixture.ownerKeys, logs: [pinned(c)], ...extra });
const codes = (report) => report.failures.map((f) => f.split(":")[0]);
const ed = fixture.cases.find((c) => c.label === "ed25519"), ec = fixture.cases.find((c) => c.label === "ecdsa");
const errorCode = async (fn, expected, pattern) => {
  try { await fn(); } catch (error) { assert.equal(error.code, expected, error.message); if (pattern) assert.match(error.message, pattern); return error; }
  assert.fail(`expected ${expected}`);
};

// ---------------------------------------------------------------- recorded fixtures

test("recorded local rekor-tiles receipts verify: Ed25519 log with a /1 attestation, ECDSA P-256 log with a /2 attestation", () => {
  for (const c of [ed, ec]) {
    const report = rekor.verifyRekorReceipt(inputOf(c));
    assert.deepEqual(report.failures, [], c.label);
    assert.equal(report.ok, true);
    assert.equal(report.format, "rekor-v2");
    assert.equal(report.logIndex, Number(c.receipt.entry.logIndex));
    assert.equal(report.checkpoint.size, Number(c.receipt.entry.inclusionProof.treeSize));
    assert.ok(report.checkpoint.size > report.logIndex);
    assert.equal(report.log.checkpointKeyId, c.log.checkpointKeyId);
    assert.equal(report.integratedTime, null, "Rekor v2 gives no signed time");
    assert.equal(c.receipt.entry.integratedTime, "0");
    assert.equal(report.artifactDigest, `0x${Buffer.from(JSON.parse(Buffer.from(c.receipt.entry.canonicalizedBody, "base64")).spec.hashedRekordV002.data.digest, "base64").toString("hex")}`);
  }
  assert.equal(pinned(ed).scheme, "ed25519");
  assert.equal(pinned(ec).scheme, "ecdsa-p256");
  // The fixture's receipt is a bounded protocol record (it can live in an ANCHOR_RECORDED event).
  assert.deepEqual(anchor.boundedReceipt(ed.receipt), ed.receipt);
});

test("negative: a tampered inclusion proof does not verify", () => {
  for (const c of [ed, ec]) {
    const r = clone(c.receipt);
    const h = Buffer.from(r.entry.inclusionProof.hashes[0], "base64"); h[0] ^= 1;
    r.entry.inclusionProof.hashes[0] = h.toString("base64");
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, r))), ["REKOR_INCLUSION_INVALID"], c.label);
    const shorter = clone(c.receipt); shorter.entry.inclusionProof.hashes.pop();
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, shorter))), ["REKOR_INCLUSION_INVALID"]);
    const bodyChanged = clone(c.receipt);
    const body = JSON.parse(Buffer.from(bodyChanged.entry.canonicalizedBody, "base64"));
    body.spec.hashedRekordV002.extra = 1;
    bodyChanged.entry.canonicalizedBody = Buffer.from(JSON.stringify(body)).toString("base64");
    assert.ok(codes(rekor.verifyRekorReceipt(inputOf(c, bodyChanged))).includes("REKOR_INCLUSION_INVALID"), "another body is another leaf");
  }
});

test("negative: the wrong log key, the wrong origin, or no pinned key at all", () => {
  for (const c of [ed, ec]) {
    const other = c.label === "ed25519" ? generateKeyPairSync("ed25519").publicKey : generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    const wrong = rekor.rekorLogKey(c.log.origin, other);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, c.receipt, { logs: [wrong] }))), ["REKOR_LOG_NOT_PINNED"], "the entry's logId names another key");
    const noLogId = clone(c.receipt); delete noLogId.entry.logId;
    const report = rekor.verifyRekorReceipt(inputOf(c, noLogId, { logs: [wrong] }));
    assert.deepEqual(codes(report), ["REKOR_CHECKPOINT_INVALID"], "without a logId the checkpoint is tried under the pinned key and fails");
    assert.match(report.failures[0], /no signature by the pinned key/);
    assert.equal(report.ok, false);
    // Same key, another origin: the checkpoint names a log that is not pinned.
    const renamed = rekor.rekorLogKey("another.irontrellis.test", c.log.publicKeyPem);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, noLogId, { logs: [renamed] }))), ["REKOR_CHECKPOINT_INVALID"]);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, c.receipt, { logs: [] }))), ["REKOR_LOG_NOT_PINNED"]);
    // A key in the receipt is never trusted: only the pinned list counts.
    const claims = clone(c.receipt); claims.log.checkpointKeyId = wrong.checkpointKeyId;
    assert.equal(rekor.verifyRekorReceipt(inputOf(c, claims)).ok, true, "receipt.log is descriptive only");
  }
  // Several pinned logs: the receipt verifies under the one it names.
  assert.equal(rekor.verifyRekorReceipt(inputOf(ed, ed.receipt, { logs: [pinned(ec), pinned(ed)] })).ok, true);
});

test("negative: a checkpoint that does not cover the entry, and unsigned proof fields that disagree with the signed checkpoint", () => {
  for (const c of [ed, ec]) {
    const size = Number(c.receipt.entry.inclusionProof.treeSize);
    const beyond = clone(c.receipt); beyond.entry.logIndex = String(size); beyond.entry.inclusionProof.logIndex = String(size);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, beyond))), ["REKOR_CHECKPOINT_NOT_COVERING"], c.label);
    const far = clone(c.receipt); far.entry.logIndex = "123456"; far.entry.inclusionProof.logIndex = "123456";
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, far))), ["REKOR_CHECKPOINT_NOT_COVERING"]);
    const bigger = clone(c.receipt); bigger.entry.inclusionProof.treeSize = String(size + 5);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, bigger))), ["REKOR_PROOF_FIELDS_MISMATCH"]);
    const root = clone(c.receipt); root.entry.inclusionProof.rootHash = Buffer.alloc(32, 7).toString("base64");
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, root))), ["REKOR_PROOF_FIELDS_MISMATCH"]);
    // A checkpoint whose signed text was edited (size or root) no longer verifies.
    const edited = clone(c.receipt);
    edited.entry.inclusionProof.checkpoint.envelope = edited.entry.inclusionProof.checkpoint.envelope.replace(`\n${size}\n`, `\n${size + 1}\n`);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, edited))), ["REKOR_CHECKPOINT_INVALID"]);
  }
});

test("negative: the logged entry must be over this head's owner-signed attestation, signed by the receipt's publisher key", () => {
  for (const c of [ed, ec]) {
    const otherHead = { ...c.anchoredHead, position: c.anchoredHead.position + 1 };
    assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...inputOf(c), anchoredHead: otherHead })), ["REKOR_ATTESTATION_INVALID"], "the receipt is about another head");
    const stranger = suites.generateKeyPair("ed25519", fixture.ownerKeys[0].keyId);
    assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...inputOf(c), ownerKeys: [{ keyId: stranger.keyId, scheme: "ed25519", credential: stranger.credential }] })), ["REKOR_ATTESTATION_INVALID"], "not signed by an owner key in force");
    // The attestation swapped for another one signed by the same owner key: the logged digest is not its digest.
    const swapped = clone(c.receipt); swapped.attestation.signature = `0x${"00".repeat(64)}`;
    assert.ok(codes(rekor.verifyRekorReceipt(inputOf(c, swapped))).includes("REKOR_BODY_MISMATCH"));
    const publisher = clone(c.receipt); publisher.publisher.publicKey = rekor.publisherSpkiOf(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, publisher))), ["REKOR_BODY_MISMATCH"]);
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, c.receipt, { publisherKeys: [publisher.publisher.publicKey] }))), ["REKOR_PUBLISHER_NOT_PINNED"]);
    assert.equal(rekor.verifyRekorReceipt(inputOf(c, c.receipt, { publisherKeys: [c.receipt.publisher.publicKey] })).ok, true);
    const malformed = clone(c.receipt); delete malformed.entry.canonicalizedBody;
    assert.deepEqual(codes(rekor.verifyRekorReceipt(inputOf(c, malformed))), ["REKOR_RECEIPT_MALFORMED"]);
  }
});

// ---------------------------------------------------------------- older receipt shapes stay readable

const ownerPair = suites.generateKeyPair("ed25519", "owner:legacy");
const ownerKeys = [{ keyId: ownerPair.keyId, scheme: "ed25519", credential: ownerPair.credential }];
const DOMAIN = Object.freeze({ protocol: "irontrellis", version: "1", deploymentId: "deployment:rekor-legacy" });
const HEAD = Object.freeze({ hash: `0x${"cd".repeat(32)}`, position: 3, canonicalTime: 5 });
const ownerSpki = () => Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(ownerPair.credential.slice(2), "hex")]);
const legacyArtifact = () => Buffer.from(signer.headAttestationHash(DOMAIN, HEAD, "sha256").slice(2), "hex");

test("an rc.2.3 receipt (the bare TransparencyLogEntry over the attestation hash, owner Ed25519) is still read and verified", async () => {
  const attestation = await signer.attestHead(signer.signerFromKeyPair(ownerPair), DOMAIN, HEAD, "sha256");
  const log = fakeRekorV2({ origin: "rekor-rc23.irontrellis.test" });
  const artifact = legacyArtifact();
  // Exactly the request rc.2.3 built (a real Rekor v2 log refuses it; a receipt can only exist from a log that took it).
  const request = { digest: createHash("sha256").update(artifact).digest("base64"), signature: { content: Buffer.from(attestation.signature.slice(2), "hex").toString("base64"), verifier: { publicKey: { rawBytes: ownerSpki().toString("base64") }, keyDetails: "PKIX_ED25519" } } };
  const tle = log.append(log.bodyOf(request));
  assert.equal(rekor.rekorReceiptFormat(tle), "rekor-v2-rc2.3");
  const input = { receipt: tle, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [log.log] };
  const report = rekor.verifyRekorReceipt(input);
  assert.deepEqual(report.failures, []);
  assert.equal(report.format, "rekor-v2-rc2.3");
  const forged = clone(tle);
  const body = JSON.parse(Buffer.from(forged.canonicalizedBody, "base64"));
  body.spec.hashedRekordV002.signature.content = Buffer.alloc(64, 1).toString("base64");
  forged.canonicalizedBody = Buffer.from(JSON.stringify(body)).toString("base64");
  assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...input, receipt: forged })), ["REKOR_SIGNATURE_INVALID", "REKOR_INCLUSION_INVALID"]);
  assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...input, ownerKeys: [] })), ["REKOR_SIGNATURE_INVALID"]);
});

test("a Rekor v1 LogEntry receipt is read and verified (ECDSA checkpoint of a shard origin, hex proof, signed entry timestamp)", async () => {
  const v1 = fakeRekorV1();
  const artifact = legacyArtifact();
  const pem = createPublicKey({ key: ownerSpki(), format: "der", type: "spki" }).export({ type: "spki", format: "pem" });
  const attestation = await signer.attestHead(signer.signerFromKeyPair(ownerPair), DOMAIN, HEAD, "sha256");
  const body = Buffer.from(JSON.stringify({ apiVersion: "0.0.1", kind: "hashedrekord", spec: {
    data: { hash: { algorithm: "sha256", value: createHash("sha256").update(artifact).digest("hex") } },
    signature: { content: Buffer.from(attestation.signature.slice(2), "hex").toString("base64"), publicKey: { content: Buffer.from(pem).toString("base64") } },
  } }));
  const entry = v1.append(body);
  assert.equal(rekor.rekorReceiptFormat(entry), "rekor-v1");
  const input = { receipt: entry, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [v1.log] };
  const report = rekor.verifyRekorReceipt(input);
  assert.deepEqual(report.failures, []);
  assert.equal(report.integratedTime, 1_700_000_000, "the v1 SET is a log-signed time claim");
  assert.equal(report.checkpoint.origin, `${v1.log.origin} - 1193050959916656506`);
  const [uuid] = Object.keys(entry);
  const late = clone(entry); late[uuid].integratedTime += 1;
  assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...input, receipt: late })), ["REKOR_SET_INVALID"]);
  const tampered = clone(entry); tampered[uuid].verification.inclusionProof.hashes[0] = "00".repeat(32);
  assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...input, receipt: tampered })), ["REKOR_INCLUSION_INVALID"]);
  const wrong = rekor.rekorLogKey(v1.log.origin, generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey);
  assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...input, logs: [wrong] })), ["REKOR_LOG_NOT_PINNED"]);
  assert.deepEqual(codes(rekor.verifyRekorReceipt({ ...input, anchoredHead: { ...HEAD, position: 4 } })), ["REKOR_BODY_MISMATCH"]);
});

test("receipts of no known shape are reported as unrecognized, never thrown on", () => {
  // The shape rc.2.3's own test mock answered with, and other records an ANCHOR_RECORDED may carry.
  const mock = { logIndex: "1234", logId: { keyId: "abc=" }, kindVersion: { kind: "hashedrekord", version: "0.0.2" }, integratedTime: "1700000000",
    inclusionProof: { logIndex: "1234", rootHash: "cm9vdA==", treeSize: "1235", hashes: ["aGFzaA=="], checkpoint: { envelope: "rekor.sigstore.dev - 1\n1235\nroot\n" } } };
  for (const receipt of [{}, { body: "x" }, null, "text", mock]) {
    const report = rekor.verifyRekorReceipt({ receipt, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [fakeRekorV2().log] });
    assert.equal(report.ok, false);
    assert.equal(report.format, "unrecognized");
    assert.deepEqual(codes(report), ["REKOR_RECEIPT_UNRECOGNIZED"]);
  }
});

// ---------------------------------------------------------------- pinned keys, checkpoints

test("rekorLogKey: PEM, DER, raw and note-verifier-key forms; ECDSA key IDs; refusals", () => {
  const pemKey = rekor.rekorLogKey(ed.log.origin, ed.log.publicKeyPem);
  assert.equal(pemKey.checkpointKeyId, ed.log.checkpointKeyId);
  const raw = pemKey.publicKey.export({ type: "spki", format: "der" }).subarray(12);
  assert.equal(rekor.rekorLogKey(ed.log.origin, raw).checkpointKeyId, ed.log.checkpointKeyId);
  assert.equal(rekor.rekorLogKey(ed.log.origin, raw.toString("base64")).checkpointKeyId, ed.log.checkpointKeyId);
  const vkey = `${ed.log.origin}+${pemKey.keyId.subarray(0, 4).toString("hex")}+${Buffer.concat([Buffer.from([1]), raw]).toString("base64")}`;
  const fromVkey = rekor.rekorLogKey(undefined, vkey);
  assert.equal(fromVkey.origin, ed.log.origin);
  assert.equal(fromVkey.checkpointKeyId, ed.log.checkpointKeyId);
  assert.equal(rekor.verifyRekorReceipt(inputOf(ed, ed.receipt, { logs: [fromVkey] })).ok, true);
  assert.throws(() => rekor.rekorLogKey("other.example", vkey), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => rekor.rekorLogKey(undefined, vkey.replace(/\+[0-9a-f]{8}\+/, "+00000000+")), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => rekor.rekorLogKey(undefined, ed.log.publicKeyPem), (e) => e.code === "INVALID_INPUT" && /origin/.test(e.message));
  assert.throws(() => rekor.rekorLogKey("has space", ed.log.publicKeyPem), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => rekor.rekorLogKey("x.example", generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => rekor.rekorLogKey("x.example", "not a key"), (e) => e.code === "INVALID_INPUT");
  // ECDSA: the key ID is SHA-256 of the SPKI (rekor-tiles and Rekor v1), whatever the origin.
  const ecKey = rekor.rekorLogKey(ec.log.origin, ec.log.publicKeyPem);
  assert.equal(ecKey.checkpointKeyId, ec.log.checkpointKeyId);
  assert.equal(rekor.rekorLogKey("x.example", ec.log.publicKeyPem).checkpointKeyId, ec.log.checkpointKeyId);
});

test("verifyCheckpointNote: foreign signature lines are ignored, a bad line under the pinned key fails, malformed notes fail", () => {
  const log = fakeRekorV2();
  const root = Buffer.alloc(32, 9);
  const note = signCheckpoint(log.log, log.privateKey, 5, root);
  assert.equal(rekor.verifyCheckpointNote(note, log.log).size, 5);
  const witness = generateKeyPairSync("ed25519");
  const withForeign = `${note}— witness.example ${Buffer.concat([Buffer.alloc(4, 1), sign(null, Buffer.from("x"), witness.privateKey)]).toString("base64")}\n`;
  assert.equal(rekor.verifyCheckpointNote(withForeign, log.log).size, 5);
  const badLine = `${note}— ${log.log.origin} ${Buffer.concat([log.log.keyId.subarray(0, 4), Buffer.alloc(64)]).toString("base64")}\n`;
  assert.throws(() => rekor.verifyCheckpointNote(badLine, log.log), /does not verify/);
  for (const [bad, why] of [[42, /is not a signed note/], ["", /is not a signed note/], ["a\n1\nroot\n", /has no signature block/], [note.replace("\n\n", "\n"), /has no signature block/], [note.slice(0, -1), /is not a signed note/], [note.replace("—", "-"), /has a malformed signature line/]]) assert.throws(() => rekor.verifyCheckpointNote(bad, log.log), why);
  assert.equal(rekor.verifyInclusion(0, 1, root, [], root), true);
  assert.equal(rekor.verifyInclusion(1, 1, root, [], root), false);
  assert.equal(rekor.verifyInclusion(0, 2, root, [Buffer.alloc(31)], root), false);
});

// ---------------------------------------------------------------- submission: guard, v1-only endpoints, fail closed

test("the write guard: loopback only by default; remote needs allowRemote and https; public Sigstore needs allowPublicLog; Rekor v1 hosts are refused", () => {
  assert.equal(rekor.guardRekorUrl("http://127.0.0.1:3003/"), "http://127.0.0.1:3003");
  assert.equal(rekor.guardRekorUrl("http://[::1]:3003"), "http://[::1]:3003");
  assert.equal(rekor.guardRekorUrl("http://localhost:3003/x"), "http://localhost:3003/x");
  for (const [url, opts, pattern] of [
    ["https://rekor.sigstore.dev", { allowPublicLog: true, allowRemote: true }, /Rekor v1 API/],
    ["https://rekor.sigstage.dev", { allowPublicLog: true }, /Rekor v1 API/],
    ["https://log2025-1.rekor.sigstore.dev", { allowRemote: true }, /public Sigstore log/],
    ["https://log2025-alpha3.rekor.sigstage.dev", {}, /public Sigstore log/],
    ["https://rekor.example.org", {}, /not a loopback host/],
    ["http://rekor.example.org", { allowRemote: true }, /https/],
  ]) assert.throws(() => rekor.guardRekorUrl(url, opts), (e) => e.code === "ANCHOR_LOG_REJECTED" && pattern.test(e.message), url);
  assert.equal(rekor.guardRekorUrl("https://log2025-1.rekor.sigstore.dev", { allowPublicLog: true }), "https://log2025-1.rekor.sigstore.dev");
  assert.equal(rekor.guardRekorUrl("https://rekor.example.org/", { allowRemote: true }), "https://rekor.example.org");
  for (const url of ["ftp://127.0.0.1", "not a url"]) assert.throws(() => rekor.guardRekorUrl(url), (e) => e.code === "INVALID_INPUT");
});

const legacyAttestation = () => signer.attestHead(signer.signerFromKeyPair(ownerPair), DOMAIN, HEAD, "sha256");
const legacyContext = { domain: DOMAIN, algorithm: "sha256", ownerKeys };
const publisherKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;

test("submit: missing options, a bad attestation and a public or v1 host are refused before any request", async () => {
  const log = fakeRekorV2();
  const attestation = await legacyAttestation();
  const base = { baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch: log.fetch };
  await errorCode(() => anchor.rekorAnchor({ ...base, baseUrl: undefined }).submit(attestation, legacyContext), "INVALID_INPUT", /no default/);
  await errorCode(() => anchor.rekorAnchor({ ...base, log: undefined }).submit(attestation, legacyContext), "INVALID_INPUT", /pinned public key/);
  // No publisher key: a fresh one is made for the entry (no breadcrumb from one anchor to the next), and kept in the receipt.
  const freshA = await anchor.rekorAnchor({ ...base, publisherKey: undefined }).submit(attestation, legacyContext);
  const freshB = await anchor.rekorAnchor({ ...base, publisherKey: undefined }).submit(attestation, legacyContext);
  assert.notEqual(freshA.publisher.publicKey, freshB.publisher.publicKey);
  assert.notEqual(freshA.publisher.publicKey, rekor.publisherSpkiOf(publisherKey));
  log.requests.length = 0;
  await errorCode(() => anchor.rekorAnchor(base).submit(attestation), "INVALID_INPUT");
  await errorCode(() => anchor.rekorAnchor({ ...base, publisherKey: generateKeyPairSync("ed25519").privateKey }).submit(attestation, legacyContext), "INVALID_INPUT", /P-256/);
  await errorCode(() => anchor.rekorAnchor(base).submit({ ...attestation, signature: `0x${"00".repeat(64)}` }, legacyContext), "ANCHOR_LOG_REJECTED", /does not verify/);
  await errorCode(() => anchor.rekorAnchor({ ...base, baseUrl: "https://rekor.sigstore.dev" }).submit(attestation, legacyContext), "ANCHOR_LOG_REJECTED", /Rekor v1 API/);
  await errorCode(() => anchor.rekorAnchor({ ...base, baseUrl: "https://log2025-1.rekor.sigstore.dev" }).submit(attestation, legacyContext), "ANCHOR_LOG_REJECTED", /public Sigstore/);
  assert.equal(log.requests.length, 0, "nothing reached the log");
  // rekorAnchor() with no options still builds a target (it refuses on submit), and is not an anchor log for verify().
  assert.equal(typeof anchor.rekorAnchor().entries, "undefined");
});

test("submit: a v1-only endpoint gives a clear error (a loopback server answering like Rekor v1 does on the v2 path)", async (t) => {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    if (req.url === "/v1-answer/api/v2/log/entries") {
      // A server that takes the request but answers with a Rekor v1 LogEntry.
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify({ "24296fb2": { body: "e30=", integratedTime: 1, logID: "00", logIndex: 1, verification: { signedEntryTimestamp: "AA==" } } }));
      return;
    }
    res.writeHead(404, { "content-type": "application/json" }); res.end('{"code":404,"message":"path /api/v2/log/entries was not found"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;
  const attestation = await legacyAttestation();
  const target = (baseUrl) => anchor.rekorAnchor({ baseUrl, log: fakeRekorV2().log, publisherKey });
  await errorCode(() => target(url).submit(attestation, legacyContext), "ANCHOR_LOG_REJECTED", /does not serve the Rekor v2 write API .*404.*Rekor v1/);
  await errorCode(() => target(`${url}/v1-answer`).submit(attestation, legacyContext), "ANCHOR_LOG_REJECTED", /answered with a Rekor v1 entry/);
  assert.deepEqual(seen, ["POST /api/v2/log/entries", "POST /v1-answer/api/v2/log/entries"]);
});

test("submit fails closed: an answer under another log key, for another entry, or not JSON is not recorded", async () => {
  const attestation = await legacyAttestation();
  const real = fakeRekorV2(), impostor = fakeRekorV2({ origin: real.log.origin });
  // The log's answer is signed by a key other than the pinned one.
  await errorCode(() => anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:9", log: real.log, publisherKey, fetch: impostor.fetch }).submit(attestation, legacyContext), "ANCHOR_RECEIPT_INVALID", /REKOR_LOG_NOT_PINNED/);
  // A replayed entry of another submission.
  const replay = async () => ({ ok: true, status: 201, text: async () => JSON.stringify(ed.receipt.entry) });
  const error = await errorCode(() => anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:9", log: pinned(ed), publisherKey, fetch: replay }).submit(attestation, legacyContext), "ANCHOR_RECEIPT_INVALID");
  assert.ok(error.detail.failures.some((f) => f.startsWith("REKOR_BODY_MISMATCH")));
  const garbage = async () => ({ ok: true, status: 201, text: async () => "<html>" });
  await errorCode(() => anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:9", log: real.log, publisherKey, fetch: garbage }).submit(attestation, legacyContext), "ANCHOR_RECEIPT_INVALID");
  const refused = async () => ({ ok: false, status: 400, text: async () => '{"code":3,"message":"invalid hashedrekord request"}' });
  await errorCode(() => anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:9", log: real.log, publisherKey, fetch: refused }).submit(attestation, legacyContext), "ANCHOR_LOG_REJECTED", /400: .*invalid hashedrekord/);
});

// ---------------------------------------------------------------- end to end through the store

const TRELLIS = "irontrellis-event/1";
const createHistoryStore = (path, evs, options = {}) => createStrict(path, evs, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
const genesisEvent = () => ({
  id: "genesis", type: "DEPLOYMENT_INITIALIZED", timestamp: 0,
  data: {
    domain: DOMAIN, versions: { ...events.TRELLIS_VERSIONS, signatureScheme: "ed25519" }, ownerKeys,
    adapterPolicyHash: editions.ADAPTER_POLICY_HASHES.E6, canonicalLineageId: "lineage:rekor", policyVersion: "policy:rekor/1",
    rootRecognitionPolicy: "declared-principal-root/0.2", globalPolicySourceId: "policy-source:rekor", timeSource: "EVENT_TIMESTAMP", finality: "LOCAL_ONLY",
  },
});

test("a verified receipt survives owner custody loss after dispatch and cannot replace earlier evidence", async t => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-anchor-retention-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const local = signer.signerFromKeyPair(ownerPair);
  const store = createHistoryStore(join(dir, "h.jsonl"), [genesisEvent()], { signer: local });
  const state = store.state(), context = anchor.anchorContextOf(state);
  const attestation = await signer.attestHead(local, context.domain, state.head, context.algorithm);
  const log = fakeRekorV2(), url = "http://127.0.0.1:3003", attempt = "12".repeat(16);
  let available = true;
  const custody = { ...local, signHash: async (...args) => {
    assert.ok(available, "no custody call after dispatch");
    return local.signHash(...args);
  } };
  const save = await core.prepareAnchorReceipt(store.path, state, custody, attempt, attestation, log.log, url, []);
  const response = await anchor.rekorAnchor({ baseUrl: url, log: log.log, fetch: log.fetch }).submit(attestation, context);
  available = false;
  assert.throws(() => save({ ...response, url: url + "/other" }, 2), (e) => e.code === "ANCHOR_RECEIPT_INVALID");
  const saved = save(response, 2);
  assert.throws(() => save(response, 3), (e) => e.code === "DISPOSITION_LOG_UNAVAILABLE" && /EEXIST/.test(e.message));
  assert.deepEqual(core.readAnchorReceipt(store.path, state, attempt, () => assert.fail("ordinary anchor has no disposition log")).packet, saved);
});

test("anchorHead → ANCHOR_RECORDED → verify() → verifyRekorAnchors, against an in-process Rekor v2 log (Ed25519 and ECDSA keys)", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-rekor-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const local = signer.signerFromKeyPair(ownerPair);
  const store = createHistoryStore(join(dir, "h.jsonl"), [genesisEvent()], { signer: local });
  store.append(await signer.signControlEvent(local, { id: "principal", type: "PRINCIPAL_CREATED", timestamp: 1, data: { principalId: "owner" } }, DOMAIN, store.head(), "sha256"));
  const logs = [fakeRekorV2({ keyType: "ed25519" }), fakeRekorV2({ origin: "rekor-ec-fake.irontrellis.test", keyType: "ecdsa", prefill: 5 })];
  const keyFile = rekor.rekorPublisherKeyPathFor(store.path);
  const key = rekor.createRekorPublisherKey(keyFile);
  if (process.platform !== "win32") assert.equal(statSync(keyFile).mode & 0o777, 0o600);
  assert.throws(() => rekor.createRekorPublisherKey(keyFile), (e) => e.code === "KEY_EXISTS");
  assert.equal(rekor.publisherSpkiOf(rekor.loadRekorPublisherKey(keyFile)), rekor.publisherSpkiOf(key));
  for (const [i, l] of logs.entries()) {
    const target = anchor.rekorAnchor({ baseUrl: "http://127.0.0.1:3003", log: l.log, publisherKey: key, fetch: l.fetch });
    const result = await anchor.anchorHead(store, local, target, { id: `anchor:rekor:${i}`, anchoredAt: 90 + i });
    assert.equal(result.event.data.anchor, "rekor-v2");
    assert.equal(result.receipt.version, rekor.REKOR_V2_RECEIPT_VERSION);
    assert.equal(await target.verify(result.attestation, result.receipt, anchor.anchorContextOf(store.state())), true);
    const request = JSON.parse(l.requests[0].init.body).hashedRekordRequestV002;
    assert.equal(request.signature.verifier.keyDetails, "PKIX_ECDSA_P256_SHA_256");
    assert.equal(request.digest, createHash("sha256").update(rekor.rekorArtifactOf(result.attestation)).digest("base64"));
  }
  const verified = store.verify();
  assert.equal(verified.ok, true, verified.failures.join("; "));
  assert.deepEqual(verified.anchors.map((a) => a.status), ["PREFIX_OK", "PREFIX_OK"]);
  const checks = core.verifyRekorAnchors(store.state(), { logs: logs.map((l) => l.log) });
  assert.deepEqual(checks.map((c) => [c.prefix, c.report.ok, c.report.format]), [["PREFIX_OK", true, "rekor-v2"], ["PREFIX_OK", true, "rekor-v2"]]);
  assert.deepEqual(checks.map((c) => c.report.logIndex), [2, 5]);
  // With only one log pinned, the other anchor does not verify (fail closed, never skipped).
  assert.deepEqual(core.verifyRekorAnchors(store.state(), { logs: [logs[0].log] }).map((c) => c.report.ok), [true, false]);
  // A publisher pin that is not this history's key.
  const otherPublisher = rekor.publisherSpkiOf(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
  assert.deepEqual(core.verifyRekorAnchors(store.state(), { logs: logs.map((l) => l.log), publisherKeys: [otherPublisher] }).map((c) => c.report.ok), [false, false]);
});

/** A judge's result on a receipt that does not verify: FAILED, `code`, and exactly the receipt's own codes (structured and named). */
const uncheckedWith = (result, code, receiptCodes) => {
  assert.equal(result.status, "FAILED");
  assert.deepEqual(result.receiptFailures, receiptCodes);
  assert.equal(result.reason, `${code}: the receipt itself does not verify (${receiptCodes.join(", ")})`);
};
/** The receipt codes of the two changed receipts below: the proof no longer reaches the root; the signature no longer verifies (and the body's leaf changes with it). */
const PROOF_CODES = ["REKOR_INCLUSION_INVALID"], SIGNATURE_CODES = ["REKOR_SIGNATURE_INVALID", "REKOR_INCLUSION_INVALID"];
/** A receipt changed in its inclusion proof, or in its entry's signature (the logged body then changes too). */
const tamperProof = (r) => { const t = clone(r); t.entry.inclusionProof.hashes[0] = Buffer.alloc(32, 7).toString("base64"); return t; };
const tamperSignature = (r) => {
  const t = clone(r), body = JSON.parse(Buffer.from(t.entry.canonicalizedBody, "base64").toString("utf8"));
  const sig = Buffer.from(body.spec.hashedRekordV002.signature.content, "base64"); sig[sig.length - 3] ^= 1;
  body.spec.hashedRekordV002.signature.content = sig.toString("base64");
  t.entry.canonicalizedBody = Buffer.from(JSON.stringify(body)).toString("base64");
  return t;
};

// Rekor part (d): a later anchor in the same log carries an RFC 9162 consistency proof from the earlier anchor's
// checkpoint, read from the log's tiles and verified before anything is recorded.
test("consistency: the second anchor's receipt carries a verified proof; a forked log, a lying tile or a smaller tree is refused; unreadable tiles are said", async () => {
  const tiles = await import("../src/rekor-tiles.ts");
  const log = fakeRekorV2({ prefill: 300 });
  const attestation = await legacyAttestation();
  const base = { baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch: log.fetch };
  const first = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  assert.equal(first.consistency, undefined, "the first anchor in a log has nothing to be consistent with");
  const inp = (r) => ({ receipt: r, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [log.log] });
  const report = (r) => rekor.verifyRekorReceipt(inp(r));
  const firstReport = report(first);
  const previous = { logIndex: firstReport.logIndex, checkpoint: { size: firstReport.checkpoint.size, rootHash: Buffer.from(firstReport.checkpoint.rootHash.slice(2), "hex") } };
  for (let i = 0; i < 40; i += 1) log.append(Buffer.from(`other ${i}`)); // the log grows between the two anchors
  const second = await anchor.rekorAnchor({ ...base, previous }).submit(attestation, legacyContext);
  assert.deepEqual([second.consistency.fromLogIndex, second.consistency.fromSize], [previous.logIndex, previous.checkpoint.size]);
  const secondReport = report(second);
  const proof = second.consistency.proof.map((h) => Buffer.from(h, "base64"));
  assert.ok(tiles.verifyConsistency(previous.checkpoint.size, secondReport.checkpoint.size, previous.checkpoint.rootHash, Buffer.from(secondReport.checkpoint.rootHash.slice(2), "hex"), proof));
  // Offline judgement (verifyRekorAnchors' rule): verified against the earlier check; a changed proof or start fails.
  const earlier = [{ report: firstReport }];
  assert.equal(anchor.consistencyOf(inp(second), earlier).status, "VERIFIED");
  const changed = { ...second, consistency: { ...second.consistency, proof: [Buffer.alloc(32).toString("base64"), ...second.consistency.proof.slice(1)] } };
  assert.match(anchor.consistencyOf(inp(changed), earlier).reason, /REKOR_CONSISTENCY_INVALID/);
  const otherStart = { ...second, consistency: { ...second.consistency, fromRootHash: Buffer.alloc(32, 7).toString("base64") } };
  assert.match(anchor.consistencyOf(inp(otherStart), earlier).reason, /REKOR_CONSISTENCY_START_MISMATCH/);
  assert.match(anchor.consistencyOf(inp(second), []).reason, /REKOR_CONSISTENCY_NO_PREVIOUS/);
  assert.equal(anchor.consistencyOf(inp(first), []).status, "NONE");
  // The receipt itself is verified (no caller report): a changed inclusion proof or entry signature leaves it unchecked, with the receipt's own code.
  uncheckedWith(anchor.consistencyOf(inp(tamperProof(second)), earlier), "REKOR_CONSISTENCY_UNCHECKED", PROOF_CODES);
  uncheckedWith(anchor.consistencyOf(inp(tamperSignature(second)), earlier), "REKOR_CONSISTENCY_UNCHECKED", SIGNATURE_CODES);
  // Tiles that cannot be read: recorded, saying so (the entry is already in the log).
  log.tiles.off = true;
  const unread = await anchor.rekorAnchor({ ...base, previous }).submit(attestation, legacyContext);
  assert.equal(unread.consistency.proof, undefined);
  assert.match(unread.consistency.unavailable, /answered 404/);
  assert.equal(anchor.consistencyOf(inp(unread), earlier).status, "UNAVAILABLE");
  log.tiles.off = false;
  // A lying tile: the derived proof does not verify, and nothing is returned to record.
  log.tiles.lie = true;
  await errorCode(() => anchor.rekorAnchor({ ...base, previous }).submit(attestation, legacyContext), "REKOR_CONSISTENCY_INVALID", /not consistent with the checkpoint it showed/);
  log.tiles.lie = false;
  // A log that rewrote an entry before the previous checkpoint (a fork): refused.
  log.fork(5, Buffer.alloc(32, 9));
  await errorCode(() => anchor.rekorAnchor({ ...base, previous }).submit(attestation, legacyContext), "REKOR_CONSISTENCY_INVALID", /does not verify/);
  // A previous checkpoint larger than the log's tree now: refused.
  const fresh = fakeRekorV2({ prefill: 3 });
  await errorCode(() => anchor.rekorAnchor({ ...base, log: fresh.log, fetch: fresh.fetch, previous: { logIndex: 0, checkpoint: { size: 1000, rootHash: Buffer.alloc(32) } } }).submit(attestation, legacyContext),
    "REKOR_CONSISTENCY_INVALID", /tree is now smaller/);
});

// Rekor part (e): the receipt keeps the log's latest checkpoint, proven to extend the entry's tree, with the configured
// witnesses that cosigned it; anchor verify re-checks all of it offline and applies the threshold (none by default).
test("witnesses: the latest checkpoint is kept with its cosigners; behind or unreadable is said; a forked one is refused; thresholds and tampering are judged", async () => {
  const witnessMod = await import("../src/rekor-witness.ts");
  const [a, b] = [fakeWitness("witness-a.irontrellis.test"), fakeWitness("witness-b.irontrellis.test")];
  const outsider = fakeWitness("witness-c.irontrellis.test");
  const keys = [a, b].map((w) => witnessMod.rekorWitnessKey(w.verifierKey));
  const log = fakeRekorV2({ prefill: 500, witnesses: [a, b] });
  const attestation = await legacyAttestation();
  const base = { baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch: log.fetch, witnesses: keys };
  const inp = (r) => ({ receipt: r, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [log.log] });
  // The log grows after the entry before the witnesses' checkpoint is read: the kept proof spans the growth.
  const growing = { ...base, fetch: async (url, init) => { const answer = await log.fetch(url, init); if (init.method === "POST") for (let i = 0; i < 20; i += 1) log.append(Buffer.from(`after ${i}`)); return answer; } };
  const r = await anchor.rekorAnchor(growing).submit(attestation, legacyContext);
  assert.deepEqual(r.witnessed.cosigners.map((c) => c.name), [a.name, b.name]);
  assert.ok(r.witnessed.proof.length > 0, "a proof from the entry's tree to the witnessed one");
  const judged = anchor.witnessingOf(inp(r), keys, 0);
  assert.deepEqual([judged.status, judged.cosignedBy, judged.configured], ["CHECKED", [a.name, b.name], 2]);
  // cosignature/v1 signs each witness's time with the checkpoint: reported as that witness's time over it.
  assert.deepEqual(judged.cosignedAt, [{ name: a.name, time: new Date(1762224512 * 1000).toISOString() }, { name: b.name, time: new Date(1762224512 * 1000).toISOString() }]);
  assert.equal(anchor.witnessingOf(inp(r), keys, 2).status, "CHECKED");
  assert.match(anchor.witnessingOf(inp(r), keys, 3).reason, /REKOR_WITNESS_THRESHOLD: cosigned by 2 .* fewer than the 3 required/);
  // Only the configured witnesses count; one that did not cosign counts nothing.
  const withOutsider = [keys[0], witnessMod.rekorWitnessKey(outsider.verifierKey)];
  assert.deepEqual(anchor.witnessingOf(inp(r), withOutsider, 0).cosignedBy, [a.name]);
  assert.match(anchor.witnessingOf(inp(r), withOutsider, 2).reason, /REKOR_WITNESS_THRESHOLD/);
  // A changed kept checkpoint, or a proof that does not reach it, fails.
  const lines = r.witnessed.checkpoint.split("\n");
  const changedCheckpoint = { ...r, witnessed: { ...r.witnessed, checkpoint: [lines[0], String(Number(lines[1]) + 1), ...lines.slice(2)].join("\n") } };
  assert.match(anchor.witnessingOf(inp(changedCheckpoint), keys, 0).reason, /REKOR_WITNESS_CHECKPOINT_INVALID/);
  const shortProof = { ...r, witnessed: { ...r.witnessed, proof: r.witnessed.proof.slice(1) } };
  assert.match(anchor.witnessingOf(inp(shortProof), keys, 0).reason, /REKOR_WITNESS_NOT_EXTENDING/);
  assert.equal(anchor.witnessingOf(inp({ ...r, witnessed: undefined }), keys, 0).status, "NONE");
  assert.match(anchor.witnessingOf(inp({ ...r, witnessed: undefined }), keys, 1).reason, /REKOR_WITNESS_THRESHOLD/);
  // The receipt itself is verified (no caller report): a changed inclusion proof or entry signature leaves it unchecked, with the receipt's own code.
  uncheckedWith(anchor.witnessingOf(inp(tamperProof(r)), keys, 0), "REKOR_WITNESS_UNCHECKED", PROOF_CODES);
  uncheckedWith(anchor.witnessingOf(inp(tamperSignature(r)), keys, 0), "REKOR_WITNESS_UNCHECKED", SIGNATURE_CODES);
  // The log's latest checkpoint is behind the entry, or cannot be read: recorded, saying so.
  log.latest.behind = 3;
  const behind = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  assert.match(behind.witnessed.unavailable, /does not cover this entry's tree/);
  assert.equal(anchor.witnessingOf(inp(behind), keys, 0).status, "UNAVAILABLE");
  log.latest.behind = 0; log.latest.off = true;
  const unread = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  assert.match(unread.witnessed.unavailable, /answered 404/);
  log.latest.off = false;
  // A latest checkpoint whose tree does not extend the entry's: the log forked; refused, nothing to record.
  log.latest.fork = true;
  await errorCode(() => anchor.rekorAnchor(base).submit(attestation, legacyContext), "REKOR_CONSISTENCY_INVALID", /latest checkpoint .* does not extend/);
  log.latest.fork = false;
  // Without configured witnesses nothing is read beyond the entry.
  const plain = await anchor.rekorAnchor({ ...base, witnesses: [] }).submit(attestation, legacyContext);
  assert.equal(plain.witnessed, undefined);
});

// Rekor part (f): two RFC 3161 timestamps from a TSA whose chain is pinned, kept in the receipt: one over the
// attestation (it existed by T1), one over the exact checkpoint the inclusion proof verified (the log contained the
// entry by T2). Each refusal pins its code.
const tsaSetup = async () => {
  const log = fakeRekorV2();
  const tsa = fakeTsa({ now: Date.parse("2026-11-04T09:30:00Z") });
  const TSA_URL = "http://127.0.0.1:2/api/v1/timestamp";
  const fetch = async (url, init) => (url === TSA_URL ? tsa.fetch(url, init) : log.fetch(url, init));
  const attestation = await legacyAttestation();
  const base = { baseUrl: "http://127.0.0.1:1", log: log.log, publisherKey, fetch, timestamp: { url: TSA_URL, authorities: [tsa.pinned] } };
  const inputFor = (r) => ({ receipt: r, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [log.log] });
  const reportOf = (r) => rekor.verifyRekorReceipt(inputFor(r));
  return { log, tsa, TSA_URL, attestation, base, reportOf, inputFor };
};
const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
/** A fresh token from `tsa` over `digest` (as a receipt keeps it). */
const tokenOver = (tsa, digest, nonce = 77n) => ({ token: tsa.respond(tsaModule.timeStampRequest(digest, nonce)), nonce });
const tsaModule = await import("../src/rfc3161.ts");
const keptToken = (tsa, digest, url, nonce = 77n) => ({ url, token: tsaModule.tokenOfResponse(tokenOver(tsa, digest, nonce).token).toString("base64"), nonce: nonce.toString() });

test("timestamps: the attestation's and the inclusion checkpoint's are kept, each over its own digest with its own nonce, and re-checked offline", async () => {
  const { tsa, TSA_URL, attestation, base, reportOf, inputFor } = await tsaSetup();
  const r = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  assert.equal(r.timestamp, undefined, "the rc.3 receipt names its two timestamps");
  assert.deepEqual([r.attestationTimestamp.genTime, r.checkpointTimestamp.genTime], ["2026-11-04T09:30:00Z", "2026-11-04T09:30:00Z"]);
  // Two requests went to the TSA: the attestation's digest, then the exact checkpoint note's; each with its own nonce.
  const note = r.entry.inclusionProof.checkpoint.envelope;
  assert.equal(r.checkpointTimestamp.checkpoint, note);
  assert.deepEqual(tsa.requests.map((q) => q.digest.toString("hex")), [sha256(rekor.rekorArtifactOf(attestation)).toString("hex"), sha256(Buffer.from(note, "utf8")).toString("hex")]);
  assert.notEqual(tsa.requests[0].nonce, tsa.requests[1].nonce);
  assert.notEqual(r.attestationTimestamp.nonce, r.checkpointTimestamp.nonce);
  const report = reportOf(r);
  assert.equal(report.checkpointNote, note);
  assert.deepEqual(anchor.timestampingOf(inputFor(r), [tsa.pinned], true), {
    attestation: { status: "VERIFIED", url: TSA_URL, genTime: "2026-11-04T09:30:00Z" },
    checkpoint: { status: "VERIFIED", url: TSA_URL, genTime: "2026-11-04T09:30:00Z" },
  });
  // Offline checks fail on a changed token, another nonce, or another authority's chain.
  const token = Buffer.from(r.attestationTimestamp.token, "base64"); token[token.length - 5] ^= 1;
  assert.match(anchor.timestampingOf(inputFor({ ...r, attestationTimestamp: { ...r.attestationTimestamp, token: token.toString("base64") } }), [tsa.pinned], false).attestation.reason, /^REKOR_ATTESTATION_TIMESTAMP_INVALID: /);
  assert.match(anchor.timestampingOf(inputFor({ ...r, attestationTimestamp: { ...r.attestationTimestamp, nonce: "1" } }), [tsa.pinned], false).attestation.reason, /^REKOR_ATTESTATION_TIMESTAMP_INVALID: NONCE_MISMATCH /);
  const other = anchor.timestampingOf(inputFor(r), [fakeTsa().pinned], false);
  assert.match(other.attestation.reason, /^REKOR_ATTESTATION_TIMESTAMP_INVALID: CERTIFICATE_NOT_PINNED /);
  assert.match(other.checkpoint.reason, /^REKOR_CHECKPOINT_TIMESTAMP_INVALID: CERTIFICATE_NOT_PINNED /);
  // Without a configured chain neither is checked (said); each fails only when timestamps are required.
  assert.deepEqual(Object.values(anchor.timestampingOf(inputFor(r), [], false)).map((t) => t.status), ["UNAVAILABLE", "UNAVAILABLE"]);
  for (const t of Object.values(anchor.timestampingOf(inputFor(r), [], true))) assert.match(t.reason, /^REKOR_TIMESTAMP_REQUIRED: /);
  const none = anchor.timestampingOf(inputFor({ ...r, attestationTimestamp: undefined, checkpointTimestamp: undefined }), [tsa.pinned], true);
  assert.match(none.attestation.reason, /^REKOR_TIMESTAMP_REQUIRED: the receipt has no RFC 3161 timestamp over the attestation/);
  assert.match(none.checkpoint.reason, /^REKOR_TIMESTAMP_REQUIRED: the receipt has no RFC 3161 timestamp over the inclusion checkpoint/);
  // A receipt with the attestation token only (an anchor whose second request failed) says the checkpoint's is missing; it never infers T2.
  const half = anchor.timestampingOf(inputFor({ ...r, checkpointTimestamp: undefined }), [tsa.pinned], false);
  assert.deepEqual([half.attestation.status, half.checkpoint.status, half.checkpoint.genTime], ["VERIFIED", "NONE", undefined]);
});

test("timestamps, refusals: a checkpoint token over another checkpoint, an attestation token as the checkpoint's, a checkpoint that does not contain the entry, a changed proof or signature", async () => {
  const { log, tsa, TSA_URL, attestation, base, reportOf, inputFor } = await tsaSetup();
  const r = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  const report = reportOf(r);
  const note = r.entry.inclusionProof.checkpoint.envelope;
  // 1. The kept checkpoint is the inclusion checkpoint, but the token is over another (validly signed) checkpoint.
  const index = Number(r.entry.logIndex);
  const older = signCheckpoint(log.log, log.privateKey, index, rekor.rootOfLeaves(log.leaves.slice(0, index)));
  const overOther = { ...r, checkpointTimestamp: { checkpoint: note, ...keptToken(tsa, sha256(Buffer.from(older, "utf8")), TSA_URL) } };
  assert.match(anchor.timestampingOf(inputFor(overOther), [tsa.pinned], false).checkpoint.reason, /^REKOR_CHECKPOINT_TIMESTAMP_INVALID: IMPRINT_MISMATCH /);
  // 2. The attestation's token (with its nonce) kept as the checkpoint's: named as a token over the other subject.
  const swapped = { ...r, checkpointTimestamp: { checkpoint: note, url: TSA_URL, token: r.attestationTimestamp.token, nonce: r.attestationTimestamp.nonce } };
  assert.match(anchor.timestampingOf(inputFor(swapped), [tsa.pinned], false).checkpoint.reason, /^REKOR_CHECKPOINT_TIMESTAMP_WRONG_SUBJECT: this token is over the attestation, not the inclusion checkpoint/);
  // And the reverse.
  const reversed = { ...r, attestationTimestamp: { url: TSA_URL, token: r.checkpointTimestamp.token, nonce: r.checkpointTimestamp.nonce } };
  assert.match(anchor.timestampingOf(inputFor(reversed), [tsa.pinned], false).attestation.reason, /^REKOR_ATTESTATION_TIMESTAMP_WRONG_SUBJECT: /);
  // 3. A validly signed checkpoint of the tree before the entry (it does not contain it), with a valid token over it.
  const notContaining = { ...r, checkpointTimestamp: { checkpoint: older, ...keptToken(tsa, sha256(Buffer.from(older, "utf8")), TSA_URL) } };
  assert.match(anchor.timestampingOf(inputFor(notContaining), [tsa.pinned], false).checkpoint.reason, /^REKOR_CHECKPOINT_TIMESTAMP_NOT_INCLUSION: /);
  // 4. The receipt itself is verified (no caller report is trusted). Receipt B keeps A's attestation digest, entry index
  // and checkpoint, with a changed inclusion proof, or a changed entry signature: neither token is judged.
  for (const t of Object.values(anchor.timestampingOf(inputFor(tamperProof(r)), [tsa.pinned], false))) uncheckedWith(t, "REKOR_TIMESTAMP_UNCHECKED", PROOF_CODES);
  for (const t of Object.values(anchor.timestampingOf(inputFor(tamperSignature(r)), [tsa.pinned], false))) uncheckedWith(t, "REKOR_TIMESTAMP_UNCHECKED", SIGNATURE_CODES);
  // The unchanged receipt still verifies through the same call.
  assert.equal(anchor.timestampingOf(inputFor(r), [tsa.pinned], false).checkpoint.status, "VERIFIED");
});

test("timestamps at anchor time: a bad token, a refusal, a non-https remote TSA or an unreachable one is noted for each request, never a time", async () => {
  const { tsa, TSA_URL, attestation, base, reportOf, inputFor } = await tsaSetup();
  tsa.mode.badSignature = true;
  const bad = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  assert.match(bad.attestationTimestamp.unavailable, /does not verify against the pinned chain/);
  assert.match(bad.checkpointTimestamp.unavailable, /does not verify against the pinned chain/);
  assert.equal(bad.checkpointTimestamp.token, undefined);
  // rc3p-40: the refused token is kept byte-exact as evidence (with the nonce sent), and never counts as a timestamp.
  const answers = tsa.requests.slice(-2).map((q) => tsaModule.tokenOfResponse(q.response).toString("base64"));
  assert.deepEqual([bad.attestationTimestamp.rejectedToken, bad.checkpointTimestamp.rejectedToken], answers);
  assert.deepEqual([bad.attestationTimestamp.rejectedNonce, bad.checkpointTimestamp.rejectedNonce], tsa.requests.slice(-2).map((q) => q.nonce.toString()));
  assert.deepEqual(Object.values(anchor.timestampingOf(inputFor(bad), [tsa.pinned], false)).map((t) => t.status), ["UNAVAILABLE", "UNAVAILABLE"]);
  for (const t of Object.values(anchor.timestampingOf(inputFor(bad), [tsa.pinned], true))) assert.match(t.reason, /^REKOR_TIMESTAMP_REQUIRED: /);
  // Moved into `token`, it is judged as a token and fails (its signature is bad): evidence never becomes a time.
  const promoted = { ...bad, attestationTimestamp: { url: TSA_URL, token: bad.attestationTimestamp.rejectedToken, nonce: bad.attestationTimestamp.rejectedNonce } };
  assert.match(anchor.timestampingOf(inputFor(promoted), [tsa.pinned], false).attestation.reason, /^REKOR_ATTESTATION_TIMESTAMP_INVALID: SIGNATURE_INVALID /);
  tsa.mode.badSignature = false; tsa.mode.status = 2;
  assert.match((await anchor.rekorAnchor(base).submit(attestation, legacyContext)).checkpointTimestamp.unavailable, /did not grant/);
  tsa.mode.status = 0;
  assert.match((await anchor.rekorAnchor({ ...base, timestamp: { url: "http://tsa.example.org/ts", authorities: [tsa.pinned] } }).submit(attestation, legacyContext)).attestationTimestamp.unavailable, /must be https/);
  const down = { ...base, fetch: async (url, init) => { if (url === TSA_URL) throw new Error("connect ECONNREFUSED"); return base.fetch(url, init); } };
  const unreachable = await anchor.rekorAnchor(down).submit(attestation, legacyContext);
  assert.match(unreachable.checkpointTimestamp.unavailable, /ECONNREFUSED/);
  assert.deepEqual(Object.values(anchor.timestampingOf(inputFor(unreachable), [tsa.pinned], false)).map((t) => t.status), ["UNAVAILABLE", "UNAVAILABLE"]);
});

// rc3p-40: Rekor v2 logs serve their read API under /api/v2 (Sigstore staging and production, 4 Nov 2026). A server
// laid out the old way (reads at the root) is not read: the checkpoint and tiles are unavailable, said with the URL.
test("reads go to /api/v2: a root-only server's checkpoint and tiles are unavailable (REKOR_TILE_UNAVAILABLE); partial tiles under /api/v2 still work", async () => {
  const witnessMod = await import("../src/rekor-witness.ts");
  const tilesMod = await import("../src/rekor-tiles.ts");
  const w = fakeWitness("witness-root.irontrellis.test");
  const rootOnly = fakeRekorV2({ prefill: 300, rootReads: true, witnesses: [w] });
  const attestation = await legacyAttestation();
  const base = { baseUrl: "http://127.0.0.1:1", log: rootOnly.log, publisherKey, fetch: rootOnly.fetch, witnesses: [witnessMod.rekorWitnessKey(w.verifierKey)] };
  const first = await anchor.rekorAnchor(base).submit(attestation, legacyContext);
  assert.equal(first.witnessed.unavailable, "http://127.0.0.1:1/api/v2/checkpoint answered 404");
  const report = rekor.verifyRekorReceipt({ receipt: first, anchoredHead: HEAD, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [rootOnly.log] });
  const previous = { logIndex: report.logIndex, checkpoint: { size: report.checkpoint.size, rootHash: Buffer.from(report.checkpoint.rootHash.slice(2), "hex") } };
  for (let i = 0; i < 17; i += 1) rootOnly.append(Buffer.from(`more ${i}`));
  const second = await anchor.rekorAnchor({ ...base, previous }).submit(attestation, legacyContext);
  assert.match(second.consistency.unavailable, /^http:\/\/127\.0\.0\.1:1\/api\/v2\/tile\/\S+ answered 404$/);
  await errorCode(() => tilesMod.httpTileFetcher("http://127.0.0.1:1", { fetch: rootOnly.fetch })(0, 1, 45), "REKOR_TILE_UNAVAILABLE", /\/api\/v2\/tile\/0\/001\.p\/45 answered 404/);
  // The same log laid out as Sigstore's: partial tiles (.p/N) at a size that is not a multiple of 256 are read and the proof verifies.
  const real = fakeRekorV2({ prefill: 300 });
  const fetcher = tilesMod.httpTileFetcher("http://127.0.0.1:1", { fetch: real.fetch });
  for (let i = 0; i < 45; i += 1) real.append(Buffer.from(`grow ${i}`));
  const size = real.leaves.length;
  assert.notEqual(size % 256, 0);
  const proof = (await tilesMod.consistencyProofFromTiles(301, size, fetcher)).proof;
  assert.ok(tilesMod.verifyConsistency(301, size, rekor.rootOfLeaves(real.leaves.slice(0, 301)), rekor.rootOfLeaves(real.leaves), proof));
});
