// The client against entries recorded from a local rekor-tiles server (test/fixtures/local-rekor-v2.json), offline.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign } from "node:crypto";
import { guardWriteUrl, headlineOf, monitorPublisher, submitStatement, verifyRekorAnchor } from "../src/client.mjs";
import { cosign, noteKeyId, parseNote } from "../src/note.mjs";
import { loadTrustRoot, statementDigest, trustRootOf } from "../src/profile.mjs";
import { testWitness } from "./scenario.mjs";

const fx = JSON.parse(readFileSync(new URL("./fixtures/local-rekor-v2.json", import.meta.url), "utf8"));
const t = loadTrustRoot(fx.trustRoot);
const { s0, s1, s1x } = fx.statements;
const source = async (path) => { if (!(path in fx.tiles)) throw new Error(`no ${path}`); return Buffer.from(fx.tiles[path], "base64"); };
const clone = (v) => structuredClone(v);
const check = (args) => verifyRekorAnchor({ trustRoot: t, ...args });
const codes = (report) => report.failures.map((f) => f.split(":")[0]);
const noFetch = async () => { throw new Error("fetch must not be called"); };

test("trust root: loads; R2 (manifestHash), R3 (checkpoint key ID), R5 (witness policy) and R6 (class table) refuse", () => {
  assert.equal(t.class, "TEST");
  assert.equal(t.chain.id, "sigstore-rekor-v2:rekor-local.irontrellis.test");
  const bad = (mutate, check) => { const r = clone(fx.trustRoot); mutate(r); assert.throws(() => loadTrustRoot(r), (e) => e.code === "TRUST_ROOT_INVALID" && e.message.includes(`(${check})`)); };
  bad((r) => { r.manifestHash = `0x${"00".repeat(32)}`; }, "R2");
  bad((r) => { r.manifest.log.checkpointKeyId = `0x${"11".repeat(32)}`; r.manifestHash = trustRootOf(r.manifest).manifestHash; }, "R3");
  bad((r) => { r.manifest.witnessThreshold = 2; r.manifestHash = trustRootOf(r.manifest).manifestHash; }, "R5");
  bad((r) => { r.manifest.id = "irontrellis-anchoring-profile/etherlink-mainnet/1"; r.manifestHash = trustRootOf(r.manifest).manifestHash; }, "R6");
  bad((r) => { r.manifest.extra = null; }, "R1");
});

test("recorded entries verify: inclusion of the exact statement bytes under the log-signed checkpoint", async () => {
  for (const [s, e, pred] of [[s0, fx.entries.s0, null], [s1, fx.entries.s1, s0], [s1x, fx.entries.s1x, s0]]) {
    const r = await check({ statement: s, entry: e, predecessor: pred });
    assert.deepEqual(r.failures, []);
    assert.equal(r.ok, true);
    assert.equal(r.statement.digest, statementDigest(s));
    assert.equal(r.entry.logIndex, Number(e.logIndex));
    assert.equal(r.mode, "LOG_SIGNED", "threshold 1, and the local log has no witness");
    assert.equal(r.time, null, "Rekor v2 gives no time");
    assert.match(headlineOf(r), /not bracketing; no finality claim.*split view not excluded/);
  }
});

test("V3/V5 negatives: another statement, a tampered proof, a wrong index, a foreign log key", async () => {
  assert.deepEqual(codes(await check({ statement: s1x, entry: fx.entries.s1 })), ["REKOR_BODY_MISMATCH", "REKOR_SIGNATURE_INVALID"]);
  const e = clone(fx.entries.s0); const h = Buffer.from(e.inclusionProof.hashes[0], "base64"); h[5] ^= 1; e.inclusionProof.hashes[0] = h.toString("base64");
  assert.deepEqual(codes(await check({ statement: s0, entry: e })), ["REKOR_INCLUSION_INVALID"]);
  const w = clone(fx.entries.s0); w.logIndex = String(Number(w.logIndex) + 1);
  assert.ok(codes(await check({ statement: s0, entry: w })).includes("REKOR_INCLUSION_INVALID"));
  const other = generateKeyPairSync("ed25519");
  const { text } = parseNote(fx.entries.s0.inclusionProof.checkpoint.envelope);
  const pub = other.publicKey.export({ type: "spki", format: "der" }).subarray(12);
  const forged = clone(fx.entries.s0);
  forged.inclusionProof.checkpoint.envelope = `${text}\n— ${t.log.origin} ${Buffer.concat([noteKeyId(t.log.origin, 1, pub).subarray(0, 4), sign(null, Buffer.from(text), other.privateKey)]).toString("base64")}\n`;
  assert.ok(codes(await check({ statement: s0, entry: forged })).includes("REKOR_CHECKPOINT_INVALID"));
  const reRooted = clone(fx.entries.s0); reRooted.inclusionProof.checkpoint.envelope = reRooted.inclusionProof.checkpoint.envelope.replace(/\n(\d+)\n/, (_, n) => `\n${Number(n) + 1}\n`);
  assert.ok(codes(await check({ statement: s0, entry: reRooted })).includes("REKOR_CHECKPOINT_INVALID"), "the log signature covers the size");
});

test("V1 and V3: a statement not bound to the trust root, and an entry by another publisher key", async () => {
  const unbound = { ...s0, chain: { ...s0.chain, destination: `0x${"22".repeat(32)}` } };
  assert.ok(codes(await check({ statement: unbound, entry: fx.entries.s0 })).includes("REKOR_STATEMENT_UNBOUND"));
  const m = clone(fx.trustRoot.manifest);
  m.publisher.publicKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const r = await verifyRekorAnchor({ trustRoot: loadTrustRoot(trustRootOf(m)), statement: s0, entry: fx.entries.s0 });
  assert.ok(codes(r).includes("REKOR_PUBLISHER_MISMATCH"));
  assert.deepEqual(codes(await check({ statement: s1, entry: fx.entries.s1, predecessor: s1x })), ["REKOR_PREDECESSOR_MISMATCH"]);
});

test("V6: the entry's checkpoint extends to the latest one by a consistency proof built from the recorded tiles", async () => {
  const r = await check({ statement: s0, entry: fx.entries.s0, later: { envelope: fx.latestCheckpoint, source } });
  assert.deepEqual(r.failures, []);
  assert.equal(r.consistency.size, Number(fx.latestCheckpoint.split("\n")[1]));
  const bad = async (path) => { const b = Buffer.from(fx.tiles[path], "base64"); b[40] ^= 1; return path === "tile/0/000.p/14" ? b : source(path); };
  const tampered = await check({ statement: s0, entry: fx.entries.s0, later: { envelope: fx.latestCheckpoint, source: bad } });
  assert.deepEqual(codes(tampered), ["REKOR_CONSISTENCY_INVALID"], "an untrusted tile cannot fake consistency");
});

test("V7: a pinned witness cosignature makes the report WITNESSED; an unpinned one is ignored; a bad pinned one fails", async () => {
  const w = testWitness();
  const later = { envelope: cosign(fx.latestCheckpoint, w.name, w.privateKey, 1793671000), source };
  const r = await check({ statement: s0, entry: fx.entries.s0, later });
  assert.deepEqual(r.failures, []);
  assert.equal(r.mode, "WITNESSED");
  assert.deepEqual(r.witnesses.cosigned, [{ name: w.name, time: 1793671000 }]);
  assert.match(headlineOf(r), /witnessed$/);
  const stranger = generateKeyPairSync("ed25519").privateKey;
  assert.equal((await check({ statement: s0, entry: fx.entries.s0, later: { envelope: cosign(fx.latestCheckpoint, "other.witness", stranger, 1), source } })).mode, "LOG_SIGNED");
  const lying = cosign(fx.latestCheckpoint, w.name, w.privateKey, 5).replace(/(witness\.irontrellis\.test \S{20})(\S)/, (_, a, c) => a + (c === "A" ? "B" : "A"));
  assert.ok(codes(await check({ statement: s0, entry: fx.entries.s0, later: { envelope: lying, source } })).includes("REKOR_CONSISTENCY_INVALID"));
});

test("monitor: the scan finds the publisher's three entries and flags the one the evidence chain does not account for", async () => {
  const m = await monitorPublisher({ trustRoot: t, checkpointEnvelope: fx.latestCheckpoint, source, known: [statementDigest(s0), statementDigest(s1)] });
  assert.deepEqual(m.publisherEntries.map((e) => e.index), [fx.entries.s0, fx.entries.s1, fx.entries.s1x].map((e) => Number(e.logIndex)));
  assert.deepEqual(m.unknown, [{ index: Number(fx.entries.s1x.logIndex), digest: statementDigest(s1x) }]);
  const tampered = async (path) => { const b = Buffer.from(await source(path)); if (path.startsWith("tile/0/")) b[0] ^= 1; return b; };
  await assert.rejects(monitorPublisher({ trustRoot: t, checkpointEnvelope: fx.latestCheckpoint, source: tampered }), /does not hash to its tile leaf/);
});

test("write guard: public Sigstore logs are refused outright, other remote hosts unless allowed; nothing is sent", async () => {
  for (const url of ["https://rekor.sigstore.dev", "https://log2025-1.rekor.sigstore.dev/", "https://rekor.sigstage.dev"]) {
    assert.throws(() => guardWriteUrl(url, { allowRemote: true }), { code: "REKOR_PUBLIC_LOG_REFUSED" });
  }
  assert.throws(() => guardWriteUrl("https://rekor.internal.example"), { code: "REKOR_REMOTE_REFUSED" });
  assert.equal(guardWriteUrl("https://rekor.internal.example/", { allowRemote: true }), "https://rekor.internal.example");
  assert.equal(guardWriteUrl("http://[::1]:3003"), "http://[::1]:3003");
  await assert.rejects(submitStatement({ trustRoot: t, statement: s0, publisherKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey, writeUrl: "https://rekor.sigstore.dev", fetch: noFetch }), { code: "REKOR_PUBLIC_LOG_REFUSED" });
});

test("submit: refuses before sending an unbound statement or a key other than the pinned publisher's", async () => {
  await assert.rejects(submitStatement({ trustRoot: t, statement: { ...s0, sequence: 3 }, publisherKey: null, writeUrl: "http://127.0.0.1:1", fetch: noFetch }), { code: "REKOR_STATEMENT_UNBOUND" });
  await assert.rejects(submitStatement({ trustRoot: t, statement: s0, publisherKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey, writeUrl: "http://127.0.0.1:1", fetch: noFetch }), { code: "REKOR_PUBLISHER_KEY_MISMATCH" });
});

test("submit: a log answer that does not verify for this statement is refused; a 4xx is REKOR_REJECTED", async () => {
  // A fresh publisher and trust root over the same log, so the client can sign; the stub answers with a recorded entry.
  const p = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const m = { ...clone(fx.trustRoot.manifest), publisher: { scheme: "ecdsa-p256-sha256", publicKey: p.publicKey.export({ type: "spki", format: "der" }).toString("base64") } };
  const t2 = loadTrustRoot(trustRootOf(m));
  const statement = { ...s0, profile: { ...s0.profile, manifestHash: t2.manifestHash } };
  const answering = (status, body) => async (url, init) => { assert.equal(url, "http://127.0.0.1:3003/api/v2/log/entries"); assert.ok(JSON.parse(init.body).hashedRekordRequestV002); return { ok: status < 300, status, text: async () => body }; };
  await assert.rejects(submitStatement({ trustRoot: t2, statement, publisherKey: p.privateKey, writeUrl: "http://127.0.0.1:3003", fetch: answering(201, JSON.stringify(fx.entries.s0)) }), { code: "REKOR_RECEIPT_INVALID" });
  await assert.rejects(submitStatement({ trustRoot: t2, statement, publisherKey: p.privateKey, writeUrl: "http://127.0.0.1:3003", fetch: answering(400, '{"code":3}') }), { code: "REKOR_REJECTED" });
});
