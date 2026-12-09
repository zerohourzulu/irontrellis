// Live, against a LOCAL rekor-tiles server only (README "Running a local Rekor v2"). Skipped unless REKOR_LOCAL_URL,
// REKOR_LOCAL_TILES (the server's --storage-dir), REKOR_LOCAL_LOG_PUB (log public key PEM) and REKOR_LOCAL_ORIGIN are set.
// The write guard refuses any non-loopback URL, so this file cannot reach a public log.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { guardWriteUrl, monitorPublisher, submitStatement, verifyRekorAnchor } from "../src/client.mjs";
import { cosign } from "../src/note.mjs";
import { statementDigest } from "../src/profile.mjs";
import { dirSource } from "../src/tiles.mjs";
import { makeScenario, rawEd25519FromPem, testWitness } from "./scenario.mjs";
import { headAttestationHash } from "../../../packages/core/src/signer.ts";
import { rekorAnchor } from "../../../packages/core/src/anchor.ts";
import { rekorLogKey } from "../../../packages/core/src/rekor.ts";

const env = process.env;
const skip = !(env.REKOR_LOCAL_URL && env.REKOR_LOCAL_TILES && env.REKOR_LOCAL_LOG_PUB && env.REKOR_LOCAL_ORIGIN) && "REKOR_LOCAL_* not set";
const url = skip ? "" : guardWriteUrl(env.REKOR_LOCAL_URL); // loopback or nothing
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("local Rekor v2: submit s0 and s1, verify inclusion, extend to a later checkpoint, witness it, monitor", { skip }, async () => {
  const sc = makeScenario({ origin: env.REKOR_LOCAL_ORIGIN, logPublicKey: rawEd25519FromPem(readFileSync(env.REKOR_LOCAL_LOG_PUB)) });
  const submit = (statement) => submitStatement({ trustRoot: sc.t, statement, publisherKey: sc.publisher.privateKey, writeUrl: url });
  const r0 = await submit(sc.s0), r1 = await submit(sc.s1);
  assert.ok(r0.report.ok && r1.report.ok);
  assert.ok(Number(r1.entry.logIndex) > Number(r0.entry.logIndex));
  assert.deepEqual((await verifyRekorAnchor({ trustRoot: sc.t, statement: sc.s1, entry: r1.entry, predecessor: sc.s0 })).failures, []);
  await sleep(1500);
  const source = dirSource(env.REKOR_LOCAL_TILES);
  const latest = (await source("checkpoint")).toString("utf8");
  const w = testWitness();
  const later = await verifyRekorAnchor({ trustRoot: sc.t, statement: sc.s0, entry: r0.entry, later: { envelope: cosign(latest, w.name, w.privateKey, Math.floor(Date.now() / 1000)), source } });
  assert.deepEqual(later.failures, []);
  assert.equal(later.mode, "WITNESSED");
  const m = await monitorPublisher({ trustRoot: sc.t, checkpointEnvelope: latest, source, known: [statementDigest(sc.s0), statementDigest(sc.s1)] });
  assert.deepEqual(m.publisherEntries.map((e) => e.index), [Number(r0.entry.logIndex), Number(r1.entry.logIndex)]);
  assert.deepEqual(m.unknown, []);
});

test("local Rekor v2 accepts a conflicting statement at the same sequence (the log enforces nothing §11.4 enforces)", { skip }, async () => {
  const sc = makeScenario({ origin: env.REKOR_LOCAL_ORIGIN, logPublicKey: rawEd25519FromPem(readFileSync(env.REKOR_LOCAL_LOG_PUB)) });
  const submit = (statement) => submitStatement({ trustRoot: sc.t, statement, publisherKey: sc.publisher.privateKey, writeUrl: url });
  const first = await submit(sc.s0); await submit(sc.s1);
  const x = await submit(sc.s1x);
  assert.ok(x.report.ok, "the conflicting statement is logged and its inclusion verifies");
  // The same statement bytes again: ECDSA signatures are randomized, so the logged body differs and is a new entry.
  const again = await submit(sc.s0);
  assert.ok(again.report.ok);
  assert.notEqual(again.entry.logIndex, first.entry.logIndex);
});

test("local Rekor v2 refuses the request rc.2.3's rekorAnchor sent (owner pure-Ed25519 hashedrekord) and accepts Core's v2 rekorAnchor", { skip }, async () => {
  const owner = generateKeyPairSync("ed25519");
  const spki = owner.publicKey.export({ type: "spki", format: "der" });
  const credential = `0x${spki.subarray(12).toString("hex")}`;
  const domain = { protocol: "irontrellis", version: "2", deploymentId: "rekor-local-probe" };
  const head = { hash: `0x${"ab".repeat(32)}`, position: 1, canonicalTime: 1 };
  const artifact = Buffer.from(headAttestationHash(domain, head, "sha256").slice(2), "hex");
  const signature = `0x${sign(null, artifact, owner.privateKey).toString("hex")}`;
  const attestation = { version: "irontrellis-head-attestation/1", domain, head, keyId: "owner:probe", scheme: "ed25519", signature };
  const context = { domain, algorithm: "sha256", ownerKeys: [{ keyId: "owner:probe", scheme: "ed25519", credential }] };
  // The rc.2.3 request, sent as it was built.
  const old = { hashedRekordRequestV002: { digest: createHash("sha256").update(artifact).digest("base64"),
    signature: { content: Buffer.from(signature.slice(2), "hex").toString("base64"), verifier: { publicKey: { rawBytes: spki.toString("base64") }, keyDetails: "PKIX_ED25519" } } } };
  const response = await fetch(`${url}/api/v2/log/entries`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(old) });
  assert.equal(response.status, 400);
  // Core's rekorAnchor now logs the attestation bytes under a dedicated P-256 publisher key and verifies the answer.
  const log = rekorLogKey(env.REKOR_LOCAL_ORIGIN, readFileSync(env.REKOR_LOCAL_LOG_PUB, "utf8"));
  const receipt = await rekorAnchor({ baseUrl: url, log, publisherKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey }).submit(attestation, context);
  assert.equal(receipt.version, "irontrellis-rekor-v2-receipt/1");
});
