// Live Rekor v2 tests against a LOCAL rekor-tiles server (docs/reference/anchoring-rekor.md, "Testing against a local
// rekor-tiles"). Skipped unless REKOR_LOCAL_URL, REKOR_LOCAL_LOG_PUB (the log's public key PEM) and REKOR_LOCAL_ORIGIN
// (its --hostname) are set. The URL must be loopback: the tests check it, and rekorAnchor refuses anything else here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const env = process.env;
const skip = !(env.REKOR_LOCAL_URL && env.REKOR_LOCAL_LOG_PUB && env.REKOR_LOCAL_ORIGIN) && "REKOR_LOCAL_URL / REKOR_LOCAL_LOG_PUB / REKOR_LOCAL_ORIGIN not set; runs against a local rekor-tiles at the final head in skips-01 PLAN.md run D (receipt docker/rekor-core.tap)";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const rekor = await import("../src/rekor.ts");
const anchor = await import("../src/anchor.ts");
const signer = await import("../src/signer.ts");
const suites = await import("../src/crypto/suites.ts");
const events = await import("../src/events.ts");
const editions = await import("../src/adapter-editions.ts");
const { createHistoryStore: createStrict } = await import("../src/store.ts");

const url = skip ? "" : rekor.guardRekorUrl(env.REKOR_LOCAL_URL); // loopback, or this throws
const log = () => rekor.rekorLogKey(env.REKOR_LOCAL_ORIGIN, readFileSync(env.REKOR_LOCAL_LOG_PUB, "utf8"));
const owner = suites.generateKeyPair("ed25519", "owner:rekor-live");
const ownerKeys = [{ keyId: owner.keyId, scheme: "ed25519", credential: owner.credential }];
const local = signer.signerFromKeyPair(owner);
const DOMAIN = Object.freeze({ protocol: "irontrellis", version: "1", deploymentId: "deployment:rekor-live" });
const publisherKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
const store = async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-rekor-live-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const genesis = { id: "genesis", type: "DEPLOYMENT_INITIALIZED", timestamp: 0, data: {
    domain: DOMAIN, versions: { ...events.TRELLIS_VERSIONS, signatureScheme: "ed25519" }, ownerKeys, adapterPolicyHash: editions.ADAPTER_POLICY_HASHES.E6,
    canonicalLineageId: "lineage:rekor-live", policyVersion: "policy:rekor-live/1", rootRecognitionPolicy: "declared-principal-root/0.2",
    globalPolicySourceId: "policy-source:rekor-live", timeSource: "EVENT_TIMESTAMP", finality: "LOCAL_ONLY" } };
  const s = createStrict(join(dir, "h.jsonl"), [genesis], { signer: local, readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true });
  s.append(await signer.signControlEvent(local, { id: "principal", type: "PRINCIPAL_CREATED", timestamp: 1, data: { principalId: "owner" } }, DOMAIN, s.head(), "sha256"));
  return s;
};

test("live: anchorHead into the local Rekor v2 log; the recorded receipt verifies offline afterwards; verify() is unaffected", { skip }, async (t) => {
  assert.match(new URL(url).hostname, /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/);
  const s = await store(t);
  const pinned = log();
  const result = await anchor.anchorHead(s, local, anchor.rekorAnchor({ baseUrl: url, log: pinned, publisherKey }), { id: "anchor:rekor:live", anchoredAt: 5 });
  assert.equal(result.receipt.entry.kindVersion.kind, "hashedrekord");
  assert.equal(result.receipt.entry.integratedTime, "0", "Rekor v2 gives no integrated time");
  const [check] = anchor.verifyRekorAnchors(s.state(), { logs: [pinned] });
  assert.deepEqual(check.report.failures, []);
  assert.equal(check.prefix, "PREFIX_OK");
  assert.ok(check.report.checkpoint.size > check.report.logIndex);
  assert.equal(s.verify().ok, true);
  // Tampered after the fact: the inclusion proof, or the wrong pinned key.
  const tampered = JSON.parse(JSON.stringify(result.receipt));
  if (tampered.entry.inclusionProof.hashes.length > 0) {
    const h = Buffer.from(tampered.entry.inclusionProof.hashes[0], "base64"); h[31] ^= 0x80;
    tampered.entry.inclusionProof.hashes[0] = h.toString("base64");
    assert.equal(rekor.verifyRekorReceipt({ receipt: tampered, anchoredHead: result.attestation.head, domain: DOMAIN, algorithm: "sha256", ownerKeys, logs: [pinned] }).failures[0].split(":")[0], "REKOR_INCLUSION_INVALID");
  }
  const wrong = rekor.rekorLogKey(env.REKOR_LOCAL_ORIGIN, generateKeyPairSync("ed25519").publicKey);
  assert.equal(anchor.verifyRekorAnchors(s.state(), { logs: [wrong] })[0].report.ok, false);
});

test("live: with the wrong pinned log key the answer is not recorded (fail closed)", { skip }, async (t) => {
  const s = await store(t);
  const head = s.head();
  const wrong = rekor.rekorLogKey(env.REKOR_LOCAL_ORIGIN, generateKeyPairSync("ed25519").publicKey);
  await assert.rejects(anchor.anchorHead(s, local, anchor.rekorAnchor({ baseUrl: url, log: wrong, publisherKey }), { id: "anchor:rekor:wrong", anchoredAt: 6 }),
    (e) => e.code === "ANCHOR_RECEIPT_INVALID" && /REKOR_LOG_NOT_PINNED/.test(e.message));
  assert.deepEqual(s.head(), head, "no ANCHOR_RECORDED was written");
});

test("live: the log refuses the request rc.2.3 sent (owner pure-Ed25519 over the attestation hash), and a path without the v2 API is a clear error", { skip }, async (t) => {
  const s = await store(t);
  const attestation = await signer.attestHead(local, DOMAIN, s.head(), "sha256");
  const artifact = Buffer.from(signer.headAttestationHash(DOMAIN, attestation.head, "sha256").slice(2), "hex");
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(owner.credential.slice(2), "hex")]);
  const old = { hashedRekordRequestV002: { digest: createHash("sha256").update(artifact).digest("base64"),
    signature: { content: Buffer.from(attestation.signature.slice(2), "hex").toString("base64"), verifier: { publicKey: { rawBytes: spki.toString("base64") }, keyDetails: "PKIX_ED25519" } } } };
  const response = await fetch(`${url}/api/v2/log/entries`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(old) });
  assert.equal(response.status, 400, await response.text());
  // rekor-tiles does not serve the Rekor v1 write path, and a base URL without the v2 API gets the v1 explanation.
  assert.equal((await fetch(`${url}/api/v1/log/entries`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).status, 404);
  await assert.rejects(anchor.rekorAnchor({ baseUrl: `${url}/v1-only`, log: log(), publisherKey }).submit(attestation, { domain: DOMAIN, algorithm: "sha256", ownerKeys }),
    (e) => e.code === "ANCHOR_LOG_REJECTED" && /does not serve the Rekor v2 write API/.test(e.message));
});
