// Records test/fixtures/rekor-v2-local.json from LOCAL rekor-tiles servers (docs/reference/anchoring-rekor.md, "Testing against a
// local rekor-tiles"). Never a public log: rekorAnchor's guard refuses anything but loopback here (no allowRemote).
//   REKOR_LOCAL_URL / REKOR_LOCAL_LOG_PUB / REKOR_LOCAL_ORIGIN            an Ed25519-keyed log
//   REKOR_LOCAL_EC_URL / REKOR_LOCAL_EC_LOG_PUB / REKOR_LOCAL_EC_ORIGIN   an ECDSA P-256-keyed log
//   node --experimental-strip-types test/fixtures/record-rekor-v2.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";

const { rekorAnchor } = await import("../../src/anchor.ts");
const { rekorLogKey } = await import("../../src/rekor.ts");
const { attestHead, signerFromKeyPair } = await import("../../src/signer.ts");
const { generateKeyPair } = await import("../../src/crypto/suites.ts");
const { hashCanonical } = await import("../../src/hash.ts");

const env = process.env;
const logs = [
  { label: "ed25519", url: env.REKOR_LOCAL_URL, pub: env.REKOR_LOCAL_LOG_PUB, origin: env.REKOR_LOCAL_ORIGIN },
  { label: "ecdsa", url: env.REKOR_LOCAL_EC_URL, pub: env.REKOR_LOCAL_EC_LOG_PUB, origin: env.REKOR_LOCAL_EC_ORIGIN },
];
for (const l of logs) if (!l.url || !l.pub || !l.origin) throw new Error(`set the REKOR_LOCAL_* variables for the ${l.label} log`);

const owner = generateKeyPair("ed25519", "owner:rekor-fixture");
const signer = signerFromKeyPair(owner);
const ownerKeys = [{ keyId: owner.keyId, scheme: "ed25519", credential: owner.credential }];
const domain1 = { protocol: "irontrellis", version: "1", deploymentId: "deployment:rekor-fixture" };
const domain2 = { protocol: "irontrellis", version: "2", deploymentId: "deployment:rekor-fixture" };
const head = { hash: hashCanonical({ fixture: "rekor-v2-local" }, "sha256"), position: 7, canonicalTime: 1_793_740_000_000 };
const commitment = { stateRoot: hashCanonical({ fixture: "stateRoot" }, "sha256"), projectionHead: null };
const publisherKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;

const cases = [];
for (const [l, domain, attestation] of [
  [logs[0], domain1, await attestHead(signer, domain1, head, "sha256")],
  [logs[1], domain2, await attestHead(signer, domain2, head, "sha256", commitment)],
]) {
  const pem = readFileSync(l.pub, "utf8");
  const log = rekorLogKey(l.origin, pem);
  const receipt = await rekorAnchor({ baseUrl: l.url, log, publisherKey }).submit(attestation, { domain, algorithm: "sha256", ownerKeys });
  cases.push({ label: l.label, log: { origin: l.origin, publicKeyPem: pem, checkpointKeyId: log.checkpointKeyId }, domain, anchoredHead: head, receipt });
}
const out = new URL("./rekor-v2-local.json", import.meta.url);
writeFileSync(out, `${JSON.stringify({
  note: "Recorded from two LOCAL rekor-tiles POSIX servers (127.0.0.1) by test/fixtures/record-rekor-v2.mjs; never a public log. The owner and publisher private keys were not kept.",
  recordedAt: new Date().toISOString(), algorithm: "sha256", ownerKeys, cases,
}, null, 1)}\n`);
console.log(`wrote ${out.pathname}`);
