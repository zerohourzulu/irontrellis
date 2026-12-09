// Shared scenario: the history bindings of conformance/anchor-statement/vector.json (rotation-v2 at position 6, real
// replay values), re-profiled for a Rekor v2 test log. Keys are generated per run; no private key is ever written.
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { loadTrustRoot, rekorManifest, rekorStatement, statementDigest, trustRootOf } from "../src/profile.mjs";

const vector = JSON.parse(readFileSync(new URL("../../../conformance/anchor-statement/vector.json", import.meta.url), "utf8"));
const v = vector.statement;

export const rawEd25519FromPem = (pem) => createPublicKey(pem).export({ type: "spki", format: "der" }).subarray(12);

/** TEST-ONLY witness: its seed is published here (sha256 of a fixed label), like conformance/v2/TEST-KEYS.md. */
export function testWitness() {
  const seed = createHash("sha256").update("irontrellis-rekor-test-witness/1").digest();
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ type: "spki", format: "der" }).subarray(12);
  return { name: "witness.irontrellis.test", privateKey, pinned: { name: "witness.irontrellis.test", publicKey: publicKey.toString("base64") } };
}

export function makeScenario({ origin, logPublicKey, witnesses = [testWitness().pinned], witnessThreshold = 1 }) {
  const publisher = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const manifest = rekorManifest({ domain: v.domain, historyId: v.historyId, genesisEventHash: v.genesisEventHash,
    log: { origin, publicKey: Buffer.from(logPublicKey).toString("base64") },
    publisherSpki: publisher.publicKey.export({ type: "spki", format: "der" }), witnesses, witnessThreshold });
  const trustRoot = trustRootOf(manifest);
  const t = loadTrustRoot(trustRoot);
  const history = { head: v.head, stateRoot: v.stateRoot, projectionHead: v.projectionHead, attestationDigest: v.attestationDigest };
  const s0 = rekorStatement(t, { ...history, sequence: 0 });
  const s1 = rekorStatement(t, { ...history, sequence: 1, predecessor: statementDigest(s0), previousHead: { hash: s0.head.hash, position: s0.head.position } });
  // Same sequence and predecessor as s1, different bytes: what §11.4's contract would revert and a log accepts.
  const s1x = { ...s1, availability: "BODIES" };
  return { publisher, trustRoot, t, s0, s1, s1x };
}
