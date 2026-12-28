// Rekor part (c): the public Sigstore Rekor v2 logs come from pinned TUF documents (conformance/sigstore-trust/), never
// from constants. The data module is the documents' data; each document is the one its targets metadata lists; the
// write log is the signing config's URL valid at the time asked, with the trusted root's key for it; and the
// checkpoints Astra captured read-only on 4 Nov 2026 verify under the resolved keys.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const trust = await import("../src/sigstore-trust.ts");
const rekor = await import("../src/rekor.ts");
const { generate, OUT } = await import("../../../scripts/generate-sigstore-trust.mjs");
const FIXTURES = fileURLToPath(new URL("../../../conformance/sigstore-trust/", import.meta.url));
const read = (path) => readFileSync(`${FIXTURES}${path}`);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const AT = Date.parse("2026-11-04T03:00:00Z");

test("the data module is generated from the pinned documents, and each document is the one its TUF targets metadata lists", () => {
  assert.equal(readFileSync(OUT, "utf8"), generate(), "node scripts/generate-sigstore-trust.mjs");
  for (const env of trust.SIGSTORE_ENVIRONMENTS) {
    const targets = JSON.parse(read(`${env}/targets.json`)).signed;
    for (const name of ["trusted_root.json", "signing_config_rekor_v2.v0.2.json"]) {
      assert.equal(targets.targets[name].hashes.sha256, sha256(read(`${env}/${name}`)), `${env} ${name}`);
    }
    const source = trust.sigstoreTrustSource(env);
    assert.equal(source.targetsSha256, sha256(read(`${env}/targets.json`)));
    assert.equal(source.targetsVersion, targets.version);
  }
  // Astra's verified copies (H1-CORRECTED-FACTS-02 and -03): production targets v14, staging targets v28.
  assert.deepEqual([trust.sigstoreTrustSource("production").targetsVersion, trust.sigstoreTrustSource("staging").targetsVersion], [14, 28]);
  assert.equal(trust.sigstoreTrustSource("staging").targetsSha256, "f7b603d51b3aef6f33d515a3ce1e1c05b3fb696e1aac3eb9978751af9ed1513f");
});

test("production: the write log is log2025-1, its key is the TUF verifier key Astra checked, and the live checkpoint verifies under it", () => {
  const w = trust.sigstoreRekorWriteLog("production", AT);
  assert.equal(w.url, "https://log2025-1.rekor.sigstore.dev");
  assert.equal(w.log.origin, "log2025-1.rekor.sigstore.dev");
  const facts = rekor.rekorLogKey(undefined, "log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO");
  assert.equal(w.log.checkpointKeyId, facts.checkpointKeyId);
  assert.ok(w.log.publicKey.equals(facts.publicKey));
  const checkpoint = read("production/checkpoint.txt").toString("utf8");
  assert.equal(sha256(Buffer.from(checkpoint)), "f4df3d384c28b47da79c14f093cde939c61b95165aaa35b78516f44f5f1b4e5c", "the checkpoint Astra captured (H1-CORRECTED-FACTS-02)");
  const v = rekor.verifyCheckpointNote(checkpoint, w.log);
  assert.deepEqual([v.origin, v.size], ["log2025-1.rekor.sigstore.dev", 182931043]);
  // The Rekor v1 log (ECDSA) is not a Rekor v2 log.
  assert.deepEqual(trust.sigstoreRekorLogs("production").map((l) => l.url), ["https://log2025-1.rekor.sigstore.dev"]);
});

test("staging: the write log follows the signing config's validity windows; every Rekor v2 shard of the trusted root verifies its own checkpoint", () => {
  assert.equal(trust.sigstoreRekorWriteLog("staging", AT).url, "https://log2025-alpha3.rekor.sigstage.dev");
  assert.equal(trust.sigstoreRekorWriteLog("staging", Date.parse("2025-09-01T00:00:00Z")).url, "https://log2025-alpha2.rekor.sigstage.dev", "the shard valid then");
  assert.equal(trust.sigstoreRekorWriteLog("staging", Date.parse("2025-06-01T00:00:00Z")).url, "https://log2025-alpha1.rekor.sigstage.dev");
  assert.throws(() => trust.sigstoreRekorWriteLog("staging", Date.parse("2025-01-01T00:00:00Z")), /names no Rekor v2 log valid at/);
  const logs = trust.sigstoreRekorLogs("staging");
  assert.deepEqual(logs.map((l) => l.log.origin).sort(),
    ["log2025-alpha1.rekor.sigstage.dev", "log2025-alpha2.rekor.sigstage.dev", "log2025-alpha3.rekor.sigstage.dev", "log2026-1.us-east4.rekor.sigstage.dev"]);
  // The regional checkpoint Astra captured (H1-CORRECTED-FACTS-03): its key ID 3a727147 is the trusted root's log2026-1 key.
  const checkpoint = read("staging/checkpoint-log2026-1-us-east4.txt").toString("utf8");
  assert.equal(sha256(Buffer.from(checkpoint)), "ef0cc19707917b723df9a0865f98d73f84a8cc0f9378246ea1afc0c85dbe98d0");
  const regional = logs.find((l) => l.log.origin === "log2026-1.us-east4.rekor.sigstage.dev");
  assert.equal(regional.log.checkpointKeyId.slice(2, 10), "3a727147");
  assert.equal(rekor.verifyCheckpointNote(checkpoint, regional.log).size, 2181555);
  // No other staging shard's key verifies it.
  for (const other of logs.filter((l) => l !== regional)) assert.throws(() => rekor.verifyCheckpointNote(checkpoint, other.log), /is not the pinned log/);
});

test("timestamp authorities (part f): the TSA URL comes from the signing config and its chains from the trusted root; each chain passes the chain checks", async () => {
  const rfc = await import("../src/rfc3161.ts");
  const prod = trust.sigstoreTimestampAuthority("production", AT);
  assert.equal(prod.url, "https://timestamp.sigstore.dev/api/v1/timestamp");
  assert.equal(prod.authorities.length, 1);
  const stage = trust.sigstoreTimestampAuthority("staging", AT);
  assert.equal(stage.url, "https://timestamp.sigstage.dev/api/v1/timestamp");
  assert.equal(stage.authorities.length, 2, "two staging chains are valid in November 2026");
  assert.equal(trust.sigstoreTimestampAuthority("staging", Date.parse("2025-06-01T00:00:00Z")).authorities.length, 1, "only the 2025 chain then");
  for (const a of [...prod.authorities, ...stage.authorities]) rfc.checkPinnedChain(a);
  assert.throws(() => trust.sigstoreTimestampAuthority("production", Date.parse("2025-01-01T00:00:00Z")), /names no timestamp authority valid at/);
});
