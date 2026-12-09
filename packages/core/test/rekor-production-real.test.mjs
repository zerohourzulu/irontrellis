// Real bytes from Sigstore production (h-prod-03, 4 Nov 2026, the one approved production write): the test history that
// made entries 183725441 and 183725594 on log2025-1.rekor.sigstore.dev (fixtures/rekor-production-20261104/SOURCES.md),
// checked offline with what `irontrellis verify` uses: the pinned production log and timestamp authorities, and the four
// witnesses this release names (reported, threshold 0). Both receipts verify; all four timestamps verify; anchor 2's
// consistency with anchor 1 verifies from the proof its receipt carries; the witnesses' cosignatures check. A changed
// inclusion hash, a changed token and the staging trust are each refused. No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const anchor = await import("../src/anchor.ts");
const { verifyRekorReceipt } = await import("../src/rekor.ts");
const trust = await import("../src/sigstore-trust.ts");
const { sigstoreStagingWitnessKeys } = await import("../src/rekor-witness.ts");
const { openHistoryStore } = await import("../src/store.ts");
const FIX = fileURLToPath(new URL("./fixtures/rekor-production-20261104/", import.meta.url));
const ORIGIN = "log2025-1.rekor.sigstore.dev";

const productionState = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-production-real-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const path = join(dir, "h.jsonl");
  copyFileSync(join(FIX, "history.jsonl"), path);
  const store = openHistoryStore(path, { inspect: true, allowUnpinned: true, witness: false });
  t.after(() => { try { store.close(); } catch { /* cleanup */ } });
  return store.state();
};
const productionLogs = trust.sigstoreRekorLogs("production").map((l) => l.log);
const productionTsas = trust.sigstoreTimestampAuthorities("production");
const checksOf = (state, logs = productionLogs) => anchor.verifyRekorAnchors(state, {
  logs, witnesses: sigstoreStagingWitnessKeys(), witnessThreshold: 0, timestampAuthorities: productionTsas, requireTimestamp: true,
});
/** The input anchor verify judges for anchor `n` of the history, with `change` applied to a copy of its receipt. */
const inputOf = (state, check, change = () => {}) => {
  const event = state.events[check.eventPosition];
  const receipt = structuredClone(event.data.receipt);
  change(receipt);
  const context = anchor.anchorContextOf(state);
  return { receipt, anchoredHead: event.data.anchoredHead, domain: context.domain, algorithm: context.algorithm, ownerKeys: anchor.contextKeysAt(context, event.data.anchoredHead.position), logs: productionLogs };
};
const flipBase64 = (text) => (text[0] === "A" ? "B" : "A") + text.slice(1);

test("the production receipts (entries 183725441, 183725594) verify offline under the pinned production log; all four timestamps verify under the pinned production TSA; anchor 2 is consistent with anchor 1; the four named witnesses' cosignatures check (threshold 0)", (t) => {
  const state = productionState(t);
  const checks = checksOf(state);
  assert.deepEqual(checks.map((c) => [c.report.ok, Number(c.report.logIndex), c.report.log?.origin, c.prefix]),
    [[true, 183725441, ORIGIN, "PREFIX_OK"], [true, 183725594, ORIGIN, "PREFIX_OK"]]);
  for (const c of checks) {
    for (const which of ["attestation", "checkpoint"]) {
      assert.equal(c.timestamps[which].status, "VERIFIED", `${c.report.logIndex} ${which}: ${c.timestamps[which].reason ?? ""}`);
      assert.match(c.timestamps[which].url, /^https:\/\/timestamp\.sigstore\.dev\//);
      assert.match(c.timestamps[which].genTime, /^2026-11-04T14:59:1\dZ$/);
    }
    assert.equal(c.witness.status, "CHECKED", c.witness.reason);
    assert.equal(c.witness.configured, 4);
    assert.equal(c.witness.threshold, 0);
    assert.equal(c.witness.cosignedBy.length, 4, JSON.stringify(c.witness.cosignedBy));
  }
  assert.equal(checks[1].consistency.status, "VERIFIED", checks[1].consistency.reason);
  assert.equal(Number(checks[1].consistency.fromLogIndex), 183725441);
});

test("the production receipts are refused under the staging trust (another log key), and a changed inclusion hash is refused", (t) => {
  const state = productionState(t);
  const staging = checksOf(state, trust.sigstoreRekorLogs("staging").map((l) => l.log));
  assert.deepEqual(staging.map((c) => c.report.ok), [false, false], "the staging log keys do not verify production receipts");
  const [first] = checksOf(state);
  assert.equal(verifyRekorReceipt(inputOf(state, first)).ok, true, "the unchanged receipt (control)");
  const changed = verifyRekorReceipt(inputOf(state, first, (r) => { r.entry.inclusionProof.hashes[0] = flipBase64(r.entry.inclusionProof.hashes[0]); }));
  assert.equal(changed.ok, false, "one changed inclusion hash");
});

test("a changed timestamp token is refused (FAILED), and the other timestamp of the same receipt still verifies", (t) => {
  const state = productionState(t);
  const [first] = checksOf(state);
  const control = anchor.timestampingOf(inputOf(state, first), productionTsas, true);
  assert.deepEqual([control.attestation.status, control.checkpoint.status], ["VERIFIED", "VERIFIED"]);
  const bad = anchor.timestampingOf(inputOf(state, first, (r) => {
    const token = Buffer.from(r.attestationTimestamp.token, "base64");
    token[token.length - 10] ^= 0x01;
    r.attestationTimestamp.token = token.toString("base64");
  }), productionTsas, true);
  assert.equal(bad.attestation.status, "FAILED", JSON.stringify(bad.attestation));
  assert.equal(bad.checkpoint.status, "VERIFIED");
});
