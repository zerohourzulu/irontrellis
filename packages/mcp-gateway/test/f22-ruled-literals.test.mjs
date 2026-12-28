// MR-186 (f22, the Coordinator's ruling 2026-11-29T16:35:36Z): keys (nextStep, outcome) may be added next to the ruled answer
// literals only if the ruled text stays byte-identical. The ruled forms, as the gateway answered before f22 step 3 (e154c480):
//   A-38.4 (ruling 20261122T080626Z): {REFUSED, RUNTIME_NOT_CURRENT} "unchanged, with no refusal field";
//   CHECKPOINT-OUTCOME-01: COMMITTED_WITH_FINDING, never a refusal, committed and mayHaveCommitted true.
// The answer without the two added keys must serialize to the same bytes, and the added keys must be exactly those two.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { IronTrellisError } from "@ramex-labs/irontrellis";
import { publicError } from "../dist/gateway.js";

const ADDED = ["nextStep", "outcome"];
const ruled = (value) => JSON.stringify(Object.fromEntries(Object.entries(value).filter(([k]) => !ADDED.includes(k))));

test("A-38.4: the RUNTIME_NOT_CURRENT answer is byte-identical to the ruled form, plus nextStep and outcome only", () => {
  for (const error of [new IronTrellisError("RUNTIME_NOT_CURRENT", false, "the session is fenced", { reason: "SESSION_FENCED" }), new IronTrellisError("RUNTIME_NOT_CURRENT", false, "x")]) {
    // FABLE-REVIEW-01 H2 (re-pin): publicError takes the call site's dispatch state and no longer assumes "not dispatched".
    // A-38.4's refusal is raised by assertCurrent before the request is written, so its call sites pass NOT_DISPATCHED
    // (per-call.test.mjs, tenure-parity.test.mjs and gateway.test.mjs pin the same answer end to end through run()).
    const answer = publicError(error, "NOT_DISPATCHED");
    assert.equal(ruled(answer), '{"status":"REFUSED","reason":"RUNTIME_NOT_CURRENT","mayHaveCommitted":false,"detail":"the runtime admission is not current"}');
    assert.deepEqual(Object.keys(answer).filter((k) => ADDED.includes(k)), ADDED);
    assert.equal(Object.hasOwn(answer, "refusal"), false, "no refusal field (A-38.4)");
    assert.equal(answer.outcome, "Nothing was dispatched.");
  }
});

test("COMMITTED_WITH_FINDING: the answer is byte-identical to the ruled form, plus nextStep and outcome only", () => {
  const answer = publicError(new IronTrellisError("COMMITTED_WITH_FINDING", true, "x", { finding: { code: "ROLLBACK_DETECTED" } }));
  assert.equal(ruled(answer), '{"status":"COMMITTED_WITH_FINDING","reason":"ROLLBACK_DETECTED","committed":true,"mayHaveCommitted":true}');
  assert.deepEqual(Object.keys(answer).filter((k) => ADDED.includes(k)), ADDED);
  assert.equal(answer.outcome, "The change was recorded.");
});
