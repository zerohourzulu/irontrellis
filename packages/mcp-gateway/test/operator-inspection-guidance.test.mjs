import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { GATEWAY_REFUSAL_ROWS, OPS_EFFECT_WORDS, UNUSABLE_SNAPSHOT } from "../dist/refusal-rows.js";
import { ATTEMPT_PRESENT_NOTICE, PER_CALL_UNKNOWN_NOTICE } from "../dist/gateway.js";
import { completeRefusal } from "../dist/refusal-complete.js";

test("case statistics are not a substitute for checking an individual job or file", () => {
  for (const code of ["ADMISSION_MISMATCH", "DISPATCH_STARTED", "DISPATCH_NOT_STARTED", "PACK_EXISTS"]) {
    const step = GATEWAY_REFUSAL_ROWS[code].nextStep;
    assert.doesNotMatch(step, /mcp-ops inspect/);
    assert.equal(completeRefusal({ code }, { operation: "verify" }).nextStep, UNUSABLE_SNAPSHOT);
  }
  assert.match(GATEWAY_REFUSAL_ROWS.DISPATCH_STARTED.nextStep, /irontrellis_status/);
  assert.match(GATEWAY_REFUSAL_ROWS.DISPATCH_STARTED.nextStep, /provider/);
  assert.match(GATEWAY_REFUSAL_ROWS.PACK_EXISTS.nextStep, /Do not remove/);
  assert.match(GATEWAY_REFUSAL_ROWS.WRITTEN_PENDING.nextStep, /pin/);
  assert.equal(OPS_EFFECT_WORDS.pack.where, "the packed files and indexes in the record directory with irontrellis-mcp-ops inspect --config <gateway.json>");
  for (const operation of ["revoke", "recover-storage", "reconcile-fenced"]) {
    assert.doesNotMatch(OPS_EFFECT_WORDS[operation].where, /mcp-ops inspect/);
  }
});

test("attempt guidance distinguishes job lookup from a new per-call operation", () => {
  for (const text of [ATTEMPT_PRESENT_NOTICE, PER_CALL_UNKNOWN_NOTICE]) {
    assert.doesNotMatch(text, /mcp-ops inspect|Repeat the same/);
    assert.match(text, /provider/);
  }
  assert.match(ATTEMPT_PRESENT_NOTICE, /irontrellis_status/);
  assert.match(ATTEMPT_PRESENT_NOTICE, /inspection permission/);
  assert.doesNotMatch(PER_CALL_UNKNOWN_NOTICE, /irontrellis_status/);
  assert.match(PER_CALL_UNKNOWN_NOTICE, /new operation/);
});
