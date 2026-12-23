// MR-539 addendum 06. Same 21 calls and same 19 declines as addendum 02.
// With a signer name unresolved, eleven are precautions within PROTECTIVE.
// Preserve the addendum 02 expectation by call. No prior result changes.
import assert from "node:assert/strict";

const cold = "NO_VERIFIED_HANDLE", protective = "PROTECTIVE", malformed = "MALFORMED_INPUT";
export const addendum02Reasons = Object.freeze([
  cold, cold, cold, protective, protective, protective, protective, cold, cold,
  malformed, malformed, malformed, malformed, cold, null, cold, cold, cold, cold, cold, null,
]);
const reasons = addendum02Reasons.map(reason => reason === cold ? protective : reason);
const stopLine = "irontrellis-hook daemon: stopped (0 answered, 19 sent to the hook; 0 opens, 0 warm)";
const totals = "declines CLIENT_VERSION=0 MALFORMED_INPUT=4 PROTECTIVE=15 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0 | protective subset PRECAUTION=11";

export function checkColdSequence(replies, afterEach, receipts, stopped, client) {
  assert.equal(replies.length, reasons.length, client + ": host calls");
  assert.equal(afterEach.length, reasons.length, client + ": observations");
  assert.equal(receipts.length, 19, client + ": requests");
  let requests = 0;
  for (let i = 0; i < reasons.length; i++) {
    const which = client + ": call " + (i + 1);
    const agent = i === 13 ? "codex" : i === 14 ? "gemini" : "claude-code";
    const event = i === 20 ? "SessionEnd" : "PreToolUse";
    assert.deepEqual([replies[i].agent, replies[i].event], [agent, event], which);
    if (reasons[i] !== null) {
      assert.deepEqual(receipts[requests], { kind: "decline", reason: reasons[i] }, which + ": outcome");
      requests++;
    }
    assert.equal(afterEach[i], requests, which + ": cumulative requests");
  }
  assert.equal(requests, 19, client);
  assert.deepEqual(stopped.trimEnd().split("\n"), [stopLine, totals], client + ": shutdown totals");
}
