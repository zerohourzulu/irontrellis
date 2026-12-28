// Pure bookkeeping checks for the changed expectation. No daemon or clients.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { addendum02Reasons, checkColdSequence } from "./support/step1b-counts.mjs";

function fixture() {
  const replies = [], afterEach = [], receipts = [];
  for (let n = 1; n <= 21; n++) {
    replies.push({ agent: n === 14 ? "codex" : n === 15 ? "gemini" : "claude-code", event: n === 21 ? "SessionEnd" : "PreToolUse" });
    if (n !== 15 && n !== 21) receipts.push({ kind: "decline", reason: n >= 10 && n <= 13 ? "MALFORMED_INPUT" : "PROTECTIVE" });
    afterEach.push(receipts.length);
  }
  return { replies, afterEach, receipts, stopped: "irontrellis-hook daemon: stopped (0 answered, 19 sent to the hook; 0 opens, 0 warm)\n" +
    "declines CLIENT_VERSION=0 MALFORMED_INPUT=4 PROTECTIVE=15 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0 | protective subset PRECAUTION=11\n" };
}
const check = x => checkColdSequence(x.replies, x.afterEach, x.receipts, x.stopped, "fixture");

test("H10: addendum 02 retains the original eleven cold positions and both direct calls", () => {
  const calls = reason => addendum02Reasons.flatMap((r, i) => r === reason ? [i + 1] : []);
  assert.equal(addendum02Reasons.length, 21);
  assert.deepEqual(calls("NO_VERIFIED_HANDLE"), [1, 2, 3, 8, 9, 14, 16, 17, 18, 19, 20]);
  assert.deepEqual(calls("PROTECTIVE"), [4, 5, 6, 7]);
  assert.deepEqual(calls("MALFORMED_INPUT"), [10, 11, 12, 13]);
  assert.deepEqual(calls(null), [15, 21]);
});

test("H10: every call, including each direct route, needs its own count", () => {
  check(fixture());
  for (let i = 0; i < 21; i++) {
    const wrong = fixture();
    wrong.afterEach[i]++;
    assert.throws(() => check(wrong), /cumulative requests/);
  }
});

test("H10: an equal total cannot conceal an exchanged reason or a resident answer", () => {
  const swapped = fixture();
  [swapped.receipts[0], swapped.receipts[9]] = [swapped.receipts[9], swapped.receipts[0]];
  assert.throws(() => check(swapped), /outcome/);
  for (let i = 0; i < 19; i++) {
    const wrong = fixture();
    wrong.receipts[i].kind = "verdict";
    assert.throws(() => check(wrong), /outcome/);
  }
});

test("H10: check every shutdown count, both direct routes, and evidence after the last call", () => {
  const good = fixture();
  for (const m of good.stopped.matchAll(/\d+/g)) {
    const stopped = good.stopped.slice(0, m.index) + "9" + good.stopped.slice(m.index + m[0].length);
    assert.throws(() => check({ ...good, stopped }), /shutdown totals/);
  }
  const noSubset = good.stopped.split(" | protective subset")[0];
  for (const stopped of [noSubset, noSubset + " | protective subset ROUTE_STOP=11",
    good.stopped.replace("PRECAUTION=11", "PRECAUTION=10"), good.stopped.replace("PROTECTIVE=15", "PROTECTIVE=26")]) {
    assert.throws(() => check({ ...good, stopped }), /shutdown totals/);
  }
  const late = fixture();
  late.receipts.push(late.receipts[0]);
  assert.throws(() => check(late), /requests/);
  const a = fixture(), b = fixture();
  a.replies[14].agent = "claude-code";
  b.replies[20].event = "PreToolUse";
  assert.throws(() => check(a), /call 15/);
  assert.throws(() => check(b), /call 21/);
});
