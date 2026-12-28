// Addendum 08, offline only. No transport, host I/O or persistent recording.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { GuardClient } from "../dist/guard-client.js";
import { GuardReceipt } from "../dist/guard-receipt.js";
import { clientCases, id, warningCase } from "./support/step1b-client-cases.mjs";
import { verdictSha256 } from "./support/step1b-reply.mjs";

const refusal = reason => ({ kind: "refuse", code: "HOOK_NO_ANSWER", cause: "guard", effect: "possible", reason });
const ordinary = { kind: "run-full-hook" };
const make = () => new GuardClient(id, "claude-code", "PreToolUse");

test("H8: only known local tool routes and valid exchange IDs", () => {
  for (const args of [[id, "claude-code", "Stop"], [id, "codex", "preToolUse"], [id, "cursor", "PreToolUse"],
    [id, "other", "PreToolUse"], ["", "codex", "PreToolUse"]])
    assert.throws(() => new GuardClient(...args), TypeError);
});

test("H8: every refusal explains itself, only bound denials reach one recording receipt", () => {
  const counts = {}, kinds = {};
  const run = (host, tool, line, end) => {
    const c = new GuardClient(id, host, tool);
    assert.equal(c.beginRequest(101), true);
    assert.equal(c.receive(line.subarray(0, 3), 200), "more");
    const state = c.receive(line.subarray(3), 900);
    const times = [1100, end];
    return { c, state, times, action: c.finish(() => times.shift()) };
  };
  for (const { name, host, tool, verdictKind, line, outcome, reply, end, state: expectedState, near } of clientCases) {
    const { c, state, times, action } = run(host, tool, line, end);
    assert.equal(state, expectedState, name + ": the answer to the last bytes");
    // The kind each row means, read from the bytes it sends. A line of the other kind fails here by name.
    const carried = /^\{"v":2,"kind":"verdict","id":"[0-9a-f]{32}","verdictKind":"(replyTool|replyError)","reply":/.exec(line.toString("latin1"))?.[1];
    assert.equal(carried, verdictKind, name + ": the kind on the wire");
    if (outcome === "deliver-denial" || outcome === "MISSING_INTENT")
      assert.equal(verdictKind, "replyTool", name + ": only a tool decision reaches the intent check or delivery");
    if (outcome === "NO_VALID_RESPONSE") {
      // The specific refusal: the same line without its one defect is delivered on the same route and readings.
      assert.ok(Buffer.isBuffer(near) && !near.equals(line), name + ": the line without the defect");
      const whole = run(host, tool, near, end);
      assert.equal(whole.state, "ready", name + ": without the defect the line is complete");
      assert.equal(whole.action.kind, "deliver-denial", name + ": without the defect the denial is delivered");
    }
    if (outcome === "deliver-denial") {
      assert.equal(action.kind, outcome, name);
      assert.deepEqual(action.reply, reply, name);
      assert.equal(Object.isFrozen(action.reply), true, name);
      assert.equal(times.length, 0, name);
      // The receipt is bound to replyTool. A guard waiting on the digest of the other kind, or of the reply alone, stops.
      const word0 = new GuardClient(id, host, tool);
      assert.equal(word0.beginRequest(101), true, name);
      word0.receive(line, 900);
      const other = new GuardReceipt(id, verdictSha256("replyError", reply), true);
      assert.equal(other.receive(word0.finish(() => 1100).receipt.delivered("in-time", 2100)), "stop", name + ": written is not bound to replyError");
      const waiting = new GuardReceipt(id, verdictSha256("replyTool", reply), true);
      const { receipt } = action;
      assert.equal(receipt.recording, "unsent", name);
      const word = receipt.delivered("in-time", 2100);
      assert.equal(waiting.receive(word), "ready", name);
      assert.equal(receipt.delivered("in-time", 2101), undefined, name);
      assert.equal(waiting.claim(), true, name);
      assert.equal(receipt.receive(waiting.recorded(), 2110), "done", name);
      assert.equal(waiting.claim(), false, name);
    } else if (outcome === "run-full-hook") assert.deepEqual(action, ordinary, name);
    else assert.deepEqual(action, refusal(outcome), name);
    assert.equal(c.beginRequest(1200), false, name);
    assert.equal(c.receive(line, 1200), "stop", name);
    assert.equal(c.finish(() => 1200), undefined, name);
    assert.equal(c.abort(), undefined, name);
    counts[outcome] = (counts[outcome] ?? 0) + 1;
    const key = outcome + " " + verdictKind;
    kinds[key] = (kinds[key] ?? 0) + 1;
  }
  assert.deepEqual(counts, { "deliver-denial": 7, MISSING_INTENT: 7, NOT_A_DENIAL: 73,
    NO_VALID_RESPONSE: 9, EXPIRED: 1, "run-full-hook": 6 });
  // By kind: 56 host-form refusals of a tool decision, and 17 refusals of replyError (10 blocking forms as the guard
  // sends them, 7 byte-identical copies of the delivered denials).
  assert.deepEqual(kinds, { "deliver-denial replyTool": 7, "MISSING_INTENT replyTool": 7, "NOT_A_DENIAL replyTool": 56,
    "NOT_A_DENIAL replyError": 17, "NO_VALID_RESPONSE replyTool": 6, "NO_VALID_RESPONSE replyError": 1,
    "NO_VALID_RESPONSE undefined": 2, "EXPIRED replyTool": 1, "run-full-hook undefined": 6 });
});

// MR-582 addendum 3 (Coordinator): a client-route row, and the route is unavailable in rc.4 (KNOWN-ISSUES-r4 entry 145). It is
// a todo: the body runs, its assertions are unchanged (not deleted, not flipped), and it is never counted as a pass.
// This row keeps the addendum 08 expectation exactly as it was declared in the corpus: a Codex tool denial that carries a
// warning on stderr is delivered. At this head src/guard-client.ts:28 (addendum 12 H2) requires an empty stderr for a Codex
// tool denial and refuses it as NOT_A_DENIAL, while src/guard-delivery.ts (H10) still sends a tool denial with its warnings
// on stderr. The kind is replyTool and is not the cause.
const WARNING_ROW_TODO = "See KNOWN-ISSUES-r4 entry 145 (the experimental client cannot send requests in this release): a client-route row, and the route is unavailable in rc.4. Open inconsistency: src/guard-client.ts:28 requires an empty stderr for a Codex or Cursor tool denial, while src/guard-delivery.ts sends tool denials with their warnings on stderr. Which side is right is decided before the client is enabled; then this row passes or its expectation is ruled, and this mark goes. MR-582 addendum 3.";
test("H8 (open): a Codex tool denial with a warning on stderr is delivered (addendum 08 expectation, unchanged)", { todo: WARNING_ROW_TODO }, () => {
  const { host, tool, line, withoutRecording, reply, verdictKind } = warningCase;
  assert.equal(verdictKind, "replyTool");
  const outcome = (bytes) => {
    const c = new GuardClient(id, host, tool);
    assert.equal(c.beginRequest(101), true);
    assert.equal(c.receive(bytes, 900), "ready", "the line is a complete, valid replyTool verdict");
    const action = c.finish(() => 1100);
    return action.kind === "refuse" ? action.reason : action.kind === "deliver-denial" && JSON.stringify(action.reply) === JSON.stringify(reply) ? "deliver-denial" : "other";
  };
  // As declared under addendum 08: delivered with recording intent, MISSING_INTENT without it.
  assert.deepEqual([outcome(line), outcome(withoutRecording)], ["deliver-denial", "MISSING_INTENT"]);
});

test("H8: no delivery after expiry, unreadable time, or an abandoned send", () => {
  const { line, verdictKind } = clientCases.find(r => r.name === "S43");
  assert.equal(verdictKind, "replyTool");
  assert.deepEqual(make().abort(), ordinary);
  for (const first of [true, false]) {
    const c = make();
    assert.equal(c.beginRequest(2), true);
    assert.equal(c.receive(line, 99), "ready");
    let calls = 0;
    const result = c.finish(() => {
      if (++calls === (first ? 1 : 2)) throw new Error("no reading");
      return 110;
    });
    assert.deepEqual(result, refusal(first ? "NO_VALID_RESPONSE" : "EXPIRED"));
    assert.equal(c.abort(), undefined);
  }
  // MR-539 addendum 13 (N = 250 ms, inclusive): with less left there is no first send, and the call stays local.
  const short = make();
  assert.equal(short.remainingMs(1970), 30);
  assert.equal(short.beginRequest(1980), false);
  assert.deepEqual(short.abort(), ordinary);
  const c = make();
  assert.equal(c.remainingMs(1740), 260);
  assert.equal(c.beginRequest(1750), true);
  assert.equal(c.receive(line, 1999), "ready");
  assert.deepEqual(c.abort(), refusal("NO_VALID_RESPONSE"));
  assert.equal(c.finish(() => 1999), undefined);
});
