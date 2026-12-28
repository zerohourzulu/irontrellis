// MR-539 addendum 07. In-memory receipt transitions only.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { GuardReceipt, ClientReceipt } from "../dist/guard-receipt.js";
import { refusalShape } from "../dist/refusal-shape.js";

const id = "1".repeat(32), sha = "a".repeat(64);
const makeHost = () => new ClientReceipt(id, sha, true, 24_000);
const guard = () => new GuardReceipt(id, sha, true);
const possible = refusalShape.effectSentence("possible", { where: "the history with irontrellis status" });
const written = makeHost().delivered("in-time", 50);
const done = Buffer.from(JSON.stringify({ v: 2, kind: "done", id }) + "\n");
const malformed = "Not written. The receipt was malformed before the recording claim.";
const closed = "Not written. The receipt closed before the recording claim.";

test("S43: closing before the claim records the exact reason and cannot be reopened", () => {
  for (const size of [0, 1, written.length - 1, written.length]) {
    const g = guard();
    if (size) assert.equal(g.receive(written.subarray(0, size)), size === written.length ? "ready" : "more");
    g.close();
    assert.equal(g.notWrittenReason, closed);
    assert.equal(g.receive(written), "stop");
    assert.equal(g.claim(), false);
    assert.equal(g.recorded(), undefined);
    assert.equal(g.notWrittenReason, closed);
  }
});

test("S43: late release marks possible, refusal before release stays unsent", () => {
  const late = makeHost();
  assert.deepEqual(late.delivered("late-denial", 24_000), written);
  assert.equal(late.recording, "possible");
  assert.equal(late.operatorLine(), possible);
  assert.equal(late.receive(done, 24_001), "stop");
  assert.equal(late.recording, "possible");
  for (const [kind, at] of [["in-time", NaN], ["in-time", -1], ["in-time", 24_000],
    ["blocking", 100], ["late-denial", 2], ["late-denial", 29_750]]) {
    const c = makeHost();
    assert.equal(c.delivered(kind, at), undefined);
    assert.equal(c.recording, "unsent");
    assert.equal(c.operatorLine(), undefined);
    assert.equal(c.delivered("in-time", 5), undefined);
    assert.equal(c.recording, "unsent");
  }
});

test("S43: every partial completion stays possible until the final byte", () => {
  for (let i = 1; i < done.length; ++i) {
    const c = makeHost();
    assert.deepEqual(c.delivered("in-time", 50), written);
    assert.equal(c.receive(done.subarray(0, i), 51), "more");
    assert.equal(c.recording, "possible");
    assert.equal(c.operatorLine(), possible);
    assert.equal(c.receive(done.subarray(i), 52), "done");
    assert.equal(c.recording, "done");
    assert.equal(c.operatorLine(), undefined);
  }
});

test("S43: duplicate or extra data in the same input or before claim gives zero writes and a reason", () => {
  for (const extra of [written, Buffer.of(10)]) {
    const both = Buffer.concat([written, extra]);
    for (let cut = 0; cut < both.length; cut++) {
      const g = guard(), c = makeHost();
      assert.deepEqual(c.delivered("in-time", 50), written);
      if (cut) g.receive(both.subarray(0, cut));
      assert.equal(g.receive(both.subarray(cut)), "stop");
      assert.equal(g.claim(), false);
      assert.equal(g.recorded(), undefined);
      assert.equal(g.notWrittenReason, malformed);
      assert.equal(g.receive(written), "stop");
      assert.equal(g.claim(), false);
      assert.equal(g.notWrittenReason, malformed);
      c.close();
      assert.equal(c.receive(done, 70), "stop");
      assert.equal(c.recording, "possible");
      assert.equal(c.operatorLine(), possible);
    }
  }
});

test("S43: claim followed by duplicate data finishes exactly once, even if done is lost", () => {
  for (const extra of [written, Buffer.of(10)]) for (const lost of [false, true]) {
    const g = guard(), c = makeHost();
    assert.equal(c.recording, "unsent");
    assert.equal(c.operatorLine(), undefined);
    assert.equal(g.receive(c.delivered("in-time", 50)), "ready");
    assert.equal(g.claim(), true);
    assert.equal(g.receive(extra), "stop");
    assert.equal(g.notWrittenReason, undefined);
    assert.equal(g.claim(), false);
    const completion = g.recorded();
    assert.deepEqual(completion, done);
    assert.equal(g.receive(extra), "stop");
    assert.equal(g.claim(), false);
    assert.equal(g.recorded(), undefined);
    assert.equal(g.notWrittenReason, undefined);
    assert.equal(c.recording, "possible");
    assert.equal(c.operatorLine(), possible);
    if (lost) {
      assert.equal(c.remainingMs(300), 0);
      assert.equal(c.receive(completion, 301), "stop");
    } else assert.equal(c.receive(completion, 60), "done");
    c.close();
    assert.equal(c.recording, lost ? "possible" : "done");
    assert.equal(c.operatorLine(), lost ? possible : undefined);
  }
});

test("S43: no ordering of two receipts, extra data, two claims, two completions and a close can record twice", () => {
  let checked = 0, one = 0;
  const order = [];
  function visit(left) {
    if (left.length) {
      for (const step of new Set(left)) {
        order.push(step);
        visit(left.replace(step, ""));
        order.pop();
      }
      return;
    }
    const g = guard();
    let claims = 0, completions = 0;
    for (const step of order) {
      if (step === "W") g.receive(written);
      if (step === "X") g.receive(Buffer.of(10));
      if (step === "C" && g.claim()) claims++;
      if (step === "D" && g.recorded()) completions++;
      if (step === "L") g.close();
      assert.ok(completions <= claims && claims <= 1);
    }
    if (g.recorded()) completions++;
    // A completion attempt before claim is a no-op. Among the six
    // remaining actions, exactly a receipt then a claim can start work.
    const decisive = order.filter(step => step !== "D");
    assert.equal(claims, Number(decisive[0] === "W" && decisive[1] === "C"), order.join(""));
    assert.equal(completions, claims);
    checked++;
    one += completions;
  }
  visit("WWXCCDDL");
  assert.equal(checked, 5040);
  assert.equal(one, 672); // 4! remaining actions times 28 choices for the two completion positions.
});
