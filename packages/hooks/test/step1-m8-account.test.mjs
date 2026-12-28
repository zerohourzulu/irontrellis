/**
 * M8's accounting of one trial (test/support/step1-m8-account.mjs; Astra 20261214T145759Z, static review at 742ec1f8): a late
 * answer must not count as seen within the answer bound, and a look must count only by its own time against the observation
 * window. Timestamps only, either side of each boundary; no hook process. t0 = 0, answer bound 1,000 ms, window 500 ms.
 */
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { m8Account } from "./support/step1-m8-account.mjs";

const OPTIONS = { t0: 0, answerCutoffMs: 1_000, observeMs: 500, slotSeenMs: 2_000 };
const slot = (marked) => ({ generationKnown: true, present: true, marked });
const gone = { generationKnown: true, present: false, marked: false };
/** One poll as the live loop makes it: the stop check, then the look (its own time). */
function poll(a, now, seenAt, o) { const stop = a.stopReason(now); if (stop !== undefined) return stop; a.record(seenAt, o); return undefined; }

test("M8 accounting: an answer whose standard output ended 1 ms after the answer bound is late, not seen in time, even when the next poll sees it", () => {
  const a = m8Account(OPTIONS);
  assert.equal(poll(a, 998, 998, slot(true)), undefined);
  a.answerEnd(1_001); // the stdout end, 1 ms past the bound, between polls
  const stop = poll(a, 1_003, 1_003, slot(true));
  const r = a.result();
  assert.equal(r.answerSeen, false, "a 1 ms late answer was counted as seen within the bound: " + JSON.stringify(r));
  assert.equal(r.lateAnswerAt, 1_001, "the late answer's time is kept apart");
  assert.equal(stop, "no answer within the answer bound");
});

test("M8 accounting: an answer that ended exactly at the bound is in time (inclusive)", () => {
  const a = m8Account(OPTIONS);
  a.answerEnd(1_000);
  assert.equal(poll(a, 1_002, 1_002, slot(true)), undefined);
  const r = a.result();
  assert.equal(r.answerSeen, true);
  assert.equal(r.answeredAt, 1_000);
});

test("M8 accounting: an answer whose callback runs after the observation stopped cannot change the outcome fixed at the bound", () => {
  const a = m8Account(OPTIONS);
  assert.equal(poll(a, 1_000, 1_000, slot(true)), "no answer within the answer bound");
  a.answerEnd(1_200); // the callback after the loop
  const r = a.result();
  assert.equal(r.answerSeen, false, "the answer was counted after the loop: " + JSON.stringify(r));
  assert.equal(r.lateAnswerAt, 1_200);
});

test("M8 accounting: a clearing or a freeing seen after the observation window (by its own time) is not counted; one at the window's end is", () => {
  const late = m8Account(OPTIONS);
  late.answerEnd(100);
  assert.equal(poll(late, 300, 300, slot(true)), undefined);
  assert.equal(poll(late, 599, 601, gone), undefined); // checked before the window's end (600), seen 1 ms after it
  const r = late.result();
  assert.equal(r.clearedAt, undefined, "a clearing seen after the window was counted: " + JSON.stringify(r));
  assert.equal(r.freedAt, undefined, "a freeing seen after the window was counted: " + JSON.stringify(r));
  assert.equal(r.clearedLateAt, 601);
  assert.equal(r.freedLateAt, 601);
  const edge = m8Account(OPTIONS);
  edge.answerEnd(100);
  poll(edge, 300, 300, slot(true));
  poll(edge, 599, 600, gone);
  const e = edge.result();
  assert.equal(e.clearedAt, 600);
  assert.equal(e.freedAt, 600);
});
