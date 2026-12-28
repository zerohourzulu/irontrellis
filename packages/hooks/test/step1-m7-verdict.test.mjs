/**
 * M7's verdict on one trial (test/support/step1-m7-verdict.mjs), by the plan-05 ruling's event clock rule (Astra,
 * files/20261214-astra-rc33-plan05-ruling-01.md, "Clock decision"): the unrounded parent exit, and the event's own elapsed time
 * (the larger of the exit's monotonic and wall readings since Node's origin) plus the applicable lead, taken from the hook's own
 * origin readings: exact where a reading was made, 0 on macOS, and between 0 and the full 2,000 ms where its fallback hides it.
 * Late only on a measured miss; in time only when every upper bound is inside; otherwise inconclusive, never a pass. A
 * required record that is missing, dropped or from another process makes the trial invalid; nothing defaults.
 */
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";

const load = async () => { try { return await import("./support/step1-m7-verdict.mjs"); } catch (error) { assert.fail("no M7 verdict module: " + error.code); } };
const ORIGIN = 1_000_000;
const notes = (exitNodeMs, extra = {}) => ({ timeOrigin: ORIGIN, exit: { perf: exitNodeMs, wall: ORIGIN + exitNodeMs - 1 }, ...extra });
// the pair the hook records with every origin (front.ts frontOrigin); a reading without it is not usable (plan-06 review, item 2)
const origin = (stage, leadMs, fallback) => ({ kind: "origin", stage, leadMs, perfAtPair: 10, wallAtPair: ORIGIN + 10, ...(fallback === undefined ? {} : { fallback }) });
const hook = (records, extra = {}) => ({ state: "recorded", timeOrigin: ORIGIN, dropped: 0, records, ...extra });
const core = (extra = {}) => ({ state: "recorded", timeOrigin: ORIGIN, dropped: 0, calls: [{ outcome: "returned" }], ...extra });

test("M7 verdict: Astra's example at 2,400 ms: 2,395 + a lead of 4 is in time, + 6 is a measured miss (Linux, direct readings)", async () => {
  const { judgeTrial } = await load();
  const a = judgeTrial({ platform: "linux", deadlineMs: 2_400, parentExitMs: 2_399, notes: notes(2_395), hook: hook([origin("session-wait", 4)]), core: core(), coreRequired: true });
  assert.equal(a.valid, true, JSON.stringify(a));
  assert.equal(a.deadline.verdict, "in time", JSON.stringify(a));
  assert.equal(a.event.leadUpperMs, 4);
  const b = judgeTrial({ platform: "linux", deadlineMs: 2_400, parentExitMs: 2_399, notes: notes(2_395), hook: hook([origin("session-wait", 6)]), core: core(), coreRequired: true });
  assert.equal(b.deadline.verdict, "late", JSON.stringify(b));
});

test("M7 verdict: the largest bound over the stages taken; a fallback that hides the lead is the full 2,000 ms upper bound, so a near result is inconclusive, never a pass", async () => {
  const { judgeTrial } = await load();
  const two = judgeTrial({ platform: "linux", deadlineMs: 24_000, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 3), origin("admission", 9)]), core: undefined, coreRequired: false });
  assert.equal(two.event.leadUpperMs, 9);
  assert.equal(two.deadline.verdict, "in time");
  const hidden = judgeTrial({ platform: "linux", deadlineMs: 2_400, parentExitMs: 2_100, notes: notes(2_000), hook: hook([origin("session-wait", 0, "unreadable")]), core: core(), coreRequired: true });
  assert.equal(hidden.event.leadUpperMs, 2_000);
  assert.equal(hidden.deadline.verdict, "inconclusive", JSON.stringify(hidden));
  const over = judgeTrial({ platform: "linux", deadlineMs: 24_000, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 0, "lead over 2 s")]), core: undefined, coreRequired: false });
  assert.equal(over.event.leadUpperMs, 2_000);
  assert.equal(over.deadline.verdict, "in time", "far inside the bound, the full upper bound still decides");
});

test("M7 verdict: macOS lead is zero by rule (the hook's own 'not Linux'); the parent's exit past the deadline is a measured miss", async () => {
  const { judgeTrial } = await load();
  const mac = judgeTrial({ platform: "darwin", deadlineMs: 8_000, parentExitMs: 3_100, notes: notes(3_050), hook: hook([origin("session-wait", 0, "not Linux")]), core: core(), coreRequired: true });
  assert.equal(mac.event.leadUpperMs, 0);
  assert.equal(mac.deadline.verdict, "in time");
  const parentLate = judgeTrial({ platform: "darwin", deadlineMs: 8_000, parentExitMs: 8_000.5, notes: notes(7_990), hook: hook([origin("session-wait", 0, "not Linux")]), core: core(), coreRequired: true });
  assert.equal(parentLate.deadline.verdict, "late");
  const inclusive = judgeTrial({ platform: "darwin", deadlineMs: 8_000, parentExitMs: 8_000, notes: notes(7_990), hook: hook([origin("session-wait", 0, "not Linux")]), core: core(), coreRequired: true });
  assert.equal(inclusive.deadline.verdict, "in time", "the deadline is inclusive");
});

test("M7 verdict: a missing, dropped or mismatched required record makes the trial invalid, never a default", async () => {
  const { judgeTrial } = await load();
  const base = { platform: "linux", deadlineMs: 2_400, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 3)]), core: core(), coreRequired: true };
  const cases = [
    [{ hook: { state: "missing", reason: "no file" } }, /hook timing missing/],
    [{ hook: hook([origin("session-wait", 3)], { dropped: 1 }) }, /hook timing dropped/],
    [{ hook: hook([]) }, /no origin reading/],
    [{ hook: hook([origin("session-wait", 3)], { timeOrigin: ORIGIN + 1 }) }, /hook timing from another process/],
    [{ core: { state: "missing", reason: "no file" } }, /Core timing missing/],
    [{ core: core({ dropped: 2 }) }, /Core timing dropped/],
    [{ core: core({ timeOrigin: ORIGIN - 5 }) }, /Core timing from another process/],
    [{ notes: undefined }, /process notes missing/],
    [{ parentExitMs: null }, /no parent exit/],
  ];
  for (const [change, reason] of cases) {
    const v = judgeTrial({ ...base, ...change });
    assert.equal(v.valid, false, JSON.stringify(change));
    assert.equal(v.deadline.verdict, "invalid", JSON.stringify(change));
    assert.ok(v.invalidReasons.some((r) => reason.test(r)), JSON.stringify(v.invalidReasons) + " " + reason);
  }
  const notRequired = judgeTrial({ ...base, core: undefined, coreRequired: false });
  assert.equal(notRequired.valid, true);
  // Core never reached (an empty list) is an observation, distinct from missing data (Astra 20261214T151704Z): valid, recorded.
  const never = judgeTrial({ ...base, core: core({ calls: [] }) });
  assert.equal(never.valid, true);
  assert.equal(never.event.coreReached, false);
});

test("M7 verdict: the control's reserve comparison uses the same rule", async () => {
  const { judgeTrial } = await load();
  const v = judgeTrial({ platform: "linux", deadlineMs: 2_400, reserveMs: 2_400, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 3)]), core: core(), coreRequired: true });
  assert.equal(v.reserve.verdict, "in time");
  // a fallback that hides the lead adds the full 2,000 ms: 900 + 2,000 crosses 2,400 with no measured miss
  const hidden = judgeTrial({ platform: "linux", deadlineMs: 2_400, reserveMs: 2_400, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 0, "malformed")]), core: core(), coreRequired: true });
  assert.equal(hidden.reserve.verdict, "inconclusive");
  const near = judgeTrial({ platform: "linux", deadlineMs: 8_000, reserveMs: 5_000, parentExitMs: 3_500, notes: notes(3_400), hook: hook([origin("session-wait", 0, "unreadable")]), core: core(), coreRequired: true });
  assert.equal(near.reserve.verdict, "inconclusive");
});
