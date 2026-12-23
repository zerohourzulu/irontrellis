/**
 * Astra's plan-06 review (files/20261214-astra-rc33-plan06-review-01.md, "Apply with the plan", items 2 and 3) on M7's
 * verdict (test/support/step1-m7-verdict.mjs), timestamps only:
 * - every M7 trial requires recorded Core and hook data from its own process with no drops: the seam check is kept per trial,
 *   apart from the verdict's valid flag, and Core is required for Starts and Stops as well as Ends (m7Requirements);
 * - every stage actually taken must be present: the session wait's origin, start and end, and the admission's origin unless an
 *   early busy Start returned before admission (hook.ts 804-810); each reading finite, within 0 to 2,000 ms, with its pair;
 * - the control's reserve margin is strict (plan 05): reaching the reserve exactly is not inside it;
 * - a miss established without the missing records (the parent exit, or Node's exit with the smallest lead) is kept.
 * And (step1-harness.mjs) the parent's actual close is recorded, apart from its exit and its answer (G7).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { startHook, newProject, settle } from "./support/step1-harness.mjs";

const load = async () => import("./support/step1-m7-verdict.mjs");
const ORIGIN = 2_000_000;
const notes = (exitNodeMs) => ({ timeOrigin: ORIGIN, exit: { perf: exitNodeMs, wall: ORIGIN + exitNodeMs - 1 } });
const origin = (stage, leadMs, fallback) => ({ kind: "origin", stage, leadMs, perfAtPair: 10, wallAtPair: ORIGIN + 10, ...(fallback === undefined ? {} : { fallback }) });
const waitRecords = (outcome) => [{ kind: "session-wait-start", endMs: 3_000 }, { kind: "session-wait-end", outcome }];
const hook = (records, extra = {}) => ({ state: "recorded", timeOrigin: ORIGIN, dropped: 0, records, ...extra });
const core = (extra = {}) => ({ state: "recorded", timeOrigin: ORIGIN, dropped: 0, calls: [], ...extra });

test("plan-06 conditions: m7Requirements: Core and the hook's records are required for every M7 event; the admission stage unless an early busy start", async () => {
  const { m7Requirements } = await load();
  assert.equal(typeof m7Requirements, "function", "no m7Requirements in the verdict module");
  for (const kind of ["start", "stop", "end"]) assert.equal(m7Requirements({ eventKind: kind, hook: hook([...waitRecords("clear")]) }).coreRequired, true, kind);
  assert.deepEqual(m7Requirements({ eventKind: "start", hook: hook(waitRecords("clear")) }).requiredStages, ["session-wait", "admission"]);
  assert.deepEqual(m7Requirements({ eventKind: "start", hook: hook(waitRecords("pending")) }).requiredStages, ["session-wait"], "an early busy start returns before admission");
  assert.deepEqual(m7Requirements({ eventKind: "end", hook: hook(waitRecords("pending")) }).requiredStages, ["session-wait", "admission"], "an end goes on after the wait");
});

test("plan-06 conditions: a stage actually taken but not recorded, a missing wait start or end, or an unusable reading makes the trial invalid", async () => {
  const { judgeTrial, m7Requirements } = await load();
  const recs = [origin("session-wait", 3), ...waitRecords("clear")];
  const req = m7Requirements({ eventKind: "start", hook: hook(recs) });
  const oneStage = judgeTrial({ platform: "linux", deadlineMs: 24_000, parentExitMs: 1_000, notes: notes(900), hook: hook(recs), core: core(), ...req });
  assert.equal(oneStage.valid, false, "the admission stage was taken and is missing");
  assert.ok(oneStage.invalidReasons.some((r) => /stage admission/.test(r)), JSON.stringify(oneStage.invalidReasons));
  const noEnd = judgeTrial({ platform: "linux", deadlineMs: 24_000, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 3), origin("admission", 3), { kind: "session-wait-start" }]), core: core(), coreRequired: true, requiredStages: ["session-wait", "admission"], requireSessionWait: true });
  assert.ok(noEnd.invalidReasons.some((r) => /session-wait-end/.test(r)), JSON.stringify(noEnd.invalidReasons));
  for (const bad of [Number.NaN, -1, 2_001]) {
    const v = judgeTrial({ platform: "linux", deadlineMs: 24_000, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", bad), origin("admission", 3), ...waitRecords("clear")]), core: core(), coreRequired: true, requiredStages: ["session-wait", "admission"], requireSessionWait: true });
    assert.equal(v.valid, false, String(bad));
    assert.ok(v.invalidReasons.some((r) => /reading/.test(r)), JSON.stringify(v.invalidReasons));
  }
});

test("plan-06 conditions: the seam check is kept per trial apart from valid: Core missing on a Start fails it even where the verdict would not need Core", async () => {
  const { judgeTrial, seamCheck } = await load();
  assert.equal(typeof seamCheck, "function", "no seamCheck in the verdict module");
  const s = seamCheck({ notes: notes(900), hook: hook([]), core: { state: "missing", reason: "no file" } });
  assert.equal(s.pass, false);
  assert.ok(s.failures.some((f) => /Core/.test(f)));
  assert.equal(seamCheck({ notes: notes(900), hook: hook([], { dropped: 2 }), core: core() }).pass, false);
  assert.equal(seamCheck({ notes: notes(900), hook: hook([]), core: core({ timeOrigin: ORIGIN + 1 }) }).pass, false);
  assert.equal(seamCheck({ notes: notes(900), hook: hook([]), core: core() }).pass, true, "an empty Core list (never reached) is recorded data");
  const v = judgeTrial({ platform: "darwin", deadlineMs: 24_000, parentExitMs: 1_000, notes: notes(900), hook: hook([origin("session-wait", 0, "not Linux")]), core: { state: "missing" }, coreRequired: false });
  assert.equal(v.seamCheck.pass, false, "the trial carries its seam check whatever the verdict needed");
});

test("plan-06 conditions: the control's reserve margin is strict: an exit exactly at the reserve is not in time", async () => {
  const { judgeTrial } = await load();
  const at = judgeTrial({ platform: "darwin", deadlineMs: 8_000, reserveMs: 5_000, parentExitMs: 4_999, notes: notes(5_000), hook: hook([origin("session-wait", 0, "not Linux")]), core: core(), coreRequired: true });
  assert.notEqual(at.reserve.verdict, "in time", JSON.stringify(at.reserve));
  assert.equal(at.deadline.verdict, "in time", "the deadline stays inclusive");
  const under = judgeTrial({ platform: "darwin", deadlineMs: 8_000, reserveMs: 5_000, parentExitMs: 4_999.5, notes: notes(4_999), hook: hook([origin("session-wait", 0, "not Linux")]), core: core(), coreRequired: true });
  assert.equal(under.reserve.verdict, "in time");
});

test("plan-06 conditions: a miss established without the missing records is kept (section 6: a valid miss is never erased)", async () => {
  const { judgeTrial } = await load();
  const v = judgeTrial({ platform: "linux", deadlineMs: 2_400, parentExitMs: 2_500, notes: notes(2_450), hook: { state: "missing", reason: "no file" }, core: core(), coreRequired: true });
  assert.equal(v.valid, false);
  assert.equal(v.deadline.verdict, "late", JSON.stringify(v.deadline));
  assert.equal(v.deadline.incompleteRecords, true);
  const noMiss = judgeTrial({ platform: "linux", deadlineMs: 2_400, parentExitMs: 2_000, notes: notes(1_900), hook: { state: "missing", reason: "no file" }, core: core(), coreRequired: true });
  assert.equal(noMiss.deadline.verdict, "invalid");
});

test("plan-06 conditions (G7): the harness records the parent's actual close, apart from its exit and its answer", { skip: process.platform === "win32" ? "the step-1 harness's hook runs are POSIX here" : false, timeout: 60_000 }, async () => {
  const p = newProject({ allow: "run-shell" });
  const h = startHook(p, "claude-code", "SessionStart", "not json", {});
  const r = await h.done;
  await settle(p);
  assert.equal(typeof r.closeMs, "number", "no closeMs in the harness's result");
  assert.ok(r.closeMs >= r.exitMs && r.closeMs >= (r.outputEndMs ?? 0), JSON.stringify({ closeMs: r.closeMs, exitMs: r.exitMs, outputEndMs: r.outputEndMs }));
});
