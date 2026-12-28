/**
 * Astra 20261214T175758Z and 20261214T180326Z: on an invalid trial, keep independent misses; if the hook's origins are incomplete
 * (a stage taken but missing, a reading not usable), from another process or dropped, use zero for the unknown lead before
 * claiming a definite miss: the minimum of the remaining readings alone cannot establish it. Case f (only Core missing, the
 * hook's origins complete and the trial's own) stays an independent miss. The seven cases of RC33-VERDICT-RULE-CHECK-01.md;
 * Linux, deadline 2,400 ms, Core and the hook required, stages session-wait and admission.
 */
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { judgeTrial } from "./support/step1-m7-verdict.mjs";

const O = 1_000_000, notes = (n) => ({ timeOrigin: O, exit: { perf: n, wall: O + n - 1 } });
const og = (stage, leadMs) => ({ kind: "origin", stage, leadMs, perfAtPair: 10, wallAtPair: O + 10 });
const wait = [{ kind: "session-wait-start" }, { kind: "session-wait-end", outcome: "clear" }];
const hook = (records, extra = {}) => ({ state: "recorded", timeOrigin: O, dropped: 0, records, ...extra });
const core = (extra = {}) => ({ state: "recorded", timeOrigin: O, dropped: 0, calls: [], ...extra });
const base = { platform: "linux", deadlineMs: 2_400, coreRequired: true, requiredStages: ["session-wait", "admission"], requireSessionWait: true };
const both = [og("session-wait", 60), og("admission", 60), ...wait];
const CASES = [
  ["a: the parent exit past the bound, the hook's records missing", { parentExitMs: 2_500, notes: notes(2_450), hook: { state: "missing" }, core: core() }, "late", ["parent exit", "event exit with the lower lead"]],
  ["b: no usable reading (the hook missing), Node's exit alone past", { parentExitMs: 2_390, notes: notes(2_450), hook: { state: "missing" }, core: core() }, "late", ["event exit with the lower lead"]],
  ["c: the admission stage missing; the remaining reading (60) alone cannot establish a miss", { parentExitMs: 2_390, notes: notes(2_350), hook: hook([og("session-wait", 60), ...wait]), core: core() }, "invalid"],
  ["d: the hook's records from another process", { parentExitMs: 2_390, notes: notes(2_350), hook: hook(both, { timeOrigin: O + 1 }), core: core() }, "invalid"],
  ["e: the hook's records dropped", { parentExitMs: 2_390, notes: notes(2_350), hook: hook(both, { dropped: 3 }), core: core() }, "invalid"],
  ["f: only Core missing, the hook's origins complete and the trial's own: an independent miss", { parentExitMs: 2_390, notes: notes(2_350), hook: hook(both), core: { state: "missing" } }, "late", ["event exit with the lower lead"]],
  ["g: no miss: Node's exit 2,300, no usable reading", { parentExitMs: 2_390, notes: notes(2_300), hook: { state: "missing" }, core: core() }, "invalid"],
];
for (const [name, input, verdict, by] of CASES) {
  test("incomplete hook origins and the lower lead (Astra 175758Z), case " + name, () => {
    const v = judgeTrial({ ...base, ...input });
    assert.equal(v.valid, false, "every case is an invalid trial");
    assert.equal(v.deadline.verdict, verdict, JSON.stringify(v.deadline));
    if (by !== undefined) assert.deepEqual(v.deadline.by, by);
    if (verdict === "late") assert.equal(v.deadline.incompleteRecords, true);
  });
}

test("incomplete hook origins: the strict reserve boundary is kept on an invalid trial (an exit exactly at the reserve is a miss of the margin)", () => {
  const v = judgeTrial({ ...base, reserveMs: 2_400, parentExitMs: 2_390, notes: notes(2_340), hook: hook(both), core: { state: "missing" } });
  assert.equal(v.valid, false);
  assert.equal(v.reserve.verdict, "late", JSON.stringify(v.reserve));
  assert.equal(v.reserve.strict, true);
});
