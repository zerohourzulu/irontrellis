import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { sessionOutcome } from "./support/seams-live.mjs";
import { checkSessionOutcome } from "./support/step1-session-outcome.mjs";

const front = { pid: 9, status: 1, signal: null, stdout: "", stderr: "IronTrellis [HOOK_NO_ANSWER]" };
const worker = { pid: 15, spawnargs: ["node", "hook", "claude-code", "SessionStart", "--worker=9.example"], exitCode: null, signalCode: "SIGKILL" };
const receipt = sessionOutcome(9, [worker]);

test("separate front and worker outcomes, tied to the writer", () => {
  const unrelated = { ...worker, pid: 19, spawnargs: ["node", "hook", "claude-code", "SessionStart", "--helper=example"] };
  const row = sessionOutcome(9, [unrelated, worker]);
  assert.deepEqual(row, { frontPid: 9, workers: [{ pid: 15, code: null, signal: "SIGKILL" }] });
  checkSessionOutcome(front, row, 15, "case record");
});
test("a front failure alone cannot certify an outcome", () => {
  for (const children of [[], [worker, worker], [{ ...worker, signalCode: null }], [{ ...worker, exitCode: 1 }],
    [{ ...worker, signalCode: "SIGTERM" }], [{ ...worker, spawnargs: [...worker.spawnargs.slice(0, -1), "--worker=91.example"] }]]) {
    assert.throws(() => checkSessionOutcome(front, sessionOutcome(9, children), 15, "case record"), /worker outcome/);
  }
});
test("reject a missing record or evidence from a different call", () => {
  assert.throws(() => checkSessionOutcome(front, receipt, 15, ""), /case record required/);
  for (const writer of [undefined, 9, 12, "15"]) assert.throws(() => checkSessionOutcome(front, receipt, writer, "case record"), /admission writer/);
  assert.throws(() => checkSessionOutcome({ ...front, pid: 10 }, receipt, 15, "case record"), /front identity/);
});
test("a worker result cannot certify an incorrect front response", () => {
  for (const change of [{ error: "timeout" }, { status: 0 }, { signal: "SIGKILL" }, { stdout: "ok" }, { stderr: "[HOOK_TIME_LIMIT]" }])
    assert.throws(() => checkSessionOutcome({ ...front, ...change }, receipt, 15, "case record"), new RegExp("front " + Object.keys(change)[0]));
});
