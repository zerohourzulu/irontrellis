import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { completedBoundary, pairFor } from "./support/step1-observations.mjs";

function note(pid, ppid, event, worker, time = pid) {
  return { pid, ppid, timeOrigin: time, startedAt: time + 1, argv: ["claude-code", event], front: !worker, worker };
}
const setup = [note(2, 1, "SessionStart", false), note(3, 2, "SessionStart", true)].map((r) => ({ ...r, ended: { at: 10, code: 0 } }));
const front = note(4, 1, "PreToolUse", false, 11), worker = note(5, 4, "PreToolUse", true, 12);

test("completed setup is neither a measured worker nor proof a measured worker started", () => {
  const view = completedBoundary(setup);
  const all = [...structuredClone(setup), front];
  assert.deepEqual(view(all), [front]);
  assert.throws(() => pairFor(view(all), front.pid), /one worker/);
  assert.equal(all.filter((r) => r.worker).length, 1);
  assert.equal(view([...all, worker]).filter((r) => r.worker).length, 1);
});
test("the process boundary tolerates clock shifts, a reused id and retrospective completion", () => {
  const earlier = note(6, 1, "SessionEnd", false);
  const view = completedBoundary([...setup, earlier]);
  const reused = { ...setup[1], timeOrigin: 0.5 };
  const completed = { ...earlier, ended: { at: 100, code: 0 } };
  assert.deepEqual(view([reused, completed, ...setup]), [reused, completed]);
  assert.throws(() => view([{ ...front, timeOrigin: undefined }]), /identity requires valid times/);
});
test("the pair follows the measured front even when an earlier pair is still present", () => {
  const all = [worker, ...setup, front];
  assert.deepEqual(pairFor(all, front.pid), { front, worker });
  assert.deepEqual(pairFor(all, setup[0].pid), { front: setup[0], worker: setup[1] });
});
test("missing, duplicated and mismatched observations cannot certify a pair", () => {
  assert.throws(() => pairFor([worker], front.pid), /one front/);
  assert.throws(() => pairFor([front, front, worker], front.pid), /one front/);
  assert.throws(() => pairFor([front, worker, { ...worker, pid: 10 }], front.pid), /one worker/);
  assert.throws(() => pairFor([front, { ...worker, ppid: 3 }], front.pid), /one worker/);
  assert.throws(() => pairFor([front, { ...worker, argv: setup[0].argv }], front.pid), /same host and event/);
});
