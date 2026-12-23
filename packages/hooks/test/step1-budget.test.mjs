/**
 * PART A of item 17, step 1: Astra's budget rule on STEP-1-DESIGN-03 (q-astra/mailbox/files/20261212T093642Z-astra-item17-step1-
 * design03.md, sha256 d93193190edf..., section "Part A amendments", 1), the parts that do not wait for -04. The architect numbers
 * them in -04; until then they carry the ids BUDGET-1 to BUDGET-3. Already covered elsewhere: the greater of the two clocks and
 * the 250 ms checks (S30), 24 of 30 s and 96 of 120 s (S1, S21), expiry under failOpen and a timely deliberate fail-open reply
 * (S27). RED on 1.0.0-rc.3.1 by design: there is no front, so no closed decision, no frame and no worker.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedPluginRouteSkip } from "./support/dropped-route.mjs";
import {
  LIMIT_MS, START_MARGIN_MS, answerWithin, assertWorkerStarted, events, frontReason, newProject, releaseAndSettle, runSync, settle, startHook,
  startSession, unrelease, waitHeld, workers,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const LIMIT = LIMIT_MS["claude-code"].tool;
const NOT_IN_LIST = droppedPluginRouteSkip(["plugin", "claude-code", "PreToolUse"]);
const bash = (p, s) => events["claude-code"].tool(p, "Bash", { command: "ls" }, s);
const write = (p) => events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" });

test("BUDGET-1 (Part A, Astra's rule): a clock step never reopens a closed decision: the front's wall clock jumps past the limit right after it has written the worker's reply, while it waits for \"done\"; the host gets that reply only, never a refusal added after it", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" }); // Write is not granted: a recorded deny, so the front waits for "done"
  startSession(p);
  const handle = startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_HOLD: "done", STEP1_HOLD_WHO: "worker", STEP1_FRONT_WALL_JUMP_ON_OUTPUT: String(LIMIT + 60_000) } });
  let r;
  try {
    r = await answerWithin(handle, LIMIT + START_MARGIN_MS);
    assertWorkerStarted(p, "BUDGET-1");
  } finally { await releaseAndSettle(p); await handle.done; }
  assert.ok(r !== undefined, "BUDGET-1: no answer");
  // The step must have happened, or this test shows nothing (it never did before: the seam watched writes the front does not make).
  assert.ok(readdirSync(p.s1).some((n) => n.startsWith("wall-jump.")), "BUDGET-1: the front's wall clock stepped (the seam fired)");
  assert.equal(frontReason(r), undefined, `BUDGET-1: a refusal of the front was added after the committed reply: ${r.stderr}`);
  assert.equal((r.stderr.match(/IronTrellis · DENY: /g) ?? []).length, 1, `BUDGET-1: one reply, the worker's: ${r.stderr}`);
  assert.equal(r.code, 2, "BUDGET-1: the reply's own exit code");
  assert.match(r.stderr, /IronTrellis · DENY: /, "BUDGET-1: the worker's deny is what stderr carries");
});

test("BUDGET-2 (Part A, Astra's rule): no answer and still working always refuse, even with failOpen; the absence of a frame never means defer: a worker that leaves with exit code 0 and nothing written is HOOK_NO_ANSWER, exit 2, failOpen on or off", withLinuxAccountSkip({ ...POSIX, timeout: 240_000 }), async () => {
  for (const on of [false, true]) {
    for (const mode of ["exit-0-silent", "killed"]) {
      const p = newProject({ failOpen: on }); // failOpen is in the project file before the account approves it (support/step1-harness.mjs newProject)
      startSession(p);
      const handle = startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: mode } });
      const r = await answerWithin(handle, LIMIT + START_MARGIN_MS);
      await settle(p);
      const what = `BUDGET-2 (${mode}, failOpen ${on ? "on" : "off"})`;
      assertWorkerStarted(p, what);
      assert.ok(r !== undefined, `${what}: no answer`);
      assert.equal(r.code, 2, `${what}: never exit 0 (a defer) for a missing frame: ${r.stdout}${r.stderr}`);
      assert.equal(frontReason(r), "HOOK_NO_ANSWER", `${what}: ${r.stderr}`);
      assert.match(r.stderr, /HOOK_NO_ANSWER/, `${what}: the reason is on stderr`);
    }
  }
  // Still working, failOpen on: a late worker, then a second call of the same route.
  const q = newProject({ failOpen: true });
  startSession(q);
  const a = startHook(q, "claude-code", "PreToolUse", bash(q), { env: { STEP1_HOLD: "history-open" } });
  try {
    await waitHeld(q, 20_000, "the history's open");
    const ra = await answerWithin(a, LIMIT + START_MARGIN_MS);
    assert.ok(ra !== undefined && frontReason(ra) === "HOOK_TIME_LIMIT", `BUDGET-2: the limit's refusal under failOpen: ${ra?.stderr}`);
    const rb = await answerWithin(startHook(q, "claude-code", "PreToolUse", bash(q)), 3_000);
    assert.ok(rb !== undefined, "BUDGET-2: no answer at once while the late worker lives");
    assert.equal(rb.code, 2, `BUDGET-2: HOOK_STILL_WORKING refuses under failOpen: ${rb.stdout}${rb.stderr}`);
    assert.equal(frontReason(rb), "HOOK_STILL_WORKING", rb.stderr);
    assert.match(rb.stderr, /HOOK_STILL_WORKING/, "BUDGET-2: the reason is on stderr");
  } finally { await releaseAndSettle(q); await a.done; }
});

test("BUDGET-3 (Part A, Astra's rule): intentional empty replies pass the front unchanged: an allowed call's defer (exit 0, nothing on standard output) and the plugin route stepping aside for a verified hook route (exit 0, nothing written), each through a worker", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async (t) => {
  const p = newProject();
  startSession(p);
  // rc.4: newProject has the account approve this project for the hook route, which is what "install --scope project" records.
  unrelease(p);
  const defer = await (startHook(p, "claude-code", "PreToolUse", bash(p), { env: { CLAUDE_PROJECT_DIR: p.dir } })).done;
  await settle(p);
  assertWorkerStarted(p, "BUDGET-3 (defer)");
  assert.deepEqual([defer.code, defer.stdout], [0, ""], `BUDGET-3: the defer stays a defer: ${defer.stderr}`);
  assert.match(defer.stderr, /IronTrellis · ALLOW: .*left to the host's own permission check/, "BUDGET-3: with its diagnostic");
  await t.test("the plugin route steps aside", { skip: NOT_IN_LIST === false ? false : "route not in the rc.4 list: " + NOT_IN_LIST }, async () => {
  const before = workers(p).length;
  const aside = await (startHook(p, "plugin", "claude-code", bash(p), { env: { CLAUDE_PROJECT_DIR: p.dir }, args: ["PreToolUse"] })).done;
  await settle(p);
  assert.deepEqual([aside.code, aside.stdout, aside.stderr], [0, "", ""], "BUDGET-3: the plugin steps aside with an empty reply, unchanged by the front");
  assert.equal(workers(p).length, before + 1, "BUDGET-3: the plugin route's call went through a worker too (-03 2.1: plugin claude-code <event> is a guard event)");
  });
});
