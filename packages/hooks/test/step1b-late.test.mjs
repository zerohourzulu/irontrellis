/**
 * PART B of item 17, step 1 (STEP-1-DESIGN-04.md section 1: the other events under the front, L7). Part of
 * 1.0.0-rc.4. RED on 1.0.0-rc.3.1 by design: today the one hook process answers a session start only when its writes end.
 * Each test names its design id (S6, S7). The mutant of S6 ("nothing is ended") is the patch file
 * S6-CONTROL-02.patch beside the step-1 records: it sets S6_MUTANT below. Not applied.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { sessionKeyFile } from "../dist/hook.js"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
import {
  LIMIT_MS, START_MARGIN_MS, alive, answerWithin, assertWorkerStarted, events, eventsOf, frontReason, held, isAllowed, newProject, release, releaseAndSettle, runSync,
  sleep, startHook, waitHeld, workers,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
/** Set to "front-ends-worker-on-exit" ONLY by the S6 mutant patch. */
const S6_MUTANT = undefined;
/** -03 L7: at the limit the front writes the host's form for an error that does not block, exit code 1. */
const nonBlocking = (r) => r.code === 1;

test("S6 (Part B): nothing is ended: the worker is held inside an append (half a RUNTIME_SESSION_ADMITTED line written) when the session start's limit passes; the front answers, the worker lives; released afterward, the line is complete and the next open succeeds", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  const before = admissions(p);
  const handle = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p, "s6"), { env: { STEP1_HOLD: "admission-inside", ...(S6_MUTANT === undefined ? {} : { STEP1_MUTANT: S6_MUTANT }) } });
  try {
    await waitHeld(p, 30_000, "the inside of the admission's append");
    const r = await answerWithin(handle, LIMIT_MS["claude-code"].start + START_MARGIN_MS);
    assert.ok(r !== undefined, `S6: no answer within the session start's limit of ${LIMIT_MS["claude-code"].start / 1000} s while the hook was held inside its append (L1, L7): the hook still answers only after its effects`);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", `S6: the front's reason: ${r.stderr}`);
    assert.ok(nonBlocking(r), `S6: a session start gets the host's form for an error that does not block, exit code 1 (-03 L7), exit ${r.code}`);
    assertWorkerStarted(p, "S6");
    checkTimeoutForm(r, "S6");
    await sleep(1_000);
    const h = held(p).find((x) => x.what === "admission-inside");
    assert.ok(h !== undefined && h.worker && alive(h.pid), `S6: the worker held inside the append still runs a second after the front's answer (L6: the front never ends it): ${JSON.stringify(held(p))}`);
  } finally { await releaseAndSettle(p); await handle.done; }
  const bytes = readFileSync(p.history);
  assert.equal(bytes.at(-1), 0x0a, "S6: the history's last line is complete (ends with a newline), not cut");
  assert.deepEqual(admissions(p), [...before, "session:s6"], "S6: the next open finds exactly the admission already underway");
  for (const w of workers(p)) assert.ok(w.ended !== undefined, `S6: the worker ${w.pid} ended by itself (it was not ended by a signal)`);
  const next = runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" }, "s6")) });
  assert.ok(isAllowed("claude-code", next), "S6: the completed admission is usable: " + next.stderr);
  assert.deepEqual(admissions(p), [...before, "session:s6"], "S6: no duplicate admission");
});

test("S7 (Part B): a late open times out without beginning admission, then an ordinary retry admits once and the next tool call is granted", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  const before = admissions(p);
  assert.ok(!before.includes("session:s7"));
  const handle = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p, "s7"), { env: { STEP1_HOLD: "history-open" } });
  let r;
  try {
    await waitHeld(p, 30_000, "the history's open");
    r = await answerWithin(handle, LIMIT_MS["claude-code"].start + START_MARGIN_MS);
    assert.ok(r !== undefined, `S7: no answer within the session start's limit of ${LIMIT_MS["claude-code"].start / 1000} s while the hook was held in its open (L1): the hook has no limit of its own`);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", `S7: the front's reason: ${r.stderr}`);
    assert.ok(nonBlocking(r), `S7: the host's form for an error that does not block, exit code 1, for a session start (-03 L7), exit ${r.code}`);
    assertWorkerStarted(p, "S7");
    checkTimeoutForm(r, "S7");
    await sleep(1_000);
    const h = held(p).find((x) => x.what === "history-open");
    assert.ok(h !== undefined && h.worker && alive(h.pid), "S7: the opening worker is still running one second after the front answers");
  } finally { await releaseAndSettle(p); await handle.done; }
  // DESIGN-05-r3 §3.1: the open precedes admission. After expiry no new admission can begin.
  // Other preparatory records may exist. S6 covers a write that had already begun.
  assertNoAdmission(p, "s7", before);
  const denied = runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" }, "s7")) });
  assert.equal(denied.code, 2, "S7: no tool use before an ordinary retry");
  assert.match(denied.stderr, /SESSION_NOT_FOUND/);
  assert.deepEqual(admissions(p), before);
  const retry = runSync(p, ["claude-code", "SessionStart"], { stdin: JSON.stringify(events["claude-code"].start(p, "s7")) });
  assert.equal(retry.code, 0, "S7: retry after settlement: " + retry.stderr);
  assert.equal(JSON.parse(retry.stdout).hookSpecificOutput.hookEventName, "SessionStart");
  assert.deepEqual(admissions(p), [...before, "session:s7"], "S7: only the retry admitted the session");
  const next = runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" }, "s7")) });
  assert.ok(isAllowed("claude-code", next), `S7: the next tool call of the retried session is answered as granted: exit ${next.code} ${next.stdout}${next.stderr}`);
  assert.deepEqual(admissions(p), [...before, "session:s7"], "S7: no duplicate admission");
});

// Separate the 16 s admission cutoff from the 24 s front deadline. The worker returns a
// nonblocking error reply to the front, then exits normally. It must not begin a new admission.
test("S7 budget (Part B): expiry of the admission allowance precedes the front deadline", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  const id = "s7-budget", before = admissions(p);
  const handle = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p, id), { env: { STEP1_HOLD: "history-open" } });
  try {
    const initial = await waitHeld(p, 15_000, "the budget case's open");
    const opening = initial.find((h) => h.what === "history-open" && h.worker);
    assert.ok(opening && performance.now() - handle.t0 < 16_000, "S7 budget: open began inside the allowance");
    await sleep(Math.max(0, 18_000 - (performance.now() - handle.t0)));
    assert.ok(alive(opening.pid), "S7 budget: worker still present at release");
    const elapsed = performance.now() - handle.t0;
    assert.ok(elapsed >= 17_000 && elapsed <= 20_000, "S7 budget: missed the release window");
    release(p);
    const answer = await answerWithin(handle, LIMIT_MS["claude-code"].start);
    assert.ok(answer && answer.exitMs < LIMIT_MS["claude-code"].start, "S7 budget: worker reply before the front deadline");
    assert.equal(answer.signal, null);
    assert.equal(answer.code, 1);
    assert.equal(answer.stdout, "");
    assert.ok(answer.stderr.trim());
    assert.equal(frontReason(answer), undefined, "S7 budget: not the front's own timeout or failure");
  } finally { await releaseAndSettle(p); await handle.done; }
  assertNoAdmission(p, id, before);
});

function assertNoAdmission(p, id, before) {
  assert.deepEqual(admissions(p), before, "S7: late open admitted no new session");
  assert.equal(existsSync(sessionKeyFile({ history: p.history }, id)), false, "S7: no session key after expiry");
  const all = workers(p);
  assert.equal(all.length, 1, "S7: exactly one worker");
  const ended = all[0].ended;
  assert.equal(ended?.code, 0, "S7: normal worker cleanup independent of the host reply");
  assert.ok(ended.seen?.firstHistoryOpen, "S7: observation covers the open");
  // withLockFile may open the name, then read it once for cleanup before declining
  // the expired work. The observation counts both operations, not admissions.
  const attempts = ended.seen.admitLockTries ?? 0;
  assert.ok(Number.isInteger(attempts) && attempts >= 0 && attempts <= 2, "S7: no repeated attempts after expiry");
}

function admissions(p) {
  return eventsOf(p.history).filter((e) => e.type === "RUNTIME_SESSION_ADMITTED").map((e) => e.data.sessionId);
}

function checkTimeoutForm(r, label) {
  assert.equal(r.signal, null, label + ": the front exited normally");
  assert.equal(r.stdout, "", label + ": no session context on timeout");
  assert.match(r.stderr, /^[^\r\n]*\[HOOK_TIME_LIMIT\][^\r\n]*\n$/, label + ": one timeout diagnostic");
}
