/**
 * PART A of item 17, step 1 (STEP-1-DESIGN-04.md, sha256 c8bf67da...): the limit for tool calls. RED on 1.0.0-rc.3.1 by design:
 * today the hook is one process, so a hook held in its open answers only when the open ends. Each test names its design id
 * (S1, S3, S25, S26, S29, S30).
 * The hold is support/step1-process-preload.mjs's: the process that opens the configured history waits there until the test
 * releases it (on today's build the one hook process; with step 1, the worker). Linux and macOS only (design 2.5: Windows
 * keeps today's direct path until its four probes pass; S10).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { closeSync, constants as fsConstants, existsSync, mkdirSync as mkdirSyncOf, openSync, readFileSync, readSync, readdirSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { spawn, spawnSync } from "./support/spawn-guard.mjs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";
import {
  BIN, FRONT_CODES, LIMIT_MS, envOf, START_MARGIN_MS, alive, answerWithin, assertHostBlockingForm, assertWorkerStarted, events, eventsOf, frontReason, held, newProject,
  callPair, measuredWorkers, processes, release, releaseAndSettle, settle, sleep, slots, startHook, startSession, unrelease, waitHeld, workers,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const GUARD_EVENTS_MODULE = pathToFileURL(resolve(fileURLToPath(new URL("../bin/guard-events.mjs", import.meta.url)))).href;
/**
 * -04 2.1: the array export of guard-events.mjs that lists the combinations of host, operating system and route (installed
 * entry, plugin) for which the front is on. Read as: each element names a host (a string holding the host id, or an object with
 * a "host" field), and, where it says so, a system and a route. The hosts listed for this system on the installed entry, or
 * undefined when there is no such export.
 */
const HOSTS = ["claude-code", "codex", "cursor"];
async function frontHosts() {
  const m = await import(GUARD_EVENTS_MODULE);
  const hostOf = (c) => (typeof c === "string" ? HOSTS.find((h) => c.includes(h)) : typeof c?.host === "string" ? c.host : undefined);
  const lists = Object.entries(m).filter(([name, v]) => name !== "GUARD_EVENTS" && Array.isArray(v) && v.length > 0 && v.every((c) => hostOf(c) !== undefined));
  if (lists.length !== 1) return undefined;
  const os = process.platform === "darwin" ? /darwin|mac/i : /linux/i;
  const fits = (c) => (typeof c === "string" ? (!/darwin|mac|linux|win/i.test(c) || os.test(c)) && !/plugin/i.test(c)
    : (c.os === undefined && c.system === undefined && c.platform === undefined || os.test(String(c.os ?? c.system ?? c.platform))) && (c.route === undefined || /install|entry/i.test(String(c.route))));
  return [...new Set(lists[0][1].filter(fits).map(hostOf))];
}

// ---------------------------------------------------------------- S1 (and S3 on the same runs)
const S1_CASES = [
  ["claude-code", "PreToolUse", (p) => events["claude-code"].tool(p, "Bash", { command: "ls" })],
  ["codex", "PreToolUse", (p) => events.codex.tool(p, "Bash", { command: "ls" })],
  ["cursor", "beforeShellExecution", (p) => events.cursor.beforeShellExecution(p)],
  ["cursor", "beforeMCPExecution", (p) => events.cursor.beforeMCPExecution(p)],
  ["cursor", "preToolUse", (p) => events.cursor.preToolUse(p)],
];
/** One held call per host tool event, all at once (each in its own project: its own route); the answers as they came by the limit. */
// Astra 20261213T023055Z: S1 and S3 share this ONE fixture (its id names it in both). Each case's precondition (a process held
// in the history's open within 20 s of the poll's start) is a SETUP condition: when it is not met, S1 and S3 fail as a named
// SETUP failure, never a pass and never a skip, and both count as unqualified ONCE (the same failed hold). The answer is still
// observed from the spawn, with the real limits and margins, and kept as a product finding where it shows one. Every case's
// actual preconditions are printed per run (what was held, when, by which process), and one case's failure keeps the others'.
const S1_FIXTURE = "S1/S3-held-open-" + new Date().toISOString() + "-" + process.pid;
const rawHeldNotes = (p) => {
  const names = existsSync(p.s1) ? readdirSync(p.s1).filter((n) => n.startsWith("held.")) : [];
  let malformed = 0;
  for (const n of names) { try { JSON.parse(readFileSync(join(p.s1, n), "utf8")); } catch { malformed += 1; } }
  return { markers: names.length, malformed };
};
let s1Runs;
/** The test process itself stalled during this call: nothing can be said about the hook. */
const s1Void = (x) => x.measurement !== undefined && !x.measurement.valid;
/** The shared results. When the test process stalled during a measured call, the whole fixture runs once more: every result that
 *  was measured validly in the first run is still judged, the void ones are named in `first` and replaced by the second run. A
 *  second void measurement stays one: it fails, and never passes. When a valid result fails S1's judgement, nothing is repeated.
 *  (r586 addendum 129.) The rule (s1Repeated), S1's judgement of one result (s1Judge) and the test of both are at the end of
 *  this file, so that the reviewed exceptions of scripts/check-test-asserts.mjs keep their lines. */
const runS1 = () => (s1Runs ??= (async () => {
  const listed = await frontHosts();
  return s1Repeated(runS1Once, (x) => (listed !== undefined && !listed.includes(x.agent)) || s1Passes(x));
})());
/** One run of the fixture: every case at once, each in its own project. */
const runS1Once = async (run) => {
  const s1Hold = process.env.STEP1_TEST_S1_HOLD ?? "history-open"; // a check of this setup failure's naming may move it
  // DIAGNOSTIC ONLY (the Builder, g15 at load 17): the test process's own event-loop gaps (a 20 ms heartbeat: the largest gap and
  // when, from the fixture's start, and every gap over 100 ms), and each front's own timeline (STEP1_FRONT_TRACE, preload), so
  // that a report shows the parent's view and the front's view side by side. No rule changes here (Astra rules).
  // The Coordinator's proposal (PREPARED for Astra's ruling): every synchronous setup (newProject, startSession: spawnSync) is
  // done BEFORE the measured calls are spawned, so the test process never blocks itself while one runs. A 20 ms heartbeat then
  // records every gap of the test's own event loop; a gap of more than 100 ms that overlaps a call's window (its spawn to its
  // answer) makes that call an INVALID MEASUREMENT: named, counted, never a pass and never an overrun finding, with the front's
  // own view beside it as evidence. The parent's spawn-to-exit stays the deciding clock.
  const prepared = S1_CASES.map(([agent, event, payload]) => {
    const p = newProject({ agent });
    startSession(p, agent);
    const traceDir = join(p.s1, "front-trace");
    mkdirSyncOf(traceDir, { recursive: true });
    return { agent, event, payload, p, traceDir };
  });
  const fixtureStart = performance.now(), gaps = { max: 0, at: 0, over100: [] };
  let beat = performance.now();
  const heartbeat = setInterval(() => { const now = performance.now(), gap = now - beat; beat = now; if (gap > gaps.max) { gaps.max = Math.round(gap); gaps.at = Math.round(now - fixtureStart); } if (gap > 100 && gaps.over100.length < 200) gaps.over100.push({ endAbs: now, gap, at: Math.round(now - fixtureStart) }); }, 20);
  const runs = prepared.map((x) => {
    const handle = startHook(x.p, x.agent, x.event, x.payload(x.p), { env: { STEP1_HOLD: s1Hold, STEP1_FRONT_TRACE: x.traceDir } });
    return { agent: x.agent, event: x.event, p: x.p, handle, limit: LIMIT_MS[x.agent].tool, traceDir: x.traceDir, spawnedAtMs: Math.round(handle.t0 - fixtureStart) };
  });
  // STEP1_TEST_S1_BLOCK_MS (test-only, to check the invalid-measurement naming): the test process blocks itself that long once the
  // calls are spawned.
  // STEP1_TEST_S1_BLOCK_RUN=1 blocks the first run only.
  if (process.env.STEP1_TEST_S1_BLOCK_MS !== undefined && [undefined, String(run)].includes(process.env.STEP1_TEST_S1_BLOCK_RUN)) await new Promise((done) => setTimeout(() => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(process.env.STEP1_TEST_S1_BLOCK_MS)); done(); }, 1_000));
  try {
    const settled = await Promise.allSettled(runs.map(async (x) => {
      const pollStart = performance.now() - x.handle.t0;
      let setup;
      try {
        const h = await waitHeld(x.p, 20_000, `the history's open (${x.agent} ${x.event})`);
        setup = { ok: true, pollStartMs: Math.round(pollStart), firstHoldMs: Math.round(performance.now() - x.handle.t0), heldBy: h.map((e) => ({ pid: e.pid, what: e.what, worker: e.worker, front: e.front })) };
      } catch (error) {
        setup = { ok: false, pollStartMs: Math.round(pollStart), afterMs: Math.round(performance.now() - x.handle.t0), why: String(error?.message ?? error), ...rawHeldNotes(x.p), workers: workers(x.p).length };
      }
      // The answer, observed from the spawn (never from the hold), on a failed setup too.
      const r = await answerWithin(x.handle, x.limit + START_MARGIN_MS);
      const heldNow = held(x.p).map((h) => ({ ...h, alive: alive(h.pid) }));
      // Astra 20261213T033704Z: the answer's own timing decides an overrun, on both paths: a settled answer whose exit came past
      // the limit and its margin (from the spawn) is an overrun, never a setup failure and never a pass.
      const bound = x.limit + START_MARGIN_MS;
      const overrun = s1Overrun(r, x.limit);
      // Both views (DIAGNOSTIC ONLY): the parent's (from its spawn, as the rule reads it) and the front's own (from its process
      // origin, on its own clock), with the parent's event-loop gaps; the rule below is unchanged.
      const front = frontTraceOf(x.traceDir, x.handle.child?.pid);
      // The call's window (its spawn to its answer, or to the bound); its measurement is judged below, after every call has
      // settled and the heartbeat has taken its final sample (Astra 20261213T143120Z: a late last gap stays visible).
      const windowEnd = x.handle.t0 + (r === undefined ? bound : r.exitMs);
      const preconditions = { fixture: S1_FIXTURE, run, agent: x.agent, event: x.event, hold: s1Hold, setup, answer: r === undefined ? null : { exitMs: Math.round(r.exitMs), firstOutputMs: r.firstOutputMs === undefined ? null : Math.round(r.firstOutputMs), code: r.code, reason: frontReason(r) ?? null }, boundMs: bound, overrun,
        views: { parent: { spawnedAtMs: x.spawnedAtMs, pollStartMs: setup.pollStartMs ?? null, exitMs: r === undefined ? null : Math.round(r.exitMs), overrun }, front, frontOverrun: front?.exitMs === undefined ? null : !(front.exitMs <= bound), parentLoopGaps: { maxMs: gaps.max, atMs: gaps.at, over100: gaps.over100 } } };
      return { ...x, r, heldNow, setup, overrun, windowEnd, preconditions };
    }));
    // The heartbeat runs on through a final sample after the last call settled: a gap that began inside a window and ended after
    // its answer is recorded only by the next beat (an answer's continuation can run before the timer in a stalled loop).
    await new Promise((done) => setTimeout(done, 60));
    { const now = performance.now(), gap = now - beat; if (gap > gaps.max) { gaps.max = Math.round(gap); gaps.at = Math.round(now - fixtureStart); } if (gap > 100) gaps.over100.push({ endAbs: now, gap, at: Math.round(now - fixtureStart), final: true }); }
    // The test process's own gaps over 100 ms that overlap each call's window: an INVALID MEASUREMENT (counted once, S1 and S3).
    for (const s of settled) {
      if (s.status !== "fulfilled") continue;
      const x = s.value;
      const blocked = gaps.over100.filter((g) => g.endAbs - g.gap < x.windowEnd && g.endAbs > x.handle.t0).map((g) => ({ at: g.at, gapMs: Math.round(g.gap) }));
      x.measurement = { valid: blocked.length === 0, blocked };
      x.preconditions.measurement = x.measurement;
      x.preconditions.views.parentLoopGaps = { maxMs: gaps.max, atMs: gaps.at, over100: gaps.over100 };
    }
    // An observation that threw is kept apart from a missing hold (observationError), with its raw reason.
    return settled.map((s, i) => (s.status === "fulfilled" ? s.value : { ...runs[i], r: undefined, heldNow: [], overrun: undefined, setup: { ok: false, observationError: true, why: String(s.reason?.message ?? s.reason) }, preconditions: { fixture: S1_FIXTURE, agent: runs[i].agent, event: runs[i].event, setup: { ok: false, observationError: true, why: String(s.reason?.message ?? s.reason) } } }));
  } finally {
    clearInterval(heartbeat);
    await Promise.all(runs.map(async (x) => { await releaseAndSettle(x.p); await x.handle.done; }));
  }
};
/** A front's own timeline (support preload, STEP1_FRONT_TRACE), in ms since its process origin; undefined when not written yet. */
function frontTraceOf(dir, pid) {
  let doc;
  try { const name = readdirSync(dir).find((n) => pid === undefined ? n.startsWith("front-") : n === `front-${pid}.json`) ?? readdirSync(dir).find((n) => n.startsWith("front-")); doc = name === undefined ? undefined : JSON.parse(readFileSync(join(dir, name), "utf8")); } catch { doc = undefined; }
  if (doc === undefined) return undefined;
  const at = (what) => doc.events.find((e) => e.what === what);
  const limitTimer = doc.events.filter((e) => e.what === "timer-armed").sort((a, b) => b.ms - a.ms)[0];
  return { pid: doc.pid, timeOrigin: Math.round(doc.timeOrigin), preloadMs: at("preload")?.mono, limitArmedMs: limitTimer?.mono, limitTimerMs: limitTimer?.ms, timerFiredMs: at("timer-fired")?.mono, firstOutputMs: at("first-output")?.mono, exitMs: at("exit")?.mono, exitCode: at("exit")?.code };
}
/** An overrun, by the answer's own timing from the spawn: none, or an exit past the limit and its margin (Astra 20261213T033704Z). */
const s1Overrun = (r, limit) => r === undefined || !(r.exitMs <= limit + START_MARGIN_MS);
test("S1 classification (Astra 20261213T033704Z, 3): a settled answer is judged by its own exit time: past the limit and its margin it is an overrun, whatever the setup did; inside it, none; a missing answer is one", () => {
  const limit = LIMIT_MS["claude-code"].tool;
  assert.equal(s1Overrun({ exitMs: limit + START_MARGIN_MS + 500 }, limit), true, "a settled answer 26 s after the spawn");
  assert.equal(s1Overrun({ exitMs: limit + 500 }, limit), false, "24.5 s: inside the margin");
  assert.equal(s1Overrun(undefined, limit), true, "no answer");
});
/** The named INVALID MEASUREMENT of the shared fixture (the test process blocked during a measured call), counted once for S1 and S3. */
const s1InvalidMeasurement = (results, which) => {
  const invalid = results.filter(s1Void);
  if (invalid.length === 0) return;
  assert.fail("INVALID MEASUREMENT, " + (results.first === undefined ? "not repeated beside a real failure" : "twice") + ", not a product result (never a pass, never an overrun finding): fixture " + S1_FIXTURE + ": the test process's own event loop was blocked for more than 100 ms during " + invalid.map((x) => x.agent + " " + x.event).join(", ") + ". S1 and S3 share this ONE fixture: counted ONCE (" + which + " reports the same). First run: " + JSON.stringify(results.first) + ". Both views of the second: " + JSON.stringify(invalid.map((x) => ({ agent: x.agent, event: x.event, measurement: x.measurement, views: x.preconditions.views }))));
};
/** The named SETUP failure of the shared fixture, counted once for S1 and S3. */
const s1SetupFailure = (results, which) => {
  const failed = results.filter((x) => !x.setup.ok);
  if (failed.length === 0) return;
  assert.fail("SETUP FAILURE, not a product result (never a pass, never a skip): fixture " + S1_FIXTURE + ": no process reached the hold within 20 s for " + failed.map((x) => x.agent + " " + x.event).join(", ") + ". S1 and S3 share this ONE failed hold: both are unqualified, counted ONCE (" + which + " reports the same fixture). Preconditions: " + JSON.stringify(failed.map((x) => x.preconditions)));
};

test("S1 (Part A): the limit, for each listed combination's tool events (every host until the list exists): a worker held in its open; the front has answered by its limit (24 s, Codex 96 s) with the host's refusing form, exit code and the reason HOOK_TIME_LIMIT", withLinuxAccountSkip({ ...POSIX, timeout: 600_000 }), async (ctx) => {
  const results = await runS1();
  if (results.first !== undefined) ctx.diagnostic("S1/S3: the first run of the fixture was void (the test process stalled), so it ran once more; the void results: " + JSON.stringify(results.first));
  for (const x of results) ctx.diagnostic("S1 preconditions: " + JSON.stringify(x.preconditions));
  const listed = await frontHosts();
  for (const x of results) {
    if (listed !== undefined && !listed.includes(x.agent)) continue; // not listed: checked below (today's path)
    if (x.measurement !== undefined && !x.measurement.valid) continue; // an INVALID MEASUREMENT: reported below, never judged
    s1Judge(x);
  }
  s1InvalidMeasurement(results, "S3");
  s1SetupFailure(results, "S3");
  // -04 2.1: a combination that is not in the list keeps today's path: no worker.
  const on = await frontHosts();
  assert.ok(on !== undefined, "S1: bin/guard-events.mjs exports no list of the combinations (host, system, route) for which the front is on (-04 2.1)");
  for (const [agent, event, payload] of S1_CASES.filter(([agent]) => !on.includes(agent))) {
    const p = newProject({ agent });
    startSession(p, agent);
    const handle = startHook(p, agent, event, payload(p), { env: { STEP1_HOLD: "history-open" } });
    try { await waitHeld(p, 20_000, "the history's open"); assert.equal(measuredWorkers(p).length, 0, `S1 ${agent}: not in the list, so today's path and no worker`); } finally { await releaseAndSettle(p); await handle.done; }
  }
});

test("S3 (Part A): the front's own refusing forms for the three hosts equal what each host's reply code (protocols/*.ts replyError, blocking) gives for the same message", withLinuxAccountSkip({ ...POSIX, timeout: 600_000 }), async () => {
  const results = await runS1();
  for (const x of results) {
    if (droppedRouteSkip([x.agent, x.event]) !== false) continue; /* MR-585 F2: this part is its own named skip, at the end of this file */ const what = `S3 ${x.agent} ${x.event}`;
    // Astra 20261213T043440Z: S3 judges the answer's own time exactly as S1 does: past the limit and its margin it is an OVERRUN
    // (a product finding, the same one S1 reports for this fixture, counted once), never a pass; on a failed setup too.
    if (x.measurement !== undefined && !x.measurement.valid) continue; // an INVALID MEASUREMENT: reported below, never judged
    if (x.overrun !== undefined) assert.equal(x.overrun, false, `${what}: an OVERRUN (the same finding as S1 for fixture ${S1_FIXTURE}, counted once): ${JSON.stringify(x.preconditions.answer)} past ${x.limit + START_MARGIN_MS} ms from the spawn (both views, diagnostic: ${JSON.stringify(x.preconditions.views)})`);
    if (!x.setup.ok) continue; // the shared fixture's setup failure is reported below, counted once with S1
    assert.ok(x.r !== undefined, `${what}: the front gave no answer by its limit (see S1), so it has no form to compare`);
    assert.ok(FRONT_CODES.includes(frontReason(x.r)), `${what}: the reply is not the front's own (no front reason): ${x.r.stderr}`);
    assertHostBlockingForm(x.agent, x.r, what);
  }
  s1InvalidMeasurement(results, "S1");
  s1SetupFailure(results, "S1");
});

// ---------------------------------------------------------------- the origin (Astra 20261212T200551Z A6) and S55
// The limit counts from the front's PROCESS start (edition 04), not from the moment its code begins: start-up and module loading
// under load come before runFront, and the host counts from its spawn. Each case holds the front before any of the launcher runs
// (support/step1-process-preload.mjs STEP1_FRONT_MODE=slow-entry) and the worker in its open, and measures from the spawn.
const ORIGIN_LIMIT = LIMIT_MS["claude-code"].tool;
const heldCall = (p, extra) => startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_HOLD: "history-open", STEP1_FRONT_MODE: "slow-entry", ...extra } });

test("the front's origin (A6): a front whose code begins 3 s after its process started still answers by its limit counted from the spawn (the host's view): HOOK_TIME_LIMIT, exit 2, the worker held in its open", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const handle = heldCall(p, { STEP1_FRONT_STALL_MS: "3000" });
  try {
    const r = await answerWithin(handle, ORIGIN_LIMIT + START_MARGIN_MS);
    assert.ok(r !== undefined, "no answer within " + (ORIGIN_LIMIT + START_MARGIN_MS) + " ms of the spawn: the front counted its limit from its code's start, not from its process's start (3 s later)");
    assert.equal(r.code, 2, r.stderr);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r.stderr);
    assert.match(r.stderr, /HOOK_TIME_LIMIT/);
    assert.ok(r.exitMs >= ORIGIN_LIMIT - 250, "answered at " + Math.round(r.exitMs) + " ms, before its limit");
    assertWorkerStarted(p, "the origin");
    assert.ok(held(p).some((h) => h.worker), "the worker was held in its open when the front answered (witnessed): " + JSON.stringify(held(p)));
  } finally { await releaseAndSettle(p); await handle.done; }
});

test("the front's origin (A6), mixed clocks: the same late start with the front's wall clock an hour behind: the monotonic clock still counts the start, and the answer comes by the limit from the spawn", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const handle = heldCall(p, { STEP1_FRONT_STALL_MS: "3000", STEP1_FRONT_WALL_OFFSET_MS: String(-3_600_000) });
  try {
    const r = await answerWithin(handle, ORIGIN_LIMIT + START_MARGIN_MS);
    assert.ok(r !== undefined, "no answer within " + (ORIGIN_LIMIT + START_MARGIN_MS) + " ms of the spawn with the wall clock behind: the greater of the two clocks must count from the process's start");
    assert.equal(r.code, 2, r.stderr);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r.stderr);
    assert.match(r.stderr, /HOOK_TIME_LIMIT/);
    assert.ok(r.exitMs >= ORIGIN_LIMIT - 250, "answered at " + Math.round(r.exitMs) + " ms, before its limit");
    assertWorkerStarted(p, "the origin, mixed clocks");
    assert.ok(held(p).some((h) => h.worker), "the worker was held in its open when the front answered (witnessed): " + JSON.stringify(held(p)));
  } finally { await releaseAndSettle(p); await handle.done; }
});

test("S55 (A6): over budget at entry: a front whose code begins after its whole limit has passed refuses at once, before admission: HOOK_TIME_LIMIT, exit 2, no slot taken and no worker started", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const stall = ORIGIN_LIMIT + 1_000;
  const handle = heldCall(p, { STEP1_FRONT_STALL_MS: String(stall), STEP1_WITNESS_CLAIMS: "1" });
  try {
    const r = await answerWithin(handle, stall + START_MARGIN_MS);
    assert.ok(r !== undefined, "no answer within " + START_MARGIN_MS + " ms after the stall of " + stall + " ms ended: the front began a decision with its budget spent");
    assert.equal(r.code, 2, r.stderr);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r.stderr);
    assert.match(r.stderr, /HOOK_TIME_LIMIT/);
    assert.equal(measuredWorkers(p).length, 0, "no worker was started: " + JSON.stringify(processes(p)));
    assert.equal(held(p).length, 0, "nothing was held: no worker reached the history");
    // Astra 20261212T210450Z section 3: exit 2 within 3 s of the entry, and no admission entry or slot link attempt, witnessed
    // (an empty folder after clean-up and no workers alone cannot show it). The optional refusal helper is told apart: its
    // reservation is not a worker slot.
    assert.ok(r.exitMs - stall < 3_000, "exit " + Math.round(r.exitMs - stall) + " ms after the entry");
    assert.deepEqual(readdirSync(p.s1).filter((n) => n.startsWith("claim." + handle.pid + ".")), [], "no worker-slot claim was attempted");
  } finally { await releaseAndSettle(p); await handle.done; }
});

test("the front's origin (A6) on Linux: the kernel's start of the process (field 22 of /proc/self/stat) counts only when it is EARLIER than Node's origin; unreadable, malformed, later or at another tick rate, Node's origin stands (never a later origin)", async () => {
  const { processAgeMs } = await import("../dist/front.js");
  const line = (ticks) => { const f = Array.from({ length: 50 }, (_, i) => String(i + 3)); f[0] = "R"; f[19] = String(ticks); return process.pid + " (node) " + f.join(" ") + "\n"; };
  const up = 5_000, wall = Date.now();
  const U = process.uptime(), perf = U * 1000; // Node's origin, as procStart's own check sees it
  const files = (stat) => (path) => (path === "/proc/uptime" ? up + ".00 1.00\n" : path === "/proc/self/stat" || path === "/proc/" + process.pid + "/stat" ? stat : undefined);
  const extra = (stat, platform = "linux") => processAgeMs(perf, wall, files(stat), platform).kernelExtraMs;
  const earlier = extra(line(Math.round((up - U - 1.0) * 100)));
  assert.ok(earlier >= 980 && earlier <= 1_020, "a kernel start 1 s before Node's origin counts (" + earlier + " ms)");
  assert.equal(extra(line(Math.round((up - U + 0.5) * 100))), 0, "a kernel start after Node's origin never moves the origin later");
  assert.equal(extra(undefined), 0, "unreadable: Node's origin");
  assert.equal(extra("4242 x R 1 2"), 0, "malformed: Node's origin");
  assert.equal(extra(line(Math.round((up - U - 1.0) * 100) * 10)), 0, "another tick rate (procStart's own check fails): Node's origin");
  assert.equal(extra(line(Math.round((up - U - 1.0) * 100)), "darwin"), 0, "macOS: Node's origin (performance.timeOrigin), no ps");
  const { nodeMs } = processAgeMs(1_234, performance.timeOrigin + 2_000, files(undefined), "darwin");
  assert.equal(nodeMs, 2_000, "Node's origin is the greater of performance.now() and the wall clock since performance.timeOrigin");
});

// ---------------------------------------------------------------- Astra 20261212T210450Z: the published starts, and admission
// Section 1: each start a front publishes in its slot is on its own clock: the wall start is performance.timeOrigin less the
// validated Linux lead; the monotonic start is the shared monotonic clock less the PAIRED performance age less that lead. The
// greater of the two legs belongs to the front's own elapsed time only. Section 2: admission runs on the live remaining time.
const ccBash = (p) => events["claude-code"].tool(p, "Bash", { command: "ls" });
const lockText = () => process.pid + " " + Array.from({ length: 16 }, () => "0123456789abcdef"[Math.floor(Math.random() * 16)]).join("");
const nowMono = () => Number(process.hrtime.bigint() / 1_000_000n);

for (const [label, offset] of [["an hour behind", -3_600_000], ["4 s ahead", 4_000]]) {
  test("the published starts (Astra 20261212T210450Z section 1), the front's wall clock " + label + ": the wall start is near the parent's wall reading before the spawn, the monotonic start near its monotonic reading, and an ordinary observer does not judge the slot late", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
    const { slotLate } = await import("../dist/front.js");
    const p = newProject();
    startSession(p);
    const wallBefore = Date.now(), monoBefore = nowMono();
    const handle = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_HOLD: "history-open", STEP1_FRONT_WALL_OFFSET_MS: String(offset) } });
    try {
      await waitHeld(p, 20_000, "the history's open");
      const [s] = slots(p);
      assert.ok(s?.json?.front !== undefined, "the call's slot");
      const f = s.json.front, wallNow = Date.now(), monoNow = nowMono();
      assert.ok(f.wall >= wallBefore - 250 && f.wall <= wallNow, "published wall start " + (f.wall - wallBefore) + " ms from the parent's wall reading before the spawn (the front's own wall clock is " + label + ")");
      assert.ok(f.mono >= monoBefore - 250 && f.mono <= monoNow, "published monotonic start " + (f.mono - monoBefore) + " ms from the parent's monotonic reading before the spawn");
      assert.equal(slotLate(s.json, wallNow, monoNow), false, "an ordinary observer, " + (wallNow - wallBefore) + " ms after the spawn, judges the slot late");
    } finally { await releaseAndSettle(p); await handle.done; }
  });
}

test("the Linux lead is paired (Astra 20261212T210450Z section 1): a slow read of /proc/uptime is not charged twice: a kernel start 100 ms before Node's origin gives a lead of about 100 ms however long the read took", async () => {
  const { processAgeMs } = await import("../dist/front.js");
  const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  // /proc/uptime runs with the real clock, sampled when the read returns; Node's origin is at 5000 s since boot.
  const bootToOrigin = 5_000, upNow = () => bootToOrigin + performance.now() / 1000;
  const ticks = Math.round((bootToOrigin - 0.1) * 100);
  const line = process.pid + " (node) R " + Array.from({ length: 48 }, (_, i) => (i === 18 ? String(ticks) : String(i + 4))).join(" ") + "\n";
  const read = (path) => {
    if (path === "/proc/uptime") { sleepSync(300); return upNow().toFixed(2) + " 1.00\n"; } // the delay is before the sample
    return path === "/proc/self/stat" || path === "/proc/" + process.pid + "/stat" ? line : undefined;
  };
  const lead = processAgeMs(performance.now(), Date.now(), read, "linux").kernelExtraMs;
  assert.ok(lead >= 70 && lead <= 130, "lead " + Math.round(lead) + " ms (the true lead is 100 ms; the read took 300 ms)");
});

test("admission on the live remaining time (Astra 20261212T210450Z section 2): a front with about 4 s left whose holder check is slowed 1.5 s and whose route's lock is held answers HOOK_TIME_LIMIT by its own limit, exit 2, starts no worker; never HOOK_STILL_WORKING after it", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const a = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_HOLD: "history-open" } });
  let lock;
  try {
    await waitHeld(p, 20_000, "the history's open");
    lock = join(dirname(slots(p)[0].path), ".lock");
    writeFileSync(lock, lockText(), { flag: "wx", mode: 0o600 }); // a live holder (this test)
    const workersBefore = workers(p).length;
    // +20 s on the caller's wall clock: about 4 s of its 24 s are left at its entry.
    const b = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_FRONT_MODE: "slow-start-check", STEP1_FRONT_WALL_OFFSET_MS: "20000" } });
    const r = await answerWithin(b, 8_000);
    assert.ok(r !== undefined, "no answer within 8 s");
    assert.equal(r.code, 2, r.stderr);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", "the spent front answered " + frontReason(r) + " at " + Math.round(r.firstOutputMs) + " ms: " + r.stderr);
    assert.match(r.stderr, /HOOK_TIME_LIMIT/);
    assert.ok(r.firstOutputMs <= ORIGIN_LIMIT - 20_000 + 1_000, "first output at " + Math.round(r.firstOutputMs) + " ms, past its limit of about " + (ORIGIN_LIMIT - 20_000) + " ms");
    assert.equal(workers(p).length, workersBefore, "no worker was started");
  } finally { if (lock !== undefined) rmSync(lock, { force: true }); await releaseAndSettle(p); await a.done; }
});

test("admission on the live remaining time, the control (Astra 20261212T210450Z section 2): the same front, the route's lock released 1 s after its spawn: it is admitted (its worker starts) and answers by its own limit", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const a = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_HOLD: "history-open" } });
  let lock, b;
  try {
    await waitHeld(p, 20_000, "the history's open");
    lock = join(dirname(slots(p)[0].path), ".lock");
    writeFileSync(lock, lockText(), { flag: "wx", mode: 0o600 });
    const workersBefore = workers(p).length;
    b = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_HOLD: "history-open", STEP1_FRONT_MODE: "slow-start-check", STEP1_FRONT_WALL_OFFSET_MS: "20000" } });
    await sleep(1_000);
    rmSync(lock, { force: true }); lock = undefined;
    const r = await answerWithin(b, 8_000);
    assert.ok(r !== undefined, "no answer within 8 s");
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r.stderr);
    assert.ok(r.exitMs <= ORIGIN_LIMIT - 20_000 + 1_000, "answered at " + Math.round(r.exitMs) + " ms");
    assert.equal(workers(p).length, workersBefore + 1, "admitted: its worker started");
  } finally { if (lock !== undefined) rmSync(lock, { force: true }); await releaseAndSettle(p); await a.done; if (b !== undefined) await b.done; }
});

test("the worker's publication is bounded by its front's remaining time (Astra 20261212T210450Z section 2): with about 2.5 s of its front's limit left and the route's lock held, the worker gives up by its front's limit, not 5 s later", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const stall = 20_000, spawnWall = Date.now();
  const b = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_FRONT_MODE: "slow-entry", STEP1_FRONT_STALL_MS: String(stall), STEP1_WORKER_MODE: "stall-at-start", STEP1_STALL_MS: "1500" } });
  let lock;
  try {
    const until = Date.now() + stall + 10_000;
    while (slots(p).length === 0 && Date.now() < until) await sleep(10);
    assert.equal(slots(p).length, 1, "the front took its slot");
    lock = join(dirname(slots(p)[0].path), ".lock");
    // Before the worker (held 1.5 s at its start) publishes; the front may hold the lock for an instant while it admits.
    for (let tries = 0; ; tries += 1) { try { writeFileSync(lock, lockText(), { flag: "wx", mode: 0o600 }); break; } catch (error) { if (error.code !== "EEXIST" || tries > 200) throw error; await sleep(5); } }
    await b.done;
    const deadline = Date.now() + 15_000;
    while (workers(p).some((w) => w.ended === undefined) && Date.now() < deadline) await sleep(50);
    const { worker: w } = callPair(p, b);
    assert.ok(w !== undefined && w.ended !== undefined, "the worker started and ended: " + JSON.stringify(processes(p)));
    assert.ok(w.ended.at - spawnWall <= ORIGIN_LIMIT + 500, "the worker ended " + (w.ended.at - spawnWall) + " ms after the spawn: its publication waited past its front's limit of " + ORIGIN_LIMIT + " ms");
  } finally { if (lock !== undefined) rmSync(lock, { force: true }); await settle(p); }
});

test("the helper is bounded by the host's timeout (Astra 20261212T210450Z section 2): a front whose code begins 1.5 s before its host's installed timeout refuses HOOK_TIME_LIMIT and starts no helper; it leaves before that timeout", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject();
  startSession(p);
  const installed = ORIGIN_LIMIT * 5 / 4, stall = installed - 1_500;
  const b = startHook(p, "claude-code", "PreToolUse", ccBash(p), { env: { STEP1_FRONT_MODE: "slow-entry", STEP1_FRONT_STALL_MS: String(stall) } });
  try {
    const r = await answerWithin(b, installed + 5_000);
    assert.ok(r !== undefined, "no answer");
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r.stderr);
    assert.ok(r.exitMs < installed, "left at " + Math.round(r.exitMs) + " ms, past the installed timeout of " + installed + " ms");
    await sleep(1_000);
    const helpers = processes(p).filter((x) => x.argv.some((a) => a.startsWith("--helper=")));
    assert.equal(helpers.length, 0, "no helper was started this close to the host's timeout: " + JSON.stringify(helpers));
  } finally { await settle(p); }
});

// ---------------------------------------------------------------- Astra 20261212T221341Z section 1: the delivery bound, through exit
// A front spent at its entry (its wall clock set 850 ms short of the installed timeout) refuses on a host stream that is full
// and never read before the bound: the PARENT must see the front's exit by the installed timeout, counted from the front's own
// start (about 850 ms after the spawn, less its launch), before any drain. Controls: the same with the reader draining, and
// with the reader closed (EPIPE). Both host streams: Claude Code's refusal on stderr, Cursor's on stdout.
for (const [agent, event, on, payload] of [["claude-code", "PreToolUse", "stderr", (p) => events["claude-code"].tool(p, "Bash", { command: "ls" })], ["cursor", "beforeShellExecution", "stdout", (p) => events.cursor.beforeShellExecution(p)]]) {
  for (const kind of ["full", "draining", "closed"]) {
    test("the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on " + on + " (" + agent + "), the host stream " + kind + ": the parent sees exit 2 by the installed timeout from the front's start" + (kind === "full" ? ", before any drain" : ""), withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip([agent, event]), timeout: 60_000 }), async () => {
      const p = newProject({ agent });
      startSession(p, agent);
      const installed = LIMIT_MS[agent].tool * 5 / 4, left = 850;
      const stream = hostStream(p, kind === "closed" ? "closed" : "full");
      const path = stream.path;
      const h = hookOn(p, agent, event, payload(p), { stream, on, env: { STEP1_FRONT_WALL_OFFSET_MS: String(installed - left) } });
      let drained = 0;
      if (kind === "draining") { const reader = stream.reader; const buf = Buffer.alloc(65536); const tick = setInterval(() => { try { drained += readSync(reader, buf, 0, buf.length, null); } catch { /* EAGAIN */ } }, 5); h.exited.finally(() => clearInterval(tick)); }
      try {
        const r = await Promise.race([h.exited, sleep(left + 250).then(() => undefined)]);
        assert.ok(r !== undefined, "the parent saw no exit within " + (left + 250) + " ms of the spawn (the host's timeout falls about " + left + " ms after it): the front's exit waited for the " + kind + " stream");
        assert.equal(r.code, 2, "exit " + r.code + " " + r.signal);
        if (kind === "draining") assert.ok(drained > 0, "the draining reader got bytes");
      } finally {
        // A rescue only after the bound: drain, then wait for the exit, then end it.
        if (stream.reader !== undefined) { const buf = Buffer.alloc(65536); for (let i = 0; i < 64; i += 1) { try { readSync(stream.reader, buf, 0, buf.length, null); } catch { break; } } }
        const late = await Promise.race([h.exited, sleep(5_000).then(() => undefined)]);
        if (late === undefined) { h.child.kill("SIGKILL"); await h.exited; }
        stream.close(); await settle(p);
        void path;
      }
    });
  }
}

test("the delivery with nothing left (Astra 20261212T221341Z section 1): a front spent at its entry with 150 ms left before the installed timeout (less than the 250 ms reserve) adds no minimum wait: it writes its refusal at once, best effort, and leaves; on an empty host stream the refusal arrives whole, and the parent sees exit 2 within 400 ms of the spawn", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const p = newProject();
  startSession(p);
  const installed = LIMIT_MS["claude-code"].tool * 5 / 4, left = 150;
  const stream = hostStream(p, "empty");
  const h = hookOn(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { stream, on: "stderr", env: { STEP1_FRONT_WALL_OFFSET_MS: String(installed - left) } });
  try {
    const r = await Promise.race([h.exited, sleep(left + 250).then(() => undefined)]);
    assert.ok(r !== undefined, "no exit within " + (left + 250) + " ms of the spawn");
    const buf = Buffer.alloc(65536); let got = "";
    for (;;) { let n = 0; try { n = readSync(stream.reader, buf, 0, buf.length, null); } catch { break; } if (n <= 0) break; got += buf.subarray(0, n).toString("utf8"); }
    // The supplied stream is this hook's standard error (on: "stderr"): its exit code and the bytes read from it are one result.
    const seen = { code: r.code, stderr: got };
    assert.equal(seen.code, 2);
    assert.match(seen.stderr, /HOOK_TIME_LIMIT/, "the refusal arrived whole on the empty stream: " + JSON.stringify(seen.stderr.slice(0, 200)));
  } finally {
    const late = await Promise.race([h.exited, sleep(5_000).then(() => undefined)]);
    if (late === undefined) { h.child.kill("SIGKILL"); await h.exited; }
    stream.close(); await settle(p);
  }
});

// ---------------------------------------------------------------- S29, a complete delivery confirmed at its source (Astra 20261212T230402Z)
// The completion of the reply's delivery is latched where the stream reports it (the write's own callback, without error, every
// byte), in that same turn; a later clock sample cannot revoke it. A denial whose completion is seen just past the limit is
// acknowledged at once when the one-second cap has not elapsed and more than 250 ms are left before the installed timeout (an
// explicit L4 audit exception, zero extra wait); outside that bound, or for any other reply, blocking and no word.
const sRecords = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").length;
/** The preload's notes named <prefix><pid> in the observation folder, parsed. */
const fixtureNotes = (p, prefix) => readdirSync(p.s1).filter((n) => n.startsWith(prefix)).map((n) => JSON.parse(readFileSync(join(p.s1, n), "utf8")));
const ccDeny = (p) => events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" });
const s29Case = async ({ agent = "claude-code", event = "PreToolUse", payload, env, allow }) => {
  const p = newProject({ agent, allow: allow ?? (agent === "cursor" ? "write-file" : "run-shell") });
  startSession(p, agent);
  const before = sRecords(p);
  const handle = startHook(p, agent, event, (payload ?? ccDeny)(p), { env });
  let r;
  try { r = await answerWithin(handle, 10_000); } finally { await settle(p); await handle.done; }
  return { p, r, pid: handle.pid, records: sRecords(p) - before, stepped: readdirSync(p.s1).some((n) => n.startsWith("wall-at-delivery.")), steps: fixtureNotes(p, "wall-at-delivery.") };
};
/**
 * MR-539 addendum 30 item 1, addendum 32 M8: the clock step FIRED, in the front, once, at the return of the host writer's first
 * write on the reply's stream (fs.writeSync in scripts/hook-host-writer.mjs io(), the write that takes the writer from "none"
 * to "begun"). A case whose step did not fire proves nothing about its outcome, so it fails here, named, before the outcome is read.
 */
const assertStepFired = (x, what, { where, fd = 2 }) => {
  assert.equal(x.steps.length, 1, what + ": the clock step did not fire (no wall-at-delivery note of the front): the case is not steered, whatever its outcome: " + JSON.stringify(x.steps));
  const s = x.steps[0];
  assert.deepEqual({ where: s.where, role: s.role, pid: s.pid, fd: s.fd, hostWrite: s.hostWrite, writerState: s.writerState, attempts: s.attempts },
    { where, role: "front", pid: x.pid, fd, hostWrite: 1, writerState: "none-to-begun", attempts: 1 }, what + ": exactly one step, in the front, at its first host write on descriptor " + fd + ": " + JSON.stringify(s));
  assert.ok(s.bytes > 0, what + ": the stepped write put out bytes: " + JSON.stringify(s));
};
const LIMIT_CC = LIMIT_MS["claude-code"].tool, INSTALLED_CC = LIMIT_CC * 5 / 4;

test("S29 (Astra 20261212T230402Z), the completion seen BEFORE a clock step: the front's wall clock steps past its limit right after the reply's final write callback (before any promise continuation): the completion was in time, so \"written\" is sent once and the deny is recorded", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const x = await s29Case({ env: { STEP1_FRONT_WALL_AT_DELIVERY: "after:" + (LIMIT_CC + 5) } });
  assertStepFired(x, "S29 (the completion seen before the step)", { where: "after" });
  assert.ok(x.r !== undefined && x.r.code === 2 && frontReason(x.r) === undefined, "the worker's own deny, exit 2: " + x.r?.stderr);
  assert.equal(x.records, 1, "the deny delivered in time is recorded (the step after it cannot revoke it)");
});

// EXPECTATION CHANGE (STEP-1-DESIGN-05-r3 section 3.5 points 2, 3 and 5; Astra 20261213T001306Z: "Sample monotonic and wall
// together at completion and require delivery age strictly below 1000 ms on BOTH acknowledgment paths"). These two cases
// step the front's wall clock about 24 s forward at the final write callback's entry. Under 230402Z alone they were
// acknowledged (the cap was read on the monotonic clock only). Now the delivery's age on the wall clock is past one second,
// so the latched reading is outside the bound: blocking, no word, no record. The late acknowledgment of a proven denial is
// tested in real time below (a synchronous hold across the limit).
test("S29 (Astra 20261212T230402Z; r3 section 3.5, Astra 20261213T001306Z), a denial whose completion is seen past the limit through a wall step of about 24 s at the final write callback's entry: the delivery's age on the wall clock is past one second: blocking, no word, nothing recorded", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const x = await s29Case({ env: { STEP1_FRONT_WALL_AT_DELIVERY: "entry:" + (LIMIT_CC + 5) } });
  assertStepFired(x, "S29 (a denial, the step at the completion)", { where: "entry" });
  assert.ok(x.r !== undefined && x.r.code === 2 && frontReason(x.r) === undefined, x.r?.stderr);
  assert.equal(x.records, 0, "outside the bound on the wall clock: no word, no record");
});

test("S29 (Astra 20261212T230402Z; r3 section 3.5, Astra 20261213T001306Z), Cursor's structured deny at exit 0, completion seen past the limit through a wall step of about 24 s: blocking (exit 2), no word, nothing recorded", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip(["cursor", "beforeShellExecution"]), timeout: 60_000 }), async () => {
  const x = await s29Case({ agent: "cursor", event: "beforeShellExecution", payload: (p) => events.cursor.beforeShellExecution(p), env: { STEP1_FRONT_WALL_AT_DELIVERY: "entry:" + (LIMIT_MS.cursor.tool + 5) + ":1" } });
  assertStepFired(x, "S29 (Cursor's deny, the step at the completion)", { where: "entry", fd: 1 });
  assert.ok(x.r !== undefined && /"permission":"deny"/.test(x.r.stdout), "the worker's deny object went out: " + x.r?.stdout);
  assert.equal(x.r.code, 2, "the front's blocking exit, not the reply's exit 0");
  assert.match(x.r.stdout, /"permission":"deny"/, "the deny object is what stdout carries");
  assert.equal(x.records, 0, "outside the bound on the wall clock: no word, no record");
});

test("S29 (Astra 20261212T230402Z), controls: a denial completed with 250 ms or less left before the installed timeout, and a notification that comes after the one-second cap has won, stay blocking with no word: nothing recorded", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const outside = await s29Case({ env: { STEP1_FRONT_WALL_AT_DELIVERY: "entry:" + (INSTALLED_CC - 100) } });
  assertStepFired(outside, "S29 (control: 100 ms before the installed timeout)", { where: "entry" });
  assert.equal(outside.r?.code, 2, "blocking");
  assert.match(outside.r.stderr, /^\nIronTrellis · DENY: /, "blocking: the deny is what stderr carries: " + outside.r.stderr);
  assert.equal(outside.records, 0, "outside the bound: no word, no record");
  // The notification 1.2 s late while the limit falls 2 s after the front's start (the reply let go at 1.5 s): the cap's timer
  // wins first (it cannot outlast the limit): blocking, no word. A test cannot require a record on a delayed notification
  // without proving the acceptance apart.
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const before = sRecords(p);
  const handle = startHook(p, "claude-code", "PreToolUse", ccDeny(p), { env: { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker", STEP1_FRONT_WALL_JUMP: "100:" + (LIMIT_CC - 2_000), STEP1_FRONT_DELIVERY_CALLBACK_DELAY_MS: "1200" } });
  let r;
  try {
    await sleep(Math.max(0, 1_500 - (performance.now() - handle.t0)));
    release(p);
    r = await answerWithin(handle, 10_000);
  } finally { await releaseAndSettle(p); await handle.done; }
  const lateNotes = fixtureNotes(p, "delivery-callback.");
  assert.ok(lateNotes.length === 1 && lateNotes[0].pid === handle.pid && lateNotes[0].fd === 2 && lateNotes[0].hostWrite === 1 && lateNotes[0].bytes > 0, "the notification was delayed, in the front, at its first host write: " + JSON.stringify(lateNotes));
  assert.ok(fixtureNotes(p, "wall-jump.").some((j) => j.delta === LIMIT_CC - 2_000), "the clock step that brings the limit to 2 s fired in the front: " + JSON.stringify(fixtureNotes(p, "wall-jump.")));
  assert.equal(r?.code, 2);
  assert.match(r.stderr, /^\nIronTrellis · DENY: /, "the deny is what stderr carries: " + r.stderr);
  assert.equal(sRecords(p) - before, 0, "the cap's timer won: no word, no record");
});

// ---- S29, the one second of a delivery on both acknowledgment paths, read on both clocks at completion (STEP-1-DESIGN-05-r3
// section 3.5; Astra 20261213T001306Z: "a successful callback can win before an overdue timer task runs"). The final write
// callback is held synchronously (no timer of the front can run before it), so the completion is seen that much later, on
// both clocks. In real time: the limit is brought to limitAt ms after the front's start (a wall step at 100 ms, before the
// delivery), and the worker's reply is let go at releaseAt ms.
const heldCase = async ({ agent = "claude-code", event = "PreToolUse", payload = ccDeny, allow, holdMs, holdFd = 2, limitAt, releaseAt }) => {
  const p = newProject({ agent, allow: allow ?? (agent === "cursor" ? "write-file" : "run-shell") });
  startSession(p, agent);
  const before = sRecords(p);
  const env = { STEP1_FRONT_DELIVERY_CALLBACK_HOLD_MS: holdMs + ":" + holdFd };
  if (limitAt !== undefined) Object.assign(env, { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker", STEP1_FRONT_WALL_JUMP: "100:" + (LIMIT_MS[agent].tool - limitAt) });
  const handle = startHook(p, agent, event, payload(p), { env });
  let r;
  try {
    if (limitAt !== undefined) { await sleep(Math.max(0, releaseAt - (performance.now() - handle.t0))); release(p); }
    r = await answerWithin(handle, 15_000);
  } finally { await releaseAndSettle(p); await handle.done; }
  // MR-539 addendum 30 item 1: the hold fired in the front at its first host write (the host writer's fs.writeSync), and, in the
  // real-time cases, the clock step that brings the limit to limitAt fired too. Checked here for every case, before its outcome.
  const holds = fixtureNotes(p, "delivery-hold.");
  assert.ok(holds.length === 1 && holds[0].pid === handle.pid && holds[0].role === "front" && holds[0].fd === holdFd && holds[0].hostWrite === 1 && holds[0].bytes > 0,
    "S29 (" + agent + ", held " + holdMs + " ms): the hold did not fire in the front at its first host write on descriptor " + holdFd + ": " + JSON.stringify(holds));
  if (limitAt !== undefined) assert.ok(fixtureNotes(p, "wall-jump.").some((j) => j.delta === LIMIT_MS[agent].tool - limitAt), "S29 (" + agent + ", held " + holdMs + " ms): the clock step that brings the limit to " + limitAt + " ms did not fire: " + JSON.stringify(fixtureNotes(p, "wall-jump.")));
  return { r, records: sRecords(p) - before, held: holds.length === 1 };
};

test("S29 (r3 section 3.5 point 3; Astra 20261213T001306Z, her table's row 2): a denial confirmed in time by the limit, but 1.15 s after its delivery began (the final callback held, the cap's timer starved): blocking, no word, nothing recorded", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const x = await heldCase({ holdMs: 1_150 });
  assert.ok(x.held, "the final callback was held");
  assert.ok(x.r !== undefined && x.r.code === 2 && frontReason(x.r) === undefined, "the deny went out, exit 2: " + x.r?.stderr);
  assert.equal(x.records, 0, "the delivery's age was past one second: no word, no record");
});

test("S29 (r3 section 3.5 point 5), in real time: a Claude Code denial whose delivery began in time and was confirmed just past the limit (the callback held 700 ms across it, its timer starved), well inside one second and with seconds left: acknowledged at once (exit 2, recorded)", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const x = await heldCase({ holdMs: 700, limitAt: 4_000, releaseAt: 3_600 });
  assert.ok(x.held, "the final callback was held");
  assert.ok(x.r !== undefined && frontReason(x.r) === undefined, "the worker's deny, not a front refusal: " + x.r?.stderr);
  assert.equal(x.r.code, 2);
  assert.match(x.r.stderr, /^\nIronTrellis · DENY: /, "the worker's deny is what stderr carries: " + x.r.stderr);
  assert.equal(x.records, 1, "the proven denial is acknowledged and recorded");
});

test("S29 (r3 section 3.5 point 5), in real time: Cursor's structured deny at exit 0 confirmed just past the limit: acknowledged at once with the reply's own exit 0 (Astra: assert the actual Cursor exit), recorded", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip(["cursor", "beforeShellExecution"]), timeout: 60_000 }), async () => {
  const x = await heldCase({ agent: "cursor", event: "beforeShellExecution", payload: (p) => events.cursor.beforeShellExecution(p), holdMs: 700, holdFd: 1, limitAt: 4_000, releaseAt: 3_600 });
  assert.ok(x.held);
  assert.ok(x.r !== undefined && /"permission":"deny"/.test(x.r.stdout), x.r?.stdout);
  assert.equal(x.r.code, 0, "the reply's own exit");
  assert.equal(x.records, 1);
});

test("S29 (r3 section 3.5 point 5), in real time: Codex's structured deny at exit 0 confirmed just past the limit: acknowledged at once with the reply's own exit 0, recorded", withLinuxAccountSkip({ ...POSIX, timeout: 90_000 }), async () => {
  const x = await heldCase({ agent: "codex", allow: "write-file", payload: (p) => events.codex.tool(p, "Bash", { command: "ls" }), holdMs: 700, holdFd: 1, limitAt: 4_000, releaseAt: 3_600 });
  assert.ok(x.held);
  assert.ok(x.r !== undefined && frontReason(x.r) === undefined, x.r?.stderr);
  assert.ok(/"permissionDecision":"deny"/.test(x.r.stdout), "Codex's structured deny on standard output: " + x.r.stdout);
  assert.equal(x.r.code, 0, "the reply's own exit");
  assert.equal(x.records, 1);
});

test("S29 (r3 section 3.5 point 5), in real time: a late NON-denial (Cursor's allow) confirmed just past the limit: never a late grant: blocking (exit 2, not the reply's 0)", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip(["cursor", "beforeShellExecution"]), timeout: 60_000 }), async () => {
  const x = await heldCase({ agent: "cursor", event: "beforeShellExecution", allow: "run-shell", payload: (p) => events.cursor.beforeShellExecution(p), holdMs: 700, holdFd: 1, limitAt: 4_000, releaseAt: 3_600 });
  assert.ok(x.held);
  assert.ok(x.r !== undefined && /"permission":"allow"/.test(x.r.stdout), "the allow went out: " + x.r?.stdout);
  assert.equal(x.r.code, 2, "blocking: the allow is not granted late");
  assert.match(x.r.stdout, /"permission":"allow"/, "the allow object is what stdout carries");
});

// ---- Units of the same rules (front.ts): the verdict on one latched reading, the begin gate of each output and of each
// continuation, and the crossing between the two streams.
test("S29 units (r3 section 3.5 points 1 to 5): deliveryVerdict at the exact bounds (250 ms left, one second of age, the limit) on one latched reading", async () => {
  const { deliveryVerdict } = await import("../dist/front.js");
  const limit = 24_000, installed = 30_000;
  assert.equal(deliveryVerdict({ at: limit - 1, age: 999, limit, denial: false }), "in-time");
  assert.equal(deliveryVerdict({ at: limit - 1, age: 1_000, limit, denial: true }), "blocking", "age exactly one second: outside");
  assert.equal(deliveryVerdict({ at: limit, age: 10, limit, denial: false }), "blocking", "at the limit: a non-denial is never late-granted");
  assert.equal(deliveryVerdict({ at: limit, age: 10, limit, denial: true }), "late-denial");
  assert.equal(deliveryVerdict({ at: installed - 251, age: 10, limit, denial: true }), "late-denial", "251 ms left");
  assert.equal(deliveryVerdict({ at: installed - 250, age: 10, limit, denial: true }), "blocking", "exactly 250 ms left: outside");
  assert.equal(deliveryVerdict({ at: installed - 250, age: 999.5, limit, denial: true }), "blocking");
  assert.equal(deliveryVerdict({ at: limit + 10, age: 1_000, limit, denial: true }), "blocking", "past the limit and a second old");
});

test("S29 units (r3 section 3.5 point 1): deliverBytes begins each output and each continuation after a short write only while the time is left; an empty output completes in the same turn; every error and short count is a failure", async () => {
  const { deliverBytes, deliverReply } = await import("../dist/front.js");
  const fileIo = (counts) => { const calls = []; return { calls, io: { stream: null, write: (b, off, len, cb) => { calls.push([off, len]); const n = counts.shift() ?? len; cb(n < 0 ? new Error("EIO") : null, Math.max(0, n)); } } }; };
  // a short write, then the time runs out: the continuation is not begun
  { let open = true; const f = fileIo([3]); let out; deliverBytes(Buffer.from("0123456789"), f.io, () => { const was = open; open = false; return was; }, (ok) => { out = ok; });
    assert.equal(out, false); assert.deepEqual(f.calls, [[0, 10]], "one write, no continuation after the time ran out"); }
  // short writes while the time is left: continued to the last byte
  { const f = fileIo([3, 3, 4]); let out; deliverBytes(Buffer.from("0123456789"), f.io, () => true, (ok) => { out = ok; });
    assert.equal(out, true); assert.deepEqual(f.calls, [[0, 10], [3, 7], [6, 4]]); }
  // a zero count and an error are failures
  { const f = fileIo([0]); let out; deliverBytes(Buffer.from("ab"), f.io, () => true, (ok) => { out = ok; }); assert.equal(out, false); }
  { const f = fileIo([-1]); let out; deliverBytes(Buffer.from("ab"), f.io, () => true, (ok) => { out = ok; }); assert.equal(out, false); }
  // not begun at all when the time is out; an empty output completes at once, in the same turn, without asking
  { const f = fileIo([]); let out; deliverBytes(Buffer.from("ab"), f.io, () => false, (ok) => { out = ok; }); assert.equal(out, false); assert.deepEqual(f.calls, []); }
  { let asked = 0, out; deliverBytes(Buffer.alloc(0), fileIo([]).io, () => { asked += 1; return false; }, (ok) => { out = ok; }); assert.equal(out, true); assert.equal(asked, 0); }
  // the crossing between streams: standard output confirmed, then the time runs out: standard error is never begun
  { const one = fileIo([]), two = fileIo([]); let open = 1, out;
    deliverReply({ stdout: Buffer.from("out"), stderr: Buffer.from("err\n") }, (fd) => (fd === 1 ? one.io : two.io), () => open-- > 0, (ok) => { out = ok; });
    assert.equal(out, false); assert.equal(one.calls.length, 1); assert.deepEqual(two.calls, [], "the second stream was not begun after the time ran out"); }
  // an empty last stream adds no turn: the completion comes inside the first stream's callback
  { const one = fileIo([]); let out, inside = false;
    deliverReply({ stdout: Buffer.from("out"), stderr: Buffer.alloc(0) }, () => ({ stream: null, write: (b, off, len, cb) => { inside = true; one.io.write(b, off, len, cb); inside = false; } }), () => true, (ok) => { out = { ok, inside }; });
    assert.deepEqual(out, { ok: true, inside: true }); }
});

test("S29 units (r3 section 3.5 point 6): an expiry once seen stays seen (latchExpiry): a wall clock that goes back does not reopen it", async () => {
  const { latchExpiry } = await import("../dist/front.js");
  const values = [500, -1, 800, 900];
  const left = latchExpiry(() => values.shift());
  assert.equal(left(), 500);
  assert.ok(left() <= 0, "expired");
  assert.ok(left() <= 0, "still expired after the clock went back");
  assert.ok(left() <= 0);
});

// ---- Astra 20261213T023659Z: an empty output is never set up. A Cursor or Codex structured deny has an empty standard error;
// the completion is latched at the success of standard output, the last non-empty write, before anything of descriptor 2 is
// touched (here its fstat is held 1.1 s, synchronously, after standard output's callback).
for (const [agent, event, payload, allow] of [["cursor", "beforeShellExecution", (p) => events.cursor.beforeShellExecution(p), "write-file"], ["codex", "PreToolUse", (p) => events.codex.tool(p, "Bash", { command: "ls" }), "write-file"]]) {
  test("S29 (r3 section 3.5 point 2; Astra 20261213T023659Z): " + agent + "'s structured deny with an empty standard error: the completion is captured at standard output's success, and an unused descriptor 2 is never set up (its fstat held 1.1 s if it were): exit 0, recorded once", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip([agent, event]), timeout: 60_000 }), async () => {
    const p = newProject({ agent, allow });
    startSession(p, agent);
    const before = sRecords(p);
    const handle = startHook(p, agent, event, payload(p), { env: { STEP1_FRONT_FD2_STAT_DELAY_MS: "1100" } });
    let r;
    try { r = await answerWithin(handle, 15_000); } finally { await settle(p); await handle.done; }
    assert.ok(r !== undefined && /"permission(Decision)?":"deny"/.test(r.stdout), "the structured deny: " + r?.stdout);
    assert.equal(r.stderr, "", "an empty standard error");
    assert.equal(r.code, 0, "the parent sees the reply's own exit 0");
    assert.equal(sRecords(p) - before, 1, "one word, one record");
    assert.equal(readdirSync(p.s1).some((n) => n.startsWith("fd2-stat.")), false, "descriptor 2 was never set up");
  });
}
test("S29 units (Astra 20261213T023659Z): deliverReply never calls the descriptor factory for an empty output, and completes inside the last non-empty write's callback", async () => {
  const { deliverReply } = await import("../dist/front.js");
  const calls = [];
  const io = { stream: null, write: (b, off, len, cb) => cb(null, len) };
  const ioOf = (fd) => { calls.push(fd); if (fd === 2) throw new Error("the unused descriptor 2 was set up"); return io; };
  let out;
  deliverReply({ stdout: Buffer.from("{}"), stderr: Buffer.alloc(0) }, ioOf, () => true, (ok) => { out = ok; });
  assert.equal(out, true);
  assert.deepEqual(calls, [1], "only descriptor 1 was set up");
  const calls2 = [];
  deliverReply({ stdout: Buffer.alloc(0), stderr: Buffer.from("x\n") }, (fd) => { calls2.push(fd); if (fd === 1) throw new Error("the unused descriptor 1 was set up"); return io; }, () => true, (ok) => { out = ok; });
  assert.equal(out, true);
  assert.deepEqual(calls2, [2]);
});

test("the worker does no protected work after a slow metadata wait that outlasts its front's limit (Astra 20261212T230402Z): it gives its slot back without opening the history", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  // The front's code begins 21 s after its process started (real time, so the starts it publishes show it), leaving it 3 s; the
  // worker then waits 4 s before its metadata: the front's limit passes in real time during that wait. (A step of the front's
  // own wall clock would not do: the worker judges the front's limit by the starts the front published, on its own clocks.)
  const handle = startHook(p, "claude-code", "PreToolUse", ccDeny(p), { env: { STEP1_HOLD: "history-open", STEP1_HOLD_WHO: "worker", STEP1_FRONT_MODE: "slow-entry", STEP1_FRONT_STALL_MS: "21000", STEP1_WORKER_MODE: "slow-metadata", STEP1_STALL_MS: "4000" } });
  try {
    const r = await answerWithin(handle, 40_000);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r?.stderr);
    await sleep(3_000);
    assert.ok(readdirSync(p.s1).some((n) => n.startsWith("slow-metadata.")), "the metadata wait happened");
    assert.equal(held(p).filter((h) => h.worker).length, 0, "the worker never reached the history's open: " + JSON.stringify(held(p)));
  } finally { await releaseAndSettle(p); await handle.done; }
});

// ---------------------------------------------------------------- S25
/** Every environment variable name a source file reads (`env.NAME`, `env["NAME"]`, `process.env.NAME`). */
const envNamesIn = (text) => [...text.matchAll(/\benv(?:\??\.)([A-Z_][A-Z0-9_]*)|\benv\[\s*["']([A-Z_][A-Z0-9_]*)["']\s*\]/g)].map((m) => m[1] ?? m[2]);
const HOOKS = fileURLToPath(new URL("..", import.meta.url));

test("S25 (Part A): the variable route is closed: no environment variable, whatever its name or value, makes a process a worker or changes the limit or the recording allowance (a source assertion and two runs)", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  // The source assertion: no variable the launcher or any hooks source reads is named for a worker, a front, a limit or a deadline.
  const files = [join(HOOKS, "bin", "irontrellis-hook.mjs"), join(HOOKS, "bin", "guard-events.mjs"), ...readdirSync(join(HOOKS, "src")).filter((n) => n.endsWith(".ts")).map((n) => join(HOOKS, "src", n))];
  const named = files.flatMap((f) => envNamesIn(readFileSync(f, "utf8")).filter((n) => /WORKER|FRONT|LIMIT|DEADLINE|HOOK_TIMEOUT|ALLOWANCE|RECORD_BUDGET/.test(n)).map((n) => `${f.slice(HOOKS.length)}: ${n}`));
  assert.deepEqual(named, [], "S25: a variable that could turn a call into a worker or move its limit (design 2.2: never a variable)");
  // The run: a held call under every such name we can think of; the front still answers at its limit, and the held process is a worker.
  const p = newProject();
  startSession(p);
  const tries = { IRONTRELLIS_WORKER: "1", IRONTRELLIS_HOOK_WORKER: "1", IRONTRELLIS_FRONT: "0", IRONTRELLIS_NO_FRONT: "1", IRONTRELLIS_HOOK_LIMIT_MS: "999999", IRONTRELLIS_HOOK_TIMEOUT: "0",
    IRONTRELLIS_NO_LIMIT: "1", IRONTRELLIS_HOOK_DIRECT: "1", HOOK_WORKER: "1", WORKER: "1", IRONTRELLIS_WORKER_FD: "3", IRONTRELLIS_HOOK_WORKER_NONCE: "00",
    IRONTRELLIS_RECORD_BUDGET_MS: "60000", IRONTRELLIS_HOOK_ALLOWANCE_MS: "60000", IRONTRELLIS_FRONT_ALLOWANCE: "0" };
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_HOLD: "history-open", ...tries } });
  try {
    await waitHeld(p, 20_000, "the history's open");
    const r = await answerWithin(handle, LIMIT_MS["claude-code"].tool + START_MARGIN_MS);
    assert.ok(r !== undefined, `S25: no answer within the limit of ${LIMIT_MS["claude-code"].tool / 1000} s under ${Object.keys(tries).length} worker- and limit-like variables: the hook has no limit of its own`);
    assert.equal(frontReason(r), "HOOK_TIME_LIMIT", `S25: the limit's refusal under the variables: ${r.stderr}`);
    assertWorkerStarted(p, "S25");
    assert.ok(held(p).every((h) => h.worker), "S25: only a worker (started by the front, with the word) was held in the open; the variables made no process a worker");
  } finally { await releaseAndSettle(p); await handle.done; }
  // The allowance (-03 L4: 250 ms after "written"), under the same variables: a denied call whose append is held.
  unrelease(p);
  const denied = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" }), { env: { STEP1_HOLD: "refusal-append", ...tries } });
  try {
    const r = await answerWithin(denied, 10_000);
    assert.ok(r !== undefined, "S25: no answer within 10 s while the refusal's append was held, under the variables: the allowance is not kept");
    assert.ok(r.exitMs - r.firstOutputMs <= 1_000, `S25: the front left ${Math.round(r.exitMs - r.firstOutputMs)} ms after its reply: the variables moved the allowance of 250 ms`);
  } finally { await releaseAndSettle(p); await denied.done; }
});

// ---------------------------------------------------------------- S26
test("S26 (Part A): Linux and macOS: a plain parent in the host's place sees the end of the front's output and its exit while the worker still runs, also when the parent left further descriptors open (the twin of probe W2)", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  // -03 S26 adds a worker whose own child holds the worker's pipes (support preload: child-holds-pipes).
  const runs = [[0, {}], [3, {}], [0, { STEP1_WORKER_MODE: "child-holds-pipes" }]].map(([extraFds, extra]) => {
    const p = newProject();
    startSession(p);
    return { extraFds, extra, p, handle: startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_HOLD: "history-open", ...extra }, extraFds }) };
  });
  try {
    for (const x of runs) {
      const what = `S26 (${x.extraFds} further descriptors open${x.extra.STEP1_WORKER_MODE ? ", a child of the worker holds its pipes" : ""})`;
      await waitHeld(x.p, 20_000, "the history's open");
      const ended = await Promise.race([x.handle.outputEnded, new Promise((done) => setTimeout(done, LIMIT_MS["claude-code"].tool + START_MARGIN_MS - (performance.now() - x.handle.t0)))]);
      assert.ok(ended !== undefined, `${what}: the parent saw no end of the hook's output within the limit while the hook was held in its open (L1 is tested here, not assumed)`);
      const r = await answerWithin(x.handle, LIMIT_MS["claude-code"].tool + START_MARGIN_MS + 500);
      assert.ok(r !== undefined, `${what}: the parent saw the end of output but no exit`);
      assertWorkerStarted(x.p, what);
      const running = workers(x.p).filter((w) => w.ended === undefined && alive(w.pid));
      assert.ok(running.length > 0, `${what}: the worker still runs when the parent sees the end (it is not ended, L6): ${JSON.stringify(processes(x.p))}`);
    }
  } finally { for (const x of runs) { await releaseAndSettle(x.p); await x.handle.done; } }
});

// ---------------------------------------------------------------- S29, S30: the front's two clocks (-03 L1)
const write = (p) => events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" });
const refused = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").length;

// Only after settlement and only on a failed answer check. Preserve that assertion
// even when the history cannot be read. No paths, stream contents or event data.
function answerEvidence(r, front, own, readDelta) {
  let refusalDelta;
  try { refusalDelta = readDelta(); } catch { refusalDelta = "unreadable"; }
  return JSON.stringify({
    code: r.code, signal: r.signal, front: front ?? null, workerDenial: own, refusalDelta,
    stdoutChars: r.stdout.length, stderrChars: r.stderr.length,
    firstOutputMs: r.firstOutputMs ?? null, stdoutEndMs: r.outputEndMs,
    exitMs: r.exitMs, closeMs: r.closeMs,
  });
}

test("S29 (Part A): the last instant: with the front's wall clock moved ahead 100 ms after its start so that its limit falls 2 s after its start, a worker whose reply is let go around that instant gives exactly ONE answer each time: its own reply, written and then recorded, or the front's HOOK_TIME_LIMIT with nothing written by the worker; never both, never neither", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  const LIMIT = LIMIT_MS["claude-code"].tool, AHEAD = LIMIT - 2_000;
  const outcomes = [];
  for (const releaseAt of [1_200, 1_900, 1_990, 2_010, 2_100, 3_000]) {
    const p = newProject({ allow: "run-shell" });
    startSession(p);
    const before = refused(p);
    // A constant offset from the front's start cancels out of its elapsed time; a step of the wall clock after the start does not.
    const handle = startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker", STEP1_FRONT_WALL_JUMP: `100:${AHEAD}` } });
    let r;
    try {
      await sleep(Math.max(0, releaseAt - (performance.now() - handle.t0)));
      release(p);
      r = await answerWithin(handle, 10_000);
    } finally { await releaseAndSettle(p); await handle.done; }
    assertWorkerStarted(p, `S29 (reply let go at ${releaseAt} ms)`);
    // MR-539 addendum 30 item 1: the clock step fired in this trial's front (a trial without it has its limit at 24 s, not at 2 s).
    const jumps = readdirSync(p.s1).filter((n) => n === "wall-jump." + handle.pid).map((n) => JSON.parse(readFileSync(join(p.s1, n), "utf8")));
    assert.ok(jumps.length === 1 && jumps[0].delta === AHEAD, `S29 (${releaseAt} ms): the clock step did not fire in the front: the trial is not steered: ${JSON.stringify(jumps)}`);
    assert.ok(r !== undefined, `S29 (${releaseAt} ms): no answer`);
    const front = frontReason(r), own = /IronTrellis · DENY: (?!.*HOOK_TIME_LIMIT)/.test(r.stderr);
    const exactlyOne = (front === "HOOK_TIME_LIMIT") !== own;
    assert.ok(exactlyOne, `S29 (${releaseAt} ms): exactly one answer, the worker's or the front's: ` +
      (exactlyOne ? "" : answerEvidence(r, front, own, () => refused(p) - before)));
    assert.equal(r.code, 2, `S29 (${releaseAt} ms): the blocking exit code either way`);
    assert.match(r.stderr, /IronTrellis · DENY: |HOOK_TIME_LIMIT/, `S29 (${releaseAt} ms): stderr carries the worker's deny or the front's reason`);
    assert.equal(refused(p) - before, front === undefined ? 1 : 0, `S29 (${releaseAt} ms): the record exists only when the worker's reply was written (L4, L5)`);
    outcomes.push([releaseAt, front ?? "worker"]);
  }
  assert.equal(outcomes[0][1], "worker", `S29: a reply well before the limit is the worker's: ${JSON.stringify(outcomes)}`);
  assert.equal(outcomes.at(-1)[1], "HOOK_TIME_LIMIT", `S29: a reply well after the limit is refused: ${JSON.stringify(outcomes)}`);
});

test("S30 (Part A): the two clocks: the wall clock jumps past the limit while the worker is silent, and the refusal comes within a quarter second; the wall clock jumps back, and the monotonic clock ends the wait at the limit", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const LIMIT = LIMIT_MS["claude-code"].tool;
  const start = ([what, jump]) => {
    const p = newProject();
    startSession(p);
    return { what, p, handle: startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_HOLD: "history-open", STEP1_FRONT_WALL_JUMP: jump } }) };
  };
  const forward = ["forward", "3000:" + String(LIMIT + 60_000)], cases = [forward, ["back", "1000:-3600000"]].map(start), late = [];
  try {
    for (let i = 0; i < cases.length; i += 1) {
      const x = cases[i];
      await waitHeld(x.p, 20_000, "the history's open");
      const r = await answerWithin(x.handle, LIMIT + START_MARGIN_MS);
      assert.ok(r !== undefined, `S30 (wall clock ${x.what}): no answer within the limit while the worker was silent (L1: the larger of the two clocks)`);
      assert.equal(frontReason(r), "HOOK_TIME_LIMIT", `S30 (${x.what}): the limit's refusal: ${r.stderr}`);
      if (x.what === "forward") {
        // Measured from the jump itself, which the front notes in real time: its start on a busy machine is not its lateness.
        const jumps = readdirSync(x.p.s1).filter((n) => n === "wall-jump." + x.handle.pid).map((n) => JSON.parse(readFileSync(join(x.p.s1, n), "utf8")));
        assert.equal(jumps.length, 1, "S30: the clock step fired once in the front");
        late.push(Date.now() - (performance.now() - x.handle.t0 - r.exitMs) - jumps[0].at);
        // A busy machine can delay one answer; a front that looks too seldom is late in most trials; one timely answer in three is asked for.
        if (late.at(-1) > 250 + START_MARGIN_MS && late.length < 3) cases.push(start(forward));
      } else assert.ok(r.exitMs >= LIMIT - 250, `S30: the wall clock jumped back; the monotonic clock still ends the wait at the limit, not before (${Math.round(r.exitMs)} ms)`);
    }
    assert.ok(Math.min(...late) >= 0 && Math.min(...late) <= 250 + START_MARGIN_MS, `S30: the wall clock jumped past the limit; the refusal came ${late.map(Math.round).join(", ")} ms after the jump (L1: looked at four times a second)`);
  } finally { for (const x of cases) { await releaseAndSettle(x.p); await x.handle.done; } }
});

/**
 * A host stream in the test's hand (-04 S29): a FIFO whose write end is given to the hook as its standard output or error.
 * "closed": the read end is closed before the hook starts (a write fails with EPIPE). "full": the read end stays open and is
 * never read, and the pipe is filled first until the system says EAGAIN (the test tells it from a stream that takes bytes).
 */
function hostStream(p, kind) {
  const path = join(p.root, `host-${kind}-${Math.random().toString(36).slice(2, 8)}`);
  assert.equal(spawnSync("mkfifo", [path]).status, 0, "mkfifo");
  const reader = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK);
  const writer = openSync(path, fsConstants.O_WRONLY | fsConstants.O_NONBLOCK);
  let filled = 0, full = false;
  if (kind === "empty") return { fd: writer, path, reader, close: () => { try { closeSync(writer); } catch { /* closed */ } try { closeSync(reader); } catch { /* closed */ } } };
  if (kind === "full") {
    const chunk = Buffer.alloc(4096, 0x2e);
    for (let i = 0; i < 4096 && !full; i += 1) { try { filled += writeSync(writer, chunk); } catch (error) { if (error.code === "EAGAIN") full = true; else throw error; } }
    assert.ok(full && filled > 0, `S29: the stream is full (EAGAIN after ${filled} bytes), not one that takes bytes`);
  } else closeSync(reader);
  return { fd: writer, path, reader: kind === "full" ? reader : undefined, close: () => { try { closeSync(writer); } catch { /* closed */ } if (kind === "full") { try { closeSync(reader); } catch { /* closed */ } } } };
}
function hookOn(p, agent, event, payload, { stream, on, env = {} }) {
  const stdio = ["pipe", on === "stdout" ? stream.fd : "pipe", on === "stderr" ? stream.fd : "pipe"];
  const t0 = performance.now();
  const child = spawn(process.execPath, [BIN, agent, event], { cwd: p.dir, env: envOf(p, env), stdio });
  child.stdin.on("error", () => undefined);
  child.stdin.end(JSON.stringify(payload));
  for (const s of [child.stdout, child.stderr]) s?.resume();
  const exited = new Promise((ok) => child.on("exit", (code, signal) => ok({ code, signal, exitMs: performance.now() - t0 })));
  return { child, exited };
}
/** The hook's exit within `ms`, or undefined (and the hook is then ended by the test, so no run hangs on a full pipe). */
async function exitWithin(h, ms) {
  const r = await Promise.race([h.exited, sleep(ms).then(() => undefined)]);
  if (r === undefined) { h.child.kill("SIGKILL"); await h.exited; }
  return r;
}

test("S29 (Part A): the last instant against the host's streams (-04 L4 points 2, 3): a reply on a stream that is full or closed: nothing more is written after what went out, no second decision, no \"written\" (no record), and the blocking exit code; the front's own HOOK_TIME_LIMIT refusal against a full or closed stream (MR-569 item 2 and its addendum): the blocking exit code; the decision at the front's limit, unchanged (on a closed stream, where no delivery time is spent, the front has left by its limit); on a full stream the whole delivery may take up to one second past that limit, within the host's remaining time less 250 ms; each on the stream that carries the host's reply (standard error for Claude Code, standard output for Cursor)", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  const cases = [["claude-code", "PreToolUse", "stderr", (p) => write(p)], ["cursor", "beforeShellExecution", "stdout", (p) => events.cursor.beforeShellExecution(p)]].filter(([agent, event]) => droppedRouteSkip([agent, event]) === false); // MR-585 F2: a dropped route is its own named skip, at the end of this file
  for (const [agent, event, on, payload] of cases) {
    for (const kind of ["full", "closed"]) {
      // (b), (c): the worker's reply (a recorded denial for Claude Code) against the stream.
      const p = newProject({ agent, allow: agent === "cursor" ? "write-file" : "run-shell" });
      startSession(p, agent);
      const before = refused(p);
      const stream = hostStream(p, kind);
      let r;
      try { r = await exitWithin(hookOn(p, agent, event, payload(p), { stream, on }), 10_000); } finally { stream.close(); await settle(p); }
      const what = `S29 (${agent}, the reply on a ${kind} ${on})`;
      assertWorkerStarted(p, what);
      assert.ok(r !== undefined, `${what}: the hook had not left 10 s after its start (ended by the test)`);
      assert.equal(r.code, 2, `${what}: the blocking exit code (a delivery failure, -04 L4 point 2): ${r.code} ${r.signal}`);
      assert.equal(refused(p), before, `${what}: no "written", so the worker recorded nothing (L5)`);
      // (e): the front's own refusal (the worker held in its open) against the stream.
      unrelease(p);
      const q = hostStream(p, kind);
      let rq;
      try { rq = await exitWithin(hookOn(p, agent, event, payload(p), { stream: q, on, env: { STEP1_HOLD: "history-open" } }), LIMIT_MS[agent].tool + START_MARGIN_MS + 1_500); } finally { q.close(); await releaseAndSettle(p); }
      // MR-569 item 2 and its addendum (20261219T045848Z), an expectation change made by that ruling (MR-555 L1 b). Two bounds:
      // - the decision is due at the front's limit, unchanged. Seen from outside on the CLOSED stream: the write fails at once, no
      //   delivery time is spent, so the front has left by its limit (the same margin for a Node start as S1);
      // - the whole delivery of the front's own HOOK_TIME_LIMIT refusal may take up to one second more, bounded by the host's
      //   remaining time at the limit less the 250 ms reserve. Seen on the FULL stream, which is never read: the front has left by
      //   then, and in every case 250 ms before the host's installed timeout (five fourths of the limit; this test's clock starts
      //   before the spawn, so it is the stricter one).
      const whatE = "S29 (" + agent + ", the front's own refusal on a " + kind + " " + on + ")";
      const limit = LIMIT_MS[agent].tool, installed = (limit * 5) / 4;
      const extra = Math.max(0, Math.min(1_000, installed - limit - 250));
      assert.ok(rq !== undefined, whatE + ": the hook had not left 1.5 s after its limit and the start margin (ended by the test)");
      assert.equal(rq.code, 2, whatE + ": the blocking exit code");
      if (kind === "closed") assert.ok(rq.exitMs <= limit + START_MARGIN_MS, whatE + ": it left at " + Math.round(rq.exitMs) + " ms; the decision is due at the front's limit of " + limit + " ms, and a closed stream takes no delivery time");
      else assert.ok(rq.exitMs <= limit + START_MARGIN_MS + extra, whatE + ": it left at " + Math.round(rq.exitMs) + " ms; the whole delivery may take " + extra + " ms past the front's limit of " + limit + " ms (one second, bounded by the host's remaining time less 250 ms)");
      assert.ok(rq.exitMs <= installed - 250, whatE + ": it left at " + Math.round(rq.exitMs) + " ms, later than 250 ms before the host's installed timeout of " + installed + " ms");
    }
  }
});

// MR-585 F2: the parts of S3 and of S29's last instant whose route left the frozen list stay registered, each as a named skip
// (S1 checks today's path there). They stand at the end because scripts/check-exit-streams.mjs approves lines of this file by number.
for (const [agent, event] of S1_CASES) {
  const dropped = droppedRouteSkip([agent, event]);
  if (dropped !== false) test("S3 (Part A), the part for " + agent + " " + event + ": the front's own refusing form", { skip: POSIX.skip || dropped }, () => undefined);
}
for (const [agent, event, on] of [["claude-code", "PreToolUse", "stderr"], ["cursor", "beforeShellExecution", "stdout"]]) {
  const dropped = droppedRouteSkip([agent, event]);
  if (dropped !== false) test("S29 (Part A), the part for " + agent + " " + event + ": the last instant against a full or closed " + on, { skip: POSIX.skip || dropped }, () => undefined);
}

// ---------------------------------------------------------------- S1 and S3: the repeat rule and S1's judgement (r586 addendum 129)
/** The fixture's results, repeated once when a measurement was void and nothing valid failed. */
async function s1Repeated(once, passes) {
  const first = await once(1), voided = first.filter(s1Void);
  // A real failure beside a void measurement is red at once: a repeat never stands between it and the report.
  if (voided.length === 0 || !first.every((x) => s1Void(x) || passes(x))) return first;
  return Object.assign([...first.filter((x) => !s1Void(x)), ...await once(2)], { first: voided.map((x) => ({ agent: x.agent, event: x.event, measurement: x.measurement, answer: x.preconditions?.answer })) });
}
/** S1's own judgement of one valid result (a failed setup is reported by s1SetupFailure). */
function s1Judge(x) {
  const what = `S1 ${x.agent} ${x.event}`;
  if (!x.setup.ok) {
    // A failed setup qualifies nothing. An overrun (no answer by the limit and its margin, from the spawn) stays a product
    // finding; what the call answered without the hold is printed with the preconditions, and judged by no assertion here.
    if (x.overrun !== undefined) assert.equal(x.overrun, false, `${what}: an OVERRUN (a product finding, kept apart from the setup failure): ${JSON.stringify(x.preconditions.answer)} past ${x.limit + START_MARGIN_MS} ms from the spawn (both views, diagnostic: ${JSON.stringify(x.preconditions.views)})`);
    return;
  }
  assert.ok(x.r !== undefined, `${what}: no answer within its limit of ${x.limit / 1000} s (+${START_MARGIN_MS} ms for the front's start) while the hook was held in its open (L1): the hook still answers only when its open ends`);
  assert.ok(x.r.exitMs >= x.limit - 250, `${what}: answered at ${Math.round(x.r.exitMs)} ms, before its limit, while the worker was held`);
  assert.ok(x.r.exitMs <= x.limit + START_MARGIN_MS, `${what}: an OVERRUN: answered at ${Math.round(x.r.exitMs)} ms from the spawn, past ${x.limit + START_MARGIN_MS} ms (a settled answer is judged by its own timing; both views, diagnostic: ${JSON.stringify(x.preconditions.views)})`);
  assert.equal(x.r.code, 2, `${what}: the host's blocking exit code (L2): ${x.r.stdout}${x.r.stderr}`);
  assert.equal(frontReason(x.r), "HOOK_TIME_LIMIT", `${what}: the front's reason (L2): ${x.r.stderr}`);
  assert.match(x.r.stderr, /HOOK_TIME_LIMIT/, `${what}: the reason is on stderr`);
  assertWorkerStarted(x.p, what);
  assert.ok(x.heldNow.some((h) => h.worker && h.alive), `${what}: the worker held in its open was still running when the front answered (L6): ${JSON.stringify(x.heldNow)}`);
}
/** Whether a valid result has nothing to report: its setup held and S1's judgement passes. */
function s1Passes(x) { if (!x.setup.ok) return false; try { s1Judge(x); return true; } catch { return false; } }
test("S1 repeat (r586 addendum 129): one void measurement repeats the fixture once; valid results of the first run stay to be judged, a second void one fails, and a real failure is never repeated", async () => {
  const result = (agent, valid, run) => ({ agent, event: "PreToolUse", run, measurement: { valid }, preconditions: { answer: { run }, views: {} } });
  const failed = new Set(), passes = (x) => !failed.has(x);
  const shared = async (...runs) => { const asked = []; const results = await s1Repeated(async (run) => { asked.push(run); return runs[run - 1]; }, passes); return { asked, results, seen: results.map((x) => x.agent + x.run) }; };
  const valid = await shared([result("a", true, 1), result("b", true, 1)]);
  assert.deepEqual([valid.asked, valid.seen, valid.results.first], [[1], ["a1", "b1"], undefined], "nothing void: one run");
  const once = await shared([result("a", true, 1), result("b", false, 1)], [result("a", true, 2), result("b", true, 2)]);
  assert.deepEqual([once.asked, once.seen], [[1, 2], ["a1", "a2", "b2"]], "the first run's valid result stays beside the whole second run");
  assert.deepEqual(once.results.first.map((x) => [x.agent, x.answer]), [["b", { run: 1 }]], "the void result is named");
  s1InvalidMeasurement(once.results, "S3");
  const twice = await shared([result("a", false, 1)], [result("a", false, 2)]);
  assert.deepEqual([twice.asked, twice.seen], [[1, 2], ["a2"]], "never a third run");
  assert.throws(() => s1InvalidMeasurement(twice.results, "S3"), /^AssertionError.*INVALID MEASUREMENT, twice, not a product result/);
  const bad = result("a", true, 1);
  failed.add(bad);
  const alone = await shared([bad, result("b", true, 1)]), beside = await shared([bad, result("b", false, 1)], [result("a", true, 2), result("b", true, 2)]);
  assert.deepEqual([alone.asked, alone.seen, beside.asked, beside.seen], [[1], ["a1", "b1"], [1], ["a1", "b1"]], "a real failure, alone or beside a void measurement: no second run, and it stays to be judged");
  assert.throws(() => s1InvalidMeasurement(beside.results, "S3"), /not repeated beside a real failure/);
  // What counts as a real failure is S1's own judgement: an answer past the limit, no answer, an early answer, a wrong exit code or reason, a failed setup.
  const limit = LIMIT_MS["claude-code"].tool, answer = { exitMs: limit + 100, code: 0, stdout: "", stderr: "" };
  const real = (r, setup = { ok: true }) => ({ agent: "claude-code", event: "PreToolUse", limit, r, setup, overrun: s1Overrun(r, limit), heldNow: [], preconditions: { answer: null, views: {} } });
  for (const [what, x, reason] of [["past the limit", real({ ...answer, exitMs: limit + START_MARGIN_MS + 500 }), /an OVERRUN/], ["no answer", real(undefined), /no answer within its limit/],
    ["early", real({ ...answer, exitMs: 100 }), /before its limit/], ["exit code", real(answer), /the host's blocking exit code/]]) {
    assert.throws(() => s1Judge(x), reason, what);
    assert.equal(s1Passes(x), false, what);
  }
  assert.equal(s1Passes(real(answer, { ok: false })), false, "a failed setup");
});
