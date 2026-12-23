/**
 * The hook's own timing for the measurements (Astra 20261214T155335Z and the plan-05 ruling 20261214-astra-rc33-plan05-ruling-01):
 * the test seam HOOK_TIMING, OFF by default, records where they happen: each origin the hook takes (front.ts frontOrigin: its
 * stage, lead, fallback and pair), the session wait's start, each sleep and wake, its latched expiry and its end with the
 * outcome (hook.ts sessionWait), and the guard front's entry (its origin and spent latch at the first pair), the first time
 * its latch turns, and its delivery (the delivery's own completion and verdict). The published module (dist/seams-inert.js)
 * holds it frozen and empty; under the test condition a test sets it, or a measurement sets IRONTRELLIS_TEST_HOOK_TIMING to
 * a folder, and each hook process writes hook-<pid>.json at exit.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { UNSEAMED_START_SKIP, spawnSync } from "./support/spawn-guard.mjs";
import { fileURLToPath } from "node:url";
import { frontIsOn, sessionWaitFor } from "../bin/guard-events.mjs";
import { sessionCall, sessionTrace } from "./support/step1-session-clock.mjs";
import { answerWithin, BIN, envOf, events, eventsOf, newProject, processes, releaseAndSettle, settle, startHook, startSession, waitHeld } from "./support/step1-harness.mjs";
import { tracked } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: the front and the session waits are off on Windows" : false };
const HOOKS = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const folder = () => { const d = tracked(mkdtempSync(join(tmpdir(), "s1ht-"))); return d; };
const recordsOf = (dir, pid) => { const f = join(dir, "hook-" + pid + ".json"); assert.ok(existsSync(f), "the hook process wrote no hook-" + pid + ".json (no HOOK_TIMING seam)"); return JSON.parse(readFileSync(f, "utf8")); };
const kinds = (d) => d.records.map((r) => r.kind);
function sessionRecords(p, dir, handle, event) {
  const host = "claude-code", split = frontIsOn([host, event]);
  const call = sessionCall(processes(p), handle.pid, host, event, split);
  return { split, ...sessionTrace(call, (pid) => recordsOf(dir, pid), sessionWaitFor(host, event)) };
}

test("HOOK_TIMING: under the test condition no callback is set by default", async () => {
  let seams;
  try { seams = await import("#test-seams"); } catch (error) { assert.fail("the hooks package has no #test-seams map: " + error.code); }
  assert.equal(seams.SEAMS_LIVE, true);
  assert.ok(seams.HOOK_TIMING !== undefined, "the live hooks seams export HOOK_TIMING");
  assert.equal(seams.HOOK_TIMING.record, undefined);
  assert.equal(typeof seams.setHookTimingForTests, "function");
});

test("HOOK_TIMING: a session end with an earlier call still recording: its origin, the wait's start, each wake, the latched expiry and the end with its outcome, where they occur", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker" } });
  const dir = folder();
  let s, r;
  try {
    await waitHeld(p, 30_000, "the deny's refusal append");
    s = startHook(p, "claude-code", "SessionEnd", events["claude-code"].end(p), { env: { IRONTRELLIS_TEST_HOOK_TIMING: dir } });
    r = await answerWithin(s, 30_000);
    await s.done;
  } finally { await releaseAndSettle(p); await a.done; }
  assert.ok(r !== undefined, "the end answered");
  const { d, origin, start, end } = sessionRecords(p, dir, s, "SessionEnd");
  assert.equal(typeof origin.leadMs, "number");
  assert.ok(typeof origin.perfAtPair === "number" && typeof origin.wallAtPair === "number", JSON.stringify(origin));
  if (process.platform !== "linux") assert.equal(origin.fallback, "not Linux");
  assert.deepEqual([start?.deadlineMs, start?.reserveMs, start?.ceilingMs, start?.endMs], [8_000, 5_000, 3_000, 3_000], JSON.stringify(start));
  const wakes = d.records.filter((x) => x.kind === "wake");
  assert.ok(wakes.length >= 2 && wakes.every((w) => w.sleptAt <= w.wokeAt && typeof w.where === "string"), JSON.stringify(wakes.slice(0, 3)));
  const latched = d.records.find((x) => x.kind === "session-wait-latched");
  assert.ok(latched !== undefined && latched.elapsedMs >= 3_000, "the expiry, latched where it is seen: " + JSON.stringify(latched));
  assert.ok(end !== undefined && ["pending", "unresolved"].includes(end.outcome), JSON.stringify(end));
  assert.ok(end.at >= latched.at, "the decision to stop comes at or after the latch");
});

test("HOOK_TIMING: a session start with nothing before it: the session clock, clear wait and completed admission", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  // init already admitted the connector. Require exactly this session in addition to the preserved setup.
  const admissions = () => eventsOf(p.history).filter((e) => e.type === "RUNTIME_SESSION_ADMITTED").map((e) => e.data.sessionId);
  const before = admissions();
  const input = events["claude-code"].start(p);
  const expected = "session:" + input.session_id;
  assert.ok(!before.includes(expected), "the measured session must be new");
  const dir = folder();
  const s = startHook(p, "claude-code", "SessionStart", input, { env: { IRONTRELLIS_TEST_HOOK_TIMING: dir } });
  const r = await answerWithin(s, 30_000);
  await s.done; await settle(p);
  assert.equal(r?.code, 0, r?.stderr);
  const { d, split, end } = sessionRecords(p, dir, s, "SessionStart");
  if (!split) assert.ok(d.records.some((x) => x.kind === "origin" && x.stage === "admission"), "direct admission origin");
  assert.equal(end.outcome, "clear");
  assert.deepEqual(admissions(), [...before, expected], "one new admission for the measured session after the clear wait");
});

test("HOOK_TIMING: a guarded tool call: the front's entry (origin, limit, spent at the first pair) and its delivery (completion, reading, verdict)", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const dir = folder();
  const s = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { IRONTRELLIS_TEST_HOOK_TIMING: dir } });
  const r = await answerWithin(s, 30_000);
  await s.done; await settle(p);
  assert.ok(r !== undefined && r.code === 0, r?.stderr);
  const d = recordsOf(dir, s.pid);
  const entry = d.records.find((x) => x.kind === "front-entry");
  assert.ok(entry !== undefined, "the front's entry: " + kinds(d));
  assert.deepEqual([entry.limitMs, entry.spentAtEntry, typeof entry.elapsedAtPairMs], [24_000, false, "number"], JSON.stringify(entry));
  assert.ok(d.records.some((x) => x.kind === "origin" && x.stage === "front"));
  const delivery = d.records.find((x) => x.kind === "front-delivery");
  assert.ok(delivery !== undefined && delivery.ok === true && delivery.verdict !== undefined && delivery.readingAtMs < 24_000 && delivery.at >= entry.at, JSON.stringify(delivery));
});

// (MR-586 addendum 25) Only on a disposable Linux account with a prepared, really installed slot (STEP1_PROJECT_DIR; support/step1-real-install.mjs).
// The launcher of an installed entry takes PATH and LC_ALL alone (src/guard-entry.ts validAccountStartEnvironment), so a direct start that carries
// the variable is refused, and the installed entry drops it. The last start is the contrast: with the test condition the same folder gets a file.
test("HOOK_TIMING: the shipped default: dist/seams-inert.js holds it frozen and empty, and without the test condition IRONTRELLIS_TEST_HOOK_TIMING turns nothing on", { skip: POSIX.skip || UNSEAMED_START_SKIP, timeout: 120_000 }, async () => {
  const inert = await import(join(HOOKS, "dist", "seams-inert.js")).catch((error) => assert.fail("no dist/seams-inert.js in the hooks package: " + error.code));
  assert.equal(inert.SEAMS_LIVE, false);
  assert.ok(inert.HOOK_TIMING !== undefined && Object.isFrozen(inert.HOOK_TIMING) && Reflect.ownKeys(inert.HOOK_TIMING).length === 0 && Object.getPrototypeOf(inert.HOOK_TIMING) === null, "frozen, empty, null-prototype");
  const p = newProject({ allow: "run-shell" });
  assert.ok(p.slot !== undefined, "the premise: STEP1_PROJECT_DIR names a folder with a really installed claude-code slot");
  const dir = folder(), payload = JSON.stringify(events["claude-code"].start(p));
  // The installed entry, as Claude Code starts it, with the variable set outside.
  const settings = JSON.parse(readFileSync(join(p.slot, "slot.json"), "utf8")).settings;
  const entries = JSON.parse(readFileSync(settings, "utf8")).hooks.SessionStart.flatMap((g) => g.hooks).filter((h) => h.command.endsWith("/.irontrellis/guard/claude-entry") && Array.isArray(h.args));
  assert.equal(entries.length, 1, settings + ": one account entry for SessionStart");
  const host = { PATH: "/usr/bin:/bin", HOME: process.env.STEP1_REAL_INSTALL_HOME, CLAUDE_PROJECT_DIR: p.dir, IRONTRELLIS_TEST_HOOK_TIMING: dir };
  const installed = spawnSync(entries[0].command, entries[0].args, { cwd: p.dir, input: payload, encoding: "utf8", env: host, timeout: 60_000 });
  assert.equal(installed.status, 0, "the installed entry admits the session: " + installed.stdout + installed.stderr);
  assert.deepEqual(readdirSync(dir), [], "the installed entry: no timing file");
  // The launcher started directly, without the test condition, with the variable in its own environment.
  const direct = spawnSync(process.execPath, [BIN, "claude-code", "SessionStart"], { cwd: p.dir, input: payload, encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C", IRONTRELLIS_TEST_HOOK_TIMING: dir }, timeout: 60_000 });
  assert.deepEqual({ status: direct.status, stdout: direct.stdout, stderr: direct.stderr }, { status: 1, stdout: "", stderr: "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n" }, "a direct start with the variable is refused");
  assert.deepEqual(readdirSync(dir), [], "the direct start: no timing file");
  // The contrast: the same launcher and folder WITH the test condition. The file is written at exit, whatever the answer was.
  const seamed = spawnSync(process.execPath, [BIN, "claude-code", "SessionStart"], { cwd: p.dir, input: payload, encoding: "utf8", env: envOf(p, { IRONTRELLIS_TEST_HOOK_TIMING: dir }), timeout: 60_000 });
  await settle(p);
  assert.ok(readdirSync(dir).includes("hook-" + seamed.pid + ".json"), "the contrast: with the test condition the same folder gets the process's file, found: " + readdirSync(dir));
  assert.equal(recordsOf(dir, seamed.pid).enabled, true);
});
