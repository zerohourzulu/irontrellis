/**
 * Item 17, step 1 (1.0.0-rc.4), the ordering work: L14 (a) and L15 for a session start, a stop and a session end (STEP-1-DESIGN-05-r3
 * sections 3.1 to 3.3; S44, S46, S57; Astra's Q1 and Q2 of 20261213T003250Z). These events run in one process, with no front;
 * on a combination for which the front is on, the launcher works out the route and hands it down, and the event waits, after
 * its configuration is resolved and before it reads the time or opens the history, for the predecessors its one look saw:
 * marked calls of its own host session on its launcher's route. A start whose wait ends with something still there does not
 * begin: the busy answer (STORE_BUSY's closed rendering for a start), before the history is opened. A stop or an end goes on
 * once, with one fixed sentence. The end of a Codex session waits for nothing: one observation, no process asked.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync as mkdirOf, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";
import {
  answerWithin, events, eventsOf, frontReason, newProject, operatorLines, releaseAndSettle, runSync, settle, slots, startHook, startSession, waitHeld,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: the front, and so these waits, are off on Windows" : false };
const BUSY_PENDING = "irontrellis-hook: An earlier tool call of this session may still be recording. [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.";
const marked = (p) => slots(p).some((s) => s.json?.recording !== undefined);
/** A deny of the session held in its refusal's append (its mark standing), and the history's bytes then. */
async function heldDeny(p, agent = "claude-code") {
  const payload = agent === "codex" ? events.codex.tool(p, "Bash", { command: "ls" }) : events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" });
  const a = startHook(p, agent, "PreToolUse", payload, { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker" } });
  await waitHeld(p, 20_000, "the deny's refusal append");
  assert.ok(marked(p), "the deny's mark stands");
  return a;
}

test("S44 (r3 L14 (a), L15; Q2): a session start while an earlier tool call of its session is still recording waits up to its ceiling, then does not begin: the busy answer with the pending-mark observation, and the history unchanged", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = await heldDeny(p);
  let s;
  try {
    const before = readFileSync(p.history);
    s = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p), {});
    assert.equal(await answerWithin(s, 5_000), undefined, "the start waits for the recording");
    const r = await answerWithin(s, 20_000);
    assert.ok(r !== undefined, "the start answered by its bound");
    assert.ok(r.exitMs >= 9_000 && r.exitMs <= 16_000, "it waited up to its ceiling (10 s from its origin): " + Math.round(r.exitMs) + " ms");
    assert.ok(r.stderr.includes(BUSY_PENDING), "the busy answer: " + r.stderr);
    assert.deepEqual(readFileSync(p.history), before, "the start changed nothing of the history");
  } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
});

test("S44 (r3 L14 (a)): a session start whose predecessor finishes within its ceiling goes on once, with today's result", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = await heldDeny(p);
  let s;
  try {
    s = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p), {});
    assert.equal(await answerWithin(s, 2_000), undefined, "the start waits");
    const { release } = await import("./support/step1-harness.mjs");
    release(p);
    const r = await answerWithin(s, 15_000);
    assert.ok(r !== undefined && r.code === 0, "the start went on: " + r?.stderr);
    assert.ok(!r.stderr.includes("[STORE_BUSY]"), r.stderr);
  } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
});

test("S44 (r3 L14 (a), L15): a stop while an earlier tool call is still recording goes on once, after its ceiling, with one fixed sentence", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = await heldDeny(p);
  let s;
  try {
    const stop = { ...events["claude-code"].start(p), hook_event_name: "Stop", stop_hook_active: false };
    s = startHook(p, "claude-code", "Stop", stop, {});
    const r = await answerWithin(s, 25_000);
    assert.ok(r !== undefined, "the stop answered");
    assert.ok(r.exitMs >= 9_000, "it waited up to its ceiling: " + Math.round(r.exitMs));
    assert.ok(r.stderr.includes("An earlier tool call of this session may still be recording; this event went on."), "the sentence: " + r.stderr);
  } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
});

test("S46 (r3 section 3.1): the end of a Codex session waits for nothing: one observation, no process asked; it goes on at once with the sentence that it saw a mark", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ agent: "codex", allow: "write-file" });
  startSession(p, "codex");
  const a = await heldDeny(p, "codex");
  let s;
  try {
    const end = { ...events.codex.start(p), hook_event_name: "SessionEnd", reason: "exit" };
    s = startHook(p, "codex", "SessionEnd", end, {});
    const r = await answerWithin(s, 10_000);
    assert.ok(r !== undefined && r.exitMs < 2_400, "the Codex end answered without waiting: " + (r === undefined ? "none" : Math.round(r.exitMs) + " ms"));
    assert.ok(r.stderr.includes("An earlier tool call of this session may still be recording; this event went on."), "the sentence: " + r.stderr);
  } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
});

// ---------------------------------------------------------------- the 10k trial figures (Astra 20261214T091350Z; founder MR-530
// option A): every start and stop reserves 8,000 ms with a 10,000 ms wait ceiling; the Claude Code and Cursor ends reserve
// 5,000 ms with a 3,000 ms ceiling (before: 4,000 / 4,000); the final Codex end with L17 reserves its whole 2,400 ms and waits
// for nothing. The deadlines stay four fifths of the installed timeouts. All in ms from the process's origin.
import { firstOpen, sessionCall } from "./support/step1-session-clock.mjs";
import { frontIsOn, frontLimitMs, sessionWaitFor } from "../bin/guard-events.mjs";
import { START_MARGIN_MS, processes } from "./support/step1-harness.mjs";
const TRIAL_10K = {
  "claude-code": { SessionStart: [8_000, 10_000], Stop: [8_000, 10_000], SessionEnd: [5_000, 3_000] },
  codex: { SessionStart: [8_000, 10_000], Stop: [8_000, 10_000], SessionEnd: [2_400, 0] },
  cursor: { sessionStart: [8_000, 10_000], stop: [8_000, 10_000], sessionEnd: [5_000, 3_000] },
};
test("MR-530 (Astra 20261214T091350Z): the 10k trial table: starts and stops 8,000 / 10,000, the Claude Code and Cursor ends 5,000 / 3,000, the Codex end 2,400 / 0; every deadline four fifths of the installed timeout", () => {
  for (const [host, row] of Object.entries(TRIAL_10K)) {
    for (const [event, [reserveMs, ceilingMs]] of Object.entries(row)) {
      const wait = sessionWaitFor(host, event);
      assert.deepEqual(wait, { deadlineMs: frontLimitMs(host, event), reserveMs, ceilingMs }, host + " " + event + ": " + JSON.stringify(wait));
    }
  }
  for (const [host, event] of [["claude-code", "SessionEnd"], ["cursor", "sessionEnd"]]) {
    const { deadlineMs, reserveMs, ceilingMs } = sessionWaitFor(host, event);
    const waitEnd = Math.min(ceilingMs, deadlineMs - reserveMs);
    assert.equal(waitEnd, 3_000, host + " " + event + ": the wait ends 3,000 ms from the origin");
    assert.equal(deadlineMs - waitEnd, 5_000, host + " " + event + ": 5,000 ms of the 8,000 ms deadline are left after the longest wait");
  }
});

// The same, as the event runs: an end whose predecessor is still recording waits, and reaches its first open of the history (the
// next step after the wait) no later than 3,000 ms after its own origin, so 5,000 ms of its 8,000 ms deadline are left. The
// first open is already recorded by the process that did it. Subtract the launcher's timeOrigin, even on a split route. The parent's clock
// (from before the spawn, Node's start included) is reported beside it and bounded with the start margin.
const END_CASES = [
  ["claude-code", "SessionEnd", (p) => ["PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" })], (p) => events["claude-code"].end(p)],
  ["cursor", "sessionEnd", (p) => ["beforeMCPExecution", events.cursor.beforeMCPExecution(p)], (p) => ({ ...events.cursor.base(p, "sessionEnd"), session_id: "conv-s1", reason: "completed", duration_ms: 1200, is_background_agent: false, final_status: "completed" })],
];
for (const [host, eventName, denyOf, endOf] of END_CASES) {
  const denyEvent = { "claude-code": "PreToolUse", cursor: "beforeMCPExecution" }[host]; // the tool call whose worker this row holds (MR-585 F2)
  test("MR-530 (Astra 20261214T091350Z): " + host + " " + eventName + " with an earlier call still recording: its wait ends by 3,000 ms from its origin (not 4,000), leaving 5,000 ms of its 8,000 ms deadline; it goes on with the sentence", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip([host, denyEvent]), timeout: 120_000 }), async () => {
    const p = newProject({ agent: host, allow: "run-shell" });
    startSession(p, host);
    const [de, dp] = denyOf(p);
    const a = startHook(p, host, de, dp, { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker" } });
    let s, r, spawnWall;
    try {
      await waitHeld(p, 30_000, "the deny's refusal append");
      assert.ok(marked(p), "the deny's mark stands");
      spawnWall = Date.now();
      s = startHook(p, host, eventName, endOf(p));
      r = await answerWithin(s, 30_000);
    } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
    const call = sessionCall(processes(p), s.pid, host, eventName, frontIsOn([host, eventName]));
    const { inProcess, parent } = firstOpen(call, spawnWall);
    const { deadlineMs } = sessionWaitFor(host, eventName);
    const figures = JSON.stringify({ launcherPid: call.front.pid, openerPid: call.actor.pid, inProcessMs: Math.round(inProcess), parentMs: Math.round(parent), leftOfDeadlineMs: Math.round(deadlineMs - inProcess) });
    console.log("MR-530 " + host + " " + eventName + " " + figures); // DIAGNOSTIC ONLY: both clocks to the first open after the wait
    assert.ok(inProcess >= 2_950, "it waited for the recording, up to its ceiling: " + figures);
    assert.ok(inProcess <= 3_500, "the wait ran past 3,000 ms from the event's origin: " + figures);
    assert.ok(deadlineMs - inProcess >= 4_500, "less than the 5,000 ms reserve left of the 8,000 ms deadline: " + figures);
    assert.ok(parent <= 3_000 + START_MARGIN_MS, "on the parent's clock (Node's start included): " + figures);
    assert.ok(r !== undefined, "the end answered");
    assert.ok(r.stderr.includes("An earlier tool call of this session may still be recording; this event went on."), "the sentence: " + r.stderr);
  });
}

// ---------------------------------------------------------------- the start also observes the history's writer lock (r3 L14 (a),
// Astra's P1): where Core looks (<real history path>.writer-lock), judged as Core judges it, observation only. A live holder of
// this host and namespace is busy whatever its age; a holder that is gone in this namespace is left to Core (free); a lock that
// names no valid process id is unresolved while younger than Core's 60 s.
import { hostname } from "node:os";
import { writeFileSync as writeOf, rmSync as rmOf, realpathSync } from "node:fs";
const BUSY_WRITER = "irontrellis-hook: The history's writer lock was busy at the last check. [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.";
const BUSY_UNRESOLVED = "irontrellis-hook: This session start could not verify that earlier work had finished. [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.";
for (const [kind, lockOf, expect] of [
  ["a live holder of this host and namespace", (ns) => JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now() - 3_600_000, pidNamespace: ns }), BUSY_WRITER],
  ["a lock that names no process id, made just now", () => "", BUSY_UNRESOLVED],
  ["a holder that is gone, of this host and namespace", (ns) => JSON.stringify({ pid: 2 ** 22 + 7, hostname: hostname(), createdAt: Date.now(), pidNamespace: ns }), undefined],
]) {
  test("S60 (r3 L14 (a), P1): a session start with the history's writer lock held by " + kind + ": " + (expect === undefined ? "free (left to Core): the start goes on" : "waits up to its ceiling, then the busy answer"), withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
    // This process's PID namespace, as Core and the hook record it: macOS has none; Linux names it by /proc/self/ns/pid.
    const PID_NAMESPACE = process.platform === "darwin" ? "none:darwin" : (await import("node:fs")).readlinkSync("/proc/self/ns/pid");
    const p = newProject({ allow: "run-shell" });
    startSession(p);
    const lock = realpathSync(p.history) + ".writer-lock", lockText = lockOf(PID_NAMESPACE);
    writeOf(lock, lockText, { mode: 0o600 });
    let s;
    try {
      const before = readFileSync(p.history);
      s = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p), {});
      const r = await answerWithin(s, 25_000);
      assert.ok(r !== undefined, "the start answered");
      if (expect === undefined) {
        assert.ok(!r.stderr.includes("[STORE_BUSY] This start made no history"), "no busy answer: " + r.stderr);
      } else {
        assert.ok(r.exitMs >= 9_000, "it waited up to its ceiling: " + Math.round(r.exitMs));
        assert.ok(r.stderr.includes(expect), "the busy answer: " + r.stderr);
        assert.deepEqual(readFileSync(p.history), before, "the start changed nothing of the history");
        assert.equal(readFileSync(lock, "utf8"), lockText, "the lock is only observed: unchanged");
      }
    } finally { rmOf(lock, { force: true }); await settle(p); if (s !== undefined) await s.done; }
  });
}

// ---------------------------------------------------------------- section 3.1: the wait for a session's admission lock (today a
// fixed 20 s) gets what is left to the deadline less the reserve (24 s - 8 s for a start), asked live at every retry.
test("S58 (r3 section 3.1): a start whose admission lock is held by a live other copy ends its wait by the deadline less the reserve (16 s from its origin), not after a fixed 20 s; nothing is admitted", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  // The admission lock is the session key file's (src/hook.ts:313: sessionKeyFile + ".admit.lock"); the key file is found where
  // the product keeps it (keyFileOf: <history>.sessions), not by a search of the state home, which also holds route-sessions.
  const keys = [keyFileOf(p)];
  const PID_NAMESPACE = process.platform === "darwin" ? "none:darwin" : (await import("node:fs")).readlinkSync("/proc/self/ns/pid");
  const lock = keys[0] + ".admit.lock";
  writeOf(lock, JSON.stringify({ pid: process.pid, nonce: "0123456789abcdef", hostname: hostname(), pidNamespace: PID_NAMESPACE }) + "\n", { mode: 0o600 });
  let s;
  try {
    s = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p), {});
    const r = await answerWithin(s, 30_000);
    assert.ok(r !== undefined, "the start answered");
    assert.ok(r.exitMs < 18_000, "the admission lock's wait ended by the deadline less the reserve (16 s), not 20 s: " + Math.round(r.exitMs) + " ms");
    assert.ok(r.exitMs >= 14_000, "it did wait for the lock: " + Math.round(r.exitMs) + " ms");
  } finally { rmOf(lock, { force: true }); await settle(p); if (s !== undefined) await s.done; }
});

// ---------------------------------------------------------------- Q1 at the CLI boundary (Astra 20261213T074423Z): a route value
// lost before main, in a process whose command line is a launcher's session event, is never read as "direct": the start takes
// the unresolved busy form and changes nothing. A caller of main in its own process on purpose stays direct.
// MR-586 addendum 17 (item 4) and 18: a named skip that runs NOWHERE. In 1.0.0-rc.4 a host event is verified against the account
// before anything else, and that check refuses a process whose script is not the installed launcher (src/guard-account-reader.ts
// selectAccountForEvent), so this driver (its script is itself) never reaches the rule; and the unmodified launcher always hands
// the route value down (hook-launch.mjs; src/worker.ts; src/cli.ts). A driver that renamed itself the launcher was rejected
// (addendum 17). The rule at src/hook.ts:919 is therefore UNCOVERED defensive code until the product has a fault seam on the real
// path: recorded as debt in docs/records/TEST-DEBT-RC4-HOOKS-LINUX.md. The body is the row as it was, kept for that day.
const Q1_UNCOVERED = "uncovered: needs a fault seam on the real path (src/hook.ts:919); MR-586 addendum 17";
test("Q1 (Astra 20261213T074423Z): a session start whose launcher route value was lost before main: the unresolved busy answer (exit 1, no standard output), the history unchanged", { timeout: 60_000, skip: Q1_UNCOVERED }, async () => {
  const { spawnSync } = await import("./support/spawn-guard.mjs");
  const { fileURLToPath } = await import("node:url");
  const { envOf } = await import("./support/step1-harness.mjs");
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const before = readFileSync(p.history);
  const driver = fileURLToPath(new URL("./support/lost-route-driver.mjs", import.meta.url));
  const r = spawnSync(process.execPath, [driver, "claude-code", "SessionStart"], { cwd: p.dir, input: JSON.stringify(events["claude-code"].start(p)), encoding: "utf8", env: envOf(p, {}), timeout: 60_000 });
  await settle(p);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.equal(r.stdout, "", "no standard output (no session context)");
  assert.ok(r.stderr.includes(BUSY_UNRESOLVED), "the unresolved busy answer: " + r.stderr);
  assert.deepEqual(readFileSync(p.history), before, "the start changed nothing of the history");
});

// ---------------------------------------------------------------- B5 (r3 L15): the busy answer leaves one operator line, after the
// reply is built: the start, STORE_BUSY, effect none (nothing of the history or the admission changed).
test("B5 (r3 L15): a start's busy answer leaves one operator line: operation session-start, code STORE_BUSY, effect none", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const { operatorLines } = await import("./support/step1-harness.mjs");
  const PID_NAMESPACE = process.platform === "darwin" ? "none:darwin" : (await import("node:fs")).readlinkSync("/proc/self/ns/pid");
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const lock = realpathSync(p.history) + ".writer-lock";
  writeOf(lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), pidNamespace: PID_NAMESPACE }), { mode: 0o600 });
  let s;
  try {
    const before = operatorLines(p).length;
    s = startHook(p, "claude-code", "SessionStart", events["claude-code"].start(p), {});
    const r = await answerWithin(s, 25_000);
    assert.ok(r !== undefined && r.stderr.includes(BUSY_WRITER), "the busy answer: " + r?.stderr);
    await settle(p);
    const added = operatorLines(p).slice(before);
    assert.equal(added.length, 1, "one line: " + JSON.stringify(added));
    assert.deepEqual([added[0].operation, added[0].code, added[0].effect, added[0].kind], ["session-start", "STORE_BUSY", "none", "refusal"], JSON.stringify(added[0]));
  } finally { rmOf(lock, { force: true }); await settle(p); if (s !== undefined) await s.done; }
});

test("B5 (r3 L15): the generated refusal reference names the start's closed STORE_BUSY rendering, with each of its three observations", async () => {
  const { startBusyLine, START_BUSY_OBSERVATIONS } = await import("../dist/failure-text.js");
  const page = readFileSync(new URL("../../../docs/reference/REFUSALS.md", import.meta.url), "utf8");
  for (const o of Object.keys(START_BUSY_OBSERVATIONS)) assert.ok(page.includes(startBusyLine(o)), "REFUSALS.md names: " + startBusyLine(o));
});

// ---------------------------------------------------------------- L16 (r3 section 3.3; Q3; S52): one refusal keeps the session
// it was decided under. The worker keeps a signing capability from the decision's own read of the session key file. When the
// recorder's own read finds that very session released (a verified release: the tombstone naming the same session), the
// capability signs this decision's one refusal and nothing else. A read that cannot be judged, or another session at the
// same path, never widens signing authority: nothing is recorded, as today.
const keyFileOf = (p) => {
  // Where the product keeps a session's key (src/paths.ts sessionsDir: <history>.sessions/<sha256 of the host session>.json),
  // wherever the history is: in the state home (init's default) or beside the project (macOS fixture: --history). Not route-sessions.
  const name = createHash("sha256").update("s1", "utf8").digest("hex") + ".json";
  const dir = p.history + ".sessions";
  const files = (existsSync(dir) ? readdirSync(dir) : []).filter((f) => f === name).map((f) => join(dir, f));
  assert.equal(files.length, 1, "the session's key file: " + JSON.stringify(files));
  return files[0];
};
const refusalsIn = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED");
for (const [kind, change, records] of [
  // The release as the hook writes it (hook.ts releaseSessionKey): a tombstone naming the session, without the private key.
  ["the session released between the answer and the recorder's read (a verified release)", (p, key) => { const o = JSON.parse(readFileSync(key, "utf8")); writeOf(key, JSON.stringify({ version: o.version, agentId: o.agentId, sessionId: o.sessionId, hostSessionId: o.hostSessionId ?? null, releasedAt: Date.now() }) + "\n", { mode: 0o600 }); }, 1],
  ["the key file replaced by another session's at the same path", (p, key) => { const o = JSON.parse(readFileSync(key, "utf8")); writeOf(key, JSON.stringify({ ...o, sessionId: o.sessionId + "-other" }), { mode: 0o600 }); }, 0],
  ["the key file made unreadable (a folder in its place)", (p, key) => { rmOf(key, { force: true }); (mkdirOf)(key, { mode: 0o700 }); }, 0],
]) {
  test("L16 / S52 (r3; Q3): " + kind + ": " + (records === 1 ? "the captured capability signs this decision's one refusal" : "nothing is recorded (no widened signing authority)"), withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
    const p = newProject({ allow: "run-shell" });
    startSession(p);
    const key = keyFileOf(p);
    const before = refusalsIn(p).length;
    const a = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), { env: { STEP1_HOLD: "nth-open", STEP1_HOLD_PATH: key, STEP1_HOLD_NTH: "2", STEP1_HOLD_WHO: "worker" } });
    try {
      await waitHeld(p, 20_000, "the recorder's read of the session key file");
      const r = await answerWithin(a, 10_000);
      assert.ok(r !== undefined && r.code === 2 && frontReason(r) === undefined, "the deny was answered first: " + r?.stderr);
      change(p, key);
      const { release } = await import("./support/step1-harness.mjs");
      release(p);
      await a.done; await settle(p);
      const added = refusalsIn(p).slice(before);
      assert.equal(added.length, records, JSON.stringify(added.map((e) => e.data?.refusalId)));
    } finally { await releaseAndSettle(p); await a.done; }
  });
}

// ---------------------------------------------------------------- L15 (r3 section 3.3): a final end says what it knows of the
// release, in one of four forms; only the last two give advice (the command for this one session).
const endOf = (p) => startHook(p, "claude-code", "SessionEnd", events["claude-code"].end(p), {});
test("L15 release forms (r3): a final end that releases the session says so (released by this event); a second final end finds it already released, with nothing left to do", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const first = await (endOf(p)).done;
  assert.ok(first.stderr.includes("Session key released.") || first.stdout.includes("Session key released."), "released by this event: " + first.stdout + first.stderr);
  const second = await (endOf(p)).done;
  const text = second.stdout + second.stderr;
  assert.ok(text.includes("This session was already released; nothing is left to do."), "already released: " + text);
  assert.ok(!text.includes("irontrellis-hook session release"), "no advice for an already released session");
});
test("L15 release forms (r3): a final end that leaves the handover to another copy cannot know the release: it says so, with the command for this one session", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  // Another copy holds the handover's lock (paths.ts: <history>.handovers/<sha256 of the host session>.json.lock).
  const PID_NAMESPACE = process.platform === "darwin" ? "none:darwin" : (await import("node:fs")).readlinkSync("/proc/self/ns/pid");
  const name = createHash("sha256").update("s1", "utf8").digest("hex");
  const dir = p.history + ".handovers";
  (mkdirOf)(dir, { recursive: true, mode: 0o700 });
  const planted = join(dir, name + ".json.lock");
  writeOf(planted, JSON.stringify({ pid: process.pid, nonce: "0123456789abcdef", hostname: hostname(), pidNamespace: PID_NAMESPACE }) + "\n", { mode: 0o600 });
  try {
    const r = await (endOf(p)).done;
    const text = r.stdout + r.stderr;
    assert.ok(text.includes("another copy of the guard is writing this session's handover"), "the handover was left to another copy: " + text);
    assert.ok(text.includes("Whether this session was released is not known"), "not known: " + text);
    assert.ok(text.includes("irontrellis-hook session release s1"), "the command for this one session: " + text);
    // r3 L15: where the event has read it from the history, the time at which the session ends by itself.
    assert.match(text, /Otherwise it ends by itself at \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z\./, "the session's own end: " + text);
  } finally { rmOf(planted, { force: true }); await settle(p); }
});

// ---------------------------------------------------------------- L16 residues (r3 S52, S53; Astra 20261213T003250Z)
async function bridged(p, payload, during) {
  const key = keyFileOf(p);
  const before = refusalsIn(p).length;
  const a = startHook(p, "claude-code", "PreToolUse", payload, { env: { STEP1_HOLD: "nth-open", STEP1_HOLD_PATH: key, STEP1_HOLD_NTH: "2", STEP1_HOLD_WHO: "worker" } });
  try {
    await waitHeld(p, 20_000, "the recorder's read of the session key file");
    const r = await answerWithin(a, 10_000);
    assert.ok(r !== undefined && r.code === 2 && frontReason(r) === undefined, "the deny was answered first: " + r?.stderr);
    const o = JSON.parse(readFileSync(key, "utf8"));
    writeOf(key, JSON.stringify({ version: o.version, agentId: o.agentId, sessionId: o.sessionId, hostSessionId: o.hostSessionId ?? null, releasedAt: Date.now() }) + "\n", { mode: 0o600 });
    await during?.(p);
    const { release } = await import("./support/step1-harness.mjs");
    release(p);
    await a.done; await settle(p);
    return refusalsIn(p).slice(before);
  } finally { await releaseAndSettle(p); await a.done; }
}
test("L16 (Astra 003250Z): a decision without a host tool id allocates its one refusal id once: across a verified release, exactly one refusal is recorded", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const payload = events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" });
  delete payload.tool_use_id;
  const added = await bridged(p, payload);
  assert.equal(added.length, 1, JSON.stringify(added.map((e) => e.data?.refusalId)));
});
test("L16 / S52 (r3): a session fenced by a newer session before the recording: the capability gives no right to sign across a fence: nothing is recorded", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const added = await bridged(p, events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }), async (q) => {
    const s2 = startHook(q, "claude-code", "SessionStart", events["claude-code"].start(q, "s2"), {});
    const r = await answerWithin(s2, 30_000);
    assert.ok(r !== undefined && r.code === 0, "a newer session of the agent was admitted (it fences the first): " + r?.stderr);
  });
  assert.equal(added.length, 0, "no refusal signed across the fence: " + JSON.stringify(added.map((e) => e.data?.refusalId)));
});
test("S53 (r3; Astra 003250Z): \"already released\" needs evidence: a key file without its key but without a release time is not a release that can be told: the final end says the release is not known, with the command", withLinuxAccountSkip({ ...POSIX, timeout: 60_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const key = keyFileOf(p);
  const o = JSON.parse(readFileSync(key, "utf8"));
  writeOf(key, JSON.stringify({ version: o.version, agentId: o.agentId, sessionId: o.sessionId, hostSessionId: o.hostSessionId ?? null }) + "\n", { mode: 0o600 });
  const r = await (startHook(p, "claude-code", "SessionEnd", events["claude-code"].end(p), {})).done;
  const text = r.stdout + r.stderr;
  assert.ok(!text.includes("already released"), "not told as already released: " + text);
  assert.ok(text.includes("Whether this session was released is not known") && text.includes("irontrellis-hook session release s1"), "not known, with the command: " + text);
});

// ---------------------------------------------------------------- S59 (r3 section 3.2): the session id on both ends.
test("S59 (r3): a Cursor start carrying both conversation_id and a different session_id finds the predecessor that a tool call with only conversation_id left (the protocol's own reading on both ends)", withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip(["cursor", "beforeShellExecution"]), timeout: 120_000 }), async () => {
  const p = newProject({ agent: "cursor", allow: "write-file" });
  startSession(p, "cursor");
  const a = startHook(p, "cursor", "beforeShellExecution", events.cursor.beforeShellExecution(p), { env: { STEP1_HOLD: "refusal-append", STEP1_HOLD_WHO: "worker" } });
  let s;
  try {
    await waitHeld(p, 20_000, "the deny's refusal append");
    assert.ok(slots(p).some((x) => x.json?.recording !== undefined), "the deny's mark stands");
    s = startHook(p, "cursor", "sessionStart", { ...events.cursor.start(p), session_id: "sess-other" }, {});
    const r = await answerWithin(s, 25_000);
    assert.ok(r !== undefined && r.exitMs >= 9_000, "the start waited for the predecessor: " + (r === undefined ? "none" : Math.round(r.exitMs) + " ms"));
    assert.ok((r.stdout + r.stderr).includes("An earlier tool call of this session may still be recording."), r.stdout + r.stderr);
  } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
});
test("S59 (r3): an event without a session id has no predecessors and does not wait: a Claude Code start without session_id gets today's answer at once", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const a = await heldDeny(p);
  let s;
  try {
    const start = events["claude-code"].start(p);
    delete start.session_id;
    s = startHook(p, "claude-code", "SessionStart", start, {});
    const r = await answerWithin(s, 5_000);
    assert.ok(r !== undefined, "answered without waiting");
    assert.ok(!(r.stdout + r.stderr).includes("[STORE_BUSY]"), r.stdout + r.stderr);
  } finally { await releaseAndSettle(p); await a.done; if (s !== undefined) await s.done; }
});

// ---------------------------------------------------------------- S60 parity (r3; Astra 20261213T003250Z): for each state of the
// history's writer lock, the hook's observation (observeWriterLock) is what Core itself then does with that lock: where the hook
// says free, Core's write goes through (it takes the lock or removes it); where it says busy or unresolved, Core's write is
// refused and the lock stays. The hook never removes or holds a lock. Against a real Core store (openLocalOwner), one project.
test("S60 parity (r3): the hook's judgment of the writer lock agrees with Core's own handling of it, state by state (a link to the history included)", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  const { observeWriterLock } = await import("../dist/paths.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openLocalOwner } = await import("@ramex-labs/irontrellis");
  const { utimesSync, symlinkSync, existsSync: exists } = await import("node:fs");
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const config = loadConfigFile(join(p.dir, "irontrellis-hook.json"));
  const lock = realpathSync(p.history) + ".writer-lock";
  const link = join(p.dir, "history-link.jsonl");
  symlinkSync(p.history, link);
  const PID_NAMESPACE = process.platform === "darwin" ? "none:darwin" : (await import("node:fs")).readlinkSync("/proc/self/ns/pid");
  const host = hostname(), dead = 2 ** 22 + 7;
  const aged = (ms) => (path) => { const t = (Date.now() - ms) / 1000; utimesSync(path, t, t); };
  const cases = [
    ["no lock", undefined, undefined, "free"],
    ["a gone holder of this host and namespace", JSON.stringify({ pid: dead, hostname: host, createdAt: Date.now(), pidNamespace: PID_NAMESPACE }), undefined, "free"],
    ["a live holder of this host and namespace", JSON.stringify({ pid: process.pid, hostname: host, createdAt: Date.now(), pidNamespace: PID_NAMESPACE }), undefined, "busy"],
    ["a holder of another host", JSON.stringify({ pid: dead, hostname: host + "-elsewhere", createdAt: Date.now(), pidNamespace: PID_NAMESPACE }), undefined, "busy"],
    ["an old process id without a namespace", JSON.stringify({ pid: dead, hostname: host, createdAt: Date.now() - 3_600_000 }), aged(3_600_000), "busy"],
    ["an empty lock made just now", "", undefined, "unresolved"],
    ["an empty lock of 59 s", "", aged(59_000), "unresolved"],
    ["an empty lock of 61 s", "", aged(61_000), "free"],
    ["fresh text that is no JSON", "{\"pid\": 1", undefined, "unresolved"],
    ["an old modification time with a recent createdAt", JSON.stringify({ createdAt: Date.now() }), aged(120_000), "unresolved"],
  ];
  const results = [];
  let n = 0;
  for (const [what, text, age, expected] of cases) {
    rmSync(lock, { force: true });
    if (text !== undefined) { writeFileSync(lock, text, { mode: 0o600 }); age?.(lock); }
    const viaLink = observeWriterLock(link), judged = observeWriterLock(p.history);
    let wrote = false, code;
    const owner = await openLocalOwner({ historyFile: p.history, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
    try { await owner.createAgent({ id: "s60-" + (n += 1) }); wrote = true; } catch (error) { code = error?.code; } finally { try { owner.close(); } catch { /* closed */ } }
    const stays = text !== undefined && exists(lock) && readFileSync(lock, "utf8") === text;
    results.push({ what, judged, viaLink, wrote, code, stays });
    assert.equal(judged, expected, what + ": the hook's judgment");
    assert.equal(viaLink, judged, what + ": the same judgment through a link to the history");
    if (judged === "free") assert.equal(wrote, true, what + ": Core's write goes through where the hook says free (" + code + ")");
    else { assert.equal(wrote, false, what + ": Core refuses where the hook says " + judged); assert.ok(code === "STORE_BUSY" || code === "HISTORY_CONFLICT", what + ": Core's refusal names another writer: " + code); assert.equal(stays, true, what + ": the lock stays"); }
  }
  rmSync(lock, { force: true });
});

// ---------------------------------------------------------------- a connector refusal whose history stays busy (STEP-1-DESIGN-05-r3
// L15, the last row of its table: "A refusal of the agent's session goes to the spool ... A refusal by the connector session is
// not recorded, and its operator line says so"; finding F4; known issue 79). Accepted by the design, never silent: pinned here
// for each host, with the agent's own refusal beside it (spooled). The writer's lock is a live one of this process, held until
// the call's processes have ended.
test("r3 L15 (F4 residue): with the history's writer lock held throughout, a connector refusal (a call of a session never started) is not recorded and not spooled, and its operator line says lost-to-conflict; an agent-session refusal goes to the spool and its line says spooled; each host", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const { existsSync } = await import("node:fs");
  const namespace = process.platform === "linux" ? (await import("node:fs")).readlinkSync("/proc/self/ns/pid") : "none:" + process.platform;
  const calls = {
    "claude-code": (p, sid) => ["PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }, sid)],
    codex: (p, sid) => ["PreToolUse", events.codex.tool(p, "apply_patch", { command: "*** Begin Patch\n*** Add File: a.txt\n+x\n*** End Patch\n" }, sid)],
    cursor: (p, sid) => ["beforeMCPExecution", sid === undefined ? events.cursor.beforeMCPExecution(p) : { ...events.cursor.beforeMCPExecution(p), conversation_id: sid }],
  };
  for (const host of ["claude-code", "codex", "cursor"]) {
    for (const [signer, sid, expected] of [["connector", "never-started", "lost-to-conflict"], ["agent", undefined, "spooled"]]) {
      const what = host + ", " + signer + " session";
      const p = newProject({ agent: host, allow: "run-shell" });
      startSession(p, host);
      const lock = realpathSync(p.history) + ".writer-lock";
      const lockText = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), pidNamespace: namespace });
      writeFileSync(lock, lockText, { mode: 0o600 });
      let r;
      try {
        const [event, payload] = calls[host](p, sid);
        r = await startHook(p, host, event, payload, {}).done;
        await settle(p);
      } finally { if (existsSync(lock) && readFileSync(lock, "utf8") === lockText) rmSync(lock); }
      assert.ok(frontReason(r) === undefined, what + ": the call was answered by its decision, not the front: " + r.stdout + r.stderr);
      const spool = p.history + ".refusals.spool";
      const spooled = existsSync(spool) ? readFileSync(spool, "utf8").split("\n").filter((l) => l.trim() !== "").length : 0;
      assert.equal(eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").length, 0, what + ": nothing recorded while the lock was held");
      assert.equal(spooled, signer === "agent" ? 1 : 0, what + ": a session refusal is spooled, a connector refusal never");
      const lines = operatorLines(p).filter((x) => x.kind === "refusal");
      assert.equal(lines.length, 1, what + ": one operator line for the refusal: " + JSON.stringify(lines));
      assert.equal(lines[0].historyRecord, expected, what + ": the line says what became of the record");
    }
  }
});
