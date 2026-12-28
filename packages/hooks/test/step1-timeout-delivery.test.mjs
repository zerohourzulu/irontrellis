/**
 * MR-569 item 2, the delivery exception of the front (packages/hooks/src/front.ts, refuse: finishTimeout, cap, mayWrite), as
 * checked-in rows. Builder-owned (Fable review A545-07, finding N1).
 *
 * The rule: when the front's OWN tool refusal is HOOK_TIME_LIMIT, with the budget established and no guard outcome, the front
 * may spend up to min(1 s, time left before the host's installed timeout less 250 ms) finishing the delivery of that same
 * refusal. The end is absolute on the front's clock: the earlier of its limit plus 1 s and the installed timeout less 250 ms
 * (the MR-569 addendum); a front first reached after that instant gets no extension. Nothing else changes: a session event, HOOK_NO_ANSWER, a refusal with the budget unavailable and a bound of zero
 * keep the cap of before (min(1 s, host time less 250 ms, time left to the limit)), and during the extra time the decision
 * stays closed: no worker reply and no allow can begin.
 *
 * How the rows see it:
 * - The host stream is a FIFO in the test's hand, filled until the system takes no more bytes ("full"). The host "reads
 *   late" (the test begins to drain it at a chosen instant) or "never reads" (drained only after the hook has left).
 * - The front's limit is brought near with STEP1_FRONT_WALL_OFFSET_MS (support/step1-process-preload.mjs): its wall clock
 *   runs ahead by a constant from its start, so its limit falls LEFT_MS after its process started while its worker is held.
 * - Times are judged on the front's OWN clock where the bound is tight: the preload's exit note (proc/<pid>.ended, perf:
 *   performance.now() when the front called process.exit, written before the launcher's own exit path of at most 100 ms)
 *   against the front's origin (its process note: timeOrigin; on Linux the kernel lead the hook adds). The parent's view
 *   (spawn to exit) is asserted only with room for the launch.
 * - TIMER_SLACK_MS allows for a timer that fires late on a loaded machine. It is below the 250 ms reserve, so a pass still
 *   shows the front left before the installed timeout.
 *
 * Linux and macOS only (design 2.5). On macOS the harness binds a private checkout account (support/step1-account.mjs).
 * The budget-unavailable row drives dist/front.js runNodeFront from support/step1-front-refusal-child.mjs, because the
 * launcher's paired client route (hook-launch.mjs launchClient, tool) is closed on account platforms in this edition.
 *
 * MR-577 M4 has two rows at the end of this file: the injected shorter host timeout with a front spent at its entry (no
 * session; Linux and macOS), and the held-worker form (addendum 74 item 3): a real session under the macOS account binding,
 * the worker held, every process of the call under the Builder's file-access trace. The second is macOS only and needs
 * FS_TRACE_567=<absolute path of the fs-trace-567.mjs template>; elsewhere, or without the template, it is a NAMED skip,
 * and a skip is not a pass.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { closeSync, constants as fsConstants, existsSync, openSync, readFileSync, readSync, writeSync } from "node:fs";
import { plain, spawn, spawnSync } from "./support/spawn-guard.mjs";
import { userInfo } from "node:os";
import { isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { frontIsOn } from "../bin/guard-events.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";
import {
  BIN, LIMIT_MS, alive, assertHostBlockingForm, envOf, events, frontReason, newProject, preloadOptions, processes, release, releaseAndSettle, sleep, startSession, waitHeld,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const DRIVER = fileURLToPath(new URL("./support/step1-front-refusal-child.mjs", import.meta.url));
const SHORT_DRIVER = fileURLToPath(new URL("./support/step1-front-short-timeout-child.mjs", import.meta.url));
/** front.ts: the cap of one refusal's output, and EXIT_RESERVE_MS. */
const CAP_MS = 1_000, RESERVE_MS = 250;
/** The front's limit falls this long after its process started (its worker has that long to start and reach its hold). */
const LEFT_MS = 4_000;
/** A front spent at its entry this long before its installed timeout: host time is left, yet it is past limit + 1 s (no extension). */
const NEAR_MS = 1_100;
/** A timer that fires late under load. Below the reserve: see the header. */
const TIMER_SLACK_MS = 200;
const FILL = 0x2e;
const ALLOW_FORM = /"permission(Decision)?"\s*:\s*"allow"/;

const HOSTS = [
  ["claude-code", "PreToolUse", "stderr", (p) => events["claude-code"].tool(p, "Bash", { command: "ls" })],
  ["cursor", "beforeShellExecution", "stdout", (p) => events.cursor.beforeShellExecution(p)],
];
const installedMs = (limit) => (limit * 5) / 4;
/** The front's wall clock ahead by a constant, so that its limit falls LEFT_MS after its start. */
const limitNear = (limit) => ({ STEP1_FRONT_WALL_OFFSET_MS: String(limit - LEFT_MS) });
/** The front's wall clock ahead so that it is spent at its entry, "left" ms before its installed timeout. */
const spentAtEntry = (limit, left) => ({ STEP1_FRONT_WALL_OFFSET_MS: String(installedMs(limit) - left) });

/**
 * A host stream in the test's hand: a FIFO whose write end becomes the hook's standard output or error. "full": filled first
 * until the system takes not one byte more (4 KiB pieces, then single bytes), and read only when the test says so. "taking":
 * empty; the bytes wait in the pipe until the test reads them.
 */
function hostStream(p, kind) {
  const path = join(p.root, "host-" + kind + "-" + Math.random().toString(36).slice(2, 8));
  assert.equal(spawnSync("mkfifo", [path]).status, 0, "mkfifo");
  const reader = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK);
  const writer = openSync(path, fsConstants.O_WRONLY | fsConstants.O_NONBLOCK);
  let filled = 0;
  if (kind === "full") {
    for (const piece of [Buffer.alloc(4096, FILL), Buffer.alloc(1, FILL)]) {
      let full = false;
      for (let i = 0; i < 8192 && !full; i += 1) { try { filled += writeSync(writer, piece); } catch (error) { if (error.code === "EAGAIN") full = true; else throw error; } }
      assert.ok(full && filled > 0, "SETUP: the stream is full (EAGAIN after " + filled + " bytes), not one that takes bytes");
    }
  }
  const chunks = [], buf = Buffer.alloc(65536);
  const drain = () => { for (;;) { let n = 0; try { n = readSync(reader, buf, 0, buf.length, null); } catch { return; } if (n <= 0) return; chunks.push(Buffer.from(buf.subarray(0, n))); } };
  let tick;
  return {
    fd: writer, filled, drain,
    read: () => { tick ??= setInterval(drain, 5); },
    /** Everything the hook put on the stream: what follows the test's own filler, which must come out first and unchanged. */
    hookText: (what) => {
      drain();
      const all = Buffer.concat(chunks);
      assert.ok(all.length >= filled && all.subarray(0, filled).every((b) => b === FILL), what + ": the test's own " + filled + " filler bytes come out first, unchanged (" + all.length + " bytes read)");
      return all.subarray(filled).toString("utf8");
    },
    close: () => { if (tick !== undefined) clearInterval(tick); for (const fd of [writer, reader]) { try { closeSync(fd); } catch { /* closed */ } } },
  };
}

/** A hook call as a host makes it, with the given stream in the place of its standard output or error; the other one is a pipe, read. */
function hostCall(p, argv, payload, { stream, on, env = {}, firstImport }) {
  const t0 = performance.now();
  // firstImport: one more --import, put BEFORE every preload of the harness (envOf puts the macOS account preload first).
  const childEnv = envOf(p, env);
  if (firstImport !== undefined) childEnv.NODE_OPTIONS = firstImport + " " + (childEnv.NODE_OPTIONS ?? "");
  const child = spawn(process.execPath, argv, { cwd: p.dir, env: childEnv, stdio: ["pipe", on === "stdout" ? stream.fd : "pipe", on === "stderr" ? stream.fd : "pipe"] });
  child.stdin.on("error", () => undefined);
  child.stdin.end(JSON.stringify(payload));
  const piped = on === "stdout" ? child.stderr : child.stdout;
  let other = "", ended;
  piped.setEncoding("utf8");
  piped.on("data", (d) => { other += d; });
  const pipedEnd = new Promise((ok) => piped.on("end", ok));
  const exited = new Promise((ok) => child.on("exit", (code, signal) => { ended = { code, signal, exitMs: performance.now() - t0 }; ok(ended); }));
  return { child, pid: child.pid, t0, exited, ended: () => ended, other: async () => { await Promise.race([pipedEnd, sleep(2_000)]); return other; } };
}
/** The hook's exit by the wall time given, or undefined (the caller's finally then ends the hook: no run hangs on a full pipe). */
const exitBy = (h, byWall) => Promise.race([h.exited, sleep(Math.max(0, byWall - Date.now())).then(() => undefined)]);
const untilWall = (wall) => sleep(Math.max(0, wall - Date.now()));
async function endCall(h, stream, p) {
  if (h.ended() === undefined) {
    // A rescue only: let the hook finish against a reader, then end it.
    stream.read();
    if ((await Promise.race([h.exited, sleep(5_000).then(() => undefined)])) === undefined) { h.child.kill("SIGKILL"); await h.exited; }
  }
  stream.close();
  await releaseAndSettle(p);
}

/** The front's process note (the preload's), once it is written: its origin on the wall clock and, on Linux, the lead the hook adds. */
async function frontNote(p, h, what) {
  const find = () => { const x = processes(p).find((r) => r.pid === h.pid && r.front); return x !== undefined && Number.isFinite(x.timeOrigin) ? { ...x, leadMs: x.kernelLeadMs ?? 0 } : undefined; };
  const until = performance.now() + 10_000;
  while (performance.now() < until && h.ended() === undefined) { const x = find(); if (x !== undefined) return x; await sleep(10); }
  const last = find();
  if (last !== undefined) return last;
  assert.fail(what + " SETUP: the front (pid " + h.pid + ") left no process note with its origin");
}
/** After the race-safe wait: the front's own clock when it called process.exit, counted as the hook counts (its lead added). */
function frontLeftAt(p, h, what) {
  const x = processes(p).find((r) => r.pid === h.pid && r.front);
  assert.ok(x !== undefined && Number.isFinite(x.ended?.perf), what + ": the front left an exit note with its own clock: " + JSON.stringify(x?.ended ?? null));
  return x.ended.perf + (x.kernelLeadMs ?? 0);
}
const replyOf = (on, text, other, code) => (on === "stderr" ? { stdout: other, stderr: text, code } : { stdout: text, stderr: other, code });
const noAllow = (what, ...texts) => { for (const t of texts) assert.doesNotMatch(t, ALLOW_FORM, what + ": no allow form on either stream"); };

/**
 * One call against a host stream of the given kind. "script" does the row's own steps once the front's note is there and
 * returns the wall time by which the hook must have left (two seconds are added). Returns what the host got: reply (the
 * stream's text after the filler, the other stream, the exit code), and leftAt: the front's own clock at its exit.
 */
async function observe({ agent = "claude-code", session = true, argv, payload, on = "stderr", kind, env = {}, firstImport, what, script }) {
  const p = newProject({ agent });
  if (session) startSession(p, agent);
  const stream = hostStream(p, kind);
  const h = hostCall(p, argv, payload(p), { stream, on, env, firstImport });
  const seen = {};
  let r, text, other;
  try {
    const note = await frontNote(p, h, what);
    const byWall = await script({ p, h, stream, note, seen, limitAt: note.timeOrigin + LEFT_MS - note.leadMs });
    r = await exitBy(h, byWall + 2_000);
    if (r !== undefined) { text = stream.hookText(what); other = await h.other(); }
  } finally { await endCall(h, stream, p); }
  assert.ok(r !== undefined, what + ": the hook had not left two seconds after its bound (ended by the test)");
  return { p, h, seen, reply: replyOf(on, text, other, r.code), signal: r.signal, exitMs: r.exitMs, text, other, leftAt: frontLeftAt(p, h, what) };
}
const ccBash = (p) => events["claude-code"].tool(p, "Bash", { command: "ls" });
const heldBeforeLimit = async ({ p, limitAt }, what, hold, marginMs = 100) => {
  const heldBy = await waitHeld(p, 20_000, hold);
  assert.ok(Date.now() < limitAt - marginMs, what + " SETUP: the worker reached " + hold + " only " + Math.round(Date.now() - (limitAt - LEFT_MS)) + " ms after the front's start, too close to the limit at " + LEFT_MS + " ms");
  return heldBy;
};

for (const [agent, event, on, payload] of HOSTS) {
  const OPTIONS = { ...POSIX, skip: POSIX.skip || droppedRouteSkip([agent, event]) }; // MR-585 F2: a named skip on a dropped route
  const limit = LIMIT_MS[agent].tool;
  const atLimit = { STEP1_HOLD_WHO: "worker", ...limitNear(limit) };

  // ---------------------------------------------------------------- (a) and (b): the exception, bound of one second (at the limit)
  test("MR-569 item 2 (N1 a, b): the front's own HOOK_TIME_LIMIT refusal on a full " + on + " (" + agent + "), bound one second. Read only from 400 ms past the limit: the front is still there, and the refusal arrives whole in the host's blocking form, exit 2, within one second past the limit on the front's own clock. Never read: the same exit by the same bound, nothing of the hook on the stream, no allow form on either stream", withLinuxAccountSkip({ ...OPTIONS, timeout: 180_000 }), async (t) => {
    const what = "N1 a, b (" + agent + ", " + on + ")";
    const bound = Math.min(CAP_MS, installedMs(limit) - limit - RESERVE_MS);
    const call = (reads) => observe({ agent, argv: [BIN, agent, event], payload, on, kind: "full", env: { STEP1_HOLD: "history-open", ...atLimit }, what: what + ", read " + reads, script: async (x) => {
      await heldBeforeLimit(x, what, "the history's open");
      if (reads === "late") { await untilWall(x.limitAt + 400); x.seen.stayed = x.h.ended() === undefined; x.stream.read(); }
      return x.limitAt + CAP_MS;
    } });
    // (a) the host reads late
    const late = await call("late"), reply = late.reply, past = late.leftAt - LEFT_MS;
    t.diagnostic(what + ", read late: the front left " + Math.round(past) + " ms past its limit on its own clock (bound " + bound + " ms); the parent saw the exit " + Math.round(late.exitMs) + " ms after the spawn");
    assert.ok(late.seen.stayed, what + ": the front had left 400 ms past its limit with the host stream still full: it spent no time finishing its own refusal (the immediate exit of before MR-569 item 2)");
    assert.equal(reply.code, 2, what + ": the blocking exit code: " + reply.code + " " + late.signal);
    assert.match(reply.stderr, /HOOK_TIME_LIMIT/, what + ": the front's own reason: " + JSON.stringify(reply));
    assert.equal(frontReason(reply), "HOOK_TIME_LIMIT", what + ": " + JSON.stringify(reply));
    assertHostBlockingForm(agent, reply, what); // both streams, byte for byte: the refusal whole and nothing else
    noAllow(what, late.text, late.other);
    assert.ok(past >= 300, what + ": the front left " + Math.round(past) + " ms past its limit, before its reader began at 400 ms: the refusal cannot have been delivered in the extra time");
    assert.ok(past <= bound + TIMER_SLACK_MS, what + ": the front left " + Math.round(past) + " ms past its limit, later than min(1 s, host time less 250 ms) = " + bound + " ms");
    // (b) the host never reads
    const never = await call("never"), pastNever = never.leftAt - LEFT_MS;
    t.diagnostic(what + ", never read: the front left " + Math.round(pastNever) + " ms past its limit on its own clock (bound " + bound + " ms); the parent saw the exit " + Math.round(never.exitMs) + " ms after the spawn");
    assert.equal(never.reply.code, reply.code, what + ", never read: the same blocking exit code as the delivered refusal: " + never.reply.code + " " + never.signal);
    assert.equal(never.text, "", what + ", never read: the stream was full to the end, so no byte of the hook is on it");
    noAllow(what + ", never read", never.text, never.other);
    if (agent === "claude-code") assert.equal(never.other, "", what + ", never read: nothing on standard output");
    assert.ok(pastNever >= -TIMER_SLACK_MS, what + ", never read: the front left " + Math.round(-pastNever) + " ms BEFORE its limit: this was not its limit refusal");
    assert.ok(pastNever <= bound + TIMER_SLACK_MS, what + ", never read: the front left " + Math.round(pastNever) + " ms past its limit, later than min(1 s, host time less 250 ms) = " + bound + " ms");
  });

  // ---------------------------------------------------------------- past the absolute end: no extension (the attempt of before)
  // front.ts refuse: the extended delivery ends at finishBy = min(limit + 1 s, installed timeout less 250 ms), an ABSOLUTE
  // instant on the front's clock (MR-569 item 2 and its addendum: "up to 1 s after that limit"). A front first reached NEAR_MS
  // before its installed timeout stands at installed less NEAR_MS, which is past limit + 1 s for every tool limit of this
  // edition, so the exception does not apply (finishTimeout is false) and the cap is the time left to the limit: none. The
  // refusal is attempted at once, as before the exception. A relative bound (min(1 s, host time less 250 ms) from the
  // refusal, here NEAR_MS - 250 ms) would keep the front on a full stream: that wait is what the last assertion excludes.
  // No row of this loop reaches "the host's bound" (installed less 250 ms earlier than limit + 1 s): that needs a tool limit
  // under 5 s, and the tool limits are 24 s and more (support/step1-harness.mjs INSTALLED_S; the SETUP assertions below hold
  // the premise). The row with an injected shorter host timeout (MR-577 M4) is at the end of this file.
  test("MR-569 item 2 (N1 a, b; past the absolute end): a front spent at its entry " + NEAR_MS + " ms before its installed timeout is already past its limit plus one second, so its HOOK_TIME_LIMIT refusal (" + agent + ", " + on + ") gets no extra time and is attempted at once as before: whole in the host's blocking form on a stream that takes bytes, exit 2; on a full " + on + " never read the same exit, nothing of the hook on the stream, no allow form, and the front leaves at once, with no wait", withLinuxAccountSkip({ ...OPTIONS, timeout: 120_000 }), async (t) => {
    const what = "N1 past the absolute end (" + agent + ", " + on + ")";
    const enteredAt = installedMs(limit) - NEAR_MS, finishBy = Math.min(limit + CAP_MS, installedMs(limit) - RESERVE_MS);
    assert.ok(enteredAt >= finishBy, what + " SETUP: the front is first reached at " + enteredAt + " ms, before the absolute end of the extended delivery at " + finishBy + " ms: this premise has room and belongs to the rows of the exception");
    assert.ok(NEAR_MS - RESERVE_MS - TIMER_SLACK_MS > 500, what + " SETUP: a bound counted from the refusal (" + (NEAR_MS - RESERVE_MS) + " ms) must be told from no wait at all (under 500 ms)");
    const call = (kind) => observe({ agent, argv: [BIN, agent, event], payload, on, kind, env: spentAtEntry(limit, NEAR_MS), what: what + ", " + kind, script: async () => Date.now() + 18_000 });
    const taking = await call("taking"), full = await call("full"), reply = taking.reply;
    t.diagnostic(what + ": the front left " + Math.round(taking.leftAt) + " ms (taking) and " + Math.round(full.leftAt) + " ms (full, never read) after its start on its own clock (first reached at " + enteredAt + " ms of its budget; absolute end " + finishBy + " ms)");
    assert.equal(reply.code, 2, what + ": the blocking exit code: " + reply.code + " " + taking.signal + " " + JSON.stringify(reply));
    assert.match(reply.stderr, /HOOK_TIME_LIMIT/, what + ": the front's own reason, whole: " + JSON.stringify(reply));
    assert.equal(frontReason(reply), "HOOK_TIME_LIMIT", what + ": " + JSON.stringify(reply));
    assertHostBlockingForm(agent, reply, what); // both streams, byte for byte: the refusal whole and nothing else
    assert.equal(full.reply.code, reply.code, what + ", full: the same blocking exit code as the delivered refusal: " + full.reply.code + " " + full.signal);
    assert.equal(full.text, "", what + ", full: the stream was full to the end, so no byte of the hook is on it");
    for (const run of [taking, full]) noAllow(what, run.text, run.other);
    if (agent === "claude-code") for (const run of [taking, full]) assert.equal(run.other, "", what + ": nothing on standard output");
    assert.ok(full.leftAt - taking.leftAt < 500, what + ": against the full stream the front left " + Math.round(full.leftAt - taking.leftAt) + " ms later than against the taking one: past the absolute end this refusal gets no extra time (a bound counted from the refusal would hold it about " + (NEAR_MS - RESERVE_MS) + " ms)");
  });

  // ---------------------------------------------------------------- no worker reply and no allow in the extra time
  test("MR-569 item 2 (N1, the decision stays closed): the worker's allow is let go 250 ms past the limit, while the front's HOOK_TIME_LIMIT refusal waits on a full " + on + " (" + agent + "): the host gets the refusal only, whole, exit 2, never the allow; the worker handed in its reply and got no \"written\"", withLinuxAccountSkip({ ...OPTIONS, timeout: 120_000 }), async (t) => {
    const what = "N1 closed decision (" + agent + ", " + on + ")";
    const run = await observe({ agent, argv: [BIN, agent, event], payload, on, kind: "full", env: { STEP1_HOLD: "reply-handover", ...atLimit }, what, script: async (x) => {
      // An allow handed in before the limit is rightly delivered: the reply must be ready, and still held, when the limit comes.
      x.seen.heldBy = await heldBeforeLimit(x, what, "the worker's reply hand-over");
      x.seen.limitAt = x.limitAt;
      await untilWall(x.limitAt + 250);
      x.seen.stayed = x.h.ended() === undefined;
      release(x.p); // the worker's reply (an allow) goes to the front now, inside the extra time
      await untilWall(x.limitAt + 600);
      x.stream.read();
      return x.limitAt + CAP_MS;
    } });
    const { p, h, seen, reply } = run, past = run.leftAt - LEFT_MS;
    assert.ok(seen.stayed, what + ": the front had left 250 ms past its limit with the host stream still full, so the worker's reply met no extra time (the immediate exit of before MR-569 item 2)");
    assert.equal(reply.code, 2, what + ": the blocking exit code, not the allow's: " + reply.code + " " + run.signal);
    assert.match(reply.stderr, /HOOK_TIME_LIMIT/, what + ": the front's own reason: " + JSON.stringify(reply));
    noAllow(what, run.text, run.other);
    assert.equal(frontReason(reply), "HOOK_TIME_LIMIT", what + ": " + JSON.stringify(reply));
    assertHostBlockingForm(agent, reply, what); // both streams, byte for byte: the refusal and nothing else
    // The witness that the reply did arrive in the extra time, and that no "written" followed it (L4, L5).
    const mine = processes(p).filter((x) => x.worker && x.ppid === h.pid);
    assert.equal(mine.length, 1, what + ": one worker of this front: " + JSON.stringify(mine.map((x) => x.argv)));
    assert.ok(seen.heldBy.some((x) => x.pid === mine[0].pid && x.what === "reply-handover"), what + ": it was this worker that was held at its reply: " + JSON.stringify(seen.heldBy));
    const released = join(p.s1, "released." + mine[0].pid);
    assert.ok(existsSync(released), what + ": the worker was let go");
    const releasedAt = JSON.parse(readFileSync(released, "utf8")).at;
    assert.ok(releasedAt >= seen.limitAt + 200, what + ": the worker's reply was let go " + Math.round(releasedAt - seen.limitAt) + " ms past the front's limit (inside the extra time)");
    assert.equal(mine[0].ended?.fd3Writes, 1, what + ": the worker made one write on descriptor 3 (its reply) and no second (\"done\" follows only the front's \"written\"): " + JSON.stringify(mine[0].ended ?? null));
    t.diagnostic(what + ": reply let go " + Math.round(releasedAt - seen.limitAt) + " ms past the limit; the front left " + Math.round(past) + " ms past it on its own clock");
    assert.ok(past >= 500 && past <= CAP_MS + TIMER_SLACK_MS, what + ": the front left " + Math.round(past) + " ms past its limit (its reader began at 600 ms; bound one second)");
  });
}

// ---------------------------------------------------------------- (c) the contrasts: behaviour unchanged
// Each contrast runs twice: against a stream that takes bytes (which refusal it is, whole), and against a full stream never
// read (when the front leaves). None of them may stay for the extra second.

test("MR-569 item 2 (N1 c, a session event): a Claude Code SessionStart whose worker is held past the limit answers HOOK_TIME_LIMIT in the session form, exit 1; on a full standard error never read it leaves at its limit as before, not up to a second later", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async (t) => {
  const what = "N1 c (session)";
  assert.ok(frontIsOn(["claude-code", "SessionStart"]), what + " SETUP: the front is on for this session event on this system");
  const call = (kind) => observe({ session: false, argv: [BIN, "claude-code", "SessionStart"], payload: (p) => events["claude-code"].start(p, "n1c-" + kind), kind,
    env: { STEP1_HOLD: "history-open", STEP1_HOLD_WHO: "worker", ...limitNear(LIMIT_MS["claude-code"].start) }, what: what + ", " + kind, script: async (x) => { await heldBeforeLimit(x, what, "the history's open"); return x.limitAt + CAP_MS; } });
  const taking = await call("taking"), full = await call("full");
  const past = { taking: taking.leftAt - LEFT_MS, full: full.leftAt - LEFT_MS };
  t.diagnostic(what + ": the front left " + Math.round(past.taking) + " ms (taking) and " + Math.round(past.full) + " ms (full, never read) past its limit on its own clock");
  assert.equal(taking.reply.code, 1, what + ": the session's failure exit: " + taking.reply.code + " " + taking.signal);
  assert.match(taking.reply.stderr, /the session hook reached its time limit\. \[HOOK_TIME_LIMIT\]/, what + ": the session form of the front's own reason, whole: " + JSON.stringify(taking.reply));
  assert.equal(full.reply.code, taking.reply.code, what + ", full: the same exit: " + full.reply.code + " " + full.signal);
  assert.equal(full.text, "", what + ", full: the stream was full to the end");
  for (const kind of ["taking", "full"]) assert.ok(past[kind] >= -TIMER_SLACK_MS && past[kind] <= 2 * TIMER_SLACK_MS, what + " (" + kind + "): the front left " + Math.round(past[kind]) + " ms past its limit: a session refusal gets no extra time (the cap is the time left to the limit, here none)");
});

test("MR-569 item 2 (N1 c, HOOK_NO_ANSWER): a worker that is ended 400 ms before the limit with half a reply written: the front answers HOOK_NO_ANSWER, exit 2; on a full standard error never read it leaves by its limit as before (the cap is the time left to the limit), not a second after the refusal began", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async (t) => {
  const what = "N1 c (HOOK_NO_ANSWER)";
  const call = (kind) => observe({ argv: [BIN, "claude-code", "PreToolUse"], payload: ccBash, kind,
    env: { STEP1_HOLD: "reply-handover", STEP1_HOLD_WHO: "worker", STEP1_WORKER_MODE: "frame-cut", ...limitNear(LIMIT_MS["claude-code"].tool) }, what: what + ", " + kind, script: async (x) => {
      x.seen.heldBy = await heldBeforeLimit(x, what, "the worker's reply hand-over", 500);
      await untilWall(x.limitAt - 400);
      release(x.p); // frame-cut: half the reply, then the worker ends itself with SIGKILL
      return x.limitAt + CAP_MS;
    } });
  const taking = await call("taking"), full = await call("full"), reply = taking.reply;
  const past = { taking: taking.leftAt - LEFT_MS, full: full.leftAt - LEFT_MS };
  t.diagnostic(what + ": the front left " + Math.round(past.taking) + " ms (taking) and " + Math.round(past.full) + " ms (full, never read) relative to its limit on its own clock");
  assert.equal(reply.code, 2, what + ": the blocking exit code: " + reply.code + " " + taking.signal);
  assert.match(reply.stderr, /HOOK_NO_ANSWER/, what + ": the front's reason: " + JSON.stringify(reply));
  assert.equal(frontReason(reply), "HOOK_NO_ANSWER", what + ": " + JSON.stringify(reply));
  assertHostBlockingForm("claude-code", reply, what);
  assert.ok(past.taking <= -100, what + " SETUP: on the taking stream the front answered " + Math.round(past.taking) + " ms relative to its limit; the no-answer must fall before the limit for this contrast");
  for (const run of [taking, full]) {
    assert.ok(run.seen.heldBy.some((x) => x.worker && !alive(x.pid)), what + ": the held worker is gone (ended at its cut reply): " + JSON.stringify(run.seen.heldBy));
    noAllow(what, run.text, run.other);
  }
  assert.equal(full.reply.code, reply.code, what + ", full: the same blocking exit code: " + full.reply.code + " " + full.signal);
  assert.equal(full.text, "", what + ", full: the stream was full to the end");
  assert.ok(past.full <= TIMER_SLACK_MS, what + ": on the full stream the front left " + Math.round(past.full) + " ms past its limit: HOOK_NO_ANSWER keeps the time left to the limit as its cap (about 400 ms here), not a second from the refusal");
});

/** The two contrasts whose refusal comes at the front's entry: the same call against a taking and a full stream; no wait on the full one. */
async function atEntryContrast(t, what, spec, reason) {
  const call = (kind) => observe({ ...spec, kind, what: what + ", " + kind, script: async () => Date.now() + 18_000 });
  const taking = await call("taking"), full = await call("full"), reply = taking.reply;
  t.diagnostic(what + ": the front left " + Math.round(taking.leftAt) + " ms (taking) and " + Math.round(full.leftAt) + " ms (full, never read) after its start on its own clock");
  assert.equal(reply.code, 2, what + ": the blocking exit code: " + reply.code + " " + taking.signal + " " + JSON.stringify(reply));
  assert.match(reply.stderr, /HOOK_TIME_LIMIT/, what + ": the front's own reason, whole: " + JSON.stringify(reply));
  assert.equal(frontReason(reply), "HOOK_TIME_LIMIT", what + ": " + JSON.stringify(reply));
  assert.match(reply.stderr, reason, what + ": this refusal's own wording: " + JSON.stringify(reply.stderr));
  assertHostBlockingForm("claude-code", reply, what);
  assert.equal(full.reply.code, reply.code, what + ", full: the same blocking exit code: " + full.reply.code + " " + full.signal);
  assert.equal(full.text, "", what + ", full: the stream was full to the end");
  for (const run of [taking, full]) { noAllow(what, run.text, run.other); assert.equal(run.other, "", what + ": nothing on standard output"); }
  assert.ok(full.leftAt - taking.leftAt < 500, what + ": against the full stream the front left " + Math.round(full.leftAt - taking.leftAt) + " ms later than against the taking one: this refusal gets no extra time");
}

test("MR-569 item 2 (N1 c, the budget unavailable): dist/front.js runNodeFront with the product's own budget failure (guard-clock nodeGuardBudget: HOOK_TIME_LIMIT without a limit): the refusal is whole on a stream that takes bytes, exit 2; on a full standard error never read the front leaves at once as before, not a second later", { ...POSIX, timeout: 180_000 }, async (t) => {
  await atEntryContrast(t, "N1 c (budget unavailable)", { session: false, argv: [DRIVER, "claude-code", "PreToolUse"], payload: ccBash }, /the hook's time limit; the call is refused/);
});

test("MR-569 item 2 (N1 c, a bound of zero): a front spent at its entry 150 ms before its installed timeout (host time less 250 ms is under zero): its HOOK_TIME_LIMIT refusal is attempted at once as before: whole on a stream that takes bytes, exit 2; on a full standard error never read the front leaves at once, with no wait", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async (t) => {
  const limit = LIMIT_MS["claude-code"].tool;
  await atEntryContrast(t, "N1 c (zero bound)", { argv: [BIN, "claude-code", "PreToolUse"], payload: ccBash, env: spentAtEntry(limit, 150) }, new RegExp("the hook's time limit of " + limit / 1000 + " s"));
});

// ---------------------------------------------------------------- MR-577 M4: the host's bound, with an injected shorter host timeout
// With the product's table the absolute end of the extended delivery is always "the limit plus one second" (see the loop above).
// Here the installed timeout of the call is M4_TIMEOUT_S seconds, injected into the front's own process (support/
// step1-front-short-timeout-child.mjs: the table's one number, in memory). Then the limit is M4_LIMIT, the host's own end
// M4_HOST, and the end of the extended delivery is the EARLIER bound, the host's end less 250 ms (M4_END), M4_GAP ms before
// "the limit plus one second". The front is spent at its entry (its wall clock ahead by the limit), so its own HOOK_TIME_LIMIT
// refusal starts at once; what is measured is where the delivery of that refusal stops.
const M4_TIMEOUT_S = 4, M4_LIMIT = M4_TIMEOUT_S * 800, M4_HOST = (M4_LIMIT * 5) / 4, M4_END = M4_HOST - RESERVE_MS, M4_GAP = M4_LIMIT + CAP_MS - M4_END;
/**
 * macOS only. The driver registers its rewrite of bin/guard-events.mjs as its own first statement, but on macOS the harness's
 * account preload runs before the driver and already loads that module (support/step1-account-preload.mjs imports #test-seams;
 * support/seams-live.mjs imports ACCOUNT_ENTRY_TOKENS from ../../bin/guard-events.mjs), so the driver's rewrite came too late and
 * the driver stopped with its exit 70 ("the shorter installed timeout was not injected"). The same rewrite (the same lines as
 * in support/step1-front-short-timeout-child.mjs: the one number of the row, in memory, nothing on disk) is therefore
 * registered by an --import placed before the account preload. The driver still checks that the table it reads holds the
 * injected number, and still exits 70 when it does not. Elsewhere there is no account preload and nothing is added.
 */
function m4FirstImport(host, event, seconds) {
  if (process.platform !== "darwin") return undefined;
  const hook = [
    "const HOST = " + JSON.stringify(host) + ", EVENT = " + JSON.stringify(event) + ", SECONDS = " + JSON.stringify(seconds) + ";",
    "export async function load(url, context, nextLoad) {",
    "  const result = await nextLoad(url, context);",
    "  if (!url.endsWith('/bin/guard-events.mjs')) return result;",
    "  const lines = Buffer.from(result.source).toString('utf8').split('\\n');",
    "  const at = lines.findIndex((l) => l.trimStart().startsWith(JSON.stringify(HOST) + ': Object.freeze({') || l.trimStart().startsWith(HOST + ': Object.freeze({'));",
    "  const key = ' ' + EVENT + ': ', from = at < 0 ? -1 : lines[at].indexOf(key);",
    "  if (from < 0) throw new Error('step1-timeout-delivery M4: the row of ' + HOST + ' ' + EVENT + ' was not found in HOOK_TIMEOUTS');",
    "  let to = from + key.length;",
    "  while (lines[at][to] >= '0' && lines[at][to] <= '9') to += 1;",
    "  if (to === from + key.length) throw new Error('step1-timeout-delivery M4: no number in the row of ' + HOST + ' ' + EVENT);",
    "  lines[at] = lines[at].slice(0, from + key.length) + SECONDS + lines[at].slice(to);",
    "  return { ...result, source: lines.join('\\n') };",
    "}",
  ].join("\n");
  const module = "import { register } from \"node:module\"; register(" + JSON.stringify("data:text/javascript," + encodeURIComponent(hook)) + ");";
  return "--import=data:text/javascript," + encodeURIComponent(module);
}
test("MR-577 M4: with an injected shorter host timeout (" + M4_TIMEOUT_S + " s; limit " + M4_LIMIT + " ms) the delivery of the front's own HOOK_TIME_LIMIT refusal stops at the host timeout less 250 ms (" + M4_END + " ms), not at the limit plus one second (" + (M4_LIMIT + CAP_MS) + " ms). Full standard error never read: the front leaves at " + M4_END + " ms on its own clock, before the host's end, exit 2, nothing of the hook on the stream. Read from " + (M4_END - 250) + " ms: the front was still there and the refusal arrives whole in the host's blocking form", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async (t) => {
  const what = "M4 (claude-code, stderr)";
  assert.ok(M4_END < M4_LIMIT + CAP_MS && M4_GAP > TIMER_SLACK_MS + 100, what + " SETUP: the host's bound (" + M4_END + " ms) is the earlier one, by " + M4_GAP + " ms, more than a late timer could cover");
  assert.ok(Math.min(LIMIT_MS["claude-code"].tool + CAP_MS, installedMs(LIMIT_MS["claude-code"].tool) - RESERVE_MS) === LIMIT_MS["claude-code"].tool + CAP_MS, what + " SETUP: with the product's own table the limit plus one second is the earlier bound, which is why the timeout is injected");
  const env = { M4_HOST_TIMEOUT_S: String(M4_TIMEOUT_S), STEP1_FRONT_WALL_OFFSET_MS: String(M4_LIMIT) };
  /** The wall time at which the front's own elapsed time reads "ms" (its wall clock runs M4_LIMIT ahead of its origin). */
  const wallAt = (note, ms) => note.timeOrigin - note.leadMs + (ms - M4_LIMIT);
  const call = (reads) => observe({ session: false, argv: [SHORT_DRIVER, "claude-code", "PreToolUse"], payload: ccBash, kind: "full", env, firstImport: m4FirstImport("claude-code", "PreToolUse", M4_TIMEOUT_S), what: what + ", read " + reads, script: async (x) => {
    if (reads === "late") { await untilWall(wallAt(x.note, M4_END - 250)); x.seen.stayed = x.h.ended() === undefined; x.stream.read(); }
    return wallAt(x.note, M4_END);
  } });
  /** The front's own notes: its entry reading (it must be spent, with room before the end), and the injected limit it ran with. */
  const notes = (run, label) => {
    const file = join(run.p.s1, "m4-" + run.h.pid + ".json");
    assert.ok(existsSync(file), label + ": the front left its note (it ran with the injected timeout): exit " + run.reply.code + " " + JSON.stringify(run.reply.stderr));
    const note = JSON.parse(readFileSync(file, "utf8"));
    assert.deepEqual([note.seconds, note.limitMs], [M4_TIMEOUT_S, M4_LIMIT], label + ": the front ran with the injected installed timeout and its limit");
    const entry = note.records.find((r) => r.kind === "front-entry");
    assert.ok(entry !== undefined && entry.limitMs === M4_LIMIT && entry.spentAtEntry === true, label + ": the front was spent at its entry, with the injected limit: " + JSON.stringify(entry));
    assert.ok(entry.elapsedAtPairMs < M4_END - 300, label + " SETUP: the front was first reached at " + Math.round(entry.elapsedAtPairMs) + " ms of its budget, too close to the end at " + M4_END + " ms for the bound to be told from an immediate exit");
    return { entry, delivery: note.records.find((r) => r.kind === "front-refusal-delivery") };
  };
  /** The front's own elapsed time at its exit: its exit note's clock, plus the constant its wall clock runs ahead. */
  const leftAtElapsed = (run) => run.leftAt + M4_LIMIT;

  // Never read: the front stays for its refusal until the host's bound, and leaves there.
  const never = await call("never"), n = notes(never, what + ", never read"), neverLeft = leftAtElapsed(never);
  t.diagnostic(what + ", never read: the front was first reached at " + Math.round(n.entry.elapsedAtPairMs) + " ms and left at " + Math.round(neverLeft) + " ms of its budget (host's end " + M4_HOST + " ms; bound " + M4_END + " ms; limit plus one second " + (M4_LIMIT + CAP_MS) + " ms)");
  // Its exit code is compared below with the delivered refusal's (the read-late run), where the bytes are.
  assert.equal(never.text, "", what + ", never read: the stream was full to the end, so no byte of the hook is on it");
  assert.equal(never.other, "", what + ", never read: nothing on standard output");
  noAllow(what, never.text, never.other);
  assert.ok(neverLeft >= M4_END - 20, what + ", never read: the front left at " + Math.round(neverLeft) + " ms, before the host's bound at " + M4_END + " ms: it did not stay to finish its own refusal");
  assert.ok(neverLeft <= M4_END + TIMER_SLACK_MS, what + ", never read: the front left at " + Math.round(neverLeft) + " ms, later than the host's installed timeout less 250 ms (" + M4_END + " ms, with " + TIMER_SLACK_MS + " ms for a late timer): the delivery did not stop at the host's bound (the limit plus one second would be " + (M4_LIMIT + CAP_MS) + " ms)");
  assert.ok(neverLeft < M4_HOST, what + ", never read: the front left before the host's own end at " + M4_HOST + " ms");

  // Read late, still inside the bound: the same refusal arrives whole.
  const late = await call("late"), l = notes(late, what + ", read late"), lateLeft = leftAtElapsed(late), reply = late.reply;
  t.diagnostic(what + ", read late: the front was first reached at " + Math.round(l.entry.elapsedAtPairMs) + " ms and left at " + Math.round(lateLeft) + " ms of its budget");
  assert.ok(late.seen.stayed, what + ", read late: the front had left " + (M4_END - 250) + " ms into its budget with the host stream still full");
  assert.equal(reply.code, 2, what + ", read late: the blocking exit code: " + reply.code + " " + late.signal);
  assert.equal(never.reply.code, reply.code, what + ", never read: the same blocking exit code as the delivered refusal: " + never.reply.code + " " + never.signal);
  assert.equal(frontReason(reply), "HOOK_TIME_LIMIT", what + ", read late: " + JSON.stringify(reply));
  assert.match(reply.stderr, new RegExp("the hook's time limit of " + M4_LIMIT / 1000 + " s"), what + ", read late: the refusal names the injected limit: " + JSON.stringify(reply.stderr));
  assertHostBlockingForm("claude-code", reply, what + ", read late"); // both streams, byte for byte: the refusal whole and nothing else
  noAllow(what, late.text, late.other);
  assert.ok(lateLeft <= M4_END + TIMER_SLACK_MS && lateLeft < M4_HOST, what + ", read late: the front left at " + Math.round(lateLeft) + " ms, by the host's bound and before the host's end");
});

// ---------------------------------------------------------------- MR-577 M4, the held-worker form (addendum 74 item 3; plan 09 rulings 02)
// The same injected installed timeout, and this time nothing else is moved: a real session of the project (on macOS the
// harness's private account binding admits it), the front's clock untouched, its worker held at the history's open. The front
// reaches its limit M4_LIMIT ms after its start with no answer, refuses with its own HOOK_TIME_LIMIT, and the delivery of that
// refusal on a full standard error stops at the host's bound M4_END. Every process of the call (the front and its worker)
// loads the file-access trace before the harness's preload: zero accesses under the account's real .irontrellis folder.
const TRACE_TEMPLATE = process.env.FS_TRACE_567;
const HELD_SKIP = process.platform !== "darwin" ? "NAMED SKIP, NOT A PASS: the held-worker M4 row runs on the Mac only (it needs a real session under the checkout account binding, which exists only on macOS); this is " + process.platform
  : TRACE_TEMPLATE === undefined || TRACE_TEMPLATE === "" ? "SKIPPED, NOT A PASS: set FS_TRACE_567 to the absolute path of the fs-trace-567.mjs template" : false;
test("MR-577 M4, held worker (macOS, under the account binding and the file trace): in a real session with the worker held at the history's open and an injected shorter host timeout (" + M4_TIMEOUT_S + " s; limit " + M4_LIMIT + " ms), the front refuses at its limit with HOOK_TIME_LIMIT and the delivery stops at the host timeout less 250 ms (" + M4_END + " ms), not at the limit plus one second (" + (M4_LIMIT + CAP_MS) + " ms). Full standard error never read: the front leaves at " + M4_END + " ms on its own clock, before the host's end, nothing of the hook on the stream, the worker still held. Read from " + (M4_END - 250) + " ms: the refusal arrives whole in the host's blocking form. The trace records no file access under the account's real .irontrellis folder", { skip: HELD_SKIP, timeout: 300_000 }, async (t) => {
  const what = "M4 held worker (claude-code, stderr)";
  assert.ok(isAbsolute(TRACE_TEMPLATE) && existsSync(TRACE_TEMPLATE), "FS_TRACE_567 names the template: " + TRACE_TEMPLATE);
  assert.ok(M4_END < M4_LIMIT + CAP_MS && M4_GAP > TIMER_SLACK_MS + 100, what + " SETUP: the host's bound (" + M4_END + " ms) is the earlier one, by " + M4_GAP + " ms, more than a late timer could cover");
  /** fs-trace-567.mjs as a tool: no product code, no test condition; PATH only. */
  const traceTool = (args) => { const r = plain.spawnSync(process.execPath, [TRACE_TEMPLATE, ...args], { encoding: "utf8", timeout: 60_000, env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }); assert.ifError(r.error); return r; };
  const call = async (reads) => {
    const label = what + ", read " + reads;
    const p = newProject({ agent: "claude-code" });
    startSession(p, "claude-code");
    const copy = join(p.root, "trace-" + reads + ".mjs"), notes = join(p.root, "trace-" + reads + ".jsonl");
    const made = traceTool(["make-copy", copy, notes]);
    assert.equal(made.status, 0, label + ": fs-trace-567 make-copy: " + made.stdout + made.stderr);
    // The trace first, then the shorter timeout, both before the harness's preload (the account binding), which hostCall would otherwise put in front.
    const env = { M4_HOST_TIMEOUT_S: String(M4_TIMEOUT_S), STEP1_HOLD: "history-open", STEP1_HOLD_WHO: "worker", NODE_OPTIONS: preloadOptions() };
    const firstImport = "--import=" + pathToFileURL(copy).href + " " + m4FirstImport("claude-code", "PreToolUse", M4_TIMEOUT_S);
    const stream = hostStream(p, "full");
    const h = hostCall(p, [SHORT_DRIVER, "claude-code", "PreToolUse"], ccBash(p), { stream, on: "stderr", env, firstImport });
    const seen = {};
    let r, text, other;
    try {
      const note = await frontNote(p, h, label);
      /** The wall time at which the front's own elapsed time reads "ms" (its clock is not moved in this row). */
      const wallAt = (ms) => note.timeOrigin - note.leadMs + ms;
      seen.heldBy = await waitHeld(p, 20_000, "the history's open");
      assert.ok(Date.now() < wallAt(M4_LIMIT) - 100, label + " SETUP: the worker reached the history's open only " + Math.round(Date.now() - wallAt(0)) + " ms after the front's start, too close to the limit at " + M4_LIMIT + " ms");
      if (reads === "late") { await untilWall(wallAt(M4_END - 250)); seen.stayed = h.ended() === undefined; stream.read(); }
      r = await exitBy(h, wallAt(M4_END) + 2_000);
      seen.workersHeldAtExit = seen.heldBy.filter((x) => x.worker).map((x) => alive(x.pid));
      if (r !== undefined) { text = stream.hookText(label); other = await h.other(); }
    } finally { await endCall(h, stream, p); }
    assert.ok(r !== undefined, label + ": the hook had not left two seconds after its bound (ended by the test)");
    // The front's own notes: it ran with the injected timeout, and it was NOT spent at its entry (the other M4 row's premise).
    const file = join(p.s1, "m4-" + h.pid + ".json");
    assert.ok(existsSync(file), label + ": the front left its note (it ran with the injected timeout): exit " + r.code + " " + JSON.stringify(text));
    const m4 = JSON.parse(readFileSync(file, "utf8"));
    assert.deepEqual([m4.seconds, m4.limitMs], [M4_TIMEOUT_S, M4_LIMIT], label + ": the front ran with the injected installed timeout and its limit");
    const entry = m4.records.find((x) => x.kind === "front-entry");
    assert.ok(entry !== undefined && entry.limitMs === M4_LIMIT && entry.spentAtEntry === false, label + ": the front entered with the injected limit and time left: " + JSON.stringify(entry));
    assert.deepEqual(seen.workersHeldAtExit.length > 0 && seen.workersHeldAtExit.every((x) => x === true), true, label + ": a worker of this call was held at the history's open and was still there when the front left: " + JSON.stringify(seen.heldBy));
    // The file trace: every process of the call carried it and ended; none touched the account's real folder.
    const verdict = traceTool(["verify", notes]), report = JSON.parse(verdict.stdout);
    assert.equal(verdict.status, 0, label + ": fs-trace-567 verify (the real folder): " + JSON.stringify(report));
    assert.equal(report.totalHits, 0, label + ": no file access under the account's real .irontrellis folder");
    assert.ok(report.processesLoaded >= 2 && report.summaries === report.processesLoaded, label + ": the front and its worker carried the trace and ended: " + JSON.stringify(report));
    const loads = readFileSync(notes, "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line)).filter((line) => line.loaded === true);
    assert.ok(loads.some((line) => line.pid === h.pid), label + ": the front is one of the traced processes");
    for (const line of loads) assert.ok(line.roots.some((root) => root.toLowerCase() === join(userInfo().homedir, ".irontrellis").toLowerCase()), label + ": the protected root is the account's real folder: " + JSON.stringify(line.roots));
    return { p, h, seen, reply: replyOf("stderr", text, other, r.code), signal: r.signal, text, other, leftAt: frontLeftAt(p, h, label) };
  };

  // Never read: the front stays for its refusal from its limit until the host's bound, and leaves there.
  const never = await call("never");
  t.diagnostic(what + ", never read: the front left at " + Math.round(never.leftAt) + " ms on its own clock (limit " + M4_LIMIT + " ms; bound " + M4_END + " ms; host's end " + M4_HOST + " ms; limit plus one second " + (M4_LIMIT + CAP_MS) + " ms)");
  // Its exit code is compared below with the delivered refusal's (the read-late run), where the bytes are.
  assert.equal(never.text, "", what + ", never read: the stream was full to the end, so no byte of the hook is on it");
  assert.equal(never.other, "", what + ", never read: nothing on standard output");
  noAllow(what, never.text, never.other);
  assert.ok(never.leftAt >= M4_END - 20, what + ", never read: the front left at " + Math.round(never.leftAt) + " ms, before the host's bound at " + M4_END + " ms: it did not stay to finish its own refusal");
  assert.ok(never.leftAt <= M4_END + TIMER_SLACK_MS, what + ", never read: the front left at " + Math.round(never.leftAt) + " ms, later than the host's installed timeout less 250 ms (" + M4_END + " ms, with " + TIMER_SLACK_MS + " ms for a late timer): the delivery did not stop at the host's bound (the limit plus one second would be " + (M4_LIMIT + CAP_MS) + " ms)");
  assert.ok(never.leftAt < M4_HOST, what + ", never read: the front left before the host's own end at " + M4_HOST + " ms");

  // Read late, still inside the bound: the same refusal arrives whole.
  const late = await call("late"), reply = late.reply;
  t.diagnostic(what + ", read late: the front left at " + Math.round(late.leftAt) + " ms on its own clock");
  assert.ok(late.seen.stayed, what + ", read late: the front had left " + (M4_END - 250) + " ms after its start with the host stream still full");
  assert.equal(reply.code, 2, what + ", read late: the blocking exit code: " + reply.code + " " + late.signal);
  assert.equal(never.reply.code, reply.code, what + ", never read: the same blocking exit code as the delivered refusal: " + never.reply.code + " " + never.signal);
  assert.equal(frontReason(reply), "HOOK_TIME_LIMIT", what + ", read late: " + JSON.stringify(reply));
  assert.match(reply.stderr, new RegExp("the hook's time limit of " + M4_LIMIT / 1000 + " s"), what + ", read late: the refusal names the injected limit: " + JSON.stringify(reply.stderr));
  assertHostBlockingForm("claude-code", reply, what + ", read late"); // both streams, byte for byte: the refusal whole and nothing else
  noAllow(what, late.text, late.other);
  assert.ok(late.leftAt >= M4_LIMIT && late.leftAt <= M4_END + TIMER_SLACK_MS && late.leftAt < M4_HOST, what + ", read late: the front left at " + Math.round(late.leftAt) + " ms: after its limit, by the host's bound and before the host's end");
});
