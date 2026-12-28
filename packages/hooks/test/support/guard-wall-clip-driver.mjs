#!/usr/bin/env node
// TEST ONLY (Builder-owned, restricted). MR-539 addendum 30 item 2 (addendum 18 (a)): WALL_CLIP counts only a real disagreement
// between the wall deadline and the monotonic reading. The pass condition: ZERO WALL_CLIP in an idle run of 1,500 or more
// expiries with no clock step, and a nonzero count when a step is injected.
//
// A process of its own (it replaces Date.now for the stepped run, so it is never imported by a test file). Four modes:
//   listener (default)  the real listener: startDaemon (dist/daemon.js) on a Unix socket in a private folder. MR-578 (19 Dec
//                       2026): the public listener closes every connection at once, reads nothing and has no wait. Idle:
//                       connections that send nothing. Stepped: the wall clock moves forward by --step-ms before each wave and
//                       each connection sends one line as it connects. Either way each connection must be closed by the
//                       listener with zero bytes, within --close-ms (default 1000, half the old two-second wait), and the
//                       listener's stop text counts no WALL_CLIP. A connection that wrote may see that write fail (EPIPE or
//                       ECONNRESET) because the listener has already closed; no other error is allowed. What this mode showed
//                       before MR-578 (none early at the real two-second wait; one WALL_CLIP for a line met after a step) is
//                       shown in process by the next two modes.
//   wait                the wake loop replayed against ColdGuard.remainingForRead at the REAL wait (GUARD_WAIT_MS of
//                       dist/guard-limits.js, 2,000 ms), --wave of them at once, one guard each, no clock step: none may end
//                       early and none counts a WALL_CLIP. Early is a wait shorter than GUARD_WAIT_MS less 5 ms, the bound the
//                       listener run had before MR-578. (The wall deadline is a whole millisecond taken from Date.now, so it can
//                       fall up to 1 ms before the monotonic one; the shortest wait is reported to the microsecond.)
//   late-line           one guard per expiry: a listener's deadline is taken (now plus GUARD_WAIT_MS on both clocks), the wall
//                       clock moves forward by --step-ms, and then a complete line arrives: ColdGuard.dispatchFrame(line,
//                       deadline). Each must give exactly {close: "NO_HAND_BACK"}, count nothing sent, and count exactly one
//                       WALL_CLIP. Two lines per expiry, a guard each: "{}" (what the stepped listener run sent) and a complete
//                       version 2 request of the guard's own build. With --step-ms 0 (the contrast) the same two lines are not
//                       late: "{}" closes for its envelope and the request is answered, and no WALL_CLIP is counted.
//   replay              daemon.ts's wake loop replayed against ColdGuard.remainingForRead (dist/guard-handback.js) with a short
//                       deadline (--deadline-ms, default 25), one guard per expiry: many timer wakes at the sub-millisecond edge
//                       where the count once came without a step (FABLE-REVIEW-GUARD-A20-01 finding 6). Stepped: half-way through
//                       each deadline the wall clock moves forward and the loop is woken. The step is a timer and can come late, so
//                       each one is judged by the monotonic clock, read just before the step and just after the woken loop's own
//                       reading (the product counts when the deadline is more than one whole millisecond away):
//                         inTime  still so at the later reading: exactly one WALL_CLIP
//                         late    no longer so at the earlier reading: none, the time was up on both clocks
//                         open    in between: none or one
//                       Any other count is in `wrong`. The run goes on until --expiries steps came in time (`expiries`), at most
//                       three times as many attempts (`steps`).
// Options: --mode listener|replay|wait|late-line  --expiries N (default 40)  --step-ms S (default 0: no step; at least 50)
//   --wave K (default 50: listener connections, or replayed waits, open at once)  --deadline-ms X (replay)
//   --close-ms C (listener)  --expect zero|nonzero
//   --late-step N (replay, stepped: the N-th attempt's step comes 5 ms after its deadline; the rule's own check)
// Output: one JSON line {mode, expiries, requested, wallClip, stepMs, steps, node, platform, elapsedMs, ...}; exit 0 when the run
// completed and --expect (if given) holds, 1 otherwise, 2 for a usage error. The clock is injected (Date.now); nothing is slept in
// place of it and no thread is blocked.
import { mkdtempSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf("--" + name); return i < 0 ? fallback : args[i + 1]; };
const whole = (name, fallback, min) => { const n = Number(opt(name, fallback)); if (!Number.isSafeInteger(n) || n < min) { console.error("--" + name + " must be a whole number of at least " + min); process.exit(2); } return n; };
const mode = opt("mode", "listener"), expect = opt("expect", "none");
const requested = whole("expiries", 40, 1), stepMs = whole("step-ms", 0, 0), wave = whole("wave", 50, 1), deadlineMs = whole("deadline-ms", 25, 5), closeMs = whole("close-ms", 1000, 1), lateStep = whole("late-step", 0, 0);
if (!["listener", "replay", "wait", "late-line"].includes(mode) || !["zero", "nonzero", "none"].includes(expect) || (stepMs !== 0 && stepMs < 50)) { console.error("usage: guard-wall-clip-driver.mjs [--mode listener|replay|wait|late-line] [--expiries N] [--step-ms 0|>=50] [--wave K] [--deadline-ms X] [--expect zero|nonzero]"); process.exit(2); }

// The injected wall clock: the real one plus an offset that only ever moves when this driver steps it.
const realNow = Date.now;
let offset = 0, steps = 0;
if (stepMs > 0) Date.now = () => realNow() + offset;
const stepWall = () => { offset += stepMs; steps += 1; };
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const clipsIn = (text) => { const m = /^WALL_CLIP=(\d+)$/m.exec(text); return m === null ? 0 : Number(m[1]); };
const t0 = performance.now();
let expiries = 0, wallClip = 0;
const extra = {};

if (mode === "replay") {
  const { ColdGuard } = await import("../../dist/guard-handback.js");
  let guardsWithClip = 0, attempts = 0, late = 0, open = 0;
  const wrong = [];
  // The product's own condition for counting (guard-handback.ts remainingScreenMs), at a moment of the monotonic clock.
  const counts = (end, at) => Math.floor(end.mono) - Math.floor(at) > 1;
  while (expiries < requested && attempts < (stepMs > 0 ? 3 * requested : requested)) {
    attempts += 1;
    const guard = new ColdGuard("wall-clip-driver", () => undefined);
    await sleep(Math.random() * 3); // a different phase against the millisecond each time
    const end = { mono: performance.now() + deadlineMs, wall: Date.now() + deadlineMs };
    let before, after;
    await new Promise((resolve) => {
      let timer, waiting = stepMs > 0 ? 2 : 1; // the end of the wait, and the step (which may come after it)
      const ended = new Set(), done = (what) => { if (!ended.has(what)) { ended.add(what); waiting -= 1; if (waiting === 0) resolve(); } };
      // daemon.ts serveCold wake(): the remaining time, then a timer for its ceiling
      const wake = () => { clearTimeout(timer); const left = guard.remainingForRead(end); if (!(left > 0)) return done("wait"); timer = setTimeout(wake, Math.ceil(left)); };
      wake();
      if (stepMs > 0) setTimeout(() => { before = performance.now(); stepWall(); wake(); after = performance.now(); done("step"); }, attempts === lateStep ? deadlineMs + 5 : Math.floor(deadlineMs / 2));
    });
    const n = clipsIn(guard.shutdown());
    wallClip += n;
    if (n > 0) guardsWithClip += 1;
    if (stepMs === 0) { expiries += 1; continue; }
    const kind = counts(end, after) ? "inTime" : counts(end, before) ? "open" : "late";
    if (kind === "inTime") expiries += 1; else if (kind === "late") late += 1; else open += 1;
    if (kind === "inTime" ? n !== 1 : kind === "late" ? n !== 0 : n > 1) wrong.push({ attempt: attempts, kind, wallClip: n, leftAtStepMs: Math.round((end.mono - before) * 1000) / 1000 });
  }
  Object.assign(extra, { deadlineMs, guardsWithClip, ...(stepMs > 0 ? { lateSteps: late, openSteps: open, wrong } : {}) });
} else if (mode === "wait") {
  const { ColdGuard } = await import("../../dist/guard-handback.js");
  const { GUARD_WAIT_MS } = await import("../../dist/guard-limits.js");
  let shortest = Infinity, longest = 0, early = 0, wakes = 0;
  const one = async () => {
    const guard = new ColdGuard("wall-clip-driver", () => undefined);
    await sleep(Math.random() * 3);
    const at = performance.now();
    // daemon.ts serveCold before MR-578: the deadline taken when the connection was accepted, then the wake loop.
    const end = { mono: at + GUARD_WAIT_MS, wall: Date.now() + GUARD_WAIT_MS };
    await new Promise((done) => {
      const wake = () => { wakes += 1; const left = guard.remainingForRead(end); if (!(left > 0)) return done(); setTimeout(wake, Math.ceil(left)); };
      wake();
    });
    const ms = performance.now() - at;
    expiries += 1; shortest = Math.min(shortest, ms); longest = Math.max(longest, ms);
    if (ms < GUARD_WAIT_MS - 5) early += 1;
    wallClip += clipsIn(guard.shutdown());
  };
  for (let made = 0; made < requested;) {
    const n = Math.min(wave, requested - made);
    await Promise.all(Array.from({ length: n }, one));
    made += n;
  }
  Object.assign(extra, { wave, waitMs: GUARD_WAIT_MS, shortestMs: Math.floor(shortest * 1000) / 1000, longestMs: Math.round(longest), early, wakes });
} else if (mode === "late-line") {
  const { ColdGuard } = await import("../../dist/guard-handback.js");
  const { GUARD_WAIT_MS } = await import("../../dist/guard-limits.js");
  const VERSION = "wall-clip-driver";
  const NOTHING = "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0";
  const outcomes = {}, wrong = [];
  let screens = 0, noHandBack = 0, sent = 0, summariesChanged = 0;
  for (let i = 0; i < requested; i += 1) {
    const id = (i + 1).toString(16).padStart(32, "0");
    const lines = [["empty object", "{}\n"], ["request", JSON.stringify({ v: 2, kind: "request", id, clientVersion: VERSION, startedAt: Date.now(), protocol: "claude-code", event: "PreToolUse", stdin: "{}", env: {}, cwd: "/" }) + "\n"]];
    for (const [name, line] of lines) {
      const guard = new ColdGuard(VERSION, () => { screens += 1; return "PROTECTIVE"; });
      await sleep(Math.random() * 3);
      const end = { mono: performance.now() + GUARD_WAIT_MS, wall: Date.now() + GUARD_WAIT_MS };
      if (stepMs > 0) stepWall();
      const choice = guard.dispatchFrame(Buffer.from(line), end);
      const text = JSON.stringify(choice);
      outcomes[name + " " + text.replace(id, "ID")] = (outcomes[name + " " + text.replace(id, "ID")] ?? 0) + 1;
      if (text === '{"close":"NO_HAND_BACK"}') noHandBack += 1;
      sent += guard.sentToHook;
      if (guard.summary() !== NOTHING) summariesChanged += 1;
      const stop = guard.shutdown(), n = clipsIn(stop);
      wallClip += n;
      // Stepped: the whole stop text is the two lines that count nothing, then exactly WALL_CLIP=1.
      if (stepMs > 0 && stop !== "irontrellis-hook daemon: stopped (0 answered, 0 sent to the hook; 0 opens, 0 warm)\n" + NOTHING + "\nWALL_CLIP=1\n") wrong.push(stop);
    }
    expiries += 1;
  }
  Object.assign(extra, { waitMs: GUARD_WAIT_MS, lines: 2 * requested, noHandBack, sent, screens, summariesChanged, outcomes, wrongStops: wrong.length, firstWrongStop: wrong[0] ?? null });
} else {
  const { startDaemon } = await import("../../dist/daemon.js");
  const { GUARD_WAIT_MS } = await import("../../dist/guard-limits.js");
  const folder = mkdtempSync(join(tmpdir(), "wc-"));
  let daemon, shortest = Infinity, longest = 0, late = 0, clientErrors = 0, bytes = 0, writeFailures = 0;
  const errorCodes = {};
  try {
    daemon = await startDaemon(join(folder, "d.sock"));
    // One connection: open, (stepped: one line as it connects), then the listener's close. An expiry is a close by the listener
    // with no byte received and no error other than a failed write of the line to the connection the listener already closed.
    // A connection the listener has not closed within the run's bound is destroyed here and counted as a client error.
    const one = (line) => new Promise((done) => {
      const at = performance.now();
      let got = 0, code = null, settled = false;
      const c = createConnection(daemon.socketPath);
      const timer = setTimeout(() => { code = "NOT_CLOSED_BY_LISTENER"; c.destroy(); }, GUARD_WAIT_MS + 10_000);
      c.on("data", (d) => { got += d.length; });
      c.on("error", (error) => { code = String(error?.code ?? error?.message ?? error); });
      c.on("connect", () => { if (line !== undefined) c.write(line); });
      c.on("close", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const ms = performance.now() - at;
        bytes += got;
        if (code !== null) errorCodes[code] = (errorCodes[code] ?? 0) + 1;
        const writeFailed = line !== undefined && (code === "EPIPE" || code === "ECONNRESET");
        if (writeFailed) writeFailures += 1;
        if ((code !== null && !writeFailed) || got > 0) clientErrors += 1; else { expiries += 1; shortest = Math.min(shortest, ms); longest = Math.max(longest, ms); if (!(ms < closeMs)) late += 1; }
        done();
      });
    });
    for (let made = 0; made < requested;) {
      const n = Math.min(wave, requested - made);
      if (stepMs > 0) stepWall();
      const all = [];
      for (let k = 0; k < n; k += 1) { all.push(one(stepMs > 0 ? "{}\n" : undefined)); await sleep(Math.random() * 3); }
      await Promise.all(all);
      made += n;
    }
    const stop = daemon.shutdown();
    wallClip = clipsIn(stop);
    Object.assign(extra, { wave, waitMs: GUARD_WAIT_MS, closeMs, shortestMs: Math.round(shortest), longestMs: Math.round(longest), late, bytes, clientErrors, writeFailures, errorCodes,
      answered: daemon.stats.answered, fallbacks: daemon.stats.fallbacks, opens: daemon.cache.stats.opens, hits: daemon.cache.stats.hits, stopLines: stop.trimEnd().split("\n") });
  } finally {
    try { await daemon?.close(); } catch { /* reported by the counts */ }
    rmSync(folder, { recursive: true, force: true });
  }
}
const result = { mode, requested, expiries, wallClip, stepMs, steps, ...extra, node: process.version, platform: process.platform, elapsedMs: Math.round(performance.now() - t0) };
const complete = expiries === requested && (extra.clientErrors ?? 0) === 0 && (extra.early ?? 0) === 0 && (extra.late ?? 0) === 0 && (extra.wrong?.length ?? 0) === 0;
const holds = expect === "none" || (expect === "zero" ? wallClip === 0 : wallClip > 0);
console.log(JSON.stringify({ ...result, complete, expect, ok: complete && holds }));
process.exit(complete && holds ? 0 : 1);
