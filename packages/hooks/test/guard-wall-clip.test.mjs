/**
 * MR-539 addendum 30 item 2 (addendum 18 (a)). Builder-owned, restricted. WALL_CLIP counts only a real disagreement between the
 * wall deadline and the monotonic reading: ZERO in an idle run with no clock step, nonzero when a step is injected. Each run is
 * support/guard-wall-clip-driver.mjs in a process of its own (it injects the wall clock for the stepped runs); see its header for
 * the modes.
 *
 * MR-578 (19 Dec 2026) and its addendum (a): the public listener closes every connection at once and has no read wait, so the two
 * listener rows no longer show a two-second wait or a WALL_CLIP. They are kept and now assert what the listener does: every
 * connection closed by the listener, zero bytes, within the close bound, no WALL_CLIP, counters 0. The two outcomes they showed
 * before are kept in process, in two new rows (no listener, no socket):
 *   - "none early" at the real 2,000 ms wait (was: listener, idle)      -> "the screen's read wait at the real two-second deadline"
 *   - a complete line met after a forward step of the wall clock gives no hand-back and exactly one WALL_CLIP
 *     (was: listener, stepped)                                          -> "a complete line that arrives after the wall deadline"
 * The two replay rows are unchanged by it. Since 23 December 2026 the stepped one judges each step by when it really came, and a
 * third row makes one come late.
 *
 * Counts (environment): WALL_CLIP_EXPIRIES (default 40: a smoke; the pass condition is 1500 or more), WALL_CLIP_WAVE (listener
 * connections open at once, default 50), WALL_CLIP_STEP_MS (default 3000; at least 50).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "./support/spawn-guard.mjs";
import { fileURLToPath } from "node:url";

const DRIVER = fileURLToPath(new URL("./support/guard-wall-clip-driver.mjs", import.meta.url));
const POSIX = { skip: process.platform === "win32" ? "the listener serves Unix sockets only" : false };
const count = (name, fallback) => {
  const text = process.env[name];
  if (text === undefined || text === "") return fallback;
  const n = Number(text);
  if (!Number.isSafeInteger(n) || n < 1) throw new Error(name + " must be a positive whole number, not " + JSON.stringify(text));
  return n;
};
const EXPIRIES = count("WALL_CLIP_EXPIRIES", 40), WAVE = count("WALL_CLIP_WAVE", 50), STEP_MS = count("WALL_CLIP_STEP_MS", 3_000);
/** MR-578: "at once". Half the two-second wait the listener had before: a listener that still waited to read would fail it. */
const CLOSE_MS = 1_000;
const STOP_NOTHING = ["irontrellis-hook daemon: stopped (0 answered, 0 sent to the hook; 0 opens, 0 warm)",
  "declines CLIENT_VERSION=0 MALFORMED_INPUT=0 PROTECTIVE=0 WITNESS_POLICY=0 NO_VERIFIED_HANDLE=0 | withdrawals CHANGED_DURING_DECISION=0"];
// listener: a wave lasts the two-second wait; replay: about 30 ms an expiry. Twice that, and a minute.
const BOUND_MS = 60_000 + 2 * Math.max(Math.ceil(EXPIRIES / WAVE) * 2_500, EXPIRIES * 40);

/** One run of the driver: its JSON line, its exit code and its standard error. */
function drive(args) {
  return new Promise((done) => {
    const child = spawn(process.execPath, [DRIVER, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), BOUND_MS);
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code, signal) => { clearTimeout(timer); let json; try { json = JSON.parse(stdout.trim().split("\n").at(-1)); } catch { json = undefined; } done({ code, signal, json, stdout, stderr }); });
  });
}

/** The listener's side of a listener run after MR-578: every connection closed by the listener at once with zero bytes, and a
 * listener that counted nothing. A connection that wrote (the stepped run) may see only that write fail. */
function assertListenerClosed(r, wrote) {
  assert.equal(r.json.expiries, EXPIRIES, "every connection was closed by the listener: " + JSON.stringify(r.json));
  assert.equal(r.json.bytes, 0, "zero bytes came back on any connection: " + JSON.stringify(r.json));
  assert.equal(r.json.clientErrors, 0, "no connection ended with an error other than a failed write to the closed connection, and none got a byte: " + JSON.stringify(r.json));
  assert.deepEqual(Object.keys(r.json.errorCodes).filter((code) => !(wrote && (code === "EPIPE" || code === "ECONNRESET"))), [], "the only socket errors are failed writes to a connection the listener had closed: " + JSON.stringify(r.json.errorCodes));
  assert.equal(r.json.late, 0, "every connection was closed at once (within " + CLOSE_MS + " ms; before MR-578 the listener held each for its two-second wait): " + JSON.stringify(r.json));
  assert.ok(r.json.longestMs < CLOSE_MS, "the slowest close was at once: " + JSON.stringify(r.json));
  assert.equal(r.json.complete, true, "every connection was closed by the listener, none late, none with an error: " + JSON.stringify(r.json));
  assert.equal(r.json.wallClip, 0, "the listener counted a WALL_CLIP; it reads no clock for a connection it closes (MR-578): " + JSON.stringify(r.json));
  assert.deepEqual([r.json.answered, r.json.fallbacks, r.json.opens, r.json.hits], [0, 0, 0, 0], "the listener answered nothing, handed nothing back, and its cache opened and reused nothing: " + JSON.stringify(r.json));
  assert.deepEqual(r.json.stopLines, STOP_NOTHING, "the listener's stop text counts nothing and has no third line: " + JSON.stringify(r.json));
}

/** A stepped replay: EXPIRIES steps came in time and each counted exactly one WALL_CLIP; a step that came late counted none (the
 * driver's header gives the rule). A step in between may count one or none, so the total can be above EXPIRIES by those. */
function assertSteppedReplay(r) {
  assert.deepEqual(r.json.wrong, [], "one WALL_CLIP for each step in time, none for a late one: " + JSON.stringify(r.json));
  assert.equal(r.json.expiries, EXPIRIES, "enough steps came in time (else the machine was too slow to say anything): " + JSON.stringify(r.json));
  assert.equal(r.json.steps, EXPIRIES + r.json.lateSteps + r.json.openSteps, "every attempt made its step and is accounted for: " + JSON.stringify(r.json));
  assert.ok(r.json.wallClip >= EXPIRIES && r.json.wallClip <= EXPIRIES + r.json.openSteps, "one WALL_CLIP for each stepped expiry: " + JSON.stringify(r.json));
}

for (const mode of ["listener", "replay"]) {
  const opts = { ...(mode === "listener" ? POSIX : {}), timeout: BOUND_MS + 30_000 };
  if (mode === "listener") {
    test("WALL_CLIP (MR-539 addendum 30 item 2; MR-578), listener, idle: " + EXPIRIES + " connections that send nothing are each closed at once with zero bytes, and the listener counts ZERO WALL_CLIP", opts, async (t) => {
      const r = await drive(["--mode", mode, "--expiries", String(EXPIRIES), "--wave", String(WAVE), "--close-ms", String(CLOSE_MS), "--expect", "zero"]);
      t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
      assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
      assert.equal(r.json.steps, 0, "no clock step was made");
      assertListenerClosed(r, false);
      assert.equal(r.code, 0, r.stderr);
    });
    test("WALL_CLIP (MR-539 addendum 30 item 2; MR-578), listener, stepped: " + EXPIRIES + " connections, each sending a line after a forward step of the wall clock of " + STEP_MS + " ms, are each closed at once with zero bytes, and the listener counts ZERO WALL_CLIP", opts, async (t) => {
      const r = await drive(["--mode", mode, "--expiries", String(EXPIRIES), "--wave", String(WAVE), "--step-ms", String(STEP_MS), "--close-ms", String(CLOSE_MS), "--expect", "zero"]);
      t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
      assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
      assert.ok(r.json.steps > 0, "the clock step was made: " + JSON.stringify(r.json));
      assert.equal(r.json.steps, Math.ceil(EXPIRIES / WAVE), "one step for each wave: " + JSON.stringify(r.json));
      assertListenerClosed(r, true);
      assert.equal(r.code, 0, r.stderr);
    });
    continue;
  }
  test("WALL_CLIP (MR-539 addendum 30 item 2), " + mode + ", idle: " + EXPIRIES + " expiries with no clock step give ZERO WALL_CLIP", opts, async (t) => {
    const r = await drive(["--mode", mode, "--expiries", String(EXPIRIES), "--wave", String(WAVE), "--expect", "zero"]);
    t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
    assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
    assert.equal(r.json.steps, 0, "no clock step was made");
    assert.equal(r.json.expiries, EXPIRIES, "every expiry happened: " + JSON.stringify(r.json));
    assert.equal(r.json.complete, true, "every connection ended at its deadline by the listener, none early, none with an error: " + JSON.stringify(r.json));
    assert.equal(r.json.wallClip, 0, "WALL_CLIP was counted with no clock step (addendum 18 (a)): " + JSON.stringify(r.json));
    assert.equal(r.code, 0, r.stderr);
  });
  test("WALL_CLIP (MR-539 addendum 30 item 2), " + mode + ", stepped: " + EXPIRIES + " expiries, each after a forward step of the wall clock of " + STEP_MS + " ms, give a nonzero WALL_CLIP (one for each)", opts, async (t) => {
    const r = await drive(["--mode", mode, "--expiries", String(EXPIRIES), "--wave", String(WAVE), "--step-ms", String(STEP_MS), "--expect", "nonzero"]);
    t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
    assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
    assert.ok(r.json.steps > 0, "the clock step was made: " + JSON.stringify(r.json));
    assertSteppedReplay(r);
    assert.equal(r.code, 0, r.stderr);
  });
}

// The rule for a late step, made to happen: the timer that steps the clock can fire after the deadline it should cut short (a busy
// machine; GitHub, macOS, 23 December 2026: 39 WALL_CLIP for 40 steps). Then no disagreement is left to count.
test("WALL_CLIP, replay, stepped, one step after its deadline: that one counts none, and " + EXPIRIES + " steps in time still count one each", { timeout: BOUND_MS + 30_000 }, async (t) => {
  const r = await drive(["--mode", "replay", "--expiries", String(EXPIRIES), "--step-ms", String(STEP_MS), "--late-step", "1", "--expect", "nonzero"]);
  t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
  assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
  assert.ok(r.json.lateSteps >= 1, "guard: the first step came after its deadline: " + JSON.stringify(r.json));
  assertSteppedReplay(r);
  assert.equal(r.code, 0, r.stderr);
});

// The one-millisecond tolerance of the count, with both clocks fixed (the rows above meet it only by chance, in runs of many
// expiries: Date.now() gives whole milliseconds, so the wall deadline can pass up to a millisecond before the monotonic one).
test("WALL_CLIP, the count's one-millisecond tolerance with fixed clock readings: a disagreement of more than one whole millisecond is counted, a rounding difference and a pause between the two readings are not", async (t) => {
  const { remainingScreenMs } = await import("../dist/guard-handback.js");
  const read = (wall, ...mono) => {
    let clips = 0;
    const last = mono.at(-1);
    const now = [t.mock.method(performance, "now", () => mono.shift() ?? last), t.mock.method(Date, "now", () => wall)];
    try { return [remainingScreenMs({ mono: 1000.5, wall: 5000, onWallClip: () => { clips += 1; } }), clips]; }
    finally { for (const m of now) m.mock.restore(); }
  };
  assert.deepEqual(read(4990, 980.5), [10, 0], "time left on both clocks: the smaller");
  assert.deepEqual(read(5000, 980.5), [0, 1], "20 ms left on the monotonic clock when the wall deadline passed: counted once");
  assert.deepEqual(read(5000, 998.9), [0, 1], "two whole milliseconds apart: counted");
  assert.deepEqual(read(5000, 999.1), [0, 0], "one whole millisecond apart: a rounding difference, not counted");
  assert.deepEqual(read(5000, 998.9, 1000.2), [0, 0], "a pause between the two readings: the second one decides");
  assert.deepEqual(read(5000, 1000.5), [0, 0], "both deadlines passed: not counted");
});

// MR-578 addendum (a), in process (no listener, no socket). What the listener's idle row showed before MR-578 and the 25 ms
// replay does not: at the REAL wait, GUARD_WAIT_MS (2,000 ms), the screen's read wait (the wake loop over
// ColdGuard.remainingForRead) lets no wait end early, and counts no WALL_CLIP with no clock step.
test("WALL_CLIP (MR-578 addendum (a)), in process, the screen's read wait at the real two-second deadline, idle: " + EXPIRIES + " waits with no clock step: none ends early (before 2,000 ms less 5 ms) and ZERO WALL_CLIP", { timeout: BOUND_MS + 30_000 }, async (t) => {
  const r = await drive(["--mode", "wait", "--expiries", String(EXPIRIES), "--wave", String(WAVE), "--expect", "zero"]);
  t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
  assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
  assert.equal(r.json.waitMs, 2_000, "the real wait is two seconds (GUARD_WAIT_MS)");
  assert.equal(r.json.steps, 0, "no clock step was made");
  assert.equal(r.json.expiries, EXPIRIES, "every expiry happened: " + JSON.stringify(r.json));
  assert.equal(r.json.early, 0, "none early: " + JSON.stringify(r.json));
  assert.ok(r.json.shortestMs >= 2_000 - 5, "the shortest wait is the real two seconds (less 5 ms, the listener row's bound): " + JSON.stringify(r.json));
  assert.equal(r.json.complete, true, "every wait ended at its deadline, none early: " + JSON.stringify(r.json));
  assert.equal(r.json.wallClip, 0, "WALL_CLIP was counted with no clock step (addendum 18 (a)): " + JSON.stringify(r.json));
  assert.equal(r.code, 0, r.stderr);
});

// What the listener's stepped row showed before MR-578 and the replay does not: a COMPLETE line met after the wall deadline passed
// (a forward step of the wall clock, monotonic time left). ColdGuard.dispatchFrame(line, deadline) gives no hand-back
// ({close: "NO_HAND_BACK"} and nothing else), counts nothing sent, never reaches the screen, and counts exactly one WALL_CLIP.
// Two lines for each expiry, a guard each: "{}" (what the listener row sent) and a complete version 2 request of the guard's
// build. The contrast run makes no step: the same lines are then not late ("{}" closes for its envelope, the request is
// answered) and no WALL_CLIP is counted, so the NO_HAND_BACK above is the deadline's and not the line's.
test("WALL_CLIP (MR-578 addendum (a)), in process, a complete line that arrives after the wall deadline passed (a forward step of " + STEP_MS + " ms): NO_HAND_BACK and exactly one WALL_CLIP for each of " + (2 * EXPIRIES) + " lines; with no step the same lines are not late and count none", { timeout: BOUND_MS + 30_000 }, async (t) => {
  const r = await drive(["--mode", "late-line", "--expiries", String(EXPIRIES), "--step-ms", String(STEP_MS), "--expect", "nonzero"]);
  t.diagnostic("WALL-CLIP " + (r.json === undefined ? "no result" : JSON.stringify(r.json)));
  assert.ok(r.json !== undefined, "the driver printed its result: exit " + r.code + " " + r.signal + " " + r.stderr);
  assert.equal(r.json.steps, 2 * EXPIRIES, "one step before each line: " + JSON.stringify(r.json));
  assert.deepEqual(r.json.outcomes, { 'empty object {"close":"NO_HAND_BACK"}': EXPIRIES, 'request {"close":"NO_HAND_BACK"}': EXPIRIES }, "every late line is closed with no hand-back and nothing else");
  assert.equal(r.json.noHandBack, 2 * EXPIRIES, "every late line: NO_HAND_BACK: " + JSON.stringify(r.json));
  assert.deepEqual([r.json.sent, r.json.screens, r.json.summariesChanged], [0, 0, 0], "nothing was handed back, the screen was never asked, and no total changed: " + JSON.stringify(r.json));
  assert.equal(r.json.wallClip, 2 * EXPIRIES, "exactly one WALL_CLIP for each late line: " + JSON.stringify(r.json));
  assert.equal(r.json.wrongStops, 0, "each guard's stop text is the two lines that count nothing and then WALL_CLIP=1: " + JSON.stringify(r.json.firstWrongStop));
  assert.equal(r.code, 0, r.stderr);
  const c = await drive(["--mode", "late-line", "--expiries", String(EXPIRIES), "--expect", "zero"]);
  t.diagnostic("WALL-CLIP contrast " + (c.json === undefined ? "no result" : JSON.stringify(c.json)));
  assert.ok(c.json !== undefined, "the driver printed its contrast result: exit " + c.code + " " + c.signal + " " + c.stderr);
  assert.equal(c.json.steps, 0, "contrast: no clock step was made");
  assert.deepEqual(c.json.outcomes, { 'empty object {"close":"ENVELOPE"}': EXPIRIES, 'request {"answer":{"v":2,"kind":"decline","id":"ID","reason":"MALFORMED_INPUT"}}': EXPIRIES }, "contrast: in time, the empty object closes for its envelope and the request is answered");
  assert.deepEqual([c.json.noHandBack, c.json.wallClip, c.json.sent], [0, 0, EXPIRIES], "contrast: no NO_HAND_BACK, no WALL_CLIP, one answer for each request: " + JSON.stringify(c.json));
  assert.equal(c.code, 0, c.stderr);
});
