/**
 * PART A of item 17, step 1 (STEP-1-DESIGN-04.md, sha256 c8bf67da...): admission (L8), S8 with -04's twelve points. RED on
 * 1.0.0-rc.3.1 by design: today the one hook process answers only when its work ends, so no late worker and no slot exist.
 * The session-start tests S6 and S7 are in step1b-late.test.mjs (Part B).
 *
 * Forged slots are made from a real slot's text: process ids replaced, and its wall times (epoch milliseconds, within a day of
 * now) moved. A slot whose holder is pid 1 (the system's first process, started at boot, before any slot) is held; lateness
 * "by either clock" lets a slot whose wall times are moved back be late.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "./support/spawn-guard.mjs";
import { lstatSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  LIMIT_MS, START_MARGIN_MS, answerWithin, assertWorkerStarted, events, frontReason, held, isAllowed, newProject, callPair, measuredWorkers, releaseAndSettle,
  runSync, settle, sleep, slots, startHook, startSession, unrelease, waitHeld, workers, workersPerRoute,
} from "./support/step1-harness.mjs";
import { startIdentity } from "../src/front.ts"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const LIMIT = LIMIT_MS["claude-code"].tool;
const DAY = 86_400_000;
/** A slot's text with the pids in `pids` replaced by `to`, and every wall time in it (epoch ms) moved by `shiftMs`. */
function forge(text, pids, to, shiftMs) {
  const now = Date.now();
  const walk = (v) => {
    if (Array.isArray(v)) return v.map(walk);
    if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    if (typeof v === "number" && pids.includes(v)) return to;
    if (typeof v === "number" && Math.abs(v - now) < DAY) return v + shiftMs;
    return v;
  };
  return JSON.stringify(walk(JSON.parse(text)));
}
const tool = (p) => events["claude-code"].tool(p, "Bash", { command: "ls" });
const call = (p) => runSync(p, ["claude-code", "PreToolUse"], { stdin: JSON.stringify(tool(p)) });
const refusedAtOnce = async (p, what, env = {}) => {
  const h = startHook(p, "claude-code", "PreToolUse", tool(p), { env });
  const r = await answerWithin(h, 3_000);
  assert.ok(r !== undefined, `${what}: not answered within 3 s (L8: at once)`);
  assert.equal(r.code, 2, `${what}: a refusal: ${r.stdout}${r.stderr}`);
  assert.equal(frontReason(r), "HOOK_STILL_WORKING", `${what}: ${r.stderr}`);
  assert.match(r.stderr, /HOOK_STILL_WORKING/, `${what}: the reason is on stderr`);
  await h.done;
  return r;
};

test("S8 (Part A): admission (-04 L8): a late held slot refuses at once and starts no worker; the slot is in L8's place and form while held and gone after; then normal; slots of gone or later-started processes are taken over; a held slot is never forgotten for its age; a forged live slot past its budget and an unreadable slot refuse; overlapping calls inside their budgets are normal; with every slot held, or many fronts at once, never more workers than slots and never two in one slot; an unbound worker's slot is held while its front lives; the wall clock moved back does not make a late holder young, moved forward it makes holders late", withLinuxAccountSkip({ ...POSIX, timeout: 600_000 }), async () => {
  const p = newProject();
  startSession(p);
  const sleeper = spawn(process.execPath, ["-e", "setTimeout(() => {}, 300000)"], { stdio: "ignore" });
  let template, routeDir, late;
  try {
    // (1), (2): a late worker holds its slot.
    const a = startHook(p, "claude-code", "PreToolUse", tool(p), { env: { STEP1_HOLD: "history-open" } });
    try {
      await waitHeld(p, 30_000, "the history's open");
      const ra = await answerWithin(a, LIMIT + START_MARGIN_MS);
      assert.ok(ra !== undefined, `S8: the first call gave no answer within its limit of ${LIMIT / 1000} s while held in its open (L1), so no slot can be late`);
      assert.equal(frontReason(ra), "HOOK_TIME_LIMIT", ra.stderr);
      assertWorkerStarted(p, "S8");
      const { front, worker } = callPair(p, a);
      late = worker;
      const held1 = slots(p);
      assert.equal(held1.length, 1, `S8 (2): one slot, <state home>/run/workers/<route>/slot-<n>.json: ${JSON.stringify(held1.map((s) => s.path))}`);
      const [s] = held1;
      template = s.text; routeDir = dirname(s.path);
      assert.match(s.route, /^[0-9a-f]{16}$/, "S8 (2): the route folder: 16 hex digits of a SHA-256");
      assert.ok(Buffer.byteLength(s.text) <= 4096 && s.json !== undefined, "S8 (2): one JSON object of at most 4 KiB");
      const values = JSON.stringify(s.json);
      assert.ok(Object.values(s.json).includes(front?.pid) || values.includes(String(front?.pid)), "S8 (2): the front's process id");
      assert.ok(values.includes(String(late.pid)), "S8 (2): the worker's process id, added once bound");
      for (const path of [s.path, routeDir]) {
        const st = lstatSync(path);
        assert.ok(!st.isSymbolicLink() && (st.mode & 0o077) === 0, `S8 (2): ${path} is this account's alone and no link`);
      }
      await refusedAtOnce(p, "S8 (1) a second call while a held slot is late");
      assert.equal(measuredWorkers(p).length, 1, "S8 (1): the refused call started no worker");
      // (12a) the wall clock set back does not make the late holder young.
      await refusedAtOnce(p, "S8 (12) the wall clock set back an hour", { STEP1_FRONT_WALL_OFFSET_MS: String(-3_600_000) });
    } finally { await releaseAndSettle(p); await a.done; }
    assert.equal(slots(p).length, 0, "S8 (2): the slot is gone once the worker has ended");
    // (3) afterward: normal.
    assert.ok(isAllowed("claude-code", call(p)), "S8 (3): afterward a call is normal");
    const plant = (text) => { writeFileSync(join(routeDir, "slot-0.json"), text, { mode: 0o600 }); };
    const ids = [late.pid, late.ppid];
    // (4) a slot whose processes are gone: taken over.
    const dead = spawnSync(process.execPath, ["-e", ""]).pid;
    plant(forge(template, ids, dead, 0));
    assert.ok(isAllowed("claude-code", call(p)), "S8 (4): a slot whose processes are gone is taken over");
    // (5) a slot whose process id belongs to a process started after the slot was written: stale. A FIXTURE CORRECTION (Builder,
    // g17 on gate-08, receipts-g13/s8diag-01.log): the process is started here, after the slot was written, and on Linux its
    // precondition is checked. Before, the sleeper was used: spawned just before the first hook, it started in the same clock
    // tick as the late front, so the forged slot's stored start identity (STEP-1-DESIGN-05-r3 section 3.4 point 3; the ticks,
    // boot and namespace are text, which forge leaves) was the sleeper's own: a true description of a live holder, rightly held.
    const later = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
    try {
      await sleep(50);
      if (process.platform === "linux") {
        const laterId = startIdentity(later.pid), tj = JSON.parse(template);
        assert.ok(laterId !== undefined, "S8 (5): precondition: the later process's start identity is read");
        for (const h of [tj.front, tj.worker]) if (h?.start !== undefined) assert.notEqual(h.start.ticks, laterId.ticks, "S8 (5): precondition: the later process started in another clock tick than the slot's holder");
      }
      plant(forge(template, ids, later.pid, -5 * 60_000));
      assert.ok(isAllowed("claude-code", call(p)), "S8 (5): a slot whose pid started after the slot was written is stale");
    } finally { later.kill("SIGKILL"); }
    // (6), (7), a FIXTURE CORRECTION (Astra 20261212T224551Z): the holder is a real, live, test-owned process (the sleeper,
    // started before the slot is written); the slot keeps real write and publication times (now), its generation and the
    // holder's pid; ONLY the budget clocks (front.wall, front.mono) are aged. Before, PID 1 was put in and every wall time
    // was moved back 11 minutes, so on a machine up less than 11 minutes the slot claimed a publication before the boot, and
    // a correct holder check rightly said "not this process" (the fresh-boot allows of the twins).
    const aged = (ageMs) => {
      // Section 3.4 point 3 (Builder, s8diag-01): where the slot stores a holder's start identity (Linux), the holder's is the
      // sleeper's own; before, the late front's was kept, and it equalled the sleeper's only because both started in one tick.
      const j = JSON.parse(template), now = Date.now(), mono = Number(process.hrtime.bigint() / 1_000_000n), id = startIdentity(sleeper.pid);
      if (j.front.start !== undefined || j.worker?.start !== undefined) assert.ok(id !== undefined, "S8 (6), (7): precondition: the sleeper's start identity is read");
      const own = (h) => (h.start === undefined ? {} : { start: id });
      return JSON.stringify({ ...j, writtenAt: now, front: { ...j.front, pid: sleeper.pid, wall: now - ageMs, mono: mono - ageMs, ...own(j.front) }, ...(j.worker === undefined ? {} : { worker: { ...j.worker, pid: sleeper.pid, publishedAt: now, ...own(j.worker) } }) });
    };
    const refusedUnchanged = async (text, what) => {
      plant(text);
      const workersBefore = workers(p).length;
      await refusedAtOnce(p, what);
      assert.equal(readFileSync(join(routeDir, "slot-0.json"), "utf8"), text, what + ": the slot is unchanged");
      assert.equal(workers(p).length, workersBefore, what + ": no new worker");
    };
    // (6c) the fresh control: the same live holder inside its budget: held, not late: a call is admitted as usual.
    plant(aged(0));
    assert.ok(isAllowed("claude-code", call(p)), "S8 (6c): a live holder inside its budget leaves the route open");
    // (6) a held slot older than ten minutes still holds the route.
    await refusedUnchanged(aged(11 * 60_000), "S8 (6) a held slot older than ten minutes (nothing frees a slot for its age)");
    // (7) a slot of a live process past its budget, and a slot that cannot be read.
    await refusedUnchanged(aged(LIMIT + 5_000), "S8 (7) a slot of a live process past its budget");
    plant("{ not a slot");
    await refusedAtOnce(p, "S8 (7) a slot that cannot be read");
    rmSync(join(routeDir, "slot-0.json"), { force: true });
    // (8) two calls that overlap inside their budgets: both normal.
    unrelease(p);
    const g = [0, 1].map(() => startHook(p, "claude-code", "PreToolUse", tool(p), { env: { STEP1_HOLD: "history-open" } }));
    let both;
    try {
      const until = performance.now() + 30_000;
      while (held(p).length < 2 && performance.now() < until) await sleep(20);
      assert.equal(held(p).length, 2, "S8 (8): both overlapping calls reached the open");
      // (12b), the ruled change of reason (Astra 20261212T210450Z section 3): a caller whose own wall clock is set forward by
      // L + 60 s has spent its budget at its entry (the origin counts from its process's start on both clocks; S55): it refuses
      // HOOK_TIME_LIMIT, exit 2, within 3 s, starts no worker and attempts no worker-slot claim (witnessed). The optional refusal
      // helper is told apart (its reservation is not a worker slot).
      {
        const workersBefore = workers(p).length;
        const h = startHook(p, "claude-code", "PreToolUse", tool(p), { env: { STEP1_FRONT_WALL_OFFSET_MS: String(LIMIT + 60_000), STEP1_WITNESS_CLAIMS: "1" } });
        const r = await answerWithin(h, 3_000);
        assert.ok(r !== undefined, "S8 (12b) the caller's wall clock set forward by L + 60 s: not answered within 3 s");
        assert.equal(r.code, 2, `S8 (12b): a refusal: ${r.stdout}${r.stderr}`);
        assert.equal(frontReason(r), "HOOK_TIME_LIMIT", `S8 (12b): spent at entry: ${r.stderr}`);
        assert.match(r.stderr, /HOOK_TIME_LIMIT/, "S8 (12b): the reason is on stderr");
        await h.done;
        assert.equal(workers(p).length, workersBefore, "S8 (12b): no worker was started");
        assert.deepEqual(readdirSync(p.s1).filter((n) => n.startsWith("claim." + h.pid + ".")), [], "S8 (12b): no admission entry and no slot link attempt");
      }
      // (12c) the wall-late admission case (Astra 20261212T210450Z section 3): one held slot's front.wall moved back by L + 60 s,
      // its monotonic age below L, its identity, times, budget and generation unchanged: a fresh ordinary caller is refused at
      // once with HOOK_STILL_WORKING; the altered slot is left as it is; restored, the next call is allowed.
      {
        const [held1] = slots(p);
        const original = held1.text, json = JSON.parse(original);
        const altered = JSON.stringify({ ...json, front: { ...json.front, wall: json.front.wall - (LIMIT + 60_000) } });
        const swap = (text) => { const tmp = held1.path + ".swap"; writeFileSync(tmp, text, { mode: 0o600 }); renameSync(tmp, held1.path); };
        swap(altered);
        try {
          await refusedAtOnce(p, "S8 (12c) a held slot whose wall start is L + 60 s back (wall-late), for a fresh ordinary caller");
          assert.equal(readFileSync(held1.path, "utf8"), altered, "S8 (12c): the altered slot is left as it is");
        } finally { swap(original); }
        // Not runSync: its race-safe wait would wait for the two calls held in their open.
        const next = startHook(p, "claude-code", "PreToolUse", tool(p));
        const rn = await answerWithin(next, 10_000);
        assert.ok(rn !== undefined && isAllowed("claude-code", rn), "S8 (12c): restored, the next call is allowed: " + (rn?.stderr ?? "no answer"));
        await next.done;
      }
      await sleep(1_000);
    } finally { await releaseAndSettle(p); both = await Promise.all(g.map((x) => x.done)); }
    for (const r of both) assert.ok(isAllowed("claude-code", r), `S8 (8): overlapping calls inside their budgets are normal: ${r.stderr}`);
    // (9), (10): many fronts at once: each gets a slot of its own or a refusal; never more workers than slots; with every slot held,
    // one more call is refused at once.
    const cap = await workersPerRoute();
    assert.ok(Number.isInteger(cap) && cap >= 1 && cap <= 16, `S8 (9): WORKERS_PER_ROUTE is exported, at most 16: ${cap}`);
    unrelease(p);
    const before = workers(p).length;
    const many = Array.from({ length: cap + 4 }, () => startHook(p, "claude-code", "PreToolUse", tool(p), { env: { STEP1_HOLD: "history-open" } }));
    const manyAt = performance.now();
    let answers, setupHeld = 0, setupMs = 0;
    try {
      // Astra 20261212T221341Z section 3: the saturation is set up within 20 s, before the calls' own limit of 24 s can expire
      // them; a setup that does not reach it fails as a setup, named, with its count and time (not as an answer of the admission).
      const until = performance.now() + 20_000;
      while (held(p).length < cap && performance.now() < until) await sleep(50);
      setupHeld = held(p).length; setupMs = Math.round(performance.now() - manyAt);
      assert.equal(setupHeld, cap, `S8 (10) SETUP: only ${setupHeld} of ${cap} calls reached their open within ${setupMs} ms (incomplete saturation: the setup failed, not the admission)`);
      await sleep(1_000);
      const now = slots(p);
      assert.ok(now.length <= cap, `S8 (10): at most ${cap} slots held: ${now.length}`);
      assert.equal(new Set(now.map((s) => s.name)).size, now.length, "S8 (10): never two in one slot");
      assert.ok(workers(p).length - before <= cap, `S8 (10): never more workers than slots: ${workers(p).length - before}`);
      if (now.length === cap) await refusedAtOnce(p, "S8 (9) every slot held: one more call");
    } finally { await releaseAndSettle(p); answers = await Promise.all(many.map((x) => x.done)); }
    const refused = answers.filter((r) => frontReason(r) === "HOOK_STILL_WORKING").length;
    // Each call's answer, reason and time from its spawn, and the setup's hold count, kept in the messages (Astra 221341Z).
    const record = `setup: ${setupHeld} of ${cap} held at ${setupMs} ms; calls: ` + answers.map((r, i) => `#${i} exit ${r.code} ${frontReason(r) ?? (isAllowed("claude-code", r) ? "allowed" : "other")} at ${Math.round(r.exitMs)} ms`).join("; ");
    assert.equal(refused + (workers(p).length - before), cap + 4, `S8 (10): each of the ${cap + 4} fronts got a slot (a worker) or a refusal (${record})`);
    assert.ok(answers.every((r) => frontReason(r) === "HOOK_STILL_WORKING" || isAllowed("claude-code", r)), `S8 (10): a refusal or a normal answer, nothing else (${record})`);
    // (11) a front that took a slot and whose worker never becomes bound: held while the front lives, free when it has left.
    unrelease(p);
    const s11 = startHook(p, "claude-code", "PreToolUse", tool(p), { env: { STEP1_WORKER_MODE: "stall-at-start", STEP1_STALL_MS: "4000" } });
    try {
      const until = performance.now() + 10_000;
      while (!readdirSync(p.s1).some((n) => n.startsWith("stalled.")) && performance.now() < until) await sleep(20);
      assert.equal(slots(p).length, 1, "S8 (11): the front's slot is held while its worker is not yet bound");
      s11.child.kill("SIGKILL");
      await s11.done;
    } finally { await settle(p); }
    assert.ok(isAllowed("claude-code", call(p)), "S8 (11): once the front has left, its slot is free: a next call is normal");
  } finally { sleeper.kill("SIGKILL"); await settle(p); }
});

test("slotLate (L8; Astra 20261212T210450Z section 3): at L - 1 and at L not late (slotLate uses >, while a caller expires at >=: the boundary differs by design); late at wall-only L + 1; late at monotonic-only L + 1 with the wall clock rolled back an hour", async () => {
  const { slotLate } = await import("../dist/front.js");
  const L = LIMIT, wall = 1_000_000_000_000, mono = 5_000_000;
  const s = { front: { pid: 1, wall, mono, budgetMs: L } };
  assert.equal(slotLate(s, wall + L - 1, mono + L - 1), false, "L - 1 on both clocks");
  assert.equal(slotLate(s, wall + L, mono + L), false, "L on both clocks: not late (>)");
  assert.equal(slotLate(s, wall + L + 1, mono + 10), true, "wall-only L + 1");
  assert.equal(slotLate(s, wall - 3_600_000, mono + L + 1), true, "monotonic-only L + 1, the wall clock rolled back an hour");
});

test("S8 (6), the invariant on a synthetic timeline (Astra 20261212T224551Z): a live holder that started before it wrote its slot is held at every later observation, at ten minutes and beyond; the slot is late once its budget has passed; nothing frees it for its age", async () => {
  const { slotHeld, slotLate } = await import("../dist/front.js");
  const T = 1_000_000_000_000, M = 9_000_000, L = LIMIT;
  const slot = { v: 1, route: "r", generation: "g", writtenAt: T, front: { pid: process.pid, wall: T, mono: M, budgetMs: L }, worker: { pid: process.pid, publishedAt: T + 50 } };
  const startOf = async () => T - 1_000; // the holder (alive: this process) started 1 s before it wrote its slot
  for (const after of [0, L - 1, L + 1, 10 * 60_000, 11 * 60_000, 60 * 60_000]) {
    assert.equal(await slotHeld(slot, startOf), true, "held " + after + " ms after the write");
    assert.equal(slotLate(slot, T + after, M + after), after > L, "late " + after + " ms after the write: " + (after > L));
  }
});
