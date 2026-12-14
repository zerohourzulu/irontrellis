// Lock acquisition modes (Astra 20261213T030938Z, the Q3b ruling): a true try-once for best-effort updates (one attempt, no wait,
// no retirement), a zero budget still makes one attempt, and an asynchronous bounded wait for required work that yields to the
// event loop between attempts (a heartbeat keeps running), takes a lock released during the wait, refuses at its deadline and
// honours cancellation, holding nothing across a wait.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, realpathSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const lock = await import("../src/witness-state-lock.ts");
const place = () => join(realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wmodes-")))), "history.jsonl.witness.json");
/**
 * Counts this process's lock creation attempts while `fn` runs. POSIX: the opens of a lock temporary (each publication attempt
 * writes one, then links it). Windows (Astra 20261214T053604Z: real attempt counts, no skip): there is no temporary; an attempt is
 * the exclusive create of the lock name itself (O_EXCL), counted whether it succeeds or not. The look at a held lock opens it
 * read-only (no O_EXCL) and is not an attempt.
 */
const attemptOpen = process.platform === "win32"
  ? (p, flags) => String(p).endsWith(".lock") && typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0
  : (p) => /\.lock\.new-[0-9a-f]{32}$/.test(String(p));
async function opens(t, fn) {
  const real = fs.openSync; let n = 0;
  fs.openSync = function (p, ...rest) { if (attemptOpen(p, rest[0])) n += 1; return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  try { const value = await fn(); return { value, n }; } finally { fs.openSync = real; syncBuiltinESMExports(); }
}
/** A heartbeat: the largest gap between 5 ms ticks while it runs, and where it ended (worstAt, on performance.now()). */
function heartbeat() { let last = performance.now(), worst = 0, ticks = 0, worstAt = last; const id = setInterval(() => { const now = performance.now(); if (now - last > worst) { worst = now - last; worstAt = now; } last = now; ticks += 1; }, 5); id.unref(); return { stop: () => { const now = performance.now(); if (now - last > worst) { worst = now - last; worstAt = now; } clearInterval(id); return { worst, ticks, worstAt }; } }; }
/**
 * LM_TRACE=1 (diagnostic): every synchronous node:fs and process.kill step this process makes is timed, and garbage collections are
 * observed, so that the worst heartbeat gap is attributed: to the steps that ran inside it (a synchronous step of the acquisition),
 * to a collection, or to neither (the process was not running: scheduling). Restored after one report.
 */
async function syncStepTrace() {
  const { PerformanceObserver } = await import("node:perf_hooks");
  const steps = [], gcs = [], names = ["openSync", "linkSync", "lstatSync", "fstatSync", "fsyncSync", "readSync", "unlinkSync", "closeSync", "readlinkSync", "readFileSync", "writeSync"];
  const real = Object.fromEntries(names.map((n) => [n, fs[n]]));
  for (const n of names) fs[n] = function (...args) { const t0 = performance.now(); try { return real[n].apply(this, args); } finally { steps.push({ n, t0, ms: performance.now() - t0 }); } };
  const realKill = process.kill;
  process.kill = function (...args) { const t0 = performance.now(); try { return realKill.apply(this, args); } finally { steps.push({ n: "kill", t0, ms: performance.now() - t0 }); } };
  syncBuiltinESMExports();
  const observer = new PerformanceObserver((list) => { for (const e of list.getEntries()) gcs.push({ t0: e.startTime, ms: e.duration }); });
  observer.observe({ entryTypes: ["gc"] });
  return { report: (worstAt, worst, ticks) => {
    for (const n of names) fs[n] = real[n];
    process.kill = realKill;
    syncBuiltinESMExports();
    observer.disconnect();
    const from = worstAt - worst, inGap = (x) => x.t0 < worstAt && x.t0 + x.ms > from;
    const during = steps.filter(inGap), gcDuring = gcs.filter(inGap);
    const stepMs = during.reduce((s, x) => s + x.ms, 0), gcMs = gcDuring.reduce((s, x) => s + x.ms, 0);
    return { worst: Math.round(worst * 10) / 10, ticks, steps: steps.length, stepMsInGap: Math.round(stepMs * 10) / 10, gcMsInGap: Math.round(gcMs * 10) / 10,
      unaccountedMs: Math.round((worst - stepMs - gcMs) * 10) / 10, longestSteps: [...during].sort((a, b) => b.ms - a.ms).slice(0, 5).map((x) => x.n + " " + x.ms.toFixed(1)) };
  } };
}

test("LM1 try-once and a zero budget each take a free lock with exactly one attempt (20 names)", async (t) => {
  for (const options of [{ tryOnce: true }, { budgetMs: 0 }]) {
    let acquired = 0, attempts = 0;
    for (let i = 0; i < 20; i += 1) {
      const { value, n } = await opens(t, () => { try { return lock.acquireWitnessLock(place(), options); } catch (e) { return e; } });
      attempts += n;
      if (value?.lockPath !== undefined) { acquired += 1; assert.equal(lock.releaseWitnessLock(value).released, true); }
    }
    assert.deepEqual({ acquired, attempts }, { acquired: 20, attempts: 20 }, JSON.stringify(options));
  }
});

test("LM2 try-once on a held lock refuses at once: one attempt, no wait, no retirement", async (t) => {
  const statePath = place();
  const held = lock.acquireWitnessLock(statePath);
  try {
    const started = performance.now();
    const { value, n } = await opens(t, () => { try { return lock.acquireWitnessLock(statePath, { tryOnce: true }); } catch (e) { return e; } });
    const ms = performance.now() - started;
    assert.equal(value?.code, "STORE_BUSY", String(value));
    assert.equal(n, 1, "exactly one attempt");
    assert.ok(ms < 100, "no wait: " + ms.toFixed(1) + " ms");
  } finally { lock.releaseWitnessLock(held); }
});

test("LM3 the asynchronous acquisition yields while it waits and takes a lock released during the wait", async () => {
  const statePath = place();
  const held = lock.acquireWitnessLock(statePath);
  setTimeout(() => lock.releaseWitnessLock(held), 300);
  const trace = process.env.LM_TRACE === "1" ? await syncStepTrace() : undefined; // diagnostic only (Linux 83a4b90e: a 363 ms gap)
  const beat = heartbeat();
  const tenure = await lock.acquireWitnessLockAsync(statePath, { budgetMs: 2000 });
  const { worst, ticks, worstAt } = beat.stop();
  if (trace !== undefined) console.log("LM3_TRACE " + JSON.stringify(trace.report(worstAt, worst, ticks)));
  assert.ok(tenure.lockPath.endsWith(".lock"));
  assert.ok(worst < 100, "the event loop kept running: worst gap " + worst.toFixed(1) + " ms over " + ticks + " ticks");
  assert.equal(lock.releaseWitnessLock(tenure).released, true);
});

test("LM4 the asynchronous acquisition refuses at its deadline without blocking, and honours cancellation", async () => {
  const statePath = place();
  const held = lock.acquireWitnessLock(statePath);
  try {
    const beat = heartbeat(), started = performance.now();
    await assert.rejects(lock.acquireWitnessLockAsync(statePath, { budgetMs: 300 }), (e) => e.code === "STORE_BUSY");
    const ms = performance.now() - started, { worst } = beat.stop();
    assert.ok(ms >= 280 && ms < 600, "bounded by its budget: " + ms.toFixed(1));
    assert.ok(worst < 100, "no blocking wait: worst gap " + worst.toFixed(1));
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 50);
    const t0 = performance.now();
    await assert.rejects(lock.acquireWitnessLockAsync(statePath, { budgetMs: 2000, signal: controller.signal }), (e) => e.code === "STORE_BUSY" && /cancelled/.test(e.message));
    assert.ok(performance.now() - t0 < 500, "cancelled early");
  } finally { lock.releaseWitnessLock(held); }
  assert.equal(existsSync(statePath + ".lock"), false, "nothing taken or left");
});

const stateMod = await import("../src/witness-state.ts");

test("LM5 a cancelled asynchronous update never runs its change or writes: cancelled before the first attempt, and cancelled during a wait with the lock freed before the next attempt", async () => {
  // Pre-aborted, free lock.
  const statePath = place();
  let ran = 0;
  await assert.rejects(stateMod.updateWitnessStateWithOutcomeAsync(statePath, undefined, (doc) => { ran += 1; return { ...doc, pending: [] }; }, { signal: AbortSignal.abort() }), (e) => e.code === "STORE_BUSY" && /cancel/.test(e.message));
  assert.equal(ran, 0, "no change ran");
  assert.equal(existsSync(statePath), false, "nothing written");
  assert.equal(existsSync(statePath + ".lock"), false, "no lock left");
  // Aborted during a backoff wait; the holder releases before the next attempt.
  const statePath2 = place();
  const held = lock.acquireWitnessLock(statePath2);
  const controller = new AbortController();
  setTimeout(() => { controller.abort(); lock.releaseWitnessLock(held); }, 60);
  await assert.rejects(stateMod.updateWitnessStateWithOutcomeAsync(statePath2, undefined, (doc) => { ran += 1; return { ...doc, pending: [] }; }, { budgetMs: 2000, signal: controller.signal }), (e) => e.code === "STORE_BUSY" && /cancel/.test(e.message));
  assert.equal(ran, 0, "no change ran after the cancellation");
  assert.equal(existsSync(statePath2), false, "nothing written");
  assert.equal(existsSync(statePath2 + ".lock"), false, "no lock left");
});

test("LM6 one asynchronous attempt never blocks the event loop for long while a just-published name is not yet visible (bounded check, stranded name reported)", { skip: process.platform === "win32" ? "POSIX publication (link)" : false }, async () => {
  const statePath = place(), lockPath = statePath + ".lock";
  const realLink = fs.linkSync, realLstat = fs.lstatSync;
  let hiddenUntil = 0;
  fs.linkSync = function (from, to) { const r = realLink.call(this, from, to); if (String(to) === lockPath) hiddenUntil = performance.now() + 100; return r; };
  fs.lstatSync = function (p, ...rest) { if (String(p) === lockPath && performance.now() < hiddenUntil) throw Object.assign(new Error("ENOENT: hidden by the test"), { code: "ENOENT" }); return realLstat.call(this, p, ...rest); };
  syncBuiltinESMExports();
  const beat = heartbeat();
  let failure, tenure;
  try { tenure = await lock.acquireWitnessLockAsync(statePath, { budgetMs: 2000 }); } catch (e) { failure = e; }
  finally { fs.linkSync = realLink; fs.lstatSync = realLstat; syncBuiltinESMExports(); }
  const { worst } = beat.stop();
  if (tenure !== undefined) lock.releaseWitnessLock(tenure);
  assert.ok(worst < 50, "the synchronous check is bounded: worst gap " + worst.toFixed(1) + " ms");
  if (failure !== undefined) assert.equal(failure.detail?.stranded, lockPath, "an unconfirmed name is reported: " + String(failure));
});
