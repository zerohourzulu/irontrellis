// The witness lock candidate's flush on the asynchronous POSIX acquisition (Astra 20261214T012510Z, after PE-RL-RESULT-02: in a
// loaded PE2 run, one fsyncSync of 546 ms on <history>.witness.json.lock.new-<generation> stopped the event loop for 552 ms). The
// candidate's flush is made genuinely slow here, through node:fs: the synchronous fsyncSync on the candidate blocks the thread
// for FLUSH_MS, and an asynchronous fsync (or fdatasync) on it completes FLUSH_MS later without blocking. While
// acquireWitnessLockAsync runs, a heartbeat records the event loop's worst gap and a second client (an HTTP request every 20 ms
// to a server in this process) records its answers.
// SF1 and SF2 are the red tests: before the change the candidate's flush is synchronous on this path, so the loop stops for the
// whole flush, the client gets no answer, and a cancellation requested during the flush is not seen until the lock is taken.
// SF3-SF7 are controls that hold before and after: the budget charged to the original monotonic deadline (late admission), the
// zero-budget single attempt, cancellation before the first attempt, the primary error of a failed write or flush and the
// candidate's cleanup, and the synchronous acquisition, which still flushes synchronously (it blocks, as documented: the scope).
// Windows is out of scope (one synchronous handle, no candidate): every case is skipped there.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readdirSync, realpathSync } from "node:fs";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { tracked } from "./support/tmp.mjs";

const lock = await import("../src/witness-state-lock.ts");
const SKIP = process.platform === "win32" ? "POSIX publication (a linked candidate); Windows creates its lock through one synchronous handle (out of scope)" : false;
/** How long the candidate's flush takes (PE2's was 546 ms). */
const FLUSH_MS = 600;
/** The tests' bound for the worst event-loop gap (PE and RL). */
const GAP_MS = 300;
const CANDIDATE = /\.lock\.new-[0-9a-f]{32}$/;
const place = () => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wflush-"))));
  const statePath = join(dir, "history.jsonl.witness.json");
  return { dir, statePath, lockPath: statePath + ".lock" };
};
const candidatesIn = (dir) => readdirSync(dir).filter((name) => CANDIDATE.test(name));
const round = (ms) => Math.round(ms * 10) / 10;

/**
 * The seam, through node:fs (restored by restore() and by t.after). Only descriptors this process opened on a lock candidate's
 * name (openSync) are affected. It records each flush (its kind, start and end, whether the lock name existed at its start and
 * at its end), the link of the lock name, the asynchronous operations on a candidate still in flight, and any close of a
 * candidate's descriptor while one of its operations was in flight. failWrite / failSync: that write or flush fails with the
 * given error, synchronously or asynchronously, whichever the code under test calls.
 */
function seam(t, { lockPath, flushMs = FLUSH_MS, failWrite, failSync } = {}) {
  const real = { openSync: fs.openSync, closeSync: fs.closeSync, writeSync: fs.writeSync, fsyncSync: fs.fsyncSync, fdatasyncSync: fs.fdatasyncSync,
    write: fs.write, fsync: fs.fsync, fdatasync: fs.fdatasync, linkSync: fs.linkSync };
  const open = new Set();
  const log = { opens: 0, closes: 0, flushes: [], links: [], pending: 0, closedInFlight: 0, flushing: false };
  fs.openSync = function (p, ...rest) { const fd = real.openSync.call(this, p, ...rest); if (CANDIDATE.test(String(p))) { open.add(fd); log.opens += 1; } return fd; };
  fs.closeSync = function (fd) { if (open.delete(fd)) { log.closes += 1; if (log.pending > 0) log.closedInFlight += 1; } return real.closeSync.call(this, fd); };
  fs.linkSync = function (from, to) { const r = real.linkSync.call(this, from, to); if (String(to) === lockPath) log.links.push(performance.now()); return r; };
  fs.writeSync = function (fd, ...rest) { if (open.has(fd) && failWrite !== undefined) throw failWrite; return real.writeSync.call(this, fd, ...rest); };
  fs.write = function (fd, ...rest) {
    if (!open.has(fd)) return real.write.call(this, fd, ...rest);
    const callback = rest.pop();
    log.pending += 1;
    if (failWrite !== undefined) { setTimeout(() => { log.pending -= 1; callback(failWrite); }, 5); return undefined; }
    return real.write.call(this, fd, ...rest, (...result) => { log.pending -= 1; callback(...result); });
  };
  const slowSync = (name) => function (fd) {
    if (!open.has(fd)) return real[name].call(this, fd);
    if (failSync !== undefined) throw failSync;
    const flush = { kind: name, start: performance.now(), lockAtStart: existsSync(lockPath) };
    log.flushing = true;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, flushMs);
    flush.lockAtEnd = existsSync(lockPath);
    try { return real[name].call(this, fd); } finally { flush.end = performance.now(); log.flushing = false; log.flushes.push(flush); }
  };
  const slowAsync = (name) => function (fd, callback) {
    if (!open.has(fd)) return real[name].call(this, fd, callback);
    log.pending += 1;
    if (failSync !== undefined) { setTimeout(() => { log.pending -= 1; callback(failSync); }, 5); return undefined; }
    const flush = { kind: name, start: performance.now(), lockAtStart: existsSync(lockPath) };
    log.flushing = true;
    setTimeout(() => {
      flush.lockAtEnd = existsSync(lockPath);
      real[name].call(fs, fd, (error) => { flush.end = performance.now(); log.flushing = false; log.flushes.push(flush); log.pending -= 1; callback(error); });
    }, flushMs);
    return undefined;
  };
  fs.fsyncSync = slowSync("fsyncSync"); fs.fdatasyncSync = slowSync("fdatasyncSync");
  fs.fsync = slowAsync("fsync"); fs.fdatasync = slowAsync("fdatasync");
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; Object.assign(fs, real); syncBuiltinESMExports(); };
  t.after(restore);
  return { log, restore };
}

/** The event loop's worst gap between 5 ms ticks (the final interval counts), and whether the lock name was seen during a flush. */
function heartbeat(seamLog, lockPath) {
  const t0 = performance.now();
  let last = t0, worst = 0, ticks = 0, seenDuringFlush = 0;
  const gap = (now) => { worst = Math.max(worst, now - last); last = now; };
  const id = setInterval(() => { gap(performance.now()); ticks += 1; if (seamLog.flushing && existsSync(lockPath)) seenDuringFlush += 1; }, 5);
  return { stop: () => { gap(performance.now()); clearInterval(id); return { worst, ticks, seenDuringFlush }; } };
}

/** A second client: an HTTP request to a server in this process every 20 ms; the time of every answer. */
async function client() {
  const server = http.createServer((request, response) => { response.end("ok"); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = "http://127.0.0.1:" + server.address().port + "/";
  const answers = [];
  let stopped = false;
  const loop = (async () => {
    while (!stopped) {
      try { const r = await fetch(url); await r.text(); if (r.ok) answers.push(performance.now()); } catch { /* not answered */ }
      await sleep(20);
    }
  })();
  return { answers, stop: async () => { stopped = true; await loop; server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); } };
}

/** Runs one asynchronous acquisition under the seam, with the heartbeat and the client; everything is recorded before any check. */
async function observed(t, ws, seamOptions, options) {
  const s = seam(t, { lockPath: ws.lockPath, ...seamOptions });
  const c = await client();
  const beat = heartbeat(s.log, ws.lockPath);
  const started = performance.now();
  let tenure, error;
  try { tenure = await lock.acquireWitnessLockAsync(ws.statePath, options); } catch (e) { error = e; }
  const settledAt = performance.now(), pendingAtSettle = s.log.pending;
  const b = beat.stop();
  await c.stop();
  const lockAfter = existsSync(ws.lockPath), view = tenure === undefined ? undefined : lock.inspectWitnessLock(ws.lockPath);
  const released = tenure === undefined ? undefined : lock.releaseWitnessLock(tenure);
  const pendingAtRelease = s.log.pending;
  s.restore();
  const flush = s.log.flushes[0];
  const answersDuringFlush = flush === undefined ? 0 : c.answers.filter((at) => at > flush.start && at < flush.end).length;
  const r = { tenure, error, started, settledAt, pendingAtSettle, pendingAtRelease, lockAfter, view: view?.kind, released, worst: b.worst, ticks: b.ticks,
    seenDuringFlush: b.seenDuringFlush, answers: c.answers.length, answersDuringFlush, flush, log: s.log, candidatesLeft: candidatesIn(ws.dir), lockLeft: existsSync(ws.lockPath) };
  t.diagnostic("reading " + JSON.stringify({ test: t.name.split(" ")[0], worstMs: round(r.worst), ticks: r.ticks, answers: r.answers, answersDuringFlush,
    flush: flush === undefined ? undefined : { kind: flush.kind, ms: round(flush.end - flush.start), lockAtStart: flush.lockAtStart, lockAtEnd: flush.lockAtEnd },
    linkAfterFlushMs: flush === undefined || s.log.links.length === 0 ? undefined : round(s.log.links[0] - flush.end), links: s.log.links.length,
    settledAfterFlushMs: flush === undefined ? undefined : round(settledAt - flush.end), elapsedMs: round(settledAt - started), outcome: error === undefined ? "acquired" : (error.detail?.reason ?? error.code ?? String(error)),
    opens: s.log.opens, closes: s.log.closes, pendingAtSettle, pendingAtRelease, closedInFlight: s.log.closedInFlight, seenDuringFlush: b.seenDuringFlush,
    view: r.view, released: released?.released, candidatesLeft: r.candidatesLeft.length, lockLeft: r.lockLeft }));
  return r;
}

test("SF1 a genuinely slow flush (600 ms) of the lock candidate on the asynchronous POSIX acquisition: the lock is published only after the flush completed, the event loop keeps running (worst gap under 300 ms) and a second client keeps getting answers during the flush", { skip: SKIP }, async (t) => {
  const ws = place();
  const r = await observed(t, ws, {}, { budgetMs: 2000 });
  assert.equal(r.error, undefined, "acquired: " + String(r.error));
  assert.equal(r.log.flushes.length, 1, "guard: exactly one flush of the candidate, through the seam");
  assert.ok(r.flush.end - r.flush.start >= FLUSH_MS - 5, "guard: the flush was slow: " + round(r.flush.end - r.flush.start) + " ms");
  assert.equal(r.flush.lockAtStart, false, "the lock name is absent when the flush starts");
  assert.equal(r.flush.lockAtEnd, false, "the lock name is still absent when the flush completes");
  assert.equal(r.seenDuringFlush, 0, "the lock name never appeared during the flush");
  assert.equal(r.log.links.length, 1, "one link of the lock name");
  assert.ok(r.log.links[0] >= r.flush.end, "the name is linked only after the flush completed");
  assert.equal(r.lockAfter, true, "published after the flush");
  assert.equal(r.view, "LIVE", "held by this process's one descriptor (macOS: the flock; Linux: its identity)");
  assert.ok(r.settledAt >= r.flush.end, "the acquisition resolved only after the flush");
  assert.equal(r.pendingAtSettle, 0, "nothing in flight when the acquisition resolved");
  assert.equal(r.log.closedInFlight, 0, "the descriptor was never closed while an operation on it was in flight");
  assert.equal(r.released?.released, true, "released");
  assert.equal(r.pendingAtRelease, 0, "nothing in flight after the release");
  assert.equal(r.log.closes, r.log.opens, "the candidate's descriptor (the tenure's) is closed at release");
  assert.deepEqual(r.candidatesLeft, [], "no candidate left");
  assert.equal(r.lockLeft, false, "no lock left after the release");
  assert.ok(r.worst < GAP_MS, "the event loop kept running during the slow flush: worst gap " + round(r.worst) + " ms (bound " + GAP_MS + " ms)");
  assert.ok(r.answersDuringFlush >= 3, "the second client kept getting answers during the flush: " + r.answersDuringFlush + " (of " + r.answers + ")");
});

test("SF2 a cancellation requested during the slow flush is respected before publication: refused as cancelled, the name never linked, no lock, no candidate, nothing in flight", { skip: SKIP }, async (t) => {
  const ws = place();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 150);
  const r = await observed(t, ws, {}, { budgetMs: 2000, signal: controller.signal });
  clearTimeout(timer);
  assert.equal(r.log.flushes.length, 1, "guard: one slow flush of the candidate");
  assert.equal(r.tenure, undefined, "the cancellation requested 150 ms into a " + FLUSH_MS + " ms flush was seen: no lock was taken (one was taken, then released: " + JSON.stringify(r.released) + ")");
  assert.ok(r.error?.code === "STORE_BUSY" && /cancelled/.test(r.error.message), "refused as cancelled: " + String(r.error));
  assert.equal(r.log.links.length, 0, "the lock name was never linked");
  assert.ok(r.settledAt >= r.flush.end, "the refusal waited for the flush in flight");
  assert.equal(r.pendingAtSettle, 0, "nothing in flight when it was refused");
  assert.equal(r.log.closedInFlight, 0, "the descriptor was never closed while its flush was in flight");
  assert.equal(r.log.closes, r.log.opens, "the candidate's descriptor is closed");
  assert.deepEqual(r.candidatesLeft, [], "no candidate left");
  assert.equal(r.lockLeft, false, "no lock");
});

test("SF3 the slow flush is charged to the original monotonic budget: a 300 ms budget with a 600 ms flush ends as a late admission (released at once, nothing left), never a silent success", { skip: SKIP }, async (t) => {
  for (const mode of ["async", "sync"]) {
    const ws = place();
    const s = seam(t, { lockPath: ws.lockPath });
    const started = performance.now();
    let failure;
    try { lock.releaseWitnessLock(await (mode === "async" ? lock.acquireWitnessLockAsync(ws.statePath, { budgetMs: 300 }) : lock.acquireWitnessLock(ws.statePath, { budgetMs: 300 }))); } catch (e) { failure = e; }
    const elapsed = performance.now() - started, pending = s.log.pending;
    s.restore();
    assert.equal(s.log.flushes.length, 1, mode + ": guard: one slow flush");
    assert.equal(failure?.code, "STORE_BUSY", mode + ": refused: " + String(failure));
    assert.equal(failure.detail?.reason, "WITNESS_LOCK_ADMITTED_LATE", mode + ": the late-admission rule: " + JSON.stringify(failure.detail));
    assert.equal(failure.detail?.released, true, mode + ": released at once");
    assert.ok(elapsed >= FLUSH_MS - 5, mode + ": the flush was not abandoned: " + round(elapsed) + " ms");
    assert.equal(pending, 0, mode + ": nothing in flight");
    assert.deepEqual(candidatesIn(ws.dir), [], mode + ": no candidate left");
    assert.equal(existsSync(ws.lockPath), false, mode + ": no lock left");
  }
});

test("SF4 a zero budget is still one admitted attempt with a slow flush (asynchronous acquisition)", { skip: SKIP }, async (t) => {
  const ws = place();
  const s = seam(t, { lockPath: ws.lockPath });
  const tenure = await lock.acquireWitnessLockAsync(ws.statePath, { budgetMs: 0 });
  const pending = s.log.pending;
  const released = lock.releaseWitnessLock(tenure);
  s.restore();
  assert.equal(s.log.opens, 1, "exactly one attempt");
  assert.equal(s.log.flushes.length, 1, "guard: one slow flush");
  assert.ok(s.log.flushes[0].end - s.log.flushes[0].start >= FLUSH_MS - 5, "guard: the flush was slow");
  assert.equal(pending, 0, "nothing in flight when admitted");
  assert.equal(released.released, true, "admitted and released");
  assert.deepEqual(candidatesIn(ws.dir), [], "no candidate left");
});

test("SF5 a cancellation before the first attempt takes nothing: no candidate is created, no lock (asynchronous acquisition)", { skip: SKIP }, async (t) => {
  const ws = place();
  const s = seam(t, { lockPath: ws.lockPath });
  await assert.rejects(lock.acquireWitnessLockAsync(ws.statePath, { budgetMs: 2000, signal: AbortSignal.abort() }), (e) => e.code === "STORE_BUSY" && /cancelled/.test(e.message));
  s.restore();
  assert.equal(s.log.opens, 0, "no candidate was created");
  assert.deepEqual(candidatesIn(ws.dir), [], "no candidate left");
  assert.equal(existsSync(ws.lockPath), false, "no lock");
});

test("SF6 a failed write or flush of the candidate keeps its primary error, closes the descriptor and removes the candidate (asynchronous acquisition)", { skip: SKIP }, async (t) => {
  for (const [what, code] of [["failWrite", "ENOSPC"], ["failSync", "EIO"]]) {
    const ws = place();
    const injected = Object.assign(new Error(code + ": injected by the test (" + what + ")"), { code });
    const s = seam(t, { lockPath: ws.lockPath, [what]: injected });
    let failure;
    try { lock.releaseWitnessLock(await lock.acquireWitnessLockAsync(ws.statePath, { budgetMs: 2000 })); } catch (e) { failure = e; }
    const pending = s.log.pending;
    s.restore();
    assert.equal(failure, injected, what + ": the primary error itself: " + String(failure));
    assert.equal(s.log.opens, 1, what + ": one attempt");
    assert.equal(s.log.closes, 1, what + ": its descriptor closed");
    assert.equal(s.log.closedInFlight, 0, what + ": never closed while an operation was in flight");
    assert.equal(pending, 0, what + ": nothing in flight");
    assert.deepEqual(candidatesIn(ws.dir), [], what + ": the candidate removed");
    assert.equal(existsSync(ws.lockPath), false, what + ": no lock");
  }
});

test("SF7 scope: the synchronous acquisition still flushes the candidate synchronously and blocks for the whole flush (the synchronous contract, unchanged)", { skip: SKIP }, async (t) => {
  const ws = place();
  const s = seam(t, { lockPath: ws.lockPath });
  const beat = heartbeat(s.log, ws.lockPath);
  const tenure = lock.acquireWitnessLock(ws.statePath, { budgetMs: 2000 });
  const { worst } = beat.stop();
  const released = lock.releaseWitnessLock(tenure);
  s.restore();
  assert.equal(s.log.flushes.length, 1, "one flush");
  assert.equal(s.log.flushes[0].kind, "fsyncSync", "synchronous: " + s.log.flushes[0].kind);
  assert.ok(worst >= FLUSH_MS - 5, "it blocks for the flush, as documented: " + round(worst) + " ms");
  assert.equal(released.released, true, "acquired and released");
});
