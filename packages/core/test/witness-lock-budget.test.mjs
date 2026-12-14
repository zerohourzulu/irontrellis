// The lock's budget (Astra 20261213T013806Z section 2, measured Q7 gap): a 15 ms budget with the just-published name unobservable
// for 100 ms took 103 ms, because the look after the link ran its own 250 ms loop. Every wait is charged to the caller's one
// monotonic deadline; a published name never seen in time is reported (stranded), never guessed.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, realpathSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { acquireWitnessLock, acquireWitnessLockAsync, releaseWitnessLock } = await import("../src/witness-state-lock.ts");
const POSIX = process.platform !== "win32";
/** Tolerance over the budget: one pause step (at most 10 ms) and scheduling. */
const TOLERANCE_MS = 15;

/**
 * A controlled monotonic clock: performance.now() stands still at the test's start (real time never counts), plus `skew`; the
 * create of the lock name adds `atLink` ms (the time an uncontested create took). With `unlinkFails`, the release of the lock
 * fails. Restored after the test.
 * Where the create and release happen differs by platform (Astra 20261214T053604Z: real budget checks on Windows, not skips):
 *  - POSIX: the create ends with the link onto the lock name, where `atLink` is charged; the release unlinks the name, which
 *    fails EIO (RELEASE_FAILED, the name remains).
 *  - Windows: the create is an exclusive open of the lock name itself (no link), written and flushed on that descriptor;
 *    `atLink` is charged at that flush (the create's last step, before admission is checked). The release is the identity
 *    look and then the close (delete on close: no unlink), so the injected failure is that look (lstat of the lock name after
 *    the create's flush) failing EIO: WITNESS_LOCK_LOST, and the close still deletes the file.
 */
function controlledLock(t, { atLink = 0, unlinkFails = false, realCreateMs = 0 } = {}) {
  const realNow = performance.now.bind(performance), realLink = fs.linkSync, realUnlink = fs.unlinkSync, realFsync = fs.fsyncSync, realOpen = fs.openSync, realLstat = fs.lstatSync;
  let skew = 0;
  const startedAt = realNow();
  performance.now = () => startedAt + skew;
  // Windows: this process's exclusive creates of a lock name (the descriptors whose flush ends a create).
  const created = new Set();
  let lookFails = false;
  fs.fsyncSync = function (fd) {
    // realCreateMs: the create's fsync really takes that long (a loaded Linux gate took 16 ms): only the controlled time may count.
    if (realCreateMs > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, realCreateMs);
    const r = realFsync.call(this, fd);
    if (!POSIX && created.delete(fd)) { skew += atLink; lookFails = unlinkFails; }
    return r;
  };
  if (!POSIX) {
    fs.openSync = function (p, ...rest) {
      const fd = realOpen.call(this, p, ...rest);
      if (String(p).endsWith(".lock") && typeof rest[0] === "number" && (rest[0] & fs.constants.O_EXCL) !== 0) created.add(fd);
      return fd;
    };
    fs.lstatSync = function (p, ...rest) {
      if (lookFails && String(p).endsWith(".lock")) { lookFails = false; throw Object.assign(new Error("EIO: injected by the test"), { code: "EIO" }); }
      return realLstat.call(this, p, ...rest);
    };
  }
  fs.linkSync = function (from, to) { const r = realLink.call(this, from, to); if (String(to).endsWith(".lock")) skew += atLink; return r; };
  fs.unlinkSync = function (p) { if (unlinkFails && String(p).endsWith(".lock")) throw Object.assign(new Error("EIO: injected by the test"), { code: "EIO" }); return realUnlink.call(this, p); };
  syncBuiltinESMExports();
  const restore = () => { delete performance.now; fs.linkSync = realLink; fs.unlinkSync = realUnlink; fs.fsyncSync = realFsync; fs.openSync = realOpen; fs.lstatSync = realLstat; syncBuiltinESMExports(); };
  t.after(restore);
  return restore;
}

/**
 * B1's deterministic advancing clock (Astra 20261214T195742Z): performance.now() advances only by what the acquisition is charged,
 * each wait it asks for (Atomics.wait, the lock's pause) by the length it asked, and each step at the lock name (the link onto
 * it and each look at it) by `workMs`. Real time never counts (the Mac gate's 63.7 ms was real elapsed time under full-suite load),
 * and charged time cannot hide: a run charged more than the budget fails the same check (B1's contrast). The just-published name is
 * unobservable for 100 ms of this clock. Returns the outcome and the charges; everything is restored before it returns.
 * What B1 shows (Astra 20261214T204627Z): the charged work and waits stay within the 15 ms budget and its existing tolerance. It is
 * not a 15 ms wall-time guarantee: real elapsed time under load is not measured here.
 */
function hiddenNameRun(t, { workMs }) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wbudget-"))));
  const statePath = join(dir, "history.jsonl.witness.json"), lockPath = statePath + ".lock";
  const realNow = performance.now.bind(performance), realWait = Atomics.wait, realLink = fs.linkSync, realLstat = fs.lstatSync;
  const startedAt = Math.floor(realNow()); // whole milliseconds, so the charges add up exactly
  let skew = 0, waited = 0, waits = 0, worked = 0, hiddenUntil = 0, observations = 0;
  const work = () => { skew += workMs; worked += workMs; };
  performance.now = () => startedAt + skew;
  Atomics.wait = function (array, index, value, ms) {
    if (typeof ms === "number" && ms > 0) { skew += ms; waited += ms; waits += 1; }
    return realWait.call(this, array, index, value, ms);
  };
  fs.linkSync = function (from, to) { const r = realLink.call(this, from, to); if (String(to) === lockPath) { work(); hiddenUntil = performance.now() + 100; } return r; };
  fs.lstatSync = function (p, ...rest) {
    if (String(p) === lockPath) {
      work();
      if (performance.now() < hiddenUntil) { observations += 1; throw Object.assign(new Error("ENOENT: hidden by the test"), { code: "ENOENT" }); }
    }
    return realLstat.call(this, p, ...rest);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; delete performance.now; Atomics.wait = realWait; fs.linkSync = realLink; fs.lstatSync = realLstat; syncBuiltinESMExports(); };
  t.after(restore);
  const started = performance.now();
  let failure;
  try { releaseWitnessLock(acquireWitnessLock(statePath, { budgetMs: 15 })); } catch (error) { failure = error; }
  const elapsed = performance.now() - started;
  restore();
  return { lockPath, failure, elapsed, observations, waited, waits, worked, present: fs.existsSync(lockPath) };
}
/** The work charged for each step at the lock name in B1, and in its contrast (past the budget and its tolerance in one step). */
const WORK_MS = 1, EXCESS_WORK_MS = 20;

test("B1 a 15 ms budget holds while the just-published name is unobservable for 100 ms: refused within the budget, the stranded name reported", { skip: POSIX ? false : "POSIX publication (link)" }, (t) => {
  const run = hiddenNameRun(t, { workMs: WORK_MS });
  const charges = run.observations + " hidden looks; " + run.waited + " ms waited in " + run.waits + " waits, " + run.worked + " ms of work";
  t.diagnostic("B1 charged work and waits: " + run.elapsed + " ms against the 15 ms budget and its " + TOLERANCE_MS + " ms tolerance (not wall time): " + charges);
  assert.ok(run.observations > 0, "guard: the name was looked at while hidden");
  assert.equal(run.failure?.code, "STORE_BUSY", String(run.failure));
  assert.equal(run.failure.detail?.stranded, run.lockPath, "the published name it could not confirm is reported: " + JSON.stringify(run.failure.detail));
  assert.ok(run.present, "guard: the name is really there (this process's own lock, reported, not guessed away)");
  assert.ok(run.waits > 0, "guard: the acquisition waited between its looks, and the waits were charged (" + charges + ")");
  assert.equal(run.elapsed, run.waited + run.worked, "all elapsed time is charged work and waits (" + charges + ")");
  assert.ok(run.elapsed <= 15 + TOLERANCE_MS, "charged work and waits within the 15 ms budget and its tolerance (not a wall-time measure): " + run.elapsed + " ms charged (" + charges + ")");
  // Contrast: the same check fails a run whose charged time passes the budget and its tolerance (each step at the name 20 ms).
  const excess = hiddenNameRun(t, { workMs: EXCESS_WORK_MS });
  t.diagnostic("B1 contrast charged " + excess.elapsed + " ms (" + excess.worked + " ms of work, " + excess.waited + " ms waited)");
  assert.equal(excess.failure?.code, "STORE_BUSY", "contrast: " + String(excess.failure));
  assert.equal(excess.failure.detail?.stranded, excess.lockPath, "contrast: " + JSON.stringify(excess.failure.detail));
  assert.equal(excess.elapsed, excess.waited + excess.worked, "contrast: all elapsed time is charged");
  assert.ok(excess.elapsed > 15 + TOLERANCE_MS, "contrast: excess charged work still fails the charged-time check: " + excess.elapsed + " ms charged");
});

test("B2 a free lock is taken within a small budget when the create fits it (a control, on a controlled clock)", (t) => {
  // Astra 20261213T053524Z: Linux B2 met a real 16 ms create against its 15 ms budget; the clock is controlled here (3 ms at the link).
  // Linux 8fad97cc: the controlled clock still let real time run, so a slow real create made it late; the create here really takes
  // 25 ms, which the controlled clock must not count.
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wbudget-"))));
  const statePath = join(dir, "history.jsonl.witness.json");
  controlledLock(t, { atLink: 3, realCreateMs: 25 });
  const tenure = acquireWitnessLock(statePath, { budgetMs: 15 });
  assert.equal(releaseWitnessLock(tenure).released, true);
});

test("B3 a lock record whose createdAt is outside the representable date range is refused with its reason, never a formatting error", () => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wbudget-"))));
  const statePath = join(dir, "history.jsonl.witness.json");
  const place = { platform: process.platform, machine: "none", boot: "none", pidNamespace: "none", timeNamespace: "none" };
  fs.writeFileSync(statePath + ".lock", JSON.stringify({ version: "irontrellis-witness-lock/2", generation: "0123456789abcdef0123456789abcdef", proof: "none", host: "h", place, pid: 1, createdAt: 9_000_000_000_000_000 }));
  let failure;
  try { releaseWitnessLock(acquireWitnessLock(statePath, { budgetMs: 15 })); } catch (error) { failure = error; }
  assert.equal(failure?.code, "STORE_BUSY", String(failure));
  assert.match(failure.message, /not a valid time|invalid time/);
});

test("B4 admission keeps the positive budget: a create that outlasts it is refused and cleaned up, a zero budget's one attempt is admitted, a failed cleanup is reported as this process's own lock (sync and async)", async (t) => {
  // Astra 20261213T053524Z (AMEND 8534a044): Q7 checks admission against the caller's positive budget even when uncontested; a zero
  // budget is one admitted attempt, never a reason to extend a positive deadline. A late admission is this process's own lock:
  // never attributed to another process; a release that fails names the path, the generation and the cause.
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wbudget-"))));
  const statePath = join(dir, "history.jsonl.witness.json"), lockPath = statePath + ".lock";
  for (const mode of ["sync", "async"]) {
    const take = (budgetMs) => mode === "sync" ? acquireWitnessLock(statePath, { budgetMs }) : acquireWitnessLockAsync(statePath, { budgetMs });
    let restore = controlledLock(t, { atLink: 30 });
    let failure;
    try { releaseWitnessLock(await take(15)); } catch (error) { failure = error; }
    restore();
    assert.equal(failure?.code, "STORE_BUSY", mode + " 15 ms / 30 ms: refused: " + String(failure));
    assert.equal(failure.detail?.reason, "WITNESS_LOCK_ADMITTED_LATE", mode + ": " + JSON.stringify(failure.detail));
    assert.doesNotMatch(failure.message, /another process/, mode + ": its own lock, not another process's: " + failure.message);
    assert.equal(fs.existsSync(lockPath), false, mode + ": cleaned up");
    restore = controlledLock(t, { atLink: 30 });
    const once = await take(0);
    restore();
    assert.equal(releaseWitnessLock(once).released, true, mode + ": a zero budget's one attempt is admitted");
    restore = controlledLock(t, { atLink: 2001, unlinkFails: true });
    failure = undefined;
    try { releaseWitnessLock(await take(15)); } catch (error) { failure = error; }
    restore();
    assert.equal(failure?.code, "STORE_BUSY", mode + ": " + String(failure));
    assert.equal(failure.detail?.reason, "WITNESS_LOCK_ADMITTED_LATE", mode + ": " + JSON.stringify(failure.detail));
    assert.equal(failure.detail?.stranded, lockPath, mode + ": the lock it could not remove is named: " + JSON.stringify(failure.detail));
    assert.equal(typeof failure.detail?.generation, "string", mode + ": with its own generation");
    if (POSIX) {
      assert.equal(failure.detail?.cleanupCause, "EIO", mode + ": and the cause");
      assert.equal(fs.existsSync(lockPath), true, "guard: the name really remained");
      fs.unlinkSync(lockPath);
    } else {
      // Windows: the release's identity look failed, so the release is reported as failed with its reason (the look gives no
      // errno); its close still ran, and delete on close removed the file.
      assert.equal(failure.detail?.cleanupReason, "WITNESS_LOCK_LOST", mode + ": the release's failure is reported: " + JSON.stringify(failure.detail));
      assert.equal(fs.existsSync(lockPath), false, mode + ": delete on close removed this process's own lock");
    }
  }
});

test("B5 a late admission whose Windows release fails at its close (delete on close not confirmed) is reported as not released, with RELEASE_FAILED and its cause, never as released at once (sync and async; elsewhere win32 forced from the create to that close)", async (t) => {
  // Astra 20261214T062238Z (P3): the Windows release is reported released only after its close succeeded; a late admission's
  // cleanup that fails there names the lock as this process's own, with the release's reason and cause. No second close.
  for (const mode of ["sync", "async"]) {
    const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wbudget-"))));
    const statePath = join(dir, "history.jsonl.witness.json"), lockPath = statePath + ".lock";
    const platform = Object.getOwnPropertyDescriptor(process, "platform");
    const forced = POSIX;
    const realNow = performance.now.bind(performance), real = { link: fs.linkSync, fsync: fs.fsyncSync, open: fs.openSync, close: fs.closeSync };
    const startedAt = realNow();
    let skew = 0, created, armed = false, failedFd, fired = 0, secondCloses = 0;
    performance.now = () => startedAt + skew;
    const unforce = () => { if (forced) Object.defineProperty(process, "platform", platform); };
    // The create's end: POSIX the link onto the lock name, Windows the flush of the exclusive create's descriptor. From there the
    // create took 2001 ms (past a 15 ms budget), and the next close (the late admission's release) fails EIO without closing.
    const arm = () => { skew += 2001; armed = true; if (forced) Object.defineProperty(process, "platform", { ...platform, value: "win32" }); };
    fs.linkSync = function (from, to) { const r = real.link.call(this, from, to); if (forced && String(to) === lockPath) arm(); return r; };
    fs.openSync = function (p, ...rest) {
      const fd = real.open.call(this, p, ...rest);
      if (!forced && String(p) === lockPath && typeof rest[0] === "number" && (rest[0] & fs.constants.O_EXCL) !== 0) created = fd;
      return fd;
    };
    fs.fsyncSync = function (fd) { const r = real.fsync.call(this, fd); if (!forced && fd === created) { created = undefined; arm(); } return r; };
    fs.closeSync = function (fd) {
      if (armed) { armed = false; fired += 1; failedFd = fd; unforce(); throw Object.assign(new Error("EIO: injected by the test"), { code: "EIO" }); }
      if (failedFd !== undefined && fd === failedFd) secondCloses += 1;
      return real.close.call(this, fd);
    };
    syncBuiltinESMExports();
    let restored = false;
    const restore = () => {
      unforce();
      if (restored) return;
      restored = true;
      delete performance.now; fs.linkSync = real.link; fs.openSync = real.open; fs.fsyncSync = real.fsync; fs.closeSync = real.close; syncBuiltinESMExports();
      if (failedFd !== undefined) { try { real.close(failedFd); } catch { /* closed */ } failedFd = undefined; }
      if (forced) fs.rmSync(lockPath, { force: true });
    };
    t.after(restore);
    let failure;
    try { releaseWitnessLock(await (mode === "sync" ? acquireWitnessLock(statePath, { budgetMs: 15 }) : acquireWitnessLockAsync(statePath, { budgetMs: 15 }))); } catch (error) { failure = error; }
    const remained = fs.existsSync(lockPath);
    const second = secondCloses;
    restore();
    assert.equal(fired, 1, mode + ": guard: the late admission's release closed, and that close failed");
    assert.equal(failure?.code, "STORE_BUSY", mode + ": " + String(failure));
    assert.equal(failure.detail?.reason, "WITNESS_LOCK_ADMITTED_LATE", mode + ": " + JSON.stringify(failure.detail));
    assert.equal(failure.detail?.released, false, mode + ": a failed close is not a release: " + JSON.stringify(failure.detail));
    assert.equal(failure.detail?.cleanupReason, "RELEASE_FAILED", mode + ": " + JSON.stringify(failure.detail));
    assert.equal(failure.detail?.cleanupCause, "EIO", mode + ": the cause: " + JSON.stringify(failure.detail));
    assert.equal(failure.detail?.stranded, lockPath, mode + ": the lock it could not confirm released is named: " + JSON.stringify(failure.detail));
    assert.doesNotMatch(failure.message, /released at once/, mode + ": never said as released: " + failure.message);
    // Astra 20261214T064310Z: her text, with this acquisition's generation and the lock's path.
    assert.ok(failure.message.includes(`reported RELEASE_FAILED (EIO). Release could not be confirmed. This update used generation ${failure.detail.generation}. If a file remains at ${lockPath}, its current ownership is unknown. Once all writers have stopped, inspect it with irontrellis witness recover-lock. Check the local state with irontrellis witness status --no-remote --json before acting again.`), mode + ": " + failure.message);
    assert.equal(remained, true, mode + ": the lock remained (the close did not take effect)");
    assert.equal(second, 0, mode + ": no retry, no second close");
  }
});
