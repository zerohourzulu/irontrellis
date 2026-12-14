// The outcome of a side-file update (WITNESS-STATE-FIX-DESIGN-02 section 6; Astra 20261213T001608Z section 3): publication observed
// (unchanged, replaced, uncertain), durability apart from it, release apart from both; a KEEP with lost ownership cannot
// succeed; the change's own error stands. In-process: node:fs calls are wrapped for this process (syncBuiltinESMExports).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { updateWitnessStateWithOutcome, updateWitnessStateWithOutcomeAsync, witnessUpdateOutcomeOf, witnessStatePathFor } = await import("../src/witness-state.ts");
const { acquireWitnessLock, acquireWitnessLockAsync, releaseWitnessLock } = await import("../src/witness-state-lock.ts");
const POSIX = process.platform !== "win32";
function setup() {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-woutcome-"))));
  const statePath = witnessStatePathFor(join(dir, "history.jsonl"));
  return { dir, statePath, lockPath: statePath + ".lock" };
}
function wrap(t, name, make) {
  const real = fs[name];
  fs[name] = make(real);
  syncBuiltinESMExports();
  const restore = () => { if (fs[name] !== real) { fs[name] = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return restore;
}
const add = (doc) => ({ ...doc, pending: [...doc.pending, { kind: "statement", head: { hash: "0x" + "2".repeat(64), position: 2, canonicalTime: 2 } }] });

test("O1 a KEEP (no change) succeeds with publication unchanged and the lock released", () => {
  const ws = setup();
  const { outcome } = updateWitnessStateWithOutcome(ws.statePath, undefined, () => undefined);
  assert.deepEqual({ ...outcome }, { acquired: true, phase: "done", publication: "unchanged", durability: "none", released: true });
  assert.equal(existsSync(ws.lockPath), false);
});

test("O2 a replace whose folder sync fails still succeeds, and says so: durability not-synced (Windows: not-applicable)", (t) => {
  const ws = setup();
  if (POSIX) wrap(t, "openSync", (real) => function (p, flags, ...rest) { if (String(p) === dirname(ws.statePath) && flags === "r") throw Object.assign(new Error("EIO: gated"), { code: "EIO" }); return real.call(this, p, flags, ...rest); });
  const { outcome } = updateWitnessStateWithOutcome(ws.statePath, undefined, add);
  assert.equal(outcome.publication, "replaced");
  assert.equal(outcome.durability, POSIX ? "not-synced" : "not-applicable");
  assert.equal(outcome.released, true);
});

test("O3 a release that fails after the replace: WITNESS_STATE_CONFLICT at phase release, publication replaced, not released", { skip: POSIX ? false : "Windows releases by closing its handle" }, (t) => {
  const ws = setup();
  wrap(t, "unlinkSync", (real) => function (p) { if (String(p) === ws.lockPath) throw Object.assign(new Error("EACCES: gated"), { code: "EACCES" }); return real.call(this, p); });
  let failure;
  try { updateWitnessStateWithOutcome(ws.statePath, undefined, add); } catch (error) { failure = error; }
  assert.equal(failure?.code, "WITNESS_STATE_CONFLICT", String(failure?.message));
  assert.equal(failure.detail.phase, "release");
  assert.equal(failure.detail.publication, "replaced");
  assert.equal(failure.detail.released, false);
  assert.equal(JSON.parse(readFileSync(ws.statePath, "utf8")).pending.length, 1, "the replace did happen");
});

test("O4 a side file changed outside the protocol during the update: no replace (publication unchanged), WITNESS_STATE_CONFLICT before-replace", () => {
  const ws = setup();
  writeFileSync(ws.statePath, JSON.stringify({ version: "irontrellis-witness-state/1", witnesses: {}, pending: [] }));
  let failure;
  try {
    updateWitnessStateWithOutcome(ws.statePath, undefined, (doc) => {
      writeFileSync(ws.statePath + ".outside", JSON.stringify({ version: "irontrellis-witness-state/1", witnesses: {}, pending: [], note: 1 }));
      fs.renameSync(ws.statePath + ".outside", ws.statePath); // another program replaces it
      return add(doc);
    });
  } catch (error) { failure = error; }
  assert.equal(failure?.code, "WITNESS_STATE_CONFLICT", String(failure?.message));
  assert.equal(failure.detail.phase, "before-replace");
  assert.equal(failure.detail.publication, "unchanged");
  assert.equal(JSON.parse(readFileSync(ws.statePath, "utf8")).note, 1, "the outside change is not overwritten");
  assert.equal(existsSync(ws.lockPath), false, "released");
});

test("O5 the change's own error stands, with the outcome attached, and the lock is released", () => {
  const ws = setup();
  const mine = new Error("the change refuses");
  let failure;
  try { updateWitnessStateWithOutcome(ws.statePath, undefined, () => { throw mine; }); } catch (error) { failure = error; }
  assert.equal(failure, mine);
  assert.equal(witnessUpdateOutcomeOf(failure)?.publication, "unchanged");
  assert.equal(witnessUpdateOutcomeOf(failure)?.phase, "change");
  assert.equal(existsSync(ws.lockPath), false);
});

/**
 * P3 (Astra 20261214T062238Z): the Windows release of the witness lock is its identity look and then the close of its handle
 * (delete on close; no unlink). From the first lstat of `lockPath` for which `when()` holds (the release's look) to the next
 * closeSync (the release's close), that close fails EIO without closing: the handle stays open and the lock really remains.
 * `lookFails`: that look fails EIO too. Windows: native. Elsewhere process.platform reads "win32" for exactly that interval (the
 * release's own steps), so the Windows release runs on this process's own descriptor and name; everything before and after runs as
 * this platform. `secondCloses` counts any later close of the failed descriptor (no retry, no second close). `cleanup` closes it
 * for real and, where no delete on close happened (forced), removes the lock; it also runs after the test.
 */
function failWindowsReleaseClose(t, lockPath, { when = () => true, lookFails = false } = {}) {
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const forced = process.platform !== "win32";
  const realLstat = fs.lstatSync, realClose = fs.closeSync;
  const s = { fired: 0, armed: false, fd: undefined, secondCloses: 0, forced };
  const unforce = () => { if (forced) Object.defineProperty(process, "platform", platform); };
  fs.lstatSync = function (p, ...rest) {
    if (s.fired === 0 && !s.armed && String(p) === lockPath && when()) {
      s.armed = true;
      if (forced) Object.defineProperty(process, "platform", { ...platform, value: "win32" });
      if (lookFails) throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" });
    }
    return realLstat.call(this, p, ...rest);
  };
  fs.closeSync = function (fd) {
    if (s.armed) { s.armed = false; s.fired += 1; s.fd = fd; unforce(); throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" }); }
    if (s.fd !== undefined && fd === s.fd) s.secondCloses += 1;
    return realClose.call(this, fd);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { unforce(); if (!restored) { restored = true; fs.lstatSync = realLstat; fs.closeSync = realClose; syncBuiltinESMExports(); } };
  s.cleanup = () => {
    restore();
    if (s.fd !== undefined) { try { realClose(s.fd); } catch { /* closed */ } s.fd = undefined; }
    if (forced) fs.rmSync(lockPath, { force: true });
  };
  t.after(s.cleanup);
  return s;
}

for (const mode of ["sync", "async"]) test(`O6 ${mode}: a Windows release whose close fails after the replace: WITNESS_STATE_CONFLICT, reason RELEASE_FAILED with its cause, said as unconfirmed (not as lost ownership); the publication and durability as they were (elsewhere: win32 forced for the release only)`, async (t) => {
  // Astra 20261214T062238Z: released=true only after the close succeeded; the caller carries the cause and says the release is
  // unconfirmed, distinct from WITNESS_LOCK_LOST; the outcome keeps the record that was written.
  const ws = setup();
  const published = () => { try { return JSON.parse(readFileSync(ws.statePath, "utf8")).pending.length === 1; } catch { return false; } };
  const fault = failWindowsReleaseClose(t, ws.lockPath, { when: published });
  let failure;
  try { if (mode === "sync") updateWitnessStateWithOutcome(ws.statePath, undefined, add); else await updateWitnessStateWithOutcomeAsync(ws.statePath, undefined, add); } catch (error) { failure = error; }
  assert.equal(fault.fired, 1, "guard: the release's close (after the publication) was the one that failed");
  assert.equal(published(), true, "guard: the record was written");
  assert.equal(failure?.code, "WITNESS_STATE_CONFLICT", "a failed close is not a successful update: " + String(failure?.message));
  assert.equal(failure.detail.reason, "RELEASE_FAILED", JSON.stringify(failure.detail));
  assert.equal(failure.detail.cause, "EIO", "the release's cause is carried: " + JSON.stringify(failure.detail));
  const durability = POSIX ? "synced" : "not-applicable";
  assert.deepEqual({ ...witnessUpdateOutcomeOf(failure) }, { acquired: true, phase: "release", publication: "replaced", durability, released: false });
  assert.deepEqual({ phase: failure.detail.phase, publication: failure.detail.publication, durability: failure.detail.durability, released: failure.detail.released },
    { phase: "release", publication: "replaced", durability, released: false });
  assert.doesNotMatch(failure.message, /did not keep exclusive ownership|ownership was lost|lock was lost/, "a close error is not lost ownership: " + failure.message);
  // Astra 20261214T064310Z: her text, with this update's generation and the lock's path.
  assert.ok(failure.message.includes(`Release could not be confirmed. This update used generation ${failure.detail.generation}. If a file remains at ${ws.lockPath}, its current ownership is unknown. Once all writers have stopped, inspect it with irontrellis witness recover-lock. Check the local state with irontrellis witness status --no-remote --json before acting again.`), failure.message);
  assert.match(failure.detail.generation, /^[0-9a-f]{32}$/, JSON.stringify(failure.detail));
  assert.match(failure.message, /the release of its lock reported EIO\./, "the cause is said: " + failure.message);
  assert.equal(fault.secondCloses, 0, "no retry, no second close");
  assert.equal(existsSync(ws.lockPath), true, "the lock remains (the close did not take effect): released=false is what happened");
  fault.cleanup();
});

test("O7 the Windows release primitive: a failed close is released=false, RELEASE_FAILED with its bounded cause, the descriptor marked closed after its one close, never closed again (elsewhere: win32 forced for the release only)", (t) => {
  const ws = setup();
  const tenure = acquireWitnessLock(ws.statePath);
  const fault = failWindowsReleaseClose(t, ws.lockPath);
  const first = releaseWitnessLock(tenure);
  assert.equal(fault.fired, 1, "guard: the release's close failed");
  assert.deepEqual({ ...first }, { released: false, reason: "RELEASE_FAILED", cause: "EIO" }, "a failed close is not a release");
  assert.equal(tenure.closed, true, "the descriptor is marked closed after the one close attempt");
  assert.deepEqual({ ...releaseWitnessLock(tenure) }, { released: false, reason: "ALREADY_RELEASED" }, "a second release does not close again");
  assert.equal(fault.secondCloses, 0, "no retry, no second close");
  assert.equal(existsSync(ws.lockPath), true, "the lock remains");
  fault.cleanup();
});

test("O7b the Windows release whose look and close both fail keeps the primary finding WITNESS_LOCK_LOST, with one close (elsewhere: win32 forced for the release only)", (t) => {
  const ws = setup();
  const tenure = acquireWitnessLock(ws.statePath);
  const fault = failWindowsReleaseClose(t, ws.lockPath, { lookFails: true });
  const first = releaseWitnessLock(tenure);
  assert.equal(fault.fired, 1, "guard: the release's close failed after its look");
  assert.deepEqual({ ...first }, { released: false, reason: "WITNESS_LOCK_LOST" }, "the look's failure stands as the primary finding");
  assert.equal(tenure.closed, true);
  assert.equal(fault.secondCloses, 0, "no retry, no second close");
  fault.cleanup();
});

test("O7c POSIX unchanged: the release is the unlink; a close that fails after it still reports released=true and the lock is gone", { skip: POSIX ? false : "POSIX release (unlink, then close); the Windows release is O7" }, (t) => {
  const ws = setup();
  const tenure = acquireWitnessLock(ws.statePath);
  let fired = 0, closes = 0;
  const realClose = fs.closeSync;
  wrap(t, "closeSync", (real) => function (fd) {
    if (fd === tenure.fd && fired === 0) { fired += 1; throw Object.assign(new Error("EIO: gated by the test"), { code: "EIO" }); }
    if (fd === tenure.fd) closes += 1;
    return real.call(this, fd);
  });
  const first = releaseWitnessLock(tenure);
  assert.equal(fired, 1, "guard: the close failed");
  assert.deepEqual({ ...first }, { released: true });
  assert.equal(existsSync(ws.lockPath), false, "the unlink released it");
  assert.equal(closes, 0, "no second close");
  try { realClose(tenure.fd); } catch { /* closed */ }
});

/**
 * Astra 20261214T064310Z (1): a cancellation that arrives once the lock is won. `signal` is a stand-in AbortSignal (only
 * `aborted` is read): it reads false until this process has won the lock (the first look at the lock's name, right after the
 * POSIX link or the Windows create), then true from the `abortFrom`-th read after that win: 1 = the acquisition's own check
 * once won (witness-state-lock.ts acquireWitnessLockAsync), 2 = the update's transfer point (witness-state.ts, after the
 * acquisition returned). Installed before failWindowsReleaseClose, so the release's look is the first look after the win.
 */
function cancelOnceWon(t, lockPath, abortFrom) {
  const s = { won: false, reads: 0, afterWin: 0 };
  wrap(t, "lstatSync", (real) => function (p, ...rest) { const r = real.call(this, p, ...rest); if (String(p) === lockPath) s.won = true; return r; });
  s.signal = { get aborted() { s.reads += 1; if (!s.won) return false; s.afterWin += 1; return s.afterWin >= abortFrom; } };
  return s;
}
const CANCELLED_UNCONFIRMED = "The update was cancelled. Nothing was written. Lock release could not be confirmed.";

for (const form of ["acquisition", "update"]) test(`O8 ${form}: a cancellation once the lock is won whose Windows release fails at its close: STORE_BUSY, the cancellation primary, the unsuccessful release reported (RELEASE_FAILED, its cause, the generation), never a second close (elsewhere: win32 forced for the release only)`, async (t) => {
  // witness-state-lock.ts acquireWitnessLockAsync: the lock it won anyway is released untouched; the release's result was dropped.
  const ws = setup();
  const cancel = cancelOnceWon(t, ws.lockPath, 1);
  const fault = failWindowsReleaseClose(t, ws.lockPath, { when: () => cancel.won });
  let failure;
  try {
    if (form === "acquisition") await acquireWitnessLockAsync(ws.statePath, { signal: cancel.signal });
    else await updateWitnessStateWithOutcomeAsync(ws.statePath, undefined, add, { signal: cancel.signal });
  } catch (error) { failure = error; }
  assert.equal(cancel.won, true, "guard: the lock was won");
  assert.equal(cancel.afterWin, 1, "guard: the acquisition's own check after the win saw the cancellation");
  assert.equal(fault.fired, 1, "guard: the cancelled acquisition's release closed, and that close failed");
  assert.equal(failure?.code, "STORE_BUSY", "the cancellation stays primary: " + String(failure?.message));
  assert.equal(failure.detail?.reason, "WITNESS_LOCK_HELD", JSON.stringify(failure.detail));
  assert.equal(failure.detail?.cancelled, true, JSON.stringify(failure.detail));
  assert.equal(failure.detail?.released, false, "the release is not reported as done: " + JSON.stringify(failure.detail));
  assert.equal(failure.detail?.cleanupReason, "RELEASE_FAILED", JSON.stringify(failure.detail));
  assert.equal(failure.detail?.cleanupCause, "EIO", JSON.stringify(failure.detail));
  assert.match(String(failure.detail?.generation), /^[0-9a-f]{32}$/, JSON.stringify(failure.detail));
  assert.ok(failure.message.includes(CANCELLED_UNCONFIRMED), failure.message);
  if (form === "update") {
    assert.deepEqual({ ...witnessUpdateOutcomeOf(failure) }, { acquired: true, phase: "acquire", publication: "unchanged", durability: "none", released: false }, "the acquisition's known outcome is kept");
    assert.equal(existsSync(ws.statePath), false, "nothing was written");
  }
  assert.equal(fault.secondCloses, 0, "no retry, no second close");
  assert.equal(existsSync(ws.lockPath), true, "the lock remains (the close did not take effect)");
  fault.cleanup();
});

test("O8b a cancellation once the lock is won, released normally: the update's outcome keeps the acquisition's known outcome (acquired, released), never acquired=false", async (t) => {
  // witness-state.ts updateWitnessStateWithOutcomeAsync: its catch put { acquired: false, released: false } on every acquisition error.
  const ws = setup();
  const cancel = cancelOnceWon(t, ws.lockPath, 1);
  let failure;
  try { await updateWitnessStateWithOutcomeAsync(ws.statePath, undefined, add, { signal: cancel.signal }); } catch (error) { failure = error; }
  assert.equal(cancel.afterWin, 1, "guard: the acquisition's own check after the win saw the cancellation");
  assert.equal(failure?.code, "STORE_BUSY", String(failure?.message));
  assert.deepEqual({ ...witnessUpdateOutcomeOf(failure) }, { acquired: true, phase: "acquire", publication: "unchanged", durability: "none", released: true });
  assert.doesNotMatch(failure.message, /could not be confirmed/, failure.message);
  assert.equal(existsSync(ws.lockPath), false, "released");
  assert.equal(existsSync(ws.statePath), false, "nothing was written");
});

test("O9 a cancellation at the update's transfer point whose Windows release fails at its close: STORE_BUSY, cancelled, the unsuccessful release reported (RELEASE_FAILED, its cause, the generation), publication unchanged, durability none, one close (elsewhere: win32 forced for the release only)", async (t) => {
  const ws = setup();
  const cancel = cancelOnceWon(t, ws.lockPath, 2);
  const fault = failWindowsReleaseClose(t, ws.lockPath, { when: () => cancel.won });
  let failure;
  try { await updateWitnessStateWithOutcomeAsync(ws.statePath, undefined, add, { signal: cancel.signal }); } catch (error) { failure = error; }
  assert.equal(cancel.afterWin, 2, "guard: the acquisition returned the lock; the transfer point saw the cancellation");
  assert.equal(fault.fired, 1, "guard: the transfer point's release closed, and that close failed");
  assert.equal(failure?.code, "STORE_BUSY", "the cancellation stays primary: " + String(failure?.message));
  assert.equal(failure.detail?.reason, "WITNESS_LOCK_HELD", JSON.stringify(failure.detail));
  assert.equal(failure.detail?.cancelled, true, JSON.stringify(failure.detail));
  assert.equal(failure.detail?.released, false, JSON.stringify(failure.detail));
  assert.equal(failure.detail?.cleanupReason, "RELEASE_FAILED", JSON.stringify(failure.detail));
  assert.equal(failure.detail?.cleanupCause, "EIO", JSON.stringify(failure.detail));
  assert.match(String(failure.detail?.generation), /^[0-9a-f]{32}$/, JSON.stringify(failure.detail));
  assert.ok(failure.message.includes(CANCELLED_UNCONFIRMED), failure.message);
  assert.deepEqual({ ...witnessUpdateOutcomeOf(failure) }, { acquired: true, phase: "acquire", publication: "unchanged", durability: "none", released: false });
  assert.equal(existsSync(ws.statePath), false, "nothing was written");
  assert.equal(fault.secondCloses, 0, "no retry, no second close");
  assert.equal(existsSync(ws.lockPath), true, "the lock remains (the close did not take effect)");
  fault.cleanup();
});

test("O10 POSIX: a failed unlink's cause is bounded as every release cause is (its code, or its message cut to 200 characters)", { skip: POSIX ? false : "POSIX release (the unlink); the Windows close cause is O7" }, (t) => {
  const ws = setup();
  const tenure = acquireWitnessLock(ws.statePath);
  const long = "x".repeat(500);
  const restore = wrap(t, "unlinkSync", (real) => function (p) { if (String(p) === ws.lockPath) throw new Error(long); return real.call(this, p); });
  const first = releaseWitnessLock(tenure);
  restore();
  assert.deepEqual({ ...first }, { released: false, reason: "RELEASE_FAILED", cause: long.slice(0, 200) }, "the cause is bounded: " + String(first.cause?.length));
  fs.rmSync(ws.lockPath, { force: true });
});
