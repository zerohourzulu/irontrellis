// MR-433 (Astra's supplement review of ed0a3710, nonblocking gap; the Coordinator's ruling): L-6's rule for kept take-over guards.
// When the error that ended the work already carries its own detail.guardsRetained, this use's kept guards go under
// retainedGuards and the work's own array stays as it was; the error is the work's own object. The contrast: a work error with no
// guardsRetained of its own gets this use's kept guards under guardsRetained. Lock faults come through the
// setDispositionLockStepForTests seam, so this runs on every platform.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { EngineError } from "../src/errors.ts";
import { tracked } from "./support/tmp.mjs";

const D = await import(new URL("../src/dispositions.ts", import.meta.url).href);
const DEAD_PID = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
const holderText = (pid, tok) => JSON.stringify({ pid, hostname: hostname(), createdAt: 0, token: tok.repeat(32) });
const fault = (code, path) => Object.assign(new Error(code + ": stand-in fault on '" + path + "'"), { code });
const setLockStep = (fn) => testHook("setDispositionLockStepForTests")(fn);
const head = { position: 0, hash: "0x" + "ab".repeat(32) };
const setup = (t) => {
  const d = tracked(mkdtempSync(join(tmpdir(), "it-mr433-")));
  t.after(() => { try { setLockStep(undefined); } catch { /* the seam is not there: the failing assertion says so */ } rmSync(d, { recursive: true, force: true }); });
  const log = join(d, "log.jsonl");
  return { d, log, lock: log + ".lock", guard: log + ".lock.reclaim" };
};
const withStderr = (fn) => {
  const said = [], write = process.stderr.write;
  process.stderr.write = (chunk) => { said.push(String(chunk)); return true; };
  try { return [fn(), said]; } finally { process.stderr.write = write; }
};
/** A dead holder's lock is taken over and the take-over guard's release fails every time: the guard is kept to the end of the call. */
const keepGuard = (lock, guard) => {
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  const seen = { guardReleases: 0 };
  setLockStep((stage, p) => { if (stage === "release" && p === guard) { seen.guardReleases++; throw fault("EIO", p); } });
  return seen;
};

test("MR-433: a work error with its own guardsRetained keeps that array; this use's kept take-over guard goes under retainedGuards", (t) => {
  const { d, log, lock, guard } = setup(t);
  const storeLock = join(d, "history.jsonl.lock"), storeGuard = storeLock + ".reclaim";
  const ownGuards = Object.freeze([Object.freeze({ lockPath: storeGuard, cause: "EACCES" })]);
  let thrown;
  // The history writer's own refusal inside the anchor append names its own kept guard (as a STORE_BUSY with a kept guard does).
  const writer = { appendAllAtExpectedHead: () => { thrown = new EngineError("STORE_BUSY", "stand-in: another process holds the history writer lock", { lockPath: storeLock, guardsRetained: ownGuards }); throw thrown; } };
  const seen = keepGuard(lock, guard);
  try {
    withStderr(() => assert.throws(() => D.appendAgainstAnchorIntents(log, [], writer, [], head), (e) => {
      assert.ok(thrown !== undefined, "guard: the work ran (the lock was taken over): " + String(e?.stack ?? e));
      assert.equal(e, thrown, "the error is the work's own object");
      assert.equal(e.code, "STORE_BUSY");
      assert.equal(e.detail.guardsRetained, ownGuards, "the work's own guardsRetained array stays, the same array (collision arm swapped: replaced)");
      assert.deepEqual(e.detail.guardsRetained, [{ lockPath: storeGuard, cause: "EACCES" }], "with its own path and cause");
      assert.deepEqual(e.detail.retainedGuards, [{ lockPath: guard, cause: "EIO" }], "this use's kept take-over guard is named under retainedGuards, with its path and cause");
      assert.equal(e.detail.lockPath, storeLock, "the work's own lockPath stays");
      assert.equal(e.detail.lockRetained, undefined, "the disposition lock itself was removed");
      assert.ok(e.message.includes("the lock file " + guard + " could not be removed (EIO) and stays"), "the message names the kept guard: " + e.message);
      return true;
    }));
  } finally { setLockStep(undefined); }
  assert.ok(seen.guardReleases >= 1, "guard: the take-over guard's release was tried and failed");
  assert.equal(existsSync(guard), true, "guard: the take-over guard is still there");
  assert.deepEqual(D.retainedDispositionLocks(log)?.guardsRetained, [{ lockPath: guard, cause: "EIO" }], "guard: the process keeps the guard");
});

test("MR-433 contrast: a work error with no guardsRetained of its own gets this use's kept take-over guard under guardsRetained", (t) => {
  const { d, log, lock, guard } = setup(t);
  const storeLock = join(d, "history.jsonl.lock");
  let thrown;
  const writer = { appendAllAtExpectedHead: () => { thrown = new EngineError("STORE_BUSY", "stand-in: another process holds the history writer lock", { lockPath: storeLock }); throw thrown; } };
  keepGuard(lock, guard);
  try {
    withStderr(() => assert.throws(() => D.appendAgainstAnchorIntents(log, [], writer, [], head), (e) => {
      assert.equal(e, thrown, "the error is the work's own object: " + String(e?.stack ?? e));
      assert.deepEqual(e.detail.guardsRetained, [{ lockPath: guard, cause: "EIO" }], "the kept take-over guard is named under guardsRetained");
      assert.equal(Object.hasOwn(e.detail, "retainedGuards"), false, "no retainedGuards without a collision");
      assert.equal(e.detail.lockPath, storeLock, "the work's own lockPath stays");
      return true;
    }));
  } finally { setLockStep(undefined); }
});
