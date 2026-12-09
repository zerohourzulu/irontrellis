// MR-430 group C (second Fable review of 1183d385, L-6 and L-7; the Coordinator's ruling): what the disposition log's lock names
// as kept, on a double fault and after a removal later in the same call.
//  L-6: the error that ended the work keeps its own detail.lockPath (a history writer's STORE_BUSY names its own lock there); the
//       kept disposition lock is named under its own key, retainedLockPath (lockPath is added only when the detail has none).
//  L-7: the kept take-over guards are read at the end of the call, after its removals: a guard kept on one turn of the wait and
//       removed on a later turn of the same call is not named as kept, on the result or on the work's error.
// Release failures come through AppendOptions.testLockStep or the setDispositionLockStepForTests seam, so this runs on every platform.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { EngineError } from "../src/errors.ts";
import { tracked } from "./support/tmp.mjs";

const D = await import(new URL("../src/dispositions.ts", import.meta.url).href);
const { appendIntent, appendOutcome, appendAgainstAnchorIntents, readDispositionLog } = D;
const NOTICE_TEXT = "TEST NOTICE: what the disposition lock names as kept.";
const NOTICE = { noticeId: "verify.accept-missing-anchor-entries/1", noticeText: NOTICE_TEXT, noticeSha256: "0x" + createHash("sha256").update(NOTICE_TEXT, "utf8").digest("hex") };
const intent = () => ({ path: "verify --accept-missing-anchor-entries", readOnly: false, ...NOTICE, reason: "kept names test", args: [] });
const DEAD_PID = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
const holderText = (pid, tok) => JSON.stringify({ pid, hostname: hostname(), createdAt: 0, token: tok.repeat(32) });
const fault = (code, path) => Object.assign(new Error(code + ": stand-in fault on '" + path + "'"), { code });
const setLockStep = (fn) => testHook("setDispositionLockStepForTests")(fn);
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const setup = (t) => {
  const d = tracked(mkdtempSync(join(tmpdir(), "it-mr430c-")));
  t.after(() => { try { setLockStep(undefined); } catch { /* the seam is not there: the failing assertion says so */ } rmSync(d, { recursive: true, force: true }); });
  const log = join(d, "log.jsonl");
  return { d, log, lock: log + ".lock", guard: log + ".lock.reclaim" };
};
const withStderr = (fn) => {
  const said = [], write = process.stderr.write;
  process.stderr.write = (chunk) => { said.push(String(chunk)); return true; };
  try { return [fn(), said]; } finally { process.stderr.write = write; }
};

// ---------------------------------------------------------------- L-6: a double fault

test("MR-430 L-6: a double fault keeps the work's own detail.lockPath and names the kept disposition lock under retainedLockPath", (t) => {
  const { d, log, lock } = setup(t);
  const head = { position: 0, hash: "0x" + "ab".repeat(32) };
  const storeLock = join(d, "history.jsonl.lock");
  // The history writer's own refusal inside the anchor append: its detail names its own lock (as STORE_BUSY does).
  const writer = { appendAllAtExpectedHead: () => { throw new EngineError("STORE_BUSY", "stand-in: another process holds the history writer lock", { lockPath: storeLock }); } };
  setLockStep((stage, p) => { if (stage === "release" && p === lock) throw fault("EIO", p); });
  try {
    assert.throws(() => appendAgainstAnchorIntents(log, [], writer, [], head), (e) => {
      assert.ok(e instanceof EngineError, String(e?.stack ?? e));
      assert.equal(e.code, "STORE_BUSY", "the work's own error stands");
      assert.equal(e.detail.lockPath, storeLock, "the work's own lockPath stays (before: replaced by the disposition lock's path)");
      assert.equal(e.detail.retainedLockPath, lock, "the kept disposition lock is named under its own key");
      assert.equal(e.detail.lockRetained, "EIO", "and the cause it was kept for");
      assert.match(e.message, new RegExp("the lock file " + escape(lock) + " could not be removed \\(EIO\\) and stays"), "the message names the kept lock");
      return true;
    });
  } finally { setLockStep(undefined); }
  appendIntent(log, intent()); // this process's next acquisition removes the kept lock
  assert.equal(D.retainedDispositionLocks(log), undefined, "guard: the kept lock was removed");
  // Contrast: a work's error whose detail has no lockPath gets the kept lock as lockPath too (the shape a refusal gives).
  setLockStep((stage, p) => { if (stage === "release" && p === lock) throw fault("EIO", p); });
  try {
    const bare = { appendAllAtExpectedHead: () => { throw new EngineError("STORE_CONFLICT", "stand-in: the head moved", { expected: head }); } };
    assert.throws(() => appendAgainstAnchorIntents(log, [], bare, [], head), (e) => {
      assert.equal(e.code, "STORE_CONFLICT", String(e?.stack ?? e));
      assert.equal(e.detail.lockPath, lock, "no lockPath of its own: the kept lock's path is added");
      assert.equal(e.detail.retainedLockPath, lock);
      assert.deepEqual(e.detail.expected, head, "its own detail is kept");
      return true;
    });
  } finally { setLockStep(undefined); }
});

// ---------------------------------------------------------------- L-7: a guard removed later in the same call

/**
 * A dead holder's lock is taken over; the take-over guard's first release fails (kept); right after the takeover another dead
 * holder's lock takes the lock's place, so the next turn of the wait finds this process's own kept guard and removes it, then
 * takes the second dead lock over. The guard is gone by the time the work runs. `failAlways`: every guard release fails instead.
 */
const keptThenRemoved = (lock, guard, failAlways = false) => {
  const seen = { relocked: false, guardReleases: 0 };
  const step = (stage, p) => {
    if (stage === "unlinked" && p === lock && !seen.relocked) { seen.relocked = true; writeFileSync(lock, holderText(DEAD_PID, "h")); }
    if (stage === "release" && p === guard && (++seen.guardReleases === 1 || failAlways)) throw fault("EIO", p);
  };
  return { seen, step };
};

test("MR-430 L-7: a take-over guard kept on one turn and removed later in the same call is not named as kept on the result", (t) => {
  const { log, lock, guard } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  const { seen, step } = keptThenRemoved(lock, guard);
  const [r, said] = withStderr(() => appendIntent(log, intent(), { testLockStep: step }));
  assert.equal(seen.relocked, true, "guard: a second dead holder's lock took the first one's place");
  assert.ok(seen.guardReleases >= 2, "guard: the kept guard was released again later in the call: " + seen.guardReleases);
  assert.equal(said.filter((l) => l.includes(guard + " could not be removed (EIO)")).length, 1, "guard: the guard was kept on the first turn: " + JSON.stringify(said));
  assert.equal(r.line.seq, 2, "guard: the intent was recorded");
  assert.equal(existsSync(guard), false, "guard: the take-over guard is gone");
  assert.equal(r.guardsRetained, undefined, "a guard removed later in the same call is not named as kept (before: named, though gone)");
  assert.equal(r.lockRetained, undefined, "nothing else was kept");
  assert.equal(D.retainedDispositionLocks(log), undefined, "the process keeps nothing of this log");
});

test("MR-430 L-7: a take-over guard kept on one turn and removed later in the same call is not named on the work's error", (t) => {
  const { log, lock, guard } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  const { seen, step } = keptThenRemoved(lock, guard);
  withStderr(() => assert.throws(() => appendOutcome(log, "f".repeat(32), "done", {}, { testLockStep: step }), (e) => {
    assert.equal(e.code, "DISPOSITION_INTENT_UNKNOWN", "guard: the work ran and refused: " + String(e?.stack ?? e));
    assert.equal(e.detail.guardsRetained, undefined, "the removed guard is not named in the detail (before: named, though gone)");
    assert.equal(e.message.includes(guard), false, "nor in the message: " + e.message);
    return true;
  }));
  assert.equal(seen.relocked, true, "guard: a second dead holder's lock took the first one's place");
  assert.equal(existsSync(guard), false, "guard: the take-over guard is gone");
  assert.equal(readDispositionLog(log).count, 1, "nothing was recorded");
});

test("MR-430 L-7 contrast: a take-over guard still kept at the end of the call is named", (t) => {
  const { log, lock, guard } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  const { seen, step } = keptThenRemoved(lock, guard, true);
  withStderr(() => assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100, testLockStep: step }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_BUSY", "the second dead lock cannot be taken over while this process's own guard stays: " + String(e?.stack ?? e));
    assert.deepEqual(e.detail.guardsRetained, [{ lockPath: guard, cause: "EIO" }], "the guard still kept is named in the detail");
    assert.ok(e.message.includes("the lock file " + guard + " could not be removed (EIO) and stays"), "and in the message: " + e.message);
    return true;
  }));
  assert.ok(seen.guardReleases >= 2, "guard: its removal was tried again later in the call");
  assert.equal(existsSync(guard), true, "guard: the take-over guard is still there");
});
