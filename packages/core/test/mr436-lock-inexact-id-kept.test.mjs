// MR-436 C (the Coordinator's ruling on MR-426 M3): a disposition lock whose Windows file id is not exact at its release is KEPT
// (the file stays: it is not provably the lock this writer made) and NAMED as kept, never reported released: on the result
// (lockRetained, cause "its file id could not be confirmed"), on stderr (one line), by retainedDispositionLocks(), and, when the
// work under the lock failed, on that error's message and detail (lockRetained, retainedLockPath, lockPath). Contrast: an exact id
// is removed and nothing is named.
// The win32 arm runs on every host as MR-351 row 40 (b) does: process.platform reports "win32" in-process (natively on a Windows
// host), and the lock's id is planted as not exact (noteWindowsIdVerdict, check 3: the 64-bit id is not the 128-bit id's packing)
// at its release, through AppendOptions.testLockStep (tests only).
// Red before the fix: mr426c B (removeIfOurs before M3: such a lock is silently not removed and reported released, nothing named),
// and the runner mutant mr426c-B-win32-inexact-removed (the win32 disjunct dropped: such a lock is removed).
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EngineError } from "../src/errors.ts";
import { tracked } from "./support/tmp.mjs";

// Read from the module object, so a build without an export fails at the assertion that needs it (not at import).
const D = await import(new URL("../src/dispositions.ts", import.meta.url).href);
const { noteWindowsIdVerdict } = await import(new URL("../src/platform.ts", import.meta.url).href);
const { appendIntent, appendOutcome, readDispositionLog } = D;
const NOTICE_TEXT = "TEST NOTICE: a lock whose id is not exact is kept and named.";
const NOTICE = { noticeId: "verify.accept-missing-anchor-entries/1", noticeText: NOTICE_TEXT, noticeSha256: "0x" + createHash("sha256").update(NOTICE_TEXT, "utf8").digest("hex") };
const intent = () => ({ path: "verify --accept-missing-anchor-entries", readOnly: false, ...NOTICE, reason: "MR-436 lock id test", args: [] });
const ID_NOT_CONFIRMED = "its file id could not be confirmed";
const UNKNOWN_INTENT = "f".repeat(32);

function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const markInexact = (path) => { const s = statSync(path, { bigint: true }); noteWindowsIdVerdict(String(s.dev), String(s.ino), { vol64: "", tagged: false, check: 3 }); };
/** A release step that plants "not exact" for the lock file itself, the moment its release looks at it. */
const inexactAtRelease = (lock) => (stage, p) => { if (stage === "release" && p === lock && existsSync(p)) markInexact(p); };
/** Calls fn with stderr captured; returns [outcome, lines written]. */
const withStderr = (fn) => {
  const said = [], write = process.stderr.write;
  process.stderr.write = (chunk) => { said.push(String(chunk)); return true; };
  try { try { return [{ value: fn() }, said]; } catch (error) { return [{ error }, said]; } } finally { process.stderr.write = write; }
};
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// The kept lock files stay in place until every test here has run (the folders go at the end of the file, never mid-file): on
// Linux a deleted file's inode number is reused at once, and a later lock would then carry an id this file marked as not exact.
const folders = [];
after(() => { for (const d of folders) rmSync(d, { recursive: true, force: true }); });
const setup = () => {
  const d = tracked(mkdtempSync(join(tmpdir(), "it-mr436-")));
  folders.push(d);
  const log = join(d, "log.jsonl");
  return { log, lock: log + ".lock" };
};

test("MR-436 C (contrast): on Windows a lock whose id is exact is removed at its release; nothing is named (result, error, stderr)", (t) => {
  const { log, lock } = setup();
  const [ok, said] = withStderr(() => asWin32(() => appendIntent(log, intent())));
  assert.equal(ok.error, undefined, String(ok.error?.stack ?? ok.error));
  assert.equal(ok.value.line.seq, 1, "guard: the intent was recorded");
  assert.equal(existsSync(lock), false, "an exact id: the writer's lock is released");
  assert.equal(Object.hasOwn(ok.value, "lockRetained"), false, "an exact id: nothing is named on the result");
  assert.equal(D.retainedDispositionLocks(log), undefined, "an exact id: the process keeps nothing");
  assert.deepEqual(said.filter((l) => l.includes(lock)), [], "an exact id: nothing is said on stderr");
  const [refused, said2] = withStderr(() => asWin32(() => appendOutcome(log, UNKNOWN_INTENT, "done", {})));
  assert.ok(refused.error instanceof EngineError, "guard: the work's own error: " + String(refused.error?.stack ?? refused.error));
  assert.equal(refused.error.code, "DISPOSITION_INTENT_UNKNOWN");
  assert.equal(existsSync(lock), false, "an exact id, the work failed: the writer's lock is released");
  assert.equal(Object.hasOwn(refused.error.detail, "lockRetained"), false, "an exact id: the error's detail names no kept lock");
  assert.equal(Object.hasOwn(refused.error.detail, "retainedLockPath"), false);
  assert.doesNotMatch(refused.error.message, /could not be removed/, "an exact id: the error's message names no kept lock");
  assert.deepEqual(said2.filter((l) => l.includes(lock)), [], "an exact id, the work failed: nothing is said on stderr");
});

test("MR-436 C: on Windows a lock whose id is not exact at its release is KEPT and NAMED on the result, on stderr and by retainedDispositionLocks()", (t) => {
  const { log, lock } = setup();
  const [ok, said] = withStderr(() => asWin32(() => appendIntent(log, intent(), { testLockStep: inexactAtRelease(lock) })));
  assert.equal(ok.error, undefined, String(ok.error?.stack ?? ok.error));
  assert.equal(ok.value.line.seq, 1, "guard: the intent was recorded (a release never replaces the outcome)");
  assert.equal(readDispositionLog(log).count, 1);
  assert.equal(existsSync(lock), true, "KEPT: a lock whose id is not exact is not removed");
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).pid, process.pid, "guard: it is this writer's own lock");
  assert.deepEqual(ok.value.lockRetained, { lockPath: lock, cause: ID_NOT_CONFIRMED }, "NAMED on the result (before M3: reported released, nothing named)");
  assert.deepEqual(D.retainedDispositionLocks(log), { lockRetained: { lockPath: lock, cause: ID_NOT_CONFIRMED } }, "NAMED by retainedDispositionLocks()");
  const lines = said.filter((l) => l.includes(lock));
  assert.equal(lines.length, 1, "NAMED once on stderr: " + JSON.stringify(said));
  assert.match(lines[0], new RegExp("the disposition log lock file " + escape(lock) + " could not be removed \\(" + escape(ID_NOT_CONFIRMED) + "\\); it stays, held by this process \\(pid " + process.pid + "\\)"));
  // Still kept at this process's next acquisition (its id is still not exact): the refusal names it as this process's own kept lock.
  const [again] = withStderr(() => asWin32(() => appendIntent(log, intent(), { lockWaitMs: 50 })));
  assert.equal(again.error?.code, "DISPOSITION_LOG_BUSY", String(again.error?.stack ?? again.error));
  assert.ok(again.error.message.includes("this process's own earlier lock, which could not be removed after its earlier work (" + ID_NOT_CONFIRMED + ")"), again.error.message);
  assert.equal(existsSync(lock), true, "still kept");
  assert.equal(readDispositionLog(log).count, 1, "nothing more was recorded");
});

test("MR-436 C: on Windows a lock whose id is not exact at its release after the work failed is KEPT and NAMED on the work's error (message and detail)", (t) => {
  const { log, lock } = setup();
  asWin32(() => appendIntent(log, intent()));
  assert.equal(existsSync(lock), false, "guard: an exact id, the first lock was released");
  const [refused, said] = withStderr(() => asWin32(() => appendOutcome(log, UNKNOWN_INTENT, "done", {}, { testLockStep: inexactAtRelease(lock) })));
  const e = refused.error;
  assert.ok(e instanceof EngineError, "the work's own error: " + String(e?.stack ?? e));
  assert.equal(e.code, "DISPOSITION_INTENT_UNKNOWN", "the work's own error code stands");
  assert.equal(e.detail.intentId, UNKNOWN_INTENT, "its own detail is kept");
  assert.equal(existsSync(lock), true, "KEPT: a lock whose id is not exact is not removed");
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).pid, process.pid, "guard: it is this writer's own lock");
  assert.equal(e.detail.lockRetained, ID_NOT_CONFIRMED, "NAMED on the error's detail: the cause (before M3: nothing named)");
  assert.equal(e.detail.retainedLockPath, lock, "NAMED on the error's detail: the kept lock");
  assert.equal(e.detail.lockPath, lock, "and its path, as a refusal gives it");
  assert.ok(e.message.includes("the lock file " + lock + " could not be removed (" + ID_NOT_CONFIRMED + ") and stays"), "NAMED in the error's message: " + e.message);
  assert.deepEqual(D.retainedDispositionLocks(log), { lockRetained: { lockPath: lock, cause: ID_NOT_CONFIRMED } }, "NAMED by retainedDispositionLocks()");
  assert.equal(said.filter((l) => l.includes(lock)).length, 1, "NAMED once on stderr: " + JSON.stringify(said));
  assert.equal(readDispositionLog(log).count, 1, "nothing was recorded by the refused call");
});
