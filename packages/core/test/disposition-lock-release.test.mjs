// MR-421 (Astra P-23 re-audit at 20390065, items 1 and 2; the Coordinator's ruling): the disposition log's lock around a committed
// append, and the take-over guard's creation.
//  1 (HIGH): a release that fails after the append committed (four transient failures, or a permanent read/unlink fault) never
//    replaces the committed outcome, nor the error that ended the work; the kept lock is named in the result
//    (appendIntent().lockRetained, retainedDispositionLock()), refused to other writers as held by this live process, and removed
//    by this process at its next acquisition. A lock created and then not readable back is taken back before the refusal.
//  2 (MEDIUM): a storage failure creating the take-over guard is DISPOSITION_LOG_UNAVAILABLE with its cause, never a BUSY that names
//    a guard nobody holds; on a disk without hard links it is NO_HARD_LINKS, as for the lock itself.
// Steps fail through AppendOptions.testLockStep and the hard-link test hook (tests only), so this runs on every platform.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { appendIntent, appendOutcome, readDispositionLog } from "../src/dispositions.ts";
import { noHardLinksText } from "../src/hard-links.ts";
import { tracked } from "./support/tmp.mjs";

const MODULE = new URL("../src/dispositions.ts", import.meta.url).href;
// Read from the module object, so a build without it fails at the assertion that needs it (not at import).
const { retainedDispositionLock } = await import(MODULE);
const setHardLinkForTests = testHook("setHardLinkForTests");
const NOTICE_TEXT = "TEST NOTICE: lock release after a committed append.";
const NOTICE = { noticeId: "verify.accept-missing-anchor-entries/1", noticeText: NOTICE_TEXT, noticeSha256: "0x" + createHash("sha256").update(NOTICE_TEXT, "utf8").digest("hex") };
const intent = () => ({ path: "verify --accept-missing-anchor-entries", readOnly: false, ...NOTICE, reason: "lock release test", args: [] });
const DEAD_PID = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
const deadLock = (tok = "d") => JSON.stringify({ pid: DEAD_PID, hostname: hostname(), createdAt: 0, token: tok.repeat(32) });
const fault = (code) => (path) => Object.assign(new Error(`${code}: stand-in fault on '${path}'`), { code });
const setup = (t) => {
  const d = tracked(mkdtempSync(join(tmpdir(), "it-relk-")));
  t.after(() => { setHardLinkForTests(undefined); rmSync(d, { recursive: true, force: true }); });
  const log = join(d, "log.jsonl");
  return { d, log, lock: `${log}.lock` };
};
const count = (log) => readDispositionLog(log).count;
const holderOf = (lock) => JSON.parse(readFileSync(lock, "utf8"));
/** Another writer, in its own process: what it is told while this process keeps the lock. */
const otherWriter = (log) => {
  const code = `const { appendIntent } = await import(${JSON.stringify(MODULE)});
    try { appendIntent(process.argv[1], { path: "p", readOnly: true, noticeId: "n/1", noticeSha256: ${JSON.stringify(NOTICE.noticeSha256)}, noticeText: ${JSON.stringify(NOTICE_TEXT)}, reason: "other writer", args: [] }, { lockWaitMs: 100 }); console.log("appended"); }
    catch (e) { console.log(e.code); console.log(e.message); }`;
  const r = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code, "--", log], { encoding: "utf8", timeout: 8000, killSignal: "SIGKILL" });
  const [said = "", message = ""] = r.stdout.trim().split("\n");
  return { said, message, stderr: r.stderr };
};
/** The kept lock, then the next acquisition: refused to another process (this one is alive), removed by this process. */
const nextAcquisition = (log, lock, intentId) => {
  const other = otherWriter(log);
  assert.equal(other.said, "DISPOSITION_LOG_BUSY", "another process is refused while this live process keeps the lock: " + other.message + other.stderr.slice(-300));
  assert.match(other.message, new RegExp(`held by pid ${process.pid} `), "the refusal names this process as the holder");
  assert.equal(count(log), 1, "the other writer recorded nothing");
  const outcome = appendOutcome(log, intentId, "done");
  assert.equal(outcome.seq, 2, "this process's next acquisition removed its own kept lock and appended");
  assert.equal(count(log), 2);
  assert.equal(existsSync(lock), false, "the kept lock is gone after the next acquisition");
  assert.equal(retainedDispositionLock(log), undefined, "no lock is reported kept any more");
};

test("MR-421 item 1: four failed releases (EPERM) after a committed append: the append stands, the kept lock is named, the next acquisition removes it", (t) => {
  const { log, lock } = setup(t);
  let releases = 0;
  let result, thrown;
  try { result = appendIntent(log, intent(), { testLockStep: (stage, path) => { if (stage === "release" && path === lock) { releases++; throw fault("EPERM")(path); } } }); } catch (e) { thrown = e; }
  assert.equal(thrown, undefined, "a committed append is never reported as an error: " + String(thrown?.stack ?? thrown));
  assert.equal(releases, 4, "the release was tried four times");
  assert.equal(count(log), 1, "exactly one line was saved");
  assert.equal(result.line.seq, 1);
  assert.deepEqual(result.lockRetained, { lockPath: lock, cause: "EPERM" }, "the result names the lock that could not be released");
  assert.deepEqual(retainedDispositionLock(log), { lockPath: lock, cause: "EPERM" });
  assert.equal(holderOf(lock).pid, process.pid, "the kept lock is this process's own");
  nextAcquisition(log, lock, result.intentId);
});

test("MR-421 item 1: a permanent release fault (EIO) after a committed append: the append stands, the kept lock is named, the next acquisition removes it", (t) => {
  const { log, lock } = setup(t);
  let result, thrown;
  try { result = appendIntent(log, intent(), { testLockStep: (stage, path) => { if (stage === "release" && path === lock) throw fault("EIO")(path); } }); } catch (e) { thrown = e; }
  assert.equal(thrown, undefined, "the release fault never replaces the committed append: " + String(thrown?.stack ?? thrown));
  assert.equal(count(log), 1, "exactly one line was saved");
  assert.deepEqual(result.lockRetained, { lockPath: lock, cause: "EIO" });
  assert.equal(holderOf(lock).pid, process.pid);
  nextAcquisition(log, lock, result.intentId);
});

test("MR-421 item 1: while the kept lock still cannot be removed, this process's next acquisition refuses BUSY naming it, and records nothing", (t) => {
  const { log, lock } = setup(t);
  const releaseFails = { testLockStep: (stage, path) => { if (stage === "release" && path === lock) throw fault("EIO")(path); } };
  const first = appendIntent(log, intent(), releaseFails);
  assert.equal(first.lockRetained?.cause, "EIO");
  let busy;
  assert.throws(() => appendOutcome(log, first.intentId, "done", {}, { ...releaseFails, lockWaitMs: 50 }), (e) => { busy = e; return e.code === "DISPOSITION_LOG_BUSY"; });
  assert.match(busy.message, /this process's own earlier lock, which could not be removed after its earlier work \(EIO\)/);
  assert.equal(busy.detail?.lockRetained, "EIO");
  assert.equal(count(log), 1, "nothing more was recorded");
  assert.equal(appendOutcome(log, first.intentId, "done").seq, 2, "once the fault is gone, the next acquisition removes it and appends");
  assert.equal(existsSync(lock), false);
});

test("MR-421 item 1: the work failed AND the release failed: the work's own error is kept (not the release fault); the kept lock is named and removed next time", (t) => {
  const { log, lock } = setup(t);
  const first = appendIntent(log, intent());
  assert.equal(first.lockRetained, undefined, "contrast: a normal release keeps no lock");
  assert.throws(() => appendOutcome(log, "f".repeat(32), "done", {}, { testLockStep: (stage, path) => { if (stage === "release" && path === lock) throw fault("EIO")(path); } }), (e) => {
    assert.equal(e.code, "DISPOSITION_INTENT_UNKNOWN", "the original error stands: " + String(e.stack ?? e));
    return true;
  });
  assert.equal(count(log), 1, "nothing was recorded by the failed outcome");
  assert.deepEqual(retainedDispositionLock(log), { lockPath: lock, cause: "EIO" }, "the kept lock is named");
  nextAcquisition(log, lock, first.intentId);
});

test("MR-421 item 1: a lock created and then not readable back (EIO) is taken back before the refusal; with the release failing too, the refusal names it", (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  assert.throws(() => appendIntent(log, intent(), { testLockStep: (stage, path) => { if (stage === "created" && path === lock) throw fault("EIO")(path); } }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE", String(e.stack ?? e));
    assert.equal(e.detail?.cause, "EIO");
    assert.match(e.message, /was created but cannot be read back \(EIO\)\. Nothing was recorded/);
    return true;
  });
  assert.equal(existsSync(lock), false, "the lock it created was removed, not left behind");
  assert.equal(count(log), 1, "nothing was recorded");
  // Both fail: the refusal names the kept lock; this process removes it at its next acquisition.
  assert.throws(() => appendIntent(log, intent(), { testLockStep: (stage, path) => { if ((stage === "created" || stage === "release") && path === lock) throw fault("EIO")(path); } }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE");
    assert.equal(e.detail?.lockRetained, "EIO");
    assert.match(e.message, /the lock could not be removed \(EIO\)/);
    return true;
  });
  assert.equal(holderOf(lock).pid, process.pid, "the lock is kept, as the refusal says");
  assert.equal(count(log), 1);
  const again = appendIntent(log, intent());
  assert.equal(again.line.seq, 2, "the next acquisition removed the kept lock and appended");
  assert.equal(existsSync(lock), false);
});

test("MR-421 item 2: a storage failure creating the take-over guard (link EIO) is DISPOSITION_LOG_UNAVAILABLE with its cause, never BUSY naming a guard", (t) => {
  const { d, log, lock } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, deadLock());
  setHardLinkForTests((from, to) => { if (to.endsWith(".lock.reclaim")) throw fault("EIO")(to); linkSync(from, to); });
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE", "a storage failure, not contention: " + String(e.stack ?? e));
    assert.equal(e.detail?.cause, "EIO");
    assert.equal(e.detail?.guardPath, `${lock}.reclaim`);
    assert.equal(e.detail?.reason, undefined, "EIO is not a disk without hard links");
    assert.match(e.message, /the take-over guard .* could not be created \(EIO\)/);
    assert.doesNotMatch(e.message, /is held by/, "no guard holder is named: the guard never existed");
    return true;
  });
  assert.equal(readFileSync(lock, "utf8"), deadLock(), "the dead holder's lock is untouched");
  assert.equal(existsSync(`${lock}.reclaim`), false, "no guard was made");
  assert.deepEqual(readdirSync(d).filter((n) => n.endsWith(".tmp")), [], "no temporary file is left");
  assert.equal(count(log), 1, "nothing was recorded");
  setHardLinkForTests(undefined);
  assert.equal(appendIntent(log, intent()).line.seq, 2, "contrast: with a working link the dead holder's lock is taken over");
});

test("MR-421 item 2 with MR-411: a guard link refused by a disk without hard links (and every probe link) is NO_HARD_LINKS, never BUSY", (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, deadLock());
  const NO_LINKS = process.platform === "win32" ? "EISDIR" : "EPERM";
  setHardLinkForTests((from, to) => { if (to.endsWith(".lock.reclaim") || to.includes(".irontrellis-link-probe-")) throw fault(NO_LINKS)(to); linkSync(from, to); });
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE", String(e.stack ?? e));
    assert.equal(e.detail?.reason, "NO_HARD_LINKS");
    assert.equal(e.detail?.errno, NO_LINKS);
    assert.equal(e.message, `cannot lock disposition log ${log}: ${noHardLinksText(NO_LINKS, process.platform, undefined)}. Nothing was recorded`);
    return true;
  });
  assert.equal(readFileSync(lock, "utf8"), deadLock(), "the dead holder's lock is untouched");
  assert.equal(count(log), 1);
});

test("MR-421 item 2 contrast: a guard that really exists (EEXIST) is still contention: BUSY naming the guard's holder", (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, deadLock());
  // MR-426 L8: the guard's holder is a live process (this one; a guard it did not make). Before L8 this used a guard left by a
  // writer that is gone, which is now taken over instead (mr426-c-dispositions-lock.test.mjs).
  writeFileSync(`${lock}.reclaim`, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: 0, token: "e".repeat(32) }));
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_BUSY");
    assert.match(e.message, new RegExp(`the take-over guard .* is held by pid ${process.pid} `));
    return true;
  });
  assert.equal(count(log), 1);
});

// MR-424 (the Coordinator's ruling on the Windows-only guard wait): on Windows a take-over guard name that another writer is deleting
// answers EPERM or EBUSY at the link until its handle closes; the writer waits for it within the lock's bound, then takes over. Forced
// on every host: process.platform reads "win32" for the call, and the hard-link test hook answers EPERM, then EBUSY, then links.
const asPlatformSync = (value, fn) => {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
};
test("MR-424: on Windows a transient EPERM, then EBUSY, at the take-over guard link is waited out within the bound, then the dead holder's lock is taken over", (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, deadLock());
  const answers = ["EPERM", "EBUSY"]; let guardTries = 0;
  setHardLinkForTests((from, to) => { if (to.endsWith(".lock.reclaim")) { guardTries += 1; const code = answers.shift(); if (code !== undefined) throw fault(code)(to); } linkSync(from, to); });
  const r = asPlatformSync("win32", () => appendIntent(log, intent(), { lockWaitMs: 3000 }));
  assert.equal(r.line.seq, 2, "after the wait the take-over completed and the intent was appended");
  assert.equal(guardTries, 3, "the guard link was tried three times: EPERM, EBUSY, then made");
  assert.equal(count(log), 2);
  assert.equal(existsSync(`${lock}.reclaim`), false, "the guard is gone after the take-over");
});
test("MR-424 contrast: on Windows a permanent EPERM at the take-over guard link ends in a plain refusal within the bound (no spin), the dead holder's lock untouched", (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, deadLock());
  let guardTries = 0;
  setHardLinkForTests((from, to) => { if (to.endsWith(".lock.reclaim")) { guardTries += 1; throw fault("EPERM")(to); } linkSync(from, to); });
  const started = performance.now();
  let refused;
  assert.throws(() => asPlatformSync("win32", () => appendIntent(log, intent(), { lockWaitMs: 300 })), (e) => { refused = e; return typeof e.code === "string" && e.code.startsWith("DISPOSITION_LOG_"); });
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 300 + 2000, `refused within the bound, not a spin (${Math.round(elapsed)} ms)`);
  assert.ok(guardTries >= 2, `the link was retried within the bound (${guardTries} tries)`);
  assert.match(refused.message, /take-over guard .* could not be created \(EPERM/, "the refusal names the guard that could not be made and its cause");
  assert.doesNotMatch(refused.message, /guard .* is held by/, "no guard holder is named: the guard never existed");
  assert.equal(readFileSync(lock, "utf8"), deadLock(), "the dead holder's lock is untouched");
  assert.equal(count(log), 1, "nothing was recorded");
});
