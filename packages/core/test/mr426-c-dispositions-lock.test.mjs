// MR-426 group C (Fable review of ea859003, M3 and L8; the Coordinator's ruling): the disposition log's lock, named on every path
// that can keep it, and a take-over guard left by an ended writer.
//  M3: a lock (or take-over guard) this process could not remove after its work is named on EVERY path that can meet it: the
//      outcome append, the armed and anchor lines, and the direct lock holders (each result, or an onRetained callback where the
//      result is the caller's own value), on the error that ended the work (its message and detail), and on stderr when a file is
//      newly kept. A release that finds this process's token on a file whose id does not match is kept and named, never reported
//      released. (Doctor's side is in packages/cli/test/mr426-c-doctor-locks.test.mjs.)
//  L8: a take-over guard left by a writer that has ended (its pid gone) is taken over by the next process, under the guard's own
//      guard, and only when it is still that same guard file; a live writer's guard is never removed.
// Release failures come through AppendOptions.testLockStep, or the setDispositionLockStepForTests seam (tests only) for the lock
// holders that take no options, so this runs on every platform.
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { EngineError } from "../src/errors.ts";
import { tracked } from "./support/tmp.mjs";

const MODULE = new URL("../src/dispositions.ts", import.meta.url).href;
// Read from the module object, so a build without a new export fails at the assertion that needs it (not at import).
const D = await import(MODULE);
const { appendIntent, appendOutcome, armWitnessRegistration, readDispositionLog, recordAnchorPostResult, recordAnchorAbandonment, startAnchorContact, startWitnessDisclosureContact,
  withArmedWitnessDisclosure, appendAgainstAnchorIntents, repairTornTail } = D;
const NOTICE_TEXT = "TEST NOTICE: the disposition lock, named on every path.";
const NOTICE = { noticeId: "verify.accept-missing-anchor-entries/1", noticeText: NOTICE_TEXT, noticeSha256: "0x" + createHash("sha256").update(NOTICE_TEXT, "utf8").digest("hex") };
const intent = () => ({ path: "verify --accept-missing-anchor-entries", readOnly: false, ...NOTICE, reason: "lock naming test", args: [] });
const DEAD_PID = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
const holderText = (pid, tok) => JSON.stringify({ pid, hostname: hostname(), createdAt: 0, token: tok.repeat(32) });
const fault = (code) => (path) => Object.assign(new Error(code + ": stand-in fault on '" + path + "'"), { code });
/** A release step that fails with \`code\` for \`path\` (every attempt). */
const releaseFails = (path, code = "EIO") => (stage, p) => { if (stage === "release" && p === path) throw fault(code)(p); };
const setLockStep = (fn) => testHook("setDispositionLockStepForTests")(fn);
const signer = { keyId: "fixture-key", scheme: "ed25519", signHashSync: () => "0x" + "11".repeat(64) };
const setup = (t) => {
  const d = tracked(mkdtempSync(join(tmpdir(), "it-mr426c-")));
  t.after(() => { try { setLockStep(undefined); } catch { /* the seam is not there: the failing assertion says so */ } rmSync(d, { recursive: true, force: true }); });
  const log = join(d, "log.jsonl");
  return { d, log, lock: log + ".lock", guard: log + ".lock.reclaim" };
};
const kept = (lock, cause = "EIO") => ({ lockPath: lock, cause });
/** Calls fn with stderr captured; returns [value, lines written]. */
const withStderr = (fn) => {
  const said = [], write = process.stderr.write;
  process.stderr.write = (chunk, ...rest) => { said.push(String(chunk)); return true; };
  try { return [fn(), said]; } finally { process.stderr.write = write; }
};

/** The log's line encoding (sorted keys, undefined left out), to write a chained log by hand. */
const stable = (v) => v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? "[" + v.map(stable).join(",") + "]"
  : "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + stable(v[k])).join(",") + "}";
const writeChained = (log, bodies) => {
  let prev = "0x" + "0".repeat(64), text = "";
  bodies.forEach((body, i) => { const line = stable({ schema: "irontrellis-disposition-log/1", seq: i + 1, at: 1, prev, ...body }); text += line + "\n"; prev = "0x" + createHash("sha256").update(line).digest("hex"); });
  writeFileSync(log, text);
};

// ---------------------------------------------------------------- M3: the lines appended through appendLine

test("MR-426 M3 (outcome append): a release that fails after a committed outcome is named on the returned line, whose fields and bytes stay the log's", (t) => {
  const { log, lock } = setup(t);
  const first = appendIntent(log, intent());
  const [out, said] = withStderr(() => appendOutcome(log, first.intentId, "done", {}, { testLockStep: releaseFails(lock) }));
  assert.equal(readDispositionLog(log).count, 2, "guard: the outcome was recorded");
  assert.deepEqual(out.lockRetained, kept(lock), "the outcome's result names the lock it could not release (before: nothing named it)");
  assert.equal(Object.keys(out).includes("lockRetained"), false, "the name is not one of the line's fields (non-enumerable)");
  assert.deepEqual({ ...out }, { ...readDispositionLog(log).lines[1] }, "the returned line is the line in the log, field for field");
  assert.equal(said.filter((l) => l.includes(lock + " could not be removed (EIO)")).length, 1, "the newly kept lock is said once on stderr: " + JSON.stringify(said));
  // This process's next acquisition removes it.
  const next = appendIntent(log, intent());
  assert.equal(next.lockRetained, undefined, "contrast: the next acquisition removed the kept lock and released normally");
  assert.equal(existsSync(lock), false);
});

test("MR-426 M3 (anchor line): recordAnchorPostResult returns the kept lock when its release fails", (t) => {
  const { log, lock } = setup(t);
  const first = appendIntent(log, intent());
  setLockStep(releaseFails(lock));
  const r = recordAnchorPostResult(log, first.line, "not-connected", signer);
  setLockStep(undefined);
  assert.equal(readDispositionLog(log).lines[1]?.kind, "anchor-post-result", "guard: the anchor line was recorded");
  assert.deepEqual(r?.lockRetained, kept(lock), "the anchor line's result names the kept lock (before: it returned nothing)");
  assert.deepEqual(D.retainedDispositionLocks?.(log)?.lockRetained, kept(lock), "retainedDispositionLocks() names it too");
});

test("MR-426 M3 (armed line): startAnchorContact's result names the kept lock; the armed line's hash is unchanged", async (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  const request = { input: { dispositions: [], attemptId: "a".repeat(32), intentLineHashes: [] }, historyId: "0x" + "ab".repeat(32), head: { position: 0, hash: "0x" + "cd".repeat(32) } };
  setLockStep(releaseFails(lock));
  const out = startAnchorContact(log, request, [], undefined, () => {}, async () => "sent", signer);
  setLockStep(undefined);
  assert.equal(await out.reply, "sent", "guard: the contact was started");
  const view = readDispositionLog(log);
  assert.equal(view.lines[1]?.kind, "anchor-disclosure-armed", "guard: the armed line was recorded");
  assert.deepEqual(out.lockRetained, kept(lock), "the armed line's result names the kept lock (before: only { armed, reply })");
  assert.deepEqual(out.armed, view.lines[1], "the armed line returned is the logged line");
  // recordAnchorPostResult binds to sha256(stable(armed)): it must still find it (the removal of the kept lock happens first).
  assert.equal(recordAnchorPostResult(log, out.armed, "entry-conflict", signer), undefined, "the armed line still binds; this release kept nothing");
});

test("MR-426 M3 (armed line): armWitnessRegistration returns the registration line with the kept lock named", async (t) => {
  const { log, lock } = setup(t);
  const transparency = await import("../src/transparency/index.ts");
  const vk = transparency.verifierKey("witness.example", transparency.noteSignerFromSeed("witness.example", new Uint8Array(32).fill(7)).publicKey);
  const url = "https://witness.example";
  const historyId = "0x" + "ab".repeat(32), head = { position: 0, hash: "0x" + "cd".repeat(32) };
  const { intentId } = appendIntent(log, { ...intent(), path: "witness add --allow-offline", args: [{ name: "(argument)", value: url }, { name: "--verifier-key", value: vk }], history: { historyId, head } });
  const disposition = D.intentSameAppend(readDispositionLog(log), intentId).disposition;
  const armed = armWitnessRegistration(log, disposition, historyId, head, { url, verifierKey: vk }, false, Date.now() + 60_000, { testLockStep: releaseFails(lock) });
  assert.equal(armed.kind, "witness-registration-armed", "guard: the registration line was recorded");
  assert.deepEqual(armed.lockRetained, kept(lock), "the registration line names the kept lock (before: nothing named it)");
  assert.deepEqual({ ...armed }, { ...readDispositionLog(log).lines[1] }, "its fields are the logged line's");
});

// ---------------------------------------------------------------- M3: the direct lock holders

test("MR-426 M3 (direct holder): repairTornTail's result names the kept lock", (t) => {
  const { log, lock } = setup(t);
  appendIntent(log, intent());
  appendFileSync(log, '{"schema":"irontrellis-disposition-log/1","seq":2,"ki');
  const r = repairTornTail(log, "torn by a test", { testLockStep: releaseFails(lock) });
  assert.equal(r.line.kind, "repair", "guard: the repair was recorded");
  assert.deepEqual(r.lockRetained, kept(lock), "the repair's result names the kept lock (before: the repair ignored the step and named nothing)");
});

test("MR-426 M3 (direct holder): appendAgainstAnchorIntents and withArmedWitnessDisclosure name the kept lock through onRetained", (t) => {
  const { log, lock } = setup(t);
  const head = { position: 0, hash: "0x" + "ab".repeat(32) };
  const writer = { appendAllAtExpectedHead: () => head };
  const named = [];
  setLockStep(releaseFails(lock));
  const got = appendAgainstAnchorIntents(log, [], writer, [], head, undefined, (r) => named.push(r));
  setLockStep(undefined);
  assert.equal(got, head, "guard: the writer's head is returned as it is");
  assert.deepEqual(named, [{ lockRetained: kept(lock) }], "onRetained names the kept lock (before: no callback was taken)");
  // withArmedWitnessDisclosure, on its success path: an armed disclosure line written into the log by hand (chained), then the
  // body runs under the lock and the kept lock comes back through onRetained.
  const request = { attemptId: "b".repeat(32), dispositions: [], destination: { url: "https://witness.example", verifierKey: "k" }, disclosure: { registrationCredentialPresent: false }, changes: {} };
  const log2 = log + ".2", lock2 = log2 + ".lock";
  writeChained(log2, [{ kind: "witness-registration-armed", attemptId: request.attemptId, disclosure: request, approvals: [], key: null, keyUnavailable: "fixture" }]);
  const named2 = [];
  setLockStep(releaseFails(lock2));
  const body = withArmedWitnessDisclosure(log2, request, [], () => "body ran", (r) => named2.push(r));
  setLockStep(undefined);
  assert.equal(body, "body ran", "guard: the body ran under the lock and its value is returned as it is");
  assert.deepEqual(named2, [{ lockRetained: kept(lock2) }], "onRetained names the kept lock (before: no callback was taken)");
});

test("MR-426 M3 (refusal detail): the work's own error stands and names the kept lock in its message and detail, on each kind of holder", (t) => {
  const { log, lock } = setup(t);
  const first = appendIntent(log, intent());
  // A refusal with a detail object gets the kept lock added to it; one without (it is never replaced: MR-346's scan keeps every
  // detail's closed reason where the error was built) names it in its message, and retainedDispositionLocks() lists it.
  const check = (what, run, withoutDetail = false) => {
    let e; try { run(); } catch (error) { e = error; }
    assert.ok(e instanceof EngineError, what + ": an EngineError: " + String(e?.stack ?? e));
    if (withoutDetail) {
      assert.equal(e.detail, undefined, what + ": a refusal built without a detail keeps none (never replaced)");
      assert.deepEqual(D.retainedDispositionLocks(log)?.lockRetained, kept(lock), what + ": the process reports the kept lock");
    } else {
      assert.equal(e.detail?.lockRetained, "EIO", what + ": the detail names the kept lock's cause (before: the detail did not)");
      assert.equal(e.detail?.lockPath, lock, what + ": and its path");
    }
    assert.match(e.message, new RegExp("the lock file " + lock.replace(/[.*+?^\${}()|[\]\\]/g, "\\$&") + " could not be removed \\(EIO\\) and stays"), what + ": the message says it");
    return e;
  };
  // An appendLine holder (the outcome), through AppendOptions.
  const e1 = check("appendOutcome", () => appendOutcome(log, "f".repeat(32), "done", {}, { testLockStep: releaseFails(lock) }));
  assert.equal(e1.code, "DISPOSITION_INTENT_UNKNOWN", "the work's own error code stands");
  assert.equal(e1.detail.intentId, "f".repeat(32), "its own detail is kept");
  appendIntent(log, intent()); // removes the kept lock
  // The direct holders, through the seam.
  setLockStep(releaseFails(lock));
  try {
    const e2 = check("recordAnchorAbandonment", () => recordAnchorAbandonment(log, "0x" + "ab".repeat(32), "j", "a".repeat(32), "abandon test", { keyId: "k", signature: "0x00" }, { position: 0, hash: "0x" + "cd".repeat(32) }, {}), true);
    assert.equal(e2.code, "DISPOSITION_INPUT_INVALID");
    setLockStep(undefined); appendIntent(log, intent()); setLockStep(releaseFails(lock));
    const e3 = check("withArmedWitnessDisclosure", () => withArmedWitnessDisclosure(log, { attemptId: "x" }, [], () => "never"), true);
    assert.equal(e3.code, "DISPOSITION_INPUT_INVALID");
    setLockStep(undefined); appendIntent(log, intent()); setLockStep(releaseFails(lock));
    const request = { dispositions: [], destination: { url: "https://witness.example", verifierKey: "k" }, disclosure: { registrationCredentialPresent: false }, changes: {}, attemptId: "a".repeat(32) };
    const e4 = check("startWitnessDisclosureContact", () => startWitnessDisclosureContact(log, request, [], {}, undefined, () => { throw new EngineError("WITNESS_RECHECK_FAILED", "stand-in recheck refusal"); }, async () => "never"), true);
    assert.equal(e4.code, "WITNESS_RECHECK_FAILED", "the work's own error stands");
  } finally { setLockStep(undefined); }
  assert.equal(readDispositionLog(log).count, 4, "nothing was recorded by the refused calls");
  void first;
});

test("MR-426 M3 (guard): a take-over guard this acquisition could not remove is named in the result (guardsRetained)", (t) => {
  const { log, lock, guard } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  const r = appendIntent(log, intent(), { testLockStep: releaseFails(guard) });
  assert.equal(r.line.seq, 2, "guard: the dead holder's lock was taken over and the intent appended");
  assert.deepEqual(r.guardsRetained, [kept(guard)], "the kept take-over guard is named (before: it was kept silently)");
  assert.deepEqual(D.retainedDispositionLocks?.(log)?.guardsRetained, [kept(guard)]);
  assert.equal(JSON.parse(readFileSync(guard, "utf8")).pid, process.pid, "the kept guard is this process's own");
});

test("MR-426 M3 (release): a lock that still carries this process's token but is another file is kept and named, never reported released", (t) => {
  const { d, log, lock } = setup(t);
  appendIntent(log, intent());
  let swapped = false;
  // At the release, the lock is replaced by a copy of itself (same token, another inode), as a restore or copy tool would.
  const swap = (stage, p) => { if (stage === "release" && p === lock && !swapped) { swapped = true; const copy = join(d, "copy"); writeFileSync(copy, readFileSync(lock)); renameSync(copy, lock); } };
  const r = appendIntent(log, intent(), { testLockStep: swap });
  assert.equal(swapped, true, "guard: the lock was replaced at its release");
  assert.equal(r.line.seq, 2, "guard: the intent was recorded");
  assert.equal(existsSync(lock), true, "the copy is not removed: it is not provably the lock this writer made");
  assert.deepEqual(r.lockRetained, kept(lock, "its file id could not be confirmed"), "it is named as kept (before: reported released, nothing named)");
  // This process's next acquisition names it as its own kept lock (before: held by pid <this pid>, the holder may be alive).
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 50 }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_BUSY", String(e.stack ?? e));
    assert.ok(e.message.includes("this process's own earlier lock, which could not be removed after its earlier work (its file id could not be confirmed)"), "the refusal names this process's own kept lock and why: " + e.message);
    return true;
  });
  rmSync(lock);
});

// ---------------------------------------------------------------- L8: a take-over guard left by an ended writer

test("MR-426 L8: a dead holder's lock behind a take-over guard left by an ended writer: a new process takes both over and appends", (t) => {
  const { log, lock, guard } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  writeFileSync(guard, holderText(DEAD_PID, "e"));
  const code = "const { appendIntent } = await import(" + JSON.stringify(MODULE) + ");" +
    "try { appendIntent(process.argv[1], { path: \"p\", readOnly: true, noticeId: \"n/1\", noticeSha256: " + JSON.stringify(NOTICE.noticeSha256) + ", noticeText: " + JSON.stringify(NOTICE_TEXT) + ", reason: \"a new process\", args: [] }, { lockWaitMs: 2000 }); console.log(\"appended\"); }" +
    "catch (e) { console.log(e.code); console.log(e.message); }";
  const r = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code, "--", log], { encoding: "utf8", timeout: 8000, killSignal: "SIGKILL" });
  const [said = "", message = ""] = r.stdout.trim().split("\n");
  assert.equal(said, "appended", "the next process recovers through the dead-holder rule (before: DISPOSITION_LOG_BUSY, remove both by hand): " + message + r.stderr.slice(-300));
  assert.equal(readDispositionLog(log).count, 2);
  assert.equal(existsSync(lock), false, "the dead holder's lock is gone");
  assert.equal(existsSync(guard), false, "the ended writer's guard is gone");
  assert.equal(existsSync(guard + ".reclaim"), false, "the guard's own guard is gone");
});

test("MR-426 L8 contrast: a guard held by a live process is never removed; nor is a guard that changes before its removal", (t) => {
  const { log, lock, guard } = setup(t);
  appendIntent(log, intent());
  writeFileSync(lock, holderText(DEAD_PID, "d"));
  // (a) A live holder (this test process; the writer below runs in it but did not make this guard).
  const live = holderText(process.pid, "e");
  writeFileSync(guard, live);
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_BUSY", String(e.stack ?? e));
    assert.match(e.message, new RegExp("the take-over guard .* is held by pid " + process.pid + " "));
    return true;
  });
  assert.equal(readFileSync(guard, "utf8"), live, "the live writer's guard is untouched");
  // (b) A guard left by an ended writer that a live writer replaces between the check and the removal: not removed.
  writeFileSync(guard, holderText(DEAD_PID, "e"));
  let replaced = false;
  // The new writer's guard carries its own token (a real writer's is random): on Linux the new file can take the removed one's
  // inode, so only the token tells them apart.
  const live2 = holderText(process.pid, "g");
  const step = (stage, p) => { if (stage === "guard-recheck" && p === guard && !replaced) { replaced = true; rmSync(guard); writeFileSync(guard, live2); } };
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100, testLockStep: step }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_BUSY", String(e.stack ?? e));
    return true;
  });
  assert.equal(replaced, true, "guard: the guard was replaced at the recheck");
  assert.equal(readFileSync(guard, "utf8"), live2, "the live writer's new guard is not removed");
  assert.equal(readFileSync(lock, "utf8"), holderText(DEAD_PID, "d"), "the dead holder's lock is untouched");
  assert.equal(existsSync(guard + ".reclaim"), false, "the guard's own guard was released");
  // (c) The guard's own guard left by an ended writer too: refused, naming the files to remove; nothing is removed.
  writeFileSync(guard, holderText(DEAD_PID, "e"));
  writeFileSync(guard + ".reclaim", holderText(DEAD_PID, "f"));
  assert.throws(() => appendIntent(log, intent(), { lockWaitMs: 100 }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_BUSY", String(e.stack ?? e));
    assert.match(e.message, /that writer is gone too: check that no IronTrellis process uses this log, then remove/);
    return true;
  });
  assert.equal(readFileSync(guard, "utf8"), holderText(DEAD_PID, "e"), "nothing was removed");
  assert.equal(readDispositionLog(log).count, 1, "nothing was recorded");
});
