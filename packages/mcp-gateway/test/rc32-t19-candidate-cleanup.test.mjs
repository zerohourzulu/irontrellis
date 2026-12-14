// rc.3.2 T19 (NEXT-RELEASE 26; Astra 20261213T232641Z, "T19 scope: proceed with Windows candidate only, shared diagnostics"):
// on the Windows acquisition branch, a start whose write or fsync of its own candidate (gateway-host.lock.json.new-<uuid>,
// written by writeHeldLease at the takeover's candidate site) fails. At 33b48e36 the candidate is always kept, holding this
// process's own live record, and the same process's next start or recovery refuses HOST_ALREADY_OWNED on it until it ends.
// The ruling:
// (a) GW4's full proof (removeOwnCandidate): a complete readable valid record with this attempt's nonce at both checks (before
//     and after the close), the exact file identity and one link; then the name is removed. Empty, partial, unreadable or
//     uncertain: kept. A failed close: kept, and nothing more is done. The primary write or sync error stands (the same object,
//     so the same failure category). "Removed" is reported only after a successful removal; a removal whose folder sync (or
//     final look) could not be confirmed says so; a kept file is never claimed to still exist.
// (b) Fixed words, no new public code: a later start or recovery refuses HOST_ALREADY_OWNED with the bounded leftover name, and
//     its next step says "--confirm-all-stopped does not override this leftover check."
// (c) Only the actual Windows candidate: writeHeldLease's other callers (the replace proof's temporaries, the exclusion probe),
//     POSIX durableCreate and the canonical lease are unchanged (a control each).
// Off Windows the branch is selected through the test seams (support/windows-contention.mjs) and the faults are injected into
// the gateway's own fs calls (hooks + syncBuiltinESMExports); natively on Windows the same faults run on the real branch.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { fork } from "node:child_process";
import { hostname, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import * as seams from "#test-seams";
import * as ops from "../dist/operations.js";
import * as sro from "../dist/start-refusal-output.js";
import { explained } from "../dist/data.js";
import { tracked } from "./support/tmp.mjs";
import { NATIVE, LEASE, attempt, candidates, release, selectWindowsBranch, onWindowsBranch } from "./support/windows-contention.mjs";

const WORKER = fileURLToPath(new URL("./support/windows-contention-worker.mjs", import.meta.url));
const OPERATIONS_DOC = fileURLToPath(new URL("../docs/OPERATIONS.md", import.meta.url));
const HOST_LEASE = seams.HOST_LEASE ?? {};
// The fixed words (T19). The failed start's own report, appended to its refusal's detail:
const REMOVED = "The temporary lease file this start created was removed.";
const REMOVED_UNCONFIRMED = "The temporary lease file this start created was removed, but the removal could not be confirmed on disk.";
const NOT_REMOVED = "This start did not remove its temporary lease file. If a later start or recovery refuses because of that file, see leftover.";
// A later refusal's next step: the existing words, then Astra's sentence.
const NOT_OVERRIDDEN = "--confirm-all-stopped does not override this leftover check.";
const LEFTOVER_STEP = "Wait for that process to finish, then start again. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again.";
const UNREADABLE_STEP = "Nothing was removed. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again.";
const LEFTOVER_MESSAGE = "A temporary lease file from an earlier start or stop is in this storage directory, and the process recorded in it may still be running.";
const UNREADABLE_MESSAGE = "A temporary lease file from an earlier start or stop is in this storage directory, and it cannot be read.";
const POSIX_ONLY = "not on Windows: a name whose file is open cannot be replaced there (the after-close row covers another file at the name)";

function storageOf(t) {
  const storage = realpathSync(tracked(mkdtempSync(join(tmpdir(), "t19-"))));
  t.after(selectWindowsBranch());
  return { storage, lock: join(storage, LEASE) };
}
const EIO = (syscall) => Object.assign(new Error("EIO: test, " + syscall), { code: "EIO", errno: -5, syscall });
const shown = (r) => JSON.stringify({ outcome: r.outcome, code: r.error?.code, syscall: r.error?.syscall, hostOwned: r.hostOwned, renames: r.renames, candidates: r.candidates });
/** Run fn with fs functions replaced (synced into the ESM bindings the gateway and Core imported), outside attempt(). */
function withHooks(hooks, fn) {
  const saved = {};
  for (const [name, make] of Object.entries(hooks)) { saved[name] = fs[name]; fs[name] = make(saved[name]); }
  syncBuiltinESMExports();
  try { return fn(); } finally { for (const [name, real] of Object.entries(saved)) fs[name] = real; syncBuiltinESMExports(); }
}

/**
 * The fault plan on the FIRST candidate (.new-) the call creates: its descriptor is followed from Core's exclusive create to
 * its close (a reused descriptor number after the close is not it, NEXT-RELEASE 27). spec:
 *  write: "whole" | "partial" | "none" | "other-nonce" (what reaches the file at the faulted write), at: "write" | "fsync",
 *  during(c): runs at the fault (the descriptor still open), afterClose(c): runs right after the candidate's real close,
 *  closeFails: the close reports EIO (after the real close), unreadable: every other open of the candidate's name fails EIO.
 * c records: fd, path (the candidate), injected (the primary error), fired, closed, unlinks (unlink calls on its name).
 */
function faultPlan(c, spec) {
  c.unlinks = 0;
  return {
    openSync: (real) => function (p, ...rest) {
      if (spec.unreadable === true && c.path !== undefined && String(p) === c.path) { c.unreadableMet = true; throw EIO("open"); }
      const fd = real.call(fs, p, ...rest);
      if (c.fd === undefined && basename(String(p)).startsWith(LEASE + ".new-")) { c.fd = fd; c.path = String(p); }
      return fd;
    },
    writeFileSync: (real) => function (target, data, ...rest) {
      if (c.fd === undefined || target !== c.fd || c.closed === true || c.wrote === true) return real.call(fs, target, data, ...rest);
      c.wrote = true;
      const bytes = Buffer.from(data);
      if (spec.write === "whole") real.call(fs, target, bytes, ...rest);
      else if (spec.write === "partial") real.call(fs, target, bytes.subarray(0, Math.floor(bytes.length / 2)), ...rest);
      else if (spec.write === "other-nonce") real.call(fs, target, Buffer.from(JSON.stringify({ ...JSON.parse(bytes.toString("utf8")), nonce: "nonce-t19-another-record" })), ...rest);
      if (spec.at !== "write") return undefined;
      c.fired = true;
      spec.during?.(c);
      throw (c.injected = EIO("write"));
    },
    fsyncSync: (real) => function (fd, ...rest) {
      if (spec.at === "fsync" && fd === c.fd && c.closed !== true && c.synced !== true) { c.synced = true; c.fired = true; spec.during?.(c); throw (c.injected = EIO("fsync")); }
      return real.call(fs, fd, ...rest);
    },
    closeSync: (real) => function (fd, ...rest) {
      if (c.fd === undefined || fd !== c.fd || c.closed === true) return real.call(fs, fd, ...rest);
      const r = real.call(fs, fd, ...rest);
      c.closed = true;
      spec.afterClose?.(c);
      if (spec.closeFails === true) { c.closeFailed = true; throw EIO("close"); }
      return r;
    },
    unlinkSync: (real) => function (p, ...rest) { if (c.path !== undefined && String(p) === c.path) c.unlinks++; return real.call(fs, p, ...rest); },
  };
}

// The failed start's refusal as the command writes it (cli.ts's catch, then start-refusal-output.ts). At the base there is no
// leaseStartError: the error is explained as cli.ts did there. Operator records go to a private folder of this test.
const RECORDS = tracked(mkdtempSync(join(tmpdir(), "t19-records-")));
function baseWrap(error) {
  if (ops.hostOwnedProjection(error) !== undefined) return error;
  try { explained("the storage directory (storage):", () => { throw error; }); } catch (wrapped) { return wrapped; }
  return error;
}
function rendered(error) {
  const wrapped = typeof sro.leaseStartError === "function" ? sro.leaseStartError(error) : baseWrap(error);
  let out = "";
  const saved = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = RECORDS;
  try { sro.writeGatewayStartRefusal(wrapped, { usage: "", stderr: { write: (s) => { out += s; return true; } }, command: "start" }); }
  finally { if (saved === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved; }
  return JSON.parse(out.trim().split("\n").pop());
}
/** Which of the three report sentences appear anywhere in a refusal line (a control has none). */
const wordsIn = (line) => [["removed", REMOVED], ["removed, unconfirmed", REMOVED_UNCONFIRMED], ["not removed", NOT_REMOVED]].filter(([, w]) => JSON.stringify(line).includes(JSON.stringify(w).slice(1, -1))).map(([k]) => k);
const reportOf = (detail) => typeof detail !== "string" ? "no detail" : detail.endsWith(REMOVED_UNCONFIRMED) ? "removed, unconfirmed"
  : detail.endsWith(REMOVED) ? "removed" : detail.endsWith(NOT_REMOVED) ? "not removed"
  : [REMOVED, REMOVED_UNCONFIRMED, NOT_REMOVED].some((w) => detail.includes(w)) ? "words misplaced" : "no report";

/**
 * Natively, the first contention in a folder runs the replace proof (its own two .new- temporaries); a contention first, with
 * no fault, caches it, so the faulted attempt's only .new- is the takeover's candidate. Off Windows the proof is forced.
 */
function warm(storage) {
  if (!NATIVE) return;
  const r = attempt(storage);
  assert.equal(r.outcome, "HOST_ALREADY_OWNED", "setup (native): the warming contention is refused: " + shown(r));
  assert.deepEqual(r.candidates, [], "setup (native): GW4 leaves no candidate of the warming contention");
}

/** One faulted contention against an in-process holder; the whole row is observed before any assertion. */
function contention(t, spec) {
  const { storage, lock } = storageOf(t);
  const holder = attempt(storage);
  assert.equal(holder.outcome, "OWNS", shown(holder));
  warm(storage);
  const c = { other: join(storage, "t19-other-file"), otherBytes: JSON.stringify({ ...JSON.parse(readFileSync(lock, "utf8")), nonce: "nonce-t19-another-file" }) };
  const lost = attempt(storage, { hooks: faultPlan(c, spec) });
  const line = lost.error === undefined ? {} : rendered(lost.error);
  const row = {
    outcome: lost.outcome,
    primaryKept: lost.error !== undefined && lost.error === c.injected,
    faultMet: c.fired === true,
    renameReached: lost.renames.length > 0,
    category: [line.code, line.errorReason],
    report: reportOf(line.detail),
    candidateLeft: c.path === undefined ? "no candidate created" : existsSync(c.path),
    unlinkAttempted: c.unlinks > 0,
  };
  const kept = c.path !== undefined && existsSync(c.path) ? readFileSync(c.path) : undefined;
  try { onWindowsBranch(() => holder.lease.assertOwned()); row.incumbentOwns = true; } catch (error) { row.incumbentOwns = String(error?.code ?? error); }
  release(holder.lease);
  return { storage, lock, c, lost, line, row, kept, name: c.path === undefined ? undefined : basename(c.path) };
}
/** The same process starts again after the holder released: its outcome and, for a refusal, what it names. */
function nextStart(storage) {
  const next = attempt(storage);
  if (next.lease !== undefined) release(next.lease);
  return { outcome: next.outcome, leftover: next.hostOwned?.leftover, message: next.hostOwned?.message, nextStep: next.hostOwned?.nextStep };
}
const FAILED_START = Object.freeze({ outcome: "EIO", primaryKept: true, faultMet: true, renameReached: false, category: ["FILE_UNAVAILABLE", "EIO"], incumbentOwns: true });

// ---- (a) removed: a complete valid record with this attempt's nonce, the exact file, one link ----

for (const [label, spec] of [
  ["the write fails after the whole record reached the file", { write: "whole", at: "write" }],
  ["the fsync fails after the whole record was written", { write: "whole", at: "fsync" }],
]) test("T19 (a) removed: " + label + ": the candidate is removed and reported removed; the write or sync error stays primary (FILE_UNAVAILABLE, EIO); the same process starts after the holder releases", (t) => {
  const r = contention(t, spec);
  r.row.candidatesNow = candidates(r.storage);
  r.row.next = nextStart(r.storage).outcome;
  t.diagnostic("row: " + JSON.stringify(r.row));
  assert.deepEqual(r.row, { ...FAILED_START, report: "removed", candidateLeft: false, unlinkAttempted: true, candidatesNow: [], next: "OWNS" }, shown(r.lost) + " line " + JSON.stringify(r.line));
  assert.equal(r.line.detail.split(REMOVED).length, 2, "the report appears once: " + r.line.detail);
});

test("T19 (a) removed, the folder sync after the unlink fails: reported as removed with the removal unconfirmed on disk; the write error stays primary; the same process starts after the holder releases", (t) => {
  const c0 = { syncs: 0 };
  HOST_LEASE.beforeSync = () => { c0.syncs++; throw EIO("fsync"); };
  let r;
  try { r = contention(t, { write: "whole", at: "write" }); } finally { delete HOST_LEASE.beforeSync; }
  r.row.folderSyncFaultMet = c0.syncs === 1;
  r.row.candidatesNow = candidates(r.storage);
  r.row.next = nextStart(r.storage).outcome;
  t.diagnostic("row: " + JSON.stringify(r.row));
  assert.deepEqual(r.row, { ...FAILED_START, report: "removed, unconfirmed", candidateLeft: false, unlinkAttempted: true, folderSyncFaultMet: true, candidatesNow: [], next: "OWNS" }, shown(r.lost) + " line " + JSON.stringify(r.line));
});

test("T19 (a) removed, across processes: the holder (a worker) ends; this process, whose write failed and whose candidate was removed, then starts (takes the ended lease over)", async (t) => {
  const { storage, lock } = storageOf(t);
  const child = fork(WORKER, [storage], { stdio: ["ignore", "ignore", "pipe", "ipc"] });
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); });
  const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
  const messages = [];
  const next = () => new Promise((resolve, reject) => {
    if (messages.length > 0) { resolve(messages.shift()); return; }
    const timer = setTimeout(() => reject(new Error("the worker did not answer")), 20000); timer.unref();
    child.once("message", (m) => { clearTimeout(timer); resolve(m); });
  });
  await next();
  child.send({ op: "acquire" });
  const held = await next();
  assert.equal(held.outcome, "OWNS", JSON.stringify(held));
  warm(storage);
  const c = {};
  const lost = attempt(storage, { hooks: faultPlan(c, { write: "whole", at: "write" }) });
  const row = { outcome: lost.outcome, primaryKept: lost.error === c.injected, report: reportOf(lost.error === undefined ? undefined : rendered(lost.error).detail), candidatesAfterFailure: lost.candidates.length };
  child.kill("SIGKILL");
  row.holderEnded = (await exited).signal;
  const again = attempt(storage);
  row.again = again.outcome;
  row.againRefusedFor = again.hostOwned?.leftover === undefined ? undefined : "a leftover: " + again.hostOwned.leftover;
  if (again.lease !== undefined) { row.holdsLease = JSON.parse(readFileSync(lock, "utf8")).pid === process.pid; release(again.lease); }
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { outcome: "EIO", primaryKept: true, report: "removed", candidatesAfterFailure: 0, holderEnded: "SIGKILL", again: "OWNS", againRefusedFor: undefined, holdsLease: true }, shown(lost));
  assert.deepEqual(candidates(storage), []);
});

// ---- (a) kept: empty, partial, unreadable or uncertain; a failed close ----

const OWN = (r) => JSON.parse(r.kept.toString("utf8")).pid === process.pid && JSON.parse(r.kept.toString("utf8")).nonce !== "nonce-t19-another-record";
const KEPT = [
  // label, spec, posixOnly, what the kept file holds, the later refusal's words
  ["nothing reached the file before the write failed (an empty candidate)", { write: "none", at: "write" }, false, (r) => r.kept.length === 0, "unreadable"],
  ["half the record reached the file before the write failed (a partial record)", { write: "partial", at: "write" }, false, (r) => r.kept.length > 0 && !(() => { try { JSON.parse(r.kept.toString("utf8")); return true; } catch { return false; } })(), "unreadable"],
  ["the record cannot be read at the check (its open fails EIO)", { write: "whole", at: "write", unreadable: true }, false, OWN, "leftover"],
  ["another record (another nonce) is in the file", { write: "other-nonce", at: "write" }, false, (r) => JSON.parse(r.kept.toString("utf8")).nonce === "nonce-t19-another-record", "leftover"],
  ["another file is put at the candidate's name at the fault (its descriptor still open)", { write: "whole", at: "write", during: (c) => { writeFileSync(c.other, c.otherBytes, { mode: 0o600 }); renameSync(c.other, c.path); c.replaced = true; } }, true, (r) => r.kept.toString("utf8") === r.c.otherBytes, "leftover"],
  ["another file is put at the candidate's name after its descriptor's close", { write: "whole", at: "fsync", afterClose: (c) => { writeFileSync(c.other, c.otherBytes, { mode: 0o600 }); renameSync(c.other, c.path); c.replaced = true; } }, false, (r) => r.kept.toString("utf8") === r.c.otherBytes, "leftover"],
  ["the candidate's close fails (the whole record was written; the write failed)", { write: "whole", at: "write", closeFails: true }, false, OWN, "leftover"],
];
for (const [label, spec, posixOnly, holds, words] of KEPT) test("T19 (a) kept: " + label + ": the name is kept and not unlinked, reported as not removed (never claimed to be there); the error stays primary; a later start refuses HOST_ALREADY_OWNED naming it, with the fixed words", (t) => {
  if (posixOnly && NATIVE) return t.skip(POSIX_ONLY);
  const r = contention(t, spec);
  r.row.keptHolds = r.kept === undefined ? "nothing kept" : holds(r);
  if (spec.unreadable === true) r.row.unreadableMet = r.c.unreadableMet === true;
  if (spec.closeFails === true) r.row.closeFailed = r.c.closeFailed === true;
  if (spec.during !== undefined || spec.afterClose !== undefined) r.row.replaced = r.c.replaced === true;
  r.row.candidatesNow = candidates(r.storage).length;
  r.row.next = nextStart(r.storage);
  r.row.keptAfterNextStart = r.kept !== undefined && existsSync(join(r.storage, r.name)) && readFileSync(join(r.storage, r.name)).equals(r.kept);
  t.diagnostic("row: " + JSON.stringify(r.row));
  const expectNext = words === "unreadable" ? { outcome: "HOST_ALREADY_OWNED", leftover: r.name, message: UNREADABLE_MESSAGE, nextStep: UNREADABLE_STEP + " " + NOT_OVERRIDDEN }
    : { outcome: "HOST_ALREADY_OWNED", leftover: r.name, message: LEFTOVER_MESSAGE, nextStep: LEFTOVER_STEP + " " + NOT_OVERRIDDEN };
  assert.deepEqual(r.row, { ...FAILED_START, report: "not removed", candidateLeft: true, unlinkAttempted: false, keptHolds: true,
    ...(spec.unreadable === true ? { unreadableMet: true } : {}), ...(spec.closeFails === true ? { closeFailed: true } : {}),
    ...(spec.during !== undefined || spec.afterClose !== undefined ? { replaced: true } : {}),
    candidatesNow: 1, next: expectNext, keptAfterNextStart: true }, shown(r.lost) + " line " + JSON.stringify(r.line));
});

test("T19 (b) recover-dead-host --confirm-all-stopped does not remove a kept candidate (nor the empty lease beside it): HOST_ALREADY_OWNED naming the candidate, with the fixed words", (t) => {
  const r = contention(t, { write: "partial", at: "write" });
  assert.equal(r.row.candidateLeft, true, "setup: the candidate was kept: " + JSON.stringify(r.row));
  writeFileSync(r.lock, "", { mode: 0o600 });
  let refusal;
  try { onWindowsBranch(() => ops.recoverDeadHost(r.storage, { confirmAllStopped: true })); refusal = { outcome: "RECOVERED" }; }
  catch (error) { refusal = { outcome: error?.code ?? String(error), leftover: error?.hostOwned?.leftover, nextStep: error?.hostOwned?.nextStep }; }
  const row = { refusal, candidateKept: existsSync(join(r.storage, r.name)) && readFileSync(join(r.storage, r.name)).equals(r.kept), emptyLeaseKept: existsSync(r.lock) && readFileSync(r.lock).length === 0 };
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { refusal: { outcome: "HOST_ALREADY_OWNED", leftover: r.name, nextStep: UNREADABLE_STEP + " " + NOT_OVERRIDDEN }, candidateKept: true, emptyLeaseKept: true });
});

// ---- (c) controls: the helper's other callers, POSIX durableCreate and the canonical lease are unchanged ----

test("T19 (c) control: the replace proof's temporary (writeHeldLease's caller in replaceOfOpenFileRefused) whose write fails is kept as before; the start refuses HOST_ALREADY_OWNED, with no candidate report", (t) => {
  const { storage } = storageOf(t);
  const holder = attempt(storage);
  assert.equal(holder.outcome, "OWNS", shown(holder));
  const forced = HOST_LEASE.replaceRefused;
  delete HOST_LEASE.replaceRefused;
  const c = {};
  let lost;
  try { lost = attempt(storage, { hooks: faultPlan(c, { write: "whole", at: "write" }) }); } finally { if (forced !== undefined) HOST_LEASE.replaceRefused = forced; }
  const row = { outcome: lost.outcome, faultMet: c.fired === true, renameReached: lost.renames.length > 0, proofTemporaryKept: c.path !== undefined && existsSync(c.path), unlinkAttempted: c.unlinks > 0, words: wordsIn(rendered(lost.error)) };
  release(holder.lease);
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { outcome: "HOST_ALREADY_OWNED", faultMet: true, renameReached: false, proofTemporaryKept: true, unlinkAttempted: false, words: [] }, shown(lost));
});

test("T19 (c) control: the exclusion probe's temporary (writeHeldLease's caller in exclusiveClaimDetectsHandles) whose write fails is kept as before; its error is thrown unchanged, with no candidate report", (t) => {
  const { storage } = storageOf(t);
  const own = { version: "irontrellis-gateway-host/2", host: hostname(), pid: process.pid, nonce: randomUUID(), started: new Date().toISOString(), account: "t19", place: { platform: "win32", machine: "volume:1", boot: "none", pidNamespace: "none", timeNamespace: "none" } };
  const c = {};
  let thrown;
  try { withHooks(faultPlan(c, { write: "whole", at: "write" }), () => onWindowsBranch(() => ops.exclusiveClaimDetectsHandles(storage, own))); } catch (error) { thrown = error; }
  const row = { primaryKept: thrown !== undefined && thrown === c.injected, faultMet: c.fired === true, probeTemporaryKept: c.path !== undefined && existsSync(c.path), unlinkAttempted: c.unlinks > 0, words: thrown === undefined ? "not thrown" : wordsIn(rendered(thrown)) };
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { primaryKept: true, faultMet: true, probeTemporaryKept: true, unlinkAttempted: false, words: [] }, String(thrown));
});

/** The canonical lease's create: the first open of gateway-host.lock.json itself; its write fails before any byte. */
function leaseCreateFault(c, lock) {
  return {
    openSync: (real) => function (p, ...rest) { const fd = real.call(fs, p, ...rest); if (c.fd === undefined && String(p) === lock) c.fd = fd; return fd; },
    writeFileSync: (real) => function (target, data, ...rest) { if (c.fd !== undefined && target === c.fd && c.fired !== true) { c.fired = true; throw (c.injected = EIO("write")); } return real.call(fs, target, data, ...rest); },
    unlinkSync: (real) => function (p, ...rest) { if (String(p) === lock) c.unlinks = (c.unlinks ?? 0) + 1; return real.call(fs, p, ...rest); },
  };
}
test("T19 (c) control: POSIX durableCreate (a fresh lease) whose write fails keeps the empty lease as before; its error is thrown unchanged, with no candidate report", (t) => {
  if (NATIVE) return t.skip("POSIX only: the POSIX branch of acquireHostLease does not run on Windows (the Windows canonical create has its own control)");
  const { storage, lock } = storageOf(t);
  const c = {};
  let thrown;
  try { withHooks(leaseCreateFault(c, lock), () => ops.acquireHostLease(storage)); } catch (error) { thrown = error; }
  const row = { primaryKept: thrown !== undefined && thrown === c.injected, faultMet: c.fired === true, emptyLeaseKept: existsSync(lock) && readFileSync(lock).length === 0, unlinkAttempted: (c.unlinks ?? 0) > 0, candidates: candidates(storage), words: thrown === undefined ? "not thrown" : wordsIn(rendered(thrown)) };
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { primaryKept: true, faultMet: true, emptyLeaseKept: true, unlinkAttempted: false, candidates: [], words: [] }, String(thrown));
});

test("T19 (c) control: the Windows branch's canonical lease create (no lease yet) whose write fails keeps the empty lease as before; its error is thrown unchanged, with no candidate report", (t) => {
  const { storage, lock } = storageOf(t);
  const c = {};
  let thrown;
  try { withHooks(leaseCreateFault(c, lock), () => onWindowsBranch(() => ops.acquireHostLease(storage))); } catch (error) { thrown = error; }
  const row = { primaryKept: thrown !== undefined && thrown === c.injected, faultMet: c.fired === true, emptyLeaseKept: existsSync(lock) && readFileSync(lock).length === 0, unlinkAttempted: (c.unlinks ?? 0) > 0, candidates: candidates(storage), words: thrown === undefined ? "not thrown" : wordsIn(rendered(thrown)) };
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { primaryKept: true, faultMet: true, emptyLeaseKept: true, unlinkAttempted: false, candidates: [], words: [] }, String(thrown));
});

test("T19 docs: OPERATIONS.md says the empty-lease recovery is not a general cleanup for temporary lease files, in the refusal's fixed words", () => {
  const doc = readFileSync(OPERATIONS_DOC, "utf8");
  assert.ok(doc.includes("is not a general cleanup for temporary lease files"), "OPERATIONS.md: the empty-lease recovery is not a cleanup for .new- files");
  assert.ok(doc.includes(NOT_OVERRIDDEN), "OPERATIONS.md carries the refusal's fixed words: " + NOT_OVERRIDDEN);
});
