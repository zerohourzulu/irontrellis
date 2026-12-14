// Batch 15, GW4 (Astra 20261213T044201Z, "rc.3.1 Windows gateway: HOLD for fix and re-gate"): on the Windows acquisition branch,
// a contender whose candidate-to-lease rename is refused (EPERM, EACCES or EBUSY: a live holder has the lease open) accounts for
// its own failed attempt. The candidate it created (gateway-host.lock.json.new-<uuid>, holding its own live record) is removed,
// proven by identity (the descriptor's exact file at the name, one link, this attempt's own nonce); at e4ba9ee6 it was kept, and
// the next start or recover-dead-host, even in the same process after the holder released, refused HOST_ALREADY_OWNED on it.
// A name whose identity is uncertain (another file put there, another record in it, a failed look) is preserved and refused by
// the leftover rule exactly as before: no removal by name alone, no exemption for this process's pid, no deletion advice.
// Rows (Astra's "Return evidence"): ordinary clean restart; crash takeover; a losing contender that stays alive, in process and
// across processes (the incumbent remains owner; recover-dead-host with the real owner live gives HOST_STILL_RUNNING; the same
// contender succeeds once the holder releases or ends); the failed rename observed, and whether that exact candidate survives.
// Off Windows the branch is selected through the test seams (support/windows-contention.mjs) and the refusal is injected at the
// actual rename; on Windows the contention rows meet the real refusal (only the per-code and uncertain-identity rows inject).
import test from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { fork } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { NATIVE, LEASE, SHARING, attempt, candidates, recover, release, selectWindowsBranch, onWindowsBranch } from "./support/windows-contention.mjs";

const WORKER = fileURLToPath(new URL("./support/windows-contention-worker.mjs", import.meta.url));
// The product's fixed next step for a holder whose process runs here (operations.ts HOST_OWNED_NEXT_STEP_RUNNING).
const RUNNING = "Wait for the recorded holder to finish: its process is running on this machine. Stop that gateway or command first if another one must use this storage directory.";

function storageOf(t) {
  const storage = realpathSync(tracked(mkdtempSync(join(tmpdir(), "gw4-"))));
  t.after(selectWindowsBranch());
  return { storage, lock: join(storage, LEASE) };
}
const exactId = (path) => { const s = lstatSync(path, { bigint: true }); return { dev: s.dev, ino: s.ino }; };
const sameId = (a, b) => a.dev === b.dev && a.ino === b.ino;
const shown = (r) => JSON.stringify({ outcome: r.outcome, hostOwned: r.hostOwned, renames: r.renames, candidates: r.candidates });
/** A contender meeting a live holder: on Windows the real refusal; elsewhere the injected one (a POSIX rename is not refused). */
const contend = (storage) => attempt(storage, NATIVE ? {} : { inject: "EPERM" });

/**
 * The refused contender's row (Astra's contrast table), observed in full before any assertion so a red run shows the whole row:
 * the refusal and what it is for, the failed rename, whether that exact candidate survives, the candidates left.
 */
function contenderRow(storage, r, holderPid) {
  return {
    refusal: r.outcome,
    refusedFor: r.hostOwned?.leftover === undefined ? "the lease's holder" : "a leftover: " + r.hostOwned.leftover,
    holderNamed: r.hostOwned?.holder?.pid === holderPid,
    nextStepRunning: r.hostOwned?.nextStep === RUNNING,
    renameRefused: r.renames.length === 1 && SHARING.includes(r.renames[0].code),
    candidateSurvives: r.renames.length === 1 ? existsSync(join(storage, r.renames[0].candidate)) : "no rename observed",
    candidatesLeft: r.candidates.length,
  };
}
// The row as the release before batch 15 had it (Astra's rc.3 column), which the fix restores.
const LOSING_CONTENDER = Object.freeze({ refusal: "HOST_ALREADY_OWNED", refusedFor: "the lease's holder", holderNamed: true, nextStepRunning: true, renameRefused: true, candidateSurvives: false, candidatesLeft: 0 });

/** A worker process on the Windows branch, driven over IPC (support/windows-contention-worker.mjs). */
function worker(t, storage) {
  const child = fork(WORKER, [storage], { stdio: ["ignore", "ignore", "pipe", "ipc"] });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); });
  const queue = [], waiters = [];
  child.on("message", (m) => { const w = waiters.shift(); if (w !== undefined) w(m); else queue.push(m); });
  const next = () => new Promise((resolve, reject) => {
    if (queue.length > 0) { resolve(queue.shift()); return; }
    const timer = setTimeout(() => reject(new Error("the worker did not answer: " + stderr)), 20000);
    timer.unref();
    waiters.push((m) => { clearTimeout(timer); resolve(m); });
  });
  const ready = next();
  return { child, ready, exited, ask: (message) => { child.send(message); return next(); } };
}

test("GW4 control: an ordinary clean restart on the Windows branch (acquire, release, acquire again)", (t) => {
  const { storage, lock } = storageOf(t);
  const first = attempt(storage);
  assert.equal(first.outcome, "OWNS", shown(first));
  assert.deepEqual([first.renames, first.candidates], [[], []], "a fresh lease is created at its name: no candidate, no rename");
  release(first.lease);
  release(first.lease);
  assert.equal(existsSync(lock), false, "released");
  const again = attempt(storage);
  assert.equal(again.outcome, "OWNS", shown(again));
  assert.deepEqual(again.candidates, []);
  release(again.lease);
  assert.deepEqual(candidates(storage), []);
});

test("GW4 control: a crash takeover across processes (the holder is killed; the next start replaces its lease)", async (t) => {
  const { storage, lock } = storageOf(t);
  const holder = worker(t, storage);
  await holder.ready;
  const held = await holder.ask({ op: "acquire" });
  assert.equal(held.outcome, "OWNS", JSON.stringify(held));
  holder.child.kill("SIGKILL");
  await holder.exited;
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).pid, holder.child.pid, "the killed holder's lease is left");
  const next = attempt(storage);
  assert.equal(next.outcome, "OWNS", shown(next));
  assert.deepEqual(next.renames.map((r) => r.code), ["RENAMED"], "taken over by the candidate-to-lease rename: " + shown(next));
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).pid, process.pid, "this process holds the lease now");
  assert.deepEqual(next.candidates, []);
  release(next.lease);
});

for (const code of SHARING) test("GW4, in process (" + code + " at the candidate-to-lease rename): the losing contender leaves no candidate; the incumbent stays owner; recovery says HOST_STILL_RUNNING; after the release the same process starts", (t) => {
  const { storage, lock } = storageOf(t);
  const holder = attempt(storage);
  assert.equal(holder.outcome, "OWNS", shown(holder));
  const bytes = readFileSync(lock), id = exactId(lock);
  const lost = attempt(storage, { inject: code });
  const row = { ...contenderRow(storage, lost, process.pid), renameCode: lost.renames[0]?.code };
  row.incumbentUnchanged = readFileSync(lock).equals(bytes) && sameId(exactId(lock), id);
  try { onWindowsBranch(() => holder.lease.assertOwned()); row.incumbentOwns = true; } catch (error) { row.incumbentOwns = String(error?.code ?? error); }
  row.recovery = recover(storage).outcome;
  // The real owner asserts ownership, releases twice, then the same process retries (Astra's table, last row).
  onWindowsBranch(() => holder.lease.assertOwned());
  release(holder.lease);
  release(holder.lease);
  const retry = attempt(storage);
  row.retryAfterRelease = retry.outcome;
  if (retry.lease !== undefined) release(retry.lease);
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { ...LOSING_CONTENDER, renameCode: code, incumbentUnchanged: true, incumbentOwns: true, recovery: "HOST_STILL_RUNNING", retryAfterRelease: "OWNS" }, shown(lost));
  assert.deepEqual(candidates(storage), []);
});

for (const ending of ["releases", "ends"]) test("GW4, across processes: the holder (a worker) " + ending + "; this process, the losing contender, stays alive: no candidate, the incumbent stays owner, HOST_STILL_RUNNING, then it starts", async (t) => {
  const { storage, lock } = storageOf(t);
  const holder = worker(t, storage);
  await holder.ready;
  const held = await holder.ask({ op: "acquire" });
  assert.equal(held.outcome, "OWNS", JSON.stringify(held));
  const bytes = readFileSync(lock), id = exactId(lock);
  const lost = contend(storage);
  const row = contenderRow(storage, lost, holder.child.pid);
  row.incumbentUnchanged = readFileSync(lock).equals(bytes) && sameId(exactId(lock), id);
  row.incumbentOwns = (await holder.ask({ op: "owned" })).owned ?? false;
  row.recovery = recover(storage).outcome;
  if (ending === "releases") row.holderReleased = (await holder.ask({ op: "release" })).released ?? false;
  else { holder.child.kill("SIGKILL"); row.holderEnded = (await holder.exited).signal; }
  const retry = attempt(storage);
  row.retry = retry.outcome;
  if (retry.lease !== undefined) release(retry.lease);
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { ...LOSING_CONTENDER, incumbentUnchanged: true, incumbentOwns: true, recovery: "HOST_STILL_RUNNING", ...(ending === "releases" ? { holderReleased: true } : { holderEnded: "SIGKILL" }), retry: "OWNS" }, shown(lost));
  assert.deepEqual(candidates(storage), []);
});

test("GW4, across processes: this process holds; a worker, the losing contender, stays alive; its failed attempt does not block this process's next start, and it starts itself afterwards", async (t) => {
  const { storage } = storageOf(t);
  const holder = attempt(storage);
  assert.equal(holder.outcome, "OWNS", shown(holder));
  const contender = worker(t, storage);
  await contender.ready;
  const lost = await contender.ask(NATIVE ? { op: "acquire" } : { op: "acquire", inject: "EPERM" });
  const row = contenderRow(storage, lost, process.pid);
  row.contenderRecovery = (await contender.ask({ op: "recover" })).outcome;
  try { onWindowsBranch(() => holder.lease.assertOwned()); row.incumbentOwns = true; } catch (error) { row.incumbentOwns = String(error?.code ?? error); }
  release(holder.lease);
  const mine = attempt(storage);
  row.thisProcessAgain = mine.outcome;
  row.thisProcessRefusedFor = mine.hostOwned?.leftover === undefined ? undefined : "a leftover: " + mine.hostOwned.leftover;
  if (mine.lease !== undefined) release(mine.lease);
  const theirs = await contender.ask({ op: "acquire" });
  row.contenderRetry = theirs.outcome;
  if (theirs.outcome === "OWNS") await contender.ask({ op: "release" });
  contender.child.send({ op: "exit" });
  await contender.exited;
  t.diagnostic("row: " + JSON.stringify(row));
  assert.deepEqual(row, { ...LOSING_CONTENDER, contenderRecovery: "HOST_STILL_RUNNING", incumbentOwns: true, thisProcessAgain: "OWNS", thisProcessRefusedFor: undefined, contenderRetry: "OWNS" }, JSON.stringify(lost));
  assert.deepEqual(candidates(storage), []);
});

// A name of uncertain identity is preserved and refused as before: the leftover rule names it at the next start.
function otherRecordBytes(lock) { return JSON.stringify({ ...JSON.parse(readFileSync(lock, "utf8")), nonce: "nonce-gw4-another-record" }); }
const EIO = (syscall) => Object.assign(new Error("EIO: test, " + syscall), { code: "EIO", syscall });
// The candidate's descriptor, followed from its open (Core's create) to its close; a reused descriptor number is not it.
// Only the FIRST open of a candidate's name is followed: that is the create. Later opens of the same name (the identity
// check reads the record through its own descriptor) are not the candidate's descriptor (NEXT-RELEASE 27: keyed by path,
// the hook fired on that reader's close, before the candidate's own close, and Windows refused the replacement).
const followCandidate = (c) => ({
  openSync: (real) => function (p, ...rest) { const fd = real.call(fs, p, ...rest); if (basename(String(p)).startsWith(LEASE + ".new-") && !c.fds.has(String(p))) c.fds.set(String(p), fd); return fd; },
  closeSync: (real) => function (fd, ...rest) {
    const r = real.call(fs, fd, ...rest);
    if (c.target !== undefined && !c.closed && fd === c.fds.get(c.target)) { c.closed = true; c.afterClose?.(); }
    return r;
  },
});
const UNCERTAIN = [
  ["another file is put at the candidate's name after its descriptor's close", false, (c) => ({
    hooks: followCandidate(Object.assign(c, { afterClose: () => { c.fired = true; writeFileSync(c.other, c.otherBytes, { mode: 0o600 }); renameSync(c.other, c.target); c.replaced = true; } })), expect: "other", replaces: true })],
  ["another file is put at the candidate's name at the refusal (its descriptor still open)", true, (c) => ({
    at: (target) => { c.fired = true; writeFileSync(c.other, c.otherBytes, { mode: 0o600 }); renameSync(c.other, target); }, expect: "other" })],
  ["the candidate's record is replaced in the same file (another nonce)", false, (c) => ({
    at: (target) => { c.fired = true; writeFileSync(target, c.otherBytes); }, expect: "other" })],
  ["the look at the candidate's name fails (EIO)", false, (c) => ({
    hooks: { lstatSync: (real) => function (p, ...rest) { if (c.target !== undefined && String(p) === c.target) { c.fired = true; throw EIO("lstat"); } return real.call(fs, p, ...rest); } },
    expect: "own" })],
  ["the look at the candidate's descriptor fails (EIO)", false, (c) => ({
    hooks: { ...followCandidate(c), fstatSync: (real) => function (fd, ...rest) { if (c.target !== undefined && !c.closed && fd === c.fds.get(c.target)) { c.fired = true; throw EIO("fstat"); } return real.call(fs, fd, ...rest); } },
    expect: "own" })],
];
for (const [label, posixOnly, plan] of UNCERTAIN) test("GW4, uncertain identity: " + label + ": the name is preserved, and the next start refuses naming it, as before", (t) => {
  if (posixOnly && NATIVE) return t.skip("not on Windows: a name whose file is open cannot be replaced there (the row before covers the name replaced after the close)");
  const { storage, lock } = storageOf(t);
  const holder = attempt(storage);
  assert.equal(holder.outcome, "OWNS", shown(holder));
  const c = { fds: new Map(), target: undefined, closed: false, fired: false, other: join(storage, "gw4-other-file"), otherBytes: otherRecordBytes(lock) };
  const p = plan(c);
  const lost = attempt(storage, { inject: "EPERM", hooks: p.hooks, afterRefusal: (target) => { c.target = target; p.at?.(target); } });
  assert.equal(lost.outcome, "HOST_ALREADY_OWNED", shown(lost));
  assert.equal(lost.renames.length, 1, shown(lost));
  const name = lost.renames[0].candidate;
  assert.deepEqual(lost.candidates, [name], "the name is preserved: " + shown(lost));
  const kept = readFileSync(join(storage, name), "utf8");
  if (p.expect === "other") assert.equal(kept, c.otherBytes, "the other file or record at the name is untouched");
  else assert.equal(JSON.parse(kept).pid, process.pid, "the contender's own record is kept when its identity could not be established");
  // Setup check: the uncertainty met the contender's own look (before the fix no look is made, so the two failed-look rows are
  // red there for that reason only; what they assert about the name holds at both).
  assert.equal(c.fired, true, "setup: the uncertainty was introduced at the contender's look (" + label + ")");
  // Setup check (NEXT-RELEASE 27): where the row replaces the name after the candidate's close, the replacement happened (a
  // refused replacement would leave the contender's own file and test nothing about another file at the name).
  if (p.replaces === true) assert.equal(c.replaced, true, "setup: the other file was put at the candidate's name after its close");
  release(holder.lease);
  const next = attempt(storage);
  assert.deepEqual([next.outcome, next.hostOwned?.leftover], ["HOST_ALREADY_OWNED", name], "the next start refuses, naming the preserved name: " + shown(next));
  assert.equal(readFileSync(join(storage, name), "utf8"), kept, "and keeps it");
});
