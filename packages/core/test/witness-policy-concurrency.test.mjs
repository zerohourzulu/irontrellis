// Required side-file updates of the owner API (WITNESS-STATE-FIX-DESIGN-02 sections 9 and 10; Astra 20261212T230525Z point 2,
// 20261213T000307Z, 20261213T001608Z section 3). Before: addWitness read the policy outside the side file's lock and wrote a
// whole policy inside it (owner.ts applySide), and the write was best effort (witness-session.ts #update): a concurrent policy
// change was lost, and a policy that could not be written was reported as added. A writer process (support/witness-lock-child.mjs)
// holds the side file's lock while the owner API runs in this process.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs, { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { hostname } from "node:os";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner: createLocalOwnerDefault, createLocalDomain: createLocalDomainDefault } = await import("../src/owner.ts");
const createLocalOwner = (options) => createLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const createLocalDomain = (options = {}) => createLocalDomainDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const { openHistoryStore: openHistoryStoreStrict, LOCK_PID_NAMESPACE } = await import("../src/store.ts");
const openHistoryStore = (path, options = {}) => openHistoryStoreStrict(path, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { boundWitnessesOf } = await import("../src/witness-session.ts");

const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
let clock = 1_000_000;
const now = () => (clock += 1);

async function history() {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "wpol-"))));
  const historyFile = join(directory, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "owner", controller: "controller", now });
  await owner.createAgent({ id: "agent:1" });
  const statePath = witnessStatePathFor(historyFile);
  return { directory, historyFile, owner, statePath, lockPath: statePath + ".lock", observer: join(directory, "observer.log") };
}
/** A writer process inside the side file's update: it holds the lock until `hold` exists, or for `stallMs`. */
function writer(h, id, spec, gate = {}) {
  const full = { id, dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.lockPath, observer: h.observer, ...spec };
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, observer: h.observer, lockPath: h.lockPath, statePath: h.statePath, rules: [], ...gate }) };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(full)], { env, stdio: ["ignore", "ignore", "pipe"] });
  const bound = setTimeout(() => cp.kill("SIGKILL"), 30000);
  const ended = new Promise((resolve) => cp.on("exit", (code, signal) => { clearTimeout(bound); resolve({ code, signal }); }));
  const resultFile = join(h.directory, id + ".result.json");
  return { ended, inside: join(h.directory, id + ".inside"), result: () => (existsSync(resultFile) ? JSON.parse(readFileSync(resultFile, "utf8")) : { ok: false, code: "NO_RESULT" }) };
}
async function until(condition, what, ms = 15000) {
  const end = Date.now() + ms;
  while (!condition()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(5); }
}
const keysOf = (doc) => (doc.policy?.witnesses ?? []).map((w) => w.verifierKey).sort();

test("T10 a policy that cannot be written under the side file's lock is not reported as added, and nothing is bound", async (t) => {
  const w1 = await startFakeWitness({ name: "one", seed: 1 });
  t.after(() => w1.close());
  const h = await history();
  const go = join(h.directory, "holder.go");
  const headBefore = openHistoryStore(h.historyFile, { witness: false }).state().head.position;
  const holder = writer(h, "holder", { edit: { kind: "pending", base: 900 }, hold: go });
  await until(() => existsSync(holder.inside), "the holder inside its update");
  let added, failure;
  try { added = await h.owner.addWitness({ url: w1.url, verifierKey: w1.verifierKey }, { mode: "sync" }); } catch (error) { failure = error; }
  writeFileSync(go, "");
  await holder.ended;
  assert.equal(holder.result().ok, true, JSON.stringify(holder.result()));
  assert.ok(failure !== undefined, "addWitness must not report success when its policy could not be written: " + JSON.stringify(added));
  assert.equal(failure.code, "HISTORY_CONFLICT", String(failure.message));
  assert.deepEqual(keysOf(readWitnessState(h.statePath)), [], "the side file's policy does not name the witness");
  assert.deepEqual(boundWitnessesOf(openHistoryStore(h.historyFile, { witness: false }).state()), [], "nothing was bound in the history");
  // T12: the history is unchanged (the side-file policy is written before the binding).
  assert.equal(openHistoryStore(h.historyFile, { witness: false }).state().head.position, headBefore, "T12: no event was appended");
});

test("T9 a policy change another writer commits while addWitness runs is kept: the new witness is merged under the lock", async (t) => {
  // Astra 20261214T063244Z (option A): the margin is widened by a hold, not by any budget option (addWitness keeps the owner
  // path's own deadline, WITNESS_LOCK_WAIT_MS from its acquisition's start). The other writer holds the side file's lock inside
  // its update until this test has seen addWitness's acquisition refused at the lock (waiting); then the hold is released.
  // T9 passes only by the merge on the first call: no retry, and a refusal (a late admission included; SF3 covers that) fails.
  // A missed precondition fails as "T9 setup incomplete", never as a pass. Every time below is on one monotonic origin:
  // process.hrtime in this process; the child and its fs gate report process.hrtime minus this process's origin (the same
  // system-wide monotonic clock: CLOCK_MONOTONIC, mach_absolute_time, QueryPerformanceCounter), checked against causality.
  const w1 = await startFakeWitness({ name: "one", seed: 1 });
  const w2 = await startFakeWitness({ name: "two", seed: 2 });
  t.after(() => Promise.all([w1.close(), w2.close()]));
  const h = await history();
  const origin = process.hrtime.bigint();
  const at = () => Math.round(Number(process.hrtime.bigint() - origin) / 1000) / 1000;
  const marks = { origin: "process.hrtime (ms after this test's origin)" };
  const events = [];
  const setupIncomplete = (what) => assert.fail("T9 setup incomplete: " + what + " " + JSON.stringify({ marks, events }));
  // This process's own lock steps, tagged by which acquisition made them (the owner path is the asynchronous one).
  const lockPath = h.lockPath, candidate = (p) => String(p).startsWith(lockPath + ".new-");
  const exclusive = (flags) => flags === "wx" || flags === "wx+" || (typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0);
  const kindOf = () => {
    const limit = Error.stackTraceLimit; Error.stackTraceLimit = 80;
    const stack = String(new Error().stack); Error.stackTraceLimit = limit;
    return stack.includes("acquireWitnessLockAsync") ? "async" : stack.includes("acquireWitnessLock") ? "sync" : "other";
  };
  const real = { openSync: fs.openSync, linkSync: fs.linkSync, unlinkSync: fs.unlinkSync };
  const record = (step, extra = {}) => events.push({ t: at(), step, kind: kindOf(), ...extra });
  fs.openSync = function (p, flags, ...rest) {
    const start = candidate(p) || (String(p) === lockPath && exclusive(flags));
    if (start) record("attempt");
    let fd;
    try { fd = real.openSync.call(this, p, flags, ...rest); } catch (error) { if (start && String(p) === lockPath) record("refused", { code: error?.code }); throw error; }
    if (start && String(p) === lockPath) record("won"); // Windows: the exclusive create of the name itself
    return fd;
  };
  fs.linkSync = function (from, to) {
    if (String(to) !== lockPath) return real.linkSync.call(this, from, to);
    try { const r = real.linkSync.call(this, from, to); record("won"); return r; } catch (error) { record("refused", { code: error?.code }); throw error; }
  };
  fs.unlinkSync = function (p) {
    const r = real.unlinkSync.call(this, p);
    if (candidate(p) && events.length > 0 && events[events.length - 1].step === "won") record("candidate-removed"); // POSIX: the last step seen before admission
    return r;
  };
  const restore = () => { Object.assign(fs, real); syncBuiltinESMExports(); };
  syncBuiltinESMExports();
  t.after(restore);
  const go = join(h.directory, "other.go");
  let added, failure, settled = false, other, call;
  try {
    other = writer(h, "other", { edit: { kind: "policyAdd", url: w2.url, key: w2.verifierKey }, hold: go, clockOriginNs: String(origin) }, { clockOriginNs: String(origin) });
    marks.otherSpawned = at();
    try { await until(() => existsSync(other.inside), "the other writer inside its update"); } catch { setupIncomplete("the other writer never entered its update"); }
    marks.otherInsideSeen = at();
    marks.addStarted = at();
    call = h.owner.addWitness({ url: w1.url, verifierKey: w1.verifierKey }, { mode: "sync" })
      .then((value) => { added = value; }, (error) => { failure = error; })
      .finally(() => { settled = true; marks.addSettled = at(); });
    const waiting = () => events.some((e) => e.kind === "async" && e.step === "refused");
    try { await until(() => waiting() || settled, "addWitness refused at the held lock", 10000); } catch { /* reported below */ }
    const seenWaiting = waiting();
    marks.holdReleased = at();
    writeFileSync(go, "");
    await call;
    marks.otherEnded = (await other.ended, at());
    if (!seenWaiting) setupIncomplete("addWitness was never seen waiting at the lock the other writer held (" + (settled ? "it settled first" : "10 s passed") + ")");
  } finally {
    if (other !== undefined && !existsSync(go)) { writeFileSync(go, ""); await other.ended; }
    if (call !== undefined) await call;
    restore();
    const result = other?.result() ?? {};
    for (const [k, v] of Object.entries(result.marks ?? {})) marks["other." + k] = v;
    const unlock = (() => { try { return readFileSync(h.observer, "utf8").split("\n").find((l) => /^other unlock t=/.test(l)); } catch { return undefined; } })();
    if (unlock !== undefined) marks["other.lockReleased"] = Number(unlock.split("t=")[1]);
    const owner = events.filter((e) => e.kind === "async");
    const first = owner.find((e) => e.step === "attempt"), won = owner.find((e) => e.step === "won");
    const last = won === undefined ? undefined : owner.slice(owner.indexOf(won)).find((e) => e.step === "candidate-removed") ?? won;
    marks.acquisitionFirstAttempt = first?.t ?? "unknown";
    marks.acquisitionFirstRefused = owner.find((e) => e.step === "refused")?.t ?? "unknown";
    marks.acquisitionRefusals = owner.filter((e) => e.step === "refused").length;
    marks.acquisitionWon = won?.t ?? "unknown"; // this process observed the release: its link (POSIX) or create (Windows) succeeded
    marks.acquisitionLastObservedStep = last === undefined ? "unknown" : last.step + " " + last.t;
    marks.deadlineSet = "unknown (just before the first attempt)";
    marks.admissionCheck = "unknown (after the last observed step)";
    // The deadline is at most 2000 ms after the first attempt (it is set just before it): an upper bound of the margin.
    marks.marginMsAtMost = first !== undefined && last !== undefined ? Math.round((first.t + 2000 - last.t) * 1000) / 1000 : "unknown";
    // This process's lock steps outside the owner path's acquisition (later synchronous updates of the side file), by kind and step.
    marks.otherLockSteps = events.filter((e) => e.kind !== "async").reduce((n, e) => ({ ...n, [e.kind + " " + e.step]: (n[e.kind + " " + e.step] ?? 0) + 1 }), {});
    marks.ownerPathSteps = owner.map((e) => e.step + (e.code === undefined ? "" : "(" + e.code + ")") + "@" + e.t).join(" ");
    t.diagnostic("T9 timing " + JSON.stringify(marks));
  }
  // Preconditions: the other writer held the lock while addWitness waited, then committed w2; the times are on one clock.
  const result = other.result();
  if (result.ok !== true) setupIncomplete("the other writer did not commit its change: " + JSON.stringify(result));
  const m = marks;
  if (!(typeof m["other.inside"] === "number" && m["other.inside"] <= m.otherInsideSeen)) setupIncomplete("the child's times are not on this process's clock (inside)");
  if (!(typeof m["other.holdSeen"] === "number" && m["other.holdSeen"] >= m.holdReleased)) setupIncomplete("the child's times are not on this process's clock (hold)");
  if (!(m.acquisitionFirstRefused < m.holdReleased)) setupIncomplete("addWitness was not refused while the other writer held the lock");
  if (!(typeof m["other.lockReleased"] === "number" && m["other.lockReleased"] > m.holdReleased)) setupIncomplete("the other writer's release was not observed after the hold");
  // T9: the first and only call succeeds, and both witnesses survive in the side file's policy.
  assert.equal(failure, undefined, "T9: addWitness was refused (no retry; a refusal cannot pass T9): " + String(failure?.code) + " " + JSON.stringify(failure?.detail ?? null) + " " + String(failure?.message));
  assert.ok(typeof m.acquisitionWon === "number" && m.acquisitionWon > m.holdReleased, "the owner's acquisition was won after the hold was released");
  assert.ok(added.eventId, "w1 was bound");
  assert.deepEqual(keysOf(readWitnessState(h.statePath)), [w1.verifierKey, w2.verifierKey].sort(), "both witnesses are in the side file's policy");
});

test("T14 a binding that fails after the side-file edit takes back only this call's own contribution: a later edit of the same witness and a new alarm stay", async (t) => {
  const w1 = await startFakeWitness({ name: "one", seed: 11 });
  t.after(() => w1.close());
  const h = await history();
  const writerLock = h.historyFile + ".writer-lock";
  const sideHas = () => { try { return JSON.parse(readFileSync(h.statePath, "utf8")).policy?.witnesses?.some((w) => w.verifierKey === w1.verifierKey) === true; } catch { return false; } };
  let armed = false;
  const real = fs.openSync;
  // Once addWitness has written its side-file edit and goes to bind: another writer edits the same witness (a later edit and a
  // new alarm), and a live writer holds the history's writer lock, so the binding is refused (nothing committed).
  fs.openSync = function (p, flags, ...rest) {
    if (!armed && String(p) === writerLock && flags === "wx" && sideHas()) {
      armed = true;
      const spec = { id: "editor", dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.lockPath, edit: { kind: "sameWitness", key: w1.verifierKey } };
      const r = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", CHILD, JSON.stringify(spec)], { env: process.env, encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
      writeFileSync(writerLock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), pidNamespace: LOCK_PID_NAMESPACE }));
    }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = real; syncBuiltinESMExports(); rmSync(writerLock, { force: true }); });
  let failure;
  try { await h.owner.addWitness({ url: w1.url, verifierKey: w1.verifierKey }, { mode: "sync" }); } catch (error) { failure = error; }
  fs.openSync = real; syncBuiltinESMExports(); rmSync(writerLock, { force: true });
  assert.equal(armed, true, "guard: the other writer edited the witness while the binding waited");
  assert.ok(failure !== undefined && failure.mayHaveCommitted !== true, "the binding was refused, nothing committed: " + String(failure?.message));
  const doc = readWitnessState(h.statePath);
  const entry = doc.policy?.witnesses.find((w) => w.verifierKey === w1.verifierKey);
  assert.equal(entry?.name, "later-edit", "the later edit of the same witness is kept, not undone: " + JSON.stringify(doc.policy));
  assert.ok(Object.values(doc.witnesses).some((e) => e.verifierKey === w1.verifierKey && e.splitView?.message === "a later alarm"), "the new alarm is kept");
});

test("T14a removing the last witness clears the side-file policy (CLEAR), in one update with the accepted-loss forget", async (t) => {
  const w1 = await startFakeWitness({ name: "one", seed: 12 });
  t.after(() => w1.close());
  const h = await history();
  await h.owner.addWitness({ url: w1.url, verifierKey: w1.verifierKey }, { mode: "sync" });
  assert.ok(readWitnessState(h.statePath).policy !== undefined);
  await h.owner.removeWitness(w1.url);
  assert.equal(readWitnessState(h.statePath).policy, undefined, "no policy is left");
});

test("T20 an ordinary unbinding whose side-file reconcile cannot be written is a finding of the committed unbinding (event and position kept)", async (t) => {
  const w1 = await startFakeWitness({ name: "one", seed: 13 });
  t.after(() => w1.close());
  const h = await history();
  await h.owner.addWitness({ url: w1.url, verifierKey: w1.verifierKey }, { mode: "sync" });
  const go = join(h.directory, "holder.go");
  const holder = writer(h, "holder", { edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go });
  await until(() => existsSync(holder.inside), "the holder inside its update");
  let removed, failure;
  try { removed = await h.owner.removeWitness(w1.url); } catch (error) { failure = error; }
  writeFileSync(go, "");
  await holder.ended;
  assert.equal(boundWitnessesOf(openHistoryStore(h.historyFile, { witness: false }).state()).length, 0, "guard: the unbinding committed");
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", "not plain success when the side file still names the witness: " + JSON.stringify(removed ?? null));
  assert.equal(failure.detail?.committed, true);
  assert.equal(typeof failure.detail?.eventId, "string");
  assert.equal(typeof failure.detail?.position, "number");
});
