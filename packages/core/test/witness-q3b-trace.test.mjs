// Q3b trace (the Coordinator's order, 13 Dec 2026): the Q3b scenario of witness-creation-receipt.test.mjs (a witness refusing
// the head at creation while another process holds the side file's lock, so the policy write fails), with every side-file
// lock attempt, lock link, release and replace, and every witness HTTP exchange, logged in order with its time, the lock
// generation and what it returned; then what reached the caller and the side file. The trace is written as JSON to
// $Q3B_TRACE_DIR (one file per run). The assertions are Q3b's own (both findings) and the trace's substance: this process's
// lock attempts were refused while the holder held the lock, and it never took the lock or replaced the side file meanwhile.
// Windows (Astra 20261214T053604Z: native coverage, no skip): the holder's lock is held with no sharing and is never read here;
// its generation is the record the holder wrote (its fs gate's copy), a lock attempt is this process's exclusive create of the
// lock name (no temporary, no link) and a release is the close of that descriptor (delete on close).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
const WIN = process.platform === "win32";
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

test("Q3b-trace a witness refusing the head at creation while the side file's lock is held: both findings, with a trace of every side-file write and witness exchange", async (t) => {
  const w = await startFakeWitness({ name: "q3b", seed: 92 });
  t.after(() => w.close());
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wq3b-"))));
  const historyFile = join(directory, "history.jsonl"), statePath = witnessStatePathFor(historyFile), lockPath = statePath + ".lock";
  // The other process: holds the side file's lock (an unrelated real-field update) until released.
  const go = join(directory, "go");
  const spec = { id: "holder", dir: directory, module: MODULE, statePath, lockPath, edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go };
  const record = join(directory, "holder.record");
  const env = WIN ? { ...process.env, W1_FSGATE: JSON.stringify({ id: "holder", lockPath, statePath, rules: [], recordCopy: record }) } : process.env;
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", ...(WIN ? ["--import", GATES] : []), CHILD, JSON.stringify(spec)], { env, stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(directory, "holder.inside"))) { if (Date.now() > end) throw new Error("holder never got in"); await sleep(5); }
  const holderGeneration = JSON.parse(readFileSync(WIN ? record : lockPath, "utf8")).generation;
  // The trace.
  const t0 = performance.now(), log = [];
  const ev = (e) => log.push({ t: Math.round(performance.now() - t0), ...e });
  const real = { openSync: fs.openSync, linkSync: fs.linkSync, unlinkSync: fs.unlinkSync, renameSync: fs.renameSync, writeSync: fs.writeSync, closeSync: fs.closeSync };
  const genOf = (p) => /\.new-([0-9a-f]{32})$/.exec(String(p))?.[1] ?? /\.tmp-([0-9a-f]{32})$/.exec(String(p))?.[1];
  // The first attempt of a wait names who is waiting (the product frames of the stack).
  const whoOf = (prev) => prev?.ev === "lock-link-failed" || prev?.ev === "lock-create-failed" ? undefined : (new Error().stack ?? "").split("\n").filter((l) => /src\/(witness-session|owner|witness-state|store|witness-client)\.ts/.test(l)).slice(0, 6).map((l) => l.trim().replace(/^at /, "").replace(/\(?file:\/\/[^)]*\/src\//, "").replace(/\)$/, ""));
  // Windows: this process's lock descriptors (an exclusive create of the lock name), each with the generation it wrote.
  const lockFds = new Map();
  const exclusive = (flags) => typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0;
  fs.openSync = function (p, ...rest) {
    if (String(p).startsWith(lockPath + ".new-")) {
      const who = whoOf(log.at(-1));
      ev({ ev: "lock-try", generation: genOf(p), ...(who === undefined ? {} : { who }) });
    }
    if (WIN && String(p) === lockPath && exclusive(rest[0])) {
      const who = whoOf(log.at(-1));
      ev({ ev: "lock-try", ...(who === undefined ? {} : { who }) });
      let fd;
      try { fd = real.openSync.call(this, p, ...rest); }
      catch (error) { ev({ ev: "lock-create-failed", code: error.code, holderNow: "not read (Windows: the held lock has no sharing)" }); throw error; }
      lockFds.set(fd, undefined);
      return fd;
    }
    return real.openSync.call(this, p, ...rest);
  };
  fs.writeSync = function (fd, ...rest) {
    const r = real.writeSync.call(this, fd, ...rest);
    if (lockFds.has(fd) && lockFds.get(fd) === undefined && Buffer.isBuffer(rest[0])) {
      let g; try { g = JSON.parse(rest[0].toString("utf8")).generation; } catch { g = "unparsed"; }
      lockFds.set(fd, g);
      ev({ ev: "lock-created", generation: g });
    }
    return r;
  };
  fs.closeSync = function (fd, ...rest) {
    if (lockFds.has(fd)) { ev({ ev: "lock-release", generation: lockFds.get(fd) ?? "no record written" }); lockFds.delete(fd); }
    return real.closeSync.call(this, fd, ...rest);
  };
  fs.linkSync = function (from, to) {
    if (String(to) !== lockPath) return real.linkSync.call(this, from, to);
    try { const r = real.linkSync.call(this, from, to); ev({ ev: "lock-linked", generation: genOf(from) }); return r; }
    catch (error) { ev({ ev: "lock-link-failed", generation: genOf(from), code: error.code, holderNow: (() => { try { return JSON.parse(readFileSync(lockPath, "utf8")).generation === holderGeneration ? "the holder" : "another"; } catch { return "unreadable"; } })() }); throw error; }
  };
  fs.unlinkSync = function (p, ...rest) {
    if (String(p) === lockPath) { let g; try { g = JSON.parse(readFileSync(lockPath, "utf8")).generation; } catch { g = "unreadable"; } ev({ ev: "lock-release", generation: g }); }
    return real.unlinkSync.call(this, p, ...rest);
  };
  fs.renameSync = function (from, to, ...rest) {
    if (String(to) !== statePath) return real.renameSync.call(this, from, to, ...rest);
    let what = {};
    try { const doc = JSON.parse(readFileSync(from, "utf8")); what = { policy: doc.policy !== undefined, headRefused: Object.values(doc.witnesses ?? {}).filter((e) => e.headRefused !== undefined).length, pending: (doc.pending ?? []).length, witnesses: Object.keys(doc.witnesses ?? {}).length }; } catch { what = { unreadable: true }; }
    try { const r = real.renameSync.call(this, from, to, ...rest); ev({ ev: "replace", generation: genOf(from), ...what, result: "ok" }); return r; }
    catch (error) { ev({ ev: "replace", generation: genOf(from), ...what, result: error.code }); throw error; }
  };
  syncBuiltinESMExports();
  const restore = () => { Object.assign(fs, real); syncBuiltinESMExports(); };
  t.after(restore);
  const traced = async (input, init) => {
    const started = performance.now(), u = new URL(typeof input === "string" ? input : input.url);
    // Q3B_NO_KEEPALIVE=1 (a control for the cause): every request on its own connection.
    const sent = process.env.Q3B_NO_KEEPALIVE === "1" ? { ...init, headers: { ...(init?.headers ?? {}), connection: "close" } } : init;
    try { const r = await fetch(input, sent); ev({ ev: "http", method: init?.method ?? "GET", path: u.pathname, status: r.status, ms: Math.round(performance.now() - started) }); return r; }
    catch (error) { ev({ ev: "http", method: init?.method ?? "GET", path: u.pathname, error: String(error?.code ?? error?.name ?? error), cause: String(error?.cause?.code ?? error?.cause?.message ?? error?.cause ?? ""), message: String(error?.message ?? "").slice(0, 200), ms: Math.round(performance.now() - started) }); throw error; }
  };
  let owner, failure;
  ev({ ev: "create-start", holderGeneration });
  try {
    owner = await ownerApi.createLocalOwner(fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey, fetch: traced }], mode: "sync" } }));
  } catch (error) { failure = error; }
  ev({ ev: "create-end", code: failure?.code ?? "none" });
  restore();
  writeFileSync(go, "");
  await ended;
  owner?.close();
  const findings = (failure?.detail?.findings ?? []).map((f) => ({ step: f.step.slice(0, 60), code: f.code, reason: f.reason, cause: f.cause, message: String(f.message).slice(0, 400) }));
  const side = (() => { try { const d = readWitnessState(statePath); return { policy: d.policy !== undefined, headRefused: Object.values(d.witnesses).filter((e) => e.headRefused !== undefined).length }; } catch (e) { return { error: String(e) }; } })();
  const trace = { at: new Date().toISOString(), platform: process.platform, failureCode: failure?.code, failureMessage: String(failure?.message ?? "").slice(0, 600), findings, side, witnessRequests: w.state.requests, statements: w.state.statements.length, log };
  if (process.env.Q3B_TRACE_DIR) { mkdirSync(process.env.Q3B_TRACE_DIR, { recursive: true }); writeFileSync(join(process.env.Q3B_TRACE_DIR, `q3b-${Date.now()}-${process.pid}.json`), JSON.stringify(trace, null, 1)); }
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure));
  const steps = failure.detail.findings.map((f) => f.step).join(" | ");
  assert.match(steps, /witness delivery/, steps);
  assert.match(steps, /witness policy into the side file/, "the policy failure is not dropped: " + steps);
  const policy = failure.detail.findings.find((f) => /witness policy into the side file/.test(f.step));
  assert.deepEqual({ code: policy.code, reason: policy.reason }, { code: "STORE_BUSY", reason: "WITNESS_LOCK_LIVE" }, "the policy write was refused for the live holder: " + JSON.stringify(policy));
  // The trace: refused while the holder held the lock (POSIX: the link onto its name; Windows: the exclusive create), and never
  // took the lock or replaced the side file while the holder held it (the holder was released only after create-end).
  const during = log.slice(log.findIndex((e) => e.ev === "create-start"), log.findIndex((e) => e.ev === "create-end") + 1);
  assert.equal(during.at(-1)?.ev, "create-end", "guard: the trace spans the creation");
  const refused = WIN ? during.filter((e) => e.ev === "lock-create-failed" && ["EEXIST", "EBUSY", "EPERM", "EACCES"].includes(e.code))
    : during.filter((e) => e.ev === "lock-link-failed" && e.code === "EEXIST" && e.holderNow === "the holder");
  assert.ok(refused.length > 0, "this process's lock attempts were refused while the holder held it: " + JSON.stringify(during.slice(0, 12)));
  assert.deepEqual(during.filter((e) => e.ev === "lock-linked" || e.ev === "lock-created" || e.ev === "replace"), [], "this process never held the lock or replaced the side file meanwhile");
  assert.deepEqual(side, { policy: false, headRefused: 0 }, "the side file holds neither (the holder's unrelated update only)");
});
