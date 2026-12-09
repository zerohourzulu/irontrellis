// The reader race (the Coordinator's ruling after run-134; cli.test.mjs:509 under load): a reader that meets an
// unterminated last line while a LIVE writer holds the history's writer lock re-reads for a bounded time (2 s) and then
// reports STORE_BUSY naming the holder, never INVALID_HISTORY. With no live writer (no lock, a dead PID, another host),
// the behaviour is unchanged: INVALID_HISTORY "incomplete record" at once. Partial bytes are never parsed, nothing is
// truncated. The completion comes from a child process: this process's read blocks (synchronously) while it waits.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync, appendFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { LOCK_PID_NAMESPACE, READER_SETTLE_MS } = await import("../src/store.ts");

/** A history of a few events, its last line cut after 40 bytes (no newline), the rest kept to complete it later. */
async function tornHistory(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-race-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const h = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: h, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), witness: false });
  for (const id of ["a", "b", "c"]) await owner.createAgent({ id });
  owner.close();
  const lines = readFileSync(h, "utf8").split("\n").filter(Boolean);
  const last = lines.at(-1), complete = lines.length;
  // No pin: the inspecting reads below judge the file's bytes only (a pin would name the full head).
  try { unlinkSync(`${h}.head`); } catch { /* none */ }
  const prefix = `${lines.slice(0, -1).join("\n")}\n`;
  writeFileSync(h, prefix + last.slice(0, 40));
  return { dir, h, complete, rest: `${last.slice(40)}\n`, prefix, torn: prefix + last.slice(0, 40) };
}
const lock = (h, owner) => writeFileSync(`${h}.writer-lock`, JSON.stringify({ createdAt: Date.now(), ...owner }));
const liveLock = (h) => lock(h, { pid: process.pid, hostname: hostname(), pidNamespace: LOCK_PID_NAMESPACE });
const read = (h) => core.openHistoryStore(h, { inspect: true, witness: false }).state();
/** Completes the torn line from another process after `ms`. */
const completeLater = (h, rest, ms) => spawn(process.execPath, ["-e", `setTimeout(() => require("fs").appendFileSync(${JSON.stringify(h)}, ${JSON.stringify(rest)}), ${ms})`], { stdio: "ignore" });
const timed = (f) => { const start = performance.now(); try { return { value: f(), ms: performance.now() - start }; } catch (error) { return { error, ms: performance.now() - start }; } };

test("(a) a live writer's line completed after 200 ms: the read waits and succeeds", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const child = completeLater(s.h, s.rest, 200);
  t.after(() => child.kill());
  const r = timed(() => read(s.h));
  assert.equal(r.error, undefined, String(r.error));
  assert.equal(r.value.events.length, s.complete);
  assert.ok(r.ms >= 150 && r.ms < READER_SETTLE_MS, `waited ${r.ms.toFixed(0)} ms`);
});

test("(b) a live writer that never completes: STORE_BUSY naming the holder within the bound; the file is untouched", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const r = timed(() => read(s.h));
  assert.equal(r.error?.code, "STORE_BUSY", String(r.error));
  assert.equal(r.error.context?.reason ?? r.error.detail?.reason, "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.match(r.error.message, new RegExp(`pid ${process.pid}`));
  assert.ok(r.ms >= READER_SETTLE_MS - 50 && r.ms < READER_SETTLE_MS + 1500, `took ${r.ms.toFixed(0)} ms`);
  assert.equal(readFileSync(s.h, "utf8"), s.torn, "nothing was truncated or changed");
});

test("(c) no lock and a torn line: INVALID_HISTORY at once (unchanged behaviour, no repair)", async (t) => {
  const s = await tornHistory(t);
  const r = timed(() => read(s.h));
  assert.equal(r.error?.code, "INVALID_HISTORY", String(r.error));
  assert.match(r.error.message, /incomplete record/);
  assert.ok(r.ms < 1000, `took ${r.ms.toFixed(0)} ms`);
  assert.equal(readFileSync(s.h, "utf8"), s.torn);
});

test("(d) a lock whose PID is dead is no live writer: INVALID_HISTORY at once", async (t) => {
  const s = await tornHistory(t);
  lock(s.h, { pid: spawnSync(process.execPath, ["-e", ""]).pid, hostname: hostname(), pidNamespace: LOCK_PID_NAMESPACE });
  const r = timed(() => read(s.h));
  assert.equal(r.error?.code, "INVALID_HISTORY", String(r.error));
  assert.ok(r.ms < 1000, `took ${r.ms.toFixed(0)} ms`);
});

test("a lock from another host, or without a PID namespace, can't be judged live: INVALID_HISTORY at once (fails closed on shared volumes)", async (t) => {
  const s = await tornHistory(t);
  for (const owner of [{ pid: process.pid, hostname: `not-${hostname()}`, pidNamespace: LOCK_PID_NAMESPACE }, { pid: process.pid, hostname: hostname() }, {}]) {
    lock(s.h, owner);
    const r = timed(() => read(s.h));
    assert.equal(r.error?.code, "INVALID_HISTORY", `${JSON.stringify(owner)}: ${r.error}`);
    assert.ok(r.ms < 1000, `took ${r.ms.toFixed(0)} ms`);
  }
});

// The handoff (Astra's review of the first reader-race commit, control reader-handoff-incremental-01.mjs, SHA-256
// 52415c8b…, ported here with her ordering): the reader reads part of an append, then the writer completes the line and
// releases its lock, and only then does the reader check the lock. It finds no live writer; the file is complete, so the
// read must succeed (one fresh read decides), not report INVALID_HISTORY on the stale partial bytes.
const fs = (await import("node:fs")).default;
const { syncBuiltinESMExports } = await import("node:module");
/** A history whose last append (agent "after") is cut after 32 bytes, its pin naming the head before that append. */
async function handoffHistory(t) {
  // The real path: the store opens the resolved file (macOS's tmpdir is under a symlink), and the triggers match paths.
  const dir = fs.realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-handoff-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const h = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: h, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), witness: false });
  for (const id of ["a", "b"]) await owner.createAgent({ id });
  const prefix = readFileSync(h), pin = readFileSync(`${h}.head`);
  await owner.createAgent({ id: "after" });
  owner.close();
  const full = readFileSync(h);
  writeFileSync(h, prefix);
  writeFileSync(`${h}.head`, pin);
  return { h, full, tail: full.subarray(prefix.length) };
}
/**
 * Runs `f` with `fs.<name>` wrapped: the first call that `when(args)` selects runs, and then the writer finishes its line
 * and removes its lock (`before: true` does that before the call runs instead). Restores fs afterwards.
 */
function withHandoff(s, name, when, f, { before = false } = {}) {
  const original = fs[name];
  let handed = false;
  const handoff = () => { handed = true; appendFileSync(s.h, s.tail.subarray(32)); unlinkSync(`${s.h}.writer-lock`); };
  fs[name] = function (...args) {
    const pick = !handed && when(args);
    if (pick && before) handoff();
    const result = original.apply(fs, args);
    if (pick && !before) handoff();
    return result;
  };
  syncBuiltinESMExports();
  try { return { ...timed(f), handed: () => handed }; } finally { fs[name] = original; syncBuiltinESMExports(); }
}

test("handoff, incremental path (Astra's control): the writer completes and unlocks after the partial read; the read succeeds", async (t) => {
  const s = await handoffHistory(t);
  const reader = core.openHistoryStore(s.h, { inspect: true, witness: false });
  t.after(() => reader.close());
  const before = reader.state().events.length;
  liveLock(s.h);
  appendFileSync(s.h, s.tail.subarray(0, 32));
  // Her trigger: the first readSync of the history from inside completeTail. Descriptors are matched by the opens seen
  // (no /proc on every platform).
  const historyFds = new Set();
  const originalOpen = fs.openSync;
  fs.openSync = function (path, ...rest) { const fd = originalOpen.call(fs, path, ...rest); if (path === s.h) historyFds.add(fd); return fd; };
  let r;
  try {
    r = withHandoff(s, "readSync", ([fd]) => historyFds.has(fd) && new Error().stack.includes("completeTail"), () => reader.state());
  } finally { fs.openSync = originalOpen; syncBuiltinESMExports(); }
  assert.equal(r.handed(), true, "the handoff ran during the reader's read");
  assert.ok(readFileSync(s.h).equals(s.full));
  assert.equal(r.error, undefined, String(r.error));
  assert.equal(r.value.events.length, before + 1);
  assert.equal(r.value.events.at(-1).data.agentId, "after");
});

for (const path of ["incremental", "full"]) {
  test(`handoff at the lock check, ${path} path: no lock left and a complete file, so the read succeeds`, async (t) => {
    const s = await handoffHistory(t);
    let reader;
    if (path === "incremental") {
      reader = core.openHistoryStore(s.h, { inspect: true, witness: false });
      t.after(() => reader.close());
      reader.state();
    }
    liveLock(s.h);
    appendFileSync(s.h, s.tail.subarray(0, 32));
    // The writer finishes and unlocks just as the reader opens the lock file to judge it after a partial read (the
    // liveness check, not any earlier open of the lock): the check finds no lock.
    const r = withHandoff(s, "openSync", ([p]) => p === `${s.h}.writer-lock` && new Error().stack.includes("liveWriterOf"), () => (reader ?? core.openHistoryStore(s.h, { inspect: true, witness: false })).state(), { before: true });
    assert.equal(r.handed(), true, "the reader checked the lock");
    assert.equal(r.error, undefined, String(r.error));
    assert.equal(r.value.events.at(-1).data.agentId, "after");
    assert.ok(r.ms < 1000, `took ${r.ms.toFixed(0)} ms`);
  });
}

// The new writer in the gap (the residual case Astra and the Builder both noted after the handoff fix; the Coordinator's
// ruling): writer 1 finishes and unlocks before the reader's lock check, then writer 2 takes the lock and writes part
// of its line before the reader's fresh read. The fresh read is torn again; the reader must check the lock once more
// and wait for writer 2 (it completes the read, or reports STORE_BUSY), not report INVALID_HISTORY.
/** A history with two appends after the pinned prefix: writer 1's line ("after1") and writer 2's ("after2"). */
async function twoWriterHistory(t) {
  const dir = fs.realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-gap-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const h = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: h, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), witness: false });
  for (const id of ["a", "b"]) await owner.createAgent({ id });
  const prefix = readFileSync(h), pin = readFileSync(`${h}.head`);
  await owner.createAgent({ id: "after1" });
  const middle = readFileSync(h).length;
  await owner.createAgent({ id: "after2" });
  owner.close();
  const full = readFileSync(h);
  writeFileSync(h, prefix);
  writeFileSync(`${h}.head`, pin);
  return { h, full, line1: full.subarray(prefix.length, middle), line2: full.subarray(middle) };
}
/**
 * Runs `f` (a read that starts on writer 1's partial line under a live lock) with the gap injected through fs.openSync
 * and fs.statSync: at the reader's lock check, writer 1 completes and unlocks; at the reader's next stat or open of the
 * history from inside completeTail (the fresh read: the incremental path stats the file first, the full path opens it),
 * writer 2 takes the lock and writes 32 bytes, and completes after `completeAfterMs` from a child process (never, when
 * undefined).
 */
function withNewWriterInGap(s, f, completeAfterMs) {
  const originals = { openSync: fs.openSync, statSync: fs.statSync };
  const lockPath = `${s.h}.writer-lock`;
  let stage = 0, busy = false, child;
  const inject = (path) => {
    if (!busy && stage < 2 && new Error().stack.includes("completeTail")) {
      busy = true;
      try {
        if (stage === 0 && path === lockPath) { appendFileSync(s.h, s.line1.subarray(32)); unlinkSync(lockPath); stage = 1; }
        else if (stage === 1 && path === s.h) {
          liveLock(s.h);
          appendFileSync(s.h, s.line2.subarray(0, 32));
          if (completeAfterMs !== undefined) child = completeLater(s.h, s.line2.subarray(32).toString("utf8"), completeAfterMs);
          stage = 2;
        }
      } finally { busy = false; }
    }
  };
  for (const name of Object.keys(originals)) fs[name] = function (path, ...rest) { inject(path); return originals[name].call(fs, path, ...rest); };
  syncBuiltinESMExports();
  try { return { ...timed(f), stage: () => stage, child: () => child }; } finally { Object.assign(fs, originals); syncBuiltinESMExports(); }
}

for (const path of ["incremental", "full"]) {
  test(`a new writer in the gap, ${path} path: the reader re-checks the lock and waits for it; the read succeeds`, async (t) => {
    const s = await twoWriterHistory(t);
    let reader;
    if (path === "incremental") {
      reader = core.openHistoryStore(s.h, { inspect: true, witness: false });
      t.after(() => reader.close());
      reader.state();
    }
    liveLock(s.h);
    appendFileSync(s.h, s.line1.subarray(0, 32));
    const r = withNewWriterInGap(s, () => (reader ?? core.openHistoryStore(s.h, { inspect: true, witness: false })).state(), 200);
    t.after(() => r.child()?.kill());
    assert.equal(r.stage(), 2, "both writers were injected");
    assert.equal(r.error, undefined, String(r.error));
    assert.equal(r.value.events.at(-1).data.agentId, "after2");
    assert.ok(r.ms >= 150 && r.ms < READER_SETTLE_MS, `waited ${r.ms.toFixed(0)} ms`);
    assert.ok(readFileSync(s.h).equals(s.full));
  });
}

test("a new writer in the gap that never completes: STORE_BUSY naming it within the bound (incremental path)", async (t) => {
  const s = await twoWriterHistory(t);
  const reader = core.openHistoryStore(s.h, { inspect: true, witness: false });
  t.after(() => reader.close());
  reader.state();
  liveLock(s.h);
  appendFileSync(s.h, s.line1.subarray(0, 32));
  const r = withNewWriterInGap(s, () => reader.state(), undefined);
  assert.equal(r.stage(), 2, "both writers were injected");
  assert.equal(r.error?.code, "STORE_BUSY", String(r.error));
  assert.equal(r.error.context?.reason ?? r.error.detail?.reason, "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.ok(r.ms >= READER_SETTLE_MS - 50 && r.ms < READER_SETTLE_MS + 1500, `took ${r.ms.toFixed(0)} ms`);
});

test("a torn line with no writer is still INVALID_HISTORY at once after the fresh read, on both paths", async (t) => {
  const s = await handoffHistory(t);
  const reader = core.openHistoryStore(s.h, { inspect: true, witness: false });
  t.after(() => reader.close());
  reader.state();
  appendFileSync(s.h, s.tail.subarray(0, 32));
  for (const read of [() => reader.state(), () => core.openHistoryStore(s.h, { inspect: true, witness: false }).state()]) {
    const r = timed(read);
    assert.equal(r.error?.code, "INVALID_HISTORY", String(r.error));
    assert.ok(r.ms < 1000, `took ${r.ms.toFixed(0)} ms`);
  }
  assert.ok(readFileSync(s.h).equals(Buffer.concat([s.full.subarray(0, s.full.length - s.tail.length), s.tail.subarray(0, 32)])), "nothing was changed");
});

test("the incremental path: an open store that meets another writer's half-written append waits for it (live lock) and reads it", async (t) => {
  const s = await tornHistory(t);
  writeFileSync(s.h, s.prefix); // complete, one record short
  const store = core.openHistoryStore(s.h, { inspect: true, witness: false });
  t.after(() => store.close());
  assert.equal(store.state().events.length, s.complete - 1);
  appendFileSync(s.h, s.torn.slice(s.prefix.length));
  liveLock(s.h);
  const child = completeLater(s.h, s.rest, 200);
  t.after(() => child.kill());
  const r = timed(() => store.state());
  assert.equal(r.error, undefined, String(r.error));
  assert.equal(r.value.events.length, s.complete);
});
