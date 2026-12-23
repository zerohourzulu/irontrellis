// STEP-1-DESIGN-05-r4 L17 (MR-529; Astra 20261213T201229Z, design PASS 20261213T-design05-r4-review-01): one option of the
// store's open, off unless set to true, that takes Core's wait for an unfinished last record away: when a read sees an
// unfinished last record AND Core's own test names a live writer, it gives STORE_BUSY {reason INCOMPLETE_TAIL_LIVE_WRITER}
// at once (no sleep, no further read). Everything else of the reader race stays (reader-race.test.mjs): a complete record
// is read as always (a lock or a mark alone is no busy answer); a writer that completes before the lock look is caught by
// the one fresh read; a still-unfinished fresh read gets its second look at the lock; no live writer is today's torn line,
// at once. S61 (red first, Core part) and S62 (1), (2), (3), (6), and the deliberate true (Astra's implementation boundary).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync, existsSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const store = await import("../src/store.ts");
const { openHistoryBoundLocalOwner } = await import("../src/owner.ts");
const { LOCK_PID_NAMESPACE, READER_SETTLE_MS } = store;
const OPTION = "promptBusyOnLiveIncompleteTail";

/** A history of a few events, its last line cut after 40 bytes (no newline), as reader-race.test.mjs makes it. */
async function tornHistory(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-l17-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const h = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: h, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), witness: false });
  for (const id of ["a", "b", "c"]) await owner.createAgent({ id });
  owner.close();
  const lines = readFileSync(h, "utf8").split("\n").filter(Boolean);
  const last = lines.at(-1), complete = lines.length;
  try { unlinkSync(`${h}.head`); } catch { /* none */ }
  const prefix = `${lines.slice(0, -1).join("\n")}\n`;
  writeFileSync(h, prefix + last.slice(0, 40));
  return { dir, h, complete, rest: `${last.slice(40)}\n`, prefix, whole: prefix + last + "\n", torn: prefix + last.slice(0, 40) };
}
const lock = (h, owner) => writeFileSync(`${h}.writer-lock`, JSON.stringify({ createdAt: Date.now(), ...owner }));
const liveLock = (h) => lock(h, { pid: process.pid, hostname: hostname(), pidNamespace: LOCK_PID_NAMESPACE });
const unlock = (h) => { try { unlinkSync(`${h}.writer-lock`); } catch { /* none */ } };
const read = (h, extra = {}) => core.openHistoryStore(h, { inspect: true, witness: false, ...extra }).state();
const timed = (f) => { const start = performance.now(); try { return { value: f(), ms: performance.now() - start }; } catch (error) { return { error, ms: performance.now() - start }; } };
const reasonOf = (e) => e?.context?.reason ?? e?.detail?.reason;
const completeLater = (h, rest, ms) => spawn(process.execPath, ["-e", `setTimeout(() => require("fs").appendFileSync(${JSON.stringify(h)}, ${JSON.stringify(rest)}), ${ms})`], { stdio: "ignore" });

test("S61 (Core, red first): the option set, an unfinished last record and a live writer: STORE_BUSY INCOMPLETE_TAIL_LIVE_WRITER at once, no text names 2 s, the file unchanged", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const r = timed(() => read(s.h, { [OPTION]: true }));
  assert.equal(r.error?.code, "STORE_BUSY", String(r.error));
  assert.equal(reasonOf(r.error), "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.match(r.error.message, new RegExp(`pid ${process.pid}`));
  assert.ok(r.ms < 500, `answered after ${r.ms.toFixed(0)} ms (L17: no wait; today Core waits ${READER_SETTLE_MS} ms)`);
  assert.doesNotMatch(r.error.message, /\b2 s\b|within \d/, "L17: where nothing was waited for, the text names no wait");
  assert.equal(readFileSync(s.h, "utf8"), s.torn, "nothing was truncated or changed");
});

test("S61 (Core): the option set, a live writer that completes its line 300 ms later: still the prompt busy answer (no read after the one that saw the unfinished record and the live writer together)", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const child = completeLater(s.h, s.rest, 300);
  t.after(() => child.kill());
  const r = timed(() => read(s.h, { [OPTION]: true }));
  assert.equal(r.error?.code, "STORE_BUSY", String(r.error));
  assert.ok(r.ms < 300, `answered after ${r.ms.toFixed(0)} ms`);
});

test("S62 (6): without the option (absent, false, or any value that is not true) Core keeps its wait, as today", async (t) => {
  for (const extra of [{}, { [OPTION]: false }, { [OPTION]: "true" }, { [OPTION]: 1 }]) {
    const s = await tornHistory(t);
    liveLock(s.h);
    const r = timed(() => read(s.h, extra));
    assert.equal(r.error?.code, "STORE_BUSY", `${JSON.stringify(extra)}: ${r.error}`);
    assert.ok(r.ms >= READER_SETTLE_MS - 50, `${JSON.stringify(extra)}: answered after ${r.ms.toFixed(0)} ms: the wait is only taken away by a deliberate true`);
  }
});

test("S62 (1): the option set, a complete last record with a live writer's lock (before its first byte): read and validated as always, no busy answer", async (t) => {
  const s = await tornHistory(t);
  writeFileSync(s.h, s.whole);
  liveLock(s.h);
  const r = timed(() => read(s.h, { [OPTION]: true }));
  assert.equal(r.error, undefined, String(r.error));
  assert.equal(r.value.events.length, s.complete);
});

test("S62 (3): the option set, an unfinished last record with no live writer (no lock, a dead pid, another host, another namespace, an unreadable lock): today's outcome at once (INVALID_HISTORY, incomplete record)", async (t) => {
  const cases = {
    "no lock": () => {},
    "a dead pid": (h) => lock(h, { pid: spawnSync(process.execPath, ["-e", ""]).pid, hostname: hostname(), pidNamespace: LOCK_PID_NAMESPACE }),
    "another host": (h) => lock(h, { pid: process.pid, hostname: "another-host.invalid", pidNamespace: LOCK_PID_NAMESPACE }),
    "no namespace": (h) => lock(h, { pid: process.pid, hostname: hostname() }),
    "an unreadable lock": (h) => writeFileSync(`${h}.writer-lock`, "{ not json"),
  };
  for (const [name, plant] of Object.entries(cases)) {
    const s = await tornHistory(t);
    plant(s.h);
    const r = timed(() => read(s.h, { [OPTION]: true }));
    assert.equal(r.error?.code, "INVALID_HISTORY", `${name}: ${r.error}`);
    assert.match(r.error.message, /incomplete record/, name);
    assert.ok(r.ms < 1000, `${name}: ${r.ms.toFixed(0)} ms`);
    assert.equal(readFileSync(s.h, "utf8"), s.torn, `${name}: unchanged`);
  }
});

// The read order of L17, with a scripted read (completeTail is internal; the store passes it its own read).
const scripted = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-l17-ct-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "history.jsonl");
};
const TORN = Buffer.from('{"a":1}\n{"b":'), WHOLE = Buffer.from('{"a":1}\n{"b":2}\n');

test("S62 (2), the order of L17's read: incomplete bytes and then a live writer give the prompt busy answer even if the last byte has since arrived; one read only", (t) => {
  assert.equal(typeof store.completeTail, "function", "completeTail is not exported (RED before L17)");
  const h = scripted(t);
  liveLock(h);
  let reads = 0;
  const r = timed(() => store.completeTail(h, () => (reads++ === 0 ? TORN : WHOLE), false, true));
  assert.equal(r.error?.code, "STORE_BUSY", String(r.error));
  assert.equal(reasonOf(r.error), "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.equal(reads, 1, "no read after the one that saw the unfinished record and the live writer together");
  // Without the option: Core reads again (and here finds the line complete).
  reads = 0;
  const ordinary = store.completeTail(h, () => (reads++ === 0 ? TORN : WHOLE), false, false);
  assert.deepEqual(ordinary, WHOLE);
  assert.ok(reads >= 2);
});

test("S62 (2): a writer that completed its line between Core's read and its look at the lock (no live writer at the look): the one fresh read catches it; normal", (t) => {
  assert.equal(typeof store.completeTail, "function", "completeTail is not exported (RED before L17)");
  const h = scripted(t);
  unlock(h);
  let reads = 0;
  const bytes = store.completeTail(h, () => (reads++ === 0 ? TORN : WHOLE), false, true);
  assert.deepEqual(bytes, WHOLE, "the fresh read for a write that has just completed stays");
  assert.equal(reads, 2);
});

test("S62 (2): a still-unfinished fresh read keeps its second look at the lock: a writer that started in between gives the prompt busy answer", (t) => {
  assert.equal(typeof store.completeTail, "function", "completeTail is not exported (RED before L17)");
  const h = scripted(t);
  unlock(h);
  let reads = 0;
  const r = timed(() => store.completeTail(h, () => { reads += 1; if (reads === 2) liveLock(h); return TORN; }, false, true));
  assert.equal(r.error?.code, "STORE_BUSY", String(r.error));
  assert.equal(reads, 2, "the first read, the fresh read; then the second look at the lock found a live writer: no further read");
  assert.ok(r.ms < 300, `${r.ms.toFixed(0)} ms`);
  unlock(h);
});

test("S62 (2): this store's own lock (a pooled revalidation inside it) is treated as today: the bytes are returned to be judged as torn, the option changes nothing", (t) => {
  assert.equal(typeof store.completeTail, "function", "completeTail is not exported (RED before L17)");
  const h = scripted(t);
  liveLock(h);
  const bytes = store.completeTail(h, () => TORN, true, true);
  assert.deepEqual(bytes, TORN);
  unlock(h);
});

/** A history of a few events with its pin kept (an ordinary, pinned format-2 history), no lock. */
async function pinnedHistory(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-l17-pin-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const h = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: h, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), witness: false });
  for (const id of ["a", "b", "c"]) await owner.createAgent({ id });
  owner.close();
  return { dir, h };
}
const ownerBase = (h) => ({ historyFile: h, owner: "o", controller: "o", now: () => Date.now(), purpose: "enforce", enforceFromReadOnlyHistory: false, onWarning: () => {} });
/** The outcome of an owner open: the error's code and reason, or the witness status it reports. */
const openOutcome = (h, extra) => {
  try { const o = openHistoryBoundLocalOwner({ ...ownerBase(h), ...extra }); try { return { opened: true, witness: JSON.stringify(o.witnessStatus() ?? null) }; } finally { o.close?.(); } }
  catch (error) { return { code: error?.code, reason: reasonOf(error) ?? null }; }
};

test("S62 (4): with the option set, a pin that shows a rollback is refused as today (ROLLBACK_DETECTED), and the witnesses are judged as today (the same outcome with and without the option)", async (t) => {
  // A rollback: the pin names a head the file no longer reaches (the last complete line taken away).
  const r = await pinnedHistory(t);
  const lines = readFileSync(r.h, "utf8").split("\n").filter(Boolean);
  writeFileSync(r.h, lines.slice(0, -1).join("\n") + "\n");
  const rolledOn = openOutcome(r.h, { [OPTION]: true }), rolledOff = openOutcome(r.h, {});
  assert.equal(rolledOn.code, "ROLLBACK_DETECTED", JSON.stringify(rolledOn));
  assert.deepEqual(rolledOn, rolledOff, "a rollback: the same outcome with and without the option");
  // The witnesses: no witness file, and a planted witness file that cannot be read: the same outcome either way.
  const w = await pinnedHistory(t);
  assert.deepEqual(openOutcome(w.h, { [OPTION]: true }), openOutcome(w.h, {}), "no witness file: the same witness status");
  writeFileSync(`${w.h}.witness.json`, "{ not json");
  const wOn = openOutcome(w.h, { [OPTION]: true }), wOff = openOutcome(w.h, {});
  assert.deepEqual(wOn, wOff, `a witness file that cannot be read: the same outcome (${JSON.stringify(wOn)})`);
});

test("L17 through the owner's open (openHistoryBoundLocalOwner): the key is in its closed list, a deliberate true is required, and it reaches the store", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const base = { historyFile: s.h, owner: "o", controller: "o", now: () => Date.now(), purpose: "enforce", enforceFromReadOnlyHistory: false, onWarning: () => {} };
  for (const bad of ["true", 1, null]) {
    const r = timed(() => openHistoryBoundLocalOwner({ ...base, [OPTION]: bad }));
    assert.notEqual(r.error?.code, "STORE_BUSY", `${JSON.stringify(bad)} is not a deliberate true: refused as an input, not read`);
    assert.ok(r.error !== undefined && r.ms < 1000, `${JSON.stringify(bad)}: refused at once (${r.error})`);
  }
  const fast = timed(() => openHistoryBoundLocalOwner({ ...base, [OPTION]: true }));
  assert.equal(fast.error?.code, "STORE_BUSY", String(fast.error));
  assert.equal(reasonOf(fast.error), "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.ok(fast.ms < 500, `${fast.ms.toFixed(0)} ms`);
  const slow = timed(() => openHistoryBoundLocalOwner(base));
  assert.equal(slow.error?.code, "STORE_BUSY", String(slow.error));
  assert.ok(slow.ms >= READER_SETTLE_MS - 50, `without the key Core waits as today: ${slow.ms.toFixed(0)} ms`);
});
