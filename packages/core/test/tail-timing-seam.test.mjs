// STEP-1 M7, design r4 section 4 (Astra 20261214T151704Z, option 2): the time a measured end spends in Core's read of an
// unfinished last record. store.ts completeTail (every read, the decision to wait or not, each sleep and wake, through its
// return or throw) reports one record per call to the test seam TAIL_TIMING, which is OFF by default: in the published
// module (dist/seams-inert.js) it is frozen and empty, so no environment variable or setting can turn it on; under the test
// condition it records only when a test sets it (setTailTimingForTests) or a measurement sets IRONTRELLIS_TEST_TAIL_TIMING to
// a folder (each process then writes tail-<pid>.json at exit, with no calls where completeTail was never reached).
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import * as seams from "#test-seams";

const core = await import("../src/index.ts");
const store = await import("../src/store.ts");
const { LOCK_PID_NAMESPACE, READER_SETTLE_MS } = store;
const CORE = resolve(dirname(fileURLToPath(import.meta.url)), "..");

async function tornHistory(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-tailt-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const h = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: h, domain: core.createLocalDomain(), owner: "o", controller: "o", now: () => Date.now(), witness: false });
  for (const id of ["a", "b", "c"]) await owner.createAgent({ id });
  owner.close();
  const lines = readFileSync(h, "utf8").split("\n").filter(Boolean);
  const last = lines.at(-1);
  try { unlinkSync(`${h}.head`); } catch { /* none */ }
  const prefix = `${lines.slice(0, -1).join("\n")}\n`;
  writeFileSync(h, prefix + last.slice(0, 40));
  return { dir, h, rest: `${last.slice(40)}\n`, whole: prefix + last + "\n" };
}
const liveLock = (h) => writeFileSync(`${h}.writer-lock`, JSON.stringify({ createdAt: Date.now(), pid: process.pid, hostname: hostname(), pidNamespace: LOCK_PID_NAMESPACE }));
const read = (h, extra = {}) => core.openHistoryStore(h, { inspect: true, witness: false, ...extra }).state();
/** Every completeTail record while f runs. */
function recorded(f) {
  assert.equal(typeof seams.setTailTimingForTests, "function", "the live seams have no TAIL_TIMING setter (red before the seam)");
  const calls = [];
  seams.setTailTimingForTests((r) => calls.push(r));
  let error;
  try { f(); } catch (e) { error = e; } finally { seams.setTailTimingForTests(undefined); }
  return { calls, error };
}
/**
 * The path a completeTail record names: the history's canonical path (store.ts canonicalizes it), compared with realpathSync of
 * the name the test used while the file is there; a folder alias such as macOS's /var for /private/var does not change it
 * (Astra, Mac G6 m24f; the same class as rc.3.2's RW3 fix).
 */
const expectPath = (c, h) => { assert.ok(existsSync(h), `TAIL_TIMING: the history is there to resolve: ${h}`); assert.equal(c.path, realpathSync(h), "TAIL_TIMING: the record names the history by its canonical path"); };
const ordered = (c) => assert.ok(typeof c.startedAt === "number" && typeof c.endedAt === "number" && c.startedAt <= c.endedAt, JSON.stringify(c));

test("TAIL_TIMING: a complete history: every completeTail call returns at once, one read, no decision to wait, no wake", async (t) => {
  const s = await tornHistory(t);
  writeFileSync(s.h, s.whole);
  const { calls, error } = recorded(() => read(s.h));
  assert.equal(error, undefined);
  assert.ok(calls.length >= 1, "completeTail was reached");
  for (const c of calls) { ordered(c); assert.equal(c.outcome, "returned"); assert.equal(c.terminated, true); assert.equal(c.reads, 1); assert.equal(c.decision, null); assert.deepEqual(c.wakes, []); expectPath(c, s.h); }
});

test("TAIL_TIMING: a history named through a folder alias (a symbolic link, as macOS's /var for /private/var): each record names the history by its canonical path", { skip: process.platform === "win32" ? "symbolic links to folders need a privilege on Windows" : false }, async (t) => {
  const s = await tornHistory(t);
  writeFileSync(s.h, s.whole);
  const alias = `${s.dir}-alias`;
  symlinkSync(s.dir, alias, "dir");
  t.after(() => rmSync(alias, { force: true }));
  const named = join(alias, "history.jsonl");
  const { calls, error } = recorded(() => read(named));
  assert.equal(error, undefined);
  assert.ok(calls.length >= 1, "completeTail was reached");
  for (const c of calls) { ordered(c); assert.equal(c.outcome, "returned"); expectPath(c, named); }
});

test("TAIL_TIMING: an unfinished last record and a live writer that never completes: the decision to wait, each sleep and wake, and the throw (STORE_BUSY INCOMPLETE_TAIL_LIVE_WRITER) after Core's settle", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const { calls, error } = recorded(() => read(s.h));
  assert.equal(error?.code, "STORE_BUSY", String(error));
  const c = calls.at(-1);
  ordered(c);
  assert.equal(c.outcome, "threw");
  assert.equal(c.code, "STORE_BUSY");
  assert.equal(c.reason, "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.equal(c.decision?.kind, "wait");
  assert.ok(c.decision.at >= c.startedAt && c.decision.at <= c.endedAt, JSON.stringify(c.decision));
  assert.ok(c.wakes.length >= 2 && c.wakes.every((w) => w.sleptAt <= w.wokeAt && w.sleptAt >= c.decision.at), JSON.stringify(c.wakes.slice(0, 3)));
  assert.ok(c.reads >= 2, "it read again after each wake");
  assert.ok(c.endedAt - c.startedAt >= READER_SETTLE_MS - 50, "the interval covers the settle: " + (c.endedAt - c.startedAt));
});

test("TAIL_TIMING: a live writer that completes its line 300 ms later: waited, then returned complete", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const child = spawn(process.execPath, ["-e", `setTimeout(() => require("fs").appendFileSync(${JSON.stringify(s.h)}, ${JSON.stringify(s.rest)}), 300)`], { stdio: "ignore" });
  t.after(() => child.kill());
  const { calls, error } = recorded(() => read(s.h));
  assert.equal(error, undefined, String(error));
  const c = calls.find((x) => x.decision !== null);
  assert.ok(c !== undefined, "one call decided to wait: " + JSON.stringify(calls));
  assert.equal(c.outcome, "returned");
  assert.equal(c.terminated, true);
  assert.equal(c.decision.kind, "wait");
  assert.ok(c.wakes.length >= 1 && c.endedAt - c.startedAt >= 250 && c.endedAt - c.startedAt < READER_SETTLE_MS, JSON.stringify({ ms: c.endedAt - c.startedAt, wakes: c.wakes.length }));
});

test("TAIL_TIMING: the prompt option (L17): the decision not to wait, no sleep, and the throw at once", async (t) => {
  const s = await tornHistory(t);
  liveLock(s.h);
  const { calls, error } = recorded(() => read(s.h, { promptBusyOnLiveIncompleteTail: true }));
  assert.equal(error?.code, "STORE_BUSY");
  const c = calls.at(-1);
  assert.equal(c.outcome, "threw");
  assert.equal(c.reason, "INCOMPLETE_TAIL_LIVE_WRITER");
  assert.equal(c.decision?.kind, "prompt-busy");
  assert.deepEqual(c.wakes, []);
  assert.equal(c.prompt, true);
});

test("TAIL_TIMING: with no callback set, completeTail records nothing and behaves as before", async (t) => {
  const s = await tornHistory(t);
  writeFileSync(s.h, s.whole);
  assert.equal(seams.TAIL_TIMING?.tail, undefined, "no callback is set by default under the test condition");
  assert.equal(read(s.h).events.length > 0, true);
});

/** A child that opens the history (or not) with the measurement's folder set; with or without the test condition. */
function child(t, s, { condition, open }) {
  const out = tracked(mkdtempSync(join(tmpdir(), "irontrellis-tailo-")));
  t.after(() => rmSync(out, { recursive: true, force: true }));
  // The module is imported by its file URL (a Windows path such as C:\... is not a module specifier: ERR_UNSUPPORTED_ESM_URL_SCHEME); the history stays a filesystem path.
  const coreUrl = pathToFileURL(join(CORE, "dist", "index.js")).href;
  const code = open ? `const c = await import(${JSON.stringify(coreUrl)}); c.openHistoryStore(${JSON.stringify(s.h)}, { inspect: true, witness: false }).state();` : `await import(${JSON.stringify(coreUrl)});`;
  const env = { ...process.env, IRONTRELLIS_TEST_TAIL_TIMING: out, NODE_OPTIONS: condition ? "--conditions=irontrellis-test" : "" };
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", code], { env, encoding: "utf8", timeout: 60_000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  return readdirSync(out).filter((n) => /^tail-\d+\.json$/.test(n)).map((n) => JSON.parse(readFileSync(join(out, n), "utf8")));
}

test("TAIL_TIMING: a measurement (the test condition and IRONTRELLIS_TEST_TAIL_TIMING): a process that read the history writes its calls; one that never reached completeTail writes an empty list (never reached, not missing)", async (t) => {
  const s = await tornHistory(t);
  writeFileSync(s.h, s.whole);
  const reached = child(t, s, { condition: true, open: true });
  assert.equal(reached.length, 1, "one file per process");
  assert.equal(reached[0].enabled, true);
  assert.ok(reached[0].calls.length >= 1 && reached[0].calls.every((c) => c.outcome === "returned"), JSON.stringify(reached[0]).slice(0, 300));
  assert.equal(typeof reached[0].timeOrigin, "number");
  const never = child(t, s, { condition: true, open: false });
  assert.equal(never.length, 1);
  assert.deepEqual(never[0].calls, [], "never reached: an empty list");
});

test("TAIL_TIMING: the shipped default (no test condition): the published seam is frozen and empty, and IRONTRELLIS_TEST_TAIL_TIMING turns nothing on", async (t) => {
  const inert = await import(pathToFileURL(join(CORE, "dist", "seams-inert.js")).href);
  assert.ok(inert.TAIL_TIMING !== undefined, "dist/seams-inert.js exports TAIL_TIMING");
  assert.ok(Object.isFrozen(inert.TAIL_TIMING) && Reflect.ownKeys(inert.TAIL_TIMING).length === 0 && Object.getPrototypeOf(inert.TAIL_TIMING) === null, "frozen, empty, null-prototype");
  const s = await tornHistory(t);
  writeFileSync(s.h, s.whole);
  assert.deepEqual(child(t, s, { condition: false, open: true }), [], "no file: the variable has no effect without the test condition");
});
