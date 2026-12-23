// A writer that crashed left its lock on the history: the hook's next refusal reclaims it at once (the lock names a dead
// PID on this host in this PID namespace) and the refusal is recorded. Before, the lock counted as live for 60 s and the
// refusal was dropped (the call was still refused, but nothing recorded it).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { derivedId, openHistoryStore, REFUSAL_SPOOL_VERSION } from "@ramex-labs/irontrellis";
import { createHash } from "node:crypto";
import { withLockFile, pidNamespaceJudgeable } from "../dist/paths.js";
import { tracked } from "./support/tmp.mjs";
import { hookCalls } from "./support/hook-settle.mjs"; import { LINUX_ACCOUNT_SKIP, withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
import { macHookProject } from "./support/mac-account.mjs";

// Item 17 step 1 (STEP-1-DESIGN-02 section 6): the race-safe wait; each hook call below waits until its processes have ended.
const CALLS = hookCalls();
// MR-586 A2 (TMP-LEFTOVERS "hook-calls-*/ (1 entry: proc)"; this file left it): settleSync(pid) waits for the processes of one
// call by their recorded parent ids. A process the front starts as it leaves (the short helper of L10) reads its parent after
// the front has gone, so its recorded parent is not the call's, and the wait returns while it still runs. When a test ended
// early (a refused SessionStart), this file's folder was removed under that process, and the next process it started made
// <folder>/proc again (the preload's mkdir), which the temp-folder guard then found. Each test that runs the hook now ends
// with the wait for EVERY process seen in the folder (CALLS.settle, bounded and named), before its own folders are removed.
const afterCalls = (t, ...dirs) => t.after(async () => { await CALLS.settle(); for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
// What the core and the hook record: the /proc/self/ns/pid link on Linux, none:darwin / none:win32 on macOS and Windows,
// else unknown:<platform> (never absent). Only a known value lets a PID be judged.
const ours = process.platform === "darwin" || process.platform === "win32" ? `none:${process.platform}`
  : process.platform !== "linux" ? `unknown:${process.platform}`
  : (() => { try { return readlinkSync("/proc/self/ns/pid"); } catch { return "unknown:linux"; } })();
const oursKnown = /^pid:\[\d+\]$/.test(ours) || ours === "none:darwin" || ours === "none:win32";

function project(t) {
  // MR-586 C: on macOS the project has its own test account (support/mac-account.mjs macHookProject: init and the publishing run there, bound to it); elsewhere the setup is what it was.
  const mac = macHookProject({ prefix: "irontrellis-lock-", bin: BIN, init: ["init", "--agent", "claude-code", "--allow", "write-file", "--json"] });
  const home = mac?.home ?? tracked(mkdtempSync(join(tmpdir(), "irontrellis-lock-home-")));
  const dir = mac?.dir ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-lock-proj-"))));
  afterCalls(t, ...(mac ? [mac.root] : [home, dir]));
  const env = CALLS.env(mac?.env ?? { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home });
  const run = (args, stdin = "") => { const r = noHang(spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input: stdin, encoding: "utf8", env, timeout: HANG_MS }), "irontrellis-hook " + args.join(" ")); CALLS.settleSync(r.pid); return r; };
  if (!mac) assert.equal(run(["init", "--agent", "claude-code", "--allow", "write-file", "--json"]).status, 0);
  const { history, agentId } = JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8"));
  const base = { session_id: "cc-1", transcript_path: `${dir}/.claude/t.jsonl`, cwd: dir, permission_mode: "default" };
  assert.equal(run(["claude-code", "SessionStart"], JSON.stringify({ ...base, hook_event_name: "SessionStart", source: "startup" })).status, 0);
  const shell = (n) => run(["claude-code", "PreToolUse"], JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: `echo ${n}` }, tool_use_id: `t${n}` }));
  const refusals = () => openHistoryStore(history).state().events.filter((e) => e.type === "REQUEST_REFUSED").length;
  return { history, agentId, lock: `${history}.writer-lock`, shell, refusals };
}

test("a crashed writer's lock (dead PID, this host, this PID namespace) does not drop the hook's next refusal", withLinuxAccountSkip({ skip: !oursKnown && `this process's PID namespace is unknown (${ours})` }), (t) => {
  const p = project(t);
  const deadPid = spawnSync(process.execPath, ["-e", ""]).pid;
  writeFileSync(p.lock, JSON.stringify({ pid: deadPid, hostname: hostname(), createdAt: Date.now(), pidNamespace: ours }));
  const r = p.shell(1);
  assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`); // refused: no run-shell grant
  assert.match(r.stderr, /^\nIronTrellis · DENY: \S+ may not /, r.stderr);
  assert.equal(p.refusals(), 1, "the refusal is recorded");
  assert.equal(existsSync(p.lock), false, "the dead writer's lock was reclaimed");
});

test("a live writer's lock still holds: the call is refused, and the lock is left alone", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const p = project(t);
  writeFileSync(p.lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), ...(ours === undefined ? {} : { pidNamespace: ours }) }));
  const r = p.shell(1);
  assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stderr, /^\nIronTrellis · DENY: /, r.stderr);
  assert.equal(existsSync(p.lock), true, "a live writer's lock is never reclaimed");
  rmSync(p.lock);
});

// ---------------------------------------------------------------- the hook's own lock files (session admission, handovers)

// MR-586 0d73eb80: these were top-level awaits (dynamic imports). On Node 24 a top-level await lets the file's root finish its
// skipped tests first, which runs tmp.mjs's file-level after() hook while a later test is already running: that test's
// tracked folder was removed under it (ENOENT on the first write after its first await). Static imports leave no await between tests.

test("withLockFile: a lock whose token names a dead process on this host, in this PID namespace, is taken over at once", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lockfile-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const lock = join(dir, "x.admit.lock");
  const deadPid = spawnSync(process.execPath, ["-e", ""]).pid;
  const attempt = () => withLockFile(lock, () => "ran", { waitMs: 0, held: () => "held" });
  const plant = (token) => writeFileSync(lock, token);
  plant(`${JSON.stringify({ pid: deadPid, nonce: "aa", hostname: hostname(), pidNamespace: ours })}\n`);
  if (oursKnown) {
    assert.equal(await attempt(), "ran", "dead owner here: taken over at once");
    assert.equal(existsSync(lock), false, "released after the run");
  } else {
    assert.equal(await attempt(), "held", `this process's namespace is unknown (${ours}): never judged by its PID`);
  }
  plant(`${JSON.stringify({ pid: process.pid, nonce: "aa", hostname: hostname(), pidNamespace: ours })}\n`);
  assert.equal(await attempt(), "held", "a live owner keeps it");
  plant(`${deadPid} 0123456789abcdef\n`);
  assert.equal(await attempt(), "held", "an older token without the fields: only its age decides");
  plant(`${JSON.stringify({ pid: deadPid, nonce: "aa", hostname: hostname(), pidNamespace: "pid:[1]" })}\n`);
  assert.equal(await attempt(), "held", "another PID namespace: not judged by its PID");
  plant(`${JSON.stringify({ pid: deadPid, nonce: "aa", hostname: `${hostname()}-elsewhere`, pidNamespace: ours })}\n`);
  assert.equal(await attempt(), "held", "another host: not judged by its PID");
  plant("");
  assert.equal(await attempt(), "held", "an empty lock (a copy between create and write): held while fresh");
  rmSync(lock);
  // Its own token records the fields the next copy judges it by.
  const inside = await withLockFile(lock, () => JSON.parse(readFileSync(lock, "utf8")), { waitMs: 0 });
  assert.deepEqual([inside.pid, inside.hostname, inside.pidNamespace], [process.pid, hostname(), ours]);
});

test("SessionStart after a SessionStart killed while admitting: the restart is admitted at once, not after a 20 s wait", withLinuxAccountSkip({ skip: !oursKnown && `this process's PID namespace is unknown (${ours})` }), (t) => {
  const mac = macHookProject({ prefix: "irontrellis-admit-", bin: BIN, init: ["init", "--agent", "claude-code", "--allow", "write-file", "--json"] }); // MR-586 C, as project() above
  const home = mac?.home ?? tracked(mkdtempSync(join(tmpdir(), "irontrellis-admit-home-")));
  const dir = mac?.dir ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-admit-proj-"))));
  afterCalls(t, ...(mac ? [mac.root] : [home, dir]));
  const env = CALLS.env(mac?.env ?? { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home });
  const run = (args, stdin = "") => { const r = noHang(spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input: stdin, encoding: "utf8", env, timeout: HANG_MS }), "irontrellis-hook " + args.join(" ")); CALLS.settleSync(r.pid); return r; };
  if (!mac) assert.equal(run(["init", "--agent", "claude-code", "--allow", "write-file", "--json"]).status, 0);
  const history = JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8")).history;
  const keyFile = join(`${history}.sessions`, `${createHash("sha256").update("cc-9", "utf8").digest("hex")}.json`);
  const deadPid = spawnSync(process.execPath, ["-e", ""]).pid;
  mkdirSync(`${history}.sessions`, { recursive: true, mode: 0o700 }); // init already made it for the connector session
  writeFileSync(`${keyFile}.admit.lock`, `${JSON.stringify({ pid: deadPid, nonce: "aa", hostname: hostname(), pidNamespace: ours })}\n`);
  const started = Date.now();
  const r = run(["claude-code", "SessionStart"], JSON.stringify({ session_id: "cc-9", transcript_path: `${dir}/.claude/t.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" }));
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  assert.ok(Date.now() - started < 15_000, `admitted in ${Date.now() - started} ms (the old wait was 20 s, then exit 1)`);
  assert.equal(existsSync(`${keyFile}.admit.lock`), false);
  assert.equal(existsSync(keyFile), true, "the session key was written");
});

test("withLockFile: a PID namespace that cannot be known is never judged by its PID, even when both sides record the same unknown value; the 30 s takeover still applies", async (t) => {
  // The judge: equal and known only. unknown:linux on both sides (two processes that cannot read /proc/self/ns/pid) is not judged.
  for (const [recorded, mine, expected] of [
    ["pid:[4026531836]", "pid:[4026531836]", true], ["pid:[4026531836]", "pid:[4026532001]", false],
    ["none:darwin", "none:darwin", true], ["none:win32", "none:win32", true],
    ["unknown:linux", "unknown:linux", false], ["unknown:freebsd", "unknown:freebsd", false], ["none:linux", "none:linux", false],
    [undefined, "pid:[4026531836]", false], ["none:darwin", "pid:[4026531836]", false],
  ]) assert.equal(pidNamespaceJudgeable(recorded, mine), expected, `${recorded} vs ${mine}`);
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lockfile-unknown-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const lock = join(dir, "x.admit.lock");
  const deadPid = spawnSync(process.execPath, ["-e", ""]).pid;
  const attempt = () => withLockFile(lock, () => "ran", { waitMs: 0, held: () => "held" });
  for (const unknown of ["unknown:linux", "unknown:win32"]) {
    writeFileSync(lock, `${JSON.stringify({ pid: deadPid, nonce: "aa", hostname: hostname(), pidNamespace: unknown })}\n`);
    assert.equal(await attempt(), "held", `${unknown}, dead PID, fresh: not taken over at once`);
    // By design these short-section locks are taken over once older than 30 s, whoever holds them.
    const old = new Date(Date.now() - 60_000);
    utimesSync(lock, old, old);
    assert.equal(await attempt(), "ran", `${unknown}, older than 30 s: taken over`);
    assert.equal(existsSync(lock), false);
  }
});

// ---------------------------------------------------------------- a refusal whose write fails at once is spooled

// The earlier refusal must be recorded. A-38.1 shares one budget with the new
// refusal, so the only entry that may still be queued belongs to the second call.
function assertDrainOutcome(actorId, original, recordedIds, remaining) {
  // MR-586 addendum 8 (4): a stale expectation, not a product fault. Since 76b326f5 ("name signed refusals by event") a refusal decided under an account entry (Linux and macOS) is named by the event: ["hook-refusal/1", host, event, session, call] (packages/core/src/hook-account-settings.ts accountRefusalOperation), so every handler of one event records one refusal. Without an account entry (Windows) the name is still tool:<session>:<call> (src/refusals.ts).
  const id = (n) => derivedId("refusal", actorId, process.platform === "win32" ? `tool:cc-1:t${n}` : JSON.stringify(["hook-refusal/1", "claude-code", "PreToolUse", "cc-1", `t${n}`]));
  assert.equal(original.version, REFUSAL_SPOOL_VERSION);
  assert.equal(original.request.actorId, actorId);
  assert.equal(original.request.action, "run-shell");
  assert.equal(original.refusalId, id(1));
  assert.deepEqual(recordedIds, [id(1)], "the drain must record the original refusal exactly once");
  assert.ok(remaining.length <= 1, "at most the second input may still be queued");
  if (remaining.length === 1) {
    const [entry] = remaining;
    assert.equal(entry.version, REFUSAL_SPOOL_VERSION);
    assert.equal(entry.refusalId, id(2), "the second call may queue only its own refusal");
    assert.deepEqual(entry.request, original.request, "both calls use the same grant request");
    assert.ok(Number.isSafeInteger(entry.attemptedAt) && entry.attemptedAt >= 0);
  }
}

test("a refusal whose write fails at once (another writer holds the lock) is spooled, and the next refusal drains it", { skip: LINUX_ACCOUNT_SKIP }, (t) => {
  const p = project(t);
  const spool = `${p.history}.refusals.spool`;
  const entries = () => existsSync(spool) ? readFileSync(spool, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line)) : [];
  // A live writer's lock (this test process): the refusal's write fails with STORE_BUSY well inside the 250 ms budget.
  writeFileSync(p.lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), ...(ours === undefined ? {} : { pidNamespace: ours }) }));
  const first = p.shell(1);
  assert.equal(first.status, 2, `${first.stdout}\n${first.stderr}`); // refused: no run-shell grant
  assert.match(first.stderr, /^\nIronTrellis · DENY: \S+ may not /, first.stderr);
  const queued = entries();
  assert.equal(queued.length, 1, "the refusal input is in the spool, not lost");
  rmSync(p.lock);
  assert.equal(p.refusals(), 0, "nothing was appended while the lock was held");
  // The next call drains first. Its own refusal may be coalesced or spooled.
  const second = p.shell(2);
  assert.equal(second.status, 2, `${second.stdout}\n${second.stderr}`);
  assert.match(second.stderr, /^\nIronTrellis · DENY: /, second.stderr);
  const store = openHistoryStore(p.history);
  try {
    const ids = store.state().events.filter((e) => e.type === "REQUEST_REFUSED").map((e) => e.data.refusalId);
    assertDrainOutcome(p.agentId, queued[0], ids, entries());
  } finally {
    store.close();
  }
});
