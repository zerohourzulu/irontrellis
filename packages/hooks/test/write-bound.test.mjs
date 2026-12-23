// The hook's write bound across processes (the Coordinator's ruling 20261122T092627Z item 6; Astra-Sec 20261122T085224Z
// section 4). Core's A-23 token bucket was process-local, and a hook runs one process per tool call, so fresh hook
// processes with distinct (non-coalescing) keys each started with a full bucket; and the hook appended the rendered
// request to its side log before the record's disposition. Now the hook's handles take their tokens from the history's
// bucket file (refusalLimiter "history": Core refusal-counts.ts takeRefusalToken, under the writer lock), sign a count
// only beside a refusal recorded in the same process, and append a side line only for a recorded refusal, through
// Core's custody helper (platform.ts appendSideLogLine, the gateway's). These tests run the real hook binary, one fresh
// process per call, and count the history's events and what each process wrote beside the history (support/fs-ops-probe.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import fs, { chmodSync, existsSync, linkSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomBytes } from "node:crypto";
import { countIfRateLimited, openHistoryStore, openLocalOwner, pendingRateCounts, rateCountsOf, REFUSAL_SPOOL_VERSION } from "@ramex-labs/irontrellis";
import { resetRefusalRateLimitsForTests, setH2AwaitHook } from "@ramex-labs/irontrellis/test-seams"; // TEST-SEAMS-01: test-only
import { tracked } from "./support/tmp.mjs";
import { runBounded } from "./support/bounded-child.mjs";
import { hookCalls } from "./support/hook-settle.mjs"; import { macProjectSet } from "./support/mac-account.mjs"; const MAC = macProjectSet(); // MR-586 addendum 8 (3): on macOS each project of this file has a private test account, published before its first host event
import { WORKERS_PER_ROUTE } from "../bin/guard-events.mjs";
import { monoNowMs, routeOf, slotName, SLOT_VERSION, workersDir } from "../dist/front.js"; import { LINUX_ACCOUNT_SKIP, withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const PROBE = new URL("./support/fs-ops-probe.mjs", import.meta.url).href;
const STATE_HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const RISK = "--i-understand-same-user-risk";
const MAX = 6, MINUTE = 60_000, AGENT = "claude-code", TEMPLATE = "file:${file_path}";
const POSIX = process.platform !== "win32";
const POLICY = { sideEffecting: [{ tool: "mcp__*", action: "call-mcp", resource: "mcp:${server}" }, { tool: "Write", action: "write-file", resource: TEMPLATE }], readOnly: [], unmapped: "deny" };

// Item 17 step 1 (STEP-1-DESIGN-02 section 6): the race-safe wait; each hook call below waits until its processes have ended.
const CALLS = hookCalls();
const envFor = (extra = {}) => CALLS.env({ ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME, ...extra });
const run = (args, cwd, stdin = "") => { const mac = MAC?.of(cwd); mac?.beforeRun(args); const r = noHang(spawnSync(process.execPath, [BIN, ...(mac ? mac.args(args) : args)], { cwd, input: stdin, encoding: "utf8", env: mac ? CALLS.env(mac.env()) : envFor(), timeout: HANG_MS }), "irontrellis-hook " + args.join(" ")); CALLS.settleSync(r.pid); return r; };
const configOf = (dir) => JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8"));
const historyOf = (dir) => resolve(dir, configOf(dir).history);
const preToolUse = (dir, tool, input, id) => JSON.stringify({ session_id: "wb", transcript_path: dir + "/.claude/transcript.jsonl", cwd: dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: tool, tool_input: input, tool_use_id: id });
const eventsOf = (history) => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return s.state().events; } finally { s.close(); } };
const signedCount = (history) => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return rateCountsOf(s.state()).find((a) => a.actorId === AGENT)?.total ?? 0; } finally { s.close(); } };
const pendingCount = (history) => pendingRateCounts(history).get(AGENT)?.count ?? 0;
const mode = (path) => statSync(path).mode & 0o777;

/** A hook project (init, this test's policy, SessionStart for host session "wb"), its agent fenced by the operator unless current. */
async function hookProject({ fenced = true } = {}) {
  const dir = MAC?.create("irontrellis-wb-") ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wb-"))));
  const init = run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], dir);
  assert.equal(init.status, 0, init.stderr);
  writeFileSync(join(dir, "irontrellis-hook.json"), JSON.stringify({ ...configOf(dir), policy: POLICY }));
  const start = run(["claude-code", "SessionStart"], dir, JSON.stringify({ session_id: "wb", transcript_path: dir + "/.claude/transcript.jsonl", cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" }));
  assert.equal(start.status, 0, start.stderr);
  const history = historyOf(dir), config = configOf(dir);
  if (fenced) {
    const owner = openLocalOwner({ historyFile: history, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
    try { await owner.advanceEpoch({ agent: AGENT, from: 1, to: 2 }); } finally { owner.close?.(); }
  }
  return { dir, history, ops: join(dir, "fs-ops.jsonl"), connectorId: config.connector.agentId, from: eventsOf(history).length };
}
/** One fresh hook process for one PreToolUse call, with the fs probe preloaded. */
const callArgs = () => ["--import", PROBE, BIN, "claude-code", "PreToolUse"];
const callEnv = (p) => { const mac = MAC?.of(p.dir), extra = { IRONTRELLIS_TEST_FS_PREFIX: p.history, IRONTRELLIS_TEST_FS_LOG: p.ops }; return mac ? CALLS.env(mac.env({ ...process.env, ...extra })) : envFor(extra); };
const callSync = (p, tool, input, id) => { const r = noHang(spawnSync(process.execPath, callArgs(), { cwd: p.dir, input: preToolUse(p.dir, tool, input, id), encoding: "utf8", env: callEnv(p), timeout: HANG_MS }), "irontrellis-hook claude-code PreToolUse (" + tool + ", fs probe)"); CALLS.settleSync(r.pid); return r; };
/** MR-475 item 3: bound to the test (killed with its process group past HANG_MS; the wait then rejects naming the command). */
const callAsync = (p, tool, input, id) => runBounded(process.execPath, callArgs(), { cwd: p.dir, env: callEnv(p), stdio: ["pipe", "pipe", "pipe"] }, { input: preToolUse(p.dir, tool, input, id), limitMs: HANG_MS })
  .then(async ({ code, stdout, stderr }) => { await CALLS.settle(); return { status: code, stdout, stderr }; });
/** What the probe saw, per kind of file beside the history. */
function opsOf(p) {
  const lines = existsSync(p.ops) ? readFileSync(p.ops, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  const writes = (o) => o.op !== "openSync" && o.op !== "promises.open" ? true : typeof o.flags === "number" ? (o.flags & 3) !== 0 : o.flags !== "r";
  const on = (o, name) => o.path === name || o.to === name || (o.path ?? "").startsWith(name + ".") || (o.to ?? "").startsWith(name + ".");
  const of = (name) => lines.filter((o) => on(o, name));
  return {
    // Batch 14b (r19): processes are told apart by the probe's random id, never by pid (Windows reuses process ids).
    procs: [...new Set(lines.map((o) => o.uid))],
    bucketOpens: of(".refusals.bucket").filter((o) => o.op === "openSync" && o.path === ".refusals.bucket"),
    // The bucket is replaced by rename (a temporary file renamed over it: Core refusal-counts.ts). Batch 14b: only a rename
    // that SUCCEEDED replaced it. A failed one (Windows refuses to replace a file another process has open) took no token:
    // the product removes its temporary file and counts the refusal (RATE_LIMITED), and the bucket keeps its entry.
    bucketWrites: of(".refusals.bucket").filter((o) => o.op === "renameSync" && o.to === ".refusals.bucket" && o.ok === true),
    bucketFailed: of(".refusals.bucket").filter((o) => o.op === "renameSync" && o.to === ".refusals.bucket" && o.ok === false),
    // What each take wrote to its temporary file (the actor's entry: tokens, at, the refusal event it names).
    bucketData: lines.filter((o) => o.op === "writeSync" && typeof o.data === "string" && (o.path ?? "").startsWith(".refusals.bucket.")),
    unlinks: lines.filter((o) => o.op === "unlinkSync"),
    // Batch 14c: what each pending-count append wrote (its batch line), so the count is shown to have landed, not only attempted.
    pendingData: lines.filter((o) => o.op === "writeSync" && typeof o.data === "string" && o.path === ".refusals.ratelimited"),
    bucketAll: of(".refusals.bucket").filter((o) => o.op !== "openSync" || (typeof o.flags === "string" && o.flags !== "r")),
    sideLog: of(".refusals.rendered.log"),
    // The pending counts: an append is one open for writing of the file itself (then its write and fsync); anything else
    // (a temporary file, a claim file, a rename, a removal) is a rewrite or a claim, the steps of signing a count.
    pendingAppends: lines.filter((o) => o.op === "openSync" && o.path === ".refusals.ratelimited" && writes(o)),
    pendingOther: of(".refusals.ratelimited").filter((o) => o.op === "renameSync" || o.op === "unlinkSync" || o.op === "linkSync" || (o.op === "openSync" && o.path !== ".refusals.ratelimited" && writes(o))),
    lock: of(".writer-lock").filter(writes),
  };
}
const added = (p) => eventsOf(p.history).slice(p.from);
const byProc = (list, uid) => list.filter((o) => o.uid === uid);
const claims = (o) => ((o.path ?? "") + " " + (o.to ?? "")).includes(".claimed.");
/** Batch 14c: the batch ids a pending-count write carried, and whether each LANDED (still pending, or in a signed count). */
const batchIdsOf = (data) => data.split("\n").map((l) => { try { return JSON.parse(l).batchId; } catch { return undefined; } }).filter((id) => typeof id === "string");
function assertCountsLanded(p, ops, counts, label) {
  const file = p.history + ".refusals.ratelimited";
  const pending = new Set((existsSync(file) ? readFileSync(file, "utf8").split("\n") : []).flatMap((l) => batchIdsOf(l)));
  const signed = new Set(counts.flatMap((e) => (e.data.batches ?? []).map((b) => b.batchId)));
  for (const uid of new Set(ops.pendingAppends.map((o) => o.uid))) {
    const written = byProc(ops.pendingData, uid).flatMap((o) => batchIdsOf(o.data));
    assert.ok(written.length >= 1, label + ": a pending-count append wrote its batch (an open alone is only an attempt)");
    for (const id of written) assert.ok(pending.has(id) || signed.has(id), label + ": the count " + id + " landed (pending, or in a signed count)");
  }
}
/** Batch 14c: a failed replace of the bucket took no token, left no temporary file, claimed nothing and was counted. */
function assertFailedReplaces(p, ops, writers, label) {
  for (const failed of ops.bucketFailed) {
    assert.ok(!writers.has(failed.uid), label + ": a process whose replace failed (" + failed.code + ") did not replace the bucket");
    assert.ok(byProc(ops.unlinks, failed.uid).some((o) => o.path === failed.path && o.ok === true), label + ": a failed replace removed its temporary file (the unlink succeeded)");
    assert.equal(existsSync(p.history + failed.path), false, label + ": the temporary file " + failed.path + " is absent");
    assert.equal(byProc(ops.pendingAppends, failed.uid).length, 1, label + ": a failed replace is counted (one pending-count append)");
    assert.deepEqual(byProc(ops.pendingOther, failed.uid), [], label + ": a process whose replace failed rewrites and claims nothing (signs no count)");
  }
}

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
// P16: the test's timeout bounds its DURATION (three sequences of 3 x maxPerMinute processes), not the rate limiter's promise: that
// promise is each sequence's own assertions (the run fits in a minute; at most maxPerMinute plus the refill over the run), unchanged.
// Measured: 35.3 s on 4 CPUs (machine 1, Node 22.23.5); over 60 s on GitHub's 4-vCPU ubuntu runner (CI run 48682754588, its first
// sequence alone 44.4 s against our 12.8 s, about 3.5x); 2x the runner's estimate (about 124 s): 300 s.
test("item 6 control: 3 x maxPerMinute FRESH hook processes of one agent with distinct, non-coalescing keys within a minute record at most maxPerMinute refusals (plus the bucket's refill over the run) and no more count events; a refused process writes neither the history nor the bucket file, at most one pending count line, claims nothing, no side line; every answer is the same deny", withLinuxAccountSkip({ timeout: 300_000 }), async (t) => {
  for (const [label, fenced, concurrent] of [["fenced, sequential (A-38.4 CONNECTOR refusals)", true, false], ["fenced, all at once", true, true], ["current session, sequential (CORE refusals of its own session)", false, false]]) {
    // Item 17 (1.0.0-rc.4): all at once, a route admits WORKERS_PER_ROUTE calls (12, STEP-1-DESIGN-04 until M6 measures real hosts);
    // the flood is then the cap, every call of it admitted and fenced. The calls beyond the cap: the next test.
    const p = await hookProject({ fenced }), N = concurrent ? WORKERS_PER_ROUTE : 3 * MAX;
    const started = Date.now();
    const replies = concurrent
      ? await Promise.all(Array.from({ length: N }, (_, i) => callAsync(p, "mcp__s" + i + "__op", {}, "toolu_wb_" + i)))
      : Array.from({ length: N }, (_, i) => callSync(p, "mcp__s" + i + "__op", {}, "toolu_wb_" + i));
    const elapsed = Date.now() - started, bound = MAX + Math.floor(elapsed * MAX / MINUTE);
    // P16: the limiter's promise is checked by the bound below, computed from the ACTUAL elapsed time (a bucket of maxPerMinute,
    // refilled at maxPerMinute per minute: at most MAX + floor(elapsed * MAX / MINUTE) admitted), for a run of any length. What the
    // old "the run fits in a minute" protected is that the check is not vacuous: the flood must exceed what the limiter may admit
    // over the run. That is the premise now (true up to just under 2 minutes for 18 processes; GitHub's runner took 44.4 s).
    assert.ok(bound < N, label + ": premise: the flood (" + N + " processes) exceeds what the limiter may admit over the run (" + bound + " in " + elapsed + " ms), so the bound bites");
    // The answer: the same deny for every call, whatever the limiter or the recorder did (the tool's name and the head
    // the call was decided at aside: each recorded refusal moves the head).
    const same = (text) => text.replace(/mcp__s\d+__op|mcp:s\d+|\bs\d+\b/g, "X").replace(/head \d+/g, "head N");
    for (const r of replies) { assert.deepEqual([r.status, r.stdout, same(r.stderr)], [2, "", same(replies[0].stderr)], label + ": the same deny"); assert.match(r.stderr, fenced ? /SESSION_FENCED/ : /may not/, label); }
    assert.match(replies[0].stderr, fenced ? /SESSION_FENCED/ : /may not/, label);
    const events = added(p), refusals = events.filter((e) => e.type === "REQUEST_REFUSED"), counts = events.filter((e) => e.type === "REFUSALS_RATE_LIMITED");
    assert.deepEqual([...new Set(events.map((e) => e.type))].filter((x) => x !== "REQUEST_REFUSED" && x !== "REFUSALS_RATE_LIMITED"), [], label + ": nothing else is appended");
    assert.ok(refusals.every((e) => e.data.request.actorId === AGENT && e.data.refusalSource === (fenced ? "CONNECTOR" : "CORE")), label + ": the agent's refusals");
    assert.equal(new Set(refusals.map((e) => e.data.request.resource)).size, refusals.length, label + ": distinct keys (none coalesced)");
    assert.ok(refusals.length <= bound, label + ": " + refusals.length + " refusals recorded, at most " + bound + " (maxPerMinute " + MAX + " plus one per " + (MINUTE / MAX) + " ms of " + elapsed + " ms)");
    if (!concurrent) assert.ok(refusals.length >= MAX, label + ": the first maxPerMinute are recorded (" + refusals.length + ")");
    else assert.ok(refusals.length >= 1, label + ": at least one recorded");
    assert.ok(counts.length <= refusals.length, label + ": count events (" + counts.length + ") only beside recorded refusals (" + refusals.length + ")");
    const turnedAway = N - refusals.length, signed = signedCount(p.history), pending = pendingCount(p.history), lost = turnedAway - signed - pending;
    if (!concurrent) assert.equal(signed + pending, turnedAway, label + ": every refusal turned away is counted, signed or pending (none lost)");
    // G5: all at once, an append that loses to another's retries within its budget; one still losing when the budget is
    // spent is lost (neither recorded nor counted: incomplete refusal evidence). Reported: recorded, counted, lost.
    else assert.ok(lost >= 0, label + ": recorded + counted + lost = " + N);
    // Local writes, per process (the probe): the bucket file is rewritten only by a process that took a token, once; a
    // refused process reads it at most twice and writes nothing there, makes at most one pending-count append, claims nothing.
    const ops = opsOf(p), writers = new Set(ops.bucketWrites.map((o) => o.uid));
    assert.equal(ops.procs.length, N, label + ": every process was probed");
    assert.ok(ops.bucketWrites.length <= bound && writers.size === ops.bucketWrites.length, label + ": bucket rewritten " + ops.bucketWrites.length + " times, at most once per process and within the bound");
    if (!concurrent) assert.equal(ops.bucketWrites.length, refusals.length, label + ": one bucket rewrite per recorded refusal");
    // Batch 14b: a FAILED replace took no token: its process did not replace the bucket, removed its temporary file (nothing
    // is left beside the bucket) and counted its refusal (one pending-count append), so none is lost.
    // UNFINISHED(U-0020): on Windows a concurrent unlocked read can make a locked take's replace fail; that refusal is counted, not recorded.
    assertFailedReplaces(p, ops, writers, label);
    assertCountsLanded(p, ops, counts, label);
    // Batch 14b, the chain: every successful take names a recorded refusal, and each take's tokens are the previous take's
    // entry refilled to its time, minus the one taken (Core refusal-counts.ts bucketAt): so a failed replace changed nothing.
    const entryOf = (w) => { const d = byProc(ops.bucketData, w.uid).filter((o) => o.path === w.path).at(-1); return d === undefined ? undefined : JSON.parse(d.data).actors[AGENT]; };
    const takes = ops.bucketWrites.map(entryOf);
    assert.ok(takes.every((e) => e !== undefined), label + ": every successful take's entry was seen");
    assert.deepEqual(takes.map((e) => e.refusalEventId).sort(), refusals.map((e) => e.id).sort(), label + ": each successful take names a recorded refusal, and each recorded refusal one take");
    takes.sort((a, b) => a.refusalPosition - b.refusalPosition);
    for (let i = 1; i < takes.length; i++) {
      const prev = takes[i - 1], cur = takes[i], expected = Math.min(MAX, prev.tokens + Math.max(0, cur.at - prev.at) * MAX / MINUTE) - 1;
      assert.ok(Math.abs(cur.tokens - expected) < 1e-9, label + ": take " + (i + 1) + " left " + cur.tokens + " tokens; the previous entry refilled, minus one, is " + expected);
    }
    for (const uid of ops.procs) {
      // Sequential: a read before signing and the take under the lock. All at once (G5) an append that loses to another's
      // retries, each attempt reading again; a process still rewrites the bucket at most once (above).
      if (!concurrent) assert.ok(byProc(ops.bucketOpens, uid).length <= 2, label + ": at most two opens of the bucket by one process (a read before signing, the take under the lock)");
      if (writers.has(uid) || ops.bucketFailed.some((o) => o.uid === uid)) continue;
      assert.deepEqual(byProc(ops.bucketAll, uid), [], label + ": a refused process writes nothing to the bucket");
      assert.ok(byProc(ops.pendingAppends, uid).length <= 1, label + ": at most one pending-count append by a refused process");
      assert.deepEqual(byProc(ops.pendingOther, uid), [], label + ": a refused process rewrites and claims nothing (signs no count)");
    }
    assert.deepEqual(ops.sideLog, [], label + ": no side line (no rule here renders tool input)");
    t.diagnostic(label + ": failed bucket replaces " + ops.bucketFailed.length + " (each counted, none replaced)");
    t.diagnostic(label + ": " + N + " processes in " + elapsed + " ms: " + refusals.length + " REQUEST_REFUSED (bound " + bound + "), " + counts.length + " REFUSALS_RATE_LIMITED; turned away " + turnedAway + ", counted signed " + signed + " + pending " + pending + ", lost " + lost + "; bucket " + ops.bucketWrites.length + " rewrites, " + ops.bucketOpens.length + " opens; pending-count appends " + ops.pendingAppends.length + ", other pending-file steps " + ops.pendingOther.length + " (" + ops.pendingOther.filter(claims).length + " on claim files); writer-lock writes " + ops.lock.length + "; side log 0");
  }
});

// Batch 14c (Astra at dbb95333): the failed-replace path, made certain on Windows. The test holds the bucket open, so Windows
// refuses every take's replace (core refusal-counts.ts takeRefusalTokenLocked: the replace fails, the temporary file is removed,
// no token is taken and the refusal is counted, RATE_LIMITED). POSIX replaces a file another process holds open.
// Item 17 (1.0.0-rc.4), the calls beyond the cap: with every one of the route's WORKERS_PER_ROUTE slots held (by this test's own live
// process, inside its budget), each further call is refused at once by the front (HOOK_STILL_WORKING) and has no effect: no record,
// no count, no spool entry, nothing beside the history; in the operator-record store at most the front's own refusal line (L10).
test("item 17: calls beyond the route's WORKERS_PER_ROUTE slots, all at once, are each refused with HOOK_STILL_WORKING and change nothing: no record, no count, no spool entry, no file beside the history, no operator line but the refusal's own", withLinuxAccountSkip({ skip: POSIX ? false : "Windows keeps today's direct path (design 2.5)", timeout: 120_000 }), async () => {
  const p = await hookProject({ fenced: true }), EXTRA = 6;
  const env = callEnv(p), route = routeOf("claude-code", env, p.dir), dir = workersDir(env, route.name);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const seeded = Array.from({ length: WORKERS_PER_ROUTE }, (_, i) => join(dir, slotName(i)));
  for (const path of seeded) writeFileSync(path, JSON.stringify({ v: SLOT_VERSION, route: route.text, generation: randomBytes(16).toString("hex"), writtenAt: Date.now(), front: { pid: process.pid, wall: Date.now(), mono: monoNowMs(), budgetMs: 600_000 } }), { mode: 0o600, flag: "wx" });
  const home = MAC?.of(p.dir)?.home ?? STATE_HOME, store = join(home, "operator-records");
  // Every file by size and hash, every folder by name only (on macOS a folder's size grows with each entry). Left out: this test's own
  // probe log, the slots it made itself, and the operator lines, which are checked below, with the count of them for the day (operator-state.json).
  const beside = (folder = dirname(p.history)) => Object.fromEntries(readdirSync(folder).sort().map((n) => join(folder, n)).filter((path) => ![p.ops, store, join(home, "operator-state.json"), dir].includes(path)).flatMap((path) => {
    const st = lstatSync(path);
    if (st.isDirectory()) return [[path, "folder"], ...Object.entries(beside(path))];
    return [[path, st.isFile() ? st.size + " " + createHash("sha256").update(readFileSync(path)).digest("hex") : "not a plain file"]];
  }));
  const lines = () => (existsSync(store) ? readdirSync(store).flatMap((n) => readFileSync(join(store, n), "utf8").split("\n").filter((l) => l.trim() !== "")) : []);
  const filesBefore = beside(), linesBefore = lines().length;
  let replies;
  try {
    replies = await Promise.all(Array.from({ length: EXTRA }, (_, i) => callAsync(p, "mcp__x" + i + "__op", {}, "toolu_wbx_" + i)));
    await settle();
    await new Promise((ok) => setTimeout(ok, 2_000)); // the fronts' helpers (L10) end
  } finally { for (const path of seeded) rmSync(path, { force: true }); }
  for (const r of replies) {
    assert.equal(r.status, 2, "a call beyond the cap is refused (the host runs nothing): " + r.stderr);
    assert.match(r.stderr, /HOOK_STILL_WORKING/, "beyond the cap: the front's refusal HOOK_STILL_WORKING");
    assert.doesNotMatch(r.stderr, /SESSION_FENCED/, "beyond the cap: no decision was made");
  }
  assert.deepEqual(added(p), [], "beyond the cap: no record and no count in the history");
  assert.deepEqual(beside(), filesBefore, "beyond the cap: nothing beside the history (no spool entry, no pending count, no bucket, no side log)");
  const fresh = lines().slice(linesBefore);
  assert.ok(fresh.length <= EXTRA && fresh.every((l) => l.includes("HOOK_STILL_WORKING")), "beyond the cap: no operator line but the refusal's own (L10, at most one each): " + fresh.join(" | ").slice(0, 400));
});

test("item 6, Windows: a bucket another process holds open makes every take's replace fail: no refusal recorded, none replaced, every temporary file removed, every refusal counted and its count landed, nothing claimed", { skip: POSIX ? "POSIX replaces a file another process holds open" : false, timeout: 300_000 }, async () => {
  const p = await hookProject({ fenced: true }), N = MAX, label = "bucket held open";
  const bucket = p.history + ".refusals.bucket";
  writeFileSync(bucket, JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: {} }) + "\n", { mode: 0o600 });
  const bytesBefore = readFileSync(bucket);
  const held = fs.openSync(bucket, "r");
  let replies;
  try { replies = Array.from({ length: N }, (_, i) => callSync(p, "mcp__s" + i + "__op", {}, "toolu_wh_" + i)); } finally { fs.closeSync(held); }
  for (const r of replies) { assert.equal(r.status, 2, label + ": the call is refused: " + r.stderr); assert.match(r.stderr, /SESSION_FENCED/, label + ": the same deny as with the bucket free"); }
  const events = added(p), refusals = events.filter((e) => e.type === "REQUEST_REFUSED"), counts = events.filter((e) => e.type === "REFUSALS_RATE_LIMITED");
  assert.equal(refusals.length, 0, label + ": no refusal is recorded (every take's replace failed)");
  const ops = opsOf(p), writers = new Set(ops.bucketWrites.map((o) => o.uid));
  assert.equal(ops.procs.length, N, label + ": every process was probed");
  assert.equal(ops.bucketWrites.length, 0, label + ": the bucket was never replaced");
  assert.equal(ops.bucketFailed.length, N, label + ": every process's replace failed");
  assert.ok(readFileSync(bucket).equals(bytesBefore), label + ": the bucket file is byte-identical before and after (never replaced)");
  assertFailedReplaces(p, ops, writers, label);
  assertCountsLanded(p, ops, counts, label);
  assert.equal(signedCount(p.history) + pendingCount(p.history), N, label + ": every refusal turned away is counted, signed or pending");
});

test("item 6 side log (A-42, the gateway's rule): under the same flood, with Write calls whose template renders the path alternating with distinct MCP calls, a side line is appended exactly for each template refusal that was recorded (none for a COALESCED or RATE_LIMITED one), owner-only, and no rendered path enters the history", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const p = await hookProject(), N = 3 * MAX, secret = (i) => "/wb/secret-" + i;
  for (let i = 0; i < N; i++) {
    const r = i % 2 === 0 ? callSync(p, "Write", { file_path: secret(i), content: "x" }, "toolu_wb_" + i) : callSync(p, "mcp__s" + i + "__op", {}, "toolu_wb_" + i);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^\nIronTrellis · DENY: /, r.stderr);
  }
  const refusals = added(p).filter((e) => e.type === "REQUEST_REFUSED"), templated = refusals.filter((e) => e.data.request.resource === TEMPLATE);
  const log = p.history + ".refusals.rendered.log", text = existsSync(log) ? readFileSync(log, "utf8") : "";
  const lines = text.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  assert.ok(templated.length >= 1 && templated.length < N / 2, "some, not all, template refusals were recorded: " + templated.length);
  assert.deepEqual(lines.map((l) => l.refusalId).sort(), templated.map((e) => e.data.refusalId).sort(), "one line per recorded template refusal, and no other");
  for (const l of lines) assert.equal(l.detailDigest, templated.find((e) => e.data.refusalId === l.refusalId).data.connector.detailDigest, "the line's digest is the record's");
  const written = new Set(lines.map((l) => l.rendered.resource));
  for (let i = 0; i < N; i += 2) if (!written.has("file:" + secret(i))) assert.ok(!text.includes(secret(i) + '"'), "a refusal not recorded leaves no line: " + secret(i));
  if (POSIX) assert.equal(mode(log), 0o600);
  assert.ok(!readFileSync(p.history, "utf8").includes("/wb/secret-"), "no rendered path in the history");
  const ops = opsOf(p);
  assert.equal(ops.sideLog.length, lines.length, "one side-log open per line written");
  t.diagnostic(N + " calls: " + refusals.length + " REQUEST_REFUSED, " + templated.length + " by template; side log " + lines.length + " lines, " + ops.sideLog.length + " opens");
});

// A planted side log: the same deny, the refusal still recorded by its template and digest, the file there untouched.
const PLANTS = {
  "symbolic link": (log) => { writeFileSync(log + ".target", "kept\n", { mode: 0o600 }); symlinkSync(log + ".target", log); return () => readFileSync(log + ".target", "utf8"); },
  "hard link": (log) => { writeFileSync(log + ".other", "kept\n", { mode: 0o600 }); linkSync(log + ".other", log); return () => [statSync(log + ".other").nlink, readFileSync(log + ".other", "utf8")]; },
  "pre-existing 0644": (log) => { writeFileSync(log, "kept\n"); chmodSync(log, 0o644); return () => [mode(log), readFileSync(log, "utf8")]; },
  "FIFO with no reader": (log) => { assert.equal(spawnSync("mkfifo", [log]).status, 0, "mkfifo"); return () => statSync(log).isFIFO(); },
};
test("item 6 side-log custody (as the gateway's item 5): a symbolic link, a hard-linked file, a pre-existing 0644 file or a FIFO at the hook's side log: the refusal is recorded by its template and digest, nothing is written there and nothing re-permissioned, the FIFO is never waited on, and the hook's answer is the one it gives with no file planted", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const control = await hookProject(), expected = callSync(control, "Write", { file_path: "/wb/planted", content: "x" }, "toolu_wb_c");
  assert.equal(expected.status, 2, expected.stderr);
  assert.match(expected.stderr, /^\nIronTrellis · DENY: /, expected.stderr);
  assert.equal(readFileSync(control.history + ".refusals.rendered.log", "utf8").trim().split("\n").length, 1, "control: one line");
  for (const [kind, plant] of Object.entries(PLANTS)) {
    if (!POSIX && kind !== "hard link") continue; // Windows: no O_NOFOLLOW, synthetic modes, no mkfifo; the directory's ACL (docs/PLATFORMS.md §3)
    const p = await hookProject(), log = p.history + ".refusals.rendered.log", observe = plant(log), before = observe();
    const t0 = Date.now(), r = callSync(p, "Write", { file_path: "/wb/planted", content: "x" }, "toolu_wb_c");
    assert.ok(Date.now() - t0 < 20_000, kind + ": answered without waiting on the file");
    assert.deepEqual([r.status, r.stdout, r.stderr], [expected.status, expected.stdout, expected.stderr], kind + ": the same answer");
    const refusals = added(p).filter((e) => e.type === "REQUEST_REFUSED");
    assert.deepEqual(refusals.map((e) => [e.data.refusalSource, e.data.request.resource]), [["CONNECTOR", TEMPLATE]], kind + ": recorded by template and digest");
    assert.deepEqual(observe(), before, kind + ": the file there is untouched");
    assert.ok(!readFileSync(p.history, "utf8").includes("/wb/planted"), kind + ": no rendered path in the history");
  }
});

// (c) The limiter's own state, in one process with a test clock: each call is a fresh process (the in-process bucket
// forgotten first, resetRefusalRateLimitsForTests), so only the history's bucket file carries the limit between calls.
test("item 6 limiter state fails toward fewer writes: absent on a fresh history a full bucket (maxPerMinute, then one per 10 s); deleted, damaged or stale (older than the actor's latest refusal) it is rebuilt from that refusal (empty then, refilling), never full; a file whose custody fails (symbolic link, hard link, 0644, FIFO) is never trusted or touched and every decision is RATE_LIMITED; a refused decision never writes the file; every RATE_LIMITED answer is counted", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const { recordToolRefusal } = await import("../dist/index.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await hookProject({ fenced: false }), config = loadConfigFile(join(p.dir, "irontrellis-hook.json")), bucket = p.history + ".refusals.bucket";
  let n = 0, limited = 0;
  const T = Date.now() + 5_000;
  const refuse = async (at) => {
    resetRefusalRateLimitsForTests(); // a fresh process: its own bucket starts full
    const r = await recordToolRefusal(config, "wb", { action: "call-mcp", resource: "mcp:c" + (n++), code: "NO_AUTHORITY", withoutSession: true }, () => at);
    if (r?.recorded === false && r.reason === "RATE_LIMITED") limited += 1;
    return r?.eventId !== undefined ? "RECORDED" : r?.reason;
  };
  const many = async (ats) => { const out = []; for (const at of ats) out.push(await refuse(at)); return out; };
  // Absent on a fresh history: full. Six, then refused; one more after 10 s.
  assert.equal(existsSync(bucket), false);
  assert.deepEqual(await many([T]), ["RECORDED"]);
  const afterFirst = readFileSync(bucket, "utf8");
  assert.deepEqual(await many([T + 1, T + 2, T + 3, T + 4, T + 5, T + 6]), [...Array(5).fill("RECORDED"), "RATE_LIMITED"], "absent: a full bucket");
  const afterBurst = readFileSync(bucket, "utf8");
  assert.deepEqual(await many([T + 7, T + 8]), ["RATE_LIMITED", "RATE_LIMITED"]);
  assert.equal(readFileSync(bucket, "utf8"), afterBurst, "a refused decision does not write the file");
  if (POSIX) assert.equal(mode(bucket), 0o600);
  // Stale: the file as it was after the first refusal (five tokens), put back after five more were recorded. Its entry is
  // older than the actor's latest refusal record, so it is not trusted: rebuilt from that refusal (empty), not five.
  writeFileSync(bucket, afterFirst);
  assert.deepEqual(await many([T + 9]), ["RATE_LIMITED"], "stale: rebuilt from the latest refusal, not trusted");
  assert.equal(readFileSync(bucket, "utf8"), afterFirst, "left as it is by a refused decision");
  assert.deepEqual(await many([T + 10_005, T + 10_006]), ["RECORDED", "RATE_LIMITED"], "refilled: one token per 10 s");
  let latest = T + 10_005;
  // Deleted: rebuilt from the latest refusal (as if it emptied the bucket), not full.
  rmSync(bucket);
  assert.deepEqual(await many([latest + 5, latest + 9_000]), ["RATE_LIMITED", "RATE_LIMITED"], "deleted: rebuilt empty at the latest refusal");
  assert.equal(existsSync(bucket), false, "a refused decision does not write the file");
  assert.deepEqual(await many([latest + 10_001, latest + 10_002]), ["RECORDED", "RATE_LIMITED"], "deleted: refills from the latest refusal");
  latest += 10_001;
  // Damaged as data: rebuilt the same way; the next take rewrites it.
  for (const damaged of ["{not json", JSON.stringify({ version: "irontrellis-refusal-bucket/0", actors: { [AGENT]: { tokens: 6, at: latest } } }),
    JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: { [AGENT]: { tokens: -1, at: latest } } }), JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: [] })]) {
    writeFileSync(bucket, damaged, { mode: 0o600 });
    assert.deepEqual(await many([latest + 5]), ["RATE_LIMITED"], "damaged (" + damaged.slice(0, 40) + "): rebuilt, not full");
    assert.equal(readFileSync(bucket, "utf8"), damaged, "left as it is by a refused decision");
    assert.deepEqual(await many([latest + 10_001]), ["RECORDED"], "damaged: refills from the latest refusal");
    latest += 10_001;
    assert.equal(JSON.parse(readFileSync(bucket, "utf8")).version, "irontrellis-refusal-bucket/1", "the take rewrote it");
  }
  // Custody refused: a file claiming a full bucket, never trusted, never touched; every decision refused, and counted.
  const full = () => JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: { [AGENT]: { tokens: 6, at: latest + MINUTE } } });
  const plants = {
    "symbolic link": () => { rmSync(bucket, { force: true }); writeFileSync(bucket + ".target", full(), { mode: 0o600 }); symlinkSync(bucket + ".target", bucket); return () => readFileSync(bucket + ".target", "utf8"); },
    "hard link": () => { rmSync(bucket, { force: true }); writeFileSync(bucket + ".other", full(), { mode: 0o600 }); linkSync(bucket + ".other", bucket); return () => [statSync(bucket).nlink, readFileSync(bucket, "utf8")]; },
    "0644": () => { rmSync(bucket, { force: true }); writeFileSync(bucket, full()); chmodSync(bucket, 0o644); return () => [mode(bucket), readFileSync(bucket, "utf8")]; },
    "FIFO": () => { rmSync(bucket, { force: true }); assert.equal(spawnSync("mkfifo", [bucket]).status, 0); return () => statSync(bucket).isFIFO(); },
  };
  for (const [kind, plant] of Object.entries(plants)) {
    if (!POSIX && kind !== "hard link") continue;
    const observe = plant(), before = observe();
    latest += 2 * MINUTE; // more than a minute since the latest refusal: a rebuilt bucket would be full
    assert.deepEqual(await many([latest, latest + 1, latest + 2]), ["RATE_LIMITED", "RATE_LIMITED", "RATE_LIMITED"], kind + ": never trusted, every decision refused");
    assert.deepEqual(observe(), before, kind + ": untouched, not re-permissioned");
    rmSync(bucket, { force: true }); rmSync(bucket + ".target", { force: true }); rmSync(bucket + ".other", { force: true });
  }
  // With the file removed, more than a minute after the latest refusal: full again.
  latest += 2 * MINUTE;
  assert.deepEqual(await many([latest, latest + 1]), ["RECORDED", "RECORDED"], "removed by the operator: rebuilt from the history (full after a quiet minute)");
  assert.equal(signedCount(p.history) + pendingCount(p.history), limited, "every RATE_LIMITED answer is counted (" + limited + "), signed or pending");
});

// G2 (the Coordinator's ruling 20261122T170927Z, on Astra-Sec 20261122T163650Z section 2): the bucket is a cache of the
// history. Its entry is used only while it names the actor's latest refusal record (event id and position) with that
// record's time and at most maxPerMinute - 1 tokens; anything else is rebuilt: empty at the latest refusal, refilling.
const latestRefusalOf = (history) => {
  const events = eventsOf(history);
  for (let i = events.length - 1; i >= 0; i--) if (events[i].type === "REQUEST_REFUSED" && events[i].data.request.actorId === AGENT) return { eventId: events[i].id, position: i, evaluationTime: events[i].data.evaluationTime };
  return undefined;
};
const boundEntry = (history, fields) => { const l = latestRefusalOf(history); return JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: { [AGENT]: { tokens: 5, at: l.evaluationTime, refusalEventId: l.eventId, refusalPosition: l.position, ...fields } } }); };
async function inProcess() {
  const { recordToolRefusal } = await import("../dist/index.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await hookProject({ fenced: false }), config = loadConfigFile(join(p.dir, "irontrellis-hook.json"));
  let n = 0;
  const refuse = async (at) => {
    resetRefusalRateLimitsForTests(); // a fresh process: its own bucket starts full
    const r = await recordToolRefusal(config, "wb", { action: "call-mcp", resource: "mcp:g" + (n++), code: "NO_AUTHORITY", withoutSession: true }, () => at);
    return r?.eventId !== undefined ? "RECORDED" : r?.reason;
  };
  const many = async (ats) => { const out = []; for (const at of ats) out.push(await refuse(at)); return out; };
  return { p, config, refuse, many, bucket: p.history + ".refusals.bucket" };
}
/** Whether refusal times conform to the token bucket (burst maxPerMinute, one per 60 s / maxPerMinute), as GCRA. */
const conforms = (times) => { let tat = -Infinity; const T = MINUTE / MAX, tau = (MAX - 1) * T; for (const t of times) { if (tat > t + tau) return false; tat = Math.max(tat, t) + T; } return true; };

test("item 6 G2 controls: (a) two refusals at the same millisecond, then the earlier valid bucket image restored: not trusted (it names an earlier refusal), rebuilt empty, recording again one refill interval later; (b) a well-formed full current entry and a future entry: rebuilt, not trusted; (c) zero tokens with a far-future time: rebuilt, recording again one refill interval after the latest refusal, not at that time; (d) a writer that resets the file to full after every refusal: the history still shows no more than the policy's rate", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  // (a)
  const a = await inProcess(), T = Date.now() + 5_000;
  assert.deepEqual(await a.many([T]), ["RECORDED"]);
  const image = readFileSync(a.bucket, "utf8");
  assert.deepEqual(await a.many([T]), ["RECORDED"], "(a) a second refusal at the same millisecond");
  writeFileSync(a.bucket, image);
  assert.deepEqual(await a.many([T, T + 9_999]), ["RATE_LIMITED", "RATE_LIMITED"], "(a) the restored image names the earlier refusal: rebuilt empty at the latest");
  assert.deepEqual(await a.many([T + 10_000]), ["RECORDED"], "(a) one refill interval after the latest refusal");
  // (b)
  const b = await inProcess(), U = Date.now() + 5_000;
  assert.deepEqual(await b.many([U]), ["RECORDED"]);
  writeFileSync(b.bucket, boundEntry(b.p.history, { tokens: 6 }));
  assert.deepEqual(await b.many([U + 1]), ["RATE_LIMITED"], "(b) a full entry naming the latest refusal: more than a take leaves, rebuilt");
  writeFileSync(b.bucket, boundEntry(b.p.history, { at: latestRefusalOf(b.p.history).evaluationTime + MINUTE }));
  assert.deepEqual(await b.many([U + 2]), ["RATE_LIMITED"], "(b) a future entry: a time later than the refusal's, rebuilt");
  assert.deepEqual(await b.many([U + 10_000]), ["RECORDED"], "(b) recording again one refill interval after the latest refusal");
  // (c)
  const c = await inProcess(), V = Date.now() + 5_000;
  assert.deepEqual(await c.many([V]), ["RECORDED"]);
  writeFileSync(c.bucket, boundEntry(c.p.history, { tokens: 0, at: V + 1_000_000_000 }));
  assert.deepEqual(await c.many([V + 10_000]), ["RECORDED"], "(c) zero tokens, far-future time: rebuilt, silenced for one refill interval only");
  // (d)
  const d = await inProcess(), W = Date.now() + 5_000, outcomes = [];
  for (let s = 0; s <= 60; s++) {
    outcomes.push(await d.refuse(W + s * 1_000));
    if (latestRefusalOf(d.p.history) !== undefined) writeFileSync(d.bucket, boundEntry(d.p.history, { tokens: MAX })); // reset to full after every refusal
  }
  const times = eventsOf(d.p.history).filter((e) => e.type === "REQUEST_REFUSED").map((e) => e.data.evaluationTime);
  assert.ok(conforms(times), "(d) the recorded refusals conform to the policy: " + JSON.stringify(times.map((t) => t - W)));
  assert.ok(times.length <= MAX + MAX, "(d) at most a burst and a minute's refill in 61 s: " + times.length);
  assert.equal(outcomes.filter((o) => o === "RECORDED").length, times.length);
});

test("item 6 G2 (iii): a bucket that fails custody (a symbolic link to a full, well-formed bucket) makes every hook refusal RATE_LIMITED (counted, not recorded), and the hook's reply is byte-identical to its reply without it", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  if (!POSIX) return; // Windows: no O_NOFOLLOW; the directory's ACL (docs/PLATFORMS.md §3)
  const control = await hookProject(), expected = callSync(control, "mcp__s0__op", {}, "toolu_wb_iii");
  const p = await hookProject(), bucket = p.history + ".refusals.bucket";
  writeFileSync(bucket + ".target", JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: {} }), { mode: 0o600 });
  symlinkSync(bucket + ".target", bucket);
  const r = callSync(p, "mcp__s0__op", {}, "toolu_wb_iii");
  assert.deepEqual([r.status, r.stdout, r.stderr], [expected.status, expected.stdout, expected.stderr], "the same reply");
  assert.deepEqual(added(p).filter((e) => e.type === "REQUEST_REFUSED"), [], "nothing recorded: the fail-closed state");
  assert.equal(pendingCount(p.history), 1, "the refusal is counted (pending)");
});

test("item 6 G5: a refusal append that loses to a head move (another writer appends while this one signs) re-snapshots and retries within the same recordBudgetMs, its token taken under the lock again: recorded once, CONNECTOR and the session's CORE path alike", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const { recordToolRefusal } = await import("../dist/index.js");
  const { loadConfigFile } = await import("../dist/config.js");
  t.after(() => setH2AwaitHook(undefined));
  for (const kind of ["CONNECTOR", "CORE"]) {
    const p = await hookProject({ fenced: false }), config = loadConfigFile(join(p.dir, "irontrellis-hook.json")), cfg = configOf(p.dir);
    const owner = openLocalOwner({ historyFile: p.history, domain: cfg.domain, owner: cfg.owner, controller: cfg.controller, now: () => Date.now() });
    let signs = 0, moved = false;
    setH2AwaitHook((name) => {
      if (name !== "execution/guardedSigner/signHash:1") return undefined;
      signs += 1;
      if (moved) return undefined;
      moved = true;
      return owner.createAgent({ id: "bystander-" + kind.toLowerCase() }).then(() => undefined); // the head moves while this writer signs
    });
    resetRefusalRateLimitsForTests();
    const from = eventsOf(p.history).length;
    const r = await recordToolRefusal(config, "wb", kind === "CONNECTOR" ? { action: "call-mcp", resource: "mcp:g5", code: "NO_AUTHORITY", withoutSession: true } : { action: "call-mcp", resource: "mcp:g5" }, () => Date.now(), 2_000);
    setH2AwaitHook(undefined);
    owner.close?.();
    const events = eventsOf(p.history).slice(from);
    assert.equal(typeof r?.eventId, "string", kind + ": recorded after the retry: " + JSON.stringify(r));
    assert.deepEqual(events.map((e) => e.type), ["AGENT_CREATED", "REQUEST_REFUSED"], kind + ": the bystander's event, then the refusal, once");
    assert.equal(events[1].data.refusalSource, kind, kind);
    assert.equal(signs, 2, kind + ": signed twice (the first append lost to the head move)");
  }
});

// Astra-Sec 20261122T212820Z G2 (the Coordinator's 20261122T214118Z item 2): a take whose write or close fails after the
// temporary file's exclusive create removes it. The failure is injected through node:fs (syncBuiltinESMExports makes the
// named imports of the built modules see it) on that file's descriptor only; everything else runs unchanged.
test("item 6 G2 amend: a bucket take whose write or close fails after the temporary file's exclusive create leaves no <bucket>.<pid>.<random>.tmp and appends nothing to the history (the refusal fails closed: RATE_LIMITED, counted)", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const real = { openSync: fs.openSync, writeSync: fs.writeSync, closeSync: fs.closeSync };
  const restore = () => { Object.assign(fs, real); syncBuiltinESMExports(); };
  t.after(restore);
  const TEMPORARY = /\.refusals\.bucket\.\d+\.[0-9a-f]{8}\.tmp$/;
  const injected = (op) => Object.assign(new Error("injected " + op + " failure"), { code: "EIO" });
  for (const failing of ["writeSync", "closeSync"]) {
    const x = await inProcess(), T = Date.now() + 5_000;
    assert.deepEqual(await x.many([T]), ["RECORDED"], failing + ": the bucket exists (one take written)");
    const temporaries = new Set();
    let failed = 0;
    fs.openSync = function (path, ...args) { const fd = real.openSync.call(this, path, ...args); if (typeof path === "string" && TEMPORARY.test(path)) temporaries.add(fd); return fd; };
    fs.writeSync = function (fd, ...args) { if (failing === "writeSync" && temporaries.has(fd)) { failed += 1; throw injected("writeSync"); } return real.writeSync.call(this, fd, ...args); };
    fs.closeSync = function (fd, ...args) { const ours = temporaries.delete(fd); const r = real.closeSync.call(this, fd, ...args); if (ours && failing === "closeSync") { failed += 1; throw injected("closeSync"); } return r; };
    syncBuiltinESMExports();
    const from = eventsOf(x.p.history).length, image = readFileSync(x.bucket, "utf8"), pending = pendingCount(x.p.history);
    let out;
    try { out = await x.many([T + 1]); } finally { restore(); }
    assert.equal(failed, 1, failing + ": the failure was injected once, on the temporary file");
    assert.deepEqual(out, ["RATE_LIMITED"], failing + ": the take fails closed");
    assert.equal(eventsOf(x.p.history).length, from, failing + ": nothing appended to the history");
    assert.deepEqual(readdirSync(dirname(x.bucket)).filter((f) => TEMPORARY.test(f)), [], failing + ": no temporary file left beside the bucket");
    assert.equal(readFileSync(x.bucket, "utf8"), image, failing + ": the bucket unchanged");
    assert.equal(pendingCount(x.p.history), pending + 1, failing + ": the refusal is counted (pending)");
  }
});

// Astra-Sec 20261122T212820Z G5 (the Coordinator's 20261122T214118Z item 3): once a wait has used up the budget, no
// further write is started and the retained HISTORY_CONFLICT is the answer. A test clock drives both the budget and the
// wait, so the edge is reached every run, whatever the jitter.
test("item 6 G5 amend: retryingConflicts on a test clock: when the wait uses up the remaining budget no write is started and the last HISTORY_CONFLICT is propagated; the count of writes does not grow afterwards", async () => {
  const { retryingConflicts } = await import("../dist/refusals.js");
  for (const budget of [1, 2, 7, 33, 250]) {
    let clock = 0, last;
    const writesAt = [];
    const write = async () => { writesAt.push(clock); last = Object.assign(new Error("the head moved"), { code: "HISTORY_CONFLICT" }); throw last; };
    const left = () => Math.max(0, budget - clock);
    const sleep = async (ms) => { clock += ms; };
    await assert.rejects(retryingConflicts(write, left, sleep), (error) => error === last && error.code === "HISTORY_CONFLICT", budget + ": the last write's HISTORY_CONFLICT");
    assert.equal(clock, budget, budget + ": the waits used up exactly the budget");
    assert.ok(writesAt.length >= 1 && writesAt.every((at) => at < budget), budget + ": every write started with time left: " + writesAt.join(","));
    const n = writesAt.length;
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(writesAt.length, n, budget + ": no write after the answer");
  }
  // Another error is not retried; a write that succeeds is the answer.
  let calls = 0;
  await assert.rejects(retryingConflicts(async () => { calls += 1; throw Object.assign(new Error("busy"), { code: "STORE_BUSY" }); }, () => 100, async () => {}), { code: "STORE_BUSY" });
  assert.equal(calls, 1, "a STORE_BUSY is not retried here");
  let tries = 0;
  const ok = await retryingConflicts(async () => { tries += 1; if (tries < 3) throw Object.assign(new Error("moved"), { code: "HISTORY_CONFLICT" }); return { eventId: "e" }; }, () => 100, async () => {});
  assert.deepEqual([ok, tries], [{ eventId: "e" }, 3], "recorded on the third try while time is left");
});


// ---------------------------------------------------------------- MR-474 (named for Astra): timer-decided outcomes
// A cause or outcome comes from the timer's own result, never from a clock read after the timer fired (a timer can fire
// before performance.now() reaches its time on a loaded machine). The red arms use a clock lag: the deciding timer fires at
// its time, and from the moment it is set the clock the code reads afterwards lags 20 ms behind, so a clock read after it
// still says time is left while the timer has already decided.

/** The frame `i` of a stack (0 is the "Error" line). */
const frameAt = (stack, i) => stack.split("\n")[i] ?? "";
/**
 * Clock lag for an in-process call: setTimeout is wrapped once; the deciding timer (matched by `which` on its creation stack)
 * fires at its time on a virtual clock that jumps there at once, and performance.now() from then on reads 20 ms behind that
 * time. Every other timer is untouched (`observe`, when given, sees each creation stack). Restored in t.after.
 */
function clockLag(t, which, { observe } = {}) {
  const realSetTimeout = globalThis.setTimeout, own = Object.getOwnPropertyDescriptor(performance, "now"), realNow = performance.now.bind(performance);
  let shift = 0;
  const state = { on: false, ms: undefined };
  Object.defineProperty(performance, "now", { configurable: true, writable: true, value: () => realNow() + shift });
  globalThis.setTimeout = function (fn, ms, ...args) {
    const stack = new Error().stack ?? "";
    observe?.(stack);
    if (!state.on && which(stack)) {
      state.on = true; state.ms = ms;
      shift = (ms ?? 0) - 20; // the virtual clock reaches the timer's time now; the clock the code reads lags 20 ms behind it
      fn(...args); // the timer fires at its (virtual) time
      return realSetTimeout(() => {}, 0);
    }
    return realSetTimeout.call(this, fn, ms, ...args);
  };
  t.after(() => { globalThis.setTimeout = realSetTimeout; if (own !== undefined) Object.defineProperty(performance, "now", own); else delete performance.now; });
  return state;
}
const settle = () => new Promise((resolve) => setImmediate(() => setTimeout(resolve, 600))); // writes left running land

test("MR-474 (3) retryingConflicts, clock lag: the wait planned to the end of the budget decides; no write starts after it, though left() read after it still says time is left", async () => {
  const { retryingConflicts } = await import("../dist/refusals.js");
  for (const budget of [7, 33]) {
    let clock = 0, lag = 0, lagged = false, last;
    const writesAt = [];
    const write = async () => { writesAt.push(clock); last = Object.assign(new Error("the head moved"), { code: "HISTORY_CONFLICT" }); throw last; };
    const left = () => Math.max(0, budget - (clock - lag));
    // The deciding wait (planned to use up what is left) fires at its time; from when it is set, left() reads 20 ms behind.
    const sleep = async (ms) => { if (!lagged && ms >= left()) { lagged = true; lag = 20; } clock += ms; };
    await assert.rejects(retryingConflicts(write, left, sleep), (error) => error === last && error.code === "HISTORY_CONFLICT", budget + ": the last write's HISTORY_CONFLICT");
    assert.ok(lagged, budget + ": premise: the wait to the end of the budget was set and the clock lag switched on");
    assert.ok(writesAt.every((at) => at < budget), budget + ": a write started at or after the end of the budget, after the wait that used it up (the lagging clock read time left): writes at " + writesAt.join(","));
  }
});

test("MR-474 (5) hook refusals.ts 155->158, clock lag: a template refusal recorded, its side line's wait decided by its timer: the counts get no budget (only made durable), no count event is signed", withLinuxAccountSkip({ skip: !POSIX && "POSIX hook project (the side log's custody)", timeout: 60_000 }), async (t) => {
  const { recordToolRefusal } = await import("../dist/refusals.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await hookProject({ fenced: false });
  const config = loadConfigFile(join(p.dir, "irontrellis-hook.json"));
  for (let i = 0; i < 3; i++) countIfRateLimited(config.history, AGENT, Date.now(), { recorded: false, reason: "RATE_LIMITED" });
  // The deciding timer: the side line's wait, set in recordToolRefusal itself (not withinBudget's, not a retry's).
  const lag = clockLag(t, (stack) => frameAt(stack, 2).includes("/dist/refusals.js") && !stack.includes("withinBudget") && !stack.includes("retryingConflicts"));
  const r = await recordToolRefusal(config, "wb", { action: "write-file", resource: "file:/wb/mr474", code: "NO_AUTHORITY", template: TEMPLATE, rendersToolInput: true }, () => Date.now(), 2000);
  assert.ok(r !== undefined && "eventId" in r, "premise: the template refusal was recorded: " + JSON.stringify(r));
  assert.ok(lag.on, "premise: the side line's wait was set and decided by its timer, the clock lag switched on");
  await settle();
  assert.equal(signedCount(p.history), 0, "a count event was signed after the side line's timer had used up the budget (the clock read 20 ms behind still said time was left)");
  assert.equal(pendingCount(p.history), 3, "the counts are made durable in the pending file");
});

test("MR-474 (5) hook refusals.ts 191->195, clock lag: the drain recorded a spooled entry, then the refusal's own bound was decided by its timer (spooled): the counts get no budget (only made durable), no count write is started", withLinuxAccountSkip({ skip: !POSIX && "POSIX hook project", timeout: 60_000 }), async (t) => {
  const { recordToolRefusal } = await import("../dist/refusals.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = await hookProject({ fenced: false });
  const config = loadConfigFile(join(p.dir, "irontrellis-hook.json"));
  fs.appendFileSync(config.history + ".refusals.spool", JSON.stringify({ version: REFUSAL_SPOOL_VERSION, refusalId: "0x" + randomBytes(32).toString("hex"), attemptedAt: Date.now(), request: { actorId: AGENT, action: "call-mcp", resource: "mcp:mr474-drained" } }) + "\n");
  for (let i = 0; i < 3; i++) countIfRateLimited(config.history, AGENT, Date.now(), { recorded: false, reason: "RATE_LIMITED" });
  // The deciding timer: boundedRefusal's (the refusal's own bound), not the drain's (withinDeadline). Observed: a count write
  // started with a budget (Core's flushRateCounts sets its deadline timer only once it has claimed batches to sign).
  let countWrites = 0;
  const lag = clockLag(t, (stack) => frameAt(stack, 2).includes("/refusal-spool.") && stack.includes("boundedRefusal") && !stack.includes("withinDeadline"),
    { observe: (stack) => { if (frameAt(stack, 2).includes("/refusal-counts.") && stack.includes("flushRateCounts")) countWrites += 1; } });
  const r = await recordToolRefusal(config, "wb", { action: "call-mcp", resource: "mcp:mr474-own", code: "NO_AUTHORITY" }, () => Date.now(), 2000);
  assert.ok(lag.on, "premise: the refusal's bound was set and decided by its timer, the clock lag switched on");
  assert.equal(r?.reason, "SPOOLED", "premise: the bound's timer decided (spooled): " + JSON.stringify(r));
  await settle();
  assert.ok(added(p).some((e) => e.type === "REQUEST_REFUSED" && e.data.request.resource === "mcp:mr474-drained"), "premise: the drain recorded the spooled entry");
  assert.equal(countWrites, 0, "a count write was started (batches claimed and signed with a budget) after the refusal's bound timer had used up the budget (the clock read 20 ms behind still said time was left)");
  assert.equal(signedCount(p.history), 0, "a count event was signed after the refusal's bound timer had used up the budget (the clock read 20 ms behind still said time was left)");
  assert.equal(pendingCount(p.history), 3, "the counts are made durable in the pending file");
});
