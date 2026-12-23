/**
 * A-38.1 / KNOWN-ISSUES 70: the hook's deny path drains the refusal spool first. Each waiting entry used to re-open the
 * history to ask whether it was already recorded, so the verdict waited for one store open per entry (measured: 7.6 s
 * for 60 entries at 2,009 events). The drain now reads the recorded refusals once, and the drain and this refusal share
 * one recordBudgetMs, so a large spool on a large history still answers within about one budget.
 *
 * MR-111 (the Vast VM 6 failure: 5 recorded in 250 ms where 6 were expected): the slow-storage cases no longer depend on
 * machine speed. Storage cost is counted on a virtual clock (each fsync advances it; performance.now reads it during the
 * call), so what the budget covers is the same on every machine:
 *  - cap reached (1 virtual ms per fsync): the 250 ms budget comfortably covers A-23's 6 recorded entries and many
 *    rate-limited ones, so RECORDED is exactly 6, then the budget stops the drain and the rest stays spooled;
 *  - budget first (20 virtual ms per fsync): the budget is spent before the cap, fewer than 6 are recorded, the drain stops
 *    at the budget, nothing is lost and every rate-limited entry is counted.
 *
 * Two regimes, each made deterministic (DRAIN-BOUND-SCOPING-01). The earlier single test assumed that 600 waiting entries
 * always use up the 250 ms budget; on fast storage the drain finishes them within it (6 recorded, then A-23's rate limit
 * makes the rest cheap), and the call's own refusal then meets A-23's RATE_LIMITED, not SPOOLED:
 *  - slow storage (every fsync 1 ms slower, simulated in this process): the drain reaches the shared deadline, the
 *    entries it did not reach stay spooled, and the call's own refusal is spooled at once (SPOOLED);
 *  - a budget the drain cannot use up (10 s): the drain records 6 entries and rate-limits the other 594 (A-23, 6 per
 *    minute per actor), the spool is empty, and the call's own refusal is RATE_LIMITED.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { createLocalDomain, createLocalOwner, openHistoryStore, openLocalOwner, pendingRateCounts, rateCountsOf } from "@ramex-labs/irontrellis";
import { tracked } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { macProjectSet } from "./support/mac-account.mjs"; const MAC = macProjectSet(); // MR-586 addendum 8 (3): on macOS each project of this file has a private test account, published before its first host event
import { storeCounters, resetStoreCountersForTests } from "@ramex-labs/irontrellis/test-seams"; // TEST-SEAMS-01: test-only

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const STATE_HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const run = (args, cwd, stdin = "") => noHang(spawnSync(process.execPath, [BIN, ...(MAC?.of(cwd)?.args(args) ?? args)], { cwd, input: stdin, encoding: "utf8", env: (MAC?.of(cwd)?.beforeRun(args), MAC?.of(cwd)?.env()) ?? { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME }, timeout: HANG_MS }), "irontrellis-hook " + args.join(" "));
const sessionStart = (dir) => JSON.stringify({ session_id: "cc-session-1", transcript_path: `${dir}/.claude/transcript.jsonl`, cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" });
const WAITING = 600;
const CASE_A_COST = 1, CASE_B_COST = 20; // virtual ms per fsync

/** A 300-event history with the hook set up and 600 refusals of its agent waiting in the spool (attempted 2 min ago). */
async function waitingSpool() {
  const { loadConfigFile } = await import("../dist/config.js");
  const dir = MAC?.create("irontrellis-hook-") ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-"))));
  const historyFile = join(dir, "history.jsonl");
  const created = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "principal:owner", controller: "controller:irontrellis-hook", now: () => Date.now() });
  created.close();
  const init = run(["init", "--history", "history.jsonl", "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"], dir);
  assert.equal(init.status, 0, init.stderr);
  const start = run(["claude-code", "SessionStart"], dir, sessionStart(dir));
  assert.equal(start.status, 0, start.stderr);
  const config = loadConfigFile(join(dir, "irontrellis-hook.json"));
  const owner = await openLocalOwner({ historyFile, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
  for (let i = 0; i < 300; i += 1) await owner.createAgent({ id: `filler-${i}` });
  owner.close();
  const spool = `${historyFile}.refusals.spool`;
  for (let i = 0; i < WAITING; i += 1) {
    appendFileSync(spool, JSON.stringify({ version: "irontrellis-refusal-spool/1", refusalId: `0x${randomBytes(32).toString("hex")}`, attemptedAt: Date.now() - 120_000, request: { actorId: config.agentId, action: "call-mcp", resource: `mcp:waiting-${i}` } }) + "\n");
  }
  // What one open of this history costs here, for a machine-independent time bound.
  const opening = performance.now();
  openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const openSeconds = (performance.now() - opening) / 1000;
  const spoolLines = () => (existsSync(spool) ? readFileSync(spool, "utf8").split("\n").filter((l) => l.trim() !== "") : []);
  const sideLog = () => (existsSync(`${historyFile}.refusals.log`) ? readFileSync(`${historyFile}.refusals.log`, "utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l).outcome) : [])
    .reduce((tally, outcome) => ({ ...tally, [outcome]: (tally[outcome] ?? 0) + 1 }), {});
  // What A-23 turned away is counted: signed into REFUSALS_RATE_LIMITED, or waiting as unsigned local counts.
  const signedCount = () => rateCountsOf(openHistoryStore(historyFile, { inspect: true, witness: false }).state()).find((a) => a.actorId === config.agentId)?.total ?? 0;
  const pendingCount = () => pendingRateCounts(historyFile).get(config.agentId)?.count ?? 0;
  return { config, openSeconds, spoolLines, sideLog, signedCount, pendingCount };
}

/** The deny path once, with its history opens counted and its time measured. */
async function denyOnce(config, budget, now = () => performance.now()) {
  const { recordToolRefusal } = await import("../dist/index.js");
  resetStoreCountersForTests();
  const started = now();
  const live = await recordToolRefusal(config, "cc-session-1", { action: "call-mcp", resource: "mcp:live" }, () => Date.now(), budget);
  return { live, seconds: (now() - started) / 1000, opens: storeCounters.resumes + storeCounters.fullReplays };
}


// MR-111: the storage cost is COUNTED, never slept. Every fsync (the side log's, the spool's, the history's) advances a
// virtual clock by costMs, and performance.now (the one clock the drain's budget reads: refusals.ts left(), Core's
// drainRefusalSpool deadline) reads that clock for the length of the call. The real fsyncs still run, but no real time
// is waited or measured, so a slow machine cannot change how many entries the budget covers.
const realNow = performance.now.bind(performance);
const ownNow = Object.getOwnPropertyDescriptor(performance, "now");
function virtualStorage(t, costMs) {
  const fs = createRequire(import.meta.url)("node:fs");
  const fsync = fs.fsyncSync, base = realNow();
  const clock = { fsyncs: 0, advanced: 0, costMs };
  fs.fsyncSync = (fd) => { clock.fsyncs += 1; clock.advanced += costMs; return fsync(fd); };
  performance.now = () => base + clock.advanced;
  syncBuiltinESMExports();
  const restore = () => {
    fs.fsyncSync = fsync;
    if (ownNow === undefined) delete performance.now; else Object.defineProperty(performance, "now", ownNow);
    syncBuiltinESMExports();
  };
  t.after(restore);
  return { clock, restore };
}
let recordedWithCap; // case A's RECORDED count, for case B
const BUDGET = 250; // virtual ms
const afterCall = (s, r, clock, label, t) => {
  const left = s.spoolLines(), tally = s.sideLog();
  t.diagnostic(`${label}: ${r.seconds.toFixed(2)} s real, ${clock.advanced} ms virtual (${clock.fsyncs} fsyncs), ${r.opens} opens; live ${JSON.stringify(r.live)}; spool left ${left.length}; side log ${JSON.stringify(tally)}`);
  return { left, tally };
};
// Shared checks: bounded opens, the call's own refusal spooled, nothing lost, every rate-limited entry counted.
function commonAssertions(s, r, left, tally) {
  assert.ok(r.opens <= 4, `the deny path opened the history ${r.opens} times`);
  assert.deepEqual(r.live, { recorded: false, reason: "SPOOLED" });
  assert.equal(left.filter((l) => l.includes("mcp:live")).length, 1, "the call's own refusal is in the spool");
  const reached = (tally.RECORDED ?? 0) + (tally.RATE_LIMITED ?? 0);
  assert.ok(reached < WAITING && left.length - 1 === WAITING - reached, `the entries not reached stay spooled (${reached} reached, ${left.length - 1} left)`);
  assert.equal(reached + left.length - 1, WAITING, "none lost");
  // Every refusal the drain rate-limited is counted, none lost: with no budget left the batch is only made durable.
  assert.equal(s.signedCount() + s.pendingCount(), tally.RATE_LIMITED ?? 0, `signed ${s.signedCount()} + pending ${s.pendingCount()}`);
}

test("A-38.1 (KNOWN-ISSUES 70), slow storage, A-23 cap reached: with 600 refusals waiting on a 300-event history, the deny path opens the history a bounded number of times, the drain records 6 (A-23) and rate-limits more until the shared recordBudgetMs (virtual) is spent, the entries it did not reach stay spooled, and the call's own refusal is SPOOLED at once", withLinuxAccountSkip({ timeout: 300_000 }), async (t) => {
  const s = await waitingSpool();
  const { clock } = virtualStorage(t, CASE_A_COST);
  const r = await denyOnce(s.config, BUDGET, realNow);
  const { left, tally } = afterCall(s, r, clock, "slow storage, cap reached", t);
  // Before the A-38.1 fix: one open per waiting entry (here 600, and about 600 x the open time).
  commonAssertions(s, r, left, tally);
  assert.equal(tally.RECORDED, 6, "A-23: 6 per minute per actor");
  recordedWithCap = tally.RECORDED;
  // The drain stops within the budget on the virtual clock: it is spent (it did not finish 600), and the overshoot is at
  // most the one entry in progress when the deadline passed (its fsyncs), never a further entry.
  assert.ok(clock.advanced >= BUDGET, `the drain stopped before the budget was spent (${clock.advanced} ms)`);
  assert.ok(clock.advanced <= BUDGET + 15 * CASE_A_COST, `the drain ran ${clock.advanced} virtual ms past a ${BUDGET} ms budget`);
  // Loose real-time sanity only (before the fix this took about 30 s for 600): no machine takes this long.
  assert.ok(r.seconds < 120, `the deny path took ${r.seconds.toFixed(2)} s`);
});

test("A-38.1 (KNOWN-ISSUES 70), slow storage, budget cuts the drain short: when each write costs so much that the shared recordBudgetMs (virtual) is spent before A-23's cap, the drain stops at the budget with fewer than 6 recorded, opens stay bounded, the unreached entries stay spooled, and every rate-limited entry is counted", withLinuxAccountSkip({ timeout: 300_000 }), async (t) => {
  const s = await waitingSpool();
  const { clock } = virtualStorage(t, CASE_B_COST);
  const r = await denyOnce(s.config, BUDGET, realNow);
  const { left, tally } = afterCall(s, r, clock, "slow storage, budget first", t);
  commonAssertions(s, r, left, tally);
  assert.ok((tally.RECORDED ?? 0) <= 6 && (tally.RECORDED ?? 0) < (recordedWithCap ?? 6), `RECORDED ${tally.RECORDED ?? 0} (the cap case recorded ${recordedWithCap ?? 6})`);
  assert.ok(clock.advanced >= BUDGET, `the drain stopped before the budget was spent (${clock.advanced} ms)`);
  assert.ok(clock.advanced <= BUDGET + 15 * CASE_B_COST, `the drain ran ${clock.advanced} virtual ms past a ${BUDGET} ms budget`);
  assert.ok(r.seconds < 120, `the deny path took ${r.seconds.toFixed(2)} s`);
});

test("A-38.1 with A-23, a budget the drain does not use up: the drain records 6 waiting refusals and rate-limits the other 594 (6 per minute per actor), the spool is empty, and the call's own refusal is RATE_LIMITED", withLinuxAccountSkip({ timeout: 300_000 }), async (t) => {
  const s = await waitingSpool();
  const r = await denyOnce(s.config, 10_000);
  const left = s.spoolLines(), tally = s.sideLog();
  t.diagnostic(`within budget: ${r.seconds.toFixed(2)} s, ${r.opens} opens; live ${JSON.stringify(r.live)}; spool left ${left.length}; side log ${JSON.stringify(tally)}`);
  assert.ok(r.opens <= 4, `the deny path opened the history ${r.opens} times`);
  assert.deepEqual(tally, { RECORDED: 6, RATE_LIMITED: WAITING - 6 });
  assert.deepEqual(left, [], "every waiting entry was drained (recorded or rate-limited); the own refusal was not spooled");
  assert.deepEqual(r.live, { recorded: false, reason: "RATE_LIMITED" });
  // The 594 the drain rate-limited plus the call's own are signed into one REFUSALS_RATE_LIMITED by the agent's session.
  assert.equal(s.signedCount(), WAITING - 6 + 1);
  assert.equal(s.pendingCount(), 0);
});
