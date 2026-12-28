// RATE-LIMIT-COUNT-SCOPING-01..03, Astra's reviews 203700Z/204900Z, the Coordinator's GO: refusals A-23's rate
// limit turns away are counted per process, made durable in <history>.refusals.ratelimited, and signed into a
// REFUSALS_RATE_LIMITED count (format 2.2). These tests cover the event, replay, the crash boundaries of the flush, concurrent
// writers, the caps, saturation, the CONNECTOR signer and the 2.0/2.1 (unsigned, local) path.
import test from "node:test";
import * as seamsLive from "#test-seams";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { createRequire, syncBuiltinESMExports } from "node:module";
import { pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { inWords, measured, stallOf } from "./helpers/machine-time.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalRuntime, openHistoryStore, replay, rateCountsOf, pendingRateCounts, rateCountPendingPathFor, flushRateCounts, runningRateCount, RATE_COUNT_PENDING_VERSION } = core;
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const SRC = pathToFileURL(join(import.meta.dirname, "..", "src", "index.ts")).href;
const SUITES = pathToFileURL(join(import.meta.dirname, "..", "src", "crypto", "suites.ts")).href;
const HOUR = 3_600_000;

async function setup(t, { versionSet } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ratecount-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), ...(versionSet === undefined ? {} : { versionSet }) };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createAgent({ id: "hook" });
  const bea = generateKeyPair("ed25519", "key:bea"), hook = generateKeyPair("ed25519", "key:hook");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: bea.credential, expiresAt: Date.now() + HOUR });
  await owner.admitRuntime({ session: "session:hook", agent: "hook", epoch: 1, key: "key:hook", credential: hook.credential, expiresAt: Date.now() + HOUR });
  const { versionSet: _v, ...runtimeConfig } = config;
  const runtimeOf = (who = "bea") => openLocalRuntime({ ...runtimeConfig, session: `session:${who}`, signHash: signHashWith(who === "bea" ? bea : hook), witness: false });
  const state = () => openHistoryStore(config.historyFile, { inspect: true, witness: false }).state();
  const counts = () => state().events.filter((e) => e.type === "REFUSALS_RATE_LIMITED");
  return { dir, config, owner, bea, hook, runtimeOf, state, counts, h: config.historyFile };
}
const refused = (n) => ({ actorId: "bea", action: "read", resource: `nowhere:${n}`, claimedAt: Date.now() });
/** Records refusals of bea until `limited` were rate-limited (the first 6 per process are recorded). */
async function rateLimit(rt, limited, from = 0, connectorId = undefined) {
  let n = from, seen = 0;
  // A-38.4: the hook's connector records the actor's refusal as a CONNECTOR refusal (attested by its own session).
  const connector = connectorId === undefined ? {} : { connector: { connectorId, refusalCode: "rule-denied", detailDigest: `0x${"cd".repeat(32)}` } };
  while (seen < limited) {
    const r = await rt.recordRefusal({ request: refused(n++), ...connector });
    if (r.recorded === false && r.reason === "RATE_LIMITED") seen += 1;
  }
  return n;
}
// The batch lines of the pending file (a header line, which carries the cap ruling's overflow counters, has no actorId).
const pendingLines = (h) => (existsSync(rateCountPendingPathFor(h)) ? readFileSync(rateCountPendingPathFor(h), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((b) => Object.hasOwn(b, "actorId")) : []);
// A `.tmp` left by a crash during a claim write was never renamed into place: it is not a claim, and nothing reads it.
const claimFiles = (h) => readdirSync(dirname(h)).filter((n) => n.startsWith(`${basename(rateCountPendingPathFor(h))}.claimed.`) && !n.endsWith(".tmp"));
const line = (batchId, count, extra = {}) => `${JSON.stringify({ version: RATE_COUNT_PENDING_VERSION, actorId: "bea", batchId, count, firstAttemptAt: Date.now() - 1000, lastAttemptAt: Date.now() - 500, merged: false, saturated: false, ...extra })}\n`;
/** A pid that no longer runs (a child that exited), for claim files of a "crashed" process on this host. */
const deadPid = () => spawnSync(process.execPath, ["-e", ""]).pid;
const claimPathOf = (h, pid) => join(dirname(h), `${basename(rateCountPendingPathFor(h))}.claimed.${hostname()}.${pid}.deadbeef`);
const total = (state) => rateCountsOf(state).find((a) => a.actorId === "bea")?.total ?? 0;

test("a run() refusal past the rate limit is counted and signed: one REFUSALS_RATE_LIMITED, signedBy SESSION, replay ACCEPTED", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  await rateLimit(rt, 5);
  assert.equal(runningRateCount(f.h, "bea"), 5);
  const flushed = await rt.flushRateCounts("bea");
  assert.equal(flushed.written.length, 1);
  assert.equal(flushed.written[0].count, 5);
  const [event] = f.counts();
  assert.equal(event.data.signedBy, "SESSION");
  assert.equal(event.data.actorId, "bea");
  assert.equal("connectorId" in event.data, false);
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
  assert.equal(total(f.state()), 5);
  assert.equal(runningRateCount(f.h, "bea"), 0);
  assert.deepEqual(pendingLines(f.h), []);
  assert.deepEqual(claimFiles(f.h), []);
  // Nothing waiting: a second flush writes nothing.
  assert.deepEqual((await rt.flushRateCounts("bea")).written, []);
  assert.equal(f.counts().length, 1);
});

test("the hook's connector session signs the actor's count: signedBy CONNECTOR, connectorId = the connector; replay ACCEPTED", async (t) => {
  const f = await setup(t);
  const connector = f.runtimeOf("hook");
  await rateLimit(connector, 3, 0, "hook");
  const flushed = await connector.flushRateCounts("bea");
  assert.equal(flushed.written[0].count, 3);
  const [event] = f.counts();
  assert.equal(event.data.signedBy, "CONNECTOR");
  assert.equal(event.data.connectorId, "hook");
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
  assert.equal(total(f.state()), 3);
});

test("a batch id is counted once: the writer refuses a second count with an id already counted, and the history is unchanged", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  const batch = { batchId: "ratelimit:00000000000000000000000000000001", count: 2, firstAttemptAt: Date.now() - 10, lastAttemptAt: Date.now() - 5, merged: false, saturated: false };
  await rt.recordRateCount({ actorId: "bea", batches: [batch] });
  const before = f.state().head;
  await assert.rejects(rt.recordRateCount({ actorId: "bea", batches: [batch] }), (e) => typeof e.code === "string");
  await assert.rejects(rt.recordRateCount({ actorId: "bea", batches: [{ ...batch, batchId: "ratelimit:c81e728d9d4c2f636f067f89cc14862c" }, { ...batch, batchId: "ratelimit:c81e728d9d4c2f636f067f89cc14862c" }] }), (e) => typeof e.code === "string");
  assert.deepEqual(f.state().head, before);
  assert.equal(total(f.state()), 2);
});

test("replay windows: overlapping windows and equal timestamps are accepted; first > last and last beyond the skew are refused", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  const at = Date.now();
  await rt.recordRateCount({ actorId: "bea", batches: [
    { batchId: "ratelimit:0cc175b9c0f1b6a831c399e269772661", count: 1, firstAttemptAt: at - 100, lastAttemptAt: at - 100, merged: false, saturated: false },
    { batchId: "ratelimit:92eb5ffee6ae2fec3ad71c777531578f", count: 4, firstAttemptAt: at - 200, lastAttemptAt: at - 50, merged: false, saturated: false },
  ] });
  // Completion in reverse order: an older window after a newer one.
  await rt.recordRateCount({ actorId: "bea", batches: [{ batchId: "ratelimit:4a8a08f09d37b73795649038408b5f33", count: 2, firstAttemptAt: at - 10_000, lastAttemptAt: at - 9_000, merged: false, saturated: false }] });
  assert.equal(total(f.state()), 7);
  await assert.rejects(rt.recordRateCount({ actorId: "bea", batches: [{ batchId: "ratelimit:8277e0910d750195b448797616e091ad", count: 1, firstAttemptAt: at, lastAttemptAt: at - 1, merged: false, saturated: false }] }), (e) => e.code === "TRANSITION_REJECTED" && /firstAttemptAt is after lastAttemptAt/.test(e.message));
  await assert.rejects(rt.recordRateCount({ actorId: "bea", batches: [{ batchId: "ratelimit:e1671797c52e15f763380b45e841ec32", count: 1, firstAttemptAt: at, lastAttemptAt: at + 3_600_000, merged: false, saturated: false }] }), (e) => e.code === "TRANSITION_REJECTED" && /lastAttemptAt is ahead of the count/.test(e.message));
  assert.equal(total(f.state()), 7);
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("crash after the append, before the claim is settled: the next flush finds the id counted and drops it (counted exactly once)", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  const id = "ratelimit:11111111111111111111111111111111";
  // The crashed process wrote its claim, then appended the count, then died.
  writeFileSync(claimPathOf(f.h, deadPid()), line(id, 9), { mode: 0o600 });
  await rt.recordRateCount({ actorId: "bea", batches: [{ batchId: id, count: 9, firstAttemptAt: Date.now() - 1000, lastAttemptAt: Date.now() - 500, merged: false, saturated: false }] });
  writeFileSync(rateCountPendingPathFor(f.h), "", { mode: 0o600 });
  const flushed = await rt.flushRateCounts("bea");
  assert.deepEqual(flushed.written, []);
  assert.equal(total(f.state()), 9);
  assert.equal(f.counts().length, 1);
  assert.deepEqual(claimFiles(f.h), [], "the orphaned claim is adopted and removed");
  assert.deepEqual(pendingLines(f.h), []);
});

test("crash before the append: the dead process's claim is adopted and written once by the next flush", async (t) => {
  const f = await setup(t);
  const id = "ratelimit:22222222222222222222222222222222";
  writeFileSync(claimPathOf(f.h, deadPid()), line(id, 4), { mode: 0o600 });
  writeFileSync(rateCountPendingPathFor(f.h), "", { mode: 0o600 });
  const flushed = await f.runtimeOf().flushRateCounts("bea");
  assert.deepEqual(flushed.written.map((b) => b.batchId), [id]);
  assert.equal(total(f.state()), 4);
  assert.deepEqual(claimFiles(f.h), []);
  // A live process's claim is never adopted (its write may still land).
  writeFileSync(claimPathOf(f.h, process.pid === 1 ? 2 : process.ppid), line("ratelimit:d0dbe915091d400bd8ee7f27f0791303", 3), { mode: 0o600 });
  assert.deepEqual((await f.runtimeOf().flushRateCounts("bea")).written, []);
  assert.equal(claimFiles(f.h).length, 1);
});

test("crash between writing the claim and rewriting the pending file: the batch is in both, and is counted once", async (t) => {
  const f = await setup(t);
  const id = "ratelimit:33333333333333333333333333333333";
  writeFileSync(claimPathOf(f.h, deadPid()), line(id, 6), { mode: 0o600 });
  writeFileSync(rateCountPendingPathFor(f.h), line(id, 6), { mode: 0o600 });
  const flushed = await f.runtimeOf().flushRateCounts("bea");
  assert.deepEqual(flushed.written.map((b) => b.batchId), [id]);
  assert.equal(total(f.state()), 6);
  assert.deepEqual(pendingLines(f.h), []);
});

test("a failed count write puts every batch back with the same ids; a write reported failed that did land is not put back", async (t) => {
  const f = await setup(t);
  const h = f.h;
  writeFileSync(rateCountPendingPathFor(h), line("ratelimit:ec6ef230f1828039ee794566b9c58adc", 2) + line("ratelimit:1d665b9b1467944c128a5575119d1cfd", 3), { mode: 0o600 });
  const store = openHistoryStore(h, { witness: false });
  const access = { locked: (critical) => store.withExclusiveWriter(() => critical()), counted: (id) => store.state().rateCountBatches.has(id) };
  const failing = { recordRateCount: () => Promise.reject(Object.assign(new Error("store busy"), { code: "STORE_BUSY" })) };
  const out = await flushRateCounts(h, "bea", failing, access);
  assert.equal(out.pendingReason, "WRITE_FAILED");
  assert.deepEqual(pendingLines(h).map((b) => b.batchId).sort(), ["ratelimit:ec6ef230f1828039ee794566b9c58adc", "ratelimit:1d665b9b1467944c128a5575119d1cfd"].sort());
  assert.deepEqual(claimFiles(h), []);
  // The write lands but is reported failed (WRITE_UNCONFIRMED): settle re-reads the history under the lock and drops it.
  const rt = f.runtimeOf();
  const landedButFailed = { recordRateCount: async (input) => { await rt.recordRateCount(input); throw Object.assign(new Error("fsync"), { code: "WRITE_UNCONFIRMED" }); } };
  const second = await flushRateCounts(h, "bea", landedButFailed, access);
  assert.equal(second.pendingReason, "WRITE_FAILED");
  assert.deepEqual(pendingLines(h), []);
  assert.equal(total(f.state()), 5);
  store.close();
});

test("a torn last line is skipped (never acknowledged); the whole lines are counted", async (t) => {
  const f = await setup(t);
  writeFileSync(rateCountPendingPathFor(f.h), line("ratelimit:83f1535f99ab0bf4e9d02dfd85d3e3f7", 2) + line("ratelimit:0f826a89cf68c399c5f4cf320c1a5842", 5).slice(0, 40), { mode: 0o600 });
  const flushed = await f.runtimeOf().flushRateCounts("bea");
  assert.deepEqual(flushed.written.map((b) => b.batchId), ["ratelimit:83f1535f99ab0bf4e9d02dfd85d3e3f7"]);
  assert.equal(total(f.state()), 2);
});

test("no budget left: the running batch is only made durable (no claim, no write); the next flush with time writes it", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  await rateLimit(rt, 2);
  const kept = await rt.flushRateCounts("bea", { deadlineMs: 0 });
  assert.equal(kept.pendingReason, "DEADLINE");
  assert.deepEqual(kept.written, []);
  assert.equal(pendingLines(f.h).length, 1);
  assert.deepEqual(claimFiles(f.h), []);
  assert.equal(f.counts().length, 0);
  const written = await rt.flushRateCounts("bea");
  assert.equal(written.written[0].count, 2);
});

test("caps: past 1,024 pending batches the oldest merge into overflow batches; the total is exact and nothing is double counted", async (t) => {
  const f = await setup(t, { versionSet: "2.1" });
  let text = "", sum = 0;
  for (let n = 0; n < 1100; n += 1) { text += line(`ratelimit:${String(n).padStart(32, "0")}`, n + 1, { firstAttemptAt: 1_000_000 + n, lastAttemptAt: 1_000_000 + n }); sum += n + 1; }
  writeFileSync(rateCountPendingPathFor(f.h), text, { mode: 0o600 });
  const rt = f.runtimeOf();
  await rateLimit(rt, 1);
  const out = await rt.flushRateCounts("bea");
  assert.equal(out.pendingReason, "VERSION_SET");
  const lines = pendingLines(f.h);
  assert.ok(lines.length <= 1024, `${lines.length} lines`);
  assert.ok(lines.some((b) => b.merged === true));
  assert.equal(lines.reduce((n, b) => n + b.count, 0), sum + 1);
  assert.equal(new Set(lines.map((b) => b.batchId)).size, lines.length);
  assert.ok(Buffer.byteLength(readFileSync(rateCountPendingPathFor(f.h))) <= 256 * 1024);
  assert.equal(pendingRateCounts(f.h).get("bea").count, sum + 1);
});

test("saturation: counts past 2^53−1 saturate and are labelled at least (a lower bound)", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  const at = Date.now();
  await rt.recordRateCount({ actorId: "bea", batches: [
    { batchId: "ratelimit:8ddf878039b70767c4a5bcf4f0c4f65e", count: Number.MAX_SAFE_INTEGER - 5, firstAttemptAt: at - 10, lastAttemptAt: at - 5, merged: false, saturated: false },
    { batchId: "ratelimit:fac989447cad2edbc89fbcba70003b36", count: 10, firstAttemptAt: at - 10, lastAttemptAt: at - 5, merged: false, saturated: false },
  ] });
  const [summary] = rateCountsOf(f.state());
  assert.equal(summary.total, Number.MAX_SAFE_INTEGER);
  assert.equal(summary.atLeast, true);
});

test("a 2.1 history: the counts stay pending as unsigned local counts (VERSION_SET), nothing is appended, replay ACCEPTED", async (t) => {
  const f = await setup(t, { versionSet: "2.1" });
  const rt = f.runtimeOf();
  await rateLimit(rt, 4);
  const out = await rt.flushRateCounts("bea");
  assert.equal(out.pendingReason, "VERSION_SET");
  assert.equal(f.counts().length, 0);
  assert.equal(pendingRateCounts(f.h).get("bea").count, 4);
  assert.deepEqual(claimFiles(f.h), []);
  await assert.rejects(rt.recordRateCount({ actorId: "bea", batches: [{ batchId: "ratelimit:9dd4e461268c8034f5c8564e155c67a6", count: 1, firstAttemptAt: 1, lastAttemptAt: 2, merged: false, saturated: false }] }),
    (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "VERSION_SET");
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("concurrent writers: three processes rate-limit and flush at once; every refusal they counted is signed exactly once", { timeout: 120_000 }, async (t) => {
  const f = await setup(t);
  const child = (n, limited) => `
    const core = await import(${JSON.stringify(SRC)});
    const { keyPairFromPrivateKey, signHashWith } = await import(${JSON.stringify(SUITES)});
    const pair = keyPairFromPrivateKey("ed25519", "key:bea", ${JSON.stringify(f.bea.privateKey)});
    const rt = core.openLocalRuntime({ historyFile: ${JSON.stringify(f.h)}, domain: ${JSON.stringify(f.config.domain)}, owner: "operations", controller: "operator",
      now: () => Date.now(), session: "session:bea", signHash: signHashWith(pair), witness: false });
    // Bounded (run-129: an unbounded loop that swallowed errors spun forever once its history was gone): at most 2,000
    // attempts and 100 errors, then the child exits nonzero saying why.
    let seen = 0, errors = 0, last = "";
    for (let k = 0; seen < ${limited}; k += 1) {
      if (k >= 2000 || errors >= 100) { process.stderr.write("CHILD_GAVE_UP seen=" + seen + " errors=" + errors + " last=" + last); process.exit(3); }
      try { const r = await rt.recordRefusal({ request: { actorId: "bea", action: "read", resource: "p${n}:" + k, claimedAt: Date.now() } }); if (r.recorded === false && r.reason === "RATE_LIMITED") seen += 1; }
      catch (e) { errors += 1; last = String(e?.code ?? e?.message); }
    }
    const out = await rt.flushRateCounts("bea");
    process.stdout.write(JSON.stringify({ noted: seen, out }));`;
  const run = (n, limited) => new Promise((resolve, reject) => {
    const p = spawn(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", child(n, limited)], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    p.stdout.on("data", (d) => { out += d; }); p.stderr.on("data", (d) => { err += d; });
    p.on("close", (code) => (code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`child ${n} exit ${code}: ${err}`))));
  });
  // Every child is waited for (allSettled) before anything is asserted, so the test never ends, and its directory is
  // never removed, while a child still runs.
  const settled = await Promise.allSettled([run(1, 7), run(2, 11), run(3, 13)]);
  assert.deepEqual(settled.filter((r) => r.status === "rejected").map((r) => r.reason.message), [], "every child counted and flushed");
  const results = settled.map((r) => r.value);
  assert.deepEqual(results.map((r) => r.noted), [7, 11, 13]);
  // What a busy lock or store left pending is written by later flushes (nothing running here).
  for (let i = 0; i < 5 && (pendingLines(f.h).length > 0 || claimFiles(f.h).length > 0); i += 1) await f.runtimeOf().flushRateCounts("bea");
  assert.equal(total(f.state()), 31);
  assert.deepEqual(pendingLines(f.h), []);
  assert.deepEqual(claimFiles(f.h), []);
  const ids = f.counts().flatMap((e) => e.data.batches.map((b) => b.batchId));
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("a pending path that is not a regular file is never replaced: the batch is reported lost, the directory stays", async (t) => {
  const f = await setup(t);
  const { mkdirSync, lstatSync } = await import("node:fs");
  mkdirSync(rateCountPendingPathFor(f.h));
  const rt = f.runtimeOf();
  await rateLimit(rt, 2);
  const out = await rt.flushRateCounts("bea");
  assert.equal(out.pendingReason, "WRITE_FAILED");
  assert.equal(out.lost, 2);
  assert.ok(lstatSync(rateCountPendingPathFor(f.h)).isDirectory());
  assert.equal(f.counts().length, 0);
});

test("a 2.2 genesis declares refusalAccountingVersion; 2.2 is the default for a new history", async (t) => {
  const f = await setup(t);
  assert.equal(f.state().genesis.versions.refusalAccountingVersion, "irontrellis-refusal-accounting/1");
  assert.equal(core.isFormat2_2Versions(f.state().genesis.versions), true);
  const g = await setup(t, { versionSet: "2.1" });
  assert.equal("refusalAccountingVersion" in g.state().genesis.versions, false);
});

// Invalid when the second write never started and a measured stall of the disk alone explains why the drain's 40 ms were over.
// The normal figures are fixed: always 10 calls in the whole drain, and the most they took, 14 ms.
// Source: 20 quiet runs, 10 on each of Node 22.23.5 and 24.19.0, local disk, 24 December 2026, in ms: 13 11 10 14 10 10 11 13 11 12 on 22, 14 11 10 10 10 12 10 11 11 13 on 24.
const DRAIN_DISK = { calls: 10, ms: 14 };
test("a drain counts only final answers: a write that outlasts the deadline is kept in the spool and never counted (no double count)", (t) => measured(t, async (t, m) => {
  const f = await setup(t);
  const { drainRefusalSpool, refusalSpoolPathFor, REFUSAL_SPOOL_VERSION } = core;
  const entry = (n) => JSON.stringify({ version: REFUSAL_SPOOL_VERSION, refusalId: `refusal:drain:${n}`, attemptedAt: Date.now() - 1000, request: { actorId: "bea", action: "read", resource: `spooled:${n}` } });
  writeFileSync(refusalSpoolPathFor(f.h), `${entry(1)}\n${entry(2)}\n${entry(3)}\n`, { mode: 0o600 });
  const seen = [];
  const writes = { recordRefusal: (input, options) => {
    seen.push(options);
    const answer = Object.freeze({ recorded: false, reason: "RATE_LIMITED" });
    // The first answers at once; the second outlasts the 40 ms deadline (and answers RATE_LIMITED afterwards).
    return input.refusalId === "refusal:drain:1" ? Promise.resolve(answer) : new Promise((resolve) => setTimeout(() => resolve(answer), 150));
  } };
  const report = { deadlineReached: false, writeStillRunning: false };
  const drainStart = performance.now();
  await drainRefusalSpool(f.h, writes, "bea", () => Date.now(), () => false, { deadlineMs: 40, report });
  const drainMs = performance.now() - drainStart, disk = m.disk.between(drainStart, drainStart + drainMs), started = seen.length;
  t.diagnostic(`the drain started ${started} of 3 writes and took ${drainMs.toFixed(0)} ms; in it ${inWords(disk)}`);
  m.invalidIf(() => started < 2 && drainMs >= 40 && drainMs - stallOf(disk, DRAIN_DISK) < 40 ? `the drain has 40 ms and took ${drainMs.toFixed(0)}, and in it ${inWords(disk)}` : undefined);
  await new Promise((resolve) => setTimeout(resolve, 250)); // the late answer has arrived
  assert.equal(report.writeStillRunning, true);
  assert.ok(seen.every((o) => o?.countRateLimited === false), "the drain writes with countRateLimited: false");
  assert.equal(runningRateCount(f.h, "bea"), 1, "only the answer within the deadline is counted");
  const kept = readFileSync(refusalSpoolPathFor(f.h), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).refusalId);
  assert.deepEqual(kept.sort(), ["refusal:drain:2", "refusal:drain:3"], "the outlasted and the unreached entries stay spooled");
}));

test("the writer counts a RATE_LIMITED answer by default and not with countRateLimited: false", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  let n = 0;
  for (; n < 6; n += 1) await rt.recordRefusal({ request: refused(n) });
  assert.deepEqual(await rt.recordRefusal({ request: refused(n++) }, { countRateLimited: false }), { recorded: false, reason: "RATE_LIMITED" });
  assert.equal(runningRateCount(f.h, "bea"), 0);
  assert.deepEqual(await rt.recordRefusal({ request: refused(n++) }), { recorded: false, reason: "RATE_LIMITED" });
  assert.equal(runningRateCount(f.h, "bea"), 1);
});

test("ruling 4: a batch id is ratelimit: + 32 lowercase hex; the writer, replay and the pending reader refuse any other form", async (t) => {
  const f = await setup(t);
  const rt = f.runtimeOf();
  const at = Date.now(), good = "ratelimit:" + "ab".repeat(16);
  const batch = (batchId) => ({ batchId, count: 1, firstAttemptAt: at - 10, lastAttemptAt: at - 5, merged: false, saturated: false });
  for (const bad of ["ratelimit:" + "AB".repeat(16), "ratelimit:" + "ab".repeat(15), "ratelimit:" + "ab".repeat(17), "ratelimit-" + "ab".repeat(16), "batch:" + "ab".repeat(16)]) {
    await assert.rejects(rt.recordRateCount({ actorId: "bea", batches: [batch(bad)] }), (e) => e.code === "INVALID_INPUT", bad);
  }
  await rt.recordRateCount({ actorId: "bea", batches: [batch(good)] });
  const events = f.owner.exportHistory(), last = events.length - 1;
  assert.equal(replay(events).status, "ACCEPTED");
  const upper = JSON.parse(JSON.stringify(events));
  upper[last].data.batches[0].batchId = good.toUpperCase().replace("RATELIMIT", "ratelimit");
  const r = replay(upper);
  assert.deepEqual([r.status, r.code, r.position], ["REJECTED", "EVENT_DATA_INVALID", last]);
  assert.match(r.reason, /32 lowercase hex/);
  // The pending reader skips a line with another form (only this code writes the file).
  writeFileSync(rateCountPendingPathFor(f.h), line("ratelimit:" + "CD".repeat(16), 3) + line("ratelimit:" + "cd".repeat(16), 4), { mode: 0o600 });
  assert.equal(pendingRateCounts(f.h).get("bea").count, 4);
});

/**
 * Astra's 234340Z block: a crash between an overflow merge and the pending rewrite, or beside an adopted claim, must not
 * leave a merged id next to its originals. Every file operation the flush makes on the rate-count files (a write, a
 * rename, an unlink) is a crash point: the k-th one throws, for k = 1, 2, … until a flush runs past all of them. After
 * each crash the process is "dead" (its claim gets a dead pid), later flushes drain everything, and the signed total must
 * equal the starting total EXACTLY, with every batch id once. The start forces a merge (1,100 pending batches) and holds a
 * dead claim (the adoption case).
 */
test("crash at every file step of a flush (adoption, merge, claim, replace, settle): the signed total stays exact", { timeout: 600_000 }, async (t) => {
  const fs = createRequire(import.meta.url)("node:fs");
  const orig = { openSync: fs.openSync, closeSync: fs.closeSync, writeSync: fs.writeSync, renameSync: fs.renameSync, unlinkSync: fs.unlinkSync };
  let armed = -1, ops = 0, fired = false;
  const fds = new Set();
  const ours = (path) => String(path).includes(".refusals.ratelimited");
  const step = () => { ops += 1; if (ops === armed) { fired = true; throw Object.assign(new Error("SIMULATED_CRASH"), { code: "SIMULATED_CRASH" }); } };
  fs.openSync = (path, ...rest) => { const fd = orig.openSync(path, ...rest); if (ours(path)) fds.add(fd); else fds.delete(fd); return fd; };
  fs.closeSync = (fd) => { fds.delete(fd); return orig.closeSync(fd); };
  fs.writeSync = (fd, ...rest) => { if (fds.has(fd)) step(); return orig.writeSync(fd, ...rest); };
  fs.renameSync = (from, to) => { if (ours(from) || ours(to)) step(); return orig.renameSync(from, to); };
  fs.unlinkSync = (path) => { if (ours(path)) step(); return orig.unlinkSync(path); };
  syncBuiltinESMExports();
  t.after(() => { Object.assign(fs, orig); syncBuiltinESMExports(); });
  const hex = (n) => n.toString(16).padStart(32, "0");
  let reached = 0;
  for (let k = 1; k <= 200; k += 1) {
    const f = await setup(t);
    let text = "", expected = 0;
    for (let n = 0; n < 1100; n += 1) { text += line(`ratelimit:${hex(1_000_000 + n)}`, (n % 7) + 1, { firstAttemptAt: 1_000_000 + n, lastAttemptAt: 1_000_000 + n }); expected += (n % 7) + 1; }
    writeFileSync(rateCountPendingPathFor(f.h), text, { mode: 0o600 });
    let claimText = "";
    for (let n = 0; n < 5; n += 1) { claimText += line(`ratelimit:${hex(9_000_000 + n)}`, 10, { firstAttemptAt: 2_000_000 + n, lastAttemptAt: 2_000_000 + n }); expected += 10; }
    writeFileSync(claimPathOf(f.h, deadPid()), claimText, { mode: 0o600 });
    const rt = f.runtimeOf();
    armed = k; ops = 0; fired = false;
    try { await rt.flushRateCounts("bea"); } catch (error) { if (error.code !== "SIMULATED_CRASH") throw error; }
    armed = -1;
    if (!fired) { reached = k; break; }
    // The crashed process is gone: its claims now name a dead pid.
    const dead = deadPid();
    for (const name of claimFiles(f.h).filter((n) => n.includes(`.${process.pid}.`))) orig.renameSync(join(dirname(f.h), name), join(dirname(f.h), name.replace(`.${process.pid}.`, `.${dead}.`)));
    for (let i = 0; i < 300 && (pendingLines(f.h).length > 0 || claimFiles(f.h).length > 0); i += 1) await f.runtimeOf().flushRateCounts("bea");
    assert.deepEqual([pendingLines(f.h).length, claimFiles(f.h).length], [0, 0], `k=${k}: everything drained`);
    assert.equal(total(f.state()), expected, `k=${k}: the signed total is exact (a merge never sits beside its originals)`);
    // A crash mid-write may leave a temp file; it holds only a copy and is never counted (the totals above are exact).
    assert.equal(pendingRateCounts(f.h).size, 0, `k=${k}: nothing pending, leftover temp files ignored`);
    const ids = f.counts().flatMap((e) => e.data.batches.map((b) => b.batchId));
    assert.equal(new Set(ids).size, ids.length, `k=${k}: every batch id once`);
  }
  assert.ok(reached > 3, `the flush ran past every crash point (${reached - 1} points)`);
});

/**
 * Regression for the double count Astra found and reproduced (her 234340Z block and 234547Z reproduction; control
 * merge-crash-control-01.mjs, 2e03d7f9): 15 one-count batches of bea and 1,010 batches of other actors force an overflow
 * merge; the process dies right after writing its claim (which holds the merged batch) and before the pending file is
 * replaced. On 87caa7f recovery then signs the merged batch AND its originals (22 instead of 15). The fix merges in its
 * own atomic pending rewrite before any claim, so the claim never holds an id whose originals are still pending.
 * The child exits at the first rename into the pending file that follows a claim rename: the same boundary in both codes.
 */
test("Astra's merge-crash control: a crash between the merged claim and the pending replace never double counts (exactly 15)", { timeout: 120_000 }, async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-merge-crash-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), pending = `${history}.refusals.ratelimited`;
  const pline = (actorId, i) => `${JSON.stringify({ version: RATE_COUNT_PENDING_VERSION, actorId, batchId: `ratelimit:${i.toString(16).padStart(32, "0")}`, count: 1, firstAttemptAt: i, lastAttemptAt: i, merged: false, saturated: false })}\n`;
  let data = "";
  for (let i = 0; i < 15; i += 1) data += pline("bea", i + 1);
  for (let i = 0; i < 1010; i += 1) data += pline(`other${i}`, i + 16);
  writeFileSync(pending, data, { mode: 0o600 });
  const child = `
    import fs from "node:fs";
    import { syncBuiltinESMExports } from "node:module";
    const pending = ${JSON.stringify(pending)}, rename = fs.renameSync;
    let claimed = false;
    fs.renameSync = (from, to) => { if (to.includes(".refusals.ratelimited.claimed.")) claimed = true; else if (to === pending && claimed) process.exit(88); return rename(from, to); };
    syncBuiltinESMExports();
    const { flushRateCounts } = await import(${JSON.stringify(SRC)});
    await flushRateCounts(${JSON.stringify(history)}, "bea", { recordRateCount: async () => { throw new Error("signed before the crash"); } }, { locked: (f) => f(), counted: () => false });
    process.exit(99);`;
  const r = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", child], { encoding: "utf8" }, 60_000);
  assert.equal(r.status, 88, `the child dies after its claim, before the pending replace: ${r.stderr}`);
  const claims = readdirSync(dir).filter((n) => n.startsWith(`${basename(pending)}.claimed.`) && !n.endsWith(".tmp"));
  assert.equal(claims.length, 1);
  const counted = new Set();
  let signed = 0;
  const writes = { recordRateCount: async ({ batches }) => {
    for (const b of batches) { assert.ok(!counted.has(b.batchId), `batch ${b.batchId} signed twice`); counted.add(b.batchId); signed += b.count; }
    return { eventId: "synthetic" };
  } };
  for (let i = 0; i < 20 && (pendingRateCounts(history).has("bea")); i += 1) await flushRateCounts(history, "bea", writes, { locked: (f) => f(), counted: (id) => counted.has(id) });
  assert.equal(signed, 15, `exactly the 15 refusals are signed (87caa7f signed ${signed}; Astra's control saw 22)`);
  assert.equal(pendingRateCounts(history).has("bea"), false);
});

// ---- the cap ruling (Coordinator 235842Z on Astra's 234745Z finding): per-actor accounting wins.
const counts = await import("../src/refusal-counts.ts");
const mockAccess = { locked: (f) => f(), counted: () => false };
const noWrites = { recordRateCount: async () => { throw new Error("no signing expected"); } };
const actorLine = (actorId, i, count = 1) => `${JSON.stringify({ version: RATE_COUNT_PENDING_VERSION, actorId, batchId: `ratelimit:${i.toString(16).padStart(32, "0")}`, count, firstAttemptAt: i, lastAttemptAt: i, merged: false, saturated: false })}\n`;
const perActor = (h) => { const m = new Map(); for (const b of pendingLines(h)) m.set(b.actorId, (m.get(b.actorId) ?? 0) + b.count); return m; };
const scratchHistory = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cap-"))); t.after(() => { seamsLive.setPendingByteBoundForTests?.(undefined); rmSync(dir, { recursive: true, force: true }); }); return join(dir, "history.jsonl"); };

/** Astra's distinct-actors control (distinct-actors-cap-control-01.mjs, 5b187540), ported with the ruled behaviour. */
test("Astra's distinct-actor control: 1,025 actors with one batch each are all kept; MAX_PENDING_BATCHES only triggers merging, never across actors", async (t) => {
  const h = scratchHistory(t);
  let data = "";
  for (let i = 0; i < counts.MAX_PENDING_BATCHES + 1; i += 1) data += actorLine(`actor${i}`, i);
  writeFileSync(rateCountPendingPathFor(h), data, { mode: 0o600 });
  await flushRateCounts(h, "actor0", noWrites, mockAccess, { deadlineMs: 0 });
  const lines = pendingLines(h);
  assert.equal(lines.length, counts.MAX_PENDING_BATCHES + 1, "every actor's batch kept");
  assert.equal(lines.filter((b) => b.merged).length, 0, "nothing merged across actors");
  assert.equal(new Set(lines.map((b) => b.actorId)).size, counts.MAX_PENDING_BATCHES + 1);
});

test("the byte bound: a NEW batch that does not fit is held in memory (PENDING_FULL), existing batches untouched; it is written once a flush makes room", async (t) => {
  const h = scratchHistory(t);
  let data = "";
  for (let i = 0; i < 40; i += 1) data += actorLine(`actor${i}`, i, 2);
  writeFileSync(rateCountPendingPathFor(h), data, { mode: 0o600 });
  seamsLive.setPendingByteBoundForTests(Buffer.byteLength(data) + 50); // room for nothing new
  const before = perActor(h);
  counts.noteRateLimited(h, "newcomer", Date.now()); counts.noteRateLimited(h, "newcomer", Date.now());
  const full = await flushRateCounts(h, "newcomer", noWrites, mockAccess, { deadlineMs: 0 });
  assert.equal(full.pendingReason, "PENDING_FULL");
  assert.deepEqual(perActor(h), before, "every existing actor's count is untouched");
  assert.equal(runningRateCount(h, "newcomer"), 2, "held in memory, not lost");
  // actor0 is refused again and its batch is claimed and signed: room is made, and the newcomer's next flush fits.
  const signed = [];
  await flushRateCounts(h, "actor0", { recordRateCount: async (input) => { signed.push(input); return { eventId: "synthetic" }; } }, mockAccess);
  assert.equal(signed[0].batches[0].count, 2);
  const fitted = await flushRateCounts(h, "newcomer", noWrites, mockAccess, { deadlineMs: 0 });
  assert.equal(fitted.pendingReason, "DEADLINE");
  assert.equal(perActor(h).get("newcomer"), 2, "written once there was room");
  assert.equal(runningRateCount(h, "newcomer"), 0);
});

test("a batch still held when the process ends is a listed loss: the header's overflow counters, a stderr line, shown by rateCountOverflow", async (t) => {
  const h = scratchHistory(t);
  let data = "";
  for (let i = 0; i < 10; i += 1) data += actorLine(`actor${i}`, i);
  writeFileSync(rateCountPendingPathFor(h), data, { mode: 0o600 });
  seamsLive.setPendingByteBoundForTests(Buffer.byteLength(data) + 10);
  for (let n = 0; n < 5; n += 1) counts.noteRateLimited(h, "late", Date.now());
  assert.equal((await flushRateCounts(h, "late", noWrites, mockAccess, { deadlineMs: 0 })).pendingReason, "PENDING_FULL");
  const errors = [], write = process.stderr.write;
  process.stderr.write = (chunk) => { errors.push(String(chunk)); return true; };
  try { counts.recordHeldRateCountLosses(); } finally { process.stderr.write = write; }
  assert.deepEqual(counts.rateCountOverflow(h), { overflowDroppedBatches: 1, overflowDroppedCount: 5 });
  assert.match(errors.join(""), /5 rate-limited refusal\(s\) of late are not counted: .* is full/);
  assert.equal(runningRateCount(h, "late"), 0);
  assert.equal(pendingLines(h).length, 10, "the existing batches are kept beside the header");
  // A later rewrite keeps the header (a claim of actor0 rewrites the file).
  seamsLive.setPendingByteBoundForTests(undefined);
  await flushRateCounts(h, "actor0", { recordRateCount: async () => ({ eventId: "synthetic" }) }, mockAccess);
  assert.deepEqual(counts.rateCountOverflow(h), { overflowDroppedBatches: 1, overflowDroppedCount: 5 });
});

test("a flood of new actors never removes or merges away an existing actor's batch (per-actor accounting wins)", async (t) => {
  const h = scratchHistory(t);
  let data = actorLine("victim", 1, 7) + actorLine("victim", 2, 3) + actorLine("victim", 3, 1);
  for (let i = 0; i < 1100; i += 1) data += actorLine(`flood${i}`, 100 + i);
  writeFileSync(rateCountPendingPathFor(h), data, { mode: 0o600 });
  seamsLive.setPendingByteBoundForTests(Buffer.byteLength(data) + 400);
  for (let i = 0; i < 20; i += 1) { counts.noteRateLimited(h, `newflood${i}`, Date.now()); await flushRateCounts(h, `newflood${i}`, noWrites, mockAccess, { deadlineMs: 0 }); }
  const after = perActor(h);
  assert.equal(after.get("victim"), 11, "the victim's count is exact (its own batches may merge, never another actor's)");
  for (let i = 0; i < 1100; i += 1) assert.equal(after.get(`flood${i}`), 1);
  assert.ok(pendingLines(h).every((b) => !b.merged || b.actorId === "victim"));
  assert.ok(Buffer.byteLength(readFileSync(rateCountPendingPathFor(h))) <= Buffer.byteLength(data) + 400, "new batches never push the file past the bound");
  counts.recordHeldRateCountLosses();
  assert.ok(counts.rateCountOverflow(h).overflowDroppedBatches >= 1, "what did not fit is counted as a loss");
});
