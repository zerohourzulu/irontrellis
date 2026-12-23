/**
 * Plan 07 section 5.2 (MR-531 B; Astra files/20261215-astra-rc33-plan07-section5-01.md, 4cc3296c): the recorder and the
 * sampler. The measuring parent takes P (process.hrtime.bigint()) immediately before the direct spawn, after its usual t0, and E
 * at the exit callback, after exitMs; the measured child takes C0, a (its own performance.now()) and C1 at the preload's first
 * point, before any setup or I/O, and notes them with its trial id, pid, parent and process origin (Linux: its time namespace).
 * Off by default: without STEP1_CLOCK_PAIR / the clock option nothing of this is taken (the instrumentation-cost control's off
 * arm). M7 binds a unique trial id per measured call before timing and carries every reading in its output. The Linux clock
 * sampler (step1-clock-sampler.py) writes bracketed BOOTTIME and REALTIME offsets from MONOTONIC; elsewhere it refuses.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, readdirSync, readFileSync, readlinkSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { newProject, startHook, events, settle } from "./support/step1-harness.mjs";
import { tracked } from "./support/tmp.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";

const HOOKS = fileURLToPath(new URL("..", import.meta.url));
const DEC = /^(0|[1-9][0-9]*)$/;
const notesOf = (p) => readdirSync(join(p.s1, "proc")).filter((n) => n.endsWith(".json")).map((n) => JSON.parse(readFileSync(join(p.s1, "proc", n), "utf8")));

test("recorder: with the clock option, P <= C0 <= C1 <= E on one clock, the trial id carried to the direct child and back", async () => {
  const p = newProject({ agent: "codex" });
  const h = startHook(p, "codex", "SessionStart", events.codex.start(p, "s-clock-1"), { env: { STEP1_CLOCK_PAIR: "1", STEP1_TRIAL_ID: "t-clock-1" }, clock: true });
  const done = await h.done; await settle(p);
  assert.ok(done.clock !== undefined, "the parent's readings are in done.clock");
  assert.match(done.clock.P, DEC);
  assert.match(done.clock.E, DEC);
  assert.equal(done.clock.parentPid, process.pid);
  assert.equal(done.clock.childPid, h.pid);
  const note = JSON.parse(readFileSync(join(p.s1, "proc", h.pid + ".json"), "utf8"));
  const k = note.clockPair;
  assert.ok(k !== undefined, "the child's pair is in its process note");
  assert.equal(k.trialId, "t-clock-1");
  assert.equal(k.pid, h.pid);
  assert.equal(k.ppid, process.pid);
  assert.equal(k.timeOrigin, note.timeOrigin);
  assert.match(k.c0, DEC);
  assert.match(k.c1, DEC);
  assert.ok(typeof k.a === "number" && k.a > 0, "a is the child's own performance.now(): " + k.a);
  const P = BigInt(done.clock.P), C0 = BigInt(k.c0), C1 = BigInt(k.c1), E = BigInt(done.clock.E);
  assert.ok(P <= C0 && C0 <= C1 && C1 <= E, [P, C0, C1, E].join(" "));
  assert.ok(C1 - P < 2_000_000_000n, "the launch took under 2 s: " + (C1 - P));
  if (process.platform === "linux") assert.equal(k.timeNs, readlinkSync("/proc/self/ns/time_for_children"));
  for (const other of notesOf(p)) if (other.pid !== h.pid && other.clockPair !== undefined) assert.notEqual(other.clockPair.ppid, process.pid, "only the direct child of the measuring process is its own child");
});

test("recorder: without the clock option and STEP1_CLOCK_PAIR nothing is taken (the off arm)", async () => {
  const p = newProject({ agent: "codex" });
  const h = startHook(p, "codex", "SessionStart", events.codex.start(p, "s-clock-2"));
  const done = await h.done; await settle(p);
  assert.equal(done.clock, undefined);
  for (const n of notesOf(p)) assert.equal(n.clockPair, undefined, "pid " + n.pid);
});

// rc33-10k-02 X0 at 33a889a6 failed this test on Linux: the reader (rightly, plan 09) refused a Linux M7 output read without its
// sampler. The test now runs the sampler around the invocation on Linux and hands it to the reader (a test defect, test-only fix).
test("m7: every measured trial has a unique trial id bound before timing and carries P, E and the child's pair; the report recomputes it (Linux: with its clock sampler, as plan 09's cells)", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "step1-m7-clock-")));
  const out = join(dir, "m7.json"), rep = join(dir, "report.json"), clk = join(dir, "clock-inv-test.jsonl");
  // Linux (plan 09 section 5a): the reader requires each Linux M7 output's own sampler, so the sampler runs around the invocation
  // (started 1 s before, stopped by its pid 1 s after) and is handed to the reader with --sampler; elsewhere no sampler is used.
  const linux = process.platform === "linux";
  let sampler, samplerExit;
  if (linux) {
    sampler = spawn("python3", ["-I", join(HOOKS, "test/support/step1-clock-sampler.py"), "--out", clk, "--interval-ms", "50", "--invocation", "inv-test"], { stdio: "ignore" });
    samplerExit = new Promise((ok) => sampler.on("exit", (code, signal) => ok({ code, signal })));
    await new Promise((ok) => setTimeout(ok, 1_000));
  }
  const r = spawnSync(process.execPath, ["../../scripts/with-test-seams.mjs", "test/support/step1-m7-m9.mjs", "m7", "--records", "0", "--runs", "1", "--hosts", "codex", "--cases", "none", "--invocation-id", "inv-test", "--attempt", "2", "--out", out], { cwd: HOOKS, encoding: "utf8", timeout: 300_000 });
  if (linux) {
    await new Promise((ok) => setTimeout(ok, 1_000));
    sampler.kill("SIGTERM");
    const x = await samplerExit;
    assert.equal(x.code, 0, "the sampler stops cleanly on TERM: " + JSON.stringify(x));
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const d = JSON.parse(readFileSync(out, "utf8"));
  assert.equal(d.invocation.id, "inv-test");
  assert.equal(d.invocation.attempt, 2);
  assert.equal(d.clock.platform, process.platform);
  assert.equal(d.clock.parentPid > 0, true);
  if (process.platform === "linux") { assert.match(d.clock.bootId, /^[0-9a-f-]{36}$/); assert.equal(d.clock.timeNs, readlinkSync("/proc/self/ns/time")); }
  const ids = new Set();
  for (const [key, c] of Object.entries(d.hosts.codex)) for (const t of c.trials) {
    assert.equal(t.trialId, ["inv-test", 2, "codex", key.split(" / ")[0], key.split(" / ")[1], t.i].join("/"));
    assert.equal(ids.has(t.trialId), false, "unique: " + t.trialId);
    ids.add(t.trialId);
    assert.deepEqual(Object.keys(t.idParts).sort(), ["attempt", "bootId", "case", "event", "host", "invocation", "ordinal", "segment"]);
    assert.match(t.clock.P, DEC);
    assert.match(t.clock.E, DEC);
    assert.equal(t.inProcess.clockPair.trialId, t.trialId);
    assert.equal(t.inProcess.clockPair.pid, t.clock.childPid);
    assert.ok(BigInt(t.clock.P) <= BigInt(t.inProcess.clockPair.c0) && BigInt(t.inProcess.clockPair.c1) <= BigInt(t.clock.E));
    assert.equal(t.hook.recordCounts.origin, t.hook.origins.length);
  }
  assert.equal(ids.size, 3, "Start, Stop and End of the none case");
  const rr = spawnSync(process.execPath, [join(HOOKS, "test/support/step1-m7-report.mjs"), ...(linux ? ["--sampler", clk] : []), out, "--out", rep], { encoding: "utf8", timeout: 60_000 });
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  const report = JSON.parse(readFileSync(rep, "utf8"));
  assert.deepEqual(report.problems, []);
  for (const row of report.rows) assert.deepEqual(row.storedMismatches, [], row.case);
  // Linux: every trial's clock certificate is eligible (bound to its run, child and sampler); elsewhere none is (not Linux)
  for (const t of report.perTrial) assert.equal(t.certificate.eligible, linux, t.trialId + " " + JSON.stringify(t.certificate.reasons));
});

test("cost control: ten adjacent pairs, odd pairs off then on, even pairs on then off", async () => {
  const { pairOrder } = await import("./support/step1-clock-cost.mjs");
  const o = pairOrder(10);
  assert.equal(o.length, 10);
  for (let k = 0; k < 10; k += 1) assert.deepEqual(o[k], k % 2 === 0 ? ["off", "on"] : ["on", "off"], "pair " + (k + 1));
});

test("cost control: a short run reports paired parent exit, child age and first observation differences (on - off) and their median", () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "step1-clock-cost-")));
  const out = join(dir, "cost.json");
  const r = spawnSync(process.execPath, ["../../scripts/with-test-seams.mjs", "test/support/step1-clock-cost.mjs", "--pairs", "2", "--out", out], { cwd: HOOKS, encoding: "utf8", timeout: 300_000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const d = JSON.parse(readFileSync(out, "utf8"));
  assert.equal(d.pairs.length, 2);
  for (const pr of d.pairs) for (const k of ["parentExitMs", "childAgeMs", "firstObservationMs"]) { assert.equal(typeof pr.off[k], "number", k); assert.equal(typeof pr.on[k], "number", k); assert.equal(pr.delta[k], pr.on[k] - pr.off[k]); }
  assert.deepEqual(d.pairs.map((x) => x.order), [["off", "on"], ["on", "off"]]);
  for (const k of ["parentExitMs", "childAgeMs", "firstObservationMs"]) { assert.equal(typeof d.median[k], "number"); assert.equal(typeof d.max[k], "number"); }
  assert.equal(typeof d.reviewTrigger, "object");
  assert.equal(d.pairs.every((x) => x.on.clockPair === true && x.off.clockPair === false), true, "the on arm carries the pair, the off arm none");
});

test("sampler: on Linux bracketed BOOTTIME and REALTIME offsets from MONOTONIC with the boot, namespace and clocksource; elsewhere it refuses", async () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "step1-clock-sampler-")));
  const out = join(dir, "clock.jsonl");
  const r = spawnSync("python3", ["-I", join(HOOKS, "test/support/step1-clock-sampler.py"), "--out", out, "--interval-ms", "50", "--duration-ms", "400", "--invocation", "inv-sampler-test"], { encoding: "utf8", timeout: 30_000 });
  if (process.platform !== "linux") {
    assert.equal(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stderr, /Linux only/);
    return;
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const { parseSampler } = await import("./support/step1-m7-bound.mjs");
  const s = parseSampler(readFileSync(out, "utf8"));
  assert.equal(s.header.bootId, readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim());
  assert.equal(s.header.timeNs, readlinkSync("/proc/self/ns/time"));
  assert.equal(s.header.clkTck, 100);
  assert.ok(s.header.monoResNs <= 1_000, "monotonic resolution " + s.header.monoResNs);
  assert.equal(s.header.invocation, "inv-sampler-test");
  const { precheckSampler } = await import("./support/step1-m7-bound.mjs");
  const pc = precheckSampler(readFileSync(out, "utf8"), { invocation: "inv-sampler-test" });
  assert.equal(pc.ok, true, JSON.stringify(pc.problems));
  assert.ok(s.samples.length >= 5, String(s.samples.length));
  for (const x of s.samples) { assert.match(x.m0, DEC); assert.ok(BigInt(x.m0) <= BigInt(x.m1)); assert.equal(x.cs, s.header.clocksource); assert.equal(x.bootId, s.header.bootId); }
  assert.ok(existsSync(out));
});
