/**
 * Plan 07 sections 5.4 and 5.5 (Astra files/20261215-astra-rc33-plan07-section5-01.md, 4cc3296c): the reporting script
 * (test/support/step1-m7-report.mjs) recomputes BOTH verdicts of every M7 trial from its raw fields (never from the stored
 * summary verdict), checks the stored verdict against its own recomputation, applies the start-time bound with the clock
 * sampler's log, and reports per row the two rules' tallies, the transitions by trial id, fallback stages and affected events,
 * certificate coverage, measured misses, and the Codex totals (all events, and Ends). Duplicate trial ids stop it.
 * The inputs are written by the test; no hook process runs.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const SCRIPT = fileURLToPath(new URL("./support/step1-m7-report.mjs", import.meta.url));
const ORIGIN = 1_765_800_000_000, MS = 1_000_000n, P0 = 5_000_000_000_000n, TNS = "time:[4026531834]", AMB = "kernel start after Node's origin";
const origin = (stage, leadMs, fallback) => ({ kind: "origin", stage, leadMs, perfAtPair: 10, wallAtPair: ORIGIN + 10, ...(fallback === undefined ? {} : { fallback }) });

/** One raw M7 Codex End trial as the script writes it; the stored verdict is whatever the caller says (it is checked, not used). */
function trial(i, { stages, N, D, startMs, stored, gapMs = 42, a = 12.001, idParts = {} }) {
  const P = P0 + BigInt(startMs) * MS, id = "inv-1/1/codex/SessionEnd/none/" + i;
  return { i, trialId: id, idParts: { bootId: "b-1", segment: "seg-1", invocation: "inv-1", attempt: 1, host: "codex", event: "SessionEnd", case: "none", ordinal: i, ...idParts }, exitMs: D, valid: true, invalidReasons: [], seamCheck: { pass: true, failures: [] }, requiredStages: ["session-wait", "admission"],
    verdict: { deadline: { boundMs: 2_400, verdict: stored.deadline }, reserve: { boundMs: 2_400, strict: true, verdict: stored.reserve }, event: {} },
    clock: { P: String(P), E: String(P + 2_500n * MS), parentPid: 100, childPid: 200 + i },
    hook: { state: "recorded", dropped: 0, timeOrigin: ORIGIN + i, origins: stages, sessionWait: { start: { kind: "session-wait-start" }, wakes: [], latched: null, end: { kind: "session-wait-end", outcome: "clear" } }, recordCounts: { origin: stages.length, "session-wait-start": 1, "session-wait-end": 1 } },
    inProcess: { timeOrigin: ORIGIN + i, exitPerf: N, exitWall: ORIGIN + i + N - 1, clockPair: { trialId: id, pid: 200 + i, ppid: 100, timeOrigin: ORIGIN + i, c0: String(P + BigInt(gapMs) * MS - 1_000n), a, c1: String(P + BigInt(gapMs) * MS), timeNs: TNS } },
    core: { state: "recorded", reached: false, calls: [], dropped: 0, timeOrigin: ORIGIN + i }, declared: { deadlineMs: 2_400 } };
}
function doc(trials, clock = {}) {
  const times = trials.map((t) => t.exitMs);
  return { mode: "m7", records: 10_000, platform: "linux", script: { sha256: "0".repeat(64), head: null }, invocation: { id: "inv-1", attempt: 1, segment: "seg-1" }, clock: { platform: "linux", bootId: "b-1", timeNs: TNS, timeForChildrenNs: TNS, clocksource: "tsc", parentPid: 100, ...clock },
    hosts: { codex: { "SessionEnd / none": { n: trials.length, of: trials.length, times, deadlineMs: 2_400, reserveMs: 2_400, ceilingMs: 0, trials } } } };
}
function samplerText(fromMs, toMs, bump = () => {}) {
  const lines = [JSON.stringify({ kind: "header", bootId: "b-1", timeNs: TNS, timeForChildrenNs: TNS, clocksource: "tsc", clkTck: 100, monoResNs: 1, intervalMs: 50, invocation: "inv-1" })];
  for (let t = BigInt(fromMs) * MS, i = 0; t <= BigInt(toMs) * MS; t += 40n * MS, i += 1) {
    const m0 = P0 + t, s = { kind: "sample", i, m0, boot: m0 + 7_000_000_000n, real: m0 + 1_765_000_000_000_000_000n, m1: m0 + 2_000n, cs: "tsc", bootId: "b-1" };
    bump(i, s);
    lines.push(JSON.stringify({ ...s, m0: String(s.m0), boot: String(s.boot), real: String(s.real), m1: String(s.m1) }));
  }
  return lines.join("\n") + "\n";
}
/** The reader through its CLI, one sampler per M7 output (the same text for each unless samplers is a list; null: none). */
function report(docs, sampler, extra = [], { samplers, dir = tracked(mkdtempSync(join(tmpdir(), "step1-m7-report-"))), name = "report.json" } = {}) {
  const parts = docs.flatMap((d, i) => {
    const f = join(dir, "m7-" + i + ".json"); writeFileSync(f, JSON.stringify(d));
    const text = samplers === undefined ? sampler : samplers[i];
    if (text === null) return [f];
    const s = join(dir, "clock-" + i + ".jsonl"); writeFileSync(s, text);
    return ["--sampler", s, f];
  });
  const out = join(dir, name);
  const r = spawnSync(process.execPath, [SCRIPT, ...extra, ...parts, "--out", out], { encoding: "utf8", timeout: 60_000 });
  return { status: r.status, stderr: r.stderr, dir, out, report: r.status === 0 || r.status === 1 ? (() => { try { return JSON.parse(readFileSync(out, "utf8")); } catch { return undefined; } })() : undefined };
}
const fb = [origin("session-wait", 8), origin("admission", 0, AMB)];

test("report: both rules recomputed from the raw fields; the bound narrows only the certified ambiguous stage; transitions by trial id", () => {
  const trials = [
    trial(0, { stages: fb, N: 2_348, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } }),
    trial(1, { stages: [origin("session-wait", 8), origin("admission", 9)], N: 300, D: 320, startMs: 5_000, stored: { deadline: "in time", reserve: "in time" } }),
  ];
  const r = report([doc(trials)], samplerText(-200, 8_000));
  assert.equal(r.status, 0, r.stderr);
  const row = r.report.rows[0];
  assert.equal(row.host, "codex");
  assert.equal(row.case, "SessionEnd / none");
  assert.equal(row.trials, 2);
  assert.deepEqual(row.original.deadline, { "in time": 1, late: 0, inconclusive: 1, invalid: 0 });
  assert.deepEqual(row.bound.deadline, { "in time": 2, late: 0, inconclusive: 0, invalid: 0 });
  assert.deepEqual(row.bound.reserve, { "in time": 1, late: 0, inconclusive: 1, invalid: 0 });
  assert.equal(row.storedMismatches.length, 0, JSON.stringify(row.storedMismatches));
  assert.deepEqual(row.transitions, [{ trialId: "inv-1/1/codex/SessionEnd/none/0", deadline: "inconclusive -> in time", reserve: "inconclusive -> inconclusive" }]);
  assert.deepEqual(row.fallbackStages, { [AMB]: 1 });
  assert.equal(row.affectedEvents, 1);
  assert.deepEqual(row.certificate, { candidates: 1, eligible: 1, ineligible: {} });
  assert.deepEqual(row.measuredMisses, { deadline: [], reserve: [] });
  assert.equal(r.report.codex.ends.events, 2);
  assert.equal(r.report.codex.all.events, 2);
  assert.deepEqual(r.report.codex.ends.bound.deadline, { "in time": 2, late: 0, inconclusive: 0, invalid: 0 });
  assert.equal(r.report.uniqueTrialIds, true);
});

test("report: a stored verdict that disagrees with its own raw fields is listed by trial id", () => {
  const trials = [trial(0, { stages: fb, N: 2_348, D: 2_390, startMs: 0, stored: { deadline: "in time", reserve: "inconclusive" } })];
  const r = report([doc(trials)], samplerText(-200, 3_000));
  assert.equal(r.status, 1, "a mismatch is a finding: exit 1");
  assert.deepEqual(r.report.rows[0].storedMismatches, [{ trialId: "inv-1/1/codex/SessionEnd/none/0", field: "deadline", stored: "in time", recomputed: "inconclusive" }]);
});

test("report: certificate coverage is counted apart; an uncertified trial keeps the original verdict with its reason", () => {
  const trials = [trial(0, { stages: fb, N: 2_348, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } })];
  const r = report([doc(trials)], samplerText(-200, 3_000, (i, s) => { if (i >= 30) s.boot += 2n * MS; }));
  assert.equal(r.status, 0, r.stderr);
  const row = r.report.rows[0];
  assert.deepEqual(row.bound.deadline, { "in time": 0, late: 0, inconclusive: 1, invalid: 0 });
  assert.equal(row.certificate.eligible, 0);
  assert.ok(Object.keys(row.certificate.ineligible).some((k) => /BOOTTIME offset moved/.test(k)), JSON.stringify(row.certificate));
});

test("report: duplicate trial ids stop the report (exit 1, named)", () => {
  const t = trial(0, { stages: fb, N: 2_348, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } });
  const r = report([doc([t]), doc([t])], samplerText(-200, 3_000));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /duplicate trial id inv-1\/1\/codex\/SessionEnd\/none\/0/);
});

test("report: --certificates-only classifies every trial's clock eligibility before any verdict is read (no verdict in its output)", () => {
  const trials = [
    trial(0, { stages: fb, N: 2_348, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } }),
    trial(1, { stages: fb, N: 2_348, D: 2_390, startMs: 5_000, stored: { deadline: "inconclusive", reserve: "inconclusive" } }),
  ];
  const r = report([doc(trials)], samplerText(-200, 3_000), ["--certificates-only"]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.report.rows, undefined, "no verdict rows");
  assert.equal(JSON.stringify(r.report).includes("verdict"), false, "no verdict of any kind in the output");
  assert.deepEqual(r.report.certificates.map((c) => [c.trialId, c.eligible]), [["inv-1/1/codex/SessionEnd/none/0", true], ["inv-1/1/codex/SessionEnd/none/1", false]]);
  assert.equal(r.report.certificates[0].U, "52000000");
  assert.ok(r.report.certificates[1].reasons.some((x) => /unbracketed/.test(x)), JSON.stringify(r.report.certificates[1]));
});

test("report (plan-08 review): a backward sample with otherwise good offsets fails the original-order precheck: no credit in the certificates-only pass or the full report", () => {
  const trials = [trial(0, { stages: fb, N: 2_347, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } })];
  const back = samplerText(-200, 3_000, (i, s) => { if (i === 40) { for (const k of ["m0", "m1", "boot", "real"]) s[k] -= 50n * MS; } });
  const c = report([doc(trials)], back, ["--certificates-only"]);
  assert.equal(c.status, 1);
  assert.equal(c.report.certificates[0].eligible, false);
  assert.ok(c.report.problems.some((p) => /regression before sample 40/.test(p)), JSON.stringify(c.report.problems));
  const r = report([doc(trials)], back);
  assert.equal(r.status, 1);
  assert.deepEqual(r.report.rows[0].bound.deadline, { "in time": 0, late: 0, inconclusive: 1, invalid: 0 });
  assert.deepEqual(r.report.rows[0].transitions, []);
  assert.equal(r.report.perTrial[0].bound.narrowed.length, 0);
});

test("report (plan-08 review): a mismatched run or trial identity earns no credit and is a problem, in both passes", () => {
  const ok = (i, o = {}) => trial(i, { stages: fb, N: 2_347, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" }, ...o });
  const cases = [
    [doc([ok(0)], { parentPid: 99 }), /run's measuring process/],
    [doc([ok(0)], { parentPid: undefined }), /run's measuring process/],
    [doc([ok(0)], { clocksource: "hpet" }), /clocksource differs/],
    [doc([ok(0)], { timeForChildrenNs: "time:[1]" }), /time namespace/],
    [doc([ok(0, { idParts: { segment: "seg-2" } })]), /idParts.segment/],
    [doc([{ ...ok(0), trialId: "inv-1/1/codex/SessionEnd/none/7" }]), /is not "inv-1\/1\/codex\/SessionEnd\/none\/0"/],
    [{ ...doc([ok(0)]), invocation: { id: "inv-1", attempt: 2, segment: "seg-1" } }, /attempt|invocation|trial id/],
  ];
  for (const [d, why] of cases) {
    for (const extra of [["--certificates-only"], []]) {
      const r = report([d], samplerText(-200, 3_000), extra);
      assert.equal(r.status, 1, String(why) + " " + extra);
      const certs = r.report.certificates ?? r.report.perTrial.map((x) => x.certificate);
      assert.equal(certs[0].eligible, false, String(why) + " " + extra);
      assert.ok(certs[0].reasons.some((x) => why.test(x)), why + " in " + JSON.stringify(certs[0].reasons));
      if (extra.length === 0) assert.equal(r.report.rows[0].bound.deadline["in time"], 0, String(why));
    }
  }
});

test("report (plan-08 review): one sampler per invocation, never joined; a Linux output without its sampler is a problem", () => {
  const t0 = trial(0, { stages: fb, N: 2_347, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } });
  const none = report([doc([t0])], null, [], { samplers: [null] });
  assert.equal(none.status, 1);
  assert.ok(none.report.problems.some((p) => /without its sampler/.test(p)));
  assert.equal(none.report.perTrial[0].certificate.eligible, false);
  const other = report([doc([t0])], samplerText(-200, 3_000).replace('"invocation":"inv-1"', '"invocation":"inv-9"'));
  assert.equal(other.status, 1);
  assert.ok(other.report.problems.some((p) => /started for invocation inv-9/.test(p)), JSON.stringify(other.report.problems));
  const halves = report([doc([t0])], null, [], { samplers: [samplerText(-200, 1_000)] });
  assert.equal(halves.report.perTrial[0].certificate.eligible, false, "a sampler that ends inside the trial is not completed by another file");
});

test("report (plan-08 review): the per-trial table, and the full report checked against the earlier certificates by id", () => {
  const trials = [trial(0, { stages: fb, N: 2_347, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } }), trial(1, { stages: [origin("session-wait", 60), origin("admission", 0, AMB)], N: 300, D: 320, startMs: 5_000, stored: { deadline: "in time", reserve: "in time" } })];
  const s = samplerText(-200, 8_000);
  const c = report([doc(trials)], s, ["--certificates-only"], { name: "certificates.json" });
  assert.equal(c.status, 0, c.stderr);
  const r = report([doc(trials)], s, ["--certificates", c.out, "--expect-codex-ends", "2"], { dir: c.dir });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.report.certificatesCheck.matched, true);
  const [a, b] = r.report.perTrial;
  assert.deepEqual([a.trialId, a.D, a.N, a.bound.low, a.bound.high, a.bound.narrowed, a.bound.deadline, a.bound.reserve, a.original.deadline], ["inv-1/1/codex/SessionEnd/none/0", 2_390, 2_347, 2_347, 2_399, ["admission"], "in time", "in time", "inconclusive"]);
  assert.equal(a.stages.original.length, 2);
  assert.equal(a.stages.bound.find((x) => x.stage === "admission").inferred, true);
  assert.equal(b.certificate.eligible, true, "the certificate is eligible ...");
  assert.deepEqual(b.bound.narrowed, [], "... but the direct stage above U vetoes narrowing");
  assert.match(b.bound.whyNot, /direct stage session-wait \(60 ms\) above U/);
  const tampered = JSON.parse(readFileSync(c.out, "utf8")); tampered.certificates[1].eligible = false; writeFileSync(c.out, JSON.stringify(tampered));
  const t = report([doc(trials)], s, ["--certificates", c.out], { dir: c.dir, name: "report-2.json" });
  assert.equal(t.status, 1);
  assert.ok(t.report.problems.some((p) => /inv-1\/1\/codex\/SessionEnd\/none\/1: differs from the earlier certificate/.test(p)), JSON.stringify(t.report.problems));
  const n = report([doc(trials)], s, ["--expect-codex-ends", "360"]);
  assert.equal(n.status, 1);
  assert.ok(n.report.problems.some((p) => /expected 360 codex-ends, found 2/.test(p)));
});

test("report: --legacy reads old outputs without trial ids, crediting no certificate", () => {
  const t0 = trial(0, { stages: fb, N: 2_347, D: 2_390, startMs: 0, stored: { deadline: "inconclusive", reserve: "inconclusive" } });
  delete t0.trialId; delete t0.idParts;
  const d = doc([t0]); delete d.invocation;
  const r = report([d], null, ["--legacy"], { samplers: [null] });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.report.legacy, true);
  assert.equal(r.report.perTrial[0].certificate.eligible, false);
  assert.equal(r.report.rows[0].original.deadline.inconclusive, 1);
});
