/**
 * Plan 07 section 5 (MR-531 B; Astra files/20261215-astra-rc33-plan07-section5-01.md, 4cc3296c): the Codex SessionEnd start-time
 * bound (test/support/step1-m7-bound.mjs), timestamps only. Synthetic vectors (section 5.5): both stage orders, both stages
 * ambiguous, direct only, macOS zero, the 2 s cut, a missing and a duplicate stage, an inconsistent child, a missing clock pair,
 * a regression, a suspend, a clock step, a coverage gap, an unbracketed window, a negative gap, the boundaries (Astra's own
 * example), the strict reserve, a measured miss with incomplete evidence and a combined late/undecided case. Each expected
 * verdict is written here, by hand, from the rule.
 */
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";

let precheck = () => ({ ok: false, problems: ["no precheckSampler in the bound module"] });
const load = async () => { const m = await import("./support/step1-m7-bound.mjs"); if (typeof m.precheckSampler === "function") precheck = m.precheckSampler; return m; };
await load().catch(() => {});
const ORIGIN = 1_765_800_000_000, MS = 1_000_000n, P0 = 5_000_000_000_000n, BOOT_OFF = 7_000_000_000n, REAL_OFF = 1_765_000_000_000_000_000n;
const ID = "inv-1/1/codex/SessionEnd/none/0", TNS = "time:[4026531834]";
const AMB = "kernel start after Node's origin";
const origin = (stage, leadMs, fallback) => ({ kind: "origin", stage, leadMs, perfAtPair: 10, wallAtPair: ORIGIN + 10, ...(fallback === undefined ? {} : { fallback }) });
/** judgeTrial's input for a Codex End: the stages as given, N on Node's clock, D the parent exit. */
function input({ stages, N, D, platform = "linux", reserve = true }) {
  return { platform, deadlineMs: 2_400, ...(reserve ? { reserveMs: 2_400 } : {}), parentExitMs: D, notes: { timeOrigin: ORIGIN, exit: { perf: N, wall: ORIGIN + N - 1 } },
    hook: { state: "recorded", timeOrigin: ORIGIN, dropped: 0, records: [...stages, { kind: "session-wait-start", endMs: 0 }, { kind: "session-wait-end", outcome: "clear" }] },
    core: { state: "recorded", timeOrigin: ORIGIN, dropped: 0, calls: [] }, coreRequired: true, requiredStages: ["session-wait", "admission"], requireSessionWait: true };
}
/** A trial's clock readings: C1 - P = gapMs, the child's age a, E = P + spanMs. */
function trial({ gapMs = 42, a = 12.001, spanMs = 2_500, exitPerf = 2_348, child = {} } = {}) {
  const P = P0, C0 = P0 + BigInt(gapMs) * MS - 1_000n, C1 = P0 + BigInt(gapMs) * MS, E = P0 + BigInt(spanMs) * MS;
  return { trialId: ID, clock: { P: String(P), E: String(E), parentPid: 100, childPid: 200 },
    inProcess: { timeOrigin: ORIGIN, exitPerf, clockPair: { trialId: ID, pid: 200, ppid: 100, timeOrigin: ORIGIN, c0: String(C0), a, c1: String(C1), timeNs: TNS, ...child } } };
}
/** The sampler's file text: samples every 40 ms from 100 ms before P to 100 ms after E; bump(i, s) may change one; keep(i) drops. */
function samplerText({ spanMs = 2_500, bump = () => {}, keep = () => true, header = {} } = {}) {
  const lines = [JSON.stringify({ kind: "header", bootId: "b-1", timeNs: TNS, timeForChildrenNs: TNS, clocksource: "tsc", clkTck: 100, monoResNs: 1, intervalMs: 50, invocation: "inv-1", ...header })];
  let i = 0;
  for (let t = -100n * MS; t <= (BigInt(spanMs) + 100n) * MS; t += 40n * MS) {
    const m0 = P0 + t, s = { kind: "sample", i, m0, boot: m0 + 1_000n + BOOT_OFF, real: m0 + 1_000n + REAL_OFF, m1: m0 + 2_000n, cs: "tsc", bootId: "b-1" };
    bump(i, s);
    if (!keep(i)) continue;
    lines.push(JSON.stringify({ ...s, i, m0: String(s.m0), boot: String(s.boot), real: String(s.real), m1: String(s.m1) }));
    i += 1;
  }
  return lines.join("\n") + "\n";
}
/** The sampler as the reader hands it to the certificate: prechecked in its original order. */
const sampler = (o) => precheck(samplerText(o), { invocation: "inv-1" });
const RUN = { bootId: "b-1", timeNs: TNS, timeForChildrenNs: TNS, clocksource: "tsc", parentPid: 100 };
async function judge({ stages, N, D, t = trial({ exitPerf: N }), s = sampler(), platform = "linux", host = "codex", eventKind = "end", reserve = true }) {
  const { clockCertificate, judgeTrialBound } = await load();
  const cert = clockCertificate({ platform, run: RUN, trial: t, sampler: s });
  return { cert, ...judgeTrialBound({ host, eventKind, input: input({ stages, N, D, platform, reserve }), cert }) };
}
const fb = [origin("session-wait", 8), origin("admission", 0, AMB)];

test("bound: Astra's example: C1 - P = 42, a = 12.001: gapHi 30 ms, U 52 ms; D 2,390, N 2,348: deadline in time at equality, reserve inconclusive", async () => {
  const r = await judge({ stages: fb, N: 2_348, D: 2_390 });
  assert.equal(r.cert.eligible, true, JSON.stringify(r.cert.reasons));
  assert.equal(r.cert.ageLo, "12000000");
  assert.equal(r.cert.gapHi, "30000000");
  assert.equal(r.cert.U, "52000000");
  assert.equal(r.bound.narrowing.applied, true);
  assert.equal(r.bound.high, 2_400);
  assert.equal(r.bound.deadline.verdict, "in time");
  assert.equal(r.bound.reserve.verdict, "inconclusive", "the upper value equals the strict reserve");
  assert.equal(r.original.deadline.verdict, "inconclusive", "the original rule: 0 to 2,000 ms");
  assert.equal(r.transition.deadline, "inconclusive -> in time");
  assert.equal(r.bound.stages.find((s) => s.stage === "admission").inferred, true);
  assert.deepEqual(r.bound.stages.find((s) => s.stage === "session-wait"), r.original.event.stages.find((s) => s.stage === "session-wait"), "a direct lead is never changed");
});

test("bound: Astra's example continued: D 2,400 fails the strict reserve by measurement; N 2,349 leaves the deadline undecided; D above 2,400 is late", async () => {
  const atReserve = await judge({ stages: fb, N: 2_348, D: 2_400 });
  assert.equal(atReserve.bound.reserve.verdict, "late");
  assert.deepEqual(atReserve.bound.reserve.by, ["parent exit"]);
  assert.equal(atReserve.bound.deadline.verdict, "in time", "a reserve miss is not a late deadline");
  const undecided = await judge({ stages: fb, N: 2_349, D: 2_390 });
  assert.equal(undecided.bound.deadline.verdict, "inconclusive");
  const late = await judge({ stages: fb, N: 2_000, D: 2_400.001 });
  assert.equal(late.bound.deadline.verdict, "late");
  assert.equal(late.original.deadline.verdict, "late", "a measured miss stands under both rules");
});

test("bound: both stage orders and both stages ambiguous take the same certificate", async () => {
  const swapped = await judge({ stages: [origin("session-wait", 0, AMB), origin("admission", 8)], N: 2_348, D: 2_390 });
  assert.equal(swapped.bound.deadline.verdict, "in time");
  assert.equal(swapped.bound.high, 2_400);
  const both = await judge({ stages: [origin("session-wait", 0, AMB), origin("admission", 0, AMB)], N: 2_348, D: 2_390 });
  assert.equal(both.bound.high, 2_400);
  assert.equal(both.bound.low, 2_348);
  assert.equal(both.bound.stages.filter((s) => s.inferred).length, 2);
});

test("bound: direct only, macOS zero, another fallback, the 2 s cut and a direct stage above U: no narrowing", async () => {
  const direct = await judge({ stages: [origin("session-wait", 8), origin("admission", 9)], N: 2_348, D: 2_390 });
  assert.equal(direct.bound.narrowing.applied, false);
  assert.match(direct.bound.narrowing.reason, /no ambiguous stage/);
  assert.equal(direct.bound.deadline.verdict, direct.original.deadline.verdict);
  const mac = await judge({ platform: "darwin", stages: [origin("session-wait", 0, "not Linux"), origin("admission", 0, "not Linux")], N: 2_348, D: 2_390 });
  assert.equal(mac.cert.eligible, false);
  assert.equal(mac.bound.narrowing.applied, false);
  assert.equal(mac.bound.deadline.verdict, "in time", "macOS keeps [0, 0]");
  const cut = await judge({ stages: [origin("session-wait", 0, "lead over 2 s"), origin("admission", 0, AMB)], N: 500, D: 600 });
  assert.equal(cut.bound.narrowing.applied, false);
  assert.match(cut.bound.narrowing.reason, /lead over 2 s/);
  assert.equal(cut.bound.deadline.verdict, "inconclusive", "the over-cut stage keeps 0 to 2,000");
  const above = await judge({ stages: [origin("session-wait", 60), origin("admission", 0, AMB)], N: 2_000, D: 2_100 });
  assert.equal(above.bound.narrowing.applied, false);
  assert.match(above.bound.narrowing.reason, /direct stage session-wait .* above U/);
  const stop = await judge({ eventKind: "stop", stages: fb, N: 2_348, D: 2_390 });
  assert.match(stop.bound.narrowing.reason, /not a Linux Codex SessionEnd/);
  const cc = await judge({ host: "claude-code", stages: fb, N: 2_348, D: 2_390 });
  assert.match(cc.bound.narrowing.reason, /not a Linux Codex SessionEnd/);
});

test("bound: a missing or a duplicate stage keeps the original rule (invalid; no new pass from missing data)", async () => {
  const missing = await judge({ stages: [origin("admission", 0, AMB)], N: 2_348, D: 2_390 });
  assert.equal(missing.original.valid, false);
  assert.equal(missing.bound.narrowing.applied, false);
  assert.equal(missing.bound.deadline.verdict, "invalid");
  const dup = await judge({ stages: [origin("session-wait", 8), origin("admission", 0, AMB), origin("admission", 0, AMB)], N: 2_348, D: 2_390 });
  assert.equal(dup.bound.deadline.verdict, "invalid");
  assert.match(dup.bound.narrowing.reason, /invalid trial/);
});

test("bound: a measured miss with incomplete evidence is kept; the certificate never removes it", async () => {
  const r = await judge({ stages: [origin("admission", 0, AMB)], N: 2_401, D: 2_390 });
  assert.equal(r.original.deadline.verdict, "late");
  assert.equal(r.original.deadline.incompleteRecords, true);
  assert.equal(r.bound.deadline.verdict, "late");
});

test("certificate: an inconsistent child, a missing pair, an out-of-order or malformed reading are not eligible", async () => {
  const { clockCertificate } = await load();
  const cases = [
    [trial({ child: { trialId: "other" } }), /trial id/],
    [trial({ child: { pid: 201 } }), /child pid/],
    [trial({ child: { ppid: 99 } }), /not the direct child/],
    [trial({ child: { timeOrigin: ORIGIN + 1 } }), /another process/],
    [trial({ child: { timeNs: "time:[1]" } }), /time namespace/],
    [{ ...trial(), clock: undefined }, /clock pair missing/],
    [trial({ child: { c0: "12.5" } }), /malformed/],
    [trial({ child: { c0: String(P0 - 1n) } }), /clock order/],
    [trial({ a: 60_000.5 }), /not within 0 to 60,000/],
    [trial({ a: 2_400, exitPerf: 2_348 }), /after its own exit/],
  ];
  for (const [t, why] of cases) {
    const c = clockCertificate({ platform: "linux", run: RUN, trial: t, sampler: sampler() });
    assert.equal(c.eligible, false, String(why));
    assert.ok(c.reasons.some((r) => why.test(r)), why + " in " + JSON.stringify(c.reasons));
  }
});

test("certificate: a negative gap is rejected, never clamped; U at or above the 2 s cut is not eligible", async () => {
  const { clockCertificate } = await load();
  const neg = clockCertificate({ platform: "linux", run: RUN, trial: trial({ gapMs: 10, a: 12.001 }), sampler: sampler() });
  assert.equal(neg.eligible, false);
  assert.equal(neg.gapHi, "-2000000");
  assert.ok(neg.reasons.some((r) => /gapHi negative/.test(r)), JSON.stringify(neg.reasons));
  const big = clockCertificate({ platform: "linux", run: RUN, trial: trial({ gapMs: 1_990, a: 0, spanMs: 2_500 }), sampler: sampler() });
  assert.equal(big.U, String(1_990n * MS + 22n * MS));
  assert.ok(big.reasons.some((r) => /not below the 2 s cut/.test(r)), JSON.stringify(big.reasons));
  const just = clockCertificate({ platform: "linux", run: RUN, trial: trial({ gapMs: 1_977, a: 0 }), sampler: sampler() });
  assert.equal(just.U, "1999000000");
  assert.equal(just.eligible, true, JSON.stringify(just.reasons));
});

test("certificate: the sampler: a regression, a suspend, a clock step, a coverage gap, a clocksource change and an unbracketed window disable narrowing", async () => {
  const { clockCertificate } = await load();
  const c = (s) => clockCertificate({ platform: "linux", run: RUN, trial: trial(), sampler: s });
  assert.equal(c(sampler()).eligible, true);
  const reg = c(sampler({ bump: (i, s) => { if (i === 20) { s.m0 -= 60n * MS; s.m1 -= 60n * MS; s.boot -= 60n * MS; s.real -= 60n * MS; } } }));
  assert.ok(reg.reasons.some((r) => /regression/.test(r)), JSON.stringify(reg.reasons));
  const suspend = c(sampler({ bump: (i, s) => { if (i >= 30) s.boot += 2n * MS; } }));
  assert.ok(suspend.reasons.some((r) => /BOOTTIME offset moved/.test(r)), JSON.stringify(suspend.reasons));
  const step = c(sampler({ bump: (i, s) => { if (i >= 30) s.real += 5n * MS; } }));
  assert.ok(step.reasons.some((r) => /REALTIME offset moved/.test(r)), JSON.stringify(step.reasons));
  const within = c(sampler({ bump: (i, s) => { if (i >= 30) s.real += 990_000n; } }));
  assert.equal(within.eligible, true, "a 0.99 ms offset change plus the 2 us brackets stays within the 1 ms span: " + JSON.stringify(within.reasons));
  const cs = c(sampler({ bump: (i, s) => { if (i === 30) s.cs = "hpet"; } }));
  assert.ok(cs.reasons.some((r) => /clocksource changed/.test(r)), JSON.stringify(cs.reasons));
  const gap = sampler({ bump: (i, s) => { if (i >= 20) { for (const k of ["m0", "m1", "boot", "real"]) s[k] += 300n * MS; } } });
  assert.ok(c(gap).reasons.some((r) => /coverage gap/.test(r)), JSON.stringify(c(gap).reasons));
  const early = sampler({ keep: (i) => i < 40 });
  assert.ok(c(early).reasons.some((r) => /unbracketed/.test(r)));
  assert.ok(clockCertificate({ platform: "linux", run: { ...RUN, bootId: "b-2" }, trial: trial(), sampler: sampler() }).reasons.some((r) => /boot/.test(r)));
  assert.ok(clockCertificate({ platform: "linux", run: RUN, trial: trial(), sampler: undefined }).reasons.some((r) => /no clock sampler/.test(r)));
});

test("bound: an ineligible certificate cannot promote an undecided result; the combined late/undecided case keeps both rules apart", async () => {
  const s = sampler({ bump: (i, x) => { if (i >= 30) x.boot += 2n * MS; } });
  const r = await judge({ stages: fb, N: 2_348, D: 2_390, s });
  assert.equal(r.bound.narrowing.applied, false);
  assert.equal(r.bound.deadline.verdict, "inconclusive");
  assert.equal(r.transition.deadline, "inconclusive -> inconclusive");
  const combined = await judge({ stages: fb, N: 2_380, D: 2_390 });
  assert.equal(combined.bound.deadline.verdict, "inconclusive", "N + U above the deadline: undecided, never late on the upper bound alone");
  assert.equal(combined.bound.reserve.verdict, "inconclusive");
  const reserveLate = await judge({ stages: fb, N: 2_380, D: 2_400 });
  assert.equal(reserveLate.bound.reserve.verdict, "late");
  assert.equal(reserveLate.bound.deadline.verdict, "inconclusive");
});

test("msToNsFloor: the decimal form of the age, exactly", async () => {
  const { msToNsFloor } = await load();
  assert.equal(msToNsFloor(12.001), 12_001_000n);
  assert.equal(msToNsFloor(0), 0n);
  assert.equal(msToNsFloor(59_999.9999999), 59_999_999_999n);
  assert.equal(msToNsFloor(1e-7), 0n);
});

/** Astra's decision controls (work/astra-mailbox/mr531-b-20261215/decision-controls-01/checked-86065d5a.json, sha256
 * 4688b74189fe06d3182b47cd7cb15116b9316ef28aa1607ec49d2109b1a768fc): D, N (Node's exit; wall when given), the session-wait and
 * admission stages (a number: a direct lead; null: the ambiguous fallback; "unreadable": another fallback; "omit": missing), U
 * and the certificate's eligibility; expected [deadline, reserve, narrowing applied], as Astra wrote them. */
const CONTROLS = [
  ["clean", 2390, 2347, 8, null, 52000000, true, ["in time", "in time", true]],
  ["upper equal", 2390, 2348, 8, null, 52000000, true, ["in time", "inconclusive", true]],
  ["upper above by 1us", 2390, 2348.001, 8, null, 52000000, true, ["inconclusive", "inconclusive", true]],
  ["parent equal", 2400, 2347, 8, null, 52000000, true, ["in time", "late", true]],
  ["parent above", 2400.001, 2347, 8, null, 52000000, true, ["late", "late", true]],
  ["lower equal", 2390, 2400, 8, null, 52000000, true, ["inconclusive", "late", true]],
  ["lower above", 2390, 2400.001, 8, null, 52000000, true, ["late", "late", true]],
  ["both ambiguous", 2390, 2347, null, null, 52000000, true, ["in time", "in time", true]],
  ["ambiguous first", 2390, 2347, null, 8, 52000000, true, ["in time", "in time", true]],
  ["direct only", 2390, 2347, 8, 9, 52000000, true, ["in time", "in time", false]],
  ["clock unusable", 2390, 2347, 8, null, 52000000, false, ["inconclusive", "inconclusive", false]],
  ["clock unusable with measured late parent", 2401, 2347, 8, null, 52000000, false, ["late", "late", false]],
  ["another fallback", 2390, 2347, "unreadable", null, 52000000, true, ["inconclusive", "inconclusive", false]],
  ["missing stage", 2390, 2347, "omit", null, 52000000, true, ["invalid", "invalid", false]],
  ["missing stage with measured late parent", 2401, 2347, "omit", null, 52000000, true, ["late", "late", false]],
  ["lead equals U", 2390, 2347, 52, null, 52000000, true, ["in time", "in time", true]],
  ["lead exceeds U by 1ns", 2390, 2347, 52.000001, null, 52000000, true, ["inconclusive", "inconclusive", false]],
  ["lead exceeds U by half ns", 2390, 2347, 52.0000005, null, 52000000, true, ["inconclusive", "inconclusive", false]],
  ["outward rounding of U by 999ns", 2390, 2348, 8, null, 52000001, true, ["inconclusive", "inconclusive", true]],
  ["lead exceeds raw U but below rounded U", 2390, 2347, 52.0005, null, 52000001, true, ["inconclusive", "inconclusive", false]],
  ["preexisting pass preserved", 380, 350, 8, null, 52000000, false, ["in time", "in time", false]],
  ["wall decides", 2390, 2347, 8, null, 52000000, true, ["inconclusive", "inconclusive", true], 2350],
  ["ambiguous plus direct equal at strict reserve", 2390, 2348, null, 52, 52000000, true, ["in time", "inconclusive", true]],
  ["crossing strict reserve by 1us", 2390, 2347.999, 8, null, 52000000, true, ["in time", "in time", true]],
];
test("bound: Astra's 24 decision controls (checked-86065d5a.json), including a direct lead above U by half a nanosecond", async () => {
  const { judgeTrialBound } = await load();
  const stage = (name, v) => (v === "omit" ? [] : v === null ? [origin(name, 0, AMB)] : v === "unreadable" ? [origin(name, 0, "unreadable")] : [origin(name, v)]);
  for (const [label, D, N, first, second, U, eligible, expected, wall] of CONTROLS) {
    const inp = input({ stages: [...stage("session-wait", first), ...stage("admission", second)], N, D });
    if (wall !== undefined) inp.notes.exit.wall = ORIGIN + wall;
    const cert = eligible ? { eligible: true, reasons: [], U: String(U) } : { eligible: false, reasons: ["clock unusable (control)"] };
    const r = judgeTrialBound({ host: "codex", eventKind: "end", input: inp, cert });
    assert.deepEqual([r.bound.deadline.verdict, r.bound.reserve.verdict, r.bound.narrowing.applied], expected, label);
  }
});

test("certificate: the run, the trial and the child bound to each other; absent or zero pids never compare equal", async () => {
  const { clockCertificate } = await load();
  const c = (t, run = RUN, s = sampler()) => clockCertificate({ platform: "linux", run, trial: t, sampler: s });
  const cases = [
    [trial(), { ...RUN, parentPid: 99 }, /run's measuring process/],
    [trial(), { ...RUN, parentPid: undefined }, /run's measuring process/],
    [{ ...trial(), clock: { ...trial().clock, parentPid: undefined } }, { ...RUN, parentPid: undefined }, /measuring process/],
    [trial({ child: { pid: undefined } }), RUN, /child pid/],
    [{ ...trial({ child: { pid: undefined } }), clock: { ...trial().clock, childPid: undefined } }, RUN, /child pid/],
    [trial(), { ...RUN, clocksource: "hpet" }, /clocksource differs/],
    [trial(), { ...RUN, clocksource: undefined }, /clocksource differs/],
    [trial(), { ...RUN, timeForChildrenNs: "time:[1]" }, /time namespace/],
    [trial({ child: { timeNs: null } }), RUN, /time namespace/],
    [trial(), { ...RUN, timeNs: "", timeForChildrenNs: "" }, /time namespace/],
    [trial(), { ...RUN, bootId: "" }, /boot/],
  ];
  for (const [t, run, why] of cases) { const r = c(t, run); assert.equal(r.eligible, false, String(why)); assert.ok(r.reasons.some((x) => why.test(x)), why + " in " + JSON.stringify(r.reasons)); }
  assert.equal(c(trial()).eligible, true);
});

test("precheck: the sampler file in its original order: a backward sample with good offsets, a second header, a gap in ordinals, wrong header values or another invocation fail it, and the certificate gives no credit", async () => {
  const { precheckSampler, clockCertificate } = await load();
  const back = samplerText({ bump: (i, s) => { if (i === 40) { for (const k of ["m0", "m1", "boot", "real"]) s[k] -= 50n * MS; } } });
  const p = precheckSampler(back, { invocation: "inv-1" });
  assert.equal(p.ok, false);
  assert.ok(p.problems.some((x) => /regression before sample 40/.test(x)), JSON.stringify(p.problems));
  assert.equal(clockCertificate({ platform: "linux", run: RUN, trial: trial(), sampler: p }).eligible, false);
  const text = samplerText();
  const lines = text.trim().split("\n");
  const bad = [
    [[lines[0], ...lines].join("\n"), /exactly one header/],
    [[lines[0], ...lines.slice(1, 10), ...lines.slice(11)].join("\n"), /not contiguous/],
    [[...lines.slice(1)].join("\n"), /no header/],
    [samplerText({ header: { clkTck: 250 } }), /CLK_TCK/],
    [samplerText({ header: { clkTck: undefined } }), /CLK_TCK/],
    [samplerText({ header: { monoResNs: 4_000 } }), /resolution/],
    [samplerText({ header: { intervalMs: 100 } }), /cadence/],
    [samplerText({ header: { invocation: "inv-2" } }), /invocation/],
    [samplerText({ header: { timeForChildrenNs: "time:[9]" } }), /time namespaces/],
  ];
  for (const [t, why] of bad) { const q = precheckSampler(t, { invocation: "inv-1" }); assert.equal(q.ok, false, String(why)); assert.ok(q.problems.some((x) => why.test(x)), why + " in " + JSON.stringify(q.problems)); }
  assert.equal(precheckSampler(text, { invocation: "inv-1" }).ok, true);
});
