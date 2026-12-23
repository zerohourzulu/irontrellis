// MEASUREMENT SUPPORT (item 17, step 1, M7; MR-531 B): the Codex SessionEnd start-time bound of plan 07 section 5 (Astra,
// files/20261215-astra-rc33-plan07-section5-01.md 4cc3296c; specification files/20261215-astra-mr531-b-start-time-bound-01.md
// 7cbefebc). Timestamps only, so every rule is checked on either side of its boundary (test/step1-m7-bound.test.mjs).
//   - clockCertificate: the trial's own parent sample P (before the direct spawn) and E (at its exit callback), the measured
//     child's C0, a (its own performance.now()) and C1, all on one monotonic clock (Linux CLOCK_MONOTONIC through Node's
//     process.hrtime.bigint() and libuv), checked for identity, order and range, and the clock sampler's bracketed BOOTTIME and
//     REALTIME offsets over [P, E] (coverage, no regression, no change of boot, time namespace or clocksource, each offset's
//     span within 1 ms). ageLo = max(0, floor(a x 1e6) - 1,000) ns, gapHi = C1 - P - ageLo (negative: rejected, never clamped),
//     U = gapHi + 22,000,000 ns (a 10 ms start tick, a 10 ms uptime unit, 2 ms for the two continuity margins). Raw
//     nanoseconds are canonical unsigned decimal strings, subtracted as BigInt; never an absolute nanosecond as a float.
//   - judgeTrialBound: the plan 06 verdict (judgeTrial) kept as it is, and beside it the new one: a complete Linux Codex
//     SessionEnd stage reporting "kernel start after Node's origin" with lead 0 takes [0, U] (upper endpoint inferred, rounded
//     outward to the microsecond) only with an eligible certificate and U below the 2 s cut; a direct reading stays [d, d],
//     macOS's "not Linux" [0, 0], any other fallback [0, 2,000]. A direct stage above U, a lead over the 2 s cut or an
//     ineligible certificate rules out narrowing for the event. An invalid trial keeps the original rule's verdict (no new pass
//     from missing data). In time only if the parent exit D and N + H are inside (deadline inclusive, reserve strict).
//   - Astra's plan-08 review (files/20261215-astra-rc33-plan08-review-01.md 6d4aa812): the sampler file is checked in its
//     ORIGINAL order before any window is chosen (precheckSampler: one header first, contiguous ordinals, ordered brackets, no
//     regression, the frozen header values, the invocation it was started for); the run, the trial and the child are bound to
//     each other (positive pids, run parent = trial parent = child's ppid, child pid = spawned pid; non-empty equal time
//     namespaces, boot and clocksource across run, child and sampler); trialIdentity rebuilds the trial id from the invocation;
//     a direct lead vetoes narrowing when it exceeds U compared in ms (Number(U) / 1e6), before U is rounded outward.
import { judgeTrial, boundVerdict, LEAD_CUT_MS } from "./step1-m7-verdict.mjs";

export const AMBIGUOUS = "kernel start after Node's origin";
export const AGE_SLACK_NS = 1_000n, WIDEN_NS = 22_000_000n, OFFSET_SPAN_NS = 1_000_000n, CUT_NS = 2_000_000_000n;
/** The frozen sampler cadence (step1-clock-sampler.py --interval-ms) and the largest gap allowed between two samples. */
export const SAMPLER = { intervalMs: 50, maxGapNs: 200_000_000n };
/** The header values X0 requires of the sampler (plan 07 section 5.2: CLK_TCK 100, MONOTONIC resolution at most 1 us). */
export const SAMPLER_HEADER = { clkTck: 100, maxMonoResNs: 1_000 };
const NS_RE = /^time:\[[0-9]+\]$/;
const posInt = (x) => Number.isInteger(x) && x > 0;
const AGE_MAX_MS = 60_000;

const DEC = /^(0|[1-9][0-9]*)$/;
const big = (s) => (typeof s === "string" && DEC.test(s) ? BigInt(s) : undefined);

/** floor(a x 1e6) in ns from the shortest decimal form of a (JSON's own), so that a = 12.001 gives 12,001,000 exactly. */
export function msToNsFloor(a) {
  const s = String(a);
  if (!/^[0-9]+(\.[0-9]+)?$/.test(s)) return BigInt(Math.floor(a * 1e6));
  const [int, frac = ""] = s.split(".");
  return BigInt(int) * 1_000_000n + BigInt((frac + "000000").slice(0, 6));
}

/** The sampler's JSON lines: a header, then samples {i, m0, boot, real, m1, cs, bootId}. */
export function parseSampler(text) {
  const lines = text.split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l));
  const header = lines.find((l) => l.kind === "header");
  return { header, samples: lines.filter((l) => l.kind === "sample") };
}

/**
 * The sampler file in its original order (Astra's plan-08 review, item 1): exactly one header, first; samples with ordinals 0,
 * 1, 2 ... in file order; each reading a canonical decimal; m0 <= m1 inside a sample and each m0 >= the previous m1 (no
 * regression anywhere); the header's frozen values and the invocation it was started for. Nothing is sorted.
 */
export function precheckSampler(text, { invocation } = {}) {
  const problems = [], samples = [];
  let header;
  const lines = text.split("\n").filter((l) => l.trim() !== "");
  lines.forEach((line, n) => {
    let x;
    try { x = JSON.parse(line); } catch { problems.push("line " + (n + 1) + " is not JSON"); return; }
    if (x.kind === "header") { if (n !== 0 || header !== undefined) problems.push("a header at line " + (n + 1) + " (exactly one header, first)"); else header = x; return; }
    if (x.kind !== "sample") { problems.push("line " + (n + 1) + " is neither header nor sample"); return; }
    samples.push(x);
  });
  if (header === undefined) problems.push("no header");
  else {
    if (typeof header.bootId !== "string" || header.bootId === "") problems.push("header: no boot id");
    if (!NS_RE.test(header.timeNs ?? "") || header.timeForChildrenNs !== header.timeNs) problems.push("header: time namespaces " + header.timeNs + " / " + header.timeForChildrenNs);
    if (typeof header.clocksource !== "string" || header.clocksource === "") problems.push("header: no clocksource");
    if (header.clkTck !== SAMPLER_HEADER.clkTck) problems.push("header: CLK_TCK " + header.clkTck + ", not " + SAMPLER_HEADER.clkTck);
    if (!(Number.isInteger(header.monoResNs) && header.monoResNs > 0 && header.monoResNs <= SAMPLER_HEADER.maxMonoResNs)) problems.push("header: MONOTONIC resolution " + header.monoResNs + " ns");
    if (header.intervalMs !== SAMPLER.intervalMs) problems.push("header: cadence " + header.intervalMs + " ms, not " + SAMPLER.intervalMs);
    if (invocation !== undefined && header.invocation !== invocation) problems.push("header: started for invocation " + header.invocation + ", not " + invocation);
  }
  let prevM1;
  samples.forEach((x, k) => {
    if (x.i !== k) problems.push("sample ordinal " + x.i + " at position " + k + " (not contiguous)");
    const m0 = big(x.m0), m1 = big(x.m1);
    if ([m0, m1, big(x.boot), big(x.real)].includes(undefined)) { problems.push("sample " + x.i + " malformed"); return; }
    if (!(m0 <= m1)) problems.push("clock regression inside sample " + x.i);
    if (prevM1 !== undefined && m0 < prevM1) problems.push("clock regression before sample " + x.i + " (file order)");
    prevM1 = m1;
  });
  return { ok: problems.length === 0, problems, header, samples };
}

/**
 * The trial bound to its invocation (Astra's plan-08 review, item 1): the id rebuilt from invocation, attempt, host, event, case
 * and ordinal; idParts equal to them, to the run's boot and to the fixture segment (the invocation's --segment, else the
 * fixture's emitted filledAt for that host).
 */
export function trialIdentity({ doc, host, key, trial }) {
  const reasons = [], inv = doc?.invocation, [event, kase] = key.split(" / ");
  if (typeof inv?.id !== "string" || inv.id === "" || !Number.isInteger(inv?.attempt)) { reasons.push("no invocation identity in the output"); return reasons; }
  const want = [inv.id, inv.attempt, host, event, kase, trial.i].join("/");
  if (trial.trialId !== want) reasons.push("trial id " + JSON.stringify(trial.trialId) + " is not " + JSON.stringify(want));
  const p = trial.idParts ?? {};
  const segment = inv.segment ?? doc.historyShape?.[host]?.filledAt ?? null;
  const expect = { bootId: doc.clock?.bootId, invocation: inv.id, attempt: inv.attempt, host, event, case: kase, ordinal: trial.i, segment };
  for (const [k, v] of Object.entries(expect)) if (p[k] !== v || v === undefined || v === null) reasons.push("idParts." + k + " " + JSON.stringify(p[k]) + " is not " + JSON.stringify(v));
  return reasons;
}

/**
 * clockCertificate({ platform, run: { bootId, timeNs }, trial: { trialId, clock: { P, E, parentPid, childPid },
 * inProcess: { timeOrigin, exitPerf, clockPair: { trialId, pid, ppid, timeOrigin, c0, a, c1, timeNs } } }, sampler: { header, samples } }).
 */
export function clockCertificate({ platform, run, trial, sampler }) {
  const reasons = [], out = { eligible: false, reasons };
  if (platform !== "linux") { reasons.push("not Linux: no narrowing (the hook's rule, lead 0)"); return out; }
  const c = trial?.clock, k = trial?.inProcess?.clockPair;
  if (c === undefined || c === null || k === undefined || k === null) { reasons.push("clock pair missing"); return out; }
  const P = big(c.P), E = big(c.E), C0 = big(k.c0), C1 = big(k.c1), a = k.a;
  if ([P, E, C0, C1].some((x) => x === undefined)) { reasons.push("clock reading malformed (not a canonical decimal string)"); return out; }
  Object.assign(out, { P: c.P, C0: k.c0, a, C1: k.c1, E: c.E });
  if (typeof trial.trialId !== "string" || k.trialId !== trial.trialId) reasons.push("child's trial id " + JSON.stringify(k.trialId) + " is not the trial's " + JSON.stringify(trial.trialId));
  if (!posInt(c.childPid) || !posInt(k.pid) || k.pid !== c.childPid) reasons.push("child pid " + k.pid + " is not the spawned " + c.childPid);
  if (!posInt(c.parentPid) || !posInt(k.ppid) || k.ppid !== c.parentPid) reasons.push("child's parent " + k.ppid + " is not the measuring process " + c.parentPid + " (not the direct child)");
  if (!posInt(run?.parentPid) || run.parentPid !== c.parentPid) reasons.push("the trial's parent " + c.parentPid + " is not the run's measuring process " + run?.parentPid);
  if (k.timeOrigin !== trial.inProcess.timeOrigin) reasons.push("clock pair from another process (timeOrigin " + k.timeOrigin + ")");
  if (!(P > 0n && P <= C0 && C0 <= C1 && C1 <= E)) reasons.push("clock order: P <= C0 <= C1 <= E does not hold");
  if (!(typeof a === "number" && Number.isFinite(a) && a >= 0 && a <= AGE_MAX_MS)) reasons.push("child age " + a + " not within 0 to 60,000 ms");
  else if (!(typeof trial.inProcess.exitPerf === "number" && a <= trial.inProcess.exitPerf)) reasons.push("child age " + a + " after its own exit reading " + trial.inProcess.exitPerf);
  // the shared clock: one boot, one time namespace, one clocksource, offsets steady over [P, E]
  const h = sampler?.header;
  if (h === undefined) reasons.push("no clock sampler");
  else if (sampler.ok !== true) reasons.push("sampler failed its precheck: " + (sampler.problems ?? ["not prechecked"]).join("; "));
  else {
    if (typeof run?.bootId !== "string" || run.bootId === "" || run.bootId !== h.bootId) reasons.push("sampler boot " + h.bootId + " is not the run's " + run?.bootId);
    if (!NS_RE.test(run?.timeNs ?? "") || run.timeForChildrenNs !== run.timeNs || k.timeNs !== run.timeNs || h.timeNs !== run.timeNs || h.timeForChildrenNs !== run.timeNs) reasons.push("time namespace differs (run " + run?.timeNs + "/" + run?.timeForChildrenNs + ", child " + k.timeNs + ", sampler " + h.timeNs + "/" + h.timeForChildrenNs + ")");
    if (typeof run?.clocksource !== "string" || run.clocksource === "" || run.clocksource !== h.clocksource) reasons.push("clocksource differs (run " + run?.clocksource + ", sampler " + h.clocksource + ")");
    const s = (sampler.samples ?? []).map((x) => ({ ...x, M0: big(x.m0), M1: big(x.m1), B: big(x.boot), R: big(x.real) }));
    if (s.some((x) => [x.M0, x.M1, x.B, x.R].includes(undefined))) reasons.push("sampler reading malformed");
    else if (reasons.every((r) => !r.startsWith("clock order"))) {
      let first = -1, last = -1;
      for (let i = 0; i < s.length; i += 1) { if (s[i].M1 <= P) first = i; if (last < 0 && s[i].M0 >= E) last = i; }
      if (first < 0 || last < 0) reasons.push("unbracketed: no sample " + (first < 0 ? "at or before P" : "at or after E"));
      else {
        const w = s.slice(first, last + 1);
        out.sampleIds = w.map((x) => x.i);
        let lo = { B: undefined, R: undefined }, hi = { B: undefined, R: undefined };
        for (let j = 0; j < w.length; j += 1) {
          const x = w[j];
          if (!(x.M0 <= x.M1)) reasons.push("clock regression inside sample " + x.i);
          if (j > 0 && x.M0 < w[j - 1].M1) reasons.push("clock regression between samples " + w[j - 1].i + " and " + x.i);
          if (j > 0 && x.M0 - w[j - 1].M1 > SAMPLER.maxGapNs) reasons.push("coverage gap of " + (x.M0 - w[j - 1].M1) + " ns before sample " + x.i);
          if (x.bootId !== h.bootId) reasons.push("boot changed at sample " + x.i);
          if (x.cs !== h.clocksource) reasons.push("clocksource changed at sample " + x.i + " (" + x.cs + ")");
          for (const [key, X] of [["B", x.B], ["R", x.R]]) {
            const l = X - x.M1, u = X - x.M0;
            if (lo[key] === undefined || l < lo[key]) lo[key] = l;
            if (hi[key] === undefined || u > hi[key]) hi[key] = u;
          }
        }
        out.spans = { bootNs: String(hi.B - lo.B), realNs: String(hi.R - lo.R) };
        if (hi.B - lo.B > OFFSET_SPAN_NS) reasons.push("BOOTTIME offset moved " + (hi.B - lo.B) + " ns over the trial (suspend)");
        if (hi.R - lo.R > OFFSET_SPAN_NS) reasons.push("REALTIME offset moved " + (hi.R - lo.R) + " ns over the trial (clock step)");
      }
    }
  }
  if (typeof a === "number" && Number.isFinite(a) && a >= 0) {
    const ageLo = msToNsFloor(a) - AGE_SLACK_NS > 0n ? msToNsFloor(a) - AGE_SLACK_NS : 0n;
    const gapHi = C1 - P - ageLo, U = gapHi + WIDEN_NS;
    Object.assign(out, { ageLo: String(ageLo), gapHi: String(gapHi), U: String(U) });
    if (gapHi < 0n) reasons.push("gapHi negative (" + gapHi + " ns): rejected, never clamped");
    else if (!(U < CUT_NS)) reasons.push("U " + U + " ns not below the 2 s cut");
  }
  out.eligible = reasons.length === 0;
  return out;
}

/** U in ms, rounded outward (up) to the microsecond. */
export const upperMsOf = (U) => Number((BigInt(U) + 999n) / 1_000n) / 1_000;

/**
 * judgeTrialBound({ host, eventKind, input (judgeTrial's input), cert }): { original, bound, transition }.
 */
export function judgeTrialBound({ host, eventKind, input, cert }) {
  const original = judgeTrial(input);
  const keep = (why) => ({ valid: original.valid, narrowing: { applied: false, reason: why }, stages: original.event.stages, deadline: original.deadline, ...(original.reserve === undefined ? {} : { reserve: original.reserve }) });
  let bound;
  if (!original.valid) bound = keep("invalid trial: the original rule applies (no new pass from missing data)");
  else {
    const candidate = input.platform === "linux" && host === "codex" && eventKind === "end";
    const ambiguous = original.event.stages.filter((s) => s.fallback === AMBIGUOUS && s.leadMs === 0);
    const vetoes = [];
    if (!candidate) vetoes.push("not a Linux Codex SessionEnd");
    if (ambiguous.length === 0) vetoes.push("no ambiguous stage");
    if (original.event.stages.some((s) => s.fallback !== undefined && s.fallback !== AMBIGUOUS && !(s.fallback === "not Linux" && input.platform !== "linux"))) vetoes.push("another fallback: " + original.event.stages.filter((s) => s.fallback !== undefined && s.fallback !== AMBIGUOUS).map((s) => s.stage + " " + s.fallback).join(", "));
    if (cert?.eligible !== true) vetoes.push("no eligible clock certificate: " + (cert?.reasons ?? ["none"]).join("; "));
    else {
      const U = BigInt(cert.U);
      // Astra's plan-08 review, item 2: the recorded lead in ms against U in ms, before U is rounded outward; equality may narrow
      for (const s of original.event.stages) if (s.fallback === undefined && s.leadMs > Number(U) / 1e6) vetoes.push("direct stage " + s.stage + " (" + s.leadMs + " ms) above U");
    }
    if (vetoes.length > 0) bound = keep(vetoes.join("; "));
    else {
      const upper = upperMsOf(cert.U);
      const stages = original.event.stages.map((s) => (s.fallback === AMBIGUOUS && s.leadMs === 0 ? { stage: s.stage, leadMs: 0, fallback: s.fallback, basis: "bounded by the clock certificate: 0 to U (upper inferred)", lower: 0, upper, inferred: true } : s));
      const L = Math.min(...stages.map((s) => s.lower)), H = Math.max(...stages.map((s) => s.upper));
      const N = original.event.exitNodeMs, D = input.parentExitMs, low = N + L, high = N + H;
      bound = { valid: true, narrowing: { applied: true, U: cert.U, upperMs: upper }, stages, N, D, low, high,
        deadline: boundVerdict(input.deadlineMs, D, low, high), ...(input.reserveMs === undefined ? {} : { reserve: boundVerdict(input.reserveMs, D, low, high, true) }) };
    }
  }
  const transition = { deadline: original.deadline.verdict + " -> " + bound.deadline.verdict, ...(original.reserve === undefined ? {} : { reserve: original.reserve.verdict + " -> " + bound.reserve.verdict }) };
  return { original, bound, transition };
}

export { LEAD_CUT_MS };
