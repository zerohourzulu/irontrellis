#!/usr/bin/env node
// MEASUREMENT SUPPORT (item 17, step 1, M7; plan 07/08 sections 5.4 and 5.5, MR-531 B; Astra files/20261215-astra-rc33-plan07-
// section5-01.md 4cc3296c and her plan-08 review files/20261215-astra-rc33-plan08-review-01.md 6d4aa812): the independent
// reader of M7 outputs. For every trial it recomputes, from the raw fields only (the process notes, the hook's origins and
// session-wait records, Core, the parent exit, the declared figures), the plan 06 verdict (step1-m7-verdict.mjs judgeTrial) and
// checks the stored verdict against it; then the clock certificate and the new verdict (step1-m7-bound.mjs).
//   - One sampler file per invocation: `--sampler FILE` binds to the M7 output that follows it; the file is prechecked in its
//     ORIGINAL order (precheckSampler: one header, contiguous ordinals, no regression, the frozen header values, started for
//     that invocation) before any window is chosen; nothing is sorted and no two files are joined. A Linux output without its
//     sampler, or with one that fails the precheck, earns no narrowing and is a problem.
//   - Each trial bound to its invocation (trialIdentity: the id rebuilt, idParts against the invocation, the boot and the
//     fixture segment); a mismatch gives no credit and is a problem. Trials without ids only with --legacy (test-only reads of
//     old outputs; no certificate is credited there).
//   - Output: per input and row both rules' tallies (deadline; the "none" control's strict reserve), the transitions by trial
//     id, fallback stages and the distinct events they touch, certificate coverage, measured misses, parent exit maximum and
//     nearest-rank p99 (n >= 100); a per-trial table (both stages' intervals, D, N, low, high, the stage narrowed or why none
//     was, both rules' verdicts, the certificate); Codex totals (all events, Ends). --certificates-only: every trial's
//     certificate and identity, no verdict, to be kept before scoring; --certificates FILE: the full report checks each
//     trial's certificate against that earlier file (by id) and keeps its sha256. --expect-trials, --expect-codex-events,
//     --expect-codex-ends: the planned unique counts.
//   Exit 1 on any problem (the report is still written).
//   node step1-m7-report.mjs [--legacy] [--certificates-only | --certificates FILE] [--expect-... N] ([--sampler FILE] M7.json)... [--out FILE]
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { m7Requirements } from "./step1-m7-verdict.mjs";
import { clockCertificate, judgeTrialBound, precheckSampler, trialIdentity, AMBIGUOUS } from "./step1-m7-bound.mjs";

const args = process.argv.slice(2);
const inputsIn = [], expect = {};
let outFile, certificatesOnly = false, certificatesFile, legacy = false, pendingSampler;
for (let i = 0; i < args.length; i += 1) {
  const a = args[i];
  if (a === "--sampler") { if (pendingSampler !== undefined) { process.stderr.write("two --sampler before one M7 output\n"); process.exit(64); } pendingSampler = args[++i]; }
  else if (a === "--out") outFile = args[++i];
  else if (a === "--certificates-only") certificatesOnly = true;
  else if (a === "--certificates") certificatesFile = args[++i];
  else if (a === "--legacy") legacy = true;
  else if (a === "--expect-trials" || a === "--expect-codex-events" || a === "--expect-codex-ends") expect[a.slice(9)] = Number(args[++i]);
  else { inputsIn.push({ file: a, sampler: pendingSampler }); pendingSampler = undefined; }
}
if (inputsIn.length === 0 || pendingSampler !== undefined) { process.stderr.write("usage: step1-m7-report.mjs [--legacy] [--certificates-only | --certificates FILE] [--expect-trials N] [--expect-codex-events N] [--expect-codex-ends N] ([--sampler FILE] M7.json)... [--out FILE]\n"); process.exit(64); }
const sha = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
const problems = [];

const KINDS = ["in time", "late", "inconclusive", "invalid"];
const tally = () => Object.fromEntries(KINDS.map((k) => [k, 0]));
const kindOf = (eventName) => (/start/i.test(eventName) ? "start" : /end/i.test(eventName) ? "end" : "stop");
/** The hook's records as judgeTrial reads them, rebuilt from the trial's raw parts (its counts per kind kept). */
function hookOf(h) {
  if (h?.state !== "recorded") return { state: h?.state ?? "missing", reason: h?.reason ?? "no record" };
  const n = (kind, x) => (h.recordCounts?.[kind] ?? (x === null || x === undefined ? 0 : 1));
  const rep = (kind, x) => Array.from({ length: n(kind, x) }, () => x);
  return { state: "recorded", timeOrigin: h.timeOrigin, dropped: h.dropped, records: [...(h.origins ?? []), ...rep("session-wait-start", h.sessionWait?.start), ...rep("session-wait-end", h.sessionWait?.end)] };
}
const nearestRank = (xs, q) => { const s = [...xs].sort((a, b) => a - b); return s[Math.ceil(q * s.length) - 1]; };

/** Every input with its sampler prechecked, and every trial with its identity and certificate (no verdict yet). */
const seen = new Map(), loaded = [];
for (const { file: f, sampler: sf } of inputsIn) {
  const d = JSON.parse(readFileSync(f, "utf8"));
  const entry = { file: f, sha256: sha(f), doc: d, samplerFile: sf ?? null, samplerSha256: sf === undefined ? null : sha(sf), sampler: undefined, trials: [] };
  loaded.push(entry);
  if (d.mode !== "m7") { problems.push(f + " is not an M7 output (" + d.mode + ")"); continue; }
  if (sf !== undefined) {
    entry.sampler = precheckSampler(readFileSync(sf, "utf8"), { invocation: d.invocation?.id });
    for (const p of entry.sampler.problems) problems.push(f + ": sampler " + sf + ": " + p);
  } else if (d.platform === "linux" && !legacy) problems.push(f + ": a Linux output without its sampler (no narrowing)");
  if (!legacy && (d.clock === undefined || d.invocation === undefined)) problems.push(f + ": no clock or invocation identity in the output");
  const attempts = new Set();
  for (const [host, cases] of Object.entries(d.hosts ?? {})) for (const [key, c] of Object.entries(cases)) for (const t of c.trials ?? []) {
    let identity = [];
    if (typeof t.trialId !== "string") { if (!legacy) problems.push(f + " " + host + " " + key + " trial " + t.i + " has no trial id"); identity = ["no trial id"]; }
    else {
      if (seen.has(t.trialId)) problems.push("duplicate trial id " + t.trialId + " (" + seen.get(t.trialId) + " and " + f + ")");
      seen.set(t.trialId, f);
      identity = trialIdentity({ doc: d, host, key, trial: t });
      for (const r of identity) problems.push(f + " " + t.trialId + ": " + r);
    }
    if (t.idParts?.attempt !== undefined) attempts.add(t.idParts.attempt);
    const cert = clockCertificate({ platform: d.platform, run: d.clock, trial: t, sampler: entry.sampler });
    if (identity.length > 0) { cert.eligible = false; cert.reasons = [...identity.map((r) => "identity: " + r), ...cert.reasons]; }
    // a binding mismatch between the run, the trial, the child and the sampler is a problem, not only a lost certificate
    for (const r of cert.reasons) if (/measuring process|child pid|direct child|another process|time namespace|clocksource differs|sampler boot/.test(r)) problems.push(f + " " + (t.trialId ?? "trial " + t.i) + ": " + r);
    entry.trials.push({ host, key, c, t, cert });
  }
  if (attempts.size > 1) problems.push(f + " mixes attempts " + [...attempts].join(", "));
}
const certOf = (x) => ({ file: x.file, host: x.host, case: x.key, trialId: x.t.trialId ?? null, eligible: x.cert.eligible, reasons: x.cert.reasons,
  ...(x.cert.U === undefined ? {} : { P: x.cert.P, C0: x.cert.C0, a: x.cert.a, C1: x.cert.C1, E: x.cert.E, ageLo: x.cert.ageLo, gapHi: x.cert.gapHi, U: x.cert.U }), ...(x.cert.sampleIds === undefined ? {} : { sampleIds: x.cert.sampleIds, spans: x.cert.spans }) });
const certificates = loaded.flatMap((e) => e.trials.map((x) => certOf({ ...x, file: e.file })));
const self = fileURLToPath(import.meta.url);
const header = { script: { file: "packages/hooks/test/support/step1-m7-report.mjs", sha256: sha(self) }, legacy, inputs: loaded.map((e) => ({ file: e.file, sha256: e.sha256, script: e.doc.script ?? null, invocation: e.doc.invocation ?? null, clock: e.doc.clock ?? null, platform: e.doc.platform, sampler: e.samplerFile, samplerSha256: e.samplerSha256, samplerHeader: e.sampler?.header ?? null, samplerPrecheck: e.sampler === undefined ? null : { ok: e.sampler.ok, problems: e.sampler.problems } })) };
const finish = (report) => {
  const text = JSON.stringify({ ...header, problems, ...report }, null, 2) + "\n";
  if (outFile === undefined) process.stdout.write(text); else writeFileSync(outFile, text);
  for (const p of problems) process.stderr.write(p + "\n");
  process.exit(problems.length > 0 ? 1 : 0);
};
// --certificates-only (section 5.4 item 2): eligibility classified and kept before any verdict is read
if (certificatesOnly) finish({ certificates });

// the full report: the earlier certificates checked by id
let certificatesCheck = null;
if (certificatesFile !== undefined) {
  const earlier = JSON.parse(readFileSync(certificatesFile, "utf8"));
  const byId = new Map((earlier.certificates ?? []).map((x) => [x.trialId, x]));
  const differ = [];
  for (const x of certificates) {
    const e = byId.get(x.trialId);
    if (e === undefined) differ.push(x.trialId + ": not in the earlier certificates");
    else if (e.eligible !== x.eligible || e.U !== x.U || JSON.stringify(e.reasons) !== JSON.stringify(x.reasons)) differ.push(x.trialId + ": differs from the earlier certificate");
  }
  if (byId.size !== certificates.length) differ.push("the earlier file holds " + byId.size + " certificates for " + certificates.length + " trials");
  for (const p of differ) problems.push("certificates: " + p);
  certificatesCheck = { file: certificatesFile, sha256: sha(certificatesFile), matched: differ.length === 0 };
}
const rows = [], perTrial = [];
const codex = { all: { events: 0, original: { deadline: tally() }, bound: { deadline: tally() } }, ends: { events: 0, original: { deadline: tally(), reserve: tally() }, bound: { deadline: tally(), reserve: tally() } } };
for (const e of loaded) {
  const d = e.doc;
  const byRow = new Map();
  for (const x of e.trials) { const rk = JSON.stringify([x.host, x.key]); if (!byRow.has(rk)) byRow.set(rk, []); byRow.get(rk).push(x); }
  for (const list of byRow.values()) {
    const { host, key, c } = list[0];
    const [eventName, caseName] = key.split(" / "), kind = kindOf(eventName);
    const reserveMs = caseName === "none" ? c.reserveMs : undefined;
    const row = { file: e.file, host, case: key, trials: 0, original: { deadline: tally(), ...(reserveMs === undefined ? {} : { reserve: tally() }) }, bound: { deadline: tally(), ...(reserveMs === undefined ? {} : { reserve: tally() }) },
      storedMismatches: [], transitions: [], fallbackStages: {}, affectedEvents: 0, certificate: { candidates: 0, eligible: 0, ineligible: {} }, measuredMisses: { deadline: [], ...(reserveMs === undefined ? {} : { reserve: [] }) }, parentExit: {} };
    const exits = [];
    for (const { t, cert } of list) {
      row.trials += 1;
      const ip = t.inProcess ?? {};
      const notes = typeof ip.timeOrigin === "number" && typeof ip.exitPerf === "number" && typeof ip.exitWall === "number" ? { timeOrigin: ip.timeOrigin, exit: { perf: ip.exitPerf, wall: ip.exitWall } } : undefined;
      const hook = hookOf(t.hook);
      const input = { platform: d.platform, deadlineMs: t.declared?.deadlineMs ?? c.deadlineMs, ...(reserveMs === undefined ? {} : { reserveMs }), parentExitMs: t.answered === false ? null : t.exitMs ?? null, notes, hook, core: t.core, ...m7Requirements({ eventKind: kind, hook }) };
      const r = judgeTrialBound({ host, eventKind: kind, input, cert });
      for (const field of ["deadline", "reserve"]) {
        const stored = t.verdict?.[field]?.verdict, again = r.original[field]?.verdict;
        if (stored !== again) row.storedMismatches.push({ trialId: t.trialId ?? null, field, stored: stored ?? null, recomputed: again ?? null });
      }
      row.original.deadline[r.original.deadline.verdict] += 1;
      row.bound.deadline[r.bound.deadline.verdict] += 1;
      if (reserveMs !== undefined) { row.original.reserve[r.original.reserve.verdict] += 1; row.bound.reserve[r.bound.reserve.verdict] += 1; }
      const fallbacks = r.original.event.stages.filter((s) => s.fallback !== undefined);
      for (const s of fallbacks) row.fallbackStages[s.fallback] = (row.fallbackStages[s.fallback] ?? 0) + 1;
      if (fallbacks.length > 0) row.affectedEvents += 1;
      if (host === "codex" && kind === "end" && r.original.event.stages.some((s) => s.fallback === AMBIGUOUS && s.leadMs === 0)) {
        row.certificate.candidates += 1;
        if (cert.eligible) row.certificate.eligible += 1;
        else for (const why of cert.reasons) row.certificate.ineligible[why] = (row.certificate.ineligible[why] ?? 0) + 1;
      }
      const changed = r.original.deadline.verdict !== r.bound.deadline.verdict || (reserveMs !== undefined && r.original.reserve.verdict !== r.bound.reserve.verdict);
      if (changed) row.transitions.push({ trialId: t.trialId ?? null, ...r.transition });
      if (r.bound.deadline.verdict === "late") row.measuredMisses.deadline.push(t.trialId ?? null);
      if (reserveMs !== undefined && r.bound.reserve.verdict === "late") row.measuredMisses.reserve.push(t.trialId ?? null);
      if (typeof input.parentExitMs === "number") exits.push(input.parentExitMs);
      const ev = r.original.event, lead = (stages) => ({ lower: Math.min(...stages.map((s) => s.lower)), upper: Math.max(...stages.map((s) => s.upper)) });
      const oL = ev.stages.length === 0 ? null : lead(ev.stages);
      perTrial.push({ trialId: t.trialId ?? null, file: e.file, host, case: key, valid: r.original.valid,
        stages: { original: ev.stages.map((s) => ({ stage: s.stage, leadMs: s.leadMs, ...(s.fallback === undefined ? {} : { fallback: s.fallback }), lower: s.lower, upper: s.upper })), bound: (r.bound.stages ?? ev.stages).map((s) => ({ stage: s.stage, lower: s.lower, upper: s.upper, ...(s.inferred ? { inferred: true } : {}) })) },
        D: input.parentExitMs, N: ev.exitNodeMs, original: { low: oL === null || ev.exitNodeMs === null ? null : ev.exitNodeMs + oL.lower, high: oL === null || ev.exitNodeMs === null ? null : ev.exitNodeMs + oL.upper, deadline: r.original.deadline.verdict, ...(reserveMs === undefined ? {} : { reserve: r.original.reserve.verdict }) },
        bound: { low: r.bound.low ?? null, high: r.bound.high ?? null, deadline: r.bound.deadline.verdict, ...(reserveMs === undefined ? {} : { reserve: r.bound.reserve.verdict }), narrowed: r.bound.narrowing.applied ? r.bound.stages.filter((s) => s.inferred).map((s) => s.stage) : [], ...(r.bound.narrowing.applied ? { U: r.bound.narrowing.U, upperMs: r.bound.narrowing.upperMs } : { whyNot: r.bound.narrowing.reason }) },
        certificate: { eligible: cert.eligible, reasons: cert.reasons, ...(cert.U === undefined ? {} : { U: cert.U }) } });
      if (host === "codex") {
        codex.all.events += 1; codex.all.original.deadline[r.original.deadline.verdict] += 1; codex.all.bound.deadline[r.bound.deadline.verdict] += 1;
        if (kind === "end") {
          codex.ends.events += 1; codex.ends.original.deadline[r.original.deadline.verdict] += 1; codex.ends.bound.deadline[r.bound.deadline.verdict] += 1;
          if (reserveMs !== undefined) { codex.ends.original.reserve[r.original.reserve.verdict] += 1; codex.ends.bound.reserve[r.bound.reserve.verdict] += 1; }
        }
      }
    }
    row.parentExit = { n: exits.length, of: row.trials, max: exits.length === 0 ? null : Math.max(...exits), p99: exits.length >= 100 ? nearestRank(exits, 0.99) : null };
    rows.push(row);
  }
}
const mismatches = rows.reduce((n, r) => n + r.storedMismatches.length, 0);
if (mismatches > 0) problems.push(mismatches + " stored verdicts disagree with their own raw fields");
const uniqueTrials = seen.size + (legacy ? perTrial.filter((x) => x.trialId === null).length : 0);
const planned = { trials: uniqueTrials, "codex-events": codex.all.events, "codex-ends": codex.ends.events };
for (const [k, n] of Object.entries(expect)) if (planned[k] !== n) problems.push("expected " + n + " " + k + ", found " + planned[k]);
finish({ uniqueTrialIds: !problems.some((p) => p.startsWith("duplicate trial id")), counts: planned, certificatesCheck, rows, perTrial, codex });
