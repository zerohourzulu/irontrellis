/**
 * The merge mode of test/support/step1-m7-m9.mjs (Astra 20261215T033219Z on the X3 + X5 merge bf53dc1e: "do not use merged
 * verdict summaries (all 27 show 10 valid instead of 30 ...); fix and test the summarizer before relying on those fields").
 * Every per-case count of a merged M7 output is counted again from the joined trials (verdicts, valid, seamCheckFailures,
 * the control's reserveVerdicts), never taken from the first input; each input's own counts must agree with its own trials;
 * the declared deadline, reserve and ceiling must be the same in every input; a case field with no merge rule stops the merge.
 * Timestamps only: the inputs are written by the test, no hook process runs.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const SCRIPT = fileURLToPath(new URL("./support/step1-m7-m9.mjs", import.meta.url));
const KINDS = ["in time", "late", "inconclusive", "invalid"];

/** One M7 trial as the script writes it (only the fields the merge reads). */
const trial = (i, exitMs, deadline, { valid = true, seam = true, reserve } = {}) => ({
  i, exitMs, valid, invalidReasons: valid ? [] : ["hook: dropped 1"], seamCheck: { pass: seam, failures: seam ? [] : ["hook dropped 1"] },
  verdict: { deadline: { boundMs: 2_400, verdict: deadline }, ...(reserve === undefined ? {} : { reserve: { boundMs: 2_400, verdict: reserve } }), event: {} },
});
/** A case whose counts are computed here, independently of the script, from its own trials. */
function m7Case(trials, { deadlineMs = 2_400, reserveMs = 2_400, ceilingMs = 0, control = false, markStood } = {}) {
  const tally = (pick) => Object.fromEntries(KINDS.map((k) => [k, trials.filter((t) => pick(t) === k).length]));
  const times = trials.map((t) => Math.round(t.exitMs)), s = [...times].sort((a, b) => a - b);
  return {
    n: times.length, of: trials.length, runs: times.length, median: s[Math.floor(0.5 * s.length)], p99: s[Math.min(s.length - 1, Math.floor(0.99 * s.length))], max: s[s.length - 1], times,
    verdicts: tally((t) => t.verdict.deadline.verdict), valid: trials.filter((t) => t.valid).length, seamCheckFailures: trials.filter((t) => !t.seamCheck.pass).length,
    ...(control ? { reserveVerdicts: tally((t) => t.verdict.reserve?.verdict) } : {}),
    pastDeadline: trials.filter((t) => !(t.exitMs <= deadlineMs)).length, deadlineMs, reserveMs, ceilingMs, ...(markStood === undefined ? {} : { markStood }),
    answers: { expected: trials.length, unexpected: 0, missing: 0, timedOut: 0, unexpectedKinds: {}, kinds: { "exit 0 no-code": trials.length } },
    ...(control ? {} : { preceding: { expected: trials.length, unexpected: 0, missing: 0, timedOut: 0, unexpectedKinds: {}, kinds: { "exit 0 no-code": trials.length } } }),
    answerKinds: { "exit 0 no-code": trials.length }, trials,
  };
}
const doc = (cases, mode = "m7") => ({ mode, records: 100, script: { file: "packages/hooks/test/support/step1-m7-m9.mjs", sha256: "0".repeat(64), head: null, headUnread: "test input" }, platform: "linux", node: process.version, hosts: { codex: cases }, bounds: {}, partial: false });

function merge(...docs) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "step1-m7-merge-")));
  const files = docs.map((d, i) => { const f = join(dir, `in-${i}.json`); writeFileSync(f, JSON.stringify(d)); return f; });
  const out = join(dir, "merged.json");
  const r = spawnSync(process.execPath, [SCRIPT, "merge", ...files, "--out", out], { encoding: "utf8", timeout: 60_000 });
  return { status: r.status, stderr: r.stderr, files, merged: r.status === 0 ? JSON.parse(readFileSync(out, "utf8")) : undefined };
}

test("merge: every M7 per-case count is counted again from the joined trials, not taken from the first input", () => {
  const a = { "SessionEnd / none": m7Case([trial(0, 300, "in time", { reserve: "in time" }), trial(1, 310, "inconclusive", { reserve: "inconclusive" })], { control: true }),
    "SessionEnd / combined": m7Case([trial(0, 900, "in time"), trial(1, 950, "in time")], { markStood: 2 }) };
  const b = { "SessionEnd / none": m7Case([trial(0, 2_500, "late", { reserve: "late" }), trial(1, 320, "invalid", { valid: false, seam: false, reserve: "invalid" }), trial(2, 330, "in time", { reserve: "in time" })], { control: true }),
    "SessionEnd / combined": m7Case([trial(0, 960, "inconclusive"), trial(1, 970, "in time"), trial(2, 980, "in time")], { markStood: 1 }) };
  const r = merge(doc(a), doc(b));
  assert.equal(r.status, 0, r.stderr);
  const none = r.merged.hosts.codex["SessionEnd / none"], combined = r.merged.hosts.codex["SessionEnd / combined"];
  assert.equal(none.trials.length, 5, "the trials of both inputs, joined");
  assert.deepEqual(none.trials.map((t) => t.exitMs), [300, 310, 2_500, 320, 330], "in input order");
  assert.equal(none.of, 5);
  assert.equal(none.n, 5);
  assert.deepEqual(none.verdicts, { "in time": 2, late: 1, inconclusive: 1, invalid: 1 }, "deadline verdicts over all five trials");
  assert.equal(none.valid, 4, "valid trials over all five");
  assert.equal(none.seamCheckFailures, 1, "seam-check failures over all five");
  assert.deepEqual(none.reserveVerdicts, { "in time": 2, late: 1, inconclusive: 1, invalid: 1 }, "the control's reserve verdicts over all five");
  assert.equal(none.pastDeadline, 1);
  assert.deepEqual(combined.verdicts, { "in time": 4, late: 0, inconclusive: 1, invalid: 0 });
  assert.equal(combined.valid, 5);
  assert.equal(combined.seamCheckFailures, 0);
  assert.equal("reserveVerdicts" in combined, false, "no reserve verdicts outside the control");
  assert.equal(combined.markStood, 3);
  assert.deepEqual(combined.answers.kinds, { "exit 0 no-code": 5 });
});

test("merge: inputs whose declared deadline, reserve or ceiling differ are not merged", () => {
  for (const field of ["deadlineMs", "reserveMs", "ceilingMs"]) {
    const a = { "SessionEnd / none": m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true }) };
    const b = { "SessionEnd / none": m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true, [field]: 9_999 }) };
    const r = merge(doc(a), doc(b));
    assert.notEqual(r.status, 0, `merged although ${field} differs`);
    assert.match(r.stderr, new RegExp(field), r.stderr);
  }
});

test("merge: an input whose own counts disagree with its own trials is refused, by input and field", () => {
  const good = { "SessionEnd / none": m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true }) };
  for (const [field, wrong] of [["valid", 0], ["verdicts", { "in time": 0, late: 1, inconclusive: 0, invalid: 0 }], ["seamCheckFailures", 1], ["reserveVerdicts", { "in time": 0, late: 0, inconclusive: 1, invalid: 0 }]]) {
    const bad = { "SessionEnd / none": { ...m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true }), [field]: wrong } };
    const r = merge(doc(good), doc(bad));
    assert.notEqual(r.status, 0, `merged although input 1's ${field} disagrees with its trials`);
    assert.match(r.stderr, new RegExp(field), r.stderr);
    assert.ok(r.stderr.includes(r.files[1]), `the input is named: ${r.stderr}`);
  }
  const short = { "SessionEnd / none": { ...m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true }), of: 2 } };
  const r = merge(doc(good), doc(short));
  assert.notEqual(r.status, 0, "merged although input 1 holds fewer trials than its count");
  assert.match(r.stderr, /trials/, r.stderr);
});

test("merge: a case field with no merge rule stops the merge (nothing is taken from the first input silently)", () => {
  const a = { "SessionEnd / none": { ...m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true }), newCount: 1 } };
  const b = { "SessionEnd / none": { ...m7Case([trial(0, 300, "in time", { reserve: "in time" })], { control: true }), newCount: 2 } };
  const r = merge(doc(a), doc(b));
  assert.notEqual(r.status, 0, "merged a field it has no rule for");
  assert.match(r.stderr, /newCount/, r.stderr);
});

test("merge: an M9 output (trials without verdicts) merges as before, with no verdict counts invented", () => {
  const m9 = (n, still) => { const trials = Array.from({ length: n }, (_, i) => ({ i, exitMs: 250 + i, answered: true })); const times = trials.map((t) => t.exitMs);
    return { "a session start with no denial before": { n, of: n, runs: n, median: times[Math.floor(n / 2)], p99: times[n - 1], max: times[n - 1], times, stillWorkingRefusals: still,
      answers: { expected: n, unexpected: 0, missing: 0, timedOut: 0, unexpectedKinds: {}, kinds: { "exit 0 no-code": n } }, answerKinds: { "exit 0 no-code": n }, trials } }; };
  const r = merge(doc(m9(2, 1), "m9"), doc(m9(3, 0), "m9"));
  assert.equal(r.status, 0, r.stderr);
  const c = r.merged.hosts.codex["a session start with no denial before"];
  assert.equal(c.of, 5);
  assert.equal(c.trials.length, 5);
  assert.equal(c.stillWorkingRefusals, 1);
  assert.deepEqual(c.answerKinds, { "exit 0 no-code": 5 });
  assert.equal("verdicts" in c || "valid" in c, false, "no verdict counts on an M9 case");
});

test("merge: a trial id seen twice (in one input or across inputs) stops the merge; the original trial identities are kept", () => {
  const withId = (id, exitMs) => ({ ...trial(0, exitMs, "in time", { reserve: "in time" }), trialId: id });
  const a = { "SessionEnd / none": m7Case([withId("inv-1/1/codex/SessionEnd/none/0", 300)], { control: true }) };
  const b = { "SessionEnd / none": m7Case([withId("inv-2/1/codex/SessionEnd/none/0", 310)], { control: true }) };
  const ok = merge(doc(a), doc(b));
  assert.equal(ok.status, 0, ok.stderr);
  assert.deepEqual(ok.merged.hosts.codex["SessionEnd / none"].trials.map((t) => t.trialId), ["inv-1/1/codex/SessionEnd/none/0", "inv-2/1/codex/SessionEnd/none/0"]);
  const r = merge(doc(a), doc(a));
  assert.notEqual(r.status, 0, "merged one trial twice");
  assert.match(r.stderr, /trial id inv-1\/1\/codex\/SessionEnd\/none\/0/);
});
