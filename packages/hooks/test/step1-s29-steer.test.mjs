/**
 * S29, the steering sweep (MR-539 addendum 30 item 1; addendum 32 M8). Builder-owned, restricted.
 *
 * Each TRIAL is one denied Claude Code tool call whose front has its wall clock stepped past its limit ONCE, by the preload
 * (support/step1-process-preload.mjs, STEP1_FRONT_WALL_AT_DELIVERY), at the return of the host writer's first write of the reply
 * (fs.writeSync in scripts/hook-host-writer.mjs io(): the write that takes the writer from "none" to "begun"). The clock is
 * injected (the preload moves Date.now()); no thread is blocked. Trials alternate:
 *   after  the step comes right after the completion was seen: the completion was in time, so the worker's own deny stands,
 *          exit 2, "written" is sent and the deny is recorded once;
 *   entry  the step comes before the completion is seen: the delivery's age on the wall clock is past one second: blocking,
 *          exit 2, the worker's deny bytes are out, no word, nothing recorded.
 * A trial is VALID only when the preload's note proves the step: exactly one note for the front's pid, role "front", descriptor
 * 2, a positive byte count equal to the bytes the host received on standard error, hostWrite 1, writerState "none-to-begun",
 * attempts 1. A trial with no such note is INVALID: it is neither a pass nor a failure, and the test fails on any of them.
 * The test passes only with S29_SWEEP_TRIALS valid trials and zero failures.
 *
 * Every trial has a project and a session of its own, as the S29 cases of step1-limit.test.mjs have (trials that share a project
 * meet Core's coalescing of repeated refusals: the second deny is answered the same but not recorded again).
 * Counts (environment): S29_SWEEP_TRIALS (default 2: a smoke; the diagnostic sweep is 2050 in all, which may be split over
 * several runs of this file at once, each with its own S29_SWEEP_OUT), S29_SWEEP_OUT (a file: one JSON line per trial is appended).
 * The summary is the diagnostic line "S29-SWEEP trials=N valid=N invalid=0 failures=0 ...".
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { LIMIT_MS, answerWithin, events, eventsOf, frontReason, newProject, settle, startHook, startSession } from "./support/step1-harness.mjs";
import { removeTree } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const count = (name, fallback) => {
  const text = process.env[name];
  if (text === undefined || text === "") return fallback;
  const n = Number(text);
  if (!Number.isSafeInteger(n) || n < 1) throw new Error(name + " must be a positive whole number, not " + JSON.stringify(text));
  return n;
};
const TRIALS = count("S29_SWEEP_TRIALS", 2), OUT = process.env.S29_SWEEP_OUT;
const LIMIT = LIMIT_MS["claude-code"].tool;
const records = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED").length;
const deny = (p) => events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" });

async function trial(i) {
  const where = i % 2 === 0 ? "after" : "entry";
  const p = newProject({ allow: "run-shell" }); // Write is not granted: the ordinary answer is a recorded deny
  try {
  startSession(p);
  const before = records(p), notesBefore = new Set(readdirSync(p.s1).filter((n) => n.startsWith("wall-at-delivery.")));
  const handle = startHook(p, "claude-code", "PreToolUse", deny(p), { env: { STEP1_FRONT_WALL_AT_DELIVERY: where + ":" + (LIMIT + 5) } });
  let r;
  try { r = await answerWithin(handle, 10_000); } finally { await settle(p); await handle.done; }
  // the proof of the step: the notes this trial added (one, the front's)
  const added = readdirSync(p.s1).filter((n) => n.startsWith("wall-at-delivery.") && !notesBefore.has(n));
  let step;
  if (added.length === 1 && added[0] === "wall-at-delivery." + handle.pid) { try { step = JSON.parse(readFileSync(join(p.s1, added[0]), "utf8")); } catch { step = undefined; } }
  const valid = step !== undefined && step.where === where && step.role === "front" && step.pid === handle.pid && step.fd === 2 && step.hostWrite === 1 &&
    step.writerState === "none-to-begun" && step.attempts === 1 && Number.isSafeInteger(step.bytes) && step.bytes > 0 && r !== undefined && step.bytes === Buffer.byteLength(r.stderr);
  const recorded = records(p) - before, problems = [];
  if (r === undefined) problems.push("no answer within 10 s");
  else {
    if (r.code !== 2) problems.push("exit " + r.code + " (expected the blocking exit 2)");
    if (r.stdout !== "") problems.push("bytes on standard output");
    if (frontReason(r) !== undefined) problems.push("a second answer: " + frontReason(r));
    if ((r.stderr.match(/IronTrellis · DENY: /g) ?? []).length !== 1) problems.push("not exactly the worker's one deny on standard error");
  }
  if (recorded !== (where === "after" ? 1 : 0)) problems.push("recorded " + recorded + " (expected " + (where === "after" ? 1 : 0) + ")");
  const row = { i, where, valid, frontPid: handle.pid, step: step ?? null, notes: added.length, code: r?.code ?? null, stderrBytes: r === undefined ? null : Buffer.byteLength(r.stderr), recorded, exitMs: r === undefined ? null : Math.round(r.exitMs), problems };
  if (OUT !== undefined && OUT !== "") appendFileSync(OUT, JSON.stringify(row) + "\n");
  return row;
  } finally { try { await settle(p); } finally { removeTree(p.root); } }
}

test("S29 steering sweep (MR-539 addendum 30 item 1; addendum 32 M8): " + TRIALS + " trials, each with exactly one injected clock step proven at the host writer's first write of the reply: every trial is valid, and none fails (after: the worker's deny stands and is recorded once; entry: blocking, nothing recorded)", withLinuxAccountSkip({ ...POSIX, timeout: Math.max(120_000, TRIALS * 15_000) }), async (t) => {
  const rows = [];
  for (let i = 0; i < TRIALS; i += 1) rows.push(await trial(i));
  const invalid = rows.filter((x) => !x.valid), failed = rows.filter((x) => x.problems.length > 0);
  const by = (w) => rows.filter((x) => x.where === w).length;
  t.diagnostic("S29-SWEEP trials=" + rows.length + " valid=" + (rows.length - invalid.length) + " invalid=" + invalid.length + " failures=" + failed.length + " after=" + by("after") + " entry=" + by("entry") + " node=" + process.version + " platform=" + process.platform);
  assert.equal(rows.length, TRIALS, "every trial ran");
  assert.deepEqual(invalid.slice(0, 5), [], invalid.length + " INVALID trial(s): the clock step was not proven at the host writer's first write (not a pass and not a failure of the product): the fixture does not steer");
  assert.deepEqual(failed.slice(0, 5), [], failed.length + " FAILED trial(s)");
});
