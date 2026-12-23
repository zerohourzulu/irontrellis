// MEASUREMENT SUPPORT (item 17, step 1, M7; plan 07 section 5.5, MR-531 B; Astra files/20261215-astra-rc33-plan07-section5-01.md
// 4cc3296c): the instrumentation-cost control, outside the scored cells. One benign direct launch (a Codex Stop of a session
// started once beforehand, the same payload every time) through the same harness as M7, with the clock collection off (no P/E,
// no STEP1_CLOCK_PAIR, no pair in the note) and on (P and E, STEP1_CLOCK_PAIR and STEP1_TRIAL_ID, the child's C0/a/C1 and its
// note). Ten adjacent pairs: odd pairs off then on, even pairs on then off; the same independent timing points in both arms:
// the parent exit (from t0), the child's age at its exit (its performance.now()), and the first observation (the preload's
// start, as the parent's spawn sees it). Kept: all pairs, the paired differences (on - off), their median and maximum, and the
// review trigger (median parent exit difference above 5 ms or any above 25 ms): a trigger only, never a correction, an
// exclusion or a product limit.
//   node ../../scripts/with-test-seams.mjs test/support/step1-clock-cost.mjs [--pairs N] [--out FILE]
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

/** The arms' order per pair: pair 1, 3, 5 ... off then on; pair 2, 4, 6 ... on then off. */
export const pairOrder = (n) => Array.from({ length: n }, (_, k) => (k % 2 === 0 ? ["off", "on"] : ["on", "off"]));
const median = (xs) => { const s = [...xs].sort((a, b) => a - b), m = Math.floor(s.length / 2); return s.length % 2 === 1 ? s[m] : (s[m - 1] + s[m]) / 2; };

async function main() {
  const args = process.argv.slice(2), value = (n) => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
  const n = Number(value("--pairs") ?? 10), outFile = value("--out");
  const { newProject, startHook, events, settle } = await import("./step1-harness.mjs");
  const p = newProject({ agent: "codex" }), sid = "s-clock-cost";
  const started = startHook(p, "codex", "SessionStart", events.codex.start(p, sid));
  await started.done; await settle(p);
  const payload = { ...events.codex.start(p, sid), hook_event_name: "Stop", turn_id: "turn_1", stop_hook_active: false, last_assistant_message: "Done." };
  const one = async (arm, k) => {
    const on = arm === "on";
    const h = startHook(p, "codex", "Stop", payload, { env: { STEP1_LAUNCH_NOTES: "1", ...(on ? { STEP1_CLOCK_PAIR: "1", STEP1_TRIAL_ID: "cost/" + k } : {}) }, clock: on });
    const done = await h.done; await settle(p);
    const note = JSON.parse(readFileSync(join(p.s1, "proc", h.pid + ".json"), "utf8")), ended = JSON.parse(readFileSync(join(p.s1, "proc", h.pid + ".ended"), "utf8"));
    const spawnWall = performance.timeOrigin + h.t0, first = ended.seen?.preloadStart;
    return { parentExitMs: done.exitMs, childAgeMs: ended.perf, firstObservationMs: first === undefined ? null : note.timeOrigin + first.perf - spawnWall, code: done.code, clockPair: note.clockPair !== undefined && done.clock !== undefined };
  };
  const pairs = [];
  for (const [k, order] of pairOrder(n).entries()) {
    const got = {};
    for (const arm of order) got[arm] = await one(arm, k + 1);
    pairs.push({ pair: k + 1, order, off: got.off, on: got.on, delta: Object.fromEntries(["parentExitMs", "childAgeMs", "firstObservationMs"].map((m) => [m, got.on[m] - got.off[m]])), outcomeChanged: got.on.code !== got.off.code });
  }
  const metrics = ["parentExitMs", "childAgeMs", "firstObservationMs"];
  const med = Object.fromEntries(metrics.map((m) => [m, median(pairs.map((x) => x.delta[m]))])), max = Object.fromEntries(metrics.map((m) => [m, Math.max(...pairs.map((x) => x.delta[m]))]));
  const sha = (f) => createHash("sha256").update(readFileSync(fileURLToPath(new URL(f, import.meta.url)))).digest("hex");
  const out = { what: "plan 07 section 5.5 instrumentation-cost control (outside scored cells)", platform: process.platform, node: process.version, pairs, median: med, max,
    reviewTrigger: { medianParentExitAboveMs: 5, anyParentExitAboveMs: 25, triggered: med.parentExitMs > 5 || pairs.some((x) => x.delta.parentExitMs > 25) },
    codeDelta: { harness: sha("./step1-harness.mjs"), preload: sha("./step1-process-preload.mjs"), script: sha("./step1-clock-cost.mjs"),
      on: "P and E (two process.hrtime.bigint() calls and their String forms, in the parent around the spawn); STEP1_CLOCK_PAIR and STEP1_TRIAL_ID in the child's environment; C0, a, C1 first thing in the preload; clockPair (and on Linux one readlink of /proc/self/ns/time) in the child's process note" } };
  const text = JSON.stringify(out, null, 2) + "\n";
  if (outFile === undefined) process.stdout.write(text); else writeFileSync(outFile, text);
}
if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) await main();
