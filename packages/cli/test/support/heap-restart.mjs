// MR-464: the one shared Windows arm of the Heap B tests (SPEC-HEAP-SELF-RAISE-05): where this Node cannot restart a command in
// place, the step still plans the raise, and the command ends in the documented refusal (PLATFORMS.md, "Restart in place";
// core mem-internal/heap-start.ts:317-336): OWNER_WRITE_HEAP_TOO_SMALL with "this Node or this platform cannot restart a command in
// place", nothing written, one process image. The product's own switch decides it: no process.execve, an execPath it cannot run,
// or an execve that throws. Node 24.19 on Windows defines process.execve and throws from it, so the switch is probed, never read
// from typeof process.execve: a child calls it; a restart replaces the child (exit 7), a missing or refusing execve throws (exit 3).
// Used by the cli Heap B tests and (by import) the hooks ones.
//
// API
//   RESTART.can              true where this Node restarts a command in place (Linux, macOS)
//   RESTART.probe            { status, stderr } of the probe child (7: restarted; 3: execve missing or threw)
//   assertCannotRestartPremise(label)
//                            the premise of a Windows arm: this host cannot restart in place, and it is Windows
//   assertRaisedOrRefused(label, { trace, r, command, images })
//                            where RESTART.can: restartedOnce(trace) (5.1) and returns "raised"; elsewhere (premise asserted)
//                            the documented refusal and returns "refused". trace: the step's trace lines; r: the run
//                            ({ status, stdout, stderr }); command: the route the step planned (optional); images: the
//                            recording wrapper's image lines (optional).
//   assertRefusedCannotRestart(label, { trace, r, command, images })
//                            the refusal alone (the Windows arm's assertions), for a run that would have restarted
//   assertRaisedOrPlanned(label, { trace, command })
//                            where RESTART.can: restartedOnce(trace) and the command; elsewhere assertPlannedCannotRestart
//   assertPlannedCannotRestart(label, { trace, command })
//                            the step planned the raise for this route and tried it (one restart line, why "execve threw"), and
//                            decided "cannot restart in place"; what the command then does is its own (an argument it refuses
//                            before A's check, say), for the tests whose point is the plan, not the outcome
//   refusalOf(r)             { code, message } of a run's OWNER_WRITE_HEAP_TOO_SMALL refusal, from --json stdout or the text on stderr
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { restartedOnce } from "./heap-b-harness.mjs";

const probeChild = spawnSync(process.execPath, ["-e", "try { process.execve(process.execPath, [process.execPath, '-e', 'process.exit(7)']); } catch { process.exit(3); }"], { encoding: "utf8", timeout: 60000 });
export const RESTART = Object.freeze({ can: probeChild.status === 7, probe: Object.freeze({ status: probeChild.status, stderr: probeChild.stderr ?? "" }) });
export const CANNOT_RESTART = / IronTrellis did not raise the limit itself: this Node or this platform cannot restart a command in place\. Nothing was written\./;

export function assertCannotRestartPremise(label = "") {
  assert.ok(RESTART.probe.status === 7 || RESTART.probe.status === 3, label + ": the restart probe ran: " + RESTART.probe.status + " " + RESTART.probe.stderr);
  assert.equal(RESTART.can, false, label + ": the premise: this Node cannot restart a command in place");
  assert.equal(process.platform, "win32", label + ": the premise: on Node 24 only Windows cannot (process.execve missing or throwing)");
}
export function refusalOf(r) {
  try { const e = JSON.parse(r.stdout)?.error; if (e !== undefined) return { code: e.code, message: e.message }; } catch { /* text output */ }
  const m = /^error: (\w+)(?: \[[^\]]*\])? — (.*)$/m.exec(r.stderr ?? "");
  return m === null ? { code: undefined, message: r.stderr ?? "" } : { code: m[1], message: m[2] };
}
export function assertRefusedCannotRestart(label, { trace, r, command, images }) {
  assertCannotRestartPremise(label);
  assert.equal(r.status, 1, label + ": refused (exit 1): " + r.stdout + r.stderr);
  const e = refusalOf(r);
  assert.equal(e.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
  assert.match(e.message, CANNOT_RESTART, label);
  const decisions = trace.filter((x) => x.kind === "decision");
  assert.deepEqual(decisions.map((d) => [d.outcome, d.reason]), [["not raised", "cannot restart in place"]], label + ": the step's one decision: " + JSON.stringify(decisions));
  assert.ok(!trace.some((x) => x.kind === "decision" && x.outcome === "raised"), label + ": no image was raised");
  // The step planned the raise and tried it: at most one restart line (the attempt), for the planned route, and execve threw.
  const restarts = trace.filter((x) => x.kind === "restart");
  assert.ok(restarts.length <= 1, label + ": at most the one attempt");
  if (restarts.length === 1) {
    assert.equal(decisions[0].why, "execve threw", label + ": the attempt ended because execve threw");
    if (command !== undefined) assert.equal(restarts[0].command, command, label + ": the attempt was for the planned route");
  }
  if (images !== undefined) assert.equal(images.filter((l) => l.execArgv !== undefined).length, 1, label + ": one process image");
  return "refused";
}
export function assertPlannedCannotRestart(label, { trace, command }) {
  assertCannotRestartPremise(label);
  const decisions = trace.filter((x) => x.kind === "decision"), restarts = trace.filter((x) => x.kind === "restart");
  assert.deepEqual(decisions.map((d) => [d.outcome, d.reason, d.why]), [["not raised", "cannot restart in place", "execve threw"]], label + ": the step's one decision: " + JSON.stringify(decisions));
  assert.equal(restarts.length, 1, label + ": the one attempt");
  if (command !== undefined) assert.equal(restarts[0].command, command, label + ": the attempt was for the planned route");
  return "planned";
}
export function assertRaisedOrPlanned(label, { trace, command }) {
  if (!RESTART.can) return assertPlannedCannotRestart(label, { trace, command });
  assert.ok(restartedOnce(trace), label + ": restarted once: " + JSON.stringify(trace));
  if (command !== undefined) assert.equal(trace.find((x) => x.kind === "restart").command, command, label + ": through the listed entry");
  return "raised";
}
export function assertRaisedOrRefused(label, { trace, r, command, images }) {
  if (!RESTART.can) return assertRefusedCannotRestart(label, { trace, r, command, images });
  assert.ok(restartedOnce(trace), label + ": restarted once: " + JSON.stringify(trace));
  if (command !== undefined) assert.equal(trace.find((x) => x.kind === "restart").command, command, label + ": through the listed entry");
  return "raised";
}
