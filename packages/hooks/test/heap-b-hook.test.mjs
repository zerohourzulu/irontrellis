// SPEC-HEAP-SELF-RAISE-05 T21 (the hook's init and choose 2), Table B's hook case, and T23's hook calls: on an existing history,
// init and choose 2 restart once and complete; with too little memory, the refusal, no config file written, the history
// unchanged; init on a new project and every hook call never restart and never refuse, ending as without the seams.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as heap from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { tracked } from "./support/tmp.mjs";
// MR-464: the shared Windows arm of the Heap B tests (the cli helper's support): where this Node cannot restart in place.
import { RESTART, CANNOT_RESTART, assertCannotRestartPremise } from "../../cli/test/support/heap-restart.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { ACCOUNT_HOST, CHOICE_2_REFUSED, assertChoiceRefused } from "./support/rc4-account-commands.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (120 s, the bound these calls already had: init and choose run under the heap seams and may restart node once with a raised heap); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 120_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const RISK = "--i-understand-same-user-risk";
const ROUTE = "irontrellis-hook init";
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const lines = (file) => existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
const restartedOnce = (t) => { const r = t.filter((x) => x.kind === "restart"), d = t.filter((x) => x.kind === "decision" && x.outcome === "raised"); return r.length === 1 && d.length === 1 && d[0].reasonDetail === "own marker" && d[0].pid === r[0].pid; };
/** A project with its own home and state home; run() spawns the hook entry with the test condition and the given seams. */
function sandbox() {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-hook-")))), home = join(root, "home"), state = join(root, "state"), project = join(root, "project"), cgroups = join(root, "no-cgroups");
  for (const d of [home, state, project, cgroups]) mkdirSync(d, { recursive: true });
  const env = { ...homeEnv(home), IRONTRELLIS_HOME: state, PATH: dirname(process.execPath) + delimiter + "/usr/bin" + delimiter + "/bin", CLAUDE_PROJECT_DIR: project, NO_COLOR: "1", NODE_OPTIONS: "--conditions=irontrellis-test",
    IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN };
  const run = (args, extra = {}, stdin = "", entry = BIN) => noHang(spawnSync(process.execPath, [entry, ...args], { cwd: project, input: stdin, encoding: "utf8", env: { ...env, ...extra }, timeout: HANG_MS }), entry + " " + args.join(" "));
  const config = join(project, "irontrellis-hook.json");
  const history = () => resolve(project, JSON.parse(readFileSync(config, "utf8")).history);
  return { root, project, cgroups, run, config, history };
}
/** The seams: the default limit one MiB under init's need for this history (or a given limit), memory plenty or one MiB short. */
function seams(s, historyPath, { short = false, limit } = {}) {
  const need = heap.ownerWriteHeapNeedMiB(statSync(historyPath).size, ROUTE);
  const peak = heap.expectedPeakMemoryMiB(heap.suggestedOldSpaceMiB(need)), fits = Math.ceil((4 * peak) / 3);
  const trace = join(s.root, "trace-" + Math.random().toString(36).slice(2) + ".jsonl");
  return { trace, env: { IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: String(limit ?? need - 1), IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(short ? fits - 1 : 262144),
    IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0", IRONTRELLIS_TEST_CGROUP_ROOT: s.cgroups, IRONTRELLIS_TEST_HEAP_TRACE: trace, IRONTRELLIS_TEST_START_OPTIONS_VERIFIED: "1" } };
}
/**
 * MR-464: where this Node cannot restart a command in place (Windows: process.execve throws; the shared probe), the hook's init
 * (or choose 2) on an existing history ends in the documented refusal: exit 1, OWNER_WRITE_HEAP_TOO_SMALL saying it cannot
 * restart in place, nothing written, and the step's one decision "cannot restart in place" after at most the one attempt.
 */
function assertHookCannotRestart(label, { trace, r, s, before }) {
  assertCannotRestartPremise(label);
  assert.equal(r.status, 1, label + ": refused: " + r.stdout + r.stderr);
  assert.match(r.stderr, CANNOT_RESTART, label);
  assert.match(r.stderr, /\[OWNER_WRITE_HEAP_TOO_SMALL\]/, label);
  const decisions = trace.filter((x) => x.kind === "decision"), restarts = trace.filter((x) => x.kind === "restart");
  assert.deepEqual(decisions.map((d) => [d.outcome, d.reason]), [["not raised", "cannot restart in place"]], label + ": " + JSON.stringify(decisions));
  assert.ok(restarts.length <= 1 && restarts.every((x) => x.command === ROUTE), label + ": at most the one attempt, for init: " + JSON.stringify(restarts));
  assert.equal(existsSync(s.config), false, label + ": no config file written");
  if (before !== undefined) assert.equal(sha(s.historyPath), before, label + ": the history unchanged");
}
/** A project initialized once (Node's default heap, no seams), with its config then removed: init sees an existing history. */
function existing() {
  const s = sandbox();
  const first = s.run(["init", "--agent", "claude-code", RISK]);
  assert.equal(first.status, 0, first.stdout + first.stderr);
  const historyPath = s.history();
  rmSync(s.config);
  return { ...s, historyPath };
}

test("T21: init on an existing history restarts once and completes; with too little memory it refuses, writes no config, and leaves the history unchanged", () => {
  const s = existing();
  const before = sha(s.historyPath);
  if (!RESTART.can) {
    // MR-464, Windows (pass 1 at 8f82ed66 corrected this arm): Node 24.19 defines process.execve there, so the step's memory test runs
    // as on POSIX (too little memory: the memory refusal, no attempt), and with plenty of memory the attempt throws: the documented
    // "cannot restart in place" refusal, nothing written.
    const short = seams(s, s.historyPath, { short: true });
    const refusedShort = s.run(["init", "--agent", "claude-code", RISK], short.env);
    assert.notEqual(refusedShort.status, 0, refusedShort.stdout + refusedShort.stderr);
    assert.match(refusedShort.stdout + refusedShort.stderr, /IronTrellis did not raise the limit itself: the write could use about \d+ MiB of memory and this machine has \d+ MiB; it raises the limit only when the write fits in three quarters of the memory\. Nothing was written\./);
    assert.ok(!lines(short.trace).some((x) => x.kind === "restart"), "no attempt with too little memory");
    assert.equal(existsSync(s.config), false); assert.equal(sha(s.historyPath), before);
    const plenty = seams(s, s.historyPath);
    // Run first, then read the trace: an object literal evaluates its properties in order, so reading the trace inside it before
    // the run read an empty file (the Windows itagent/itrunner pass 2 red at 91948a57; the VM diagnostic showed the decision line).
    const ranPlenty = s.run(["init", "--agent", "claude-code", RISK], plenty.env);
    assertHookCannotRestart("plenty of memory", { trace: lines(plenty.trace), r: ranPlenty, s, before });
    return;
  }
  const short = seams(s, s.historyPath, { short: true });
  const refused = s.run(["init", "--agent", "claude-code", RISK], short.env);
  assert.notEqual(refused.status, 0, refused.stdout + refused.stderr);
  assert.match(refused.stdout + refused.stderr, /This history is \d+ MiB; an owner write needs about \d+ MiB of JavaScript heap .* IronTrellis did not raise the limit itself: the write could use about \d+ MiB of memory and this machine has \d+ MiB; it raises the limit only when the write fits in three quarters of the memory\. Nothing was written\./);
  assert.ok(!lines(short.trace).some((x) => x.kind === "restart"));
  assert.equal(existsSync(s.config), false, "no config file written");
  assert.equal(sha(s.historyPath), before, "the history unchanged");
  const plenty = seams(s, s.historyPath);
  const raised = s.run(["init", "--agent", "claude-code", RISK], plenty.env);
  assert.equal(raised.status, 0, raised.stdout + raised.stderr);
  assert.ok(restartedOnce(lines(plenty.trace)), JSON.stringify(lines(plenty.trace)));
  assert.equal(lines(plenty.trace).find((x) => x.kind === "restart").command, ROUTE);
  assert.ok(existsSync(s.config), "init completed");
});

test("T21: choose 2 on an existing history restarts once and completes; init on a new project never restarts", () => {
  const s = existing();
  const before = sha(s.historyPath);
  const plenty = seams(s, s.historyPath);
  const chosen = s.run(["choose", "2"], plenty.env);
  if (ACCOUNT_HOST) {
    // MR-586 A1: rc.3's choose 2 ran init (and so restarted once on an existing history). On Linux and macOS choose 2 writes nothing
    // now: the refusal word for word, no config file, the history unchanged, and no restart and no heap refusal on the way.
    assertChoiceRefused(chosen, CHOICE_2_REFUSED, "choose 2 on an existing history");
    assert.equal(existsSync(s.config), false, "choose 2 wrote no config file");
    assert.equal(sha(s.historyPath), before, "the history is unchanged");
    assert.ok(!lines(plenty.trace).some((x) => x.kind === "restart"), "no restart: " + JSON.stringify(lines(plenty.trace)));
    assert.doesNotMatch(chosen.stdout + chosen.stderr, /OWNER_WRITE_HEAP_TOO_SMALL|JavaScript heap/);
  } else if (RESTART.can) {
    assert.equal(chosen.status, 0, chosen.stdout + chosen.stderr);
    assert.ok(restartedOnce(lines(plenty.trace)), JSON.stringify(lines(plenty.trace)));
    assert.ok(existsSync(s.config), "choose 2 ran init");
  } else assertHookCannotRestart("choose 2", { trace: lines(plenty.trace), r: chosen, s }); // MR-464, Windows
  const fresh = sandbox();
  const trace = join(fresh.root, "trace-new.jsonl");
  const created = fresh.run(["init", "--agent", "claude-code", RISK], { IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: "1", IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "262144", IRONTRELLIS_TEST_CGROUP_ROOT: fresh.cgroups, IRONTRELLIS_TEST_HEAP_TRACE: trace });
  assert.equal(created.status, 0, "a new project: no history to size, no restart, no refusal: " + created.stdout + created.stderr);
  assert.ok(!lines(trace).some((x) => x.kind === "restart"));
  assert.deepEqual(lines(trace).filter((x) => x.kind === "decision").map((d) => [d.outcome, d.why]), [["no raise needed", "stat failed"]]);
});

test("Table B: hook init --allow run-shell with enough heap for its own plan: no restart, no refusal, as without the seams", () => {
  const a = existing(), b = existing();
  const enough = seams(a, a.historyPath, { limit: heap.ownerWriteHeapNeedMiB(statSync(a.historyPath).size, ROUTE) });
  const seamed = a.run(["init", "--agent", "claude-code", RISK, "--allow", "run-shell", "--expires", "+1d"], enough.env);
  const plain = b.run(["init", "--agent", "claude-code", RISK, "--allow", "run-shell", "--expires", "+1d"]);
  assert.ok(!lines(enough.trace).some((x) => x.kind === "restart"), "no restart");
  assert.doesNotMatch(seamed.stdout + seamed.stderr, /OWNER_WRITE_HEAP_TOO_SMALL|JavaScript heap/);
  assert.equal(plain.status, 0, "the grant runs: " + plain.stdout + plain.stderr);
  assert.equal(seamed.status, plain.status, seamed.stdout + seamed.stderr);
});

test("T23: a hook call that admits a session and one that records a refusal never restart and never refuse, at any limit; each ends as without the seams", () => {
  const start = (s) => ({ session_id: "cc-heap", cwd: s.project, hook_event_name: "SessionStart", source: "startup" });
  const tool = (s) => ({ session_id: "cc-heap", cwd: s.project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "rm -rf /tmp/heap-b-nothing" }, tool_use_id: "toolu_heap" });
  const normalize = (text) => text.replace(/0x[0-9a-f]{8,}/g, "0x…").replace(/\b[0-9a-f]{16,}\b/g, "…").replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, "T").replace(/\b\d{10,}\b/g, "N").replace(/heap-b-hook-[A-Za-z0-9]+/g, "D");
  const outcomes = [];
  for (const limit of ["raise", "1"]) {
    const a = sandbox(), b = sandbox();
    for (const s of [a, b]) assert.equal(s.run(["init", "--agent", "claude-code", RISK, "--allow", "write-file", "--expires", "+1d"]).status, 0);
    const sa = seams(a, a.history(), limit === "raise" ? {} : { limit: 1 });
    const results = [];
    for (const [s, extra] of [[a, sa.env], [b, {}]]) {
      const admitted = s.run(["claude-code", "SessionStart"], extra, JSON.stringify(start(s)));
      const denied = s.run(["claude-code", "PreToolUse"], extra, JSON.stringify(tool(s)));
      results.push([admitted, denied]);
    }
    const t = lines(sa.trace);
    assert.ok(!t.some((x) => x.kind === "restart"), limit + ": no restart");
    assert.ok(!t.some((x) => x.kind === "check"), limit + ": no refusal check on a hook call");
    const [[sa1, sd1], [pa1, pd1]] = results;
    assert.equal(sd1.status, 2, "the tool call is refused by policy: " + sd1.stdout + sd1.stderr);
    assert.match(sd1.stderr, /^\nIronTrellis · DENY: /, limit + ": the refusal is Claude Code's deny on stderr: " + sd1.stderr);
    for (const [x, y, what] of [[sa1, pa1, "session start"], [sd1, pd1, "refused tool call"]]) {
      assert.deepEqual([x.status, normalize(x.stdout), normalize(x.stderr)], [y.status, normalize(y.stdout), normalize(y.stderr)], limit + ": " + what + " as without the seams");
      assert.doesNotMatch(x.stdout + x.stderr, /JavaScript heap|OWNER_WRITE_HEAP_TOO_SMALL/);
    }
    outcomes.push(sd1.status);
  }
  assert.deepEqual(outcomes, [2, 2]);
});

// Astra-Sec finding 2 (AS-2): the start step's module is the only static import of bin/irontrellis-hook.mjs, so the step removes
// its restart marker before any command module (or core's main module) evaluates, and none evaluates in the image the step
// replaces. The observer (core/test/support/heap-b-eval-wrapper.mjs) records the marker as each module's own code starts.
const OBSERVER = resolve(fileURLToPath(new URL("../../core/test/support/heap-b-eval-wrapper.mjs", import.meta.url)));
const href = (rel) => pathToFileURL(fileURLToPath(new URL(rel, import.meta.url))).href;
// MR-465: the launcher imports dist/start.js dynamically (so a missing dist/ can be refused), so its own code starts first, then
// the start set; still nothing else while the marker is set. (Before MR-465 the static import evaluated the start set first.)
// MR-586 A3 (Coordinator, 20 Dec 2026): re-pinned to the launcher's order. bin/irontrellis-hook.mjs now imports the shared
// launcher (hook-launch.mjs) first, and for a host event the launcher loads its own small set (the fixed refusal's error type,
// the event table, the account entry forms with the hooks seams) before it imports dist/start.js: it must be able to refuse a
// call when dist/ cannot load, and it reads the entry form before anything else. None of these is a command module or Core's
// main module, and a host event never restarts, so no module of that set runs in an image that carries the restart marker.
// For init (an operator command, the one that restarts) the launcher loads nothing of its own: only hook-launch.mjs itself comes
// between the entry and the start set, and it holds no command code.
const HOOK_START_SET = ["hooks/bin/irontrellis-hook.mjs", "hooks/hook-launch.mjs", "core/test/support/seams-live.mjs", "core/dist/seam-read.js", "core/dist/mem-internal/start-reexec.js", "core/dist/mem-internal/heap-start.js",
  "hooks/dist/argv.js", "hooks/dist/state-paths.js", "hooks/dist/start-plan.js", "hooks/dist/start.js"];
const HOOK_COMMAND_SIDE = ["hooks/dist/cli.js", "hooks/dist/setup.js", "hooks/dist/hook.js", "hooks/dist/paths.js", "core/dist/index.js"];
function observeInit(entry) {
  const s = existing();
  const plenty = seams(s, s.historyPath), log = join(s.root, "eval.jsonl");
  const r = s.run(["init", "--agent", "claude-code", RISK], { ...plenty.env, HEAPB_EVAL_LOG: log, HEAPB_EVAL_BIN: entry }, "", OBSERVER);
  const images = [];
  for (const l of lines(log)) { if (l.image) images.push({ marker: l.marker, modules: [] }); else images.at(-1).modules.push({ module: l.url.replace(/^.*\/packages\//, ""), marker: l.marker }); }
  return { s, r, images, trace: lines(plenty.trace) };
}

test("AS-2: init's restart marker is gone before any command module evaluates, and no command module evaluates in the image that restarts", () => {
  const { s, r, images, trace } = observeInit(BIN);
  if (!RESTART.can) {
    // MR-464, Windows: no image restarts, so no image ever carries the marker; the one image still evaluates the start set first.
    assertHookCannotRestart("AS-2", { trace, r, s });
    assert.equal(images.length, 1, "one process image");
    assert.equal(images[0].marker, null);
    assert.deepEqual(images[0].modules.slice(0, HOOK_START_SET.length).map((m) => m.module), HOOK_START_SET, "the start set evaluates first");
    assert.ok(images[0].modules.every((m) => m.marker === null), "no module sees a marker");
    return;
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(restartedOnce(trace), JSON.stringify(trace));
  assert.ok(existsSync(s.config), "init completed");
  assert.equal(images.length, 2, "two process images");
  assert.equal(images[0].marker, null);
  assert.match(images[1].marker ?? "", /^1:\d+:\d+$/, "the restarted image starts with the marker");
  assert.deepEqual(images[0].modules.map((m) => m.module), HOOK_START_SET, "the image that restarts evaluates the start set and nothing else");
  assert.deepEqual(images[1].modules.slice(0, HOOK_START_SET.length).map((m) => m.module), HOOK_START_SET, "the restarted image evaluates the start set first");
  assert.deepEqual(images[1].modules.filter((m) => m.marker !== null).map((m) => m.module), HOOK_START_SET, "and only the start set while the marker is set");
  const after = images[1].modules.filter((m) => m.marker === null).map((m) => m.module);
  for (const m of HOOK_COMMAND_SIDE) assert.ok(after.includes(m), m + " evaluates after the marker is removed");
});

test("AS-2 contrast: a hook entry that imports core and the command graph statically ahead of the step (as it was) lets them see the marker", () => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-hook-old-")))), old = join(dir, "old-entry.mjs");
  writeFileSync(old, [
    "import { setDefaultVerifyThreads } from " + JSON.stringify(href("../../core/dist/index.js")) + ";",
    "import { raiseHeapAtStart } from " + JSON.stringify(href("../../core/dist/mem-internal/heap-start.js")) + ";",
    "import { HOOK_VERIFY_THREADS, hookHeapRaisePlan, main } from " + JSON.stringify(href("../dist/cli.js")) + ";",
    "raiseHeapAtStart(process.argv, () => hookHeapRaisePlan(process.argv.slice(2), process.env, process.cwd()));",
    "setDefaultVerifyThreads(HOOK_VERIFY_THREADS);",
    "process.exitCode = await main(process.argv.slice(2), { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env, cwd: process.cwd() });",
  ].join("\n"));
  const { r, images, trace } = observeInit(old);
  if (!RESTART.can) {
    // MR-464, Windows: no restart, so the leak itself cannot happen; the contrast that remains is the order: under the old entry
    // the command graph evaluates before the step runs (the new entry's start set comes first: the test above).
    assertCannotRestartPremise("AS-2 contrast");
    assert.equal(images.length, 1);
    const at = (m) => images[0].modules.findIndex((x) => x.module === m);
    for (const m of HOOK_COMMAND_SIDE) assert.ok(at(m) !== -1 && at(m) < images[0].modules.findIndex((x) => x.module.endsWith("old-entry.mjs")), m + " evaluated before the old entry's step");
    return;
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(restartedOnce(trace));
  assert.equal(images.length, 2);
  for (const m of HOOK_COMMAND_SIDE) {
    assert.ok(images[0].modules.some((x) => x.module === m), m + " evaluated in the image that was replaced");
    assert.ok(images[1].modules.some((x) => x.module === m && x.marker !== null), m + " saw the marker");
  }
});
