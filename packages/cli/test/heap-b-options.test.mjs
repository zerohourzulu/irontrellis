// SPEC-HEAP-SELF-RAISE-05 T6, T6b and T7: an operator's heap setting, a young-generation option, a preload or a startup
// configuration file stops the start-up step; A then decides on V8's real heap_size_limit. The option sets and their accepted
// spellings are the Builder's sealed Node 24.19.0 scan (runs-mac/b-q7-v8-scan-01, R10, RC-32, RC-34) and this Node's own
// acceptance, which the test checks first: a size option takes its value after "=" only (V8), with one or two dashes and "_" or
// "-" on the command line and two dashes in NODE_OPTIONS; Node's --max-old-space-size-percentage also takes the value as the next
// argument and only two dashes; the boolean young-generation options are command-line only. Refusal cases use a sparse history
// (the step and A only stat it, and A refuses before any open).
import test from "node:test";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { totalmem } from "node:os";
import { join } from "node:path";
import { childEnv, freshHistory, heap, json, lines, listing, MiB, noRestart, raiseSeams, restartedOnce, run, sparseHistory, workDir, wrapper } from "./support/heap-b-harness.mjs";
import { assertRefusedCannotRestart, RESTART } from "./support/heap-restart.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const ROTATE = ["owner", "rotate-key"];
const COND = "--conditions=irontrellis-test";
const need = (file) => heap.ownerWriteHeapNeedMiB(statSync(file).size, "owner rotate-key");
const errorOf = (r) => json(r)?.error;
const decisions = (trace) => trace.filter((r) => r.kind === "decision");
/** V8's heap_size_limit in whole MiB for these command-line flags and this NODE_OPTIONS, or an error text when Node refuses them. */
function realLimit(execArgv, nodeOptions) {
  const r = spawnSync(process.execPath, [...execArgv, "-p", "Math.floor(require('node:v8').getHeapStatistics().heap_size_limit / 2 ** 20)"], { encoding: "utf8", env: { ...process.env, NODE_OPTIONS: nodeOptions } });
  return r.status === 0 ? Number(r.stdout.trim()) : "refused: " + r.stderr.split("\n")[0];
}
const under = (name) => name.replace(/-/g, "_");
/** The accepted spellings of a size option with value v, by location. */
function sizeSpellings(name, v, { node = false } = {}) {
  if (node) return { execArgv: [["--" + name + "=" + v], ["--" + name, v], ["--" + under(name) + "=" + v], ["--" + under(name), v]], nodeOptions: ["--" + name + "=" + v, "--" + name + " " + v, "--" + under(name) + "=" + v, "--" + under(name) + " " + v] };
  return { execArgv: [["--" + name + "=" + v], ["--" + under(name) + "=" + v], ["-" + name + "=" + v], ["-" + under(name) + "=" + v]], nodeOptions: ["--" + name + "=" + v, "--" + under(name) + "=" + v] };
}
/** One run through the recording wrapper: { r, images, trace }. */
function attempt(dir, history, execArgv, nodeOptions, extra = {}) {
  const log = join(dir, "wrap-" + Math.random().toString(36).slice(2) + ".jsonl"), trace = join(dir, "trace-" + Math.random().toString(36).slice(2) + ".jsonl");
  const env = childEnv(dir, { ...raiseSeams(dir, need(history)), IRONTRELLIS_TEST_HEAP_TRACE: trace, HEAPB_WRAP_LOG: log, ...extra });
  env.NODE_OPTIONS = nodeOptions;
  const r = run(wrapper(dir), execArgv, [...ROTATE, "--history", history, "--json"], env);
  return { r, images: lines(log).filter((l) => l.execArgv !== undefined), trace: lines(trace) };
}
/** The refused path: no restart, execArgv and NODE_OPTIONS as given, A on the real limit, the operator sentence, nothing written. */
function assertKept(label, dir, history, execArgv, nodeOptions, flag) {
  const before = listing(dir);
  const { r, images, trace } = attempt(dir, history, execArgv, nodeOptions);
  assert.ok(noRestart(trace), label + ": no restart");
  assert.equal(images.length, 1, label + ": one process image");
  assert.deepEqual([images[0].execArgv, images[0].nodeOptions], [execArgv, nodeOptions], label + ": execArgv and NODE_OPTIONS unchanged");
  const error = errorOf(r);
  assert.equal(error?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
  const limit = realLimit(execArgv, nodeOptions);
  assert.equal(error.context.heapLimitMiB, limit, label + ": A reads the real limit");
  if (flag !== undefined) assert.ok(error.message.includes(" IronTrellis did not raise the limit itself: the heap limit was set with " + flag + " (in NODE_OPTIONS or on the node command line), and your setting is kept."), label + ": " + error.message);
  assert.deepEqual(decisions(trace).map((d) => [d.outcome, d.reason]), [["not raised", "operator setting"]], label);
  assert.deepEqual(listing(dir).filter(([n]) => !/^(wrap|trace)-|wrapper\.mjs$/.test(n)), before.filter(([n]) => !/^(wrap|trace)-|wrapper\.mjs$/.test(n)), label + ": nothing written");
  return error;
}

test("T6: --max-old-space-size, --max-old-space-size-percentage and --max-heap-size, in NODE_OPTIONS and on the command line in every accepted spelling: no restart, the setting kept, A on the real limit", () => {
  const dir = workDir("t6"), history = sparseHistory(dir, 200 * MiB), n = need(history);
  const percent = String(Math.max(0.001, Math.round((400 / Math.floor(totalmem() / MiB)) * 100 * 1000) / 1000));
  const options = [["max-old-space-size", "100", false], ["max-heap-size", "300", false], ["max-old-space-size-percentage", percent, true]];
  const OLD_NODE = Number(process.versions.node.split(".")[0]) < 24;
  // Node 22 releases differ from 24 (10 Dec 2026): 22.18.0 does not know --max-old-space-size-percentage at all ("bad option"), and no
  // Node 22 allows --max-heap-size in NODE_OPTIONS. On a Node that refuses an option outright there is nothing to keep: the refusal
  // is asserted as Node's own and the option is not exercised (Node 24, which knows them all, runs every case).
  const known = (name, v) => { const r = realLimit(["--" + name + "=" + v], COND); return typeof r === "number" || !/bad option/.test(String(r)); };
  for (const [name, v, node] of options) {
    if (OLD_NODE && !known(name, v)) { assert.match(String(realLimit(["--" + name + "=" + v], COND)), /bad option/, "--" + name + " is unknown to Node " + process.versions.node); continue; }
    const s = sizeSpellings(name, v, { node });
    for (const execArgv of s.execArgv) {
      const limit = realLimit(execArgv, COND);
      assert.equal(typeof limit, "number", execArgv.join(" ") + " is accepted on the command line: " + limit);
      assert.ok(limit < n && limit > 128, execArgv.join(" ") + ": a limit too small for the write (" + limit + " < " + n + ")");
      assertKept(execArgv.join(" "), dir, history, execArgv, COND, "--" + name);
    }
    for (const spelling of s.nodeOptions) {
      const nodeOptions = COND + " " + spelling;
      // Node 22 does not allow --max-heap-size in NODE_OPTIONS (Node 24 does): the premise follows the running Node (10 Dec 2026).
      if (name === "max-heap-size" && Number(process.versions.node.split(".")[0]) < 24) { assert.equal(typeof realLimit([], nodeOptions), "string", spelling + " is refused in NODE_OPTIONS by Node " + process.versions.node); continue; }
      assert.equal(typeof realLimit([], nodeOptions), "number", spelling + " is accepted in NODE_OPTIONS");
      assertKept("NODE_OPTIONS " + spelling, dir, history, [], nodeOptions, "--" + name);
    }
  }
  // The percentage and an explicit old-space setting together, both orders, both places: no restart, both kept in their order.
  const pairs = [["--max-old-space-size-percentage=" + percent, "--max-old-space-size=100"], ["--max-old-space-size=100", "--max-old-space-size-percentage=" + percent]];
  for (const pair of OLD_NODE && !known("max-old-space-size-percentage", percent) ? [] : pairs) {
    assertKept("NODE_OPTIONS " + pair.join(" "), dir, history, [], COND + " " + pair.join(" "));
    assertKept(pair.join(" "), dir, history, pair, COND);
  }
});

const YOUNG_BOOLEANS = ["lite-mode", "optimize-for-size", "stress-compaction", "predictable-gc-schedule", "minor-ms", "cppgc-young-generation",
  "stress-scavenger-conservative-object-pinning", "stress-scavenger-conservative-object-pinning-random"];
const YOUNG_SIZES = [["max-semi-space-size", "16"], ["scavenger-max-new-space-capacity-mb", "64"]];

test("T6b: each of the ten young-generation options, in every accepted spelling and place, stops the raise; A decides on the real limit: refused below the need, complete at or above it", async () => {
  assert.deepEqual([...heap.YOUNG_GENERATION_BOOLEAN_OPTIONS, ...heap.YOUNG_GENERATION_VALUED_OPTIONS].sort(), [...YOUNG_BOOLEANS, ...YOUNG_SIZES.map(([n]) => n)].sort(), "the ten flags of R10");
  const cases = [];
  for (const name of YOUNG_BOOLEANS) {
    for (const execArgv of [["--" + name], ["--" + under(name)], ["-" + name], ["-" + under(name)], ["--no-" + name, "--" + name]]) cases.push({ label: execArgv.join(" "), execArgv, nodeOptions: COND, name });
    assert.equal(typeof realLimit([], COND + " --" + name), "string", "--" + name + " is not accepted in NODE_OPTIONS, so it has no NODE_OPTIONS case");
  }
  for (const [name, v] of YOUNG_SIZES) {
    for (const execArgv of [["--" + name + "=" + v], ["--" + under(name) + "=" + v], ["-" + name + "=" + v], ["-" + under(name) + "=" + v]]) cases.push({ label: execArgv.join(" "), execArgv, nodeOptions: COND, name });
    for (const spelling of ["--" + name + "=" + v, "--" + under(name) + "=" + v]) {
      if (typeof realLimit([], COND + " " + spelling) === "number") cases.push({ label: "NODE_OPTIONS " + spelling, execArgv: [], nodeOptions: COND + " " + spelling, name });
      else assert.equal(name, "scavenger-max-new-space-capacity-mb", spelling + " refused in NODE_OPTIONS");
    }
  }
  assert.equal(cases.length, 8 * 5 + 2 * 4 + 2, "every case");
  const big = workDir("t6b-big"), sparse = sparseHistory(big, 700 * MiB);
  for (const c of cases) {
    const limit = realLimit(c.execArgv, c.nodeOptions);
    // Node 22 releases do not know every flag Node 24 has (22.18.0: the stress-scavenger pinning flags): there, Node's own refusal.
    if (typeof limit !== "number" && Number(process.versions.node.split(".")[0]) < 24 && /bad option/.test(String(limit))) continue;
    assert.equal(typeof limit, "number", c.label + " accepted");
    // MR-513: on Node < 24 the command refuses --lite-mode at start (mr513-lite-mode.test.mjs), so there is no raise to stop.
    if (c.name === "lite-mode" && Number(process.versions.node.split(".")[0]) < 24) continue;
    // At a measured point (the 1 MiB fixture) with the raise seams: the real limit is above the need, so the write completes.
    const { dir, historyFile } = await freshHistory("t6b");
    assert.ok(limit >= need(historyFile), c.label);
    const done = attempt(dir, historyFile, c.execArgv, c.nodeOptions);
    assert.equal(done.r.status, 0, c.label + ": " + done.r.stdout + done.r.stderr);
    assert.ok(noRestart(done.trace), c.label + ": no restart");
    assert.deepEqual([done.images.length, done.images[0].execArgv, done.images[0].nodeOptions], [1, c.execArgv, c.nodeOptions], c.label + ": unchanged");
    // With the option in effect the default-limit seam stands aside (4.8), so the step reads the real limit, which covers the
    // need here: the cheap path. The stop itself shows below the need, where the seams' memory would allow a raise.
    assert.deepEqual(decisions(done.trace).map((d) => [d.outcome, d.limit]), [["no raise needed", limit]], c.label);
    // Below the need (a sparse history larger than the real limit holds): refused on the real limit, nothing written.
    assert.ok(limit < need(sparse), c.label);
    assertKept(c.label + " (below the need)", big, sparse, c.execArgv, c.nodeOptions, "--" + c.name);
  }
  // A boolean turned off again by its negation is not in effect: the raise goes ahead. MR-424 D3: the raise restarts the command
  // in place, which needs a working process.execve (the product's own switch, heap-start.ts: no execve, or execve threw: "cannot
  // restart in place"); where it cannot (Windows), the Windows arm asserts the documented refusal instead (PLATFORMS.md,
  // "Restart in place"). MR-458 (ARM-WRONG fix): this is probed, not read from typeof process.execve, which Node 24.19 on Windows
  // defines and throws from. MR-464: the probe and the Windows arm are the shared ones (support/heap-restart.mjs); the product
  // writes its restart line before it calls execve, so the arm allows that one attempt (why "execve threw") and no restarted image.
  for (const name of YOUNG_BOOLEANS) {
    { const probe = realLimit(["--" + name], COND); if (typeof probe !== "number" && Number(process.versions.node.split(".")[0]) < 24 && /bad option/.test(String(probe))) continue; } // unknown to this Node 22
    const { dir, historyFile } = await freshHistory("t6b-off");
    if (!RESTART.can) {
      const before = listing(dir).filter(([n]) => !/^(wrap|trace)-|wrapper\.mjs$/.test(n));
      const kept = attempt(dir, historyFile, ["--" + name, "--no-" + name], COND);
      assertRefusedCannotRestart(name + " off (Windows)", { trace: kept.trace, r: kept.r, command: "owner rotate-key", images: kept.images });
      assert.deepEqual([kept.images[0].execArgv, kept.images[0].nodeOptions], [["--" + name, "--no-" + name], COND], name + ": execArgv and NODE_OPTIONS unchanged");
      assert.deepEqual(listing(dir).filter(([n]) => !/^(wrap|trace)-|wrapper\.mjs$/.test(n)), before, name + ": nothing written");
      continue;
    }
    const off = attempt(dir, historyFile, ["--" + name, "--no-" + name], COND);
    assert.equal(off.r.status, 0, name + " off: " + off.r.stdout + off.r.stderr);
    assert.ok(restartedOnce(off.trace), "--" + name + " --no-" + name + ": not in effect, the raise goes ahead");
  }
});

test("T7: a preload, a loader or a startup configuration file stops the raise; A's preload sentence; the preload ran once", async () => {
  const hooks = workDir("t7-hooks"), ran = join(hooks, "ran.txt");
  writeFileSync(join(hooks, "pre.cjs"), "require('node:fs').appendFileSync(" + JSON.stringify(ran) + ", 'require ' + process.pid + '\\n');\n");
  writeFileSync(join(hooks, "pre.mjs"), "import { appendFileSync } from 'node:fs'; appendFileSync(" + JSON.stringify(ran) + ", 'import ' + process.pid + '\\n');\n");
  writeFileSync(join(hooks, "loader.mjs"), "import { appendFileSync } from 'node:fs'; appendFileSync(" + JSON.stringify(ran) + ", 'loader ' + process.pid + '\\n');\n");
  writeFileSync(join(hooks, "vars.env"), "IRONTRELLIS_T7=1\n");
  const cases = [["--require", ["--require", join(hooks, "pre.cjs")], "require"], ["-r", ["-r", join(hooks, "pre.cjs")], "require"], ["--import", ["--import", pathToFileURL(join(hooks, "pre.mjs")).href], "import"],
    ["--loader", ["--loader", pathToFileURL(join(hooks, "loader.mjs")).href], "loader"], ["--env-file", ["--env-file=" + join(hooks, "vars.env")], undefined]];
  for (const [label, execArgv, mark] of cases) {
    writeFileSync(ran, "");
    const { dir, historyFile } = await freshHistory("t7");
    const before = listing(join(dir, "h"));
    const { r, images, trace } = attempt(dir, historyFile, execArgv, COND);
    assert.ok(noRestart(trace), label + ": no restart");
    assert.equal(images.length, 1, label);
    const error = errorOf(r);
    assert.equal(error?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
    assert.ok(error.message.includes(" IronTrellis did not raise the limit itself: Node was started with a preload, a loader or a startup configuration file, and a restart would run it twice."), label + ": " + error.message);
    assert.deepEqual(listing(join(dir, "h")), before, label + ": nothing written");
    const marks = readFileSync(ran, "utf8").split("\n").filter(Boolean);
    if (mark !== undefined) assert.deepEqual(marks.map((m) => m.split(" ")[0]), [mark], label + ": the preload ran once");
  }
});

test("AS-3 (Astra-Sec finding 3): an --import given in NODE_OPTIONS that removes itself is never left out by a restart: no restart, the guard stays active", async () => {
  const hooks = workDir("as3-guard"), log = join(hooks, "guard.log"), guard = join(hooks, "guard.mjs");
  writeFileSync(guard, [
    'import { appendFileSync } from "node:fs";',
    'appendFileSync(process.env.HEAPB_GUARD_LOG, "installed " + process.pid + "\\n");',
    'process.on("exit", () => appendFileSync(process.env.HEAPB_GUARD_LOG, "active at exit " + process.pid + "\\n"));',
    'const t = (process.env.NODE_OPTIONS ?? "").split(" ");',
    'process.env.NODE_OPTIONS = t.filter((x, i) => x !== "--import" && t[i - 1] !== "--import").join(" ");',
  ].join("\n"));
  const unverified = { IRONTRELLIS_TEST_START_OPTIONS_VERIFIED: undefined, HEAPB_GUARD_LOG: log };
  const { dir, historyFile } = await freshHistory("as3");
  const before = listing(join(dir, "h"));
  const { r, images, trace } = attempt(dir, historyFile, [], COND + " --import " + pathToFileURL(guard).href, unverified);
  assert.ok(noRestart(trace), "no restart");
  assert.equal(images.length, 1);
  assert.equal(images[0].nodeOptions, COND, "the import had removed itself from NODE_OPTIONS before the step ran");
  const expected = process.platform === "linux" ? "preload" : "start unverifiable";
  assert.deepEqual(decisions(trace).map((d) => [d.outcome, d.reason]), [["not raised", expected]], "Linux reads NODE_OPTIONS as the process started; elsewhere the step cannot");
  assert.deepEqual(readFileSync(log, "utf8").split("\n").filter(Boolean), ["installed " + images[0].pid, "active at exit " + images[0].pid], "the guard ran once and was still active when the command ended");
  assert.equal(errorOf(r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", r.stdout + r.stderr);
  assert.deepEqual(listing(join(dir, "h")), before, "nothing written");
  if (process.platform !== "linux") {
    // With no preload at all the step still cannot tell, so outside Linux it never raises: A refuses and names the setting.
    const plain = await freshHistory("as3-plain");
    const p = attempt(plain.dir, plain.historyFile, [], COND, { IRONTRELLIS_TEST_START_OPTIONS_VERIFIED: undefined });
    assert.ok(noRestart(p.trace));
    assert.deepEqual(decisions(p.trace).map((d) => [d.outcome, d.reason]), [["not raised", "start unverifiable"]]);
    assert.ok(errorOf(p.r)?.message.includes(" IronTrellis did not raise the limit itself: on this system it cannot read the options Node was started with, so it cannot rule out a preload that a restart would leave out."), p.r.stdout);
  }
});
