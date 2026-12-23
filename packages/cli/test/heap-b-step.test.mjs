// SPEC-HEAP-SELF-RAISE-05 5.2: the start-up step through the irontrellis entry. T1 to T5, T8, T10 to T15, T17, T18 and T22.
// The history is the 1 MiB fixture (5.1); a refusal case that needs a history larger than its heap uses a sparse file of that size.
// Every threshold comes from the exported need, setting and peak functions. "Restarted once" is 5.1's: one restart line, the
// restarted image's decision "raised" by its own marker, the same process id.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { spawnBounded } from "./support/bounded-child.mjs";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
import { BIN, childEnv, completeLines, freshHistory, heap, json, lines, listing, MiB, noRestart, raiseSeams, restartedOnce, run, runAsync, sparseHistory, workDir, wrapper } from "./support/heap-b-harness.mjs";
import { assertRefusedCannotRestart, RESTART } from "./support/heap-restart.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const PACKAGES = fileURLToPath(new URL("../../", import.meta.url));
const SEAMS_URL = pathToFileURL(join(PACKAGES, "core/test/support/seams-live.mjs")).href;
const ROTATE = ["owner", "rotate-key"];
const need = (file, command) => heap.ownerWriteHeapNeedMiB(statSync(file).size, command);
const setting = (file, command) => heap.suggestedOldSpaceMiB(need(file, command));
const eventCount = (file) => readFileSync(file, "utf8").split("\n").filter(Boolean).length;
const decisions = (trace) => trace.filter((r) => r.kind === "decision");
const errorOf = (r) => json(r)?.error;
const sha = (s) => createHash("sha256").update(s).digest("hex");
// MR-464: where this Node cannot restart a command in place (Windows: Node 24.19 defines process.execve and throws from it), each
// test that needs the restarted image runs its Windows arm instead: the shared one (support/heap-restart.mjs), the documented
// refusal "cannot restart in place" with nothing written, on the product's own switch, its premise asserted.
/** A fresh fixture with its trace and wrapper log paths and the raise seams for a command's need. */
async function setup(name, command = "owner rotate-key", extra = {}) {
  const { dir, historyFile } = await freshHistory(name);
  const trace = join(dir, "trace.jsonl"), log = join(dir, "wrap.jsonl");
  return { dir, historyFile, trace, log, folder: join(dir, "h"), env: childEnv(dir, { ...raiseSeams(dir, need(historyFile, command)), HEAPB_WRAP_LOG: log, ...extra }) };
}

test("T1: witness add and owner rotate-key restart once with exactly --max-old-space-size=N and complete; the history gains the event", async (t) => {
  const witness = await startFakeWitness({ name: "heap-b-t1", seed: 931 });
  t.after(() => witness.close());
  const cases = [["owner rotate-key", ROTATE, (v) => v.rotated === true],
    ["witness add", ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--mode", "sync"], (v) => v.error === undefined]];
  for (const [command, args, done] of cases) {
    const s = await setup("t1", command);
    const n = setting(s.historyFile, command), events = eventCount(s.historyFile);
    const r = await runAsync(wrapper(s.dir), [], [...args, "--history", s.historyFile, "--json"], s.env);
    if (!RESTART.can) {
      assertRefusedCannotRestart(command, { trace: lines(s.trace), r, command, images: lines(s.log) });
      assert.equal(lines(s.trace).find((x) => x.kind === "restart")?.n, n, command + ": the step tried exactly --max-old-space-size=N");
      assert.equal(eventCount(s.historyFile), events, command + ": nothing written");
      continue;
    }
    assert.equal(r.status, 0, command + ": " + r.stdout + r.stderr);
    assert.ok(done(JSON.parse(r.stdout)), r.stdout);
    const trace = lines(s.trace), images = lines(s.log);
    assert.ok(restartedOnce(trace), command + ": " + JSON.stringify(trace));
    assert.equal(trace.find((x) => x.kind === "restart").n, n);
    assert.equal(images.length, 2, "two process images");
    assert.deepEqual(images[1].execArgv, [...images[0].execArgv, "--max-old-space-size=" + n], "exactly the one flag, at the end");
    assert.deepEqual([images[0].pid, images[1].pid], [r.pid, r.pid], "the same process");
    assert.ok(eventCount(s.historyFile) > events, command + ": the history gained the event");
  }
});

test("T2: at a default limit equal to the need, no restart and no refusal; one parse, one stat of the history, no open or read of the history, home, control groups or stdin", async () => {
  const { dir, historyFile } = await freshHistory("t2");
  const trace = join(dir, "trace.jsonl"), log = join(dir, "wrap.jsonl"), n0 = need(historyFile, "owner rotate-key");
  const env = childEnv(dir, { ...raiseSeams(dir, n0 + 1), HEAPB_WRAP_LOG: log, HEAPB_FS_WATCH: [join(dir, "h"), join(dir, "home"), join(dir, "no-cgroups")].join(",") });
  const r = run(wrapper(dir), [], [...ROTATE, "--history", historyFile, "--json"], env);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).rotated, true);
  const t = lines(trace);
  assert.ok(noRestart(t));
  const [d] = decisions(t);
  assert.deepEqual([decisions(t).length, d.outcome, d.need, d.limit, d.parses, d.stats], [1, "no raise needed", n0, n0, 1, 1]);
  const io = t.find((x) => x.kind === "io-at-decision");
  assert.ok(io !== undefined, "the I/O record at the decision");
  assert.deepEqual(io.counts, { ["statSync " + historyFile]: 1 }, "exactly one stat of the history, and nothing else on the watched paths or stdin");
  assert.equal(t.filter((x) => x.kind === "check" && x.refused === false).length, 1, "A ran and did not refuse");
});

test("T3: main() never restarts: in-process on a write route with the raise seams it returns the refusal; started once, no restart line, execArgv unchanged", async () => {
  const s = await setup("t3");
  const starts = join(s.dir, "starts.txt"), result = join(s.dir, "result.json"), script = join(s.dir, "in-process.mjs");
  writeFileSync(script, [
    'import { appendFileSync, writeFileSync } from "node:fs";',
    "appendFileSync(" + JSON.stringify(starts) + ', "start " + process.pid + "\\n");',
    "const before = JSON.stringify(process.execArgv);",
    "const { main } = await import(" + JSON.stringify(pathToFileURL(join(PACKAGES, "cli/dist/cli.js")).href) + ");",
    'const code = await main(["owner", "rotate-key", "--history", ' + JSON.stringify(s.historyFile) + ', "--json"]);',
    "writeFileSync(" + JSON.stringify(result) + ", JSON.stringify({ code, before, after: JSON.stringify(process.execArgv) }));",
  ].join("\n"));
  const before = listing(s.folder);
  const r = run(script, [], [], s.env);
  assert.equal(readFileSync(starts, "utf8").split("\n").filter(Boolean).length, 1, "the test file started once");
  assert.ok(noRestart(lines(s.trace)), "no restart line");
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const out = JSON.parse(readFileSync(result, "utf8"));
  assert.equal(out.after, out.before, "process.execArgv unchanged");
  assert.notEqual(out.code, 0);
  assert.equal(errorOf(r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", r.stdout);
  assert.deepEqual(listing(s.folder), before, "nothing written");
});

test("T4: the step is called from the three start modules only, each run first by its entry, and defined once in core", () => {
  const found = [];
  const walk = (d) => { for (const name of readdirSync(d)) { const p = join(d, name); if (statSync(p).isDirectory()) walk(p); else if (/\.(ts|mts|js|mjs)$/.test(name) && readFileSync(p, "utf8").includes("raiseHeapAtStart")) found.push(relative(PACKAGES, p).split(sep).join("/")); } };
  for (const src of ["cli/src", "hooks/src", "managed-agents/src", "mcp-gateway/src"]) if (existsSync(join(PACKAGES, src))) walk(join(PACKAGES, src));
  assert.deepEqual(found.sort(), ["cli/src/start.ts", "hooks/src/start.ts", "mcp-gateway/src/ops-cli-young-generation.ts"], "no file under the command sources names the step but the three start modules");
  for (const m of ["cli/src/start.ts", "hooks/src/start.ts", "mcp-gateway/src/ops-cli-young-generation.ts"]) assert.equal((readFileSync(join(PACKAGES, m), "utf8").match(/(?<![.\w])raiseHeapAtStart\(argv,/g) ?? []).length, 1, m);
  // Astra-Sec finding 2 (AS-2): each command entry's only static import is its start module, and it runs the step before it loads
  // anything else (heap-b-start-leaf and heap-b-hook's AS-2 tests show it as the modules evaluate).
  for (const [e, only, call] of [["cli/bin/irontrellis.mjs", 'import { startStep } from "../dist/start.js";', "startStep(process.argv);"],
    ["mcp-gateway/src/ops-cli.ts", 'import { startOps } from "./ops-cli-young-generation.ts";', "await startOps(process.argv);"]]) {
    const text = readFileSync(join(PACKAGES, e), "utf8");
    assert.deepEqual([...text.matchAll(/^\s*import\s.*$/gm)].map((m) => m[0]), [only], e);
    const step = text.indexOf(call), firstLoad = text.indexOf("await import(");
    assert.ok(step > 0 && firstLoad > step, e + ": the step runs before the first dynamic import");
  }
  // MR-465 (the hooks launcher fails closed): the hook's entry imports only Node's own file module statically, arms its writer,
  // and loads hook-launch.mjs. That module has no static import. In launch() the step runs before core and the command graph
  // load; heap-b-hook's AS-2 test shows as the modules evaluate which few load ahead of it.
  const hook = readFileSync(join(PACKAGES, "hooks/bin/irontrellis-hook.mjs"), "utf8");
  assert.deepEqual([...hook.matchAll(/^\s*import\s.*$/gm)].map((m) => m[0]), ['import fs from "node:fs";'], "hooks/bin/irontrellis-hook.mjs: its static imports");
  assert.deepEqual([...hook.matchAll(/await import\(("[^"]+")\)/g)].map((m) => JSON.parse(m[1])), ["../dist/load-failure.js", "../hook-launch.mjs"], "the entry loads the launcher; the other module is only for a worker whose launcher did not load");
  const shared = readFileSync(join(PACKAGES, "hooks/hook-launch.mjs"), "utf8"), from = shared.indexOf("export async function launch("), launch = shared.slice(from, shared.indexOf("\n}\n", from));
  assert.ok(from > 0, "launch() is there");
  assert.deepEqual([...shared.matchAll(/^\s*import\s.*$/gm)].map((m) => m[0]), [], "hooks/hook-launch.mjs: no static import");
  const hookStep = launch.indexOf("startStep(process.argv, output.early);"), start = launch.indexOf('await import("./dist/start.js")');
  assert.ok(start > 0 && hookStep > start, "launch() runs the step it loaded");
  for (const spec of ["@ramex-labs/irontrellis", "./dist/cli.js"]) { const at = launch.indexOf('await import("' + spec + '")'); assert.ok(at > hookStep, spec + " loads after the step"); }
  assert.doesNotMatch(readFileSync(join(PACKAGES, "mcp-gateway/src/ops-cli-young-generation.ts"), "utf8"), /^(?:await|[A-Za-z_$][\w$]*\()/m, "the ops start module does nothing when imported; startOps() runs it");
  assert.equal((readFileSync(join(PACKAGES, "core/src/mem-internal/heap-start.ts"), "utf8").match(/export function raiseHeapAtStart\(/g) ?? []).length, 1);
});

test("T5: one restart only; a marker given in the environment (another process id, or this id without the flag) gives no restart and A's marker sentence", async () => {
  const s = await setup("t5");
  const r = run(wrapper(s.dir), [], [...ROTATE, "--history", s.historyFile, "--json"], s.env);
  const t = lines(s.trace);
  if (RESTART.can) {
    assert.equal(t.filter((x) => x.kind === "restart").length, 1, "exactly one restart line");
    assert.equal(decisions(t).at(-1).reasonDetail, "own marker", "the restarted image's reason is its own marker");
    assert.ok(restartedOnce(t));
    assert.equal(r.status, 0, r.stdout + r.stderr);
  } else assertRefusedCannotRestart("T5 (one attempt, no restart in place)", { trace: t, r, command: "owner rotate-key", images: lines(s.log) });
  for (const [label, extra] of [["another process id", { IRONTRELLIS_HEAP_RAISE: "1:1:512" }], ["this process id, no flag", { HEAPB_FAKE_MARKER: "1" }]]) {
    const m = await setup("t5m", "owner rotate-key", extra);
    const before = listing(m.folder);
    const refused = run(wrapper(m.dir), [], [...ROTATE, "--history", m.historyFile, "--json"], m.env);
    assert.notEqual(refused.status, 0, label);
    assert.equal(errorOf(refused)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + refused.stdout + refused.stderr);
    assert.match(errorOf(refused).message, / IronTrellis did not raise the limit itself: the variable IRONTRELLIS_HEAP_RAISE was already set in the environment; remove it\. Nothing was written\./, label);
    const mt = lines(m.trace);
    assert.ok(noRestart(mt), label);
    assert.deepEqual([decisions(mt).length, decisions(mt)[0].outcome, decisions(mt)[0].reason], [1, "not raised", "marker"], label);
    assert.deepEqual(listing(m.folder), before, label + ": nothing written");
  }
});

test("T8: the restarted image has the same environment plus only the marker, the same arguments plus the one flag, the same working directory; a variable it reads behaves as under the operator's own flag", async () => {
  const s = await setup("t8");
  const rel = relative(s.dir, s.historyFile);
  const r = run(wrapper(s.dir), [], [...ROTATE, "--history", rel, "--json"], s.env, { cwd: s.dir });
  if (!RESTART.can) {
    // No restarted image: the one image refuses with A's sentence, its arguments and working directory as given; the variable
    // case ends in the same refusal, and the direct run with the operator's flag ends as it does everywhere.
    const before = listing(s.folder);
    assertRefusedCannotRestart("T8 relative --history", { trace: lines(s.trace), r, command: "owner rotate-key", images: lines(s.log) });
    assert.equal(errorOf(r).context.historyBytes, statSync(s.historyFile).size, "the relative --history resolved in the one image");
    assert.equal(lines(s.log)[0].cwd, s.dir);
    assert.deepEqual(listing(s.folder), before, "nothing written");
    const policy = join(s.dir, "bad-policy.json");
    writeFileSync(policy, "{ this is not json");
    const b = await setup("t8b", "owner rotate-key", { IRONTRELLIS_WITNESS_POLICY: policy });
    const raised = run(BIN, [], [...ROTATE, "--history", b.historyFile, "--json"], b.env);
    assertRefusedCannotRestart("T8 (b) the raised run", { trace: lines(b.trace), r: raised, command: "owner rotate-key" });
    const direct = run(BIN, ["--max-old-space-size=" + setting(b.historyFile, "owner rotate-key")], [...ROTATE, "--history", b.historyFile, "--json"], b.env);
    assert.notEqual(direct.status, 0, "the direct run with the operator's flag is refused for the variable: " + direct.stdout + direct.stderr);
    assert.notEqual(errorOf(direct)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", direct.stdout);
    return;
  }
  assert.equal(r.status, 0, "a relative --history resolves in the restarted image: " + r.stdout + r.stderr);
  const [first, second] = lines(s.log);
  assert.deepEqual(second.env.filter(([k]) => k !== "IRONTRELLIS_HEAP_RAISE"), first.env, "the same names and value hashes");
  assert.deepEqual(second.env.map(([k]) => k).filter((k) => !first.env.some(([f]) => f === k)), ["IRONTRELLIS_HEAP_RAISE"], "only the marker is new");
  assert.deepEqual(second.execArgv, [...first.execArgv, "--max-old-space-size=" + setting(s.historyFile, "owner rotate-key")]);
  assert.equal(second.cwd, first.cwd);
  assert.equal(second.nodeOptions, first.nodeOptions, "NODE_OPTIONS unchanged (R12)");
  // (b) IRONTRELLIS_WITNESS_POLICY naming a file that cannot be parsed.
  const policy = join(s.dir, "bad-policy.json");
  writeFileSync(policy, "{ this is not json");
  const b = await setup("t8b", "owner rotate-key", { IRONTRELLIS_WITNESS_POLICY: policy });
  const n = setting(b.historyFile, "owner rotate-key");
  const raised = run(BIN, [], [...ROTATE, "--history", b.historyFile, "--json"], b.env);
  assert.ok(restartedOnce(lines(b.trace)), "the raised run restarted");
  const direct = run(BIN, ["--max-old-space-size=" + n], [...ROTATE, "--history", b.historyFile, "--json"], b.env);
  assert.notEqual(raised.status, 0, "the raised run is refused as the direct run is: " + raised.stdout + raised.stderr);
  assert.deepEqual([raised.status, errorOf(raised)?.code], [direct.status, errorOf(direct)?.code], "the raised run ends as the direct run with the operator's flag");
  const c = await setup("t8c");
  const without = run(BIN, [], [...ROTATE, "--history", c.historyFile, "--json"], c.env);
  assert.equal(without.status, 0, "without the variable the same raised run completes: " + without.stdout + without.stderr);
  assert.notDeepEqual([without.status, errorOf(without)?.code], [raised.status, errorOf(raised)?.code]);
});

test("T10: standard input survives the restart: owner rotate-key --owner-policy /dev/stdin restarts once and records the piped policy", async () => {
  const s = await setup("t10");
  const policy = JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  assert.ok(!readFileSync(s.historyFile, "utf8").includes("COMMITTED_NEXT_KEYS"));
  const r = run(BIN, [], [...ROTATE, "--owner-policy", "/dev/stdin", "--reason", "T10", "--history", s.historyFile, "--json"], s.env, { input: policy });
  if (!RESTART.can) {
    // Windows arm: /dev/stdin names descriptor 0 on every platform (core platform.ts readInputFileSync; docs/reference/
    // history-storage.md: an input named on the command line may be /dev/stdin). The raised run refuses as A says, nothing
    // recorded; the same rotation without the raise seams reads the piped policy and records it.
    assertRefusedCannotRestart("T10 raised", { trace: lines(s.trace), r, command: "owner rotate-key" });
    assert.ok(!readFileSync(s.historyFile, "utf8").includes("COMMITTED_NEXT_KEYS"), "nothing recorded");
    const plain = run(BIN, [], [...ROTATE, "--owner-policy", "/dev/stdin", "--reason", "T10", "--history", s.historyFile, "--json"], childEnv(s.dir), { input: policy });
    assert.equal(plain.status, 0, "/dev/stdin is read on Windows too: " + plain.stdout + plain.stderr);
    assert.ok(readFileSync(s.historyFile, "utf8").includes("COMMITTED_NEXT_KEYS"), "the policy read from stdin is recorded");
    return;
  }
  assert.equal(r.status, 0, "the rotation with the piped policy completes: " + r.stdout + r.stderr);
  assert.ok(restartedOnce(lines(s.trace)));
  assert.ok(readFileSync(s.historyFile, "utf8").includes("COMMITTED_NEXT_KEYS"), "the policy read from stdin is recorded");
});

test("P15: a poll reads complete lines only (a half-written line of over 4 KiB is not yet a line); the final read still parses every line", () => {
  const dir = workDir("p15-lines"), file = join(dir, "log.jsonl");
  const first = JSON.stringify({ pid: 1, step: "first" }) + "\n", long = JSON.stringify({ pid: 2, holding: true, env: "x".repeat(6000) }) + "\n";
  assert.ok(Buffer.byteLength(long) > 4096, "premise: the second line is longer than 4 KiB");
  // A forced split write: the first line, then only the first 4096 bytes of the second, as a reader can see one append mid-way.
  writeFileSync(file, first + long.slice(0, 4096));
  assert.throws(() => lines(file), SyntaxError, "contrast: the strict reader (the poll before P15) throws on the half line");
  assert.deepEqual(completeLines(file), [{ pid: 1, step: "first" }], "the poll sees only the complete first line");
  writeFileSync(file, first + long);
  assert.deepEqual(completeLines(file).map((l) => l.pid), [1, 2], "once the line ends, the poll sees it");
  assert.deepEqual(lines(file).map((l) => l.pid), [1, 2], "and so does the final read");
  // A complete line that is not JSON still fails, in the poll and in the final read; an unterminated broken tail fails the final read.
  writeFileSync(file, first + "{not json\n");
  assert.throws(() => completeLines(file), SyntaxError, "a complete broken line fails the poll");
  assert.throws(() => lines(file), SyntaxError, "and the final read");
  writeFileSync(file, first + "{not json");
  assert.deepEqual(completeLines(file).length, 1, "an unterminated tail is not yet a line for the poll");
  assert.throws(() => lines(file), SyntaxError, "but the final read still fails on it");
  assert.deepEqual(completeLines(join(dir, "absent.jsonl")), [], "no file yet: no lines");
});

test("T11: a signal sent to the launched process reaches the command: the held restarted image has the launched process id and ends by SIGTERM", async () => {
  const s = await setup("t11", "owner rotate-key", { HEAPB_HOLD: "1" });
  if (!RESTART.can) {
    // Windows arm: no restarted image to hold or signal; the launched process is the command, and it ends in A's refusal.
    const r = run(wrapper(s.dir), [], [...ROTATE, "--history", s.historyFile, "--json"], s.env);
    assertRefusedCannotRestart("T11", { trace: lines(s.trace), r, command: "owner rotate-key", images: lines(s.log) });
    assert.ok(!lines(s.log).some((l) => l.holding === true), "no image held");
    assert.equal(lines(s.log)[0].pid, r.pid, "the one image is the launched process");
    return;
  }
  // MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
  const child = spawnBounded(process.execPath, [wrapper(s.dir), ...ROTATE, "--history", s.historyFile, "--json"], { env: s.env, stdio: ["ignore", "pipe", "pipe"] }, { limitMs: 120_000 });
  let held;
  try {
    // P15: the poll reads complete lines only (the preload appends one line over 4 KiB, the whole env, while this polls).
    for (let i = 0; i < 600 && held === undefined; i += 1) { held = completeLines(s.log).find((l) => l.holding === true); if (held === undefined) await new Promise((ok) => setTimeout(ok, 50)); }
    assert.ok(held !== undefined, "the restarted image is holding");
    assert.equal(held.pid, child.pid, "the holding image's process id is the launched one");
    const closed = child.ended.then(({ code, signal }) => [code, signal]);
    process.kill(child.pid, "SIGTERM");
    const [code, signal] = await closed;
    assert.deepEqual([code, signal], [null, "SIGTERM"]);
  } finally {
    if (held !== undefined && held.pid !== child.pid) try { process.kill(held.pid, "SIGKILL"); } catch { /* gone */ }
    try { child.kill("SIGKILL"); } catch { /* gone */ }
  }
});

test("T12: a raised run that the command refuses for an ordinary reason has the exit code, stdout and stderr of a direct run with the operator's flag, byte for byte", async () => {
  const s = await setup("t12", "revoke");
  const args = ["revoke", "no-such-authority", "--history", s.historyFile, "--json"];
  const raised = run(BIN, [], args, s.env);
  const raisedTrace = lines(s.trace);
  const direct = run(BIN, ["--max-old-space-size=" + setting(s.historyFile, "revoke")], args, s.env);
  if (!RESTART.can) {
    // Windows arm: the raised run ends in A's refusal (the operator's flag is the way, as the refusal says), and the thrown
    // execve leaves nothing on stderr; the direct run with that flag refuses for its ordinary reason.
    assertRefusedCannotRestart("T12 raised", { trace: raisedTrace, r: raised, command: "revoke" });
    assert.doesNotMatch(raised.stderr, /ExperimentalWarning|execve/i);
    assert.notEqual(direct.status, 0);
    assert.notEqual(errorOf(direct)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", direct.stdout);
    return;
  }
  assert.deepEqual([raised.status, raised.stdout, raised.stderr], [direct.status, direct.stdout, direct.stderr], "exit code, stdout and stderr as the direct run's");
  assert.ok(restartedOnce(lines(s.trace)), "raised");
  assert.notEqual(raised.status, 0);
  assert.notEqual(errorOf(raised)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", raised.stdout);
  assert.doesNotMatch(raised.stderr, /ExperimentalWarning|execve/i);
});

test("T13: no raise without the memory: the smallest trusted memory that fits restarts, one MiB less refuses; Node's figure and the total decide as R16 says", async () => {
  const probe = await freshHistory("t13p");
  const n = setting(probe.historyFile, "owner rotate-key"), peak = heap.expectedPeakMemoryMiB(n);
  const fits = Math.ceil((4 * peak) / 3);
  assert.ok(4 * peak <= 3 * fits && 4 * peak > 3 * (fits - 1), "the smallest trusted memory that fits");
  const cases = [
    ["total fits", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(fits), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0" }, "raised"],
    ["total one MiB short", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(fits - 1), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0" }, "machine"],
    ["Node's limit smaller than the total and too small", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "262144", IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: String(fits - 1) }, "limit"],
    ["Node's limit 0: the total decides (fits)", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(fits), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0" }, "raised"],
    ["Node's limit max: the total decides (fits)", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(fits), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "max" }, "raised"],
    ["Node's limit max: the total decides (short)", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(fits - 1), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "max" }, "machine"],
    ["Node's limit larger than the total: the total decides", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(fits - 1), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "262144" }, "machine"],
    ["the total unknown", { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "0", IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0" }, "unknown"],
  ];
  for (const [label, memory, expected] of cases) {
    const s = await setup("t13", "owner rotate-key", memory);
    const before = listing(s.folder);
    const r = run(BIN, [], [...ROTATE, "--history", s.historyFile, "--json"], s.env);
    const t = lines(s.trace);
    if (expected === "raised" && !RESTART.can) { assertRefusedCannotRestart(label, { trace: t, r, command: "owner rotate-key" }); assert.deepEqual(listing(s.folder), before, label + ": nothing written"); continue; }
    if (expected === "raised") { assert.equal(r.status, 0, label + ": " + r.stdout + r.stderr); assert.ok(restartedOnce(t), label); continue; }
    assert.ok(noRestart(t), label + ": no restart");
    assert.equal(errorOf(r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
    const message = errorOf(r).message;
    if (expected === "unknown") assert.match(message, / IronTrellis did not raise the limit itself: it could not establish how much memory it may use\./, label);
    else if (expected === "limit") assert.ok(message.includes(" IronTrellis did not raise the limit itself: the write could use about " + peak + " MiB of memory and this process is limited to " + (fits - 1) + " MiB by its container or control group; it raises the limit only when the write fits in three quarters of the memory."), label + ": " + message);
    else assert.ok(message.includes(" IronTrellis did not raise the limit itself: the write could use about " + peak + " MiB of memory and this machine has " + (fits - 1) + " MiB; it raises the limit only when the write fits in three quarters of the memory."), label + ": " + message);
    assert.deepEqual(listing(s.folder), before, label + ": nothing written");
  }
});

test("AS-1 (Astra-Sec finding 1): a control-group path deeper than 64 components with a tight limit the walk cannot reach: no restart, A's memory sentence, nothing written", async () => {
  const cg = workDir("as1-cgroup"), parts = Array.from({ length: 66 }, (_, i) => "g" + (i + 1));
  const put = (rel, text) => { mkdirSync(join(cg, rel, ".."), { recursive: true }); writeFileSync(join(cg, rel), text); };
  put("proc/self/cgroup", "0::/" + parts.join("/") + "\n");
  put("sys/fs/cgroup/cgroup.controllers", "");
  put("sys/fs/cgroup/memory.max", "max\n");
  put("sys/fs/cgroup/" + parts.slice(0, 65).join("/") + "/memory.max", String(64 * MiB) + "\n");
  const s = await setup("as1", "owner rotate-key", { IRONTRELLIS_TEST_CGROUP_ROOT: cg, IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0" });
  const before = listing(s.folder);
  const r = run(BIN, [], [...ROTATE, "--history", s.historyFile, "--json"], s.env);
  const t = lines(s.trace);
  assert.ok(noRestart(t), "no restart");
  assert.deepEqual(decisions(t).map((d) => [d.outcome, d.reason]), [["not raised", "memory unknown"]]);
  assert.equal(errorOf(r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", r.stdout + r.stderr);
  assert.match(errorOf(r).message, / IronTrellis did not raise the limit itself: it could not establish how much memory it may use\./);
  assert.deepEqual(listing(s.folder), before);
});

test("T14: no secret anywhere: canary values in VAULT_TOKEN and two other variables appear in no output, refusal detail, marker, trace or file", async () => {
  const canaries = { VAULT_TOKEN: "hvs." + randomBytes(16).toString("hex"), AWS_SECRET_ACCESS_KEY: randomBytes(20).toString("hex"), IRONTRELLIS_TEST_CANARY: randomBytes(12).toString("hex") };
  const preload = join(workDir("t14-preload"), "noop.cjs");
  writeFileSync(preload, "// a preload that does nothing\n");
  const runs = [
    ["raised", [], {}, false],
    ["not enough memory", [], { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "64" }, false],
    ["memory unknown", [], { IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "0" }, false],
    ["operator setting", ["--max-old-space-size=100"], {}, true],
    ["preload", ["--require", preload], {}, false],
    ["contradictory flags", ["--abort-on-contradictory-flags"], {}, false],
    ["cannot restart in place", [], { HEAPB_NO_EXECVE: "1" }, false],
    ["marker", [], { IRONTRELLIS_HEAP_RAISE: "1:1:512" }, false],
  ];
  for (const [label, nodeArgs, extra, sparse] of runs) {
    const s = await setup("t14", "owner rotate-key", { ...canaries, ...extra });
    const history = sparse ? sparseHistory(s.dir, 40 * MiB) : s.historyFile;
    const r = run(wrapper(s.dir), nodeArgs, [...ROTATE, "--history", history, "--json"], s.env);
    if (label === "raised" && !RESTART.can) assertRefusedCannotRestart(label, { trace: lines(s.trace), r, command: "owner rotate-key", images: lines(s.log) });
    else if (label === "raised") assert.equal(r.status, 0, label + ": " + r.stdout + r.stderr);
    else assert.equal(errorOf(r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
    const places = [["stdout", r.stdout], ["stderr", r.stderr], ["the refusal's detail", JSON.stringify(errorOf(r)?.context ?? null)], ["the marker", JSON.stringify(lines(s.log).map((l) => l.marker ?? null))]];
    const walk = (d) => { for (const name of readdirSync(d)) { const p = join(d, name); if (statSync(p).isDirectory()) walk(p); else if (!p.endsWith("big.jsonl")) places.push([relative(s.dir, p), readFileSync(p, "latin1")]); } };
    walk(s.dir);
    assert.ok(places.some(([where]) => where === "trace.jsonl"), label + ": the trace was written and scanned");
    for (const [name, value] of Object.entries(canaries)) for (const [where, text] of places) assert.ok(!text.includes(value), label + ": " + name + "'s value found in " + where);
  }
});

test("T15: reads and dry runs are untouched by the raise seams: no restart line, the same exit code and JSON keys", async () => {
  const commands = { "verify": ["verify"], "status": ["status"], "upgrade --dry-run": ["upgrade", "--to", "2.4", "--dry-run"], "dispositions record --dry-run": ["dispositions", "record", "--dry-run"],
    "owner recover --dry-run": ["owner", "recover", "--dry-run", "--reason", "T15"] };
  for (const [label, args] of Object.entries(commands)) {
    const s = await setup("t15");
    const plain = run(BIN, [], [...args, "--history", s.historyFile, "--json"], childEnv(s.dir));
    const seamed = run(BIN, [], [...args, "--history", s.historyFile, "--json"], s.env);
    assert.ok(noRestart(lines(s.trace)), label);
    const keys = (r) => { const v = json(r); return v === undefined ? null : Object.keys(v).sort(); };
    assert.deepEqual([seamed.status, keys(seamed)], [plain.status, keys(plain)], label + ": " + seamed.stdout + seamed.stderr);
    assert.doesNotMatch(seamed.stdout, /OWNER_WRITE_HEAP_TOO_SMALL/, label);
  }
});

test("T17: cannot restart in place (no execve, execPath not executable, execve throws): no restart, A's reason, arguments, environment and input unchanged, nothing written", async () => {
  const notExecutable = join(workDir("t17-x"), "node-not-executable");
  writeFileSync(notExecutable, "not a program\n");
  for (const [label, extra] of [["missing execve", { HEAPB_NO_EXECVE: "1" }], ["execPath not executable", { HEAPB_EXECPATH: notExecutable }], ["execve throws", { HEAPB_THROW_EXECVE: "1" }]]) {
    const s = await setup("t17", "owner rotate-key", { ...extra, HEAPB_EXIT_RECORD: "1" });
    const before = listing(s.folder), input = "bytes the command never reads\n";
    const r = run(wrapper(s.dir), [], [...ROTATE, "--history", s.historyFile, "--json"], s.env, { input });
    assert.equal(errorOf(r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
    assert.match(errorOf(r).message, / IronTrellis did not raise the limit itself: this Node or this platform cannot restart a command in place\. Nothing was written\./, label);
    const images = lines(s.log).filter((l) => l.execArgv !== undefined), exit = lines(s.log).find((l) => l.exit !== undefined);
    assert.equal(images.length, 1, label + ": one process image");
    const d = decisions(lines(s.trace));
    assert.deepEqual([d.length, d[0].outcome, d[0].reason], [1, "not raised", "cannot restart in place"], label);
    assert.deepEqual(exit.argv, [...ROTATE, "--history", s.historyFile, "--json"], label + ": arguments unchanged");
    assert.deepEqual(exit.env, images[0].env, label + ": environment unchanged, no marker left");
    assert.deepEqual([exit.stdinLeft, exit.stdinBytes], [sha(input), Buffer.byteLength(input)], label + ": the input bytes are all still there");
    assert.deepEqual(listing(s.folder), before, label + ": nothing written");
  }
});

test("T18: the five seams are inert without the test condition; with it, the restarted image keeps all five and writes its trace line", async () => {
  const s = await setup("t18");
  const inert = { ...s.env, NODE_OPTIONS: "" };
  const r = run(BIN, [], [...ROTATE, "--history", s.historyFile, "--json"], inert);
  assert.equal(r.status, 0, "no refusal: " + r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).rotated, true);
  assert.equal(existsSync(s.trace), false, "no trace file: the trace seam is inert");
  const l = await setup("t18l", "owner rotate-key", { HEAPB_SEAMS_URL: SEAMS_URL });
  const live = run(wrapper(l.dir), [], [...ROTATE, "--history", l.historyFile, "--json"], l.env);
  if (!RESTART.can) {
    // Windows arm: no restarted image; the image that tried shows the five seams live: the default-limit seam (limit = need - 1),
    // the memory seams (the total, source "machine"), the trace seam (these lines) and the verified start options (the step got
    // past "start unverifiable" to the attempt).
    const lt = lines(l.trace);
    assertRefusedCannotRestart("T18 live", { trace: lt, r: live, command: "owner rotate-key", images: lines(l.log) });
    const attempt = lt.find((x) => x.kind === "restart");
    assert.ok(attempt !== undefined, "the attempt line: " + JSON.stringify(lt));
    assert.deepEqual([attempt.limit, attempt.trustedMemoryMiB, attempt.memorySource], [need(l.historyFile, "owner rotate-key") - 1, 262144, "machine"]);
    return;
  }
  assert.equal(live.status, 0, live.stdout + live.stderr);
  const seams = lines(l.log).find((x) => x.seams !== undefined)?.seams;
  assert.deepEqual(seams, { defaultHeapLimitMiB: need(l.historyFile, "owner rotate-key") - 1, totalMemoryBytes: 262144 * MiB, constrainedMemoryBytes: 0, cgroupRoot: join(l.dir, "no-cgroups"), trace: "function", startOptionsVerified: true });
  assert.ok(decisions(lines(l.trace)).some((d) => d.outcome === "raised" && d.reasonDetail === "own marker"), "the restarted image's trace line");
});

// The child's stdio goes to /dev/null and it writes its finding to a file: both modules read process.stdout when they load (as at
// H10), and on a piped stdout that alone creates the stdio PipeWrap, the process's own stream rather than an outside effect.
test("T22: loading the command modules has no outside effect: no active resource, no file under a temporary home", () => {
  for (const module of ["cli/dist/cli.js", "hooks/dist/cli.js"]) {
    const home = workDir("t22-home"), result = join(workDir("t22-out"), "active.json");
    const script = "await import(" + JSON.stringify(pathToFileURL(join(PACKAGES, module)).href) + "); const active = process.getActiveResourcesInfo(); (await import('node:fs')).writeFileSync(" + JSON.stringify(result) + ", JSON.stringify(active));";
    const out = spawnSyncBounded(process.execPath, ["--input-type=module", "-e", script], { stdio: "ignore", timeout: 60000, env: { ...childEnv(home), ...homeEnv(home), IRONTRELLIS_HOME: join(home, ".irontrellis"), XDG_STATE_HOME: join(home, "state") } }); // MR-464: the whole home (homeEnv), never the real profile
    assert.equal(out.status, 0, module);
    assert.deepEqual(JSON.parse(readFileSync(result, "utf8")), [], module + ": no active resource after loading");
    assert.deepEqual(listing(home).filter(([name]) => !name.startsWith("no-cgroups")), [], module + ": no file created under the temporary home");
  }
});
