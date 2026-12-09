// Astra-Sec finding 2 (AS-2; SPEC-HEAP-SELF-RAISE-05 R1): the start step's module is the only static import of
// bin/irontrellis.mjs, so the step removes its restart marker before any command module evaluates, and no command module
// evaluates in the image the step replaces. The observer (core/test/support/heap-b-eval-wrapper.mjs) records the marker as each
// module's own code starts. And the copies the start modules hold (start-table.ts, heap-routes.ts's override shapes, args.ts's
// code-point count) equal what they copy, so the plan decides as the command parses.
import test from "node:test";
import assert from "node:assert/strict";
import { statSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { BIN, childEnv, freshHistory, heap, lines, raiseSeams, restartedOnce, run, workDir } from "./support/heap-b-harness.mjs";
import { assertRefusedCannotRestart, RESTART } from "./support/heap-restart.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const OBSERVER = fileURLToPath(new URL("../../core/test/support/heap-b-eval-wrapper.mjs", import.meta.url));
const href = (rel) => pathToFileURL(fileURLToPath(new URL(rel, import.meta.url))).href;
const short = (url) => url.replace(/^.*\/packages\//, "");
/** The modules that evaluate before the step decides (under the test condition, the live seams), in evaluation order. */
const START_SET = ["core/test/support/seams-live.mjs", "core/dist/seam-read.js", "core/dist/mem-internal/start-reexec.js", "core/dist/mem-internal/heap-start.js",
  "cli/dist/args.js", "cli/dist/global-options.js", "cli/dist/heap-routes.js", "cli/dist/start-table.js", "cli/dist/start-plan.js", "cli/dist/start.js",
  "cli/bin/irontrellis.mjs"];
/** Command modules (and core's main module) that must evaluate only after the marker is gone. */
const COMMAND_SIDE = ["cli/dist/cli.js", "cli/dist/commands.js", "cli/dist/history.js", "core/dist/index.js", "core/dist/events.js"];

/** Runs entry under the observer, owner rotate-key on a history that needs the raise: the images, each with its marker and its
 * modules in evaluation order, and the step's trace. */
async function observe(name, entry) {
  const { dir, historyFile } = await freshHistory(name);
  const log = join(dir, "eval.jsonl"), trace = join(dir, "trace.jsonl");
  const need = heap.ownerWriteHeapNeedMiB(statSync(historyFile).size, "owner rotate-key");
  const env = childEnv(dir, { ...raiseSeams(dir, need), IRONTRELLIS_TEST_HEAP_TRACE: trace, HEAPB_EVAL_LOG: log, HEAPB_EVAL_BIN: entry });
  const r = run(OBSERVER, [], ["owner", "rotate-key", "--history", historyFile, "--json"], env);
  const images = [];
  for (const l of lines(log)) { if (l.image) images.push({ marker: l.marker, modules: [] }); else images.at(-1).modules.push({ module: short(l.url), marker: l.marker }); }
  return { r, images, trace: lines(trace) };
}

test("AS-2: the restart marker is gone before any command module evaluates, and no command module evaluates in the image that restarts", async () => {
  const { r, images, trace } = await observe("as2", BIN);
  if (!RESTART.can) {
    // MR-464 Windows arm: no restart, so no image ever holds the marker; the one image evaluates the start set first, the step
    // tries and refuses as A says, and only then the command modules evaluate (A's refusal runs in the command).
    assertRefusedCannotRestart("AS-2", { trace, r, command: "owner rotate-key" });
    assert.equal(images.length, 1, "one process image");
    assert.equal(images[0].marker, null);
    assert.deepEqual(images[0].modules.slice(0, START_SET.length).map((m) => m.module), START_SET, "the start set evaluates first");
    assert.deepEqual(images[0].modules.filter((m) => m.marker !== null).map((m) => m.module), [], "no module sees a marker");
    const after = images[0].modules.slice(START_SET.length).map((m) => m.module);
    for (const m of COMMAND_SIDE) assert.ok(after.includes(m), m + " evaluates after the entry's step");
    return;
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).rotated, true);
  assert.ok(restartedOnce(trace), JSON.stringify(trace));
  assert.equal(images.length, 2, "two process images");
  assert.equal(images[0].marker, null);
  assert.match(images[1].marker ?? "", /^1:\d+:\d+$/, "the restarted image starts with the marker");
  assert.deepEqual(images[0].modules.map((m) => m.module), START_SET, "the image that restarts evaluates the start set and nothing else");
  assert.deepEqual(images[1].modules.slice(0, START_SET.length).map((m) => m.module), START_SET, "the restarted image evaluates the start set first");
  assert.deepEqual(images[1].modules.filter((m) => m.marker !== null).map((m) => m.module), START_SET, "and only the start set while the marker is set");
  const after = images[1].modules.filter((m) => m.marker === null).map((m) => m.module);
  for (const m of COMMAND_SIDE) assert.ok(after.includes(m), m + " evaluates after the marker is removed");
});

test("AS-2 contrast: an entry that imports the command graph statically ahead of the step (as it was) lets command modules see the marker", async () => {
  const old = join(workDir("as2-old"), "old-entry.mjs");
  writeFileSync(old, [
    "import { raiseHeapAtStart } from " + JSON.stringify(href("../../core/dist/mem-internal/heap-start.js")) + ";",
    "import { heapRaisePlan, main } from " + JSON.stringify(href("../dist/cli.js")) + ";",
    "raiseHeapAtStart(process.argv, () => heapRaisePlan(process.argv.slice(2)));",
    "process.exitCode = await main(process.argv.slice(2));",
  ].join("\n"));
  const { r, images, trace } = await observe("as2-old", old);
  if (!RESTART.can) {
    // MR-464 Windows arm, the contrast on behavior: with the command graph imported statically, every command module evaluates
    // before the entry's own code, so before its step runs (in the AS-2 arm above they evaluate after it).
    assertRefusedCannotRestart("AS-2 contrast", { trace, r, command: "owner rotate-key" });
    assert.equal(images.length, 1);
    const order = images[0].modules.map((m) => m.module), entry = order.findIndex((u) => u.endsWith("/old-entry.mjs"));
    assert.ok(entry > 0, "the old entry's own code ran: " + JSON.stringify(order));
    for (const m of COMMAND_SIDE) assert.ok(order.indexOf(m) >= 0 && order.indexOf(m) < entry, m + " evaluated before the old entry's step");
    return;
  }
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(restartedOnce(trace));
  assert.equal(images.length, 2);
  for (const m of COMMAND_SIDE) {
    assert.ok(images[0].modules.some((x) => x.module === m), m + " evaluated in the image that was replaced");
    assert.ok(images[1].modules.some((x) => x.module === m && x.marker !== null), m + " saw the marker");
  }
});

// MR-464 (P2): the command names are per platform (Windows has the windows commands and no operator-store). The copy above is
// checked on this platform in-process; this checks the other platform's, in a child whose process.platform is forced by a preload
// before commands.js and start-table.js load, so every expected name comes from the forced platform's own command table.
test("AS-2 (MR-464 P2): the start table's command names equal the command table's on the other platform too (platform forced in a child before either module loads)", () => {
  const forced = process.platform === "win32" ? "linux" : "win32";
  const dir = workDir("as2-names"), preload = join(dir, "force-platform.mjs"), script = join(dir, "names.mjs");
  writeFileSync(preload, "Object.defineProperty(process, \"platform\", { value: " + JSON.stringify(forced) + ", configurable: true });\n");
  writeFileSync(script, [
    "const { COMMANDS } = await import(" + JSON.stringify(href("../dist/commands.js")) + ");",
    "const { demo } = await import(" + JSON.stringify(href("../dist/demo.js")) + ");",
    "const { COMMAND_NAMES } = await import(" + JSON.stringify(href("../dist/start-table.js")) + ");",
    "process.stdout.write(JSON.stringify({ platform: process.platform, table: [...COMMANDS, demo].map((c) => c.name), names: COMMAND_NAMES }));",
  ].join("\n"));
  const r = spawnSyncBounded(process.execPath, ["--import", pathToFileURL(preload).href, script], { encoding: "utf8", env: childEnv(dir), timeout: 60000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.platform, forced, "the premise: the child ran on the forced platform");
  assert.equal(out.table.includes("windows helper-status"), forced === "win32", "the forced platform's own command table (the windows commands on Windows only)");
  assert.equal(out.table.includes("operator-store init"), forced !== "win32", "the forced platform's own command table (operator-store off Windows only)");
  assert.deepEqual(out.names, out.table, forced + ": COMMAND_NAMES equals the command table");
});

test("AS-2: the start modules' copies equal what they copy: the command names, each write route's options, the override shapes, the code-point count", async () => {
  const { COMMANDS } = await import("../dist/commands.js");
  const { demo } = await import("../dist/demo.js");
  const { COMMAND_NAMES, writeRouteOptions } = await import("../dist/start-table.js");
  const { WRITE_ROUTES, HISTORY_OVERRIDE_SHAPES } = await import("../dist/heap-routes.js");
  const { codePointLength } = await import("../dist/args.js");
  const core = await import("@ramex-labs/irontrellis");
  const all = [...COMMANDS, demo];
  assert.deepEqual(COMMAND_NAMES, all.map((c) => c.name));
  const parserTerms = (o) => ({ name: o.name, kind: o.kind, required: o.required === true, identifier: o.identifier === true });
  const routes = new Set(WRITE_ROUTES.map((r) => r.command));
  assert.equal(routes.size, 42);
  for (const c of all) {
    if (!routes.has(c.name)) { assert.equal(writeRouteOptions(c.name), undefined, c.name); continue; }
    assert.deepEqual(writeRouteOptions(c.name).map(parserTerms), c.options.map(parserTerms), c.name);
    routes.delete(c.name);
  }
  assert.deepEqual([...routes], [], "every write route is a command");
  for (const name of ["__proto__", "constructor", "toString", ""]) assert.equal(writeRouteOptions(name), undefined, name);
  assert.deepEqual([...HISTORY_OVERRIDE_SHAPES], Object.keys(core.OVERRIDE_HISTORY_PATHS));
  for (const s of ["", "a", "é", "\u{1F600}", "a\u{1F600}b", "\u{D800}", "\u{DC00}", "\u{DC00}\u{D800}", "\u{D800}\u{D800}\u{DC00}", "x".repeat(129), "\u{1F600}".repeat(64) + "\u{D800}"])
    assert.equal(codePointLength(s), core.codePointLength(s), JSON.stringify(s));
});
