// MR-465 (KI 60, partial fix): the launcher fails closed when the guard cannot load. A broken or missing dist/ or core, or a
// throw before main(), gives exit 2 with "IronTrellis: the guard failed to load (...); refused" for a guard event (Codex
// PreToolUse; Cursor's beforeShellExecution, beforeMCPExecution and preToolUse; Claude Code's PreToolUse, on either route) and
// exit 1 with the reason for anything else. The guard events are one list (bin/guard-events.mjs) that the protocols and the
// installer read. AS-2: dist/start.js is still the first module the launcher loads; on the failure path the list loads only
// after it, and no command module loads before it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { dirLink } from "./support/links.mjs";

const HOOKS = resolve(fileURLToPath(new URL("..", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const CORE = resolve(HOOKS, "..", "core");
const OBSERVER = resolve(HOOKS, "..", "core", "test", "support", "heap-b-eval-wrapper.mjs");
const FAILED = /^IronTrellis: the guard failed to load \((.+)\); refused\n$/;
const FAILED_PLAIN = /^IronTrellis: the guard failed to load \((.+)\)\n$/;
// [arguments, a guard event?]
const MATRIX = [
  [["codex", "PreToolUse"], true], [["cursor", "beforeShellExecution"], true], [["cursor", "beforeMCPExecution"], true], [["cursor", "preToolUse"], true],
  [["claude-code", "PreToolUse"], true], [["plugin", "claude-code", "PreToolUse"], true],
  [["codex", "SessionStart"], false], [["cursor", "sessionStart"], false], [["claude-code", "Stop"], false], [["plugin", "claude-code", "SessionEnd"], false],
  [["init", "--agent", "codex"], false], [["notahost", "PreToolUse"], false],
];

/** Whether this account follows a junction it made itself: a probe link to core under `dir`; false only on Windows (premise asserted). */
function ownLinkFollowed(dir) {
  const probe = join(dir, "own-link-probe"); dirLink(CORE, probe);
  try { readdirSync(probe); return true; }
  catch (error) { assert.equal(process.platform, "win32", "premise: only Windows refuses to follow this account's own junction (" + (error?.code ?? error) + ")"); return false; }
}
/**
 * A copy of the hooks package (bin/ and package.json, and dist/ when asked) in a fresh folder, core reachable or not, so the
 * launcher can be run with parts missing or broken; the real package is never changed.
 */
function copy(t, { dist = true, core = true, breakCli = false } = {}) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr465-launcher-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const pkg = join(root, "packages", "hooks");
  mkdirSync(pkg, { recursive: true });
  cpSync(join(HOOKS, "bin"), join(pkg, "bin"), { recursive: true });
  cpSync(join(HOOKS, "package.json"), join(pkg, "package.json"));
  if (dist) cpSync(join(HOOKS, "dist"), join(pkg, "dist"), { recursive: true });
  if (breakCli) writeFileSync(join(pkg, "dist", "cli.js"), 'throw new Error("the command graph is broken");\n');
  if (core) {
    mkdirSync(join(root, "node_modules", "@ramex-labs"), { recursive: true });
    const at = join(root, "node_modules", "@ramex-labs", "irontrellis");
    if (ownLinkFollowed(root)) dirLink(CORE, at);
    else {
      // MR-476 C: a junction this (standard Windows) account made is not followed for it (Redirection Guard): core's package.json
      // and dist/ are copied instead (core has no runtime dependency), so core is reachable exactly as the case needs.
      mkdirSync(at); cpSync(join(CORE, "package.json"), join(at, "package.json")); cpSync(join(CORE, "dist"), join(at, "dist"), { recursive: true });
      // MR-478 (r9 itrunner at fc9d587a, AS-2): the test condition (NODE_OPTIONS --conditions=irontrellis-test) maps core's
      // test-seams to ./test/support/seams-live.mjs (node built-ins only), so it is copied too, or start.js cannot load.
      mkdirSync(join(at, "test", "support"), { recursive: true }); cpSync(join(CORE, "test", "support", "seams-live.mjs"), join(at, "test", "support", "seams-live.mjs"));
    }
  }
  return join(pkg, "bin", "irontrellis-hook.mjs");
}
const run = (launcher, args) => noHang(spawnSync(process.execPath, [launcher, ...args], { input: "{}", encoding: "utf8", env: { ...process.env, NO_COLOR: "1", NODE_OPTIONS: "" }, timeout: HANG_MS }), launcher + " " + args.join(" "));
function failsClosed(launcher, label, cause) {
  for (const [args, guard] of MATRIX) {
    const r = run(launcher, args);
    const what = label + ": " + args.join(" ") + " -> " + r.status + " " + r.stderr;
    assert.equal(r.status, guard ? 2 : 1, what);
    assert.equal(r.stdout, "", what);
    const m = (guard ? FAILED : FAILED_PLAIN).exec(r.stderr);
    assert.ok(m !== null, what);
    assert.match(m[1], cause, what);
  }
}

test("MR-465: dist/ missing: every guard event is refused (exit 2, the reason), anything else exits 1 with it", (t) => {
  failsClosed(copy(t, { dist: false }), "no dist/", /ERR_MODULE_NOT_FOUND: .*start\.js/);
});
test("MR-465: core missing (dist/start.js cannot load its step): refused the same way", (t) => {
  failsClosed(copy(t, { core: false }), "no core", /ERR_MODULE_NOT_FOUND: .*@ramex-labs\/irontrellis/);
});
test("MR-465: the command graph throws as it loads (before main): refused the same way", (t) => {
  failsClosed(copy(t, { breakCli: true }), "a broken dist/cli.js", /^Error: the command graph is broken$/);
});

test("MR-465: one list of guard events: the protocols' tool events, Claude Code's onFailure block and Cursor's failClosed entries all read bin/guard-events.mjs", async () => {
  const { GUARD_EVENTS, isGuardEvent } = await import("../bin/guard-events.mjs");
  const { PROTOCOLS } = await import("../dist/index.js");
  const { BLOCK_ON_FAILURE } = await import("../dist/route.js");
  for (const id of ["claude-code", "codex", "cursor"]) assert.equal(PROTOCOLS[id].toolEvents, GUARD_EVENTS[id], id + ": the same list object");
  assert.equal(BLOCK_ON_FAILURE, GUARD_EVENTS["claude-code"]);
  const cursorHooks = PROTOCOLS.cursor.install("irontrellis-hook").content.hooks;
  assert.deepEqual(Object.entries(cursorHooks).filter(([, h]) => h[0].failClosed === true).map(([e]) => e).sort(), [...GUARD_EVENTS.cursor].sort());
  for (const [args, guard] of MATRIX) assert.equal(isGuardEvent(args), guard, args.join(" "));
});

// AS-2 (Astra-Sec finding 2): the order modules start to run, recorded by core's evaluation observer (one probe per module).
const order = (t, launcher, args) => {
  const log = join(realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr465-order-")))), "eval.jsonl");
  const r = noHang(spawnSync(process.execPath, [OBSERVER, ...args], { input: "{}", encoding: "utf8", env: { ...process.env, NO_COLOR: "1", NODE_OPTIONS: "--conditions=irontrellis-test", HEAPB_EVAL_LOG: log, HEAPB_EVAL_BIN: launcher }, timeout: HANG_MS }), "the evaluation observer running " + launcher + " " + args.join(" "));
  const modules = readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((l) => l.url !== undefined).map((l) => l.url.replace(/^.*\/packages\//, ""));
  return { r, modules };
};
const COMMAND_SIDE = ["hooks/dist/cli.js", "hooks/dist/setup.js", "hooks/dist/hook.js", "hooks/dist/paths.js", "core/dist/index.js"];
test("MR-465 AS-2: the launcher's first load is dist/start.js; no command module (nor the guard-event list) loads before it, normally and on the failure path", (t) => {
  const normal = order(t, join(HOOKS, "bin", "irontrellis-hook.mjs"), ["codex", "SessionStart"]);
  const first = normal.modules.indexOf("hooks/dist/start.js");
  assert.equal(normal.modules[0], "hooks/bin/irontrellis-hook.mjs", normal.modules.join(", "));
  assert.ok(first > 0, "start.js loads");
  for (const m of COMMAND_SIDE) { const at = normal.modules.indexOf(m); assert.ok(at === -1 || at > first, m + " after start.js: " + normal.modules.join(", ")); }
  assert.ok(normal.modules.indexOf("hooks/bin/guard-events.mjs") > first, "the list loads after start.js (through the protocols)");
  const broken = order(t, copy(t, { breakCli: true }), ["codex", "PreToolUse"]);
  assert.equal(broken.r.status, 2, broken.r.stderr);
  const start = broken.modules.findIndex((m) => m.endsWith("hooks/dist/start.js"));
  assert.ok(broken.modules[0].endsWith("hooks/bin/irontrellis-hook.mjs") && start > 0, broken.modules.join(", "));
  for (const m of broken.modules.slice(1, start)) assert.ok(!/hooks\/(dist\/(cli|setup|hook|paths)\.js|bin\/guard-events\.mjs)$/.test(m), m + " before start.js");
  const list = broken.modules.findIndex((m) => m.endsWith("hooks/bin/guard-events.mjs"));
  assert.ok(list > start, "on the failure path the list loads after start.js: " + broken.modules.join(", "));
});
