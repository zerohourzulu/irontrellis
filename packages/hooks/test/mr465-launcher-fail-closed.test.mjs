// MR-465 (KI 60, partial fix): the launcher fails closed when the guard cannot load. A broken or missing dist/ or core, or a
// throw before main(), gives exit 2 with the entry's fixed reply [HOOK_NO_ANSWER] (1.0.0-rc.4; rc.3 said "IronTrellis: the guard
// failed to load (...); refused": MR-586 A1, see loadFailure below) for a guard event (Codex
// PreToolUse; Cursor's beforeShellExecution, beforeMCPExecution and preToolUse; Claude Code's PreToolUse, on either route) and
// exit 1 with the reason for anything else. The guard events are one list (bin/guard-events.mjs) that the protocols and the
// installer read. AS-2: dist/start.js is still the first module the launcher loads; on the failure path the list loads only
// after it, and no command module loads before it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { dirLink } from "./support/links.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";

const HOOKS = resolve(fileURLToPath(new URL("..", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
const CORE = resolve(HOOKS, "..", "core");
const OBSERVER = resolve(HOOKS, "..", "core", "test", "support", "heap-b-eval-wrapper.mjs");
// MR-586 A1 (Coordinator, 20 Dec 2026, L1(b) as a class): the rc.3 text was "IronTrellis: the guard failed to load (<cause>); refused"
// (exit 2 for a guard event) and "IronTrellis: the guard failed to load (<cause>)" (exit 1 for anything else). The entry of
// 1.0.0-rc.4 (bin/irontrellis-hook.mjs, the bundled host writer: fixedHostReply and loadError) answers a load failure with a
// fixed reply that it reserved before any import and that carries NO exception text: the reason [HOOK_NO_ANSWER] in the host's
// own blocking form for a tool event, a shorter line for a session event, and one plain line for anything else. The exact
// current texts, word for word, by the same classes as before:
const LOAD_NEXT = { cursor: " Run irontrellis doctor before retrying.", other: " Next: Have the operator run irontrellis doctor in their own terminal, then make the call again." };
/** The fixed reply of a load failure for these arguments: { status, stdout, stderr } (bin/irontrellis-hook.mjs fixedHostReply, stage "load"). */
function loadFailure(args) {
  const host = args[0] === "plugin" ? args[1] : args[0], event = args[0] === "plugin" ? args[2] : args[1];
  const tools = { "claude-code": ["PreToolUse"], codex: ["PreToolUse"], cursor: ["beforeShellExecution", "beforeMCPExecution", "preToolUse"] }[host] ?? [];
  const sessions = { "claude-code": ["SessionStart", "Stop", "SessionEnd"], codex: ["SessionStart", "Stop", "SessionEnd"], cursor: ["sessionStart", "stop", "sessionEnd"] }[host] ?? [];
  if (tools.includes(event)) {
    const text = "IronTrellis: the IronTrellis hook could not load. The call is refused. [HOOK_NO_ANSWER] Nothing was changed." + (host === "cursor" ? LOAD_NEXT.cursor : LOAD_NEXT.other);
    return { status: 2, stdout: host === "cursor" ? JSON.stringify({ permission: "deny", user_message: text, agent_message: text }) + "\n" : "",
      stderr: (host === "claude-code" ? text.replace(/^IronTrellis: /, "\nIronTrellis · DENY: ") : text) + "\n" };
  }
  if (sessions.includes(event)) return { status: 1, stdout: "", stderr: "IronTrellis: the IronTrellis hook could not load. [HOOK_NO_ANSWER]" + (/^sessionEnd$/i.test(event) ? " Session release is unconfirmed." : "") + " Run irontrellis doctor before retrying.\n" };
  return { status: 1, stdout: "", stderr: "IronTrellis: the hook could not load.\n" };
}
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
  cpSync(join(HOOKS, "package.json"), join(pkg, "package.json")); cpSync(join(HOOKS, "hook-launch.mjs"), join(pkg, "hook-launch.mjs")); mkdirSync(join(pkg, "test", "support"), { recursive: true }); cpSync(join(HOOKS, "test", "support", "seams-live.mjs"), join(pkg, "test", "support", "seams-live.mjs")); // MR-586 addendum 8 (4): the shared launcher the entry imports first, and the live seams the test condition maps #test-seams to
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
const run = (launcher, args) => noHang(spawnSync(process.execPath, [launcher, ...args], { input: "{}", encoding: "utf8", env: { ...process.env, NO_COLOR: "1", NODE_OPTIONS: "--conditions=irontrellis-test" }, timeout: HANG_MS }), launcher + " " + args.join(" "));
// MR-586 addendum 8 (4): copy() now also makes the package's hook-launch.mjs, which the entry of 1.0.0-rc.4 imports first, and
// every process here runs with the test condition, so the launcher reads its entry form from the test seam and goes on to
// dist/, core and the command graph (without the condition it stops at the entry form, "unverified", before any of them).
// The reply of 1.0.0-rc.4 is the same fixed one for every cause, so each row also tells ITS cause apart by how far the load
// went: reached() is the list of modules that started to run in the launcher's process (core's evaluation observer, as AS-2).
const reached = (t, launcher, args) => order(t, launcher, args).modules;
function failsClosed(launcher, label) {
  for (const [args, guard] of MATRIX) {
    const r = run(launcher, args), expected = loadFailure(args);
    const what = label + ": " + args.join(" ") + " -> " + r.status + " " + r.stderr;
    assert.equal(expected.status, guard ? 2 : 1, what + ": the matrix and the entry agree on which events are guard events");
    assert.equal(r.status, expected.status, what);
    assert.equal(r.stderr, expected.stderr, what + ": the fixed load-failure reply, word for word");
    assert.equal(r.stdout, expected.stdout, what + ": standard output (Cursor's deny object carries the same sentence; nothing for the others)");
    assert.match(r.stderr, guard || expected.stderr.includes("[HOOK_NO_ANSWER]") ? /\[HOOK_NO_ANSWER\]/ : /^IronTrellis: the hook could not load\.\n$/, what + ": the reason");
  }
}

test("MR-465: dist/ missing: every guard event is refused (exit 2, the reason), anything else exits 1 with it", (t) => {
  const launcher = copy(t, { dist: false }); failsClosed(launcher, "no dist/");
  assert.deepEqual(reached(t, launcher, ["codex", "PreToolUse"]), ["hooks/bin/irontrellis-hook.mjs", "hooks/hook-launch.mjs"], "no dist/: the load stops at the launcher's first import from dist/");
});
test("MR-465: core missing (dist/start.js cannot load its step): refused the same way", (t) => {
  const launcher = copy(t, { core: false }); failsClosed(launcher, "no core");
  assert.deepEqual(reached(t, launcher, ["codex", "PreToolUse"]), LAUNCHER_SET, "no core: the launcher's own set runs, and nothing of dist/start.js, whose step is core's");
});
test("MR-465: the command graph throws as it loads (before main): refused the same way", (t) => {
  const launcher = copy(t, { breakCli: true }); failsClosed(launcher, "a broken dist/cli.js");
  const session = reached(t, launcher, ["init", "--agent", "codex"]); // a command with no front: this process loads the command graph itself
  assert.ok(session.includes("hooks/dist/start.js") && session.indexOf("hooks/dist/start.js") < session.indexOf("hooks/dist/cli.js"), "a broken dist/cli.js: dist/start.js loaded, before the command graph");
  assert.equal(session.at(-1), "hooks/dist/cli.js", "a broken dist/cli.js: the command graph is what failed, last: " + session.join(", "));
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
// MR-586 A3 (Coordinator, 20 Dec 2026): re-pinned to the launcher's order. bin/irontrellis-hook.mjs now imports the shared
// launcher (hook-launch.mjs) first, and for a host event the launcher loads its own small set (the fixed refusal's error type,
// the event table, the account entry forms with the hooks seams) before it imports dist/start.js: it must be able to refuse a
// call when dist/ cannot load, and it reads the entry form before anything else. None of these is a command module or Core's
// main module, and a host event never restarts, so no module of that set runs in an image that carries the restart marker.
// The pin was "the guard-event list loads after start.js (through the protocols)". The list is now part of the launcher's set,
// before start.js, on both paths; what is pinned is that set exactly, so anything else loading ahead of start.js fails here.
const LAUNCHER_SET = ["hooks/bin/irontrellis-hook.mjs", "hooks/hook-launch.mjs", "hooks/dist/hook-error.js", "hooks/bin/guard-events.mjs", "hooks/dist/guard-account.js", "hooks/test/support/seams-live.mjs", "hooks/dist/guard-entry.js"];
const START_SET = ["core/test/support/seams-live.mjs", "core/dist/seam-read.js", "core/dist/mem-internal/start-reexec.js", "core/dist/mem-internal/heap-start.js", "hooks/dist/argv.js", "hooks/dist/state-paths.js", "hooks/dist/start-plan.js", "hooks/dist/start.js"];
test("MR-465 AS-2: the launcher's first load is dist/start.js; no command module (nor the guard-event list) loads before it, normally and on the failure path", (t) => {
  const normal = order(t, join(HOOKS, "bin", "irontrellis-hook.mjs"), ["codex", "SessionStart"]);
  const first = normal.modules.indexOf("hooks/dist/start.js");
  assert.equal(normal.modules[0], "hooks/bin/irontrellis-hook.mjs", normal.modules.join(", "));
  assert.ok(first > 0, "start.js loads");
  for (const m of COMMAND_SIDE) { const at = normal.modules.indexOf(m); assert.ok(at === -1 || at > first, m + " after start.js: " + normal.modules.join(", ")); }
  assert.deepEqual(normal.modules.slice(0, first + 1), [...LAUNCHER_SET, ...START_SET], "up to start.js: the entry, the launcher's own set (the guard-event list among it), then the start set, and nothing else");
  assert.equal(normal.modules.filter((m) => m === "hooks/bin/guard-events.mjs").length, 1, "the list is evaluated once");
  const broken = order(t, copy(t, { breakCli: true }), ["codex", "PreToolUse"]);
  assert.equal(broken.r.status, 2, broken.r.stderr);
  assert.equal(broken.r.stderr, loadFailure(["codex", "PreToolUse"]).stderr, broken.r.stderr);
  // The failure path (MR-586 addendum 8 (4): the copy holds hook-launch.mjs now, so the launcher really runs): the same order as the
  // normal path up to dist/start.js, and no command module before it. The broken dist/cli.js is the worker's to load, behind the front.
  const brokenFirst = broken.modules.indexOf("hooks/dist/start.js");
  assert.deepEqual(broken.modules.slice(0, brokenFirst + 1), [...LAUNCHER_SET, ...START_SET], "on the failure path, up to start.js: " + broken.modules.join(", ")); for (const m of COMMAND_SIDE) assert.ok(!broken.modules.slice(0, brokenFirst).includes(m), m + " not before start.js");
});

test("MR-465 with the front (item 17, the Coordinator's ruling, option (b), as Astra prefers it): the bound worker hands one validated load-failure reply to the front, carrying a bounded, filtered cause (never the raw exception text): exit 2 on every host, Codex and Claude Code as before, Cursor its deny object", { skip: process.platform === "win32" ? "design 2.5: Windows takes today's direct path (no front, no worker)" : false, timeout: 120_000 }, (t) => {
  const launcher = copy(t, { breakCli: true });
  // An exception text a host must never be shown as it is: a control character, quotes, markup, a second line, far too long.
  writeFileSync(join(launcher, "..", "..", "dist", "cli.js"), 'throw new Error("bad \x07 \\"quoted\\" <tag> " + "x".repeat(500) + "\\nsecond line");\n');
  if (!droppedRouteSkip(["codex", "PreToolUse"])) assert.equal(reached(t, launcher, ["codex", "PreToolUse"]).at(-1), "hooks/dist/front.js", "the front ran (its worker loads the broken dist/cli.js), so the reply below is the one the worker handed to it");
  for (const args of [["codex", "PreToolUse"], ["claude-code", "PreToolUse"], ["plugin", "claude-code", "PreToolUse"], ["cursor", "beforeShellExecution"]]) {
    const r = run(launcher, args), what = args.join(" ") + " -> " + r.status + " " + r.stderr, expected = loadFailure(args);
    // MR-586 A1: was "the guard failed to load (<bounded, filtered cause>); refused". The reply of 1.0.0-rc.4 is the fixed one and
    // carries no cause at all, so the rule this row keeps ("never the raw exception text") is checked on the whole reply.
    assert.equal(r.status, 2, what);
    assert.equal(r.stderr, expected.stderr, what + ": the fixed load-failure reply [HOOK_NO_ANSWER], word for word");
    assert.equal(r.stdout, expected.stdout, what + (args[0] === "cursor" ? ": Cursor's deny object, the same sentence" : ""));
    assert.doesNotMatch(r.stdout + r.stderr, /bad |quoted|<tag>|xxxx|second line|\x07/, what + ": nothing of the exception text reaches the host");
    if (args[0] === "cursor") assert.equal(JSON.parse(r.stdout).permission, "deny", what + ": Cursor's deny object");
  }
});
