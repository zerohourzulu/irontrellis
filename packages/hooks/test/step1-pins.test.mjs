/**
 * PART A of item 17, step 1 (STEP-1-DESIGN-04.md, sha256 c8bf67da..., sections 2.1, 2.5, 2.6, L11, L12, 6, 7): what the front adds
 * to the release's pins and tables, the account check, the entries, and what is inherited. Each test names its design id. RED on
 * 1.0.0-rc.3.1 by design: S11 (the three reasons are not registered), S21 (no timeout table), AS-2-front (a tool call loads the
 * command graph and Core's main module in its first process), S34 (no entry finding, no session-start line), S35 (no worker,
 * no helper). S10 (control) runs on Windows only and S33 on Linux as root only: skipped here, UNVERIFIED (skips are not passes).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { HOOK_REFUSAL_TABLES } from "../dist/failure-text.js";
import { ACCOUNT_REFUSAL } from "../dist/guard-entry.js";
import { PROTOCOLS } from "../dist/index.js";
import { CLAUDE_EVENTS } from "../dist/route.js";
import { REFUSAL_POLICY_DEFAULTS } from "@ramex-labs/irontrellis";
import { BIN, FRONT_CODES, INSTALLED_S, answerWithin, assertWorkerStarted, envOf, events, callPair, isAllowed, measuredWorkers, operatorLines, frontReason, newProject, processes, release, runSync, settle, sleep, startHook, startSession, waitHeld } from "./support/step1-harness.mjs";
import { createHash } from "node:crypto";
import { tracked } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const ROOT = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const GUARD_EVENTS_MODULE = pathToFileURL(resolve(fileURLToPath(new URL("../bin/guard-events.mjs", import.meta.url)))).href;

// ---------------------------------------------------------------- S11
test("S11 (Part A): the three reasons are registered as HookError codes: the refusal registry (hooks), the hook's own table (failure-text.ts), the generated refusals page, Core's generated refusal rows (refusal-rows-data.ts) and known issue 103's list name HOOK_TIME_LIMIT, HOOK_STILL_WORKING and HOOK_NO_ANSWER; the scan and the page's check pass; no plain Error in the hooks", { timeout: 300_000 }, () => {
  const registry = JSON.parse(readFileSync(join(ROOT, "scripts", "refusal-registry.json"), "utf8"));
  const page = readFileSync(join(ROOT, "docs", "reference", "REFUSALS.md"), "utf8");
  const rows = readFileSync(join(ROOT, "packages", "core", "src", "refusal-rows-data.ts"), "utf8");
  const known = readFileSync(join(ROOT, "docs", "records", "KNOWN-ISSUES-r4.md"), "utf8");
  const ki103 = known.slice(known.indexOf("\n103. **"), known.indexOf("\n104. **"));
  const missing = {
    registry: FRONT_CODES.filter((c) => !Object.hasOwn(registry.pairs.hooks, c)),
    table: FRONT_CODES.filter((c) => !Object.hasOwn(HOOK_REFUSAL_TABLES.own, c)),
    page: FRONT_CODES.filter((c) => !page.includes("| `" + c + "` |")),
    coreRows: FRONT_CODES.filter((c) => !rows.includes(JSON.stringify(c) + ":")),
    knownIssue103: FRONT_CODES.filter((c) => !ki103.includes(c)),
  };
  assert.deepEqual(missing, { registry: [], table: [], page: [], coreRows: [], knownIssue103: [] }, "S11: the front's three reasons, registered as HookError codes, in every generated list (-03 L2, L10, section 7)");
  for (const c of FRONT_CODES) assert.equal(HOOK_REFUSAL_TABLES.own[c].effect, "none", `S11: ${c}: nothing was changed by the front's refusal`);
  assert.equal(registry.plainErrors.hooks, 0, "S11: the hooks' plain-Error ratchet stays at 0 (the front throws HookError)");
  for (const [script, args] of [["refusal-scan.mjs", ["--check"]], ["generate-refusals.mjs", ["--check"]]]) {
    const r = spawnSync(process.execPath, [join(ROOT, "scripts", script), ...args], { cwd: ROOT, encoding: "utf8", timeout: 240_000 });
    assert.equal(r.status, 0, `S11: node scripts/${script} ${args.join(" ")}: ${r.stdout}${r.stderr}`.slice(0, 2_000));
  }
});

// ---------------------------------------------------------------- S21
/** The table of events and installed timeouts beside GUARD_EVENTS (design 2.1): an export of guard-events.mjs keyed by host. */
async function timeoutTable() {
  const m = await import(GUARD_EVENTS_MODULE);
  const isTable = (v) => v !== null && typeof v === "object" && ["claude-code", "codex", "cursor"].every((h) => v[h] !== null && typeof v[h] === "object" && Object.values(v[h]).length > 0 && Object.values(v[h]).every((n) => typeof n === "number"));
  return Object.entries(m).filter(([name, v]) => name !== "GUARD_EVENTS" && isTable(v));
}
const ROWS = {
  "claude-code": { SessionStart: INSTALLED_S["claude-code"].start, PreToolUse: INSTALLED_S["claude-code"].tool, Stop: INSTALLED_S["claude-code"].stop, SessionEnd: INSTALLED_S["claude-code"].end },
  codex: { SessionStart: INSTALLED_S.codex.start, PreToolUse: INSTALLED_S.codex.tool, Stop: INSTALLED_S.codex.stop, SessionEnd: INSTALLED_S.codex.end },
  cursor: { sessionStart: 30, beforeShellExecution: 30, beforeMCPExecution: 30, preToolUse: 30, stop: 30, sessionEnd: 10 },
};

test("S21 (Part A): the plugin's four fixed timeouts (plugins/irontrellis/hooks/hooks.json) and route.ts's copy (CLAUDE_EVENTS) equal the Claude Code row of the one timeout table beside GUARD_EVENTS, which the installer also writes; RECORDING_ALLOWANCE_MS equals Core's default (250 ms); WORKERS_PER_ROUTE is exported (at most 16); the array lists combinations of host, system and route (-04 2.1)", async () => {
  const tables = await timeoutTable();
  assert.equal(tables.length, 1, `S21: bin/guard-events.mjs exports no table of events and timeouts per host beside GUARD_EVENTS (design 2.1): exports ${Object.keys(await import(GUARD_EVENTS_MODULE)).join(", ")}`);
  const [, table] = tables[0];
  assert.deepEqual(JSON.parse(JSON.stringify(table)), ROWS, "S21: the table is design 2.1's");
  const plugin = JSON.parse(readFileSync(join(ROOT, "plugins", "irontrellis", "hooks", "hooks.json"), "utf8")).hooks;
  const pluginRow = Object.fromEntries(Object.entries(plugin).map(([event, entries]) => [event, entries[0].hooks[0].timeout]));
  assert.deepEqual(pluginRow, table["claude-code"], "S21: the plugin's timeouts are the table's Claude Code row");
  for (const host of ["claude-code", "codex", "cursor"]) {
    const content = PROTOCOLS[host].install("irontrellis-hook").content;
    const installed = host === "cursor"
      ? Object.fromEntries(Object.entries(content.hooks).map(([e, x]) => [e, x[0].timeout]))
      : Object.fromEntries(Object.entries(content.hooks).map(([e, x]) => [e, x[0].hooks[0].timeout]));
    assert.deepEqual(installed, table[host], `S21: the installer writes the table's ${host} row`);
  }
  assert.deepEqual({ ...CLAUDE_EVENTS }, table["claude-code"], "S21: route.ts's copy (CLAUDE_EVENTS, route.ts:62) equals the table's Claude Code row");
  // -04 2.1: the two numbers beside the table, by name, and the array of combinations.
  const m = await import(GUARD_EVENTS_MODULE);
  assert.equal(m.RECORDING_ALLOWANCE_MS, REFUSAL_POLICY_DEFAULTS.recordBudgetMs, "S21: RECORDING_ALLOWANCE_MS equals Core's default recordBudgetMs (250 ms)");
  assert.ok(Number.isInteger(m.WORKERS_PER_ROUTE) && m.WORKERS_PER_ROUTE >= 1 && m.WORKERS_PER_ROUTE <= 16, `S21: WORKERS_PER_ROUTE is an integer from 1 to 16 (proposed 12, set by M6): ${m.WORKERS_PER_ROUTE}`);
  const arrays = Object.entries(m).filter(([name, v]) => name !== "GUARD_EVENTS" && Array.isArray(v));
  assert.equal(arrays.length, 1, `S21: one array export besides GUARD_EVENTS lists the combinations: ${arrays.map(([n]) => n).join(", ")}`);
  for (const c of arrays[0][1]) {
    const text = typeof c === "string" ? c : JSON.stringify(c);
    assert.ok(/claude-code|codex|cursor/.test(text) && /linux|darwin|mac/i.test(text) && /install|entry|plugin/i.test(text), `S21: each element names a host, a system and a route: ${text}`);
  }
});

// ---------------------------------------------------------------- AS-2 for the front (design section 6; FEASIBILITY-STEP1-02.md section 1)
const OBSERVER = resolve(fileURLToPath(new URL("../../core/test/support/heap-b-eval-wrapper.mjs", import.meta.url)));
// MR-586 A3 (Coordinator, 20 Dec 2026): re-pinned to the launcher's order. bin/irontrellis-hook.mjs now imports the shared launcher (hook-launch.mjs) first, and for a host event the launcher loads its own small set (the fixed refusal's error type, the event table, the account entry forms with the hooks seams) before it imports dist/start.js: it must be able to refuse a call when dist/ cannot load, and it reads the entry form before anything else. None of these is a command module or Core's main module, and a host event never restarts, so no module of that set runs in an image that carries the restart marker. So the front's process evaluates the entry and the launcher's set (LAUNCHER_SET), the start set, then the front's modules; the event table (bin/guard-events.mjs) and the hooks seams moved from the front's set into the launcher's, each still evaluated once.
const LAUNCHER_SET = ["hooks/bin/irontrellis-hook.mjs", "hooks/hook-launch.mjs", "hooks/dist/hook-error.js", "hooks/bin/guard-events.mjs", "hooks/dist/guard-account.js", "hooks/test/support/seams-live.mjs", "hooks/dist/guard-entry.js"];
const HOOK_START_SET = ["core/test/support/seams-live.mjs", "core/dist/seam-read.js", "core/dist/mem-internal/start-reexec.js", "core/dist/mem-internal/heap-start.js", "hooks/dist/argv.js", "hooks/dist/state-paths.js", "hooks/dist/start-plan.js", "hooks/dist/start.js"];
// The hooks package's own test seams (#test-seams; the measurement seam HOOK_TIMING, Astra 20261214T155335Z) load with the launcher's set now, as Core's do in the start set: under the test condition its live module, as published dist/seams-inert.js (frozen and empty).
const FRONT_SET = ["hooks/dist/protocols/types.js", "hooks/dist/protocols/claude-code.js", "hooks/dist/protocols/codex.js", "hooks/dist/protocols/cursor.js", "hooks/dist/protocols/index.js", "hooks/dist/front.js"];
const HOOK_COMMAND_SIDE = ["hooks/dist/cli.js", "hooks/dist/setup.js", "hooks/dist/hook.js", "hooks/dist/paths.js", "core/dist/index.js"];

test("AS-2-front (Part A): for a tool call the front's process evaluates the start set, then the front's modules (the event and timeout table, the hosts' reply forms, the front) and nothing else: no command module and not Core's main module (2.1)", withLinuxAccountSkip({ skip: process.platform === "win32" ? "design 2.5: no front on Windows yet" : false, timeout: 120_000 }), async () => {
  const p = newProject();
  const log = join(realpathSync(tracked(mkdtempSync(join(tmpdir(), "s1-eval-")))), "eval.jsonl");
  // The observer (heap-b-hook.test.mjs's AS-2 tool) is the entry; it imports the launcher.
  const r = spawnSync(process.execPath, [OBSERVER, "claude-code", "PreToolUse"], { cwd: p.dir, input: JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" })), encoding: "utf8", timeout: 120_000,
    env: { ...process.env, NO_COLOR: "1", HOME: p.user, IRONTRELLIS_HOME: p.home, HEAPB_EVAL_LOG: log, HEAPB_EVAL_BIN: BIN } });
  assert.notEqual(r.error?.code, "ETIMEDOUT", "the observed hook call hung");
  await settle(p);
  const images = [];
  for (const l of readFileSync(log, "utf8").split("\n").filter((x) => x !== "").map((x) => JSON.parse(x))) {
    if (l.image) images.push([]); else images.at(-1).push(l.url.replace(/^.*\/packages\//, ""));
  }
  const front = images[0];
  const commandSide = HOOK_COMMAND_SIDE.filter((m) => front.includes(m));
  assert.deepEqual(commandSide, [], `AS-2-front: the front's process evaluated command modules or Core's main module: ${commandSide.join(", ")}`);
  assert.deepEqual(front, [...LAUNCHER_SET, ...HOOK_START_SET, ...FRONT_SET], "AS-2-front: the entry and the launcher's set, the start set, then exactly the front's modules (FEASIBILITY-STEP1-02.md section 1's order, after the launcher: MR-586 A3)");
});

// ---------------------------------------------------------------- S10 (Windows, after design 2.5)
const WINDOWS = { skip: process.platform !== "win32" ? "S10 runs on the Windows machine only: UNVERIFIED here" : false, timeout: 120_000 };
test("S10 (Part A, control, Windows until probes W1 to W4 pass): the launcher takes today's direct path: a hook call held in its open starts no worker, and exit code 2 and the reason reach the host with no wrapper", WINDOWS, async () => {
  const p = newProject();
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Write", { file_path: `${p.dir}\\a.txt`, content: "x" }), { env: { STEP1_HOLD: "history-open" } });
  try {
    await waitHeld(p, 30_000, "the history's open");
    assert.ok(processes(p).every((x) => !x.worker), "S10: no worker on Windows before the probes pass (design 2.5)");
  } finally { release(p); }
  const r = await handle.done;
  await settle(p);
  assert.equal(r.code, 2, `S10: exit code 2 reaches the host: ${r.stderr}`);
  assert.match(r.stderr, /IronTrellis · DENY: /, "S10: the reason reaches the host");
});

// ---------------------------------------------------------------- S33 (Linux, as root: the account check, -04 L11)
const LINUX_ROOT = { skip: process.platform === "linux" && process.getuid?.() === 0 ? false : "S33 needs Linux and root (a parent of another account): UNVERIFIED here", timeout: 180_000 };
test("S33 (Part A): the account check (-04 L11), on Linux, through the installed entry and through the plugin: (a) the front's parent runs as another account: today's refusal for that case (HOOK_ACCOUNT_UNSUPPORTED, the parent's uid named), checked by the worker on the front's parent; (c) the front gone before the worker's check: refused, with no effect. (b) a hidden parent, (d) a reparented worker and (e) a claimed parent are not written here (STEP1-RED-RESULT-04.md)", LINUX_ROOT, async () => {
  const id = spawnSync("id", ["-u", "nobody"], { encoding: "utf8" });
  assert.equal(id.status, 0, "an account named nobody");
  for (const route of [["claude-code", "PreToolUse"], ["plugin", "claude-code", "PreToolUse"]]) {
    // (a) The hook runs as nobody, started by runuser, which runs as root: the front's parent is another account.
    const p = newProject();
    spawnSync("chown", ["-R", "nobody", p.root]);
    const r = spawnSync("runuser", ["-u", "nobody", "--", process.execPath, BIN, ...route], { cwd: p.dir, input: JSON.stringify(events["claude-code"].tool(p, "Bash", { command: "ls" })), encoding: "utf8", env: envOf(p, { CLAUDE_PROJECT_DIR: p.dir }), timeout: 60_000 });
    await settle(p);
    const what = `S33 (a, ${route.join(" ")})`;
    assertWorkerStarted(p, what);
    assert.equal(r.status, 2, `${what}: refused: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /\[HOOK_ACCOUNT_UNSUPPORTED\]/, `${what}: today's code`);
    assert.match(r.stderr, /parent process \(pid \d+\) runs as uid 0/, `${what}: the parent named is the front's (runuser, root), not the front (nobody)`);
  }
  // (c) The front gone before the worker's check: refused, with no effect.
  const q = newProject({ allow: "run-shell" });
  startSession(q);
  const before = readFileSync(q.history).length;
  const h = startHook(q, "claude-code", "PreToolUse", events["claude-code"].tool(q, "Write", { file_path: `${q.dir}/a.txt`, content: "x" }), { env: { STEP1_WORKER_MODE: "stall-at-start", STEP1_STALL_MS: "3000" } });
  await sleep(1_000);
  h.child.kill("SIGKILL");
  await h.done;
  await settle(q);
  assertWorkerStarted(q, "S33 (c)");
  assert.equal(callPair(q, h).worker.ended?.code, 2, "S33 (c): the worker whose front is gone before its check refuses");
  assert.equal(readFileSync(q.history).length, before, "S33 (c): with no effect");
});

// ---------------------------------------------------------------- S34 (-04 L12: entries with another timeout)
const CLI = join(ROOT, "packages", "cli", "bin", "irontrellis.mjs");
const findingsOf = (report) => { const out = []; const walk = (v) => { if (Array.isArray(v)) v.forEach(walk); else if (v !== null && typeof v === "object") { if (typeof v.code === "string" && typeof v.message === "string") out.push(v); Object.values(v).forEach(walk); } }; walk(report); return out; };
/** Sets (a number) or removes (undefined) the guard entry's timeout. */
const setTimeoutOf = (path, event, seconds, cursor = false) => {
  const j = JSON.parse(readFileSync(path, "utf8")), entry = cursor ? j.hooks[event][0] : j.hooks[event][0].hooks[0];
  if (seconds === undefined) delete entry.timeout; else entry.timeout = seconds;
  writeFileSync(path, JSON.stringify(j, null, 2));
};
const digestOf = (paths) => paths.map((f) => (existsSync(f) ? createHash("sha256").update(readFileSync(f)).digest("hex") : "absent")).join(",");

// Windows keeps the earlier entries, installation command and session-start warning, so the earlier row stays for a Windows host, unchanged.
// Its last part, the plugin that steps aside without a warning of its own, runs nowhere else: on macOS and Linux the plugin is not on the
// list of supported installations of 1.0.0-rc.4.
const S34_WINDOWS = process.platform === "win32" ? false : "Windows-only: on macOS and Linux 1.0.0-rc.4 refuses such an entry (the next row); the plugin part runs nowhere else";
test("S34 (Part A): entries (-04 L12): the doctor's finding for a Codex and a Cursor guard entry with an old, a lowered and a missing timeout, none for the exact installed entry; the session start's line for all three hosts; the comparison changes no file; the plugin stepping aside for a verified hook route gives no warning of its own", { skip: S34_WINDOWS, timeout: 600_000 }, () => {
  const hosts = { "claude-code": [".claude/settings.json", "PreToolUse", false, []], codex: [".codex/hooks.json", "PreToolUse", false, [["old", 30], ["lowered", 10], ["missing", undefined]]], cursor: [".cursor/hooks.json", "beforeShellExecution", true, [["old", 60], ["lowered", 10], ["missing", undefined]]] };
  const startLine = {}, doctor = {}, unchanged = {};
  for (const [agent, [rel, event, cursor, variants]] of Object.entries(hosts)) {
    for (const [name, value] of [["installed", "keep"], ...(agent === "claude-code" ? [["lowered", 10]] : variants)]) {
      const p = newProject({ agent });
      const installed = runSync(p, ["install", agent, "--write"]);
      assert.equal(installed.code, 0, `install ${agent}: ${installed.stdout}${installed.stderr}`);
      if (value !== "keep") setTimeoutOf(join(p.dir, rel), event, value, cursor);
      const watched = [join(p.dir, rel), join(p.dir, ".claude", "settings.json"), join(p.dir, ".codex", "hooks.json"), join(p.dir, ".cursor", "hooks.json")];
      const before = digestOf(watched);
      const s = startSession(p, agent);
      startLine[`${agent} ${name}`] = /timeout/i.test(s.stdout + s.stderr);
      if (agent !== "claude-code") {
        const d = spawnSync(process.execPath, [CLI, "doctor", p.history, "--json", "--hook-config", join(p.dir, "irontrellis-hook.json")], { cwd: p.dir, env: envOf(p), encoding: "utf8", timeout: 120_000 });
        let report;
        try { report = JSON.parse(d.stdout); } catch { assert.fail(`S34: doctor --json gave no JSON (exit ${d.status}): ${d.stdout.slice(0, 300)}${d.stderr.slice(0, 300)}`); }
        doctor[`${agent} ${name}`] = findingsOf(report).some((f) => /timeout/i.test(f.message) && f.message.includes(rel.split("/")[0]));
      }
      unchanged[`${agent} ${name}`] = digestOf(watched) === before;
    }
  }
  const want = (yes) => Object.fromEntries(Object.keys(yes).map((k) => [k, !k.endsWith(" installed")]));
  assert.deepEqual(doctor, want(doctor), "S34: the doctor's finding for a Codex or Cursor guard entry with an old, a lowered or a missing timeout, and none for the exact entry (-04 L12)");
  assert.deepEqual(startLine, want(startLine), "S34: the session start's one line for an entry the installer would replace, for all three hosts, and none for the exact entry (-04 L12)");
  assert.ok(Object.values(unchanged).every(Boolean), `S34: the comparison (the session start's and the doctor's) changes no file: ${JSON.stringify(unchanged)}`);
  // The plugin stepping aside for a verified hook route gives no warning of its own.
  const p = newProject();
  assert.equal(runSync(p, ["install", "claude-code", "--write"], { env: { CLAUDE_PROJECT_DIR: p.dir } }).code, 0);
  const aside = runSync(p, ["plugin", "claude-code", "SessionStart"], { stdin: JSON.stringify(events["claude-code"].start(p, "s34")), env: { CLAUDE_PROJECT_DIR: p.dir } });
  assert.doesNotMatch(aside.stdout + aside.stderr, /timeout/i, "S34: the plugin stepping aside gives no timeout warning of its own");
});

// rc.4 (Coordinator, 22 December 2026): the account records the exact entries it installed. An entry with another timeout is no longer
// warned about at the session start: every event of that project is refused, and the operator record names CONFIG_INVALID. The doctor still
// names the timeout for Codex and Cursor. The unchanged entry is the contrast.
test("S34 (Part A), rc.4: a guard entry with an old (Codex and Cursor), a lowered or a missing timeout: the session start and the tool call after it are refused with the account's sentence and recorded as CONFIG_INVALID, the doctor names the timeout for Codex and Cursor, no file is changed; the unchanged entry starts normally, its tool call is not refused and the doctor names no timeout", withLinuxAccountSkip({ skip: process.platform === "win32" ? "macOS and Linux only: Windows has no account record (the row above)" : false, timeout: 600_000 }), () => {
  const hosts = {
    "claude-code": [".claude/settings.json", "PreToolUse", false, undefined, (p) => events["claude-code"].tool(p, "Bash", { command: "ls" })],
    codex: [".codex/hooks.json", "PreToolUse", false, 30, (p) => events.codex.tool(p, "Bash", { command: "ls" })],
    cursor: [".cursor/hooks.json", "beforeShellExecution", true, 60, (p) => events.cursor.beforeShellExecution(p)],
  };
  const startName = { "claude-code": "SessionStart", codex: "SessionStart", cursor: "sessionStart" };
  for (const [agent, [rel, event, cursor, old, call]] of Object.entries(hosts)) {
    for (const [name, value] of [["installed", "keep"], ...(old === undefined ? [] : [["old", old]]), ["lowered", 10], ["missing", undefined]]) {
      const what = `S34 (${agent}, ${name})`, p = newProject({ agent }), settings = join(p.dir, rel);
      const installed = readFileSync(settings, "utf8");
      if (value !== "keep") setTimeoutOf(settings, event, value, cursor);
      const changed = value !== "keep";
      assert.equal(JSON.stringify(JSON.parse(readFileSync(settings, "utf8"))) !== JSON.stringify(JSON.parse(installed)), changed, what + ": premise: the entry differs from the installed one");
      const watched = [settings, join(p.dir, "irontrellis-hook.json")], before = digestOf(watched), history = readFileSync(p.history, "utf8");
      const started = runSync(p, [agent, startName[agent]], { stdin: JSON.stringify(events[agent].start(p)) });
      const tool = runSync(p, [agent, event], { stdin: JSON.stringify(call(p)) });
      if (changed) {
        assert.deepEqual([started.code, started.stdout, started.stderr], [1, "", ACCOUNT_REFUSAL + "\n"], what + ": the session start is refused, word for word");
        assert.equal(tool.code, 2, what + ": the tool call after it is refused: " + tool.stdout + tool.stderr);
        assert.ok(tool.stderr.includes(ACCOUNT_REFUSAL), what + ": with the account's sentence: " + tool.stderr);
        assert.equal(readFileSync(p.history, "utf8"), history, what + ": no session is admitted and nothing is recorded in the history");
        assert.deepEqual(operatorLines(p).map((l) => [l.kind, l.code, l.class]), [["refusal", "CONFIG_INVALID", "config-route"], ["refusal", "CONFIG_INVALID", "config-route"]], what + ": both refusals are recorded, by code");
      } else {
        assert.equal(started.code, 0, what + ": contrast: the unchanged entry starts normally: " + started.stderr);
        assert.ok(isAllowed(agent, tool), what + ": contrast: and its granted call is not refused: " + tool.stdout + tool.stderr);
      }
      if (agent !== "claude-code") {
        const d = spawnSync(process.execPath, [CLI, "doctor", p.history, "--json", "--hook-config", join(p.dir, "irontrellis-hook.json")], { cwd: p.dir, env: envOf(p), encoding: "utf8", timeout: 120_000 });
        let report;
        try { report = JSON.parse(d.stdout); } catch { assert.fail(`${what}: doctor --json gave no JSON (exit ${d.status}): ${d.stdout.slice(0, 300)}${d.stderr.slice(0, 300)}`); }
        const named = findingsOf(report).filter((f) => f.code === "HOOKS_ENTRY_TIMEOUT");
        assert.equal(named.length, changed ? 1 : 0, what + ": the doctor's finding: " + JSON.stringify(named));
        if (changed) assert.ok(named[0].message.includes(rel), what + ": it names the file: " + named[0].message);
      }
      assert.equal(digestOf(watched), before, what + ": the hook and the doctor change no file");
    }
  }
});

// ---------------------------------------------------------------- S35 (-03 2.6: what is inherited)
test("S35 (Part A): what is inherited: the worker's and the helper's environment equal the front's, name by name; the packed core and hooks packages hold no test folder, and a hook started from the packed files with the test condition forced refuses a guard event", withLinuxAccountSkip({ skip: process.platform === "win32" ? "design 2.5" : false, timeout: 180_000 }), async () => {
  // The front refuses with HOOK_NO_ANSWER (its worker is ended), so it starts the helper of L10.
  const p = newProject();
  startSession(p);
  const handle = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" }), { env: { STEP1_WORKER_MODE: "killed" } });
  const r = await answerWithin(handle, 30_000);
  await settle(p);
  assertWorkerStarted(p, "S35");
  assert.equal(frontReason(r ?? { stdout: "", stderr: "" }), "HOOK_NO_ANSWER", "S35: the front's refusal, which starts its helper");
  const { front, worker } = callPair(p, handle);
  assert.equal(front.argv[1], "PreToolUse");
  assert.equal(measuredWorkers(p).length, 1, "S35: one worker after setup");
  // The helper (-04 L10, notes section 2: --helper=<nonce>); its parent may already be gone, since the front leaves at once.
  const helpers = processes(p).filter((x) => x.argv.some((a) => a.startsWith("--helper=")));
  assert.equal(helpers.length, 1, "S35: one helper (L10)");
  assert.deepEqual([worker.envDigest, helpers[0].envDigest], [front.envDigest, front.envDigest], `S35: the worker's and the helper's environment equal the front's (names: worker +${worker.envNames.filter((n) => !front.envNames.includes(n))} -${front.envNames.filter((n) => !worker.envNames.includes(n))})`);
  // The packed files: neither package lists its test folder; a layout of exactly the packed files, the condition forced, refuses.
  const corePkg = JSON.parse(readFileSync(join(ROOT, "packages", "core", "package.json"), "utf8")), hooksPkg = JSON.parse(readFileSync(join(ROOT, "packages", "hooks", "package.json"), "utf8"));
  assert.ok(![...corePkg.files, ...hooksPkg.files].some((f) => /(^|\/)test(\/|$)/.test(f)), "S35: no test folder among the published files");
  assert.match(corePkg.imports["#test-seams"]["irontrellis-test"], /^\.\/test\//, "S35: the live seams are mapped under the test folder only");
  const layout = realpathSync(tracked(mkdtempSync(join(tmpdir(), "s35-packed-"))));
  const core = join(layout, "node_modules", "@ramex-labs", "irontrellis"), hooks = join(layout, "node_modules", "@ramex-labs", "irontrellis-hooks");
  for (const [from, to, files] of [[join(ROOT, "packages", "core"), core, corePkg.files], [join(ROOT, "packages", "hooks"), hooks, hooksPkg.files]]) {
    mkdirSync(to, { recursive: true });
    cpSync(join(from, "package.json"), join(to, "package.json"));
    for (const f of files) if (existsSync(join(from, f))) cpSync(join(from, f), join(to, f), { recursive: true });
  }
  const forced = spawnSync(process.execPath, ["--conditions=irontrellis-test", join(hooks, "bin", "irontrellis-hook.mjs"), "claude-code", "PreToolUse"], { cwd: layout, input: "{}", encoding: "utf8", timeout: 60_000, env: { PATH: process.env.PATH, HOME: p.user, IRONTRELLIS_HOME: p.home, IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN } });
  assert.equal(forced.status, 2, `S35: the packed hook with the test condition forced refuses the guard event: ${forced.stdout}${forced.stderr}`);
  // rc.4: a launcher that cannot load its modules answers the host writer's fixed load reply, with no exception text
  // (bin/irontrellis-hook.mjs fixedHostReply, the "load" form for a tool event; rc.3 wrote "the guard failed to load <error>; refused").
  const LOAD_REPLY = "\nIronTrellis · DENY: the IronTrellis hook could not load. The call is refused. [HOOK_NO_ANSWER] Nothing was changed. Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.\n";
  assert.deepEqual([forced.stdout, forced.stderr], ["", LOAD_REPLY], `S35: the fixed load refusal, whole and alone: ${JSON.stringify(forced.stdout)} ${JSON.stringify(forced.stderr)}`);
  // The cause, which the fixed reply no longer names: the module the forced condition selects is not among the packed files...
  const seams = [["hooks", hooks, hooksPkg.imports["#test-seams"]["irontrellis-test"]], ["core", core, corePkg.imports["#test-seams"]["irontrellis-test"]]];
  for (const [name, at, seam] of seams) {
    assert.match(seam, /^\.\/test\//, `S35: the ${name} package maps its live seams under the test folder only`);
    assert.equal(existsSync(join(at, seam)), false, `S35: the ${name} package's live seam module is not in the packed files`);
  }
  // ...and the contrast: with those two files put there, the same start loads (it is then refused for another reason, never the load reply).
  for (const [name, at, seam] of seams) { mkdirSync(join(at, seam, ".."), { recursive: true }); cpSync(join(ROOT, "packages", name, seam), join(at, seam)); }
  const withSeam = spawnSync(process.execPath, ["--conditions=irontrellis-test", join(hooks, "bin", "irontrellis-hook.mjs"), "claude-code", "PreToolUse"], { cwd: layout, input: "{}", encoding: "utf8", timeout: 60_000, env: { PATH: process.env.PATH, HOME: p.user, IRONTRELLIS_HOME: p.home, IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN } });
  assert.equal(withSeam.status, 2, `S35 (contrast): still refused: ${withSeam.stdout}${withSeam.stderr}`);
  assert.doesNotMatch(withSeam.stderr, /could not load/, `S35 (contrast): with the seam module present the hook loads, so the load refusal above was the missing module: ${JSON.stringify(withSeam.stderr)}`);
  assert.match(withSeam.stderr, /^\nIronTrellis · DENY: /, `S35 (contrast): a refusal in the host's form: ${JSON.stringify(withSeam.stderr)}`);
});
