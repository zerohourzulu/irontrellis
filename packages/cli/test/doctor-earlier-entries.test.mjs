// Upgrading means reinstalling: doctor must name every hook entry an earlier release wrote, and must recognise the entry this
// release writes. The earlier entries are files those releases wrote (fixtures/earlier-hook-entries.json), never built here.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runBounded } from "./support/bounded-child.mjs";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
import * as doctor from "../dist/doctor.js";
import { plannedClaudeSettings } from "./support/account-entry.mjs";

isolateHome();
const POSIX_ONLY = process.platform === "win32" ? "the account entries and their reinstall findings exist on macOS and Linux only" : false;
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const { forms } = JSON.parse(readFileSync(new URL("./fixtures/earlier-hook-entries.json", import.meta.url), "utf8"));
const EVENTS = { "claude-code": 4, codex: 4, cursor: 6 };

const run = async (bin, args, cwd, env = {}) => {
  const r = await runBounded(process.execPath, [bin, ...args], { cwd, env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HISTORY: "", ...env } });
  let value;
  try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  return { ...r, value };
};
function folder(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "itdoc-earlier-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), node = join(root, "node", "bin", "node"), launcher = join(root, "hooks", "bin", "irontrellis-hook.mjs");
  for (const d of [project, dirname(node), dirname(launcher)]) mkdirSync(d, { recursive: true });
  writeFileSync(node, "#!/bin/sh\nexit 0\n"); chmodSync(node, 0o755); writeFileSync(launcher, "// launcher\n");
  return { root, project, node, launcher };
}

assert.deepEqual(forms.map((f) => f.form), ["A", "B", "C", "D", "E"], "one row for each earlier form");
for (const { form, releases, host, file, code, settings } of forms) {
  test(`doctor names the ${host} entries that ${releases[0]} to ${releases.at(-1)} wrote (form ${form}): ${code} for every event, with the reinstall command`, { skip: POSIX_ONLY }, async (t) => {
    const p = folder(t), history = join(p.root, "h.jsonl");
    const made = await run(BIN, ["init", "--history", history, "--no-next-key", "--reason", "test: earlier hook entries"], p.project);
    assert.equal(made.code, 0, made.stderr);
    writeFileSync(join(p.project, "irontrellis-hook.json"), JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl" }));
    const clean = await run(BIN, ["doctor", history, "--offline", "--json"], p.project);
    const mine = (r) => r.value.findings.filter((f) => /^HOOKS_(REINSTALL_NEEDED|LAUNCHER_UNSUPPORTED|ENTRY_UNRECOGNIZED|INSTALLED)$/.test(f.code));
    assert.deepEqual(mine(clean), [], "premise: nothing to report before the entries are there");
    mkdirSync(dirname(join(p.project, file)), { recursive: true });
    writeFileSync(join(p.project, file), JSON.stringify(settings, null, 2).replaceAll("NODE_PATH", p.node).replaceAll("LAUNCHER_PATH", p.launcher));
    const r = await run(BIN, ["doctor", history, "--offline", "--json"], p.project), found = mine(r);
    assert.equal(r.code, 1, "an earlier entry is a failure");
    assert.equal(Object.keys(settings.hooks).length, EVENTS[host], "premise: the release wrote every event");
    assert.deepEqual(found.map((f) => f.level + " " + f.code), Array(EVENTS[host]).fill("FAIL " + code));
    for (const event of Object.keys(settings.hooks)) assert.equal(found.filter((f) => f.message.includes(JSON.stringify(event))).length, 1, event);
    for (const f of found) assert.ok(f.fix.includes("irontrellis-hook install " + host + " --scope project --dir <project>"), f.fix);
  });
}

test("doctor recognises the Claude Code entries this release writes: all four events are the installed route", { skip: POSIX_ONLY }, (t) => {
  const p = folder(t), home = doctor.accountProfile();
  const planned = plannedClaudeSettings({ home, project: p.project, history: join(p.root, "h.jsonl"), node: p.node, launcher: p.launcher });
  assert.equal(JSON.parse(planned).hooks.PreToolUse[0].hooks[0].onFailure, "block", "the planned tool entry");
  mkdirSync(join(p.project, ".claude"));
  writeFileSync(join(p.project, ".claude", "settings.json"), planned);
  const r = doctor.claudeRoutes(p.project, homeEnv(join(p.root, "empty-home")));
  assert.deepEqual({ ...r, hookEvents: [...r.hookEvents].sort() }, { plugin: false, hookEvents: ["PreToolUse", "SessionEnd", "SessionStart", "Stop"], unrecognized: [] });
});

test("doctor with no history: exit 3 when that is the only failure, exit 1 when a local check fails too", async (t) => {
  const p = folder(t);
  const only = await run(BIN, ["doctor", "--json"], p.project);
  assert.deepEqual(only.value.findings.filter((f) => f.level === "FAIL").map((f) => f.code), ["HISTORY_REQUIRED"], only.stdout);
  assert.equal(only.code, 3); assert.equal(only.value.audit, "SKIPPED");
  // An installation whose Hooks package has no program folder: the same CLI files, beside a manifest only.
  const modules = join(p.root, "node_modules"), cli = join(modules, "irontrellis"), hooks = join(modules, "@ramex-labs", "irontrellis-hooks");
  const source = fileURLToPath(new URL("..", import.meta.url)), manifest = JSON.parse(readFileSync(join(source, "package.json"), "utf8"));
  mkdirSync(hooks, { recursive: true }); mkdirSync(cli);
  for (const name of ["bin", "dist", "package.json", "known-issues.json"]) cpSync(join(source, name), join(cli, name), { recursive: true });
  symlinkSync(realpathSync(join(source, "node_modules", "@ramex-labs", "irontrellis")), join(modules, "@ramex-labs", "irontrellis"), process.platform === "win32" ? "junction" : "dir");
  writeFileSync(join(hooks, "package.json"), JSON.stringify({ name: "@ramex-labs/irontrellis-hooks", version: manifest.version }));
  // Without the test condition, as an installed CLI runs: the copy has no test files.
  const both = await run(join(cli, "bin", "irontrellis.mjs"), ["doctor", "--json"], p.project, { NODE_OPTIONS: "" });
  assert.deepEqual(both.value?.findings.filter((f) => f.level === "FAIL").map((f) => f.code), ["HOOKS_LOAD_FAILED", "HISTORY_REQUIRED"], both.stdout + both.stderr);
  assert.equal(both.code, 1);
});
