import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PassThrough } from "node:stream";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { main, windowsChoiceGuidance, windowsConnectorGuidance, windowsInitGuidance } from "../dist/cli.js";
import { configurationProblem, parse } from "../dist/argv.js";
import { pluginShellWarning, statusLine } from "../dist/route.js";

const project = "C:\\Work\\Lee's Project";
const target = "'C:\\Work\\Lee''s Project'";

test("Windows setup points an enabled Claude Code plugin to the direct hook", () => {
  const help = windowsInitGuidance("claude-code", project, true);
  assert.equal(help.preview, "irontrellis-hook install claude-code --dir " + target + " --dry-run");
  assert.match(help.notice, /plugin route is not supported on Windows/);
  assert.match(help.notice, /direct hook/);
});

test("Windows previews name the selected project for each direct host", () => {
  for (const host of ["claude-code", "codex", "cursor"]) {
    const help = windowsInitGuidance(host, project, false);
    assert.equal(help.preview, "irontrellis-hook install " + host + " --dir " + target + " --dry-run");
    assert.equal(help.notice, undefined);
  }
});

test("The plugin warning follows the current platform and keeps the selected directory", () => {
  if (process.platform === "win32") {
    assert.match(pluginShellWarning({}), /plugin route is not supported on Windows/);
    assert.ok(pluginShellWarning({}, project).endsWith("\nirontrellis-hook install claude-code --dry-run --dir " + target));
  } else {
    assert.equal(pluginShellWarning({}, project), undefined);
  }
});

test("Hook help shows the installation form for the current platform", async () => {
  const stdout = new PassThrough(), stderr = new PassThrough();
  const code = await main(["--help"], { stdin: process.stdin, stdout, stderr, env: {}, cwd: process.cwd() });
  assert.equal(code, 0);
  assert.equal(stderr.read(), null);
  const text = stdout.read().toString();
  if (process.platform === "win32") {
    assert.match(text, /On Windows, use the direct hook/);
    assert.match(text, /install <agent> \[--dir <path>\] \[--write\|--dry-run\]/);
  } else if (process.platform === "darwin" || process.platform === "linux") {
    assert.match(text, /--scope project --dir <path>/);
    assert.match(text, /--scope user --account-policy <file>/);
  }
});

test("Windows project choices keep the selected PowerShell directory in every follow-up command", () => {
  const file = "C:\\Work\\choices.json";
  const undo = windowsChoiceGuidance("declined", project, file);
  assert.ok(undo.endsWith("irontrellis-hook choose --reset --dir " + target + "\n"));
  const commands = windowsChoiceGuidance("use-hook", project, file).split("\n").filter(line => line.startsWith("  "));
  assert.deepEqual(commands, [
    "  irontrellis-hook init --agent claude-code --dir " + target,
    "  irontrellis-hook install claude-code --dir " + target + " --dry-run",
  ]);
});

test("choose 2 names, in one line, the init command that sets the connector's name, and init takes it", () => {
  const line = windowsConnectorGuidance(project), command = "irontrellis-hook init --agent claude-code --dir " + target + " --connector-name <name>";
  assert.equal(line, "choose 2 cannot set the connector's name. For a project that is not set up yet, run in PowerShell: " + command);
  assert.equal(configurationProblem(parse(["init", "--agent", "claude-code", "--dir", project, "--connector-name", "desk-1"])), undefined);
  assert.equal(configurationProblem(parse(["choose", "2", "--connector-name", "desk-1"])), "unknown option --connector-name", "choose 2 has no such option");
});

test("Claude Code status text distinguishes Windows plugin support from configuration", () => {
  const view = { state: "plugin", pluginEnabled: true, hooksDisabled: false, hooksSwitch: { state: "on" } };
  const windows = statusLine(view, undefined, "win32");
  assert.match(windows, /direct hook unverified/);
  assert.match(windows, /plugin is unsupported on Windows/);
  assert.doesNotMatch(windows, /\bguarded\b/);
  assert.equal(statusLine({ ...view, pluginEnabled: false }, undefined, "win32"), windows);
  assert.equal(statusLine(view), statusLine(view, undefined, process.platform));
  assert.equal(statusLine(view, undefined, "darwin"), "IronTrellis: guarded (plugin route)");
  assert.equal(statusLine({ ...view, state: "hook", pluginEnabled: false }, true, "win32"), "IronTrellis: guarded (hook route)");
});

test("Windows status preserves the operator's disabled-hooks setting", () => {
  const view = { state: "plugin", pluginEnabled: true, hooksDisabled: true, hooksSwitch: { state: "off" } };
  assert.match(statusLine(view, undefined, "win32"), /disableAllHooks is on/);
});

// choose runs on Windows only. The platform is set before the modules load; the paths stay those of this computer.
test("choose refuses a --dir that CLAUDE_PROJECT_DIR contradicts", (t) => {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-choose-")), a = join(root, "a"), b = join(root, "b");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(a); mkdirSync(b);
  const asWindows = 'Object.defineProperty(process, "platform", { value: "win32" });';
  const winPreload = new URL("data:text/javascript," + encodeURIComponent(asWindows)).href;
  const script = "import { main } from " + JSON.stringify(new URL("../dist/cli.js", import.meta.url).href) + ";" +
    "process.exitCode = await main(JSON.parse(process.env.ARGV), { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: JSON.parse(process.env.GIVEN), cwd: process.cwd() });";
  const run = (project, ...argv) => {
    const r = spawnSync(process.execPath, ["--import", winPreload, "--input-type=module", "-e", script], { cwd: root, encoding: "utf8", timeout: 60_000,
      env: withTestCondition({ HOME: root, USERPROFILE: root, IRONTRELLIS_HOME: join(root, "state"), TMPDIR: root, TEMP: root, TMP: root, ARGV: JSON.stringify(argv), GIVEN: JSON.stringify({ HOME: root, IRONTRELLIS_HOME: join(root, "state"), ...(project === undefined ? {} : { CLAUDE_PROJECT_DIR: project }) }) }) });
    assert.ifError(r.error);
    return r;
  };
  for (const choice of ["--status", "--reset", "--decline"]) {
    const r = run(a, "choose", choice, "--dir", b);
    assert.equal(r.status, 1, r.stdout);
    assert.ok(r.stderr.includes("--dir names " + b + ", but CLAUDE_PROJECT_DIR names " + a + ". No choice was changed."), r.stderr);
    assert.equal(r.stdout, "");
  }
  for (const project of [undefined, b]) assert.match(run(project, "choose", "--status", "--dir", b).stdout, new RegExp("project: " + b.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")));
  assert.match(run(a, "choose", "--status").stdout, /project: .*a\n/);
});
