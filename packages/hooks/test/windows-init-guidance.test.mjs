import assert from "node:assert/strict";
import test from "node:test";
import { PassThrough } from "node:stream";
import { main, windowsChoiceGuidance, windowsInitGuidance } from "../dist/cli.js";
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
    assert.ok(pluginShellWarning({}, project).endsWith("(irontrellis-hook install claude-code --write --dir " + target + ")"));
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
