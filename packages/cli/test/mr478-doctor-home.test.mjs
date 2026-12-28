// MR-478 item 2 (named for Astra): doctor's view of Claude Code (doctor.ts claudeRoutes) reads the user's Claude Code folder
// under the home Claude Code itself uses: on win32 USERPROFILE (os.homedir()), elsewhere HOME (os.homedir()). Red at 62a18e8c:
// HOME alone, normally unset on Windows, so ".claude/settings.json" was read RELATIVE to the working directory: a plugin
// enabled in %USERPROFILE%\.claude was not seen, and from the project folder the project's own file was read twice.
// "win32" here is process.platform defined for the call (claudeRoutes reads it at call time); HOME is removed for the call.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as doctor from "../dist/doctor.js";

async function asWindowsWithoutHome(fn) {
  const platform = Object.getOwnPropertyDescriptor(process, "platform"), home = process.env.HOME, cwd = process.cwd();
  Object.defineProperty(process, "platform", { ...platform, value: "win32" });
  delete process.env.HOME;
  try { return await fn(); } finally { Object.defineProperty(process, "platform", platform); if (home !== undefined) process.env.HOME = home; process.chdir(cwd); }
}
function tree(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "itmr478-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const profile = join(root, "profile"), project = join(root, "project");
  mkdirSync(join(profile, ".claude"), { recursive: true }); mkdirSync(join(project, ".claude"), { recursive: true });
  return { root, profile, project };
}

test("MR-478 doctor claudeRoutes on win32 with HOME unset: the user's folder is %USERPROFILE%\\.claude (a plugin enabled there is seen)", async (t) => {
  const { profile, project } = tree(t);
  writeFileSync(join(profile, ".claude", "settings.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } }));
  const r = await asWindowsWithoutHome(() => doctor.claudeRoutes(project, { USERPROFILE: profile }));
  assert.equal(r.plugin, true, "the plugin enabled in %USERPROFILE%\\.claude is seen: " + JSON.stringify(r));
});

test("MR-478 doctor claudeRoutes on win32 with HOME unset, run from the project folder: the project's own settings are read once", async (t) => {
  const { profile, project } = tree(t);
  writeFileSync(join(project, ".claude", "settings.json"), JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code PreToolUse" }] }] } }));
  const r = await asWindowsWithoutHome(() => { process.chdir(project); return doctor.claudeRoutes(project, { USERPROFILE: profile }); });
  assert.equal(r.unrecognized.length, 1, "the project's look-alike entry is listed once, not once as the user's file and once as the project's: " + JSON.stringify(r.unrecognized));
});

test("MR-478 doctor claudeRoutes POSIX contrast: HOME names the user's folder, as before", { skip: process.platform === "win32" ? "POSIX" : false }, (t) => {
  const { profile, project } = tree(t);
  writeFileSync(join(profile, ".claude", "settings.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } }));
  assert.equal(doctor.claudeRoutes(project, { HOME: profile }).plugin, true);
});
