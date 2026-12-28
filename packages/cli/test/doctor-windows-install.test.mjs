import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { windowsHookSettingsFindings } from "../dist/doctor.js";

const summary = rows => rows.map(r => [r.area, r.level, r.code]);
const installed = ["hooks", "OK", "HOOKS_INSTALLED"];
const missing = ["hooks", "WARN", "HOOKS_NOT_INSTALLED"];
const both = ["hooks", "WARN", "HOOKS_INSTALLED_TWICE"];

test("Windows plugin alone gives the direct Claude Code preview", () => {
  const rows = windowsHookSettingsFindings([], true, false);
  assert.deepEqual(summary(rows), [missing]);
  assert.match(rows[0].message, /unsupported on Windows/);
  assert.match(rows[0].fix, /Disable the IronTrellis plugin/);
  assert.match(rows[0].fix, /irontrellis-hook install claude-code --dir '<project>' --dry-run/);
  assert.match(rows[0].fix, /After review, replace --dry-run with --write/);
});

test("Windows plugin with incomplete Claude Code entries preserves the other hosts", () => {
  const hosts = Object.freeze(["Claude Code", "Codex", "Cursor"]);
  const rows = windowsHookSettingsFindings(hosts, true, false);
  assert.deepEqual(summary(rows), [installed, missing]);
  assert.match(rows[0].message, /Codex, Cursor/);
  assert.doesNotMatch(rows[0].message, /Claude Code/);
  assert.match(rows[1].message, /all four direct Claude Code hook entries/);
  assert.deepEqual(summary(windowsHookSettingsFindings(["Claude Code"], true, false)), [missing]);
});

test("Windows plugin with four direct entries recommends keeping the direct hook", () => {
  const rows = windowsHookSettingsFindings(["Claude Code"], true, true);
  assert.deepEqual(summary(rows), [installed, both]);
  assert.match(rows[1].message, /unsupported on Windows/);
  assert.match(rows[1].fix, /Disable the IronTrellis plugin/);
  assert.match(rows[1].fix, /Keep the direct hook/);
  assert.doesNotMatch(rows[1].fix, /remove|pin-runtime|--write/);
});

test("Windows direct settings and an unconfigured project keep their diagnostic codes", () => {
  const rows = windowsHookSettingsFindings(["Claude Code"], false, true);
  assert.deepEqual(summary(rows), [installed]);
  assert.match(rows[0].message, /Check host activation separately/);
  assert.equal(rows[0].fix, null);
  const empty = windowsHookSettingsFindings([], false, false);
  assert.deepEqual(summary(empty), [missing]);
  assert.match(empty[0].fix, /claude-code, codex or cursor/);
  assert.match(empty[0].fix, /install <agent> --dir '<project>' --dry-run/);
  assert.doesNotMatch(empty[0].fix, /plugin|--scope/);
});
