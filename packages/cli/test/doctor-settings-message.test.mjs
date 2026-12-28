import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { directSettingsFinding } from "../src/hook-approvals.ts";

const row = { number: 4, host: "codex", route: "hook", scope: "project" };
const label = "Account entry 4 (codex, hook, project)";

test("doctor identifies the recorded settings check with a fixed description", () => {
  for (const [step, description] of [
    ["path", "checking the recorded settings path"],
    ["project", "checking the project directory"],
    ["lookup", "locating the settings file"],
    ["read", "reading the settings file"],
    ["handlers", "comparing the handlers"],
  ]) {
    assert.deepEqual(directSettingsFinding(row, step), {
      area: "hooks", level: "WARN", code: "HOOKS_ACCOUNT_UNVERIFIED",
      message: label + " could not be verified against the recorded host settings. Verification stopped while " + description + ".",
      fix: "Upgrading means reinstalling. Preview irontrellis-hook install in your own terminal with the intended scope.",
    });
  }
});

test("doctor keeps the separate missing handler warning and remedy", () => {
  assert.deepEqual(directSettingsFinding(row, "missing"), {
    area: "hooks", level: "WARN", code: "HOOKS_NOT_INSTALLED",
    message: label + " has no matching hook in the recorded settings.",
    fix: "Review the recorded installation and host settings in your own terminal.",
  });
});
