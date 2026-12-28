import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { SEAMS_LIVE } from "#test-seams";
import { accountLaunchForm } from "../src/guard-entry.ts";

const posix = process.platform === "darwin" || process.platform === "linux";

test("seamed checkout supplies only startup inputs for recognized events", { skip: !posix }, () => {
  assert.equal(SEAMS_LIVE, true);
  const direct = Object.freeze(["claude-code", "SessionStart"]);
  const plugin = Object.freeze(["plugin", ...direct]);
  const user = Object.freeze(["codex", "SessionStart", "--entry=1.user"]);
  assert.deepEqual(accountLaunchForm(direct), {
    host: "claude-code", event: "SessionStart", route: "hook", argument: "--entry=1.project", token: "1.project", tool: false,
  });
  assert.deepEqual(accountLaunchForm(plugin), {
    host: "claude-code", event: "SessionStart", route: "plugin", argument: "--entry=plugin.v1", token: "plugin.v1", tool: false,
  });
  assert.equal(accountLaunchForm(user)?.token, "1.user");
  assert.equal(accountLaunchForm(["cursor", "preToolUse"])?.tool, true);
  assert.equal(accountLaunchForm(["cursor", "SessionStart"]), undefined);
});
