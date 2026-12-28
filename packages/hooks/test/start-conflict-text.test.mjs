// Two sessions started at once: the one that lost has no tool call to retry. Only a new start admits it, so its next step says that.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { IronTrellisError } from "@ramex-labs/irontrellis";
import { init, loadConfigFile, PROTOCOLS, runHook } from "../dist/index.js";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";
import { tracked } from "./support/tmp.mjs";
boundCheckoutAccount();

test("a rollback sends the agent to the operator without a command, and the guide's verify command runs", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "rollback-text-"))));
  const project = join(root, "app"), stateHome = join(root, "state");
  for (const dir of [project, stateHome]) mkdirSync(dir, { mode: 0o700 });
  const protocol = PROTOCOLS["claude-code"], now = Date.now;
  await init({ protocol, project, stateHome, allow: [], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: false, now });
  const env = { HOME: root, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: stateHome, NO_COLOR: "1" };
  const reply = await runHook(protocol, "PreToolUse", { session_id: "s", cwd: project, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "t1" },
    { env, cwd: project, now, route: { kind: "direct" }, ownerFor: () => { throw new IronTrellisError("ROLLBACK_DETECTED", false, "synthetic", { reason: "BEHIND_PIN" }); } });
  assert.equal(reply.exitCode, 2, "still refused");
  assert.equal(reply.stdout, "");
  const text = reply.stderr;
  assert.ok(reply.stderr.includes("Stop the agent and keep the history and its side files unchanged."), text);
  assert.ok(!reply.stderr.includes("--accept-rollback"), text); // the agent reads this, and that flag changes what is trusted
  const heading = /docs\/OPERATOR\.md, "([^"]+)"/.exec(text);
  assert.ok(heading, text);
  const guide = readFileSync(new URL("../../../docs/OPERATOR.md", import.meta.url), "utf8");
  assert.ok(guide.split("\n").some((line) => /^#+ /.test(line) && line.replace(/^#+ /, "") === heading[1]), heading[1]);
  const { history } = loadConfigFile(join(project, "irontrellis-hook.json"));
  const cli = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
  const verified = spawnSync(process.execPath, [cli, "verify", "--history", history], { cwd: root, encoding: "utf8", timeout: 60_000, env: { ...process.env, ...env } });
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
});

test("a session start that met another writer says to start the session again; a tool call keeps its own next step", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "start-conflict-"))));
  const project = join(root, "app"), stateHome = join(root, "state");
  for (const dir of [project, stateHome]) mkdirSync(dir, { mode: 0o700 });
  const protocol = PROTOCOLS["claude-code"], now = Date.now;
  await init({ protocol, project, stateHome, allow: [], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: false, now });
  const env = { HOME: root, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: stateHome, NO_COLOR: "1" };
  const run = (event, payload, code) => runHook(protocol, event, { session_id: "second", cwd: project, permission_mode: "default", hook_event_name: event, ...payload },
    { env, cwd: project, now, route: { kind: "direct" }, ownerFor: () => { throw new IronTrellisError(code, false, "synthetic"); } });
  for (const [code, start, tool] of [
    ["HISTORY_CONFLICT", "Start the session again.", "Retry the tool call."],
    ["STORE_BUSY", "Start the session again once the other writer has finished.", "Retry the tool call once the other writer has finished."],
  ]) {
    const started = await run("SessionStart", { source: "startup" }, code);
    assert.equal(started.exitCode, 1, "a start that failed stays a failure");
    assert.ok(started.stderr.trimEnd().endsWith("Next: " + start), started.stderr);
    const called = await run("PreToolUse", { tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "t1" }, code);
    assert.equal(called.exitCode, 2, "the tool call stays refused");
    assert.equal(called.stdout, "");
    assert.ok(called.stderr.includes("Next: " + tool), called.stderr);
  }
});
