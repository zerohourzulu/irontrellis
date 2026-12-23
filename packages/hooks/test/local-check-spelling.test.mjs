import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../dist/config.js";
import { admitSession, decideTool, openOwner } from "../dist/hook.js";
import { protocolFor } from "../dist/protocols/index.js";
import { boundCheckoutAccount } from "./support/mac-account.mjs";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const platforms = { skip: !["darwin", "linux"].includes(process.platform) && "Local project spelling applies on macOS and Linux." };

function prepare(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-c-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "Example"), alternate = join(root, "example");
  const env = withTestCondition({ HOME: join(root, "home"), IRONTRELLIS_HOME: join(root, "state"), TMPDIR: root });
  for (const path of [project, env.HOME, env.IRONTRELLIS_HOME]) mkdirSync(path, { mode: 0o700 });
  const run = (args, vars = env) => spawnSync(process.execPath, [bin, ...args], { cwd: root, env: vars, encoding: "utf8" });
  const init = run(["init", "--agent", "claude-code", "--dir", project, "--allow", "write-file", "--json"]);
  assert.equal(init.status, 0, init.stderr);
  const input = { file_path: join(project, "example.txt") };
  const same = statSync(alternate, { throwIfNoEntry: false }) !== undefined && realpathSync.native(alternate) === project;
  return { env, project, alternate, same, input, run };
}

test("check reports the physical project for alternate capitalization and keeps the same verdict", { skip: platforms.skip || UNSEAMED_START_SKIP }, t => {
  const { env, project, alternate, same, input, run } = prepare(t);
  const args = ["check", "claude-code", "Write", "--input", JSON.stringify(input), "--dir"];
  const physical = run([...args, project, "--json"]);
  assert.equal(physical.status, 0, physical.stderr);
  assert.equal(physical.stderr, "");
  assert.equal(JSON.parse(physical.stdout).verdict, "defer");
  if (!same) return t.diagnostic("Verified the physical path. Alternate capitalization requires a case-insensitive volume.");
  const notice = `checked as ${project}\n`;
  for (const result of [
    run([...args, alternate, "--json"]),
    run([...args, project, "--json"], { ...env, IRONTRELLIS_HOOK_CONFIG: join(alternate, "irontrellis-hook.json") }),
  ]) {
    assert.equal(result.stderr, notice);
    assert.equal(result.status, physical.status);
    assert.equal(result.stdout, physical.stdout);
  }
  const human = run([...args, alternate]);
  assert.equal(human.stderr, notice);
  assert.equal(human.status, physical.status);
  assert.match(human.stdout, /^DEFER  /);
});

test("the hook still decides with the host's alternate-case project spelling", platforms, async t => {
  const { env, project, alternate, same, input } = prepare(t);
  if (!same) return t.skip("Alternate capitalization requires a case-insensitive volume.");
  // MR-586 C. decideTool runs in THIS process, and its protective check asks the account reader for the account guard
  // directory (src/protect.ts:291-294 observedTargets); with no account home bound it refuses every call first
  // (UNCHECKABLE_INPUT, "the account guard directory cannot be determined"), so the grant decision this row is about was
  // never reached. macOS: bind this process's private checkout account home, once, as resume.test.mjs and
  // tripwire.test.mjs do. Linux binds none (MR-570 (ii)); a real Linux run skips above (a case-sensitive volume).
  boundCheckoutAccount();
  const config = loadConfig(env, alternate);
  assert.equal(config.project, alternate);
  const owner = openOwner(config, Date.now);
  const session = "local-spelling";
  const admission = await admitSession(owner, config, session, Date.now());
  assert.equal(admission.refused, undefined);
  const event = protocolFor("claude-code").parse("PreToolUse", {
    session_id: session, cwd: alternate, tool_name: "Write", tool_input: input,
  });
  assert.equal(event.kind, "tool");
  const result = decideTool(owner, config, event, Date.now(), { env });
  assert.equal(result.verdict, "deny");
  assert.equal(result.refusal.code, "RESOURCE_NOT_ALLOWED");
  assert.equal(result.refusal.resource, `repo:${alternate}`);
  assert.notEqual(result.refusal.resource, `repo:${project}`);
});
