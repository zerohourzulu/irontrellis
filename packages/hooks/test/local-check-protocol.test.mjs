import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const notice = "Local check for codex uses a configuration that names claude-code. Review --dir and IRONTRELLIS_HOOK_CONFIG.\n";

function local(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-local-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), project = join(root, "project"), start = join(root, "start");
  for (const p of [home, project, start]) mkdirSync(p, { mode: 0o700 });
  const env = withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: join(root, "state"), TMPDIR: root, TEMP: root, TMP: root });
  function run(args, override) {
    const child = spawnSync(process.execPath, [bin, ...args], {
      cwd: root, env: override ? { ...env, IRONTRELLIS_HOOK_CONFIG: override } : env, encoding: "utf8",
    });
    assert.ifError(child.error);
    assert.equal(child.signal, null);
    return child;
  }
  const init = run(["init", "--dir", project, "--agent", "claude-code", "--agent-id", "local-editor", "--json"]);
  assert.equal(init.status, 0);
  const { history, configFile } = JSON.parse(init.stdout);
  const before = readFileSync(history);
  return { project, start, configFile, run, unchanged: () => assert.deepEqual(readFileSync(history), before) };
}

test("check identifies the selected host and keeps the JSON decision and exit code", { skip: UNSEAMED_START_SKIP }, t => {
  const { project, run, unchanged } = local(t);
  const args = ["Write", "--dir", project, "--json"];
  const same = run(["check", "claude-code", ...args]);
  assert.equal(same.status, 2);
  assert.equal(JSON.parse(same.stdout).verdict, "deny");
  assert.equal(same.stderr, "");
  const different = run(["check", "codex", ...args]);
  assert.equal(different.status, 2);
  assert.equal(different.stdout, same.stdout);
  assert.equal(different.stderr, notice);
  unchanged();
});

test("check uses the protocol in an explicitly selected configuration, independent of the agent ID", { skip: UNSEAMED_START_SKIP }, t => {
  const { start, configFile, run, unchanged } = local(t);
  const args = ["update_plan", "--dir", start];
  const same = run(["check", "claude-code", ...args], configFile);
  assert.equal(same.status, 0);
  assert.match(same.stdout, /^ASK  /);
  assert.equal(same.stderr, "");
  const different = run(["check", "codex", ...args], configFile);
  assert.equal(different.status, 0);
  assert.equal(different.stdout, same.stdout);
  assert.equal(different.stderr, notice);
  unchanged();
});

test("check accepts a local policy without a protocol and makes no host comparison", { skip: UNSEAMED_START_SKIP }, t => {
  const { project, configFile, run, unchanged } = local(t);
  const { protocol, ...policy } = JSON.parse(readFileSync(configFile, "utf8"));
  assert.equal(protocol, "claude-code");
  const generic = join(project, "generic.json");
  writeFileSync(generic, JSON.stringify(policy), { flag: "wx" });
  const result = run(["check", "codex", "update_plan", "--dir", project, "--json"], generic);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).verdict, "ask");
  assert.equal(result.stderr, "");
  unchanged();
});
