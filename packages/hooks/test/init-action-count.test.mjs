import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { protocolFor } from "../dist/protocols/index.js";
import { init } from "../dist/setup.js";
import { hookHeapRaisePlan } from "../dist/start-plan.js";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const actions = Array.from({ length: 33 }, (_, i) => i ? "project-operation-" + i : "write-file");

function fixture(t, allow) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-act-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), state = join(root, "state"), project = join(root, "app");
  for (const dir of [home, state, project]) mkdirSync(dir, { mode: 0o700 });
  const env = withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, TMPDIR: root, TEMP: root, TMP: root });
  const args = ["init", "--agent", "claude-code", "--dir", project, "--allow", allow.join(","), "--json"];
  const run = () => spawnSync(process.execPath, [bin, ...args], { cwd: root, env, encoding: "utf8" });
  return { project, state, run, plan: hookHeapRaisePlan(args, env, root) };
}

test("init grants the complete set of 32 actions on the selected project", t => {
  const allow = actions.slice(0, 32);
  const { project, run, plan } = fixture(t, allow);
  const result = run();
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.history, plan.historyPath);
  const db = openHistoryStore(report.history, { inspect: true, witness: false });
  try {
    const grant = db.state().authorities.get(report.grant).grant;
    assert.deepEqual(grant.constraints.actions.slice().sort(), allow.slice().sort());
    assert.deepEqual(grant.constraints.resources, ["repo:" + project]);
  } finally { db.close(); }
});

test("init refuses 33 actions before selecting a history or preparing a project", t => {
  const { project, state, run, plan } = fixture(t, actions);
  assert.equal(plan, undefined);
  const result = run();
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /--allow accepts at most 32 actions/);
  assert.deepEqual(readdirSync(state), []);
  assert.deepEqual(readdirSync(project), []);
});

test("direct setup also checks the number of grant actions before writing", async t => {
  const { project, state } = fixture(t, actions);
  await assert.rejects(init({
    protocol: protocolFor("claude-code"), project, history: undefined, stateHome: state,
    owner: undefined, controller: undefined, agentId: undefined, roleId: undefined,
    allow: actions, expiresAt: Date.now() + 86400000, force: false, acceptSameUserRisk: false, now: Date.now,
  }), /--allow accepts at most 32 actions/);
  assert.deepEqual(readdirSync(state), []);
  assert.deepEqual(readdirSync(project), []);
});
