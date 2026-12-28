import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { hookFailure } from "../dist/failure-text.js";
import { validateConfig } from "../dist/config.js";
import { generatedHookId, openOwner } from "../dist/hook.js";
import { protocolFor } from "../dist/protocols/index.js";
import { init } from "../dist/setup.js";
import { hookHeapRaisePlan } from "../dist/start-plan.js";

const instant = 1800000000000;
const sha = name => createHash("sha256").update(name, "utf8").digest("hex");

function options(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-id-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stateHome = join(root, "state"), project = join(root, "app");
  for (const dir of [stateHome, project]) mkdirSync(dir, { mode: 0o700 });
  return {
    protocol: protocolFor("claude-code"), project, history: undefined, stateHome,
    owner: undefined, controller: undefined, agentId: "dev", roleId: "team",
    allow: ["write-file"], expiresAt: instant + 86400000, force: false, acceptSameUserRisk: false, now: () => instant,
  };
}

test("a grant and appointment keep the exact long identities even at the same time", async t => {
  const agentId = "é".repeat(127) + "a", other = "é".repeat(127) + "b";
  const roleId = "界".repeat(85) + "r", otherRole = "界".repeat(85) + "s";
  const opts = { ...options(t), agentId, roleId };
  const result = await init(opts);
  const raw = JSON.parse(readFileSync(result.configFile, "utf8"));
  assert.equal(raw.agentId, agentId);
  assert.equal(raw.roleId, roleId);
  assert.equal(result.grant, `grant-sha256:${sha(agentId)}:${instant}`);
  assert.notEqual(generatedHookId("grant", other, instant), result.grant);
  const owner = openOwner(result.config, opts.now);
  try {
    const [tenure] = owner.handover(agentId).tenures;
    assert.equal(tenure.roleId, roleId);
    assert.equal(tenure.tenureId, `tenure-sha256:${sha(roleId)}:1`);
    assert.notEqual(tenure.tenureId, generatedHookId("tenure", otherRole, 1));
    await owner.createAgent({ id: other });
    const decision = actor => owner.authorize({ actor, action: "write-file", resource: "repo:" + opts.project }, { at: instant }).evidence.decision;
    assert.equal(decision(agentId), "ALLOW");
    assert.equal(decision(other), "DENY");
    assert.deepEqual(owner.handover(other).tenures, []);
    assert.equal(owner.handover(agentId).tenures.some(row => row.roleId === otherRole), false);
  } finally { owner.close(); }
});

test("ordinary grant and tenure IDs keep their exact spelling at both limits", async t => {
  const opts = options(t);
  const result = await init(opts);
  assert.equal(result.grant, "grant:dev:1800000000000");
  const owner = openOwner(result.config, opts.now);
  try { assert.equal(owner.handover("dev").tenures[0].tenureId, "tenure:team:1"); }
  finally { owner.close(); }
  for (const [kind, suffix, last, next] of [
    ["grant", instant, "a".repeat(108), "a".repeat(109)],
    ["grant", instant, "界".repeat(78) + "aa", "界".repeat(79)],
    ["tenure", 1, "r".repeat(119), "r".repeat(120)],
    ["tenure", 1, "界".repeat(82) + "r", "界".repeat(82) + "rr"],
    ["tenure", 10, "r".repeat(118), "r".repeat(119)],
  ]) {
    assert.equal(generatedHookId(kind, last, suffix), `${kind}:${last}:${suffix}`);
    assert.equal(generatedHookId(kind, next, suffix), `${kind}-sha256:${sha(next)}:${suffix}`);
  }
});

test("both generated prefixes are reserved for hook identities before setup", async t => {
  const opts = options(t);
  for (const value of ["grant-sha256:a", "tenure-sha256:b"]) {
    for (const [field, flag] of [["owner", "--owner"], ["controller", "--controller"], ["agentId", "--agent-id"], ["roleId", "--role"]]) {
      const args = ["init", "--dir", opts.project, flag, value];
      assert.equal(hookHeapRaisePlan(args, { IRONTRELLIS_HOME: opts.stateHome }, opts.project), undefined);
      await assert.rejects(init({ ...opts, [field]: value }), /reserved identifier prefix/);
    }
  }
  assert.deepEqual(readdirSync(opts.stateHome), []);
  assert.deepEqual(readdirSync(opts.project), []);
  const result = await init(opts);
  const raw = JSON.parse(readFileSync(result.configFile, "utf8"));
  for (const value of ["grant-sha256:a", "tenure-sha256:b"]) {
    for (const key of ["owner", "controller", "agentId", "roleId", "connector"]) {
      const input = { ...raw, [key]: key === "connector" ? { agentId: value } : value };
      assert.throws(() => validateConfig(input, result.configFile), /reserved identifier prefix/);
    }
  }
});

test("init refuses an invalid action or expiration before writing, with fixed INVALID_INPUT text", async t => {
  for (const change of [{ allow: [""] }, { expiresAt: -1 }]) {
    const input = { ...options(t), ...change };
    await assert.rejects(init(input), error => {
      assert.equal(error.name, "IronTrellisError");
      assert.equal(error.code, "INVALID_INPUT");
      assert.equal(error.message, "INVALID_INPUT");
      assert.equal(error.mayHaveCommitted, false);
      assert.equal(error.detail, undefined);
      assert.deepEqual(hookFailure(error), {
        code: "INVALID_INPUT", message: "A hook argument is invalid.",
        nextStep: "Check the identifiers and times you supplied, then try again.", effect: "none",
      });
      return true;
    });
    assert.deepEqual(readdirSync(input.project), []);
    assert.deepEqual(readdirSync(input.stateHome), []);
  }
});
