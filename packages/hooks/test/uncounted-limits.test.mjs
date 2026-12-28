// An allowed tool call is not recorded, so a limit on the number of calls is never used up through the hook: the session
// start names such limits to the operator, not to the model. A tool call carries no amount: a grant with an amount limit
// refuses it, and a budget counts it as 0.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { commitTerms, createLocalDomain, createLocalOwner, generateKeyPair, openLocalSimulation, signHashWith } from "@ramex-labs/irontrellis";
import { decideTool, openOwner, PROTOCOLS, runHook, validateConfig } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";

const HOUR = 3_600_000;
const RULES = ["write", "read", "send", "pay"].map((action) => ({ tool: action, action, resource: `doc:${action}` }));
const budget = (id, actions, caps) => ({ budgetId: id, subjects: { actorIds: null, roleIds: null, actions, resources: null }, metric: null, period: { kind: "NONE" }, amountCap: null, countCap: null, perOperationCap: null, notBefore: null, expiresAt: null, ...caps });
async function setup() {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "uncounted-"))));
  const dir = join(root, "h"), project = join(root, "app"); for (const d of [dir, project]) mkdirSync(d, { mode: 0o700 });
  const clock = { at: Date.now() }, history = join(dir, "history.jsonl"), domain = createLocalDomain();
  const owner = await createLocalOwner({ historyFile: history, domain, owner: "ops", controller: "operator", now: () => clock.at, witness: false });
  await owner.createAgent({ id: "bot" }); await owner.createAgent({ id: "other" });
  const config = validateConfig({ version: "irontrellis-hook-config/1", history, owner: "ops", controller: "operator", domain, agentId: "bot", roleId: "worker", protocol: "claude-code", policy: { sideEffecting: RULES, readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const grant = (id, action, more = {}) => owner.grant({ id, to: "bot", actions: [action], resources: [`doc:${action}`], expiresAt: clock.at + HOUR, ...more });
  const decide = (tool) => decideTool(owner, config, { kind: "tool", sessionId: "s", toolName: tool, toolInput: {}, cwd: project, canAsk: true }, clock.at, { checkSession: false, protection: null });
  /** Recorded calls of the same agent, as the gateway or a job makes them. */
  const recorder = async () => {
    const key = generateKeyPair("ed25519", "key:bot"), at = { role: "worker", tenure: "tenure:1" };
    await owner.createRole({ id: at.role }); await owner.appoint({ agent: "bot", ...at, number: 1 });
    await owner.admitRuntime({ session: "session:1", agent: "bot", epoch: 1, key: "key:bot", credential: key.credential, expiresAt: clock.at + HOUR });
    const jobs = openLocalSimulation({ historyFile: history, domain, owner: "ops", controller: "operator", now: () => clock.at, witness: false, session: "session:1", signHash: signHashWith(key) });
    return (action, amount) => jobs.run({ id: "job:" + action, action, resource: `doc:${action}`, ...at, amount, termsCommitment: commitTerms({ subject: action }) });
  };
  return { owner, config, clock, grant, decide, recorder };
}
const { ownerUncountedLimits } = await import("@ramex-labs/irontrellis/internal-operator");
const named = ({ owner, config, clock }) => ownerUncountedLimits(owner, config.agentId, new Set(config.policy.sideEffecting.map((r) => r.action)), clock.at);
const COUNT = "The hook doesn't count calls, so these limits count no hook call: ", AMOUNT = (id) => `The amount cap of budget ${id} counts no hook call: a tool call carries no amount.`;

test("a grant good for one call and a count budget of one allow every call through the hook, and both are named", async () => {
  const s = await setup();
  await s.grant("grant:once", "write", { maxTransactions: 1 });
  await s.owner.declareBudget(budget("budget:one", ["write"], { countCap: 1 }));
  assert.deepEqual([1, 2, 3].map(() => s.decide("write").verdict), ["defer", "defer", "defer"]);
  assert.deepEqual(named(s), [COUNT + "grant grant:once (max transactions 1), budget budget:one (count 1)."]);
  await s.owner.revoke("grant:once"); await s.owner.closeBudget({ budgetId: "budget:one" });
  assert.deepEqual(named(s), [], "withdrawn and closed: silent");
  s.owner.close();
});

test("only a live limit that reaches the hook's agent for an action of its policy is named", async () => {
  const s = await setup();
  await s.grant("grant:plain", "write");
  await s.grant("grant:elsewhere", "deploy", { maxTransactions: 1 });
  await s.owner.grant({ id: "grant:other", to: "other", actions: ["write"], resources: ["doc:write"], expiresAt: s.clock.at + HOUR, maxTransactions: 1 });
  await s.owner.prohibit({ id: "ban:1", actions: ["read"], resources: ["doc:read"], global: true });
  assert.deepEqual(named(s), []);
  await s.grant("grant:short", "read", { maxTransactions: 2, expiresAt: s.clock.at + 1000 });
  assert.deepEqual(named(s), [COUNT + "grant grant:short (max transactions 2)."]);
  s.clock.at += 2000;
  assert.deepEqual(named(s), [], "ended: silent");
  s.owner.close();
});

test("a count that recorded calls have used up refuses a hook call; a used-up amount doesn't", async () => {
  const s = await setup();
  for (const action of ["write", "read", "send"]) await s.grant("grant:" + action, action, action === "send" ? { maxTransactions: 1 } : {});
  await s.owner.declareBudget(budget("budget:count", ["write"], { countCap: 1 }));
  await s.owner.declareBudget(budget("budget:sum", ["read"], { amountCap: "5" }));
  assert.deepEqual(["write", "read", "send"].map((a) => s.decide(a).verdict), ["defer", "defer", "defer"]);
  const record = await s.recorder();
  for (const action of ["write", "read", "send"]) assert.equal((await record(action, 5n)).status, "SIMULATION_RESULT", action);
  assert.equal(s.decide("write").verdict, "deny"); assert.match(s.decide("write").reason, /BUDGET_COUNT_EXCEEDED|count/i);
  assert.equal(s.decide("read").verdict, "defer", "0 more fits into a used-up amount");
  assert.equal(s.decide("send").verdict, "deny", "a used-up grant");
  s.owner.close();
});

test("a grant with an amount limit never allows a tool call; a budget's amount limits stop none, and are named", async () => {
  const s = await setup();
  await s.grant("grant:each", "write", { maxAmount: 5n });
  await s.grant("grant:total", "read", { maxCumulativeAmount: 5n });
  await s.grant("grant:send", "send"); await s.owner.declareBudget(budget("budget:sum", ["send"], { amountCap: "5" }));
  await s.grant("grant:pay", "pay"); await s.owner.declareBudget(budget("budget:each", ["pay"], { perOperationCap: "5" }));
  for (const tool of ["write", "read"]) { const d = s.decide(tool); assert.equal(d.verdict, "deny", tool); assert.match(d.reason, /AMOUNT_REQUIRED/, tool); }
  for (const tool of ["send", "pay"]) assert.equal(s.decide(tool).verdict, "defer", tool);
  assert.deepEqual([...named(s)].sort(), [AMOUNT("budget:each"), AMOUNT("budget:sum")]);
  s.owner.close();
});

test("the session start tells the operator, not the model, and is silent without such a limit", async () => {
  for (const limited of [true, false]) {
    const s = await setup();
    await s.grant("grant:once", "write", limited ? { maxTransactions: 1 } : {});
    s.owner.close();
    const { writeFileSync } = await import("node:fs");
    const project = s.config.project, { path: _path, project: _project, ...raw } = s.config;
    writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify({ version: "irontrellis-hook-config/1", ...raw }), { mode: 0o600 });
    const home = join(project, "..", "home"); mkdirSync(home, { mode: 0o700 });
    let owner;
    const reply = await runHook(PROTOCOLS["claude-code"], "SessionStart", { hook_event_name: "SessionStart", session_id: "u-1", cwd: project, source: "startup", permission_mode: "default" }, {
      env: { HOME: home, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: join(home, "state"), NO_COLOR: "1" }, cwd: project, now: Date.now,
      ownerFor: (c, clock) => (owner = openOwner(c, clock)),
    });
    owner?.close();
    assert.equal(reply.exitCode, 0, reply.stderr);
    const out = JSON.parse(reply.stdout), line = /IronTrellis: The hook doesn't count calls, .*grant grant:once \(max transactions 1\)\. To limit the number of calls, use the gateway/;
    assert.match(out.hookSpecificOutput.additionalContext, /opens with/, "admitted");
    assert.doesNotMatch(out.hookSpecificOutput.additionalContext, /doesn't count calls/, "not for the model");
    if (limited) { assert.match(out.systemMessage, line); assert.match(reply.stderr, line); }
    else assert.doesNotMatch(reply.stdout + reply.stderr, /count calls/);
  }
});
