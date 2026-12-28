/**
 * The owner's unappointment stands. A session start appoints an agent that never held its role; it does not appoint again an
 * agent whose last tenure the owner ended. It is then refused with its own code, and calls stay refused until the owner
 * appoints the agent.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { ensureAgent, init, openOwner, PROTOCOLS, runHook, validateConfig } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount(); // macOS: the account location that the protective rules need

test("a session start after the owner's unappointment is refused with the next step, writes nothing and admits no session; after the owner's appointment a session starts again", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-unappointed-"))));
  const project = join(root, "app"), stateHome = join(root, "state"), home = join(root, "home");
  for (const dir of [project, stateHome, home]) mkdirSync(dir, { mode: 0o700 });
  const protocol = PROTOCOLS["claude-code"], now = Date.now;
  const env = { HOME: home, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: stateHome, NO_COLOR: "1" };
  const previous = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = stateHome;
  try {
    const { config } = await init({ protocol, project, stateHome, allow: ["run-shell"], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: true, now });
    const event = (name, session_id, payload) => runHook(protocol, name, { session_id, cwd: project, permission_mode: "default", hook_event_name: name, ...payload }, { env, cwd: project, now, protectEnv: env });
    const start = (id) => event("SessionStart", id, { source: "startup" });
    const call = (id) => event("PreToolUse", id, { tool_name: "Bash", tool_input: { command: "npm test" }, tool_use_id: "toolu_" + id });
    const asOwner = async (act) => { const owner = openOwner(config, now); try { return await act(owner); } finally { owner.close(); } };
    const appointments = () => asOwner((owner) => owner.exportHistory().filter((e) => e.type === "AGENT_APPOINTED").length);
    const count = () => asOwner((owner) => owner.exportHistory().length);

    assert.equal((await start("one")).exitCode, 0);
    assert.equal((await call("one")).exitCode, 0, "the granted call goes on");
    assert.equal((await event("SessionEnd", "one", { reason: "exit" })).exitCode, 0);
    await asOwner((owner) => owner.unappoint({ agent: "claude-code", role: "role:coding-agent", tenure: "tenure:role:coding-agent:1" }));

    const before = await count();
    for (const id of ["two", "two", "three"]) {
      const refused = await start(id);
      assert.notEqual(refused.exitCode, 0, "the start is refused");
      assert.match(refused.stderr, /the owner ended this agent's appointment \(claude-code, role:coding-agent\); ask the owner/);
      assert.doesNotMatch(refused.stderr + refused.stdout, /irontrellis(-hook)? [a-z]|--[a-z]/, "the agent can read it: it names no command");
      assert.match(refused.stderr, /\[HOOK_AGENT_UNAPPOINTED\] \(history: "[^"]+"\) Nothing was changed\. Next: /);
    }
    assert.equal(await count(), before, "nothing was written");
    const denied = await call("two");
    assert.equal(denied.exitCode, 2);
    assert.match(denied.stderr, /SESSION_NOT_FOUND/);

    await asOwner((owner) => owner.appoint({ agent: "claude-code", role: "role:coding-agent", tenure: "tenure:again", number: 2 }));
    assert.equal((await start("four")).exitCode, 0);
    assert.equal((await call("four")).exitCode, 0);
    assert.equal(await appointments(), 2, "the hook's first and the owner's; none more");
  } finally {
    if (previous === undefined) delete process.env.IRONTRELLIS_HOME;
    else process.env.IRONTRELLIS_HOME = previous;
  }
});

test("a session start still appoints an agent that never held the role, and otherwise refuses only what the history refuses", async (t) => {
  const project = async () => {
    const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-unappointed-")));
    const history = join(dir, "history.jsonl"), domain = createLocalDomain();
    const owner = await createLocalOwner({ historyFile: history, domain, owner: "ops", controller: "operator", now: Date.now, witness: false });
    t.after(() => owner.close());
    const config = validateConfig({ history, owner: "ops", controller: "operator", domain, agentId: "bot", roleId: "worker", protocol: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(dir, "irontrellis-hook.json"));
    const tenures = () => owner.exportHistory().filter((e) => e.type === "AGENT_APPOINTED").map((e) => [e.data.agentId, e.data.tenureNumber]);
    return { owner, config, tenures };
  };
  { // A new history; then the same start again.
    const { owner, config, tenures } = await project();
    await ensureAgent(owner, config, true);
    assert.deepEqual(await ensureAgent(owner, config, true), []);
    assert.deepEqual(tenures(), [["bot", 1]]);
  }
  { // A first start that stopped after the role, before the appointment.
    const { owner, config, tenures } = await project();
    await owner.createAgent({ id: "bot" });
    await owner.createRole({ id: "worker" });
    await ensureAgent(owner, config, true);
    assert.deepEqual(tenures(), [["bot", 1]]);
  }
  { // Another agent was unappointed from the role; this one never held it.
    const { owner, config, tenures } = await project();
    await owner.createAgent({ id: "other" });
    await owner.createRole({ id: "worker" });
    await owner.appoint({ agent: "other", role: "worker", tenure: "t:1", number: 1 });
    await owner.unappoint({ agent: "other", role: "worker", tenure: "t:1" });
    await ensureAgent(owner, config, true);
    assert.deepEqual(tenures(), [["other", 1], ["bot", 2]]);
    // Unappointed, although another agent held the role and was unappointed after it.
    await owner.unappoint({ agent: "bot", role: "worker", tenure: "tenure:worker:2" });
    await owner.appoint({ agent: "other", role: "worker", tenure: "t:3", number: 3 });
    await assert.rejects(ensureAgent(owner, config, true), { code: "HOOK_REFUSED", message: /the role worker is held by other, so bot is not appointed to it; ask the owner$/ });
    await owner.unappoint({ agent: "other", role: "worker", tenure: "t:3" });
    await assert.rejects(ensureAgent(owner, config, true), { code: "HOOK_AGENT_UNAPPOINTED", message: "the owner ended this agent's appointment (bot, worker); ask the owner" });
    assert.equal(tenures().length, 3);
  }
  { // A role that went to a successor: the history refuses the terminated agent, as before; the successor starts, until it is unappointed.
    const { owner, config, tenures } = await project();
    await ensureAgent(owner, config, true);
    await owner.createAgent({ id: "next" });
    await owner.declareSuccession({ id: "rule", from: "bot", to: "next", role: "worker" });
    await owner.succeed({ id: "h", rule: "rule", fromAgent: "bot", fromTenure: "tenure:worker:1", toAgent: "next", toTenure: "t:2", role: "worker", number: 2 });
    await assert.rejects(ensureAgent(owner, config, true), { code: "HOOK_REFUSED", message: /the role worker is held by next/ });
    const successor = { ...config, agentId: "next" };
    assert.deepEqual(await ensureAgent(owner, successor, true), []);
    await owner.unappoint({ agent: "next", role: "worker", tenure: "t:2" });
    await assert.rejects(ensureAgent(owner, successor, true), { code: "HOOK_AGENT_UNAPPOINTED" });
    await assert.rejects(ensureAgent(owner, config, true), { code: "TRANSITION_REJECTED" });
    assert.equal(tenures().length, 1);
  }
});

test("init for a second agent whose role the first one holds is refused with the reason and records nothing; with a role of its own it is prepared", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-held-role-"))));
  const project = join(root, "app"), stateHome = join(root, "state");
  for (const dir of [project, stateHome]) mkdirSync(dir, { mode: 0o700 });
  const prepare = (host, more = {}) => init({ protocol: PROTOCOLS[host], project, stateHome, allow: [], expiresAt: undefined, force: true, acceptSameUserRisk: false, now: Date.now, ...more });
  const { config } = await prepare("claude-code");
  const history = readFileSync(config.history), policy = readFileSync(config.path);
  for (const _ of [1, 2]) await assert.rejects(prepare("codex"), { code: "HOOK_REFUSED", message: /the role role:coding-agent is held by claude-code, so codex is not appointed to it; .*--role role:<name>/ });
  assert.deepEqual(readFileSync(config.history), history, "the history has the same bytes, so the same head");
  assert.deepEqual(readFileSync(config.path), policy, "the project's configuration is the same");
  assert.equal((await prepare("codex", { roleId: "role:codex" })).config.agentId, "codex");
});
