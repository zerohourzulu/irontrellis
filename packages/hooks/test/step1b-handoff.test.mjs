// S14 component check. One real, newly verified owner for this call only. No resident cache, socket,
// shared session, preload or concurrent writers. The gate represents the host delivery boundary.
// This does not establish that the resident guard can find an eligible owner, or that its wire protocol works.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { derivedId, openHistoryStore } from "@ramex-labs/irontrellis";
import { admitSession, init, openOwner, PROTOCOLS, runHook } from "../dist/index.js";
import { setHandOverGate } from "../dist/handover.js";
import { tracked } from "./support/tmp.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

function snapshot(history, home) {
  const digest = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
  const folder = dirname(history), name = basename(history), lines = join(home, "operator-records");
  const files = (dir, filter) => !existsSync(dir) ? [] : readdirSync(dir, { withFileTypes: true })
    .filter((f) => filter(f.name) && f.isFile()).map((f) => [f.name, digest(join(dir, f.name))]).sort();
  return { history: digest(history), refusals: files(folder, (n) => n.startsWith(name + ".refusals.")),
    operator: files(lines, () => true) };
}

test("S14 component: the hook hands off a grants denial before recording it exactly once", { skip: LINUX_ACCOUNT_SKIP }, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "s14-"))));
  const project = join(root, "app"), stateHome = join(root, "state"), home = join(root, "home");
  for (const dir of [project, stateHome, home]) mkdirSync(dir, { mode: 0o700 });
  const protocol = PROTOCOLS["claude-code"], now = Date.now;
  const env = { HOME: home, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: stateHome, NO_COLOR: "1" };
  const previous = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = stateHome;
  try {
    const { config, history } = await init({ protocol, project, stateHome, allow: [], expiresAt: now() + 86_400_000,
      force: false, acceptSameUserRisk: false, now });
    const session = "s14-session", tool = "s14-tool";
    const setup = openOwner(config, now);
    try { assert.equal((await admitSession(setup, config, session, now())).admitted, true); }
    finally { setup.close(); }
    const owner = openOwner(config, now);
    let before;
    try {
      before = snapshot(history, stateHome);
      const payload = { session_id: session, cwd: project, permission_mode: "default", hook_event_name: "PreToolUse",
        tool_name: "mcp__synthetic__create_issue", tool_input: { title: "fixture" }, tool_use_id: tool };
      let opens = 0, handed = 0;
      const reached = Promise.withResolvers(), delivered = Promise.withResolvers();
      setHandOverGate(async (reply, writes) => {
        handed += 1;
        reached.resolve({ reply: { ...reply }, writes });
        await delivered.promise;
      });
      const pending = runHook(protocol, "PreToolUse", payload, { env, cwd: project, now, ownerFor: (c) => {
        opens += 1;
        assert.equal(c.history, history);
        return owner;
      } });
      let observation, result;
      try {
        observation = await Promise.race([reached.promise, pending.then(() => undefined)]);
        assert.ok(observation, "the denial reached the delivery gate");
        assert.equal(observation.writes, true);
        assert.equal(observation.reply.exitCode, 2);
        assert.match(observation.reply.stderr, /IronTrellis · DENY: .+ may not .+head [0-9]+/, "S14: grants denial from a decision at a history head");
        await new Promise((resolve) => setImmediate(resolve));
        assert.deepEqual(snapshot(history, stateHome), before, "no writes while delivery is pending");
      } finally {
        delivered.resolve();
        result = await pending;
      }
      assert.equal(opens, 1);
      assert.equal(handed, 1);
      assert.deepEqual(result, observation.reply);
    } finally { setHandOverGate(undefined); owner.close(); }
    const after = snapshot(history, stateHome);
    assert.notEqual(after.history, before.history);
    assert.deepEqual(after.operator, before.operator);
    assert.equal(existsSync(history + ".refusals.spool"), false);
    const store = openHistoryStore(history, { inspect: true, witness: false });
    try {
      const ids = store.state().events.filter((e) => e.type === "REQUEST_REFUSED").map((e) => e.data.refusalId);
      assert.deepEqual(ids, [derivedId("refusal", config.agentId, "tool:" + session + ":" + tool)]);
    } finally { store.close(); }
  } finally {
    if (previous === undefined) delete process.env.IRONTRELLIS_HOME;
    else process.env.IRONTRELLIS_HOME = previous;
  }
});
