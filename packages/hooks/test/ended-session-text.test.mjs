// A session start can end the earlier session and then fail to admit the new one: ending is allowed at the limit of unwitnessed events,
// admitting is not. The refusal must say what was ended, that no new session exists, and what the owner does.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openHistoryStore, openLocalOwner } from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { init, PROTOCOLS, runHook } from "../dist/index.js";
import { runBounded } from "./support/bounded-child.mjs";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
import { tracked } from "./support/tmp.mjs";
boundCheckoutAccount();

const CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));

test("a start that ended the earlier session and was then refused says both, and its next step works", withLinuxAccountSkip({ timeout: 60_000 }), async (t) => {
  const w = await startFakeWitness({ name: "ended-session" });
  t.after(() => w.close());
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "ended-session-"))));
  const project = join(root, "app"), stateHome = join(root, "state");
  for (const dir of [project, stateHome]) mkdirSync(dir, { mode: 0o700 });
  const protocol = PROTOCOLS["claude-code"], now = Date.now;
  const { config } = await init({ protocol, project, stateHome, allow: [], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: false, now });
  const owner = openLocalOwner({ historyFile: config.history, domain: config.domain, owner: config.owner, controller: config.controller, now });
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { maxUnwitnessedEvents: 1 });
  owner.close();
  const env = { HOME: root, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: stateHome, NO_COLOR: "1" };
  const run = (event, session, payload) => runHook(protocol, event, { session_id: session, cwd: project, permission_mode: "default", hook_event_name: event, ...payload },
    { env, cwd: project, now, route: { kind: "direct" } });
  const events = () => { const store = openHistoryStore(config.history, { inspect: true, witness: false }); try { return store.state().events; } finally { store.close(); } };
  const start = (session) => run("SessionStart", session, { source: "startup" });

  const first = await start("s-1");
  assert.equal(first.exitCode, 0, first.stderr);
  await run("PreToolUse", "s-1", { tool_name: "mcp__a__run", tool_input: { x: 1 }, tool_use_id: "t1" });
  assert.equal(events().at(-1).type, "REQUEST_REFUSED", "a session's event, which reaches the limit");
  assert.equal((await run("SessionEnd", "s-1", { reason: "exit" })).exitCode, 0);
  w.down = true;
  const before = events().length, refused = await start("s-2");
  assert.equal(refused.exitCode, 1, refused.stderr);
  assert.deepEqual(events().slice(before).map((e) => e.type), ["CONTROL_EPOCH_ADVANCED"], "the earlier session was ended; nobody was admitted");
  assert.match(refused.stderr, /\[WITNESS_UNAVAILABLE MAX_UNWITNESSED\]/);
  assert.ok(refused.stderr.includes('The earlier session "session:s-1" was ended, and the history records that. No new session was admitted. ' +
    "Next: Run irontrellis witness sync when a witness is reachable, then start the session again."), refused.stderr);
  assert.ok(!refused.stderr.includes("Nothing was changed"), refused.stderr);

  const again = await start("s-2");
  assert.equal(again.exitCode, 1, again.stderr);
  assert.ok(again.stderr.includes("Nothing was changed."), "the second try ended nothing: " + again.stderr);

  w.down = false;
  const synced = await runBounded(process.execPath, [CLI, "witness", "sync", "--history", config.history], { cwd: root, env: { ...process.env, ...env } });
  assert.equal(synced.code, 0, synced.stdout + synced.stderr);
  const admitted = await start("s-2");
  assert.equal(admitted.exitCode, 0, admitted.stderr);
});
