// TEST ONLY. On Linux a checkout test can bind no account home, so the hook rows of e2e-rollback.test.mjs are named skips there. This
// row checks the same attack on a REAL installation: the product's own "install claude-code --scope project --write", typed on a
// terminal, on a disposable Linux account, and a real witness server. The entry is started the way the host starts it, without the
// test condition. It runs only where the spawn guard's one exception applies (packages/hooks/test/support/spawn-guard.mjs). Everywhere
// else it is a named skip, not a pass. Run script: mr586-linux-run-05.sh, step rollback-installed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { checkpointOf, CLI_BIN, diskHead, historyIdOf, restoreFiles, scratch, snapshotFiles, startWitnessServer, witnessLatest } from "./e2e-harness.mjs";
import { DISPOSABLE_SELECTION, disposableAccount, spawnSync } from "../../hooks/test/support/spawn-guard.mjs";
import { realInstall } from "../../hooks/test/support/step1-real-install.mjs";

const SKIP = disposableAccount() ? false
  : "needs a real installation on a disposable Linux account, selected by " + DISPOSABLE_SELECTION + ". Skipped, not passed";

test("a real installation and a real witness: a tool call allowed before the history is rolled back is refused after it, ROLLBACK_DETECTED (WITNESS_AHEAD), and nothing is written", { skip: SKIP, timeout: 300_000 }, async () => {
  const real = realInstall(), entriesBefore = real.entries().length, space = scratch();
  const base = realpathSync(mkdtempSync(join(real.home, "witness-rollback-")));
  const dir = join(base, "app"), stateHome = join(base, "ith"), project = { agent: "claude-code", dir };
  mkdirSync(dir, { mode: 0o700 });
  const command = (words, env, input = "") => {
    const r = spawnSync(words[0], words.slice(1), { cwd: dir, env, input, encoding: "utf8", timeout: 120_000 });
    assert.equal(r.error, undefined, words.slice(1).join(" ") + ": " + r.error?.message);
    return r;
  };
  try {
    const server = await startWitnessServer(space, { name: "installed.witness" });
    const operator = real.operatorEnv(stateHome);
    const init = command([real.node, real.launcher, "init", "--agent", "claude-code", "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"], operator);
    assert.equal(init.status, 0, init.stdout + init.stderr);
    const history = resolve(dir, JSON.parse(readFileSync(join(dir, "irontrellis-hook.json"), "utf8")).history);
    const cli = (...args) => { const r = command([real.node, CLI_BIN, ...args], { ...operator, IRONTRELLIS_HISTORY: history }); assert.equal(r.status, 0, args[0] + ": " + r.stdout + r.stderr); };
    cli("witness", "add", server.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "sync", "--require-on-open", "--cache-ms", "0");
    const { row } = real.install({ ...project, stateHome });

    // The handler the installation wrote, as the host starts it.
    const event = (name, extra) => {
      const handler = JSON.parse(readFileSync(row.settings, "utf8")).hooks[name].flatMap((group) => group.hooks).find((h) => h.command.endsWith("/.irontrellis/guard/claude-entry"));
      assert.ok(handler, row.settings + " holds the installed entry for " + name);
      const payload = { session_id: "s-1", transcript_path: join(dir, ".claude", "t.jsonl"), cwd: dir, permission_mode: "default", hook_event_name: name, ...extra };
      return command([handler.command, ...handler.args], { PATH: "/usr/bin:/bin", HOME: real.home, CLAUDE_PROJECT_DIR: dir }, JSON.stringify(payload));
    };
    let calls = 0;
    const toolCall = () => event("PreToolUse", { tool_name: "Bash", tool_input: { command: "npm test" }, tool_use_id: "toolu_" + (calls += 1) });
    const allowed = (r, when) => {
      assert.equal(r.status, 0, when + ": " + r.stdout + r.stderr);
      assert.doesNotMatch(r.stdout, /"permissionDecision":\s*"(?:ask|deny)"/, when + ": neither asked nor denied");
    };
    const start = event("SessionStart", { source: "startup" });
    assert.equal(start.status, 0, start.stdout + start.stderr);
    allowed(toolCall(), "before the rollback");

    const old = snapshotFiles(history), oldPosition = diskHead(history).position;
    for (const agent of ["agent:later-1", "agent:later-2"]) cli("agent", "create", agent);
    allowed(toolCall(), "after two more events, before the rollback"); // so the refusal below comes from the rollback, not from these events
    const id = historyIdOf(history), witnessed = await witnessLatest(server, id);
    assert.deepEqual(witnessed, diskHead(history), "the witness holds the newest head");
    assert.ok(witnessed.position > oldPosition);

    restoreFiles(history, old);
    const size = (await checkpointOf(server)).size;
    const refused = toolCall();
    assert.equal(refused.status, 2, "refused: " + refused.stdout + refused.stderr);
    assert.match(refused.stderr, /^\nIronTrellis · DENY: ROLLBACK_DETECTED \(WITNESS_AHEAD\)/);
    assert.equal(diskHead(history).position, oldPosition, "nothing was added to the history");
    assert.equal((await checkpointOf(server)).size, size, "nothing reached the witness");
    assert.deepEqual(await witnessLatest(server, id), witnessed);
  } finally {
    try { real.remove(project); } finally {
      await space.cleanup();
      rmSync(base, { recursive: true, force: true });
    }
    assert.equal(real.entries().length, entriesBefore, "the account record holds as many entries as before");
  }
});
