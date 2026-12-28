// What a refused call says must fit every host and what is refused: Codex and Cursor users change their own host's settings, and
// git clean is refused as a preview too.
import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { macProjectSet } from "./support/mac-account.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";

const ACCOUNTS = macProjectSet(), ROW = { skip: ACCOUNTS ? false : "needs a test account of its own (support/mac-account.mjs)" };
const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const CHANGE = "Only the operator can change this protected configuration";
const GIT = "This hook reserves git clean, including previews, and stash operations that include untracked files for the operator";

for (const [agent, folder] of [["codex", ".codex"], ["claude-code", ".claude"]]) test("a refused call of " + agent + " names the protected file and who can change it; a git clean preview is said to be reserved", ROW, (t) => {
  const dir = ACCOUNTS.create("it-texts-"), p = ACCOUNTS.of(dir);
  t.after(() => rmSync(p.root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  const run = (args, input = "") => {
    const r = spawnSync(process.execPath, [BIN, ...p.args(args)], { cwd: dir, input, encoding: "utf8", env: p.env(process.env, args), timeout: 60_000 });
    assert.ifError(r.error);
    return r;
  };
  assert.equal(run(["init", "--agent", agent, "--allow", "write-file"]).status, 0);
  p.approve(agent);
  const says = (command) => {
    const r = run([agent, "PreToolUse"], JSON.stringify({ session_id: "texts-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default",
      hook_event_name: "PreToolUse", turn_id: "turn-1", model: "m", tool_name: "Bash", tool_input: { command }, tool_use_id: "t1" }));
    const text = r.stdout + r.stderr;
    assert.match(text, /DENY: protected: .*\(PROTECTED_PATH\)/, command);
    return text;
  };
  const changed = says("echo x > " + folder + "/config.toml");
  assert.ok(changed.includes(folder + "/") && changed.includes(CHANGE), changed);
  assert.ok(!changed.includes("Claude Code's own configuration"), changed);
  for (const command of ["git clean -n", "git clean -fdx", "git stash -u"]) {
    const text = says(command);
    assert.ok(text.includes(GIT) && !text.includes(CHANGE), text);
  }
});
