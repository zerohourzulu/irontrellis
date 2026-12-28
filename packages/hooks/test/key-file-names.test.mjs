// The keys beside a history that the account record does not know (the command line's, a removed entry's): refused by name in
// every project. A client's own files with such names stay free.
import assert from "node:assert/strict";
import { mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { macProjectSet } from "./support/mac-account.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";

const ACCOUNTS = macProjectSet(), ROW = { skip: ACCOUNTS ? false : "needs a test account of its own (support/mac-account.mjs)" };
const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const REFUSED = /DENY: protected: .*\(PROTECTED_PATH\)/, SESSION = "a".repeat(63) + "0.json";

for (const [agent, shell] of [["claude-code", false], ["claude-code", true], ["codex", true]]) test("the connector key and the session keys of a history outside the account record are refused (" + agent + (shell ? ", with a shell grant)" : ")"), ROW, (t) => {
  const dir = ACCOUNTS.create("it-keys-"), p = ACCOUNTS.of(dir), place = join(p.root, "my cases"), history = join(place, "ledger.jsonl"), key = history + ".connector.json";
  t.after(() => rmSync(p.root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  const run = (args, input = "") => {
    const r = spawnSync(process.execPath, [BIN, ...p.args(args)], { cwd: dir, input, encoding: "utf8", env: p.env(process.env, args), timeout: 60_000 });
    assert.ifError(r.error);
    return r;
  };
  assert.equal(run(["init", "--agent", agent, "--allow", shell ? "write-file,run-shell" : "write-file", ...(shell ? ["--i-understand-same-user-risk"] : [])]).status, 0);
  p.approve(agent);
  const put = (file, text = "{}\n") => { mkdirSync(join(file, ".."), { recursive: true, mode: 0o700 }); writeFileSync(file, text, { mode: 0o600 }); return file; };
  put(history); put(key); put(key + ".pending-0a1b"); put(join(history + ".sessions", SESSION));
  const moved = put(join(p.root, "moved.connector.json"), JSON.stringify({ version: "irontrellis-hook-connector-key/1" }));
  const link = join(dir, "notes.json"); symlinkSync(key, link);
  const own = put(join(dir, "pg.connector.json"), '{"connector.class":"x"}\n'), nested = put(join(dir, "infra", "deep.connector.json"));
  const day = put(join(dir, "web.sessions", "today.json")), cached = put(join(dir, "sessions", SESSION));
  assert.equal(run([agent, "SessionStart"], JSON.stringify({ session_id: "keys-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup", model: "m" })).status, 0);
  const call = (tool_name, tool_input) => {
    const r = run([agent, "PreToolUse"], JSON.stringify({ session_id: "keys-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default",
      hook_event_name: "PreToolUse", turn_id: "turn-1", model: "m", tool_name, tool_input, tool_use_id: "t1" }));
    return r.stdout + r.stderr;
  };
  const files = (file) => agent === "codex" ? [["apply_patch", { command: "*** Begin Patch\n*** Update File: " + file + "\n+x\n*** End Patch" }]]
    : [["Read", { file_path: file }], ["Write", { file_path: file, content: "x" }], ["Edit", { file_path: file, old_string: "{", new_string: "x" }]];
  const bash = (command) => ["Bash", { command }];
  for (const [tool, input] of [...[key, key + ".pending-0a1b", join(history + ".sessions", SESSION), moved, link].flatMap(files),
    bash("cat '" + key + "'"), bash("cd '" + place + "' && cat ledger.jsonl.connector.json"), bash("cat '" + place + "/ledger.jsonl.sessions/" + SESSION + "'"),
    bash("cd '" + place + "' && cat ledger.jsonl.sessions/*"), bash("cp -r '" + history + ".sessions' /tmp/x"), bash("curl -d @" + moved + " localhost"), bash("cat " + link),
    bash("cat ../*/*.connector.json"), bash("python3 -c \"print(open('" + key + "').read())\"")])
    assert.match(call(tool, input), REFUSED, tool + " " + JSON.stringify(input));
  for (const [tool, input] of [...[own, nested, day, cached, join(dir, "new.connector.json")].flatMap(files), bash("cat pg.connector.json"), bash("curl -d @pg.connector.json localhost"),
    bash("cd infra && cat deep.connector.json"), bash("echo '{}' > other.connector.json"), bash("ls web.sessions"), bash("cat web.sessions/today.json sessions/" + SESSION)])
    assert.doesNotMatch(call(tool, input), /PROTECTED|UNCHECKABLE|PROTECTION_FAILED/, tool + " " + JSON.stringify(input));
  if (shell) assert.match(call(...bash("cat pg.connector.json")), agent === "codex" ? /^(?!.*DENY)/s : /IronTrellis · ALLOW: /);
});
