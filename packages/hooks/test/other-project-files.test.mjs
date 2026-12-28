// One account, two projects. The second keeps its history at a place of its own (init --history). The files of the second are
// refused in the first, as the first one's own are.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, lstatSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { macProjectSet } from "./support/mac-account.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";

const ACCOUNTS = macProjectSet(), ROW = { skip: ACCOUNTS ? false : "needs a test account of its own (support/mac-account.mjs)" };
const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const REFUSED = /DENY: protected: .*\(PROTECTED_PATH\)/;

/** Project A, installed for this host, and the account's row for project B, whose files lie in <root>/elsewhere. */
function twoProjects(t, agent) {
  const dir = ACCOUNTS.create("it-other-"), p = ACCOUNTS.of(dir), place = join(p.root, "elsewhere"), other = join(p.root, "B"), history = join(place, "pb.jsonl");
  t.after(() => rmSync(p.root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  const run = (args, input = "") => {
    const r = spawnSync(process.execPath, [BIN, ...p.args(args)], { cwd: dir, input, encoding: "utf8", env: p.env(process.env, args), timeout: 60_000 });
    assert.ifError(r.error);
    return r;
  };
  assert.equal(run(["init", "--agent", agent, "--allow", "write-file"]).status, 0);
  p.approve(agent);
  for (const folder of [other, history + ".sessions", history + ".handovers"]) mkdirSync(folder, { recursive: true, mode: 0o700 });
  for (const file of [history, history + ".head.json", history + ".connector.json", history + ".sessions/s.json", history + ".handovers/h.md"]) writeFileSync(file, "{}\n", { mode: 0o600 });
  symlinkSync(place, join(p.root, "link"));
  const config = join(other, "irontrellis-hook.json");
  writeFileSync(config, "{}\n");
  const record = join(p.home, "guard", "account.json"), account = JSON.parse(readFileSync(record, "utf8"));
  const add = (path, itsHistory) => {
    const row = structuredClone(account.entries[0]), st = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    row.settings = row.settings.replace(dir, path);
    row.project = { path, identity: st ? st.dev + ":" + st.ino : "1:" + (account.entries.length + 5), config: { path: join(path, "irontrellis-hook.json"), sha256: createHash("sha256").update("{}\n").digest("hex") } };
    row.selectors.history = itsHistory;
    row.selectors.historyId = "0x" + createHash("sha256").update(path).digest("hex");
    account.entries.push(row);
    writeFileSync(record, JSON.stringify(account) + "\n");
  };
  const call = (tool_name, tool_input) => {
    const r = run([agent, "PreToolUse"], JSON.stringify({ session_id: "other-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default",
      hook_event_name: "PreToolUse", turn_id: "turn-1", model: "m", tool_name, tool_input, tool_use_id: "t1" }));
    return r.stdout + r.stderr;
  };
  assert.equal(run([agent, "SessionStart"], JSON.stringify({ session_id: "other-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup", model: "m" })).status, 0);
  return { p, dir, place, other, history, config, add, call };
}
const calls = (agent, file) => agent === "codex"
  ? [["Bash", { command: "echo x >> " + file }], ["Bash", { command: "cat " + file }], ["apply_patch", { command: "*** Begin Patch\n*** Update File: " + file + "\n+x\n*** End Patch" }]]
  : [["Write", { file_path: file, content: "x" }], ["Edit", { file_path: file, old_string: "{", new_string: "x" }], ["Read", { file_path: file }], ["Bash", { command: "echo x >> " + file }], ["Bash", { command: "cat " + file }]];

for (const agent of ["claude-code", "codex"]) test("in one project (" + agent + ") the history, keys, sessions, handovers and hook config of the account's other project are refused", ROW, (t) => {
  const a = twoProjects(t, agent);
  a.add(a.other, a.history);
  a.add(join(a.p.root, "gone"), join(a.p.root, "gone-too", "h.jsonl")); // a row whose folders no longer exist
  const link = join(a.p.root, "link", "pb.jsonl");
  for (const file of [a.history, a.history + ".head.json", a.history + ".connector.json", a.history + ".owner-key.json", a.history + ".sessions/s.json", a.history + ".handovers/h.md", a.config, link, link + ".connector.json", a.p.history])
    for (const [tool, input] of calls(agent, file)) assert.match(a.call(tool, input), REFUSED, tool + " " + JSON.stringify(input));
  assert.match(a.call("Bash", { command: "rm -rf " + a.place }), REFUSED, "a folder that holds them");
  // What lies beside them is not theirs.
  for (const file of [join(a.place, "notes.txt"), join(a.other, "src.txt"), join(a.p.root, "gone", "new.txt")])
    for (const [tool, input] of calls(agent, file)) assert.doesNotMatch(a.call(tool, input), /PROTECTED|UNCHECKABLE/, tool + " " + JSON.stringify(input));
  if (agent === "claude-code") assert.match(a.call("Write", { file_path: join(a.place, "notes.txt"), content: "x" }), /IronTrellis · ALLOW: /);
});
