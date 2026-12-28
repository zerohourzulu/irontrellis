// The owner key is held by an ssh-agent. An installed hook uses the SSH_AUTH_SOCK recorded at its installation. A new login can
// give the agent another socket: the session start then names the recorded socket and the way out. A socket that the key
// reference itself names stays unnamed (MR-491).
import assert from "node:assert/strict";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { macProjectSet } from "./support/mac-account.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";

const ACCOUNTS = macProjectSet(), ROW = { skip: ACCOUNTS ? false : "needs a test account of its own (support/mac-account.mjs)" };
const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));

for (const [title, named, recorded, expected] of [
  ["the recorded socket is gone: the reply names it and sends the agent to the owner", false, true,
    (socket) => ["[SIGNER_FAILED UNREACHABLE]", "The ssh-agent that holds the owner key was not reached", "recordedAgentSocket: " + JSON.stringify(socket), "Ask the owner to check the hook's signing service on this account (custody-signers.md, 4.1)"]],
  ["no socket was recorded: the reply says to install again where SSH_AUTH_SOCK is set", false, false,
    () => ["[SIGNER_FAILED NO_AGENT]", "no socket was recorded for it", "run irontrellis-hook install again in your own terminal where SSH_AUTH_SOCK is set"]],
  ["the key reference names the socket that is gone: neither socket is named", true, true,
    () => ["[SIGNER_FAILED UNREACHABLE]", "The ssh-agent that holds the owner key was not reached"]],
]) test("session start with the owner key in an ssh-agent, " + title, ROW, (t) => {
  const dir = ACCOUNTS.create("it-agent-"), p = ACCOUNTS.of(dir), socket = join(p.root, "recorded.sock"), own = join(p.root, "named.sock");
  t.after(() => rmSync(p.root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  const run = (args, input = "") => {
    const r = spawnSync(process.execPath, [BIN, ...p.args(args)], { cwd: dir, input, encoding: "utf8", env: p.env(process.env, args), timeout: 60_000 });
    assert.ifError(r.error);
    return r;
  };
  assert.equal(run(["init", "--agent", "claude-code", "--allow", "write-file"]).status, 0);
  const file = p.history + ".owner-key.json", key = JSON.parse(readFileSync(file, "utf8"));
  rmSync(file);
  writeFileSync(file, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: key.keyId, scheme: "ed25519", publicKey: key.credential,
    signer: { kind: "ssh-agent", ...(named ? { socket: own } : {}) } }) + "\n", { mode: 0o600 });
  p.approve("claude-code", { captured: recorded ? { SSH_AUTH_SOCK: socket } : undefined });
  const r = run(["claude-code", "SessionStart"], JSON.stringify({ session_id: "agent-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default", hook_event_name: "SessionStart", source: "startup" }));
  const said = (r.stdout + r.stderr).replaceAll('\\"', '"');
  for (const text of expected(socket)) assert.ok(said.toLowerCase().includes(text.toLowerCase()), text + " in " + said);
  if (named) for (const path of [socket, own]) assert.ok(!said.includes(path), said);
});
