// `dispositions repair` with an owner key that a signer holds: such a key cannot sign a log line, so Core refused the repair, and the
// marker or torn line it was to clear kept every later override refused, naming this same command. The line is now written unsigned
// and says why, as an override's own line does (overrides.ts historyOverrideContext).
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, chmodSync, existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { runBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { commandSignerScript, haveOpenSsh, scratchDir, sshKeygen, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
isolateHome();

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));
const HELD = /the owner key is held by a signer that cannot sign a log line here/;

async function history(t, signerOf) {
  const dir = scratchDir(t, "itdr-"), file = join(dir, "h.jsonl"), log = file + ".dispositions.jsonl", marker = log + ".write-pending";
  const { args, env: more } = await signerOf(dir);
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...more };
  const cli = (words) => runBounded(process.execPath, [BIN, ...words, "--history", file], { env, stdio: ["ignore", "pipe", "pipe"] });
  const ok = async (words) => { const r = await cli(words); assert.equal(r.code, 0, words.join(" ") + "\n" + r.stdout + r.stderr); return r.stdout; };
  await ok(["init", ...args, "--no-next-key", "--reason", "test: no next key"]); // an override: the log has its lines
  const lines = () => readFileSync(log, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l));
  assert.ok(existsSync(log), "the premise: the log lies beside the history");
  const tear = () => appendFileSync(log, "{\"torn\":");
  const mark = (id) => writeFileSync(marker, JSON.stringify({ markerId: id, at: new Date().toISOString(), pid: 1, host: "h", sizeBefore: statSync(log).size, attemptedLineSha256: "0x" + "11".repeat(32) }) + "\n", { mode: 0o600 });
  const override = () => cli(["verify", "--allow-unpinned", "--reason", "test: the next override"]);
  const repair = () => ok(["dispositions", "repair", "--reason", "test: after a crash"]);
  return { file, log, marker, cli, ok, lines, tear, mark, override, repair };
}
const byCommand = (dir) => {
  const pair = core.generateKeyPair("ed25519", "owner:1");
  return { args: ["--signer", "command", "--signer-command", JSON.stringify([process.execPath, commandSignerScript(dir, pair.privateKey)]), "--public-key", pair.credential], env: {} };
};

for (const kind of ["ssh-agent", "command"]) {
  test("dispositions repair with the owner key in a signer (" + kind + "): a torn tail, then a marker alone, twice in a row: repaired, the line is unsigned and says why, and the next override is recorded", kind === "ssh-agent" && !haveOpenSsh ? { skip: "OpenSSH is not installed" } : {}, async (t) => {
    const h = await history(t, kind === "command" ? byCommand : async (dir) => {
      const agent = await startSshAgent(t, dir), key = sshKeygen(dir, "owner");
      agent.add(key.file);
      return { args: ["--signer", "ssh-agent", "--public-key", key.pub], env: { SSH_AUTH_SOCK: agent.socket } };
    });
    const damage = [h.tear, () => h.mark("aa".repeat(16)), () => h.mark("bb".repeat(16)), h.tear];
    for (const [n, make] of damage.entries()) {
      make();
      const before = await h.override();
      assert.notEqual(before.code, 0, "the premise: the next override is refused until the repair");
      assert.match(before.stderr, /DISPOSITION_LOG_(TORN|UNAVAILABLE|UNCONFIRMED)/);
      assert.match(await h.repair(), /^ {2}signature {2}none, this line is not signed: the owner key is held by a signer/m);
      const repairs = h.lines().filter((l) => l.kind === "repair");
      assert.equal(repairs.length, n + 1);
      assert.deepEqual([repairs.at(-1).key, repairs.at(-1).sig, HELD.test(repairs.at(-1).keyUnavailable)], [null, undefined, true]);
      assert.ok(!existsSync(h.marker));
      const count = h.lines().length, after = await h.override();
      assert.equal(after.code, 0, after.stdout + after.stderr);
      assert.ok(h.lines().length > count, "the override is recorded");
    }
    const none = await h.cli(["dispositions", "repair", "--reason", "test: nothing to repair", "--json"]);
    assert.equal(JSON.parse(none.stdout).error.code, "DISPOSITION_LOG_NOT_TORN");
  });
}

test("dispositions repair with an owner key file: the line is signed as before, and nothing is said about a missing signature", async (t) => {
  const h = await history(t, () => ({ args: [], env: {} }));
  h.tear();
  assert.doesNotMatch(await h.repair(), /not signed/);
  const line = h.lines().findLast((l) => l.kind === "repair");
  assert.equal(line.key.id, "owner:1");
  assert.match(line.sig, /^0x[0-9a-f]{128}$/);
});

test("dispositions repair with a reference that others can read: the line names that, not a signer that cannot sign", { skip: process.platform === "win32" ? "no POSIX modes on Windows" : false }, async (t) => {
  const h = await history(t, byCommand);
  h.tear();
  chmodSync(h.file + ".owner-key.json", 0o644);
  await h.repair();
  const line = h.lines().findLast((l) => l.kind === "repair");
  assert.match(line.keyUnavailable, /the owner key file could not be loaded/);
  assert.doesNotMatch(line.keyUnavailable, HELD);
});
