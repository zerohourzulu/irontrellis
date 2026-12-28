// W2-2: a recovery with no owner key in force is refused while a witness is away, or was away when the last events were written. The
// refusal names the witness and its state, and prints the way that another owner can go; before, it said only that the history's rules
// refuse the event.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, renameSync } from "node:fs";
import { cliFor, core, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

test("owner recover with a witness that is away, then one that is behind: the refusal names it and its state, and prints the other owner's way", { timeout: 300_000 }, async (t) => {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "words.witness" }), proxy = await startProxy(space, server), history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  const policy = space.path("policy.json"), keyFile = core.ownerKeyPathFor(history), away = space.path("away.json");
  (await import("node:fs")).writeFileSync(policy, JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS", acknowledged: "SINGLE_SIGNER" }));
  await cli.ok(["owner", "rotate-key", "--owner-policy", policy]);
  await cli.ok(["witness", "sync"]);
  const refused = async (reason, state) => {
    renameSync(keyFile, away);
    const before = readFileSync(history);
    const { code, json, stdout } = await cli(["owner", "recover", "--next-key", core.nextOwnerKeyPathFor(history), "--new-next-public-key", core.generateKeyPair("ed25519", "x").credential, "--yes", "--reason", "test: the key is lost"], { json: true });
    assert.deepEqual([code, json.error.code, json.error.context.reason], [1, "TRANSITION_REJECTED", reason], stdout);
    assert.ok(json.error.message.includes(proxy.url) && state.test(json.error.message), json.error.message);
    assert.match(json.error.nextStep, /irontrellis owner recover --reveal-elsewhere .*--emergency only while a witness is away.*irontrellis witness sync/);
    assert.deepEqual(readFileSync(history), before);
    renameSync(away, keyFile);
  };
  proxy.down = true;
  await refused("RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES", /did not confirm that it takes a recovery/);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["agent", "create", "agent:2"]);
  proxy.down = false;
  await refused("RECOVERY_SUPERSEDE_GAP", /was last seen at position \d+, before this copy's last event/);
});
