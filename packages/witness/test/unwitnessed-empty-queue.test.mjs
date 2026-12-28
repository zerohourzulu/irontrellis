/** The limit of unwitnessed events, reached by session writes alone: no head statement is queued, and the refusal does not speak of one. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { cliFor, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

test("the limit reached by session writes, the queue empty: the refusal waits for a statement for the current head", { timeout: 300_000 }, async (t) => {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "queue.witness" }), proxy = await startProxy(space, server);
  const cli = cliFor(space.path("history.jsonl")), key = space.path("session.key");
  await cli.ok(["init", "--owner", "ops"]);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["session", "admit", "s:1", "--agent", "agent:1", "--epoch", "1", "--key", "k:1", "--expires", "2030-01-01T00:00:00Z", "--new-key", key]);
  await cli.ok(["witness", "add", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "async", "--max-unwitnessed", "2"]);
  await cli.ok(["witness", "sync"]);
  for (const n of [1, 2, 3]) {
    const r = await cli(["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice:" + n, "--record-refusal", "--session", "s:1", "--session-key", key], { json: true });
    assert.equal(r.code, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /"decision": ?"DENY"/, "the premise: a decision, not a usage error");
    assert.equal(r.json.refusal.recorded, true, "a session write");
  }
  proxy.down = true;
  const status = await cli(["witness", "status", "--no-remote"]);
  assert.match(status.stdout, /queue +empty/, "premise: nothing is queued");
  const refused = await cli(["agent", "create", "agent:2"], { json: true });
  assert.deepEqual([refused.code, refused.json?.error?.code, refused.json?.error?.context?.reason], [1, "WITNESS_UNAVAILABLE", "MAX_UNWITNESSED"], refused.stdout);
  assert.match(refused.json.error.message, /writes are refused until they accept a statement for the current head; reads continue\./);
  assert.doesNotMatch(refused.json.error.message, /queued/);
});
