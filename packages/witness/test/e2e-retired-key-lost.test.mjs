// W2-5: an emergency key change while one of two witnesses is away, and the retired key file is lost. When the witness is back, only the
// retired key could sign the change for it. The refusals say so and print the way out; before, they asked for the present owner key,
// which was there. The printed command, run as it stands, lets the history go on.
import { test } from "node:test";
import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import { cliFor, core, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

test("a retired key is lost while a witness still needs the key change: the refusals name the retired key and the witness, and the printed way out works", { timeout: 300_000 }, async (t) => {
  const space = scratch();
  t.after(() => space.cleanup());
  const history = space.path("history.jsonl"), cli = cliFor(history), sides = [];
  for (const name of ["on.witness", "behind.witness", "new.witness"]) { const server = await startWitnessServer(space, { name }); sides.push({ server, proxy: await startProxy(space, server) }); }
  const [on, behind, fresh] = sides, args = ({ server, proxy }) => [proxy.url, "--verifier-key", server.verifierKey, "--token", server.token];
  await cli.ok(["init", "--owner", "ops", "--witness", ...args(on)]);
  await cli.ok(["witness", "add", ...args(behind), "--quorum", "2"]);
  await cli.ok(["agent", "create", "agent:1"]);
  behind.proxy.down = true;
  await cli.ok(["owner", "rotate-key", "--emergency", "--reason", "test: one witness is away"]);
  const retired = core.retiredOwnerKeyFilesFor(history);
  assert.equal(retired.length, 1);
  rmSync(retired[0]);
  behind.proxy.down = false;

  const written = await cli(["agent", "create", "agent:2"], { json: true }), repin = await cli(["repin"], { json: true });
  assert.deepEqual([written.code, written.json.error.code, written.json.error.context.written], [4, "WRITTEN_UNATTESTED", true], written.stdout);
  assert.match(written.json.error.message, /^The event IS recorded in the history \(do not retry it\)\./);
  assert.deepEqual([repin.code, repin.json.error.code], [1, "KEY_UNAVAILABLE"], repin.stdout);
  for (const { json } of [written, repin]) {
    assert.ok(json.error.message.includes(behind.proxy.url) && json.error.message.includes("The present owner key is not what is missing."), json.error.message);
    assert.ok(json.error.nextStep.includes(`irontrellis witness remove ${behind.proxy.url} (`), json.error.nextStep);
  }
  const added = await cli(["witness", "add", ...args(fresh)], { json: true });
  assert.deepEqual([added.code, added.json.error.code], [1, "KEY_UNAVAILABLE"], added.stdout);
  assert.match(added.json.error.nextStep, /no new witness can be added to this history\.$/);
  assert.ok(added.json.error.message.includes(fresh.proxy.url), added.json.error.message);

  await cli.ok(/irontrellis (witness remove \S+)/.exec(repin.json.error.nextStep)[1].split(" "));
  await cli.ok(["agent", "create", "agent:3"]);
  await cli.ok(["repin"]);
  await cli.ok(["witness", "sync"]);
});
