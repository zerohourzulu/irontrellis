// Two owners must sign a key change, one is open, and the witness gives no decision. No refusal may send the owner to
// owner rotate-key --emergency then: that command can't record the prepared change, so the step would lead in a circle.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { cliFor, core, diskHead, scratch, startProxy, startWitnessServer, waitFor, witnessConfig } from "./e2e-harness.mjs";

const OPS_BIN = fileURLToPath(new URL("../../mcp-gateway/dist/ops-cli.js", import.meta.url));
const ops = (args) => new Promise((resolve) => execFile(process.execPath, [OPS_BIN, ...args], { env: { ...process.env, NO_COLOR: "1" }, timeout: 120_000 }, (error, stdout, stderr) => resolve(stdout + stderr)));
const WAY = "The owner policy asks for more than one signature for a key change, so the prepared change can't be recorded here without a witness: wait for one. If a revocation can't wait, stop the agent outside IronTrellis. If no witness will ever decide, follow \"A key change that can't be finished\" in docs/reference/operator-keys.md.";

/** A key change that two owners signed is prepared; every delivery of it gets a 504. */
async function openChange(t, requireOnOpen) {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "two-owners.witness" }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), secondFile = space.path("second.owner-key.json"), folder = space.path("cosign"), policy = space.path("one.json");
  const first = core.createOwnerKeyFile(core.ownerKeyPathFor(history), "owner:1"), second = core.createOwnerKeyFile(secondFile, "owner:2");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: () => Date.now(), signer: first, reuseExistingKey: true,
    witness: { witnesses: [witnessConfig(server, proxy.url)], mode: "sync", requireOnOpen }, coOwnerKeys: [{ keyId: second.keyId, scheme: second.scheme, credential: second.credential }] });
  // One signature for everything but a key change: the rule for key changes decides, not the general one.
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 1, byType: { OWNER_KEYS_ROTATED: 2 } } });
  await owner.flush();
  owner.close();
  const cli = cliFor(history);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["grant", "grant:1", "--to", "agent:1", "--actions", "pay", "--resources", "invoice", "--expires", "+1d"]);
  mkdirSync(folder, { mode: 0o700 });
  writeFileSync(policy, JSON.stringify({ threshold: 1 }), { mode: 0o600 });
  const before = diskHead(history);
  proxy.before = (request) => request.method === "POST" && request.path.endsWith("/key-events") ? { status: 504, headers: { "content-type": "text/html" }, body: "<html>504</html>" } : undefined;
  const change = cli(["owner", "rotate-key", "--owner-policy", policy, "--cosign-dir", folder, "--cosign-timeout", "60s"], { json: true });
  const prepared = () => readdirSync(folder).find((name) => name.endsWith(".prepared.json"));
  await waitFor(() => prepared() !== undefined, { timeoutMs: 60_000, what: "the prepared key change" });
  await cli.ok(["cosign", join(folder, prepared()), "--key", secondFile, "--yes"]);
  const open = await change;
  assert.deepEqual([open.code, open.json?.error?.context?.reason], [1, "ROTATION_OUTCOME_UNKNOWN"], open.stdout + open.stderr);
  return { history, folder, proxy, cli, before };
}
const AGAIN = "Run irontrellis witness sync again. If a witness keeps answering without a decision on this key change, ask its operator why. " + WAY;

test("a key change that two owners signed is open, no witness decides, and the history asks its witnesses before every read: the same step, with the way of operator-keys.md", { timeout: 300_000 }, async (t) => {
  const { history, cli, before } = await openChange(t, true);
  for (const args of [["revoke", "grant:1"], ["owner", "rotate-key"]]) {
    const { code, json, stdout } = await cli(args, { json: true });
    assert.deepEqual([code, json.error.context.reason, json.error.context.requireOnOpen, json.error.context.signaturesNeeded, json.error.nextStep], [1, "ROTATION_PENDING", true, 2, AGAIN], stdout);
  }
  const sync = await cli(["witness", "sync"], { json: true });
  assert.deepEqual([sync.code, sync.json.error.message.endsWith(AGAIN), diskHead(history)], [1, true, before], sync.stdout);
});

test("a key change that two owners signed is open and no witness decides: no step names rotate-key --emergency, which is refused", { timeout: 300_000 }, async (t) => {
  const { history, folder, proxy, cli, before } = await openChange(t, false);

  const refused = async (args) => {
    const r = await cli(args, { json: true });
    assert.deepEqual([r.code, r.json?.error?.code, r.json?.error?.context?.reason], [1, "WITNESS_UNAVAILABLE", "ROTATION_PENDING"], r.stdout + r.stderr);
    assert.deepEqual(diskHead(history), before);
    return r.json.error.nextStep;
  };
  assert.equal(await refused(["revoke", "grant:1"]), AGAIN);
  assert.equal(await refused(["owner", "rotate-key"]), AGAIN);
  const sync = await cli(["witness", "sync"], { json: true });
  assert.equal(sync.code, 1, sync.stdout);
  assert.ok(sync.json.error.message.endsWith(AGAIN), sync.json.error.message);

  proxy.down = true;
  const wait = "Run irontrellis witness sync while the witnesses can be reached, then run the command again. " + WAY;
  assert.equal(await refused(["revoke", "grant:1"]), wait);
  assert.equal(await refused(["owner", "rotate-key", "--emergency", "--reason", "stuck", "--cosign-dir", folder, "--cosign-timeout", "5s"]), wait);
  const alone = await cli(["owner", "rotate-key", "--emergency", "--reason", "stuck"], { json: true });
  assert.equal(alone.code, 1, alone.stdout);
  assert.deepEqual(diskHead(history), before, "the emergency way records nothing here");
  const other = await ops(["revoke", "--history", history, "--authority", "grant:1"]);
  assert.ok(other.includes(JSON.stringify("Run irontrellis witness sync while the witnesses can be reached, then run this command again. " + WAY).slice(1, -1)), other);

  proxy.down = false;
  proxy.before = undefined;
  await cli.ok(["witness", "sync"]);
  await cli.ok(["revoke", "grant:1"]);
});
