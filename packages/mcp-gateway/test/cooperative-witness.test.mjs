// The cooperative gateway on a history whose witness must be asked before it is read (requireOnOpen): the program works on after
// the witness's answer has run out, and without the witness it refuses before anything is admitted or sent. The witness is the core's in-test fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { setup } from "../../remote-tools/test/helpers.mjs";
import { createCooperativeGateway } from "../dist/cooperative.mjs";

const CACHE_MS = 2000, runOut = () => new Promise((done) => setTimeout(done, CACHE_MS + 200));
const args = { title: "Synthetic gateway job" };
async function witnessed(t) {
  const witness = await startFakeWitness({ name: "cooperative" });
  t.after(() => witness.close());
  const f = await setup(t, { sideFileWitness: true }), tool = f.registry.tools[0], storage = join(f.dir, "gateway");
  mkdirSync(storage, { mode: 0o700 });
  await f.owner.grant({ id: "inspect", to: "bea", actions: ["inspect-operation"], resources: [tool.resource], expiresAt: 500 });
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: CACHE_MS });
  const operations = ["one", "two", "three"].map((name) => ({ name, tool: tool.id, businessKey: "case:" + name, role: "operator", tenure: "shift:1" }));
  const config = { local: f.local, storage, registry: { serviceId: f.registry.serviceId, account: f.registry.account, tools: f.registry.tools }, operations,
    destination: { url: f.destination.url, serviceId: f.serviceId, coordinatorPrivateKey: f.coordinator.privateKey, servicePublicKey: f.provider.publicKey } };
  const open = async () => { const gateway = await createCooperativeGateway(config); t.after(() => gateway.close()); return gateway; };
  return { witness, open, effects: () => f.destination.inspect().effects.length };
}
const applied = (r) => assert.deepEqual([r.status, r.serviceState], ["RESPONSE_RETAINED", "APPLIED"], JSON.stringify(r));

test("the start and every job work after the answer has run out", { timeout: 60_000 }, async (t) => {
  const f = await witnessed(t);
  await runOut();
  const gateway = await f.open();
  for (const name of ["one", "two"]) { await runOut(); applied(await gateway.run(name, args)); }
  await runOut();
  assert.equal((await gateway.recover("one")).serviceState, "APPLIED");
  await gateway.close();
  await runOut();
  applied(await (await f.open()).run("three", args));
  assert.equal(f.effects(), 3);
});

test("witness gone: the start is refused, a job is refused and not sent; both work when it is back", { timeout: 60_000 }, async (t) => {
  const f = await witnessed(t);
  await runOut();
  f.witness.down = true;
  await assert.rejects(f.open(), (error) => error.code === "WITNESS_UNAVAILABLE");
  f.witness.down = false;
  const gateway = await f.open();
  await runOut();
  f.witness.down = true;
  const refused = await gateway.run("one", args);
  assert.equal(refused.status, "REFUSED", JSON.stringify(refused));
  assert.equal(f.effects(), 0);
  f.witness.down = false;
  applied(await gateway.run("one", args));
  assert.equal(f.effects(), 1);
});
