import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";
import { setup as cooperative } from "../../remote-tools/test/helpers.mjs";
import { createGateway, GatewayError, priorJobRefusal } from "../dist/gateway.js";
import { createCooperativeGateway } from "../dist/cooperative.mjs";
import { lossyRelay } from "../src/cooperative-test-relay.mjs";

const args = { title: "Review one incident" };
const prior = {
  status: "REFUSED", reason: "INSPECTION_DENIED", mayHaveCommitted: true,
  nextStep: "Do not repeat this call. Ask the operator of this gateway to check what it did first.",
  outcome: "This call may have been committed: do not repeat it before the operator of this gateway has checked the history.",
};

test("an admitted ticket with inspection withdrawn discloses no attempt details", async t => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-prior-")));
  const f = await setup(join(root, "case"), { mode: "exactly-once" });
  const g = await createGateway({ ...f.config, local: f.local });
  t.after(async () => { await g.close(); f.owner.close(); rmSync(root, { recursive: true, force: true }); });
  const job = "create_incident_ticket";
  assert.equal((await g.run(job, args)).status, "RESPONSE_RETAINED");
  await f.owner.revoke("inspect");
  assert.deepEqual(await g.run(job, args), prior);
  assert.deepEqual(g.status(job), prior);
  assert.deepEqual(g.why(job), prior);
  const invalid = await g.run(job, { title: 5 });
  assert.equal(invalid.reason, "INVALID_ARGUMENTS");
  assert.equal(invalid.outcome, prior.outcome);
  assert.equal(invalid.mayHaveCommitted, true);
  assert.equal(invalid.nextStep, prior.nextStep);
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  assert.deepEqual(await g.run(job, args), { ...prior, reason: "RUNTIME_NOT_CURRENT", detail: "the runtime admission is not current" });
  const fresh = await g.run("read_incident", { document: "incident" });
  assert.equal(fresh.reason, "RUNTIME_NOT_CURRENT");
  assert.equal(fresh.mayHaveCommitted, false);
  assert.equal(fresh.outcome, "Nothing was dispatched.");
  await g.close();
  const closed = await g.run(job, args);
  assert.equal(closed.reason, "GATEWAY_UNAVAILABLE");
  assert.equal(closed.outcome, prior.outcome);
  assert.equal(closed.mayHaveCommitted, true);
  assert.equal(closed.nextStep, prior.nextStep);
  assert.equal((await g.run("unknown", args)).outcome, "Nothing was dispatched.");
});

test("cooperative inspection distinguishes a first refusal from an earlier admission", async t => {
  const f = await cooperative(t), tool = f.registry.tools[0], storage = join(f.dir, "gateway");
  mkdirSync(storage, { mode: 0o700 });
  const g = await createCooperativeGateway({
    local: f.local, storage, registry: { serviceId: f.serviceId, account: f.registry.account, tools: f.registry.tools },
    destination: { url: f.destination.url, serviceId: f.serviceId, coordinatorPrivateKey: f.coordinator.privateKey, servicePublicKey: f.provider.publicKey },
    operations: [{ name: "job", tool: tool.id, businessKey: "synthetic:1", role: "operator", tenure: "shift:1" }],
  });
  t.after(() => g.close());
  const first = await g.run("job", args);
  assert.equal(first.reason, "INSPECTION_DENIED");
  assert.equal(first.outcome, "Nothing was dispatched.");
  await f.owner.grant({ id: "inspect", to: "bea", actions: ["inspect-operation"], resources: [tool.resource], expiresAt: 500 });
  // Inspection is granted, but the separate observe and cancel permissions are absent.
  const before = [await g.observe("job"), await g.cancel("job")];
  for (const r of before) {
    assert.deepEqual(r, first);
  }
  assert.equal((await g.run("job", args)).serviceState, "APPLIED");
  const after = [await g.observe("job"), await g.cancel("job")];
  for (const [i, r] of after.entries()) {
    assert.deepEqual(r, {
      ...before[i], mayHaveCommitted: true,
      outcome: 'An earlier attempt of this job may have been committed. To check, call irontrellis_status with {"job":"job"}: serviceState "APPLIED" means it took effect, and serviceState null means no authenticated report is held yet; irontrellis_recover with the same argument asks the service again and never sends the job again.',
    });
  }
  await f.owner.revoke("inspect");
  for (const r of [await g.run("job", args), g.status("job"), g.why("job"), await g.observe("job"), await g.cancel("job")]) {
    assert.deepEqual(r, prior);
  }
  assert.equal(f.destination.inspect().effects.length, 1);
});

async function relayed(t) {
  const f = await cooperative(t), tool = f.registry.tools[0], relay = await lossyRelay(f.destination.url), storage = join(f.dir, "gateway");
  mkdirSync(storage, { mode: 0o700 });
  await f.owner.grant({ id: "inspect", to: "bea", actions: ["inspect-operation"], resources: [tool.resource], expiresAt: 500 });
  const g = await createCooperativeGateway({
    local: f.local, storage, registry: { serviceId: f.serviceId, account: f.registry.account, tools: f.registry.tools },
    destination: { url: relay.url, serviceId: f.serviceId, coordinatorPrivateKey: f.coordinator.privateKey, servicePublicKey: f.provider.publicKey },
    operations: [{ name: "job", tool: tool.id, businessKey: "synthetic:1", role: "operator", tenure: "shift:1" }],
  });
  t.after(async () => { await g.close(); await relay.close(); });
  return { ...f, relay, g };
}

test("an observe that comes too early never denies the sent job and keeps its invitation to come back", async t => {
  const f = await relayed(t), { g, relay } = f;
  // The commit reaches the service and is applied; its answer is lost, so no report is held yet.
  relay.behavior.dropAfter = "commit";
  assert.equal((await g.run("job", args)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.destination.inspect().effects.length, 1);
  const operationId = [...f.store.state().intentAdmissions.keys()][0];
  await f.owner.grant({ id: "observe", to: "bea", actions: ["OBSERVE_OUTCOME"], resources: [operationId], expiresAt: 500 });
  const early = await g.observe("job");
  assert.equal(early.status, "REFUSED", JSON.stringify(early));
  assert.doesNotMatch(JSON.stringify(early), /nothing (was|is) dispatched/i);
  assert.equal(early.mayHaveCommitted, true, JSON.stringify(early));
  assert.equal(early.nextStep, "No authenticated report is available for this job. Check irontrellis_status before trying irontrellis_observe again.");
  assert.match(early.outcome, /irontrellis_status .*irontrellis_recover /, "both lookup tools stay named");
  relay.behavior.dropAfter = undefined;
  assert.equal((await g.recover("job")).serviceState, "APPLIED");
  assert.equal((await g.observe("job")).status, "OBSERVATION_RECORDED");
  assert.equal(relay.counts.commit, 1);
  assert.equal(f.destination.inspect().effects.length, 1);
});

test("a permission that ends during the checkpoint: the job stays unknown, nothing is sent, and a repeat never sends it", async t => {
  const f = await relayed(t), { g, relay } = f;
  relay.behavior.after = async operation => { if (operation === "checkpoint-begin") { relay.behavior.after = undefined; await f.owner.revoke("tools"); } };
  const r = await g.run("job", args);
  assert.equal(r.status, "OUTCOME_UNKNOWN", JSON.stringify(r));
  assert.equal(r.dispatchPerformed, false);
  assert.equal(r.externalOutcome, "NOT_PROVEN");
  assert.equal(f.store.state().intentAdmissions.size, 1, "the job was admitted before the checkpoint");
  const again = await g.run("job", args);
  assert.doesNotMatch(JSON.stringify(again), /nothing (was|is) dispatched/i);
  assert.equal(relay.counts.prepare + relay.counts.commit, 0);
  assert.equal(f.destination.inspect().effects.length, 0);
});

test("inspection that ends during the checkpoint: this call knows that nothing was sent, a later one does not say so", async t => {
  const f = await relayed(t), { g, relay } = f;
  relay.behavior.after = async operation => { if (operation === "checkpoint-begin") { relay.behavior.after = undefined; await f.owner.revoke("inspect"); } };
  const r = await g.run("job", args);
  assert.equal(r.reason, "INSPECTION_DENIED", JSON.stringify(r));
  assert.equal(r.mayHaveCommitted, false);
  assert.equal(r.outcome, "Nothing was dispatched.");
  assert.equal(relay.counts.prepare + relay.counts.commit, 0);
  assert.equal(f.store.state().intentAdmissions.size, 1);
  assert.deepEqual(await g.run("job", args), prior);
  assert.equal(f.destination.inspect().effects.length, 0);
});

for (const code of ["INSPECTION_DENIED", "INVALID_ARGUMENTS", "INVALID_INPUT", "FORMAT_READ_ONLY",
  "RUNTIME_NOT_CURRENT", "CLOCK_INVALID", "CLOCK_AHEAD_OF_READER", "READ_UNAVAILABLE"]) {
  test("pre-inspection refusal depends on admission alone: " + code, () => {
    const error = new GatewayError(code, false, "operator detail");
    const fresh = priorJobRefusal(error, false);
    assert.equal(fresh.reason, code);
    assert.equal(fresh.mayHaveCommitted, false);
    assert.equal(fresh.outcome, "Nothing was dispatched.");
    const earlier = priorJobRefusal(error, true);
    assert.equal(earlier.reason, code);
    assert.equal(earlier.mayHaveCommitted, true);
    assert.equal(earlier.nextStep, prior.nextStep);
    assert.equal(earlier.outcome, prior.outcome);
    assert.doesNotMatch(JSON.stringify(earlier), /nothing (was|is) dispatched|dispatchPerformed|operationId/i);
  });
}
