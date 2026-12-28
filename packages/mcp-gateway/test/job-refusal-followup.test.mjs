import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { setup } from "../../remote-tools/test/helpers.mjs";
import { createCooperativeGateway } from "../dist/cooperative.mjs";
import { GatewayError, operationIdentity, priorJobRefusal } from "../dist/gateway.js";
import { UpstreamRateLimited } from "../dist/stdio.js";

test("an uncertain attempt and a definite rate refusal retain distinct outcomes", () => {
  const witness = new GatewayError("WITNESS_UNAVAILABLE");
  const possible = priorJobRefusal(witness, true);
  assert.equal(possible.mayHaveCommitted, true);
  assert.match(possible.outcome, /^This call may have been committed/);
  assert.match(possible.nextStep, /^Do not repeat/);
  const absent = priorJobRefusal(witness, false);
  assert.equal(absent.mayHaveCommitted, false);
  assert.equal(absent.outcome, "Nothing was dispatched.");
  const limited = priorJobRefusal(new UpstreamRateLimited("BEFORE_DISPATCH", 1500), true);
  assert.equal(limited.reason, "UPSTREAM_RATE_LIMIT");
  assert.equal(limited.dispatchPerformed, false);
  assert.equal(limited.mayHaveCommitted, false);
  assert.equal(limited.retryAfterSeconds, 2);
});

test("an authorized observation without a report and a later refused recovery", async t => {
  const f = await setup(t), tool = f.registry.tools[0], storage = join(f.dir, "gateway");
  mkdirSync(storage, { mode: 0o700 });
  const businessKey = "synthetic:1";
  const g = await createCooperativeGateway({
    local: f.local, storage, registry: { serviceId: f.serviceId, account: f.registry.account, tools: f.registry.tools },
    destination: { url: f.destination.url, serviceId: f.serviceId, coordinatorPrivateKey: f.coordinator.privateKey, servicePublicKey: f.provider.publicKey },
    operations: [{ name: "job", tool: tool.id, businessKey, role: "operator", tenure: "shift:1" }],
  });
  t.after(() => g.close());
  await f.owner.grant({ id: "inspect", to: "bea", actions: ["inspect-operation"], resources: [tool.resource], expiresAt: 500 });
  const denied = await g.observe("job");
  assert.equal(denied.reason, "INSPECTION_DENIED");
  assert.doesNotMatch(denied.nextStep, /report/i);
  await f.owner.grant({ id: "observe", to: "bea", actions: ["OBSERVE_OUTCOME"],
    resources: [operationIdentity(f.local.domain, businessKey)], expiresAt: 500 });
  const early = await g.observe("job");
  assert.equal(early.reason, "GATEWAY_UNAVAILABLE");
  assert.equal(early.nextStep, "No authenticated report is available for this job. Check irontrellis_status before trying irontrellis_observe again.");
  assert.equal(early.outcome, "Nothing was dispatched.");
  assert.equal(early.mayHaveCommitted, false);
  assert.equal((await g.run("job", { title: "Review one incident" })).serviceState, "APPLIED");
  await f.owner.revoke("inspect");
  const recovery = await g.recover("job");
  assert.equal(recovery.status, "REFUSED");
  assert.equal(recovery.reason, "INSPECTION_DENIED");
  assert.equal(recovery.mayHaveCommitted, true);
  assert.match(recovery.outcome, /^An earlier attempt of this job may have been committed\./);
  assert.match(recovery.nextStep, /^Do not repeat/);
  assert.equal(f.destination.inspect().effects.length, 1);
});
