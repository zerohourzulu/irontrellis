// MR-220 (N2, FABLE-REVIEW-02): two exactly-once answers carry mayHaveCommitted: true (a job may have been sent by an earlier
// attempt): a run whose witness check fails (WITNESS_UNAVAILABLE) and a status of a known job that fails before inspection
// (here INSPECTION_DENIED). Beside mayHaveCommitted the outcome is never "Nothing was dispatched.": it says the call may have
// been committed and the step does not invite the same call. Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { setH2AwaitHook } from "../../core/test/support/seams-live.mjs";
import { tracked } from "./support/tmp.mjs";

const POSSIBLE = "This call may have been committed: do not repeat it before the operator of this gateway has checked the history.";
function assertUnknown(r, label) {
  const text = JSON.stringify(r);
  assert.equal(r.mayHaveCommitted, true, label + ": " + text);
  assert.notEqual(r.outcome, "Nothing was dispatched.", label + ": the outcome may not say nothing was dispatched beside mayHaveCommitted: " + text);
  assert.equal(r.outcome, POSSIBLE, label + ": " + text);
  assert.match(String(r.nextStep), /^Do not repeat/, label + ": " + text);
}

test("MR-220 (N2): an exactly-once run whose witness check fails (WITNESS_UNAVAILABLE) never says nothing was dispatched beside mayHaveCommitted", { timeout: 120_000 }, async (t) => {
  const w = await startFakeWitness({ name: "n2-witness", seed: 5151 });
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-n2-")));
  const gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); await w.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"), { mode: "exactly-once" });
  await f.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: 0 });
  const g = await createGateway({ ...f.config, local: f.local });
  gateways.push(g);
  assert.equal((await g.run("create_incident_ticket", { title: "first" })).status, "RESPONSE_RETAINED");
  w.down = true;
  const r = await g.run("create_incident_ticket", { title: "first" });
  assert.equal(r.reason, "WITNESS_UNAVAILABLE", JSON.stringify(r));
  assertUnknown(r, "witness check");
});

test("the second witness reading of a run fails: the history cannot be read either, so the answer stays uncertain and nothing is sent", { timeout: 120_000 }, async (t) => {
  const w = await startFakeWitness({ name: "n2-second-reading", seed: 5152 });
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-n2-")));
  const gateways = [];
  t.after(async () => { setH2AwaitHook(undefined); for (const g of gateways) await g.close(); await w.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"), { mode: "exactly-once" });
  await f.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: 0 });
  const g = await createGateway({ ...f.config, local: f.local });
  gateways.push(g);
  // The run's first reading succeeds. It is older than a second, and the witness is gone, when the run asks again. The history is
  // not read without a valid reading, so the gateway cannot tell a job that never started from one with an earlier attempt.
  const uncertain = (r, label) => {
    assert.equal(r.status, "OUTCOME_UNKNOWN", label + ": " + JSON.stringify(r));
    assert.equal(r.reason, "HISTORY_UNAVAILABLE", label + ": " + JSON.stringify(r));
    assert.equal(r.externalOutcome, "NOT_PROVEN", label);
    assert.doesNotMatch(JSON.stringify(r), /Nothing was dispatched|"mayHaveCommitted":false/, label);
  };
  let reached = 0;
  const fail = () => setH2AwaitHook(async (name) => {
    if (name === "gateway/await-013") { reached += 1; await new Promise((resolve) => setTimeout(resolve, 1_100)); w.down = true; }
  });
  const calls = () => readdirSync(f.directory).filter((name) => /^ticket-\d+\.json$/.test(name)).length;
  fail();
  const fresh = await g.run("create_incident_ticket", { title: "first" });
  assert.equal(reached, 1);
  uncertain(fresh, "never started");
  assert.equal(calls(), 0);
  setH2AwaitHook(undefined); w.down = false;
  assert.equal((await g.run("create_incident_ticket", { title: "first" })).status, "RESPONSE_RETAINED");
  assert.equal(calls(), 1);
  fail();
  const again = await g.run("create_incident_ticket", { title: "first" });
  assert.equal(reached, 2);
  uncertain(again, "earlier attempt");
  assert.equal(calls(), 1);
});

test("MR-220 (N2): the status of a known exactly-once job that fails (INSPECTION_DENIED) never says nothing was dispatched beside mayHaveCommitted", async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-n2-")));
  const gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"), { mode: "exactly-once" });
  const g = await createGateway({ ...f.config, local: f.local });
  gateways.push(g);
  assert.equal((await g.run("create_incident_ticket", { title: "first" })).status, "RESPONSE_RETAINED");
  await f.owner.revoke("inspect");
  const r = g.status("create_incident_ticket");
  assert.equal(r.reason, "INSPECTION_DENIED", JSON.stringify(r));
  assertUnknown(r, "status");
});
