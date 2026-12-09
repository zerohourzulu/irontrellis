// evaluateReceiptPolicy (src/authority.ts, spec 02 §7.7): every proof-identity check, one field at a time.
//
// The history is format 2 with an intersection (grant "pay" requires "partner"), so the admitted proof carries a
// permission path, a recognized root, one intersection and effective constraints. Each case changes exactly one
// thing in that proof (or the evaluation time) and asserts `live: false` with the decisive authorities that check
// names, against a control evaluation of the unchanged proof that is live.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

const NOW = 100;
let fixture;
async function admitted() {
  if (fixture !== undefined) return fixture;
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-receipt-policy-")));
  const config = { historyFile: join(dir, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => NOW };
  const owner = await core.createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createAgent({ id: "cal" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "key:1");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000_000 });
  await owner.grant({ id: "partner", to: "bea", actions: ["pay"], resources: ["vendor"], expiresAt: 10_000_000, maxAmount: 900n, independent: false });
  await owner.grant({ id: "pay", to: "bea", actions: ["pay"], resources: ["vendor"], expiresAt: 10_000_000, maxAmount: 1000n, requires: ["partner"] });
  const runtime = core.openLocalSimulation({ ...config, session: "session:1", signHash: signHashWith(pair) });
  const op = { id: "pay:1", intentId: "pay:1", action: "pay", resource: "vendor", amount: 250n, role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: "pay:1" }) };
  assert.equal((await runtime.run(op)).invocation.status, "SUBMITTED");
  const events = owner.exportHistory();
  const replayed = core.replay(events);
  assert.equal(replayed.status, "ACCEPTED");
  const proof = events.find((e) => e.type === "TRANSACTION_INTENT_ADMITTED").data.authorizationProof;
  rmSync(dir, { recursive: true, force: true });
  fixture = { state: replayed.state, proof };
  return fixture;
}
/** The proof with `change` applied to a deep copy. */
const altered = (proof, change) => { const copy = structuredClone(proof); change(copy); return copy; };
const evaluate = async (change, at = NOW) => { const { state, proof } = await admitted(); return core.evaluateReceiptPolicy(state, altered(proof, change), at); };
const refused = (result, decisive, message) => {
  assert.equal(result.live, false, message);
  assert.deepEqual(result.decisiveAuthorityIds, decisive, `${message}: decisive authorities`);
};

test("receipt policy: the admitted proof (one permission path, one intersection) is live, with nothing decisive", async () => {
  const { state, proof } = await admitted();
  assert.equal(proof.permissionPath.length, 1);
  assert.equal(proof.intersections.length, 1);
  assert.equal(proof.intersections[0].requiredAuthorityId, "partner");
  assert.deepEqual(core.evaluateReceiptPolicy(state, proof, NOW), { live: true, checkedProhibitionIds: [], decisiveAuthorityIds: [], decisiveAgentIds: [] });
  assert.equal(core.evaluateReceiptPolicy(state, proof, NOW + 1_000).live, true, "later is live too");
  assert.equal(core.evaluateReceiptPolicy(state, proof, NOW - 1).live, false, "before the head's canonical time");
});

test("receipt policy: an evaluation time that is not a U53, or a proof for another domain, policy version or root recognition policy, is not live", async () => {
  for (const at of [-1, 1.5, Number.NaN, 2 ** 53]) refused(await evaluate(() => {}, at), [], `evaluation time ${at}`);
  refused(await evaluate((p) => { p.domain.deploymentId = "local:another"; }), [], "another deployment");
  refused(await evaluate((p) => { p.domain.version = "1"; }), [], "another domain version");
  refused(await evaluate((p) => { p.policyVersion = "irontrellis-local-owner/other"; }), [], "another policy version");
  // The state's own policy is ROOT_RECOGNITION_POLICY, so one changed proof field fails both comparisons.
  refused(await evaluate((p) => { p.rootRecognitionPolicy = "some-other-root-policy/1"; }), [], "another root recognition policy");
});

test("receipt policy: a proof whose terminal grant is missing, unknown, not independent or for another actor is not live", async () => {
  refused(await evaluate((p) => { p.permissionPath = []; }), [], "empty permission path");
  refused(await evaluate((p) => { p.permissionPath[0].authorityId = "nonexistent"; }), ["nonexistent"], "unknown terminal authority");
  // "partner" exists and is granted to bea, but only as an intersection partner (independent: false).
  refused(await evaluate((p) => { p.permissionPath[0].authorityId = "partner"; }), ["partner"], "terminal grant that is not effectively independent");
  // A proof that is otherwise exactly the partner grant's own graph (its path, root and constraints, no intersections):
  // only the independence check refuses it.
  refused(await evaluate((p) => {
    const partner = p.intersections[0];
    p.permissionPath = partner.path;
    p.recognizedRoot = partner.recognizedRoot;
    p.effectiveConstraints = partner.effectiveConstraints;
    p.intersections = [];
  }), ["partner"], "a self-consistent proof over the intersection-only grant");
  refused(await evaluate((p) => { p.request.actorId = "cal"; }), ["pay"], "request by another actor than the terminal grantee");
  refused(await evaluate((p) => { p.permissionPath[0].granteeId = "cal"; }), ["pay"], "terminal grantee rewritten");
});

test("receipt policy: a proof whose recognized root, permission path or intersection count differs from the graph is not live", async () => {
  refused(await evaluate((p) => { p.recognizedRoot.rootGrantEventId = "event:forged"; }), ["pay"], "recognized root");
  refused(await evaluate((p) => { p.recognizedRoot.principalId = "someone-else"; }), ["pay"], "recognized root principal");
  refused(await evaluate((p) => { p.permissionPath[0].constraints.maxAmount = "1001"; }), ["pay"], "permission path constraints");
  refused(await evaluate((p) => { p.permissionPath.unshift(structuredClone(p.permissionPath[0])); }), ["pay"], "permission path length");
  // One intersection too many: the graph's own intersections all match, only the count tells.
  refused(await evaluate((p) => { p.intersections.push(structuredClone(p.intersections[0])); }), ["pay"], "an extra intersection");
  // The intersection dropped: the count differs and the graph's intersection has no counterpart.
  refused(await evaluate((p) => { p.intersections = []; }), ["partner", "pay"], "a missing intersection");
});

test("receipt policy: a proof intersection that differs in any one field is not live, naming the required authority", async () => {
  const cases = {
    requiredAuthorityId: (i) => { i.requiredAuthorityId = "pay"; },
    requiredByAuthorityIds: (i) => { i.requiredByAuthorityIds = ["pay", "partner"]; },
    recognizedRoot: (i) => { i.recognizedRoot.rootGrantEventId = "event:forged"; },
    path: (i) => { i.path[0].constraints.maxAmount = "899"; },
    effectiveConstraints: (i) => { i.effectiveConstraints.maxAmount = "901"; },
  };
  for (const [field, change] of Object.entries(cases)) refused(await evaluate((p) => change(p.intersections[0])), ["partner"], `intersection ${field}`);
});

test("receipt policy: a proof whose overall effective constraints differ from the graph's is not live, naming the terminal authority", async () => {
  refused(await evaluate((p) => { p.effectiveConstraints.maxAmount = "1000"; }), ["pay"], "maxAmount widened to the terminal grant's");
  refused(await evaluate((p) => { p.effectiveConstraints.actions = ["pay", "refund"]; }), ["pay"], "an extra action");
  refused(await evaluate((p) => { p.effectiveConstraints.requiredIntersectionIds = []; }), ["pay"], "required intersections dropped");
});
