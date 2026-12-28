// What the owner can do with a role after abandonSuccession (docs/reference/api-owner.md, "A handover in progress"). The
// abandonment closes the handover for the writer rule only (SUCCESSION_IN_PROGRESS). The retirement stays, and with it the
// succession lock on the retired agent's tenure: replay gives the role to the successor the rule names and to nobody else.
// These rows state today's answers through the public API, each one with an unchanged head after a refusal.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalOwner, openLocalOwner, createLocalDomain, openHistoryStore, replay, successionsInProgress } = core;
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");

const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, `0x${n.toString(16).padStart(64, "0")}`);
const O1 = pair("owner:1", 0x7201), O2 = pair("owner:2", 0x7202);
const byO2 = async (prepared) => [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];
const SUCC = { id: "h:1", rule: "rule:1", fromAgent: "bea", fromTenure: "shift:1", toAgent: "cal", toTenure: "shift:2", role: "reviewer", number: 2 };
const TRANSFER = { roleId: "reviewer", fromAgentId: "bea", fromRoleTenureId: "shift:1", toAgentId: "dan", toRoleTenureId: "shift:2", toTenureNumber: 2, principalId: "operations" };
const RULE_TO_DAN = { ruleId: "rule:dan", principalId: "operations", predecessorAgentId: "bea", successorAgentId: "dan", roleId: "reviewer",
  trigger: "AGENT_TERMINATED", permittedEventTypes: ["AGENT_TERMINATED", "ROLE_TRANSFERRED", "OBLIGATION_PERFORMANCE_ASSIGNED"] };
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

/** Two owner keys, both needed; bea is reviewer, rule:1 names cal as her successor, and cal is also writer (his successor: dan). */
async function base(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-abandoned-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const common = { historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1), witness: false };
  const first = await createLocalOwner({ ...common, coOwnerKeys: [{ keyId: O2.keyId, scheme: O2.scheme, credential: O2.credential }] });
  for (const id of ["bea", "cal", "dan"]) await first.createAgent({ id });
  for (const id of ["reviewer", "writer"]) await first.createRole({ id });
  await first.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await first.appoint({ agent: "cal", role: "writer", tenure: "writer:1", number: 1 });
  await first.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await first.declareSuccession({ id: "rule:writer", from: "cal", to: "dan", role: "writer" });
  await first.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const h = { handle: first, historyFile };
  /** Closes the handle and opens the file again: the next answers come from the written history. */
  h.reopen = () => { h.handle.close(); h.handle = openLocalOwner(common); };
  h.state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  h.record = async (type, data) => {
    const prepared = await h.handle.prepareControlEvent({ type, data });
    return h.handle.submitControlEvent(prepared, [await core.authorizeControlEvent(signerFromKeyPair(O1), prepared), ...(await byO2(prepared))]);
  };
  h.holder = (roleId) => { const s = h.state(), tenure = s.tenures.get(s.roles.get(roleId).currentTenureId); return [tenure.agentId, tenure.id, tenure.closed, tenure.successionLock?.successionRuleId]; };
  return h;
}
/** The handover h:1 with its retirement recorded, its transfer refused by the co-signer, and then abandoned. */
async function abandoned(t) {
  const h = await base(t);
  await assert.rejects(h.handle.succeed(SUCC, { authorize: async (p) => { if (p.event.id.endsWith(":transfer")) throw new Error("gone for good"); return byO2(p); } }), /gone for good/);
  assert.deepEqual(successionsInProgress(h.state()).map((s) => s.handoverId), ["h:1"]);
  await h.handle.abandonSuccession({ id: "h:1" }, { authorize: byO2 });
  assert.deepEqual(successionsInProgress(h.state()), [], "the writer rule no longer holds anything back");
  assert.deepEqual(h.holder("reviewer"), ["bea", "shift:1", false, "rule:1"], "the retired agent's tenure stays open and locked to rule:1");
  h.reopen();
  return h;
}
/** Refused by the transition rules (not by SUCCESSION_IN_PROGRESS), with nothing written. */
async function refused(h, attempt, reason) {
  const head = h.state().head;
  await assert.rejects(attempt(h), (e) => {
    assert.deepEqual([e.code, e.detail?.code], ["TRANSITION_REJECTED", "TRANSITION_INVALID"], e.message);
    assert.match(e.message, reason);
    return true;
  });
  assert.deepEqual(h.state().head, head, "nothing written");
}

const LOCKED = [
  ["an ordinary reassignment to another agent", (h) => h.record("ROLE_TRANSFERRED", { ...TRANSFER, transferKind: "REASSIGNMENT" }), /reassignment cannot carry a succession rule or lock/],
  ["an ordinary reassignment to the named successor", (h) => h.record("ROLE_TRANSFERRED", { ...TRANSFER, toAgentId: "cal", transferKind: "REASSIGNMENT" }), /reassignment cannot carry a succession rule or lock/],
  ["the unappointment of the retired agent", (h) => h.record("AGENT_UNAPPOINTED", { agentId: "bea", roleId: "reviewer", roleTenureId: "shift:1", principalId: "operations" }), /unappointment preconditions failed/],
  ["the appointment of another agent", (h) => h.record("AGENT_APPOINTED", { agentId: "dan", roleId: "reviewer", roleTenureId: "shift:2", tenureNumber: 2, principalId: "operations" }), /appointment preconditions failed/],
  ["a succession transfer to an agent rule:1 does not name", (h) => h.record("ROLE_TRANSFERRED", { ...TRANSFER, transferKind: "SUCCESSION", successionRuleId: "rule:1" }), /succession rule does not match the lock/],
];
for (const [what, attempt, reason] of LOCKED) {
  test(`after an abandoned handover: ${what} is refused, and the role stays with the retired agent`, async (t) => {
    const h = await abandoned(t);
    await refused(h, attempt, reason);
    assert.deepEqual(h.holder("reviewer"), ["bea", "shift:1", false, "rule:1"]);
  });
}

test("after an abandoned handover: a rule declared later for another successor is recorded, but neither a transfer nor a new handover can use it", async (t) => {
  const h = await abandoned(t);
  await h.record("SUCCESSION_RULE_DECLARED", RULE_TO_DAN);
  await refused(h, () => h.record("ROLE_TRANSFERRED", { ...TRANSFER, transferKind: "SUCCESSION", successionRuleId: "rule:dan" }), /succession rule does not match the lock/);
  await refused(h, () => h.handle.succeed({ ...SUCC, id: "h:2", rule: "rule:dan", toAgent: "dan" }, { authorize: byO2 }), /dry run, AGENT_TERMINATED.*termination preconditions failed; nothing was written/);
});

test("after an abandoned handover: the same succeed is still accepted and gives the role to the named successor; from him it is reassigned with an ordinary event", async (t) => {
  const h = await abandoned(t);
  await refused(h, () => h.handle.succeed({ ...SUCC, id: "h:2" }, { authorize: byO2 }), /dry run, AGENT_TERMINATED.*termination preconditions failed; nothing was written/);
  const done = await h.handle.succeed(SUCC, { authorize: byO2 });
  assert.deepEqual(done.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  assert.deepEqual(h.state().events.filter((e) => e.id.startsWith("handover:h:1:")).map((e) => e.id), ["handover:h:1:retire", "handover:h:1:abandoned", "handover:h:1:transfer", "handover:h:1:checkpoint"], "the transfer follows the abandonment");
  assert.deepEqual(h.holder("reviewer"), ["cal", "shift:2", false, undefined]);
  await h.record("ROLE_TRANSFERRED", { ...TRANSFER, fromAgentId: "cal", fromRoleTenureId: "shift:2", toRoleTenureId: "shift:3", toTenureNumber: 3, transferKind: "REASSIGNMENT" });
  assert.deepEqual(h.holder("reviewer"), ["dan", "shift:3", false, undefined]);
  assert.equal(replay(h.handle.exportHistory()).status, "ACCEPTED");
  assert.equal(h.handle.verify().ok, true);
});

test("after an abandoned handover whose named successor is retired too: no event gives the role to anybody; only a new role takes an agent", async (t) => {
  const h = await abandoned(t);
  await h.handle.succeed({ id: "h:writer", rule: "rule:writer", fromAgent: "cal", fromTenure: "writer:1", toAgent: "dan", toTenure: "writer:2", role: "writer", number: 2 }, { authorize: byO2 });
  await refused(h, () => h.handle.succeed(SUCC, { authorize: byO2 }), /dry run, ROLE_TRANSFERRED.*transfer preconditions failed; nothing was written/);
  await refused(h, () => h.record("AGENT_CREATED", { agentId: "cal", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 }), /agent cannot be created/);
  for (const [, attempt, reason] of LOCKED.filter(([what]) => !what.includes("to the named successor"))) await refused(h, attempt, reason);
  await refused(h, () => h.record("ROLE_CREATED", { roleId: "reviewer", principalId: "operations", exclusive: true }), /role cannot be created/);
  assert.deepEqual(h.holder("reviewer"), ["bea", "shift:1", false, "rule:1"]);
  await h.record("ROLE_CREATED", { roleId: "reviewer:2", principalId: "operations", exclusive: true });
  await h.record("AGENT_APPOINTED", { agentId: "dan", roleId: "reviewer:2", roleTenureId: "second:1", tenureNumber: 1, principalId: "operations" });
  assert.deepEqual(h.holder("reviewer:2"), ["dan", "second:1", false, undefined]);
  assert.equal(h.handle.verify().ok, true);
});
