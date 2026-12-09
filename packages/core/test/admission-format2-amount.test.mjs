/**
 * Format-2 wire Amount strings at the admission facade (spec 02 §7.3 step 3, SPEC §3.3).
 *
 * A format-2 admission proof records the request's amount as its decimal wire string. Re-proposing that admission
 * must reach the RETRY short-circuit (and a changed amount the early INTENT_MISMATCH) whether the amount arrives as
 * the wire string or as the engine bigint, exactly as replay compares it. Before the fix the string form skipped
 * both and fell through to CONFLICT (stale head) or to a fresh authorization (current head).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const A = await import("../src/admission.ts");
const { createLocalOwner, createLocalDomain } = await import("../src/owner.ts");
const { openLocalSimulation, commitTerms } = await import("../src/simulation.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { openHistoryStore } = await import("../src/store.ts");

const norm = (v) => JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? { $bigint: x.toString() } : x)));

/** A format-2 history with one admitted (simulated) intent for 62 units, and the input that re-proposes it. */
async function admittedFixture(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-d3-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  let clock = 1_800_000_000_000;
  const now = () => clock;
  const domain = createLocalDomain();
  const options = { historyFile, domain, owner: "owner", controller: "operator", now };
  const owner = await createLocalOwner(options);
  const key = generateKeyPair("ed25519", "k:1");
  await owner.createAgent({ id: "a" });
  await owner.createRole({ id: "r" });
  await owner.appoint({ agent: "a", role: "r", tenure: "r:1", number: 1 });
  await owner.admitRuntime({ session: "s:1", agent: "a", epoch: 1, key: "k:1", credential: key.credential, scheme: "ed25519", expiresAt: clock + 3_600_000 });
  await owner.grant({ id: "g", to: "a", actions: ["pay"], resources: ["vendor:1"], expiresAt: clock + 3_600_000 });
  owner.close();
  clock += 1_000;
  const sim = openLocalSimulation({ ...options, session: "s:1", signHash: signHashWith(key) });
  const run = await sim.run({ id: "op-1", action: "pay", resource: "vendor:1", role: "r", tenure: "r:1", termsCommitment: commitTerms({ t: 1 }), amount: 62n });
  assert.equal(run.status, "SIMULATION_RESULT");
  const state = openHistoryStore(historyFile).state();
  assert.equal(state.format, "irontrellis-event/2");
  const admission = state.events.find((e) => e.type === "TRANSACTION_INTENT_ADMITTED");
  const proof = admission.data.authorizationProof;
  assert.equal(proof.request.amount, "62", "a format-2 proof records the amount as the wire string");
  const input = {
    operationVersion: A.INTENT_ADMISSION_VERSION,
    expectedHistoryHead: admission.data.expectedHistoryHead,
    admissionEventId: admission.id,
    domain: proof.domain,
    policyVersion: proof.policyVersion,
    request: proof.request,
    evaluationTime: state.head.canonicalTime,
    binding: {
      runtimeSessionId: proof.runtimeSessionId, credentialKeyId: proof.credentialKeyId, controlEpoch: proof.controlEpoch,
      roleId: proof.roleId, roleTenureId: proof.roleTenureId, intentId: proof.intentId, nonce: proof.nonce,
      runtimeSignature: admission.data.runtimeSignature,
    },
  };
  return { state, admission, input };
}
const withAmount = (input, amount, head) => ({ ...input, ...(head ? { expectedHistoryHead: head } : {}), request: { ...input.request, amount } });
/** The state form, checked equal to the portable form over the same events. */
const propose = (state, input) => {
  const result = A.proposeIntentAdmissionState(state, input);
  assert.deepEqual(norm(result), norm(A.proposeIntentAdmission({ ...input, events: state.events })), "state and portable forms agree");
  return result;
};

test("format 2: re-proposing an admitted intent with the wire amount string is RETRY (stale and current head)", async (t) => {
  const { state, admission, input } = await admittedFixture(t);
  for (const head of [undefined, state.head]) {
    const result = propose(state, withAmount(input, "62", head));
    assert.equal(result.status, "RETRY", `head ${head ? "current" : "stale"}: ${JSON.stringify(norm(result)).slice(0, 200)}`);
    assert.equal(result.intentId, input.binding.intentId);
    assert.equal(result.existingAdmissionEventId, admission.id);
  }
});

test("format 2: the engine bigint amount stays RETRY (control)", async (t) => {
  const { state, input } = await admittedFixture(t);
  for (const head of [undefined, state.head]) assert.equal(propose(state, withAmount(input, 62n, head)).status, "RETRY");
});

test("format 2: a different amount is the early INTENT_MISMATCH in either form, never RETRY", async (t) => {
  const { state, input } = await admittedFixture(t);
  for (const amount of ["63", 63n]) {
    const result = propose(state, withAmount(input, amount, state.head));
    assert.notEqual(result.status, "RETRY");
    assert.match(JSON.stringify(norm(result)), /INTENT_MISMATCH/, `amount ${String(amount)}`);
  }
});

test("format 2: a malformed amount string is never read as the admitted intent", async (t) => {
  const { state, input } = await admittedFixture(t);
  for (const amount of ["062", "6.2", "-62", " 62", "1".repeat(79)]) {
    const result = propose(state, withAmount(input, amount, state.head));
    assert.notEqual(result.status, "RETRY", `amount ${JSON.stringify(amount)}`);
  }
});
