// KNOWN-ISSUES 82: the portable receipt calls bounded every supplied history at 4,096 events, and portable verification
// bounded the issuance and observed histories together at 4,096 unless every history was format 1, so the usual
// format-2 call (the whole history twice) was INDETERMINATE / INVALID_INPUT past 2,048 events. Spec r5.2 gives a
// format-2 receipt no history bound. Now a format-1 or format-2 history is bounded by the caller's `maxEvents`, else by
// its genesis's `capacity.maxEvents`, else not at all, as the `*State` forms are; legacy keeps the reference's bounds
// (receipts.test.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalSimulation, commitTerms } = core;
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

/** A format-2 history with one recorded receipt (an amount-bearing intent), then `padding` owner writes after it. */
async function receiptHistory(t, padding, options = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki82-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 100;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => tick, witness: false,
    checkpointPolicy: { everyEvents: null }, ...options };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "key:1");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000_000 });
  await owner.grant({ id: "pay", to: "bea", actions: ["pay"], resources: ["vendor"], expiresAt: 10_000_000, maxAmount: 1000n, maxCumulativeAmount: 5000n });
  const runtime = openLocalSimulation({ ...config, session: "session:1", signHash: signHashWith(pair) });
  const pay = { id: "pay:1", intentId: "pay:1", action: "pay", resource: "vendor", role: "reviewer", tenure: "shift:1", termsCommitment: commitTerms({ subject: "pay:1" }), amount: 250n };
  assert.equal((await runtime.run(pay)).invocation.status, "SUBMITTED");
  const recorded = await runtime.recordReceipt(pay);
  assert.equal(recorded.recording.status, "ADMITTED");
  for (let i = 0; i < padding; i += 1) await owner.createAgent({ id: `pad:${i}` });
  return { events: owner.exportHistory(), artifact: recorded.artifact, domain: config.domain, time: tick, signer: { keyId: "key:1", signHash: signHashWith(pair) } };
}
const verification = (h, issuance, observed = issuance) => ({ operationVersion: core.RECEIPT_VERIFICATION_VERSION, artifact: h.artifact, expectedDomain: h.domain,
  verifierTime: h.time, issuanceEvents: issuance, observedEvents: observed });

test("KNOWN-ISSUES 82: portable verifyReceipt takes a whole format-2 history twice past 2,048 and past 4,096 events", async (t) => {
  const h = await receiptHistory(t, 4_200);
  assert.ok(h.events.length > 4_096, `${h.events.length} events`);
  const prefix = h.events.slice(0, 2_100);
  for (const events of [prefix, h.events]) {
    const verified = core.verifyReceipt(verification(h, events));
    assert.equal(verified.status, "EVALUATED", `${events.length} events: ${JSON.stringify(verified)}`);
    // The same answer as the state form, which never had the bound, over the same history.
    const { issuanceEvents, observedEvents, ...stateInput } = verification(h, events);
    assert.deepEqual(verified, core.verifyReceiptState(core.replay(events).state, stateInput), `${events.length} events`);
    assert.equal(verified.contentIntegrity.status, "PASS");
  }
  // Creation captures its events the same way (as record admission does): over the whole history, and refused by a smaller cap.
  const creation = { events: h.events, intentId: "pay:1", issuedAt: h.time, externalOutcome: "SIMULATED" };
  assert.equal(core.validateReceiptArtifact(await core.createReceipt(creation, h.signer)), "VALID");
  await assert.rejects(core.createReceipt(creation, h.signer, undefined, { maxEvents: 4_096 }), /Malformed local receipt creation input/);
  // The caller's cap bounds each history; a cap at the length is no bound.
  const capped = core.verifyReceipt(verification(h, h.events), undefined, { maxEvents: 4_096 });
  assert.deepEqual([capped.status, capped.code], ["INDETERMINATE", "INVALID_INPUT"]);
  assert.equal(core.verifyReceipt(verification(h, h.events), undefined, { maxEvents: h.events.length }).status, "EVALUATED");
  for (const bad of [{ maxEvents: 0 }, { maxEvents: 1.5 }, { maxEvents: "9" }, { other: 1 }, null]) {
    const refused = core.verifyReceipt(verification(h, prefix), undefined, bad);
    assert.deepEqual([refused.status, refused.code], ["INDETERMINATE", "INVALID_INPUT"], JSON.stringify(bad));
  }
});

test("KNOWN-ISSUES 82: without a caller cap, a format-2 history is bounded by its genesis's capacity.maxEvents", async (t) => {
  const h = await receiptHistory(t, 0, { maxEvents: 600 });
  assert.equal(core.verifyReceipt(verification(h, h.events)).status, "EVALUATED");
  // A supplied list longer than the history's declared capacity is refused at capture, before any replay.
  const forged = [...h.events, ...Array.from({ length: 601 - h.events.length }, () => h.events.at(-1))];
  const refused = core.verifyReceipt(verification(h, forged));
  assert.deepEqual([refused.status, refused.code], ["INDETERMINATE", "INVALID_INPUT"]);
  // With the caller's larger cap the list reaches replay, which refuses it for another reason.
  const replayed = core.verifyReceipt(verification(h, forged), undefined, { maxEvents: 10_000 });
  assert.notEqual(replayed.code, "INVALID_INPUT", JSON.stringify(replayed));
});
