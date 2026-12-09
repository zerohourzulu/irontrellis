// rc3-int-06 gap pairs (the Coordinator's ruling after INTERACTIONS-01): the NEW-8 reconcileFencedAdmission path appends
// through appendEvent's `lockedPrecondition` (withExclusiveWriter → writer.appendAtExpectedHead). These two tests drive
// that path through a real fake witness:
//  (1) × the CHECKPOINT-OUTCOME-01 tail: a witness refusing the head of the ADMISSION_LAPSE_RECORDED append → the closure is
//      committed and the call raises COMMITTED_WITH_FINDING naming it (never a refusal, never plain success);
//  (2) × the sticky head refusal: once a witness has refused a head, a later reconcileFencedAdmission is refused
//      (WITNESS_REJECTED / HEAD_REFUSED) before anything is appended, as any other consequential write is.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

/** A history with a sync witness, and one admission fenced before dispatch (as admission-dispatch-boundary sets it up). */
async function fencedAdmission(t, name) {
  const w = await startFakeWitness({ name, seed: 8100 + name.length });
  t.after(() => w.close());
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-int06-reconcile-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let now = 100;
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => now,
    versionSet: "2.3", witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", maxUnwitnessedEvents: 1000 } };
  const owner = await core.createLocalOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "int06-reconcile-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 200 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 180 });
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  const operation = { id: "operation:42", intentId: "intent:42", action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1",
    termsCommitment: core.commitTerms({ subject: "int-06 reconcile × witness" }) };
  const adapter = core.createSimulatedAdapter();
  const hooks = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { await owner.advanceEpoch({ agent: "bea", from: 1, to: 2 }); return { status: "NOT_DISPATCHED", reason: "ACCESS_NOT_CURRENT" }; } };
  await core.openLocalExecution(local, adapter, "REMOTE_REPORT", hooks).run(operation);
  await owner.flush();
  assert.equal(adapter.attempts.length, 0, "fenced before dispatch");
  return { w, owner, config, operation, events: () => owner.exportHistory() };
}
const caughtOf = async (fn) => { try { await fn(); return undefined; } catch (error) { return error; } };

test("int-06 gap (1): reconcileFencedAdmission × a witness refusing its head → the lapse closure is committed and the call raises COMMITTED_WITH_FINDING", { timeout: 60000 }, async (t) => {
  const f = await fencedAdmission(t, "int06-tail");
  f.w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const caught = await caughtOf(() => f.owner.reconcileFencedAdmission(f.operation.intentId, () => {}));
  assert.equal(caught?.code, "COMMITTED_WITH_FINDING", String(caught));
  assert.equal(caught.detail.step, "the witness delivery");
  assert.equal(caught.detail.finding.cause ?? caught.detail.finding.code, "WITNESS_REJECTED", JSON.stringify(caught.detail.finding));
  const lapse = f.events().find((e) => e.type === "ADMISSION_LAPSE_RECORDED");
  assert.equal(lapse?.id, caught.detail.eventId, "the finding names the committed closure");
  assert.equal(core.replay(f.events()).state.admissionLapses.has(f.operation.intentId), true, "the closure is in the history");
});

test("int-06 gap (2): reconcileFencedAdmission × the sticky head refusal → refused (WITNESS_REJECTED / HEAD_REFUSED) before anything is appended", { timeout: 60000 }, async (t) => {
  const f = await fencedAdmission(t, "int06-sticky");
  f.w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const first = await caughtOf(() => f.owner.createAgent({ id: "cy" }));
  assert.equal(first?.code, "COMMITTED_WITH_FINDING", String(first)); // the refusal is now recorded
  const before = f.events().length;
  const caught = await caughtOf(() => f.owner.reconcileFencedAdmission(f.operation.intentId, () => {}));
  assert.deepEqual([caught?.code, caught?.detail?.reason], ["WITNESS_REJECTED", "HEAD_REFUSED"], String(caught));
  assert.equal(f.events().length, before, "nothing appended");
  assert.equal(core.replay(f.events()).state.admissionLapses.has(f.operation.intentId), false, "no closure recorded");
});
