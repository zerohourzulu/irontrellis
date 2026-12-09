import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSimulatedAdapter, commitTerms, openHistoryStore } from "@ramex-labs/irontrellis";
import { openGatewaySharedCore } from "../../core/dist/store.js";
import { resetStoreCountersForTests, storeCounters } from "../../core/test/support/seams-live.mjs";
import { createRecorder } from "../dist/records.js";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

async function fixture(t, extra = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-shared-recorder-")));
  let f, shared;
  t.after(async () => { if (shared) await shared.close().catch(() => {}); f?.owner.close(); rmSync(directory, { recursive: true, force: true }); });
  f = await setup(join(directory, "case"));
  shared = await openGatewaySharedCore({ ...f.local, ...extra, connectorSigner: f.connectorSigner });
  return { ...f, shared };
}

test("gateway recorder uses borrowed actor/connector writers without opening another history", async (t) => {
  const f = await fixture(t), backend = f.shared.recording();
  const recorder = createRecorder(f.local, f.connectorSigner, backend);
  await f.owner.revoke("read"); resetStoreCountersForTests();
  const refusal = await recorder.decision({ actorId: "worker", action: "read-document", resource: "document:incident" });
  assert.equal(refusal.recorded, true, JSON.stringify(refusal));
  const upstream = await recorder.upstreamRefusal({ actorId: "worker", action: "create-ticket", resource: "queue:incident" }, "UPSTREAM_TEST", { error: "synthetic" });
  assert.equal(upstream.recorded, true, JSON.stringify(upstream));
  assert.equal(storeCounters.fullReplays, 0);
  assert.equal(storeCounters.resumes, 0);
  const op = { id: "operation:recorded-effect", intentId: "intent:recorded-effect", action: "create-ticket", resource: "queue:incident", role: "analyst", tenure: "shift:1", termsCommitment: commitTerms({ synthetic: true }) };
  const simulator = createSimulatedAdapter(), adapter = { adapterProfile: simulator.adapterProfile, submit: (input) => simulator.submit(input), reconcile: (input) => simulator.reconcile(input) };
  assert.equal((await f.shared.run(op, adapter, { noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } })).invocation.status, "SUBMITTED");
  const effect = await recorder.effect(op.intentId, { metric: "count", unit: "items", amount: "1" }, { synthetic: true });
  assert.equal(effect.recorded, true, JSON.stringify(effect));
  assert.equal(storeCounters.fullReplays, 0);
  assert.equal(storeCounters.resumes, 0);
});

test("borrowed recorder without a connector cannot manufacture connector records", async (t) => {
  const f = await fixture(t);
  // Open a separate composite only for this no-connector configuration; every
  // recorder operation below must reuse that selected owner.
  await f.shared.close();
  const shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  const recorder = createRecorder(f.local, undefined, shared.recording()); resetStoreCountersForTests();
  assert.equal(await recorder.upstreamRefusal({ actorId: "worker", action: "create-ticket", resource: "queue:incident" }, "UPSTREAM_TEST", {}), undefined);
  assert.equal(await recorder.effect("intent:absent", { metric: "count", unit: "items", amount: "1" }, {}), undefined);
  assert.equal(await recorder.receipt("intent:absent", {}), undefined);
  assert.equal(storeCounters.fullReplays, 0);
});

test("gateway deadline response leaves late borrowed write owned and drained by composite close", async (t) => {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-recorder-deadline-")));
  let shared, f, release;
  const keepAlive = setTimeout(() => {}, 5000);
  t.after(async () => { clearTimeout(keepAlive); release?.(); if (shared) await shared.close().catch(() => {}); f?.owner.close(); rmSync(directory, { recursive: true, force: true }); });
  f = await setup(join(directory, "case")); await f.owner.revoke("read");
  const pending = new Promise((resolve) => { release = resolve; });
  const local = { ...f.local, refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 1 }, async signHash(hash) { await pending; return f.local.signHash(hash); } };
  shared = await openGatewaySharedCore(local);
  const recorder = createRecorder(local, undefined, shared.recording()); resetStoreCountersForTests();
  const result = await recorder.decision({ actorId: "worker", action: "read-document", resource: "document:incident" });
  assert.equal(result.recorded, false); assert.equal(result.reason, "SPOOLED");
  let closed = false; const closing = shared.close(); void closing.then(() => { closed = true; });
  await Promise.resolve(); assert.equal(closed, false, "deadline did not orphan the pending write");
  release(); await closing;
  assert.equal(storeCounters.fullReplays, 0);
  const fresh = openHistoryStore(local.historyFile);
  try { assert.equal(fresh.state().refusals.size, 1); } finally { fresh.close(); }
});

test("selected borrowed backend never falls back to opening a raw runtime when malformed", async (t) => {
  const f = await fixture(t); await f.owner.revoke("read");
  const recorder = createRecorder(f.local, f.connectorSigner, { ...f.shared.recording(), actor: undefined });
  resetStoreCountersForTests();
  const result = await recorder.decision({ actorId: "worker", action: "read-document", resource: "document:incident" });
  assert.equal(result.recorded, false);
  assert.equal(storeCounters.fullReplays, 0); assert.equal(storeCounters.resumes, 0);
});
