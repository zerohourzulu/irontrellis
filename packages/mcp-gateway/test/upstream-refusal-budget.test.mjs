// The Coordinator's ruling 20261122T123317Z (b): recorder.upstreamRefusal (an upstream refused a forwarded call; a CONNECTOR
// refusal with the upstream's code) runs within ONE recordBudgetMs from its entry, as item 3 made the other CONNECTOR paths do
// (SPEC r5.2 :908, A-38.1): the record gets what the prelude left and the actor's rate-limit counts what the record left
// (records.ts countsAfter). All asynchronous waits share one recordBudgetMs; this is not a hard wall-clock bound, because
// synchronous filesystem and CPU work and scheduler delay cannot be preempted (hence the control's tolerance). Before, the
// record had a budget and the count flush a second, full one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, rmSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { REFUSAL_POLICY_DEFAULTS, REFUSAL_SPOOL_VERSION, countIfRateLimited, openHistoryStore, pendingRateCounts, rateCountsOf, runningRateCount } from "@ramex-labs/irontrellis";
import { openGatewaySharedCore } from "../../core/dist/store.js";
import { createRecorder } from "../dist/records.js";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

test("ruling 20261122T123317Z (b), upstreamRefusal in one recordBudgetMs: an upstream refusal whose CONNECTOR record lands near the deadline (the connector signer takes 400 ms of a 500 ms budget) while the actor has rate-limit counts waiting is answered within the one budget (plus the call's own work), not one budget for the record and another for the counts; the record lands; the counts are signed, pending or still running, none lost", async (t) => {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upstream-budget-")));
  let shared, f;
  t.after(async () => { if (shared !== undefined) await shared.close().catch(() => {}); f?.owner.close(); rmSync(directory, { recursive: true, force: true, maxRetries: 10 }); });
  f = await setup(join(directory, "case"));
  const budget = 500, slow = { ms: 0 }, history = f.local.historyFile;
  const connectorSigner = { session: f.connectorSigner.session, async signHash(hash) { if (slow.ms > 0) await new Promise((r) => setTimeout(r, slow.ms)); return f.connectorSigner.signHash(hash); } };
  const local = { ...f.local, refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: budget } };
  shared = await openGatewaySharedCore({ ...local, connectorSigner });
  const recorder = createRecorder(local, connectorSigner, shared.recording());
  // Counts waiting: RATE_LIMITED answers of the worker, counted in this process's running batch (what a flood leaves).
  for (let i = 0; i < 5; i++) countIfRateLimited(history, "worker", Date.now(), { recorded: false, reason: "RATE_LIMITED" });
  const counted = runningRateCount(history, "worker");
  assert.equal(counted, 5, "counts waiting");
  slow.ms = 400;
  const started = performance.now();
  const r = await recorder.upstreamRefusal({ actorId: "worker", action: "create-ticket", resource: "queue:incident" }, "QUEUE_CLOSED", { error: "synthetic" });
  const elapsed = performance.now() - started;
  t.diagnostic("answered in " + Math.round(elapsed) + " ms (budget " + budget + " ms): " + JSON.stringify(r));
  assert.equal(r.recorded, true, "the record landed within the budget: " + JSON.stringify(r));
  // Sweep row (SWEEP-WALL-CLOCK.md, high), left as it is on purpose: the bound is the product's promise (ruling 20261122T123317Z (b): an upstream refusal is answered within one recordBudgetMs, 500 ms here) plus 250 ms for the machine. A product promise is not loosened to make a
  // slow runner pass (the Coordinator's rule); a red here goes to the Builder as a product question, not a test-timing fix.
  assert.ok(elapsed < budget + 250, "answered within one budget: " + Math.round(elapsed) + " ms (budget " + budget + " ms)");
  slow.ms = 0;
  await recorder.drain();
  await shared.close(); // waits for the count write still running (the composite owns it)
  shared = undefined;
  const s = openHistoryStore(history, { inspect: true, witness: false });
  let signed, refusals;
  try { signed = rateCountsOf(s.state()).find((a) => a.actorId === "worker")?.total ?? 0; refusals = s.state().events.filter((e) => e.type === "REQUEST_REFUSED"); } finally { s.close(); }
  assert.deepEqual(refusals.map((e) => [e.data.refusalSource, e.data.connector.refusalCode, e.data.request.resource]), [["CONNECTOR", "QUEUE_CLOSED", "queue:incident"]], "the upstream refusal");
  assert.equal(signed + (pendingRateCounts(history).get("worker")?.count ?? 0) + runningRateCount(history, "worker"), counted, "the counts: signed " + signed + ", the rest pending or running, none lost");
});

// ---------------------------------------------------------------- MR-474 (named for Astra): timer-decided outcomes
// A cause or outcome comes from the timer's own result, never from a clock read after the timer fired (a timer can fire
// before performance.now() reaches its time on a loaded machine). Clock lag: from the moment the deciding timer is set, the
// clock the code reads afterwards lags 20 ms behind it, so a clock read after it still says time is left.

const frameAt = (stack, i) => stack.split("\n")[i] ?? "";
/** Lags performance.now() 20 ms from the moment the deciding timer (matched on its creation stack) is set. `fire`: that timer
 * fires at once on a virtual clock that jumps to its time (for a wait whose other side cannot be slowed). Restored in t.after. */
function clockLag(t, which, { fire = false } = {}) {
  const realSetTimeout = globalThis.setTimeout, own = Object.getOwnPropertyDescriptor(performance, "now"), realNow = performance.now.bind(performance);
  let shift = 0;
  const state = { on: false };
  Object.defineProperty(performance, "now", { configurable: true, writable: true, value: () => realNow() + shift });
  globalThis.setTimeout = function (fn, ms, ...args) {
    if (!state.on && which(new Error().stack ?? "")) {
      state.on = true;
      if (!fire) { shift = -20; return realSetTimeout.call(this, fn, ms, ...args); } // fires at its time; the clock reads 20 ms behind
      shift = (ms ?? 0) - 20; fn(...args); return realSetTimeout(() => {}, 0); // fires at its (virtual) time; the clock 20 ms behind it
    }
    return realSetTimeout.call(this, fn, ms, ...args);
  };
  t.after(() => { globalThis.setTimeout = realSetTimeout; if (own !== undefined) Object.defineProperty(performance, "now", own); else delete performance.now; });
  return state;
}
const signedOf = (history) => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return rateCountsOf(s.state()).find((a) => a.actorId === "worker")?.total ?? 0; } finally { s.close(); } };

test("MR-474 (5) gateway records.ts 201->202->163, clock lag: a template refusal recorded, its side line's wait decided by its timer: the counts get no budget (only made durable), no count event is signed", async (t) => {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-mr474-side-")));
  let shared, f;
  t.after(async () => { if (shared !== undefined) await shared.close().catch(() => {}); f?.owner.close(); rmSync(directory, { recursive: true, force: true, maxRetries: 10 }); });
  f = await setup(join(directory, "case"));
  const history = f.local.historyFile, local = { ...f.local, refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: 2000 } };
  shared = await openGatewaySharedCore({ ...local, connectorSigner: f.connectorSigner });
  const recorder = createRecorder(local, f.connectorSigner, shared.recording());
  for (let i = 0; i < 3; i++) countIfRateLimited(history, "worker", Date.now(), { recorded: false, reason: "RATE_LIMITED" });
  // The deciding timer: the side line's wait (within, called by connectorRefusal; not the record's bound, not the counts').
  const lag = clockLag(t, (stack) => frameAt(stack, 2).includes("/dist/records.js") && /at (async )?connectorRefusal /.test(stack) && !/at (async )?(bounded|countsAfter) /.test(stack), { fire: true });
  const r = await recorder.decision({ actorId: "worker", action: "create-ticket", resource: "queue:mr474" }, { template: "queue:${name}", code: "NO_AUTHORITY" });
  assert.equal(r?.recorded, true, "premise: the template refusal was recorded: " + JSON.stringify(r));
  assert.ok(lag.on, "premise: the side line's wait was set and decided by its timer, the clock lag switched on");
  await new Promise((resolve) => setTimeout(resolve, 600));
  await recorder.drain();
  await shared.close(); shared = undefined; // waits for a count write still running
  assert.equal(signedOf(history), 0, "a count event was signed after the side line's timer had used up the budget (the clock read 20 ms behind still said time was left)");
  assert.equal((pendingRateCounts(history).get("worker")?.count ?? 0) + runningRateCount(history, "worker"), 3, "the counts are made durable, none lost");
});

test("MR-474 (5) gateway records.ts 220->226/228, clock lag: the drain's write OUTLASTED its deadline (its timer decided): the call's own refusal gets no budget (spooled at once) and the counts get none", async (t) => {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-mr474-drain-")));
  let shared, f;
  t.after(async () => { if (shared !== undefined) await shared.close().catch(() => {}); f?.owner.close(); rmSync(directory, { recursive: true, force: true, maxRetries: 10 }); });
  f = await setup(join(directory, "case"));
  const history = f.local.historyFile, local = { ...f.local, refusalPolicy: { ...REFUSAL_POLICY_DEFAULTS, recordBudgetMs: 2000 } };
  shared = await openGatewaySharedCore({ ...local, connectorSigner: f.connectorSigner });
  // The session is current and its grants deny the call: the history-decided DENY path with one budget from entry (historyRefusal).
  const recorder = createRecorder(local, f.connectorSigner, shared.recording(), () => "NO_AUTHORITY");
  appendFileSync(history + ".refusals.spool", JSON.stringify({ version: REFUSAL_SPOOL_VERSION, refusalId: "0x" + randomBytes(32).toString("hex"), attemptedAt: Date.now(), request: { actorId: "worker", action: "read-document", resource: "document:mr474-drained" } }) + "\n");
  for (let i = 0; i < 3; i++) countIfRateLimited(history, "worker", Date.now(), { recorded: false, reason: "RATE_LIMITED" });
  // The deciding timer: the drain's deadline for its write (withinDeadline). The shared core queues the session's writes, so a
  // slow drain write would hold the refusal's own write back too: the timer fires at its time on the virtual clock instead
  // (the drain's write still running), and the clock the code reads lags 20 ms behind it.
  const lag = clockLag(t, (stack) => stack.includes("withinDeadline"), { fire: true });
  const r = await recorder.withoutSession({ actorId: "worker", action: "read-document", resource: "document:mr474-own" });
  assert.ok(lag.on, "premise: the drain's deadline timer was set and the clock lag switched on");
  assert.deepEqual(r, { recorded: false, reason: "SPOOLED" }, "the call's own refusal waited past the drain's deadline (the clock read 20 ms behind still said time was left): " + JSON.stringify(r));
  await new Promise((resolve) => setTimeout(resolve, 800)); // the drain's write and the refusal's own write land
  await recorder.drain();
  await shared.close(); shared = undefined;
  { const s = openHistoryStore(history, { inspect: true, witness: false }); try { assert.ok(s.state().events.some((e) => e.type === "REQUEST_REFUSED" && e.data.request.resource === "document:mr474-drained"), "premise: the drain's write was started (it lands)"); } finally { s.close(); } }
  assert.equal(signedOf(history), 0, "a count event was signed after the drain's timer had used up the budget");
  assert.equal((pendingRateCounts(history).get("worker")?.count ?? 0) + runningRateCount(history, "worker"), 3, "the counts are made durable, none lost");
});
