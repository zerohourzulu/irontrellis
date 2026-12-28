// Per-call mode with recorded calls: `recorded` says that the call went the recorded way, `outcomeRecorded` that the history holds its
// outcome. Every row compares the answer with the events that the history holds afterwards.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { setup, HOUR } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { outcomeRecorded } from "../dist/gateway-public-error.js";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { setH2AwaitHook } from "../../core/test/support/seams-live.mjs";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
const TOOL = "create_incident_ticket", title = { title: "Synthetic" };
const ADMITTED = ["TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED"], ANSWERED = [...ADMITTED, "TRANSACTION_INTENT_CONSUMED"];
async function fixture(t, options = { recordCalls: true }) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-outcome-recorded-"))), f = await setup(join(root, "case"), { mode: "per-call", ...options }), gateways = [];
  t.after(async () => { setH2AwaitHook(undefined); for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const calls = join(f.directory, "tickets.calls.jsonl");
  const state = () => { const store = openHistoryStore(f.config.historyFile, { inspect: true, witness: false }); try { return store.state(); } finally { store.close(); } };
  let seen = state().events.length;
  return {
    ...f, state,
    upstream: (behavior) => writeFileSync(join(f.directory, "tickets.control.json"), JSON.stringify(behavior), { mode: 0o600 }),
    sent: () => (existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").length : 0),
    /** The events that were added since the last look. */
    added() { const events = state().events.slice(seen); seen += events.length; return events; },
    async open(local = {}) { const g = await createGateway({ ...f.config, local: { ...f.local, ...local } }); gateways.push(g); return g; },
  };
}
/** Does something once, where the gateway waits next at this place. */
const once = (place, work) => { let done = false; setH2AwaitHook((name) => { if (name !== place || done) return undefined; done = true; return work(); }); return () => done; };
/** The command of docs/RECOVERY.md: what it says about this call. SUBMITTED: the history holds the outcome. ADMITTED: it does not. */
async function listed(f, id) {
  // Not spawnSync: the witness of the row answers from this process.
  const child = spawn(process.execPath, [CLI, "survives", "worker", "--history", f.config.historyFile], { stdio: ["ignore", "pipe", "pipe"], timeout: 60_000, env: { ...getDefaultEnvironment(), ...homeEnv(f.directory) } });
  let out = "", err = "";
  child.stdout.on("data", (d) => { out += d; }); child.stderr.on("data", (d) => { err += d; });
  const status = await new Promise((resolve, reject) => { child.on("error", reject); child.on("close", resolve); });
  return { status, line: out.split("\n").find((line) => line.includes(id))?.trim(), err };
}
const types = (events) => events.map((e) => e.type);
/** Whether the history holds an outcome of this call. */
const held = (state, id) => state.intentConsumptions.has(id) || state.intentOutcomeStates.has(id);
const fields = (a) => [a.status, a.canonicalDisposition, a.recorded, a.outcomeRecorded];

test("an answered call: the history holds its outcome, and the answer says so, also when the provider reported an error", async (t) => {
  const f = await fixture(t), g = await f.open();
  for (const error of [false, true]) {
    f.upstream({ error });
    const answer = await g.run(TOOL, title);
    assert.deepEqual(fields(answer), ["FORWARDED", "SUBMITTED", true, true]);
    assert.equal(answer.upstreamResult.isError, error);
    assert.deepEqual(types(f.added()), ANSWERED);
    assert.equal(held(f.state(), answer.operationId), true);
  }
  assert.equal(f.sent(), 2);
});

test("the session's end date passes during the call: the reply is there, its outcome is not in the history, and the answer says so", async (t) => {
  const f = await fixture(t), g = await f.open({ now: () => Date.now() + (f.sent() > 0 ? 365 * 24 * HOUR : 0) });
  const answer = await g.run(TOOL, title);
  assert.deepEqual(fields(answer), ["FORWARDED", "OUTCOME_UNKNOWN", true, false]);
  assert.equal(answer.upstreamResult.content[0].text, "Created local ticket 1: Synthetic");
  assert.deepEqual(types(f.added()), ADMITTED);
  assert.equal(held(f.state(), answer.operationId), false);
  assert.equal(f.sent(), 1);
});

test("the owner ends the session while the outcome is being recorded: the same answer", async (t) => {
  const f = await fixture(t), g = await f.open(), ended = once("settlement-sign", () => f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 }));
  const answer = await g.run(TOOL, title);
  assert.equal(ended(), true);
  assert.deepEqual(fields(answer), ["FORWARDED", "OUTCOME_UNKNOWN", true, false]);
  assert.equal(answer.upstreamResult.isError, false);
  assert.deepEqual(types(f.added()), [...ADMITTED, "CONTROL_EPOCH_ADVANCED"]);
  assert.equal(held(f.state(), answer.operationId), false);
});

test("contrast: the owner withdraws only the grant at that moment, and the outcome is still recorded", async (t) => {
  const f = await fixture(t), g = await f.open(), withdrawn = once("settlement-sign", () => f.owner.revoke("write"));
  const answer = await g.run(TOOL, title);
  assert.equal(withdrawn(), true);
  assert.deepEqual(fields(answer), ["FORWARDED", "SUBMITTED", true, true]);
  assert.deepEqual(types(f.added()), [...ADMITTED, "AUTHORITY_REVOKED", "TRANSACTION_INTENT_CONSUMED"]);
});

test("a lost reply: the history holds the call and no outcome", async (t) => {
  const f = await fixture(t), g = await f.open();
  f.upstream({ crash: true });
  const answer = await g.run(TOOL, title);
  assert.deepEqual(fields(answer), ["OUTCOME_UNKNOWN", "OUTCOME_UNKNOWN", true, false]);
  assert.equal("upstreamResult" in answer, false);
  assert.deepEqual(types(f.added()), ADMITTED);
  assert.equal(f.sent(), 1);
});

// The gateway looks at the permissions first, and Core looks again when it takes the call. `recorded` is true in both answers below. The
// history then holds at most the refusal, never the call; of the second refusal it holds nothing, because it equals the first.
test("the grant is withdrawn between the gateway's look and Core's: nothing is sent, and no outcome is claimed", async (t) => {
  const f = await fixture(t), g = await f.open();
  let withdrawn = once("gateway/await-036", () => f.owner.revoke("write"));
  const first = await g.run(TOOL, title), after = f.added();
  assert.equal(withdrawn(), true);
  assert.deepEqual(fields(first), ["DENIED", null, true, false]);
  assert.deepEqual(types(after), ["AUTHORITY_REVOKED", "REQUEST_REFUSED"]);
  assert.deepEqual(first.refusal, { recorded: true, eventId: after[1].id });

  await f.owner.grant({ id: "write-again", to: "worker", actions: ["create_ticket"], resources: ["queue:incident"], expiresAt: Date.now() + HOUR });
  f.added();
  withdrawn = once("gateway/await-036", () => f.owner.revoke("write-again"));
  const second = await g.run(TOOL, title);
  assert.equal(withdrawn(), true);
  assert.deepEqual(fields(second), ["DENIED", null, true, false]);
  assert.deepEqual(second.refusal, { recorded: false, reason: "COALESCED" });
  assert.deepEqual(types(f.added()), ["AUTHORITY_REVOKED"]);

  const state = f.state();
  for (const { operationId } of [first, second]) assert.deepEqual([state.intentDeclarations.has(operationId), state.intentAdmissions.has(operationId), held(state, operationId)], [false, false, false]);
  assert.equal(f.sent(), 0);
});

test("a witness fails after the outcome was written: the answer does not confirm it, and irontrellis survives shows it", { timeout: 60_000 }, async (t) => {
  const witness = await startFakeWitness({ name: "outcome-recorded" });
  t.after(() => witness.close());
  const f = await fixture(t);
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: 0 });
  f.added();
  const g = await f.open(), failed = once("gateway/witness-final-query", async () => { await new Promise((r) => setTimeout(r, 1500)); witness.down = true; });
  const answer = await g.run(TOOL, title);
  assert.equal(failed(), true);
  assert.deepEqual(fields(answer), ["OUTCOME_UNKNOWN", "OUTCOME_UNKNOWN", true, false]);
  assert.equal(answer.reason, "WITNESS_UNAVAILABLE");
  assert.equal(answer.durablyRecordedBefore.operationId, answer.operationId);
  assert.deepEqual(types(f.added()), ANSWERED);
  assert.equal(held(f.state(), answer.operationId), true);
  const early = await listed(f, answer.operationId);
  assert.notEqual(early.status, 0, "the command waits for the witness too");
  assert.match(early.err, /WITNESS_UNAVAILABLE/);
  witness.down = false;
  assert.deepEqual(await listed(f, answer.operationId), { status: 0, line: answer.operationId + " SUBMITTED · actor worker", err: "" });
  assert.equal(f.sent(), 1);

  const other = await fixture(t), h = await other.open(), ended = once("settlement-sign", () => other.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 }));
  const missing = await h.run(TOOL, title);
  assert.equal(ended(), true);
  assert.deepEqual(fields(missing), ["FORWARDED", "OUTCOME_UNKNOWN", true, false]);
  assert.deepEqual(await listed(other, missing.operationId), { status: 0, line: missing.operationId + " ADMITTED · actor worker", err: "" });
});

test("answers that say nothing about a recorded call carry no outcomeRecorded", async (t) => {
  const f = await fixture(t), g = await f.open(), ended = once("gateway/await-036", () => f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 }));
  const refused = await g.run(TOOL, title);
  assert.equal(ended(), true);
  assert.equal(refused.reason, "RUNTIME_NOT_CURRENT");
  assert.deepEqual(["recorded" in refused, "outcomeRecorded" in refused], [false, false]);
  const plain = await fixture(t, {}), unrecorded = await (await plain.open()).run(TOOL, title);
  assert.deepEqual([unrecorded.status, unrecorded.recorded, "outcomeRecorded" in unrecorded], ["FORWARDED", false, false]);
});

test("outcomeRecorded is true for Core's four recorded results only", () => {
  for (const result of ["SUBMITTED", "FAILED", "RETRY", "TERMINAL"]) assert.equal(outcomeRecorded(result), true, result);
  for (const result of ["OUTCOME_UNKNOWN", "NOT_INVOKED", "IDEMPOTENCY_FINGERPRINT_CONFLICT", "submitted", "toString", "", null, undefined, true, ["SUBMITTED"]]) assert.equal(outcomeRecorded(result), false, String(result));
});
