// SESSION-WITNESS-GATE (Astra-Sec 20261109T200931Z, option 2): while a remote witness's sticky head refusal fails the
// two-gate test, every session-signed step that creates authority or can begin a new external effect is refused (intent
// declaration, admission, resume, the dispatch start: checked again at invoke), and the duty-creating runtime writes are
// refused; records of what already happened always go through. Pooled and fresh handles alike. Real fake witnesses over
// HTTP, no seams.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalExecutionPool } = await import("../src/adapter.ts");
const { openHistoryStore, witnessSessionOf } = await import("../src/store.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { NON_OWNER_WRITE_CLASS, nonOwnerWriteInitiates } = await import("../src/session-write-class.ts");
const { EVENT_TYPES } = await import("../src/types.ts");
const { appendEvent, configuration, witnessBeforeWrite } = await import("../src/owner.ts");
const { witnessBindingEvent } = await import("../src/witness-session.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { readFileSync } = await import("node:fs");

async function setup(t, label, witnessCount = 1, quorum) {
  const witnesses = [];
  for (let i = 0; i < witnessCount; i += 1) {
    const w = await startFakeWitness({ name: `${label}-${i}`, seed: 9400 + 10 * i + label.length });
    t.after(() => w.close());
    witnesses.push(w);
  }
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-sg-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const policy = { witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", maxUnwitnessedEvents: 1000, ...(quorum === undefined ? {} : { quorum }) };
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => 100 };
  const owner = await core.createLocalOwner({ ...config, witness: policy });
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "sg-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  await owner.flush();
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  let n = 0;
  /** The owner write that meets the witness's refusal: COMMITTED_WITH_FINDING, and the refusal record is now sticky. */
  const refuse = async () => {
    for (const w of witnesses.slice(0, 1)) w.rejectHeads = "HEAD_REFUSED_BY_TEST";
    n += 1;
    await assert.rejects(owner.createAgent({ id: `agent:refused-${n}` }), (e) => e.code === "COMMITTED_WITH_FINDING");
  };
  return { witnesses, owner, local, config, policy, refuse, history: () => owner.exportHistory() };
}
const operation = (n) => ({ id: `operation:${n}`, intentId: `intent:${n}`, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: `sg ${n}` }) });
const hooks = (beforeInvoke) => ({ resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { if (beforeInvoke !== undefined) await beforeInvoke(); return { status: "READY" }; } });
const caught = async (fn) => { try { return { value: await fn() }; } catch (error) { return { error }; } };
const headRefused = (e) => e?.code === "WITNESS_REJECTED" && e?.detail?.reason === "HEAD_REFUSED";
/** Both paths: a fresh handle per run, and one pool opened before the refusal (prepareWitness first, as the gateway). */
const PATHS = {
  fresh: () => ({ handle: async (s, adapter, before) => core.openLocalExecution(s.local, adapter, "REMOTE_REPORT", hooks(before)), close() {} }),
  pooled: (s) => {
    const pool = createLocalExecutionPool(s.local);
    return { handle: async (_s, adapter, before) => { await pool.prepareWitness(); return pool.open(s.local.signHash, adapter, "REMOTE_REPORT", hooks(before)); }, close: () => pool.close() };
  },
};

// ---------------------------------------------------------------- the classification
// Astra-Sec 20261109T205550Z (AMEND): seven rows moved, classified by effect rather than by the legacy POWER_REDUCING_TYPES.
const MOVED_TO_INITIATES = ["AGENT_UNAPPOINTED", "AUTHORITY_REVOKED", "AGENT_TERMINATED", "WITNESSES_UNBOUND", "BUDGET_UPDATED", "BUDGET_CLOSED"];
const MOVED_TO_RECORDS = ["BUDGET_DECLARED"];
test("classification: every event type is classified, 30 INITIATES / 22 RECORDS (2.4 storage plus relay r4); the five duty-creating types, intent declaration and admission initiate; the records the ruling names pass", () => {
  for (const type of EVENT_TYPES) assert.ok(Object.hasOwn(NON_OWNER_WRITE_CLASS, type), `${type} is classified`);
  for (const type of ["TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED", "OBLIGATION_CREATED", "OBLIGATION_PERFORMANCE_ASSIGNED", "ATTEMPT_DUTY_CREATED", "ATTEMPT_DUTY_ASSIGNED", "ATTEMPT_DUTY_POLICY_ACTIVATED"])
    assert.equal(nonOwnerWriteInitiates([type]), true, type);
  for (const type of ["TRANSACTION_INTENT_CONSUMED", "TRANSACTION_OUTCOME_RECORDED", "RECEIPT_RECORDED", "EFFECT_RECORDED", "COUNTERPARTY_RECEIPT_RECORDED", "RECONCILIATION_OBSERVED",
    "OUTCOME_OBSERVATION_RECORDED", "OBLIGATION_STATUS_RECORDED", "ATTEMPT_DUTY_REVIEW_CLOSED", "ATTEMPT_DUTY_DISPOSITION_RECORDED", "ATTEMPT_DUTY_CONTEST_RECORDED",
    "REQUEST_REFUSED", "REFUSALS_RATE_LIMITED", "ADMISSION_LAPSE_RECORDED", "OVERRIDE_DISPOSITION_RECORDED", "CONTROL_EPOCH_ADVANCED", "COUNTERPARTY_RETIRED", "STATE_CHECKPOINT"])
    assert.equal(nonOwnerWriteInitiates([type]), false, type);
  const counts = { INITIATES: 0, RECORDS: 0 };
  for (const type of EVENT_TYPES) counts[NON_OWNER_WRITE_CLASS[type]] += 1;
  // Exact delta from the prior 48-type inventory: relay policy and result
  // enable effects; intent and compensation record relay state (session-write-class.ts).
  const relayClasses = { RELAY_POLICY_SET: "INITIATES", RELAY_RESULT_RECORDED: "INITIATES",
    RELAY_INTENT_RECORDED: "RECORDS", RELAY_COMPENSATION_RECORDED: "RECORDS" };
  for (const [type, expected] of Object.entries(relayClasses)) {
    assert.ok(EVENT_TYPES.includes(type), type);
    assert.equal(NON_OWNER_WRITE_CLASS[type], expected, type);
    assert.equal(nonOwnerWriteInitiates([type]), expected === "INITIATES", type);
  }
  assert.equal(EVENT_TYPES.length, 52);
  assert.deepEqual(counts, { INITIATES: 30, RECORDS: 22 });
  // Fail closed: no types, an unknown type, a mixed batch.
  assert.equal(nonOwnerWriteInitiates([]), true);
  assert.equal(nonOwnerWriteInitiates(["SOMETHING_NEW"]), true);
  assert.equal(nonOwnerWriteInitiates(["RECEIPT_RECORDED", "TRANSACTION_INTENT_ADMITTED"]), true);
});

test("the seven amended rows (Astra-Sec 205550Z): the six legacy power-reducing types that can expand power initiate; BUDGET_DECLARED records", () => {
  for (const type of MOVED_TO_INITIATES) { assert.equal(NON_OWNER_WRITE_CLASS[type], "INITIATES", type); assert.equal(nonOwnerWriteInitiates([type]), true, type); }
  for (const type of MOVED_TO_RECORDS) { assert.equal(NON_OWNER_WRITE_CLASS[type], "RECORDS", type); assert.equal(nonOwnerWriteInitiates([type]), false, type); }
});

test("after a head refusal, a writer without the owner key: the six moved types are refused, BUDGET_DECLARED passes the gate", { timeout: 60000 }, async (t) => {
  const s = await setup(t, "moved");
  await s.refuse();
  const store = openHistoryStore(s.local.historyFile, {});
  t.after(() => store.close());
  const session = witnessSessionOf(store), state = store.state();
  for (const type of MOVED_TO_INITIATES) assert.throws(() => session.guardWrite(state, [type]), headRefused, type);
  for (const type of MOVED_TO_RECORDS) assert.doesNotThrow(() => session.guardWrite(state, [type]), type);
  // A batch that mixes a record with a moved type is refused (fail closed on any initiating type).
  assert.throws(() => session.guardWrite(state, ["BUDGET_DECLARED", "BUDGET_CLOSED"]), headRefused);
});

/** A WITNESSES_UNBOUND for `verifierKey`, signed by the owner key over the current head: built as submitControlEvent does. */
async function presignedUnbinding(s, verifierKey) {
  const store = openHistoryStore(s.local.historyFile, { inspect: true, witness: false });
  const state = store.state(), head = state.head; store.close();
  const key = JSON.parse(readFileSync(`${s.local.historyFile}.owner-key.json`, "utf8"));
  const signer = signerFromKeyPair(keyPairFromPrivateKey(key.scheme, key.keyId, key.privateKey));
  const body = witnessBindingEvent({ action: "UNBIND", witnesses: [{ verifierKey }], policy: { quorum: 1, requireOnOpen: false, maxUnwitnessedEvents: 1000 } });
  const event = { id: `event:sg-unbind-${head.position + 1}`, type: body.type, timestamp: Math.max(100, head.canonicalTime), data: body.data };
  const challengeHash = core.controlAuthorizationHash({ domain: state.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
    previousHead: { hash: head.hash, position: head.position }, effectHash: core.controlEffectHash(event, state.hashAlgorithm) }, state.hashAlgorithm);
  const controlAuthorization = await core.authorizeControlEvent(signer, { challengeHash });
  return { state, head, event: Object.freeze({ ...event, data: Object.freeze({ ...core.controlEffect(event.data), controlAuthorization }) }) };
}

test("a pre-signed (owner-signed) WITNESSES_UNBOUND of the refusing member, appended by a writer WITHOUT the owner key after the refusal: refused WITNESS_REJECTED / HEAD_REFUSED, nothing written", { timeout: 60000 }, async (t) => {
  const s = await setup(t, "unbind");
  await s.refuse();
  const { state, head, event } = await presignedUnbinding(s, s.witnesses[0].verifierKey);
  const store = openHistoryStore(s.local.historyFile, {}); // no signer: not owner-keyed
  t.after(() => store.close());
  const config = configuration({ ...s.config });
  const before = s.history().length;
  await assert.rejects(appendEvent(store, config, state, event, head, true), headRefused);
  assert.equal(s.history().length, before, "nothing written: the refusing member cannot be unbound by a non-owner-keyed writer");
});

test("the pre-read round (accepted by Astra-Sec 205550Z) only before initiating writes: evidence and outcome appends never wait on the network", { timeout: 60000 }, async (t) => {
  const s = await setup(t, "preread");
  await s.refuse();
  const store = openHistoryStore(s.local.historyFile, {}); // no signer: not owner-keyed
  t.after(() => store.close());
  for (const types of [["RECEIPT_RECORDED"], ["TRANSACTION_INTENT_CONSUMED"], ["OUTCOME_OBSERVATION_RECORDED"], ["RECONCILIATION_OBSERVED"], ["REQUEST_REFUSED"], ["ATTEMPT_DUTY_DISPOSITION_RECORDED"], ["BUDGET_DECLARED"]])
    assert.equal(witnessBeforeWrite(store, types), undefined, `${types}: no round`);
  assert.equal(witnessBeforeWrite(store), undefined, "no types given: no round");
  const round = witnessBeforeWrite(store, ["TRANSACTION_INTENT_ADMITTED"]);
  assert.ok(round instanceof Promise, "an initiating write gets the read round while the refusal is active and failing");
  await round.catch(() => undefined);
});

test("the duty-creating runtime writes are refused for a writer without the owner key; status, observation, review, disposition and contest records pass", { timeout: 60000 }, async (t) => {
  const s = await setup(t, "duties");
  await s.refuse();
  const store = openHistoryStore(s.local.historyFile, {}); // no signer: a writer without the owner key, as a runtime session
  t.after(() => store.close());
  const session = witnessSessionOf(store), state = store.state();
  for (const type of ["OBLIGATION_CREATED", "OBLIGATION_PERFORMANCE_ASSIGNED", "ATTEMPT_DUTY_CREATED", "ATTEMPT_DUTY_ASSIGNED", "ATTEMPT_DUTY_POLICY_ACTIVATED", "TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED"])
    assert.throws(() => session.guardWrite(state, [type]), headRefused, type);
  for (const type of ["OBLIGATION_STATUS_RECORDED", "OUTCOME_OBSERVATION_RECORDED", "ATTEMPT_DUTY_REVIEW_CLOSED", "ATTEMPT_DUTY_DISPOSITION_RECORDED", "ATTEMPT_DUTY_CONTEST_RECORDED",
    "TRANSACTION_INTENT_CONSUMED", "RECEIPT_RECORDED", "RECONCILIATION_OBSERVED", "REQUEST_REFUSED", "REFUSALS_RATE_LIMITED", "ADMISSION_LAPSE_RECORDED"])
    assert.doesNotThrow(() => session.guardWrite(state, [type]), type);
  assert.throws(() => session.guardWrite(state, []), headRefused, "no types: fail closed");
  assert.throws(() => session.guardInitiation(state), headRefused, "a dispatch start");
});

// ---------------------------------------------------------------- execution, both paths
for (const [name, path] of Object.entries(PATHS)) {
  test(`${name}: after the sticky refusal a new run is refused (WITNESS_REJECTED / HEAD_REFUSED): nothing appended, no adapter call`, { timeout: 60000 }, async (t) => {
    const s = await setup(t, `run-${name}`);
    const p = path(s); t.after(() => p.close());
    assert.equal((await (await p.handle(s, core.createSimulatedAdapter())).run(operation(1))).invocation.status, "SUBMITTED");
    await s.refuse();
    const before = s.history().length, adapter = core.createSimulatedAdapter();
    const r = await caught(async () => (await p.handle(s, adapter)).run(operation(2)));
    assert.ok(headRefused(r.error), String(r.error ?? JSON.stringify(r.value)));
    assert.equal(s.history().length, before, "nothing appended");
    assert.equal(adapter.attempts.length, 0, "no external call");
  });

  test(`${name}: the refusal arriving after admission is caught again at the dispatch start: no adapter call`, { timeout: 60000 }, async (t) => {
    const s = await setup(t, `invoke-${name}`);
    const p = path(s); t.after(() => p.close());
    const adapter = core.createSimulatedAdapter();
    const r = await caught(async () => (await p.handle(s, adapter, () => s.refuse())).run(operation(1)));
    assert.ok(headRefused(r.error), String(r.error ?? JSON.stringify(r.value)));
    assert.equal(adapter.attempts.length, 0, "no external call");
    const types = s.history().map((e) => e.type);
    assert.ok(types.includes("TRANSACTION_INTENT_ADMITTED") && !types.includes("TRANSACTION_INTENT_CONSUMED"), types.join(","));
  });

  test(`${name}: a call dispatched before the refusal still records its outcome after it (the consumption appends)`, { timeout: 60000 }, async (t) => {
    const s = await setup(t, `record-${name}`);
    const p = path(s); t.after(() => p.close());
    const inner = core.createSimulatedAdapter();
    // The refusal lands while the adapter call is in flight: after the dispatch start (the writer lock is released once the
    // adapter's synchronous entry returns), before the disposition is recorded.
    const adapter = Object.defineProperties({}, { ...Object.getOwnPropertyDescriptors(inner),
      submit: { value: (x) => { const answer = inner.submit(x); return (async () => { await new Promise((r) => setImmediate(r)); await s.refuse(); return answer; })(); }, enumerable: true } });
    const r = await caught(async () => (await p.handle(s, adapter)).run(operation(1)));
    assert.equal(r.error, undefined, String(r.error));
    assert.equal(r.value.invocation.status, "SUBMITTED");
    assert.ok(s.history().some((e) => e.type === "TRANSACTION_INTENT_CONSUMED"), "the disposition is recorded after the refusal");
  });

  test(`${name}: an admission left undispatched before the refusal is not resumed after it: refused, no adapter call`, { timeout: 60000 }, async (t) => {
    const s = await setup(t, `resume-${name}`);
    const p = path(s); t.after(() => p.close());
    // The first run admits and stops before the dispatch (the host says NOT_DISPATCHED); the admission stays open.
    const stop = Object.freeze({ resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { return { status: "NOT_DISPATCHED", reason: "ACCESS_NOT_CURRENT" }; } });
    let first;
    if (name === "fresh") first = core.openLocalExecution(s.local, core.createSimulatedAdapter(), "REMOTE_REPORT", stop);
    else { const pool = createLocalExecutionPool(s.local); t.after(() => pool.close()); first = pool.open(s.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", stop); }
    assert.equal((await first.run(operation(1))).status, "NOT_DISPATCHED");
    await s.refuse();
    const before = s.history().length, adapter = core.createSimulatedAdapter();
    const r = await caught(async () => (await p.handle(s, adapter)).run(operation(1)));
    assert.ok(headRefused(r.error), String(r.error ?? JSON.stringify(r.value)));
    assert.equal(adapter.attempts.length, 0, "no external call");
    assert.equal(s.history().length, before, "nothing appended");
  });

  test(`${name}: 2-of-3 with one witness refusing: a healthy quorum is not frozen (runs continue)`, { timeout: 60000 }, async (t) => {
    const s = await setup(t, `quorum-${name}`, 3, 2);
    const p = path(s); t.after(() => p.close());
    await s.refuse();
    const r = await caught(async () => (await p.handle(s, core.createSimulatedAdapter())).run(operation(1)));
    assert.equal(r.error, undefined, String(r.error));
    assert.equal(r.value.invocation.status, "SUBMITTED");
  });
}
