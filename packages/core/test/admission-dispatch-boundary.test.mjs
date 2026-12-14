import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { setH2AwaitHook } from "#test-seams";
import { writerLockHolder } from "./support/writer-lock-holder.mjs";

const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { rebuildReplayState } = await import("../src/state-rebuild.ts");

function assertClosureSurvivesRebuild(events, full, intentId) {
  const records = core.stateRecordsOf(full.state).map(({ kind, key, record }) => ({ kind, key, record }));
  const rebuilt = rebuildReplayState(records, [...events]);
  assert.deepEqual(rebuilt.admissionLapses.get(intentId), full.state.admissionLapses.get(intentId));
  assert.equal(core.stateRootOf(rebuilt).root, core.stateRootOf(full.state).root);
  assert.equal(rebuilt.capacityIntents.get(intentId).has('TRANSACTION_OUTCOME_RECORDED'), true);
  for (let position = 0; position < events.length; position += 1) {
    const prefix = core.replay(events.slice(0, position + 1));
    assert.equal(prefix.status, 'ACCEPTED');
    assert.equal(core.rootAt(full.state, position), prefix.stateRoot, `root at ${position}`);
    const prefixRecords = core.stateRecordsOf(prefix.state).map(({ kind, key, record }) => ({ kind, key, record }));
    const restored = rebuildReplayState(prefixRecords, [...events]);
    assert.equal(core.stateRootOf(restored).root, prefix.stateRoot, `rebuilt prefix ${position}`);
    const continued = core.replayFrom(restored, events.slice(position + 1));
    assert.equal(continued.status, 'ACCEPTED', `replay from ${position}`);
    assert.equal(continued.stateRoot, full.stateRoot, `full root from ${position}`);
  }
}

async function fixture(t, grantExpiresAt, versionSet, maxEvents) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-dispatch-boundary-")));
  // Retain the synthetic fixture for later inspection.
  let now = 100;
  const config = {
    historyFile: join(directory, "history.jsonl"),
    domain: core.createLocalDomain(),
    owner: "operations",
    controller: "operator",
    now: () => now,
    ...(versionSet === undefined ? {} : { versionSet }),
    ...(maxEvents === undefined ? {} : { maxEvents }),
  };
  const owner = await core.createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "dispatch-test-session");
  await owner.admitRuntime({
    session: "session:1",
    agent: "bea",
    epoch: 1,
    key: "key:1",
    credential: pair.credential,
    expiresAt: 200,
  });
  await owner.grant({
    id: "read",
    to: "bea",
    actions: ["read"],
    resources: ["incident:42"],
    expiresAt: grantExpiresAt,
  });
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  const operation = {
    id: "operation:42",
    intentId: "intent:42",
    action: "read",
    resource: "incident:42",
    role: "reviewer",
    tenure: "shift:1",
    termsCommitment: core.commitTerms({ subject: "dispatch boundary regression" }),
  };
  return { owner, local, operation, setNow(value) { now = value; } };
}

const hooks = (duringBarrier) => ({
  resumeUndispatched: true,
  noDispatchStart: () => true,
  async beforeInvoke() {
    await duringBarrier();
    return { status: "READY" };
  },
});

test("revoking the admitting grant during the post-admission barrier must prevent adapter invocation", async (t) => {
  const f = await fixture(t, 180);
  const adapter = core.createSimulatedAdapter();
  const execution = core.openLocalExecution(f.local, adapter, "REMOTE_REPORT", hooks(async () => {
    await f.owner.revoke("read");
  }));

  const result = await execution.run(f.operation);
  const types = f.owner.exportHistory().map((event) => event.type);
  assert.equal(result.invocation.status, "NOT_INVOKED");
  assert.equal(adapter.attempts.length, 0);
  assert.ok(types.indexOf("TRANSACTION_INTENT_ADMITTED") < types.indexOf("AUTHORITY_REVOKED"));
  assert.equal(types.includes("TRANSACTION_INTENT_CONSUMED"), false);
});

for (const cleanupFails of [false, true]) test(`a live session closes a visible revocation; cleanup ${cleanupFails ? 'fails' : 'succeeds'}`, async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  let marker, cleared = false;
  const h = { ...hooks(async () => { await f.owner.revoke('read'); }), recordVisibleStop(record) {
    if (marker === undefined) marker = structuredClone(record);
    else assert.deepEqual(record, marker);
  }, clearRecordedStop(record) { assert.deepEqual(record, marker); if (cleanupFails) throw new Error('synthetic cleanup failure'); cleared = true; } };
  const result = await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  assert.equal(result.invocation.status, 'NOT_INVOKED');
  assert.equal(adapter.attempts.length, 0);
  assert.deepEqual(marker.lapses, [{ cause: 'REVOKED', authorityId: 'read' }]);
  const replay = core.replay(f.owner.exportHistory());
  assert.equal(replay.status, 'ACCEPTED');
  assert.equal(replay.state.admissionLapses.has(f.operation.intentId), true);
  assert.equal(replay.state.intentOutcomeStates.get(f.operation.intentId).terminal.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
  assert.equal(cleared, !cleanupFails);
  assertClosureSurvivesRebuild(f.owner.exportHistory(), replay, f.operation.intentId);
});

test('an interrupted wait closes a revoked admission when its session can sign', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  let marker, cleared = false;
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { await f.owner.revoke('read'); return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' }; },
    recordVisibleStop(record) { if (marker === undefined) marker = structuredClone(record); else assert.deepEqual(record, marker); },
    clearRecordedStop(record) { assert.deepEqual(record, marker); cleared = true; } };
  const result = await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  assert.equal(result.status, 'NOT_DISPATCHED');assert.equal(result.reason, 'STOPPED');
  assert.equal(adapter.attempts.length, 0);assert.equal(cleared, true);
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), true);
});

test('a session lapse closure remains available at the ordinary outcome cap', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  let marker, cleared = false;
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() {
      const store = core.openHistoryStore(f.local.historyFile);
      try {
        const initial = store.state(), admission = initial.intentAdmissions.get(f.operation.intentId);
        const reference = { kind: 'EVENT', eventId: admission.admissionEventId, eventType: 'TRANSACTION_INTENT_ADMITTED',
          position: admission.admissionEventPosition, historyHash: initial.eventHistoryHashes[admission.admissionEventPosition] };
        const binding = { runtimeSessionId: 'session:1', credentialKeyId: 'key:1', controlEpoch: 1 };
        for (let i = 0; i < core.MAX_OUTCOMES_PER_INTENT; i += 1) {
          const state = store.state(), head = state.head;
          const unsigned = { id: `outcome:cap:${i}`, type: 'TRANSACTION_OUTCOME_RECORDED', timestamp: head.canonicalTime,
            data: { intentId: f.operation.intentId, status: 'OUTCOME_UNKNOWN', attesterId: 'bea', evidenceReference: reference } };
          const hash = core.lifecycleAuthorizationHash(state.genesis.domain, unsigned, head, binding);
          const signature = await f.local.signHash(hash);
          store.appendAtExpectedHead({ ...unsigned, data: { ...unsigned.data, recordAuthorization: { ...binding, hash, signature } } }, head);
        }
      } finally { store.close(); }
      await f.owner.revoke('read');
      return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' };
    },
    recordVisibleStop(record) { if (marker === undefined) marker = structuredClone(record); else assert.deepEqual(record, marker); },
    clearRecordedStop() { cleared = true; } };
  const result = await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  const replay = core.replay(f.owner.exportHistory());
  assert.equal(replay.status, 'ACCEPTED');assert.equal(adapter.attempts.length, 0);
  assert.equal(replay.state.recordRefs.get(`intentOutcomes\u0000${f.operation.intentId}`).outcomes.length, core.MAX_OUTCOMES_PER_INTENT + 1);
  assert.equal(replay.state.admissionLapses.has(f.operation.intentId), true);
  assert.equal(result.status, 'NOT_DISPATCHED');
  assert.ok(marker);
});

test('the owner fallback remains closed at the outcome cap while the admitted session is current', async t => {
  const f = await fixture(t, 1000, '2.3'), adapter = core.createSimulatedAdapter();
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() {
      const store = core.openHistoryStore(f.local.historyFile);
      try {
        const initial = store.state(), admission = initial.intentAdmissions.get(f.operation.intentId);
        const reference = { kind: 'EVENT', eventId: admission.admissionEventId, eventType: 'TRANSACTION_INTENT_ADMITTED',
          position: admission.admissionEventPosition, historyHash: initial.eventHistoryHashes[admission.admissionEventPosition] };
        const binding = { runtimeSessionId: 'session:1', credentialKeyId: 'key:1', controlEpoch: 1 };
        for (let i = 0; i < core.MAX_OUTCOMES_PER_INTENT; i += 1) {
          const state = store.state(), head = state.head;
          const unsigned = { id: `owner-cap:${i}`, type: 'TRANSACTION_OUTCOME_RECORDED', timestamp: head.canonicalTime,
            data: { intentId: f.operation.intentId, status: 'OUTCOME_UNKNOWN', attesterId: 'bea', evidenceReference: reference } };
          const hash = core.lifecycleAuthorizationHash(state.genesis.domain, unsigned, head, binding);
          const signature = await f.local.signHash(hash);
          store.appendAtExpectedHead({ ...unsigned, data: { ...unsigned.data, recordAuthorization: { ...binding, hash, signature } } }, head);
        }
      } finally { store.close(); }
      return { status: 'NOT_DISPATCHED', reason: 'DELAYED' };
    } };
  await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  const before = f.owner.exportHistory();
  await assert.rejects(f.owner.reconcileFencedAdmission(f.operation.intentId, () => {}), e => e.code === 'TRANSITION_REJECTED' && e.detail?.reason === 'OWNER_RECONCILE_INELIGIBLE');
  assert.deepEqual(f.owner.exportHistory(), before);
  assert.equal(adapter.attempts.length, 0);
});

for (const spent of [false, true]) test(`owner closure at a full declared history with the outcome slot ${spent ? 'spent' : 'unused'}`, async t => {
  const f = await fixture(t, 1000, '2.3', 20), adapter = core.createSimulatedAdapter();
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; } };
  assert.equal((await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation)).status, 'NOT_DISPATCHED');
  if (spent) {
    const store = core.openHistoryStore(f.local.historyFile);
    try {
      const state = store.state(), admission = state.intentAdmissions.get(f.operation.intentId), head = state.head;
      const evidenceReference = { kind: 'EVENT', eventId: admission.admissionEventId, eventType: 'TRANSACTION_INTENT_ADMITTED',
        position: admission.admissionEventPosition, historyHash: state.eventHistoryHashes[admission.admissionEventPosition] };
      const binding = { runtimeSessionId: 'session:1', credentialKeyId: 'key:1', controlEpoch: 1 };
      const unsigned = { id: 'outcome:spent-slot', type: 'TRANSACTION_OUTCOME_RECORDED', timestamp: head.canonicalTime,
        data: { intentId: f.operation.intentId, status: 'OUTCOME_UNKNOWN', attesterId: 'bea', evidenceReference } };
      const hash = core.lifecycleAuthorizationHash(state.genesis.domain, unsigned, head, binding);
      const signature = await f.local.signHash(hash);
      store.appendAtExpectedHead({ ...unsigned, data: { ...unsigned.data, recordAuthorization: { ...binding, hash, signature } } }, head);
    } finally { store.close(); }
  }
  await f.owner.advanceEpoch({ agent: 'bea', from: 1, to: 2 });
  while (f.owner.exportHistory().length < 20) await f.owner.checkpoint();
  assert.ok(f.owner.exportHistory().length >= 20);
  assert.equal(f.owner.capacity().mode, 'CONTROL_ONLY');
  const result = await f.owner.reconcileFencedAdmission(f.operation.intentId, () => {});
  assert.ok(result.eventId);
  const replay = core.replay(f.owner.exportHistory());
  assert.equal(replay.status, 'ACCEPTED');
  assert.equal(replay.state.admissionLapses.has(f.operation.intentId), true);
  assert.equal(adapter.attempts.length, 0);
});

test('the owner can close a fenced admission only after the host checks dispatch under the writer lock', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { await f.owner.advanceEpoch({ agent: 'bea', from: 1, to: 2 }); return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' }; } };
  await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  let checks = 0, first;
  const result = await f.owner.reconcileFencedAdmission(f.operation.intentId, (binding) => {
    checks += 1;
    if (first === undefined) first = structuredClone(binding);
    else assert.deepEqual(binding, first);
  });
  assert.ok(result.eventId);assert.equal(checks, 2);assert.equal(adapter.attempts.length, 0);
  const replay = core.replay(f.owner.exportHistory());
  assert.equal(replay.status, 'ACCEPTED');assert.equal(replay.state.admissionLapses.has(f.operation.intentId), true);
  assert.ok(replay.state.events.some((event) => event.type === 'ADMISSION_LAPSE_RECORDED' && event.id === result.eventId));
  assertClosureSurvivesRebuild(f.owner.exportHistory(), replay, f.operation.intentId);
});

test('the owner host guard can refuse a dispatch attempt before a closure is signed', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { await f.owner.advanceEpoch({ agent: 'bea', from: 1, to: 2 }); return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' }; } };
  await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  await assert.rejects(f.owner.reconcileFencedAdmission(f.operation.intentId, () => { throw new Error('attempt exists'); }), error => error.message === 'attempt exists');
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), false);
  assert.equal(adapter.attempts.length, 0);
});

test('an asynchronous owner host guard is refused before a closure is written', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { await f.owner.advanceEpoch({ agent: 'bea', from: 1, to: 2 }); return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' }; } };
  await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  await assert.rejects(f.owner.reconcileFencedAdmission(f.operation.intentId, async () => {}), error => error.code === 'INVALID_INPUT');
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), false);
});

test('an attempt appearing while the owner signs prevents the closure append', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const h = { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { await f.owner.advanceEpoch({ agent: 'bea', from: 1, to: 2 }); return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' }; } };
  await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  let checks = 0;
  await assert.rejects(f.owner.reconcileFencedAdmission(f.operation.intentId, () => {
    checks += 1;if (checks === 2) throw Object.assign(new Error('attempt appeared'), { code: 'DISPATCH_STARTED' });
  }), error => error.code === 'TRANSITION_REJECTED' && error.detail?.reason === 'HOST_PRECONDITION_REFUSED' && error.detail?.hostCode === 'DISPATCH_STARTED');
  assert.equal(checks, 2);
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), false);
});

test("the admitting grant expires at the dispatch boundary and adapter invocation must not start", async (t) => {
  const f = await fixture(t, 110);
  const adapter = core.createSimulatedAdapter();
  const execution = core.openLocalExecution(f.local, adapter, "REMOTE_REPORT", hooks(async () => {
    f.setNow(110);
  }));

  const result = await execution.run(f.operation);
  assert.equal(result.invocation.status, "NOT_INVOKED");
  assert.equal(adapter.attempts.length, 0);
});

test('the admitted session expires at the dispatch boundary and adapter invocation does not start', async t => {
  const f = await fixture(t, 1000, '2.3'), adapter = core.createSimulatedAdapter();
  let marker;
  const h = { ...hooks(async () => { f.setNow(200); }),
    recordVisibleStop(record) { marker = structuredClone(record); },
    clearRecordedStop() { throw new Error('expired session cannot clear the stop'); } };
  const result = await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  assert.equal(result.invocation.status, 'NOT_INVOKED');
  assert.equal(adapter.attempts.length, 0);
  assert.ok(marker?.lapses.some(lapse => lapse.cause === 'FENCED'));
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), false);
});

for (const lapse of ['revoke', 'expire', 'fence']) for (const signerAvailable of [true, false])
  test(`a ${lapse} boundary with the session signer ${signerAvailable ? 'available' : 'unavailable'} never dispatches`, async t => {
    const f = await fixture(t, lapse === 'expire' ? 110 : 1000, '2.3'), adapter = core.createSimulatedAdapter();
    let marker, cleared = false;
    const local = { ...f.local, async signHash(hash) {
      if (!signerAvailable && marker !== undefined) throw new Error('synthetic signer unavailable after stop');
      return f.local.signHash(hash);
    } };
    const h = { ...hooks(async () => {
      if (lapse === 'revoke') await f.owner.revoke('read');
      else if (lapse === 'expire') f.setNow(110);
      else await f.owner.advanceEpoch({ agent: 'bea', from: 1, to: 2 });
    }), recordVisibleStop(record) { if (marker === undefined) marker = structuredClone(record); },
    clearRecordedStop() { cleared = true; } };
    const result = await core.openLocalExecution(local, adapter, 'REMOTE_REPORT', h).run(f.operation);
    assert.equal(result.invocation.status, 'NOT_INVOKED');
    assert.equal(adapter.attempts.length, 0);
    assert.ok(marker);
    const state = core.replay(f.owner.exportHistory()).state;
    const closureExpected = signerAvailable && lapse !== 'fence';
    assert.equal(state.admissionLapses.has(f.operation.intentId), closureExpected);
    if (!closureExpected) assert.equal(cleared, false);
  });

for (const scenario of ['unchanged', 'lowered', 'period rollover']) test(`the already-charged budget is rechecked after ${scenario}`, async t => {
  const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
  const subjects = { actorIds: ['bea'], roleIds: null, actions: ['read'], resources: null };
  const period = scenario === 'period rollover'
    ? { kind: 'FIXED_WINDOW', lengthMs: 10, originMs: 100, carryUnused: false, carryCap: null }
    : { kind: 'NONE' };
  await f.owner.declareBudget({ budgetId: 'budget:read', subjects, metric: null, period,
    amountCap: null, countCap: 1, perOperationCap: null, notBefore: null, expiresAt: null });
  const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', hooks(async () => {
    if (scenario === 'lowered') await f.owner.updateBudget({ budgetId: 'budget:read', subjects,
      amountCap: null, countCap: 0, perOperationCap: null, expiresAt: null });
    if (scenario === 'period rollover') f.setNow(110);
  }));
  const result = await execution.run(f.operation);
  if (scenario === 'lowered') {
    assert.equal(result.invocation.status, 'NOT_INVOKED');
    assert.match(result.invocation.reason, /BUDGET_COUNT_EXCEEDED/);
    assert.equal(adapter.attempts.length, 0);
  } else {
    assert.equal(adapter.attempts.length, 1, JSON.stringify(result));
  }
  const state = core.replay(f.owner.exportHistory()).state;
  assert.equal(state.budgetUsage.get('budget:read/0').count, 1);
  if (scenario === 'period rollover') assert.equal(state.budgetUsage.has('budget:read/1'), false);
});

for (const change of ['activates', 'is declared']) for (const cap of [0, 1])
  test(`a budget that ${change} after admission is checked without charging it (count cap ${cap})`, async t => {
    const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
    const subjects = { actorIds: ['bea'], roleIds: null, actions: ['read'], resources: null };
    const budget = { budgetId: 'budget:new', subjects, metric: null, period: { kind: 'NONE' },
      amountCap: null, countCap: cap, perOperationCap: null, expiresAt: null };
    if (change === 'activates') await f.owner.declareBudget({ ...budget, notBefore: 110 });
    const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', hooks(async () => {
      if (change === 'activates') f.setNow(110);
      else await f.owner.declareBudget({ ...budget, notBefore: null });
    }));
    const result = await execution.run(f.operation);
    if (cap === 0) {
      assert.equal(result.invocation.status, 'NOT_INVOKED');
      assert.match(result.invocation.reason, /BUDGET_COUNT_EXCEEDED/);
      assert.equal(adapter.attempts.length, 0);
    } else {
      assert.equal(adapter.attempts.length, 1, JSON.stringify(result));
    }
    const state = core.replay(f.owner.exportHistory()).state;
    assert.equal(state.budgetUsage.has('budget:new/0'), false, 'rechecking never charges the new budget');
  });

for (const change of ['lowered', 'newly declared']) for (const cap of [4n, 5n])
  test(`an amount budget ${change} after admission rechecks ${cap} without a second charge`, async t => {
    const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
    const subjects = { actorIds: ['bea'], roleIds: null, actions: ['read'], resources: null };
    const fields = { subjects, amountCap: 5n, countCap: null, perOperationCap: null, expiresAt: null };
    if (change === 'lowered') await f.owner.declareBudget({ budgetId: 'budget:amount', ...fields,
      metric: null, period: { kind: 'NONE' }, notBefore: null });
    const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', hooks(async () => {
      if (change === 'lowered') await f.owner.updateBudget({ budgetId: 'budget:amount', ...fields, amountCap: cap });
      else await f.owner.declareBudget({ budgetId: 'budget:amount', ...fields, amountCap: cap,
        metric: null, period: { kind: 'NONE' }, notBefore: null });
    }));
    const result = await execution.run({ ...f.operation, amount: 5n });
    if (cap === 4n) {
      assert.equal(result.invocation.status, 'NOT_INVOKED');
      assert.match(result.invocation.reason, /BUDGET_AMOUNT_EXCEEDED/);
      assert.equal(adapter.attempts.length, 0);
    } else {
      assert.equal(adapter.attempts.length, 1, JSON.stringify(result));
    }
    const state = core.replay(f.owner.exportHistory()).state;
    const usage = state.budgetUsage.get('budget:amount/0');
    if (change === 'lowered') assert.deepEqual({ amount: usage.amount, count: usage.count }, { amount: '5', count: 1 });
    else assert.equal(usage, undefined, 'rechecking never charges the new budget');
  });

for (const cap of [4n, 5n]) test(`a changed per-operation cap of ${cap} is rechecked before dispatch`, async t => {
  const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
  const subjects = { actorIds: ['bea'], roleIds: null, actions: ['read'], resources: null };
  const fields = { subjects, amountCap: 10n, countCap: 1, perOperationCap: 5n, expiresAt: null };
  await f.owner.declareBudget({ budgetId: 'budget:per-op', ...fields, metric: null, period: { kind: 'NONE' }, notBefore: null });
  const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', hooks(async () => {
    await f.owner.updateBudget({ budgetId: 'budget:per-op', ...fields, perOperationCap: cap });
  }));
  const result = await execution.run({ ...f.operation, amount: 5n });
  if (cap === 4n) {
    assert.equal(result.invocation.status, 'NOT_INVOKED');
    assert.match(result.invocation.reason, /BUDGET_PER_OPERATION_EXCEEDED/);
    assert.equal(adapter.attempts.length, 0);
  } else assert.equal(adapter.attempts.length, 1, JSON.stringify(result));
  const usage = core.replay(f.owner.exportHistory()).state.budgetUsage.get('budget:per-op/0');
  assert.deepEqual({ amount: usage.amount, count: usage.count }, { amount: '5', count: 1 });
});

test('a lowered budget can be closed only after rechecking the denial at the signed head', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const subjects = { actorIds: ['bea'], roleIds: null, actions: ['read'], resources: null };
  await f.owner.declareBudget({ budgetId: 'budget:read', subjects, metric: null, period: { kind: 'NONE' },
    amountCap: null, countCap: 1, perOperationCap: null, notBefore: null, expiresAt: null });
  let marker, cleared = false;
  const h = { ...hooks(async () => { await f.owner.updateBudget({ budgetId: 'budget:read', subjects,
    amountCap: null, countCap: 0, perOperationCap: null, expiresAt: null }); }),
    recordVisibleStop(record) { if (marker === undefined) marker = structuredClone(record); else assert.deepEqual(record, marker); },
    clearRecordedStop(record) { assert.deepEqual(record, marker); cleared = true; } };
  const result = await core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  assert.equal(result.invocation.status, 'NOT_INVOKED');assert.equal(adapter.attempts.length, 0);
  assert.deepEqual(marker.lapses, [{ cause: 'OTHER', code: 'BUDGET_COUNT_EXCEEDED' }]);
  const replay = core.replay(f.owner.exportHistory());
  assert.equal(replay.status, 'ACCEPTED');assert.equal(replay.state.admissionLapses.has(f.operation.intentId), true);
  assert.equal(cleared, true);
  const events = f.owner.exportHistory();
  const admissionAt = events.findIndex(e => e.type === 'TRANSACTION_INTENT_ADMITTED');
  const budgetAt = events.findIndex(e => e.type === 'BUDGET_DECLARED');
  const view = JSON.parse(JSON.stringify(core.exportView(events, { fromPosition: admissionAt, toPosition: events.length - 1,
    include: { fromRecords: true, toRecords: true, referencedEvents: true } })));
  assert.equal(core.verifyExportView(view).ok, true, 'OTHER closure view verifies');
  assert.ok(view.referencedEvents.some(ref => ref.position === budgetAt), 'closure requires the historical budget declaration');
  view.referencedEvents = view.referencedEvents.filter(ref => ref.position !== budgetAt);
  const missing = core.verifyExportView(view);
  assert.equal(missing.ok, false);
  assert.ok(missing.missingPositions?.includes(budgetAt), 'omitted historical budget is detected');
});

test('a policy denial that disappears during signing retains STOPPING and does not append a stale closure', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const subjects = { actorIds: ['bea'], roleIds: null, actions: ['read'], resources: null };
  await f.owner.declareBudget({ budgetId: 'budget:read', subjects, metric: null, period: { kind: 'NONE' },
    amountCap: null, countCap: 1, perOperationCap: null, notBefore: null, expiresAt: null });
  let marker, cleared = false, restored = false;
  const sign = f.local.signHash;
  const local = { ...f.local, async signHash(hash) {
    if (marker !== undefined && !restored) {
      restored = true;
      await f.owner.updateBudget({ budgetId: 'budget:read', subjects, amountCap: null, countCap: 1, perOperationCap: null, expiresAt: null });
    }
    return sign(hash);
  } };
  const h = { ...hooks(async () => { await f.owner.updateBudget({ budgetId: 'budget:read', subjects,
    amountCap: null, countCap: 0, perOperationCap: null, expiresAt: null }); }),
    recordVisibleStop(record) { if (marker === undefined) marker = structuredClone(record); else assert.deepEqual(record, marker); },
    clearRecordedStop() { cleared = true; } };
  const result = await core.openLocalExecution(local, adapter, 'REMOTE_REPORT', h).run(f.operation);
  assert.equal(result.invocation.status, 'NOT_INVOKED');assert.equal(adapter.attempts.length, 0);
  assert.equal(restored, true);assert.equal(cleared, false);assert.ok(marker);
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), false);
});

for (const change of ['revoke','expire']) test(`resumed undispatched admission respects ${change} before invocation`, async (t) => {
  const f = await fixture(t, change === 'expire' ? 110 : 180), adapter = core.createSimulatedAdapter();
  const waiting = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; },
  });
  assert.equal((await waiting.run(f.operation)).status, 'NOT_DISPATCHED');
  if (change === 'revoke') await f.owner.revoke('read'); else f.setNow(110);
  const resumed = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', hooks(async () => {}));
  const result = await resumed.run(f.operation);
  assert.equal(result.resumed, true);
  assert.equal(result.invocation.status, 'NOT_INVOKED');
  assert.equal(adapter.attempts.length, 0);
  assert.equal(f.owner.exportHistory().some(e => e.type === 'TRANSACTION_INTENT_CONSUMED'), false);
});

test('a dispatch marker appearing while the host waits yields reconciliation, not an undispatched claim', async (t) => {
  const f=await fixture(t,180), adapter=core.createSimulatedAdapter();let started=false;
  const execution=core.openLocalExecution(f.local,adapter,'REMOTE_REPORT',{
    resumeUndispatched:true,noDispatchStart:()=>!started,
    async beforeInvoke(){started=true;return {status:'NOT_DISPATCHED',reason:'STOPPED'};},
  });
  const result=await execution.run(f.operation);
  assert.equal(result.status,'RECONCILIATION_ONLY');assert.equal(result.reason,'DISPATCH_STATE_UNCERTAIN');
  assert.equal(adapter.attempts.length,0);
});

for (const resumed of [false, true]) test(`a dispatch marker appearing before READY does not start another submission (${resumed ? 'resumed' : 'fresh'})`, async (t) => {
  const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
  let started = false;
  if (resumed) {
    const waiting = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
      resumeUndispatched: true, noDispatchStart: () => !started,
      async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; },
    });
    assert.equal((await waiting.run(f.operation)).status, 'NOT_DISPATCHED');
  }
  const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    resumeUndispatched: true, noDispatchStart: () => !started,
    async beforeInvoke() { started = true; return { status: 'READY' }; },
  });
  const result = await execution.run(f.operation);
  if (resumed) assert.equal(result.status, 'RECONCILIATION_ONLY');
  else assert.equal(result.invocation.status, 'OUTCOME_UNKNOWN');
  assert.equal(adapter.attempts.length, 0);
});

test('an unreadable attempt marker after READY does not submit or close a lapsed admission', async t => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  let stops = 0;
  const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    noDispatchStart() { throw new Error('synthetic read failure'); },
    async beforeInvoke() { await f.owner.revoke('read'); return { status: 'READY' }; },
    recordVisibleStop() { stops++; },
  });
  const result = await execution.run(f.operation);
  assert.equal(result.invocation.status, 'OUTCOME_UNKNOWN');
  assert.equal(adapter.attempts.length, 0);
  assert.equal(stops, 0);
  assert.equal(core.replay(f.owner.exportHistory()).state.admissionLapses.has(f.operation.intentId), false);
});

test('a marker appearing after a resumed capability is minted still prevents submit', async t => {
  const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
  const waiting = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; },
  });
  assert.equal((await waiting.run(f.operation)).status, 'NOT_DISPATCHED');
  let checks = 0;
  const resumed = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    noDispatchStart() { checks++; return checks < 3; },
    async beforeInvoke() { return { status: 'READY' }; },
  });
  const result = await resumed.run(f.operation);
  assert.equal(checks, 3);
  assert.equal(result.invocation.status, 'OUTCOME_UNKNOWN');
  assert.equal(adapter.attempts.length, 0);
});

test('owner APIs refuse direct closure while an imported signed closure replays without changing authority or budget state', async (t) => {
  const f = await fixture(t, 180), adapter = core.createSimulatedAdapter();
  const waiting = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; },
  });
  assert.equal((await waiting.run(f.operation)).status, 'NOT_DISPATCHED');
  await f.owner.revoke('read');
  const before = core.replay(f.owner.exportHistory()).state;
  const admission = before.intentAdmissions.get(f.operation.intentId);
  const data = { intentId: f.operation.intentId,
    evidenceReference: { eventId: admission.admissionEventId, type: 'TRANSACTION_INTENT_ADMITTED',
      position: admission.admissionEventPosition, recordHash: before.eventHistoryHashes[admission.admissionEventPosition] },
    lapses: [{ cause: 'REVOKED', authorityId: 'read' }], observation: 'NOT_DISPATCHED_BY_THIS_HOST' };
  const refused = e => e.code === 'INVALID_INPUT' && e.detail?.reason === 'USE_ADMISSION_RECONCILE' &&
    e.message.includes('irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>');
  await assert.rejects(f.owner.prepareControlEvent({ type: 'ADMISSION_LAPSE_RECORDED', data }), refused);
  await assert.rejects(f.owner.submitControlEvent({ event: { type: 'ADMISSION_LAPSE_RECORDED' } }, []), refused);
  const key = core.loadOwnerKeyFile(core.ownerKeyPathFor(f.local.historyFile));
  const unsigned = { id: 'event:test:owner-closure', type: 'ADMISSION_LAPSE_RECORDED', timestamp: 100, data };
  const signed = await core.signControlEvent(key, unsigned, before.genesis.domain, before.head, before.hashAlgorithm);
  const result = core.replay([...f.owner.exportHistory(), signed]);
  assert.equal(result.status, 'ACCEPTED');
  const after = result.state;
  for (const field of ['authorities', 'authorityUsage', 'usageCounters', 'budgets', 'budgetUsage', 'runtimeSessions'])
    assert.deepEqual(after[field], before[field], `${field} must not change`);
  assert.ok(after.admissionLapses.has(f.operation.intentId));
  assert.equal(core.stateRecordsOf(after).find(r => r.kind === 'intent' && r.key === f.operation.intentId).record.status,
    'NOT_DISPATCHED_AUTHORITY_LAPSED');
  const duplicate = await core.signControlEvent(key, { ...unsigned, id: 'event:test:owner-closure-again' }, after.genesis.domain, after.head, after.hashAlgorithm);
  assert.equal(core.replay([...f.owner.exportHistory(), signed, duplicate]).status, 'REJECTED');
  assert.equal(adapter.attempts.length, 0);
});

for (const mode of ['incomplete-fence', 'false-other']) test(`imported owner closure rejects ${mode} causes`, async (t) => {
  const f = await fixture(t, 180, '2.3'), adapter = core.createSimulatedAdapter();
  const waiting = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; },
  });
  assert.equal((await waiting.run(f.operation)).status, 'NOT_DISPATCHED');
  if (mode === 'incomplete-fence') { await f.owner.revoke('read'); f.setNow(201); }
  const before = core.replay(f.owner.exportHistory()).state;
  const admission = before.intentAdmissions.get(f.operation.intentId);
  const data = { intentId: f.operation.intentId,
    evidenceReference: { eventId: admission.admissionEventId, type: 'TRANSACTION_INTENT_ADMITTED',
      position: admission.admissionEventPosition, recordHash: before.eventHistoryHashes[admission.admissionEventPosition] },
    lapses: mode === 'incomplete-fence' ? [{ cause: 'FENCED' }] : [{ cause: 'OTHER', code: 'BUDGET_AMOUNT_EXCEEDED' }],
    observation: 'NOT_DISPATCHED_BY_THIS_HOST' };
  const key = core.loadOwnerKeyFile(core.ownerKeyPathFor(f.local.historyFile));
  const unsigned = { id: `event:invalid:${mode}`, type: 'ADMISSION_LAPSE_RECORDED', timestamp: mode === 'incomplete-fence' ? 201 : 100, data };
  const signed = await core.signControlEvent(key, unsigned, before.genesis.domain, before.head, before.hashAlgorithm);
  const result = core.replay([...f.owner.exportHistory(), signed]);
  assert.equal(result.status, 'REJECTED');
  assert.equal(result.reason, mode === 'incomplete-fence' ? 'admission lapse list is incomplete or does not match this history' : 'OTHER does not match the current admitted denial');
});

test('sequential OTHER closures: retained replay timings',async t=>{
 const f=await fixture(t,1000,'2.3'),adapter=core.createSimulatedAdapter();const subjects={actorIds:['bea'],roleIds:null,actions:['read'],resources:null};
 await f.owner.declareBudget({budgetId:'budget:scale',subjects,metric:null,period:{kind:'NONE'},amountCap:null,countCap:1,perOperationCap:null,notBefore:null,expiresAt:null});
 const checkpoints=[];
 for(let i=0;i<6;i++){
  if(i>0)await f.owner.updateBudget({budgetId:'budget:scale',subjects,amountCap:null,countCap:i+1,perOperationCap:null,expiresAt:null});
  let marker;const h={...hooks(async()=>{await f.owner.updateBudget({budgetId:'budget:scale',subjects,amountCap:null,countCap:i,perOperationCap:null,expiresAt:null});}),recordVisibleStop(r){marker??=structuredClone(r);},clearRecordedStop(){}};
  const op={...f.operation,id:`scale-operation:${i}`,intentId:`scale-intent:${i}`};const result=await core.openLocalExecution(f.local,adapter,'REMOTE_REPORT',h).run(op);
  assert.equal(result.invocation.status,'NOT_INVOKED',JSON.stringify(result));assert.ok(marker);const history=f.owner.exportHistory();checkpoints.push(history);
 }
 for(const history of checkpoints){const r=core.replay(history);assert.equal(r.status,'ACCEPTED');}
 assert.equal(adapter.attempts.length,0);
});

test('sequential OTHER closures do not replay admission prefixes',async t=>{
 const f=await fixture(t,1000,'2.3'),adapter=core.createSimulatedAdapter();const subjects={actorIds:['bea'],roleIds:null,actions:['read'],resources:null};
 await f.owner.declareBudget({budgetId:'budget:scale',subjects,metric:null,period:{kind:'NONE'},amountCap:null,countCap:1,perOperationCap:null,notBefore:null,expiresAt:null});
 const checkpoints=[];
 for(let i=0;i<6;i++){
  if(i>0)await f.owner.updateBudget({budgetId:'budget:scale',subjects,amountCap:null,countCap:i+1,perOperationCap:null,expiresAt:null});
  let marker;const h={...hooks(async()=>{await f.owner.updateBudget({budgetId:'budget:scale',subjects,amountCap:null,countCap:i,perOperationCap:null,expiresAt:null});}),recordVisibleStop(r){marker??=structuredClone(r);},clearRecordedStop(){}};
  const op={...f.operation,id:`counter-operation:${i}`,intentId:`counter-intent:${i}`};const result=await core.openLocalExecution(f.local,adapter,'REMOTE_REPORT',h).run(op);
  assert.equal(result.invocation.status,'NOT_INVOKED');assert.ok(marker);checkpoints.push(f.owner.exportHistory());
 }
 const { admittedBudgetFacts } = await import('../src/budgets.ts');
 const { readAdmissionBudgetFacts } = await import('../src/state.ts');
 const last = checkpoints.at(-1), live = core.replay(last).state;
 const restored = rebuildReplayState(core.stateRecordsOf(live).map(({kind,key,record})=>({kind,key,record})), last);
 for(const [id,admission] of live.intentAdmissions) {
   const position=admission.admissionEventPosition, ev=last[position], before=core.replay(last.slice(0,position));
   assert.equal(before.status,'ACCEPTED');
   const expected=admittedBudgetFacts(before.state,ev.data.authorizationProof.request,ev.timestamp);
   assert.deepEqual(readAdmissionBudgetFacts(live,id),expected,`live facts ${id}`);
   assert.deepEqual(readAdmissionBudgetFacts(restored,id),expected,`rebuilt facts ${id}`);
 }
 const slice=Array.prototype.slice;
 for(let i=0;i<checkpoints.length;i++){
  let calls=0;Array.prototype.slice=function(...args){const stack=new Error().stack??'';if(stack.includes('currentAdmittedDenial')&&args[0]===0&&Number.isInteger(args[1]))calls++;return slice.apply(this,args);};
  let r;try{r=core.replay(checkpoints[i]);}finally{Array.prototype.slice=slice;}
  assert.equal(r.status,'ACCEPTED');
  assert.equal(calls,0);
 }
});

// Opt-in signed-history qualification: deliberately separate from the ordinary suite.
const new8ScaleCount = Number(process.env.IRONTRELLIS_NEW8_SCALE ?? '0');
test('NEW8 signed OTHER histories scale without nested prefix replay', {skip:new8ScaleCount < 1000 ? 'opt-in scale run (IRONTRELLIS_NEW8_SCALE=1000 or more, up to an hour): runs at the final head in skips-01 PLAN.md run S (receipt scale/new8-1000.tap)' : false, timeout:3_600_000}, async t => {
  const f=await fixture(t,100000,'2.3',100000), adapter=core.createSimulatedAdapter();
  const subjects={actorIds:['bea'],roleIds:null,actions:['read'],resources:null};
  await f.owner.declareBudget({budgetId:'budget:scale',subjects,metric:null,period:{kind:'NONE'},amountCap:null,countCap:1,perOperationCap:null,notBefore:null,expiresAt:null});
  const checkpoints=[];
  for(let i=0;i<new8ScaleCount;i++) {
    if(i>0)await f.owner.updateBudget({budgetId:'budget:scale',subjects,amountCap:null,countCap:i+1,perOperationCap:null,expiresAt:null});
    let marker;const h={...hooks(async()=>{await f.owner.updateBudget({budgetId:'budget:scale',subjects,amountCap:null,countCap:i,perOperationCap:null,expiresAt:null});}),recordVisibleStop(r){marker??=structuredClone(r);},clearRecordedStop(){}};
    const op={...f.operation,id:`scale-large-operation:${i}`,intentId:`scale-large-intent:${i}`};
    const result=await core.openLocalExecution(f.local,adapter,'REMOTE_REPORT',h).run(op);
    assert.equal(result.invocation.status,'NOT_INVOKED');assert.ok(marker);
    if((i+1) % 100 === 0) console.log(`NEW8-SCALE built ${i+1}/${new8ScaleCount}`);
    if([Math.floor(new8ScaleCount/4),Math.floor(new8ScaleCount/2),new8ScaleCount].includes(i+1)) checkpoints.push(f.owner.exportHistory());
  }
  assert.equal(adapter.attempts.length,0);
  const timings=[];
  for(const history of checkpoints) {
    const samples=[];
    for(let rep=0;rep<3;rep++) {const begin=performance.now(), result=core.replay(history);samples.push(performance.now()-begin);assert.equal(result.status,'ACCEPTED',JSON.stringify(result));}
    timings.push(Math.min(...samples));
  }
  console.log('NEW8-SCALE minimum replay ms',JSON.stringify(timings));
  assert.ok(timings[1]/timings[0]<2.6,JSON.stringify(timings));
  assert.ok(timings[2]/timings[1]<2.6,JSON.stringify(timings));
});

test('interrupted visible stop signs its closure without copying a portable admission history', async t => {
 const f=await fixture(t,180,'2.3'),adapter=core.createSimulatedAdapter();
 let marker,cleared=false,copies=0,armed=false;
 const original=Array.prototype.slice;
 const h={resumeUndispatched:true,noDispatchStart:()=>true,
  async beforeInvoke(){await f.owner.revoke('read');armed=true;return {status:'NOT_DISPATCHED',reason:'ACCESS_NOT_CURRENT'};},
  recordVisibleStop(r){if(marker===undefined)marker=structuredClone(r);else assert.deepEqual(marker,r);},
  clearRecordedStop(r){assert.deepEqual(marker,r);cleared=true;}};
 Array.prototype.slice=function(...args){if(armed&&args[0]===0&&Number.isInteger(args[1])&&this[0]?.type==='DEPLOYMENT_INITIALIZED')copies++;return Reflect.apply(original,this,args);};
 let result;try{result=await core.openLocalExecution(f.local,adapter,'REMOTE_REPORT',h).run(f.operation);}finally{Array.prototype.slice=original;}
 console.log(`portable history prefix slices after stop: ${copies}`);
 assert.equal(result.status,'NOT_DISPATCHED');assert.equal(result.reason,'STOPPED');
 assert.equal(adapter.attempts.length,0);assert.equal(cleared,true);assert.equal(copies,0);
 const replayed=core.replay(f.owner.exportHistory());assert.equal(replayed.status,'ACCEPTED');assert.equal(replayed.state.admissionLapses.has(f.operation.intentId),true);
});
// Append to admission-dispatch-boundary.test.mjs to use its synthetic fixture.
test('NEW8: session snapshot repeated reopen without touching owner handle', {timeout:300000}, async t => {
 const { openHistoryStore } = await import('../src/store.ts'); const { storeCounters, resetStoreCountersForTests } = await import('#test-seams');
 const { dirname } = await import('node:path');
 const { readFileSync } = await import('node:fs');
 for (const withSigner of [false,true]) {
  const f = await fixture(t,180,'2.3');
  t.after(()=>rmSync(dirname(f.local.historyFile),{recursive:true,force:true}));
  const options=withSigner?{...f.local,signer:core.loadOwnerKeyFile(core.ownerKeyPathFor(f.local.historyFile))}:f.local;
  const adapter=core.createSimulatedAdapter(), runtime=core.openLocalExecution(options,adapter,'SIMULATION');
  for(let i=0;i<100;i++) {
   const op={...f.operation,id:`reopen-op:${i}`,intentId:`reopen-intent:${i}`};
   const result=await runtime.run(op);
   assert.equal(result.admission.status,'ADMITTED');assert.equal(result.invocation.status,'SUBMITTED');
  }
  const history=readFileSync(f.local.historyFile,'utf8').trimEnd().split('\n').map(line=>JSON.parse(line).event);
  const full=core.replay(history);assert.equal(full.status,'ACCEPTED');
  const opens=[];
  for(let j=0;j<3;j++) {
   resetStoreCountersForTests();
   const reopened=openHistoryStore(f.local.historyFile,{trust:'CHECKPOINT_RESUME'});
   const state=reopened.state(), loadedBy=reopened.loadedBy();
   // Runtime-only writes preserve the existing usable signed base; a later open can resume from it.
   assert.equal(loadedBy, 'CHECKPOINT_RESUME');
   assert.deepEqual(state.head,full.head);
   assert.equal(core.stateRootOf(state).root,full.stateRoot);
   opens.push({loadedBy,counters:{...storeCounters}});
   reopened.close();
  }
  assert.equal(adapter.attempts.length,100);
  console.log(JSON.stringify({withSigner,eventCount:history.length,opens}));
 }
});

// The writer-lock waits at the run's and the coordinator's entries (Builder, 27 Nov 2026; Coordinator rulings
// 20261127T004846Z and 20261127T012942Z; r14's findings). Another live process holds the history's writer lock
// (support/writer-lock-holder.mjs) from a trigger point; the release is armed only once the first refused entry is seen at its
// named wait, so a slow signer or setup cannot miss the contention. After any wait nothing prepared before it is reused.
// releaseMs null: the lock is never released (held until teardown).
async function contended(t, { trigger, wait, releaseMs = 200, grantExpiresAt = 180, versionSet, hooksFor, onWait, onEach }) {
  const f = await fixture(t, grantExpiresAt, versionSet), adapter = core.createSimulatedAdapter(), holder = await writerLockHolder(t), seen = [];
  t.after(() => setH2AwaitHook(undefined));
  let armed = true, waiting = false;
  setH2AwaitHook(name => { seen.push(name); onEach?.(name);
    if (armed && name === trigger) { armed = false; holder.hold(f.local.historyFile); }
    if (!waiting && name === wait && holder.isHolding(f.local.historyFile)) {
      waiting = true; onWait?.(f);
      if (releaseMs !== null) holder.releaseAfter(f.local.historyFile, releaseMs);
    }
    return undefined; });
  const extra = { recordVisibleStop() {}, clearRecordedStop() { extra.cleared = true; }, cleared: false };
  const execution = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', { ...(hooksFor ?? (() => hooks(async () => {})))(f), recordVisibleStop: extra.recordVisibleStop, clearRecordedStop: () => extra.clearRecordedStop() });
  t.after(() => execution.close?.());
  const started = performance.now(), result = await execution.run(f.operation), ended = performance.now(), elapsedMs = ended - started;
  setH2AwaitHook(undefined);
  const events = f.owner.exportHistory();
  return { f, adapter, result, seen, started, ended, elapsedMs, waits: seen.filter(n => n === wait).length, cleared: extra.cleared, events };
}
const revoking = (f) => hooks(async () => { await f.owner.revoke('read'); });
const outcomeWrites = (events) => events.filter(e => e.type === 'TRANSACTION_INTENT_CONSUMED' || e.type === 'TRANSACTION_OUTCOME_RECORDED');

test('dispatch start: a writer lock another live process holds is waited for at dispatch-lock-wait; the adapter is invoked once, not NOT_INVOKED', async t => {
  const r = await contended(t, { trigger: 'execution/localExecutionWithHooks/run/coordinator.invoke:2', wait: 'dispatch-lock-wait' });
  assert.ok(r.waits > 0, 'the dispatch start met the busy lock');
  assert.equal(r.result.invocation?.status, 'SUBMITTED', JSON.stringify(r.result)); assert.equal(r.adapter.attempts.length, 1);
});
test('admission: a writer lock another live process holds is waited for at admit-lock-wait; the run is prepared again and admitted', async t => {
  const r = await contended(t, { trigger: 'sign-admission', wait: 'admit-lock-wait' });
  assert.ok(r.waits > 0, 'the admission met the busy lock');
  assert.equal(r.result.invocation?.status, 'SUBMITTED', JSON.stringify(r.result)); assert.equal(r.adapter.attempts.length, 1);
  assert.ok(r.seen.filter(n => n === 'sign-admission').length >= 2, 'the admission challenge was signed again after the wait');
});
// rc.3.2 n22 (Astra 20261214T081257Z, test-only). The bound is shown by the run's own budget and its MR-474 timer cause, not by
// a second clock read around run(): writer-wait.ts takes a pause to the budget's end that its timer ended as the budget spent
// (MR-474 (2)), so performance.now() just after can read slightly early (n22: 4999.427 ms). The time around run() is printed
// only. Observed from the test side (no product instrumentation): at each admit-lock-wait the run's own budget (writerBudget()
// inside the run) and the pause timer waitForWriterTurn arms next: its ms, the clock when it was armed and whether it fired.
// A static import here (bound before any test starts) keeps the file's earlier line numbers, which the spec's pins cite.
import { WRITER_LOCK_WAIT_MS, writerBudget, inWriterBudget } from "../src/writer-wait.ts";
function admitPauses(t) {
  const realSetTimeout = globalThis.setTimeout, waits = [];
  let next = false;
  const restore = () => { globalThis.setTimeout = realSetTimeout; };
  t.after(restore);
  globalThis.setTimeout = (fn, ms, ...rest) => {
    if (!next) return realSetTimeout(fn, ms, ...rest);
    const pause = { ms, armedAt: performance.now(), fired: false };
    next = false; waits.at(-1).pause = pause;
    return realSetTimeout((...args) => { pause.fired = true; return fn(...args); }, ms, ...rest);
  };
  return { waits, restore, onEach(name) {
    if (name !== 'admit-lock-wait') return;
    // waitForWriterTurn arms its pause synchronously after this hook, or returns without one (its budget already spent).
    waits.push({ inBudget: inWriterBudget(), budget: writerBudget(), at: performance.now(), pause: undefined });
    next = true; queueMicrotask(() => { next = false; });
  } };
}
// The bound's evidence, each part its own assertion. (1) A positive observed wait: admit-lock-wait was met and at least one
// pause there ran until its timer fired. (2) The configured bound: one budget for the run, WRITER_LOCK_WAIT_MS (5,000 ms) from
// the run's start (created after `started`, before the first wait). (3) Its exhaustion. The timer cause (MR-474,
// writer-wait.ts :246-254): the last pause was armed to the budget's end (ms >= deadline - armedAt; armedAt is read after the
// product's own `left`, so a pause the product armed to the deadline always meets this) and its timer fired. Or the clock
// cause, the product's other spent-budget checks (:255, writerBudgetSpent): a read taken after run() returned, so after the
// product's deciding read on the same monotonic clock, is at or past the same deadline. An immediate refusal fails (1) (no
// pause ran there); a wait that ends short of the budget fails (3) unless that clock had itself reached the deadline.
function assertAdmissionBoundSpent(r, pauses) {
  const armed = pauses.waits.filter(w => w.pause !== undefined), last = armed.at(-1)?.pause;
  assert.ok(r.waits > 0, 'the admission met the busy lock at admit-lock-wait: ' + r.waits);
  assert.ok(armed.length > 0 && armed.every(w => w.pause.fired), 'a positive observed wait: each admit-lock-wait pause ran until its timer fired: ' + JSON.stringify(pauses.waits.map(w => w.pause)));
  assert.equal(WRITER_LOCK_WAIT_MS, 5000, 'the configured writer-lock bound is 5,000 ms');
  const budget = pauses.waits[0].budget;
  assert.ok(pauses.waits.every(w => w.inBudget && w.budget === budget), "every admit-lock-wait ran in the run's one budget");
  assert.ok(budget.deadline >= r.started + WRITER_LOCK_WAIT_MS && budget.deadline <= pauses.waits[0].at + WRITER_LOCK_WAIT_MS, "the run's budget is WRITER_LOCK_WAIT_MS from the run's start: " + JSON.stringify({ deadline: budget.deadline, started: r.started, firstWait: pauses.waits[0].at }));
  const timerCause = last.ms >= budget.deadline - last.armedAt, clockCause = r.ended >= budget.deadline;
  assert.ok(timerCause || clockCause, 'the budget was spent: the last pause was armed to its end and ended by its timer (MR-474), or the clock after run() reached its deadline: ' + JSON.stringify({ lastPauseMs: last.ms, leftAtArming: budget.deadline - last.armedAt, endedBeforeDeadlineMs: budget.deadline - r.ended }));
  return { cause: timerCause ? 'timer' : 'clock', lastPauseMs: last.ms, leftAtArming: budget.deadline - last.armedAt, pauses: armed.length };
}
test('admission: a writer lock held past the bound refuses the run as retryable after the 5 s wait, with nothing admitted', async t => {
  const pauses = admitPauses(t);
  const r = await contended(t, { trigger: 'sign-admission', wait: 'admit-lock-wait', releaseMs: null, onEach: pauses.onEach });
  pauses.restore();
  t.diagnostic('time around run() (printed, not a criterion): ' + r.elapsedMs + ' ms; waits at admit-lock-wait: ' + r.waits);
  const evidence = assertAdmissionBoundSpent(r, pauses);
  t.diagnostic('budget spent by the ' + evidence.cause + ' cause: last pause ' + evidence.lastPauseMs + ' ms armed with ' + evidence.leftAtArming + ' ms left; ' + evidence.pauses + ' pauses');
  assert.equal(r.result.status, 'NOT_ADMITTED', JSON.stringify(r.result));
  assert.equal(r.result.admission.status, 'UNAVAILABLE', 'refused as unavailable (retryable)');
  assert.equal(r.result.admission.admissionMayHavePersisted, false, 'no admission may have persisted');
  assert.equal(r.result.admission.reason, "Another writer held the history's writer lock, so nothing was admitted; the run can be retried.", 'the writer-busy refusal, retryable');
  assert.equal(r.adapter.attempts.length, 0, 'the adapter was never asked');
  assert.equal(r.events.some(e => e.type === 'TRANSACTION_INTENT_ADMITTED'), false, 'nothing admitted in the history');
});
// CONTRAST (n22 ruling): the same refusal given at once fails the bound's evidence. performance.now() jumps past the budget
// (test-side only) at the named point: at 'sign-admission' the run refuses before any wait; at 'admit-lock-wait' it refuses
// at its first wait before any pause. The refusal and zero-effect checks alone pass both, and the old criterion
// (waits > 0 && elapsed >= 5000) passed the second.
for (const at of ['sign-admission', 'admit-lock-wait']) test(`admission CONTRAST: a refusal forced at once (clock jump at ${at}) is the same refusal but fails the bound's evidence`, async t => {
  const realNow = performance.now, pauses = admitPauses(t);
  const restoreNow = () => { performance.now = realNow; };
  t.after(restoreNow);
  let jumped = false;
  const onEach = (name) => { pauses.onEach(name);
    if (!jumped && name === at) { jumped = true; const now = realNow.bind(performance); performance.now = () => now() + WRITER_LOCK_WAIT_MS + 1000; } };
  const r = await contended(t, { trigger: 'sign-admission', wait: 'admit-lock-wait', releaseMs: null, onEach });
  restoreNow(); pauses.restore();
  assert.ok(jumped, 'the premise: the clock jumped at ' + at);
  assert.equal(r.result.status, 'NOT_ADMITTED', JSON.stringify(r.result));
  assert.equal(r.result.admission.reason, "Another writer held the history's writer lock, so nothing was admitted; the run can be retried.", 'the same writer-busy refusal');
  assert.equal(r.adapter.attempts.length, 0, 'the adapter was never asked');
  assert.equal(r.events.some(e => e.type === 'TRANSACTION_INTENT_ADMITTED'), false, 'nothing admitted in the history');
  assert.equal(r.waits > 0 && r.elapsedMs >= 5000, at === 'admit-lock-wait', 'the old criterion passes the refusal at the first wait: ' + JSON.stringify({ waits: r.waits, elapsedMs: r.elapsedMs }));
  const failing = at === 'sign-admission' ? /the admission met the busy lock at admit-lock-wait: 0/ : /a positive observed wait: each admit-lock-wait pause ran until its timer fired: \[null\]/;
  assert.throws(() => assertAdmissionBoundSpent(r, pauses), (error) => error instanceof assert.AssertionError && failing.test(error.message), 'the bound\'s evidence refuses an immediate refusal');
});
test('resume: a writer lock another live process holds when an undispatched admission resumes is waited for at resume-lock-wait; it resumes once', async t => {
  const f = await fixture(t, 180), adapter = core.createSimulatedAdapter(), holder = await writerLockHolder(t), seen = [];
  t.after(() => setH2AwaitHook(undefined));
  const waiting = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', { resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DELAYED' }; } });
  t.after(() => waiting.close?.());
  assert.equal((await waiting.run(f.operation)).status, 'NOT_DISPATCHED');
  let armed = true, released = false;
  setH2AwaitHook(name => { seen.push(name);
    if (armed && name === 'execution/localExecutionWithHooks/run/waitBeforeInvoke:1') { armed = false; holder.hold(f.local.historyFile); }
    if (!released && name === 'resume-lock-wait') { released = true; holder.releaseAfter(f.local.historyFile, 200); }
    return undefined; });
  const resumed = core.openLocalExecution(f.local, adapter, 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => resumed.close?.());
  const result = await resumed.run(f.operation);
  setH2AwaitHook(undefined);
  assert.ok(seen.includes('resume-lock-wait'), 'the resume met the busy lock');
  assert.equal(result.resumed, true, JSON.stringify(result)); assert.equal(result.invocation?.status, 'SUBMITTED'); assert.equal(adapter.attempts.length, 1);
});
for (const [site, trigger, wait] of [
  ['the closure append', 'coordinators/#recordStopped/signer.signHash:1', 'stop-append-lock-wait'],
  ['the closure prepare', 'coordinators/invoke/this.#recordStopped:1', 'stop-prepare-lock-wait'],
]) test(`stop closure: a writer lock another live process holds at ${site} is waited for at ${wait}; the closure is ${wait === 'stop-append-lock-wait' ? 'prepared and signed again' : 'prepared again'} and recorded`, async t => {
  const r = await contended(t, { trigger, wait, versionSet: '2.3', hooksFor: revoking });
  assert.ok(r.waits > 0, 'the stop entry met the busy lock');
  if (wait === 'stop-append-lock-wait') assert.ok(r.seen.filter(n => n === 'coordinators/#recordStopped/signer.signHash:1').length >= 2, 'the closure was prepared and signed again after the wait');
  assert.equal(r.result.invocation?.status, 'NOT_INVOKED'); assert.equal(r.result.invocation?.reason, 'A signed admission-lapse closure was recorded.');
  assert.equal(r.adapter.attempts.length, 0); assert.equal(r.cleared, true);
  assert.equal(core.replay(r.events).state.intentOutcomeStates.get(r.f.operation.intentId).terminal.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
});
test('stop closure: a writer lock another live process holds at the visible-lapse stop is waited for at stop-visible-lock-wait; the stop and its closure are recorded', async t => {
  const r = await contended(t, { trigger: 'execution/localExecutionWithHooks/waitBeforeInvoke/coordinator.stopIfVisibleLapse:1', wait: 'stop-visible-lock-wait', versionSet: '2.3',
    hooksFor: (f) => ({ resumeUndispatched: true, noDispatchStart: () => true,
      async beforeInvoke() { await f.owner.revoke('read'); return { status: 'NOT_DISPATCHED', reason: 'ACCESS_NOT_CURRENT' }; } }) });
  assert.ok(r.waits > 0, 'the visible-lapse stop met the busy lock');
  assert.equal(r.result.status, 'NOT_DISPATCHED'); assert.equal(r.result.reason, 'STOPPED'); assert.equal(r.adapter.attempts.length, 0); assert.equal(r.cleared, true);
  assert.equal(core.replay(r.events).state.admissionLapses.has(r.f.operation.intentId), true);
});
// r14 findings 1 and 2, and the dispatch start: the session expires while the entry waits. Nothing prepared before the wait
// may be published: no consumption, no outcome or closure, no cleanup; at most the one adapter call made before the wait.
for (const [phase, trigger, wait, calls] of [
  ['dispatch', 'execution/localExecutionWithHooks/run/coordinator.invoke:2', 'dispatch-lock-wait', 0],
  ['record', 'settlement-sign', 'record-append-lock-wait', 1],
  ['stop', 'coordinators/#recordStopped/signer.signHash:1', 'stop-append-lock-wait', 0],
]) test(`${phase}: the session expires while the entry waits at ${wait}; nothing signed before the wait is published`, async t => {
  const r = await contended(t, { trigger, wait, releaseMs: 1, grantExpiresAt: 1000, versionSet: '2.3', onWait: (f) => f.setNow(200),
    hooksFor: phase === 'stop' ? revoking : undefined });
  assert.ok(r.waits > 0, 'the entry waited');
  assert.deepEqual(outcomeWrites(r.events).map(e => e.type), [], 'no consumption, outcome or closure after the expiry');
  assert.equal(r.cleared, false); assert.equal(r.adapter.attempts.length, calls);
  if (phase === 'record') assert.equal(r.result.invocation?.status, 'OUTCOME_UNKNOWN');
});
// r14 finding 3: a wake late past the deadline must not enter.
test('dispatch start: a wake after the 5 s deadline does not enter the dispatch start; the adapter is never called', async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter();
  t.after(() => setH2AwaitHook(undefined));
  let began, released;
  setH2AwaitHook(name => {
    if (name === 'execution/localExecutionWithHooks/run/coordinator.invoke:2' && began === undefined) holder.hold(f.local.historyFile);
    if (name === 'dispatch-lock-wait' && began === undefined) {
      began = performance.now();
      // A descheduled event loop: blocked past the deadline while the lock is held, then released.
      setImmediate(() => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5200); holder.release(f.local.historyFile); released = performance.now() - began; });
    }
  });
  const execution = core.openLocalExecution(f.local, sim, 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => execution.close?.());
  const result = await execution.run(f.operation);
  setH2AwaitHook(undefined);
  assert.ok(released >= 5000, 'released after the deadline: ' + released);
  assert.equal(sim.attempts.length, 0); assert.equal(result.invocation?.status, 'NOT_INVOKED');
});
// r14 note 8: a wait that ends by the holder's release leaves no timer behind.
test('writer wait: a wait ended by the holder\'s release clears its deadline timer', async () => {
  const { waitForWriterTurn, registerWriterLockPath, enterWriterTenure, writerBudget } = await import('../src/writer-wait.ts');
  const key = {}, lockPath = '/nonexistent/probe-history.jsonl.writer-lock';
  registerWriterLockPath(key, lockPath);
  const timeouts = () => process.getActiveResourcesInfo().filter(x => x === 'Timeout').length;
  const leave = enterWriterTenure(lockPath), before = timeouts();
  const turn = waitForWriterTurn(writerBudget(), key, 'probe-lock-wait', 0);
  leave();
  assert.equal(await turn, true);
  assert.equal(timeouts(), before, 'no timer is left after the wait');
});
// r14 finding 5: this process's holder is found by the history's lock path, whichever handle holds it, and the waiter wakes
// at its release (one wait), not by polling.
test('writer wait: a second handle on the same history waits for the first handle\'s release, found by lock path', async t => {
  const f = await fixture(t, 180), { openHistoryStore } = await import('../src/store.ts');
  const { enterWriter, waitForWriterTurn, writerBudget } = await import('../src/writer-wait.ts');
  const first = openHistoryStore(f.local.historyFile, { witness: false }), second = openHistoryStore(f.local.historyFile, { witness: false });
  t.after(() => { first.close(); second.close(); });
  let open; const gate = new Promise(resolve => { open = resolve; });
  const holding = first.withExclusiveWriter(async () => { await gate; });
  const refused = enterWriter((started) => second.withExclusiveWriter(() => { started(); return true; }));
  assert.ok('refused' in refused, 'the second handle is refused while the first holds the lock');
  const began = performance.now(), timer = setTimeout(open, 150);
  t.after(() => clearTimeout(timer));
  assert.equal(await waitForWriterTurn(writerBudget(), second, 'probe-lock-wait', 0), true);
  await holding;
  const entered = enterWriter((started) => second.withExclusiveWriter(() => { started(); return true; }));
  assert.deepEqual(entered, { value: true }, 'one wait, woken by the release');
  assert.ok(performance.now() - began >= 140, 'it waited for the release, not a short backoff');
});
// r14 finding 6: the owner's write on a free lock adds no microtask (the wrapper returns the value as it is).
test('owner write: on a free lock the owner\'s writer wrapper resolves before a microtask queued after the call', async () => {
  const { readFileSync } = await import('node:fs');
  const { stripTypeScriptTypes } = await import('node:module');
  const { ownerWriteWhenFree } = await import('../src/writer-wait.ts');
  const src = readFileSync(new URL('../src/owner.ts', import.meta.url), 'utf8'), start = src.indexOf('async function whenWriterFree<T>');
  const body = src.slice(start, src.indexOf('\n}', start) + 2);
  const wrapper = Function('writeGuards', 'WRITER_WAITS', 'ownerWriteWhenFree', stripTypeScriptTypes(body) + '\nreturn whenWriterFree;')(new WeakMap(), 64, ownerWriteWhenFree);
  const order = [], result = wrapper({}, () => { order.push('write'); return 7; });
  result.then(() => order.push('return')); queueMicrotask(() => order.push('queued'));
  assert.equal(await result, 7); await Promise.resolve();
  assert.deepEqual(order, ['write', 'return', 'queued']);
});

// r14b (27 Nov 2026): the effect boundaries after a wait or a host callback, as observed by probes of the writer-lock change.
// A: introduced by the writer-lock change; B: the session
// expires during a host callback or signature before an effect (re-checked at the effect); C: before a record, H10's rule.
const outcomeEvents = (f) => f.owner.exportHistory().filter(e => e.type === 'TRANSACTION_OUTCOME_RECORDED' || e.type === 'TRANSACTION_INTENT_CONSUMED').map(e => [e.type, e.timestamp]);
const timedAdapter = (sim, f, calls) => ({ adapterProfile: sim.adapterProfile, submit(s) { calls.push(f.local.now()); return sim.submit(s); }, reconcile: s => sim.reconcile(s) });
for (const contended of [false, true]) test(`dispatch (B, r14b-1): the session expires during the host's dispatch-start check${contended ? ' after a dispatch-lock-wait' : ''}; NOT_INVOKED, the adapter is never called`, async t => {
  const f = await fixture(t, 1000, '2.3'), sim = core.createSimulatedAdapter(), holder = await writerLockHolder(t), callsAt = [], cleanupTimes = [];
  t.after(() => setH2AwaitHook(undefined));
  let waited = !contended, armed = false;
  if (contended) setH2AwaitHook(n => { if (n === 'execution/localExecutionWithHooks/run/coordinator.invoke:2' && !armed) { armed = true; holder.hold(f.local.historyFile); }
    if (n === 'dispatch-lock-wait' && !waited) { waited = true; holder.release(f.local.historyFile); } });
  const execution = core.openLocalExecution(f.local, timedAdapter(sim, f, callsAt), 'REMOTE_REPORT', { ...hooks(async () => {}),
    noDispatchStart() { if (waited) f.setNow(200); return true; }, recordVisibleStop() {}, clearRecordedStop() { cleanupTimes.push(f.local.now()); } });
  t.after(() => execution.close());
  const result = await execution.run(f.operation);
  setH2AwaitHook(undefined);
  assert.ok(waited);
  assert.deepEqual(callsAt, []); assert.deepEqual(cleanupTimes, []); assert.deepEqual(outcomeEvents(f), []);
  assert.equal(result.invocation?.status, 'NOT_INVOKED', JSON.stringify(result));
});
for (const contended of [false, true]) test(`admission policy (B, r14b-7): the session expires during the admission signature${contended ? ' made again after an admit-lock-wait' : ''}; the policy is neither evaluated nor audited after it`, async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter(), evaluated = [], audited = [];
  t.after(() => setH2AwaitHook(undefined));
  const additionalPolicy = { identity: 'review-policy', evaluate(q) { evaluated.push(f.local.now()); return { identity: q.identity, requestHash: q.requestHash, decision: 'ALLOW', diagnostics: [] }; }, record() { audited.push(f.local.now()); } };
  let signs = 0, waits = 0, change = false;
  setH2AwaitHook(n => { if (n === 'sign-admission') { signs += 1; if (contended && signs === 1) holder.hold(f.local.historyFile); if (signs === (contended ? 2 : 1)) change = true; }
    if (n === 'admit-lock-wait') { waits += 1; holder.release(f.local.historyFile); } });
  const execution = core.openLocalExecution({ ...f.local, additionalPolicy, signHash: async h => { const s = await f.local.signHash(h); if (change) { change = false; f.setNow(200); } return s; } }, sim, 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => execution.close());
  let status; try { const r = await execution.run(f.operation); status = r.invocation?.status ?? r.status; } catch (e) { status = e.code; }
  setH2AwaitHook(undefined);
  assert.equal(waits > 0, contended);
  assert.equal(status, 'RUNTIME_NOT_CURRENT'); assert.equal(sim.attempts.length, 0);
  assert.deepEqual(evaluated, contended ? [100] : []); assert.deepEqual(audited, contended ? [100] : []);
});
test('admission policy: a run that waits at admit-lock-wait evaluates the policy and calls its audit once per admission attempt (documented)', async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter(), evaluated = [], audited = [];
  t.after(() => setH2AwaitHook(undefined));
  const additionalPolicy = { identity: 'review-policy', evaluate(q) { evaluated.push(f.local.now()); return { identity: q.identity, requestHash: q.requestHash, decision: 'ALLOW', diagnostics: [] }; }, record() { audited.push(f.local.now()); } };
  let signs = 0;
  setH2AwaitHook(n => { if (n === 'sign-admission' && ++signs === 1) holder.hold(f.local.historyFile); if (n === 'admit-lock-wait') holder.release(f.local.historyFile); });
  const execution = core.openLocalExecution({ ...f.local, additionalPolicy }, sim, 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => execution.close());
  const result = await execution.run(f.operation);
  setH2AwaitHook(undefined);
  assert.equal(result.invocation?.status, 'SUBMITTED'); assert.equal(sim.attempts.length, 1);
  assert.equal(evaluated.length, 2); assert.equal(audited.length, 2);
});
test('admission (A, r14b-2): after an admit-lock-wait, a second signature that ends past the 5 s deadline is refused before the admission append; the adapter is never called', async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter(), callsAt = [];
  t.after(() => setH2AwaitHook(undefined));
  let signs = 0, refusals = 0, slow = false;
  setH2AwaitHook(n => { if (n === 'sign-admission') { signs += 1; if (signs === 1) holder.hold(f.local.historyFile); if (signs === 2) slow = true; }
    if (n === 'admit-lock-wait') { refusals += 1; holder.release(f.local.historyFile); } });
  const execution = core.openLocalExecution({ ...f.local, signHash: async h => { const s = await f.local.signHash(h); if (slow) { slow = false; await new Promise(r => setTimeout(r, 5150)); } return s; } }, timedAdapter(sim, f, callsAt), 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => execution.close());
  const result = await execution.run(f.operation);
  setH2AwaitHook(undefined);
  assert.equal(refusals, 1); assert.equal(signs, 2);
  assert.deepEqual(callsAt, []);
  assert.equal(result.status, 'NOT_ADMITTED', JSON.stringify(result)); assert.equal(result.admission.reason, "Another writer held the history's writer lock, so nothing was admitted; the run can be retried.");
  assert.equal(f.owner.exportHistory().some(e => e.type === 'TRANSACTION_INTENT_ADMITTED'), false);
});
test('admission (A, r14b-4): a direct admit() refused at the writer lock uses its preparation up; a second admit() after an expiry admits nothing', async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter();
  const { DurableAdmissionCoordinator } = await import('../src/coordinators.ts');
  const original = DurableAdmissionCoordinator.prototype.admit; let first, second;
  DurableAdmissionCoordinator.prototype.admit = function (p) { holder.hold(f.local.historyFile); first = original.call(this, p); holder.release(f.local.historyFile);
    f.setNow(200); second = original.call(this, p); return second; };
  t.after(() => { DurableAdmissionCoordinator.prototype.admit = original; });
  const execution = core.openLocalExecution(f.local, sim, 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => execution.close());
  const result = await execution.run(f.operation);
  assert.equal(first?.status, 'UNAVAILABLE'); assert.equal(second?.status, 'INVALID_PREPARATION');
  assert.equal(result.status, 'NOT_ADMITTED'); assert.equal(sim.attempts.length, 0);
  assert.equal(f.owner.exportHistory().some(e => e.type === 'TRANSACTION_INTENT_ADMITTED'), false);
});
test('budget (A, r14b-6): an independent run started from another run\'s host callback gets its own 5 s; it waits at record-append-lock-wait and is recorded', async t => {
  const outer = await fixture(t, 1000, '2.3'), inner = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter(), parentSim = core.createSimulatedAdapter();
  t.after(() => setH2AwaitHook(undefined));
  let child, waiting = false, refusals = 0;
  const innerHandle = core.openLocalExecution(inner.local, sim, 'REMOTE_REPORT', hooks(async () => {}));
  const outerHandle = core.openLocalExecution(outer.local, parentSim, 'REMOTE_REPORT', hooks(async () => {
    await new Promise(r => setTimeout(r, 5150));
    setH2AwaitHook(n => { if (!waiting && n === 'settlement-sign') { waiting = true; holder.hold(inner.local.historyFile); holder.releaseAfter(inner.local.historyFile, 100); }
      if (n === 'record-append-lock-wait') refusals += 1; });
    child = await innerHandle.run(inner.operation);
    setH2AwaitHook(undefined);
  }));
  t.after(() => innerHandle.close()); t.after(() => outerHandle.close());
  const parent = await outerHandle.run(outer.operation);
  assert.equal(parent.invocation?.status, 'SUBMITTED');
  assert.ok(refusals > 0, 'the child waited');
  assert.equal(child.invocation?.status, 'SUBMITTED', JSON.stringify(child.invocation));
  assert.equal(inner.owner.exportHistory().filter(e => e.type === 'TRANSACTION_INTENT_CONSUMED').length, 1);
});
// C: H10's rule for post-effect records. The adapter has acted, or the stop was decided while the session was current; the
// record is checked at its prepared timestamp (rule T3), so expiry during its signature or the host's marker call still
// records it, and replay accepts it. Shown here without a lock wait and after one; trial 02 (76e0671b) behaves the same.
for (const contended of [false, true]) test(`record (C): the session expires during the settlement signature${contended ? ' made again after a record-append-lock-wait' : ''}; the consumption is recorded at its prepared timestamp (H10)`, async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter();
  t.after(() => setH2AwaitHook(undefined));
  let signed = 0, refusals = 0, change = false;
  setH2AwaitHook(n => { if (n === 'settlement-sign') { signed += 1; if (contended && signed === 1) holder.hold(f.local.historyFile); if (signed === (contended ? 2 : 1)) change = true; }
    if (n === 'record-append-lock-wait') { refusals += 1; holder.release(f.local.historyFile); } });
  const execution = core.openLocalExecution({ ...f.local, signHash: async h => { const s = await f.local.signHash(h); if (change) { change = false; f.setNow(200); } return s; } }, sim, 'REMOTE_REPORT', hooks(async () => {}));
  t.after(() => execution.close());
  const result = await execution.run(f.operation);
  setH2AwaitHook(undefined);
  assert.equal(refusals > 0, contended); assert.equal(f.local.now(), 200);
  assert.equal(result.invocation?.status, 'SUBMITTED'); assert.equal(sim.attempts.length, 1);
  assert.deepEqual(outcomeEvents(f), [['TRANSACTION_INTENT_CONSUMED', 100]]);
  assert.equal(core.replay(f.owner.exportHistory()).status, 'ACCEPTED');
});
for (const [variant, contended] of [['closure signature', false], ['marker callback', false], ['marker callback', true]]) test(`stop closure (C): the session expires during the ${variant}${contended ? ' after a stop-append-lock-wait' : ''}; the closure is recorded at its prepared timestamp (H10)`, async t => {
  const f = await fixture(t, 1000, '2.3'), holder = await writerLockHolder(t), sim = core.createSimulatedAdapter(), cleanupTimes = [];
  t.after(() => setH2AwaitHook(undefined));
  let armed = false, signedClosure = false, waited = !contended, done = false, holding = false;
  setH2AwaitHook(n => { if (n === 'coordinators/#recordStopped/signer.signHash:1') { armed = true; if (contended && !holding) { holding = true; holder.hold(f.local.historyFile); } }
    if (n === 'stop-append-lock-wait' && !waited) { waited = true; signedClosure = false; holder.release(f.local.historyFile); } });
  const signHash = async h => { const s = await f.local.signHash(h); if (armed) { armed = false; signedClosure = true; if (variant === 'closure signature') f.setNow(200); } return s; };
  const execution = core.openLocalExecution({ ...f.local, signHash }, sim, 'REMOTE_REPORT', { ...hooks(async () => { await f.owner.revoke('read'); }),
    recordVisibleStop() { if (variant === 'marker callback' && waited && signedClosure && !done) { done = true; f.setNow(200); } },
    clearRecordedStop() { cleanupTimes.push(f.local.now()); } });
  t.after(() => execution.close());
  const result = await execution.run(f.operation);
  setH2AwaitHook(undefined);
  assert.ok(waited); assert.equal(f.local.now(), 200);
  assert.equal(result.invocation?.status, 'NOT_INVOKED'); assert.equal(result.invocation?.reason, 'A signed admission-lapse closure was recorded.');
  assert.deepEqual(outcomeEvents(f), [['TRANSACTION_OUTCOME_RECORDED', 100]]); assert.deepEqual(cleanupTimes, [200]); assert.equal(sim.attempts.length, 0);
  assert.equal(core.replay(f.owner.exportHistory()).status, 'ACCEPTED');
});
