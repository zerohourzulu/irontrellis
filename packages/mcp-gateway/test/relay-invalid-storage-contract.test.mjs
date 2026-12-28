// AT-037 native prototype: observe the actual overdueAll allocation, including
// ordinary policy queries. The test loader adds only a counter after the
// original allocation; no input, output, clock, validation or decision changes.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';

const observerKey = Symbol.for('irontrellis.native-test.overdue-materialization');
let active;
const instrumented = new Set();
globalThis[observerKey] = size => { if (active !== undefined) { active.materializations++; active.rows += size; } };
const allocation = 'const overdueAll = open.filter(r => r.status === "PENDING" && r.expiresAt <= now);';
const loader = registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context);
    if (!/\/packages\/core\/(?:src|dist)\/outbox-relay\.(?:ts|js)$/.test(url)) return result;
    const source = typeof result.source === 'string' ? result.source : Buffer.from(result.source).toString();
    assert.equal(source.split(allocation).length, 2, 'the original allocation must be observed exactly once');
    instrumented.add(url);
    return { ...result, source: source.replace(allocation,
      allocation + '\nglobalThis[Symbol.for("irontrellis.native-test.overdue-materialization")]?.(overdueAll.length);') };
  },
});
after(() => { loader.deregister(); delete globalThis[observerKey]; });

const { relayStorageFixture, relayTitle, retainRelayOperation } = await import('./support/relay-storage-fixture.mjs');
const { openRelayProducer, relayAdapter, hooksWith } = await import('../../core/test/support/relay-fixture.mjs');
const { openGatewaySharedCore, openRelayOperator } = await import('@ramex-labs/irontrellis/adapter');
const { createRelayBinding } = await import('../dist/outbox-relay.js');
const { openRetainedRequestReader, beginRecordReadOperation } = await import('../dist/retained-request.js');
const { algorithmFor } = await import('../dist/data.js');
const { setH2AwaitHook } = await import('../../core/test/support/seams-live.mjs');

async function observe(work) {
  assert.equal(active, undefined); const counters = { materializations: 0, rows: 0 }; active = counters;
  let value, error;
  try { value = await work(); } catch (cause) { error = cause; } finally { active = undefined; }
  return { ...counters, value, error };
}
function observed(t, phase, result) {
  t.diagnostic(JSON.stringify({ phase, materializations: result.materializations, rows: result.rows, error: result.error?.code ?? null }));
  assert.equal(result.error, undefined, String(result.error));
}
const relayRows = f => f.state().events.filter(row => ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].includes(row.type));
const expired = f => relayRows(f).filter(row => row.type === 'RELAY_COMPENSATION_RECORDED' && row.data.kind === 'EXPIRED');
async function fixture(t) {
  const f = await relayStorageFixture(t, { label: 'invalid-storage-contract' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'invalid-storage-contract' });
  let now = Math.max(Date.now(), f.state().head.canonicalTime), signs = 0;
  f.local.now = () => now;
  const connectorSigner = { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } };
  const operations = Array.from({ length: 4 }, (_, i) => retainRelayOperation(f, `invalid-storage:${i}`));
  const producer = await openRelayProducer({ ...f, connectorSigner, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try {
    for (let i = 0; i < operations.length; i++) await producer.seedPending(operations[i], {
      target: `anchor:${f.manifest.chain.id}`, expiresAt: now + (i < 3 ? 1 : 60_000),
    });
  } finally { await producer.close(); }
  now += 2;
  return { ...f, operator, connectorSigner, operations, own: operations[3], now: () => now,
    setNow(value) { now = value; }, signs: () => signs,
    open: overrides => f.open({ relay: { expiresAfterMs: 60_000 }, connectorSigner, ...overrides }) };
}
const sharedOptions = f => ({ ...f.local, connectorSigner: f.connectorSigner, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });

test('AT-037 invalid folder before open: zero actual overdue materializations, signatures and writes', async t => {
  const f = await fixture(t); f.replaceStorage(); const before = f.historyBytes(), signs = f.signs();
  const opening = await observe(() => f.open()); observed(t, 'invalid-open', opening);
  const gateway = opening.value;
  assert.equal(opening.materializations, 0, 'even startup policy checks must allocate no overdue list');
  assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), before); assert.equal(expired(f).length, 0);
  const call = await observe(() => gateway.run('create_incident_ticket', relayTitle)); observed(t, 'invalid-gateway-call', call);
  assert.equal(call.value.reason, 'STORAGE_UNAVAILABLE'); assert.equal(call.materializations, 0);
  assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
  await gateway.close();
});

test('AT-037 healthy folder positive: actual overdue materialization expires three foreign chains and a new call waits', async t => {
  const f = await fixture(t), before = f.signs();
  const opening = await observe(() => f.open()); observed(t, 'healthy-open', opening);
  assert.ok(instrumented.size >= 1, 'the actual Core allocation was instrumented');
  assert.ok(opening.materializations > 0); assert.ok(opening.rows >= 3);
  assert.equal(expired(f).length, 3); assert.ok(f.signs() > before);
  const call = await opening.value.run('create_incident_ticket', relayTitle);
  assert.equal(call.reason, 'DELAYED', JSON.stringify(call)); assert.equal(f.countCalls(), 0);
  assert.equal(f.state().relays.get(f.own.intentId).status, 'PENDING'); await opening.value.close();
});

for (const invalid of [true, false]) {
  test(`AT-037 in-call sweep ${invalid ? 'invalid' : 'healthy'} folder: real Core hook observes the allocation boundary`, async t => {
    const f = await fixture(t), shared = await openGatewaySharedCore(sharedOptions(f));
    let reader;
    try {
      const host = { historyFile: f.local.historyFile, storage: f.config.storage,
        binding: f.binding(), algorithm: algorithmFor(f.local.domain) };
      // The production binding owns this reader before any storage replacement.
      reader = openRetainedRequestReader({ ...host, historyId: shared.facts().historyId });
      const binding = createRelayBinding({ core: shared, host: { ...host, records: reader,
        readRecord: operationId => beginRecordReadOperation(reader, operationId,
          selector => shared.operationFacts(operationId, [], selector.packedItem ?? undefined)) }, connectorSession: f.connectorSigner.session,
        expiresAfterMs: 60_000, target: `anchor:${f.manifest.chain.id}`, now: f.now, anchorPositions: () => [] });
      if (invalid) f.replaceStorage();
      const before = f.historyBytes(), signs = f.signs();
      let hookEntries = 0, hookCompletions = 0, hookFailure;
      const run = await observe(() => shared.run(f.own, relayAdapter(), hooksWith(async (context, writer) => {
        hookEntries++;
        try {
          const stop = await binding.begin(context, writer, () => {});
          hookCompletions++;
          return { status: 'NOT_DISPATCHED', reason: stop?.reason ?? 'TEST_WAIT' };
        } catch (error) { hookFailure = error; throw error; }
      })));
      observed(t, invalid ? 'invalid-core-hook-call' : 'healthy-core-hook-call', run);
      t.diagnostic(JSON.stringify({ phase: 'real-core-hook-boundary', hookEntries, hookCompletions,
        hookErrorCode: hookFailure?.code ?? null }));
      assert.equal(hookEntries, 1);
      assert.equal(hookFailure, undefined, String(hookFailure));
      assert.equal(hookCompletions, 1);
      assert.equal(run.value.status, 'NOT_DISPATCHED'); assert.equal(run.value.reason, 'TEST_WAIT');
      if (invalid) {
        assert.equal(run.materializations, 0); assert.equal(f.signs(), signs); assert.deepEqual(f.historyBytes(), before); assert.equal(expired(f).length, 0);
      } else { assert.ok(run.materializations > 0); assert.ok(run.rows >= 3); assert.equal(expired(f).length, 3); }
      assert.equal(f.state().relays.get(f.own.intentId).status, 'PENDING'); assert.equal(f.countCalls(), 0);
    } finally { try { reader?.close(); } finally { await shared.close(); } }
  });
}

test('AT-037 storage changes after INIT: stale startup data grants no sweep, write or dispatch', async t => {
  const f = await fixture(t), probe = await openGatewaySharedCore(sharedOptions(f));
  const initial = probe.facts().initialRelay; await probe.close();
  const original = initial.storage.record.generationId; let changed = false, changedHead;
  setH2AwaitHook(name => {
    if (name !== 'gateway/await-022' || changed) return;
    changed = true;
    return (async () => {
      assert.equal(f.state().head.hash, initial.head.hash, 'Gateway INIT observed the same prefix');
      await f.owner.advanceStorageGeneration({ slot: f.config.storageSlot, storageId: f.config.storageId, reason: 'after-init-unpublished' });
      f.setNow(Math.max(Date.now(), f.state().head.canonicalTime)); changedHead = f.historyBytes();
    })();
  });
  let gateway;
  try {
    const opening = await observe(() => f.open()); observed(t, 'storage-after-init-open', opening); gateway = opening.value;
    assert.equal(changed, true); assert.equal(opening.materializations, 0); assert.equal(expired(f).length, 0);
    assert.equal(initial.scope, 'STARTUP_ONLY'); assert.equal(initial.storage.record.generationId, original);
    assert.notEqual(f.state().storageGenerations.get(f.config.storageId).generationId, original);
    assert.deepEqual(f.historyBytes(), changedHead);
    const call = await observe(() => gateway.run('create_incident_ticket', relayTitle)); observed(t, 'storage-after-init-call', call);
    assert.equal(call.value.reason, 'STORAGE_UNAVAILABLE'); assert.equal(call.materializations, 0);
    assert.deepEqual(f.historyBytes(), changedHead); assert.equal(f.countCalls(), 0);
  } finally { setH2AwaitHook(undefined); await gateway?.close(); }
});

test('AT-037 policy changes after INIT: raw startup policy cannot authorize the old connector', async t => {
  const f = await fixture(t), probe = await openGatewaySharedCore(sharedOptions(f));
  const initial = probe.facts().initialRelay; await probe.close();
  assert.equal(Object.hasOwn(initial.policy, 'operatorUsable'), false); let changed = false;
  setH2AwaitHook(name => {
    if (name !== 'gateway/await-022' || changed) return;
    changed = true;
    return (async () => {
      assert.equal(f.state().head.hash, initial.head.hash);
      await f.owner.setRelayPolicy({ connectorSession: f.operator.session, operatorSession: null, reason: 'after-init-policy' });
      f.setNow(Math.max(Date.now(), f.state().head.canonicalTime));
    })();
  });
  let gateway;
  try {
    gateway = await f.open(); assert.equal(changed, true);
    assert.equal(initial.policy.connectorSessionId, f.connectorSigner.session);
    assert.equal(f.state().relayPolicy.connectorSessionId, f.operator.session); assert.equal(expired(f).length, 0);
    const beforeRows = relayRows(f).length;
    const answer = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(answer.reason, 'RELAY_SIGNER', JSON.stringify(answer)); assert.equal(relayRows(f).length, beforeRows); assert.equal(f.countCalls(), 0);
  } finally { setH2AwaitHook(undefined); await gateway?.close(); }
});

test('AT-037 relay-off control: signed cancellation still prevents dispatch without an overdue list', async t => {
  const f = await relayStorageFixture(t, { label: 'invalid-storage-relay-off' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'relay-off-control' });
  const first = await f.open({ relay: { expiresAfterMs: 60_000 } });
  assert.equal((await first.run('create_incident_ticket', relayTitle)).reason, 'DELAYED'); await first.close();
  const handle = await openRelayOperator({ ...f.local, session: operator.session, credential: operator.pair.credential,
    signHash: operator.signHash, storageBinding: f.binding() }, { dispatchNotStarted: f.hostDispatchNotStarted });
  try { await handle.record({ intentId: f.operationId, kind: 'CANCELLED', commandId: 'relay-off-cancel', reason: 'test' }); }
  finally { await handle.close(); }
  // A report reaches the relay-off V1 confirm; without one the base barrier
  // correctly waits before that dispatch boundary is reached.
  f.persist();
  const before = f.historyBytes();
  const operation = await observe(async () => {
    const current = await f.open({ relay: undefined });
    try { return await current.run('create_incident_ticket', relayTitle); } finally { await current.close(); }
  });
  observed(t, 'relay-off-cancelled', operation); assert.equal(operation.value.reason, 'RELAY_CANCELLED');
  assert.equal(operation.materializations, 0); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});

test('AT-037 startup metadata is bounded at64 storage ids; handle keys and full real-now query stay unchanged', async t => {
  const f = await fixture(t), slot = '界'.repeat(85); let previous; //255 UTF-8 bytes, within the event Identifier bound
  for (let i = 0; i < 63; i++) {
    const storageId = `0x${'ef'.repeat(30)}${i.toString(16).padStart(4, '0')}`;
    await f.owner.advanceStorageGeneration({ slot, storageId, reason: 'snapshot-bound',
      ...(previous === undefined ? {} : { rebind: { previousStorageId: previous } }) }); previous = storageId;
  }
  let clockReads = 0;
  const shared = await openGatewaySharedCore({ ...sharedOptions(f), storageBinding: { slot, id: previous }, now() { clockReads++; return Date.now(); } });
  try {
    assert.equal(clockReads, 0, 'INIT raw policy capture reads no clock');
    assert.deepEqual(Object.keys(shared).sort(), ['facts', 'inspectRelayLog', 'recording', 'permission', 'operationFacts', 'withCurrentVersionGate', 'withPackState',
      'inspectOperationLocked', 'inspectOperationStatus', 'historyHashAt', 'prepareWitness', 'witnessReadRequired', 'witnessExpiring', 'renewWitness',
      'priorWitnessOutcome', 'inspectWitnessedOperation', 'run', 'close'].sort());
    const facts = shared.facts(), initial = facts.initialRelay;
    assert.equal(initial.scope, 'STARTUP_ONLY'); assert.equal(initial.storage.retiredInSlot.length, 62);
    assert.deepEqual(Object.keys(initial.policy).sort(), ['connectorSessionId', 'operatorSessionId', 'position'].sort());
    assert.ok(Buffer.byteLength(JSON.stringify(initial)) > 16_384); assert.ok(Buffer.byteLength(JSON.stringify(initial)) <= 65_536);
    assert.ok(Buffer.byteLength(JSON.stringify(facts)) <= 131_072); assert.equal(Object.isFrozen(initial.storage.retiredInSlot), true);
    assert.throws(() => { initial.policy.connectorSessionId = 'changed'; }, TypeError);
    const now = Math.max(Date.now(), f.state().head.canonicalTime), expiry = f.state().runtimeSessions.get(f.operator.session).expiresAt;
    const current = shared.inspectRelayLog({ now }), later = shared.inspectRelayLog({ now: expiry });
    assert.equal(current.policy.operatorUsable, true); assert.equal(later.policy.operatorUsable, false);
    assert.deepEqual(Object.keys(current).sort(), ['head', 'policy', 'storage', 'relays', 'admissions', 'events', 'overdue', 'overdueNext',
      'overdueCount', 'page', 'pageNext', 'openCount', 'recoveredCount'].sort());
    assert.throws(() => shared.inspectRelayLog({ now, metadataOnly: true }), error => error.code === 'INVALID_INPUT');
    assert.throws(() => shared.inspectRelayLog({ now, policyOnly: true }), error => error.code === 'INVALID_INPUT');
  } finally { await shared.close(); }
});
