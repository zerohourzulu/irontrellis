import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const subjects = { actorIds: ['worker'], roleIds: null, actions: ['create-ticket'], resources: null };
const deferred = () => { let resolve; const promise = new Promise(yes => { resolve = yes; }); return { promise, resolve }; };
async function bounded(promise) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('RELAY_POLICY_POLL_TIMEOUT')), 8000); })]); }
  finally { clearTimeout(timer); }
}
const relayRows = f => f.state().events.filter(e => ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].includes(e.type) && e.data.intentId === f.operationId);

for (const configured of [true, false]) {
  test(`fresh policy DENY stops a ${configured ? 'relay-enabled' : 'persisted relay with constructor option omitted'} call at its actual barrier poll`, { timeout: 20000 }, async t => {
    const gate = deferred(), entered = deferred(), pending = [];
    t.after(async () => { gate.resolve(); await Promise.allSettled(pending); setH2AwaitHook(undefined); });
    const f = await relayStorageFixture(t, { label: `policy-scope-${configured}` });
    const operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'policy-scope' });
    await f.owner.declareBudget({ budgetId: 'budget:ticket', subjects, metric: null, period: { kind: 'NONE' }, amountCap: null,
      countCap: 100, perOperationCap: null, notBefore: null, expiresAt: null });
    if (!configured) {
      const producer = await f.open({ relay: { expiresAfterMs: 60_000 } });
      const first = await producer.run('create_incident_ticket', relayTitle);
      assert.equal(first.reason, 'DELAYED', JSON.stringify(first));
      await producer.close();
      assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
    }
    f.anchoring.waitMs = 2000;
    const gateway = await f.open(configured ? { relay: { expiresAfterMs: 60_000 } } : {});
    let parked = false;
    h2Trace.length = 0;
    setH2AwaitHook(name => {
      if (name === 'anchor-barrier/await-002' && !parked) { parked = true; entered.resolve(); return gate.promise; }
    });
    const running = gateway.run('create_incident_ticket', relayTitle); pending.push(running);
    await bounded(Promise.race([entered.promise, running.then(r => assert.fail(`call settled before actual barrier poll: ${JSON.stringify(r)}`))]));
    assert.equal(parked, true);
    const before = relayRows(f);
    assert.equal(before.length, 1);
    assert.equal(before[0].type, 'RELAY_INTENT_RECORDED');
    assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
    assert.equal(existsSync(f.paths().attempt), false);
    await f.owner.updateBudget({ budgetId: 'budget:ticket', subjects, amountCap: null, countCap: 0, perOperationCap: null, expiresAt: null });
    f.persist();
    gate.resolve();
    const result = await bounded(running);
    setH2AwaitHook(undefined);
    assert.equal(result.status, 'NOT_DISPATCHED', JSON.stringify(result));
    assert.equal(result.reason, 'ACCESS_NOT_CURRENT');
    assert.equal(result.dispatchPerformed, false);
    assert.equal(result.externalOutcome, 'NOT_PROVEN');
    assert.deepEqual(relayRows(f).map(e => e.id), before.map(e => e.id));
    assert.equal(f.state().admissionLapses.has(f.operationId), false, 'relay policy denial stops before the ordinary accounting-stop path');
    assert.equal(h2Trace.some(e => e.kind === 'VALIDATE' && e.name === 'V1'), false);
    assert.equal(h2Trace.some(e => e.kind === 'AWAIT' && e.name === 'gateway/relay-await-003'), false);
    assert.equal(existsSync(f.paths().attempt), false);
    assert.equal(f.countCalls(), 0);
    t.diagnostic(JSON.stringify({ configured, reason: result.reason, relayRows: before.length, actualPoll: parked, V1: false, attempts: 0, upstream: 0 }));
    await gateway.close();
  });
}
