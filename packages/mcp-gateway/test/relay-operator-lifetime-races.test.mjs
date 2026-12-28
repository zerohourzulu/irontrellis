// Native AT-068/085 controls with real signed history and actual dispatch.
// The offline report producer is synthetic; this is not VM/provider qualification.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const observerKey = Symbol.for('irontrellis.native-test.operator-lifetime');
const instrumented = new Set();
let active;
// Wrap the operator function's constructor call and observe its first attempt
// decision. The real constructor, signer, host predicate, store and Core handle run.
globalThis[observerKey] = async (open, options, host) => {
  const observation = active;
  if (observation === undefined) return open(options, host);
  const handle = await open({ ...options, async signHash(hash) {
    observation.signs++;
    observation.order.push('sign-entered');
    observation.entered.resolve();
    await observation.gate.promise;
    return options.signHash(hash);
  } }, host);
  observation.handle = handle;
  return Object.freeze({
    view: query => handle.view(query),
    recordReadFacts: selector => handle.recordReadFacts(selector),
    record: (input, selector) => handle.record(input, selector),
    async close() {
      observation.order.push('close-called');
      await handle.close();
      observation.order.push('close-resolved');
    },
  });
};
// Observe the unique retained-reader pre-SIGN decision without adding a read or changing its value.
globalThis[observerKey].attemptCheck = present => {
  active?.attemptChecks.push(present); return present;
};
const call = 'handle = await openRelayOperator(';
const attemptCheck = 'retained.state.attemptPresent';
const loader = registerHooks({ load(url, context, nextLoad) {
  const result = nextLoad(url, context);
  if (!/\/packages\/mcp-gateway\/dist\/operations-relay\.js$/.test(url)) return result;
  const source = typeof result.source === 'string' ? result.source : Buffer.from(result.source).toString();
  assert.equal(source.split(call).length, 2, 'observe the one real operator constructor call');
  assert.equal(source.split(attemptCheck).length, 2, 'observe the current retained-reader command attempt decision exactly once');
  instrumented.add(url);
  return { ...result, source: source.replace(call,
    'handle = await globalThis[Symbol.for("irontrellis.native-test.operator-lifetime")](openRelayOperator,')
    .replace(attemptCheck, `globalThis[Symbol.for("irontrellis.native-test.operator-lifetime")].attemptCheck(${attemptCheck})`) };
} });
after(() => { loader.deregister(); delete globalThis[observerKey]; });

const { canonicalEncode } = await import('@ramex-labs/irontrellis');
const { relayCancel, relayHold } = await import('../dist/operations.js');
const { encodeAnchorVerifyReport } = await import('../dist/anchor-profile/index.js');
const { h2Trace, STORE_CUT, setH2AwaitHook } = await import('../../core/test/support/seams-live.mjs');
const { relayStorageFixture, relayTitle } = await import('./support/relay-storage-fixture.mjs');
const INVOKE = 'execution/localExecutionWithHooks/run/coordinator.invoke:';
const deferred = () => { let resolve; const promise = new Promise(yes => { resolve = yes; }); return { promise, resolve }; };
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const turn = () => new Promise(resolve => setImmediate(resolve));
const rows = f => f.state().events.filter(e => e.type.startsWith('RELAY_') && e.data.intentId === f.operationId);
const compensation = f => rows(f).filter(e => e.type === 'RELAY_COMPENSATION_RECORDED');
async function bounded(promise, label) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label)), 8000); })]); }
  finally { clearTimeout(timer); }
}
async function enteredBeforeSettlement(entered, running, label) {
  await bounded(Promise.race([entered.promise, running.then(result => assert.fail(`${label} settled before its gate: ${JSON.stringify(result)}`))]), `${label} did not enter`);
}
function observeOperator() {
  assert.equal(active, undefined);
  const observation = { entered: deferred(), gate: deferred(), order: [], signs: 0, attemptChecks: [], handle: undefined };
  active = observation; return observation;
}
async function fixture(t, label) {
  // Release gates/reset seams before the fixture's own resource/directory cleanup.
  const gates = [], pending = [];
  t.after(async () => {
    for (const gate of gates) gate.resolve();
    await Promise.allSettled(pending);
    active = undefined; setH2AwaitHook(undefined); delete STORE_CUT.hook;
  });
  const f = await relayStorageFixture(t, { label });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'operator-races' });
  const command = commandId => ({ configFile: f.configFile, operationId: f.operationId, commandId,
    operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'operator-races' });
  const freshReport = () => {
    const report = f.report(), encoded = encodeAnchorVerifyReport(canonicalEncode(report));
    const path = join(f.anchoring.reportDirectory, `${encoded.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), encoded.canonicalText);
    else f.persist(report);
  };
  return { ...f, command, freshReport, gates, pending,
    open: () => f.open({ relay: { expiresAfterMs: 60_000 } }) };
}

for (const winner of ['dispatch', 'cancel']) {
  test(`AT-068 native: real ${winner} wins against parked operator CANCEL SIGN`, { timeout: 25000 }, async t => {
    const f = await fixture(t, `operator-cancel-${winner}`), invokeGate = deferred(), invokeEntered = deferred();
    f.gates.push(invokeGate);
    let parked = false;
    setH2AwaitHook(name => {
      if (name === 'gateway/await-018') f.freshReport();
      if (name.startsWith(INVOKE) && !parked) {
        parked = true; invokeEntered.resolve(); return invokeGate.promise;
      }
    });
    const gateway = await f.open();
    const running = gateway.run('create_incident_ticket', relayTitle); f.pending.push(running);
    await enteredBeforeSettlement(invokeEntered, running, 'gateway before V1');
    assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
    assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
    const observation = observeOperator(); f.gates.push(observation.gate);
    const cancelling = relayCancel(f.command(`race-${winner}`)); f.pending.push(cancelling);
    await enteredBeforeSettlement(observation.entered, cancelling, 'operator SIGN');
    assert.ok(observation.handle, 'the actual operator handle was opened');
    assert.deepEqual(observation.attemptChecks, [false], 'the current retained-reader no-attempt decision passed before SIGN');
    assert.equal(existsSync(f.paths().attempt), false, 'the first host check precedes the parked SIGN');
    let result, cancel;
    if (winner === 'dispatch') {
      invokeGate.resolve(); result = await bounded(running, 'dispatch did not settle');
      assert.equal(result.dispatchPerformed, true, JSON.stringify(result));
      assert.equal(existsSync(f.paths().attempt), true); assert.equal(f.countCalls(), 1);
      observation.gate.resolve(); cancel = await bounded(cancelling, 'cancel did not settle');
      assert.equal(cancel.status, 'REFUSED', JSON.stringify(cancel));
      assert.equal(cancel.reason, 'DISPATCH_STARTED'); assert.equal(cancel.written, false);
      assert.equal(compensation(f).some(e => e.data.kind === 'CANCELLED'), false); assert.equal(f.countCalls(), 1);
    } else {
      observation.gate.resolve(); cancel = await bounded(cancelling, 'cancel did not settle');
      assert.equal(cancel.status, 'RECORDED', JSON.stringify(cancel)); assert.equal(cancel.written, true);
      assert.equal(f.state().relays.get(f.operationId).status, 'CANCELLED');
      invokeGate.resolve(); result = await bounded(running, 'cancelled run did not settle');
      assert.equal(result.reason, 'RELAY_CANCELLED', JSON.stringify(result)); assert.equal(result.dispatchPerformed, false);
      assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
      assert.equal(compensation(f).filter(e => e.data.kind === 'CANCELLED').length, 1);
    }
    t.diagnostic(JSON.stringify({ winner, run: result.reason ?? result.status, cancel: cancel.reason ?? cancel.status,
      written: cancel.written, U: f.countCalls(), attempt: existsSync(f.paths().attempt), signs: observation.signs, attemptChecks: observation.attemptChecks,
      relayRows: rows(f).map(e => e.data.kind ?? e.type) }));
    active = undefined; setH2AwaitHook(undefined); await gateway.close();
  });
}

test('AT-085 native: direct relayHold owns and ends its actual handle independently of gateway.close', { timeout: 25000 }, async t => {
  const f = await fixture(t, 'operator-owned-lifetime'), gateway = await f.open();
  const delayed = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(delayed.reason, 'DELAYED', JSON.stringify(delayed));
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING'); assert.equal(f.countCalls(), 0);
  const observation = observeOperator(); f.gates.push(observation.gate);
  const commandId = 'owned-lifetime';
  STORE_CUT.hook = cut => {
    if (cut !== 'line-appended') return;
    const text = f.historyBytes().toString().trimEnd(), last = JSON.parse(text.slice(text.lastIndexOf('\n') + 1)).event;
    if (last.type === 'RELAY_COMPENSATION_RECORDED' && last.data.intentId === f.operationId && last.data.commandId === commandId)
      observation.order.push('row-appended');
  };
  let holdSettled = false;
  const holding = relayHold(f.command(commandId)).then(result => {
    holdSettled = true; observation.order.push('relayHold-resolved'); return result;
  });
  f.pending.push(holding);
  await enteredBeforeSettlement(observation.entered, holding, 'hold SIGN');
  const beforeClose = f.historyBytes();
  await bounded(gateway.close(), 'gateway.close waited for the independent operator SIGN');
  await turn(); assert.equal(holdSettled, false); assert.deepEqual(f.historyBytes(), beforeClose);
  assert.ok(observation.handle); observation.order.push('gateway.close-resolved');
  observation.gate.resolve(); const result = await bounded(holding, 'hold did not settle');
  assert.equal(result.status, 'RECORDED', JSON.stringify(result)); assert.equal(result.written, true);
  assert.equal(f.state().relays.get(f.operationId).held, true);
  assert.deepEqual(observation.order, ['sign-entered', 'gateway.close-resolved', 'row-appended', 'close-called', 'close-resolved', 'relayHold-resolved']);
  const beforeProbe = { bytes: f.historyBytes(), awaits: h2Trace.filter(e => e.kind === 'AWAIT').length,
    signs: observation.signs, order: [...observation.order] };
  assert.throws(() => observation.handle.view({ now: Date.now(), intents: [f.operationId] }), e => e.code === 'READ_UNAVAILABLE');
  await assert.rejects(observation.handle.record({ intentId: f.operationId, kind: 'RELEASED', commandId: 'after-close', reason: 'must refuse' }), e => e.code === 'READ_UNAVAILABLE');
  await sleep(1000);
  assert.deepEqual(f.historyBytes(), beforeProbe.bytes, 'H is stable for one second after relayHold resolves');
  assert.equal(h2Trace.filter(e => e.kind === 'AWAIT').length, beforeProbe.awaits, 'closed operator adds no late AWAIT');
  assert.equal(observation.signs, beforeProbe.signs); assert.deepEqual(observation.order, beforeProbe.order);
  assert.equal(compensation(f).length, 1); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(instrumented.size, 1, 'the real built operations module was observed');
  t.diagnostic(JSON.stringify({ order: observation.order, signs: observation.signs,
    afterClose: ['view:READ_UNAVAILABLE', 'record:READ_UNAVAILABLE'], stableMs: 1000, bytes: beforeProbe.bytes.length, U: f.countCalls() }));
});
