// Narrow native supplements for AT-028 phases and AT-111(g) actual submit facts.
// Loader observations preserve the real callbacks/confirm and add no product seam.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const key = Symbol.for('irontrellis.native-test.relay-boundary-phases');
let active;
const instrumented = new Set();
globalThis[key] = {
  gate(work, current) {
    active?.trace.push({ kind: 'GATE_OPEN' });
    try { return work(current); }
    finally { active?.trace.push({ kind: 'GATE_CLOSE' }); }
  },
  entry(facts) {
    if (active === undefined) return;
    active.trace.push({ kind: 'SUBMIT_ENTRY' }); active.submissions.push({ facts });
  },
  confirm(original, facts, enabled) {
    const refusal = original(facts, enabled);
    if (active !== undefined) {
      active.trace.push({ kind: 'CONFIRM_RETURN', refusal });
      const submission = active.submissions.at(-1);
      assert.equal(submission.facts, facts, 'confirm uses exactly the actual submit argument');
      Object.assign(submission, { refusal, enabled });
    }
    return refusal;
  },
};
const loader = registerHooks({ load(url, context, nextLoad) {
  const result = nextLoad(url, context);
  if (!/\/packages\/(?:core\/dist\/execution|mcp-gateway\/dist\/gateway)\.js$/.test(url)) return result;
  let source = typeof result.source === 'string' ? result.source : Buffer.from(result.source).toString();
  const replace = (needle, replacement) => { assert.equal(source.split(needle).length, 2); source = source.replace(needle, replacement); };
  if (url.endsWith('/core/dist/execution.js')) replace('const result = work(gate);',
    'const result = globalThis[Symbol.for("irontrellis.native-test.relay-boundary-phases")].gate(work, gate);');
  else {
    replace('submitEntered = true;', 'submitEntered = true; globalThis[Symbol.for("irontrellis.native-test.relay-boundary-phases")].entry(facts);');
    replace('const refusal = confirmRelay(facts, relay !== undefined);',
      'const refusal = globalThis[Symbol.for("irontrellis.native-test.relay-boundary-phases")].confirm(confirmRelay, facts, relay !== undefined);');
  }
  instrumented.add(url); return { ...result, source };
} });
after(() => { loader.deregister(); delete globalThis[key]; });

const { canonicalEncode } = await import('@ramex-labs/irontrellis');
const { openRelayOperator } = await import('@ramex-labs/irontrellis/adapter');
const { encodeAnchorVerifyReport } = await import('../dist/anchor-profile/index.js');
const { H2_TRACE, STORE_CUT, setH2AwaitHook } = await import('../../core/test/support/seams-live.mjs');
const { relayStorageFixture, relayTitle } = await import('./support/relay-storage-fixture.mjs');
const oldRecord = H2_TRACE.record;
H2_TRACE.record = entry => { oldRecord(entry); active?.trace.push({ ...entry }); };
after(() => { H2_TRACE.record = oldRecord; });
const INVOKE = 'execution/localExecutionWithHooks/run/coordinator.invoke:';
const relayType = type => ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED', 'RELAY_COMPENSATION_RECORDED'].includes(type);
const relayMark = event => event.kind === 'AWAIT' && /relay/i.test(event.name);
const deferred = () => { let resolve; const promise = new Promise(yes => { resolve = yes; }); return { promise, resolve }; };
async function bounded(promise) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('PHASE_PROBE_TIMEOUT')), 8000); })]); }
  finally { clearTimeout(timer); }
}
async function fixture(t, label) {
  const gates = [], pending = [];
  t.after(async () => { for (const g of gates) g.resolve(); await Promise.allSettled(pending); active = undefined; setH2AwaitHook(undefined); delete STORE_CUT.hook; });
  const f = await relayStorageFixture(t, { label }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'phase-probe' });
  let floor = 0; f.local.now = () => Math.max(Date.now(), floor);
  const report = () => {
    const r = f.report(), b = encodeAnchorVerifyReport(canonicalEncode(r));
    const path = join(f.anchoring.reportDirectory, `${b.reportDigest.slice(2)}.json`);
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), b.canonicalText); else f.persist(r);
  };
  return { ...f, operator, report, gates, pending, advance(at) { floor = at; },
    open: (extra = {}) => f.open({ relay: { expiresAfterMs: 60_000 }, ...extra }) };
}
function observe(f) {
  const observed = { trace: [], submissions: [] }; active = observed;
  STORE_CUT.hook = cut => {
    if (cut !== 'line-appended' || active !== observed) return;
    const text = f.historyBytes().toString().trimEnd(), row = JSON.parse(text.slice(text.lastIndexOf('\n') + 1)).event;
    observed.trace.push({ kind: 'ROW', type: row.type, rowKind: row.data.kind });
  };
  return observed;
}
function checkPhases(trace, { gatesRequired = false, v1Required = false } = {}) {
  let lock, gate; const counts = { QUERY: 0, V1: 0, gates: 0 };
  for (const event of trace) {
    if (event.kind === 'LOCK') { assert.equal(lock, undefined); lock = { events: [] }; }
    else if (event.kind === 'VALIDATE' && lock !== undefined) lock.boundary = event.name;
    else if (event.kind === 'UNLOCK') {
      if (lock?.boundary === 'QUERY' || lock?.boundary === 'V1') {
        counts[lock.boundary]++;
        assert.equal(lock.events.some(e => relayMark(e) || e.kind === 'ROW' && relayType(e.type)), false,
          `no relay await/step/append inside ${lock.boundary}`);
      }
      lock = undefined;
    }
    if (lock !== undefined) lock.events.push(event);
    if (event.kind === 'SUBMIT_ENTRY' || event.kind === 'CONFIRM_RETURN') assert.equal(lock?.boundary, 'V1');
    if (event.kind === 'GATE_OPEN') { assert.equal(gate, undefined); assert.equal(lock?.boundary, 'QUERY'); gate = []; counts.gates++; }
    else if (event.kind === 'GATE_CLOSE') { assert.ok(gate); assert.equal(gate.some(e => relayMark(e) || e.kind === 'ROW' && relayType(e.type)), false); gate = undefined; }
    else if (gate !== undefined) gate.push(event);
  }
  assert.equal(lock, undefined); assert.equal(gate, undefined);
  if (gatesRequired) assert.ok(counts.gates > 0);
  if (v1Required) assert.ok(counts.V1 > 0);
  return counts;
}

test('AT-028 native phase supplement: closed names, version gates and awaited open expiry', { timeout: 25000 }, async t => {
  const traces = [];
  const f = await fixture(t, 'phase-success'), success = observe(f), gateway = await f.open();
  assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  setH2AwaitHook(name => { if (name === 'gateway/await-018') f.report(); });
  assert.equal((await gateway.run('create_incident_ticket', relayTitle)).dispatchPerformed, true);
  await gateway.close(); traces.push({ label: 'DELAYED+success', observed: success, counts: checkPhases(success.trace, { gatesRequired: true, v1Required: true }) });
  active = undefined; setH2AwaitHook(undefined);

  const e = await fixture(t, 'phase-expiry'), expiry = observe(e), expiring = await e.open();
  assert.equal((await expiring.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  e.advance(e.state().relays.get(e.operationId).expiresAt + 1);
  assert.equal((await expiring.run('create_incident_ticket', relayTitle)).reason, 'ANCHOR_EXPIRED');
  await expiring.close(); traces.push({ label: 'expiry-run', observed: expiry, counts: checkPhases(expiry.trace, { gatesRequired: true }) });
  active = undefined;

  const o = await fixture(t, 'phase-open-expiry'), initial = await o.open();
  assert.equal((await initial.run('create_incident_ticket', relayTitle)).reason, 'DELAYED'); await initial.close();
  o.advance(o.state().relays.get(o.operationId).expiresAt + 1);
  const opening = observe(o), entered = deferred(), gate = deferred(); o.gates.push(gate);
  setH2AwaitHook(name => { if (name === 'gateway/relay-await-002') { entered.resolve(); return gate.promise; } });
  let resolved = false;
  const pending = o.open().then(g => { resolved = true; opening.trace.push({ kind: 'OPEN_RESOLVED' }); return g; }); o.pending.push(pending);
  await bounded(Promise.race([entered.promise, pending.then(() => assert.fail('open resolved before expiry await'))]));
  assert.equal(resolved, false); assert.equal(o.state().relays.get(o.operationId).status, 'PENDING');
  gate.resolve(); const opened = await bounded(pending);
  assert.equal(o.state().relays.get(o.operationId).status, 'EXPIRED');
  const appended = opening.trace.findIndex(e => e.kind === 'ROW' && e.rowKind === 'EXPIRED'), returned = opening.trace.findIndex(e => e.kind === 'OPEN_RESOLVED');
  assert.ok(appended >= 0 && returned > appended, 'actual open expiry appends before createGateway resolves');
  await opened.close(); traces.push({ label: 'open-expiry', observed: opening, counts: checkPhases(opening.trace, { gatesRequired: true }) });
  const names = [...new Set(traces.flatMap(x => x.observed.trace.filter(relayMark).map(e => e.name)))].sort();
  assert.deepEqual(names, ['execution/gatewaySharedCoreForStore/relayStep/work:1', 'gateway/relay-await-001', 'gateway/relay-await-002', 'gateway/relay-await-003']);
  t.diagnostic(JSON.stringify({ names, openExpiryAppendIndex: appended, openResolveIndex: returned,
    phases: traces.map(x => ({ label: x.label, ...x.counts })), traces: traces.map(x => ({ label: x.label, trace: x.observed.trace })) }));
});

test('AT-111(g) native supplement: actual relay-off submit facts and first confirm for a-d', { timeout: 25000 }, async t => {
  for (const state of ['HELD', 'CANCELLED', 'PENDING', 'EXPIRED']) {
    const f = await fixture(t, `submit-first-${state.toLowerCase()}`), gateway = await f.open();
    assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
    let parked;
    if (state === 'HELD' || state === 'CANCELLED') {
      const entered = deferred(), gate = deferred(); f.gates.push(gate);
      setH2AwaitHook(name => { if (name === 'gateway/await-018') f.report(); if (name.startsWith(INVOKE)) { entered.resolve(); return gate.promise; } });
      const run = gateway.run('create_incident_ticket', relayTitle); f.pending.push(run);
      await bounded(Promise.race([entered.promise, run.then(r => assert.fail(JSON.stringify(r)))]));
      parked = { gate, run }; setH2AwaitHook(undefined);
      const operator = await openRelayOperator({ ...f.local, session: f.operator.session, credential: f.operator.pair.credential,
        signHash: f.operator.signHash, storageBinding: f.binding() }, { dispatchNotStarted: f.hostDispatchNotStarted });
      try { await operator.record({ intentId: f.operationId, kind: state, commandId: `observe-${state}`, reason: 'phase-probe' }); }
      finally { await operator.close(); }
    } else if (state === 'EXPIRED') {
      f.advance(f.state().relays.get(f.operationId).expiresAt + 1);
      assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'ANCHOR_EXPIRED');
    }
    f.report(); const off = await f.open({ relay: undefined }), observed = observe(f), before = f.historyBytes();
    const result = await off.run('create_incident_ticket', relayTitle);
    const reason = { HELD: 'RELAY_HELD', CANCELLED: 'RELAY_CANCELLED', PENDING: 'RELAY_NOT_ANCHORED', EXPIRED: 'ANCHOR_EXPIRED' }[state];
    assert.equal(result.reason, reason); assert.equal(result.status, 'NOT_DISPATCHED'); assert.equal(result.dispatchPerformed, false);
    assert.equal(observed.submissions.length, 1); const submission = observed.submissions[0];
    assert.equal(submission.enabled, false); assert.equal(submission.refusal, reason);
    assert.equal(submission.facts.relay.intentId, f.operationId); assert.equal(submission.facts.relay.status, state === 'HELD' ? 'ANCHORED' : state);
    assert.equal(submission.facts.relay.held, state === 'HELD');
    assert.equal(submission.facts.admission.admissionEventId, submission.facts.relay.admissionEventId);
    const entry = observed.trace.findIndex(e => e.kind === 'SUBMIT_ENTRY');
    assert.deepEqual(observed.trace.slice(entry, entry + 2).map(e => e.kind), ['SUBMIT_ENTRY', 'CONFIRM_RETURN']);
    assert.ok(entry > observed.trace.findIndex(e => e.kind === 'VALIDATE' && e.name === 'V1'));
    const phases = checkPhases(observed.trace, { v1Required: true });
    assert.equal(existsSync(f.paths().barrier), false); assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
    assert.deepEqual(f.historyBytes(), before);
    t.diagnostic(JSON.stringify({ state, result: result.reason, facts: { relayStatus: submission.facts.relay.status, held: submission.facts.relay.held,
      admissionMatches: true, relayEnabled: submission.enabled }, phases, trace: observed.trace }));
    active = undefined; setH2AwaitHook(undefined); if (parked) { parked.gate.resolve(); await parked.run; } await off.close(); await gateway.close();
  }
  assert.equal(instrumented.size, 2);
});
