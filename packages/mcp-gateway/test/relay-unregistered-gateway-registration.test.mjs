// AT075-G01 only: actual Gateway admission and normal Gateway registration.
// The pre-registration fault is an explicit test-side await control, not a
// claimed Core append failure. Real P2 death/recovery receipts are separate.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { IronTrellisError } from '@ramex-labs/irontrellis';
import { h2AwaitHook, h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const REGISTER = 'gateway/relay-await-001';
const STEP = 'execution/gatewaySharedCoreForStore/relayStep/work:1';
const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));

test('AT075 actual Gateway rerun registers the same real admission after a typed pre-registration await fault', { timeout: 60_000 }, async t => {
  const ledger = { component: 'AT075-G01 native only', cli: [], snapshots: [] }, handles = new Set();
  const oldAwait = h2AwaitHook, output = process.env.RELAY_075_REGISTRATION_EVIDENCE;
  let f, signs = 0, faults = 0;
  const save = (name, value) => {
    if (output === undefined) return;
    mkdirSync(output, { recursive: true }); writeFileSync(join(output, name), JSON.stringify(value, null, 2) + '\n');
  };
  const snapshot = label => {
    if (f === undefined) return;
    ledger.snapshots.push({ label, signs, providerCalls: f.countCalls(), attemptPresent: existsSync(f.paths().attempt), historyBytes: f.historyBytes().length });
    if (output !== undefined) { mkdirSync(output, { recursive: true }); copyFileSync(f.local.historyFile, join(output, `${label}.history.jsonl`)); }
  };
  const queue = (label, historyOnly = false) => {
    const args = ['relay-queue', historyOnly ? '--history' : '--config', historyOnly ? f.local.historyFile : f.configFile];
    const child = spawnSync(process.execPath, [OPS, ...args], { encoding: 'utf8', timeout: 5000 });
    const observed = { label, args, status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr };
    ledger.cli.push(observed); save(`${label}.json`, observed);
    assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null); assert.equal(child.status, 0, child.stdout + child.stderr);
    return JSON.parse(child.stdout);
  };
  // Retain actual failure/control and successful producer bytes before shared
  // fixture teardown removes its synthetic key/config/history directory.
  t.after(async () => {
    setH2AwaitHook(oldAwait);
    try {
      await Promise.allSettled([...handles].map(handle => handle.close()));
      if (f !== undefined) { await f.owner.flush(); snapshot('final'); }
    } finally { ledger.parentTrace = h2Trace; ledger.faultCount = faults; save('observation.json', ledger); }
  });

  f = await relayStorageFixture(t, { label: 'gateway-unregistered-registration' });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'AT075-G01' });
  const connectorSigner = { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } };
  const open = async () => {
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 }, connectorSigner }); handles.add(gateway); return gateway;
  };
  const initial = await open(), traceStart = h2Trace.length;
  const fault = new IronTrellisError('READ_UNAVAILABLE', false, 'AT075 test-side pre-registration await control', { reason: 'AT075_AWAIT_CONTROL' });
  ledger.injectedFault = { name: fault.name, code: fault.code, mayHaveCommitted: fault.mayHaveCommitted, message: fault.message, detail: fault.detail,
    qualification: 'Explicit test-side fault at Gateway await before selected Core step; not an actual append/storage failure.' };
  setH2AwaitHook(name => {
    if (name === REGISTER && faults === 0) { faults++; throw fault; }
    return oldAwait?.(name);
  });
  ledger.initial = await initial.run('create_incident_ticket', relayTitle); setH2AwaitHook(oldAwait);
  ledger.failureTrace = h2Trace.slice(traceStart);
  assert.equal(faults, 1); assert.equal(ledger.initial.status, 'NOT_DISPATCHED', JSON.stringify(ledger.initial));
  assert.equal(ledger.initial.reason, 'READ_UNAVAILABLE');
  assert.equal(ledger.failureTrace.filter(mark => mark.kind === 'AWAIT' && mark.name === REGISTER).length, 1);
  assert.equal(ledger.failureTrace.some(mark => mark.kind === 'AWAIT' && mark.name === STEP), false);
  const admitted = f.state(), admission = admitted.intentAdmissions.get(f.operationId);
  assert.ok(admission); assert.equal(admitted.relays.has(f.operationId), false); assert.equal(admitted.intentConsumptions.has(f.operationId), false);
  assert.ok(existsSync(f.requestPath())); assert.equal(signs, 0); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  ledger.admission = { eventId: admission.admissionEventId, head: admission.admissionHead };
  snapshot('admitted-unregistered'); const before = f.historyBytes();
  const configured = queue('before-config'), history = queue('before-history', true);
  assert.equal(configured.rows.length, 1); assert.equal(configured.rows[0].intentId, f.operationId);
  assert.equal(configured.rows[0].status, 'UNREGISTERED'); assert.equal(configured.rows[0].reasonCode, 'WAIT_NOT_REGISTERED');
  assert.deepEqual(configured.rows[0].remedies, []); assert.equal(configured.counts.unregistered, 1);
  assert.deepEqual(history.rows, []); assert.equal(history.counts.unregistered, null); assert.deepEqual(f.historyBytes(), before);
  await initial.close();

  const fresh = await open(), retryTraceStart = h2Trace.length;
  ledger.rerun = await fresh.run('create_incident_ticket', relayTitle); ledger.registrationTrace = h2Trace.slice(retryTraceStart);
  assert.equal(ledger.rerun.status, 'NOT_DISPATCHED', JSON.stringify(ledger.rerun)); assert.equal(ledger.rerun.reason, 'DELAYED');
  const state = f.state(), sameAdmission = state.intentAdmissions.get(f.operationId), chain = state.relays.get(f.operationId);
  assert.equal(sameAdmission.admissionEventId, admission.admissionEventId); assert.deepEqual(sameAdmission.admissionHead, admission.admissionHead);
  const admissions = state.events.filter(event => event.type === 'TRANSACTION_INTENT_ADMITTED' && event.data.intentId === f.operationId);
  const rows = state.events.filter(event => event.type.startsWith('RELAY_') && event.data.intentId === f.operationId);
  assert.equal(admissions.length, 1); assert.equal(rows.length, 1); assert.equal(rows[0].type, 'RELAY_INTENT_RECORDED');
  assert.equal(rows[0].data.admissionEventId, admission.admissionEventId); assert.equal(chain.status, 'PENDING');
  assert.equal(signs, 1); assert.equal(faults, 1); assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(ledger.registrationTrace.filter(mark => mark.kind === 'AWAIT' && mark.name === REGISTER).length, 1);
  assert.equal(ledger.registrationTrace.filter(mark => mark.kind === 'AWAIT' && mark.name === STEP).length, 1);
  const after = f.historyBytes(); assert.deepEqual(after.subarray(0, before.length), before);
  snapshot('gateway-registered');
  const normal = queue('after-config'), normalHistory = queue('after-history', true);
  assert.equal(normal.counts.unregistered, 0); assert.equal(normal.rows.length, 1); assert.equal(normal.rows[0].intentId, f.operationId);
  assert.equal(normal.rows[0].status, 'PENDING'); assert.equal(normal.rows[0].reasonCode, 'WAITING_ANCHOR');
  assert.equal(normal.rows[0].lastEventId, rows[0].id); assert.equal(normal.rows[0].expiresAt, rows[0].data.expiresAt);
  assert.equal(normalHistory.rows.length, 1); assert.equal(normalHistory.rows[0].status, 'PENDING'); assert.equal(normalHistory.counts.unregistered, null);
  ledger.gatewayQueue = fresh.relayQueue();
  assert.equal(ledger.gatewayQueue.rows.length, 1); assert.equal(ledger.gatewayQueue.rows[0].status, 'PENDING');
  assert.equal(ledger.gatewayQueue.rows[0].lastEventId, rows[0].id); assert.equal(ledger.gatewayQueue.counts.unregistered, 0);
  assert.deepEqual(f.historyBytes(), after);
  ledger.registered = { admissionEventId: admission.admissionEventId, eventId: rows[0].id, status: chain.status, expiresAt: chain.expiresAt,
    normalRow: normal.rows[0], signs, providerCalls: f.countCalls(), attemptPresent: existsSync(f.paths().attempt) };
  await fresh.close();
  t.diagnostic(JSON.stringify({ component: ledger.component, fault: ledger.injectedFault, initial: ledger.initial,
    rerun: ledger.rerun, registered: ledger.registered, qualification: 'Actual normal Gateway registration only; separate real P2/recovery/F2/VM receipts not rerun or promoted.' }));
});
