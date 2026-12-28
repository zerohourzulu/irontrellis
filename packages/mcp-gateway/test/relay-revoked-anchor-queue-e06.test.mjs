// Native AT096 R2 two-point formal control under final E-06, ledger04.
// Original strict-red and diagnostic controls remain immutable evidence.
// This control does not qualify the whole witness/authority matrix or VM.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { relayRecordOf } from '@ramex-labs/irontrellis/adapter';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { reconcileFencedAdmission, relayCancel } from '../dist/operations.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const INVOKE = 'execution/localExecutionWithHooks/run/coordinator.invoke:1';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const deferred = () => Promise.withResolvers();
const errorFacts = error => ({ name: error?.name, code: error?.code, message: error?.message,
  ...(error?.mayHaveCommitted === undefined ? {} : { mayHaveCommitted: error.mayHaveCommitted }),
  ...(error?.detail === undefined ? {} : { detail: error.detail }) });

test('AT-096 R2 E-06: pre-V1 remedy and post-lapse status remain truthful', { timeout: 15_000 }, async t => {
  const entered = deferred(), release = deferred(), ledger = { acceptedOracle: 'E-06 ledger04', scope: 'native R2 two-point control only', wholeAT096AcceptanceClaimed: false, snapshots: [] };
  let f, running, gateway, operator;
  const output = process.env.RELAY_R2_FORMAL_EVIDENCE;
  if (output !== undefined) mkdirSync(output, { recursive: true, mode: 0o700 });
  const retain = (name, bytes) => {
    if (output !== undefined) writeFileSync(join(output, name), bytes, { mode: 0o600, flag: 'wx' });
  };
  // This teardown precedes shared fixture deletion; it unblocks even a failed
  // observation and retains original final history/provider bytes.
  t.after(async () => {
    release.resolve();
    if (running !== undefined) await Promise.allSettled([running]);
    setH2AwaitHook(undefined);
    if (f !== undefined) {
      const history = f.historyBytes();
      retain('final.history.original.jsonl', history);
      const provider = join(dirname(f.local.historyFile), 'tickets.calls.jsonl');
      ledger.final = { U: f.countCalls(), attemptPresent: existsSync(f.paths().attempt),
        providerFilePresent: existsSync(provider), history: { bytes: history.length, sha256: sha256(history) }, trace: [...h2Trace] };
      if (existsSync(provider)) retain('provider.original.jsonl', readFileSync(provider));
      if (existsSync(f.paths().attempt)) retain('attempt.original', readFileSync(f.paths().attempt));
    }
    retain('observed.json', JSON.stringify(ledger, null, 2) + '\n');
  });
  f = await relayStorageFixture(t, { label: 'r2-e06-formal' });
  operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'r2-e06-formal' });
  gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  ledger.gatewayCapabilities = Object.fromEntries(Reflect.ownKeys(gateway).filter(key => typeof key === 'string').map(key => {
    const property = Object.getOwnPropertyDescriptor(gateway, key);
    return [key, property !== undefined && Object.hasOwn(property, 'value') ? typeof property.value : 'accessor'];
  }));
  ledger.gatewayOwnOperatorSigner = Object.hasOwn(gateway, 'operatorSigner');
  const first = await gateway.run('create_incident_ticket', relayTitle);
  ledger.initialAnswer = first;
  assert.equal(first.reason, 'DELAYED');
  f.persist();
  h2Trace.length = 0;
  let revoked = false, runSettled = false;
  const snapshot = name => {
    const history = f.historyBytes(); retain(`${name}.history.original.jsonl`, history);
    const state = f.state(), record = relayRecordOf(state, f.operationId), outcome = state.intentOutcomeStates.get(f.operationId);
    const trace = [...h2Trace];
    const result = { name, history: { bytes: history.length, sha256: sha256(history) }, runSettled,
      head: state.head, relayRecord: record ?? null,
      facts: { relayOpenIndexContains: state.relayOpen.has(f.operationId),
        consumptionPresent: state.intentConsumptions.has(f.operationId), outcomeStatePresent: outcome !== undefined,
        latestOutcomeStatus: outcome?.latest?.status ?? null, terminalOutcomeStatus: outcome?.terminal?.status ?? null,
        admissionLapsePresent: state.admissionLapses.has(f.operationId),
        writeRevoked: typeof state.authorities.get('write')?.revocationEventId === 'string',
        inspectGranted: state.authorities.has('inspect'),
        inspectRevoked: typeof state.authorities.get('inspect')?.revocationEventId === 'string',
        operatorSessionNamedByPolicy: state.relayPolicy?.operatorSessionId ?? null, configuredOperatorSession: operator.session,
        U: f.countCalls(), attemptPresent: existsSync(f.paths().attempt) },
      trace, V1Marks: trace.filter(entry => entry.kind === 'VALIDATE' && entry.name === 'V1').length };
    try { result.queue = gateway.relayQueue(); } catch (error) { result.queueError = errorFacts(error); }
    const after = f.historyBytes();
    result.historyAfterQueue = { bytes: after.length, sha256: sha256(after), unchanged: history.equals(after) };
    if (!history.equals(after)) retain(`${name}.after-queue.history.original.jsonl`, after);
    ledger.snapshots.push(result);
    return result;
  };
  setH2AwaitHook(async name => {
    if (name !== INVOKE || revoked) return;
    assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
    await f.owner.revoke('write');
    revoked = true;
    entered.resolve();
    await release.promise;
  });
  running = gateway.run('create_incident_ticket', relayTitle);
  void running.then(() => { runSettled = true; }, () => { runSettled = true; });
  await Promise.race([entered.promise, running.then(answer => assert.fail('V1 did not park: ' + JSON.stringify(answer)))]);
  try {
    const before = snapshot('pre-V1-after-revoke');
    assert.equal(revoked, true); assert.equal(before.runSettled, false);
    assert.equal(before.V1Marks, 0, 'V1 is still parked after the revocation');
    assert.equal(before.historyAfterQueue.unchanged, true, 'the pre-V1 queue read is read-only');
    assert.equal(before.facts.writeRevoked, true);
    assert.equal(before.facts.inspectGranted, true); assert.equal(before.facts.inspectRevoked, false);
    assert.equal(before.facts.outcomeStatePresent, false); assert.equal(before.facts.admissionLapsePresent, false);
    assert.equal(before.facts.consumptionPresent, false); assert.equal(before.relayRecord.dispatchEvidence, false);
    assert.equal(before.facts.U, 0); assert.equal(before.facts.attemptPresent, false);
    assert.equal(Object.hasOwn(before, 'queueError'), false, JSON.stringify(before.queueError));
    assert.equal(before.queue.health, 'OK');
    assert.deepEqual(before.queue.counts, { open: 1, overdue: 0, unregistered: 0, storageRecovered: 0 });
    assert.equal(before.queue.storage.state, 'CURRENT');
    assert.equal(before.queue.rows.length, 1);
    const row = before.queue.rows[0];
    assert.equal(row.intentId, f.operationId); assert.equal(row.status, 'ANCHORED');
    assert.equal(row.reasonCode, 'ANCHORED_NOT_STARTED'); assert.equal(row.storageState, 'CURRENT');
    assert.equal(row.attemptPresent, false); assert.equal(row.held, false);
    assert.deepEqual(row.remedies.map(remedy => remedy.name).sort(), ['cancel', 'hold']);
    for (const remedy of row.remedies) assert.match(remedy.command, /--command-id <new-id>/);
  } finally { release.resolve(); }
  const answer = await running;
  setH2AwaitHook(undefined);
  ledger.answer = answer;
  // The job was admitted by an earlier run, and only a file that can be lost would show a sending: the gateway signs nothing, the job stays open for the owner.
  const careful = snapshot('post-V1-owner-needed');
  assert.equal(answer.status, 'NOT_DISPATCHED'); assert.equal(answer.reason, 'INTENT_NOT_OPEN');
  assert.equal(answer.externalOutcome, 'NOT_PROVEN'); assert.equal(answer.operationId, f.operationId);
  assert.equal(careful.facts.outcomeStatePresent, false); assert.equal(careful.facts.admissionLapsePresent, false);
  assert.equal(careful.facts.consumptionPresent, false); assert.equal(careful.facts.U, 0); assert.equal(careful.facts.attemptPresent, false);
  assert.equal(careful.V1Marks, 1); assert.equal(careful.relayRecord.dispatchEvidence, false); assert.equal(careful.queue.counts.open, 1);
  rmSync(f.config.keyFile); // the command closes such a job only once the agent's key is gone
  await assert.rejects(reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId }), error => error.code === 'OUTCOME_UNKNOWN');
  assert.equal(f.state().admissionLapses.has(f.operationId), false, 'without the option the command signs nothing');
  const closed = await reconcileFencedAdmission({ configFile: f.configFile, operationId: f.operationId, providerShowsNoCall: true });
  ledger.closed = closed;
  assert.equal(closed.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
  const after = snapshot('post-owner-close');
  assert.equal(after.runSettled, true); assert.equal(after.V1Marks, 1);
  assert.equal(after.facts.admissionLapsePresent, true);
  assert.equal(after.facts.consumptionPresent, false);
  assert.equal(after.facts.U, 0); assert.equal(after.facts.attemptPresent, false);
  assert.equal(after.facts.writeRevoked, true);
  assert.equal(after.facts.inspectGranted, true); assert.equal(after.facts.inspectRevoked, false);
  assert.equal(after.historyAfterQueue.unchanged, true, 'the post-V1 queue read is read-only');
  assert.equal(Object.hasOwn(after, 'queueError'), false, JSON.stringify(after.queueError));
  assert.equal(after.queue.health, 'OK'); assert.equal(after.queue.storage.state, 'CURRENT');
  // The owner's closing ends the job, not its entry in the relay's list: that goes with the operator's cancel.
  assert.deepEqual(after.queue.rows.map(open => [open.intentId, open.status]), [[f.operationId, 'ANCHORED']]);
  const cancelled = await relayCancel({ configFile: f.configFile, operationId: f.operationId, commandId: 'e06:cancel', operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'ops:e06' });
  assert.equal(cancelled.status, 'RECORDED', JSON.stringify(cancelled));
  const listed = gateway.relayQueue(); assert.deepEqual(listed.rows, []);
  assert.deepEqual(listed.counts, { open: 0, overdue: 0, unregistered: 0, storageRecovered: 0 });
  const again = await gateway.run('create_incident_ticket', relayTitle); assert.equal(again.status, 'NOT_DISPATCHED', JSON.stringify(again));
  const state = f.state();
  const anchored = state.events.filter(event => event.type === 'RELAY_RESULT_RECORDED' && event.data.intentId === f.operationId);
  assert.equal(anchored.length, 1); assert.equal(anchored[0].data.kind, 'ANCHORED');
  const closures = state.events.filter(event => event.id === closed.eventId || event.type === 'TRANSACTION_OUTCOME_RECORDED' && event.data.intentId === f.operationId);
  ledger.signedOutcomes = closures;
  assert.deepEqual(closures.map(event => [event.type, event.data.intentId, event.data.observation]), [['ADMISSION_LAPSE_RECORDED', f.operationId, 'NOT_DISPATCHED_BY_THIS_HOST']], 'the closing is recorded exactly once, under the owner\'s key');
  assert.match(closures[0].data.controlAuthorization.signature, /^0x[0-9a-f]{128}$/);
  const beforeStatus = f.historyBytes();
  const status = gateway.status('create_incident_ticket');
  const afterStatus = f.historyBytes();
  ledger.normalStatusRead = { result: status, historyBefore: { bytes: beforeStatus.length, sha256: sha256(beforeStatus) },
    historyAfter: { bytes: afterStatus.length, sha256: sha256(afterStatus) }, unchanged: beforeStatus.equals(afterStatus) };
  if (!beforeStatus.equals(afterStatus)) retain('after-status.history.original.jsonl', afterStatus);
  assert.equal(status.status, 'NOT_DISPATCHED_AUTHORITY_LAPSED');
  assert.equal(status.externalOutcome, 'NOT_PROVEN'); assert.equal(status.operationId, f.operationId);
  assert.deepEqual(afterStatus, beforeStatus, 'normal status inspection is read-only with its inspect grant intact');
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(f.state().intentConsumptions.has(f.operationId), false);
  t.diagnostic(JSON.stringify({ acceptedOracle: 'E-06 ledger04', scope: ledger.scope,
    wholeAT096AcceptanceClaimed: false, answer, status, signedOutcomeCount: closures.length,
    snapshots: ledger.snapshots.map(s => ({ name: s.name, history: s.history, facts: s.facts,
      dispatchEvidence: s.relayRecord.dispatchEvidence, V1Marks: s.V1Marks, queue: s.queue })) }));
});
