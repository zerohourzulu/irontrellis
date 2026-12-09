// Bounded E08 U4 characterization. Actual native stat failure, authentic Core
// producer error and actual Gateway command selector; no product/module rewrite.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs, { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import crypto, { createHash } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { IronTrellisError } from '@ramex-labs/irontrellis';
import { classifyRelayWrite, openRelayOperator, RELAY_CODES, relayCodeMessage } from '@ramex-labs/irontrellis/adapter';
import { relayHold } from '../dist/operations.js';
import { h2Trace } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const dump = (path, value) => writeFileSync(path, JSON.stringify(value, null, 2) + '\n');

test('E08 U4 native: a stat EIO in the real locked Core prelude reaches explicit command.READ_UNAVAILABLE with unchanged fallback text', { timeout: 20_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'e08-u4-locked-prelude' });
  const out = process.env.E08_U4_EVIDENCE ?? join(f.directory, 'e08-u4-evidence');
  mkdirSync(out, { recursive: true });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'e08-u4-characterization' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const registration = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(registration.reason, 'DELAYED');
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  const observation = { qualification: 'One native U4 locked-prelude producer/use path only. Synthetic offline fixture, no VM/wholeAT081/census claim.', registration, faults: [], snapshots: [] };
  const snapshot = label => {
    const H = f.historyBytes(), state = f.state();
    const providerPath = join(f.directory, 'case', 'tickets.calls.jsonl');
    writeFileSync(join(out, `${label}.history.jsonl`), H);
    writeFileSync(join(out, `${label}.provider.jsonl`), existsSync(providerPath) ? readFileSync(providerPath) : Buffer.alloc(0));
    const s = { label, historySHA256: sha(H), historyBytes: H.length, head: state.head,
      relay: state.relays.get(f.operationId), attemptPresent: existsSync(f.paths().attempt), providerCalls: f.countCalls(),
      consumptionPresent: state.intentConsumptions.has(f.operationId),
      relayEvents: state.events.filter(e => e.type.startsWith('RELAY_') && e.data.intentId === f.operationId) };
    observation.snapshots.push(s); return { H, s };
  };
  const originalStat = Object.getOwnPropertyDescriptor(fs, 'statSync');
  const originalSign = Object.getOwnPropertyDescriptor(crypto, 'sign');
  const originalStackLimit = Error.stackTraceLimit;
  let directHostCalls = 0, signCalls = 0, active, restored = false, handle;
  const restore = () => {
    if (restored) return;
    active = undefined;
    Object.defineProperty(fs, 'statSync', originalStat);
    Object.defineProperty(crypto, 'sign', originalSign);
    syncBuiltinESMExports(); Error.stackTraceLimit = originalStackLimit; restored = true;
  };
  t.after(restore);
  crypto.sign = function (...args) { signCalls++; return originalSign.value.apply(this, args); };
  fs.statSync = function (path, ...args) {
    if (active !== undefined && !active.fired && String(path) === f.local.historyFile) {
      const stack = new Error('E08 U4 native stat observation').stack;
      // The owner's prior store.state() check must remain successful. Only
      // state() inside the compensation's locked closure is faulted.
      if (stack.includes('#syncFile') && /at locked \(.*\/core\/dist\/session-writes\.js:/.test(stack)) {
        active.fired = true;
        observation.faults.push({ label: active.label, method: 'statSync', path: String(path), code: 'EIO',
          signsSinceArm: signCalls - active.signsBefore, stack });
        throw Object.assign(new Error('synthetic one-shot stat EIO at actual locked compensation prelude'), { code: 'EIO' });
      }
    }
    return originalStat.value.call(this, path, ...args);
  };
  Error.stackTraceLimit = 64;
  syncBuiltinESMExports();
  const arm = label => { active = { label, fired: false, signsBefore: signCalls }; };
  const retire = () => { const result = active; active = undefined; assert.equal(result?.fired, true, 'selected real locked stat was reached'); return signCalls - result.signsBefore; };
  try {
    handle = await openRelayOperator({ ...f.local, session: operator.session, credential: operator.pair.credential,
      signHash: operator.signHash, storageBinding: f.binding() }, {
      dispatchNotStarted(intentId, facts) { directHostCalls++; return f.hostDispatchNotStarted(intentId, facts); },
    });
    const before = snapshot('before');
    h2Trace.length = 0;
    arm('authentic-Core-producer');
    let actualError;
    try { await handle.record({ intentId: f.operationId, kind: 'HELD', commandId: 'e08-u4:direct', reason: 'e08-u4' }); }
    catch (error) { actualError = error; }
    const directSigns = retire();
    assert.ok(actualError instanceof IronTrellisError, 'actual public Core producer returns authentic IronTrellisError');
    observation.coreError = { name: actualError.name, constructorName: actualError.constructor.name,
      authenticIronTrellisError: true, code: actualError.code, mayHaveCommitted: actualError.mayHaveCommitted,
      message: actualError.message, ...(Object.hasOwn(actualError, 'detail') ? { detail: actualError.detail } : {}) };
    observation.classification = classifyRelayWrite(actualError);
    observation.directSigns = directSigns; observation.directHostCalls = directHostCalls; observation.directTrace = [...h2Trace];
    const direct = snapshot('after-direct-refusal');
    assert.equal(actualError.code, 'TRANSITION_REJECTED'); assert.equal(actualError.mayHaveCommitted, false);
    assert.deepEqual(actualError.detail, { reason: 'HOST_PRECONDITION_REFUSED', hostCode: 'READ_UNAVAILABLE' });
    assert.deepEqual(observation.classification, { kind: 'REFUSED', code: 'READ_UNAVAILABLE' });
    assert.equal(directSigns, 1); assert.equal(directHostCalls, 0, 'fault is before the fixed-label host wrapper');
    assert.deepEqual(direct.H, before.H);
    await handle.close(); handle = undefined;
    const command = { configFile: f.configFile, operationId: f.operationId, commandId: 'e08-u4:gateway',
      operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'e08-u4' };
    h2Trace.length = 0;
    arm('actual-Gateway-command');
    const refused = await relayHold(command);
    const commandSigns = retire();
    observation.gatewayResult = refused; observation.commandSigns = commandSigns; observation.commandTrace = [...h2Trace];
    observation.selectedText = relayCodeMessage('command', 'READ_UNAVAILABLE');
    observation.commandTableHasExplicitKey = Object.hasOwn(RELAY_CODES.command, 'READ_UNAVAILABLE');
    const failed = snapshot('after-Gateway-refusal');
    assert.equal(refused.status, 'REFUSED'); assert.equal(refused.reason, 'READ_UNAVAILABLE'); assert.equal(refused.written, false);
    assert.equal(refused.message, observation.selectedText.message); assert.equal(refused.nextStep, observation.selectedText.nextStep);
    assert.equal(refused.message, 'The history refused this write (READ_UNAVAILABLE). Nothing was written.');
    assert.equal(commandSigns, 1); assert.deepEqual(failed.H, before.H);
    assert.deepEqual(observation.selectedText, { message: 'The history refused this write (READ_UNAVAILABLE). Nothing was written.',
      nextStep: 'Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show.' });
    assert.equal(observation.commandTableHasExplicitKey, true, 'E08 actual command.READ_UNAVAILABLE selection requires an explicit key');
    restore();
    assert.equal(fs.statSync, originalStat.value); assert.equal(crypto.sign, originalSign.value);
    const healthy = await relayHold(command);
    observation.healthyResult = healthy; observation.nativeDescriptorsRestored = true;
    const final = snapshot('after-fault-retired-hold');
    assert.equal(healthy.status, 'RECORDED'); assert.equal(healthy.kind, 'HELD'); assert.equal(healthy.written, true);
    assert.equal(final.s.relay.held, true); assert.equal(final.s.relay.seq, 1);
    assert.deepEqual(final.s.relayEvents.map(e => e.data.kind ?? e.type), ['RELAY_INTENT_RECORDED', 'HELD']);
    assert.ok(final.H.subarray(0, before.H.length).equals(before.H));
    for (const s of observation.snapshots) {
      assert.equal(s.attemptPresent, false); assert.equal(s.providerCalls, 0); assert.equal(s.consumptionPresent, false);
      assert.equal(s.relay.status, 'PENDING');
    }
    assert.equal(observation.faults.length, 2);
  } finally {
    active = undefined; restore(); await handle?.close();
    observation.nativeDescriptorsRestored = fs.statSync === originalStat.value && crypto.sign === originalSign.value;
    dump(join(out, 'OBSERVATION-01.json'), observation);
    await gateway.close();
  }
});
