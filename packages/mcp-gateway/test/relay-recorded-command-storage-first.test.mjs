// Actual operator signatures/rows. Observation forwards real Core and fs calls.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { registerHooks, syncBuiltinESMExports } from 'node:module';
import { resolve } from 'node:path';
const key = Symbol.for('irontrellis.test.central-recorded-command');
let active, historySnapshot;
globalThis[key] = async (open, options, host) => {
  const observation = active;
  if (observation === undefined) return open(options, host);
  const handle = await open({ ...options, signHash(hash) { observation.signs++; return options.signHash(hash); } }, host);
  return Object.freeze({ ...handle, view(query) {
    observation.views++;
    const value = handle.view(query);
    const event = value.events.find(row => row.eventId === observation.eventId && row.position !== null);
    if (event !== undefined) {
      assert.equal(event.row?.commandId, observation.commandId);
      observation.authenticReceipt = true;
      observation.receiptCounter = historySnapshot().counter;
    }
    return value;
  } });
};
let instrumented = 0;
const token = 'handle = await openRelayOperator(';
const loader = registerHooks({ load(url, context, next) {
  const result = next(url, context);
  if (!/\/packages\/mcp-gateway\/dist\/operations-relay\.js$/.test(url)) return result;
  const source = typeof result.source === 'string' ? result.source : Buffer.from(result.source).toString();
  assert.equal(source.split(token).length, 2, 'one real operator constructor call'); instrumented++;
  return { ...result, source: source.replace(token, 'handle = await globalThis[Symbol.for("irontrellis.test.central-recorded-command")](openRelayOperator,') };
} });
const originalLstat = fs.lstatSync;
fs.lstatSync = function(path, ...args) {
  if (active?.authenticReceipt && typeof path === 'string' && resolve(path) === active.storage) active.storageChecksAfterReceipt++;
  return originalLstat.call(this, path, ...args);
};
syncBuiltinESMExports();
after(() => { fs.lstatSync = originalLstat; syncBuiltinESMExports(); loader.deregister(); delete globalThis[key]; });
const { relayHold } = await import('../dist/operations.js');
const { isPrivateMode } = await import('../dist/data.js');
const { bindHistoryReadPathForTests, startHistoryReadCaptureForTests, stopHistoryReadCaptureForTests,
  snapshotHistoryReadsForTests } = await import('../../core/test/support/seams-live.mjs');
historySnapshot = snapshotHistoryReadsForTests;
const { relayStorageFixture, relayTitle } = await import('./support/relay-storage-fixture.mjs');

for (const storageFault of ['missing', 'nonprivate']) {
  test(`recorded command and conflict classify before mandatory storage, ${storageFault}`, { timeout: 30000 }, async t => {
    if (storageFault === 'nonprivate' && isPrivateMode(0o755)) { t.skip('native mode privacy is not enforced on this platform'); return; }
    const f = await relayStorageFixture(t, { label: `recorded-storage-${storageFault}` });
    const operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'central-repeat' });
    const gateway = await f.open({ relay: { expiresAfterMs: 60000 } });
    const pending = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(pending.status, 'NOT_DISPATCHED', JSON.stringify(pending));
    assert.equal(pending.reason, 'DELAYED');
    assert.equal(pending.dispatchPerformed, false);
    await gateway.close();
    const commandId = `central-known:${storageFault}`;
    const input = { configFile: f.configFile, operationId: f.operationId, commandId,
      operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'central-repeat' };
    const initial = { signs: 0, views: 0, eventId: null, commandId, authenticReceipt: false, storageChecksAfterReceipt: 0 };
    active = initial;
    const recorded = await relayHold(input);
    active = undefined;
    assert.equal(recorded.status, 'RECORDED', JSON.stringify(recorded)); assert.equal(recorded.written, true);
    assert.equal(initial.signs, 1, 'real positive uses the actual operator signer');
    const state = f.state(), signedRows = state.events.filter(event => event.id === recorded.eventId);
    assert.equal(signedRows.length, 1); assert.equal(signedRows[0].type, 'RELAY_COMPENSATION_RECORDED');
    assert.equal(signedRows[0].data.kind, 'HELD');
    const before = f.historyBytes(), storage = f.config.storage, parked = `${storage}.recorded-parked`;
    if (storageFault === 'missing') fs.renameSync(storage, parked); else fs.chmodSync(storage, 0o755);
    bindHistoryReadPathForTests(f.local.historyFile, f.local.historyFile);
    async function observed(command) {
      const observation = { signs: 0, views: 0, eventId: recorded.eventId, commandId, storage,
        authenticReceipt: false, receiptCounter: null, storageChecksAfterReceipt: 0 };
      active = observation; startHistoryReadCaptureForTests();
      try {
        const result = await relayHold(command), capture = historySnapshot();
        assert.equal(observation.authenticReceipt, true, 'the actual Core view returned the signed command row');
        assert.ok(observation.receiptCounter > 0, 'connected positive history observer');
        assert.equal(capture.counter, observation.receiptCounter, 'no history read after authentic command receipt');
        assert.equal(capture.pendingEntries, 0); assert.equal(capture.pendingSpans, 0); assert.deepEqual(capture.errors, []);
        assert.equal(observation.views, 1); assert.equal(observation.signs, 0);
        return { result, observation };
      } finally { active = undefined; stopHistoryReadCaptureForTests(); }
    }
    try {
      const repeated = await observed(input);
      assert.equal(repeated.result.status, 'ALREADY_RECORDED', JSON.stringify(repeated.result));
      assert.equal(repeated.result.written, false); assert.equal(repeated.result.eventId, recorded.eventId);
      assert.equal(repeated.result.relay.storageState, 'UNVERIFIED');
      assert.ok(repeated.observation.storageChecksAfterReceipt > 0, 'display attempted real storage after the recorded lookup');
      assert.equal(f.historyBytes().equals(before), true);
      const conflicting = await observed({ ...input, reason: 'different-reason-same-id' });
      assert.equal(conflicting.result.status, 'REFUSED'); assert.equal(conflicting.result.reason, 'RELAY_COMMAND_ID_REUSED');
      assert.equal(conflicting.result.written, false);
      assert.equal(conflicting.observation.storageChecksAfterReceipt, 0, 'conflict classified before storage access');
      assert.equal(f.historyBytes().equals(before), true); assert.equal(f.countCalls(), 0);
      assert.equal(instrumented, 1);
      t.diagnostic(JSON.stringify({ storageFault, positiveSigns: initial.signs, repeat: repeated.result.status,
        displayStorage: repeated.result.relay.storageState, conflict: conflicting.result.reason, laterHistoryReads: 0,
        repeatSigns: 0, conflictSigns: 0, Hunchanged: true, U: 0 }));
    } finally {
      active = undefined;
      if (storageFault === 'missing' && fs.existsSync(parked)) fs.renameSync(parked, storage);
      else if (fs.existsSync(storage)) fs.chmodSync(storage, 0o700);
    }
  });
}
