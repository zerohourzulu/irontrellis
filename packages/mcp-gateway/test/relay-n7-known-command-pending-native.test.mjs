// One N7 native slice on a real signed/packed family and a distinct pending call.
// The marker is a controlled codec-valid agreement record, not a pack-producer
// claim. Public results do not prove a locked callback span or raw-read-zero.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { join, resolve } from 'node:path';

let active;
const signDescriptor = Object.getOwnPropertyDescriptor(crypto, 'sign');
Object.defineProperty(crypto, 'sign', { ...signDescriptor, value(...args) {
  if (active !== undefined) active.signs++;
  return Reflect.apply(signDescriptor.value, this, args);
} });
syncBuiltinESMExports();
after(() => { Object.defineProperty(crypto, 'sign', signDescriptor); syncBuiltinESMExports(); });

const { relayReschedule, relayQueue, packCase } = await import('../dist/operations.js');
const { operationIdentity } = await import('../dist/gateway.js');
const { parseIndex, decodeSegment } = await import('../dist/pack-format.js');
const { encodeRecord } = await import('../dist/pack-records.js');
const { relayStorageFixture, relayTitle } = await import('./support/relay-storage-fixture.mjs');
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
async function observed(work) {
  const observation = { signs: 0 }; active = observation;
  try { return { answer: await work(), signs: observation.signs }; }
  finally { active = undefined; }
}
function row(queue, intentId) {
  assert.equal(queue.health, 'OK', JSON.stringify(queue));
  const value = queue.rows.find(r => r.intentId === intentId);
  assert.ok(value, JSON.stringify(queue));
  return value;
}
function current(value, attempt) {
  assert.equal(value.storageState, 'CURRENT'); assert.equal(value.attemptPresent, attempt);
}
function unavailable(value) {
  assert.equal(value.storageState, 'UNVERIFIED'); assert.equal(value.attemptPresent, null);
  assert.deepEqual(value.remedies, []);
}
function namespace(directory) {
  return fs.readdirSync(directory).sort().map(name => {
    const path = join(directory, name), stat = fs.lstatSync(path);
    assert.equal(stat.isFile(), true, name);
    const bytes = fs.readFileSync(path);
    return { name, bytes: bytes.length, sha256: sha(bytes), mode: stat.mode & 0o777, nlink: stat.nlink };
  });
}
function unavailableRun(value) {
  assert.ok(['OUTCOME_UNKNOWN', 'REFUSED', 'NOT_DISPATCHED'].includes(value.status), JSON.stringify(value));
  if (value.status === 'OUTCOME_UNKNOWN') assert.equal(value.externalOutcome, 'NOT_PROVEN');
  else assert.ok(['STORAGE_UNAVAILABLE', 'EVIDENCE_INVALID', 'MISSING_EVIDENCE'].includes(value.reason), JSON.stringify(value));
  assert.notEqual(value.dispatchPerformed, true);
}

test('N7 valid marker: known signed repeat authenticates; pending command refuses before SIGN and the same ID records after restore', { timeout: 45_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'n7-known-pending-native' });
  const operator = await f.installOperator();
  const out = process.env.RELAY_N7_NATIVE_EVIDENCE === undefined
    ? join(f.directory, 'n7-evidence') : resolve(process.env.RELAY_N7_NATIVE_EVIDENCE);
  fs.mkdirSync(out, { recursive: true, mode: 0o700 });
  const save = (name, value, raw = false) => fs.writeFileSync(join(out, name),
    raw ? value : JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  let phase = 'signed-fixture', markerOwned = false;
  const packedDirectory = join(f.config.storage, 'packed');
  const markerPath = join(packedDirectory, 'retention-marker.json');
  try {
    const originalConfig = JSON.parse(fs.readFileSync(f.configFile, 'utf8'));
    const pendingJob = { ...originalConfig.operations[1], name: 'create_n7_pending_ticket', businessKey: 'n7-native:pending-ticket' };
    fs.writeFileSync(f.configFile, JSON.stringify({ ...originalConfig, operations: [...originalConfig.operations, pendingJob] }, null, 2) + '\n', { mode: 0o600 });
    const pendingId = operationIdentity(f.local.domain, pendingJob.businessKey);
    assert.notEqual(pendingId, f.operationId);
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'n7-native' });
    let gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const first = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.reason, 'DELAYED');
    const known = { configFile: f.configFile, operationId: f.operationId, commandId: 'n7-native:known-reschedule',
      operatorSession: operator.session, operatorKey: operator.keyFile, expiresAt: Date.now() + 120_000 };
    const recorded = await observed(() => relayReschedule(known)); save('known-recorded.json', recorded);
    assert.equal(recorded.answer.status, 'RECORDED'); assert.equal(recorded.answer.written, true);
    assert.equal(recorded.signs, 1, 'the actual operator signer is connected');
    const pending = await gateway.run(pendingJob.name, relayTitle); save('pending-created.json', pending);
    assert.equal(pending.status, 'NOT_DISPATCHED'); assert.equal(pending.reason, 'DELAYED');
    assert.equal(f.state().relays.get(pendingId).status, 'PENDING');
    assert.equal(f.state().intentConsumptions.has(pendingId), false);
    assert.equal(fs.existsSync(f.paths(pendingId).attempt), false);
    f.persist();
    const complete = await gateway.run('create_incident_ticket', relayTitle); save('primary-completed.json', complete);
    assert.equal(complete.status, 'RESPONSE_RETAINED'); assert.equal(f.countCalls(), 1);
    const completed = f.state(), consumption = completed.intentConsumptions.get(f.operationId);
    assert.ok(consumption); assert.equal(completed.events[consumption.eventPosition].data.status, 'SUBMITTED');
    await gateway.close();

    phase = 'genuine-pack-and-removal';
    const packed = await packCase(f.configFile); save('pack.json', packed);
    assert.equal(packed.committed.length, 1); assert.equal(packed.committed[0].seq, 1);
    assert.deepEqual(packed.committed[0].operations, [f.operationId]);
    const indexBytes = fs.readFileSync(join(packedDirectory, 'seg-00000001.index.json'));
    const segmentBytes = fs.readFileSync(join(packedDirectory, 'seg-00000001.jsonl'));
    const index = parseIndex(indexBytes);
    const items = decodeSegment(segmentBytes, index, { seq: 1, historyId: completed.eventHistoryHashes[0], storageBound: id => id === f.config.storageId });
    assert.equal(items.length, 1); assert.equal(items[0].operationId, f.operationId);
    assert.equal(items[0].history.final.kind, 'CONSUMPTION'); assert.equal(items[0].history.final.position, consumption.eventPosition);
    save('actual-seq1.index.json', indexBytes, true); save('actual-seq1.jsonl', segmentBytes, true);
    const stem = f.operationId.slice(f.operationId.indexOf(':') + 1), removed = [];
    for (const name of fs.readdirSync(f.config.storage)) if (name.startsWith(stem + '.')) {
      fs.unlinkSync(join(f.config.storage, name)); removed.push(name);
    }
    const barrier = join(f.config.storage, 'barriers', stem);
    if (fs.existsSync(barrier)) { fs.rmSync(barrier, { recursive: true }); removed.push('barriers/' + stem); }
    for (const fragment of ['.attempt.json', '.report.json', '.request-']) assert.ok(removed.some(name => name.includes(fragment)), fragment);
    assert.equal(fs.existsSync(f.paths().attempt), false); assert.equal(fs.existsSync(f.requestPath()), false);
    save('removed-loose-family.json', removed);
    gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const baselineFinal = row(await relayQueue({ configFile: f.configFile }, { operation: f.operationId }), f.operationId);
    const baselinePending = row(await relayQueue({ configFile: f.configFile }, { operation: pendingId }), pendingId);
    current(baselineFinal, true); current(baselinePending, false);
    current(row(gateway.relayQueue(), pendingId), false);
    const baselineStatus = gateway.status('create_incident_ticket');
    assert.equal(baselineStatus.status, 'RESPONSE_RETAINED');
    const before = f.historyBytes(), beforeNamespace = namespace(packedDirectory), calls = f.countCalls();
    save('before.history.jsonl', before, true); save('before-namespace.json', beforeNamespace);
    save('baseline-consumers.json', { baselineFinal, baselinePending, baselineStatus });

    phase = 'valid-marker-n7';
    assert.equal(fs.existsSync(markerPath), false, 'this test owns exactly one inserted agreement record');
    const signedState = f.state(), generationId = signedState.storageGenerations.get(f.config.storageId).generationId;
    const markerBody = { version: 'irontrellis-mcp-retention-marker/1', historyId: signedState.eventHistoryHashes[0],
      slot: f.config.storageSlot, storageId: f.config.storageId, generationId, policy: 'default', pending: null,
      head: { position: signedState.head.position, hash: signedState.head.hash } };
    const markerBytes = encodeRecord('marker', markerBody);
    fs.writeFileSync(markerPath, markerBytes, { flag: 'wx', mode: 0o600 }); markerOwned = true;
    save('controlled-marker.json', markerBytes, true);
    save('marker-provenance.json', { class: 'retention-marker', body: markerBody, sha256: sha(markerBytes),
      mode: fs.lstatSync(markerPath).mode & 0o777, origin: 'W15 codec-valid agreement recipe derived from actual signed state; not a producer-positive pack claim' });
    const completedFinal = row(await relayQueue({ configFile: f.configFile }, { operation: f.operationId }), f.operationId);
    const completedPending = row(await relayQueue({ configFile: f.configFile }, { operation: pendingId }), pendingId);
    current(completedFinal, true); current(completedPending, false);
    const livePending = row(gateway.relayQueue(), pendingId); unavailable(livePending);
    const status = gateway.status('create_incident_ticket');
    assert.notEqual(status.status, 'RESPONSE_RETAINED'); assert.match(JSON.stringify(status), /RECORDS_UNVERIFIABLE/);
    save('n7-authority-contrast.json', { completedFinal, completedPending, livePending, status });
    assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), calls);

    phase = 'known-and-fresh-command';
    const repeat = await observed(() => relayReschedule(known)); save('known-repeat-under-n7.json', repeat);
    assert.equal(repeat.answer.status, 'ALREADY_RECORDED'); assert.equal(repeat.answer.eventId, recorded.answer.eventId);
    assert.equal(repeat.answer.written, false); assert.equal(repeat.signs, 0); unavailable(repeat.answer.relay);
    const freshInput = { ...known, operationId: pendingId, commandId: 'n7-native:refused-then-restored', expiresAt: Date.now() + 180_000 };
    const fresh = await observed(() => relayReschedule(freshInput)); save('fresh-pending-under-n7.json', fresh);
    assert.equal(fresh.answer.status, 'REFUSED'); assert.equal(fresh.answer.reason, 'STORAGE_UNAVAILABLE');
    assert.equal(fresh.answer.written, false); assert.equal(fresh.signs, 0);
    const pendingRun = await observed(() => gateway.run(pendingJob.name, relayTitle)); save('pending-run-under-n7.json', pendingRun);
    unavailableRun(pendingRun.answer); assert.equal(pendingRun.signs, 0);
    assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), calls);
    assert.equal(fs.existsSync(f.paths(pendingId).attempt), false);
    save('during-n7.history.jsonl', f.historyBytes(), true);

    phase = 'restore-exact-owned-namespace';
    assert.deepEqual(fs.readFileSync(markerPath), markerBytes);
    fs.unlinkSync(markerPath); markerOwned = false;
    assert.deepEqual(namespace(packedDirectory), beforeNamespace, 'exact original packed bytes/names/modes restored');
    assert.deepEqual(f.historyBytes(), before);
    current(row(await relayQueue({ configFile: f.configFile }, { operation: f.operationId }), f.operationId), true);
    current(row(await relayQueue({ configFile: f.configFile }, { operation: pendingId }), pendingId), false);
    current(row(gateway.relayQueue(), pendingId), false);
    const retry = await observed(() => relayReschedule(freshInput)); save('restored-same-command.json', retry);
    assert.equal(retry.answer.status, 'RECORDED'); assert.equal(retry.answer.commandId, freshInput.commandId);
    assert.equal(retry.answer.written, true); assert.equal(retry.signs, 1);
    const afterRetry = f.historyBytes();
    const retryRepeat = await observed(() => relayReschedule(freshInput)); save('restored-command-repeat.json', retryRepeat);
    assert.equal(retryRepeat.answer.status, 'ALREADY_RECORDED'); assert.equal(retryRepeat.answer.eventId, retry.answer.eventId);
    assert.equal(retryRepeat.answer.written, false); assert.equal(retryRepeat.signs, 0);
    assert.equal(f.state().events.filter(event => event.id === retry.answer.eventId).length, 1);
    assert.deepEqual(f.historyBytes(), afterRetry); assert.equal(f.countCalls(), calls);
    assert.equal(fs.existsSync(f.paths(pendingId).attempt), false);
    save('after-restore.history.jsonl', afterRetry, true);
    save('SUMMARY.json', { markerClass: 'retention-marker', completedFinal: { storageState: completedFinal.storageState, attemptPresent: completedFinal.attemptPresent },
      completedPending: { storageState: completedPending.storageState, attemptPresent: completedPending.attemptPresent },
      livePending: { storageState: livePending.storageState, attemptPresent: livePending.attemptPresent },
      knownRepeat: repeat.answer.status, knownRepeatSigns: repeat.signs, freshFaultReason: fresh.answer.reason, freshFaultSigns: fresh.signs,
      pendingRun: pendingRun.answer, pendingRunSigns: pendingRun.signs, faultHistoryUnchanged: true,
      beforeHistorySha256: sha(before), duringFaultHistorySha256: sha(fs.readFileSync(join(out, 'during-n7.history.jsonl'))),
      providerBefore: calls, providerAfter: f.countCalls(), pendingAttemptAbsent: true, exactPackedNamespaceRestored: true,
      restoredSameCommand: retry.answer.status, restoredSigns: retry.signs, restoredRepeat: retryRepeat.answer.status, restoredRepeatSigns: retryRepeat.signs,
      finalEventCount: 1, markerProducerPositive: false, positivePackedCompensation: false, lockedCallbackSpanClaim: false, rawReadZeroClaim: false,
      scope: 'One actual N7 marker/known-repeat/new-pending command and public pending Gateway no-start slice, with completed-owner contrast; not all consumers or full B3/E05 acceptance' });
  } catch (error) {
    save('FAILURE.json', { phase, name: error?.name, code: error?.code, message: String(error?.message) });
    throw error;
  } finally {
    if (markerOwned) {
      fs.unlinkSync(markerPath);
      save('OWNED-MARKER-CLEANUP.json', { removed: true, phase });
    }
  }
});
