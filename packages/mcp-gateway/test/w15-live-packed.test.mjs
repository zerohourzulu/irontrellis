// W15: actual signed Core/Gateway histories. The upstream and privileged anchor report are the existing synthetic
// offline demo fixture; no external chain/service qualification is claimed. No ReplayState or locked facts are supplied.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { relayCancel, relayQueue, packCase } from '../dist/operations.js';
import { operationIdentity } from '../dist/gateway.js';
import { decodeSegment, parseIndex } from '../dist/pack-format.js';
import { encodeRecord } from '../dist/pack-records.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const hash = bytes => `0x${createHash('sha256').update(bytes).digest('hex')}`;
const rows = (f, type) => f.state().events.filter(event => event.type === type && event.data.intentId === f.operationId);
const rowOf = (queue, id) => {
  assert.equal(queue.health, 'OK', JSON.stringify(queue));
  const row = queue.rows.find(value => value.intentId === id);
  assert.ok(row, JSON.stringify(queue));
  return row;
};
const command = (f, operator, commandId) => ({ configFile: f.configFile, operationId: f.operationId,
  commandId, operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'w15' });

// Optional retained output. Without an environment override, artifacts live under the existing fixture and its cleanup.
function artifacts(f, label) {
  const directory = join(process.env.W15_LIVE_PACKED_OUTPUT ?? f.directory, label);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  return {
    json(name, value) { writeFileSync(join(directory, `${name}.json`), `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 }); },
    bytes(name, value) { writeFileSync(join(directory, name), value, { mode: 0o600 }); },
    snapshot(name) {
      writeFileSync(join(directory, `${name}.history.jsonl`), f.historyBytes(), { mode: 0o600 });
      cpSync(f.config.storage, join(directory, `${name}.storage`), { recursive: true });
    },
  };
}

async function pending(t, label) {
  const f = await relayStorageFixture(t, { label: `w15-${label}` });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'w15' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const answer = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
  assert.equal(answer.reason, 'DELAYED', JSON.stringify(answer));
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  assert.equal(rows(f, 'RELAY_INTENT_RECORDED').length, 1);
  assert.equal(f.countCalls(), 0);
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(existsSync(f.requestPath()), true);
  return { f, operator, gateway };
}

test('W15 LIVE: actual operator cancellation uses current retained request and returns its receipt-bound row with no dispatch', { timeout: 30_000 }, async t => {
  const { f, operator, gateway } = await pending(t, 'operator');
  const out = artifacts(f, 'operator');
  const before = f.historyBytes();
  const queue = await relayQueue({ configFile: f.configFile }, { operation: f.operationId });
  const waiting = rowOf(queue, f.operationId);
  assert.equal(waiting.storageState, 'CURRENT');
  assert.equal(waiting.attemptPresent, false);
  out.snapshot('before');
  const answer = await relayCancel(command(f, operator, 'w15:cancel-live'));
  out.json('answer', answer);
  assert.equal(answer.status, 'RECORDED', JSON.stringify(answer));
  assert.equal(answer.written, true);
  assert.equal(answer.relay.status, 'CANCELLED');
  assert.equal(answer.relay.lastEventId, answer.eventId);
  assert.equal(rows(f, 'RELAY_COMPENSATION_RECORDED').length, 1);
  assert.deepEqual(f.historyBytes().subarray(0, before.length), before);
  assert.equal(f.state().relays.get(f.operationId).status, 'CANCELLED');
  assert.equal(f.countCalls(), 0);
  assert.equal(existsSync(f.paths().attempt), false);
  out.snapshot('after');
  await gateway.close();
});

test('W15 LIVE: overdue startup sweep reaches the real no-start predicate and appends one EXPIRED without dispatch', { timeout: 30_000 }, async t => {
  const { f, gateway } = await pending(t, 'sweep');
  const out = artifacts(f, 'sweep');
  await gateway.close();
  const before = f.historyBytes(), at = f.state().relays.get(f.operationId).expiresAt + 1;
  out.snapshot('before');
  const reopened = await f.open({ local: { ...f.local, now: () => at }, relay: { expiresAfterMs: 60_000 } });
  const state = f.state(), compensations = rows(f, 'RELAY_COMPENSATION_RECORDED');
  out.json('queue', reopened.relayQueue());
  assert.equal(state.relays.get(f.operationId).status, 'EXPIRED');
  assert.equal(compensations.length, 1);
  assert.equal(compensations[0].data.kind, 'EXPIRED');
  assert.equal(compensations[0].data.reason, 'deadline');
  assert.deepEqual(f.historyBytes().subarray(0, before.length), before);
  assert.equal(f.countCalls(), 0);
  assert.equal(existsSync(f.paths().attempt), false);
  out.snapshot('after');
  await reopened.close();
});

function removeLooseFamily(f) {
  const stem = f.operationId.slice(f.operationId.indexOf(':') + 1), removed = [];
  for (const name of readdirSync(f.config.storage)) {
    if (!name.startsWith(`${stem}.`)) continue;
    unlinkSync(join(f.config.storage, name)); removed.push(name);
  }
  const barriers = join(f.config.storage, 'barriers', stem);
  if (existsSync(barriers)) { rmSync(barriers, { recursive: true }); removed.push(`barriers/${stem}`); }
  assert.ok(removed.some(name => name.endsWith('.attempt.json')), JSON.stringify(removed));
  assert.ok(removed.some(name => name.includes('.request-')), JSON.stringify(removed));
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(existsSync(f.requestPath()), false);
  return removed;
}

function packedMetadata(f) {
  const state = f.state(), config = f.config, packed = join(config.storage, 'packed');
  const indexBytes = readFileSync(join(packed, 'seg-00000001.index.json')), index = parseIndex(indexBytes);
  const items = decodeSegment(readFileSync(join(packed, 'seg-00000001.jsonl')), index,
    { seq: 1, historyId: state.eventHistoryHashes[0], storageBound: id => id === config.storageId });
  const generation = state.storageGenerations.get(config.storageId).generationId;
  const head = { position: state.head.position, hash: state.head.hash }, historyId = state.eventHistoryHashes[0], slot = config.storageSlot;
  return {
    'seg-00000001.removal-1.json': encodeRecord('removal-intent', { version: 'irontrellis-mcp-removal-intent/1', seq: 1, round: 1,
      historyId, slot, storageId: config.storageId, generationId: generation,
      segment: { storageId: config.storageId, segmentSha256: index.segmentSha256, indexSha256: hash(indexBytes) }, head,
      operations: items.length, members: items.reduce((sum, item) => sum + item.files.length, 0) }),
    'retention-marker.json': encodeRecord('marker', { version: 'irontrellis-mcp-retention-marker/1', historyId, slot,
      storageId: config.storageId, generationId: generation, policy: 'default', pending: null, head }),
    'high-water.json': encodeRecord('high-water', { version: 'irontrellis-mcp-high-water/1', historyId, slot, segments: 1, head, generationId: generation }),
  };
}

test('W15 LIVE/PACKED: metadata queue validates real packed history after loose removal while live N7 never falls back to absence', { timeout: 30_000 }, async t => {
  const { f, operator, gateway } = await pending(t, 'packed');
  const out = artifacts(f, 'packed');
  f.persist(); // Accepted through the genuine report/Relay/Core producer; the report's privileged source is synthetic.
  const dispatched = await gateway.run('create_incident_ticket', relayTitle);
  out.json('dispatch', dispatched);
  assert.equal(dispatched.status, 'RESPONSE_RETAINED', JSON.stringify(dispatched));
  assert.equal(f.countCalls(), 1);
  assert.equal(rows(f, 'RELAY_RESULT_RECORDED').length, 1);
  assert.equal(f.state().intentConsumptions.has(f.operationId), true, 'real signed Base final makes the family pack-eligible');
  await gateway.close();
  const live = rowOf(await relayQueue({ configFile: f.configFile }, { operation: f.operationId }), f.operationId);
  assert.equal(live.storageState, 'CURRENT'); assert.equal(live.attemptPresent, true);
  out.json('live-row', live); out.snapshot('live');
  const pack = await packCase(f.configFile); out.json('pack', pack);
  assert.equal(pack.committed.length, 1, JSON.stringify(pack));
  out.json('removed', removeLooseFamily(f));
  let frozenHistory = f.historyBytes(); out.snapshot('packed');
  const packed = rowOf(await relayQueue({ configFile: f.configFile }, { operation: f.operationId }), f.operationId);
  out.json('packed-row', packed);
  assert.equal(packed.storageState, 'CURRENT'); assert.equal(packed.attemptPresent, true);
  assert.equal(packed.reasonCode, 'DISPATCH_STARTED'); assert.deepEqual(packed.remedies, []);
  assert.deepEqual(packed, live, 'same queue observation after actual pack and complete loose-family removal');
  const active = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const packedStatus = active.status('create_incident_ticket');
  out.json('packed-status-positive', packedStatus);
  assert.equal(packedStatus.status, 'RESPONSE_RETAINED', JSON.stringify(packedStatus));
  assert.equal(f.countCalls(), 1); assert.deepEqual(f.historyBytes(), frozenHistory);
  // The global live queue intentionally omits final calls. A second real pending admission in this same history is the
  // live queue observer; metadata's explicit operation query above continues to inspect the completed packed call.
  assert.equal(active.relayQueue().rows.some(row => row.intentId === f.operationId), false);
  const waitingId = operationIdentity(f.local.domain, f.config.operations[0].businessKey);
  const waiting = await active.run('read_incident', { document: 'incident' });
  assert.equal(waiting.status, 'NOT_DISPATCHED', JSON.stringify(waiting));
  assert.equal(waiting.reason, 'DELAYED', JSON.stringify(waiting));
  assert.equal(f.state().relays.get(waitingId).status, 'PENDING');
  assert.equal(f.state().intentConsumptions.has(waitingId), false);
  const liveWait = rowOf(active.relayQueue(), waitingId);
  assert.equal(liveWait.storageState, 'CURRENT'); assert.equal(liveWait.attemptPresent, false);
  frozenHistory = f.historyBytes(); out.snapshot('packed-and-pending');
  out.json('live-wait', liveWait);

  for (const [name, bytes] of Object.entries(packedMetadata(f))) {
    const path = join(f.config.storage, 'packed', name);
    writeFileSync(path, bytes, { mode: 0o600, flag: 'wx' });
    try {
      const metadata = await relayQueue({ configFile: f.configFile }, { operation: f.operationId });
      const observed = rowOf(metadata, f.operationId);
      assert.equal(observed.storageState, 'CURRENT', `${name}: completed full-history owner checks valid metadata`);
      assert.equal(observed.attemptPresent, true, name);
      const liveQueue = active.relayQueue(), refused = rowOf(liveQueue, waitingId);
      assert.equal(refused.storageState, 'UNVERIFIED', name);
      assert.equal(refused.attemptPresent, null, `${name}: unknown never becomes no attempt`);
      assert.deepEqual(refused.remedies, [], name);
      const status = active.status('create_incident_ticket');
      assert.notEqual(status.status, 'RESPONSE_RETAINED', `${name}: live state-poor reader refuses`);
      assert.match(JSON.stringify(status), /RECORDS_UNVERIFIABLE/, name);
      out.json(name.replaceAll('.', '-') + '-observations', { metadata, liveQueue, status });
      out.snapshot(name.replaceAll('.', '-'));
      assert.deepEqual(f.historyBytes(), frozenHistory, `${name}: readers append nothing`);
      assert.equal(f.countCalls(), 1);
    } finally { unlinkSync(path); }
  }

  // A new command over a genuinely final packed family cannot reach a new locked compensation: Core has dispatch
  // evidence already. This is a public precondition refusal, not PACKED locked-host coverage or a command-repeat test.
  const refused = await relayCancel(command(f, operator, 'w15:new-packed-command'));
  out.json('packed-command', refused);
  assert.equal(refused.status, 'REFUSED'); assert.equal(refused.reason, 'DISPATCH_STARTED'); assert.equal(refused.written, false);
  assert.deepEqual(f.historyBytes(), frozenHistory); assert.equal(f.countCalls(), 1);
  await active.close();

  // Show that metadata's claimed complete-history owner is an actual Core validation, not a supplied replay-shaped view.
  const corrupt = Buffer.from(frozenHistory);
  const firstRecord = JSON.parse(frozenHistory.subarray(0, frozenHistory.indexOf(10)).toString('utf8'));
  assert.match(firstRecord.recordHash, /^0x[0-9a-f]{64}$/);
  const key = corrupt.indexOf(Buffer.from('"recordHash"'));
  const hashAt = corrupt.indexOf(Buffer.from(firstRecord.recordHash), key);
  assert.ok(key >= 0 && hashAt >= key);
  corrupt[hashAt + 2] = (firstRecord.recordHash[2] === '0' ? '1' : '0').charCodeAt(0);
  writeFileSync(f.local.historyFile, corrupt);
  const observedCorrupt = readFileSync(f.local.historyFile);
  assert.deepEqual(observedCorrupt, corrupt);
  out.bytes('corruption-before.history.jsonl', frozenHistory);
  out.bytes('corruption-after.history.jsonl', observedCorrupt);
  const corruption = { byteOffset: hashAt + 2, beforeByte: frozenHistory[hashAt + 2], afterByte: observedCorrupt[hashAt + 2],
    beforeSha256: hash(frozenHistory), afterSha256: hash(observedCorrupt), digestEncoding: '0x-prefixed SHA-256' };
  out.json('corruption-control', corruption);
  try {
    const halted = await relayQueue({ configFile: f.configFile }, { operation: f.operationId }); out.json('corrupt-history', halted);
    assert.equal(halted.health, 'HALTED'); assert.equal(halted.halt.code, 'INVALID_HISTORY'); assert.deepEqual(halted.rows, []);
  } finally {
    writeFileSync(f.local.historyFile, frozenHistory);
    out.json('corruption-control-final', { ...corruption, observedRestoredSha256: hash(readFileSync(f.local.historyFile)) });
  }
  assert.deepEqual(f.historyBytes(), frozenHistory);
});
