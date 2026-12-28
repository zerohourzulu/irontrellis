// Actual signed Gateway/operator/Base-final/pack sequence; no replay-shaped state or packed item is supplied.
// The existing privileged report fixture is synthetic offline custody, not external-chain qualification.
import "../../../scripts/test-runner-only.mjs"; import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
const key = Symbol.for('irontrellis.test.central-packed-repeat');
let active, instrumented = 0;
globalThis[key] = async (open, options, host) => {
  const observation = active;
  if (observation === undefined) return open(options, host);
  return open({ ...options, signHash(hash) { observation.signs++; return options.signHash(hash); } }, host);
};
const token = 'handle = await openRelayOperator(';
const loader = registerHooks({ load(url, context, next) {
  const result = next(url, context);
  if (!/\/packages\/mcp-gateway\/dist\/operations-relay\.js$/.test(url)) return result;
  const source = typeof result.source === 'string' ? result.source : Buffer.from(result.source).toString();
  assert.equal(source.split(token).length, 2, 'one real operator constructor'); instrumented++;
  return { ...result, source: source.replace(token, 'handle = await globalThis[Symbol.for("irontrellis.test.central-packed-repeat")](openRelayOperator,') };
} });
after(() => { loader.deregister(); delete globalThis[key]; });
const { relayReschedule, relayCancel, relayQueue, packCase } = await import('../dist/operations.js');
const { parseIndex, decodeSegment } = await import('../dist/pack-format.js');
const { relayStorageFixture, relayTitle } = await import('./support/relay-storage-fixture.mjs');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('recorded operator command repeats from real packed family after loose removal without signing, appending or sending', { timeout: 30_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'central-packed-repeat' });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'central-packed-repeat' });
  const directory = process.env.CENTRAL_PACKED_REPEAT_EVIDENCE === undefined
    ? join(f.directory, 'packed-repeat-evidence') : resolve(process.env.CENTRAL_PACKED_REPEAT_EVIDENCE);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const save = (name, value, raw = false) => writeFileSync(join(directory, name), raw ? value : `${JSON.stringify(value, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const pending = await gateway.run('create_incident_ticket', relayTitle);
  save('pending.json', pending);
  assert.equal(pending.status, 'NOT_DISPATCHED'); assert.equal(pending.reason, 'DELAYED');
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
  const input = { configFile: f.configFile, operationId: f.operationId, commandId: 'central-packed:reschedule',
    operatorSession: operator.session, operatorKey: operator.keyFile, expiresAt: Date.now() + 120_000 };
  async function observed(invoke) {
    const observation = { signs: 0 }; active = observation;
    try { return { answer: await invoke(), signs: observation.signs }; } finally { active = undefined; }
  }
  const initial = await observed(() => relayReschedule(input)); save('recorded.json', initial);
  assert.equal(initial.answer.status, 'RECORDED', JSON.stringify(initial.answer)); assert.equal(initial.answer.written, true);
  assert.equal(initial.signs, 1, 'connected actual operator signer');
  const recorded = f.state().events.find(event => event.id === initial.answer.eventId);
  assert.ok(recorded); assert.equal(recorded.type, 'RELAY_COMPENSATION_RECORDED'); assert.equal(recorded.data.kind, 'RESCHEDULED');
  assert.equal(recorded.data.commandId, input.commandId);
  save('recorded.history.jsonl', f.historyBytes(), true);

  f.persist();
  const dispatched = await gateway.run('create_incident_ticket', relayTitle); save('dispatch.json', dispatched);
  assert.equal(dispatched.status, 'RESPONSE_RETAINED', JSON.stringify(dispatched)); assert.equal(f.countCalls(), 1);
  const completed = f.state(), consumption = completed.intentConsumptions.get(f.operationId);
  assert.ok(consumption, 'actual signed Base final makes this same family eligible');
  assert.equal(completed.events[consumption.eventPosition].type, 'TRANSACTION_INTENT_CONSUMED');
  assert.equal(completed.events[consumption.eventPosition].data.status, 'SUBMITTED');
  await gateway.close();
  const packed = await packCase(f.configFile); save('pack.json', packed);
  assert.equal(packed.committed.length, 1, JSON.stringify(packed)); assert.deepEqual(packed.committed[0].operations, [f.operationId]);
  const packedDir = join(f.config.storage, 'packed');
  const indexName = readdirSync(packedDir).find(name => /^seg-\d{8}\.index\.json$/.test(name)); assert.ok(indexName);
  const indexBytes = readFileSync(join(packedDir, indexName)), index = parseIndex(indexBytes);
  const segmentName = indexName.replace('.index.json', '.jsonl'), segmentBytes = readFileSync(join(packedDir, segmentName));
  const items = decodeSegment(segmentBytes, index, { seq: index.seq, historyId: completed.eventHistoryHashes[0], storageBound: id => id === f.config.storageId });
  assert.equal(items.length, 1); assert.equal(items[0].operationId, f.operationId);
  assert.equal(items[0].history.final.kind, 'CONSUMPTION'); assert.equal(items[0].history.final.position, consumption.eventPosition);
  assert.equal(items[0].history.final.eventId, consumption.eventId);
  save(indexName, indexBytes, true); save(segmentName, segmentBytes, true);
  const before = f.historyBytes(); save('packed.history.jsonl', before, true);
  const stem = f.operationId.slice(f.operationId.indexOf(':') + 1), removed = [];
  // Packing is non-destructive; remove only this test-owned loose family after actual commit, as the W15 fixture does.
  for (const name of readdirSync(f.config.storage)) if (name.startsWith(`${stem}.`)) {
    unlinkSync(join(f.config.storage, name)); removed.push(name);
  }
  const barriers = join(f.config.storage, 'barriers', stem);
  if (existsSync(barriers)) { rmSync(barriers, { recursive: true }); removed.push(`barriers/${stem}`); }
  save('removed.json', removed);
  assert.ok(removed.some(name => name.endsWith('.attempt.json')));
  assert.ok(removed.some(name => name.endsWith('.report.json')));
  assert.ok(removed.some(name => name.includes('.request-')));
  assert.equal(existsSync(f.paths().attempt), false); assert.equal(existsSync(f.requestPath()), false);
  assert.deepEqual(f.historyBytes(), before);
  const queue = await relayQueue({ configFile: f.configFile }, { operation: f.operationId }); save('packed-queue.json', queue);
  assert.equal(queue.health, 'OK');
  const row = queue.rows.find(row => row.intentId === f.operationId); assert.ok(row);
  assert.equal(row.storageState, 'CURRENT'); assert.equal(row.attemptPresent, true); assert.equal(row.reasonCode, 'DISPATCH_STARTED');

  const repeated = await observed(() => relayReschedule(input)); save('repeat.json', repeated);
  assert.equal(repeated.answer.status, 'ALREADY_RECORDED', JSON.stringify(repeated.answer));
  assert.equal(repeated.answer.written, false); assert.equal(repeated.answer.eventId, initial.answer.eventId);
  assert.deepEqual(repeated.answer.recorded, { position: completed.events.findIndex(event => event.id === recorded.id), seq: recorded.data.seq, at: recorded.timestamp });
  assert.equal(repeated.answer.rowsSince, completed.relays.get(f.operationId).seq - recorded.data.seq);
  assert.equal(repeated.answer.relay.storageState, 'CURRENT'); assert.equal(repeated.answer.relay.attemptPresent, true);
  assert.equal(repeated.signs, 0); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 1);
  const conflict = await observed(() => relayReschedule({ ...input, expiresAt: input.expiresAt + 1000 })); save('conflict.json', conflict);
  assert.equal(conflict.answer.status, 'REFUSED'); assert.equal(conflict.answer.reason, 'RELAY_COMMAND_ID_REUSED'); assert.equal(conflict.answer.written, false);
  assert.equal(conflict.signs, 0); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 1);
  const fresh = await observed(() => relayCancel({ configFile: f.configFile, operationId: f.operationId, commandId: 'central-packed:new-cancel',
    operatorSession: operator.session, operatorKey: operator.keyFile, reason: 'central-packed-repeat' })); save('fresh.json', fresh);
  assert.equal(fresh.answer.status, 'REFUSED'); assert.equal(fresh.answer.reason, 'DISPATCH_STARTED'); assert.equal(fresh.answer.written, false);
  assert.equal(fresh.signs, 0); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 1); assert.equal(instrumented, 1);
  save('summary.json', { genuineSignedCommand: true, genuineBaseFinal: true, actualPack: true, looseFamilyRemoved: true,
    initialSigns: 1, repeatSigns: 0, conflictSigns: 0, freshSigns: 0, repeat: repeated.answer.status,
    conflict: conflict.answer.reason, fresh: fresh.answer.reason, historySha256: sha(before), historyUnchanged: true,
    providerCallsBefore: 1, providerCallsAfter: 1, extraProviderCalls: 0,
    scope: 'Actual native public operator/Base/pack; synthetic offline report custody; manual owned-fixture loose removal; no live packed locked-write or whole matrix claim' });
  t.diagnostic(JSON.stringify({ genuineCommand: true, baseFinal: 'SUBMITTED', packedOperations: 1, removedLooseMembers: removed.length,
    repeat: repeated.answer.status, packedDisplay: 'CURRENT', initialSigns: 1, repeatSigns: 0, conflictSigns: 0, freshSigns: 0, Hunchanged: true, extraProviderCalls: 0 }));
});
