// Revised AT022 exact operator shape per Review 20261111T052403Z.
// All receipts come from actual signed rows; no product/seam or fixture edit.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { openRelayOperator } from '../src/adapter.ts';
import { relayCommandRowId } from '../src/events.ts';
import { createRelayFixture } from './support/relay-fixture.mjs';

const FRESH = ['alreadyRecorded', 'eventId', 'head', 'receipt'];
const REPEAT = [...FRESH, 'position', 'seq'];
const RECEIPT = ['position', 'seq', 'timestamp', 'row', 'relay', 'rowsSince', 'view'];
const VIEW = ['head', 'policy', 'storage', 'relays', 'admissions', 'events'];
const HEAD = ['hash', 'position', 'canonicalTime'];
const keys = (value, expected) => assert.deepEqual(Reflect.ownKeys(value).sort(), [...expected].sort());

// Independently inspect own descriptors, not Object.values/getter execution.
// JSON bounds are measured on the actual returned value, counting UTF8 bytes.
function frozenBoundedData(value) {
  let nodes = 0, depth = 0;
  const ancestors = new Set();
  function visit(current, level) {
    nodes++; depth = Math.max(depth, level);
    assert.ok(nodes <= 65536); assert.ok(level <= 24);
    if (current === null) return;
    if (typeof current !== 'object') {
      assert.ok(['string', 'boolean', 'number'].includes(typeof current), `non-data ${typeof current}`);
      if (typeof current === 'number') assert.ok(Number.isFinite(current));
      return;
    }
    assert.ok(!ancestors.has(current), 'no cyclic capability/data graph');
    assert.ok(Array.isArray(current) || Object.getPrototypeOf(current) === Object.prototype || Object.getPrototypeOf(current) === null,
      'no Map, Set, store, typed array or other non-data instance');
    assert.ok(Object.isFrozen(current), 'every data object is frozen');
    ancestors.add(current);
    for (const key of Reflect.ownKeys(current)) {
      assert.equal(typeof key, 'string', 'no symbol-keyed capability');
      const descriptor = Object.getOwnPropertyDescriptor(current, key);
      assert.ok(Object.hasOwn(descriptor, 'value'), 'no accessor');
      assert.equal(descriptor.configurable, false); assert.equal(descriptor.writable, false);
      if (Array.isArray(current) && key === 'length') continue;
      assert.equal(descriptor.enumerable, true, 'no hidden data/capability');
      visit(descriptor.value, level + 1);
    }
    ancestors.delete(current);
  }
  visit(value, 0);
  const bytes = Buffer.byteLength(JSON.stringify(value), 'utf8');
  assert.ok(bytes <= 1048576);
  return { bytes, nodes, depth };
}
function checkActualReceipt(f, operator, result, repeated) {
  keys(result, repeated ? REPEAT : FRESH); assert.equal(result.alreadyRecorded, repeated);
  keys(result.head, HEAD); keys(result.receipt, RECEIPT); keys(result.receipt.view, VIEW); keys(result.receipt.view.head, ['hash', 'position']);
  const metrics = frozenBoundedData(result), events = f.events(), position = events.findIndex(event => event.id === result.eventId), event = events[position];
  assert.ok(position >= 0); assert.equal(event.type, 'RELAY_COMPENSATION_RECORDED');
  assert.equal(result.eventId, relayCommandRowId(event.data.intentId, event.data.commandId));
  assert.equal(result.receipt.position, position); assert.equal(result.receipt.seq, event.data.seq); assert.equal(result.receipt.timestamp, event.timestamp);
  if (repeated) { assert.equal(result.position, position); assert.equal(result.seq, event.data.seq); }
  const full = operator.view({ now: f.clock.now(), intents: [event.data.intentId], eventIds: [event.id] });
  assert.deepEqual(result.head, f.state().head); assert.deepEqual(result.receipt.view, Object.fromEntries(VIEW.map(key => [key, full[key]])));
  assert.deepEqual(result.receipt.row, { ...full.events[0].row, eventId: event.id });
  assert.deepEqual(result.receipt.relay, full.relays[0]);
  assert.equal(result.receipt.rowsSince, full.relays[0].seq - event.data.seq);
  assert.notStrictEqual(result.head, full.head); assert.notStrictEqual(result.receipt.view.head, full.head);
  assert.notStrictEqual(result.receipt.relay, full.relays[0]); assert.notStrictEqual(result.receipt.view.relays, full.relays);
  for (const forbidden of ['store', 'state', 'writer', 'signer', 'signHash', 'append', 'record', 'close']) assert.equal(Object.hasOwn(result, forbidden), false);
  const before = f.historyBytes();
  assert.equal(Reflect.set(result.head, 'position', 0), false);
  assert.equal(Reflect.set(result.receipt.relay, 'held', !result.receipt.relay.held), false);
  assert.equal(Reflect.set(result.receipt.view.relays, '0', null), false);
  assert.deepEqual(f.historyBytes(), before);
  return metrics;
}
function save(label, f, values) {
  const root = process.env.RELAY_OPERATOR_RECEIPT_EVIDENCE;
  if (!root) return;
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, `${label}.json`), JSON.stringify(values, null, 2) + '\n');
  writeFileSync(join(root, `${label}.history.jsonl`), f.historyBytes());
}
async function owned(f) {
  let signs = 0, hostCalls = 0;
  const operator = await openRelayOperator({ ...f.local, ...f.operatorSigner, storageBinding: { ...f.storageBinding },
    signHash(hash) { signs++; return f.operatorSigner.signHash(hash); } }, { dispatchNotStarted() { hostCalls++; return true; } });
  return { operator, signs: () => signs, hostCalls: () => hostCalls };
}
const command = (intentId, kind, commandId) => ({ intentId, kind, commandId, reason: 'receipt:核验', ...(kind === 'RESCHEDULED' ? { expiresAt: 120100 } : {}) });

test('AT022 revised fresh receipt: all four actual operator kinds have the exact closed bounded data shape', { timeout: 15000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('receipt-fresh'), control = await owned(f), results = [], metrics = [];
  try {
    for (const kind of ['HELD', 'RELEASED', 'RESCHEDULED', 'CANCELLED']) {
      const result = await control.operator.record(command(seeded.intentId, kind, `receipt:fresh:${kind}`));
      results.push(result); metrics.push({ kind, ...checkActualReceipt(f, control.operator, result, false) });
      assert.equal(result.receipt.rowsSince, 0);
    }
    assert.equal(control.signs(), 4);
    assert.deepEqual(f.rows(seeded.intentId).slice(1).map(row => row.event.data.kind), ['HELD', 'RELEASED', 'RESCHEDULED', 'CANCELLED']);
    // Earlier snapshots retain their old states after later actual appends.
    assert.equal(results[0].receipt.relay.status, 'PENDING'); assert.equal(results[0].receipt.relay.held, true);
    assert.equal(results.at(-1).receipt.relay.status, 'CANCELLED');
    t.diagnostic(JSON.stringify({ freshKinds: metrics, signs: control.signs(), hostCalls: control.hostCalls() }));
  } finally { save('fresh', f, { results, metrics, signs: control.signs(), hostCalls: control.hostCalls() }); await control.operator.close(); }
});

test('AT022 revised repeat receipt: recorded identity returns exact detached current data without another sign or append', { timeout: 15000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('receipt-repeat'), control = await owned(f), snapshots = [];
  try {
    const input = command(seeded.intentId, 'HELD', 'receipt:repeat:HELD'), first = await control.operator.record(input);
    const firstMetrics = checkActualReceipt(f, control.operator, first, false), firstJSON = JSON.stringify(first); snapshots.push(first);
    await control.operator.record(command(seeded.intentId, 'RELEASED', 'receipt:intervening:RELEASED'));
    const before = f.historyBytes(), signsBefore = control.signs(), hostBefore = control.hostCalls();
    const repeated = await control.operator.record(input), metrics = checkActualReceipt(f, control.operator, repeated, true); snapshots.push(repeated);
    assert.equal(repeated.eventId, first.eventId); assert.equal(repeated.position, first.receipt.position); assert.equal(repeated.seq, first.receipt.seq);
    assert.equal(repeated.receipt.rowsSince, 1); assert.equal(repeated.receipt.relay.held, false);
    assert.equal(control.signs(), signsBefore); assert.equal(control.hostCalls(), hostBefore); assert.deepEqual(f.historyBytes(), before);
    assert.equal(JSON.stringify(first), firstJSON); assert.notStrictEqual(first, repeated); assert.notStrictEqual(first.head, repeated.head);
    assert.notStrictEqual(first.receipt, repeated.receipt); assert.notStrictEqual(first.receipt.view, repeated.receipt.view);
    assert.ok(repeated.head.position > first.head.position);
    t.diagnostic(JSON.stringify({ fresh: firstMetrics, repeated: metrics, rowsSince: repeated.receipt.rowsSince, signsBefore, signsAfter: control.signs(), hostBefore, hostAfter: control.hostCalls(), unchangedH: true }));
  } finally { save('repeat', f, { snapshots, signs: control.signs(), hostCalls: control.hostCalls() }); await control.operator.close(); }
});
