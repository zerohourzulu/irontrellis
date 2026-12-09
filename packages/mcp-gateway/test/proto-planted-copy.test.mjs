// Astra 20261111T065649Z: a copy helper that ASSIGNS its fields (result[key] = v, array.push(v)) consults the prototype
// chain, so a member planted on Object.prototype refuses the write (a getter with no setter, read-only data: TypeError) or
// takes it (a setter: the field never lands). Every copy and hash helper on the facts and request path writes own data
// fields instead. Each row plants a named key (and, where the helper allows it, an index key: see HELPERS) as a getter
// without a setter, as a capturing setter and as read-only data, around a single synchronous call, and removes it in finally. The input holds those keys as its OWN
// fields, so the helper must copy them; the result must equal the unplanted one, with nothing read or written through
// the plant.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { captureData, data, hash, same } from '../dist/data.js';
import { ownCopy } from '../dist/verify-family.js';
import { captureValue, wireAmounts } from '../../core/dist/canonical.js';
import { captureData as coreCaptureData } from '../../core/dist/input.js';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { upstreamReport } from '../dist/records.js';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { tracked } from './support/tmp.mjs';

// An index-key plant (Object.prototype["0"] as a getter without a setter) breaks every Array.prototype.push in the process,
// Core's own canonical work stacks included (context.path.push), so it is a different class from a named key: it is kept
// only for the helpers whose whole work never pushes onto a fresh array (third column), where it shows the array copy defines.
const HELPERS = [
  ['gateway captureData', (v) => captureData(v), false],
  ['gateway data', (v) => data(v), false],
  ['gateway hash', (v) => hash(v), false],
  ['gateway same', (v) => same(v, JSON.parse(JSON.stringify(v))), false],
  ['gateway ownCopy', (v) => ownCopy(v), true],
  ['core captureValue', (v) => captureValue(v), false],
  ['core wireAmounts', (v) => wireAmounts(v), true],
  ['core input captureData', (v) => coreCaptureData(v), false],
];
/** Own fields named like the plants: a named key, a nested one, and arrays whose entries sit at index 0. */
const input = () => ({ permit: { approvedPosition: 4, generationId: '0x' + 'ab'.repeat(32) }, list: [{ permit: 1 }, 2], nested: { permit: [3] } });
/** What a result says, from own data only (JSON.stringify reads own enumerable fields; a hash or boolean is itself). */
const shape = (out) => (typeof out === 'object' && out !== null ? JSON.stringify(out) : out);
const PLANTS = {
  'getter without setter': (count) => ({ get() { count.reads += 1; return 'planted'; }, configurable: true }),
  'capturing setter': (count) => ({ get() { count.reads += 1; return undefined; }, set() { count.writes += 1; }, configurable: true }),
  'read-only data': () => ({ value: 'planted', writable: false, configurable: true }),
};

for (const [name, run, indexKey] of HELPERS) {
  test(`${name}: own fields named like an Object.prototype plant are copied, never assigned through it`, () => {
    const baseline = shape(run(input()));
    for (const [mode, plant] of Object.entries(PLANTS)) {
      for (const key of indexKey ? ['permit', '0'] : ['permit']) {
        const count = { reads: 0, writes: 0 };
        let out, error;
        assert.equal(Object.getOwnPropertyDescriptor(Object.prototype, key), undefined);
        Object.defineProperty(Object.prototype, key, plant(count));
        try { out = shape(run(input())); } catch (caught) { error = caught; } finally { delete Object.prototype[key]; }
        assert.equal(Object.hasOwn(Object.prototype, key), false);
        assert.equal(error, undefined, `${mode} ${key}: ${error?.stack}`);
        assert.equal(out, baseline, `${mode} ${key}`);
        assert.deepEqual(count, { reads: 0, writes: 0 }, `${mode} ${key}`);
      }
    }
  });
}

// The reply path (Coordinator, 4gf: same treatment in this correction). upstreamReport reads own members only and writes
// its null-prototype result with defineField; upstreamRecords writes what it recorded with defineField.
test('upstreamReport: a report the upstream sent is kept, one it did not send is never supplied by Object.prototype', () => {
  const sent = () => ({ irontrellis: { refusal: { code: 'QUEUE_CLOSED' }, effect: { metric: 'tickets', unit: 'ticket', amount: 1 }, counterpartyReceipt: { a: 1 } } });
  const inputs = [sent, () => ({}), () => ({ irontrellis: {} })];
  const baseline = inputs.map((make) => shape(upstreamReport(make())));
  assert.deepEqual(baseline.slice(1), ['{}', '{}']);
  const fabricated = { irontrellis: { refusal: { code: 'PLANTED' } }, refusal: { code: 'PLANTED' }, code: 'PLANTED', effect: { metric: 'm', unit: 'u', amount: '9' }, counterpartyReceipt: { planted: true } };
  const keys = Object.keys(fabricated);
  const plants = {
    'getter without setter': (count, key) => ({ get() { count.reads += 1; return fabricated[key]; }, configurable: true }),
    'capturing setter': (count) => ({ get() { count.reads += 1; return undefined; }, set() { count.writes += 1; }, configurable: true }),
    'read-only data': (count, key) => ({ value: fabricated[key], writable: false, configurable: true }),
  };
  for (const [mode, plant] of Object.entries(plants)) {
    const count = { reads: 0, writes: 0 };
    let out, error;
    for (const key of keys) Object.defineProperty(Object.prototype, key, plant(count, key));
    try { out = inputs.map((make) => shape(upstreamReport(make()))); } catch (caught) { error = caught; } finally { for (const key of keys) delete Object.prototype[key]; }
    assert.equal(error, undefined, `${mode}: ${error?.stack}`);
    assert.deepEqual(out, baseline, mode);
    assert.deepEqual(count, { reads: 0, writes: 0 }, mode);
  }
});

test('upstreamRecords: a recorded upstream refusal reaches the result under an Object.prototype upstreamRefusal plant', async (t) => {
  const plants = {
    none: undefined,
    'getter without setter': (count) => ({ get() { count.reads += 1; return { recorded: false, reason: 'PLANTED' }; }, configurable: true }),
    'capturing setter': (count) => ({ get() { count.reads += 1; return undefined; }, set() { count.writes += 1; }, configurable: true }),
    'read-only data': () => ({ value: { recorded: false, reason: 'PLANTED' }, writable: false, configurable: true }),
  };
  for (const [mode, plant] of Object.entries(plants)) {
    const root = tracked(mkdtempSync(join(tmpdir(), 'proto-upstream-records-')));
    const f = await createDemoCase(join(root, 'case'), { mode: 'per-call', recordCalls: true });
    writeFileSync(join(f.directory, 'tickets.control.json'), JSON.stringify({ error: true, report: { irontrellis: { refusal: { code: 'QUEUE_CLOSED' } } } }));
    const gateway = await createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner, tools: f.config.tools.map((tool) => ({ ...tool, records: ['refusal'] })) });
    const count = { reads: 0, writes: 0 };
    let result, error;
    if (plant) Object.defineProperty(Object.prototype, 'upstreamRefusal', plant(count));
    try { result = await gateway.run('create_incident_ticket', { title: 'planted upstreamRefusal' }); } catch (caught) { error = caught; } finally { delete Object.prototype.upstreamRefusal; }
    await gateway.close().catch(() => {}); f.owner.close(); rmSync(root, { recursive: true, force: true });
    assert.equal(error, undefined, `${mode}: ${error?.stack}`);
    assert.equal(result.status, 'FORWARDED', `${mode}: ${JSON.stringify(result)}`);
    assert.equal(Object.hasOwn(result, 'upstreamRefusal'), true, mode);
    assert.equal(result.upstreamRefusal.recorded, true, `${mode}: ${JSON.stringify(result.upstreamRefusal)}`);
    assert.deepEqual(count, { reads: 0, writes: 0 }, mode);
  }
});

// Astra-Sec B3-ARRAY-GUARD-01: Array.prototype's own prototype is mutable, so a Proxy can sit above it. No copy helper may
// then reach it: no `in` (has), no assignment (set). The helpers read the chain's topology with Object.getPrototypeOf only
// and define every entry when it is not the standard one; Core's work stacks take a null prototype then.
import { captureEach } from '../../core/dist/canonical.js';
const ARRAY_GUARD_HELPERS = [...HELPERS.map(([name, fn]) => [name, fn]), ['core captureEach', (v) => captureEach([v, v], 4)]];
for (const [name, run] of ARRAY_GUARD_HELPERS) {
  test(`${name}: a counting Proxy placed above Array.prototype sees no has and no set; the output is byte-identical`, () => {
    const baseline = shape(run(input()));
    const counts = { has: 0, set: 0, defineProperty: 0 }, original = Object.getPrototypeOf(Array.prototype);
    const proxy = new Proxy(Object.create(original), {
      has(t, k) { counts.has += 1; return Reflect.has(t, k); },
      set(t, k, v, r) { counts.set += 1; return Reflect.set(t, k, v, r); },
      defineProperty(t, k, d) { counts.defineProperty += 1; return Reflect.defineProperty(t, k, d); },
    });
    let out, error;
    Object.setPrototypeOf(Array.prototype, proxy);
    try { out = shape(run(input())); } catch (caught) { error = caught; } finally { Object.setPrototypeOf(Array.prototype, original); }
    assert.equal(Object.getPrototypeOf(Array.prototype), original, 'restored');
    assert.equal(error, undefined, error?.stack);
    assert.equal(out, baseline);
    assert.deepEqual(counts, { has: 0, set: 0, defineProperty: 0 });
  });
}

test('the topology is read per call, never kept across calls: standard, Proxy above Array.prototype, standard, Proxy again — 0 has/set each time the Proxy is there, identical output throughout', () => {
  const original = Object.getPrototypeOf(Array.prototype), counts = { has: 0, set: 0 };
  const proxy = new Proxy(Object.create(original), { has(t, k) { counts.has += 1; return Reflect.has(t, k); }, set(t, k, v, r) { counts.set += 1; return Reflect.set(t, k, v, r); } });
  const runs = [], seen = [];
  for (const planted of [false, true, false, true]) {
    // Nothing of the test's own runs while the Proxy is planted: an array push of its own would walk up into the Proxy's set
    // trap (gate1 d2q-01 counted exactly those). Results are kept in locals and recorded after the plant is removed.
    let out, during;
    counts.has = 0; counts.set = 0;
    if (planted) Object.setPrototypeOf(Array.prototype, proxy);
    try { out = `${shape(captureValue(input()))}|${shape(data(input()))}|${shape(ownCopy(input()))}`; during = `${counts.has},${counts.set}`; }
    finally { Object.setPrototypeOf(Array.prototype, original); }
    runs.push(out); seen.push(during);
  }
  assert.equal(new Set(runs).size, 1, 'the same output with and without the Proxy');
  assert.deepEqual(seen, ['0,0', '0,0', '0,0', '0,0'], 'zero has and zero set in every round, the planted ones included');
});
