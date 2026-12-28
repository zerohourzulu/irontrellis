import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { compareProtocolStrings } from '../src/canonical.ts';
import { OrderedRecordKeys } from '../src/ordered-record-keys.ts';
import { rootOfLeaves } from '../src/state-roots.ts';

test('ordered record keys agree with byte-order sort across mixed edits and independent forks', () => {
  const index = new OrderedRecordKeys(), expected = new Set();
  let seed = 42;
  const next = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed; };
  const hash = key => createHash('sha256').update(key).digest();
  for (let i = 0; i < 3000; i++) {
    const key = `intent\0${String(next() % 500).padStart(4, '0')}`;
    if (next() % 3 === 0) { index.delete(key); expected.delete(key); }
    else { index.add(key); expected.add(key); }
    if (i % 30 === 0) {
      const sorted = [...expected].sort(compareProtocolStrings), actual = [...index];
      assert.deepEqual(actual, sorted);
      assert.equal(index.length, sorted.length);
      for (let j = 0; j < sorted.length; j++) assert.equal(index.rank(sorted[j]), j);
      assert.equal(rootOfLeaves(actual.map(hash)), rootOfLeaves(sorted.map(hash)));
    }
  }
  const old = [...index], fork = index.clone();
  fork.add('event\0new'); fork.delete(old[0]);
  assert.deepEqual([...index], old);
  assert.ok(fork.has('event\0new'));
  assert.equal(fork.has(old[0]), false);
  assert.deepEqual([...OrderedRecordKeys.fromSorted(old)], old);
});

test('monotone insertions and ranks have bounded comparison counts', () => {
  let comparisons = 0;
  const compare = (a, b) => { comparisons++; return compareProtocolStrings(a, b); };
  const index = new OrderedRecordKeys(undefined, compare), n = 10000;
  for (let i = 0; i < n; i++) index.add(`intent\0${String(i).padStart(6, '0')}`);
  const inserts = comparisons;
  comparisons = 0;
  for (let i = 0; i < n; i++) assert.equal(index.rank(`intent\0${String(i).padStart(6, '0')}`), i);
  const ranks = comparisons;
  assert.ok(inserts < 30 * n, `insertion comparisons ${inserts}`);
  assert.ok(ranks < 30 * n, `rank comparisons ${ranks}`);
  console.log(JSON.stringify({ n, inserts, ranks }));
});

test('nonexistent ranks and nested forks preserve byte ordering and isolation', () => {
  const values = ['event\0a', 'event\0z', 'intent\0a', 'intent\0é', 'intent\0💡', 'role\0x'];
  const sorted = [...values].sort(compareProtocolStrings);
  const index = OrderedRecordKeys.fromSorted(sorted);
  const probes = ['', 'event\0b', 'intent\0e', 'intent\0Ω', 'zz'];
  for (const p of probes) assert.equal(index.rank(p), sorted.filter(k => compareProtocolStrings(k, p) < 0).length);
  const first = index.clone(), second = first.clone();
  first.delete('event\0a'); first.add('event\0b');
  second.delete('intent\0é'); second.add('intent\0Ω');
  assert.deepEqual([...index], sorted);
  assert.equal(first.has('intent\0é'), true);
  assert.equal(second.has('event\0a'), true);
  assert.equal(first.has('intent\0Ω'), false);
  assert.equal(second.has('event\0b'), false);
});
