import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import { test } from 'node:test';
import { captureSharedOptions } from '../src/shared-options.ts';

test('captures nested configuration and callable identities without retaining mutable data', () => {
  const now = () => 7, fetch = () => 8;
  const source = { historyFile: 'a', now, witness: { witnesses: [{ url: 'one', fetch }], requireOnOpen: true }, refusalPolicy: { coalesceMs: 4 } };
  const captured = captureSharedOptions(source);
  source.historyFile = 'b'; source.witness.witnesses[0].url = 'two'; source.witness.requireOnOpen = false; source.refusalPolicy.coalesceMs = 9;
  assert.equal(captured.historyFile, 'a');
  assert.equal(captured.witness.witnesses[0].url, 'one');
  assert.equal(captured.witness.requireOnOpen, true);
  assert.equal(captured.refusalPolicy.coalesceMs, 4);
  assert.strictEqual(captured.now, now);
  assert.strictEqual(captured.witness.witnesses[0].fetch, fetch);
  assert.equal(Object.isFrozen(captured.witness.witnesses), true);
  assert.equal(Object.isFrozen(captured.witness.witnesses[0]), true);
});

test('rejects accessors and proxies without invoking them', () => {
  let reads = 0;
  const object = { nested: {} };
  Object.defineProperty(object.nested, 'historyFile', { enumerable: true, get() { reads++; return 'x'; } });
  assert.throws(() => captureSharedOptions(object), (error) => error.code === 'INVALID_INPUT');
  assert.throws(() => captureSharedOptions(new Proxy({}, { ownKeys() { reads++; return []; } })), (error) => error.code === 'INVALID_INPUT');
  assert.throws(() => captureSharedOptions({ now: new Proxy(() => 1, { apply() { reads++; return 1; } }) }), (error) => error.code === 'INVALID_INPUT');
  assert.equal(reads, 0);
});

test('rejects cycles, sparse arrays, symbols, and exotic objects', () => {
  const cyclic = {}; cyclic.self = cyclic;
  for (const input of [cyclic, Array(1), { [Symbol('x')]: 1 }, new Date()]) {
    assert.throws(() => captureSharedOptions(input), (error) => error.code === 'INVALID_INPUT');
  }
});

test('preserves an own __proto__ field without changing the captured prototype', () => {
  const captured = captureSharedOptions(JSON.parse('{"__proto__":{"polluted":true}}'));
  assert.equal(Object.getPrototypeOf(captured), null);
  assert.equal(Object.hasOwn(captured, '__proto__'), true);
  assert.equal(captured.__proto__.polluted, true);
  assert.equal({}.polluted, undefined);
});
