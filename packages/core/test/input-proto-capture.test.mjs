import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import { test } from 'node:test';
import { captureData, record } from '../src/input.ts';

test('own __proto__ data survives capture and closed-record validation', () => {
  for (const value of [3, null, { nested: true }]) {
    const input = JSON.parse(JSON.stringify({ safe: 1, ['__proto__']: value }));
    const captured = captureData(input);
    assert.equal(Object.hasOwn(captured, '__proto__'), true);
    assert.deepEqual(captured.__proto__, value);
    assert.equal(Object.getPrototypeOf(captured), Object.prototype);
    assert.throws(() => record(input, ['safe']), (error) => error.code === 'INVALID_INPUT');
    assert.deepEqual(record(input, ['safe', '__proto__']).__proto__, value);
  }
  assert.equal({}.nested, undefined);
});

test('an accessor named __proto__ is rejected without invoking it', () => {
  let invoked = false;
  const input = { safe: 1 };
  Object.defineProperty(input, '__proto__', { enumerable: true, get() { invoked = true; return 1; } });
  assert.throws(() => captureData(input), (error) => error.code === 'INVALID_INPUT');
  assert.equal(invoked, false);
});
