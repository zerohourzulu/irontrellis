// Astra 20261110T025119Z (core input.ts captureData) and the same assignment-copy pattern elsewhere: an own JSON "__proto__"
// key is an ordinary field. Assigning it (result[key] = …) runs Object.prototype's legacy setter, which drops a scalar or null
// and can replace the copy's prototype. The gateway's own captureData and core's wireAmounts must keep it as an own field.
import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { captureData } from '../dist/data.js';
import { wireAmounts } from '../../core/dist/canonical.js';

for (const [name, fn] of [['gateway captureData', captureData], ['core wireAmounts', wireAmounts]]) {
  test(`${name} keeps an own "__proto__" field (scalar, null, object) and the prototype`, () => {
    for (const value of [3, null, { nested: true }]) {
      const input = JSON.parse(JSON.stringify({ safe: 1, ['__proto__']: value }));
      const out = fn(input);
      assert.equal(Object.hasOwn(out, '__proto__'), true, `${name} dropped __proto__=${JSON.stringify(value)}`);
      assert.deepEqual(out.__proto__, value);
      assert.equal(Object.getPrototypeOf(out), Object.prototype);
      assert.deepEqual(Object.keys(out).sort(), ['__proto__', 'safe']);
    }
  });
}
