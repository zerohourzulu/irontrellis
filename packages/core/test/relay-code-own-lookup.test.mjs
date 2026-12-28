import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { RELAY_CODES, classifyRelayWrite, relayCodeMessage } from '../src/outbox-relay.ts';
import { IronTrellisError } from '../src/input.ts';

const inherited = ['constructor', '__proto__', 'toString'];
const uses = ['queue', 'call', 'command', 'write'];

test('RCR-CORE-01: inherited code names use each own table fallback', () => {
  for (const use of uses) for (const code of inherited) {
    assert.equal(Object.hasOwn(RELAY_CODES[use], code), false);
    const result = relayCodeMessage(use, code);
    assert.deepEqual(result, { message: `The history refused this write (${code}). Nothing was written.`, nextStep: RELAY_CODES[use].OTHER_REFUSAL.nextStep });
    assert.equal(typeof result.message, 'string'); assert.equal(typeof result.nextStep, 'string');
    assert.equal(Object.isFrozen(result), true);
  }
});

test('RCR-CORE-01: inherited reason names preserve the authentic Core code string', () => {
  for (const reason of inherited) {
    const error = new IronTrellisError('TRANSITION_REJECTED', false, undefined, { reason });
    assert.deepEqual(classifyRelayWrite(error), { kind: 'REFUSED', code: error.code });
    assert.equal(typeof classifyRelayWrite(error).code, 'string');
  }
});

test('RCR-CORE-01: unsupported runtime use refuses INVALID_INPUT without widening the typed surface', () => {
  for (const use of [...inherited, 'unknown-use']) {
    assert.throws(() => relayCodeMessage(use, 'UNKNOWN_CODE'), error => error instanceof IronTrellisError && error.code === 'INVALID_INPUT' && error.mayHaveCommitted === false);
  }
});

test('RCR-CORE-01: every existing own table entry preserves its exact frozen output', () => {
  const before = JSON.stringify(RELAY_CODES);
  for (const use of uses) for (const [code, text] of Object.entries(RELAY_CODES[use])) {
    assert.equal(relayCodeMessage(use, code), text); assert.equal(Object.isFrozen(text), true);
  }
  assert.equal(JSON.stringify(RELAY_CODES), before);
});
