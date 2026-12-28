// rc3-full-01 integration (Coordinator 20261127T044758Z GO): the w2 observer finding left to the integration by FIX-MEMCAPS-01's
// reviews (r2-review-w2 REVIEW.md; r7-review-f1 REVIEW.md, "Inherited integration finding"). With no memory-phase observer set
// (MEMORY_PHASE.scope empty, as in every published build), a command scope owns probe: undefined, so a polluted
// Object.prototype.probe is never read as the observer on any borrow, lend, release or scope end.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {dedicatedBuffer} from '../../core/dist/staging-buffer.js';
import {withCommandBufferAccounting,borrowCommandBuffers,borrowCommandText,lendCommandReadBuffer} from '../dist/command-buffer-accounting.js';

test('a command scope with no memory-phase observer never reads an inherited Object.prototype.probe', () => {
  const fired = [];
  Object.defineProperty(Object.prototype, 'probe', {configurable: true, get() {
    fired.push('read');
    return {change() { fired.push('change'); }, end() { fired.push('end'); }};
  }});
  let lent;
  try {
    withCommandBufferAccounting(() => {
      const release = borrowCommandBuffers([dedicatedBuffer(16)]);
      release();
      const text = borrowCommandText('abc');
      text();
      lent = lendCommandReadBuffer(64);
      lent?.release();
      return {};
    });
  } finally {
    delete Object.prototype.probe;
  }
  assert.ok(lent !== undefined, 'the scope lent a read buffer, so the lend and its release ran');
  assert.deepEqual(fired, []);
});
