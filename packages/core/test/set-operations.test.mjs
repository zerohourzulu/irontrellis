import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { RESERVE_CLASS, ALWAYS_ADMITTED_NON_CONTROL, DUTY_POLICY_EVENT_TYPES } from '../src/index.ts';
import { SetOverlay } from '../src/fork-shadow.ts';
import { createOrdinaryReplayState, foreignCredentialMembership } from '../src/state.ts';
import { installEntityRuntime, entityRuntime } from '../src/entity-runtime.ts';
import { OwnerMemoryLedger } from '../src/owner-memory-ledger.ts';

const algebra = ['union', 'intersection', 'difference', 'symmetricDifference'];
const relations = ['isSubsetOf', 'isSupersetOf', 'isDisjointFrom'];

function compare(view) {
  const before = [...view];
  const source = new Set(before);
  for (const other of [new Set(), new Set(before.slice().reverse()), new Map([[before[0], 1], [42, 2]]),
    new Set([...before, 'extra']), new Set(['other'])]) {
    for (const method of algebra) {
      const result = view[method](other);
      assert.ok(result instanceof Set);
      assert.deepEqual([...result], [...source[method](other)], method);
      result.clear();
    }
    for (const method of relations) assert.equal(view[method](other), source[method](other), method);
    assert.deepEqual([...view], before);
  }
}

test('public event sets return independent results and stay read-only', () => {
  for (const view of [RESERVE_CLASS, ALWAYS_ADMITTED_NON_CONTROL, DUTY_POLICY_EVENT_TYPES]) {
    assert.ok(Object.isFrozen(view));
    assert.equal(view.add, undefined);
    compare(view);
  }
});

test('set operations see the current overlay in iteration order', () => {
  const base = new Set(['a', 'b', 'c']);
  const view = new SetOverlay(base);
  view.delete('a');
  view.add('d').add('a');
  assert.deepEqual([...view], ['b', 'c', 'd', 'a']);
  compare(view);
  assert.deepEqual([...base], ['a', 'b', 'c']);
});

test('paged replay sets support composition while membership-only reads stay bounded', t => {
  const ledger = new OwnerMemoryLedger({ stage3A: true });
  let runtime;
  t.after(() => { try { runtime?.close(); } finally { ledger.close(); } });
  const state = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'), { memoryLedger: ledger });
  runtime = entityRuntime(state);
  for (const view of [state.credentialKeyIds, state.relayOpen, state.relayRecovered]) compare(view);
  const membership = foreignCredentialMembership(state, key => key.credential);
  for (const method of [...algebra, ...relations]) {
    assert.throws(() => membership[method](new Set()), { code: 'READ_UNAVAILABLE' });
  }
});
