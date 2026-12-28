// Was this job already sent? Today's answers of a host without live anchoring, for every set of facts, against vectors/was-it-sent.txt.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { milder } from './support/was-it-sent.mjs'; import { hostRows } from './support/was-it-sent-rows.mjs';

hostRows(test, 'no live anchoring');

test('was it sent: the generator names an answer that became milder, and no other', () => {
  const strict = { status: 'OUTCOME_UNKNOWN/DELAYED mx', list: 'PENDING/DISPATCH_STARTED attempt:yes', fenced: 'refused DISPATCH_STARTED', permitted: 'refused DISPATCH_STARTED', run: 'OUTCOME_UNKNOWN x' };
  const mild = { status: 'NOT_DISPATCHED/NOT_STARTED n', list: 'PENDING/WAITING_ANCHOR attempt:no, no record', fenced: 'RECOVERY_PERMIT_RENEWED n', permitted: 'RECOVERY_PERMIT_ISSUED n', run: 'RESPONSE_RETAINED x, 1 call' };
  for (const name of Object.keys(strict)) assert.deepEqual(milder(strict, { ...strict, [name]: mild[name] }), [name + ': ' + strict[name] + ' -> ' + mild[name]]);
  assert.deepEqual(milder(mild, strict), []); assert.deepEqual(milder(strict, { ...strict, run: 'OUTCOME_UNKNOWN/ADMISSION_MISMATCH mx' }), []);
});
