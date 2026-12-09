// MR-414 (B2): the E05 owner-closure check's new edition (final44b-v2) for the state loan's renewal rule. On the current sources
// v2 passes and v1 refuses (the MR-413 site 7 retry is a second renewal in the loan, which v1 does not allow). Negative fixtures,
// each refused by v2 for its own reason: a renewal after lending, and the retry without the lent guard. The runtime reentry
// fixture (packclose-01, packclose-reentry-preload.cjs) stays as it is.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { evaluateCurrentOwnerClosure as v1 } from './support/logical-node-read-owner-closure-final44b-v1.mjs';
import { evaluateCurrentOwnerClosure as v2 } from './support/logical-node-read-owner-closure-final44b-v2.mjs';

const ROOT = new URL('../../../', import.meta.url);
const ts = createRequire(new URL('../package.json', import.meta.url))('typescript');
const data = JSON.parse(readFileSync(new URL('./support/logical-node-read-source-data-integ05.json', import.meta.url), 'utf8'));
const EXECUTION = 'packages/core/src/execution.ts';
const current = () => new Map(data.rawBase60.map(base => [base.path, readFileSync(new URL(base.path, ROOT), 'utf8')]));
const withExecution = (edit) => { const texts = current(); const before = texts.get(EXECUTION), after = edit(before); assert.notEqual(after, before, 'the fixture edit applied'); texts.set(EXECUTION, after); return texts; };
const once = (source, from, to) => { assert.equal(source.split(from).length, 2, 'one anchor: ' + from); return source.replace(from, () => to); };
const refusal = (fn) => { try { fn(); } catch (error) { return error.message; } return undefined; };

test('E05 owner-closure v2 (MR-414): the current sources pass v2; v1 refuses them for the loan\'s second renewal', () => {
  const texts = current();
  assert.equal(refusal(() => v2(ts, texts, data.currentSelections)), undefined, 'v2 passes the current sources');
  assert.match(refusal(() => v1(ts, texts, data.currentSelections)) ?? '', /loan lifetime\/reentry\/native-Promise refusal/, 'v1 refuses only the loan rule v2 amends');
});

test('E05 owner-closure v2 (MR-414) negative: a renewal after lending (inside the lent work) is refused for that reason', () => {
  const texts = withExecution(source => once(source, '                lent = true;\n', '                lent = true;\n                renewWitnessRead(store);\n'));
  assert.match(refusal(() => v2(ts, texts, data.currentSelections)) ?? '', /loan renewal: no renewal after lending/);
});

test('E05 owner-closure v2 (MR-414) negative: the retry without the lent guard is refused for that reason', () => {
  const texts = withExecution(source => once(source, 'if (lent || retried || !(await renewOnceAfterEntryExpiry(', 'if (retried || !(await renewOnceAfterEntryExpiry('));
  assert.match(refusal(() => v2(ts, texts, data.currentSelections)) ?? '', /loan renewal: only before the state is lent, once \(exact guard\)/);
});
