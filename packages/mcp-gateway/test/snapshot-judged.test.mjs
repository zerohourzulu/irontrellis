// MR-408 follow-up (Astra's targeted review, medium): a verify succeeds only if Core judged exactly the listed bytes.
import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { judgedMismatch } from '../dist/snapshot-judged.js';
const row = (bytes, sha256) => ({ bytes, sha256 });
const listed = new Map([['history.jsonl', row(10, 'aa')], ['history.jsonl.head', row(3, 'bb')], ['history.jsonl.anchors', row(0, 'cc')]]);
const at = (name) => listed.get(name);
test('MR-408: Core judged the listed bytes: no mismatch (case and 0x prefix ignored; a companion Core did not read is not compared)', () => {
  assert.equal(judgedMismatch({ bytes: 10, sha256: 'AA', companions: { pin: row(3, '0xbb'), anchors: row(0, 'cc') } }, at), undefined);
  assert.equal(judgedMismatch({ bytes: 10, sha256: 'aa', companions: {} }, at), undefined);
});
test('MR-408: a history Core judged with other bytes than the listed ones is a mismatch (same size, other digest)', () => {
  assert.deepEqual(judgedMismatch({ bytes: 10, sha256: 'ab', companions: {} }, at), { name: 'history.jsonl', reason: 'HISTORY_MANIFEST_MISMATCH' });
  assert.deepEqual(judgedMismatch({ bytes: 11, sha256: 'aa', companions: {} }, at), { name: 'history.jsonl', reason: 'HISTORY_MANIFEST_MISMATCH' });
});
test('MR-408: a companion Core judged with other bytes, or one the manifest does not list, is a mismatch', () => {
  assert.deepEqual(judgedMismatch({ bytes: 10, sha256: 'aa', companions: { anchors: row(0, 'cd') } }, at), { name: 'history.jsonl.anchors', reason: undefined });
  assert.deepEqual(judgedMismatch({ bytes: 10, sha256: 'aa', companions: { pin: row(4, 'bb') } }, at), { name: 'history.jsonl.head', reason: undefined });
  assert.deepEqual(judgedMismatch({ bytes: 10, sha256: 'aa', companions: { witness: row(2, 'ee') } }, at), { name: 'history.jsonl.witness.json', reason: undefined });
});
