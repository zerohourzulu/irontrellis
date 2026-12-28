// B2 step 2 (B2-PACKING-06 §3, B2-STEP2-ELIGIBILITY-01): the packed-segment format and its identity checks. A round trip
// returns the exact bytes; every tamper, cross-binding mismatch, foreign storage id, bound breach or non-canonical form
// refuses, and nothing is silently skipped.
import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { decodeSegment, encodeSegment, indexName, MAX_ITEMS, MAX_MEMBER_BYTES, parseIndex, parsePackedName, pendingIndexName, segmentName } from '../dist/pack-format.js';

const H = (c) => '0x' + c.repeat(64);
const opId = (i) => 'mcp:' + i.toString(16).padStart(64, '0');
const stem = (id) => id.slice(4);
const identity = { seq: 7, historyId: H('a'), storageId: H('b') };
// The tagged final reference (Astra-Sec 20261110T162553Z): CONSUMPTION for a dispatched call, ADMISSION_LAPSE otherwise.
const FINAL = {
  CONSUMPTION: { kind: 'CONSUMPTION', eventId: 'event:final', position: 12, status: 'SUBMITTED' },
  ADMISSION_LAPSE: { kind: 'ADMISSION_LAPSE', eventId: 'event:final', position: 12 },
};
const history = (kind) => ({ admissionEventId: 'event:admit', admissionPosition: 10, final: FINAL[kind],
  termsCommitment: H('c'), reportDigest: kind === 'CONSUMPTION' ? H('d') : null, retention: { storageId: H('b'), policy: 'default' } });
const item = (i, kind = 'CONSUMPTION', extra = []) => ({ operationId: opId(i), history: history(kind), files: [
  { name: `${stem(opId(i))}.attempt.json`, bytes: Buffer.from(`{"n":${i}}`) },
  { name: `barriers/${stem(opId(i))}/barrier-0.json`, bytes: Buffer.from('{"barrier":0}') }, ...extra] });
const expected = { seq: 7, historyId: H('a'), storageBound: (id) => id === H('b') };
const refuses = (fn, code = 'PACK_INVALID') => assert.throws(fn, (e) => e.code === code);
const sha = (b) => '0x' + createHash('sha256').update(b).digest('hex');

test('the packed/ name grammar is closed', () => {
  assert.deepEqual(parsePackedName(segmentName(7)), { kind: 'segment', seq: 7 });
  assert.deepEqual(parsePackedName(indexName(7)), { kind: 'index', seq: 7 });
  assert.deepEqual(parsePackedName(pendingIndexName(7)), { kind: 'pending', seq: 7 });
  assert.deepEqual(parsePackedName('.tmp-' + 'f'.repeat(32)), { kind: 'temporary' });
  for (const bad of ['seg-7.jsonl', 'seg-00000000.jsonl', 'seg-00000007.json', 'seg-00000007.jsonl.tmp', '.tmp-xyz', 'notes.txt', 'seg-00000007.index.json ', '../seg-00000007.jsonl'])
    assert.equal(parsePackedName(bad), undefined, bad);
});

test('a round trip returns every file\'s exact bytes, with the index cross-bound to the header', () => {
  const big = Buffer.alloc(MAX_MEMBER_BYTES, 7);
  const items = [item(1), item(2, 'ADMISSION_LAPSE', [{ name: `${stem(opId(2))}.request-${'e'.repeat(64)}.json`, bytes: big }])];
  const enc = encodeSegment(identity, 1000, items);
  const index = parseIndex(enc.indexBytes);
  assert.equal(index.segmentSha256, sha(enc.bytes));
  const out = decodeSegment(enc.bytes, index, expected);
  assert.deepEqual(out.map((x) => x.operationId), [opId(1), opId(2)]);
  const files = out[1].files;
  assert.deepEqual(files.map((f) => f.name), [`${stem(opId(2))}.attempt.json`, `${stem(opId(2))}.request-${'e'.repeat(64)}.json`, `barriers/${stem(opId(2))}/barrier-0.json`], 'sorted by name (code units)');
  assert.ok(Buffer.from(files[1].bytes).equals(big));
  assert.equal(out[1].history.reportDigest, null);
  // Deterministic: the same input encodes to the same bytes.
  assert.ok(encodeSegment(identity, 1000, items).bytes.equals(enc.bytes));
});

test('tamper: a flipped byte anywhere, a swapped item, or a truncated or extended segment refuses', () => {
  const enc = encodeSegment(identity, 1000, [item(1), item(2)]), index = parseIndex(enc.indexBytes);
  for (const at of [3, enc.index.items[0].offset + 40, enc.bytes.length - 2]) {
    const copy = Buffer.from(enc.bytes); copy[at] ^= 1;
    refuses(() => decodeSegment(copy, index, expected));
  }
  refuses(() => decodeSegment(enc.bytes.subarray(0, enc.bytes.length - 1), index, expected));
  refuses(() => decodeSegment(Buffer.concat([enc.bytes, Buffer.from('\n')]), index, expected));
  // A swapped item order with a matching (recomputed) segment digest still refuses: the index names line and offset.
  const [h, a, b] = [enc.bytes.subarray(0, enc.index.items[0].offset), enc.bytes.subarray(enc.index.items[0].offset, enc.index.items[1].offset), enc.bytes.subarray(enc.index.items[1].offset)];
  const swapped = Buffer.concat([h, b, a]);
  refuses(() => decodeSegment(swapped, { ...index, segmentSha256: sha(swapped) }, expected));
});

test('identity: another seq, another history, a foreign storage id, or a header that disagrees with the index refuses', () => {
  const enc = encodeSegment(identity, 1000, [item(1)]), index = parseIndex(enc.indexBytes);
  refuses(() => decodeSegment(enc.bytes, index, { ...expected, seq: 8 }));
  refuses(() => decodeSegment(enc.bytes, index, { ...expected, historyId: H('9') }));
  refuses(() => decodeSegment(enc.bytes, index, { ...expected, storageBound: () => false }), 'PACK_FOREIGN_STORAGE');
  // A segment packed under storage A stays readable when the history binds A to this slot (current or retired).
  assert.equal(decodeSegment(enc.bytes, index, { ...expected, storageBound: (id) => [H('b'), H('f')].includes(id) }).length, 1);
  const other = encodeSegment({ ...identity, storageId: H('f') }, 1000, [item(1)]);
  refuses(() => decodeSegment(enc.bytes, { ...index, storageId: H('f') }, { ...expected, storageBound: () => true }));
  refuses(() => decodeSegment(other.bytes, index, expected));
});

test('duplicates and bounds: a repeated operation, 1,001 items, an oversized member, a bad member name refuse at encoding', () => {
  refuses(() => encodeSegment(identity, 1000, [item(1), item(1)]), 'PACK_DUPLICATE_OPERATION');
  refuses(() => encodeSegment(identity, 1000, Array.from({ length: MAX_ITEMS + 1 }, (_, i) => item(i + 1))));
  refuses(() => encodeSegment(identity, 1000, [item(1, 'CONSUMPTION', [{ name: `${stem(opId(1))}.report.json`, bytes: Buffer.alloc(MAX_MEMBER_BYTES + 1) }])]), 'PACK_ITEM_TOO_LARGE');
  refuses(() => encodeSegment(identity, 1000, [item(1, 'CONSUMPTION', [{ name: `${stem(opId(2))}.report.json`, bytes: Buffer.from('{}') }])]));
  refuses(() => encodeSegment(identity, 1000, [item(1, 'CONSUMPTION', [{ name: `barriers/${stem(opId(1))}/barrier-01.json`, bytes: Buffer.from('{}') }])]));
  refuses(() => encodeSegment(identity, 1000, [item(1, 'CONSUMPTION', [{ name: `${stem(opId(1))}.attempt.json`, bytes: Buffer.from('{}') }])]), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, [{ ...item(1), history: { ...history('CONSUMPTION'), reportDigest: null } }]));
  refuses(() => encodeSegment(identity, 1000, [{ ...item(1, 'ADMISSION_LAPSE'), history: { ...history('ADMISSION_LAPSE'), reportDigest: H('d') } }]));
});

test('the final reference is closed and tagged: the tag decides its keys, a consumption is SUBMITTED, it follows the admission', () => {
  const withFinal = (final, kind = 'CONSUMPTION') => [{ ...item(1, kind), history: { ...history(kind), final } }];
  assert.equal(decodeSegment(encodeSegment(identity, 1000, [item(1), item(2, 'ADMISSION_LAPSE')]).bytes, parseIndex(encodeSegment(identity, 1000, [item(1), item(2, 'ADMISSION_LAPSE')]).indexBytes), expected)
    .map((x) => x.history.final.kind).join(), 'CONSUMPTION,ADMISSION_LAPSE', 'both kinds round-trip');
  refuses(() => encodeSegment(identity, 1000, withFinal({ ...FINAL.CONSUMPTION, status: 'RETRY' })), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, withFinal({ kind: 'CONSUMPTION', eventId: 'event:final', position: 12 })), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, withFinal({ ...FINAL.ADMISSION_LAPSE, status: 'SUBMITTED' }, 'ADMISSION_LAPSE')), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, withFinal({ ...FINAL.CONSUMPTION, kind: 'OUTCOME' })), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, withFinal({ ...FINAL.CONSUMPTION, position: 10 })), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, withFinal({ ...FINAL.CONSUMPTION, eventId: '' })), 'PACK_INVALID');
  // A dispatched item's report digest with a lapse tag, or a missing digest with a consumption tag, refuses (cross-tag).
  refuses(() => encodeSegment(identity, 1000, withFinal(FINAL.ADMISSION_LAPSE)), 'PACK_INVALID');
  refuses(() => encodeSegment(identity, 1000, [{ ...item(1, 'ADMISSION_LAPSE'), history: { ...history('ADMISSION_LAPSE'), final: FINAL.CONSUMPTION } }]), 'PACK_INVALID');
});

test('the index has one byte form: a non-canonical, reordered or extended index refuses', () => {
  const enc = encodeSegment(identity, 1000, [item(1)]);
  const parsed = JSON.parse(enc.indexBytes.toString('utf8'));
  refuses(() => parseIndex(Buffer.from(JSON.stringify(parsed, null, 1))));
  refuses(() => parseIndex(Buffer.from(JSON.stringify({ extra: 1, ...parsed }))));
  refuses(() => parseIndex(Buffer.from(JSON.stringify({ ...parsed, items: [] }))));
  assert.equal(parseIndex(enc.indexBytes).items.length, 1);
});
