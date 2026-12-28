// The one loader of packed/ (B3 spec r3 §14, §3.9, §10.1; SNAPSHOT2-CHOICES-02 N3, -03 N7), on the B2 pack fixture: a
// real segment and final index, and hand-built receipts, marker and high-water records made with the N2 codecs. Nothing in
// stage 1 writes these files; the loader must still recognise and check them. Every refusal checks its code and reason.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { packStorage } from '../dist/pack.js';
import { indexName, parseIndex } from '../dist/pack-format.js';
import { encodeRecord } from '../dist/pack-records.js';
import { checkAgreement, loadNamespace, packedBound } from '../dist/packed-namespace.js';
import { GATEWAY_REFUSAL_ROWS } from '../dist/refusal-rows.js';
import { tracked } from './support/tmp.mjs';
import { GENERATION, H, HISTORY, SLOT, STORAGE_ID, contextFor, stateFor, storageWithFamilies } from './support/pack-fixture.mjs';

const sha = (b) => '0x' + createHash('sha256').update(b).digest('hex');
function setup(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'packed-namespace-'))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { storage, digest } = storageWithFamilies(root), state = stateFor(digest);
  packStorage(contextFor(storage, state));
  const dir = join(storage, 'packed'), indexBytes = readFileSync(join(dir, indexName(1))), index = parseIndex(indexBytes);
  const put = (name, bytes) => writeFileSync(join(dir, name), bytes, { mode: 0o600 });
  const load = () => loadNamespace(dir, state.intentAdmissions.size, { historyId: HISTORY, slot: SLOT }, true);
  const check = (withState = true) => checkAgreement(dir, load(), { historyId: HISTORY, slot: SLOT, ...(withState ? { state } : {}) });
  const segmentRef = { storageId: STORAGE_ID, segmentSha256: index.segmentSha256, indexSha256: sha(indexBytes) };
  const head = (position, hash = state.eventHistoryHashes[position]) => ({ position, hash });
  const intent = (over = {}) => encodeRecord('removal-intent', { version: 'irontrellis-mcp-removal-intent/1', seq: 1, round: 1, historyId: HISTORY, slot: SLOT, storageId: STORAGE_ID, generationId: GENERATION, segment: segmentRef, head: head(6), operations: 2, members: 4, ...over });
  return { dir, state, put, load, check, intent, head, segmentRef };
}
const refusesWith = (fn, code, reason) => assert.throws(fn, (e) => e.code === code && (reason === undefined || e.reason === reason), `${code} ${reason ?? ''}`);

test('§14 names: a packed directory with only a segment and its index loads; A is min(admissions, 99,999,999); packed(A) is piecewise', (t) => {
  const c = setup(t), ns = c.load();
  assert.deepEqual([ns.allowance, ns.highWater, ns.entries.map((e) => e.kind).sort()], [2, null, ['index', 'segment']]);
  c.check();
  assert.equal(packedBound(2), 18 * 3 + 2);
  assert.equal(packedBound(99_999_999), 18 * 99_999_999 + 2, 'no A + 1 name at the top of the range');
});

test('§14 names: an unknown name, a fifth temporary, a ninth prune receipt and a sequence number above A + 1 refuse before any file is read', (t) => {
  const c = setup(t);
  c.put('notes.txt', 'x');
  refusesWith(() => c.load(), 'PACK_UNKNOWN_ENTRY');
  unlinkSync(join(c.dir, 'notes.txt'));
  for (let i = 0; i < 5; i += 1) c.put(`.tmp-${String(i).repeat(32)}`, 'x');
  refusesWith(() => c.load(), 'PACK_NAMESPACE_TOO_LARGE', 'TEMPORARY');
  for (let i = 0; i < 5; i += 1) unlinkSync(join(c.dir, `.tmp-${String(i).repeat(32)}`));
  for (let p = 1; p <= 9; p += 1) c.put(`seg-00000001.prune-${p}.json`, '{}');
  refusesWith(() => c.load(), 'PACK_NAMESPACE_TOO_LARGE', 'PRUNE_RECEIPTS');
  for (let p = 1; p <= 9; p += 1) unlinkSync(join(c.dir, `seg-00000001.prune-${p}.json`));
  c.put('seg-00000004.jsonl', 'x'); // A = 2 admissions: at most sequence number 3
  refusesWith(() => c.load(), 'PACK_NAMESPACE_TOO_LARGE', 'SEGMENT');
});

test('the high-water record is read first: it gives A, it must name this history and slot, and the indexes must be its dense run', (t) => {
  const c = setup(t);
  const hw = (over = {}) => encodeRecord('high-water', { version: 'irontrellis-mcp-high-water/1', historyId: HISTORY, slot: SLOT, segments: 1, head: c.head(6), generationId: GENERATION, ...over });
  c.put('high-water.json', hw());
  assert.equal(c.load().allowance, 1);
  c.check();
  c.put('high-water.json', hw({ historyId: H('b') }));
  refusesWith(() => c.load(), 'PACK_TAMPERED', 'HIGH_WATER_INVALID');
  c.put('high-water.json', '{"segments":01}');
  refusesWith(() => c.load(), 'PACK_TAMPERED', 'HIGH_WATER_INVALID');
  c.put('high-water.json', hw({ segments: 3 })); // index 1 only: 2 is missing below the record
  refusesWith(() => c.load(), 'PACK_TAMPERED', 'PACK_INDEX_MISSING'); // MR-173 (f22 §6, FLIPS-02 §3 item 5): renamed from INDEX_MISSING
});

test('IMPL-03 (r3 §3.10): no high-water record and a dense index run above A refuse HIGH_WATER_MISSING with the remedy; a gap stays INDEX_MISSING; with the record present the run loads', (t) => {
  const c = setup(t);
  assert.equal(c.load().allowance, 2); // A for this fixture; names up to A + 1 = 3 pass the §14 bound
  const one = readFileSync(join(c.dir, indexName(1)));
  c.put(indexName(3), one); // 1 and 3: a gap at 2
  refusesWith(() => c.load(), 'PACK_TAMPERED', 'PACK_INDEX_MISSING'); // MR-173 (f22 §6, FLIPS-02 §3 item 5): renamed from INDEX_MISSING
  c.put(indexName(2), one); // 1, 2, 3: dense, one above A, and no record
  assert.throws(() => c.load(), (e) => e.code === 'PACK_NAMESPACE_TOO_LARGE' && e.reason === 'HIGH_WATER_MISSING'
    && /holds 3 index files, numbered 1 to 3, and no high-water record; this history accounts for 2/.test(e.detail)
    && /Nothing was read, deleted or changed/.test(e.detail)
    && e.detail.endsWith(' Put back the history and the record directory that belong together, from the same backup.') && !e.detail.includes('--accept-segments'), 'HIGH_WATER_MISSING');
  assert.equal(GATEWAY_REFUSAL_ROWS.PACK_NAMESPACE_TOO_LARGE.reasons.HIGH_WATER_MISSING.nextStep, 'Put back the history and the record directory that belong together, from the same backup.');
  c.put('high-water.json', encodeRecord('high-water', { version: 'irontrellis-mcp-high-water/1', historyId: HISTORY, slot: SLOT, segments: 3, head: c.head(6), generationId: GENERATION }));
  const ns = c.load(); // the record accounts for the run: this step passes (agreement is checked elsewhere)
  assert.deepEqual([ns.allowance, ns.entries.filter((e) => e.kind === 'index').length], [3, 3]);
  unlinkSync(join(c.dir, indexName(2))); // with the record, a gap is still PACK_INDEX_MISSING, never HIGH_WATER_MISSING
  refusesWith(() => c.load(), 'PACK_TAMPERED', 'PACK_INDEX_MISSING'); // MR-173 (f22 §6, FLIPS-02 §3 item 5): renamed from INDEX_MISSING
});

test('§3.9 rules 1 to 3: an intent with its own index digests passes; another index, a round gap, a result without its intent refuse', (t) => {
  const c = setup(t);
  c.put('seg-00000001.removal-1.json', c.intent());
  c.check();
  c.put('seg-00000001.removal-1.json', c.intent({ segment: { ...c.segmentRef, indexSha256: H('9') } }));
  refusesWith(() => c.check(), 'PACK_TAMPERED', 'RECEIPT_MISMATCH');
  unlinkSync(join(c.dir, 'seg-00000001.removal-1.json'));
  c.put('seg-00000001.removal-2.json', c.intent({ round: 2 }));
  refusesWith(() => c.check(), 'PACK_TAMPERED', 'RECEIPT_MISMATCH');
  unlinkSync(join(c.dir, 'seg-00000001.removal-2.json'));
  c.put('seg-00000001.removed-1.json', encodeRecord('removal-result', { version: 'irontrellis-mcp-removal-result/1', seq: 1, round: 1, historyId: HISTORY, generationId: GENERATION, intentSha256: H('9'), head: c.head(6), removed: 4, alreadyAbsent: 0, completedAfterRestart: false }));
  refusesWith(() => c.check(), 'PACK_TAMPERED', 'RECEIPT_MISMATCH');
});

test('§10.1: a binding receipt names a head this history holds; beyond it RECORDS_AHEAD_OF_HISTORY, another hash RECORD_HEAD_MISMATCH; an earlier generation is not binding', (t) => {
  const c = setup(t);
  c.put('seg-00000001.removal-1.json', c.intent({ head: c.head(40, H('4')) }));
  refusesWith(() => c.check(), 'STORAGE_UNAVAILABLE', 'RECORDS_AHEAD_OF_HISTORY');
  c.put('seg-00000001.removal-1.json', c.intent({ head: c.head(4, H('9')) }));
  refusesWith(() => c.check(), 'STORAGE_UNAVAILABLE', 'RECORD_HEAD_MISMATCH');
  c.put('seg-00000001.removal-1.json', c.intent({ head: c.head(40, H('4')), generationId: H('8') }));
  c.check(); // not binding: rules 1 to 3 only
});

test('rule 4 in stage 1: a binding prune receipt names no authorization (none exists before stage B); a prune receipt that is not binding gets rules 1 to 3 only', (t) => {
  const c = setup(t);
  const prune = (over = {}) => encodeRecord('prune-intent', { version: 'irontrellis-mcp-prune-intent/1', seq: 1, historyId: HISTORY, slot: SLOT, storageId: STORAGE_ID, generationId: GENERATION, segment: c.segmentRef, authorization: { eventId: 'event:prune', position: 5 }, head: c.head(6), ...over });
  c.put('seg-00000001.prune-5.json', prune());
  refusesWith(() => c.check(), 'PACK_TAMPERED', 'PRUNE_UNAUTHORIZED');
  c.put('seg-00000001.prune-5.json', prune({ generationId: H('8') }));
  c.check();
});

test('rule 5: the marker must name this history and slot', (t) => {
  const c = setup(t);
  const marker = (over = {}) => encodeRecord('marker', { version: 'irontrellis-mcp-retention-marker/1', historyId: HISTORY, slot: SLOT, storageId: STORAGE_ID, generationId: H('8'), policy: 'default', pending: null, head: c.head(6), ...over });
  c.put('retention-marker.json', marker());
  c.check();
  c.put('retention-marker.json', marker({ slot: 'other' }));
  refusesWith(() => c.check(), 'PACK_TAMPERED', 'RECORD_INVALID');
});

test('N7: without the full state a receipt, a marker or a high-water record each refuse RECORDS_UNVERIFIABLE with the inspect step; segments and indexes alone are unaffected', (t) => {
  const c = setup(t);
  c.check(false);
  for (const [name, bytes] of [['seg-00000001.removal-1.json', c.intent()],
    ['retention-marker.json', encodeRecord('marker', { version: 'irontrellis-mcp-retention-marker/1', historyId: HISTORY, slot: SLOT, storageId: STORAGE_ID, generationId: GENERATION, policy: 'default', pending: null, head: c.head(6) })],
    ['high-water.json', encodeRecord('high-water', { version: 'irontrellis-mcp-high-water/1', historyId: HISTORY, slot: SLOT, segments: 1, head: c.head(6), generationId: GENERATION })]]) {
    c.put(name, bytes);
    assert.throws(() => c.check(false), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'RECORDS_UNVERIFIABLE' && /irontrellis-mcp-ops inspect/.test(e.detail), name);
    c.check(true); // with the state, the same directory is judged precisely (here: valid)
    unlinkSync(join(c.dir, name));
  }
});
