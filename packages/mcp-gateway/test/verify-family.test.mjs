// B3 §5.1 (B3-015): one verifier for a call's files, loose or packed. verifyFamily over the live directory agrees with what
// the packer decides; verifyItem over a packed item adds "the whole of item.history equals what packing would write now",
// and sorts its failures into FINAL_REFERENCE_NOT_IN_HISTORY (the history lacks the item's event) and EVIDENCE_INVALID.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { packStorage } from '../dist/pack.js';
import { decodeSegment, indexName, parseIndex, segmentName } from '../dist/pack-format.js';
import { factsView, itemSource, stateView, verifyFamily, verifyItem } from '../dist/verify-family.js';
// Core's one-item facts function (not a package export): the parity rows build the facts Core would return.
import { capturePackedItemRequest, packedItemFacts } from '../../core/dist/packed-item-facts.js';
import { tracked } from './support/tmp.mjs';
import { GENERATION, H, HISTORY, LAPSED, OP, SLOT, STORAGE_ID, contextFor, stateFor, stemOf, storageWithFamilies } from './support/pack-fixture.mjs';

function setup(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'verify-family-'))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { storage, digest } = storageWithFamilies(root);
  return { storage, digest, state: () => stateFor(digest) };
}
/** The live files of one call, read whole, as a file source (the test's own reader; production reads in record-lookup). */
function liveSource(storage, op) {
  const stem = stemOf(op), names = readdirSync(storage).filter((n) => n.startsWith(`${stem}.`));
  const folder = join(storage, 'barriers', stem);
  if (existsSync(folder)) for (const n of readdirSync(folder)) names.push(`barriers/${stem}/${n}`);
  return { names: () => names, bytes: (name) => new Uint8Array(readFileSync(join(storage, name))) };
}
function packedItems(storage) {
  const packed = join(storage, 'packed'), index = parseIndex(readFileSync(join(packed, indexName(1))));
  return decodeSegment(readFileSync(join(packed, segmentName(1))), index, { seq: 1, historyId: HISTORY, storageBound: (id) => id === STORAGE_ID });
}
const withFile = (item, name, bytes) => ({ ...item, files: item.files.map((f) => (f.name === name ? { name, bytes } : f)) });

test('verifyFamily over the live files: a reported call and a lapse verify, with their tagged final and the report digest', (t) => {
  const c = setup(t), state = c.state();
  assert.deepEqual(verifyFamily(stateView(state, SLOT), HISTORY, OP, liveSource(c.storage, OP)),
    { ok: true, final: { kind: 'CONSUMPTION', eventId: 'event:consume', position: 5, status: 'SUBMITTED' }, reportDigest: c.digest });
  assert.deepEqual(verifyFamily(stateView(state, SLOT), HISTORY, LAPSED, liveSource(c.storage, LAPSED)),
    { ok: true, final: { kind: 'ADMISSION_LAPSE', eventId: 'event:lapse', position: 6 }, reportDigest: null });
});

test('verifyFamily refuses what the packer refuses, with the same reasons', (t) => {
  const c = setup(t), state = c.state(), stem = stemOf(OP);
  writeFileSync(join(c.storage, `${stem}.surprise.json`), '{}', { mode: 0o600 });
  assert.deepEqual(verifyFamily(stateView(state, SLOT), HISTORY, OP, liveSource(c.storage, OP)), { ok: false, reason: 'UNKNOWN_MEMBER surprise.json' });
  rmSync(join(c.storage, `${stem}.surprise.json`));
  writeFileSync(join(c.storage, `${stem}.recovery-permit.json`), '{}', { mode: 0o600 });
  assert.deepEqual(verifyFamily(stateView(state, SLOT), HISTORY, OP, liveSource(c.storage, OP)), { ok: false, reason: 'PERMIT_UNUSED' });
  rmSync(join(c.storage, `${stem}.recovery-permit.json`));
  // A lapse that has an attempt file: something was sent, or the files are not this call's.
  writeFileSync(join(c.storage, `${stemOf(LAPSED)}.attempt.json`), '{}', { mode: 0o600 });
  assert.deepEqual(verifyFamily(stateView(state, SLOT), HISTORY, LAPSED, liveSource(c.storage, LAPSED)), { ok: false, reason: 'LAPSE_WITH_ATTEMPT' });
  // The packer's own answer for the same directory is the same reason.
  const report = packStorage(contextFor(c.storage, state));
  assert.deepEqual(report.ineligible, [{ operationId: LAPSED, reason: 'LAPSE_WITH_ATTEMPT' }]);
});

test('verifyItem: both packed items verify against the state they were packed at, and against a longer history', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  for (const item of packedItems(c.storage)) assert.deepEqual(verifyItem(stateView(state, SLOT), HISTORY, item), { ok: true }, item.operationId);
  // Monotone (§5.1): one more event changes nothing an item relies on.
  const longer = { ...state, events: [...state.events, { id: 'event:later', type: 'AGENT_CREATED', data: {}, timestamp: 2000 }] };
  for (const item of packedItems(c.storage)) assert.deepEqual(verifyItem(stateView(longer, SLOT), HISTORY, item), { ok: true }, item.operationId);
});

test('verifyItem: a history without the final event is FINAL_REFERENCE_NOT_IN_HISTORY, never EVIDENCE_INVALID', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  const [op, lapsed] = ['OP', 'LAPSED'].map((k) => packedItems(c.storage).find((i) => i.operationId === (k === 'OP' ? OP : LAPSED)));
  const noConsumption = { ...state, intentConsumptions: new Map() };
  assert.deepEqual(verifyItem(stateView(noConsumption, SLOT), HISTORY, op), { ok: false, kind: 'FINAL_REFERENCE_NOT_IN_HISTORY', reason: 'NOT_FINAL' });
  const noAdmission = { ...state, intentAdmissions: new Map([[OP, state.intentAdmissions.get(OP)]]) };
  assert.deepEqual(verifyItem(stateView(noAdmission, SLOT), HISTORY, lapsed), { ok: false, kind: 'FINAL_REFERENCE_NOT_IN_HISTORY', reason: 'NOT_ADMITTED' });
  // Another lapse event at another position: the item's reference is not the history's.
  const moved = { ...state, admissionLapses: new Map([[LAPSED, { intentId: LAPSED, eventId: 'event:consume', position: 5 }]]) };
  const verdict = verifyItem(stateView(moved, SLOT), HISTORY, lapsed);
  assert.equal(verdict.kind, 'FINAL_REFERENCE_NOT_IN_HISTORY');
});

test('verifyItem: a changed member or a changed history field is EVIDENCE_INVALID, with the reason', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  const op = packedItems(c.storage).find((i) => i.operationId === OP);
  const reportName = `${stemOf(OP)}.report.json`, report = JSON.parse(Buffer.from(op.files.find((f) => f.name === reportName).bytes));
  const altered = withFile(op, reportName, new Uint8Array(Buffer.from(JSON.stringify({ ...report, result: { isError: true } }))));
  assert.deepEqual(verifyItem(stateView(state, SLOT), HISTORY, altered), { ok: false, kind: 'EVIDENCE_INVALID', reason: 'REPORT_DIGEST_MISMATCH' });
  const missing = { ...op, files: op.files.filter((f) => f.name !== reportName) };
  assert.deepEqual(verifyItem(stateView(state, SLOT), HISTORY, missing), { ok: false, kind: 'EVIDENCE_INVALID', reason: 'FILES_MISSING' });
  // Every history field counts, not only the final reference and the files (§5.1 items 9, 10; finding 3 of §19).
  for (const history of [{ ...op.history, termsCommitment: H('9') }, { ...op.history, admissionPosition: 2 },
    { ...op.history, retention: { storageId: H('8'), policy: 'default' } }, { ...op.history, reportDigest: H('9') }]) {
    assert.deepEqual(verifyItem(stateView(state, SLOT), HISTORY, { ...op, history }), { ok: false, kind: 'EVIDENCE_INVALID', reason: 'HISTORY_CHANGED' });
  }
});

test('itemSource gives exactly the item\'s members; an absent name refuses', () => {
  const source = itemSource({ files: [{ name: 'a', bytes: new Uint8Array([1]) }] });
  assert.deepEqual([source.names(), [...source.bytes('a')]], [['a'], [1]]);
  assert.throws(() => source.bytes('b'), (e) => e.code === 'PACK_INVALID');
});

// ---------------------------------------------------------------- the format-2 backing (Astra-Sec 052352Z, 052743Z; Astra 052654Z)
/** The per-call facts a format-2 gateway gets, with Core's one-item facts for `request` (built by Core's own function). */
function factsFor(state, op, request) {
  return { intentId: op, admission: state.intentAdmissions.get(op), declaration: state.intentDeclarations.get(op),
    ...(state.intentConsumptions.has(op) ? { consumption: state.intentConsumptions.get(op) } : {}),
    ...(state.admissionLapses.has(op) ? { lapse: state.admissionLapses.get(op) } : {}),
    packedItemFacts: packedItemFacts(state, SLOT, capturePackedItemRequest(request)) };
}
const usedPermit = () => ({ version: 'irontrellis-mcp-recovery-permit/1', operationId: OP, historyId: HISTORY, admissionEventId: 'event:admit1',
  admissionHead: { hash: H('2'), position: 2, canonicalTime: 1000 }, approvedHead: { hash: H('4'), position: 4, canonicalTime: 1000 }, generation: GENERATION, expiresAt: 1 });
const withPermit = (item, permit = usedPermit()) => ({ ...item, files: [...item.files, { name: `${stemOf(OP)}.recovery-used.json`, bytes: new Uint8Array(Buffer.from(JSON.stringify(permit))) }]
  .sort((a, b) => (a.name < b.name ? -1 : 1)) });
const requestFor = (item, permit) => ({ finalPosition: item.history.final.position, ...(permit === undefined ? {} : { permit }) });

test('parity: the facts backing and the full-state backing give the same verdict, item by item and case by case', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  const [op, lapsed] = [OP, LAPSED].map((id) => packedItems(c.storage).find((i) => i.operationId === id));
  const reportName = `${stemOf(OP)}.report.json`;
  const cases = [
    ['reported call', op, undefined], ['lapse', lapsed, undefined],
    ['permit bound', withPermit(op), { approvedPosition: 4, generationId: GENERATION }],
    ['permit, wrong time', withPermit(op, { ...usedPermit(), approvedHead: { hash: H('4'), position: 4, canonicalTime: 999 } }), { approvedPosition: 4, generationId: GENERATION }],
    ['permit, wrong hash', withPermit(op, { ...usedPermit(), approvedHead: { hash: H('9'), position: 4, canonicalTime: 1000 } }), { approvedPosition: 4, generationId: GENERATION }],
    ['permit, beyond the history', withPermit(op, { ...usedPermit(), approvedHead: { hash: H('4'), position: 40, canonicalTime: 1000 } }), { approvedPosition: 40, generationId: GENERATION }],
    ['permit, unknown generation', withPermit(op, { ...usedPermit(), generation: H('8') }), { approvedPosition: 4, generationId: H('8') }],
    ['changed member', withFile(op, reportName, new Uint8Array(Buffer.from('{}'))), undefined],
    ['changed retention', { ...op, history: { ...op.history, retention: { storageId: H('8'), policy: 'default' } } }, undefined],
  ];
  for (const [name, item, permit] of cases) {
    const full = verifyItem(stateView(state, SLOT), HISTORY, item);
    const request = capturePackedItemRequest(requestFor(item, permit));
    const shared = verifyItem(factsView(factsFor(state, item.operationId, request), request, 'sha256'), HISTORY, item);
    assert.deepEqual(shared, full, name);
  }
  assert.deepEqual(verifyItem(stateView(state, SLOT), HISTORY, withPermit(op)), { ok: true }, 'a bound permit verifies');
});

test('the facts answer only the exact request: a changed final position, permit position or generation id refuses (REQUEST_MISMATCH)', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  const op = packedItems(c.storage).find((i) => i.operationId === OP), item = withPermit(op), good = { approvedPosition: 4, generationId: GENERATION };
  const verdict = (asked) => { const request = capturePackedItemRequest(asked); return verifyItem(factsView(factsFor(state, OP, request), request, 'sha256'), HISTORY, item); };
  assert.deepEqual(verdict(requestFor(item, good)), { ok: true });
  const mismatch = { ok: false, kind: 'EVIDENCE_INVALID', reason: 'REQUEST_MISMATCH' };
  assert.deepEqual(verdict({ finalPosition: 6, permit: good }), mismatch, 'another final position, even one inside the history');
  assert.deepEqual(verdict(requestFor(item, { ...good, approvedPosition: 3 })), mismatch, 'another permit position');
  assert.deepEqual(verdict(requestFor(item, { ...good, generationId: H('8') })), mismatch, 'another generation id');
  assert.deepEqual(verdict(requestFor(item, undefined)), mismatch, 'a used permit the request did not name');
  const plain = (asked) => { const request = capturePackedItemRequest(asked); return verifyItem(factsView(factsFor(state, OP, request), request, 'sha256'), HISTORY, op); };
  assert.deepEqual(plain(requestFor(op, good)), mismatch, 'a request naming a permit the item does not hold');
  // Facts that echo another request than the one sent are refused before anything is read.
  const sent = capturePackedItemRequest(requestFor(item, good)), other = capturePackedItemRequest({ finalPosition: 5 });
  assert.throws(() => factsView(factsFor(state, OP, other), sent, 'sha256'), (e) => e.message === 'REQUEST_MISMATCH');
  assert.throws(() => factsView({ intentId: OP }, sent, 'sha256'), (e) => e.message === 'REQUEST_MISMATCH', 'no view at all');
});

test('inherited Object.prototype members never reach the format-2 verifier: permit, packedItemFacts, lapse and consumption stay unread; verdicts unchanged (Astra-Sec 060904Z)', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  const [op, lapsed] = [OP, LAPSED].map((id) => packedItems(c.storage).find((i) => i.operationId === id));
  const verdictFor = (item) => { const request = capturePackedItemRequest(requestFor(item, undefined)); return verifyItem(factsView(factsFor(state, item.operationId, request), request, 'sha256'), HISTORY, item); };
  const before = [verdictFor(op), verdictFor(lapsed)];
  assert.deepEqual(before, [{ ok: true }, { ok: true }]);
  for (const mode of ['getter', 'data']) {
    let reads = 0;
    const keys = ['permit', 'packedItemFacts', 'lapse', 'consumption'];
    for (const key of keys) Object.defineProperty(Object.prototype, key, mode === 'getter'
      ? { get() { reads += 1; return key === 'permit' ? { approvedPosition: 4, generationId: GENERATION } : {}; }, configurable: true }
      : { value: key === 'permit' ? { approvedPosition: 4, generationId: GENERATION } : {}, configurable: true, writable: true });
    try {
      assert.deepEqual([verdictFor(op), verdictFor(lapsed)], before, mode);
      // Facts with no packedItemFacts at all still refuse, whatever Object.prototype holds.
      const request = capturePackedItemRequest(requestFor(op, undefined));
      assert.throws(() => factsView({ intentId: OP }, request, 'sha256'), (e) => e.message === 'REQUEST_MISMATCH', mode);
    } finally { for (const key of keys) delete Object.prototype[key]; }
    assert.equal(reads, 0, mode);
  }
});

test('a valid OWN permit, and none, under an inherited permit (getter without setter, capturing setter, data, read-only data): same answers, nothing read or written through it (Astra 20261111T065649Z)', (t) => {
  const c = setup(t), state = c.state();
  packStorage(contextFor(c.storage, state));
  const op = packedItems(c.storage).find((i) => i.operationId === OP), bound = withPermit(op), good = { approvedPosition: 4, generationId: GENERATION };
  const answers = (item, permit) => {
    const request = capturePackedItemRequest(requestFor(item, permit)), view = factsView(factsFor(state, OP, request), request, 'sha256');
    return JSON.stringify({ verdict: verifyItem(view, HISTORY, item), point: permit === undefined ? null : view.permitPoint(4, GENERATION), retention: view.retentionAt(item.history.final.position), storageBound: view.storageBound(STORAGE_ID) });
  };
  const cases = [['own permit', bound, good], ['no permit', op, undefined]];
  const before = cases.map(([, item, permit]) => answers(item, permit));
  assert.equal(JSON.parse(before[0]).verdict.ok, true, 'the bound permit verifies unplanted');
  const plants = {
    'getter without setter': (count) => ({ get() { count.reads += 1; return { approvedPosition: 9, generationId: GENERATION }; }, configurable: true }),
    'capturing setter': (count) => ({ get() { count.reads += 1; return undefined; }, set() { count.writes += 1; }, configurable: true }),
    data: () => ({ value: { approvedPosition: 9, generationId: GENERATION }, writable: true, configurable: true }),
    'read-only data': () => ({ value: { approvedPosition: 9, generationId: GENERATION }, writable: false, configurable: true }),
  };
  for (const [mode, plant] of Object.entries(plants)) {
    const count = { reads: 0, writes: 0 };
    let after, error;
    Object.defineProperty(Object.prototype, 'permit', plant(count));
    try { after = cases.map(([, item, permit]) => answers(item, permit)); } catch (caught) { error = caught; } finally { delete Object.prototype.permit; }
    assert.equal(error, undefined, `${mode}: ${error?.stack}`);
    assert.deepEqual(after, before, mode);
    assert.deepEqual(count, { reads: 0, writes: 0 }, mode);
  }
});
