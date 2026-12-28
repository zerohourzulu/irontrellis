// B2 packing, step 3 (B2-PACKING-06 §4; Astra-Sec boundary 20261110T180224Z, ruling 20261110T205237Z (b)): publish, commit
// and crash recovery. NON-DESTRUCTIVE: every test also checks that every original file is still there, byte for byte.
// A crash is a real process exit after each durable step (pack-crash-worker.mjs through the live PACK_STEPS seam).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, truncateSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { PACK_STEPS } from '#test-seams';
import { packStorage, provePackedPairs } from '../dist/pack.js';
import { hash } from '../dist/data.js';
import { decodeSegment, encodeSegment, indexName, parseIndex, pendingIndexName, segmentName } from '../dist/pack-format.js';
import { GATEWAY_REFUSAL_ROWS } from '../dist/refusal-rows.js';
import { tracked } from './support/tmp.mjs';
import { observe, watch } from './support/close-sweep.mjs';
import { H, HISTORY, LAPSED, OP, OTHER_STORAGE_ID, STORAGE_ID, contextFor, stateFor, stemOf, storageWithFamilies } from './support/pack-fixture.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const WORKER = fileURLToPath(new URL('./pack-crash-worker.mjs', import.meta.url));
function setup(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'pack-'))));
  t.after(() => { rmSync(root, { recursive: true, force: true }); delete PACK_STEPS.after; });
  const { storage, digest } = storageWithFamilies(root);
  return { root, storage, digest, packed: join(storage, 'packed'), state: () => stateFor(digest) };
}
/** Every file outside packed/ with its bytes: what "originals intact" compares. */
function originals(storage) {
  const out = {};
  const walk = (dir, prefix) => { for (const n of readdirSync(dir).sort()) { if (prefix === '' && n === 'packed') continue; const p = join(dir, n); try { out[prefix + n] = readFileSync(p).toString('base64'); } catch { walk(p, `${prefix}${n}/`); } } };
  walk(storage, '');
  return out;
}
const names = (dir) => (existsSync(dir) ? readdirSync(dir).sort() : []);
const committedOps = (packed) => names(packed).filter((n) => n.endsWith('.index.json')).flatMap((n) => parseIndex(readFileSync(join(packed, n))).items.map((i) => i.operationId)).sort();

test('pack commits one segment holding both finished families; every original stays, byte for byte; a second pack adds nothing', (t) => {
  const c = setup(t), before = originals(c.storage);
  const report = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual([report.committed.length, report.committed[0].seq, report.committed[0].operations.sort(), report.originalsDeleted], [1, 1, [OP, LAPSED].sort(), 0]);
  assert.deepEqual(names(c.packed), [indexName(1), segmentName(1)], 'only the committed pair: no pending name, no temporary');
  assert.deepEqual(originals(c.storage), before, 'non-destructive: every original is still there');
  const index = parseIndex(readFileSync(join(c.packed, indexName(1))));
  const items = decodeSegment(readFileSync(join(c.packed, segmentName(1))), index, { seq: 1, historyId: HISTORY, storageBound: (id) => id === STORAGE_ID });
  const op = items.find((i) => i.operationId === OP);
  assert.deepEqual(op.files.map((f) => f.name).sort(), [`${stemOf(OP)}.attempt.json`, `${stemOf(OP)}.report.json`, `${stemOf(OP)}.request-${op.history.termsCommitment.slice(2)}.json`].sort());
  for (const f of op.files) assert.deepEqual(Buffer.from(f.bytes), readFileSync(join(c.storage, f.name)), `${f.name}: the packed bytes are the original's`);
  assert.deepEqual(op.history.retention, { storageId: STORAGE_ID, policy: 'default' });
  const again = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual([again.committed, names(c.packed)], [[], [indexName(1), segmentName(1)]]);
});

test('an operation that is not final, or has an unknown member, is not packed; the reason is reported and its files stay', (t) => {
  const c = setup(t);
  writeFileSync(join(c.storage, `${stemOf(OP)}.surprise.json`), '{}', { mode: 0o600 });
  const report = packStorage(contextFor(c.storage, stateFor(c.digest, { lapseLater: true })));
  assert.deepEqual(report.committed, []);
  assert.deepEqual(report.ineligible, [{ operationId: OP, reason: 'UNKNOWN_MEMBER surprise.json' }]);
  assert.ok(existsSync(join(c.storage, `${stemOf(OP)}.surprise.json`)));
});

test('a request whose bytes are not the declared terms makes the operation ineligible (REQUEST_INVALID)', (t) => {
  const c = setup(t);
  const request = join(c.storage, readdirSync(c.storage).find((n) => n.startsWith(stemOf(LAPSED)) && n.includes('.request-')));
  const value = JSON.parse(readFileSync(request, 'utf8')); value.terms.arguments.title = 'changed';
  rmSync(request); writeFileSync(request, JSON.stringify(value), { mode: 0o600 });
  const report = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(report.ineligible, [{ operationId: LAPSED, reason: 'REQUEST_INVALID' }]);
  assert.deepEqual(report.committed[0].operations, [OP]);
});

test('without the lease nothing is written to packed/ (the lease is asserted before every change)', (t) => {
  const c = setup(t);
  assert.throws(() => packStorage(contextFor(c.storage, c.state(), () => { throw Object.assign(new Error('lease lost'), { code: 'HOST_NOT_OWNED' }); })), (e) => e.code === 'HOST_NOT_OWNED');
  assert.deepEqual(names(c.packed), []);
});

// ---------------------------------------------------------------- Astra-Sec's contrasts (§8)
test('contrast 1: a name planted at the batch\'s final segment name before it is linked aborts on EEXIST; the planted bytes are unchanged; only this batch\'s own names are removed', (t) => {
  const c = setup(t), before = originals(c.storage);
  PACK_STEPS.after = (step, seq) => { if (step === 'written') writeFileSync(join(c.packed, segmentName(seq)), 'planted', { mode: 0o600 }); };
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_EXISTS');
  delete PACK_STEPS.after;
  assert.deepEqual(names(c.packed), [segmentName(1)], 'no temporary, no pending name: only the planted file');
  assert.equal(readFileSync(join(c.packed, segmentName(1)), 'utf8'), 'planted');
  assert.deepEqual(originals(c.storage), before);
});

test('contrast 2: a restored old pair under another free seq duplicates operations: PACK_DUPLICATE_OPERATION; nothing new is committed', (t) => {
  const c = setup(t);
  packStorage(contextFor(c.storage, c.state()));
  const seg = readFileSync(join(c.packed, segmentName(1))), idx = parseIndex(readFileSync(join(c.packed, indexName(1))));
  const items = decodeSegment(seg, idx, { seq: 1, historyId: HISTORY, storageBound: () => true });
  const copy = encodeSegment({ seq: 2, historyId: HISTORY, storageId: STORAGE_ID }, 1000, items.map((i) => ({ operationId: i.operationId, history: i.history, files: i.files })));
  writeFileSync(join(c.packed, segmentName(2)), copy.bytes, { mode: 0o600 }); writeFileSync(join(c.packed, indexName(2)), copy.indexBytes, { mode: 0o600 });
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_DUPLICATE_OPERATION');
});

test('contrast 3: an uncommitted segment whose original is gone is not committed (UNCOMMITTED_HELD); nothing is deleted', (t) => {
  const c = setup(t);
  assert.equal(spawnSync(process.execPath, ['--conditions=irontrellis-test', WORKER, c.storage, c.digest, 'verified']).status, 77);
  const report = join(c.storage, `${stemOf(OP)}.report.json`), bytes = readFileSync(report);
  rmSync(report);
  const before = originals(c.storage), packedBefore = names(c.packed);
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(r.recovered.map((x) => x.action), ['UNCOMMITTED_HELD']);
  assert.deepEqual(names(c.packed), packedBefore, 'segment and pending index left for inspection');
  assert.ok(!names(c.packed).some((n) => n.endsWith('.index.json')), 'not committed');
  assert.deepEqual(originals(c.storage), before, 'nothing else deleted');
  writeFileSync(report, bytes, { mode: 0o600 });
  const after = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(after.recovered.map((x) => x.action), ['COMMITTED_ON_RECOVERY'], 'with the original back, the same pair commits');
});

for (const step of ['segment-linked', 'verified']) {
  test(`a held segment (killed after "${step}", its report gone) never makes a gap: nothing is published after it, the report says what to do, and pack goes on once the file is back`, (t) => {
    const c = setup(t), early = () => stateFor(c.digest, { lapseLater: true }); // only OP is finished when the pack is killed
    const killed = spawnSync(process.execPath, ['--conditions=irontrellis-test', WORKER, c.storage, c.digest, step, 'early']);
    assert.equal(killed.status, 77, String(killed.stderr));
    const report = join(c.storage, `${stemOf(OP)}.report.json`), bytes = readFileSync(report);
    rmSync(report);
    assert.deepEqual(packStorage(contextFor(c.storage, early())).recovered.map((x) => x.action), ['UNCOMMITTED_HELD']);
    const left = names(c.packed), r = packStorage(contextFor(c.storage, c.state())); // LAPSED is finished now too
    assert.deepEqual([r.committed, names(c.packed)], [[], left], 'no batch after the held segment');
    assert.deepEqual([[...r.held.files].sort(), r.held.waiting], [left, 1]);
    assert.match(r.held.nextStep, /run pack again/);
    assert.deepEqual(packStorage(contextFor(c.storage, c.state())).recovered.map((x) => x.action), ['UNCOMMITTED_HELD'], 'packed/ still loads');
    writeFileSync(report, bytes, { mode: 0o600 });
    const after = packStorage(contextFor(c.storage, c.state()));
    assert.deepEqual([after.recovered.map((x) => x.action), after.committed.map((x) => [x.seq, x.operations]), after.held], [['COMMITTED_ON_RECOVERY'], [[2, [LAPSED]]], undefined]);
    assert.deepEqual(committedOps(c.packed), [OP, LAPSED].sort());
  });
}

/** A third finished operation beside the fixture's two: its request file, and the state in which it was admitted and has lapsed. */
const THIRD = 'mcp:' + '3'.repeat(64);
function withThird(c) {
  const terms = { tool: 'create_ticket', arguments: { title: 'for 3333' } }, termsCommitment = hash(terms), state = c.state(), at = state.events.length;
  writeFileSync(join(c.storage, `${stemOf(THIRD)}.request-${termsCommitment.slice(2)}.json`), JSON.stringify({ version: 'irontrellis-mcp-dispatch-request/1', operationId: THIRD, termsCommitment, role: 'r', tenure: 't', upstream: 'u', terms }), { mode: 0o600 });
  const events = [...state.events, { id: 'event:admit3', type: 'TRANSACTION_INTENT_ADMITTED', data: { intentId: THIRD }, timestamp: 1000 }, { id: 'event:lapse3', type: 'ADMISSION_LAPSE_RECORDED', data: { intentId: THIRD }, timestamp: 1000 }];
  return { ...state, events, eventHistoryHashes: events.map((_, i) => (i === 0 ? HISTORY : H(String(i)))), head: { hash: H(String(at + 1)), position: at + 1, canonicalTime: 1000 },
    intentAdmissions: new Map([...state.intentAdmissions, [THIRD, { ...state.intentAdmissions.get(LAPSED), intentId: THIRD, admissionEventId: 'event:admit3', admissionEventPosition: at, admissionHead: state.head, adapterIdentity: { idempotencyKey: H('8'), submissionFingerprint: H('9') } }]]),
    intentDeclarations: new Map([...state.intentDeclarations, [THIRD, { data: { termsCommitment } }]]),
    admissionLapses: new Map([...state.admissionLapses, [THIRD, { intentId: THIRD, eventId: 'event:lapse3', position: at + 1 }]]) };
}

test('the way out of a gap in packed/ (the files of that number and of every higher number moved out, then pack): intact calls are packed again, and a call whose report is gone is named under ineligible every time', (t) => {
  const c = setup(t), aside = join(c.storage, '..', 'aside');
  packStorage(contextFor(c.storage, { ...c.state(), intentConsumptions: new Map() })); // OP is not finished yet
  packStorage(contextFor(c.storage, c.state()));
  const state = withThird(c), pack = () => packStorage(contextFor(c.storage, state));
  assert.deepEqual(pack().committed.map((x) => [x.seq, x.operations]), [[3, [THIRD]]]);
  // The gap is in the middle: number 2 has no index, and its call has lost its report. Number 1 is whole.
  rmSync(join(c.storage, `${stemOf(OP)}.report.json`)); rmSync(join(c.packed, indexName(2)));
  const gap = (e) => e.reason === 'PACK_INDEX_MISSING', first = [indexName(1), segmentName(1)].map((n) => readFileSync(join(c.packed, n)));
  assert.throws(pack, gap);
  mkdirSync(aside, { mode: 0o700 }); const move = (...moved) => { for (const n of moved) renameSync(join(c.packed, n), join(aside, n)); };
  move(segmentName(2)); assert.throws(pack, gap, 'that number alone is not enough');
  move(indexName(3), segmentName(3)); assert.deepEqual(names(c.packed), [indexName(1), segmentName(1)]);
  const lost = [{ operationId: OP, reason: 'FILES_UNREADABLE' }], r = pack();
  assert.deepEqual([r.committed.map((x) => [x.seq, x.operations]), r.ineligible], [[[2, [THIRD]]], lost]);
  assert.deepEqual(pack().ineligible, lost);
  assert.deepEqual([indexName(1), segmentName(1)].map((n) => readFileSync(join(c.packed, n))), first, 'number 1 stays as it was');
  for (const reason of ['PACK_INDEX_MISSING', 'SEGMENT_MISSING']) assert.match(GATEWAY_REFUSAL_ROWS.PACK_TAMPERED.reasons[reason].nextStep, /only copy of a call.*names the others under ineligible; a later snapshot does not name them\.$/);
});

// Snapshot /2 (§14, SNAPSHOT2-CHOICES-02): names are counted against the bound before any file is opened, so these plants
// use sequence number 3, the highest two admissions allow; a name above it refuses on its name alone (row after the loop).
for (const [name, make] of [
  ['an unknown name', (p) => writeFileSync(join(p, 'notes.txt'), 'x', { mode: 0o600 })],
  ['a directory', (p) => mkdirSync(join(p, segmentName(3)), { mode: 0o700 })],
  ['a symlink', (p) => symlinkSync('/etc/hosts', join(p, segmentName(3)))],
  ['a group-readable file', (p) => { writeFileSync(join(p, segmentName(3)), 'x', { mode: 0o600 }); chmodSync(join(p, segmentName(3)), 0o640); }],
  ['an oversized pending index', (p) => { writeFileSync(join(p, pendingIndexName(3)), '', { mode: 0o600 }); truncateSync(join(p, pendingIndexName(3)), 256 * 1024 + 1); }],
  ['a file with three links', (p) => { writeFileSync(join(p, segmentName(3)), 'x', { mode: 0o600 }); linkSync(join(p, segmentName(3)), join(p, '.tmp-' + 'a'.repeat(32))); linkSync(join(p, segmentName(3)), join(p, '.tmp-' + 'b'.repeat(32))); }],
]) {
  test(`contrast 5: ${name} in packed/ refuses the namespace (PACK_UNKNOWN_ENTRY); nothing is committed`, { skip: (name === "a symlink" && WIN_SKIP_SYMLINK) || (name === "a group-readable file" && WIN_SKIP_MODES) }, (t) => {
    const c = setup(t);
    mkdirSync(c.packed, { mode: 0o700 }); make(c.packed);
    const planted = names(c.packed);
    assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_UNKNOWN_ENTRY');
    assert.deepEqual(names(c.packed), planted, 'nothing was added: no segment, no index, no temporary');
  });
}

test('§14: a name above the sequence bound refuses on its name alone (PACK_NAMESPACE_TOO_LARGE), before any file is opened; nothing is committed', (t) => {
  const c = setup(t);
  mkdirSync(c.packed, { mode: 0o700 });
  mkdirSync(join(c.packed, segmentName(9)), { mode: 0o700 }); // a directory: an lstat would refuse it, so the bound must come first
  const planted = names(c.packed);
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_NAMESPACE_TOO_LARGE' && e.reason === 'SEGMENT');
  assert.deepEqual(names(c.packed), planted);
});

test('a segment naming a storage id never bound to this slot refuses (PACK_FOREIGN_STORAGE)', (t) => {
  const c = setup(t);
  packStorage(contextFor(c.storage, c.state()));
  const items = decodeSegment(readFileSync(join(c.packed, segmentName(1))), parseIndex(readFileSync(join(c.packed, indexName(1)))), { seq: 1, historyId: HISTORY, storageBound: () => true });
  rmSync(join(c.packed, segmentName(1))); rmSync(join(c.packed, indexName(1)));
  const foreign = encodeSegment({ seq: 1, historyId: HISTORY, storageId: OTHER_STORAGE_ID }, 1000, items.map((i) => ({ operationId: i.operationId, history: i.history, files: i.files })));
  writeFileSync(join(c.packed, segmentName(1)), foreign.bytes, { mode: 0o600 }); writeFileSync(join(c.packed, indexName(1)), foreign.indexBytes, { mode: 0o600 });
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_FOREIGN_STORAGE');
});

// ---------------------------------------------------------------- recovery rows (§4.4) and a crash after every step
test('recovery: a pending index with no segment is removed; a final index with no segment is MISSING_EVIDENCE and kept, its seq occupied', (t) => {
  const c = setup(t);
  packStorage(contextFor(c.storage, c.state()));
  rmSync(join(c.packed, segmentName(1)));
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual([r.recovered[0].action, r.missingEvidence.sort(), r.committed], ['MISSING_EVIDENCE', [OP, LAPSED].sort(), []]);
  assert.ok(existsSync(join(c.packed, indexName(1))), 'the final index is never removed automatically');
  // Sequence number 3: the highest two admissions allow (§14); 5 would refuse on its name before recovery runs.
  writeFileSync(join(c.packed, pendingIndexName(3)), '{}', { mode: 0o600 });
  const r2 = packStorage(contextFor(c.storage, c.state()));
  assert.ok(r2.recovered.some((x) => x.seq === 3 && x.action === 'PENDING_REMOVED'));
  assert.equal(existsSync(join(c.packed, pendingIndexName(3))), false);
});

for (const step of ['written', 'segment-linked', 'pending-linked', 'temporaries-unlinked', 'verified', 'prelink-checked', 'linked', 'final-linked', 'pending-unlinked']) {
  test(`a crash right after "${step}": the next pack reaches exactly one committed pair with both operations; no original is lost`, (t) => {
    const c = setup(t), before = originals(c.storage);
    const crashed = spawnSync(process.execPath, ['--conditions=irontrellis-test', WORKER, c.storage, c.digest, step], { encoding: 'utf8' });
    assert.equal(crashed.status, 77, crashed.stderr);
    assert.deepEqual(originals(c.storage), before, 'the crash lost no original');
    packStorage(contextFor(c.storage, c.state()));
    assert.deepEqual(committedOps(c.packed), [OP, LAPSED].sort());
    assert.ok(names(c.packed).every((n) => n.endsWith('.jsonl') || n.endsWith('.index.json')), `no pending name or temporary left: ${names(c.packed)}`);
    assert.equal(names(c.packed).filter((n) => n.endsWith('.index.json')).length, 1, 'one committed pair');
    assert.deepEqual(originals(c.storage), before, 'still non-destructive');
  });
}

// ---------------------------------------------------------------- §2.1.3 barrier chain, §2.1.4 used permit (edition 04 contrast 9)
test('a malformed name in the operation\'s barrier folder makes it ineligible (BARRIER_CHAIN_INVALID); the folder stays', (t) => {
  const c = setup(t);
  const folder = join(c.storage, 'barriers', stemOf(OP));
  mkdirSync(folder, { recursive: true, mode: 0o700 }); chmodSync(join(c.storage, 'barriers'), 0o700);
  writeFileSync(join(folder, 'barrier-x.json'), '{}', { mode: 0o600 });
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(r.ineligible, [{ operationId: OP, reason: 'BARRIER_CHAIN_INVALID' }]);
  assert.ok(existsSync(join(folder, 'barrier-x.json')));
});

const usedPermit = (overrides = {}) => ({ version: 'irontrellis-mcp-recovery-permit/1', operationId: OP, historyId: HISTORY, admissionEventId: 'event:admit1',
  admissionHead: { hash: H('2'), position: 2, canonicalTime: 1000 }, approvedHead: { hash: H('5'), position: 5, canonicalTime: 1000 }, generation: H('7'), expiresAt: 9e12, ...overrides });
for (const [name, permit, reason] of [
  ['a used permit bound to this operation, history, admission and slot generation', usedPermit(), undefined],
  ['a used permit naming another admission head', usedPermit({ admissionHead: { hash: H('9'), position: 2, canonicalTime: 1000 } }), 'PERMIT_BINDING_MISMATCH'],
  ['a used permit whose approved head is before the admission', usedPermit({ approvedHead: { hash: H('1'), position: 1, canonicalTime: 1000 } }), 'PERMIT_BINDING_MISMATCH'],
  ['a used permit whose approved head is not a head of this history', usedPermit({ approvedHead: { hash: H('e'), position: 5, canonicalTime: 1000 } }), 'PERMIT_BINDING_MISMATCH'],
  ['a used permit with a generation not recorded for this slot', usedPermit({ generation: H('8') }), 'PERMIT_BINDING_MISMATCH'],
]) {
  test(`${name}: ${reason === undefined ? 'packed with its family' : `ineligible (${reason})`}`, (t) => {
    const c = setup(t);
    writeFileSync(join(c.storage, `${stemOf(OP)}.recovery-used.json`), JSON.stringify(permit), { mode: 0o600 });
    const r = packStorage(contextFor(c.storage, c.state()));
    if (reason === undefined) {
      assert.ok(r.committed[0].operations.includes(OP));
      const items = decodeSegment(readFileSync(join(c.packed, segmentName(1))), parseIndex(readFileSync(join(c.packed, indexName(1)))), { seq: 1, historyId: HISTORY, storageBound: () => true });
      assert.ok(items.find((i) => i.operationId === OP).files.some((f) => f.name.endsWith('.recovery-used.json')));
    } else assert.deepEqual(r.ineligible, [{ operationId: OP, reason }]);
    assert.ok(existsSync(join(c.storage, `${stemOf(OP)}.recovery-used.json`)), 'the permit file stays');
  });
}

// ---------------------------------------------------------------- Astra-Sec 20261111T025403Z AMEND on 4cbfa56: F1-F4 and the zero-member lapse
test('F1: a failure after the final index is linked keeps the segment; the next pack finishes the commit (COMMIT_FINISHED)', (t) => {
  const c = setup(t), before = originals(c.storage);
  PACK_STEPS.after = (step) => { if (step === 'final-linked') throw new Error('injected failure after the durable commit'); };
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), /injected failure after the durable commit/);
  delete PACK_STEPS.after;
  assert.ok(names(c.packed).includes(segmentName(1)) && names(c.packed).includes(indexName(1)), `the committed pair stays whole: ${names(c.packed)}`);
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(r.recovered.map((x) => x.action), ['COMMIT_FINISHED']);
  assert.deepEqual(names(c.packed), [indexName(1), segmentName(1)]);
  assert.deepEqual(committedOps(c.packed), [OP, LAPSED].sort());
  assert.deepEqual(originals(c.storage), before, 'non-destructive');
});

/** Same length, different bytes: flip one hex digit of the index's segmentSha256 (the inode stays the same). */
const flipHex = (bytes) => { const b = Buffer.from(bytes), at = b.indexOf('"segmentSha256":"0x') + 19; b[at] = b[at] === 0x30 ? 0x31 : 0x30; return b; };

test('F2: a pending index swapped for another inode after verification is refused before the link (PACK_TAMPERED); no final index', (t) => {
  const c = setup(t), before = originals(c.storage);
  PACK_STEPS.after = (step, seq) => {
    if (step !== 'verified') return;
    const path = join(c.packed, pendingIndexName(seq)), other = join(c.root, 'swap.json');
    writeFileSync(other, readFileSync(path), { mode: 0o600 }); renameSync(other, path); // a new inode, made while the old one lives
  };
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_TAMPERED');
  delete PACK_STEPS.after;
  assert.ok(!names(c.packed).some((n) => n.endsWith('.index.json')), `no final index: ${names(c.packed)}`);
  assert.deepEqual(originals(c.storage), before, 'non-destructive');
});

for (const [step, label, change] of [
  ['verified', 'its bytes changed in place (same length) after verification', (path) => writeFileSync(path, flipHex(readFileSync(path)))],
  ['prelink-checked', 'its bytes changed in place after the pre-link check, before the link', (path) => writeFileSync(path, flipHex(readFileSync(path)))],
  ['linked', 'the final name holds the linked inode with other bytes', (path) => writeFileSync(path, flipHex(readFileSync(path)))],
  ['linked', 'the final name holds the linked inode with its bytes but another mtime', (path) => utimesSync(path, new Date('2001-01-01T00:00:00Z'), new Date('2001-01-01T00:00:00Z'))],
]) {
  test(`F2: ${label}: PACK_TAMPERED, no wall-clock wait; originals stay`, (t) => {
    const c = setup(t), before = originals(c.storage);
    PACK_STEPS.after = (s, seq) => { if (s === step) change(join(c.packed, step === 'linked' ? indexName(seq) : pendingIndexName(seq))); };
    assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_TAMPERED');
    delete PACK_STEPS.after;
    if (step !== 'verified') assert.ok(names(c.packed).includes(segmentName(1)), 'after the link the pair is kept (F1): the segment stays for diagnosis');
    assert.deepEqual(originals(c.storage), before, 'non-destructive');
  });
}

test('F2: identity is compared as BigInt: two file ids that collide as Numbers are different files', async () => {
  const { sameFile } = await import('../dist/data.js');
  const base = { dev: 1n, nlink: 1n, size: 10n, mtimeNs: 5n, ctimeNs: 6n };
  const a = { ...base, ino: 2n ** 53n }, b = { ...base, ino: 2n ** 53n + 1n };
  assert.equal(Number(a.ino), Number(b.ino), 'the Number conversion collides');
  assert.equal(sameFile(a, b), false);
  assert.equal(sameFile(a, { ...a }), true);
  assert.equal(sameFile(a, { ...a, ctimeNs: 7n }), false, 'nanosecond timestamps count');
});

test('F2: the unlink-ownership predicate is BigInt: ids that collide as Numbers are not the owned file', async () => {
  const { sameFile, OWNED_FIELDS } = await import('../dist/data.js');
  const base = { dev: 1n, nlink: 1n, size: 10n, mtimeNs: 5n, ctimeNs: 6n };
  const recorded = { ...base, ino: 2n ** 53n }, other = { ...base, ino: 2n ** 53n + 1n };
  assert.equal(Number(recorded.ino), Number(other.ino), 'the Number conversion collides');
  assert.deepEqual([...OWNED_FIELDS], ['dev', 'ino', 'size', 'mtimeNs']);
  assert.equal(sameFile(other, recorded, OWNED_FIELDS), false, 'a colliding inode is not the owned file');
  assert.equal(sameFile({ ...recorded, nlink: 2n, ctimeNs: 9n }, recorded, OWNED_FIELDS), true, 'own link/unlink calls change only nlink and ctime');
});

test('F2: unlinkOwn leaves a name untouched unless it is exactly the recorded file (BigInt dev, ino, size, mtimeNs)', async (t) => {
  const { unlinkOwn } = await import('../dist/pack.js');
  const { exactIdentityOf } = await import('../dist/data.js');
  const c = setup(t), path = join(c.root, 'owned.json');
  writeFileSync(path, '{"a":1}', { mode: 0o600 });
  const recorded = exactIdentityOf(lstatSync(path, { bigint: true }));
  assert.equal(unlinkOwn(path, { ...recorded, ino: recorded.ino + 1n }), false, 'another inode');
  assert.equal(unlinkOwn(path, { ...recorded, mtimeNs: recorded.mtimeNs + 1n }), false, 'changed content time');
  assert.equal(unlinkOwn(path, { ...recorded, size: recorded.size + 1n }), false, 'changed size');
  assert.ok(existsSync(path), 'untouched');
  assert.equal(unlinkOwn(path, recorded), true);
  assert.equal(existsSync(path), false);
});

test('F2 (042359Z): unlinkOwn needs all six fields: a name with only its ctime or nlink changed is not owned and stays', async (t) => {
  const { unlinkOwn } = await import('../dist/pack.js');
  const { exactIdentityOf, sameFile, OWNED_FIELDS } = await import('../dist/data.js');
  const c = setup(t), path = join(c.root, 'owned-ctime.json');
  writeFileSync(path, '{"a":1}', { mode: 0o600 });
  const recorded = exactIdentityOf(lstatSync(path, { bigint: true }));
  // chmod to the same mode changes the ctime only (utimes with a Date would round the mtime to milliseconds).
  const until = Date.now() + 5; while (Date.now() < until) { /* let the clock move past the create */ }
  // f21 round 3: on Windows chmod only toggles the read-only attribute, so 0600 on a writable file changes nothing there;
  // setting it and clearing it again moves the change time alone (NTFS ChangeTime), as the same-mode chmod does elsewhere.
  if (process.platform === 'win32') chmodSync(path, 0o400);
  chmodSync(path, 0o600);
  const now = exactIdentityOf(lstatSync(path, { bigint: true }));
  assert.equal(sameFile(now, recorded, OWNED_FIELDS), true, 'same dev, ino, size and mtimeNs');
  assert.notEqual(now.ctimeNs, recorded.ctimeNs, 'the ctime changed');
  assert.equal(unlinkOwn(path, recorded), false, 'a changed ctime alone is not the owned file');
  assert.equal(unlinkOwn(path, { ...now, nlink: now.nlink + 1n }), false, 'a different nlink alone is not the owned file');
  assert.equal(unlinkOwn(path, { ...now, ctimeNs: now.ctimeNs + 1n }), false);
  assert.ok(existsSync(path), 'untouched');
  assert.equal(unlinkOwn(path, now), true, 'the exact current identity unlinks');
});

test('F2 (042359Z): relinked refreshes identity after an own link or unlink: same content, nlink moved by exactly one', async (t) => {
  const { relinked } = await import('../dist/pack.js');
  const { exactIdentityOf } = await import('../dist/data.js');
  const c = setup(t), a = join(c.root, 'a.json'), b = join(c.root, 'b.json');
  writeFileSync(a, '{"a":1}', { mode: 0o600 });
  const first = exactIdentityOf(lstatSync(a, { bigint: true }));
  linkSync(a, b);
  const both = relinked(a, first, 1n);
  assert.equal(both.nlink, 2n);
  assert.throws(() => relinked(a, first, -1n), (e) => e.code === 'PACK_TAMPERED', 'the wrong direction refuses');
  rmSync(b);
  const single = relinked(a, both, -1n);
  assert.equal(single.nlink, 1n);
  writeFileSync(a, '{"a":2}');
  assert.throws(() => relinked(a, single, 1n), (e) => e.code === 'PACK_TAMPERED', 'changed content refuses');
});

test('F2 (042359Z): a failure right after the pending link still cleans up every name the batch made (refreshed identities)', (t) => {
  const c = setup(t), before = originals(c.storage);
  PACK_STEPS.after = (step) => { if (step === 'pending-linked') throw new Error('injected failure after the pending link'); };
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), /injected failure after the pending link/);
  delete PACK_STEPS.after;
  assert.deepEqual(names(c.packed), [], `the segment, the pending index and both temporaries were removed: ${names(c.packed)}`);
  assert.deepEqual(originals(c.storage), before, 'non-destructive');
  packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(committedOps(c.packed), [OP, LAPSED].sort(), 'the next pack commits normally');
});

test('F2: the final name is compared with its read descriptor on all six fields (a nlink or ctime difference alone refuses)', async () => {
  const { sameFile } = await import('../dist/data.js');
  const descriptor = { dev: 3n, ino: 4n, nlink: 2n, size: 9n, mtimeNs: 7n, ctimeNs: 8n };
  assert.equal(sameFile({ ...descriptor }, descriptor), true);
  for (const f of ['dev', 'ino', 'nlink', 'size', 'mtimeNs', 'ctimeNs']) assert.equal(sameFile({ ...descriptor, [f]: descriptor[f] + 1n }, descriptor), false, f);
});

test('recovery: a committed index whose pending name and segment are both left is COMMIT_FINISHED and MISSING_EVIDENCE in one run', (t) => {
  const c = setup(t);
  assert.equal(spawnSync(process.execPath, ['--conditions=irontrellis-test', WORKER, c.storage, c.digest, 'final-linked']).status, 77);
  rmSync(join(c.packed, segmentName(1)));
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(r.recovered.slice(0, 2).map((x) => x.action), ['COMMIT_FINISHED', 'MISSING_EVIDENCE']);
  assert.deepEqual([...r.recovered[1].operations].sort(), [OP, LAPSED].sort());
});

test('F3: recovery never commits an uncommitted segment whose item history differs from replay (UNCOMMITTED_HELD)', (t) => {
  const c = setup(t), before = originals(c.storage);
  assert.equal(spawnSync(process.execPath, ['--conditions=irontrellis-test', WORKER, c.storage, c.digest, 'temporaries-unlinked']).status, 77);
  // Same files, same tagged final, one changed history field (LAPSED's admission position 4 -> 2); the index is rebuilt.
  const seg = join(c.packed, segmentName(1)), text = readFileSync(seg, 'utf8');
  assert.equal(text.split('"admissionPosition":4').length, 2, 'exactly one item carries position 4');
  rmSync(seg); writeFileSync(seg, text.replace('"admissionPosition":4', '"admissionPosition":2'), { mode: 0o600 });
  rmSync(join(c.packed, pendingIndexName(1)));
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(r.recovered.map((x) => [x.action, x.operations]), [['UNCOMMITTED_HELD', [LAPSED]]]);
  assert.ok(!names(c.packed).some((n) => n.endsWith('.index.json')), `never committed: ${names(c.packed)}`);
  assert.deepEqual(originals(c.storage), before, 'non-destructive');
});

for (const [label, plant] of [
  ['five temporaries (§14 allows 4; B2 allowed 2)', (p) => { for (const ch of 'abcde') writeFileSync(join(p, '.tmp-' + ch.repeat(32)), 'x', { mode: 0o600 }); }],
  ['more pending indexes than H + 1', (p) => { for (let n = 1; n <= 4; n++) writeFileSync(join(p, pendingIndexName(n)), '{}', { mode: 0o600 }); }],
  ['more final indexes without segments than H + 1', (p) => { for (let n = 1; n <= 4; n++) writeFileSync(join(p, indexName(n)), '{}', { mode: 0o600 }); }],
]) {
  test(`F4: ${label} refuses PACK_NAMESPACE_TOO_LARGE before any read or change`, (t) => {
    const c = setup(t), before = originals(c.storage);
    mkdirSync(c.packed, { mode: 0o700 }); plant(c.packed);
    const planted = names(c.packed);
    assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'PACK_NAMESPACE_TOO_LARGE');
    assert.deepEqual(names(c.packed), planted, 'nothing removed or added');
    assert.deepEqual(originals(c.storage), before);
  });
}

test('a no-dispatch lapse with no file at all is packed as a zero-member item (not PACK_INVALID)', (t) => {
  const c = setup(t);
  for (const n of readdirSync(c.storage)) if (n.startsWith(stemOf(LAPSED))) rmSync(join(c.storage, n));
  const r = packStorage(contextFor(c.storage, c.state()));
  assert.deepEqual(r.ineligible, []);
  assert.deepEqual(committedOps(c.packed), [OP, LAPSED].sort());
  const index = parseIndex(readFileSync(join(c.packed, indexName(1))));
  const items = decodeSegment(readFileSync(join(c.packed, segmentName(1))), index, { seq: 1, historyId: HISTORY, storageBound: (id) => id === STORAGE_ID });
  assert.deepEqual(items.find((i) => i.operationId === LAPSED).files, []);
});

test('S9: pack keeps going with 4,096 live orphans and refuses 4,097 with RECORD_CAPACITY {LIVE_ORPHANS}, writing nothing (the census snapshot /2 uses)', (t) => {
  const c = setup(t), present = readdirSync(c.storage).length;
  // Each orphan is a root file that belongs to no admitted call: the two families (6 files) are not orphans.
  const orphan = (n) => join(c.storage, `${n.toString(16).padStart(64, '0')}.report.json`);
  const familyFiles = present;
  for (let n = 0; n < 4096; n += 1) writeFileSync(orphan(n), '{}', { mode: 0o600 });
  writeFileSync(orphan(4096), '{}', { mode: 0o600 });
  const before = originals(c.storage);
  assert.throws(() => packStorage(contextFor(c.storage, c.state())), (e) => e.code === 'RECORD_CAPACITY' && e.reason === 'LIVE_ORPHANS');
  assert.deepEqual(names(c.packed), [], 'nothing written in packed/');
  assert.deepEqual(originals(c.storage), before, 'every original untouched');
  rmSync(orphan(4096));
  const report = packStorage(contextFor(c.storage, c.state()));
  assert.equal(report.committed.length, 1, `4,096 orphans (plus ${familyFiles} family files) are kept and packing goes on`);
});

// B3-S1-PACKCLOSE-01 / B3-E-03 ruling 2, corrected for PCQ-88E-01..03 (Astra-Review 220609Z, Astra-Sec 215901Z): pack at
// close's work-admission budget. The clock does not advance by reads: performance.now() reads 0 until a chosen event (a
// file of a chosen operation is opened, or a pair file is opened), then reads far past the deadline (1). So the deadline
// passes in the middle of real work (selection, pair checks), and the oracle is what is read, encoded or written after it.
// Past the deadline nothing new starts and nothing unseen is read; the deferral carries the budget and a count only when it
// is known; `pack` (no deadline) then completes the rest.
function eventClock(t, root) {
  const fs = createRequire(import.meta.url)('node:fs'), real = fs.openSync, realNow = performance.now, realReaddir = fs.readdirSync, realOpendir = fs.opendirSync;
  const stems = [], opened = new Map(), listings = [];
  let expired = false, trigger = () => false;
  // PCQ-200-01: directory listings too, so expiry can fall in the root index, and a packed/ traversal after expiry is seen.
  const listed = (kind, path) => { if (typeof path !== 'string') return; listings.push({ kind, path, afterExpiry: expired }); if (!expired && trigger(path, stems, kind)) expired = true; };
  fs.readdirSync = function watchedReaddir(path, ...rest) { listed('readdir', path); return realReaddir.call(this, path, ...rest); };
  fs.opendirSync = function watchedOpendir(path, ...rest) { listed('opendir', path); return realOpendir.call(this, path, ...rest); };
  fs.openSync = function watched(path, ...rest) {
    if (typeof path === 'string') {
      // f21 round 3: either separator (Windows paths join with a backslash).
      const m = /^([0-9a-f]{64})\./.exec(path.startsWith(root + '/') || path.startsWith(root + '\\') ? path.slice(root.length + 1) : '');
      if (m !== null) { if (!opened.has(m[1])) stems.push(m[1]); opened.set(m[1], (opened.get(m[1]) ?? 0) + 1); }
      if (!expired && trigger(path, stems)) expired = true;
    }
    return real.call(this, path, ...rest);
  };
  syncBuiltinESMExports();
  performance.now = () => (expired ? 1e12 : 0);
  t.after(() => { fs.openSync = real; fs.readdirSync = realReaddir; fs.opendirSync = realOpendir; syncBuiltinESMExports(); performance.now = realNow; });
  return { on: (f) => { trigger = f; expired = false; stems.length = 0; opened.clear(); listings.length = 0; }, stems, opened, listings, expired: () => expired, off: () => { trigger = () => false; expired = false; } };
}
const BUDGET = { deadline: 1, budgetMs: 1200 };
test('close budget: zero defers before recovery with nothing written and no count claimed; ample packs as pack does', (t) => {
  const c = setup(t);
  let report = packStorage({ ...contextFor(c.storage, c.state()), deadline: 0, budgetMs: 0 });
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'BEFORE_RECOVERY', budgetMs: 0, itemsKnown: false });
  assert.deepEqual([report.committed.length, names(c.packed)], [0, []], 'nothing written');
  report = packStorage({ ...contextFor(c.storage, c.state()), deadline: performance.now() + 1e9, budgetMs: 1200 });
  assert.equal(report.deferred, undefined, 'an ample budget defers nothing');
  assert.equal(report.committed.length, 1);
});
test('PCQ-88E-01: the deadline passing while the first operation is examined stops selection: the next operation is never read, nothing is encoded or written, no count is claimed; pack then commits both', (t) => {
  const c = setup(t), before = originals(c.storage), clock = eventClock(t, c.storage);
  clock.on((path, stems) => stems.length === 1);                       // the first file of the first operation examined
  const report = packStorage({ ...contextFor(c.storage, c.state()), ...BUDGET });
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'DURING_SELECTION', budgetMs: 1200, itemsKnown: false });
  assert.equal(clock.stems.length, 1, 'the second operation was not read');
  assert.deepEqual([report.committed.length, names(c.packed)], [0, []], 'no pair, no pending name, no temporary');
  clock.off();
  const full = packStorage(contextFor(c.storage, c.state()));
  assert.equal(full.deferred, undefined);
  assert.deepEqual(full.committed.map((x) => x.operations.sort()), [[OP, LAPSED].sort()]);
  assert.deepEqual(originals(c.storage), before, 'non-destructive throughout');
});
// PCQ-200-01 structural: a stop exactly where selection has finished (the first checkpoint after it, through the live
// CLOSE_BUDGET seam). With a per-item checkpoint before the retention scan, a deadline passing while the last operation's files
// are read now stops inside that operation (DURING_SELECTION, the row above), so the stop is placed directly.
const AMPLE = { deadline: 1e15, budgetMs: 1200 };
function stopAt(t, id) {
  let expired = () => false;
  const w = watch(t, () => expired()), seen = observe(t, (i, at) => at === id);
  expired = () => seen.expiredAt() !== undefined;
  return { w, seen, done: () => { seen.stop(); w.stop(); } };
}
test('PCQ-88E-01: the deadline passing after selection defers before any encoding or publication, with the exact count of selected items; pack then commits them', (t) => {
  const c = setup(t), stop = stopAt(t, 'next-seq');
  const report = packStorage({ ...contextFor(c.storage, c.state()), ...AMPLE });
  stop.done();
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'BEFORE_BATCH', budgetMs: 1200, itemsKnown: true, items: 2 });
  assert.deepEqual([report.committed.length, names(c.packed)], [0, []]);
  assert.equal(packStorage(contextFor(c.storage, c.state())).committed.length, 1);
});
test('PCQ-200-01: the deadline passing during the root index defers before selection: the admission keys are not sorted and no operation is read', (t) => {
  // The root index is the last readdir of the storage root before selection. Count those listings in a full run on an identical
  // twin case, then expire on the last one in the deferred run.
  const twin = setup(t), counter = eventClock(t, twin.storage);
  counter.on(() => false);
  const byStage = [];
  counter.on((path, stems, kind) => { if (kind === 'readdir' && path === twin.storage) byStage.push(stems.length); return false; });
  packStorage({ ...contextFor(twin.storage, twin.state()), deadline: 1e15, budgetMs: 1200 });
  const beforeSelection = byStage.filter((n) => n === 0).length;
  assert.ok(beforeSelection >= 1, `the storage root is listed before selection (${JSON.stringify(byStage)})`);
  counter.off();
  const c = setup(t), clock = eventClock(t, c.storage);
  let seen = 0;
  clock.on((path, stems, kind) => kind === 'readdir' && path === c.storage && ++seen === beforeSelection);
  const report = packStorage({ ...contextFor(c.storage, c.state()), ...BUDGET });
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'BEFORE_SELECTION', budgetMs: 1200, itemsKnown: false });
  assert.deepEqual(clock.stems, [], 'no operation family was read');
  assert.deepEqual([report.committed.length, names(c.packed)], [0, []]);
});
test('PCQ-200-01: with packed/ present, a stop right after selection does not traverse packed/ again; the deferral comes before any encoding', (t) => {
  const c = setup(t);
  mkdirSync(c.packed, { mode: 0o700 });                                  // an existing (empty) namespace
  const stop = stopAt(t, 'next-seq');
  const report = packStorage({ ...contextFor(c.storage, c.state()), ...AMPLE });
  stop.done();
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'BEFORE_BATCH', budgetMs: 1200, itemsKnown: true, items: 2 });
  assert.deepEqual(stop.w.after, [], 'nothing listed (packed/ included) and no history or admission pass after the stop');
  assert.deepEqual(names(c.packed), [], 'nothing written');
  assert.equal(packStorage(contextFor(c.storage, c.state())).committed.length, 1, 'pack then commits both');
});
test('Astra-Sec 065024Z: the deadline passing during the last pair check stops before the storage census: the record directory is not streamed', (t) => {
  const c = setup(t);
  packStorage(contextFor(c.storage, c.state()));                       // one committed pair to check
  const clock = eventClock(t, c.storage);
  clock.on((path) => path.endsWith(indexName(1)));
  const report = packStorage({ ...contextFor(c.storage, c.state()), ...BUDGET });
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'BEFORE_SELECTION', budgetMs: 1200, itemsKnown: false });
  assert.deepEqual(clock.listings.filter((l) => l.afterExpiry && l.path === c.storage), [], 'the storage root (the census) was not listed after the deadline');
  assert.deepEqual(clock.stems, [], 'no operation family was read');
});
test('Astra-Sec 091007Z: with a non-empty recovered-missing list, the deadline passing during the last pair check stops before the missing operations are merged', (t) => {
  const c = setup(t);
  packStorage(contextFor(c.storage, stateFor(c.digest, { lapseLater: true })));   // seg 1: OP only (LAPSED not yet lapsed)
  packStorage(contextFor(c.storage, c.state()));                                  // seg 2: LAPSED
  assert.deepEqual(names(c.packed).filter((n) => /^seg-\d{8}\.index\.json$/.test(n)), [indexName(1), indexName(2)]);
  rmSync(join(c.packed, segmentName(1)));                                          // seg 1's evidence is missing: recovery reports OP
  const clock = eventClock(t, c.storage);
  clock.on((path) => path.endsWith(segmentName(2)));                               // the last pair check (seg 2) ends past the deadline
  const realAdd = Set.prototype.add, mergedAfter = [];
  Set.prototype.add = function watchedAdd(v) { if (v === OP && clock.expired()) mergedAfter.push(v); return realAdd.call(this, v); };
  t.after(() => { Set.prototype.add = realAdd; });
  let report;
  try { report = packStorage({ ...contextFor(c.storage, c.state()), ...BUDGET }); } finally { Set.prototype.add = realAdd; }
  assert.deepEqual(report.missingEvidence, [OP], 'recovery reported the missing operation');
  assert.equal(report.deferred?.stage, 'BEFORE_SELECTION', JSON.stringify(report.deferred));
  assert.deepEqual(mergedAfter, [], 'the recovered missing operations were not merged after the deadline');
  assert.deepEqual(clock.listings.filter((l) => l.afterExpiry && l.path === c.storage), [], 'no census after the deadline');
});
// The source-order row of 8203558 is replaced by packclose-03: the exact checkpoint list of every unit on the close path
// (helpers included), the successive-observation sweep, and the one-mechanism row.
test('close budget: the deadline passing during a read-only pair check defers before selection; no operation is read', (t) => {
  const c = setup(t);
  packStorage(contextFor(c.storage, c.state()));                       // one committed pair to check
  const clock = eventClock(t, c.storage);
  clock.on((path) => path.endsWith(indexName(1)));
  const report = packStorage({ ...contextFor(c.storage, c.state()), ...BUDGET });
  assert.deepEqual(report.deferred, { reason: 'CLOSE_BUDGET', stage: 'BEFORE_SELECTION', budgetMs: 1200, itemsKnown: false });
  assert.deepEqual(clock.stems, [], 'no operation family was read');
  assert.equal(report.committed.length, 0);
});

// B3-E-03 ruling 3: pair proofs per lease, reused only by exact file identity. The observable is how many times a run opens
// the segment file: fs.openSync is wrapped (and synced into the ESM bindings) only to count, never to change behaviour.
// (Any chmod or touch changes ctime, which is part of the identity, so the counter, not a mode change, shows the reuse.)
function segmentOpens(t, name) {
  const fs = createRequire(import.meta.url)('node:fs'), real = fs.openSync;
  let n = 0;
  fs.openSync = function counted(path, ...rest) { if (typeof path === 'string' && path.endsWith(name)) n += 1; return real.call(this, path, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = real; syncBuiltinESMExports(); });
  return () => { const v = n; n = 0; return v; };
}
test('ruling 3: a pair proven under a lease is reused by exact identity; a new lease, a changed identity or altered bytes check it again; a proven index that is gone refuses', (t) => {
  const c = setup(t), lease = {}, other = {}, seg = join(c.packed, segmentName(1));
  packStorage({ ...contextFor(c.storage, c.state()), registry: lease });       // commits seg 1 (a new commit is not registered)
  const opens = segmentOpens(t, segmentName(1));
  assert.deepEqual(provePackedPairs({ ...contextFor(c.storage, c.state()), registry: lease }), { proven: 1 });
  assert.equal(opens(), 1, 'proving reads the pair once');
  // Same lease, same identities: the proof is reused, the segment is not opened.
  assert.deepEqual(packStorage({ ...contextFor(c.storage, c.state()), registry: lease }).committed, []);
  assert.equal(opens(), 0, 'reused: no read');
  // A new lease has no proofs; no registry checks every pair, as before.
  packStorage({ ...contextFor(c.storage, c.state()), registry: other });
  assert.equal(opens(), 1, 'a new lease checks the pair');
  packStorage(contextFor(c.storage, c.state()));
  assert.equal(opens(), 1, 'no registry: every pair is checked');
  // A changed identity (mtime) under the same lease: the pair is checked again.
  utimesSync(seg, new Date(), new Date(Date.now() + 5000));
  packStorage({ ...contextFor(c.storage, c.state()), registry: lease });
  assert.equal(opens(), 1, 'changed identity: checked again');
  packStorage({ ...contextFor(c.storage, c.state()), registry: lease });
  assert.equal(opens(), 0, 'then reused under the new identity');
  // Altered bytes (same size): re-proven in full and refused, never trusted from the old proof.
  const bytes = readFileSync(seg); bytes[bytes.length - 2] ^= 1; writeFileSync(seg, bytes);
  assert.throws(() => packStorage({ ...contextFor(c.storage, c.state()), registry: lease }), (e) => e.code === 'PACK_INVALID');
  // A final index proven under this lease and then gone refuses (it never leaves, §3.1).
  const lease2 = {}, c2 = setup(t);
  packStorage({ ...contextFor(c2.storage, c2.state()), registry: lease2 });
  assert.deepEqual(provePackedPairs({ ...contextFor(c2.storage, c2.state()), registry: lease2 }), { proven: 1 });
  rmSync(join(c2.packed, indexName(1))); rmSync(join(c2.packed, segmentName(1)));
  assert.throws(() => packStorage({ ...contextFor(c2.storage, c2.state()), registry: lease2 }), (e) => e.code === 'PACK_TAMPERED');
});
