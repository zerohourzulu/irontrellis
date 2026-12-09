// B3 stage 1, W0 (spec r3 §9): the record registry, the exactly-once guard on it, and the resolver, on the B2 pack fixture.
// Before W5 there is no removal unit, so "removed originals" are removed by hand, as the implementation plan allows
// (W0: "fixtures that remove files by hand"). Every refusal checks its code and reason.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RECORD_LOOKUP } from '#test-seams';
import { packStorage } from '../dist/pack.js';
import { indexName, segmentName } from '../dist/pack-format.js';
import { openRecordLookup } from '../dist/record-lookup.js';
import { stateView } from '../dist/verify-family.js';
import { dispatchPaths } from '../dist/dispatch-files.js';
import { createStopping, createAmbiguousStop, ensureBoundStopping } from '../dist/stopping-files.js';
import { createRecoveryPermit } from '../dist/recovery-permit.js';
import { appendBarrier } from '../dist/dispatch-files.js';
import { tracked } from './support/tmp.mjs';
import { H, HISTORY, LAPSED, OP, SLOT, TERMS, contextFor, stateFor, stemOf, storageWithFamilies } from './support/pack-fixture.mjs';

function setup(t, { pack = true } = {}) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'record-lookup-'))));
  const { storage, digest } = storageWithFamilies(root);
  let state = stateFor(digest);
  if (pack) packStorage(contextFor(storage, state));
  const lookup = openRecordLookup({ storage, historyId: HISTORY, lease: false, allowance: () => state.intentAdmissions.size });
  t.after(() => { lookup.release(); delete RECORD_LOOKUP.between; rmSync(root, { recursive: true, force: true }); });
  const query = () => stateView(state, SLOT);
  return { root, storage, digest, lookup, query, packed: join(storage, 'packed'), setState: (s) => { state = s; }, state: () => state };
}
/** Remove a call's loose originals by hand (stage A's removal unit, W5, does this for real). */
function removeOriginals(storage, op) {
  for (const name of readdirSync(storage)) if (name.startsWith(`${stemOf(op)}.`)) unlinkSync(join(storage, name));
}
/** Every name under a directory with its size and bytes: "unchanged" means equal trees. */
function tree(dir, prefix = '') {
  const out = {};
  for (const n of readdirSync(dir).sort()) {
    const p = join(dir, n), s = statSync(p);
    if (s.isDirectory()) Object.assign(out, tree(p, `${prefix}${n}/`)); else out[prefix + n] = readFileSync(p).toString('base64');
  }
  return out;
}
const flipByte = (path) => { const b = readFileSync(path); b[b.length - 5] ^= 1; writeFileSync(path, b, { mode: 0o600 }); };
const names = (e) => (e.kind === 'PACKED' ? e.item.files.map((f) => f.name).sort() : [...e.family.members].filter(([, m]) => m.status === 'PRESENT').map(([n]) => n).sort());

test('attemptPresent: a live attempt, or a packed entry with the originals gone; never for a call with neither', (t) => {
  const c = setup(t);
  assert.equal(c.lookup.attemptPresent(OP), true, 'live attempt');
  removeOriginals(c.storage, OP);
  assert.equal(existsSync(dispatchPaths(c.storage, OP).attempt), false);
  assert.equal(c.lookup.attemptPresent(OP), true, 'the index entry is the attempt now');
  assert.equal(c.lookup.attemptPresent(LAPSED), true, 'a packed lapse has an entry too: never sent again');
  assert.equal(c.lookup.attemptPresent('mcp:' + '9'.repeat(64)), false);
});

test('resolve: LIVE before packing; PACKED after, with the full family, also once the originals are gone (AT-050, AT-053)', (t) => {
  const c = setup(t, { pack: false });
  const live = c.lookup.resolve(OP, c.query);
  assert.equal(live.kind, 'LIVE');
  packStorage(contextFor(c.storage, c.state()));
  const packed = c.lookup.resolve(OP, c.query);
  assert.equal(packed.kind, 'PACKED');
  // The live read before the history is known probes no request name; the item carries every member, the request too.
  const request = `${stemOf(OP)}.request-${TERMS[OP].slice(2)}.json`;
  assert.deepEqual(names(packed), [...names(live), request].sort());
  removeOriginals(c.storage, OP);
  const after = c.lookup.resolve(OP, c.query);
  assert.equal(after.kind, 'PACKED');
  assert.deepEqual(names(after), names(packed), 'every member, none inferred from absence');
});

test('look, then list: a call packed and removed between the live read and the listing resolves to its item (AT-052, AT-067)', (t) => {
  const c = setup(t, { pack: false });
  // B's state at the start does not hold the final event yet; the history moves on while B is paused (AT-067).
  const final = c.state();
  c.setState(stateFor(c.digest, { lapseLater: true }));
  c.setState({ ...c.state(), intentConsumptions: new Map() });
  RECORD_LOOKUP.between = (stage, op) => {
    if (stage !== 'live-read' || op !== OP) return;
    delete RECORD_LOOKUP.between;
    packStorage(contextFor(c.storage, final));
    removeOriginals(c.storage, OP);
    c.setState(final);
  };
  const e = c.lookup.resolve(OP, c.query);
  assert.equal(e.kind, 'PACKED', JSON.stringify(e.kind));
  assert.ok(names(e).includes(`${stemOf(OP)}.report.json`), 'the full record, from the item');
});

test('a damaged or missing segment with untouched originals falls back to the live files, with the finding PACK_DAMAGED (AT-057)', (t) => {
  const c = setup(t);
  flipByte(join(c.packed, segmentName(1)));
  const damaged = c.lookup.resolve(OP, c.query);
  assert.deepEqual([damaged.kind, damaged.findings], ['LIVE', ['PACK_DAMAGED']]);
  rmSync(join(c.packed, segmentName(1)));
  const missing = c.lookup.resolve(OP, c.query);
  assert.deepEqual([missing.kind, missing.findings], ['LIVE', ['PACK_DAMAGED']]);
  assert.equal(c.lookup.attemptPresent(OP), true);
});

test('with the originals gone: a damaged segment is INVALID, a missing one MISSING; never the partial live files (AT-058, AT-059)', (t) => {
  const c = setup(t);
  removeOriginals(c.storage, OP);
  flipByte(join(c.packed, segmentName(1)));
  const invalid = c.lookup.resolve(OP, c.query);
  assert.deepEqual([invalid.kind, invalid.seq, invalid.reason], ['INVALID', 1, 'ITEM_UNREADABLE']);
  rmSync(join(c.packed, segmentName(1)));
  const missing = c.lookup.resolve(OP, c.query);
  assert.deepEqual([missing.kind, missing.seq], ['MISSING', 1]);
  assert.equal(c.lookup.attemptPresent(OP), true, 'still never sent again');
});

test('a history without the item\'s final event is AHEAD, not INVALID and not "not sent"', (t) => {
  const c = setup(t);
  removeOriginals(c.storage, OP);
  c.setState({ ...c.state(), intentConsumptions: new Map() });
  const e = c.lookup.resolve(OP, c.query);
  assert.deepEqual([e.kind, e.seq], ['AHEAD', 1]);
});

test('no stop marker, ambiguous stop, bound stop, recovery permit or barrier for a call with an entry (AT-062)', (t) => {
  const c = setup(t);
  removeOriginals(c.storage, OP);
  const before = tree(c.storage), present = (op) => c.lookup.attemptPresent(op);
  const head = { hash: H('2'), position: 2, canonicalTime: 1000 };
  const stop = { version: 'irontrellis-mcp-stopping/2', operationId: OP, historyId: HISTORY, admissionEventId: 'event:admit1', admissionHead: head, lapses: [{ cause: 'FENCED' }] };
  const refused = (fn) => assert.throws(fn, (e) => e.code === 'DISPATCH_STARTED');
  refused(() => createStopping(c.storage, stop, present));
  refused(() => ensureBoundStopping(c.storage, stop, present));
  refused(() => createAmbiguousStop(c.storage, { version: 'irontrellis-mcp-ambiguous/1', operationId: OP, historyId: HISTORY, admissionEventId: 'event:admit1', admissionHead: head, reason: 'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE' }, present));
  refused(() => createRecoveryPermit(c.storage, { version: 'irontrellis-mcp-recovery-permit/1', operationId: OP, historyId: HISTORY, admissionEventId: 'event:admit1', admissionHead: head, approvedHead: head, generation: H('7'), expiresAt: 2000 }, 1000, present));
  refused(() => appendBarrier(c.storage, { operationId: OP, admissionHead: head, resumed: false }, { statementDigest: H('1'), statementHead: { hash: H('1'), position: 2 }, profileId: 'p', chainId: 'c', label: 'L1_FINAL', mode: 'CONSENSUS_VERIFIED', reportDigest: H('1') }, undefined, present));
  assert.deepEqual(tree(c.storage), before, 'no file was created');
});

test('readers do not write: attemptPresent and resolve leave the record directory unchanged (AT-065)', (t) => {
  const c = setup(t);
  const before = tree(c.storage);
  for (const op of [OP, LAPSED, 'mcp:' + '9'.repeat(64)]) { c.lookup.attemptPresent(op); c.lookup.resolve(op, c.query); }
  assert.deepEqual(tree(c.storage), before);
});

test('the registry refuses a held index that is gone, and an index of another history (PACK_TAMPERED)', (t) => {
  const c = setup(t);
  assert.equal(c.lookup.hasEntry(OP), true);
  rmSync(join(c.packed, indexName(1)));
  assert.throws(() => c.lookup.hasEntry('mcp:' + '9'.repeat(64)), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'PACK_TAMPERED');
  const d = setup(t);
  // The same directory opened for another history in this process: refused at open.
  assert.throws(() => openRecordLookup({ storage: d.storage, historyId: H('b'), lease: false, allowance: () => 2 }), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'PACK_TAMPERED');
  // A fresh registry (as in another process) meets an index naming another history: refused on load.
  d.lookup.release();
  const other = openRecordLookup({ storage: d.storage, historyId: H('b'), lease: false, allowance: () => 2 });
  t.after(() => other.release());
  assert.throws(() => other.attemptPresent('mcp:' + '9'.repeat(64)), (e) => e.code === 'STORAGE_UNAVAILABLE' && e.reason === 'PACK_TAMPERED');
});

/** A private copy of a record directory: cpSync makes directories under the umask, so they are set to 0700 again. */
function privateCopy(from, to) {
  cpSync(from, to, { recursive: true });
  const fix = (dir) => { chmodSync(dir, 0o700); for (const n of readdirSync(dir)) if (statSync(join(dir, n)).isDirectory()) fix(join(dir, n)); };
  fix(to);
}
test('a registry holding an entry refuses its directory under another inode; an empty one follows it (full gate 0729Z)', (t) => {
  const c = setup(t);
  assert.equal(c.lookup.hasEntry(OP), true);
  const moved = `${c.storage}.held`, copy = `${c.storage}.copy`;
  privateCopy(c.storage, copy);
  renameSync(c.storage, moved);
  renameSync(copy, c.storage);
  assert.throws(() => c.lookup.attemptPresent(OP), (e) => e.code === 'STORAGE_UNAVAILABLE' && /another directory/.test(e.detail));
  // Empty: a registry opened on an unpacked directory, which is then replaced by another inode, follows the new one.
  const d = setup(t, { pack: false });
  const before = d.lookup.attemptPresent(LAPSED), other = `${d.storage}.copy`;
  privateCopy(d.storage, other);
  rmSync(d.storage, { recursive: true });
  renameSync(other, d.storage);
  assert.equal(d.lookup.attemptPresent(LAPSED), before);
  assert.equal(d.lookup.resolve(OP, d.query).kind, 'LIVE');
});
