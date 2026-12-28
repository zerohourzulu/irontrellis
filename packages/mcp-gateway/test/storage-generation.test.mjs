// Version set 2.4 (design 02 §2.4): the attempt-storage pair (marker + anchor) is accepted only when the configuration's
// storage id, the history's latest generation for it and both files agree, for this exact directory. The refusal reason
// separates a generation that was never published (republish is safe) from storage lost or replaced after publication
// (only a new boundary, `recover-storage --new`, may follow).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, readFileSync, renameSync, mkdirSync, unlinkSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { STORAGE_REMEDIES, checkStorageGeneration, inspectStorageGeneration, inspectStorageGenerationView, predatesStorageRecovery, publishStorageGeneration } from '../dist/storage-generation.js';
import { admittedSince, storageGenerationView } from '@ramex-labs/irontrellis';
import { recordStorageRecovery, storageCase, withAdmissionAt } from './support/storage.mjs';

const binding = (r) => ({ id: r.storageId, slot: r.storageSlot });

test('no recorded recovery is GENERATION_UNRECORDED; after one, only the configured id and slot are accepted', async (t) => {
  const f = await storageCase(t);
  assert.equal(f.reason({ id: `0x${'5'.repeat(64)}`, slot: 'attempts' }), 'GENERATION_UNRECORDED');
  assert.equal(f.reason({ id: undefined, slot: 'attempts' }), 'GENERATION_UNRECORDED');
  const r = await recordStorageRecovery(f.owner, f.history, f.dir);
  const g = f.check(binding(r)), record = f.state().storageGenerations.get(r.storageId);
  assert.deepEqual([g.storageId, g.generationId, g.eventPosition, g.recoveryHeadPosition], [r.storageId, r.generationId, record.eventPosition, record.eventPosition - 1]);
  assert.equal(f.reason({ id: undefined, slot: 'attempts' }), 'STORAGE_ID_MISMATCH', 'a configuration without the id the slot has');
  assert.equal(f.reason({ id: `0x${'6'.repeat(64)}`, slot: 'attempts' }), 'STORAGE_ID_MISMATCH', 'a configuration naming another id');
  assert.equal(f.reason({ id: r.storageId, slot: 'other' }), 'STORAGE_ID_MISMATCH', 'a configuration naming another slot');
});

test('storage lost or replaced after publication is GENERATION_MISMATCH (never "unpublished"); a new generation moves the boundary', async (t) => {
  const f = await storageCase(t);
  const r = await recordStorageRecovery(f.owner, f.history, f.dir);
  renameSync(f.dir, `${f.dir}-lost`);
  assert.equal(f.reason(binding(r)), 'GENERATION_MISMATCH', 'the directory is missing');
  assert.throws(() => checkStorageGeneration(f.history, `${f.dir}-lost`, binding(r), storageGenerationView(f.state(), binding(r))), (e) => e.reason === 'GENERATION_MISMATCH' && /What differs: path\.$/.test(e.detail), 'moved');
  mkdirSync(f.dir, { mode: 0o700 });
  assert.equal(f.reason(binding(r)), 'GENERATION_MISMATCH', 'recreated empty: the anchor already names the latest generation');
  copyFileSync(join(`${f.dir}-lost`, 'irontrellis-storage-generation.json'), f.marker);
  assert.equal(f.reason(binding(r)), 'GENERATION_MISMATCH', 'the old marker copied into another directory');
  const second = await recordStorageRecovery(f.owner, f.history, f.dir, { storageId: r.storageId });
  const g = f.check(binding(second));
  assert.notEqual(g.generationId, r.generationId);
  assert.equal(predatesStorageRecovery(g, g.recoveryHeadPosition), true);
  assert.equal(predatesStorageRecovery(g, g.recoveryHeadPosition + 1), false);
});

test('a crash after the append, before the marker: GENERATION_UNPUBLISHED; publishing that generation is then accepted', async (t) => {
  const f = await storageCase(t);
  const storageId = `0x${'7'.repeat(64)}`, generationId = `0x${'8'.repeat(64)}`;
  const written = await f.owner.advanceStorageGeneration({ slot: 'attempts', storageId, generationId, reason: 'r' }); // no publish step: the crash
  assert.equal(f.reason({ id: storageId, slot: 'attempts' }), 'GENERATION_UNPUBLISHED');
  publishStorageGeneration(f.history, f.dir, f.state().eventHistoryHashes[0], { storageId, slot: 'attempts', generationId, eventPosition: written.head.position });
  assert.equal(f.reason({ id: storageId, slot: 'attempts' }), 'ACCEPTED');
  // Both files gone: still "unpublished" for a first generation with no admission since; once an admission follows the
  // event, the history proves it was published, so a deleted anchor cannot reopen the republish path.
  unlinkSync(f.marker); unlinkSync(f.anchorFile());
  assert.equal(f.reason({ id: storageId, slot: 'attempts' }), 'GENERATION_UNPUBLISHED');
  assert.equal(f.reason({ id: storageId, slot: 'attempts' }, withAdmissionAt(f.state(), written.head.position)), 'GENERATION_MISMATCH');
});

test('a crash after the marker, before the anchor: marker ≠ anchor is GENERATION_UNPUBLISHED until republished', async (t) => {
  const f = await storageCase(t);
  const r = await recordStorageRecovery(f.owner, f.history, f.dir);
  const oldAnchor = readFileSync(f.anchorFile());
  await recordStorageRecovery(f.owner, f.history, f.dir, { storageId: r.storageId });
  writeFileSync(f.anchorFile(), oldAnchor, { mode: 0o600 });
  assert.equal(f.reason(binding(r)), 'GENERATION_UNPUBLISHED');
  const s = f.state(), record = s.storageGenerations.get(r.storageId);
  publishStorageGeneration(f.history, f.dir, s.eventHistoryHashes[0], { storageId: r.storageId, slot: 'attempts', generationId: record.generationId, eventPosition: record.eventPosition });
  assert.equal(f.reason(binding(r)), 'ACCEPTED');
});

test('a malformed marker, or an anchor naming another history, fails closed', async (t) => {
  const f = await storageCase(t);
  const r = await recordStorageRecovery(f.owner, f.history, f.dir);
  const good = readFileSync(f.marker);
  writeFileSync(f.marker, '{}', { mode: 0o600 });
  assert.equal(f.reason(binding(r)), 'GENERATION_MISMATCH');
  writeFileSync(f.marker, good, { mode: 0o600 });
  const anchor = JSON.parse(readFileSync(f.anchorFile(), 'utf8'));
  writeFileSync(f.anchorFile(), JSON.stringify({ ...anchor, historyId: `0x${'9'.repeat(64)}` }), { mode: 0o600 });
  assert.equal(f.reason(binding(r)), 'GENERATION_MISMATCH');
});

test('a rebind: the new id reads GENERATION_UNPUBLISHED over the retired id\'s pair, then is accepted; the retired id is refused', async (t) => {
  const f = await storageCase(t);
  const a = await recordStorageRecovery(f.owner, f.history, f.dir);
  const storageId = `0x${'b'.repeat(64)}`, generationId = `0x${'c'.repeat(64)}`;
  const written = await f.owner.advanceStorageGeneration({ slot: 'attempts', storageId, generationId, rebind: { previousStorageId: a.storageId }, reason: 'new storage' });
  assert.equal(f.reason({ id: storageId, slot: 'attempts' }), 'GENERATION_UNPUBLISHED');
  publishStorageGeneration(f.history, f.dir, f.state().eventHistoryHashes[0], { storageId, slot: 'attempts', generationId, eventPosition: written.head.position });
  assert.equal(f.reason({ id: storageId, slot: 'attempts' }), 'ACCEPTED');
  assert.equal(f.reason(binding(a)), 'STORAGE_ID_MISMATCH', 'the retired id');
});

test('below 2.4: effect checks refuse FORMAT_READ_ONLY {STORAGE_GENERATION_REQUIRED} with the fixed remedy; inspection reports no generation', async (t) => {
  const f = await storageCase(t, { versionSet: '2.3' });
  assert.throws(() => f.check({ id: `0x${'1'.repeat(64)}`, slot: 'attempts' }),
    (e) => e.code === 'FORMAT_READ_ONLY' && e.reason === 'STORAGE_GENERATION_REQUIRED' && e.detail === 'upgrade to 2.4 (irontrellis upgrade --to 2.4), then irontrellis-mcp-ops recover-storage');
  assert.equal(inspectStorageGeneration(f.history, f.dir, { id: undefined, slot: 'attempts' }, f.state()), undefined);
  assert.equal(predatesStorageRecovery(undefined, 5), false);
  assert.equal(existsSync(f.marker), false);
});

test('the check on core\'s detached view (the H2 composite\'s form): same answers; without a publication proof it fails closed (never "unpublished")', async (t) => {
  const f = await storageCase(t);
  const storageId = `0x${'7'.repeat(64)}`, generationId = `0x${'8'.repeat(64)}`, b = { id: storageId, slot: 'attempts' };
  const written = await f.owner.advanceStorageGeneration({ slot: 'attempts', storageId, generationId, reason: 'r' }); // not published
  const state = f.state(), view = storageGenerationView(state, b);
  const reasonOf = (fn) => { try { fn(); return 'ACCEPTED'; } catch (e) { return e.reason; } };
  assert.equal(reasonOf(() => checkStorageGeneration(f.history, f.dir, b, view, (p) => admittedSince(state, p))), 'GENERATION_UNPUBLISHED');
  assert.equal(reasonOf(() => checkStorageGeneration(f.history, f.dir, b, view)), 'GENERATION_MISMATCH', 'no proof: fail closed');
  publishStorageGeneration(f.history, f.dir, view.historyId, { storageId, slot: 'attempts', generationId, eventPosition: written.head.position });
  const g = checkStorageGeneration(f.history, f.dir, b, view);
  assert.deepEqual([g.generationId, g.recoveryHeadPosition], [generationId, written.head.position - 1]);
  assert.equal(inspectStorageGenerationView(f.history, f.dir, b, view)?.generationId, generationId);
  assert.throws(() => checkStorageGeneration(f.history, f.dir, { id: storageId, slot: 'other' }, view), (e) => e.code === 'INVALID_INPUT', 'a view for another slot');
});

test('a storage step names the checks first and recover-storage --new last, with its warning: the folder may only be unmounted', () => {
  for (const reason of ['GENERATION_MISMATCH', 'GENERATION_PUBLISHED_ELSEWHERE']) {
    const text = STORAGE_REMEDIES[reason];
    assert.match(text, /Stop every gateway and check the directory and its mount \(.*inspect.*Only if it is the right one, and with no undo: irontrellis-mcp-ops recover-storage --config <gateway\.json> --new/, reason);
    assert.match(text, /OPERATIONS\.md, "Recover attempt storage"/, reason);
  }
  assert.match(readFileSync(new URL('../docs/OPERATIONS.md', import.meta.url), 'utf8'), /^### Recover attempt storage$/m);
});
