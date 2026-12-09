// Version set 2.4 test helpers for attempt storage (design 02).
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLocalDomain, createLocalOwner, openHistoryStore } from '@ramex-labs/irontrellis';
import { publishStorageGeneration, requireStorageGeneration } from '../../dist/storage-generation.js';
import { tracked } from './tmp.mjs';

const hex32 = () => `0x${randomBytes(32).toString('hex')}`;

/**
 * Records a storage recovery through an owner handle the test already holds (an in-memory signer the CLI path cannot
 * reach), publishing the pair under the writer lock as recover-storage does. Returns the gateway option fields.
 */
export async function recordStorageRecovery(owner, historyFile, storage, { slot = 'attempts', storageId = hex32(), rebind } = {}) {
  const store = openHistoryStore(historyFile, { inspect: true, witness: false });
  let historyId;
  try { historyId = store.state().eventHistoryHashes[0]; } finally { store.close(); }
  const generationId = hex32();
  const written = await owner.advanceStorageGeneration({ slot, storageId, generationId, reason: 'test-recovery', ...(rebind === undefined ? {} : { rebind }) },
    { lockedAfterAppend(head) { publishStorageGeneration(historyFile, storage, historyId, { storageId, slot, generationId, eventPosition: head.position }); } });
  assert.equal(written.afterAppend, undefined, 'the pair was published');
  return { storageId, storageSlot: slot, generationId, eventId: written.eventId };
}

/** The history is `before` plus only a recorded recovery (and the automatic checkpoint it may trigger). */
export function onlyRecoveryAppended(historyFile, before) {
  const now = readFileSync(historyFile);
  assert.ok(now.length > before.length && now.subarray(0, before.length).equals(before), 'the earlier history is unchanged');
  const added = now.subarray(before.length).toString('utf8').split('\n').filter((line) => line.length > 0);
  assert.ok(added.some((line) => line.includes('"STORAGE_GENERATION_ADVANCED"')), 'a recovery event was appended');
  for (const line of added) assert.match(line, /"(STORAGE_GENERATION_ADVANCED|STATE_CHECKPOINT)"/, 'nothing else was appended');
}

/** A history (owner key on disk), an attempt directory and probes for the storage pair. */
export async function storageCase(t, options = {}) {
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), 'storage-generation-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, 'attempts'), history = join(root, 'history.jsonl');
  mkdirSync(dir, { mode: 0o700 });
  let tick = 1000;
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: 'operations', controller: 'operator', now: () => (tick += 1), ...options });
  await owner.createAgent({ id: 'bea' });
  const state = () => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return s.state(); } finally { s.close(); } };
  const anchorFile = () => join(root, readdirSync(root).find((n) => n.startsWith('history.jsonl.attempt-storage-')));
  const marker = join(dir, 'irontrellis-storage-generation.json');
  const check = (binding, s = state()) => requireStorageGeneration(history, dir, binding, s);
  /** "ACCEPTED", or the STORAGE_UNAVAILABLE reason. */
  const reason = (binding, s) => {
    try { check(binding, s); return 'ACCEPTED'; } catch (e) { assert.equal(e.code, 'STORAGE_UNAVAILABLE', `${e.code} ${e.message}`); return e.reason; }
  };
  return { root, dir, history, owner, state, anchorFile, marker, check, reason };
}

/** `state` with one more admission whose head is at `position`: the history's own proof that a generation was published. */
export const withAdmissionAt = (state, position) =>
  Object.create(state, { intentAdmissions: { value: new Map([...state.intentAdmissions, ['op:test', { admissionHead: { position } }]]) } });
