// Astra-Sec 20261110T022549Z item 7: rolling back BOTH the storage marker and its anchor across an explicit storage recovery
// must refuse. Otherwise the older pair brings back an older recoveryHeadPosition, and an admission made before the newer
// recovery would stop counting as "predates recovery" (unknown, reconcile only) and could be dispatched again.
// Fixed by version set 2.4 (design 02): the recovery is an owner event in the history, and the boundary is read from the
// history only. (This was a running `todo` until then.)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { predatesStorageRecovery } from '../dist/storage-generation.js';
import { recordStorageRecovery, storageCase, withAdmissionAt } from './support/storage.mjs';

test('marker and anchor rolled back together across an explicit recovery are refused (STORAGE_UNAVAILABLE)', async (t) => {
  const f = await storageCase(t);
  const first = await recordStorageRecovery(f.owner, f.history, f.dir);
  const binding = { id: first.storageId, slot: first.storageSlot };
  copyFileSync(f.marker, join(f.root, 'old-marker.json'));
  copyFileSync(f.anchorFile(), join(f.root, 'old-anchor.json'));
  await f.owner.createAgent({ id: 'cal' }); // history moves on between the two recoveries
  await recordStorageRecovery(f.owner, f.history, f.dir, { storageId: first.storageId });
  const second = f.check(binding);
  assert.equal(predatesStorageRecovery(second, second.recoveryHeadPosition - 1), true, 'an admission before the second recovery predates it');
  // The rollback: both files back to the first generation.
  copyFileSync(join(f.root, 'old-marker.json'), f.marker);
  copyFileSync(join(f.root, 'old-anchor.json'), f.anchorFile());
  let got;
  try { got = f.check(binding); } catch (error) { got = error; }
  // Behavior: refused. Accepting would hand back the first recovery's boundary, so that admission would no longer predate it.
  assert.equal(got?.code, 'STORAGE_UNAVAILABLE', `accepted the rolled-back pair: generation ${got?.generationId} (first ${first.generationId}), recoveryHeadPosition ${got?.recoveryHeadPosition}`);
  // Republishing would restore the history's latest generation, never the old one; once an admission follows the second
  // recovery, the rolled-back pair is not even "unpublished": only `recover-storage --new` may follow.
  assert.equal(f.reason(binding, withAdmissionAt(f.state(), second.eventPosition)), 'GENERATION_MISMATCH');
});
