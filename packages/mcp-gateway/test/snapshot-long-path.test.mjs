// SNAP-4: a record path too long for a manifest line (4,096 bytes) refuses before the snapshot directory is made, as the guide
// says of every refusal. Control characters take six bytes each in the manifest, so the path itself stays within macOS's limit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { snapshotCase, verifySnapshot } from '../dist/operations.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';

const skip = process.platform === 'win32' ? 'Windows allows no control character in a file name' : false;
test('SNAP-4: a path too long for a manifest line refuses with nothing written; a shorter one is copied', { skip }, async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'longpath-')))), f = await setup(join(root, 'case'));
  t.after(() => { try { f.owner.close(); } catch { /* closed */ } });
  const snapshot = (directory) => snapshotCase({ historyFile: f.local.historyFile, storage: f.config.storage, directory });
  const part = String.fromCharCode(1).repeat(200), folder = join(f.config.storage, part, part, part);
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  const good = join(root, 'good'), refused = join(root, 'refused');
  snapshot(good);
  assert.equal(verifySnapshot(good).status, 'PRIVATE_SNAPSHOT_VERIFIED', 'contrast: 600 such characters fit');
  writeFileSync(join(folder, String.fromCharCode(1).repeat(100)), '{}', { mode: 0o600 });
  assert.throws(() => snapshot(refused), { code: 'SNAPSHOT_TOO_LARGE' });
  assert.equal(existsSync(refused), false, 'no unfinished snapshot is left');
});
