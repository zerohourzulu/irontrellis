// SNAP-5 and SNAP-6. A name that is listed and gone before it is looked at (another command's temporary file) is a change during the walk.
// The file goes at the exact moment through a replaced lstat; node --test runs this file in its own process.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { WALK } from '#test-seams';
import { snapshotCase, verifySnapshot } from '../dist/operations.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';

test('SNAP-5: a temporary file beside the history that goes while snapshot lists the folder is WALK_CHANGED, and the next run works', async (t) => {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), 'vanished-')))), f = await setup(join(root, 'case'));
  t.after(() => { try { f.owner.close(); } catch { /* closed */ } });
  const snapshot = (name) => snapshotCase({ historyFile: f.local.historyFile, storage: f.config.storage, directory: join(root, name) });
  const temporary = join(dirname(f.local.historyFile), 'other-command.tmp'), real = fs.lstatSync;
  fs.writeFileSync(temporary, '', { mode: 0o600 });
  let gone = 0;
  fs.lstatSync = (path, ...rest) => { if (gone === 0 && basename(String(path)) === 'other-command.tmp') { gone++; fs.unlinkSync(temporary); } return real(path, ...rest); };
  syncBuiltinESMExports();
  try { assert.throws(() => snapshot('first'), { code: 'WALK_CHANGED' }); }
  finally { fs.lstatSync = real; syncBuiltinESMExports(); }
  assert.equal(gone, 1, 'the file went between the listing and the look');
  assert.equal(fs.existsSync(join(root, 'first')), false);
  assert.equal(snapshot('second').status, 'PRIVATE_SNAPSHOT_CREATED');
});

test('SNAP-6: a change that verify meets asks to run the command again, not to take the snapshot again', async (t) => {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), 'changed-')))), f = await setup(join(root, 'case')), dir = join(root, 'snap');
  t.after(() => { try { f.owner.close(); } catch { /* closed */ } });
  snapshotCase({ historyFile: f.local.historyFile, storage: f.config.storage, directory: dir });
  WALK.between = (stage, path) => { if (stage === 'confirm' && basename(path) === 'history.jsonl') fs.utimesSync(path, 1, 1); };
  try { assert.throws(() => verifySnapshot(dir), (e) => e.code === 'WALK_CHANGED' && /Run the command again/.test(e.detail) && !/snapshot again/.test(e.detail)); }
  finally { delete WALK.between; }
});
