// SNAP-2: a folder or file that can't be opened because the process has no descriptor left, or no permission, is a failed look.
// snapshot and verify name the system's error; they never call the entry a link and never call the snapshot invalid.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { snapshotCase, verifySnapshot } from '../dist/operations.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const skip = process.platform === 'win32' ? 'the open-file limit is set with ulimit, permissions with modes (POSIX)' : process.getuid() === 0 ? 'root may open every file' : false;
/** The command under an open-file limit: its refusal, or undefined when it succeeded. */
function ops(limit, ...args) {
  const r = spawnSync('/bin/sh', ['-c', 'ulimit -n "$0" && exec "$@"', String(limit), process.execPath, OPS, ...args], { encoding: 'utf8', timeout: 120000 });
  assert.ifError(r.error);
  return r.status === 0 ? undefined : JSON.parse(r.stderr);
}
/** A case whose record directory holds 60 folders with one file each, as live anchoring leaves one folder per call. */
async function caseWithFolders(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'openfiles-'))));
  const f = await setup(join(root, 'case'));
  t.after(() => { try { f.owner.close(); } catch { /* closed */ } });
  mkdirSync(join(f.config.storage, 'barriers'), { mode: 0o700 });
  for (let i = 0; i < 60; i++) {
    const folder = join(f.config.storage, 'barriers', i.toString(16).padStart(64, '0'));
    mkdirSync(folder, { mode: 0o700 });
    writeFileSync(join(folder, 'barrier-0.json'), '{}\n', { mode: 0o600 });
  }
  return { root, historyFile: f.local.historyFile, storage: f.config.storage };
}

test('SNAP-2: with too few descriptors snapshot and verify name the open-file limit; with enough of them both work', { skip }, async (t) => {
  const c = await caseWithFolders(t), good = join(c.root, 'good'), short = join(c.root, 'short');
  const snapshot = (limit, directory) => ops(limit, 'snapshot', '--history', c.historyFile, '--storage', c.storage, '--directory', directory);
  assert.equal(snapshot(4096, good), undefined, 'contrast: enough descriptors');
  const refused = snapshot(64, short);
  assert.equal(refused?.reason, 'FILE_UNAVAILABLE');
  assert.equal(refused.errorReason, 'EMFILE');
  assert.match(refused.nextStep, /open-file limit/);
  assert.equal(existsSync(short), false, 'nothing was written');
  const unread = ops(64, 'verify', '--directory', good);
  assert.equal(unread?.reason, 'FILE_UNAVAILABLE', 'a good snapshot is not called invalid');
  assert.equal(unread.errorReason, 'EMFILE');
  assert.equal(ops(4096, 'verify', '--directory', good), undefined, 'contrast: the same snapshot verifies');
});

test('SNAP-2: a listed file or folder without permission is not an invalid snapshot; a link at its name still is', { skip }, async (t) => {
  const c = await caseWithFolders(t), dir = join(c.root, 'snap'), folder = join(dir, 'records', 'barriers', '0'.repeat(64));
  snapshotCase({ historyFile: c.historyFile, storage: c.storage, directory: dir });
  for (const [path, mode] of [[join(folder, 'barrier-0.json'), 0o600], [folder, 0o700]]) {
    chmodSync(path, 0);
    assert.throws(() => verifySnapshot(dir), { code: 'EACCES' });
    chmodSync(path, mode);
  }
  assert.equal(verifySnapshot(dir).status, 'PRIVATE_SNAPSHOT_VERIFIED');
  renameSync(folder, join(c.root, 'moved'));
  symlinkSync(join(c.root, 'moved'), folder);
  assert.throws(() => verifySnapshot(dir), (e) => e.code === 'SNAPSHOT_INVALID' && e.reason === 'ENTRY_INVALID');
});
