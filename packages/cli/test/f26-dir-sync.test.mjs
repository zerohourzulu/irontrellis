// f26 (MR-263 D): the disposition-log binding and its copy aside sync their folder through Core's syncDirectorySync, which
// skips the step on win32 (a folder handle opened for reading cannot be fsynced there: EPERM). Before this, every first
// override on Windows ended DISPOSITION_LOG_BINDING_UNCERTAIN (measured on Windows 11 25H2, f24 r3 proof).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, '..', 'src', 'overrides.ts'), 'utf8');
const platform = await import('@ramex-labs/irontrellis/platform');

test('f26 D1: overrides.ts opens no folder for fsync itself; both folder syncs go through syncDirectorySync', () => {
  assert.doesNotMatch(src, /openSync\(dirname\([^)]*\), "r"\)/);
  assert.equal((src.match(/syncDirectorySync\(dirname\(/g) ?? []).length, 2);
});

test('f26 D2: syncDirectorySync skips win32 and syncs a real folder elsewhere', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f26d-'));
  try {
    assert.equal(platform.syncDirectorySync(dir, {platform: 'win32'}), false);
    if (process.platform !== 'win32') assert.equal(platform.syncDirectorySync(dir), true);
    // contrast: a missing folder still throws off win32 (the error propagates; nothing is swallowed)
    if (process.platform !== 'win32') assert.throws(() => platform.syncDirectorySync(path.join(dir, 'missing')), {code: 'ENOENT'});
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});
