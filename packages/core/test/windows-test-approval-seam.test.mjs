// MR-301 (2): IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED is honored ONLY in a with-test-seams build. The same child, with the same
// variable set, runs twice from this package: once as a shipped build would (plain node, no test condition, the built dist), once
// with the test condition (src). The shipped one resolves #test-seams to the inert module, whose TEST_ENV has no reader, and on
// Windows the real gate refuses HELPER_NOT_APPROVED; the test-seams one reads the variable and, on Windows, passes the gate. The
// second half is the contrast: it shows the variable is set and reaches a build that honors it, so the first cannot pass vacuously.
// Needs the build (pnpm -r build). The suite's machine-state guard (MR-301 (4)) keeps HKLM\SOFTWARE\IronTrellis absent, so no
// real approval can make the shipped run pass.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const CORE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CHILD = join(CORE, 'test', 'support', 'test-approval-seam-child.mjs');
const FLAG = '--conditions=irontrellis-test';
const run = (args, module) => {
  const NODE_OPTIONS = (process.env.NODE_OPTIONS ?? '').split(/\s+/).filter((o) => o !== '' && o !== FLAG).join(' ');
  const r = spawnSyncBounded(process.execPath, [...args, CHILD, pathToFileURL(module).href], {encoding: 'utf8', env: {...process.env, NODE_OPTIONS, IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: '1'}, timeout: 120000});
  assert.equal(r.status, 0, r.stderr + r.stdout);
  return JSON.parse(r.stdout.trim().split('\n').at(-1));
};

test('MR-301 (2): the test-approval variable is honored only in a with-test-seams build; the shipped dist refuses HELPER_NOT_APPROVED', () => {
  const dist = join(CORE, 'dist', 'windows-rotation.js');
  assert.ok(existsSync(dist), 'the build is needed (pnpm -r build): ' + dist);
  const shipped = run([], dist);
  assert.match(shipped.resolved, /\/dist\/seams-inert\.js$/, 'a shipped run resolves #test-seams to the inert module: ' + shipped.resolved);
  assert.equal(shipped.envValue, null, 'the inert TEST_ENV has no reader, so the variable is never read');
  const seamed = run([FLAG, '--experimental-strip-types'], join(CORE, 'src', 'windows-rotation.ts'));
  assert.match(seamed.resolved, /\/test\/support\/seams-live\.mjs$/, 'contrast: the test condition resolves the live seams: ' + seamed.resolved);
  assert.equal(seamed.envValue, '1', 'contrast: the live TEST_ENV reads the variable this test set');
  if (process.platform === 'win32') {
    assert.equal(shipped.gate, 'HELPER_NOT_APPROVED', 'the shipped dist with the variable set still refuses: ' + JSON.stringify(shipped));
    assert.equal(seamed.gate, 'PASSED', 'contrast: the test-seams build with the same variable passes the gate: ' + JSON.stringify(seamed));
  } else {
    assert.equal(shipped.gate, undefined, 'off Windows the gate is not reached');
  }
});
