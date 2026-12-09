// MR-409 (Astra's MR-408 review, low): openRoot never leaves descriptors open when it refuses the root itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, lstatSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { openRoot } from '../dist/anchored-walk.js';
import { tracked } from './support/tmp.mjs';
// The ancestors must be private for openRoot to reach the root itself (as route A's tests need).
const nonPrivateAncestor = (p) => { for (let d = p; ; d = dirname(d)) { const s = lstatSync(d); if (s.isSymbolicLink() || (s.mode & 0o022) !== 0 || ((s.mode & 0o1000) !== 0) || (s.uid !== 0 && s.uid !== process.getuid())) return d; if (d === dirname(d)) return undefined; } };
const base = realpathSync(tmpdir());
const skip = process.platform === 'win32' ? 'counts descriptors through /dev/fd (POSIX)' : nonPrivateAncestor(base) !== undefined ? 'the temporary directory has a non-private ancestor (' + nonPrivateAncestor(base) + '): openRoot refuses before the root' : false;
const openFds = () => readdirSync(process.platform === 'linux' ? '/proc/self/fd' : '/dev/fd').length;
test('MR-409: a root that is not a private directory is refused with no descriptor left open (its ancestry is closed too)', { skip }, () => {
  const top = realpathSync(tracked(mkdtempSync(join(base, 'openroot-'))));
  try {
    chmodSync(top, 0o700);
    const root = join(top, 'a', 'b', 'shared'); mkdirSync(root, { recursive: true, mode: 0o700 }); chmodSync(join(top, 'a'), 0o700); chmodSync(join(top, 'a', 'b'), 0o700);
    chmodSync(root, 0o755); // group- and other-readable: held() refuses it
    const before = openFds();
    for (let i = 0; i < 20; i++) assert.throws(() => openRoot(root), (e) => /is not a private directory of this user/.test(String(e?.detail ?? e?.message ?? e)), 'refused');
    assert.equal(openFds(), before, 'no descriptor is left open after 20 refusals (the ancestry has ' + root.split('/').length + ' levels)');
    chmodSync(root, 0o700);
    const ok = openRoot(root); assert.ok(ok.fd >= 0, 'contrast: the same root once private opens');
  } finally { rmSync(top, { recursive: true, force: true }); }
});
