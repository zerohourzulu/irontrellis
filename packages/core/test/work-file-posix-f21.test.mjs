// f21 (SPEC-F21-02 section 10.2): R9, R10 and R14 on Linux and macOS. Linux and macOS behaviour is unchanged: the raw Windows
// flags never reach a POSIX open, a planted "-win" residue is a foreign scope and is left, and no child process is started
// and no removal retried off Windows. Each contrast runs a source mutant in a worker (support/win32-mutants.mjs).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {deadPid, mkroot, runWorker, winName} from './support/win32-work.mjs';

const posix = {skip: !['linux', 'darwin'].includes(process.platform) && 'Linux and macOS only'};
const C = fs.constants;
const privateRoot = (n) => { const d = mkroot(n); fs.chmodSync(d, 0o700); return d; };
// The body opens: by name on the named route (the forced route's refused unnamed attempt is not a body open), and the
// unnamed open on Linux's unnamed route.
const bodyOpens = (o, unnamed) => o.opens.filter((x) => unnamed ? (x.flags & 0o20000000) !== 0 : x.path.endsWith(path.sep + 'body'));

test('f21 R9: raw flags do not cross platforms', posix, () => {
  const named = C.O_RDWR | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW;
  const runs = process.platform === 'linux' ? [['named route (forced)', {named: true}], ['unnamed route', {}]] : [['macOS', {}]];
  for (const [label, extra] of runs) {
    const root = privateRoot('r9');
    const o = runWorker('posix', {parent: root, ...extra});
    assert.equal(o.error, undefined, label + ' ' + JSON.stringify(o.error));
    const opens = bodyOpens(o, label === 'unnamed route');
    assert.ok(opens.length > 0, label + ': the wrapper saw the body open');
    const want = label === 'unnamed route' ? 0o20000000 | C.O_DIRECTORY | C.O_RDWR | C.O_EXCL | C.O_NOFOLLOW : named;
    for (const x of opens) assert.equal(x.flags, want, label + ': the flag word');
    assert.ok(!o.opens.some((x) => typeof x.flags === 'number' && (x.flags & 0x10000000) !== 0), label + ': no open carries 0x10000000');
  }
  // Contrast: the no-sharing flag leaks onto the POSIX named open: the "no 0x10000000" check fails.
  const m = runWorker('posix', {parent: privateRoot('r9m'), named: process.platform === 'linux'}, {mutant: 'posix-exlock'});
  assert.ok(m.opens.some((x) => typeof x.flags === 'number' && (x.flags & 0x10000000) !== 0), 'mutant: 0x10000000 reached a POSIX open');
  if (process.platform === 'darwin') {
    // The spec's contrast: a build that adds 0x40 without the platform test changes the macOS word.
    const m40 = runWorker('posix', {parent: privateRoot('r9m40')}, {mutant: 'posix-0x40'});
    assert.ok(bodyOpens(m40, false).some((x) => x.flags !== named), 'mutant: the macOS flag word changed');
  }
});

test('f21 R10: a "-win" residue planted on Linux or macOS is a foreign scope and is left untouched', posix, () => {
  const plant = () => {
    const dead = deadPid(), root = privateRoot('r10'), id = (p) => String(fs.lstatSync(p, {bigint: true}).ino);
    const parent = path.join(root, winName('W', dead, 'Aa0001')), run = path.join(parent, winName('R', dead, 'Aa0002'));
    fs.mkdirSync(run, {recursive: true, mode: 0o700}); fs.chmodSync(parent, 0o700);
    fs.writeFileSync(path.join(run, 'body'), '', {mode: 0o600});
    const direct = path.join(root, winName('R', dead, 'Aa0003'));
    fs.mkdirSync(direct, {mode: 0o700});
    return {root, entries: [parent, run, path.join(run, 'body'), direct], ids: [parent, run, path.join(run, 'body'), direct].map(id)};
  };
  const f = plant();
  const o = runWorker('posix', {parent: f.root, named: process.platform === 'linux'});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.deepEqual(f.entries.map((p) => String(fs.lstatSync(p, {bigint: true}).ino)), f.ids, 'every planted entry keeps its inode');
  // Contrast: a POSIX route that accepts the win tag removes it.
  const m = plant();
  runWorker('posix', {parent: m.root, named: process.platform === 'linux'}, {mutant: 'posix-accepts-win'});
  assert.equal(fs.existsSync(m.entries[0]) && fs.existsSync(m.entries[3]), false, 'mutant: the residue is removed');
});

test('f21 R14: no child process and no retry off Windows', posix, () => {
  const o = runWorker('posix', {parent: privateRoot('r14'), named: process.platform === 'linux', pass: privateRoot('r14p')});
  assert.equal(o.error, undefined);
  assert.equal(o.spawns, 0, 'no program is started by a work-file open or a recovery pass');
  const b = runWorker('posix', {parent: privateRoot('r14b'), named: process.platform === 'linux', unlinkError: 'EBUSY'});
  assert.deepEqual(b.error?.detail, {reason: 'WORK_SPACE_UNAVAILABLE', token: 'OTHER'}, 'the injected EBUSY is reported');
  assert.equal(b.unlinks, 1, 'after exactly one attempt');
  // Contrast: a build that retries on every platform makes more attempts.
  const m = runWorker('posix', {parent: privateRoot('r14m'), named: process.platform === 'linux', unlinkError: 'EBUSY'}, {mutant: 'retry-everywhere'});
  assert.ok(m.unlinks >= 3, 'mutant: ' + m.unlinks + ' attempts');
});
