// f21 (SPEC-F21-02 section 6): the held walk on Windows, test file D: tests 25 and 37 (Windows), and R13 (Linux and macOS).
// The built ops command runs with support/f21-cli-hooks.mjs (fsync and open logs, source mutants of the built files).
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {tracked} from './support/tmp.mjs';

const WIN = process.platform === 'win32';
const winOnly = {skip: WIN ? false : 'needs Windows and an NTFS disk: runs in the Windows gateway suite at the final head (skips-01 PLAN.md, run W-GW, receipt win-gw/pkg-mcp-gateway.tap)'};
const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const hooks = new URL('./support/f21-cli-hooks.mjs', import.meta.url).href;
const real = (p) => WIN ? fs.realpathSync.native(p) : fs.realpathSync(p);
const mkroot = (n) => { const d = real(tracked(fs.mkdtempSync(path.join(os.tmpdir(), n + '-')))); if (!WIN) fs.chmodSync(d, 0o700); return d; };
const LINKS = 'is a link or not a directory; give the path without links';
const FINAL = 'is reached through a link, a mapped drive or a short name; give its full path on a local disk';

async function demoCase(dir) {
  const {createDemoCase} = await import('../dist/demo.js');
  const demo = await createDemoCase(dir);
  demo.owner.close?.();
  const config = JSON.parse(fs.readFileSync(demo.configFile, 'utf8'));
  return {history: config.historyFile, storage: config.storage, dir};
}
/** One built command with the hooks; env adds the hooks' variables. */
function ops(args, env = {}) {
  const temp = mkroot('d-temp');
  const childEnv = {...process.env, TEMP: temp, TMP: temp, TMPDIR: temp, ...env};
  delete childEnv.NODE_TEST_CONTEXT;
  if (!env.IT_F21_MUTANT) delete childEnv.IT_F21_MUTANT;
  const mlog = env.IT_F21_MUTANT ? path.join(temp, '..', path.basename(temp) + '.mutants') : undefined;
  if (mlog) childEnv.F21_MUTANT_LOG = mlog;
  const r = spawnSync(process.execPath, ['--import', hooks, cli, ...args], {encoding: 'utf8', env: childEnv, timeout: 300000});
  if (mlog) {
    const m = JSON.parse(fs.readFileSync(mlog, 'utf8')); fs.unlinkSync(mlog);
    assert.ok(m.applied.length > 0 && JSON.stringify(m.applied) === JSON.stringify(m.expected), 'mutant ' + env.IT_F21_MUTANT + ' applied: ' + JSON.stringify(m));
  }
  let refusal; try { refusal = r.status === 2 ? JSON.parse(r.stderr) : undefined; } catch { refusal = {raw: r.stderr}; }
  return {status: r.status, stdout: r.stdout, stderr: r.stderr, refusal, temp: fs.readdirSync(temp)};
}
const snapshot = (c, target, env, history = c.history, storage = c.storage) => ops(['snapshot', '--history', history, '--storage', storage, '--directory', target], env);
/** A drive letter that is free for subst. */
function freeDrive() { for (const l of 'QRSTUVWXYZ') if (!fs.existsSync(l + ':\\')) return l + ':'; return undefined; }
const volumeOf = (drive) => { const v = spawnSync(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'mountvol.exe'), [drive, '/L'], {encoding: 'utf8'}).stdout.trim(); return /^\\\\\?\\Volume\{[0-9a-f-]+\}\\$/i.test(v) ? v : undefined; };
const shortName = (p) => spawnSync('cmd.exe', ['/d', '/c', 'for %I in ("' + p + '") do @echo %~sI'], {encoding: 'utf8', windowsVerbatimArguments: true}).stdout.trim();

test('f21 test 25: the held walk on Windows refuses links and accepts ordinary folders', winOnly, async (t) => {
  const root = mkroot('t25-longername');
  const c = await demoCase(path.join(root, 'case'));
  // An ordinary case: every ancestor is held from the drive root.
  const {holdAncestry} = await import('../dist/anchored-walk.js');
  const chain = holdAncestry(c.storage);
  try { assert.equal(chain[0].path, path.parse(c.storage).root, 'the first ancestor is the drive root'); assert.ok(chain.length >= 3); }
  finally { for (const d of chain) fs.closeSync(d.fd); }
  const ok = snapshot(c, path.join(root, 'snap-ok'));
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).walk, 'windows-ancestry');
  // A junction above the case.
  const junction = path.join(mkroot('t25j'), 'j');
  fs.symlinkSync(root, junction, 'junction');
  // The history reached through it (the record folder through a link is refused earlier still, by the storage check:
  // STORAGE_UNAVAILABLE "is not a canonical path", as on Linux).
  const viaJunction = (target, env = {}) => snapshot(c, target, env, path.join(junction, 'case', path.relative(c.dir, c.history)), c.storage);
  const j = viaJunction(path.join(root, 'snap-j'));
  assert.equal(j.refusal?.reason, 'PRIVATE_FILE_INVALID', JSON.stringify(j.refusal));
  assert.ok(String(j.refusal.detail).includes(LINKS), j.refusal.detail);
  const js = snapshot(c, path.join(root, 'snap-js'), {}, c.history, path.join(junction, 'case', path.relative(c.dir, c.storage)));
  assert.equal(js.status, 2, 'the record folder through a junction is refused too: ' + JSON.stringify(js.refusal));
  // A short name, and a subst drive: the final-path text.
  const short = shortName(c.dir);
  if (short.toLowerCase() !== c.dir.toLowerCase()) {
    const s = snapshot(c, path.join(root, 'snap-s'), {}, path.join(short, path.relative(c.dir, c.history)), path.join(short, path.relative(c.dir, c.storage)));
    assert.equal(s.refusal?.reason, 'PRIVATE_FILE_INVALID', JSON.stringify(s.refusal)); assert.ok(String(s.refusal.detail).includes(FINAL), s.refusal.detail);
  } else t.diagnostic('not run: the short-name case (short names are off on this disk)');
  const drive = freeDrive();
  let subst;
  if (drive && spawnSync('subst.exe', [drive, root]).status === 0) subst = drive;
  try {
    if (subst) {
      const s = snapshot(c, path.join(root, 'snap-d'), {}, path.join(subst + '\\', 'case', path.relative(c.dir, c.history)), path.join(subst + '\\', 'case', path.relative(c.dir, c.storage)));
      assert.equal(s.refusal?.reason, 'PRIVATE_FILE_INVALID', JSON.stringify(s.refusal)); assert.ok(String(s.refusal.detail).includes(FINAL), s.refusal.detail);
      // Staged mutant (iv): the final-path check dropped: the snapshot through the subst drive succeeds.
      const m4 = snapshot(c, path.join(root, 'snap-m4'), {IT_F21_MUTANT: 'walk-no-final-path'}, path.join(subst + '\\', 'case', path.relative(c.dir, c.history)), path.join(subst + '\\', 'case', path.relative(c.dir, c.storage)));
      assert.equal(m4.status, 0, 'mutant (iv): ' + m4.stderr);
    } else t.diagnostic('not run: the subst case (subst.exe failed or no free drive letter)');
  } finally { if (subst) spawnSync('subst.exe', [subst, '/d']); }
  // A junction inside the record folder: refused, and the planted marker in its target is never opened.
  const outside = mkroot('t25o'); fs.writeFileSync(path.join(outside, 'marker'), 'marker');
  const inner = await demoCase(path.join(mkroot('t25i'), 'case'));
  fs.symlinkSync(outside, path.join(inner.storage, 'inner-junction'), 'junction');
  const openLog = path.join(mkroot('t25l'), 'opens');
  const ij = snapshot(inner, path.join(path.dirname(inner.dir), 'snap'), {F21_OPEN_LOG: openLog});
  assert.equal(ij.status, 2, ij.stderr); assert.equal(ij.refusal?.reason, 'PRIVATE_FILE_INVALID', JSON.stringify(ij.refusal));
  const opened = fs.readFileSync(openLog, 'utf8').split('\n').filter(Boolean);
  assert.ok(opened.length > 0, 'the open wrapper was called for other files');
  assert.ok(!opened.some((p) => p.includes('marker')), 'the junction target is not read');
  // A record file with a second hard link.
  const hl = await demoCase(path.join(mkroot('t25h'), 'case'));
  fs.writeFileSync(path.join(hl.storage, 'extra'), 'x'); fs.linkSync(path.join(hl.storage, 'extra'), path.join(mkroot('t25hl'), 'second'));
  const h = snapshot(hl, path.join(path.dirname(hl.dir), 'snap'));
  assert.equal(h.refusal?.reason, 'PRIVATE_FILE_INVALID', JSON.stringify(h.refusal));
  // Hidden-link fixture (a junction to a volume-name target, probe P9), above and inside the case.
  const volume = volumeOf('C:\\');
  if (volume && root.toUpperCase().startsWith('C:\\')) {
    const hidden = path.join(mkroot('t25v'), 'hidden');
    const mk = spawnSync('cmd.exe', ['/d', '/c', 'mklink', '/J', hidden, volume], {encoding: 'utf8'});
    // P10 (Windows, itrunner): a standard user cannot even lstat a junction it made (Redirection Guard, MR-453 item 5): then the
    // hidden-link cases cannot be exercised by this account (Windows does not follow the junction for it either), and the junction
    // is removed by name with rmdir (the link, never its target), since existsSync answers false for it.
    const listed = () => fs.readdirSync(path.dirname(hidden)).includes(path.basename(hidden));
    let blocked;
    if (mk.status === 0) { try { fs.lstatSync(hidden); } catch (error) { blocked = error?.code ?? String(error); } }
    if (blocked !== undefined) {
      assert.ok(['UNKNOWN', 'EPERM', 'EACCES'].includes(blocked), 'premise: only the account\'s junction rule stops it (' + blocked + ')');
      t.diagnostic('WINDOWS-ACCOUNT (MR-453 item 5): the hidden-link cases are shown where the junction can be followed (administrator run); this account cannot (' + blocked + ')');
      const rd = spawnSync('cmd.exe', ['/d', '/c', 'rmdir', hidden], {encoding: 'utf8'});
      assert.equal(rd.status, 0, 'rmdir removed the hidden junction: ' + rd.stdout + rd.stderr); assert.equal(listed(), false, 'the hidden junction is gone');
    } else try {
      assert.equal(mk.status, 0, mk.stdout + mk.stderr); assert.equal(fs.lstatSync(hidden).isSymbolicLink(), false, 'fixture: Node does not see this link');
      const above = snapshot(c, path.join(root, 'snap-h'), {}, path.join(hidden, c.history.slice(3)), path.join(hidden, c.storage.slice(3)));
      assert.equal(above.refusal?.reason, 'PRIVATE_FILE_INVALID', 'hidden link above: ' + JSON.stringify(above.refusal));
      const inside = await demoCase(path.join(mkroot('t25k'), 'case'));
      const target = path.join(mkroot('t25kt'), 'target'); fs.mkdirSync(target); fs.writeFileSync(path.join(target, 'marker'), 'm');
      const mk2 = spawnSync('cmd.exe', ['/d', '/c', 'mklink', '/J', path.join(inside.storage, 'hidden-inner'), volume + target.slice(3) + '\\'], {encoding: 'utf8'});
      assert.equal(mk2.status, 0, mk2.stdout + mk2.stderr);
      const iv = snapshot(inside, path.join(path.dirname(inside.dir), 'snap'));
      assert.equal(iv.refusal?.reason, 'PRIVATE_FILE_INVALID', 'hidden link inside: ' + JSON.stringify(iv.refusal));
      fs.rmdirSync(path.join(inside.storage, 'hidden-inner'));
    } finally { if (listed()) { const rd = spawnSync('cmd.exe', ['/d', '/c', 'rmdir', hidden], {encoding: 'utf8'}); assert.equal(rd.status, 0, 'rmdir removed the hidden junction: ' + rd.stdout + rd.stderr); } }
  } else t.diagnostic('hidden-link fixture not made: no volume name for C:');
  // Staged mutants (P1 could only reach the first blocker): (i) only the root-path fix; (ii) only the ancestor-rule fix;
  // (iii) both, the visible-link test dropped (with the ancestor identity and final-path checks that would stop it first).
  const m1 = snapshot(c, path.join(root, 'snap-m1'), {IT_F21_MUTANT: 'walk-old-ancestor-rule'});
  assert.equal(m1.status, 2, 'mutant (i): exits 2 at the ancestor rule ' + m1.stderr.slice(0, 300));
  const m2 = snapshot(c, path.join(root, 'snap-m2'), {IT_F21_MUTANT: 'walk-old-root'});
  assert.equal(m2.status, 2, 'mutant (ii): exits 2 at the first ancestor ' + m2.stderr.slice(0, 300));
  const m3b = viaJunction(path.join(root, 'snap-m3b'), {IT_F21_MUTANT: 'walk-no-link-test'});
  assert.equal(m3b.status, 0, 'mutant (iii): a snapshot of a case reached through a junction succeeds ' + m3b.stderr.slice(0, 400));
  fs.unlinkSync(junction);
});

test('f21 test 37: a snapshot finishes on Windows without flushing folders, and a real flush error still stops it', winOnly, async (t) => {
  const root = mkroot('t37');
  const c = await demoCase(path.join(root, 'case'));
  const log = path.join(mkroot('t37l'), 'fsync');
  const ok = snapshot(c, path.join(root, 'snap'), {F21_FSYNC_LOG: log});
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ops(['verify', '--directory', path.join(root, 'snap')]).status, 0, 'verify accepts it');
  const kinds = fs.readFileSync(log, 'utf8').split('\n').filter(Boolean);
  assert.ok(kinds.includes('file'), 'fsyncSync was called for the files written');
  assert.ok(!kinds.includes('dir'), 'never with a folder descriptor');
  const failed = snapshot(c, path.join(root, 'snap-fail'), {F21_FSYNC_FAIL: 'file'});
  assert.equal(failed.status, 2, 'a file flush error stops the snapshot');
  assert.equal(ops(['verify', '--directory', path.join(root, 'snap-fail')]).status, 2, 'verify refuses what was started');
  // Mutant a: the Windows skip removed: the snapshot fails (probe P5). A fresh case: a failed snapshot above may hold its lease.
  const cm = await demoCase(path.join(mkroot('t37m'), 'case'));
  const m = snapshot(cm, path.join(root, 'snap-m'), {IT_F21_MUTANT: 'walk-flush-folders'});
  assert.notEqual(m.status, 0, 'mutant a: the snapshot fails (exit ' + m.status + ')');
  t.diagnostic('mutant a: exit ' + m.status + ', target folder present afterwards: ' + fs.existsSync(path.join(root, 'snap-m')) + ', stderr: ' + m.stderr.slice(0, 200));
});

test('f21 R13: a folder flush that fails is not swallowed on Linux and macOS', {skip: !['linux', 'darwin'].includes(process.platform) && 'Linux and macOS only'}, async () => {
  const root = mkroot('r13');
  const c = await demoCase(path.join(root, 'case'));
  const failed = snapshot(c, path.join(root, 'snap'), {F21_FSYNC_FAIL: 'dir', F21_FSYNC_FAIL_SITE: 'anchored-walk.js'});
  assert.equal(failed.status, 2, 'a folder flush of the walk (syncHeld) that fails stops the snapshot: ' + failed.stdout.slice(0, 200));
  // Contrast: test 37's mutant b (syncHeld catches EPERM) lets the snapshot succeed. A fresh case: the failed snapshot above
  // leaves its host lease (HOST_ALREADY_OWNED on the next snapshot of that case, on Linux as on Windows; not f21).
  const cm = await demoCase(path.join(mkroot('r13m'), 'case'));
  const m = snapshot(cm, path.join(root, 'snap-m'), {F21_FSYNC_FAIL: 'dir', F21_FSYNC_FAIL_SITE: 'anchored-walk.js', IT_F21_MUTANT: 'walk-flush-catch-eperm'});
  assert.equal(m.status, 0, 'mutant b: the snapshot succeeds ' + m.stderr.slice(0, 300));
});
