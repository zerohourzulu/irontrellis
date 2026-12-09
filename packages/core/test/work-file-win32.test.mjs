// f21 (SPEC-F21-02, MR-171, MR-174, MR-177): Windows work files, test file A. Each test is named by its number in the spec's
// section 8 table. A test marked "Windows" skips elsewhere with the reason "needs Windows and an NTFS disk"; that skip is not
// a pass. Every contrast runs a source mutant (support/win32-mutants.mjs) or the base head 591acc71 (IT_F21_BASE) in a worker
// and asserts that the behavior it names really appears: a file, a byte, a folder, an ACL or an exit, never only a message.
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {BASE, WIN, WIN_NAME, aclOf, icacls, listing, mkroot, mySid, rightsBySid, runWorker, sys32, winOnly, worker} from './support/win32-work.mjs';

const BYTES = 'RECORD-BYTES-f21';
const SY = 'S-1-5-18', BA = 'S-1-5-32-544', OW = 'S-1-3-4', EVERYONE = 'S-1-1-0', USERS = 'S-1-5-32-545';
const space = (token) => ({reason: 'WORK_SPACE_UNAVAILABLE', token});
const hasBody = (names) => Array.isArray(names) && names.some((n) => n.endsWith('body'));
const fourEntries = (acl, me) => assert.deepEqual(rightsBySid(acl), {[me]: 'FA', [SY]: 'FA', [BA]: 'FA', [OW]: 'RC'}, JSON.stringify(acl));
const layouts = (root) => ({caller: {parent: root}, temp: {temp: root}});
/** The 8.3 short spelling Windows gives for a path (cmd's %~sI). */
const shortName = (p) => cp.spawnSync('cmd.exe', ['/d', '/c', 'for %I in ("' + p + '") do @echo %~sI'], {encoding: 'utf8', windowsVerbatimArguments: true}).stdout.trim();

test('f21 test 1: a Windows work file has no name before its first byte', winOnly, (t) => {
  for (const cls of ['s1', 'mem']) {
    for (const [layout, args] of Object.entries(layouts(null))) {
      const root = mkroot('t1');
      const o = runWorker('open', {...args, ...(args.parent === null ? {parent: root} : {temp: root}), cls});
      assert.equal(o.error, undefined, JSON.stringify(o.error));
      assert.equal(o.unlinkHook, 1);
      assert.ok(hasBody(o.unlinkTree), cls + ' ' + layout + ': the body had its name at the unlink hook, with no data');
      assert.deepEqual(o.wroteTree, [], cls + ' ' + layout + ': nothing under the parent inside the first wrote hook');
      assert.equal(o.wroteNlink, 0);
      assert.equal(o.readBack, BYTES);
      assert.equal(o.fdAfterClose, 'EBADF');
      assert.deepEqual(o.afterTree, []);
    }
  }
  // Contrast 1: the name removal does not happen before the first write: the listing in the wrote hook shows body with bytes.
  const m1 = runWorker('open', {cls: 's1', parent: mkroot('t1m1')}, {mutant: 'skip-name-removal'});
  assert.ok(hasBody(m1.wroteTree) && m1.wroteBodySize === BYTES.length, 'mutant: a named body holds the first bytes ' + JSON.stringify(m1));
  // Contrast 2: 0x10000000 on the creating open: the name cannot be removed, so the append fails (probe P3 extra).
  const m2 = runWorker('open', {cls: 's1', parent: mkroot('t1m2')}, {mutant: 'exlock-create'});
  assert.equal(m2.wrote, 0);
  assert.deepEqual(m2.error?.detail, space('EBUSY'), 'mutant: the append fails');
  if (BASE) {
    const b = runWorker('open', {cls: 's1', parent: mkroot('t1b')}, {repo: BASE});
    assert.deepEqual(b.error?.detail, space('OTHER'), 'base 591acc71: the append throws');
    assert.equal(b.wrote, 0);
  } else t.diagnostic('base contrast not run: IT_F21_BASE is not set');
});

test('f21 test 2: once the file holds data, no process can open it', winOnly, () => {
  const root = mkroot('t2');
  const o = runWorker('open', {temp: root, secondProcess: true});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.equal(o.second.body, 'ENOENT', 'the former body path');
  assert.deepEqual(o.second.tree, [], 'every path under the parent');
  assert.equal(o.readBack, BYTES);
  // Contrast: name removal, zero-links check and run-folder removal all removed: the second process reads the record bytes.
  const m = runWorker('open', {temp: mkroot('t2m'), secondProcess: true}, {mutant: 'skip-name-removal'});
  assert.equal(m.second.body, BYTES, 'mutant: another process opened body and read the record bytes');
});

test('f21 test 3: the work folder and the file admit only the user, SYSTEM and Administrators, wherever TEMP is', winOnly, () => {
  const me = mySid();
  const defaultTemp = path.join(os.homedir(), 'AppData', 'Local', 'Temp');
  const roots = {
    'default TEMP': fs.realpathSync.native(fs.mkdtempSync(path.join(defaultTemp, 'f21-t3-'))),
    'Everyone full control': mkroot('t3e'),
    'Users read': mkroot('t3u'),
  };
  try {
    icacls([roots['Everyone full control'], '/grant', '*' + EVERYONE + ':(OI)(CI)F']);
    icacls([roots['Users read'], '/grant', '*' + USERS + ':(OI)(CI)R']);
    for (const [name, root] of Object.entries(roots)) {
      const scratch = mkroot('t3s');
      // Guard: the fixture's grant is visible on a plain folder made in that root.
      const plain = fs.mkdtempSync(path.join(root, 'plain-'));
      const plainAcl = rightsBySid(aclOf(plain, scratch));
      fs.rmdirSync(plain);
      if (name === 'Everyone full control') assert.equal(plainAcl[EVERYONE], 'FA', 'guard: ' + JSON.stringify(plainAcl));
      if (name === 'Users read') assert.ok(plainAcl[USERS] !== undefined, 'guard: ' + JSON.stringify(plainAcl));
      const o = runWorker('open', {temp: root, aclAtUnlink: true, scratch});
      assert.equal(o.error, undefined, name + ': ' + JSON.stringify(o.error));
      for (const which of ['run', 'parent', 'body']) fourEntries(o.acl[which], me);
      assert.equal(o.acl.run.protected, true);
      assert.deepEqual(o.afterTree, []);
    }
    // Contrast: section 3A skipped. In the Everyone root the body's ACL at the unlink hook lists Everyone.
    const scratch = mkroot('t3ms');
    const m = runWorker('open', {temp: roots['Everyone full control'], aclAtUnlink: true, scratch}, {mutant: 'skip-3a'});
    assert.equal(rightsBySid(m.acl.body)[EVERYONE], 'FA', 'mutant: Everyone may open the body ' + JSON.stringify(m.acl.body));
  } finally { fs.rmSync(roots['default TEMP'], {recursive: true, force: true}); }
});

test('f21 test 4: the open refuses, before any byte, when the file still has a name after removal', winOnly, () => {
  for (const cls of ['s1', 'mem']) {
    const root = mkroot('t4'), links = mkroot('t4l'), link = path.join(links, 'link');
    const o = runWorker('open', {cls, temp: root, link, appendAgain: true});
    assert.deepEqual(o.error?.detail, space('ENOTSUP'), cls + ': ' + JSON.stringify(o.error));
    assert.equal(o.wrote, 0);
    assert.equal(o.linkSize, 0, 'no byte reached the linked file');
    assert.deepEqual(o.afterTree, [], 'the run folder and the owned parent are gone');
    assert.equal(o.againError?.detail?.reason, 'FACTS_CLOSED');
  }
  // Contrast: the zero-links check removed: the append succeeds and the record bytes are read through the hard link.
  const root = mkroot('t4m'), link = path.join(mkroot('t4ml'), 'link');
  const m = runWorker('open', {temp: root, link, linkRead: true}, {mutant: 'no-zero-links'});
  assert.equal(m.error, undefined);
  assert.equal(m.throughLink, BYTES, 'mutant: record bytes readable through the link');
});

/** A FAT32 or exFAT folder: IRONTRELLIS_TEST_NON_NTFS_DIR, else F:\\it-f21 when that drive is FAT32 or exFAT. */
function nonNtfsDir() {
  const given = process.env.IRONTRELLIS_TEST_NON_NTFS_DIR ?? (WIN ? 'F:\\it-f21' : undefined);
  if (!given || !fs.existsSync(given)) return undefined;
  const ps = spawnSyncBounded('powershell.exe', ['-NoProfile', '-Command', "[System.IO.DriveInfo]::new('" + path.parse(given).root + "').DriveFormat"], {encoding: 'utf8'}, 60_000);
  const format = ps.stdout.trim();
  return /^(FAT32|exFAT|FAT)$/i.test(format) ? {dir: given, format} : undefined;
}
const fat = WIN ? nonNtfsDir() : undefined;
test('f21 test 5: a TEMP disk that is not NTFS refuses plainly and leaves nothing', WIN && fat === undefined
  ? {skip: 'needs a FAT32 or exFAT folder: set IRONTRELLIS_TEST_NON_NTFS_DIR, or run elevated so the test can attach a virtual disk'} : winOnly, (t) => {
  const dir = fs.mkdtempSync(path.join(fat.dir, 't5-'));
  try {
    const o = runWorker('open', {parent: dir});
    t.diagnostic('refusal on ' + fat.format + ': ' + JSON.stringify(o.error?.detail));
    assert.equal(o.error?.detail?.reason, 'WORK_SPACE_UNAVAILABLE');
    assert.ok(['EPERM', 'ENOTSUP'].includes(o.error.detail.token), JSON.stringify(o.error));
    assert.equal(o.wrote, 0);
    assert.deepEqual(o.afterTree, [], 'the folder is empty afterwards');
    // With the caller's ACL check out of the way, the zero-links check is what refuses on this disk (G5).
    const g = runWorker('open', {parent: dir}, {mutant: 'skip-3a'});
    assert.deepEqual(g.error?.detail, space('ENOTSUP'), 'G5 refuses on ' + fat.format + ': ' + JSON.stringify(g.error));
    assert.equal(g.wrote, 0);
    assert.deepEqual(g.afterTree, []);
    // Contrast: the ACL check, the zero-links check and the run-folder removal removed: a named body with bytes is on the disk.
    const m = runWorker('open', {parent: dir}, {mutant: 'skip-3a,no-zero-links,no-run-rmdir'});
    // On FAT32 the removed name stays, delete-pending (another open of it fails EPERM, its listed size is 0 until the close):
    // the mutant writes the record bytes into a file whose name is on the disk while the command runs.
    assert.ok(hasBody(m.wroteTree) && m.wrote === 1 && m.wroteNlink === 1 && m.readBack === BYTES, 'mutant: bytes written under a visible name ' + JSON.stringify(m));
    t.diagnostic('mutant on ' + fat.format + ': the named body during the write: listed size ' + m.wroteBodySize + ', open by name ' + m.wroteBodyText);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});

test('f21 test 6: creation faults refuse with their tokens and leave nothing', winOnly, (t) => {
  for (const [op, code] of [['create', 'EACCES'], ['create', 'EROFS'], ['create', 'EMFILE'], ['unlink', 'EACCES']]) {
    const root = mkroot('t6');
    const o = runWorker('open', {temp: root, fault: {op, code}});
    assert.deepEqual(o.error?.detail, space(code), op + ' ' + code);
    assert.equal(o.error.cause?.code, code, 'the original error is the cause');
    assert.equal(o.wrote, 0);
    assert.equal(o.faults[op], 1, 'the hook error is not retried');
    assert.deepEqual(o.afterTree, [], 'delete-on-close and cleanup left nothing');
  }
  // Contrast: delete-on-close dropped and the cleanup's unlink removed: an empty body stays after the unlink fault.
  const m = runWorker('open', {temp: mkroot('t6m'), fault: {op: 'unlink', code: 'EACCES'}}, {mutant: 'no-delete-on-close,no-cleanup-unlink'});
  assert.ok(hasBody(m.afterTree), 'mutant: an empty body stays ' + JSON.stringify(m.afterTree));
  if (BASE) {
    const b = runWorker('open', {temp: mkroot('t6b'), fault: {op: 'create', code: 'EACCES'}}, {repo: BASE});
    assert.equal(b.faults.create, undefined, 'base 591acc71: the hook never fires');
  } else t.diagnostic('base contrast not run: IT_F21_BASE is not set');
});

test('f21 test 7: write, read and close faults refuse as on Linux and macOS', winOnly, () => {
  const cases = [
    [{op: 'write', code: 'ENOSPC'}, {reason: 'WORK_SPACE_UNAVAILABLE', token: 'ENOSPC'}],
    [{op: 'write', code: 'EDQUOT'}, {reason: 'WORK_SPACE_UNAVAILABLE', token: 'EDQUOT'}],
    [{op: 'write', code: 'EFBIG'}, {reason: 'WORK_SPACE_UNAVAILABLE', token: 'EFBIG'}],
    [{op: 'write', code: 'EIO'}, {reason: 'WORK_FILE_IO', token: 'EIO'}],
    [{op: 'read', code: 'EIO'}, {reason: 'WORK_FILE_IO', token: 'EIO'}],
    [{op: 'read', short: true}, {reason: 'WORK_FILE_MISMATCH'}],
    [{op: 'read', cut: true}, {reason: 'WORK_FILE_MISMATCH'}],
    [{op: 'write', code: 'EBUSY'}, {reason: 'WORK_FILE_IO', token: 'OTHER'}],
    [{op: 'write', code: 'EPERM'}, {reason: 'WORK_FILE_IO', token: 'OTHER'}],
  ];
  for (const [fault, detail] of cases) {
    const o = runWorker('open', {temp: mkroot('t7'), fault});
    assert.deepEqual(o.error?.detail, detail, JSON.stringify(fault) + ' ' + JSON.stringify(o.error));
    assert.deepEqual(o.afterTree, []);
  }
  const c = runWorker('open', {temp: mkroot('t7c'), fault: {op: 'close', code: 'EIO'}, closeAgain: true});
  assert.equal(c.error, undefined);
  assert.deepEqual(c.closeError?.detail, {reason: 'WORK_FILE_IO', token: 'EIO'});
  assert.equal(c.secondClose, 'silent');
  // Contrast: the short-read comparison removed: the read returns a buffer whose tail is not the file's bytes.
  const m = runWorker('open', {temp: mkroot('t7m'), fault: {op: 'read', short: true}}, {mutant: 'no-short-read-check'});
  assert.equal(m.error, undefined);
  assert.notEqual(m.readBack, BYTES, 'mutant: the bytes returned are not the bytes written');
});

test('f21 test 8: a child process does not inherit the work file', winOnly, () => {
  for (const stdio of ['pipe', 'inherit']) {
    const o = runWorker('inherit', {dir: mkroot('t8'), parent: mkroot('t8p'), stdio: stdio === 'inherit' ? ['ignore', 'ignore', 'ignore'] : 'pipe'});
    assert.equal(o.flags.twin, o.flags.body, 'the twin and a real body are opened with the same flag word');
    assert.equal(typeof o.flags.twin, 'number');
    assert.equal(o.whileAlive, 'ENOENT', stdio + ': delete-on-close removed the twin when its only handle closed');
    assert.equal(o.afterExit, 'ENOENT');
  }
  // Control: the child is given the descriptor: the twin stays while the child lives, and goes when it exits.
  const c = runWorker('inherit', {dir: mkroot('t8c'), parent: mkroot('t8cp'), give: true});
  assert.equal(c.whileAlive, 'OPENED', 'control: the inherited handle keeps the file');
  assert.equal(c.afterExit, 'ENOENT');
});

/** One killed worker: by itself, by its parent, or by an uncaught exception, at one stage. */
async function killAt(args, how, mutant) {
  const env = {...process.env};
  delete env.NODE_TEST_CONTEXT;
  if (mutant) env.IT_F21_MUTANT = mutant; else delete env.IT_F21_MUTANT;
  const child = cp.spawn(process.execPath, ['--conditions=irontrellis-test', worker, 'kill', JSON.stringify({...args, how})], {stdio: ['ignore', 'pipe', 'pipe'], env});
  let stdout = '', stderr = '', reached = false;
  child.stdout.setEncoding('utf8').on('data', (text) => {
    stdout += text;
    for (const line of stdout.split('\n')) { try { if (JSON.parse(line).stage === args.stage) { reached = true; if (how === 'parent') child.kill('SIGKILL'); } } catch { /* partial */ } }
  });
  child.stderr.setEncoding('utf8').on('data', (text) => { stderr += text; });
  const timer = setTimeout(() => child.kill('SIGKILL'), 60000);
  const [code, signal] = await new Promise((resolve) => child.once('close', (c, s) => resolve([c, s])));
  clearTimeout(timer);
  return {code, signal, reached, stderr};
}
/** What a kill may leave (G12): no body at all; at the first three stages empty G3 folders and at most one small acl note. */
function residueOk(root, stage) {
  const names = listing(root);
  assert.ok(!names.some((n) => path.basename(n) === 'body'), stage + ': no body file ' + JSON.stringify(names));
  if (stage === 'write' || stage === 'compaction') { assert.deepEqual(names, [], stage + ': nothing'); return; }
  const notes = names.filter((n) => path.basename(n) === 'acl');
  assert.ok(notes.length <= 1, JSON.stringify(names));
  for (const n of names) {
    const s = fs.lstatSync(path.join(root, n));
    if (path.basename(n) === 'acl') assert.ok(s.isFile() && s.size <= 4096);
    else assert.ok(s.isDirectory() && WIN_NAME.test(path.basename(n)), 'only empty folders of the G3 shape: ' + n);
  }
}
test('f21 test 9: a killed command leaves no file with data under TEMP, at every stage', winOnly, async () => {
  for (const stage of ['create', 'privacy', 'unlink', 'write', 'compaction']) {
    for (const how of ['self', 'parent', 'exception']) {
      for (const layout of ['caller', 'temp']) {
        const root = mkroot('t9');
        const args = layout === 'caller' ? {parent: root, stage} : {temp: root, stage};
        const r = await killAt(args, how);
        assert.ok(r.reached, stage + ' ' + how + ' ' + layout + ': the worker reached the stage ' + r.stderr.slice(-500));
        assert.notEqual(r.code, 0);
        residueOk(root, stage);
        const next = runWorker('open', layout === 'caller' ? {parent: root} : {temp: root});
        assert.equal(next.error, undefined, JSON.stringify(next.error));
        assert.deepEqual(listing(root), [], stage + ' ' + how + ' ' + layout + ': the next work file left the root empty');
      }
    }
  }
  // Contrast a: delete-on-close dropped. At the unlink stage an empty body stays.
  const a = mkroot('t9a');
  assert.ok((await killAt({temp: a, stage: 'unlink'}, 'self', 'no-delete-on-close')).reached);
  assert.ok(listing(a).some((n) => path.basename(n) === 'body'), 'mutant a: a body stays ' + JSON.stringify(listing(a)));
  // Contrast b: the first write before the name removal, and delete-on-close dropped: a body with record bytes stays.
  const b = mkroot('t9b');
  assert.ok((await killAt({temp: b, stage: 'write'}, 'self', 'skip-name-removal,no-delete-on-close')).reached);
  const left = listing(b).filter((n) => path.basename(n) === 'body');
  assert.ok(left.length === 1 && fs.readFileSync(path.join(b, left[0]), 'latin1') === BYTES, 'mutant b: the record bytes stay under a name');
});

test('f21 test 13: the seal checks hold on a Windows work file, and fire on a change', winOnly, () => {
  // 100 RETIRE sweeps, each over a 2 MiB nameless file written in 256 KiB appends with pauses between them: all pass. Then a
  // write through the descriptor during the sweep (between its identity and its confirm) refuses WORK_FILE_MISMATCH.
  const o = runWorker('seal', {temp: mkroot('t13'), sweeps: 100, chunks: 8}, {timeout: 600000});
  assert.equal(o.passed, 100);
  assert.equal(o.hit, true, 'the seal hook ran during the sweep');
  assert.equal(o.refusal?.detail?.reason, 'WORK_FILE_MISMATCH', JSON.stringify(o.refusal));
});

test('f21 test 14: the change stamp does not fire by itself on Windows', winOnly, () => {
  const o = runWorker('changestamp', {temp: mkroot('t14')});
  assert.equal(o.idleEqual, true, 'equal after 3 seconds with no write: ' + o.a + ' ' + o.b);
  assert.equal(o.afterWriteDiffers, true, 'one more write changes it (the half that shows the stamp can change)');
  const s = runWorker('stampStore', {parent: mkroot('t14s')}, {timeout: 600000});
  assert.equal(s.fullSweepsBySignal, 0, '10,000 rows: no full check from the external-change signal ' + JSON.stringify(s));
});

test('f21 test 20: the spelling of TEMP does not cause a refusal', winOnly, (t) => {
  const root = mkroot('t20-longername');
  const short = shortName(root);
  const spellings = {
    'upper case': root.toUpperCase(),
    'trailing backslash': root + '\\',
    'forward slashes': root.replaceAll('\\', '/'),
    'lower-case drive letter': root[0].toLowerCase() + root.slice(1),
  };
  if (short && short.toLowerCase() !== root.toLowerCase()) spellings['8.3 short name'] = short;
  else t.diagnostic('not run: the 8.3 short name case (short names are off on this disk: ' + short + ')');
  for (const [name, temp] of Object.entries(spellings)) {
    const o = runWorker('open', {temp, watch: root});
    assert.equal(o.error, undefined, name + ': ' + JSON.stringify(o.error));
    assert.ok(o.unlinkTree.some((n) => WIN_NAME.test(n)), name + ': the work folder is in the same final folder ' + JSON.stringify(o.unlinkTree));
    assert.deepEqual(o.afterTree, [], name);
  }
  if (spellings['8.3 short name']) {
    // Contrast: newWorkParent from os.tmpdir() as given: the new folder's final path is not where it was made, so it refuses.
    const m = runWorker('open', {temp: short, watch: root}, {mutant: 'tmpdir-as-given'});
    assert.deepEqual(m.error?.detail, space('EACCES'), 'mutant: refused ' + JSON.stringify(m.error));
  }
});

/** The volume-name path of C: (mountvol), for a junction Node's lstat does not report as a link (probe P9). */
function volumeOf(drive) {
  const r = cp.spawnSync(sys32('mountvol.exe'), [drive, '/L'], {encoding: 'utf8'});
  const v = r.stdout.trim();
  return /^\\\\\?\\Volume\{[0-9a-f-]+\}\\$/i.test(v) ? v : undefined;
}
test('f21 test 21: a caller\'s work parent reached through a link is refused; TEMP through a junction is resolved', winOnly, (t) => {
  const root = mkroot('t21-longername'), target = path.join(root, 'target'), target2 = path.join(root, 'target2');
  fs.mkdirSync(target); fs.mkdirSync(path.join(target2, 'sub'), {recursive: true});
  const junction = path.join(root, 'junction'), ancestor = path.join(root, 'ancestor');
  fs.symlinkSync(target, junction, 'junction'); fs.symlinkSync(target2, ancestor, 'junction');
  assert.ok(fs.lstatSync(junction).isSymbolicLink(), 'fixture: the junction is a link Node sees');
  // MR-453: whether this account can follow a junction it made. An administrator can; the standard user itrunner cannot
  // (Windows refuses; Node reports UNKNOWN, errno -4094). The premise is recorded and decides the TEMP arm and the contrast.
  let follows;
  try { fs.readdirSync(junction); follows = true; } catch (error) { follows = error?.code ?? String(error); }
  t.diagnostic('this account ' + (follows === true ? 'can' : 'cannot (' + follows + ')') + ' follow a junction it made');
  const short = shortName(target);
  // MR-453: a parent that is a junction, or is reached through one Node's lstat reports, is ENOFOLLOW (its own next step) for
  // every account; a short name stays EACCES.
  const parents = {'a junction': [junction, 'ENOFOLLOW'], 'an ancestor junction': [path.join(ancestor, 'sub'), 'ENOFOLLOW']};
  if (short.toLowerCase() !== target.toLowerCase()) parents['a short name'] = [short, 'EACCES'];
  else t.diagnostic('not run: the short-name parent (short names are off on this disk)');
  const volume = volumeOf('C:\\');
  let hidden;
  if (volume && root.toUpperCase().startsWith('C:\\')) {
    hidden = path.join(root, 'hidden');
    const mk = cp.spawnSync('cmd.exe', ['/d', '/c', 'mklink', '/J', hidden, volume], {encoding: 'utf8'});
    let seen;
    if (mk.status === 0) { try { seen = {stat: fs.lstatSync(hidden)}; } catch (error) { seen = {error}; } }
    if (seen?.error !== undefined) {
      // MR-453, standard-user arm: this account cannot even lstat the junction it made (Windows does not follow it for this
      // account). MR-455: Node's lstat then reports no link anywhere on the path (an UNKNOWN is no proof of one), so the open keeps
      // the OS result, OTHER, whose Windows next step names a link as one possible cause (was ENOFOLLOW at MR-453).
      assert.notEqual(follows, true, 'premise: an account that cannot lstat its own junction cannot follow its junctions either');
      parents['a hidden junction (volume-name target)'] = [path.join(hidden, target.slice(3)), 'OTHER'];
    } else if (seen !== undefined && !seen.stat.isSymbolicLink() && fs.realpathSync.native(hidden).toUpperCase() === 'C:\\') {
      // An account that can follow it: Node's lstat does not report this junction as a link (probe P9), so it cannot be told
      // from a short name or a subst drive: EACCES.
      parents['a hidden junction (volume-name target)'] = [path.join(hidden, target.slice(3)), 'EACCES'];
    } else { t.diagnostic('hidden-link fixture not made: ' + mk.stdout + mk.stderr + (seen?.error ? ' ' + seen.error.code : '')); if (mk.status !== 0) hidden = undefined; }
  } else t.diagnostic('hidden-link fixture not made: no volume name for C:');
  try {
    for (const [name, [parent, token]] of Object.entries(parents)) {
      const o = runWorker('open', {parent, watch: target});
      assert.deepEqual(o.error?.detail, space(token), name + ': ' + JSON.stringify(o.error));
      assert.equal(o.wrote, 0);
      assert.deepEqual(listing(target), [], name + ': the target folder is unchanged');
      assert.deepEqual(listing(path.join(target2, 'sub')), []);
    }
    const viaTemp = runWorker('open', {temp: junction, watch: target});
    if (follows === true) {
      assert.equal(viaTemp.error, undefined, JSON.stringify(viaTemp.error));
      assert.ok(viaTemp.unlinkTree.some((n) => WIN_NAME.test(n)), 'TEMP through a junction: the work folder is made in the real folder');
    } else {
      // MR-453, standard-user arm: TEMP through a junction this account cannot follow is refused with ENOFOLLOW (before: OTHER,
      // with the free-space step), and nothing is made behind it.
      assert.deepEqual(viaTemp.error?.detail, space('ENOFOLLOW'), 'TEMP through a junction this account cannot follow: ' + JSON.stringify(viaTemp.error));
      assert.equal(viaTemp.wrote, 0);
    }
    assert.deepEqual(listing(target), []);
    if (follows === true) {
      // Contrast: the visible-link and final-path tests dropped: at the unlink hook a run folder is inside the junction's target.
      const m = runWorker('open', {parent: junction, watch: target}, {mutant: 'no-parent-link-checks'});
      assert.ok(m.unlinkTree?.some((n) => /^R/.test(n)), 'mutant: a run folder inside the target ' + JSON.stringify(m));
    } else {
      // Standard-user arm: without its link checks the open still cannot make a run folder behind the junction, because Windows
      // does not follow it for this account; the mutant is run and nothing appears in the target. The contrast itself is shown
      // where the junction can be followed (the administrator's run of this file).
      const m = runWorker('open', {parent: junction, watch: target}, {mutant: 'no-parent-link-checks'});
      assert.notEqual(m.error, undefined, 'mutant as this account: the open still fails ' + JSON.stringify(m));
      assert.deepEqual(listing(target), [], 'mutant as this account: nothing behind the junction');
      t.diagnostic('no-parent-link-checks contrast shown where the junction can be followed (administrator run); this account cannot (' + follows + ')');
    }
  } finally { if (hidden) fs.rmdirSync(hidden); fs.unlinkSync(junction); fs.unlinkSync(ancestor); }
});

test('f21 test 22: a work parent that is a file, or missing, is refused', winOnly, () => {
  const root = mkroot('t22'), file = path.join(root, 'file'), missing = path.join(root, 'missing'), ok = path.join(root, 'ok');
  fs.writeFileSync(file, ''); fs.mkdirSync(ok);
  for (const parent of [file, missing]) {
    const o = runWorker('open', {parent, watch: root, wrap: true});
    assert.equal(o.error?.detail?.reason, 'WORK_SPACE_UNAVAILABLE', JSON.stringify(o.error));
    assert.deepEqual(o.counts.spawnSync, [], 'no child process is started');
    assert.ok(!o.counts.mkdtempSync.some((p) => p.startsWith(parent)), 'nothing is made in ' + parent);
    assert.ok(!o.counts.opendirSync.some((p) => p.startsWith(parent)), 'nothing is listed in ' + parent);
    assert.deepEqual(listing(root), ['file', 'ok']);
  }
  const control = runWorker('open', {parent: ok, watch: ok, wrap: true});
  assert.equal(control.error, undefined);
  assert.ok(control.counts.mkdtempSync.some((p) => p.startsWith(ok)) && control.counts.opendirSync.some((p) => p.startsWith(ok)), 'control: the wrappers see the calls');
  // Contrast: the parent rule skipped for a caller's parent: the code goes on to make a run folder there.
  for (const parent of [file, missing]) {
    const m = runWorker('open', {parent, watch: root, wrap: true}, {mutant: 'skip-caller-rule'});
    assert.ok(m.counts.mkdtempSync.some((p) => p.startsWith(parent)), 'mutant: a run folder is made in ' + parent);
  }
});

test('f21 test 28: the folder the next step names is the folder the command uses', {skip: !['win32', 'linux', 'darwin'].includes(process.platform)}, () => {
  if (WIN) {
    const x = mkroot('t28x'), y = mkroot('t28y'), z = mkroot('t28z');
    const a = runWorker('open', {temp: x, watch: x});
    assert.ok(a.unlinkTree.some((n) => WIN_NAME.test(n)), 'TEMP=X: under X');
    const b = runWorker('open', {unsetTemp: true, tmpOnly: y, watch: y});
    assert.ok(b.unlinkTree.some((n) => WIN_NAME.test(n)), 'TEMP unset, TMP=Y: under Y ' + JSON.stringify(b));
    // The contrast: the old advice ("set TMPDIR") moves nothing.
    const c = runWorker('open', {temp: x, tmpdir: z, watch: x});
    assert.ok(c.unlinkTree.some((n) => WIN_NAME.test(n)), 'TEMP=X, TMPDIR=Z: still under X');
    assert.deepEqual(listing(z), [], 'nothing under Z');
    return;
  }
  const z = mkroot('t28z');
  fs.chmodSync(z, 0o700);
  const o = runWorker('open', {tmpdir: z, watch: z});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  if (process.platform === 'linux') assert.equal(path.dirname(o.fdTarget), z, 'TMPDIR=Z: the unnamed file is in Z ' + o.fdTarget);
  else assert.ok(o.unlinkTree.length > 0, 'TMPDIR=Z: the work folder is under Z');
});

test('f21 test 30: work-folder names on Windows stay inside the length budget', () => {
  const root = mkroot('t30');
  const o = runWorker('names', {pid: 0x7fffffff}, {env: {TMPDIR: root, TEMP: root, TMP: root}});
  const h10 = {facts: 'irontrellis-facts-', work: 'mem01-record-parent-', entity: 'irontrellis-entity-', inspect: 'mem01-inspect-parent-'};
  assert.equal(o.names.length, 4);
  for (const n of o.names) {
    assert.ok(Buffer.byteLength(n.parent) <= h10[n.kind].length + 6, n.parent);
    assert.ok(Buffer.byteLength(n.run) <= 'mem01-record-work-'.length + 6, n.run);
    assert.ok(n.runPath <= n.rootBytes + 55);
    for (const name of [n.parent, n.run]) {
      assert.match(name, WIN_NAME);
      assert.equal(parseInt(/^.([1-9a-z][0-9a-z]{0,5})-win/.exec(name)[1], 36), 0x7fffffff, 'the name parses back to the process id');
    }
  }
  assert.deepEqual(listing(root), []);
  // Contrast: the tag longer than 16 - pid.length characters: the names no longer have the G3 shape and do not parse back.
  const m = runWorker('names', {pid: 0x7fffffff, kinds: ['work']}, {mutant: 'long-tag', env: {TMPDIR: root, TEMP: root, TMP: root}});
  assert.doesNotMatch(m.names[0].parent, WIN_NAME, 'mutant: ' + m.names[0].parent);
});

const secondAccount = process.env.IRONTRELLIS_TEST_SECOND_ACCOUNT;
test('f21 test 31: another account cannot open the work file between its creation and the removal of its name', WIN && !secondAccount
  ? {skip: 'needs a second standard account: set IRONTRELLIS_TEST_SECOND_ACCOUNT'} : winOnly, () => {
  const root = mkroot('t31');
  icacls([root, '/grant', '*' + EVERYONE + ':(OI)(CI)F']);
  const o = runWorker('open', {temp: root, secondAccount});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.ok(o.second.user && o.second.user !== os.userInfo().username, 'the helper runs as another account: ' + JSON.stringify(o.second));
  assert.equal(o.second.readdir, 'EPERM', 'the second account cannot list the run folder');
  assert.equal(o.second.open, 'EPERM', 'the second account cannot open the body');
  assert.equal(o.readBack, BYTES);
  // Contrast: section 3A skipped. The helper opens body at the hook, keeps the handle, and reads the record bytes afterwards.
  const rootM = mkroot('t31m');
  icacls([rootM, '/grant', '*' + EVERYONE + ':(OI)(CI)F']);
  const m = runWorker('open', {temp: rootM, secondAccount, secondKeep: true}, {mutant: 'skip-3a'});
  assert.equal(m.second.open, 'OPENED', 'mutant: ' + JSON.stringify(m.second));
  assert.equal(m.secondRead.text, BYTES, 'mutant: the other account read the record bytes through its handle');
});

// MR-212 H1: the user id that section 3A grants is whoami's output read back through the descriptor whoami wrote (created
// with no sharing), never reopened by name, and it must be a user account's. GROUP_ID is a group both test accounts are in
// and that icacls writes as a raw id, not a two-letter alias (VM probe in fixes-f21.md: NT AUTHORITY\Local account).
const GROUP_ID = 'S-1-5-113', USER_SID = 'S-1-5-21-1-2-3-1001', USER_SID2 = 'S-1-5-21-1-2-3-1002';
const whoamiLine = (sid) => '"host\\user","' + sid + '"';
const standIn = (root) => ({env: {TMPDIR: root, TEMP: root, TMP: root}});
test('f21 H1 (MR-212): another account cannot plant the user id while whoami runs', WIN && !secondAccount
  ? {skip: 'needs a second standard account: set IRONTRELLIS_TEST_SECOND_ACCOUNT'} : winOnly, () => {
  const me = mySid();
  const root = mkroot('h1'), scratch = mkroot('h1s');
  icacls([root, '/grant', '*' + EVERYONE + ':(OI)(CI)F']);
  // The second account's helper tries to replace the whoami note (in the new W folder, which TEMP's Everyone entry still
  // reaches) with a line naming GROUP_ID, while whoami's descriptor is open; later it tries to open the body and keep it.
  const o = runWorker('open', {temp: root, wrap: true, plant: {line: '"x","' + GROUP_ID + '"'}, secondAccount, secondKeep: true, aclAtUnlink: true, scratch});
  assert.ok(o.plant?.user && o.plant.user !== os.userInfo().username, 'the planter runs as another account: ' + JSON.stringify(o.plant));
  assert.equal(o.second?.open, 'EPERM', 'the second account cannot open the body: ' + JSON.stringify({second: o.second, plant: o.plant}));
  assert.notEqual(o.secondRead?.text, BYTES, 'the second account read no record bytes');
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.equal(o.readBack, BYTES);
  const run = rightsBySid(o.acl.run);
  assert.equal(run[me], 'FA', 'the run grants this user: ' + JSON.stringify(run));
  assert.equal(run[GROUP_ID], undefined, 'the planted group is granted nothing: ' + JSON.stringify(run));
  assert.ok(['EBUSY', 'EPERM'].includes(o.plant.overwrite) && ['EBUSY', 'EPERM'].includes(o.plant.rename), 'the held note could be neither replaced nor renamed: ' + JSON.stringify(o.plant));
});

test('f21 H1 (MR-212): a note replaced by name while whoami runs is never read', () => {
  const root = mkroot('h1p');
  const o = runWorker('sid', {lines: [whoamiLine(USER_SID)], plant: '"x","' + GROUP_ID + '"'}, standIn(root));
  assert.deepEqual(o.calls[0].granted, [USER_SID], 'the user is granted, not the planted group: ' + JSON.stringify(o));
  assert.equal(o.calls[0].error, undefined, JSON.stringify(o.calls[0].error));
  // Off Windows nothing stops the replacement by name, so the read through the descriptor is what keeps the planted line out;
  // on Windows the replacement itself fails while the note is held with no sharing.
  if (WIN) assert.ok(['EBUSY', 'EPERM'].includes(o.planted), 'the held note could not be renamed: ' + o.planted);
  else assert.equal(o.planted, 'OK', 'guard: the note was replaced by name');
});

// MR-220 N1: an id that a work folder cannot be restricted to (a group, SYSTEM, a domain id without its account number) has its
// own cause, EACCOUNT (its text and step: mcp-gateway/test/public-refusals-table.test.mjs, test 27).
test('f21 H1 (MR-212), MR-220 N1: an id from whoami that is neither a user account nor an accepted service identity is refused with EACCOUNT, nothing is granted, and the next open asks again', () => {
  for (const id of [GROUP_ID, EVERYONE, 'S-1-5-11', USERS, SY, 'S-1-5-21-1-2-3', 'S-1-5-80-0', 'S-1-5-82-1-2-3-4']) {
    const root = mkroot('h1g');
    const o = runWorker('sid', {lines: [whoamiLine(id), whoamiLine(USER_SID)], calls: 2}, standIn(root));
    assert.deepEqual(o.calls[0].error?.detail, space('EACCOUNT'), id + ': the open refuses with its own cause ' + JSON.stringify(o.calls[0]));
    assert.deepEqual(o.calls[0].granted, [], id + ': nothing is granted');
    assert.deepEqual(o.calls[0].left, [], id + ': the folder made for it is removed');
    assert.deepEqual([o.calls[1].error, o.calls[1].whoami, o.calls[1].granted], [undefined, 1, [USER_SID]], id + ': the next open asks whoami again');
  }
});

// MR-220 N1: the service identities a work folder can be restricted to are accepted (refused EPERM at 33cbef0a): a virtual
// service account, an application pool identity, LOCAL SERVICE and NETWORK SERVICE (which icacls writes as LS and NS), and an
// Entra ID account. The stand-in icacls writes the two aliases as the real one does (VM probe in fixes-f21.md).
test('f21 MR-220 N1: a virtual service account, an application pool identity, LOCAL SERVICE and NETWORK SERVICE are accepted', () => {
  for (const id of ['S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415', 'S-1-5-19', 'S-1-5-20', 'S-1-12-1-1-2-3-4']) {
    const root = mkroot('n1');
    const o = runWorker('sid', {lines: [whoamiLine(id)]}, standIn(root));
    assert.deepEqual([o.calls[0].error, o.calls[0].made, o.calls[0].granted], [undefined, true, [id]], id + ': the folder is made, restricted to this identity and read back ' + JSON.stringify(o.calls[0]));
  }
});

test('f21 H1 (MR-212): a section 3A failure forgets the cached user id', () => {
  const root = mkroot('h1c');
  const o = runWorker('sid', {lines: [whoamiLine(USER_SID), whoamiLine(USER_SID2)], calls: 3, extraEntryAt: 2}, standIn(root));
  assert.deepEqual([o.calls[0].error, o.calls[0].whoami, o.calls[0].granted], [undefined, 1, [USER_SID]], JSON.stringify(o.calls[0]));
  assert.deepEqual(o.calls[1].error?.detail, space('EPERM'), 'guard: the second read-back finds a fifth entry ' + JSON.stringify(o.calls[1]));
  assert.deepEqual([o.calls[2].error, o.calls[2].whoami, o.calls[2].granted], [undefined, 1, [USER_SID2]], 'after the failure whoami is asked again ' + JSON.stringify(o.calls[2]));
});

// MR-212 L7: one identity re-check after the create. Between the read-back and the create, the verified run folder is moved
// aside and a folder that admits everyone is put at its path: the open refuses before the body's name is removed, so the
// second account (asked at that point) never reaches it.
test('f21 L7 (MR-212): a run folder swapped between its read-back and the create is refused', WIN && !secondAccount
  ? {skip: 'needs a second standard account: set IRONTRELLIS_TEST_SECOND_ACCOUNT'} : winOnly, () => {
  const root = mkroot('l7');
  const o = runWorker('open', {parent: root, watch: root, wrap: true, swapRunAtCreate: true, secondAccount, secondKeep: true});
  assert.ok(o.swappedRun, 'guard: the run folder was swapped ' + JSON.stringify(o));
  assert.equal(o.second, undefined, 'the second account was never given a body to open: ' + JSON.stringify({second: o.second, read: o.secondRead}));
  assert.equal(o.wrote, 0, 'nothing was written');
  assert.equal(o.error?.detail?.reason, 'WORK_FILE_MISMATCH', JSON.stringify(o.error));
  assert.ok(!listing(root).some((n) => n.endsWith('body')), 'no body is left: ' + JSON.stringify(listing(root)));
});

// MR-212 L6: the read-back lists at most two names of a caller's parent, however many it holds.
test('f21 L6 (MR-212): the read-back reads at most two names of a caller\'s parent', winOnly, () => {
  const root = mkroot('l6');
  const o = runWorker('verifyNames', {parent: root, entries: 300});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.ok(o.names <= 2, 'names of the parent read: ' + o.names);
  assert.ok(o.listings >= 1, 'guard: the parent was listed');
});

test('f21 test 32: if the work folder cannot be made private, the command refuses before it makes the file', winOnly, () => {
  const me = mySid();
  const noBody = (o) => assert.ok(!o.counts.openSync.some((x) => x.path.endsWith('body')), 'no body was ever created');
  // (i) SystemRoot points at an empty folder: icacls.exe cannot start.
  const root1 = mkroot('t32a'), empty = mkroot('t32sys');
  const a = runWorker('open', {temp: root1, systemRoot: empty, wrap: true});
  assert.deepEqual(a.error?.detail, space('EPERM'), JSON.stringify(a.error));
  noBody(a); assert.deepEqual(listing(root1), []);
  // (ii) after the real "set", one more entry is added with the real icacls before the read-back.
  const root2 = mkroot('t32b');
  const b = runWorker('open', {temp: root2, wrap: true, extraGrant: '*' + USERS + ':(OI)(CI)R'});
  assert.deepEqual(b.error?.detail, space('EPERM'), JSON.stringify(b.error));
  noBody(b); assert.deepEqual(listing(root2), [], 'the folder just made and its acl note are gone');
  // (iii) a caller's parent that grants BUILTIN\Users read.
  const parent = mkroot('t32c'), scratch = mkroot('t32s');
  icacls([parent, '/grant', '*' + USERS + ':(OI)(CI)R']);
  const before = aclOf(parent, scratch).sddl;
  const c = runWorker('open', {parent, wrap: true});
  assert.deepEqual(c.error?.detail, space('EPERM'), JSON.stringify(c.error));
  noBody(c); assert.deepEqual(listing(parent), []);
  assert.equal(aclOf(parent, scratch).sddl, before, 'the caller\'s ACL is unchanged');
  void me;
  // Contrast: the verify step accepts anything. In (ii) a body is created in a folder whose ACL admits the extra account.
  const m = runWorker('open', {temp: mkroot('t32m'), wrap: true, extraGrant: '*' + USERS + ':(OI)(CI)R', aclAtUnlink: true, scratch}, {mutant: 'verify-accepts-anything'});
  assert.equal(m.unlinkHook, 1, 'mutant: the body was created');
  assert.ok(rightsBySid(m.acl.parent)[USERS] !== undefined || rightsBySid(m.acl.run)[USERS] !== undefined, 'mutant: a folder holding the body admits BUILTIN\\Users ' + JSON.stringify(m.acl));
});

test('f21 test 33: a program that holds the folder for a moment does not stop the command; one that holds it for good gets a plain refusal', winOnly, () => {
  // Fixture check: a process whose current folder is a folder makes rmdirSync of that folder fail.
  const fixture = mkroot('t33f'), probe = path.join(fixture, 'held'), ready = path.join(fixture, 'ready');
  fs.mkdirSync(probe);
  const holder = cp.spawn(process.execPath, ['-e', "require('fs').writeFileSync(process.argv[1], ''); setTimeout(() => {}, 1500)", ready], {cwd: probe, stdio: 'ignore'});
  while (!fs.existsSync(ready)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  let code;
  try { fs.rmdirSync(probe); code = 'removed'; } catch (e) { code = e.code; }
  assert.ok(['EBUSY', 'EPERM', 'EACCES'].includes(code), 'fixture: the holder blocks the removal (' + code + ')');
  const scratch = mkroot('t33s');
  const brief = runWorker('open', {temp: mkroot('t33a'), holdRunMs: 300, wrap: true, scratch});
  assert.equal(brief.error, undefined, JSON.stringify(brief.error));
  assert.ok(brief.counts.rmdirSync > 2, 'more than one attempt at the held folder: ' + brief.counts.rmdirSync);
  const rootB = mkroot('t33b');
  const long = runWorker('open', {temp: rootB, holdRunMs: 5000, scratch});
  assert.deepEqual(long.error?.detail, space('EBUSY'), JSON.stringify(long.error));
  assert.ok(long.ms >= 2900 && long.ms < 15000, 'after about 3 seconds: ' + long.ms);
  assert.equal(long.wrote, 0);
  assert.ok(!listing(rootB).some((n) => path.basename(n) === 'body'), 'no body');
  const next = runWorker('open', {temp: rootB});
  assert.equal(next.error, undefined);
  assert.deepEqual(listing(rootB), [], 'once the holder let go, the next pass left nothing');
  // Contrast: one attempt only. The 300 ms case fails with a refusal.
  const m = runWorker('open', {temp: mkroot('t33m'), holdRunMs: 300, scratch}, {mutant: 'one-attempt'});
  assert.deepEqual(m.error?.detail, space('EBUSY'), 'mutant: ' + JSON.stringify(m.error));
  holder.kill();
});

test('f21 test 34: a Windows that is too old is told so', winOnly, () => {
  for (const [release, token] of [['10.0.14393', 'ENOSYS'], ['10.0.16299', 'ENOTSUP'], [undefined, 'ENOTSUP']]) {
    const link = path.join(mkroot('t34l'), 'link');
    const o = runWorker('open', {temp: mkroot('t34'), link, ...(release === undefined ? {} : {release})});
    assert.deepEqual(o.error?.detail, space(token), (release ?? os.release()) + ': ' + JSON.stringify(o.error));
    assert.equal(o.linkSize, 0);
  }
  // Contrast: the zero-links check replaced by a test of the release: with the real release and the link, bytes are readable.
  const link = path.join(mkroot('t34ml'), 'link');
  const m = runWorker('open', {temp: mkroot('t34m'), link, linkRead: true}, {mutant: 'release-instead-of-links'});
  assert.equal(m.error, undefined);
  assert.equal(m.throughLink, BYTES, 'mutant: record bytes through the link');
});

/** Fake icacls.exe and whoami.exe that write a marker (compiled with PowerShell's Add-Type). */
function fakePrograms(dir, marker) {
  const src = 'public static class P { public static void Main(string[] a) { System.IO.File.AppendAllText(@"' + marker + '", "ran\\n"); } }';
  for (const name of ['icacls.exe', 'whoami.exe']) {
    const out = path.join(dir, name);
    const r = spawnSyncBounded('powershell.exe', ['-NoProfile', '-Command', "Add-Type -TypeDefinition '" + src.replaceAll("'", "''") + "' -OutputAssembly '" + out + "' -OutputType ConsoleApplication"], {encoding: 'utf8'}, 120_000);
    assert.ok(fs.existsSync(out), 'fixture: the fake ' + name + ' was built ' + r.stdout + r.stderr);
  }
  // Guard: the fake really writes the marker when it is run.
  cp.spawnSync(path.join(dir, 'whoami.exe'), []);
  assert.ok(fs.existsSync(marker), 'fixture: the fake writes its marker');
  fs.unlinkSync(marker);
}
test('f21 test 38: the only programs started are icacls.exe and whoami.exe from System32', winOnly, () => {
  const fakes = mkroot('t38f'), marker = path.join(mkroot('t38k'), 'marker');
  fakePrograms(fakes, marker);
  const env = {PATH: fakes + ';' + process.env.PATH};
  const o = runWorker('spawns', {cwd: fakes, temp: mkroot('t38'), passParent: mkroot('t38p')}, {env});
  assert.equal(o.error, undefined, JSON.stringify(o));
  const system32 = path.join(process.env.SystemRoot, 'System32').toLowerCase();
  for (const c of o.calls) {
    assert.equal(path.dirname(c.file).toLowerCase(), system32, 'an absolute path under System32: ' + c.file);
    assert.equal(c.shell, false);
    assert.deepEqual(c.env, ['SystemRoot']);
  }
  // MR-191 item 2: whoami once per process; per work file one "set" for each new folder (W, R) and one read-back of both
  // (icacls /save /T on W), nothing kept from one open to the next.
  assert.deepEqual(o.opens[0], ['whoami.exe', 'icacls.exe', 'icacls.exe', 'icacls.exe'], 'one whoami, a set per new folder, one read-back');
  assert.deepEqual(o.opens[1], ['icacls.exe', 'icacls.exe', 'icacls.exe'], 'whoami once per process');
  assert.equal(o.passCalls, 0, 'the recovery pass alone starts nothing');
  assert.equal(fs.existsSync(marker), false, 'no fake ran');
  // Contrast: the programs named without a path. The fake in the working folder runs and its marker appears.
  runWorker('spawns', {cwd: fakes, temp: mkroot('t38m'), passParent: mkroot('t38mp'), count: 1}, {env, mutant: 'bare-program-names'});
  assert.equal(fs.existsSync(marker), true, 'mutant: a fake program ran');
});

// MR-192 (a): the history-facts F parent is made (and its ACL read back) before the owner's ledger exists. Its two notes
// (whoami's, and icacls /save's) are held and shown to that ledger with the held input's bytes when it opens: a library
// open of a held history shows the ledger both notes. Contrast: the mutant that drops them from the open shows
// neither.
test('f21 MR-192 (a): the facts parent\'s ACL notes are charged to the owner ledger when it opens', winOnly, () => {
  const o = runWorker('factsNotes', {temp: mkroot('tfn'), history: mkroot('tfnh')});
  assert.equal(o.error, undefined, JSON.stringify(o));
  assert.ok(o.buffers > 0, 'the ledger was sampled');
  assert.equal(o.sidNote, 1, 'the whoami note was shown to the ledger: ' + JSON.stringify(o));
  assert.equal(o.saveNote, 1, 'the read-back note was shown to the ledger: ' + JSON.stringify(o));
  const m = runWorker('factsNotes', {temp: mkroot('tfnm'), history: mkroot('tfnmh')}, {mutant: 'facts-notes-uncharged'});
  assert.equal(m.error, undefined, JSON.stringify(m));
  assert.ok(m.buffers > 0, 'mutant: the ledger was sampled');
  assert.deepEqual([m.sidNote, m.saveNote], [0, 0], 'mutant: the notes are not shown');
});

// MR-351 row 52: the MEM work file (packages/core/src/mem-internal/work-file.ts) is a separate constructor from the S1 one
// the contrasts above use. Each of its Windows steps is shown here on the MEM class itself: first every positive case (so a
// change to a MEM step fails on what the product did), then each step against a mutant of that step alone
// (support/win32-mutants.mjs; the shared fragments carry a MEM entry): the name removal before the first byte, the
// zero-links check, the read-back before the body is created, the run folder's removal, and the failure cleanup.
test('MR-351 row 52: the MEM work file keeps the Windows order and cleanup of its own constructor', winOnly, async () => {
  const saves = (o) => o.counts.spawnSync.filter((s) => /icacls\.exe$/i.test(s.file) && s.args?.[1] === '/save').length;
  const bodyOpened = (o) => o.counts.openSync.some((x) => x.path.endsWith('body'));
  const grant = '*' + USERS + ':(OI)(CI)R';
  // (a) No name before the first byte; nothing left afterwards.
  const o = runWorker('open', {cls: 'mem', temp: mkroot('r52a')});
  assert.equal(o.error, undefined, JSON.stringify(o.error));
  assert.equal(o.unlinkHook, 1);
  assert.ok(hasBody(o.unlinkTree), 'the body had its name at the unlink hook, with no data');
  assert.deepEqual(o.wroteTree, [], 'nothing under the parent inside the first wrote hook');
  assert.equal(o.wroteNlink, 0);
  assert.equal(o.readBack, BYTES);
  assert.deepEqual(o.afterTree, [], 'the run folder and the owned parent are gone');
  // (b) The zero-links check: a second name made at the unlink hook refuses the open before any byte.
  const b = runWorker('open', {cls: 'mem', temp: mkroot('r52b'), link: path.join(mkroot('r52bl'), 'link')});
  assert.deepEqual(b.error?.detail, space('ENOTSUP'), JSON.stringify(b.error));
  assert.equal(b.wrote, 0);
  assert.equal(b.linkSize, 0, 'no byte reached the linked file');
  // (c) The read-back: one more entry added to the run's ACL before its read-back refuses the open before the body.
  const rootC = mkroot('r52c');
  const c = runWorker('open', {cls: 'mem', temp: rootC, wrap: true, extraGrant: grant});
  assert.ok(saves(c) >= 1, 'guard: the read-back ran');
  assert.equal(bodyOpened(c), false, 'no body was ever created');
  assert.deepEqual(c.error?.detail, space('EPERM'), JSON.stringify(c.error));
  assert.deepEqual(listing(rootC), []);
  // (d) Creation faults: refused with their token, nothing left (delete-on-close and the cleanup's own unlink).
  for (const [op, code] of [['create', 'EACCES'], ['unlink', 'EACCES']]) {
    const e = runWorker('open', {cls: 'mem', temp: mkroot('r52e'), fault: {op, code}});
    assert.deepEqual(e.error?.detail, space(code), op + ' ' + JSON.stringify(e.error));
    assert.equal(e.wrote, 0);
    assert.deepEqual(e.afterTree, [], op + ': delete-on-close and the cleanup left nothing');
  }
  // (e) A command killed at the unlink stage: delete-on-close takes the MEM body with the process.
  const f = mkroot('r52f');
  assert.ok((await killAt({temp: f, stage: 'unlink', cls: 'mem'}, 'self')).reached, 'the MEM worker reached the unlink stage');
  residueOk(f, 'unlink');
  // Contrasts, each step removed alone from the MEM class.
  const a = runWorker('open', {cls: 'mem', temp: mkroot('r52am')}, {mutant: 'skip-name-removal'});
  assert.ok(hasBody(a.wroteTree) && a.wroteBodySize === BYTES.length, 'mutant: a named MEM body holds the first bytes ' + JSON.stringify(a));
  const bl = path.join(mkroot('r52bml'), 'link');
  const bm = runWorker('open', {cls: 'mem', temp: mkroot('r52bm'), link: bl, linkRead: true}, {mutant: 'no-zero-links'});
  assert.equal(bm.error, undefined, JSON.stringify(bm.error));
  assert.equal(bm.throughLink, BYTES, 'mutant: the MEM record bytes are readable through the link');
  const cm = runWorker('open', {cls: 'mem', temp: mkroot('r52cm'), wrap: true, extraGrant: grant}, {mutant: 'mem-skip-verify'});
  assert.equal(saves(cm), 0, 'mutant: no read-back ran');
  assert.ok(bodyOpened(cm) && cm.unlinkHook === 1, 'mutant: the MEM body was created in a run that was never read back ' + JSON.stringify(cm.error));
  const dm = runWorker('open', {cls: 'mem', temp: mkroot('r52dm')}, {mutant: 'mem-no-run-rmdir'});
  assert.ok(Array.isArray(dm.afterTree) && dm.afterTree.length > 0, 'mutant: a folder stays under TEMP ' + JSON.stringify(dm.afterTree));
  const em = runWorker('open', {cls: 'mem', temp: mkroot('r52em'), fault: {op: 'unlink', code: 'EACCES'}}, {mutant: 'no-delete-on-close,mem-no-cleanup-unlink'});
  assert.ok(hasBody(em.afterTree), 'mutant: an empty MEM body stays ' + JSON.stringify(em.afterTree));
  const fm = mkroot('r52fm');
  assert.ok((await killAt({temp: fm, stage: 'unlink', cls: 'mem'}, 'self', 'no-delete-on-close')).reached, 'the mutant MEM worker reached the unlink stage');
  assert.ok(listing(fm).some((n) => path.basename(n) === 'body'), 'mutant: a MEM body stays ' + JSON.stringify(listing(fm)));
});
