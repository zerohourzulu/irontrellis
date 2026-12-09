// MR-453 (the Coordinator's ruling, item 4; f21 test 21's finding): a work parent or TEMP reached through a junction or link
// that Windows does not follow for this account is refused with its own token, ENOFOLLOW (WORK_SPACE_UNAVAILABLE), never
// OTHER or the plain-folder EACCES, so the operator gets one cause and a next step that fits it (the gateway's text:
// mcp-gateway/test/public-refusals-table.test.mjs, "MR-453").
// Observed on the Windows test machine as the standard user itrunner (gate69/win-r4f/f21-t21-probe/f21-itrunner.json): a
// junction that account made can be lstat-ed, but a path through it cannot (lstat and realpath fail with UNKNOWN, errno
// -4094), and realpath of the junction itself fails the same way. The forced-win32 arm runs on every host: process.platform
// reports "win32" in-process (natively on Windows) and a stand-in for fs.lstatSync and fs.realpathSync.native throws that
// UNKNOWN for the paths Windows would not follow. Both WorkFile classes (s1 and mem-internal) are asked.
// Controls: a plain folder is not ENOFOLLOW (on Windows it opens; elsewhere, under forced win32, no path is a drive-letter
// path, so it keeps the plain-folder EACCES); a denial on a plain folder keeps EACCES; a full disk keeps ENOSPC. POSIX arm
// (non-Windows hosts, not forced): the same inputs give the bytes they gave before (EACCES, OTHER).
// Red before the fix (HEAD 1cf6ba82): EACCES for a parent that is a junction, OTHER for the paths through one.
// MR-455 (Astra's HIGH at 45709ee4, item 3): an UNKNOWN is not proof of a link, and an UNKNOWN from the probe itself is not one
// either. ENOFOLLOW only when Node's lstat positively reports a link at the failing path or above it (the failing operation is
// at or below the link): (a) below. With no link seen, the OS result stays (OTHER for UNKNOWN, EACCES for a denial): (b). A link
// seen somewhere that is not at or above the failing path does not count: (c). Red at 45709ee4: (b) and (c) gave ENOFOLLOW.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {syncBuiltinESMExports} from 'node:module';
import {tracked} from './support/tmp.mjs';

const {WorkFile: S1File} = await import('../src/s1/work-file.ts');
const {WorkFile: MemFile} = await import('../src/mem-internal/work-file.ts');
const CLASSES = [['s1', S1File], ['mem-internal', MemFile]];
const WIN = process.platform === 'win32';

function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', {...descriptor, value: 'win32'});
  try { return fn(); } finally { Object.defineProperty(process, 'platform', descriptor); }
}
/** The temporary directory the product reads (Windows: TEMP, then TMP; elsewhere TMPDIR), for the duration of fn. */
function withTemp(dir, fn) {
  const saved = {TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR};
  Object.assign(process.env, {TEMP: dir, TMP: dir, TMPDIR: dir});
  try { return fn(); } finally { for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } }
}
const unknown = (syscall, p) => Object.assign(new Error(`UNKNOWN: unknown error, ${syscall} '${p}'`), {code: 'UNKNOWN', errno: -4094, syscall, path: p});
const denied = (syscall, p) => Object.assign(new Error(`EACCES: permission denied, ${syscall} '${p}'`), {code: 'EACCES', errno: -13, syscall, path: p});
const under = (p, root) => { const r = path.resolve(String(p)); return r === root || r.startsWith(root + path.sep); };
/**
 * The stand-in, as Windows behaves for a standard user and a junction that account made: lstat of the junction itself works,
 * lstat of a path through it fails, and realpath of the junction or a path through it fails (UNKNOWN). `hidden`: a junction
 * Node cannot even lstat (a volume-name target): lstat and realpath of it and below fail UNKNOWN and no link is ever seen.
 * `unknownAt`: the same for plain folders (an UNKNOWN with no link). `deny`: lstat of these paths fails EACCES instead.
 */
function withStandIn({junction, hidden, unknownAt = [], deny = []}, fn) {
  const blind = [...(hidden ? [hidden] : []), ...unknownAt];
  const lstat = fs.lstatSync, native = fs.realpathSync.native;
  fs.lstatSync = function (p, ...rest) {
    if (deny.some((d) => path.resolve(String(p)) === d)) throw denied('lstat', String(p));
    if ((junction && under(p, junction) && path.resolve(String(p)) !== junction) || blind.some((b) => under(p, b))) throw unknown('lstat', String(p));
    return lstat.call(this, p, ...rest);
  };
  fs.realpathSync.native = function (p, ...rest) {
    if ((junction && under(p, junction)) || blind.some((b) => under(p, b))) throw unknown('realpath', String(p));
    return native.call(this, p, ...rest);
  };
  syncBuiltinESMExports();
  try { return fn(); } finally { fs.lstatSync = lstat; fs.realpathSync.native = native; syncBuiltinESMExports(); }
}
/** One open of each class: 'OPENED' or the refusal's detail. */
function open(Cls, options) {
  const work = new Cls(options);
  try { work.append(Buffer.from('mr453')); return 'OPENED'; }
  catch (error) { return error?.detail ?? {thrown: error?.code ?? String(error)}; }
  finally { try { work.close(); } catch { /* the refusal is what is compared */ } }
}
const space = (token) => ({reason: 'WORK_SPACE_UNAVAILABLE', token});
/** A private folder (0700 off Windows), a real link to it (a junction on Windows), and a sub-folder. */
function fixture() {
  const root = tracked(fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'mr453-'))));
  const real = path.join(root, 'real'), sub = path.join(real, 'sub'), junction = path.join(root, 'junction'), hidden = path.join(root, 'hidden');
  fs.mkdirSync(sub, {recursive: true, mode: 0o700}); fs.chmodSync(real, 0o700); fs.chmodSync(sub, 0o700);
  fs.mkdirSync(path.join(hidden, 'sub'), {recursive: true, mode: 0o700});
  fs.symlinkSync(real, junction, 'junction');
  // MR-455 (c): a link below a plain folder (a child of real, to sub): seen by lstat, but not at or above real.
  const childLink = path.join(real, 'child-link');
  fs.symlinkSync(sub, childLink, 'junction');
  return {root, real, sub, junction, hidden, childLink};
}

test('MR-453, MR-455 (a) (forced win32, any host): a link seen by lstat at the failing path or above it gives ENOFOLLOW, in both WorkFile classes', () => {
  const f = fixture();
  const throughLink = path.join(f.junction, 'sub');
  for (const [name, Cls] of CLASSES) {
    const got = asWin32(() => withStandIn({junction: f.junction}, () => ({
      parentIsJunction: open(Cls, {tempParent: f.junction}),
      parentThroughJunction: open(Cls, {tempParent: throughLink}),
      tempIsJunction: withTemp(f.junction, () => open(Cls, {})),
      tempThroughJunction: withTemp(throughLink, () => open(Cls, {})),
    })));
    // lstat of the link itself works; lstat of the path through it is denied (EACCES below a seen link).
    got.deniedBehindLink = asWin32(() => withStandIn({deny: [throughLink]}, () => open(Cls, {tempParent: throughLink})));
    // One comparison for every arm, so a red shows each arm's token.
    assert.deepEqual(got, Object.fromEntries(Object.keys(got).map((arm) => [arm, space('ENOFOLLOW')])), name + ': a seen link, its own token, on every arm');
  }
});

test('MR-455 (b) and (c) (forced win32, any host): with no link at or above the failing path the OS result stays (OTHER, EACCES), never ENOFOLLOW', () => {
  const f = fixture();
  for (const [name, Cls] of CLASSES) {
    const got = asWin32(() => ({
      // (b) the probe itself fails UNKNOWN and no link is seen (a volume-name junction Node cannot lstat): OTHER, as before MR-453.
      parentThroughHidden: withStandIn({hidden: f.hidden}, () => open(Cls, {tempParent: path.join(f.hidden, 'sub')})),
      tempThroughHidden: withStandIn({hidden: f.hidden}, () => withTemp(path.join(f.hidden, 'sub'), () => open(Cls, {}))),
      // (b) a denial on a plain folder: EACCES.
      deniedPlainFolder: withStandIn({deny: [f.sub]}, () => open(Cls, {tempParent: f.sub})),
      // (c) a link exists (the junction beside real, and real's child link), but none at or above the failing path real/sub,
      // reached directly: an UNKNOWN there stays OTHER, as parent and as TEMP.
      parentUnknownLinkBeside: withStandIn({unknownAt: [f.sub]}, () => open(Cls, {tempParent: f.sub})),
      tempUnknownLinkBeside: withStandIn({unknownAt: [f.sub]}, () => withTemp(f.sub, () => open(Cls, {}))),
      // (c) the failing folder real holds a link below it (child-link): not at or above the failure, so OTHER.
      parentUnknownLinkBelow: withStandIn({unknownAt: [f.real]}, () => open(Cls, {tempParent: f.real})),
    }));
    assert.deepEqual(got, {parentThroughHidden: space('OTHER'), tempThroughHidden: space('OTHER'), deniedPlainFolder: space('EACCES'),
      parentUnknownLinkBeside: space('OTHER'), tempUnknownLinkBeside: space('OTHER'), parentUnknownLinkBelow: space('OTHER')}, name);
  }
});

test('MR-453 controls: a plain folder is never ENOFOLLOW (it opens on Windows), and a full disk keeps ENOSPC', () => {
  const f = fixture();
  for (const [name, Cls] of CLASSES) {
    const plainParent = asWin32(() => withStandIn({junction: f.junction}, () => open(Cls, {tempParent: f.sub})));
    const plainTemp = asWin32(() => withStandIn({junction: f.junction}, () => withTemp(f.sub, () => open(Cls, {}))));
    if (WIN) { assert.equal(plainParent, 'OPENED', name + ': a plain parent opens'); assert.equal(plainTemp, 'OPENED', name + ': a plain TEMP opens'); }
    else {
      // Forced win32 off Windows: no path is a drive-letter path, so the parent check refuses with the plain-folder EACCES, as
      // before the fix; TEMP's folder is made under it the same way. Neither is ENOFOLLOW.
      assert.deepEqual(plainParent, space('EACCES'), name + ': a plain parent keeps EACCES under forced win32 off Windows');
      assert.notDeepEqual(plainTemp, space('ENOFOLLOW'), name + ': a plain TEMP is not ENOFOLLOW: ' + JSON.stringify(plainTemp));
    }
    // Native control: a plain private folder opens on this host.
    assert.equal(open(Cls, {tempParent: f.sub}), 'OPENED', name + ': native plain parent');
    assert.equal(withTemp(f.sub, () => open(Cls, {})), 'OPENED', name + ': native plain TEMP');
    // Contrast: a full disk at creation is ENOSPC, not ENOFOLLOW (its step stays the free-space one).
    const full = asWin32(() => open(Cls, {tempParent: f.sub, fault(op) { if (op === 'create') throw Object.assign(new Error('synthetic ENOSPC'), {code: 'ENOSPC'}); }}));
    assert.deepEqual(full, space('ENOSPC'), name + ': a full disk keeps ENOSPC');
  }
});

test('MR-453 POSIX arm: off Windows (not forced) the same inputs keep their bytes: a link parent EACCES, a path through it OTHER', {skip: WIN ? 'POSIX only: on Windows the forced arm above is the native one' : false}, () => {
  const f = fixture();
  for (const [name, Cls] of CLASSES) {
    const got = withStandIn({junction: f.junction}, () => ({
      parentIsLink: open(Cls, {tempParent: f.junction}),
      parentThroughLink: open(Cls, {tempParent: path.join(f.junction, 'sub')}),
    }));
    assert.deepEqual(got, {parentIsLink: space('EACCES'), parentThroughLink: space('OTHER')}, name);
  }
});
