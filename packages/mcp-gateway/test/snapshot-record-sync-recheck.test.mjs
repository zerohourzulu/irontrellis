// The windowed record copy checks each file again once its sync has settled and before its manifest line, in plan order:
// the host lease, the source descriptor's identity, the name binding and, for a packed file, the identity the plan
// recorded. One row per check: each changes that one thing between the last packed file's copy and its sync settling
// (from the fs stand-in's submission hook, support/record-sync-window.mjs), at windows 1, 4 and 16, and the copy refuses
// with that check's code and detail, lists nothing for that file and writes no trailer. The last packed file is the last
// file copied, so no later open or name-set check could see the change instead.
// A further row (windows 4 and 16): the packed file B is replaced under its name while the sync of the packed file A before
// it is still outstanding, after B was copied: WALK_CHANGED, no line for B, no trailer.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {tracked} from './support/tmp.mjs';
import {packedCase, copyOnly, standIn, assertCustody} from './support/record-sync-window.mjs';

const root = fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(), 'record-sync-recheck-'))));
let n = 0;
const lines = buf => buf.toString('utf8').split('\n').filter(Boolean);
let template, serial;
test.before(async () => {
  fs.mkdirSync(path.join(root, 'template'), {mode: 0o700});
  template = await packedCase(path.join(root, 'template', 'case'), 8);
  serial = await copyOnly(template, path.join(root, 'serial'));
});
/** A fresh case made the way the template was (the rows change its files; a copied record directory is not the same
 * storage, so each row makes its own). */
async function freshCase() {
  const dir = path.join(root, 'case-' + (++n));
  fs.mkdirSync(dir, {mode: 0o700});
  return {dir, ...await packedCase(path.join(dir, 'case'), 8)};
}
const packedFiles = (m = serial.manifest) => lines(m).filter(l => l.includes('"records/packed/')).map(l => path.posix.basename(JSON.parse(l).path));
/** Run the windowed copy; at the submission of `name`'s sync, change(c) runs. Returns the refusal and the target. */
async function changedWhileSyncing(window, pick, change, {holdOnly} = {}) {
  const c = await freshCase(), target = path.join(c.dir, 'snap');
  c.serial = await copyOnly(c, path.join(c.dir, 'serial'));
  const names = packedFiles(c.serial.manifest), name = pick(names);
  let changed = 0;
  // The held sync is released in a finally: a change that throws must not leave the copy joining a sync held for ever
  // (f21, MR-191 item 4d: on Windows the rename of "REPLACED UNDER ITS NAME" failed EPERM here and the copy waited 600 s).
  const s = standIn({holdOnly: holdOnly === undefined ? undefined : n => holdOnly(names, n), onSubmit: n => { if (n === name) { try { change(c, name); changed++; } finally { s.release(); } } }});
  let error;
  try { await copyOnly(c, target, window); } catch (e) { error = e; } finally { s.restore(); }
  assert.equal(changed, 1, 'the change ran once, between the copy and the sync settling' + (error === undefined ? '' : ' (' + error.code + ': ' + error.message + ')'));
  return {error, s, target, c, names, name};
}
function assertRefused({error, s, target, c}, code, detail, name, what) {
  assert.ok(error !== undefined, what + ': the copy refused');
  assert.equal(error.code, code, what + ': code');
  if (detail !== undefined) assert.match(error.detail, detail, what + ': detail');
  assert.equal(error.position, undefined, what + ': no position');
  const got = lines(fs.readFileSync(path.join(target, 'snapshot.jsonl')));
  assert.equal(got.some(l => l.includes('"records/packed/' + name + '"')), false, what + ': no manifest line for ' + name);
  assert.equal(got.some(l => l.startsWith('{"files":')), false, what + ': no trailer');
  // The lease is the command's, not the file's: a file whose sync was still outstanding when it moved is refused too.
  const names = packedFiles(c.serial.manifest), a = names.at(-2), b = names.at(-1);
  const aBeforeChange = s.log.findIndex(e => e.op === 'settle' && e.name === a) < s.log.findIndex(e => e.op === 'submit' && e.name === b);
  const drop = code === 'HOST_NOT_OWNED' && !aBeforeChange ? 3 : 2;
  assert.deepEqual(got, lines(c.serial.manifest).slice(0, -drop), what + ': every line before the first file finished after the change, as the serial copy of this case wrote them');
  assert.equal(s.pending(), 0, what + ': every sync joined');
  assertCustody(assert, s.log, what);
}
const lockFile = c => path.join(c.storage, 'gateway-host.lock.json');
const CHECKS = [
  ['lease', 'HOST_NOT_OWNED', undefined, (c, name) => { const p = lockFile(c), v = JSON.parse(fs.readFileSync(p, 'utf8')); fs.writeFileSync(p, JSON.stringify({...v, nonce: '00000000-0000-4000-8000-000000000000'}) + '\n'); }],
  ['source identity', 'WALK_CHANGED', /changed while its copy was being synced/, (c, name) => { fs.appendFileSync(path.join(c.storage, 'packed', name), 'x'); }],
  ['name binding', 'WALK_CHANGED', /stopped naming the file that was copied/, (c, name) => { const p = path.join(c.storage, 'packed', name); fs.renameSync(p, path.join(c.dir, 'moved-' + name)); fs.writeFileSync(p, 'replacement\n', {mode: 0o600}); }],
  // The change moves only the file's change time (ctime). On Windows that is NTFS's ChangeTime, which libuv reports as ctime
  // and which an attribute change moves; chmod only toggles the read-only attribute there, so 0600 on a writable file
  // changes nothing: the row sets the attribute and clears it again, leaving mode, size and mtime as they were.
  // The row asserts that only the change time moved (size and mtime kept, on Windows the mode too), so the refusal can come
  // from no other identity field (dev, ino, size, mtimeNs, ctimeNs).
  ['planned identity', 'WALK_CHANGED', /stopped being the file the plan recorded/, (c, name) => {
    const p = path.join(c.storage, 'packed', name), before = fs.statSync(p, {bigint: true});
    if (process.platform === 'win32') fs.chmodSync(p, 0o400);
    fs.chmodSync(p, 0o600);
    const after = fs.statSync(p, {bigint: true});
    assert.deepEqual([after.size, after.mtimeNs, after.dev, after.ino], [before.size, before.mtimeNs, before.dev, before.ino], 'only the change time moved');
    if (process.platform === 'win32') assert.equal(after.mode, before.mode, 'the mode is as it was');
    assert.notEqual(after.ctimeNs, before.ctimeNs, 'the change time moved');
  }],
];
test('setup: the template has at least two packed files, the last of them copied last', () => {
  assert.ok(packedFiles().length >= 2);
  assert.ok(lines(serial.manifest).at(-2).includes('"records/packed/' + packedFiles().at(-1) + '"'));
});
for (const [check, code, detail, change] of CHECKS) for (const window of [1, 4, 16]) {
  test(`RECHECK ${check}, window ${window}: changed between the last packed file's copy and its sync settling, refused ${code}`, async () => {
    const r = await changedWhileSyncing(window, names => names.at(-1), change);
    assertRefused(r, code, detail, r.name, check + ' w' + window);
  });
}
for (const window of [4, 16]) {
  test(`REPLACED UNDER ITS NAME, window ${window}: packed file B replaced after its copy while A's sync is outstanding: WALK_CHANGED, no trailer`, async () => {
    const r = await changedWhileSyncing(window, names => names.at(-1), (c, b) => {
      const p = path.join(c.storage, 'packed', b), tmp = path.join(c.storage, 'packed-replacement.tmp');
      fs.writeFileSync(tmp, fs.readFileSync(p).toString('utf8').replace(/.$/s, ' '), {mode: 0o600});
      // f21 (MR-191 item 4d): Windows refuses a rename over a file the copy holds open (EPERM); the same replacement there
      // moves B aside first, then gives its name to the new file.
      if (process.platform === 'win32') fs.renameSync(p, path.join(c.dir, 'replaced-' + b));
      fs.renameSync(tmp, p);
    }, {holdOnly: (names, n) => n === names.at(-2)});
    const [a, b] = r.names.slice(-2);
    const submitB = r.s.log.findIndex(e => e.op === 'submit' && e.name === b), settleA = r.s.log.findIndex(e => e.op === 'settle' && e.name === a);
    assert.ok(submitB >= 0 && settleA > submitB, "A's sync was still outstanding when B was replaced");
    assertRefused(r, 'WALK_CHANGED', undefined, b, 'replaced w' + window);
  });
}
