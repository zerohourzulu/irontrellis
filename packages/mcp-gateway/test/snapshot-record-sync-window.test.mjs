// The windowed record copy (snapshot2 copyRecords with a window): only each copied record's fsync is in flight, at most
// the window's count at once; manifest lines, closes and failures keep plan order. Unit level, over a real plan and the
// real host lease (support/record-sync-window.mjs); the snapshot command still copies serially in this commit.
//  - BYTES: at windows 1, 4 and 16, on a packed case and an unpacked case (odd file counts), with completions in a seeded
//    random order (the seed is printed), the manifest and the copied tree equal the serial copy's byte for byte; every target
//    is synced once, closed once, after its sync settled; with completions held, exactly min(window, group size) syncs are
//    in flight at once.
//  - FAULTS (TESTS-06 E1 and E2 rows): a submission that throws after accepted ones, a sync that completes with EIO while
//    later ones are in flight, an earlier sync EIO with a later copy ENOSPC and the reverse, a manifest line that fails with
//    syncs in flight. Each: the first failure in plan order is primary (its own code, no position), later ones attached,
//    every accepted sync joined before the copy returns, every descriptor closed once and only after its sync settled,
//    manifest lines only for the files before the failure (the serial copy's prefix), nothing opened after it.
// SYNC_WINDOW_SEED=<n> replays one completion order.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {tracked} from './support/tmp.mjs';
import {packedCase, unpackedCase, copyOnly, tree, standIn, assertCustody, rng} from './support/record-sync-window.mjs';

const SEED = process.env.SYNC_WINDOW_SEED === undefined ? (Date.now() >>> 0) : Number(process.env.SYNC_WINDOW_SEED);
console.log('SYNC_WINDOW_SEED=' + SEED);
const WINDOWS = [1, 4, 16];
const root = fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(), 'record-sync-window-'))));
let n = 0;
const target = () => path.join(root, 'snap-' + (++n));
const cases = {};
const lines = buf => buf.toString('utf8').split('\n').filter(Boolean);
/** The serial manifest's lines up to (not including) the line of the k-th file, counting from 1, in plan order. */
const prefixBefore = (serial, k) => { const all = lines(serial.manifest); let files = 0; for (const [i, l] of all.entries()) if (i > 0 && !l.includes('"directory":true') && ++files === k) return all.slice(0, i); throw new Error('no file ' + k); };
const recordName = (serial, k) => { const all = lines(serial.manifest); let files = 0; for (const [i, l] of all.entries()) if (i > 0 && !l.includes('"directory":true') && ++files === k) return path.posix.basename(JSON.parse(l).path); throw new Error('no file ' + k); };

test.before(async () => {
  cases.packed = await packedCase(path.join(root, 'packed'), 8);
  cases.unpacked = await unpackedCase(path.join(root, 'unpacked'), 3, 6);
  for (const c of Object.values(cases)) { const t = target(); c.serial = await copyOnly(c, t); c.serialTree = tree(t); }
});

test('setup: both cases have an odd number of record files; the packed one has packed files', () => {
  for (const [name, c] of Object.entries(cases)) assert.equal((c.serial.files + c.serial.packed) % 2, 1, name + ': odd record file count (' + c.serial.files + ' + ' + c.serial.packed + ')');
  assert.ok(cases.packed.serial.packed > 0, 'packed files present');
  assert.equal(cases.unpacked.serial.packed, 0);
});

for (const kind of ['packed', 'unpacked']) for (const window of WINDOWS) {
  test(`BYTES ${kind}, window ${window}: shuffled completions give the serial manifest and tree; each target synced once and closed once after its sync`, async () => {
    const c = cases[kind], t = target(), s = standIn({random: rng(SEED + window)});
    let r;
    try { r = await copyOnly(c, t, window); } finally { s.restore(); }
    assert.deepEqual(lines(r.manifest), lines(c.serial.manifest), 'manifest lines');
    assert.ok(r.manifest.equals(c.serial.manifest), 'manifest bytes');
    assert.deepEqual(tree(t), c.serialTree, 'copied tree');
    assert.equal(assertCustody(assert, s.log, kind + ' w' + window), c.serial.files + c.serial.packed, 'one sync per record file');
    assert.ok(s.maxPending() <= window, 'never more than the window in flight (' + s.maxPending() + ')');
  });
  test(`BYTES ${kind}, window ${window}: with completions held, min(window, group size) syncs are in flight at once`, async () => {
    const c = cases[kind], t = target(), s = standIn({hold: true});
    const timer = setInterval(() => { if (s.pending() > 0) s.release(); }, 20);
    try { await copyOnly(c, t, window); } finally { clearInterval(timer); s.restore(); }
    assert.equal(s.maxPending(), Math.min(window, c.serial.files), 'peak syncs in flight');
    assertCustody(assert, s.log, kind + ' held w' + window);
    assert.deepEqual(tree(t), c.serialTree);
  });
}

/** Common checks of a failed windowed copy. */
function assertFailed(error, s, t, c, {code, before, attached = [], what}) {
  assert.equal(error?.code, code, what + ': primary code');
  assert.equal(error.position, undefined, what + ': no position');
  assert.equal(error.detail?.position, undefined, what + ': no detail position');
  assert.deepEqual((error.cleanupErrors ?? []).map(e => e.code), attached, what + ': attached failures in plan order');
  assert.ok(s.log.some(e => e.op === 'submit'), what + ': record syncs went through the window');
  assert.equal(s.pending(), 0, what + ': every accepted sync was joined before the copy returned');
  assertCustody(assert, s.log, what);
  assert.deepEqual(lines(fs.readFileSync(path.join(t, 'snapshot.jsonl'))), prefixBefore(c.serial, before), what + ': manifest lines stop before the failing file');
}
const failedCopy = async (c, window, options) => {
  const t = target(), s = standIn(options);
  let error;
  try { await copyOnly(c, t, window); } catch (e) { error = e; } finally { s.restore(); }
  assert.ok(error !== undefined, 'the copy refused');
  return {error, s, t};
};

for (const window of WINDOWS) {
  test(`FAULT window ${window}: the third sync submission throws EIO after two were accepted`, async () => {
    const c = cases.unpacked, {error, s, t} = await failedCopy(c, window, {throwAt: 3, random: rng(SEED + 31 + window)});
    assertFailed(error, s, t, c, {code: 'EIO', before: 3, what: 'submit throw w' + window});
    const throwAt = s.log.findIndex(e => e.op === 'submit-throw');
    assert.equal(s.log.slice(throwAt + 1).some(e => e.op === 'submit' || e.op === 'open' && e.name === recordName(c.serial, 4)), false, 'nothing is opened or submitted after the failing submission');
    assert.equal(s.log.filter(e => e.op === 'submit').length, 2, 'two accepted syncs');
  });
  test(`FAULT window ${window}: the second file's sync completes with EIO while later syncs are in flight`, async () => {
    const c = cases.packed, bad = recordName(c.serial, 2), {error, s, t} = await failedCopy(c, window, {failSync: name => name === bad, random: rng(SEED + 47 + window)});
    assertFailed(error, s, t, c, {code: 'EIO', before: 2, what: 'sync EIO w' + window});
  });
  test(`FAULT window ${window}: the manifest line of the second file fails with EIO while syncs are in flight`, async () => {
    const c = cases.unpacked, header = 1, directories = lines(c.serial.manifest).filter(l => l.includes('"directory":true')).length;
    const {error, s, t} = await failedCopy(c, window, {failWrite: (name, nth) => name === 'snapshot.jsonl' && nth === header + directories + 2 ? 'EIO' : undefined, random: rng(SEED + 59 + window)});
    assertFailed(error, s, t, c, {code: 'EIO', before: 2, what: 'manifest line w' + window});
  });
}
test('record-sync.ts takes only fsync and fstatSync from node:fs and reads or writes nothing; snapshot2.ts still imports closeSync and fsyncSync only', () => {
  const src = name => fs.readFileSync(new URL('../src/' + name, import.meta.url), 'utf8');
  const named = text => [...text.matchAll(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*["'](?:node:)?fs(?:\/promises)?["']/g)].flatMap(m => m[1].split(',').map(s => s.trim()).filter(Boolean)).sort();
  assert.deepEqual(named(src('record-sync.ts')), ['fstatSync', 'fsync', 'type BigIntStats']);
  assert.equal(/\b(openSync|readSync|writeSync|readFileSync|writeFileSync|mkdirSync|lstatSync|readdirSync|opendirSync|createReadStream|createWriteStream)\b/.test(src('record-sync.ts').replace(/^\s*(\/\*\*|\*).*$/gm, '')), false);
  assert.deepEqual(named(src('snapshot2.ts')), ['closeSync', 'fsyncSync']);
});

for (const window of [4, 16]) {
  test(`FAULT window ${window}: an earlier file's sync EIO and a later file's copy ENOSPC: EIO is primary, ENOSPC attached`, async () => {
    const c = cases.unpacked, early = recordName(c.serial, 1), late = recordName(c.serial, 3);
    // The window fills synchronously, so the later copy fails before any completion runs: the earlier sync is in flight.
    const {error, s, t} = await failedCopy(c, window, {random: rng(SEED + 67 + window), failSync: name => name === early, failWrite: name => name === late ? 'ENOSPC' : undefined});
    assertFailed(error, s, t, c, {code: 'EIO', before: 1, attached: ['ENOSPC'], what: 'EIO then ENOSPC w' + window});
  });
  test(`FAULT window ${window}: an earlier file's copy ENOSPC and a later file's sync EIO: ENOSPC is primary; the later file is never opened`, async () => {
    const c = cases.unpacked, early = recordName(c.serial, 2), late = recordName(c.serial, 3);
    const {error, s, t} = await failedCopy(c, window, {random: rng(SEED + 71 + window), failSync: name => name === late, failWrite: name => name === early ? 'ENOSPC' : undefined});
    assertFailed(error, s, t, c, {code: 'ENOSPC', before: 2, what: 'ENOSPC then EIO w' + window});
    const failed = s.log.findIndex(e => e.op === 'write-fail');
    assert.equal(s.log.slice(failed + 1).some(e => e.op === 'open' && e.name === late), false, 'the later file is never opened after the failed copy');
  });
}
