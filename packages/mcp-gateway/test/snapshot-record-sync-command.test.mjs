// The ops CLI's snapshot copies its records with up to 16 record syncs in flight (attemptSnapshotCaseAwaited), and its
// command buffer accounting scope is entered only while one of its synchronous steps runs.
//  - BYTES: the CLI snapshot (window 16) and the awaited snapshot at windows 1, 4 and 16 give the serial snapshotCase's
//    directory byte for byte, on a packed case and an unpacked case with odd file counts; the CLI's result equals the
//    serial result except for the resource fields D42 lets vary; verify accepts each.
//  - OVERLAP: two awaited snapshots interleaved in one process, and a serial snapshot run between their steps, are each
//    charged exactly what each is charged alone (command buffer figures and the memory report's counts).
//  - KILL (window 16, separate CLI processes stopped with SIGKILL from a preload, support/record-sync-kill-preload.mjs):
//    with record syncs in flight, no manifest line names a file whose sync had not settled and verify refuses
//    TRAILER_MISSING; before the header, verify refuses HEADER_INVALID; within a line, TRAILING_BYTES; after the trailer
//    and both directory syncs, verify accepts it and it equals the serial snapshot. After each kill, recover-dead-host
//    and a new run give the serial snapshot again.
//  - ORDER: an fs trace of an awaited snapshot: per record file, sync settled, then target close, then its manifest line,
//    then source close; every record sync and every record folder's sync before the trailer; records/ and the target
//    synced after the trailer.
//  - PHASES: a record sync EIO refuses with EIO in phase INCOMPLETE (no trailer; verify TRAILER_MISSING); a failed sync of
//    records/ after the trailer refuses with EIO in phase COMPLETE (verify accepts the directory).
// SYNC_COMMAND_SEED=<n> replays one completion order.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {tracked} from './support/tmp.mjs';
import {packedCase, unpackedCase, tree, standIn, assertCustody, rng} from './support/record-sync-window.mjs';
import {attemptSnapshotCaseAwaited, snapshotCase, verifySnapshot} from '../dist/operations.js';
import {captureCommandBufferInputs} from '../dist/command-buffer-accounting.js';

const SEED = process.env.SYNC_COMMAND_SEED === undefined ? (Date.now() >>> 0) : Number(process.env.SYNC_COMMAND_SEED);
console.log('SYNC_COMMAND_SEED=' + SEED);
const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const PRELOAD = pathToFileURL(fileURLToPath(new URL('./support/record-sync-kill-preload.mjs', import.meta.url))).href;
const root = fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(), 'record-sync-command-'))));
const childTmp = path.join(root, 'child-tmp'); fs.mkdirSync(childTmp, {mode: 0o700});
let n = 0;
const target = () => path.join(root, 'snap-' + (++n));
const lines = file => fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
const location = (c, directory) => ({historyFile: c.historyFile, storage: c.storage, directory, ...(c.configFile === undefined ? {} : {configFile: c.configFile})});
/** The result without the fields D42 lets vary: maxRss and the memory resource figures (its mode and counts are kept). */
function view(result) {
  const {memory, youngGenerationBound, oldGenerationGrowth, walk, ...rest} = result;
  return JSON.stringify({...rest, walk: typeof walk, memory: {mode: memory.mode, version: memory.version, events: memory.events, admissions: memory.admissions, historyBytes: memory.historyBytes}});
}
const childEnv = extra => { const env = {...process.env, TMPDIR: childTmp, ...extra}; delete env.NODE_TEST_CONTEXT; return env; };
function cli(args, extra = {}, preload = false) {
  const r = spawnSync(process.execPath, [...(preload ? ['--import', PRELOAD] : []), OPS, ...args], {encoding: 'utf8', timeout: 180000, env: childEnv(extra)});
  return {status: r.status, signal: r.signal, stdout: r.stdout, stderr: r.stderr};
}
const snapshotArgs = (c, directory) => ['snapshot', '--history', c.historyFile, '--storage', c.storage, '--directory', directory, ...(c.configFile === undefined ? [] : ['--config', c.configFile])];
const verifyReason = dir => { try { verifySnapshot(dir); return 'OK'; } catch (e) { return e.code + '/' + (e.reason ?? ''); } };
const cases = {};
test.before(async () => {
  for (const name of ['packed', 'unpacked', 'other']) fs.mkdirSync(path.join(root, name), {mode: 0o700});
  cases.packed = await packedCase(path.join(root, 'packed', 'case'), 8);
  cases.unpacked = await unpackedCase(path.join(root, 'unpacked', 'case'), 3, 6);
  cases.other = await packedCase(path.join(root, 'other', 'case'), 5);
  for (const c of Object.values(cases)) { const t = target(); c.serial = snapshotCase(location(c, t)); c.serialTree = tree(t); c.serialDir = t; }
});

test('setup: odd record file counts', () => {
  for (const name of ['packed', 'unpacked']) { const files = cases[name].serialTree.filter(l => l.startsWith('records/') && / file /.test(l)).length; assert.equal(files % 2, 1, name + ' has ' + files + ' record files'); }
});
for (const kind of ['packed', 'unpacked']) {
  test(`BYTES ${kind}: the CLI snapshot (window 16) is the serial snapshot, byte for byte; verify accepts it`, () => {
    const c = cases[kind], t = target(), r = cli(snapshotArgs(c, t));
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(tree(t), c.serialTree);
    assert.equal(view(JSON.parse(r.stdout)), view(c.serial), 'the result, apart from the resource fields');
    assert.equal(verifyReason(t), 'OK');
  });
  for (const window of [1, 4, 16]) test(`BYTES ${kind}, window ${window}: the awaited snapshot is the serial snapshot, byte for byte`, async () => {
    const c = cases[kind], t = target(), s = standIn({random: rng(SEED + window)});
    let r;
    try { r = await attemptSnapshotCaseAwaited(location(c, t), window); } finally { s.restore(); }
    assert.equal(r.ok, true, String(r.error?.code));
    assert.deepEqual(tree(t), c.serialTree);
    assert.equal(view(r.value), view(c.serial));
    assertCustody(assert, s.log, kind + ' w' + window);
    assert.ok(s.maxPending() <= window);
    assert.equal(verifyReason(t), 'OK');
  });
}

const figures = result => { const {memory} = result, {maxRss, ...counted} = memory; return JSON.stringify({buffers: captureCommandBufferInputs(result), counted}); };
test('OVERLAP: two awaited snapshots interleaved, and a serial snapshot between their steps, are each charged only their own work', async () => {
  const alone = {};
  for (const kind of ['packed', 'unpacked']) { const r = await attemptSnapshotCaseAwaited(location(cases[kind], target()), 16); assert.equal(r.ok, true); alone[kind] = figures(r.value); }
  alone.other = figures(snapshotCase(location(cases.other, target())));
  // The second command's barrier syncs are held until the first command has finished, so the first one's last steps (its
  // later lines, its census table record, its closes) run while the second is suspended mid-copy.
  const tA = target(), tB = target(), s = standIn({random: rng(SEED + 99), holdOnly: name => /^barrier-/.test(name ?? '')});
  let between;
  const timer = setImmediate(() => { between = snapshotCase(location(cases.other, target())); });
  let a, b;
  try {
    const first = attemptSnapshotCaseAwaited(location(cases.packed, tA), 16).finally(() => s.release());
    [a, b] = await Promise.all([first, attemptSnapshotCaseAwaited(location(cases.unpacked, tB), 16)]);
  }
  finally { clearImmediate(timer); s.restore(); }
  assert.equal(a.ok, true, String(a.error?.code)); assert.equal(b.ok, true, String(b.error?.code)); assert.ok(between !== undefined, 'the serial snapshot ran');
  const submits = s.log.filter(e => e.op === 'submit');
  const pathOf = e => e.name;
  const owner = name => cases.packed.serialTree.some(l => l.endsWith('/' + name) || l.includes('/' + name + ' ')) ? 'A' : 'B';
  assert.ok(new Set(submits.map(e => owner(pathOf(e)))).size === 2, 'both commands submitted syncs');
  // Their steps interleave: each one's manifest lines are written on both sides of the other's.
  const writes = s.log.flatMap((e, i) => e.op === 'manifest-write' ? [[i, e.generation]] : []), gens = [...new Set(writes.map(w => w[1]))];
  assert.equal(gens.length, 3, 'three manifests written');
  const spans = gens.map(g => { const at = writes.filter(w => w[1] === g).map(w => w[0]); return {min: Math.min(...at), max: Math.max(...at), count: at.length}; });
  const inside = (x, y) => x.min > y.min && x.max < y.max, crossed = (x, y) => x.min < y.max && y.min < x.max;
  const serial = spans.find(x => spans.filter(y => y !== x).every(y => inside(x, y)));
  assert.ok(serial !== undefined, 'one snapshot ran entirely between steps of both others');
  const [x, y] = spans.filter(z => z !== serial);
  assert.ok(crossed(x, y), 'the two awaited snapshots ran interleaved');
  assert.equal(figures(a.value), alone.packed, 'the first awaited snapshot');
  assert.equal(figures(b.value), alone.unpacked, 'the second awaited snapshot');
  assert.equal(figures(between), alone.other, 'the serial snapshot run between their steps');
  assert.deepEqual(tree(tA), cases.packed.serialTree); assert.deepEqual(tree(tB), cases.unpacked.serialTree);
});

/** Kill a CLI snapshot at one point; return the log, the target and its verify outcome; then recover the lease. */
function killed(c, at, extra = {}) {
  const t = target(), log = path.join(root, 'kill-' + n + '.json');
  const r = cli(snapshotArgs(c, t), {KILL_AT: at, KILL_LOG: log, KILL_TARGET: path.basename(t), ...extra}, true);
  assert.ok(fs.existsSync(log), 'the preload stopped the snapshot at ' + at + ' (status ' + r.status + ', signal ' + r.signal + ', ' + r.stderr.slice(0, 300) + ')');
  const seen = JSON.parse(fs.readFileSync(log, 'utf8')), reason = verifyReason(t);
  const recovered = cli(['recover-dead-host', '--storage', c.storage]);
  assert.equal(recovered.status, 0, 'recover-dead-host: ' + recovered.stderr);
  return {t, seen, reason};
}
function rerunIsSerial(c, dir) {
  fs.rmSync(dir, {recursive: true, force: true});
  const r = cli(snapshotArgs(c, dir));
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(tree(dir), c.serialTree, 'a new run gives the serial snapshot');
}
// The settled syncs complete in an order the thread pool decides (seen.settled); the manifest lists them in plan order, the
// order the snapshot submitted them (seen.submitted). Until the 3B gate's fix run (21 Nov 2026) this test compared the
// manifest with the completion order, and failed when the two differed. The REVERSED run makes them differ every time.
for (const reversed of [false, true]) test(`KILL with record syncs in flight (window 16)${reversed ? ', settle order reversed' : ''}: no line for any file whose sync had not settled; TRAILER_MISSING; a rerun gives the serial snapshot`, () => {
  const c = cases.unpacked, {t, seen, reason} = killed(c, 'syncs', {KILL_SETTLE: '3', KILL_PENDING: '8', ...(reversed ? {KILL_SETTLE_REVERSE: '1'} : {})});
  assert.equal(seen.settled.length, 3); assert.ok(seen.held.length >= 8, 'syncs in flight at the kill: ' + seen.held.length);
  const listed = lines(path.join(t, 'snapshot.jsonl')).slice(1).map(l => JSON.parse(l)).filter(v => v.path?.startsWith('records/') && v.directory !== true).map(v => path.posix.basename(v.path));
  for (const name of seen.held) assert.equal(listed.includes(name), false, name + ' (sync not settled) has no manifest line');
  const inPlanOrder = seen.submitted.filter(name => seen.settled.includes(name));
  assert.deepEqual([...seen.settled].sort(), [...inPlanOrder].sort(), 'every settled sync was submitted');
  if (reversed) assert.deepEqual(seen.settled, [...inPlanOrder].reverse(), 'not vacuous: the syncs completed in the reverse of plan order');
  assert.deepEqual(listed, inPlanOrder, 'exactly the settled files are listed, in plan order');
  assert.equal(reason, 'SNAPSHOT_INVALID/TRAILER_MISSING');
  rerunIsSerial(c, t);
});
test('KILL before the manifest header: verify refuses HEADER_INVALID; a rerun gives the serial snapshot', () => {
  const c = cases.unpacked, {t, reason} = killed(c, 'header');
  assert.equal(fs.statSync(path.join(t, 'snapshot.jsonl')).size, 0);
  assert.equal(reason, 'SNAPSHOT_INVALID/HEADER_INVALID');
  rerunIsSerial(c, t);
});
test('KILL within a manifest line: verify refuses TRAILING_BYTES; a rerun gives the serial snapshot', () => {
  const c = cases.unpacked, {t, reason} = killed(c, 'midline');
  assert.equal(fs.readFileSync(path.join(t, 'snapshot.jsonl'), 'utf8').endsWith('\n'), false);
  assert.equal(reason, 'SNAPSHOT_INVALID/TRAILING_BYTES');
  rerunIsSerial(c, t);
});
// f21 (G19, MR-191 item 4a): on Windows there are no directory syncs; the preload kills right after the manifest's own
// sync that follows the trailer, the last durable step there.
test('KILL after the trailer and both directory syncs (on Windows: after the manifest sync): verify accepts the directory, which is the serial snapshot', () => {
  const c = cases.unpacked, {t, seen, reason} = killed(c, 'complete');
  assert.equal(seen.trailer, true);
  assert.equal(reason, 'OK');
  assert.deepEqual(tree(t), c.serialTree);
});

test('ORDER: per record file sync, target close, manifest line, source close; the trailer after every record sync and folder sync; records/ and the target synced after it', async () => {
  const c = cases.unpacked, t = target(), s = standIn({random: rng(SEED + 7)});
  let r;
  try { r = await attemptSnapshotCaseAwaited(location(c, t), 16); } finally { s.restore(); }
  assert.equal(r.ok, true);
  const log = s.log, trailer = log.findIndex(e => e.op === 'manifest-write' && e.text.startsWith('{"files":'));
  assert.ok(trailer > 0);
  const records = lines(path.join(t, 'snapshot.jsonl')).slice(1, -1).map(l => JSON.parse(l)).filter(v => v.directory !== true && v.path.startsWith('records/'));
  assert.equal(records.length % 2, 1);
  for (const v of records) {
    const name = path.posix.basename(v.path), submit = log.findIndex(e => e.op === 'submit' && e.name === name);
    const settle = log.findIndex(e => e.op === 'settle' && e.name === name && e.fd === log[submit].fd);
    const targetClose = log.findIndex((e, i) => i > settle && e.op === 'close' && e.fd === log[submit].fd && e.generation === log[submit].generation);
    const line = log.findIndex(e => e.op === 'manifest-write' && e.text.includes('"path":' + JSON.stringify(v.path)));
    const opens = log.flatMap((e, i) => e.op === 'open' && e.name === name && i < submit ? [i] : []), source = log[opens.at(-2)];
    const sourceClose = log.findIndex((e, i) => i > line && e.op === 'close' && e.fd === source.fd && e.generation === source.generation);
    assert.ok(submit >= 0 && settle > submit && targetClose > settle && line > targetClose && sourceClose > line, v.path + ': sync, target close, line, source close in order');
    assert.ok(sourceClose < trailer, v.path + ': closed before the trailer');
  }
  for (const e of log.filter(e => e.op === 'settle')) assert.ok(log.indexOf(e) < trailer, 'every record sync settled before the trailer');
  const folders = new Set(['barriers', ...lines(path.join(t, 'snapshot.jsonl')).slice(1).map(l => JSON.parse(l)).filter(v => v.directory === true).map(v => path.posix.basename(v.path))]);
  const folderSyncs = log.flatMap((e, i) => e.op === 'fsyncSync' && folders.has(e.name) ? [i] : []);
  // f21 (G19, MR-191 item 4a): Windows refuses to flush a folder (probe P5), so syncHeld and Core's syncDirectorySync skip it
  // there by platform and NTFS journals the folder changes: on Windows no folder is synced, before or after the trailer.
  if (process.platform === 'win32') assert.deepEqual(folderSyncs, [], 'Windows: no folder is synced (G19)');
  else assert.ok(folderSyncs.length >= folders.size - 1 && folderSyncs.every(i => i < trailer), 'every record folder synced before the trailer');
  // (The lease's release then syncs the storage directory, itself named records in these cases.)
  const after = log.slice(trailer).filter(e => e.op === 'fsyncSync').map(e => e.name).slice(0, 3);
  assert.deepEqual(after, process.platform === 'win32' ? ['snapshot.jsonl'] : ['snapshot.jsonl', 'records', path.basename(t)], 'after the trailer: the manifest, then records/ and the target where folders are synced');
  assertCustody(assert, log, 'order');
});

test('PHASES: a record sync EIO refuses in phase INCOMPLETE with no trailer; a failed sync of records/ after the trailer refuses in phase COMPLETE', async () => {
  const c = cases.unpacked, second = path.posix.basename(JSON.parse(lines(path.join(c.serialDir, 'snapshot.jsonl')).find(l => l.includes('"bytes":') && l.includes('"records/'))).path);
  const t1 = target(), s1 = standIn({random: rng(SEED + 13), failSync: name => name === second});
  let r1; try { r1 = await attemptSnapshotCaseAwaited(location(c, t1), 16); } finally { s1.restore(); }
  assert.equal(r1.ok, false); assert.equal(r1.error.code, 'EIO');
  assert.match(r1.diagnostic.nextStep, /started and is not complete/);
  assert.equal(lines(path.join(t1, 'snapshot.jsonl')).some(l => l.startsWith('{"files":')), false, 'no trailer');
  assert.equal(verifyReason(t1), 'SNAPSHOT_INVALID/TRAILER_MISSING');
  assertCustody(assert, s1.log, 'sync EIO');
  // The target's records/ after the trailer (the storage directory is named records too, and its lease syncs it first).
  let s2;
  const t2 = target(); s2 = standIn({failSyncSync: name => name === 'records' && s2.log.some(e => e.op === 'manifest-write' && e.text.startsWith('{"files":'))});
  let r2; try { r2 = await attemptSnapshotCaseAwaited(location(c, t2), 16); } finally { s2.restore(); }
  if (process.platform === 'win32') {
    // f21 (G19, MR-191 item 4a): on Windows records/ is not synced after the trailer, so this failure cannot happen: the
    // snapshot completes, no folder sync was asked for, and verify accepts it.
    assert.equal(r2.ok, true, String(r2.error?.code));
    assert.equal(s2.log.some(e => e.op === 'fsyncSync' && e.name === 'records'), false, 'no folder sync on Windows');
    assert.equal(verifyReason(t2), 'OK');
    assert.deepEqual(tree(t2), c.serialTree);
    return;
  }
  assert.equal(r2.ok, false); assert.equal(r2.error.code, 'EIO');
  assert.match(r2.diagnostic.nextStep, /may or may not be complete/);
  assert.equal(verifyReason(t2), 'OK');
  assert.deepEqual(tree(t2), c.serialTree);
});
