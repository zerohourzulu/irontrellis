// B2-PACKING-04 §7.1: barrier chains without a per-call listing of the storage root.
// - A chain started after B2 lives in barriers/<stem>/; each call lists that folder only, and every entry in it is evidence.
// - A legacy chain (root names, before B2) is moved into its folder once, at open; a crash part way is finished next open.
// - Root names are not a barrier namespace during a run; a root name beside a folder it did not come from refuses at open.
// The contrast: 10,000 unpackable families in the root, and per-call listing stays the operation's own folder.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appendBarrier, dispatchPaths, openBarrierIndex, readBarrierChain, sameLiveFile, liveAttempt } from '../dist/dispatch-files.js';
import { tracked } from './support/tmp.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const { BARRIER_LISTING } = await import('#test-seams');
const H = (c) => '0x' + c.repeat(64);
const opId = (i) => 'mcp:' + i.toString(16).padStart(64, '0');
const stemOf = (id) => id.slice(4);
const head = { hash: H('a'), position: 1, canonicalTime: 1000 };
const ctx = (operationId, resumed = false) => ({ operationId, admissionHead: head, resumed });
const evidence = { statementDigest: H('b'), statementHead: { hash: H('c'), position: 2 }, profileId: 'p', chainId: 'c', label: 'L1_FINAL', mode: 'CONSENSUS_VERIFIED', reportDigest: H('d') };
const refused = (fn, message) => assert.throws(fn, (e) => e.code === 'ADMISSION_MISMATCH', message);

function storage(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'barrier-ns-'))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}
// Each open is released when the test ends, as a gateway releases its index on close.
const open = (t, root, convert = true) => { const release = openBarrierIndex(root, { convert }); t.after(release); return release; };
function chain(root, id, n) {
  for (let i = 0; i < n; i++) appendBarrier(root, ctx(id, i > 0), evidence, undefined, liveAttempt(root));
}
function listings(t) {
  const seen = [];
  BARRIER_LISTING.listed = (directory, entries) => seen.push({ directory, entries });
  t.after(() => { delete BARRIER_LISTING.listed; });
  return seen;
}

test('a new chain lives in barriers/<stem>/ and dispatchPaths().barrier names its first record', (t) => {
  const root = storage(t), id = opId(1);
  open(t, root);
  chain(root, id, 3);
  assert.equal(dispatchPaths(root, id).barrier, join(root, 'barriers', stemOf(id), 'barrier-0.json'));
  assert.deepEqual(readdirSync(join(root, 'barriers', stemOf(id))).sort(), ['barrier-0.json', 'barrier-1.json', 'barrier-2.json']);
  assert.deepEqual(readdirSync(root).filter((n) => n.includes('barrier')), ['barriers']);
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0, 1, 2]);
});

test('contrast: 10,000 unpackable families in the root; per-call listing is the operation\'s own folder only', (t) => {
  const root = storage(t);
  // Families that packing never moves: unknown outcomes, ambiguous and live stops, unknown members. Every hundredth carries
  // a legacy root barrier name (converted at open), the others a barriers/<stem>/ folder.
  for (let i = 1; i <= 10_000; i++) {
    const s = stemOf(opId(i));
    writeFileSync(join(root, `${s}.attempt.json`), '{}', { mode: 0o600 });
    writeFileSync(join(root, `${s}.stopping.json`), '{}', { mode: 0o600 });
    if (i % 100 === 0) writeFileSync(join(root, `${s}.barrier.json`), '{}', { mode: 0o600 });
    else { mkdirSync(join(root, 'barriers', s), { recursive: true, mode: 0o700 }); writeFileSync(join(root, 'barriers', s, 'barrier-0.json'), '{}', { mode: 0o600 }); }
  }
  const seen = listings(t);
  open(t, root);
  assert.deepEqual(seen.map((l) => [l.directory, l.entries]), [[root, 20_101]], 'one root listing, at open');
  assert.equal(readdirSync(root).filter((n) => n.includes('.barrier')).length, 0, 'the 100 legacy names were moved');
  seen.length = 0;
  const live = opId(20_000);
  chain(root, live, 3);
  readBarrierChain(root, ctx(live));
  assert.ok(seen.length > 0, 'the calls listed something');
  assert.ok(seen.every((l) => l.directory === join(root, 'barriers', stemOf(live)) && l.entries <= 3), JSON.stringify(seen));
  assert.equal(seen.filter((l) => l.directory === root).length, 0, 'no per-call root listing');
});

test('every entry in a new chain\'s folder is evidence: gap, malformed, non-regular, over the cap', { skip: WIN_SKIP_SYMLINK }, (t) => {
  const root = storage(t), id = opId(2), folder = join(root, 'barriers', stemOf(id));
  open(t, root);
  chain(root, id, 2);
  writeFileSync(join(folder, 'barrier-3.json'), '{}', { mode: 0o600 });
  refused(() => readBarrierChain(root, ctx(id)));
  rmSync(join(folder, 'barrier-3.json'));
  writeFileSync(join(folder, 'barrier-x.json'), '{}', { mode: 0o600 });
  refused(() => readBarrierChain(root, ctx(id)));
  rmSync(join(folder, 'barrier-x.json'));
  writeFileSync(join(folder, 'barrier-02.json'), '{}', { mode: 0o600 });
  refused(() => readBarrierChain(root, ctx(id)));
  rmSync(join(folder, 'barrier-02.json'));
  symlinkSync('missing-target', join(folder, 'barrier-2.json'));
  refused(() => readBarrierChain(root, ctx(id)));
  rmSync(join(folder, 'barrier-2.json'));
  mkdirSync(join(folder, 'barrier-2.json'), { mode: 0o700 });
  refused(() => readBarrierChain(root, ctx(id)));
  rmSync(join(folder, 'barrier-2.json'), { recursive: true });
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0, 1]);
  for (let n = 2; n <= 1025; n++) writeFileSync(join(folder, `barrier-${n}.json`), '{}', { mode: 0o600 });
  refused(() => readBarrierChain(root, ctx(id)));
});

function legacyChain(t, root, id, n) {
  // A pre-B2 chain: the same records under the root names, no folder.
  const s = stemOf(id), folder = join(root, 'barriers', s);
  open(t, root);
  chain(root, id, n);
  for (let i = 0; i < n; i++) renameSync(join(folder, `barrier-${i}.json`), join(root, i === 0 ? `${s}.barrier.json` : `${s}.barrier-${i}.json`));
  rmdirSync(folder);
}
const rootBarrierNames = (root) => readdirSync(root).filter((n) => n.includes('.barrier'));

test('open converts a legacy root chain into its folder; reads and appends then use the folder only', (t) => {
  const root = storage(t), id = opId(3), s = stemOf(id);
  legacyChain(t, root, id, 2);
  assert.equal(rootBarrierNames(root).length, 2);
  open(t, root);
  assert.deepEqual(rootBarrierNames(root), [], 'no root names left');
  assert.deepEqual(readdirSync(join(root, 'barriers', s)).sort(), ['barrier-0.json', 'barrier-1.json']);
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0, 1]);
  appendBarrier(root, ctx(id, true), evidence, undefined, liveAttempt(root));
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0, 1, 2]);
});

test('legacy orphans present at open refuse: past a gap, malformed, over the cap', (t) => {
  const root = storage(t), a = opId(6), b = opId(7), c = opId(8);
  legacyChain(t, root, a, 2);
  writeFileSync(join(root, `${stemOf(a)}.barrier-5.json`), '{}', { mode: 0o600 });
  legacyChain(t, root, b, 1);
  writeFileSync(join(root, `${stemOf(b)}.barrier-odd`), 'x', { mode: 0o600 });
  legacyChain(t, root, c, 1);
  for (let n = 1; n <= 1024; n++) writeFileSync(join(root, `${stemOf(c)}.barrier-${n}.json`), '{}', { mode: 0o600 });
  open(t, root);
  refused(() => readBarrierChain(root, ctx(a)), 'gap after conversion');
  refused(() => readBarrierChain(root, ctx(b)), 'malformed root name');
  refused(() => readBarrierChain(root, ctx(c)), '1,025 legacy records');
  assert.ok(rootBarrierNames(root).some((n) => n.startsWith(stemOf(b))), 'a refused operation is left in place');
});

test('a conversion a crash interrupted is finished at the next open (after the links, and part way through the unlinks)', (t) => {
  const root = storage(t), id = opId(9), s = stemOf(id), folder = join(root, 'barriers', s);
  open(t, root);
  chain(root, id, 3);
  // Crash after all links: every root name is the other name of its folder file.
  linkSync(join(folder, 'barrier-0.json'), join(root, `${s}.barrier.json`));
  linkSync(join(folder, 'barrier-1.json'), join(root, `${s}.barrier-1.json`));
  linkSync(join(folder, 'barrier-2.json'), join(root, `${s}.barrier-2.json`));
  open(t, root);
  assert.deepEqual(rootBarrierNames(root), []);
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0, 1, 2]);
  // Crash part way through the unlinks: one root name left.
  linkSync(join(folder, 'barrier-2.json'), join(root, `${s}.barrier-2.json`));
  open(t, root);
  assert.deepEqual(rootBarrierNames(root), []);
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0, 1, 2]);
});

test('a root name beside a folder it did not come from refuses at open (mixing)', (t) => {
  const root = storage(t), id = opId(4), s = stemOf(id);
  open(t, root);
  chain(root, id, 1);
  writeFileSync(join(root, `${s}.barrier-1.json`), '{}', { mode: 0o600 });
  open(t, root);
  refused(() => readBarrierChain(root, ctx(id)));
  refused(() => appendBarrier(root, ctx(id, true), evidence, undefined, liveAttempt(root)));
  // A root name whose folder name exists as a different file refuses too.
  const other = opId(10), o = stemOf(other);
  chain(root, other, 1);
  writeFileSync(join(root, `${o}.barrier.json`), '{}', { mode: 0o600 });
  open(t, root);
  refused(() => readBarrierChain(root, ctx(other)));
});

// Astra-Sec 20261110T162430Z: a second open of the same storage, made after the conflicting root name is gone, must not clear
// the refusal the first open (still active) found. The refusal ends only when the last open that shares the index releases.
test('a later open never clears a refusal an earlier, still-active open found; it ends when the last open releases', (t) => {
  const root = storage(t), id = opId(12), s = stemOf(id);
  open(t, root);
  chain(root, id, 1);
  const planted = join(root, `${s}.barrier-1.json`);
  writeFileSync(planted, '{}', { mode: 0o600 });
  const first = openBarrierIndex(root, { convert: true });
  refused(() => readBarrierChain(root, ctx(id)), 'the first open refuses the mixed operation');
  rmSync(planted);
  const second = openBarrierIndex(root, { convert: true });
  refused(() => readBarrierChain(root, ctx(id)), 'still refused while the first open is active (the second scan saw nothing)');
  refused(() => appendBarrier(root, ctx(id, true), evidence, undefined, liveAttempt(root)), 'appends too');
  first();
  refused(() => readBarrierChain(root, ctx(id)), 'still refused while the second open shares the index');
  second();
  // The open(t, root) above still holds a reference from before the plant; once it is gone too, a clean open reads the chain.
});

test('the shared refusal ends with the last reference: after every open releases, a clean open reads the chain', (t) => {
  const root = storage(t), id = opId(13), s = stemOf(id);
  const setup = openBarrierIndex(root, { convert: true });
  chain(root, id, 1);
  setup();
  const planted = join(root, `${s}.barrier-1.json`);
  writeFileSync(planted, '{}', { mode: 0o600 });
  const first = openBarrierIndex(root, { convert: true });
  rmSync(planted);
  const second = openBarrierIndex(root, { convert: true });
  refused(() => readBarrierChain(root, ctx(id)));
  first(); second();
  const clean = openBarrierIndex(root, { convert: true });
  t.after(clean);
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0], 'a fresh index after the last release');
});

test('root names planted during a run are not a barrier namespace: no chain decision reads them; the next open refuses', (t) => {
  const root = storage(t), id = opId(5), s = stemOf(id);
  open(t, root);
  chain(root, id, 1);
  writeFileSync(join(root, `${s}.barrier-1.json`), '{}', { mode: 0o600 });
  writeFileSync(join(root, `${s}.barrier-odd`), 'x', { mode: 0o600 });
  assert.deepEqual(readBarrierChain(root, ctx(id)).map((r) => r.barrierSeq), [0], 'the folder is the whole chain');
  open(t, root);
  refused(() => readBarrierChain(root, ctx(id)));
});

test('below version set 2.4 nothing is converted: an operation with root barrier names is refused, and its files stay', (t) => {
  const root = storage(t), id = opId(11), s = stemOf(id);
  legacyChain(t, root, id, 2);
  open(t, root, false);
  assert.equal(rootBarrierNames(root).length, 2, 'root names untouched');
  assert.deepEqual(readdirSync(join(root, 'barriers')), [], 'no folder created');
  refused(() => readBarrierChain(root, ctx(id)));
  refused(() => appendBarrier(root, ctx(id, true), evidence, undefined, liveAttempt(root)));
});

test('bounded lifetime: indexes are released on close; many opens of distinct paths leave none behind; a failed open adds none', { skip: WIN_SKIP_MODES }, (t) => {
  const counts = [];
  BARRIER_LISTING.opened = (n) => counts.push(n);
  t.after(() => { delete BARRIER_LISTING.opened; });
  const baseline = (() => { const r = storage(t); const release = openBarrierIndex(r, { convert: true }); release(); return counts.at(-1); })();
  for (let i = 0; i < 200; i++) {
    const release = openBarrierIndex(storage(t), { convert: true });
    release();
    release(); // a second release is a no-op
  }
  assert.equal(counts.at(-1), baseline, 'back to the baseline after 200 open/close pairs');
  assert.ok(Math.max(...counts) <= baseline + 1, 'never more than one extra index at a time');
  const shared = storage(t), first = openBarrierIndex(shared, { convert: true }), second = openBarrierIndex(shared, { convert: true });
  first();
  assert.equal(counts.at(-1), baseline + 1, 'still held by the second open');
  second();
  assert.equal(counts.at(-1), baseline);
  const notPrivate = storage(t);
  chmodSync(notPrivate, 0o755);
  const before = counts.length;
  assert.throws(() => openBarrierIndex(notPrivate, { convert: true }), (e) => e.code === 'STORAGE_UNAVAILABLE');
  assert.equal(counts.length, before, 'a failed open adds nothing');
});

// ---------------------------------------------------------------- Astra-Sec 20261111T043629Z: exact identity in the legacy move
test('the move compares live names as BigInt on all six fields: ids that collide as Numbers are different files', () => {
  const base = { dev: 1n, nlink: 2n, size: 10n, mtimeNs: 5n, ctimeNs: 6n };
  const a = { ...base, ino: 2n ** 53n }, b = { ...base, ino: 2n ** 53n + 1n };
  assert.equal(Number(a.ino), Number(b.ino), 'the Number conversion collides');
  assert.equal(sameLiveFile(a, b), false);
  assert.equal(sameLiveFile(a, { ...a }), true);
  assert.equal(sameLiveFile(a, { ...a, ctimeNs: 7n }), false);
  assert.equal(sameLiveFile(a, undefined), false);
});

test('a source changed between its link and its unlink is not unlinked: the operation refuses and the source stays', (t) => {
  const root = storage(t), id = opId(31), s = stemOf(id);
  legacyChain(t, root, id, 2);
  const names = rootBarrierNames(root);
  assert.equal(names.length, 2);
  let changed;
  BARRIER_LISTING.beforeUnlink = (source) => { if (changed === undefined) { changed = source; writeFileSync(source, readFileSync(source, 'utf8') + ' '); } };
  t.after(() => { delete BARRIER_LISTING.beforeUnlink; });
  open(t, root);
  assert.ok(changed, 'the hook ran between the links and the unlinks');
  assert.ok(rootBarrierNames(root).includes(changed.slice(root.length + 1)), 'the changed source is still in place');
  refused(() => readBarrierChain(root, ctx(id)), 'the operation is refused, never read half-moved');
});
