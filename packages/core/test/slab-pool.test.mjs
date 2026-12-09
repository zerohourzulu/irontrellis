// MEM-01 3B S1. Test the allocator directly, before ledger or index integration.
import { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import test from 'node:test';
import assert from 'node:assert/strict';
import { backingEpoch } from '../src/backing-version.ts';
import { PageChunkPool, SlabPool } from '../src/slab-pool.ts';
import { allocationOriginReader } from '../src/staging-buffer.ts';

const KiB = 1024, slabBytes = 16 * KiB, pageBytes = 4096;
const classes = [16, 32, 64, 128, 256, 512, 1024, 2048];
const released = { message: 'SLAB_SLOT_RELEASED' };
const closed = { message: 'FACTS_CLOSED' };
const buffers = pool => Array.from(pool.privateMemoryBuffers());
const take = (count, allocate) => Array.from({ length: count }, allocate);

test('SL-3 holds 1 MiB of slots and counts the next exact dedicated store', () => {
  const pool = new SlabPool(), origin = allocationOriginReader();
  const slots = take(512, (_, i) => {
    const slot = pool.allocate(2048);
    slot.view.writeUInt16LE(i);
    return slot;
  });
  const stores = new Set(buffers(pool).map(b => b.buffer));
  assert.equal(stores.size, 64);
  assert.equal(pool.census().slabBytes, 1024 * KiB);
  assert.equal(pool.census().classes.at(-1).liveSlots, 512);
  assert.equal(pool.census().fallbackCount, 0);
  const version = pool.memoryBackingVersion;
  const extra = pool.allocate(2048);
  assert.ok(origin(extra.view.buffer));
  assert.equal(extra.view.byteOffset, 0);
  assert.equal(extra.view.buffer.byteLength, 2048);
  assert.equal(stores.has(extra.view.buffer), false);
  assert.equal(pool.census().capFallbackCount, 1);
  assert.equal(pool.census().fallbackCount, 1);
  assert.equal(pool.census().liveFallbackBytes, 2048);
  assert.equal(pool.census().slabs, 64);
  extra.view.fill(0xee);
  slots.forEach((slot, i) => assert.equal(slot.view.readUInt16LE(), i));

  const hole = slots[10].view;
  slots[10].release();
  slots[10] = pool.allocate(2048);
  assert.equal(slots[10].view.buffer, hole.buffer);
  assert.equal(slots[10].view.byteOffset, hole.byteOffset);
  assert.equal(pool.census().fallbackCount, 1);
  // There is no 16-byte slab, even for an empty view. The cap still holds.
  const zero = pool.allocate(0);
  assert.equal(zero.view.buffer.byteLength, 0);
  assert.ok(origin(zero.view.buffer));
  assert.equal(pool.census().capFallbackCount, 2);
  zero.release();
  extra.release();
  assert.equal(pool.census().liveFallbacks, 0);
  assert.equal(pool.census().fallbackCount, 2);
  assert.equal(pool.memoryBackingVersion, version);
  for (const slot of slots.slice(-8)) slot.release();
  assert.equal(pool.census().reserveBytes, slabBytes);
  const fragmented = pool.allocate(1); // the empty slab belongs to the 2048-byte class
  assert.equal(fragmented.view.buffer.byteLength, 1);
  assert.equal(pool.census().capFallbackCount, 3);
  pool.dropEmptySlabs();
  assert.equal(pool.allocate(1).view.buffer.byteLength, slabBytes);
  assert.equal(pool.census().slabs, 64);
  assert.equal(pool.census().fallbackCount, 3);
  pool.close();
});

test('the first slab to empty in each class is kept, up to 128 KiB', () => {
  const pool = new SlabPool(), retained = [];
  for (const [i, width] of classes.entries()) {
    const low = take(slabBytes / width, () => pool.allocate(width));
    const high = pool.allocate(width);
    const first = low[0].view.buffer, second = high.view.buffer;
    assert.notEqual(first, second);
    if (i % 2 === 0) {
      high.release();
      low.forEach(slot => slot.release());
      retained.push(second);
    } else {
      low.forEach(slot => slot.release());
      high.release();
      retained.push(first);
    }
  }
  const stores = buffers(pool);
  assert.equal(stores.length, retained.length);
  stores.forEach((store, index) => assert.ok(store.buffer === retained[index], 'retained first empty slab'));
  const census = pool.census();
  assert.equal(census.slabs, 8);
  assert.equal(census.reserveBytes, 128 * KiB);
  for (const row of census.classes) {
    assert.equal(row.stores.length, 1);
    assert.equal(row.liveSlots, 0);
    assert.equal(row.occupancy, 0);
  }
  const version = pool.memoryBackingVersion;
  const live = pool.allocate(17);
  assert.equal(pool.census().reserveBytes, 112 * KiB);
  pool.dropEmptySlabs();
  assert.equal(pool.memoryBackingVersion, version + 7);
  assert.equal(buffers(pool)[0].buffer, live.view.buffer);
  assert.equal(pool.census().reserveBytes, 0);
  live.release();
  pool.dropEmptySlabs();
  assert.equal(pool.census().slabs, 0);
  pool.close();
});

test('lowest address wins across slabs, bitmap words and the sign bit', () => {
  const pool = new SlabPool();
  const slots = take(2050, () => pool.allocate(16));
  const stores = buffers(pool);
  assert.equal(stores.length, 3);
  const holes = [0, 1, 31, 32, 63, 65, 991, 992, 1023, 1024, 1055, 2047, 2048];
  for (const i of holes) slots[i].release(); // a stack would choose the last hole
  for (const i of holes) {
    const next = pool.allocate(1);
    assert.equal(next.view.buffer, stores[Math.floor(i / 1024)].buffer, 'slab for slot ' + i);
    assert.equal(next.view.byteOffset, (i % 1024) * 16, 'offset for slot ' + i);
  }
  pool.close();
});

test('P grows by 1, 4, 16, 16 pages, drops empty chunks and has no scratch cap', () => {
  const p = new PageChunkPool(), other = new PageChunkPool();
  const slots = take(22, () => p.allocate());
  let row = p.census();
  assert.deepEqual(row.stores.map(b => b.capacity), [1, 4, 16, 16]);
  assert.deepEqual(row.stores.map(b => b.liveSlots), [1, 4, 16, 1]);
  assert.equal(row.occupancy, 22 / 37);
  const old = buffers(p);
  slots[3].release();
  slots[2].release();
  slots[8].release();
  for (const [chunk, offset] of [[1, pageBytes], [1, 2 * pageBytes], [2, 3 * pageBytes]]) {
    const slot = p.allocate();
    assert.equal(slot.view.buffer, old[chunk].buffer);
    assert.equal(slot.view.byteOffset, offset);
  }
  slots[0].release();
  slots[21].release();
  assert.deepEqual(buffers(p).map(b => old.indexOf(b)), [1, 2]);
  take(260, () => p.allocate());
  row = p.census();
  assert.ok(row.chunkBytes > 1024 * KiB);
  assert.equal(row.liveSlots, 280);
  assert.ok(row.stores.slice(1).every(b => b.capacity === 16));
  p.clear();
  assert.equal(p.census().chunks, 0);
  assert.equal(p.census().occupancy, 0);
  assert.throws(() => slots[5].assertLive(), released);
  // 3B S4 (S1 review, open question 2): a cleared pool restarts at a 1-page chunk.
  assert.equal(p.allocate().view.buffer.byteLength, pageBytes);
  assert.equal(other.allocate().view.buffer.byteLength, pageBytes);
  p.close();
  other.close();
});

test('a sparse directory of older free chunks still chooses the lowest address', () => {
  const p = new PageChunkPool();
  // Age the address space with no increase in retained stores.
  for (let i = 0; i < 520; i++) p.allocate().release();
  const slots = take(16 * 70, () => p.allocate());
  const chunks = buffers(p);
  for (let i = 0; i < chunks.length; i++) slots[16 * i + 15].release();
  for (const chunk of chunks) {
    const slot = p.allocate();
    assert.equal(slot.view.buffer, chunk.buffer);
    assert.equal(slot.view.byteOffset, 15 * pageBytes);
  }
  p.close();
});

test('versions and backing epoch step once per store added or dropped', () => {
  const s = new SlabPool(), p = new PageChunkPool(), epoch = backingEpoch();
  const check = (sv, pv) => {
    assert.equal(s.memoryBackingVersion, sv, 'scratch version');
    assert.equal(p.memoryBackingVersion, pv, 'page version');
    assert.equal(backingEpoch() - epoch, sv + pv, 'counted-provider epoch');
  };
  check(0, 0);
  const a = s.allocate(16);
  check(1, 0);
  const b = s.allocate(1), large = s.allocate(2049);
  a.view[0] = 45;
  b.release();
  a.release();
  large.release();
  s.census();
  buffers(s);
  check(1, 0);
  const pages = take(3, () => p.allocate());
  check(1, 2);
  pages[2].release();
  check(1, 2);
  pages[0].release();
  check(1, 3);
  s.dropEmptySlabs();
  s.dropEmptySlabs();
  check(2, 3);
  s.allocate(32);
  s.allocate(64);
  check(4, 3);
  s.close();
  s.close();
  check(6, 3);
  p.clear();
  p.clear();
  p.close();
  check(6, 4);
  assert.throws(() => s.allocate(16), closed);
  assert.throws(() => p.allocate(), closed);
});

test('release poisons the whole rounded slot and advances its checked generation', () => {
  const s = new SlabPool();
  const first = s.allocate(17), raw = first.view, store = buffers(s)[0];
  const neighbor = s.allocate(32);
  raw.fill(0x31);
  neighbor.view.fill(0x62);
  const stamp = first.generation;
  assert.equal(stamp, 0);
  first.release();
  assert.ok(store.subarray(0, 32).equals(Buffer.alloc(32, 0xa5)));
  assert.ok(neighbor.view.equals(Buffer.alloc(32, 0x62)));
  const next = s.allocate(32);
  assert.equal(next.view.buffer, raw.buffer);
  assert.equal(next.view.byteOffset, raw.byteOffset);
  assert.equal(next.generation, stamp + 1);
  assert.ok(next.view.equals(Buffer.alloc(32)));
  assert.throws(() => first.view, released);
  assert.throws(() => first.assertLive(), released);
  assert.throws(() => first.release(), released);
  next.assertLive();
  next.release();
  neighbor.release();
  s.dropEmptySlabs();
  assert.throws(() => next.assertLive(), released);
  assert.notEqual(s.allocate(32).view.buffer, raw.buffer);
  const dedicated = s.allocate(2049), alias = dedicated.view;
  s.close();
  assert.ok(alias.equals(Buffer.alloc(2049, 0xa5)));
  assert.throws(() => dedicated.view, released);
  assert.throws(() => dedicated.release(), released);

  const p = new PageChunkPool();
  p.allocate();
  const page = p.allocate(), neighborPage = p.allocate();
  const pbytes = page.view, kept = neighborPage.view;
  page.release();
  assert.ok(pbytes.equals(Buffer.alloc(pageBytes, 0xa5)));
  const replacement = p.allocate();
  assert.equal(replacement.view.buffer, pbytes.buffer);
  assert.equal(replacement.view.byteOffset, pbytes.byteOffset);
  assert.equal(replacement.generation, page.generation + 1);
  assert.throws(() => page.release(), released);
  p.clear();
  assert.ok(kept.equals(Buffer.alloc(pageBytes, 0xa5)));
  assert.throws(() => replacement.view, released);
  assert.throws(() => neighborPage.release(), released);
  p.close();
});

test('invalid lengths leave the pool empty and valid zero-length slots have an address', () => {
  const s = new SlabPool();
  for (const value of [-1, 1.5, NaN, Infinity, '1', Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => s.allocate(value), { name: 'RangeError', message: 'SLAB_SLOT_SIZE' });
  assert.equal(s.memoryBackingVersion, 0);
  const a = s.allocate(0), b = s.allocate(0);
  assert.equal(a.view.length, 0);
  assert.equal(b.view.length, 0);
  assert.equal(b.view.buffer, a.view.buffer);
  assert.equal(b.view.byteOffset - a.view.byteOffset, 16);
  s.close();
});

// Review S1-R1: every test above runs under the test seams, where the slot generation also refuses a stale lease. The
// production build has no generations, so its refusals rest on the lease's own state alone. This child loads the same
// source with #test-seams resolved to src/seams-inert.ts (no test condition, no dist needed) and pins that behavior.
test('production build (inert seams): stale leases refuse, reuse zeroes, release keeps raw bytes', () => {
  const inert = new URL('../src/seams-inert.ts', import.meta.url).href;
  const pool = new URL('../src/slab-pool.ts', import.meta.url).href;
  const code = `import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
let served = 0;
registerHooks({ resolve(specifier, context, next) {
  if (specifier === '#test-seams') { served++; return { url: ${JSON.stringify(inert)}, shortCircuit: true }; }
  return next(specifier, context);
} });
const { SlabPool, PageChunkPool } = await import(${JSON.stringify(pool)});
const released = { message: 'SLAB_SLOT_RELEASED' };
const s = new SlabPool();
const first = s.allocate(17), raw = first.view;
assert.equal(first.generation, undefined, 'unchecked build');
raw.fill(0x31);
first.release();
assert.ok(raw.equals(Buffer.alloc(17, 0x31)), 'no poison without checks');
assert.throws(() => first.release(), released, 'double release');
assert.throws(() => first.view, released, 'view after release');
const next = s.allocate(32);
assert.equal(next.view.buffer, raw.buffer);
assert.equal(next.view.byteOffset, raw.byteOffset, 'free slot reused');
assert.ok(next.view.equals(Buffer.alloc(32)), 'reuse zeroes');
assert.equal(s.census().slabs, 1, 'one slab after a release and a retake');
const held = s.allocate(2049);
s.close();
assert.throws(() => next.view, released, 'slot after close');
assert.throws(() => next.release(), released, 'release after close');
assert.throws(() => held.release(), released, 'fallback release after close');
const p = new PageChunkPool(), page = p.allocate(), other = p.allocate();
page.release();
assert.throws(() => page.release(), released, 'page double release');
p.clear();
assert.throws(() => other.assertLive(), released, 'page after clear');
p.close();
assert.ok(served >= 1, 'inert seams served');
console.log('INERT-OK');`;
  const child = spawnSyncBounded(process.execPath, ['--experimental-strip-types', '--no-warnings', '--input-type=module', '-e', code], {
    encoding: 'utf8', timeout: 30_000, env: { ...process.env, NODE_OPTIONS: '' },
  });
  assert.equal(child.error, undefined);
  assert.equal(child.signal, null);
  assert.equal(child.status, 0, child.stdout + child.stderr);
  assert.equal(child.stdout.trim(), 'INERT-OK');
});
