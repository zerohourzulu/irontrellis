// SL-1, page class (MEM-01 3B commit S4; 3B note 01 §2.2, §2.4, §2.6 SL-1; S1 review 01 open question 2; S2 report: the
// page pools get the stable-frame pin). A seeded model of one PageChunkPool against an independent oracle: stores in
// birth order, pages in byte order, payloads in Buffer.alloc copies; it shares no allocator logic. Operations: allocate,
// release, write, clear, pin and unpin (nested, as stable frames are), and close. After every operation:
//  - the enumerated stores are exactly the oracle's, in its order (retiring stores, chunks, fallback pages), each a whole
//    store with a recorded origin;
//  - the version moved exactly once per store added or dropped, and the index callback once per version step;
//  - every live view equals its reference copy, at the oracle's store and offset; a released or cleared page is refused;
//  - chunk capacities follow 1, 4, 16, 16, restarting at 1 after clear() but not after drops;
//  - while pinned no chunk is added (growth is a fallback page) and nothing leaves the set; unpinned, no empty chunk or
//    fallback remains, and full chunks are at most floor(live pages / 16) + 2;
//  - the census equals the oracle, and the ledger audit of the registered pool passes.
// The seed is in each test name; a failure prints the seed, step and operation.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { OwnerMemoryLedger } from '../src/owner-memory-ledger.ts';
import { PageChunkPool, pinPageChunks, unpinPageChunks, pageChunksPinned } from '../src/slab-pool.ts';
import { allocationOriginReader } from '../src/staging-buffer.ts';

const PAGE = 4096, STEPS = 4000, SEEDS = 64, CAPS = [1, 4, 16];
const origin = allocationOriginReader();
/** Across all seeds: the pinned paths each ran (checked by the last test). */
const tally = { fallbackPages: 0, deferredDrops: 0, pinnedClears: 0, restarts: 0 };
function random(seed) {
  let state = seed;
  return limit => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return Math.floor((state >>> 0) / 0x100000000 * limit); };
}

class Model {
  calls = 0;
  pool = new PageChunkPool(() => { this.calls++; });
  ledger = new OwnerMemoryLedger({ stage3A: true });
  chunks = [];     // { backing, capacity, used: Set<slot> }
  fallbacks = [];  // { backing, live }
  retiring = [];   // backing
  grown = 0;
  pins = 0;
  pinnedFallbacks = 0;
  closed = false;
  cleared = false;
  live = new Map(); // lease -> { copy, chunk?, slot?, fallback? }
  last = { version: 0, calls: 0, stores: [] };
  constructor() { this.ledger.registerCounted('pages', () => this.pool.privateMemoryBuffers(), () => this.pool.memoryBackingVersion, 'tables'); }

  allocate() {
    if (this.closed) { assert.throws(() => this.pool.allocate(), { message: 'FACTS_CLOSED' }); return; }
    const lease = this.pool.allocate(), view = lease.view;
    let row;
    const chunk = this.chunks.find(c => c.used.size < c.capacity);
    if (chunk) {
      let slot = 0; while (chunk.used.has(slot)) slot++;
      assert.ok(view.buffer === chunk.backing, 'lowest chunk with a free page');
      assert.equal(view.byteOffset, slot * PAGE, 'lowest free page');
      chunk.used.add(slot); row = { chunk, slot };
    } else if (this.pins > 0) {
      assert.equal(view.byteOffset, 0); assert.equal(view.buffer.byteLength, PAGE, 'pinned growth is one fallback page');
      assert.ok(origin(view.buffer));
      const fallback = { backing: view.buffer, live: true }; this.fallbacks.push(fallback); this.pinnedFallbacks++; row = { fallback }; tally.fallbackPages++;
    } else {
      if (this.grown === 0 && this.cleared) tally.restarts++;
      const capacity = CAPS[Math.min(this.grown++, 2)];
      assert.equal(view.buffer.byteLength, capacity * PAGE, 'chunk capacity 1, 4, 16, 16');
      assert.equal(view.byteOffset, 0);
      const added = { backing: view.buffer, capacity, used: new Set([0]) }; this.chunks.push(added); row = { chunk: added, slot: 0 };
    }
    assert.equal(view.length, PAGE);
    assert.ok(view.every(b => b === 0), 'a page starts zeroed');
    this.live.set(lease, { copy: Buffer.alloc(PAGE), ...row });
  }
  release(lease) {
    const row = this.live.get(lease); this.live.delete(lease);
    lease.release();
    assert.throws(() => lease.assertLive(), { message: 'SLAB_SLOT_RELEASED' });
    if (row.chunk) { row.chunk.used.delete(row.slot); if (row.chunk.used.size === 0) { if (this.pins === 0) this.chunks.splice(this.chunks.indexOf(row.chunk), 1); else tally.deferredDrops++; } }
    else { row.fallback.live = false; if (this.pins === 0) this.fallbacks.splice(this.fallbacks.indexOf(row.fallback), 1); }
  }
  write(lease, draw) {
    const row = this.live.get(lease), start = draw(PAGE), end = start + 1 + draw(PAGE - start), byte = 1 + draw(255);
    lease.view.fill(byte, start, end); row.copy.fill(byte, start, end);
  }
  #dropAllPages() {
    for (const lease of this.live.keys()) assert.throws(() => lease.assertLive(), { message: 'SLAB_SLOT_RELEASED' });
    this.live.clear();
  }
  clear() {
    const views = [...this.live.keys()].map(l => l.view);
    this.pool.clear(); this.grown = 0; this.cleared = true; if (this.pins > 0) tally.pinnedClears++;
    for (const v of views) assert.ok(v.every(b => b === 0xa5), 'a cleared page is poisoned at once (test build)');
    this.#dropAllPages();
    if (this.pins === 0) { this.chunks = []; this.fallbacks = []; }
    else { this.retiring.push(...this.chunks.map(c => c.backing), ...this.fallbacks.map(f => f.backing)); this.chunks = []; this.fallbacks = []; }
  }
  close() { this.pool.close(); this.closed = true; this.grown = 0; this.#dropAllPages();
    if (this.pins === 0) { this.chunks = []; this.fallbacks = []; }
    else { this.retiring.push(...this.chunks.map(c => c.backing), ...this.fallbacks.map(f => f.backing)); this.chunks = []; this.fallbacks = []; } }
  pin() { pinPageChunks(); this.pins++; }
  unpin() {
    unpinPageChunks(); this.pins--;
    if (this.pins === 0) {
      this.chunks = this.chunks.filter(c => c.used.size !== 0);
      this.fallbacks = this.fallbacks.filter(f => f.live);
      this.retiring = [];
    }
  }

  check() {
    const stores = [...this.pool.privateMemoryBuffers()];
    for (const whole of stores) { assert.equal(whole.byteOffset, 0); assert.equal(whole.length, whole.buffer.byteLength); assert.ok(origin(whole.buffer), 'whole store with a recorded origin'); }
    const expected = [...this.retiring, ...this.chunks.map(c => c.backing), ...this.fallbacks.map(f => f.backing)];
    assert.deepEqual(stores.map(s => s.buffer), expected, 'stores and their order');
    let changes = 0; const now = new Set(expected), before = new Set(this.last.stores);
    for (const s of now) if (!before.has(s)) changes++;
    for (const s of before) if (!now.has(s)) changes++;
    assert.equal(this.pool.memoryBackingVersion - this.last.version, changes, 'version vs store identities');
    assert.equal(this.calls - this.last.calls, changes, 'one index callback per version step');
    this.last = { version: this.pool.memoryBackingVersion, calls: this.calls, stores: expected };
    for (const [lease, row] of this.live) {
      const view = lease.view;
      assert.ok(view.equals(row.copy), 'live bytes differ from the reference');
      if (row.chunk) { assert.ok(view.buffer === row.chunk.backing); assert.equal(view.byteOffset, row.slot * PAGE); }
      else assert.ok(view.buffer === row.fallback.backing);
    }
    const c = this.pool.census(), livePages = this.chunks.reduce((n, k) => n + k.used.size, 0);
    assert.equal(c.chunks, this.chunks.length);
    assert.deepEqual(c.stores.map(s => [s.capacity, s.liveSlots]), this.chunks.map(k => [k.capacity, k.used.size]));
    assert.equal(c.liveSlots, livePages);
    assert.equal(c.chunkBytes, this.chunks.reduce((n, k) => n + k.capacity * PAGE, 0));
    assert.equal(c.pinnedFallbackCount, this.pinnedFallbacks);
    assert.equal(c.liveFallbacks, this.fallbacks.filter(f => f.live).length);
    assert.equal(c.fallbackBytes, this.fallbacks.length * PAGE);
    assert.equal(c.pendingDropBytes, this.retiring.reduce((n, b) => n + b.byteLength, 0));
    assert.equal(c.allocatedBytes, stores.reduce((n, s) => n + s.length, 0));
    assert.equal(this.pool.allocatedBytes, c.allocatedBytes);
    assert.equal(pageChunksPinned(), this.pins > 0);
    if (this.pins === 0) {
      assert.ok(this.chunks.every(k => k.used.size > 0) && this.fallbacks.every(f => f.live) && this.retiring.length === 0, 'unpinned: nothing empty is kept');
      const full = this.chunks.filter(k => k.used.size === k.capacity).length;
      assert.ok(full <= Math.floor((livePages + c.liveFallbacks) / 16) + 2, 'full chunks ' + full + ' for ' + livePages + ' pages');
    }
    this.ledger.audit();
  }
}

function run(seed, t) {
  const draw = random(seed), counts = new Map();
  let model = new Model(), step = 0, op, failure;
  const act = (name, change) => { op = name; step++; counts.set(name, (counts.get(name) ?? 0) + 1);
    try { change(); model.check(); } catch (error) { failure ??= { step, op: name }; throw error; } };
  try {
    while (step < STEPS) {
      const choice = draw(100), handles = [...model.live.keys()];
      if (choice < 6 && model.pins < 3) act('pin', () => model.pin());
      else if (choice < 12 && model.pins > 0) act('unpin', () => model.unpin());
      else if (choice === 12) act('clear', () => model.clear());
      else if (choice === 13 && draw(4) === 0) { act('close', () => model.close()); act('allocate after close', () => model.allocate());
        while (model.pins > 0) act('unpin', () => model.unpin()); model.ledger.close(); model = new Model(); }
      else if (handles.length === 0 || (choice < 60 && handles.length < 120)) act('allocate', () => model.allocate());
      else if (choice < 85) act('release', () => model.release(handles[draw(handles.length)]));
      else act('write', () => model.write(handles[draw(handles.length)], draw));
    }
    while (model.pins > 0) act('unpin', () => model.unpin());
    act('close', () => model.close()); model.ledger.close();
    for (const required of ['allocate', 'release', 'write', 'pin', 'unpin', 'clear', 'close'])
      assert.ok(counts.get(required) > 0, 'missing ' + required);
  } catch (error) {
    t.diagnostic('reproduce seed=' + seed + ', step=' + (failure ?? { step }).step + ', operation=' + (failure ?? { op }).op);
    while (model.pins > 0) { unpinPageChunks(); model.pins--; }
    throw error;
  }
}

for (let seed = 1; seed <= SEEDS; seed++) {
  const hex = seed.toString(16).padStart(8, '0');
  test('SL-1 page class seed=0x' + hex + ' (' + STEPS + ' operations)', t => run(seed, t));
}
test('SL-1 page class: across the seeds the pinned paths all ran (fallback pages, deferred chunk drops, a clear inside a pin, a restart at 1 page after clear)', () => {
  for (const [name, n] of Object.entries(tally)) assert.ok(n > 0, name + ' never ran: ' + JSON.stringify(tally));
});
