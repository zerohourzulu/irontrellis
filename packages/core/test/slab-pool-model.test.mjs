// SL-1. The oracle scans stores in birth order and slots in byte order. Its
// payloads are independent Buffer.alloc copies. It shares no allocator logic.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { OwnerMemoryLedger } from '../src/owner-memory-ledger.ts';
import { SlabPool, PageChunkPool } from '../src/slab-pool.ts';
import { allocationOriginReader } from '../src/staging-buffer.ts';

const widths = [16, 32, 64, 128, 256, 512, 1024, 2048];
const boundarySizes = [0, 1, 16, 17, 2048, 2049, 4096];
const slabBytes = 16384, pageBytes = 4096, stepsPerSeed = 20000;
const origin = allocationOriginReader();
const unwind = Symbol('test scope exit');

function random(seed) {
  let state = seed;
  return limit => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return Math.floor((state >>> 0) / 0x100000000 * limit);
  };
}

// Audit the actual provider sets and their exact version deltas. In particular
// a release can drop several stores on scope exit or close.
function checkStores(pool, blocks, last) {
  const seen = new Set();
  for (const whole of pool.privateMemoryBuffers()) {
    assert.equal(whole.byteOffset, 0);
    assert.equal(whole.length, whole.buffer.byteLength);
    assert.ok(origin(whole.buffer), 'whole store has a recorded origin');
    assert.ok(!seen.has(whole.buffer), 'provider enumerated a store twice');
    seen.add(whole.buffer);
  }
  assert.equal(seen.size, blocks.length);
  for (const block of blocks) assert.ok(seen.has(block.backing), 'missing model store');
  let changes = 0;
  for (const store of seen) if (!last.stores.has(store)) changes++;
  for (const store of last.stores) if (!seen.has(store)) changes++;
  assert.equal(pool.memoryBackingVersion - last.version, changes, 'version vs actual store identities');
  last.stores = seen;
  last.version = pool.memoryBackingVersion;
  return seen;
}

function checkClass(row, blocks, width) {
  assert.equal(row.slotBytes, width);
  assert.equal(row.stores.length, blocks.length);
  let live = 0, capacity = 0;
  for (let i = 0; i < blocks.length; i++) {
    const block = blocks[i];
    assert.equal(row.stores[i].capacity, block.capacity);
    assert.equal(row.stores[i].liveSlots, block.used.size);
    live += block.used.size;
    capacity += block.capacity;
  }
  assert.equal(row.liveSlots, live);
  assert.equal(row.capacity, capacity);
  assert.equal(row.occupancy, capacity === 0 ? 0 : live / capacity);
}

class Model {
  scratch = new SlabPool();
  pages = new PageChunkPool();
  slabs = [];
  chunks = [];
  live = new Map(); // lease -> dedicated reference bytes and their model address
  frames = [new Set()];
  chunksGrown = 0;
  fallbackCount = 0;
  capFallbackCount = 0;
  scratchLast = { version: 0, stores: new Set() };
  pageLast = { version: 0, stores: new Set() };
  ledger = new OwnerMemoryLedger({ stage3A: true });

  constructor() {
    // Only the test fixture installs providers. audit() forces the ledger's
    // dense path (including origin, grant and version checks) on every call.
    this.ledger.registerCounted('slabPool', () => this.scratch.privateMemoryBuffers(),
      () => this.scratch.memoryBackingVersion, 'buffers');
    this.ledger.registerCounted('index', () => this.pages.privateMemoryBuffers(),
      () => this.pages.memoryBackingVersion, 'tables');
  }

  allocate(page, length) {
    const width = page ? pageBytes : widths.find(w => w >= length);
    const blocks = page ? this.chunks : this.slabs;
    let block = blocks.find(b => b.width === width && b.used.size < b.capacity);
    const fallback = !page && (width === undefined || (!block && blocks.length === 64));
    const lease = page ? this.pages.allocate() : this.scratch.allocate(length);
    const view = lease.view;
    let index = 0;
    if (fallback) {
      this.fallbackCount++;
      if (width !== undefined) this.capFallbackCount++;
      assert.ok(origin(view.buffer), 'dedicated fallback origin');
      assert.equal(view.byteOffset, 0);
      assert.equal(view.buffer.byteLength, length, 'exact dedicated allocation');
    } else {
      if (!block) {
        const capacity = page ? [1, 4, 16][Math.min(this.chunksGrown++, 2)] : slabBytes / width;
        assert.equal(view.buffer.byteLength, width * capacity, 'capacity on growth');
        block = { backing: view.buffer, width, capacity, used: new Set() };
        blocks.push(block);
      }
      while (block.used.has(index)) index++;
      assert.ok(view.buffer === block.backing, 'lowest available store');
      assert.equal(view.byteOffset, width * index, 'lowest available slot');
      block.used.add(index);
    }
    const scope = page ? undefined : this.frames.at(-1);
    scope?.add(lease);
    this.live.set(lease, { copy: Buffer.alloc(length), scope, block, index, page });
    return lease;
  }

  release(lease) {
    const { block, index, page, scope } = this.live.get(lease);
    lease.release();
    this.live.delete(lease);
    scope?.delete(lease);
    if (!block) return;
    block.used.delete(index);
    if (block.used.size !== 0) return;
    const blocks = page ? this.chunks : this.slabs;
    if (page || blocks.some(b => b !== block && b.width === block.width && b.used.size === 0))
      blocks.splice(blocks.indexOf(block), 1);
  }
  trim() {
    this.scratch.dropEmptySlabs();
    this.slabs = this.slabs.filter(b => b.used.size !== 0);
  }
  clearPages() {
    this.pages.clear();
    for (const [lease, row] of this.live) if (row.page) this.live.delete(lease);
    this.chunks = [];
    this.chunksGrown = 0; // 3B S4: a cleared pool restarts at a 1-page chunk
  }
  close() {
    this.scratch.close();
    this.pages.close();
    for (const lease of this.live.keys()) assert.throws(() => lease.assertLive(), /SLAB_SLOT_RELEASED/);
    this.live.clear();
    this.slabs = [];
    this.chunks = [];
    this.frames = [new Set()];
  }

  check() {
    const slabs = checkStores(this.scratch, this.slabs, this.scratchLast);
    const chunks = checkStores(this.pages, this.chunks, this.pageLast);
    for (const backing of chunks) assert.ok(!slabs.has(backing), 'distinct owner stores');
    const intervals = new Map(), dedicated = new Set();
    let fallbackBytes = 0;
    for (const [lease, row] of this.live) {
      const view = lease.view;
      assert.ok(view.equals(row.copy), 'live bytes differ from Buffer.alloc reference');
      if (row.block) {
        assert.ok((row.page ? chunks : slabs).has(view.buffer), 'live view in enumerated owner store');
        assert.ok(view.buffer === row.block.backing);
        assert.equal(view.byteOffset, row.index * row.block.width);
      } else {
        assert.ok(!slabs.has(view.buffer) && !chunks.has(view.buffer) && !dedicated.has(view.buffer),
          'a counted fallback has a store of its own');
        dedicated.add(view.buffer);
        fallbackBytes += view.length;
      }
      if (view.length === 0) continue; // empty half-open interval; its slot is checked above
      let others = intervals.get(view.buffer);
      if (!others) intervals.set(view.buffer, others = []);
      const end = view.byteOffset + view.length;
      for (const other of others)
        assert.ok(end <= other.byteOffset || view.byteOffset >= other.byteOffset + other.byteLength,
          'overlapping live views');
      others.push(view);
    }
    const s = this.scratch.census(), p = this.pages.census();
    assert.equal(s.slabs, slabs.size);
    assert.equal(s.slabBytes, slabs.size * slabBytes);
    const liveSlotBytes = this.slabs.reduce((n, b) => n + b.width * b.used.size, 0);
    assert.equal(s.liveSlotBytes, liveSlotBytes);
    assert.equal(s.occupancy, slabs.size === 0 ? 0 : liveSlotBytes / (slabBytes * slabs.size));
    assert.ok(slabs.size <= 64);
    assert.equal(s.reserveBytes, this.slabs.filter(b => b.used.size === 0).length * slabBytes);
    assert.ok(s.reserveBytes <= 128 * 1024);
    assert.equal(s.classes.length, widths.length);
    for (let i = 0; i < widths.length; i++) {
      const ofWidth = this.slabs.filter(b => b.width === widths[i]);
      checkClass(s.classes[i], ofWidth, widths[i]);
    }
    assert.equal(s.fallbackCount, this.fallbackCount);
    assert.equal(s.capFallbackCount, this.capFallbackCount);
    assert.equal(s.liveFallbacks, dedicated.size);
    assert.equal(s.liveFallbackBytes, fallbackBytes);
    assert.equal(p.chunks, chunks.size);
    assert.equal(p.chunkBytes, this.chunks.reduce((n, b) => n + b.backing.byteLength, 0));
    checkClass(p, this.chunks, pageBytes);
    this.ledger.audit();
  }
}

function run(seed, t) {
  const draw = random(seed), counts = new Map();
  let model = new Model(), step = 0, op, peakDepth = 0, forcedDrops = 0;
  let firstFailure;
  function act(name, change) {
    op = name;
    step++;
    counts.set(name, (counts.get(name) ?? 0) + 1);
    try {
      const result = change();
      model.check();
      return result;
    } catch (error) {
      firstFailure ??= { step, op: name };
      throw error;
    }
  }
  function scratch(length) { return act('allocate S', () => model.allocate(false, length)); }
  function close() {
    act('close', () => model.close());
    model.ledger.close();
  }
  function trim() {
    const before = model.slabs.length;
    act('forced drop', () => model.trim());
    forcedDrops += before - model.slabs.length;
  }
  function play(limit, depth) {
    while (step < limit) {
      const choice = draw(100);
      if (choice < 9 && depth < 3 && limit - step >= 4) {
        const end = Math.min(limit - 1, step + 3 + draw(12));
        act('enter scope', () => model.frames.push(new Set()));
        peakDepth = Math.max(peakDepth, depth + 1);
        let threw = false;
        try {
          play(end, depth + 1);
          if (draw(2)) throw unwind;
        } catch (error) {
          if (error !== unwind) throw error;
          threw = true;
        } finally {
          if (!firstFailure) act(threw ? 'throw from scope' : 'leave scope', () => {
            const frame = model.frames.pop();
            for (const lease of frame) {
              model.release(lease);
              model.check(); // also check intermediate returns during unwinding
            }
          });
        }
      } else if (choice === 9 && depth === 0) {
        close();
        model = new Model();
      } else if (choice < 14) {
        trim();
      } else if (choice === 14) {
        act('clear P', () => model.clearPages());
      } else if (model.live.size === 0 || (choice < 54 && model.live.size < 32)) {
        if (draw(4) === 0) act('allocate P', () => model.allocate(true, pageBytes));
        else scratch(draw(3) === 0 ? draw(6145) : boundarySizes[draw(boundarySizes.length)]);
      } else {
        const handles = Array.from(model.live.keys());
        // A nested scope may read or write an outer slot. Its releases belong
        // to its own frame, or to independent index pages.
        const releasable = choice < 79 ? handles.filter(lease => {
          const row = model.live.get(lease);
          return row.page || row.scope === model.frames.at(-1);
        }) : [];
        if (releasable.length) act('release', () => model.release(releasable[draw(releasable.length)]));
        else act('write', () => {
          const lease = handles[draw(handles.length)];
          const ref = model.live.get(lease).copy;
          const start = draw(ref.length), end = ref.length === 0 ? 0 : start + 1 + draw(ref.length - start);
          const byte = 1 + draw(255);
          lease.view.fill(byte, start, end);
          ref.fill(byte, start, end);
        });
      }
    }
  }

  try {
    // Force the automatic second-empty drop and the explicit trim on every
    // seed. Seed 64 also drives the per-operation oracle across the hard cap.
    const held = [];
    for (let i = 0; i < (seed === 64 ? 513 : 9); i++) held.push(scratch(2048));
    for (const lease of held) act('release', () => model.release(lease));
    trim();
    for (const length of boundarySizes) scratch(length);
    play(stepsPerSeed - 1, 0);
    close();
    assert.equal(step, stepsPerSeed);
    for (const required of ['allocate S', 'allocate P', 'write', 'release', 'enter scope',
      'leave scope', 'throw from scope', 'forced drop', 'clear P', 'close'])
      assert.ok(counts.get(required) > 0, 'missing ' + required);
    assert.ok(peakDepth >= 2 && forcedDrops > 0, 'nested scopes and an actual forced drop');
  } catch (error) {
    const failure = firstFailure ?? { step, op };
    t.diagnostic('reproduce seed=' + seed + ', step=' + failure.step + ', operation=' + failure.op);
    throw error;
  }
}

for (let seed = 1; seed <= 64; seed++) {
  const hex = seed.toString(16).padStart(8, '0');
  test('SL-1 seed=0x' + hex + ' (20000 operations)', t => run(seed, t));
}
