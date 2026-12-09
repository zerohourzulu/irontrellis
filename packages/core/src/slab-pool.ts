/** MEM-01 3B, S1. One scratch pool per owner and one page pool per index.
 * A logical address is the order of store creation followed by the byte offset.
 * Only the whole dedicated stores are yielded to backing providers. */
import { LEDGER, SEAMS_LIVE } from '#test-seams';
import { BackingVersion } from './backing-version.ts';
import { ownSeam } from './seam-read.ts';
import { dedicatedBuffer } from './staging-buffer.ts';
import { throwWithCleanup } from './mem-internal/cleanup-error.ts';

const SIZES = [16, 32, 64, 128, 256, 512, 1024, 2048] as const;
const SLAB_BYTES = 16 * 1024;
const MAX_SLABS = (1024 * 1024) / SLAB_BYTES;
const PAGE_BYTES = 4096;
import {withNativeBuffers} from './native-buffer-owner.ts';

const CHECK_RELEASE = SEAMS_LIVE || ownSeam(LEDGER, 'denseAudit') === true;

// Both bitmap levels use the least significant set bit, including bit 31.
const firstBit = (bits: number): number => 31 - Math.clz32(bits & -bits);
const lowBits = (count: number): number => 0xffffffff >>> (32 - count);

/** Sparse, ordered bitmap of non-full stores in one class. Each parent bit
 * names a nonempty group of 32 addresses. Group zero is checked directly.
 * Even an index with a long history of dropped chunks needs at most 11 levels
 * for safe-integer addresses. Empty groups leave the directory immediately. */
class FreeAddresses {
  readonly #words = new Map<number, number>();
  #parents?: FreeAddresses;

  first(): number | undefined {
    const low = this.#words.get(0);
    if (low !== undefined) return firstBit(low);
    const group = this.#parents?.first();
    return group === undefined ? undefined : group * 32 + firstBit(this.#words.get(group)!);
  }

  add(address: number): void {
    const group = Math.floor(address / 32);
    const old = this.#words.get(group) ?? 0;
    this.#words.set(group, old | (1 << (address % 32)));
    if (old === 0 && group !== 0) (this.#parents ??= new FreeAddresses()).add(group);
  }

  delete(address: number): void {
    const group = Math.floor(address / 32);
    const old = this.#words.get(group);
    if (old === undefined) return;
    const rest = old & ~(1 << (address % 32));
    if (rest !== 0) this.#words.set(group, rest);
    else {
      this.#words.delete(group);
      if (group !== 0) this.#parents!.delete(group);
    }
  }
}

/** A scope owns the lease until release. Capture the lease for lifetime checks
 * even if the operation takes a raw Buffer. JavaScript Buffer aliases can
 * still be read or written by their holders after the scope exits. */
export interface SlabSlot {
  readonly view: Buffer;
  /** Snapshot of this physical slot's generation in checked builds. */
  readonly generation: number | undefined;
  assertLive(): void;
  release(): void;
}

class Lease implements SlabSlot {
  #block: Block | undefined;
  #view: Buffer | undefined;
  readonly #slot: number;
  readonly #generation: number | undefined;

  constructor(block: Block, slot: number, view: Buffer) {
    this.#block = block;
    this.#slot = slot;
    this.#view = view;
    this.#generation = block.generation(slot);
  }
  get generation() { return this.#generation; }
  assertLive(): void {
    const block = this.#block;
    if (block === undefined || block.retired || (CHECK_RELEASE && block.generation(this.#slot) !== this.#generation))
      throw Error('SLAB_SLOT_RELEASED');
  }
  get view(): Buffer { this.assertLive(); return this.#view!; }
  /** the lease is invalidated before the store learns of the release, so a failing change observer
   * (told after the release is committed) can never leave this handle usable or releasable a second time. */
  release(): void {
    this.assertLive();
    const block = this.#block!;
    try { block.poison(this.#slot); }
    finally {
      this.#block=undefined;this.#view=undefined;
      block.release(this.#slot);
    }
  }
}

/** A set bit denotes a free slot. The largest block has 1,024 slots, so one
 * more word identifies every nonempty bitmap word. Metadata stays on the JS
 * heap. A dedicated fallback has one exact-width slot and the same lifetime. */
class Block {
  readonly bytes: Buffer;
  readonly address: number;
  readonly width: number;
  readonly capacity: number;
  readonly #free: number[];
  readonly #generations: number[] | undefined;
  #freeWords: number;
  #returned: ((block: Block) => void) | undefined;
  #hasReleased = false;
  live = 0;

  constructor(address: number, width: number, capacity: number, returned: (block: Block) => void) {
    this.address = address;
    this.width = width;
    this.capacity = capacity;
    this.bytes = dedicatedBuffer(width * capacity);
    const words = Math.ceil(capacity / 32);
    this.#free = new Array<number>(words).fill(0xffffffff);
    this.#free[words - 1] = lowBits(capacity - 32 * (words - 1));
    this.#freeWords = lowBits(words);
    this.#generations = CHECK_RELEASE ? new Array<number>(capacity).fill(0) : undefined;
    this.#returned = returned;
  }
  get retired(): boolean { return this.#returned === undefined; }
  generation(slot: number): number | undefined { return this.#generations?.[slot]; }

  take(length: number): SlabSlot {
    const word = firstBit(this.#freeWords), bits = this.#free[word]!;
    const slot = word * 32 + firstBit(bits), offset = slot * this.width;
    const view = length === this.bytes.length ? this.bytes : this.bytes.subarray(offset, offset + length);
    // dedicatedBuffer zeroed a fresh store. Reused bytes have Buffer.alloc semantics too.
    if (this.#hasReleased) view.fill(0);
    const lease = new Lease(this, slot, view);
    this.#free[word] = bits & (bits - 1);
    if (this.#free[word] === 0) this.#freeWords &= ~(1 << word);
    this.live++;
    return lease;
  }
  poison(slot: number): void {
    if (this.#generations === undefined) return;
    withNativeBuffers([this.bytes],()=>this.bytes.fill(0xa5,slot*this.width,(slot+1)*this.width));
    this.#generations[slot] = this.#generations[slot]! + 1;
  }
  release(slot: number): void {
    const word = Math.floor(slot / 32);
    this.#free[word] = this.#free[word]! | (1 << (slot % 32));
    this.#freeWords |= 1 << word;
    this.live--;
    this.#hasReleased = true;
    this.#returned!(this);
  }
  retire(): void {
    // Bulk clear/close also returns outstanding slots, without returning the
    // same store to its class once per slot or retaining a link to its owner.
    if (CHECK_RELEASE && this.live > 0) {
      for (let slot = 0; slot < this.capacity; slot++)
        if ((this.#free[slot >>> 5]! & (1 << (slot % 32))) === 0) this.poison(slot);
    }
    this.live = 0;
    this.#returned = undefined;
  }
}

/** S2: how a pool tells its classes that it is pinned, and learns that a class deferred a drop. */
type SizeClassPin = { readonly pinned: () => boolean; readonly deferred: () => void };

class SizeClass {
  readonly width: number;
  readonly #version: BackingVersion;
  readonly #keepEmpty: boolean;
  readonly #pin: SizeClassPin | undefined;
  readonly #blocks = new Map<number, Block>();
  readonly #available = new FreeAddresses();
  /** S2: empty stores whose drop waits for the pin to end (they stay usable meanwhile). */
  readonly #deferred = new Set<Block>();
  #reserve: Block | undefined;
  /** AT-M43 fix: the page slots this class keeps at least (its PageChunkPool's reservation). While it is not 0 no empty
   * store drops: the stores leave only at clear() or close(). 0 (every class but a reserving page pool): unchanged. */
  floor = 0;
  get capacitySlots(): number { let n = 0; for (const block of this.#blocks.values()) n += block.capacity; return n; }
  /** AT-M43 fix: a store of capacity slots, none taken (a reservation's growth). */
  addEmpty(capacity: number): void {
    const address = this.#version.value, block = new Block(address, this.width, capacity, this.#returned);
    this.#blocks.set(address, block); this.#available.add(address); this.#version.bump();
  }

  constructor(width: number, version: BackingVersion, keepEmpty: boolean, pin?: SizeClassPin) {
    this.width = width;
    this.#version = version;
    this.#keepEmpty = keepEmpty;
    this.#pin = pin;
  }
  get count(): number { return this.#blocks.size; }
  get hasFreeSlot(): boolean { return this.#available.first() !== undefined; }
  *buffers(): IterableIterator<Buffer> {
    for (const block of this.#blocks.values()) yield block.bytes;
  }
  take(length: number): SlabSlot | undefined {
    const address = this.#available.first();
    if (address === undefined) return;
    const block = this.#blocks.get(address)!;
    const lease = block.take(length);
    if (block === this.#reserve) this.#reserve = undefined;
    if (block.live === block.capacity) this.#available.delete(address);
    return lease;
  }
  grow(length: number, capacity: number): SlabSlot {
    // A version is unique at insertion, even after drops or bulk clear.
    const address = this.#version.value;
    const block = new Block(address, this.width, capacity, this.#returned);
    const lease = block.take(length);
    // the store set is committed first, then the version moves (and observers are told).
    this.#blocks.set(address, block);
    if (block.live < capacity) this.#available.add(address);
    try { this.#version.bump(); }
    catch (error) {
      // The caller never receives the lease: release it (the store leaves the set again, consistently) and report both.
      const cleanup: unknown[] = [];
      try { lease.release(); } catch (failure) { cleanup.push(failure); }
      throwWithCleanup(error, cleanup, 'SLAB_POOL_GROW_FAILED');
    }
    return lease;
  }
  readonly #returned = (block: Block): void => {
    if (block.live === 0 && this.floor === 0) {
      if (!this.#keepEmpty || this.#reserve !== undefined) {
        // S2: while pinned (a ledger's stable read frame) the store set may not change: the drop waits for settle().
        if (this.#pin?.pinned() !== true) {
          this.#drop(block);
          return;
        }
        this.#deferred.add(block);
        this.#pin.deferred();
      } else this.#reserve = block;
    }
    if (block.live + 1 === block.capacity) this.#available.add(block.address);
  };
  /** the store leaves the set and is retired first; then the version moves (observers see the
   * committed set). An observer that throws reports a drop that has already happened. */
  #drop(block: Block): void {
    // Poison while the old store set and its version still agree. A sample
    // inside retire must observe either side of a drop in its entirety.
    block.retire();
    this.#available.delete(block.address);
    this.#blocks.delete(block.address);
    if (this.#reserve === block) this.#reserve = undefined;
    this.#version.bump();
  }
  dropReserve(): void { if (this.#reserve !== undefined) this.#drop(this.#reserve); }
  /** S2: at the end of a pin, each deferred store still empty becomes the reserve or drops, as its release would have.
   * each store gets its own attempt. A store whose drop failed before it left the set stays
   * deferred, so the next settle retries it; the first error is thrown with the later ones attached, after every store
   * has been tried. */
  settle(): void {
    const errors: unknown[] = [];
    for (const block of Array.from(this.#deferred)) {
      try {
        if (!(block.retired || block.live !== 0 || block === this.#reserve || this.floor !== 0)) {
          if (this.#keepEmpty && this.#reserve === undefined) this.#reserve = block;
          else this.#drop(block);
        }
        this.#deferred.delete(block);
      } catch (error) {
        errors.push(error);
        if (block.retired) this.#deferred.delete(block);
      }
    }
    if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_SETTLE_FAILED');
  }
  get settlePending(): boolean { return this.#deferred.size !== 0; }
  /** Every store drops, each in its own attempt (an observer failure on one drop never keeps the
   * rest); the first error is thrown with the later ones attached. */
  clear(): void {
    const errors: unknown[] = [];
    for (const block of Array.from(this.#blocks.values())) try { this.#drop(block); } catch (error) { errors.push(error); }
    if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_CLEAR_FAILED');
  }
  /** 3B S4: a clear() inside a pinned frame. Every store leaves the class at once, unchanged in the store set: the page
   * pool retires each now and drops it from its set at the last unpin. */
  detach(): Block[] {
    const blocks = Array.from(this.#blocks.values());
    for (const block of blocks) this.#available.delete(block.address);
    this.#blocks.clear();
    this.#deferred.clear();
    this.#reserve = undefined;
    return blocks;
  }

  census() {
    let liveSlots = 0, capacity = 0;
    const stores = Array.from(this.#blocks.values(), block => {
      liveSlots += block.live;
      capacity += block.capacity;
      return { address: block.address, capacity: block.capacity, liveSlots: block.live };
    });
    return { slotBytes: this.width, stores, liveSlots, capacity,
      occupancy: capacity === 0 ? 0 : liveSlots / capacity };
  }
}

export class SlabPool {
  readonly #version = new BackingVersion();
  /** S2 (S1 review, open question 1): while pinned, the slab set does not change. Growth takes a counted dedicated
   * fallback; a drop (a release or a trim) waits until the last unpin. */
  #pins = 0;
  #settleDue = false;
  readonly #pinHooks: SizeClassPin = { pinned: () => this.#pins > 0, deferred: () => { this.#settleDue = true; } };
  /** 3B S3a: one set of size classes per partition. The owner ledger uses one partition per backing line, so a slab is
   * only ever shown on one line (a store shown on two lines at once would be classified 'unclassified'). The cap, the
   * version and the pin are pool-wide; each partition keeps its own empty reserve per width (a reserve shared across
   * partitions would drop and re-add a slab on every alternation between two lines). Partition 0 always exists. */
  readonly #partitions: SizeClass[][] = [];
  readonly #classes = this.#classesOf(0);
  #classesOf(partition: number): SizeClass[] {
    let classes = this.#partitions[partition];
    if (classes === undefined) {
      classes = SIZES.map(width => new SizeClass(width, this.#version, true, this.#pinHooks));
      this.#partitions[partition] = classes;
    }
    return classes;
  }
  *#allClasses(): IterableIterator<SizeClass> { for (const classes of this.#partitions) if (classes !== undefined) yield* classes; }
  readonly #fallbacks = new Set<Block>();
  #fallbackCount = 0;
  #capFallbackCount = 0;
  #pinnedFallbackCount = 0;
  #trimDue = false;
  #closed = false;

  get closed(): boolean { return this.#closed; }
  pin(): void { this.#pins++; }
  unpin(): void {
    if (this.#pins === 0) throw Error('SLAB_POOL_PIN');
    if (--this.#pins !== 0) return;
    // The common frame defers nothing: then the exit costs one check.
    if (!this.#settleDue && !this.#trimDue) return;
    // the pin is already released above. Every class settles in its own attempt; a class whose
    // settle failed keeps its deferred stores and the pool stays due, so the next unpin retries; the trim runs either way.
    const errors: unknown[] = [];
    if (this.#settleDue) {
      this.#settleDue = false;
      for (const group of this.#allClasses()) try { group.settle(); } catch (error) { errors.push(error); }
      for (const group of this.#allClasses()) if (group.settlePending) this.#settleDue = true;
    }
    if (this.#trimDue) { this.#trimDue = false; try { this.dropEmptySlabs(); } catch (error) { errors.push(error); this.#trimDue = true; } }
    if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_SETTLE_FAILED');
  }

  get memoryBackingVersion(): number { return this.#version.value; }
  *privateMemoryBuffers(): IterableIterator<Buffer> {
    for (const group of this.#allClasses()) yield* group.buffers();
  }
  /** partition: 0 to 15 (the owner ledger passes its backing line's index). */
  allocate(length: number, partition = 0): SlabSlot {
    if (this.#closed) throw Error('FACTS_CLOSED');
    if (!Number.isSafeInteger(length) || length < 0) throw RangeError('SLAB_SLOT_SIZE');
    if (!Number.isSafeInteger(partition) || partition < 0 || partition > 15) throw RangeError('SLAB_PARTITION');
    const small = length <= SIZES[SIZES.length - 1]!;
    if (small) {
      // 0..16 need class zero. Above that, the bit length of (length-1)/16
      // rounded down gives the class index, exactly at powers of two.
      const units = Math.floor((Math.max(1, length) - 1) / SIZES[0]);
      const group = this.#classesOf(partition)[32 - Math.clz32(units)]!;
      const lease = group.take(length);
      if (lease !== undefined) return lease;
      let slabs = 0;
      for (const other of this.#allClasses()) slabs += other.count;
      if (slabs < MAX_SLABS && this.#pins === 0) return group.grow(length, SLAB_BYTES / group.width);
      return this.#fallback(length, slabs < MAX_SLABS ? 'pinned' : 'cap');
    }
    return this.#fallback(length, 'large');
  }
  #fallback(length: number, cause: 'large' | 'cap' | 'pinned'): SlabSlot {
    const block = new Block(0, length, 1, this.#returnFallback);
    const lease = block.take(length);
    this.#fallbacks.add(block);
    this.#fallbackCount++;
    if (cause === 'cap') this.#capFallbackCount++;
    else if (cause === 'pinned') this.#pinnedFallbackCount++;
    return lease;
  }
  readonly #returnFallback = (block: Block): void => {
    this.#fallbacks.delete(block);
    block.retire();
  };
  /** Explicit trim for a forced drop. Live slots keep their original addresses. */
  dropEmptySlabs(): void {
    if (this.#pins !== 0) { this.#trimDue = true; return; }
    for (const group of this.#allClasses()) group.dropReserve();
  }
  census() {
    // One row per width, summed over the partitions (stores in partition order, then address order).
    const classes = this.#classes.map((group, i) => {
      const rows = this.#partitions.filter(p => p !== undefined).map(p => p[i]!.census());
      if (rows.length === 1) return rows[0]!;
      let liveSlots = 0, capacity = 0;
      const stores = rows.flatMap(row => { liveSlots += row.liveSlots; capacity += row.capacity; return row.stores; });
      return { slotBytes: group.width, stores, liveSlots, capacity, occupancy: capacity === 0 ? 0 : liveSlots / capacity };
    });
    let partitions = 0;
    for (const p of this.#partitions) if (p !== undefined && p.some(group => group.count !== 0)) partitions++;
    let slabs = 0, reserveBytes = 0, liveSlotBytes = 0, liveFallbackBytes = 0;
    for (const group of classes) {
      slabs += group.stores.length;
      liveSlotBytes += group.liveSlots * group.slotBytes;
      for (const store of group.stores) if (store.liveSlots === 0) reserveBytes += SLAB_BYTES;
    }
    for (const block of this.#fallbacks) liveFallbackBytes += block.bytes.length;
    const slabBytes = slabs * SLAB_BYTES;
    return { classes, partitions, slabs, slabBytes, reserveBytes, liveSlotBytes,
      occupancy: slabBytes === 0 ? 0 : liveSlotBytes / slabBytes,
      fallbackCount: this.#fallbackCount, capFallbackCount: this.#capFallbackCount,
      pinnedFallbackCount: this.#pinnedFallbackCount,
      liveFallbacks: this.#fallbacks.size, liveFallbackBytes };
  }
  /** every class and every fallback gets its own attempt; a store that could not be dropped stays
   * in the pool, so a repeated close retries it. The first error is thrown with the later ones attached. */
  close(): void {
    this.#closed = true;
    const errors: unknown[] = [];
    for (const group of this.#allClasses()) try { group.clear(); } catch (error) { errors.push(error); }
    for (const block of Array.from(this.#fallbacks)) try { block.retire(); this.#fallbacks.delete(block); } catch (error) { errors.push(error); }
    if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_CLOSE_FAILED');
  }
}

/** 3B S4: the page-chunk pin (S2 report: page pools need the stable-frame pin the scratch pool got). A ledger's stable
 * read frame (OwnerMemoryLedger.withStableBacking) pins every page pool while it runs, after its entry capture and until
 * its exit check has run. Page pools belong to index instances, and some index classes have no ledger
 * (CompactOrderIndex), so the pin is the depth of stable frames on the stack: process-wide, like the backing epoch.
 * Frames are synchronous, so a page change during one happens inside it. While pinned, growth takes a counted 4 KiB
 * fallback page and adds no chunk; a chunk or fallback page that empties, and the stores of a clear() or close(), leave
 * the store set only at the last unpin. A pinned page pool in another owner only costs a fallback page. */
let pagePins = 0;
const pageSettles = new Set<PageChunkPool>();
const SETTLE: unique symbol = Symbol('page pool settle');
export function pinPageChunks(): void { pagePins++; }
/** the pin is released first, then every waiting pool settles in its own attempt (one pool's failure,
 * an observer that throws included, never stops another's drops). A pool with work left after a failure stays waiting,
 * so the next last unpin retries it. The first error is thrown with the later ones attached. */
export function unpinPageChunks(): void {
  if (pagePins === 0) throw Error('SLAB_POOL_PIN');
  if (--pagePins !== 0 || pageSettles.size === 0) return;
  const pools = Array.from(pageSettles);
  pageSettles.clear();
  const errors: unknown[] = [];
  for (const pool of pools) try { pool[SETTLE](); } catch (error) { errors.push(error); }
  if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_SETTLE_FAILED');
}
export function pageChunksPinned(): boolean { return pagePins !== 0; }

/** 3B S4: a page pool's version also tells its index, which moves its own version (and any registration-owned
 * counter) with every change of the store set. */
class ObservedVersion extends BackingVersion {
  readonly #after: (() => void) | undefined;
  constructor(after?: () => void) { super(); this.#after = after; }
  override bump(): void { super.bump(); this.#after?.(); }
}

export class PageChunkPool {
  readonly #version: BackingVersion;
  readonly #pages: SizeClass;
  #nextPages = 1;
  #closed = false;
  /** S4: pages taken while pinned, one dedicated 4 KiB store each, live as long as their page (in creation order). */
  readonly #fallbacks = new Set<Block>();
  /** S4: emptied fallback pages whose drop waits for the last unpin (they stay in #fallbacks until then). */
  readonly #deferredFallbacks = new Set<Block>();
  /** S4: the stores of a clear() or close() inside a frame, retired at once, dropped from the set at the last unpin. */
  readonly #retiring = new Set<Block>();
  #pinnedFallbackCount = 0;

  /** changed (S4): called after every change of the store set (a chunk or fallback page added or dropped). */
  constructor(changed?: () => void) {
    this.#version = new ObservedVersion(changed);
    this.#pages = new SizeClass(PAGE_BYTES, this.#version, false,
      { pinned: () => pagePins !== 0, deferred: () => { pageSettles.add(this); } });
  }
  get memoryBackingVersion(): number { return this.#version.value; }
  /** Whole stores: retiring stores first, then chunks, then fallback pages. A pinned clear moves chunks and fallbacks,
   * in that order, to the end of the retiring stores, so the order is unchanged while the version is. */
  *privateMemoryBuffers(): IterableIterator<Buffer> {
    for (const block of this.#retiring) yield block.bytes;
    yield* this.#pages.buffers();
    for (const block of this.#fallbacks) yield block.bytes;
  }
  /** S4: the whole stores holding these page views, in store order. */
  *storesOf(views: Iterable<Uint8Array>): IterableIterator<Buffer> {
    const wanted = new Set<ArrayBufferLike>();
    for (const view of views) wanted.add(view.buffer);
    for (const store of this.privateMemoryBuffers()) if (wanted.has(store.buffer)) yield store;
  }
  get allocatedBytes(): number {
    let bytes = 0;
    for (const store of this.privateMemoryBuffers()) bytes += store.length;
    return bytes;
  }
  /** AT-M43 fix: hold slots for at least pages pages, grown on the usual 1, 4, 16, 16... schedule; the reservation is set
   * once its slots are held, only rises until clear(), and keeps every chunk while it is held. A caller that reserves the
   * most pages it can hold gets a store set that follows its entry count, not its page layout. Not inside a pinned frame
   * (growth there takes a fallback page, as before). */
  reserve(pages: number): void {
    if (this.#closed || pagePins !== 0 || pages <= this.#pages.floor) return;
    while (this.#pages.capacitySlots < pages) { this.#pages.addEmpty(this.#nextPages); this.#nextPages = Math.min(16, this.#nextPages * 4); }
    this.#pages.floor = pages;
  }
  allocate(): SlabSlot { return this.tryAllocate(Infinity)!; }
  get hasFreeSlot(): boolean { return this.#pages.hasFreeSlot; }
  /** A free slot costs no new backing. Otherwise include the entire new chunk in the caller's growth budget. */
  tryAllocate(maxNewPages: number): SlabSlot | undefined {
    if (this.#closed) throw Error('FACTS_CLOSED');
    const lease = this.#pages.take(PAGE_BYTES);
    if (lease !== undefined) return lease;
    if (maxNewPages < 1) return undefined;
    if (pagePins !== 0) return this.#fallback();
    const first = this.#pages.grow(PAGE_BYTES, Math.min(this.#nextPages, maxNewPages));
    this.#nextPages = Math.min(16, this.#nextPages * 4);
    return first;
  }
  #fallback(): SlabSlot {
    const block = new Block(0, PAGE_BYTES, 1, this.#returnFallback);
    const lease = block.take(PAGE_BYTES);
    this.#fallbacks.add(block);
    this.#pinnedFallbackCount++;
    // committed above; a failing observer releases the page the caller never receives.
    try { this.#version.bump(); }
    catch (error) {
      const cleanup: unknown[] = [];
      try { lease.release(); } catch (failure) { cleanup.push(failure); }
      throwWithCleanup(error, cleanup, 'SLAB_POOL_GROW_FAILED');
    }
    return lease;
  }
  readonly #returnFallback = (block: Block): void => {
    if (pagePins !== 0) { this.#deferredFallbacks.add(block); pageSettles.add(this); return; }
    this.#dropFallback(block);
  };
  #dropFallback(block: Block): void {
    block.retire();
    this.#fallbacks.delete(block);
    this.#version.bump();
  }
  census() {
    const group = this.#pages.census();
    let fallbackBytes = 0, liveFallbacks = 0, pendingDropBytes = 0;
    for (const block of this.#fallbacks) { fallbackBytes += block.bytes.length; if (block.live !== 0) liveFallbacks++; }
    for (const block of this.#retiring) pendingDropBytes += block.bytes.length;
    const chunkBytes = group.capacity * PAGE_BYTES;
    return { ...group, chunks: group.stores.length, chunkBytes, pinnedFallbackCount: this.#pinnedFallbackCount,
      liveFallbacks, fallbackBytes, pendingDropBytes, allocatedBytes: chunkBytes + fallbackBytes + pendingDropBytes };
  }
  /** Every page is released. S4 (S1 review, open question 2): a cleared index is empty again, so its next chunk is one
   * page; a chunk that empties through releases keeps the growth sequence. Inside a pinned frame every page is retired
   * now (a kept view is refused, and poisoned in the test build) and the stores leave the set at the last unpin. */
  clear(): void {
    this.#nextPages = 1;
    this.#pages.floor = 0;
    if (pagePins === 0) {
      // every store leaves the set (each drop committed before its observer is told), whatever an
      // observer throws; the first error is thrown with the later ones attached.
      const errors: unknown[] = [];
      try { this.#pages.clear(); } catch (error) { errors.push(error); }
      for (const block of Array.from(this.#fallbacks)) {
        try { this.#dropFallback(block); this.#deferredFallbacks.delete(block); }
        catch (error) { errors.push(error); }
      }
      if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_CLEAR_FAILED');
      return;
    }
    const retiring = [...this.#pages.detach(), ...this.#fallbacks];
    for (const block of retiring) this.#retiring.add(block);
    this.#fallbacks.clear();
    this.#deferredFallbacks.clear();
    pageSettles.add(this);
    for (const block of retiring) block.retire();
  }
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.clear();
  }
  /** S4: at the last unpin, the drops that waited. chunks, fallback pages and retiring stores each
   * get their own attempt, store by store; whatever could not leave the set stays waiting and the pool waits for the
   * next last unpin. The first error is thrown with the later ones attached. */
  [SETTLE](): void {
    const errors: unknown[] = [];
    try { this.#pages.settle(); } catch (error) { errors.push(error); }
    for (const block of Array.from(this.#deferredFallbacks)) {
      try {
        if (this.#fallbacks.has(block) && block.live === 0) this.#dropFallback(block);
        this.#deferredFallbacks.delete(block);
      } catch (error) { errors.push(error); if (!this.#fallbacks.has(block)) this.#deferredFallbacks.delete(block); }
    }
    for (const block of Array.from(this.#retiring)) {
      try { this.#retiring.delete(block); this.#version.bump(); } catch (error) { errors.push(error); }
    }
    if (this.#pages.settlePending || this.#deferredFallbacks.size !== 0) pageSettles.add(this);
    if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SLAB_POOL_SETTLE_FAILED');
  }
}
