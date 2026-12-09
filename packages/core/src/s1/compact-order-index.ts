/** 4 KiB leaf pages, 24-byte UTF-8 prefixes and 4-byte row numbers.
 * Full prefix collisions are resolved by the store's authenticated comparator.
 * The page directory is per-page, never a list of full record keys.
 */
import {dedicatedBuffer} from '../staging-buffer.ts';
import {PageChunkPool,type SlabSlot} from '../slab-pool.ts';
const PAGE_BYTES = 4096;
/** 3B S4: a page is one 4,096-byte page of this index's P chunks, held by its lease. holds: the suspended cursors
 * standing on this page (each reads the rest of it when it resumes). */
type Page = { lease: SlabSlot; bytes: Buffer; count: number; holds: number };
/** the cursors suspended over one page directory (the page list from one clear() to the next), and
 * whether a page they may still read lost its bytes (a private copy could not be made): they then refuse at their next
 * step instead of reading a reused slot. lists: the position of each rows() cursor of this directory in its page list,
 * which it keeps reading after a clear(). */
type Directory = { cursors: number; broken: unknown; lists: Set<{ at: number }> };
/** A page's lease once its bytes are a private copy: the page keeps no link to its retired chunk. */
const DETACHED: SlabSlot = Object.freeze({
  get view(): Buffer { throw Error('SLAB_SLOT_RELEASED'); }, generation: undefined,
  assertLive(): void { throw Error('SLAB_SLOT_RELEASED'); }, release(): void { throw Error('SLAB_SLOT_RELEASED'); },
});
const EMPTY = Buffer.alloc(0);
/** 3B slice-A follow-up 4 (operator usability): what a suspended cursor says when its pages could not be kept. */
export const CURSOR_REFUSAL = 'INDEX_CURSOR_INVALID: a page this suspended cursor still needed was released, and its private copy of that page could not be made (the allocation failed, see cause); the cursor cannot continue. Reopen the cursor (start a new enumeration) to read the index as it is now.';
export class CompactOrderIndex {
readonly prefixBytes: number;

  readonly entryBytes:number; readonly capacity:number; readonly minimum:number;
  /** Right-edge fill (a stage-3A owner's instances): an insert past the last key of a full last page starts a new last page
   * instead of splitting it at its midpoint, so ascending inserts leave full pages. Every other split keeps the midpoint. */
  readonly rightEdgeFill: boolean;
  /** AT-M43 fix (the salted logical order index): before each insert the page pool reserves 1 + floor(size / minimum)
   * pages, the most any insert order can need (every page but the last holds at least minimum entries), so the chunks
   * held follow the entry count and never the salt. */
  readonly reserveByEntries: boolean;
  
 
constructor( prefixBytes=24, options?: Readonly<{rightEdgeFill?: boolean; reserveByEntries?: boolean}>){this.prefixBytes=prefixBytes;this.rightEdgeFill=options?.rightEdgeFill===true;this.reserveByEntries=options?.reserveByEntries===true;
    if(!Number.isSafeInteger(prefixBytes)||prefixBytes<1||prefixBytes>24)throw new Error("INDEX_PREFIX_WIDTH");
    this.entryBytes=prefixBytes+4;this.capacity=Math.floor(PAGE_BYTES/this.entryBytes);this.minimum=Math.floor(this.capacity/2);
  }
  #pages: Page[] = [];
  size = 0;
  #backingVersion=0;
  /** 3B S4 (3B note 01 §2.2, §2.4, §2.5): this instance's page chunks (1, then 4, then 16 pages, then 16). The provider
   * yields whole chunks; a chunk add or drop moves this index's version through the pool (the pool's own version moves
   * the backing epoch). Page add and drop keep their own version steps, as before. */
  readonly #pool = new PageChunkPool(() => { this.#backingVersion++; });
  /** 3B S4: rows() and rowsFrom() cursors suspended at a yield. A page released while one is active keeps its bytes for
   * it in a private copy, as the page object kept them before S4 (the pool slot is poisoned in the test build and may be
   * reused). Only the pages a suspended cursor can still read are copied: the page each one stands on, and, at a clear(),
   * the pages a rows() cursor has not reached yet in the list it reads. A rowsFrom() cursor abandoned without return()
   * therefore costs one page copy, once (its page leaves the index only once), and never anything in a later directory. */
  #dir: Directory = { cursors: 0, broken: undefined, lists: new Set() };
  get memoryBackingVersion(){return this.#backingVersion;}
  /** 3B S4: whole chunks and fallback pages (D40-S4-1), not live pages x 4,096. */
  get allocatedBytes(): number { return this.#pool.allocatedBytes; }
  /** 3B S4: the live pages (the page count allocatedBytes / 4,096 gave before S4). */
  get pageCount(): number { return this.#pages.length; }
  /** The entries in each live page, in order (tests and receipts). */
  pageFill(): number[] { return this.#pages.map(page => page.count); }
  /** 3B S4: the page pool census (chunks, live pages, fallbacks): the oracle for allocatedBytes and the ledger figures. */
  pageCensus() { return this.#pool.census(); }
  #newPage(): Page { const lease = this.#pool.allocate(); return { lease, bytes: lease.view, count: 0, holds: 0 }; }
  /** a page leaving the list is read again only by a cursor standing on it (the cursors read the live list). */
  #release(page: Page): void {
    if (page.holds !== 0) this.#keepForCursors(page);
    page.lease.release();
  }
  /** a page a suspended cursor may still read gets a private copy of its bytes, and no link to its
   * lease (or, through it, to the chunk). If the copy cannot be made, the page is emptied and the directory's cursors
   * refuse at their next step (CURSOR_REFUSAL below, the copy failure as its cause); later cursors use a new directory. */
  #keepForCursors(page: Page): void {
    try { const copy = dedicatedBuffer(PAGE_BYTES); page.bytes.copy(copy); page.bytes = copy; }
    catch (error) { page.bytes = EMPTY; page.count = 0; this.#dir.broken = { error }; this.#dir = { cursors: 0, broken: undefined, lists: new Set() }; }
  }
  #step(dir: Directory): void { if (dir.broken !== undefined) throw new Error(CURSOR_REFUSAL, { cause: (dir.broken as { error: unknown }).error }); }
  /** The stored prefix is zero-padded. Compare in place so an index
   * operation never needs a second backing for the padded search key. */
  #prefixCompare(bytes:Buffer,start:number,width:number,key:Uint8Array):number {
    for(let i=0;i<width;i++){
      const difference=bytes[start+i]!-(key[i]??0);
      if(difference)return difference;
    }
    return Math.min(0,bytes.length-start-width);
  }
  #row(page: Page, at: number): number { return page.bytes.readUInt32LE(at * this.entryBytes + this.prefixBytes); }
  #compare(page: Page, at: number, key: Buffer, full: (row: number, key: Buffer) => number): number {
    const p = this.#prefixCompare(page.bytes,at*this.entryBytes,this.prefixBytes,key);
    return p || full(this.#row(page, at), key);
  }
  #locate(key: Buffer, full: (row: number, key: Buffer) => number): { page: number; at: number; equal: boolean } {
    if (this.#pages.length === 0) return { page: 0, at: 0, equal: false };
    let low = 0, high = this.#pages.length;
    while (low < high) {
      const mid = (low + high) >>> 1, page = this.#pages[mid]!;
      if (this.#compare(page, page.count - 1, key, full) < 0) low = mid + 1;
      else high = mid;
    }
    const index = Math.min(low, this.#pages.length - 1), page = this.#pages[index]!;
    low = 0; high = page.count;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (this.#compare(page, mid, key, full) < 0) low = mid + 1; else high = mid;
    }
    return { page: index, at: low, equal: low < page.count && this.#compare(page, low, key, full) === 0 };
  }
  find(key: Buffer, full: (row: number, key: Buffer) => number): number | undefined {
    const at = this.#locate(key, full);
    return at.equal ? this.#row(this.#pages[at.page]!, at.at) : undefined;
  }
  /** f17: find() with the entries next to the key's place (the comparisons of find(), nothing more): row, the key's row
   * (undefined: absent); prev and next, the rows before and after that place in the index order. rank (withRank only, a
   * count of the earlier pages' entries, no comparison): the number of entries before that place; otherwise -1. */
  locateEntry(key: Buffer, full: (row: number, key: Buffer) => number, withRank = false): { row: number | undefined; prev: number | undefined; next: number | undefined; rank: number } {
    const pages = this.#pages;
    if (pages.length === 0) return { row: undefined, prev: undefined, next: undefined, rank: withRank ? 0 : -1 };
    const at = this.#locate(key, full), page = pages[at.page]!;
    const row = at.equal ? this.#row(page, at.at) : undefined;
    const prev = at.at > 0 ? this.#row(page, at.at - 1) : at.page > 0 ? this.#row(pages[at.page - 1]!, pages[at.page - 1]!.count - 1) : undefined;
    const after = at.equal ? at.at + 1 : at.at;
    const next = after < page.count ? this.#row(page, after) : at.page + 1 < pages.length ? this.#row(pages[at.page + 1]!, 0) : undefined;
    let rank = -1;
    if (withRank) { rank = at.at; for (let p = 0; p < at.page; p++) rank += pages[p]!.count; }
    return { row, prev, next, rank };
  }
  /** Count only; no key/row population copy. Page-count scan is explicit, not an AVL rank promise. */
  rank(key:Buffer,full:(row:number,key:Buffer)=>number):number {
    const at=this.#locate(key,full);let rank=at.at;for(let p=0;p<at.page;p++)rank+=this.#pages[p]!.count;return rank;
  }
  insert(key: Buffer, row: number, full: (row: number, key: Buffer) => number): void {
    if (this.reserveByEntries) this.#pool.reserve(1 + Math.floor((this.size + 1) / this.minimum));
    let at = this.#locate(key, full);
    if (at.equal) throw new Error('DUPLICATE_COMPACT_INDEX_KEY');
    if (this.#pages.length === 0) {this.#pages.push(this.#newPage());(this.#backingVersion++,moveBackingEpoch());}
    let page = this.#pages[at.page]!;
    if (page.count === this.capacity && this.rightEdgeFill && at.page === this.#pages.length - 1 && at.at === page.count) {
      const right = this.#newPage();
      this.#pages.push(right);(this.#backingVersion++,moveBackingEpoch());
      at = { ...at, page: at.page + 1, at: 0 }; page = right;
    } else if (page.count === this.capacity) {
      const right = this.#newPage(); right.count = page.count - this.minimum;
      page.bytes.copy(right.bytes, 0, this.minimum * this.entryBytes, page.count * this.entryBytes);
      page.count = this.minimum;
      this.#pages.splice(at.page + 1, 0, right);(this.#backingVersion++,moveBackingEpoch());
      if (at.at >= this.minimum) { at = { ...at, page: at.page + 1, at: at.at - this.minimum }; page = right; }
    }
    page.bytes.copy(page.bytes, (at.at + 1) * this.entryBytes, at.at * this.entryBytes, page.count * this.entryBytes);
    const start=at.at*this.entryBytes;
    for(let i=0;i<this.prefixBytes;i++)page.bytes[start+i]=key[i]??0;
    page.bytes.writeUInt32LE(row, at.at * this.entryBytes + this.prefixBytes);
    page.count += 1; this.size += 1;
  }
  delete(key: Buffer, full: (row: number, key: Buffer) => number): number | undefined {
    const at = this.#locate(key, full);
    if (!at.equal) return undefined;
    const page = this.#pages[at.page]!, row = this.#row(page, at.at);
    page.bytes.copy(page.bytes, at.at * this.entryBytes, (at.at + 1) * this.entryBytes, page.count * this.entryBytes);
    page.count -= 1; this.size -= 1;
    if (page.count === 0) {this.#pages.splice(at.page, 1);this.#release(page);(this.#backingVersion++,moveBackingEpoch());}
    else if (page.count < this.minimum && this.#pages.length > 1) {
      const leftIndex = at.page === 0 ? 0 : at.page - 1;
      const left = this.#pages[leftIndex]!, right = this.#pages[leftIndex + 1]!;
      if (left.count + right.count <= this.capacity) {
        // The right page's entries are copied before its page is released.
        right.bytes.copy(left.bytes, left.count * this.entryBytes, 0, right.count * this.entryBytes);
        left.count += right.count; this.#pages.splice(leftIndex + 1, 1);this.#release(right);(this.#backingVersion++,moveBackingEpoch());
      } else if (page === right) {
        right.bytes.copy(right.bytes, this.entryBytes, 0, right.count * this.entryBytes);
        left.bytes.copy(right.bytes, 0, (left.count - 1) * this.entryBytes, left.count * this.entryBytes);
        left.count -= 1; right.count += 1;
      } else {
        right.bytes.copy(left.bytes, left.count * this.entryBytes, 0, this.entryBytes);
        right.bytes.copy(right.bytes, 0, this.entryBytes, right.count * this.entryBytes);
        left.count += 1; right.count -= 1;
      }
    }
    return row;
  }
  /** Borrowed range cursor; caller owns revision/lifetime validation. No key population copy. With within, the cursor ends
   * at the first row whose prefix does not start with those bytes (read from the page, not from the row). */
  *rowsFrom(key:Buffer,full:(row:number,key:Buffer)=>number,inclusive=false,within?:Uint8Array):Generator<number>{
    const at=this.#locate(key,full);
    // this cursor reads the current page list at each step, so after a clear() it continues in the
    // new directory: it moves its count there before it reads a page of it.
    let dir=this.#dir,held:Page|undefined;dir.cursors++;
    try{
    for(let p=at.page;p<this.#pages.length;p++){
      const page=this.#pages[p]!;const start=p===at.page?at.at+(at.equal&&!inclusive?1:0):0;
      held=page;page.holds++;
      for(let i=start;i<page.count;i++){if(within!==undefined&&this.#prefixCompare(page.bytes,i*this.entryBytes,within.length,within)!==0)return;yield this.#row(page,i);this.#step(dir);if(dir!==this.#dir){dir.cursors--;dir=this.#dir;dir.cursors++;}}
      page.holds--;held=undefined;
    }
    }finally{dir.cursors--;if(held!==undefined)held.holds--;}
  }
  /** start (f17): the rank of the first entry to yield (0: all). */
  *rows(start = 0): Generator<number> {
    // this cursor reads the page list it started with: it stays counted in that directory.
    const dir=this.#dir,pages=this.#pages,list={at:0};let held:Page|undefined,skip=start;
    while (skip > 0 && list.at < pages.length && skip >= pages[list.at]!.count) { skip -= pages[list.at]!.count; list.at += 1; }
    dir.cursors++;dir.lists.add(list);
    try{
    for (; list.at < pages.length; list.at += 1) {
      const page = pages[list.at]!;held=page;page.holds++;
      for (let at = skip; at < page.count; at += 1) { yield this.#row(page, at); this.#step(dir); }
      skip = 0;
      page.holds--;held=undefined;
    }
    }finally{dir.cursors--;dir.lists.delete(list);if(held!==undefined)held.holds--;}
  }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.#pool.privateMemoryBuffers();}
  /** with cursors suspended in this directory, each page one of them can still read (the page it stands on, and every
   * page from the earliest position of a rows() cursor on, since rows() keeps reading this list) keeps a private copy (or
   * the directory is marked broken when a copy cannot be made); every other page is emptied. Each drops its lease, so the
   * retired chunks are not kept alive. The pool is cleared and a new directory starts whatever happens. */
  clear(): void {
    (this.#backingVersion++,moveBackingEpoch());
    const pages=this.#pages,dir=this.#dir;
    try{
      if(dir.cursors!==0){
        let from=pages.length;for(const list of dir.lists)from=Math.min(from,list.at);
        for(let p=0;p<pages.length;p++){const page=pages[p]!;if(dir.broken===undefined&&(p>=from||page.holds!==0))this.#keepForCursors(page);else{page.bytes=EMPTY;page.count=0;}page.lease=DETACHED;}
      }
      this.#pool.clear();
    }finally{this.#pages = []; this.size = 0;if(this.#dir===dir)this.#dir={cursors:0,broken:undefined,lists:new Set()};}
  }
}import { moveBackingEpoch } from '../backing-version.ts'; // MEM-01 Stage 2C

