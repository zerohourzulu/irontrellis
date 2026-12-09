// Test support (MEM-01 3B commit 8, F1 model tests of the resident tier): the fcab393 source of packages/core/src/s1/compact-order-index.ts, vendored
// unchanged except that imports outside this folder point at the current src. It is the head class the resident-tier
// model tests run against. Do not edit; regenerate with git show fcab393:packages/core/src/s1/compact-order-index.ts.
/** 4 KiB leaf pages, 24-byte UTF-8 prefixes and 4-byte row numbers.
 * Full prefix collisions are resolved by the store's authenticated comparator.
 * The page directory is per-page, never a list of full record keys.
 */
import {dedicatedBuffer} from '../staging-buffer.ts';
const PAGE_BYTES = 4096;
type Page = { bytes: Buffer; count: number };
export class CompactOrderIndex {
readonly prefixBytes: number;

  readonly entryBytes:number; readonly capacity:number; readonly minimum:number;
  
 
constructor( prefixBytes=24){this.prefixBytes=prefixBytes;
    if(!Number.isSafeInteger(prefixBytes)||prefixBytes<1||prefixBytes>24)throw new Error("INDEX_PREFIX_WIDTH");
    this.entryBytes=prefixBytes+4;this.capacity=Math.floor(PAGE_BYTES/this.entryBytes);this.minimum=Math.floor(this.capacity/2);
  }
  #pages: Page[] = [];
  size = 0;
  #backingVersion=0;
  get memoryBackingVersion(){return this.#backingVersion;}
  get allocatedBytes(): number { return this.#pages.length * PAGE_BYTES; }
  #prefix(key: Uint8Array): Buffer {
    const prefix = Buffer.alloc(this.prefixBytes);
    prefix.set(key.subarray(0, this.prefixBytes)); return prefix;
  }
  #row(page: Page, at: number): number { return page.bytes.readUInt32LE(at * this.entryBytes + this.prefixBytes); }
  #compare(page: Page, at: number, prefix: Buffer, key: Buffer, full: (row: number, key: Buffer) => number): number {
    const p = Buffer.compare(page.bytes.subarray(at * this.entryBytes, at * this.entryBytes + this.prefixBytes), prefix);
    return p || full(this.#row(page, at), key);
  }
  #locate(key: Buffer, full: (row: number, key: Buffer) => number): { page: number; at: number; equal: boolean } {
    if (this.#pages.length === 0) return { page: 0, at: 0, equal: false };
    const prefix = this.#prefix(key);
    let low = 0, high = this.#pages.length;
    while (low < high) {
      const mid = (low + high) >>> 1, page = this.#pages[mid]!;
      if (this.#compare(page, page.count - 1, prefix, key, full) < 0) low = mid + 1;
      else high = mid;
    }
    const index = Math.min(low, this.#pages.length - 1), page = this.#pages[index]!;
    low = 0; high = page.count;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (this.#compare(page, mid, prefix, key, full) < 0) low = mid + 1; else high = mid;
    }
    return { page: index, at: low, equal: low < page.count && this.#compare(page, low, prefix, key, full) === 0 };
  }
  find(key: Buffer, full: (row: number, key: Buffer) => number): number | undefined {
    const at = this.#locate(key, full);
    return at.equal ? this.#row(this.#pages[at.page]!, at.at) : undefined;
  }
  /** Count only; no key/row population copy. Page-count scan is explicit, not an AVL rank promise. */
  rank(key:Buffer,full:(row:number,key:Buffer)=>number):number {
    const at=this.#locate(key,full);let rank=at.at;for(let p=0;p<at.page;p++)rank+=this.#pages[p]!.count;return rank;
  }
  insert(key: Buffer, row: number, full: (row: number, key: Buffer) => number): void {
    let at = this.#locate(key, full);
    if (at.equal) throw new Error('DUPLICATE_COMPACT_INDEX_KEY');
    if (this.#pages.length === 0) {this.#pages.push({ bytes: dedicatedBuffer(PAGE_BYTES), count: 0 });(this.#backingVersion++,moveBackingEpoch());}
    let page = this.#pages[at.page]!;
    if (page.count === this.capacity) {
      const right = { bytes: dedicatedBuffer(PAGE_BYTES), count: page.count - this.minimum };
      page.bytes.copy(right.bytes, 0, this.minimum * this.entryBytes, page.count * this.entryBytes);
      page.count = this.minimum;
      this.#pages.splice(at.page + 1, 0, right);(this.#backingVersion++,moveBackingEpoch());
      if (at.at >= this.minimum) { at = { ...at, page: at.page + 1, at: at.at - this.minimum }; page = right; }
    }
    page.bytes.copy(page.bytes, (at.at + 1) * this.entryBytes, at.at * this.entryBytes, page.count * this.entryBytes);
    this.#prefix(key).copy(page.bytes, at.at * this.entryBytes);
    page.bytes.writeUInt32LE(row, at.at * this.entryBytes + this.prefixBytes);
    page.count += 1; this.size += 1;
  }
  delete(key: Buffer, full: (row: number, key: Buffer) => number): number | undefined {
    const at = this.#locate(key, full);
    if (!at.equal) return undefined;
    const page = this.#pages[at.page]!, row = this.#row(page, at.at);
    page.bytes.copy(page.bytes, at.at * this.entryBytes, (at.at + 1) * this.entryBytes, page.count * this.entryBytes);
    page.count -= 1; this.size -= 1;
    if (page.count === 0) {this.#pages.splice(at.page, 1);(this.#backingVersion++,moveBackingEpoch());}
    else if (page.count < this.minimum && this.#pages.length > 1) {
      const leftIndex = at.page === 0 ? 0 : at.page - 1;
      const left = this.#pages[leftIndex]!, right = this.#pages[leftIndex + 1]!;
      if (left.count + right.count <= this.capacity) {
        right.bytes.copy(left.bytes, left.count * this.entryBytes, 0, right.count * this.entryBytes);
        left.count += right.count; this.#pages.splice(leftIndex + 1, 1);(this.#backingVersion++,moveBackingEpoch());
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
  /** Borrowed range cursor; caller owns revision/lifetime validation. No key population copy. */
  *rowsFrom(key:Buffer,full:(row:number,key:Buffer)=>number,inclusive=false):Generator<number>{
    const at=this.#locate(key,full);
    for(let p=at.page;p<this.#pages.length;p++){
      const page=this.#pages[p]!;const start=p===at.page?at.at+(at.equal&&!inclusive?1:0):0;
      for(let i=start;i<page.count;i++)yield this.#row(page,i);
    }
  }
  *rows(): Generator<number> {
    for (const page of this.#pages) for (let at = 0; at < page.count; at += 1) yield this.#row(page, at);
  }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{for(const page of this.#pages)yield page.bytes;}
  clear(): void { (this.#backingVersion++,moveBackingEpoch());this.#pages = []; this.size = 0; }
}import { moveBackingEpoch } from '../../../../src/backing-version.ts'; // MEM-01 Stage 2C