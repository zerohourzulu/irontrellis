/** Secondary selectors: 16 SHA-256 bytes + uint32 row, in 4KiB pages (204 entries). An instance of a stage-3A owner with
 * the default hash keeps 8 bytes of the SHA-256 instead (12-byte entries, 341 per page); a supplied hash keeps 16 bytes.
 * Neighbor redistribution keeps non-root pages at least 2/3 full.
 * Hash collisions (every equal hash) use the authenticated full-key comparator. No key population cache.
 */
import { moveBackingEpoch } from './backing-version.ts'; // MEM-01 Stage 2C
import {dedicatedBuffer,dedicatedHashResult} from './staging-buffer.ts';
import {PageChunkPool,type SlabSlot} from './slab-pool.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
import type { BackingVersion } from './backing-version.ts';
import {createHash,hash as oneShotHash} from 'node:crypto';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
const PAGE=4096;
/** 3B S4: a page is one 4,096-byte page of this index's P chunks, held by its lease. */
type Page={lease:SlabSlot;bytes:Buffer;count:number};
export class SelectorIndex {
readonly selectorHash: (key:Buffer)=>Buffer;
readonly ledger: OwnerMemoryLedger | undefined;
/** Hash bytes per entry (16, or 8 on a stage-3A owner's default-hash instance); entry width, page capacity and the
 * redistribution floor (two thirds of capacity) follow from it. */
readonly #defaultHash:boolean;
readonly hashBytes: 8 | 16; readonly #width: number; readonly #cap: number; readonly #min: number;

 #pages:Page[]=[];size=0;#backingVersion=0;get memoryBackingVersion(){return this.#backingVersion;}
 /** AMEND-S1 item 1: an optional registration-owned counter (DESIGN-02 s2.3 form 1), moved with this structure's own. */
 readonly #shared:BackingVersion|undefined;
 #moved(){this.#backingVersion++;moveBackingEpoch();this.#shared?.bump();}
 /** 3B S4 (3B note 01 §2.2, §2.4, §2.5): this instance's page chunks (1, then 4, then 16 pages, then 16). The provider
  * yields whole chunks; a chunk add or drop moves this index's version, and the registration-owned counter, through the
  * pool. Page add and drop keep their own version steps, as before. */
 readonly #pool=new PageChunkPool(()=>this.#moved());
 #newPage():Page{const lease=this.#pool.allocate();return{lease,bytes:lease.view,count:0};}
 
 
 
constructor( selectorHash?:(key:Buffer)=>Buffer, ledger?:OwnerMemoryLedger,shared?:BackingVersion,hashBytes?:8|16){
  const bytes=hashBytes??(selectorHash===undefined&&ledger?.stage3A===true?8:16);if(bytes!==8&&bytes!==16)throw Error('SELECTOR_HASH_WIDTH');
  this.hashBytes=bytes;this.#width=bytes+4;this.#cap=Math.floor(PAGE/this.#width);this.#min=Math.floor(this.#cap*2/3);
  // 3B-R16: the 8-byte default (a stage-3A owner's) is one crypto.hash call; 16 bytes keep the createHash path (D7). Both
  // results own a fresh 32-byte buffer, so the slice shares memory with nothing else; #hash's callers only compare it or
  // copy it into a page, never keep or change it.
  this.#defaultHash=selectorHash===undefined;
  this.selectorHash=selectorHash??(bytes===8?key=>dedicatedHashResult(oneShotHash('sha256',key,'buffer')).subarray(0,8):key=>dedicatedHashResult(createHash('sha256').update(key).digest()).subarray(0,bytes));this.ledger=ledger;this.#shared=shared;
  if(ledger?.stage3A)this.#digestSlot=ledger.operandSlot('selector digest',bytes);
 }
 #hash(key:Buffer){const h=this.selectorHash(key);if(!Buffer.isBuffer(h)||h.length!==this.hashBytes)throw Error('SELECTOR_HASH_WIDTH');return h;}
 readonly #digestSlot: ReturnType<OwnerMemoryLedger['operandSlot']> | undefined;
 #hashBusy = false;
 #writeHash(target: Buffer, key: Buffer): void {
   if (this.#defaultHash) {
     const hex=this.hashBytes===8 ? oneShotHash('sha256', key, 'hex') : createHash('sha256').update(key).digest('hex');
     target.write(hex, 0, this.hashBytes, 'hex');
   } else {
     const hash = this.#hash(key);
     for (let i = 0; i < hash.length; i++) target[i] = hash[i]!;
   }
 }
 #withHash<T>(key: Buffer, use: (hash: Buffer) => T): T {
   if (!this.#digestSlot) return use(this.#hash(key));
   if (this.#hashBusy) {
     // A comparator or a supplied hash may re-enter this very index.
     const nested = dedicatedBuffer(this.hashBytes);
     return this.ledger!.withScratch('', [nested], () => {
       this.#writeHash(nested, key);
       return use(nested);
     }, 'buffers');
   }
   const bytes = this.#digestSlot.reserve(this.hashBytes);
   this.#hashBusy = true;
   try {
     this.#writeHash(bytes, key);
     return use(bytes);
   } finally { this.#hashBusy = false; }
 }
 #row(p:Page,n:number){return p.bytes.readUInt32LE(n*this.#width+this.hashBytes);}
 #compare(p:Page,n:number,h:Buffer,key:Buffer,full:(row:number,key:Buffer)=>number){return Buffer.compare(p.bytes.subarray(n*this.#width,n*this.#width+this.hashBytes),h)||full(this.#row(p,n),key);}
 #locate(h:Buffer,key:Buffer,full:(row:number,key:Buffer)=>number){
  if(!this.#pages.length)return{page:0,at:0,equal:false};
  let lo=0,hi=this.#pages.length;
  while(lo<hi){const mid=(lo+hi)>>>1,p=this.#pages[mid]!;if(this.#compare(p,p.count-1,h,key,full)<0)lo=mid+1;else hi=mid;}
  const page=Math.min(lo,this.#pages.length-1),p=this.#pages[page]!;lo=0;hi=p.count;
  while(lo<hi){const mid=(lo+hi)>>>1;if(this.#compare(p,mid,h,key,full)<0)lo=mid+1;else hi=mid;}
  return{page,at:lo,equal:lo<p.count&&this.#compare(p,lo,h,key,full)===0};
 }
 find(key:Buffer,full:(row:number,key:Buffer)=>number){return this.#withHash(key,h=>{const a=this.#locate(h,key,full);return a.equal?this.#row(this.#pages[a.page]!,a.at):undefined;});}
 #redistribute(start:number,count:number,insert?:{at:number;hash:Buffer;row:number}){
  const pages=this.#pages.slice(start,start+count),old=pages.reduce((n,p)=>n+p.count,0),total=old+(insert?1:0);
  // 3B S4: the replacement pages are P pages; the old ones are released once the replacement is installed (after the
  // scratch copy), and a replacement that was never installed is released on the error path.
  const WIDTH=this.#width,scratch=dedicatedBuffer(total*WIDTH),replacement:Page[]=[];let installed=false;const operation=()=>{let offset=0;
  for(const p of pages){p.bytes.copy(scratch,offset,0,p.count*WIDTH);offset+=p.count*WIDTH;}
  if(insert){scratch.copy(scratch,(insert.at+1)*WIDTH,insert.at*WIDTH,old*WIDTH);insert.hash.copy(scratch,insert.at*WIDTH);scratch.writeUInt32LE(insert.row,insert.at*WIDTH+this.hashBytes);}
  const n=Math.ceil(total/this.#cap);let at=0;
  for(let i=0;i<n;i++){const len=Math.floor(total/n)+(i<total%n?1:0),page=this.#newPage();replacement.push(page);scratch.copy(page.bytes,0,at*WIDTH,(at+len)*WIDTH);at+=len;page.count=len;}
  this.ledger?.sample();
  // the commit point is this splice. Before it, a failure keeps the prior map and releases every
  // replacement page (run, below). From it on, the install completes whatever an observer throws: the inserted row is
  // counted, every displaced page is released (each in its own attempt), and the index version moves; then the first
  // observer error is thrown, with later ones attached, to the owner's own failure path.
  this.#pages.splice(start,count,...replacement);installed=true;if(insert)this.size++;
  const errors:unknown[]=[];for(const p of pages)try{p.lease.release();}catch(error){errors.push(error);}
  try{this.#moved();}catch(error){errors.push(error);}
  if(errors.length!==0)throwWithCleanup(errors[0],errors.slice(1),'SELECTOR_INDEX_REDISTRIBUTE_FAILED');};
  const run=()=>{try{operation();}catch(error){if(installed)throw error;const cleanup:unknown[]=[];for(const p of replacement)try{p.lease.release();}catch(e){cleanup.push(e);}if(cleanup.length!==0)throwWithCleanup(error,cleanup,'SELECTOR_INDEX_REDISTRIBUTE_FAILED');throw error;}};
  // The temporary provider shows the whole chunks that hold the replacement pages (a page is a subview).
  if(this.ledger)this.ledger.withScratch('',[scratch],()=>this.ledger!.withProvider(()=>this.#pool.storesOf(replacement.map(p=>p.bytes)),run,'tables'), 'tables');else run();
 }
 insert(key:Buffer,row:number,full:(row:number,key:Buffer)=>number){
  if(!Number.isSafeInteger(row)||row<0||row>0xffffffff)throw Error('SELECTOR_ROW_RANGE');
  this.#withHash(key,h=>this.#insert(h,key,row,full));
 }
 #insert(h:Buffer,key:Buffer,row:number,full:(row:number,key:Buffer)=>number){
  const a=this.#locate(h,key,full);if(a.equal)throw Error('DUPLICATE_SELECTOR_KEY');
  if(!this.#pages.length){this.#pages.push(this.#newPage());this.#moved();}
  const p=this.#pages[a.page]!;
  const WIDTH=this.#width;
  if(p.count<this.#cap){p.bytes.copy(p.bytes,(a.at+1)*WIDTH,a.at*WIDTH,p.count*WIDTH);h.copy(p.bytes,a.at*WIDTH);p.bytes.writeUInt32LE(row,a.at*WIDTH+this.hashBytes);p.count++;}
  else{const start=a.page===0?0:a.page-1,count=Math.min(2,this.#pages.length),at=a.at+(start<a.page?this.#pages[start]!.count:0);this.#redistribute(start,count,{at,hash:h,row});return;}
  this.size++;
 }
 delete(key:Buffer,full:(row:number,key:Buffer)=>number){
  const a=this.#withHash(key,h=>this.#locate(h,key,full));if(!a.equal)return undefined;
  const WIDTH=this.#width,p=this.#pages[a.page]!,row=this.#row(p,a.at);p.bytes.copy(p.bytes,a.at*WIDTH,(a.at+1)*WIDTH,p.count*WIDTH);p.count--;this.size--;
  if(p.count<this.#min){const count=Math.min(3,this.#pages.length),start=Math.max(0,Math.min(a.page-1,this.#pages.length-count));this.#redistribute(start,count);}
  return row;
 }
 /** 3B S4: whole chunks and fallback pages (D40-S4-1), not live pages x 4,096. */
 get allocatedBytes(){return this.#pool.allocatedBytes;}
 /** 3B S4: the live pages, and the page pool census (the oracle for allocatedBytes and the ledger figures). */
 get pageCount(){return this.#pages.length;}
 /** Entry bytes (hash and row) and entries per page. */
 get entryBytes(){return this.#width;}
 get pageCapacity(){return this.#cap;}
 /** The entries in each live page, in order (tests and receipts). */
 pageFill(){return this.#pages.map(p=>p.count);}
 pageCensus(){return this.#pool.census();}
 *privateMemoryBuffers():IterableIterator<Buffer>{yield* this.#pool.privateMemoryBuffers();}
 metrics(){return{size:this.size,pages:this.#pages.length,minimumOccupancy:this.#pages.length?this.#pages.reduce((n,p)=>Math.min(n,p.count),this.#cap):0,allocatedBytes:this.allocatedBytes};}
 clear(){this.#pool.clear();this.#pages=[];this.size=0;this.#moved();}
 close(){try{this.clear();}finally{this.#digestSlot?.close();}}
}
