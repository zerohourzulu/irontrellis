/** Authenticated descriptor pages. Only one SHA-256 per 64 rows is resident.
 * A page is checked before every read/mutation; no descriptor population cache.
 */
import { moveBackingEpoch } from './backing-version.ts'; // MEM-01 Stage 2C
import {dedicatedBuffer} from './staging-buffer.ts';
import {PageChunkPool} from './slab-pool.ts';
import type { BackingVersion } from './backing-version.ts';
import {createHash} from 'node:crypto';
import {WorkFile,RecordStoreError} from './s1/work-file.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import type {LogicalRow} from './packed-logical-rows.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
const PAGE=4096,ROWS=64,WIDTH=64,HASHES=128;
const digest=(bytes:Buffer)=>createHash('sha256').update(bytes).digest('hex');
export class PagedLogicalRows {
 readonly file:WorkFile;
 #scratch:Buffer|undefined;#busy=false;#backingVersion=0;get memoryBackingVersion(){return this.#backingVersion;}
 /** AMEND-S1 item 1: an optional registration-owned counter (DESIGN-02 s2.3 form 1), moved with this structure's own. */
 readonly #shared:BackingVersion|undefined;
 #moved(){this.#backingVersion++;moveBackingEpoch();this.#shared?.bump();}
 /** 3B S4 (3B note 01 §2.2, §2.4, §2.5): the page-hash pages (#hashes, 128 hashes of 32 bytes each) are pages of this
  * instance's P chunks (1, then 4, then 16 pages, then 16). The provider yields whole chunks; a chunk add or drop moves
  * this structure's version, and the registration-owned counter, through the pool. The read buffer stays dedicated. */
 readonly #pool=new PageChunkPool(()=>this.#moved());
 #hashes:Buffer[]=[];#length=0;#active=0;#closed=false;
 /** 3A item 5 (review 3A-01): on a stage-3A ledger a failed first dependency update closes the file this constructor
  * created (its registration retires); the error stays primary. Other ledgers: unchanged (ruling D7). */
 constructor(tempParent:string,ledger:OwnerMemoryLedger,shared?:BackingVersion){this.#shared=shared;this.file=new WorkFile({tempParent,memoryLedger:ledger,paged:{pageBytes:PAGE,anchor:page=>this.#hash(page),dedicatedAnchors:true}});
  if(ledger?.stage3A===true){try{this.file.setDependencyLiveBytes(0);}catch(error){const cleanup:unknown[]=[];try{this.file.close();}catch(e){cleanup.push(e);}throwWithCleanup(error,cleanup,'PAGED_ROWS_CONSTRUCTION_FAILED');}return;}
  this.file.setDependencyLiveBytes(0);}
 get length(){return this.#length;}
 get activeCount(){return this.#active;}
 /** 3B S4: whole chunks and fallback pages (D40-S4-1), plus the read buffer. */
 get allocatedBytes(){return this.#pool.allocatedBytes+(this.#scratch?.byteLength??0);}
 /** 3B S4: the page pool census (the oracle for allocatedBytes and the ledger figures). */
 pageCensus(){return this.#pool.census();}
 #open(){if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');}
 #use<T>(operation:()=>T):T{this.#open();if(this.#busy)throw new RecordStoreError('FACTS_UNAVAILABLE');this.#busy=true;try{return operation();}finally{this.#busy=false;}}
 #buffer(){if(!this.#scratch){this.#scratch=dedicatedBuffer(PAGE);this.#moved();}return this.#scratch;}
 #hash(page:number){const slab=this.#hashes[Math.floor(page/HASHES)];if(!slab)throw new RecordStoreError('WORK_FILE_MISMATCH');return slab.subarray((page%HASHES)*32,(page%HASHES+1)*32);}
 #page(page:number){const bytes=this.#buffer();this.file.readInto(page*PAGE,bytes);if(digest(bytes)!==this.#hash(page).toString('hex'))throw new RecordStoreError('WORK_FILE_MISMATCH');return bytes;}
 get(row:number):LogicalRow|undefined{return this.#use(()=>{
  if(!Number.isSafeInteger(row)||row<0||row>=this.#length)return undefined;
  const b=this.#page(Math.floor(row/ROWS)),at=row%ROWS*WIDTH;if(b[at+56]!==1)return undefined;
  return {offset:b.readDoubleLE(at),bytes:b.readDoubleLE(at+8),sha256:b.subarray(at+24,at+56).toString('hex'),sequence:b.readDoubleLE(at+16)};
 });}
 set(row:number,v:LogicalRow){return this.#use(()=>{
  if(!Number.isSafeInteger(row)||row<0||row>this.#length||v===null||typeof v!=='object'||Object.keys(v).join(',')!=='offset,bytes,sha256,sequence'||!Number.isSafeInteger(v.offset)||v.offset<0||!Number.isSafeInteger(v.bytes)||v.bytes<=0||!Number.isSafeInteger(v.sequence)||v.sequence<0||typeof v.sha256!=='string'||!/^[0-9a-f]{64}$/.test(v.sha256))throw new RecordStoreError('FACTS_UNAVAILABLE');
  const page=Math.floor(row/ROWS),fresh=row===this.#length&&row%ROWS===0;
  const b=fresh?this.#buffer().fill(0):this.#page(page),at=row%ROWS*WIDTH,active=b[at+56]===1;
  b.writeDoubleLE(v.offset,at);b.writeDoubleLE(v.bytes,at+8);b.writeDoubleLE(v.sequence,at+16);b.write(v.sha256,at+24,32,'hex');b[at+56]=1;
  if(fresh){if(Math.floor(page/HASHES)===this.#hashes.length){this.#hashes.push(this.#pool.allocate().view);this.#moved();}if(this.file.append(b)!==page*PAGE)throw new RecordStoreError('WORK_FILE_MISMATCH');}
  else this.file.overwrite(page*PAGE,b);
  this.#hash(page).write(digest(b),0,32,'hex');this.file.setDependencyLiveBytes(this.file.length);if(row===this.#length)this.#length++;if(!active)this.#active++;
 });}
 /** Preserve a vacant row identity while rebuilding its packet file. */
 appendVacant(){return this.#use(()=>{
  const row=this.#length;if(!Number.isSafeInteger(row+1))throw new RecordStoreError('FACTS_UNAVAILABLE');
  const page=Math.floor(row/ROWS),fresh=row%ROWS===0,b=fresh?this.#buffer().fill(0):this.#page(page),at=row%ROWS*WIDTH;
  b.fill(0,at,at+WIDTH);
  if(fresh){if(Math.floor(page/HASHES)===this.#hashes.length){this.#hashes.push(this.#pool.allocate().view);this.#moved();}if(this.file.append(b)!==page*PAGE)throw new RecordStoreError('WORK_FILE_MISMATCH');}
  else this.file.overwrite(page*PAGE,b);
  this.#hash(page).write(digest(b),0,32,'hex');this.file.setDependencyLiveBytes(this.file.length);this.#length++;return row;
 });}
 /** 3B F8: appendVacant() until length is target (stage-3A callers), each page read (a partial first page), written, hashed
  * and accounted once: the same page bytes and hashes. A failure leaves length at the end of the last page done. */
 appendVacantTo(target:number){return this.#use(()=>{
  if(!Number.isSafeInteger(target))throw new RecordStoreError('FACTS_UNAVAILABLE');
  while(this.#length<target){
   const row=this.#length,page=Math.floor(row/ROWS),fresh=row%ROWS===0,end=Math.min(target,(page+1)*ROWS),b=fresh?this.#buffer().fill(0):this.#page(page);
   b.fill(0,row%ROWS*WIDTH,(end-page*ROWS)*WIDTH);
   if(fresh){if(Math.floor(page/HASHES)===this.#hashes.length){this.#hashes.push(this.#pool.allocate().view);this.#moved();}if(this.file.append(b)!==page*PAGE)throw new RecordStoreError('WORK_FILE_MISMATCH');}
   else this.file.overwrite(page*PAGE,b);
   this.#hash(page).write(digest(b),0,32,'hex');this.file.setDependencyLiveBytes(this.file.length);this.#length=end;
  }
 });}
 delete(row:number){return this.#use(()=>{
  if(!Number.isSafeInteger(row)||row<0||row>=this.#length)return false;
  const page=Math.floor(row/ROWS),b=this.#page(page),at=row%ROWS*WIDTH;if(b[at+56]!==1)return false;
  b.fill(0,at,at+WIDTH);this.file.overwrite(page*PAGE,b);this.#hash(page).write(digest(b),0,32,'hex');this.file.setDependencyLiveBytes(this.file.length);this.#active--;return true;
 });}
 *buffers():IterableIterator<Buffer>{yield* this.#pool.privateMemoryBuffers();if(this.#scratch)yield this.#scratch;}
 metrics(){return {descriptorHighwater:this.#length,logicalActiveRows:this.#active,residentActiveRows:0,allocatedBytes:this.allocatedBytes,segments:this.#hashes.length,closed:this.#closed};}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its page file). */
 *workFiles():IterableIterator<WorkFile>{yield this.file;}
 close(){
  if(this.#closed)return;
  this.#closed=true;
  try{this.file.close();}finally{
   this.#hashes=[];
   this.#scratch=undefined;
   // Pool retirement can sample the ledger while its chunks are still live.
   this.#moved();
   this.#pool.close();
  }
 }
}
