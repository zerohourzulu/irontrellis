// Test support (3A fix M12, blind review 3A-01 finding 12): the aa004ae source of packages/core/src/paged-logical-rows.ts, vendored unchanged
// except that imports outside this folder point at the current src (types, errors, cleanup, backing-version). It is the
// independent oracle the pending-map model test runs against. Do not edit; regenerate with git show aa004ae:<path>.
/** Authenticated descriptor pages. Only one SHA-256 per 64 rows is resident.
 * A page is checked before every read/mutation; no descriptor population cache.
 */
import { moveBackingEpoch } from '../../../src/backing-version.ts'; // MEM-01 Stage 2C
import type { BackingVersion } from '../../../src/backing-version.ts';
import {createHash} from 'node:crypto';
import {WorkFile,RecordStoreError} from './s1/work-file.ts';
import type {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import type {LogicalRow} from '../../../src/packed-logical-rows.ts';
const PAGE=4096,ROWS=64,WIDTH=64,HASHES=128;
const digest=(bytes:Buffer)=>createHash('sha256').update(bytes).digest();
export class PagedLogicalRows {
 readonly file:WorkFile;
 #scratch:Buffer|undefined;#busy=false;#backingVersion=0;get memoryBackingVersion(){return this.#backingVersion;}
 /** AMEND-S1 item 1: an optional registration-owned counter (DESIGN-02 s2.3 form 1), moved with this structure's own. */
 readonly #shared:BackingVersion|undefined;
 #moved(){this.#backingVersion++;moveBackingEpoch();this.#shared?.bump();}
 #hashes:Buffer[]=[];#length=0;#active=0;#closed=false;
 constructor(tempParent:string,ledger:OwnerMemoryLedger,shared?:BackingVersion){this.#shared=shared;this.file=new WorkFile({tempParent,memoryLedger:ledger});this.file.setDependencyLiveBytes(0);}
 get length(){return this.#length;}
 get activeCount(){return this.#active;}
 get allocatedBytes(){return this.#hashes.length*PAGE+(this.#scratch?.byteLength??0);}
 #open(){if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');}
 #use<T>(operation:()=>T):T{this.#open();if(this.#busy)throw new RecordStoreError('FACTS_UNAVAILABLE');this.#busy=true;try{return operation();}finally{this.#busy=false;}}
 #buffer(){if(!this.#scratch){this.#scratch=Buffer.alloc(PAGE);this.#moved();}return this.#scratch;}
 #hash(page:number){const slab=this.#hashes[Math.floor(page/HASHES)];if(!slab)throw new RecordStoreError('WORK_FILE_MISMATCH');return slab.subarray((page%HASHES)*32,(page%HASHES+1)*32);}
 #page(page:number){const bytes=this.#buffer();this.file.readInto(page*PAGE,bytes);if(!digest(bytes).equals(this.#hash(page)))throw new RecordStoreError('WORK_FILE_MISMATCH');return bytes;}
 get(row:number):LogicalRow|undefined{return this.#use(()=>{
  if(!Number.isSafeInteger(row)||row<0||row>=this.#length)return undefined;
  const b=this.#page(Math.floor(row/ROWS)),at=row%ROWS*WIDTH;if(b[at+56]!==1)return undefined;
  return {offset:b.readDoubleLE(at),bytes:b.readDoubleLE(at+8),sha256:b.subarray(at+24,at+56).toString('hex'),sequence:b.readDoubleLE(at+16)};
 });}
 set(row:number,v:LogicalRow){return this.#use(()=>{
  if(!Number.isSafeInteger(row)||row<0||row>this.#length||v===null||typeof v!=='object'||Object.keys(v).join(',')!=='offset,bytes,sha256,sequence'||!Number.isSafeInteger(v.offset)||v.offset<0||!Number.isSafeInteger(v.bytes)||v.bytes<=0||!Number.isSafeInteger(v.sequence)||v.sequence<0||typeof v.sha256!=='string'||!/^[0-9a-f]{64}$/.test(v.sha256))throw new RecordStoreError('FACTS_UNAVAILABLE');
  const page=Math.floor(row/ROWS),fresh=row===this.#length&&row%ROWS===0;
  const b=fresh?this.#buffer().fill(0):this.#page(page),at=row%ROWS*WIDTH,active=b[at+56]===1;
  b.writeDoubleLE(v.offset,at);b.writeDoubleLE(v.bytes,at+8);b.writeDoubleLE(v.sequence,at+16);Buffer.from(v.sha256,'hex').copy(b,at+24);b[at+56]=1;
  if(fresh){if(Math.floor(page/HASHES)===this.#hashes.length){this.#hashes.push(Buffer.alloc(PAGE));this.#moved();}if(this.file.append(b)!==page*PAGE)throw new RecordStoreError('WORK_FILE_MISMATCH');}
  else this.file.overwrite(page*PAGE,b);
  digest(b).copy(this.#hash(page));this.file.setDependencyLiveBytes(this.file.length);if(row===this.#length)this.#length++;if(!active)this.#active++;
 });}
 /** Preserve a vacant row identity while rebuilding its packet file. */
 appendVacant(){return this.#use(()=>{
  const row=this.#length;if(!Number.isSafeInteger(row+1))throw new RecordStoreError('FACTS_UNAVAILABLE');
  const page=Math.floor(row/ROWS),fresh=row%ROWS===0,b=fresh?this.#buffer().fill(0):this.#page(page),at=row%ROWS*WIDTH;
  b.fill(0,at,at+WIDTH);
  if(fresh){if(Math.floor(page/HASHES)===this.#hashes.length){this.#hashes.push(Buffer.alloc(PAGE));this.#moved();}if(this.file.append(b)!==page*PAGE)throw new RecordStoreError('WORK_FILE_MISMATCH');}
  else this.file.overwrite(page*PAGE,b);
  digest(b).copy(this.#hash(page));this.file.setDependencyLiveBytes(this.file.length);this.#length++;return row;
 });}
 delete(row:number){return this.#use(()=>{
  if(!Number.isSafeInteger(row)||row<0||row>=this.#length)return false;
  const page=Math.floor(row/ROWS),b=this.#page(page),at=row%ROWS*WIDTH;if(b[at+56]!==1)return false;
  b.fill(0,at,at+WIDTH);this.file.overwrite(page*PAGE,b);digest(b).copy(this.#hash(page));this.file.setDependencyLiveBytes(this.file.length);this.#active--;return true;
 });}
 *buffers():IterableIterator<Buffer>{yield* this.#hashes;if(this.#scratch)yield this.#scratch;}
 metrics(){return {descriptorHighwater:this.#length,logicalActiveRows:this.#active,residentActiveRows:0,allocatedBytes:this.allocatedBytes,segments:this.#hashes.length,closed:this.#closed};}
 close(){if(this.#closed)return;this.#closed=true;try{this.file.close();}finally{this.#hashes=[];this.#scratch=undefined;this.#moved();}}
}