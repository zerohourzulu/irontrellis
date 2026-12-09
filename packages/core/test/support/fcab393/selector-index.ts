// Test support (MEM-01 3B commit 8, F1 model tests of the resident tier): the fcab393 source of packages/core/src/selector-index.ts, vendored
// unchanged except that imports outside this folder point at the current src. It is the head class the resident-tier
// model tests run against. Do not edit; regenerate with git show fcab393:packages/core/src/selector-index.ts.
/** Secondary selectors: 16 SHA-256 bytes + uint32 row, in 4KiB pages.
 * Neighbor redistribution keeps non-root pages at least 2/3 full.
 * Hash collisions use the authenticated full-key comparator. No key population cache.
 */
import { moveBackingEpoch } from '../../../src/backing-version.ts'; // MEM-01 Stage 2C
import {dedicatedBuffer} from './staging-buffer.ts';
import type { BackingVersion } from '../../../src/backing-version.ts';
import {createHash} from 'node:crypto';
import type {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
const PAGE=4096,WIDTH=20,CAP=204,MIN=136;
type Page={bytes:Buffer;count:number};
export class SelectorIndex {
readonly selectorHash: (key:Buffer)=>Buffer;
readonly ledger: OwnerMemoryLedger | undefined;

 #pages:Page[]=[];size=0;#backingVersion=0;get memoryBackingVersion(){return this.#backingVersion;}
 /** AMEND-S1 item 1: an optional registration-owned counter (DESIGN-02 s2.3 form 1), moved with this structure's own. */
 readonly #shared:BackingVersion|undefined;
 #moved(){this.#backingVersion++;moveBackingEpoch();this.#shared?.bump();}
 
 
 
constructor( selectorHash:(key:Buffer)=>Buffer=key=>createHash('sha256').update(key).digest().subarray(0,16), ledger?:OwnerMemoryLedger,shared?:BackingVersion){this.selectorHash=selectorHash;this.ledger=ledger;this.#shared=shared;}
 #hash(key:Buffer){const h=this.selectorHash(key);if(!Buffer.isBuffer(h)||h.length!==16)throw Error('SELECTOR_HASH_WIDTH');return h;}
 #row(p:Page,n:number){return p.bytes.readUInt32LE(n*WIDTH+16);}
 #compare(p:Page,n:number,h:Buffer,key:Buffer,full:(row:number,key:Buffer)=>number){return Buffer.compare(p.bytes.subarray(n*WIDTH,n*WIDTH+16),h)||full(this.#row(p,n),key);}
 #locate(h:Buffer,key:Buffer,full:(row:number,key:Buffer)=>number){
  if(!this.#pages.length)return{page:0,at:0,equal:false};
  let lo=0,hi=this.#pages.length;
  while(lo<hi){const mid=(lo+hi)>>>1,p=this.#pages[mid]!;if(this.#compare(p,p.count-1,h,key,full)<0)lo=mid+1;else hi=mid;}
  const page=Math.min(lo,this.#pages.length-1),p=this.#pages[page]!;lo=0;hi=p.count;
  while(lo<hi){const mid=(lo+hi)>>>1;if(this.#compare(p,mid,h,key,full)<0)lo=mid+1;else hi=mid;}
  return{page,at:lo,equal:lo<p.count&&this.#compare(p,lo,h,key,full)===0};
 }
 find(key:Buffer,full:(row:number,key:Buffer)=>number){const a=this.#locate(this.#hash(key),key,full);return a.equal?this.#row(this.#pages[a.page]!,a.at):undefined;}
 #redistribute(start:number,count:number,insert?:{at:number;hash:Buffer;row:number}){
  const pages=this.#pages.slice(start,start+count),old=pages.reduce((n,p)=>n+p.count,0),total=old+(insert?1:0);
  const scratch=dedicatedBuffer(total*WIDTH),replacement:Page[]=[];const operation=()=>{let offset=0;
  for(const p of pages){p.bytes.copy(scratch,offset,0,p.count*WIDTH);offset+=p.count*WIDTH;}
  if(insert){scratch.copy(scratch,(insert.at+1)*WIDTH,insert.at*WIDTH,old*WIDTH);insert.hash.copy(scratch,insert.at*WIDTH);scratch.writeUInt32LE(insert.row,insert.at*WIDTH+16);}
  const n=Math.ceil(total/CAP);let at=0;
  for(let i=0;i<n;i++){const len=Math.floor(total/n)+(i<total%n?1:0),bytes=dedicatedBuffer(PAGE);scratch.copy(bytes,0,at*WIDTH,(at+len)*WIDTH);at+=len;replacement.push({bytes,count:len});}
  this.ledger?.sample();
  this.#pages.splice(start,count,...replacement);this.#moved();};
  if(this.ledger)this.ledger.withScratch('',[scratch],()=>this.ledger!.withProvider(()=>replacement.map(p=>p.bytes),operation,'tables'), 'tables');else operation();
 }
 insert(key:Buffer,row:number,full:(row:number,key:Buffer)=>number){
  if(!Number.isSafeInteger(row)||row<0||row>0xffffffff)throw Error('SELECTOR_ROW_RANGE');
  const h=this.#hash(key),a=this.#locate(h,key,full);if(a.equal)throw Error('DUPLICATE_SELECTOR_KEY');
  if(!this.#pages.length){this.#pages.push({bytes:dedicatedBuffer(PAGE),count:0});this.#moved();}
  const p=this.#pages[a.page]!;
  if(p.count<CAP){p.bytes.copy(p.bytes,(a.at+1)*WIDTH,a.at*WIDTH,p.count*WIDTH);h.copy(p.bytes,a.at*WIDTH);p.bytes.writeUInt32LE(row,a.at*WIDTH+16);p.count++;}
  else{const start=a.page===0?0:a.page-1,count=Math.min(2,this.#pages.length),at=a.at+(start<a.page?this.#pages[start]!.count:0);this.#redistribute(start,count,{at,hash:h,row});}
  this.size++;
 }
 delete(key:Buffer,full:(row:number,key:Buffer)=>number){
  const a=this.#locate(this.#hash(key),key,full);if(!a.equal)return undefined;
  const p=this.#pages[a.page]!,row=this.#row(p,a.at);p.bytes.copy(p.bytes,a.at*WIDTH,(a.at+1)*WIDTH,p.count*WIDTH);p.count--;this.size--;
  if(p.count<MIN){const count=Math.min(3,this.#pages.length),start=Math.max(0,Math.min(a.page-1,this.#pages.length-count));this.#redistribute(start,count);}
  return row;
 }
 get allocatedBytes(){return this.#pages.length*PAGE;}
 *privateMemoryBuffers(){for(const p of this.#pages)yield p.bytes;}
 metrics(){return{size:this.size,pages:this.#pages.length,minimumOccupancy:this.#pages.length?this.#pages.reduce((n,p)=>Math.min(n,p.count),CAP):0,allocatedBytes:this.allocatedBytes};}
 clear(){this.#pages=[];this.size=0;this.#moved();}
}