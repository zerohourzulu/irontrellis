/** A bounded cache of checked bytes by row, for one record store of a stage-3A owner. Entries live in a ring of slabs, each
 * entry written whole as [row u32][length u32][bytes]; a row's address (slab x slab bytes + offset + 1; 0: no entry) is in
 * address pages of 4,096 rows (4 bytes a row). All of it is made by reserve(), which the owner calls only from a write that
 * adds rows (one slab and one address page per 4,096 rows, up to the slab budget), so a read, a hit or an admission never changes
 * the set of buffers the owner's ledger provider shows (its version moves on writes only). An entry's bytes are written
 * completely before its address is set, and a slab is reused (the oldest first) only after every address still pointing
 * into it is cleared, so no address ever shows a partly written or reused entry. A caller admits bytes only after they
 * passed its checked load, and reads an entry by copying or decoding it at once (the slabs are never shown to anyone
 * else). The slabs and address pages are the cache's memory: the budget in slabs, plus one address page per 4,096 rows the
 * owner can hold, all dropped at close. */
import {dedicatedBuffer} from '../staging-buffer.ts';

const HEADER=8,ROWS=4096;
export type RowBytesCacheCensus=Readonly<{budgetBytes:number;slabBytes:number;maxEntryBytes:number;slabs:number;addressPages:number;
  allocatedBytes:number;freeSlabs:number;entries:number;entryBytes:number;hits:number;misses:number;admitted:number;declined:number;invalidated:number;
  recycledSlabs:number;recycledEntries:number;ring:readonly number[];closed:boolean}>;
export class RowBytesCache {
 readonly budgetBytes:number;readonly slabBytes:number;readonly maxEntryBytes:number;
 readonly #maxSlabs:number;readonly #moved:()=>void;
 #slabs:Buffer[]=[];#used:number[]=[];
 /** Slab ids in use, the oldest first (the last one is being filled), and slabs never used yet. */
 #ring:number[]=[];#free:number[]=[];
 #pages:(Buffer|undefined)[]=[];#addressPages=0;
 #entries=0;#entryBytes=0;#hits=0;#misses=0;#admitted=0;#declined=0;#invalidated=0;#recycledSlabs=0;#recycledEntries=0;#closed=false;
 /** moved: called whenever the set of slabs and address pages changes (the owner's provider version). */
 constructor(budgetBytes:number,slabBytes:number,maxEntryBytes:number,moved:()=>void){
  if(!Number.isSafeInteger(budgetBytes)||budgetBytes<=0||budgetBytes>0x4000_0000||!Number.isSafeInteger(slabBytes)||slabBytes<=HEADER||
     !Number.isSafeInteger(maxEntryBytes)||maxEntryBytes<=HEADER)throw new Error('RECORD_ROW_CACHE_OPTIONS');
  this.budgetBytes=budgetBytes;this.slabBytes=Math.min(slabBytes,budgetBytes);this.#maxSlabs=Math.floor(budgetBytes/this.slabBytes);
  this.maxEntryBytes=Math.min(maxEntryBytes,this.slabBytes);this.#moved=moved;
 }
 #address(row:number):number{const page=this.#pages[Math.floor(row/ROWS)];return page===undefined?0:page.readUInt32LE((row%ROWS)*4);}
 #setAddress(row:number,address:number):void{this.#pages[Math.floor(row/ROWS)]!.writeUInt32LE(address,(row%ROWS)*4);}
 /** The entry of a row: a view of its bytes, which the caller copies or decodes before anything else runs on this cache. */
 get(row:number):Buffer|undefined{
  if(this.#closed)return undefined;
  const address=this.#address(row);if(address===0){this.#misses++;return undefined;}
  const at=address-1,slab=this.#slabs[Math.floor(at/this.slabBytes)]!,offset=at%this.slabBytes,length=slab.readUInt32LE(offset+4);
  if(slab.readUInt32LE(offset)!==row)throw new Error('RECORD_ROW_CACHE_STATE');
  this.#hits++;return slab.subarray(offset+HEADER,offset+HEADER+length);
 }
 has(row:number):boolean{return !this.#closed&&this.#address(row)!==0;}
 /** Grow on writes, in fixed segments. Every existing slab keeps its address. */
 reserve(rows:number):void{
  if(this.#closed)return;
  const pages=Math.ceil(rows/ROWS);
  const target=Math.min(pages,this.#maxSlabs);
  while(this.#slabs.length<target){
   const id=this.#slabs.length;
   this.#slabs.push(dedicatedBuffer(this.slabBytes));
   this.#used.push(0);this.#free.push(id);this.#moved();
  }
  while(this.#pages.length<pages){
   this.#pages.push(dedicatedBuffer(ROWS*4));this.#addressPages++;this.#moved();
  }
 }
 /** Holds length bytes (written by write into the slab at the given offset, every byte) as the entry of row, replacing an
  * entry it had. False: larger than an entry may be, or a row with no reserved address page (nothing held, and an old
  * entry of the row is gone). Nothing is allocated here: an unused slab is taken, else the oldest is reused, only after
  * the addresses into it are cleared. */
 admit(row:number,length:number,write:(slab:Buffer,offset:number)=>void):boolean{
  if(this.#closed)return false;
  this.invalidate(row);
  const total=HEADER+length;
  if(!Number.isSafeInteger(row)||row<0||row>0xffff_ffff||total>this.maxEntryBytes||this.#pages[Math.floor(row/ROWS)]===undefined||this.#slabs.length===0){this.#declined++;return false;}
  let id=this.#ring.at(-1);
  if(id===undefined||this.#used[id]!+total>this.slabBytes){
   if(this.#free.length!==0){id=this.#free.shift()!;this.#ring.push(id);}
   else{id=this.#ring.shift()!;this.#recycle(id);this.#ring.push(id);}
  }
  const slab=this.#slabs[id]!,offset=this.#used[id]!;
  slab.writeUInt32LE(row,offset);slab.writeUInt32LE(length,offset+4);write(slab,offset+HEADER);
  this.#used[id]=offset+total;
  this.#setAddress(row,id*this.slabBytes+offset+1);
  this.#entries++;this.#entryBytes+=total;this.#admitted++;return true;
 }
 /** Clears every address that still points into the slab, then the slab is empty. */
 #recycle(id:number):void{
  const slab=this.#slabs[id]!,used=this.#used[id]!;
  for(let offset=0;offset<used;){
   const row=slab.readUInt32LE(offset),length=slab.readUInt32LE(offset+4);
   if(this.#address(row)===id*this.slabBytes+offset+1){this.#setAddress(row,0);this.#entries--;this.#entryBytes-=HEADER+length;this.#recycledEntries++;}
   offset+=HEADER+length;
  }
  this.#used[id]=0;this.#recycledSlabs++;
 }
 /** The row's entry, if any, is gone (its bytes stay in the slab until the slab is reused, unreachable). */
 invalidate(row:number):void{
  if(this.#closed||!Number.isSafeInteger(row)||row<0)return;
  const address=this.#address(row);if(address===0)return;
  const at=address-1,length=this.#slabs[Math.floor(at/this.slabBytes)]!.readUInt32LE(at%this.slabBytes+4);
  this.#setAddress(row,0);this.#entries--;this.#entryBytes-=HEADER+length;this.#invalidated++;
 }
 /** Rows with an entry and a copy of each entry's bytes (tests and audits). */
 *entries():IterableIterator<[number,Buffer]>{
  for(let p=0;p<this.#pages.length;p++){const page=this.#pages[p];if(page===undefined)continue;
   for(let i=0;i<ROWS;i++)if(page.readUInt32LE(i*4)!==0){const row=p*ROWS+i,view=this.get(row)!;this.#hits--;const copy=dedicatedBuffer(view.length);view.copy(copy);yield [row,copy];}}
 }
 /** The slabs and address pages (the owner's provider shows them). */
 *buffers():IterableIterator<Buffer>{yield* this.#slabs;for(const page of this.#pages)if(page!==undefined)yield page;}
 get allocatedBytes():number{return this.#slabs.length*this.slabBytes+this.#addressPages*ROWS*4;}
 census():RowBytesCacheCensus{return Object.freeze({budgetBytes:this.budgetBytes,slabBytes:this.slabBytes,maxEntryBytes:this.maxEntryBytes,slabs:this.#slabs.length,addressPages:this.#addressPages,allocatedBytes:this.allocatedBytes,freeSlabs:this.#free.length,entries:this.#entries,entryBytes:this.#entryBytes,hits:this.#hits,misses:this.#misses,admitted:this.#admitted,declined:this.#declined,invalidated:this.#invalidated,recycledSlabs:this.#recycledSlabs,recycledEntries:this.#recycledEntries,ring:Object.freeze([...this.#ring]),closed:this.#closed});}
 /** Drops every entry, slab and address page. */
 close():void{
  if(this.#closed)return;this.#closed=true;const held=this.#slabs.length+this.#addressPages;
  this.#slabs=[];this.#used=[];this.#ring=[];this.#free=[];this.#pages=[];this.#addressPages=0;this.#entries=0;this.#entryBytes=0;
  if(held!==0)this.#moved();
 }
}
