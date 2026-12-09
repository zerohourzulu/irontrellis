/** The resident tier of a stage-3A index: its rows held in this process's memory, in 4 KiB pages of the index's own page
 * chunks, inside one bounded arena per owner (its ledger). A row's record is [row u32][generation u32][length u32][bytes];
 * the directory (pages of 12-byte entries by row: u32 page + 1, u16 offset, u16 length, u32 generation) says where it is. A record never
 * spans pages, and a resident page keeps its records packed from its start (a removed record's successors move down at
 * once), so its free space is its tail. The arena charges whole stores for records, directory pages, extent banks and retained read pages.
 * At pressure or the working-set limit, up to 16 resident record pages are written with one append to
 * its own spill file (a private work file, registered with the owner's seal registry like every work file) and leave
 * memory. For each spilled page the extent table keeps, in memory, its file offset, the bytes used, the spill generation
 * (unique to this index instance) and the SHA-256 of [domain, generation, page id, bytes used, the page's 4,096 bytes]. Every
 * use of a spilled record reads the whole page from the file and checks its digest first (no copy is kept): a mismatch
 * refuses with the owner's checksum code (a short read, as on the physical path, WORK_FILE_MISMATCH), then the record is
 * checked as a resident one. Completed consecutive directory pages can move to a separately sealed PAGED file. Their
 * SHA-256 anchors and read page stay in charged arena slots. A record removed from a
 * spilled page only leaves the directory; the page's extent is dead once its last record leaves, and the spill file is
 * compacted (copied, checked, under a new generation) when its dead pages reach 64 KiB and its live pages' bytes. When nothing can be
 * spilled (no resident record page of this index) or a record is larger than a page, admit() declines and the owner keeps
 * that row on its physical path (its work files and their checked reads). An arena of zero bytes (test seam) means no
 * resident tier: the owner runs its physical path, and its head comparator, for every row. */
import {PageChunkPool,type SlabSlot} from './slab-pool.ts';
import {moveBackingEpoch,type BackingVersion} from './backing-version.ts';
import {LEDGER as LEDGER_SEAMS} from '#test-seams';
import {ownSeam} from './seam-read.ts';
import {createHash} from 'node:crypto';
import {RecordStoreError,WorkFile} from './s1/work-file.ts';
import {dedicatedBuffer,dedicatedDigest} from './staging-buffer.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';

const PAGE=4096,HEADER=12,ENTRY=12,ENTRIES=Math.floor(PAGE/ENTRY),BUCKET=256,BUCKETS=PAGE/BUCKET+1,EXTENT_BANK=48,EXTENT=2*EXTENT_BANK,EXTENTS=Math.floor(PAGE/EXTENT),RUN=16;
// The usual 2*RUN resident working set retains one run after eviction.
const RECENT_PAGES=RUN;
const DOMAIN='irontrellis resident spill page 1\0';
/** Spill generations: one per resident tier instance, so a page of another index's (or an earlier instance's) file never
 * verifies here. */
let generations=0;
/** Hard ceiling per owner. The fixed portion comes from the tables line's 4 MiB segment allowance.
 * Every committed event has an append-only canonical-order entry in X. Its stamp needs 8 of the 32
 * bytes; the arena may use the other 24. Grants are rounded down to whole chunks. No deletable row,
 * speculative insertion or replacement index can increase this allowance. */
export const RESIDENT_ARENA_BYTES=32*1024*1024;
const INITIAL_BYTES=1024*1024, CHUNK_BYTES=16*PAGE;
/** The largest record a page takes (larger rows stay on the physical path). */
export const RESIDENT_RECORD_BYTES=PAGE-HEADER;

/** Process figures for the opt-in progress line (IRONTRELLIS_REPLAY_PROGRESS=1), written by a stage-3A ledger at its first
 * close: owners whose arena is live and the arena pages in use summed over them, each with its peak since the previous
 * line; the spill runs, spilled-page reads and spill compactions since the previous line. Diagnostic only: no result,
 * report or decision reads them. */
const readout={live:0,peakLive:0,pages:0,peakPages:0,spills:0,spilledReads:0,compactions:0};
/** The page budget shared by every resident index of one owner. */
export class ResidentArena {
 #capacityLimit=INITIAL_BYTES;
 #allocated=0;
 /** Absolute capacity ceiling (overridable by the owner construction seam). */
 readonly limit:number;#pages=0;#peak=0;#live=true;
 constructor(limit:number){this.limit=limit;this.#capacityLimit=Math.min(INITIAL_BYTES,limit);readout.live++;if(readout.live>readout.peakLive)readout.peakLive=readout.live;}
 get pages(){return this.#pages;}
 get capacityLimit(){return this.#capacityLimit;}
 get allocatedBytes(){return this.#allocated;}
 grantCommittedEvents(count:number):void{
  const earned=Math.floor(24*count/CHUNK_BYTES)*CHUNK_BYTES;
  this.#capacityLimit=Math.min(this.limit,RESIDENT_ARENA_BYTES,Math.max(this.#capacityLimit,INITIAL_BYTES+earned));
 }
 /** Keep two pages for the first spill's read buffer and extent. Even a spill must fit before its old pages leave. */
 growthPages(reserve=0):number{
  const available=Math.max(0, Math.floor((this.#capacityLimit-this.#allocated)/PAGE)-reserve);
  return this.#capacityLimit<CHUNK_BYTES?Math.min(1,available):available;
 }
 changeAllocated(delta:number):void{this.#allocated+=delta;}
 get peakPages(){return this.#peak;}
 /** Committed page leases, distinct from the capacity of their backing stores. */
 take():void{this.#pages++;if(this.#pages>this.#peak)this.#peak=this.#pages;readout.pages++;if(readout.pages>readout.peakPages)readout.peakPages=readout.pages;}
 give(pages=1):void{this.#pages-=pages;readout.pages-=pages;}
 /** The owner closed: the arena no longer counts as live (pages still held are given back as their indexes close). */
 ended():void{if(this.#live){this.#live=false;readout.live--;}}
}
const arenas=new WeakMap<object,ResidentArena|null>();
/** At a stage-3A owner's first close: the progress figures since the previous line (owners live at the peak, peak pages
 * summed over owners, spills, spilled reads, spill compactions) and this owner's arena size in bytes; then this owner's
 * arena stops counting as live and the window restarts. Undefined (and nothing changes) for an owner without an arena. */
export function residentOwnerClosed(ledger:object):Readonly<{owners:number;peakPages:number;spills:number;spilledReads:number;spillCompactions:number;arenaBytes:number}>|undefined{
 const arena=arenas.get(ledger)??undefined;if(arena===undefined)return undefined;
 const line=Object.freeze({owners:readout.peakLive,peakPages:readout.peakPages,spills:readout.spills,spilledReads:readout.spilledReads,spillCompactions:readout.compactions,arenaBytes:arena.limit});
 arena.ended();readout.peakLive=readout.live;readout.peakPages=readout.pages;readout.spills=0;readout.spilledReads=0;readout.compactions=0;
 return line;
}
/** The owner's arena: stage-3A ledgers only (others keep the physical path); undefined when its size is zero. */
export function residentArena(ledger:OwnerMemoryLedger|undefined):ResidentArena|undefined{
 if(ledger?.stage3A!==true)return undefined;
 let arena=arenas.get(ledger);
 if(arena===undefined){
  // test seam (inert when published): the arena's size in bytes, read once per owner (0: no resident tier).
  const seam=ownSeam(LEDGER_SEAMS,'residentRowBytes');
  const limit=typeof seam==='number'&&Number.isSafeInteger(seam)&&seam>=0?seam:RESIDENT_ARENA_BYTES;
  arena=limit===0?null:new ResidentArena(limit);arenas.set(ledger,arena);
 }
 return arena??undefined;
}

export class ResidentRows {
 readonly #arena:ResidentArena;readonly #refusal:string;readonly #shared:BackingVersion|undefined;
 readonly #pool:PageChunkPool;
 #poolBytes=0;
 /** Where a spill file is made (no spill without it): the owner's work parent and ledger. */
 readonly #spillTo:Readonly<{tempParent:string;ledger:OwnerMemoryLedger}>|undefined;
 #generation=(generations=(generations+1)>>>0);
 #version=0;
 /** Record pages by page id: the resident slot (undefined: spilled or a free id), the bytes used in each, the live bytes of
  * each spilled page (0: not spilled), and the free ids. */
 #pages:(SlabSlot|undefined)[]=[];#used:number[]=[];#spilled:number[]=[];#freeIds:number[]=[];
 /** Logical page occupying each resident slot, in physical allocation order. Spill releases the
  * oldest slots, even when a recently read page moves from one of them into a victim's slot. */
 #resident:number[]=[];
 /** Recently read or allocated resident pages, most recent first. Fixed-size metadata, independent of the grant. */
 #recent:number[]=[];
 #forget(page:number){
  const at=this.#recent.indexOf(page);
  if(at>=0)this.#recent.splice(at,1);
 }
 #touch(page:number){
  if(this.#recent[0]===page)return;
  const at=this.#recent.indexOf(page);
  const end=at>=0?at:Math.min(this.#recent.length,RECENT_PAGES-1);
  for(let i=end;i>0;i--)this.#recent[i]=this.#recent[i-1]!;
  this.#recent[0]=page;
 }
 /** Resident pages by free tail space, in units of 256 bytes (pages with less than 256 free are in none). */
 #buckets:Set<number>[]=Array.from({length:BUCKETS},()=>new Set<number>());
 #directory=new Map<number,SlabSlot>();
 // Directory zero stays hot for setup keys. Completed consecutive pages after it can move to a PAGED
 // file at d-1, so locating one needs only its authenticated hash. Sparse tails keep their map slots.
 #directoryFile:WorkFile|undefined;
 #directoryScratch:SlabSlot|undefined;
 #directoryHashes:SlabSlot[]=[];
 #frozen=0;
 /** Each extent has two 48-byte banks (offset, length, generation, SHA-256). A compaction prepares the
  * inactive bank in this already charged backing. One switch publishes all its descriptors together. */
 #extentBank=0;
 #extents:SlabSlot[]=[];
 #spill:WorkFile|undefined;
 /** The page this tier reads a spilled page into (made with its spill file, shown with its chunks), and whether a read is
  * using it; a read nested inside another read's use() takes its own page (shown to the ledger for that read only). */
 #scratch:Buffer|undefined;#scratchBusy=false;
 #rows=0;#bytes=0;#dataPages=0;#spilledPages=0;#runs=0;#spilledReads=0;#spillCompactions=0;#closed=false;
 /** refusal: the owner's checksum code (a record that does not match its directory entry, a spilled page that does not
  * match its extent). shared: the owner's registration counter, moved with this structure's own version. spill: where its
  * spill file is made. */
 constructor(arena:ResidentArena,refusal:string,shared?:BackingVersion,spill?:Readonly<{tempParent:string;ledger:OwnerMemoryLedger}>){this.#arena=arena;this.#refusal=refusal;this.#shared=shared;this.#spillTo=spill;this.#pool=new PageChunkPool(()=>{
  // This includes slots retained by a pinned read frame, even after close, until the last unpin.
  const bytes=this.#pool.allocatedBytes;
  this.#arena.changeAllocated(bytes-this.#poolBytes);this.#poolBytes=bytes;this.#moved();
 });}
 #moved(){this.#version++;moveBackingEpoch();this.#shared?.bump();}
 get memoryBackingVersion(){return this.#version;}
 /** Rows held (in memory or spilled), and the bytes of their records' bodies. */
 get count(){return this.#rows;}
 get liveBytes(){return this.#bytes;}
 /** Whole page chunks (and fallback pages), as the owner's provider shows them. */
 *buffers():IterableIterator<Buffer>{yield* this.#pool.privateMemoryBuffers();}
 get allocatedBytes(){return this.#pool.allocatedBytes;}
 /** The spilled-page read page this tier holds (4,096 bytes once it has a spill file; 0 before and after close). */
 get scratchBytes(){return this.#scratch?.length??0;}
 /** All open backing files for the owner's seal registry. */
 *workFiles():IterableIterator<WorkFile>{
  if(this.#spill!==undefined)yield this.#spill;
  if(this.#directoryFile!==undefined)yield this.#directoryFile;
 }
 #refuse():never{throw new Error(this.#refusal);}
 #open(){if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');}
 /** A lone tier can keep a small working set entirely in memory. Balance runs once a sibling
  * actually owns stores, or before this tier alone consumes the space needed to establish spill. */
 #spillEarly(){return this.#arena.allocatedBytes>this.#poolBytes||2*this.#poolBytes>=this.#arena.capacityLimit;}
 #spillReserve(){return this.#scratch===undefined&&this.#arena.capacityLimit>=4*PAGE?2:0;}
 #takePage(spilling=false, reservedPages=0):SlabSlot|undefined{
  if(!spilling&&(this.#arena.pages+1)*PAGE>this.#arena.limit)return undefined;
  const reserve=spilling?reservedPages:this.#spillReserve();
  const grant=this.#arena.growthPages(reserve);
  const slot=this.#pool.tryAllocate(this.#arena.capacityLimit<1024*1024?Math.min(4,grant):grant);
  if(slot!==undefined)this.#arena.take();
  return slot;
 }
 /** A page from the arena, spilling one run first when the arena is full. */
 #page():SlabSlot|undefined{return this.#takePage()??(this.#spillRun()?this.#takePage():undefined);}
 #setUsed(page:number,used:number){
  const before=this.#used[page]!;this.#used[page]=used;
  const from=Math.floor((PAGE-before)/BUCKET),to=Math.floor((PAGE-used)/BUCKET);
  if(from!==to){if(from>0)this.#buckets[from]!.delete(page);if(to>0)this.#buckets[to]!.add(page);}
 }
 #unbucket(page:number){const free=Math.floor((PAGE-this.#used[page]!)/BUCKET);if(free>0)this.#buckets[free]!.delete(page);}
 #releasePage(page:number){
  const slot=this.#pages[page]!;this.#unbucket(page);this.#forget(page);this.#resident.splice(this.#resident.indexOf(page),1);
  this.#pages[page]=undefined;this.#used[page]=0;this.#freeIds.push(page);this.#dataPages--;this.#arena.give();slot.release();
 }
 /** A page with room for total bytes: the fullest resident page that has it, else a new page (undefined: no room). */
 #roomFor(total:number):number|undefined{
  for(let k=Math.ceil(total/BUCKET);k<BUCKETS;k++){const set=this.#buckets[k]!;if(set.size!==0)return set.values().next().value!;}
  // Leave space for sibling tiers to establish their spill streams before long runs of logical
  // inserts fill the owner. Reserve each record page's extent before its data can fill the arena.
  if(this.#spillTo&&this.#arena.capacityLimit>=CHUNK_BYTES&&this.#pages.length>=RUN){
   if(this.#dataPages>=2*RUN&&this.#spillEarly())this.#spillRun();
   const candidate=this.#freeIds.at(-1)??this.#pages.length;
   while(this.#extents.length<=Math.floor(candidate/EXTENTS)){
    const extent=this.#page();if(!extent)return undefined;
    this.#extents.push(extent);
   }
  }
  const slot=this.#page();if(slot===undefined)return undefined;
  const page=this.#freeIds.pop()??this.#pages.length;this.#pages[page]=slot;this.#used[page]=PAGE;this.#spilled[page]=0;this.#dataPages++;this.#resident.push(page);this.#touch(page);this.#setUsed(page,0);return page;
 }
 #directoryHash(filePage:number):Buffer{
  const perPage=PAGE/32,at=(filePage%perPage)*32;
  return this.#directoryHashes[Math.floor(filePage/perPage)]!.view.subarray(at,at+32);
 }
 #withDirectoryHash<T>(bytes:Buffer,use:(digest:Buffer)=>T):T{
  const digest=dedicatedDigest(createHash('sha256').update(bytes));
  return this.#spillTo!.ledger.withScratch('',[digest],()=>use(digest),'buffers');
 }
 #onFile(d:number):boolean{return d>0&&d<=this.#frozen;}
 /** Reuse an old directory page for a new sequential segment. All copies and hash pages must fit
  * before the old page can move. The file is append-only for growth, paged for later mutations.
  * An absent predecessor (a sparse id space) simply leaves the usual bounded placement in effect. */
 #recycleDirectory():SlabSlot|undefined{
  const to=this.#spillTo;
  if(!to||this.#arena.capacityLimit<CHUNK_BYTES||this.#directory.size<4||!this.#spillEarly())return undefined;
  const d=this.#frozen+1,old=this.#directory.get(d);
  if(!old)return undefined;
  if(!this.#directoryScratch){this.#directoryScratch=this.#page();if(!this.#directoryScratch)return undefined;}
  if(this.#frozen%(PAGE/32)===0){
   const hashPage=this.#page();if(!hashPage)return undefined;
   this.#directoryHashes.push(hashPage);
  }
  if(!this.#directoryFile){
   this.#directoryFile=new WorkFile({tempParent:to.tempParent,memoryLedger:to.ledger,
    paged:{pageBytes:PAGE,anchor:i=>this.#directoryHash(i),dedicatedAnchors:true}});
   this.#directoryFile.setDependencyLiveBytes(0);
  }
  const file=this.#directoryFile;
  this.#withDirectoryHash(old.view,digest=>{
   if(file.append(old.view)!==this.#frozen*PAGE)this.#refuse();
   digest.copy(this.#directoryHash(this.#frozen));
  });
  this.#frozen++;file.setDependencyLiveBytes(file.length);
  this.#directory.delete(d);old.view.fill(0);
  return old;
 }
 /** A frozen directory read is authenticated in full on every use. Its view lasts until the next
  * directory access. Callers take scalar fields before following a reference or reading another page. */
 #entry(row:number):[Buffer,number]|undefined{
  if(!Number.isSafeInteger(row)||row<0)return undefined;
  const d=Math.floor(row/ENTRIES),at=(row%ENTRIES)*ENTRY;
  if(this.#onFile(d)){
   const bytes=this.#directoryScratch!.view;
   this.#directoryFile!.readInto((d-1)*PAGE,bytes,PAGE);
   if(!this.#withDirectoryHash(bytes,digest=>digest.equals(this.#directoryHash(d-1))))this.#refuse();
   return [bytes,at];
  }
  const slot=this.#directory.get(d);return slot===undefined?undefined:[slot.view,at];
 }
 #storeEntry(row:number,bytes:Buffer):void{
  const d=Math.floor(row/ENTRIES);
  if(this.#onFile(d))this.#withDirectoryHash(bytes,digest=>{
   this.#directoryFile!.overwrite((d-1)*PAGE,bytes);
   digest.copy(this.#directoryHash(d-1));
  });
 }
 #clearEntry(row:number):void{
  const [directory,at]=this.#entry(row)!;
  directory.writeUInt32LE(0,at);this.#storeEntry(row,directory);
 }
 has(row:number):boolean{if(this.#closed)return false;const e=this.#entry(row);return e!==undefined&&e[0].readUInt32LE(e[1])!==0;}
 #extent(page:number,bank=this.#extentBank):[Buffer,number]{return [this.#extents[Math.floor(page/EXTENTS)]!.view,(page%EXTENTS)*EXTENT+bank];}
 #withDigest<T>(generation:number,page:number,used:number,bytes:Uint8Array,use:(digest:Buffer)=>T):T{
  // The unused tail of this extent page owns the synchronous hash header.
  const head=this.#extents[Math.floor(page/EXTENTS)]!.view.subarray(PAGE-12);
  head.writeUInt32LE(generation,0);head.writeUInt32LE(page,4);head.writeUInt32LE(used,8);
  const digest=dedicatedDigest(createHash('sha256').update(DOMAIN,'latin1').update(head).update(bytes));
  return this.#spillTo!.ledger.withScratch('',[digest],()=>use(digest),'buffers');
 }
 #writeExtent(page:number,offset:number,generation:number,bank:number,bytes:Uint8Array){
  const [x,at]=this.#extent(page,bank),used=this.#used[page]!;
  this.#withDigest(generation,page,used,bytes,digest=>{
   x.writeDoubleLE(offset,at);x.writeUInt32LE(used,at+8);x.writeUInt32LE(generation,at+12);digest.copy(x,at+16);
  });
 }
 /** Writes one run (at most 16 resident record pages) to the spill file with one append, records
  * each page's extent, then gives the pages back. False: nothing to spill. */
 #spillRun():boolean{
  const to=this.#spillTo;if(to===undefined)return false;
  const length=Math.min(RUN,this.#resident.length);if(length===0)return false;
  // Each victim frees one of the first slots. If its original occupant is hot, choose
  // an idle page outside that prefix and move the hot bytes after the spill is committed.
  // Under a short grant, rank only as many pages as can actually survive this run.
  const keep=this.#recent.slice(0,this.#resident.length-length);
  const run:number[]=[];
  let spare=length;
  for(let i=0;i<length;i++){
   if(keep.includes(this.#resident[i]!)){
    while(spare<this.#resident.length&&keep.includes(this.#resident[spare]!))spare++;
    if(spare<this.#resident.length){run.push(spare++);continue;}
   }
   run.push(i);
  }
  // Secure the full extent directory before appending. A short grant can leave valid spare directory
  // pages for the next run. The old records remain readable and the caller can use its physical path.
  let lastPage=0;
  for(const position of run)lastPage=Math.max(lastPage,this.#resident[position]!);
  const lastExtent=Math.floor(lastPage/EXTENTS);
  while(this.#extents.length<=lastExtent){
   const slot=this.#takePage(true,this.#scratch===undefined?1:0);if(slot===undefined)return false;
   this.#extents.push(slot);
  }
  if(this.#spill===undefined){
   // A read page comes from the same charged stores. Its backing remains visible if close occurs
   // inside a pinned frame, and a free slot costs nothing even when the arena is at its ceiling.
   const scratch=this.#pool.tryAllocate(Math.min(1,this.#arena.growthPages()));
   if(scratch===undefined)return false;
   try{
    const file=new WorkFile({tempParent:to.tempParent,memoryLedger:to.ledger});
    try{file.setDependencyLiveBytes(0);}catch(error){try{file.close();}catch(cleanup){throwWithCleanup(error,[cleanup],'RESIDENT_SPILL_OPEN_FAILED');}throw error;}
    this.#spill=file;this.#scratch=scratch.view;
   }catch(error){scratch.release();throw error;}
  }
  const file=this.#spill,bytes=dedicatedBuffer(run.length*PAGE);
  const write=()=>{
   for(let i=0;i<run.length;i++){
    const page=this.#resident[run[i]!]!;
    bytes.set(this.#pages[page]!.view,i*PAGE);
   }
   const offset=file.append(bytes);
   for(let i=0;i<run.length;i++){
    const page=this.#resident[run[i]!]!;
    this.#writeExtent(page,offset+i*PAGE,this.#generation,this.#extentBank,bytes.subarray(i*PAGE,(i+1)*PAGE));
   }
  };
  const ledger=to.ledger;if(ledger!==undefined)ledger.withScratch('',[bytes],write,'buffers');else write();
  for(let i=0;i<run.length;i++){
   const victimPosition=run[i]!,page=this.#resident[victimPosition]!;
   const occupant=this.#resident[i]!,oldSlot=this.#pages[occupant]!;
   if(victimPosition!==i){
    const target=this.#pages[page]!;
    oldSlot.view.copy(target.view);
    this.#pages[occupant]=target;this.#resident[victimPosition]=occupant;
   }
   this.#unbucket(page);this.#forget(page);this.#pages[page]=undefined;
   this.#spilled[page]=this.#used[page]!;this.#dataPages--;this.#spilledPages++;this.#arena.give();oldSlot.release();
  }
  this.#resident.splice(0,run.length);
  this.#runs++;readout.spills++;file.setDependencyLiveBytes(this.#spilledPages*PAGE);return true;
 }
 /** A spilled page, read whole from the spill file and checked against its extent before any use. */
 #load(page:number):Buffer{
  const file=this.#spill;if(file===undefined)this.#refuse();
  const [x,at]=this.#extent(page),offset=x.readDoubleLE(at),used=x.readUInt32LE(at+8);
  if(x.readUInt32LE(at+12)!==this.#generation||used!==this.#used[page])this.#refuse();
  // a short read or an I/O error is refused by the file as on the physical path (WORK_FILE_MISMATCH, WORK_FILE_IO). The
  // bytes go to this tier's own page unless a read is using it (then to a page of their own).
  const bytes=this.#scratch!==undefined&&!this.#scratchBusy?this.#scratch:dedicatedBuffer(PAGE);
  const checked=()=>{
   file.readInto(offset,bytes,PAGE);this.#spilledReads++;readout.spilledReads++;
   if(!this.#withDigest(this.#generation,page,used,bytes,digest=>digest.equals(x.subarray(at+16,at+48))))this.#refuse();
   return bytes;
  };
  return bytes===this.#scratch?checked():this.#spillTo!.ledger.withScratch('',[bytes],checked,'buffers');
 }
 /** The record of a row, checked against its directory entry (a spilled page is loaded and checked first). */
 #record(row:number):[Buffer,number,number,number]{
  const e=this.#entry(row);if(e===undefined)this.#refuse();
  const [d,at]=e,page=d.readUInt32LE(at)-1,offset=d.readUInt16LE(at+4),length=d.readUInt16LE(at+6),generation=d.readUInt32LE(at+8);
  if(page<0)this.#refuse();
  const p=this.#pages[page]?.view??(this.#spilled[page]!>0?this.#load(page):undefined);
  if(p===undefined||offset+HEADER+length>this.#used[page]!||p.readUInt32LE(offset)!==row||p.readUInt32LE(offset+4)!==generation||p.readUInt32LE(offset+8)!==length)this.#refuse();
  return [p,page,offset,length];
 }
 /** Reads a row's record: use() gets a view of its bytes, which it must not keep. A spilled page's copy is shown to the
  * owner's ledger for the read and dropped after it. */
 read<T>(row:number,use:(bytes:Buffer)=>T):T{
  this.#open();const [p,page,offset,length]=this.#record(row),view=p.subarray(offset+HEADER,offset+HEADER+length);
  if(this.#pages[page]!==undefined)this.#touch(page);
  const ledger=this.#spillTo?.ledger;
  if(p===this.#scratch){this.#scratchBusy=true;try{return use(view);}finally{this.#scratchBusy=false;}}
  return this.#pages[page]===undefined&&ledger!==undefined?ledger.withScratch('',[p],()=>use(view),'buffers'):use(view);
 }
 /** Whether admit(row, a record of length bytes) may succeed (a caller skips building the record when it cannot): it fits a
  * page, and the arena has room for it and for the row's directory page, or this index has record pages to spill. */
 mayAdmit(row:number,length:number):boolean{
  if(this.#closed||HEADER+length>PAGE||!Number.isSafeInteger(row)||row<0)return false;
  const d=Math.floor(row/ENTRIES),need=this.#onFile(d)||this.#directory.has(d)?0:1;
  let room=false;for(let k=Math.ceil((HEADER+length)/BUCKET);k<BUCKETS&&!room;k++)room=this.#buckets[k]!.size!==0;
  if(need===0&&room)return true;
  if(this.#spillTo!==undefined&&this.#resident.length!==0)return true;
  return (this.#arena.pages+need+(room?0:1))*PAGE<=this.#arena.limit&&
    (this.#pool.hasFreeSlot||this.#arena.growthPages(this.#spillReserve())>0);
 }
 /** Holds bytes as row's record (a record it had is replaced). False: no room in the arena (nothing left to spill), or
  * larger than a page; then nothing changed and the row's old record, if any, is still held. */
 admit(row:number,bytes:Uint8Array):boolean{
  this.#open();
  if(!Number.isSafeInteger(row)||row<0||row>0xffffffff)throw new RecordStoreError('FACTS_UNAVAILABLE');
  const total=HEADER+bytes.byteLength;if(total>PAGE)return false;
  const d=Math.floor(row/ENTRIES);
  // Physical rows can separate two successful admissions by millions of row ids. Buy only the directory
  // page this row uses, and return it if its data page cannot be obtained in the same grant.
  let directory:SlabSlot|undefined;
  if(!this.#onFile(d)&&!this.#directory.has(d)){
   directory=this.#recycleDirectory()??this.#page();if(directory===undefined)return false;
  }
  let page:number|undefined;
  try{page=this.#roomFor(total);}
  finally{if(directory!==undefined&&page===undefined){this.#arena.give();directory.release();}}
  if(page===undefined)return false;
  if(directory!==undefined)this.#directory.set(d,directory);
  const [prior,start]=this.#entry(row)!,generation=(prior.readUInt32LE(start+8)+1)>>>0;
  const replacing=prior.readUInt32LE(start)!==0;
  if(replacing)this.#remove(row,page);
  const [dv,at]=replacing?this.#entry(row)!:[prior,start] as const;
  const p=this.#pages[page]!.view,offset=this.#used[page]!;
  p.writeUInt32LE(row,offset);p.writeUInt32LE(generation,offset+4);p.writeUInt32LE(bytes.byteLength,offset+8);p.set(bytes,offset+HEADER);
  this.#setUsed(page,offset+total);
  dv.writeUInt32LE(page+1,at);dv.writeUInt16LE(offset,at+4);dv.writeUInt16LE(bytes.byteLength,at+6);dv.writeUInt32LE(generation,at+8);
  this.#storeEntry(row,dv);
  this.#rows++;this.#bytes+=bytes.byteLength;this.#maybeCompactSpill();return true;
 }
 /** Removes a row's record. In a resident page the later records move down (their entries follow) and an emptied page is
  * released (except keep, a page the caller is about to write). In a spilled page only the entry goes (nothing is read);
  * the page's extent is dead once its last record has left. */
 #remove(row:number,keep=-1){
  const [dv,at]=this.#entry(row)!,page=dv.readUInt32LE(at)-1,length=dv.readUInt16LE(at+6),total=HEADER+length;
  if(this.#pages[page]===undefined){
   const live=this.#spilled[page]!-total;if(live<0)this.#refuse();
   dv.writeUInt32LE(0,at);this.#storeEntry(row,dv);this.#rows--;this.#bytes-=length;this.#spilled[page]=live;
   if(live===0){this.#spilledPages--;this.#used[page]=0;this.#freeIds.push(page);this.#spill!.setDependencyLiveBytes(this.#spilledPages*PAGE);}
   return;
  }
  const [p,,offset]=this.#record(row),used=this.#used[page]!;
  p.copy(p,offset,offset+total,used);
  for(let o=offset;o<used-total;){const r=p.readUInt32LE(o),n=p.readUInt32LE(o+8),[ev,e]=this.#entry(r)!;ev.writeUInt16LE(o,e+4);this.#storeEntry(r,ev);o+=HEADER+n;}
  this.#setUsed(page,used-total);
  this.#clearEntry(row);
  this.#rows--;this.#bytes-=length;
  if(used===total&&page!==keep)this.#releasePage(page);
 }
 delete(row:number):boolean{this.#open();if(!this.has(row))return false;this.#remove(row);this.#maybeCompactSpill();return true;}
 /** When the spill file's dead bytes (pages whose rows have all left) reach 64 KiB and the bytes of its live pages, the
  * live pages are copied to a new spill file under a new generation: each is loaded and checked as for a read, the old
  * file is verified whole (one RETIRE, dead bytes included) before the switch, and only then do the extents move to the new
  * file. A failure before the switch keeps the old file and its extents and closes the candidate. */
 #maybeCompactSpill(){const file=this.#spill;if(file===undefined)return;const live=this.#spilledPages*PAGE,dead=file.length-live;if(dead>=65536&&dead>=live)this.#compactSpill(file);}
 #compactSpill(old:WorkFile){
  const to=this.#spillTo!,generation=(generations=(generations+1)>>>0);
  const next=new WorkFile({tempParent:to.tempParent,memoryLedger:to.ledger});
  const bank=EXTENT_BANK-this.#extentBank;
  let switched=false;
  try{
   next.setDependencyLiveBytes(0);
   const scratch=dedicatedBuffer(Math.max(1,Math.min(this.#spilledPages,RUN))*PAGE);
   const copy=()=>{
    const run:number[]=[];
    const flush=()=>{
     const offset=next.append(scratch.subarray(0,run.length*PAGE));
     for(let i=0;i<run.length;i++)this.#writeExtent(run[i]!,offset+i*PAGE,generation,bank,scratch.subarray(i*PAGE,(i+1)*PAGE));
     run.length=0;
    };
    for(let page=0;page<this.#spilled.length;page++){
     if(this.#pages[page]!==undefined||!this.#spilled[page])continue;
     scratch.set(this.#load(page),run.length*PAGE);run.push(page);
     if(run.length===RUN)flush();
    }
    if(run.length)flush();
   };
   to.ledger.withScratch('',[scratch],copy,'buffers');
   next.setDependencyLiveBytes(this.#spilledPages*PAGE);
   WorkFile.retireAll([old]);
   this.#extentBank=bank;this.#generation=generation;this.#spill=next;switched=true;this.#spillCompactions++;readout.compactions++;
  }catch(error){
   if(!switched){const cleanup:unknown[]=[];try{next.close();}catch(e){cleanup.push(e);}if(cleanup.length!==0)throwWithCleanup(error,cleanup,'RESIDENT_SPILL_COMPACTION_FAILED');}
   throw error;
  }
  old.close();
 }
 /** For tests and receipts: what this tier holds (spilled: pages in the spill file that still hold rows). */
 census(){return Object.freeze({rows:this.#rows,bytes:this.#bytes,pages:this.#dataPages,directoryPages:this.#directory.size+this.#directoryHashes.length+(this.#directoryScratch?1:0),frozenDirectoryPages:this.#frozen,extentPages:this.#extents.length,spilledPages:this.#spilledPages,spillRuns:this.#runs,spilledReads:this.#spilledReads,spillCompactions:this.#spillCompactions,spillFileBytes:this.#spill?.length??0,arenaPages:this.#arena.pages,arenaLimit:this.#arena.limit,arenaAllocatedBytes:this.#arena.allocatedBytes,arenaCapacityLimit:this.#arena.capacityLimit,allocatedBytes:this.#pool.allocatedBytes,closed:this.#closed});}
 /** Whether a row's record is in a spilled page (tests). */
 isSpilled(row:number):boolean{if(!this.has(row))return false;const [d,at]=this.#entry(row)!;return this.#pages[d.readUInt32LE(at)-1]===undefined;}
 /** Releases every page and closes the spill file, each in its own attempt (the first error primary); the arena gets
  * its pages back whatever is thrown. */
 close():void{
  if(this.#closed)return;this.#closed=true;
  const pages=this.#dataPages+this.#directory.size+this.#extents.length+this.#directoryHashes.length+(this.#directoryScratch?1:0);
  const spill=this.#spill,directoryFile=this.#directoryFile;
  this.#directoryFile=undefined;this.#directoryScratch=undefined;
  this.#pages=[];this.#used=[];this.#spilled=[];this.#freeIds=[];this.#resident=[];this.#recent=[];this.#directory.clear();this.#extents=[];this.#scratch=undefined;this.#buckets=Array.from({length:BUCKETS},()=>new Set<number>());this.#rows=0;this.#bytes=0;this.#dataPages=0;this.#spilledPages=0;
  const errors:unknown[]=[];
  try{spill?.close();}catch(error){errors.push(error);}
  try{directoryFile?.close();}catch(error){errors.push(error);}
  this.#directoryHashes=[];this.#frozen=0;
  try{this.#pool.close();}catch(error){errors.push(error);}
  this.#arena.give(pages);
  if(errors.length!==0)throwWithCleanup(errors[0],errors.slice(1),'RESIDENT_ROWS_CLOSE_FAILED');
 }
}
