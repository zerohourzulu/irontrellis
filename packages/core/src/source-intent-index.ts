import { moveBackingEpoch } from './backing-version.ts'; // MEM-01 Stage 2C
import type { BackingVersion } from './backing-version.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
/** Private source-intent join: authenticated file packets, packed descriptors and ordered keys.
 * No retained population of JS key/value strings. Mutations share the enclosing fail-stop owner.
 */
import {dedicatedDigest} from './staging-buffer.ts';
import {writeJsonPacket} from './json-packet.ts';
import {createHash} from 'node:crypto';
import {WorkFile} from './s1/work-file.ts';
import {SelectorIndex} from './selector-index.ts';
import {PagedLogicalRows} from './paged-logical-rows.ts';
import {ResidentRows,residentArena} from './resident-rows.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
const hash=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
/** String.prototype.isWellFormed (ES2024; Node 20 and later): no lone surrogate, so the UTF-8 bytes give the text back. */
const wellFormed=(s:string):boolean=>(s as unknown as {isWellFormed():boolean}).isWellFormed();
export class SourceIntentIndex {
private readonly tempParent: string;
private readonly ledger: OwnerMemoryLedger;
readonly readGuard: ()=>void;
readonly writeGuard: ()=>void;
readonly failed: ()=>void;
/** AMEND-S1 item 1: optional registration-owned counter, handed to rows and lookup and moved at a compaction swap. */
readonly shared: BackingVersion|undefined;

 readonly [Symbol.toStringTag]='SourceIntentIndex';
 file:WorkFile;rows:PagedLogicalRows;lookup:SelectorIndex;
 private backingVersion=0;private backingRows:PagedLogicalRows|undefined;private backingLookup:SelectorIndex|undefined;private rowsVersion=-1;private lookupVersion=-1;
 private backingResident:ResidentRows|undefined;private residentVersion=-1;
 get memoryBackingVersion(){const rv=this.rows.memoryBackingVersion,lv=this.lookup.memoryBackingVersion;const resident=this.#resident;if(resident===undefined){if(this.backingRows!==this.rows||this.backingLookup!==this.lookup||this.rowsVersion!==rv||this.lookupVersion!==lv){this.backingRows=this.rows;this.backingLookup=this.lookup;this.rowsVersion=rv;this.lookupVersion=lv;this.backingVersion++;}return this.backingVersion;}
  const xv=resident.memoryBackingVersion;if(this.backingRows!==this.rows||this.backingLookup!==this.lookup||this.backingResident!==resident||this.rowsVersion!==rv||this.lookupVersion!==lv||this.residentVersion!==xv){this.backingRows=this.rows;this.backingLookup=this.lookup;this.backingResident=resident;this.rowsVersion=rv;this.lookupVersion=lv;this.residentVersion=xv;this.backingVersion++;}return this.backingVersion;}
 /** Stage-3A ledgers with a resident arena: this index's rows held in memory (packets as the file would hold them), with
  * the physical path (packet file and descriptor pages) for a row the arena cannot take. Row ids are then given here
  * (#next), so a physical row may follow resident ones: the descriptor pages fill the gap with vacant rows. */
 #resident:ResidentRows|undefined;#next=0;
 readonly #options:Readonly<{resident?:boolean;paired?:boolean}>|undefined;
 private compactions=0;private publishedCompactions=0;private compactionAttempts=0;
 private livePacketBytes=0;private iterators=0;private readDepth=0;
 
 
 
 
 
 
/** options.resident false: no resident tier (an index whose purpose is to move rows out of memory, e.g. a spill). */
constructor(  tempParent:string,  ledger:OwnerMemoryLedger, readGuard:()=>void, writeGuard:()=>void, failed:()=>void,shared?:BackingVersion,options?:Readonly<{resident?:boolean;paired?:boolean}>){this.tempParent=tempParent;this.ledger=ledger;this.readGuard=readGuard;this.writeGuard=writeGuard;this.failed=failed;this.shared=shared;this.#options=options;this.lookup=new SelectorIndex(undefined,ledger,shared);this.file=new WorkFile({tempParent,memoryLedger:ledger});
  // 3A-R03: a partly built index closes what it already acquired; the construction error stays primary. 3A item 7 residual
  // (Coordinator ruling, decided by observation against aa004ae: a stranded file is visible in the work-file counts):
  // stage-3A ledgers only; any other ledger builds as at aa004ae (ruling D7).
  if(ledger?.stage3A!==true){this.file.setDependencyLiveBytes(0);this.rows=new PagedLogicalRows(tempParent,ledger,shared);return;}
  try{this.file.setDependencyLiveBytes(0);this.rows=new PagedLogicalRows(tempParent,ledger,shared);}catch(error){const cleanup:unknown[]=[];try{this.file.close();}catch(e){cleanup.push(e);}throwWithCleanup(error,cleanup,'SOURCE_INDEX_CONSTRUCTION_FAILED');}
  const arena=options?.resident===false?undefined:residentArena(ledger);if(arena!==undefined)this.#resident=new ResidentRows(arena,'SOURCE_INDEX_CHECKSUM',shared,{tempParent,ledger});}
 /** 3A note 01 question 5 (Coordinator: YES), on stage-3A ledgers (ruling D7): failed() runs in its own try; an error from
  * it is attached as cleanup and the original stays primary. Other ledgers: unchanged. */
 private guard<T>(op:()=>T):T{try{return op();}catch(e){if(this.ledger?.stage3A===true){let failure:unknown,threw=false;try{this.failed();}catch(f){threw=true;failure=f;}if(threw)throwWithCleanup(e,[failure],'SOURCE_INDEX_OPERATION_AND_FAILURE_FAILED');throw e;}this.failed();throw e;}}
 /** A resident row's record: [key bytes u32][key UTF-8][value UTF-8] (both well-formed text, so the bytes are exact). */
 #residentPacket(row:number):[string,string]{return this.#resident!.read(row,b=>{const n=b.readUInt32LE(0);return [b.toString('utf8',4,4+n),b.toString('utf8',4+n)];});}
 /** The resident key's bytes against a probe, in place: the head's order (the key's UTF-8 bytes, Buffer.compare). */
 #residentCompare(row:number,key:Buffer):number{return this.#resident!.read(row,b=>Buffer.compare(b.subarray(4,4+b.readUInt32LE(0)),key));}
 /** A physical row's descriptor; in resident mode the descriptor pages may end before a row id given here. */
 #physicalSet(row:number,descriptor:{offset:number;bytes:number;sha256:string;sequence:number}){if(this.ledger?.stage3A===true)this.rows.appendVacantTo(row);else while(this.rows.length<row)this.rows.appendVacant();this.rows.set(row,descriptor);}
 private physicalPacket(row:number, fields:number):string[]{
  const d=this.rows.get(row);if(!d)throw Error('SOURCE_INDEX_ROW');
  const b=this.file.read(d.offset,d.bytes);
  return this.ledger.withScratch('',[b],()=>{
    if(hash(b)!==d.sha256)throw Error('SOURCE_INDEX_CHECKSUM');
    const text=b.toString('utf8');
    return this.ledger.withScratch(text,[],()=>{
      const p:unknown=JSON.parse(text);
      if(!Array.isArray(p)||p.length!==fields||!p.every(v=>typeof v==='string'))throw Error('SOURCE_INDEX_PACKET');
      const encoded=JSON.stringify(p);
      return this.ledger.withScratch(encoded,[],()=>{if(encoded!==text)throw Error('SOURCE_INDEX_PACKET');return p as string[];}, 'buffers');
    }, 'buffers');
  }, 'buffers');
 }
 private packet(row:number):[string,string]{
  return this.#resident?.has(row) ? this.#residentPacket(row) : this.physicalPacket(row,2) as [string,string];
 }
 /** A pending row stores its two original fields and flags in one checked packet.
  * Hash the framed strings separately. Even a digest collision authenticates and
  * compares both full fields. No escaped lookup string is needed on either pass. */
 pair(name:string, member:string, operation:'get'|'delete'|'set', flags=''):string|undefined {
  if(operation==='get') this.readGuard(); else this.writeGuard();
  return this.guard(()=>{
   const hash=createHash('sha256').update(String(name.length)).update(':').update(name,'utf16le').update(member,'utf16le');
   const probe=dedicatedDigest(hash);
   const compare=(id:number)=>{
    const [n,k]=this.physicalPacket(id,3) as [string,string,string];
    return n<name?-1:n>name?1:k<member?-1:k>member?1:0;
   };
   const locate=()=>operation==='delete'?this.lookup.delete(probe,compare):this.lookup.find(probe,compare);
   const old=this.ledger.withScratch('',[probe],()=>{
    const found=locate();
    if(operation==='set' && found===undefined)this.lookup.insert(probe,this.rows.length,compare);
    return found;
   },'staging');
   if(operation==='get')return old===undefined?undefined:this.physicalPacket(old,3)[2];
   const oldBytes=old===undefined?0:this.rows.get(old)!.bytes;
   if(operation==='set'){
    const row=old??this.rows.length;
    const packet=writeJsonPacket(this.file,this.ledger,[name,member,flags]);
    this.rows.set(row,{...packet,sequence:row});
    this.livePacketBytes+=packet.bytes;
   }else if(old!==undefined)this.rows.delete(old);
   this.livePacketBytes-=oldBytes;
   this.file.setDependencyLiveBytes(this.livePacketBytes);
   this.compactIfNeeded();
   return old===undefined?undefined:'';
  });
 }
 *pairs():IterableIterator<[string,string,string]>{
  this.readGuard();this.iterators++;
  try{
   for(let row=0;row<this.rows.length;row++){
    this.readGuard();
    if(this.rows.get(row))yield this.guard(()=>this.physicalPacket(row,3)) as [string,string,string];
   }
  }finally{this.iterators--;if(this.iterators===0)this.guard(()=>this.compactIfNeeded());}
 }
 /** 3B S3a: the key's UTF-8 bytes in a slot of the ledger's scratch pool, shown by one scope on line buffers (as the
  * dedicated copy was). Every operation consumes the view before the scope ends: Buffer.compare, or SelectorIndex find,
  * insert and delete, which hash the key and keep only the hash. */
 private withKey<T>(key:string,operation:(key:Buffer)=>T):T{
   const length=Buffer.byteLength(key,'utf8');
   // Long selector keys use a dedicated fallback. Publish its view before the
   // native encoding call, including on the first lookup of a new selector.
   return this.ledger.withScratchSlots('',[length],'buffers',([bytes])=>{
     const view=bytes!;
     if(view.write(key,0,length,'utf8')!==length)throw Error('STAGING_BUFFER_WRITE');
     return operation(view);
   });
 }
 readonly compare=(row:number,key:Buffer)=>this.#resident?.has(row)?this.#residentCompare(row,key):this.withKey(this.packet(row)[0],bytes=>Buffer.compare(bytes,key));
 get size(){this.readGuard();return this.lookup.size;}
 has(key:string){return this.get(key)!==undefined;}
 get(key:string):string|undefined{
  this.readGuard();return this.guard(()=>{this.readDepth++;try{return this.ledger.withStableBacking(()=>this.withKey(key,bytes=>{
    // One lookup-local decoded packet; never retained between calls or keys.
    let cachedRow:number|undefined,cached:[string,string]|undefined;
    const read=(row:number)=>{if(cachedRow!==row){cached=this.packet(row);cachedRow=row;}return cached!;};
    const resident=this.#resident;
    const row=this.lookup.find(bytes,(r,k)=>resident?.has(r)?this.#residentCompare(r,k):this.withKey(read(r)[0],value=>Buffer.compare(value,k)));
    return row===undefined?undefined:resident?.has(row)?resident.read(row,b=>b.toString('utf8',4+b.readUInt32LE(0))):read(row)[1];
  }));}finally{this.readDepth--;}});
 }
 set(key:string,value:string):this{
  this.writeGuard();if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');return this.guard(()=>{
    if(typeof key!=='string'||typeof value!=='string')throw Error('SOURCE_INDEX_STRING_REQUIRED');
    const resident=this.#resident;if(resident!==undefined){this.#residentSet(resident,key,value);this.compactIfNeeded();return this;}
    this.withKey(key,k=>{
      const old=this.lookup.find(k,this.compare),row=old??this.rows.length,oldBytes=old===undefined?0:this.rows.get(old)!.bytes;
      const publish = (packet: {offset:number;bytes:number;sha256:string}) => {
        this.rows.set(row, {...packet, sequence:row});
        if(old===undefined)this.lookup.insert(k,row,this.compare);
        this.livePacketBytes+=packet.bytes-oldBytes;this.file.setDependencyLiveBytes(this.livePacketBytes);
      };
      if (this.ledger.boundedStaging) publish(writeJsonPacket(this.file,this.ledger,[key,value],{slot:k,key}));
      else {
        const text=JSON.stringify([key,value]);
        this.ledger.withScratch(text,[],()=>this.ledger.withScratchSlots('',[text],'staging',([b])=>
          publish({offset:this.file.append(b!),bytes:b!.length,sha256:hash(b!)})), 'staging');
      }
    });
    this.compactIfNeeded();return this;
  });
 }
 /** set() with a resident tier: the record goes to the arena, or (no room, or text that is not well-formed) the packet goes
  * to the packet file; a row moves between the two as its value changes size or the arena fills. A new key gets the next
  * row id. */
 #residentSet(resident:ResidentRows,key:string,value:string){
  this.withKey(key,k=>{
    const old=this.lookup.find(k,this.compare),row=old??this.#next,was=old===undefined||resident.has(old)?undefined:this.rows.get(old);
    const keyBytes = Buffer.byteLength(key), length = 4 + keyBytes + Buffer.byteLength(value);
    const admitted = wellFormed(key) && wellFormed(value) && resident.mayAdmit(row, length)
      && length <= this.ledger.stagingRoom()
      && this.ledger.withScratchSlots('', [length], 'staging', ([r]) => {
        r!.writeUInt32LE(keyBytes,0); r!.write(key,4,'utf8'); r!.write(value,4+keyBytes,'utf8');
        return resident.admit(row,r!);
      });
    if(admitted){if(was!==undefined){this.rows.delete(row);this.livePacketBytes-=was.bytes;this.file.setDependencyLiveBytes(this.livePacketBytes);}}
    else {
      const packet = writeJsonPacket(this.file, this.ledger, [key, value], {slot:k,key});
      resident.delete(row);this.#physicalSet(row,{...packet,sequence:row});
      this.livePacketBytes+=packet.bytes-(was?.bytes??0);this.file.setDependencyLiveBytes(this.livePacketBytes);
    }
    if(old===undefined){this.lookup.insert(k,row,this.compare);this.#next++;}
  });
 }
 delete(key:string):boolean{
  this.writeGuard();if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');return this.guard(()=>{
    const deleted=this.withKey(key,k=>{const row=this.lookup.delete(k,this.compare);if(row===undefined)return false;if(this.#resident?.delete(row))return true;const bytes=this.rows.get(row)!.bytes;const removed=this.rows.delete(row);if(removed){this.livePacketBytes-=bytes;this.file.setDependencyLiveBytes(this.livePacketBytes);}return removed;});
    this.compactIfNeeded();return deleted;
  });
 }
 clear(){this.writeGuard();if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');this.guard(()=>{if(this.iterators===0)this.compact(true);else for(const key of this.keys())this.delete(key);});}
 private compactIfNeeded(){
  if(this.iterators!==0)return;
  const dead=this.file.length-this.livePacketBytes;
  if((this.#resident===undefined?this.rows.length:this.#next)>2*this.lookup.size+64||(dead>64*1024*1024&&dead>this.livePacketBytes))this.compact(false);
 }
 private compact(empty:boolean){
  this.compactionAttempts++;
  const next=new SourceIntentIndex(this.tempParent,this.ledger,this.readGuard,this.writeGuard,this.failed,this.shared,this.#options);
  let swapped=false;
  try{this.ledger.withProvider(()=>next.privateMemoryBuffers(),()=>{
    if(!empty){this.iterators++;try{if(this.#options?.paired){for(const [name,key,flags] of this.pairs())next.pair(name,key,'set',flags);}else for(const [key,value]of this.entries())next.set(key,value);}finally{this.iterators--;}}
    // Both complete allocations coexist here. Sample before either owner changes.
    this.ledger.sample();
    // the old packet and descriptor files are verified (one RETIRE, dead bytes included) before the switch; a failure
    // leaves them with this index and closes the candidate.
    WorkFile.retireAll([this.file,this.rows.file,...(this.#resident?.workFiles()??[])]);
    const oldFile=this.file,oldRows=this.rows,oldLookup=this.lookup,oldResident=this.#resident,oldNext=this.#next;
    this.file=next.file;this.rows=next.rows;this.lookup=next.lookup;this.#resident=next.#resident;this.#next=next.#next;moveBackingEpoch();this.shared?.bump();this.livePacketBytes=next.livePacketBytes;
    next.file=oldFile;next.rows=oldRows;next.lookup=oldLookup;next.#resident=oldResident;next.#next=oldNext;swapped=true;this.publishedCompactions++;
    next.close();this.compactions++;this.ledger.recordWorkFileCompaction();
  },'tables');}catch(error){if(!swapped){try{next.close();}catch(cleanup){throw new AggregateError([error,cleanup],'SOURCE_INDEX_COMPACTION_FAILED');}}throw error;}
 }
 /** Actual packet bodies referenced by current rows; descriptor files are separate. */
 workFileMetrics(){this.readGuard();return Object.freeze({livePacketBytes:this.livePacketBytes,
   packetFileLength:this.file.length,descriptorFileLength:this.rows.file.length,
   entries:this.lookup.size,compactionAttempts:this.compactionAttempts,
   publishedCompactions:this.publishedCompactions,compactions:this.compactions});}
 *entries():MapIterator<[string,string]>{this.readGuard();this.iterators++;try{if(this.#resident!==undefined){yield* this.#residentEntries();return;}for(let row=0;row<this.rows.length;row++){this.readGuard();if(this.rows.get(row))yield this.guard(()=>this.packet(row));}}finally{this.iterators--;if(this.iterators===0)this.guard(()=>this.compactIfNeeded());}}
 /** Row order, as the head: every row id given so far, resident or physical (the tier is read at each step, so a row that
  * moves between them while the iterator is open is still met in its place). */
 *#residentEntries():IterableIterator<[string,string]>{for(let row=0;row<this.#next;row++){this.readGuard();if(this.#resident!.has(row)||this.rows.get(row))yield this.guard(()=>this.packet(row));}}
 *keys():MapIterator<string>{for(const [key]of this.entries())yield key;}
 *values():MapIterator<string>{for(const [,value]of this.entries())yield value;}
 [Symbol.iterator]():MapIterator<[string,string]>{return this.entries();}
 forEach(callback:(value:string,key:string,map:Map<string,string>)=>void,thisArg?:unknown){for(const [key,value]of this.entries())callback.call(thisArg,value,key,this);}
 *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.rows.buffers();yield* this.lookup.privateMemoryBuffers();if(this.#resident!==undefined)yield* this.#resident.buffers();}
 /** For tests and receipts: the resident tier's census (undefined: none). */
 residentCensus(){return this.#resident?.census();}
 /** Whether a row id is held by the resident tier (tests). */
 isResident(row:number):boolean{return this.#resident?.has(row)===true;}
 /** Whether a resident row's record is in a spilled page (tests). */
 isSpilled(row:number):boolean{return this.#resident?.isSpilled(row)===true;}
 /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its packet file and its descriptor rows; a compaction candidate lives only inside one synchronous compaction). */
 *workFiles():IterableIterator<WorkFile>{yield this.file;yield* this.rows.workFiles();if(this.#resident!==undefined)yield* this.#resident.workFiles();}
 /** 3A R14 (Astra 20261118T110830Z; PSEUDOCODE-06 Common error and custody operations, A3): on a stage-3A ledger the packet
  * file, the descriptor rows and the lookup are released in separate attempts, in today's order; the first error stays
  * primary and later errors are attached in order. Other ledgers close exactly as before (ruling D7). */
 close(){if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');if(this.ledger?.stage3A===true){const errors:unknown[]=[];for(const release of [()=>this.file.close(),()=>this.rows.close(),()=>this.lookup.close(),()=>this.#resident?.close()])try{release();}catch(e){errors.push(e);}if(errors.length!==0)throwWithCleanup(errors[0],errors.slice(1),'SOURCE_INDEX_CLOSE_FAILED');return;}try{this.file.close();}finally{try{this.rows.close();}finally{this.lookup.close();}}}
}
