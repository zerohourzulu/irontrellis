// Test support (3A fix M12, blind review 3A-01 finding 12): the aa004ae source of packages/core/src/source-intent-index.ts, vendored unchanged
// except that imports outside this folder point at the current src (types, errors, cleanup, backing-version). It is the
// independent oracle the pending-map model test runs against. Do not edit; regenerate with git show aa004ae:<path>.
import { moveBackingEpoch } from '../../../src/backing-version.ts'; // MEM-01 Stage 2C
import type { BackingVersion } from '../../../src/backing-version.ts';
import {stagingBuffer} from './staging-buffer.ts';
/** Private source-intent join: authenticated file packets, packed descriptors and ordered keys.
 * No retained population of JS key/value strings. Mutations share the enclosing fail-stop owner.
 */
import {createHash} from 'node:crypto';
import {WorkFile} from './s1/work-file.ts';
import {SelectorIndex} from './selector-index.ts';
import {PagedLogicalRows} from './paged-logical-rows.ts';
import type {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
const hash=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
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
 get memoryBackingVersion(){const rv=this.rows.memoryBackingVersion,lv=this.lookup.memoryBackingVersion;if(this.backingRows!==this.rows||this.backingLookup!==this.lookup||this.rowsVersion!==rv||this.lookupVersion!==lv){this.backingRows=this.rows;this.backingLookup=this.lookup;this.rowsVersion=rv;this.lookupVersion=lv;this.backingVersion++;}return this.backingVersion;}
 private compactions=0;private publishedCompactions=0;private compactionAttempts=0;
 private livePacketBytes=0;private iterators=0;private readDepth=0;
 
 
 
 
 
 
constructor(  tempParent:string,  ledger:OwnerMemoryLedger, readGuard:()=>void, writeGuard:()=>void, failed:()=>void,shared?:BackingVersion){this.tempParent=tempParent;this.ledger=ledger;this.readGuard=readGuard;this.writeGuard=writeGuard;this.failed=failed;this.shared=shared;this.lookup=new SelectorIndex(undefined,ledger,shared);this.file=new WorkFile({tempParent,memoryLedger:ledger});this.file.setDependencyLiveBytes(0);this.rows=new PagedLogicalRows(tempParent,ledger,shared);}
 private guard<T>(op:()=>T):T{try{return op();}catch(e){this.failed();throw e;}}
 private packet(row:number):[string,string]{
  const d=this.rows.get(row);if(!d)throw Error('SOURCE_INDEX_ROW');
  const b=this.file.read(d.offset,d.bytes);
  return this.ledger.withScratch('',[b],()=>{
    if(hash(b)!==d.sha256)throw Error('SOURCE_INDEX_CHECKSUM');
    const text=b.toString('utf8');
    return this.ledger.withScratch(text,[],()=>{
      const p:unknown=JSON.parse(text);
      if(!Array.isArray(p)||p.length!==2||!p.every(v=>typeof v==='string'))throw Error('SOURCE_INDEX_PACKET');
      const encoded=JSON.stringify(p);
      return this.ledger.withScratch(encoded,[],()=>{if(encoded!==text)throw Error('SOURCE_INDEX_PACKET');return p as [string,string];}, 'buffers');
    }, 'buffers');
  }, 'buffers');
 }
 private withKey<T>(key:string,operation:(key:Buffer)=>T):T{const bytes=Buffer.from(key);return this.ledger.withScratch('',[bytes],()=>operation(bytes), 'buffers');}
 readonly compare=(row:number,key:Buffer)=>this.withKey(this.packet(row)[0],bytes=>Buffer.compare(bytes,key));
 get size(){this.readGuard();return this.lookup.size;}
 has(key:string){return this.get(key)!==undefined;}
 get(key:string):string|undefined{
  this.readGuard();return this.guard(()=>{this.readDepth++;try{return this.ledger.withStableBacking(()=>this.withKey(key,bytes=>{
    // One lookup-local decoded packet; never retained between calls or keys.
    let cachedRow:number|undefined,cached:[string,string]|undefined;
    const read=(row:number)=>{if(cachedRow!==row){cached=this.packet(row);cachedRow=row;}return cached!;};
    const row=this.lookup.find(bytes,(r,k)=>this.withKey(read(r)[0],value=>Buffer.compare(value,k)));
    return row===undefined?undefined:read(row)[1];
  }));}finally{this.readDepth--;}});
 }
 set(key:string,value:string):this{
  this.writeGuard();if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');return this.guard(()=>{
    if(typeof key!=='string'||typeof value!=='string')throw Error('SOURCE_INDEX_STRING_REQUIRED');
    this.withKey(key,k=>{
      const old=this.lookup.find(k,this.compare),row=old??this.rows.length,oldBytes=old===undefined?0:this.rows.get(old)!.bytes;
      const text=JSON.stringify([key,value]);
      this.ledger.withScratch(text,[],()=>{
        const b=stagingBuffer(text);
        this.ledger.withScratch('',[b],()=>{
          this.rows.set(row,{offset:this.file.append(b),bytes:b.length,sha256:hash(b),sequence:row});
          if(old===undefined)this.lookup.insert(k,row,this.compare);
          this.livePacketBytes+=b.length-oldBytes;this.file.setDependencyLiveBytes(this.livePacketBytes);
        }, 'staging');
      }, 'staging');
    });
    this.compactIfNeeded();return this;
  });
 }
 delete(key:string):boolean{
  this.writeGuard();if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');return this.guard(()=>{
    const deleted=this.withKey(key,k=>{const row=this.lookup.delete(k,this.compare);if(row===undefined)return false;const bytes=this.rows.get(row)!.bytes;const removed=this.rows.delete(row);if(removed){this.livePacketBytes-=bytes;this.file.setDependencyLiveBytes(this.livePacketBytes);}return removed;});
    this.compactIfNeeded();return deleted;
  });
 }
 clear(){this.writeGuard();if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');this.guard(()=>{if(this.iterators===0)this.compact(true);else for(const key of this.keys())this.delete(key);});}
 private compactIfNeeded(){
  if(this.iterators!==0)return;
  const dead=this.file.length-this.livePacketBytes;
  if(this.rows.length>2*this.lookup.size+64||(dead>64*1024*1024&&dead>this.livePacketBytes))this.compact(false);
 }
 private compact(empty:boolean){
  this.compactionAttempts++;
  const next=new SourceIntentIndex(this.tempParent,this.ledger,this.readGuard,this.writeGuard,this.failed,this.shared);
  let swapped=false;
  try{this.ledger.withProvider(()=>next.privateMemoryBuffers(),()=>{
    if(!empty){this.iterators++;try{for(const [key,value]of this.entries())next.set(key,value);}finally{this.iterators--;}}
    // Both complete allocations coexist here. Sample before either owner changes.
    this.ledger.sample();
    const oldFile=this.file,oldRows=this.rows,oldLookup=this.lookup;
    this.file=next.file;this.rows=next.rows;this.lookup=next.lookup;moveBackingEpoch();this.shared?.bump();this.livePacketBytes=next.livePacketBytes;
    next.file=oldFile;next.rows=oldRows;next.lookup=oldLookup;swapped=true;this.publishedCompactions++;
    next.close();this.compactions++;this.ledger.recordWorkFileCompaction();
  },'tables');}catch(error){if(!swapped){try{next.close();}catch(cleanup){throw new AggregateError([error,cleanup],'SOURCE_INDEX_COMPACTION_FAILED');}}throw error;}
 }
 /** Actual packet bodies referenced by current rows; descriptor files are separate. */
 workFileMetrics(){this.readGuard();return Object.freeze({livePacketBytes:this.livePacketBytes,
   packetFileLength:this.file.length,descriptorFileLength:this.rows.file.length,
   entries:this.lookup.size,compactionAttempts:this.compactionAttempts,
   publishedCompactions:this.publishedCompactions,compactions:this.compactions});}
 *entries():MapIterator<[string,string]>{this.readGuard();this.iterators++;try{for(let row=0;row<this.rows.length;row++){this.readGuard();if(this.rows.get(row))yield this.guard(()=>this.packet(row));}}finally{this.iterators--;if(this.iterators===0)this.guard(()=>this.compactIfNeeded());}}
 *keys():MapIterator<string>{for(const [key]of this.entries())yield key;}
 *values():MapIterator<string>{for(const [,value]of this.entries())yield value;}
 [Symbol.iterator]():MapIterator<[string,string]>{return this.entries();}
 forEach(callback:(value:string,key:string,map:Map<string,string>)=>void,thisArg?:unknown){for(const [key,value]of this.entries())callback.call(thisArg,value,key,this);}
 *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.rows.buffers();yield* this.lookup.privateMemoryBuffers();}
 close(){if(this.readDepth)throw Error('SOURCE_INDEX_MUTATION_DURING_READ');try{this.file.close();}finally{try{this.rows.close();}finally{this.lookup.clear();}}}
}