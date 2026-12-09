import {dedicatedArray,dedicatedRead,stagingBuffer} from './staging-buffer.ts';
const SLOT_LINE_BYTES=2048;
import {BackingVersion} from './backing-version.ts';
import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
/** Accepted-event spool + existing authenticated indexed reader. No resident whole event payload array. */
import {fstatSync} from "node:fs";
import {EngineError} from "./errors.ts";
import {encodeLine,parseLine} from "./store.ts";
import {EVENT_TYPE_CODES} from "./types.ts";
import type {CanonicalEvent,ContentHash} from "./types.ts";
import {WorkFile,RecordStoreError} from "./s1/work-file.ts";
import {AuthenticatedEventReader,SegmentedPositionTable,FORMAT2,LINE_LIMIT} from "./s1/foundation.ts";
import type {Parser} from "./s1/foundation.ts";
import type {EventLeafBacking} from "./canonical-record-backing.ts";

const FIELDS=["dev","ino","size","mode","uid","gid","nlink","mtimeNs","ctimeNs"] as const;
type Identity=Readonly<Record<typeof FIELDS[number],bigint>>;
const changed=()=>new EngineError("HISTORY_CONFLICT","event spool changed during run",{reason:"CHANGED_DURING_RUN"});
const unavailable=()=>new RecordStoreError("FACTS_UNAVAILABLE");
const indexOf=(key:PropertyKey)=>typeof key==="string"&&/^(?:0|[1-9][0-9]*)$/.test(key)&&Number(key)<0xffffffff?Number(key):undefined;

export class IndexedEventBacking {
readonly writable: ()=>void;
readonly ledger: OwnerMemoryLedger | undefined;
readonly cacheEntryLimit: number;

  readonly table:SegmentedPositionTable;
  #coverageDelta:Uint32Array|undefined;#coverageCount=0;
  /** 3A-R09 (PSEUDOCODE-06 A2 bullet 2): the staging provider's exact counter. It moves when the coverage delta or the
   * staged canonical leaf comes or goes (commit, discard and close included), before any sample can observe it. */
  readonly stagingVersion=new BackingVersion();
  coverageMarksAt(position:number):number{this.#stable();for(let i=0;i<this.#coverageCount;i++)if(this.#coverageDelta![2*i]===position)return this.#coverageDelta![2*i+1]!;return this.table.coverageMarksAt(position);}
  stageCoverageMark(position:number,bit:number):void{
    this.writable();this.#stable();if(!Number.isInteger(bit)||bit<0||bit>=10||!Number.isSafeInteger(position)||position<0||position>=this.table.length)throw unavailable();
    for(let i=0;i<this.#coverageCount;i++)if(this.#coverageDelta![2*i]===position){this.#coverageDelta![2*i+1]!|=1<<bit;return;}
    if(this.#coverageCount>=64)throw unavailable();
    if(this.#coverageDelta===undefined){this.#coverageDelta=dedicatedArray(Uint32Array,128);this.stagingVersion.bump();}const i=this.#coverageCount++;this.#coverageDelta[2*i]=position;this.#coverageDelta[2*i+1]=this.table.coverageMarksAt(position)|(1<<bit);this.ledger?.sample();
  }
  private publishCoverage(){for(let i=0;i<this.#coverageCount;i++)this.table.setCoverageMarks(this.#coverageDelta![2*i]!,this.#coverageDelta![2*i+1]!);this.#coverageDelta=undefined;this.#coverageCount=0;}

  readonly file:WorkFile;
  readonly events:CanonicalEvent[];
  #reader:AuthenticatedEventReader<CanonicalEvent>|undefined;
  #fd:number|undefined; #identity:Identity|undefined; #pending=false; #pendingOffset=0; #closed=false;
  #oldReads=0; #cacheEventsPeak=0; #cacheBytesPeak=0; #appends=0; #readerEpochs=0;
  #metadataBound=false;#hashRegistered=false;#idRegistered=false;#pendingPosition=0;#pendingHash:ContentHash|undefined;#pendingId:string|undefined;
  #canonicalBound=false;#pendingCanonicalLeaf:Buffer|undefined;
  /** MEM-01 3C (C1), RULINGS-07 F4: the first genuine failure of this backing's source reads and identity checks (today the
   * spool work file, read through the authenticated reader), kept once as a presence record (a thrown undefined counts).
   * Closed, phase and validation refusals are not source failures and are never kept. EntityRuntime.commit(), reject() and
   * the read exit look at it first, so a failure that a transition swallowed cannot let its event commit. */
  #sourceFailure:Readonly<{value:unknown}>|undefined;
  get sourceFailure():Readonly<{value:unknown}>|undefined{return this.#sourceFailure;}
  #source(error:unknown):unknown{if(this.#sourceFailure===undefined)this.#sourceFailure=Object.freeze({value:error});return error;}
  /** MEM-01 3C (C1), PSEUDOCODE-06 C2 offer(): the held driver offers each scanned line (its position and its byte range in
   * the held history) before the event is applied. Only a backing given the held history's size takes offers; no other
   * route offers. While the spool is on an offer changes nothing else: append takes it, commit moves the committed end to
   * its end, discard clears it. */
  readonly #heldBytes:number|undefined;
  #offer:Readonly<{position:number;offset:number;end:number}>|undefined;#offerEnd:number|undefined;#committedEnd=0;
  
 
 
 
constructor(tempParent:string, writable:()=>void, ledger?:OwnerMemoryLedger, cacheEntryLimit=1024, heldBytes?:number) {this.writable=writable;this.ledger=ledger;this.cacheEntryLimit=cacheEntryLimit;
    if(heldBytes!==undefined&&(!Number.isSafeInteger(heldBytes)||heldBytes<0))throw unavailable();this.#heldBytes=heldBytes;
    this.table=new SegmentedPositionTable(ledger);this.table.enableCoverageMarks();
    // Existing WorkFile unlinks its sole owned name before the first write; borrow only this owned descriptor.
    this.file=new WorkFile({tempParent,memoryLedger:ledger,wrote:(fd)=>{this.#fd=fd;}});this.file.setDependencyLiveBytes(0);
    const owner=this,target:CanonicalEvent[]=[];
    this.events=new Proxy(target,{
      get(t,p,r){if(p==="length")return owner.length;const at=indexOf(p);return at===undefined?Reflect.get(t,p,r):owner.get(at);},
      has(t,p){const at=indexOf(p);return at===undefined?Reflect.has(t,p):at<owner.length;},
      set(_t,p,value){const at=indexOf(p);if(at===owner.length){owner.append(value as CanonicalEvent);return true;}if(p==="length"&&value===owner.length)return true;throw unavailable();},
      deleteProperty(){throw unavailable();},defineProperty(){throw unavailable();},setPrototypeOf(){throw unavailable();},preventExtensions(){throw unavailable();},
      ownKeys(){return [...Array.from({length:owner.length},(_,p)=>String(p)),"length"];},
      getOwnPropertyDescriptor(t,p){if(p==="length")return {value:owner.length,writable:true,enumerable:false,configurable:false};const at=indexOf(p);if(at!==undefined&&at<owner.length)return {value:owner.get(at),writable:true,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,p);},
    });
  }
  get length(){return Math.max(this.table.length,this.#pending?this.#pendingPosition+1:0);}
  get hasProvisional(){return this.#pending;}
  assertStable(){this.#stable();}
  offer(position:number,offset:number,end:number):void{
    this.#open();const size=this.#heldBytes;
    if(size===undefined||this.#offer!==undefined||this.#offerEnd!==undefined||this.#pending||!Number.isSafeInteger(position)||!Number.isSafeInteger(offset)||!Number.isSafeInteger(end)||
      position!==this.table.length||offset!==this.#committedEnd||offset<0||offset>=end||end>size)throw unavailable();
    this.#offer=Object.freeze({position,offset,end});
  }
  bindCanonicalLeaves():EventLeafBacking{
    if(this.#canonicalBound||!this.#metadataBound||this.length!==0)throw unavailable();this.#canonicalBound=true;
    return {stage:(position,leaf)=>{
      this.writable();this.#stable();
      if(!this.#pending||!this.#hashRegistered||!this.#idRegistered||position!==this.#pendingPosition||
        this.#pendingCanonicalLeaf!==undefined||!(leaf instanceof Uint8Array)||leaf.length!==32)throw unavailable();
      this.#pendingCanonicalLeaf=stagingBuffer(leaf);this.stagingVersion.bump();this.ledger?.sample();
    },leaf:position=>{
      this.#stable();if(!Number.isSafeInteger(position)||position<0)throw unavailable();
      if(this.#pending&&position===this.#pendingPosition&&this.#pendingCanonicalLeaf!==undefined)return stagingBuffer(this.#pendingCanonicalLeaf);
      if(position>=this.table.length)throw unavailable();return this.table.copyLeaf(position);
    }};
  }
  bindReplayMetadata():{hashes:ContentHash[];positions:Map<string,number>} {
    if(this.#metadataBound||this.length!==0)throw unavailable();this.#metadataBound=true;
    const owner=this,target:ContentHash[]=[];
    const hashes=new Proxy(target,{
      get(t,p,r){if(p==="length")return owner.hashCount;const at=indexOf(p);return at===undefined?Reflect.get(t,p,r):owner.hashAt(at);},
      has(t,p){const at=indexOf(p);return at===undefined?Reflect.has(t,p):at<owner.hashCount;},
      set(_t,p,value){const at=indexOf(p);if(at===owner.hashCount){owner.registerHash(value as ContentHash);return true;}if(p==="length"&&value===owner.hashCount)return true;throw unavailable();},
      deleteProperty(){throw unavailable();},defineProperty(){throw unavailable();},setPrototypeOf(){throw unavailable();},preventExtensions(){throw unavailable();},
      ownKeys(){return [...Array.from({length:owner.hashCount},(_,p)=>String(p)),"length"];},
      getOwnPropertyDescriptor(t,p){if(p==="length")return {value:owner.hashCount,writable:true,enumerable:false,configurable:false};const at=indexOf(p);if(at!==undefined&&at<owner.hashCount)return {value:owner.hashAt(at),writable:true,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,p);},
    });
    return {hashes,positions:new ReplayPositionView(this)};
  }
  get hashCount(){return Math.max(this.table.length,this.#pending&&this.#hashRegistered?this.#pendingPosition+1:0);}
  hashAt(position:number):ContentHash|undefined{
    this.#open();if(!Number.isSafeInteger(position)||position<0||position>=this.hashCount)return undefined;
    if(this.#pending&&this.#hashRegistered&&position===this.#pendingPosition)return this.#pendingHash;
    return this.table.get(position).recordHash as ContentHash;
  }
  registerHash(hash:ContentHash):void{
    this.writable();this.#stable();if(!this.#metadataBound||!this.#pending||this.#hashRegistered||hash!==this.#pendingHash)throw unavailable();this.#hashRegistered=true;
  }
  get positionCount(){this.#open();return Math.max(this.table.length,this.#pending&&this.#idRegistered?this.#pendingPosition+1:0);}
  positionIdAt(position:number):string|undefined{
    this.#open();if(!Number.isSafeInteger(position)||position<0||position>=this.positionCount)return undefined;
    if(this.#pending&&this.#idRegistered&&position===this.#pendingPosition)return this.#pendingId;
    return this.get(position)?.id;
  }
  registerPosition(id:string,position:number):void{
    this.writable();this.#stable();if(!this.#metadataBound||!this.#pending||!this.#hashRegistered||id!==this.#pendingId||position!==this.#pendingPosition)throw unavailable();this.#idRegistered=true;
  }
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  #stat():Identity{
    if(this.#fd===undefined)throw unavailable();
    let s;try{s=fstatSync(this.#fd,{bigint:true});}catch{throw this.#source(new RecordStoreError("WORK_FILE_IO"));}
    if(!s.isFile()||s.nlink!==0n||s.size!==BigInt(this.file.length))throw this.#source(changed());
    return Object.freeze(Object.fromEntries(FIELDS.map(k=>[k,s[k]]))) as Identity;
  }
  #stable(){this.#open();if(this.#identity!==undefined){const now=this.#stat();if(!FIELDS.every(k=>now[k]===this.#identity![k]))throw this.#source(changed());}}
  #observeCache(){if(this.#reader!==undefined){this.#cacheEventsPeak=Math.max(this.#cacheEventsPeak,this.#reader.cachedEvents);this.#cacheBytesPeak=Math.max(this.#cacheBytesPeak,this.#reader.cachedLineBytes);}}
  append(event:CanonicalEvent):number{
    this.writable();this.#stable();if(this.#pending||(this.#offer!==undefined&&this.#offer.position!==this.table.length))throw unavailable();
    const position=this.table.length,previous=position===0?null:this.table.get(position-1).recordHash;
    const line=encodeLine(FORMAT2,previous as never,event,position);
    if(line.bytes.length>LINE_LIMIT+1)throw new EngineError("INVALID_HISTORY","LINE_TOO_LONG",{position,reason:"LINE_TOO_LONG"});
    const typeCode=EVENT_TYPE_CODES.get(event.type);if(typeCode===undefined)throw unavailable();
    // 3A-R05: encodeLine's bytes may come from the shared pool; the ledger sees a dedicated store. 3A item 11 (review 3A-01
    // finding 11): a line of at least Buffer.poolSize/2 bytes is its own whole allocation, so it is adopted (dedicatedRead)
    // instead of copied: one line-sized store at this boundary, as the scratch scope reports. A shorter line is copied; the
    // pooled original stays a slice of Node's shared pool slab, outside every owner ledger by R05. Review 3A-02 finding 10:
    // the slab is Buffer.poolSize bytes (65,536 on Node 24.19.0) and only lines under Buffer.poolSize/2 are pooled, so that
    // original is at most Buffer.poolSize/2 - 1 bytes (32,767 there).
    // 3B S3d (3B note 01 §2.3): a line of at most 2,048 bytes, which item 11 would copy, is copied into a slot of the
    // ledger's scratch pool instead (one scope on line buffers, as before); it is only appended (a synchronous write)
    // inside it. A longer line keeps the dedicatedRead route (copied below Buffer.poolSize/2, adopted at or above it).
    const apply=(lineBytes:Buffer)=>{const offset=this.file.append(lineBytes);this.#identity=this.#stat();
    this.#observeCache();this.#oldReads+=this.#reader?.eventRereads??0;
    // Reader identities are immutable. Append only between event epochs; construct a fresh identity-bound reader.
    try{this.#reader=new AuthenticatedEventReader(this.#fd!,this.table,FORMAT2,parseLine as Parser<CanonicalEvent>,this.file.length,this.cacheEntryLimit);}catch(error){throw error instanceof EngineError?this.#source(error):error;}
    this.#reader.setReadBoundary(offset);
    this.#reader.publishProvisional(event,{recordHash:line.recordHash,offset,typeCode,timestamp:event.timestamp,eventLeaf:`0x${"0".repeat(64)}`,id:event.id});
    this.file.setDependencyLiveBytes(this.file.length);this.#pending=true;this.#pendingPosition=position;this.#pendingHash=line.recordHash;this.#pendingId=event.id;this.#hashRegistered=false;this.#idRegistered=false;this.#pendingOffset=offset;this.#offerEnd=this.#offer?.end;this.#offer=undefined;this.#appends++;this.#readerEpochs++;return this.length;};
    if(this.ledger&&line.bytes.length<=SLOT_LINE_BYTES)return this.ledger.withScratchSlots("",[line.bytes],'buffers',views=>apply(views[0]!));
    const lineBytes=dedicatedRead(line.bytes);return this.ledger?this.ledger.withScratch("",[lineBytes],()=>apply(lineBytes), 'buffers'):apply(lineBytes);
  }
  get(position:number):CanonicalEvent|undefined{
    this.#stable();let value:CanonicalEvent|undefined;try{value=this.#reader?.get(position);}catch(error){throw this.#source(error);}this.#observeCache();return value;
  }
  commit(eventLeaf:Uint8Array):void{
    this.#stable();if(!this.#pending||this.#reader===undefined||eventLeaf.length!==32)throw unavailable();
    if(this.#metadataBound&&(!this.#hashRegistered||!this.#idRegistered))throw unavailable();
    if(this.#canonicalBound&&(this.#pendingCanonicalLeaf===undefined||!this.#pendingCanonicalLeaf.equals(eventLeaf)))throw unavailable();
    const at=this.table.length;this.#reader.updateProvisionalLeaf(`0x${Buffer.from(eventLeaf).toString("hex")}`);
    if(this.#reader.commitProvisional()!==at)throw unavailable();const staged=this.#staged();this.publishCoverage();this.#pending=false;this.#hashRegistered=false;this.#idRegistered=false;this.#pendingHash=undefined;this.#pendingId=undefined;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();this.#reader.setReadBoundary(this.file.length);
    if(this.#offerEnd!==undefined){this.#committedEnd=this.#offerEnd;this.#offerEnd=undefined;}
  }
  /** 3A fix (Coordinator ruling 3, review 3A-01 A2 row; PSEUDOCODE-06 A2: publish the mutation and move the version before any
   * observer can sample): on a stage-3A ledger both staged buffers are released and the counter moves first, before the
   * fallible reader and file steps, so a failure there can never leave a removed buffer behind an unmoved counter. Other
   * ledgers: unchanged (ruling D7). */
  discard():void{
    this.#offer=undefined;this.#offerEnd=undefined;
    if(this.ledger?.stage3A===true){
      const staged=this.#staged();this.#coverageDelta=undefined;this.#coverageCount=0;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();
      if(!this.#pending)return;
      this.#reader!.setReadBoundary(this.#pendingOffset);this.#reader!.discardProvisional();this.file.setDependencyLiveBytes(this.#pendingOffset);this.#pending=false;this.#hashRegistered=false;this.#idRegistered=false;this.#pendingHash=undefined;this.#pendingId=undefined;
      return;
    }
    const staged=this.#staged();this.#coverageDelta=undefined;this.#coverageCount=0;
    if(!this.#pending){if(staged)this.stagingVersion.bump();return;}
    this.#reader!.setReadBoundary(this.#pendingOffset);this.#reader!.discardProvisional();this.file.setDependencyLiveBytes(this.#pendingOffset);this.#pending=false;this.#hashRegistered=false;this.#idRegistered=false;this.#pendingHash=undefined;this.#pendingId=undefined;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();
    // The owner stops after a failed event; any uncommitted tail stays private, never truncated/retried/resumed.
  }
  /** Completed owner read: no decoded event objects need to outlive this scope. */
  trimReadCache():void{this.#open();if(this.#pending)throw unavailable();this.#observeCache();this.#reader?.clearReadCache();}
  /** Individual id lookup uses the actual segmented hash index; payload comparison resolves collisions. */
  findId(id:string):number|undefined{this.#stable();if(this.#pending&&this.#idRegistered&&id===this.#pendingId)return this.#pendingPosition;return this.table.findId(id,p=>this.get(p)!.id);}
  metrics(){this.#observeCache();return {pendingCanonicalLeafBytes:this.#pendingCanonicalLeaf?.byteLength??0,committedEvents:this.table.length,provisionalEvents:Number(this.#pending),eventRereads:this.#oldReads+(this.#reader?.eventRereads??0),cachedEvents:this.#reader?.cachedEvents??0,cachedLineBytes:this.#reader?.cachedLineBytes??0,cachedEventsPeak:this.#cacheEventsPeak,cachedLineBytesPeak:this.#cacheBytesPeak,positionAllocatedBytes:this.table.allocatedBytes,positionRowAllocatedBytes:this.table.rowAllocatedBytes,spoolBytes:this.file.length,appends:this.#appends,readerEpochs:this.#readerEpochs,residentWholePayloadArray:false};}
  *privateTableBuffers(){yield* this.table.privateMemoryBuffers();}
  #staged(){return this.#coverageDelta!==undefined||this.#pendingCanonicalLeaf!==undefined;}
  *privateStagingBuffers(){if(this.#coverageDelta!==undefined)yield this.#coverageDelta;if(this.#pendingCanonicalLeaf!==undefined)yield this.#pendingCanonicalLeaf;}
  *privateMemoryBuffers(){yield* this.privateTableBuffers();yield* this.privateStagingBuffers();}
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its event file). */
  *workFiles():IterableIterator<WorkFile>{yield this.file;}
  close(){if(this.#closed)return;this.#closed=true;this.#offer=undefined;this.#offerEnd=undefined;const staged=this.#staged();this.#coverageDelta=undefined;this.#coverageCount=0;this.#reader=undefined;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();try{this.file.close();}finally{this.table.releaseBuffers();}}
}

/** First-set id order is event-position order; full id strings are read through the bounded authenticated reader. */
class ReplayPositionView {
readonly owner: IndexedEventBacking;

  readonly [Symbol.toStringTag]="IndexedEventPositions";
  
 
constructor( owner:IndexedEventBacking){this.owner=owner;}
  get size(){return this.owner.positionCount;}
  has(id:string){return this.get(id)!==undefined;}
  get(id:string){return this.owner.findId(id);}
  set(id:string,position:number):this{this.owner.registerPosition(id,position);return this;}
  delete(_id:string):boolean{throw unavailable();}
  clear():void{throw unavailable();}
  *entries():MapIterator<[string,number]>{for(let p=0;p<this.owner.positionCount;p++){const id=this.owner.positionIdAt(p);if(id===undefined)throw unavailable();yield[id,p];}}
  *keys():MapIterator<string>{for(const[id]of this.entries())yield id;}
  *values():MapIterator<number>{for(const[,p]of this.entries())yield p;}
  [Symbol.iterator]():MapIterator<[string,number]>{return this.entries();}
  forEach(callback:(value:number,key:string,map:Map<string,number>)=>void,thisArg?:unknown){for(const[id,p]of this.entries())callback.call(thisArg,p,id,this);}
}
