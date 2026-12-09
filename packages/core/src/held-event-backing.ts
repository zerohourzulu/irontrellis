import {copyLedgerBytes,dedicatedArray,dedicatedBuffer} from './staging-buffer.ts';
import {BackingVersion} from './backing-version.ts';
import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
/** MEM-01 3C (C2): the held driver's ELIGIBLE event backing (PSEUDOCODE-06 C2; the cold load of C3). Accepted events are not
 * spooled: each committed event is read back from the held history descriptor the scan read, at the byte range the driver
 * offered for its line, through the existing authenticated reader, which checks the line against the position row (the
 * independent record hash, the id fingerprint, the timestamp and the type) on every cold load. Sessions, the ordinary store
 * and every caller that does not offer keep the spool backing (indexed-event-backing.ts) unchanged (RULINGS-07 Blind-8).
 * MEM-01 3C (C3): ONE reader for the owner's whole run (PSEUDOCODE-06 C2 "one held reader", C3), built with the backing, bound
 * to the scan's own entry identity, so its decoded-event cache lasts across events: HELD_EVENT_CACHE_ENTRIES entries (unless
 * the runtime is given eventCacheEntries) and HELD_EVENT_CACHE_BYTES of cached line bytes, LRU by entries and by bytes, a line
 * longer than the byte cap returned uncached. An entry is admitted only by the reader's checked cold load from the held file;
 * never from append, commit or the provisional event (RULINGS-07 Blind-4's rule, the 3C plan's correction). */
import {EngineError} from "./errors.ts";
import {parseLine,heldLineParser} from "./store.ts";
import {bytesToHex,heldRecordHash} from "./hash.ts";
import type {PrefixHasher,RecordChain} from "./hash.ts";
import {formatTwoLineBytes} from "./capacity.ts";
import {EVENT_TYPE_CODES} from "./types.ts";
import type {CanonicalEvent,ContentHash} from "./types.ts";
import {WorkFile,RecordStoreError} from "./s1/work-file.ts";
import {AuthenticatedEventReader,SegmentedPositionTable,FORMAT2,LINE_LIMIT,historyIdentity,sameHistoryIdentity,historyChanged} from "./s1/foundation.ts";
import {throwWithCleanup} from "./mem-internal/cleanup-error.ts";
import type {Identity,Parser} from "./s1/foundation.ts";
import type {EventLeafBacking,EventRecordBinding,EventRecordMemoCount,EventRecordMemoPort} from "./canonical-record-backing.ts";
import type {IndexedEventBacking} from "./indexed-event-backing.ts";

const unavailable=()=>new RecordStoreError("FACTS_UNAVAILABLE");
const indexOf=(key:PropertyKey)=>typeof key==="string"&&/^(?:0|[1-9][0-9]*)$/.test(key)&&Number(key)<0xffffffff?Number(key):undefined;
const ZERO_LEAF=`0x${"0".repeat(64)}`;
/** MEM-01 3C (C3): the eligible route's event cache, private to it (the 3C plan, row C3: 64 entries leave the measured cold
 * loads at one per event with four times headroom; PSEUDOCODE-06 C1: a 2,097,152-byte cap on cached line bytes, LF included).
 * The spool backing and the shared reader's defaults stay 1,024 entries and LINE_LIMIT. */
export const HELD_EVENT_CACHE_ENTRIES=64;
export const HELD_EVENT_CACHE_BYTES=2_097_152;
/** MEM-01 3C-2 (READINESS-01 3C-2: "about 1 KB per cached event, 1 MiB at most"): the event-record memo's charge per memoized
 * position (its frozen table record, its store snapshot and its 32-byte leaf copy), counted with the cache's line bytes in
 * the ledger's figure for the cache (memory inputs' eventCacheLineBytes). The memo lives on the reader's cache entries, so
 * its entry count is the cache's (64; at most 1,024 by eventCacheEntries: 1 MiB). */
export const RECORD_MEMO_ENTRY_BYTES=1024;

/** The one interface the entity runtime holds its event backing by (entity-runtime.ts eventPayloads): the spool backing
 * (indexed-event-backing.ts, unchanged: every route that does not offer) or the held backing below (the held driver of the
 * three commands). Each class satisfies it as it stands; the runtime picks one at construction and never mixes them. */
export interface EventPayloadBacking {
  readonly table:SegmentedPositionTable;
  readonly events:CanonicalEvent[];
  readonly stagingVersion:BackingVersion;
  readonly length:number;
  readonly hasProvisional:boolean;
  readonly sourceFailure:Readonly<{value:unknown}>|undefined;
  readonly hashCount:number;
  readonly positionCount:number;
  offer(position:number,offset:number,end:number):void;
  append(event:CanonicalEvent):number;
  get(position:number):CanonicalEvent|undefined;
  commit(eventLeaf:Uint8Array):void;
  discard():void;
  assertStable():void;
  coverageMarksAt(position:number):number;
  stageCoverageMark(position:number,bit:number):void;
  bindCanonicalLeaves():EventLeafBacking;
  bindReplayMetadata():{hashes:ContentHash[];positions:Map<string,number>};
  hashAt(position:number):ContentHash|undefined;
  registerHash(hash:ContentHash):void;
  positionIdAt(position:number):string|undefined;
  registerPosition(id:string,position:number):void;
  trimReadCache():void;
  findId(id:string):number|undefined;
  metrics():ReturnType<IndexedEventBacking['metrics']>&Partial<RecordMemoMetrics>;
  privateTableBuffers():Iterable<{readonly buffer:ArrayBufferLike}>;
  privateStagingBuffers():Iterable<{readonly buffer:ArrayBufferLike}>;
  privateMemoryBuffers():Iterable<{readonly buffer:ArrayBufferLike}>;
  workFiles():IterableIterator<WorkFile>;
  close():void;
}
/** MEM-01 3C-2: the held backing's event-record memo counters (absent from the spool backing's metrics). */
export type RecordMemoMetrics=Readonly<{recordMemoHits:number;recordMemoFirstUses:number;recordMemoStoreHits:number;recordMemoStoreFirstUses:number;recordMemoEntries:number;recordMemoBytes:number;recordMemoBytesPeak:number}>;
/** The held history the scan read: its descriptor (borrowed; the caller keeps it open for the owner's life), the scan's own
 * entry identity, and the installed hasher of the replay state (its last push is the accepted event). */
export type HeldEventSource=Readonly<{fd:number;identity:Identity;hasher:()=>PrefixHasher}>;

export class HeldEventBacking implements EventPayloadBacking {
readonly writable: ()=>void;
readonly ledger: OwnerMemoryLedger | undefined;
readonly cacheEntryLimit: number;

  readonly table:SegmentedPositionTable;
  #coverageDelta:Uint32Array|undefined;#coverageCount=0;
  /** As the spool backing's (3A-R09): moves when the coverage delta or the staged canonical leaf comes or goes. */
  readonly stagingVersion=new BackingVersion();
  coverageMarksAt(position:number):number{this.#stableHeld();for(let i=0;i<this.#coverageCount;i++)if(this.#coverageDelta![2*i]===position)return this.#coverageDelta![2*i+1]!;return this.table.coverageMarksAt(position);}
  stageCoverageMark(position:number,bit:number):void{
    this.writable();this.#stableHeld();if(!Number.isInteger(bit)||bit<0||bit>=10||!Number.isSafeInteger(position)||position<0||position>=this.table.length)throw unavailable();
    for(let i=0;i<this.#coverageCount;i++)if(this.#coverageDelta![2*i]===position){this.#coverageDelta![2*i+1]!|=1<<bit;return;}
    if(this.#coverageCount>=64)throw unavailable();
    if(this.#coverageDelta===undefined){this.#coverageDelta=dedicatedArray(Uint32Array,128);this.stagingVersion.bump();}const i=this.#coverageCount++;this.#coverageDelta[2*i]=position;this.#coverageDelta[2*i+1]=this.table.coverageMarksAt(position)|(1<<bit);this.ledger?.sample();
  }
  private publishCoverage(){for(let i=0;i<this.#coverageCount;i++)this.table.setCoverageMarks(this.#coverageDelta![2*i]!,this.#coverageDelta![2*i+1]!);this.#coverageDelta=undefined;this.#coverageCount=0;}

  /** PSEUDOCODE-06 C2 "unopened zero spool": the work file is registered as the spool backing's is (one owner file for the
   * seal registry's OPEN and CLOSE cross-check) but never opened or written: no spool file exists and its length stays 0. */
  readonly file:WorkFile;
  readonly events:CanonicalEvent[];
  readonly #fd:number;readonly #held:Identity;readonly #size:number;readonly #hasher:()=>PrefixHasher;
  /** MEM-01 3C (C3): the one reader of the run (built with the backing; dropped at close). */
  #reader:AuthenticatedEventReader<CanonicalEvent>|undefined;
  /** The provisional event's binding (PSEUDOCODE-06 C2 "retain pending(p,a,b,expected,id)"). */
  #pending:Readonly<{position:number;offset:number;end:number;expected:ContentHash;id:string}>|undefined;
  #closed=false;
  #cacheEventsPeak=0; #cacheBytesPeak=0; #appends=0; #readerEpochs=0;
  #metadataBound=false;#hashRegistered=false;#idRegistered=false;
  /** MEM-01 3C-2: the event-record memo's counters (kept at close) and its entry peak. */
  readonly #memoCounts:Record<EventRecordMemoCount,number>={tableHits:0,tableFirstUses:0,storeHits:0,storeFirstUses:0};#memoEntriesPeak=0;
  #canonicalBound=false;#pendingCanonicalLeaf:Buffer|undefined;
  /** RULINGS-07 F4 (MEM-01 3C C1): the first genuine failure of the held source (its identity checks, the reader's
   * construction and cold loads), kept once as a presence record; every later held access throws it again. */
  #sourceFailure:Readonly<{value:unknown}>|undefined;
  get sourceFailure():Readonly<{value:unknown}>|undefined{return this.#sourceFailure;}
  #source(error:unknown):unknown{if(this.#sourceFailure===undefined)this.#sourceFailure=Object.freeze({value:error});return error;}
  /** The driver's offer for the next line, and the end of the last committed line (PSEUDOCODE-06 C2 offer()). */
  #offer:Readonly<{position:number;offset:number;end:number}>|undefined;#committedEnd=0;



constructor(tempParent:string, writable:()=>void, ledger:OwnerMemoryLedger|undefined, cacheEntryLimit:number, source:HeldEventSource) {this.writable=writable;this.ledger=ledger;this.cacheEntryLimit=cacheEntryLimit;
    const size=typeof source?.identity?.size==="bigint"?Number(source.identity.size):Number.NaN;
    if(!Number.isSafeInteger(source.fd)||source.fd<0||!Number.isSafeInteger(size)||size<0||typeof source.hasher!=="function")throw unavailable();
    this.#fd=source.fd;this.#held=Object.freeze({...source.identity});this.#size=size;this.#hasher=source.hasher;
    this.table=new SegmentedPositionTable(ledger);this.table.enableCoverageMarks();
    // MEM-01 3C (C3): the one reader, bound to the scan's entry identity (no stat here) with the eligible byte cap; its cap
    // checks run before the work file is registered, so an invalid entry limit leaves nothing to close.
    this.#reader=new AuthenticatedEventReader(this.#fd,this.table,FORMAT2,(ledger === undefined ? parseLine : heldLineParser(ledger)) as Parser<CanonicalEvent>,this.#size,cacheEntryLimit,{byteLimit:HELD_EVENT_CACHE_BYTES,identity:this.#held});this.#readerEpochs=1;
    this.file=new WorkFile({tempParent,memoryLedger:ledger});this.file.setDependencyLiveBytes(0);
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
  get length(){return Math.max(this.table.length,this.#pending===undefined?0:this.#pending.position+1);}
  get hasProvisional(){return this.#pending!==undefined;}
  assertStable(){this.#stableHeld();}
  /** PSEUDOCODE-06 C1 stableHeld(): the held descriptor still has the identity the scan started from. A stat failure is the
   * reader's "cannot read history" (READ_UNAVAILABLE), a different identity its "history changed during run"
   * (HISTORY_CONFLICT / CHANGED_DURING_RUN, no position); either is kept as the source failure. */
  #stableHeld(){
    this.#open();if(this.#sourceFailure!==undefined)throw this.#sourceFailure.value;
    let now:Identity;try{now=historyIdentity(this.#fd);}catch(error){throw this.#source(error);}
    if(!sameHistoryIdentity(now,this.#held))throw this.#source(historyChanged());
  }
  offer(position:number,offset:number,end:number):void{
    this.#open();
    if(this.#offer!==undefined||this.#pending!==undefined||!Number.isSafeInteger(position)||!Number.isSafeInteger(offset)||!Number.isSafeInteger(end)||
      position!==this.table.length||offset!==this.#committedEnd||offset<0||offset>=end||end>this.#size)throw unavailable();
    this.#offer=Object.freeze({position,offset,end});
  }
  bindCanonicalLeaves():EventLeafBacking{
    if(this.#canonicalBound||!this.#metadataBound||this.length!==0)throw unavailable();this.#canonicalBound=true;
    return {memo:this.#memoPort(),stage:(position,leaf)=>{
      this.writable();this.#stableHeld();const pending=this.#pending;
      if(pending===undefined||!this.#hashRegistered||!this.#idRegistered||position!==pending.position||
        this.#pendingCanonicalLeaf!==undefined||!(leaf instanceof Uint8Array)||leaf.length!==32)throw unavailable();
      this.#pendingCanonicalLeaf=dedicatedBuffer(leaf.length);this.stagingVersion.bump();
      this.#pendingCanonicalLeaf.set(leaf);this.ledger?.sample();
    },leaf:position=>{
      this.#stableHeld();if(!Number.isSafeInteger(position)||position<0)throw unavailable();
      if(this.#pending!==undefined&&position===this.#pending.position&&this.#pendingCanonicalLeaf!==undefined)return copyLedgerBytes(this.#pendingCanonicalLeaf,this.ledger);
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
    return {hashes,positions:new HeldPositionView(this)};
  }
  /** MEM-01 3C-2 (PSEUDOCODE-06 C3 second half; the Coordinator's conditions, 20261122T122144Z): the event-record memo's port.
   * A binding is attached to the run's one reader's cache entry for p (AuthenticatedEventReader.attachMemo), only after a full
   * record computation whose leaf check passed, only while that entry is committed and holds the event the check used: never
   * for the provisional event, a missing or an uncached (oversized) line. It dies with the entry (eviction, trimReadCache)
   * and with the reader at close. Nothing is attached or served after close or a saved source failure. */
  #memoPort():EventRecordMemoPort{
    return Object.freeze({
      get:(position:number,event:CanonicalEvent)=>this.#closed||this.#sourceFailure!==undefined?undefined:this.#reader?.memoAt(position,event) as EventRecordBinding|undefined,
      admit:(position:number,event:CanonicalEvent,binding:EventRecordBinding)=>{
        const reader=this.#reader;if(this.#closed||this.#sourceFailure!==undefined||reader===undefined||!reader.attachMemo(position,event,binding))return false;
        this.#memoEntriesPeak=Math.max(this.#memoEntriesPeak,reader.memoEntries);return true;
      },
      drop:(position:number,event:CanonicalEvent)=>{this.#reader?.detachMemo(position,event);},
      count:(kind:EventRecordMemoCount)=>{this.#memoCounts[kind]++;},
    });
  }
  get hashCount(){return Math.max(this.table.length,this.#pending!==undefined&&this.#hashRegistered?this.#pending.position+1:0);}
  hashAt(position:number):ContentHash|undefined{
    this.#open();if(!Number.isSafeInteger(position)||position<0||position>=this.hashCount)return undefined;
    if(this.#pending!==undefined&&this.#hashRegistered&&position===this.#pending.position)return this.#pending.expected;
    return this.table.get(position).recordHash as ContentHash;
  }
  /** PSEUDOCODE-06 C2: the engine's hash must be the independent expected hash append computed (never the offered line's
   * or the engine's own value copied); anything else is FACTS_UNAVAILABLE, before the id is registered. */
  registerHash(hash:ContentHash):void{
    this.writable();this.#stableHeld();const pending=this.#pending;
    if(!this.#metadataBound||pending===undefined||this.#hashRegistered||hash!==pending.expected)throw unavailable();this.#hashRegistered=true;
  }
  get positionCount(){this.#open();return Math.max(this.table.length,this.#pending!==undefined&&this.#idRegistered?this.#pending.position+1:0);}
  positionIdAt(position:number):string|undefined{
    this.#open();if(!Number.isSafeInteger(position)||position<0||position>=this.positionCount)return undefined;
    if(this.#pending!==undefined&&this.#idRegistered&&position===this.#pending.position)return this.#pending.id;
    return this.get(position)?.id;
  }
  /** PSEUDOCODE-06 C2: the head's pending, hash, id and position checks, and once only. */
  registerPosition(id:string,position:number):void{
    this.writable();this.#stableHeld();const pending=this.#pending;
    if(!this.#metadataBound||pending===undefined||!this.#hashRegistered||this.#idRegistered||id!==pending.id||position!==pending.position)throw unavailable();this.#idRegistered=true;
  }
  #open(){if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");}
  #observeCache(){if(this.#reader!==undefined){this.#cacheEventsPeak=Math.max(this.#cacheEventsPeak,this.#reader.cachedEvents);this.#cacheBytesPeak=Math.max(this.#cacheBytesPeak,this.#reader.cachedLineBytes);}}
  /** PSEUDOCODE-06 C2 append: binds the accepted event to the offered line. The line length L is the canonical store line's
   * (formatTwoLineBytes over the installed hasher's lastEventBytes: the cast replay.ts uses), refused above LINE_LIMIT+1 as the
   * spool backing refuses its encoded line; the expected record hash is computed here, independently, with the call store.ts
   * makes (hash.ts recordHash). The provisional row is published on the run's one reader (MEM-01 3C C3): the read boundary
   * moves to the line's start, then the provisional row; the rollback duty is held from before the first of these until the
   * pending binding is kept, so a failure leaves no provisional row and the boundary at the committed end, and the committed
   * table and the cache are untouched. Nothing is cached here. No line is encoded or written. */
  append(event:CanonicalEvent):number{
    this.writable();this.#stableHeld();
    const offer=this.#offer,position=this.table.length;
    if(this.#pending!==undefined||offer===undefined||offer.position!==position)throw unavailable();
    const hasher=this.#hasher() as RecordChain|undefined;
    if(hasher?.count!==position+1)throw unavailable();
    const eventBytes=hasher!.lastEventBytes;if(!Number.isSafeInteger(eventBytes)||eventBytes<1)throw unavailable();
    if(formatTwoLineBytes(position,eventBytes)>LINE_LIMIT+1)throw new EngineError("INVALID_HISTORY","LINE_TOO_LONG",{position,reason:"LINE_TOO_LONG"});
    const typeCode=EVENT_TYPE_CODES.get(event.type);if(typeCode===undefined)throw unavailable();
    const previous=position===0?null:this.table.get(position-1).recordHash as ContentHash;
    const expected=heldRecordHash(previous,event,position,this.ledger);
    const reader=this.#reader!;
    try{
      reader.setReadBoundary(offer.offset);
      reader.publishProvisional(event,{recordHash:expected,offset:offer.offset,typeCode,timestamp:event.timestamp,eventLeaf:ZERO_LEAF,id:event.id});
    }catch(error){this.#rollBackProvisional(reader,error);}
    this.#pending=Object.freeze({position,offset:offer.offset,end:offer.end,expected,id:event.id});
    this.#offer=undefined;this.#hashRegistered=false;this.#idRegistered=false;this.#appends++;return this.length;
  }
  /** The append's rollback (PSEUDOCODE-06 C2: exception-safe provisional publication on the one reader): a provisional row
   * the failed attempt left is dropped and the boundary goes back to the committed end, each step in its own attempt; the
   * original failure stays primary, a rollback failure is attached to it once. */
  #rollBackProvisional(reader:AuthenticatedEventReader<CanonicalEvent>,error:unknown):never{
    const cleanup:unknown[]=[];
    if(reader.length!==this.table.length)try{reader.discardProvisional();}catch(e){cleanup.push(e);}
    try{reader.setReadBoundary(this.#committedEnd);}catch(e){cleanup.push(e);}
    throwWithCleanup(error,cleanup,'HELD_PROVISIONAL_ROLLBACK_FAILED');
  }
  /** A cold load reads the committed line from the held descriptor (PSEUDOCODE-06 C3), after stableHeld(), on a hit and on
   * the provisional event too. MEM-01 3C (C3): the reader's cache lasts across events; a hit is served only after
   * stableHeld() passed, and a refused cold load admits nothing (the reader caches only after every check). */
  get(position:number):CanonicalEvent|undefined{
    this.#stableHeld();
    const mark = this.ledger?.failureMark();
    let value: CanonicalEvent | undefined;
    try { value = this.#reader!.get(position); }
    catch (error) {
      const fault = mark === undefined ? undefined : this.ledger?.failureSince(mark);
      throw this.#source(fault === undefined ? error : fault.value);
    }
    this.#observeCache();return value;
  }
  /** PSEUDOCODE-06 C2 commit: the head's checks, then the committed end and the read boundary move to the line's end. The
   * committed event is not put in any cache ("never seed LRU from commit"). */
  commit(eventLeaf:Uint8Array):void{
    this.#stableHeld();const pending=this.#pending,reader=this.#reader;
    if(pending===undefined||reader===undefined||eventLeaf.length!==32)throw unavailable();
    if(this.#metadataBound&&(!this.#hashRegistered||!this.#idRegistered))throw unavailable();
    if(this.#canonicalBound&&(this.#pendingCanonicalLeaf===undefined||!this.#pendingCanonicalLeaf.equals(eventLeaf)))throw unavailable();
    const at=this.table.length;if(at!==pending.position)throw unavailable();reader.updateProvisionalLeaf(`0x${bytesToHex(eventLeaf)}`);
    if(reader.commitProvisional()!==at)throw unavailable();const staged=this.#staged();this.publishCoverage();this.#pending=undefined;this.#hashRegistered=false;this.#idRegistered=false;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();
    reader.setReadBoundary(pending.end);this.#committedEnd=pending.end;
  }
  /** PSEUDOCODE-06 C2 discard: the offer and the staging are cleared even if append was never entered; a provisional event
   * is dropped and the read boundary goes back to the committed end. No spool identity, truncation, dependency or retry. */
  discard():void{
    this.#offer=undefined;
    if(this.ledger?.stage3A===true){
      const staged=this.#staged();this.#coverageDelta=undefined;this.#coverageCount=0;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();
      if(this.#pending===undefined)return;
      this.#reader!.setReadBoundary(this.#committedEnd);this.#reader!.discardProvisional();this.#pending=undefined;this.#hashRegistered=false;this.#idRegistered=false;
      return;
    }
    const staged=this.#staged();this.#coverageDelta=undefined;this.#coverageCount=0;
    if(this.#pending===undefined){if(staged)this.stagingVersion.bump();return;}
    this.#reader!.setReadBoundary(this.#committedEnd);this.#reader!.discardProvisional();this.#pending=undefined;this.#hashRegistered=false;this.#idRegistered=false;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();
  }
  /** Completed owner read: no decoded event objects need to outlive this scope (MEM-01 3C C3: unchanged; the one reader's
   * cache is cleared, its counters and its boundary kept). */
  trimReadCache():void{this.#open();if(this.#pending!==undefined)throw unavailable();this.#observeCache();this.#reader?.clearReadCache();}
  findId(id:string):number|undefined{this.#stableHeld();if(this.#pending!==undefined&&this.#idRegistered&&id===this.#pending.id)return this.#pending.position;return this.table.findId(id,p=>this.get(p)!.id);}
  metrics(){this.#observeCache();return {pendingCanonicalLeafBytes:this.#pendingCanonicalLeaf?.byteLength??0,committedEvents:this.table.length,provisionalEvents:Number(this.#pending!==undefined),eventRereads:this.#reads().cold,cachedEvents:this.#reader?.cachedEvents??0,cachedLineBytes:this.#reader?.cachedLineBytes??0,cachedEventsPeak:this.#cacheEventsPeak,cachedLineBytesPeak:this.#cacheBytesPeak,positionAllocatedBytes:this.table.allocatedBytes,positionRowAllocatedBytes:this.table.rowAllocatedBytes,spoolBytes:this.file.length,appends:this.#appends,readerEpochs:this.#readerEpochs,residentWholePayloadArray:false,eventCacheHits:this.#reads().hits,provisionalEventReads:this.#reads().provisional,...this.#memoMetrics()};}
  /** MEM-01 3C-2: the event-record memo's counters, exposed as the cache's are: hits and first uses of the table path
   * (EventRecordTable.record) and of the store path (the store's event branch), the bindings on the cache now, their charged
   * bytes now and at the peak (RECORD_MEMO_ENTRY_BYTES each). */
  #memoMetrics():RecordMemoMetrics{const c=this.#memoCounts,entries=this.#reader?.memoEntries??0;return {recordMemoHits:c.tableHits,recordMemoFirstUses:c.tableFirstUses,recordMemoStoreHits:c.storeHits,recordMemoStoreFirstUses:c.storeFirstUses,recordMemoEntries:entries,recordMemoBytes:entries*RECORD_MEMO_ENTRY_BYTES,recordMemoBytesPeak:this.#memoEntriesPeak*RECORD_MEMO_ENTRY_BYTES};}
  /** MEM-01 3C (C3): the one reader's read counts, kept at close: cold loads (eventRereads), cache hits, provisional reads. */
  #closedReads:Readonly<{cold:number;hits:number;provisional:number}>|undefined;
  #reads():Readonly<{cold:number;hits:number;provisional:number}>{const r=this.#reader;return r===undefined?this.#closedReads??{cold:0,hits:0,provisional:0}:{cold:r.eventRereads,hits:r.cacheHits,provisional:r.provisionalEventReads};}
  *privateTableBuffers(){yield* this.table.privateMemoryBuffers();}
  #staged(){return this.#coverageDelta!==undefined||this.#pendingCanonicalLeaf!==undefined;}
  *privateStagingBuffers(){if(this.#coverageDelta!==undefined)yield this.#coverageDelta;if(this.#pendingCanonicalLeaf!==undefined)yield this.#pendingCanonicalLeaf;}
  *privateMemoryBuffers(){yield* this.privateTableBuffers();yield* this.privateStagingBuffers();}
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check: the unopened, empty spool. */
  *workFiles():IterableIterator<WorkFile>{yield this.file;}
  close(){if(this.#closed)return;this.#closed=true;this.#offer=undefined;const staged=this.#staged();this.#coverageDelta=undefined;this.#coverageCount=0;this.#closedReads=this.#reads();this.#reader=undefined;this.#pendingCanonicalLeaf=undefined;if(staged)this.stagingVersion.bump();try{this.file.close();}finally{this.table.releaseBuffers();}}
}

/** As the spool backing's position view: first-set id order is event-position order; full ids come from the authenticated
 * reader. */
class HeldPositionView {
readonly owner: HeldEventBacking;

  readonly [Symbol.toStringTag]="IndexedEventPositions";


constructor( owner:HeldEventBacking){this.owner=owner;}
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
