import {dedicatedArray,dedicatedBuffer,stagingBuffer,withSlots} from './staging-buffer.ts';
import type {OwnerMemoryLedger} from "./owner-memory-ledger.ts";
/** Private canonical-record residency adapters. Logical entity values use the separate owner-global frame. */
import { EngineError } from "./errors.ts";
import { createHash, timingSafeEqual } from "node:crypto";
import { heldEventHash } from "./hash.ts";
import { wireAmounts } from "./canonical.ts";
import { canonicalBodyBytes, compareRecordKeys, eventRecord, withRecordLeaf, positionKey, recordKey, STATE_RECORD_KINDS } from "./state-records.ts";
import { CompactRecordStore } from "./s1/compact-record-store.ts";
import { BackingVersion } from "./backing-version.ts";
import { RecordStoreError, WorkFile } from "./s1/work-file.ts";
import type { WorkHooks } from "./s1/work-file.ts";
import {HistoricalLeafQuery} from "./historical-root-query.ts";
import type { RootUndoBacking, UndoList, RootSource, KnownRootBacking } from "./state-roots.ts";
import type { MutableReplayState } from "./state.ts";
import type { CanonicalEvent, ContentHash, StateRecordEntry } from "./types.ts";
import type { EventStoreLookup, RecordBody } from "./s1/compact-record-store.ts";

const require = (value: unknown) => { if (!value) throw new RecordStoreError("WORK_FILE_MISMATCH"); };
const sha = (raw: Uint8Array) => createHash("sha256").update(raw).digest();
const parts = (full: string): readonly [string, string] => {
  require(typeof full === "string"); const at = full.indexOf("\0");
  const kind = full.slice(0, at), key = full.slice(at + 1);
  require(at > 0 && (STATE_RECORD_KINDS as readonly string[]).includes(kind)); return [kind, key];
};
const checkEntry = (full: string, value: StateRecordEntry, ledger?: OwnerMemoryLedger) => {
  const [kind, key] = parts(full);
  require(value !== null && typeof value === "object" && value.kind === kind && value.key === key &&
    value.leaf instanceof Uint8Array && value.leaf.length === 32);
  withRecordLeaf(ledger, kind, key, value.record, leaf => require(timingSafeEqual(leaf, value.leaf)));
};

/** Private same-owner event leaf port. The indexed reader retains committed leaves; one provisional leaf is staged. MEM-01
 * 3C-2: the held backing (the eligible route only) also gives the event-record memo's port; every other backing gives none,
 * and its table computes every record as before. */
export interface EventLeafBacking { stage(position:number,leaf:Uint8Array):void; leaf(position:number):Uint8Array; readonly memo?:EventRecordMemoPort; }
/** MEM-01 3C-2 (PSEUDOCODE-06 C3, second half): one position's verified bindings, kept on the held reader's cache entry for
 * that position. record: a frozen private copy of the table output (never the object returned); recordHash and leaf: the row
 * hash and a private copy of the leaf the full computation checked; store: a frozen private snapshot of the store's first
 * checked decode (set only after the store's own leaf check passed; plain scalar fields only). */
export type EventRecordBinding={readonly record:RecordBody;readonly recordHash:ContentHash;readonly leaf:string;store:Readonly<Record<string,unknown>>|undefined};
export type EventRecordMemoCount='tableHits'|'tableFirstUses'|'storeHits'|'storeFirstUses';
/** The held backing's memo port. get: the binding on the reader's current committed cache entry for p when that entry holds
 * this very event; admit: attach after a passed check (false, nothing kept, for a provisional, missing or uncached entry, a
 * closed backing or a saved source failure); drop: detach after a binding mismatch; count: the memo's counters. */
export interface EventRecordMemoPort {
  get(position:number,event:CanonicalEvent):EventRecordBinding|undefined;
  admit(position:number,event:CanonicalEvent,binding:EventRecordBinding):boolean;
  drop(position:number,event:CanonicalEvent):void;
  count(kind:EventRecordMemoCount):void;
}
/** A frozen private copy of a store decode when every field is a plain scalar (the event record's eight fields); otherwise
 * undefined (the store keeps parsing: PSEUDOCODE-06 C3 "or fall back to fresh parsing"). A string field equal to the same
 * field of the binding's private record keeps that record's string (equal strings are indistinguishable; the memo then holds
 * one copy of each, about 1 KB per binding). */
const scalarSnapshot=(body:RecordBody,record:RecordBody):Readonly<Record<string,unknown>>|undefined=>{
  if(body===null||typeof body!=="object"||Object.getPrototypeOf(body)!==Object.prototype)return undefined;
  const copy:Record<string,unknown>={...body};
  for(const key of Object.keys(copy)){const v=copy[key];if(v!==null&&(typeof v==="object"||typeof v==="function"||typeof v==="symbol"))return undefined;
    if(typeof v==="string"&&Object.hasOwn(record,key)&&record[key]===v)copy[key]=record[key];}
  return Object.freeze(copy);
};
/** Standalone fallback uses 64 bytes/position; indexed mainline shares its already-owned position table instead. */
export class EventRecordTable {
readonly state: MutableReplayState;
readonly backing: EventLeafBacking | undefined;

  readonly #segments: Buffer[] = []; #count = 0; #closed=false;
  readonly #segmentsVersion = new BackingVersion();
  /** Exact change counter for the ledger's eventRows provider (stage 1). */
  get memoryBackingVersion(): number { return this.#segmentsVersion.value; }
  #largestCanonicalBody = 0;
  
 
 
readonly ledger: OwnerMemoryLedger | undefined;
  constructor(state: MutableReplayState, backing?: EventLeafBacking, ledger?: OwnerMemoryLedger) {
    this.state = state; this.backing = backing; this.ledger = ledger;
  }
  get length() { return this.#count; }
  get largestCanonicalBodyBytes(){return this.#largestCanonicalBody;}
  get allocatedBytes() { return this.#segments.length * 4096 * 64; }
  #row(position: number) {
    require(Number.isSafeInteger(position) && position >= 0 && position < this.#count);
    return this.#segments[Math.floor(position / 4096)]!.subarray((position % 4096) * 64, (position % 4096 + 1) * 64);
  }
  append(entry: StateRecordEntry) {
    const position = this.#count, event = this.state.events[position], recordHash = this.state.eventHistoryHashes[position];
    checkEntry(recordKey("event", positionKey(position)), entry, this.ledger);
    require(event !== undefined && recordHash !== undefined);
    const expectedHash = heldEventHash(event, this.ledger);
    const compare = () => {
      const expected = eventRecord(event!, position, expectedHash, recordHash!);
      withRecordLeaf(this.ledger, "event", positionKey(position), expected, (expectedLeaf, bytes) => {
        require(timingSafeEqual(entry.leaf, expectedLeaf));
        this.#largestCanonicalBody = Math.max(this.#largestCanonicalBody, bytes);
      });
    };
    if (this.ledger) this.ledger.withScratch(expectedHash, [], compare, "staging");
    else compare();
    if(this.backing!==undefined){this.backing.stage(position,entry.leaf);this.#count++;return;}
    if (position % 4096 === 0) { this.#segments.push(dedicatedBuffer(4096 * 64)); this.#segmentsVersion.bump(); }
    this.#count++; const row = this.#row(position);
    Buffer.from(expectedHash.slice(2), "hex").copy(row); Buffer.from(entry.leaf).copy(row, 32);
  }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.#segments;}
  close(){this.#closed=true;this.#segments.length=0;this.#segmentsVersion.bump();this.#count=0;}
  /** MEM-01 3C-2: true on the eligible route (its backing gives the memo port). */
  get memoized():boolean{return this.backing?.memo!==undefined;}
  leaf(position: number) {
    if(this.#closed)throw new RecordStoreError("FACTS_CLOSED");
    require(Number.isSafeInteger(position)&&position>=0&&position<this.#count);
    if (!this.backing) return stagingBuffer(this.#row(position).subarray(32));
    const leaf = this.backing.leaf(position);
    return Buffer.isBuffer(leaf) ? leaf : stagingBuffer(leaf);
  }
  record(position: number) {
    const memo=this.backing?.memo;if(memo!==undefined)return this.#memoChecked(position,memo).record;
    return this.withLeaf(position, leaf => {
    const row=this.backing===undefined?this.#row(position):undefined;
    const event = this.state.events[position], hash = this.state.eventHistoryHashes[position];
    require(event !== undefined && hash !== undefined);
    const eventDigest=row===undefined?heldEventHash(event!,this.ledger):`0x${row.subarray(0,32).toString("hex")}` as ContentHash;
    const record = wireAmounts(eventRecord(event!, position, eventDigest, hash!));
    withRecordLeaf(this.ledger, "event", positionKey(position), record, actual => require(timingSafeEqual(actual, leaf))); return record;
    });
  }
  /** MEM-01 3C-2 (PSEUDOCODE-06 C3, second half; RULINGS-07 Blind-7): the eligible route's record(p). The head's checks run
   * first, in the head's order, on a hit too: the table's closed and range checks and the backing's leaf (stableHeld), then
   * the checked event access (stableHeld; on a cache hit the row's type code and the LRU touch), then the row's record hash.
   * A hit needs the binding on the reader's current committed cache entry for p (the very event object just returned), the
   * same row hash and the same leaf; it returns a fresh frozen copy (wireAmounts of the private record). Anything else is a
   * first use: the head's full construction and leaf check (with the head's refusal), and only after that check passed is a
   * binding admitted (committed, cached positions only). A binding that no longer matches is dropped before the recheck. */
  #memoChecked(position:number,memo:EventRecordMemoPort):{record:RecordBody;binding:EventRecordBinding|undefined;event:CanonicalEvent}{
    return this.withLeaf(position, leaf => {
    const event = this.state.events[position], hash = this.state.eventHistoryHashes[position];
    require(event !== undefined && hash !== undefined);
    const bound=memo.get(position,event!);
    if(bound!==undefined){
      if(bound.recordHash===hash&&leaf.toString("hex")===bound.leaf){memo.count('tableHits');return {record:wireAmounts(bound.record),binding:bound,event:event!};}
      memo.drop(position,event!);
    }
    memo.count('tableFirstUses');
    const record = wireAmounts(eventRecord(event!, position, heldEventHash(event!,this.ledger), hash!));
    withRecordLeaf(this.ledger, "event", positionKey(position), record, actual => require(timingSafeEqual(actual, leaf)));
    const binding:EventRecordBinding={record:wireAmounts(record),recordHash:hash!,leaf:leaf.toString("hex"),store:undefined};
    return {record,binding:memo.admit(position,event!,binding)?binding:undefined,event:event!};
    });
  }
  withLeaf<T>(position: number, use: (leaf: Buffer) => T, line: "buffers" | "staging" = "buffers"): T {
    const leaf = this.leaf(position);
    return this.ledger ? this.ledger.withScratch("", [leaf], () => use(leaf), line) : use(leaf);
  }
  /** MEM-01 3C-2: the store's event branch on the eligible route (s1/compact-record-store.ts; its own open and address checks
   * ran first). The table path above runs in full. A store hit needs a table hit whose binding carries a store snapshot; its
   * value is a fresh mutable copy of the snapshot's fields in order. Otherwise this is the store's first use: the store runs
   * its full head branch (canonical text, its own leaf read and comparison, the parse) on the table's record, even on a table
   * hit, and gives keep the result only when that check passed; the snapshot is taken then, before the caller sees the
   * result, and only while that binding is still the one on the entry. */
  storeLookup(position:number):EventStoreLookup{
    const memo=this.backing?.memo;if(memo===undefined)return {value:this.record(position),hit:false,keep:()=>{}};
    const {record,binding,event}=this.#memoChecked(position,memo),saved=binding?.store;
    if(saved!==undefined){memo.count('storeHits');return {value:{...saved},hit:true,keep:()=>{}};}
    memo.count('storeFirstUses');
    return {value:record,hit:false,keep:body=>{if(binding!==undefined&&memo.get(position,event)===binding)binding.store=scalarSnapshot(body,binding.record);}};
  }
}

/** File-backed historical undo bodies, keeping only 48-byte segmented location/digest rows resident. */
export class FileUndoBacking implements RootUndoBacking {
readonly tempParent: string;
readonly ledger: OwnerMemoryLedger | undefined;
readonly queryPorts: {stable?:()=>void;failed?:()=>void;head?:()=>ContentHash;headMetrics?:()=>Readonly<Record<string,number|boolean>>;knownRoots?:KnownRootBacking;plannedOnly?:boolean};

  readonly file: WorkFile; readonly #segments: Buffer[] = []; #count = 0;
  readonly #segmentsVersion = new BackingVersion();
  /** Exact change counter for the ledger's undoRows provider (stage 1). */
  get memoryBackingVersion(): number { return this.#segmentsVersion.value; }
  readonly knownRoots:KnownRootBacking|undefined;
  entriesWritten = 0; bodiesWritten = 0;
  readonly queryHooks:WorkHooks={};lastQuery:Readonly<Record<string,number|boolean>>|undefined;queries=0;failedQueries=0;lastReadPacketBytes=0;
  readonly headRoot:((source:RootSource)=>ContentHash)|undefined;lastHead:Readonly<Record<string,number|boolean>>|undefined;headQueries=0;failedHeadQueries=0;
  lastEntries:Readonly<Record<string,number|boolean>>|undefined;entriesQueries=0;failedEntriesQueries=0;
  
 
 
 
constructor( tempParent: string, hooks: WorkHooks = {}, ledger?:OwnerMemoryLedger, queryPorts:{stable?:()=>void;failed?:()=>void;head?:()=>ContentHash;headMetrics?:()=>Readonly<Record<string,number|boolean>>;knownRoots?:KnownRootBacking;plannedOnly?:boolean}={}) {this.tempParent=tempParent;this.ledger=ledger;this.queryPorts=queryPorts;
    this.file = new WorkFile({ ...hooks, tempParent, memoryLedger:ledger });this.file.setDependencyLiveBytes(0);
    if(queryPorts.knownRoots!==undefined){const memo=queryPorts.knownRoots;this.knownRoots=Object.freeze({get:(position:number)=>{try{return memo.get(position);}catch(error){queryPorts.failed?.();throw error;}},set:(position:number,root:ContentHash)=>{try{memo.set(position,root);}catch(error){queryPorts.failed?.();throw error;}}});}
    if(queryPorts.head!==undefined)this.headRoot=()=>{
      let result:ContentHash|undefined,error:unknown,dispatched=false;
      try{queryPorts.stable?.();dispatched=true;result=queryPorts.head!();queryPorts.stable?.();}catch(primary){error=primary;}
      this.headQueries++;this.lastHead=Object.freeze({...(dispatched?queryPorts.headMetrics?.():{}),headDispatched:dispatched,headComplete:error===undefined});
      if(error!==undefined){this.failedHeadQueries++;queryPorts.failed?.();throw error;}return result!;
    };
  }
  /** The work files this owner holds, for the seal registry's OPEN and CLOSE cross-check (its undo file; a historical-root query file lives only inside one synchronous query). */
  *workFiles():IterableIterator<WorkFile>{yield this.file;}
  get retainUndo(){return !this.queryPorts.plannedOnly;}
  set(position: number, undo: UndoList) {
    if(this.queryPorts.plannedOnly)throw new RecordStoreError("FACTS_UNAVAILABLE");
    require(position === this.#count && Number.isSafeInteger(position) && position >= 0);
    // Validate before writing; the descriptor is published only after all chunks succeed.
    for (const [key, prior] of undo) if (prior !== undefined) checkEntry(key, prior, this.ledger?.stage3A ? this.ledger : undefined);
    const offset=this.file.length, digest=createHash('sha256');let bytes=0;
    require(Number.isSafeInteger(offset) && offset < 2 ** 48);
    // 3B S3c (3B note 01 §2.3): each fragment in a slot of one scope on line staging (as its dedicated copy was): appended
    // (a synchronous write), fed to the running digest (consumed) and measured inside it.
    const emit=(text:string)=>{
      require(bytes+Buffer.byteLength(text,'utf8')<=0xffffffff);
      withSlots(this.ledger,text,[text],'staging',views=>{const raw=views[0]!;require(this.file.append(raw)===offset+bytes);digest.update(raw);bytes+=raw.length;});
    };
    const quote=(value:string)=>{
      emit('"');
      for(let at=0;at<value.length;){
        let end=Math.min(at+64,value.length);
        // Never split a valid UTF-16 pair: JSON.stringify preserves that pair.
        if(end<value.length && value.charCodeAt(end-1)>=0xd800 && value.charCodeAt(end-1)<=0xdbff && value.charCodeAt(end)>=0xdc00 && value.charCodeAt(end)<=0xdfff)end++;
        emit(JSON.stringify(value.slice(at,end)).slice(1,-1));at=end;
      }
      emit('"');
    };
    // Canonical records contain JSON data, not custom serializers or cyclic objects.
    const ancestors=new Set<object>();
    const json=(value:unknown):void=>{
      if(typeof value==='string'){quote(value);return;}
      if(value===null || typeof value==='number' || typeof value==='boolean'){emit(JSON.stringify(value));return;}
      require(typeof value==='object' && value!==null);
      const object=value as Record<string,unknown>;require(!ancestors.has(object));ancestors.add(object);
      try{
        if(Array.isArray(object)){emit('[');for(let i=0;i<object.length;i++){if(i)emit(',');json(object[i]===undefined?null:object[i]);}emit(']');}
        else {require(Object.getPrototypeOf(object)===Object.prototype || Object.getPrototypeOf(object)===null);emit('{');let first=true;for(const key of Object.keys(object)){const child=object[key];if(child===undefined)continue;require(typeof child!=='function' && typeof child!=='symbol');if(!first)emit(',');first=false;quote(key);emit(':');json(child);}emit('}');}
      }finally{ancestors.delete(object);}
    };
    emit('{"position":');json(position);emit(',"rows":[');
    for(let i=0;i<undo.length;i++){
      if(i)emit(',');const [key,prior]=undo[i]!;emit('[');quote(key);emit(',');
      if(prior===undefined)emit('null');
      else {emit('{"kind":');quote(prior.kind);emit(',"key":');quote(prior.key);emit(',"record":');json(prior.record);emit(',"leaf":');quote(Buffer.from(prior.leaf).toString('hex'));emit('}');}
      emit(']');
    }
    emit(']}');
    if (position % 4096 === 0) { this.#segments.push(dedicatedBuffer(4096 * 48)); this.#segmentsVersion.bump(); }
    const row = this.#segments[Math.floor(position / 4096)]!, at = (position % 4096) * 48;
    row.writeUIntLE(offset, at, 6); row.writeUInt32LE(bytes, at + 6); digest.digest().copy(row, at + 10);
    this.file.setDependencyLiveBytes(this.file.length);this.#count++; this.entriesWritten += undo.length; this.bodiesWritten += undo.reduce((n, [, old]) => n + Number(old !== undefined), 0);
  }

  get(position: number): UndoList | undefined {
    if(this.queryPorts.plannedOnly)throw new RecordStoreError("FACTS_UNAVAILABLE");
    if (!Number.isSafeInteger(position) || position < 0 || position >= this.#count) return undefined;
    const row = this.#segments[Math.floor(position / 4096)]!, at = (position % 4096) * 48;
    const raw = this.file.read(row.readUIntLE(at, 6), row.readUInt32LE(at + 6)); require(sha(raw).equals(row.subarray(at + 10, at + 42)));
    this.lastReadPacketBytes=raw.length;const text=raw.toString("utf8"),decode=()=>{const packet = JSON.parse(text);
    require(packet !== null && typeof packet === "object" && !Array.isArray(packet) && Object.keys(packet).join(",") === "position,rows" && packet.position === position && Array.isArray(packet.rows));
    return Object.freeze(packet.rows.map((row: unknown) => {
      require(Array.isArray(row) && row.length === 2 && typeof row[0] === "string");
      const [key, value] = row as [string, {kind:string;key:string;record:Readonly<Record<string,unknown>>;leaf:string} | null];
      if (value === null) return Object.freeze([key, undefined] as const);
      require(typeof value === "object" && Object.keys(value).join(",") === "kind,key,record,leaf" && typeof value.leaf === "string" && /^[0-9a-f]{64}$/.test(value.leaf));
      const entry = Object.freeze({ kind: value.kind, key: value.key, record: wireAmounts(value.record), leaf: Buffer.from(value.leaf, "hex") });
      checkEntry(key, entry, this.ledger?.stage3A ? this.ledger : undefined); return Object.freeze([key, entry] as const);
    }));};return this.ledger?this.ledger.withScratch(text,[raw],decode, 'buffers'):decode();
  }
  historicalRoot(source:RootSource,position:number,head:number):ContentHash|undefined {
    if(this.queryPorts.plannedOnly)throw new EngineError("READ_UNAVAILABLE","historical state root was not planned",{reason:"PROJECTION_UNSUPPORTED",field:"stateRoots"});
    const query=new HistoricalLeafQuery(this.tempParent,this.queryHooks,this.ledger);const run=()=>{let result:ContentHash|undefined,primary:unknown,missing=false,packets=0,packetBytesPeak=0;
    try{
      this.queryPorts.stable?.();
      const leafView=source.stateRecords as typeof source.stateRecords&{getLeaf?:(key:string)=>Uint8Array|undefined};
      if(typeof leafView.getLeaf!=="function")throw new RecordStoreError("FACTS_UNAVAILABLE");
      for(let p=head;p>position;p--){
        const undo=this.get(p);if(undo===undefined){missing=true;break;}
        packets++;packetBytesPeak=Math.max(packetBytesPeak,this.lastReadPacketBytes);
        for(let i=undo.length-1;i>=0;i--)query.set(undo[i]![0],undo[i]![1]?.leaf);
      }
      if(!missing)result=query.root(source.sortedRecordKeys,key=>leafView.getLeaf!(key));
      this.queryPorts.stable?.();
    }catch(error){primary=error;}
    try{query.close();}catch(error){primary=primary===undefined?error:new AggregateError([primary,error],"HISTORICAL_QUERY_AND_CLOSE_FAILED");}
    this.queries++;this.lastQuery=Object.freeze({...query.metrics(),undoPackets:packets,undoPacketBytesPeak:packetBytesPeak,complete:primary===undefined&&!missing,missingUndo:missing,failed:primary!==undefined});
    if(primary!==undefined){this.failedQueries++;this.queryPorts.failed?.();throw primary;}return result;};return this.ledger?this.ledger.withProvider(()=>query.privateMemoryBuffers(),run, 'tables'):run();
  }
  historicalEntries(source:RootSource,position:number,head:number):StateRecordEntry[]|undefined {
    if(this.queryPorts.plannedOnly)throw new RecordStoreError("FACTS_UNAVAILABLE");
    const query=new HistoricalLeafQuery(this.tempParent,this.queryHooks,this.ledger),locators:Buffer[]=[];
    const run=()=>{
    let result:StateRecordEntry[]|undefined,primary:unknown,missing=false,buildPackets=0,outputPackets=0,packetBytesPeak=0,outputCount=0,outputBytes=0;
    const locate=(row:number,p:number,ordinal:number)=>{
      require(Number.isInteger(p)&&p>=0&&p<=0xffffffff&&Number.isInteger(ordinal)&&ordinal>=0&&ordinal<=0xffffffff);
      while(locators.length<=Math.floor(row/4096))locators.push(dedicatedBuffer(4096*8));this.ledger?.sample();
      const segment=locators[Math.floor(row/4096)]!,at=(row%4096)*8;segment.writeUInt32LE(p,at);segment.writeUInt32LE(ordinal,at+4);
    };
    const collect=()=>{
      for(let p=head;p>position;p--){const undo=this.get(p);if(undo===undefined){missing=true;return;}
        buildPackets++;packetBytesPeak=Math.max(packetBytesPeak,this.lastReadPacketBytes);
        for(let i=undo.length-1;i>=0;i--){const id=query.putIndexed(undo[i]![0],undo[i]![1]?.leaf);locate(id,p,i);}
      }
    };
    try{
      this.queryPorts.stable?.();collect();
      if(!missing){
        const out:StateRecordEntry[]=[],stream=query.indexedOverrides();let next=stream.next(),packet:UndoList|undefined,packetPosition=-1;
        const push=(key:string,entry:StateRecordEntry)=>{checkEntry(key,entry);out.push(entry);outputCount++;outputBytes+=canonicalBodyBytes(entry.record,this.ledger);};
        const restore=()=>{
          if(next.done)return;
          if(next.value.leaf!==undefined){
            const row=next.value.id,segment=locators[Math.floor(row/4096)]!,at=(row%4096)*8,p=segment.readUInt32LE(at),ordinal=segment.readUInt32LE(at+4);
            if(packetPosition!==p){packet=this.get(p);packetPosition=p;outputPackets++;packetBytesPeak=Math.max(packetBytesPeak,this.lastReadPacketBytes);}
            const value=packet?.[ordinal];require(value!==undefined&&value[0]===next.value.key&&value[1]!==undefined&&Buffer.from(value[1]!.leaf).equals(next.value.leaf));
            push(next.value.key,value![1]!);
          }
          next=stream.next();
        };
        try{
          for(const key of source.sortedRecordKeys){
            while(!next.done&&compareRecordKeys(next.value.key,key)<0)restore();
            if(!next.done&&next.value.key===key){restore();continue;}
            const entry=source.stateRecords.get(key);require(entry!==undefined);push(key,entry!);
          }
          while(!next.done)restore();result=out;
        }finally{stream.return();}
      }
      this.queryPorts.stable?.();
    }catch(error){primary=error;}
    try{query.close();}catch(error){primary=primary===undefined?error:new AggregateError([primary,error],"HISTORICAL_ENTRIES_AND_CLOSE_FAILED");}
    this.entriesQueries++;this.lastEntries=Object.freeze({...query.metrics(),locatorAllocatedBytes:locators.length*4096*8,buildUndoPackets:buildPackets,outputUndoPackets:outputPackets,undoPacketBytesPeak:packetBytesPeak,outputRecords:outputCount,outputCanonicalBodyBytes:outputBytes,complete:primary===undefined&&!missing,missingUndo:missing,failed:primary!==undefined});
    if(primary!==undefined){this.failedEntriesQueries++;this.queryPorts.failed?.();throw primary;}
    if(result!==undefined)this.ledger?.observeHistoricalOutput(outputCount,outputBytes);return result;};
    const buffers=function*(){yield* query.privateMemoryBuffers();yield* locators;};
    return this.ledger?this.ledger.withProvider(buffers,run, 'tables'):run();
  }
  metrics() { return { positions: this.#count, rowAllocatedBytes: this.#segments.length * 4096 * 48, fileBytes: this.file.length, reads: this.file.reads, entriesWritten: this.entriesWritten, bodiesWritten: this.bodiesWritten, retainedUndoBodyObjects: 0,queries:this.queries,failedQueries:this.failedQueries,headQueries:this.headQueries,failedHeadQueries:this.failedHeadQueries,entriesQueries:this.entriesQueries,failedEntriesQueries:this.failedEntriesQueries }; }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.#segments;}
  close() { try{this.file.close();}finally{this.#segments.length=0;this.#segmentsVersion.bump();this.#count=0;} }
}

/** Canonical membership on a stage-3A owner, without logical index rows. Presence is the store's (an exact find) for a
 * stored record and the event table's length for an event record; the first-set order is one stamp per member: the value
 * the owner's global logical sequence gave at the member's first binding (the same checked step the logical index uses,
 * so canonical and logical first sets consume one sequence). A stamp is kept as value + 1 (0: none) in 4,096-slot Float64
 * segments, by record-store row id and by event position: 8 bytes per row high-water slot and per event, made by the write
 * that binds the first member of a segment. A replacement keeps its row and its stamp; a delete erases it; a re-add takes
 * the next value. Enumeration (rare: no command walks it) takes the next batch of the smallest stamps above its cursor in one
 * pass over the segments (event stamps rise with position, so only the events from the cursor on are read), each handle
 * dereferenced through the store's checked key read; it resumes strictly after the last yielded stamp when the membership
 * changed. A batch holds at most `batch` handles (16 bytes each) while it is live, charged to the owner. */
const STAMP_SLOTS = 4096;
/** Handles per enumeration batch (64 KiB of workspace while an enumeration is live). */
export const CANONICAL_ORDER_BATCH = 4096;
export class CanonicalStamps {
  readonly #store: CompactRecordStore; readonly #events: EventRecordTable; readonly #take: () => number; readonly #batch: number;
  #rows: Float64Array[] = []; #eventStamps: Float64Array[] = [];
  readonly #version = new BackingVersion();
  #liveRows = 0; #revision = 0; #workspace = 0; #closed = false;
  /** take: the owner's checked sequence step (it refuses at the end of the safe range). batch: handles per enumeration batch. */
  constructor(store: CompactRecordStore, events: EventRecordTable, take: () => number, batch: number = CANONICAL_ORDER_BATCH) {
    if (!Number.isSafeInteger(batch) || batch < 1) throw new RecordStoreError("FACTS_UNAVAILABLE");
    this.#store = store; this.#events = events; this.#take = take; this.#batch = batch;
  }
  /** Exact change counter for the ledger's provider: it moves only when a segment is made or dropped. */
  get memoryBackingVersion(): number { return this.#version.value; }
  /** The bytes of the enumeration batches live now (a text-bound figure on the owner's ledger). */
  get workspaceBytes(): number { return this.#workspace; }
  get allocatedBytes(): number { return (this.#rows.length + this.#eventStamps.length) * STAMP_SLOTS * 8; }
  /** Members: stored records with a stamp, and every event record. */
  get size(): number { return this.#liveRows + this.#events.length; }
  #open(): void { if (this.#closed) throw new RecordStoreError("FACTS_CLOSED"); }
  #segment(table: Float64Array[], at: number): [Float64Array, number] {
    const s = Math.floor(at / STAMP_SLOTS);
    if (s >= table.length) { while (table.length <= s) table.push(dedicatedArray(Float64Array, STAMP_SLOTS)); this.#version.bump(); }
    return [table[s]!, at % STAMP_SLOTS];
  }
  #stamp(table: Float64Array[], at: number): number { const s = table[Math.floor(at / STAMP_SLOTS)]; return s === undefined ? 0 : s[at % STAMP_SLOTS]!; }
  /** After a store put: a row without a stamp is a first binding and takes the next sequence value. */
  bindRow(id: number): void {
    this.#open(); require(Number.isSafeInteger(id) && id >= 0);
    const [segment, at] = this.#segment(this.#rows, id); if (segment[at] !== 0) return;
    segment[at] = this.#take() + 1; this.#liveRows++; this.#revision++;
  }
  /** After an event record's append: its position takes the next sequence value. */
  bindEvent(position: number): void {
    this.#open(); require(Number.isSafeInteger(position) && position >= 0 && position < this.#events.length);
    const [segment, at] = this.#segment(this.#eventStamps, position); require(segment[at] === 0);
    segment[at] = this.#take() + 1; this.#revision++;
  }
  /** After a store delete of the row that held a member. */
  eraseRow(id: number): void {
    this.#open(); const stamp = this.#stamp(this.#rows, id); require(stamp !== 0);
    this.#rows[Math.floor(id / STAMP_SLOTS)]![id % STAMP_SLOTS] = 0; this.#liveRows--; this.#revision++;
  }
  /** A malformed or unrepresentable key is absent (as an unknown key of the logical membership is). */
  has(full: unknown): boolean {
    if (this.#closed || typeof full !== "string") return false;
    const at = full.indexOf("\0"); if (at <= 0) return false;
    const kind = full.slice(0, at), key = full.slice(at + 1);
    if (!(STATE_RECORD_KINDS as readonly string[]).includes(kind)) return false;
    if (kind === "event") {
      if (!/^\d{16}$/.test(key)) return false;
      const position = Number(key); return Number.isSafeInteger(position) && positionKey(position) === key && position < this.#events.length;
    }
    if (/[\ud800-\udfff]/u.test(key)) return false;
    return this.#store.has(kind, key);
  }
  /** For tests and receipts: a member's stamp (the sequence value its first binding took), or undefined. */
  rowStamp(id: number): number | undefined { const v = this.#stamp(this.#rows, id); return v === 0 ? undefined : v - 1; }
  eventStamp(position: number): number | undefined { const v = this.#stamp(this.#eventStamps, position); return v === 0 ? undefined : v - 1; }
  census() { return Object.freeze({ rows: this.#liveRows, events: this.#events.length, rowSegments: this.#rows.length, eventSegments: this.#eventStamps.length, allocatedBytes: this.allocatedBytes, batch: this.#batch, workspaceBytes: this.#workspace, closed: this.#closed }); }
  /** The smallest at most limit stamps above last (as value + 1 above last + 1), ascending, with their handles (row id x 2, or
   * event position x 2 + 1). */
  #select(last: number, limit: number): Readonly<{ stamps: Float64Array; handles: Float64Array; n: number }> {
    const stamps = new Float64Array(limit), handles = new Float64Array(limit), floor = last + 1; let n = 0;
    const down = (i: number, size: number): void => {
      for (;;) { const l = 2 * i + 1, r = l + 1; let m = i;
        if (l < size && stamps[l]! > stamps[m]!) m = l; if (r < size && stamps[r]! > stamps[m]!) m = r;
        if (m === i) return; const s = stamps[i]!, h = handles[i]!; stamps[i] = stamps[m]!; handles[i] = handles[m]!; stamps[m] = s; handles[m] = h; i = m; }
    };
    const offer = (v: number, h: number): void => {
      if (v <= floor) return;
      if (n < limit) { let i = n++; stamps[i] = v; handles[i] = h;
        while (i > 0) { const p = (i - 1) >> 1; if (stamps[p]! >= stamps[i]!) break; const s = stamps[i]!, x = handles[i]!; stamps[i] = stamps[p]!; handles[i] = handles[p]!; stamps[p] = s; handles[p] = x; i = p; }
        return; }
      if (v < stamps[0]!) { stamps[0] = v; handles[0] = h; down(0, n); }
    };
    for (let s = 0; s < this.#rows.length; s++) { const segment = this.#rows[s]!; for (let i = 0; i < STAMP_SLOTS; i++) { const v = segment[i]!; if (v !== 0) offer(v, 2 * (s * STAMP_SLOTS + i)); } }
    // event stamps rise with position: from the first one above the cursor, at most limit of them can be among the smallest.
    let lo = 0, hi = this.#events.length;
    while (lo < hi) { const mid = (lo + hi) >>> 1; if (this.#stamp(this.#eventStamps, mid) <= floor) lo = mid + 1; else hi = mid; }
    for (let p = lo, taken = 0; p < this.#events.length && taken < limit; p++, taken++) offer(this.#stamp(this.#eventStamps, p), 2 * p + 1);
    for (let end = n - 1; end > 0; end--) { const s = stamps[0]!, h = handles[0]!; stamps[0] = stamps[end]!; handles[0] = handles[end]!; stamps[end] = s; handles[end] = h; down(0, end); }
    return { stamps, handles, n };
  }
  /** Full keys of the members, in first-set order, resuming strictly after the last yielded one when the membership changes. */
  *keys(): Generator<string> {
    this.#open(); let last = -1;
    for (;;) {
      const revision = this.#revision, limit = this.#batch, charge = 16 * limit;
      this.#workspace += charge; let restart = false, n = 0;
      try {
        const batch = this.#select(last, limit); n = batch.n;
        for (let i = 0; i < n; i++) {
          this.#open(); const h = batch.handles[i]!;
          const full = h % 2 === 1 ? recordKey("event", positionKey((h - 1) / 2)) : this.#store.keyOfRow(h / 2);
          last = batch.stamps[i]! - 1; yield full;
          if (revision !== this.#revision) { restart = true; break; }
        }
      } finally { this.#workspace -= charge; }
      if (!restart && n < limit) return;
    }
  }
  *privateMemoryBuffers(): IterableIterator<Float64Array> { yield* this.#rows; yield* this.#eventStamps; }
  close(): void { if (this.#closed) return; this.#closed = true; this.#rows = []; this.#eventStamps = []; this.#liveRows = 0; this.#version.bump(); }
}

interface Membership {
  has(name: string, key: string): boolean; size(name: string): number; keys(name: string): IterableIterator<string>;
  set(name: string, key: string): void; delete(name: string, key: string): boolean;
}
const NAMESPACE = "canonicalRecordOrder";
/** Plain structural Map surface, no empty native hidden storage and no resident record-body Map. */
export class CanonicalRecordView {
readonly store: CompactRecordStore;
readonly events: EventRecordTable;
readonly membership: Membership;
readonly readable: () => void;
readonly writable: () => void;
readonly joinedAt: () => number;
readonly pins: {read:(key:string,load:()=>StateRecordEntry|undefined,pin:boolean)=>StateRecordEntry|undefined;invalidate:(key:string)=>void}|undefined;
/** Stage-3A owners: membership by presence and first-set stamps (no logical rows); otherwise the logical membership. */
readonly stamps: CanonicalStamps|undefined;

  readonly [Symbol.toStringTag] = "CompactCanonicalRecords";
  
 
 
 
 
 
 
 
constructor( store: CompactRecordStore,  events: EventRecordTable,  membership: Membership,
     readable: () => void,  writable: () => void,  joinedAt: () => number,  pins?:{read:(key:string,load:()=>StateRecordEntry|undefined,pin:boolean)=>StateRecordEntry|undefined;invalidate:(key:string)=>void}, stamps?: CanonicalStamps) {this.store=store;this.events=events;this.membership=membership;this.readable=readable;this.writable=writable;this.joinedAt=joinedAt;this.pins=pins;this.stamps=stamps;}
  get size() { this.readable(); return this.stamps !== undefined ? this.stamps.size : this.membership.size(NAMESPACE); }
  has(full: string) { this.readable(); return this.stamps !== undefined ? this.stamps.has(full) : this.membership.has(NAMESPACE, full); }
  get(full: string): StateRecordEntry | undefined { return this.read(full,true); }
  read(full:string,pin:boolean):StateRecordEntry|undefined {return this.pins?this.pins.read(full,()=>this.load(full),pin):this.load(full);}
  private load(full:string):StateRecordEntry|undefined {
    if (!this.has(full)) return undefined;
    const [kind, key] = parts(full), record = this.store.get(kind, key); require(record !== undefined);
    const frozen = wireAmounts(record!);
    return withRecordLeaf(this.events.ledger, kind, key, frozen, leaf => Object.freeze({kind, key, record: frozen, leaf}));
  }
  getLeaf(full:string):Uint8Array|undefined {if(!this.has(full))return undefined;const[kind,key]=parts(full);return this.store.leaf(kind,key);}
  set(full: string, entry: StateRecordEntry): this {
    this.writable(); checkEntry(full, entry, this.events.ledger); const stamps = this.stamps;
    if (entry.kind === "event") { require(!this.has(full)); this.events.append(entry); stamps?.bindEvent(this.events.length - 1); }
    else if (stamps === undefined) this.store.put(entry.kind, entry.key, entry.record, this.joinedAt());
    else stamps.bindRow(this.store.putRow(entry.kind, entry.key, entry.record, this.joinedAt()));
    if (stamps === undefined) this.membership.set(NAMESPACE, full); this.pins?.invalidate(full); return this;
  }
  delete(full: string) {
    this.writable(); if (!this.has(full)) return false; const [kind, key] = parts(full), stamps = this.stamps;
    if (stamps === undefined) { require(kind !== "event" && this.store.delete(kind, key)); this.pins?.invalidate(full); return this.membership.delete(NAMESPACE, full); }
    require(kind !== "event"); const row = this.store.rowOf(kind, key); require(row !== undefined && this.store.delete(kind, key));
    stamps.eraseRow(row!); this.pins?.invalidate(full); return true;
  }
  #memberKeys(): IterableIterator<string> { return this.stamps !== undefined ? this.stamps.keys() : this.membership.keys(NAMESPACE); }
  clear(): void { throw new RecordStoreError("FACTS_UNAVAILABLE"); } // History deletion is not an accepted transition.
  *entries(): MapIterator<[string, StateRecordEntry]> { this.readable(); for (const key of this.#memberKeys()) yield [key, this.read(key,false)!]; }
  *keys(): MapIterator<string> { this.readable(); yield* this.#memberKeys(); }
  *values(): MapIterator<StateRecordEntry> { for (const [, value] of this.entries()) yield value; }
  [Symbol.iterator](): MapIterator<[string, StateRecordEntry]> { return this.entries(); }
  forEach(callback: (v: StateRecordEntry, k: string, map: Map<string, StateRecordEntry>) => void, thisArg?: unknown) { for (const [key, value] of this.entries()) callback.call(thisArg, value, key, this); }
}
