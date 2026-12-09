// Test support (MEM-01 3B commit 8, F1 model tests of the resident tier): the LogicalIndex class of fcab393
// packages/core/src/entity-runtime.ts (with the helpers it uses there: require, logicalPacket, LogicalCounts,
// PendingLogicalRows), extracted unchanged; the imports point at the fcab393 copies in this folder, or at the current src
// for modules outside it. Only the export at the end is added. It is the head class the resident-tier model tests run
// against (with a ledger without the stage-3A option, as the head ran it). Do not edit; regenerate from
// git show fcab393:packages/core/src/entity-runtime.ts (lines 71-289).
import {SelectorIndex} from './selector-index.ts';
import {stagingBuffer} from './staging-buffer.ts';
import {SourceIntentIndex} from './source-intent-index.ts';
import {PendingLogicalMap} from '../../../src/pending-logical-map.ts';
import {throwWithCleanup} from '../../../src/mem-internal/cleanup-error.ts';
import { createHash } from "node:crypto";
import type {WorkHooks} from "./s1/work-file.ts";
import type {OwnerMemoryLedger} from "../../../src/owner-memory-ledger.ts";
import {PagedLogicalRows} from "./paged-logical-rows.ts";
import { CompositeBackingVersion, moveBackingEpoch } from "../../../src/backing-version.ts";
import { CompactOrderIndex } from "./s1/compact-order-index.ts";
import { WorkFile } from "./s1/work-file.ts";
const require = (ok: unknown, code: string): void => { if (!ok) throw new Error(code); };
const nonceIndex = (actor: string) => JSON.stringify(["nonce", actor]);
const keyOf = (kind: Kind, key: string) => JSON.stringify([kind, key]);


const logicalPacket=(file:WorkFile,rows:PagedLogicalRows,row:number)=>{
  const descriptor=rows.get(row);require(descriptor!==undefined,"LOGICAL_INDEX_ROW_MISSING");
  const raw=file.read(descriptor!.offset,descriptor!.bytes);require(createHash("sha256").update(raw).digest("hex")===descriptor!.sha256,"LOGICAL_INDEX_CHECKSUM");
  const value:unknown=JSON.parse(raw.toString("utf8"));
  require(Array.isArray(value)&&value.length===3&&typeof value[0]==="string"&&typeof value[1]==="string"&&value[2]===descriptor!.sequence,"LOGICAL_INDEX_ENVELOPE");
  return {raw,descriptor:descriptor!,value:value as readonly[string,string,number]};
};


/** Global compact membership/order indexes, never an actor-wide member Map or entity values.
 * Full key envelopes live in the private descriptor file; resident row descriptors/pages are counted.
 * Synchronous key compaction counts current plus scratch buffer capacity; final JS allocation widths remain unqualified.
 */
/** Namespace counts can grow with actor-specific nonce maps; keep keys and values off heap. */
class LogicalCounts {
 readonly backing:SourceIntentIndex;
 constructor(temp:string,ledger:OwnerMemoryLedger){this.backing=new SourceIntentIndex(temp,ledger,()=>{},()=>{},()=>ledger.refuse());}
 get size(){return this.backing.size;}
 get(key:string):number|undefined{const value=this.backing.get(key);if(value===undefined)return undefined;const count=Number(value);require(Number.isSafeInteger(count)&&count>=0,'LOGICAL_COUNT_VALUE');return count;}
 set(key:string,value:number){require(Number.isSafeInteger(value)&&value>=0,'LOGICAL_COUNT_VALUE');this.backing.set(key,String(value));return this;}
 delete(key:string){return this.backing.delete(key);}
 *[Symbol.iterator]():IterableIterator<[string,number]>{for(const [key,value] of this.backing){const count=Number(value);require(Number.isSafeInteger(count)&&count>=0,'LOGICAL_COUNT_VALUE');yield [key,count];}}
 close(){this.backing.close();}
}
type PendingLogicalRow={name:string;key:string;present:boolean;wasPresent:boolean;sequence:number};
/** Event delta packets retain insertion order on disk; only the current decoded row is live. */
class PendingLogicalRows {
 readonly backing:SourceIntentIndex;
 constructor(temp:string,ledger:OwnerMemoryLedger){this.backing=new SourceIntentIndex(temp,ledger,()=>{},()=>{},()=>ledger.refuse());}
 get size(){return this.backing.size;}
 has(key:string){return this.backing.has(key);}
 get(key:string):PendingLogicalRow|undefined{const raw=this.backing.get(key);return raw===undefined?undefined:this.decode(raw);}
 private decode(raw:string):PendingLogicalRow{const row=JSON.parse(raw) as PendingLogicalRow;require(row!==null&&typeof row==='object'&&typeof row.name==='string'&&typeof row.key==='string'&&typeof row.present==='boolean'&&typeof row.wasPresent==='boolean'&&Number.isSafeInteger(row.sequence)&&row.sequence>=-1,'LOGICAL_DELTA_PACKET');return row;}
 set(key:string,row:PendingLogicalRow){this.backing.set(key,JSON.stringify(row));return this;}
 delete(key:string){return this.backing.delete(key);}
 clear(){this.backing.clear();}
 *values():IterableIterator<PendingLogicalRow>{for(const [,raw]of this.backing)yield this.decode(raw);}
 close(){this.backing.close();}
 /** 3A commit 12: the provider surface shared with PendingLogicalMap; the same values as before (this.backing). */
 get backingIdentity():object{return this.backing;}
 get memoryBackingVersion(){return this.backing.memoryBackingVersion;}
 *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.backing.privateMemoryBuffers();}
 get inventoryBacking():SourceIntentIndex{return this.backing;}
}
class LogicalIndex {
readonly ledger: OwnerMemoryLedger;
readonly tempParent: any;

 private allocationEpoch=0;
 private allocationObject0:object|undefined;private allocationVersion0=-1;
 private allocationObject1:object|undefined;private allocationVersion1=-1;
 private allocationObject2:object|undefined;private allocationVersion2=-1;
 private allocationObject3:object|undefined;private allocationVersion3=-1;
 private allocationObject4:object|undefined;private allocationVersion4=-1;

 get memoryBackingVersion(){
const v0=this.lookup.memoryBackingVersion;
const v1=this.order.memoryBackingVersion;
const v2=this.rows.memoryBackingVersion;
const v3=this.counts.backing.memoryBackingVersion;
const v4=this.pending.memoryBackingVersion;
if(this.allocationObject0!==this.lookup||this.allocationVersion0!==v0||this.allocationObject1!==this.order||this.allocationVersion1!==v1||this.allocationObject2!==this.rows||this.allocationVersion2!==v2||this.allocationObject3!==this.counts.backing||this.allocationVersion3!==v3||this.allocationObject4!==this.pending.backingIdentity||this.allocationVersion4!==v4){this.allocationObject0=this.lookup;this.allocationVersion0=v0;this.allocationObject1=this.order;this.allocationVersion1=v1;this.allocationObject2=this.rows;this.allocationVersion2=v2;this.allocationObject3=this.counts.backing;this.allocationVersion3=v3;this.allocationObject4=this.pending.backingIdentity;this.allocationVersion4=v4;this.allocationEpoch++;}return this.allocationEpoch;
}

  
 
 
constructor( ledger:OwnerMemoryLedger, tempParent:string){this.ledger=ledger;this.tempParent=tempParent;this.file=new WorkFile({tempParent,memoryLedger:ledger});this.file.setDependencyLiveBytes(0);this.rows=new PagedLogicalRows(tempParent,ledger);this.lookup=new SelectorIndex(undefined,ledger);this.counts=new LogicalCounts(tempParent,ledger);this.pending=ledger.stage3A===true?new PendingLogicalMap(tempParent,ledger):new PendingLogicalRows(tempParent,ledger);}
  lookup = new SelectorIndex(); order = new CompactOrderIndex(8);
  file:WorkFile;
  rows:PagedLogicalRows;
  readonly compactionHooks:WorkHooks={};
  liveBytes=0;priorKeyFileReads=0;compactionAttempts=0;compactions=0;publishedCompactions=0;failedCompactions=0;
  lastCompaction:Readonly<Record<string,number|boolean>>|undefined;
  readonly free: number[] = []; readonly counts:LogicalCounts; // Includes dynamically named actor namespaces.
  readonly pending:PendingLogicalRows|PendingLogicalMap; // Authenticated event packets, not a resident population (3A: a bounded map on stage-3A ledgers).
  readonly deltas = new Map<string, number>();
  open = false;
  sequence = 0; version = 0;
  readonly encodedLookup = (name: string, key: string) => Buffer.from(JSON.stringify([name, key]));
  readonly encodedOrder = (name: string, sequence: number) => Buffer.from(`${JSON.stringify(name)}\0${String(sequence).padStart(16, "0")}`);
  read(row: number): readonly [string, string, number] {
    return logicalPacket(this.file,this.rows,row).value;
  }
  readonly lookupCompare = (row: number, key: Buffer) => { const [name, member] = this.read(row); return Buffer.compare(this.encodedLookup(name, member), key); };
  readonly orderCompare = (row: number, key: Buffer) => { const [name, , sequence] = this.read(row); return Buffer.compare(this.encodedOrder(name, sequence), key); };
  committedHas(name: string, key: string) { return this.lookup.find(this.encodedLookup(name, key), this.lookupCompare) !== undefined; }
  has(name: string, key: string) { return this.pending.get(JSON.stringify([name, key]))?.present ?? this.committedHas(name, key); }
  size(name: string) { return (this.counts.get(name) ?? 0) + (this.deltas.get(name) ?? 0); }
  private eventStart: {head:unknown;events:number;records:number}|undefined;
  begin() { require(!this.open, "LOGICAL_INDEX_PHASE"); this.open = true; }
  discard() { const changed=this.pending.size!==0;this.ledger?.releaseBucket("logicalDelta");
    // 3A fix H3: on a stage-3A ledger a failed retirement of the pending rows no longer skips the rest of the discard.
    if(this.ledger?.stage3A===true){let failed=false,first:unknown;try{this.pending.clear();}catch(error){failed=true;first=error;}this.deltas.clear(); this.open = false; if(changed)this.version++;if(failed)throw first;return;}
    this.pending.clear(); this.deltas.clear(); this.open = false; if(changed)this.version++; }
  *keys(name: string): IterableIterator<string> {
    let last = -1;
    const wanted = Buffer.from(JSON.stringify(name));
    // Restart only after an intervening mutation; skip already yielded first-set sequences.
    // This keeps live delete/re-add/append semantics without copying a whole key enumeration.
    for (;;) {
      const version = this.version; let restart = false;
      // Namespace order is JSON(name), then a nonnegative first-set sequence.
      // Seek its first possible row instead of authenticating every earlier
      // namespace on each enumeration. Selected rows remain authenticated.
      for (const row of this.order.rowsFrom(this.encodedOrder(name, 0), this.orderCompare, true)) {
        const [owner, key, sequence] = this.read(row), relation = Buffer.compare(Buffer.from(JSON.stringify(owner)), wanted);
        if (relation < 0) continue;
        if (relation > 0) break;
        if (sequence <= last || this.pending.has(JSON.stringify([name, key]))) continue;
        last = sequence; yield key;
        if (version !== this.version) { restart = true; break; }
      }
      if (restart) continue;
      for (const row of this.pending.values()) {
        if (row.name !== name || !row.present || row.sequence <= last) continue;
        last = row.sequence; yield row.key;
        if (version !== this.version) { restart = true; break; }
      }
      if (!restart) return;
    }
  }
  set(name: string, key: string) {
    require(this.open, "LOGICAL_INDEX_PHASE");
    if (this.has(name, key)) return;
    require(Number.isSafeInteger(this.sequence + 1), "LOGICAL_INDEX_SEQUENCE_RANGE");
    const encoded = JSON.stringify([name, key]), old = this.pending.get(encoded);
    this.pending.delete(encoded); // A remove/re-add belongs at the new first-set tail.
    this.pending.set(encoded, { name, key, present: true, wasPresent: old?.wasPresent ?? this.committedHas(name, key), sequence: this.sequence++ });
    this.deltas.set(name, (this.deltas.get(name) ?? 0) + 1); this.version++;
  }
  putCommitted(name: string, key: string, sequence: number) {
    const text=JSON.stringify([name,key,sequence]);const raw=stagingBuffer(text);const apply=()=>{
    const row = this.free.pop() ?? this.rows.length; require(row < 0x100000000, "LOGICAL_INDEX_ROW_RANGE");
    this.rows.set(row,{ offset: this.file.append(raw), bytes: raw.length, sha256: createHash("sha256").update(raw).digest("hex"), sequence });
    this.lookup.insert(this.encodedLookup(name, key), row, this.lookupCompare);
    this.order.insert(this.encodedOrder(name, sequence), row, this.orderCompare);
    this.liveBytes+=raw.length;this.file.setDependencyLiveBytes(this.liveBytes);
    this.counts.set(name, (this.counts.get(name) ?? 0) + 1);};if(this.ledger)this.ledger.withScratch(text,[raw],apply, 'staging');else apply();
  }
  delete(name: string, key: string) {
    require(this.open, "LOGICAL_INDEX_PHASE"); if (!this.has(name, key)) return false;
    const encoded = JSON.stringify([name, key]), old = this.pending.get(encoded);
    this.pending.set(encoded, { name, key, present: false, wasPresent: old?.wasPresent ?? true, sequence: old?.sequence ?? -1 });
    this.deltas.set(name, (this.deltas.get(name) ?? 0) - 1); this.version++; return true;
  }
  deleteCommitted(name: string, key: string) {
    const row = this.lookup.find(this.encodedLookup(name, key), this.lookupCompare); if (row === undefined) return false;
    const [, , sequence] = this.read(row),descriptor=this.rows.get(row)!;
    require(this.lookup.delete(this.encodedLookup(name, key), this.lookupCompare) === row && this.order.delete(this.encodedOrder(name, sequence), this.orderCompare) === row, "LOGICAL_INDEX_DELETE");
    this.rows.delete(row);this.liveBytes-=descriptor.bytes;this.file.setDependencyLiveBytes(this.liveBytes); this.free.push(row); const remaining = (this.counts.get(name) ?? 0) - 1;
    if (remaining === 0) this.counts.delete(name); else this.counts.set(name, remaining);
    return true;
  }
  commit() {
    require(this.open, "LOGICAL_INDEX_PHASE");
    // Private one-owner publication: failures can leave partial index IO, poison the owner and never accept that event.
    for (const row of this.pending.values()) if (row.wasPresent) require(this.deleteCommitted(row.name, row.key), "LOGICAL_INDEX_COMMIT_DELETE");
    for (const row of this.pending.values()) if (row.present) this.putCommitted(row.name, row.key, row.sequence);
    this.discard();
  }
  get entries() { let count = this.lookup.size; for (const delta of this.deltas.values()) count += delta; return count; }
  maybeCompact(){if(this.file.length-this.liveBytes>=65536&&this.file.length-this.liveBytes>=this.liveBytes)this.compact();}
  compact(){
    require(!this.open&&this.pending.size===0,"LOGICAL_INDEX_COMPACTION_PHASE");this.compactionAttempts++;
    const oldFile=this.file,oldRows=this.rows,oldLookup=this.lookup,oldOrder=this.order;
    // Preserve the actual caller's parent/options/counters; only explicit scratch hooks may override them.
    const file=new WorkFile({...oldFile.hooks,...this.compactionHooks}),rows=new PagedLogicalRows(this.tempParent,this.ledger);
    // Keep row identities and both trees. Only authenticated packet offsets change.
    file.setDependencyLiveBytes(0);
    let published=false,error:unknown,seen=0,bytes=0,peakPacket=0,peakBuffers=oldRows.allocatedBytes+oldLookup.allocatedBytes+oldOrder.allocatedBytes;
    const operation=()=>{
    try{
      for(let oldRow=0;oldRow<oldRows.length;oldRow++){
        if(oldRows.get(oldRow)===undefined){require(rows.appendVacant()===oldRow,"LOGICAL_INDEX_VACANT_ROW");continue;}
        const packet=logicalPacket(oldFile,oldRows,oldRow),[name,key,sequence]=packet.value;peakPacket=Math.max(peakPacket,packet.raw.length);
        const append=()=>{rows.set(oldRow,{offset:file.append(packet.raw),bytes:packet.raw.length,sha256:packet.descriptor.sha256,sequence});
        seen++;bytes+=packet.raw.length;file.setDependencyLiveBytes(bytes);};if(this.ledger)this.ledger.withScratch("",[packet.raw],append, 'buffers');else append();
        peakBuffers=Math.max(peakBuffers,oldRows.allocatedBytes+oldLookup.allocatedBytes+oldOrder.allocatedBytes+rows.allocatedBytes);
      }
      require(seen===oldLookup.size&&seen===oldRows.activeCount&&rows.activeCount===seen&&rows.length===oldRows.length&&oldOrder.size===seen&&bytes===this.liveBytes,"LOGICAL_INDEX_COMPACTION_BINDING");
      this.priorKeyFileReads+=oldFile.reads;this.file=file;this.rows=rows;moveBackingEpoch();this.version++;published=true;this.publishedCompactions++;
      oldRows.close();oldFile.close();this.compactions++;this.ledger.recordWorkFileCompaction();
    }catch(primary){error=primary;}
    if(!published){
      this.priorKeyFileReads+=file.reads;
      try{file.close();}catch(secondary){error=error===undefined?secondary:new AggregateError([error,secondary],"LOGICAL_COMPACTION_AND_CLOSE_FAILED");}
      rows.close();
    }
    this.lastCompaction=Object.freeze({oldFileBytes:oldFile.length,newFileBytes:file.length,livePacketBytes:bytes,streamedPackets:seen,packetBytesPeak:peakPacket,oldPlusNewBufferBytesPeak:peakBuffers,published,complete:error===undefined,newDescriptorAllocatedBytesAfterScope:rows.allocatedBytes});
    if(error!==undefined){this.failedCompactions++;throw error;}
    };
    const buffers=function*(){yield*oldRows.buffers();yield*oldLookup.privateMemoryBuffers();yield*oldOrder.privateMemoryBuffers();yield*rows.buffers();};
    if(this.ledger)this.ledger.withProvider(buffers,operation, 'tables');else operation();
  }
  metrics() { return { entries: this.entries, committedEntries: this.lookup.size, eventStagedMarks: this.pending.size, ownCounters: this.counts.size, allocatedPageBytes: this.lookup.allocatedBytes + this.order.allocatedBytes, descriptorHighwater: this.rows.length, descriptorAllocatedBytes:this.rows.allocatedBytes, descriptorActiveRows:this.rows.activeCount, keyFileBytes: this.file.length,keyFileLiveBytes:this.liveBytes,keyFileObsoleteBytes:this.file.length-this.liveBytes, keyFileReads:this.priorKeyFileReads+this.file.reads,compactionAttempts:this.compactionAttempts,compactions:this.compactions,publishedCompactions:this.publishedCompactions,failedCompactions:this.failedCompactions }; }
  *privateMemoryBuffers():IterableIterator<Uint8Array>{yield* this.lookup.privateMemoryBuffers();yield* this.order.privateMemoryBuffers();yield* this.rows.buffers();yield* this.counts.backing.privateMemoryBuffers();yield* this.pending.privateMemoryBuffers();}
  readonly #partVersions=[new CompositeBackingVersion(),new CompositeBackingVersion(),new CompositeBackingVersion(),new CompositeBackingVersion(),new CompositeBackingVersion()] as const;
  /** Stage 1 (DESIGN-01 S1 item 3): the same buffers as privateMemoryBuffers, as five ledger providers with exact
   * counters over each part's identity (compaction swaps lookup, order and rows) and version. The pending rows
   * change every event; the committed pages no longer have to be walked with them. */
  memoryProviders(){const owner=this,v=this.#partVersions;return [
   ['logicalLookup',function*(){yield* owner.lookup.privateMemoryBuffers();},()=>v[0].read([owner.lookup,owner.lookup.memoryBackingVersion])],
   ['logicalOrder',function*(){yield* owner.order.privateMemoryBuffers();},()=>v[1].read([owner.order,owner.order.memoryBackingVersion])],
   ['logicalRows',function*(){yield* owner.rows.buffers();},()=>v[2].read([owner.rows,owner.rows.memoryBackingVersion])],
   ['logicalCounts',function*(){yield* owner.counts.backing.privateMemoryBuffers();},()=>v[3].read([owner.counts.backing,owner.counts.backing.memoryBackingVersion])],
   ['logicalPending',function*(){yield* owner.pending.privateMemoryBuffers();},()=>v[4].read([owner.pending.backingIdentity,owner.pending.memoryBackingVersion])],
  ] as const;}
  /** 3A R14 (Astra 20261118T112348Z): on a stage-3A ledger every independent release runs in its own attempt, in today's
   * order, also after an earlier failure (so the pending spill is retired once); the first error stays primary, later ones
   * are attached in order, and the owner's ledger is marked failed. Other ledgers close exactly as before (ruling D7). */
  close() {if(this.ledger?.stage3A===true){const errors:unknown[]=[];for(const release of [()=>this.file.close(),()=>this.lookup.clear(),()=>this.order.clear(),()=>this.rows.close(),()=>{this.free.length=0;},()=>this.counts.close(),()=>{if(this.pending.size===0)this.version++;},()=>this.discard(),()=>this.pending.close()])try{release();}catch(e){errors.push(e);}if(errors.length!==0){this.ledger.poison();throwWithCleanup(errors[0],errors.slice(1),'LOGICAL_INDEX_CLOSE_FAILED');}return;}try{this.file.close();}finally{this.lookup.clear();this.order.clear();this.rows.close();this.free.length=0;this.counts.close();if(this.pending.size===0)this.version++;try{this.discard();}finally{this.pending.close();}}}
}

export {LogicalIndex};
